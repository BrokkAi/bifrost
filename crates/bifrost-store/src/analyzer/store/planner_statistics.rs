//! Planner statistics for the analyzer store (issue #3016).
//!
//! SQLite picks how to run each query with its query planner. Without the
//! `sqlite_stat1` table the planner works from fixed default guesses about how
//! many rows each index covers. `ANALYZE` fills `sqlite_stat1` in; nothing in
//! Bifrost used to run it, so every plan the store got was a default-guess
//! plan.
//!
//! The SQL itself lives in `brokk_bifrost_core::cache_gc`, because cache
//! garbage collection runs the same refresh from the core side and
//! `brokk-bifrost-core` must not depend on this crate. This module is the
//! analyzer store's entry point to it, plus the tooling that shows what the
//! refresh does to the query plans this repository pins.

use brokk_bifrost_core::cache_db::main_data_version;
use brokk_bifrost_core::cache_gc::{
    PlannerStatisticsRefresh, planner_statistics_row_count, refresh_planner_statistics,
    refresh_planner_statistics_with_retention_report,
};
use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::{AnalyzerStore, Result, StoreError};
use crate::analyzer::semantic::ids::{LengthDelimitedDigest, StableDigest};

#[derive(Clone, Copy)]
pub(super) struct LoadedPlannerStatistics {
    version: i64,
    digest: Option<StableDigest>,
    pub(super) epoch: u64,
}

impl LoadedPlannerStatistics {
    pub(super) fn unknown(version: i64) -> Self {
        Self {
            version,
            digest: None,
            epoch: 0,
        }
    }

    /// If another connection committed while the schema was loading, the
    /// on-disk rows may no longer describe the writer's loaded statistics.
    pub(super) fn observe(conn: &Connection, version: i64) -> Result<Self> {
        // Keep the STAT4 budget check and sample read in the same snapshot.
        // A store open only observes the statistics, under a deferred read.
        let snapshot = conn
            .is_autocommit()
            .then(|| Transaction::new_unchecked(conn, TransactionBehavior::Deferred))
            .transpose()?;
        let digest = statistics_digest(conn)?;
        let unchanged = main_data_version(conn).map_err(StoreError::new)? == version;
        if let Some(snapshot) = snapshot {
            snapshot.commit()?;
        }
        Ok(if unchanged {
            Self {
                version,
                digest,
                epoch: 0,
            }
        } else {
            Self::unknown(version)
        })
    }

    fn record_load(&mut self, current: Self) {
        *self = Self {
            epoch: self.epoch + 1,
            ..current
        };
    }
}

fn statistics_digest(conn: &Connection) -> Result<Option<StableDigest>> {
    let mut digest = LengthDelimitedDigest::new(b"bifrost-loaded-planner-statistics");
    let count = planner_statistics_row_count(conn).map_err(StoreError::new)?;
    digest.push(&count.to_le_bytes());
    if count > 0 {
        digest_statistics_rows(
            conn,
            &mut digest,
            "SELECT CAST(tbl AS BLOB), CAST(idx AS BLOB), CAST(stat AS BLOB)
               FROM main.sqlite_stat1 ORDER BY tbl, idx, stat",
            3,
        )?;
    }

    // Bifrost's bounded ANALYZE does not produce STAT4. External full
    // ANALYZE may write samples, whose payloads can include long index keys.
    const MAX_SAMPLE_ROWS: i64 = 4096;
    const MAX_SAMPLE_BYTES: i64 = 4 * 1024 * 1024;
    let has_stat4: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='sqlite_stat4' AND type='table')",
        [],
        |row| row.get(0),
    )?;
    let (rows, bytes) = if has_stat4 {
        conn.query_row(
            "SELECT count(*), COALESCE(sum(bytes), 0) FROM (
               SELECT COALESCE(octet_length(tbl), 0) + COALESCE(octet_length(idx), 0)
                    + COALESCE(octet_length(neq), 0) + COALESCE(octet_length(nlt), 0)
                    + COALESCE(octet_length(ndlt), 0) + COALESCE(octet_length(sample), 0) AS bytes
                FROM main.sqlite_stat4 LIMIT ?1
             )",
            [MAX_SAMPLE_ROWS + 1],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )?
    } else {
        (0, 0)
    };
    if rows > MAX_SAMPLE_ROWS || bytes > MAX_SAMPLE_BYTES {
        return Ok(None);
    }
    digest.push(&rows.to_le_bytes());
    if rows > 0 {
        digest_statistics_rows(
            conn,
            &mut digest,
            "SELECT CAST(tbl AS BLOB), CAST(idx AS BLOB), CAST(neq AS BLOB),
                    CAST(nlt AS BLOB), CAST(ndlt AS BLOB), CAST(sample AS BLOB)
               FROM main.sqlite_stat4 ORDER BY rowid",
            6,
        )?;
    }
    Ok(Some(digest.finish()))
}

fn digest_statistics_rows(
    conn: &Connection,
    digest: &mut LengthDelimitedDigest,
    sql: &str,
    columns: usize,
) -> Result<()> {
    let mut statement = conn.prepare(sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        for column in 0..columns {
            let value = row.get::<_, Option<Vec<u8>>>(column)?;
            digest.push(&[u8::from(value.is_some())]);
            digest.push(value.as_deref().unwrap_or_default());
        }
    }
    Ok(())
}

fn reload_writer_statistics(conn: &mut Connection) -> Result<LoadedPlannerStatistics> {
    // Reloading reads statistics only. A deferred snapshot never waits for
    // another process's writer lock, so the writer actor cannot stall here.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let version = main_data_version(&tx).map_err(StoreError::new)?;
    tx.execute_batch("ANALYZE sqlite_schema;")?;
    let loaded = LoadedPlannerStatistics::observe(&tx, version)?;
    tx.commit()?;
    conn.flush_prepared_statement_cache();
    Ok(loaded)
}

/// Reload on the writer actor after a collection on another connection
/// refreshed statistics, and record the load in the writer's witness.
pub(super) fn reload_writer_planner_statistics(
    conn: &mut Connection,
    loaded: &std::sync::Mutex<LoadedPlannerStatistics>,
) -> Result<()> {
    let current = reload_writer_statistics(conn)?;
    loaded
        .lock()
        .expect("planner statistics witness poisoned")
        .record_load(current);
    Ok(())
}

impl AnalyzerStore {
    /// Collection refreshes statistics through its own connection. Reload
    /// that result without sampling the same database a second time.
    #[doc(hidden)]
    pub fn reload_planner_statistics(&self) -> Result<()> {
        let mut pool_epoch = self
            .planner_statistics_epoch
            .lock()
            .expect("planner statistics pool epoch poisoned");
        let epoch = self
            .conn
            .execute_with_planner_statistics(|conn, loaded| -> Result<_> {
                let current = reload_writer_statistics(conn)?;
                Ok(loaded.map_or(0, |loaded| {
                    loaded.record_load(current);
                    loaded.epoch
                }))
            })?;
        self.recycle_readers_for_new_statistics();
        *pool_epoch = epoch;
        Ok(())
    }

    /// Recompute this store's query-planner statistics unconditionally.
    ///
    /// The build and garbage-collection hooks use
    /// [`Self::refresh_planner_statistics_if_stale`]; this one exists for
    /// callers that want the refresh to happen regardless, such as a benchmark
    /// measuring the same store with and without statistics.
    pub fn refresh_planner_statistics(&self) -> Result<PlannerStatisticsRefresh> {
        let mut pool_epoch = self
            .planner_statistics_epoch
            .lock()
            .expect("planner statistics pool epoch poisoned");
        let (evidence, epoch) =
            self.conn
                .execute_with_planner_statistics(|conn, loaded| -> Result<_> {
                    let version = loaded
                        .as_ref()
                        .map(|_| main_data_version(conn).map_err(StoreError::new))
                        .transpose()?;
                    let evidence = refresh_planner_statistics(conn).map_err(StoreError::new)?;
                    let mut epoch = 0;
                    if let Some((loaded, version)) = loaded.zip(version) {
                        loaded.record_load(LoadedPlannerStatistics::observe(conn, version)?);
                        epoch = loaded.epoch;
                    }
                    Ok((evidence, epoch))
                })?;
        self.recycle_readers_for_new_statistics();
        *pool_epoch = epoch;
        Ok(evidence)
    }

    /// Refresh all tables outside the blob-count tolerance; otherwise refresh
    /// non-empty tables with missing statistics or ten-fold size changes.
    /// Build and GC hooks call this under their build or collection lock, since
    /// SQLite's dry-run optimize itself can take a write transaction.
    pub fn refresh_planner_statistics_if_stale(&self) -> Result<Option<PlannerStatisticsRefresh>> {
        let mut pool_epoch = self
            .planner_statistics_epoch
            .lock()
            .expect("planner statistics pool epoch poisoned");
        let (evidence, epoch) =
            self.conn
                .execute_with_planner_statistics(|conn, loaded| -> Result<_> {
                    let version_before_check = loaded
                        .as_ref()
                        .map(|_| main_data_version(conn).map_err(StoreError::new))
                        .transpose()?;
                    let (evidence, retained) =
                        refresh_planner_statistics_with_retention_report(conn)
                            .map_err(StoreError::new)?;
                    let Some((loaded, version_before_check)) = loaded.zip(version_before_check)
                    else {
                        return Ok((evidence, None));
                    };
                    if evidence.is_some() {
                        loaded.record_load(LoadedPlannerStatistics::observe(
                            conn,
                            version_before_check,
                        )?);
                    } else if retained {
                        let version = main_data_version(conn).map_err(StoreError::new)?;
                        if version != loaded.version {
                            let current = LoadedPlannerStatistics::observe(conn, version)?;
                            if current.digest.is_some() && current.digest == loaded.digest {
                                loaded.version = current.version;
                            } else {
                                loaded.record_load(reload_writer_statistics(conn)?);
                            }
                        }
                    }
                    Ok((evidence, Some(loaded.epoch)))
                })?;
        if evidence.is_some() || epoch.is_some_and(|epoch| *pool_epoch != epoch) {
            self.recycle_readers_for_new_statistics();
        }
        if let Some(epoch) = epoch {
            *pool_epoch = epoch;
        }
        Ok(evidence)
    }

    /// Make this store's pooled readers plan against the statistics the
    /// database now holds, and report how many idle connections that closed.
    ///
    /// A reader loads `sqlite_stat1` when it first parses the schema and does
    /// not read it again: SQLite re-prepares a statement only when the schema
    /// cookie changes, and rewriting the rows of an existing `sqlite_stat1` is
    /// not a schema change. So a reader that has answered one query before a
    /// refresh keeps the plans it chose without it -- measured on
    /// `kivikakk/comrak`, where planning all forty pinned queries, refreshing,
    /// and planning them again on the same store reported zero plan changes,
    /// and ten as soon as the store was reopened between the two dumps (issue
    /// #3016's corpus report, finding F1). The first `ANALYZE` of a store's
    /// life hides this, because creating `sqlite_stat1` *is* a schema change;
    /// the collection hook, which rewrites an existing table, does not.
    ///
    /// Closing the connection is what fixes it, rather than the documented
    /// `ANALYZE sqlite_schema` reload: each reader also carries a prepared
    /// statement cache (`prepare_cached` backs the relational batch readers),
    /// and those compiled statements keep their plans across a statistics
    /// reload for the same reason. Dropping the connection drops both.
    ///
    /// A reader that is checked out right now finishes its query on the old
    /// plans and is closed when it comes back, which is the epoch stamp's job.
    pub fn recycle_readers_for_new_statistics(&self) -> usize {
        self.readers.recycle() + self.active_readers.recycle() + self.streaming_readers.recycle()
    }

    /// How many `sqlite_stat1` rows this store carries, zero when `ANALYZE` has
    /// never run.
    pub fn planner_statistics_rows(&self) -> Result<i64> {
        self.conn
            .execute(|conn| planner_statistics_row_count(conn).map_err(StoreError::new))
    }

    /// Return this store to the state it has before its first refresh, and
    /// report how many statistics rows were removed.
    ///
    /// This is what makes a before-and-after measurement repeatable: the second
    /// run of the benchmark finds the statistics its first run wrote, and
    /// without this its "before" half would measure the "after" state. SQLite
    /// forbids dropping `sqlite_stat1`, so the rows go and `ANALYZE
    /// sqlite_schema` reloads the planner's now-empty view of them, which is
    /// the documented way to make the planner re-read that table without
    /// recomputing it.
    ///
    /// `sqlite_stat4` goes with it. The bundled SQLite is built with
    /// `SQLITE_ENABLE_STAT4` (`libsqlite3-sys` 0.38 passes
    /// `-DSQLITE_ENABLE_STAT4`), so `ANALYZE` writes per-index samples there as
    /// well and the planner reads them; clearing only `sqlite_stat1` would
    /// leave a "before" measurement holding half of the statistics it means to
    /// remove.
    #[cfg(any(test, feature = "test-support"))]
    pub fn clear_planner_statistics(&self) -> Result<i64> {
        let mut pool_epoch = self
            .planner_statistics_epoch
            .lock()
            .expect("planner statistics pool epoch poisoned");
        let (rows, epoch) =
            self.conn
                .execute_with_planner_statistics(|conn, loaded| -> Result<_> {
                    let rows = planner_statistics_row_count(conn).map_err(StoreError::new)?;
                    if rows == 0 {
                        return Ok((0, None));
                    }
                    // A store analyzed by a build without `SQLITE_ENABLE_STAT4` -- the
                    // system `sqlite3` CLI an operator might have run -- has no
                    // `sqlite_stat4` table to clear.
                    let sample_table: bool = conn
                        .query_row(
                            "SELECT EXISTS(
                       SELECT 1 FROM sqlite_schema
                       WHERE type = 'table' AND name = 'sqlite_stat4'
                     )",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(|error| {
                            StoreError::new(format!("reading planner statistics tables: {error}"))
                        })?;
                    let clear_samples = if sample_table {
                        "DELETE FROM sqlite_stat4;"
                    } else {
                        ""
                    };
                    conn.execute_batch(&format!(
                        "DELETE FROM sqlite_stat1; {clear_samples} ANALYZE sqlite_schema;"
                    ))
                    .map_err(|error| {
                        StoreError::new(format!("clearing planner statistics: {error}"))
                    })?;
                    let epoch = loaded.map(|loaded| {
                        loaded.record_load(LoadedPlannerStatistics::unknown(loaded.version));
                        loaded.epoch
                    });
                    Ok((rows, epoch))
                })?;
        if rows > 0 {
            self.recycle_readers_for_new_statistics();
        }
        if let Some(epoch) = epoch {
            *pool_epoch = epoch;
        }
        Ok(rows)
    }
}

/// The pinned-query registry, and the plan dump that replays it against a
/// real store.
///
/// A "pin" here is one SQL statement whose EXPLAIN QUERY PLAN a test asserts
/// on: that it seeks a named index, that it never scans a large table, that it
/// builds no transient (`AUTOMATIC`) index and no `TEMP B-TREE` sort. Every
/// such statement in the store module is written once, here, so the tests that
/// assert on a plan and the tooling that reports a plan can never drift apart.
///
/// This is gated on `test-support` rather than compiled always because nothing
/// in the product reads it: the pin tests use it, the two ignored operator
/// tests below print it, and the benchmark's before-and-after planner
/// statistics pass (issue #3016, Milestone 3) calls
/// [`pinned_query_plans`] to say whether a repository's statistics changed any
/// pinned plan.
#[cfg(any(test, feature = "test-support"))]
pub mod pinned_plans {
    #[cfg(test)]
    fn python_reverse_candidate_pin() -> PinnedQuery {
        pin(
            "python_reverse_candidates",
            super::super::resolution_operation::reverse_candidates_sql(
                super::super::resolution_operation::python_reverse::PYTHON_REVERSE_ARMS,
            )
            .into_owned(),
            vec![],
        )
    }
    use rusqlite::types::Value;
    use rusqlite::{Connection, params_from_iter};

    use super::super::class_set_field_slots::{
        CLASS_SET_FIELD_SLOT_ARTIFACTS_SQL, CLASS_SET_FIELD_SLOT_ATOMS_SQL,
        CLASS_SET_FIELD_SLOT_INDEX_SQL, CLASS_SET_FIELD_SLOT_STORES_SQL, CLASS_SET_FIELD_SLOTS_SQL,
        PRUNE_OLD_CLASS_SET_FIELD_SLOT_INDEXES_SQL,
    };

    use super::super::class_set_procedure_surfaces::{
        CLASS_SET_PROCEDURE_SURFACE_DIGEST_SQL, CLASS_SET_PROCEDURE_SURFACE_FAMILY_SQL,
        SURFACE_BINDINGS_SQL, SURFACE_CALLS_SQL, SURFACE_ENTERED_SQL, SURFACE_LEXICAL_CHILDREN_SQL,
        SURFACE_READS_SQL,
    };

    use super::super::class_set_root_results::{
        CLASS_SET_ROOT_RESULT_HEADER_SQL, CLASS_SET_ROOT_RESULT_ROWS_SQL,
        PRUNE_OLD_CLASS_SET_ROOT_RESULT_GENERATIONS_SQL,
    };

    use super::super::class_set_summaries::{
        CHARGES_SQL, CLASS_SET_SUMMARY_DEPENDENTS_BY_LINEAGE_ENTRY_SQL,
        CLASS_SET_SUMMARY_DEPENDENTS_BY_LOOKUP_SQL, CLASS_SET_SUMMARY_DEPENDENTS_BY_READ_SQL,
        CLASS_SET_SUMMARY_FAMILY_SQL, CLASS_SET_SUMMARY_LOOKUP_SQL,
        CLASS_SET_SUMMARY_PROCEDURE_SQL, DEPENDENCIES_SQL, DEPENDENCY_SOURCES_SQL, EXITS_SQL,
        FACTS_SQL, REACHED_SQL, READS_SQL,
    };

    use super::super::resolution_operation::RUST_RECEIVER_KIND_SQL;
    use super::super::resolution_operation::jvm_context::SELECTED_JVM_ALIAS_DECLARATION_GAPS;
    use super::super::resolution_operation::selected_rust_declaration_authority_sql;
    use super::super::resolution_typed::RUST_RECEIVER_IMPL_TARGETS_SQL;
    use super::super::{
        AnalyzerStore, EXACT_PATH_SYMBOL_FQN_SQL, NORMALIZED_PATH_SYMBOL_FQN_SQL,
        REVERSE_IDENTIFIER_CANDIDATE_PATHS_SQL, REVERSE_IMPORT_CANDIDATE_BLOBS_SQL,
        REVERSE_TYPE_CANDIDATE_BLOBS_SQL, RUST_MODULE_IMPORT_CANDIDATE_BLOBS_SQL,
        RenderedTailMatch, Result, StoreError, WorkspaceSnapshots,
        batch_anchor_only_definition_candidate_sql, batch_component_definition_candidate_sql,
        candidate_fq_segments_sql, chunk_params, chunk_placeholders,
        cpp_search_owner_name_rows_sql, direct_children_limited_candidate_sql,
        enclosing_declarations_for_file_sql, identifier_prefix_candidate_sql,
        limited_identifier_candidate_for_blob_sql, limited_identifier_candidate_sql,
        mounted_declaration_sql, mounted_declaration_sql_with_primary_ranges, parsed_blob_keys_sql,
        persisted_blob_mutation_cost_fallback_sql, point_anchor_only_definition_candidate_sql,
        point_component_definition_candidate_sql, ranges_bulk_sql, raw_unit_fq_segments_sql,
        read_path_parsed_blob_condition, search_candidate_key_set_sql,
        search_candidate_name_rows_sql, signature_metadata_for_unit_sql,
        signature_metadata_projection_columns_sql, stored_blob_cascade_costs_sql,
        structural_fact_manifest_sql, sync_active_blob_oids, sync_reverse_reference_lookup_keys,
        workspace_content_package_facts_sql,
    };

    pub(crate) const OID: &str = "0123456789012345678901234567890123456789";
    pub(crate) const MEMBERSHIP: &str = "units.in_declarations = 1";

    /// The textual Rust macro-walk pins. These read the selected source path
    /// and summary membership, so
    /// `every_pinned_query_plans_in_both_statistics_states` asserts those
    /// seeks on exactly these names. The blob-keyed `rust_macro_*` source-row
    /// pins read only their source rows and are covered by
    /// `selected_macro_input_reads_seek_blob_and_invocation_in_both_statistics_states`.
    #[cfg(test)]
    pub(crate) const RUST_MACRO_WALK_QUERIES: [&str; 5] = [
        "rust_macro_walk_ancestry",
        "rust_macro_walk_child_module_files",
        "rust_macro_included_file",
        "rust_macro_include_starts",
        "rust_macro_host_files",
    ];

    /// Request counts the batch definition-candidate statements are pinned at
    /// (issue #3030).
    ///
    /// These statements carry their requests as a JSON array bound to `?1`, so
    /// nothing chunks them: `rendered_definition_order_candidate_rows_for_langs`
    /// serializes every component of every request in the caller's batch into
    /// one payload, and `TreeSitterAnalyzer::prefetch_definitions` builds that
    /// batch from however many names the resolver asked about. The rungs are
    /// therefore observations, not a chunk size. 6 is the smallest batch the
    /// `laravel/framework` profile issued (arity one goes down the point path
    /// instead) and 542 is the largest single statement in it, the one that
    /// took 58.7 s without planner statistics; 2 and 4 are the small batches
    /// `prefetch_definitions` issues per file (#20137); the rest space the range.
    ///
    /// A ladder is worth pinning even though the SQL text is the same at every
    /// rung, because the bundled SQLite is built with `SQLITE_ENABLE_STAT4`
    /// (`libsqlite3-sys` 0.38 passes `-DSQLITE_ENABLE_STAT4`) and a STAT4 build
    /// re-prepares a statement using its bound parameter values. The bound
    /// payload is an input to planning, so "the pin plans the same statement"
    /// is not by itself "the pin plans production's statement".
    pub const DEFINITION_CANDIDATE_ARITY_LADDER: [usize; 7] = [2, 4, 6, 16, 64, 256, 542];

    /// One `[request_index, prefix, tail, normalized, anchored]` row per
    /// request, shaped exactly as
    /// `rendered_definition_order_candidate_rows_for_langs` serializes them.
    ///
    /// Prefixes and tails vary per row because STAT4 plans from the bound
    /// values: a payload repeating one package name would describe a batch
    /// production does not issue.
    fn definition_request_payload(
        arity: usize,
        anchored: bool,
        normalized: bool,
        anchor_only: bool,
    ) -> String {
        let rows = (0..arity)
            .map(|index| {
                (
                    index,
                    format!("pkg.module{index}"),
                    if anchor_only {
                        String::new()
                    } else {
                        format!("Widget{index}")
                    },
                    i64::from(normalized),
                    i64::from(anchored),
                )
            })
            .collect::<Vec<_>>();
        serde_json::to_string(&rows).expect("definition request payload serializes")
    }

    /// The six batch component statements: pin-name stem, anchored, tail match.
    /// `{stem}_{arity}` names the batch pin at each ladder rung and the point
    /// twin is `point_` plus the stem without `batch_`.
    pub(in crate::analyzer::store) const DEFINITION_COMPONENT_PIN_VARIANTS: [(
        &str,
        bool,
        RenderedTailMatch,
    ); 6] = [
        (
            "batch_component_definition_candidate",
            true,
            RenderedTailMatch::Exact,
        ),
        (
            "batch_component_definition_candidate_normalized_stored",
            true,
            RenderedTailMatch::NormalizedStored,
        ),
        (
            "batch_component_definition_candidate_normalized_exact",
            true,
            RenderedTailMatch::NormalizedExact,
        ),
        (
            "batch_stable_component_definition_candidate",
            false,
            RenderedTailMatch::Exact,
        ),
        (
            "batch_stable_component_definition_candidate_normalized_stored",
            false,
            RenderedTailMatch::NormalizedStored,
        ),
        (
            "batch_stable_component_definition_candidate_normalized_exact",
            false,
            RenderedTailMatch::NormalizedExact,
        ),
    ];

    fn text(value: &str) -> Value {
        Value::Text(value.to_string())
    }

    fn integer(value: i64) -> Value {
        Value::Integer(value)
    }

    fn digest(value: u8) -> Value {
        Value::Blob(vec![value; 32])
    }

    fn structural_identity(language: crate::analyzer::Language) -> (Value, Value) {
        let identity =
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(language);
        (
            integer(identity.facts_version),
            identity
                .witness
                .map_or(Value::Null, |witness| Value::Blob(witness.to_vec())),
        )
    }

    /// One pinned query: the SQL an EXPLAIN QUERY PLAN test in this crate
    /// asserts on, plus bindings that make it prepare and plan.
    pub struct PinnedQuery {
        pub name: String,
        pub sql: String,
        pub params: Vec<Value>,
    }

    fn pin(name: impl Into<String>, sql: impl Into<String>, params: Vec<Value>) -> PinnedQuery {
        PinnedQuery {
            name: name.into(),
            sql: sql.into(),
            params,
        }
    }

    /// Demand-terminal reader statements, also included in the complete registry.
    ///
    /// The header readers bind a first or last symbol as its persisted
    /// identity id, the integer `identity_id` holds, so the pins bind one too:
    /// a STAT4 build plans from the bound value.
    pub fn root_terminal_demand_queries() -> Vec<PinnedQuery> {
        vec![
            pin(
                "selected_path_endpoint_header_mounts",
                super::super::resolution_lexical::PATH_ENDPOINT_HEADER_MOUNTS_SQL,
                vec![text("forward"), integer(7), integer(1), integer(1)],
            ),
            pin(
                "selected_scoped_path_endpoint_header_mounts",
                super::super::resolution_lexical::SCOPED_PATH_ENDPOINT_HEADER_MOUNTS_SQL,
                vec![
                    text("forward"),
                    integer(7),
                    integer(0),
                    integer(1),
                    text("[0]"),
                ],
            ),
            pin(
                "selected_path_terminal_header_mounts",
                super::super::resolution_lexical::PATH_TERMINAL_HEADER_MOUNTS_SQL,
                vec![integer(7)],
            ),
            pin(
                "selected_unconditional_candidate_gap_reasons",
                super::super::resolution_lexical::CANDIDATE_GAP_UNCONDITIONAL_SQL,
                vec![integer(2)],
            ),
            pin(
                "selected_unconditional_candidate_gap_reasons_in_mounts",
                super::super::resolution_lexical::CANDIDATE_GAP_UNCONDITIONAL_IN_MOUNTS_SQL,
                vec![integer(2), text("[0,7]")],
            ),
            pin(
                "selected_boundary_candidate_gap_branches",
                super::super::resolution_lexical::CANDIDATE_GAP_BOUNDARY_BRANCHES_SQL,
                vec![integer(5), text("[0,7]")],
            ),
            pin(
                "selected_boundary_candidate_gap_branches_all",
                super::super::resolution_lexical::CANDIDATE_GAP_BOUNDARY_BRANCHES_ALL_SQL,
                vec![integer(5)],
            ),
            pin(
                "selected_boundary_candidate_gap_branches_in_mounts",
                super::super::resolution_lexical::CANDIDATE_GAP_BOUNDARY_BRANCHES_IN_MOUNTS_SQL,
                vec![integer(5), text("[0,7]"), text("[1,3]")],
            ),
            pin(
                "selected_boundary_candidate_gap_branches_all_in_mounts",
                super::super::resolution_lexical::CANDIDATE_GAP_BOUNDARY_BRANCHES_ALL_IN_MOUNTS_SQL,
                vec![integer(5), text("[1,3]")],
            ),
            pin(
                "selected_endpoint_candidate_gap_branches",
                super::super::resolution_lexical::CANDIDATE_GAP_ENDPOINT_BRANCHES_SQL,
                vec![integer(1), integer(5), text("[[1,0],[1,2]]"), text("[2]")],
            ),
        ]
    }

    /// The one entry named `name`, for the pin test that asserts on its plan.
    ///
    /// This registry is the single source of every pinned SQL expression in
    /// the store module: the pin tests plan what it holds, and
    /// [`dump_pinned_plans_for_store`] replays the same statements against a
    /// real repository store. A second copy of the SQL in a test would let the
    /// two drift, which is what this lookup exists to prevent.
    pub fn pinned(name: &str) -> PinnedQuery {
        let mut queries = pinned_queries();
        let Some(index) = queries.iter().position(|query| query.name == name) else {
            let names = queries
                .iter()
                .map(|query| query.name.as_str())
                .collect::<Vec<_>>();
            panic!("no pinned query named {name}; the registry holds {names:?}");
        };
        queries.swap_remove(index)
    }

    /// The plan SQLite chooses for one pinned query, as its detail column.
    pub fn explain_pin(conn: &Connection, query: &PinnedQuery) -> Vec<String> {
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(conn);
        crate::analyzer::store::rust_crates::prepare_pin_context(conn).expect("crate SQL context");
        conn.execute_batch(
            super::super::rust_unit_summaries::RUST_IMPORT_GRAPH_MEMBER_SELECTION_SQL,
        )
        .expect("Rust import graph member selection view");
        plan_rows(conn, query)
            .unwrap_or_else(|error| panic!("planning pinned query {}: {error}", query.name))
    }

    pub(in crate::analyzer::store) fn prepare_staged_writer_replay(
        conn: &Connection,
    ) -> Result<super::super::rust_unit_summaries::staged::PlannerPinStage<'_>> {
        use super::super::rust_unit_summaries as summaries;

        conn.execute_batch(summaries::STAGE_SCHEMA_SQL)?;
        summaries::staged::PlannerPinStage::prepare(conn)
    }

    /// The temp tables and temp views the pinned queries read.
    ///
    /// Several pinned statements join a session-scoped temp table that the
    /// production call sites populate before they run. Without these the SQL
    /// does not even prepare, so the dump would report a preparation error
    /// instead of a plan.
    pub fn prepare_pin_context(conn: &Connection) {
        conn.execute_batch(super::super::REQUESTED_PARSED_BLOBS_DDL)
            .expect("requested parsed blobs");
        conn.execute_batch(super::super::REQUESTED_ANALYSIS_PROJECTIONS_DDL)
            .expect("requested projections");
        conn.execute_batch(
            super::super::resolution_selection::SELECTED_RESOLUTION_INPUT_SCHEMA_SQL,
        )
        .expect("selection input schema for C# extent plans");
        conn.execute_batch(super::super::csharp_compilation::extent::OVERLAY_SCHEMA)
            .expect("C# extent overlay schema");
        conn.execute_batch(super::super::python_unit_summaries::STAGING)
            .expect("Python environment staging tables");
        conn.execute_batch(super::super::rust_unit_summaries::STAGE_SCHEMA_SQL)
            .expect("Rust unit summary staging tables");
        super::super::ensure_revisioned_workspace_views(conn)
            .expect("revisioned workspace query views");
        conn.execute_batch(super::super::resolution_operation::REVERSE_CANDIDATE_KEYS_DDL)
            .expect("reverse candidate request keys");
        super::super::ensure_declaration_candidate_requests_table(conn)
            .expect("identifier candidate request table");
        crate::analyzer::store::resolution_lexical::register_resolution_identity_functions(conn)
            .expect("resolution identity SQL functions");
        crate::analyzer::store::go_unit_summaries::register_go_summary_sql_functions(conn)
            .expect("Go summary SQL functions");
        crate::analyzer::store::rust_crates::prepare_pin_context(conn).expect("crate SQL context");
        conn.execute_batch(super::super::rust_unit_summaries::STAGE_UNITS_SCHEMA_SQL)
            .expect("staged unit roster table");
        super::super::rust_unit_summaries::declared_inputs::prepare(conn)
            .expect("staged Rust walk inputs");
        super::super::rust_feature_projections::prepare(conn)
            .expect("staged discovery feature tables");
        conn.execute_batch(super::super::unit_summaries::STAGING_SCHEMA_SQL)
            .expect("unit summary staging tables");
        // The authority reader is normally planned against the selected
        // operation's connection, where this temp table is already installed.
        // Keep the registry self-contained for ephemeral planner-pin stores,
        // preserving the production mount table's WITHOUT ROWID key layout.
        conn.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS unit_summary_order(ordinal INTEGER PRIMARY KEY, unit_id INTEGER NOT NULL UNIQUE, unit_key BLOB UNIQUE, publication_available INTEGER NOT NULL DEFAULT 1 CHECK(publication_available IN (0, 1)), published_summary_id INTEGER, publication_epoch INTEGER NOT NULL DEFAULT 0) STRICT;
             CREATE TEMP TABLE IF NOT EXISTS selected_resolution_overlay_masks(storage_language TEXT NOT NULL, persisted_relative_path TEXT NOT NULL, intent TEXT NOT NULL DEFAULT 'replacement', masked_file_version_id INTEGER, masked_blob_oid TEXT, masked_projection_digest BLOB, expected_transient_replacement_count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(storage_language,persisted_relative_path)) WITHOUT ROWID;
             CREATE TEMP TABLE IF NOT EXISTS selected_resolution_mounts(
                mount_ordinal INTEGER PRIMARY KEY,
                file_version_id INTEGER UNIQUE,
                blob_id INTEGER,
                workspace_id TEXT,
                generation INTEGER,
                revision INTEGER,
                blob_oid TEXT,
                storage_language TEXT,
                semantic_language TEXT,
                producer_epoch TEXT,
                interior_digest BLOB,
                persisted_relative_path TEXT,
                UNIQUE(storage_language, persisted_relative_path)
             ) WITHOUT ROWID, STRICT;
             CREATE INDEX IF NOT EXISTS temp.selected_resolution_mounts_blob_ordinal
               ON selected_resolution_mounts(blob_id, mount_ordinal);
             CREATE TEMP TABLE IF NOT EXISTS selected_resolution_scope_mounts(
               mount_ordinal INTEGER NOT NULL PRIMARY KEY CHECK(mount_ordinal >= 0)
             ) WITHOUT ROWID, STRICT;",
        )
        .expect("selected resolution mount pin table");
        conn.execute_batch(
            crate::analyzer::store::resolution_operation::go_context::GO_TRANSIENT_PLACEMENTS_SQL,
        )
        .expect("selected Go transient placement pin view");
        super::super::surface_relations::create_surface_views(
            conn,
            super::super::surface_relations::PYTHON_RELATIONS,
        )
        .expect("Python summary surface pin views");
        super::super::surface_relations::create_surface_views(
            conn,
            super::super::surface_relations::RUST_RELATIONS,
        )
        .expect("Rust surface pin views");
        super::super::go_unit_summaries::install_go_summary_surface_views(conn)
            .expect("Go summary surface pin views");
        super::super::go_unit_summaries::install_go_summary_sources(conn)
            .expect("Go summary revision pin view");
        conn.execute_batch(crate::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_SCHEMA_SQL)
            .expect("selected Rust module placement pin table");
        conn.execute_batch(crate::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL)
            .expect("selected Rust module placement pin rows");
        conn.execute_batch(crate::analyzer::store::resolution_operation::rust_reverse_rows::GAP_CANDIDATE_SITES_SCHEMA_SQL)
            .expect("selected Rust reverse gap site pin table");
        conn.execute_batch(crate::analyzer::store::resolution_stage::schema_sql())
            .expect("selected resolution stage pin tables");
        sync_active_blob_oids(conn, &[]).expect("active blob temp table");
        sync_reverse_reference_lookup_keys(
            conn,
            &["Target".to_string()].into_iter().collect(),
            &["pkg".to_string()].into_iter().collect(),
            &["Target".to_string()].into_iter().collect(),
        )
        .expect("reverse lookup temp tables");
        conn.execute_batch(
            super::super::rust_unit_summaries::RUST_IMPORT_GRAPH_MEMBER_SELECTION_SQL,
        )
        .expect("Rust import graph member selection view");
        conn.execute_batch(super::super::rust_unit_summaries::STAGE_SCHEMA_SQL)
            .expect("Rust summary staging tables");
        conn.execute_batch(super::super::unit_summaries::STAGING_SCHEMA_SQL)
            .expect("shared summary staging tables");
    }

    /// The typed-fact statements that take one blob and one key array, with the
    /// name each is pinned and planned under (milestone 6 port block 4, lane TF).
    ///
    /// The table is the one place the list lives: `pinned_queries` registers it
    /// and the plan pin below walks the same list, so a statement cannot be added
    /// to the reader and left unplanned.
    pub(super) const TYPED_FACT_PINS: &[(&str, &str)] = &[
        (
            "resolution_rust_reason_owners",
            crate::analyzer::store::resolution_operation::rust_crate_access::REASON_OWNERS_SQL,
        ),
        (
            "resolution_type_frontiers_by_slot",
            crate::analyzer::store::resolution_prepare::typed_rows::TYPE_FRONTIERS_BY_SLOT_SQL,
        ),
        (
            "resolution_type_frontiers_by_reference",
            crate::analyzer::store::resolution_prepare::typed_rows::TYPE_FRONTIERS_BY_REFERENCE_SQL,
        ),
        (
            "resolution_type_transfers_by_source",
            crate::analyzer::store::resolution_prepare::typed_rows::TYPE_TRANSFERS_BY_SOURCE_SQL,
        ),
        (
            "resolution_type_transfers_by_target",
            crate::analyzer::store::resolution_prepare::typed_rows::TYPE_TRANSFERS_BY_TARGET_SQL,
        ),
        (
            "resolution_intrinsic_seeds_by_slot",
            crate::analyzer::store::resolution_prepare::typed_rows::INTRINSIC_SEEDS_BY_SLOT_SQL,
        ),
        (
            "resolution_intrinsic_seeds_by_identity",
            crate::analyzer::store::resolution_prepare::typed_rows::INTRINSIC_SEEDS_BY_IDENTITY_SQL,
        ),
        (
            "resolution_binding_projections_by_reference",
            crate::analyzer::store::resolution_prepare::typed_rows::BINDING_PROJECTIONS_BY_REFERENCE_SQL,
        ),
        (
            "resolution_binding_projections_by_output",
            crate::analyzer::store::resolution_prepare::typed_rows::BINDING_PROJECTIONS_BY_OUTPUT_SQL,
        ),
        (
            "resolution_qualified_routes_by_reference",
            crate::analyzer::store::resolution_prepare::typed_rows::QUALIFIED_ROUTES_BY_REFERENCE_SQL,
        ),
        (
            "resolution_qualified_routes_by_qualifier_slot",
            crate::analyzer::store::resolution_prepare::typed_rows::QUALIFIED_ROUTES_BY_QUALIFIER_SLOT_SQL,
        ),
        (
            "resolution_qualified_routes_by_lookup",
            crate::analyzer::store::resolution_prepare::typed_rows::QUALIFIED_ROUTES_BY_LOOKUP_SQL,
        ),
        (
            "resolution_qualified_routes_by_gap_reason",
            crate::analyzer::store::resolution_prepare::typed_rows::QUALIFIED_ROUTES_BY_GAP_REASON_SQL,
        ),
        (
            "resolution_declaration_types_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::DECLARATION_TYPES_BY_DEFINITION_SQL,
        ),
        (
            "resolution_declaration_types_by_slot",
            crate::analyzer::store::resolution_prepare::typed_rows::DECLARATION_TYPES_BY_SLOT_SQL,
        ),
        (
            "resolution_declaration_visibilities_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::DECLARATION_VISIBILITIES_BY_DEFINITION_SQL,
        ),
        (
            "resolution_member_scopes_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::MEMBER_SCOPES_BY_DEFINITION_SQL,
        ),
        (
            "resolution_member_scopes_by_head",
            crate::analyzer::store::resolution_prepare::typed_rows::MEMBER_SCOPES_BY_HEAD_SQL,
        ),
        (
            "resolution_jvm_aliases_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::JVM_ALIASES_BY_DEFINITION_SQL,
        ),
        (
            "resolution_member_owners_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::MEMBER_OWNERS_BY_DEFINITION_SQL,
        ),
        (
            "resolution_member_owners_by_owner",
            crate::analyzer::store::resolution_prepare::typed_rows::MEMBER_OWNERS_BY_OWNER_SQL,
        ),
        (
            "resolution_deferred_member_owners_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::DEFERRED_MEMBER_OWNERS_BY_DEFINITION_SQL,
        ),
        (
            "resolution_deferred_member_owners_by_lookup",
            crate::analyzer::store::resolution_prepare::typed_rows::DEFERRED_MEMBER_OWNERS_BY_LOOKUP_SQL,
        ),
        (
            "resolution_construction_requirements_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::CONSTRUCTION_REQUIREMENTS_BY_DEFINITION_SQL,
        ),
        (
            "resolution_supertypes_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::SUPERTYPES_BY_DEFINITION_SQL,
        ),
        (
            "resolution_supertypes_by_reference",
            crate::analyzer::store::resolution_prepare::typed_rows::SUPERTYPES_BY_REFERENCE_SQL,
        ),
        (
            "resolution_supertypes_by_frontier",
            crate::analyzer::store::resolution_prepare::typed_rows::SUPERTYPES_BY_FRONTIER_SQL,
        ),
        (
            "resolution_definition_property_gaps_by_reason",
            crate::analyzer::store::resolution_prepare::typed_rows::DEFINITION_PROPERTY_GAPS_BY_REASON_SQL,
        ),
        (
            "resolution_definition_property_gaps_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::DEFINITION_PROPERTY_GAPS_BY_DEFINITION_SQL,
        ),
        (
            "resolution_call_obligations_by_callee",
            crate::analyzer::store::resolution_prepare::typed_rows::CALL_OBLIGATIONS_BY_CALLEE_SQL,
        ),
        (
            "resolution_call_obligations_by_reason",
            crate::analyzer::store::resolution_prepare::typed_rows::CALL_OBLIGATIONS_BY_REASON_SQL,
        ),
        (
            "resolution_callable_signatures_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::CALLABLE_SIGNATURES_BY_DEFINITION_SQL,
        ),
    ];

    /// Scalar ownership and payload seeks bind the blob followed by exact
    /// integer keys. Provenance uses reason, source site and property kind;
    /// the other seeks use one rule, call, node or parameter definition key.
    pub(super) const TYPED_OWNER_PINS: &[(&str, &str, &[i64])] = &[
        (
            "resolution_type_transfer_owner_by_rule",
            crate::analyzer::store::resolution_prepare::typed_rows::TYPE_TRANSFER_OWNER_BY_RULE_SQL,
            &[1, 0],
        ),
        (
            "resolution_call_obligation_owner_by_call",
            crate::analyzer::store::resolution_prepare::typed_rows::CALL_OBLIGATION_OWNER_BY_CALL_SQL,
            &[1, 0],
        ),
        (
            "resolution_property_gap_owner_by_provenance",
            crate::analyzer::store::resolution_prepare::typed_rows::PROPERTY_GAP_OWNER_BY_PROVENANCE_SQL,
            &[1, 777777, 77, 3], // blob, reason, source site, property kind
        ),
        (
            "resolution_node_catalog_payload_by_key",
            crate::analyzer::store::resolution::NODE_CATALOG_PAYLOAD_BY_KEY_SQL,
            &[1, 0],
        ),
        (
            "resolution_callable_parameter_owner_by_definition",
            crate::analyzer::store::resolution_prepare::typed_rows::CALLABLE_PARAMETER_OWNER_BY_DEFINITION_SQL,
            &[1, 0],
        ),
    ];

    #[cfg(test)]
    fn rust_macro_source_row_pins() -> [PinnedQuery; 3] {
        use crate::analyzer::store::rust_macro_source_sql::{
            RUST_MACRO_INPUT_EXISTS_SQL, RUST_MACRO_INVOCATION_INPUT_SQL,
            RUST_MACRO_INVOCATION_TOKENS_SQL,
        };

        [
            pin(
                "rust_macro_input_exists",
                RUST_MACRO_INPUT_EXISTS_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_macro_invocation_input",
                RUST_MACRO_INVOCATION_INPUT_SQL,
                vec![integer(1), integer(16)],
            ),
            pin(
                "rust_macro_invocation_tokens",
                RUST_MACRO_INVOCATION_TOKENS_SQL,
                vec![integer(1), integer(2)],
            ),
        ]
    }

    /// Every EXPLAIN QUERY PLAN pin this crate's store module owns, as data.
    ///
    /// This is where each of those statements is written, once. The pin tests
    /// in `store/mod.rs` fetch their subject from here with [`pinned`], and the
    /// two operator dumps below replay the whole list against a real
    /// repository store and against the captured statistics. Before this
    /// registry existed the dump carried its own copy of every statement and
    /// could drift from the test that asserts on it.
    /// Catalog pins run on the active-set TEMP views, not an analyzer store.
    /// The language-wide absence inventory is a broad stream, not a selective
    /// question; its plan can legitimately scan the complete selected realm.
    pub fn semantic_catalog_pins() -> Vec<(PinnedQuery, &'static str)> {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements as q;
        vec![
            (
                pin(
                    "jvm_catalog_projection_types_durable",
                    super::super::jvm_inventory::CATALOG_TYPES,
                    vec![text("durable"), integer(1)],
                ),
                "catalog_declaration_types_shard",
            ),
            (
                pin(
                    "jvm_catalog_projection_types_session",
                    super::super::jvm_inventory::CATALOG_TYPES,
                    vec![text("session"), integer(1)],
                ),
                "catalog_declaration_types_shard",
            ),
            (
                pin(
                    "jvm_catalog_projection_members_durable",
                    super::super::jvm_inventory::CATALOG_MEMBERS,
                    vec![text("durable"), integer(1)],
                ),
                "catalog_declaration_members_shard",
            ),
            (
                pin(
                    "jvm_catalog_projection_members_session",
                    super::super::jvm_inventory::CATALOG_MEMBERS,
                    vec![text("session"), integer(1)],
                ),
                "catalog_declaration_members_shard",
            ),
            (
                pin(
                    "semantic_source_type_paths",
                    q::SOURCE_TYPES_TOUCHING_PATH,
                    vec![
                        text(r#"["src/source17.rs","src"]"#),
                        text("src/source17.rs/"),
                        text("src/source17.rs0"),
                    ],
                ),
                "catalog_declaration_types_path",
            ),
            (
                pin(
                    "semantic_source_member_paths",
                    q::SOURCE_MEMBERS_TOUCHING_PATH,
                    vec![
                        text(r#"["src/source17.rs","src"]"#),
                        text("src/source17.rs/"),
                        text("src/source17.rs0"),
                    ],
                ),
                "catalog_declaration_members_path",
            ),
            (
                pin(
                    "semantic_search_owner_qualifications",
                    q::SEARCH_OWNER_QUALIFICATIONS,
                    vec![text(r#"["Owner17"]"#)],
                ),
                "catalog_declaration_types_id",
            ),
            (
                pin(
                    "semantic_search_types_by_ids",
                    q::TYPES_BY_IDS,
                    vec![text(r#"["Owner17"]"#)],
                ),
                "catalog_declaration_types_id",
            ),
            (
                pin(
                    "semantic_search_members_by_ids",
                    q::MEMBERS_BY_IDS,
                    vec![text(r#"["Member17"]"#)],
                ),
                "catalog_declaration_members_id",
            ),
            (
                pin(
                    "semantic_search_candidates",
                    q::SEARCH_ORDERED_CANDIDATES,
                    vec![
                        text(r#"[{"language":"rust","id":"Owner17","name":"qualified.Owner17"}]"#),
                        text(
                            r#"[{"source_db":"durable","shard_key":1,"digest":"pack"},{"source_db":"session","shard_key":1,"digest":"pack"}]"#,
                        ),
                    ],
                ),
                "AUTOMATIC COVERING INDEX",
            ),
            (
                pin(
                    "semantic_payload_family_presence",
                    q::PAYLOAD_FAMILY_PRESENCE,
                    vec![text("durable"), integer(1), text("callable_values")],
                ),
                "sqlite_autoindex_catalog_semantic_payload_families_1",
            ),
            (
                pin(
                    "semantic_summary_absent_owners",
                    q::SUMMARY_ABSENT_OWNERS,
                    vec![text("rust"), text("name17"), integer(0)],
                ),
                "catalog_procedure_summaries_absence",
            ),
            (
                pin(
                    "semantic_lock_acquire_presence",
                    q::LOCK_ACQUIRE_PRESENCE,
                    vec![text("durable"), integer(1), text("rust")],
                ),
                "catalog_lock_acquire_members_shard_family",
            ),
            (
                pin(
                    "semantic_lock_acquire_families",
                    q::LOCK_ACQUIRE_FAMILIES,
                    vec![
                        text("durable"),
                        integer(1),
                        text("rust"),
                        text("lock"),
                        integer(1),
                    ],
                ),
                "catalog_lock_acquire_members_shard_family",
            ),
            (
                pin(
                    "semantic_summary_member_candidates",
                    q::SUMMARY_MEMBER_CANDIDATES,
                    vec![text("rust"), text("name17"), integer(0)],
                ),
                "catalog_procedure_summaries_absence",
            ),
            (
                pin(
                    "semantic_summary_receiverless",
                    q::SUMMARY_RECEIVERLESS,
                    vec![text("rust"), text("Owner17"), text("name17")],
                ),
                "catalog_procedure_summaries_member",
            ),
            (
                pin(
                    "semantic_summary_shard_first",
                    q::SUMMARY_SHARD_FIRST,
                    vec![text("durable"), integer(1)],
                ),
                "catalog_procedure_summaries_record_id",
            ),
            (
                pin(
                    "semantic_summary_shard_sequence",
                    q::SUMMARY_SHARD_SEQUENCE,
                    vec![text("durable"), integer(1)],
                ),
                "catalog_procedure_summaries_record_id",
            ),
            (
                pin(
                    "semantic_group_owner_ids",
                    q::GROUP_OWNER_IDS,
                    vec![text("Type17"), text("rust"), text("type")],
                ),
                "catalog_declaration_names_lookup",
            ),
            (
                pin(
                    "semantic_group_member_ids",
                    q::MEMBER_IDS_BY_OWNERS,
                    vec![text("[\"Owner17\"]")],
                ),
                "catalog_declaration_members_owner_name",
            ),
            (
                pin(
                    "semantic_overlay_relations_from",
                    q::OVERLAY_RELATIONS_FROM,
                    vec![text(r#"["Type17","Type18"]"#)],
                ),
                "catalog_declaration_relations_from",
            ),
            (
                pin(
                    "semantic_overlay_relations_to",
                    q::OVERLAY_RELATIONS_TO,
                    vec![text(r#"["Base17","Base18"]"#)],
                ),
                "catalog_declaration_relations_to",
            ),
            (
                pin("semantic_names", q::TYPES_BY_NAME, vec![text("Type17")]),
                "catalog_declaration_names_lookup",
            ),
            (
                pin(
                    "semantic_type_root_present",
                    q::TYPE_ROOT_PRESENT,
                    vec![text("Type"), text("Type/"), text("Type.")],
                ),
                "catalog_declaration_names_lookup",
            ),
            (
                pin(
                    "semantic_type_root_present_all",
                    q::TYPE_ROOT_PRESENT_ALL,
                    vec![text("Type"), text("Type/"), text("Type.")],
                ),
                "catalog_declaration_names_lookup",
            ),
            (
                pin(
                    "semantic_member_owner_name",
                    q::MEMBERS_BY_OWNER_NAME,
                    vec![text("Owner17"), text("name17")],
                ),
                "catalog_declaration_members_owner_name",
            ),
            (
                pin(
                    "semantic_member_qualified",
                    q::MEMBERS_QUALIFIED,
                    vec![text("Type17"), text("name17")],
                ),
                "catalog_declaration_names_lookup",
            ),
            (
                pin(
                    "semantic_member_alias_qualified",
                    q::MEMBERS_ALIAS_QUALIFIED,
                    vec![text("Type17"), text("alias17")],
                ),
                "catalog_declaration_names_lookup",
            ),
            (
                pin(
                    "semantic_member_name_language",
                    q::MEMBERS_BY_NAME_LANGUAGE,
                    vec![text("name17"), text("rust")],
                ),
                "catalog_declaration_members_name",
            ),
            (
                pin(
                    "semantic_relations_from",
                    q::RELATIONS_FROM,
                    vec![text("Type17")],
                ),
                "catalog_declaration_relations_from",
            ),
            (
                pin(
                    "semantic_relations_to",
                    q::RELATIONS_TO,
                    vec![text("Base17")],
                ),
                "catalog_declaration_relations_to",
            ),
            (
                pin(
                    "semantic_summary_target",
                    q::SUMMARY_TARGET,
                    vec![
                        text("rust"),
                        text("path17"),
                        text("symbol17"),
                        integer(0),
                        integer(0),
                    ],
                ),
                "catalog_procedure_summaries_target",
            ),
            (
                pin(
                    "semantic_summary_path",
                    q::SUMMARY_PATH,
                    vec![text("rust"), text("path17")],
                ),
                "catalog_procedure_summaries_target",
            ),
            (
                pin(
                    "semantic_summary_target_family",
                    q::SUMMARY_TARGET_FAMILY,
                    vec![text("rust"), text("path17"), text("symbol17"), integer(0)],
                ),
                "catalog_procedure_summaries_target",
            ),
            (
                pin(
                    "semantic_summary_member",
                    q::SUMMARY_MEMBER,
                    vec![
                        text("rust"),
                        text("[\"Owner17\"]"),
                        text("name17"),
                        integer(0),
                    ],
                ),
                "catalog_procedure_summaries_member",
            ),
            (
                pin(
                    "semantic_summary_applicable",
                    q::SUMMARY_APPLICABLE,
                    vec![
                        text("rust"),
                        text("[\"Owner17\"]"),
                        text("name17"),
                        integer(0),
                        integer(0),
                    ],
                ),
                "catalog_procedure_summaries_member",
            ),
            (
                pin(
                    "semantic_summary_id",
                    q::SUMMARY_BY_ID,
                    vec![text("durable"), integer(1), text("sum17")],
                ),
                "catalog_procedure_summaries_record_id",
            ),
        ]
    }

    pub fn pinned_queries() -> Vec<PinnedQuery> {
        let mut queries = vec![
            pin(
                "resolution_reference_range",
                super::super::resolution_prepare::authority_rows::SEMANTIC_SITES_2_SQL,
                vec![integer(1), integer(1), integer(2), integer(0), integer(31)],
            ),
            pin(
                "resolution_convention_reference_range",
                super::super::resolution_prepare::authority_rows::CONVENTION_SITES_SQL,
                vec![integer(1), integer(1), integer(2), integer(0), integer(31)],
            ),
            pin(
                "point_expression_value_slot",
                super::super::resolution_operation::go_receiver_anchor::POINT_EXPRESSION_VALUE_SLOT_AT,
                vec![integer(1), integer(1), integer(2), text("java"), integer(31)],
            ),
            pin(
                "point_call_argument_slot",
                super::super::resolution_operation::go_receiver_anchor::POINT_CALL_ARGUMENT_SLOT_AT,
                vec![integer(1), integer(1), integer(2), text("java"), integer(0), integer(31)],
            ),
            pin(
                "jvm_native_source_membership",
                super::super::jvm_package_context::JVM_NATIVE_SOURCE_MEMBERSHIP_SQL,
                vec![
                    integer(1),
                    integer(1),
                    text("module3/src/main/"),
                    text("module3/src/main0"),
                ],
            ),
        ];
        queries.push(pin(
            "rust_surface_blob_oid",
            super::super::surface_relations::RUST_SURFACE_BLOB_OID_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "rust_blob_exists",
            super::super::writer::RUST_BLOB_EXISTS_SQL,
            vec![text(OID)],
        ));
        queries.push(pin(
            "rust_blob_carried_consumers",
            super::super::writer::RUST_BLOB_HAS_CARRIED_CONSUMERS_SQL,
            vec![text(OID)],
        ));
        queries.push(pin(
            "rust_blob_mounted_workspaces",
            super::super::writer::RUST_BLOB_WORKSPACES_SQL,
            vec![text(OID)],
        ));
        queries.push(pin(
            "jvm_name_keyed_gaps",
            super::super::selected_read::queries::jvm::JVM_NAME_KEYED_GAP_SQL,
            vec![text("[[\"java\",7,[34]]]"), text("[0,1,34]")],
        ));
        queries.push(pin(
            "jvm_source_set",
            super::super::selected_read::queries::jvm::JVM_SOURCE_SET_SQL,
            vec![integer(1), integer(1), text("src/main/java/Probe.java")],
        ));
        queries.push(pin(
            "rust_closure_binder_contexts",
            super::super::resolution_operation::rust_closure_literals::BINDER_CONTEXTS_SQL,
            vec![text("[[0,1,1],[0,2,1]]"), integer(0)],
        ));
        queries.push(pin(
            "rust_active_placed_modules",
            super::super::resolution_operation::rust_crate_context::ACTIVE_PLACED_MODULES,
            vec![integer(13), text("[[1,null]]")],
        ));
        queries.push(pin(
            "native_demanded_site_identities",
            super::super::rust_inmem_solver::digest_and_spool::NATIVE_DEMANDED_SITE_IDENTITIES_SQL,
            vec![text("[[1,2]]")],
        ));
        queries.push(pin(
            "native_catalog_shared_ids",
            super::super::rust_inmem_solver::loader::NATIVE_CATALOG_SHARED_IDS_SQL,
            vec![text("[1]")],
        ));
        queries.push(pin(
            "native_constructor_exhaustiveness",
            super::super::rust_inmem_solver::loader::NATIVE_CONSTRUCTOR_EXHAUSTIVENESS_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "native_constructor_fields",
            super::super::rust_inmem_solver::loader::NATIVE_CONSTRUCTOR_FIELDS_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "native_constructor_facts",
            super::super::rust_inmem_solver::loader::NATIVE_CONSTRUCTOR_FACTS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_declaration_cfg",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_DECLARATION_CFG_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_module_names",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_MODULE_NAMES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_item_syntax",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_ITEM_SYNTAX_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_invocation_name",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_INVOCATION_NAME_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "native_macro_contexts",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_CONTEXTS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_gap_blob_identities",
            super::super::rust_inmem_solver::loader::NATIVE_GAP_BLOB_IDENTITIES_SQL,
            vec![text("{\"blob\":1}")],
        ));
        queries.push(pin(
            "native_witness_blob_identity",
            super::super::rust_inmem_solver::input::NATIVE_WITNESS_BLOB_IDENTITY_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_impl_declarations",
            super::super::rust_inmem_solver::loader::NATIVE_IMPL_DECLARATIONS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_impl_sources",
            super::super::rust_inmem_solver::loader::NATIVE_IMPL_SOURCES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_blocked_contexts",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_BLOCKED_CONTEXTS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_include_edges",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_INCLUDE_EDGES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_context_items",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_CONTEXT_ITEMS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_gap_reasons",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_GAP_REASONS_SQL,
            vec![text("[1]"), integer(1)],
        ));
        queries.push(pin(
            "native_macro_expansions",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_MACRO_EXPANSIONS_SQL,
            vec![text("[1]")],
        ));
        queries.push(pin(
            "native_loader_module_resolution_scope",
            super::super::rust_inmem_solver::loader::NATIVE_MODULE_RESOLUTION_SCOPE_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "native_loader_declaration_export_sites",
            super::super::rust_inmem_solver::loader::NATIVE_DECLARATION_EXPORT_SITES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_loader_additional_definition_namespaces",
            super::super::rust_inmem_solver::loader::NATIVE_ADDITIONAL_DEFINITION_NAMESPACES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_unlowered_declarations",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_UNLOWERED_DECLARATIONS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_macro_unlowered_bridges",
            super::super::rust_inmem_solver::macro_inputs::NATIVE_UNLOWERED_BRIDGES_SQL,
            vec![text("[1]")],
        ));
        queries.push(pin(
            "native_loader_member_extent",
            super::super::rust_inmem_solver::loader::NATIVE_MEMBER_EXTENT_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "native_loader_module_scopes",
            super::super::rust_inmem_solver::loader::NATIVE_MODULE_SCOPES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_loader_impl_segments",
            super::super::rust_inmem_solver::loader::NATIVE_IMPL_SEGMENTS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_loader_unbridged_enum_variants",
            super::super::rust_inmem_solver::loader::NATIVE_UNBRIDGED_ENUM_VARIANTS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_loader_module_inventory",
            super::super::rust_inmem_solver::loader::NATIVE_MODULE_INVENTORY_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "native_loader_shared_identity",
            super::super::rust_inmem_solver::loader::NATIVE_SHARED_IDENTITY_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_loader_extern_alias_imports",
            super::super::rust_inmem_solver::loader::NATIVE_EXTERN_ALIAS_IMPORTS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_loader_member_imports",
            super::super::rust_inmem_solver::loader::NATIVE_MEMBER_IMPORTS_SQL,
            vec![integer(1), integer(0), integer(1024)],
        ));
        queries.push(pin(
            "native_loader_import_module_first_segment",
            super::super::rust_inmem_solver::loader::NATIVE_IMPORT_MODULE_FIRST_SEGMENT_SQL,
            vec![integer(1), integer(1)],
        ));
        {
            use super::super::rust_crates::derivation::foreign_capture::{
                Reader, direct_capture_sql,
            };
            for (name, reader, kind, path, namespace, item) in [
                (
                    "native_foreign_authority_alternatives",
                    Reader::AuthorityAlternatives,
                    "name",
                    "crate",
                    "type",
                    "Item1",
                ),
                (
                    "native_foreign_authority_blockers",
                    Reader::AuthorityBlockers,
                    "module",
                    "crate",
                    "",
                    "",
                ),
                (
                    "native_foreign_crate_name",
                    Reader::CrateName,
                    "unit",
                    "",
                    "",
                    "",
                ),
                (
                    "native_foreign_bindings",
                    Reader::BindingForeign,
                    "module",
                    "crate",
                    "",
                    "",
                ),
                (
                    "native_foreign_surface_bindings",
                    Reader::SurfaceBindings,
                    "module",
                    "crate",
                    "",
                    "",
                ),
                (
                    "native_foreign_surface_inventories",
                    Reader::SurfaceInventories,
                    "module",
                    "crate",
                    "",
                    "",
                ),
                (
                    "native_foreign_binding_macro",
                    Reader::BindingMacro,
                    "module",
                    "crate",
                    "",
                    "",
                ),
                (
                    "native_foreign_binding_root",
                    Reader::BindingRoot,
                    "module",
                    "crate",
                    "",
                    "",
                ),
                (
                    "native_foreign_unproven",
                    Reader::Unproven,
                    "rankless",
                    "crate",
                    "type",
                    "Item1",
                ),
                (
                    "native_foreign_surface_aliases",
                    Reader::SurfaceAliases,
                    "module",
                    "crate",
                    "",
                    "",
                ),
                (
                    "native_foreign_surface_lookup_aliases",
                    Reader::SurfaceLookupAliases,
                    "name",
                    "crate",
                    "type",
                    "Item1",
                ),
                (
                    "native_foreign_open",
                    Reader::BindingOpen,
                    "module",
                    "crate",
                    "",
                    "",
                ),
                (
                    "native_foreign_explicit_names",
                    Reader::ExplicitNames,
                    "name",
                    "crate",
                    "type",
                    "Item1",
                ),
                (
                    "native_foreign_conflict",
                    Reader::ForeignConflict,
                    "subject",
                    "crate",
                    "type",
                    "",
                ),
                (
                    "native_foreign_uncertain",
                    Reader::Uncertain,
                    "subject",
                    "crate",
                    "type",
                    "",
                ),
                (
                    "native_foreign_ambiguity",
                    Reader::Ambiguity,
                    "subject",
                    "crate",
                    "type",
                    "",
                ),
                (
                    "native_foreign_pending",
                    Reader::Pending,
                    "module",
                    "crate",
                    "",
                    "",
                ),
                (
                    "native_foreign_gap_names",
                    Reader::GapNames,
                    "subject",
                    "crate",
                    "type",
                    "",
                ),
                (
                    "native_foreign_impl_declaration_groups",
                    Reader::ImplDeclarationGroups,
                    "name",
                    "crate",
                    "type",
                    "Item1",
                ),
                (
                    "native_foreign_containers",
                    Reader::Containers,
                    "unit",
                    "",
                    "",
                    "",
                ),
                (
                    "native_foreign_reexport_steps",
                    Reader::ReexportSteps,
                    "unit",
                    "",
                    "",
                    "",
                ),
                (
                    "native_foreign_glob_steps",
                    Reader::GlobSteps,
                    "unit",
                    "",
                    "",
                    "",
                ),
                (
                    "native_foreign_canonical_declarations",
                    Reader::CanonicalDeclarations,
                    "name",
                    "crate",
                    "type",
                    "Item1",
                ),
                (
                    "native_foreign_macro_use",
                    Reader::MacroUse,
                    "unit",
                    "",
                    "",
                    "",
                ),
                (
                    "native_foreign_surface_lookup",
                    Reader::SurfaceLookup,
                    "name",
                    "crate",
                    "type",
                    "Item1",
                ),
                (
                    "native_foreign_surface_globs",
                    Reader::SurfaceGlobs,
                    "module",
                    "crate",
                    "",
                    "",
                ),
            ] {
                let unit = "00".repeat(32);
                let keys = if reader == Reader::ImplDeclarationGroups {
                    serde_json::json!([[unit, path, item]]).to_string()
                } else {
                    serde_json::json!([[unit, kind, path, namespace, item]]).to_string()
                };
                let selected = serde_json::json!([["00".repeat(32), 1]]).to_string();
                queries.push(pin(
                    name,
                    direct_capture_sql(reader),
                    vec![
                        text(&keys),
                        text(
                            super::super::rust_crates::derivation::shared_capture_surface()
                                .as_str(),
                        ),
                        text(&selected),
                    ],
                ));
            }
        }
        queries.push(pin(
            "native_loader_source_declarations",
            super::super::rust_inmem_solver::loader::NATIVE_SOURCE_DECLARATIONS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_loader_enum_containers",
            super::super::rust_inmem_solver::loader::NATIVE_ENUM_CONTAINERS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_loader_enum_scope_census",
            super::super::rust_inmem_solver::loader::NATIVE_ENUM_SCOPE_CENSUS_SQL,
            vec![
                integer(1),
                integer(1),
                Value::Blob(super::super::surface_relations::surface_list_digest("rust").to_vec()),
            ],
        ));
        queries.push(pin(
            "native_loader_bridged_enum_variants",
            super::super::rust_inmem_solver::loader::NATIVE_BRIDGED_ENUM_VARIANTS_SQL,
            vec![integer(1)],
        ));
        for (name, sql) in super::super::rust_inmem_solver::loader::planner_main_blob_inputs() {
            queries.push(pin(
                format!("native_main_blob_{}", name.trim_start_matches("main.")),
                sql,
                vec![integer(1)],
            ));
        }
        {
            let key = "00".repeat(32);
            let selected = serde_json::json!([[key, 1]]).to_string();
            let params = vec![
                text(&selected),
                text(&"0".repeat(64)),
                integer(0),
                integer(127),
                Value::Blob(
                    super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                        .to_vec(),
                ),
            ];
            queries.push(pin(
                "native_publication_check",
                super::super::rust_crates::derivation::CHECK_SELECTED_PUBLICATIONS_SQL,
                params.clone(),
            ));
            queries.push(pin(
                "native_publication_selections",
                super::super::rust_crates::derivation::PUBLISHED_SELECTIONS_SQL,
                params,
            ));
        }
        queries.push(pin(
            "native_publication_content_witness",
            concat!(
                "SELECT ",
                super::super::rust_unit_summaries::selected_content_publication_sql!("?1", "?2")
            ),
            vec![integer(1), Value::Blob(vec![0; 32])],
        ));
        queries.push(pin(
            "native_publication_unchanged_consumed_provider",
            super::super::rust_crates::SQL_RUST_UNCHANGED_CONSUMED_PROVIDER,
            vec![
                integer(2),
                Value::Blob(vec![0; 32]),
                integer(2),
                Value::Blob(vec![1; 32]),
            ],
        ));
        {
            let workspace = "0".repeat(64);
            let unit = "00".repeat(32);
            let carried = serde_json::json!([[unit, 1, 1]]).to_string();
            let selected = serde_json::json!(["00".repeat(32)]).to_string();
            queries.push(pin(
                "native_publication_selected_identities",
                super::super::rust_crates::derivation::SELECTED_SUMMARY_IDENTITIES_SQL,
                vec![
                    text(&workspace),
                    integer(0),
                    integer(127),
                    Value::Blob(
                        super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                            .to_vec(),
                    ),
                    text(&carried),
                ],
            ));
            queries.push(pin(
                "native_publication_crosswalk",
                super::super::rust_crates::derivation::NATIVE_CROSSWALK_SQL,
                vec![text(&workspace), integer(0), integer(127), text(&selected)],
            ));
        }
        queries.push(pin(
            "go_unit_stage_test_edges",
            super::super::go_unit_summaries::STAGE_TEST_EDGES_SQL,
            vec![],
        ));
        queries.push(pin(
            "go_unit_tested_package",
            super::super::go_unit_summaries::TESTED_PACKAGE_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "rust_head_summary_repair",
            super::super::resolution_publication::rust_head_needs_summaries_sql(),
            vec![text(&"a".repeat(64)), integer(0), integer(1)],
        ));
        queries.push(pin(
            "rust_replaced_blob_head_attempts",
            super::super::source_publication::INVALIDATE_RUST_HEAD_ATTEMPTS_SQL,
            vec![text("[\"1111111111111111111111111111111111111111\"]")],
        ));
        queries.push(pin(
            "rust_withdrawn_summary_head_attempts",
            super::super::unit_summaries::INVALIDATE_WITHDRAWN_RUST_HEADS_SQL,
            vec![
                text("1111111111111111111111111111111111111111"),
                Value::Blob(Vec::new()),
            ],
        ));
        queries.push(pin(
            "rust_unread_macro_provenance",
            super::super::source_facts::rust::RUST_UNREAD_MACRO_PROVENANCE_SQL,
            vec![integer(1), text("[0,1]")],
        ));
        queries.push(pin(
            "semantic_identities_by_digest",
            super::super::resolution_prepare::authority_rows::SEMANTICS_FOR_IDENTITIES_SQL,
            vec![
                integer(1),
                text(&format!(
                    r#"["{}","{}","{}"]"#,
                    "00".repeat(32),
                    "01".repeat(32),
                    "02".repeat(32)
                )),
            ],
        ));
        queries.push(pin(
            "d2_missing_source",
            super::super::MISSING_SOURCE_PUBLICATION_SQL,
            vec![integer(1), Value::Null],
        ));
        queries.push(pin(
            "d2_required_source_projections",
            super::super::REQUIRED_EXISTING_SOURCE_PROJECTIONS_SQL,
            vec![integer(1), Value::Null],
        ));
        queries.push(pin(
            "d2_missing_resolution",
            super::super::MISSING_RESOLUTION_PUBLICATION_SQL,
            vec![text("epoch"), text("java"), integer(1), Value::Null],
        ));
        queries.push(pin(
            "d2_missing_projection_resolution",
            super::super::MISSING_EXISTING_PROJECTION_RESOLUTION_SQL,
            vec![text("epoch"), text("java"), integer(1), Value::Null],
        ));
        queries.push(pin(
            "d2_missing_admitted_resolution",
            super::super::MISSING_ADMITTED_RESOLUTION_PUBLICATION_SQL,
            vec![text("epoch"), text("java"), integer(1), Value::Null],
        ));
        queries.push(pin(
            "d2_missing_admitted_projection_resolution",
            super::super::MISSING_ADMITTED_PROJECTION_RESOLUTION_SQL,
            vec![text("epoch"), text("java"), integer(1), Value::Null],
        ));
        queries.push(pin(
            "d2_effective_resolution_payload",
            brokk_bifrost_core::cache_gc::EFFECTIVE_RESOLUTION_PAYLOAD_BYTES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "d2_retired_resolution_cost",
            super::super::derived_publication::RETIRED_RESOLUTION_COST_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "d2_payload_cost_by_id",
            super::super::persisted_blob_payload_cost_by_id_sql(),
            vec![integer(1)],
        ));
        queries.push(pin(
            "d2_current_source_format",
            super::super::CURRENT_SOURCE_FORMAT_SQL,
            vec![integer(1), integer(1), Value::Null],
        ));
        queries.push(pin(
            "d2_stored_blob_cost",
            super::super::stored_blob_cascade_costs_sql(1),
            vec![text(OID), text("java"), Value::Blob(vec![])],
        ));
        queries.push(pin(
            "d2_update_resolution_cost",
            super::super::derived_publication::UPDATE_RESOLUTION_PAYLOAD_COST_SQL,
            vec![integer(1), integer(1)],
        ));
        // The per-blob walk uses one JSON batch and the fingerprint read binds
        // each producer epoch. Keep their production SQL and binds in this registry.
        queries.push(pin(
            "rust_walk_surface_ordinals",
            super::super::rust_crates::walk_evidence::surface_ordinals_sql(),
            vec![text("[[1,[[7,3],[7,5]]]]"), digest(0)],
        ));
        queries.push(pin(
            "admitted_surface_fingerprint",
            super::super::surface_relations::admitted_surface_fingerprint_sql(),
            vec![
                integer(1),
                digest(0),
                text(super::super::resolution::resolution_bundle_epoch(
                    crate::analyzer::Language::Go,
                )),
                text(super::super::resolution::resolution_bundle_epoch(
                    crate::analyzer::Language::Python,
                )),
                text(super::super::resolution::resolution_bundle_epoch(
                    crate::analyzer::Language::Rust,
                )),
            ],
        ));
        // Short and full production chunks have different placeholder counts.
        // Preserve both shapes, with distinct OIDs and their real bindings.
        let route_key = brokk_bifrost_core::gitblob::BlobKey::unvaried(git2::Oid::zero(), "rust");
        for arity in [4, 400] {
            let route_oids = (0..arity).map(|i| format!("{i:040x}")).collect::<Vec<_>>();
            let (placeholders, params) = super::super::rust_fact_oid_query_parameters(
                &route_key,
                super::super::GenerationId::BOOTSTRAP,
                &route_oids,
            );
            for (name, sql) in ["scopes", "routes", "gates", "macros"]
                .into_iter()
                .zip(super::super::rust_module_route_fact_queries(&placeholders))
            {
                queries.push(pin(
                    format!("rust_route_{name}_{arity}"),
                    sql,
                    params.clone(),
                ));
            }
        }
        for (name, sql) in [
            (
                "js_ts_source_arena",
                super::super::source_facts::js_ts::JS_TS_ARENA_SQL,
            ),
            (
                "php_source_arena",
                super::super::source_facts::php::PHP_ARENA_SQL,
            ),
            (
                "python_source_arena",
                super::super::source_facts::python::PYTHON_ARENA_SQL,
            ),
            (
                "ruby_source_arena",
                super::super::source_facts::ruby::RUBY_ARENA_SQL,
            ),
            (
                "java_source_arena",
                super::super::source_facts::java::JAVA_ARENA_SQL,
            ),
            (
                "scala_source_arena",
                super::super::source_facts::scala::SCALA_ARENA_SQL,
            ),
        ] {
            queries.push(pin(name, sql, vec![integer(1)]));
        }
        use super::super::rust_unit_summaries::declared_inputs::{
            SELECTED_PLACED_PUBLICATIONS_SQL, SELECTED_PROBE_INPUTS_SQL,
        };
        queries.extend([
            pin(
                "rust_currentness_probe_inputs",
                SELECTED_PROBE_INPUTS_SQL.as_str(),
                vec![
                    text("[\"1111111111111111111111111111111111111111\"]"),
                    integer(1),
                    digest(1),
                    structural_identity(crate::analyzer::Language::Rust).0,
                    text(super::super::resolution::resolution_bundle_epoch(
                        crate::analyzer::Language::Rust,
                    )),
                    structural_identity(crate::analyzer::Language::Rust).1,
                ],
            ),
            pin(
                "rust_currentness_placed_publications",
                SELECTED_PLACED_PUBLICATIONS_SQL.as_str(),
                vec![text("[1,2]")],
            ),
        ]);
        for (name, sql) in [
            (
                "rust_root_source_terminals",
                super::super::rust_placement_root_routes::SOURCE_TERMINALS,
            ),
            (
                "rust_root_source_scopes",
                super::super::rust_placement_root_routes::SOURCE_SCOPES,
            ),
            (
                "rust_root_source_segments",
                super::super::rust_placement_root_routes::SOURCE_SEGMENTS,
            ),
            (
                "rust_root_source_invocations",
                super::super::rust_placement_root_routes::SOURCE_INVOCATIONS,
            ),
        ] {
            let params = if name == "rust_root_source_terminals" {
                vec![integer(1), digest(1)]
            } else {
                vec![integer(1)]
            };
            queries.push(pin(name, sql, params));
        }
        queries.push(pin(
            "python_unknown_name_reads",
            super::super::resolution_selection::PYTHON_UNKNOWN_NAME_READS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "rust_route_fact_published",
            super::super::resolution_selection::rust_fact_blob_published_sql(),
            vec![
                text("1111111111111111111111111111111111111111"),
                structural_identity(crate::analyzer::Language::Rust).0,
                structural_identity(crate::analyzer::Language::Rust).1,
            ],
        ));
        queries.push(pin(
            "rust_route_inner_attributes",
            super::super::resolution_selection::rust_inner_attributes_sql(),
            vec![
                text("1111111111111111111111111111111111111111"),
                structural_identity(crate::analyzer::Language::Rust).0,
                structural_identity(crate::analyzer::Language::Rust).1,
            ],
        ));
        queries.push(pin(
            "rust_implicit_prelude_inputs",
            super::super::selected_read::queries::rust::RUST_IMPLICIT_PRELUDE_INPUTS_SQL,
            vec![integer(1), text("crate::inner"), text("src/lib.rs")],
        ));
        queries.push(pin(
            "rust_reference_import_root",
            super::super::selected_read::queries::rust::RUST_REFERENCE_IMPORT_ROOT_SQL,
            vec![integer(0), integer(1), text("cipher"), integer(1)],
        ));
        queries.push(pin(
            "rust_reference_declares_local_name",
            super::super::selected_read::queries::rust::RUST_REFERENCE_DECLARES_LOCAL_NAME_SQL,
            vec![
                integer(1),
                text("crate::inner"),
                text("Shared"),
                text("type"),
                integer(3),
                text("src/lib.rs"),
            ],
        ));
        queries.push(pin(
            "rust_trait_import_aliases",
            super::super::RUST_TRAIT_IMPORT_ALIASES_SQL,
            vec![integer(1), text("Trait")],
        ));
        queries.push(pin(
            "rust_reference_glob_sources",
            super::super::selected_read::queries::rust::RUST_REFERENCE_GLOB_SOURCES_SQL,
            vec![
                integer(1),
                text("crate::inner"),
                digest(1),
                integer(0),
                integer(7),
                text("src/lib.rs"),
            ],
        ));
        queries.push(pin(
            "selected_rust_unit_closure",
            super::super::resolution_selection::SELECTED_RUST_UNIT_CLOSURE_SQL,
            vec![digest(1)],
        ));
        queries.push(pin(
            "rust_graph_unit_macro_hosts",
            super::super::selected_read::queries::rust::RUST_GRAPH_UNIT_MACRO_HOSTS_SQL,
            vec![digest(1)],
        ));
        queries.push(pin(
            "go_base_profile_digest",
            super::super::go_package_context::BASE_PROFILE_DIGEST_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                digest(1),
            ],
        ));
        queries.extend([
            pin(
                "jvm_inventory_provider_exists",
                super::super::jvm_inventory::PROVIDER_EXISTS,
                vec![text("provider")],
            ),
            pin(
                "jvm_inventory_members",
                super::super::jvm_inventory::MEMBERS,
                vec![text(r#"["provider"]"#)],
            ),
            pin(
                "rust_hierarchy_declarations",
                super::super::source_facts::rust::RUST_HIERARCHY_DECLARATIONS_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_hierarchy_impl_spans",
                super::super::source_facts::rust::RUST_HIERARCHY_IMPL_SPANS_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_unit_summary_binding_provenance_read",
                super::super::rust_unit_summaries::staged_binding_provenance_read_sql(),
                vec![digest(0)],
            ),
            pin(
                "rust_unit_summary_closure_modules",
                super::super::rust_unit_summaries::staged_closure_modules_sql(),
                vec![integer(1), digest(0)],
            ),
            pin(
                "rust_unit_summary_glob_inputs",
                super::super::rust_unit_summaries::staged_glob_inputs_sql(),
                vec![integer(1), digest(0), digest(0), integer(1), digest(0)],
            ),
            pin(
                "rust_placement_root_placements_by_path",
                super::super::rust_placement_root_routes::placements_by_path_sql(),
                vec![integer(1), text(&"a".repeat(64)), integer(0), integer(1), digest(0), text("src/lib.rs")],
            ),
            pin(
                "rust_placement_root_globs",
                super::super::rust_placement_root_routes::GLOBS.as_str(),
                vec![integer(1), text("crate::api"), digest(0)],
            ),
            pin(
                "rust_placement_root_exports_and_imports",
                super::super::rust_placement_root_routes::EXPORTS_AND_IMPORTS.as_str(),
                vec![integer(1), text("crate::api"), digest(0), text("Item"), text("type"), digest(1)],
            ),
            pin(
                "rust_placement_root_alternatives",
                super::super::rust_placement_root_routes::ALTERNATIVES,
                vec![integer(1), text("crate"), text("Target"), text("type")],
            ),
            pin(
                "rust_placement_root_strong_type_name",
                super::super::rust_placement_root_routes::STRONG_TYPE_NAME,
                vec![integer(1), text("crate"), text("Target")],
            ),
            pin(
                "rust_feature_discovery_roster",
                super::super::rust_feature_projections::SELECTED_ROSTER_SQL,
                vec![
                    text(&"a".repeat(64)),
                    integer(0),
                    digest(1),
                    integer(1),
                    digest(2),
                ],
            ),
            pin(
                "rust_unit_summaries::RETAINED_UNIT_SQL_LOCAL",
                super::super::rust_unit_summaries::RETAINED_UNIT_SQL_LOCAL,
                vec![integer(1), text(&"a".repeat(64)), integer(0), integer(1), digest(1), Value::Null, digest(2)],
            ),
            pin(
                "rust_unit_summaries::RETAINED_UNIT_SQL_GLOBAL",
                super::super::rust_unit_summaries::RETAINED_UNIT_SQL_GLOBAL,
                vec![integer(1), text(&"a".repeat(64)), integer(0), integer(1), digest(1), integer(1), digest(2)],
            ),
            pin(
                "rust_unit_summaries::STAGE_EXACT_CARRIED_SQL_LOCAL",
                super::super::rust_unit_summaries::STAGE_EXACT_CARRIED_SQL_LOCAL,
                vec![integer(1), text(&"a".repeat(64)), integer(0), integer(1), integer(1), digest(1), Value::Null, digest(2)],
            ),
            pin(
                "rust_unit_summaries::STAGE_EXACT_CARRIED_SQL_GLOBAL",
                super::super::rust_unit_summaries::STAGE_EXACT_CARRIED_SQL_GLOBAL,
                vec![integer(1), text(&"a".repeat(64)), integer(0), integer(1), integer(1), digest(1), integer(1), digest(2)],
            ),
            pin(
                "rust_summary_relink_manifests",
                super::super::rust_crates::SQL_RELINK_SUMMARY_MANIFESTS,
                vec![text(&"a".repeat(64)), integer(0), integer(3)],
            ),
            pin(
                "rust_summary_stage_discovery_roster",
                super::super::rust_unit_summaries::STAGE_UNITS_SQL,
                vec![text(&"a".repeat(64)), integer(0), integer(1), digest(2)],
            ),
            pin(
                "rust_summary_stage_dependency_edges",
                super::super::rust_unit_summaries::STAGE_DEPENDENCY_EDGES_SQL,
                vec![text(&"a".repeat(64)), integer(0), integer(1), digest(2)],
            ),
            pin(
                "rust_feature_discovery_certificate",
                super::super::rust_feature_projections::CURRENT_INPUT_DIGEST_SQL,
                vec![
                    text(&"0".repeat(64)),
                    integer(1),
                    integer(1),
                    Value::Blob(vec![0; 32]),
                ],
            ),
            pin(
                "rust_import_provenance_contexts",
                super::super::resolution_operation::rust_crate_access::RUST_IMPORT_CONTEXTS_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_import_provenance_routes",
                super::super::resolution_operation::rust_crate_access::RUST_IMPORT_ROUTES_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_local_glob_name_routes",
                super::super::resolution_operation::rust_crate_context::LOCAL_GLOB_NAME_ROUTES,
                vec![text("src/lib.rs"), integer(0), text(r#"["crate","exports"]"#)],
            ),
            pin(
                "rust_facade_glob_summary_file_current",
                super::super::resolution_operation::rust_crate_context::FACADE_GLOB_SUMMARY_FILE_CURRENT_SQL,
                vec![integer(1), text("src/lib.rs")],
            ),
            pin(
                "rust_facade_glob_summary_module_files",
                super::super::resolution_operation::rust_crate_context::FACADE_GLOB_SUMMARY_MODULE_FILES_SQL,
                vec![integer(1), text("crate")],
            ),
            pin(
                "rust_facade_glob_carrier_owners",
                super::super::resolution_operation::rust_crate_context::FACADE_GLOB_CARRIER_OWNERS_SQL,
                vec![text("src/lib.rs")],
            ),
            pin(
                "rust_local_glob_direct_file_unit_keys",
                super::super::rust_unit_summaries::DIRECT_FILE_UNIT_KEYS,
                vec![text(&"a".repeat(64)), integer(0), integer(1), text("src/lib.rs")],
            ),
            pin(
                "rust_local_glob_closure_name_gap_with_units",
                super::super::resolution_operation::rust_crate_context::GLOB_CLOSURE_NAME_GAP_WITH_UNITS,
                vec![integer(2), text("crate"), text("selected")],
            ),
            pin(
                "rust_published_open_inventory_with_consulted_units",
                super::super::resolution_operation::rust_crate_context::PUBLISHED_OPEN_INVENTORY_WITH_CONSULTED_UNITS,
                vec![integer(1), text("crate"), text("type"), text("selected"), integer(2), text("crate")],
            ),
            pin(
                "rust_consulted_unit_reads_paths",
                super::super::rust_unit_summaries::RUST_CONSULTED_UNIT_READS_PATHS_SQL,
                vec![integer(1), text(r#"["unrelated.rs"]"#), text(&"0".repeat(64)), integer(0), integer(1), digest(1)],
            ),
            pin(
                "python_structural_import_containers",
                super::super::resolution_operation::PYTHON_STRUCTURAL_IMPORT_CONTAINERS_SQL,
                vec![integer(1), integer(1), integer(1), integer(1)],
            ),
            pin(
                "python_structural_import_builtins",
                super::super::resolution_operation::PYTHON_STRUCTURAL_IMPORTED_BUILTINS_SQL,
                vec![integer(1), integer(1), integer(1), integer(1)],
            ),
            pin(
                "python_structural_import_cells",
                super::super::resolution_operation::PYTHON_STRUCTURAL_IMPORTED_CELLS_SQL,
                vec![integer(1), integer(1), integer(1), integer(1)],
            ),
            pin(
                "python_mount_shape_a",
                super::super::resolution_operation::python_demand::PYTHON_HALF_PLACEMENTS,
                vec![integer(1), integer(1)],
            ),
            pin(
                "python_mount_shape_b",
                super::super::resolution_operation::python_demand::PYTHON_IMPORT_STARTS_SQL,
                vec![integer(1), text("client"), integer(0), integer(1)],
            ),
            pin(
                "python_mount_shape_c",
                super::super::resolution_operation::python_reverse::PYTHON_AUTHORED_MEMBER_SQL,
                vec![integer(1), integer(1), integer(1), text("client.py")],
            ),
            pin(
                "python_mount_shape_d",
                super::super::resolution_operation::python_reverse::PYTHON_PROVIDER_BLOB_SQL,
                vec![integer(1), text("client")],
            ),
        ]);
        // Unit reads bind the complete typed partition tuple, including both
        // halves of root, prefix and output questions. Pin a multi-element
        // batch for STAT4.
        let policy_unit_partitions = serde_json::to_string(&[
            [
                "root",
                "a.java",
                &"1".repeat(40),
                "",
                "",
                &"e".repeat(64),
                &"e".repeat(64),
                "",
                "",
                "",
                "",
                "",
                "",
            ],
            [
                "seed",
                "b.java",
                &"2".repeat(40),
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
            ],
        ])
        .expect("policy unit partition pin serializes");
        queries.push(pin(
            "policy_unit_batch",
            super::super::policy_units::POLICY_UNIT_BATCH_SQL,
            vec![
                text(&"a".repeat(64)),
                text("match"),
                text(&"b".repeat(64)),
                text(&"c".repeat(64)),
                text(&"d".repeat(64)),
                text(&policy_unit_partitions),
                integer(i64::MAX),
                integer(i64::MAX),
            ],
        ));
        queries.push(pin(
            "policy_unit_snapshots",
            super::super::policy_units::POLICY_UNIT_SNAPSHOTS_SQL,
            vec![text("[1,2]")],
        ));
        queries.push(pin(
            "rust_receiver_impl_targets",
            RUST_RECEIVER_IMPL_TARGETS_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "rust_deferred_receiver_census",
            super::super::resolution_typed::rust_members::RECEIVER_CENSUS,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "rust_deferred_inherent_subjects",
            super::super::resolution_typed::rust_members::INHERENT_SUBJECTS,
            vec![text("[[0,1,1]]")],
        ));
        queries.push(pin(
            "rust_receiver_kind",
            RUST_RECEIVER_KIND_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "rust_selected_added_edge_target",
            super::super::rust_unit_summaries::RUST_ADDED_EDGE_TARGET_SQL,
            vec![text("src/foo.rs")],
        ));
        queries.push(pin(
            "python_reference_by_source_site",
            super::super::resolution_operation::python_demand::REFERENCE_BY_SOURCE_SITE_SQL,
            vec![integer(1), integer(1)],
        ));
        // Real codec parameters exercise closed, open and proper-prefix arms.
        let root_requests = {
            use crate::analyzer::resolution::{
                BatchCandidateRequest, BindingNodeId, EndpointSignature, SemanticId, StackPattern,
                StackVariableId,
            };
            let requests = [
                (vec![], false),
                (vec![SemanticId::local(0, 1)], false),
                (vec![SemanticId::local(0, 1), SemanticId::local(0, 2)], true),
            ]
            .into_iter()
            .enumerate()
            .map(|(ordinal, (cells, open))| {
                let request = BatchCandidateRequest::new(
                    ordinal,
                    EndpointSignature::new(
                        BindingNodeId::universal_root(),
                        StackPattern::new(cells, open.then(|| StackVariableId::operation_local(0))),
                        StackPattern::closed(vec![]),
                    ),
                );
                serde_json::from_str::<serde_json::Value>(
                    &super::super::resolution_stage::codec::root_candidate_request(
                        ordinal,
                        &request,
                        &crate::CancellationToken::new(),
                    )
                    .unwrap(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
            serde_json::to_string(&requests).unwrap()
        };
        queries.extend([
            pin(
                "context_forward_root_seek",
                super::super::resolution_stage::lexical_readers::CONTEXT_FORWARD_CANDIDATES_SQL
                    .as_str(),
                vec![integer(1), text("[[3,7]]"), text(&root_requests)],
            ),
            pin(
                "context_reverse_root_seek",
                super::super::resolution_stage::lexical_readers::CONTEXT_REVERSE_CANDIDATES_SQL
                    .as_str(),
                vec![integer(1), text("[[3,7]]"), text(&root_requests)],
            ),
            pin(
                "stage_reverse_root_seek",
                super::super::resolution_stage::lexical_readers::reverse_candidate_sql(),
                vec![
                    Value::Null,
                    text("[[4,7,null,1,false]]"),
                    text("[[5,7]]"),
                    text("[[6,7]]"),
                    text(&root_requests),
                    text("[[7,1,0]]"),
                ],
            ),
        ]);
        queries.push(pin(
            "go_interval_resolution_operation_go_named_selected_external_imports",
            super::super::resolution_operation::go_named::SELECTED_EXTERNAL_IMPORTS.as_str(),
            vec![integer(1), integer(1), Value::Null],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_named_selected_unresolved_imports",
            super::super::resolution_operation::go_named::SELECTED_UNRESOLVED_IMPORTS.as_str(),
            vec![integer(1), integer(1), Value::Null],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_named_selected_import_context_files",
            super::super::resolution_operation::go_named::SELECTED_IMPORT_CONTEXT_FILES.as_str(),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_named_caller_source_role",
            super::super::resolution_operation::go_named::CALLER_SOURCE_ROLE.as_str(),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_named_go_file_import_rows",
            super::super::resolution_operation::go_named::GO_FILE_IMPORT_ROWS.as_str(),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_named_go_interval_go_graph_file_exclusion_0_sql",
            super::super::resolution_operation::go_named::GO_INTERVAL_GO_GRAPH_FILE_EXCLUSION_0_SQL
                .as_str(),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_named_go_interval_go_graph_file_exclusion_1_sql",
            super::super::resolution_operation::go_named::GO_INTERVAL_GO_GRAPH_FILE_EXCLUSION_1_SQL
                .as_str(),
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_named_named_import_target_mounts",
            super::super::resolution_operation::go_named::NAMED_IMPORT_TARGET_MOUNTS,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_demand_go_interval_discovery_scope_0_sql",
            super::super::resolution_operation::go_demand::GO_INTERVAL_DISCOVERY_SCOPE_0_SQL
                .as_str(),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_reverse_rows_go_reverse_candidate_sites_sql",
            super::super::resolution_operation::go_reverse_rows::GO_REVERSE_CANDIDATE_SITES_SQL
                .as_str(),
            vec![
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin("go_interval_resolution_operation_go_reverse_rows_go_reverse_transient_alias_exports_sql", super::super::resolution_operation::go_reverse_rows::GO_REVERSE_TRANSIENT_ALIAS_EXPORTS_SQL, vec![integer(1),integer(1),integer(1),integer(1),integer(1),integer(1),integer(1),integer(1),integer(1),integer(1),integer(1),integer(1)]));
        queries.push(pin(
            "go_interval_resolution_operation_go_reverse_rows_go_reverse_qualified_import_sql",
            super::super::resolution_operation::go_reverse_rows::GO_REVERSE_QUALIFIED_IMPORT_SQL,
            vec![
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_reverse_rows_go_reverse_dot_export_rows_sql",
            super::super::resolution_operation::go_reverse_rows::go_reverse_dot_export_rows_sql(),
            vec![
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_reverse_rows_go_reverse_inventory_complete_sql",
            super::super::resolution_operation::go_reverse_rows::go_reverse_inventory_complete_sql(
            ),
            vec![
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_reverse_rows_go_rename_target_units_sql",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_TARGET_UNITS_SQL
                .as_str(),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin("go_interval_resolution_operation_go_reverse_rows_go_interval_go_reverse_candidate_sites_0_sql", super::super::resolution_operation::go_reverse_rows::GO_INTERVAL_GO_REVERSE_CANDIDATE_SITES_0_SQL, vec![integer(1),integer(1)]));
        queries.push(pin(
            "go_interval_resolution_operation_go_same_package_caller_package",
            super::super::resolution_operation::go_same_package::CALLER_PACKAGE.as_str(),
            vec![integer(1), integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_same_package_package_peer_mounts",
            super::super::resolution_operation::go_same_package::PACKAGE_PEER_MOUNTS,
            vec![integer(1), integer(1), integer(1)],
        ));
        queries.push(pin("go_interval_resolution_operation_go_same_package_point_package_with_unselected_source", super::super::resolution_operation::go_same_package::POINT_PACKAGE_WITH_UNSELECTED_SOURCE.as_str(), vec![integer(1),integer(1),integer(1),integer(1)]));
        queries.push(pin(
            "go_interval_resolution_operation_go_context_package_source_mounts",
            super::super::resolution_operation::go_context::PACKAGE_SOURCE_MOUNTS,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_context_dot_import_target_mounts",
            super::super::resolution_operation::go_context::DOT_IMPORT_TARGET_MOUNTS,
            vec![integer(1), integer(1), integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_receiver_anchor_go_point_null_receiver_frontier",
            super::super::resolution_operation::go_receiver_anchor::GO_POINT_NULL_RECEIVER_FRONTIER
                .as_str(),
            vec![integer(1), integer(1), integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_receiver_anchor_go_point_receiver_anchor",
            super::super::resolution_operation::go_receiver_anchor::GO_POINT_RECEIVER_ANCHOR,
            vec![
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_interval_resolution_operation_go_receiver_anchor_go_point_callable_result_anchor",
            super::super::resolution_operation::go_receiver_anchor::GO_POINT_CALLABLE_RESULT_ANCHOR,
            vec![integer(1), integer(1), integer(1), integer(1), integer(1)],
        ));
        queries.push(pin("go_interval_resolution_operation_go_receiver_anchor_go_receiver_anchor_declared_type", super::super::resolution_operation::go_receiver_anchor::GO_RECEIVER_ANCHOR_DECLARED_TYPE, vec![integer(1),integer(1),integer(1),integer(1),integer(1),integer(1)]));
        queries.push(pin(
            "go_interval_resolution_operation_go_receiver_anchor_go_receiver_anchor_member",
            super::super::resolution_operation::go_receiver_anchor::GO_RECEIVER_ANCHOR_MEMBER,
            vec![
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin("go_interval_resolution_operation_go_method_family_go_interval_go_method_identity_0_sql", super::super::selected_read::queries::go::GO_FAMILY_IDENTITY_SQL, vec![integer(1),integer(1),integer(1)]));
        queries.push(pin("go_interval_resolution_operation_go_method_family_go_interval_go_method_family_1_sql", super::super::resolution_operation::go_method_family::GO_INTERVAL_GO_METHOD_FAMILY_1_SQL.as_str(), vec![integer(1),integer(1)]));
        queries.push(pin(
            "go_interval_resolution_typed_go_members_owner_proofs",
            super::super::resolution_typed::go_members::OWNER_PROOFS,
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_interval_go_unit_summaries_stage_units_sql",
            super::super::go_unit_summaries::STAGE_UNITS_SQL,
            vec![integer(1)],
        ));
        for (name, sql, parameters) in [
            (
                "go_summary_readiness_units",
                super::super::go_unit_summaries::READINESS_UNITS_SQL,
                vec![
                    text(&"7".repeat(64)),
                    text("go"),
                    integer(1),
                    integer(1),
                    integer(1),
                ],
            ),
            (
                "go_summary_readiness_members",
                super::super::go_unit_summaries::READINESS_MEMBERS_SQL,
                vec![
                    text(&"7".repeat(64)),
                    text("go"),
                    integer(1),
                    integer(1),
                    integer(1),
                    integer(1),
                    text("go"),
                    integer(1),
                ],
            ),
            (
                "go_summary_readiness_imports",
                super::super::go_unit_summaries::READINESS_IMPORTS_SQL,
                vec![integer(1), text("go")],
            ),
            (
                "go_summary_readiness_versions",
                super::super::go_unit_summaries::READINESS_VERSIONS_SQL,
                vec![text(&"7".repeat(64)), integer(1), digest(3), integer(1)],
            ),
            (
                "go_summary_readiness_providers",
                super::super::go_unit_summaries::READINESS_PROVIDERS_SQL,
                vec![
                    text(&"7".repeat(64)),
                    text("go"),
                    integer(1),
                    integer(1),
                    integer(1),
                ],
            ),
        ] {
            queries.push(pin(name, sql, parameters));
        }
        queries.push(pin(
            "go_interval_go_unit_summaries_unit_members_sql",
            super::super::go_unit_summaries::UNIT_MEMBERS_SQL,
            vec![integer(1), integer(1), integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_go_unit_summaries_members_without_bundle_sql",
            super::super::go_unit_summaries::MEMBERS_WITHOUT_BUNDLE_SQL,
            vec![integer(1), integer(1), integer(1), integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_go_unit_summaries_unit_exports_sql",
            super::super::go_unit_summaries::UNIT_EXPORTS_SQL,
            vec![integer(1), integer(1), integer(1), integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_alias_target_sites_seed",
            super::super::surface_relations::relation_seed_query_sql(
                super::super::surface_relations::GO_RELATIONS,
                "surface_go_alias_target_sites",
            ),
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_interval_go_unit_summaries_unit_alias_exports_sql",
            super::super::go_unit_summaries::UNIT_ALIAS_EXPORTS_SQL,
            vec![integer(1), integer(1), integer(1), integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_interval_go_unit_summaries_unit_imports_sql",
            super::super::go_unit_summaries::UNIT_IMPORTS_SQL,
            vec![integer(1), integer(1), integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_domain_for_module",
            super::super::resolution_operation::go_named::DOMAIN_FOR_MODULE_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
                digest(1),
                integer(1),
                text("nested"),
            ],
        ));
        queries.push(pin(
            "go_import_discovery_failures_ordered_spelling",
            super::super::resolution_operation::go_context::GO_IMPORT_DISCOVERY_FAILURES_SQL,
            vec![integer(1), text("[\"main.go\"]")],
        ));
        queries.push(pin(
            "go_domain_discovery_failure",
            super::super::resolution_operation::go_context::DOMAIN_DISCOVERY_FAILURE_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_domain_contexts_for_definition_file",
            super::super::go_package_context::OWNER_CONTEXT_FOR_DEFINITION_FILE_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
                digest(1),
                integer(1),
                text("main.go"),
            ],
        ));
        queries.push(pin(
            "go_domain_caller_context_publishes_file",
            super::super::resolution_operation::go_context::CALLER_CONTEXT_PUBLISHES_FILE,
            vec![text("pkg/1/main.go"), integer(1)],
        ));
        queries.push(pin(
            "go_domain_package_member_sources",
            super::super::resolution_typed::go_members::PACKAGE_MEMBER_SOURCES,
            vec![integer(1), integer(0), integer(1), integer(1), text("go")],
        ));
        queries.push(pin(
            "go_domain_deferred_member_participation",
            super::super::resolution_typed::go_members::SOURCE_PARTICIPATION,
            vec![text("[0]"), integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_domain_contexts_for_file",
            super::super::go_package_context::CONTEXTS_FOR_FILE_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
                digest(1),
                integer(1),
                text("main.go"),
            ],
        ));
        queries.push(pin(
            "go_dead_code_outside_build_files",
            super::super::go_package_context::OUTSIDE_SELECTED_BUILD_FILES_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
                digest(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "source_reference_names_in_files",
            super::super::source_facts::REFERENCE_NAMES_IN_FILES_SQL,
            vec![text(r#"[["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","go",1,1,"main.go"]]"#), text(r#"["helper"]"#)],
        ));
        queries.push(pin(
            "go_domain_missing_members",
            super::super::go_package_context::MISSING_MEMBER_PATHS_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.extend([
            pin(
                "python_env_select_files",
                super::super::python_unit_summaries::SELECT_FILES,
                vec![text(&"e".repeat(64)), integer(0), integer(1)],
            ),
            pin(
                "python_env_stage_files",
                super::super::python_unit_summaries::STAGE_FILES,
                vec![text(&"e".repeat(64)), integer(0), integer(1)],
            ),
            pin(
                "python_env_stage_roots",
                format!(
                    "{} {}",
                    super::super::python_unit_summaries::stage_roots_prefix(),
                    super::super::python_unit_summaries::STAGE_ROOT_ROW
                ),
                vec![integer(0), text("")],
            ),
            pin(
                "python_env_stage_candidates",
                format!(
                    "{} {}",
                    super::super::python_unit_summaries::stage_candidates_prefix(),
                    super::super::python_unit_summaries::STAGE_CANDIDATE_ROW
                ),
                vec![
                    text("provider"),
                    text("file1"),
                    text(""),
                    integer(1),
                    integer(0),
                    text("module"),
                    text("file1.py"),
                    integer(1),
                    integer(0),
                    digest(0),
                ],
            ),
            pin(
                "python_env_stage_imports",
                super::super::python_unit_summaries::STAGE_IMPORTS,
                vec![],
            ),
            pin(
                "python_env_stage_segments",
                super::super::python_unit_summaries::STAGE_SEGMENTS,
                vec![],
            ),
            pin(
                "python_env_stage_surfaces",
                super::super::python_unit_summaries::STAGE_SURFACES,
                vec![],
            ),
            pin(
                "python_env_stage_module_names",
                super::super::python_unit_summaries::STAGE_MODULE_NAMES,
                vec![],
            ),
            pin(
                "python_env_stage_curated_names",
                super::super::python_unit_summaries::STAGE_CURATED_NAMES,
                vec![],
            ),
            pin(
                "python_env_stage_wildcard_names",
                super::super::python_unit_summaries::STAGE_WILDCARD_NAMES,
                vec![],
            ),
            pin(
                "python_env_select_route_inputs",
                super::super::python_unit_summaries::SELECT_ROUTE_INPUTS,
                vec![],
            ),
            pin(
                "python_env_stage_route_inputs",
                format!(
                    "{} {}",
                    super::super::python_unit_summaries::stage_route_inputs_prefix(),
                    super::super::python_unit_summaries::STAGE_ROUTE_INPUT_ROW
                ),
                vec![
                    text("file1.py"),
                    integer(0),
                    text("provider"),
                    text("module"),
                    integer(1),
                ],
            ),
            pin(
                "python_env_stage_routes",
                super::super::python_unit_summaries::STAGE_ROUTES,
                vec![],
            ),
            pin(
                "python_env_stage_unplaced_routes",
                super::super::python_unit_summaries::STAGE_UNPLACED_ROUTES,
                vec![],
            ),
        ]);
        queries.extend([
            pin("python_environment_snapshot_inputs", super::super::python_unit_summaries::SNAPSHOT_INPUTS_SQL, vec![text(&"e".repeat(64)),integer(0),integer(1),text(&serde_json::to_string(&brokk_bifrost_python::declarations::PYTHON_CONFIGURATION_INPUT_NAMES).unwrap())]),
            pin("python_ready_has_files", super::super::python_unit_summaries::READY_HAS_FILES_SQL, vec![text("workspace"), integer(1), integer(1)]),
            pin("python_ready_has_live_summary", super::super::python_unit_summaries::READY_HAS_LIVE_SUMMARY_SQL, vec![text("workspace"), integer(1), Value::Blob(vec![0; 32]), integer(1), Value::Blob(vec![0; 32])]),
            pin("python_ready_members", super::super::python_unit_summaries::READY_MEMBERS_SQL, vec![integer(1)]),
            pin("python_ready_reads", super::super::python_unit_summaries::READY_READS_SQL, vec![integer(1)]),
            pin("python_ready_extensions", super::super::python_unit_summaries::READY_EXTENSIONS_SQL, vec![integer(1), Value::Blob(super::super::surface_relations::list_digest(super::super::surface_relations::PYTHON_RELATIONS).to_vec())]),
            pin("python_binding_identity", super::super::python_binding_rows::PYTHON_BINDING_IDENTITY_SQL, vec![integer(1)]),
            pin("python_import_module_operand", super::super::python_binding_rows::IMPORT_MODULE_OPERAND_SQL, vec![integer(1),integer(1)]),
            pin("python_environment_source_rows", super::super::python_binding_rows::ENVIRONMENT_SOURCE_SQL, {
                let (marker, witness) = structural_identity(crate::analyzer::Language::Python);
                vec![text(&"e".repeat(64)), integer(0), integer(1), integer(super::super::python_binding_rows::NATIVE_SOURCE_FORMAT), marker, witness]
            }),
            pin("python_owner_member_operations", super::super::python_member_rows::OWNER_OPERATIONS_SQL, vec![integer(super::super::python_binding_rows::NATIVE_SOURCE_FORMAT),text("missing"),integer(1)]),
            pin("python_direct_member_writes", super::super::python_member_rows::DIRECT_MEMBER_WRITES_SQL, vec![integer(super::super::python_binding_rows::NATIVE_SOURCE_FORMAT),text("missing"),integer(1),integer(super::super::resolution_prepare::resolution_rows::code(brokk_bifrost_core::analyzer::resolution_facts::ALL_BINDING_PROJECTION_KINDS,brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind::TargetCallableResultType))]),
            pin("python_class_namespace_closed", super::super::python_member_rows::CLASS_NAMESPACE_CLOSED_SQL, vec![integer(1),integer(1),integer(-1)]),
            pin("python_builtin_namespace_gap", super::super::python_binding_rows::BUILTIN_NAMESPACE_GAP_SQL, vec![integer(1),integer(2)]),
            pin("python_universe_reference_name", super::super::python_member_rows::UNIVERSE_REFERENCE_NAME_SQL, vec![integer(1),integer(1)]),
            pin("python_late_member_operations", super::super::python_member_rows::LATE_OPERATIONS_SQL, vec![integer(super::super::python_binding_rows::NATIVE_SOURCE_FORMAT),text("missing"),integer(1)]),
            pin("python_reference_site", super::super::resolution_operation::python_demand::REFERENCE_SITE_SQL, vec![integer(1),integer(1),integer(1)]),
            pin("python_source_import_site", super::super::resolution_operation::python_demand::SOURCE_IMPORT_SITE_SQL, vec![integer(1),integer(1),integer(1)]),
            pin("python_module_rebinding_candidate", super::super::python_binding_rows::MODULE_REBINDING_CANDIDATE_SQL, vec![integer(1),integer(1)]),
            pin("python_decorator_qualifier_prefix", super::super::python_member_rows::DECORATOR_QUALIFIER_PREFIX_SQL, vec![integer(1),integer(1)]),
            pin("python_patch_target_literal", super::super::python_member_rows::PATCH_TARGET_LITERAL_SQL, vec![integer(1),integer(1)]),
            pin("python_member_operations_inventory", "SELECT id FROM python_member_operations WHERE blob_id=?1 AND name_kind=?2 AND effect=?3 ORDER BY site", vec![integer(1),integer(0),integer(1)]),
            pin("python_member_operation_names_lookup", "SELECT operation FROM python_member_operation_names WHERE spelling=?1", vec![text("known42")]),
        ]);
        for (name, sql, params) in [
            (
                "reverse_candidate_keys_ddl",
                super::super::resolution_operation::REVERSE_CANDIDATE_KEYS_DDL,
                vec![],
            ),
            (
                "reverse_candidates",
                super::super::resolution_operation::REVERSE_CANDIDATES_SQL,
                vec![],
            ),
            (
                "reverse_reference_execution_context",
                super::super::resolution_operation::reverse::REVERSE_REFERENCE_EXECUTION_CONTEXT_SQL,
                vec![text("[[\"java\",\"Example.java\",1]]")],
            ),
            (
                "reverse_candidate_keys_clear",
                super::super::resolution_operation::REVERSE_CANDIDATE_KEYS_CLEAR_SQL,
                vec![],
            ),
            (
                "reverse_candidate_keys_insert",
                super::super::resolution_operation::REVERSE_CANDIDATE_KEYS_INSERT_SQL,
                vec![text("[[0,0,1,1,1,1,1]]")],
            ),
        ] {
            queries.push(pin(name, sql, params));
        }
        #[cfg(test)]
        queries.push(python_reverse_candidate_pin());
        queries.push(pin(
            "reverse_candidates_with_lookup_inventory",
            super::super::resolution_operation::reverse_candidates_sql(&[
                super::super::resolution_operation::REVERSE_LOOKUP_IDENTITY_ARM_SQL,
            ])
            .into_owned(),
            vec![],
        ));

        queries.push(pin(
            "intrinsic_member_owner_indexed",
            super::super::resolution_typed::external_owners::INTRINSIC_MEMBER_OWNER_INDEXED_SQL,
            vec![text("provider"), text("java.lang.Object")],
        ));
        queries.push(pin(
            "external_member_owner_by_definition",
            super::super::resolution_typed::external_owners::EXTERNAL_MEMBER_OWNER_BY_DEFINITION_SQL,
            vec![text("provider"), text("owner.Type"), integer(0), text("[\"provider\"]")],
        ));
        queries.push(pin(
            "type_productions_by_output",
            super::super::resolution_prepare::typed_rows::TYPE_PRODUCTIONS_BY_OUTPUT_SQL,
            vec![integer(1), text("[1,2,3,4]")],
        ));
        queries.push(pin(
            "php_dynamic_import_sources",
            crate::analyzer::store::import_graph::DYNAMIC_IMPORT_SOURCES_SQL,
            vec![text("[[\"php\",\"src/Dynamic.php\"]]")],
        ));
        queries.push(pin(
            "semantic_ir_publication",
            super::super::semantic_ir::SEMANTIC_IR_PUBLICATION_SQL,
            vec![
                text("5555555555555555555555555555555555555555"),
                text("rust"),
                Value::Blob(Vec::new()),
            ],
        ));
        #[cfg(test)]
        queries.extend(rust_macro_source_row_pins());
        queries.push(pin(
            "selected_macro_occurrence_lines",
            super::super::resolution_operation::SELECTED_MACRO_OCCURRENCE_LINES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "generic_parameter_declarations",
            super::super::resolution_typed::GENERIC_PARAMETER_DECLARATIONS_SQL,
            vec![text("[[0,0]]")],
        ));
        queries.push(pin(
            "qualified_route_mounts",
            super::super::resolution_typed::QUALIFIED_ROUTE_MOUNTS_SQL,
            vec![integer(
                super::super::resolution::TypedFactRelation::QualifiedRouteLookup.code(),
            )],
        ));
        queries.push(pin(
            "invocation_roles_for_references",
            super::super::resolution_typed::INVOCATION_ROLES_FOR_REFERENCES_SQL,
            vec![integer(1), text("[1,2,3]")],
        ));
        queries.push(pin(
            "go_definition_package_anchor",
            super::super::resolution_operation::native_units::GO_DEFINITION_PACKAGE_ANCHOR,
            vec![integer(1)],
        ));
        queries.push(pin(
            "native_argument_reason_identity_digest",
            super::super::resolution_operation::native_units::NATIVE_ARGUMENT_REASON_IDENTITY_DIGEST_SQL,
            vec![text("[[1,1],[1,2]]")],
        ));
        queries.push(pin(
            "native_argument_reason_gap_reasons",
            super::super::resolution_operation::native_units::NATIVE_ARGUMENT_REASON_GAP_REASONS_SQL,
            vec![text("[[1,1],[1,2]]")],
        ));
        queries.push(pin("go_reverse_world_summary_coverage", super::super::selected_read::queries::go_world_reverse::GO_REVERSE_WORLD_SUMMARY_COVERAGE_SQL, vec![text("[[\"01\",\"01\"]]"),text("workspace"),integer(1),integer(1),text("go-epoch"),digest(1),digest(1),digest(1),integer(1),digest(1),text("go-epoch"),integer(1)]));
        queries.push(pin("go_reverse_unplaced_overlays", super::super::selected_read::queries::go_world_reverse::GO_REVERSE_UNPLACED_OVERLAYS_SQL, vec![]));
        for (name, include_tests) in [
            ("go_reverse_context_coverage_production", 0),
            ("go_reverse_context_coverage_tests", 1),
        ] {
            queries.push(pin(name, super::super::selected_read::queries::go_world_reverse::GO_REVERSE_CONTEXT_COVERAGE_SQL, vec![integer(1), integer(include_tests)]));
        }
        queries.push(pin("go_reverse_sibling_memberships", super::super::selected_read::queries::go_world_reverse::GO_REVERSE_SIBLING_MEMBERSHIPS_SQL, vec![integer(1),integer(65537)]));
        queries.push(pin(
            "go_reverse_unattested_test_members",
            super::super::selected_read::queries::go_world_reverse::GO_REVERSE_UNATTESTED_TEST_MEMBERS_SQL,
            vec![integer(1), integer(65537)],
        ));
        queries.push(pin(
            "go_reverse_method_packages",
            super::super::selected_read::queries::go_world_reverse::GO_REVERSE_METHOD_PACKAGES_SQL,
            vec![integer(1), text("Run"), integer(1)],
        ));
        queries.push(pin(
            "go_reverse_world_interfaces",
            super::super::selected_read::queries::go_world_reverse::GO_REVERSE_WORLD_INTERFACES_SQL,
            vec![integer(1), text("Run")],
        ));
        queries.push(pin(
            "go_reverse_target_packages",
            super::super::selected_read::queries::go_world_reverse::GO_REVERSE_TARGET_PACKAGES_SQL,
            vec![integer(1), integer(1), integer(32)],
        ));
        queries.push(pin(
            "go_linkname_target",
            super::super::selected_read::queries::go_linkname::TARGET_SQL,
            vec![text("run")],
        ));
        queries.push(pin(
            "go_linkname_local",
            super::super::selected_read::queries::go_linkname::LOCAL_SQL,
            vec![text("free")],
        ));
        queries.push(pin("go_reverse_own_test_packages", super::super::selected_read::queries::go_world_reverse::GO_REVERSE_OWN_TEST_PACKAGES_SQL, vec![integer(1), text("p"), integer(32)]));
        queries.push(pin("go_reverse_package_importers", super::super::selected_read::queries::go_world_reverse::GO_REVERSE_PACKAGE_IMPORTERS_SQL, vec![integer(1), integer(1), integer(32)]));
        queries.push(pin("go_reverse_packages_have_unattested_tests", super::super::selected_read::queries::go_world_reverse::GO_REVERSE_PACKAGES_HAVE_UNATTESTED_TESTS_SQL, vec![integer(1), text("[1]"), text("[\"test\",\"xtest\"]")]));
        queries.push(pin("go_reverse_packages_have_unattested_tests_private", super::super::selected_read::queries::go_world_reverse::GO_REVERSE_PACKAGES_HAVE_UNATTESTED_TESTS_SQL, vec![integer(1), text("[1]"), text("[\"test\"]")]));
        queries.push(pin("go_reverse_admitted_candidate_sites", super::super::resolution_operation::go_reverse_rows::GO_REVERSE_ADMITTED_CANDIDATE_SITES_SQL.as_str(), vec![integer(1), integer(1), integer(1), integer(1), integer(1), text("[1]")]));
        queries.push(pin("go_reverse_every_package_candidate_sites", super::super::resolution_operation::go_reverse_rows::GO_REVERSE_EVERY_PACKAGE_CANDIDATE_SITES_SQL.as_str(), vec![integer(1), integer(1), integer(1), integer(1), integer(1)]));
        queries.push(pin(
            "go_reverse_files_to_check",
            super::super::selected_read::queries::go_world_reverse::GO_REVERSE_FILES_TO_CHECK_SQL,
            vec![text("[1]")],
        ));
        queries.push(pin(
            "go_reverse_unsearched_compiled_package_source",
            super::super::selected_read::queries::go_world_reverse::GO_REVERSE_UNSEARCHED_COMPILED_PACKAGE_SOURCE_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_reverse_world_anchors",
            super::super::selected_read::queries::go_world_reverse::GO_REVERSE_WORLD_ANCHORS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_reverse_inventory_complete",
            super::super::resolution_operation::go_reverse_rows::go_reverse_inventory_complete_sql(
            ),
            vec![
                integer(1),
                integer(1),
                integer(1),
                integer(0),
                text("[[1,\"type\"]]"),
                text("workspace"),
                integer(1),
                integer(1),
                text("go-epoch"),
                digest(1),
                integer(3),
                text("[]"),
            ],
        ));
        queries.push(pin(
            "prefix_scope_spelling",
            super::super::resolution_lexical::PREFIX_SCOPE_SPELLING_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "reference_local_path_evidence",
            super::super::resolution_lexical::REFERENCE_LOCAL_PATH_EVIDENCE_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_reverse_summary_export_rows",
            super::super::resolution_operation::go_reverse_rows::go_reverse_summary_export_rows_sql(
            ),
            vec![
                integer(1),
                text("[[1,\"type\"]]"),
                integer(1),
                integer(1),
                text("workspace"),
                integer(1),
                integer(1),
                text("go-epoch"),
                integer(3),
                digest(1),
                text("[[1,1]]"),
                integer(1),
            ],
        ));
        // The rename pin checks an unexported old name; the usage fixture's
        // mounts lie outside p/ and need an exported one.
        for (name, destination_ids, destination, rename, old_exported) in [
            ("go_rename_outside_build_mentions", "[2]", "Next", 1, 0),
            ("go_usage_outside_build_mentions", "[]", "", 0, 1),
        ] {
            queries.push(pin(
                name,
                super::super::resolution_operation::go_outside_build::GO_OUTSIDE_BUILD_MENTIONS_SQL,
                vec![
                    text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    integer(1),
                    integer(1),
                    digest(1),
                    digest(2),
                    text("[1]"),
                    text(destination_ids),
                    text(destination),
                    integer(0),
                    integer(rename),
                    text("p/"),
                    text("p/plain.go"),
                    integer(1),
                    digest(3),
                    integer(rename),
                    integer(old_exported),
                ],
            ));
        }
        queries.push(pin(
            "go_point_binding_receiver_anchor",
            super::super::resolution_operation::go_receiver_anchor::GO_POINT_BINDING_RECEIVER_ANCHOR,
            vec![integer(1), integer(12), integer(16)],
        ));
        queries.push(pin(
            "go_reverse_transient_target_exports",
            super::super::resolution_operation::go_reverse_rows::GO_REVERSE_TRANSIENT_TARGET_EXPORTS_SQL,
            vec![
                integer(1),
                text("[[1,1]]"),
                text("[[1,\"type\"]]"),
            ],
        ));
        queries.push(pin(
            "go_reverse_transient_alias_exports",
            super::super::resolution_operation::go_reverse_rows::GO_REVERSE_TRANSIENT_ALIAS_EXPORTS_SQL,
            vec![
                integer(1),
                text("[[1,\"type\"]]"),
                integer(1),
                text("go"),
                integer(1),
                text("workspace"),
                integer(1),
                integer(1),
                text("go-epoch"),
                integer(3),
                digest(1),
                text("[[1,1]]"),
            ],
        ));
        queries.push(pin(
            "go_reverse_qualified_import",
            super::super::resolution_operation::go_reverse_rows::GO_REVERSE_QUALIFIED_IMPORT_SQL,
            vec![
                integer(1),
                integer(1),
                integer(1),
                text("[[1,\"pkg\"]]"),
                integer(1),
                text("go"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_reverse_dot_export_rows",
            super::super::resolution_operation::go_reverse_rows::go_reverse_dot_export_rows_sql(),
            vec![
                integer(1),
                integer(1),
                text("[[1,\"type\"]]"),
                text("workspace"),
                integer(1),
                integer(1),
                text("go-epoch"),
                integer(3),
                digest(1),
                text("[[1,1]]"),
                integer(1),
                integer(1),
                text("go"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_rename_target_units",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_TARGET_UNITS_SQL
                .as_str(),
            vec![integer(1), text("src/main.go")],
        ));
        queries.push(pin(
            "go_rename_local_name_conflict",
            super::super::resolution_lexical::RENAME_LOCAL_BINDINGS_SQL,
            vec![integer(1), text("[1,2]"), text("[1]")],
        ));
        queries.push(pin(
            "go_rename_exact_dots",
            super::super::resolution_operation::go_reverse_rows::go_reverse_dot_export_rows_sql(),
            vec![
                Value::Null,
                integer(1),
                text("[[1,\"type\"]]"),
                text("workspace"),
                integer(1),
                integer(1),
                text("go-epoch"),
                integer(3),
                digest(1),
                text("[[1,1]]"),
                integer(1),
                integer(1),
                text("go"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_rename_twin",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_TWIN_SQL,
            vec![integer(1), text("q/q.go"), integer(2)],
        ));
        queries.push(pin(
            "go_rename_recompiled_provider",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_RECOMPILED_PROVIDER_SQL,
            vec![integer(1), digest(1)],
        ));
        queries.push(pin(
            "go_rename_provider_test",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_PROVIDER_TEST_SQL,
            vec![integer(1), digest(1), text("q/q.go")],
        ));
        queries.push(pin(
            "go_rename_dot_importers",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_DOT_IMPORTERS_SQL,
            vec![text("[1,2]"), integer(1)],
        ));
        queries.push(pin(
            "go_rename_import_files",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_IMPORT_FILES_SQL,
            vec![text("[1,2]"), text(r#"[[3,"q/q.go"]]"#)],
        ));
        queries.push(pin(
            "go_rename_declarations",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_DECLARATIONS_SQL,
            vec![text("[1,2,3]"), text("[1,2,3,4,5]")],
        ));
        queries.push(pin(
            "go_rename_named_imports",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_NAMED_IMPORTS_SQL,
            vec![integer(1), integer(2), integer(0), integer(1), text("foo")],
        ));
        queries.push(pin(
            "go_rename_import_path",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_IMPORT_PATH_SQL,
            vec![integer(1); 2],
        ));
        queries.push(pin(
            "go_rename_package_name_conflict",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_PACKAGE_NAME_CONFLICT_SQL,
            vec![text("[1]"), text("[1]")],
        ));
        queries.push(pin(
            "go_rename_rebound_root_references",
            super::super::resolution_operation::go_reverse_rows::GO_RENAME_REBOUND_ROOT_REFERENCES_SQL.as_str(),
            vec![
                text("[1]"),
                text("[1]"),
                text("[[1,1]]"),
                text("[[1,1]]"),
                text("len"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "jvm_native_import_target_mounts",
            super::super::resolution_operation::jvm_context::JAVA_IMPORT_TARGET_MOUNTS,
            vec![text("dep")],
        ));
        queries.push(pin(
            "jvm_import_target_mounts",
            super::super::resolution_operation::jvm_context::JVM_IMPORT_TARGET_MOUNTS,
            vec![text("dep")],
        ));
        use super::super::resolution_operation::jvm_context;
        for (language_set, languages) in [
            ("all", [text("java"), text("kotlin"), text("scala")]),
            ("java_peers", [text("kotlin"), text("scala"), Value::Null]),
        ] {
            // Cassandra's two file plans use 60 and 146 distinct names.
            for arity in [1, 60, 146] {
                let names = serde_json::to_string(&(1..=arity).collect::<Vec<_>>()).unwrap();
                let mut params = vec![text("dep"), text(&names)];
                params.extend_from_slice(&languages);
                queries.push(pin(
                    format!("jvm_named_package_member_targets_{language_set}_{arity}"),
                    jvm_context::jvm_named_package_member_targets_sql(),
                    params,
                ));
            }
            let mut params = vec![text("dep"), text("[1]")];
            params.extend_from_slice(&languages);
            queries.push(pin(
                format!("jvm_named_package_member_presence_{language_set}"),
                jvm_context::jvm_named_package_member_presence_sql(),
                params,
            ));
            let mut params = vec![text("dep")];
            params.extend_from_slice(&languages);
            queries.push(pin(
                format!("jvm_package_member_uncertainty_{language_set}"),
                jvm_context::jvm_package_member_uncertainty_sql(),
                params,
            ));
        }
        for (language_set, languages) in [
            ("all", [text("java"), text("kotlin"), text("scala")]),
            ("java_peers", [text("kotlin"), text("scala"), Value::Null]),
            ("kotlin_peers", [text("java"), text("scala"), Value::Null]),
            ("scala_peers", [text("java"), text("kotlin"), Value::Null]),
        ] {
            let mut params = vec![text("dep")];
            params.extend_from_slice(&languages);
            queries.push(pin(
                format!("jvm_eligible_import_targets_{language_set}"),
                jvm_context::JVM_ELIGIBLE_IMPORT_TARGET_MOUNTS,
                params,
            ));
        }
        queries.push(pin(
            "scala_package_member_owners",
            super::super::selected_read::queries::jvm::SCALA_PACKAGE_MEMBER_OWNERS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "jvm_package_presence",
            jvm_context::jvm_package_presence_sql(),
            vec![text("dep")],
        ));
        queries.push(pin(
            "jvm_native_alias_member_by_blob",
            super::super::resolution_operation::jvm_context::SELECTED_JVM_ALIAS_BY_BLOB_AND_MEMBER,
            vec![integer(1), text("member")],
        ));
        queries.push(pin(
            "jvm_preparation_supertype_membership",
            jvm_context::JVM_SUPERTYPE_REFERENCE_MEMBERSHIP,
            vec![integer(1), text("[1,2,3]")],
        ));
        queries.push(pin(
            "import_token_metadata",
            super::super::resolution_operation::imports::IMPORT_TOKEN_METADATA,
            vec![
                integer(1),
                integer(1001),
                integer(1),
                integer(4294968297),
                Value::Null,
            ],
        ));
        queries.push(pin(
            "jvm_native_import_selector",
            super::super::resolution_operation::imports::SELECTED_IMPORT_SELECTOR,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "jvm_native_source_access",
            super::super::resolution_operation::jvm_context::SOURCE_ACCESS,
            vec![
                integer(1),
                integer(1),
                text("consumer/src/main/java/use/Caller.java"),
                integer(2),
                text("provider/src/main/java/dep/Target.java"),
            ],
        ));
        use super::super::resolution_operation::package_context;
        for (name, sql, params) in [
            (
                "native_package_references",
                package_context::ORDINARY_REFERENCES,
                vec![integer(0)],
            ),
            (
                "native_package_members",
                package_context::ORDINARY_MEMBERS,
                vec![integer(1), integer(1)],
            ),
            (
                "native_package_members_by_mount",
                package_context::ORDINARY_MEMBERS_BY_MOUNT,
                vec![integer(1)],
            ),
            (
                "native_stage_package_references",
                package_context::STAGED_PACKAGE_REFERENCES,
                vec![integer(0)],
            ),
            (
                "native_stage_package_members",
                package_context::STAGED_MEMBERS,
                vec![integer(1), integer(1)],
            ),
            (
                "native_stage_package_members_by_mount",
                package_context::STAGED_MEMBERS_BY_MOUNT,
                vec![integer(1)],
            ),
        ] {
            queries.push(pin(name, sql, params));
        }
        for arity in [1_u32, 64, 256] {
            use crate::analyzer::resolution::{SemanticId, SharedNameId};
            let requests = (0..arity)
                .map(|index| {
                    crate::analyzer::store::resolution_stage::lexical::semantic_cells(
                        if index % 2 == 0 {
                            SemanticId::operation_local((1_u64 << 53) + 3000 + u64::from(index))
                        } else {
                            SemanticId::shared_name(SharedNameId::per_request(3000 + index))
                        },
                    )
                })
                .collect::<Vec<_>>();
            queries.push(pin(
                if arity == 1 {
                    "stage_rust_reference_contexts".to_owned()
                } else {
                    format!("stage_rust_reference_contexts_{arity}")
                },
                crate::analyzer::store::resolution_stage::rust_context::REFERENCES_SQL,
                vec![text(
                    &serde_json::to_string(&requests).expect("Rust context request pairs"),
                )],
            ));
            queries.push(pin(format!("stage_lexical_prefix_spellings_{arity}"),
                crate::analyzer::store::resolution_stage::lexical_readers::REFERENCE_LOOKUP_SPELLINGS_SQL,
                vec![
                    text(&serde_json::to_string(&requests).expect("prefix pin parameters")),
                    text(&serde_json::to_string(&crate::analyzer::store::resolution_prepare::reference_lookup_namespace_codes(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                    )).expect("prefix namespace pin parameters")),
                ],
            ));
            queries.push(pin(format!("stage_go_reference_spellings_{arity}"),
                crate::analyzer::store::resolution_stage::lexical_readers::REFERENCE_LOOKUP_SPELLINGS_SQL,
                vec![
                    text(&serde_json::to_string(&requests).expect("Go spelling pin parameters")),
                    text(&serde_json::to_string(&crate::analyzer::store::resolution_prepare::go_reference_lookup_namespace_codes(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::TypeOrValue,
                    )).expect("Go namespace pin parameters")),
                ],
            ));
        }
        queries.push(pin(
            "selected_typed_shared_membership",
            crate::analyzer::store::resolution_typed::shared_membership_sql(
                crate::analyzer::store::resolution::TypedFactRelation::DeferredMemberOwnerLookup,
            ),
            vec![text("[[0,1]]")],
        ));
        let shared_membership_64 =
            serde_json::to_string(&(0..64).map(|ordinal| (ordinal, 1)).collect::<Vec<_>>())
                .expect("shared membership pin serializes");
        queries.push(pin(
            "selected_typed_shared_membership_64",
            crate::analyzer::store::resolution_typed::shared_membership_sql(
                crate::analyzer::store::resolution::TypedFactRelation::DeferredMemberOwnerLookup,
            ),
            vec![text(&shared_membership_64)],
        ));
        queries.extend([
            pin(
                "python_runtime_scope_at_path",
                crate::analyzer::store::python_runtime::PYTHON_RUNTIME_SCOPE_AT_PATH_SQL,
                vec![integer(1), text("src/pkg")],
            ),
            pin(
                "python_runtime_unresolved_scopes",
                crate::analyzer::store::python_runtime::PYTHON_RUNTIME_UNRESOLVED_SCOPES_SQL,
                vec![integer(1)],
            ),
            pin(
                "python_runtime_import_candidates",
                crate::analyzer::store::python_runtime::PYTHON_RUNTIME_IMPORT_CANDIDATES_SQL,
                vec![
                    integer(1),
                    integer(7),
                    text("pkg.module"),
                    text(&"a".repeat(64)),
                    text("python"),
                    integer(0),
                    integer(1),
                ],
            ),
            pin(
                "python_runtime_artifacts_for_environment",
                crate::analyzer::store::python_runtime::PYTHON_RUNTIME_ARTIFACTS_FOR_ENVIRONMENT_SQL,
                vec![integer(7), integer(1)],
            ),
            pin(
                "python_runtime_artifact_members",
                crate::analyzer::store::python_runtime::PYTHON_RUNTIME_ARTIFACT_MEMBERS_SQL,
                vec![integer(1), integer(9)],
            ),
            pin(
                "python_runtime_scope_frontiers",
                crate::analyzer::store::python_runtime::PYTHON_RUNTIME_SCOPE_FRONTIERS_SQL,
                vec![integer(1), integer(7), text("pkg.module")],
            ),
            pin(
                "python_runtime_unnamed_scope_frontiers",
                crate::analyzer::store::python_runtime::PYTHON_RUNTIME_UNNAMED_SCOPE_FRONTIERS_SQL,
                vec![integer(1), integer(7)],
            ),
            pin(
                "python_runtime_environment_source_scope",
                crate::analyzer::store::python_runtime::PYTHON_RUNTIME_ENVIRONMENT_SOURCE_SCOPE_SQL,
                vec![integer(7), integer(1)],
            ),
            pin(
                "python_runtime_declared_environment",
                crate::analyzer::store::python_runtime::PYTHON_RUNTIME_DECLARED_ENVIRONMENT_SQL,
                vec![integer(1), integer(7)],
            ),
        ]);
        for arity in [0, 1, 64, 256] {
            queries.push(pin(
                format!("selected_reference_gap_completions_{arity}"),
                crate::analyzer::store::resolution_lexical::reference_gap_completions_sql(),
                vec![
                    integer(0),
                    integer(0),
                    integer(1),
                    text(&serde_json::to_string(&(1..=arity).collect::<Vec<_>>()).unwrap()),
                    integer(crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference)),
                    integer(0),
                ],
            ));
        }
        queries.push(pin(
            "selected_reference_inventory_completion",
            crate::analyzer::store::resolution_stage::lexical_readers::reference_inventory_completion_sql(),
            vec![text("[10]"), integer(0), integer(15)],
        ));
        queries.push(pin(
            "selected_ordinary_reverse_gap_rows",
            crate::analyzer::store::resolution_lexical::ordinary_reverse_gap_rows_sql(),
            vec![
                text("[]"),
                text("[]"),
                integer(0),
                text("[10]"),
                integer(15),
            ],
        ));
        queries.push(pin(
            "frontier_source_ready",
            crate::analyzer::store::resolution_typed::FRONTIER_SOURCE_READY_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "structural_recovered_regions",
            crate::analyzer::store::STRUCTURAL_RECOVERED_REGIONS_SQL,
            vec![
                integer(1),
                text(&crate::analyzer::store::callable_kind_codes_json()),
            ],
        ));
        queries.push(pin("stage_lexical_ordinary_completion_suppression",
            crate::analyzer::store::resolution_stage::lexical_readers::ORDINARY_COMPLETION_SUPPRESSION_SQL,
            vec![Value::Integer(crate::analyzer::store::resolution_stage::codec::encode_semantic(crate::analyzer::resolution::SemanticId::local(0,0))),
                Value::Integer(crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference))],
        ));
        queries.push(pin(
            "stage_capsule_membership",
            crate::analyzer::store::resolution_stage::CAPSULE_MEMBERSHIP_QUERY,
            vec![Value::Integer(1), Value::Integer(4095)],
        ));
        queries.push(pin(
            "stage_admission_counts_match",
            super::super::resolution_stage::ADMISSION_COUNTS_MATCH_SQL,
            vec![
                integer(1),
                text(
                    &serde_json::to_string(
                        &vec![0; super::super::resolution::RESOLUTION_MANIFEST_COUNT_COLUMNS.len()],
                    )
                    .expect("manifest counts JSON"),
                ),
                integer(super::super::resolution::RESOLUTION_MANIFEST_COUNT_COLUMNS.len() as i64),
            ],
        ));
        queries.push(pin(
            "stage_single_admission_validation",
            super::super::resolution_stage::single_admission_validation_sql(),
            vec![integer(1)],
        ));
        queries.push(pin(
            "stage_all_admissions_validation",
            super::super::resolution_stage::admission_validation_sql(),
            vec![],
        ));
        queries.push(pin(
            "stage_typed_frontiers",
            crate::analyzer::store::resolution_stage::TYPED_FRONTIER_QUERY,
            vec![text("[[17,null]]")],
        ));
        queries.push(pin(
            "stage_typed_observations",
            crate::analyzer::store::resolution_stage::TYPED_OBSERVATION_QUERY,
            vec![text("[[17,null]]")],
        ));
        queries.push(pin(
            "stage_typed_property_gap_reasons",
            crate::analyzer::store::resolution_stage::TYPED_PROPERTY_GAP_REASON_QUERY,
            vec![text("[[17,null]]")],
        ));
        // These are the production batch seeks, including both semantic
        // namespace bindings. The operator context installs the real TEMP DDL.
        for (family, sql, spaces) in [
            (
                "semantics",
                super::super::resolution_stage::allocation::SEMANTICS_SQL,
                &[0, 1][..],
            ),
            (
                "nodes",
                super::super::resolution_stage::allocation::NODES_SQL,
                &[0][..],
            ),
            (
                "paths",
                super::super::resolution_stage::allocation::PATHS_SQL,
                &[0][..],
            ),
        ] {
            for &shared in spaces {
                for arity in [1, 64, 256] {
                    let requests = (0..arity)
                        .map(|key: i64| {
                            let mut digest = [0_u8; 32];
                            digest[..8].copy_from_slice(&key.to_le_bytes());
                            serde_json::json!([
                                1,
                                super::super::resolution_lexical::hex_digest(digest),
                                shared
                            ])
                        })
                        .collect::<Vec<_>>();
                    queries.push(pin(
                        format!("stage_allocation_{family}_{shared}_{arity}"),
                        sql,
                        vec![text(
                            &serde_json::to_string(&requests).expect("allocation pin parameters"),
                        )],
                    ));
                }
            }
        }
        use super::super::resolution_operation::native_units;
        // Replay the inline readers verbatim, including Rust line continuations.
        // Parse once since each named lookup builds the complete registry.
        static INLINE: std::sync::LazyLock<Vec<PinnedQuery>> = std::sync::LazyLock::new(|| {
            use syn::visit::Visit;
            struct Digests(Vec<PinnedQuery>);
            impl Visit<'_> for Digests {
                fn visit_lit_str(&mut self, literal: &syn::LitStr) {
                    let sql = literal.value();
                    if !sql.contains("resolution_semantic_catalog")
                        || !sql.contains("identity_digest=?")
                    {
                        return;
                    }
                    let digest = Value::Blob(vec![0; 32]);
                    let pair = vec![integer(1), digest.clone()];
                    let (name, params) = if sql.contains("call_identity.identity_digest=?2") {
                        ("typed_callee", pair)
                    } else if sql.starts_with("SELECT local_key FROM resolution_semantic_catalog") {
                        ("python_demand_token", pair)
                    } else if sql.starts_with("WITH matched(semantic_key)") {
                        (
                            "python_member_reference",
                            vec![integer(1), integer(1), digest],
                        )
                    } else if sql.starts_with("SELECT obligation.callee_reference") {
                        ("rust_closure_callee", pair)
                    } else if sql.starts_with("SELECT EXISTS(") {
                        ("python_member_exists", pair)
                    } else if sql.starts_with("SELECT json_array_length(") {
                        ("python_member_counts", vec![integer(1), digest, integer(1)])
                    } else if sql.starts_with("SELECT argument.kind,") {
                        (
                            "python_member_arguments",
                            vec![integer(1), digest, integer(1)],
                        )
                    } else {
                        panic!("unclassified resolution_semantic_catalog digest SQL: {sql}");
                    };
                    self.0.push(pin(name, sql, params));
                }
            }
            let mut digests = Digests(Vec::new());
            for source in [
                include_str!("resolution_typed.rs"),
                include_str!("resolution_operation/python_demand.rs"),
                include_str!("resolution_operation/rust_closure_literals.rs"),
                include_str!("python_member_rows.rs"),
            ] {
                digests.visit_file(&syn::parse_file(source).unwrap());
            }
            let mut found: Vec<&str> = digests.0.iter().map(|q| q.name.as_str()).collect();
            found.sort_unstable();
            assert_eq!(
                found,
                [
                    "python_demand_token",
                    "python_member_arguments",
                    "python_member_counts",
                    "python_member_exists",
                    "python_member_reference",
                    "rust_closure_callee",
                    "typed_callee",
                ]
            );
            digests.0
        });
        for query in INLINE.iter() {
            queries.push(pin(&query.name, &query.sql, query.params.clone()));
        }
        queries.push(pin(
            "selected_public_diagnostic_site_key",
            native_units::SELECTED_PUBLIC_DIAGNOSTIC_SITE_KEY_SQL,
            vec![integer(1), integer(7)],
        ));
        queries.push(pin(
            "semantic_by_digest",
            super::super::resolution_prepare::authority_rows::SEMANTIC_FOR_IDENTITY_SQL,
            vec![integer(1), Value::Blob(vec![0; 32])],
        ));
        queries.push(pin(
            "stage_path_identity_by_runtime",
            super::super::resolution_lexical::STAGED_PATH_IDENTITY_SQL,
            vec![integer(1), integer((1_i64 << 32) + (1 << 31))],
        ));
        queries.push(pin(
            "rust_impl_children",
            super::super::rust_impl_children::sql(),
            vec![Value::Null; 13],
        ));
        queries.push(pin(
            "rust_impl_children_gaps",
            super::super::rust_impl_children::gaps_sql(),
            vec![Value::Null; 11],
        ));
        queries.push(pin(
            "rust_impl_children_owners",
            super::super::rust_impl_children::owners_sql(),
            vec![Value::Null; 11],
        ));
        queries.push(pin(
            "rust_impl_children_owner_scope",
            super::super::rust_impl_children::owner_scope_sql(),
            vec![Value::Null; 10],
        ));
        queries.push(pin(
            "rust_inventory_occurrences",
            super::super::rust_inventory::OCCURRENCES,
            vec![text("Clone")],
        ));
        queries.push(pin(
            "rust_inventory_aliases",
            super::super::rust_inventory::ALIASES,
            vec![text("Clone")],
        ));
        queries.push(pin(
            "rust_inventory_imports",
            super::super::rust_inventory::IMPORTS,
            vec![text("Clone")],
        ));
        queries.push(pin(
            "rust_inventory_unresolved",
            super::super::rust_inventory::UNRESOLVED,
            vec![text("Deref")],
        ));
        queries.push(pin(
            "rust_direct_importers_for_member",
            super::super::rust_unit_summaries::DIRECT_IMPORTERS_FOR_MEMBER_SQL,
            vec![
                text(OID),
                text("src/lib.rs"),
                text(r#"[["Item","crate::Item"]]"#),
            ],
        ));
        queries.push(pin(
            "rust_inventory_readiness",
            super::super::rust_inventory::readiness_sql(),
            vec![Value::Blob(
                super::super::rust_unit_summaries::rust_unit_summary_derivation_identity().to_vec(),
            )],
        ));
        queries.extend(root_terminal_demand_queries());
        queries.extend(
            crate::analyzer::store::rust_crates::sql_pins()
                .into_iter()
                .chain(crate::analyzer::store::resolution_operation::rust_crate_point_sql_pins())
                .map(|(name, sql, parameters)| {
                    let bindings = if name.starts_with("rust_claim_") {
                        let workspace = text(&"a".repeat(64));
                        let producer =
                            Value::Blob(super::super::rust_crates::derivation_identity().to_vec());
                        if name == "rust_claim_input_carry" {
                            vec![
                                workspace,
                                integer(0),
                                text("p000/Cargo.toml"),
                                integer(10),
                                producer,
                                integer(1),
                                Value::Blob(vec![9; 32]),
                            ]
                        } else if matches!(name, "rust_claim_remove" | "rust_claim_add")
                            || name.starts_with("rust_claim_projection_")
                        {
                            vec![workspace, integer(0), integer(10), producer]
                        } else {
                            vec![
                                workspace,
                                integer(0),
                                if name == "rust_claim_unit_delta" {
                                    Value::Blob(vec![7; 32])
                                } else {
                                    text("probe/shared.rs")
                                },
                                integer(10),
                                producer,
                            ]
                        }
                    } else if matches!(
                        name,
                        "rust_crate_selected_units_at_path"
                            | "rust_crate_selected_detached_at_path"
                    ) {
                        // The detached-root selection looks up each candidate
                        // path in the selected publication.
                        vec![
                            text(&"a".repeat(64)),
                            integer(0),
                            text("src/lib.rs"),
                            Value::Blob(super::super::rust_crates::derivation_identity().to_vec()),
                        ]
                    } else if name == "rust_detached_uncertain_cargo_claim" {
                        vec![text("src/lib.rs"), text("src/lib.rs")]
                    } else if name == "rust_binding_seed_paths" {
                        vec![text("2021")]
                    } else if name == "rust_global_summary_candidates" {
                        vec![
                            Value::Blob(vec![0x11; 32]),
                            Value::Blob(
                                super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                                    .to_vec(),
                            ),
                        ]
                    } else if name == "rust_global_summary_frontiers" {
                        vec![integer(1), Value::Blob(vec![0x11; 32])]
                    } else if name == "rust_barrier_stage_frontiers" {
                        vec![
                            text(&"a".repeat(64)),
                            integer(0),
                            integer(10),
                            Value::Blob(super::super::rust_crates::derivation_identity().to_vec()),
                            Value::Blob(
                                super::super::rust_frontier_evidence::producer_identity().to_vec(),
                            ),
                        ]
                    } else if name == "rust_barrier_frontier_transitions" {
                        vec![
                            text(&"a".repeat(64)),
                            integer(0),
                            integer(10),
                            Value::Blob(super::super::rust_crates::derivation_identity().to_vec()),
                        ]
                    } else if name == "rust_barrier_frontier_membership" {
                        vec![
                            text(&"a".repeat(64)),
                            integer(0),
                            integer(10),
                            Value::Blob(super::super::rust_crates::derivation_identity().to_vec()),
                            text(r#"["rust_crate_containers_all"]"#),
                        ]
                    } else if name == "rust_foreign_summary_diff" {
                        vec![
                            digest(1),
                            digest(2),
                            Value::Blob(super::super::rust_crates::derivation_identity().to_vec()),
                        ]
                    } else if name == "rust_frontier_changed_footprints" {
                        vec![text("[1]")]
                    } else if name == "rust_declaration_placements_for_file" {
                        vec![
                            text("src/lib.rs"),
                            Value::Blob(super::super::rust_crates::derivation_identity().to_vec()),
                            text("src/lib.rs"),
                        ]
                    } else if name == "rust_declaration_selected_topology_roots" {
                        vec![Value::Blob(
                            super::super::rust_crates::derivation_identity().to_vec(),
                        )]
                    } else if name == "rust_point_imported_macro_definition" {
                        vec![text("src/lib.rs"), integer(100), text("foo")]
                    } else if name == "rust_point_unresolved_trait_impl_files" {
                        vec![
                            text("Unbound"),
                            Value::Blob(
                                super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                                    .to_vec(),
                            ),
                        ]
                    } else if matches!(
                        name,
                        "rust_declaration_named_mounts" | "rust_declaration_named_gaps"
                    ) {
                        vec![text(r#"[[1,"crate"],[1,"crate::foo"]]"#)]
                    } else if name == "rust_point_external_type_identity" {
                        vec![integer(1), integer(7), integer(3)]
                    } else if name == "rust_point_scopes" {
                        vec![integer(1), integer(10)]
                    } else {
                        vec![Value::Null; parameters]
                    };
                    pin(name, sql, bindings)
                }),
        );
        queries.push(pin(
            "rust_unseeked_owner",
            super::super::relational_query::rust_unseeked_owner_sql(),
            vec![
                text(r#"[[1,"Foo","crate",0]]"#),
                text(r#"["src/lib.rs"]"#),
                text("bar"),
                text("demo.Foo"),
            ],
        ));
        queries.push(pin(
            "rust_unit_manifest_binding",
            crate::analyzer::store::rust_crates::RUST_UNIT_MANIFEST_BINDING_SQL,
            vec![
                Value::Text(format!("{:064}", 0)),
                Value::Integer(0),
                Value::Blob(vec![0; 32]),
                Value::Integer(2),
                text("cargo"),
                Value::Blob(vec![1; 32]),
            ],
        ));
        queries.push(pin(
            "rust_manifest_binding_newer_receipt",
            crate::analyzer::store::rust_crates::RUST_MANIFEST_BINDING_NEWER_RECEIPT_SQL,
            vec![
                Value::Text(format!("{:064}", 0)),
                Value::Integer(0),
                Value::Integer(2),
                text("detached"),
            ],
        ));
        queries.push(pin(
            "rust_roster_failure_scopes",
            super::super::RUST_ROSTER_FAILURE_SCOPES_SQL,
            vec![
                text(&"0".repeat(64)),
                integer(0),
                integer(1),
                Value::Blob(vec![0; 32]),
            ],
        ));
        queries.push(pin(
            "rust_detached_failure_scopes",
            crate::analyzer::store::rust_crates::DETACHED_FAILURE_SCOPES_SQL,
            vec![text("[1,64]"), text("[1]")],
        ));
        queries.push(pin(
            "rust_manifest_binding_open",
            crate::analyzer::store::rust_crates::RUST_MANIFEST_BINDING_OPEN_SQL,
            vec![Value::Text(format!("{:064}", 0)), Value::Integer(0)],
        ));
        queries.push(pin(
            "rust_crate_reconciliation_current",
            crate::analyzer::store::rust_crates::SQL_RUST_CRATE_RECONCILIATION_CURRENT,
            vec![
                Value::Text(format!("{:064}", 0)),
                Value::Integer(0),
                Value::Integer(2),
                Value::Blob(vec![1; 32]),
            ],
        ));
        queries.push(pin(
            "rust_crate_later_publication",
            crate::analyzer::store::rust_crates::SQL_RUST_CRATE_LATER_PUBLICATION,
            vec![
                Value::Text(format!("{:064}", 0)),
                Value::Integer(0),
                Value::Integer(2),
            ],
        ));
        // Four observed reader shapes: ordinary type/value exports, a macro
        // lookup and a crate-root alias. Use bound values rather than NULL.
        let targets = concat!(
            include_str!("resolution_operation/rust_crate_point_targets.sql"),
            "SELECT summary_id, module_path, name FROM targets"
        );
        for (shape, namespace, module, name) in [
            ("type", "type", "crate", "Item"),
            ("value", "value", "crate::child", "target"),
            ("macro", "macro", "crate::child", "chosen"),
            ("root", "type", "crate", "self"),
        ] {
            queries.push(pin(
                format!("rust_point_targets_{shape}"),
                targets,
                vec![
                    Value::Integer(1),
                    text(module),
                    text(namespace),
                    text(name),
                    Value::Integer(1),
                    text(module),
                ],
            ));
        }
        queries.push(pin(
            "rust_crate_module_walk",
            crate::analyzer::store::rust_crates::MODULE_WALK_SQL.as_str(),
            vec![text("app/src/lib.rs"), text("[\"test\"]")],
        ));
        queries.extend([
            pin(
                "rust_own_trait_endpoint_name",
                super::super::rust_unit_summaries::staged_own_trait_endpoint_name_sql(),
                vec![digest(0), text("crate"), text("Census")],
            ),
            pin(
                "rust_foreign_trait_endpoint_name",
                super::super::rust_unit_summaries::TRAIT_ENDPOINT_NAME_SQL,
                vec![integer(1), text("crate"), text("Census")],
            ),
            pin(
                "rust_staged_declaration_identity",
                super::super::rust_unit_summaries::staged::sql(
                    super::super::rust_unit_summaries::STAGED_DECLARATION_IDENTITY_SQL,
                ),
                vec![
                    digest(0),
                    text("crate"),
                    text("type"),
                    text("Census"),
                    integer(1),
                    integer(1),
                ],
            ),
            pin(
                "rust_drop_inventory_answer",
                include_str!("rust_drop_inventory_answer.sql"),
                vec![digest(0)],
            ),
        ]);
        queries.push(pin(
            "rust_copy_absence",
            crate::analyzer::store::rust_copy_absence::RUST_COPY_ABSENCE_SQL,
            vec![
                Value::Blob(vec![0; 32]),
                Value::Blob(vec![0; 32]),
                text("crate"),
                Value::Blob(vec![0; 32]),
            ],
        ));
        queries.push(pin(
            "rust_copy_absence_question",
            crate::analyzer::store::rust_copy_absence::RUST_COPY_ABSENCE_QUESTION_SQL,
            vec![
                text("resource.rs"),
                text("0000000000000000000000000000000000000000"),
                Value::Integer(0),
                Value::Integer(1),
            ],
        ));
        queries.push(pin(
            "rust_drop_inventory_answer",
            include_str!("rust_drop_inventory_answer.sql"),
            vec![digest(0)],
        ));
        queries.push(pin(
            "rust_drop_inventory_question",
            include_str!("rust_drop_inventory_question.sql"),
            vec![
                text("src/lib.rs"),
                text("0000000000000000000000000000000000000000"),
                integer(0),
                integer(1),
            ],
        ));
        // The publication compare reads the persisted rows by their key prefix
        // (workspace, generation, input_digest); the staged side is a parameter.
        queries.push(pin(
            "rust_feature_projection_unchanged",
            crate::analyzer::store::rust_feature_projections::UNCHANGED_SQL,
            vec![
                text("workspace"),
                integer(1),
                Value::Blob(vec![0; 32]),
                text("[]"),
                text("[]"),
            ],
        ));
        queries.push(pin(
            "rust_crate_item_macro_decisions",
            crate::analyzer::store::rust_crates::ITEM_MACRO_DECISIONS_SQL.as_str(),
            vec![text("[]"), text("[]"), text("[]")],
        ));
        // The textual-macro module walk, pinned with a real `rel_path` rather
        // than NULL: these are the statements the index
        // the summary placement indexes support, and what a plan pin has to
        // show is that the path is sought and not scanned.
        use crate::analyzer::store::resolution_operation::rust_crate_context as macro_walk;
        queries.extend([
            pin(
                "rust_macro_walk_ancestry",
                macro_walk::MACRO_WALK_ANCESTRY,
                vec![text("[\"app/src/lib.rs\",\"app/src/child.rs\"]")],
            ),
            pin(
                "rust_macro_walk_child_module_files",
                macro_walk::MACRO_WALK_CHILD_MODULE_FILES,
                vec![
                    text("app/src/lib.rs"),
                    text("child"),
                    Value::Null,
                    Value::Integer(1),
                ],
            ),
            pin(
                "rust_macro_included_file",
                macro_walk::MACRO_INCLUDED_FILE,
                vec![text("app/src/lib.rs"), text("generated.rs")],
            ),
            pin(
                "rust_macro_include_starts",
                macro_walk::MACRO_INCLUDE_STARTS,
                vec![text("app/src/lib.rs")],
            ),
            pin(
                "rust_macro_host_files",
                macro_walk::MACRO_HOST_FILES,
                vec![text("app/src/generated.rs")],
            ),
        ]);
        use crate::analyzer::store::resolution_operation::rust_reverse_rows as reverse;
        queries.extend([
            pin(
                "rust_reverse_member_owner_site",
                reverse::MEMBER_OWNER_SITE_SQL,
                vec![integer(1), integer(1)],
            ),
            pin(
                "rust_reverse_definition_blob",
                crate::analyzer::store::selected_definition::SELECTED_DEFINITION_BLOB_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_reverse_definition_semantics",
                crate::analyzer::store::selected_definition::DEFINITION_SEMANTICS_SQL.as_str(),
                vec![integer(1)],
            ),
            pin(
                "rust_reverse_base_target_activation",
                reverse::BASE_TARGET_ACTIVATION_SQL,
                vec![integer(1), integer(1)],
            ),
            pin(
                "rust_reverse_masked_blob",
                reverse::MASKED_BLOB_SQL,
                vec![text("src/lib.rs")],
            ),
            pin(
                "rust_reverse_blob_definition_site",
                reverse::BLOB_DEFINITION_SITE_SQL,
                vec![integer(1), integer(1)],
            ),
            pin(
                "rust_reverse_trusted_field_reference",
                reverse::MEMBER_REFERENCE_PROVENANCE_SQL,
                vec![
                    text("src/lib.rs"),
                    integer(7),
                    integer(super::super::resolution_prepare::resolution_rows::namespace_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Value,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::MemberReference,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::MalformedSyntax,
                        ),
                    )),
                    integer(i64::from(super::super::source_facts::provenance_code(
                        brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::PrimaryNode,
                    ))),
                    integer(super::super::resolution_prepare::resolution_rows::namespace_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Callable,
                    )),
                ],
            ),
            pin("rust_inactive_macro_site", reverse::inactive::MACRO_SITE_SQL, vec![integer(1),integer(10),text("[]")]),
            pin("rust_inactive_qualified_route", reverse::inactive::QUALIFIED_ROUTE_SQL, vec![integer(1),integer(2),integer(0)]),
            pin("rust_inactive_active_own_module", reverse::inactive::ACTIVE_OWN_MODULE_SQL, vec![integer(1),text("crate::other"),integer(2)]),
            pin("rust_inactive_local_shadow", reverse::inactive::LOCAL_SHADOW_SQL, vec![integer(1),integer(2)]),
            pin("rust_inactive_paths", reverse::inactive::INACTIVE_PATHS_SQL, vec![text("[\"src/win.rs\"]")]),
            pin("rust_inactive_extern_dependency", reverse::inactive::EXTERN_DEPENDENCY_SQL, vec![integer(1),text("other"),integer(2),text("crate")]),
            pin("rust_inactive_presence", reverse::inactive::presence_sql(), vec![]),
            pin("rust_inactive_candidates", reverse::inactive::candidates_sql(), vec![integer(1), text("[]"), text("[\"target\"]")]),
            pin("rust_inactive_ancestors", reverse::inactive::ANCESTORS_SQL, vec![integer(1), text("src/win.rs"), rusqlite::types::Value::Blob(vec![0; 32])]),
            pin("rust_inactive_sites", reverse::inactive::SITES_SQL, vec![integer(1), text("[\"target\"]")]),
            pin("rust_inactive_shadow", reverse::inactive::SHADOW_SQL, vec![integer(1), text("target"), integer(10), integer(2),integer(1),integer(2)]),
            pin(
                "rust_reverse_site_cfg",
                reverse::SITE_CFG_SQL,
                vec![text("src/lib.rs"), integer(7)],
            ),
            pin(
                "rust_macro_textual_hazards",
                super::super::resolution_operation::rust_textual_macro::HAZARDS_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_reverse_macro_textual_closure",
                reverse::MACRO_TEXTUAL_CLOSURE_SQL,
                vec![
                    integer(1),
                    integer(7),
                    text("forward_to_deserialize_any"),
                    integer(1),
                    integer(super::super::source_facts::rust_items::RUST_MACRO_FACTS_VERSION),
                    integer(super::super::source_facts::rust_items::RUST_MACRO_CONTEXTS_VERSION),
                    text("[\"forward_to_deserialize_any\",\"concat\",\"file\",\"vec\"]"),
                    integer(1),
                ],
            ),
            pin(
                "rust_reverse_macro_frontier_named_definitions",
                reverse::MACRO_FRONTIER_NAMED_DEFINITIONS_SQL,
                vec![text("file")],
            ),
            pin(
                "rust_reverse_macro_frontier_bindings",
                reverse::MACRO_FRONTIER_BINDINGS_SQL,
                vec![integer(1), integer(1), integer(7), integer(0)],
            ),
            pin(
                "rust_reverse_macro_frontier_declarations",
                reverse::MACRO_FRONTIER_DECLARATIONS_SQL,
                vec![integer(1), integer(7), text("[\"target\"]")],
            ),
            pin(
                "rust_reverse_macro_dependency_identity",
                reverse::MACRO_FRONTIER_DEPENDENCY_IDENTITY_SQL,
                vec![
                    integer(1),
                    text("proptest"),
                    text("[\"1.11.0\"]"),
                    text("4b45fcc2344c680f5025fe57779faef368840d0bd1f42f216291f0dc4ace4744"),
                ],
            ),
            pin(
                "rust_reverse_macro_crate_named_definition",
                reverse::MACRO_FRONTIER_CRATE_NAMED_DEFINITION_SQL,
                vec![integer(1), text("file")],
            ),
            pin(
                "rust_reverse_macro_crate_unnamed_definition",
                reverse::MACRO_FRONTIER_CRATE_UNNAMED_DEFINITION_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_reverse_call_arity",
                reverse::CALL_ARITY_SQL,
                vec![integer(1), integer(7)],
            ),
            pin(
                "rust_reverse_call_shape",
                reverse::CALL_SHAPE_SQL,
                vec![
                    text("src/lib.rs"), integer(7), text("[[0,1]]"),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::CallableReference,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::MemberReference,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::namespace_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Callable,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::code(
                        brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_ENGINE_RULE_KINDS,
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionEngineRuleKind::ArgumentCoercionFilter,
                    )),
                    integer(i64::from(super::super::source_facts::provenance_code(
                        brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::PrimaryNode,
                    ))),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedCallApplicability,
                        ),
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ValueReference,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::UnsupportedExpression,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::UnsupportedRoute,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::SyntheticReference,
                    )),
                ],
            ),
            pin(
                "rust_graph_definitions",
                crate::analyzer::store::resolution_operation::RUST_GRAPH_DEFINITIONS_SQL,
                vec![],
            ),
            pin(
                "rust_reverse_caller_roots",
                reverse::CALLER_ROOTS_SQL,
                vec![text("src/lib.rs")],
            ),
            pin(
                "rust_reverse_contract_owner",
                reverse::CONTRACT_OWNER_SQL,
                vec![integer(0), integer(0)],
            ),
            pin(
                "rust_reverse_reference_lookup_blobs",
                reverse::REFERENCE_LOOKUP_BLOBS_SQL,
                vec![digest(0)],
            ),
            pin(
                "rust_reverse_target_activation",
                reverse::BASE_TARGET_ACTIVATION_SQL,
                vec![integer(0), integer(0)],
            ),
            pin(
                "rust_reverse_definition_site",
                reverse::DEFINITION_SITE_SQL,
                vec![integer(0), integer(0)],
            ),
            pin(
                "rust_reverse_root_references",
                reverse::ROOT_REFERENCES_SQL,
                vec![digest(0), text("crate"), text("target"), digest(0), digest(0)],
            ),
            pin(
                "rust_reverse_imports",
                reverse::IMPORTS_SQL,
                vec![digest(0), text("crate"), text("X"), text("value")],
            ),
            pin(
                "rust_reverse_globs",
                reverse::GLOBS_SQL,
                vec![digest(0), text("crate")],
            ),
            pin(
                "rust_reverse_module_sources",
                reverse::MODULE_SOURCES_SQL,
                vec![digest(0), text("crate")],
            ),
            pin(
                "rust_reverse_locators",
                reverse::LOCATORS_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_reverse_textual_macro_sources",
                reverse::TEXTUAL_MACRO_SOURCES_SQL,
                vec![integer(1)],
            ),
            pin(
                "rust_reverse_gap_candidate_sites",
                reverse::GAP_CANDIDATE_SITES_SQL,
                vec![
                    integer(1),
                    text("[[\"target\",\"callable\"]]"),
                    integer(1),
                    text("[1]"),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::MemberReference,
                    )),
                    integer(1),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::CallableReference,
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::MacroArgument,
                        ),
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnexpandedItemMacro,
                        ),
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnexpandedImplMacro,
                        ),
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedScopeOrBinder,
                        ),
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedExpression,
                        ),
                    )),
                    integer(1),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::MalformedSyntax,
                        ),
                    )),
                ],
            ),
            pin(
                "rust_reverse_target_scoped_inventory_gaps",
                reverse::target_scoped_reference_inventory_gaps_sql(),
                vec![
                    integer(1),
                    text("[[\"target\",\"callable\"]]"),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference,
                    )),
                    integer(1 << 31),
                    text("[]"),
                    integer(1),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::CallableReference,
                    )),
                    text("[]"),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface,
                        ),
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedCallApplicability,
                        ),
                    )),
                    integer(0), integer(0), integer(0), text("[]"),
                ],
            ),
            pin(
                "rust_reverse_gap_candidate_reasons",
                reverse::GAP_CANDIDATE_REASONS_SQL,
                vec![integer(1), integer(1), integer(2), integer(3)],
            ),
            pin(
                "rust_reverse_initial_gap_locators",
                reverse::initial_reference_inventory_gap_locators_sql(),
                vec![
                    integer(1),
                    text("[[\"target\",\"callable\"]]"),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference,
                    )),
                    integer(1 << 31),
                    text("[]"),
                    integer(1),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::CallableReference,
                    )),
                    text("[]"),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface,
                        ),
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedCallApplicability,
                        ),
                    )),
                    integer(super::super::resolution_prepare::resolution_rows::code(
                        brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_ENGINE_RULE_KINDS,
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionEngineRuleKind::ArgumentCoercionFilter,
                    )),
                    integer(i64::from(super::super::source_facts::provenance_code(
                        brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::PrimaryNode,
                    ))),
                    integer(super::super::resolution_prepare::resolution_rows::site_kind_code(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::MemberReference,
                    )),
                    text("[]"),
                ],
            ),
            pin(
                "rust_unenumerable_member_dispatch",
                super::super::resolution_lexical::RUST_UNENUMERABLE_MEMBER_DISPATCH_SQL,
                vec![integer(1), integer(1)],
            ),
        ]);
        // Pin both admitted and unrestricted bindings of the same statement.
        let mut broad_gap_params = queries
            .iter()
            .find(|query| query.name == "rust_reverse_gap_candidate_sites")
            .expect("restricted Rust reverse gap pin")
            .params
            .clone();
        broad_gap_params[2] = integer(0);
        broad_gap_params[3] = text("[]");
        queries.push(pin(
            "rust_reverse_gap_candidate_sites_broad",
            reverse::GAP_CANDIDATE_SITES_SQL,
            broad_gap_params,
        ));
        queries.extend([
            pin("rust_reverse_exports", include_str!("rust_reverse_exports.sql"), vec![integer(1), integer(0), text("src/lib.rs")]),
            pin("rust_blob_placement_activity", crate::analyzer::store::resolution_operation::rust_crate_access::BLOB_PLACEMENT_ACTIVITY, vec![text("[1,2,3]")]),
            pin("rust_unit_summaries::rust_unit_placement_activity", super::super::rust_unit_summaries::route_questions::rust_unit_placement_activity_sql(), vec![Value::Blob(super::super::rust_unit_summaries::rust_unit_summary_derivation_identity().to_vec()), Value::Blob(vec![0; 32])]),
            pin("rust_route_unit_summary_referrer", "SELECT 1 FROM rust_package_route_unit_inputs WHERE summary_id = ?1 LIMIT 1", vec![integer(1)]),
        ]);

        // Milestone 6's checkpoint (lane PK). The path read is a primary-key
        // seek and the two identity reads are seeks on `resolution_identities`'
        // own keys, so none of them needs an index of its own or an
        // `INDEXED BY`; what the pins assert is that the JSON array drives the
        // seek instead of being joined against a scan of the table.
        use crate::analyzer::store::resolution_prepare::resolution_rows as rows;
        queries.extend([
            pin(
                "jvm_alias_owner_surface_by_identity",
                crate::analyzer::store::resolution_prepare::authority_rows::NODE_FOR_IDENTITY_SQL,
                vec![integer(1), digest(0)],
            ),
            pin(
                "jvm_alias_stage_owner_surface_by_identity",
                crate::analyzer::store::resolution_stage::lexical_readers::NODE_IDENTITIES_SQL,
                vec![text(
                    r#"[[0,"0000000000000000000000000000000000000000000000000000000000000000"]]"#,
                )],
            ),
            pin(
                "resolution_paths_by_key",
                rows::RESOLUTION_PATHS_BY_KEY_SQL,
                vec![integer(1), text("[0]")],
            ),
            pin(
                "stage_hydrate_paths",
                crate::analyzer::store::resolution_stage::lexical_readers::HYDRATE_PATHS_SQL,
                vec![text("[[0,1]]")],
            ),
            pin(
                "resolution_identity_recipes",
                rows::RESOLUTION_IDENTITY_RECIPES_SQL,
                vec![text(
                    "[\"0000000000000000000000000000000000000000000000000000000000000000\"]",
                )],
            ),
        ]);

        // Port block 2 (lane CM). The two candidate-match statements name
        // their index, because the planner has no statistics on a cache that
        // has not been `ANALYZE`d and would otherwise take the primary-key
        // prefix and scan the blob (lane LD). The site read is a primary-key
        // seek and the member-scope read uses the unique index that table
        // already carries, so neither needs one.
        queries.extend([
            pin(
                "resolution_forward_candidate_match",
                rows::RESOLUTION_FORWARD_CANDIDATE_MATCH_SQL,
                vec![
                    integer(1),
                    text("[[0,0,1,null,0]]"),
                    text("[[0,0]]"),
                    text("[]"),
                ],
            ),
            pin(
                "resolution_reverse_candidate_match",
                rows::RESOLUTION_REVERSE_CANDIDATE_MATCH_SQL,
                vec![
                    integer(1),
                    text("[[0,0,1,null,0]]"),
                    text("[[0,0]]"),
                    text("[]"),
                    text("[[0,\"[[0,null,0]]\",0,1,[1]]]"),
                    text("[]"),
                ],
            ),
            pin(
                "resolution_root_terminal_paths",
                rows::RESOLUTION_ROOT_TERMINAL_PATHS_SQL,
                vec![integer(1), integer(1)],
            ),
            pin(
                "resolution_generated_item_enclosing_binding",
                crate::analyzer::store::resolution_prepare::typed_rows::GENERATED_ITEM_ENCLOSING_BINDING_SQL,
                vec![integer(1), integer(1000), text("[500]" )],
            ),
            pin(
                "resolution_generated_item_qualified_segment",
                crate::analyzer::store::resolution_prepare::typed_rows::GENERATED_ITEM_QUALIFIED_SEGMENT_SQL,
                vec![integer(1), integer(1000)],
            ),
            pin(
                "resolution_generated_item_ancestry",
                crate::analyzer::store::resolution_prepare::typed_rows::GENERATED_ITEM_ANCESTRY_SQL,
                vec![integer(1), integer(1000), integer(
                    crate::analyzer::store::resolution_prepare::resolution_rows::code(
                        brokk_bifrost_core::analyzer::structural::resolution::ALL_RESOLUTION_COMPLETION_REASON_KINDS,
                        brokk_bifrost_core::analyzer::structural::resolution::ResolutionCompletionReasonKind::UnsupportedSemantic,
                    )), text(&serde_json::to_string(&[
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnexpandedItemMacro,
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedHierarchyTraversal,
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedPlacementBoundary,
                    ].map(|kind| crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
                        crate::analyzer::resolution::LoweringGapOrigin::Extracted(kind)))).expect("origins serialize"))],
            ),
            pin(
                "resolution_sites_by_key",
                rows::RESOLUTION_SITES_BY_KEY_SQL,
                vec![integer(1), text("[0]")],
            ),
            pin(
                "resolution_scope_owners_by_node",
                crate::analyzer::store::resolution_lexical::SCOPE_OWNERS_BY_NODE_SQL,
                vec![integer(1), text("[0]")],
            ),
            pin(
                "resolution_member_scope_owners_by_node",
                crate::analyzer::store::resolution_lexical::MEMBER_SCOPE_OWNERS_BY_NODE_SQL,
                vec![integer(1), text("[0]")],
            ),
        ]);
        for arity in [1, 32, 256] {
            queries.push(pin(
                format!("ordinary_reference_sites_by_key_{arity}"),
                crate::analyzer::store::resolution_lexical::REFERENCE_SITES_BY_KEY_SQL,
                vec![
                    integer(1),
                    text(&serde_json::to_string(&(1..=arity).collect::<Vec<_>>()).unwrap()),
                ],
            ));
        }
        // Batch typed readers bind a blob and a JSON key array. Scalar
        // ownership readers carry their exact integer binding shape below.
        // Both families must seek the stored table or its named index.
        use crate::analyzer::store::resolution_prepare::typed_rows as typed;
        for (name, sql) in TYPED_FACT_PINS {
            queries.push(pin(*name, *sql, vec![integer(1), text("[0]")]));
        }
        queries.push(pin(
            "go_hierarchy_selection_coverage",
            crate::analyzer::store::resolution_operation::go_context::GO_HIERARCHY_SELECTION_COVERAGE_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_type_support",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_TYPE_SUPPORT_SQL
                .as_str(),
            vec![integer(1), integer(1), integer(1), text("go")],
        ));
        queries.push(pin(
            "go_point_type_name",
            crate::analyzer::store::resolution_operation::go_receiver_anchor::GO_POINT_TYPE_NAME,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_alias_without_bridge",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_ALIAS_WITHOUT_BRIDGE_SQL
                .as_str(),
            vec![integer(1), integer(1), integer(1), text("go")],
        ));
        queries.push(pin(
            "go_direct_embeddings",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_DIRECT_EMBEDDINGS_SQL
                .as_str(),
            vec![integer(1), integer(1), integer(1), text("go")],
        ));
        queries.push(pin(
            "go_embedded_reference",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_EMBEDDED_REFERENCE_SQL
                .as_str(),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_alias_target_type",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_ALIAS_TARGET_TYPE_SQL
                .as_str(),
            vec![integer(1), integer(1), integer(1), text("go")],
        ));
        queries.push(pin(
            "go_inverse_embedding_owners",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_INVERSE_EMBEDDING_OWNERS_SQL.as_str(),
            vec![integer(1), text("Base")],
        ));
        queries.push(pin(
            "go_anonymous_struct_type_id",
            crate::analyzer::store::selected_read::queries::go::GO_ANONYMOUS_STRUCT_TYPE_ID_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_alias_target_shape",
            crate::analyzer::store::selected_read::queries::go::GO_ALIAS_TARGET_SHAPE_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_underlying_reference_keys",
            crate::analyzer::store::selected_read::queries::go::GO_UNDERLYING_REFERENCE_KEYS_SQL,
            vec![integer(1), integer(1), integer(-1), integer(64)],
        ));
        queries.push(pin(
            "go_underlying_owners_for_reference",
            crate::analyzer::store::selected_read::queries::go::GO_UNDERLYING_OWNERS_FOR_REFERENCE_SQL,
            vec![integer(1), integer(1), integer(-1), integer(-1), integer(64)],
        ));
        queries.push(pin(
            "go_parenthesized_parent_types",
            crate::analyzer::store::selected_read::queries::go::GO_PARENTHESIZED_PARENT_TYPES_SQL,
            vec![
                integer(1),
                integer(1),
                integer(-1),
                integer(-1),
                integer(64),
            ],
        ));
        queries.push(pin(
            "go_type_declaration_owners_for_type_id",
            crate::analyzer::store::selected_read::queries::go::GO_TYPE_DECLARATION_OWNERS_FOR_TYPE_ID_SQL,
            vec![integer(1), integer(1), integer(-1), integer(64)],
        ));
        queries.push(pin(
            "go_has_alias_owner_for_type_id",
            crate::analyzer::store::selected_read::queries::go::GO_HAS_ALIAS_OWNER_FOR_TYPE_ID_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_has_local_alias",
            crate::analyzer::store::selected_read::queries::go::GO_HAS_LOCAL_ALIAS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_has_non_file_type",
            crate::analyzer::store::selected_read::queries::go::GO_HAS_NON_FILE_TYPE_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_blob_aliases_page",
            crate::analyzer::store::selected_read::queries::go::GO_BLOB_ALIASES_PAGE_SQL,
            vec![integer(1), integer(-1), integer(64)],
        ));
        queries.push(pin(
            "go_method_lookup_count",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_METHOD_LOOKUP_COUNT_SQL
                .as_str(),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_method_interface_owners",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_METHOD_INTERFACE_OWNERS_SQL.as_str(),
            vec![integer(1), integer(1), text("M"), integer(1), text("go")],
        ));
        queries.push(pin(
            "go_unprojected_interface_method",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_UNPROJECTED_INTERFACE_METHOD_SQL.as_str(),
            vec![integer(1), text("M"), integer(1)],
        ));
        // Inverse lookups and forward lookups in another mount bind no
        // excluded subject.
        queries.push(pin(
            "go_unprojected_interface_method_unexcluded",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_UNPROJECTED_INTERFACE_METHOD_SQL.as_str(),
            vec![integer(1), text("M"), Value::Null],
        ));
        queries.push(pin(
            "go_interface_owner_for_method",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_INTERFACE_OWNER_FOR_METHOD_SQL.as_str(),
            vec![integer(1), integer(1), integer(1), text("go")],
        ));
        queries.push(pin(
            "go_hierarchy_method_identity",
            crate::analyzer::store::resolution_operation::go_hierarchy::GO_HIERARCHY_METHOD_IDENTITY_SQL.as_str(),
            vec![integer(1), integer(1), integer(1), text("go")],
        ));
        for (name, sql, keys) in TYPED_OWNER_PINS {
            queries.push(pin(
                *name,
                *sql,
                keys.iter().copied().map(integer).collect(),
            ));
        }
        queries.push(pin(
            "resolution_qualified_routes_by_slot_lookup",
            typed::QUALIFIED_ROUTES_BY_SLOT_LOOKUP_SQL,
            vec![integer(1), text("[[0,0]]")],
        ));
        queries.push(pin(
            "resolution_qualified_routes_inventory",
            typed::QUALIFIED_ROUTES_INVENTORY_SQL,
            vec![integer(1)],
        ));

        let metadata_columns = signature_metadata_projection_columns_sql("metadata");
        queries.push(pin(
            "signature_metadata_batch_reader",
            format!(
                "SELECT keys.blob_oid, metadata.unit_key, {metadata_columns}
                 FROM blobs AS keys
                 JOIN unit_signature_metadata_values AS metadata ON metadata.blob_id = keys.id
                 WHERE keys.lang = ? AND keys.parse_variant = ? AND keys.blob_oid IN (?, ?)
                 ORDER BY keys.blob_oid, metadata.unit_key, metadata.ordinal"
            ),
            vec![text("java"), Value::Blob(Vec::new()), text(OID), text(OID)],
        ));
        queries.push(pin(
            "signature_metadata_for_unit_limited",
            signature_metadata_for_unit_sql(),
            vec![
                text(OID),
                text("java"),
                Value::Blob(Vec::new()),
                text("a.B"),
                text("1"),
                text("B"),
                text("sig"),
                text("0"),
                text("10"),
            ],
        ));
        queries.push(pin(
            "enclosing_declarations_for_file",
            enclosing_declarations_for_file_sql(),
            vec![text(OID), text("rust"), Value::Blob(Vec::new())],
        ));

        // The manifest lookup is the hydration path's only statement that
        // joins and subqueries instead of seeking one primary key.
        queries.push(pin(
            "structural_fact_manifest",
            structural_fact_manifest_sql(),
            {
                let (marker, witness) = structural_identity(crate::analyzer::Language::Java);
                vec![
                    text(OID),
                    text("java"),
                    Value::Blob(Vec::new()),
                    marker,
                    witness,
                ]
            },
        ));

        let langs = vec!["rust".to_string(), "python".to_string()];
        for (label, required) in [
            ("search_candidate_name_rows_unfiltered", None),
            (
                "search_candidate_name_rows_prefiltered",
                Some(vec![
                    vec!["valueflow".to_string()],
                    vec!["taint".to_string()],
                ]),
            ),
        ] {
            let (sql, literals) = search_candidate_name_rows_sql(&langs, required.as_deref());
            let params = langs
                .iter()
                .chain(literals.iter())
                .map(|value| text(value))
                .collect();
            queries.push(pin(label, sql, params));
        }
        let langs = vec!["cpp".to_string(), "cpp:c".to_string()];
        for (label, required) in [
            ("cpp_search_owner_name_rows_unfiltered", None),
            (
                "cpp_search_owner_name_rows_prefiltered",
                Some(vec![vec!["owner".to_string(), "run".to_string()]]),
            ),
        ] {
            let (sql, literals) = cpp_search_owner_name_rows_sql(&langs, required.as_deref());
            let params = langs
                .iter()
                .chain(literals.iter())
                .map(|value| text(value))
                .collect();
            queries.push(pin(label, sql, params));
        }
        queries.push(pin(
            "search_candidate_key_set",
            search_candidate_key_set_sql(1),
            vec![text("java"), text(OID), Value::Blob(Vec::new()), integer(0)],
        ));

        let membership_keys = super::super::PARSED_BLOB_KEYS_PER_QUERY;
        queries.push(pin(
            "read_path_parsed_blob_membership",
            parsed_blob_keys_sql(membership_keys, "", read_path_parsed_blob_condition()),
            (0..membership_keys)
                .flat_map(|key| {
                    [
                        text(&format!("{key:040x}")),
                        text("rust"),
                        Value::Blob(Vec::new()),
                    ]
                })
                .collect(),
        ));
        let membership_params = || -> Vec<Value> {
            (0..membership_keys)
                .flat_map(|key| {
                    [
                        text(&format!("{key:040x}")),
                        text("rust"),
                        Value::Blob(Vec::new()),
                    ]
                })
                .collect()
        };
        {
            let (joins, condition) =
                super::super::structural_recovered_publication_parts(membership_keys);
            queries.push(pin(
                "structural_recovered_publication",
                parsed_blob_keys_sql(membership_keys, &joins, &condition),
                {
                    let mut params = membership_params();
                    let (marker, witness) = structural_identity(crate::analyzer::Language::Rust);
                    params.push(marker);
                    params.push(witness);
                    params
                },
            ));
        }
        queries.push(pin(
            "structural_recovered_region_blobs",
            super::super::recovered_regions_blobs_sql(membership_keys),
            membership_params(),
        ));
        for (label, sql, params) in [
            (
                "malformed_blobs_with_words",
                super::super::recovered_words::malformed_blobs_with_words_sql(),
                vec![text("[\"apply\"]"), text("[\"scala\"]")],
            ),
            (
                "malformed_blobs",
                super::super::recovered_words::malformed_blobs_sql(),
                vec![text("[\"scala\"]")],
            ),
            (
                "malformed_vocabulary",
                super::super::recovered_words::malformed_vocabulary_sql(),
                vec![text("[\"scala\"]")],
            ),
        ] {
            queries.push(pin(label, sql, params));
        }

        let chunk = ["a".to_string(), "b".to_string()];
        queries.push(pin(
            "ranges_bulk",
            ranges_bulk_sql(&chunk_placeholders(&chunk)),
            chunk_params(
                &super::super::BlobKey::unvaried(git2::Oid::from_str(OID).unwrap(), "rust"),
                &chunk,
            ),
        ));

        for (label, sql) in [
            ("exact_path_symbol_fqn", EXACT_PATH_SYMBOL_FQN_SQL),
            ("normalized_path_symbol_fqn", NORMALIZED_PATH_SYMBOL_FQN_SQL),
        ] {
            queries.push(pin(label, sql, vec![text("python"), text("pkg.service")]));
        }

        queries.push(pin(
            "stage_go_definition_namespaces",
            super::super::resolution_stage::lexical_readers::GO_DEFINITION_NAMESPACES_SQL,
            vec![text("[1]")],
        ));

        queries.push(pin(
            "go_dot_import_target_mounts",
            super::super::resolution_operation::go_context::DOT_IMPORT_TARGET_MOUNTS,
            vec![
                integer(1),
                integer(1),
                text("go"),
                text("example.test/provider"),
            ],
        ));

        for (label, sql) in [
            (
                "go_named_import_bindings",
                super::super::resolution_operation::go_named::ORDINARY_IMPORT_BINDINGS,
            ),
            (
                "go_named_stage_import_bindings",
                super::super::resolution_operation::go_named::STAGED_IMPORT_BINDINGS,
            ),
        ] {
            queries.push(pin(label, sql, vec![text("[1]")]));
        }
        queries.push(pin(
            "go_world_test_roots",
            super::super::selected_read::queries::go::GO_WORLD_TEST_ROOTS_SQL,
            vec![integer(1), text("p")],
        ));
        queries.push(pin(
            "go_world_package_details",
            super::super::selected_read::queries::go::GO_WORLD_PACKAGE_DETAILS_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_world_production_version",
            super::super::selected_read::queries::go::GO_WORLD_PRODUCTION_VERSION_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_world_production_mount",
            super::super::selected_read::queries::go::GO_WORLD_PRODUCTION_MOUNT_SQL,
            vec![integer(0), integer(1)],
        ));
        queries.push(pin(
            "go_world_unplaced",
            super::super::selected_read::queries::go::GO_WORLD_UNPLACED_SQL,
            vec![],
        ));
        queries.push(pin(
            "go_transient_placement",
            super::super::resolution_operation::go_context::TRANSIENT_PLACEMENT,
            vec![integer(1)],
        ));
        queries.push(pin(
            "go_world_package_point",
            super::super::selected_read::queries::go::GO_WORLD_PACKAGE_POINT_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_world_anchor_point",
            super::super::selected_read::queries::go::GO_WORLD_ANCHOR_POINT_SQL,
            vec![integer(1), text("example.test/p")],
        ));
        for (label, sql, values) in [
            (
                "go_world_members",
                super::super::selected_read::queries::go::GO_WORLD_MEMBERS_SQL,
                vec![integer(1), integer(1)],
            ),
            (
                "go_world_imports",
                super::super::selected_read::queries::go::GO_WORLD_IMPORTS_SQL,
                vec![integer(1), integer(1)],
            ),
        ] {
            queries.push(pin(label, sql, values));
        }
        queries.push(pin(
            "go_file_import_rows",
            super::super::resolution_operation::go_named::GO_FILE_IMPORT_ROWS.as_str(),
            vec![integer(1), text(r#"[[1,1,"go"]]"#)],
        ));
        queries.push(pin(
            "go_named_import_target_mounts",
            super::super::resolution_operation::go_named::NAMED_IMPORT_TARGET_MOUNTS,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "jvm_access_endpoints",
            super::super::resolution_typed::java_access::JVM_ENDPOINTS,
            vec![text("[[0,0]]")],
        ));
        queries.push(pin(
            "scala_reference_endpoints",
            super::super::resolution_typed::java_access::SCALA_REFERENCE_ENDPOINTS,
            vec![text("[[0,0]]")],
        ));
        queries.push(pin(
            "selected_declaration_units",
            super::super::selected_definition::SELECTED_DECLARATION_UNITS_SQL.as_str(),
            vec![text("[[0,0]]")],
        ));
        queries.push(pin(
            "java_access_endpoints",
            super::super::resolution_typed::java_access::ENDPOINTS,
            vec![text("[[0,0]]")],
        ));
        queries.push(pin(
            "go_member_declarations",
            super::super::resolution_typed::go_members::DECLARATIONS,
            vec![text("[[0,0]]")],
        ));
        queries.push(pin(
            "go_alias_member_declarations",
            super::super::resolution_typed::go_members::ALIAS_DECLARATIONS.as_str(),
            vec![text("[[0,0]]")],
        ));
        queries.push(pin(
            "java_inheritance_declarations",
            super::super::resolution_typed::java_inheritance::DECLARATIONS,
            vec![text("[[0,0]]")],
        ));
        queries.push(pin(
            "java_synthetic_type_bodies",
            super::super::resolution_typed::java_inheritance::SYNTHETIC_TYPE_BODIES,
            vec![
                text("[[0,0]]"),
                integer(super::super::code_unit_kind_to_i64(
                    crate::analyzer::CodeUnitType::Class,
                )),
            ],
        ));
        queries.push(pin(
            "go_caller_source_role",
            super::super::resolution_operation::go_named::CALLER_SOURCE_ROLE.as_str(),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "go_caller_package",
            super::super::resolution_operation::go_same_package::CALLER_PACKAGE.as_str(),
            vec![integer(1), integer(1), text("go")],
        ));
        queries.push(pin(
            "go_package_peer_mounts",
            super::super::resolution_operation::go_same_package::PACKAGE_PEER_MOUNTS,
            vec![integer(1), integer(1), text("go")],
        ));

        queries.push(pin(
            "go_native_selected_context",
            super::super::go_package_context::SELECT_CONTEXT_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
                digest(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_native_canonical_source",
            super::super::go_package_context::CANONICAL_SOURCE_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                text("consumer/use.go"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_native_module_manifests",
            super::super::go_package_context::MODULE_MANIFESTS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_native_source_inventory",
            super::super::go_package_context::SOURCE_INVENTORY_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_source_inventory_file",
            super::super::go_package_context::SOURCE_INVENTORY_FILE_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(2),
                text("pkg/1/main.go"),
            ],
        ));
        queries.push(pin(
            "go_source_inventory_membership",
            super::super::go_package_context::SOURCE_INVENTORY_MEMBERSHIP_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(2),
                text("pkg/1/main.go"),
                integer(1),
                structural_identity(crate::analyzer::Language::Go).0,
                structural_identity(crate::analyzer::Language::Go).1,
            ],
        ));
        queries.push(pin(
            "go_native_prior_heads",
            super::super::go_package_context::PRIOR_HEADS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
                digest(1),
            ],
        ));
        queries.push(pin(
            "go_native_context_head",
            super::super::go_package_context::RECHECK_CONTEXT_SQL,
            vec![integer(1), integer(1), digest(1), integer(1)],
        ));
        queries.push(pin(
            "go_native_observed_inputs",
            super::super::go_package_context::OBSERVE_INPUTS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "go_native_refused_inputs",
            super::super::go_package_context::REFUSED_INPUTS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
            ],
        ));

        queries.push(pin(
            "selected_source_admission_refusals",
            super::super::workspace_inputs::SOURCE_ADMISSION_REFUSALS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("rust"),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "selected_source_admission_refusal_for_path",
            super::super::workspace_inputs::SOURCE_ADMISSION_REFUSAL_FOR_PATH_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("rust"),
                integer(1),
                text("src/f1.rs"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "selected_unavailable_configuration",
            super::super::workspace_inputs::SELECTED_UNAVAILABLE_CONFIGURATION_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("python"),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "selected_unavailable_configuration_for_path",
            super::super::workspace_inputs::SELECTED_UNAVAILABLE_CONFIGURATION_FOR_PATH_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("python"),
                integer(1),
                text("pkg1/pyproject.toml"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "open_unavailable_configuration",
            super::super::workspace_inputs::OPEN_UNAVAILABLE_CONFIGURATION_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("python"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "selected_dependency_file_evidence",
            super::super::dependency_file_evidence::READ_ROWS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "selected_rust_target_roots",
            super::super::workspace_inputs::SELECTED_RUST_TARGET_ROOTS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("rust"),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "selected_cargo_manifests",
            super::super::workspace_inputs::SELECTED_CARGO_MANIFESTS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("rust"),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "selected_configuration_bytes",
            super::super::workspace_inputs::SELECTED_CONFIGURATION_BYTES_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("java"),
                integer(1),
                text("gradle.properties"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "open_file_version_decision",
            super::super::OPEN_FILE_VERSION_DECISION_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("csharp"),
                integer(1),
                text("App.cs"),
            ],
        ));
        queries.push(pin(
            "open_partition_decisions",
            super::super::workspace_inputs::OPEN_PARTITION_DECISIONS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("csharp"),
                integer(1),
                text("source"),
            ],
        ));
        queries.push(pin(
            "csharp_membership_coverage",
            super::super::csharp_compilation::MEMBERSHIP_COVERAGE_SQL,
            vec![integer(1)],
        ));
        for (name, sql) in [
            (
                "csharp_rule_gaps",
                super::super::csharp_compilation::RULE_GAPS_SQL,
            ),
            (
                "csharp_rule_compilations",
                super::super::csharp_compilation::RULE_COMPILATIONS_SQL,
            ),
            (
                "csharp_rule_items",
                super::super::csharp_compilation::RULE_ITEMS_SQL,
            ),
        ] {
            queries.push(pin(name, sql, vec![integer(1)]));
        }
        queries.push(pin(
            "csharp_open_inventories",
            super::super::csharp_compilation::OPEN_INVENTORIES_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "csharp_extent_overlay_affected",
            super::super::csharp_compilation::extent::OVERLAY_AFFECTED_SQL,
            vec![
                integer(1),
                integer(0),
                text(&"a".repeat(64)),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "csharp_extent_overlay_counts",
            super::super::csharp_compilation::extent::OVERLAY_COUNTS_SQL,
            vec![integer(1)],
        ));
        for (name, sql, values) in [
            (
                "csharp_using_mark",
                super::super::csharp_compilation::extent::MARK_SQL,
                vec![integer(1), text("native")],
            ),
            (
                "csharp_using_unmark",
                super::super::csharp_compilation::extent::UNMARK_SQL,
                vec![integer(1)],
            ),
            (
                "csharp_using_retire_mark",
                super::super::csharp_compilation::extent::RETIRE_MARK_SQL,
                vec![integer(1), text("native")],
            ),
        ] {
            queries.push(pin(name, sql, values));
        }
        queries.push(pin(
            "csharp_using_certificate_counts",
            super::super::csharp_compilation::extent::CERTIFICATE_COUNTS_SQL,
            vec![text(&"a".repeat(64)), integer(1), integer(1)],
        ));
        queries.push(pin(
            "csharp_using_update_installed",
            super::super::csharp_compilation::extent::UPDATE_INSTALLED_SQL,
            vec![
                text(&"a".repeat(64)),
                integer(1),
                integer(1),
                integer(0),
                text("[]"),
            ],
        ));
        queries.push(pin(
            "csharp_extent_affected_certificates",
            super::super::csharp_compilation::extent::affected_certificates_sql(),
            vec![integer(1)],
        ));
        queries.push(pin(
            "csharp_extent_files",
            super::super::csharp_compilation::extent::FILES_SQL,
            vec![text(&"a".repeat(64)), integer(1), integer(1)],
        ));
        queries.push(pin(
            "csharp_extent_publication",
            super::super::csharp_compilation::extent::PUBLICATION_SQL,
            vec![
                text(&"a".repeat(40)),
                integer(1),
                text("native"),
                Value::Blob(Vec::new()),
            ],
        ));
        queries.push(pin(
            "csharp_extent_counts",
            super::super::csharp_compilation::extent::COUNTS_SQL,
            vec![
                text(&"a".repeat(64)),
                integer(1),
                integer(1),
                integer(1),
                text("native"),
                integer(0),
            ],
        ));
        for (name, sql) in [
            (
                "rust_obsolete_authorities_probe",
                super::super::resolution::obsolete_rust_authorities_probe_sql(),
            ),
            (
                "rust_obsolete_authorities_retire",
                super::super::resolution::retire_obsolete_rust_authorities_sql(),
            ),
        ] {
            queries.push(pin(name, sql, vec![text("epoch")]));
        }
        queries.push(pin(
            "csharp_extent_retained_mark_members",
            super::super::csharp_compilation::extent::RETAINED_MARK_MEMBERS_SQL,
            vec![
                text(&"a".repeat(64)),
                integer(1),
                integer(1),
                integer(1),
                text("native"),
            ],
        ));
        queries.push(pin(
            "csharp_extent_source_enumeration",
            super::super::csharp_compilation::extent::SOURCE_ENUMERATION_SQL,
            vec![text(&"a".repeat(64)), integer(1), integer(1), integer(1)],
        ));
        queries.push(pin(
            "csharp_extent_path_source_enumeration",
            super::super::csharp_compilation::extent::path_source_enumeration_sql(),
            vec![
                text(&"a".repeat(64)),
                integer(1),
                integer(1),
                integer(1),
                text("App/Source000.cs"),
                integer(-1),
            ],
        ));
        queries.push(pin(
            "csharp_extent_blob_covering_gap",
            super::super::csharp_compilation::extent::BLOB_COVERING_GAP_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "csharp_extent_stored_source_enumeration",
            super::super::csharp_compilation::extent::STORED_SOURCE_ENUMERATION_SQL,
            vec![text(&"a".repeat(64)), integer(1), integer(1)],
        ));
        queries.push(pin(
            "csharp_selected_global_using_inventory",
            super::super::selected_read::queries::csharp::SELECTED_GLOBAL_USING_INVENTORY,
            vec![
                integer(1),
                Value::Blob(super::super::csharp_compilation::derivation_identity().to_vec()),
            ],
        ));
        queries.push(pin(
            "csharp_selected_compilation_labels",
            super::super::selected_read::queries::csharp::SELECTED_COMPILATION_LABELS,
            vec![],
        ));
        queries.push(pin(
            "csharp_extent_publication_members",
            super::super::csharp_compilation::extent::PUBLICATION_MEMBERS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "csharp_compilation_metadata",
            super::super::csharp_compilation::COMPILATION_METADATA_SQL,
            vec![integer(1), integer(2)],
        ));
        queries.push(pin(
            "csharp_owner_environment",
            super::super::csharp_compilation::OWNER_ENVIRONMENT_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "csharp_selected_file_decision",
            super::super::csharp_compilation::SELECTED_FILE_DECISION_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("csharp"),
                integer(1),
                text("App/Sub/Thing.cs"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "csharp_selected_refusal_paths",
            super::super::csharp_compilation::SELECTED_REFUSAL_PATHS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("csharp"),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "csharp_selected_configurations",
            super::super::csharp_compilation::SELECTED_CONFIGURATIONS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "csharp_file_version_decision",
            super::super::csharp_compilation::FILE_DECISION_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("csharp"),
                integer(1),
                text("App/Sub/Thing.cs"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "csharp_uncertified_selected",
            super::super::csharp_compilation::UNCERTIFIED_SELECTED_CSHARP_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
                text("[\"Overlay.cs\"]"),
            ],
        ));
        queries.push(pin(
            "csharp_unseen_branch_files",
            super::super::csharp_compilation::UNSEEN_BRANCH_FILES_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
                integer(1),
            ],
        ));
        for (name, sql, params) in [
            (
                "csharp_insert_undecided_chain",
                super::super::csharp_compilation::INSERT_UNDECIDED_CHAIN_SQL,
                vec![
                    integer(1),
                    integer(0),
                    integer(4),
                    integer(12),
                    integer(1),
                    integer(0),
                    text("[]"),
                    text("[]"),
                    text("[]"),
                ],
            ),
            (
                "csharp_delete_stale_epoch_chains",
                super::super::csharp_compilation::DELETE_STALE_EPOCH_CHAINS_SQL,
                vec![
                    text("1111111111111111111111111111111111111111"),
                    text("csharp"),
                    integer(1),
                    digest(1),
                ],
            ),
            (
                "csharp_delete_replaced_chains",
                super::super::csharp_compilation::DELETE_REPLACED_CHAINS_SQL,
                vec![
                    text("1111111111111111111111111111111111111111"),
                    text("csharp"),
                    digest(1),
                ],
            ),
            (
                "csharp_delete_reclaimed_chains",
                super::super::csharp_compilation::DELETE_RECLAIMED_CHAINS_SQL,
                vec![
                    text("1111111111111111111111111111111111111111"),
                    text("csharp"),
                    digest(1),
                ],
            ),
        ] {
            queries.push(pin(name, sql, params));
        }
        queries.push(pin(
            "csharp_referenced_symbols",
            super::super::csharp_compilation::REFERENCED_SYMBOLS_SQL,
            vec![
                text("1111111111111111111111111111111111111111"),
                text("csharp"),
                digest(0),
            ],
        ));
        queries.push(pin(
            "csharp_captured_set",
            super::super::csharp_compilation::CAPTURED_SET_SQL,
            vec![
                integer(1),
                Value::Blob(super::super::csharp_compilation::derivation_identity().to_vec()),
            ],
        ));
        queries.push(pin(
            "csharp_set_membership",
            super::super::csharp_compilation::SET_MEMBERSHIP_SQL,
            vec![
                integer(1),
                Value::Blob(super::super::csharp_compilation::derivation_identity().to_vec()),
            ],
        ));
        queries.push(pin(
            "csharp_missing_decisions",
            super::super::csharp_compilation::MISSING_DECISIONS_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                integer(1),
            ],
        ));
        queries.push(pin(
            "workspace_path_parse_variants",
            super::super::query::SELECTED_PARSE_VARIANTS_SQL,
            // Preserve NULL for a requested path without a selected version.
            vec![
                text("csharp"),
                integer(1),
                text("[\"App/Sub/Thing.cs\",\"Absent.cs\"]"),
            ],
        ));
        queries.push(pin(
            "csharp_existing_set_content",
            super::super::csharp_compilation::EXISTING_SET_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("csharp"),
                integer(1),
                Value::Blob(super::super::csharp_compilation::derivation_identity().to_vec()),
                digest(0),
            ],
        ));
        queries.push(pin(
            "csharp_selected_set_content",
            super::super::csharp_compilation::SELECTED_SET_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("csharp"),
                integer(1),
                integer(1),
            ],
        ));
        queries.push(pin(
            "csharp_selected_source",
            super::super::csharp_compilation::SELECTED_SOURCE_SQL,
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("csharp"),
                integer(1),
                text("App/Sub/Thing.cs"),
                integer(1),
            ],
        ));
        // Configuration rows are compilation-keyed, separate from per-blob
        // tier-one resolution families. Exercise every new stored column.
        queries.push(pin(
            "csharp_compilation_symbol_environment",
            "SELECT c.configuration, c.target_framework, c.symbols_closed, c.open_reason, c.symbol_set_digest, s.symbol, s.source, c.named_open_symbols FROM csharp_compilations c LEFT JOIN csharp_compilation_symbols s ON s.compilation_id = c.compilation_id WHERE c.compilation_id = ?1",
            vec![integer(1)],
        ));
        queries.push(pin(
            "csharp_reference_closure",
            super::super::csharp_compilation::REFERENCE_CLOSURE_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "csharp_project_count",
            super::super::csharp_compilation::PROJECT_COUNT_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "csharp_visible_closure",
            super::super::csharp_compilation::VISIBLE_CLOSURE_SQL,
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "csharp_unselected_include",
            super::super::csharp_compilation::UNSELECTED_INCLUDE_SQL,
            vec![
                integer(1),
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("csharp"),
                integer(1),
                integer(1),
            ],
        ));

        queries.push(pin(
            "workspace_snapshot_identity",
            "SELECT revision FROM workspace_heads
             WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3",
            vec![
                text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                text("python"),
                integer(0),
            ],
        ));

        queries.push(pin(
            "stored_blob_cascade_costs",
            stored_blob_cascade_costs_sql(3),
            vec![
                text(OID),
                text("java"),
                Value::Blob(Vec::new()),
                text(OID),
                text("java"),
                Value::Blob(Vec::new()),
                text(OID),
                text("java"),
                Value::Blob(Vec::new()),
            ],
        ));
        queries.push(pin(
            "persisted_blob_mutation_cost_fallback",
            persisted_blob_mutation_cost_fallback_sql(),
            vec![text(OID), text("java"), Value::Blob(Vec::new())],
        ));
        queries.push(pin(
            "class_set_summary_cascade_costs",
            stored_blob_cascade_costs_sql(1),
            vec![text(OID), text("python"), Value::Blob(Vec::new())],
        ));

        // Class-set payload pin names remain stable across the JSONB fold;
        // their SQL now seeks the owning parent and traverses json_each.
        for (name, sql, params) in [
            (
                "class_set_field_slot_index",
                CLASS_SET_FIELD_SLOT_INDEX_SQL,
                vec![
                    text("python"),
                    digest(1),
                    digest(2),
                    digest(3),
                    digest(4),
                    integer(1),
                ],
            ),
            (
                "class_set_field_slots",
                CLASS_SET_FIELD_SLOTS_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "class_set_field_slot_stores",
                CLASS_SET_FIELD_SLOT_STORES_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "class_set_field_slot_atoms",
                CLASS_SET_FIELD_SLOT_ATOMS_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "class_set_field_slot_artifacts",
                CLASS_SET_FIELD_SLOT_ARTIFACTS_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "prune_old_class_set_field_slot_indexes",
                PRUNE_OLD_CLASS_SET_FIELD_SLOT_INDEXES_SQL,
                vec![text("python")],
            ),
            (
                "class_set_root_result_header",
                CLASS_SET_ROOT_RESULT_HEADER_SQL.as_str(),
                vec![
                    text("python"),
                    digest(1),
                    digest(2),
                    digest(3),
                    digest(4),
                    digest(5),
                    integer(1),
                    digest(6),
                    text("python"),
                ],
            ),
            (
                "class_set_root_result_rows",
                CLASS_SET_ROOT_RESULT_ROWS_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "prune_old_class_set_root_result_generations",
                PRUNE_OLD_CLASS_SET_ROOT_RESULT_GENERATIONS_SQL,
                vec![text("python")],
            ),
            (
                "class_set_summary_lookup",
                CLASS_SET_SUMMARY_LOOKUP_SQL.as_str(),
                vec![digest(1)],
            ),
            (
                "class_set_summary_family",
                CLASS_SET_SUMMARY_FAMILY_SQL.as_str(),
                vec![
                    digest(1),
                    text("src/app.py"),
                    text("python"),
                    text("python"),
                    integer(1),
                    digest(2),
                    digest(3),
                    digest(4),
                    digest(5),
                    digest(6),
                    digest(7),
                    integer(2),
                ],
            ),
            (
                "class_set_procedure_surface_family",
                CLASS_SET_PROCEDURE_SURFACE_FAMILY_SQL.as_str(),
                vec![
                    digest(1),
                    text("src/app.py"),
                    text("python"),
                    text("python"),
                    integer(1),
                    digest(2),
                    digest(3),
                    integer(2),
                ],
            ),
            (
                "class_set_procedure_surface_digest",
                CLASS_SET_PROCEDURE_SURFACE_DIGEST_SQL.as_str(),
                vec![digest(1)],
            ),
            (
                "class_set_procedure_surface_calls",
                SURFACE_CALLS_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "class_set_procedure_surface_bindings",
                SURFACE_BINDINGS_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "class_set_procedure_surface_entered",
                SURFACE_ENTERED_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "class_set_procedure_surface_lexical_children",
                SURFACE_LEXICAL_CHILDREN_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "class_set_procedure_surface_reads",
                SURFACE_READS_SQL,
                vec![integer(0), integer(2)],
            ),
            (
                "class_set_summary_procedure",
                CLASS_SET_SUMMARY_PROCEDURE_SQL.as_str(),
                vec![digest(2), text("python")],
            ),
            (
                "class_set_summary_dependents_by_lookup",
                CLASS_SET_SUMMARY_DEPENDENTS_BY_LOOKUP_SQL.as_str(),
                vec![digest(14)],
            ),
            (
                "class_set_summary_dependents_by_lineage_entry",
                CLASS_SET_SUMMARY_DEPENDENTS_BY_LINEAGE_ENTRY_SQL.as_str(),
                vec![digest(11), digest(12)],
            ),
            (
                "class_set_summary_dependents_by_read",
                CLASS_SET_SUMMARY_DEPENDENTS_BY_READ_SQL.as_str(),
                vec![digest(1)],
            ),
            ("class_set_summary_facts", FACTS_SQL, vec![integer(0)]),
            ("class_set_summary_exits", EXITS_SQL, vec![integer(0)]),
            ("class_set_summary_reached", REACHED_SQL, vec![integer(0)]),
            (
                "class_set_summary_dependencies",
                DEPENDENCIES_SQL,
                vec![integer(0)],
            ),
            (
                "class_set_summary_dependency_sources",
                DEPENDENCY_SOURCES_SQL,
                vec![integer(0)],
            ),
            ("class_set_summary_reads", READS_SQL, vec![integer(0)]),
            ("class_set_summary_charges", CHARGES_SQL, vec![integer(0)]),
        ] {
            queries.push(pin(name, sql, params));
        }

        for arity in [1usize, 16, 64, 256, 400] {
            queries.push(pin(
                format!("candidate_fq_segments_{arity}"),
                candidate_fq_segments_sql(arity),
                vec![Value::Null; arity * 5],
            ));
        }
        queries.push(pin(
            "raw_unit_fq_segments",
            raw_unit_fq_segments_sql("?, ?"),
            vec![text("java"), Value::Blob(Vec::new()), text(OID), text(OID)],
        ));

        queries.push(pin(
            "limited_identifier_candidate_for_blob",
            format!("{} LIMIT ?5", limited_identifier_candidate_for_blob_sql()),
            vec![
                text("rust"),
                text("Widget"),
                text(OID),
                Value::Blob(Vec::new()),
                integer(16),
            ],
        ));
        queries.push(pin(
            "limited_identifier_candidate",
            limited_identifier_candidate_sql(),
            vec![],
        ));
        queries.push(pin(
            "point_anchor_only_definition_candidate",
            point_anchor_only_definition_candidate_sql(MEMBERSHIP),
            vec![text("java"), integer(0), text("pkg")],
        ));
        queries.push(pin(
            "batch_component_definition_candidate",
            batch_component_definition_candidate_sql(true, RenderedTailMatch::Exact, MEMBERSHIP),
            vec![
                text("[[0,\"pkg\",\"Widget\",0,1]]"),
                text("java"),
                integer(0),
            ],
        ));
        queries.push(pin(
            "batch_anchor_only_definition_candidate",
            batch_anchor_only_definition_candidate_sql(MEMBERSHIP),
            vec![text("[[0,\"pkg\",\"\",0,1]]"), text("java"), integer(0)],
        ));
        for (stem, anchored, tail_match) in DEFINITION_COMPONENT_PIN_VARIANTS {
            let normalized = tail_match != RenderedTailMatch::Exact;
            for arity in DEFINITION_CANDIDATE_ARITY_LADDER {
                queries.push(pin(
                    format!("{stem}_{arity}"),
                    batch_component_definition_candidate_sql(anchored, tail_match, MEMBERSHIP),
                    vec![
                        text(&definition_request_payload(
                            arity, anchored, normalized, false,
                        )),
                        text("java"),
                        integer(0),
                    ],
                ));
            }
        }
        for arity in DEFINITION_CANDIDATE_ARITY_LADDER {
            queries.push(pin(
                format!("batch_anchor_only_definition_candidate_{arity}"),
                batch_anchor_only_definition_candidate_sql(MEMBERSHIP),
                vec![
                    text(&definition_request_payload(arity, true, false, true)),
                    text("java"),
                    integer(0),
                ],
            ));
        }
        for (stem, anchored, tail_match) in DEFINITION_COMPONENT_PIN_VARIANTS {
            let mut params = vec![text("java"), integer(0)];
            if anchored {
                params.push(text("pkg"));
            }
            params.push(text("Widget"));
            queries.push(pin(
                format!("point_{}", stem.strip_prefix("batch_").expect("batch stem")),
                point_component_definition_candidate_sql(anchored, tail_match, MEMBERSHIP),
                params,
            ));
        }
        queries.push(pin(
            "direct_children_limited_candidate",
            direct_children_limited_candidate_sql(),
            vec![
                text(OID),
                text("scala"),
                Value::Blob(Vec::new()),
                text("app.Child"),
                integer(0),
                text("Child"),
                Value::Null,
                integer(0),
                integer(1),
            ],
        ));

        queries.push(pin(
            "mounted_declaration_scan",
            mounted_declaration_sql(),
            vec![text("csharp")],
        ));
        queries.push(pin(
            "declaration_file_keys",
            super::super::declaration_file_keys_sql().to_owned(),
            vec![text("csharp"), text("src/Widget.cs")],
        ));
        queries.push(pin(
            "mounted_declaration_files",
            super::super::mounted_declaration_files_sql(),
            vec![text("csharp"), text("src/Widget.cs")],
        ));
        queries.push(pin(
            "mounted_declaration_files_unavailable",
            super::super::mounted_declaration_files_unavailable_sql().to_owned(),
            vec![text("cpp:c"), text("common.h")],
        ));
        queries.push(pin(
            "mounted_declaration_files_primary",
            super::super::mounted_declaration_files_primary_sql().to_owned(),
            vec![
                text("cpp"),
                text("common.h"),
                text("0123456789012345678901234567890123456789"),
                rusqlite::types::Value::Blob(Vec::new()),
            ],
        ));
        queries.push(pin(
            "path_symbol_rows_for_files",
            super::super::path_symbol_rows_for_files_sql().to_owned(),
            vec![
                text("typescript"),
                text("target.ts"),
                text("0123456789012345678901234567890123456789"),
                rusqlite::types::Value::Blob(Vec::new()),
            ],
        ));
        queries.push(pin(
            "mounted_declaration_scan_with_primary_ranges",
            mounted_declaration_sql_with_primary_ranges(),
            vec![text("csharp")],
        ));
        queries.push(pin(
            "declaration_candidates_by_identifiers",
            super::super::declaration_candidates_by_identifiers_sql(),
            vec![text("java"), text(r#"["Foo","Bar"]"#)],
        ));
        queries.push(pin(
            "identifier_prefix_candidate",
            identifier_prefix_candidate_sql(),
            vec![text("csharp"), text("Widget`"), text("Widgeta")],
        ));

        queries.push(pin(
            "import_statements_per_blob",
            format!(
                "SELECT {} FROM source_import_statements
                 WHERE blob_id = (SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = ?3)
                 ORDER BY ordinal",
                super::super::IMPORT_STATEMENT_COLUMNS
            ),
            vec![text(OID), text("rust"), Value::Blob(Vec::new())],
        ));
        for (arm, sql) in super::super::DEFINITION_INVENTORY_CANDIDATE_ARMS
            .iter()
            .enumerate()
        {
            queries.push(pin(
                format!("definition_inventory_candidate_{arm}"),
                *sql,
                vec![text("java"), text("Widget")],
            ));
        }
        for (arm, sql) in super::super::DEFINITION_INVENTORY_UNKNOWN_ARMS
            .iter()
            .enumerate()
        {
            queries.push(pin(
                format!("definition_inventory_unknown_{arm}"),
                *sql,
                vec![text("java")],
            ));
        }
        // Writer 1 binds a file version id; writer 2 binds a blob key.
        queries.push(pin(
            "definition_inventory_promote_file",
            super::super::DEFINITION_INVENTORY_PROMOTE_FILE_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "definition_inventory_promote_blob",
            brokk_bifrost_core::definition_inventory::DEFINITION_INVENTORY_PROMOTE_BLOB_SQL,
            vec![text(OID), text("java"), integer(0)],
        ));
        queries.push(pin(
            "definition_inventory_demote_blob",
            brokk_bifrost_core::definition_inventory::DEFINITION_INVENTORY_DEMOTE_BLOB_SQL,
            vec![text(OID), text("java"), integer(0)],
        ));
        queries.push(pin(
            "definition_inventory_withdraw_names",
            brokk_bifrost_core::definition_inventory::DEFINITION_INVENTORY_WITHDRAW_NAMES_SQL,
            vec![text(OID), text("java"), integer(0), Value::Blob(Vec::new())],
        ));
        queries.push(pin(
            "definition_inventory_refillable",
            super::super::DEFINITION_INVENTORY_REFILLABLE_SQL,
            vec![text("ws"), text("java"), integer(0)],
        ));
        queries.push(pin(
            "definition_inventory_blob_delete_stale",
            super::super::STALE_BLOB_DELETE_SQL,
            vec![text(OID), text("java"), integer(1), Value::Blob(Vec::new())],
        ));
        queries.push(pin(
            "index_digest_blob",
            super::super::INDEX_DIGEST_BLOB_SQL,
            vec![text(OID), text("java"), Value::Blob(Vec::new()), integer(0)],
        ));
        queries.push(pin(
            "index_digest_units",
            super::super::INDEX_DIGEST_UNITS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_segments",
            super::super::INDEX_DIGEST_SEGMENTS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_ranges",
            super::super::INDEX_DIGEST_RANGES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_children",
            super::super::INDEX_DIGEST_CHILDREN_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_supertypes",
            super::super::INDEX_DIGEST_SUPERTYPES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_imports",
            super::super::INDEX_DIGEST_IMPORTS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_import_partitions",
            super::super::INDEX_DIGEST_IMPORT_PARTITIONS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_signatures",
            super::super::INDEX_DIGEST_SIGNATURES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_metadata",
            super::super::INDEX_DIGEST_METADATA_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_pairings",
            super::super::INDEX_DIGEST_PAIRINGS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "index_digest_readiness",
            super::super::INDEX_DIGEST_READINESS_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "workspace_content_package_facts",
            workspace_content_package_facts_sql(2),
            vec![text("java"), Value::Blob(Vec::new()), text(OID), text(OID)],
        ));
        for (label, sql) in [
            (
                "reverse_import_candidate_blobs",
                REVERSE_IMPORT_CANDIDATE_BLOBS_SQL,
            ),
            (
                "reverse_type_candidate_blobs",
                REVERSE_TYPE_CANDIDATE_BLOBS_SQL,
            ),
            (
                "reverse_identifier_candidate_paths",
                REVERSE_IDENTIFIER_CANDIDATE_PATHS_SQL,
            ),
        ] {
            queries.push(pin(label, sql, vec![text("java")]));
        }
        queries.push(pin(
            "rust_module_import_candidate_blobs",
            RUST_MODULE_IMPORT_CANDIDATE_BLOBS_SQL,
            vec![text("rust"), text("semantic")],
        ));
        queries.push(pin(
            "selected_rust_declaration_authority",
            selected_rust_declaration_authority_sql(2),
            vec![integer(0), integer(11), integer(0), integer(17)],
        ));
        queries.push(pin(
            "jvm_native_alias_declaration_gaps",
            SELECTED_JVM_ALIAS_DECLARATION_GAPS,
            vec![
                integer(1),
                integer(17),
                integer(super::super::resolution_prepare::resolution_rows::gap_origin_code(
                    crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedScopeOrBinder,
                    ),
                )),
            ],
        ));
        queries.push(pin(
            "selected_definition_units",
            super::super::selected_definition::SELECTED_DEFINITION_UNITS_SQL.as_str(),
            vec![text("[[0,0]]")],
        ));
        queries.push(pin(
            "selected_lexical_definitions",
            super::super::selected_definition::SELECTED_LEXICAL_DEFINITIONS_SQL,
            vec![text("[[0,0]]")],
        ));

        let pair_count = crate::analyzer::store::import_graph::IMPORT_GRAPH_PATH_BATCH;
        let mut pair_params = Vec::with_capacity(pair_count * 2 + 1);
        pair_params.push(text("publication-workspace"));
        for index in 0..pair_count {
            pair_params.push(text(&format!("src/module_{index}.rs")));
            pair_params.push(text("src/lib.rs"));
        }
        queries.push(pin(
            "import_graph_publish_select_existing_edge_pairs_256",
            crate::analyzer::store::import_graph::existing_edge_pairs_sql(pair_count),
            pair_params.clone(),
        ));
        queries.push(pin(
            "import_graph_publish_select_edge_pairs_with_facts_256",
            crate::analyzer::store::import_graph::edge_pairs_with_facts_sql(pair_count),
            pair_params[1..]
                .iter()
                .cloned()
                .chain(std::iter::once(text("publication-workspace")))
                .collect(),
        ));
        queries.push(pin(
            "import_graph_publish_delete_exact_edge_pairs_256",
            crate::analyzer::store::import_graph::delete_edge_pairs_sql(pair_count),
            pair_params.clone(),
        ));
        let mut insert_pair_params = Vec::with_capacity(pair_count * 3);
        for index in 0..pair_count {
            insert_pair_params.push(text("publication-workspace"));
            insert_pair_params.push(text(&format!("src/module_{index}.rs")));
            insert_pair_params.push(text("src/lib.rs"));
        }
        queries.push(pin(
            "import_graph_publish_insert_new_edge_pairs_256",
            crate::analyzer::store::import_graph::insert_edge_pairs_sql(pair_count),
            insert_pair_params,
        ));
        let ordinal_count = crate::analyzer::store::import_graph::IMPORT_GRAPH_ORDINAL_BATCH;
        let mut ordinal_params = Vec::with_capacity(ordinal_count * 2 + 1);
        ordinal_params.push(text("publication-workspace"));
        for index in 0..ordinal_count {
            ordinal_params.push(text(&format!("src/module_{index}.rs")));
            ordinal_params.push(integer(0));
        }
        queries.push(pin(
            "import_graph_publish_select_edge_facts_by_ordinals_256",
            crate::analyzer::store::import_graph::edge_fact_rows_by_ordinals_sql(ordinal_count),
            ordinal_params.clone(),
        ));
        let edge_fact_key_count = crate::analyzer::store::import_graph::IMPORT_GRAPH_ROW_BATCH;
        let mut edge_fact_key_params = Vec::with_capacity(1 + edge_fact_key_count * 3);
        edge_fact_key_params.push(text("publication-workspace"));
        for index in 0..edge_fact_key_count {
            edge_fact_key_params.push(text(&format!("src/module_{index}.rs")));
            edge_fact_key_params.push(integer(0));
            edge_fact_key_params.push(text("src/lib.rs"));
        }
        queries.push(pin(
            "import_graph_publish_delete_stale_edge_facts_64",
            crate::analyzer::store::import_graph::delete_edge_fact_keys_sql(edge_fact_key_count),
            edge_fact_key_params.clone(),
        ));
        let mut edge_fact_upsert_params = Vec::with_capacity(edge_fact_key_count * 5);
        for index in 0..edge_fact_key_count {
            edge_fact_upsert_params.push(text("publication-workspace"));
            edge_fact_upsert_params.push(text(&format!("src/module_{index}.rs")));
            edge_fact_upsert_params.push(integer(0));
            edge_fact_upsert_params.push(text("src/lib.rs"));
            edge_fact_upsert_params.push(text("[]"));
        }
        queries.push(pin(
            "import_graph_publish_upsert_edge_facts_64",
            crate::analyzer::store::import_graph::upsert_edge_facts_sql(edge_fact_key_count),
            edge_fact_upsert_params,
        ));
        for (name, table) in [
            (
                "import_graph_publish_select_candidate_dependencies_by_ordinals_256",
                "workspace_import_candidate_file_dependencies",
            ),
            (
                "import_graph_publish_select_route_dependencies_by_ordinals_256",
                "workspace_import_route_dependencies",
            ),
            (
                "import_graph_publish_select_missing_dependencies_by_ordinals_256",
                "workspace_import_missing_module_dependencies",
            ),
        ] {
            queries.push(pin(
                name,
                crate::analyzer::store::import_graph::import_graph_dependency_rows_by_ordinals_sql(
                    table,
                    ordinal_count,
                ),
                ordinal_params.clone(),
            ));
        }
        let dependency_row_count = crate::analyzer::store::import_graph::IMPORT_GRAPH_ROW_BATCH;
        for (name, table) in [
            (
                "import_graph_publish_delete_candidate_dependency_rows_64",
                "workspace_import_candidate_file_dependencies",
            ),
            (
                "import_graph_publish_delete_route_dependency_rows_64",
                "workspace_import_route_dependencies",
            ),
            (
                "import_graph_publish_delete_missing_dependency_rows_64",
                "workspace_import_missing_module_dependencies",
            ),
        ] {
            let mut params = Vec::with_capacity(
                1 + dependency_row_count
                    * if table == "workspace_import_missing_module_dependencies" {
                        3
                    } else {
                        4
                    },
            );
            params.push(text("publication-workspace"));
            for index in 0..dependency_row_count {
                params.push(text(&format!("src/module_{index}.rs")));
                params.push(integer(0));
                if table == "workspace_import_missing_module_dependencies" {
                    params.push(text(&format!("demo::missing_{index}")));
                } else {
                    params.push(text(&format!("src/module_{index}.rs")));
                    params.push(text("Widget"));
                }
            }
            queries.push(pin(
                name,
                crate::analyzer::store::import_graph::delete_import_graph_dependency_rows_sql(
                    table,
                    dependency_row_count,
                ),
                params,
            ));
        }
        let importer_count = crate::analyzer::store::import_graph::IMPORT_GRAPH_PATH_BATCH;
        let mut importer_params = Vec::with_capacity(importer_count + 1);
        importer_params.push(text("publication-workspace"));
        importer_params
            .extend((0..importer_count).map(|index| text(&format!("src/module_{index}.rs"))));
        queries.push(pin(
            "import_graph_publish_select_edge_fact_keys_by_importers_256",
            crate::analyzer::store::import_graph::edge_fact_rows_by_importers_sql(importer_count),
            importer_params.clone(),
        ));
        for (name, table) in [
            (
                "import_graph_publish_delete_candidate_dependencies_by_importers_256",
                "workspace_import_candidate_file_dependencies",
            ),
            (
                "import_graph_publish_delete_route_dependencies_by_importers_256",
                "workspace_import_route_dependencies",
            ),
            (
                "import_graph_publish_delete_missing_dependencies_by_importers_256",
                "workspace_import_missing_module_dependencies",
            ),
        ] {
            queries.push(pin(
                name,
                crate::analyzer::store::import_graph::delete_importers_sql(table, importer_count),
                importer_params.clone(),
            ));
        }
        let mut removed_sources_params = Vec::with_capacity(importer_count + 1);
        removed_sources_params.push(text("publication-workspace"));
        removed_sources_params
            .extend((0..importer_count).map(|index| text(&format!("src/module_{index}.rs"))));
        for (name, path_column) in [
            (
                "import_graph_publish_select_edge_facts_by_importer_paths_256",
                "importer_path",
            ),
            (
                "import_graph_publish_select_edge_facts_by_target_paths_256",
                "target_path",
            ),
        ] {
            queries.push(pin(
                name,
                crate::analyzer::store::import_graph::edge_fact_pairs_by_paths_sql(
                    path_column,
                    importer_count,
                ),
                removed_sources_params.clone(),
            ));
        }
        queries.push(pin(
            "import_graph_publish_delete_edge_facts_by_removed_targets_256",
            crate::analyzer::store::import_graph::delete_edge_facts_by_target_paths_sql(
                importer_count,
            ),
            removed_sources_params.clone(),
        ));
        for (name, sql) in [
            (
                "import_graph_publish_delete_source",
                "DELETE FROM workspace_import_sources WHERE workspace_id = ?1 AND source_path = ?2",
            ),
            (
                "import_graph_publish_delete_source_modules",
                "DELETE FROM workspace_import_source_modules WHERE workspace_id = ?1 AND source_path = ?2",
            ),
            (
                "import_graph_publish_delete_source_bindings",
                "DELETE FROM workspace_import_source_bindings WHERE workspace_id = ?1 AND source_path = ?2",
            ),
        ] {
            queries.push(pin(
                name,
                sql,
                vec![text("publication-workspace"), text("src/lib.rs")],
            ));
        }
        // The per-unit summary readers and the writer's hooks (derivation
        // contract kind 2). A STAT4 build plans from the bound values, so the
        // workspace id, unit key and epoch are shaped like production's; the pin
        // test in `resolution_operation_unit_summary_tests.rs` rebinds them to
        // the rows of a real Go store.
        queries.push(pin(
            "unit_summary_live_version",
            super::super::go_unit_summaries::go_live_summary_sql(),
            vec![
                text(&"7".repeat(64)),
                text("go"),
                integer(1),
                digest(1),
                integer(1),
                text("go-resolution-epoch"),
                integer(1),
                digest(2),
                digest(3),
            ],
        ));
        queries.push(pin(
            "unit_summary_find_by_summary_digest",
            super::super::unit_summaries::FIND_SUMMARY_SQL,
            vec![digest(1), integer(1)],
        ));
        queries.push(pin(
            "unit_summary_consumed_units_current",
            super::super::unit_summaries::CONSUMED_UNITS_CURRENT_SQL,
            vec![
                text(&"7".repeat(64)),
                text("go"),
                integer(1),
                integer(1),
                integer(1),
                text("go-resolution-epoch"),
                integer(1),
                digest(3),
            ],
        ));
        queries.push(pin(
            "unit_summary_open_candidate",
            super::super::unit_summaries::OPEN_CANDIDATE_SQL,
            vec![digest(1), integer(1)],
        ));
        queries.push(pin(
            "unit_summary_other_candidates",
            super::super::unit_summaries::OTHER_CANDIDATES_SQL,
            vec![digest(1), integer(1)],
        ));
        for (name, sql, params) in [
            (
                "unit_summary_open_version",
                super::super::unit_summaries::OPEN_VERSION_SQL,
                vec![
                    text(&"7".repeat(64)),
                    text("go"),
                    integer(1),
                    digest(1),
                    digest(3),
                ],
            ),
            (
                "unit_summary_close_version",
                super::super::unit_summaries::CLOSE_VERSION_SQL,
                vec![
                    text(&"7".repeat(64)),
                    text("go"),
                    integer(1),
                    digest(1),
                    integer(1),
                    digest(3),
                ],
            ),
            (
                "unit_summary_withdraw_version",
                super::super::unit_summaries::WITHDRAW_VERSION_SQL,
                vec![
                    text(&"7".repeat(64)),
                    text("go"),
                    integer(1),
                    digest(1),
                    integer(1),
                    digest(3),
                ],
            ),
            (
                "unit_summary_withdraw_unsettled",
                super::super::unit_summaries::WITHDRAW_UNSETTLED_SQL,
                vec![
                    text(&"7".repeat(64)),
                    text("go"),
                    integer(1),
                    integer(1),
                    digest(3),
                ],
            ),
            (
                "unit_summary_close_unsettled",
                super::super::unit_summaries::CLOSE_UNSETTLED_SQL,
                vec![
                    text(&"7".repeat(64)),
                    text("go"),
                    integer(1),
                    integer(1),
                    digest(3),
                ],
            ),
            (
                "unit_summary_later_open_version",
                super::super::unit_summaries::LATER_OPEN_VERSION_SQL,
                vec![
                    text(&"7".repeat(64)),
                    text("go"),
                    integer(1),
                    integer(1),
                    digest(3),
                ],
            ),
        ] {
            queries.push(pin(name, sql, params));
        }
        queries.push(pin(
            "rust_historical_summaries_covered",
            super::super::rust_crates::derivation::HISTORICAL_SUMMARIES_COVERED_SQL,
            vec![text(&"7".repeat(64)), integer(1), integer(1), digest(3)],
        ));
        queries.push(pin(
            "unit_summary_export_point",
            super::super::unit_summaries::UNIT_EXPORT_POINT_SQL,
            vec![integer(1), text("value"), integer(1)],
        ));
        queries.push(pin(
            "unit_summary_dependents",
            super::super::unit_summaries::UNIT_DEPENDENTS_SQL,
            vec![
                digest(1),
                text(&"7".repeat(64)),
                text("go"),
                integer(1),
                digest(3),
            ],
        ));
        queries.push(pin(
            "python_unit_summary_live_version",
            super::super::python_unit_summaries::live_summary_sql(),
            vec![
                text(&"7".repeat(64)),
                text("python"),
                integer(1),
                digest(1),
                integer(1),
                text("python-resolution-epoch"),
                integer(3),
                digest(2),
            ],
        ));
        queries.push(pin(
            "rust_unit_summary_live_version",
            super::super::unit_summaries::LIVE_SUMMARY_SQL,
            vec![
                text(&"7".repeat(64)),
                text("rust"),
                integer(1),
                digest(1),
                integer(1),
                text("rust-resolution-epoch"),
                Value::Blob(
                    super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                        .to_vec(),
                ),
            ],
        ));
        queries.push(pin(
            "rust_unit_closure_bindings_in_module",
            super::super::rust_unit_summaries::CLOSURE_BINDINGS_IN_MODULE_SQL,
            vec![integer(1), text("crate::api")],
        ));
        queries.push(pin(
            "rust_unit_closure_bindings_named",
            super::super::rust_unit_summaries::CLOSURE_BINDINGS_NAMED_SQL,
            vec![integer(1), text("crate::api"), text("Item")],
        ));
        // The summary-backed export walk reads one consumed unit's rows by summary id.
        {
            use super::super::rust_unit_summaries::export_walk;
            queries.push(pin(
                "rust_walk_endpoint_row",
                export_walk::ENDPOINT_ROW_SQL,
                vec![integer(1), text("crate::api"), text("type"), text("item")],
            ));
            queries.push(pin(
                "rust_walk_alias_modules",
                export_walk::ALIAS_MODULES_SQL,
                vec![
                    digest(2),
                    text("crate::api::nested"),
                    text("item"),
                    text("type"),
                    integer(1),
                    integer(1),
                ],
            ));
            queries.push(pin(
                "rust_walk_module_rows",
                export_walk::MODULE_ROWS_SQL,
                vec![integer(1)],
            ));
            queries.push(pin(
                "rust_walk_route_rows",
                export_walk::ROUTE_ROWS_SQL,
                vec![integer(1)],
            ));
            queries.push(pin(
                "rust_walk_containers",
                export_walk::CONTAINERS_SQL,
                vec![integer(1)],
            ));
        }
        {
            use super::super::rust_unit_summaries as summaries;

            queries.push(pin(
                "rust_unit_binding_authority_owner_handles",
                summaries::staged_binding_authority_owner_handles_sql(),
                vec![integer(1), digest(0)],
            ));
            queries.push(pin(
                "rust_unit_binding_authority_names",
                summaries::staged_binding_authority_names_sql(),
                vec![integer(1), digest(0)],
            ));
            queries.push(pin(
                "rust_unit_binding_authority_blockers",
                summaries::staged_binding_authority_blockers_insert_sql(
                    &summaries::staged_binding_authority_blockers_sql(),
                ),
                vec![integer(1), digest(0)],
            ));
            queries.push(pin(
                "rust_unit_binding_authority_alternative_targets",
                summaries::staged_binding_authority_alternative_targets_sql(),
                vec![integer(1), digest(0)],
            ));
            let mut decision_statements = summaries::staged_inventory_decision_statements();
            for name in [
                "rust_unit_inventory_mirror",
                "rust_unit_inventory_mirror_rank",
                "rust_unit_inventory_decision_ids",
                "rust_unit_inventory_decisions",
            ] {
                queries.push(pin(
                    name,
                    decision_statements.remove(0),
                    vec![integer(1), digest(0)],
                ));
            }
            let alternatives_sql = summaries::staged_binding_authority_alternatives_sql();
            queries.push(pin(
                "rust_unit_binding_authority_alternatives",
                summaries::staged_binding_authority_alternatives_insert_sql(&alternatives_sql),
                vec![integer(1), digest(0)],
            ));
            queries.push(pin(
                "rust_unit_binding_authority_alternatives_validation",
                summaries::staged_binding_authority_alternatives_validation_sql(&alternatives_sql),
                vec![integer(1), digest(0)],
            ));
        }
        queries.push(pin(
            "rust_native_reexport_seed",
            super::super::rust_crates::derivation::NATIVE_REEXPORT_SEED_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "rust_unit_summary_gaps",
            super::super::rust_unit_summaries::staged::walk::gaps_sql(),
            vec![
                integer(2),
                digest(2),
                text("[[\"0101010101010101010101010101010101010101010101010101010101010101\",1]]"),
            ],
        ));
        queries.push(pin(
            "rust_unit_summary_export_point",
            super::super::unit_summaries::UNIT_EXPORT_POINT_SQL,
            vec![integer(1), text("type"), integer(1)],
        ));
        queries.push(pin(
            "rust_unit_summary_dependents",
            super::super::unit_summaries::UNIT_DEPENDENTS_SQL,
            vec![
                digest(1),
                text(&"7".repeat(64)),
                text("rust"),
                integer(1),
                digest(0),
            ],
        ));
        queries.push(pin(
            "rust_barrier_direct_dependents",
            super::super::rust_crates::SQL_RUST_SUMMARY_DIRECT_DEPENDENTS,
            vec![text(&"7".repeat(64)), integer(1), digest(1), integer(1)],
        ));
        queries.push(pin(
            "rust_barrier_prepared_dependents",
            super::super::rust_crates::SQL_RUST_PREPARED_DEPENDENTS,
            vec![digest(1)],
        ));
        for width in [1, 25] {
            let moved_keys = (1..=width)
                .map(|key| format!("{key:064x}"))
                .collect::<Vec<_>>();
            queries.push(pin(
                format!("rust_barrier_consumed_readers_{width}"),
                super::super::rust_unit_summaries::SQL_NOMINATE_CONSUMED_READERS,
                vec![
                    text(&"7".repeat(64)),
                    integer(1),
                    integer(1),
                    text(&serde_json::to_string(&moved_keys).expect("moved keys serialize")),
                ],
            ));
        }
        queries.push(pin(
            "rust_unit_summary_import_graph_binding_surfaces",
            super::super::rust_unit_summaries::RUST_SUMMARY_BINDING_SURFACES_SQL,
            vec![text("[\"src/lib.rs\"]")],
        ));
        queries.push(pin(
            "rust_unit_summary_import_graph_binding_completeness",
            super::super::rust_unit_summaries::RUST_SUMMARY_BINDING_COMPLETENESS_SQL,
            vec![text("[\"src/lib.rs\"]")],
        ));
        queries.push(pin(
            "rust_unit_summary_import_graph_module_candidates",
            super::super::rust_unit_summaries::RUST_SUMMARY_MODULE_CANDIDATES_SQL,
            vec![text("[[0,1,\"crate\"]]")],
        ));
        queries.push(pin(
            "unit_summary_graph_join",
            super::super::unit_summaries::UNIT_GRAPH_JOIN_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "unit_summary_withdraw_replaced_blob",
            super::super::unit_summaries::WITHDRAW_VERSIONS_OF_REPLACED_BLOB_SQL,
            vec![text(OID), text("go"), Value::Blob(Vec::new())],
        ));
        queries.push(pin(
            "surface_rust_spelling_edit_import_owners",
            super::super::surface_relations::spelling_edit_relation_sql(
                "surface_rust_import_owners",
            ),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "surface_rust_spelling_edit_lexical_owners",
            super::super::surface_relations::spelling_edit_relation_sql(
                "surface_rust_lexical_owners",
            ),
            vec![integer(1), integer(1)],
        ));
        queries.push(pin(
            "surface_rust_lexical_owners",
            include_str!("surface_rust_lexical_owners.sql"),
            vec![integer(1)],
        ));
        queries.push(pin(
            "surface_rust_declaration_owners",
            include_str!("surface_rust_declaration_owners.sql"),
            vec![integer(1)],
        ));
        queries.push(pin(
            "surface_rust_resolution_rust_reference_contexts",
            super::super::surface_relations::relation_seed_query_sql(
                super::super::surface_relations::RUST_RELATIONS,
                "surface_rust_resolution_rust_reference_contexts",
            ),
            vec![integer(1)],
        ));
        queries.push(pin(
            "surface_rust_impl_owners",
            super::super::surface_relations::relation_materialized_sql(
                super::super::surface_relations::RUST_RELATIONS,
                "surface_rust_impl_owners",
            ),
            vec![integer(1)],
        ));
        queries.push(pin(
            "surface_rust_import_owners",
            include_str!("surface_rust_import_owners.sql"),
            vec![integer(1)],
        ));
        queries.push(pin(
            "surface_rust_expansion_owners",
            include_str!("surface_rust_expansion_owners.sql"),
            vec![integer(1)],
        ));
        for entry in super::super::surface_relations::surface_owner_plan_pins() {
            let mut params = Vec::with_capacity(1 + entry.width);
            params.push(integer(1));
            params.extend((1..=entry.width as i64).map(integer));
            queries.push(pin(entry.name, entry.sql, params));
        }
        use super::super::rust_unit_summaries::structural_output;
        queries.push(pin(
            "rust_macro_invocations",
            super::super::rust_macro_invocations::SQL,
            vec![digest(1), text("crate::event"), text("unknown"), integer(0)],
        ));
        queries.push(pin(
            "rust_summary_gap_references",
            structural_output::GAP_REFERENCES_SQL,
            vec![integer(1)],
        ));
        queries.push(pin(
            "rust_summary_publication_digests",
            structural_output::PUBLICATION_DIGESTS_SQL,
            vec![integer(1)],
        ));
        for (label, sql) in structural_output::interface_queries()
            .into_iter()
            .chain([("trait-endpoints", structural_output::TRAIT_ENDPOINTS_SQL)])
        {
            queries.push(pin(
                format!("rust_interface_{label}"),
                sql,
                vec![integer(1)],
            ));
        }
        {
            use super::super::rust_placement_root_routes as root_routes;
            let surface = Value::Blob(root_routes::RUST_SURFACE_LIST.to_vec());
            queries.extend([
                pin(
                    "rust_root_route_placements",
                    root_routes::placements_sql(),
                    vec![
                        integer(1),
                        text(&"0".repeat(64)),
                        integer(0),
                        integer(1),
                        surface.clone(),
                    ],
                ),
                pin(
                    "rust_root_route_preload_names",
                    root_routes::PRELOAD_NAMES,
                    vec![integer(1)],
                ),
                pin(
                    "rust_root_route_preload_alternatives",
                    root_routes::PRELOAD_ALTERNATIVES,
                    vec![integer(1)],
                ),
                pin(
                    "rust_root_route_preload_direct",
                    root_routes::PRELOAD_DIRECT.as_str(),
                    vec![integer(1), surface.clone(), digest(1)],
                ),
                pin(
                    "rust_root_route_preload_globs",
                    root_routes::PRELOAD_GLOBS.as_str(),
                    vec![integer(1), surface.clone()],
                ),
                pin(
                    "rust_root_route_preload_parents",
                    root_routes::PRELOAD_PARENTS,
                    vec![integer(1)],
                ),
                pin(
                    "rust_root_route_preload_strong_type_names",
                    root_routes::PRELOAD_STRONG_TYPE_NAMES,
                    vec![integer(1)],
                ),
                pin(
                    "rust_root_route_preload_containers",
                    root_routes::PRELOAD_CONTAINERS,
                    vec![integer(1)],
                ),
                pin(
                    "rust_root_route_gap_any",
                    root_routes::GAP,
                    vec![
                        integer(1),
                        text("crate"),
                        text("x"),
                        Value::Null,
                        Value::Null,
                    ],
                ),
                pin(
                    "rust_root_route_gap_source",
                    root_routes::GAP,
                    vec![
                        integer(1),
                        text("crate"),
                        text("x"),
                        integer(12),
                        integer(5),
                    ],
                ),
                pin(
                    "rust_root_route_externs",
                    root_routes::EXTERNS.as_str(),
                    vec![integer(1), text("crate"), surface, text("dep")],
                ),
            ]);
        }
        // Pin every epoch trigger's actual body with the bound values SQLite
        // sees for real writes. Scan whole OLD/NEW identifiers so similarly
        // prefixed column names cannot be substituted partially.
        fn epoch_trigger_pin(name: &str, body: &str, shape: &str) -> PinnedQuery {
            let update = name.ends_with("_update");
            let mut sql = String::new();
            let mut params = Vec::new();
            let mut tokens = std::collections::BTreeMap::<String, usize>::new();
            let mut offset = 0;
            while offset < body.len() {
                let rest = &body[offset..];
                if rest.starts_with("OLD.") || rest.starts_with("NEW.") {
                    let end = rest[4..]
                        .bytes()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                        .count()
                        + 4;
                    let token = &rest[..end];
                    let index = if let Some(index) = tokens.get(token) {
                        *index
                    } else {
                        let interval = name.ends_with("_interval_update");
                        let is_new = token.starts_with("NEW.");
                        let new = update && is_new && !interval;
                        let col = &token[4..];
                        let value = match col {
                            "workspace_id" => text(&"0".repeat(64)),
                            "lang" => text("rust"),
                            "generation" => integer(if new { 2 } else { 1 }),
                            "valid_from" => {
                                integer(if interval && is_new && shape == "start_move" {
                                    2
                                } else {
                                    1
                                })
                            }
                            "valid_until" => {
                                if shape == "closed"
                                    || (shape == "transition" && new)
                                    || (interval
                                        && ((matches!(shape, "close" | "configuration_close")
                                            && is_new)
                                            || (shape == "reopen" && !is_new)))
                                {
                                    integer(5)
                                } else {
                                    Value::Null
                                }
                            }
                            "input_kind" => text(
                                if matches!(shape, "configuration" | "configuration_close") {
                                    "configuration"
                                } else {
                                    "source"
                                },
                            ),
                            "rel_path" => text(
                                if matches!(shape, "configuration" | "configuration_close") {
                                    "Cargo.toml"
                                } else {
                                    "src/lib.rs"
                                },
                            ),
                            "blob_oid" => text(&if new { "b" } else { "a" }.repeat(40)),
                            "parse_variant" => Value::Blob(Vec::new()),
                            "id" | "blob_id" | "file_version_id" | "summary_id" | "set_id" => {
                                integer(if new { 2 } else { 1 })
                            }
                            "family" => text("placement_impl"),
                            "member_ordinal" => integer(0),
                            "list_digest"
                            | "summary_digest"
                            | "fingerprint"
                            | "decision_digest"
                            | "derivation_identity"
                            | "member_surface_fingerprint"
                            | "format_tag" => digest(if new { 2 } else { 1 }),
                            "projection_digest" => text(&"c".repeat(64)),
                            "source_facts_version" | "admitted" | "file_present" => integer(1),
                            "go_source_version" | "member_no_facts_oid" => Value::Null,
                            "producer_epoch" => text("rust-resolution-epoch"),
                            "unit_kind" => text("crate"),
                            "unit_key" => text("crate::app"),
                            "publication_state" => text("complete"),
                            "source_role" => text("module"),
                            _ => panic!("unknown epoch trigger input {token}"),
                        };
                        params.push(value);
                        let index = params.len();
                        tokens.insert(token.to_owned(), index);
                        index
                    };
                    sql.push_str(&format!("?{index}"));
                    offset += end;
                } else {
                    let ch = rest.chars().next().unwrap();
                    sql.push(ch);
                    offset += ch.len_utf8();
                }
            }
            assert!(
                !sql.contains("OLD.") && !sql.contains("NEW."),
                "{name}: {sql}"
            );
            let pin_name = if shape.is_empty() {
                name.to_owned()
            } else {
                format!("{name}_{shape}")
            };
            pin(pin_name, sql, params)
        }
        let migration = include_str!(
            "../../../../bifrost-core/migrations/cache/0601-rust-selection-epoch-triggers.sql"
        );
        let mut count = 0;
        for part in migration.split("CREATE TRIGGER ").skip(1) {
            let name = part.split_whitespace().next().unwrap();
            let body = part
                .split_once("BEGIN")
                .unwrap()
                .1
                .split_once("\nEND;")
                .unwrap()
                .0;
            count += 1;
            if name.ends_with("workspace_file_versions_interval_update") {
                for shape in ["close", "reopen", "start_move", "configuration_close"] {
                    queries.push(epoch_trigger_pin(name, body, shape));
                }
            } else if name.starts_with("workspace_selection_epochs_workspace_file_versions_") {
                queries.push(epoch_trigger_pin(name, body, "open"));
                queries.push(epoch_trigger_pin(name, body, "closed"));
                if name.ends_with("_insert") {
                    queries.push(epoch_trigger_pin(name, body, "configuration"));
                }
                if name.ends_with("_update") {
                    queries.push(epoch_trigger_pin(name, body, "transition"));
                }
            } else {
                queries.push(epoch_trigger_pin(name, body, ""));
            }
        }
        assert_eq!(count, 19);
        for (name, id) in [
            ("register_blobs_insert_fresh", Value::Null),
            ("register_blobs_insert_replacement", integer(7)),
        ] {
            queries.push(pin(
                name,
                super::super::REGISTER_BLOBS_INSERT_SQL,
                vec![
                    text(&"a".repeat(40)),
                    text("rust"),
                    integer(1),
                    Value::Blob(Vec::new()),
                    id,
                ],
            ));
        }
        queries.extend([
            pin(
                "callable_candidate_availability_stable",
                super::super::relational_query::CALLABLE_CANDIDATE_AVAILABILITY_SQL,
                vec![
                    text("java"),
                    text(""),
                    text("demo.Widget"),
                    text("demo"),
                    text("Widget"),
                ],
            ),
            pin(
                "callable_candidate_availability_anchored",
                super::super::relational_query::CALLABLE_CANDIDATE_AVAILABILITY_SQL,
                vec![
                    text("java"),
                    text("demo"),
                    text("demo.Widget"),
                    text("demo"),
                    text("Widget"),
                ],
            ),
            pin(
                "callable_fact_blob_id",
                super::super::relational_query::CALLABLE_BLOB_ID_SQL,
                vec![text(OID), text("java"), Value::Blob(Vec::new())],
            ),
            pin(
                "callable_fact_signatures",
                super::super::relational_query::CALLABLE_SIGNATURE_SQL,
                vec![integer(1), integer(0)],
            ),
            pin(
                "callable_fact_metadata",
                super::super::relational_query::callable_metadata_sql(),
                vec![integer(1), integer(0), integer(0)],
            ),
            pin(
                "python_receiver_competing_writers",
                super::super::python_member_rows::PYTHON_RECEIVER_COMPETING_WRITERS_SQL,
                vec![integer(1), integer(1)],
            ),
            pin(
                "python_receiver_parameter_unchanged",
                super::super::python_member_rows::PYTHON_RECEIVER_PARAMETER_UNCHANGED_SQL,
                vec![integer(1), integer(1), integer(1)],
            ),
        ]);
        queries.extend([
            pin("python_open_member_site_routes", super::super::selected_read::queries::python::PYTHON_OPEN_MEMBER_SITE_ROUTES_SQL, vec![integer(1), integer(1), integer(2)]),
            pin("python_getattr_callee", super::super::selected_read::queries::python::PYTHON_GETATTR_CALLEE_SQL, vec![integer(1), integer(1)]),
            pin("python_class_body_field_property", super::super::selected_read::queries::python::PYTHON_CLASS_BODY_FIELD_PROPERTY_SQL, vec![integer(1), integer(1)]),
            pin("python_definition_declaration_range", super::super::selected_read::queries::python::PYTHON_DEFINITION_DECLARATION_RANGE_SQL, vec![integer(1), integer(1)]),
            pin("python_definition_mount_interior_ready", super::super::selected_read::queries::python::PYTHON_DEFINITION_MOUNT_INTERIOR_READY_SQL, vec![integer(1)]),
            pin("python_claimed_named_definition_keys", super::super::selected_read::queries::python::PYTHON_CLAIMED_NAMED_DEFINITION_KEYS_SQL, vec![integer(1), text("field")]),
            pin("python_unclaimed_named_definition_keys", super::super::selected_read::queries::python::PYTHON_UNCLAIMED_NAMED_DEFINITION_KEYS_SQL, vec![integer(1), text("field")]),
            pin("python_claimed_named_definition_keys_exhaustive", super::super::selected_read::queries::python::PYTHON_CLAIMED_NAMED_DEFINITION_KEYS_EXHAUSTIVE_SQL, vec![integer(1), text("field")]),
            pin("python_unclaimed_named_definition_keys_exhaustive", super::super::selected_read::queries::python::PYTHON_UNCLAIMED_NAMED_DEFINITION_KEYS_EXHAUSTIVE_SQL, vec![integer(1), text("field")]),
            pin("python_mount_interior_ready", super::super::selected_read::queries::python::PYTHON_MOUNT_INTERIOR_READY_SQL, vec![integer(1)]),
            pin("python_mount_own_module_anchor", super::super::selected_read::queries::python::PYTHON_MOUNT_OWN_MODULE_ANCHOR_SQL, vec![integer(1)]),
            pin("python_unit_scalar_header", super::super::selected_read::queries::python::PYTHON_UNIT_SCALAR_HEADER_SQL, vec![integer(1), integer(1)]),
            pin("python_unit_fq_segments", super::super::selected_read::queries::python::PYTHON_UNIT_FQ_SEGMENTS_SQL, vec![integer(1), integer(1)]),
            pin("python_unit_exact_identity", super::super::selected_read::queries::python::PYTHON_UNIT_EXACT_IDENTITY_SQL, vec![integer(1), integer(1)]),
        ]);
        queries.push(pin(
            "selected_configuration_input_paths",
            super::super::api_impls::SELECTED_CONFIGURATION_INPUT_PATHS_SQL,
            vec![text("workspace"), text("rust"), integer(1), integer(1)],
        ));
        queries.push(pin(
            "python_admitted_spellings",
            super::super::selected_read::queries::python::PYTHON_ADMITTED_SPELLINGS_SQL,
            vec![integer(1), text("src/x.py")],
        ));
        queries
    }

    #[doc(hidden)]
    pub fn plan_rows(
        conn: &Connection,
        query: &PinnedQuery,
    ) -> std::result::Result<Vec<String>, String> {
        if query.name.starts_with("rust_impl_children") {
            use rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG;

            // Match the retained resolution reader's production policy. Other
            // pins still run under their original general-reader policy.
            let previous = conn
                .db_config(SQLITE_DBCONFIG_ENABLE_QPSG)
                .map_err(|error| error.to_string())?;
            conn.set_db_config(SQLITE_DBCONFIG_ENABLE_QPSG, true)
                .map_err(|error| error.to_string())?;
            let plan = plan_rows_for_sql(conn, &query.sql, &query.params);
            conn.set_db_config(SQLITE_DBCONFIG_ENABLE_QPSG, previous)
                .map_err(|error| error.to_string())?;
            plan
        } else {
            plan_rows_for_sql(conn, &query.sql, &query.params)
        }
    }

    #[doc(hidden)]
    pub fn plan_rows_for_sql(
        conn: &Connection,
        sql: &str,
        params: &[Value],
    ) -> std::result::Result<Vec<String>, String> {
        let mut statement = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .map_err(|error| format!("prepare: {error}"))?;
        statement
            .query_map(params_from_iter(params.iter()), |row| {
                row.get::<_, String>(3)
            })
            .map_err(|error| format!("bind: {error}"))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|error| format!("read: {error}"))
    }

    /// One pinned query's plan on the store it was asked about.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PinnedQueryPlan {
        /// The registry name of the pinned query, such as
        /// `mounted_declaration_scan`.
        pub pin: String,
        /// The `detail` column of `EXPLAIN QUERY PLAN`, one entry per plan row,
        /// in plan order.
        pub plan: Vec<String>,
    }

    /// Plan every registered pinned query against a real repository store.
    ///
    /// Call it before and after [`AnalyzerStore::refresh_planner_statistics`]
    /// and compare the two results: a pin whose plan differs is one the
    /// statistics moved, which is the plan-flip evidence issue #3016 reports
    /// per repository.
    ///
    /// The reader's revisioned workspace views are pointed at an empty
    /// selection, exactly as the operator dump does, so the plans depend only
    /// on the schema and on `sqlite_stat1` and not on which workspace happened
    /// to be current.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn pinned_query_plans(store: &AnalyzerStore) -> Result<Vec<PinnedQueryPlan>> {
        let conn = store.read_conn_for_workspace(&WorkspaceSnapshots::default())?;
        prepare_pin_context(&conn);
        let _staging = prepare_staged_writer_replay(&conn)?;
        pinned_queries()
            .into_iter()
            .map(|query| {
                plan_rows(&conn, &query)
                    .map(|plan| PinnedQueryPlan {
                        pin: query.name.clone(),
                        plan,
                    })
                    .map_err(|error| {
                        StoreError::new(format!("planning pinned query {}: {error}", query.name))
                    })
            })
            .collect()
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod tests {
    #[cfg(test)]
    use super::rust_tests_test_support::*;

    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;
    #[cfg(test)]
    use std::collections::{HashMap, HashSet};

    #[cfg(test)]
    use std::path::PathBuf;

    #[cfg(test)]
    use rusqlite::Connection;

    #[cfg(test)]
    use super::super::AnalyzerStore;

    // The pinned SQL, its bindings, and the two helpers that plan it live in
    // `pinned_plans` so the benchmark can call them too; the pin tests in
    // `store/mod.rs` still reach them through this module's path, which is why
    // the three they use are re-exported rather than merely imported.
    #[cfg(test)]
    use super::pinned_plans::OID;

    #[cfg(test)]
    use super::pinned_plans::{pinned_queries, plan_rows, prepare_staged_writer_replay};

    #[cfg(test)]
    use super::pinned_plans::RUST_MACRO_WALK_QUERIES;
    #[cfg(test)]
    pub(crate) use super::pinned_plans::prepare_pin_context;
    #[cfg(test)]
    pub(crate) use super::pinned_plans::{explain_pin, pinned};

    #[cfg(test)]
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

    #[cfg(test)]
    #[test]
    fn import_source_gap_read_seeks_sparse_index() {
        for populated in [false, true] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            conn.execute_batch("INSERT INTO workspace_import_graphs VALUES('workspace',zeroblob(32),zeroblob(32),1,0); INSERT INTO workspace_import_sources(workspace_id,source_path,source_identity) VALUES('workspace','a.ts',zeroblob(32));").unwrap();
            if populated {
                conn.execute(
                    "UPDATE workspace_import_sources SET incompleteness_jsonb=jsonb('[1]')",
                    [],
                )
                .unwrap();
            }
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                let mut statement = conn.prepare("EXPLAIN QUERY PLAN SELECT source_path FROM workspace_import_sources INDEXED BY idx_workspace_import_sources_incomplete WHERE workspace_id='workspace' AND incompleteness_jsonb IS NOT NULL ORDER BY source_path").unwrap();
                let plan = statement
                    .query_map([], |row| row.get::<_, String>(3))
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                assert!(
                    plan.iter().any(|line| line.contains("SEARCH")
                        && line.contains("idx_workspace_import_sources_incomplete")),
                    "{state}: {plan:?}"
                );
                let mut forward = conn.prepare("EXPLAIN QUERY PLAN SELECT source_path FROM workspace_import_sources INDEXED BY idx_workspace_import_sources_incomplete WHERE workspace_id='workspace' AND incompleteness_jsonb IS NOT NULL AND source_path IN ('a.ts','b.ts') ORDER BY source_path").unwrap();
                let forward_plan = forward
                    .query_map([], |row| row.get::<_, String>(3))
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                assert!(
                    forward_plan.iter().any(|line| line.contains("SEARCH")
                        && line.contains("idx_workspace_import_sources_incomplete")
                        && line.contains("source_path")),
                    "{state}: {forward_plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn rust_graph_unit_macro_hosts_plan_seeks_every_stored_table() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        let query = pinned("rust_graph_unit_macro_hosts");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            // Only the statement's own materialized sets may be read whole.
            for step in plan.iter().filter(|step| step.starts_with("SCAN ")) {
                assert!(
                    matches!(
                        step.split(' ').nth(1),
                        Some("unit" | "own" | "dependency" | "generated" | "names" | "hosts")
                    ),
                    "{state}: {step}: {plan:#?}"
                );
            }
            // Only the crate's own files are looked up, each by its path, so the
            // cost does not follow the number of files in the workspace.
            assert!(
                plan.iter()
                    .any(|step| step.starts_with("SEARCH mount USING")
                        && step.contains("(storage_language=? AND persisted_relative_path=?)")),
                "{state}: {plan:#?}"
            );
            // Generated items are read through the selected crates. The index on
            // names would also visit the summaries of other crates and revisions.
            let items = plan
                .iter()
                .filter(|step| step.starts_with("SEARCH item "))
                .collect::<Vec<_>>();
            assert!(
                items.len() == 3 && items.iter().all(|step| step.contains("(summary_id=?")),
                "{state}: {plan:#?}"
            );
            // Without a generated item in a dependency, no spelling is read.
            for alias in ["reference", "segment"] {
                let read = plan
                    .iter()
                    .position(|step| step.starts_with(&format!("SEARCH {alias} USING")))
                    .unwrap_or_else(|| panic!("{state}: {alias}: {plan:#?}"));
                assert!(plan[read].contains("blob_id=?"), "{state}: {plan:#?}");
                assert!(
                    plan[read - 2].starts_with("SCAN generated")
                        && plan[read - 1].starts_with("SCAN own"),
                    "{state}: {alias}: {plan:#?}"
                );
            }
            for alias in ["input", "expansion", "token"] {
                assert!(
                    plan.iter()
                        .any(|step| step.starts_with(&format!("SEARCH {alias} USING"))
                            && step.contains("blob_id=?")),
                    "{state}: {alias}: {plan:#?}"
                );
            }
        }
    }

    #[cfg(test)]
    use brokk_bifrost_core::cache_gc::planner_statistics_row_count;

    #[cfg(test)]
    use brokk_bifrost_core::cache_gc::with_representative_statistics;

    #[cfg(test)]
    mod derive_helper_conditions {
        use super::*;
        use crate::analyzer::resolution::LoweringGapOrigin::Extracted;
        use crate::analyzer::store::{
            resolution_operation::rust_crate_context::{
                DERIVE_HELPER_CONDITIONS, SELECTED_MODULE_PLACEMENTS_SCHEMA_SQL,
            },
            resolution_prepare::resolution_rows::gap_origin_code,
            surface_relations::{RUST_RELATIONS, list_digest},
        };
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::{
            GeneratedItemSurface, UnsupportedPlacementBoundary, UnsupportedScopeOrBinder,
        };
        use rusqlite::{
            hooks::{AuthAction, AuthContext, Authorization},
            types::Value,
        };
        use std::{
            collections::BTreeSet,
            sync::{Arc, Mutex},
        };

        fn bindings(payload: &str) -> [Value; 4] {
            [
                Value::Integer(gap_origin_code(Extracted(UnsupportedScopeOrBinder))),
                Value::Text(payload.into()),
                Value::Integer(gap_origin_code(Extracted(GeneratedItemSurface))),
                Value::Integer(gap_origin_code(Extracted(UnsupportedPlacementBoundary))),
            ]
        }

        fn seed(conn: &Connection) {
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(conn);
            prepare_pin_context(conn);
            crate::analyzer::store::rust_crates::register_functions(conn).unwrap();
            // Populate the reader's real tables without constructing unrelated
            // publication parents. Historical owners share the selected paths.
            conn.execute_batch(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO selected_workspace_revisions VALUES (printf('%064d',0),'rust',0,5);
                 WITH RECURSIVE n(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM n WHERE id<64)
                 INSERT INTO blobs(id,blob_oid,lang)
                 SELECT id,printf('%040x',id),'rust' FROM n;
                 INSERT INTO workspace_file_versions
                   (file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
                 SELECT id,printf('%064d',0),'rust',0,printf('src/m%d.rs',id),blob_oid,printf('%064x',0),1
                 FROM blobs;
                 INSERT INTO selected_resolution_mounts
                   (mount_ordinal,blob_id,storage_language,persisted_relative_path)
                 SELECT id,id,'rust',printf('src/m%d.rs',id) FROM blobs;
                 INSERT INTO selected_resolution_mounts
                   (mount_ordinal,blob_id,storage_language,persisted_relative_path)
                 VALUES (65,1,'go','src/non-rust.go');
                 WITH RECURSIVE n(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM n WHERE id<40)
                 INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
                     producer_epoch,derivation_identity,complete,member_count,output_digest,publication_state)
                 SELECT id,'rust','rust_crate',CAST(printf('%032x',id) AS BLOB),
                        CAST(printf('%032x',id) AS BLOB),'test',zeroblob(32),1,64,zeroblob(32),'complete'
                 FROM n;
                 INSERT INTO resolution_unit_summary_members
                   (summary_id,member_ordinal,blob_id,rel_path,source_role)
                 SELECT summary_id,id,id,printf('src/m%d.rs',id),'source'
                 FROM resolution_unit_summaries CROSS JOIN blobs
                 WHERE summary_id>4 OR (summary_id=1 AND id IN (1,4))
                    OR (summary_id=2 AND id IN (2,4)) OR (summary_id=3 AND id=3)
                    OR (summary_id=4 AND id BETWEEN 6 AND 64);
                 INSERT INTO rust_resolution_unit_summary_contexts
                   (summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
                 SELECT summary_id,'lib','fixture','2024','std',
                        jsonb(CASE summary_id WHEN 2 THEN '[\"windows\"]' ELSE '[\"unix\",\"target_endian = \\\"little\\\"\"]' END),1,0
                 FROM resolution_unit_summaries;
                 INSERT INTO resolution_unit_summary_placements
                 SELECT summary_id,'',member_ordinal,0 FROM resolution_unit_summary_members;
                 INSERT INTO resolution_unit_summary_placements VALUES (1,'crate::also',1,0);
                 INSERT INTO source_rust_module_scopes(blob_id,ordinal,declaration_id,module_name,imports_macros)
                 SELECT id,0,NULL,'',1 FROM blobs;
                 INSERT INTO source_rust_declaration_properties
                   (blob_id,declaration_id,visibility,cfg_condition,declaration_kind,macro_exported,trait_impl_member,has_impl_or_trait_ancestor,nearest_declaration_boundary,
                    derive_helper_attributes,builtin_derives)
                 SELECT id,declaration,'public','atom windows',CASE declaration WHEN 3 THEN 5 ELSE 1 END,0,0,0,0,
                        CASE declaration WHEN 1 THEN jsonb('[\"helper_a\",\"helper_b\"]') END,
                        CASE declaration WHEN 2 THEN jsonb('[\"Clone\",\"Debug\"]') END
                 FROM blobs CROSS JOIN (SELECT 1 AS declaration UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 5);
                 INSERT INTO source_rust_macro_inputs
                   (blob_id,invocation_occurrence_id,start_byte,source,native_gap_site,native_scope,invocation_start_byte,cfg_condition)
                 SELECT id,0,0,'m!()',4,0,0,'atom windows' FROM blobs;
                 INSERT INTO source_rust_macro_input_tokens
                   (blob_id,invocation_occurrence_id,ordinal,source_occurrence_id,parent_ordinal,syntax_kind,start_byte,end_byte)
                 SELECT id,0,0,0,NULL,'token_tree',0,4 FROM blobs;",
            ).unwrap();
            conn.execute(
                "UPDATE resolution_unit_summaries SET derivation_identity=?1 WHERE summary_id<=4",
                [crate::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity().as_slice()],
            ).unwrap();
            let identity =
                brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                    crate::analyzer::Language::Rust,
                );
            let producer_epoch = super::super::super::resolution::resolution_bundle_epoch(
                crate::analyzer::Language::Rust,
            );
            conn.execute(
                "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES ('rust',?1)",
                [producer_epoch],
            )
            .unwrap();
            conn.execute(
                "UPDATE resolution_unit_summaries SET producer_epoch=?1",
                [producer_epoch],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_fact_manifests
                   (blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,
                    node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state,native_bridge_count)
                 SELECT id,?1,?2,4,0,4,0,0,0,0,1,0,'building',4 FROM blobs",
                rusqlite::params![
                    identity.facts_version,
                    identity.witness.as_ref().map(|w| w.as_slice())
                ],
            )
            .unwrap();
            conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version) SELECT id,'rust',0,'',0,0,0,0,0,0,0,0,1,?1 FROM blobs",[identity.facts_version]).unwrap();
            conn.execute_batch("INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,name_occurrence_id,start_byte,end_byte,start_line,end_line,name_start_byte,name_end_byte,name_start_line,name_end_line,provenance)
                SELECT blob_id,declaration_id,declaration_id,declaration_id,0,4,1,1,0,1,1,1,0 FROM source_rust_declaration_properties;
                INSERT INTO source_native_declaration_bridges
                SELECT blob_id,declaration_id,declaration_id FROM source_rust_declaration_properties;
                INSERT INTO resolution_rust_declaration_authorities
                  (blob_id,semantic_key,source_site,declaration,module_context,module_declaration,cfg_condition)
                SELECT blob_id,declaration_id,declaration_id,declaration_id,0,NULL,jsonb('[]')
                FROM source_rust_declaration_properties;
                INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) SELECT id,1,0,0,4,0,2,6,14,1,1,1,1,0,0,1 FROM blobs;
                INSERT INTO source_rust_module_inventory(blob_id,ordinal,parent_scope_ordinal,declaration_id,module_name) SELECT id,0,0,NULL,'' FROM blobs;
                INSERT INTO source_rust_module_declarations(body_provenance,blob_id,declaration_id,module_name,body_occurrence_id,path_attribute,macro_use,test_gated,body_start_byte,body_end_byte) SELECT NULL,id,3,'external',NULL,NULL,0,0,NULL,NULL FROM blobs;
                INSERT INTO source_rust_item_syntax(blob_id,occurrence_id,has_error) SELECT id,0,0 FROM blobs;
                INSERT INTO source_rust_item_contexts(blob_id,occurrence_id,ordinal,parent_occurrence_id,owner_declaration_id,context_kind,start_byte,end_byte,provenance) SELECT id,0,0,NULL,NULL,0,0,4,0 FROM blobs;
                UPDATE source_fact_manifests SET publication_state='complete';").unwrap();
            conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) SELECT id,'rust','rust',?1,zeroblob(32),0,1,0,'complete' FROM blobs",[producer_epoch]).unwrap();
            conn.execute_batch(
                "INSERT INTO resolution_unit_summary_versions
                   (workspace_id,lang,generation,unit_key,valid_from,summary_id)
                 SELECT printf('%064d',0),'rust',0,unit_key,1,summary_id
                 FROM resolution_unit_summaries WHERE summary_id<=4;
                 INSERT INTO rust_resolution_unit_summary_versions
                   (workspace_id,lang,generation,unit_key,valid_from,summary_id)
                 SELECT workspace_id,lang,generation,unit_key,valid_from,summary_id
                 FROM resolution_unit_summary_versions;",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_summary_coordinate_families
                 SELECT summary_id,'placement_impl',?1 FROM resolution_unit_summaries WHERE summary_id<=4",
                [list_digest(RUST_RELATIONS).as_slice()],
            ).unwrap();
            crate::analyzer::store::fill_selected_rust_units(conn).unwrap();
            assert_eq!(
                conn.query_row(
                    "SELECT count(*) FROM temp.selected_rust_unit_summaries",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
                4,
                "the selected summaries must match the active producer"
            );
            // Model a missing context in the selected snapshot after roster fill.
            assert_eq!(
                conn.execute(
                    "DELETE FROM rust_resolution_unit_summary_contexts WHERE summary_id=3",
                    [],
                )
                .unwrap(),
                1
            );
            let origins = bindings("[]");
            conn.execute(
                "INSERT INTO resolution_gap_reasons
                 SELECT id,reason,reason,origin
                 FROM blobs CROSS JOIN (
                   SELECT 1 AS reason,?1 AS origin UNION ALL SELECT 2,?3
                   UNION ALL SELECT 3,?4 UNION ALL SELECT 4,999 UNION ALL SELECT 5,?4
                 )",
                rusqlite::params_from_iter(&origins),
            )
            .unwrap();
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint)
                 SELECT blobs.id,blobs.id,blobs.generation,?1,NULL,?2,meta.publication_witness,?3,zeroblob(32)
                 FROM blobs JOIN blob_meta AS meta ON meta.blob_id=blobs.id",
                rusqlite::params![identity.facts_version,producer_epoch,list_digest(RUST_RELATIONS).as_slice()],
            )
            .unwrap();
            conn.execute_batch(
                "INSERT INTO surface_ids SELECT set_id,7,0,0 FROM surface_sets;
                 PRAGMA foreign_keys=ON;",
            )
            .unwrap();
            assert_eq!(
                conn.query_row(
                    "SELECT count(*) FROM temp.surface_dense WHERE id_space=7",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
                64,
                "all selected source publications must admit their scope coordinates"
            );
        }

        fn split_arms() -> (&'static str, Vec<&'static str>) {
            let (body, _) = DERIVE_HELPER_CONDITIONS
                .rsplit_once(" ORDER BY 1, 2, 3, 4, 5")
                .unwrap();
            let (with_ctes, _) = body.split_once("\nSELECT ").unwrap();
            let arms = &body[with_ctes.len() + 1..];
            (with_ctes, arms.split("\n UNION ALL\n").collect())
        }

        fn explain(conn: &Connection, sql: &str, bindings: &[Value]) -> Vec<String> {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let count = stmt.parameter_count();
            stmt.query_map(rusqlite::params_from_iter(&bindings[..count]), |row| {
                row.get(3)
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        }

        /// The macro-input arm probes the mount's small `mount_ctx` result by
        /// mount ordinal through a transient index. It is built once from that
        /// result, not from a stored table.
        const MOUNT_CTX_INDEX: &str = "SEARCH x USING AUTOMATIC COVERING INDEX (mount_ordinal=?)";

        fn assert_bounded_plan(
            state: PlannerStatisticsState,
            plan: &[String],
            allow_order: bool,
            allow_cfg_ctes: bool,
        ) {
            for detail in plan {
                assert!(
                    (!detail.contains("AUTOMATIC") || detail == MOUNT_CTX_INDEX)
                        && (!detail.contains("MATERIALIZE")
                            || detail == "MATERIALIZE mount_ctx"
                            || (allow_cfg_ctes
                                && matches!(
                                    detail.as_str(),
                                    "MATERIALIZE cfg_candidates" | "MATERIALIZE cfg_mounts"
                                )))
                        && (!detail.contains("USE TEMP B-TREE")
                            || (allow_order && detail == "USE TEMP B-TREE FOR ORDER BY")
                            || detail == "USE TEMP B-TREE FOR DISTINCT"),
                    "{state}: {plan:#?}"
                );
                if let Some(scan) = detail.strip_prefix("SCAN ") {
                    assert!(
                        scan.split_ascii_whitespace().next() == Some("selected")
                            || (allow_cfg_ctes
                                && matches!(
                                    scan.split_ascii_whitespace().next(),
                                    Some("candidate" | "cfg_candidates" | "cfg_mounts")
                                ))
                            || scan.contains(" VIRTUAL TABLE INDEX "),
                        "{state}: unexpected scan {detail}: {plan:#?}"
                    );
                }
            }
        }

        #[test]
        #[hardwon("#15437: exact reasons paid for unrelated cfg proofs and historical member rows")]
        fn derive_helper_conditions_seek_each_frontier_under_both_statistics_states() {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            seed(&conn);
            let (with_ctes, arms) = split_arms();
            let exact_gap = "SEARCH gap USING PRIMARY KEY (blob_id=? AND reason=?)";
            let macro_frontier = "source_rust_macro_inputs_conditional_frontier";
            let expected: [&[&str]; 5] = [
                &[exact_gap],
                &["source_rust_declaration_properties_derive_helpers"],
                &[
                    exact_gap,
                    macro_frontier,
                    "(blob_id=? AND native_gap_site=?)",
                    "resolution_gap_reasons_site",
                    "SEARCH gap USING PRIMARY KEY (blob_id=?)",
                ],
                &[exact_gap],
                &["source_rust_declaration_properties_builtin_derives"],
            ];
            assert_eq!(arms.len(), 5);
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                for payload in ["[[1,1]]", "[[1,null]]"] {
                    let args = bindings(payload);
                    let compound = explain(&conn, DERIVE_HELPER_CONDITIONS, &args);
                    assert_bounded_plan(state, &compound, true, true);
                    assert_eq!(
                        compound
                            .iter()
                            .filter(|row| row.as_str() == exact_gap)
                            .count(),
                        4,
                        "{state}, {payload}: {compound:#?}"
                    );
                    for (index, (arm, seeks)) in arms.iter().zip(expected).enumerate() {
                        let plan = explain(&conn, &format!("{with_ctes}\n{arm}"), &args);
                        assert_bounded_plan(state, &plan, false, true);
                        for seek in seeks {
                            assert!(
                                plan.iter()
                                    .any(|row| row.starts_with("SEARCH ") && row.contains(seek)),
                                "{state}, arm {index}, {payload}: missing {seek}: {plan:#?}"
                            );
                        }
                        if index == 2 {
                            for (needle, expected_count) in [
                                (exact_gap, 2),
                                (
                                    "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)",
                                    1,
                                ),
                                ("SCAN selected", 1),
                                ("MATERIALIZE cfg_candidates", 1),
                                ("MATERIALIZE mount_ctx", 1),
                            ] {
                                assert_eq!(
                                    plan.iter().filter(|row| row.contains(needle)).count(),
                                    expected_count,
                                    "{state}, {payload}, {needle}: {plan:#?}"
                                );
                            }
                            assert_eq!(
                                plan.iter()
                                    .filter(|row| row.starts_with("SEARCH input")
                                        && row.contains(macro_frontier))
                                    .count(),
                                2,
                                "{state}, {payload}: {plan:#?}"
                            );
                        }
                    }
                }
            }
        }

        #[test]
        #[hardwon(
            "#16147: derive-helper union arm re-scanned all selected summaries per macro-input row"
        )]
        fn derive_helper_macro_input_arm_scans_selected_summaries_once() {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            seed(&conn);
            let (with_ctes, arms) = split_arms();
            assert_eq!(arms.len(), 5);
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                for payload in [
                    "[[1,1]]",
                    "[[1,null]]",
                    "[[1,null],[2,null],[3,null],[4,null],[5,null]]",
                ] {
                    let plan = explain(
                        &conn,
                        &format!("{with_ctes}\n{}", arms[2]),
                        &bindings(payload),
                    );
                    assert_bounded_plan(state, &plan, false, true);
                    for needle in [
                        "SCAN selected",
                        "MATERIALIZE cfg_candidates",
                        "MATERIALIZE mount_ctx",
                    ] {
                        assert_eq!(
                            plan.iter().filter(|row| row.contains(needle)).count(),
                            1,
                            "{state}, {payload}, {needle}: {plan:#?}"
                        );
                    }
                    assert_eq!(
                        plan.iter()
                            .filter(|row| row.starts_with("SEARCH input")
                                && row.contains("source_rust_macro_inputs_conditional_frontier"))
                            .count(),
                        2,
                        "{state}, {payload}: {plan:#?}"
                    );
                }
            }
        }

        #[test]
        #[hardwon(
            "#15437: container placement readers must stay bounded for mount and summary/member lookups without scanning selected summaries"
        )]
        fn rust_container_placements_seek_by_mount_and_by_summary_member() {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            seed(&conn);

            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                for (predicate, keys, args) in [
                    (
                        "mount_ordinal = ?1 AND module_declaration IS ?2",
                        [
                            ("SEARCH mount ", "USING PRIMARY KEY (mount_ordinal=?)"),
                            (
                                "SEARCH members ",
                                "resolution_unit_summary_members_path (rel_path=?",
                            ),
                        ],
                        [Value::Integer(1), Value::Null],
                    ),
                    (
                        "summary_id = ?1 AND member_ordinal = ?2",
                        [
                            ("SEARCH members ", "summary_id=? AND member_ordinal=?"),
                            (
                                "SEARCH mount ",
                                "(storage_language=? AND persisted_relative_path=?)",
                            ),
                        ],
                        [Value::Integer(1), Value::Integer(1)],
                    ),
                ] {
                    let sql = format!(
                        "SELECT * FROM selected_rust_container_placements WHERE {predicate}"
                    );
                    let plan = explain(&conn, &sql, &args);
                    assert_bounded_plan(state, &plan, false, false);
                    for (prefix, key) in keys {
                        assert!(
                            plan.iter()
                                .any(|row| row.starts_with(prefix) && row.contains(key)),
                            "{state}, {predicate}: missing {prefix}...{key}: {plan:#?}"
                        );
                    }
                    assert_eq!(
                        conn.prepare(&sql)
                            .unwrap()
                            .query_map(rusqlite::params_from_iter(&args), |row| row
                                .get::<_, String>(7))
                            .unwrap()
                            .collect::<rusqlite::Result<BTreeSet<_>>>()
                            .unwrap(),
                        BTreeSet::from(["crate".into(), "crate::also".into()])
                    );
                }
            }
        }

        type Condition = (i64, i64, Option<String>, i64, String);
        type Read = (Option<String>, String, String, Option<String>);

        fn observed_conditions(
            conn: &Connection,
            sql: &str,
            payload: &str,
        ) -> (Vec<Condition>, BTreeSet<Read>) {
            let reads = Arc::new(Mutex::new(BTreeSet::new()));
            let recorded = Arc::clone(&reads);
            conn.authorizer(Some(move |context: AuthContext<'_>| {
                if let AuthAction::Read {
                    table_name,
                    column_name,
                } = context.action
                {
                    recorded.lock().unwrap().insert((
                        context.database_name.map(str::to_owned),
                        table_name.to_owned(),
                        column_name.to_owned(),
                        // These CTEs read the same base columns as the legacy
                        // correlated subqueries, under their CTE names.
                        context
                            .accessor
                            .filter(|accessor| {
                                !matches!(*accessor, "mount_ctx" | "cfg_candidates" | "cfg_mounts")
                            })
                            .map(str::to_owned),
                    ));
                }
                Authorization::Allow
            }))
            .unwrap();
            let rows = conn
                .prepare(sql)
                .unwrap()
                .query_map(rusqlite::params_from_iter(bindings(payload)), |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
                .unwrap();
            (rows, Arc::into_inner(reads).unwrap().into_inner().unwrap())
        }

        #[test]
        fn derive_helper_cfg_mixed_mount_excludes_non_module() {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            seed(&conn);
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                for payload in ["[[1,3],[1,4],[1,5]]", "[[1,null]]"] {
                    let (actual, _) = observed_conditions(&conn, DERIVE_HELPER_CONDITIONS, payload);
                    let (legacy, _) =
                        observed_conditions(&conn, LEGACY_DERIVE_HELPER_CONDITIONS, payload);
                    assert_eq!(actual, legacy, "{state}, {payload}");
                    assert!(
                        actual.iter().any(|row| row.1 == 3 && row.2.is_none()),
                        "{state}, {payload}: {actual:?}"
                    );
                    assert!(
                        actual.iter().any(|row| row.1 == 4 && row.2.is_none()),
                        "{state}, {payload}: {actual:?}"
                    );
                    assert!(
                        !actual.iter().any(|row| row.1 == 5),
                        "{state}, {payload}: {actual:?}"
                    );
                }
            }
        }

        #[test]
        fn derive_helper_cfg_duplicate_concrete_reasons_preserve_multiplicity() {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            seed(&conn);
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                for (payload, count) in [
                    ("[[1,3],[1,3]]", 2),
                    ("[[1,4],[1,4]]", 2),
                    ("[[1,3],[1,4],[1,3],[1,4]]", 4),
                ] {
                    let (actual, _) = observed_conditions(&conn, DERIVE_HELPER_CONDITIONS, payload);
                    let (legacy, _) =
                        observed_conditions(&conn, LEGACY_DERIVE_HELPER_CONDITIONS, payload);
                    assert_eq!(actual.len(), count, "{state}, {payload}: {actual:?}");
                    assert_eq!(actual, legacy, "{state}, {payload}");
                }
            }
        }

        #[test]
        #[hardwon(
            "#15437: the split must preserve ordered multiplicity and SQLite read attribution"
        )]
        fn derive_helper_conditions_preserve_ordered_rows_and_authorizer_reads() {
            const DROP_VIEW: &str = "DROP VIEW temp.selected_rust_container_placements;";
            // The placement view at 3695f489df9 is the parity oracle.
            const LEGACY_PLACEMENTS: &str = "CREATE TEMP VIEW IF NOT EXISTS selected_rust_container_placements AS
 SELECT mount.mount_ordinal, mount.blob_id, scope.ordinal AS scope_ordinal,
        scope.declaration_id AS module_declaration, owner.unit_key,
        placement.summary_id, placement.member_ordinal,
        CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END AS container_path,
        member.blob_id AS placement_blob
 FROM selected_resolution_mounts AS mount
 JOIN temp.selected_unit_member_blobs AS member
   ON member.rel_path=mount.persisted_relative_path
 JOIN selected_rust_unit_summaries AS owner ON owner.summary_id=member.summary_id
 JOIN main.resolution_unit_summary_placements AS placement
   ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
 JOIN source_rust_module_scopes AS scope
   ON scope.blob_id=mount.blob_id AND scope.ordinal IN (
    SELECT persisted.dense_id FROM temp.surface_dense AS persisted
    WHERE member.blob_id=mount.blob_id
      AND persisted.blob_id=mount.blob_id AND persisted.id_space=7
      AND persisted.surface_ordinal=placement.scope_surface_ordinal
    UNION ALL
    -- The only role the unit summaries give an input file is 'inactive_source'
    -- (UnitSummaryInputRole); it completes the unique key of the input file.
    SELECT sibling.dense_id FROM main.resolution_unit_summary_input_files AS input
    JOIN main.rust_resolution_unit_summary_inactive_placements AS inactive
      ON inactive.summary_id=input.summary_id AND inactive.input_file_ordinal=input.input_ordinal
     AND inactive.module_path=CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END
    JOIN temp.surface_dense AS sibling
      ON sibling.blob_id=mount.blob_id AND sibling.id_space=7
     AND sibling.surface_ordinal=inactive.module_scope_surface_ordinal
    WHERE member.blob_id=mount.blob_id
      AND input.summary_id=placement.summary_id AND input.source_role='inactive_source'
      AND input.rel_path=mount.persisted_relative_path
    UNION ALL
    SELECT changed.scope_ordinal FROM temp.selected_resolution_transient_placements AS changed
    WHERE member.blob_id<>mount.blob_id
      AND changed.mount_ordinal=mount.mount_ordinal AND changed.summary_id=placement.summary_id
      AND changed.container_path=placement.container_path AND changed.member_ordinal=placement.member_ordinal)
 WHERE mount.storage_language='rust' AND placement.scope_surface_ordinal IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM temp.selected_rust_unplaced_placements AS unplaced
                   WHERE unplaced.summary_id=placement.summary_id
                     AND unplaced.container_path=placement.container_path
                     AND unplaced.member_ordinal=placement.member_ordinal);";
            // Each count independently checks that the fixture reaches the intended
            // branch. Mounts 1/2/3/4/5 have inactive/active/missing/mixed/no context.
            let cases = [
                ("[[1,1]]", 4),
                ("[[1,2]]", 4),
                ("[[1,3]]", 1),
                ("[[1,4]]", 1),
                ("[[1,5]]", 0),
                ("[[1,99]]", 0),
                ("[[1,1],[1,2],[1,3],[1,4]]", 10),
                ("[[1,null]]", 10),
                ("[[1,null],[2,null],[3,null],[4,null],[5,null]]", 26),
                ("[[1,1],[1,1]]", 8),
                ("[[1,null],[1,1],[1,1],[1,null]]", 28),
                ("[[2,3],[2,4],[3,3],[3,4],[4,3],[4,4],[5,3],[5,4]]", 0),
                ("[[65,1],[65,4],[65,null],[999,1],[999,null]]", 0),
            ];
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            seed(&conn);
            // Initialize the eponymous virtual tables before capturing reads.
            conn.prepare("SELECT * FROM json_each('[]')").unwrap();

            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                let actual = cases.map(|(payload, _)| {
                    observed_conditions(&conn, DERIVE_HELPER_CONDITIONS, payload)
                });
                conn.execute_batch(DROP_VIEW).unwrap();
                conn.execute_batch(LEGACY_PLACEMENTS).unwrap();
                for ((payload, count), (rows, reads)) in cases.into_iter().zip(actual) {
                    let (legacy_rows, legacy_reads) =
                        observed_conditions(&conn, LEGACY_DERIVE_HELPER_CONDITIONS, payload);
                    assert_eq!(rows.len(), count, "{state}, {payload}: {rows:?}");
                    assert_eq!(rows, legacy_rows, "{state}, {payload}");
                    assert!(!reads.is_empty(), "{state}, {payload}");
                    assert_eq!(
                        reads,
                        legacy_reads,
                        "{state}, {payload}: added {:?}, removed {:?}",
                        reads.difference(&legacy_reads).collect::<Vec<_>>(),
                        legacy_reads.difference(&reads).collect::<Vec<_>>()
                    );
                }
                conn.execute_batch(DROP_VIEW).unwrap();
                conn.execute_batch(SELECTED_MODULE_PLACEMENTS_SCHEMA_SQL)
                    .unwrap();
            }
        }

        // The original four-branch query at 3695f489df9 is the parity oracle.
        const LEGACY_DERIVE_HELPER_CONDITIONS: &str = "SELECT mount.mount_ordinal, gap.reason,
 helper.value, placement.summary_id, placement.container_path
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN source_rust_declaration_properties AS property
  INDEXED BY source_rust_declaration_properties_derive_helpers
  ON property.blob_id=mount.blob_id AND property.derive_helper_attributes IS NOT NULL
 CROSS JOIN json_each(property.derive_helper_attributes) AS helper
 CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=property.blob_id AND bridge.declaration_id=property.declaration_id
 CROSS JOIN resolution_gap_reasons AS gap
  ON gap.blob_id=bridge.blob_id AND gap.site=bridge.source_site AND gap.origin=?1
  AND (reached.value->>1 IS NULL OR gap.reason=reached.value->>1)
 CROSS JOIN resolution_rust_declaration_authorities AS authority
  ON authority.blob_id=bridge.blob_id AND authority.semantic_key=bridge.source_site
 CROSS JOIN selected_rust_container_placements AS placement
  ON placement.mount_ordinal=mount.mount_ordinal
  AND placement.module_declaration IS authority.module_declaration
 WHERE mount.storage_language='rust' AND property.nearest_declaration_boundary=0
 UNION ALL
 -- A macro input in a proven-inactive source placement cannot add names or
 -- members. A NULL helper denotes this direct cfg proof, not a helper lookup.
 SELECT mount.mount_ordinal, gap.reason, NULL, 0, ''
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN main.source_rust_macro_inputs AS input
  INDEXED BY source_rust_macro_inputs_conditional_frontier
  ON input.blob_id=mount.blob_id AND input.cfg_condition<>'always'
  AND input.native_gap_site IS NOT NULL
 CROSS JOIN main.resolution_gap_reasons AS gap
  INDEXED BY resolution_gap_reasons_site
  ON gap.blob_id=input.blob_id AND gap.site=input.native_gap_site
  AND (reached.value->>1 IS NULL OR gap.reason=reached.value->>1)
 WHERE mount.storage_language='rust'
  AND EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=member.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   CROSS JOIN selected_rust_unit_summaries AS selected
    ON selected.summary_id=member.summary_id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=input.blob_id)
  AND NOT EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=member.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   CROSS JOIN selected_rust_unit_summaries AS selected
    ON selected.summary_id=member.summary_id
   LEFT JOIN main.rust_resolution_unit_summary_contexts AS context
    ON context.summary_id=selected.summary_id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=input.blob_id
    AND CASE WHEN context.summary_id IS NULL THEN -1
             ELSE cr_cfg(input.cfg_condition,json(context.cfg_atoms)) END<>0)
 UNION ALL
 -- A file-backed module with an inactive cfg cannot place another file.
 -- Only the declaration's placement reason is eligible: malformed modules
 -- have a separate synthetic site with no declaration bridge. Require a
 -- selected membership and a false predicate in every membership; a missing
 -- context is unknown and must retain the boundary.
 -- The summary records configuration OIDs and the summary digest as UnitRead
 -- inputs (rust_unit_summaries::read_rows and context_publication). Selection
 -- fingerprints bind the revision and blob/producer identities. Inventory Drop
 -- clears request stage producers through CLEAR_REQUEST_SQL, including their
 -- closed reasons; retained macro frontiers also check selection/routing/scope
 -- digests before reuse. This proof never survives a changed selection.
 SELECT mount.mount_ordinal, gap.reason, NULL, 0, ''
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN main.resolution_gap_reasons AS gap
  ON gap.blob_id=mount.blob_id AND gap.origin=?4
  AND (reached.value->>1 IS NULL OR gap.reason=reached.value->>1)
 CROSS JOIN main.source_native_declaration_bridges AS bridge
  ON bridge.blob_id=gap.blob_id AND bridge.source_site=gap.site
 CROSS JOIN main.source_rust_declaration_properties AS property
  ON property.blob_id=bridge.blob_id AND property.declaration_id=bridge.declaration_id
  AND property.declaration_kind=5 -- RustDeclarationKind::ExternalModule (source_facts.rs decode)
 WHERE mount.storage_language='rust'
  AND EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=member.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   CROSS JOIN selected_rust_unit_summaries AS selected
    ON selected.summary_id=member.summary_id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=gap.blob_id)
  AND NOT EXISTS (
   SELECT 1 FROM selected_workspace_file_versions AS file
   CROSS JOIN main.blobs AS blob
    ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid
   AND blob.parse_variant=file.parse_variant AND blob.generation=file.generation
   CROSS JOIN main.resolution_unit_summary_members AS member
    INDEXED BY resolution_unit_summary_members_path
    ON member.rel_path=file.rel_path
   CROSS JOIN temp.selected_unit_member_blobs AS attachment
    ON attachment.summary_id=member.summary_id
   AND attachment.member_ordinal=member.member_ordinal AND attachment.blob_id=blob.id
   CROSS JOIN selected_rust_unit_summaries AS selected
    ON selected.summary_id=member.summary_id
   LEFT JOIN main.rust_resolution_unit_summary_contexts AS context
    ON context.summary_id=selected.summary_id
   WHERE file.lang='rust' AND file.rel_path=mount.persisted_relative_path AND blob.id=gap.blob_id
    AND CASE WHEN context.summary_id IS NULL THEN -1
             ELSE cr_cfg(property.cfg_condition,json(context.cfg_atoms)) END<>0)
 UNION ALL
 -- A declaration whose only generated surface is built-in derives keeps that
 -- surface gap (origin ?3) on its declaration site. Each derive name closes
 -- it like a helper name: absent from macro lookup, it is the prelude's
 -- built-in derive, which adds one impl of a reviewed trait and no name
 -- (#11325).
 SELECT mount.mount_ordinal, gap.reason,
 derive.value, placement.summary_id, placement.container_path
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN source_rust_declaration_properties AS property
  INDEXED BY source_rust_declaration_properties_builtin_derives
  ON property.blob_id=mount.blob_id AND property.builtin_derives IS NOT NULL
 CROSS JOIN json_each(property.builtin_derives) AS derive
 CROSS JOIN source_native_declaration_bridges AS bridge
  ON bridge.blob_id=property.blob_id AND bridge.declaration_id=property.declaration_id
 CROSS JOIN resolution_gap_reasons AS gap
  ON gap.blob_id=bridge.blob_id AND gap.site=bridge.source_site AND gap.origin=?3
  AND (reached.value->>1 IS NULL OR gap.reason=reached.value->>1)
 CROSS JOIN resolution_rust_declaration_authorities AS authority
  ON authority.blob_id=bridge.blob_id AND authority.semantic_key=bridge.source_site
 CROSS JOIN selected_rust_container_placements AS placement
  ON placement.mount_ordinal=mount.mount_ordinal
  AND placement.module_declaration IS authority.module_declaration
 WHERE mount.storage_language='rust' AND property.nearest_declaration_boundary=0
 ORDER BY 1, 2, 3, 4, 5";
    }

    #[cfg(test)]
    fn seed_go_reverse_plan_decoys(conn: &rusqlite::Connection) {
        conn.execute_batch(r#"
          WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<256)
          INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path)
          SELECT i,i,'go','go','decoy/'||i||'.go' FROM n;
          INSERT INTO temp.selected_resolution_scope_mounts SELECT mount_ordinal FROM temp.selected_resolution_mounts;
        "#).expect("seed Go reverse plan decoys");
    }

    #[cfg(test)]
    #[test]
    fn go_reverse_world_anchors_use_context_index() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            seed_go_reverse_plan_decoys(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("go_reverse_world_anchors"));
            assert!(
                plan.iter()
                    .any(|line| line.contains("go_package_instances_for_test")),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter().all(|line| !line.contains("AUTOMATIC")
                    && !line.contains("TEMP B-TREE")
                    && !line.starts_with("SCAN go_package_instances")),
                "{state}: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn go_world_reverse_plans_are_bounded_and_indexed() {
        fn check_unmounted_postings(conn: &rusqlite::Connection) {
            use rusqlite::types::Value;
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(conn);
            let query = pinned("go_usage_outside_build_mentions");
            conn.execute_batch(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO temp.selected_resolution_mounts
                   (mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path)
                   VALUES (401,4000,'go','go','a.go'),(402,4000,'go','go','b.go'),
                          (403,8000,'go','go','c.go');
                 INSERT INTO resolution_reference_lookup_identities(blob_id,semantic_key,identity_id)
                   VALUES (4000,1,1),(8000,1,1);
                 INSERT INTO resolution_semantic_catalog(blob_id,local_key,shared_identity)
                   VALUES (4000,1,1),(8000,1,1);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO go_context_selections(selection_id,workspace_id,lang,generation,
                   base_profile_digest,domain_dir,gowork_path,profile_digest,derivation_identity)
                 VALUES(1,?1,'go',1,?4,'','',?4,?5)",
                rusqlite::params_from_iter(&query.params[..5]),
            )
            .unwrap();
            conn.execute(
                "INSERT INTO go_context_publications(selection_id,workspace_id,lang,generation,
                   valid_from,input_digest,publication_digest,complete,gaps)
                 VALUES(1,?1,'go',1,1,?4,?4,1,jsonb('[]'))",
                rusqlite::params_from_iter(&query.params[..4]),
            )
            .unwrap();
            let measure = || {
                let mut stmt = conn.prepare(&query.sql).unwrap();
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(&query.params), |row| {
                        Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<[Value; 4]>>>()
                    .unwrap();
                let path = |name: &str| {
                    [
                        name.to_owned().into(),
                        Value::Null,
                        Value::Null,
                        Value::Null,
                    ]
                };
                assert_eq!(
                    rows,
                    [
                        [Value::Null, 1.into(), 1.into(), vec![1_u8; 32].into()],
                        path("a.go"),
                        path("b.go"),
                        path("c.go"),
                    ]
                );
                stmt.get_status(rusqlite::StatementStatus::VmStep)
            };
            let baseline = measure();
            // Unmounted history before, between and after the two selected blobs.
            conn.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<3000),
                   offsets(k) AS (VALUES(500),(4000),(8000))
                 INSERT INTO resolution_semantic_catalog(blob_id,local_key,shared_identity)
                 SELECT i+k,1,1 FROM n,offsets",
            )
            .unwrap();
            let extra = measure() - baseline;
            assert!(extra <= 9000 * 8, "extra VM steps: {extra}");
        }
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            seed_go_reverse_plan_decoys(&conn);
            state.install(&conn);
            for name in [
                "go_reverse_world_interfaces",
                "go_reverse_target_packages",
                "go_linkname_target",
                "go_linkname_local",
                "go_reverse_own_test_packages",
                "go_reverse_package_importers",
                "go_reverse_packages_have_unattested_tests",
                "go_reverse_packages_have_unattested_tests_private",
                "go_reverse_admitted_candidate_sites",
                "go_reverse_every_package_candidate_sites",
                "go_reverse_files_to_check",
                "go_reverse_unsearched_compiled_package_source",
                "go_reverse_method_packages",
                "go_reverse_context_coverage_production",
                "go_reverse_context_coverage_tests",
                "go_reverse_sibling_memberships",
                "go_reverse_unplaced_overlays",
                "go_reverse_unattested_test_members",
                "go_reverse_world_summary_coverage",
                "go_reverse_inventory_complete",
                "go_interval_resolution_operation_go_method_family_go_interval_go_method_family_1_sql",
                "go_interval_resolution_operation_go_reverse_rows_go_reverse_candidate_sites_sql",
                "go_interval_resolution_operation_go_reverse_rows_go_interval_go_reverse_candidate_sites_0_sql",
                "go_rename_target_units",
                "go_rename_outside_build_mentions",
                "go_usage_outside_build_mentions",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().all(|line| !line.contains("AUTOMATIC")
                        && !line.starts_with("SCAN versions")
                        && !line.starts_with("SCAN workspace_file_versions")
                        && !line.starts_with("SCAN path_members")
                        && !(line.starts_with("SCAN role") && !line.contains("VIRTUAL TABLE"))
                        && !line.starts_with("SCAN go_package_files")),
                    "{state} {name}: {plan:?}"
                );
                let contains = |needle: &str| plan.iter().any(|line| line.contains(needle));
                if name == "go_rename_outside_build_mentions" {
                    assert!(
                        contains("SEARCH dot USING PRIMARY KEY (blob_id=?)")
                            && plan.iter().any(|line| line
                                .contains("SEARCH main.source_import_segments USING")
                                && line.contains("(blob_id=? AND import_id=?)"))
                            && contains("idx_go_package_imports_target (target_package_id=?)")
                            && contains("MATERIALIZE dot_importers")
                            && !contains("group_concat(ORDER BY)")
                            && plan.iter().all(|line| !line.contains("TEMP B-TREE")
                                || matches!(
                                    line.as_str(),
                                    "USE TEMP B-TREE FOR ORDER BY"
                                        | "USE TEMP B-TREE FOR RIGHT PART OF ORDER BY"
                                        | "USE TEMP B-TREE FOR LAST TERM OF ORDER BY"
                                        | "USE TEMP B-TREE FOR DISTINCT"
                                )),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name == "go_usage_outside_build_mentions" {
                    assert!(
                        contains(
                            "SEARCH cat USING COVERING INDEX resolution_semantic_catalog_shared_identity (shared_identity=?)"
                        ) && contains(
                            "SEARCH selected EXISTS USING INDEX selected_resolution_mounts_blob_ordinal (blob_id=?)"
                        ) && contains(
                            "SEARCH m USING INDEX selected_resolution_mounts_blob_ordinal (blob_id=?)"
                        ),
                        "{state} {name}: {plan:?}"
                    );
                    check_unmounted_postings(&conn);
                }
                if let Some(side) = name.strip_prefix("go_linkname_") {
                    assert!(
                        contains("SEARCH l USING")
                            && contains(&format!(
                                "source_go_linknames_{side}_name ({side}_name=?)"
                            ))
                            && contains(
                                "SEARCH m USING INDEX selected_resolution_mounts_blob_ordinal"
                            ),
                        "{state} {name}: {plan:?}"
                    );
                }
                if ["go_reverse_target_packages", "go_reverse_world_interfaces", "go_reverse_method_packages", "go_interval_resolution_operation_go_reverse_rows_go_interval_go_reverse_candidate_sites_0_sql"].contains(&name) {
                    let versions = plan.iter().position(|line| line.contains("SEARCH versions USING INTEGER PRIMARY KEY")).expect("version point seek");
                    let source = plan.iter().position(|line| line.contains("idx_go_package_files_file_role")).expect("source file index");
                    assert!(versions < source, "{state} {name}: {plan:?}");
                }
                if name == "go_reverse_target_packages" {
                    assert!(
                        contains("SEARCH probe USING PRIMARY KEY")
                            && contains("SEARCH package USING INTEGER PRIMARY KEY")
                            && !contains("SEARCH packages USING COVERING INDEX"),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name.starts_with("go_reverse_context_coverage_") {
                    assert!(
                        contains("idx_go_package_files_file_role")
                            && contains("go_package_instances")
                            && !contains("TEMP B-TREE"),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name == "go_reverse_sibling_memberships" {
                    assert!(
                        contains("sqlite_autoindex_go_context_selections_1")
                            && contains("go_context_publications_open")
                            && contains("go_context_publications_selection_interval")
                            && contains("valid_from<?")
                            && contains("SEARCH other_c USING INTEGER PRIMARY KEY")
                            && contains("go_package_instances_for_test")
                            && contains("SEARCH other_f USING PRIMARY KEY")
                            && !contains("TEMP B-TREE"),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name == "go_reverse_own_test_packages" {
                    assert!(
                        contains("go_package_instances_for_test")
                            && contains(
                                "SEARCH f USING PRIMARY KEY (package_id=? AND source_role=?)"
                            ),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name == "go_reverse_package_importers" {
                    assert!(
                        contains(
                            "SEARCH imports USING INDEX idx_go_package_imports_target (target_package_id=?)"
                        ),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name.starts_with("go_reverse_packages_have_unattested_tests")
                    || name == "go_reverse_unattested_test_members"
                {
                    assert!(
                        (contains("SEARCH f USING PRIMARY KEY (package_id=? AND source_role=?)")
                            || contains(
                                "SEARCH f EXISTS USING PRIMARY KEY (package_id=? AND source_role=?)"
                            ))
                            && !contains("workspace_file_versions"),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name == "go_reverse_unattested_test_members" {
                    assert!(
                        contains("go_package_instances_for_test (context_id=? AND for_test=?)"),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name.starts_with("go_reverse_packages_have_unattested_tests")
                    || name == "go_reverse_unattested_test_members"
                {
                    assert!(
                        !pinned(name).sql.contains("workspace_file_versions"),
                        "{state} {name}"
                    );
                }
                if name == "go_reverse_world_summary_coverage" {
                    assert!(
                        contains("SEARCH versions USING PRIMARY KEY") && contains("valid_from<?"),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name == "go_reverse_world_interfaces"
                    || name == "go_reverse_method_packages"
                    || name == "go_reverse_target_packages"
                    || name == "go_reverse_own_test_packages"
                    || name == "go_reverse_package_importers"
                    || name == "go_reverse_packages_have_unattested_tests"
                    || name == "go_reverse_packages_have_unattested_tests_private"
                    || name == "go_reverse_admitted_candidate_sites"
                    || name == "go_reverse_every_package_candidate_sites"
                    || name == "go_reverse_files_to_check"
                    || name == "go_reverse_unattested_test_members"
                    || name == "go_reverse_world_summary_coverage"
                {
                    assert!(
                        plan.iter().all(|line| !line.contains("TEMP B-TREE")),
                        "{state} {name}: {plan:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon("#21396: sibling membership scans scale additively and ignore retired ownership")]
    fn go_reverse_context_coverage_vm_steps_stay_bounded() {
        use rusqlite::{Connection, StatementStatus};
        fn seed_base(conn: &Connection) {
            prepare_pin_context(conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let w = "a".repeat(64);
            conn.execute(
                "INSERT INTO temp.selected_workspace_revisions VALUES(?1,'go',1,500)",
                [&w],
            )
            .unwrap();
            selection(conn, 1);
            conn.execute("INSERT INTO go_context_publications VALUES(1,1,?1,'go',1,1,NULL,?2,?2,1,jsonb('[]'))", rusqlite::params![w,[1_u8;32]]).unwrap();
        }
        fn selection(conn: &Connection, id: i64) {
            conn.execute("INSERT INTO go_context_selections(selection_id,workspace_id,lang,generation,base_profile_digest,domain_dir,gowork_path,profile_digest,derivation_identity) VALUES(?1,?2,'go',1,?3,?4,'',?3,?3)", rusqlite::params![id,"a".repeat(64),[1_u8;32],format!("domain/{id}")]).unwrap();
        }
        fn publication(
            conn: &Connection,
            context: i64,
            selection: i64,
            from: i64,
            until: Option<i64>,
        ) {
            conn.execute("INSERT INTO go_context_publications VALUES(?1,?2,?3,'go',1,?4,?5,?6,?6,1,jsonb('[]'))", rusqlite::params![context,selection,"a".repeat(64),from,until,[1_u8;32]]).unwrap();
        }
        fn package(conn: &Connection, id: i64, context: i64, path: &str) {
            conn.execute("INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(?1,?2,?3,'p','',?3,?4,1,jsonb('[]'),?4)", rusqlite::params![id,context,format!("p/{id}"),[1_u8;32]]).unwrap();
            conn.execute(
                "INSERT INTO go_package_files VALUES(?1,'go',?2)",
                rusqlite::params![id, path],
            )
            .unwrap();
        }
        fn mount(conn: &Connection, id: i64, path: &str) {
            conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,?2,'go',1,?3,?4,?5,1)", rusqlite::params![id,"a".repeat(64),path,"b".repeat(40),"c".repeat(64)]).unwrap();
            conn.execute("INSERT INTO temp.selected_resolution_mounts(mount_ordinal,file_version_id,semantic_language) VALUES(?1,?1,'go')", [id]).unwrap();
            conn.execute(
                "INSERT INTO temp.selected_resolution_scope_mounts VALUES(?1)",
                [id],
            )
            .unwrap();
        }
        type SiblingRows = Vec<(Option<i64>, Option<String>)>;
        fn measure(conn: &Connection, name: &str, args: &[i64]) -> (i32, SiblingRows) {
            let pin = pinned(name);
            let mut statement = conn.prepare(&pin.sql).unwrap();
            statement.reset_status(StatementStatus::VmStep);
            let mut query = statement.query(rusqlite::params_from_iter(args)).unwrap();
            let mut result = Vec::new();
            while let Some(row) = query.next().unwrap() {
                if name == "go_reverse_sibling_memberships" {
                    result.push((row.get(1).unwrap(), row.get(3).unwrap()));
                } else {
                    result.push((Some(row.get(1).unwrap()), row.get(2).unwrap()));
                }
            }
            drop(query);
            (statement.reset_status(StatementStatus::VmStep), result)
        }
        for state in PlannerStatisticsState::BOTH {
            let mut domains = Vec::new();
            for n in [10_i64, 200] {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let conn = store.conn.lock().unwrap();
                seed_base(&conn);
                for i in 1..=n {
                    selection(&conn, i + 1);
                    publication(&conn, i + 1, i + 1, 1, None);
                    let owned = format!("d{i}/owned.go");
                    package(&conn, i, i + 1, &owned);
                    mount(&conn, 2 * i - 1, &owned);
                    mount(&conn, 2 * i, &format!("d{i}/unmatched.go"));
                }
                state.install(&conn);
                let (first, coverage) =
                    measure(&conn, "go_reverse_context_coverage_production", &[1, 0]);
                assert_eq!(coverage.len(), (2 * n) as usize);
                assert!(coverage.iter().all(|(state, _)| *state == Some(-1)));
                let (second, siblings) =
                    measure(&conn, "go_reverse_sibling_memberships", &[1, 65537]);
                assert_eq!(
                    siblings.iter().filter(|(_, path)| path.is_some()).count(),
                    n as usize
                );
                domains.push(first + second);
            }
            assert!(domains[1] <= domains[0] * 30, "{state}: {domains:?}");
            eprintln!("{state} 10 vs 200 active domains total VM steps: {domains:?}");
            let mut source_less_steps = Vec::new();
            for n in [200_i64, 2000] {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let conn = store.conn.lock().unwrap();
                seed_base(&conn);
                selection(&conn, 2);
                selection(&conn, 3);
                publication(&conn, 2, 2, 1, None);
                publication(&conn, 3, 3, 1, None);
                for id in 1..=n {
                    conn.execute("INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key,provider_kind) VALUES(?1,2,?2,'p','',?2,?3,1,jsonb('[]'),?3,?4)", rusqlite::params![id,format!("dep/{id}"),[1_u8;32], if id % 2 == 0 { "module" } else { "standard" }]).unwrap();
                }
                package(&conn, n + 1, 3, "c/main.go");
                state.install(&conn);
                let (steps, rows) = measure(&conn, "go_reverse_sibling_memberships", &[1, 51]);
                assert_eq!(rows.len(), 51, "{state}");
                assert!(
                    !rows
                        .iter()
                        .any(|(_, path)| path.as_deref() == Some("c/main.go"))
                );
                source_less_steps.push(steps);
                let (_, rows) = measure(&conn, "go_reverse_sibling_memberships", &[1, 65537]);
                assert!(
                    rows.iter()
                        .any(|(_, path)| path.as_deref() == Some("c/main.go"))
                );
            }
            assert!(
                source_less_steps[1] <= source_less_steps[0] + 150,
                "{state}: {source_less_steps:?}"
            );
            eprintln!("{state} 200 vs 2000 source-less package VM steps: {source_less_steps:?}");
            for live in [false, true] {
                let mut history = Vec::new();
                for n in [10_i64, 200] {
                    let store = AnalyzerStore::open_ephemeral().unwrap();
                    let conn = store.conn.lock().unwrap();
                    seed_base(&conn);
                    selection(&conn, 2);
                    for i in 1..=n {
                        publication(
                            &conn,
                            i + 1,
                            2,
                            i,
                            if live && i == n { None } else { Some(i + 1) },
                        );
                        package(&conn, i, i + 1, "b/main.go");
                    }
                    mount(&conn, 1, "b/main.go");
                    state.install(&conn);
                    let (first, coverage) =
                        measure(&conn, "go_reverse_context_coverage_production", &[1, 0]);
                    assert_eq!(coverage[0].0, Some(-1));
                    let (second, siblings) =
                        measure(&conn, "go_reverse_sibling_memberships", &[1, 65537]);
                    assert_eq!(
                        siblings
                            .iter()
                            .any(|(_, path)| path.as_deref() == Some("b/main.go")),
                        live
                    );
                    history.push(first + second);
                }
                assert!(
                    history[1] <= history[0] + 150,
                    "{state} live={live}: {history:?}"
                );
                eprintln!(
                    "{state} 10 vs 200 retired publications live={live} VM steps: {history:?}"
                );
            }
            for live in [false, true] {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let conn = store.conn.lock().unwrap();
                seed_base(&conn);
                selection(&conn, 2);
                publication(&conn, 2, 2, 500, Some(500));
                package(&conn, 2, 2, "b/main.go");
                if live {
                    publication(&conn, 3, 2, 500, None);
                    package(&conn, 3, 3, "b/main.go");
                }
                state.install(&conn);
                let (_, rows) = measure(&conn, "go_reverse_sibling_memberships", &[1, 65537]);
                assert!(!rows.iter().any(|(context, _)| *context == Some(2)));
                assert_eq!(
                    rows.iter().any(|(context, path)| *context == Some(3)
                        && path.as_deref() == Some("b/main.go")),
                    live
                );
            }
        }
    }

    #[test]
    #[hardwon("#21396: bounded Go frontier readers must not scale with unrelated package files")]
    fn go_world_reverse_frontier_vm_steps_stay_bounded() {
        for state in PlannerStatisticsState::BOTH {
            let mut measurements = Vec::new();
            for count in [10_i64, 200] {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let conn = store.conn.lock().unwrap();
                store
                    .select_writer_workspace_snapshots(&conn, &HashMap::default())
                    .unwrap();
                prepare_pin_context(&conn);
                conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
                let workspace = "a".repeat(64);
                conn.execute("INSERT INTO go_context_publications VALUES(1,1,?1,'go',1,1,NULL,?2,?2,1,jsonb('[]'))", rusqlite::params![workspace,[1_u8;32]]).unwrap();
                conn.execute(
                    "INSERT INTO temp.selected_workspace_revisions VALUES(?1,'go',1,1)",
                    [&workspace],
                )
                .unwrap();
                conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(1,?1,'go',1,'target/main.go',?2,?3,1)", rusqlite::params![workspace,"b".repeat(40),"c".repeat(64)]).unwrap();
                for i in 1..=count {
                    for context in [1_i64, 2] {
                        let id = if i == 1 && context == 1 {
                            1
                        } else {
                            i * 2 + context
                        };
                        let path = format!("pkg/{context}/{i}");
                        conn.execute("INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(?1,?2,?3,'p','',?3,?4,1,jsonb('[]'),?4)",rusqlite::params![id,context,path,[1_u8;32]]).unwrap();
                        for file in 0..16 {
                            conn.execute(
                                "INSERT INTO go_package_files VALUES(?1,'go',?2)",
                                rusqlite::params![id, format!("{path}/{file}.go")],
                            )
                            .unwrap();
                        }
                        if id == 1 || context == 2 {
                            conn.execute(
                                "INSERT INTO go_package_files VALUES(?1,'go','target/main.go')",
                                [id],
                            )
                            .unwrap();
                        }
                    }
                }
                conn.execute(
                    "INSERT INTO go_package_files VALUES(1,'xtest','target/stale_test.go')",
                    [],
                )
                .unwrap();
                // The older interval remains usable, while newer intervals are closed.
                // A newest-only lookup must not fall back to that old positive.
                conn.execute(
                    "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,?1,'go')",
                    ["b".repeat(40)],
                )
                .unwrap();
                conn.execute("INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path) VALUES(1,1,'go','target/main.go')", []).unwrap();
                conn.execute(
                    "INSERT INTO temp.selected_resolution_scope_mounts VALUES(1)",
                    [],
                )
                .unwrap();
                conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'go','go_package',zeroblob(32),?1,'go-epoch',?2,1,?3,'complete')", rusqlite::params![[2_u8;32],[1_u8;32],[3_u8;32]]).unwrap();
                conn.execute(
                    "INSERT INTO resolution_unit_summary_reads VALUES(1,0,'epoch',?1,?1)",
                    [[1_u8; 32]],
                )
                .unwrap();
                {
                    let _owner = crate::analyzer::store::sealed_families::Scope::new(
                        &conn,
                        crate::analyzer::store::sealed_families::Owner::UnitSummary,
                    );
                    conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role,member_no_facts_oid) VALUES(1,0,'target/main.go','go',?1)", ["b".repeat(40)]).unwrap();
                }
                for revision in 1..=count {
                    conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until) VALUES(?1,?2,'go',1,'target/stale_test.go',?3,?4,?5,?6)", rusqlite::params![10000+revision, workspace, "b".repeat(40), "c".repeat(64), revision+1, revision+2]).unwrap();
                    conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,valid_until,summary_id) VALUES(?1,'go',1,zeroblob(32),?2,?3,?4,1)", rusqlite::params![workspace, [1_u8;32], revision, if revision == 1 { 1000 } else { revision+1 }]).unwrap();
                }
                state.install(&conn);
                let queries = [
                    (
                        "go_reverse_target_packages",
                        vec![
                            rusqlite::types::Value::Integer(1),
                            rusqlite::types::Value::Integer(1),
                            rusqlite::types::Value::Integer(4),
                        ],
                    ),
                    (
                        "go_reverse_packages_have_unattested_tests",
                        vec![
                            rusqlite::types::Value::Integer(1),
                            rusqlite::types::Value::Text("[1]".into()),
                            rusqlite::types::Value::Text("[\"test\",\"xtest\"]".into()),
                        ],
                    ),
                    (
                        "go_reverse_packages_have_unattested_tests_private",
                        vec![
                            rusqlite::types::Value::Integer(1),
                            rusqlite::types::Value::Text("[1]".into()),
                            rusqlite::types::Value::Text("[\"test\"]".into()),
                        ],
                    ),
                    {
                        let mut params = pinned("go_reverse_world_summary_coverage").params;
                        params[0] = rusqlite::types::Value::Text(format!(
                            "[[\"{}\",\"{}\"]]",
                            "00".repeat(32),
                            "01".repeat(32)
                        ));
                        params[1] = rusqlite::types::Value::Text(workspace.clone());
                        params[3] = rusqlite::types::Value::Integer(500);
                        ("go_reverse_world_summary_coverage", params)
                    },
                ];
                let mut steps = Vec::new();
                for (name, params) in queries {
                    let pin = pinned(name);
                    let mut statement = conn.prepare(&pin.sql).unwrap();
                    if name == "go_reverse_world_summary_coverage" {
                        let mut old = params.clone();
                        old[3] = rusqlite::types::Value::Integer(1);
                        assert!(
                            statement
                                .query_row(rusqlite::params_from_iter(old.iter()), |r| r
                                    .get::<_, bool>(0))
                                .unwrap(),
                            "older summary positive control"
                        );
                    }
                    statement.reset_status(rusqlite::StatementStatus::VmStep);
                    let mut rows = statement
                        .query(rusqlite::params_from_iter(params.iter()))
                        .unwrap();
                    let row = rows.next().unwrap().unwrap();
                    if name == "go_reverse_packages_have_unattested_tests" {
                        assert!(row.get::<_, bool>(0).unwrap());
                    }
                    if name == "go_reverse_packages_have_unattested_tests_private"
                        || name == "go_reverse_world_summary_coverage"
                    {
                        assert!(!row.get::<_, bool>(0).unwrap());
                    }
                    while rows.next().unwrap().is_some() {}
                    drop(rows);
                    steps.push(statement.reset_status(rusqlite::StatementStatus::VmStep));
                }
                measurements.push(steps);
            }
            eprintln!("{state} Go frontier VM steps 10 vs 200: {measurements:?}");
            for index in 0..4 {
                assert!(
                    measurements[1][index] <= measurements[0][index] + 150,
                    "{state}: {measurements:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn native_reexport_seed_seeks_schedule_and_exports() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_native_reexport_seed"));
            assert!(
                plan.iter().any(|line| line.contains(
                    "SEARCH export USING INDEX rust_resolution_unit_summary_exports_surface_point"
                ) && line.contains("summary_id=?")),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .all(|line| !line.contains("AUTOMATIC") && !line.starts_with("SCAN export")),
                "{state}: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn deferred_publication_readiness_seeks_persisted_rows() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            for name in [
                "d2_missing_source",
                "d2_required_source_projections",
                "d2_missing_resolution",
                "d2_missing_projection_resolution",
                "d2_missing_admitted_resolution",
                "d2_missing_admitted_projection_resolution",
                "d2_effective_resolution_payload",
                "d2_current_source_format",
                "d2_retired_resolution_cost",
                "d2_payload_cost_by_id",
                "d2_stored_blob_cost",
                "persisted_blob_mutation_cost_fallback",
                "d2_update_resolution_cost",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().all(|line| !line.contains("AUTOMATIC")
                        && (!line.starts_with("SCAN ")
                            || line == "SCAN CONSTANT ROW"
                            || ((name == "d2_stored_blob_cost"
                                || name == "persisted_blob_mutation_cost_fallback"
                                || name == "d2_payload_cost_by_id")
                                && line.starts_with("SCAN (subquery-"))
                            || ((name == "persisted_blob_mutation_cost_fallback"
                                || name == "d2_payload_cost_by_id")
                                && line.starts_with("SCAN json_each VIRTUAL TABLE"))
                            || line.starts_with("SCAN requested")
                            || line.starts_with("SCAN projection"))),
                    "{state} {name}: {plan:?}"
                );
                assert!(
                    plan.iter().any(|line| line.contains("SEARCH ")
                        && (line.contains("blob")
                            || line.contains("meta")
                            || line.contains("source_fact_manifests")
                            || line.contains("resolution_fragment_interiors"))),
                    "{state} {name}: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#13072: structural import lookups joined all providers to all summary imports")]
    fn python_structural_imports_seek_selected_rows_before_provider_join() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            for name in [
                "python_structural_import_containers",
                "python_structural_import_builtins",
                "python_structural_import_cells",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter()
                        .any(|detail| detail.contains("MATERIALIZE selected_import")),
                    "{state} {name} must bind the selected import before its consumers: {plan:?}"
                );
                assert!(
                    plan.iter().any(|detail| {
                        detail.contains("SEARCH imported USING PRIMARY KEY")
                            && detail.contains(
                                "summary_id=? AND member_ordinal=? AND import_surface_ordinal=?",
                            )
                    }),
                    "{state} {name} must seek one member's import surface: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn assert_pinned_query_uses_index(
        conn: &Connection,
        state: PlannerStatisticsState,
        name: &str,
        expected_index: &str,
        forbidden_details: &[&str],
    ) {
        let plan = explain_pin(conn, &pinned(name));
        assert!(
            plan.iter().any(|detail| detail.contains(expected_index)),
            "{state} {name}: {plan:#?}"
        );
        assert!(
            plan.iter().all(|detail| {
                forbidden_details
                    .iter()
                    .all(|forbidden| !detail.contains(forbidden))
            }),
            "{state} {name}: {plan:#?}"
        );
    }

    #[cfg(test)]
    #[test]
    fn rust_global_summary_discovery_seeks_the_unit_and_summary_indexes() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let candidates = explain_pin(&conn, &pinned("rust_global_summary_candidates"));
            assert!(
                candidates.iter().any(|step| {
                    step.starts_with("SEARCH main.resolution_unit_summaries")
                        && step.contains("resolution_unit_summaries_unit")
                        && step.contains("unit_key=?")
                }),
                "{state}: newest summaries must seek the unit-key index: {candidates:#?}"
            );
            assert!(
                candidates
                    .iter()
                    .any(|step| step.starts_with("MATERIALIZE recent")),
                "{state}: the recency slice must materialize before filtering: {candidates:#?}"
            );
            assert!(
                candidates.iter().all(|step| {
                    !step.contains("AUTOMATIC")
                        && !step.starts_with("SCAN main.resolution_unit_summaries")
                        && !step.starts_with("SCAN candidate")
                }),
                "{state}: summary discovery must not scan or build an automatic index: {candidates:#?}"
            );
            let route_referrers = explain_pin(&conn, &pinned("rust_route_unit_summary_referrer"));
            assert!(
                route_referrers.iter().any(|step| {
                    step.starts_with("SEARCH")
                        && step.contains("rust_route_unit_summary")
                        && step.contains("summary_id=?")
                }),
                "{state}: route referrers must seek the summary index: {route_referrers:#?}"
            );
            let frontiers = explain_pin(&conn, &pinned("rust_global_summary_frontiers"));
            assert!(
                frontiers.iter().any(|step| {
                    step.starts_with("SEARCH")
                        && step.contains("rust_content_frontiers_summary")
                        && step.contains("summary_id=?")
                }),
                "{state}: candidate frontiers must seek the summary index: {frontiers:#?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#15449: a file-local glob query must use the summary member path index")]
    fn rust_local_glob_routes_seek_the_member_path() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        let query = pinned("rust_local_glob_name_routes");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for reverse in [false, true] {
                conn.pragma_update(None, "reverse_unordered_selects", reverse)
                    .unwrap();
                let plan = explain_pin(&conn, &query);
                assert!(
                    plan.first()
                        .is_some_and(|step| step.contains("SEARCH member")
                            && step.contains("resolution_unit_summary_members_path")
                            && step.contains("rel_path=?")),
                    "{state} reverse_unordered_selects={reverse}: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#15449: verifying a glob file owner set walked transitive Cargo dependencies")]
    fn rust_local_glob_availability_seeks_only_direct_members_and_claims() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        let query = pinned("rust_local_glob_direct_file_unit_keys");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            for seek in [
                "SEARCH m USING COVERING INDEX resolution_unit_summary_members_path (rel_path=?)",
                "SEARCH claim USING COVERING INDEX rust_package_claims_path (rel_path=?)",
            ] {
                assert!(
                    plan.iter().any(|step| step.contains(seek)),
                    "{state}: {plan:?}"
                );
            }
            assert!(
                plan.iter()
                    .all(|step| !step.contains("RECURSIVE") && !step.starts_with("SCAN ")),
                "{state}: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn rust_placement_gap_readers_seek_summary_keys_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        prepare_pin_context(&conn);
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
            INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
            VALUES(1,'unplaced_module','crate::child',jsonb_object('path','src/lib.rs'));",
        )
        .unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for name in [
                "rust_declaration_placements_for_file",
                "rust_declaration_named_gaps",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().any(|step| step.starts_with("SEARCH gap ")),
                    "{state:?} {name}: {plan:#?}"
                );
                assert!(
                    !plan
                        .iter()
                        .any(|step| step.contains("AUTOMATIC") || step.starts_with("SCAN gap")),
                    "{state:?} {name}: {plan:#?}"
                );
            }
        }

        // Ordinary declaration scans select workspace files without opening a
        // resolution operation or its request-local mount table.
        conn.execute_batch("DROP TABLE temp.selected_resolution_mounts")
            .unwrap();
        let query = pinned("rust_declaration_placements_for_file");
        let mut statement = conn.prepare(&query.sql).unwrap();
        let mut rows = statement
            .query(rusqlite::params_from_iter(query.params.iter()))
            .unwrap();
        rows.next().unwrap();
        drop(rows);

        // A scope ordinal is meaningful only for the surface that published
        // it. A changed inactive file must not turn an unknown placement into
        // a complete absence, even if its new surface reuses that ordinal.
        conn.execute_batch(
            "DELETE FROM rust_resolution_unit_summary_gaps;
             INSERT INTO selected_workspace_revisions VALUES(printf('%064d',0),'rust',0,1);
             INSERT INTO selected_rust_roster_bindings VALUES(zeroblob(32),1,NULL);
             INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,printf('%040d',0),'rust',0);
             INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
               VALUES(1,printf('%064d',0),'rust',0,'src/lib.rs',printf('%040d',0),printf('%064d',0),1);
             INSERT INTO resolution_unit_summary_input_files VALUES(1,0,'src/lib.rs','inactive_source','fingerprint',zeroblob(32));
             INSERT INTO rust_resolution_unit_summary_inactive_placements VALUES(1,0,'crate::m',0,'declared',7,-1);
             INSERT INTO rust_summary_coordinate_families VALUES(1,'placement_impl',zeroblob(32));
             INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,producer_epoch,publication_witness,list_digest,fingerprint)
               VALUES(1,1,0,1,'test',1,zeroblob(32),unhex(printf('%064x',1)));
             INSERT INTO surface_ids VALUES(1,7,1,7);",
        )
        .unwrap();
        super::super::selected_summary_write(
            super::super::SelectedSummaryWriteTarget::Now(&conn),
            super::super::SelectedSummaryWrite::InsertPlacementFixture,
            None,
            false,
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity) VALUES(printf('%064d',0),0,1,?1)",
            [super::super::rust_crates::derivation_identity().as_slice()],
        )
        .unwrap();
        let gap = |statement: &mut rusqlite::Statement<'_>| {
            statement
                .query_row(rusqlite::params_from_iter(query.params.iter()), |row| {
                    row.get::<_, bool>(5)
                })
                .unwrap()
        };
        assert!(gap(&mut statement), "changed surface must remain unknown");
        conn.execute(
            "UPDATE surface_sets SET fingerprint=zeroblob(32) WHERE set_id=1",
            [],
        )
        .unwrap();
        assert!(!gap(&mut statement), "verified non-root scope is excluded");
        conn.execute("UPDATE surface_ids SET dense_id=0 WHERE set_id=1", [])
            .unwrap();
        assert!(gap(&mut statement), "verified root scope remains unknown");
    }

    #[cfg(test)]
    const RUST_OPEN_INVENTORY_QUERIES: [&str; 2] = [
        "rust_published_open_inventory",
        "rust_point_unknown_import_inventory",
    ];

    #[cfg(test)]
    #[test]
    #[hardwon("#15392: both inventory readers must seek the full gap key for each subject")]
    fn rust_open_inventory_plans_seek_gap_subjects() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        conn.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG,
            true,
        )
        .unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for name in RUST_OPEN_INVENTORY_QUERIES {
                let plan = explain_pin(&conn, &pinned(name));
                eprintln!("{state:?} {name}: {plan:#?}");
                let gap_seeks = plan
                    .iter()
                    .filter(|step| step.starts_with("SEARCH gap "))
                    .collect::<Vec<_>>();
                // The published query also seeks the conditional-binding gap.
                assert!(
                    gap_seeks.len()
                        >= if name == RUST_OPEN_INVENTORY_QUERIES[0] {
                            2
                        } else {
                            1
                        },
                    "{state:?} {name}: {plan:#?}"
                );
                assert!(
                    gap_seeks.iter().all(|step| step.contains("sqlite_autoindex_rust_resolution_unit_summary_gaps_1 (summary_id=? AND gap_kind=? AND subject=?)")),
                    "{state:?} {name}: {plan:#?}"
                );
                assert!(
                    !plan.iter().any(|step| step.starts_with("SCAN gap")
                        || step.starts_with("SCAN rust_resolution_unit_summary_gaps")
                        || step.contains("AUTOMATIC")),
                    "{state:?} {name}: {plan:#?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#15392: separate module and binding seeks preserve both evidence rows and the recorded read set"
    )]
    fn rust_open_inventory_preserves_ordered_evidence_and_recorded_reads() {
        use super::super::connection_authorizer::record_accesses;

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        const SUMMARY_ID: i64 = 999_999;
        conn.execute_batch(
            "INSERT INTO resolution_unit_summaries
             (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
             VALUES(999999,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
             INSERT INTO rust_resolution_unit_summary_binding_owners
             (summary_id,owner_handle,module_path,kind,closed)
             VALUES(999999,0,'crate::m','module',0);
             INSERT INTO rust_resolution_unit_summary_binding_blockers
             (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
              evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_owner_handle)
             VALUES(999999,0,'type','','unknown_activation','',zeroblob(32),'crate::m','owner',0,'owner',0);",
        )
        .unwrap();
        super::super::selected_summary_write(
            super::super::SelectedSummaryWriteTarget::Now(&conn),
            super::super::SelectedSummaryWrite::InsertGapFixture,
            None,
            false,
        )
        .unwrap();

        let [published, import] = RUST_OPEN_INVENTORY_QUERIES.map(pinned);
        let module = "crate::m";
        let binding = "crate::m::Target";
        for (query, subject, old_subject, params) in [
            (
                published,
                "CASE subject_kind.binding WHEN 0 THEN targets.module_path ELSE targets.module_path || '::' || targets.name END",
                "IN (targets.module_path, targets.module_path || '::' || targets.name)",
                rusqlite::params![SUMMARY_ID, module, "type", "Target", SUMMARY_ID, module],
            ),
            (
                import,
                "CASE subject_kind.binding WHEN 0 THEN ?2 ELSE ?2 || '::' || ?3 END",
                "IN (?2, ?2 || '::' || ?3)",
                rusqlite::params![SUMMARY_ID, module, "Target", "type", 0, 0],
            ),
        ] {
            let mut baseline = query
                .sql
                .replace(
                    "CROSS JOIN (SELECT 0 AS binding UNION ALL SELECT 1) AS subject_kind",
                    "",
                )
                .replace(
                    &format!("gap.subject={subject}"),
                    &format!("gap.subject {old_subject}"),
                );
            if query.name == RUST_OPEN_INVENTORY_QUERIES[1] {
                // The import reader originally applied the predicate in WHERE.
                baseline = baseline
                    .replace("\n  AND gap.subject IN (?2, ?2 || '::' || ?3)", "")
                    .replace(
                        "WHERE unit.summary_id=?1",
                        "WHERE unit.summary_id=?1 AND gap.subject IN (?2, ?2 || '::' || ?3)",
                    );
            }
            assert!(!baseline.contains("subject_kind.binding"));
            let baseline_reads = record_accesses(&conn, &baseline);
            assert!(
                baseline_reads
                    .0
                    .contains("rust_resolution_unit_summary_gaps")
            );
            assert!(baseline_reads.1.is_empty());
            assert_eq!(
                record_accesses(&conn, &query.sql),
                baseline_reads,
                "{}",
                query.name
            );
            eprintln!("{} recorded reads: {:?}", query.name, baseline_reads.0);

            let rows = |sql: &str| {
                let mut statement = conn.prepare(sql).unwrap();
                let columns = statement.column_count();
                statement
                    .query_map(params, |row| {
                        (0..columns)
                            .map(|column| row.get::<_, Option<String>>(column))
                            .collect::<rusqlite::Result<Vec<_>>>()
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            for subjects in [&[module][..], &[binding][..], &[module, binding][..]] {
                conn.execute("DELETE FROM rust_resolution_unit_summary_gaps", [])
                    .unwrap();
                for (ordinal, subject) in [(1, module), (2, binding)] {
                    if subjects.contains(&subject) {
                        conn.execute(
                            "INSERT INTO rust_resolution_unit_summary_gaps VALUES
                             (999999,'unknown_activation',?1,jsonb(json_object('evidence',json_array(
                              json_object('reason','UnknownActivation','namespace','type','import_ordinal',?2)))))",
                            rusqlite::params![subject, ordinal],
                        ).unwrap();
                    }
                }

                let expected = rows(&baseline);
                assert_eq!(
                    expected.len(),
                    subjects.len(),
                    "{} {subjects:?}: {expected:?}",
                    query.name
                );
                assert_eq!(rows(&query.sql), expected, "{} {subjects:?}", query.name);
                eprintln!("{} {subjects:?}: {expected:?}", query.name);
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#11173: interface digest could repeatedly scan a summary's binding alternatives")]
    fn rust_interface_queries_seek_with_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open interface planner store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch(r#"PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;
            INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
            VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
            INSERT INTO rust_resolution_unit_summary_binding_owners
            (summary_id,owner_handle,module_path,kind,closed) VALUES(1,0,'crate','module',1);
            WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<255)
            INSERT INTO rust_resolution_unit_summary_binding_names
            SELECT 1,0,'type',printf('Item%d',x),1 FROM n;
            WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<511)
            INSERT INTO rust_resolution_unit_summary_binding_alternatives
            (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,
             target_module_path,target_name,origin,target_form,target_member_ordinal,
             visibility,provider_form,provider_member_ordinal)
            SELECT 1,x,0,'type',printf('Item%d',x/2),zeroblob(32),'crate','Item',
             'declaration','local_site',0,'private','none',0 FROM n;
            INSERT INTO rust_resolution_unit_summary_binding_owners
            (summary_id,owner_handle,module_path,kind,closed)
            VALUES(1,1,'crate::nested','module',1),(1,2,'crate::body','local',1);
            INSERT INTO rust_resolution_unit_summary_binding_names
            VALUES(1,1,'type','Item0',1),(1,2,'type','Item0',1);
            INSERT INTO rust_resolution_unit_summary_binding_alternatives
            (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,
             target_module_path,target_name,origin,target_form,target_member_ordinal,
             visibility,provider_form,provider_member_ordinal)
            VALUES(1,512,1,'type','Item0',zeroblob(32),'crate','Item','declaration','local_site',0,'private','none',0),
             (1,513,2,'type','Item0',zeroblob(32),'crate','Item','declaration','local_site',0,'private','none',0);
            WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<128)
            INSERT INTO rust_resolution_unit_summary_binding_owners
            (summary_id,owner_handle,module_path,kind,closed)
            SELECT x,0,'crate','module',1 FROM n;
            WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<128)
            INSERT INTO rust_resolution_unit_summary_binding_names
            SELECT x,0,'type','Item',1 FROM n;
            WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<128)
            INSERT INTO rust_resolution_unit_summary_binding_alternatives
            (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,
             target_module_path,target_name,origin,target_form,target_member_ordinal,
             visibility,provider_form,provider_member_ordinal)
            SELECT x,0,0,'type','Item',zeroblob(32),'crate','Item',
             'declaration','local_site',0,'private','none',0 FROM n;
            WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<128)
            INSERT INTO rust_resolution_unit_summary_gaps
            SELECT x,'open_export_inventory','crate',jsonb('{"evidence":[{"reason":"InconsistentPrecedence","targets":[{"module":"crate","name":"Item"}]}]}') FROM n;"#)
            .expect("populated interface planner fixture");
        let assert_plans = |state: &str| {
            for query in pinned_queries()
                .into_iter()
                .filter(|q| q.name.starts_with("rust_interface_"))
            {
                let plan = explain_pin(&conn, &query);
                eprintln!("{state} {}: {plan:#?}", query.name);
                // JSON virtual tables and the two scoped UNION/subquery outputs
                // are bounded by the summary seeks; persisted inputs must seek.
                // The gap proof materializes one summary's evidence and decodes
                // distinct objects once. Automatic joins between those bounded
                // intermediates are intentional; persistent relations still seek.
                let bounded_gap_step = |line: &str| {
                    query.name == "rust_interface_gaps"
                        // p is the canonical projection of the same already-seeked summary.
                        && (matches!(line, "SCAN e" | "SCAN s" | "SCAN p")
                            || line.starts_with("SCAN (subquery-")
                            || line.starts_with("SEARCH e USING AUTOMATIC ")
                            || line.starts_with("SEARCH s USING AUTOMATIC "))
                };
                assert!(
                    plan.iter().all(|line| bounded_gap_step(line)
                        || (!line.contains("AUTOMATIC")
                            && (!line.starts_with("SCAN ")
                                || [
                                    "SCAN j VIRTUAL TABLE",
                                    "SCAN t VIRTUAL TABLE",
                                    "SCAN rows",
                                    "SCAN (subquery-1)"
                                ]
                                .iter()
                                .any(|allowed| line.starts_with(allowed))))),
                    "{state} {} must seek persisted inputs: {plan:#?}",
                    query.name
                );
                assert!(
                    plan.iter().any(|line| line.starts_with("SEARCH ")
                        && (line.contains("summary_id=?") || line.contains("rowid=?"))),
                    "{state} {} must start with a summary seek: {plan:#?}",
                    query.name
                );
                if query.name == "rust_interface_gaps" {
                    assert!(
                        plan.iter().any(|line| line == "MATERIALIZE e")
                            && plan.iter().any(|line| line == "MATERIALIZE scalar_values")
                            && plan
                                .iter()
                                .filter(|line| line.starts_with("SEARCH g "))
                                .count()
                                == 1,
                        "{state}: expand one summary's gap evidence once: {plan:#?}"
                    );
                }
                if query.name == "rust_interface_names" {
                    assert!(plan.iter().any(|line| line.contains("rust_summary_alternatives_owner (summary_id=? AND owner_handle=? AND namespace=? AND name=?)")),
                        "{state}: name alternatives must seek the whole owner key: {plan:#?}");
                }
                if query.name == "rust_interface_alternatives" {
                    let alternatives = plan
                        .iter()
                        .position(|line| line.starts_with("SEARCH a "))
                        .unwrap_or_else(|| panic!("{state}: missing alternatives seek: {plan:#?}"));
                    let owner = plan
                        .iter()
                        .position(|line| line.starts_with("SEARCH o "))
                        .unwrap_or_else(|| panic!("{state}: missing owner seek: {plan:#?}"));
                    assert!(
                        owner < alternatives
                            && plan[alternatives].contains(
                                "rust_summary_alternatives_owner (summary_id=? AND owner_handle=?)"
                            ),
                        "{state}: module owners must drive owner-key alternatives seeks: {plan:#?}"
                    );
                }
                if query.name == "rust_interface_gaps" {
                    assert!(
                        plan.iter()
                            .filter(|line| line.starts_with("SEARCH g ")
                                || line.starts_with("SEARCH rust_resolution_unit_summary_gaps "))
                            .all(|line| line.contains("(summary_id=?")),
                        "{state}: every gap arm must seek one summary: {plan:#?}"
                    );
                }
            }
            let pub_query = pinned_queries()
                .into_iter()
                .find(|q| q.name == "rust_summary_publication_digests")
                .expect("rust_summary_publication_digests must be pinned");
            let pub_plan = explain_pin(&conn, &pub_query);
            eprintln!("{state} {}: {pub_plan:#?}", pub_query.name);
            assert!(
                pub_plan.iter().all(|line| (line == "SCAN CONSTANT ROW"
                    || !line.starts_with("SCAN "))
                    && !line.contains("AUTOMATIC")
                    && !line.contains("TEMP B-TREE")
                    && !line.starts_with("MATERIALIZE")),
                "{state}: rust_summary_publication_digests must seek persisted inputs without scans, automatic indexes, temp B-trees or materialization: {pub_plan:#?}"
            );
            assert!(
                pub_plan
                    .iter()
                    .any(|line| line.starts_with("SEARCH ") && line.contains("(summary_id=?")),
                "{state}: rust_summary_publication_digests must seek by summary_id: {pub_plan:#?}"
            );
        };
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            assert_plans(&state.to_string());
        }
        brokk_bifrost_core::cache_gc::refresh_planner_statistics(&conn)
            .expect("store bounded statistics refresh");
        assert_plans("after store statistics refresh on populated summaries");
        // An index hint changes access only, including with duplicate alternatives.
        // Compare every projected value with the original unconstrained statement.
        for query in pinned_queries()
            .into_iter()
            .filter(|q| q.name.starts_with("rust_interface_"))
        {
            let original = query
                .sql
                .replace(
                    "CROSS JOIN rust_resolution_unit_summary_binding_owners o",
                    "JOIN rust_resolution_unit_summary_binding_owners o",
                )
                .replace("INDEXED BY rust_summary_alternatives_owner", "")
                .replace(
                    "INDEXED BY sqlite_autoindex_rust_resolution_unit_summary_gaps_1",
                    "",
                );
            let rows = |sql: &str| {
                let mut statement = conn.prepare(sql).unwrap();
                let columns = statement.column_count();
                statement
                    .query_map([1], |row| {
                        (0..columns)
                            .map(|column| row.get::<_, rusqlite::types::Value>(column))
                            .collect::<rusqlite::Result<Vec<_>>>()
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            assert_eq!(
                rows(&query.sql),
                rows(&original),
                "{} row bytes",
                query.name
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn path_symbol_candidate_blob_batch_seeks_populated_tables_at_900_arity() {
        use syn::visit::Visit;
        // Select the production statement structurally, rather than maintaining
        // a second SQL copy or changing the statement to obtain its plan.
        struct Statement {
            name: &'static str,
            sql: Option<String>,
        }
        impl<'ast> Visit<'ast> for Statement {
            fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
                if item.sig.ident == self.name {
                    self.visit_block(&item.block);
                }
            }
            fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
                if item.sig.ident == self.name {
                    self.visit_block(&item.block);
                }
            }
            fn visit_local(&mut self, local: &'ast syn::Local) {
                if matches!(&local.pat, syn::Pat::Ident(name) if name.ident == "sql") {
                    let syn::Expr::Macro(expression) = local.init.as_ref().unwrap().expr.as_ref()
                    else {
                        panic!("production path-symbol SQL must be a format literal");
                    };
                    assert!(expression.mac.path.is_ident("format"));
                    let literal: syn::LitStr = syn::parse2(expression.mac.tokens.clone()).unwrap();
                    assert!(self.sql.replace(literal.value()).is_none());
                }
                syn::visit::visit_local(self, local);
            }
        }
        let source = syn::parse_file(include_str!("mod.rs")).unwrap();
        let mut statement = Statement {
            name: "path_symbol_rows_for_blob_keys_at_snapshots",
            sql: None,
        };
        statement.visit_file(&source);
        let placeholders = std::iter::repeat_n("?", 900).collect::<Vec<_>>().join(",");
        let sql = statement
            .sql
            .expect("production path-symbol statement")
            .replace("{placeholders}", &placeholders);
        let mut imports = Statement {
            name: "blobs_with_structured_imports_conn",
            sql: None,
        };
        imports.visit_file(&source);
        let import_sql = imports
            .sql
            .expect("production import-presence statement")
            .replace("{placeholders}", &placeholders)
            .replace(
                "{PARSED_BLOB_COMPLETE_CONDITION}",
                super::super::PARSED_BLOB_COMPLETE_CONDITION,
            );
        let parameters = std::iter::once(rusqlite::types::Value::Text("javascript".into()))
            .chain(std::iter::once(rusqlite::types::Value::Blob(Vec::new())))
            .chain((1..=900).map(|id| rusqlite::types::Value::Text(format!("{id:040x}"))))
            .collect::<Vec<_>>();
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .unwrap();
        // Like adjacent access-plan fixtures, populate real rows independently
        // of publication FKs. Every bound OID below names a populated blob.
        conn.execute_batch("PRAGMA foreign_keys=OFF;
            WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM ids WHERE id<4096)
            INSERT INTO blobs(id,blob_oid,lang,generation) SELECT id,printf('%040x',id),'javascript',0 FROM ids;
            INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete)
            SELECT id,'javascript',0,'',0,0,0,0,0,0,0,0,1 FROM blobs;
            INSERT INTO import_statements(blob_id,lang,ordinal,statement)
            SELECT id,'javascript',0,'import value from module' FROM blobs;
            UPDATE blob_meta SET import_statement_count=1;
            INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
            SELECT id,printf('%064d',0),'javascript',0,printf('src/module%d.js',id),blob_oid,printf('%064d',0),1 FROM blobs;
            INSERT INTO workspace_file_path_symbol_rows(file_version_id,kind,package_name,short_name,exact_fqn,normalized_fqn,requires_imports)
            SELECT id,3,'',printf('module%d.js',id),printf('src/module%d.js',id),printf('src/module%d.js',id),1 FROM blobs;
            INSERT INTO temp.selected_workspace_revisions VALUES(printf('%064d',0),'javascript',0,1);").unwrap();
        let mut plans = Vec::new();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = super::pinned_plans::plan_rows_for_sql(&conn, &sql, &parameters).unwrap();
            eprintln!("path-symbol candidate batch {state}: {plan:#?}");
            let count = conn
                .prepare(&sql)
                .unwrap()
                .query_map(rusqlite::params_from_iter(parameters.iter()), |_| Ok(()))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .len();
            assert_eq!(count, 900, "the bound production-arity probe must execute");
            // The import-presence batch the set build issues beside it must
            // seek by the same bound OIDs.
            let import_plan =
                super::pinned_plans::plan_rows_for_sql(&conn, &import_sql, &parameters).unwrap();
            eprintln!("import-presence batch {state}: {import_plan:#?}");
            let import_count = conn
                .prepare(&import_sql)
                .unwrap()
                .query_map(rusqlite::params_from_iter(parameters.iter()), |_| Ok(()))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .len();
            assert_eq!(import_count, 900, "the import probe must execute real OIDs");
            plans.push((state, plan, import_plan));
        }
        for (state, plan, import_plan) in plans {
            assert!(
                plan.iter()
                    .any(|line| line.starts_with("SEARCH candidates USING")
                        && line.contains("blob_oid=? AND lang=? AND parse_variant=?")),
                "{state}: candidate lookup must seek the bound OIDs: {plan:#?}"
            );
            assert!(
                plan.iter()
                    .any(|line| line.starts_with("SEARCH blobs USING")
                        && (line.contains("blob_oid=?")
                            || line.contains("INTEGER PRIMARY KEY (rowid=?)"))),
                "{state}: blob lookup must use its index: {plan:#?}"
            );
            assert!(
                plan.iter()
                    .any(|line| (line.starts_with("SEARCH versions USING")
                        || line.starts_with("SEARCH files USING"))
                        && line.contains("blob_oid=?")),
                "{state}: selected files must seek the bound blob identities: {plan:#?}"
            );
            assert!(
                !plan.iter().any(|line| line.starts_with("SCAN rows")
                    || line.starts_with("SCAN files")
                    || line.starts_with("SCAN versions")
                    || line.contains("SCAN workspace_file_path_symbol_rows")
                    || line.contains("SCAN workspace_file_versions")),
                "{state}: path-symbol and file tables must not scan: {plan:#?}"
            );
            assert!(
                import_plan
                    .iter()
                    .any(|line| line.starts_with("SEARCH") && line.contains("blob_oid=?")),
                "{state}: import presence must seek the bound OIDs: {import_plan:#?}"
            );
            assert!(
                !import_plan.iter().any(|line| line.starts_with("SCAN")),
                "{state}: import presence must not scan: {import_plan:#?}"
            );
        }
    }

    #[cfg(test)]
    fn fill_reverse_candidate_fixture(conn: &Connection) {
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(conn);
        // Like the neighboring access-plan fixtures, populate source rows
        // without publishing fragments: this pin tests indexed reads.
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        for blob in 1..=16 {
            for key in 1..=256_i64 {
                conn.execute(
                    "INSERT INTO resolution_sites(blob_id,site,role,namespace) VALUES(?1,?2,0,0)",
                    rusqlite::params![blob, key],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO resolution_semantic_sites(blob_id,source_site,namespace,semantic_role,semantic_key) VALUES(?1,?2,'value','reference',?3)",
                    rusqlite::params![blob, key, key + 1000],
                ).unwrap();
                conn.execute(
                    "INSERT INTO resolution_reference_lookup_identities(blob_id,semantic_key,identity_id) VALUES(?1,?2,?3)",
                    rusqlite::params![blob, key + 1000, key],
                ).unwrap();
                conn.execute(
                    "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_identity,end_lead_scoped,body)
                     VALUES(?1,?2,?3,0,12,?3,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'))",
                    rusqlite::params![blob, key * 2, key],
                ).unwrap();
                if blob == 1 {
                    conn.execute(
                        "INSERT INTO resolution_identities(id,identity_digest,semantic_language,namespace,spelling) VALUES(?1,?2,0,0,?3)",
                        rusqlite::params![key, [key.to_le_bytes().as_slice(), &[0; 24]].concat(), format!("name{key}")],
                    ).unwrap();
                }
                conn.execute(
                    "INSERT INTO python_member_operations(blob_id,site,name_site,form,effect,name_kind) VALUES(?1,?2,?2,0,0,?3)",
                    rusqlite::params![blob, key, key % 3],
                ).unwrap();
                let operation = conn.last_insert_rowid();
                if key % 3 != 2 {
                    conn.execute(
                        "INSERT INTO python_member_operation_names VALUES(?1,0,?2)",
                        rusqlite::params![
                            operation,
                            if key % 3 == 0 {
                                format!("name{key}")
                            } else {
                                "name".into()
                            }
                        ],
                    )
                    .unwrap();
                }
                let fixed = format!("[0,0,0,-{key}]");
                let body = format!("[[],null,[],null,{fixed},null,[],null,[],[],[]]");
                conn.execute(
                    "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,root_terminal,body,end_fixed_key,end_open_tail)
                     VALUES(?1,?2,?3,0,-1,0,?3,jsonb(?4),?5,0)",
                    rusqlite::params![blob, key * 2 + 1, key, body, fixed],
                ).unwrap();
                conn.execute(
                    "INSERT INTO resolution_root_route_segments(blob_id,path_key,position,terminal_spelling,reference_source_site,reference_start_byte,reference_end_byte)
                     VALUES(?1,?2,1,'name',?3,0,1)",
                    rusqlite::params![blob, key * 2 + 1, key],
                ).unwrap();
                conn.execute(
                    "INSERT INTO resolution_qualified_routes(blob_id,reference,precedence_ordinal,qualifier_slot,lookup,source_lookup,namespace,projection_output_slot,projection_kind,coarse_gap_reason)
                     VALUES(?1,?2,0,?2,?2,?2,0,?2,0,0)",
                    rusqlite::params![blob, key],
                ).unwrap();
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn reverse_candidate_union_seeks_all_arms_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            prepare_pin_context(&conn);
            fill_reverse_candidate_fixture(&conn);
            state.install(&conn);
            for (width, lexical) in [1, 64, 256, 4096]
                .into_iter()
                .flat_map(|width| [(width, true), (width, false)])
            {
                conn.execute(
                    super::super::resolution_operation::REVERSE_CANDIDATE_KEYS_CLEAR_SQL,
                    [],
                )
                .unwrap();
                let requested = (0..width)
                    .map(|ordinal| {
                        (
                            ordinal,
                            ordinal,
                            ordinal % 16 + 1,
                            ordinal / 16 + 1,
                            1,
                            1,
                            lexical,
                        )
                    })
                    .collect::<Vec<_>>();
                conn.execute(
                    super::super::resolution_operation::REVERSE_CANDIDATE_KEYS_INSERT_SQL,
                    [serde_json::to_string(&requested).unwrap()],
                )
                .unwrap();
                for pin_name in [
                    "reverse_candidates",
                    "reverse_candidates_with_lookup_inventory",
                    "python_reverse_candidates",
                ] {
                    let plan = explain_pin(&conn, &pinned(pin_name));
                    // The three UNION arms may scan their driving TEMP key table,
                    // but every base-table read must be a constrained indexed SEARCH.
                    for (arm, index, constraints) in [
                        (
                            "lookup",
                            "resolution_paths_end_lookup_identity",
                            "blob_id=? AND end_lead_identity=?",
                        ),
                        (
                            "prefixed root",
                            "resolution_paths_root_terminal",
                            "blob_id=? AND root_terminal=?",
                        ),
                        (
                            "qualified route",
                            "resolution_qualified_routes_source_lookup",
                            "blob_id=? AND source_lookup=?",
                        ),
                    ] {
                        assert!(
                            plan.iter().any(|detail| detail.starts_with("SEARCH ")
                                && detail.contains(index)
                                && detail.contains(constraints)),
                            "{state}, {width} keys, {arm} must seek its indexed base-table key: {plan:#?}"
                        );
                    }
                    assert_eq!(
                        plan.iter()
                            .filter(|detail| detail.starts_with("SEARCH s USING PRIMARY KEY")
                                && detail.contains("blob_id=? AND site=?"))
                            .count(),
                        match pin_name {
                            "reverse_candidates" => 3,
                            "python_reverse_candidates" => 5,
                            _ => 4,
                        },
                        "{state}, {width} keys, {pin_name}: each arm must seek its site: {plan:#?}"
                    );
                    if pin_name != "reverse_candidates" {
                        for constraint in [
                            "resolution_reference_lookup_identities_identity (identity_id=? AND blob_id=?)",
                            "sqlite_autoindex_resolution_semantic_sites_2 (blob_id=? AND semantic_role=? AND semantic_key=?)",
                        ] {
                            assert!(
                                plan.iter().any(|detail| detail.starts_with("SEARCH ")
                                    && detail.contains(constraint)),
                                "{state}, {width} keys, {pin_name}: inventory arm must seek {constraint}: {plan:#?}"
                            );
                        }
                        let count: usize = conn
                            .prepare(&pinned(pin_name).sql)
                            .unwrap()
                            .query_map([], |_| Ok(()))
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap()
                            .len();
                        // Each blob has 86 prefix observations. Any-name observations
                        // do not nominate targets.
                        // An exact name additionally matches when its written
                        // fixture key is divisible by three.
                        let operation_count = if pin_name == "python_reverse_candidates" && lexical
                        {
                            width * 86
                                + (0..width)
                                    .filter(|ordinal| (ordinal / 16 + 1) % 3 == 0)
                                    .count()
                        } else {
                            0
                        };
                        assert_eq!(
                            count,
                            operation_count
                                + width
                                    * if pin_name == "python_reverse_candidates" {
                                        if lexical { 5 } else { 3 }
                                    } else if lexical {
                                        4
                                    } else {
                                        2
                                    },
                            "{state}, {width} keys: the extra arm projects semantic keys back to source sites"
                        );
                    }
                    assert!(
                        plan.iter()
                            .all(|detail| !detail.starts_with("SCAN ") || detail == "SCAN k")
                            && plan.iter().all(|detail| !detail.contains("AUTOMATIC")),
                        "{state}, {width} keys: only the driving TEMP request keys may be scanned; no base table may be scanned: {plan:#?}"
                    );
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3769: Rust field-only usage scans evaluated unrelated full resolution facts")]
    fn issue_3769_field_exclusion_seeks_exact_source_and_gap_rows() {
        use rusqlite::{StatementStatus, params, params_from_iter};

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        prepare_pin_context(&conn);
        let pin = pinned("rust_reverse_trusted_field_reference");
        conn.execute(
            "INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path) VALUES(0,1,'rust','src/lib.rs')",
            [],
        ).unwrap();
        // Real bound source coordinates amid unrelated blobs and sites. The
        // occurrence arena is read by position, never through json_each.
        for blob in 1..=16 {
            if blob != 1 {
                conn.execute(
                    "INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path) VALUES(?1,?1,'rust',?2)",
                    params![blob, format!("src/decoy_{blob}.rs")],
                ).unwrap();
            }
            conn.execute(
                "INSERT INTO source_occurrence_arenas VALUES(?1,jsonb('[[0,1,1,1,0]]'))",
                [blob],
            )
            .unwrap();
            for site in 0..128 {
                conn.execute(
                    "INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified) VALUES(?1,?2,0,?3,?4,0,1,0)",
                    params![blob, site, pin.params[2], pin.params[3]],
                ).unwrap();
                conn.execute(
                    "INSERT INTO resolution_rust_reference_contexts VALUES(?1,?2,?2,0,0,NULL,jsonb('[]'))",
                    params![blob, site],
                ).unwrap();
                conn.execute(
                    "INSERT INTO resolution_gap_reasons VALUES(?1,?2,?2,?3)",
                    params![blob, site, pin.params[4]],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO resolution_gaps VALUES(?1,4,?2,0,?2,?2)",
                    params![blob, site],
                )
                .unwrap();
            }
        }
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &pin);
            assert!(
                plan.iter().any(|row| row.contains("SEARCH mount USING")
                    && row.contains("storage_language=? AND persisted_relative_path=?")),
                "{state:?}: {plan:?}"
            );
            for (table, key) in [
                ("site", "PRIMARY KEY"),
                ("context", "PRIMARY KEY"),
                ("arena", "INTEGER PRIMARY KEY"),
                ("gap", "PRIMARY KEY"),
                ("reason", "PRIMARY KEY"),
            ] {
                assert!(
                    plan.iter()
                        .any(|row| row.contains(&format!("SEARCH {table} USING {key}"))),
                    "{state:?} {table}: {plan:?}"
                );
            }
            assert!(
                !plan.iter().any(|row| row.contains("AUTOMATIC")
                    || row.contains("VIRTUAL TABLE")
                    || row.contains("TEMP B-TREE")
                    || row.contains("CO-ROUTINE")),
                "{state:?}: {plan:?}"
            );
            let mut statement = conn.prepare(&pin.sql).unwrap();
            assert!(
                statement
                    .query_row(params_from_iter(&pin.params), |row| {
                        Ok(row.get::<_, bool>(0)? && row.get::<_, bool>(1)?)
                    })
                    .unwrap()
            );
            assert_eq!(
                statement.get_status(StatementStatus::FullscanStep),
                0,
                "{state:?}: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("4c088c8231d7: selective reference-gap reads scanned unrelated persisted gaps")]
    fn reference_gap_completion_seeks_requested_subjects_with_unrelated_blob_gaps() {
        use crate::analyzer::resolution::LoweringGapOrigin;
        use crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code;
        use rusqlite::StatementStatus;
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            // This is a populated access-plan fixture, not a publication fixture.
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .unwrap();
            prepare_pin_context(&conn);
            let qualified = gap_origin_code(LoweringGapOrigin::QualifiedReference);
            conn.execute(
                "INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id) VALUES(0,1)",
                [],
            )
            .unwrap();
            conn.execute("INSERT INTO temp.selected_resolution_stage_producers(producer_id,host_ordinal,bridge_identity,content_digest) VALUES(1,0,zeroblob(32),zeroblob(32))", []).unwrap();
            for key in 0..=256_i64 {
                conn.execute("INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(1,?1,0,?2)", rusqlite::params![10000+key,if [2,3].contains(&key) {qualified} else {0}]).unwrap();
                conn.execute("INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(1,?1,?2,0,?3,?3)",rusqlite::params![if key==0 {0}else{4},key,10000+key]).unwrap();
            }
            conn.execute("INSERT INTO temp.selected_resolution_stage_closed_reasons(producer_id,semantic_key) VALUES(1,10001)", []).unwrap();
            conn.execute("INSERT INTO temp.selected_resolution_stage_qualified_routes(host_ordinal,producer_id,sequence,reference_key,qualifier_slot_key,lookup_key,source_lookup_key,projection_output_slot_key,coarse_gap_reason_key,precedence_ordinal,namespace,projection_kind) VALUES(0,1,0,2,2,2,2,2,10002,0,0,0)", []).unwrap();
            conn.execute("INSERT INTO resolution_qualified_routes(blob_id,reference,precedence_ordinal,qualifier_slot,lookup,source_lookup,namespace,projection_output_slot,projection_kind,coarse_gap_reason) VALUES(1,3,0,3,1,1,0,3,0,10003)", []).unwrap();
            let mut baseline = std::collections::BTreeMap::new();
            for noise in [0_i64, 1024, 8192] {
                conn.execute(
                    "DELETE FROM resolution_gaps WHERE blob_id=1 AND subject>=100000",
                    [],
                )
                .unwrap();
                for key in 0..noise {
                    conn.execute("INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(1,4,?1,0,?1,10000)",[100000+key]).unwrap();
                }
                state.install(&conn);
                for arity in [0, 1, 64, 256] {
                    let pin = pinned(&format!("selected_reference_gap_completions_{arity}"));
                    for hit in [false, true] {
                        let keys = if hit {
                            (1..=arity).collect::<Vec<_>>()
                        } else {
                            (50000..50000 + arity).collect::<Vec<_>>()
                        };
                        let keys = serde_json::to_string(&keys).unwrap();
                        let bindings = rusqlite::named_params! {":host":0,":mount_base":0,":blob":1,":keys":keys,":qualified_origin":qualified,":local_base":0};
                        let plan = conn
                            .prepare(&format!("EXPLAIN QUERY PLAN {}", pin.sql))
                            .unwrap()
                            .query_map(bindings, |row| row.get::<_, String>(3))
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap();
                        let mut statement = conn.prepare(&pin.sql).unwrap();
                        let actual = statement
                            .query_map(bindings, |row| {
                                Ok((
                                    row.get::<_, i64>(0)?,
                                    row.get::<_, i64>(1)?,
                                    row.get::<_, i64>(2)?,
                                ))
                            })
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap();
                        let expected = std::iter::once((0, 0, 10000))
                            .chain(
                                (4..=arity)
                                    .filter(|_| hit)
                                    .map(|key| (4, i64::from(key), 10000 + i64::from(key))),
                            )
                            .collect::<Vec<_>>();
                        assert_eq!(
                            actual, expected,
                            "{state:?} arity={arity} hit={hit} noise={noise}"
                        );
                        let steps = statement.get_status(StatementStatus::VmStep);
                        let first = *baseline.entry((arity, hit)).or_insert(steps);
                        eprintln!(
                            "reference gaps {state:?} arity={arity} hit={hit} noise={noise} vm={steps} plan={plan:?}"
                        );
                        assert!(
                            steps <= first + first / 4 + 128,
                            "unrelated gaps changed work: {state:?} arity={arity} hit={hit} noise={noise} first={first} steps={steps} plan={plan:?}"
                        );
                        assert!(
                            plan.iter()
                                .filter(|p| p.contains("SEARCH fact")
                                    && p.contains("blob_id=? AND covers=? AND subject=?"))
                                .count()
                                >= 2,
                            "{state:?}: {plan:?}"
                        );
                    }
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#9257: populated statistics drove gap reasons before selective facts")]
    fn reference_inventory_completion_drives_gap_facts_before_reasons() {
        fn assert_plan(conn: &Connection, setup: &str) {
            let query = pinned("selected_reference_inventory_completion");
            let plan = explain_pin(conn, &query);
            let facts = plan
                .iter()
                .enumerate()
                .filter_map(|(index, step)| {
                    step.contains("SEARCH fact USING PRIMARY KEY (blob_id=? AND covers=?)")
                        .then_some(index)
                })
                .collect::<Vec<_>>();
            let reasons = plan
                .iter()
                .enumerate()
                .filter_map(|(index, step)| {
                    step.contains("SEARCH reason USING PRIMARY KEY (blob_id=? AND reason=?)")
                        .then_some(index)
                })
                .collect::<Vec<_>>();
            assert!(facts.len() >= 2, "{setup}: {plan:?}");
            assert_eq!(facts.len(), reasons.len(), "{setup}: {plan:?}");
            assert!(
                facts
                    .iter()
                    .zip(reasons.iter())
                    .all(|(fact, reason)| fact < reason),
                "{setup}: {plan:?}"
            );
            assert!(
                plan.iter().all(|step| !step.contains("SCAN fact")
                    && !step.contains("SCAN reason")
                    && !step.contains("AUTOMATIC")
                    && !step.contains("TEMP B-TREE")),
                "{setup}: {plan:?}"
            );
        }
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            prepare_pin_context(&conn);
            state.install(&conn);
            assert_plan(&conn, &state.to_string());
        }
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        // Captured from the populated mr-boxington replay for #9257. These
        // gap-table statistics alone make the old JOIN drive from reasons,
        // while the production query must still seek filtered gap facts first.
        conn.execute_batch(
            "ANALYZE;
             DELETE FROM sqlite_stat1 WHERE tbl IN ('resolution_gaps', 'resolution_gap_reasons');
             INSERT INTO sqlite_stat1(tbl,idx,stat) VALUES
             ('resolution_gap_reasons','resolution_gap_reasons','18238 334 1'),
             ('resolution_gap_reasons','resolution_gap_reasons_site','18238 334 2 1 1'),
             ('resolution_gaps','resolution_gaps','56599 1001 286 2 2 1'),
             ('resolution_gaps','resolution_gaps_fragment_wide','78 39 8 1'),
             ('resolution_gaps','resolution_gaps_identity','56599 1001 1'),
             ('resolution_gaps','resolution_gaps_reason_covers','56599 1001 3 2'),
             ('resolution_gaps','resolution_gaps_root_branches','7727 501 63 5 1');
             ANALYZE sqlite_schema;",
        )
        .unwrap();
        assert_plan(&conn, "with populated mr-boxington gap statistics");
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#9257: reverse gap projection scanned all reasons and built an automatic index")]
    fn ordinary_reverse_gap_rows_probe_reasons_without_new_sorts() {
        use rusqlite::params_from_iter;

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            prepare_pin_context(&conn);
            state.install(&conn);
            let query = pinned("selected_ordinary_reverse_gap_rows");
            let mut statement = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {}", query.sql))
                .unwrap_or_else(|error| panic!("{state}: {error}"));
            let rows = statement
                .query_map(params_from_iter(query.params.iter()), |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .unwrap_or_else(|error| panic!("{state}: {error}"))
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap_or_else(|error| panic!("{state}: {error}"));
            let plan = rows.iter().map(|(_, _, detail)| detail).collect::<Vec<_>>();
            assert!(
                plan.iter()
                    .filter(|step| step.contains("SEARCH fact USING"))
                    .count()
                    >= 4,
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter().any(|step| {
                    step.contains("SEARCH reason USING PRIMARY KEY (blob_id=? AND reason=?)")
                }),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter().all(|step| !step.contains("SCAN fact")
                    && !step.contains("SCAN reason")
                    && !step.contains("AUTOMATIC")),
                "{state}: {plan:?}"
            );
            let by_id = rows
                .iter()
                .map(|(id, parent, detail)| (*id, (*parent, detail.as_str())))
                .collect::<HashMap<_, _>>();
            // Sorts below the compound select belong to the existing
            // duplicate-eliminating UNION; this join change does not touch it.
            for (id, parent, detail) in &rows {
                if !detail.contains("USE TEMP B-TREE")
                    && !detail.contains("UNION USING TEMP B-TREE")
                {
                    continue;
                }
                let mut ancestor = *parent;
                let mut under_compound = false;
                loop {
                    let Some((next, ancestor_detail)) = by_id.get(&ancestor) else {
                        assert_eq!(ancestor, 0, "{state}: missing parent of {id}: {rows:?}");
                        break;
                    };
                    if ancestor_detail.contains("MERGE (UNION)")
                        || ancestor_detail.contains("COMPOUND QUERY")
                        || ancestor_detail.contains("UNION USING TEMP B-TREE")
                    {
                        under_compound = true;
                        break;
                    }
                    if ancestor == 0 || *next == ancestor {
                        break;
                    }
                    ancestor = *next;
                }
                assert!(
                    under_compound,
                    "{state}: sort outside UNION: {detail}; {rows:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn external_member_owner_inverse_seeks_the_member_primary_key() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            state.install(&conn);
            let owner_plan = explain_pin(&conn, &pinned("intrinsic_member_owner_indexed"));
            assert!(
                owner_plan.iter().any(|detail| detail.contains(
                    "SEARCH jvm_external_owners USING PRIMARY KEY (provider_id=? AND owner_fqn=?)"
                )),
                "{state}: {owner_plan:?}"
            );
            assert!(
                owner_plan
                    .iter()
                    .all(|detail| !detail.contains("SCAN jvm_external_owners")),
                "{state}: {owner_plan:?}"
            );
            let plan = explain_pin(&conn, &pinned("external_member_owner_by_definition"));
            assert!(
                plan.iter().any(|detail| detail.contains(
                    "SEARCH member USING PRIMARY KEY (provider_id=? AND owner_fqn=? AND ordinal=?)"
                )),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .all(|detail| !detail.contains("SCAN member")
                        && !detail.contains("SCAN inventory")),
                "{state}: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn ordinary_unsupported_reason_access_compares_ordered_seeks() {
        use crate::analyzer::store::resolution_prepare::authority_rows;
        use rusqlite::StatementStatus;
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            for size in [16, 256, 1024] {
                conn.execute("DELETE FROM resolution_gap_reasons", [])
                    .unwrap();
                for key in 0..size {
                    for origin in [0, 1] {
                        conn.execute("INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(1,?1,?2,?3)",rusqlite::params![key*2+origin,key,origin]).unwrap();
                    }
                }
                state.install(&conn);
                for (name, sql) in [
                    (
                        "in",
                        "SELECT reason FROM resolution_gap_reasons WHERE blob_id=?1 AND site=?2 AND origin IN (?3,?4,?5) ORDER BY reason",
                    ),
                    ("ordered_union", authority_rows::UNSUPPORTED_GAP_REASONS_SQL),
                ] {
                    for key in [size - 1, size] {
                        let plan = conn
                            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                            .unwrap()
                            .query_map([1, key, 0, 1, 2], |row| row.get::<_, String>(3))
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap();
                        let mut statement = conn.prepare(sql).unwrap();
                        let rows = statement
                            .query_map([1, key, 0, 1, 2], |row| row.get::<_, i64>(0))
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap();
                        let vm = statement.get_status(StatementStatus::VmStep);
                        assert_eq!(
                            rows,
                            if key < size {
                                vec![key * 2, key * 2 + 1]
                            } else {
                                vec![]
                            }
                        );
                        eprintln!(
                            "B1 unsupported state={state} shape={name} size={size} key={key} rows={rows:?} vm={vm} plan={plan:?}"
                        );
                        if name == "ordered_union" {
                            assert!(vm < 100, "ordered origin seeks remain bounded: {vm}");
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn ordinary_lookup_access_is_bounded_by_requested_keys() {
        use crate::analyzer::store::resolution_prepare::authority_rows;
        use rusqlite::StatementStatus;
        let mut failures = Vec::new();
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF; INSERT INTO resolution_sites(blob_id,site,role,namespace) VALUES(1,0,0,0); INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope) VALUES(1,10,zeroblob(32),0)").unwrap();
            let mut observed = std::collections::BTreeMap::<(&str, bool), Vec<i32>>::new();
            for size in [16, 256, 1024] {
                conn.execute("DELETE FROM resolution_paths", []).unwrap();
                for key in 1..=size {
                    for shared in [false, true] {
                        conn.execute("INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_local,end_lead_identity,end_lead_scoped,body) VALUES(1,?1,0,0,12,?2,?3,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'))",rusqlite::params![key*2+i64::from(shared),(!shared).then_some(key),shared.then_some(key)]).unwrap();
                    }
                    conn.execute("INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body) VALUES(1,?1,?2,0,?3,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'))",rusqlite::params![10000+key,20000+key,30000+key]).unwrap();
                }
                for (path, start, end) in [(50000, 11, 10), (50001, 12, 11)] {
                    conn.execute("INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body) VALUES(1,?1,?2,0,?3,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'))",rusqlite::params![path,start,end]).unwrap();
                }
                state.install(&conn);
                for (name, sql, scope) in [
                    ("local", authority_rows::LOOKUP_REFERENCE_LOCAL_SQL, None),
                    ("shared", authority_rows::LOOKUP_REFERENCE_SHARED_SQL, None),
                    (
                        "scoped_local",
                        authority_rows::SCOPED_LOOKUP_REFERENCE_LOCAL_SQL,
                        Some(0),
                    ),
                    (
                        "scoped_shared",
                        authority_rows::SCOPED_LOOKUP_REFERENCE_SHARED_SQL,
                        Some(0),
                    ),
                ] {
                    for key in [size, size + 1] {
                        let plan = conn
                            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                            .unwrap()
                            .query_map(rusqlite::params![1, key, scope], |row| {
                                row.get::<_, String>(3)
                            })
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap();
                        let mut statement = conn.prepare(sql).unwrap();
                        let rows = statement
                            .query_map(rusqlite::params![1, key, scope], |row| row.get::<_, i64>(0))
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap();
                        let vm = statement.get_status(StatementStatus::VmStep);
                        assert_eq!(rows, if key <= size { vec![0] } else { vec![] });
                        observed.entry((name, key <= size)).or_default().push(vm);
                        eprintln!(
                            "B1 lookup state={state} kind={name} size={size} hit={} rows={rows:?} vm={vm} plan={plan:?}",
                            key <= size
                        );
                    }
                }
            }
            for (key, steps) in observed {
                if steps.iter().max().unwrap() - steps.iter().min().unwrap() > 64 {
                    failures.push(format!("state={state} {key:?} {steps:?}"));
                }
            }
        }
        eprintln!("B1 lookup unbounded work: {failures:?}");
        assert!(
            failures.is_empty(),
            "existing lookup and reverse indexes must bound the final shape: {failures:?}"
        );
    }

    #[cfg(test)]
    #[test]
    fn ordinary_root_terminal_access_is_keyed_amid_unrelated_terminals() {
        use crate::analyzer::store::resolution_prepare::authority_rows;
        use rusqlite::StatementStatus;
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF; INSERT INTO resolution_sites(blob_id,site,role,namespace) VALUES(1,0,0,0)").unwrap();
            for size in [16, 256, 1024] {
                conn.execute("DELETE FROM resolution_paths", []).unwrap();
                for key in 1..=size {
                    for shared in [false, true] {
                        let terminal = if shared { -key } else { key };
                        let body =
                            format!("[[],null,[],null,[0,0,{terminal}],null,[],null,[],[],[]]");
                        let fixed = format!("[0,0,{terminal}]");
                        conn.execute("INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_local,end_lead_scoped,root_terminal,body,end_fixed_key,end_open_tail) VALUES(1,?1,0,0,-1,0,0,?2,jsonb(?3),?4,0)", rusqlite::params![key*2+i64::from(shared), shared.then_some(key), body, fixed]).unwrap();
                    }
                }
                state.install(&conn);
                for (name, sql) in [
                    ("local", authority_rows::ROOT_DEMAND_LOCAL_SQL),
                    ("shared", authority_rows::ROOT_DEMAND_SHARED_SQL),
                ] {
                    for forced in [false, true] {
                        let index = if name == "local" {
                            "resolution_paths_root_local_terminal"
                        } else {
                            "resolution_paths_root_terminal"
                        };
                        let sql = if forced {
                            sql.replace(
                                "FROM resolution_paths p JOIN",
                                &format!("FROM resolution_paths p INDEXED BY {index} JOIN"),
                            )
                        } else {
                            sql.to_owned()
                        };
                        for key in [size, size + 1] {
                            let plan = conn
                                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                                .unwrap()
                                .query_map([1, key], |row| row.get::<_, String>(3))
                                .unwrap()
                                .collect::<rusqlite::Result<Vec<_>>>()
                                .unwrap();
                            let mut statement = conn.prepare(&sql).unwrap();
                            let rows = statement
                                .query_map([1, key], |row| {
                                    Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
                                })
                                .unwrap()
                                .collect::<rusqlite::Result<Vec<_>>>()
                                .unwrap();
                            let vm = statement.get_status(StatementStatus::VmStep);
                            assert_eq!(
                                rows,
                                if key <= size {
                                    vec![(0, false)]
                                } else {
                                    vec![]
                                }
                            );
                            eprintln!(
                                "B1 root terminal state={state} kind={name} forced={forced} size={size} key={key} rows={rows:?} vm={vm} plan={plan:?}"
                            );
                            if forced {
                                assert!(
                                    vm < 200,
                                    "terminal seek must not scale with unrelated paths: {vm}"
                                );
                            }
                        }
                    }
                }
                let bytes = conn.prepare("SELECT name,sum(pgsize),sum(payload) FROM dbstat WHERE name IN ('resolution_paths_root_terminal','resolution_paths_root_local_terminal','resolution_sites_reference_range') GROUP BY name ORDER BY name").unwrap().query_map([], |row| Ok((row.get::<_,String>(0)?,row.get::<_,i64>(1)?,row.get::<_,i64>(2)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                eprintln!("B1 root/index bytes state={state} size={size}: {bytes:?}");
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn ordinary_reference_range_access_compares_covering_and_forced_seeks() {
        use crate::analyzer::store::resolution_prepare::authority_rows;
        use rusqlite::StatementStatus;
        for state in PlannerStatisticsState::BOTH {
            for covering in [false, true] {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let conn = store.conn.lock().unwrap();
                let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
                conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
                conn.execute_batch("DROP INDEX resolution_sites_reference_range")
                    .unwrap();
                conn.execute_batch(if covering {
                    "CREATE INDEX resolution_sites_reference_range ON resolution_sites(blob_id,start_byte,end_byte,role,site,namespace,site_kind)"
                } else {
                    "CREATE INDEX resolution_sites_reference_range ON resolution_sites(blob_id,start_byte,end_byte,role,site)"
                }).unwrap();
                for size in [16, 256, 1024] {
                    conn.execute("DELETE FROM resolution_sites", []).unwrap();
                    for key in 0..size {
                        conn.execute("INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified) VALUES(1,?1,0,0,0,?1,?1+1,1)", [key]).unwrap();
                    }
                    state.install(&conn);
                    for forced in [false, true] {
                        let sql = if forced {
                            authority_rows::SEMANTIC_SITES_2_SQL.replace("FROM resolution_sites WHERE", "FROM resolution_sites INDEXED BY resolution_sites_reference_range WHERE")
                        } else {
                            authority_rows::SEMANTIC_SITES_2_SQL.to_owned()
                        };
                        for key in [size - 1, size + 1] {
                            let parameters = [1, key, key + 1, 0, 31];
                            let plan = conn
                                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                                .unwrap()
                                .query_map(parameters, |row| row.get::<_, String>(3))
                                .unwrap()
                                .collect::<rusqlite::Result<Vec<_>>>()
                                .unwrap();
                            let mut statement = conn.prepare(&sql).unwrap();
                            let rows = statement
                                .query_map(parameters, |row| {
                                    Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                                })
                                .unwrap()
                                .collect::<rusqlite::Result<Vec<_>>>()
                                .unwrap();
                            let steps = statement.get_status(StatementStatus::VmStep);
                            assert_eq!(rows.len(), usize::from(key < size));
                            eprintln!(
                                "B1 range access state={state} covering={covering} forced={forced} size={size} key={key} rows={rows:?} vm={steps} plan={plan:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#16193: semantic identity batches scanned the whole blob catalog per key")]
    fn semantic_identity_batch_seeks_and_preserves_positions() {
        use crate::analyzer::store::resolution_prepare::authority_rows::SEMANTICS_FOR_IDENTITIES_SQL;
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF; INSERT INTO resolution_semantic_catalog(blob_id,local_key,identity_digest) VALUES(1,7,zeroblob(32)),(2,8,zeroblob(32)); INSERT INTO resolution_semantic_catalog(blob_id,local_key,shared_identity) VALUES(1,9,123)").unwrap();
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("semantic_identities_by_digest"));
            assert!(
                plan.iter().any(|row| (row.contains("SEARCH c USING INDEX")
                    || row.contains("SEARCH c USING COVERING INDEX"))
                    && row.contains("(blob_id=? AND identity_digest=?)")),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter().all(|row| !row.contains("SCAN resolution_")),
                "{state}: {plan:?}"
            );
            let zero = "00".repeat(32);
            let missing = "01".repeat(32);
            let batch = format!(r#"["{zero}","{missing}","{zero}",null]"#);
            let mut stmt = conn.prepare(SEMANTICS_FOR_IDENTITIES_SQL).unwrap();
            let rows = stmt
                .query_map(rusqlite::params![1, batch], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(rows, vec![(0, 7), (2, 7)], "{state}");
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#22647: allocation scanned each blob for every requested digest")]
    fn point_seek_catalog_digests() {
        use super::pinned_plans::prepare_pin_context;
        use rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG;

        let seed = |conn: &rusqlite::Connection| {
            prepare_pin_context(conn);
            conn.execute_batch(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id) VALUES(1,1);
                 INSERT INTO resolution_semantic_catalog(blob_id,local_key,identity_digest)
                 VALUES(1,7,zeroblob(32)),(2,8,zeroblob(32));
                 INSERT INTO resolution_semantic_catalog(blob_id,local_key,shared_identity)
                 VALUES(1,9,123);
                 INSERT INTO selected_resolution_stage_semantic_coordinates
                   (host_ordinal,producer_id,dense_key,runtime_key,shared_id,identity_digest)
                 VALUES(1,1,0,11,NULL,zeroblob(32)),(1,1,1,NULL,123,zeroblob(32));",
            )
            .unwrap();
        };
        let check = |conn: &rusqlite::Connection, label: &str| {
            let previous_qpsg = conn.db_config(SQLITE_DBCONFIG_ENABLE_QPSG).unwrap();
            for qpsg in [false, true] {
                conn.set_db_config(SQLITE_DBCONFIG_ENABLE_QPSG, qpsg)
                    .unwrap();
                for (name, target) in [
                    ("stage_allocation_semantics_0_1", "ordinary"),
                    ("stage_allocation_semantics_0_64", "ordinary"),
                    ("stage_allocation_semantics_0_256", "ordinary"),
                    ("stage_allocation_semantics_1_1", "ordinary"),
                    ("stage_allocation_semantics_1_64", "ordinary"),
                    ("stage_allocation_semantics_1_256", "ordinary"),
                    ("semantic_by_digest", "resolution_semantic_catalog"),
                    ("semantic_identities_by_digest", "c"),
                    ("typed_callee", "call_identity"),
                    ("python_demand_token", "resolution_semantic_catalog"),
                    ("python_member_reference", "call"),
                    ("rust_closure_callee", "call"),
                    ("python_member_exists", "call"),
                    ("python_member_counts", "call"),
                    ("python_member_arguments", "call"),
                ] {
                    let plan = explain_pin(conn, &pinned(name));
                    let search = format!("SEARCH {target} USING ");
                    let pk = format!("SEARCH {target} USING PRIMARY KEY");
                    let scan = format!("SCAN {target}");
                    assert!(
                        plan.iter().any(|row| {
                            row.contains(&search)
                                && row.contains("(blob_id=? AND identity_digest=?)")
                                && !row.contains("AUTOMATIC")
                        }),
                        "{label} qpsg={qpsg} {name}: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|row| {
                            !row.contains(&pk)
                                && !row.contains(&scan)
                                && !row.contains("SCAN resolution_")
                                && !row.contains("AUTOMATIC")
                        }),
                        "{label} qpsg={qpsg} {name}: {plan:?}"
                    );
                }
            }
            conn.set_db_config(SQLITE_DBCONFIG_ENABLE_QPSG, previous_qpsg)
                .unwrap();

            let zero = "00".repeat(32);
            let miss = "01".repeat(32);
            let batch = format!(r#"[[1,"{zero}",0],[1,"{zero}",1],[1,"{miss}",0],[1,null,0]]"#);
            let mut stmt = conn
                .prepare(&pinned("stage_allocation_semantics_0_1").sql)
                .unwrap();
            let mut rows = stmt
                .query_map([&batch], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        [
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                        ],
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            rows.sort_unstable();
            let local = [Some((1_i64 << 32) + 7), Some(11), Some(11), None, None];
            let shared = [None, None, None, Some(123), Some(123)];
            assert_eq!(
                rows,
                [(0, local), (1, shared), (2, [None; 5]), (3, [None; 5])],
                "{label} stage_allocation_semantics_0_1"
            );
        };

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            seed(&conn);
            state.install(&conn);
            check(&conn, &state.to_string());
        }

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        seed(&conn);
        PlannerStatisticsState::Representative.install(&conn);
        let digest_index = {
            let mut list = conn
                .prepare(
                    "SELECT name FROM pragma_index_list('resolution_semantic_catalog')
                     WHERE \"unique\" = 1",
                )
                .unwrap();
            let names = list
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            names
                .into_iter()
                .find(|idx| {
                    let mut info = conn
                        .prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")
                        .unwrap();
                    let cols = info
                        .query_map([idx], |row| row.get::<_, String>(0))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    cols == ["blob_id", "identity_digest"]
                })
                .expect("resolution_semantic_catalog (blob_id, identity_digest) unique index")
        };
        // representative_sqlite_stat1.tsv predates resolution_* tables, so install() leaves
        // only the 3-row fixture's sqlite_stat4 samples. Drop those fixture samples so the
        // nullable-digest skew observed on the #22647 searchtools_service store ('633359 1001
        // 1001') paired with a small per-blob PK estimate governs the planner.
        conn.execute(
            "DELETE FROM sqlite_stat4 WHERE tbl='resolution_semantic_catalog'",
            [],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM sqlite_stat1 WHERE tbl='resolution_semantic_catalog'",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sqlite_stat1(tbl,idx,stat)
             VALUES('resolution_semantic_catalog','resolution_semantic_catalog','633359 5 1')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sqlite_stat1(tbl,idx,stat)
             VALUES('resolution_semantic_catalog',?1,'633359 1001 1001')",
            [&digest_index],
        )
        .unwrap();
        conn.execute_batch("ANALYZE sqlite_schema").unwrap();
        check(&conn, "with skewed semantic-catalog statistics (#22647)");
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#22647: diagnostic evidence scanned all semantic sites per key")]
    fn point_seek_diagnostic_site() {
        use rusqlite::OptionalExtension;
        use rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG;

        let query = pinned("selected_public_diagnostic_site_key");
        let seed = |conn: &rusqlite::Connection| {
            conn.execute_batch(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO resolution_semantic_sites VALUES
                 (1,9,'x','reference',7),(1,8,'x','definition',7),
                 (1,6,'x','reference',8),(1,7,'x','definition',8),(2,1,'x','reference',7);
                 WITH RECURSIVE sites(k) AS (VALUES(20) UNION ALL SELECT k+1 FROM sites WHERE k<512)
                 INSERT INTO resolution_semantic_sites SELECT 1,k,'x','reference',k FROM sites;
                 INSERT INTO resolution_gap_reasons VALUES (1,7,3,0),(1,9,4,0);
                 INSERT INTO resolution_definition_property_gaps VALUES
                 (1,0,0,0,0,7,1),(1,0,1,0,0,9,2),(1,0,2,0,0,10,5),(1,0,3,0,0,10,3);",
            )
            .unwrap();
        };
        let check = |conn: &rusqlite::Connection, label: &str| {
            let ddl: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_schema WHERE name='resolution_semantic_sites'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                ddl.contains("CHECK(semantic_role IN ('reference', 'definition'))"),
                "{label}: {ddl}"
            );
            let previous_qpsg = conn.db_config(SQLITE_DBCONFIG_ENABLE_QPSG).unwrap();
            for qpsg in [false, true] {
                conn.set_db_config(SQLITE_DBCONFIG_ENABLE_QPSG, qpsg)
                    .unwrap();
                let plan = explain_pin(conn, &query);
                assert!(
                    plan.iter().any(|row| {
                        row.contains("SEARCH resolution_semantic_sites USING ")
                            && row.contains("(blob_id=? AND semantic_role=? AND semantic_key=?)")
                            && !row.contains("AUTOMATIC")
                    }),
                    "{label} qpsg={qpsg}: {plan:?}"
                );
                assert!(
                    plan.iter().all(|row| {
                        !row.contains("SEARCH resolution_semantic_sites USING PRIMARY KEY")
                            && !row.contains("SCAN resolution_semantic_sites")
                            && !row.contains("AUTOMATIC")
                    }),
                    "{label} qpsg={qpsg}: {plan:?}"
                );
            }
            conn.set_db_config(SQLITE_DBCONFIG_ENABLE_QPSG, previous_qpsg)
                .unwrap();
            for (key, expected) in [
                (7, Some((8, 0))),
                (8, Some((6, 0))),
                (9, Some((4, 1))),
                (10, Some((3, 2))),
                (11, None),
            ] {
                let site = conn
                    .query_row(&query.sql, [1, key], |row| {
                        Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                    })
                    .optional()
                    .unwrap();
                assert_eq!(site, expected, "{label} key {key}");
            }
        };

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            seed(&conn);
            state.install(&conn);
            check(&conn, &state.to_string());
        }

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        seed(&conn);
        PlannerStatisticsState::Representative.install(&conn);
        // representative_sqlite_stat1.tsv predates resolution_semantic_sites; sample the
        // populated 500-site blob so the planner sees non-empty site statistics.
        conn.execute_batch("ANALYZE resolution_semantic_sites")
            .unwrap();
        check(&conn, "with analyzed semantic-site statistics (#22647)");
    }

    #[cfg(test)]
    #[test]
    fn semantic_reference_range_query_uses_covering_index_in_both_statistics_states() {
        use super::pinned_plans::{pinned, plan_rows, prepare_pin_context};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

        for query in [
            pinned("resolution_reference_range"),
            pinned("resolution_convention_reference_range"),
        ] {
            for state in PlannerStatisticsState::BOTH {
                let store = AnalyzerStore::open_ephemeral().expect("open planner store");
                let conn = store.conn.lock().expect("store mutex");
                prepare_pin_context(&conn);
                state.install(&conn);
                let plan = plan_rows(&conn, &query).expect("explain site kind query");
                assert!(
                plan.iter()
                    .any(|detail| { detail.contains("SEARCH resolution_sites USING COVERING INDEX resolution_sites_reference_range") }),
                "{state}: expected covering-index search: {plan:?}"
            );
                assert!(
                    plan.iter().all(|detail| {
                        !detail.contains("SCAN resolution_sites")
                            && !detail.contains("TEMP B-TREE")
                            && !detail.contains("AUTOMATIC")
                    }),
                    "{state}: unexpected scan or transient plan: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn point_slot_queries_seek_reference_range_in_both_statistics_states() {
        use super::pinned_plans::{pinned, plan_rows, prepare_pin_context};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open planner store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            for name in ["point_expression_value_slot", "point_call_argument_slot"] {
                let plan = plan_rows(&conn, &pinned(name)).expect("explain point slot query");
                assert!(
                    plan.iter().any(|detail| detail.contains(
                        "SEARCH site USING COVERING INDEX resolution_sites_reference_range"
                    )),
                    "{state} {name}: expected covering range index: {plan:?}"
                );
                assert!(
                    plan.iter().all(
                        |detail| !detail.contains("SCAN site") && !detail.contains("AUTOMATIC")
                    ),
                    "{state} {name}: unexpected site scan or automatic index: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn ordinary_authority_queries_bind_and_seek_in_both_statistics_states() {
        use crate::analyzer::store::resolution_prepare::{
            authority_rows, rust_authority, typed_rows,
        };

        use rusqlite::types::Value;
        let mut failures = Vec::new();
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open planner store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .unwrap();
            prepare_pin_context(&conn);
            state.install(&conn);
            let mut queries = authority_rows::PINNED_SQL
                .iter()
                .map(|(name, sql)| ((*name).to_owned(), (*sql).to_owned()))
                .collect::<Vec<_>>();
            queries.extend([
                (
                    "rust_reference_contexts".into(),
                    rust_authority::REFERENCES_SQL.into(),
                ),
                (
                    "rust_declaration_authorities".into(),
                    rust_authority::DECLARATIONS_SQL.into(),
                ),
                (
                    "typed_frontier_completion".into(),
                    typed_rows::frontier_completion_sql(),
                ),
                (
                    "typed_gap_reason_provenance".into(),
                    typed_rows::GAP_REASON_PROVENANCE_SQL.into(),
                ),
            ]);
            for (name, sql) in queries {
                let mut statement = conn
                    .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
                let mut parameters = vec![Value::Integer(0); statement.parameter_count()];
                for index in 1..=parameters.len() {
                    if sql.contains(&format!("json_each(?{index})")) {
                        parameters[index - 1] =
                            Value::Text(if index == 1 { "[[0,0]]" } else { "[0]" }.into());
                    }
                }
                if sql.contains("?3 IS NULL") {
                    parameters[2] = Value::Null;
                }
                if sql.contains("identity_digest=?2") {
                    parameters[1] = Value::Blob(vec![0; 32]);
                }
                let plan = statement
                    .query_map(rusqlite::params_from_iter(parameters), |row| {
                        row.get::<_, String>(3)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                eprintln!("B1 plan {state} {name}: {plan:?}");
                if plan.iter().any(|row| row.contains("SCAN resolution_")) {
                    failures.push(format!("{state} {name}: {plan:?}"));
                }
                let required = match name.as_str() {
                    "semantic_sites_2_sql" | "convention_sites_sql" => {
                        Some("resolution_sites_reference_range")
                    }
                    "semantic_sites_3_sql" => Some("source_declarations_name_range"),
                    "unsupported_gap_reasons_sql" => Some("resolution_gap_reasons_site"),
                    "qualified_route_reference_sites_sql" => {
                        Some("resolution_qualified_routes_source_lookup")
                    }
                    "root_demand_local_sql" => Some("resolution_paths_root_local_terminal"),
                    "root_demand_shared_sql" => Some("resolution_paths_root_terminal"),
                    "lookup_reference_local_sql" | "scoped_lookup_reference_local_sql" => {
                        Some("resolution_paths_end_lookup_local")
                    }
                    "lookup_reference_shared_sql" | "scoped_lookup_reference_shared_sql" => {
                        Some("resolution_paths_end_lookup_identity")
                    }
                    _ => None,
                };
                if let Some(required) = required
                    && !plan.iter().any(|row| row.contains(required))
                {
                    failures.push(format!("{state} {name} must use {required}: {plan:?}"));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "authority plan failures: {failures:#?}"
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#11173: planner replay required the production staging directory")]
    fn planner_statistics_replays_pins_on_readonly_store_reader() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let plans = super::pinned_plans::pinned_query_plans(&store).expect("plan reader pins");
        assert!(
            plans.iter().any(|query| {
                query.pin == "rust_unit_binding_authority_owner_handles" && !query.plan.is_empty()
            }),
            "missing staged binding owner plan"
        );
        for name in [
            "rust_facade_glob_summary_file_current",
            "rust_facade_glob_summary_module_files",
            "rust_facade_glob_carrier_owners",
            "rust_unit_summaries::RETAINED_UNIT_SQL_LOCAL",
            "rust_unit_summaries::RETAINED_UNIT_SQL_GLOBAL",
            "rust_unit_summaries::STAGE_EXACT_CARRIED_SQL_LOCAL",
            "rust_unit_summaries::STAGE_EXACT_CARRIED_SQL_GLOBAL",
        ] {
            assert!(
                plans
                    .iter()
                    .any(|query| query.pin == name && !query.plan.is_empty()),
                "missing readonly selected-view replay for {name}"
            );
        }
    }

    #[cfg(test)]
    /// Dump the plan of every pinned query against a real repository store.
    ///
    /// Point `BIFROST_3016_STORE_PATH` at a `bifrost_cache.v*.db` file and run
    /// this with `--ignored --nocapture`. It prints one JSON object per line.
    /// Running it before and after `ANALYZE` on the same store, and diffing the
    /// two outputs, is how issue #3016 produced its plan-flip list.
    #[test]
    #[ignore = "operator tool: needs BIFROST_3016_STORE_PATH pointing at a real store"]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn dump_pinned_plans_for_store() {
        let path = PathBuf::from(
            std::env::var("BIFROST_3016_STORE_PATH")
                .expect("set BIFROST_3016_STORE_PATH to a bifrost cache database"),
        );
        let store = AnalyzerStore::open_persistent(&path).expect("open store");
        // A persistent store's writer connection belongs to the writer actor,
        // so the plans come from a pooled reader. `read_conn` also points the
        // reader's revisioned workspace views at the store's own current
        // snapshots, which is what the pinned queries read through.
        let conn = store.read_conn().expect("reader connection");
        prepare_pin_context(&conn);
        let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
        eprintln!(
            "{}",
            serde_json::json!({
                "store": path.display().to_string(),
                "sqlite_stat1_rows": planner_statistics_row_count(&conn).expect("stat1 rows"),
            })
        );
        for query in pinned_queries() {
            let record = match plan_rows(&conn, &query) {
                Ok(plan) => serde_json::json!({"pin": query.name, "plan": plan}),
                Err(error) => serde_json::json!({"pin": query.name, "error": error}),
            };
            println!("{record}");
        }
        // Optional operator-supplied statements use concrete values from this
        // store. They cover readers outside the pinned registry in a schema
        // comparison without adding one-off production query registrations.
        if let Some(path) = std::env::var_os("BIFROST_3016_EXTRA_QUERIES") {
            let queries: Vec<(String, String, Vec<serde_json::Value>)> = serde_json::from_reader(
                std::fs::File::open(&path).unwrap_or_else(|error| {
                    panic!("open extra operator queries {path:?}: {error}")
                }),
            )
            .unwrap_or_else(|error| {
                panic!(
                    "extra queries in {path:?} are JSON [name, SQL, parameters] triples: {error}"
                )
            });
            for (name, sql, parameters) in queries {
                let parameters = parameters
                    .into_iter()
                    .map(|value| match value {
                        serde_json::Value::Null => rusqlite::types::Value::Null,
                        serde_json::Value::String(value) => rusqlite::types::Value::Text(value),
                        serde_json::Value::Number(number) => {
                            rusqlite::types::Value::Integer(number.as_i64().unwrap_or_else(|| {
                                panic!("operator query {name}: parameter {number} is not an i64")
                            }))
                        }
                        value => panic!("operator query {name}: unsupported parameter {value:?}"),
                    })
                    .collect::<Vec<_>>();
                let record = match super::pinned_plans::plan_rows_for_sql(&conn, &sql, &parameters)
                {
                    Ok(plan) => serde_json::json!({"pin": name, "plan": plan}),
                    Err(error) => serde_json::json!({"pin": name, "error": error}),
                };
                println!("{record}");
            }
        }
    }

    #[cfg(test)]
    /// Batch typed-fact readers and scalar ownership readers must seek
    /// stored resolution tables under both statistics states. Array readers
    /// may scan json_each or its subquery; no reader may scan a resolution
    /// table once per request.
    #[test]
    fn every_typed_fact_read_is_driven_by_its_key_array() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let names = super::pinned_plans::TYPED_FACT_PINS
                .iter()
                .map(|(name, _)| *name)
                .chain(
                    super::pinned_plans::TYPED_OWNER_PINS
                        .iter()
                        .map(|(name, _, _)| *name),
                )
                .chain([
                    "resolution_qualified_routes_by_slot_lookup",
                    "resolution_qualified_routes_inventory",
                ]);
            for name in names {
                let plan = explain_pin(&conn, &pinned(name));
                if name == "resolution_jvm_aliases_by_definition" {
                    assert!(
                        plan.iter()
                            .any(|row| row.contains("resolution_jvm_aliases_declaration_site")),
                        "{state} {name}: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|row| !row.starts_with("SCAN alias")
                            && !row.starts_with("SCAN definition")
                            && !row.contains("AUTOMATIC")),
                        "{state} {name}: {plan:?}"
                    );
                }
                let scanned = plan
                    .iter()
                    .filter(|row| row.contains("SCAN resolution_"))
                    .collect::<Vec<_>>();
                assert!(
                    scanned.is_empty(),
                    "{state} {name} must seek every resolution table it opens, not scan it: \
                     scans {scanned:?}, whole plan {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "672c755cc6a5: a removed binding lookup scanned retained closed intervals"
    )]
    fn rust_manifest_binding_seeks_one_interval_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let workspace = "0".repeat(64);
        let revision = 65;
        let short = [1_u8; 32];
        let long = [64_u8; 32];
        {
            let _scope = super::super::sealed_families::Scope::new(
                &conn,
                super::super::sealed_families::Owner::UnitSummary,
            );
            conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<65)
             INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
             SELECT n,'detached','fixture','2021','std',jsonb('[]'),1,0 FROM ids;
             WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<65)
             INSERT INTO rust_resolution_unit_summary_gaps SELECT n,'unknown_activation','fixture',jsonb('{}') FROM ids;
             PRAGMA foreign_keys=ON;
             WITH RECURSIVE revisions(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM revisions WHERE n<65)
             INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
             SELECT printf('%064d', 0), 'rust', 0, n FROM revisions;
             INSERT INTO rust_unit_manifest_binding_receipts
             VALUES(printf('%064d', 0), 'rust', 0, 65, 'detached', zeroblob(32), 1);",
        ).unwrap();
        }
        super::super::insert_selected_rust_placement_fixture(&conn, 1).unwrap();
        let mut insert = conn
            .prepare(
                "INSERT INTO rust_unit_manifest_bindings
             (workspace_id, generation, unit_key, valid_from, valid_until, eligible)
             VALUES(?1, 0, ?2, ?3, ?4, 1)",
            )
            .unwrap();
        insert
            .execute(rusqlite::params![workspace, short, 64, 65])
            .unwrap();
        for from in 1..revision {
            insert
                .execute(rusqlite::params![workspace, long, from, from + 1])
                .unwrap();
            insert
                .execute(rusqlite::params![workspace, long, revision, revision])
                .unwrap();
        }
        drop(insert);

        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            assert_pinned_query_uses_index(
                &conn,
                state,
                "rust_manifest_binding_newer_receipt",
                "SEARCH rust_unit_manifest_binding_receipts USING PRIMARY KEY (workspace_id=? AND lang=? AND generation=? AND revision>?)",
                &["SCAN ", "AUTOMATIC", "TEMP B-TREE"],
            );
            assert_pinned_query_uses_index(
                &conn,
                state,
                "rust_manifest_binding_open",
                "SEARCH rust_unit_manifest_bindings USING INDEX rust_unit_manifest_bindings_open (workspace_id=? AND generation=?)",
                &["SCAN ", "AUTOMATIC", "TEMP B-TREE"],
            );
            let failures = explain_pin(&conn, &pinned("rust_roster_failure_scopes"));
            assert!(
                failures
                    .iter()
                    .any(|step| step.starts_with("SEARCH receipt USING PRIMARY KEY")),
                "{state}: {failures:?}"
            );
            let detached = explain_pin(&conn, &pinned("rust_detached_failure_scopes"));
            assert!(
                detached
                    .iter()
                    .any(|step| step.contains("SEARCH context USING INTEGER PRIMARY KEY")),
                "{state}: {detached:?}"
            );
            assert!(
                detached.iter().all(|step| !step.contains("AUTOMATIC")),
                "{state}: {detached:?}"
            );
            assert!(
                failures
                    .iter()
                    .any(|step| step.starts_with("SEARCH failure USING COVERING INDEX sqlite_autoindex_rust_unit_manifest_binding_receipt_failures_1")),
                "{state}: {failures:?}"
            );
            assert!(
                failures
                    .iter()
                    .all(|step| !step.contains("AUTOMATIC") && !step.starts_with("SCAN ")),
                "{state}: {failures:?}"
            );
            let carry = explain_pin(&conn, &pinned("rust_crate_later_publication"));
            for seek in [
                "SEARCH later_receipt USING PRIMARY KEY (workspace_id=? AND lang=? AND generation=? AND revision>?)",
                "SEARCH later_route USING COVERING INDEX rust_package_routes_selected (workspace_id=? AND generation=? AND valid_from>?)",
            ] {
                assert!(
                    carry.iter().any(|detail| detail.contains(seek)),
                    "{state} {seek}: {carry:?}"
                );
            }
            assert!(
                carry.iter().all(|detail| {
                    (detail == "SCAN CONSTANT ROW" || !detail.starts_with("SCAN "))
                        && !detail.contains("AUTOMATIC")
                        && !detail.contains("TEMP B-TREE")
                }),
                "{state}: {carry:?}"
            );
            let plan = explain_pin(&conn, &pinned("rust_unit_manifest_binding"));
            for seek in [
                "SEARCH receipt USING PRIMARY KEY (workspace_id=? AND lang=? AND generation=? AND revision=? AND roster=? AND derivation_identity=?)",
                "SEARCH binding USING INTEGER PRIMARY KEY (rowid=?)",
                "SEARCH candidate USING COVERING INDEX rust_unit_manifest_bindings_history (workspace_id=? AND generation=? AND unit_key=? AND valid_from<?)",
                "SEARCH file USING INTEGER PRIMARY KEY (rowid=?)",
            ] {
                assert!(
                    plan.iter().any(|detail| detail.contains(seek)),
                    "{state} {seek}: {plan:?}"
                );
            }
            assert!(
                plan.iter().all(|detail| {
                    !detail.starts_with("SCAN ")
                        && !detail.contains("AUTOMATIC")
                        && !detail.contains("TEMP B-TREE")
                }),
                "{state}: {plan:?}"
            );
            let steps = [short, long].map(|key| {
                let pin = pinned("rust_unit_manifest_binding");
                let mut statement = conn.prepare(&pin.sql).unwrap();
                let found = statement
                    .query_row(
                        rusqlite::params![workspace, 0, key, revision, "detached", [0_u8; 32]],
                        |row| row.get::<_, Option<i64>>(0),
                    )
                    .unwrap();
                assert_eq!(found, None, "{state}: retired key {key:?}");
                statement.get_status(rusqlite::StatementStatus::VmStep)
            });
            assert_eq!(
                steps[0], steps[1],
                "{state}: VM steps for 1 and 64 intervals: {steps:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn rust_reason_owners_seek_declaration_site_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            assert_pinned_query_uses_index(
                &conn,
                state,
                "resolution_rust_reason_owners",
                "resolution_rust_declaration_authorities_source_site",
                &[
                    "SCAN resolution_rust_declaration_authorities",
                    "AUTOMATIC",
                    "TEMP B-TREE",
                ],
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn rust_receiver_impl_targets_seek_subject_and_trait_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_receiver_impl_targets"));
            eprintln!("Rust receiver impl Targets {state}: {plan:?}");
            for required in [
                "SEARCH owner_mount USING PRIMARY KEY (mount_ordinal=?)",
                "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)",
                "selected_rust_unit_summaries_workspace (workspace_id=? AND generation=?)",
                "rust_resolution_unit_summary_exports_surface_declaration (summary_id=? AND declaration_member_ordinal=? AND declaration_site_surface_ordinal=? AND namespace=?)",
                "rust_resolution_unit_summary_trait_endpoints_surface_target (target_unit_key=? AND target_module_path=? AND target_identity_id=?)",
                "SEARCH trait USING PRIMARY KEY (summary_id=? AND member_ordinal=? AND owner_module_path=? AND relation_surface_ordinal=? AND endpoint_role=?)",
            ] {
                assert!(
                    plan.iter().any(|row| row.contains(required)),
                    "{state} Rust receiver impl lookup must {required}: {plan:?}"
                );
            }
            assert!(
                plan.iter()
                    .all(|row| !row.starts_with("SCAN ") && !row.contains("AUTOMATIC")),
                "{state} Rust receiver impl lookup must not scan tables or build automatic indexes: {plan:?}"
            );
        }
    }

    #[test]
    fn rust_deferred_owners_seek_declarations_and_selected_subjects() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            for (name, required) in [
                (
                    "rust_deferred_inherent_subjects",
                    &[
                        "SEARCH member_mount USING PRIMARY KEY (mount_ordinal=?)",
                        "selected_rust_unit_summaries_workspace (workspace_id=? AND generation=?)",
                        "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)",
                        "source_rust_item_body_children_fk_declaration_id (declaration_id=? AND blob_id=?)",
                        "rust_summary_inherent_surface_declaration",
                        "resolution_rust_declaration_authorities_source_site (blob_id=? AND source_site=?)",
                    ][..],
                ),
                (
                    "rust_deferred_receiver_census",
                    &[
                        "SEARCH owner_mount USING PRIMARY KEY (mount_ordinal=?)",
                        "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)",
                        "selected_rust_unit_summaries_workspace (workspace_id=? AND generation=?)",
                    ][..],
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                for required in required {
                    assert!(
                        plan.iter().any(|row| row.contains(required)),
                        "{state} {name} must seek {required}: {plan:?}"
                    );
                }
                assert!(
                    plan.iter().all(|row| !row.contains("AUTOMATIC")),
                    "{state} {name} must use declared indexes: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn python_open_member_field_proofs_seek_indexes_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            for (name, required) in [
                (
                    "python_open_member_site_routes",
                    "resolution_sites_reference_range",
                ),
                (
                    "python_getattr_callee",
                    "python_member_operations_name_site (blob_id=? AND name_site=?)",
                ),
                (
                    "python_class_body_field_property",
                    "resolution_member_owner_properties",
                ),
                (
                    "python_claimed_named_definition_keys",
                    "idx_code_units_lang_identifier",
                ),
                (
                    "python_unclaimed_named_definition_keys",
                    "idx_code_units_lang_identifier",
                ),
                (
                    "python_claimed_named_definition_keys_exhaustive",
                    "idx_code_units_lang_identifier (lang=? AND identifier=? AND blob_id=?)",
                ),
                (
                    "python_unclaimed_named_definition_keys_exhaustive",
                    "idx_code_units_lang_identifier (lang=? AND identifier=? AND blob_id=?)",
                ),
                (
                    "python_definition_mount_interior_ready",
                    "mount USING PRIMARY KEY",
                ),
                ("python_mount_interior_ready", "mount USING PRIMARY KEY"),
                ("python_mount_own_module_anchor", "anchor USING PRIMARY KEY"),
                ("python_unit_scalar_header", "unit USING PRIMARY KEY"),
                ("python_unit_fq_segments", "segments USING PRIMARY KEY"),
                ("python_unit_exact_identity", "segments USING PRIMARY KEY"),
                (
                    "python_definition_declaration_range",
                    "bridge USING PRIMARY KEY",
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                eprintln!("{state} {name}: {plan:?}");
                assert!(
                    plan.iter()
                        .any(|row| row.contains(required) && row.contains("SEARCH")),
                    "{state} {name}: {plan:?}"
                );
                if name.contains("claimed_named_definition_keys") {
                    let mut indexes = vec![
                        "idx_code_units_lang_identifier (lang=? AND identifier=? AND blob_id=?)",
                    ];
                    if name.contains("unclaimed") {
                        indexes.extend([
                            "source_declaration_units_unit",
                            "source_native_declaration_bridges_declaration",
                            "semantic USING PRIMARY KEY",
                            "crosswalk USING PRIMARY KEY",
                        ]);
                    } else {
                        assert!(plan.iter().any(|line| line.contains("SEARCH direct USING ") && line.contains("sqlite_autoindex_resolution_definition_unit_crosswalks_2 (blob_id=? AND unit_key=?)")), "{state} {name}: {plan:?}");
                    }
                    for index in indexes {
                        assert!(
                            plan.iter()
                                .any(|line| line.contains("SEARCH") && line.contains(index)),
                            "{state} {name}: {plan:?}"
                        );
                    }
                }
                if name == "python_definition_mount_interior_ready" {
                    for required in ["interior USING PRIMARY KEY", "producer USING PRIMARY KEY"] {
                        assert!(
                            plan.iter()
                                .any(|line| line.contains("SEARCH") && line.contains(required)),
                            "{state} {name}: {plan:?}"
                        );
                    }
                }
                if name == "python_getattr_callee" {
                    assert!(
                        plan.iter()
                            .any(|row| row.contains("SEARCH callee USING PRIMARY KEY")),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name == "python_open_member_site_routes" {
                    assert!(
                        plan.iter().any(|row| row.contains("SEARCH")
                            && row.contains("python_member_operations_callee")),
                        "{state} {name}: {plan:?}"
                    );
                }
                for forbidden in ["SCAN ", "AUTOMATIC", "CO-ROUTINE", "TEMP B-TREE"] {
                    assert!(
                        plan.iter().all(|row| !row.contains(forbidden)),
                        "{state} {name}: {plan:?}"
                    );
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn python_reference_by_source_site_seeks_each_key_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("python_reference_by_source_site"));
            for required in [
                "SEARCH semantic USING PRIMARY KEY (blob_id=? AND source_site=?)",
                "SEARCH lookup USING",
                "SEARCH name USING INTEGER PRIMARY KEY (rowid=?)",
            ] {
                assert!(
                    plan.iter().any(|row| row.contains(required)),
                    "{state} Python reference-by-site lookup must {required}: {plan:?}"
                );
            }
            assert!(
                plan.iter().all(|row| !row.starts_with("SCAN ")),
                "{state} Python reference-by-site lookup must not scan tables: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn rust_receiver_kind_seeks_each_declaration_key_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_receiver_kind"));
            for required in [
                "SEARCH mount USING PRIMARY KEY (mount_ordinal=?)",
                "SEARCH semantic USING INDEX sqlite_autoindex_resolution_semantic_sites_2 (blob_id=? AND semantic_role=? AND semantic_key=?)",
                "SEARCH native USING PRIMARY KEY (blob_id=? AND source_site=?)",
                "SEARCH property USING PRIMARY KEY (blob_id=? AND declaration_id=?)",
            ] {
                assert!(
                    plan.iter().any(|row| row.contains(required)),
                    "{state} Rust receiver-kind lookup must {required}: {plan:?}"
                );
            }
            assert!(
                plan.iter().all(|row| !row.starts_with("SCAN ")),
                "{state} Rust receiver-kind lookup must not scan tables: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    /// Milestone 6's checkpoint reads rows by key, in both statistics states.
    ///
    /// The three statements the checkpoint adds each pass the keys the caller
    /// already holds as one JSON array. What has to hold is that the array is
    /// the outer loop and the table is sought: a plan that scanned
    /// `resolution_paths` or `resolution_identities` once per call would be
    /// the whole port's cost, not its saving. Lane LD measured the byte-range
    /// pin flipping between the two statistics states, so both are checked.
    #[test]
    fn the_checkpoint_row_reads_are_driven_by_their_key_arrays() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            for (name, required, forbidden) in [
                (
                    "jvm_alias_owner_surface_by_identity",
                    "(blob_id=? AND identity_digest=?)",
                    "SCAN resolution_node_catalog",
                ),
                (
                    "jvm_alias_stage_owner_surface_by_identity",
                    "selected_resolution_stage_node_identity (host_ordinal=? AND identity_digest=?)",
                    "SCAN coordinate",
                ),
                (
                    "resolution_paths_by_key",
                    "SEARCH path USING PRIMARY KEY (blob_id=? AND path=?)",
                    "SCAN path",
                ),
                (
                    "resolution_paths_by_key",
                    "SEARCH site USING PRIMARY KEY (blob_id=? AND site=?) LEFT-JOIN",
                    "SCAN site",
                ),
                (
                    "stage_hydrate_paths",
                    "SEARCH path USING PRIMARY KEY (host_ordinal=? AND path=?)",
                    "SCAN path",
                ),
                (
                    "stage_hydrate_paths",
                    "selected_resolution_stage_semantics_node (node=? AND host_ordinal=? AND producer_id=?) LEFT-JOIN",
                    "SCAN site",
                ),
                (
                    "resolution_identity_recipes",
                    "SEARCH resolution_identities USING INTEGER PRIMARY KEY (rowid=?)",
                    "SCAN resolution_identities",
                ),
                // Port block 2 (lane CM): every arm of the two candidate-match
                // statements seeks its own index, and the JSON array of
                // requests is what drives it.
                (
                    "resolution_forward_candidate_match",
                    "SEARCH p USING INDEX resolution_paths_forward (blob_id=? AND start_node=?",
                    "SCAN p",
                ),
                (
                    "resolution_reverse_candidate_match",
                    "SEARCH p USING INDEX resolution_paths_reverse (blob_id=? AND end_node=?",
                    "SCAN p",
                ),
                (
                    "resolution_reverse_candidate_match",
                    "SEARCH p USING INDEX resolution_paths_reverse_root_prefix (blob_id=? AND end_fixed_key",
                    "SCAN p",
                ),
                (
                    "resolution_reverse_candidate_match",
                    "SEARCH p USING INDEX resolution_paths_root_terminal (blob_id=? AND root_terminal=?)",
                    "SCAN p",
                ),
                (
                    "resolution_root_terminal_paths",
                    "SEARCH resolution_paths USING COVERING INDEX resolution_paths_root_terminal \
                     (blob_id=? AND root_terminal=?)",
                    "SCAN resolution_paths",
                ),
                (
                    "resolution_sites_by_key",
                    "SEARCH resolution_sites USING PRIMARY KEY (blob_id=? AND site=?)",
                    "SCAN resolution_sites",
                ),
                (
                    "resolution_scope_owners_by_node",
                    "(blob_id=? AND scope_head_node_key=?)",
                    "SCAN main.resolution_member_scope_properties",
                ),
                (
                    "resolution_member_scope_owners_by_node",
                    "(blob_id=? AND scope_head_node_key=?)",
                    "SCAN main.resolution_member_scope_properties",
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().any(|row| row.contains(required)),
                    "{state} {name} must {required}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|row| row.contains(forbidden)),
                    "{state} {name} must not {forbidden}: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    /// The generated-item discharge seeks each binder kind by the end the
    /// reference's lookup already fixes.
    ///
    /// The statement used to discover every binder of the fragment by the two
    /// start-lead columns and then ask which scope it belonged to. No index
    /// leads with those columns, so every call fell back to a start-node range
    /// or a primary-key scan of the blob's paths. The caller runs the statement
    /// once per gap reason, so a module with many imports and many resolved
    /// references paid the import count once per reason. The shape below seeks
    /// the found targets through `resolution_paths_reverse` and the root-import
    /// binders through `resolution_paths_root_terminal`, reads the reference's
    /// own leads by `start_node`, and never reads a path outside those keys.
    /// The unrelated imports and declarations below are what the old shape
    /// visited and the new one must not.
    #[test]
    #[hardwon("#16663: a generated-item discharge scanned every import path per reason")]
    fn generated_item_binding_scope_seeks_the_binder_ends_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF;")
            .expect("fixture rows do not publish fragments");
        // One blob: the gap scope head (10) continues to its enclosing head (1),
        // the reference site (1000) carries lookup 777, and target 500 is
        // declared beside the generated item by a same-scope binder of 777.
        conn.execute_batch(
            "INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope,kind) VALUES
               (1,1,randomblob(32),0,0),(1,10,randomblob(32),7,0),
               (1,500,randomblob(32),NULL,1),(1,1000,randomblob(32),NULL,1);",
        )
        .expect("the gap chain's nodes");
        conn.execute_batch(
            "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body)
               VALUES(1,1,10,0,1,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'));
             INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_identity,end_lead_scoped,body)
               VALUES(1,2,1000,0,10,777,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'));
             INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_identity,start_lead_scoped,end_node,end_lead_scoped,body)
               VALUES(1,3,10,777,0,500,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'));
             INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_identity,start_lead_scoped,end_node,end_lead_identity,end_lead_scoped,root_terminal,body,end_fixed_key,end_open_tail)
               VALUES(1,4,10,777,0,-1,800,0,777,jsonb('[[],null,[],null,[0,0,0,-777],null,[],null,[[0,0,0]],[],[]]'),'[0,0,0,-777]',0);",
        )
        .expect("the gap chain, its reference and its same-scope binders");
        // Known fallback sinks are distinguishable from unknown or real
        // continuation edges even when all start at the same scope head.
        let macro_origin = crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
            crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnexpandedItemMacro,
            ),
        );
        conn.execute(
            "INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(1,9000,9,?1)",
            [macro_origin],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope,kind) VALUES
            (1,20,randomblob(32),NULL,1),(1,30,randomblob(32),NULL,1),
            (1,40,randomblob(32),NULL,0),(1,50,randomblob(32),NULL,1);
          INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body) VALUES
            (1,501001,10,0,20,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[[3,9000]]]')),
            (1,501002,10,0,30,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[[3,9001]]]')),
            (1,501003,10,0,40,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[[3,9000]]]')),
            (1,501004,10,0,50,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[[3,9000]]]')),
            (1,501005,50,0,1,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'));").unwrap();
        // Unrelated imports and declarations of the same fragment. They are
        // realistic in shape (a name-bearing start lead and a root-terminal or
        // declaration end) and numerous enough that a whole-blob read costs
        // thousands of rows per reason.
        let mut import = conn
            .prepare(
                "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_identity,start_lead_scoped,end_node,end_lead_identity,end_lead_scoped,root_terminal,body,end_fixed_key,end_open_tail)
                 VALUES(1,?1,10,?2,0,-1,?3,0,?2,jsonb('[[],null,[],null,[0,0,0,-1],null,[],null,[[0,0,0]],[],[]]'),?4,0)",
            )
            .expect("prepare unrelated imports");
        let mut declaration = conn
            .prepare(
                "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_identity,start_lead_scoped,end_node,end_lead_scoped,body)
                 VALUES(1,?1,10,?2,0,?3,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'))",
            )
            .expect("prepare unrelated declarations");
        for key in 0..1024_i64 {
            let identity = 100_000 + key;
            import
                .execute(rusqlite::params![
                    10 + key,
                    identity,
                    900_000 + key,
                    format!("[0,0,0,-{identity}]")
                ])
                .expect("unrelated import");
            declaration
                .execute(rusqlite::params![
                    100_000 + key,
                    200_000 + key,
                    300_000 + key
                ])
                .expect("unrelated declaration");
        }
        drop(import);
        drop(declaration);

        let query = pinned("resolution_generated_item_enclosing_binding");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            for required in [
                "SEARCH resolution_paths USING INDEX resolution_paths_forward (blob_id=? AND start_node=?)",
                "SEARCH path USING INDEX resolution_paths_reverse (blob_id=? AND end_node=?)",
                "SEARCH path USING INDEX resolution_paths_root_terminal (blob_id=? AND root_terminal=?)",
            ] {
                assert!(
                    plan.iter().any(|detail| detail.contains(required)),
                    "{state}: the binder ends must be sought, not scanned: missing {required}: {plan:#?}"
                );
            }
            let ancestry = explain_pin(&conn, &pinned("resolution_generated_item_ancestry"));
            let qualified = explain_pin(
                &conn,
                &pinned("resolution_generated_item_qualified_segment"),
            );
            for required in [
                "SEARCH site USING PRIMARY KEY",
                "resolution_root_route_segments_reference",
            ] {
                assert!(
                    qualified.iter().any(|detail| detail.contains(required)),
                    "{state}: qualified segment lookup must use {required}: {qualified:#?}"
                );
            }
            assert!(
                ancestry
                    .iter()
                    .any(|detail| detail.contains("resolution_paths_forward")),
                "{state}: the ancestry must use the forward index: {ancestry:#?}"
            );
            let ancestry_query = pinned("resolution_generated_item_ancestry");
            let mut statement = conn.prepare(&ancestry_query.sql).unwrap();
            let rows = statement
                .query_map(
                    rusqlite::params_from_iter(ancestry_query.params.iter()),
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, Option<i64>>(2)?,
                            row.get::<_, bool>(5)?,
                        ))
                    },
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            for (destination, expected) in [(20, true), (30, false), (40, false), (50, false)] {
                assert!(
                    rows.contains(&(10, Some(destination), expected)),
                    "{state}: fallback classification for {destination}: {rows:?}"
                );
            }
            for detail in &plan {
                assert!(
                    !detail.contains("start_node>?"),
                    "{state}: a start-node range reads the whole fragment: {detail:?}, {plan:#?}"
                );
                assert!(
                    !detail.starts_with("SCAN path")
                        && !detail.contains("SCAN resolution_paths")
                        && !detail.contains("SEARCH resolution_paths USING PRIMARY KEY"),
                    "{state}: the binder read must not scan the paths table: {detail:?}, {plan:#?}"
                );
                assert!(
                    !detail.contains("AUTOMATIC"),
                    "{state}: no automatic index: {detail:?}, {plan:#?}"
                );
            }
            let answer = conn
                .query_row(
                    &query.sql,
                    rusqlite::params_from_iter(query.params.iter()),
                    |row| row.get::<_, i64>(0),
                )
                .expect("the discharge decision executes");
            assert_eq!(answer, 0, "{state}: the candidate is a declaration");
        }
    }

    #[cfg(test)]
    /// The scoped endpoint-header read is driven by its mount scope.
    ///
    /// The point of binding the scope into the statement is that SQLite reads
    /// one primary-key row and one index range per scoped mount instead of
    /// scanning the direction's header rows and discarding all but the
    /// caller's crate in Rust. That is a property of the plan, not of the
    /// text, and it has to hold with and without `sqlite_stat1`: the whole
    /// reason plans are pinned here is that the same statement can be planned
    /// two ways.
    ///
    /// Two scopes drive it now. `root` is the root read's own mount array and
    /// `scope` is `temp.selected_resolution_scope_mounts`, the mounts the
    /// request may bind into at all, so the plan reads one primary-key row of
    /// each per array entry before it touches a header row. A mount the crate
    /// closure excludes drops out at the second seek and is never turned into
    /// an interior.
    #[test]
    #[hardwon("c3c6da88f35d: point requests read endpoint headers outside their selected mounts")]
    fn the_scoped_endpoint_header_read_is_driven_by_its_mount_scope() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(
                &conn,
                &pinned("selected_scoped_path_endpoint_header_mounts"),
            );
            for required in [
                "SCAN root VIRTUAL TABLE",
                "SEARCH scope USING PRIMARY KEY (mount_ordinal=?)",
                "SEARCH m USING PRIMARY KEY (mount_ordinal=?)",
                "INDEX resolution_path_endpoint_headers_keyed (blob_id=? AND direction=?)",
                "INDEX resolution_path_endpoint_headers_unkeyed (blob_id=? AND direction=?)",
            ] {
                assert!(
                    plan.iter().any(|row| row.contains(required)),
                    "{state} scoped endpoint header read must {required}: {plan:?}"
                );
            }
            for forbidden in ["SCAN h", "SCAN m", "SCAN scope"] {
                assert!(
                    !plan.iter().any(|row| row.contains(forbidden)),
                    "{state} scoped endpoint header read must not {forbidden}: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    /// The whole-selection endpoint-header read seeks the header shape its
    /// probe can match, so headers of other shapes cost it nothing.
    ///
    /// Its zero-fixed-symbol arm used to carry the wildcard in the same OR,
    /// which left `direction` as the only term the search index could seek:
    /// every execution walked the direction's whole header range, 3,461 times
    /// over twenty tract call sites for 527 ms. The noise here is headers of
    /// shapes no non-wildcard probe admits, in unmounted blobs, as most of
    /// tract's reverse headers are; each probe's VM work must not grow with
    /// them. The wildcard probe admits every header of its direction, so only
    /// its answer is checked.
    #[test]
    #[hardwon("75590eea5877: non-wildcard endpoint probes scanned headers of unrelated shapes")]
    fn the_unscoped_endpoint_header_read_seeks_its_probe_shape() {
        use rusqlite::StatementStatus;
        let sql = super::super::resolution_lexical::PATH_ENDPOINT_HEADER_MOUNTS_SQL;
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            // This is a populated access-plan fixture, not a publication fixture.
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .unwrap();
            prepare_pin_context(&conn);
            conn.execute_batch(
                "INSERT INTO temp.selected_resolution_mounts(mount_ordinal, blob_id)
                   VALUES (0, 1), (1, 2), (2, 3);
                 INSERT INTO temp.selected_resolution_scope_mounts(mount_ordinal)
                   VALUES (0), (1), (2);
                 INSERT INTO resolution_path_endpoint_headers(
                   blob_id, direction, identity_id, symbol_fixed_count, open_tail)
                   VALUES (1, 'forward', 7, 2, 1),
                          (2, 'reverse', NULL, 0, 1),
                          (3, 'reverse', NULL, 4, 0);",
            )
            .unwrap();
            let mut baseline = HashMap::new();
            for noise in [0_i64, 1024, 8192] {
                conn.execute(
                    "DELETE FROM resolution_path_endpoint_headers WHERE blob_id >= 1000",
                    [],
                )
                .unwrap();
                for key in 0..noise {
                    conn.execute(
                        "INSERT INTO resolution_path_endpoint_headers(
                           blob_id, direction, identity_id, symbol_fixed_count, open_tail)
                           VALUES (?1, 'forward', ?2, 2, 1), (?1, 'reverse', NULL, ?3, ?4)",
                        rusqlite::params![1000 + key, 100_000 + key, 3 + key % 5, key % 2],
                    )
                    .unwrap();
                }
                state.install(&conn);
                // (direction, first symbol, fixed symbols, open tail), answer, wildcard.
                type Probe = (&'static str, Option<i64>, i64, i64);
                let probes: [(Probe, &[i64], bool); 6] = [
                    (("forward", Some(7), 2, 0), &[0], false),
                    (("forward", Some(7), 1, 1), &[0], false),
                    (("forward", Some(99), 2, 0), &[], false),
                    (("reverse", None, 4, 0), &[1], false),
                    (("reverse", None, 0, 0), &[1], false),
                    (("forward", None, 0, 1), &[0], true),
                ];
                for (probe, expected, wildcard) in probes {
                    let bindings = rusqlite::params![probe.0, probe.1, probe.2, probe.3];
                    let plan = conn
                        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                        .unwrap()
                        .query_map(bindings, |row| row.get::<_, String>(3))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    let mut statement = conn.prepare(sql).unwrap();
                    let mut actual = statement
                        .query_map(bindings, |row| row.get::<_, i64>(0))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    actual.sort_unstable();
                    assert_eq!(actual, expected, "{state} probe={probe:?} noise={noise}");
                    if !wildcard {
                        let steps = statement.get_status(StatementStatus::VmStep);
                        let first = *baseline.entry(probe).or_insert(steps);
                        assert!(
                            steps <= first + first / 4 + 128,
                            "headers of other shapes changed the work of {probe:?}: {state} \
                             noise={noise} first={first} steps={steps} plan={plan:?}"
                        );
                    }
                    // The keyed arm may plan as one range or as a multi-index OR
                    // over its three fixed-count terms; both seek the identity.
                    for required in [
                        "resolution_path_endpoint_headers_search (direction=? AND identity_id=?",
                        "resolution_path_endpoint_headers_search (direction=? AND identity_id=? AND symbol_fixed_count=?)",
                    ] {
                        assert!(
                            plan.iter().any(|row| row.contains(required)),
                            "{state} unscoped endpoint header read must seek {required}: {plan:?}"
                        );
                    }
                    let direction_only = plan
                        .iter()
                        .filter(|row| {
                            row.contains("resolution_path_endpoint_headers_search (direction=?)")
                        })
                        .count();
                    assert!(
                        direction_only <= 1,
                        "{state} only the wildcard arm may read a whole direction: {plan:?}"
                    );
                    for forbidden in ["SCAN h", "SCAN m", "SCAN scope"] {
                        assert!(
                            !plan.iter().any(|row| row.contains(forbidden)),
                            "{state} unscoped endpoint header read must not {forbidden}: {plan:?}"
                        );
                    }
                }
            }
        }
    }

    #[cfg(test)]
    /// Both candidate gap-header reads are driven by the request's mount
    /// scope, and the unconditional one is covered by its index.
    ///
    /// The unconditional read used to bind `(direction, coverage_scope)` only,
    /// which made the header relation the outer loop: one execution walked
    /// every gap header the workspace held for that direction (122,728 rows on
    /// tract), seeked the table for a column it then discarded, and sorted the
    /// result in a temp b-tree. Both reads now drive from
    /// `temp.selected_resolution_scope_mounts` into `resolution_gaps` through
    /// a narrow partial index that leads on `covers`, so each is one covering
    /// seek per in-scope mount and a direction the workspace has no row of
    /// costs one trivial probe per mount rather than a descent through that
    /// blob's other gaps. That is a property of the plan, not of the text, and
    /// it has to hold with and without `sqlite_stat1`.
    /// A shared typed request reaches each member mount through its blob.
    /// The unique path index binds only the language here, and a plan through
    /// it walks every mount for every membership row (#3761).
    #[test]
    #[hardwon("#3761: shared typed lookups scanned every mount through the path index")]
    fn the_shared_typed_membership_reaches_mounts_by_blob() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("selected_typed_shared_membership"));
            assert!(
                plan.iter().any(|row| row.contains(
                    "SEARCH m USING INDEX selected_resolution_mounts_blob_ordinal (blob_id=?)"
                )),
                "{state} must reach the mount by its blob: {plan:?}"
            );
            assert!(
                !plan.iter().any(|row| row.contains("SCAN m")),
                "{state} must not scan the mounts: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("4f3061857f8c: fragment gap reads scanned unrelated headers outside the mount scope")]
    fn the_candidate_gap_header_reads_are_driven_by_their_mount_scope() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            for (name, header_search) in [
                (
                    "selected_unconditional_candidate_gap_reasons",
                    "SEARCH h USING COVERING INDEX resolution_gaps_fragment_wide (covers=? AND blob_id=?)",
                ),
                (
                    "selected_boundary_candidate_gap_branches",
                    "SEARCH h USING COVERING INDEX resolution_gaps_root_branches (covers=? AND blob_id=? AND lookup=?)",
                ),
                (
                    "selected_boundary_candidate_gap_branches_all",
                    "SEARCH h USING COVERING INDEX resolution_gaps_root_branches (covers=? AND blob_id=?)",
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                for required in [
                    "SCAN scope",
                    "SEARCH m USING PRIMARY KEY (mount_ordinal=?)",
                    header_search,
                ] {
                    assert!(
                        plan.iter().any(|row| row.contains(required)),
                        "{state} {name} must {required}: {plan:?}"
                    );
                }
                for forbidden in ["SCAN h", "SCAN m", "TEMP B-TREE"] {
                    assert!(
                        !plan.iter().any(|row| row.contains(forbidden)),
                        "{state} {name} must not {forbidden}: {plan:?}"
                    );
                }
            }
            // A scoped visit reads only its named mounts: the mount list
            // drives, the request-scope table is seeked, never scanned.
            for (name, header_search) in [
                (
                    "selected_unconditional_candidate_gap_reasons_in_mounts",
                    "SEARCH h USING COVERING INDEX resolution_gaps_fragment_wide (covers=? AND blob_id=?)",
                ),
                (
                    "selected_boundary_candidate_gap_branches_in_mounts",
                    "SEARCH h USING COVERING INDEX resolution_gaps_root_branches (covers=? AND blob_id=? AND lookup=?)",
                ),
                (
                    "selected_boundary_candidate_gap_branches_all_in_mounts",
                    "SEARCH h USING COVERING INDEX resolution_gaps_root_branches (covers=? AND blob_id=?)",
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                for required in [
                    "SEARCH scope USING PRIMARY KEY (mount_ordinal=?)",
                    "SEARCH m USING PRIMARY KEY (mount_ordinal=?)",
                    header_search,
                ] {
                    assert!(
                        plan.iter().any(|row| row.contains(required)),
                        "{state} {name} must {required}: {plan:?}"
                    );
                }
                if name == "selected_unconditional_candidate_gap_reasons_in_mounts" {
                    assert!(plan.iter().any(|row| row.contains(
                        "SEARCH absent USING COVERING INDEX resolution_gaps_fragment_wide (covers=?)"
                    )), "{state} {name} must seek the direction-wide emptiness proof: {plan:?}");
                }
                for forbidden in [
                    "SCAN scope",
                    "SCAN h",
                    "SCAN m",
                    "SCAN absent",
                    "TEMP B-TREE",
                ] {
                    assert!(
                        !plan.iter().any(|row| row.contains(forbidden)),
                        "{state} {name} must not {forbidden}: {plan:?}"
                    );
                }
            }
            // The per-endpoint branch read is keyed, not scoped: its caller
            // holds the blob and the endpoint nodes, so it seeks the primary
            // key for each node of one JSON array and never scans the table.
            let name = "selected_endpoint_candidate_gap_branches";
            let plan = explain_pin(&conn, &pinned(name));
            assert!(
                plan.iter().any(|row| row
                    .contains("SEARCH h USING PRIMARY KEY (blob_id=? AND covers=? AND subject=?)")),
                "{state} {name} must seek its endpoint keys: {plan:?}"
            );
            assert!(
                plan.iter().any(|row| row.contains(
                    "SEARCH h USING PRIMARY KEY (blob_id=? AND covers=? AND subject=? AND lookup=?)"
                )),
                "{state} {name} must seek exact lookup keys: {plan:?}"
            );
            for forbidden in ["SCAN h", "TEMP B-TREE"] {
                assert!(
                    !plan.iter().any(|row| row.contains(forbidden)),
                    "{state} {name} must not {forbidden}: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "ed9135b9cc0a: definition hydration scanned blob-wide units instead of requested keys"
    )]
    fn selected_definition_units_seek_the_complete_requested_keys() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("selected_definition_units"));
            for seek in [
                "SEARCH crosswalk USING PRIMARY KEY (blob_id=? AND definition_semantic_key=?)",
                "SEARCH units USING PRIMARY KEY (blob_id=? AND unit_key=?)",
            ] {
                assert!(
                    plan.iter().any(|row| row.contains(seek)),
                    "{state}: {seek}: {plan:?}"
                );
            }
            assert!(
                plan.first().is_some_and(|row| row.contains("SCAN request")),
                "{state}: requested coordinates drive hydration: {plan:?}"
            );
        }
    }

    #[test]
    #[hardwon("#19175: catalog-first JVM package lookups fanned out across unrelated files")]
    fn jvm_package_first_preserves_ordered_rows() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        prepare_pin_context(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF;
            INSERT INTO resolution_semantic_catalog(blob_id,local_key,shared_identity) VALUES
                (1,1,10),(1,2,20),(2,1,10),(3,1,10),(4,1,10),(5,1,10),(6,1,10);
            INSERT INTO resolution_package_members(blob_id,token_key,definition_key,domain_key,source_site,root_scope_key,namespace,lookup_key) VALUES
                (1,1,1,1,0,0,'type',1),(1,2,2,1,0,0,'type',1),(1,3,3,1,0,0,'type',2),
                (2,1,1,1,0,0,'type',1),(3,1,1,1,0,0,'type',1),(4,1,1,1,0,0,'type',1),
                (5,1,1,1,0,0,'type',1),(6,1,1,1,0,0,'type',1);
            INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,file_version_id,storage_language,semantic_language) VALUES
                (1,1,101,'java','java'),(2,2,102,'kotlin','kotlin'),(3,3,103,'java','java'),
                (4,4,NULL,'kotlin','kotlin'),(6,6,106,'java','java');
            INSERT INTO selected_resolution_scope_mounts VALUES (1),(2),(4),(6);
            INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
                SELECT n,printf('%064d',0),'java',0,printf('src/%d.java',n),printf('%040d',n),printf('%064d',0),1
                FROM (SELECT 101 AS n UNION ALL SELECT 102 UNION ALL SELECT 103 UNION ALL SELECT 105 UNION ALL SELECT 106);
            INSERT INTO workspace_file_package_rows(file_version_id,package_name) VALUES
                (101,'dep'),(102,'dep'),(103,'dep'),(105,'dep'),(106,'other');
            INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete)
                VALUES (4,'kotlin',0,'dep',0,0,0,0,0,0,0,0,1);").unwrap();
        let old = r#"SELECT mounted.mount_ordinal, mounted.file_version_id
            FROM json_each(?2) AS requested
            CROSS JOIN main.resolution_semantic_catalog AS lookup ON lookup.shared_identity=requested.value
            CROSS JOIN main.resolution_package_members AS member INDEXED BY resolution_package_members_lookup
              ON member.blob_id=lookup.blob_id AND member.lookup_key=lookup.local_key
            CROSS JOIN temp.selected_resolution_mounts AS mounted INDEXED BY selected_resolution_mounts_blob_ordinal
              ON mounted.blob_id=member.blob_id
            CROSS JOIN temp.selected_resolution_scope_mounts AS scope ON scope.mount_ordinal=mounted.mount_ordinal
            WHERE mounted.semantic_language IN (?3,?4,?5)
              AND (EXISTS (SELECT 1 FROM main.workspace_file_package_rows AS package
                    WHERE package.file_version_id=mounted.file_version_id AND package.package_name=?1)
                OR (mounted.file_version_id IS NULL AND EXISTS (SELECT 1 FROM main.blob_meta AS meta
                    WHERE meta.blob_id=mounted.blob_id AND meta.content_package=?1 AND meta.is_complete=1)))"#;
        let new =
            super::super::resolution_operation::jvm_context::jvm_named_package_member_targets_sql();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (package, names, langs) in [
                (
                    "dep",
                    "[20,10,10]",
                    [Some("java"), Some("kotlin"), Some("scala")],
                ),
                ("dep", "[10]", [Some("java"), None, None]),
                ("empty", "[10]", [Some("java"), Some("kotlin"), None]),
                ("other", "[10]", [Some("java"), None, None]),
            ] {
                let read = |sql: &str| {
                    conn.prepare(sql)
                        .unwrap()
                        .query_map(
                            rusqlite::params![package, names, langs[0], langs[1], langs[2]],
                            |row| Ok((row.get::<_, u32>(0)?, row.get::<_, Option<i64>>(1)?)),
                        )
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap()
                };
                let normalize = |mut rows: Vec<(u32, Option<i64>)>| {
                    rows.sort_unstable_by_key(|&(ordinal, version)| {
                        (version.is_none(), version, ordinal)
                    });
                    rows.dedup();
                    rows
                };
                let expected = normalize(read(old));
                assert_eq!(
                    normalize(read(&new)),
                    expected,
                    "{state}: {package} {names}"
                );
                let presence = super::super::resolution_operation::jvm_context::jvm_named_package_member_presence_sql();
                assert_eq!(
                    !read(&presence).is_empty(),
                    !expected.is_empty(),
                    "{state}: presence {package} {names}"
                );
                if package == "dep" && names == "[20,10,10]" {
                    assert_eq!(expected, vec![(1, Some(101)), (2, Some(102)), (4, None)]);
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#6291: JVM package selection enumerated unrelated hosts instead of seeking requested names"
    )]
    fn jvm_package_member_hosts_seek_shared_names_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        prepare_pin_context(&conn);
        // This fixture exercises planner cardinalities without publishing facts.
        conn.execute_batch("PRAGMA foreign_keys=OFF;
            WITH RECURSIVE blobs(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM blobs WHERE n<64),
            names(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM names WHERE n<64)
            INSERT INTO resolution_semantic_catalog(blob_id,local_key,shared_identity)
            SELECT blobs.n,names.n,names.n FROM blobs CROSS JOIN names;
            WITH RECURSIVE blobs(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM blobs WHERE n<64),
            names(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM names WHERE n<64)
            INSERT INTO resolution_semantic_catalog(blob_id,local_key,identity_digest)
            SELECT blobs.n,names.n+1000,CAST(printf('%032d', names.n) AS BLOB) FROM blobs CROSS JOIN names;
            INSERT INTO resolution_package_members(blob_id,token_key,definition_key,domain_key,source_site,root_scope_key,namespace,lookup_key)
            SELECT DISTINCT blob_id,1,1,1,0,0,'type',1 FROM resolution_semantic_catalog;
            INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,file_version_id,storage_language,semantic_language)
            SELECT DISTINCT blob_id,blob_id,NULL,'java','java' FROM resolution_semantic_catalog;
            INSERT INTO selected_resolution_scope_mounts SELECT mount_ordinal FROM selected_resolution_mounts;
            INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete)
            SELECT blob_id,'java',0,'dep',0,0,0,0,0,0,0,0,1 FROM selected_resolution_mounts;").unwrap();
        conn.execute_batch("INSERT INTO resolution_supertypes(blob_id,definition,kind,reference,frontier,parent_ordinal)
            SELECT blob_id,1,0,1,0,0 FROM selected_resolution_mounts;
            UPDATE resolution_semantic_catalog SET import_route_kind='type_on_demand',import_source_site=1,import_start_byte=0,import_end_byte=1 WHERE local_key=1001;
            INSERT INTO resolution_import_selectors(blob_id,site,kind) SELECT blob_id,1,'star' FROM selected_resolution_mounts;
            INSERT INTO selected_resolution_stage_producers(producer_id,host_ordinal,bridge_identity,content_digest)
            SELECT blob_id,blob_id,CAST(printf('%032d',blob_id) AS BLOB),CAST(printf('%032d',blob_id) AS BLOB) FROM selected_resolution_mounts;
            INSERT INTO selected_resolution_stage_semantic_coordinates(host_ordinal,producer_id,dense_key,runtime_key,identity_digest)
            SELECT blob_id,blob_id,0,blob_id*4294967296+1001,CAST(printf('%032d',blob_id) AS BLOB) FROM selected_resolution_mounts;").unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let query = pinned_queries()
                .into_iter()
                .find(|q| q.name == "scala_package_member_owners")
                .unwrap();
            let plan = explain_pin(&conn, &query);
            for (alias, keys) in [
                ("manifest", "blob_id=?"),
                ("member", "blob_id=?"),
                ("bridge", "blob_id=? AND source_site=?"),
                ("decl", "blob_id=? AND declaration_id=?"),
                ("prefix", "blob_id=? AND declaration_id=?"),
            ] {
                let seek = format!("SEARCH {alias} USING PRIMARY KEY ({keys})");
                assert!(
                    plan.iter().any(|step| step.contains(&seek)),
                    "{state}: {plan:?}"
                );
            }
            assert!(
                plan.iter().all(|step| !step.contains("TEMP B-TREE")
                    && !step.contains("SCAN ")
                    && !step.contains("AUTOMATIC")),
                "{state}: {plan:?}"
            );
            for query in pinned_queries()
                .into_iter()
                .filter(|query| query.name.starts_with("jvm_named_package_member_presence_"))
            {
                let plan = explain_pin(&conn, &query);
                assert!(
                    plan.iter().all(|step| !step.contains("TEMP B-TREE")),
                    "{state} {}: {plan:?}",
                    query.name
                );
                assert_eq!(
                    plan.iter()
                        .filter(|step| step.contains("SEARCH mounted USING")
                            && step.contains("file_version_id=?"))
                        .count(),
                    2,
                    "{state} {}: {plan:?}",
                    query.name
                );
            }
            for query in pinned_queries()
                .into_iter()
                .filter(|query| query.name.starts_with("jvm_named_package_member_targets_"))
            {
                let plan = explain_pin(&conn, &query);
                assert!(
                    plan.iter().all(|step| !step.contains("TEMP B-TREE")),
                    "{state} {}: targets query sorts: {plan:?}",
                    query.name
                );
                assert_eq!(
                    plan.iter()
                        .filter(|step| step.contains("SEARCH mounted USING")
                            && step.contains("file_version_id=?"))
                        .count(),
                    2,
                    "{state} {}: {plan:?}",
                    query.name
                );
                for seek in [
                    "SEARCH owner USING PRIMARY KEY (blob_id=?)",
                    "idx_workspace_file_package_rows_name (package_name=?)",
                    "file_version_id=?)",
                    "resolution_package_members_lookup (blob_id=? AND lookup_key=?)",
                    "blob_id=? AND shared_identity=?)",
                ] {
                    assert!(
                        plan.iter().any(|step| step.contains(seek)),
                        "{state} {}: {seek}: {plan:?}",
                        query.name
                    );
                }
                for forbidden in ["SCAN lookup", "SCAN member", "AUTOMATIC"] {
                    assert!(
                        plan.iter().all(|step| !step.contains(forbidden)),
                        "{state} {}: {forbidden}: {plan:?}",
                        query.name
                    );
                }
                let count = conn
                    .prepare(&query.sql)
                    .unwrap()
                    .query_map(rusqlite::params_from_iter(query.params.iter()), |_| Ok(()))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
                    .len();
                assert_eq!(
                    count,
                    if query.name.contains("java_peers") {
                        0
                    } else {
                        64
                    }
                );
            }
            for name in [
                "jvm_preparation_supertype_membership",
                "import_token_metadata",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                let required = if name == "jvm_preparation_supertype_membership" {
                    vec!["resolution_supertypes_reference (blob_id=? AND reference=?)"]
                } else {
                    vec![
                        "SEARCH catalog USING PRIMARY KEY (blob_id=? AND local_key=?)",
                        "SEARCH selector USING PRIMARY KEY (blob_id=? AND site=?)",
                        "selected_resolution_stage_semantic_runtime (runtime_key=? AND shared_id=? AND host_ordinal=?)",
                    ]
                };
                for seek in required {
                    assert!(
                        plan.iter().any(|step| step.contains(seek)),
                        "{state} {name}: {seek}: {plan:?}"
                    );
                }
                for forbidden in [
                    "SCAN catalog",
                    "SCAN selector",
                    "SCAN staged",
                    "SCAN resolution_supertypes",
                    "AUTOMATIC",
                    "TEMP B-TREE",
                ] {
                    assert!(
                        plan.iter().all(|step| !step.contains(forbidden)),
                        "{state} {name}: {forbidden}: {plan:?}"
                    );
                }
            }
            // #22150: every persisted JVM host arm checks the owner metadata
            // with one primary-key seek per mount, never a metadata scan.
            let mut owner_checked = Vec::new();
            for query in pinned_queries()
                .into_iter()
                .filter(|query| query.sql.contains("main.blob_meta AS owner"))
            {
                let plan = explain_pin(&conn, &query);
                assert!(
                    plan.iter()
                        .any(|step| step.contains("SEARCH owner USING PRIMARY KEY (blob_id=?)")),
                    "{state} {}: {plan:?}",
                    query.name
                );
                assert!(
                    plan.iter().all(|step| !step.contains("SCAN owner")),
                    "{state} {}: {plan:?}",
                    query.name
                );
                owner_checked.push(query.name);
            }
            for arm in [
                "jvm_import_target_mounts",
                "jvm_eligible_import_targets_",
                "jvm_package_member_uncertainty_",
                "jvm_named_package_member_targets_",
                "jvm_native_import_target_mounts",
            ] {
                assert!(
                    owner_checked.iter().any(|name| name.starts_with(arm)),
                    "{state}: {arm} lacks an owner seek pin: {owner_checked:?}"
                );
            }
            // #6291: eligible alias hosts retain indexed package membership and
            // transient metadata access before full mount records are decoded.
            for query in pinned_queries()
                .into_iter()
                .filter(|query| query.name.starts_with("jvm_eligible_import_targets_"))
            {
                let plan = explain_pin(&conn, &query);
                for seek in [
                    "idx_workspace_file_package_rows_name (package_name=?)",
                    "SEARCH meta USING PRIMARY KEY (blob_id=?)",
                ] {
                    assert!(
                        plan.iter().any(|step| step.contains(seek)),
                        "{state} {}: {seek}: {plan:?}",
                        query.name
                    );
                }
                for forbidden in ["SCAN package", "SCAN meta", "AUTOMATIC", "TEMP B-TREE"] {
                    assert!(
                        plan.iter().all(|step| !step.contains(forbidden)),
                        "{state} {}: {forbidden}: {plan:?}",
                        query.name
                    );
                }
                let rows = conn
                    .prepare(&query.sql)
                    .unwrap()
                    .query_map(rusqlite::params_from_iter(query.params.iter()), |_| Ok(()))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(
                    rows.len(),
                    if query.name.ends_with("java_peers") {
                        0
                    } else {
                        64
                    },
                    "{state} {}",
                    query.name
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#5658: macro admission and matching decoded every invocation's tokens")]
    fn selected_macro_input_reads_seek_blob_and_invocation_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF;
            WITH RECURSIVE blobs(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM blobs WHERE n<64),
            invocations(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM invocations WHERE n<8)
            INSERT INTO source_rust_macro_inputs(blob_id,invocation_occurrence_id,start_byte,source,invocation_start_byte)
            SELECT blobs.n,invocations.n,invocations.n*8,'(x)',invocations.n*8-1 FROM blobs CROSS JOIN invocations;
            WITH ordinals(n) AS (VALUES(0),(1))
            INSERT INTO source_rust_macro_input_tokens(blob_id,invocation_occurrence_id,ordinal,source_occurrence_id,parent_ordinal,syntax_kind,start_byte,end_byte)
            SELECT blob_id,invocation_occurrence_id,n,n,CASE n WHEN 0 THEN NULL ELSE 0 END,'token_tree',start_byte,start_byte+3
            FROM source_rust_macro_inputs CROSS JOIN ordinals;").unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let hazards = explain_pin(&conn, &pinned("rust_macro_textual_hazards"));
            assert!(
                hazards
                    .iter()
                    .any(|row| row.contains("SEARCH earlier") && row.contains("blob_id=?")),
                "{state}: blob-keyed expansions: {hazards:?}"
            );
            assert_eq!(
                hazards
                    .iter()
                    .filter(|row| row.contains("SEARCH boundary") && row.contains("blob_id=?"))
                    .count(),
                1,
                "{state}: one blob-keyed boundary read: {hazards:?}"
            );
            for forbidden in [
                "SCAN earlier",
                "SCAN context",
                "SCAN import",
                "SCAN boundary",
                "AUTOMATIC",
            ] {
                assert!(
                    hazards.iter().all(|row| !row.contains(forbidden)),
                    "{state}: {forbidden}: {hazards:?}"
                );
            }
            for name in [
                "rust_macro_input_exists",
                "rust_macro_invocation_input",
                "rust_macro_invocation_tokens",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter()
                        .any(|row| row.contains("SEARCH source_rust_macro_")),
                    "{state} {name}: {plan:?}"
                );
                for forbidden in ["SCAN source_rust_macro_", "TEMP B-TREE", "AUTOMATIC"] {
                    assert!(
                        plan.iter().all(|row| !row.contains(forbidden)),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name == "rust_macro_invocation_tokens" {
                    assert!(
                        plan.iter().any(|row| row.contains(
                            "USING PRIMARY KEY (blob_id=? AND invocation_occurrence_id=?)"
                        )),
                        "{state} {name}: {plan:?}"
                    );
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#4501: macro occurrence line reads repeated a JSONB arena lookup per input")]
    fn selected_macro_occurrence_lines_seek_one_arena_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
        // ANALYZE correctly prefers scanning a one-row rowid table. Include
        // unrelated blobs so both planner states exercise the selected seek.
        conn.execute(
            "INSERT INTO source_occurrence_arenas(blob_id, spans)
             VALUES(1,jsonb('[[0,1,1,1,0]]')), (2,jsonb('[]')), (3,jsonb('[]'))",
            [],
        )
        .unwrap();

        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("selected_macro_occurrence_lines"));
            assert!(
                plan.iter()
                    .any(|row| row.contains("SEARCH arena USING INTEGER PRIMARY KEY (rowid=?)")),
                "{state}: the arena lookup must use its blob primary key: {plan:?}"
            );
            assert!(
                plan.iter()
                    .any(|row| row.contains("SCAN entry VIRTUAL TABLE")),
                "{state}: the selected arena is traversed once with json_each: {plan:?}"
            );
            assert!(
                plan.iter().all(|row| !row.contains("SCAN arena")),
                "{state}: the arena table must not be scanned: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn type_productions_preserve_length_tokens_and_use_output_seeks() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF;
            WITH RECURSIVE slots(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM slots WHERE n<256)
            INSERT INTO resolution_type_productions(blob_id,output_slot,element_slot,constructor,length_token)
            SELECT 1,n,n+256,3,NULL FROM slots;").unwrap();
        conn.execute(
            "INSERT INTO resolution_type_productions VALUES(1,1000,1001,4,'0x04')",
            [],
        )
        .unwrap();
        assert_eq!(conn.query_row("SELECT length_token FROM resolution_type_productions WHERE blob_id=1 AND output_slot=1000", [], |row| row.get::<_, String>(0)).unwrap(), "0x04");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("type_productions_by_output"));
            assert!(plan.iter().any(|row| row.contains("SEARCH resolution_type_productions USING PRIMARY KEY (blob_id=? AND output_slot=?)")), "{state}: {plan:?}");
            assert!(
                plan.iter()
                    .all(|row| !row.contains("SCAN resolution_type_productions")
                        && !row.contains("AUTOMATIC")
                        && !row.contains("TEMP B-TREE")),
                "{state}: {plan:?}"
            );
        }
    }

    #[test]
    #[hardwon("#13317: cold frontier probes decoded the full footprint relation")]
    fn durable_frontier_footprints_seek_requested_reader_family() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_frontier_conflicting_footprint"));
            // One seek per way a footprint can meet a changed bucket, down to
            // the exact name.
            for probe in [
                "(reader_set_id=? AND family=? AND module_any=?)",
                "(reader_set_id=? AND family=? AND module_any=? AND module_path=?)",
                "(reader_set_id=? AND family=? AND module_any=? AND module_path=? AND name_any=?)",
                "(reader_set_id=? AND family=? AND module_any=? AND module_path=? AND name_any=? AND name=?)",
            ] {
                assert!(
                    plan.iter()
                        .any(|row| row == &format!("SEARCH x USING PRIMARY KEY {probe}")),
                    "{state}: {probe}: {plan:?}"
                );
            }
            assert!(
                plan.iter().all(|row| !row.starts_with("SCAN x")
                    && !row.contains("AUTOMATIC")
                    && !row.contains("TEMP B-TREE")),
                "{state}: {plan:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#15546: family-first footprint verification must stream in key order without a sort"
    )]
    fn rust_frontier_changed_footprints_stream_in_primary_key_order() {
        let check = |conn: &Connection| {
            let plan = explain_pin(conn, &pinned("rust_frontier_changed_footprints"));
            for seek in [
                "SEARCH s USING INTEGER PRIMARY KEY (rowid=?)",
                "SEARCH f USING PRIMARY KEY (reader_set_id=?) LEFT-JOIN",
            ] {
                assert!(plan.iter().any(|row| row == seek), "{seek}: {plan:?}");
            }
            assert!(
                plan.iter().all(|row| !row.starts_with("SCAN s")
                    && !row.starts_with("SCAN f")
                    && !row.contains("TEMP B-TREE")
                    && !row.contains("AUTOMATIC")),
                "{plan:?}"
            );
        };
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            state.install(&conn);
            check(&conn);
        }
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        conn.execute_batch(
            "BEGIN;
             INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'fixture',zeroblob(32),1,zeroblob(32),'complete');
             INSERT INTO rust_content_frontiers(
                 frontier_id,workspace_id,generation,consumer_unit,summary_id,attested,
                 raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,
                 provider_count,reader_count,key_count,footprint_count
             ) VALUES(1,lower(hex(zeroblob(32))),0,zeroblob(32),1,1,
                      zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),500,500,500,500);
             WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM ids WHERE id<500)
             INSERT INTO rust_frontier_providers(
                 provider_id,frontier_id,provider_unit,captured_publication_digest,availability,read_kind
             ) SELECT id,1,CAST(printf('%032d',id) AS BLOB),zeroblob(32),'present','closure_bindings' FROM ids;
             INSERT INTO rust_frontier_reader_sets(
                 reader_set_id,key_set_digest,key_count,footprint_complete,footprint_digest,keys
             ) SELECT provider_id,CAST(printf('%032d',provider_id) AS BLOB),1,1,zeroblob(32),
                    jsonb_array(jsonb_array('module',lower(hex(provider_unit)),'crate'))
               FROM rust_frontier_providers;
             INSERT INTO rust_frontier_readers_v2(
                 reader_id,provider_id,reader,reader_set_id,expected_digest
             ) SELECT provider_id,provider_id,'rust_crate_containers_all',provider_id,zeroblob(32)
               FROM rust_frontier_providers;
             INSERT INTO rust_frontier_footprints_v3
             SELECT reader_set_id,'containers',0,'crate',1,'' FROM rust_frontier_reader_sets;
             COMMIT;
             ANALYZE;",
        ).unwrap();
        check(&conn);
    }

    #[test]
    #[hardwon("#15546: exact durable footprint validation must seek every primary-key column")]
    fn rust_frontier_validate_footprints_seeks_exact_primary_key() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_frontier_validate_footprints"));
            let seek = "SEARCH x USING PRIMARY KEY (reader_set_id=? AND family=? AND module_any=? AND module_path=? AND name_any=? AND name=?)";
            assert!(plan.iter().any(|row| row == seek), "{state}: {plan:?}");
            assert!(
                plan.iter().all(|row| !row.starts_with("SCAN x")
                    && !row.contains("TEMP B-TREE")
                    && !row.contains("AUTOMATIC")),
                "{state}: {plan:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14982: the barrier frontier census started from rust_content_frontiers instead of the wave's proven owners"
    )]
    fn rust_barrier_frontier_queries_stage_wave_first_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);

            let stage = explain_pin(&conn, &pinned("rust_barrier_stage_frontiers"));
            assert!(
                stage.iter().any(|row| row == "MATERIALIZE wave_frontiers"),
                "{state}: barrier staging must materialize the wave before running the census: {stage:?}"
            );
            assert!(
                stage.iter().any(|row| {
                    row.contains("SEARCH frontier USING INDEX sqlite_autoindex_rust_content_frontiers_1 (workspace_id=? AND generation=? AND consumer_unit=? AND content_key=?)")
                }),
                "{state}: wave selection must seek rust_content_frontiers by its unique key: {stage:?}"
            );
            assert!(
                stage.iter().any(|row| row.contains("SCAN owners")),
                "{state}: wave selection must drive from temp.rust_unit_summary_proven_owners: {stage:?}"
            );
            for forbidden in [
                "SCAN rust_content_frontiers",
                "SCAN provider",
                "SCAN reader",
                "SCAN footprint",
                "SCAN selected",
                "SCAN current",
                "SCAN topology",
                "AUTOMATIC",
            ] {
                assert!(
                    stage.iter().all(|row| !row.contains(forbidden)),
                    "{state}: barrier staging must not contain {forbidden}: {stage:?}"
                );
            }

            let transitions = explain_pin(&conn, &pinned("rust_barrier_frontier_transitions"));
            assert!(
                transitions.iter().any(|row| row.contains("SCAN frontiers")),
                "{state}: transitions must drive from staged barrier frontiers: {transitions:?}"
            );
            assert!(
                transitions.iter().any(|row| {
                    row.contains(
                        "SEARCH provider USING INDEX sqlite_autoindex_rust_frontier_providers_1 (frontier_id=?)",
                    )
                }),
                "{state}: transitions must seek rust_frontier_providers by frontier_id: {transitions:?}"
            );
            for forbidden in [
                "SCAN provider",
                "SCAN selected",
                "SCAN current",
                "AUTOMATIC",
            ] {
                assert!(
                    transitions.iter().all(|row| !row.contains(forbidden)),
                    "{state}: transitions must not contain {forbidden}: {transitions:?}"
                );
            }

            let membership = explain_pin(&conn, &pinned("rust_barrier_frontier_membership"));
            assert!(
                membership.iter().any(|row| row.contains("SCAN frontiers")),
                "{state}: membership must drive from staged barrier frontiers: {membership:?}"
            );
            assert!(
                membership
                    .iter()
                    .filter(|row| row.contains("SCAN "))
                    .all(|row| {
                        row.contains("SCAN frontiers")
                            || row.contains("SCAN json_each VIRTUAL TABLE")
                    }),
                "{state}: membership may scan only staged frontiers: {membership:?}"
            );
            assert!(
                membership.iter().any(|row| {
                    row.contains(
                        "SEARCH certificate USING PRIMARY KEY (provider_unit=? AND old_digest=? AND summary_id=?)",
                    )
                }),
                "{state}: membership must seek staged family certificates by primary key: {membership:?}"
            );
            for forbidden in [
                "SCAN provider",
                "SCAN reader",
                "SCAN selected",
                "SCAN current",
                "SCAN certificate",
                "AUTOMATIC",
            ] {
                assert!(
                    membership.iter().all(|row| !row.contains(forbidden)),
                    "{state}: membership must not contain {forbidden}: {membership:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#18440: glob point fallback scanned imports across the whole summary")]
    fn rust_placement_glob_fallback_seeks_placed_member() {
        fn assert_plan(conn: &Connection, state: &str) {
            let plan = explain_pin(conn, &pinned("rust_placement_root_globs"));
            eprintln!("{state}: {plan:?}");
            let placement = plan
                .iter()
                .position(|row| {
                    row.contains("SEARCH p USING PRIMARY KEY (summary_id=? AND container_path=?)")
                })
                .expect("placement seek");
            let route = plan
                .iter()
                .position(|row| {
                    row.contains(
                        "SEARCH route USING PRIMARY KEY (summary_id=? AND member_ordinal=?)",
                    )
                })
                .expect("route seek");
            assert!(placement < route, "{state}: {plan:?}");
            assert!(
                !plan.iter().any(|row| row.contains("glob_imports_target")),
                "{state}: {plan:?}"
            );
        }
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            assert_plan(&conn, &state.to_string());
        }
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        prepare_pin_context(&conn);
        conn.execute_batch("ANALYZE;
            DELETE FROM sqlite_stat1 WHERE idx='rust_resolution_unit_summary_glob_imports_target';
            INSERT INTO sqlite_stat1(tbl,idx,stat) VALUES
            ('rust_resolution_unit_summary_glob_imports','rust_resolution_unit_summary_glob_imports_target','1000000 1 1 1 1');
            ANALYZE sqlite_schema;").unwrap();
        assert_plan(&conn, "adversarial statistics");
    }

    #[test]
    #[hardwon("#18412: placement point fallback scanned effective bindings without statistics")]
    fn rust_placement_point_fallback_seeks_effective_binding() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_placement_root_exports_and_imports"));
            assert!(plan.iter().any(|row| row.contains("SEARCH effective USING INDEX rust_resolution_unit_summary_effective_bindings_module_name (summary_id=? AND module_path=? AND name=? AND namespace=?)")), "{state}: {plan:?}");
        }
    }

    #[test]
    fn rust_placement_point_fallback_plans_on_populated_routes() {
        use rusqlite::{params_from_iter, types::Value};

        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        prepare_pin_context(&conn);
        conn.execute_batch(r#"
            PRAGMA foreign_keys=OFF;
            CREATE TEMP TABLE fixture_members(summary_id INTEGER, member INTEGER, blob INTEGER);
            INSERT INTO fixture_members
            WITH RECURSIVE s(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM s WHERE n<4),
                           m(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM m WHERE n<63)
            SELECT s.n,m.n,s.n*1000+m.n+1 FROM s,m;
            CREATE TEMP TABLE fixture_routes(n INTEGER);
            INSERT INTO fixture_routes WITH RECURSIVE n(x) AS
                (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<15) SELECT x FROM n;
            INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
                SELECT summary_id,member,blob,printf('src/%d.rs',blob),'declared' FROM fixture_members;
            INSERT INTO resolution_unit_summary_placements
                SELECT summary_id,CASE member%4 WHEN 0 THEN 'crate::api' ELSE printf('crate::m%d',member%4) END,member,0
                FROM fixture_members;
            INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint)
                SELECT blob,blob,0,1,NULL,'test',1,zeroblob(32),zeroblob(32) FROM fixture_members;
            INSERT INTO surface_ids SELECT blob,7,0,0 FROM fixture_members;
            INSERT INTO source_rust_module_scopes
                SELECT blob,0,NULL,NULL,'crate',0,0 FROM fixture_members;
            INSERT INTO rust_resolution_unit_summary_glob_imports(summary_id,member_ordinal,source_import_id,route_ordinal,module_path,binder_scope,target_unit_key,dependency_ordinal,target_module_path)
                SELECT summary_id,member,n,0,CASE n WHEN 0 THEN 'crate::api' ELSE printf('crate::m%d',n%3+1) END,0,zeroblob(32),NULL,printf('target%d_%d',member,n)
                FROM fixture_members,fixture_routes;
            INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(summary_id,module_path,target_unit_key,target_module_path,visibility)
                VALUES(1,'crate::api',zeroblob(32),'reexport','public');
            INSERT INTO rust_resolution_unit_summary_import_routes(summary_id,member_ordinal,import_id,route_ordinal,module_path,binder_scope,namespace,bound_name,target_unit_key,dependency_ordinal,target_module_path,target_name)
                SELECT summary_id,member,n,0,CASE n WHEN 0 THEN 'crate::api' ELSE printf('crate::m%d',n%3+1) END,0,'type',CASE n WHEN 0 THEN 'Item' ELSE printf('Item%d',n) END,zeroblob(32),NULL,printf('target%d_%d',member,n),'Item'
                FROM fixture_members,fixture_routes;
            INSERT INTO rust_resolution_unit_summary_effective_bindings(summary_id,member_ordinal,module_path,binder_scope,name,namespace,visibility_kind,visibility_crate_root,visibility_module_path,target_unit_key,target_identity_id,target_module_path,target_name,route_provenance_ordinal,source_import_id,source_import_ordinal)
                SELECT summary_id,member_ordinal,module_path,binder_scope,bound_name,namespace,'public',NULL,NULL,target_unit_key,1,target_module_path,target_name,member_ordinal*16+import_id,import_id,0
                FROM rust_resolution_unit_summary_import_routes;
            ANALYZE;
        "#).unwrap();
        let stat4: i64 = conn.query_row("SELECT count(*) FROM sqlite_stat4 WHERE tbl='rust_resolution_unit_summary_glob_imports'", [], |row| row.get(0)).unwrap();
        assert!(stat4 > 0, "full ANALYZE must sample populated routes");
        let glob = pinned("rust_placement_root_globs");
        let exports = pinned("rust_placement_root_exports_and_imports");
        let rows = |sql: &str, params: &[Value]| {
            let mut stmt = conn.prepare(sql).unwrap();
            let columns = stmt.column_count();
            stmt.query_map(params_from_iter(params.iter()), |row| {
                (0..columns)
                    .map(|i| row.get::<_, Value>(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        let check = |state: &str| {
            let plan = explain_pin(&conn, &glob);
            let placement = plan
                .iter()
                .position(|r| {
                    r.contains("SEARCH p USING PRIMARY KEY (summary_id=? AND container_path=?)")
                })
                .expect("placement seek");
            let route = plan
                .iter()
                .position(|r| {
                    r.contains("SEARCH route USING PRIMARY KEY (summary_id=? AND member_ordinal=?)")
                })
                .expect("route seek");
            eprintln!("{state} globs: {plan:?}");
            assert!(
                placement < route && !plan.iter().any(|r| r.contains("glob_imports_target")),
                "{state}: {plan:?}"
            );
            let plan = explain_pin(&conn, &exports);
            eprintln!("{state} exports: {plan:?}");
            // Additional equality constraints after the required four-column prefix are allowed.
            assert!(plan.iter().any(|r| {
                r.strip_prefix("SEARCH effective USING INDEX rust_resolution_unit_summary_effective_bindings_module_name (summary_id=? AND module_path=? AND name=? AND namespace=?")
                    .is_some_and(|rest| rest.starts_with(')') || rest.starts_with(" AND "))
            }), "{state}: {plan:?}");
            let glob_rows = rows(&glob.sql, &glob.params);
            assert_eq!(glob_rows.len(), 17, "{state}");
            let old = glob.sql.replace(
                "CROSS JOIN rust_resolution_unit_summary_glob_imports route",
                "JOIN rust_resolution_unit_summary_glob_imports route",
            );
            assert_eq!(glob_rows, rows(&old, &glob.params), "{state}");
            assert_eq!(rows(&exports.sql, &exports.params).len(), 16, "{state}");
        };
        check("full ANALYZE with stat4");
        conn.execute_batch(
            "DELETE FROM sqlite_stat1; DELETE FROM sqlite_stat4; ANALYZE sqlite_schema;",
        )
        .unwrap();
        check("no statistics");
        brokk_bifrost_core::cache_gc::refresh_planner_statistics(&conn).expect("shared refresh");
        check("shared refresh");
    }

    #[test]
    #[hardwon("d90e82cd2168: cold Rust closure reads scanned each summary without statistics")]
    fn rust_summary_cold_seed_reads_seek_module_keys() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .unwrap();
            prepare_pin_context(&conn);
            state.install(&conn);
            for (name, keys) in [
                (
                    "rust_unit_closure_bindings_in_module",
                    "(summary_id=? AND module_path=?)",
                ),
                (
                    "rust_unit_closure_bindings_named",
                    "(summary_id=? AND module_path=? AND name=?)",
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                eprintln!("{state} {name}: {plan:?}");
                assert!(
                    plan.iter().any(|row| row.contains(
                        "USING INDEX rust_resolution_unit_summary_effective_bindings_module_name"
                    ) && row.contains(keys)),
                    "{state} {name}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|row| row.contains("USING PRIMARY KEY")
                        || row.starts_with("SCAN ")
                        || row.contains("AUTOMATIC")),
                    "{state} {name}: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    fn populate_rust_binding_authority_pin(conn: &Connection) {
        use super::super::rust_unit_summaries::staged;

        conn.execute_batch(&staged::sql(
            "PRAGMA foreign_keys=OFF;
             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1024)
             INSERT INTO resolution_unit_summary_members(
                 summary_id,member_ordinal,blob_id,rel_path,source_role)
             SELECT 1,x,x,'src/'||x||'.rs','declared' FROM n;
             INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal)
             SELECT summary_id,CASE member_ordinal WHEN 1 THEN '' ELSE 'crate::m'||member_ordinal END,
                    member_ordinal FROM resolution_unit_summary_members;
             INSERT INTO rust_resolution_unit_summary_placement_attributes_surface(
                 summary_id,container_path,member_ordinal,placement,source_kind)
             SELECT summary_id,container_path,member_ordinal,
                    CASE member_ordinal WHEN 1 THEN 'root' ELSE 'mod_declaration' END,'declared'
             FROM resolution_unit_summary_placements;
             INSERT INTO temp.rust_unit_summary_owner_handles(
                 owner_id,owner_handle,member_ordinal,module_path,rel_path,scope_identity,native_scope)
             VALUES(1,0,1,'crate','src/1.rs',x'',0),(2,1,NULL,'crate','',x'',NULL);

             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1024)
             INSERT INTO $stage.binding_names
             SELECT CASE WHEN x<=2 THEN zeroblob(32) ELSE CAST(printf('%032d',x) AS BLOB) END,
                    x,'crate',CASE x WHEN 2 THEN '' ELSE 'src/1.rs' END,x'','type','Item',1
             FROM n;
             INSERT INTO $stage.binding_blockers(
                 unit_key,row_ordinal,module_path,rel_path,scope_identity,namespace,name,
                 reason,boundary,evidence_crate_key,evidence_module_path,evidence_rel_path,
                 evidence_kind,evidence_key,evidence_occurrences,inventory_only)
             SELECT unit_key,row_ordinal,module_path,rel_path,scope_identity,namespace,name,
                    'test','test',unit_key,module_path,rel_path,
                    CASE row_ordinal WHEN 2 THEN 'owner' ELSE 'declaration' END,0,1,0
             FROM $stage.binding_names;
             INSERT INTO $stage.binding_alternatives(
                 unit_key,row_ordinal,module_path,rel_path,scope_identity,namespace,name,
                 target_crate_key,target_module_path,target_name,origin,declaration_blob_id,
                 declaration_site,visibility,provider_crate_key,provider_module_path,
                 provider_rel_path,provider_scope_identity,target_occurrences)
             SELECT unit_key,row_ordinal,module_path,rel_path,scope_identity,namespace,name,
                    CASE row_ordinal WHEN 2 THEN CAST(zeroblob(31)||x'01' AS BLOB) ELSE unit_key END,
                    module_path,name,'declaration',row_ordinal,0,'public',
                    unit_key,module_path,rel_path,scope_identity,1
             FROM $stage.binding_names;
             INSERT INTO $stage.exports(
                 unit_key,row_ordinal,module_path,namespace,name,origin,target_crate_key,
                 target_module_path,declaration_blob_id,declaration_site)
             SELECT unit_key,row_ordinal,module_path,namespace,name,'declaration',unit_key,
                    module_path,row_ordinal,0 FROM $stage.binding_names;",
        ))
        .expect("populate Rust binding authority planner fixture");
    }

    #[cfg(test)]
    fn assert_rust_binding_authority_seeks(
        state: PlannerStatisticsState,
        name: &str,
        plan: &[String],
        accesses: &[(&str, &str)],
    ) {
        // Correlated lookups repeat aliases. Check each occurrence so a keyed
        // arm cannot hide a placement or summary-wide scan in another arm.
        for (alias, keys) in accesses {
            let rows = plan
                .iter()
                .filter(|row| {
                    let mut words = row.split_ascii_whitespace();
                    matches!(words.next(), Some("SEARCH" | "SCAN"))
                        && words
                            .next()
                            .is_some_and(|table| table.rsplit('.').next() == Some(alias))
                })
                .collect::<Vec<_>>();
            assert!(
                !rows.is_empty(),
                "{state} {name}: missing {alias}: {plan:#?}"
            );
            assert!(
                rows.iter().all(|row| row.starts_with("SEARCH ")
                    && (row.contains(" INDEX ") || row.contains(" PRIMARY KEY "))
                    && row.contains(keys)),
                "{state} {name}: every {alias} access must seek {keys}: {plan:#?}"
            );
        }
        assert!(
            !plan.iter().any(|row| row.contains("AUTOMATIC")),
            "{state} {name}: unexpected automatic index: {plan:#?}"
        );
    }

    #[cfg(test)]
    const LEGACY_OWN_TRAIT_ENDPOINT_NAME_SQL: &str =
        "SELECT identity_id, declaration_member_ordinal
        FROM main.rust_resolution_unit_summary_exports_surface
        WHERE summary_id = ?1 AND module_path = ?2 AND namespace = 'type'
          AND name = ?3 AND origin = 'declaration'
        ORDER BY identity_id LIMIT 1";

    #[cfg(test)]
    fn legacy_own_trait_endpoint_pin() -> super::pinned_plans::PinnedQuery {
        use rusqlite::types::Value;
        super::pinned_plans::PinnedQuery {
            name: "legacy_own_trait_endpoint_name".into(),
            sql: super::super::rust_unit_summaries::OWN_TRAIT_ENDPOINT_NAME_SQL.into(),
            params: vec![
                Value::Integer(1),
                Value::Text("crate".into()),
                Value::Text("Census".into()),
            ],
        }
    }

    #[test]
    #[hardwon("#15455: own trait endpoint tie-break varied with planner statistics")]
    fn own_trait_endpoint_tie_break_is_identical_across_statistics_states() {
        let query = legacy_own_trait_endpoint_pin();
        let mut observed = Vec::new();

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = super::super::sealed_families::Fixture::new(&conn);
            conn.execute_batch(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO rust_resolution_unit_summary_exports_surface(
                     summary_id,module_path,namespace,name,identity_id,visibility,origin,
                     declaration_member_ordinal,declaration_site_surface_ordinal)
                 VALUES (1,'crate','type','Census',1,'private','declaration',1,2),
                        (1,'crate','type','Census',1,'public','declaration',0,1);
                 WITH RECURSIVE names(n) AS (
                     VALUES (1) UNION ALL SELECT n+1 FROM names WHERE n<64
                 )
                 INSERT INTO rust_resolution_unit_summary_exports_surface(
                     summary_id,module_path,namespace,name,identity_id,visibility,origin,
                     declaration_member_ordinal,declaration_site_surface_ordinal)
                 SELECT 1,'crate','type','Other'||n,n+1,'private','declaration',0,n+2
                 FROM names;",
            )
            .unwrap();
            state.install(&conn);
            if state == PlannerStatisticsState::Representative {
                // The corpus capture has no export-table statistics. Analyze this
                // fixture's name distribution so both planner statistics states
                // exercise distinct export-table statistics on the same tie.
                conn.execute_batch("ANALYZE main.rust_resolution_unit_summary_exports_surface")
                    .unwrap();
            }

            let row: (i64, i64) = conn
                .query_row(
                    &query.sql,
                    rusqlite::params_from_iter(&query.params),
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(row, (1, 0), "{state}");
            observed.push(row);
        }
        assert_eq!(observed[0], observed[1]);
    }

    #[test]
    #[hardwon("#15455: narrowing Rust census queries must preserve ties and publications")]
    fn rust_census_sql_preserves_ordered_rows_and_read_authority() {
        use super::super::{connection_authorizer, rust_unit_summaries::staged, sealed_families};
        use rusqlite::hooks::{AuthAction, Authorization};
        use rusqlite::types::Value;
        use std::collections::BTreeSet;
        use std::sync::{Arc, Mutex};

        type Reads = BTreeSet<(Option<String>, String, String)>;
        type Rows = Vec<Vec<Value>>;

        fn ordered_rows(conn: &Connection, sql: &str, bindings: &[Value]) -> Rows {
            let mut statement = conn.prepare(sql).unwrap();
            let width = statement.column_count();
            statement
                .query_map(rusqlite::params_from_iter(bindings), |row| {
                    (0..width).map(|column| row.get(column)).collect()
                })
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        }

        fn observe(
            conn: &Connection,
            sql: &str,
            bindings: &[Value],
            publications: &[&str],
        ) -> (Reads, Rows) {
            let reads = Arc::new(Mutex::new(BTreeSet::new()));
            {
                let _restore = connection_authorizer::restore_guard_on_drop(conn);
                let sink = Arc::clone(&reads);
                connection_authorizer::compose_guard(conn, move |context| {
                    if let AuthAction::Read {
                        table_name,
                        column_name,
                    } = context.action
                    {
                        sink.lock().unwrap().insert((
                            context.database_name.map(str::to_owned),
                            table_name.to_owned(),
                            column_name.to_owned(),
                        ));
                    }
                    Authorization::Allow
                })
                .unwrap();
                drop(conn.prepare(sql).unwrap());
            }
            conn.execute_batch("SAVEPOINT census_parity").unwrap();
            let mut rows = ordered_rows(conn, sql, bindings);
            for publication in publications {
                rows.extend(ordered_rows(conn, publication, &[]));
            }
            conn.execute_batch("ROLLBACK TO census_parity; RELEASE census_parity")
                .unwrap();
            let reads = std::mem::take(&mut *reads.lock().unwrap());
            (reads, rows)
        }

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = sealed_families::Fixture::new(&conn);
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .unwrap();
            prepare_pin_context(&conn);
            let _staging = prepare_staged_writer_replay(&conn).unwrap();
            conn.execute_batch(&staged::sql(
                r#"
PRAGMA foreign_keys=OFF;
INSERT INTO resolution_unit_summaries(
    summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
    derivation_identity,complete,output_digest,publication_state)
VALUES (1,'rust','rust_crate',zeroblob(32),zeroblob(32),'fixture',zeroblob(32),1,zeroblob(32),'complete');
INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('rust','fixture',1);
INSERT INTO blobs(id,blob_oid,lang,generation)
VALUES (1,printf('%040x',1),'rust',1),(2,printf('%040x',2),'rust',1);
INSERT INTO workspace_file_versions(
    workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
VALUES ('w','rust',1,'one.rs',printf('%040x',1),printf('%064x',1),1),
       ('w','rust',1,'two.rs',printf('%040x',2),printf('%064x',2),1);
INSERT INTO selected_workspace_revisions VALUES ('w','rust',1,1);
INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
VALUES (1,0,1,'one.rs','source'),(1,1,2,'two.rs','source');
INSERT INTO resolution_identities(id,identity_digest) VALUES (1,zeroblob(32));
INSERT INTO rust_resolution_unit_summary_exports_surface(
    summary_id,module_path,namespace,name,identity_id,visibility,origin,
    declaration_member_ordinal,declaration_site_surface_ordinal)
VALUES (1,'crate','type','Census',1,'private','declaration',1,2),
       (1,'crate','type','Census',1,'public','declaration',0,1),
       (1,'crate','type','Unique',1,'private','declaration',1,2);
INSERT INTO rust_resolution_unit_summary_trait_endpoints_surface(
    summary_id,member_ordinal,owner_module_path,relation_surface_ordinal,endpoint_role,
    endpoint_state,impl_site_surface_ordinal,impl_declaration_surface_ordinal,target_unit_key,target_module_path,target_identity_id)
VALUES (1,0,'crate',1,'subject','resolved',1,1,zeroblob(32),'crate',1),
       (1,0,'crate',1,'trait','resolved',1,1,zeroblob(32),'crate',1);
INSERT INTO resolution_rust_declaration_authorities(
    blob_id,semantic_key,source_site,declaration,module_context,cfg_condition)
VALUES (1,1,1,1,0,jsonb('[]')),(2,1,2,1,0,jsonb('[]'));
INSERT INTO source_rust_declaration_properties(
    blob_id,declaration_id,visibility,cfg_condition,declaration_kind)
VALUES (1,1,'private','[]',0),(2,1,'private','[]',1);
INSERT INTO source_rust_items(item_kind,blob_id,declaration_id,context_occurrence_id,
                                   trait_type_occurrence_id,target_type_occurrence_id)
VALUES ('impl',1,1,1,1,1),('impl',1,2,2,1,2);
INSERT INTO source_rust_type_segments(
    start_byte,end_byte,provenance,blob_id,type_occurrence_id,ordinal,occurrence_id,name)
VALUES (0,1,0,1,1,0,1,'Census'),(0,1,0,1,2,0,1,'Census');
INSERT INTO resolution_rust_reference_contexts(
    blob_id,semantic_key,source_site,source_occurrence,module_context,cfg_condition)
VALUES (1,1,1,1,0,jsonb('[]'));
INSERT INTO resolution_trait_implementations VALUES
    (1,1,'subject',0,NULL,'Census',1,0,1),(1,1,'trait',0,NULL,'Marker',1,0,1),
    (1,2,'subject',0,NULL,'Unknown',2,1,2),(1,2,'trait',0,NULL,'Marker',2,1,2);
INSERT INTO resolution_semantic_sites VALUES (1,1,'type','definition',1);
INSERT INTO resolution_semantic_catalog(blob_id,local_key,identity_digest) VALUES (1,1,zeroblob(32));
INSERT INTO $stage.exports(
    unit_key,row_ordinal,module_path,namespace,name,origin,visibility,
    declaration_blob_id,declaration_site,declaration_kind,target_occurrences)
VALUES (zeroblob(32),1,'crate','type','Census','declaration','private',1,1,'struct',1),
       (zeroblob(32),2,'crate','type','Census','declaration','private',1,1,'struct',1);
                "#,
            )).unwrap();
            let digest = super::super::surface_relations::surface_list_digest("rust");
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(1,1,1,1,NULL,'fixture',1,?1,zeroblob(32)),
                                                (2,2,1,1,NULL,'fixture',1,?1,zeroblob(32))",
                [digest],
            )
            .unwrap();
            conn.execute_batch("INSERT INTO surface_ids VALUES(1,0,1,1),(1,2,1,1),(2,0,2,2);")
                .unwrap();
            super::super::insert_selected_rust_census_fixture(&conn).unwrap();
            state.install(&conn);

            for name in [
                "rust_own_trait_endpoint_name",
                "rust_foreign_trait_endpoint_name",
                "rust_staged_declaration_identity",
                "rust_copy_absence",
                "rust_drop_inventory_answer",
            ] {
                let query = if name == "rust_own_trait_endpoint_name" {
                    legacy_own_trait_endpoint_pin()
                } else {
                    pinned(name)
                };
                let publications: &[&str] = &[];
                let optimized = observe(&conn, &query.sql, &query.params, publications);
                let legacy = match name {
                    "rust_own_trait_endpoint_name" => LEGACY_OWN_TRAIT_ENDPOINT_NAME_SQL.to_owned(),
                    "rust_foreign_trait_endpoint_name" => query
                        .sql
                        .replace("ORDER BY +identity_id", "ORDER BY identity_id"),
                    "rust_staged_declaration_identity" => query
                        .sql
                        .replace(" INDEXED BY rust_summary_stage_exports_endpoint", "")
                        .replace("CROSS JOIN", "JOIN"),
                    "rust_copy_absence" => query.sql.replace(
                        "    INDEXED BY resolution_rust_declaration_authorities_source_site\n",
                        "",
                    ),
                    "rust_drop_inventory_answer" => query
                        .sql
                        .replace(
                            "    INDEXED BY resolution_rust_declaration_authorities_source_site\n",
                            "",
                        )
                        .replace(
                            "CROSS JOIN source_rust_declaration_properties method",
                            "JOIN source_rust_declaration_properties method",
                        )
                        .replace(
                            "CROSS JOIN source_declaration_units du",
                            "JOIN source_declaration_units du",
                        )
                        .replace("CROSS JOIN code_units cu", "JOIN code_units cu"),
                    _ => unreachable!(),
                };
                let original = observe(&conn, &legacy, &query.params, publications);
                assert!(
                    !original.1.is_empty(),
                    "{state} {name}: fixture must exercise output"
                );
                assert_eq!(optimized.0, original.0, "{state} {name}: read authority");
                if name == "rust_own_trait_endpoint_name" {
                    // The legacy plan could pick either member at the same identity.
                    // Assert the new stable answer and compare a unique minimum exactly.
                    assert_eq!(
                        optimized.1,
                        vec![vec![Value::Integer(1), Value::Integer(0)]]
                    );
                    for name in ["Unique", "missing"] {
                        let mut bindings = query.params.clone();
                        bindings[2] = Value::Text(name.to_owned());
                        assert_eq!(
                            observe(&conn, &query.sql, &bindings, publications),
                            observe(&conn, &legacy, &bindings, publications),
                            "{state} {name}: lookup parity",
                        );
                    }
                } else {
                    if name == "rust_staged_declaration_identity" {
                        assert_eq!(
                            original.1.len(),
                            2,
                            "duplicate exports must reach rejection"
                        );
                    }
                    assert_eq!(optimized.1, original.1, "{state} {name}: ordered output");
                }
            }
        }
    }

    #[test]
    #[hardwon("#15455: large same-blob impl censuses repeated crate-wide SQL work")]
    fn rust_census_publication_seeks_inner_rows_in_both_statistics_states() {
        use rusqlite::config::DbConfig::SQLITE_DBCONFIG_TRIGGER_EQP;

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .unwrap();
            prepare_pin_context(&conn);
            let _staging = prepare_staged_writer_replay(&conn).unwrap();
            conn.set_db_config(SQLITE_DBCONFIG_TRIGGER_EQP, true)
                .unwrap();
            state.install(&conn);

            for (name, access, keys) in [
                (
                    "rust_own_trait_endpoint_name",
                    "rust_summary_stage_exports_endpoint",
                    "(unit_key=? AND module_path=? AND namespace=? AND name=?)",
                ),
                (
                    "rust_foreign_trait_endpoint_name",
                    "rust_summary_decl_export_surface_endpoint",
                    "(summary_id=? AND module_path=? AND namespace=? AND name=?)",
                ),
                (
                    "rust_staged_declaration_identity",
                    "rust_summary_stage_exports_endpoint",
                    "(unit_key=? AND module_path=? AND namespace=? AND name=?)",
                ),
                (
                    "rust_drop_inventory_answer",
                    "resolution_rust_declaration_authorities_source_site",
                    "(blob_id=? AND source_site=?)",
                ),
                (
                    "rust_copy_absence",
                    "resolution_rust_declaration_authorities_source_site",
                    "(blob_id=? AND source_site=?)",
                ),
            ] {
                let plan = plan_rows(&conn, &pinned(name)).unwrap();
                if matches!(name, "rust_drop_inventory_answer" | "rust_copy_absence") {
                    for (alias, keys) in [
                        (
                            "name",
                            &["(summary_id=? AND name=?)", "(name=? AND summary_id=?)"][..],
                        ),
                        (
                            "dependency",
                            &["(summary_id=? AND dependency_ordinal=?)"][..],
                        ),
                    ] {
                        let steps = plan
                            .iter()
                            .filter(|step| {
                                step.starts_with(&format!("SEARCH {alias} "))
                                    || step.starts_with(&format!("SCAN {alias}"))
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(steps.len(), 1, "{state} {name}: {plan:#?}");
                        assert!(
                            steps[0].starts_with(&format!("SEARCH {alias} "))
                                && keys.iter().any(|keys| steps[0].contains(keys))
                                && !steps[0].contains("AUTOMATIC"),
                            "{state} {name}: {plan:#?}"
                        );
                    }
                }
                assert!(
                    plan.iter().any(|step| step.starts_with("SEARCH ")
                        && step.contains(access)
                        && step.contains(keys)),
                    "{state} {name}: {plan:#?}"
                );
                if name == "rust_drop_inventory_answer" {
                    let children = plan
                        .iter()
                        .filter(|step| {
                            step.starts_with("SEARCH child ")
                                && step.contains("USING PRIMARY KEY")
                                && step.contains("(blob_id=? AND owner_declaration_id=?)")
                        })
                        .count();
                    assert_eq!(children, 2, "{state} {name}: {plan:#?}");
                    let declaration_units = plan
                        .iter()
                        .filter(|step| {
                            step.starts_with("SEARCH du ") || step.starts_with("SCAN du")
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(declaration_units.len(), 2, "{state} {name}: {plan:#?}");
                    assert!(
                        declaration_units
                            .iter()
                            .all(|step| step.starts_with("SEARCH du ")
                                && step.contains("(blob_id=? AND declaration_id=?)")),
                        "{state} {name}: {plan:#?}"
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon("eccfd1312de7: owner handles walked the shared-blob member range per owner")]
    fn rust_binding_authority_owner_handles_seek_member_paths() {
        use super::super::rust_unit_summaries::staged;

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
            conn.execute_batch(&staged::sql(
                "PRAGMA foreign_keys=OFF;
                 WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<256)
                 INSERT INTO resolution_unit_summary_members(
                     summary_id,member_ordinal,blob_id,rel_path,source_role)
                 SELECT 1,x,1,'src/'||x||'.rs','declared' FROM n;
                 INSERT INTO resolution_unit_summary_placements(
                     summary_id,container_path,member_ordinal)
                 SELECT summary_id,'crate::m'||member_ordinal,member_ordinal
                 FROM resolution_unit_summary_members;
                 INSERT INTO rust_resolution_unit_summary_placement_attributes_surface(
                     summary_id,container_path,member_ordinal,placement,source_kind)
                 SELECT summary_id,container_path,member_ordinal,'mod_declaration','declared'
                 FROM resolution_unit_summary_placements;
                 INSERT INTO $stage.binding_owners(
                     unit_key,row_ordinal,module_path,kind,rel_path,scope_identity,
                     blob_id,native_scope,closed)
                 SELECT zeroblob(32),member_ordinal,'crate::m'||member_ordinal,'local',rel_path,
                        x'',blob_id,0,1 FROM resolution_unit_summary_members;",
            ))
            .unwrap_or_else(|error| panic!("{state}: populate owner handles fixture: {error}"));
            state.install(&conn);
            let name = "rust_unit_binding_authority_owner_handles";
            let plan = explain_pin(&conn, &pinned(name));
            eprintln!("{state} {name}: {plan:#?}");
            assert_rust_binding_authority_seeks(
                state,
                name,
                &plan,
                &[
                    ("owners", "(unit_key=?)"),
                    (
                        "members",
                        "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)",
                    ),
                    (
                        "placement",
                        "(summary_id=? AND module_path=? AND member_ordinal=?)",
                    ),
                ],
            );
        }
    }

    #[test]
    #[hardwon("#12895: names and blockers must seek from unit handles")]
    fn rust_binding_authority_names_and_blockers_seek_handles() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
            populate_rust_binding_authority_pin(&conn);
            state.install(&conn);
            for (name, accesses) in [
                (
                    "rust_unit_binding_authority_names",
                    &[
                        ("names", "(unit_key=?)"),
                        (
                            "handles",
                            "(module_path=? AND rel_path=? AND scope_identity=?)",
                        ),
                    ][..],
                ),
                (
                    "rust_unit_binding_authority_blockers",
                    &[
                        ("blocker", "(unit_key=?)"),
                        (
                            "handles",
                            "(module_path=? AND rel_path=? AND scope_identity=?)",
                        ),
                        (
                            "evidence_member",
                            "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)",
                        ),
                        (
                            "placement",
                            "(summary_id=? AND module_path=? AND member_ordinal=?)",
                        ),
                        (
                            "evidence_handles",
                            "(module_path=? AND rel_path=? AND scope_identity=?)",
                        ),
                        ("origin", "(unit_key=? AND blocker_row_ordinal=?)"),
                    ][..],
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                eprintln!("{state} {name}: {plan:#?}");
                assert_rust_binding_authority_seeks(state, name, &plan, accesses);
            }
        }
    }

    /// `n` unknown_activation subjects. Each has one discovery row and one exporter row
    /// carrying two evidence elements, so the inventory mirror holds two elements per
    /// subject and the decision table two rows per subject.
    #[cfg(test)]
    fn populate_inventory_activation_gaps(conn: &Connection, n: i64) {
        use super::super::rust_unit_summaries::staged;

        conn.execute_batch(&staged::sql(&format!(
            "PRAGMA foreign_keys=OFF;
             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<{n})
             INSERT INTO $stage.discovery_gaps(unit_key,row_ordinal,gap_kind,subject,detail)
             SELECT zeroblob(32),x,'unknown_activation','crate::s'||x,
                    json_object('evidence',json_array(json_object('i',x,'k',0))) FROM n;
             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<{n})
             INSERT INTO $stage.gaps(unit_key,row_ordinal,gap_kind,subject,detail,inventory_detail)
             SELECT zeroblob(32),x,'unknown_activation','crate::s'||x,
                    json_object('evidence',json_array(
                        json_object('i',x,'k',1),json_object('i',x,'k',2))),NULL FROM n;
             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<{n})
             INSERT INTO $stage.binding_inventory_decisions(
                 unit_key,row_ordinal,gap_id,gap_kind,subject,module_path,equal_ordinal,
                 source_unit_key,source_module_path,reason,boundary,detail)
             SELECT zeroblob(32),2*x+k,2*x+k,'unknown_activation','crate::s'||x,'crate',0,
                    zeroblob(32),'crate','UnknownActivation','workspace_local',
                    json_object('i',x,'k',k)
             FROM n,(SELECT 1 AS k UNION ALL SELECT 2);"
        )))
        .expect("populate inventory activation gaps");
    }

    #[test]
    #[hardwon(
        "#15549: the exporter probe of inventory_gaps range-scanned the unit's gap PK once per gap"
    )]
    fn rust_inventory_decisions_probe_exporter_gaps_by_subject() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
            populate_inventory_activation_gaps(&conn, 64);
            state.install(&conn);
            let name = "rust_unit_inventory_mirror";
            let plan = explain_pin(&conn, &pinned(name));
            eprintln!("{state} {name}: {plan:#?}");
            for alias in ["exporter", "discovery", "first"] {
                let probes = plan
                    .iter()
                    .filter(|row| row.contains(&format!("SEARCH {alias} ")))
                    .collect::<Vec<_>>();
                assert!(
                    !probes.is_empty(),
                    "{state} {name}: no {alias} probe: {plan:#?}"
                );
                assert!(
                    probes.iter().all(|row| row.contains("rust_summary_stage_")
                        && row.contains("_gaps_subject")
                        && row.contains("gap_kind=? AND subject=?")),
                    "{state} {name}: every {alias} probe must seek the (gap_kind, subject) index: {plan:#?}"
                );
            }
            let name = "rust_unit_inventory_mirror_rank";
            let plan = explain_pin(&conn, &pinned(name));
            eprintln!("{state} {name}: {plan:#?}");
            assert!(
                !plan.iter().any(|row| row.contains("TEMP B-TREE")),
                "{state} {name}: ranking must read the mirror in key order without a sort: {plan:#?}"
            );
            let name = "rust_unit_inventory_decision_ids";
            let plan = explain_pin(&conn, &pinned(name));
            eprintln!("{state} {name}: {plan:#?}");
            assert!(
                plan.iter()
                    .any(|row| row.contains("SEARCH m USING PRIMARY KEY")
                        && row
                            .contains("unit_key=? AND gap_kind=? AND subject=? AND detail=? AND equal_ordinal=?")),
                "{state} {name}: each decision must seek its mirror element by text and rank: {plan:#?}"
            );
            assert!(
                !plan.iter().any(|row| row.contains("CORRELATED")),
                "{state} {name}: no per-pair walk over identical elements: {plan:#?}"
            );
            assert!(
                !plan.iter().any(|row| row.contains("AUTOMATIC")),
                "{state} {name}: unexpected automatic index: {plan:#?}"
            );

            let name = "rust_unit_inventory_decisions";
            let plan = explain_pin(&conn, &pinned(name));
            eprintln!("{state} {name}: {plan:#?}");
            assert!(
                plan.iter()
                    .any(|row| row
                        .contains("SEARCH ids USING PRIMARY KEY (unit_key=? AND gap_id=?)")),
                "{state} {name}: each decision must seek its id by gap id: {plan:#?}"
            );
        }
    }

    #[test]
    #[hardwon("#15549: inventory decisions cost grew quadratically in the unit's activation gaps")]
    fn rust_inventory_decisions_scale_linearly_in_activation_gaps() {
        use super::super::rust_unit_summaries::staged_inventory_decision_statements;
        use rusqlite::StatementStatus::{FullscanStep, VmStep};

        for state in PlannerStatisticsState::BOTH {
            let cost = |n: i64| -> (i64, i64) {
                let store = AnalyzerStore::open_ephemeral().expect("open store");
                let conn = store.conn.lock().expect("store mutex");
                let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
                let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
                populate_inventory_activation_gaps(&conn, n);
                state.install(&conn);
                let (mut steps, mut scans) = (0, 0);
                for statement in staged_inventory_decision_statements() {
                    let mut statement = conn.prepare(&statement).expect("prepare decisions");
                    let bound = if statement.parameter_count() == 0 {
                        statement.execute([])
                    } else {
                        statement.execute(rusqlite::params![1_i64, vec![0_u8; 32]])
                    };
                    bound.expect("run decisions");
                    steps += i64::from(statement.get_status(VmStep));
                    scans += i64::from(statement.get_status(FullscanStep));
                }
                // Each decision stores the mirror element its detail came from.
                let (stored, paired): (i64, i64) = conn
                    .query_row(
                        "SELECT count(*),
                                coalesce(sum(mirror_element_ordinal=json_extract(detail,'$.k')-1),0)
                         FROM main.rust_summary_inventory_decisions",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .expect("count decisions");
                assert_eq!(
                    (stored, paired),
                    (2 * n, 2 * n),
                    "{state}: stored decisions"
                );
                (steps, scans)
            };
            let (small_steps, small_scans) = cost(64);
            let (large_steps, large_scans) = cost(256);
            eprintln!(
                "{state}: 64 gaps {small_steps} steps {small_scans} scans; 256 gaps {large_steps} steps {large_scans} scans"
            );
            // Four times the gaps costs about four times the steps. A probe that
            // scans the unit's gap rows once per gap costs sixteen times.
            assert!(
                large_steps < small_steps * 6,
                "{state}: decision cost is not linear in gaps: {small_steps} steps at 64, {large_steps} at 256"
            );
        }
    }

    #[test]
    #[hardwon("#15549: n identical evidence elements made inventory decision numbering cubic in n")]
    fn rust_inventory_decisions_scale_linearly_in_identical_evidence() {
        use super::super::rust_unit_summaries::{staged, staged_inventory_decision_statements};
        use rusqlite::StatementStatus::VmStep;

        for state in PlannerStatisticsState::BOTH {
            let steps = |n: i64| -> i64 {
                let store = AnalyzerStore::open_ephemeral().expect("open store");
                let conn = store.conn.lock().expect("store mutex");
                let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
                let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
                // One gap whose evidence repeats one element n times, as an ambiguous
                // glob recorded for n placements does, and n stage decisions with it.
                conn.execute_batch(&staged::sql(&format!(
                    "PRAGMA foreign_keys=OFF;
                     WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<{n})
                     INSERT INTO $stage.gaps(unit_key,row_ordinal,gap_kind,subject,detail,inventory_detail)
                     SELECT zeroblob(32),1,'open_export_inventory','crate::dup',
                            json_object('evidence',json_group_array(json_object('i',1))),NULL FROM n;
                     WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<{n})
                     INSERT INTO $stage.binding_inventory_decisions(
                         unit_key,row_ordinal,gap_id,gap_kind,subject,module_path,equal_ordinal,
                         source_unit_key,source_module_path,reason,boundary,detail)
                     SELECT zeroblob(32),x,x,'open_export_inventory','crate::dup','crate',x-1,
                            zeroblob(32),'crate','OpenBoundary','workspace_local',
                            json_object('i',1) FROM n;"
                )))
                .expect("populate identical evidence");
                state.install(&conn);
                let mut steps = 0;
                for statement in staged_inventory_decision_statements() {
                    let mut statement = conn.prepare(&statement).expect("prepare decisions");
                    let bound = if statement.parameter_count() == 0 {
                        statement.execute([])
                    } else {
                        statement.execute(rusqlite::params![1_i64, vec![0_u8; 32]])
                    };
                    bound.expect("run decisions");
                    steps += i64::from(statement.get_status(VmStep));
                }
                // The k-th decision takes the k-th equal element.
                let (stored, paired): (i64, i64) = conn
                    .query_row(
                        "SELECT count(*), coalesce(sum(mirror_element_ordinal=
                            (SELECT count(*) FROM main.rust_summary_inventory_decisions earlier
                             WHERE earlier.decision_id<d.decision_id)),0)
                         FROM main.rust_summary_inventory_decisions d",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .expect("count decisions");
                assert_eq!((stored, paired), (n, n), "{state}: stored decisions");
                steps
            };
            let (small, large) = (steps(32), steps(128));
            eprintln!("{state}: 32 identical {small} steps; 128 identical {large} steps");
            // Four times the elements costs about four times the steps; a quadratic
            // walk costs sixteen times and a cubic one sixty-four.
            assert!(
                large < small * 6,
                "{state}: decision cost is not linear in identical evidence: {small} steps at 32, {large} at 128"
            );
        }
    }

    #[test]
    #[hardwon("#12849: alternatives scanned all topology rows and unit placements per binding")]
    fn rust_binding_authority_alternatives_seek_handles_and_blobs() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
            populate_rust_binding_authority_pin(&conn);
            state.install(&conn);
            let target_accesses = &[
                ("alt", "(unit_key=?)"),
                (
                    "members",
                    "resolution_unit_summary_members_blob (blob_id=? AND summary_id=?)",
                ),
                (
                    "placed",
                    "resolution_unit_summary_members_blob (blob_id=? AND summary_id=?)",
                ),
                ("placement", "(summary_id=? AND member_ordinal=?)"),
                (
                    "naming",
                    "(summary_id=? AND container_path=? AND member_ordinal=?)",
                ),
                (
                    "exports",
                    "rust_summary_stage_exports_endpoint (unit_key=? AND module_path=? AND namespace=? AND name=?)",
                ),
            ];
            let name = "rust_unit_binding_authority_alternative_targets";
            let plan = explain_pin(&conn, &pinned(name));
            eprintln!("{state} {name}: {plan:#?}");
            assert_rust_binding_authority_seeks(state, name, &plan, target_accesses);
            // The output rows read the resolved targets by their whole key and
            // never re-resolve a member per row.
            let accesses = &[
                ("alt", "(unit_key=?)"),
                ("rust_summary_stage_binding_alternatives", "(unit_key=?)"),
                (
                    "handles",
                    "(module_path=? AND rel_path=? AND scope_identity=?)",
                ),
                (
                    "provider_handles",
                    "(module_path=? AND rel_path=? AND scope_identity=?)",
                ),
                (
                    "target",
                    "PRIMARY KEY (unit_key=? AND declaration_blob_id=? AND target_module_path=? AND is_direct=? AND namespace=? AND target_name=? AND declaration_site=?)",
                ),
            ];
            for name in [
                "rust_unit_binding_authority_alternatives",
                "rust_unit_binding_authority_alternatives_validation",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                eprintln!("{state} {name}: {plan:#?}");
                assert_rust_binding_authority_seeks(state, name, &plan, accesses);
                for table in ["members", "placed", "placement", "naming", "exports"] {
                    assert!(
                        !plan
                            .iter()
                            .any(|row| row.split_ascii_whitespace().nth(1) == Some(table)),
                        "{state} {name}: member resolution must not run per output row ({table}): {plan:#?}"
                    );
                }
            }
            conn.execute(
                &super::super::rust_unit_summaries::staged_binding_authority_alternative_targets_sql(),
                rusqlite::params![1, &[0u8; 32]],
            )
            .unwrap();
            let sql =
                super::super::rust_unit_summaries::staged_binding_authority_alternatives_sql();
            let rows = conn
                .prepare(&format!(
                    "SELECT owner_handle, target_form, target_member_ordinal, target_member_matches
                    FROM ({sql}) ORDER BY owner_handle"
                ))
                .unwrap()
                .query_map(rusqlite::params![1, &[0u8; 32]], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                rows,
                [
                    (0, "local_site".into(), Some(1), Some(1)),
                    (1, "foreign".into(), None, None)
                ],
                "{state}: populated alternatives"
            );
        }
    }

    /// Seven kinds of local target, each repeated by `bulk` alternatives that share
    /// it, every alternative counted `occurrences` times.
    #[cfg(test)]
    fn populate_rust_binding_targets(conn: &Connection, bulk: i64, occurrences: i64) {
        use super::super::rust_unit_summaries::staged;

        conn.execute_batch(&staged::sql(&format!(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
             VALUES (1,1,1,'src/one.rs','declared'),
                    (1,5,2,'src/z.rs','declared'), (1,9,2,'src/a.rs','declared'),
                    (1,11,3,'src/x.rs','declared'), (1,12,3,'src/y.rs','declared'),
                    (1,13,4,'src/four.rs','declared');
             INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal)
             VALUES (1,'crate::m1',1), (1,'crate::m2',5), (1,'crate::m2',9),
                    (1,'crate::x',11), (1,'crate::y',12), (1,'crate::elsewhere',13);
             INSERT INTO rust_resolution_unit_summary_placement_attributes_surface(
                 summary_id,container_path,member_ordinal,placement,source_kind)
             SELECT summary_id,container_path,member_ordinal,'mod_declaration','declared'
             FROM resolution_unit_summary_placements;
             INSERT INTO temp.rust_unit_summary_owner_handles(
                 owner_id,owner_handle,member_ordinal,module_path,rel_path,scope_identity,native_scope)
             VALUES(1,0,1,'crate','src/one.rs',x'',0);
             INSERT INTO $stage.exports(
                 unit_key,row_ordinal,module_path,namespace,name,origin,target_crate_key,
                 target_module_path,declaration_blob_id,declaration_site)
             VALUES (zeroblob(32),1,'crate::a','type','T3','reexport',zeroblob(32),'crate::x',3,0),
                    (zeroblob(32),2,'crate::a','type','T3','reexport',zeroblob(32),'crate::y',3,1);
             WITH RECURSIVE
               kind(label,blob,target_module,origin,site,target_name) AS (VALUES
                 ('direct',1,'crate::m1','declaration',0,'T1'),
                 ('first_by_path',2,'crate::m2','declaration',0,'T2'),
                 ('export_x',3,'crate::a','import',0,'T3'),
                 ('export_y',3,'crate::a','import',1,'T3'),
                 ('unplaced',4,'crate::m4','declaration',0,'T4'),
                 ('no_member',5,'crate::m5','declaration',0,'T5'),
                 ('generated',1,'crate::m1','declaration',NULL,'T1'),
                 ('no_export',3,'crate::none','import',0,'T3')),
               n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i+1<{bulk})
             INSERT INTO $stage.binding_alternatives(
                 unit_key,row_ordinal,module_path,rel_path,scope_identity,namespace,name,
                 target_crate_key,target_module_path,target_name,origin,declaration_blob_id,
                 declaration_site,visibility,provider_crate_key,provider_module_path,
                 provider_rel_path,provider_scope_identity,target_occurrences)
             SELECT zeroblob(32),row_number() OVER (),'crate','src/one.rs',x'','type',label||'/'||i,
                    zeroblob(32),target_module,target_name,origin,blob,site,'public',
                    zeroblob(32),'crate','',x'',{occurrences}
             FROM kind CROSS JOIN n;"
        )))
        .expect("populate Rust binding target fixture");
    }

    #[test]
    #[hardwon("#15549: binding_alternatives re-ran a correlated member subquery per output row")]
    fn rust_binding_alternatives_resolve_each_target_once() {
        use super::super::rust_unit_summaries as summaries;

        let bulk = 20;
        let mut validation_steps = Vec::new();
        for occurrences in [1_i64, 8] {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
            populate_rust_binding_targets(&conn, bulk, occurrences);
            let key = [0u8; 32];
            let mut targets = conn
                .prepare(&summaries::staged_binding_authority_alternative_targets_sql())
                .unwrap();
            let distinct = targets.execute(rusqlite::params![1, key]).unwrap();
            assert_eq!(distinct, 7, "x{occurrences}: distinct targets");
            let target_steps = targets.get_status(rusqlite::StatementStatus::VmStep);
            drop(targets);

            // The values the correlated form produced, per kind of target: the
            // first member by (rel_path, member_ordinal), and 0 matches where no
            // member exists.
            let alternatives_sql = summaries::staged_binding_authority_alternatives_sql();
            let rows = conn
                .prepare(&format!(
                    "SELECT substr(name,1,instr(name,'/')-1), target_form, target_member_ordinal,
                            target_member_matches, count(*)
                     FROM ({alternatives_sql}) GROUP BY 1,2,3,4 ORDER BY 1"
                ))
                .unwrap()
                .query_map(rusqlite::params![1, key], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let per_kind = bulk * occurrences;
            let expected = [
                ("direct", "local_site", Some(1), Some(1)),
                ("export_x", "local_site", Some(11), Some(1)),
                ("export_y", "local_site", Some(12), Some(1)),
                ("first_by_path", "local_site", Some(9), Some(1)),
                ("generated", "local_generated", Some(1), Some(1)),
                ("no_export", "local_site", Some(11), Some(1)),
                ("no_member", "local_site", None, Some(0)),
                ("unplaced", "local_site", Some(13), Some(1)),
            ]
            .map(|(kind, form, ordinal, matches)| {
                (kind.to_owned(), form.to_owned(), ordinal, matches, per_kind)
            });
            assert_eq!(rows, expected, "x{occurrences}");

            let mut validation = conn
                .prepare(
                    &summaries::staged_binding_authority_alternatives_validation_sql(
                        &alternatives_sql,
                    ),
                )
                .unwrap();
            let offenders = validation
                .query_map(rusqlite::params![1, key], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                offenders.len() as i64,
                per_kind,
                "x{occurrences}: only the target without a member is rejected: {offenders:?}"
            );
            assert!(
                offenders
                    .iter()
                    .all(|row| row.contains("no_member") && row.ends_with(",0]")),
                "x{occurrences}: {offenders:?}"
            );
            let steps = validation.get_status(rusqlite::StatementStatus::VmStep);
            let sorts = validation.get_status(rusqlite::StatementStatus::Sort);
            eprintln!(
                "x{occurrences}: targets={target_steps} validation steps={steps} sorts={sorts}"
            );
            // Resolving a member once per output row sorted once per row.
            assert!(
                sorts <= 4,
                "x{occurrences}: validation sorted {sorts} times for {} output rows",
                8 * per_kind
            );
            validation_steps.push((occurrences, steps, target_steps));
        }
        // Eight times the output rows over the same seven distinct targets: resolution
        // cost is unchanged and the rest grows by the rows alone.
        let ((_, steps_1, targets_1), (_, steps_8, targets_8)) =
            (validation_steps[0], validation_steps[1]);
        assert_eq!(
            targets_1, targets_8,
            "resolution cost depends on distinct targets only"
        );
        let added_rows = (7 * 8 * bulk) as i32;
        assert!(
            (steps_8 - steps_1) / added_rows <= 200,
            "each added output row cost {} VM steps: {validation_steps:?}",
            (steps_8 - steps_1) / added_rows
        );
    }

    #[test]
    #[hardwon("a58713c2fe9f: the provenance planner pin covered only the oracle's topology SQL")]
    fn rust_binding_provenance_read_seeks_routes_and_targets() {
        use super::super::rust_unit_summaries::staged;

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
            conn.execute_batch(&staged::sql(
                "PRAGMA foreign_keys=OFF;
                 WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1024)
                 INSERT INTO resolution_unit_summary_members(
                     summary_id,member_ordinal,blob_id,rel_path,source_role)
                 SELECT (x-1)/32+1,x,x,'src/'||x||'.rs','declared' FROM n;
                 INSERT INTO resolution_unit_summary_containers(
                     summary_id,container_path,parent_container_path)
                 SELECT DISTINCT summary_id,'',NULL FROM resolution_unit_summary_members;
                 INSERT INTO resolution_unit_summary_containers(
                     summary_id,container_path,parent_container_path)
                 SELECT summary_id,'crate::m'||member_ordinal,''
                 FROM resolution_unit_summary_members;
                 INSERT INTO resolution_unit_summary_placements(
                     summary_id,container_path,member_ordinal)
                 SELECT summary_id,'crate::m'||member_ordinal,member_ordinal
                 FROM resolution_unit_summary_members;
                 INSERT INTO rust_resolution_unit_summary_placement_attributes_surface(
                     summary_id,container_path,member_ordinal,placement,source_kind)
                 SELECT summary_id,container_path,member_ordinal,'mod_declaration','declared'
                 FROM resolution_unit_summary_placements;
                 INSERT INTO source_imports(
                     blob_id,import_id,statement,is_wildcard,is_global,identifier,path_kind,
                     declaration_occurrence_id,declaration_start_byte,declaration_end_byte)
                 SELECT blob_id,0,'use crate::dep::Item;',0,0,'Item','namespace',0,0,21
                 FROM resolution_unit_summary_members;
                 INSERT INTO source_rust_import_contexts(
                     blob_id,declaration_occurrence_id,declaration_start_byte,declaration_end_byte,
                     owner_module,visibility,cfg_condition,native_scope)
                 SELECT blob_id,0,0,21,'','public','always',0 FROM resolution_unit_summary_members;
                 INSERT INTO rust_import_targets(
                     blob_id,lang,ordinal,source_import_id,source_context_occurrence_id,
                     module_path,bound_name,is_glob,cfg_condition,is_extern_crate,is_macro_use,
                     leading_absolute)
                 SELECT blob_id,'rust',member_ordinal%3,0,0,'crate::dep','Item',NULL,NULL,NULL,NULL,NULL
                 FROM resolution_unit_summary_members;
                 INSERT INTO $stage.binding_provenance(
                     unit_key,row_ordinal,module_path,blob_id,binder_scope,namespace,name,
                     import_ordinal,provider_crate_key,provider_module_path,provider_blob_id,
                     provider_binder_scope,provider_name,target_crate_key,target_module_path,target_name)
                 SELECT CASE summary_id WHEN 1 THEN zeroblob(32)
                            ELSE CAST(printf('%032d',summary_id) AS BLOB) END,
                        member_ordinal,'crate::m'||member_ordinal,blob_id,0,'type','Item',
                        member_ordinal%3,zeroblob(32),'crate::dep',blob_id,0,'Item',
                        zeroblob(32),'crate::dep','Item'
                 FROM resolution_unit_summary_members;
                 INSERT INTO $stage.sources(unit_key,row_ordinal,module_path,blob_id,scope_ordinal,rel_path,placement,parent_path)
                 SELECT CASE summary_id WHEN 1 THEN zeroblob(32)
                            ELSE CAST(printf('%032d',summary_id) AS BLOB) END,
                        member_ordinal,'crate::m'||member_ordinal,blob_id,0,rel_path,'mod_declaration','crate'
                 FROM resolution_unit_summary_members;
                 INSERT INTO $stage.globs(unit_key,row_ordinal,module_path,blob_id,import_ordinal,binder_scope,target_crate_key,target_module_path)
                 SELECT unit_key,row_ordinal,module_path,blob_id,row_ordinal%3,0,zeroblob(32),'crate::dep'
                 FROM $stage.sources;
                 INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros,resolution_scope)
                 SELECT blob_id,0,'',0,0 FROM resolution_unit_summary_members;
                 INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition)
                 SELECT blob_id,0,'public','always' FROM resolution_unit_summary_members;
                 INSERT INTO source_rust_module_declarations(blob_id,declaration_id,module_name,macro_use,test_gated)
                 SELECT blob_id,0,'m'||member_ordinal,0,0 FROM resolution_unit_summary_members;",
            ))
            .unwrap_or_else(|error| panic!("{state}: populate provenance fixture: {error}"));
            state.install(&conn);
            let name = "rust_unit_summary_binding_provenance_read";
            let plan = explain_pin(&conn, &pinned(name));
            eprintln!("{state} {name}: {plan:#?}");
            assert_rust_binding_authority_seeks(
                state,
                name,
                &plan,
                &[
                    ("routes", "(unit_key=?)"),
                    ("target", "(blob_id=? AND ordinal=?)"),
                ],
            );
            for (name, accesses) in [
                (
                    "rust_unit_summary_closure_modules",
                    &[
                        ("declaration", "(blob_id=?)"),
                        ("property", "(blob_id=? AND declaration_id=?)"),
                    ][..],
                ),
                (
                    "rust_unit_summary_glob_inputs",
                    &[
                        ("globs", "(unit_key=?)"),
                        ("target", "(blob_id=?)"),
                        ("route_target", "(blob_id=? AND ordinal=?)"),
                        ("scope", "(blob_id=? AND ordinal=?)"),
                    ][..],
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                eprintln!("{state} {name}: {plan:#?}");
                assert_rust_binding_authority_seeks(state, name, &plan, accesses);
                // SQLite scans the materialized candidates for this unit, but
                // every persistent/staging input is sought by its unit or blob
                // key. No unbounded source table scan or automatic index is OK.
                for seek in [
                    "SEARCH source USING PRIMARY KEY (unit_key=?)",
                    "SEARCH rust_summary_staging.rust_summary_stage_container_sources USING PRIMARY KEY (unit_key=?)",
                ] {
                    assert!(
                        plan.iter().any(|row| row.contains(seek)),
                        "{state} {name}: missing {seek}: {plan:#?}"
                    );
                }
                assert!(
                    !plan
                        .iter()
                        .any(|row| row.starts_with("SCAN rust_summary_staging.")),
                    "{state} {name}: unbounded staged table scan: {plan:#?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#5133: dependency export witnesses missed the alias-target index and scanned module exports"
    )]
    fn rust_export_walk_reads_seek_one_summary_in_both_statistics_states() {
        use rusqlite::params;

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            // Unrelated summaries, each with declarations, aliases, containers and
            // routes, around the one the walk reads.
            for summary in 1..=16_i64 {
                let target = vec![2_u8; 32];
                conn.execute(
                    "WITH RECURSIVE names(n) AS (
                       VALUES(1) UNION ALL SELECT n+1 FROM names WHERE n<128
                     )
                     INSERT INTO rust_resolution_unit_summary_exports_surface(
                       summary_id,module_path,namespace,name,identity_id,visibility,origin,
                       target_unit_key,alias_identity_id,target_module_path,target_name)
                     SELECT ?1,'crate::api','type','alias_'||n,1,'public','reexport',
                            ?2,1,'crate::api::nested','item_'||n FROM names",
                    params![summary, target],
                )
                .unwrap();
                conn.execute(
                    "WITH RECURSIVE names(n) AS (
                       VALUES(1) UNION ALL SELECT n+1 FROM names WHERE n<128
                     )
                     INSERT INTO rust_resolution_unit_summary_exports_surface(
                       summary_id,module_path,namespace,name,identity_id,visibility,origin,
                       declaration_kind)
                     SELECT ?1,'crate::api','type','local_'||n,1,'public','declaration','struct'
                     FROM names",
                    [summary],
                )
                .unwrap();
                conn.execute(
                    "WITH RECURSIVE names(n) AS (
                       VALUES(1) UNION ALL SELECT n+1 FROM names WHERE n<64
                     )
                     INSERT INTO rust_resolution_unit_summary_container_attributes(
                       summary_id,container_path,kind)
                     SELECT ?1,'crate::m'||n,'module' FROM names",
                    [summary],
                )
                .unwrap();
                conn.execute(
                    "WITH RECURSIVE names(n) AS (
                       VALUES(1) UNION ALL SELECT n+1 FROM names WHERE n<64
                     )
                     INSERT INTO rust_resolution_unit_summary_reexport_routes(
                       summary_id,module_path,bound_name,target_unit_key,
                       target_module_path,target_name,visibility)
                     SELECT ?1,'crate::api','route_'||n,?2,'crate','m'||n,'public' FROM names",
                    params![summary, target],
                )
                .unwrap();
            }
            state.install(&conn);
            for (name, summary_scope) in [
                ("rust_walk_endpoint_row", "summary_id=?"),
                ("rust_walk_alias_modules", "summary_id=?"),
                ("rust_walk_module_rows", "summary_id=?"),
                ("rust_walk_route_rows", "summary_id=?"),
                ("rust_walk_containers", "summary_id=?"),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().any(|row| row.starts_with("SEARCH")
                        && row.contains("rust_resolution_unit_summary_")
                        && row.contains(summary_scope)),
                    "{state} {name}: the read must seek its summary: {plan:?}"
                );
                assert!(
                    plan.iter().all(|row| {
                        !row.starts_with("SCAN")
                            && !row.contains("AUTOMATIC")
                            && !row.contains("TEMP B-TREE")
                    }),
                    "{state} {name}: the read must not scan the table or build a transient index: {plan:?}"
                );
            }
            // The alias lookup keeps the alias-target index (#5133).
            let plan = explain_pin(&conn, &pinned("rust_walk_alias_modules"));
            assert!(
                plan.iter().any(|row| row.contains(
                    "(target_unit_key=? AND target_module_path=? AND target_name=? AND namespace=? AND alias_identity_id=? AND summary_id=?)"
                )),
                "{state}: alias rows must seek target coordinates in the selected summary: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn jvm_native_alias_declaration_gaps_use_keyed_reads_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF;")
                .expect("access-plan fixture does not publish fragments");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);

            let unsupported_scope_or_binder =
                super::super::resolution_prepare::resolution_rows::gap_origin_code(
                    crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedScopeOrBinder,
                    ),
                );
            conn.execute_batch(
                "INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope,kind) VALUES
                   (1,33,randomblob(32),33,0),(1,17,randomblob(32),NULL,1),
                   (1,34,randomblob(32),34,0),(1,18,randomblob(32),NULL,1);",
            )
            .expect("matching declaration and unrelated scope");
            conn.execute(
                "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_identity,start_lead_scoped,end_node,end_lead_scoped,body)
                 VALUES(1,1,33,1,0,17,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'))",
                [],
            )
            .expect("matching source-proven binder");
            conn.execute(
                "INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES
                   (1,6,17,0,1,101),(1,5,33,0,2,102)",
                [],
            )
            .expect("matching declaration and binder gaps");
            conn.execute(
                "INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES
                   (1,101,17,?1),(1,102,33,?1)",
                [unsupported_scope_or_binder],
            )
            .expect("matching gap provenance");

            // Keep the target sparse among realistic keyed noise. Most rows
            // belong to other blobs, definitions, and scopes; same-blob rows
            // exercise the reverse index and gap/reason primary keys.
            for index in 0..1024_i64 {
                let blob = if index % 2 == 0 { 1 } else { 2 };
                let start = 10_000 + index;
                let end = 20_000 + index;
                conn.execute(
                    "INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope,kind)
                     VALUES(?1,?2,randomblob(32),?3,0)",
                    rusqlite::params![blob, start, start],
                )
                .expect("unrelated scope and definition");
                conn.execute(
                    "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_identity,start_lead_scoped,end_node,end_lead_scoped,body)
                     VALUES(?1,?2,?3,?4,0,?5,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'))",
                    rusqlite::params![blob, 10 + index, start, 10 + index, end],
                )
                .expect("unrelated binder path");
                conn.execute(
                    "INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES
                       (?1,5,?2,0,?3,?4),(?1,6,?5,0,?3+1,?4)",
                    rusqlite::params![blob, start, 10 + 2 * index, 10_000 + index, end],
                )
                .expect("unrelated scoped declaration gap");
                conn.execute(
                    "INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(?1,?2,?3,?4)",
                    rusqlite::params![blob, 10_000 + index, start, unsupported_scope_or_binder],
                )
                .expect("unrelated gap provenance");
            }

            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("jvm_native_alias_declaration_gaps"));

            for required in [
                "SEARCH binder USING INDEX resolution_paths_reverse (blob_id=? AND end_node=?",
                "SEARCH gap USING PRIMARY KEY",
                "SEARCH reason USING PRIMARY KEY",
            ] {
                assert!(
                    plan.iter().any(|row| row.contains(required)),
                    "{state} must {required}: {plan:?}"
                );
            }
            for forbidden in [
                "SCAN binder",
                "SCAN gap",
                "SCAN reason",
                "SCAN resolution_paths",
                "AUTOMATIC",
                "TEMP B-TREE",
            ] {
                assert!(
                    !plan.iter().any(|row| row.contains(forbidden)),
                    "{state} must not {forbidden}: {plan:?}"
                );
            }

            let mut reasons = conn
                .prepare(&pinned("jvm_native_alias_declaration_gaps").sql)
                .expect("prepare selected reasons")
                .query_map(
                    rusqlite::params![1, 17, unsupported_scope_or_binder],
                    |row| row.get::<_, i64>(0),
                )
                .expect("read selected reasons")
                .collect::<rusqlite::Result<Vec<_>>>()
                .expect("collect selected reasons");
            reasons.sort_unstable();
            assert_eq!(reasons, [101, 102], "{state}: exact declaration gaps");
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#6594: selected typed keys paid a DELETE and per-key INSERT before every read")]
    fn typed_request_arrays_keep_indexed_corpus_probes() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            for arity in [1, 256] {
                let requests =
                    serde_json::to_string(&(0..arity).map(|key| [0, key]).collect::<Vec<_>>())
                        .unwrap();
                for name in [
                    "generic_parameter_declarations",
                    "go_member_declarations",
                    "java_access_endpoints",
                    "jvm_access_endpoints",
                    "scala_reference_endpoints",
                    "java_inheritance_declarations",
                    "java_synthetic_type_bodies",
                    "selected_definition_units",
                    "selected_lexical_definitions",
                    "selected_declaration_units",
                ] {
                    let mut query = pinned(name);
                    query.params[0] = rusqlite::types::Value::Text(requests.clone());
                    let plan = explain_pin(&conn, &query);
                    eprintln!("{state:?} arity={arity} {name}: {plan:?}");
                    if matches!(
                        name,
                        "selected_definition_units" | "selected_declaration_units"
                    ) {
                        assert!(
                            !plan.iter().any(|row| row.contains("TEMP B-TREE")),
                            "{state:?} {name} must stream sorted request coordinates: {plan:?}"
                        );
                    }
                    let request = plan
                        .iter()
                        .position(|row| row.starts_with("SCAN request VIRTUAL TABLE"))
                        .unwrap_or_else(|| panic!("{state:?} {name}: {plan:?}"));
                    for alias in ["mount", "interior"] {
                        let probe = plan
                            .iter()
                            .position(|row| row.starts_with(&format!("SEARCH {alias} ")))
                            .unwrap_or_else(|| panic!("{state:?} {name}: {plan:?}"));
                        assert!(request < probe, "{state:?} {name}: {plan:?}");
                        assert!(
                            !plan
                                .iter()
                                .any(|row| row.starts_with(&format!("SCAN {alias}"))),
                            "{state:?} {name}: {plan:?}"
                        );
                    }
                    // Scala materializes its query-local templates CTE and
                    // has always indexed that bounded result automatically.
                    // Corpus probes must keep using their stored indexes.
                    assert!(
                        plan.iter().all(|row| !row.contains("AUTOMATIC")
                            || row.starts_with("SEARCH templates ")),
                        "{state:?} {name}: {plan:?}"
                    );
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#16491: Go alias projection scanned workspace rows for every typed request")]
    fn go_alias_member_declarations_drive_from_requested_heads() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            for arity in [1, 256] {
                let mut query = pinned("go_alias_member_declarations");
                query.params[0] = rusqlite::types::Value::Text(
                    serde_json::to_string(&(0..arity).map(|key| [0, key]).collect::<Vec<_>>())
                        .unwrap(),
                );
                let plan = explain_pin(&conn, &query);
                for alias in [
                    "seed_mount",
                    "child",
                    "wrapper",
                    "element",
                    "sibling",
                    "alias_type",
                ] {
                    assert!(
                        plan.iter()
                            .any(|row| row.starts_with(&format!("SEARCH {alias} "))),
                        "{state:?} arity={arity}: {alias} must use its keys: {plan:?}"
                    );
                }
                for member in ["member", "alias_member"] {
                    let seek = format!(
                        "SEARCH {member} USING INDEX resolution_package_members_definition (blob_id=? AND definition_key=?)"
                    );
                    assert!(
                        plan.iter().any(|row| row.contains(&seek)),
                        "{state:?} arity={arity}: {member} must seek the requested definition: {plan:?}"
                    );
                }
                assert!(
                    plan.iter().any(|row| row.starts_with("SCAN head")),
                    "{state:?} arity={arity}: projection must consume requested heads: {plan:?}"
                );
                for alias in [
                    "seed_mount",
                    "child",
                    "wrapper",
                    "element",
                    "sibling",
                    "alias_type",
                    "alias_member",
                    "alias",
                    "literal",
                ] {
                    assert!(
                        !plan
                            .iter()
                            .any(|row| row.starts_with(&format!("SCAN {alias} "))),
                        "{state:?} arity={arity}: unexpected {alias} scan: {plan:?}"
                    );
                }
            }
        }
    }

    /// #16579: the typed alias projection must not rescan the workspace alias
    /// or package-member tables, and its transfer edge must use the
    /// `(blob_id, target_slot)` index rather than the primary-key blob prefix.
    /// The `literal_type` join stays unpinned so SQLite can reach the transfer
    /// through `alias_type.slot` in both planner-statistics states; pinning it
    /// makes the statistics-free plan fall back to the blob prefix and re-walk
    /// every transfer of the alias blob.
    #[cfg(test)]
    #[test]
    #[hardwon(
        "#16579: the Go alias member-pairs plan scanned every alias and type transfer instead of using resolution_type_transfers_target"
    )]
    fn go_alias_member_declarations_index_the_transfer_edge() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            for arity in [1, 256] {
                let mut query = pinned("go_alias_member_declarations");
                query.params[0] = rusqlite::types::Value::Text(
                    serde_json::to_string(&(0..arity).map(|key| [0, key]).collect::<Vec<_>>())
                        .unwrap(),
                );
                let plan = explain_pin(&conn, &query);
                for alias in ["alias", "alias_member", "member"] {
                    assert!(
                        !plan
                            .iter()
                            .any(|row| row.starts_with(&format!("SCAN {alias} "))),
                        "{state:?} arity={arity}: unexpected {alias} scan: {plan:?}"
                    );
                }
                let transfer = plan
                    .iter()
                    .position(|row| row.starts_with("SEARCH transfer "))
                    .unwrap_or_else(|| {
                        panic!(
                            "{state:?} arity={arity}: the transfer edge must be sought, not \
                             scanned per alias: {plan:?}"
                        )
                    });
                assert!(
                    plan[transfer].contains("resolution_type_transfers_target"),
                    "{state:?} arity={arity}: the transfer edge must use \
                     resolution_type_transfers_target: {plan:?}"
                );
                assert!(
                    plan[transfer].contains("target_slot=?"),
                    "{state:?} arity={arity}: the transfer seek must constrain target_slot: {plan:?}"
                );
                assert!(
                    !plan
                        .iter()
                        .any(|row| row.starts_with("SEARCH transfer USING PRIMARY KEY")),
                    "{state:?} arity={arity}: the transfer edge must not fall back to the \
                     primary-key blob prefix: {plan:?}"
                );
            }
        }
    }

    #[test]
    fn go_underlying_queries_seek_selected_blob_and_type_keys() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            for (name, required_index) in [
                ("go_anonymous_struct_type_id", ""),
                ("go_alias_target_shape", ""),
                (
                    "go_underlying_reference_keys",
                    "resolution_reference_lookup_identities_identity",
                ),
                (
                    "go_underlying_owners_for_reference",
                    "resolution_underlying_types_slot",
                ),
                (
                    "go_parenthesized_parent_types",
                    "source_go_type_children_fk_child_id",
                ),
                (
                    "go_type_declaration_owners_for_type_id",
                    "source_go_type_declarations_fk_type_id",
                ),
                (
                    "go_has_alias_owner_for_type_id",
                    "source_go_aliases_fk_target_type_id",
                ),
                (
                    "go_blob_aliases_page",
                    "PRIMARY KEY (blob_id=? AND declaration_id>?)",
                ),
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                eprintln!("{state:?} {name}: {plan:?}");
                assert!(
                    !plan.iter().any(|step| step.contains("AUTOMATIC")),
                    "{state:?} {name}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|step| {
                        step.contains("USE TEMP B-TREE FOR ORDER BY")
                            || step.contains("USE TEMP B-TREE FOR DISTINCT")
                    }),
                    "{state:?} {name}: {plan:?}"
                );
                assert!(
                    plan.iter()
                        .any(|step| step.contains("SEARCH") && step.contains("blob_id=?")),
                    "{state:?} {name}: {plan:?}"
                );
                if !required_index.is_empty() {
                    assert!(
                        plan.iter().any(|step| {
                            step.contains("SEARCH") && step.contains(required_index)
                        }),
                        "{state:?} {name}: expected {required_index}: {plan:?}"
                    );
                }
                let required_seek = match name {
                    "go_parenthesized_parent_types" => Some((
                        "source_go_type_children_fk_child_id",
                        "child_id=? AND blob_id=? AND (type_id,ordinal)>(?,?)",
                    )),
                    "go_type_declaration_owners_for_type_id" => Some((
                        "source_go_type_declarations_fk_type_id",
                        "type_id=? AND blob_id=? AND declaration_id>?",
                    )),
                    "go_has_alias_owner_for_type_id" => Some((
                        "source_go_aliases_fk_target_type_id",
                        "target_type_id=? AND blob_id=?",
                    )),
                    _ => None,
                };
                if let Some((index, predicate)) = required_seek {
                    assert!(
                        plan.iter().any(|step| {
                            step.contains("SEARCH")
                                && step.contains(index)
                                && step.contains(predicate)
                        }),
                        "{state:?} {name}: expected {index} with {predicate} on one SEARCH step: {plan:?}"
                    );
                }
                if name == "go_underlying_owners_for_reference" {
                    assert!(
                        !plan.iter().any(|step| step.contains("SCAN underlying")
                            || step.contains("json_each")
                            || step.contains("json_tree")),
                        "{state:?} {plan:?}"
                    );
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#16491: hierarchy alias readers scanned all file members per alias head")]
    fn go_hierarchy_alias_pairs_seek_spelling_and_member_lookup() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            for name in [
                "go_unprojected_interface_method",
                "go_unprojected_interface_method_unexcluded",
                "go_method_interface_owners",
                "go_interface_owner_for_method",
                "go_hierarchy_method_identity",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                for required in [
                    "SEARCH alias_identity USING COVERING INDEX resolution_identities_spelling (spelling=?)",
                    "SEARCH alias_lookup USING COVERING INDEX resolution_semantic_catalog_shared_identity (shared_identity=? AND blob_id=?)",
                    "SEARCH alias_member USING INDEX resolution_package_members_lookup (blob_id=? AND lookup_key=?)",
                ] {
                    assert!(
                        plan.iter().any(|row| row.contains(required)),
                        "{state:?} {name}: expected {required}: {plan:?}"
                    );
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn relocated_language_read_plans_use_populated_keys() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute_fixture(|conn| {
            prepare_pin_context(conn);
            let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(crate::analyzer::Language::Rust);
            conn.execute_batch("PRAGMA foreign_keys=OFF;
                INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,'1111111111111111111111111111111111111111','rust',0),(2,'2222222222222222222222222222222222222222','python',0);").unwrap();
            conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version) VALUES(1,'rust',0,'',0,0,0,0,0,0,0,0,1,?1)", [identity.facts_version]).unwrap();
            conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(1,?1,?2,0,0,0,0,0,0,0,1,0,'building')", rusqlite::params![identity.facts_version, identity.witness.as_ref().map(|w| w.as_slice())]).unwrap();
            conn.execute_batch("INSERT INTO source_rust_manifests VALUES(1,1,0,0,0,0,2,3,0,1,1,1,1,0,0,1);
                INSERT INTO source_rust_item_contexts VALUES(1,0,0,NULL,NULL,0,0,0,0,NULL);
                INSERT INTO source_rust_module_scopes VALUES(1,0,NULL,NULL,'',1,NULL);
                INSERT INTO source_rust_module_inventory VALUES(1,0,0,NULL,'');
                INSERT INTO source_rust_inner_attributes VALUES(1,0,'cfg','[]');
                UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1;
                INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state) VALUES(1,'python','python_environment',zeroblob(32),zeroblob(32),'plan',zeroblob(32),1,'building');
                UPDATE resolution_unit_summaries SET output_digest=zeroblob(32),publication_state='complete' WHERE summary_id=1;
                INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,2,'main.py','source');
                INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path) VALUES(0,2,'python','main.py');
                INSERT INTO python_member_sites(blob_id,site,scope,start_byte,end_byte) VALUES(2,0,0,0,4);
                INSERT INTO python_member_operations(id,blob_id,site,name_site,form,effect,name_kind) VALUES(1,2,0,0,0,0,1);
                INSERT INTO python_member_operation_names VALUES(1,0,'prefix');
            ").unwrap();
            let digest = vec![1u8;32];
            let workspace = "a".repeat(64);
            conn.execute("INSERT INTO go_context_selections VALUES(1,?1,'go',1,?2,'','',?2,?2)",rusqlite::params![workspace,digest]).unwrap();
            conn.execute("INSERT INTO go_context_publications(selection_id,workspace_id,lang,generation,valid_from,input_digest,publication_digest,complete,gaps) VALUES(1,?1,'go',1,1,?2,?2,1,jsonb('[]'))",rusqlite::params![workspace,digest]).unwrap();
            conn.execute("INSERT INTO temp.selected_rust_unit_closure VALUES(?1,?1,1,?2,1)",rusqlite::params![digest,workspace]).unwrap();
            for state in PlannerStatisticsState::BOTH {
                state.install(conn);
                for name in ["python_unknown_name_reads", "rust_route_fact_published", "rust_route_inner_attributes", "selected_rust_unit_closure", "go_base_profile_digest", "go_native_prior_heads"] {
                    let query = pinned(name);
                    let plan = explain_pin(conn, &query);
                    assert!(plan.iter().any(|step| step.starts_with("SEARCH")), "{state} {name}: {plan:?}");
                    assert!(!plan.iter().any(|step| step.contains("AUTOMATIC") || (step.starts_with("SCAN ") && !step.starts_with("SCAN CONSTANT ROW"))), "{state} {name}: {plan:?}");
                    if name == "rust_route_fact_published" {
                        assert!(plan.iter().any(|step| step.starts_with("SEARCH format EXISTS USING PRIMARY KEY")), "{state} {name}: format witness must use a primary-key seek: {plan:?}");
                    }
                    let mut statement = conn.prepare(&query.sql).unwrap();
                    let mut rows = statement.query(rusqlite::params_from_iter(&query.params)).unwrap();
                    let row = rows.next().unwrap().unwrap();
                    match name {
                        "rust_route_fact_published" => assert!(row.get::<_,bool>(0).unwrap(), "{state}: publication witness"),
                        "python_unknown_name_reads" => assert_eq!(row.get::<_,String>(0).unwrap(), "main.py", "{state}"),
                        "rust_route_inner_attributes" => assert_eq!(row.get::<_,String>(0).unwrap(), "cfg", "{state}"),
                        _ => assert_eq!(row.get::<_,Vec<u8>>(0).unwrap(), digest, "{state} {name}"),
                    }
                    assert!(rows.next().unwrap().is_none(), "{state} {name}: exactly one selected row");
                }
            }
        });
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#15927: source arena reads lacked production query plan pins")]
    fn source_arena_reads_seek_primary_keys() {
        let store = AnalyzerStore::open_ephemeral().expect("open planner store");
        let conn = store.conn.lock().expect("store mutex");
        prepare_pin_context(&conn);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, table) in [
                ("js_ts_source_arena", "source_js_ts_arenas"),
                ("php_source_arena", "source_php_arenas"),
                ("python_source_arena", "source_python_arenas"),
                ("ruby_source_arena", "source_ruby_arenas"),
                ("java_source_arena", "source_java_arenas"),
                ("scala_source_arena", "source_scala_arenas"),
            ] {
                let query = pinned(name);
                let plan = explain_pin(&conn, &query);
                assert!(
                    plan.iter()
                        .any(|step| step.contains(&format!("SEARCH {table} "))
                            && step.contains("PRIMARY KEY")),
                    "{state} {name} must seek the arena primary key: {plan:?}"
                );
                assert!(
                    !plan
                        .iter()
                        .any(|step| step.starts_with(&format!("SCAN {table}"))
                            || step.contains("AUTOMATIC")
                            || step.contains("TEMP B-TREE")),
                    "{state} {name} must not scan the arena or create temporary indexes: {plan:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#20265: correlated placement proofs scanned walk rows for each summary")]
    fn rust_active_placed_modules_seek_walk_rows_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_active_placed_modules"));
            for (alias, count) in [("parent_row", 2), ("child_row", 1)] {
                let seek =
                    format!("SEARCH {alias} USING PRIMARY KEY (summary_id=? AND walk_ordinal=?)");
                assert_eq!(
                    plan.iter().filter(|step| step.starts_with(&seek)).count(),
                    count,
                    "{state}: {plan:#?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3737: Rust surface write guards seek the blob primary key")]
    fn rust_surface_blob_guard_uses_primary_key() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_surface_blob_oid"));
            assert!(
                plan.iter()
                    .any(|line| line.contains("SEARCH blobs USING INTEGER PRIMARY KEY")),
                "{state:?}: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.contains("SCAN blobs")),
                "{state:?}: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3737: Rust blob consumer checks must seek the member, seal and mount indexes")]
    fn rust_blob_consumer_guards_use_indexes() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            state.install(&conn);
            let exists = explain_pin(&conn, &pinned("rust_blob_exists"));
            assert!(
                exists
                    .iter()
                    .any(|line| line.contains("SEARCH blobs") && line.contains("blob_oid")),
                "{state:?}: {exists:?}"
            );
            let carried = explain_pin(&conn, &pinned("rust_blob_carried_consumers"));
            for index in [
                "resolution_unit_summary_members_blob",
                "rust_placement_root_route_seals_blob",
            ] {
                assert!(
                    carried
                        .iter()
                        .any(|line| line.contains("SEARCH") && line.contains(index)),
                    "{state:?}: {carried:?}"
                );
            }
            let mounts = explain_pin(&conn, &pinned("rust_blob_mounted_workspaces"));
            assert!(
                mounts.iter().any(|line| line.contains("SEARCH")
                    && line.contains("idx_workspace_file_versions_blob_root")),
                "{state:?}: {mounts:?}"
            );
        }
    }

    #[test]
    fn every_pinned_query_plans_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
            state.install(&conn);
            if state == PlannerStatisticsState::Representative {
                assert!(
                    planner_statistics_row_count(&conn).expect("stat1 rows") > 0,
                    "the captured statistics must name tables this schema has"
                );
            }
            for query in pinned_queries() {
                let plan = explain_pin(&conn, &query);
                if query.name == "rust_inactive_paths" {
                    assert!(
                        plan.iter().any(|line| line.contains("SEARCH input USING")
                            && line.contains("resolution_unit_summary_input_files_path")
                            && line.contains("rel_path=?")),
                        "{state:?}: candidate paths must seek the input path index: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|line| line.contains("SEARCH gap USING")
                            && line.contains("summary_id=?")),
                        "{state:?}: gaps must seek touched summaries: {plan:?}"
                    );
                    assert!(
                        !plan.iter().any(|line| line.contains("SCAN gap")),
                        "{state:?}: no workspace-wide gap scans: {plan:?}"
                    );
                }

                if query.name.starts_with("rust_root_source_") {
                    assert!(
                        plan.iter()
                            .all(|step| !step.starts_with("SCAN ") && !step.contains("AUTOMATIC")),
                        "{state} {} must seek per-blob source inputs: {plan:?}",
                        query.name
                    );
                }
                if query.name == "rust_barrier_direct_dependents"
                    || query.name == "rust_barrier_prepared_dependents"
                    || query.name.starts_with("rust_barrier_consumed_readers_")
                {
                    let indexes: &[&str] = match query.name.as_str() {
                        "rust_barrier_direct_dependents" => &[
                            "resolution_unit_summary_dependencies_unit",
                            "resolution_unit_summary_versions_summary",
                        ],
                        "rust_barrier_prepared_dependents" => {
                            &["rust_schedule_dependencies_dependency"]
                        }
                        _ => &[
                            "resolution_unit_summary_consumed_units_reverse",
                            "resolution_unit_summary_versions_summary",
                        ],
                    };
                    for index in indexes {
                        assert!(
                            plan.iter()
                                .any(|step| step.starts_with("SEARCH") && step.contains(index)),
                            "{state} {} must seek {index}: {plan:?}",
                            query.name
                        );
                    }
                    assert!(
                        !plan.iter().any(|step| step.starts_with("SCAN summary")),
                        "{state} {} must visit summaries by the moved provider key: {plan:?}",
                        query.name
                    );
                }
                if matches!(
                    query.name.as_str(),
                    "unit_summary_find_by_summary_digest"
                        | "unit_summary_open_candidate"
                        | "unit_summary_other_candidates"
                ) {
                    assert!(
                        plan.iter().all(|step| {
                            !step.starts_with("SCAN candidate")
                                && !step.starts_with("SCAN resolution_unit_summary_consumed_units")
                        }),
                        "{state} unit-summary candidate lookup must not scan summaries or consumed units: {plan:?}"
                    );
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH candidate USING")),
                        "{state} unit-summary candidate lookup must use a keyed search: {plan:?}"
                    );
                }
                if query.name == "rust_historical_summaries_covered" {
                    // Historical recovery certifies the revision's roster from
                    // exact receipt and binding seeks, then probes admitted
                    // summaries by unit; it scans no table.
                    assert!(
                        plan.iter()
                            .any(|step| step.contains("rust_unit_manifest_bindings")
                                && (step.starts_with("SEARCH") || step.contains("USING INDEX"))),
                        "{state} historical coverage must seek the bindings: {plan:?}"
                    );
                    assert!(
                        plan.iter()
                            .all(|step| step == "SCAN CONSTANT ROW" || !step.starts_with("SCAN ")),
                        "{state} historical coverage must not scan: {plan:?}"
                    );
                }
                if query.name == "unit_summary_consumed_units_current" {
                    assert!(
                        plan.iter().any(|step| {
                            // The recorded set is read by the primary key's summary_id
                            // prefix; each row then probes the unit's live summary.
                            step.contains("SEARCH consumed USING PRIMARY KEY (summary_id=?")
                        }),
                        "{state} consumed-unit validation must seek the recorded set by summary primary key: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|step| !step.starts_with("SCAN consumed")),
                        "{state} consumed-unit validation must not scan recorded units: {plan:?}"
                    );
                    // An absence read is a writer marker only when it matches a
                    // workspace dependency row (#20076): one point seek on the
                    // UNIQUE(summary_id, dependency_unit_key) key per read.
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH marker USING")
                                && step.contains("(summary_id=? AND dependency_unit_key=?)")),
                        "{state} the absence marker probe must seek the dependency key: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|step| !step.starts_with("SCAN marker")
                            && !(step.contains(" marker ") && step.contains("AUTOMATIC"))),
                        "{state} the absence marker probe must not scan or build an index: {plan:?}"
                    );
                }
                if query.name == "unit_summary_other_candidates" {
                    assert!(
                        plan.iter().any(|step| {
                            step.contains("SEARCH candidate USING INDEX resolution_unit_summaries_lookup (lookup_digest=?)")
                        }),
                        "{state} candidate lookup must seek the lookup_digest index: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|step| !step.starts_with("SCAN candidate")),
                        "{state} candidate lookup must not scan summaries: {plan:?}"
                    );
                }
                let migrated_reader = matches!(
                    query.name.as_str(),
                    "unit_summary_export_point"
                        | "unit_summary_graph_join"
                        | "rust_unit_summary_export_point"
                        | "rust_unit_summary_import_graph_binding_surfaces"
                        | "rust_point_summary_importing_files"
                        | "rust_point_store_trait_impl_rows"
                        | "rust_point_store_trait_impl_spellings"
                        | "rust_point_store_traits_of_impl"
                        | "rust_copy_absence"
                        | "rust_copy_absence_question"
                ) || query
                    .name
                    .starts_with("rust_point_store_trait_impl_counterparts_");
                if migrated_reader
                    || query.name.starts_with("python_mount_shape_")
                    || query.sql.contains("selected_unit_member_mounts")
                    || query.sql.contains("selected_unit_member_paths")
                {
                    eprintln!("M2 reader {}: {plan:?}", query.name);
                    assert!(
                        plan.iter().all(|step| {
                            !step.contains("MATERIALIZE selected_unit_member_blobs")
                                && !step.contains("MATERIALIZE selected_unit_member_mounts")
                                && !step.contains("MATERIALIZE selected_unit_member_paths")
                                && !step.contains("MATERIALIZE surface_dense")
                                && !(step.contains("AUTOMATIC")
                                    && (step.contains("selected_unit_member_blobs")
                                        || step.contains("surface_dense")
                                        || step.contains("selected_unit_member_mounts")
                                        || step.contains("selected_unit_member_paths")))
                                && !step.starts_with("SCAN surface_sets")
                                && !step.starts_with("SCAN surface_ids")
                                && !step.starts_with("SCAN selected_unit_member_mounts")
                                && !step.starts_with("SCAN selected_unit_member_paths")
                        }),
                        "{state} {} must use bounded keyed translation seeks: {plan:?}",
                        query.name
                    );
                }
                if matches!(
                    query.name.as_str(),
                    "rust_inventory_unresolved" | "rust_direct_importers_for_member"
                ) {
                    for seek in [
                        "idx_workspace_file_versions_blob_root",
                        "selected_rust_unit_summaries_workspace (workspace_id=? AND generation=?)",
                        "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)",
                    ] {
                        assert!(
                            plan.iter()
                                .any(|step| step.starts_with("SEARCH ") && step.contains(seek)),
                            "{state} {} must seek {seek}: {plan:?}",
                            query.name
                        );
                    }
                    assert!(
                        plan.iter().all(|step| !step.contains("AUTOMATIC")
                            && (!step.starts_with("SCAN ")
                                || (query.name == "rust_direct_importers_for_member"
                                    && (step == "SCAN names"
                                        || step == "SCAN segment"
                                        || step.starts_with("SCAN name VIRTUAL TABLE"))))),
                        "{state} {} must seek from demand keys: {plan:?}",
                        query.name
                    );
                }
                if query.name == "rust_point_unresolved_trait_impl_files" {
                    for index in [
                        "rust_resolution_unit_summary_trait_endpoints_surface_unresolved",
                        "resolution_rust_structural_trait_impls_spelling",
                        "idx_workspace_file_versions_snapshot_kind",
                        "idx_workspace_file_versions_blob_root",
                        "selected_rust_unit_summaries_workspace (workspace_id=? AND generation=?)",
                        "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)",
                    ] {
                        assert!(
                            plan.iter()
                                .any(|step| step.starts_with("SEARCH ") && step.contains(index)),
                            "{state}: Rust impl inventory must seek {index}: {plan:?}"
                        );
                    }
                    assert!(
                        plan.iter()
                            .all(|step| !step.starts_with("SCAN ") && !step.contains("AUTOMATIC")),
                        "{state}: Rust impl inventory must use keyed seeks: {plan:?}"
                    );
                }
                if matches!(
                    query.name.as_str(),
                    "rust_published_export"
                        | "rust_reverse_exports"
                        | "rust_copy_absence"
                        | "rust_copy_absence_question"
                        | "rust_drop_inventory_answer"
                        | "rust_drop_inventory_question"
                        | "rust_receiver_impl_targets"
                        | "rust_deferred_receiver_census"
                        | "rust_deferred_inherent_subjects"
                ) {
                    assert!(
                        plan.iter().all(|step| !step.contains("AUTOMATIC")),
                        "{state} {} must use explicit indexes: {plan:?}",
                        query.name
                    );
                }
                if query.name.starts_with("definition_inventory_") {
                    assert!(
                        plan.iter().all(|step| !step.contains("AUTOMATIC")
                            && ![
                                "rows",
                                "fv",
                                "unknown",
                                "refusals",
                                "code_units",
                                "workspace_file_versions",
                                // The blob deletes cascade into the name rows
                                // through a foreign key; an unindexed blob_id
                                // would scan them once per deleted blob.
                                "workspace_file_definition_name_rows"
                            ]
                            .iter()
                            .any(|table| step.starts_with(&format!("SCAN {table}")))),
                        "{state} {}: {plan:?}",
                        query.name
                    );
                    let required = match query.name.as_str() {
                        // Equality seeks visit only open versions; the second
                        // file arm ranges over versions closed after selection.
                        "definition_inventory_unknown_0" | "definition_inventory_refillable" => {
                            Some(
                                "idx_workspace_file_definition_inventory_unknown \
                                 (lang=? AND workspace_id=? AND generation=? AND valid_until=?)",
                            )
                        }
                        "definition_inventory_unknown_1" => Some(
                            "idx_workspace_file_definition_inventory_unknown \
                             (lang=? AND workspace_id=? AND generation=? AND valid_until>?)",
                        ),
                        // The refusal seek leads with the selected revision's
                        // workspace, language and generation: the primary key.
                        "definition_inventory_unknown_3" => Some("SEARCH refusals USING"),
                        "definition_inventory_promote_file" => Some("INTEGER PRIMARY KEY"),
                        "definition_inventory_promote_blob"
                        | "definition_inventory_demote_blob"
                        | "definition_inventory_withdraw_names" => {
                            Some("idx_workspace_file_versions_blob_root")
                        }
                        _ => None,
                    };
                    if let Some(required) = required {
                        assert!(
                            plan.iter().any(|step| step.contains(required)),
                            "{state} {}: {plan:?}",
                            query.name
                        );
                    }
                    if query.name.starts_with("definition_inventory_candidate_") {
                        assert!(
                            plan.iter()
                                .any(|step| step.starts_with("SEARCH rows USING")),
                            "{state} {}: {plan:?}",
                            query.name
                        );
                    }
                    eprintln!("{state} {}: {plan:?}", query.name);
                }
                if query.name == "rust_unenumerable_member_dispatch" {
                    assert!(
                        plan.iter().any(|detail| detail.contains(
                            "SEARCH resolution_contract_references USING PRIMARY KEY (blob_id=? AND definition=?)"
                        )),
                        "{state}: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|detail| !detail.contains("AUTOMATIC")
                            && !detail.starts_with("SCAN resolution_contract_references")),
                        "{state}: {plan:?}"
                    );
                }
                if query.name == "rust_unit_summary_package_members" {
                    assert!(
                        plan.iter()
                            .any(|detail| detail.contains("SEARCH versions USING PRIMARY KEY")),
                        "{state} package-member lookup must seek live summary versions: {plan:?}"
                    );
                    assert!(
                        plan.iter()
                            .any(|detail| detail.contains("SEARCH members USING PRIMARY KEY")),
                        "{state} package-member lookup must seek summary members: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|detail| {
                            !detail.contains("AUTOMATIC")
                                && !detail.contains("TEMP B-TREE")
                                && !detail.starts_with("SCAN versions")
                                && !detail.starts_with("SCAN members")
                                && !detail.starts_with("SCAN contexts")
                                && !detail.starts_with("SCAN naming")
                        }),
                        "{state} package-member lookup must not scan unbounded rows or build planner state: {plan:?}"
                    );
                }
                if query.name == "rust_unit_summary_cargo_routes" {
                    assert!(
                        plan.iter().any(|detail| {
                            detail.contains("resolution_unit_summary_versions_open")
                                || detail
                                    .contains("sqlite_autoindex_resolution_unit_summary_versions_1")
                                || detail.contains("SEARCH versions USING PRIMARY KEY")
                        }),
                        "{state} Cargo-route lookup must seek selected summary versions: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|detail| {
                            detail.contains("SEARCH parent_member USING")
                                && detail.contains("PRIMARY KEY")
                        }),
                        "{state} Cargo-route lookup must seek the parent root member by summary: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|detail| {
                            detail.contains("SEARCH child_versions USING PRIMARY KEY")
                        }),
                        "{state} Cargo-route lookup must seek the live dependency summary by unit key: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|detail| {
                            detail.contains("SEARCH child_member USING")
                                && detail.contains("PRIMARY KEY")
                        }),
                        "{state} Cargo-route lookup must seek the child root member by summary: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|detail| {
                            detail.contains("SEARCH parent_file USING")
                                && (detail.contains("idx_workspace_file_versions_snapshot_kind")
                                    || detail
                                        .contains("sqlite_autoindex_workspace_file_versions_1"))
                        }),
                        "{state} Cargo-route lookup must seek the parent's live root file version: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|detail| {
                            detail.contains("SEARCH child_file USING")
                                && (detail.contains("idx_workspace_file_versions_snapshot_kind")
                                    || detail
                                        .contains("sqlite_autoindex_workspace_file_versions_1"))
                        }),
                        "{state} Cargo-route lookup must seek the dependency's live root file version: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|detail| {
                            detail.contains("SEARCH dependencies USING")
                                && detail.contains("PRIMARY KEY")
                        }),
                        "{state} Cargo-route lookup must seek dependency rows by summary: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|detail| {
                            detail.contains("resolution_unit_summary_dependency_names_ordinal")
                        }),
                        "{state} Cargo-route lookup must seek dependency names by ordinal: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|detail| {
                            !detail.contains("AUTOMATIC")
                                && !detail.contains("TEMP B-TREE")
                                && !detail.starts_with("SCAN versions")
                                && !detail.starts_with("SCAN members")
                                && !detail.starts_with("SCAN dependencies")
                                && !detail.starts_with("SCAN dependency_names")
                                && !detail.starts_with("SCAN parent_member")
                                && !detail.starts_with("SCAN child_member")
                                && !detail.starts_with("SCAN child_versions")
                                && !detail.starts_with("SCAN parent_file")
                                && !detail.starts_with("SCAN child_file")
                        }),
                        "{state} Cargo-route lookup must not scan unbounded base rows or create indexes: {plan:?}"
                    );
                }
                if RUST_MACRO_WALK_QUERIES.contains(&query.name.as_str()) {
                    // A query reads its source path through the selected mount, or
                    // through the selected file version of the persisted path when
                    // it never reads a mount (the child-module walk).
                    assert!(
                        plan.iter().any(|detail| detail
                            .contains("sqlite_autoindex_selected_resolution_mounts_2")
                            || detail.contains("idx_workspace_file_versions_snapshot_kind")
                            || detail.contains("sqlite_autoindex_workspace_file_versions_1 (workspace_id=? AND lang=? AND generation=? AND input_kind=? AND rel_path=?)")),
                        "{state} {} must seek its selected source path: {plan:?}",
                        query.name
                    );
                    // Membership is a bounded keyed seek: by selected blob, by
                    // summary when the query reaches members through the
                    // selected file version, or by rel_path when it reaches
                    // them through a selected mount. The path index is
                    // (rel_path, summary_id), so the equality seek touches only
                    // the member rows of summaries that include that path.
                    // #11519 moved the macro-walk readers onto this path after
                    // retiring their blob-keyed membership seek.
                    assert!(
                        plan.iter().any(|detail| {
                            detail.contains("resolution_unit_summary_members_blob")
                                || detail
                                    .contains("resolution_unit_summary_members_path (rel_path=?")
                                || detail
                                    .contains("SEARCH members USING PRIMARY KEY (summary_id=?)")
                        }),
                        "{state} {} must seek summary membership by a key: {plan:?}",
                        query.name
                    );
                    assert!(
                        plan.iter().all(|detail| !detail.contains("AUTOMATIC")),
                        "{state} {} must not create an automatic index: {plan:?}",
                        query.name
                    );
                    assert!(
                        plan.iter().all(|detail| {
                            !detail.starts_with("SCAN child ")
                                && !detail.starts_with("SCAN parent ")
                                && !detail.starts_with("SCAN included ")
                                && !detail.starts_with("SCAN host ")
                                && !detail.starts_with("SCAN child_member ")
                                && !detail.starts_with("SCAN host_member ")
                                && !detail.starts_with("SCAN included_member ")
                        }),
                        "{state} {} must not scan Rust summary rows: {plan:?}",
                        query.name
                    );
                }
                if matches!(
                    query.name.as_str(),
                    "rust_macro_input_exists"
                        | "rust_macro_invocation_input"
                        | "rust_macro_invocation_tokens"
                ) {
                    let seek = if query.name == "rust_macro_invocation_tokens" {
                        "SEARCH source_rust_macro_input_tokens USING PRIMARY KEY (blob_id=? AND invocation_occurrence_id=?)"
                    } else {
                        "SEARCH source_rust_macro_inputs USING PRIMARY KEY (blob_id=?)"
                    };
                    assert!(
                        plan.iter().any(|detail| detail.contains(seek)),
                        "{state} {} must seek its source rows by their key: {plan:?}",
                        query.name
                    );
                    assert!(
                        plan.iter().all(|detail| {
                            (!detail.starts_with("SCAN ") || detail == "SCAN CONSTANT ROW")
                                && !detail.contains("AUTOMATIC")
                                && !detail.contains("TEMP B-TREE")
                        }),
                        "{state} {} must not scan macro source rows or create indexes: {plan:?}",
                        query.name
                    );
                }
                if plan.is_empty() {
                    // SQLite emits no QUERY PLAN rows for a VALUES insert
                    // without a lookup. Still require executable VM bytecode
                    // for the exact registered statement and bindings.
                    let mut statement = conn.prepare(&format!("EXPLAIN {}", query.sql)).unwrap();
                    let mut bytecode = statement
                        .query(rusqlite::params_from_iter(query.params.iter()))
                        .unwrap();
                    assert!(
                        bytecode.next().unwrap().is_some(),
                        "pinned query {} has neither a query plan nor bytecode {state}",
                        query.name
                    );
                }
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#15352: a LEFT JOIN materialized every Rust import segment instead of seeking the selected import"
    )]
    fn rust_reference_import_root_seeks_import_segments_under_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_reference_import_root"));
            eprintln!("{state}: {plan:#?}");
            assert!(
                !plan.iter().any(|detail| detail
                    .contains("MATERIALIZE source_rust_import_module_segments")
                    || detail.starts_with("SCAN target")
                    || detail.contains("AUTOMATIC")),
                "{state}: import segments must not materialize, scan targets, or use automatic indexes: {plan:#?}"
            );
            assert!(
                plan.iter().any(
                    |detail| detail.starts_with("SEARCH target USING PRIMARY KEY")
                        && detail.contains("blob_id=? AND ordinal=?")
                ),
                "{state}: import target must be sought by key: {plan:#?}"
            );
            assert!(
                plan.iter().any(
                    |detail| detail.starts_with("SEARCH segment USING PRIMARY KEY")
                        && detail.contains("blob_id=? AND import_id=? AND ordinal=?")
                ),
                "{state}: first import segment must be sought by key: {plan:#?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn rust_reference_declares_local_name_seeks_summary_rows_under_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_reference_declares_local_name"));
            eprintln!("{state}: {plan:#?}");
            for seek in [
                "SEARCH item USING COVERING INDEX rust_summary_decl_export_surface_endpoint (summary_id=? AND module_path=? AND namespace=? AND name=?)",
                "SEARCH bound USING COVERING INDEX rust_resolution_unit_summary_effective_bindings_module_name (summary_id=? AND module_path=? AND name=? AND namespace=?)",
                "SEARCH route USING COVERING INDEX rust_resolution_unit_summary_import_routes_module_scope (summary_id=? AND module_path=?)",
            ] {
                assert!(
                    plan.iter().any(|step| step == seek),
                    "{state} missing {seek:?}: {plan:#?}"
                );
            }
            assert!(
                !plan.iter().any(
                    |step| (step.starts_with("SCAN ") && step != "SCAN CONSTANT ROW")
                        || step.contains("AUTOMATIC")
                        || step.contains("CO-ROUTINE")
                        || step.contains("MATERIALIZE")
                        || step.contains("TEMP B-TREE")
                ),
                "{state}: {plan:#?}"
            );
        }
    }

    #[test]
    fn rust_trait_import_aliases_seek_blob_with_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_trait_import_aliases"));
            eprintln!("{state}: {plan:#?}");
            assert!(
                plan.iter()
                    .any(|step| step.starts_with("SEARCH target USING PRIMARY KEY")
                        && step.contains("blob_id=?")),
                "{state}: {plan:#?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|step| step.contains("MATERIALIZE source_rust_import_targets")),
                "{state}: {plan:#?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#15957: the glob sources read left-joined the import-target view, so each statement materialized and scanned every import target in the store"
    )]
    fn rust_reference_glob_sources_seek_import_targets_by_key_under_both_statistics_states() {
        // Plan both states before asserting, so a failure reports both.
        let plans = PlannerStatisticsState::BOTH.map(|state| {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("rust_reference_glob_sources"));
            eprintln!("{state}: {plan:#?}");
            (state, plan)
        });
        for (state, plan) in plans {
            assert!(
                !plan.iter().any(
                    |step| step.contains("MATERIALIZE source_rust_import_targets")
                        || step.contains("idx_rust_import_targets_module")
                        || step.starts_with("SCAN target")
                        || step.contains("AUTOMATIC COVERING INDEX (blob_id=? AND ordinal=?)")
                        || step.contains("BLOOM FILTER ON import")
                ),
                "{state}: the import-target view must not be materialized or scanned: {plan:#?}"
            );
            assert!(
                plan.iter()
                    .any(|step| step.starts_with("SEARCH target USING PRIMARY KEY")
                        && step.contains("blob_id=? AND ordinal=?")),
                "{state}: import targets must be sought by key: {plan:#?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn go_reverse_qualified_import_seeks_binders_and_package_unit_keys_under_both_statistics_states()
     {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("go_reverse_qualified_import"));
            assert!(
                plan.iter().any(|detail| {
                    detail.contains("SEARCH binder USING INDEX resolution_go_package_imports_scope")
                        && detail.contains("blob_id=?")
                        && detail.contains("file_scope_key=?")
                }),
                "{state} qualified import binding must seek by caller blob and file Scope: {plan:?}"
            );
            assert!(
                plan.iter().any(|detail| {
                    detail
                        .contains("SEARCH target_package USING INDEX go_package_instances_unit_key")
                        && detail.contains("context_id=? AND unit_key=?")
                }),
                "{state} qualified import target must seek its stored package unit key: {plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|detail| detail.starts_with("SCAN target_package")),
                "{state} qualified import must not scan the context's packages: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn go_reverse_inventory_seeks_test_variants_and_membership_keys_under_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("go_reverse_inventory_complete"));
            assert!(
                plan.iter().any(|detail| {
                    detail.contains("SEARCH test_package USING INDEX go_package_instances_for_test")
                        && detail.contains("context_id=? AND for_test=?")
                }),
                "{state} candidate target must seek test variants by their for-test path: {plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|detail| detail.starts_with("SCAN test_package")),
                "{state} candidate target must not scan the context's packages: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn go_and_python_liveness_gate_probes_members_by_key_under_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            for name in [
                "unit_summary_live_version",
                "python_unit_summary_live_version",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                // Each member's recorded input is compared by indexed probes: the
                // member rows by summary, the selected file version by path, the
                // blob and its surface set by key. A scan of any of them would
                // make a point read cost the size of the store.
                for needle in [
                    "SEARCH recorded USING PRIMARY KEY (summary_id=?)",
                    "idx_workspace_file_versions_snapshot_kind",
                    "SEARCH sets USING COVERING INDEX sqlite_autoindex_surface_sets_1",
                ] {
                    assert!(
                        plan.iter().any(|detail| detail.contains(needle)),
                        "{state} {name} gate must probe {needle}: {plan:?}"
                    );
                }
                assert!(
                    plan.iter().all(|detail| {
                        !["recorded", "files", "blobs", "sets"]
                            .iter()
                            .any(|table| detail.starts_with(&format!("SCAN {table}")))
                            && !detail.contains("AUTOMATIC")
                            && !detail.contains("MATERIALIZE")
                    }),
                    "{state} {name} gate must stay indexed: {plan:?}"
                );
            }
        }
    }

    #[cfg(test)]
    #[hardwon("cfb70fbdaf89: the lexical walk read every node of the blob for each candidate site")]
    #[test]
    fn reference_local_path_evidence_seeks_walk_scopes_by_key_under_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let spelling = explain_pin(&conn, &pinned("prefix_scope_spelling"));
            assert!(
                spelling.iter().any(|detail| {
                    detail.contains("SEARCH main.resolution_identities USING INTEGER PRIMARY KEY")
                }),
                "{state} prefix spelling must seek by identity: {spelling:?}"
            );
            let plan = explain_pin(&conn, &pinned("reference_local_path_evidence"));
            assert!(
                plan.iter().any(|detail| {
                    detail == "SEARCH scope USING PRIMARY KEY (blob_id=? AND local_key=?)"
                }),
                "{state} lexical walk must seek each scope node by its key: {plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|detail| detail == "SEARCH scope USING PRIMARY KEY (blob_id=?)"),
                "{state} lexical walk must not read every node of the blob per site: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn go_binding_receiver_anchor_seeks_declaration_type_under_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("go_point_binding_receiver_anchor"));
            assert!(
                plan.iter().any(|detail| {
                    detail.contains(
                        "SEARCH declaration USING COVERING INDEX source_declarations_name_range",
                    ) && detail.contains("blob_id=? AND name_start_byte=? AND name_end_byte=?")
                }),
                "{state} Go binding anchor must seek the selected declaration range: {plan:?}"
            );
            assert!(
                plan.iter().any(|detail| {
                    detail.contains("SEARCH bridge USING COVERING INDEX source_native_declaration_bridges_declaration")
                }),
                "{state} Go binding anchor must seek the declaration bridge: {plan:?}"
            );
            assert!(
                plan.iter().any(|detail| {
                    detail.contains("SEARCH declared USING PRIMARY KEY")
                        && detail.contains("blob_id=? AND definition=?")
                }),
                "{state} Go binding anchor must seek declared type rows: {plan:?}"
            );
            assert!(
                !plan.iter().any(|detail| {
                    detail == "SCAN declaration"
                        || detail == "SCAN bridge"
                        || detail == "SCAN declared"
                }),
                "{state} Go binding anchor must not scan persisted rows: {plan:?}"
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn go_rename_conflict_queries_use_keyed_bundle_and_summary_seeks_under_both_statistics_states()
    {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);

            let local = explain_pin(&conn, &pinned("go_rename_local_name_conflict"));
            assert!(
                local
                    .iter()
                    .any(|detail| detail.contains("resolution_paths_forward")),
                "{state} local rename collision must seek scope paths: {local:?}"
            );
            assert!(
                local.iter().any(|detail| {
                    detail.contains("SEARCH semantic USING")
                        && detail.contains("blob_id=? AND shared_identity=?")
                }),
                "{state} local rename collision must seek semantic identities: {local:?}"
            );
            assert!(
                !local.iter().any(|detail| {
                    detail == "SEARCH semantic USING PRIMARY KEY (blob_id=?)"
                        || detail == "SCAN semantic"
                }),
                "{state} local rename collision must not scan a blob's semantic catalog: {local:?}"
            );
            assert!(
                local.iter().any(|detail| {
                    detail.contains("resolution_paths_forward")
                        && detail.contains("blob_id=?")
                        && detail.contains("start_node=?")
                }),
                "{state} edited-site scope lookup must seek saved paths: {local:?}"
            );
            assert!(
                !local.iter().any(|detail| {
                    detail.starts_with("SCAN ")
                        && ["path", "endpoint", "semantic", "bridge", "declaration"]
                            .iter()
                            .any(|table| detail.starts_with(&format!("SCAN {table}")))
                }),
                "{state} batched rename scope walk must only seek stored rows: {local:?}"
            );
            for name in [
                "go_rename_target_units",
                "go_rename_exact_dots",
                "go_rename_twin",
                "go_rename_recompiled_provider",
                "go_rename_provider_test",
                "go_rename_dot_importers",
                "go_rename_import_files",
                "go_rename_declarations",
                "go_rename_named_imports",
                "go_rename_import_path",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                if name == "go_rename_recompiled_provider" {
                    assert!(
                        plan.iter()
                            .any(|line| line.contains("SEARCH provider USING")
                                && line.contains("go_package_instances_unit_key")
                                && line.contains("context_id=? AND unit_key=?")),
                        "{state} {name}: {plan:?}"
                    );
                }
                if name == "go_rename_twin" {
                    assert!(
                        plan.iter().any(|line| line.contains("SEARCH member USING")
                            && line.contains("idx_go_package_files_file_role")
                            && line.contains("rel_path=?")),
                        "{state} {name}: {plan:?}"
                    );
                }
                assert!(
                    plan.iter()
                        .all(|line| !line.contains("AUTOMATIC") && !line.contains("TEMP B-TREE")),
                    "{state} {name}: {plan:?}"
                );
            }
            let package = explain_pin(&conn, &pinned("go_rename_package_name_conflict"));
            assert!(
                package.iter().any(|detail| {
                    detail.contains("SEARCH export USING PRIMARY KEY")
                        && detail.contains("summary_id=?")
                        && detail.contains("identity_id=?")
                }),
                "{state} package rename collision must seek the summary export key: {package:?}"
            );
            let rebound = explain_pin(&conn, &pinned("go_rename_rebound_root_references"));
            assert!(
                rebound
                    .iter()
                    .any(|detail| detail.contains("resolution_paths_root_terminal")),
                "{state} rebind check must seek root-terminal paths: {rebound:?}"
            );
        }
    }

    #[test]
    fn python_environment_snapshot_inputs_seek_populated_relations_under_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute(|conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            for workspace in ["e".repeat(64), "f".repeat(64)] {
                for ordinal in 1..=16 {
                    let oid = format!("{ordinal:040x}");
                    conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'python',0,?2,?3,?4,1)", rusqlite::params![workspace,format!("pkg{ordinal}/model.py"),oid,"0".repeat(64)]).unwrap();
                    for name in brokk_bifrost_python::declarations::PYTHON_CONFIGURATION_INPUT_NAMES.into_iter().chain(["x_init__.py"]) {
                        conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,file_present) VALUES(?1,'python',0,?2,?3,'configuration',1,1)", rusqlite::params![workspace,format!("pkg{ordinal}/{name}"),oid]).unwrap();
                    }
                    conn.execute("INSERT OR IGNORE INTO workspace_input_sources VALUES(?1,?2)", rusqlite::params![oid,b"[tool.setuptools.packages.find]\nwhere = ['.']\n".as_slice()]).unwrap();
                }
                let runtime_oid = "f".repeat(40);
                conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,file_present) VALUES(?1,'python',0,'.bifrost/python-runtime-selection.json',?2,'configuration',1,1)", rusqlite::params![workspace,runtime_oid]).unwrap();
                conn.execute("INSERT OR IGNORE INTO workspace_input_sources VALUES(?1,?2)", rusqlite::params![runtime_oid,br#"{"version":1}"#.as_slice()]).unwrap();
            }
            let query = pinned("python_environment_snapshot_inputs");
            let mut plans = Vec::new();
            for state in PlannerStatisticsState::BOTH {
                state.install(conn);
                let plan = explain_pin(conn, &query);
                eprintln!("{state} {}: {plan:#?}", query.name);
                let mut statement = conn.prepare(&query.sql).unwrap();
                let rows = statement.query_map(rusqlite::params_from_iter(&query.params), |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,Option<Vec<u8>>>(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                assert_eq!(rows.len(),64,"{state}: source and configuration partitions must both run: {rows:?}");
                assert_eq!(rows.iter().filter(|(_,kind,bytes)|kind == "configuration" && bytes.is_some()).count(),48,"{state}: selected configuration bytes must be read: {rows:?}");
                assert!(rows.iter().filter(|(_,kind,_)| kind == "configuration").all(|(path,_,_)| brokk_bifrost_python::declarations::PYTHON_CONFIGURATION_INPUT_NAMES.contains(&std::path::Path::new(path).file_name().unwrap().to_str().unwrap())), "{state}: only the shared configuration names may be selected: {rows:?}");
                plans.push((state,plan));
            }
            // Record both plans before checking properties, so a failure shows
            // whether installing corpus statistics changed the access paths.
            for (state,plan) in plans {
                assert!(plan.iter().any(|step| step.starts_with("SEARCH v USING")
                    && step.contains("workspace_id=? AND lang=? AND generation=?")
                    && (step.contains("idx_workspace_file_versions_snapshot_") || step.contains("sqlite_autoindex_workspace_file_versions_"))),
                    "{state} membership must seek its snapshot prefix: {plan:#?}");
                assert!(plan.iter().any(|step| step.starts_with("SEARCH retained USING INDEX sqlite_autoindex_workspace_input_sources_1 (content_oid=?)")),
                    "{state} configuration bytes must seek their content primary key: {plan:#?}");
                assert!(plan.iter().all(|step| !step.contains("AUTOMATIC")
                    && !["v", "retained", "workspace_file_versions", "workspace_input_sources"].iter().any(|table| step == &format!("SCAN {table}") || step.starts_with(&format!("SCAN {table} ")))),
                    "{state} snapshot inputs must not scan base tables or build automatic indexes: {plan:#?}");
            }
        });
    }

    #[test]
    fn python_member_operation_readers_seek_populated_source_relations() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute_fixture(|conn| {
            prepare_pin_context(conn);
            fill_reverse_candidate_fixture(conn);
            conn.execute_batch("UPDATE python_member_operations SET form=1,effect=1,callee_reference=site,receiver_reference=site").unwrap();
            let workspace = "e".repeat(64);
            conn.execute("INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'python',0,1)", [&workspace]).unwrap();
            // The member-operation readers translate members through
            // temp.selected_unit_member_blobs. A published summary always has
            // its header, and a selected workspace always has its revision, so
            // seed both instead of leaving the bridge empty.
            conn.execute("INSERT INTO temp.selected_workspace_revisions VALUES(?1,'python',0,1)", [&workspace]).unwrap();
            conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'python','python_environment',zeroblob(32),zeroblob(32),'plan',x'0101010101010101010101010101010101010101010101010101010101010101',1,zeroblob(32),'complete')").unwrap();
            // The staging readers see per-file facts only through the generated
            // surface views, which hold a row only for a blob with a surface set
            // and for a dense id the set maps. Publish both, or every view is
            // empty and the pins would plan over no persistent facts. Spaces:
            // slot=0, import=1, source marker=3, export=4.
            let python_list_digest = super::super::surface_relations::list_digest(super::super::surface_relations::PYTHON_RELATIONS);
            let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(crate::analyzer::Language::Python);
            let producer_epoch = super::super::resolution::resolution_bundle_epoch(crate::analyzer::Language::Python);
            conn.execute("INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python',?1)",[producer_epoch]).unwrap();
            for blob in 1..=16 {
                conn.execute("INSERT INTO python_binding_source VALUES(?1,?2,0,0)",rusqlite::params![blob,super::super::python_binding_rows::NATIVE_SOURCE_FORMAT]).unwrap();
                let path=format!("file{blob}.py");
                let oid = format!("{blob:040x}");
                conn.execute("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(?1,?2,'python',0)",rusqlite::params![blob,oid]).unwrap();
                conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'python',0,?2,?3,?4,1)",rusqlite::params![workspace,path,oid,"0".repeat(64)]).unwrap();
                conn.execute("INSERT INTO resolution_binding_slots VALUES(?1,0,0,'known',0)",[blob]).unwrap();
                conn.execute("INSERT INTO python_binding_imports VALUES(?1,0,2,0,1,NULL,jsonb('[\"module\"]'))",[blob]).unwrap();
                conn.execute("INSERT INTO python_binding_export_operations VALUES(?1,0,0,1,jsonb('[\"known\"]'))",[blob]).unwrap();

                // Environment admission reads the same complete source publication
                // witness as production before it can visit the child arms.
                conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version,python_source_version) VALUES(?1,'python',0,'',0,0,0,0,0,0,0,0,1,?2,1)",rusqlite::params![blob,identity.facts_version]).unwrap();
                conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,?2,?3,0,0,0,0,0,0,0,1,0,'building')",rusqlite::params![blob,identity.facts_version,identity.witness.as_ref().map(|w| w.as_slice())]).unwrap();
                conn.execute("INSERT INTO source_language_manifests(family,blob_id,facts_version,logical_rows,payload_bytes) VALUES(6,?1,1,1,0)",[blob]).unwrap();
                conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1",[blob]).unwrap();
                conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'python','python',?2,zeroblob(32),256,1,0,'complete')",rusqlite::params![blob,producer_epoch]).unwrap();
                conn.execute("INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,producer_epoch,publication_witness,list_digest,fingerprint) SELECT ?1,?1,0,?2,?3,publication_witness,?4,zeroblob(32) FROM blob_meta WHERE blob_id=?1",rusqlite::params![blob,identity.facts_version,producer_epoch,python_list_digest.as_slice()]).unwrap();
                for (space, dense_id) in [(0, 0), (1, 0), (3, blob), (4, 0)] {
                    conn.execute("INSERT INTO surface_ids VALUES(?1,?2,?3,0)",rusqlite::params![blob,space,dense_id]).unwrap();
                }

                conn.execute("INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path) VALUES(?1,?1,'python',?2)",rusqlite::params![blob,path]).unwrap();
                conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,?1,?1,?2,'source')",rusqlite::params![blob,path]).unwrap();
            }
            assert_eq!(
                conn.query_row(
                    "SELECT count(*) FROM temp.selected_unit_member_blobs WHERE summary_id=1",
                    [],
                    |row| row.get::<_, i64>(0),
                ).unwrap(),
                16,
                "the summary header and selected revision must translate every source member",
            );
            for view in ["surface_python_slots", "surface_python_imports", "surface_python_source", "surface_python_exports"] {
                let count: i64 = conn.query_row(&format!("SELECT count(*) FROM temp.{view}"), [], |row| row.get(0)).unwrap();
                assert_eq!(count, 16, "{view} must retain each current publication");
            }
            let mut environment_plans = Vec::new();
            for state in PlannerStatisticsState::BOTH {
                state.install(conn);
                for name in ["python_ready_members", "python_ready_reads", "python_ready_extensions"] {
                    let query = pinned(name);
                    let plan = explain_pin(conn, &query);
                    assert!(plan.iter().all(|step| !step.starts_with("SCAN ") && !step.contains("AUTOMATIC")), "{state} {name}: {plan:#?}");
                }
                let identity_query = pinned("python_binding_identity");
                let identity_plan = explain_pin(conn, &identity_query);
                assert!(identity_plan.iter().all(|step| !step.starts_with("SCAN ") && !step.contains("AUTOMATIC")), "{state}: {identity_plan:#?}");
                let query = pinned("python_environment_source_rows");
                let plan = explain_pin(conn, &query);
                eprintln!("{state} {}: {plan:#?}", query.name);
                let mut statement = conn.prepare(&query.sql).unwrap();
                let rows = statement.query_map(rusqlite::params_from_iter(query.params.iter()), |_| Ok(())).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                assert_eq!(rows.len(), 96, "{state}: every child arm must run for all 16 selected files");
                environment_plans.push((state, plan));
                conn.execute_batch("UPDATE python_binding_source SET export_curated=1,export_wildcard=1; DELETE FROM temp.py_env_route_inputs; DELETE FROM temp.py_env_routes; DELETE FROM temp.py_env_names; DELETE FROM temp.py_env_surfaces; DELETE FROM temp.py_env_segments; DELETE FROM temp.py_env_imports; DELETE FROM temp.py_env_candidates; DELETE FROM temp.py_env_roots; DELETE FROM temp.py_env_files;").unwrap();
                for name in ["python_env_select_files","python_env_stage_files","python_env_stage_roots","python_env_stage_candidates","python_env_stage_imports","python_env_stage_segments","python_env_stage_surfaces","python_env_stage_module_names","python_env_stage_curated_names","python_env_stage_wildcard_names","python_env_select_route_inputs","python_env_stage_route_inputs","python_env_stage_routes","python_env_stage_unplaced_routes"] {
                    let query = pinned(name);
                    let plan = explain_pin(conn, &query);
                    eprintln!("{state} {name}: {plan:#?}");
                    assert!(plan.iter().all(|step| !step.contains("AUTOMATIC") && !step.starts_with("MATERIALIZE surface_") && !["f", "b", "s", "i", "slots", "e", "op", "reset", "providers", "roots", "segments", "target", "provider", "imports", "names"].iter().any(|alias| {
                        // f/slots are selected TEMP inputs in fact staging. Only
                        // persistent tables must always be sought by their keys.
                        let base_alias = match *alias {
                            "f" => matches!(name, "python_env_select_files" | "python_env_stage_files" | "python_env_stage_curated_names"),
                            "imports" => name == "python_env_stage_routes",
                            _ => true,
                        };
                        base_alias && (step == &format!("SCAN {alias}") || step.starts_with(&format!("SCAN {alias} ")))
                    })), "{state} {name}: populated persistent facts must be sought: {plan:#?}");
                    let mut statement = conn.prepare(&query.sql).unwrap();
                    statement.reset_status(rusqlite::StatementStatus::RePrepare);
                    let mut rows = statement.query(rusqlite::params_from_iter(&query.params)).unwrap();
                    while rows.next().unwrap().is_some() {}
                    drop(rows);
                    // These run once on the writer, outside the retained-reader
                    // QPSG scope. STAT4 may reprepare once at the initial snapshot
                    // bind; no statement is rebound for individual source rows.
                    let reprepares = statement.get_status(rusqlite::StatementStatus::RePrepare);
                    eprintln!("{state} {name}: reprepares={reprepares}");
                    let maximum = i32::from(matches!(name, "python_env_select_files" | "python_env_stage_files"));
                    assert!(reprepares <= maximum, "{state} {name}: per-set initial binding, never per-row reprepare: {reprepares}");
                }
                // The one-row pins above also seed the following relational
                // pins. Exercise both larger row_batch shapes without changing
                // that fixture, including typed BLOB provider digests.
                for (name, prefix, row_sql) in [
                    ("python_env_stage_roots", super::super::python_unit_summaries::stage_roots_prefix(), super::super::python_unit_summaries::STAGE_ROOT_ROW),
                    ("python_env_stage_candidates", super::super::python_unit_summaries::stage_candidates_prefix(), super::super::python_unit_summaries::STAGE_CANDIDATE_ROW),
                    ("python_env_stage_route_inputs", super::super::python_unit_summaries::stage_route_inputs_prefix(), super::super::python_unit_summaries::STAGE_ROUTE_INPUT_ROW),
                ] {
                    let query = pinned(name);
                    for width in [8, 64] {
                        conn.execute_batch("SAVEPOINT python_environment_batch_pin").unwrap();
                        let sql = format!("{prefix} {}", vec![row_sql; width].join(", "));
                        let values = (0..width).flat_map(|index| {
                            let mut values = query.params.clone();
                            if name == "python_env_stage_route_inputs" {
                                // The fixture's single context occupies site 0.
                                values[1] = rusqlite::types::Value::Integer(index as i64 + 1);
                            }
                            values
                        }).collect::<Vec<_>>();
                        let mut statement = conn.prepare(&sql).unwrap();
                        statement.reset_status(rusqlite::StatementStatus::RePrepare);
                        statement.execute(rusqlite::params_from_iter(&values)).unwrap();
                        assert!(statement.get_status(rusqlite::StatementStatus::VmStep) > 0);
                        let reprepares = statement.get_status(rusqlite::StatementStatus::RePrepare);
                        assert_eq!(reprepares, 0, "{state} {name} rows={width}");
                        eprintln!("{state} {name}: rows={width} reprepares={reprepares}");
                        drop(statement);
                        conn.execute_batch("ROLLBACK TO python_environment_batch_pin; RELEASE python_environment_batch_pin").unwrap();
                    }
                }
                assert_eq!(conn.query_row("SELECT count(*) FROM temp.py_env_files", [], |r| r.get::<_,i64>(0)).unwrap(), 16);
                assert_eq!(conn.query_row("SELECT count(*) FROM temp.py_env_imports", [], |r| r.get::<_,i64>(0)).unwrap(), 16);
                assert_eq!(conn.query_row("SELECT count(*) FROM temp.py_env_routes", [], |r| r.get::<_,i64>(0)).unwrap(), 16);
                assert_eq!(conn.query_row("SELECT count(*) FROM temp.py_env_names WHERE surface='curated'", [], |r| r.get::<_,i64>(0)).unwrap(), 16);

                // Restore the shared source fixture before the member-operation
                // pins and the next statistics state read its original policies.
                conn.execute_batch("UPDATE python_binding_source SET export_curated=0,export_wildcard=0").unwrap();

                for (name,index) in [("python_member_operations_inventory","python_member_operations_inventory"),("python_member_operation_names_lookup","python_member_operation_names_spelling")] {
                    let plan=explain_pin(conn,&pinned(name));
                    assert!(plan.iter().any(|line| line.contains("SEARCH") && line.contains(index)),"{state} {name}: {plan:?}");
                    assert!(plan.iter().all(|line|!line.contains("SCAN ") && !line.contains("AUTOMATIC") && !line.contains("TEMP B-TREE")),"{state} {name}: {plan:?}");
                }
                for (name,index,rows) in [
                    ("python_owner_member_operations","python_member_operation_names_spelling",2752),
                    ("python_late_member_operations","python_member_operations_inventory",2752),
                    ("python_direct_member_writes","resolution_identities_spelling",0),
                ] {
                    let mut query=pinned(name);
                    query.params[0]=rusqlite::types::Value::Integer(super::super::python_binding_rows::NATIVE_SOURCE_FORMAT);
                    query.params[1]=rusqlite::types::Value::Text("name42".into());
                    let plan=explain_pin(conn,&query);
                    assert!(plan.iter().any(|line|line.contains("SEARCH") && line.contains(index)),"{state} {name}: {plan:?}");
                    assert!(plan.iter().all(|line|!line.contains("AUTOMATIC") && !line.starts_with("SCAN op ") && !line.starts_with("SCAN names ")),"{state} {name}: {plan:?}");
                    let mut statement=conn.prepare(&query.sql).unwrap();
                    let observed=statement.query_map(rusqlite::params_from_iter(query.params.iter()),|row|Ok((row.get::<_,u32>(0)?,row.get::<_,u32>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                    assert_eq!(observed.len(),rows,"{state} {name}");
                    eprintln!("M4-5 SQL state={state} name={name} source-operations=4096 rows={} vm-steps={} fullscan-steps={} plan={plan:?}",observed.len(),statement.get_status(rusqlite::StatementStatus::VmStep),statement.get_status(rusqlite::StatementStatus::FullscanStep));
                }
            }
            // Capture and execute both states before reporting any seek failure.
            for (state, plan) in environment_plans {
                assert!(plan.iter().any(|step| step.starts_with("SEARCH f USING") && step.contains("workspace_id=? AND lang=? AND generation=? AND input_kind=?")), "{state} snapshot membership must seek its workspace/language/generation/kind prefix: {plan:#?}");
                assert!(plan.iter().any(|step| step.starts_with("SEARCH b USING") && step.contains("blob_oid=?")), "{state} selected blobs must seek by oid: {plan:#?}");
                assert!(plan.iter().any(|step| step.starts_with("SEARCH s USING INTEGER PRIMARY KEY")), "{state} source marker must seek its blob key: {plan:#?}");
                for (alias, arms) in [("slots",2),("i",2),("e",1),("o",2)] {
                    let probes = plan.iter().filter(|step| step.starts_with(&format!("SEARCH {alias} "))).collect::<Vec<_>>();
                    assert!(probes.len() >= arms && probes.iter().all(|step| step.contains("(blob_id=?")), "{state} every {alias} arm must seek its leading blob key: {plan:#?}");
                }
                // Scans of materialized selected/inputs and json_each are bounded query inputs.
                // Exclude TEMP B-TREE: ORDER BY over the UNION ALL legitimately sorts.
                assert!(plan.iter().all(|step| !step.contains("AUTOMATIC") && !step.starts_with("MATERIALIZE source_fact_readiness") && !["f","b","i","o","slots","e","meta","workspace_file_versions","blobs"].iter().any(|alias| step == &format!("SCAN {alias}") || step.starts_with(&format!("SCAN {alias} "))) && !step.starts_with("SCAN python_binding_")), "{state} retained source reads must not scan base tables, materialize readiness or build automatic indexes: {plan:#?}");
            }
        });
    }

    #[test]
    #[hardwon("#5671: empty boundary gap buckets scanned every scope mount and lookup")]
    fn boundary_gap_buckets_are_sought_before_populated_mount_scopes() {
        use rusqlite::{StatementStatus, params, params_from_iter};

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .unwrap();
            prepare_pin_context(&conn);
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let query = pinned("selected_boundary_candidate_gap_branches");
            let mut empty_steps = None;
            for size in [1_i64, 256] {
                for id in 1..=size {
                    conn.execute("INSERT OR IGNORE INTO temp.selected_resolution_mounts(mount_ordinal,blob_id) VALUES(?1,?1)", [id]).unwrap();
                    conn.execute(
                        "INSERT OR IGNORE INTO temp.selected_resolution_scope_mounts VALUES(?1)",
                        [id],
                    )
                    .unwrap();
                    conn.execute("INSERT OR IGNORE INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(?1,6,-1,7,?1,?1)", [id]).unwrap();
                }
                state.install(&conn);
                let plan = explain_pin(&conn, &query);
                let bucket = plan.iter().position(|row| row.contains("SEARCH available USING COVERING INDEX resolution_gaps_root_branches (covers=?)")).unwrap_or_else(|| panic!("{state}: {plan:?}"));
                let scope = plan.iter().position(|row| row == "SCAN scope").unwrap();
                assert!(bucket < scope, "{state}: bucket must lead scope: {plan:?}");
                let mut statement = conn.prepare(&query.sql).unwrap();
                assert!(
                    statement
                        .query(params_from_iter(&query.params))
                        .unwrap()
                        .next()
                        .unwrap()
                        .is_none()
                );
                let steps = statement.get_status(StatementStatus::VmStep);
                if let Some(previous) = empty_steps {
                    assert_eq!(
                        steps, previous,
                        "{state}: empty bucket work must not grow with scope: {plan:?}"
                    );
                }
                empty_steps = Some(steps);
            }
            // Nonempty buckets still honor exact lookups and the selected scope.
            // Blob 999 is not mounted; lookup 8 is not requested.
            for (blob, lookup, reason) in [(1, 0, 1001), (2, 7, 1002), (3, 8, 1003), (999, 7, 1004)]
            {
                conn.execute("INSERT INTO resolution_gaps(blob_id,covers,subject,lookup,gap,reason) VALUES(?1,5,-1,?2,?3,?3)",params![blob,lookup,reason]).unwrap();
            }
            state.install(&conn);
            let rows = conn
                .prepare(&query.sql)
                .unwrap()
                .query_map(params_from_iter(&query.params), |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(rows, [(1, 0, 1001), (2, 7, 1002)]);
        }
    }

    #[test]
    fn go_inventory_reuse_seeks_the_contexts_source_versions() {
        use rusqlite::params;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        // Publication/epoch FKs do not affect the selected-version reader.
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        let workspace = "a".repeat(64);
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            crate::analyzer::Language::Go,
        );
        for id in 1..=256_i64 {
            let oid = format!("{id:040x}");
            conn.execute(
                "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(?1,?2,'go',1)",
                params![id, oid],
            )
            .unwrap();
            conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,go_source_version,source_facts_version) VALUES(?1,'go',0,'main',0,0,0,0,0,0,0,0,?2,1,?3)",params![id,id!=6,identity.facts_version]).unwrap();
            conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,?2,?3,0,0,0,0,0,0,0,1,0,'building')",params![id,identity.facts_version,identity.witness.as_ref().map(|w| w.as_slice())]).unwrap();
            conn.execute("INSERT INTO source_language_manifests(blob_id,family,facts_version,logical_rows,payload_bytes,membership_digest,has_build_constraints,build_selection_facts_version) VALUES(?1,2,1,1,0,?2,0,0)",params![id,(id!=5).then_some(if id==3 {[3_u8;32]} else {[1_u8;32]})]).unwrap();
            if id != 6 {
                conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1",[id]).unwrap();
            }
            conn.execute("INSERT INTO go_context_publications VALUES(?1,?1,?2,'go',1,1,NULL,?3,?3,0,jsonb('[]'))",params![id,workspace,[1_u8;32]]).unwrap();
            if id > 4 {
                conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'go',1,?2,?3,?4,1)",params![workspace,format!("pkg/{id}/main.go"),oid,"c".repeat(64)]).unwrap();
            }
        }
        // Header A, a body edit under A, header B, then a return to header A.
        for revision in 1..=4_i64 {
            conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until) VALUES(?1,'go',1,'pkg/1/main.go',?2,?3,?4,?5)",params![workspace,format!("{revision:040x}"),"c".repeat(64),revision,(revision<4).then_some(revision+1)]).unwrap();
        }
        for (path, blob) in [("pkg/null/main.go", 5), ("pkg/partial/main.go", 6)] {
            for revision in 1..=2_i64 {
                let source = if revision == 1 { 1 } else { blob };
                conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until) VALUES(?1,'go',1,?2,?3,?4,?5,?6)",params![workspace,path,format!("{source:040x}"),"c".repeat(64),revision,(revision==1).then_some(2)]).unwrap();
            }
        }
        conn.execute(
            "UPDATE go_context_publications SET valid_until=3 WHERE context_id=1",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE go_context_publications SET valid_from=3 WHERE context_id=2",
            [],
        )
        .unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let point = pinned("go_source_inventory_file");
            let point_plan = explain_pin(&conn, &point);
            assert!(
                point_plan
                    .iter()
                    .any(|line| line.starts_with("SEARCH f USING") && line.contains("rel_path=?")),
                "{state}: indexed normalized projection: {point_plan:?}"
            );
            assert!(
                !point_plan.iter().any(|line| line.starts_with("SCAN ")
                    || line.contains("AUTOMATIC")
                    || line.contains("TEMP B-TREE")),
                "{state}: point projection does not enumerate workspace sources: {point_plan:?}"
            );
            let query = pinned("go_source_inventory_membership");
            let plan = explain_pin(&conn, &query);
            assert!(
                plan.iter()
                    .any(|line| line.starts_with("SEARCH context USING INTEGER PRIMARY KEY")),
                "{state}: context seek: {plan:?}"
            );
            for table in ["current_file", "old_file"] {
                assert!(
                    plan.iter()
                        .any(|line| line.starts_with(&format!("SEARCH {table} USING"))
                            && line.contains("rel_path=?")),
                    "{state}: indexed changed-path versions: {plan:?}"
                );
            }
            assert!(
                !plan.iter().any(|line| line.starts_with("SCAN ")
                    || line.contains("AUTOMATIC")
                    || line.contains("TEMP B-TREE")
                    || line.contains("CO-ROUTINE")),
                "{state}: bounded membership proof: {plan:?}"
            );
            let matches = |revision, context, path: &str| -> bool {
                conn.query_row(
                    &query.sql,
                    params![
                        workspace,
                        1,
                        revision,
                        path,
                        context,
                        identity.facts_version,
                        identity.witness.as_ref().map(|w| w.as_slice())
                    ],
                    |row| row.get(0),
                )
                .unwrap()
            };
            assert!(
                matches(2, 1, "pkg/1/main.go"),
                "{state}: body edit keeps the original header"
            );
            assert!(
                matches(3, 2, "pkg/1/main.go"),
                "{state}: context 2 matches its source header"
            );
            // Context 2's source is B even if retained summaries still contain A.
            assert!(
                !matches(4, 2, "pkg/1/main.go"),
                "{state}: restoring A cannot certify context B"
            );
            assert!(
                !matches(4, 1, "pkg/1/main.go"),
                "{state}: withdrawn context is unavailable"
            );
            assert!(
                !matches(2, 1, "pkg/missing/main.go"),
                "{state}: missing member requires publication"
            );
            assert!(
                !matches(2, 1, "pkg/null/main.go"),
                "{state}: unknown header cannot prove reuse"
            );
            assert!(
                !matches(2, 1, "pkg/partial/main.go"),
                "{state}: partial source requires publication"
            );
        }
    }

    #[test]
    #[hardwon("#5671: file-keyed Go participation and caller roles scanned context package files")]
    fn go_file_keyed_readers_seek_versions_before_package_files() {
        let store = AnalyzerStore::open_ephemeral().expect("open Go planner store");
        let conn = store.conn.lock().expect("store mutex");
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .unwrap();
        prepare_pin_context(&conn);
        // Access-plan fixture: publication FK setup is irrelevant to these seeks.
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        for id in 1..=256_i64 {
            let path = format!("pkg/{id}/main.go");
            conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,?2,'go',1,?3,?4,?5,1)", rusqlite::params![id, "a".repeat(64), path, "b".repeat(40), "c".repeat(64)]).unwrap();
            conn.execute("INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(?1,1,?2,'main','',?2,?3,1,jsonb('[]'),?3)",rusqlite::params![id,path,[1_u8;32]]).unwrap();
            conn.execute(
                "INSERT INTO go_package_files VALUES(?1,'go',?2)",
                rusqlite::params![id, path],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO go_context_publications VALUES(1,1,?1,'go',1,1,NULL,?2,?2,1,jsonb('[]'))",
            rusqlite::params!["a".repeat(64), [1_u8; 32]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.selected_workspace_revisions VALUES(?1,'go',1,1)",
            ["a".repeat(64)],
        )
        .unwrap();
        conn.execute("INSERT INTO temp.selected_resolution_mounts(mount_ordinal,file_version_id,semantic_language) VALUES(0,1,'go')",[]).unwrap();
        conn.execute(
            "INSERT INTO temp.selected_resolution_scope_mounts(mount_ordinal) VALUES(0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO go_package_files VALUES(1,'ignored','pkg/1/main.go')",
            [],
        )
        .unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let query = pinned("go_world_production_mount");
            let plan = explain_pin(&conn, &query);
            let version = plan
                .iter()
                .position(|line| line.contains("SEARCH versions USING INTEGER PRIMARY KEY"))
                .unwrap_or_else(|| panic!("{state}: missing version seek: {plan:?}"));
            let membership = plan
                .iter()
                .position(|line| line.contains("idx_go_package_files_file_role"))
                .unwrap_or_else(|| panic!("{state}: missing membership seek: {plan:?}"));
            assert!(
                version < membership,
                "{state}: version must lead membership: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.contains("AUTOMATIC")
                    || line.contains("TEMP B-TREE")
                    || line.contains("MATERIALIZE")
                    || line.starts_with("SCAN versions")
                    || line.starts_with("SCAN source")
                    || line.starts_with("SCAN package")
                    || (line.starts_with("SCAN selected_go_transient_placements")
                        || line.starts_with("SCAN transient")
                        || line.starts_with("SCAN mounted")
                        || line.starts_with("SCAN mask"))),
                "{state}: unexpected scan or temporary structure: {plan:?}"
            );
            let count = conn
                .prepare(&query.sql)
                .unwrap()
                .query_map(rusqlite::params_from_iter(query.params.iter()), |_| Ok(()))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .len();
            assert_eq!(
                count, 2,
                "{state}: both real membership roles must be returned"
            );
            let version_query = pinned("go_world_production_version");
            let version_plan = explain_pin(&conn, &version_query);
            assert!(
                !version_plan.iter().any(|line| line.contains("AUTOMATIC")
                    || line.contains("TEMP B-TREE")
                    || line.contains("MATERIALIZE")
                    || (line.starts_with("SCAN selected_go_transient_placements")
                        || line.starts_with("SCAN transient")
                        || line.starts_with("SCAN mounted")
                        || line.starts_with("SCAN mask"))),
                "{state}: unexpected version-probe structure: {version_plan:?}"
            );
            let version_rows = conn
                .prepare(&version_query.sql)
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(version_query.params.iter()),
                    |_| Ok(()),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                version_rows.len(),
                1,
                "{state}: selected version must resolve its mount"
            );
            for name in [
                "go_domain_deferred_member_participation",
                "go_interval_resolution_operation_go_named_caller_source_role",
            ] {
                let query = pinned(name);
                let plan = explain_pin(&conn, &query);
                let version = plan
                    .iter()
                    .position(|line| line.starts_with("SEARCH versions USING INTEGER PRIMARY KEY"))
                    .unwrap_or_else(|| {
                        panic!("{state} {name}: version primary-key seek: {plan:?}")
                    });
                let membership = plan
                    .iter()
                    .position(|line| {
                        line.starts_with("SEARCH source USING")
                            && line.contains("idx_go_package_files_file_role")
                            && line.contains("rel_path=?")
                    })
                    .unwrap_or_else(|| {
                        panic!("{state} {name}: path-keyed membership seek: {plan:?}")
                    });
                assert!(
                    version < membership,
                    "{state} {name}: version must lead membership: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|line| line.starts_with("SCAN source")
                        || line.starts_with("SCAN package")
                        || (line.contains("AUTOMATIC")
                            && (line.contains(" source ")
                                || line.contains(" package ")
                                || line.contains(" versions ")))),
                    "{state} {name}: no context-wide membership scans: {plan:?}"
                );
                let rows = conn
                    .prepare(&query.sql)
                    .unwrap()
                    .query_map(rusqlite::params_from_iter(query.params.iter()), |_| Ok(()))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                let expected = if name == "go_domain_deferred_member_participation" {
                    // The shared reader now returns both participating and ignored roles.
                    2
                } else {
                    1
                };
                assert_eq!(
                    rows.len(),
                    expected,
                    "{state} {name}: fixture probe must execute"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: dot-import targets must seek the selected package instance"
    )]
    fn go_dot_import_targets_seek_selected_package() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .expect("selected revisions");
        prepare_pin_context(&conn);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for name in [
                "go_dot_import_target_mounts",
                "go_interval_resolution_operation_go_context_dot_import_target_mounts",
            ] {
                let query = pinned_queries()
                    .into_iter()
                    .find(|query| query.name == name)
                    .expect("registered query");
                let plan = explain_pin(&conn, &query);
                assert!(
                    plan.iter()
                        .any(|step| step.starts_with("SEARCH imports USING")),
                    "{state} {name}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|step| step.starts_with("SCAN imports")
                        || step.starts_with("SCAN provider")
                        || step.contains("AUTOMATIC")),
                    "{state} {name}: {plan:?}"
                );
            }
        }
    }

    #[test]
    fn go_local_type_witnesses_seek_the_selected_blob_under_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            prepare_pin_context(&conn);
            state.install(&conn);
            for name in ["go_has_local_alias", "go_has_non_file_type"] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().any(|step| step.contains("SEARCH declaration")
                        && step.contains("PRIMARY KEY (blob_id=?)")),
                    "{state:?} {name}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|step| step.starts_with("SCAN declaration")
                        || step.contains("AUTOMATIC")
                        || step.contains("USE TEMP B-TREE")),
                    "{state:?} {name}: {plan:?}"
                );
            }
        }
    }

    #[test]
    fn go_package_member_sources_seek_selected_variants() {
        let store = AnalyzerStore::open_ephemeral().expect("Go member planner store");
        let conn = store.conn.lock().expect("store mutex");
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .unwrap();
        prepare_pin_context(&conn);
        // A path-keyed source probe must stay selective among other packages.
        // The same production file also belongs to an internal test variant.
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        for id in 1..=256_i64 {
            let path = format!("pkg/{id}/main.go");
            conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,?2,'go',1,?3,?4,?5,1)", rusqlite::params![id, "a".repeat(64), path, "b".repeat(40), "c".repeat(64)]).unwrap();
            conn.execute("INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(?1,1,?2,'main','',?2,?3,1,jsonb('[]'),?3)", rusqlite::params![id,path,[1_u8;32]]).unwrap();
            conn.execute(
                "INSERT INTO go_package_files VALUES(?1,'go',?2)",
                rusqlite::params![id, path],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO go_context_publications VALUES(1,1,?1,'go',1,1,NULL,?2,?2,1,jsonb('[]'))",
            rusqlite::params!["a".repeat(64), [1_u8; 32]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.selected_workspace_revisions VALUES(?1,'go',1,1)",
            ["a".repeat(64)],
        )
        .unwrap();
        conn.execute("INSERT INTO temp.selected_resolution_mounts(mount_ordinal,file_version_id,semantic_language) VALUES(0,1,'go')", []).unwrap();
        conn.execute("INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(257,1,'pkg/1 [pkg/1.test]','main','pkg/1','pkg/1',?1,1,jsonb('[]'),?1)", [[1_u8;32]]).unwrap();
        conn.execute("INSERT INTO go_package_files VALUES(257,'go','pkg/1/main.go'),(257,'test','pkg/1/other_test.go')", []).unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let query = pinned("go_domain_package_member_sources");
            let plan = explain_pin(&conn, &query);
            eprintln!("{state} selected variant: {plan:?}");
            let membership = pinned("go_domain_caller_context_publishes_file");
            let membership_plan = explain_pin(&conn, &membership);
            eprintln!("{state} caller context membership: {membership_plan:?}");
            assert!(
                membership_plan.iter().any(|line| line
                    .contains("SEARCH source USING COVERING INDEX idx_go_package_files_file_role")
                    && line.contains("rel_path=?")),
                "{state}: {membership_plan:?}"
            );
            assert!(
                membership_plan.iter().any(|line| {
                    line.starts_with("SEARCH package USING")
                        && !line.contains("AUTOMATIC")
                        && (line.contains("INTEGER PRIMARY KEY")
                            || line.contains("context_id=? AND package_id=?"))
                }),
                "{state}: {membership_plan:?}"
            );

            let rows = conn
                .prepare(&query.sql)
                .unwrap()
                .query_map(rusqlite::params_from_iter(query.params.iter()), |row| {
                    row.get::<_, Option<i64>>(0)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                rows,
                vec![Some(0)],
                "{state}: only the active production variant"
            );

            assert!(
                plan.iter()
                    .any(|line| line.contains("SEARCH package USING INTEGER PRIMARY KEY")),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .any(|line| line.contains("SEARCH member USING")
                        && line.contains("package_id=?")),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .any(|line| line.contains("SEARCH active USING")
                        && line.contains("package_id=?")),
                "{state}: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| (line.contains("AUTOMATIC")
                    && (line.contains(" member ")
                        || line.contains(" package ")
                        || line.contains(" active ")))
                    || line.starts_with("SCAN member")
                    || line.starts_with("SCAN package")
                    || line.starts_with("SCAN active")),
                "{state}: {plan:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#11183: generated surface views were joins, so SQLite materialized them on the right of a LEFT JOIN"
    )]
    fn go_summary_readers_seek_generated_surface_views_with_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open Go planner store");
        let conn = store.conn.lock().expect("store mutex");
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .expect("selected revisions");
        prepare_pin_context(&conn);
        // A generated surface view is a join, so SQLite flattens it into the
        // statement only as an inner JOIN. Those aliases must be sought by key.
        // A LEFT JOINed view is named inside a subquery that is restricted to
        // the selected blobs, and SQLite materializes that subquery; its plan
        // must start from the selected blobs and seek each source, never scan
        // a source, the surface sets or the id map. (SQLite names such a
        // materialization after the view it flattened, so the name says
        // nothing about whether it is bounded.) The two extra reasons a view
        // cannot flatten, a virtual table or a join in its own source, apply to
        // the occurrence and bridge views.
        let inner_joined = [
            "aliases",
            "members",
            "catalog",
            "source_imports",
            "alias_name",
            "interiors",
        ];
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for query in pinned_queries()
                .into_iter()
                .filter(|query| query.name.starts_with("go_interval_go_unit_summaries"))
            {
                let plan = explain_pin(&conn, &query);
                assert!(
                    plan.iter()
                        .all(|step| !["b", "sets", "owner", "arena", "surface_row"]
                            .iter()
                            .any(|alias| step == &format!("SCAN {alias}")
                                || step.starts_with(&format!("SCAN {alias} ")))
                            && !inner_joined.iter().any(|alias| step
                                .starts_with(&format!("SEARCH {alias} USING AUTOMATIC"))
                                || step == &format!("SCAN {alias}"))),
                    "{state} {} must seek generated surface views by key: {plan:#?}",
                    query.name
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20350: closure binder reads must not scan blob transfers"
    )]
    fn rust_closure_binder_contexts_seek_each_relation() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        prepare_pin_context(&conn);
        let query = pinned_queries()
            .into_iter()
            .find(|query| query.name == "rust_closure_binder_contexts")
            .expect("closure binder query registered");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            for expected in [
                "resolution_closure_members_slot (blob_id=? AND slot=?)",
                "SEARCH literal USING PRIMARY KEY (blob_id=? AND value_slot=?)",
                "SEARCH transfer USING PRIMARY KEY (blob_id=? AND source_slot=?)",
                "resolution_call_arguments_value_semantic_key (blob_id=? AND value_semantic_key=?)",
            ] {
                assert!(
                    plan.iter().any(|line| line.contains(expected)),
                    "{state}: missing {expected}: {plan:?}"
                );
            }
            assert!(
                !plan.iter().any(|line| line.contains("SCAN transfer")
                    || line.contains("AUTOMATIC")
                    || line.contains("TEMP B-TREE")
                    || line.contains("CO-ROUTINE")),
                "{state}: unbounded closure binder plan: {plan:?}"
            );
        }
    }

    #[test]
    fn rust_reverse_candidate_reasons_seek_each_frontier() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        prepare_pin_context(&conn);
        let query = pinned_queries()
            .into_iter()
            .find(|query| query.name == "rust_reverse_gap_candidate_reasons")
            .expect("candidate reason query registered");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            for expected in [
                "SEARCH candidate USING PRIMARY KEY (target_key=?)",
                "SEARCH reason USING COVERING INDEX resolution_gap_reasons_site (blob_id=? AND site=?)",
                "SEARCH input USING INDEX source_rust_macro_inputs_conditional_frontier (blob_id=? AND native_gap_site=?)",
            ] {
                assert!(
                    plan.iter().any(|line| line.contains(expected)),
                    "{state}: missing {expected}: {plan:?}"
                );
            }
        }
    }

    #[test]
    fn jvm_name_keyed_gaps_seek_the_gap_primary_key_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        prepare_pin_context(&conn);
        let query = pinned_queries()
            .into_iter()
            .find(|query| query.name == "jvm_name_keyed_gaps")
            .expect("name-keyed gap query registered");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            eprintln!("{state} {}: {plan:#?}", query.name);
            assert!(
                plan.iter()
                    .any(|line| line.starts_with("SEARCH gap USING PRIMARY KEY")
                        && line.contains("blob_id=?")
                        && line.contains("covers=?")
                        && line.contains("subject=?")
                        && line.contains("lookup=?")),
                "{state}: the gap table must be sought by its key prefix: {plan:#?}"
            );
            assert!(
                !plan.iter().any(|line| line.starts_with("SCAN gap")
                    || line.contains("AUTOMATIC")
                    || line.contains("TEMP B-TREE")
                    || line.contains("CO-ROUTINE")),
                "{state}: unbounded name-keyed gap plan: {plan:#?}"
            );
        }
    }

    #[test]
    fn jvm_source_set_seeks_selected_membership_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        prepare_pin_context(&conn);
        let query = pinned_queries()
            .into_iter()
            .find(|query| query.name == "jvm_source_set")
            .expect("JVM source-set query registered");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            assert!(
                plan.iter()
                    .filter(|line| {
                        line.contains(
                    "idx_jvm_source_root_files_source (context_id=? AND source_file_version_id=?)"
                )
                    })
                    .count()
                    == 2,
                "{state}: source membership must use its context/file index: {plan:?}"
            );
            assert!(plan.iter().any(|line| line.contains("idx_workspace_file_versions_snapshot_")
                && line.contains("(workspace_id=? AND lang=? AND generation=? AND input_kind=? AND rel_path=?")),
                "{state}: path fallback must seek the selected path: {plan:?}");
            assert!(
                !plan.iter().any(|line| line.contains("AUTOMATIC")),
                "{state}: source-set query must not build an automatic index: {plan:?}"
            );
        }
    }

    #[test]
    fn rust_explicit_names_capture_seeks_full_alternative_key() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        prepare_pin_context(&conn);
        let query = pinned_queries()
            .into_iter()
            .find(|query| query.name == "native_foreign_explicit_names")
            .expect("explicit names capture registered");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            assert!(
                plan.iter().any(|line| line.contains(
                    "rust_summary_alternatives_owner (summary_id=? AND owner_handle=? AND namespace=? AND name=?)"
                )),
                "{state}: explicit names must seek the full alternative key: {plan:?}"
            );
        }
    }

    #[test]
    fn go_summary_readiness_queries_seek_summary_rows_in_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open Go planner store");
        let conn = store.conn.lock().expect("store mutex");
        prepare_pin_context(&conn);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let queries = pinned_queries()
                .into_iter()
                .filter(|query| query.name.starts_with("go_summary_readiness_"))
                .collect::<Vec<_>>();
            assert_eq!(queries.len(), 5);
            for query in queries {
                let plan = explain_pin(&conn, &query);
                assert!(!plan.is_empty(), "{state} {}", query.name);
                assert!(
                    !plan.iter().any(|line| line
                        .starts_with("SCAN resolution_unit_summary_versions")
                        || line.starts_with("SCAN resolution_unit_summary_members")),
                    "{state} {}: {plan:?}",
                    query.name
                );
            }
        }
    }

    #[test]
    fn go_interval_readers_join_selected_versions_with_indexes() {
        let store = AnalyzerStore::open_ephemeral().expect("open Go planner store");
        let conn = store.conn.lock().expect("store mutex");
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .expect("selected revisions");
        prepare_pin_context(&conn);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for query in pinned_queries().into_iter().filter(|query| {
                query.name.starts_with("go_interval_") || query.name.starts_with("go_domain_")
            }) {
                let plan = explain_pin(&conn, &query);
                assert!(
                    !plan
                        .iter()
                        .any(|line| line.starts_with("SCAN versions")
                            || line.starts_with("SCAN file ")),
                    "{state} {} must seek selected file versions: {plan:?}",
                    query.name
                );
                assert!(
                    !plan.iter().any(|line| line.contains("AUTOMATIC")
                        && [
                            " versions ",
                            " file ",
                            " path_members ",
                            " publications ",
                            " packages "
                        ]
                        .iter()
                        .any(|alias| line.contains(alias))),
                    "{state} {} must use declared indexes for persisted path membership: {plan:?}",
                    query.name
                );
            }
        }
    }

    #[cfg(test)]
    /// No production statement opens a resolution table outside tier 1.
    ///
    /// Tier 2 is computed on demand, so a statement that reads one of its
    /// families is reading rows the writer no longer produces. The check is
    /// structural: SQLite's own bytecode names every b-tree a statement
    /// opens through its root page, and `sqlite_schema` maps that root page
    /// back to a table. No source text is scanned, so a statement assembled
    /// at runtime is covered exactly as a literal one is.
    #[test]
    fn policy_unit_batch_uses_typed_key_index_with_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        for ordinal in 0..128 {
            conn.execute(
                "INSERT INTO policy_units(policy_semantic_hash,family,partition_kind,seed_rel_path,seed_blob_oid,configuration_fingerprint,active_model_set_hash,engine_epoch,completion,budget_mode,product_kind,product,read_set_digest,published_at,product_read_bytes) VALUES(?1,'match','seed',?2,?3,?4,?5,?6,'complete','exhaustive','rows',jsonb('{}'),zeroblob(32),1,64)",
                rusqlite::params!["a".repeat(64),format!("f{ordinal}.java"),"1".repeat(40),"b".repeat(64),"c".repeat(64),"d".repeat(64)],
            ).unwrap();
        }
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &pinned("policy_unit_batch"));
            let drive_index = plan
                .iter()
                .position(|line| line.contains("SCAN requested VIRTUAL TABLE"))
                .unwrap_or_else(|| {
                    panic!("{state}: policy_unit_batch must drive from json_each: {plan:?}")
                });
            let seek_index = plan
                .iter()
                .position(|line| {
                    (line.contains("SEARCH units USING INDEX policy_units_key (")
                        || line.contains("SEARCH units USING COVERING INDEX policy_units_key ("))
                        && line.contains("operand_question_digest=?)")
                })
                .unwrap_or_else(|| {
                    panic!(
                        "{state}: policy_unit_batch must seek all 18 columns of policy_units_key: {plan:?}"
                    )
                });
            assert!(
                drive_index < seek_index,
                "{state}: json_each must drive before index seek: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| {
                    line.starts_with("SCAN units")
                        || line.contains("AUTOMATIC")
                        || line.contains("TEMP B-TREE")
                }),
                "{state}: {plan:?}"
            );

            let snapshot_plan = explain_pin(&conn, &pinned("policy_unit_snapshots"));
            assert!(
                snapshot_plan.iter().any(|line| {
                    line.contains("SEARCH policy_unit_snapshots USING PRIMARY KEY (unit_id=?)")
                        || line.contains(
                            "SEARCH policy_unit_snapshots USING COVERING INDEX sqlite_autoindex_policy_unit_snapshots_1 (unit_id=?)",
                        )
                }),
                "{state}: policy_unit_snapshots must seek by unit_id: {snapshot_plan:?}"
            );
            assert!(
                !snapshot_plan.iter().any(|line| {
                    line.starts_with("SCAN policy_unit_snapshots") || line.contains("AUTOMATIC")
                }),
                "{state}: {snapshot_plan:?}"
            );
        }
    }

    /// #13401: the import-provenance builder runs once per blob. Each statement
    /// must seek by the blob prefix, so a large file never scans a whole table.
    #[cfg(test)]
    #[test]
    fn rust_import_provenance_statements_seek_by_blob_in_both_statistics_states() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().expect("open store");
            let conn = store.conn.lock().expect("store mutex");
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            store
                .select_writer_workspace_snapshots(&conn, &HashMap::default())
                .expect("workspace selection views");
            prepare_pin_context(&conn);
            state.install(&conn);
            for name in [
                "rust_import_provenance_contexts",
                "rust_import_provenance_routes",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().all(|step| {
                        !step.contains("AUTOMATIC")
                            && !step.contains("CO-ROUTINE")
                            && !step.contains("source_occurrence_arenas")
                            && !step.starts_with("SCAN ")
                    }),
                    "{state} {name} must seek, never scan or build an index: {plan:#?}"
                );
                assert!(
                    plan.iter().any(|step| step.contains("blob_id=?")),
                    "{state} {name} must seek by blob: {plan:#?}"
                );
            }
        }
    }
    #[cfg(test)]
    #[test]
    #[hardwon("#22647: Rust import and external type probes scanned the entire blob")]
    fn rust_import_probes_seek_within_the_blob() {
        use rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG;

        fn seed(conn: &Connection) {
            prepare_pin_context(conn);
            conn.execute_batch(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id) VALUES(1,1);
                 INSERT INTO resolution_identities
                   (id,identity_digest,semantic_language,namespace,spelling)
                 VALUES(1,zeroblob(32),1,3,'T');
                 INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope)
                 VALUES(1,1,randomblob(32),10),(1,2,randomblob(32),20),(1,3,randomblob(32),NULL);
                 INSERT INTO resolution_semantic_catalog
                   (blob_id,local_key,identity_digest,import_source_site,
                    import_start_byte,import_end_byte,import_route_kind)
                 VALUES(1,7,randomblob(32),1,1,5,'named'),(1,8,randomblob(32),2,20,25,'star'),
                       (1,9,randomblob(32),3,40,45,'named'),(1,10,randomblob(32),4,6,8,'named');
                 WITH routes(id,node,token,tail) AS (
                   VALUES(1,1,7,1),(2,2,8,1),(3,3,9,NULL),(4,-1,10,1)
                 )
                 INSERT INTO resolution_paths
                   (blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,
                    root_terminal,body,end_fixed_key,end_open_tail)
                 SELECT 1,id,node,0,-1,0,1,
                   jsonb_array(0,0,0,0,jsonb_array(token,0),tail,0,0,jsonb('[0,0,[0,0,42]]')),
                   json_array(json_array(token),json_array(0)),tail IS NOT NULL FROM routes;

                 INSERT INTO source_fact_manifests
                   (blob_id,facts_version,source_bytes,occurrence_count,declaration_count,
                    declaration_unit_count,node_count,role_count,occurrence_role_count,
                    logical_rows,payload_bytes,publication_state)
                 VALUES(1,1,100,0,0,0,0,0,0,1,0,'building');
                 INSERT INTO source_rust_module_scopes
                   (blob_id,ordinal,parent_ordinal,declaration_id,module_name,
                    imports_macros,resolution_scope)
                 VALUES(1,0,NULL,NULL,'',0,10),(1,1,0,1,'a',0,20),(1,2,0,2,'b',0,30);
                 INSERT INTO source_rust_module_declarations
                   (blob_id,declaration_id,module_name,body_occurrence_id,body_provenance,
                    macro_use,test_gated,body_start_byte,body_end_byte)
                 VALUES(1,1,'a',1,0,0,0,20,40),(1,2,'b',2,0,0,0,40,60);
                 INSERT INTO source_rust_import_contexts
                   (blob_id,declaration_occurrence_id,owner_module,visibility,cfg_condition,
                    native_scope,declaration_start_byte,declaration_end_byte)
                 VALUES(1,1,'','private','unix',10,1,5),(1,2,'','private','always',20,20,25),
                       (1,3,'','private','always',30,40,45),(1,4,'','private','windows',10,6,8),
                       (1,5,'','private','unix',NULL,9,10);
                 INSERT INTO source_imports
                   (blob_id,import_id,statement,is_wildcard,is_global,declaration_occurrence_id,
                    declaration_start_byte,declaration_end_byte)
                 SELECT blob_id,declaration_occurrence_id,'use',0,0,declaration_occurrence_id,
                        declaration_start_byte,declaration_end_byte
                 FROM source_rust_import_contexts;
                 INSERT INTO rust_import_targets
                   (blob_id,lang,ordinal,module_path,source_import_id,source_context_occurrence_id,
                    is_glob,leading_absolute,is_extern_crate,is_macro_use,cfg_condition)
                 SELECT blob_id,'rust',import_id,'m',import_id,import_id,NULL,NULL,NULL,NULL,NULL
                 FROM source_imports UNION ALL SELECT 1,'rust',6,'n',2,2,NULL,NULL,NULL,NULL,NULL;
                 INSERT INTO rust_import_targets
                   (blob_id,lang,ordinal,module_path,source_import_id,owner_module,owner_start,
                    owner_end,visibility,is_glob,leading_absolute,is_extern_crate,is_macro_use)
                 VALUES(1,'rust',7,'legacy',1,'',0,100,'private',NULL,NULL,NULL,NULL);",
            )
            .unwrap();
        }

        fn check(conn: &Connection, state: &str) {
            let previous = conn.db_config(SQLITE_DBCONFIG_ENABLE_QPSG).unwrap();
            for qpsg in [false, true] {
                conn.set_db_config(SQLITE_DBCONFIG_ENABLE_QPSG, qpsg)
                    .unwrap();
                let label = format!("{state} qpsg={qpsg}");
                let routes = pinned("rust_import_provenance_routes");
                let external = pinned("rust_point_external_type_identity");
                let scopes = pinned("rust_point_scopes");
                let seek = |plan: &[String], alias: &str, index: &str, terms: &str| {
                    let search = format!("SEARCH {alias} USING ");
                    let scan = format!("SCAN {alias}");
                    assert!(
                        plan.iter().any(|step| step.starts_with(&search)
                            && step.contains(index)
                            && step.contains(terms))
                            && !plan.iter().any(|step| {
                                step.starts_with(&scan)
                                    || step.starts_with(&search)
                                        && step.contains("PRIMARY KEY (blob_id=?)")
                                    || step.contains("AUTOMATIC")
                                    || step.contains("CO-ROUTINE")
                            }),
                        "{label} {alias} {terms}: {plan:#?}"
                    );
                };
                let plan = explain_pin(conn, &routes);
                seek(&plan, "scope", "INDEX", "(blob_id=? AND source_scope=?)");
                seek(
                    &plan,
                    "route",
                    "resolution_paths_forward",
                    "(blob_id=? AND start_node=?)",
                );
                seek(&plan, "token", "PRIMARY KEY", "(blob_id=? AND local_key=?)");
                assert!(
                    !plan.iter().any(|s| s.contains("BLOOM")),
                    "{label}: {plan:?}"
                );
                seek(
                    &explain_pin(conn, &external),
                    "binding",
                    "resolution_paths_reverse",
                    "(blob_id=? AND end_node=?)",
                );
                let mut nested_scopes = pinned("rust_point_scopes");
                nested_scopes.params = vec![
                    rusqlite::types::Value::Integer(1),
                    rusqlite::types::Value::Integer(20),
                ];
                for query in [&scopes, &nested_scopes] {
                    let plan = explain_pin(conn, query);
                    seek(
                        &plan,
                        "import_declaration",
                        "COVERING INDEX source_imports_declaration_range",
                        "(blob_id=? AND declaration_start_byte>? AND declaration_start_byte<?)",
                    );
                    seek(
                        &plan,
                        "target",
                        "idx_rust_import_targets_source_import",
                        "(blob_id=? AND source_import_id=?)",
                    );
                    seek(
                        &plan,
                        "context",
                        "PRIMARY KEY",
                        "(blob_id=? AND declaration_occurrence_id=?)",
                    );
                }

                // The two conditional contexts for scope 10 contribute only one route.
                let rows = conn
                    .prepare(&routes.sql)
                    .unwrap()
                    .query_map([1], |row| {
                        Ok([
                            row.get::<_, i64>(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ])
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(rows, [[10, 7, 1, 5, 42]], "{label}");

                // Named open binding, star, closed tail, root start, missing, wrong namespace.
                let mut stmt = conn.prepare(&external.sql).unwrap();
                for (key, ns, hit) in [
                    (7, 3, true),
                    (8, 3, false),
                    (9, 3, false),
                    (10, 3, false),
                    (11, 3, false),
                    (7, 4, false),
                ] {
                    assert_eq!(
                        stmt.exists([1, key, ns]).unwrap(),
                        hit,
                        "{label} key={key} ns={ns}"
                    );
                }
                let mut stmt = conn.prepare(&scopes.sql).unwrap();
                for scope in [10, 20, 30] {
                    let rows = stmt
                        .query_map([1, scope], |r| r.get::<_, i32>(0))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    assert_eq!(rows, [scope], "{label} scope={scope}");
                }
            }
            conn.set_db_config(SQLITE_DBCONFIG_ENABLE_QPSG, previous)
                .unwrap();
        }

        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            seed(&conn);
            state.install(&conn);
            check(&conn, &state.to_string());
        }

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        seed(&conn);
        PlannerStatisticsState::Representative.install(&conn);
        let scope_index: String = conn
            .query_row(
                "SELECT idx.name FROM pragma_index_list('resolution_node_catalog') idx
                 WHERE idx.\"unique\"=1 AND (SELECT group_concat(name,',' ORDER BY seqno)
                   FROM pragma_index_info(idx.name))='blob_id,source_scope'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        // Replace fixture samples and estimates for just these tables with the observed
        // searchtools_service skew. STAT4 would otherwise override the STAT1 estimates.
        conn.execute_batch(
            "DELETE FROM sqlite_stat4 WHERE tbl IN
             ('resolution_node_catalog','resolution_paths','source_imports','rust_import_targets');
             DELETE FROM sqlite_stat1 WHERE tbl IN
             ('resolution_node_catalog','resolution_paths','source_imports','rust_import_targets');
             INSERT INTO sqlite_stat1(tbl,idx,stat) VALUES
               ('resolution_node_catalog','resolution_node_catalog','191131 1001 1'),
               ('resolution_paths','resolution_paths','119410 1001 1'),
               ('resolution_paths','resolution_paths_forward','119410 1001 1001 1 1 1 1'),
               ('resolution_paths','resolution_paths_reverse','119410 1001 1001 1001 1 1 1'),
               ('source_imports','source_imports','507 507 1'),
               ('source_imports','source_imports_declaration_range','507 507 3 3'),
               ('source_imports','idx_source_imports_declaration','507 507 3'),
               ('source_imports','idx_source_imports_dynamic_include_blob','0 0 0'),
               ('source_imports','idx_source_imports_identifier','485 2 2 1'),
               ('rust_import_targets','rust_import_targets','507 507 1'),
               ('rust_import_targets','idx_rust_import_targets_bound','507 2'),
               ('rust_import_targets','idx_rust_import_targets_imported_name','0 0 0 0'),
               ('rust_import_targets','idx_rust_import_targets_module','507 7'),
               ('rust_import_targets','idx_rust_import_targets_source_import','507 507 1 1'),
               ('rust_import_targets','idx_rust_import_targets_unresolved_legacy_alias','0 0 0'),
               ('rust_import_targets','idx_rust_import_targets_unresolved_source_alias',
                '485 485 1 1');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sqlite_stat1(tbl,idx,stat)
             VALUES('resolution_node_catalog',?1,'191131 1001 1001')",
            [scope_index],
        )
        .unwrap();
        conn.execute_batch("ANALYZE sqlite_schema").unwrap();
        check(&conn, "searchtools_service");
    }

    #[cfg(test)]
    #[hardwon("#6218: TEMP root pages were mistaken for unrelated main-schema tables")]
    #[test]
    fn no_pinned_statement_opens_a_resolution_table_outside_tier_one() {
        let store = AnalyzerStore::open_ephemeral().expect("open store");
        let conn = store.conn.lock().expect("store mutex");
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        store
            .select_writer_workspace_snapshots(&conn, &HashMap::default())
            .expect("workspace selection views");
        prepare_pin_context(&conn);
        let _staging = prepare_staged_writer_replay(&conn).expect("Rust writer staging");
        let mut opened_any = false;
        let mut opened_compilation_symbols = false;
        let mut opened_variant_tables = std::collections::BTreeSet::new();
        for query in pinned_queries() {
            let mut statement = conn
                .prepare(&format!("EXPLAIN {}", query.sql))
                .unwrap_or_else(|error| {
                    panic!("pinned query {} does not prepare: {error}", query.name)
                });
            let roots = statement
                .query_map(rusqlite::params_from_iter(query.params.iter()), |row| {
                    Ok((
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })
                .expect("explain pinned query bytecode")
                .collect::<rusqlite::Result<Vec<_>>>()
                .expect("collect pinned query bytecode")
                .into_iter()
                // P3 selects the database: main is 0, TEMP is 1. Root pages
                // are only unique within that database; TEMP inputs are not
                // persisted tier-one families.
                .filter(|(opcode, _, database)| opcode == "OpenRead" && *database == 0)
                .map(|(_, root, _)| root)
                .collect::<std::collections::BTreeSet<_>>();
            drop(statement);
            for root in roots {
                let table = conn
                    .query_row(
                        "SELECT COALESCE(tbl_name, name) FROM sqlite_schema WHERE rootpage = ?1",
                        [root],
                        |row| row.get::<_, String>(0),
                    )
                    .ok();
                let Some(table) = table else { continue };
                if matches!(
                    table.as_str(),
                    "workspace_file_versions"
                        | "csharp_source_condition_symbols"
                        | "csharp_undecided_chains"
                ) {
                    opened_variant_tables.insert(table.clone());
                    continue;
                }
                if table == "csharp_compilation_symbols" {
                    opened_compilation_symbols = true;
                    let columns = conn.prepare("SELECT name FROM pragma_table_info('csharp_compilation_symbols') ORDER BY cid").unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                    assert_eq!(columns, ["compilation_id", "symbol", "source"]);
                    continue;
                }
                if !table.starts_with("resolution_")
                    && !table.starts_with("python_member_operation")
                    && table != "python_import_module_operands"
                {
                    continue;
                }
                opened_any = true;
                assert!(
                    super::super::resolution::PERSISTED_RESOLUTION_TABLES.contains(&table.as_str())
                        || matches!(
                            table.as_str(),
                            "python_member_operations"
                                | "python_member_operation_names"
                                | "python_import_module_operands"
                        ),
                    "pinned query {} opens {table}, which tier 1 does not persist",
                    query.name
                );
            }
        }
        assert!(
            opened_variant_tables
                == [
                    "workspace_file_versions",
                    "csharp_source_condition_symbols",
                    "csharp_undecided_chains"
                ]
                .into_iter()
                .map(str::to_owned)
                .collect()
                && opened_compilation_symbols,
            "the pinned configuration projection must actually read all C# variant rows: {opened_variant_tables:?}"
        );
        assert!(
            opened_any,
            "the registry must contain at least one resolution reader for this pin to mean anything"
        );
    }

    #[cfg(test)]
    /// A blob and a declaration are enough to make `ANALYZE` describe the
    /// store's own write path. (`ANALYZE` writes no `sqlite_stat1` row for an
    /// empty table, so an untouched store legitimately produces almost none.)
    #[test]
    fn refreshing_planner_statistics_covers_the_store_write_path() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        {
            let conn = store.conn.lock().expect("store mutex");
            insert_one_declaration(&conn);
        }
        let evidence = store.refresh_planner_statistics().unwrap();
        let conn = store.conn.lock().expect("store mutex");
        assert_eq!(
            evidence.stat1_rows,
            planner_statistics_row_count(&conn).unwrap(),
            "the reported row count must match what the store holds"
        );
        let analyzed: HashSet<String> = conn
            .prepare("SELECT DISTINCT tbl FROM sqlite_stat1")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        for table in ["blobs", "code_units"] {
            assert!(
                analyzed.contains(table),
                "ANALYZE must produce statistics for {table}: {analyzed:?}"
            );
        }
    }

    #[cfg(test)]
    /// A no-op rebuild and modest blob growth keep the previous statistics.
    #[test]
    #[hardwon("#6458: each new scoped-build blob triggered a full-store ANALYZE")]
    fn the_stale_check_tolerates_modest_blob_growth() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        {
            let conn = store.conn.lock().expect("store mutex");
            insert_one_declaration(&conn);
            conn.execute_batch(
                "WITH RECURSIVE inputs(n) AS (
                   VALUES(2) UNION ALL SELECT n + 1 FROM inputs WHERE n < 100
                 ) INSERT INTO blobs(blob_oid, lang)
                   SELECT printf('%040d', n), 'rust' FROM inputs;",
            )
            .unwrap();
        }
        assert!(
            store
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_some(),
            "a store with no statistics must refresh"
        );
        assert!(
            store
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none(),
            "an unchanged store must not re-analyze"
        );
        {
            let conn = store.conn.lock().expect("store mutex");
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang) VALUES(?1, 'java')",
                [OID],
            )
            .unwrap();
        }
        assert!(
            store
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none(),
            "one new file must not re-analyze every table"
        );
        assert!(
            store
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none(),
            "and must then settle again"
        );
    }

    #[cfg(test)]
    /// A pinned query whose plan the captured corpus statistics change, so a
    /// test can see which statistics a connection is planning with.
    ///
    /// The path-symbol lookups are the two pins that moved on all thirty-six
    /// corpus stores (issue #3016's corpus report), which is why one of them is
    /// the subject here.
    const STATISTICS_SENSITIVE_PIN: &str = "exact_path_symbol_fqn";

    #[cfg(test)]
    /// A refresh makes this store's own pooled readers plan again (issue
    /// #3029).
    ///
    /// The middle assertion is the defect this test exists for: a reader that
    /// has already answered a query keeps the statistics it loaded, so without
    /// the recycle the new plan appears only when the whole store is reopened.
    /// The first refresh here is what makes the second one representative of
    /// the collection hook rather than of the build hook: creating
    /// `sqlite_stat1` is a schema change every connection notices, and
    /// rewriting its rows is not.
    #[test]
    #[hardwon("d78f9a16030c: pooled readers retained statements prepared under old statistics")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_refresh_makes_a_pooled_reader_plan_with_the_new_statistics() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        {
            let conn = store.conn.lock().expect("store mutex");
            insert_one_declaration(&conn);
        }
        store.refresh_planner_statistics().unwrap();
        let pin = pinned(STATISTICS_SENSITIVE_PIN);

        let planned_without = {
            let conn = store.read_conn().expect("pooled reader");
            explain_pin(&conn, &pin)
        };
        assert_eq!(
            store.readers.idle_len(),
            1,
            "the reader must be back in the pool, checked in with the plans it just made"
        );

        // Rewrite the statistics the way a collection's refresh does, without
        // telling the pool.
        store
            .conn
            .execute(|conn| with_representative_statistics(conn));
        let planned_by_the_stale_reader = {
            let conn = store.read_conn().expect("pooled reader");
            explain_pin(&conn, &pin)
        };
        assert_eq!(
            planned_by_the_stale_reader, planned_without,
            "a checked-in reader keeps the statistics it loaded, which is what the recycle is for"
        );

        assert_eq!(
            store.recycle_readers_for_new_statistics(),
            1,
            "the recycle must close the one idle reader"
        );
        let planned_with = {
            let conn = store.read_conn().expect("pooled reader");
            explain_pin(&conn, &pin)
        };
        assert_ne!(
            planned_with, planned_without,
            "after the recycle the pool must hand back a reader that planned with the new statistics"
        );
    }

    #[cfg(test)]
    /// A reader that was out while the statistics changed is closed when it
    /// comes back rather than returned to the idle set.
    ///
    /// This is the half a bare "drop the idle readers" recycle would miss: the
    /// reader checked out across the refresh is exactly the one a busy server
    /// has, and reusing it would keep the old plans indefinitely.
    #[test]
    #[hardwon("d78f9a16030c: a reader checked out during refresh could re-enter the stale pool")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_reader_checked_out_across_a_refresh_is_not_returned_to_the_pool() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        {
            let conn = store.conn.lock().expect("store mutex");
            insert_one_declaration(&conn);
        }
        store.refresh_planner_statistics().unwrap();

        let reader = store.read_conn().expect("pooled reader");
        assert_eq!(store.readers.idle_len(), 0);
        assert_eq!(
            store.recycle_readers_for_new_statistics(),
            0,
            "there is no idle reader to close while this one is out"
        );
        drop(reader);
        assert_eq!(
            store.readers.idle_len(),
            0,
            "the reader that was out across the refresh must be closed on checkin"
        );

        let reader = store.read_conn().expect("pooled reader");
        drop(reader);
        assert_eq!(
            store.readers.idle_len(),
            1,
            "and the connection opened after the refresh must be kept"
        );
    }

    #[cfg(test)]
    /// A store that holds blobs but no statistics gets them when it is opened
    /// (issue #3031), and a store whose statistics are current does not pay for
    /// the check twice.
    ///
    /// The repair is counted rather than timed: `ANALYZE` on a one-blob store
    /// is too fast to distinguish from the open around it.
    #[test]
    #[hardwon("d78f9a16030c: opening a populated store without sqlite_stat1 left a latency cliff")]
    fn opening_a_built_store_without_statistics_repairs_them_once() {
        let _guard = statistics_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("cache.db");
        {
            let store = AnalyzerStore::open_persistent(&db_path).unwrap();
            store.conn.execute(|conn| insert_one_declaration(conn));
            assert_eq!(
                store.planner_statistics_rows().unwrap(),
                0,
                "this is the state a build under BIFROST_STORE_STATISTICS=off leaves behind"
            );
        }

        {
            let store = AnalyzerStore::open_persistent(&db_path).unwrap();
            assert!(
                store.conn.repaired_planner_statistics_on_open(),
                "opening a built store with no statistics must analyze it"
            );
            assert!(
                store.planner_statistics_rows().unwrap() > 0,
                "and must leave real statistics behind"
            );
        }

        let store = AnalyzerStore::open_persistent(&db_path).unwrap();
        assert!(
            !store.conn.repaired_planner_statistics_on_open(),
            "a store whose statistics still describe it must not be analyzed again"
        );
    }

    #[cfg(test)]
    /// An empty store is not analyzed on open.
    ///
    /// `ANALYZE` writes no row for an empty table, so a store with nothing in
    /// it would read as stale at every open and pay for a refresh that can
    /// produce nothing. Every ephemeral workspace opens exactly such a store.
    #[test]
    #[hardwon("d78f9a16030c: empty-store open must avoid an unnecessary statistics pass")]
    fn opening_an_empty_store_does_not_analyze_it() {
        let _guard = statistics_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&temp.path().join("cache.db")).unwrap();
        assert!(
            !store.conn.repaired_planner_statistics_on_open(),
            "an empty database has no cardinalities to describe"
        );
        assert_eq!(store.planner_statistics_rows().unwrap(), 0);
    }

    #[cfg(test)]
    #[test]
    #[hardwon("3a6d7f8f6938: retained reports left plans stale after other statistics loads")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer reader use tests statistics recycling"
    )]
    fn a_retained_report_loads_changed_external_statistics_once() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::{Arc, Mutex};

        let _guard = statistics_env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let directory = tempfile::tempdir().unwrap();
        let db = directory.path().join("cache.db");
        {
            let setup = AnalyzerStore::open_persistent(&db).unwrap();
            setup.conn.execute(|conn| {
                insert_one_declaration(conn);
                conn.execute_batch("ANALYZE;").unwrap();
            });
        }
        let external = Connection::open(&db).unwrap();
        external
            .execute_batch(
                "PRAGMA foreign_keys=OFF;
                 INSERT INTO resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail) VALUES (1, 'unresolved_import', 'fixture', jsonb('{}'));
                 BEGIN IMMEDIATE;",
            )
            .unwrap();
        // The existing statistics make open read-only even while another
        // connection holds the write lock.
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        assert!(!store.conn.repaired_planner_statistics_on_open());
        external.execute_batch("COMMIT;").unwrap();
        let analyses = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&analyses);
        let _listener = store.conn.execute(move |conn| {
            attach_listener(
                conn,
                Arc::new(move |event| {
                    if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                        && sql.starts_with("ANALYZE")
                    {
                        recorded
                            .lock()
                            .unwrap()
                            .push(sql.trim_end_matches(';').to_owned());
                    }
                }),
            )
        });
        let prime_reader = || {
            let reader = store.read_conn().unwrap();
            reader
                .query_row(
                    "SELECT count(*) FROM resolution_unit_summary_gaps",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap();
        };
        prime_reader();
        assert_eq!(store.readers.idle_len(), 1);
        external
            .execute_batch(
                "ANALYZE resolution_unit_summary_gaps;
                 UPDATE sqlite_stat1 SET stat='50000 50000 50000 1'
                   WHERE tbl='resolution_unit_summary_gaps';",
            )
            .unwrap();
        // The writer loaded this table before it had statistics. The on-disk
        // rows now make the table eligible for retention.
        let refreshed = store.refresh_planner_statistics_if_stale().unwrap();
        assert!(refreshed.is_none(), "unexpected refresh: {refreshed:?}");
        assert_eq!(store.readers.idle_len(), 0);

        let reports_gap = || {
            store.conn.execute(|conn| {
                let mut report = conn.prepare("PRAGMA optimize(0x10013)").unwrap();
                report
                    .query_map([], |row| row.get::<_, String>(0))
                    .unwrap()
                    .any(|sql| sql.unwrap() == "ANALYZE \"main\".\"resolution_unit_summary_gaps\"")
            })
        };
        assert!(
            reports_gap(),
            "the inflated statistics must still re-report"
        );
        prime_reader();
        assert!(
            store
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none()
        );
        assert_eq!(store.readers.idle_len(), 1);
        assert_eq!(*analyses.lock().unwrap(), ["ANALYZE sqlite_schema"]);

        external
            .execute("UPDATE cache_state SET gc_claim_until=1 WHERE id=1", [])
            .unwrap();
        assert!(
            store
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none()
        );
        assert_eq!(store.readers.idle_len(), 1);

        let statistics = || {
            let stat: String = external
                .query_row(
                    "SELECT stat FROM sqlite_stat1 WHERE tbl='resolution_unit_summary_gaps'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let sample: Vec<u8> = external
                .query_row(
                    "SELECT sample FROM sqlite_stat4 WHERE tbl='resolution_unit_summary_gaps'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            (stat, sample)
        };
        let (previous_stat, previous_sample) = statistics();
        external
            .execute_batch(
                "BEGIN IMMEDIATE;
                 UPDATE resolution_unit_summary_gaps SET subject='changed sample';
                 ANALYZE resolution_unit_summary_gaps;
                 UPDATE sqlite_stat1 SET stat='50000 50000 50000 1'
                   WHERE tbl='resolution_unit_summary_gaps';
                 COMMIT;",
            )
            .unwrap();
        let (current_stat, current_sample) = statistics();
        assert_eq!(current_stat, previous_stat);
        assert_ne!(current_sample, previous_sample);
        assert!(
            store
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none()
        );
        assert_eq!(store.readers.idle_len(), 0);
        prime_reader();
        assert!(
            store
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none()
        );
        assert_eq!(store.readers.idle_len(), 1);
        assert_eq!(
            *analyses.lock().unwrap(),
            ["ANALYZE sqlite_schema", "ANALYZE sqlite_schema"],
        );

        store.conn.execute(|conn| {
            conn.execute(
                "CREATE TABLE sibling_statistics_control(id INTEGER PRIMARY KEY)",
                [],
            )
            .unwrap();
        });
        let sibling = AnalyzerStore::open_persistent(&db).unwrap();
        assert_eq!(store.conn.identity(), sibling.conn.identity());
        assert!(
            sibling
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none()
        );
        let another = AnalyzerStore::open_persistent(&db).unwrap();
        assert_eq!(store.conn.identity(), another.conn.identity());
        assert!(
            another
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none()
        );
        assert_eq!(
            *analyses.lock().unwrap(),
            ["ANALYZE sqlite_schema", "ANALYZE sqlite_schema"],
            "the shared writer is already current",
        );
        let prime_sibling = || {
            let reader = sibling.read_conn().unwrap();
            reader
                .query_row(
                    "SELECT count(*) FROM resolution_unit_summary_gaps",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap();
        };
        prime_sibling();
        assert_eq!(sibling.readers.idle_len(), 1);
        let version = |store: &AnalyzerStore| {
            store
                .conn
                .execute(|conn| super::main_data_version(conn).unwrap())
        };
        let before = version(&store);
        store.conn.execute(|conn| {
            conn.execute("INSERT INTO sibling_statistics_control VALUES(1)", [])
                .unwrap();
        });
        let refresh = store
            .refresh_planner_statistics_if_stale()
            .unwrap()
            .unwrap();
        assert_eq!(refresh.analyzed_tables, ["sibling_statistics_control"]);
        assert_eq!(version(&store), before);
        let analysis_count = analyses.lock().unwrap().len();
        assert_eq!(sibling.readers.idle_len(), 1);
        assert!(
            sibling
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none()
        );
        assert_eq!(sibling.readers.idle_len(), 0);
        prime_sibling();
        assert!(
            sibling
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none()
        );
        assert_eq!(sibling.readers.idle_len(), 1);
        assert_eq!(analyses.lock().unwrap().len(), analysis_count);

        // Full analysis replaces the inflated statistics, so the next
        // sibling pass has no retained report but still owes its pool a recycle.
        store.refresh_planner_statistics().unwrap();
        assert!(!reports_gap());
        assert!(
            sibling
                .refresh_planner_statistics_if_stale()
                .unwrap()
                .is_none()
        );
        assert_eq!(sibling.readers.idle_len(), 0);
    }

    #[cfg(test)]
    /// One blob with one declaration, so `ANALYZE` has rows to describe.
    fn insert_one_declaration(conn: &Connection) {
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(conn);
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang) VALUES(?1, 'rust')",
            [OID],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO code_units(
               blob_id, lang, unit_key, kind, short_name, identifier, content_qualifier,
               exact_fqn, synthetic, is_type_alias, in_declarations, in_definition_lookup
             )
             SELECT id, 'rust', 0, 0, 'Widget', 'Widget', '', 'pkg.Widget', 0, 0, 1, 1
             FROM blobs WHERE blob_oid = ?1",
            [OID],
        )
        .unwrap();
    }
}

#[cfg(test)]
mod native_tests {
    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::Connection;

    use super::super::ReaderPool;

    #[cfg(test)]
    #[test]
    #[hardwon("#3029: readers checked out across statistics refresh could re-enter the stale pool")]
    fn statistics_refresh_retires_idle_and_checked_out_readers() {
        use super::super::SelectedReader;

        let pool = ReaderPool::new(std::path::PathBuf::new());
        let open = |statistics_epoch| SelectedReader {
            serial: 0,
            pooled_after_clear: false,
            conn: Connection::open_in_memory().unwrap(),
            selection: None,
            resolution_selection: None,
            macro_frontier: None,
            statistics_epoch,
            query_planner_stability_before_resolution: None,
        };
        let (old_epoch, empty) = pool.acquire();
        assert!(empty.is_none());
        let (second_epoch, empty) = pool.acquire();
        assert!(empty.is_none());
        let (opening_epoch, empty) = pool.acquire();
        assert!(empty.is_none());
        pool.checkin(open(old_epoch));
        pool.checkin(open(second_epoch));
        let (_, borrowed) = pool.acquire();
        assert_eq!(pool.recycle(), 1);
        assert_eq!(pool.idle_len(), 0);
        pool.checkin(borrowed.unwrap());
        assert_eq!(pool.idle_len(), 0);
        // An open racing the refresh keeps its old stamp and releases its permit.
        pool.checkin(open(opening_epoch));
        assert_eq!(pool.idle_len(), 0);
        let (new_epoch, empty) = pool.acquire();
        assert!(empty.is_none());
        assert_ne!(old_epoch, new_epoch);
        pool.checkin(open(new_epoch));
        assert_eq!(pool.idle_len(), 1);
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3029: active and streaming reader pools retained plans from old statistics")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn refresh_recycles_all_store_reader_classes_and_populates_statistics() {
        let store = super::AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute(|conn| {
            conn.execute_batch(
                "CREATE TABLE planner_fixture(k INTEGER PRIMARY KEY, value INTEGER NOT NULL);
                 CREATE INDEX planner_fixture_value ON planner_fixture(value);
                 WITH RECURSIVE inputs(k) AS (
                   VALUES(1) UNION ALL SELECT k + 1 FROM inputs WHERE k < 2000
                 ) INSERT INTO planner_fixture SELECT k, k % 3 FROM inputs;",
            )
            .unwrap();
        });
        for pool in [
            &store.readers,
            &store.active_readers,
            &store.streaming_readers,
        ] {
            let reader = store
                .read_conn_from_pool(pool, crate::cache_db::open_readonly_temp_connection)
                .unwrap();
            let count: i64 = reader
                .query_row("SELECT count(*) FROM planner_fixture", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, 2000);
            drop(reader);
            assert_eq!(pool.idle_len(), 1);
        }
        let borrowed = store.read_conn().unwrap();
        assert!(store.refresh_planner_statistics().unwrap().stat1_rows > 0);
        drop(borrowed);
        for pool in [
            &store.readers,
            &store.active_readers,
            &store.streaming_readers,
        ] {
            assert_eq!(pool.idle_len(), 0);
        }
        let reader = store.read_conn().unwrap();
        let plan: String = reader
            .query_row(
                "EXPLAIN QUERY PLAN SELECT k FROM planner_fixture WHERE value = ?1",
                [1],
                |row| row.get(3),
            )
            .unwrap();
        assert!(plan.contains("planner_fixture_value"), "{plan}");
        drop(reader);
        store.conn.execute(|conn| {
            conn.execute(
                "UPDATE sqlite_stat1 SET stat = '9000 3000' WHERE idx = 'planner_fixture_value'",
                [],
            )
            .unwrap();
        });
        store.reload_planner_statistics().unwrap();
        assert_eq!(store.readers.idle_len(), 0);
        let retained: String = store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT stat FROM sqlite_stat1 WHERE idx = 'planner_fixture_value'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained, "9000 3000", "reload must not resample statistics");
    }
}

#[cfg(test)]
mod rust_crate_row_plans {
    use super::pinned_plans::{explain_pin, pinned};
    use crate::analyzer::store::AnalyzerStore;
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

    #[test]
    fn rust_reverse_root_routes_seek_target_and_revision_selection() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&conn, &Default::default())
            .unwrap();
        super::pinned_plans::prepare_pin_context(&conn);
        let query = pinned("rust_reverse_root_references");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            assert!(
                plan.iter()
                    .any(|line| line.contains("rust_placement_root_routes_target")
                        && line.contains("target_unit_key=?")
                        && line.contains("target_module_path=?")
                        && line.contains("target_name=?")),
                "{state}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .any(|line| line.contains("rust_placement_root_routes_target")
                        && line.contains("authority_digest>?")),
                "{state}: next digest must seek past the previous bucket: {plan:?}"
            );
            assert!(
                plan.iter().any(|line| line.starts_with("SEARCH route ")
                    && line.contains("authority_digest=?")
                    && line.contains("summary_id=?")
                    && line.contains("rel_path=?")
                    && line.contains("blob_id=?")),
                "{state}: selected endpoint range must seek a product: {plan:?}"
            );
            assert!(
                plan.iter().any(|line| line.starts_with("SEARCH selection ")
                    && line.contains("rust_placement_root_route_selections_digest")
                    && line.contains("product_digest=?")
                    && line.contains("workspace_id=?")),
                "{state}: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.starts_with("SCAN selection")
                    || line.starts_with("SCAN route")
                    || (line.contains("AUTOMATIC")
                        && (line.contains(" selection ") || line.contains(" route ")))),
                "{state}: {plan:?}"
            );
        }
    }

    #[test]
    fn rust_root_route_publisher_seeks_changed_placement_by_path() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&conn, &Default::default())
            .unwrap();
        super::pinned_plans::prepare_pin_context(&conn);
        let query = pinned("rust_placement_root_placements_by_path");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &query);
            assert!(
                plan.iter().any(|line| line.starts_with("SEARCH member ")
                    && line.contains("resolution_unit_summary_members_path")
                    && line.contains("rel_path=?")),
                "{state}: member path seek: {plan:?}"
            );
            assert!(
                plan.iter().any(|line| line.starts_with("SEARCH placement ")
                    && line.contains("resolution_unit_summary_placements_member")
                    && line.contains("summary_id=?")
                    && line.contains("member_ordinal=?")),
                "{state}: member placement seek: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.starts_with("SCAN member")
                    || line.starts_with("SCAN placement")
                    || (line.contains("AUTOMATIC")
                        && (line.contains(" member ") || line.contains(" placement ")))),
                "{state}: {plan:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13926: reverse claim reads visited every workspace sharing a path"
    )]
    fn incremental_claim_readers_seek_populated_relations() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        crate::analyzer::store::rust_crates::prepare_pin_context(&conn).unwrap();
        let workspace = "a".repeat(64);
        let producer = crate::analyzer::store::rust_crates::derivation_identity();
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'rust',0,1)",
            [&workspace],
        )
        .unwrap();
        conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,file_present) VALUES(1,?1,'rust',0,'p000/Cargo.toml',?2,'configuration',1,1)",rusqlite::params![workspace,"b".repeat(40)]).unwrap();
        conn.execute("INSERT INTO rust_package_route_versions(route_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,derivation_identity,input_digest,output_digest) VALUES(1,?1,0,'p000/Cargo.toml',1,1,?2,?3,?3)",rusqlite::params![workspace,producer,vec![9_u8;32]]).unwrap();
        conn.execute("INSERT INTO rust_package_route_input_versions(input_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,derivation_identity,input_digest) SELECT route_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,derivation_identity,input_digest FROM rust_package_route_versions WHERE route_set_id=1", []).unwrap();
        conn.execute("INSERT INTO rust_package_route_unit_inputs(unit_input_id,input_set_id,workspace_id,generation,unit_key,configuration_digest,walk_input_digest) VALUES(1,1,?1,0,?2,zeroblob(32),zeroblob(32))",rusqlite::params![workspace,vec![7_u8;32]]).unwrap();
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'rust',0,10)",
            [&workspace],
        )
        .unwrap();
        for package in 1_u8..64 {
            let id = i64::from(package) + 1;
            let manifest = format!("p{package:03}/Cargo.toml");
            let mut key = [0_u8; 32];
            key[31] = package;
            conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,file_present) VALUES(?1,?2,'rust',0,?3,?4,'configuration',1,1)",rusqlite::params![id,workspace,manifest,"b".repeat(40)]).unwrap();
            conn.execute("INSERT INTO rust_package_route_versions(route_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,derivation_identity,input_digest,output_digest) VALUES(?1,?2,0,?3,?1,1,?4,?5,?5)",rusqlite::params![id,workspace,manifest,producer,vec![9_u8;32]]).unwrap();
            conn.execute("INSERT INTO rust_package_route_input_versions(input_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,derivation_identity,input_digest) SELECT route_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,derivation_identity,input_digest FROM rust_package_route_versions WHERE route_set_id=?1", [id]).unwrap();
            conn.execute("INSERT INTO rust_package_route_unit_inputs(unit_input_id,input_set_id,workspace_id,generation,unit_key,configuration_digest,walk_input_digest) VALUES(?1,?1,?2,0,?3,zeroblob(32),zeroblob(32))",rusqlite::params![id,workspace,key]).unwrap();
        }
        conn.execute("WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<4095) INSERT INTO rust_workspace_claimed_paths(workspace_id,generation,unit_key,rel_path,derivation_identity,valid_from) SELECT ?1,0,CASE WHEN i%64=0 THEN ?2 ELSE unhex(printf('%064x',i%64)) END,CASE i WHEN 0 THEN 'probe/shared.rs' ELSE printf('unrelated/p%04d.rs',i) END,?3,10 FROM n",rusqlite::params![workspace,vec![7_u8;32],producer]).unwrap();
        // Populate many owners and historical tuples, so a one-unit seek does
        // not accidentally request the whole fixture after ANALYZE/STAT4.
        conn.execute_batch("INSERT INTO rust_workspace_claimed_paths(workspace_id,generation,unit_key,rel_path,derivation_identity,valid_from,valid_until) SELECT workspace_id,generation,unit_key,rel_path,derivation_identity,1,10 FROM rust_workspace_claimed_paths;
            INSERT INTO rust_package_route_input_reads
                SELECT 1,workspace_id,generation,rel_path,'candidate',rel_path,'',NULL,0
                FROM rust_workspace_claimed_paths WHERE valid_until IS NULL;
            INSERT INTO rust_claim_dirty_units SELECT unit_key FROM rust_workspace_claimed_paths WHERE rel_path='probe/shared.rs' AND valid_until IS NULL;
            INSERT INTO rust_claim_new SELECT unit_key,rel_path FROM rust_workspace_claimed_paths WHERE rel_path='probe/shared.rs' AND valid_until IS NULL;").unwrap();
        conn.execute_batch(
            "INSERT INTO rust_package_target_claims(route_set_id,unit_key,rel_path)
             SELECT 1,unit_key,rel_path FROM rust_workspace_claimed_paths WHERE valid_until IS NULL",
        )
        .unwrap();
        // The same path and probe key recur across workspaces, generations,
        // and closed versions even within the selected scope.
        for worktree in 0..16 {
            let scope = if worktree == 0 {
                workspace.clone()
            } else {
                format!("{worktree:064x}")
            };
            for generation in 0..4 {
                let file_id = 100 + 4 * worktree + generation;
                conn.execute(
                    "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'rust',?2,1)
                     ON CONFLICT DO NOTHING",
                    rusqlite::params![scope, generation],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO workspace_file_versions(
                        file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,file_present)
                     VALUES(?1,?2,'rust',?3,'history/Cargo.toml',?4,'configuration',1,1)",
                    rusqlite::params![file_id, scope, generation, "b".repeat(40)],
                )
                .unwrap();
                for version in 1..=8 {
                    let route = 1000 + 10 * file_id + version;
                    conn.execute(
                        "INSERT INTO rust_package_route_input_versions(
                            input_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,
                            valid_from,valid_until,derivation_identity,input_digest)
                         VALUES(?1,?2,?3,'history/Cargo.toml',?4,?5,?5+1,?6,zeroblob(32))",
                        rusqlite::params![route, scope, generation, file_id, version, producer],
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO rust_package_route_unit_inputs(
                            unit_input_id,input_set_id,workspace_id,generation,unit_key,
                            configuration_digest,walk_input_digest)
                         VALUES(?1,?1,?2,?3,zeroblob(32),zeroblob(32),zeroblob(32))",
                        rusqlite::params![route, scope, generation],
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO rust_package_route_input_reads
                         VALUES(?1,?2,?3,'probe/shared.rs','candidate','probe/shared.rs','',NULL,0)",
                        rusqlite::params![route, scope, generation],
                    )
                    .unwrap();
                }
            }
        }
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, index) in [
                ("rust_claim_membership", "rust_claims_membership"),
                ("rust_claim_unit_delta", "rust_claims_unit_delta"),
                (
                    "rust_claim_input_reads",
                    "rust_route_reads_path (workspace_id=? AND generation=? AND rel_path=?)",
                ),
                (
                    "rust_claim_input_probes",
                    "rust_route_reads_probe (workspace_id=? AND generation=? AND probe_key=?)",
                ),
                ("rust_claim_remove", "rust_claims_unit_delta"),
                ("rust_claim_add", "rust_claims_unit_delta"),
                ("rust_claim_input_carry", "rust_route_input_selection"),
                (
                    "rust_claim_projection_delete_attempt",
                    "rust_package_claims_path (rel_path=?)",
                ),
                (
                    "rust_claim_projection_close_history",
                    "rust_package_claims_path (rel_path=?)",
                ),
            ] {
                let query = pinned(name);
                let plan = explain_pin(&conn, &query);
                if matches!(name, "rust_claim_input_reads" | "rust_claim_input_probes") {
                    let units = conn
                        .prepare(&query.sql)
                        .unwrap()
                        .query_map(rusqlite::params_from_iter(&query.params), |row| {
                            row.get::<_, [u8; 32]>(0)
                        })
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    assert_eq!(units, [[7; 32]], "{name} {state}");
                }
                assert!(
                    plan.iter().any(|line| line.contains(index)),
                    "{name} {state}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|line| line.contains("AUTOMATIC")
                        || (line.contains("TEMP B-TREE")
                            && !matches!(
                                name,
                                "rust_claim_input_reads" | "rust_claim_input_probes"
                            ))
                        || line.contains("SCAN p")
                        || line.contains("SCAN r")),
                    "{name} {state}: {plan:?}"
                );
            }
        }
    }

    pub(super) fn seed_two_summary_published_inventory_fixture<'a>(
        conn: &'a rusqlite::Connection,
    ) -> (
        crate::analyzer::store::sealed_families::Fixture<'a>,
        crate::analyzer::store::rust_unit_summaries::staged::PlannerPinStage<'a>,
    ) {
        use crate::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL;
        let fixture = crate::analyzer::store::sealed_families::Fixture::new(conn);
        crate::analyzer::store::ensure_revisioned_workspace_views(conn).unwrap();
        super::pinned_plans::prepare_pin_context(conn);
        let staging = super::pinned_plans::prepare_staged_writer_replay(conn).unwrap();
        crate::analyzer::store::rust_crates::register_point_export_functions(conn).unwrap();
        let derivation_identity =
            crate::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity();
        // Seed provider summary (summary_id=1) with many conditional_binding rows across
        // modules so planner statistics represent a real multi-module crate, plus consumer
        // summary with a cross-crate glob edge to provider.
        conn.execute_batch(
            "INSERT INTO blobs(id, blob_oid, lang, generation) VALUES
                 (1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0),
                 (2, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'rust', 0);
             INSERT OR REPLACE INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'test');
             INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(printf('%064d', 0), 'rust', 0, 1);
             INSERT INTO workspace_file_versions
                 (workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
             VALUES (printf('%064d',0),'rust',0,'provider/src/lib.rs','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',printf('%064d',1),1),
                    (printf('%064d',0),'rust',0,'consumer/src/lib.rs','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',printf('%064d',2),1);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch, derivation_identity, complete, output_digest, publication_state)
             VALUES
                 (1, 'rust', 'rust_crate', x'0101010101010101010101010101010101010101010101010101010101010101', x'1111111111111111111111111111111111111111111111111111111111111111', 'test', ?1, 1, zeroblob(32), 'complete'),
                 (2, 'rust', 'rust_crate', x'0202020202020202020202020202020202020202020202020202020202020202', x'2222222222222222222222222222222222222222222222222222222222222222', 'test', ?1, 1, zeroblob(32), 'complete')",
            [derivation_identity.as_slice()],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_contexts(summary_id, target_kind, crate_name, edition, prelude, cfg_atoms, inventory_complete, development_capable)
             VALUES (1, 'lib', 'provider', '2021', 'std', jsonb('[]'), 1, 0),
                    (2, 'lib', 'consumer', '2021', 'std', jsonb('[]'), 1, 0);
             INSERT INTO rust_resolution_unit_summary_walk_state VALUES (1, 0, 0, 0), (2, 0, 0, 0);
             INSERT INTO resolution_unit_summary_containers(summary_id, container_path, parent_container_path)
             VALUES (1, '', NULL), (2, '', NULL);
             INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id, container_path, kind)
             VALUES (1, '', 'module'), (2, '', 'module');
             INSERT INTO resolution_unit_summary_members(summary_id, member_ordinal, blob_id, rel_path, source_role)
             VALUES (1, 0, 1, 'provider/src/lib.rs', 'declared'), (2, 0, 2, 'consumer/src/lib.rs', 'declared');
             INSERT INTO resolution_unit_summary_placements(summary_id, container_path, member_ordinal, scope_surface_ordinal)
             VALUES (1, '', 0, 0), (2, '', 0, 0);
             WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 200)
             INSERT INTO rust_resolution_unit_summary_gaps(summary_id, gap_kind, subject, detail)
             SELECT 1, 'conditional_binding', 'crate::m' || (x % 20) || '::item_' || x,
                    jsonb_object('evidence_count', 1, 'evidence', json_array(json_object(
                        'subject_level', 'binding', 'reason', 'UnknownActivation',
                        'namespace', 'value', 'access_domain', NULL,
                        'cfg_condition', 'atom f', 'origin_module', 'crate::m' || (x % 20),
                        'rel_path', 'provider/src/lib.rs', 'member_blob', 1, 'declaration_id', x
                    )))
             FROM n;
             INSERT INTO rust_resolution_unit_summary_gaps(summary_id, gap_kind, subject, detail)
             VALUES (1, 'unknown_activation', 'crate::selected', jsonb('{\"evidence\":[]}'));
             INSERT INTO rust_resolution_unit_summary_glob_imports
                 (summary_id, member_ordinal, source_import_id, route_ordinal, module_path,
                  binder_scope, target_unit_key, target_module_path)
             VALUES (2, 0, 0, 0, 'crate', 0,
                     x'0101010101010101010101010101010101010101010101010101010101010101',
                     'crate');
             INSERT INTO resolution_unit_summary_versions(workspace_id, lang, generation, unit_key, profile_digest, valid_from, valid_until, summary_id)
             VALUES
                 (printf('%064d', 0), 'rust', 0, x'0101010101010101010101010101010101010101010101010101010101010101', zeroblob(32), 1, NULL, 1),
                 (printf('%064d', 0), 'rust', 0, x'0202020202020202020202020202020202020202020202020202020202020202', zeroblob(32), 1, NULL, 2);
             INSERT INTO rust_resolution_unit_summary_versions(workspace_id, lang, generation, unit_key, profile_digest, valid_from, summary_id, manifest_file_version_id)
             VALUES
                 (printf('%064d', 0), 'rust', 0, x'0101010101010101010101010101010101010101010101010101010101010101', zeroblob(32), 1, 1, NULL),
                 (printf('%064d', 0), 'rust', 0, x'0202020202020202020202020202020202020202020202020202020202020202', zeroblob(32), 1, 2, NULL);
             INSERT INTO selected_workspace_revisions VALUES(printf('%064d', 0), 'rust', 0, 1);
             INSERT INTO selected_resolution_mounts(mount_ordinal, blob_id, storage_language, semantic_language, persisted_relative_path)
             VALUES (1, 1, 'rust', 'rust', 'provider/src/lib.rs'), (2, 2, 'rust', 'rust', 'consumer/src/lib.rs');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_summary_coordinate_families VALUES(1,'placement_impl',?1),(2,'placement_impl',?1)",
            [super::super::surface_relations::surface_list_digest("rust")],
        ).unwrap();
        crate::analyzer::store::fill_selected_rust_units(conn).unwrap();
        let selected_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM selected_rust_unit_summaries",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            selected_count, 2,
            "fixture must select both provider and consumer summaries"
        );
        conn.execute_batch(SELECTED_MODULE_PLACEMENTS_FILL_SQL)
            .unwrap();
        (fixture, staging)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15449: retained glob readers need keyed gap probes in populated stores"
    )]
    fn rust_unit_summary_gaps_and_published_inventory_plans_hold_with_both_statistics_states() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let (_fixture, _staging) = seed_two_summary_published_inventory_fixture(&conn);
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_binding_owners
             (summary_id,owner_handle,module_path,kind,member_ordinal,native_scope,closed)
             VALUES(1,0,'crate','local',0,7,0);
             INSERT INTO rust_resolution_unit_summary_binding_blockers
             (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
              evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_member_ordinal,evidence_import_ordinal)
             VALUES(1,0,'type','','UnsupportedImportTarget','workspace_local',
              zeroblob(32),'crate','import',0,'local',0,0);",
        ).unwrap();
        let binding_pin = pinned("rust_point_binding_inventory");
        let gaps_pin = pinned("rust_unit_summary_gaps");
        let inv_pin = pinned("rust_published_open_inventory");
        let glob_queries = [
            (pinned("rust_local_glob_closure_name_gap_with_units"), true),
            (
                pinned("rust_published_open_inventory_with_consulted_units"),
                true,
            ),
            (pinned("rust_consulted_unit_reads_paths"), false),
            (pinned("rust_prelude_open_owner"), true),
            (pinned("rust_prelude_direct_glob"), true),
            (pinned("rust_prelude_unselected_glob"), true),
            (pinned("rust_prelude_local_external_glob"), true),
        ];
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let binding_plan = explain_pin(&conn, &binding_pin);
            assert!(
                binding_plan
                    .iter()
                    .any(|row| row.contains("SEARCH blocker USING PRIMARY KEY")
                        && row.contains("summary_id=?")
                        && row.contains("owner_handle=?")
                        && row.contains("namespace=?")
                        && row.contains("name=?")),
                "{state}: scoped import blockers must seek their full binding key: {binding_plan:?}"
            );
            assert!(
                !binding_plan
                    .iter()
                    .any(|row| row.contains("AUTOMATIC") || row.starts_with("SCAN blocker")),
                "{state}: scoped import blockers must not scan or build indexes: {binding_plan:?}"
            );
            let refusal_marker = "INSERT INTO temp.selected_rust_unverified_summaries\n";
            let refusal = crate::analyzer::store::rust_selected_units_fill_sql()
                .split_once(refusal_marker)
                .unwrap()
                .1
                .split_once(';')
                .unwrap()
                .0;
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {refusal_marker}{refusal}"))
                .unwrap()
                .query_map([], |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                plan.iter().any(|step| {
                    step.starts_with("SEARCH versions USING") && step.contains("rel_path=?")
                }) && plan.iter().all(|step| {
                    !step.contains("AUTOMATIC")
                        && (!step.starts_with("SCAN ") || step.starts_with("SCAN unit "))
                }),
                "{state} attachment refusal must seek versioned members by path: {plan:?}"
            );
            let gaps_plan = explain_pin(&conn, &gaps_pin);
            assert!(
                gaps_plan.iter().any(|row| {
                    row.contains("SEARCH gap USING INDEX sqlite_autoindex_rust_resolution_unit_summary_gaps_1")
                        && row.contains("summary_id=?")
                        && row.contains("gap_kind=?")
                        && row.contains("subject>?")
                        && row.contains("subject<?")
                }),
                "{state:?} rust_unit_summary_gaps must PK range-seek foreign name conditional_binding rows: {gaps_plan:#?}"
            );
            assert!(
                gaps_plan.iter().any(|row| {
                    row.contains("SEARCH gap USING INDEX sqlite_autoindex_rust_resolution_unit_summary_gaps_1")
                        && row.contains("summary_id=?")
                        && row.contains("gap_kind=?")
                        && row.contains("subject=?")
                }),
                "{state:?} rust_unit_summary_gaps must exact PK-seek foreign module conditional_binding rows: {gaps_plan:#?}"
            );
            let inv_plan = explain_pin(&conn, &inv_pin);
            assert!(
                inv_plan.iter().any(|row| row.contains("LIST SUBQUERY")),
                "{state:?} rust_published_open_inventory must deduplicate unknown_activation via LIST SUBQUERY: {inv_plan:#?}"
            );
            assert!(
                !inv_plan
                    .iter()
                    .any(|row| row.contains("AUTOMATIC") && row.contains("conditional")),
                "{state:?} rust_published_open_inventory must not build an AUTOMATIC index on conditional CTEs: {inv_plan:#?}"
            );
            assert!(
                !inv_plan
                    .iter()
                    .any(|row| row.contains("CORRELATED") && row.contains("conditional")),
                "{state:?} rust_published_open_inventory must not use a correlated scan on conditional CTEs: {inv_plan:#?}"
            );
            for (query, requires_subject) in &glob_queries {
                let plan = explain_pin(&conn, query);
                eprintln!("{state} {}: {plan:#?}", query.name);
                let gap_seeks = plan
                    .iter()
                    .filter(|step| {
                        step.starts_with("SEARCH gap ")
                            || step.starts_with("SEARCH main.rust_resolution_unit_summary_gaps ")
                    })
                    .collect::<Vec<_>>();
                assert!(!gap_seeks.is_empty(), "{state} {}: {plan:#?}", query.name);
                assert!(
                    gap_seeks.iter().all(|step| {
                        !step.contains("AUTOMATIC")
                            && step.contains("summary_id=?")
                            && step.contains("gap_kind=?")
                            && (!requires_subject || step.contains("subject=?"))
                    }),
                    "{state} {}: {plan:#?}",
                    query.name
                );
                assert!(
                    !plan.iter().any(|step| step.starts_with("SCAN gap")
                        || step.starts_with("SCAN main.rust_resolution_unit_summary_gaps")
                        || (step.contains("AUTOMATIC") && step.contains("conditional"))),
                    "{state} {}: {plan:#?}",
                    query.name
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn source_admission_refusals_seek_the_snapshot_prefix_amid_unrelated_refusals() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute(|conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            for workspace in ["a".repeat(64), "b".repeat(64)] {
                for lang in ["rust", "python"] {
                    for ordinal in 1..=16 {
                        conn.execute(
                            "INSERT INTO workspace_source_refusals(workspace_id,lang,generation,rel_path,blob_oid,reason,valid_from)
                             VALUES(?1,?2,1,?3,?4,jsonb('{\"kind\":\"too_large\"}'),1)",
                            rusqlite::params![workspace, lang, format!("src/f{ordinal}.rs"), format!("{ordinal:040x}")],
                        )
                        .unwrap();
                    }
                }
            }
            let query = pinned("selected_source_admission_refusals");
            for state in PlannerStatisticsState::BOTH {
                state.install(conn);
                let plan = explain_pin(conn, &query);
                let mut statement = conn.prepare(&query.sql).unwrap();
                let rows = statement
                    .query_map(rusqlite::params_from_iter(&query.params), |row| row.get::<_, String>(0))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(rows.len(), 16, "{state}: only the pinned snapshot's refusals qualify: {rows:?}");
                assert!(
                    plan.iter().any(|step| step.starts_with("SEARCH")
                        && step.contains("workspace_source_refusals")
                        && step.contains("workspace_id=? AND lang=? AND generation=?")),
                    "{state} refusals must seek the snapshot prefix: {plan:#?}"
                );
                assert!(
                    plan.iter().all(|step| !step.starts_with("SCAN") && !step.contains("AUTOMATIC")),
                    "{state} refusals must not scan or build automatic indexes: {plan:#?}"
                );
            }
        });
    }

    #[cfg(test)]
    #[test]
    fn unavailable_configuration_reads_seek_the_snapshot_prefix_amid_unrelated_rows() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute(|conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            for workspace in ["a".repeat(64), "b".repeat(64)] {
                for lang in ["rust", "python"] {
                    for ordinal in 1..=16 {
                        conn.execute(
                            "INSERT INTO workspace_unavailable_configuration_inputs(workspace_id,lang,generation,rel_path,cause,valid_from)
                             VALUES(?1,?2,1,?3,'refused',1)",
                            rusqlite::params![workspace, lang, format!("pkg{ordinal}/pyproject.toml")],
                        )
                        .unwrap();
                    }
                }
            }
            for state in PlannerStatisticsState::BOTH {
                state.install(conn);
                for name in ["selected_unavailable_configuration", "open_unavailable_configuration"] {
                    let query = pinned(name);
                    let plan = explain_pin(conn, &query);
                    let mut statement = conn.prepare(&query.sql).unwrap();
                    let rows = statement
                        .query_map(rusqlite::params_from_iter(&query.params), |row| row.get::<_, String>(0))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    assert_eq!(rows.len(), 16, "{state} {name}: only the pinned snapshot's rows qualify: {rows:?}");
                    assert!(
                        plan.iter().any(|step| step.starts_with("SEARCH")
                            && step.contains("workspace_unavailable_configuration_inputs")
                            && step.contains("workspace_id=? AND lang=? AND generation=?")),
                        "{state} {name} must seek the snapshot prefix: {plan:#?}"
                    );
                    assert!(
                        plan.iter().all(|step| !step.starts_with("SCAN") && !step.contains("AUTOMATIC")),
                        "{state} {name} must not scan or build automatic indexes: {plan:#?}"
                    );
                }
                // One path's probe is a point seek on the primary key, not a
                // walk of the snapshot's rows.
                let query = pinned("selected_unavailable_configuration_for_path");
                let plan = explain_pin(conn, &query);
                let mut statement = conn.prepare(&query.sql).unwrap();
                let rows = statement
                    .query_map(rusqlite::params_from_iter(&query.params), |row| row.get::<_, String>(0))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(rows, ["refused"], "{state}: only the requested path qualifies");
                assert!(
                    plan.iter().any(|step| step.starts_with("SEARCH")
                        && step.contains("workspace_unavailable_configuration_inputs")
                        && step.contains("workspace_id=? AND lang=? AND generation=? AND rel_path=?")),
                    "{state} the path probe must seek the exact path: {plan:#?}"
                );
                assert!(
                    plan.iter().all(|step| !step.starts_with("SCAN") && !step.contains("AUTOMATIC")),
                    "{state} the path probe must not scan or build automatic indexes: {plan:#?}"
                );
                assert!(
                    plan.iter().all(|step| !step.contains("CO-ROUTINE") && !step.contains("TEMP B-TREE")),
                    "{state} the path probe must not materialize or sort: {plan:#?}"
                );
            }
        });
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: the unavailable-input path probe walked every expired interval of its path"
    )]
    fn unavailable_configuration_path_probe_is_bounded_by_one_predecessor_row() {
        use crate::analyzer::store::workspace_inputs::{
            read_selected_unavailable_configuration,
            read_selected_unavailable_configuration_for_path,
        };
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};

        let workspace = "a".repeat(64);
        let snapshot = {
            let workspace = workspace.clone();
            move |revision: i64| WorkspaceSnapshotId {
                workspace_id: WorkspaceId(workspace.clone()),
                lang: "python".to_owned(),
                generation: GenerationId(1),
                revision,
            }
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute(move |conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let insert = |path: &str, cause: &str, from: i64, until: Option<i64>| {
                conn.execute(
                    "INSERT INTO workspace_unavailable_configuration_inputs(workspace_id,lang,generation,rel_path,cause,valid_from,valid_until)
                     VALUES(?1,'python',1,?2,?3,?4,?5)",
                    rusqlite::params![workspace, path, cause, from, until],
                )
                .unwrap();
            };
            for index in 0..2 {
                insert("short/pyproject.toml", "refused", 1 + 2 * index, Some(2 + 2 * index));
            }
            for index in 0..500 {
                insert("long/pyproject.toml", "refused", 1 + 2 * index, Some(2 + 2 * index));
            }
            insert("reopened/pyproject.toml", "refused", 1, Some(2));
            insert("reopened/pyproject.toml", "non_regular", 5, None);
            insert("changed/pyproject.toml", "refused", 1, Some(3));
            insert("changed/pyproject.toml", "non_regular", 3, None);
            let paths = [
                "short/pyproject.toml",
                "long/pyproject.toml",
                "reopened/pyproject.toml",
                "changed/pyproject.toml",
                "absent/pyproject.toml",
            ];
            let mut steps = Vec::new();
            for state in PlannerStatisticsState::BOTH {
                state.install(conn);
                // Before the first interval, at a start, inside, at the
                // exclusive end, in a gap, past the last, and in the reopened tail.
                for revision in [0, 1, 2, 3, 4, 5, 6, 999, 1000, 1001, 2000] {
                    let full = read_selected_unavailable_configuration(conn, &snapshot(revision)).unwrap();
                    for path in paths {
                        let point =
                            read_selected_unavailable_configuration_for_path(conn, &snapshot(revision), path).unwrap();
                        let expected = full.iter().find(|row| row.rel_path == path).map(|row| row.cause);
                        assert_eq!(point, expected, "{state} {path} at revision {revision}");
                    }
                }
                let query = pinned("selected_unavailable_configuration_for_path");
                let plan = explain_pin(conn, &query);
                assert!(
                    plan.iter().all(|step| !step.starts_with("SCAN")
                        && !step.contains("AUTOMATIC")
                        && !step.contains("CO-ROUTINE")
                        && !step.contains("TEMP B-TREE")),
                    "{state} the path probe is a bare seek: {plan:#?}"
                );
                let mut measured = Vec::new();
                for path in ["short/pyproject.toml", "long/pyproject.toml"] {
                    let mut statement = conn.prepare(&query.sql).unwrap();
                    let cause = statement
                        .query_row(
                            rusqlite::params![workspace, "python", 1, path, 2000],
                            |row| row.get::<_, Option<String>>(0),
                        )
                        .unwrap();
                    assert_eq!(cause, None, "{state} {path}: every interval has closed");
                    measured.push(statement.get_status(rusqlite::StatementStatus::VmStep));
                }
                assert!(
                    measured[1] <= measured[0] + 10,
                    "{state}: a 500-interval history must cost what a 2-interval one does: {measured:?}"
                );
                steps.push((state.to_string(), measured));
            }
            eprintln!("VMSTEPS short/long by state: {steps:?}");
            insert("bad/pyproject.toml", "bogus", 1, None);
            assert!(
                read_selected_unavailable_configuration_for_path(conn, &snapshot(1), "bad/pyproject.toml").is_err(),
                "an undecodable active cause is corruption"
            );
        });
    }
}

#[cfg(test)]
mod published_transient_inventory_plans {
    use super::pinned_plans::{explain_pin, pinned};
    use crate::analyzer::store::AnalyzerStore;
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use rusqlite::types::Value;

    #[test]
    fn published_inventory_seeks_transient_summary() {
        for state in PlannerStatisticsState::BOTH {
            for (selection, dense, overlay) in [
                ("base", false, false),
                ("overlay", false, true),
                ("dense", true, false),
                ("dense_overlay", true, true),
            ] {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let conn = store.conn.lock().unwrap();
                let (_fixture, _staging) = seed_shape(&conn, dense, overlay, false);
                state.install(&conn);
                for name in [
                    "rust_published_open_inventory",
                    "rust_published_open_inventory_with_consulted_units",
                ] {
                    for namespace in ["macro", ""] {
                        let mut query = pinned(name);
                        query.params = bindings("crate", namespace);
                        let plan = explain_pin(&conn, &query);
                        let start = plan
                            .iter()
                            .position(|line| {
                                line.starts_with("SEARCH transient ")
                                    && line.contains("summary_id=?")
                                    && (line.contains(
                                        "selected_resolution_transient_placements_member",
                                    ) || line.contains(
                                        "selected_resolution_transient_placements_summary",
                                    ))
                            })
                            .unwrap_or_else(|| {
                                panic!("{state} {selection} {name} {namespace:?}: {plan:#?}")
                            });
                        let arm = plan[start..]
                            .iter()
                            .take_while(|line| {
                                !line.starts_with("UNION ALL")
                                    && !line.starts_with("RIGHT")
                                    && !line.starts_with("USE TEMP B-TREE FOR ORDER BY")
                            })
                            .collect::<Vec<_>>();
                        assert!(
                            arm.iter()
                                .skip(1)
                                .any(|line| line.starts_with("SEARCH members ")
                                    && line.contains("summary_id=? AND member_ordinal=?")),
                            "{state} {selection} {name}: {arm:#?}"
                        );
                        assert!(
                            arm.iter()
                                .skip(1)
                                .any(|line| line.starts_with("SEARCH mount ")
                                    && (line.contains("mount_ordinal=?")
                                        || line.contains("rowid=?"))),
                            "{state} {selection} {name}: {arm:#?}"
                        );
                        assert!(
                            !arm.iter().any(|line| (line.contains("storage_language=?")
                                && !line.contains("persisted_relative_path=?"))
                                || line.starts_with("SCAN mount")
                                || line.starts_with("SCAN members")
                                || line.starts_with("SCAN transient")
                                || line.contains("AUTOMATIC")),
                            "{state} {selection} {name}: {arm:#?}"
                        );
                        if overlay {
                            let result = rows(&conn, &query.sql, &query.params);
                            assert!(result.iter().any(|row| matches!(&row[0],Value::Text(value) if value.contains("UnloweredDeclaration"))), "{state} {selection} {name}: {result:?}");
                            if name.ends_with("consulted_units") {
                                assert!(
                                    result.iter().any(|row| !matches!(row[3], Value::Null)),
                                    "{state} {selection}: {result:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    fn seed_shape(
        conn: &rusqlite::Connection,
        dense: bool,
        overlay: bool,
        unplaced: bool,
    ) -> (
        crate::analyzer::store::sealed_families::Fixture<'_>,
        crate::analyzer::store::rust_unit_summaries::staged::PlannerPinStage<'_>,
    ) {
        let guards =
            super::rust_crate_row_plans::seed_two_summary_published_inventory_fixture(conn);
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            crate::analyzer::Language::Rust,
        );
        conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(3,'cccccccccccccccccccccccccccccccccccccccc','rust',0);").unwrap();
        conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version) SELECT id,'rust',0,'',0,0,0,0,0,0,0,0,1,?1 FROM blobs WHERE id IN (1,2,3)", [identity.facts_version]).unwrap();
        conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) SELECT id,?1,?2,4,0,0,0,0,0,0,1,0,'building' FROM blobs WHERE id IN (1,2,3)", rusqlite::params![identity.facts_version,identity.witness.as_ref().map(|w| w.as_slice())]).unwrap();
        conn.execute_batch("INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) SELECT id,1,0,0,4,0,2,1,0,1,1,1,1,0,0,1 FROM blobs WHERE id IN (1,2,3);
            INSERT INTO source_rust_module_scopes(blob_id,ordinal,declaration_id,module_name,imports_macros) VALUES(1,0,NULL,'',1),(2,0,NULL,'',1),(3,0,NULL,'',1);
            INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,name_occurrence_id,start_byte,end_byte,start_line,end_line,name_start_byte,name_end_byte,name_start_line,name_end_line,provenance) VALUES(3,1,1,1,0,4,1,1,0,1,1,1,0);
            INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition,declaration_kind,macro_exported,trait_impl_member,has_impl_or_trait_ancestor,nearest_declaration_boundary) VALUES(3,1,'public','always',0,1,0,0,1);").unwrap();
        if dense {
            for ordinal in 1..128 {
                let path = format!("provider/src/member{ordinal}.rs");
                conn.execute("INSERT OR IGNORE INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,?1,2,?2,'declared')", rusqlite::params![ordinal, path]).unwrap();
                conn.execute("INSERT OR IGNORE INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal,scope_surface_ordinal) VALUES(1,'',?1,0)", [ordinal]).unwrap();
                conn.execute("INSERT OR IGNORE INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(printf('%064d',0),'rust',0,?1,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',printf('%064d',2),1)", [&path]).unwrap();
                conn.execute("INSERT OR IGNORE INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) VALUES(?1,2,'rust','rust',?2)", rusqlite::params![ordinal+100,path]).unwrap();
            }
            for ordinal in 0..128 {
                conn.execute("INSERT OR IGNORE INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) VALUES(?1,2,'rust','rust',?2)",rusqlite::params![1000+ordinal,format!("unrelated/{ordinal}.rs")]).unwrap();
            }
            let member_count: i64 = conn
                .query_row(
                    "SELECT count(*) FROM resolution_unit_summary_members WHERE summary_id=1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(member_count, 128);
            let unrelated_count: i64 = conn.query_row(
            "SELECT count(*) FROM selected_resolution_mounts WHERE mount_ordinal>=1000 AND mount_ordinal<1128 AND storage_language='rust'",
            [], |row| row.get(0),
        ).unwrap();
            assert_eq!(unrelated_count, 128);
        }
        if overlay {
            conn.execute_batch("UPDATE selected_resolution_mounts SET blob_id=3 WHERE mount_ordinal=1; INSERT INTO selected_resolution_transient_placements VALUES (1,1,'',0,0),(99999,1,'',0,0);").unwrap();
        }
        if unplaced {
            conn.execute("INSERT INTO selected_rust_unplaced_placements VALUES(1,'',0,'crate','provider/src/lib.rs')", []).unwrap();
        }
        assert_eq!(
            conn.query_row("PRAGMA foreign_keys", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        let violations = conn
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            violations.is_empty(),
            "foreign key violations: {violations:?}"
        );
        guards
    }

    fn old_sql(sql: &str) -> String {
        let start = sql
            .find("-- Both unchanged placement arms require")
            .unwrap();
        let end = sql[start..]
            .find("CROSS JOIN rust_body_local_macro_exports AS candidate")
            .unwrap()
            + start;
        let mut old = sql.to_owned();
        old.replace_range(start..end, "CROSS JOIN selected_rust_container_placements AS placement ON placement.summary_id=unit.summary_id\n");
        old
    }

    fn bindings(module: &str, namespace: &str) -> Vec<rusqlite::types::Value> {
        use rusqlite::types::Value;
        vec![
            Value::Integer(1),
            Value::Text(module.into()),
            Value::Text(namespace.into()),
            Value::Text("shout".into()),
            Value::Integer(1),
            Value::Text("crate".into()),
        ]
    }

    fn rows(
        conn: &rusqlite::Connection,
        sql: &str,
        params: &[rusqlite::types::Value],
    ) -> Vec<Vec<rusqlite::types::Value>> {
        let mut statement = conn.prepare(sql).unwrap();
        let width = statement.column_count();
        statement
            .query_map(rusqlite::params_from_iter(params), |row| {
                (0..width).map(|index| row.get(index)).collect()
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn assert_equivalent(
        conn: &rusqlite::Connection,
        old: &str,
        new: &str,
        params: &[rusqlite::types::Value],
    ) {
        for (left, right) in [(old, new), (new, old)] {
            let sql = format!("SELECT * FROM ({left}) EXCEPT SELECT * FROM ({right})");
            let difference = rows(conn, &sql, params);
            assert!(difference.is_empty(), "difference: {difference:?}");
        }
    }

    #[test]
    fn old_and_transient_inventory_are_equivalent() {
        for state in PlannerStatisticsState::BOTH {
            for (selection, dense, overlay, unplaced) in [
                ("base", false, false, false),
                ("overlay", false, true, false),
                ("overlay_unplaced", false, true, true),
            ] {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let conn = store.conn.lock().unwrap();
                let (_fixture, _staging) = seed_shape(&conn, dense, overlay, unplaced);
                state.install(&conn);
                for name in [
                    "rust_published_open_inventory",
                    "rust_published_open_inventory_with_consulted_units",
                ] {
                    let new = pinned(name).sql;
                    let old = old_sql(&new);
                    for namespace in ["macro", ""] {
                        let params = bindings("crate", namespace);
                        assert_equivalent(&conn, &old, &new, &params);
                        if overlay {
                            let result = rows(&conn, &new, &params);
                            let declaration = result.iter().any(|row| matches!(&row[0],Value::Text(value) if value.contains("UnloweredDeclaration")));
                            assert_eq!(
                                declaration, !unplaced,
                                "{state} {selection} {name}: {result:?}"
                            );
                            if !unplaced && name.ends_with("consulted_units") {
                                assert!(
                                    result.iter().any(|row| !matches!(row[3], Value::Null)),
                                    "{state} {selection}: {result:?}"
                                );
                            }
                        }
                    }
                    if selection == "base" {
                        assert_equivalent(&conn, &old, &new, &bindings("crate::missing", "macro"));
                    }
                }
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod rust_tests_test_support {

    /// Serializes the tests that set `BIFROST_STORE_STATISTICS`, which is
    /// process-wide state, with any other test that observes the switch while
    /// exercising a planner-statistics hook.
    #[doc(hidden)]
    pub fn statistics_env_lock() -> &'static std::sync::Mutex<()> {
        brokk_bifrost_core::cache_gc::planner_statistics_test_lock()
    }
}

#[cfg(test)]
mod configuration_path_pin_tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22101: configuration alias inventory must use an indexed snapshot walk"
    )]
    fn selected_configuration_input_paths_use_snapshot_index() {
        use super::pinned_plans::{pinned, plan_rows};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        for state in PlannerStatisticsState::BOTH {
            let store = super::AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            state.install(&conn);
            let plan = plan_rows(&conn, &pinned("selected_configuration_input_paths")).unwrap();
            assert!(plan.iter().any(|row| row.contains("SEARCH workspace_file_versions USING INDEX idx_workspace_file_versions_snapshot_kind")), "{state:?}: {plan:?}");
            for forbidden in ["SCAN", "AUTOMATIC", "CO-ROUTINE", "TEMP B-TREE"] {
                assert!(
                    !plan.iter().any(|row| row.contains(forbidden)),
                    "{state:?}: {plan:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod python_receiver_plans {
    use super::pinned_plans::{explain_pin, pinned};
    use crate::analyzer::store::AnalyzerStore;
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#22038: the receiver writer reads scanned resolution_binding_events and built temp b-trees for every decorated method"
    )]
    fn python_receiver_writer_reads_seek_binding_events() {
        for state in PlannerStatisticsState::BOTH {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            state.install(&conn);
            for name in [
                "python_receiver_competing_writers",
                "python_receiver_parameter_unchanged",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                for index in [
                    "resolution_binding_events_cell",
                    "resolution_binding_events_authored",
                ] {
                    assert!(
                        plan.iter()
                            .any(|line| line.starts_with("SEARCH ") && line.contains(index)),
                        "{state:?} {name} must search {index}: {plan:#?}"
                    );
                }
                for forbidden in ["SCAN ", "AUTOMATIC", "CO-ROUTINE", "TEMP B-TREE"] {
                    assert!(
                        !plan.iter().any(|line| line.contains(forbidden)),
                        "{state:?} {name} must not contain {forbidden:?}: {plan:#?}"
                    );
                }
            }
        }
    }
}
