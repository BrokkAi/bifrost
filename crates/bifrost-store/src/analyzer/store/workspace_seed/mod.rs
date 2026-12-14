//! Transactional headless copies of selected workspace projections.

mod census;
mod common;
mod nonrust;
mod rust;
#[cfg(test)]
mod tests;

use super::{AnalyzerStore, Result, StoreError, WorkspaceId, WorkspaceSnapshots};
use brokk_bifrost_core::cache_leases::RevisionKey;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_store_api::revision_pins::RevisionPin;
use brokk_bifrost_store_api::snapshot::{
    SeedWorkspaceEpochs, SeedWorkspaceOutcome, SeedWorkspaceRefusal,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

#[cfg(test)]
static CANCEL_AFTER_COMMON_COPY_FOR_TEST: std::sync::Mutex<Option<WorkspaceId>> =
    std::sync::Mutex::new(None);

fn destination_occupied(tx: &Transaction<'_>, destination: &WorkspaceId) -> Result<Option<String>> {
    for (table, _) in census::WORKSPACE_TABLES {
        let mut columns = tx.prepare("SELECT name FROM pragma_table_info(?1)")?;
        let names = columns
            .query_map([table], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let workspace_columns: Vec<_> = names
            .iter()
            .filter(|name| *name == "workspace_id" || name.ends_with("_workspace_id"))
            .collect();
        if workspace_columns.is_empty() {
            // FK children cannot survive their workspace-owning parent.
            continue;
        }
        let predicate = workspace_columns
            .iter()
            .map(|column| format!("\"{column}\"=?1"))
            .collect::<Vec<_>>()
            .join(" OR ");
        let sql = format!("SELECT EXISTS(SELECT 1 FROM \"{table}\" WHERE {predicate})");
        if tx.query_row(&sql, [destination.as_str()], |row| row.get::<_, bool>(0))? {
            return Ok(Some((*table).to_owned()));
        }
    }
    Ok(None)
}

// A Go publication's origin certifies the file membership and the refused
// source OIDs used by later reconciliation. Collapsing its interval would
// otherwise replace that origin with the newer selected files or refusals in
// the destination.
const STALE_GO_CONTEXT_SQL: &str = "SELECT EXISTS(
    SELECT 1 FROM go_context_publications context
    WHERE context.workspace_id=?1 AND context.lang='go' AND context.generation=?3
      AND context.valid_from<?4 AND (context.valid_until IS NULL OR ?4<context.valid_until)
      AND (EXISTS (SELECT 1 FROM workspace_file_versions file
        WHERE file.workspace_id=?1 AND file.lang='go' AND file.generation=?3
          AND ((file.valid_from>context.valid_from AND file.valid_from<=?4)
            OR (file.valid_until>context.valid_from AND file.valid_until<=?4)))
      OR EXISTS (SELECT 1 FROM workspace_source_refusals refusal
        WHERE refusal.workspace_id=?1 AND refusal.lang='go' AND refusal.generation=?3
          AND ((refusal.valid_from>context.valid_from AND refusal.valid_from<=?4)
            OR (refusal.valid_until>context.valid_from AND refusal.valid_until<=?4)))))";

impl AnalyzerStore {
    /// Copy the selected input exactly, including overlays. The caller applies
    /// the destination's subsequent changes as deltas and guarantees a shared
    /// HostExternalContext with the source.
    pub fn seed_workspace(
        &self,
        source: &WorkspaceSnapshots,
        destination: &WorkspaceId,
        epochs: &[SeedWorkspaceEpochs],
    ) -> Result<SeedWorkspaceOutcome> {
        self.seed_workspace_cancellable(source, destination, epochs, &CancellationToken::default())
    }

    /// Copy the selected input exactly, stopping promptly when cancelled.
    pub fn seed_workspace_cancellable(
        &self,
        source: &WorkspaceSnapshots,
        destination: &WorkspaceId,
        epochs: &[SeedWorkspaceEpochs],
        cancellation: &CancellationToken,
    ) -> Result<SeedWorkspaceOutcome> {
        let _rust_write = source
            .contains_key("rust")
            .then(|| self.enter_rust_resolution_write_for_workspace(destination));
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("workspace seeding was cancelled"));
        }
        let Some(first) = source.values().next() else {
            return Ok(SeedWorkspaceOutcome::Refused(
                SeedWorkspaceRefusal::InvalidSource,
            ));
        };
        if first.workspace_id == *destination {
            return Ok(SeedWorkspaceOutcome::Refused(
                SeedWorkspaceRefusal::SameWorkspace,
            ));
        }
        if source.iter().any(|(lang, snapshot)| {
            *lang != snapshot.lang || snapshot.workspace_id != first.workspace_id
        }) || epochs.len() != source.len()
            || epochs.iter().any(|epoch| !source.contains_key(&epoch.lang))
            || epochs
                .iter()
                .map(|epoch| &epoch.lang)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != epochs.len()
        {
            return Ok(SeedWorkspaceOutcome::Refused(
                SeedWorkspaceRefusal::InvalidSource,
            ));
        }
        // Register the source keys before starting the fresh write transaction.
        let source_lease = self
            .leases
            .as_ref()
            .map(|registry| {
                registry
                    .acquire(source.values().map(|s| RevisionKey {
                        workspace_id: s.workspace_id.as_str().to_owned(),
                        lang: s.lang.clone(),
                        generation: s.generation.0,
                        revision: s.revision,
                    }))
                    .map_err(StoreError::new)
            })
            .transpose()?;
        // Acquire before the transaction through the store's shared registry.
        // The source generations become revision 1 in the destination.
        let destination_lease = self
            .leases
            .as_ref()
            .map(|registry| {
                registry
                    .acquire(source.values().map(|s| RevisionKey {
                        workspace_id: destination.as_str().to_owned(),
                        lang: s.lang.clone(),
                        generation: s.generation.0,
                        revision: 1,
                    }))
                    .map_err(StoreError::new)
            })
            .transpose()?;
        let source = source.clone();
        let destination = destination.clone();
        let epochs = epochs.to_vec();
        let cancellation_token = cancellation.clone();
        let result = self.execute_selection_publication(move |conn| {
            super::resolution::with_resolution_progress_handler(conn, &cancellation_token, |conn| {
            if cancellation_token.is_cancelled() {
                return Err(StoreError::cancelled("workspace seeding was cancelled"));
            }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let source_workspace = &source.values().next().expect("source checked above").workspace_id;
            if let Some(table) = destination_occupied(&tx, &destination)? {
                return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::DestinationNotEmpty { table }));
            }
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM pending_candidate_revisions WHERE workspace_id=?1)", [source_workspace.as_str()], |r| r.get::<_, bool>(0))? {
                return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::PendingCandidate));
            }
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM rust_package_route_active_attempts WHERE workspace_id=?1)", [source_workspace.as_str()], |r| r.get::<_, bool>(0))? {
                return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::SkippedFamilyWouldReadEmpty { table: "rust_package_route_active_attempts".into() }));
            }
            for expected in &epochs {
                let lang = &expected.lang;
                let snapshot = &source[lang];
                let actual: Option<(String, i64)> = tx.query_row("SELECT epoch,generation FROM analysis_epochs WHERE lang=?1", [lang], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
                match actual {
                    Some((_, generation)) if generation != snapshot.generation.0 => return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::StaleGeneration(snapshot.clone()))),
                    Some((epoch, _)) if epoch == expected.analysis => (),
                    _ => return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::ProducerEpochMismatch { lang: lang.clone() })),
                }
                let epoch_matches: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM resolution_producer_epochs WHERE lang=?1 AND producer_epoch=?2) AND (?3 IS NULL OR EXISTS(SELECT 1 FROM semantic_ir_producer_epochs WHERE lang=?1 AND producer_epoch=?3))", params![lang, expected.resolution, expected.semantic_ir], |r| r.get(0))?;
                if !epoch_matches { return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::ProducerEpochMismatch { lang: lang.clone() })); }
                let key = params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0, snapshot.revision];
                let retiring: Option<i64> = tx.query_row("SELECT retiring FROM workspace_revisions WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4", key, |r| r.get(0)).optional()?;
                if retiring != Some(0) { return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::SourceMissingOrRetiring(snapshot.clone()))); }
                if !super::workspace_inputs::selected_set_complete(&tx, snapshot)? { return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::IncompleteSelection(snapshot.clone()))); }
                if lang == "go" && tx.query_row(STALE_GO_CONTEXT_SQL, key, |r| r.get::<_, bool>(0))? {
                    return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::StaleLanguageContext { lang: lang.clone() }));
                }
                // Acquisitions contain host paths. Until their absence is proven
                // to force reacquisition for every selected Python reader, do
                // not manufacture an empty runtime context.
                if lang == "python" && tx.query_row("SELECT EXISTS(SELECT 1 FROM python_runtime_acquisitions WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4)", key, |r| r.get::<_, bool>(0))? {
                    return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::SkippedFamilyWouldReadEmpty { table: "python_runtime_acquisitions".into() }));
                }
            }
            common::copy_common(&tx, &source, &destination)?;
            #[cfg(test)]
            cancel_after_common_copy_if_armed_for_test(&destination, &cancellation_token);
            if cancellation_token.is_cancelled() {
                return Err(StoreError::cancelled("workspace seeding was cancelled"));
            }
            // A live Rust projection must not refer to a file outside the
            // selected file map: silently omitting it would publish false facts.
            if let Some(snapshot) = source.get("rust") {
                let key = params![snapshot.workspace_id.as_str(), snapshot.generation.0, snapshot.revision];
                for table in ["rust_unit_manifest_bindings", "rust_package_route_versions", "rust_package_route_input_versions"] {
                    let sql = format!("SELECT EXISTS(SELECT 1 FROM {table} v LEFT JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=v.manifest_file_version_id WHERE v.workspace_id=?1 AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until) AND v.manifest_file_version_id IS NOT NULL AND m.source_file_version_id IS NULL)");
                    if tx.query_row(&sql, key, |r| r.get::<_, bool>(0))? { return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::InconsistentSource { table: table.into() })); }
                }
                let missing_summary_manifest: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_versions v
                     JOIN resolution_unit_summary_versions p
                       ON p.workspace_id=v.workspace_id AND p.lang=v.lang AND p.generation=v.generation
                      AND p.unit_key=v.unit_key AND p.profile_digest=v.profile_digest AND p.valid_from=v.valid_from
                     LEFT JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=v.manifest_file_version_id
                     WHERE v.workspace_id=?1 AND v.generation=?2 AND p.valid_from<=?3
                       AND (p.valid_until IS NULL OR ?3<p.valid_until)
                       AND v.manifest_file_version_id IS NOT NULL AND m.source_file_version_id IS NULL)",
                    key, |r| r.get(0),
                )?;
                if missing_summary_manifest {
                    return Ok(SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::InconsistentSource {
                        table: "rust_resolution_unit_summary_versions".into(),
                    }));
                }
            }
            nonrust::copy_nonrust(&tx, &source, &destination)?;
            if cancellation_token.is_cancelled() {
                return Err(StoreError::cancelled("workspace seeding was cancelled"));
            }
            rust::copy_rust(&tx, &source, &destination)?;
            if cancellation_token.is_cancelled() {
                return Err(StoreError::cancelled("workspace seeding was cancelled"));
            }
            let mut snapshots = WorkspaceSnapshots::default();
            for snapshot in source.values() {
                let mut seeded = snapshot.clone();
                seeded.workspace_id = destination.clone();
                seeded.revision = 1;
                tx.execute("INSERT INTO workspace_selected_set_completeness(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,1)", params![seeded.workspace_id.as_str(), seeded.lang, seeded.generation.0])?;
                snapshots.insert(seeded.lang.clone(), seeded);
            }
            // Do not retain a workspace-sized mapping on the writer connection.
            tx.execute("DELETE FROM temp.workspace_seed_file_versions", [])?;
            if cancellation_token.is_cancelled() {
                return Err(StoreError::cancelled("workspace seeding was cancelled"));
            }
            tx.commit()?;
            if let Some(lease) = &destination_lease { lease.confirm_unverified(); }
            drop(source_lease);
            Ok(SeedWorkspaceOutcome::Seeded { snapshots, pin: RevisionPin::from_lease(destination_lease) })
            })
        });
        match result {
            Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                Err(StoreError::cancelled("workspace seeding was cancelled"))
            }
            result => result,
        }
    }
}

#[cfg(test)]
fn arm_cancel_after_common_copy_for_test(destination: WorkspaceId) {
    let previous = CANCEL_AFTER_COMMON_COPY_FOR_TEST
        .lock()
        .expect("workspace seed test hook lock")
        .replace(destination);
    assert!(
        previous.is_none(),
        "workspace seed cancellation hook already armed"
    );
}

#[cfg(test)]
fn cancel_after_common_copy_if_armed_for_test(
    destination: &WorkspaceId,
    cancellation: &CancellationToken,
) {
    let armed = CANCEL_AFTER_COMMON_COPY_FOR_TEST
        .lock()
        .expect("workspace seed test hook lock")
        .take_if(|expected| expected == destination)
        .is_some();
    if armed {
        cancellation.cancel();
    }
}
