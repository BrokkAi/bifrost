//! Selected Rust crate Copy-absence proof. The SQL bounds every arm to one
//! selected unit and this reader folds its rows before releasing the statement.

pub use brokk_bifrost_store_api::rust_copy_absence::{
    RustCopyAbsence, RustCopyAbsenceRead, RustCopyAbsenceReason,
};

use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::LookupQuestion;
use rusqlite::{params, types::ValueRef};

use super::resolution::with_resolution_read_progress_handler;
use super::rust_drop_inventory::rust_summary_current_digest;
use super::{AnalyzerStore, Result, StoreError, WorkspaceSnapshots};
use crate::analyzer::canonical_hash::CanonicalHasher;

pub(crate) const RUST_COPY_ABSENCE_QUESTION_SQL: &str =
    "SELECT u.unit_key, e.module_path, identity.identity_digest,
                    /* The configuration digest is the owner's one context-publication
                       read (the crate topology digest), NULL unless there is exactly
                       one. An expression, not a join, so an owner missing its read
                       still counts toward the ambiguity check below. */
                    CASE WHEN (SELECT count(*) FROM resolution_unit_summary_reads AS r
                               WHERE r.summary_id = m.summary_id
                                 AND r.kind = 'context_publication') = 1
                         THEN (SELECT r.digest FROM resolution_unit_summary_reads AS r
                               WHERE r.summary_id = m.summary_id
                                 AND r.kind = 'context_publication')
                    END,
                    summary.summary_digest
             FROM blobs AS blob INDEXED BY sqlite_autoindex_blobs_1
             CROSS JOIN source_declarations AS declaration ON declaration.blob_id = blob.id
             CROSS JOIN resolution_unit_summary_members AS m
               INDEXED BY resolution_unit_summary_members_path
               ON m.rel_path = ?1
             CROSS JOIN selected_rust_unit_summaries AS u ON u.summary_id = m.summary_id
             CROSS JOIN temp.selected_unit_member_blobs AS attachment
               ON attachment.summary_id = m.summary_id
              AND attachment.member_ordinal = m.member_ordinal
              AND attachment.blob_id = blob.id
             JOIN workspace_file_versions AS live
               ON live.workspace_id = u.workspace_id AND live.lang = u.lang
              AND live.generation = u.generation AND live.rel_path = m.rel_path
              AND live.input_kind = 'source' AND live.blob_oid = blob.blob_oid
              AND live.valid_from <= u.revision
              AND (live.valid_until IS NULL OR u.revision < live.valid_until)
             JOIN resolution_unit_summaries AS summary ON summary.summary_id = m.summary_id
             JOIN source_rust_declaration_properties AS property
               ON property.blob_id = declaration.blob_id
              AND property.declaration_id = declaration.declaration_id
             JOIN resolution_rust_declaration_authorities AS authority
               ON authority.blob_id = declaration.blob_id
              AND authority.declaration = declaration.declaration_id
             JOIN rust_resolution_unit_summary_exports_surface AS e
               ON e.summary_id = m.summary_id
              AND e.declaration_member_ordinal = m.member_ordinal
              AND e.declaration_site_surface_ordinal = (SELECT surface_ordinal FROM temp.surface_dense WHERE blob_id=attachment.blob_id AND id_space=0 AND dense_id=authority.source_site)
              AND e.origin = 'declaration' AND e.namespace = 'type'
             JOIN resolution_identities AS identity ON identity.id = e.identity_id
             WHERE blob.blob_oid = ?2 AND blob.lang = 'rust'
               AND declaration.start_byte = ?3 AND declaration.end_byte = ?4
               AND property.declaration_kind IN (0, 1)
             ORDER BY u.unit_key, e.module_path, identity.identity_digest";

pub(crate) const RUST_COPY_ABSENCE_SQL: &str = include_str!("rust_copy_absence.sql");

fn digest(bytes: Vec<u8>, column: &str) -> Result<StableDigest> {
    let array: [u8; 32] = bytes.try_into().map_err(|_| {
        StoreError::corrupt(format!(
            "Rust Copy absence {column} is not a 32-byte digest"
        ))
    })?;
    Ok(StableDigest::from_array(array))
}

impl AnalyzerStore {
    /// Locate one exact selected local struct or enum. Ambiguous crate mounts
    /// cannot choose an owning crate and therefore cannot make a negative proof.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_copy_absence_question(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_path: &str,
        blob_oid: &git2::Oid,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<Option<LookupQuestion>> {
        let conn = self.read_conn_for_workspace(snapshots)?;
        let mut statement = conn.prepare_cached(RUST_COPY_ABSENCE_QUESTION_SQL)?;
        let mut rows = statement.query(params![
            rel_path,
            blob_oid.to_string(),
            start_byte as i64,
            end_byte as i64
        ])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let unit = digest(row.get(0)?, "unit key")?;
        let module_path: String = row.get(1)?;
        let identity = digest(row.get(2)?, "identity")?;
        let config: Option<Vec<u8>> = row.get(3)?;
        let producer = digest(row.get(4)?, "producer")?;
        if rows.next()?.is_some() {
            return Ok(None);
        }
        // The sole owner must carry exactly one configuration digest.
        let Some(config) = config else {
            return Ok(None);
        };
        let config = digest(config, "configuration")?;
        Ok(Some(LookupQuestion::RustCopyAbsence {
            owning_unit: unit,
            target_unit: unit,
            module_path: module_path.into_boxed_str(),
            target_identity_digest: identity,
            census_version: 1,
            config_digest: config,
            producer_digest: producer,
        }))
    }

    /// Evaluate the recorded question on the current selected crate. Replay
    /// calls this same method; a missing selected unit gives no comparison.
    /// Existing rows are scanned under SQL cancellation/deadline controls;
    /// each visit is observed work, not a refusing semantic work quota.
    /// Absence additionally needs the owner's Current verdict from
    /// `selection`, bound to the scanned summary digest.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_copy_absence_answer(
        &self,
        snapshots: &WorkspaceSnapshots,
        selection: Option<&dyn brokk_bifrost_resolution::inventory::SelectedMountInventory>,
        question: &LookupQuestion,
        selected_stdlib_revision: Option<&str>,
        cancellation: &CancellationToken,
        mut charge_row: impl FnMut(),
    ) -> Result<Option<RustCopyAbsenceRead>> {
        let LookupQuestion::RustCopyAbsence {
            owning_unit,
            target_unit,
            module_path,
            target_identity_digest,
            census_version,
            config_digest,
            producer_digest,
        } = question
        else {
            return Ok(None);
        };
        if owning_unit != target_unit || *census_version != 1 {
            return Ok(None);
        }
        // As in the Drop reader, the verdict and the rows come from two
        // connections reading the same integrity-filtered selected
        // publication; the header accepts the verdict only when its digest
        // equals the scanned summary digest. Cancellation stays an error.
        let current = rust_summary_current_digest(selection, *owning_unit, cancellation)?;
        let mut currentness_refused = true;
        let conn = self.read_conn_for_workspace(snapshots)?;
        let check_cancelled = || -> Result<()> {
            if let Some(selection) = selection {
                super::rust_drop_inventory::check_selected_verdict_read(selection, cancellation)
            } else if cancellation.is_cancelled() {
                Err(StoreError::cancelled("Rust Copy absence read cancelled"))
            } else {
                Ok(())
            }
        };
        let scan = |conn: &rusqlite::Connection| -> Result<Option<RustCopyAbsenceRead>> {
            let mut statement = conn.prepare_cached(RUST_COPY_ABSENCE_SQL)?;
            let mut rows = statement.query(params![
                owning_unit.as_bytes().as_slice(),
                target_unit.as_bytes().as_slice(),
                module_path.as_ref(),
                target_identity_digest.as_bytes().as_slice(),
            ])?;
            let mut item_free_macro = super::rust_drop_inventory::census_item_free_macro(
                conn,
                snapshots.get("rust"),
                *owning_unit,
                selected_stdlib_revision,
            );
            let mut hasher = CanonicalHasher::new(b"bifrost-rust-copy-absence-answer:v1");
            hasher.field("owning_unit", owning_unit.as_bytes());
            hasher.field("target_unit", target_unit.as_bytes());
            hasher.field("module_path", module_path.as_bytes());
            hasher.field("target_identity", target_identity_digest.as_bytes());
            hasher.field("census_version", &census_version.to_be_bytes());
            hasher.field("config", config_digest.as_bytes());
            hasher.field("producer", producer_digest.as_bytes());
            hasher.field(
                "selected_stdlib_revision",
                selected_stdlib_revision.unwrap_or_default().as_bytes(),
            );
            let mut header = 0;
            let mut row_count = 0usize;
            let mut reason: Option<(u8, RustCopyAbsenceReason)> = None;
            let mut put = |rank, next| {
                if reason.is_none_or(|(old, _)| rank < old) {
                    reason = Some((rank, next));
                }
            };
            loop {
                check_cancelled()?;
                let Some(row) = rows.next()? else { break };
                charge_row();
                check_cancelled()?;
                row_count += 1;
                let row_kind: i64 = row.get(0)?;
                hasher.value(&row_kind.to_be_bytes());
                for column in 1..14 {
                    match row.get_ref(column)? {
                        ValueRef::Null => hasher.field("null", &[]),
                        ValueRef::Integer(value) => hasher.field("integer", &value.to_be_bytes()),
                        ValueRef::Real(value) => hasher.field("real", &value.to_be_bytes()),
                        ValueRef::Text(value) => hasher.field("text", value),
                        ValueRef::Blob(value) => hasher.field("blob", value),
                    }
                }
                match row_kind {
                    0 => {
                        header += 1;
                        // A missing or duplicate configuration read leaves this
                        // NULL: the recorded question then has no comparison.
                        let selected_config: Option<Vec<u8>> = row.get(3)?;
                        let selected_producer: Vec<u8> = row.get(2)?;
                        if selected_config.as_deref() != Some(config_digest.as_bytes().as_slice())
                            || selected_producer != producer_digest.as_bytes()
                        {
                            return Ok(None);
                        }
                        currentness_refused = current.is_none_or(|digest| {
                            digest.as_bytes().as_slice() != selected_producer.as_slice()
                        });
                        if row.get::<_, i64>(9)? != 1 {
                            return Ok(None);
                        }
                        if row.get::<_, i64>(4)? != 1
                            || row.get::<_, String>(5)? != "complete"
                            || row.get::<_, i64>(6)? != 1
                            || row.get::<_, String>(7)? != "complete"
                            || row.get::<_, i64>(8)? != 1
                        {
                            put(6, RustCopyAbsenceReason::PublicationIncomplete);
                        }
                    }
                    1 => {
                        if row.get::<_, Option<i64>>(5)? != Some(1) {
                            put(1, RustCopyAbsenceReason::CensusMissing);
                        } else if row.get::<_, Option<i64>>(6)? != row.get::<_, Option<i64>>(7)?
                            || row.get::<_, Option<i64>>(8)? != row.get::<_, Option<i64>>(10)?
                        {
                            put(1, RustCopyAbsenceReason::CensusCorrupt);
                        }
                        if row.get::<_, Option<String>>(3)?.as_deref() != Some("complete")
                            || row.get::<_, Option<i64>>(4)? != Some(2)
                            || row.get::<_, i64>(9)? != 0
                        {
                            put(6, RustCopyAbsenceReason::PublicationIncomplete);
                        }
                        if row.get::<_, i64>(11)? != 0 {
                            put(3, RustCopyAbsenceReason::ModuleUniverseOpen);
                        }
                    }
                    2 => {
                        let kind = row.get::<_, i64>(4)?;
                        // Only a macro boundary (kind 0) can be certified item-free.
                        if kind != 0 || !item_free_macro(row)? {
                            put(2, RustCopyAbsenceReason::Boundary(kind as u8));
                        }
                    }
                    3 => {
                        let trait_present = row.get::<_, i64>(4)? != 0;
                        let pairs: i64 = row.get(5)?;
                        let inherent: i64 = row.get(6)?;
                        let unresolved: i64 = row.get(7)?;
                        if !trait_present && unresolved != 0 {
                            put(4, RustCopyAbsenceReason::UnresolvedSubject);
                        } else if (trait_present && pairs != 1) || (!trait_present && inherent != 1)
                        {
                            put(4, RustCopyAbsenceReason::UnpairedImpl);
                        }
                    }
                    4 => {
                        let state: String = row.get(6)?;
                        if row.get::<_, i64>(13)? != 1
                            || row.get::<_, Option<String>>(11)?.is_none()
                        {
                            put(4, RustCopyAbsenceReason::UnpairedImpl);
                        } else if state != "resolved"
                            || row.get::<_, Option<Vec<u8>>>(9)?.is_none()
                            || row.get::<_, Option<i64>>(10)?.is_none()
                        {
                            put(4, RustCopyAbsenceReason::UnresolvedSubject);
                        } else if row.get::<_, Option<i64>>(10)? == Some(13) {
                            put(4, RustCopyAbsenceReason::AliasSubject);
                        } else if row.get::<_, Option<i64>>(10)?.is_none() {
                            put(4, RustCopyAbsenceReason::UnresolvedSubject);
                        } else if row.get::<_, Option<Vec<u8>>>(7)?.as_deref()
                            == Some(target_unit.as_bytes().as_slice())
                            && row.get::<_, Option<String>>(8)?.as_deref()
                                == Some(module_path.as_ref())
                            && row.get::<_, Option<Vec<u8>>>(9)?.as_deref()
                                == Some(target_identity_digest.as_bytes().as_slice())
                        {
                            put(4, RustCopyAbsenceReason::MatchingTraitImpl);
                        }
                    }
                    5 => {
                        let kind: String = row.get(1)?;
                        if matches!(
                            kind.as_str(),
                            "unknown_activation" | "unplaced_module" | "duplicate_placement"
                        ) {
                            put(3, RustCopyAbsenceReason::ModuleUniverseOpen);
                        }
                    }
                    8 => put(4, RustCopyAbsenceReason::UnpairedImpl),
                    9 => {
                        if row.get::<_, i64>(7)? != 1 {
                            put(4, RustCopyAbsenceReason::UnresolvedSubject);
                        }
                        match row.get::<_, Option<i64>>(5)? {
                            Some(13) => put(4, RustCopyAbsenceReason::AliasSubject),
                            None => put(4, RustCopyAbsenceReason::UnresolvedSubject),
                            Some(_) => {}
                        }
                    }
                    _ => return Err(StoreError::corrupt("unknown Rust Copy absence row kind")),
                }
            }
            check_cancelled()?;
            if header != 1 {
                return Ok(None);
            }
            // PublicationIncomplete has the lowest rank, so the refused
            // verdict only replaces an otherwise certified absence.
            let content = reason.map(|(_, reason)| reason);
            let answer = match content
                .or(currentness_refused.then_some(RustCopyAbsenceReason::PublicationIncomplete))
            {
                Some(reason) => RustCopyAbsence::Unknown(reason),
                None => RustCopyAbsence::Absent {
                    digest: StableDigest::from_array(hasher.finish()),
                },
            };
            Ok(Some(RustCopyAbsenceRead {
                answer,
                rows: row_count,
                negative_withheld_by_currentness: currentness_refused && content.is_none(),
            }))
        };
        let result = if let Some(selection_cancel) =
            selection.map(|selection| selection.selected_read_cancellation())
        {
            with_resolution_read_progress_handler(&conn, &selection_cancel, |conn| {
                with_resolution_read_progress_handler(conn, cancellation, scan)
            })
        } else {
            with_resolution_read_progress_handler(&conn, cancellation, scan)
        };
        let read = result?;
        check_cancelled()?;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_test_macros::hardwon;

    use super::super::AnalyzerStore;
    use super::super::planner_statistics::pinned_plans::pinned_queries;

    #[test]
    fn copy_absence_keeps_gap_multiplicity_and_selected_unit_boundary() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&conn, &Default::default())
            .unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        for id in 1..=2_i64 {
            let unit_key = vec![id as u8; 32];
            let digest = vec![(id + 2) as u8; 32];
            conn.execute(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
                 VALUES(?1,'rust','rust_crate',?2,?3,'test',zeroblob(32),1,zeroblob(32),'complete')",
                rusqlite::params![id, unit_key, digest],
            ).unwrap();
            super::super::insert_selected_rust_copy_fixture(&conn, id).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_gaps VALUES
               (1,'external_dependency','public-module-surface:shared',jsonb('{}')),
               (1,'conditional_binding','ignored',jsonb('{}')),
               (2,'external_dependency','other-unit',jsonb('{}'));
             INSERT INTO rust_resolution_unit_summary_public_surface_gaps VALUES
               (1,'external_dependency','public-module-surface:shared');",
        )
        .unwrap();
        let mut statement = conn.prepare(super::RUST_COPY_ABSENCE_SQL).unwrap();
        let mut rows = statement
            .query(rusqlite::params![
                vec![1_u8; 32],
                vec![1_u8; 32],
                "crate",
                vec![0_u8; 32]
            ])
            .unwrap();
        let mut gaps = Vec::new();
        while let Some(row) = rows.next().unwrap() {
            if row.get::<_, i64>(0).unwrap() == 5 {
                gaps.push((
                    row.get::<_, String>(1).unwrap(),
                    row.get::<_, String>(2).unwrap(),
                ));
            }
        }
        assert_eq!(
            gaps,
            vec![
                (
                    "external_dependency".into(),
                    "public-module-surface:shared".into()
                );
                2
            ]
        );
    }

    #[test]
    #[hardwon(
        "#6394: cross-file reads must seek by key; the impl and gap arms now read unit-summary rows"
    )]
    fn copy_absence_impl_and_gap_arms_seek_summary_rows_by_their_keys() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&conn, &Default::default())
            .unwrap();
        let query = pinned_queries()
            .into_iter()
            .find(|query| query.name == "rust_copy_absence")
            .unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {}", query.sql))
                .unwrap()
                .query_map(rusqlite::params_from_iter(query.params.iter()), |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            for expected in [
                // Translate the source impl once and seek the paired endpoint.
                "rust_resolution_unit_summary_trait_endpoints_surface_impl (summary_id=? AND member_ordinal=? AND impl_declaration_surface_ordinal=?)",
                "resolution_rust_declaration_authorities_source_site (blob_id=? AND source_site=?)",
                // per-member inherent and unresolved-inherent counts
                "rust_summary_inherent_surface_declaration (summary_id=? AND impl_member_ordinal=? AND impl_declaration_surface_ordinal=?)",
                "rust_summary_unresolved_inherent_surface_declaration (summary_id=? AND impl_member_ordinal=? AND impl_declaration_surface_ordinal=?)",
                // the foreign subject's one declaration export, by name form
                "rust_summary_decl_export_surface_endpoint (summary_id=? AND module_path=? AND namespace=? AND name=?",
                // the subject rows of one impl member
                "SEARCH h USING PRIMARY KEY (summary_id=? AND impl_member_ordinal=?)",
            ] {
                assert!(
                    plan.iter().any(|step| step.contains(expected)),
                    "{state:?}: missing {expected}: {plan:?}"
                );
            }
            assert!(
                plan.iter().any(|step| step.starts_with("LIST SUBQUERY")),
                "{state:?} must build the macro-name lookup once: {plan:?}"
            );
            // The gap arm reads both summary gap tables of the one selected unit.
            assert_eq!(
                plan.iter()
                    .filter(|step| step.starts_with("SEARCH g USING ")
                        && step.contains("(summary_id=?)"))
                    .count(),
                2,
                "{state:?}: both gap arms must seek by summary: {plan:?}"
            );
            // No summary table is read by a scan of every unit.
            for step in &plan {
                assert!(
                    !step.contains("rust_crate_")
                        && !step.contains("AUTOMATIC")
                        && !(step.starts_with("SCAN")
                            && step.contains("rust_resolution_unit_summary_")),
                    "{state:?}: {step}: {plan:?}"
                );
            }
        }
    }
}
