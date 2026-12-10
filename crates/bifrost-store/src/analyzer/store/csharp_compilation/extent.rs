//! Incremental selected compilation membership and global directive inventories.
use super::*;
use crate::analyzer::Language;
use crate::analyzer::store::{BlobKey, row_batch};

pub(in crate::analyzer::store) const CERTIFICATE_COUNTS_SQL: &str =
    "SELECT publications_expected,publications_installed FROM csharp_compilation_using_coverage
            WHERE workspace_id=?1 AND compilation_id=?2 AND valid_from=?3";
pub(in crate::analyzer::store) const UPDATE_INSTALLED_SQL: &str =
    "UPDATE csharp_compilation_using_coverage SET publications_installed=?4,reasons=jsonb(?5)
            WHERE workspace_id=?1 AND compilation_id=?2 AND valid_from=?3";
pub(in crate::analyzer::store) const MARK_SQL: &str =
    "INSERT OR IGNORE INTO csharp_using_publications VALUES(?1,?2)";
pub(in crate::analyzer::store) const UNMARK_SQL: &str =
    "DELETE FROM csharp_using_publications WHERE blob_id=?1 RETURNING blob_id";
pub(in crate::analyzer::store) const RETIRE_MARK_SQL: &str = "DELETE FROM csharp_using_publications WHERE blob_id=?1 AND producer_epoch<>?2 RETURNING producer_epoch";

// #10342: only the dedicated compilation import enumeration origin (append-only
// ResolutionGapOriginKind code 29) prevents certification of global directives.
pub(in crate::analyzer::store) const SOURCE_ENUMERATION_SQL: &str = "SELECT m.rel_path
 FROM csharp_compilation_members m INDEXED BY idx_csharp_members_snapshot
 JOIN workspace_file_versions f ON f.file_version_id=m.file_version_id
 JOIN blobs b ON b.blob_oid=f.blob_oid AND b.lang='csharp' AND b.generation=m.generation
 AND b.parse_variant=COALESCE(f.decision_digest,x'')
 WHERE m.workspace_id=?1 AND m.lang='csharp' AND m.generation=?2 AND m.compilation_id=?3
 AND m.valid_from<=?4 AND (m.valid_until IS NULL OR m.valid_until>?4)
 AND EXISTS(SELECT 1 FROM resolution_fragment_interiors interior JOIN resolution_producer_epochs epoch ON epoch.lang=interior.lang WHERE interior.blob_id=b.id AND interior.lang='csharp' AND interior.publication_state='complete' AND interior.producer_epoch=epoch.producer_epoch)
 AND EXISTS(SELECT 1 FROM resolution_gaps g JOIN resolution_gap_reasons r ON r.blob_id=g.blob_id AND r.reason=g.reason WHERE g.blob_id=b.id AND g.covers=1 AND r.origin=29)";
pub(in crate::analyzer::store) const BLOB_COVERING_GAP_SQL: &str = "SELECT EXISTS(SELECT 1 FROM resolution_fragment_interiors interior JOIN resolution_producer_epochs epoch ON epoch.lang=interior.lang WHERE interior.blob_id=?1 AND interior.lang='csharp' AND interior.publication_state='complete' AND interior.producer_epoch=epoch.producer_epoch) AND EXISTS(SELECT 1 FROM resolution_gaps g JOIN resolution_gap_reasons r ON r.blob_id=g.blob_id AND r.reason=g.reason WHERE g.blob_id=?1 AND g.covers=1 AND r.origin=29)";
pub(in crate::analyzer::store) const STORED_SOURCE_ENUMERATION_SQL: &str = "SELECT json(reasons)
 FROM csharp_compilation_using_coverage WHERE workspace_id=?1 AND compilation_id=?2 AND valid_from=?3";

pub(in crate::analyzer::store) const FILES_SQL: &str = "SELECT file_version_id,rel_path,blob_oid
 FROM workspace_file_versions WHERE workspace_id=?1 AND lang='csharp' AND generation=?2
 AND input_kind='source' AND valid_from<=?3 AND (valid_until IS NULL OR valid_until>?3)";
pub(in crate::analyzer::store) const PUBLICATION_SQL: &str = "SELECT b.id FROM blobs b
 JOIN resolution_fragment_interiors h ON h.blob_id=b.id
 JOIN blob_meta meta ON meta.blob_id=b.id AND meta.lang=b.lang AND meta.is_complete=1
 WHERE b.blob_oid=?1 AND b.lang='csharp' AND b.generation=?2 AND b.parse_variant=?4
 AND h.publication_state='complete' AND h.producer_epoch=?3
 AND EXISTS(SELECT 1 FROM source_fact_readiness s WHERE s.blob_id=b.id AND s.available=1)";
pub(in crate::analyzer::store) const COUNTS_SQL: &str = "SELECT count(*),coalesce(sum(EXISTS(
 SELECT 1 FROM blobs b JOIN resolution_fragment_interiors h ON h.blob_id=b.id
 JOIN blob_meta meta ON meta.blob_id=b.id AND meta.lang=b.lang AND meta.is_complete=1
 WHERE b.blob_oid=f.blob_oid AND b.lang='csharp' AND b.generation=m.generation
 AND b.parse_variant=COALESCE(f.decision_digest,x'') AND b.id<>?6 AND h.publication_state='complete' AND h.producer_epoch=?5
 AND EXISTS(SELECT 1 FROM source_fact_readiness s WHERE s.blob_id=b.id AND s.available=1))),0)
 FROM csharp_compilation_members m INDEXED BY idx_csharp_members_snapshot
 JOIN workspace_file_versions f ON f.file_version_id=m.file_version_id
 WHERE m.workspace_id=?1 AND m.lang='csharp' AND m.generation=?2 AND m.compilation_id=?3
 AND m.valid_from<=?4 AND (m.valid_until IS NULL OR m.valid_until>?4)";
pub(in crate::analyzer::store) const PUBLICATION_MEMBERS_SQL: &str = "SELECT m.workspace_id,m.generation,m.compilation_id,m.rel_path,m.valid_from,m.valid_until
 FROM (SELECT DISTINCT workspace_id,generation FROM csharp_compilation_sets) owners
 CROSS JOIN blobs b ON b.id=?1 AND b.lang='csharp' AND b.generation=owners.generation
 CROSS JOIN workspace_file_versions f INDEXED BY idx_workspace_file_versions_snapshot_blob
 ON f.workspace_id=owners.workspace_id AND f.lang='csharp' AND f.generation=owners.generation AND f.blob_oid=b.blob_oid
 JOIN csharp_compilation_members m INDEXED BY idx_csharp_members_file ON m.file_version_id=f.file_version_id
 WHERE b.parse_variant=COALESCE(f.decision_digest,x'')";

pub(in crate::analyzer::store) fn affected_certificates_sql() -> &'static str {
    static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SQL.get_or_init(||format!("SELECT v.workspace_id,v.generation,v.compilation_id,v.valid_from,v.membership_complete,v.metadata_complete,count(*)
        FROM ({PUBLICATION_MEMBERS_SQL}) publication
        JOIN csharp_compilation_using_coverage v INDEXED BY idx_csharp_coverage_compilation
        ON v.compilation_id=publication.compilation_id AND v.workspace_id=publication.workspace_id
        AND v.generation=publication.generation
        AND publication.valid_from < coalesce(v.valid_until,9223372036854775807)
        AND v.valid_from < coalesce(publication.valid_until,9223372036854775807)
        GROUP BY v.workspace_id,v.compilation_id,v.valid_from"))
}

pub(in crate::analyzer::store) fn path_source_enumeration_sql() -> &'static str {
    static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SQL.get_or_init(|| {
        format!(
            "SELECT EXISTS({})",
            SOURCE_ENUMERATION_SQL
                .replace("idx_csharp_members_snapshot", "idx_csharp_members_path")
                + " AND m.rel_path=?5 AND b.id<>?6"
        )
    })
}

fn installed_epoch(tx: &Transaction<'_>) -> Result<Option<String>> {
    let epoch: Option<String> = tx
        .query_row(
            "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='csharp'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(epoch) = &epoch {
        assert!(
            epoch == crate::analyzer::store::resolution::resolution_bundle_epoch(Language::CSharp)
                || epoch == crate::analyzer::store::resolution::csharp_trial_bundle_epoch(),
            "installed C# producer epoch is code-owned"
        );
    }
    Ok(epoch)
}

pub(in crate::analyzer::store) fn decode_coverage_paths(encoded: &str) -> Result<Vec<String>> {
    let reasons: Vec<serde_json::Value> =
        serde_json::from_str(encoded).map_err(|error| StoreError::corrupt(error.to_string()))?;
    let mut source_enumeration: Option<Vec<String>> = None;
    for reason in reasons {
        match reason.get("kind").and_then(serde_json::Value::as_str) {
            Some("membership" | "metadata" | "publications") => {}
            Some("source_enumeration") => {
                // coverage_reasons writes at most one source_enumeration entry.
                if source_enumeration.is_some() {
                    return Err(StoreError::corrupt(format!(
                        "duplicate source enumeration coverage reason in {encoded}"
                    )));
                }
                let paths = reason
                    .get("paths")
                    .cloned()
                    .ok_or_else(|| StoreError::corrupt("missing source enumeration paths"))?;
                let paths: Vec<String> = serde_json::from_value(paths)
                    .map_err(|error| StoreError::corrupt(error.to_string()))?;
                // source_enumeration_paths sorts member paths, which are unique
                // per compilation revision; adjust_certificates binary-searches
                // them and keeps that order.
                if !paths.windows(2).all(|pair| pair[0] < pair[1]) {
                    return Err(StoreError::corrupt(format!(
                        "unsorted or duplicate source enumeration paths: {paths:?}"
                    )));
                }
                source_enumeration = Some(paths);
            }
            _ => {
                return Err(StoreError::corrupt(format!(
                    "invalid coverage reason: {reason}"
                )));
            }
        }
    }
    Ok(source_enumeration.unwrap_or_default())
}

pub(super) fn coverage_reasons(
    membership: bool,
    metadata: bool,
    expected: i64,
    installed: i64,
    source_enumeration: &[String],
) -> String {
    let mut reasons = Vec::new();
    if !membership {
        reasons.push(serde_json::json!({"kind":"membership"}));
    }
    if !metadata {
        reasons.push(serde_json::json!({"kind":"metadata"}));
    }
    if installed != expected {
        reasons.push(serde_json::json!({"kind":"publications"}));
    }
    if !source_enumeration.is_empty() {
        reasons.push(serde_json::json!({"kind":"source_enumeration","paths":source_enumeration}));
    }
    serde_json::to_string(&reasons).expect("coverage diagnostics serialize")
}

/// Sorted relative paths of the compilation's members at `revision` whose
/// directive enumeration is incomplete.
pub(super) fn source_enumeration_paths(
    tx: &Transaction<'_>,
    workspace: &str,
    generation: i64,
    compilation: i64,
    revision: i64,
) -> Result<Vec<String>> {
    #[cfg(any(test, feature = "test-support"))]
    SOURCE_ENUMERATION_RECOMPUTES.with(|count| count.set(count.get() + 1));
    let mut paths = tx
        .prepare_cached(SOURCE_ENUMERATION_SQL)?
        .query_map(params![workspace, generation, compilation, revision], |r| {
            r.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    paths.sort_unstable();
    Ok(paths)
}

fn refresh(tx: &Transaction<'_>, snapshot: &WorkspaceSnapshotId, compilation: i64) -> Result<()> {
    let (expected, installed): (i64, i64) = tx.query_row(
        COUNTS_SQL,
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            compilation,
            snapshot.revision,
            installed_epoch(tx)?,
            0
        ],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (membership, metadata): (bool, bool) = tx.query_row(
        "SELECT coverage.membership_complete AND NOT c.inventory_open AND NOT EXISTS (
         SELECT 1 FROM json_each(s.gaps) g WHERE json_extract(g.value,'$[0]') IN (SELECT value FROM json_each(?2))),c.global_usings_complete FROM csharp_compilations c
         JOIN csharp_compilation_membership_coverage coverage USING(compilation_id) JOIN csharp_compilation_sets s ON s.set_id=c.set_id WHERE c.compilation_id=?1",
        params![compilation, serde_json::to_string(&super::MEMBERSHIP_CAP_CODES).expect("codes serialize")],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let source_enumeration = source_enumeration_paths(
        tx,
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        compilation,
        snapshot.revision,
    )?;
    let reasons = coverage_reasons(
        membership,
        metadata,
        expected,
        installed,
        &source_enumeration,
    );
    let same: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM csharp_compilation_using_coverage
        WHERE workspace_id=?1 AND generation=?2 AND compilation_id=?3 AND valid_until IS NULL
        AND membership_complete=?4 AND metadata_complete=?5 AND publications_expected=?6
        AND publications_installed=?7 AND json(reasons)=?8 AND valid_from=?9)",
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            compilation,
            membership,
            metadata,
            expected,
            installed,
            reasons,
            snapshot.revision
        ],
        |r| r.get(0),
    )?;
    if same {
        return Ok(());
    }
    tx.execute(
        "UPDATE csharp_compilation_using_coverage SET valid_until=?4
        WHERE workspace_id=?1 AND generation=?2 AND compilation_id=?3
        AND valid_until IS NULL AND valid_from<?4",
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            compilation,
            snapshot.revision
        ],
    )?;
    tx.execute("INSERT INTO csharp_compilation_using_coverage
        (workspace_id,lang,generation,compilation_id,valid_from,membership_complete,
         publications_expected,publications_installed,metadata_complete,reasons)
        VALUES(?1,'csharp',?2,?3,?4,?5,?6,?7,?8,jsonb(?9))
        ON CONFLICT(workspace_id,compilation_id,valid_from) DO UPDATE SET
        membership_complete=excluded.membership_complete,publications_expected=excluded.publications_expected,
        publications_installed=excluded.publications_installed,metadata_complete=excluded.metadata_complete,
        reasons=excluded.reasons",
        params![snapshot.workspace_id.as_str(),snapshot.generation.0,compilation,snapshot.revision,
            membership,expected,installed,metadata,reasons])?;
    Ok(())
}

fn install_path(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    view: &CSharpCompilationView<'_>,
    validated: &rule_index::ValidatedCSharpSet<'_>,
    path: &str,
) -> Result<Vec<i64>> {
    let mut affected = tx
        .prepare_cached(
            "SELECT compilation_id FROM csharp_compilation_members
        WHERE workspace_id=?1 AND rel_path=?2 AND generation=?3 AND valid_until IS NULL",
        )?
        .query_map(
            params![snapshot.workspace_id.as_str(), path, snapshot.generation.0],
            |r| r.get::<_, i64>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // A retry at the same revision replaces its own rows; older intervals close.
    for table in ["csharp_compilation_members", "csharp_global_using_extent"] {
        tx.execute(
            &format!(
                "DELETE FROM {table} WHERE workspace_id=?1 AND rel_path=?2
            AND generation=?3 AND valid_from=?4"
            ),
            params![
                snapshot.workspace_id.as_str(),
                path,
                snapshot.generation.0,
                snapshot.revision
            ],
        )?;
        tx.execute(
            &format!(
                "UPDATE {table} SET valid_until=?4 WHERE workspace_id=?1 AND rel_path=?2
            AND generation=?3 AND valid_until IS NULL AND valid_from<?4"
            ),
            params![
                snapshot.workspace_id.as_str(),
                path,
                snapshot.generation.0,
                snapshot.revision
            ],
        )?;
    }
    let file: Option<(i64,String,super::super::ParseVariant)> = tx.query_row("SELECT file_version_id,blob_oid,COALESCE(decision_digest,x'') FROM workspace_file_versions
        WHERE workspace_id=?1 AND lang='csharp' AND generation=?2 AND rel_path=?3 AND input_kind='source'
        AND valid_from<=?4 AND (valid_until IS NULL OR valid_until>?4)",
        params![snapshot.workspace_id.as_str(),snapshot.generation.0,path,snapshot.revision],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    if let Some((file, oid, variant)) = file {
        let members = match view.evaluate_membership(validated, path)? {
            super::SelectedCSharpMembership::Proven(membership) => membership.proven,
            super::SelectedCSharpMembership::Unproven { .. } => Vec::new(),
            #[cfg(any(test, feature = "test-support"))]
            super::SelectedCSharpMembership::NotSelected => Vec::new(),
        };
        let rows = members
            .iter()
            .map(|&compilation| {
                (
                    snapshot.workspace_id.as_str(),
                    "csharp",
                    snapshot.generation.0,
                    compilation,
                    path,
                    file,
                    snapshot.revision,
                )
            })
            .collect::<Vec<_>>();
        assert!(row_batch::insert_typed_rows(tx, "INSERT INTO csharp_compilation_members
            (workspace_id,lang,generation,compilation_id,rel_path,file_version_id,valid_from) VALUES",
            "(?,?,?,?,?,?,?)", &rows, &crate::CancellationToken::new())?);
        if let Some(blob) = tx
            .query_row(
                PUBLICATION_SQL,
                params![oid, snapshot.generation.0, installed_epoch(tx)?, variant],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            tx.execute(MARK_SQL, params![blob, installed_epoch(tx)?])?;
            for &compilation in &members {
                install_imports(tx, snapshot, compilation, path, blob, None)?;
            }
        }
        affected.extend(members);
    }
    affected.sort_unstable();
    affected.dedup();
    Ok(affected)
}

fn install_imports(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    compilation: i64,
    path: &str,
    blob: i64,
    until: Option<i64>,
) -> Result<()> {
    tx.execute("INSERT OR IGNORE INTO csharp_global_using_extent
        (workspace_id,lang,generation,compilation_id,rel_path,blob_id,import_site,valid_from,valid_until)
        SELECT ?1,'csharp',?2,?3,?4,?5,import_site,?6,?7 FROM resolution_compilation_imports WHERE blob_id=?5",
        params![snapshot.workspace_id.as_str(),snapshot.generation.0,compilation,path,blob,snapshot.revision,until])?;
    Ok(())
}

fn close_inventory(tx: &Transaction<'_>, snapshot: &WorkspaceSnapshotId) -> Result<()> {
    for table in [
        "csharp_compilation_members",
        "csharp_global_using_extent",
        "csharp_compilation_using_coverage",
    ] {
        tx.execute(
            &format!(
                "DELETE FROM {table} WHERE workspace_id=?1 AND generation=?2 AND valid_from=?3"
            ),
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision
            ],
        )?;
        tx.execute(
            &format!(
                "UPDATE {table} SET valid_until=?3 WHERE workspace_id=?1 AND generation=?2
                AND valid_until IS NULL AND valid_from<?3"
            ),
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision
            ],
        )?;
    }
    Ok(())
}

/// Called after set activation even when derivation reused the current version.
pub(in crate::analyzer::store) fn publish(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    head: Option<i64>,
    changed: &[i64],
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<()> {
    if snapshot.lang != STORAGE_LANGUAGE {
        return Ok(());
    }
    let Some(view) = CSharpCompilationView::selected(tx, snapshot, budget)? else {
        close_inventory(tx, snapshot)?;
        return Ok(());
    };
    view.with_validated_set(|validated| {
    let previous = head.map(|revision| WorkspaceSnapshotId {
        revision,
        ..snapshot.clone()
    });
    let old_set = previous
        .as_ref()
        .map(|s| selected_set(tx, s))
        .transpose()?
        .flatten()
        .map(|v| v.id);
    let covered: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM csharp_compilation_using_coverage v
        JOIN csharp_compilations c ON c.compilation_id=v.compilation_id WHERE c.set_id=?1
        AND v.workspace_id=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR v.valid_until>?3))",
        params![view.set_id,snapshot.workspace_id.as_str(),snapshot.revision], |r|r.get(0))?;
    if old_set != Some(view.set_id) || !covered {
        close_inventory(tx, snapshot)?;
        let mut statement = tx.prepare_cached(FILES_SQL)?;
        let mut files = statement.query(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision
        ])?;
        while let Some(file) = files.next()? {
            install_path(tx, snapshot, &view, validated, &file.get::<_, String>(1)?)?;
        }
        // Include empty compilations and unknown memberships, without inferring absence.
        let mut statement =
            tx.prepare_cached("SELECT compilation_id FROM csharp_compilations WHERE set_id=?1")?;
        let mut compilations = statement.query([view.set_id])?;
        while let Some(row) = compilations.next()? {
            refresh(tx, snapshot, row.get(0)?)?;
        }
    } else {
        for &file in changed {
            let path = tx
                .query_row(
                    "SELECT rel_path FROM workspace_file_versions
                WHERE file_version_id=?1 AND input_kind='source'",
                    [file],
                    |r| r.get::<_, String>(0),
                )
                .optional()?;
            if let Some(path) = path {
                for compilation in install_path(tx, snapshot, &view, validated, &path)? {
                    refresh(tx, snapshot, compilation)?;
                }
            }
        }
    }

    Ok(())
    })
}

// A publication can be shared by retained revisions and several workspaces.
// Restore its existing member intervals, without re-deriving membership.
pub(in crate::analyzer::store) fn content_available(
    tx: &Transaction<'_>,
    language: &str,
    blob: i64,
) -> Result<bool> {
    if language != STORAGE_LANGUAGE {
        return Ok(false);
    }
    let identity = tx
        .query_row(
            "SELECT blob_oid,generation,parse_variant FROM blobs
        WHERE id=?1 AND lang='csharp'",
            [blob],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, super::super::ParseVariant>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((oid, generation, variant)) = identity else {
        return Ok(false);
    };
    let Some(epoch) = installed_epoch(tx)? else {
        return Ok(false);
    };
    if tx
        .query_row(
            PUBLICATION_SQL,
            params![oid, generation, epoch, variant],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        != Some(blob)
    {
        return Ok(false);
    }
    let previous: Option<String> = tx
        .query_row(RETIRE_MARK_SQL, params![blob, epoch], |r| r.get(0))
        .optional()?;
    if previous.is_some() {
        adjust_certificates(tx, blob, -1)?;
    }
    if tx.execute(MARK_SQL, params![blob, epoch])? == 0 {
        return Ok(previous.is_some());
    }
    adjust_certificates(tx, blob, 1)?;
    let members = tx
        .prepare_cached(PUBLICATION_MEMBERS_SQL)?
        .query_map([blob], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if members.is_empty() {
        return Ok(true);
    }
    for (workspace, generation, compilation, path, revision, until) in members {
        install_imports(
            tx,
            &WorkspaceSnapshotId {
                workspace_id: crate::analyzer::store::WorkspaceId(workspace),
                lang: STORAGE_LANGUAGE.into(),
                generation: crate::analyzer::store::GenerationId(generation),
                revision,
            },
            compilation,
            &path,
            blob,
            until,
        )?;
    }

    Ok(true)
}

struct Certificate {
    workspace: String,
    generation: i64,
    compilation: i64,
    revision: i64,
    membership: bool,
    metadata: bool,
    multiplicity: i64,
}

pub(in crate::analyzer::store) fn adjust_certificates(
    tx: &Transaction<'_>,
    blob: i64,
    direction: i64,
) -> Result<()> {
    let covering_gap: bool = tx.query_row(BLOB_COVERING_GAP_SQL, [blob], |r| r.get(0))?;
    // Sweep the changed blob's intervals once in certificate revision order.
    // Indexing by owner avoids repeating unrelated aliases or retained history.
    #[derive(Default)]
    struct MemberChanges {
        events: std::collections::BTreeMap<i64, Vec<(String, bool)>>,
        active: std::collections::BTreeSet<String>,
    }
    let mut members =
        brokk_bifrost_core::hash::HashMap::<(String, i64, i64), MemberChanges>::default();
    for member in tx
        .prepare_cached(PUBLICATION_MEMBERS_SQL)?
        .query_map([blob], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        })?
    {
        let (workspace, generation, compilation, path, from, until) = member?;
        let changes = members
            .entry((workspace, generation, compilation))
            .or_default();
        changes
            .events
            .entry(from)
            .or_default()
            .push((path.clone(), true));
        if let Some(until) = until {
            changes.events.entry(until).or_default().push((path, false));
        }
    }
    let mut affected = certificates(tx, blob)?;
    affected.sort_unstable_by(|a, b| {
        (&a.workspace, a.generation, a.compilation, a.revision).cmp(&(
            &b.workspace,
            b.generation,
            b.compilation,
            b.revision,
        ))
    });
    for c in affected {
        let changes = members
            .get_mut(&(c.workspace.clone(), c.generation, c.compilation))
            .expect("affected certificates have publication members");
        while changes
            .events
            .first_key_value()
            .is_some_and(|(revision, _)| *revision <= c.revision)
        {
            let (_, mut events) = changes.events.pop_first().expect("pending member event");
            // Half-open intervals retire before their replacements start.
            events.sort_unstable_by_key(|(_, present)| *present);
            for (path, present) in events {
                if present {
                    changes.active.insert(path);
                } else {
                    changes.active.remove(&path);
                }
            }
        }

        let (expected, installed): (i64, i64) = tx.query_row(
            CERTIFICATE_COUNTS_SQL,
            params![c.workspace, c.compilation, c.revision],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let installed = installed + direction * c.multiplicity;
        let encoded: String = tx.query_row(
            STORED_SOURCE_ENUMERATION_SQL,
            params![c.workspace, c.compilation, c.revision],
            |r| {
                Ok(crate::analyzer::store::stored_json_column::<_, String>(
                    r, 0,
                ))
            },
        )??;
        let mut source_enumeration = decode_coverage_paths(&encoded)?;
        for path in &changes.active {
            let present = source_enumeration.binary_search(path);
            if !covering_gap && present.is_err() {
                continue;
            }
            let gapped: bool = tx.query_row(
                path_source_enumeration_sql(),
                params![
                    c.workspace,
                    c.generation,
                    c.compilation,
                    c.revision,
                    path,
                    if direction < 0 { blob } else { -1 }
                ],
                |r| r.get(0),
            )?;
            match (present, gapped) {
                (Err(index), true) => source_enumeration.insert(index, path.clone()),
                (Ok(index), false) => {
                    source_enumeration.remove(index);
                }
                _ => {}
            }
        }
        let reasons = coverage_reasons(
            c.membership,
            c.metadata,
            expected,
            installed,
            &source_enumeration,
        );
        tx.execute(
            UPDATE_INSTALLED_SQL,
            params![c.workspace, c.compilation, c.revision, installed, reasons],
        )?;
    }
    Ok(())
}

fn certificates(tx: &Transaction<'_>, blob: i64) -> Result<Vec<Certificate>> {
    Ok(tx
        .prepare_cached(affected_certificates_sql())?
        .query_map([blob], |r| {
            Ok(Certificate {
                workspace: r.get(0)?,
                generation: r.get(1)?,
                compilation: r.get(2)?,
                revision: r.get(3)?,
                membership: r.get(4)?,
                metadata: r.get(5)?,
                multiplicity: r.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

pub(in crate::analyzer::store) const RETAINED_MARK_MEMBERS_SQL: &str = "SELECT m.rel_path,b.id FROM csharp_compilation_members m INDEXED BY idx_csharp_members_snapshot JOIN workspace_file_versions f ON f.file_version_id=m.file_version_id JOIN blobs b ON b.blob_oid=f.blob_oid AND b.lang='csharp' AND b.generation=m.generation AND b.parse_variant=COALESCE(f.decision_digest,x'') JOIN csharp_using_publications p ON p.blob_id=b.id AND p.producer_epoch=?5 WHERE m.workspace_id=?1 AND m.lang='csharp' AND m.generation=?2 AND m.compilation_id=?3 AND m.valid_from<=?4 AND (m.valid_until IS NULL OR m.valid_until>?4)";

// The same read unit as PUBLICATION_SQL; the mark is the idempotence key.
pub(in crate::analyzer::store) const UNMARKED_CURRENT_PUBLICATIONS_SQL: &str = "SELECT b.id FROM blobs b JOIN resolution_fragment_interiors h ON h.blob_id=b.id JOIN blob_meta meta ON meta.blob_id=b.id AND meta.lang=b.lang AND meta.is_complete=1 WHERE b.lang='csharp' AND h.lang='csharp' AND h.publication_state='complete' AND h.producer_epoch=?1 AND EXISTS(SELECT 1 FROM source_fact_readiness s WHERE s.blob_id=b.id AND s.available=1) AND NOT EXISTS(SELECT 1 FROM csharp_using_publications p WHERE p.blob_id=b.id AND p.producer_epoch=?1)";

pub(in crate::analyzer::store) fn has_obsolete_epoch_accounting(
    tx: &Connection,
    epoch: &str,
) -> Result<bool> {
    Ok(tx.query_row(&format!("SELECT EXISTS(SELECT 1 FROM csharp_using_publications p WHERE p.producer_epoch<>?1 OR NOT EXISTS(SELECT 1 FROM resolution_fragment_interiors i WHERE i.blob_id=p.blob_id AND i.lang='csharp' AND i.publication_state='complete' AND i.producer_epoch=?1)) OR EXISTS(SELECT 1 FROM csharp_global_using_extent e WHERE NOT EXISTS(SELECT 1 FROM csharp_using_publications p WHERE p.blob_id=e.blob_id AND p.producer_epoch=?1)) OR EXISTS({UNMARKED_CURRENT_PUBLICATIONS_SQL})"), [epoch], |r| r.get(0))?)
}

pub(in crate::analyzer::store) fn retire_obsolete_epoch(
    tx: &Transaction<'_>,
    epoch: &str,
) -> Result<()> {
    tx.execute(
        "DELETE FROM csharp_using_publications WHERE producer_epoch<>?1 OR NOT EXISTS(SELECT 1 FROM resolution_fragment_interiors i WHERE i.blob_id=csharp_using_publications.blob_id AND i.lang='csharp' AND i.publication_state='complete' AND i.producer_epoch=?1)",
        [epoch],
    )?;
    tx.execute("DELETE FROM csharp_global_using_extent WHERE blob_id NOT IN (SELECT blob_id FROM csharp_using_publications WHERE producer_epoch=?1)", [epoch])?;
    let has_survivors: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM csharp_using_publications WHERE producer_epoch=?1)",
        [epoch],
        |r| r.get(0),
    )?;
    let certificates = tx.prepare_cached("SELECT workspace_id,generation,compilation_id,valid_from,membership_complete,metadata_complete,publications_expected FROM csharp_compilation_using_coverage")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?,r.get::<_, i64>(1)?,r.get::<_, i64>(2)?,r.get::<_, i64>(3)?,r.get::<_, bool>(4)?,r.get::<_, bool>(5)?,r.get::<_, i64>(6)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut members = tx.prepare_cached(RETAINED_MARK_MEMBERS_SQL)?;
    let mut gap = tx.prepare_cached(BLOB_COVERING_GAP_SQL)?;
    let mut update = tx.prepare_cached(UPDATE_INSTALLED_SQL)?;
    for (workspace, generation, compilation, revision, membership, metadata, expected) in
        certificates
    {
        let mut installed = 0i64;
        let mut source_enumeration = Vec::new();
        if has_survivors {
            let rows = members.query_map(
                params![workspace, generation, compilation, revision, epoch],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )?;
            for row in rows {
                let (path, blob) = row?;
                installed += 1;
                if gap.query_row([blob], |r| r.get::<_, bool>(0))? {
                    source_enumeration.push(path);
                }
            }
        }
        if installed > expected {
            return Err(StoreError::corrupt(format!(
                "C# certificate {workspace}/{compilation}@{revision}: {installed} marked members exceed expected {expected}"
            )));
        }
        source_enumeration.sort_unstable();
        let reasons = coverage_reasons(
            membership,
            metadata,
            expected,
            installed,
            &source_enumeration,
        );
        update.execute(params![
            workspace,
            compilation,
            revision,
            installed,
            reasons
        ])?;
    }
    let unmarked = tx
        .prepare_cached(UNMARKED_CURRENT_PUBLICATIONS_SQL)?
        .query_map([epoch], |r| r.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for blob in unmarked {
        content_available(tx, STORAGE_LANGUAGE, blob)?;
    }
    Ok(())
}

/// Content parents cannot disappear while extent history references them.
pub(in crate::analyzer::store) fn before_blob_delete(
    tx: &Transaction<'_>,
    key: &BlobKey,
) -> Result<()> {
    if key.lang != STORAGE_LANGUAGE {
        return Ok(());
    }
    let blob = tx
        .query_row(
            "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='csharp' AND parse_variant=?2",
            params![key.oid.to_string(), key.variant],
            |r| r.get::<_, i64>(0),
        )
        .optional()?;
    let Some(blob) = blob else {
        return Ok(());
    };
    let removed: Option<i64> = tx.query_row(UNMARK_SQL, [blob], |r| r.get(0)).optional()?;
    if removed.is_some() {
        adjust_certificates(tx, blob, -1)?;
    }
    tx.execute(
        "DELETE FROM csharp_global_using_extent WHERE blob_id=?1",
        [blob],
    )?;
    Ok(())
}

// Masks drive path seeks even before statistics exist; never range over all members.
pub(in crate::analyzer::store) const OVERLAY_AFFECTED_SQL: &str =
    "SELECT compilation_id FROM csharp_compilations WHERE set_id=?1 AND ?2
 UNION SELECT m.compilation_id FROM temp.selected_resolution_overlay_masks mask
 CROSS JOIN csharp_compilation_members m INDEXED BY idx_csharp_members_path
 ON m.workspace_id=?3 AND m.rel_path=mask.persisted_relative_path AND m.generation=?4
 AND m.valid_from<=?5 AND (m.valid_until IS NULL OR m.valid_until>?5)
 WHERE mask.storage_language='csharp'
 UNION SELECT compilation_id FROM temp.selected_csharp_overlay_members";

// The third column lists the members whose published blob has a covering gap.
pub(in crate::analyzer::store) const OVERLAY_COUNTS_SQL: &str =
    "SELECT count(*),coalesce(sum(m.blob_id IS NOT NULL),0),
 json_group_array(m.rel_path) FILTER (WHERE m.blob_id IS NOT NULL
 AND EXISTS(SELECT 1 FROM main.resolution_fragment_interiors interior JOIN main.resolution_producer_epochs epoch ON epoch.lang=interior.lang WHERE interior.blob_id=m.blob_id AND interior.lang='csharp' AND interior.publication_state='complete' AND interior.producer_epoch=epoch.producer_epoch)
 AND EXISTS(SELECT 1 FROM main.resolution_gaps g JOIN main.resolution_gap_reasons r ON r.blob_id=g.blob_id AND r.reason=g.reason WHERE g.blob_id=m.blob_id AND g.covers=1 AND r.origin=29))
 FROM temp.selected_csharp_compilation_members m WHERE m.compilation_id=?1";

// Only overlay deltas are staged. Base rows stay in SQLite and are anti-masked
// through indexed paths. Context deletion cascades even on a retained reader.
pub(in crate::analyzer::store) const OVERLAY_SCHEMA: &str = "
CREATE TEMP TABLE IF NOT EXISTS selected_csharp_extent_state(
 singleton INTEGER PRIMARY KEY REFERENCES selected_resolution_context(singleton) ON DELETE CASCADE,
 configuration_open INTEGER NOT NULL) STRICT;
CREATE TEMP TABLE IF NOT EXISTS selected_csharp_overlay_members(
 singleton INTEGER NOT NULL DEFAULT 0 REFERENCES selected_resolution_context(singleton) ON DELETE CASCADE,
 compilation_id INTEGER NOT NULL,rel_path TEXT NOT NULL,blob_id INTEGER,
 PRIMARY KEY(compilation_id,rel_path)) WITHOUT ROWID,STRICT;
CREATE TEMP TABLE IF NOT EXISTS selected_csharp_overlay_extent(
 singleton INTEGER NOT NULL DEFAULT 0 REFERENCES selected_resolution_context(singleton) ON DELETE CASCADE,
 compilation_id INTEGER NOT NULL,rel_path TEXT NOT NULL,blob_id INTEGER NOT NULL,import_site INTEGER NOT NULL,
 PRIMARY KEY(compilation_id,rel_path,import_site)) WITHOUT ROWID,STRICT;
CREATE TEMP TABLE IF NOT EXISTS selected_csharp_overlay_coverage(
 singleton INTEGER NOT NULL DEFAULT 0 REFERENCES selected_resolution_context(singleton) ON DELETE CASCADE,
 compilation_id INTEGER PRIMARY KEY,membership_complete INTEGER NOT NULL,publications_expected INTEGER NOT NULL,
 publications_installed INTEGER NOT NULL,metadata_complete INTEGER NOT NULL,reasons BLOB NOT NULL) STRICT;
CREATE TEMP VIEW IF NOT EXISTS selected_csharp_compilation_members AS
 SELECT m.compilation_id,m.rel_path,m.file_version_id,
 CASE WHEN h.blob_id IS NOT NULL AND meta.is_complete=1
 AND EXISTS(SELECT 1 FROM main.source_fact_readiness s WHERE s.blob_id=b.id AND s.available=1)
 THEN b.id END blob_id
 FROM main.csharp_compilation_members m
 JOIN temp.selected_workspace_revisions v ON v.workspace_id=m.workspace_id AND v.lang=m.lang AND v.generation=m.generation
 JOIN main.csharp_compilations c ON c.compilation_id=m.compilation_id
 JOIN main.csharp_compilation_selections cs ON cs.workspace_id=v.workspace_id AND cs.lang=v.lang
 AND cs.generation=v.generation AND cs.revision=v.revision AND cs.set_id=c.set_id
 JOIN main.workspace_file_versions f ON f.file_version_id=m.file_version_id
 LEFT JOIN main.blobs b ON b.blob_oid=f.blob_oid AND b.lang='csharp' AND b.generation=m.generation AND b.parse_variant=COALESCE(f.decision_digest,x'')
 LEFT JOIN main.resolution_fragment_interiors h ON h.blob_id=b.id AND h.publication_state='complete'
 AND h.producer_epoch=(SELECT expected_producer_epoch FROM temp.selected_resolution_languages WHERE storage_language='csharp')
 LEFT JOIN main.blob_meta meta ON meta.blob_id=b.id AND meta.lang=b.lang
 WHERE m.valid_from<=v.revision AND (m.valid_until IS NULL OR m.valid_until>v.revision)
 AND (SELECT configuration_open FROM temp.selected_csharp_extent_state)=0
 AND NOT EXISTS(SELECT 1 FROM temp.selected_resolution_overlay_masks mask WHERE mask.storage_language='csharp' AND mask.persisted_relative_path=m.rel_path)
 UNION ALL SELECT compilation_id,rel_path,NULL,blob_id FROM temp.selected_csharp_overlay_members;
CREATE TEMP VIEW IF NOT EXISTS selected_csharp_global_using_extent AS
 SELECT e.compilation_id,e.rel_path,e.blob_id,e.import_site FROM main.csharp_global_using_extent e
 JOIN temp.selected_workspace_revisions v ON v.workspace_id=e.workspace_id AND v.lang=e.lang AND v.generation=e.generation
 JOIN main.csharp_compilations c ON c.compilation_id=e.compilation_id
 JOIN main.csharp_compilation_selections cs ON cs.workspace_id=v.workspace_id AND cs.lang=v.lang
 AND cs.generation=v.generation AND cs.revision=v.revision AND cs.set_id=c.set_id
 WHERE e.valid_from<=v.revision AND (e.valid_until IS NULL OR e.valid_until>v.revision)
 AND (SELECT configuration_open FROM temp.selected_csharp_extent_state)=0
 AND NOT EXISTS(SELECT 1 FROM temp.selected_resolution_overlay_masks mask WHERE mask.storage_language='csharp' AND mask.persisted_relative_path=e.rel_path)
 UNION ALL SELECT compilation_id,rel_path,blob_id,import_site FROM temp.selected_csharp_overlay_extent;
CREATE TEMP VIEW IF NOT EXISTS selected_csharp_compilation_using_coverage AS
 SELECT c.compilation_id,c.membership_complete,c.publications_expected,c.publications_installed,c.metadata_complete,c.reasons
 FROM main.csharp_compilation_using_coverage c JOIN temp.selected_workspace_revisions v
 ON v.workspace_id=c.workspace_id AND v.lang=c.lang AND v.generation=c.generation
 JOIN main.csharp_compilations compilation ON compilation.compilation_id=c.compilation_id
 JOIN main.csharp_compilation_selections cs ON cs.workspace_id=v.workspace_id AND cs.lang=v.lang
 AND cs.generation=v.generation AND cs.revision=v.revision AND cs.set_id=compilation.set_id
 WHERE c.valid_from<=v.revision AND (c.valid_until IS NULL OR c.valid_until>v.revision)
 AND NOT EXISTS(SELECT 1 FROM temp.selected_csharp_overlay_coverage overlay WHERE overlay.compilation_id=c.compilation_id)
 UNION ALL SELECT compilation_id,membership_complete,publications_expected,publications_installed,metadata_complete,reasons
 FROM temp.selected_csharp_overlay_coverage;
";

pub(in crate::analyzer::store) fn stage(
    tx: &Transaction<'_>,
    cancellation: &crate::CancellationToken,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<bool> {
    tx.execute_batch(OVERLAY_SCHEMA)?;
    // A retained selection can rebuild its inventory on the same connection.
    tx.execute_batch(
        "DELETE FROM temp.selected_csharp_extent_state;
        DELETE FROM temp.selected_csharp_overlay_members;
        DELETE FROM temp.selected_csharp_overlay_extent;
        DELETE FROM temp.selected_csharp_overlay_coverage;",
    )?;
    let snapshot = tx
        .query_row(
            "SELECT workspace_id,generation,revision FROM temp.selected_workspace_revisions
        WHERE lang='csharp'",
            [],
            |r| {
                Ok(WorkspaceSnapshotId {
                    workspace_id: crate::analyzer::store::WorkspaceId(r.get(0)?),
                    lang: "csharp".into(),
                    generation: crate::analyzer::store::GenerationId(r.get(1)?),
                    revision: r.get(2)?,
                })
            },
        )
        .optional()?;
    let Some(snapshot) = snapshot else {
        return Ok(true);
    };
    let open: bool = tx.query_row(
        SELECTED_CONFIGURATION_MASK_SQL,
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision
        ],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO temp.selected_csharp_extent_state VALUES(0,?1)",
        [open],
    )?;
    let Some(view) = CSharpCompilationView::selected(tx, &snapshot, budget)? else {
        return Ok(true);
    };
    view.with_validated_set(|validated| {
    if !open {
        let mut statement = tx.prepare_cached(
            "SELECT persisted_relative_path,blob_id FROM temp.selected_resolution_mounts
            WHERE storage_language='csharp' AND file_version_id IS NULL",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let path: String = row.get(0)?;
            let blob: i64 = row.get(1)?;
            let members = match view.evaluate_membership(validated, &path)? {
                super::SelectedCSharpMembership::Proven(membership) => membership.proven,
                super::SelectedCSharpMembership::Unproven { .. } => Vec::new(),
                #[cfg(any(test, feature = "test-support"))]
                super::SelectedCSharpMembership::NotSelected => Vec::new(),
            };
            for compilation in members {
                tx.execute("INSERT INTO temp.selected_csharp_overlay_members(compilation_id,rel_path,blob_id) VALUES(?1,?2,?3)",params![compilation,path,blob])?;
                tx.execute("INSERT INTO temp.selected_csharp_overlay_extent(compilation_id,rel_path,blob_id,import_site)
                    SELECT ?1,?2,?3,import_site FROM resolution_compilation_imports WHERE blob_id=?3",params![compilation,path,blob])?;
            }
        }
    }
    if !open {
        let mut missing = tx.prepare_cached(
            "SELECT persisted_relative_path FROM temp.selected_resolution_overlay_masks
            WHERE storage_language='csharp' AND expected_transient_replacement_count=1",
        )?;
        let mut rows = missing.query([])?;
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            let members = match view.evaluate_membership(validated, &path)? {
                super::SelectedCSharpMembership::Proven(membership) => membership.proven,
                super::SelectedCSharpMembership::Unproven { .. } => Vec::new(),
                #[cfg(any(test, feature = "test-support"))]
                super::SelectedCSharpMembership::NotSelected => Vec::new(),
            };
            for compilation in members {
                tx.execute("INSERT OR IGNORE INTO temp.selected_csharp_overlay_members(compilation_id,rel_path,blob_id)
                    VALUES(?1,?2,NULL)",params![compilation,path])?;
            }
        }
    }
    let mut affected = tx.prepare_cached(OVERLAY_AFFECTED_SQL)?;
    let mut rows = affected.query(params![
        view.set_id,
        open,
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision
    ])?;
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let compilation: i64 = row.get(0)?;
        let (expected, installed, source_enumeration): (i64, i64, String) =
            tx.query_row(OVERLAY_COUNTS_SQL, [compilation], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        let mut source_enumeration: Vec<String> =
            serde_json::from_str(&source_enumeration).expect("SQLite returns a valid JSON array");
        source_enumeration.sort_unstable();
        let metadata: bool = tx.query_row(
            "SELECT global_usings_complete FROM csharp_compilations WHERE compilation_id=?1",
            [compilation],
            |r| r.get(0),
        )?;
        let membership: bool = tx.query_row("SELECT membership_complete AND NOT inventory_open FROM csharp_compilation_membership_coverage JOIN csharp_compilations USING(compilation_id) WHERE compilation_id=?1", [compilation], |r|r.get(0))?;
        let membership = membership && !open && !view.membership_capped;
        let reasons = coverage_reasons(
            membership,
            !open && metadata,
            expected,
            installed,
            &source_enumeration,
        );
        tx.execute("INSERT INTO temp.selected_csharp_overlay_coverage
            (compilation_id,membership_complete,publications_expected,publications_installed,metadata_complete,reasons)
            VALUES(?1,?2,?3,?4,?5,jsonb(?6))",params![compilation,membership,expected,installed,metadata && !open,
                reasons])?;
    }
    Ok(!cancellation.is_cancelled())
    })
}
