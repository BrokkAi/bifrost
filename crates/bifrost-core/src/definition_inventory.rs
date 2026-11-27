//! The blob-keyed writer of `workspace_file_versions.definition_inventory_state`.
//!
//! `definition_inventory_state` has exactly three writer functions. The first is
//! the owner publication, `replace_workspace_file_definition_inventory` in the
//! store crate. This module holds the other two: the readiness hook
//! [`reconcile_definition_inventory_for_blob_tx`] and the delete hook
//! [`withdraw_definition_inventory_for_deleted_blob_tx`]. They live in core
//! because the cache GC in `cache_gc` deletes blobs and cannot call the store;
//! every other caller is in the store crate.

use crate::gitblob::{BlobKey, ParseVariant};
use rusqlite::{Connection, Transaction, params};

macro_rules! blob_file_version_key {
    () => {
        "fv.blob_oid = ?1 AND fv.lang = ?2 AND fv.generation = ?3 AND fv.input_kind = 'source'"
    };
}

/// The blob row `blobs` is the variant the file version aliased `fv` selects:
/// its C# compilation decision when it has one, otherwise the empty variant.
#[macro_export]
#[doc(hidden)]
macro_rules! definition_inventory_selected_variant {
    () => {
        "blobs.parse_variant = COALESCE((SELECT decisions.decision_digest FROM main.csharp_file_version_decisions AS decisions
   WHERE decisions.file_version_id = fv.file_version_id), x'')"
    };
}

/// The blob half of the known predicate for the file version aliased `fv`: its
/// blob (the variant the file version selects) is complete, its parse is
/// complete, and source readiness is available, including the
/// signature-metadata pairing census. The blob must belong to the file
/// version's own generation.
#[macro_export]
#[doc(hidden)]
macro_rules! definition_inventory_blob_ready {
    () => {
        concat!(
            "EXISTS (SELECT 1 FROM main.blobs AS blobs
 JOIN main.blob_meta AS meta ON meta.blob_id = blobs.id
 LEFT JOIN main.blob_optional_fact_manifest AS pairing ON pairing.blob_id = blobs.id AND pairing.fact_kind = 6
 WHERE blobs.blob_oid = fv.blob_oid AND blobs.lang = fv.lang AND blobs.generation = fv.generation
 AND ",
            $crate::definition_inventory_selected_variant!(),
            "
 AND meta.is_complete = 1 AND meta.parse_completeness = 'complete'
 AND (SELECT available FROM main.source_fact_readiness WHERE blob_id = blobs.id) = 1
 AND (SELECT available FROM main.source_declaration_visibility_readiness WHERE blob_id = blobs.id) = 1
 AND (pairing.blob_id IS NULL OR pairing.row_count = meta.signature_metadata_count))"
        )
    };
}

/// Promotion half: blob-keyed, for file versions whose projection was
/// published before their blob (or its readiness) was.
pub const DEFINITION_INVENTORY_PROMOTE_BLOB_SQL: &str = concat!(
    "UPDATE main.workspace_file_versions AS fv
 SET definition_inventory_state = 'known'
 WHERE ",
    blob_file_version_key!(),
    " AND fv.definition_inventory_state = 'blob_pending' AND ",
    definition_inventory_blob_ready!()
);

/// Demotion half: a republished, replaced or deleted blob that is no longer
/// ready cannot leave its file versions known.
pub const DEFINITION_INVENTORY_DEMOTE_BLOB_SQL: &str = concat!(
    "UPDATE main.workspace_file_versions AS fv
 SET definition_inventory_state = 'blob_pending'
 WHERE ",
    blob_file_version_key!(),
    " AND fv.definition_inventory_state = 'known' AND NOT ",
    definition_inventory_blob_ready!()
);

/// Withdrawal half: a blob delete cascades away the name rows of every file
/// version that mounts it (`workspace_file_definition_name_rows` references
/// `blobs` and `code_units` with `ON DELETE CASCADE`). Whatever state such a
/// version had, its rows are gone, so it must stop being known in the same
/// transaction. NULL is already unknown and carries no rows. Readiness never
/// leaves `names_withdrawn`; only the publication owner's in-place refill does.
///
/// A blob row is keyed by its parse variant as well (two C# variants of one
/// oid share a generation), and a file version selects exactly one variant.
/// Only the versions that select the deleted row's variant lost their rows;
/// the others still mount a blob that was not touched. `?4` is the deleted
/// blob's `parse_variant`, matched against the same selected-variant
/// expression the readiness predicate uses.
pub const DEFINITION_INVENTORY_WITHDRAW_NAMES_SQL: &str = concat!(
    "UPDATE main.workspace_file_versions AS fv
 SET definition_inventory_state = 'names_withdrawn'
 WHERE ",
    blob_file_version_key!(),
    " AND fv.definition_inventory_state IS NOT NULL AND fv.definition_inventory_state <> 'names_withdrawn'
 AND COALESCE((SELECT decisions.decision_digest FROM main.csharp_file_version_decisions AS decisions
   WHERE decisions.file_version_id = fv.file_version_id), x'') = ?4"
);

/// Definition name rows a blob cascade deletes and file versions it probes.
/// Count versions before the state and parse-variant filters. For C#,
/// conservatively count all three active-deletion probes: the candidate
/// lookup, the DELETE predicate, and the inventory withdrawal. The selected
/// set trigger walks both revision ranges on an inventory state update.
/// Count from the lower bound because the upper bound can be a filter.
#[doc(hidden)]
pub fn definition_inventory_withdrawal_rows(
    conn: &Connection,
    key: &BlobKey,
    generation: i64,
    blob_id: i64,
    row_budget: usize,
) -> rusqlite::Result<usize> {
    const BASE_ROWS: &str = concat!(
        "SELECT (SELECT count(*) FROM (
                  SELECT 1 FROM workspace_file_definition_name_rows WHERE blob_id = ?4 LIMIT ?5))
              + (CASE ?2 WHEN 'csharp' THEN 3 ELSE 1 END)
                * (SELECT count(*) FROM (SELECT 1 FROM main.workspace_file_versions AS fv WHERE ",
        blob_file_version_key!(),
        " LIMIT ?5))"
    );
    let oid = key.oid.to_string();
    let mut rows: usize = conn.prepare_cached(BASE_ROWS)?.query_row(
        (&oid, &key.lang, generation, blob_id, row_budget + 1),
        |row| row.get(0),
    )?;
    if rows > row_budget {
        return Ok(rows);
    }

    const WITHDRAWN_VERSIONS: &str = concat!(
        "SELECT fv.workspace_id, fv.valid_from FROM main.workspace_file_versions AS fv WHERE ",
        blob_file_version_key!(),
        " AND fv.definition_inventory_state IS NOT NULL
          AND fv.definition_inventory_state <> 'names_withdrawn'
          AND COALESCE((SELECT decisions.decision_digest FROM main.csharp_file_version_decisions AS decisions
                       WHERE decisions.file_version_id = fv.file_version_id), x'') = ?4"
    );
    let mut versions = conn.prepare_cached(WITHDRAWN_VERSIONS)?;
    let mut versions = versions.query((&oid, &key.lang, generation, key.variant))?;
    let mut revisions = conn.prepare_cached(
        "SELECT count(*) FROM (
           SELECT 1 FROM main.workspace_selected_set_completeness
           WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND revision >= ?4
           LIMIT ?5)",
    )?;
    while let Some(version) = versions.next()? {
        let workspace: String = version.get(0)?;
        let valid_from: i64 = version.get(1)?;
        let limit = (row_budget - rows) / 2 + 1;
        let count: usize = revisions.query_row(
            (workspace, &key.lang, generation, valid_from, limit),
            |row| row.get(0),
        )?;
        rows += 2 * count;
        if rows > row_budget {
            break;
        }
    }
    Ok(rows)
}

/// Writer 3: call it in the transaction that deletes a blob row, for each
/// generation the delete removed and with the deleted row's parse variant,
/// before anything republishes the blob. A
/// republication's readiness hook then finds no `blob_pending` or `known`
/// version to promote for this key.
pub fn withdraw_definition_inventory_for_deleted_blob_tx(
    tx: &Transaction<'_>,
    oid: &str,
    lang: &str,
    generation: i64,
    variant: ParseVariant,
) -> rusqlite::Result<()> {
    tx.prepare_cached(DEFINITION_INVENTORY_WITHDRAW_NAMES_SQL)?
        .execute(params![oid, lang, generation, variant])?;
    Ok(())
}

/// Writer 2: re-evaluates the known predicate for every file version that
/// mounts this blob. Call it inside the transaction that changes anything the
/// predicate reads, after the change: the publication of the blob's source
/// facts, the delete of its row (cache GC, stale-generation removal, resolution
/// repair), or a mutation of its completeness. It is needed because a file
/// version's projection and its blob are published by different transactions in
/// either order, and `known` may only be written in a transaction that proves
/// both halves, or one that finds the blob half no longer true.
pub fn reconcile_definition_inventory_for_blob_tx(
    tx: &Transaction<'_>,
    oid: &str,
    lang: &str,
    generation: i64,
) -> rusqlite::Result<()> {
    let key = params![oid, lang, generation];
    tx.prepare_cached(DEFINITION_INVENTORY_DEMOTE_BLOB_SQL)?
        .execute(key)?;
    tx.prepare_cached(DEFINITION_INVENTORY_PROMOTE_BLOB_SQL)?
        .execute(key)?;
    Ok(())
}
