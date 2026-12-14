//! Complete content publication and captured revision ownership.

#[cfg(test)]
use git2::Oid;

use rusqlite::OptionalExtension;
use rusqlite::Transaction;
use rusqlite::TransactionBehavior;
use rusqlite::params;

use brokk_bifrost_core::analyzer::model::DeclarationKind;

use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;

use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId;

use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

use crate::CancellationToken;

use crate::analyzer::resolution::ResolutionLocalKey;

use crate::analyzer::resolution::SharedNameId;

use super::resolution::PreparedResolutionBundle;
use super::resolution::ResolutionManifestCounts;

use super::resolution_selection::SelectedResolutionStale;
use super::resolution_selection::SelectedResolutionUnavailable;

use super::AnalyzerStore;
use super::PreparedParsedBlobRows;
use super::Result;
use super::StoreError;
use super::WorkspaceSnapshotId;

pub use brokk_bifrost_resolution::operation::publication::{
    PublishedResolutionContent, ResolutionCapsuleKey, ResolutionContentInput,
    ResolutionContentPublicationOutcome, ResolutionContentWitness,
    SelectedResolutionOverlayInputsOutcome,
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolutionCapsuleDeclarationPresentation {
    pub(crate) semantic_key: ResolutionLocalKey,
    pub(crate) identifier: String,
    pub(crate) kind: DeclarationKind,
    pub(crate) name_range: Range,
    pub(crate) declaration_range: Range,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum ResolutionCapsuleReferenceOwner {
    Unknown,
    Root,
    HostLocal(ResolutionLocalKey),
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct ResolutionCapsuleReferenceContext {
    #[doc(hidden)]
    pub semantic_key: ResolutionLocalKey,
    #[doc(hidden)]
    pub source_site: ResolutionSiteId,
    #[doc(hidden)]
    pub host_occurrence: SourceOccurrenceId,
    #[doc(hidden)]
    pub module_context: SourceOccurrenceId,
    #[doc(hidden)]
    pub module_declaration: Option<SourceDeclarationId>,
    #[doc(hidden)]
    pub reference_owner: ResolutionCapsuleReferenceOwner,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct PreparedResolutionCapsule {
    input: ResolutionContentInput,
    bundle: PreparedResolutionBundle,
    declarations: Vec<ResolutionCapsuleDeclarationPresentation>,
    references: Vec<ResolutionCapsuleReferenceContext>,
}

/// A same-generation parent repair cascades roots immediately even when foreign
/// keys are deferred. Capture all extant owners of this one blob before DELETE.
pub(super) fn repair_owners_tx(
    tx: &Transaction<'_>,
    key: &super::BlobKey,
    generation: super::GenerationId,
    cancellation: &CancellationToken,
) -> Result<Option<Vec<WorkspaceSnapshotId>>> {
    let mut statement = tx.prepare_cached(
        "SELECT roots.workspace_id, roots.lang, roots.generation, roots.revision
         FROM blobs AS blob
         JOIN workspace_resolution_content_roots AS roots ON roots.blob_id = blob.id
         JOIN workspace_revisions AS revision
           ON revision.workspace_id = roots.workspace_id AND revision.lang = roots.lang
          AND revision.generation = roots.generation AND revision.revision = roots.revision
         LEFT JOIN analysis_epochs AS epoch ON epoch.lang = blob.lang
         WHERE blob.blob_oid = ?1 AND blob.lang = ?2 AND blob.generation = ?3 AND blob.parse_variant = ?4
           AND roots.lang = blob.lang AND roots.generation = blob.generation
           AND revision.retiring <> 2
           AND COALESCE(epoch.generation, 0) = blob.generation",
    )?;
    let rows = statement.query_map(
        params![key.oid.to_string(), key.lang, generation.0, key.variant],
        |row| {
            Ok(WorkspaceSnapshotId {
                workspace_id: super::WorkspaceId(row.get(0)?),
                lang: row.get(1)?,
                generation: super::GenerationId(row.get(2)?),
                revision: row.get(3)?,
            })
        },
    )?;
    let mut owners = Vec::new();
    for row in rows {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        owners.push(row?);
    }
    Ok(Some(owners))
}

pub(super) fn root_content_tx(
    tx: &Transaction<'_>,
    owner: &WorkspaceSnapshotId,
    blob_id: i64,
) -> Result<()> {
    let inserted = tx
        .prepare_cached(
            "INSERT INTO workspace_resolution_content_roots(
           workspace_id, lang, generation, revision, blob_id
         ) VALUES(?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
        )?
        .execute(params![
            owner.workspace_id.as_str(),
            owner.lang,
            owner.generation.0,
            owner.revision,
            blob_id
        ])?;
    if inserted != 0 {
        tx.prepare_cached(
            "UPDATE blobs SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL
             WHERE id = ?1",
        )?
        .execute([blob_id])?;
    }
    Ok(())
}

pub(super) fn validate_owner_conn(
    tx: &rusqlite::Connection,
    owner: &WorkspaceSnapshotId,
    expected_epoch: &str,
) -> Result<Option<ResolutionContentPublicationOutcome>> {
    let generation = super::current_generation_conn(tx, &owner.lang)?;
    if generation != owner.generation {
        return Ok(Some(ResolutionContentPublicationOutcome::Stale(
            SelectedResolutionStale::AnalysisGeneration {
                storage_language: owner.lang.clone(),
            },
        )));
    }
    let epoch: Option<String> = tx
        .query_row(
            "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang = ?1",
            [&owner.lang],
            |row| row.get(0),
        )
        .optional()?;
    if epoch.as_deref() != Some(expected_epoch) {
        return Ok(Some(ResolutionContentPublicationOutcome::Stale(
            SelectedResolutionStale::ProducerEpoch {
                storage_language: owner.lang.clone(),
            },
        )));
    }
    let retiring: Option<i64> = tx
        .query_row(
            "SELECT retiring FROM workspace_revisions
         WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND revision = ?4",
            params![
                owner.workspace_id.as_str(),
                owner.lang,
                owner.generation.0,
                owner.revision
            ],
            |row| row.get(0),
        )
        .optional()?;
    if retiring == Some(2) {
        return Err(super::StoreError::revision_retired(format!(
            "workspace revision {} was retired before content admission",
            owner.revision
        )));
    }
    if retiring.is_none() {
        return Ok(Some(ResolutionContentPublicationOutcome::Stale(
            SelectedResolutionStale::WorkspaceRevision {
                storage_language: owner.lang.clone(),
            },
        )));
    }
    Ok(None)
}

fn publication_receipt_tx(
    tx: &Transaction<'_>,
    owner: &WorkspaceSnapshotId,
    blob_id: i64,
    key: super::BlobKey,
    input: ResolutionContentInput,
    cancellation: &CancellationToken,
) -> Result<Option<PublishedResolutionContent>> {
    let columns = super::resolution::RESOLUTION_MANIFEST_COUNT_COLUMNS.join(", ");
    let sql = format!(
        "SELECT interior_digest, producer_epoch, logical_rows, payload_bytes, {columns}
         FROM resolution_fragment_interiors WHERE blob_id = ?1 AND publication_state = 'complete'"
    );
    let witness = tx.prepare_cached(&sql)?.query_row([blob_id], |row| {
        let mut counts = [0; super::resolution::RESOLUTION_MANIFEST_COUNT_COLUMNS.len()];
        for (index, count) in counts.iter_mut().enumerate() {
            *count = row.get(index + 4)?;
        }
        Ok(ResolutionContentWitness::new(
            owner.clone(),
            blob_id,
            key,
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            ResolutionManifestCounts::from_array(counts),
            input,
        ))
    })?;
    let mut statement = tx.prepare_cached(
        "SELECT identities.identity_digest, identities.id
         FROM resolution_semantic_catalog AS catalog
         JOIN resolution_identities AS identities ON identities.id = catalog.shared_identity
         WHERE catalog.blob_id = ?1 AND catalog.shared_identity IS NOT NULL",
    )?;
    let rows = statement.query_map([blob_id], |row| {
        Ok((row.get(0)?, SharedNameId::interned(row.get(1)?)))
    })?;
    let mut membership = Vec::new();
    for row in rows {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        membership.push(row?);
    }
    super::csharp_compilation::extent::content_available(tx, &owner.lang, blob_id)?;
    Ok(Some(PublishedResolutionContent::new(witness, membership)))
}

pub(in crate::analyzer::store) fn rust_head_needs_summaries_sql() -> String {
    let derivation_identity = super::rust_unit_summaries::rust_unit_summary_derivation_identity();
    let list_digest = super::surface_relations::surface_list_digest("rust");
    let identity =
        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&derivation_identity);
    let list = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&list_digest);
    let integrity = super::rust_crates::derivation::selected_publication_rows_sql!(
        @integrity "rv", "v", "s", "b.unit_key"
    );
    let members =
        super::surface_relations::rust_members_attached_sql("rv.summary_id", "?1", "?2", "?3");
    format!(
        "SELECT
           NOT EXISTS(SELECT 1 FROM main.rust_unit_manifest_binding_receipts
             WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3
               AND derivation_identity=x'{identity}' AND roster='cargo'
               AND discovery_complete=1)
           OR NOT EXISTS(SELECT 1 FROM main.rust_unit_manifest_binding_receipts
             WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3
               AND derivation_identity=x'{identity}' AND roster='detached'
               AND discovery_complete=1)
           OR EXISTS(SELECT 1 FROM main.rust_package_route_active_attempts
             WHERE workspace_id=?1 AND generation=?2 AND revision=?3)
           -- Step C validity, evaluated here on main tables only when the
           -- recorded attempt tuple does not already cover this head.
           OR EXISTS(
             SELECT 1 FROM main.rust_unit_manifest_bindings AS invalid
             WHERE invalid.workspace_id=?1 AND invalid.lang='rust'
               AND invalid.generation=?2
               AND invalid.valid_from<=?3
               AND (invalid.valid_until IS NULL OR ?3<invalid.valid_until)
               AND (invalid.eligible IS NULL OR invalid.eligible NOT IN (0,1)
                 OR (invalid.manifest_file_version_id IS NULL AND invalid.eligible<>1)
                 OR (invalid.manifest_file_version_id IS NOT NULL AND NOT EXISTS(
                   SELECT 1 FROM main.workspace_file_versions AS f
                   WHERE f.file_version_id=invalid.manifest_file_version_id
                     AND f.workspace_id=?1 AND f.lang='rust' AND f.generation=?2
                     AND f.input_kind='configuration' AND f.file_present=1
                     AND f.valid_from<=?3
                     AND (f.valid_until IS NULL OR ?3<f.valid_until)))))
           OR EXISTS(
             SELECT 1 FROM main.rust_unit_manifest_bindings AS duplicate
             WHERE duplicate.workspace_id=?1 AND duplicate.lang='rust'
               AND duplicate.generation=?2
               AND duplicate.valid_from<=?3
               AND (duplicate.valid_until IS NULL OR ?3<duplicate.valid_until)
             GROUP BY duplicate.unit_key HAVING count(*)<>1)
           OR EXISTS(
             SELECT 1 FROM main.rust_unit_manifest_bindings AS b
             WHERE b.workspace_id=?1 AND b.lang='rust' AND b.generation=?2
               AND b.valid_from<=?3 AND (b.valid_until IS NULL OR ?3<b.valid_until)
               AND b.eligible=1
               AND NOT EXISTS(
                 SELECT 1
                 FROM main.rust_resolution_unit_summary_versions AS rv
                 JOIN main.resolution_unit_summary_versions AS v
                   ON v.workspace_id=rv.workspace_id AND v.lang=rv.lang
                  AND v.generation=rv.generation AND v.unit_key=rv.unit_key
                  AND v.profile_digest=rv.profile_digest
                  AND v.valid_from=rv.valid_from AND v.summary_id=rv.summary_id
                 JOIN main.resolution_unit_summaries AS s ON s.summary_id=rv.summary_id
                 JOIN main.rust_resolution_unit_summary_contexts AS ctx
                   ON ctx.summary_id=rv.summary_id
                 WHERE rv.workspace_id=?1 AND rv.lang='rust' AND rv.generation=?2
                   AND rv.unit_key=b.unit_key
                   AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)
                   AND s.publication_state='complete'
                   AND s.derivation_identity=x'{identity}'
                   AND s.producer_epoch=(SELECT producer_epoch
                       FROM main.resolution_producer_epochs WHERE lang='rust')
                   AND {integrity}
                   AND EXISTS(SELECT 1 FROM main.rust_summary_coordinate_families AS seal
                     WHERE seal.summary_id=rv.summary_id AND seal.family='placement_impl'
                       AND seal.list_digest=x'{list}')
                   AND {members}
               )
           )"
    )
}

/// Bind a head attempt to the producer epoch as well as the derivation rules.
#[doc(hidden)]
pub fn rust_summary_attempt_identity(
    derivation_identity: &[u8; 32],
    producer_epoch: &str,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"bifrost:rust-summary-attempt:v1\0");
    hash.update(derivation_identity);
    hash.update(producer_epoch.as_bytes());
    hash.finalize().into()
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn active_rust_producer_epoch(conn: &rusqlite::Connection) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached(
            "SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust'",
        )?
        .query_row([], |row| row.get(0))
        .optional()?)
}

/// Check the epoch, active route attempt, and recorded head attempt before
/// running the summary scan. Returns whether a pass is needed and, when the
/// recorded attempt missed, the sequence and epoch observed for a conditional
/// no-work attempt record.
pub(in crate::analyzer::store) fn rust_head_needs_summaries_read_only(
    conn: &rusqlite::Connection,
    head: &WorkspaceSnapshotId,
) -> Result<(bool, Option<(i64, String)>)> {
    let recorded = conn
        .prepare_cached(
            "SELECT r.head_parsed_seq, r.summary_attempted_revision,
                    r.summary_attempted_derivation_identity, r.summary_attempted_seq,
                    (SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust'),
                    EXISTS(SELECT 1 FROM main.rust_package_route_active_attempts AS active
                           WHERE active.workspace_id=r.workspace_id
                             AND active.generation=r.generation
                             AND active.revision=?3)
             FROM main.rust_crate_reconciliations AS r
             WHERE r.workspace_id=?1 AND r.generation=?2",
        )?
        .query_row(
            params![head.workspace_id.as_str(), head.generation.0, head.revision],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, bool>(5)?,
                ))
            },
        )
        .optional()?;
    if let Some((seq, Some(revision), Some(identity), Some(attempted_seq), Some(epoch), false)) =
        &recorded
        && *revision == head.revision
        && *attempted_seq == *seq
    {
        let expected = rust_summary_attempt_identity(
            &super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
            epoch,
        );
        if identity.as_slice() == expected.as_slice() {
            return Ok((false, None));
        }
    }
    let sql = rust_head_needs_summaries_sql();
    let needs: bool = conn.query_row(
        &sql,
        params![head.workspace_id.as_str(), head.generation.0, head.revision],
        |row| row.get(0),
    )?;
    let observed = recorded.and_then(|(seq, _, _, _, epoch, _)| epoch.map(|epoch| (seq, epoch)));
    Ok((needs, observed))
}

#[cfg(any(test, feature = "test-support"))]
fn rust_head_needs_summaries(
    conn: &rusqlite::Connection,
    head: &WorkspaceSnapshotId,
) -> Result<bool> {
    let (needs, observed) = rust_head_needs_summaries_read_only(conn, head)?;
    if !needs && let Some(observed) = observed {
        record_unneeded_head_summary_attempt(conn, head, observed)?;
    }
    Ok(needs)
}

#[cfg(any(test, feature = "test-support"))]
fn record_unneeded_head_summary_attempt(
    conn: &rusqlite::Connection,
    head: &WorkspaceSnapshotId,
    (seq, epoch): (i64, String),
) -> Result<()> {
    let identity = rust_summary_attempt_identity(
        &super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
        &epoch,
    );
    conn.prepare_cached("UPDATE main.rust_crate_reconciliations
            SET summary_attempted_revision=?3, summary_attempted_derivation_identity=?4,
                summary_attempted_seq=head_parsed_seq
            WHERE workspace_id=?1 AND generation=?2 AND revision=?3
              AND head_parsed_seq=?5 AND EXISTS(SELECT 1 FROM main.resolution_producer_epochs WHERE lang='rust' AND producer_epoch=?6)")?
        .execute(params![head.workspace_id.as_str(), head.generation.0, head.revision, identity.as_slice(), seq, epoch])?;
    Ok(())
}

pub(super) fn publish_selected_parsed_content_conn(
    conn: &mut rusqlite::Connection,
    owner: WorkspaceSnapshotId,
    path: String,
    prepared: PreparedParsedBlobRows,
    cancellation: CancellationToken,
) -> Result<ResolutionContentPublicationOutcome> {
    let Some(resolution) = prepared.resolution.as_ref() else {
        return Err(StoreError::corrupt(
            "selected resolution content requires a prepared resolution bundle",
        ));
    };
    if prepared
        .additional
        .iter()
        .any(|fragment| fragment.resolution.is_none())
    {
        return Err(StoreError::corrupt(
            "selected resolution content requires a prepared resolution bundle for each projection",
        ));
    }
    let epochs = super::writer::rust_resolution_epoch_for_connection(conn);
    let result = super::resolution::with_resolution_progress_handler(conn, &cancellation, |conn| {
        let mut _rust_write = Vec::new();
        if cancellation.is_cancelled() {
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if cancellation.is_cancelled() {
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        }
        if let Some(outcome) = validate_owner_conn(&tx, &owner, resolution.producer_epoch())? {
            return Ok(outcome);
        }
        if prepared.generation != owner.generation || prepared.key.lang != owner.lang {
            return Ok(ResolutionContentPublicationOutcome::Stale(
                SelectedResolutionStale::AnalysisGeneration {
                    storage_language: owner.lang,
                },
            ));
        }
        if !prepared.state.parse_complete {
            return Ok(ResolutionContentPublicationOutcome::Unavailable(
                SelectedResolutionUnavailable::IncompleteParsedBlob {
                    storage_language: owner.lang,
                    persisted_relative_path: path,
                },
            ));
        }
        let write = super::source_publication::publish_selected_source_tx(
            &tx,
            &prepared,
            &cancellation,
            &owner.workspace_id,
            epochs.as_deref(),
            &mut _rust_write,
        );
        if cancellation.is_cancelled() {
            tx.rollback()?;
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        }
        let (blob_id, known_damaged) = write?;
        root_content_tx(&tx, &owner, blob_id)?;
        let receipt = publication_receipt_tx(
            &tx,
            &owner,
            blob_id,
            prepared.key.clone(),
            ResolutionContentInput::Parsed {
                key: prepared.key.clone(),
                semantic_language: prepared.semantic_language,
            },
            &cancellation,
        )?;
        let Some(receipt) = receipt else {
            tx.rollback()?;
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        };
        if cancellation.is_cancelled() {
            tx.rollback()?;
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        }
        if known_damaged {
            super::source_publication::finish_damaged_repair(&tx, &cancellation)?;
        }
        if cancellation.is_cancelled() {
            tx.rollback()?;
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        }
        tx.commit()?;
        if cancellation.is_cancelled() {
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        }
        Ok(ResolutionContentPublicationOutcome::Ready(Box::new(
            receipt,
        )))
    });
    match result {
        // A damaged-source repair reports cancellation between its foreign-key
        // checks as a cancelled store error; callers expect the typed outcome.
        Err(error)
            if (error.is_sqlite_interrupted() || error.is_cancelled())
                && cancellation.is_cancelled() =>
        {
            Ok(ResolutionContentPublicationOutcome::Cancelled)
        }
        result => result,
    }
}

impl AnalyzerStore {
    /// Test support for the bounded head summary-repair check.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn rust_head_needs_summaries_for_test(&self, head: &WorkspaceSnapshotId) -> Result<bool> {
        let head = head.clone();
        self.conn
            .execute(move |conn| rust_head_needs_summaries(conn, &head))
    }

    #[doc(hidden)]
    pub fn publish_selected_parsed_content_rows(
        &self,
        owner: &WorkspaceSnapshotId,
        persisted_relative_path: &str,
        prepared: PreparedParsedBlobRows,
        cancellation: &CancellationToken,
    ) -> Result<ResolutionContentPublicationOutcome> {
        let owner = owner.clone();
        let path = persisted_relative_path.to_owned();
        let cancellation = cancellation.clone();
        self.conn.execute(move |conn| {
            publish_selected_parsed_content_conn(conn, owner, path, prepared, cancellation)
        })
    }

    #[doc(hidden)]
    pub fn admit_cached_selected_content(
        &self,
        owner: &WorkspaceSnapshotId,
        persisted_relative_path: &str,
        key: &super::BlobKey,
        expected_input: &ResolutionContentInput,
        cancellation: &CancellationToken,
    ) -> Result<ResolutionContentPublicationOutcome> {
        let epoch = match expected_input {
            ResolutionContentInput::Parsed {
                semantic_language, ..
            } => super::resolution::resolution_bundle_epoch(*semantic_language),
            ResolutionContentInput::Capsule { key, .. } => key.producer_epoch(),
        };
        self.admit_cached_selected_content_for_epoch(
            owner,
            persisted_relative_path,
            key,
            expected_input,
            epoch,
            cancellation,
        )
    }

    #[doc(hidden)]
    pub fn admit_cached_selected_content_for_epoch(
        &self,
        owner: &WorkspaceSnapshotId,
        persisted_relative_path: &str,
        key: &super::BlobKey,
        expected_input: &ResolutionContentInput,
        expected_epoch: &str,
        cancellation: &CancellationToken,
    ) -> Result<ResolutionContentPublicationOutcome> {
        assert_eq!(
            key.lang, owner.lang,
            "cached parse key must match its owner storage language"
        );
        let owner = owner.clone();
        let key = key.clone();
        let content_oid = key.oid;
        let path = persisted_relative_path.to_owned();
        let input = expected_input.clone();
        let expected_epoch = expected_epoch.to_owned();
        let cancellation = cancellation.clone();
        self.conn.execute(move |conn| {
            let result = super::resolution::with_resolution_progress_handler(conn, &cancellation, |conn| {
            if cancellation.is_cancelled() { return Ok(ResolutionContentPublicationOutcome::Cancelled); }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if cancellation.is_cancelled() { return Ok(ResolutionContentPublicationOutcome::Cancelled); }
            let expected_epoch = match &input {
                ResolutionContentInput::Parsed { key: expected, .. } => {
                    assert_eq!(expected, &key, "cached parsed input has its parse identity");
                    expected_epoch.as_str()
                }
                ResolutionContentInput::Capsule { key, .. } => {
                    assert_eq!(key.content_oid()?, content_oid, "cached capsule has its derivation OID");
                    key.producer_epoch()
                }
            };
            if let Some(outcome) = validate_owner_conn(&tx, &owner, expected_epoch)? { return Ok(outcome); }
            let blob: Option<(i64, i64)> = tx.query_row(
                "SELECT id, generation FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = ?3",
                params![content_oid.to_string(), owner.lang, key.variant], |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()?;
            let Some((blob_id, generation)) = blob else {
                return Ok(ResolutionContentPublicationOutcome::Unavailable(
                    SelectedResolutionUnavailable::MissingBlob { storage_language: owner.lang,
                        persisted_relative_path: path }
                ));
            };
            if generation != owner.generation.0 {
                return Ok(ResolutionContentPublicationOutcome::Stale(
                    SelectedResolutionStale::AnalysisGeneration { storage_language: owner.lang }
                ));
            }
            let manifest: Option<(String, String, String)> = tx.query_row(
                "SELECT producer_epoch, publication_state, semantic_language FROM resolution_fragment_interiors
                 WHERE blob_id = ?1 AND lang = ?2", params![blob_id, owner.lang],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            ).optional()?;
            let Some((epoch, state, semantic_language)) = manifest else {
                return Ok(ResolutionContentPublicationOutcome::Unavailable(
                    SelectedResolutionUnavailable::MissingInterior { storage_language: owner.lang,
                        persisted_relative_path: path }
                ));
            };
            if epoch != expected_epoch {
                return Ok(ResolutionContentPublicationOutcome::Stale(
                    SelectedResolutionStale::ProducerEpoch { storage_language: owner.lang }
                ));
            }
            if state != "complete" {
                return Ok(ResolutionContentPublicationOutcome::Unavailable(
                    SelectedResolutionUnavailable::IncompleteInterior { storage_language: owner.lang,
                        persisted_relative_path: path }
                ));
            }
            match &input {
                ResolutionContentInput::Parsed { semantic_language: expected_language, .. } => {
                    if semantic_language != expected_language.config_label() {
                        return Ok(ResolutionContentPublicationOutcome::Unavailable(
                            SelectedResolutionUnavailable::InteriorOwnershipMismatch {
                                storage_language: owner.lang, persisted_relative_path: path }
                        ));
                    }
                    let ready: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM blob_meta AS meta
                         JOIN source_fact_readiness AS source ON source.blob_id = meta.blob_id
                         WHERE meta.blob_id = ?1 AND meta.is_complete = 1 AND source.available = 1)",
                        [blob_id], |row| row.get(0),
                    )?;
                    if !ready {
                        return Ok(ResolutionContentPublicationOutcome::Unavailable(
                            SelectedResolutionUnavailable::IncompleteParsedBlob { storage_language: owner.lang,
                                persisted_relative_path: path }
                        ));
                    }
                }
                ResolutionContentInput::Capsule { key, checkpoint_digest, host_module_scope } => {
                    let matches: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM resolution_capsule_inputs
                         WHERE blob_id = ?1 AND host_content_oid = ?2 AND invocation = ?3
                           AND definition_content_oid = ?4 AND selected_declaration = ?5
                           AND matched_arm_index = ?6 AND producer_epoch = ?7
                           AND derivation_digest = ?8 AND checkpoint_digest = ?9 AND host_module_scope = ?10)",
                        params![blob_id, key.host_content_oid().to_string(), key.invocation.get(),
                            key.definition_content_oid.to_string(), key.selected_declaration.get(),
                            super::usize_to_i64(key.matched_arm_index)?, key.producer_epoch(),
                            key.digest().as_slice(), checkpoint_digest.as_slice(), host_module_scope.get()],
                        |row| row.get(0),
                    )?;
                    if !matches {
                        return Ok(ResolutionContentPublicationOutcome::Unavailable(
                            SelectedResolutionUnavailable::InteriorOwnershipMismatch { storage_language: owner.lang,
                                persisted_relative_path: path }
                        ));
                    }
                }
            }
            root_content_tx(&tx, &owner, blob_id)?;
            let receipt = publication_receipt_tx(&tx, &owner, blob_id, key, input, &cancellation)?;
            let Some(receipt) = receipt else {
                tx.rollback()?;
                return Ok(ResolutionContentPublicationOutcome::Cancelled);
            };
            if cancellation.is_cancelled() {
                tx.rollback()?;
                return Ok(ResolutionContentPublicationOutcome::Cancelled);
            }
            tx.commit()?;
            if cancellation.is_cancelled() { return Ok(ResolutionContentPublicationOutcome::Cancelled); }
            Ok(ResolutionContentPublicationOutcome::Ready(Box::new(receipt)))
            });
            match result {
                Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() =>
                    Ok(ResolutionContentPublicationOutcome::Cancelled),
                result => result,
            }
        })
    }
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn prepare_resolution_capsule(
    key: ResolutionCapsuleKey,
    checkpoint: crate::analyzer::resolution::ResolutionNodeIdentity,
    host_module_scope: ResolutionScopeId,
    dense: &crate::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog,
    lowering: &brokk_bifrost_rust::macro_matcher::SelectedMacroInputLowering,
    host_input_start_line: usize,
    references: Vec<ResolutionCapsuleReferenceContext>,
    cancellation: &CancellationToken,
) -> Result<Option<PreparedResolutionCapsule>> {
    use crate::analyzer::resolution::LoweredSemanticRole;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let mut bundle = match super::resolution_prepare::prepare_resolution_bundle_with_unit_keys(
        dense,
        None,
        cancellation,
    ) {
        super::resolution_prepare::ResolutionInteriorPreparation::Prepared(bundle) => *bundle,
        super::resolution_prepare::ResolutionInteriorPreparation::Cancelled => return Ok(None),
        super::resolution_prepare::ResolutionInteriorPreparation::Rejected(error) => {
            return Err(error);
        }
    };
    assert_eq!(key.producer_epoch(), bundle.producer_epoch());
    assert_eq!(bundle.semantic_language(), super::Language::Rust);
    assert!(host_input_start_line >= 1);
    // These maps belong to this one dense capsule preparation and die here.
    // They avoid repeated linear scans through its semantic catalog.
    let mut definition_keys = crate::hash::HashMap::default();
    let mut reference_keys = crate::hash::HashMap::default();
    for site in dense.lexical().semantics() {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let key = ResolutionLocalKey::new(i64::from(
            site.semantic()
                .local_key()
                .expect("dense capsule site has a producer-local semantic"),
        ));
        let previous = match site.role() {
            LoweredSemanticRole::Definition => definition_keys.insert(site.site(), key),
            LoweredSemanticRole::Reference if site.published_site_metadata().is_some() => {
                reference_keys.insert(site.site(), key)
            }
            LoweredSemanticRole::Reference => {
                assert_eq!(
                    site.site_metadata()
                        .map(|metadata| metadata.site_kind()),
                    Some(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::SyntheticReference
                    ),
                    "only synthetic capsule references lack published source metadata"
                );
                None
            }
        };
        assert!(
            previous.is_none(),
            "one dense semantic owns each source site and role"
        );
    }
    let absolute_range = |mut range: Range| {
        range.start_line += host_input_start_line - 1;
        range.end_line += host_input_start_line - 1;
        assert_range(range);
        range
    };
    let mut declarations = Vec::new();
    for &(site, declaration) in &lowering.declarations {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(lexical) = lowering.sources.lexical_declaration(declaration) else {
            // Module-owned declarations and other native definitions need not
            // carry an out-of-graph lexical presentation.
            continue;
        };
        let semantic_key = *definition_keys
            .get(&site)
            .expect("a bridged lexical declaration belongs to a dense definition");
        let source = lowering.sources.declaration(declaration);
        declarations.push(ResolutionCapsuleDeclarationPresentation {
            semantic_key,
            identifier: lexical.identifier.clone(),
            kind: lexical.kind,
            name_range: absolute_range(
                lowering
                    .sources
                    .occurrence(
                        source
                            .name
                            .expect("a lexical source declaration has a name"),
                    )
                    .range,
            ),
            declaration_range: absolute_range(lowering.sources.occurrence(source.occurrence).range),
        });
    }
    for reference in &references {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        assert_eq!(
            reference_keys.remove(&reference.source_site),
            Some(reference.semantic_key),
            "capsule reference context preserves its exact source site and dense semantic"
        );
    }
    assert!(
        reference_keys.is_empty(),
        "capsule reference contexts omit published dense references: {reference_keys:?}"
    );
    let input = ResolutionContentInput::Capsule {
        key,
        checkpoint_digest: checkpoint.digest(),
        host_module_scope,
    };
    let Some(digest) = complete_capsule_digest(
        bundle.interior_digest(),
        &input,
        &declarations,
        &references,
        cancellation,
    ) else {
        return Ok(None);
    };
    let ResolutionContentInput::Capsule { key, .. } = &input else {
        unreachable!()
    };
    let presentation_payload_bytes = 80usize
        .saturating_add(64)
        .saturating_add(key.producer_epoch().len())
        .saturating_add(
            declarations
                .iter()
                .map(|row| row.identifier.len() + row.kind.label().len())
                .sum::<usize>(),
        );
    bundle.set_capsule_manifest(
        digest,
        declarations.len(),
        references.len(),
        presentation_payload_bytes,
    );
    Ok(Some(PreparedResolutionCapsule {
        input,
        bundle,
        declarations,
        references,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum CapsuleArtifactVerification {
    Verified,
    Cancelled,
    Mismatch,
}

/// Authenticate the producer's immutable dense artifact before any operation
/// assignment retargets it. Presentation is read from this witness's exact blob;
/// the same canonical digest covers it and every prepared body family.
#[doc(hidden)]
pub fn verify_capsule_artifact(
    conn: &rusqlite::Connection,
    witness: &ResolutionContentWitness,
    dense: &crate::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog,
    cancellation: &CancellationToken,
) -> Result<CapsuleArtifactVerification> {
    use CapsuleArtifactVerification::{Cancelled, Mismatch, Verified};
    let verify = || -> Result<CapsuleArtifactVerification> {
        if cancellation.is_cancelled() {
            return Ok(Cancelled);
        }
        let ResolutionContentInput::Capsule { key, .. } = witness.input() else {
            return Ok(Mismatch);
        };
        let bundle = match super::resolution_prepare::prepare_resolution_bundle_with_unit_keys(
            dense,
            None,
            cancellation,
        ) {
            super::resolution_prepare::ResolutionInteriorPreparation::Prepared(bundle) => bundle,
            super::resolution_prepare::ResolutionInteriorPreparation::Cancelled => {
                return Ok(Cancelled);
            }
            super::resolution_prepare::ResolutionInteriorPreparation::Rejected(error) => {
                return Err(error);
            }
        };
        if bundle.producer_epoch() != key.producer_epoch()
            || bundle.semantic_language() != super::Language::Rust
        {
            return Ok(Mismatch);
        }
        let mut declarations = Vec::new();
        let mut statement = conn.prepare_cached(
            "SELECT semantic_key,identifier,kind,name_start_byte,name_end_byte,name_start_line,name_end_line,
             declaration_start_byte,declaration_end_byte,declaration_start_line,declaration_end_line
             FROM resolution_capsule_declarations WHERE blob_id=?1 ORDER BY semantic_key",
        )?;
        let mut rows = statement.query([witness.blob_id()])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Ok(Cancelled);
            }
            let kind: String = row.get(2)?;
            let kind = DeclarationKind::from_label(&kind).ok_or_else(|| {
                super::StoreError::new(format!("invalid capsule declaration kind {kind:?}"))
            })?;
            let range = |offset| -> rusqlite::Result<Range> {
                Ok(Range {
                    start_byte: row.get(offset)?,
                    end_byte: row.get(offset + 1)?,
                    start_line: row.get(offset + 2)?,
                    end_line: row.get(offset + 3)?,
                })
            };
            declarations.push(ResolutionCapsuleDeclarationPresentation {
                semantic_key: ResolutionLocalKey::new(row.get(0)?),
                identifier: row.get(1)?,
                kind,
                name_range: range(3)?,
                declaration_range: range(7)?,
            });
        }
        drop(rows);
        drop(statement);
        let mut references = Vec::new();
        let mut statement = conn.prepare_cached(
            "SELECT semantic_key,source_site,host_occurrence,module_context,module_declaration,reference_owner_kind,host_owner_key
             FROM resolution_capsule_reference_contexts WHERE blob_id=?1 ORDER BY semantic_key",
        )?;
        let mut rows = statement.query([witness.blob_id()])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Ok(Cancelled);
            }
            let owner = match (row.get::<_, i64>(5)?, row.get::<_, Option<i64>>(6)?) {
                (0, None) => ResolutionCapsuleReferenceOwner::Unknown,
                (1, None) => ResolutionCapsuleReferenceOwner::Root,
                (2, Some(key)) => {
                    ResolutionCapsuleReferenceOwner::HostLocal(ResolutionLocalKey::new(key))
                }
                fields => {
                    return Err(super::StoreError::new(format!(
                        "invalid capsule reference owner {fields:?}"
                    )));
                }
            };
            references.push(ResolutionCapsuleReferenceContext {
                semantic_key: ResolutionLocalKey::new(row.get(0)?),
                source_site: ResolutionSiteId::new(row.get(1)?),
                host_occurrence: SourceOccurrenceId::new(row.get(2)?),
                module_context: SourceOccurrenceId::new(row.get(3)?),
                module_declaration: row.get::<_, Option<u32>>(4)?.map(SourceDeclarationId::new),
                reference_owner: owner,
            });
        }
        let Some(digest) = complete_capsule_digest(
            bundle.interior_digest(),
            witness.input(),
            &declarations,
            &references,
            cancellation,
        ) else {
            return Ok(Cancelled);
        };
        Ok(if digest == witness.manifest_digest {
            Verified
        } else {
            Mismatch
        })
    };
    match verify() {
        Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => Ok(Cancelled),
        result => result,
    }
}

fn complete_capsule_digest(
    resolution_digest: [u8; 32],
    input: &ResolutionContentInput,
    declarations: &[ResolutionCapsuleDeclarationPresentation],
    references: &[ResolutionCapsuleReferenceContext],
    cancellation: &CancellationToken,
) -> Option<[u8; 32]> {
    if cancellation.is_cancelled() {
        return None;
    }
    let declarations = super::resolution::cancellable_sort_by(
        declarations.iter().collect::<Vec<_>>(),
        |left, right| left.semantic_key.cmp(&right.semantic_key),
        cancellation,
    )?;
    let references = super::resolution::cancellable_sort_by(
        references.iter().collect::<Vec<_>>(),
        |left, right| left.semantic_key.cmp(&right.semantic_key),
        cancellation,
    )?;
    for keys in [
        declarations
            .iter()
            .map(|row| row.semantic_key)
            .collect::<Vec<_>>(),
        references
            .iter()
            .map(|row| row.semantic_key)
            .collect::<Vec<_>>(),
    ] {
        for rows in keys.windows(2) {
            if cancellation.is_cancelled() {
                return None;
            }
            assert_ne!(
                rows[0], rows[1],
                "one presentation per semantic-key primary key"
            );
        }
    }
    let mut hash = CanonicalHasher::new(b"bifrost-complete-resolution-capsule:v1");
    hash.field("resolution", &resolution_digest);
    let ResolutionContentInput::Capsule {
        key,
        checkpoint_digest,
        host_module_scope,
    } = &input
    else {
        unreachable!("capsule preparation constructs capsule input")
    };
    hash.field("derivation", &key.digest());
    hash.field("checkpoint", checkpoint_digest);
    hash.field("host_module_scope", &host_module_scope.get().to_be_bytes());
    hash.field(
        "declaration_count",
        &(declarations.len() as u64).to_be_bytes(),
    );
    for declaration in &declarations {
        if cancellation.is_cancelled() {
            return None;
        }
        hash.field(
            "semantic_key",
            &declaration.semantic_key.get().to_be_bytes(),
        );
        hash.field("identifier", declaration.identifier.as_bytes());
        hash.field("kind", declaration.kind.label().as_bytes());
        hash_range(&mut hash, "name", declaration.name_range);
        hash_range(&mut hash, "declaration", declaration.declaration_range);
    }
    hash.field("reference_count", &(references.len() as u64).to_be_bytes());
    for reference in &references {
        if cancellation.is_cancelled() {
            return None;
        }
        hash.field("semantic_key", &reference.semantic_key.get().to_be_bytes());
        hash.field("source_site", &reference.source_site.get().to_be_bytes());
        hash.field(
            "host_occurrence",
            &reference.host_occurrence.get().to_be_bytes(),
        );
        hash.field(
            "module_context",
            &reference.module_context.get().to_be_bytes(),
        );
        match reference.module_declaration {
            Some(declaration) => hash.field("module_declaration", &declaration.get().to_be_bytes()),
            None => hash.field("module_declaration", b"none"),
        }
        let (kind, owner) = reference_owner_columns(reference.reference_owner);
        hash.field("reference_owner_kind", &kind.to_be_bytes());
        match owner {
            Some(key) => hash.field("host_owner_key", &key.to_be_bytes()),
            None => hash.field("host_owner_key", b"none"),
        }
    }
    if cancellation.is_cancelled() {
        None
    } else {
        Some(hash.finish())
    }
}

fn assert_range(range: Range) {
    assert!(range.end_byte >= range.start_byte);
    assert!(range.start_line >= 1 && range.end_line >= range.start_line);
}

fn hash_range(hash: &mut CanonicalHasher, name: &str, range: Range) {
    hash.field("range", name.as_bytes());
    hash.field("start_byte", &(range.start_byte as u64).to_be_bytes());
    hash.field("end_byte", &(range.end_byte as u64).to_be_bytes());
    hash.field("start_line", &(range.start_line as u64).to_be_bytes());
    hash.field("end_line", &(range.end_line as u64).to_be_bytes());
}

fn reference_owner_columns(owner: ResolutionCapsuleReferenceOwner) -> (i64, Option<i64>) {
    match owner {
        ResolutionCapsuleReferenceOwner::Unknown => (0, None),
        ResolutionCapsuleReferenceOwner::Root => (1, None),
        ResolutionCapsuleReferenceOwner::HostLocal(key) => (2, Some(key.get())),
    }
}

fn insert_capsule_presentation_tx(
    tx: &Transaction<'_>,
    blob_id: i64,
    prepared: &PreparedResolutionCapsule,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let ResolutionContentInput::Capsule {
        key,
        checkpoint_digest,
        host_module_scope,
    } = &prepared.input
    else {
        unreachable!("only the capsule preparer constructs a prepared capsule")
    };
    tx.prepare_cached(
        "INSERT INTO resolution_capsule_inputs(blob_id, host_content_oid, invocation,
           definition_content_oid, selected_declaration, matched_arm_index, producer_epoch,
           derivation_digest, checkpoint_digest, host_module_scope)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
    )?
    .execute(params![
        blob_id,
        key.host_content_oid().to_string(),
        key.invocation.get(),
        key.definition_content_oid.to_string(),
        key.selected_declaration.get(),
        super::usize_to_i64(key.matched_arm_index)?,
        key.producer_epoch(),
        key.digest().as_slice(),
        checkpoint_digest.as_slice(),
        host_module_scope.get()
    ])?;
    let mut declarations = tx.prepare_cached(
        "INSERT INTO resolution_capsule_declarations(blob_id, semantic_key, identifier, kind,
           name_start_byte,name_end_byte,name_start_line,name_end_line,
           declaration_start_byte,declaration_end_byte,declaration_start_line,declaration_end_line)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
    )?;
    for row in &prepared.declarations {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        declarations.execute(params![
            blob_id,
            row.semantic_key.get(),
            row.identifier,
            row.kind.label(),
            super::usize_to_i64(row.name_range.start_byte)?,
            super::usize_to_i64(row.name_range.end_byte)?,
            super::usize_to_i64(row.name_range.start_line)?,
            super::usize_to_i64(row.name_range.end_line)?,
            super::usize_to_i64(row.declaration_range.start_byte)?,
            super::usize_to_i64(row.declaration_range.end_byte)?,
            super::usize_to_i64(row.declaration_range.start_line)?,
            super::usize_to_i64(row.declaration_range.end_line)?
        ])?;
    }
    let mut references = tx.prepare_cached(
        "INSERT INTO resolution_capsule_reference_contexts(blob_id, semantic_key, source_site,
           host_occurrence, module_context, module_declaration, reference_owner_kind, host_owner_key)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)"
    )?;
    for row in &prepared.references {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let (kind, owner) = reference_owner_columns(row.reference_owner);
        references.execute(params![
            blob_id,
            row.semantic_key.get(),
            row.source_site.get(),
            row.host_occurrence.get(),
            row.module_context.get(),
            row.module_declaration.map(|id| id.get()),
            kind,
            owner
        ])?;
    }
    Ok(true)
}

impl AnalyzerStore {
    #[doc(hidden)]
    pub fn publish_selected_resolution_capsule(
        &self,
        owner: &WorkspaceSnapshotId,
        persisted_relative_path: &str,
        prepared: PreparedResolutionCapsule,
        cancellation: &CancellationToken,
    ) -> Result<ResolutionContentPublicationOutcome> {
        let owner = owner.clone();
        let path = persisted_relative_path.to_owned();
        let cancellation = cancellation.clone();
        self.conn.execute(move |conn| {
            let result =
                super::resolution::with_resolution_progress_handler(conn, &cancellation, |conn| {
                    publish_resolution_capsule_on(conn, owner, path, prepared, &cancellation)
                });
            interrupted_capsule_publication(result, &cancellation)
        })
    }
}

// Capsules and their host catalogs currently come only from the Rust producer.
// Their synthetic content keys and Rust host keys use the empty parse variant.
/// Publish one capsule on `conn`, in its own immediate transaction. The
/// store's writer runs this, and so does a selected operation on the
/// in-memory fallback, whose reader is that writer connection (#6018).
pub(super) fn publish_resolution_capsule_on(
    conn: &rusqlite::Connection,
    owner: WorkspaceSnapshotId,
    path: String,
    prepared: PreparedResolutionCapsule,
    cancellation: &CancellationToken,
) -> Result<ResolutionContentPublicationOutcome> {
    if cancellation.is_cancelled() {
        return Ok(ResolutionContentPublicationOutcome::Cancelled);
    }
    // Retain the guard until after the transaction commits or rolls back.
    let rust_epoch = (owner.lang == "rust")
        .then(|| super::writer::rust_resolution_epoch_for_connection(conn))
        .flatten();
    let mut _rust_write = None;
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    if let Some(outcome) = validate_owner_conn(&tx, &owner, prepared.bundle.producer_epoch())? {
        return Ok(outcome);
    }
    let ResolutionContentInput::Capsule {
        key,
        checkpoint_digest,
        host_module_scope,
    } = &prepared.input
    else {
        unreachable!("a prepared capsule carries its derivation input")
    };
    let oid = key.content_oid()?;
    let oid_text = oid.to_string();
    let existing: Option<(i64, [u8; 32], bool)> = tx
        .query_row(
            "SELECT blob.id, manifest.interior_digest,
                   input.host_content_oid = ?5 AND input.invocation = ?6
                   AND input.definition_content_oid = ?7 AND input.selected_declaration = ?8
                   AND input.matched_arm_index = ?9 AND input.producer_epoch = ?4
                   AND input.derivation_digest = ?10 AND input.checkpoint_digest = ?11
                   AND input.host_module_scope = ?12
                 FROM blobs AS blob
                 JOIN resolution_fragment_interiors AS manifest ON manifest.blob_id = blob.id
                 JOIN resolution_capsule_inputs AS input ON input.blob_id = blob.id
                 WHERE blob.blob_oid = ?1 AND blob.lang = ?2 AND blob.parse_variant = x'' AND blob.generation = ?3
                   AND manifest.publication_state = 'complete' AND manifest.producer_epoch = ?4",
            params![
                oid_text,
                owner.lang,
                owner.generation.0,
                prepared.bundle.producer_epoch(),
                key.host_content_oid().to_string(),
                key.invocation.get(),
                key.definition_content_oid.to_string(),
                key.selected_declaration.get(),
                super::usize_to_i64(key.matched_arm_index)?,
                key.digest().as_slice(),
                checkpoint_digest.as_slice(),
                host_module_scope.get()
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((blob_id, actual_digest, input_matches)) = existing {
        if actual_digest != prepared.bundle.interior_digest() || !input_matches {
            return Ok(ResolutionContentPublicationOutcome::Unavailable(
                SelectedResolutionUnavailable::InteriorOwnershipMismatch {
                    storage_language: owner.lang,
                    persisted_relative_path: path,
                },
            ));
        }
        root_content_tx(&tx, &owner, blob_id)?;
        let Some(receipt) = publication_receipt_tx(
            &tx,
            &owner,
            blob_id,
            super::BlobKey::unvaried(oid, &owner.lang),
            prepared.input,
            cancellation,
        )?
        else {
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        };
        if cancellation.is_cancelled() {
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        }
        tx.commit()?;
        if cancellation.is_cancelled() {
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        }
        return Ok(ResolutionContentPublicationOutcome::Ready(Box::new(
            receipt,
        )));
    }
    // Host-local ownership is source authority. Prove it against the
    // host catalog identified by the key, never a selected runtime ID.
    for row in &prepared.references {
        if cancellation.is_cancelled() {
            return Ok(ResolutionContentPublicationOutcome::Cancelled);
        }
        if let ResolutionCapsuleReferenceOwner::HostLocal(local) = row.reference_owner {
            let valid: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM blobs AS host
                         JOIN resolution_semantic_catalog AS catalog ON catalog.blob_id = host.id
                         JOIN resolution_semantic_sites AS site ON site.blob_id = host.id
                           AND site.semantic_key = catalog.local_key AND site.semantic_role = 'definition'
                         WHERE host.blob_oid = ?1 AND host.lang = ?2 AND host.generation = ?3 AND host.parse_variant = x''
                           AND catalog.local_key = ?4 AND catalog.identity_digest IS NOT NULL)",
                        params![key.host_content_oid().to_string(), owner.lang, owner.generation.0, local.get()],
                        |row| row.get(0),
                    )?;
            if !valid {
                return Ok(ResolutionContentPublicationOutcome::Unavailable(
                    SelectedResolutionUnavailable::InteriorOwnershipMismatch {
                        storage_language: owner.lang,
                        persisted_relative_path: path,
                    },
                ));
            }
        }
    }
    if owner.lang == "rust" {
        let affects_rust: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM blobs WHERE blob_oid = ?1 AND lang = 'rust')
                 OR EXISTS(SELECT 1 FROM workspace_file_versions WHERE blob_oid = ?1 AND lang = 'rust')",
            [&oid_text],
            |row| row.get(0),
        )?;
        if affects_rust {
            _rust_write = rust_epoch.as_ref().map(|epoch| epoch.enter());
        }
    }
    let blob_key = super::BlobKey::unvaried(oid, &owner.lang);
    let Some(previous_owners) = repair_owners_tx(&tx, &blob_key, owner.generation, cancellation)?
    else {
        return Ok(ResolutionContentPublicationOutcome::Cancelled);
    };
    let replacement_id = super::prepare_stale_blob_replacement(&tx, &blob_key, owner.generation)?;
    if owner.lang == "rust" {
        super::source_publication::invalidate_rust_head_attempts(
            &tx,
            std::slice::from_ref(&oid_text),
        )?;
        super::unit_summaries::withdraw_versions_of_replaced_blob(
            &tx,
            &oid_text,
            &owner.lang,
            super::ParseVariant::Empty,
        )?;
    }
    super::csharp_compilation::extent::before_blob_delete(&tx, &blob_key)?;
    {
        let _cascade = super::sealed_families::CascadeDelete::new(&tx);
        let removed = tx
            .prepare_cached(
                "DELETE FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = ?3
                 RETURNING generation",
            )?
            .query_map(
                params![oid_text, owner.lang, super::ParseVariant::Empty],
                |row| row.get::<_, i64>(0),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        // The delete cascaded away the name rows of every file version that
        // mounts the old row; the repair does not restore them.
        for removed_generation in removed {
            brokk_bifrost_core::definition_inventory::withdraw_definition_inventory_for_deleted_blob_tx(
                &tx,
                &oid_text,
                &owner.lang,
                removed_generation,
                super::ParseVariant::Empty,
            )?;
        }
    }
    tx.execute(
        "INSERT INTO blobs(blob_oid,lang,generation,id) VALUES(?1,?2,?3,?4)",
        params![oid_text, owner.lang, owner.generation.0, replacement_id],
    )?;
    let blob_id = tx.last_insert_rowid();
    if !insert_capsule_presentation_tx(&tx, blob_id, &prepared, cancellation)?
        || !super::resolution::insert_prepared_bundle_tx(
            &tx,
            blob_id,
            &owner.lang,
            &prepared.bundle,
            &mut Default::default(),
            cancellation,
        )?
    {
        tx.rollback()?;
        return Ok(ResolutionContentPublicationOutcome::Cancelled);
    }
    for previous in &previous_owners {
        root_content_tx(&tx, previous, blob_id)?;
    }
    root_content_tx(&tx, &owner, blob_id)?;
    // The repair replaced the blob row: file versions that mounted the old row
    // are names_withdrawn above. A projection published ahead of its blob is
    // blob_pending and is promoted here once the new row is proven ready.
    brokk_bifrost_core::definition_inventory::reconcile_definition_inventory_for_blob_tx(
        &tx,
        &oid_text,
        &owner.lang,
        owner.generation.0,
    )?;
    let receipt = publication_receipt_tx(
        &tx,
        &owner,
        blob_id,
        super::BlobKey::unvaried(oid, &owner.lang),
        prepared.input,
        cancellation,
    )?;
    let Some(receipt) = receipt else {
        tx.rollback()?;
        return Ok(ResolutionContentPublicationOutcome::Cancelled);
    };
    if cancellation.is_cancelled() {
        tx.rollback()?;
        return Ok(ResolutionContentPublicationOutcome::Cancelled);
    }
    tx.commit()?;
    if cancellation.is_cancelled() {
        return Ok(ResolutionContentPublicationOutcome::Cancelled);
    }
    Ok(ResolutionContentPublicationOutcome::Ready(Box::new(
        receipt,
    )))
}

/// A capsule publication that its own cancellation interrupted is
/// cancelled, not failed.
pub(super) fn interrupted_capsule_publication(
    result: Result<ResolutionContentPublicationOutcome>,
    cancellation: &CancellationToken,
) -> Result<ResolutionContentPublicationOutcome> {
    match result {
        Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
            Ok(ResolutionContentPublicationOutcome::Cancelled)
        }
        result => result,
    }
}

#[cfg(test)]
mod capsule_authentication_tests {
    use super::*;

    #[test]
    fn complete_capsule_digest_is_presentation_order_independent_and_rejects_duplicate_keys() {
        let input = ResolutionContentInput::Capsule {
            key: ResolutionCapsuleKey::new(
                Oid::zero(),
                SourceOccurrenceId::new(0),
                Oid::zero(),
                SourceDeclarationId::new(0),
                0,
                "test".to_owned(),
            ),
            checkpoint_digest: [2; 32],
            host_module_scope: ResolutionScopeId::new(0),
        };
        let range = Range {
            start_byte: 3,
            end_byte: 4,
            start_line: 2,
            end_line: 2,
        };
        let mut declarations = (0..3)
            .map(|key| ResolutionCapsuleDeclarationPresentation {
                semantic_key: ResolutionLocalKey::new(key),
                identifier: format!("local{key}"),
                kind: DeclarationKind::LocalVariable,
                name_range: range,
                declaration_range: range,
            })
            .collect::<Vec<_>>();
        let mut references = (3..6)
            .map(|key| ResolutionCapsuleReferenceContext {
                semantic_key: ResolutionLocalKey::new(i64::from(key)),
                source_site: ResolutionSiteId::new(key),
                host_occurrence: SourceOccurrenceId::new(key + 1),
                module_context: SourceOccurrenceId::new(0),
                module_declaration: None,
                reference_owner: ResolutionCapsuleReferenceOwner::Root,
            })
            .collect::<Vec<_>>();
        let token = CancellationToken::default();
        let original =
            complete_capsule_digest([1; 32], &input, &declarations, &references, &token).unwrap();
        declarations.reverse();
        references.rotate_left(1);
        assert_eq!(
            Some(original),
            complete_capsule_digest([1; 32], &input, &declarations, &references, &token)
        );
        declarations[0].declaration_range.end_byte += 1;
        assert_ne!(
            Some(original),
            complete_capsule_digest([1; 32], &input, &declarations, &references, &token)
        );
        let unique_references = references.clone();
        references.push(references[0].clone());
        assert!(
            std::panic::catch_unwind(|| complete_capsule_digest(
                [1; 32],
                &input,
                &declarations,
                &references,
                &CancellationToken::new()
            ))
            .is_err()
        );
        declarations.push(declarations[0].clone());
        assert!(
            std::panic::catch_unwind(|| complete_capsule_digest(
                [1; 32],
                &input,
                &declarations,
                &unique_references,
                &CancellationToken::new()
            ))
            .is_err()
        );
    }
}

#[cfg(test)]
mod head_summary_plan_tests {
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

    #[test]
    fn head_summary_repair_check_plans_without_automatic_indexes() {
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let query =
            super::super::planner_statistics::pinned_plans::pinned("rust_head_summary_repair");
        let replacement = super::super::planner_statistics::pinned_plans::pinned(
            "rust_replaced_blob_head_attempts",
        );
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let details =
                super::super::planner_statistics::pinned_plans::explain_pin(&conn, &query);
            assert!(
                details.iter().all(|detail| !detail.contains("AUTOMATIC")),
                "{state}: {details:?}"
            );
            assert!(
                details
                    .iter()
                    .any(|detail| detail.contains("rust_unit_manifest_bindings")
                        && detail.contains("USING INDEX")),
                "{state}: the roster subqueries must seek a bindings index: {details:?}"
            );
            let replacement_plan =
                super::super::planner_statistics::pinned_plans::explain_pin(&conn, &replacement);
            assert!(
                replacement_plan
                    .iter()
                    .any(|line| line.contains("idx_workspace_file_versions_blob_root"))
                    && replacement_plan
                        .iter()
                        .any(|line| line.contains("SEARCH rec USING PRIMARY KEY")),
                "{state}: replacement must seek blob users and head attempts: {replacement_plan:?}"
            );
            let withdrawal = super::super::planner_statistics::pinned_plans::pinned(
                "rust_withdrawn_summary_head_attempts",
            );
            let withdrawal_plan =
                super::super::planner_statistics::pinned_plans::explain_pin(&conn, &withdrawal);
            assert!(
                withdrawal_plan
                    .iter()
                    .any(|line| line.contains("SEARCH rec USING PRIMARY KEY"))
                    && withdrawal_plan
                        .iter()
                        .any(|line| line.contains("SEARCH heads USING PRIMARY KEY"))
                    && withdrawal_plan
                        .iter()
                        .any(|line| line.contains("resolution_unit_summary_members_blob"))
                    && withdrawal_plan
                        .iter()
                        .any(|line| line.contains("resolution_unit_summary_versions_summary")),
                "{state}: withdrawn versions must seek heads and attempts: {withdrawal_plan:?}"
            );
        }
    }
}

#[cfg(test)]
mod source_only_tests {
    use super::*;
    use crate::analyzer::store::{GenerationId, WorkspaceId};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: selected publication panicked when a source-only fragment lacked resolution"
    )]
    fn selected_parsed_content_rejects_source_only_fragments_before_transaction() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        let owner = WorkspaceSnapshotId {
            workspace_id: WorkspaceId::for_session(),
            lang: "java".to_owned(),
            generation: GenerationId::BOOTSTRAP,
            revision: 1,
        };
        let mut source = super::super::tests::empty_publication(Oid::zero(), "java");
        source.resolution = None;
        let result = publish_selected_parsed_content_conn(
            &mut conn,
            owner.clone(),
            "Sample.java".into(),
            source,
            CancellationToken::new(),
        );
        assert!(result.unwrap_err().is_corrupt());
        assert!(conn.is_autocommit());

        let mut primary = super::super::tests::empty_publication(Oid::zero(), "java");
        let mut projection = super::super::tests::empty_publication(Oid::zero(), "kotlin");
        projection.resolution = None;
        primary.additional.push(projection);
        let result = publish_selected_parsed_content_conn(
            &mut conn,
            owner,
            "Sample.java".into(),
            primary,
            CancellationToken::new(),
        );
        assert!(result.unwrap_err().is_corrupt());
        assert!(conn.is_autocommit());
    }
}
