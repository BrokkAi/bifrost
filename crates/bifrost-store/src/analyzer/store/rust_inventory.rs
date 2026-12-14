//! Selected-live Rust spelling inventories shared by execution and replay.
pub use brokk_bifrost_store_api::rust_inventory::{
    RustBoundImplRow, RustInventoryAnswer, RustInventoryIncomplete, RustInventoryReadiness,
    RustInventoryReadinessMemo, RustInventoryRows, SelectedSnapshots, SelectedSnapshotsWitness,
    StoredMacroExpansionBlob,
};

use super::resolution::with_resolution_read_progress_handler;
use super::{AnalyzerStore, Result, StoreError, WorkspaceSnapshots};
use crate::analyzer::Language;
use crate::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{LookupKind, LookupQuestion};
use git2::Oid;
use rusqlite::params;

#[doc(hidden)]
pub const OCCURRENCES: &str = "SELECT DISTINCT b.blob_oid, live.rel_path, o.context_mask
 FROM rust_identifier_occurrences o
 CROSS JOIN blobs b ON b.id=o.blob_id
 CROSS JOIN live_workspace_files live ON live.blob_id=o.blob_id AND live.blob_oid=b.blob_oid
 WHERE o.lang='rust' AND o.identifier=?1 ORDER BY 1,2,3";
// `self as Alias` binds the module itself: compare its final structured
// segment, rather than treating an alias of a child import as a module alias.
//
// Candidate imports are found from live blobs that contain the spelling,
// before the import view's per-import path aggregation runs; the final
// predicate is the original one, so `ids` only has to be a superset. Its
// branches cover the view's `imported_name` (source identifier, or synthesized
// `self`) and both `module_path` forms on the stored column, keeping LIKE's
// case and wildcard semantics. A target without a source import can only
// match through `module_path`: the Rust adapter always writes source facts,
// the store projection requires a source import ID whenever a source arena is
// present, and primary and replayed imports both attach one, so a
// source-free `imported_name` match does not arise from the current producer.
#[doc(hidden)]
pub const IMPORTS: &str = "WITH live_placements(blob_id,blob_oid,rel_path) AS MATERIALIZED (
 SELECT o.blob_id,b.blob_oid,live.rel_path FROM rust_identifier_occurrences o
 CROSS JOIN blobs b ON b.id=o.blob_id
 CROSS JOIN live_workspace_files live ON live.blob_id=o.blob_id AND live.blob_oid=b.blob_oid
 WHERE o.lang='rust' AND o.identifier=?1
), live_blobs(blob_id) AS MATERIALIZED (
 SELECT DISTINCT blob_id FROM live_placements
), ids(blob_id, ordinal) AS MATERIALIZED (
 SELECT t.blob_id,t.ordinal FROM live_blobs l
 CROSS JOIN source_imports s INDEXED BY idx_source_imports_identifier ON s.identifier=?1 AND s.blob_id=l.blob_id
 CROSS JOIN rust_import_targets t INDEXED BY idx_rust_import_targets_source_import
 ON t.blob_id=s.blob_id AND t.source_import_id=s.import_id

 UNION
 SELECT t.blob_id,t.ordinal FROM rust_import_targets t INDEXED BY idx_rust_import_targets_module
 WHERE t.module_path=?1 AND t.blob_id IN (SELECT blob_id FROM live_blobs)
 UNION
 SELECT t.blob_id,t.ordinal FROM live_blobs l
 CROSS JOIN rust_import_targets t ON t.blob_id=l.blob_id
 WHERE t.module_path LIKE '%::' || ?1 OR (?1='self' AND t.source_import_id IS NOT NULL)
), candidates AS MATERIALIZED (
 SELECT DISTINCT b.id AS blob_id, b.blob_oid, live.rel_path,
 CASE WHEN i.bound_name <> ?1 AND (i.imported_name=?1 OR (i.imported_name='self' AND (SELECT segment FROM source_rust_import_module_segments seg WHERE seg.blob_id=i.blob_id AND seg.import_ordinal=i.ordinal ORDER BY seg.ordinal DESC LIMIT 1)=?1)) THEN i.bound_name END AS alias
 FROM ids
 CROSS JOIN source_rust_import_targets i ON i.blob_id=ids.blob_id AND i.ordinal=ids.ordinal
 CROSS JOIN rust_identifier_occurrences o ON o.blob_id=ids.blob_id
 CROSS JOIN blobs b ON b.id=o.blob_id
 CROSS JOIN live_placements live ON live.blob_id=o.blob_id AND live.blob_oid=b.blob_oid
 WHERE o.lang='rust' AND o.identifier=?1
 AND (i.imported_name=?1 OR i.module_path=?1 OR i.module_path LIKE '%::' || ?1)
)
 SELECT candidates.blob_oid, candidates.rel_path, NULL, candidates.alias,
 EXISTS(SELECT 1 FROM rust_published_fact_blobs p WHERE p.blob_id=candidates.blob_id AND p.generation=COALESCE((SELECT generation FROM analysis_epochs WHERE lang=p.lang),0)),
 manifest.facts_version, manifest.structural_format_identity,
 EXISTS(SELECT 1 FROM rust_published_fact_blobs p WHERE p.blob_id=candidates.blob_id AND p.generation<>COALESCE((SELECT generation FROM analysis_epochs WHERE lang=p.lang),0)),
 (SELECT module_name='' AND is_inline<>0 FROM rust_modules WHERE blob_id=candidates.blob_id ORDER BY ordinal LIMIT 1)
 FROM candidates
 LEFT JOIN source_fact_manifests manifest ON manifest.blob_id=candidates.blob_id ORDER BY 1,2,4";
#[doc(hidden)]
pub const UNRESOLVED: &str = "SELECT DISTINCT b.blob_oid, m.rel_path, (SELECT dense_id FROM temp.surface_dense WHERE blob_id=m.blob_id AND id_space=2 AND surface_ordinal=e.impl_declaration_surface_ordinal)
 FROM rust_resolution_unit_summary_trait_endpoints_surface e
 INDEXED BY rust_resolution_unit_summary_trait_endpoints_surface_unresolved
 CROSS JOIN selected_rust_unit_summaries u ON u.summary_id=e.summary_id
 CROSS JOIN temp.selected_rust_unit_members m ON m.summary_id=e.summary_id AND m.member_ordinal=e.member_ordinal
-- Rust-only derived-from blob until #11183 M3 converts Rust child rows
 CROSS JOIN blobs b ON b.id=m.blob_id
-- The ON clause above does not survive view flattening as a rowid constraint;
-- repeat the equality where SQLite uses it to seek blobs by rowid.
 WHERE b.id=m.blob_id AND e.endpoint_role='trait' AND e.endpoint_state='unresolved' AND e.unresolved_spelling=?1
UNION
-- A trait impl whose subject has no nominal path has a structural row and
-- has no summary endpoint (#12956); it is found by the written trait spelling.
SELECT DISTINCT b.blob_oid, files.rel_path, NULL
 FROM resolution_rust_structural_trait_impls t
 INDEXED BY resolution_rust_structural_trait_impls_spelling
 CROSS JOIN main.blobs b ON b.id=t.blob_id AND b.lang='rust' AND b.parse_variant=x''
 CROSS JOIN main.workspace_file_versions files INDEXED BY idx_workspace_file_versions_blob_root
   ON files.blob_oid=b.blob_oid AND files.lang=b.lang AND files.generation=b.generation
  AND files.input_kind='source'
 CROSS JOIN temp.selected_workspace_revisions revision
   ON revision.workspace_id=files.workspace_id AND revision.lang=files.lang
  AND revision.generation=files.generation AND files.valid_from<=revision.revision
  AND (files.valid_until IS NULL OR revision.revision<files.valid_until)
 CROSS JOIN temp.selected_rust_unit_summaries u INDEXED BY selected_rust_unit_summaries_workspace
   ON u.workspace_id=revision.workspace_id AND u.lang=revision.lang
  AND u.generation=revision.generation AND u.revision=revision.revision
 CROSS JOIN main.resolution_unit_summary_members m INDEXED BY resolution_unit_summary_members_path
   ON m.rel_path=files.rel_path AND m.summary_id=u.summary_id
 WHERE t.trait_terminal_spelling=?1
 AND (m.blob_id=b.id OR EXISTS(
     SELECT 1 FROM temp.selected_unit_member_blobs AS verified
     WHERE verified.summary_id=m.summary_id AND verified.member_ordinal=m.member_ordinal
       AND verified.file_version_id=files.file_version_id AND verified.blob_id=b.id))
 ORDER BY 1,2,3";

/// The impl rows of one placed trait declaration: every impl the crate rows
/// state, with each impl's source declaration and its subject's placed
/// declaration.
///
/// This is the navigation grain of the rows: it states what the source
/// declares and says nothing about whether the selected build compiles the
/// impl. The proof read of the same question wraps this statement rather than
/// running a second one, so the rows are read once and both consumers see the
/// same statement, the same bindings and the same recorded answer.
#[doc(hidden)]
pub const BOUND: &str = "SELECT DISTINCT ib.blob_oid, im.rel_path, (SELECT dense_id FROM temp.surface_dense WHERE blob_id=im.blob_id AND id_space=2 AND surface_ordinal=e.impl_declaration_surface_ordinal),
 sb.blob_oid, bridge.declaration_id, sm.rel_path
 FROM blobs asked
 CROSS JOIN source_native_declaration_bridges a INDEXED BY source_native_declaration_bridges_declaration ON a.blob_id=asked.id AND a.declaration_id=?2
 CROSS JOIN temp.selected_rust_unit_members am ON am.blob_id=asked.id AND am.rel_path=?3
 CROSS JOIN selected_rust_unit_summaries au ON au.summary_id=am.summary_id
 CROSS JOIN rust_resolution_unit_summary_exports_surface ae INDEXED BY rust_resolution_unit_summary_exports_surface_declaration ON ae.summary_id=am.summary_id AND ae.declaration_member_ordinal=am.member_ordinal AND ae.declaration_site_surface_ordinal=(SELECT surface_ordinal FROM temp.surface_dense WHERE blob_id=am.blob_id AND id_space=0 AND dense_id=a.source_site) AND ae.namespace='type' AND ae.origin='declaration'
 CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface e INDEXED BY rust_resolution_unit_summary_trait_endpoints_surface_target ON e.target_unit_key=au.unit_key AND e.target_module_path=ae.module_path AND e.target_identity_id=ae.identity_id AND e.endpoint_role='trait' AND e.endpoint_state='resolved'
 CROSS JOIN selected_rust_unit_summaries iu ON iu.summary_id=e.summary_id
 CROSS JOIN temp.selected_rust_unit_members im ON im.summary_id=e.summary_id AND im.member_ordinal=e.member_ordinal
 -- Rust-only derived-from blob until #11183 M3 converts Rust child rows
 CROSS JOIN blobs ib ON ib.id=im.blob_id
 CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface subject ON subject.summary_id=e.summary_id AND subject.member_ordinal=e.member_ordinal AND subject.owner_module_path=e.owner_module_path AND subject.relation_surface_ordinal=e.relation_surface_ordinal AND subject.endpoint_role='subject' AND subject.endpoint_state='resolved'
 CROSS JOIN selected_rust_unit_summaries su ON su.unit_key=subject.target_unit_key
 CROSS JOIN rust_resolution_unit_summary_exports_surface se INDEXED BY rust_resolution_unit_summary_exports_surface_identity ON se.summary_id=su.summary_id AND se.identity_id=subject.target_identity_id AND se.module_path=subject.target_module_path AND se.namespace='type' AND se.origin='declaration'
 CROSS JOIN temp.selected_rust_unit_members sm ON sm.summary_id=se.summary_id AND sm.member_ordinal=se.declaration_member_ordinal
 CROSS JOIN blobs sb ON sb.id=sm.blob_id
 LEFT JOIN source_native_declaration_bridges bridge ON bridge.blob_id=sm.blob_id AND bridge.source_site=(SELECT dense_id FROM temp.surface_dense WHERE blob_id=sm.blob_id AND id_space=0 AND surface_ordinal=se.declaration_site_surface_ordinal)
 WHERE asked.blob_oid=?1 AND asked.lang='rust' AND asked.parse_variant=x''
 ORDER BY 1,2,3,4,5,6";

/// The traits one placed type declaration implements, as the placed
/// declarations that declare them: the reverse question of [`BOUND`], over the
/// same relation.
///
/// This read serves the proof counterpart of the ancestor direction, which
/// asks what the selected build proves the type implements.
#[doc(hidden)]
pub const IMPLEMENTED: &str = "SELECT DISTINCT ib.blob_oid, im.rel_path, (SELECT dense_id FROM temp.surface_dense WHERE blob_id=im.blob_id AND id_space=2 AND surface_ordinal=e.impl_declaration_surface_ordinal),
 sb.blob_oid, bridge.declaration_id, sm.rel_path
 FROM blobs asked
 CROSS JOIN source_native_declaration_bridges a INDEXED BY source_native_declaration_bridges_declaration ON a.blob_id=asked.id AND a.declaration_id=?2
 CROSS JOIN temp.selected_rust_unit_members am ON am.blob_id=asked.id AND am.rel_path=?3
 CROSS JOIN selected_rust_unit_summaries au ON au.summary_id=am.summary_id
 CROSS JOIN rust_resolution_unit_summary_exports_surface ae INDEXED BY rust_resolution_unit_summary_exports_surface_declaration ON ae.summary_id=am.summary_id AND ae.declaration_member_ordinal=am.member_ordinal AND ae.declaration_site_surface_ordinal=(SELECT surface_ordinal FROM temp.surface_dense WHERE blob_id=am.blob_id AND id_space=0 AND dense_id=a.source_site) AND ae.namespace='type' AND ae.origin='declaration'
 CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface e INDEXED BY rust_resolution_unit_summary_trait_endpoints_surface_target ON e.target_unit_key=au.unit_key AND e.target_module_path=ae.module_path AND e.target_identity_id=ae.identity_id AND e.endpoint_role='subject' AND e.endpoint_state='resolved'
 CROSS JOIN selected_rust_unit_summaries iu ON iu.summary_id=e.summary_id
 CROSS JOIN temp.selected_rust_unit_members im ON im.summary_id=e.summary_id AND im.member_ordinal=e.member_ordinal
 -- Rust-only derived-from blob until #11183 M3 converts Rust child rows
 CROSS JOIN blobs ib ON ib.id=im.blob_id
 CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface subject ON subject.summary_id=e.summary_id AND subject.member_ordinal=e.member_ordinal AND subject.owner_module_path=e.owner_module_path AND subject.relation_surface_ordinal=e.relation_surface_ordinal AND subject.endpoint_role='trait' AND subject.endpoint_state='resolved'
 CROSS JOIN selected_rust_unit_summaries su ON su.unit_key=subject.target_unit_key
 CROSS JOIN rust_resolution_unit_summary_exports_surface se INDEXED BY rust_resolution_unit_summary_exports_surface_identity ON se.summary_id=su.summary_id AND se.identity_id=subject.target_identity_id AND se.module_path=subject.target_module_path AND se.namespace='type' AND se.origin='declaration'
 CROSS JOIN temp.selected_rust_unit_members sm ON sm.summary_id=se.summary_id AND sm.member_ordinal=se.declaration_member_ordinal
 CROSS JOIN blobs sb ON sb.id=sm.blob_id
 LEFT JOIN source_native_declaration_bridges bridge ON bridge.blob_id=sm.blob_id AND bridge.source_site=(SELECT dense_id FROM temp.surface_dense WHERE blob_id=sm.blob_id AND id_space=0 AND surface_ordinal=se.declaration_site_surface_ordinal)
 WHERE asked.blob_oid=?1 AND asked.lang='rust' AND asked.parse_variant=x''
 ORDER BY 1,2,3,4,5,6";

#[doc(hidden)]
pub const ALIASES: &str = "SELECT DISTINCT b.blob_oid, live.rel_path, NULL
 FROM rust_identifier_occurrences o
 CROSS JOIN source_rust_alias_items a ON a.blob_id=o.blob_id
 CROSS JOIN blobs b ON b.id=o.blob_id
 CROSS JOIN live_workspace_files live ON live.blob_id=o.blob_id AND live.blob_oid=b.blob_oid
 WHERE o.lang='rust' AND o.identifier=?1 ORDER BY 1,2,3";

#[doc(hidden)]
pub const MACROS: &str = "WITH RECURSIVE
     names(name) AS (
       SELECT ?1
       UNION
       SELECT definition.macro_name
       FROM names
       CROSS JOIN rust_identifier_occurrences AS occurrence
         ON occurrence.lang = 'rust' AND occurrence.identifier = names.name
        AND (occurrence.context_mask & ?2) != 0
        AND EXISTS(SELECT 1 FROM live_workspace_files live WHERE live.blob_id=occurrence.blob_id)
       CROSS JOIN source_rust_item_macros AS definition
         ON definition.blob_id = occurrence.blob_id
     ),
     writers(blob_id) AS (
       SELECT occurrence.blob_id
       FROM names
       CROSS JOIN rust_identifier_occurrences AS occurrence
         ON occurrence.lang = 'rust' AND occurrence.identifier = names.name
        AND (occurrence.context_mask & ?2) != 0
        AND EXISTS(SELECT 1 FROM live_workspace_files live WHERE live.blob_id=occurrence.blob_id)
     ),
     macros(name, blob_id) AS (
       SELECT DISTINCT definition.macro_name, definition.blob_id
       FROM writers
       CROSS JOIN source_rust_item_macros AS definition
         ON definition.blob_id = writers.blob_id
     )
     SELECT keys.blob_oid, live.rel_path, NULL, NULL
     FROM writers CROSS JOIN blobs AS keys ON keys.id = writers.blob_id
     CROSS JOIN live_workspace_files AS live ON live.blob_id = writers.blob_id
     UNION
     SELECT keys.blob_oid, live.rel_path, macros.name, defining.blob_oid
     FROM macros
     CROSS JOIN rust_identifier_occurrences AS occurrence
       ON occurrence.lang = 'rust' AND occurrence.identifier = macros.name
      AND (occurrence.context_mask & ?3) != 0
     CROSS JOIN live_workspace_files AS live ON live.blob_id = occurrence.blob_id
     CROSS JOIN blobs AS keys ON keys.id = occurrence.blob_id
     CROSS JOIN blobs AS defining ON defining.id = macros.blob_id";

/// The memo's SQL fill, kept beside the readiness query it runs.
trait RustInventoryReadinessSql {
    fn readiness(
        &self,
        conn: &rusqlite::Connection,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<RustInventoryReadiness>;
    fn query(conn: &rusqlite::Connection) -> Result<RustInventoryReadiness>;
}

impl RustInventoryReadinessSql for RustInventoryReadinessMemo {
    fn readiness(
        &self,
        conn: &rusqlite::Connection,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<RustInventoryReadiness> {
        let witness = SelectedSnapshotsWitness(snapshots);
        let proof = brokk_bifrost_core::domain_memo::CertificationProof::from_witness(&witness);
        if let Some(readiness) = self.readiness.read(&proof, |readiness| *readiness) {
            return Ok(readiness);
        }
        // A failed or refused query is never stored; another selection or a
        // retired memo computes uncached.
        let readiness = Self::query(conn)?;
        self.readiness.replace(&proof, readiness);
        Ok(readiness)
    }

    fn query(conn: &rusqlite::Connection) -> Result<RustInventoryReadiness> {
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        conn.prepare_cached(READINESS)?
            .query_row(
                params![super::rust_unit_summaries::rust_unit_summary_derivation_identity()],
                |row| {
                    Ok(RustInventoryReadiness([
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ]))
                },
            )
            .map_err(Into::into)
    }
}

// Summary completeness describes name resolution, not enumeration. Unresolved
// imports and open exports are precisely why U must enumerate unresolved impls.
// Require published summaries and complete file/unit inventories instead.
// Look up the live parsed publication per selected file so SQLite does not
// materialize the live workspace view to check for missing publications.
// The Topology* bits keep their positions and labels, which receipts hash.
// They now read the summary header and context that the trait rows come from.
// The writer copies both flags from the topology it publishes (its
// publication-flag differential), so on intact evidence each pair of reasons
// appears together exactly as before and the receipt digests do not change.
// The selected-publication fill admits only complete summaries, so the
// TopologyUnpublished bit can no longer fire. Its slot stays because the
// readiness layout is hashed into receipts; removing it is a digest change.
const READINESS: &str = "SELECT
 EXISTS(SELECT 1 FROM selected_workspace_revisions WHERE lang='rust'),
 NOT EXISTS(SELECT 1 FROM selected_workspace_file_versions f
 WHERE f.lang='rust' AND NOT EXISTS(
   SELECT 1 FROM live_workspace_files live
   CROSS JOIN source_fact_manifests seal ON seal.blob_id=live.blob_id
   WHERE live.file_id=f.file_version_id AND seal.publication_state='complete')),
 NOT EXISTS(SELECT 1 FROM selected_workspace_revisions s
 CROSS JOIN workspace_source_refusals r ON r.workspace_id=s.workspace_id AND r.lang=s.lang AND r.generation=s.generation
 WHERE s.lang='rust' AND r.valid_from<=s.revision AND (r.valid_until IS NULL OR s.revision<r.valid_until)),
 NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries)
 AND NOT EXISTS(SELECT 1 FROM live_workspace_files live
 WHERE live.lang='rust' AND NOT EXISTS(
 SELECT 1 FROM temp.selected_rust_unit_members m
 WHERE m.blob_id=live.blob_id AND m.rel_path=live.rel_path)),
 NOT EXISTS(SELECT 1 FROM selected_rust_unit_summaries u
 JOIN resolution_unit_summaries s ON s.summary_id=u.summary_id
 WHERE s.derivation_identity<>?1 OR s.publication_state<>'complete'),
 NOT EXISTS(SELECT 1 FROM selected_rust_unit_summaries u
 JOIN resolution_unit_summaries s ON s.summary_id=u.summary_id
 WHERE s.publication_state<>'complete'),
 NOT EXISTS(SELECT 1 FROM selected_rust_unit_summaries u
 LEFT JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=u.summary_id
 WHERE c.inventory_complete IS NOT 1),
 NOT EXISTS(SELECT 1 FROM selected_rust_unit_summaries u
 LEFT JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=u.summary_id
 WHERE c.inventory_complete IS NOT 1)
 -- An intentionally unavailable target publishes no topology, so no crate flag
 -- records its unseen placements. A workspace-wide inventory cannot name the
 -- affected files, so the target set fails it closed (#13400).
 AND NOT EXISTS(SELECT 1 FROM selected_workspace_revisions s
 JOIN rust_package_route_versions p ON p.workspace_id=s.workspace_id AND p.generation=s.generation
  AND p.valid_from<=s.revision AND (p.valid_until IS NULL OR s.revision<p.valid_until)
 JOIN rust_package_unavailable_targets u ON u.route_set_id=p.route_set_id
 WHERE s.lang='rust')
";
/// The readiness projection, for comparison with its frozen predecessor.
#[doc(hidden)]
pub fn readiness_sql() -> &'static str {
    READINESS
}

impl AnalyzerStore {
    /// None means cancellation, budget exhaustion, or an unsupported question.
    /// Readiness failures return typed incomplete answers; unsealed source facts
    /// and unpublished summaries return no rows.
    /// Empty successful inventories carry a normal domain-separated digest.
    /// Imports and occurrences include every live published file, including files
    /// with unknown placement or unit, as possibly belonging to any unit. The
    /// unresolved impls require published selected summaries. Incomplete crate
    /// inventories return their sound rows with typed
    /// incompleteness. Unresolved names do not prevent enumeration.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_inventory_answer(
        &self,
        snapshots: &WorkspaceSnapshots,
        kind: LookupKind,
        question: &LookupQuestion,
        cancellation: &CancellationToken,
        row_budget: usize,
        readiness: &RustInventoryReadinessMemo,
    ) -> Result<Option<RustInventoryAnswer>> {
        let supported = matches!(
            (kind, question),
            (
                LookupKind::RustBoundTraitImplInventory
                    | LookupKind::RustTraitsImplementedByInventory,
                LookupQuestion::RustPlacedDeclaration { .. }
            ) | (
                LookupKind::RustMacroExpansionInventory
                    | LookupKind::RustUnresolvedTraitImplInventory
                    | LookupKind::RustModuleImportCandidateInventory
                    | LookupKind::RustIdentifierOccurrenceInventory
                    | LookupKind::RustAliasBlobInventory,
                LookupQuestion::Name {
                    language: Some(Language::Rust),
                    ..
                }
            )
        );
        if !supported {
            return Ok(None);
        }
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        let tx = conn.transaction()?;
        with_resolution_read_progress_handler(&tx, cancellation, |conn| {
            rust_inventory_answer_on_connection(
                conn,
                snapshots,
                kind,
                question,
                cancellation,
                row_budget,
                readiness,
            )
        })
    }
}

/// The canonical inventory algorithm over the caller's already-selected rows.
/// Native operations borrow their own connection and keep its progress/read
/// frame. This function never opens a connection, installs a handler, routes
/// a file, or starts another evaluation.
pub(crate) fn rust_inventory_answer_on_connection(
    conn: &rusqlite::Connection,
    snapshots: &WorkspaceSnapshots,
    kind: LookupKind,
    question: &LookupQuestion,
    cancellation: &CancellationToken,
    row_budget: usize,
    readiness: &RustInventoryReadinessMemo,
) -> Result<Option<RustInventoryAnswer>> {
    if let (
        LookupKind::RustBoundTraitImplInventory | LookupKind::RustTraitsImplementedByInventory,
        LookupQuestion::RustPlacedDeclaration {
            blob,
            declaration,
            rel_path,
        },
    ) = (kind, question)
    {
        let ready = readiness.readiness(conn, snapshots)?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if !ready.allows_rows(kind) {
            return Ok(Some(ready.empty(kind)));
        }
        let mut statement = conn.prepare_cached(match kind {
            LookupKind::RustBoundTraitImplInventory => BOUND,
            LookupKind::RustTraitsImplementedByInventory => IMPLEMENTED,
            _ => unreachable!(),
        })?;
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        let mut stream = statement.query(params![
            Oid::from_bytes(blob)?.to_string(),
            declaration,
            rel_path.as_ref()
        ])?;
        let mut rows = Vec::new();
        while let Some(row) = stream.next()? {
            if cancellation.is_cancelled() || rows.len() >= row_budget {
                return Ok(None);
            }
            let subject = row
                .get::<_, Option<u32>>(4)?
                .map(|declaration| -> Result<_> {
                    Ok((
                        Oid::from_str(&row.get::<_, String>(3)?)?,
                        declaration,
                        row.get::<_, String>(5)?,
                    ))
                })
                .transpose()?;
            rows.push((
                Oid::from_str(&row.get::<_, String>(0)?)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<u32>>(2)?,
                subject,
            ));
        }
        rows.sort();
        rows.dedup();
        let mut hash = CanonicalHasher::new(match kind {
            LookupKind::RustTraitsImplementedByInventory => {
                b"bifrost-rust-traits-implemented-by-inventory:v1".as_slice()
            }
            _ => b"bifrost-rust-bound-trait-impl-inventory:v1".as_slice(),
        });
        hash.field("count", &(rows.len() as u64).to_be_bytes());
        for (blob, path, declaration, subject) in &rows {
            hash.field("blob", blob.as_bytes());
            hash.field("path", path.as_bytes());
            hash.field("declaration-present", &[u8::from(declaration.is_some())]);
            if let Some(declaration) = declaration {
                hash.field("declaration", &declaration.to_be_bytes());
            }
            hash.field("subject-present", &[u8::from(subject.is_some())]);
            if let Some((blob, declaration, path)) = subject {
                hash.field("subject-blob", blob.as_bytes());
                hash.field("subject-declaration", &declaration.to_be_bytes());
                hash.field("subject-path", path.as_bytes());
            }
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        return Ok(Some(ready.answer(
            kind,
            RustInventoryRows::Bound(rows),
            hash,
        )));
    }
    let LookupQuestion::Name {
        language: Some(Language::Rust),
        name,
    } = question
    else {
        return Ok(None);
    };
    if kind == LookupKind::RustMacroExpansionInventory {
        let ready = readiness.readiness(conn, snapshots)?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if !ready.allows_rows(kind) {
            return Ok(Some(ready.empty(kind)));
        }
        let mut statement = conn.prepare_cached(MACROS)?;
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        let mut stream = statement.query(params![
            name.as_ref(),
            super::RUST_OCCURRENCE_MACRO,
            super::RUST_OCCURRENCE_CODE | super::RUST_OCCURRENCE_MACRO
        ])?;
        // Consumers expand each blob to every live path and read it
        // there, so the answer identity covers each live placement.
        let mut placed = Vec::new();
        while let Some(row) = stream.next()? {
            if cancellation.is_cancelled() || placed.len() >= row_budget {
                return Ok(None);
            }
            let via = match (
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
            ) {
                (Some(name), Some(blob)) => Some((name, Oid::from_str(&blob)?)),
                (None, None) => None,
                other => unreachable!("macro reason must include name and blob: {other:?}"),
            };
            placed.push((
                super::StoredMacroExpansionBlob {
                    blob: Oid::from_str(&row.get::<_, String>(0)?)?,
                    via,
                },
                row.get::<_, String>(1)?,
            ));
        }
        placed.sort();
        placed.dedup();
        let mut hash = CanonicalHasher::new(b"bifrost-rust-macro-expansion-inventory:v1");
        hash.field("count", &(placed.len() as u64).to_be_bytes());
        for (row, path) in &placed {
            hash.field("blob", row.blob.as_bytes());
            hash.field("path", path.as_bytes());
            hash.field("via-present", &[u8::from(row.via.is_some())]);
            if let Some((name, blob)) = &row.via {
                hash.field("via-name", name.as_bytes());
                hash.field("via-blob", blob.as_bytes());
            }
        }
        let mut rows = placed.into_iter().map(|(row, _)| row).collect::<Vec<_>>();
        rows.sort();
        rows.dedup();
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        return Ok(Some(ready.answer(
            kind,
            RustInventoryRows::Macros(rows),
            hash,
        )));
    }
    let (sql, domain): (&str, &[u8]) = match kind {
        LookupKind::RustUnresolvedTraitImplInventory => {
            (UNRESOLVED, b"bifrost-rust-unresolved-impl-inventory:v1")
        }
        LookupKind::RustModuleImportCandidateInventory => {
            (IMPORTS, b"bifrost-rust-import-inventory:v1")
        }
        LookupKind::RustIdentifierOccurrenceInventory => {
            (OCCURRENCES, b"bifrost-rust-occurrence-inventory:v1")
        }
        LookupKind::RustAliasBlobInventory => (ALIASES, b"bifrost-rust-alias-blob-inventory:v1"),
        _ => return Ok(None),
    };
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let ready = readiness.readiness(conn, snapshots)?;
    if !ready.allows_rows(kind) {
        return Ok(Some(ready.empty(kind)));
    }
    let mut statement = conn.prepare_cached(sql)?;
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let mut stream = statement.query(params![name.as_ref()])?;
    let mut rows = Vec::new();
    loop {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(row) = stream.next()? else { break };
        // An inventory of exactly row_budget rows fits; refuse only a
        // row beyond it, as the bound and macro readers do.
        if rows.len() >= row_budget {
            return Ok(None);
        }
        if kind == LookupKind::RustModuleImportCandidateInventory {
            let oid: String = row.get(0)?;
            let published: bool = row.get(4)?;
            let version: Option<i64> = row.get(5)?;
            let witness: Option<Vec<u8>> = row.get(6)?;
            let retired: bool = row.get(7)?;
            let root: Option<bool> = row.get(8)?;
            let identity =
                brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                    Language::Rust,
                );
            let admitted = published
                && version == Some(identity.facts_version)
                && witness.as_deref() == identity.witness.as_ref().map(|w| w.as_slice());
            if !admitted {
                return Err(super::validate_rust_publication_admission_row(
                    &oid,
                    published,
                    version,
                    witness.as_deref(),
                    retired,
                    identity,
                )?);
            }
            if root != Some(true) {
                return Err(StoreError::new(
                    "canonical Rust usage publication has no root module",
                ));
            }
        }
        rows.push((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<u32>>(2)?,
            if kind == LookupKind::RustModuleImportCandidateInventory {
                row.get::<_, Option<String>>(3)?
            } else {
                None
            },
        ));
    }
    let mut hash = CanonicalHasher::new(domain);
    hash.field("count", &(rows.len() as u64).to_be_bytes());
    let mut unresolved = Vec::new();
    let mut imports = Vec::new();
    let mut occurrences = Vec::new();
    let mut aliases = Vec::new();
    for (oid, path, value, alias) in rows {
        let oid = Oid::from_str(&oid)?;
        hash.field("blob", oid.as_bytes());
        hash.field("path", path.as_bytes());
        hash.field("present", &[u8::from(value.is_some())]);
        if let Some(value) = value {
            hash.field("value", &value.to_be_bytes());
        }
        if kind == LookupKind::RustModuleImportCandidateInventory {
            hash.field("alias-present", &[u8::from(alias.is_some())]);
            if let Some(alias) = alias {
                hash.field("alias", alias.as_bytes());
                aliases.push(alias);
            }
        }
        match kind {
            LookupKind::RustUnresolvedTraitImplInventory => unresolved.push((oid, path, value)),
            LookupKind::RustModuleImportCandidateInventory | LookupKind::RustAliasBlobInventory => {
                imports.push(oid)
            }
            LookupKind::RustIdentifierOccurrenceInventory => {
                occurrences.push((oid, value.expect("context mask is non-null")))
            }
            _ => unreachable!(),
        }
    }
    // Rows carry each live placement for the digest; the answer keeps
    // one entry per blob, which consumers expand to its live paths.
    imports.sort_unstable();
    imports.dedup();
    aliases.sort_unstable();
    aliases.dedup();
    occurrences.sort_unstable();
    occurrences.dedup();
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let rows = match kind {
        LookupKind::RustUnresolvedTraitImplInventory => RustInventoryRows::Unresolved(unresolved),
        LookupKind::RustModuleImportCandidateInventory => RustInventoryRows::ImportCandidates {
            blobs: imports,
            aliases,
        },
        LookupKind::RustAliasBlobInventory => RustInventoryRows::Imports(imports),
        LookupKind::RustIdentifierOccurrenceInventory => {
            RustInventoryRows::Occurrences(occurrences)
        }
        _ => unreachable!(),
    };
    Ok(Some(ready.answer(kind, rows, hash)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reference query for full-row differential coverage.
    const OLD_IMPORTS: &str = "WITH candidates AS MATERIALIZED (
 SELECT DISTINCT b.id AS blob_id, b.blob_oid, live.rel_path,
 CASE WHEN i.bound_name <> ?1 AND (i.imported_name=?1 OR (i.imported_name='self' AND (SELECT segment FROM source_rust_import_module_segments seg WHERE seg.blob_id=i.blob_id AND seg.import_ordinal=i.ordinal ORDER BY seg.ordinal DESC LIMIT 1)=?1)) THEN i.bound_name END AS alias
 FROM rust_identifier_occurrences o
 CROSS JOIN source_rust_import_targets i ON i.blob_id=o.blob_id
 CROSS JOIN blobs b ON b.id=o.blob_id
 CROSS JOIN live_workspace_files live ON live.blob_id=o.blob_id AND live.blob_oid=b.blob_oid
 WHERE o.lang='rust' AND o.identifier=?1
 AND (i.imported_name=?1 OR i.module_path=?1 OR i.module_path LIKE '%::' || ?1)
)
 SELECT candidates.blob_oid, candidates.rel_path, NULL, candidates.alias,
 EXISTS(SELECT 1 FROM rust_published_fact_blobs p WHERE p.blob_id=candidates.blob_id AND p.generation=COALESCE((SELECT generation FROM analysis_epochs WHERE lang=p.lang),0)),
 manifest.facts_version, manifest.structural_format_identity,
 EXISTS(SELECT 1 FROM rust_published_fact_blobs p WHERE p.blob_id=candidates.blob_id AND p.generation<>COALESCE((SELECT generation FROM analysis_epochs WHERE lang=p.lang),0)),
 (SELECT module_name='' AND is_inline<>0 FROM rust_modules WHERE blob_id=candidates.blob_id ORDER BY ordinal LIMIT 1)
 FROM candidates
 LEFT JOIN source_fact_manifests manifest ON manifest.blob_id=candidates.blob_id ORDER BY 1,2,4";

    #[test]
    fn import_candidates_match_old_query_for_rust_producer() {
        use super::super::source_facts::{SourceDeclarationLinks, insert_source_facts_tx};
        use super::super::{RustFactRows, SourceFactWriterKind, insert_rust_fact_rows};
        use brokk_bifrost_core::analyzer::ProjectFile;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sources = [
            r#"
            use crate::nest::{self as Here, Item as _, deep::{Thing as Alias, *}};
            pub use crate::nest::Pub;
            pub(crate) use self::nest::Crate;
            pub(super) use super::nest::Super;
            pub(in crate::nest) use crate::nest::Restricted;
            use crate::r#type;
            #[cfg(feature = "disabled")] use crate::nest::Cfg;
            use crate::Enum::Variant;
            use a::Foo::*;
            use a::Clone::*;
            fn f() { use super::nest::Local; let _ = (foo, Cl_ne, self, Thing); }
        "#,
            "fn unrelated() { let _ = Thing; }",
        ];
        let parsed = sources
            .iter()
            .enumerate()
            .map(|(i, source)| {
                let mut parser = tree_sitter::Parser::new();
                parser
                    .set_language(&tree_sitter_rust::LANGUAGE.into())
                    .unwrap();
                let tree = parser.parse(source, None).unwrap();
                let file = ProjectFile::new(root.clone(), format!("src/{i}.rs"));
                brokk_bifrost_rust::declarations::parse_rust_file(&file, source, &tree)
            })
            .collect::<Vec<_>>();
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute_fixture(move |conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
            let tx = conn.transaction().unwrap();
            for (index, parsed) in parsed.iter().enumerate() {
                let id = index as i64 + 1;
                tx.execute("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(?1,printf('%040x',?1),'rust',0)", [id]).unwrap();
                tx.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version,publication_witness,declaration_visibility_version) VALUES(?1,'rust',0,'',0,0,0,0,0,0,0,0,1,?2,1,?3)", rusqlite::params![id, brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(Language::Rust).facts_version, brokk_bifrost_core::analyzer::source_facts::SOURCE_DECLARATION_VISIBILITY_VERSION]).unwrap();
                let source = parsed.source_facts.as_ref().unwrap();
                let rows = RustFactRows::from_facts(&parsed.rust_usage_facts, Some(source)).unwrap();
                let cancel = CancellationToken::new();
                insert_source_facts_tx(Some(SourceFactWriterKind::Rust), &tx, id, brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(Language::Rust), source, SourceDeclarationLinks::default(), &cancel).unwrap();
                insert_rust_fact_rows(&tx, id, "rust", &rows, &cancel).unwrap();
            }
            tx.execute_batch("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(printf('%064d',0),'rust',0,1);
                INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
                VALUES(printf('%064d',0),'rust',0,'src/first.rs',printf('%040x',1),printf('%064d',0),1),
                      (printf('%064d',0),'rust',0,'src/second.rs',printf('%040x',1),printf('%064d',0),1),
                      (printf('%064d',0),'rust',0,'src/other.rs',printf('%040x',2),printf('%064d',0),1);").unwrap();
            tx.commit().unwrap();
            super::super::ensure_revisioned_workspace_views(conn).unwrap();
            conn.execute("INSERT INTO selected_workspace_revisions VALUES(printf('%064d',0),'rust',0,1)", []).unwrap();
            for name in ["Thing", "Item", "Alias", "self", "Here", "Pub", "Crate", "Super", "Restricted", "type", "r#type", "Cfg", "Variant", "Local", "Foo", "foo", "Cl_ne", "%", "a::Foo", ""] {
                let read = |sql: &str| conn.prepare(sql).unwrap().query_map([name], |row| (0..9).map(|i| row.get::<_, rusqlite::types::Value>(i)).collect::<rusqlite::Result<Vec<_>>>()).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                let old = read(OLD_IMPORTS);
                assert_eq!(read(IMPORTS), old, "{name}");
                if ["Thing", "foo", "Cl_ne"].contains(&name) { assert_eq!(old.len(), 2, "{name}"); }
            }
        });
    }

    #[test]
    fn import_alias_publication_admission_classifies_unavailable_and_corrupt() {
        use brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity;
        let expected = StructuralFormatIdentity::new(60, None);
        let validate = |published, version, retired| {
            super::super::validate_rust_publication_admission_row(
                "blob", published, version, None, retired, expected,
            )
        };
        assert!(validate(false, None, false).unwrap_err().is_corrupt());
        assert!(validate(true, Some(0), false).unwrap_err().is_corrupt());
        assert!(
            validate(true, Some(61), false)
                .unwrap()
                .is_missing_required_source_facts()
        );
        assert!(
            validate(false, Some(60), true)
                .unwrap()
                .is_missing_required_source_facts()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16052: populated revision selections scanned all workspace versions per occurrence"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_inventory_queries_seek_spelling_indexes() {
        fn populated_inventory_store(blob_count: u32) -> AnalyzerStore {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            store.conn.execute_fixture(move |conn| {
            conn.execute("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<?1)
                INSERT INTO blobs(id,blob_oid,lang,generation) SELECT x,printf('%040x',x),'rust',0 FROM n", [blob_count]).unwrap();
            conn.execute_batch("PRAGMA foreign_keys=OFF;
                INSERT INTO source_rust_items(blob_id,item_kind,declaration_id,context_occurrence_id) SELECT id,'alias',0,0 FROM blobs;
                INSERT INTO rust_identifier_occurrences(blob_id,lang,identifier,context_mask)
                SELECT id,'rust','Clone',3 FROM blobs;
                INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete)
                SELECT id,'rust',0,'',0,0,0,0,0,0,0,0,1 FROM blobs;
                INSERT INTO rust_import_targets(blob_id,lang,ordinal,module_path,imported_name,owner_module,owner_start,owner_end,visibility)
                SELECT id,'rust',0,'Clone','Clone','crate',0,0,'public' FROM blobs;
                INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
                VALUES(printf('%064d',0),'rust',0,1),(printf('%064d',0),'rust',0,2),(printf('%064d',0),'rust',0,3);
                INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until)
                SELECT printf('%064d',0),'rust',0,printf('src/%d.rs',id),blob_oid,printf('%064d',0),revision,
                       CASE WHEN revision<3 THEN revision+1 END
                FROM blobs CROSS JOIN (SELECT 1 AS revision UNION ALL SELECT 2 UNION ALL SELECT 3);").unwrap();
        });
            store
        }

        fn inventory_rows(
            conn: &rusqlite::Connection,
            query: &str,
        ) -> Vec<(String, String, rusqlite::types::Value)> {
            conn.prepare(query)
                .unwrap()
                .query_map(["Clone"], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        }

        let small = populated_inventory_store(64);
        small.conn.execute_fixture(|conn| {
            super::super::ensure_revisioned_workspace_views(conn).unwrap();
            conn.execute_batch("INSERT INTO selected_workspace_revisions VALUES(printf('%064d',0),'rust',0,3);
                UPDATE rust_identifier_occurrences SET identifier='Other' WHERE blob_id=63;
                UPDATE rust_identifier_occurrences SET identifier='Different' WHERE blob_id=64;
                DELETE FROM workspace_file_versions WHERE valid_from=3 AND blob_oid=printf('%040x',62);").unwrap();
            conn.execute_batch("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
                VALUES(printf('%064d',1),'rust',0,'other.rs',printf('%040x',1),printf('%064d',0),1),
                      (printf('%064d',0),'rust',1,'old-generation.rs',printf('%040x',1),printf('%064d',0),1),
                      (printf('%064d',0),'python',0,'other.py',printf('%040x',1),printf('%064d',0),1);").unwrap();
            // Source-free projections can carry empty or multisegment paths.
            conn.execute_batch("INSERT INTO rust_identifier_occurrences(blob_id,lang,identifier,context_mask)
                VALUES(63,'rust','a::Foo',1),(63,'rust','',1),(63,'rust','%',1);
                INSERT INTO rust_import_targets(blob_id,lang,ordinal,module_path,imported_name,owner_module,owner_start,owner_end,visibility)
                VALUES(63,'rust',1,'a::Foo','different','crate',0,0,'public'),
                      (63,'rust',2,'','different','crate',0,0,'public');").unwrap();
            // Blob 62 has the spelling and a matching import in old revisions,
            // but its last live version was deleted above. It must never reach the view.
            let ids_prefix = IMPORTS.split("), candidates AS MATERIALIZED (").next().unwrap();
            let ids_sql = format!("{ids_prefix}) SELECT blob_id FROM ids ORDER BY blob_id");
            let ids = conn.prepare(&ids_sql).unwrap().query_map(["Clone"], |row| row.get::<_, i64>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            assert_eq!(ids, (1..=61).collect::<Vec<_>>());
            // Compare every projected column, including publication and manifest fields.
            for name in ["Clone", "Other", "Different", "clone", "Cl_ne", "%", "", "a::Clone", "self"] {
                let read = |sql: &str| {
                    conn.prepare(sql).unwrap().query_map([name], |row| {
                        (0..9).map(|i| row.get::<_, rusqlite::types::Value>(i)).collect::<rusqlite::Result<Vec<_>>>()
                    }).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
                };
                let old = read(OLD_IMPORTS);
                if ["a::Foo", "", "%"].contains(&name) { assert!(!old.is_empty(), "{name}"); }
                assert_eq!(read(IMPORTS), old, "{name}");
            }
            for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
                state.install(conn);
                for name in ["rust_inventory_occurrences", "rust_inventory_imports", "rust_inventory_aliases"] {
                    let query = super::super::planner_statistics::pinned_plans::pinned(name);
                    let old_sql = query.sql.replace(" AND live.blob_oid=b.blob_oid", "");
                    let rows = inventory_rows(conn, &query.sql);
                    assert_eq!(rows.len(), 61, "{state}: {name} filtered answers");
                    assert_eq!(rows, inventory_rows(conn, &old_sql), "{state}: {name} ordered answers");
                }
            }
        });

        let store = populated_inventory_store(4096);
        use super::super::planner_statistics::pinned_plans::pinned;
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

        let occurrences = pinned("rust_inventory_occurrences");
        let imports = pinned("rust_inventory_imports");
        let aliases = pinned("rust_inventory_aliases");
        let mut bad_plans = Vec::new();
        for (state, shared_state) in [
            ("unrefreshed", Some(PlannerStatisticsState::BOTH[0])),
            ("refreshed", None),
            ("representative", Some(PlannerStatisticsState::BOTH[1])),
            ("production", None),
        ] {
            if state != "unrefreshed" {
                store.refresh_planner_statistics().unwrap();
            }
            if let Some(shared_state) = shared_state {
                store
                    .conn
                    .execute_fixture(move |conn| shared_state.install(conn));
            }
            if state == "production" {
                // Measured distribution: 17,105 versions and 2.16M occurrences.
                store.conn.execute_fixture(|conn| conn.execute_batch("DELETE FROM sqlite_stat1; DELETE FROM sqlite_stat4;
                    INSERT INTO sqlite_stat1(tbl,idx,stat) VALUES ('analysis_epochs','analysis_epochs','15 1'),('blob_meta','blob_meta','11461 1'),('blobs','idx_blobs_lang_generation','11461 334 334 1'),('blobs','sqlite_autoindex_blobs_2','11461 1 1'),('blobs','sqlite_autoindex_blobs_1','11461 1 1 1'),('rust_identifier_occurrences','idx_rust_identifier_occurrences','2155550 1001 1001'),('rust_identifier_occurrences','rust_identifier_occurrences','2155550 21 1'),('rust_import_targets','idx_rust_import_targets_unresolved_source_alias','104125 12 1 1'),('rust_import_targets','idx_rust_import_targets_unresolved_legacy_alias','0 0 0'),('rust_import_targets','idx_rust_import_targets_source_import','107101 12 1 1'),('rust_import_targets','idx_rust_import_targets_module','107101 6'),('rust_import_targets','idx_rust_import_targets_imported_name','0 0 0 0'),('rust_import_targets','idx_rust_import_targets_bound','107101 11'),('rust_import_targets','rust_import_targets','107101 12 1'),('source_declaration_visibility_manifests','source_declaration_visibility_manifests','6816 1'),('source_fact_manifests','source_fact_manifests','11461 1'),('source_import_segments','idx_source_import_segments_by_segment','381612 5 3 1 1'),('source_import_segments','source_import_segments','381612 5 2 1'),('source_imports','source_imports_declaration_range','113782 2 2 2'),('source_imports','idx_source_imports_identifier','110490 5 2 1'),('source_imports','idx_source_imports_dynamic_include_blob','2 1 1'),('source_imports','idx_source_imports_declaration','113782 2 2'),('source_imports','source_imports','113782 2 1'),('source_rust_import_contexts','source_rust_import_contexts','59896 11 1'),('workspace_file_versions','workspace_file_versions_gc_revision_anchor','17105 1001 334 334 251'),('workspace_file_versions','idx_workspace_file_versions_snapshot_path','17105 1001 334 334 1 1 1 1 1'),('workspace_file_versions','idx_workspace_file_versions_snapshot_kind','17105 1001 334 334 334 1 1 1 1'),('workspace_file_versions','idx_workspace_file_versions_snapshot_blob','17105 1001 334 334 2 2 2 1 1'),('workspace_file_versions','idx_workspace_file_versions_open_path','17105 1001 334 334 334 1'),('workspace_file_versions','idx_workspace_file_versions_blob_root','17105 2 2 2 2'),('workspace_file_versions','idx_workspace_file_definition_inventory_unknown','90 90 90 90 90 1'),('workspace_file_versions','sqlite_autoindex_workspace_file_versions_1','17105 1001 334 334 334 1 1');
                    ANALYZE sqlite_schema;").unwrap());
            }
            let conn = store.read_conn().unwrap();
            conn.execute(
                "INSERT INTO selected_workspace_revisions VALUES(printf('%064d',0),'rust',0,3)",
                [],
            )
            .unwrap();
            for (sql, index) in [
                (
                    UNRESOLVED,
                    "rust_resolution_unit_summary_trait_endpoints_surface_unresolved",
                ),
                (imports.sql.as_str(), "idx_rust_identifier_occurrences"),
                (aliases.sql.as_str(), "idx_rust_identifier_occurrences"),
                (occurrences.sql.as_str(), "idx_rust_identifier_occurrences"),
                (MACROS, "idx_rust_identifier_occurrences"),
            ] {
                let sql = sql.replace("?2", "2").replace("?3", "3");
                let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                let plan = statement
                    .query_map(["Clone"], |row| row.get::<_, String>(3))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                eprintln!("state={state} query={sql} plan={plan:#?}");
                if sql == imports.sql {
                    assert!(
                        plan.iter()
                            .any(|line| line.contains("MATERIALIZE live_blobs")),
                        "{state}: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|line| line.contains("MATERIALIZE ids")),
                        "{state}: {plan:?}"
                    );
                    assert!(
                        plan.iter().any(|line| line
                            .contains("SEARCH target USING PRIMARY KEY (blob_id=? AND ordinal=?)")),
                        "{state}: {plan:?}"
                    );
                }

                if sql == imports.sql || sql == occurrences.sql || sql == aliases.sql {
                    let expected = (1..=4096)
                        .map(|id| {
                            (
                                format!("{id:040x}"),
                                format!("src/{id}.rs"),
                                if sql == imports.sql || sql == aliases.sql {
                                    rusqlite::types::Value::Null
                                } else {
                                    rusqlite::types::Value::Integer(3)
                                },
                            )
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        inventory_rows(&conn, &sql),
                        expected,
                        "{state}: independently expected answers"
                    );
                    if plan.iter().any(|line| line.starts_with("SCAN versions"))
                        || plan
                            .iter()
                            .any(|line| line.contains("AUTOMATIC") && line.contains("versions"))
                        || !plan.iter().any(|line| {
                            line.starts_with("SEARCH versions ") && line.contains("blob_oid=?")
                        })
                    {
                        bad_plans.push((state, sql.clone(), plan.clone()));
                    }
                }
                assert!(
                    plan.iter()
                        .any(|line| line.contains("SEARCH") && line.contains(index)),
                    "{state}: {plan:?}"
                );
                for relation in ["o", "e", "m", "i", "b"] {
                    assert!(
                        !plan.iter().any(|line| line == &format!("SCAN {relation}")
                            || line.starts_with(&format!("SCAN {relation} "))),
                        "{state}: {plan:?}"
                    );
                }
            }
            for (name, query) in [
                ("BOUND", BOUND),
                ("IMPLEMENTED", IMPLEMENTED),
                (
                    "DYNAMIC_IMPORT_SOURCES",
                    super::super::import_graph::DYNAMIC_IMPORT_SOURCES_SQL,
                ),
            ] {
                let query = query.replace("?2", "2").replace("?3", "3");
                let plan = conn
                    .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
                    .unwrap()
                    .query_map(["Clone"], |row| row.get::<_, String>(3))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                eprintln!("other-consumer state={state} name={name} plan={plan:#?}");
            }
        }
        assert!(bad_plans.is_empty(), "{bad_plans:#?}");
    }
}
