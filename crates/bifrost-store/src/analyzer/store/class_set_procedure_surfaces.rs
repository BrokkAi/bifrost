//! Complete local structural certificates for persisted class-set summaries.
//!
//! A surface is deliberately local: it records one exact procedure's call
//! coverage, directed entered targets, lexical children, and dispatch reads,
//! but never hashes a child's surface. That makes the contract usable for
//! recursive call graphs while still letting a reader traverse and replay the
//! exact graph under its own bounds.

pub use brokk_bifrost_store_api::class_set_procedure_surfaces::*;

use brokk_bifrost_core::gitblob::ParseVariant;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::sync::LazyLock;

use super::class_set_summaries::ClassSetSummaryDigest;
use super::read_keys::{ReadKeyBatch, ReadKeyColumns};
use super::{AnalyzerStore, PARSED_BLOB_COMPLETE_CONDITION, Result, StoreError};
use crate::CancellationToken;
use crate::analyzer::Language;
#[cfg(test)]
use crate::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
use crate::analyzer::semantic::{CandidateCoverage, SemanticCapability};
const MAX_CLASS_SET_SURFACE_JSONB_BYTES_PER_ROW: usize = 64 * 1024;
const CLASS_SET_SURFACE_JSONB_BASE_BYTES: usize = 1024;

fn max_surface_jsonb_bytes(
    calls: usize,
    bindings: usize,
    entered: usize,
    lexical: usize,
    reads: usize,
) -> usize {
    calls
        .saturating_add(bindings)
        .saturating_add(entered)
        .saturating_add(lexical)
        .saturating_add(reads)
        .saturating_mul(MAX_CLASS_SET_SURFACE_JSONB_BYTES_PER_ROW)
        .saturating_add(CLASS_SET_SURFACE_JSONB_BASE_BYTES)
}

fn enforce_surface_jsonb_bytes(
    conn: &rusqlite::Connection,
    column: &str,
    key: &dyn rusqlite::ToSql,
) -> Result<()> {
    let (calls, bindings, entered, lexical, reads, total): (i64, i64, i64, i64, i64, i64) = conn
        .query_row(
            &format!(
                "SELECT call_count, binding_count, entered_count, lexical_child_count, read_count,
                        calls_jsonb_bytes + bindings_jsonb_bytes + entered_jsonb_bytes
                        + lexical_children_jsonb_bytes + reads_jsonb_bytes
                   FROM class_set_procedure_surfaces
                  WHERE {column} = ?1"
            ),
            [key],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )?;
    let max_bytes = max_surface_jsonb_bytes(
        usize::try_from(calls).unwrap_or(0),
        usize::try_from(bindings).unwrap_or(0),
        usize::try_from(entered).unwrap_or(0),
        usize::try_from(lexical).unwrap_or(0),
        usize::try_from(reads).unwrap_or(0),
    );
    let total = usize::try_from(total)
        .map_err(|_| StoreError::corrupt("negative class-set procedure surface JSONB bytes"))?;
    if total > max_bytes {
        return Err(StoreError::new(format!(
            "class-set procedure surface JSONB size {total} exceeds admitted bound {max_bytes}"
        )));
    }
    Ok(())
}

pub(crate) static CLASS_SET_PROCEDURE_SURFACE_FAMILY_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{} ORDER BY surfaces.surface_digest LIMIT ?8",
        surface_select_sql(
            "surfaces.procedure_lineage=?1 AND surfaces.owner_rel_path=?2 AND surfaces.lang=?3
         AND blobs.lang=?4 AND surfaces.schema_version=?5
         AND surfaces.local_structure_digest=?6 AND surfaces.behavior_read_digest=?7",
            true,
        )
    )
});

pub(crate) static CLASS_SET_PROCEDURE_SURFACE_DIGEST_SQL: LazyLock<String> =
    LazyLock::new(|| surface_select_sql("surfaces.surface_digest=?1", true));
static CLASS_SET_PROCEDURE_SURFACE_PHYSICAL_DIGEST_SQL: LazyLock<String> =
    LazyLock::new(|| surface_select_sql("surfaces.surface_digest=?1", false));

fn surface_select_sql(predicate: &str, require_complete: bool) -> String {
    let (meta_join, completion) = if require_complete {
        (
            "JOIN blob_meta AS meta ON meta.blob_id=blobs.id",
            format!(" AND {PARSED_BLOB_COMPLETE_CONDITION}"),
        )
    } else {
        ("", String::new())
    };
    format!(
        "SELECT surfaces.surface_id, surfaces.surface_digest, surfaces.procedure_lineage,
                surfaces.owner_rel_path, blobs.blob_oid, blobs.lang, surfaces.lang,
                surfaces.artifact_public_identity, surfaces.artifact_content_identity,
                surfaces.schema_version, surfaces.local_structure_digest,
                surfaces.behavior_read_digest, surfaces.exact_behavior_digest,
                surfaces.exact_provenance_digest, surfaces.carrier_semantics_digest,
                surfaces.direct_calls_digest,
                surfaces.call_count, surfaces.binding_count, surfaces.entered_count,
                surfaces.lexical_child_count,
                surfaces.read_count, blobs.parse_variant
         FROM class_set_procedure_surfaces AS surfaces
         JOIN blobs ON blobs.id=surfaces.owner_blob_id
         {meta_join}
         WHERE {predicate}{completion}"
    )
}

pub(crate) const SURFACE_CALLS_SQL: &str =
    "SELECT call_ordinal,has_uncovered_boundary,truncated,complete_receiver_hint_refinable,
            dispatch_kind,dispatch_status,dispatch_capability,dispatch_coverage,
            binding_count,entered_count
     FROM (SELECT json_extract(entry.value,'$[0]') AS call_ordinal,
            json_extract(entry.value,'$[1]') AS has_uncovered_boundary,
            json_extract(entry.value,'$[2]') AS truncated,
            json_extract(entry.value,'$[3]') AS complete_receiver_hint_refinable,
            json_extract(entry.value,'$[4]') AS dispatch_kind,
            json_extract(entry.value,'$[5]') AS dispatch_status,
            json_extract(entry.value,'$[6]') AS dispatch_capability,
            json_extract(entry.value,'$[7]') AS dispatch_coverage,
            json_extract(entry.value,'$[8]') AS binding_count,
            json_extract(entry.value,'$[9]') AS entered_count
           FROM class_set_procedure_surfaces AS parent, json_each(parent.calls_jsonb) AS entry
           WHERE parent.surface_id=?1)
     WHERE 1 ORDER BY call_ordinal LIMIT ?2";
pub(crate) const SURFACE_BINDINGS_SQL: &str =
    "SELECT call_ordinal,binding_ordinal,binding_status,binding_capability
     FROM (SELECT json_extract(entry.value,'$[0]') AS call_ordinal,
            json_extract(entry.value,'$[1]') AS binding_ordinal,
            json_extract(entry.value,'$[2]') AS binding_status,
            json_extract(entry.value,'$[3]') AS binding_capability
           FROM class_set_procedure_surfaces AS parent, json_each(parent.bindings_jsonb) AS entry
           WHERE parent.surface_id=?1)
     WHERE 1
     ORDER BY call_ordinal,binding_ordinal LIMIT ?2";
pub(crate) const SURFACE_ENTERED_SQL: &str =
    "SELECT call_ordinal,entered_ordinal,target_procedure_lineage,target_rel_path,target_lang,
            target_artifact_public_identity,target_artifact_content_identity,
            target_local_structure_digest
     FROM (SELECT json_extract(entry.value,'$[0]') AS call_ordinal,
            json_extract(entry.value,'$[1]') AS entered_ordinal,
            CASE WHEN json_type(entry.value,'$[2]')='null' OR (json_type(entry.value,'$[2]')='text' AND hex(unhex(json_extract(entry.value,'$[2]')))=upper(json_extract(entry.value,'$[2]'))) THEN unhex(json_extract(entry.value,'$[2]')) ELSE json('invalid class-set hex blob') END AS target_procedure_lineage,
            json_extract(entry.value,'$[3]') AS target_rel_path,
            json_extract(entry.value,'$[4]') AS target_lang,
            CASE WHEN json_type(entry.value,'$[5]')='null' OR (json_type(entry.value,'$[5]')='text' AND hex(unhex(json_extract(entry.value,'$[5]')))=upper(json_extract(entry.value,'$[5]'))) THEN unhex(json_extract(entry.value,'$[5]')) ELSE json('invalid class-set hex blob') END AS target_artifact_public_identity,
            CASE WHEN json_type(entry.value,'$[6]')='null' OR (json_type(entry.value,'$[6]')='text' AND hex(unhex(json_extract(entry.value,'$[6]')))=upper(json_extract(entry.value,'$[6]'))) THEN unhex(json_extract(entry.value,'$[6]')) ELSE json('invalid class-set hex blob') END AS target_artifact_content_identity,
            CASE WHEN json_type(entry.value,'$[7]')='null' OR (json_type(entry.value,'$[7]')='text' AND hex(unhex(json_extract(entry.value,'$[7]')))=upper(json_extract(entry.value,'$[7]'))) THEN unhex(json_extract(entry.value,'$[7]')) ELSE json('invalid class-set hex blob') END AS target_local_structure_digest
           FROM class_set_procedure_surfaces AS parent, json_each(parent.entered_jsonb) AS entry
           WHERE parent.surface_id=?1)
     WHERE 1
     ORDER BY call_ordinal,entered_ordinal LIMIT ?2";
pub(crate) const SURFACE_LEXICAL_CHILDREN_SQL: &str =
    "SELECT child_ordinal,child_procedure_lineage,child_rel_path,child_lang,
            child_artifact_public_identity,child_artifact_content_identity
            ,child_local_structure_digest
     FROM (SELECT json_extract(entry.value,'$[0]') AS child_ordinal,
            CASE WHEN json_type(entry.value,'$[1]')='null' OR (json_type(entry.value,'$[1]')='text' AND hex(unhex(json_extract(entry.value,'$[1]')))=upper(json_extract(entry.value,'$[1]'))) THEN unhex(json_extract(entry.value,'$[1]')) ELSE json('invalid class-set hex blob') END AS child_procedure_lineage,
            json_extract(entry.value,'$[2]') AS child_rel_path,
            json_extract(entry.value,'$[3]') AS child_lang,
            CASE WHEN json_type(entry.value,'$[4]')='null' OR (json_type(entry.value,'$[4]')='text' AND hex(unhex(json_extract(entry.value,'$[4]')))=upper(json_extract(entry.value,'$[4]'))) THEN unhex(json_extract(entry.value,'$[4]')) ELSE json('invalid class-set hex blob') END AS child_artifact_public_identity,
            CASE WHEN json_type(entry.value,'$[5]')='null' OR (json_type(entry.value,'$[5]')='text' AND hex(unhex(json_extract(entry.value,'$[5]')))=upper(json_extract(entry.value,'$[5]'))) THEN unhex(json_extract(entry.value,'$[5]')) ELSE json('invalid class-set hex blob') END AS child_artifact_content_identity,
            CASE WHEN json_type(entry.value,'$[6]')='null' OR (json_type(entry.value,'$[6]')='text' AND hex(unhex(json_extract(entry.value,'$[6]')))=upper(json_extract(entry.value,'$[6]'))) THEN unhex(json_extract(entry.value,'$[6]')) ELSE json('invalid class-set hex blob') END AS child_local_structure_digest
           FROM class_set_procedure_surfaces AS parent, json_each(parent.lexical_children_jsonb) AS entry
           WHERE parent.surface_id=?1)
     WHERE 1 ORDER BY child_ordinal LIMIT ?2";
pub(crate) const SURFACE_READS_SQL: &str =
    "SELECT key_digest,kind,family,languages,rel_path,name,index_key,blob_oid,subject,
            start_byte,end_byte,digest,site_ordinal,NULL AS decl_kind,NULL AS decl_signature,NULL AS workspace_fact_family,NULL AS fact_member,NULL AS fact_names,read_ordinal,
            NULL AS copy_target_unit,NULL AS copy_module_path,NULL AS copy_target_identity_digest,
            NULL AS copy_census_version,NULL AS copy_config_digest,NULL AS copy_producer_digest,
            NULL AS parse_variant_kind,NULL AS parse_variant_digest,NULL AS structural_role,NULL AS structural_keyword,
            NULL AS selected_receiver_question,NULL AS selected_resolution_epoch,NULL AS selected_application_digest,NULL AS selected_receiver_digest,NULL AS selected_transfer_rule_digest,NULL AS selected_reference_digest
     FROM (SELECT json_extract(entry.value,'$[0]') AS read_ordinal,
            CASE WHEN json_type(entry.value,'$[1]')='null' OR (json_type(entry.value,'$[1]')='text' AND hex(unhex(json_extract(entry.value,'$[1]')))=upper(json_extract(entry.value,'$[1]'))) THEN unhex(json_extract(entry.value,'$[1]')) ELSE json('invalid class-set hex blob') END AS key_digest,
            json_extract(entry.value,'$[2]') AS kind,
            json_extract(entry.value,'$[3]') AS family,
            json_extract(entry.value,'$[4]') AS languages,
            json_extract(entry.value,'$[5]') AS rel_path,
            json_extract(entry.value,'$[6]') AS name,
            CASE WHEN json_type(entry.value,'$[7]')='null' OR (json_type(entry.value,'$[7]')='text' AND hex(unhex(json_extract(entry.value,'$[7]')))=upper(json_extract(entry.value,'$[7]'))) THEN unhex(json_extract(entry.value,'$[7]')) ELSE json('invalid class-set hex blob') END AS index_key,
            json_extract(entry.value,'$[8]') AS blob_oid,
            CASE WHEN json_type(entry.value,'$[9]')='null' OR (json_type(entry.value,'$[9]')='text' AND hex(unhex(json_extract(entry.value,'$[9]')))=upper(json_extract(entry.value,'$[9]'))) THEN unhex(json_extract(entry.value,'$[9]')) ELSE json('invalid class-set hex blob') END AS subject,
            json_extract(entry.value,'$[10]') AS start_byte,
            json_extract(entry.value,'$[11]') AS end_byte,
            CASE WHEN json_type(entry.value,'$[12]')='null' OR (json_type(entry.value,'$[12]')='text' AND hex(unhex(json_extract(entry.value,'$[12]')))=upper(json_extract(entry.value,'$[12]'))) THEN unhex(json_extract(entry.value,'$[12]')) ELSE json('invalid class-set hex blob') END AS digest,
            json_extract(entry.value,'$[13]') AS site_ordinal
           FROM class_set_procedure_surfaces AS parent, json_each(parent.reads_jsonb) AS entry
           WHERE parent.surface_id=?1)
     WHERE 1 ORDER BY read_ordinal LIMIT ?2";

impl AnalyzerStore {
    pub fn publish_class_set_procedure_surface(
        &self,
        surface: ClassSetProcedureSurfaceRow,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        validate_surface_for_publication(&surface, cancellation)?;
        self.conn.execute({
            let cancellation = cancellation.clone();
            move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                ensure_not_cancelled(&cancellation)?;
                let blob_id = live_owner_blob_id(&tx, &surface)?;
                if let Some(existing) =
                    load_physical_surface_for_digest(&tx, *surface.surface_digest())?
                {
                    if existing == surface {
                        tx.commit()?;
                        return Ok(false);
                    }
                    if !existing.has_same_semantic_surface(&surface) {
                        return Err(StoreError::new(
                            "class-set procedure surface digest names different content",
                        ));
                    }
                    refresh_surface_provenance(&tx, &surface, blob_id, &cancellation)?;
                    tx.commit()?;
                    return Ok(false);
                }
                tx.execute(
                    "DELETE FROM class_set_procedure_surfaces WHERE surface_digest=?1",
                    params![surface.surface_digest().as_slice()],
                )?;
                insert_surface(&tx, &surface, blob_id, &cancellation)?;
                ensure_not_cancelled(&cancellation)?;
                tx.commit()?;
                Ok(true)
            }
        })
    }

    /// Load one bounded compatible family. `None` means more than `max_rows`
    /// candidates exist; callers must not treat the returned prefix as a
    /// complete set from which replay can select a current surface.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn class_set_procedure_surface_candidates(
        &self,
        key: &ClassSetProcedureSurfaceKey,
        max_rows: usize,
    ) -> Result<Option<Vec<ClassSetProcedureSurfaceCandidateRow>>> {
        let limit = i64::try_from(max_rows.saturating_add(1))
            .map_err(|_| StoreError::new("class-set procedure surface family limit exceeds i64"))?;
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let raws = {
            let mut statement =
                tx.prepare_cached(CLASS_SET_PROCEDURE_SURFACE_FAMILY_SQL.as_str())?;
            let rows = statement.query_map(
                params![
                    key.procedure_lineage.as_slice(),
                    &key.owner_rel_path,
                    key.language.config_label(),
                    key.owner_storage_language_key.as_str(),
                    key.schema_version,
                    key.local_structure_digest.as_slice(),
                    key.behavior_read_digest.as_slice(),
                    limit,
                ],
                raw_surface_from_row,
            )?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        if raws.len() > max_rows {
            tx.commit()?;
            return Ok(None);
        }
        let rows = raws
            .into_iter()
            .map(surface_candidate)
            .collect::<Result<Vec<_>>>()?;
        tx.commit()?;
        Ok(Some(rows))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn class_set_procedure_surface_for_digest(
        &self,
        digest: ClassSetSummaryDigest,
    ) -> Result<Option<ClassSetProcedureSurfaceRow>> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let row = load_surface_for_digest(&tx, digest)?;
        tx.commit()?;
        Ok(row)
    }
}

fn surface_candidate(raw: RawSurface) -> Result<ClassSetProcedureSurfaceCandidateRow> {
    let (
        _,
        surface_digest,
        lineage,
        rel_path,
        blob_oid,
        storage_lang,
        lang,
        artifact_public,
        artifact_content,
        schema,
        local_structure,
        behavior,
        exact_behavior,
        exact_provenance,
        carrier_semantics,
        direct_calls,
        call_count,
        binding_count,
        entered_count,
        lexical_child_count,
        read_count,
        owner_parse_variant,
    ) = raw;
    validate_counts(
        call_count,
        binding_count,
        entered_count,
        lexical_child_count,
        read_count,
    )?;
    Ok(ClassSetProcedureSurfaceCandidateRow {
        surface_digest: digest(surface_digest, "surface digest")?,
        exact_provenance_digest: digest(exact_provenance, "exact provenance digest")?,
        header: surface_header(SurfaceHeaderFields {
            procedure_lineage: digest(lineage, "procedure lineage")?,
            owner_rel_path: rel_path,
            owner_storage_language_key: crate::analyzer::semantic::StorageLanguageKey::from_store(
                storage_lang,
            ),
            language: decode_language(&lang)?,
            schema_version: schema,
            local_structure_digest: local_structure,
            behavior_read_digest: behavior,
            owner_blob_oid: blob_oid,
            owner_parse_variant,
            artifact_public_identity: artifact_public,
            artifact_content_identity: artifact_content,
            exact_behavior_digest: exact_behavior,
            carrier_semantics_digest: carrier_semantics,
            direct_calls_digest: direct_calls,
        })?,
        call_count,
        binding_count,
        entered_count,
        lexical_child_count,
        read_count,
    })
}

fn validate_surface_for_publication(
    surface: &ClassSetProcedureSurfaceRow,
    cancellation: &CancellationToken,
) -> Result<()> {
    if *surface.surface_digest() != surface.canonical_surface_digest() {
        return Err(StoreError::new(
            "class-set procedure surface changed after canonical construction",
        ));
    }
    if !surface.has_valid_exact_provenance() {
        return Err(StoreError::new(
            "class-set procedure surface exact provenance changed after canonical construction",
        ));
    }
    ensure_not_cancelled(cancellation)
}

fn ensure_not_cancelled(cancellation: &CancellationToken) -> Result<()> {
    super::ensure_store_not_cancelled(
        cancellation,
        "class-set procedure surface publication cancelled",
    )
}

fn live_owner_blob_id(
    conn: &rusqlite::Connection,
    surface: &ClassSetProcedureSurfaceRow,
) -> Result<i64> {
    let key = &surface.header.key;
    super::live_class_set_owner_blob_id(
        conn,
        &super::BlobKey {
            oid: git2::Oid::from_str(&surface.header.owner_blob_oid)?,
            lang: key.owner_storage_language_key.as_str().to_owned(),
            variant: surface.header.owner_parse_variant,
        },
    )?
    .ok_or_else(|| StoreError::new("class-set procedure surface owner blob is absent"))
}

fn load_surface_for_digest(
    conn: &rusqlite::Connection,
    digest: ClassSetSummaryDigest,
) -> Result<Option<ClassSetProcedureSurfaceRow>> {
    load_surface_for_sql(
        conn,
        CLASS_SET_PROCEDURE_SURFACE_DIGEST_SQL.as_str(),
        digest,
    )
}

fn load_physical_surface_for_digest(
    conn: &rusqlite::Connection,
    digest: ClassSetSummaryDigest,
) -> Result<Option<ClassSetProcedureSurfaceRow>> {
    load_surface_for_sql(
        conn,
        CLASS_SET_PROCEDURE_SURFACE_PHYSICAL_DIGEST_SQL.as_str(),
        digest,
    )
}

fn load_surface_for_sql(
    conn: &rusqlite::Connection,
    sql: &str,
    digest: ClassSetSummaryDigest,
) -> Result<Option<ClassSetProcedureSurfaceRow>> {
    let raw = load_raw_surface(conn, sql, params![digest.as_slice()])?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    match load_surface(conn, raw) {
        Ok(surface) => Ok(Some(surface)),
        Err(error) if error.is_unsupported_read_key() => Ok(None),
        Err(error) => Err(error),
    }
}

type RawSurface = (
    i64,
    Vec<u8>,
    Vec<u8>,
    String,
    String,
    String,
    String,
    Vec<u8>,
    Vec<u8>,
    u32,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    usize,
    usize,
    usize,
    usize,
    usize,
    ParseVariant,
);

struct SurfaceHeaderFields {
    procedure_lineage: [u8; 32],
    owner_rel_path: String,
    owner_storage_language_key: crate::analyzer::semantic::StorageLanguageKey,
    language: Language,
    schema_version: u32,
    local_structure_digest: Vec<u8>,
    behavior_read_digest: Vec<u8>,
    owner_blob_oid: String,
    owner_parse_variant: ParseVariant,
    artifact_public_identity: Vec<u8>,
    artifact_content_identity: Vec<u8>,
    exact_behavior_digest: Vec<u8>,
    carrier_semantics_digest: Vec<u8>,
    direct_calls_digest: Vec<u8>,
}

fn surface_header(fields: SurfaceHeaderFields) -> Result<ClassSetProcedureSurfaceHeaderRow> {
    Ok(ClassSetProcedureSurfaceHeaderRow {
        key: ClassSetProcedureSurfaceKey {
            procedure_lineage: fields.procedure_lineage,
            owner_rel_path: fields.owner_rel_path,
            owner_storage_language_key: fields.owner_storage_language_key,
            language: fields.language,
            schema_version: fields.schema_version,
            local_structure_digest: digest(
                fields.local_structure_digest,
                "local structure digest",
            )?,
            behavior_read_digest: digest(fields.behavior_read_digest, "behavior read digest")?,
        },
        owner_blob_oid: fields.owner_blob_oid,
        owner_parse_variant: fields.owner_parse_variant,
        artifact_public_identity: digest(
            fields.artifact_public_identity,
            "artifact public identity",
        )?,
        artifact_content_identity: digest(
            fields.artifact_content_identity,
            "artifact content identity",
        )?,
        exact_behavior_digest: digest(fields.exact_behavior_digest, "exact behavior digest")?,
        carrier_semantics_digest: digest(
            fields.carrier_semantics_digest,
            "carrier semantics digest",
        )?,
        direct_calls_digest: digest(fields.direct_calls_digest, "direct calls digest")?,
    })
}

fn load_raw_surface(
    conn: &rusqlite::Connection,
    sql: &str,
    parameters: impl rusqlite::Params,
) -> Result<Option<RawSurface>> {
    conn.query_row(sql, parameters, raw_surface_from_row)
        .optional()
        .map_err(StoreError::from)
}

fn raw_surface_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawSurface> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
        row.get(17)?,
        row.get(18)?,
        row.get(19)?,
        row.get(20)?,
        row.get(21)?,
    ))
}

fn load_surface(
    conn: &rusqlite::Connection,
    raw: RawSurface,
) -> Result<ClassSetProcedureSurfaceRow> {
    let (
        id,
        stored_digest,
        lineage,
        rel_path,
        blob_oid,
        storage_lang,
        lang,
        artifact_public,
        artifact_content,
        schema,
        local_structure,
        behavior,
        exact_behavior,
        exact_provenance,
        carrier_semantics,
        direct_calls,
        call_count,
        binding_count,
        entered_count,
        lexical_count,
        read_count,
        owner_parse_variant,
    ) = raw;
    validate_counts(
        call_count,
        binding_count,
        entered_count,
        lexical_count,
        read_count,
    )?;
    let language = decode_language(&lang)?;
    super::class_set_jsonb::admit_and_validate(
        conn,
        "class_set_procedure_surfaces",
        "surface_id",
        id,
        &[
            ("calls_jsonb", 10, call_count),
            ("bindings_jsonb", 4, binding_count),
            ("entered_jsonb", 8, entered_count),
            ("lexical_children_jsonb", 7, lexical_count),
            ("reads_jsonb", 14, read_count),
        ],
        max_surface_jsonb_bytes(
            call_count,
            binding_count,
            entered_count,
            lexical_count,
            read_count,
        ),
    )?;
    let mut calls = load_calls(conn, id, call_count)?;
    let bindings = load_bindings(conn, id, binding_count)?;
    for (call_ordinal, statuses) in bindings {
        let call = calls
            .iter_mut()
            .find(|call| call.row.call_ordinal == call_ordinal)
            .ok_or_else(|| {
                StoreError::new("class-set procedure surface binding row references an absent call")
            })?;
        if statuses.len() != call.expected_bindings {
            return Err(StoreError::new(
                "class-set procedure surface per-call binding count disagrees",
            ));
        }
        call.row.binding_statuses = statuses;
    }
    let entered = load_entered(conn, id, entered_count)?;
    for (call_ordinal, rows) in entered {
        let call = calls
            .iter_mut()
            .find(|call| call.row.call_ordinal == call_ordinal)
            .ok_or_else(|| {
                StoreError::new("class-set procedure surface entered row references an absent call")
            })?;
        if rows.len() != call.expected_entered {
            return Err(StoreError::new(
                "class-set procedure surface per-call entered count disagrees",
            ));
        }
        call.row.entered = rows;
    }
    if calls.iter().any(|call| {
        call.expected_bindings != call.row.binding_statuses.len()
            || call.expected_entered != call.row.entered.len()
    }) {
        return Err(StoreError::new(
            "class-set procedure surface per-call child rows are absent",
        ));
    }
    let calls = calls.into_iter().map(|call| call.row).collect::<Vec<_>>();
    let lexical = load_lexical_children(conn, id, lexical_count)?;
    let reads = load_reads(conn, id, read_count)?;
    let actual_entered = calls.iter().map(|call| call.entered.len()).sum::<usize>();
    let actual_bindings = calls
        .iter()
        .map(|call| call.binding_statuses.len())
        .sum::<usize>();
    if [
        calls.len(),
        actual_bindings,
        actual_entered,
        lexical.len(),
        reads.len(),
    ] != [
        call_count,
        binding_count,
        entered_count,
        lexical_count,
        read_count,
    ] {
        return Err(StoreError::new(
            "class-set procedure surface child counts disagree",
        ));
    }
    reads.finish_with(|keys, digests| {
        let row = ClassSetProcedureSurfaceRow::try_new(
            surface_header(SurfaceHeaderFields {
                procedure_lineage: digest(lineage, "procedure lineage")?,
                owner_rel_path: rel_path,
                owner_storage_language_key:
                    crate::analyzer::semantic::StorageLanguageKey::from_store(storage_lang),
                language,
                schema_version: schema,
                local_structure_digest: local_structure,
                behavior_read_digest: behavior,
                owner_blob_oid: blob_oid,
                owner_parse_variant,
                artifact_public_identity: artifact_public,
                artifact_content_identity: artifact_content,
                exact_behavior_digest: exact_behavior,
                carrier_semantics_digest: carrier_semantics,
                direct_calls_digest: direct_calls,
            })?,
            calls,
            lexical,
            keys,
        )?;
        let computed_surface = row.surface_digest_with_reads(digests.iter().copied());
        let stored_digest = digest(stored_digest, "surface digest")?;
        if computed_surface != stored_digest {
            return Err(StoreError::new(
                "class-set procedure surface digest mismatch",
            ));
        }
        let computed_provenance = row.exact_provenance_for_surface(&computed_surface);
        let stored_exact_provenance = digest(exact_provenance, "exact provenance digest")?;
        if computed_provenance != stored_exact_provenance {
            return Err(StoreError::new(
                "class-set procedure surface exact provenance digest mismatch",
            ));
        }

        Ok(row)
    })
}

struct LoadedCall {
    row: ClassSetProcedureSurfaceCallRow,
    expected_bindings: usize,
    expected_entered: usize,
}

fn load_calls(conn: &rusqlite::Connection, id: i64, expected: usize) -> Result<Vec<LoadedCall>> {
    let mut statement = conn.prepare_cached(SURFACE_CALLS_SQL)?;
    let rows = statement.query_map(params![id, sql_limit(expected)?], |row| {
        Ok((
            row.get::<_, u32>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, Option<String>>(6)?,
            row.get::<_, Option<String>>(7)?,
            row.get::<_, usize>(8)?,
            row.get::<_, usize>(9)?,
        ))
    })?;
    rows.map(|row| {
        let (
            ordinal,
            uncovered,
            truncated,
            refinable,
            kind,
            status,
            capability,
            coverage,
            bindings,
            entered,
        ) = row?;
        let uncovered = decode_call_flag(uncovered, "has-uncovered-boundary")?;
        let truncated = decode_call_flag(truncated, "truncated")?;
        let refinable = decode_call_flag(refinable, "complete-receiver-hint-refinable")?;
        let status = decode_status(&status, capability.as_deref())?;
        let dispatch = match (kind.as_str(), coverage.as_deref()) {
            ("resolved", Some(coverage)) => ClassSetProcedureSurfaceDispatchRow::Resolved {
                status,
                coverage: decode_coverage(coverage)?,
            },
            ("unavailable", None) => ClassSetProcedureSurfaceDispatchRow::Unavailable { status },
            _ => {
                return Err(StoreError::new(
                    "class-set procedure surface dispatch shape is corrupt",
                ));
            }
        };
        Ok(LoadedCall {
            row: ClassSetProcedureSurfaceCallRow {
                call_ordinal: ordinal,
                has_uncovered_boundary: uncovered,
                truncated,
                complete_receiver_hint_refinable: refinable,
                dispatch,
                binding_statuses: Vec::new(),
                entered: Vec::new(),
            },
            expected_bindings: bindings,
            expected_entered: entered,
        })
    })
    .collect::<Result<Vec<_>>>()
    .and_then(|rows| {
        if rows.len() != expected {
            Err(StoreError::new(
                "class-set procedure surface call count disagrees",
            ))
        } else {
            Ok(rows)
        }
    })
}

fn load_bindings(
    conn: &rusqlite::Connection,
    id: i64,
    expected: usize,
) -> Result<Vec<(u32, Vec<ClassSetProcedureSurfaceStatusRow>)>> {
    let mut statement = conn.prepare_cached(SURFACE_BINDINGS_SQL)?;
    let rows = statement.query_map(params![id, sql_limit(expected)?], |row| {
        Ok((
            row.get::<_, u32>(0)?,
            row.get::<_, u32>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Option<String>>(3)?,
        ))
    })?;
    let mut grouped = Vec::<(u32, Vec<ClassSetProcedureSurfaceStatusRow>)>::new();
    for row in rows {
        let (call, ordinal, status, capability) = row?;
        let statuses = if grouped.last().is_some_and(|(current, _)| *current == call) {
            &mut grouped.last_mut().expect("group exists").1
        } else {
            grouped.push((call, Vec::new()));
            &mut grouped.last_mut().expect("group was inserted").1
        };
        if ordinal as usize != statuses.len() {
            return Err(StoreError::new(
                "class-set procedure surface binding ordinals are not dense",
            ));
        }
        statuses.push(decode_status(&status, capability.as_deref())?);
    }
    Ok(grouped)
}

struct ProcedureIdentityLabels {
    lineage: &'static str,
    public_identity: &'static str,
    content_identity: &'static str,
    local_structure: &'static str,
}

type RawProcedureIdentity = (Vec<u8>, String, String, Vec<u8>, Vec<u8>, Vec<u8>);

fn procedure_identity_row(
    (lineage, rel_path, lang, public, content, local): RawProcedureIdentity,
    labels: ProcedureIdentityLabels,
) -> Result<ClassSetProcedureIdentityRow> {
    Ok(ClassSetProcedureIdentityRow {
        procedure_lineage: digest(lineage, labels.lineage)?,
        rel_path,
        language: decode_language(&lang)?,
        artifact_public_identity: digest(public, labels.public_identity)?,
        artifact_content_identity: digest(content, labels.content_identity)?,
        local_structure_digest: digest(local, labels.local_structure)?,
    })
}

fn load_entered(
    conn: &rusqlite::Connection,
    id: i64,
    expected: usize,
) -> Result<Vec<(u32, Vec<ClassSetProcedureIdentityRow>)>> {
    let mut statement = conn.prepare_cached(SURFACE_ENTERED_SQL)?;
    let rows = statement.query_map(params![id, sql_limit(expected)?], |row| {
        Ok((
            row.get::<_, u32>(0)?,
            row.get::<_, u32>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Vec<u8>>(5)?,
            row.get::<_, Vec<u8>>(6)?,
            row.get::<_, Vec<u8>>(7)?,
        ))
    })?;
    let mut grouped = Vec::<(u32, Vec<ClassSetProcedureIdentityRow>)>::new();
    for row in rows {
        let (call, ordinal, lineage, rel_path, lang, public, content, local) = row?;
        let rows = if grouped.last().is_some_and(|(current, _)| *current == call) {
            &mut grouped.last_mut().expect("group exists").1
        } else {
            grouped.push((call, Vec::new()));
            &mut grouped.last_mut().expect("group was inserted").1
        };
        if ordinal as usize != rows.len() {
            return Err(StoreError::new(
                "class-set procedure surface entered ordinals are not dense",
            ));
        }
        rows.push(procedure_identity_row(
            (lineage, rel_path, lang, public, content, local),
            ProcedureIdentityLabels {
                lineage: "entered target lineage",
                public_identity: "entered target public identity",
                content_identity: "entered target content identity",
                local_structure: "entered target local structure digest",
            },
        )?);
    }
    Ok(grouped)
}

fn load_lexical_children(
    conn: &rusqlite::Connection,
    id: i64,
    expected: usize,
) -> Result<Vec<ClassSetProcedureIdentityRow>> {
    let mut statement = conn.prepare_cached(SURFACE_LEXICAL_CHILDREN_SQL)?;
    let rows = statement.query_map(params![id, sql_limit(expected)?], |row| {
        Ok((
            row.get::<_, u32>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, Vec<u8>>(4)?,
            row.get::<_, Vec<u8>>(5)?,
            row.get::<_, Vec<u8>>(6)?,
        ))
    })?;
    rows.enumerate()
        .map(|(expected, row)| {
            let (ordinal, lineage, rel_path, lang, public, content, local) = row?;
            if ordinal as usize != expected {
                return Err(StoreError::new(
                    "class-set procedure surface lexical ordinals are not dense",
                ));
            }
            procedure_identity_row(
                (lineage, rel_path, lang, public, content, local),
                ProcedureIdentityLabels {
                    lineage: "lexical child lineage",
                    public_identity: "lexical child public identity",
                    content_identity: "lexical child content identity",
                    local_structure: "lexical child local structure digest",
                },
            )
        })
        .collect()
}

fn load_reads(conn: &rusqlite::Connection, id: i64, expected: usize) -> Result<ReadKeyBatch> {
    let mut statement = conn.prepare_cached(SURFACE_READS_SQL)?;
    let mut rows = statement.query(params![id, sql_limit(expected)?])?;
    let mut reads = ReadKeyBatch::default();
    while let Some(row) = rows.next()? {
        let ordinal = row.get::<_, u32>(18)?;
        if ordinal as usize != reads.len() {
            return Err(StoreError::new(
                "class-set procedure surface read ordinals are not dense",
            ));
        }
        reads.push(row)?;
    }
    Ok(reads)
}

fn sql_limit(expected: usize) -> Result<i64> {
    i64::try_from(expected.saturating_add(1))
        .map_err(|_| StoreError::new("class-set procedure surface child limit exceeds i64"))
}

fn insert_surface(
    conn: &rusqlite::Connection,
    surface: &ClassSetProcedureSurfaceRow,
    blob_id: i64,
    cancellation: &CancellationToken,
) -> Result<()> {
    let header = &surface.header;
    let key = &header.key;
    let entered_count = surface
        .calls
        .iter()
        .map(|call| call.entered.len())
        .sum::<usize>();
    let binding_count = surface
        .calls
        .iter()
        .map(|call| call.binding_statuses.len())
        .sum::<usize>();
    conn.execute(
        "INSERT INTO class_set_procedure_surfaces(
           surface_digest,procedure_lineage,owner_rel_path,owner_blob_id,lang,
           artifact_public_identity,artifact_content_identity,schema_version,
           local_structure_digest,behavior_read_digest,exact_behavior_digest,
           exact_provenance_digest,carrier_semantics_digest,direct_calls_digest,call_count,binding_count,
           entered_count,lexical_child_count,read_count,completion,published_at
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,'complete',unixepoch())",
        params![
            surface.surface_digest().as_slice(),
            key.procedure_lineage.as_slice(),
            &key.owner_rel_path,
            blob_id,
            key.language.config_label(),
            header.artifact_public_identity.as_slice(),
            header.artifact_content_identity.as_slice(),
            key.schema_version,
            key.local_structure_digest.as_slice(),
            key.behavior_read_digest.as_slice(),
            header.exact_behavior_digest.as_slice(),
            surface.exact_provenance_digest().as_slice(),
            header.carrier_semantics_digest.as_slice(),
            header.direct_calls_digest.as_slice(),
            surface.calls.len(),
            binding_count,
            entered_count,
            surface.lexical_children.len(),
            surface.reads.len()
        ],
    )?;
    let id = conn.last_insert_rowid();
    let mut json_calls_jsonb = super::class_set_jsonb::JsonRows::default();
    let mut json_bindings_jsonb = super::class_set_jsonb::JsonRows::default();
    let (json_entered_jsonb, json_lexical_children_jsonb) =
        surface_identity_payloads(surface, cancellation)?;
    let mut json_reads_jsonb = super::class_set_jsonb::JsonRows::default();
    for call in &surface.calls {
        ensure_not_cancelled(cancellation)?;
        let (dispatch_kind, status, capability, coverage) = dispatch_columns(call.dispatch);
        json_calls_jsonb.push(
            &params![
                id,
                call.call_ordinal,
                call.has_uncovered_boundary,
                call.truncated,
                call.complete_receiver_hint_refinable,
                dispatch_kind,
                status,
                capability,
                coverage,
                call.binding_statuses.len(),
                call.entered.len()
            ][1..],
        )?;
        for (ordinal, binding_status) in call.binding_statuses.iter().enumerate() {
            ensure_not_cancelled(cancellation)?;
            let (status, capability) = status_columns(*binding_status);
            json_bindings_jsonb
                .push(&params![id, call.call_ordinal, ordinal, status, capability][1..])?;
        }
    }
    for (ordinal, read) in surface.reads.iter().enumerate() {
        ensure_not_cancelled(cancellation)?;
        let columns = ReadKeyColumns::of(read)?;
        json_reads_jsonb.push(
            &params![
                id,
                ordinal,
                columns.key_digest.as_slice(),
                columns.kind,
                columns.family,
                columns.languages,
                columns.rel_path,
                columns.name,
                columns.index_key,
                columns.blob_oid,
                columns.subject,
                columns.start_byte,
                columns.end_byte,
                columns.digest,
                columns.site_ordinal
            ][1..],
        )?;
    }
    json_calls_jsonb.publish(
        conn,
        "class_set_procedure_surfaces",
        "surface_id",
        id,
        "calls_jsonb",
    )?;
    json_bindings_jsonb.publish(
        conn,
        "class_set_procedure_surfaces",
        "surface_id",
        id,
        "bindings_jsonb",
    )?;
    json_entered_jsonb.publish(
        conn,
        "class_set_procedure_surfaces",
        "surface_id",
        id,
        "entered_jsonb",
    )?;
    json_lexical_children_jsonb.publish(
        conn,
        "class_set_procedure_surfaces",
        "surface_id",
        id,
        "lexical_children_jsonb",
    )?;
    json_reads_jsonb.publish(
        conn,
        "class_set_procedure_surfaces",
        "surface_id",
        id,
        "reads_jsonb",
    )?;
    enforce_surface_jsonb_bytes(conn, "surface_id", &id)?;
    Ok(())
}

fn surface_identity_payloads(
    surface: &ClassSetProcedureSurfaceRow,
    cancellation: &CancellationToken,
) -> Result<(
    super::class_set_jsonb::JsonRows,
    super::class_set_jsonb::JsonRows,
)> {
    let mut entered = super::class_set_jsonb::JsonRows::default();
    let mut lexical = super::class_set_jsonb::JsonRows::default();
    for call in &surface.calls {
        for (ordinal, target) in call.entered.iter().enumerate() {
            ensure_not_cancelled(cancellation)?;
            entered.push(params![
                call.call_ordinal,
                ordinal,
                target.procedure_lineage.as_slice(),
                &target.rel_path,
                target.language.config_label(),
                target.artifact_public_identity.as_slice(),
                target.artifact_content_identity.as_slice(),
                target.local_structure_digest.as_slice()
            ])?;
        }
    }
    for (ordinal, child) in surface.lexical_children.iter().enumerate() {
        ensure_not_cancelled(cancellation)?;
        lexical.push(params![
            ordinal,
            child.procedure_lineage.as_slice(),
            &child.rel_path,
            child.language.config_label(),
            child.artifact_public_identity.as_slice(),
            child.artifact_content_identity.as_slice(),
            child.local_structure_digest.as_slice()
        ])?;
    }
    Ok((entered, lexical))
}

fn refresh_surface_provenance(
    conn: &rusqlite::Connection,
    surface: &ClassSetProcedureSurfaceRow,
    blob_id: i64,
    cancellation: &CancellationToken,
) -> Result<()> {
    let (entered, lexical) = surface_identity_payloads(surface, cancellation)?;
    let entered = entered.encode()?;
    let lexical = lexical.encode()?;
    ensure_not_cancelled(cancellation)?;
    let changed = conn.execute(
        "UPDATE class_set_procedure_surfaces
         SET owner_blob_id=?2, artifact_public_identity=?3, artifact_content_identity=?4,
             exact_behavior_digest=?5, exact_provenance_digest=?6, published_at=unixepoch(),
             entered_jsonb=jsonb(?7), entered_jsonb_bytes=length(jsonb(?7)),
             lexical_children_jsonb=jsonb(?8), lexical_children_jsonb_bytes=length(jsonb(?8))
         WHERE surface_digest=?1 AND entered_count=?9 AND lexical_child_count=?10",
        params![
            surface.surface_digest().as_slice(),
            blob_id,
            surface.header.artifact_public_identity.as_slice(),
            surface.header.artifact_content_identity.as_slice(),
            surface.header.exact_behavior_digest.as_slice(),
            surface.exact_provenance_digest().as_slice(),
            entered,
            lexical,
            surface
                .calls
                .iter()
                .map(|call| call.entered.len())
                .sum::<usize>(),
            surface.lexical_children.len()
        ],
    )?;
    if changed != 1 {
        return Err(StoreError::new(
            "class-set procedure surface provenance refresh lost its row",
        ));
    }
    enforce_surface_jsonb_bytes(conn, "surface_digest", &surface.surface_digest().as_slice())?;
    Ok(())
}

/// JSONB holds the writer's integer 0 or 1, matching the CHECK the dropped
/// child tables carried. rusqlite's `bool` `FromSql` accepts any nonzero
/// integer, so decoding the integer and rejecting everything else is what
/// keeps a malformed flag from passing the shape and digest checks.
fn decode_call_flag(value: i64, field: &str) -> Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::corrupt(format!(
            "class-set procedure surface call {field} flag is corrupt: {value}"
        ))),
    }
}

fn decode_status(
    kind: &str,
    capability: Option<&str>,
) -> Result<ClassSetProcedureSurfaceStatusRow> {
    match (kind, capability) {
        ("complete", None) => Ok(ClassSetProcedureSurfaceStatusRow::Complete),
        ("ambiguous", None) => Ok(ClassSetProcedureSurfaceStatusRow::Ambiguous),
        ("unknown", None) => Ok(ClassSetProcedureSurfaceStatusRow::Unknown),
        ("unproven", None) => Ok(ClassSetProcedureSurfaceStatusRow::Unproven),
        ("unsupported", Some(label)) => SemanticCapability::ALL
            .into_iter()
            .find(|capability| capability.label() == label)
            .map(|capability| ClassSetProcedureSurfaceStatusRow::Unsupported { capability })
            .ok_or_else(|| StoreError::new("class-set procedure surface has unknown capability")),
        _ => Err(StoreError::new(
            "class-set procedure surface status shape is corrupt",
        )),
    }
}

fn dispatch_columns(
    dispatch: ClassSetProcedureSurfaceDispatchRow,
) -> (
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
) {
    match dispatch {
        ClassSetProcedureSurfaceDispatchRow::Resolved { status, coverage } => {
            let (status, capability) = status_columns(status);
            ("resolved", status, capability, Some(coverage.label()))
        }
        ClassSetProcedureSurfaceDispatchRow::Unavailable { status } => {
            let (status, capability) = status_columns(status);
            ("unavailable", status, capability, None)
        }
    }
}

fn decode_coverage(value: &str) -> Result<CandidateCoverage> {
    match value {
        "exhaustive" => Ok(CandidateCoverage::Exhaustive),
        "open" => Ok(CandidateCoverage::Open),
        _ => Err(StoreError::new(
            "class-set procedure surface coverage is corrupt",
        )),
    }
}

fn decode_language(label: &str) -> Result<Language> {
    super::canonical_language_label(label)
        .filter(|language| *language != Language::None)
        .ok_or_else(|| StoreError::new("class-set procedure surface language is corrupt"))
}

fn digest(bytes: Vec<u8>, field: &str) -> Result<[u8; 32]> {
    super::checked_fixed_digest(bytes).map_err(|length| {
        StoreError::new(format!(
            "class-set procedure surface {field} has {length} bytes"
        ))
    })
}

#[cfg(test)]
mod tests {
    use rusqlite::params;

    use super::*;
    use crate::analyzer::read_ledger::CallSiteLocator;
    use crate::analyzer::semantic::ids::StableDigest;
    use crate::analyzer::store::planner_statistics::tests::assert_pinned_query_uses_index;
    use crate::analyzer::store::test_adapters::{
        ephemeral_store_with_complete_python_blob, insert_complete_python_blob,
        stored_blob_cascade_costs,
    };
    use crate::hash::HashSet;
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

    const BLOB_A: &str = "1111111111111111111111111111111111111111";
    const BLOB_B: &str = "2222222222222222222222222222222222222222";

    fn bytes(value: u8) -> [u8; 32] {
        [value; 32]
    }

    fn store() -> AnalyzerStore {
        ephemeral_store_with_complete_python_blob(BLOB_A, 0)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5141: TypeScript class-set publication looked up the semantic label instead of the stored dialect"
    )]
    fn typescript_class_set_surface_publishes_under_its_storage_dialect() {
        let store = store();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'typescript:ts', 0)",
                params![BLOB_A],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blob_meta(
                   blob_id, lang, contains_tests, content_package, stored_unit_count,
                   range_count, signature_count, signature_metadata_count, supertype_count,
                   child_count, import_statement_count, type_identifier_count, is_complete
                 ) SELECT id, lang, 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1
                 FROM blobs WHERE blob_oid=?1 AND lang='typescript:ts'",
                params![BLOB_A],
            )
            .unwrap();
        }
        let original = surface(16);
        let mut header = original.header;
        header.key.language = Language::TypeScript;
        header.key.owner_storage_language_key =
            crate::analyzer::semantic::StorageLanguageKey::from_adapter("typescript:ts");
        header.key.owner_rel_path = "src/app.ts".to_owned();
        let expected = ClassSetProcedureSurfaceRow::try_new(
            header,
            original.calls,
            original.lexical_children,
            original.reads,
        )
        .unwrap();
        store
            .publish_class_set_procedure_surface(expected.clone(), &CancellationToken::new())
            .expect("a complete TypeScript dialect blob owns its class-set surface");
        assert_eq!(
            store
                .class_set_procedure_surface_for_digest(*expected.surface_digest())
                .unwrap(),
            Some(expected)
        );
    }

    #[test]
    fn the_surface_ledger_refuses_an_external_selection_read_explicitly() {
        // The surface read table admits only procedure-dispatch lookups, so the
        // external-selection key is refused when the row is built instead of
        // being dropped by a column projection.
        let original = surface(16);
        let mut reads = original.reads.clone();
        reads.push(ReadKey::lookup(
            LookupKind::ExternalSelection,
            LookupQuestion::ExternalSelection {
                question_digest: [7; 32],
            },
            StableDigest::from_array([8; 32]),
        ));
        let error = ClassSetProcedureSurfaceRow::try_new(
            original.header,
            original.calls,
            original.lexical_children,
            reads,
        )
        .expect_err("the surface ledger cannot hold an external-selection read");
        assert!(
            error.to_string().contains("non-procedure-dispatch read"),
            "{error}"
        );
    }

    #[test]
    fn surface_refuses_selected_language_inventory_read() {
        use crate::analyzer::read_ledger::{FactSubject, WorkspaceFactFamily};
        let original = surface(16);
        let mut reads = original.reads.clone();
        reads.push(ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::SelectedLanguageFileInventory,
                language: Language::JavaScript,
                subject: FactSubject::Whole,
            },
            StableDigest::sha256(b"selected-inventory"),
        ));
        let error = ClassSetProcedureSurfaceRow::try_new(
            original.header,
            original.calls,
            original.lexical_children,
            reads,
        )
        .expect_err("workspace facts cannot enter the dispatch-only surface codec");
        assert!(error.to_string().contains("non-procedure-dispatch read"));
    }

    fn cascade_rows(store: &AnalyzerStore, oid: &str) -> usize {
        stored_blob_cascade_costs(store, oid).0
    }

    fn identity(lineage: u8, public: u8, content: u8, local: u8) -> ClassSetProcedureIdentityRow {
        ClassSetProcedureIdentityRow {
            procedure_lineage: bytes(lineage),
            rel_path: format!("src/{lineage}.py"),
            language: Language::Python,
            artifact_public_identity: bytes(public),
            artifact_content_identity: bytes(content),
            local_structure_digest: bytes(local),
        }
    }

    fn surface(direct_calls: u8) -> ClassSetProcedureSurfaceRow {
        ClassSetProcedureSurfaceRow::try_new(
            ClassSetProcedureSurfaceHeaderRow {
                key: ClassSetProcedureSurfaceKey {
                    procedure_lineage: bytes(1),
                    owner_rel_path: "src/app.py".to_string(),
                    owner_storage_language_key:
                        crate::analyzer::semantic::StorageLanguageKey::from_adapter("python"),
                    language: Language::Python,
                    schema_version: 1,
                    local_structure_digest: bytes(2),
                    behavior_read_digest: bytes(3),
                },
                owner_blob_oid: BLOB_A.to_string(),
                owner_parse_variant: ParseVariant::Empty,
                artifact_public_identity: bytes(4),
                artifact_content_identity: bytes(5),
                exact_behavior_digest: bytes(18),
                carrier_semantics_digest: bytes(6),
                direct_calls_digest: bytes(direct_calls),
            },
            vec![ClassSetProcedureSurfaceCallRow {
                call_ordinal: 7,
                has_uncovered_boundary: false,
                truncated: false,
                complete_receiver_hint_refinable: true,
                dispatch: ClassSetProcedureSurfaceDispatchRow::Resolved {
                    status: ClassSetProcedureSurfaceStatusRow::Complete,
                    coverage: CandidateCoverage::Exhaustive,
                },
                binding_statuses: vec![
                    ClassSetProcedureSurfaceStatusRow::Complete,
                    ClassSetProcedureSurfaceStatusRow::Unknown,
                ],
                entered: vec![identity(8, 9, 10, 11)],
            }],
            vec![identity(12, 13, 14, 15)],
            vec![ReadKey::Lookup {
                kind: LookupKind::ProcedureDispatch,
                question: LookupQuestion::CallSite {
                    rel_path: Box::from("src/app.py"),
                    procedure: StableDigest::sha256(b"caller"),
                    site: CallSiteLocator { ordinal: 1 },
                },
                digest: StableDigest::sha256(b"dispatch"),
            }],
        )
        .unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10126: future read vocabulary made a procedure surface fail to load"
    )]
    fn unsupported_read_evidence_misses_only_its_procedure_surface() {
        for label in ["future_lookup", "procedure_dispatch:v2"] {
            let store = store();
            let affected = surface(16);
            let unaffected = surface(17);
            for row in [&affected, &unaffected] {
                store
                    .publish_class_set_procedure_surface(row.clone(), &CancellationToken::new())
                    .unwrap();
            }
            {
                let conn = store.conn.lock().unwrap();
                // A newer writer may admit a family this schema does not know.
                conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                conn.execute("UPDATE class_set_procedure_surfaces SET reads_jsonb=jsonb_set(reads_jsonb,'$[0][3]',?1), reads_jsonb_bytes=length(jsonb_set(reads_jsonb,'$[0][3]',?1)) WHERE surface_digest=?2", params![label, affected.surface_digest().as_slice()]).unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                    .unwrap();
            }
            assert_eq!(
                store
                    .class_set_procedure_surface_for_digest(*affected.surface_digest())
                    .unwrap(),
                None,
                "{label}"
            );
            assert_eq!(
                store
                    .class_set_procedure_surface_for_digest(*unaffected.surface_digest())
                    .unwrap(),
                Some(unaffected),
                "{label}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10126: unsupported reads bypassed surface child-count and content validation"
    )]
    fn unsupported_reads_do_not_hide_other_surface_corruption() {
        for damage in [
            "read_count=read_count+1",
            "direct_calls_digest=zeroblob(32)",
        ] {
            let store = store();
            let affected = surface(16);
            let surface_digest = *affected.surface_digest();
            store
                .publish_class_set_procedure_surface(affected, &CancellationToken::new())
                .unwrap();
            {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                conn.execute(
                    "UPDATE class_set_procedure_surfaces SET reads_jsonb=jsonb_set(reads_jsonb,'$[0][3]','future_lookup'), reads_jsonb_bytes=length(jsonb_set(reads_jsonb,'$[0][3]','future_lookup'))",
                    [],
                )
                .unwrap();
                conn.execute(
                    &format!("UPDATE class_set_procedure_surfaces SET {damage}"),
                    [],
                )
                .unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                    .unwrap();
            }
            assert!(
                store
                    .class_set_procedure_surface_for_digest(surface_digest)
                    .is_err(),
                "{damage}"
            );
        }
    }

    #[test]
    fn class_set_procedure_surface_round_trips_and_is_idempotent() {
        let store = store();
        let expected = surface(16);
        assert!(
            store
                .publish_class_set_procedure_surface(expected.clone(), &CancellationToken::new())
                .unwrap()
        );
        assert!(
            !store
                .publish_class_set_procedure_surface(expected.clone(), &CancellationToken::new())
                .unwrap()
        );
        assert_eq!(
            store
                .class_set_procedure_surface_for_digest(*expected.surface_digest())
                .unwrap(),
            Some(expected)
        );
    }

    #[test]
    fn class_set_procedure_surface_family_preserves_a_b_a_history() {
        let store = store();
        let a = surface(16);
        let b = surface(17);
        assert_ne!(a.surface_digest(), b.surface_digest());
        for row in [a.clone(), b.clone(), a.clone()] {
            store
                .publish_class_set_procedure_surface(row, &CancellationToken::new())
                .unwrap();
        }
        assert!(
            store
                .class_set_procedure_surface_candidates(&a.header.key, 1)
                .unwrap()
                .is_none()
        );
        let candidates = store
            .class_set_procedure_surface_candidates(&a.header.key, 2)
            .unwrap()
            .unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(
            candidates
                .iter()
                .map(|row| row.surface_digest)
                .collect::<HashSet<_>>(),
            [*a.surface_digest(), *b.surface_digest()]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn class_set_procedure_surface_refreshes_only_attachment_provenance_in_place() {
        let store = store();
        let original = surface(16);
        store
            .publish_class_set_procedure_surface(original.clone(), &CancellationToken::new())
            .unwrap();
        insert_complete_python_blob(&store, BLOB_B, 1);
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO analysis_epochs(lang,epoch,generation)
                 VALUES('python','next',1)",
                [],
            )
            .unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO class_set_summaries(
                   lookup_digest,procedure_lineage,owner_rel_path,owner_blob_id,lang,
                   artifact_public_identity,artifact_content_identity,schema_version,
                   semantics_digest,context_digest,behavior_read_digest,dependency_digest,
                   carrier_digest,field_slots_digest,entry_fact_ordinal,fact_count,exit_count,
                   reached_count,dependency_count,read_count,charge_count,completion,budget_mode,
                   output_digest,content_digest,published_at,root_surface_digest,direct_calls_digest)
                 SELECT randomblob(32),procedure_lineage,owner_rel_path,owner_blob_id,lang,
                        artifact_public_identity,artifact_content_identity,schema_version,
                        randomblob(32),randomblob(32),behavior_read_digest,randomblob(32),
                        carrier_semantics_digest,randomblob(32),0,1,1,0,0,0,1,
                        'complete','exhaustive',randomblob(32),randomblob(32),0,
                        surface_digest,direct_calls_digest
                 FROM class_set_procedure_surfaces WHERE surface_digest=?1",
                params![original.surface_digest().as_slice()],
            )
            .unwrap();
        }
        let b_rows_before_refresh = cascade_rows(&store, BLOB_B);
        let id = {
            let conn = store.conn.lock().unwrap();
            conn.query_row(
                "SELECT surface_id FROM class_set_procedure_surfaces WHERE surface_digest=?1",
                params![original.surface_digest().as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        let mut header = original.header.clone();
        header.owner_blob_oid = BLOB_B.to_string();
        header.artifact_public_identity = bytes(40);
        header.artifact_content_identity = bytes(41);
        header.exact_behavior_digest = bytes(46);
        let mut calls = original.calls.clone();
        calls[0].entered[0].artifact_public_identity = bytes(42);
        calls[0].entered[0].artifact_content_identity = bytes(43);
        let mut lexical = original.lexical_children.clone();
        lexical[0].artifact_public_identity = bytes(44);
        lexical[0].artifact_content_identity = bytes(45);
        let refreshed =
            ClassSetProcedureSurfaceRow::try_new(header, calls, lexical, original.reads.clone())
                .unwrap();
        assert_eq!(original.surface_digest(), refreshed.surface_digest());
        assert!(
            !store
                .publish_class_set_procedure_surface(refreshed.clone(), &CancellationToken::new())
                .unwrap()
        );
        assert_eq!(
            cascade_rows(&store, BLOB_B) - b_rows_before_refresh,
            10,
            "surface-owner mutation cost includes the surface graph and its cross-owner summary; folded JSONB families are charged by their declared counts (the fixture summary declares one exit and one charge)"
        );
        let conn = store.conn.lock().unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT surface_id FROM class_set_procedure_surfaces WHERE surface_digest=?1",
                params![original.surface_digest().as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            id
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM class_set_summaries", [], |row| {
                row.get::<_, usize>(0)
            })
            .unwrap(),
            1,
            "attachment refresh must not cascade a referencing summary"
        );
        assert_eq!(
            conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        drop(conn);
        assert_eq!(
            store
                .class_set_procedure_surface_for_digest(*original.surface_digest())
                .unwrap(),
            Some(refreshed)
        );
    }

    #[test]
    fn class_set_procedure_surface_fails_closed_on_corrupt_counts_and_cancellation() {
        let store = store();
        let expected = surface(16);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(
            store
                .publish_class_set_procedure_surface(expected.clone(), &cancelled)
                .is_err()
        );
        assert!(
            store
                .class_set_procedure_surface_for_digest(*expected.surface_digest())
                .unwrap()
                .is_none()
        );
        store
            .publish_class_set_procedure_surface(expected.clone(), &CancellationToken::new())
            .unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE class_set_procedure_surfaces SET entered_count=0
                 WHERE surface_digest=?1",
                params![expected.surface_digest().as_slice()],
            )
            .unwrap();
        }
        assert!(
            store
                .class_set_procedure_surface_for_digest(*expected.surface_digest())
                .is_err()
        );
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE class_set_procedure_surfaces SET entered_count=1
                 WHERE surface_digest=?1",
                params![expected.surface_digest().as_slice()],
            )
            .unwrap();
            // `$[0][3]` is the stored `complete_receiver_hint_refinable` flag,
            // written as 1. Decoding it as a bool would accept 2, and the digest
            // (computed from the normalized true) would not expose the damage.
            conn.execute(
                "UPDATE class_set_procedure_surfaces SET calls_jsonb=jsonb_set(calls_jsonb,'$[0][3]',2), calls_jsonb_bytes=length(jsonb_set(calls_jsonb,'$[0][3]',2))",
                [],
            )
            .unwrap();
        }
        assert!(
            store
                .class_set_procedure_surface_for_digest(*expected.surface_digest())
                .is_err(),
            "a call flag other than 0 or 1 must fail closed"
        );
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE class_set_procedure_surfaces SET calls_jsonb=jsonb_set(calls_jsonb,'$[0][3]',1), calls_jsonb_bytes=length(jsonb_set(calls_jsonb,'$[0][3]',1))",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE class_set_procedure_surfaces SET calls_jsonb=jsonb_set(calls_jsonb,'$[0][8]',1), calls_jsonb_bytes=length(jsonb_set(calls_jsonb,'$[0][8]',1))",
                [],
            )
            .unwrap();
        }
        assert!(
            store
                .class_set_procedure_surface_for_digest(*expected.surface_digest())
                .is_err()
        );
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE class_set_procedure_surfaces SET calls_jsonb=jsonb_set(calls_jsonb,'$[0][8]',2), calls_jsonb_bytes=length(jsonb_set(calls_jsonb,'$[0][8]',2))",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE class_set_procedure_surfaces SET bindings_jsonb=jsonb_insert(bindings_jsonb,'$[#]',json_array(0,2,'complete',NULL)), bindings_jsonb_bytes=length(jsonb_insert(bindings_jsonb,'$[#]',json_array(0,2,'complete',NULL)))",
                [],
            )
            .unwrap();
        }
        assert!(
            store
                .class_set_procedure_surface_for_digest(*expected.surface_digest())
                .is_err(),
            "expected+1 child loading must expose a hidden extra row"
        );
    }

    #[test]
    fn class_set_procedure_surface_semantic_comparison_and_digest_corruption_fail_closed() {
        let store = store();
        let original = surface(16);
        let mut changed_header = original.header.clone();
        changed_header.direct_calls_digest = bytes(99);
        let changed = ClassSetProcedureSurfaceRow::try_new(
            changed_header,
            original.calls.clone(),
            original.lexical_children.clone(),
            original.reads.clone(),
        )
        .unwrap();
        assert!(!original.has_same_semantic_surface(&changed));
        store
            .publish_class_set_procedure_surface(original.clone(), &CancellationToken::new())
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE class_set_procedure_surfaces SET direct_calls_digest=?1
                 WHERE surface_digest=?2",
                params![bytes(99).as_slice(), original.surface_digest().as_slice()],
            )
            .unwrap();
        assert!(
            store
                .class_set_procedure_surface_for_digest(*original.surface_digest())
                .is_err()
        );
        let mut forced_collision = changed;
        forced_collision.header.direct_calls_digest = original.header.direct_calls_digest;
        assert!(
            store
                .publish_class_set_procedure_surface(forced_collision, &CancellationToken::new())
                .is_err()
        );
    }

    #[test]
    fn class_set_procedure_surface_exact_provenance_fails_closed_on_runtime_and_store_corruption() {
        let store = store();
        let expected = surface(16);
        assert!(expected.has_valid_exact_provenance());

        let mut runtime_behavior_corruption = expected.clone();
        runtime_behavior_corruption.header.exact_behavior_digest = bytes(90);
        assert!(!runtime_behavior_corruption.has_valid_exact_provenance());
        assert!(
            store
                .publish_class_set_procedure_surface(
                    runtime_behavior_corruption,
                    &CancellationToken::new()
                )
                .is_err()
        );

        let mut runtime_child_corruption = expected.clone();
        runtime_child_corruption.calls[0].entered[0].artifact_content_identity = bytes(91);
        assert!(!runtime_child_corruption.has_valid_exact_provenance());

        store
            .publish_class_set_procedure_surface(expected.clone(), &CancellationToken::new())
            .unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE class_set_procedure_surfaces SET exact_behavior_digest=?1
                 WHERE surface_digest=?2",
                params![bytes(92).as_slice(), expected.surface_digest().as_slice()],
            )
            .unwrap();
        }
        let behavior_error = store
            .class_set_procedure_surface_for_digest(*expected.surface_digest())
            .unwrap_err();
        assert!(
            behavior_error.to_string().contains("exact provenance"),
            "{behavior_error}"
        );
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE class_set_procedure_surfaces
                 SET exact_behavior_digest=?1, exact_provenance_digest=?2
                 WHERE surface_digest=?3",
                params![
                    expected.header.exact_behavior_digest.as_slice(),
                    bytes(93).as_slice(),
                    expected.surface_digest().as_slice()
                ],
            )
            .unwrap();
        }
        let provenance_error = store
            .class_set_procedure_surface_for_digest(*expected.surface_digest())
            .unwrap_err();
        assert!(
            provenance_error.to_string().contains("exact provenance"),
            "{provenance_error}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#15587: surface scalar limits precede corrupt JSONB")]
    fn surface_jsonb_scalar_admission_and_corruption() {
        for (column, cap) in [
            ("call_count", MAX_CLASS_SET_SURFACE_CALLS),
            ("binding_count", MAX_CLASS_SET_SURFACE_BINDINGS),
            ("entered_count", MAX_CLASS_SET_SURFACE_ENTERED),
            (
                "lexical_child_count",
                MAX_CLASS_SET_SURFACE_LEXICAL_CHILDREN,
            ),
            ("read_count", MAX_CLASS_SET_SURFACE_READS),
        ] {
            let store = store();
            let expected = surface(16);
            store
                .publish_class_set_procedure_surface(expected.clone(), &CancellationToken::new())
                .unwrap();
            store
                .conn
                .lock()
                .unwrap()
                .execute_batch(&format!(
                    "PRAGMA ignore_check_constraints=ON; UPDATE class_set_procedure_surfaces
                 SET {column}={}, reads_jsonb=X'FF';",
                    cap + 1,
                ))
                .unwrap();
            let error = store
                .class_set_procedure_surface_for_digest(*expected.surface_digest())
                .unwrap_err();
            assert!(error.to_string().contains("exceeds"), "{column}: {error}");
        }
        for mutation in [
            "PRAGMA ignore_check_constraints=ON; UPDATE class_set_procedure_surfaces SET calls_jsonb=X'FF';",
            "UPDATE class_set_procedure_surfaces SET calls_jsonb=jsonb_set(calls_jsonb,'$[0][4]','future_dispatch'), calls_jsonb_bytes=length(jsonb_set(calls_jsonb,'$[0][4]','future_dispatch'));",
        ] {
            let store = store();
            let expected = surface(16);
            store
                .publish_class_set_procedure_surface(expected.clone(), &CancellationToken::new())
                .unwrap();
            assert_eq!(
                store
                    .class_set_procedure_surface_for_digest(*expected.surface_digest())
                    .unwrap(),
                Some(expected.clone())
            );
            store.conn.lock().unwrap().execute_batch(mutation).unwrap();
            assert!(
                store
                    .class_set_procedure_surface_for_digest(*expected.surface_digest())
                    .is_err()
            );
        }
    }

    #[test]
    fn class_set_procedure_surface_queries_seek_persisted_indexes() {
        for state in PlannerStatisticsState::BOTH {
            let store = store();
            let conn = store.conn.lock().unwrap();
            state.install(&conn);
            for (name, expected) in [
                (
                    "class_set_procedure_surface_family",
                    "class_set_procedure_surfaces_exact_family",
                ),
                (
                    "class_set_procedure_surface_digest",
                    "sqlite_autoindex_class_set_procedure_surfaces_1",
                ),
                ("class_set_procedure_surface_calls", "PRIMARY KEY"),
                ("class_set_procedure_surface_bindings", "PRIMARY KEY"),
                ("class_set_procedure_surface_entered", "PRIMARY KEY"),
                (
                    "class_set_procedure_surface_lexical_children",
                    "PRIMARY KEY",
                ),
                ("class_set_procedure_surface_reads", "PRIMARY KEY"),
            ] {
                assert_pinned_query_uses_index(&conn, state, name, expected, &["AUTOMATIC"]);
            }
        }
    }

    #[test]
    fn class_set_procedure_surface_children_cascade_with_owner_blob() {
        let store = store();
        store
            .publish_class_set_procedure_surface(surface(16), &CancellationToken::new())
            .unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        conn.execute(
            "DELETE FROM blobs WHERE blob_oid=?1 AND lang='python'",
            params![BLOB_A],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM class_set_procedure_surfaces",
                [],
                |row| { row.get::<_, usize>(0) }
            )
            .unwrap(),
            0,
            "class_set_procedure_surfaces did not cascade"
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, usize>(0)
            })
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
    }
}
