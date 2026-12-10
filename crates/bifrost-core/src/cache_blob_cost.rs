//! Typed row and payload costs for analyzer blob replacement and collection.

use std::sync::LazyLock;

use crate::definition_inventory::definition_inventory_withdrawal_rows;
use crate::gitblob::BlobKey;
use rusqlite::{Connection, OptionalExtension};

/// Admission bound for one opportunistic blob cascade (#14669).
///
/// Measured small deletes took 113 to 154 us per row, so 1,600 rows at the
/// upper observed rate fit about 250 ms. A 12.9-million-row replay took
/// about 24.8 us per row. The small-delete rate sizes the admission limit.
#[doc(hidden)]
pub const BACKGROUND_BLOB_ROW_LIMIT: usize = 1_600;

/// The typed row work estimate, or a sufficient lower bound for an oversized blob.
/// An unfinished publication cannot certify its own child counts. Summary
/// memberships can carry a large cascade outside the blob's manifests.
#[doc(hidden)]
pub fn background_blob_rows(
    conn: &Connection,
    blob_id: i64,
    key: &BlobKey,
    generation: i64,
) -> rusqlite::Result<Option<usize>> {
    static SQL: LazyLock<String> = LazyLock::new(|| {
        let complete = complete_blob_cascade_rows_sql("blob.id");
        // JSONB exits/reached no longer have fact foreign keys to probe.
        let class_set_probe_rows = "0";
        let python = PYTHON_BINDING_CASCADE_TABLES
            .iter()
            .map(|table| format!("(SELECT count(*) FROM {table} WHERE blob_id = blob.id)"))
            .collect::<Vec<_>>()
            .join(" + ");
        // unit_children's parent key has a direct seek. Checking and
        // cascading its child key can each visit every edge for a code unit.
        // On legacy cascade order, source imports and contexts can probe
        // projection ranges that have not yet been deleted. A cascading
        // export FK can read its range for both the check and the delete.
        format!(
            "WITH sizes AS (
               SELECT max(COALESCE(fragment.logical_rows, 0), COALESCE(ir.logical_rows, 0),
                          COALESCE(source.logical_rows, 0)) AS lower_bound,
                      fragment.publication_state AS fragment_state,
                      ir.publication_state AS ir_state,
                      source.publication_state AS source_state
               FROM blobs AS blob
               LEFT JOIN resolution_fragment_interiors AS fragment ON fragment.blob_id = blob.id
               LEFT JOIN semantic_ir_publications AS ir ON ir.blob_id = blob.id
               LEFT JOIN source_fact_manifests AS source ON source.blob_id = blob.id
               WHERE blob.id = ?1
             )
             SELECT CASE
               WHEN sizes.fragment_state = 'building' OR sizes.ir_state = 'building'
                 OR sizes.source_state = 'building' OR meta.is_complete = 0
                 OR (meta.source_facts_version IS NOT NULL AND sizes.source_state IS NULL)
                 THEN NULL
               WHEN sizes.lower_bound > ?2 THEN sizes.lower_bound
               WHEN EXISTS (SELECT 1 FROM resolution_unit_summary_members AS member
                            WHERE member.blob_id = blob.id) THEN NULL
               ELSE {complete} + {class_set_probe_rows}
               + COALESCE(2 * meta.stored_unit_count * meta.child_count, 0)
               + CASE WHEN sizes.source_state IS NULL THEN 0 ELSE
                   (SELECT COUNT(*) FROM source_imports WHERE blob_id = blob.id)
                   * (
                     (SELECT COUNT(*) FROM rust_exports WHERE blob_id = blob.id)
                     + (SELECT COUNT(*) FROM rust_import_targets WHERE blob_id = blob.id)
                     + (SELECT COUNT(*) FROM import_statements WHERE blob_id = blob.id)
                   )
                   + (SELECT COUNT(*) FROM source_rust_import_contexts WHERE blob_id = blob.id)
                   * (SELECT COUNT(*) FROM rust_import_targets WHERE blob_id = blob.id)
                 END
               + CASE WHEN blob.lang = 'python' THEN {python}
                   + (SELECT count(*) FROM python_member_operation_names
                      WHERE operation IN (SELECT id FROM python_member_operations
                                          WHERE blob_id = blob.id))
                 ELSE 0 END
               + (
                 WITH seeded_units(unit_id) AS MATERIALIZED (
                   SELECT unit_id FROM policy_units
                   WHERE seed_blob_id = blob.id AND lang = blob.lang
                 )
                 SELECT (SELECT count(*) FROM seeded_units)
                   + (SELECT count(*) FROM policy_unit_reads
                      WHERE unit_id IN (SELECT unit_id FROM seeded_units))
                   + (SELECT count(*) FROM policy_unit_snapshots
                      WHERE unit_id IN (SELECT unit_id FROM seeded_units))
                   + (SELECT count(*) FROM policy_evaluation_units
                      WHERE unit_id IN (SELECT unit_id FROM seeded_units))
               )
             END
             FROM blobs AS blob LEFT JOIN blob_meta AS meta ON meta.blob_id = blob.id
             CROSS JOIN sizes WHERE blob.id = ?1"
        )
    });
    let rows = conn
        .prepare_cached(&SQL)?
        .query_row((blob_id, BACKGROUND_BLOB_ROW_LIMIT), |row| row.get(0))
        .optional()
        .map(Option::flatten)?;
    rows.map(|rows: usize| {
        if rows > BACKGROUND_BLOB_ROW_LIMIT {
            return Ok(rows);
        }
        let inventory = definition_inventory_withdrawal_rows(
            conn,
            key,
            generation,
            blob_id,
            BACKGROUND_BLOB_ROW_LIMIT - rows,
        )?;
        Ok(rows.saturating_add(inventory))
    })
    .transpose()
}

// The Python binding publisher owns these rows separately from the generic
// resolution and source manifests. Operation names use the operation key.
const PYTHON_BINDING_CASCADE_TABLES: &[&str] = &[
    "python_binding_export_operations",
    "python_binding_guards",
    "python_binding_imports",
    "python_binding_predicates",
    "python_binding_site_guards",
    "python_binding_source",
    "python_import_module_operands",
    "python_member_annotations",
    "python_member_base_operands",
    "python_member_call_arguments",
    "python_member_class_keywords",
    "python_member_classes",
    "python_member_decorators",
    "python_member_member_roles",
    "python_member_operations",
    "python_member_parameters",
    "python_member_sites",
    "python_member_super_contexts",
    "python_member_super_members",
    "python_member_type_slots",
    "python_module_registry_writes",
    "python_package_path_extensions",
    "resolution_binding_directives",
    "resolution_binding_events",
    "resolution_binding_observations",
    "resolution_binding_scopes",
    "resolution_binding_slots",
];

// These are the projection rows written by insert_rust_fact_rows. Canonical
// source manifests explicitly exclude them. Integer coordinates and repeated
// language partition keys are not charged as semantic payload.
const RUST_PROJECTION_PAYLOAD_COLUMNS: &[(&str, &[&str])] = &[
    (
        "rust_exports",
        &["exported_name", "source_path", "imported_name"],
    ),
    (
        "rust_import_targets",
        &[
            "module_path",
            "bound_name",
            "imported_name",
            "visibility",
            "cfg_condition",
            "owner_module",
        ],
    ),
    ("rust_identifier_occurrences", &["identifier"]),
    ("source_rust_item_macros", &["macro_name", "decoration_cfg"]),
    ("rust_include_edges", &["relative_path", "file_name"]),
    (
        "rust_include_host_bindings",
        &["local_name", "module_specifier", "imported_name", "kind"],
    ),
];

/// The semantic IR head's `logical_rows` is the head plus every procedure row
/// (and the candidate-macro rows). The children go with the head through
/// `ON DELETE CASCADE`, and none has an internal foreign key, so the cascade
/// reads no per-child probe rows and the head is the one place this count
/// reads. A blob without a head counts zero.
fn semantic_ir_cascade_rows_sql(blob_id: &str) -> String {
    format!(
        "COALESCE((SELECT logical_rows FROM semantic_ir_publications WHERE blob_id = {blob_id}), 0)"
    )
}

#[doc(hidden)]
pub fn semantic_ir_cascade_payload_bytes_sql(blob_id: &str) -> String {
    format!(
        "COALESCE((SELECT payload_bytes FROM semantic_ir_publications WHERE blob_id = {blob_id}), 0)"
    )
}

#[doc(hidden)]
pub fn rust_projection_cascade_rows_sql(blob_id: &str) -> String {
    RUST_PROJECTION_PAYLOAD_COLUMNS
        .iter()
        .map(|(table, _)| format!("(SELECT COUNT(*) FROM {table} WHERE blob_id = {blob_id})"))
        .collect::<Vec<_>>()
        .join(" + ")
}

#[doc(hidden)]
pub fn rust_projection_cascade_payload_bytes_sql(blob_id: &str) -> String {
    RUST_PROJECTION_PAYLOAD_COLUMNS
        .iter()
        .map(|(table, columns)| {
            let bytes = columns
                .iter()
                .map(|column| format!("COALESCE(length(CAST({column} AS BLOB)),0)"))
                .collect::<Vec<_>>()
                .join(" + ");
            format!("COALESCE((SELECT SUM({bytes}) FROM {table} WHERE blob_id = {blob_id}),0)")
        })
        .collect::<Vec<_>>()
        .join(" + ")
}

// One whole-blob row authority for replacement and stale reclamation. The
// caller supplies the blob key expression; all three queries bind meta
// to that same blob. Headerless capsules own no parsed metadata rows.
#[doc(hidden)]
pub fn surface_cascade_payload_bytes_sql(blob_id: &str) -> String {
    format!(
        "COALESCE((SELECT SUM(length(CAST(producer_epoch AS BLOB)) + length(list_digest) + length(fingerprint)) FROM surface_sets WHERE blob_id = {blob_id}), 0)"
    )
}

pub(crate) fn rust_placement_root_route_cascade_rows_sql(blob_id: &str) -> String {
    let certificates = rust_placement_root_route_cascade_certificates_sql(blob_id);
    format!(
        "(SELECT COALESCE(SUM(1 + route_count), 0)
          FROM rust_placement_root_route_seals WHERE blob_id = {blob_id})
         + (SELECT COUNT(*) FROM rust_placement_root_route_seals seal INDEXED BY rust_placement_root_route_seals_blob
            CROSS JOIN rust_placement_root_route_selections selection INDEXED BY rust_placement_root_route_selections_product
             ON selection.summary_id=seal.summary_id AND selection.rel_path=seal.rel_path
              AND selection.blob_id=seal.blob_id AND selection.product_digest=seal.authority_digest
            WHERE seal.blob_id={blob_id})
         + (SELECT COUNT(*) FROM rust_placement_root_route_seals seal INDEXED BY rust_placement_root_route_seals_blob
            CROSS JOIN rust_placement_root_route_witnesses witness
             ON witness.summary_id=seal.summary_id AND witness.rel_path=seal.rel_path
              AND witness.blob_id=seal.blob_id AND witness.product_digest=seal.authority_digest
            WHERE seal.blob_id={blob_id})
         + (SELECT COUNT(*) FROM ({certificates}))"
    )
}

// One certificate can cover several products of the same blob. The seal
// deletion trigger revokes it once, so deduplicate by its complete primary key.
fn rust_placement_root_route_cascade_certificates_sql(blob_id: &str) -> String {
    format!(
        "SELECT DISTINCT publication.workspace_id,publication.lang,publication.generation,publication.revision,
                         publication.derivation_identity,publication.authority_digest
         FROM rust_placement_root_route_seals seal INDEXED BY rust_placement_root_route_seals_blob
         CROSS JOIN rust_placement_root_route_selections selection INDEXED BY rust_placement_root_route_selections_product
          ON selection.summary_id=seal.summary_id AND selection.rel_path=seal.rel_path
           AND selection.blob_id=seal.blob_id AND selection.product_digest=seal.authority_digest
         CROSS JOIN rust_placement_root_route_publications publication
          ON publication.workspace_id=selection.workspace_id AND publication.lang=selection.lang
           AND publication.generation=selection.generation AND publication.revision>=selection.valid_from
           AND (selection.valid_until IS NULL OR publication.revision<selection.valid_until)
         WHERE seal.blob_id={blob_id}"
    )
}

#[doc(hidden)]
pub fn rust_placement_root_route_cascade_payload_bytes_sql(blob_id: &str) -> String {
    let certificates = rust_placement_root_route_cascade_certificates_sql(blob_id);
    format!(
        "(SELECT COALESCE(SUM(payload_bytes), 0)
          FROM rust_placement_root_route_seals WHERE blob_id = {blob_id})
         + (SELECT COALESCE(SUM(length(CAST(selection.workspace_id AS BLOB)) + length(CAST(selection.lang AS BLOB))
                    + length(selection.unit_key) + length(CAST(selection.rel_path AS BLOB)) + length(selection.product_digest)),0)
            FROM rust_placement_root_route_seals seal INDEXED BY rust_placement_root_route_seals_blob
            CROSS JOIN rust_placement_root_route_selections selection INDEXED BY rust_placement_root_route_selections_product
             ON selection.summary_id=seal.summary_id AND selection.rel_path=seal.rel_path
              AND selection.blob_id=seal.blob_id AND selection.product_digest=seal.authority_digest
            WHERE seal.blob_id={blob_id})
         + (SELECT COALESCE(SUM(length(CAST(witness.rel_path AS BLOB)) + length(witness.product_digest)
                    + length(witness.consulted_unit_key) + length(CAST(witness.state AS BLOB))
                    + COALESCE(length(witness.summary_digest),0) + COALESCE(length(CAST(witness.edition AS BLOB)),0)
                    + COALESCE(length(witness.feature_projection_digest),0) + COALESCE(length(witness.unavailable_digest),0)),0)
            FROM rust_placement_root_route_seals seal INDEXED BY rust_placement_root_route_seals_blob
            CROSS JOIN rust_placement_root_route_witnesses witness
             ON witness.summary_id=seal.summary_id AND witness.rel_path=seal.rel_path
              AND witness.blob_id=seal.blob_id AND witness.product_digest=seal.authority_digest
            WHERE seal.blob_id={blob_id})
         + (SELECT COALESCE(SUM(length(CAST(workspace_id AS BLOB)) + length(CAST(lang AS BLOB))
                    + length(derivation_identity) + length(authority_digest)),0) FROM ({certificates}))"
    )
}

#[doc(hidden)]
pub fn complete_blob_cascade_rows_sql(blob_id: &str) -> String {
    let class_set_rows = class_set_summary_cascade_rows_sql(blob_id);
    let rust_projection_rows = rust_projection_cascade_rows_sql(blob_id);
    let semantic_ir_rows = semantic_ir_cascade_rows_sql(blob_id);
    let rust_placement_route_rows = rust_placement_root_route_cascade_rows_sql(blob_id);
    format!(
        "1 + CASE WHEN meta.blob_id IS NULL THEN
         COALESCE((SELECT logical_rows FROM resolution_fragment_interiors
           WHERE blob_id = {blob_id} AND publication_state = 'complete'), 0) ELSE
         {PARSED_BLOB_HEADER_ROWS_SQL}
           + (SELECT COUNT(*) FROM unit_signature_parameters AS parameters
              WHERE parameters.blob_id = meta.blob_id)
           + (SELECT COUNT(*) FROM code_unit_fq_segments AS fq_segments
              WHERE fq_segments.blob_id = meta.blob_id)
           + (SELECT COALESCE(SUM(row_count), 0) + COUNT(*)
              FROM blob_optional_fact_manifest AS manifest
              WHERE manifest.blob_id = meta.blob_id)
           + COALESCE((SELECT facts.logical_rows FROM source_fact_manifests AS facts
              WHERE facts.blob_id = meta.blob_id AND facts.publication_state = 'complete'), 0)
           + (SELECT COUNT(*) FROM blob_reference_fact_manifests AS reference_manifest
              WHERE reference_manifest.blob_id = meta.blob_id)
           + COALESCE((
               SELECT interior.logical_rows - CASE
                 WHEN meta.declaration_visibility_version IS NOT NULL
                 THEN interior.expected_declaration_visibility_property_count ELSE 0 END
               FROM resolution_fragment_interiors AS interior
               WHERE interior.blob_id = meta.blob_id
                 AND interior.publication_state = 'complete'
             ), 0)
           + (SELECT COUNT(*) FROM blob_payload_costs AS costs
              WHERE costs.blob_id = meta.blob_id) END
         + (SELECT COUNT(*) FROM module_member_mutation_facts WHERE blob_id = {blob_id})
         + (SELECT COUNT(*) FROM csharp_source_condition_symbols WHERE blob_id = {blob_id})
         + (SELECT COUNT(*) FROM csharp_undecided_chains WHERE blob_id = {blob_id})
         + {class_set_rows}
         + {rust_projection_rows}
         + {semantic_ir_rows}
         + {rust_placement_route_rows}
         + (SELECT COUNT(*) FROM surface_sets WHERE blob_id = {blob_id})
         + (SELECT COUNT(*) FROM surface_ids JOIN surface_sets USING(set_id) WHERE blob_id = {blob_id})
         + (SELECT COUNT(*) FROM workspace_resolution_content_roots WHERE blob_id = {blob_id})"
    )
}

pub(crate) const PARSED_BLOB_HEADER_ROWS_SQL: &str =
    "COALESCE(1 + meta.stored_unit_count + meta.range_count + meta.signature_count
       + meta.signature_metadata_count + meta.supertype_count + meta.child_count
       + meta.import_statement_count + meta.type_identifier_count, 0)";

#[derive(Clone, Copy)]
struct ClassSetCascadeChild {
    table: &'static str,
    payload_bytes: &'static str,
}

const CLASS_SET_SUMMARY_CASCADE_CHILDREN: [ClassSetCascadeChild; 4] = [
    ClassSetCascadeChild {
        table: "class_set_summary_facts",
        payload_bytes: "length(CAST(child_cost.fact_kind AS BLOB))
             + length(CAST(child_cost.source_kind AS BLOB))
             + COALESCE(length(child_cost.source_event_key), 0)
             + COALESCE(length(child_cost.carrier_key), 0)
             + COALESCE(length(child_cost.sink_event_key), 0)",
    },
    ClassSetCascadeChild {
        table: "class_set_summary_dependencies",
        payload_bytes: "length(child_cost.callee_procedure_lineage)
             + length(child_cost.callee_entry_selector_digest)
             + length(child_cost.expected_output_digest)
             + length(child_cost.consumed_child_lookup_digest)
             + length(CAST(child_cost.entry_kind AS BLOB))
             + COALESCE(length(child_cost.entry_carrier_key), 0)
             + COALESCE(length(child_cost.entry_source_behavior_digest), 0)",
    },
    ClassSetCascadeChild {
        table: "class_set_summary_dependency_sources",
        payload_bytes: "length(child_cost.source_event_digest)",
    },
    ClassSetCascadeChild {
        table: "class_set_summary_reads",
        payload_bytes: "length(child_cost.key_digest) + length(CAST(child_cost.kind AS BLOB))
             + COALESCE(length(CAST(child_cost.family AS BLOB)), 0)
             + COALESCE(length(CAST(child_cost.languages AS BLOB)), 0)
             + COALESCE(length(CAST(child_cost.rel_path AS BLOB)), 0)
             + COALESCE(length(CAST(child_cost.name AS BLOB)), 0)
             + COALESCE(length(child_cost.index_key), 0)
             + COALESCE(length(CAST(child_cost.blob_oid AS BLOB)), 0)
             + COALESCE(length(child_cost.subject), 0)
             + COALESCE(length(child_cost.digest), 0)",
    },
];

fn class_set_summary_cascade_rows_sql(blob_id: &str) -> String {
    let summary_predicate = class_set_summary_owner_or_surface_predicate("summary_cost", blob_id);
    let child_rows = CLASS_SET_SUMMARY_CASCADE_CHILDREN
        .map(|child| {
            format!(
                "(SELECT COUNT(*) FROM {table} AS child_cost
              JOIN class_set_summaries AS summary_cost
                ON summary_cost.summary_id = child_cost.summary_id
              WHERE {summary_predicate})",
                table = child.table,
            )
        })
        .join(" + ");
    let surface_child_rows = format!(
        "COALESCE((SELECT SUM(call_count + binding_count + entered_count + lexical_child_count + read_count)
          FROM class_set_procedure_surfaces AS surface_cost
          WHERE surface_cost.owner_blob_id = {blob_id}), 0)"
    );
    let root_result_rows = format!(
        "(SELECT COUNT(*) FROM class_set_finding_free_root_results AS root_result_cost
          WHERE root_result_cost.owner_blob_id = {blob_id})
         + COALESCE((SELECT SUM(row_count) FROM class_set_finding_free_root_results AS root_result_cost
            WHERE root_result_cost.owner_blob_id = {blob_id}), 0)"
    );
    format!(
        "(SELECT COUNT(*) FROM class_set_summaries AS summary_cost
          WHERE {summary_predicate}) + {child_rows}
          + COALESCE((SELECT SUM(exit_count + reached_count + charge_count)
             FROM class_set_summaries AS summary_cost WHERE {summary_predicate}), 0)
          + (SELECT COUNT(*) FROM class_set_procedure_surfaces AS surface_cost
             WHERE surface_cost.owner_blob_id = {blob_id}) + {surface_child_rows}
          + {root_result_rows}"
    )
}

#[doc(hidden)]
pub fn class_set_summary_cascade_payload_bytes_sql(blob_id: &str) -> String {
    let summary_predicate = class_set_summary_owner_or_surface_predicate("summary_cost", blob_id);
    let header = format!(
        "COALESCE((SELECT SUM(
            length(lookup_digest) + length(procedure_lineage)
            + length(CAST(owner_rel_path AS BLOB)) + length(CAST(lang AS BLOB))
            + length(artifact_public_identity) + length(artifact_content_identity)
            + length(semantics_digest) + length(context_digest)
            + length(behavior_read_digest) + length(dependency_digest)
            + length(carrier_digest) + length(field_slots_digest)
            + length(root_surface_digest)
            + length(direct_calls_digest)
            + length(CAST(completion AS BLOB)) + length(CAST(budget_mode AS BLOB))
            + length(output_digest) + length(content_digest)
            + exits_jsonb_bytes + reached_jsonb_bytes + charges_jsonb_bytes)
          FROM class_set_summaries AS summary_cost
          WHERE {summary_predicate}), 0)"
    );
    let child_payloads = CLASS_SET_SUMMARY_CASCADE_CHILDREN
        .map(|child| {
            format!(
                "COALESCE((SELECT SUM({payload}) FROM {table} AS child_cost
              JOIN class_set_summaries AS summary_cost
                ON summary_cost.summary_id = child_cost.summary_id
              WHERE {summary_predicate}), 0)",
                payload = child.payload_bytes,
                table = child.table,
            )
        })
        .join(" + ");
    let surface_header = format!(
        "COALESCE((SELECT SUM(
            length(surface_digest) + length(procedure_lineage)
            + length(CAST(owner_rel_path AS BLOB)) + length(CAST(lang AS BLOB))
            + length(artifact_public_identity) + length(artifact_content_identity)
            + length(local_structure_digest) + length(behavior_read_digest)
            + length(carrier_semantics_digest) + length(direct_calls_digest)
            + length(CAST(completion AS BLOB)))
          FROM class_set_procedure_surfaces AS surface_cost
          WHERE surface_cost.owner_blob_id = {blob_id}), 0)"
    );
    let surface_child_payloads = format!(
        "COALESCE((SELECT SUM(calls_jsonb_bytes + bindings_jsonb_bytes + entered_jsonb_bytes
             + lexical_children_jsonb_bytes + reads_jsonb_bytes)
          FROM class_set_procedure_surfaces AS surface_cost
          WHERE surface_cost.owner_blob_id = {blob_id}), 0)"
    );
    let root_result_header = format!(
        "COALESCE((SELECT SUM(
            length(root_public_digest) + length(CAST(owner_rel_path AS BLOB))
            + length(CAST(lang AS BLOB)) + length(CAST(completion AS BLOB))
            + length(content_digest))
          FROM class_set_finding_free_root_results AS root_result_cost
          WHERE root_result_cost.owner_blob_id = {blob_id}), 0)"
    );
    let root_result_children = format!(
        "COALESCE((SELECT SUM(rows_jsonb_bytes)
          FROM class_set_finding_free_root_results AS root_result_cost
          WHERE root_result_cost.owner_blob_id = {blob_id}), 0)"
    );
    format!(
        "{header} + {child_payloads} + {surface_header} + {surface_child_payloads}
         + {root_result_header} + {root_result_children}"
    )
}

fn class_set_summary_owner_or_surface_predicate(summary: &str, blob_id: &str) -> String {
    format!(
        "({summary}.owner_blob_id = {blob_id}
          OR {summary}.root_surface_digest IN (
            SELECT surface_cost.surface_digest
            FROM class_set_procedure_surfaces AS surface_cost
            WHERE surface_cost.owner_blob_id = {blob_id}
          ))"
    )
}
