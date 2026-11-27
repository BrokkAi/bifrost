//! The owned Rust summary writer for scoped module inventory obligations.
use super::{Connection, Result, sql, walk::with_inventory_gaps};
use rusqlite::params;

const DECISIONS_SQL: &str = r#"
, subjects AS MATERIALIZED (
 SELECT DISTINCT gap_kind,subject
 FROM $stage.binding_inventory_decisions WHERE unit_key=?2
), mirror AS MATERIALIZED (
 SELECT gap.gap_kind,gap.subject,item.key AS element_ordinal,json(item.value) AS detail,
        row_number() OVER (
          PARTITION BY gap.gap_kind,gap.subject,json(item.value) ORDER BY item.key
        )-1 AS equal_ordinal
 FROM inventory_gaps gap
 CROSS JOIN json_each(CASE WHEN json_type(gap.detail,'$.evidence')='array'
                           THEN json_extract(gap.detail,'$.evidence')
                           ELSE json_array(json(gap.detail)) END) item
 WHERE EXISTS (
   SELECT 1 FROM subjects
   WHERE subjects.gap_kind=gap.gap_kind AND subjects.subject=gap.subject
 )
), placed AS MATERIALIZED (
 SELECT d.gap_id,placement.container_path,member.member_ordinal
 FROM $stage.binding_inventory_decisions d
 CROSS JOIN main.resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_blob
  ON member.summary_id=?1 AND member.rel_path=d.rel_path AND member.blob_id=d.blob_id
 CROSS JOIN main.rust_resolution_unit_summary_placement_attributes placement
  ON placement.summary_id=member.summary_id AND placement.module_path=d.source_placement
 AND placement.member_ordinal=member.member_ordinal AND placement.source_kind=member.source_role
 WHERE d.unit_key=?2 AND d.source_unit_key=?2
 GROUP BY d.gap_id HAVING count(*)=1
), attributed AS (
 SELECT d.*,m.element_ordinal,o.owner_handle,
        p.container_path,p.member_ordinal,
        CASE
         WHEN p.member_ordinal IS NOT NULL AND d.invocation_occurrence IS NOT NULL
          AND d.decided IN (0,1) AND d.replay_covered IN (0,1) THEN 'invocation'
         WHEN p.member_ordinal IS NOT NULL AND d.declaration_id IS NOT NULL THEN 'declaration'
         WHEN p.member_ordinal IS NOT NULL AND d.import_ordinal IS NOT NULL THEN 'import'
         WHEN d.blob_id IS NULL AND d.declaration_id IS NULL AND d.invocation_occurrence IS NULL
          AND d.import_ordinal IS NULL AND d.source_unit_key=?2 THEN 'module'
         ELSE 'unplaced'
        END AS source_kind
 FROM $stage.binding_inventory_decisions d
 CROSS JOIN mirror m ON m.gap_kind=d.gap_kind AND m.subject=d.subject
  AND m.detail=json(d.detail) AND m.equal_ordinal=d.equal_ordinal
 LEFT JOIN main.rust_resolution_unit_summary_binding_owners o
  ON o.summary_id=?1 AND o.module_path=d.module_path AND o.kind='module'
 LEFT JOIN placed p ON p.gap_id=d.gap_id
 WHERE d.unit_key=?2
)
INSERT INTO main.rust_summary_inventory_decisions(
 summary_id,inventory_owner_handle,module_path,gap_kind,mirror_subject,mirror_element_ordinal,
 scope_kind,subject_level,gap_namespace,source_namespace,source_unit_key,source_module_path,
 source_container_path,source_member_ordinal,source_kind,source_declaration_id,
 source_invocation_occurrence_id,source_import_ordinal,reason,boundary,decided,replay_covered,
 invocation_name,macro_name,invocation_origin,detail)
SELECT ?1,owner_handle,module_path,gap_kind,subject,element_ordinal,
       CASE WHEN owner_handle IS NULL OR source_kind='unplaced' THEN 'unattributed'
            -- Named cfg evidence applies in each namespace carried by its
            -- exact blocker links. Its legacy mirror has no namespace field.
            WHEN subject_level='binding' AND (gap_namespace IS NOT NULL OR
                 (gap_kind='unknown_activation' AND source_kind IN ('declaration','import')))
              THEN 'namespace_inventory'
            WHEN subject_level IS NOT 'binding' THEN 'module_inventory'
            ELSE 'unattributed' END,
       subject_level,gap_namespace,source_namespace,source_unit_key,source_module_path,
       CASE WHEN source_kind IN ('invocation','declaration','import') THEN container_path END,
       CASE WHEN source_kind IN ('invocation','declaration','import') THEN member_ordinal END,
       source_kind,
       CASE WHEN source_kind='declaration' THEN declaration_id END,
       CASE WHEN source_kind='invocation' THEN invocation_occurrence END,
       CASE WHEN source_kind='import' THEN import_ordinal END,
       reason,boundary,decided,replay_covered,invocation_name,macro_name,invocation_origin,
       jsonb(detail)
FROM attributed
"#;

// The association uses the same selected blocker tuple and ranking as its
// existing publication. Keep the count on the blocker even if the exact
// producer element could not be attached to the selected mirror.
const ORIGINS_SQL: &str = r#"
, origins AS MATERIALIZED (
 SELECT DISTINCT b.owner_handle,b.namespace,b.name,b.blocker_ordinal,o.gap_id
 FROM ranked b
 CROSS JOIN $stage.binding_blocker_origins o INDEXED BY $stage_index.binding_blocker_origins_blocker
  ON o.unit_key=?2 AND o.blocker_row_ordinal=b.row_ordinal
 WHERE b.evidence_unit_key=?2
)
"#;

const BLOCKERS_SQL: &str = r#"
INSERT INTO main.rust_resolution_unit_summary_binding_blockers(
 summary_id,owner_handle,namespace,name,reason,boundary,
 evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,
 evidence_member_ordinal,evidence_declaration_id,evidence_invocation_occurrence_id,
 evidence_import_ordinal,evidence_owner_handle,evidence_reason,evidence_name,evidence_namespace,
 evidence_occurrences,inventory_decision_count)
SELECT ?1,owner_handle,namespace,name,reason,boundary,
 evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,
 evidence_member_ordinal,evidence_declaration_id,evidence_invocation_occurrence_id,
 evidence_import_ordinal,evidence_owner_handle,evidence_reason,evidence_name,evidence_namespace,
 evidence_occurrences,CASE WHEN evidence_unit_key=?2 THEN COALESCE(
  NULLIF((SELECT count(DISTINCT origin.gap_id)
          FROM $stage.binding_blocker_origins AS origin
          INDEXED BY $stage_index.binding_blocker_origins_blocker
          WHERE origin.unit_key=?2 AND origin.blocker_row_ordinal=ranked.row_ordinal),0),
  CASE WHEN module_scope AND name='' THEN 0 END)
 END
FROM ranked
"#;

const LINKS_SQL: &str = r#"
, stored AS MATERIALIZED (
 SELECT decision_id,gap_kind,mirror_subject,json(detail) AS detail,
        row_number() OVER (
         PARTITION BY gap_kind,mirror_subject,json(detail) ORDER BY mirror_element_ordinal
        )-1 AS equal_ordinal
 FROM main.rust_summary_inventory_decisions WHERE summary_id=?1
)
INSERT INTO main.rust_summary_inventory_blocker_links
SELECT ?1,o.owner_handle,o.namespace,o.name,o.blocker_ordinal,s.decision_id
FROM origins o
CROSS JOIN $stage.binding_inventory_decisions d INDEXED BY $stage_index.binding_inventory_decisions_origin
 ON d.unit_key=?2 AND d.gap_id=o.gap_id
CROSS JOIN stored s ON s.gap_kind=d.gap_kind AND s.mirror_subject=d.subject
 AND s.detail=json(d.detail) AND s.equal_ordinal=d.equal_ordinal
"#;

const COVERAGE_SQL: &str = r#"
INSERT INTO main.rust_summary_inventory_name_coverage
SELECT ?1,o.owner_handle,c.namespace,c.name,c.complete,c.explicit_target_occurrences
FROM $stage.binding_name_coverage c
CROSS JOIN main.rust_resolution_unit_summary_binding_owners o
 ON o.summary_id=?1 AND o.module_path=c.module_path AND o.kind='module'
WHERE c.unit_key=?2
"#;

fn ranked_blockers_sql(blockers_sql: &str) -> String {
    format!(
        "WITH ranked AS MATERIALIZED (
         SELECT *, row_number() OVER (PARTITION BY owner_handle, namespace, name
             ORDER BY inventory_only, reason, boundary, evidence_unit_key,
                      evidence_module_path, evidence_kind, evidence_form,
                      evidence_member_ordinal, evidence_declaration_id,
                      evidence_invocation_occurrence_id, evidence_import_ordinal,
                      evidence_rel_path, evidence_key, row_ordinal) - 1 AS blocker_ordinal
         FROM ({blockers_sql}))"
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store::rust_unit_summaries) fn blockers_insert_sql(
    blockers_sql: &str,
) -> String {
    sql(&format!(
        "{} {BLOCKERS_SQL}",
        ranked_blockers_sql(blockers_sql)
    ))
}

pub(in crate::analyzer::store::rust_unit_summaries) fn write(
    conn: &Connection,
    summary_id: i64,
    key: &[u8],
    blockers_sql: &str,
) -> Result<usize> {
    let ranked = ranked_blockers_sql(blockers_sql);
    let mut written = 0;
    for statement in [
        sql(&with_inventory_gaps(DECISIONS_SQL)),
        sql(&format!("{ranked} {BLOCKERS_SQL}")),
        sql(&format!("{ranked} {ORIGINS_SQL} {LINKS_SQL}")),
        sql(COVERAGE_SQL),
    ] {
        written += conn
            .prepare_cached(&statement)?
            .execute(params![summary_id, key])?;
    }
    written += conn
        .prepare_cached("INSERT INTO main.rust_summary_inventory_seals VALUES(?1)")?
        .execute([summary_id])?;
    Ok(written)
}
