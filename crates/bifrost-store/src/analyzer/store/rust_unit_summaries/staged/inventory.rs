//! The owned Rust summary writer for scoped module inventory obligations.
use super::{Connection, Result, sql, walk::with_inventory_gaps};
use rusqlite::params;

// Each producer element of a gap is one mirror row, keyed by the element's canonical
// text. Only gaps that have stage decisions get mirror rows. A NULL kind, subject or
// element never matched a decision.
const MIRROR_SQL: &str = r#"
, subjects AS MATERIALIZED (
 SELECT DISTINCT gap_kind,subject
 FROM $stage.binding_inventory_decisions WHERE unit_key=?2
)
INSERT INTO $stage.inventory_mirror(unit_key,gap_kind,subject,detail,element_ordinal)
SELECT ?2,gap.gap_kind,gap.subject,item.value,item.key
FROM inventory_gaps gap
CROSS JOIN json_each(CASE WHEN json_type(gap.detail,'$.evidence')='array'
                          THEN json_extract(gap.detail,'$.evidence')
                          ELSE json_array(json(gap.detail)) END) item
WHERE gap.gap_kind IS NOT NULL AND gap.subject IS NOT NULL AND item.value IS NOT NULL
 AND EXISTS (
   SELECT 1 FROM subjects
   WHERE subjects.gap_kind=gap.gap_kind AND subjects.subject=gap.subject
 )
"#;

// Rank each element among the identical ones of its gap. The mirror is read in its
// primary key order, which is already the partition and rank order, so the window
// sorts nothing; the ranked table is keyed by that rank, so a stage decision finds its
// element with one seek however many identical elements the gap holds.
const MIRROR_RANK_SQL: &str = r#"
INSERT INTO $stage.inventory_mirror_ranked(
 unit_key,gap_kind,subject,detail,equal_ordinal,element_ordinal)
SELECT unit_key,gap_kind,subject,detail,
       row_number() OVER (PARTITION BY gap_kind,subject,detail ORDER BY element_ordinal)-1,
       element_ordinal
FROM $stage.inventory_mirror WHERE unit_key=?2
"#;

// Every stage decision that matches a mirror element becomes one stored decision. The
// k-th stage decision with a given kind, subject and text takes the k-th mirror
// element with that text. Its id is assigned now and kept by gap id in the temp map,
// so the decision rows and the blocker links need no second match.
const DECISION_IDS_SQL: &str = r#"
INSERT INTO $stage.inventory_decision_ids(unit_key,gap_id,decision_id,element_ordinal)
SELECT ?2,d.gap_id,
       COALESCE((SELECT max(decision_id) FROM main.rust_summary_inventory_decisions),0)
        + row_number() OVER (ORDER BY d.row_ordinal),
       m.element_ordinal
FROM $stage.binding_inventory_decisions d
CROSS JOIN $stage.inventory_mirror_ranked m
 ON m.unit_key=?2 AND m.gap_kind=d.gap_kind AND m.subject=d.subject AND m.detail=json(d.detail)
 AND m.equal_ordinal=d.equal_ordinal
WHERE d.unit_key=?2
"#;

const DECISIONS_SQL: &str = r#"
WITH placed AS MATERIALIZED (
 SELECT source.rel_path,source.blob_id,source.source_placement,
        placement.container_path,member.member_ordinal
 FROM (SELECT DISTINCT rel_path,blob_id,source_placement
       FROM $stage.binding_inventory_decisions
       WHERE unit_key=?2 AND source_unit_key=?2) source
 CROSS JOIN main.resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_blob
  ON member.summary_id=?1 AND member.rel_path=source.rel_path AND member.blob_id=source.blob_id
 CROSS JOIN main.rust_resolution_unit_summary_placement_attributes_surface placement
  ON placement.summary_id=member.summary_id AND placement.module_path=source.source_placement
 AND placement.member_ordinal=member.member_ordinal AND placement.source_kind=member.source_role
 GROUP BY source.rel_path,source.blob_id,source.source_placement HAVING count(*)=1
), attributed AS (
 SELECT d.*,ids.decision_id,ids.element_ordinal,o.owner_handle,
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
 CROSS JOIN $stage.inventory_decision_ids ids ON ids.unit_key=?2 AND ids.gap_id=d.gap_id
 LEFT JOIN main.rust_resolution_unit_summary_binding_owners o
  ON o.summary_id=?1 AND o.module_path=d.module_path AND o.kind='module'
 LEFT JOIN placed p ON d.source_unit_key=?2 AND p.rel_path=d.rel_path
  AND p.blob_id=d.blob_id AND p.source_placement=d.source_placement
 WHERE d.unit_key=?2
)
INSERT INTO main.rust_summary_inventory_decisions(
 decision_id,summary_id,inventory_owner_handle,module_path,gap_kind,mirror_subject,mirror_element_ordinal,
 scope_kind,subject_level,gap_namespace,source_namespace,source_unit_key,source_module_path,
 source_container_path,source_member_ordinal,source_kind,source_declaration_id,
 source_invocation_occurrence_id,source_import_ordinal,reason,boundary,decided,replay_covered,
 invocation_name,macro_name,invocation_origin,detail)
SELECT decision_id,?1,owner_handle,module_path,gap_kind,subject,element_ordinal,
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
INSERT INTO main.rust_summary_inventory_blocker_links
SELECT ?1,o.owner_handle,o.namespace,o.name,o.blocker_ordinal,ids.decision_id
FROM origins o
CROSS JOIN $stage.inventory_decision_ids ids ON ids.unit_key=?2 AND ids.gap_id=o.gap_id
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

/// The statements that write the unit's decisions, in execution order. The first one
/// reads the gap stream.
#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store::rust_unit_summaries) fn decision_statements() -> Vec<String> {
    vec![
        sql(&with_inventory_gaps(MIRROR_SQL)),
        sql(MIRROR_RANK_SQL),
        sql(DECISION_IDS_SQL),
        sql(DECISIONS_SQL),
    ]
}

pub(in crate::analyzer::store::rust_unit_summaries) fn write(
    conn: &Connection,
    summary_id: i64,
    key: &[u8],
    blockers_sql: &str,
) -> Result<usize> {
    let ranked = ranked_blockers_sql(blockers_sql);
    // Numbering the decisions stores nothing in the summary. The scratch tables are
    // empty for this unit: staging the attempt cleared them.
    conn.prepare_cached(&sql(&with_inventory_gaps(MIRROR_SQL)))?
        .execute(params![summary_id, key])?;
    conn.prepare_cached(&sql(MIRROR_RANK_SQL))?
        .execute(params![summary_id, key])?;
    // Global max(decision_id) is temporary until #16062 P4.
    super::super::with_writer_main_reads(
        &[super::super::MainReadRule {
            table: "rust_summary_inventory_decisions",
            columns: Some(&["", "decision_id"]),
        }],
        || {
            Ok(conn
                .prepare_cached(&sql(DECISION_IDS_SQL))?
                .execute(params![summary_id, key])?)
        },
    )?;
    // The mirrors hold every element text of the unit and are not read again. The
    // pass file reuses their pages for the next unit.
    for statement in [
        "DELETE FROM $stage.inventory_mirror WHERE unit_key=?1",
        "DELETE FROM $stage.inventory_mirror_ranked WHERE unit_key=?1",
    ] {
        conn.prepare_cached(&sql(statement))?.execute([key])?;
    }
    let mut written = 0;
    use super::super::{MainReadRule, with_writer_insert};
    const PLACEMENT: MainReadRule = MainReadRule {
        table: "rust_resolution_unit_summary_placement_attributes_surface",
        columns: None,
    };
    const OWNERS: MainReadRule = MainReadRule {
        table: "rust_resolution_unit_summary_binding_owners",
        columns: None,
    };
    const MEMBERS: MainReadRule = MainReadRule {
        table: "resolution_unit_summary_members",
        columns: Some(&[
            "summary_id",
            "rel_path",
            "blob_id",
            "member_ordinal",
            "source_role",
        ]),
    };
    for (target, statement, readback) in [
        (
            "rust_summary_inventory_decisions",
            sql(DECISIONS_SQL),
            &[PLACEMENT, OWNERS, MEMBERS] as &'static [MainReadRule],
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            sql(&format!("{ranked} {BLOCKERS_SQL}")),
            &[PLACEMENT, MEMBERS] as &'static [MainReadRule],
        ),
        (
            "rust_summary_inventory_blocker_links",
            sql(&format!("{ranked} {ORIGINS_SQL} {LINKS_SQL}")),
            &[PLACEMENT, MEMBERS] as &'static [MainReadRule],
        ),
        (
            "rust_summary_inventory_name_coverage",
            sql(COVERAGE_SQL),
            &[OWNERS] as &'static [MainReadRule],
        ),
    ] {
        written += with_writer_insert(target, readback, || {
            Ok(conn
                .prepare_cached(&statement)?
                .execute(params![summary_id, key])?)
        })?;
    }
    // The blocker links were the last reader of the id map.
    conn.prepare_cached(&sql(
        "DELETE FROM $stage.inventory_decision_ids WHERE unit_key=?1",
    ))?
    .execute([key])?;
    written += with_writer_insert("rust_summary_inventory_seals", &[], || {
        Ok(conn
            .prepare_cached("INSERT INTO main.rust_summary_inventory_seals VALUES(?1)")?
            .execute([summary_id])?)
    })?;
    Ok(written)
}
