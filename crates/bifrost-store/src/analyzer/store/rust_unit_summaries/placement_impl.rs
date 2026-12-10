//! Current-worker coordinate translation for the Rust placement and impl cut.
use super::{Connection, MainReadRule, Result, params, with_writer_insert, with_writer_main_reads};
use crate::analyzer::store::surface_relations;

pub(super) fn stage_owners(conn: &Connection, summary_id: i64) -> Result<()> {
    with_writer_main_reads(
        &[
            MainReadRule {
                table: "rust_summary_coordinate_families",
                columns: Some(&["summary_id", "family"]),
            },
            MainReadRule {
                table: "resolution_unit_summaries",
                columns: Some(&["summary_id"]),
            },
        ],
        || {
            Ok(conn.execute(
                "DELETE FROM main.rust_summary_coordinate_families
         WHERE summary_id=?1 AND family='placement_impl'",
                [summary_id],
            )?)
        },
    )?;
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS rust_placement_impl_owners (
           summary_id INTEGER NOT NULL, member_ordinal INTEGER NOT NULL,
           rel_path TEXT NOT NULL, source_role TEXT NOT NULL, current_blob_id INTEGER NOT NULL,
           set_id INTEGER, PRIMARY KEY(summary_id, member_ordinal)
         ) WITHOUT ROWID, STRICT;
         DELETE FROM temp.rust_placement_impl_owners;",
    )?;
    with_writer_main_reads(
        &[
            MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&[
                    "summary_id",
                    "member_ordinal",
                    "rel_path",
                    "source_role",
                    "blob_id",
                ]),
            },
            MainReadRule {
                table: "surface_sets",
                columns: Some(&["set_id", "blob_id", "list_digest"]),
            },
        ],
        || {
            Ok(conn.prepare_cached(
        "INSERT INTO temp.rust_placement_impl_owners
         SELECT member.summary_id, member.member_ordinal, member.rel_path, member.source_role,
                member.blob_id, sets.set_id
           FROM main.resolution_unit_summary_members AS member
           LEFT JOIN main.surface_sets AS sets ON sets.blob_id=member.blob_id AND sets.list_digest=?2
          WHERE member.summary_id=?1",
    )?
    .execute(params![summary_id, surface_relations::surface_list_digest("rust").as_slice()])?)
        },
    )?;
    Ok(())
}

pub(super) fn seal(conn: &Connection, summary_id: i64) -> Result<usize> {
    let written = with_writer_insert("rust_summary_coordinate_families", &[], || {
        Ok(conn
            .prepare_cached(
                "INSERT INTO main.rust_summary_coordinate_families(summary_id, family, list_digest)
         VALUES(?1, 'placement_impl', ?2)",
            )?
            .execute(params![
                summary_id,
                surface_relations::surface_list_digest("rust").as_slice()
            ])?)
    })?;
    conn.execute("DELETE FROM temp.rust_placement_impl_owners", [])?;
    Ok(written)
}

// A missing map for a non-null coordinate violates the destination CHECK.
// Keep an actual optional coordinate NULL so its absence is distinguishable.
pub(super) fn ordinal(member: &str, space: u32, dense: &str) -> String {
    format!(
        "CASE WHEN ({dense}) IS NOT NULL THEN COALESCE((
           SELECT ids.surface_ordinal FROM temp.rust_placement_impl_owners AS owner
           CROSS JOIN main.surface_ids AS ids ON ids.set_id=owner.set_id
               AND ids.id_space={space} AND ids.dense_id=({dense})
           WHERE owner.summary_id=?1 AND owner.member_ordinal=({member})), -1) END"
    )
}

pub(super) fn enum_ordinal(member: &str, blob: &str, node: &str) -> String {
    let definition = format!(
        "(SELECT properties.definition_semantic_key
          FROM main.resolution_member_scope_properties AS properties
          WHERE properties.blob_id={blob} AND properties.scope_kind='type_body'
            AND properties.scope_head_node_key={node})"
    );
    let ordinal = ordinal(member, 1, &definition);
    format!("CASE WHEN {node} IS NOT NULL THEN COALESCE(({ordinal}), -1) END")
}

// Fresh publication uses the same member blobs as the staged coordinate map.
// Seek that publication's blob index before ranking its authored paths.
pub(in crate::analyzer::store) const EXPORT_MEMBER_SQL: &str =
    "SELECT owner.member_ordinal
       FROM main.resolution_unit_summary_members AS owner
       INDEXED BY resolution_unit_summary_members_blob
      WHERE owner.summary_id=?1 AND owner.blob_id=?2
      ORDER BY NOT EXISTS (
        SELECT 1 FROM main.rust_resolution_unit_summary_placement_attributes_surface AS placement
        WHERE placement.summary_id=owner.summary_id AND placement.member_ordinal=owner.member_ordinal
          AND placement.module_path=?3),
        owner.rel_path, owner.source_role, owner.member_ordinal
      LIMIT 1";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::{
        AnalyzerStore, REVISIONED_WORKSPACE_VIEWS_SQL, clear_selected_rust_units_for_test,
        insert_carried_rust_placement_fixture, insert_selected_rust_placement_fixture,
        planner_statistics::pinned_plans::{pinned_queries, prepare_pin_context},
        register_selected_summary_generation, replace_selected_rust_summary_id_for_test,
        sealed_families::Fixture,
        select_historical_rust_placement_fixture,
    };
    use brokk_bifrost_test_macros::hardwon;

    // The coordinate test deliberately mutates its hand-authored source rows
    // later. Populate the publication authority used by the real surface gate,
    // while keeping those mutations local to this fixture connection.
    fn seed_surface_authority(conn: &Connection, blob: i64) {
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            crate::analyzer::Language::Rust,
        );
        let epoch = super::super::super::resolution::resolution_bundle_epoch(
            crate::analyzer::Language::Rust,
        );
        conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version) VALUES(?1,'rust',0,'',0,0,0,0,0,0,0,0,1,?2)",params![blob,identity.facts_version]).unwrap();
        conn.execute("INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(?1,1,0,0,200,0,2,4,0,1,1,1,1,0,0,1)",[blob]).unwrap();
        // This hand-authored coordinate fixture does not model full source
        // accounting; the real readiness view still checks these headers.
        conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state,native_bridge_count) VALUES(?1,?2,?3,200,0,0,0,0,0,0,1,0,'complete',1)",params![blob,identity.facts_version,identity.witness.as_ref().map(|w| w.as_slice())]).unwrap();
        conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'rust','rust',?2,zeroblob(32),0,1,0,'complete')",params![blob,epoch]).unwrap();
    }

    #[test]
    #[hardwon(
        "#11173: carried placements and impl endpoints must resolve through the verified selected attachment"
    )]
    fn carried_and_fresh_coordinates_read_the_selected_spans() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = Fixture::new(&conn);
        let _generation = register_selected_summary_generation(&conn).unwrap();
        conn.execute(
            "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('rust','fixture',1)",
            [],
        )
        .unwrap();
        conn.execute_batch(REVISIONED_WORKSPACE_VIEWS_SQL).unwrap();
        surface_relations::create_summary_translation_views(&conn).unwrap();
        conn.execute_batch(r#"PRAGMA foreign_keys=OFF;
INSERT INTO blobs(id,blob_oid,lang,generation) VALUES
 (1,printf('%040x',1),'rust',1),(2,printf('%040x',2),'rust',1);
INSERT INTO resolution_unit_summaries
 (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
 VALUES (1,'rust','rust_crate',zeroblob(32),zeroblob(32),'fixture',zeroblob(32),1,'building'),
        (2,'rust','rust_crate',zeroblob(32),CAST(printf('%032d',2) AS BLOB),'fixture',zeroblob(32),1,'building');
INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
 VALUES(1,0,1,'src/lib.rs','declared'),(2,0,2,'src/lib.rs','declared');
INSERT INTO workspace_file_versions
 (file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until)
 VALUES (1,'fixture','rust',1,'src/lib.rs',printf('%040x',1),printf('%064x',1),1,2),
        (2,'fixture','rust',1,'src/lib.rs',printf('%040x',2),printf('%064x',2),2,NULL);
INSERT INTO selected_workspace_revisions VALUES('fixture','rust',1,2);
INSERT INTO resolution_unit_summary_containers(summary_id,container_path,parent_container_path)
 VALUES(1,'crate::Item',''),(2,'crate::Item','');
INSERT INTO resolution_unit_summary_placements VALUES(1,'crate::Item',0,0),(2,'crate::Item',0,0);
INSERT INTO resolution_member_scope_properties(blob_id,definition_semantic_key,scope_head_node_key,scope_kind) VALUES(1,20,21,'type_body'),(2,60,61,'type_body');
INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,start_byte,end_byte,start_line,end_line,provenance)
 VALUES(1,30,31,120,125,4,4,0),(2,70,71,160,165,7,7,0);
INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32));
        "#).unwrap();

        let epoch = super::super::super::resolution::resolution_bundle_epoch(
            crate::analyzer::Language::Rust,
        );
        conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust',?1)",[epoch]).unwrap();
        conn.execute(
            "UPDATE resolution_unit_summaries SET producer_epoch=?1 WHERE summary_id IN (1,2)",
            [epoch],
        )
        .unwrap();
        conn.execute_batch("DROP TRIGGER source_fact_manifests_must_start_building")
            .unwrap();
        for blob in [1, 2] {
            seed_surface_authority(&conn, blob);
        }
        // This coordinate fixture extends synthetic rows after publication to
        // probe carry and history; keep the production readiness view in use.
        insert_selected_rust_placement_fixture(&conn, 2).unwrap();
        let digest = surface_relations::surface_list_digest("rust");
        for (summary, shift) in [(1, 0), (2, 40)] {
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) SELECT ?1,?1,1,source_facts_version,NULL,?3,publication_witness,?2,zeroblob(32) FROM blob_meta WHERE blob_id=?1",
                params![summary, digest.as_slice(), epoch],
            )
            .unwrap();
            for (space, dense) in [(0, 10), (1, 20), (2, 30), (7, 40)] {
                conn.execute(
                    "INSERT INTO surface_ids VALUES(?1,?2,?3,0)",
                    params![summary, space, dense + shift],
                )
                .unwrap();
            }
            stage_owners(&conn, summary).unwrap();
            let enum_definition = enum_ordinal("0", "?1", "?2");
            conn.execute(
                &format!("INSERT INTO rust_resolution_unit_summary_placement_attributes_surface
                    (summary_id,container_path,member_ordinal,placement,source_kind,enum_definition_surface_ordinal)
                    VALUES(?1,'crate::Item',0,'enum_declaration','declared',{enum_definition})"),
                params![summary, 21 + shift],
            ).unwrap();
            let site = ordinal("0", 0, "?2");
            let relation = ordinal("0", 1, "?3");
            let declaration = ordinal("0", 2, "?4");
            conn.execute(
                &format!(
                    "INSERT INTO rust_resolution_unit_summary_exports_surface
                    (summary_id,module_path,namespace,name,identity_id,visibility,origin,
                     declaration_member_ordinal,declaration_site_surface_ordinal)
                    VALUES(?1,'crate::Item','type','Item',1,'public','declaration',0,{site})"
                ),
                params![summary, 10 + shift],
            )
            .unwrap();
            conn.execute(
                &format!("INSERT INTO rust_resolution_unit_summary_trait_endpoints_surface
                    (summary_id,member_ordinal,owner_module_path,relation_surface_ordinal,endpoint_role,endpoint_state,
                     impl_site_surface_ordinal,impl_declaration_surface_ordinal,unresolved_spelling,unresolved_reason)
                    VALUES(?1,0,'crate::Item',{relation},'subject','unresolved',{site},{declaration},'Item','fixture'),
                          (?1,0,'crate::Item',{relation},'trait','unresolved',{site},{declaration},'Marker','fixture')"),
                params![summary, 10 + shift, 20 + shift, 30 + shift],
            ).unwrap();
            seal(&conn, summary).unwrap();
        }

        let current = |summary| {
            conn.query_row(
                "SELECT a.blob_id,a.file_version_id,site.dense_id,p.enum_scope_node_key,p.scope_ordinal,
                        d.declaration_id,d.start_byte,d.end_byte,d.start_line
                 FROM temp.selected_rust_member_surface_sets a
                 CROSS JOIN temp.selected_rust_summary_placements p
                   ON p.summary_id=a.summary_id AND p.member_ordinal=a.member_ordinal
                 CROSS JOIN rust_resolution_unit_summary_exports_surface e
                   ON e.summary_id=a.summary_id AND e.declaration_member_ordinal=a.member_ordinal
                 CROSS JOIN main.surface_ids site
                   ON site.set_id=a.set_id AND site.id_space=0 AND site.surface_ordinal=e.declaration_site_surface_ordinal
                 CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface subject
                   ON subject.summary_id=a.summary_id AND subject.member_ordinal=a.member_ordinal
                    AND subject.owner_module_path=p.module_path AND subject.endpoint_role='subject'
                 CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface trait
                   ON trait.summary_id=subject.summary_id AND trait.member_ordinal=subject.member_ordinal
                    AND trait.owner_module_path=subject.owner_module_path
                    AND trait.relation_surface_ordinal=subject.relation_surface_ordinal AND trait.endpoint_role='trait'
                 CROSS JOIN main.surface_ids declaration
                   ON declaration.set_id=a.set_id AND declaration.id_space=2
                    AND declaration.surface_ordinal=trait.impl_declaration_surface_ordinal
                 CROSS JOIN source_declarations d ON d.blob_id=a.blob_id AND d.declaration_id=declaration.dense_id
                 WHERE a.summary_id=?1",
                [summary],
                |row| Ok([
                    row.get::<_, i64>(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?,
                    row.get(5)?, row.get(6)?, row.get(7)?, row.get(8)?,
                ]),
            ).unwrap()
        };
        assert_eq!(current(1), current(2));
        assert_eq!(current(1), [2, 2, 50, 61, 80, 70, 160, 165, 7]);
        conn.execute(
            "UPDATE temp.selected_workspace_revisions SET revision=1",
            [],
        )
        .unwrap();
        select_historical_rust_placement_fixture(&conn).unwrap();
        assert_eq!(current(1), [1, 1, 10, 21, 40, 30, 120, 125, 4]);

        assert_trait_and_module_lookups_follow_selected_attachments(&conn);
    }

    fn assert_trait_and_module_lookups_follow_selected_attachments(conn: &Connection) {
        // The trait queries also read the main version crosswalk. Keep the
        // current file fixed while selecting each publication there and in TEMP.
        prepare_pin_context(conn);
        clear_selected_rust_units_for_test(conn).unwrap();
        conn.execute_batch(r#"
UPDATE workspace_file_versions SET workspace_id=printf('%064d',1);
UPDATE selected_workspace_revisions SET workspace_id=printf('%064d',1), revision=2;
UPDATE resolution_unit_summaries SET publication_state='complete', output_digest=zeroblob(32);
INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
 VALUES(printf('%064d',1),'rust',1,zeroblob(32),2,1);
INSERT INTO rust_resolution_unit_summary_versions
 (workspace_id,lang,generation,unit_key,valid_from,summary_id)
 VALUES(printf('%064d',1),'rust',1,zeroblob(32),2,1);
INSERT INTO rust_resolution_unit_summary_contexts
 (summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
 VALUES(1,'lib','fixture','2021','std',jsonb('[]'),1,1),(2,'lib','fixture','2021','std',jsonb('[]'),1,1);
INSERT INTO resolution_identities(id,identity_digest) VALUES(2,CAST(printf('%032d',2) AS BLOB));
INSERT INTO rust_resolution_unit_summary_exports_surface
 (summary_id,module_path,namespace,name,identity_id,visibility,origin,
  declaration_member_ordinal,declaration_site_surface_ordinal)
 VALUES(1,'crate::Item','type','Marker',2,'public','declaration',0,1),
       (2,'crate::Item','type','Marker',2,'public','declaration',0,1);
UPDATE rust_resolution_unit_summary_trait_endpoints_surface SET
 endpoint_state='resolved',target_unit_key=zeroblob(32),target_module_path='crate::Item',
 target_identity_id=CASE endpoint_role WHEN 'subject' THEN 1 ELSE 2 END,
 local_target_member_ordinal=0,unresolved_spelling=NULL,unresolved_reason=NULL;
INSERT INTO surface_ids VALUES(1,0,11,1),(2,0,51,1);
INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path)
 VALUES(0,2,'rust','src/lib.rs');
INSERT INTO resolution_unit_summary_containers(summary_id,container_path,parent_container_path)
 VALUES(1,'crate::nested',''),(2,'crate::nested','');
INSERT INTO resolution_unit_summary_placements VALUES(1,'crate::nested',0,1),(2,'crate::nested',0,1);
INSERT INTO rust_resolution_unit_summary_placement_attributes_surface
 (summary_id,container_path,member_ordinal,placement,source_kind)
 VALUES(1,'crate::nested',0,'inline','declared'),(2,'crate::nested',0,'inline','declared');
INSERT INTO surface_ids VALUES(1,7,41,1),(2,7,81,1);
INSERT INTO source_rust_module_scopes VALUES
 (1,41,NULL,NULL,'nested',0,141),(2,81,NULL,NULL,'nested',0,181),
 (2,41,NULL,NULL,'other',0,941);
INSERT INTO resolution_rust_declaration_authorities
 (blob_id,semantic_key,source_site,declaration,module_context,cfg_condition)
 VALUES(2,52,52,71,0,jsonb('[]'));
INSERT INTO source_rust_item_body_children
 (blob_id,owner_declaration_id,ordinal,occurrence_id,declaration_id,syntax_kind,start_byte,end_byte)
 VALUES(2,70,0,72,71,'function_item',166,177);
        "#).unwrap();

        insert_carried_rust_placement_fixture(conn).unwrap();
        assert_trait_inventory_rejects_changed_surface(conn);
        let pins = pinned_queries();
        let modules = &pins
            .iter()
            .find(|pin| pin.name == "rust_point_modules")
            .unwrap()
            .sql;
        let assert_current_modules = |summary_id, publication_ordinal| {
            let (published, selected): (i64, i64) = conn.query_row(
                "SELECT published.scope_ordinal, selected.scope_ordinal
                 FROM temp.rust_unit_summary_placements AS published
                 CROSS JOIN temp.selected_rust_summary_placements AS selected USING(summary_id,module_path,member_ordinal)
                 WHERE published.summary_id=?1 AND published.module_path='crate::nested'",
                [summary_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            assert_eq!((published, selected), (publication_ordinal, 81));

            let rows = conn
                .prepare(modules)
                .unwrap()
                .query_map([summary_id], |row| {
                    Ok((
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                rows,
                [("crate::nested".to_owned(), 2, "src/lib.rs".to_owned(), 181)]
            );
        };
        let assert_traits = |summary_id| {
            use rusqlite::types::Value::{Blob, Integer, Text};
            let path = || Text("src/lib.rs".to_owned());
            let module = || Text("crate::Item".to_owned());
            let producer = || Blob(vec![0; 32]);
            for (name, args, expected) in [
                (
                    "rust_point_trait_visible_at",
                    vec![
                        Integer(2),
                        Integer(51),
                        Integer(summary_id),
                        module(),
                        path(),
                        Integer(0),
                        Integer(52),
                        producer(),
                    ],
                    vec![2, 51, 0],
                ),
                (
                    "rust_point_trait_impls_visible_at",
                    vec![
                        Integer(2),
                        Integer(50),
                        Integer(summary_id),
                        module(),
                        path(),
                        Integer(0),
                        Integer(52),
                        producer(),
                    ],
                    vec![2, 51, 0],
                ),
                (
                    "rust_point_trait_impl_member_at",
                    vec![
                        Integer(0),
                        Integer(52),
                        Integer(2),
                        Integer(50),
                        path(),
                        Integer(2),
                        Integer(51),
                        path(),
                        producer(),
                    ],
                    vec![52, 0],
                ),
                (
                    "rust_point_impl_item_traits",
                    vec![Integer(0), Integer(52), producer()],
                    vec![51, 0],
                ),
            ] {
                let sql = &pins.iter().find(|pin| pin.name == name).unwrap().sql;
                let mut statement = conn.prepare(sql).unwrap();
                let columns = statement.column_count();
                let rows = statement
                    .query_map(rusqlite::params_from_iter(args), |row| {
                        (0..columns)
                            .map(|index| row.get::<_, i64>(index))
                            .collect::<rusqlite::Result<Vec<_>>>()
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(rows, [expected], "{name}, summary {summary_id}");
            }
        };
        assert_traits(1);
        assert_current_modules(1, 41);
        conn.execute_batch(
            "UPDATE resolution_unit_summary_versions SET summary_id=2;
             UPDATE rust_resolution_unit_summary_versions SET summary_id=2;",
        )
        .unwrap();
        assert_eq!(
            replace_selected_rust_summary_id_for_test(conn, 1, 2).unwrap(),
            1
        );
        assert_traits(2);
        assert_current_modules(2, 81);
        assert_impl_lookups_ignore_history(conn);
    }

    // The selected version changes before its replacement summary is published.
    // Both catalogs assign the impl ordinal 0. The changed blob's declaration
    // 90 is an impl for B, while the equivalent blob's 70 is still for A.
    fn assert_trait_inventory_rejects_changed_surface(conn: &Connection) {
        use crate::analyzer::store::rust_inventory::{BOUND, readiness_sql};

        conn.execute_batch(
            "SAVEPOINT changed_surface;
             INSERT INTO blobs(id,blob_oid,lang,generation) VALUES
              (3,printf('%040x',3),'rust',1),(4,printf('%040x',4),'rust',1);
             ",
        )
        .unwrap();
        for blob in [3, 4] {
            seed_surface_authority(conn, blob);
        }
        conn.execute_batch(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint)
              SELECT 3,3,s.generation,s.source_facts_version,NULL,s.producer_epoch,m.publication_witness,
                     s.list_digest,unhex(printf('%064x',1)) FROM surface_sets s JOIN blob_meta m ON m.blob_id=3 WHERE s.blob_id=2;
             INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint)
              SELECT 4,4,s.generation,s.source_facts_version,NULL,s.producer_epoch,m.publication_witness,
                     s.list_digest,zeroblob(32) FROM surface_sets s JOIN blob_meta m ON m.blob_id=4 WHERE s.blob_id=2;
             INSERT INTO surface_ids VALUES(3,0,60,0),(3,2,90,0),(4,0,51,1);
             INSERT INTO source_declarations
              (blob_id,declaration_id,occurrence_id,start_byte,end_byte,start_line,end_line,provenance)
              VALUES(3,90,91,180,185,8,8,0);
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
              VALUES(1,1,4,'src/marker.rs','declared');
             UPDATE rust_resolution_unit_summary_exports_surface
              SET declaration_member_ordinal=1 WHERE summary_id=1 AND name='Marker';
             INSERT INTO workspace_file_versions
              (file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
              VALUES(4,printf('%064d',1),'rust',1,'src/marker.rs',printf('%040x',4),printf('%064x',4),1);
             INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('rust','fixture',1)
              ON CONFLICT(lang) DO UPDATE SET generation=excluded.generation;
             INSERT INTO source_native_declaration_bridges VALUES(4,51,71),(2,50,72),(3,60,73);
             ",
        )
        .unwrap();
        let inventory = || {
            conn.prepare(BOUND)
                .unwrap()
                .query_map(params![format!("{:040x}", 4), 71, "src/marker.rs"], |row| {
                    Ok((row.get::<_, i64>(2)?, row.get::<_, i64>(4)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let readiness = || {
            conn.query_row(readiness_sql(), [vec![0_u8; 32]], |row| {
                Ok((row.get::<_, bool>(1)?, row.get::<_, bool>(3)?))
            })
            .unwrap()
        };

        assert_eq!(inventory(), [(70, 72)]);
        assert_eq!(readiness(), (true, true));
        conn.execute(
            "UPDATE workspace_file_versions SET blob_oid=printf('%040x',3) WHERE file_version_id=2",
            [],
        )
        .unwrap();
        assert!(inventory().is_empty(), "stale impl must not bind to B");
        assert_eq!(readiness(), (true, false));
        for view in [
            "selected_rust_unit_members",
            "selected_rust_member_surface_sets",
        ] {
            let count: i64 = conn
                .query_row(
                    &format!("SELECT count(*) FROM temp.{view} WHERE summary_id=1 AND blob_id=3"),
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 0, "{view} admitted a different Rust surface");
        }
        conn.execute_batch(&crate::analyzer::store::render_rust_selected_units_fill_sql(&[0; 32]))
            .unwrap();
        let refused_units = || {
            conn.query_row(
                "SELECT count(*) FROM temp.selected_rust_unverified_summaries",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(refused_units(), 1);
        assert!(inventory().is_empty());
        assert_eq!(readiness(), (true, false));
        conn.execute(
            "UPDATE workspace_file_versions SET blob_oid=printf('%040x',2) WHERE file_version_id=2",
            [],
        )
        .unwrap();
        conn.execute_batch(&crate::analyzer::store::render_rust_selected_units_fill_sql(&[0; 32]))
            .unwrap();
        assert_eq!(refused_units(), 0);
        assert_eq!(inventory(), [(70, 72)]);
        assert_eq!(readiness(), (true, true));
        conn.execute_batch("ROLLBACK TO changed_surface; RELEASE changed_surface;")
            .unwrap();
    }

    fn assert_impl_lookups_ignore_history(conn: &Connection) {
        use crate::analyzer::store::RUST_UNRESOLVED_TRAIT_IMPL_FILES_SQL;
        use crate::analyzer::store::resolution_typed::{
            RUST_RECEIVER_IMPL_TARGETS_SQL,
            rust_members::{INHERENT_SUBJECTS, RECEIVER_CENSUS},
        };
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use rusqlite::StatementStatus;
        use rusqlite::types::Value::{Blob, Integer, Null, Text};

        assert_eq!(
            replace_selected_rust_summary_id_for_test(conn, 2, 1).unwrap(),
            1
        );
        conn.execute_batch(
            "UPDATE selected_resolution_mounts SET workspace_id=printf('%064d',1),
               generation=1, revision=2, semantic_language='rust' WHERE mount_ordinal=0;
             INSERT INTO rust_resolution_unit_summary_inherent_impls_surface
               (summary_id,impl_member_ordinal,impl_site_surface_ordinal,impl_declaration_surface_ordinal,
                subject_ordinal,subject_form,subject_member_ordinal,subject_site_surface_ordinal)
             VALUES(1,0,0,0,0,'local_site',0,0);
             INSERT INTO resolution_rust_declaration_authorities
               (blob_id,semantic_key,source_site,declaration,module_context,cfg_condition)
             VALUES(2,50,50,70,0,jsonb('[]'));
             INSERT INTO source_rust_declaration_properties
               (blob_id,declaration_id,visibility,cfg_condition,declaration_kind)
             VALUES(2,70,'public','[]',0);
             UPDATE rust_resolution_unit_summary_trait_endpoints_surface
               SET endpoint_state='unresolved', target_unit_key=NULL, target_module_path=NULL,
                   target_identity_id=NULL, local_target_member_ordinal=NULL,
                   unresolved_spelling='Deref', unresolved_reason='fixture'
               WHERE summary_id=1 AND endpoint_role='trait';
             UPDATE source_rust_item_body_children SET syntax_kind='type_item' WHERE blob_id=2;
             UPDATE resolution_identities SET semantic_language=0, namespace=0, spelling='Target' WHERE id=2;
             INSERT INTO resolution_deferred_member_owners VALUES(2,52,0,2,jsonb('[]'));
             INSERT INTO resolution_rust_structural_trait_impls VALUES(2,1,'Deref',73,164,168);
             INSERT INTO source_rust_types
               (blob_id,occurrence_id,start_byte,end_byte,provenance,path_kind,leading_absolute)
             VALUES(2,73,164,168,0,0,0);
             INSERT INTO source_rust_items(blob_id,item_kind,declaration_id,context_occurrence_id,target_type_occurrence_id)
             VALUES(2,'impl',74,0,73);
             UPDATE source_rust_manifests SET impl_count=1 WHERE blob_id=2;
             INSERT INTO resolution_unit_summary_members
               (summary_id,member_ordinal,blob_id,rel_path,source_role)
             VALUES(1,1,1,'src/decoy_1.rs','declared');
             INSERT INTO workspace_file_versions
               (file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
             VALUES(101,printf('%064d',1),'rust',1,'src/decoy_1.rs',printf('%040x',1),printf('%064x',1),2);",
        )
        .unwrap();
        let cases = [
            (
                "inherent subjects",
                INHERENT_SUBJECTS,
                vec![Text("[[0,0,52],[1,0,50]]".into())],
                vec![
                    vec![
                        Integer(0),
                        Integer(70),
                        Null,
                        Integer(0),
                        Integer(50),
                        Integer(0),
                    ],
                    vec![Integer(1), Null, Null, Null, Null, Null],
                ],
            ),
            (
                "receiver impl targets",
                RUST_RECEIVER_IMPL_TARGETS_SQL,
                vec![Integer(0), Integer(50)],
                vec![vec![Integer(0), Integer(52)]],
            ),
            (
                "receiver census",
                RECEIVER_CENSUS,
                vec![Integer(0), Integer(50)],
                vec![vec![Integer(0), Blob(vec![0; 32]), Blob(vec![0; 32])]],
            ),
            (
                "unresolved and structural trait impls",
                RUST_UNRESOLVED_TRAIT_IMPL_FILES_SQL,
                vec![Text("Deref".into()), Blob(vec![0; 32])],
                [70, 74]
                    .map(|id| {
                        vec![
                            Text(format!("{:040x}", 2)),
                            Text("src/lib.rs".into()),
                            Integer(id),
                        ]
                    })
                    .to_vec(),
            ),
            (
                "unresolved inventory",
                crate::analyzer::store::rust_inventory::UNRESOLVED,
                vec![Text("Deref".into())],
                vec![
                    vec![Text(format!("{:040x}", 2)), Text("src/lib.rs".into()), Null],
                    vec![
                        Text(format!("{:040x}", 2)),
                        Text("src/lib.rs".into()),
                        Integer(70),
                    ],
                ],
            ),
        ];
        let (inventory, impl_cases) = cases.split_last().unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(conn);
            let mut measured = Vec::new();
            for (history, decoys) in [(1, 1), (4096, 1), (4096, 4096)] {
                if history > 1 && decoys == 1 {
                    conn.execute(
                        "WITH RECURSIVE history(id) AS (
                           VALUES(3) UNION ALL SELECT id+1 FROM history WHERE id<?1+2
                         )
                         INSERT INTO resolution_unit_summaries
                           (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                            derivation_identity,complete,publication_state,output_digest)
                         SELECT id,'rust','rust_crate',zeroblob(32),unhex(printf('%064x',id)),
                                'fixture',zeroblob(32),1,'complete',zeroblob(32) FROM history",
                        [history - 1],
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO resolution_unit_summary_members
                           (summary_id,member_ordinal,blob_id,rel_path,source_role)
                         SELECT summary_id,0,1,'src/lib.rs','declared'
                         FROM resolution_unit_summaries WHERE summary_id>2",
                        [],
                    )
                    .unwrap();
                }
                if decoys > 1 {
                    conn.execute_batch(
                        "WITH RECURSIVE decoys(id) AS (
                           VALUES(2) UNION ALL SELECT id+1 FROM decoys WHERE id<4096
                         )
                         INSERT INTO resolution_unit_summary_members
                           (summary_id,member_ordinal,blob_id,rel_path,source_role)
                         SELECT 1,id,1,'src/decoy_'||id||'.rs','declared' FROM decoys;
                         INSERT INTO workspace_file_versions
                           (file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
                         SELECT 100+member_ordinal,printf('%064d',1),'rust',1,rel_path,
                                printf('%040x',1),printf('%064x',1),2
                         FROM resolution_unit_summary_members WHERE summary_id=1 AND member_ordinal>1;",
                    )
                    .unwrap();
                }
                let selected: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM temp.selected_rust_unit_members WHERE summary_id=1",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(selected, decoys + 1);
                let mut steps = Vec::new();
                // Existing impl pins compare retained history. Also grow the
                // selected member set for the spelling inventory point read.
                let count = if decoys == 1 { impl_cases.len() } else { 0 };
                for (name, sql, args, expected) in impl_cases
                    .iter()
                    .take(count)
                    .chain(std::iter::once(inventory))
                {
                    let bind = || rusqlite::params_from_iter(args);
                    let plan = conn
                        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                        .unwrap()
                        .query_map(bind(), |row| row.get::<_, String>(3))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    assert!(
                        plan.iter().any(|step| step.contains(
                            "resolution_unit_summary_members_path (rel_path=? AND summary_id=?)"
                        )) && plan.iter().any(|step| step.contains(
                            "selected_rust_unit_summaries_workspace (workspace_id=? AND generation=?)"
                        )) && plan.iter().all(|step| !step.contains("AUTOMATIC")
                            && (!step.starts_with("SCAN ")
                                || step.starts_with("SCAN request VIRTUAL TABLE"))),
                        "{name}, {state}, history {history}, selected decoys {decoys}: {plan:?}"
                    );
                    let mut stmt = conn.prepare(sql).unwrap();
                    let columns = stmt.column_count();
                    let rows: Vec<Vec<rusqlite::types::Value>> = stmt
                        .query_map(bind(), |row| {
                            (0..columns).map(|column| row.get(column)).collect()
                        })
                        .unwrap()
                        .collect::<rusqlite::Result<_>>()
                        .unwrap();
                    assert_eq!(&rows, expected, "{name}");
                    assert_eq!(stmt.get_status(StatementStatus::FullscanStep), 0, "{name}");
                    steps.push(stmt.get_status(StatementStatus::VmStep));
                }
                measured.push(steps);
            }
            conn.execute(
                "DELETE FROM resolution_unit_summary_members WHERE summary_id>2 OR (summary_id=1 AND member_ordinal>1)",
                [],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM resolution_unit_summaries WHERE summary_id>2",
                [],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM workspace_file_versions WHERE file_version_id>101",
                [],
            )
            .unwrap();
            eprintln!(
                "{state}: impl and inventory work (one decoy, history 1 then 4096), then inventory only (4096 decoys): {measured:?}"
            );
            assert_eq!(measured[0], measured[1], "{state}");
            assert_eq!(
                measured[1].last(),
                measured[2].first(),
                "{state}: inventory"
            );
        }
    }
}
