//! Schema 61 Rust macro-route projection and sealing laws.

use super::*;
use rusqlite::params;

fn seed_macro_route(conn: &Connection, seed: &str, context_occurrence_id: Option<i64>) -> i64 {
    conn.execute(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
        [seeded_oid(seed)],
    )
    .unwrap();
    let blob_id = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO blob_meta(
           blob_id, lang, contains_tests, content_package,
           stored_unit_count, range_count, signature_count,
           signature_metadata_count, supertype_count, child_count,
           import_statement_count, type_identifier_count, is_complete
         ) VALUES(?1, 'rust', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1)",
        [blob_id],
    )
    .unwrap();
    // Include the canonical module root, scope and inventory used by the
    // FileRoot context law, even though this fixture has no child modules.
    let source_logical_rows = 13;
    conn.execute(
        "INSERT INTO source_fact_manifests(
           blob_id, facts_version, source_bytes, occurrence_count,
           declaration_count, declaration_unit_count, node_count, role_count,
           occurrence_role_count, rust_declaration_property_count,
           rust_constructor_field_count, logical_rows, payload_bytes,
           publication_state)
         VALUES(?1, 12, 30, 3, 1, 0, 0, 0, 0, 1, 0, ?2, 13, 'building')",
        params![blob_id, source_logical_rows],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_occurrence_arenas(blob_id, spans)
         VALUES(?1, jsonb('[[0,30,1,1,0],[10,20,1,1,0],[10,12,1,1,0]]'))",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_declarations(
               blob_id, declaration_id, occurrence_id, name_occurrence_id,
               start_byte, end_byte, start_line, end_line,
               name_start_byte, name_end_byte, name_start_line, name_end_line,
               provenance)
             SELECT ?1, 0, 1, 2, json_extract(arena.spans, '$[1][0]'), json_extract(arena.spans, '$[1][1]'), json_extract(arena.spans, '$[1][2]'), json_extract(arena.spans, '$[1][3]'), json_extract(arena.spans, '$[2][0]'), json_extract(arena.spans, '$[2][1]'), json_extract(arena.spans, '$[2][2]'), json_extract(arena.spans, '$[2][3]'), json_extract(arena.spans, '$[1][4]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_declaration_properties(
           blob_id, declaration_id, visibility, cfg_condition,
           constructor_non_exhaustive, declaration_kind, macro_exported,
           trait_impl_member, has_impl_or_trait_ancestor,
           nearest_declaration_boundary)
         VALUES(?1, 0, 'private', 'always', NULL, 12, 0, 0, 0, 0)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_manifests(
               blob_id, module_facts_version, root_occurrence_id,
               root_start_byte, root_end_byte, root_provenance, item_facts_version, logical_rows, payload_bytes, macro_facts_version, type_forms_version, macro_contexts_version, census_version, impl_count, boundary_count, arguments_version)
             SELECT ?1, 1, 0, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[0][4]'), 2, 5, 0, 1, 1, 1, 1, 0, 0, 1
             FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_module_scopes(
           blob_id, ordinal, parent_ordinal, declaration_id,
           module_name, imports_macros, resolution_scope)
         VALUES(?1, 0, NULL, NULL, '', 1, NULL)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_module_inventory(
           blob_id, ordinal, parent_scope_ordinal, declaration_id, module_name)
         VALUES(?1, 0, 0, NULL, '')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_item_syntax(blob_id, occurrence_id, has_error)
         VALUES(?1, 0, 0)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_item_contexts(
           blob_id, occurrence_id, ordinal, parent_occurrence_id,
           owner_declaration_id, context_kind, start_byte, end_byte, provenance)
         SELECT ?1, 0, 0, NULL, NULL, 0, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[0][4]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_macro_definitions(
           blob_id, declaration_id, ordinal, is_macro_rules,
           context_occurrence_id)
         VALUES(?1, 0, 0, 1, ?2)",
        params![blob_id, context_occurrence_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_item_macros(
           blob_id, lang, ordinal, macro_name, passthrough, arguments_only, decoration_cfg, declaration_id)
         VALUES(?1, 'rust', 0, 'declare', 0, 0, NULL, 0)",
        [blob_id],
    )
    .unwrap();
    blob_id
}

#[test]
fn fresh_macro_routes_require_definition_and_context_links_before_seal() {
    let conn = current_rust_connection();
    let valid = seed_macro_route(&conn, "macro-route-valid", Some(0));
    seal_rust_source_manifest(&conn, valid).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT visible_after, scope_start, scope_end
               FROM rust_item_macros WHERE blob_id = ?1",
            [valid],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .unwrap(),
        (Some(20), Some(0), Some(30))
    );

    let missing_definition = seed_macro_route(&conn, "macro-route-no-definition", Some(0));
    conn.execute_batch(
        "SAVEPOINT missing_macro_definition;
         DROP TRIGGER source_fact_manifests_declared_fields_are_immutable;",
    )
    .unwrap();
    for sql in [
        "UPDATE source_fact_manifests SET logical_rows = logical_rows - 1 WHERE blob_id = ?1",
        "UPDATE source_rust_manifests SET logical_rows = logical_rows - 1 WHERE blob_id = ?1",
        "DELETE FROM source_rust_macro_definitions WHERE blob_id = ?1",
    ] {
        conn.execute(sql, [missing_definition]).unwrap();
    }
    let error = seal_rust_source_manifest(&conn, missing_definition).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("canonical Rust macro route links are inconsistent"),
        "missing active definition link must be rejected: {error}"
    );
    conn.execute_batch("ROLLBACK TO missing_macro_definition; RELEASE missing_macro_definition")
        .unwrap();

    let missing_context = seed_macro_route(&conn, "macro-route-no-context", None);
    let error = seal_rust_source_manifest(&conn, missing_context).unwrap_err();
    assert!(
        error.to_string().contains("canonical Rust macro"),
        "missing definition context must remain rejected by a macro link law: {error}"
    );
}

#[test]
fn rust_impl_census_schema_enforces_foreign_keys_and_read_family_shape() {
    let conn = current_rust_connection();
    let blob_id = seed_macro_route(&conn, "rust-impl-census-schema", Some(0));
    for (version, impls, boundaries) in [(2, 0, 0), (1, -1, 0), (1, 0, -1)] {
        assert!(conn.execute(
            "UPDATE source_rust_manifests SET census_version=?2,impl_count=?3,boundary_count=?4 WHERE blob_id=?1",
            params![blob_id, version, impls, boundaries],
        ).is_err());
    }
    conn.execute(
        "UPDATE source_rust_manifests SET boundary_count=1,logical_rows=logical_rows+1 WHERE blob_id=?1",
        [blob_id],
    )
    .unwrap();
    assert!(conn.execute(
        "INSERT INTO source_rust_impl_census_boundaries(blob_id,ordinal,kind,start_byte) VALUES(999999,0,0,0)",
        [],
    ).is_err());
    for (ordinal, kind, start) in [(-1, 0, 0), (0, 5, 0), (0, 0, -1)] {
        assert!(conn.execute(
            "INSERT INTO source_rust_impl_census_boundaries(blob_id,ordinal,kind,start_byte) VALUES(?1,?2,?3,?4)",
            params![blob_id, ordinal, kind, start],
        ).is_err());
    }
    conn.execute(
        "INSERT INTO source_rust_impl_census_boundaries(blob_id,ordinal,kind,start_byte) VALUES(?1,0,2,7)",
        [blob_id],
    ).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT kind,start_byte FROM source_rust_impl_census_boundaries WHERE blob_id=?1",
            [blob_id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .unwrap(),
        (2, 7)
    );

    let digest = [1u8; 32];
    let insert = "INSERT INTO policy_read_keys(
        key_digest,kind,family,subject,digest,copy_owning_unit,copy_target_unit,
        copy_module_path,copy_target_identity_digest,copy_census_version,
        copy_config_digest,copy_producer_digest)
        VALUES(?1,'lookup',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)";
    assert!(
        conn.execute(
            insert,
            params![
                digest,
                "rust_copy_absence",
                digest,
                digest,
                digest,
                digest,
                "crate",
                digest,
                Option::<i64>::None,
                digest,
                digest
            ]
        )
        .is_err()
    );
    assert!(
        conn.execute(
            insert,
            params![
                digest, "other", digest, digest, digest, digest, "crate", digest, 1, digest, digest
            ]
        )
        .is_err()
    );
    conn.execute(
        insert,
        params![
            digest,
            "rust_copy_absence",
            digest,
            digest,
            digest,
            digest,
            "crate",
            digest,
            1,
            digest,
            digest
        ],
    )
    .unwrap();
    assert!(
        conn.execute(
            "UPDATE policy_read_keys SET copy_target_unit=NULL WHERE key_digest=?1",
            [digest],
        )
        .is_err()
    );
}

#[test]
fn rust_impl_census_macro_path_columns_are_checked() {
    let conn = current_rust_connection();
    let blob_id = seed_macro_route(&conn, "rust-census-macro-path", Some(0));
    conn.execute(
        "UPDATE source_rust_manifests SET boundary_count=1,logical_rows=logical_rows+1 WHERE blob_id=?1",
        [blob_id],
    )
    .unwrap();
    for (absolute, shadow, path) in [
        (2, 0, "[\"std\",\"format\"]"),
        (0, 2, "[\"std\",\"format\"]"),
        (0, 0, "{\"std\":1}"),
        (0, 0, "not json"),
    ] {
        assert!(
            conn.execute(
                "INSERT INTO source_rust_impl_census_boundaries(blob_id,ordinal,kind,start_byte,macro_absolute,macro_shadow_possible,macro_path)
                 VALUES(?1,0,0,3,?2,?3,jsonb(?4))",
                params![blob_id, absolute, shadow, path],
            )
            .is_err(),
            "{absolute} {shadow} {path}"
        );
    }
    conn.execute(
        "INSERT INTO source_rust_impl_census_boundaries(blob_id,ordinal,kind,start_byte,macro_absolute,macro_shadow_possible,macro_path)
         VALUES(?1,0,0,3,0,0,jsonb('[\"std\",\"format\"]'))",
        [blob_id],
    ).unwrap();
    seal_rust_source_manifest(&conn, blob_id).unwrap();
}
