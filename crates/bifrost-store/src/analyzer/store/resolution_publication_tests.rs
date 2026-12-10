use super::*;

// Source arenas retain the logical rows represented by their JSON elements.
// Count those independently of production cost code; other families use stored rows.

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod rust_root_test_support {
    use super::*;

    use crate::analyzer::store::resolution_publication::PublishedResolutionContent;
    use crate::analyzer::store::resolution_publication::ResolutionContentPublicationOutcome;
    #[doc(hidden)]
    pub fn owner(store: &AnalyzerStore, name: char) -> WorkspaceSnapshotId {
        let generation = store
            .ensure_language_epoch_value("rust", "publication-test-v1")
            .unwrap();
        store
            .ensure_resolution_producer_epoch("rust", Language::Rust)
            .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId(name.to_string().repeat(64)),
            lang: "rust".to_owned(),
            generation,
            revision: 1,
        };
        let captured = snapshot.clone();
        store.conn.execute(move |conn| conn.execute(
        "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,?4)",
        params![captured.workspace_id.as_str(),captured.lang,captured.generation.0,captured.revision],
    )).unwrap();
        snapshot
    }
    #[doc(hidden)]
    pub fn ready(outcome: ResolutionContentPublicationOutcome) -> PublishedResolutionContent {
        match outcome {
            ResolutionContentPublicationOutcome::Ready(content) => *content,
            outcome => panic!("expected committed content, got {outcome:?}"),
        }
    }
    #[doc(hidden)]
    pub fn roots(store: &AnalyzerStore) -> Vec<(String, i64)> {
        store.conn.execute(|conn| conn.prepare(
        "SELECT workspace_id,revision FROM workspace_resolution_content_roots ORDER BY workspace_id,revision"
    ).unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?))).unwrap()
        .collect::<rusqlite::Result<Vec<_>>>().unwrap())
    }
    #[doc(hidden)]
    pub fn counted_logical_store_rows(conn: &rusqlite::Connection, tables: &[String]) -> usize {
        tables
            .iter()
            .map(|table| {
                let table = table.replace('"', "\"\"");
                let sql = if table == "source_occurrence_arenas" {
                    "SELECT coalesce(sum(json_array_length(spans)),0) FROM source_occurrence_arenas"
                        .to_owned()
                } else if table == "source_scala_arenas" {
                    // Each of the fifteen sections is one retired child table.
                    "SELECT coalesce(sum(json_array_length(section.value)), 0)
                     FROM source_scala_arenas AS arena, json_each(arena.payload_jsonb) AS section"
                        .to_owned()
                } else if table == "source_java_arenas" {
                    // Six sections hold the parent rows. Nested arrays represent
                    // type names, generic arguments, bounds and return entries.
                    "SELECT coalesce(sum(logical_rows), 0) FROM (
                         SELECT json_array_length(section.value) AS logical_rows
                         FROM source_java_arenas AS arena, json_each(arena.payload_jsonb) AS section
                         UNION ALL
                         SELECT CASE json_extract(ty.value, '$[1]')
                             WHEN 0 THEN json_array_length(ty.value, '$[4]')
                                       + json_array_length(ty.value, '$[5]')
                             WHEN 1 THEN json_array_length(ty.value, '$[3]')
                             ELSE 0 END
                         FROM source_java_arenas AS arena,
                              json_each(arena.payload_jsonb, '$[0]') AS ty
                         UNION ALL
                         SELECT json_array_length(parameter.value, '$[4]')
                         FROM source_java_arenas AS arena,
                              json_each(arena.payload_jsonb, '$[1]') AS parameter
                         UNION ALL
                         SELECT json_array_length(returns.value, '$[2]')
                         FROM source_java_arenas AS arena,
                              json_each(arena.payload_jsonb, '$[4]') AS returns
                     )"
                    .to_owned()
                } else {
                    format!("SELECT count(*) FROM \"{table}\"")
                };
                conn.query_row(&sql, [], |row| row.get::<_, usize>(0))
                    .unwrap()
            })
            .sum()
    }
}
