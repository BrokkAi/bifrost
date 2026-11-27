// Included inside rust_crates::tests, like rust_crates_content_witnesses.rs, to reuse the
// real workspace fixtures. These tests gate every reader that moves onto summary rows: a
// derivation must see, for each dependency, the summary PUBLISHED FROM the topology the
// scheduler selected for it, never another summary of the same unit.
use brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::{
    SelectedPublicationEvent, resolve_publications_for_test,
    take_selected_publication_events_for_test,
};
use rusqlite::OptionalExtension as _;

/// Checks the invariants of every recorded derivation and returns the (consumer
/// name, dependency name, resolved) triples of the LAST attempt of each consumer.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn check_selected_publications(
    store: &AnalyzerStore,
    events: &[SelectedPublicationEvent],
) -> Vec<(String, String, bool)> {
    let conn = store.read_conn().unwrap();
    let name = |key: &[u8; 32]| -> String {
        conn.query_row(
            "SELECT crate_name || ':' || target_kind FROM rust_crate_topologies WHERE crate_key = ?1 LIMIT 1",
            [key.as_slice()],
            |row| row.get(0),
        )
        .unwrap()
    };
    // An earlier attempt of a retried or forced consumer may have read a topology or a summary
    // that the pass then retired or withdrew (a same-revision republication). Such a read was
    // superseded, and its consumer derived again. Wherever the rows still exist they must agree.
    let published_from = |summary: i64| -> Option<(i64, Vec<u8>)> {
        conn.query_row(
            "SELECT topology_id, unit_key FROM rust_resolution_unit_summary_versions WHERE summary_id = ?1",
            [summary],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .unwrap()
    };
    for event in events {
        for (dependency, topology, summary) in &event.resolved {
            let selected_unit: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT crate_key FROM rust_crate_topologies WHERE topology_id = ?1",
                    [topology],
                    |row| row.get(0),
                )
                .optional()
                .unwrap();
            if let Some(selected_unit) = selected_unit {
                assert_eq!(
                    selected_unit,
                    dependency.as_slice(),
                    "the scheduler's topology belongs to the dependency: {event:?}"
                );
            }
            if let Some((published_topology, unit)) = summary.and_then(published_from) {
                assert_eq!(
                    (published_topology, unit),
                    (*topology, dependency.to_vec()),
                    "a resolved summary comes from the selected topology: {event:?}"
                );
            }
        }
    }
    // The last attempt of a consumer saw the topology each dependency still has.
    let mut last = std::collections::BTreeMap::new();
    for event in events {
        last.insert(event.consumer, event);
    }
    let mut seen = Vec::new();
    for (consumer, event) in last {
        for (dependency, topology, summary) in &event.resolved {
            let live: i64 = conn
                .query_row(
                    "SELECT topology_id FROM rust_crate_versions WHERE crate_key = ?1 AND valid_until IS NULL",
                    [dependency.as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                *topology, live,
                "a consumer's last attempt read its dependency's current topology: {event:?}"
            );
            // The summary id may have been replaced by a same-topology republication since;
            // its copied rows are a function of the topology, which still matches.
            seen.push((name(&consumer), name(dependency), summary.is_some()));
        }
    }
    seen
}

fn chain_project(literal: u8) -> BuiltInlineTestProject {
    InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b','c']\nresolver='2'\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\n")
        .file("a/src/lib.rs", format!("pub fn item() -> u8 {{ {literal} }}\n"))
        .file("b/src/lib.rs", "pub use a::item;\n")
        .file("c/src/lib.rs", "pub use b::item;\n")
        .build()
}

#[test]
fn derivations_read_the_publication_the_scheduler_selected_on_a_chain() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = chain_project(1);
    let config = AnalyzerConfig::default();
    let warm = project.certified_workspace_analyzer(config.clone());
    let cold = take_selected_publication_events_for_test(warm.store().unwrap());
    let seen = check_selected_publications(warm.store().unwrap(), &cold);
    // C reads B and, through B's re-export, A. Every wave found its dependencies published.
    assert!(
        seen.contains(&("c:lib".into(), "b:lib".into(), true)),
        "{seen:?}"
    );
    assert!(
        seen.contains(&("c:lib".into(), "a:lib".into(), true)),
        "{seen:?}"
    );
    assert!(
        seen.iter().all(|(_, _, published)| *published),
        "an ordinary chain never reads an unpublished dependency: {seen:?}"
    );

    // #11187: remove the imported name so B and C must observe a changed captured fact.
    // A body-only edit now reuses their symbolic topology.
    let file = project.file("a/src/lib.rs");
    file.write("pub fn renamed() -> u8 { 2 }\n").unwrap();
    let updated: WorkspaceAnalyzer = warm.update(&BTreeSet::from([file]));
    let retried = take_selected_publication_events_for_test(updated.store().unwrap());
    assert!(!retried.is_empty(), "the edit must re-derive a consumer");
    let seen = check_selected_publications(updated.store().unwrap(), &retried);
    assert!(
        seen.iter().all(|(_, _, published)| *published),
        "an update chain never reads an unpublished dependency: {seen:?}"
    );
}

#[test]
fn a_cyclic_component_never_resolves_a_peers_publication() {
    let project = cycle_fixture();
    let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
    let events = take_selected_publication_events_for_test(analyzer.store().unwrap());
    let seen = check_selected_publications(analyzer.store().unwrap(), &events);
    // config and macros form the cycle: each is derived without the other, so neither
    // has the peer as a dependency in its selection, and no peer publication is resolved.
    assert!(
        !seen
            .iter()
            .any(|(consumer, dependency, _)| (consumer == "config:lib"
                && dependency == "macros:lib")
                || (consumer == "macros:lib" && dependency == "config:lib")),
        "{seen:?}"
    );
    // relay waits for the forced component and reads its published member.
    assert!(
        seen.contains(&("relay:lib".into(), "config:lib".into(), true)),
        "{seen:?}"
    );
    assert!(seen.iter().all(|(_, _, published)| *published), "{seen:?}");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn the_resolver_names_only_the_summary_published_from_the_selected_topology() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = chain_project(1);
    let config = AnalyzerConfig::default();
    let warm = project.certified_workspace_analyzer(config);
    let snapshot = |analyzer: &WorkspaceAnalyzer| {
        analyzer
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT workspace_id, generation, revision FROM workspace_heads WHERE lang='rust'",
                [],
                |row| {
                    Ok(WorkspaceSnapshotId {
                        workspace_id: brokk_bifrost_analysis::analyzer::store::WorkspaceId(
                            row.get(0)?,
                        ),
                        lang: "rust".into(),
                        generation:
                            brokk_bifrost_analysis::analyzer::store::GenerationId::from_persisted(
                                row.get(1)?,
                            ),
                        revision: row.get(2)?,
                    })
                },
            )
            .unwrap()
    };
    let live_b = |analyzer: &WorkspaceAnalyzer| -> ([u8; 32], i64, i64) {
        analyzer.store().unwrap().read_conn().unwrap().query_row(
            "SELECT version.crate_key, version.topology_id, summary.summary_id
             FROM rust_crate_versions version JOIN rust_crate_topologies topology USING(topology_id)
             JOIN rust_resolution_unit_summary_versions summary
               ON summary.unit_key = version.crate_key AND summary.topology_id = version.topology_id
             WHERE version.valid_until IS NULL AND topology.crate_name='b' AND topology.target_kind='lib'",
            [], |row| Ok((row.get::<_, Vec<u8>>(0)?.try_into().unwrap(), row.get(1)?, row.get(2)?))).unwrap()
    };
    let resolve = |analyzer: &WorkspaceAnalyzer, unit: [u8; 32], topology: i64| -> Option<i64> {
        let conn = analyzer.store().unwrap().read_conn().unwrap();
        resolve_publications_for_test(&conn, &snapshot(analyzer), &[(unit, topology)])
            .unwrap()
            .pop()
            .unwrap()
            .1
    };
    let (key, topology_before, summary_before) = live_b(&warm);
    assert_eq!(resolve(&warm, key, topology_before), Some(summary_before));
    assert_eq!(
        resolve(&warm, key, i64::MAX),
        None,
        "an unknown selection has no publication"
    );

    // #11187: body edits reuse B. Removing the item B imports changes its capture
    // from a declaration to an absence, selecting a genuinely different topology.
    let file = project.file("a/src/lib.rs");
    file.write("pub fn renamed() -> u8 { 2 }\n").unwrap();
    let updated = warm.update(&BTreeSet::from([file]));
    let (key_after, topology_after, summary_after) = live_b(&updated);
    assert_eq!(key_after, key);
    assert_ne!(
        topology_after, topology_before,
        "the edit must publish a new topology of B"
    );
    assert_eq!(resolve(&updated, key, topology_after), Some(summary_after));
    assert_eq!(
        resolve(&updated, key, topology_before),
        None,
        "the older topology is not selected, even though B has a live summary"
    );

    // A selected topology whose summary is not complete is unpublished, never another summary.
    updated.store().unwrap().conn.execute_fixture(move |conn| {
        conn.execute(
            "UPDATE resolution_unit_summaries SET publication_state='building', output_digest=NULL WHERE summary_id=?1",
            [summary_after],
        )
    }).unwrap();
    assert_eq!(
        resolve(&updated, key, topology_after),
        None,
        "a selected topology without a complete summary is unpublished"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn a_selected_but_unpublished_dependency_makes_the_consumer_unavailable() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = chain_project(1);
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    take_selected_publication_events_for_test(warm.store().unwrap());
    let b_key: Vec<u8> = warm
        .store()
        .unwrap()
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT crate_key FROM rust_crate_topologies WHERE crate_name='b' AND target_kind='lib'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    // B's crosswalk names another unit's topology. Discovery must reject this
    // locator and attempt repair; the injected trigger keeps repair unpublished.
    warm.store()
        .unwrap()
        .conn
        .execute_fixture(|conn| {
            conn.execute(
                "UPDATE rust_resolution_unit_summary_versions
                 SET topology_id = (SELECT topology_id FROM rust_crate_topologies
                                    WHERE crate_name='a' AND target_kind='lib')
                 WHERE unit_key = (SELECT crate_key FROM rust_crate_topologies
                                   WHERE crate_name='b' AND target_kind='lib')",
                [],
            )?;
            // Keep B unpublishable even when discovery repairs its topology.
            // A missing crosswalk must never authorize a consumer's foreign read.
            conn.execute_batch("CREATE TRIGGER keep_b_unpublished BEFORE INSERT ON rust_resolution_unit_summary_versions
                WHEN NEW.unit_key=(SELECT crate_key FROM rust_crate_topologies WHERE crate_name='b' AND target_kind='lib' LIMIT 1)
                BEGIN SELECT RAISE(IGNORE); END;")
        })
        .unwrap();
    let file = project.file("c/src/lib.rs");
    file.write("pub use b::item;\npub fn added() {}\n").unwrap();
    let updated: WorkspaceAnalyzer = warm.update(&BTreeSet::from([file]));
    let events = take_selected_publication_events_for_test(updated.store().unwrap());
    let unpublished = |event: &SelectedPublicationEvent| {
        event
            .resolved
            .iter()
            .any(|(unit, _, summary)| unit.as_slice() == b_key && summary.is_none())
    };
    assert!(
        events.iter().any(unpublished),
        "a consumer saw B selected without a publication: {events:?}"
    );
    // The attempt that completed read B as unavailable: it was dropped from the read set before any
    // reader joined it, so no empty crate name or container list was captured for B.
    let mut last_per_consumer = std::collections::BTreeMap::new();
    for event in &events {
        last_per_consumer.insert(event.consumer, event);
    }
    assert!(
        !last_per_consumer.values().any(|event| unpublished(event)),
        "a completed attempt never reads an unpublished dependency: {events:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11173: a mismatched crosswalk reused another unit's locator during recovery"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test corruption and publication diagnostics"
)]
fn a_misdirected_dependency_publication_is_repaired_before_its_consumer() {
    let project = chain_project(1);
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    take_selected_publication_events_for_test(warm.store().unwrap());
    warm.store().unwrap().conn.execute_fixture(|conn| {
        conn.execute("UPDATE rust_resolution_unit_summary_versions
            SET topology_id=(SELECT topology_id FROM rust_crate_topologies WHERE crate_name='a' AND target_kind='lib')
            WHERE unit_key=(SELECT crate_key FROM rust_crate_topologies WHERE crate_name='b' AND target_kind='lib')", [])
    }).unwrap();
    let snapshot = warm
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap()["rust"]
        .clone();
    let repair = warm
        .store()
        .unwrap()
        .reconcile_rust_crates_after_changes(&snapshot, &snapshot, &["README.md".to_owned()])
        .unwrap();
    assert!(repair.failed.is_empty(), "{repair:?}");
    assert!(
        repair.rows_written > 0,
        "known unpublished units recover even without source-path events: {repair:?}"
    );
    let file = project.file("c/src/lib.rs");
    file.write("pub use b::item;\npub fn added() {}\n").unwrap();
    let updated = warm.update(&BTreeSet::from([file]));
    let events = take_selected_publication_events_for_test(updated.store().unwrap());
    let seen = check_selected_publications(updated.store().unwrap(), &events);
    assert!(seen.iter().all(|(_, _, published)| *published), "{seen:?}");
    // Reuse can avoid a worker invocation entirely. Check the exact recovered
    // publication independently of whether a worker emitted diagnostic events.
    {
        let conn = updated.store().unwrap().read_conn().unwrap();
        let snapshot = conn
            .query_row(
                "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
                [],
                |row| {
                    Ok(WorkspaceSnapshotId {
                        workspace_id: brokk_bifrost_analysis::analyzer::store::WorkspaceId(
                            row.get(0)?,
                        ),
                        lang: "rust".into(),
                        generation:
                            brokk_bifrost_analysis::analyzer::store::GenerationId::from_persisted(
                                row.get(1)?,
                            ),
                        revision: row.get(2)?,
                    })
                },
            )
            .unwrap();
        let (key, topology, summary): ([u8;32],i64,i64) = conn.query_row("SELECT version.unit_key,version.topology_id,version.summary_id
            FROM rust_resolution_unit_summary_versions version
            JOIN resolution_unit_summary_versions selected ON selected.summary_id=version.summary_id AND selected.valid_until IS NULL
            JOIN rust_crate_topologies topology ON topology.topology_id=version.topology_id AND topology.crate_key=version.unit_key
            WHERE topology.crate_name='b' AND topology.target_kind='lib'", [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).unwrap();
        assert_eq!(
            resolve_publications_for_test(&conn, &snapshot, &[(key, topology)]).unwrap(),
            [(key, Some(summary))]
        );
    }
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let answers = |analyzer: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
        let params = serde_json::from_value(serde_json::json!({
            "references": [{"path": "c/src/lib.rs", "line": 1, "column": 12}]
        }))
        .unwrap();
        let result = crate::searchtools::get_definitions_by_location(analyzer.analyzer(), params);
        assert_eq!(result.results[0].status, "resolved", "{result:?}");
        assert_eq!(result.results[0].definitions.len(), 1, "{result:?}");
        assert_eq!(
            result.results[0].definitions[0].path, "a/src/lib.rs",
            "{result:?}"
        );
        serde_json::to_value(result).unwrap()
    };
    assert_eq!(
        answers(&updated),
        answers(&fresh),
        "repaired dependency answers equal fresh analysis"
    );
    let metadata = |workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
        workspace.store().unwrap().read_conn().unwrap().query_row(
            "SELECT hex(version.unit_key),hex(summary.summary_digest),hex(topology.topology_digest),manifest.rel_path,manifest.blob_oid
             FROM rust_resolution_unit_summary_versions version
             JOIN resolution_unit_summary_versions selected ON selected.workspace_id=version.workspace_id AND selected.lang=version.lang
               AND selected.generation=version.generation AND selected.unit_key=version.unit_key
               AND selected.profile_digest=version.profile_digest AND selected.valid_from=version.valid_from
               AND selected.summary_id=version.summary_id AND selected.valid_until IS NULL
             JOIN resolution_unit_summaries summary ON summary.summary_id=version.summary_id
             JOIN rust_crate_topologies topology ON topology.topology_id=version.topology_id AND topology.crate_key=version.unit_key
             LEFT JOIN workspace_file_versions manifest ON manifest.file_version_id=version.manifest_file_version_id
             WHERE topology.crate_name='b' AND topology.target_kind='lib'", [], |row| Ok((
                row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?,row.get::<_,Option<String>>(3)?,row.get::<_,Option<String>>(4)?
             ))).unwrap()
    };
    assert_eq!(
        metadata(&updated),
        metadata(&fresh),
        "repaired publication metadata equals fresh"
    );
    let snapshot = updated
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap()["rust"]
        .clone();
    let repeated = updated
        .store()
        .unwrap()
        .reconcile_rust_crates_unless_current(&snapshot)
        .unwrap();
    assert!(repeated.failed.is_empty(), "{repeated:?}");
    assert_eq!(
        repeated.rows_written, 0,
        "a repeated current pass must write nothing: {repeated:?}"
    );
    assert_eq!(metadata(&updated), metadata(&fresh));
}

#[test]
#[hardwon("#14215: a foreign-key-valid crosswalk could admit another unit's complete summary")]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn a_crosswalk_cannot_substitute_another_units_summary() {
    let project = chain_project(1);
    project.file("c/Cargo.toml").write("[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\nremote_dep='1'\n").unwrap();
    project
        .file("c/src/lib.rs")
        .write("pub use b::item;\npub use remote_dep::Unknown;\n")
        .unwrap();
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let lookup = |analyzer: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
                  line: usize,
                  column: usize| {
        let params = serde_json::from_value(serde_json::json!({
            "references":[{"path":"c/src/lib.rs","line":line,"column":column}]
        }))
        .unwrap();
        crate::searchtools::get_definitions_by_location(analyzer.analyzer(), params)
    };
    let intact = lookup(&warm, 1, 12);
    assert_eq!(intact.results[0].status, "resolved", "{intact:?}");
    assert!(intact.results[0].completion.is_complete(), "{intact:?}");
    assert_eq!(intact.results[0].definitions.len(), 1, "{intact:?}");
    assert_eq!(
        intact.results[0].definitions[0].path, "a/src/lib.rs",
        "{intact:?}"
    );
    let external = lookup(&warm, 2, 22);
    assert_eq!(
        external.results[0].status, "unresolvable_import_boundary",
        "{external:?}"
    );
    assert!(external.results[0].definitions.is_empty(), "{external:?}");
    assert!(
        external.results[0]
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "unindexed_import_boundary"),
        "{external:?}"
    );
    take_selected_publication_events_for_test(warm.store().unwrap());
    let snapshot = warm
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap()["rust"]
        .clone();
    let (b_key, b_topology, b_summary, a_summary): ([u8; 32], i64, i64, i64) = {
        let conn = warm.store().unwrap().read_conn().unwrap();
        conn.query_row(
            "SELECT b.unit_key,b.topology_id,b.summary_id,a.summary_id
            FROM rust_resolution_unit_summary_versions b
            JOIN rust_crate_topologies bt ON bt.topology_id=b.topology_id
            JOIN rust_resolution_unit_summary_versions a ON a.workspace_id=b.workspace_id
                AND a.generation=b.generation
            JOIN rust_crate_topologies at ON at.topology_id=a.topology_id
            WHERE bt.crate_name='b' AND bt.target_kind='lib'
                AND at.crate_name='a' AND at.target_kind='lib'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
    };
    assert_ne!(b_summary, a_summary);
    warm.store()
        .unwrap()
        .conn
        .execute_fixture(move |conn| -> rusqlite::Result<()> {
            assert_eq!(
                conn.execute(
                    "UPDATE rust_resolution_unit_summary_versions
            SET summary_id=?1 WHERE unit_key=?2 AND summary_id=?3",
                    rusqlite::params![a_summary, b_key.as_slice(), b_summary]
                )?,
                1
            );
            let violations: i64 =
                conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get(0)
                })?;
            assert_eq!(violations, 0, "the mutation must remain foreign-key valid");
            Ok(())
        })
        .unwrap();
    {
        let conn = warm.store().unwrap().read_conn().unwrap();
        assert_eq!(
            resolve_publications_for_test(&conn, &snapshot, &[(b_key, b_topology)]).unwrap(),
            [(b_key, None)],
            "B's selection cannot name A's sealed header"
        );
    }
    // No producer runs between this mutation and read: preserve B1's
    // unavailable behavior before B3's normal reconciliation can repair it.
    let damaged = lookup(&warm, 1, 12);
    assert!(!damaged.results[0].completion.is_complete(), "{damaged:?}");
    assert!(
        matches!(
            damaged.results[0].status.as_str(),
            "unavailable" | "incomplete"
        ),
        "{damaged:?}"
    );
    assert!(damaged.results[0].definitions.is_empty(), "{damaged:?}");
    assert!(
        damaged.results[0]
            .diagnostics
            .iter()
            .any(|diagnostic| matches!(
                diagnostic.kind.as_str(),
                "native_store_error" | "native_unavailable" | "resolution_input_unavailable"
            )),
        "{damaged:?}"
    );
    assert!(
        !damaged.results[0]
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "unindexed_import_boundary"),
        "{damaged:?}"
    );
    let file = project.file("c/src/lib.rs");
    file.write("pub use b::item;\npub use remote_dep::Unknown;\npub fn added() {}\n")
        .unwrap();
    let updated = warm.update(&BTreeSet::from([file]));
    let events = take_selected_publication_events_for_test(updated.store().unwrap());
    // B3 repairs canonical metadata after validated unchanged-summary reuse.
    // The consumer may proceed only through B's own exact selected publication.
    {
        let conn = updated.store().unwrap().read_conn().unwrap();
        let selected_identity = |key: &[u8; 32]| {
            conn.query_row(
                "SELECT rust.summary_id,version.summary_id,header.unit_key,header.lang,
                    header.unit_kind,header.publication_state
             FROM rust_resolution_unit_summary_versions rust
             JOIN resolution_unit_summary_versions version ON version.workspace_id=rust.workspace_id
              AND version.lang=rust.lang AND version.generation=rust.generation
              AND version.unit_key=rust.unit_key AND version.profile_digest=rust.profile_digest
              AND version.valid_from=rust.valid_from
             JOIN resolution_unit_summaries header ON header.summary_id=rust.summary_id
             WHERE rust.unit_key=?1 AND version.valid_until IS NULL",
                [key.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                },
            )
            .unwrap()
        };
        let repaired = selected_identity(&b_key);
        assert_eq!(
            repaired,
            (
                b_summary,
                b_summary,
                b_key.to_vec(),
                "rust".to_owned(),
                "rust_crate".to_owned(),
                "complete".to_owned()
            ),
            "repair must restore B's own validated identity"
        );
        assert_ne!(repaired.0, a_summary);
        assert!(
            events.iter().any(|event| event
                .resolved
                .iter()
                .any(|(unit, _, summary)| *unit == b_key && *summary == Some(b_summary))),
            "the consumer must use repaired B: {events:?}"
        );
        for event in &events {
            for (unit, _, summary) in &event.resolved {
                let summary = summary.expect("repair precedes the consumer's successful reads");
                assert_eq!(
                    selected_identity(unit),
                    (
                        summary,
                        summary,
                        unit.to_vec(),
                        "rust".to_owned(),
                        "rust_crate".to_owned(),
                        "complete".to_owned()
                    ),
                    "each event must use its own selected header: {event:?}"
                );
                if *unit == b_key {
                    assert_ne!(summary, a_summary, "B must never use A's header: {event:?}");
                }
            }
        }
        let snapshot = updated
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .clone();
        assert_eq!(
            resolve_publications_for_test(&conn, &snapshot, &[(b_key, b_topology)]).unwrap(),
            [(b_key, Some(b_summary))],
            "the repaired locator passes the exact shared guard"
        );
    }
    let answer = lookup(&updated, 1, 12);
    assert_eq!(answer.results[0].status, "resolved", "{answer:?}");
    assert!(answer.results[0].completion.is_complete(), "{answer:?}");
    assert_eq!(answer.results[0].definitions.len(), 1, "{answer:?}");
    assert_eq!(
        answer.results[0].definitions[0].path, "a/src/lib.rs",
        "{answer:?}"
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    assert_eq!(
        serde_json::to_vec(&answer).unwrap(),
        serde_json::to_vec(&lookup(&fresh, 1, 12)).unwrap(),
        "the repaired consumer answer must be byte-identical to fresh analysis"
    );
}

#[test]
#[hardwon(
    "#15226: an unavailable local dependency in demand route_starts crashed on NULL summary_id or aborted with StoreError"
)]
fn unavailable_local_dependency_demand_route_starts_stays_incomplete_without_store_error() {
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['app']\nresolver='2'\n")
        .file(
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='../shared.rs'\n[[bin]]\nname='runner'\npath='src/main.rs'\n",
        )
        .file("shared.rs", "pub fn run() {}\n")
        .file("app/src/main.rs", "fn main() { app::run(); }\n")
        .build();
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let params = serde_json::from_value(serde_json::json!({
        "references": [{"path": "app/src/main.rs", "line": 1, "column": 18}]
    }))
    .unwrap();
    let answer = crate::searchtools::get_definitions_by_location(warm.analyzer(), params);
    assert!(
        !answer.results[0].completion.is_complete(),
        "unavailable local dependency must stay incomplete: {answer:?}"
    );
    assert!(answer.results[0].definitions.is_empty(), "{answer:?}");
    assert!(
        !answer.results[0]
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "native_store_error"),
        "legitimately unavailable local dependency must not fail with native_store_error: {answer:?}"
    );
    assert!(
        !answer.results[0]
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "unindexed_import_boundary"),
        "local unavailable dependency must not become an external import boundary: {answer:?}"
    );
}

#[test]
#[hardwon(
    "#11173: late-discovered foreign name omissions were captured without reaching published completeness"
)]
fn a_late_foreign_name_omission_keeps_the_published_consumer_open() {
    for damage in ["owner", "name", "alternative", "partial_alternatives"] {
        check_late_foreign_name_omission(damage);
    }
}

#[test]
fn an_already_open_namespace_carries_late_partial_name_damage() {
    check_late_foreign_name_omission("namespace_open_partial");
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn check_late_foreign_name_omission(damage: &'static str) {
    eprintln!("late foreign-name damage control: {damage}");
    let child = match damage {
        "owner" => "rust_resolution_unit_summary_binding_owners",
        "name" => "rust_resolution_unit_summary_binding_names",
        _ => "rust_resolution_unit_summary_binding_alternatives",
    };
    let project=InlineTestProject::new().with_git()
        .file("Cargo.toml","[workspace]\nmembers=['provider','consumer','observer']\nresolver='2'\n")
        .file("provider/Cargo.toml","[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n")
        .file("consumer/Cargo.toml","[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n")
        .file("provider/src/lib.rs","pub struct Item;\n")
        .file("consumer/src/lib.rs","pub use provider::*;\n")
        .file("observer/Cargo.toml","[package]\nname='observer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nconsumer={path='../consumer'}\n")
        .file("observer/src/lib.rs","pub use consumer::Item;\n").build();
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let publication =
        |workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer, name: &str| {
            workspace.store().unwrap().read_conn().unwrap().query_row(
            "SELECT summary.summary_id,summary.complete FROM rust_resolution_unit_summary_versions crosswalk
             JOIN resolution_unit_summary_versions selected
               ON selected.workspace_id=crosswalk.workspace_id AND selected.lang=crosswalk.lang
              AND selected.generation=crosswalk.generation AND selected.unit_key=crosswalk.unit_key
              AND selected.profile_digest=crosswalk.profile_digest AND selected.valid_from=crosswalk.valid_from
              AND selected.summary_id=crosswalk.summary_id AND selected.valid_until IS NULL
             JOIN resolution_unit_summaries summary ON summary.summary_id=selected.summary_id
             JOIN rust_crate_topologies topology ON topology.topology_id=crosswalk.topology_id
             WHERE topology.crate_name=?1 AND topology.target_kind='lib'",[name],
            |row|Ok((row.get::<_,i64>(0)?,row.get::<_,bool>(1)?))).unwrap()
        };
    assert!(
        publication(&warm, "consumer").1,
        "intact consumer must be complete"
    );
    let intact_params = serde_json::from_value(serde_json::json!({
        "references":[{"path":"observer/src/lib.rs","line":1,"column":20}]
    }))
    .unwrap();
    let intact = crate::searchtools::get_definitions_by_location(warm.analyzer(), intact_params);
    assert_eq!(intact.results[0].status, "resolved", "{intact:?}");
    assert!(intact.results[0].completion.is_complete(), "{intact:?}");
    assert_eq!(intact.results[0].definitions.len(), 1, "{intact:?}");

    let provider = publication(&warm, "provider").0;
    let mutation = if damage == "owner" {
        format!("DELETE FROM {child} WHERE summary_id=?1 AND module_path='crate' AND kind='module'")
    } else {
        format!("DELETE FROM {child} WHERE summary_id=?1 AND namespace='type' AND name='Item'")
    };
    warm.store().unwrap().conn.execute_fixture(move |conn| {
        if damage=="namespace_open_partial" {
            let detail=r#"{"evidence":[{"subject_level":"binding","namespace":"type","reason":"OpenBoundary","boundary":"workspace_local"}]}"#;
            conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(?1,'open_export_inventory','crate',jsonb(?2))",rusqlite::params![provider,detail])?;
        }
        let removed=if matches!(damage,"partial_alternatives"|"namespace_open_partial") {
            assert_eq!(conn.execute("UPDATE rust_summary_inventory_name_coverage SET explicit_target_occurrences=3
                WHERE summary_id=?1 AND namespace='type' AND name='Item'",[provider])?,1);
            let original:i64=conn.query_row("SELECT alternative_handle FROM rust_resolution_unit_summary_binding_alternatives
                WHERE summary_id=?1 AND namespace='type' AND name='Item'",[provider],|row|row.get(0))?;
            let columns=conn.prepare("PRAGMA table_info(rust_resolution_unit_summary_binding_alternatives)")?
                .query_map([],|row|row.get::<_,String>(1))?.collect::<rusqlite::Result<Vec<_>>>()?;
            let projection=columns.iter().map(|column|if column=="alternative_handle" {
                "(SELECT max(alternative_handle)+1 FROM rust_resolution_unit_summary_binding_alternatives WHERE summary_id=?1)".to_owned()
            } else {column.clone()}).collect::<Vec<_>>().join(",");
            let copy=format!("INSERT INTO rust_resolution_unit_summary_binding_alternatives SELECT {projection}
                FROM rust_resolution_unit_summary_binding_alternatives WHERE summary_id=?1 AND alternative_handle=?2");
            for _ in 0..2 {assert_eq!(conn.execute(&copy,rusqlite::params![provider,original])?,1);}
            conn.execute("DELETE FROM rust_resolution_unit_summary_binding_alternatives WHERE summary_id=?1 AND alternative_handle=?2",rusqlite::params![provider,original])?
        } else {conn.execute(&mutation,[provider])?};
        assert!(removed>0,"the control must actually delete a child");
        let state:String=conn.query_row("SELECT publication_state FROM resolution_unit_summaries WHERE summary_id=?1",[provider],|row|row.get(0))?;
        assert_eq!(state,"complete","the selected header remains sealed");
        Ok::<_,rusqlite::Error>(())
    }).unwrap();
    let snapshot = warm
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap()["rust"]
        .clone();
    let old_consumer = publication(&warm, "consumer").0;
    let consumer_key: [u8; 32] = warm
        .store()
        .unwrap()
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT unit_key FROM resolution_unit_summaries WHERE summary_id=?1",
            [old_consumer],
            |row| row.get(0),
        )
        .unwrap();
    // Model a fresh consumer without changing the damaged provider or invoking
    // the recovery oracle that intentionally rejects its representation.
    warm.store().unwrap().conn.execute_fixture(move |conn| {
        let tx=conn.transaction()?;
        // Version locators intentionally restrict deletion of their publications.
        // Remove only this consumer's references before clearing its old products.
        tx.execute("DELETE FROM rust_resolution_unit_summary_versions WHERE unit_key=?1 AND lang='rust'",[consumer_key.as_slice()])?;
        tx.execute("DELETE FROM resolution_unit_summary_versions WHERE unit_key=?1 AND lang='rust'",[consumer_key.as_slice()])?;
        tx.execute("DELETE FROM rust_crate_versions WHERE crate_key=?1",[consumer_key.as_slice()])?;
        tx.execute(
            "DELETE FROM rust_package_route_input_versions WHERE input_set_id IN (
                SELECT input_set_id FROM rust_package_route_unit_inputs
                JOIN rust_crate_topologies USING(topology_id) WHERE crate_key=?1
            )", [consumer_key.as_slice()],
        )?;
        tx.execute("DELETE FROM rust_crate_topologies WHERE crate_key=?1",[consumer_key.as_slice()])?;
        tx.execute("DELETE FROM resolution_unit_summaries WHERE unit_key=?1 AND lang='rust'",[consumer_key.as_slice()])?;
        tx.commit()
    }).unwrap();
    let report = warm
        .store()
        .unwrap()
        .reconcile_rust_crates_for_deliberate_corruption_controls(
            &snapshot,
            brokk_bifrost_analysis::analyzer::store::rust_crates::CrateReconcileScope::Reached {
                crates: std::collections::HashSet::from([consumer_key]),
                from_revision: snapshot.revision,
                created: Vec::new(),
            },
        )
        .unwrap();
    assert!(report.failed.is_empty(), "{damage}: {report:?}");
    let updated = &warm;
    let (consumer, complete) = publication(updated, "consumer");
    assert!(
        !complete,
        "{damage}: late obligations must reach published completeness"
    );
    let open: i64 = updated
        .store()
        .unwrap()
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM rust_resolution_unit_summary_gaps WHERE summary_id=?1
         AND gap_kind='open_export_inventory' AND subject IN ('crate','crate::Item')",
            [consumer],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        open > 0,
        "{damage}: an openness capture alone is insufficient"
    );
    let params = serde_json::from_value(serde_json::json!({
        "references":[{"path":"observer/src/lib.rs","line":1,"column":20}]
    }))
    .unwrap();
    let answer = crate::searchtools::get_definitions_by_location(updated.analyzer(), params);
    assert!(
        !answer.results[0].completion.is_complete(),
        "{damage}: affected navigation must remain incomplete: {answer:?}"
    );
    assert_ne!(
        answer.results[0].status, "unresolvable_import_boundary",
        "{damage}: this is local damaged state: {answer:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11173: a carried provider needed a topology worker to rebind an intact summary"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test fixture publication metadata and diagnostics"
)]
fn a_carried_provider_rebinds_its_summary_before_the_consumer_publishes_a_frontier() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::CrateReconcileScope;
    use brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::{
        rust_unit_summary_derivation_identity,
        rust_unit_summary_derivation_identity_before_last_token,
    };
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let original = "pub struct Item;\n";
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['provider','consumer']\nresolver='2'\n")
        .file("provider/Cargo.toml", "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n")
        .file("provider/src/lib.rs", original)
        .file("consumer/Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n")
        .file("consumer/src/lib.rs", "pub use provider::*;\n")
        .build();
    let selected = |workspace: &WorkspaceAnalyzer, name: &str| {
        workspace.store().unwrap().read_conn().unwrap().query_row(
            "SELECT topology.crate_key, topology.topology_id, crosswalk.summary_id
             FROM rust_crate_versions version JOIN rust_crate_topologies topology USING(topology_id)
             JOIN rust_resolution_unit_summary_versions crosswalk
               ON crosswalk.workspace_id=version.workspace_id AND crosswalk.generation=version.generation
              AND crosswalk.unit_key=version.crate_key AND crosswalk.topology_id=version.topology_id
             JOIN resolution_unit_summary_versions summary
               ON summary.workspace_id=crosswalk.workspace_id AND summary.lang=crosswalk.lang
              AND summary.generation=crosswalk.generation AND summary.unit_key=crosswalk.unit_key
              AND summary.profile_digest=crosswalk.profile_digest AND summary.valid_from=crosswalk.valid_from
              AND summary.summary_id=crosswalk.summary_id AND summary.valid_until IS NULL
             WHERE version.valid_until IS NULL AND topology.crate_name=?1 AND topology.target_kind='lib'",
            [name],
            |row| Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
        ).unwrap()
    };
    let assert_no_handoffs = |store: &AnalyzerStore| {
        let handoffs = store.take_rust_witness_handoffs_for_test();
        assert!(
            handoffs
                .iter()
                .all(|pass| pass.carried_summary_to_produced.is_empty()
                    && pass.topology_only_to_produced.is_empty()),
            "an ordinary pass must produce only on its first worker handoff: {handoffs:?}"
        );
    };
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    warm.store()
        .unwrap()
        .take_rust_staged_measurements_for_test();
    assert_no_handoffs(warm.store().unwrap());
    let (provider, topology_a, summary_a) = selected(&warm, "provider");
    let source = project.file("provider/src/lib.rs");
    // The consumer's glob must read a different binding when A is restored.
    source
        .write("pub struct RenamedItem;\npub use missing::*;\n")
        .unwrap();
    let warm = warm.update(&BTreeSet::from([source.clone()]));
    let (provider_b, topology_b, summary_b) = selected(&warm, "provider");
    assert_eq!(provider_b, provider);
    assert_ne!(topology_b, topology_a);
    assert_ne!(summary_b, summary_a);
    let (consumer, _, _) = selected(&warm, "consumer");
    let store = warm.store().unwrap();
    let changed_input_products = store.take_rust_staged_measurements_for_test();
    assert_eq!(
        changed_input_products
            .iter()
            .filter(|entry| entry.crate_name == "provider")
            .count(),
        1,
        "a changed provider input must regenerate: {changed_input_products:?}"
    );
    assert_no_handoffs(store);
    let publication_digest = |summary, topology| -> [u8; 32] {
        store.read_conn().unwrap().query_row(
            "SELECT summary.summary_digest FROM resolution_unit_summaries summary
             JOIN resolution_unit_summary_reads context USING(summary_id)
             JOIN rust_crate_topologies topology ON topology.topology_id=?2
             WHERE summary.summary_id=?1 AND context.kind='context_publication'
               AND context.digest=topology.topology_digest
               AND (SELECT count(*) FROM resolution_unit_summary_reads reads
                    WHERE reads.summary_id=summary.summary_id AND reads.kind='context_publication')=1",
            rusqlite::params![summary, topology],
            |row| row.get(0),
        ).unwrap()
    };
    let digest_a = publication_digest(summary_a, topology_a);
    let digest_b = publication_digest(summary_b, topology_b);
    assert_ne!(digest_a, digest_b);
    let snapshot = warm
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap()["rust"]
        .clone();
    store
        .conn
        .execute_fixture(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "DELETE FROM rust_resolution_unit_summary_versions WHERE unit_key=?1",
                [consumer.as_slice()],
            )?;
            tx.execute(
                "DELETE FROM resolution_unit_summary_versions WHERE lang='rust' AND unit_key=?1",
                [consumer.as_slice()],
            )?;
            tx.execute(
                "DELETE FROM rust_crate_versions WHERE crate_key=?1",
                [consumer.as_slice()],
            )?;
            tx.execute(
                "DELETE FROM rust_package_route_input_versions WHERE input_set_id IN (
                    SELECT input_set_id FROM rust_package_route_unit_inputs
                    JOIN rust_crate_topologies USING(topology_id) WHERE crate_key=?1
                )",
                [consumer.as_slice()],
            )?;
            tx.execute(
                "DELETE FROM rust_crate_topologies WHERE crate_key=?1",
                [consumer.as_slice()],
            )?;
            tx.execute(
                "DELETE FROM resolution_unit_summaries WHERE lang='rust' AND unit_key=?1",
                [consumer.as_slice()],
            )?;
            // Keep the provider's ordinary hydration inputs current while
            // deliberately preserving its original context publication read.
            tx.execute_batch(
                "CREATE TEMP TABLE reselection_saved_members AS
                    SELECT * FROM resolution_unit_summary_members WHERE 0;
                 CREATE TEMP TABLE reselection_saved_reads AS
                    SELECT * FROM resolution_unit_summary_reads WHERE 0;
                 CREATE TEMP TABLE reselection_saved_input_files AS
                    SELECT * FROM resolution_unit_summary_input_files WHERE 0;",
            )?;
            tx.execute(
                "INSERT INTO temp.reselection_saved_members
                    SELECT * FROM resolution_unit_summary_members WHERE summary_id=?1",
                [summary_a],
            )?;
            tx.execute(
                "INSERT INTO temp.reselection_saved_reads
                    SELECT * FROM resolution_unit_summary_reads
                    WHERE summary_id=?1 AND kind<>'context_publication'",
                [summary_a],
            )?;
            assert_eq!(
                tx.execute(
                    "UPDATE resolution_unit_summary_members AS member
                 SET (blob_id,member_surface_fingerprint,member_no_facts_oid)=(
                    SELECT blob_id,member_surface_fingerprint,member_no_facts_oid
                    FROM resolution_unit_summary_members AS verified
                    WHERE verified.summary_id=?2 AND verified.rel_path=member.rel_path
                      AND verified.source_role=member.source_role
                 ) WHERE member.summary_id=?1",
                    rusqlite::params![summary_a, summary_b],
                )?,
                1
            );
            tx.execute(
                "UPDATE resolution_unit_summary_reads AS recorded SET digest=(
                    SELECT digest FROM resolution_unit_summary_reads AS verified
                    WHERE verified.summary_id=?2 AND verified.kind=recorded.kind
                      AND verified.key_digest=recorded.key_digest
                 ) WHERE recorded.summary_id=?1 AND recorded.kind<>'context_publication'",
                rusqlite::params![summary_a, summary_b],
            )?;
            let input_files = tx.execute(
                "INSERT INTO temp.reselection_saved_input_files
                    SELECT * FROM resolution_unit_summary_input_files WHERE summary_id=?1",
                [summary_a],
            )?;
            assert!(
                input_files > 0,
                "the fixture must include the root path probe"
            );
            assert_eq!(
                tx.execute(
                    "UPDATE resolution_unit_summary_input_files AS recorded
                     SET input_value_kind=verified.input_value_kind,input_value=verified.input_value
                     FROM resolution_unit_summary_input_files AS verified
                     WHERE recorded.summary_id=?1 AND verified.summary_id=?2
                       AND verified.rel_path=recorded.rel_path
                       AND verified.source_role=recorded.source_role",
                    rusqlite::params![summary_a, summary_b],
                )?,
                input_files,
                "every recorded input file must be current for B"
            );
            // Keep the locators consistent with each other, while the selected
            // topology's context differs from the immutable summary's read.
            assert_eq!(
                tx.execute(
                    "UPDATE rust_resolution_unit_summary_versions SET summary_id=?1
             WHERE unit_key=?2 AND topology_id=?3 AND summary_id=?4",
                    rusqlite::params![summary_a, provider.as_slice(), topology_b, summary_b],
                )?,
                1
            );
            assert_eq!(
                tx.execute(
                    "UPDATE resolution_unit_summary_versions SET summary_id=?1
             WHERE lang='rust' AND unit_key=?2 AND summary_id=?3 AND valid_until IS NULL",
                    rusqlite::params![summary_a, provider.as_slice(), summary_b],
                )?,
                1
            );
            tx.commit()
        })
        .unwrap();
    assert_eq!(
        selected(&warm, "provider"),
        (provider, topology_b, summary_a)
    );

    take_selected_publication_events_for_test(store);
    // Every successful topology worker checks the open version on the writer,
    // including cache hits that skip export derivation and emit no read event.
    let topology_workers = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&topology_workers);
    let listener = store.conn.execute(move |conn| {
        attach_listener(
            conn,
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.starts_with(
                        "SELECT topology_id, valid_from, manifest_file_version_id FROM rust_crate_versions",
                    )
                {
                    observed.fetch_add(1, Ordering::Relaxed);
                }
            }),
        )
    });
    let reconcile_consumer = |store: &AnalyzerStore, snapshot: &_| {
        store
            .reconcile_rust_crates_for_deliberate_corruption_controls(
                snapshot,
                CrateReconcileScope::Reached {
                    crates: std::collections::HashSet::from([consumer]),
                    from_revision: snapshot.revision,
                    created: Vec::new(),
                },
            )
            .unwrap()
    };
    let report = reconcile_consumer(store, &snapshot);
    drop(listener);
    assert!(
        !report.cancelled && report.failed.is_empty() && report.rebound_count > 0,
        "reconcile must rebind an existing summary and settle: {report:?}"
    );
    assert_eq!(
        selected(&warm, "provider"),
        (provider, topology_b, summary_b),
        "the carried pass must replace the mismatched locator with B's existing summary"
    );
    let events = take_selected_publication_events_for_test(store);
    assert_eq!(
        topology_workers.load(Ordering::Relaxed),
        1,
        "only the consumer should run a topology worker: {events:?}"
    );
    let provider_reads: Vec<_> = events
        .iter()
        .filter(|event| event.consumer == consumer)
        .flat_map(|event| &event.resolved)
        .filter(|(unit, _, _)| *unit == provider)
        .copied()
        .collect();
    assert_eq!(
        provider_reads,
        [(provider, topology_b, Some(summary_b))],
        "the consumer must derive after the carried repair: {events:?}"
    );
    let (_, consumer_topology, consumer_summary) = selected(&warm, "consumer");
    let conn = store.read_conn().unwrap();
    let captures = conn
        .prepare(
            "SELECT frontier.topology_id, frontier.summary_id, capture.captured_publication_digest
             FROM rust_content_frontiers frontier
             JOIN rust_frontier_providers capture USING(frontier_id)
             WHERE frontier.consumer_unit=?1 AND capture.provider_unit=?2",
        )
        .unwrap()
        .query_map(
            rusqlite::params![consumer.as_slice(), provider.as_slice()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<[u8; 32]>>(2)?,
                ))
            },
        )
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        captures,
        [(consumer_topology, Some(consumer_summary), Some(digest_b))],
        "the selected consumer summary's durable evidence must capture B only"
    );
    drop(conn);
    assert_no_handoffs(store);

    // Derive B again in a new store. Use the topology/summary differential on
    // each store, and compare stable publication digests and witness rows
    // without their store-local allocation IDs.
    let publication = |workspace: &WorkspaceAnalyzer, name: &str| {
        let (unit, topology, summary) = selected(workspace, name);
        let conn = workspace.store().unwrap().read_conn().unwrap();
        let header: String = conn
            .query_row(
                "SELECT json_array(hex(s.lookup_digest),hex(s.summary_digest),hex(s.output_digest),
                               hex(s.interface_digest),hex(f.raw_input),hex(f.content_key),
                               hex(f.publication_context),f.provider_count,f.reader_count,
                               f.key_count,f.footprint_count)
             FROM rust_content_frontiers f JOIN resolution_unit_summaries s USING(summary_id)
             WHERE f.consumer_unit=?1 AND f.topology_id=?2 AND f.summary_id=?3",
                rusqlite::params![unit.as_slice(), topology, summary],
                |row| row.get(0),
            )
            .unwrap();
        let witnesses = conn.prepare(
            "SELECT json_array(hex(p.provider_unit),hex(p.captured_publication_digest),
                               p.availability,p.read_kind,r.reader,hex(r.expected_digest),r.key_count)
             FROM rust_content_frontiers f
             JOIN rust_frontier_providers p USING(frontier_id)
             LEFT JOIN rust_frontier_readers r USING(provider_id)
             WHERE f.consumer_unit=?1 AND f.topology_id=?2 AND f.summary_id=?3
             ORDER BY p.provider_unit,r.reader",
        ).unwrap().query_map(rusqlite::params![unit.as_slice(), topology, summary], |row| {
            row.get::<_, String>(0)
        }).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        (header, witnesses)
    };
    let paths = ["provider/src/lib.rs", "consumer/src/lib.rs"];
    let render = crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers;
    let fresh_b = project.certified_workspace_analyzer(AnalyzerConfig::default());
    for workspace in [&warm, &fresh_b] {
        workspace
            .store()
            .unwrap()
            .assert_rust_summary_differential_for_test();
    }
    for name in ["provider", "consumer"] {
        assert_eq!(
            publication(&warm, name),
            publication(&fresh_b, name),
            "{name}"
        );
    }
    assert_eq!(render(&warm, &paths), render(&fresh_b, &paths));

    // Restore the fixture's historical inputs so A can be selected again.
    store.conn.execute_fixture(move |conn| {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "UPDATE resolution_unit_summary_members AS member
             SET (blob_id,member_surface_fingerprint,member_no_facts_oid)=(
                SELECT blob_id,member_surface_fingerprint,member_no_facts_oid
                FROM temp.reselection_saved_members WHERE member_ordinal=member.member_ordinal
             ) WHERE member.summary_id=(SELECT summary_id FROM temp.reselection_saved_members);
             UPDATE resolution_unit_summary_reads AS recorded SET digest=(
                SELECT digest FROM temp.reselection_saved_reads WHERE read_ordinal=recorded.read_ordinal
             ) WHERE recorded.summary_id=(SELECT summary_id FROM temp.reselection_saved_reads LIMIT 1)
               AND recorded.kind<>'context_publication';
             UPDATE resolution_unit_summary_input_files AS recorded
             SET input_value_kind=saved.input_value_kind,input_value=saved.input_value
             FROM temp.reselection_saved_input_files AS saved
             WHERE recorded.summary_id=saved.summary_id AND recorded.input_ordinal=saved.input_ordinal;
             DROP TABLE temp.reselection_saved_members;
             DROP TABLE temp.reselection_saved_reads;
             DROP TABLE temp.reselection_saved_input_files;",
        )?;
        tx.commit()
    }).unwrap();

    source.write(original).unwrap();
    let restored = warm.update(&BTreeSet::from([source]));
    assert_eq!(
        selected(&restored, "provider"),
        (provider, topology_a, summary_a)
    );
    assert_ne!(selected(&restored, "consumer").1, consumer_topology);
    let events = take_selected_publication_events_for_test(restored.store().unwrap());
    assert!(
        events.iter().any(|event| {
            event.consumer == consumer
                && event
                    .resolved
                    .contains(&(provider, topology_a, Some(summary_a)))
        }),
        "restoring A must derive the consumer against its selected summary: {events:?}"
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    assert_eq!(render(&restored, &paths), render(&fresh, &paths));

    // Rotate the provider summary producer, preserving the selected topology
    // and its proof. An older producer key must require one fresh staged turn.
    let store = restored.store().unwrap();
    assert_no_handoffs(store);
    store.take_rust_staged_measurements_for_test();
    store
        .conn
        .execute_fixture(move |conn| {
            assert_eq!(
                conn.execute(
                    "UPDATE resolution_unit_summaries SET derivation_identity=?1,
                lookup_digest=CAST(printf('%032x', summary_id) AS BLOB),
                summary_digest=CAST(printf('%032x', summary_id) AS BLOB)
             WHERE unit_key=?2",
                    rusqlite::params![
                        rust_unit_summary_derivation_identity_before_last_token(),
                        provider.as_slice()
                    ],
                )?,
                2
            );
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    let snapshot = restored
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap()["rust"]
        .clone();
    let report = reconcile_consumer(store, &snapshot);
    assert!(!report.cancelled && report.failed.is_empty(), "{report:?}");
    assert_no_handoffs(store);
    let rotated_products = store.take_rust_staged_measurements_for_test();
    assert_eq!(
        rotated_products
            .iter()
            .filter(|entry| entry.crate_name == "provider" && entry.forced_summary_products)
            .count(),
        1,
        "producer rotation must regenerate the carried owner: {rotated_products:?}"
    );
    let (_, topology, summary) = selected(&restored, "provider");
    assert_eq!(topology, topology_a);
    assert_ne!(summary, summary_a);
    let producer: [u8; 32] = store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT derivation_identity FROM resolution_unit_summaries WHERE summary_id=?1",
            [summary],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(producer, rust_unit_summary_derivation_identity());
}

#[test]
fn only_deliberate_corruption_controls_use_the_reconciliation_seam() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let needle = concat!(
        "reconcile_rust_crates_",
        "for_deliberate_corruption_controls"
    );
    let mut references = Vec::new();
    for file in crate::engine_tests::rust_analyzer_store_semantic_ir_tests::rust_departing_root_tests::source_files(root,"rs") {
        let text=std::fs::read_to_string(&file).unwrap();
        let count=text.matches(needle).count();
        if count>0 {references.push((file.strip_prefix(root).unwrap().to_path_buf(),count));}
    }
    assert_eq!(
        references,
        vec![
            (
                std::path::PathBuf::from("bifrost-store/src/analyzer/store/rust_crates.rs"),
                1
            ),
            (
                std::path::PathBuf::from(
                    "bifrost-tools/src/engine_tests/rust_selected_publication.rs"
                ),
                2
            ),
        ]
    );
}

#[test]
#[hardwon(
    "0ffa3d31b863: blocked carried consumers verified frontiers before their provider published"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test fixture publication metadata and diagnostics"
)]
fn blocked_carried_consumers_wait_for_the_provider_cutoff() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::CrateReconcileScope;
    use brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity_before_last_token;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::persistent_store_context_without_automatic_gc;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use std::sync::{Arc, Mutex};

    let leaves = ["leaf_a", "leaf_b", "leaf_c", "leaf_d"];
    let fixture = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['provider','middle','leaf_*']\nresolver='2'\n")
        .file("provider/Cargo.toml", "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n")
        .file("provider/src/lib.rs", "pub struct Item;\n")
        .file("middle/Cargo.toml", "[package]\nname='middle'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='../provider'}\n")
        .file("middle/src/lib.rs", "pub use provider::*;\n");
    let fixture = leaves.into_iter().fold(fixture, |fixture, leaf| {
        fixture
            .file(format!("{leaf}/Cargo.toml"), format!("[package]\nname='{leaf}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nmiddle={{path='../middle'}}\n"))
            .file(format!("{leaf}/src/lib.rs"), "pub use middle::*;\n")
    }).build();
    let project = fixture.certified_project_dyn();
    let open_store = || persistent_store_context_without_automatic_gc(project.as_ref()).unwrap();
    let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
        project.clone(),
        AnalyzerConfig::default(),
        open_store(),
    )
    .unwrap();
    let snapshot = workspace
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap()["rust"]
        .clone();
    let selected = |store: &AnalyzerStore| {
        let conn = store.read_conn().unwrap();
        conn.prepare(
            "SELECT context.crate_name, version.unit_key, version.summary_id
             FROM resolution_unit_summary_versions version
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL AND context.target_kind='lib'",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get::<_, String>(0)?, (row.get::<_, [u8; 32]>(1)?, row.get::<_, i64>(2)?))))
        .unwrap()
        .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()
        .unwrap()
    };
    let before = selected(workspace.store().unwrap());
    let (provider, provider_summary) = before["provider"];
    assert_eq!(before.len(), 6);
    drop(workspace);

    // Open a new budget so the carried workers can only reload durable proofs.
    let context = open_store();
    let store = &context.store;
    store
        .conn
        .execute_fixture(move |conn| {
            assert_eq!(
                conn.execute(
                    "UPDATE resolution_unit_summaries SET derivation_identity=?1,
             lookup_digest=zeroblob(32), summary_digest=zeroblob(32) WHERE summary_id=?2",
                    rusqlite::params![
                        rust_unit_summary_derivation_identity_before_last_token(),
                        provider_summary
                    ],
                )?,
                1
            );
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();

    // The provider must verify once to reach the deferral and again in the
    // worker. Use the carried batch boundary to exclude the worker's lookup.
    #[derive(Default)]
    struct Samples {
        deferred: Option<[u64; 2]>,
        swept: Option<[u64; 2]>,
        topology_worker_writes: usize,
    }
    let samples = Arc::new(Mutex::new(Samples::default()));
    let observed = Arc::clone(&samples);
    let budget = store.cache_budget.clone();
    let listener = store.conn.execute(move |conn| {
        attach_listener(
            conn,
            Arc::new(move |event| {
                let ListenerEvent::Statement { sql: Some(sql), .. } = event else {
                    return;
                };
                let mut samples = observed.lock().unwrap();
                if sql == "UPDATE temp.rust_unit_summary_units SET pending=1 WHERE unit_id=?1" {
                samples.deferred.get_or_insert_with(|| budget.rust_frontier_counts_for_test());
            } else if sql.starts_with(
                "SELECT topology_id, valid_from, manifest_file_version_id FROM rust_crate_versions",
            ) {
                samples.topology_worker_writes += 1;
            } else if sql == "DELETE FROM temp.rust_unit_summary_proven_owners"
                && samples.deferred.is_some()
                && samples.topology_worker_writes == 0
            {
                samples.swept = Some(budget.rust_frontier_counts_for_test());
            }
            }),
        )
    });
    let report = store
        .reconcile_rust_crates_scoped_for_test(
            &snapshot,
            CrateReconcileScope::Reached {
                crates: Default::default(),
                from_revision: snapshot.revision,
                created: Vec::new(),
            },
        )
        .unwrap();
    drop(listener);
    assert!(!report.cancelled && report.failed.is_empty(), "{report:?}");
    let samples = samples.lock().unwrap();
    if let (Some(deferred), Some(swept)) = (samples.deferred, samples.swept) {
        let blocked_work: [u64; 2] = std::array::from_fn(|i| swept[i] - deferred[i]);
        eprintln!(
            "carried frontier counts [loads, verifications]: {deferred:?} at deferral, {swept:?} at end of sweep, {blocked_work:?} blocked"
        );
        assert_eq!(
            blocked_work,
            [0, 0],
            "blocked consumers must wait for the provider"
        );
    } else {
        // Under B2 summary-backed discovery, a producer-rotated provider is
        // already pending before the carried sweep begins, so it never defers
        // and its blocked consumers do zero frontier work before the worker.
        assert_eq!(
            samples.deferred, None,
            "a deferred provider must resume the carried sweep"
        );
    }
    assert_eq!(
        samples.topology_worker_writes, 1,
        "only the provider needs a topology worker"
    );

    let products = store.take_rust_staged_measurements_for_test();
    let forced: Vec<_> = products
        .iter()
        .filter(|entry| entry.forced_summary_products)
        .map(|entry| entry.crate_name.as_str())
        .collect();
    assert_eq!(forced, ["provider"], "{products:?}");
    let after = selected(store);
    assert_ne!(after["provider"], (provider, provider_summary));
    for name in std::iter::once("middle").chain(leaves) {
        assert_eq!(
            after[name], before[name],
            "{name} must retain its valid publication after the cutoff"
        );
    }
    store.assert_rust_summary_differential_for_test();
    let handoffs = store.take_rust_witness_handoffs_for_test();
    assert!(
        handoffs
            .iter()
            .all(|pass| pass.carried_summary_to_produced.is_empty()
                && pass.topology_only_to_produced.is_empty()),
        "{handoffs:?}"
    );
}

#[test]
#[hardwon(
    "#14219: a consumer derived while its direct dependency was selected but unpublished reused that proof once the summary was published again under the same topology (review of 77853f6..2468f54)"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: diagnostic setup and comparison of stored rows between warm and fresh stores"
)]
fn restored_direct_dependency_summary_rederives_the_consumer() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::CrateReconcileScope;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = chain_project(1);
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let topology_of = |analyzer: &WorkspaceAnalyzer, name: &str| -> (Vec<u8>, i64) {
        analyzer
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT crate_key, topology_id FROM rust_crate_topologies
                 WHERE crate_name=?1 AND target_kind='lib'",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    };
    let (b_key, b_topology) = topology_of(&warm, "b");
    let (_, a_topology) = topology_of(&warm, "a");
    // B keeps its selected topology while its summary version names A's: B is
    // selected but unpublished, and an edit to C derives C against it.
    let point_b_summary_at = |analyzer: &WorkspaceAnalyzer, topology: i64| {
        let b_key = b_key.clone();
        analyzer
            .store()
            .unwrap()
            .conn
            .execute_fixture(move |conn| {
                conn.execute(
                    "UPDATE rust_resolution_unit_summary_versions SET topology_id = ?1
                     WHERE unit_key = ?2",
                    rusqlite::params![topology, b_key],
                )
            })
            .unwrap();
    };
    point_b_summary_at(&warm, a_topology);
    take_selected_publication_events_for_test(warm.store().unwrap());
    // Keep B's summary unpublished during C's first derive so C genuinely
    // observes B as selected-but-unpublished under B3's roster repair.
    let store = warm.store().unwrap();
    store
        .conn
        .execute_fixture(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER keep_b_unpublished
                 BEFORE INSERT ON rust_resolution_unit_summary_versions
                 WHEN NEW.unit_key = (
                   SELECT crate_key FROM rust_crate_topologies
                   WHERE crate_name='b' AND target_kind='lib' LIMIT 1
                 )
                 BEGIN SELECT RAISE(IGNORE); END;",
            )
        })
        .unwrap();
    let snapshot = store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT workspace_id, generation, revision FROM workspace_heads WHERE lang='rust'",
            [],
            |row| {
                Ok(WorkspaceSnapshotId {
                    workspace_id: brokk_bifrost_analysis::analyzer::store::WorkspaceId(row.get(0)?),
                    lang: "rust".into(),
                    generation:
                        brokk_bifrost_analysis::analyzer::store::GenerationId::from_persisted(
                            row.get(1)?,
                        ),
                    revision: row.get(2)?,
                })
            },
        )
        .unwrap();
    let c_key: [u8; 32] = topology_of(&warm, "c").0.try_into().unwrap();
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "DELETE FROM resolution_unit_summary_versions WHERE unit_key = ?1",
                [c_key.as_slice()],
            )?;
            conn.execute(
                "DELETE FROM rust_crate_versions WHERE crate_key = ?1",
                [c_key.as_slice()],
            )
        })
        .unwrap();
    let unpublished_report = store
        .reconcile_rust_crates_scoped_for_test(
            &snapshot,
            CrateReconcileScope::Reached {
                crates: [c_key].into_iter().collect(),
                from_revision: snapshot.revision,
                created: Vec::new(),
            },
        )
        .unwrap();
    assert!(
        unpublished_report.failed.is_empty(),
        "{unpublished_report:?}"
    );
    let events = take_selected_publication_events_for_test(store);
    assert!(
        events.iter().any(|event| event
            .resolved
            .iter()
            .any(|(unit, _, summary)| unit.as_slice() == b_key && summary.is_none())),
        "C derived with B selected but unpublished: {events:?}"
    );

    // B's summary is published again under its unchanged topology. A pass that
    // reaches C with C's own inputs unchanged must not reuse the old proof.
    store
        .conn
        .execute_fixture(|conn| conn.execute_batch("DROP TRIGGER keep_b_unpublished;"))
        .unwrap();
    point_b_summary_at(&warm, b_topology);
    let reconciled = store
        .reconcile_rust_crates_scoped_for_test(
            &snapshot,
            CrateReconcileScope::Reached {
                crates: [c_key].into_iter().collect(),
                from_revision: snapshot.revision,
                created: Vec::new(),
            },
        )
        .unwrap();
    assert!(reconciled.failed.is_empty(), "{reconciled:?}");

    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    assert_eq!(
        live_crate_rows(&store.read_conn().unwrap()),
        live_crate_rows(&fresh.store().unwrap().read_conn().unwrap()),
        "after B's summary returns, C equals a fresh build"
    );
}

fn macro_use_project(macro_name: &str, body: &str) -> BuiltInlineTestProject {
    InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b']\nresolver='2'\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file(
            "a/src/lib.rs",
            format!("#[macro_export]\nmacro_rules! {macro_name} {{ () => {{}}; }}\npub fn f() {{{body}}}\n"),
        )
        .file("b/src/lib.rs", "#[macro_use]\nextern crate a;\npub fn g() { m1!(); }\n")
        .build()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn a_dependencys_root_macro_export_moves_its_consumer_but_a_body_edit_does_not() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = macro_use_project("m1", "");
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    take_selected_publication_events_for_test(warm.store().unwrap());
    let derived_consumers =
        |events: &[SelectedPublicationEvent], store: &AnalyzerStore| -> Vec<String> {
            let conn = store.read_conn().unwrap();
            let mut names: Vec<String> = events
                .iter()
                .map(|event| {
                    conn.query_row(
                        "SELECT crate_name FROM rust_crate_topologies WHERE crate_key = ?1 LIMIT 1",
                        [event.consumer.as_slice()],
                        |row| row.get(0),
                    )
                    .unwrap()
                })
                .collect();
            names.sort();
            names.dedup();
            names
        };

    // A body edit of `f` leaves a's public macro and name surface equal: b is not derived again.
    let file = project.file("a/src/lib.rs");
    file.write("#[macro_export]\nmacro_rules! m1 { () => {}; }\npub fn f() { let _unused = 1; }\n")
        .unwrap();
    let updated: WorkspaceAnalyzer = warm.update(&BTreeSet::from([file]));
    let events = take_selected_publication_events_for_test(updated.store().unwrap());
    assert!(
        !derived_consumers(&events, updated.store().unwrap()).contains(&"b".to_owned()),
        "an unread body edit must not derive the consumer again: {events:?}"
    );

    // Renaming the exported macro changes only the macro-use read of b.
    let file = project.file("a/src/lib.rs");
    file.write("#[macro_export]\nmacro_rules! m2 { () => {}; }\npub fn f() { let _unused = 1; }\n")
        .unwrap();
    let renamed = updated.update(&BTreeSet::from([file]));
    let events = take_selected_publication_events_for_test(renamed.store().unwrap());
    assert!(
        derived_consumers(&events, renamed.store().unwrap()).contains(&"b".to_owned()),
        "a changed root macro export must derive the consumer again: {events:?}"
    );
}

#[test]
#[hardwon(
    "#11173: fragment-local identity digests collide across files, so a summary declaration export named another file's member (an include!d file's, or the includer's)"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn a_summary_declaration_export_names_the_file_that_declares_it() {
    let project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "pub struct Own;\nmod missing;\ninclude!(\"inc.rs\");\nmod child;\n",
        )
        .file(
            "src/inc.rs",
            "pub struct Included;\npub fn included_fn() {}\n",
        )
        .file("src/child.rs", "pub struct Child;\n")
        .build();
    let analyzer = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let conn = analyzer.store().unwrap().read_conn().unwrap();
    let mut statement = conn
        .prepare(
            "SELECT e.module_path || ' ' || e.name, m.rel_path, e.declaration_site
             FROM rust_resolution_unit_summary_exports e
             JOIN resolution_unit_summary_versions v ON v.summary_id = e.summary_id
             LEFT JOIN resolution_unit_summary_members m
               ON m.summary_id = e.summary_id AND m.member_ordinal = e.declaration_member_ordinal
             WHERE v.valid_until IS NULL AND e.origin = 'declaration' AND e.namespace = 'type'
             ORDER BY 1",
        )
        .unwrap();
    let rows: Vec<(String, Option<String>, Option<i64>)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let file = |name: &str| {
        rows.iter()
            .find(|row| row.0.ends_with(name))
            .unwrap()
            .1
            .clone()
    };
    // `Own` and `missing` are written in lib.rs; `Included` lives in the include!d inc.rs.
    assert_eq!(file(" Own").as_deref(), Some("src/lib.rs"), "{rows:?}");
    assert_eq!(file(" missing").as_deref(), Some("src/lib.rs"), "{rows:?}");
    assert_eq!(file(" Included").as_deref(), Some("src/inc.rs"), "{rows:?}");
    assert_eq!(file(" Child").as_deref(), Some("src/child.rs"), "{rows:?}");
    assert!(
        rows.iter().all(|row| row.1.is_some()),
        "every declaration has a member: {rows:?}"
    );
}

fn trait_source_project(path: &str) -> BuiltInlineTestProject {
    InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b']\nresolver='2'\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("a/src/lib.rs", format!("#[path = \"{path}\"]\npub mod tr;\npub use tr::Tr;\n"))
        .file("a/src/tr_old.rs", "pub trait Tr { fn m(&self) {} }\n")
        .file("b/src/lib.rs", "pub struct S;\nimpl a::Tr for S {}\n")
        .build()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn moving_a_dependencys_source_file_reuses_the_consumer_with_current_ranges() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = trait_source_project("tr_old.rs");
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    take_selected_publication_events_for_test(warm.store().unwrap());
    let output_of_a = |store: &AnalyzerStore| -> Vec<u8> {
        store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT summary.output_digest FROM resolution_unit_summary_versions version
                 JOIN resolution_unit_summaries summary USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                 WHERE version.valid_until IS NULL AND context.crate_name = 'a' AND context.target_kind = 'lib'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    let before = output_of_a(warm.store().unwrap());
    let consumer_key = |workspace: &WorkspaceAnalyzer| {
        workspace.store().unwrap().read_conn().unwrap().query_row("SELECT t.topology_digest FROM rust_crate_versions v JOIN rust_crate_topologies t USING(topology_id) WHERE v.valid_until IS NULL AND t.crate_name='b' AND t.target_kind='lib'",[],|row|row.get::<_,Vec<u8>>(0)).unwrap()
    };
    let before_consumer = consumer_key(&warm);
    // Only the path of the file that holds the trait moves: its bytes, the module path and
    // the exported names stay equal. #11187 materializes this location from the owner.
    let lib = project.file("a/src/lib.rs");
    let old = project.file("a/src/tr_old.rs");
    let new = project.file("a/src/tr_new.rs");
    lib.write("#[path = \"tr_new.rs\"]\npub mod tr;\npub use tr::Tr;\n")
        .unwrap();
    std::fs::rename(old.abs_path(), new.abs_path()).unwrap();
    let old_path = format!("{:?}", old.rel_path());
    let new_path = format!("{:?}", new.rel_path());
    let updated: WorkspaceAnalyzer = warm.update(&BTreeSet::from([lib, old, new]));
    let events = take_selected_publication_events_for_test(updated.store().unwrap());
    // The owner's complete output still covers its placements. The dependency interface
    // does not change, so the consumer reuses its symbolic references.
    assert_ne!(
        before,
        output_of_a(updated.store().unwrap()),
        "a moved source path moves the dependency's output"
    );
    assert_eq!(
        before_consumer,
        consumer_key(&updated),
        "#11187: moving the owner file reuses the symbolic consumer"
    );
    // PLACED_MEMBERS_SQL hashes a's moved rel_path into a's interface_digest,
    // so b must publish a new summary. Under M6c staged-products ownership,
    // deriving a new summary requires a single worker export (no double handoff)
    // while b's topology digest stays identical above.
    let key_b: [u8; 32] = updated
        .store()
        .unwrap()
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT v.crate_key FROM rust_crate_versions v
             JOIN rust_crate_topologies t USING(topology_id)
             WHERE v.valid_until IS NULL AND t.crate_name = 'b' AND t.target_kind = 'lib'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        events.iter().filter(|e| e.consumer == key_b).count(),
        1,
        "#11187: consumer derives staged products once without double handoff: {events:?}"
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let paths = ["a/src/lib.rs", "a/src/tr_new.rs", "b/src/lib.rs"];
    let answers =
        crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&updated, &paths);
    assert_eq!(
        answers,
        crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&fresh, &paths),
        "#11187: moved-file impl/definition ranges materialize from the selected owner"
    );
    assert!(
        answers.contains(&new_path),
        "the moved declaration has a current range: {answers}"
    );
    assert!(
        !answers.contains(&old_path),
        "no answer may retain the old file path: {answers}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn reexport_and_glob_chains_through_several_dependencies_read_the_selected_publication() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    // a -> b -> c -> d -> e: a glob, a named and an aliased re-export hop, with a module glob
    // cycle (x <-> y) in the origin. Building it publishes every unit; the topology-versus-summary
    // differentials (routes, globs, exports) run on each publication.
    let members = ["a", "b", "c", "d", "e"];
    let mut builder = InlineTestProject::new().with_git().file(
        "Cargo.toml",
        "[workspace]\nmembers=['a','b','c','d','e']\nresolver='2'\n",
    );
    for (index, name) in members.iter().enumerate() {
        let dependency = if index == 0 {
            String::new()
        } else {
            format!(
                "[dependencies]\n{0}={{path='../{0}'}}\n",
                members[index - 1]
            )
        };
        builder = builder.file(
            format!("{name}/Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n{dependency}"),
        );
    }
    let project = builder
        .file("a/src/lib.rs", "pub struct S;\npub fn f() {}\npub mod x { pub use super::y::*; }\npub mod y { pub use super::x::*; pub struct Deep; }\n")
        .file("b/src/lib.rs", "pub use a::*;\n")
        .file("c/src/lib.rs", "pub use b::S as Renamed;\npub use b::x::Deep;\n")
        .file("d/src/lib.rs", "pub use c::*;\n")
        .file("e/src/lib.rs", "pub use d::Renamed;\npub fn g(_: d::Deep) {}\n")
        .build();
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    take_selected_publication_events_for_test(warm.store().unwrap());
    let exports_of = |analyzer: &WorkspaceAnalyzer, krate: &str| -> Vec<String> {
        let mut names: Vec<String> = analyzer
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .prepare(
                "SELECT DISTINCT e.name
                 FROM rust_resolution_unit_summary_exports e
                 JOIN resolution_unit_summary_versions v ON v.summary_id = e.summary_id
                 JOIN rust_resolution_unit_summary_contexts c ON c.summary_id = e.summary_id
                 WHERE v.valid_until IS NULL AND c.crate_name = ?1 AND c.target_kind = 'lib'
                   AND e.visibility = 'public' AND e.module_path = 'crate'
                 ORDER BY 1",
            )
            .unwrap()
            .query_map([krate], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        names.sort();
        names
    };
    // Each hop publishes what it re-exports: the glob of b, the alias of c, the globs of d, and
    // the final named hop of e, through the module glob cycle of the origin.
    assert_eq!(exports_of(&warm, "b"), ["S", "f", "x", "y"], "b");
    assert_eq!(exports_of(&warm, "c"), ["Deep", "Renamed"], "c");
    assert_eq!(exports_of(&warm, "d"), ["Deep", "Renamed"], "d");
    assert_eq!(exports_of(&warm, "e"), ["Renamed", "g"], "e");

    // A new public item at the origin reaches the glob hop (b) and nothing that names its items.
    let lib = project.file("a/src/lib.rs");
    lib.write("pub struct S;\npub fn f() {}\npub struct Added;\npub mod x { pub use super::y::*; }\npub mod y { pub use super::x::*; pub struct Deep; }\n").unwrap();
    let updated = warm.update(&BTreeSet::from([lib]));
    assert_eq!(
        exports_of(&updated, "b"),
        ["Added", "S", "f", "x", "y"],
        "b"
    );
    assert_eq!(exports_of(&updated, "d"), ["Deep", "Renamed"], "d");
    let events = take_selected_publication_events_for_test(updated.store().unwrap());
    assert!(
        !events.is_empty(),
        "the origin edit must derive consumers again"
    );
}

#[test]
#[hardwon(
    "#14219: barrier_topology_read classified unpublished transitive Rust topologies as Present and failed consumer reconciliation"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn unpublished_transitive_dependency_through_facade_recovers_to_fresh_rows() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::CrateReconcileScope;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let make_project = |leaf_body: &str, consumer_body: &str| {
        InlineTestProject::new()
            .with_git()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['d','t','f','c']\nresolver='2'\n",
            )
            .file("d/Cargo.toml", "[package]\nname='d'\nversion='0.1.0'\nedition='2021'\n")
            .file(
                "t/Cargo.toml",
                "[package]\nname='t'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nd={path='../d'}\n",
            )
            .file(
                "f/Cargo.toml",
                "[package]\nname='f'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nt={path='../t'}\n",
            )
            .file(
                "c/Cargo.toml",
                "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nf={path='../f'}\n",
            )
            .file("d/src/lib.rs", leaf_body)
            .file(
                "t/src/lib.rs",
                "pub use d::leaf;\npub fn target_item() -> u8 { leaf() }\n",
            )
            .file("f/src/lib.rs", "pub use t::target_item;\n")
            .file("c/src/lib.rs", consumer_body)
            .build()
    };

    let initial_leaf = "pub fn leaf() -> u8 { 1 }\n";
    let updated_leaf = "pub fn leaf() -> u8 { 2 }\n";
    let initial_consumer = "pub use f::target_item;\n";
    let updated_consumer = "pub use f::target_item;\npub fn consumer_added() {}\n";
    let project = make_project(initial_leaf, initial_consumer);
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    take_selected_publication_events_for_test(warm.store().unwrap());

    let crate_key = |store: &AnalyzerStore, name: &str| -> [u8; 32] {
        store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT crate_key FROM rust_crate_topologies WHERE crate_name=?1 AND target_kind='lib'",
                [name],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap()
            .try_into()
            .unwrap()
    };
    let d_key = crate_key(warm.store().unwrap(), "d");
    let t_key = crate_key(warm.store().unwrap(), "t");
    let c_key = crate_key(warm.store().unwrap(), "c");

    // Delete T's matching summary while keeping T's live topology, then edit D
    // and C so a Scope::Reached pass runs with D pending and T unpublished.
    warm.store()
        .unwrap()
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "DELETE FROM resolution_unit_summary_versions WHERE unit_key = ?1",
                [t_key.as_slice()],
            )
        })
        .unwrap();

    let d_file = project.file("d/src/lib.rs");
    let c_file = project.file("c/src/lib.rs");
    d_file.write(updated_leaf).unwrap();
    c_file.write(updated_consumer).unwrap();
    let updated: WorkspaceAnalyzer = warm.update(&BTreeSet::from([d_file, c_file]));
    let store = updated.store().unwrap();
    let events = take_selected_publication_events_for_test(store);
    assert!(
        events.iter().any(|event| event.consumer == c_key),
        "C must derive during the Scope::Reached recovery pass: {events:?}"
    );
    assert!(
        events.iter().any(|event| event.consumer == d_key),
        "D must derive during the Scope::Reached recovery pass: {events:?}"
    );

    // Also confirm a direct Scope::Reached pass with T's summary missing and
    // C's raw inputs unchanged cannot reuse a retained frontier through T's
    // unpublished selection (the records.is_empty() bypass) and converges to
    // the exact rows of a fresh build with zero failures.
    let snapshot = store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT workspace_id, generation, revision FROM workspace_heads WHERE lang='rust'",
            [],
            |row| {
                Ok(WorkspaceSnapshotId {
                    workspace_id: brokk_bifrost_analysis::analyzer::store::WorkspaceId(row.get(0)?),
                    lang: "rust".into(),
                    generation:
                        brokk_bifrost_analysis::analyzer::store::GenerationId::from_persisted(
                            row.get(1)?,
                        ),
                    revision: row.get(2)?,
                })
            },
        )
        .unwrap();
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "DELETE FROM resolution_unit_summary_versions WHERE unit_key = ?1",
                [t_key.as_slice()],
            )
        })
        .unwrap();
    let scoped = store
        .reconcile_rust_crates_scoped_for_test(
            &snapshot,
            CrateReconcileScope::Reached {
                crates: [d_key, c_key].into_iter().collect(),
                from_revision: snapshot.revision,
                created: Vec::new(),
            },
        )
        .unwrap();
    assert!(
        scoped.failed.is_empty(),
        "scoped recovery with missing transitive summary must have zero failures: {scoped:?}"
    );

    let fresh_project = make_project(updated_leaf, updated_consumer);
    let fresh = fresh_project.certified_workspace_analyzer(AnalyzerConfig::default());
    let summary_rows =
        |analyzer: &WorkspaceAnalyzer| -> Vec<(String, String, String, String, String)> {
            analyzer
                .store()
                .unwrap()
                .read_conn()
                .unwrap()
                .prepare(
                    "SELECT c.crate_name, e.module_path, e.namespace, e.name, e.origin
                 FROM rust_resolution_unit_summary_exports e
                 JOIN resolution_unit_summary_versions v ON v.summary_id = e.summary_id
                 JOIN rust_resolution_unit_summary_contexts c ON c.summary_id = e.summary_id
                 WHERE v.valid_until IS NULL AND c.target_kind = 'lib'
                 ORDER BY 1, 2, 3, 4, 5",
                )
                .unwrap()
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
    let summary_gaps = |analyzer: &WorkspaceAnalyzer| -> Vec<(String, String, String)> {
        analyzer
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .prepare(
                "SELECT c.crate_name, g.gap_kind, g.subject
                 FROM rust_resolution_unit_summary_gaps g
                 JOIN resolution_unit_summary_versions v ON v.summary_id = g.summary_id
                 JOIN rust_resolution_unit_summary_contexts c ON c.summary_id = g.summary_id
                 WHERE v.valid_until IS NULL AND c.target_kind = 'lib'
                 ORDER BY 1, 2, 3",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    assert_eq!(summary_rows(&updated), summary_rows(&fresh));
    assert_eq!(summary_gaps(&updated), summary_gaps(&fresh));
}
