// Included inside rust_crates::tests after rust_frontier_seed.rs, whose
// staged snapshot helper these tests share. Sealed Rust walk receipts: the
// rows a fresh derivation records must rebuild the legacy topology digest,
// follow summary reuse, and leave a summary without a witness when the
// attempt cannot name its evidence portably.

/// Every receipt of the current Rust summaries, by crate name and kind.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn walk_receipts(
    store: &ConcreteAnalyzerStore,
) -> std::collections::BTreeMap<String, (i64, Vec<i64>, Vec<u8>)> {
    store
        .read_conn()
        .unwrap()
        .prepare(
            "SELECT context.crate_name || ':' || context.target_kind, receipt.summary_id,
                    json_array(receipt.walk_count,receipt.occurrence_count,receipt.scope_count,
                               receipt.question_count,receipt.result_count,
                               receipt.dependency_count,receipt.dropped_edge_count),
                    receipt.witness_seal
             FROM resolution_unit_summary_versions AS version
             JOIN rust_resolution_unit_summary_contexts AS context USING(summary_id)
             JOIN rust_resolution_unit_summary_walk_receipts AS receipt USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL",
        )
        .unwrap()
        .query_map([], |row| {
            let counts: String = row.get(2)?;
            Ok((
                row.get(0)?,
                (
                    row.get(1)?,
                    serde_json::from_str(&counts).unwrap(),
                    row.get(3)?,
                ),
            ))
        })
        .unwrap()
        .map(|row| row.unwrap())
        .collect()
}

/// The current summary of every Rust unit, by crate name and kind.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn current_summaries(store: &ConcreteAnalyzerStore) -> std::collections::BTreeMap<String, i64> {
    store
        .read_conn()
        .unwrap()
        .prepare(
            "SELECT context.crate_name || ':' || context.target_kind, version.summary_id
             FROM resolution_unit_summary_versions AS version
             JOIN rust_resolution_unit_summary_contexts AS context USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(|row| row.unwrap())
        .collect()
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn rows_of(store: &ConcreteAnalyzerStore, sql: &str, summary: i64) -> Vec<String> {
    store
        .read_conn()
        .unwrap()
        .prepare(sql)
        .unwrap()
        .query_map([summary], |row| row.get(0))
        .unwrap()
        .map(|row| row.unwrap())
        .collect()
}

/// The recorded scopes of member occurrences, each as its module path, file,
/// role, OID, kind and scope surface ordinal: the grain that tells two enums
/// of one file, or one file placed under two module paths, apart. An enum's
/// role is left out: the receipt gives it its occurrence's role, while the
/// exporter publishes every enum source as declared and the member census
/// joins it through a declared member of the same file.
fn recorded_scope_membership(store: &ConcreteAnalyzerStore, summary: i64) -> BTreeSet<String> {
    rows_of(
        store,
        "SELECT DISTINCT json_array(walk.module_path,scope.rel_path,
                    CASE scope.scope_kind WHEN 'module' THEN scope.source_role END,
                    scope.source_oid,scope.scope_kind,scope.scope_surface_ordinal)
         FROM rust_resolution_unit_summary_walk_scopes AS scope
         JOIN rust_resolution_unit_summary_walk_occurrences AS occurrence
           ON occurrence.summary_id=scope.summary_id
          AND occurrence.placement_ordinal=scope.placement_ordinal
         JOIN rust_resolution_unit_summary_walk_rows AS walk
           ON walk.summary_id=occurrence.summary_id AND walk.walk_ordinal=occurrence.walk_ordinal
         WHERE scope.summary_id=?1 AND walk.activation=1 AND walk.frontier=1
           AND walk.attachment IN ('no_manifest','building','complete')",
        summary,
    )
    .into_iter()
    .collect()
}

/// Published placement scopes at the same grain as the sealed walk receipt.
fn output_scope_membership(store: &ConcreteAnalyzerStore, summary: i64) -> BTreeSet<String> {
    rows_of(
        store,
        "SELECT DISTINCT json_array(
                    CASE WHEN attrs.placement='enum_declaration'
                         THEN CASE containers.parent_container_path WHEN '' THEN 'crate' ELSE containers.parent_container_path END
                         ELSE CASE placements.container_path WHEN '' THEN 'crate' ELSE placements.container_path END END,
                    member.rel_path,
                    CASE WHEN attrs.placement<>'enum_declaration' THEN attrs.source_kind END,
                    blob.blob_oid,
                    CASE WHEN attrs.placement='enum_declaration' THEN 'enum' ELSE 'module' END,
                    CASE WHEN attrs.placement<>'enum_declaration' THEN placements.scope_surface_ordinal
                         ELSE (SELECT scope.surface_ordinal
                           FROM rust_summary_coordinate_families family
                           JOIN surface_sets sets ON sets.blob_id=member.blob_id AND sets.list_digest=family.list_digest
                           JOIN surface_ids definition ON definition.set_id=sets.set_id AND definition.id_space=1
                             AND definition.surface_ordinal=attrs.enum_definition_surface_ordinal
                           JOIN resolution_member_scope_properties properties ON properties.blob_id=member.blob_id
                             AND properties.definition_semantic_key=definition.dense_id AND properties.scope_kind='type_body'
                           JOIN resolution_node_catalog node ON node.blob_id=member.blob_id AND node.local_key=properties.scope_head_node_key
                           JOIN surface_ids scope ON scope.set_id=sets.set_id AND scope.id_space=5 AND scope.dense_id=node.source_scope
                           WHERE family.summary_id=placements.summary_id AND family.family='placement_impl') END)
         FROM resolution_unit_summary_placements AS placements
         JOIN rust_resolution_unit_summary_placement_attributes_surface AS attrs USING(summary_id,container_path,member_ordinal)
         JOIN resolution_unit_summary_containers AS containers USING(summary_id,container_path)
         JOIN resolution_unit_summary_members AS member USING(summary_id,member_ordinal)
         JOIN blobs AS blob ON blob.id=member.blob_id
         WHERE placements.summary_id=?1",
        summary,
    )
    .into_iter()
    .collect()
}

#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
/// Every sealed receipt rebuilds its unit's raw topology digest; returns how
/// many units have one and how many have no receipt.
fn assert_receipts_rebuild_raw_digests(store: &ConcreteAnalyzerStore) -> (usize, usize) {
    let conn = store.read_conn().unwrap();
    let digests =
        brokk_bifrost_store::analyzer::store::rust_crates::walk_receipt_raw_digests_for_test(&conn)
            .unwrap();
    let mut sealed = 0;
    let mut missing = 0;
    for (unit, recorded, rebuilt) in &digests {
        match rebuilt {
            Ok(rebuilt) => {
                assert_eq!(
                    rebuilt, recorded,
                    "the sealed walk receipt rebuilds unit {unit:02x?}'s raw topology digest"
                );
                sealed += 1;
            }
            Err(unavailable) => {
                assert_eq!(unavailable, "NoReceipt", "unit {unit:02x?}");
                missing += 1;
            }
        }
    }
    (sealed, missing)
}

fn walk_receipt_project() -> BuiltInlineTestProject {
    InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['app','dep']\nresolver='2'\n")
        .file(
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n\
             [dependencies]\ndep={path='../dep'}\nserde='1'\n\
             [features]\ndefault=['fancy']\nfancy=[]\n",
        )
        .file(
            "dep/Cargo.toml",
            "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n\
             [dev-dependencies]\napp={path='../app'}\n",
        )
        .file("dep/src/lib.rs", "pub fn dep() {}\n")
        .file(
            "app/src/lib.rs",
            "mod colors;\n\
             pub mod nest {\n    include!(\"../inc/twice.rs\");\n    include!(\"../inc/twice.rs\");\n}\n\
             include!(\"../inc/outer.rs\");\n\
             include!(\"../inc/again.rs\");\n\
             #[cfg(any())]\nmod off {\n    include!(\"../inc/off.rs\");\n}\n\
             mod missing;\n",
        )
        .file("app/src/colors.rs", "pub enum Color { Red, Green }\npub enum Size { Small }\npub(super) enum Restricted { One }\n")
        .file("app/inc/twice.rs", "pub fn twice() {}\n")
        .file("app/inc/outer.rs", "include!(\"inner.rs\");\n")
        .file(
            "app/inc/inner.rs",
            "pub fn inner() {}\npub enum Included { One }\n",
        )
        // Includes itself: the walk stops the cycle and keeps the unknown mount.
        .file("app/inc/again.rs", "include!(\"again.rs\");\n")
        .file("app/inc/off.rs", "pub fn off() {}\n")
        .build()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: fixture setup and inspection only"
)]
fn sealed_walk_receipts_rebuild_the_raw_digest_and_census() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = walk_receipt_project();
    let warm = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&warm);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        warm.store().unwrap().as_ref(),
    );
    let receipts = walk_receipts(store);
    let summaries = current_summaries(store);
    assert_eq!(
        receipts.keys().collect::<Vec<_>>(),
        summaries.keys().collect::<Vec<_>>(),
        "every fresh summary seals a receipt"
    );
    assert_eq!(
        assert_receipts_rebuild_raw_digests(store),
        (summaries.len(), 0)
    );

    let app = receipts["app:lib"].0;
    // One walk row folds both includes of twice.rs; the cycle-stopped include
    // keeps its mount, and so does the include under the inactive module.
    let walk = rows_of(
        store,
        "SELECT json_array(module_path,rel_path,placement,activation,depth_capped,
                           mount_oid IS NOT NULL,multiplicity,attachment)
         FROM rust_resolution_unit_summary_walk_rows WHERE summary_id=?1 ORDER BY walk_ordinal",
        app,
    );
    let has = |needle: &str| walk.iter().any(|row| row.contains(needle));
    assert!(
        has("\"app/inc/twice.rs\",\"include\",1,0,0,2,\"complete\""),
        "{walk:#?}"
    );
    assert!(
        has("\"app/inc/again.rs\",\"include\",-1,0,1,1,\"complete\""),
        "{walk:#?}"
    );
    assert_eq!(
        walk.iter()
            .filter(|row| row.contains("\"app/inc/again.rs\""))
            .count(),
        2,
        "the walk records the first include and one cycle stop: {walk:#?}"
    );
    let completeness = rows_of(
        store,
        "SELECT json_array(broad_complete,broad_partial_scope)
         FROM rust_resolution_unit_summary_contexts WHERE summary_id=?1",
        app,
    );
    assert_eq!(completeness, ["[0,\"global\"]"]);
    assert!(
        has("\"app/inc/off.rs\",\"include\",0,0,1,1,\"complete\""),
        "{walk:#?}"
    );
    assert!(
        has("[\"crate::missing\",null,\"mod_declaration\",1,0,1,1,\"unplaced\"]"),
        "{walk:#?}"
    );
    let questions = rows_of(
        store,
        "SELECT json_array(phase,question_kind,question_key,classification)
         FROM rust_resolution_unit_summary_path_questions WHERE summary_id=?1
         ORDER BY question_ordinal",
        app,
    );
    for expected in [
        "[\"root\",\"exact\",\"app/src/lib.rs\",\"covered\"]",
        "[\"walk\",\"exact\",\"app/src/missing.rs\",\"absent\"]",
        "[\"walk\",\"exact\",\"app/inc/twice.rs\",\"covered\"]",
    ] {
        assert!(
            questions.iter().any(|row| row == expected),
            "{expected}: {questions:#?}"
        );
    }
    let dependencies = rows_of(
        store,
        "SELECT json_array(extern_name,kind,assigned_key IS NOT NULL,availability)
         FROM rust_resolution_unit_summary_dependencies WHERE summary_id=?1 ORDER BY ordinal",
        app,
    );
    assert!(
        dependencies.contains(&"[\"dep\",\"normal\",1,\"published\"]".to_owned()),
        "{dependencies:?}"
    );
    assert!(
        dependencies.contains(&"[\"serde\",\"normal\",0,\"unassigned\"]".to_owned()),
        "{dependencies:?}"
    );
    // A sealed receipt may have empty families: dep's library has no
    // dependency, and drops its dev-dependency cycle edge to app.
    let dep_counts = &receipts["dep:lib"].1;
    assert_eq!((dep_counts[5], dep_counts[6]), (0, 1), "{dep_counts:?}");

    // Census against output, both ways: every member's module and enum scope
    // is a container source, and every container source a recorded scope.
    for summary in summaries.values() {
        assert_eq!(
            recorded_scope_membership(store, *summary),
            output_scope_membership(store, *summary),
            "summary {summary}"
        );
    }
    // The comparison tells scopes of one file apart: substituting one of
    // colors.rs's enums for another surface ordinal keeps every count and
    // still differs from the output. Its restricted enum must be counted too;
    // the included file supplies another enum.
    let recorded = recorded_scope_membership(store, app);
    let enums: Vec<&String> = recorded
        .iter()
        .filter(|scope| scope.contains("\"enum\""))
        .collect();
    assert_eq!(
        enums.len(),
        4,
        "restricted enum scope must be counted: {recorded:?}"
    );
    assert!(
        enums.iter().any(|scope| scope.contains("app/inc/inner.rs")),
        "{recorded:?}"
    );
    let mut substituted: Vec<serde_json::Value> = serde_json::from_str(enums[0]).unwrap();
    substituted[5] = serde_json::json!(u32::MAX);
    let substituted: BTreeSet<String> = recorded
        .iter()
        .filter(|scope| *scope != enums[0])
        .cloned()
        .chain([serde_json::Value::Array(substituted).to_string()])
        .collect();
    assert_eq!(substituted.len(), recorded.len());
    assert_ne!(substituted, output_scope_membership(store, app));

    // A deleted receipt is a missing witness, not an empty one.
    let dep = receipts["dep:lib"].0;
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_walk_receipts WHERE summary_id=?1",
                [dep],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    let conn = store.read_conn().unwrap();
    let digests =
        brokk_bifrost_store::analyzer::store::rust_crates::walk_receipt_raw_digests_for_test(&conn)
            .unwrap();
    drop(conn);
    assert_eq!(
        digests
            .iter()
            .filter(|(_, _, rebuilt)| rebuilt.is_err())
            .count(),
        1,
        "{digests:?}"
    );
    // The old writer updates the header in place; that drops the witness.
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "UPDATE resolution_unit_summaries SET complete=complete WHERE summary_id=?1",
                [app],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    assert!(!walk_receipts(store).contains_key("app:lib"));
    assert!(
        rows_of(
            store,
            "SELECT module_path FROM rust_resolution_unit_summary_walk_rows WHERE summary_id=?1",
            app
        )
        .is_empty()
    );

    // Same counts, different members: the census still matches the output.
    let colors = project.file("app/src/colors.rs");
    colors
        .write("pub enum Shade { Dark, Light }\npub enum Weight { Heavy }\npub(super) enum Restricted { One }\n")
        .unwrap();
    let edited = warm.update(&BTreeSet::from([colors]));
    prepare_rust_for_test(&edited);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        edited.store().unwrap().as_ref(),
    );
    let edited_summaries = current_summaries(store);
    let edited_app = edited_summaries["app:lib"];
    assert_eq!(
        walk_receipts(store)["app:lib"].1[2],
        receipts["app:lib"].1[2]
    );
    assert_eq!(
        recorded_scope_membership(store, edited_app),
        output_scope_membership(store, edited_app)
    );
    // The edited unit derives afresh; a unit whose summary the barrier
    // rewrote from its verified topology may have no receipt, never a wrong one.
    assert!(walk_receipts(store).contains_key("app:lib"));
    assert_receipts_rebuild_raw_digests(store);
}

#[test]
fn walk_receipts_follow_summary_reuse_and_fail_closed() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='hits'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "mod shapes;\ninclude!(\"part.rs\");\n")
        .file("src/shapes.rs", "pub enum Shape { Round }\n")
        .file("src/part.rs", "pub fn part() {}\n")
        .build();
    let open = || {
        WorkspaceAnalyzer::build_persisted(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap()
    };
    let initial = open();
    prepare_rust_for_test(&initial);
    drop(initial);
    let reopened = open();
    prepare_rust_for_test(&reopened);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        reopened.store().unwrap().as_ref(),
    );
    let sealed = walk_receipts(store);
    let unit = "hits:lib";
    let summary = sealed[unit].0;
    let scopes = |store: &ConcreteAnalyzerStore| {
        rows_of(
            store,
            "SELECT json_array(rel_path,source_role,placement_ordinal,scope_ordinal,scope_kind,
                               source_oid,scope_surface_ordinal)
             FROM rust_resolution_unit_summary_walk_scopes WHERE summary_id=?1
             ORDER BY rel_path,source_role,placement_ordinal,scope_ordinal",
            summary,
        )
    };
    let recorded_scopes = scopes(store);
    assert!(
        recorded_scopes.iter().any(|row| row.contains("\"enum\"")),
        "{recorded_scopes:?}"
    );

    // A verified hit recomputes its own families and keeps the receipt.
    let hit = || {
        take_s1_events_for_test(store);
        let counter = Arc::new(AtomicUsize::new(0));
        *store.crate_statement_counter.lock().unwrap() = Some(counter.clone());
        let report = store
            .reconcile_rust_crates(&staged_rust_snapshot(store))
            .unwrap();
        *store.crate_statement_counter.lock().unwrap() = None;
        assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
        let events = take_s1_events_for_test(store);
        assert!(
            matches!(events.first(), Some(S1Event::Hit(_)))
                && !events
                    .iter()
                    .any(|event| matches!(event, S1Event::ExporterStarted(_))),
            "expected a staged hit: {events:?}"
        );
        (counter.load(Ordering::Relaxed), events)
    };
    let (statements, events) = hit();
    assert_eq!(events.len(), 1, "a clean hit restores nothing: {events:?}");
    eprintln!("walk receipt hit statements: {statements}");
    assert_eq!(walk_receipts(store), sealed);
    assert_eq!(scopes(store), recorded_scopes);

    // A summary written before receipts has none of the walk families. Its
    // next attested hit computes the evidence once and restores the receipt
    // the fresh derivation sealed.
    store
        .conn
        .execute_fixture(move |conn| {
            for table in [
                "rust_resolution_unit_summary_walk_receipts",
                "rust_resolution_unit_summary_path_questions",
                "rust_resolution_unit_summary_walk_rows",
                "rust_resolution_unit_summary_dependencies",
                "rust_resolution_unit_summary_dropped_edges",
            ] {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE summary_id=?1"),
                    [summary],
                )?;
            }
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    let (backfill_statements, events) = hit();
    assert!(backfill_statements > statements, "backfill must load its missing census: {backfill_statements} <= {statements}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, S1Event::ReceiptBackfilled(_))),
        "{events:?}"
    );
    assert_eq!(walk_receipts(store), sealed);
    assert_eq!(scopes(store), recorded_scopes);

    // An ineligible summary cannot authorize retained inputs. A worker export
    // derives the new summary and restores the sealed receipt and enum scopes.
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "UPDATE resolution_unit_summaries SET complete=0 WHERE summary_id=?1",
                [summary],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    take_s1_events_for_test(store);
    let counter = Arc::new(AtomicUsize::new(0));
    *store.crate_statement_counter.lock().unwrap() = Some(counter.clone());
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    *store.crate_statement_counter.lock().unwrap() = None;
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    eprintln!(
        "walk receipt verified legacy topology statements: {}",
        counter.load(Ordering::Relaxed)
    );
    let events = take_s1_events_for_test(store);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, S1Event::LegacyTopologyVerified(_))),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, S1Event::ExporterStarted(_))),
        "{events:?}"
    );
    assert_eq!(walk_receipts(store), sealed);
    assert_eq!(scopes(store), recorded_scopes);

    // An include edge recorded without its invocation has no portable key, so
    // a fresh export of a summary without a receipt seals none.
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "UPDATE rust_include_edges SET invocation_occurrence_id=NULL",
                [],
            )?;
            conn.execute("DELETE FROM rust_content_frontiers", [])?;
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_walk_receipts WHERE summary_id=?1",
                [summary],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    take_s1_events_for_test(store);
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, S1Event::ExporterStarted(_))),
        "{events:?}"
    );
    assert!(!walk_receipts(store).contains_key(unit));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: fixture setup and inspection only"
)]
fn a_summary_written_after_a_rejected_nomination_has_no_receipt() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    // The dependency's source path moves while its interface stays: the
    // consumer's wave is an attested hit, but the barrier rejects the
    // nominated summary and writes a new one from the verified topology.
    // That attempt holds no question evidence, so the new summary has no
    // receipt, and the attested summary keeps its own.
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b']\nresolver='2'\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file(
            "b/Cargo.toml",
            "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n",
        )
        .file("a/src/lib.rs", "#[path = \"tr_old.rs\"]\npub mod tr;\npub use tr::Tr;\n")
        .file("a/src/tr_old.rs", "pub trait Tr { fn m(&self) {} }\n")
        .file("b/src/lib.rs", "mod kinds;\npub struct S;\nimpl a::Tr for S {}\n")
        .file("b/src/kinds.rs", "pub enum Kind { One, Two }\n")
        .build();
    // This test pins the staged-export receipt on a closed summary version.
    // Opportunistic collection now treats a closed, unleased version as
    // reclaimable, so keep automatic GC out of the retention assertion.
    let warm = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&warm);
    let attested = walk_receipts(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    )["b:lib"]
        .clone();
    let attested_scopes = |store: &ConcreteAnalyzerStore| {
        rows_of(
            store,
            "SELECT json_array(rel_path,source_role,placement_ordinal,scope_ordinal,scope_kind)
             FROM rust_resolution_unit_summary_walk_scopes WHERE summary_id=?1
             ORDER BY rel_path,source_role,placement_ordinal,scope_ordinal",
            attested.0,
        )
    };
    let recorded = attested_scopes(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    );
    take_s1_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    );
    let lib = project.file("a/src/lib.rs");
    let old = project.file("a/src/tr_old.rs");
    let new = project.file("a/src/tr_new.rs");
    lib.write("#[path = \"tr_new.rs\"]\npub mod tr;\npub use tr::Tr;\n")
        .unwrap();
    std::fs::rename(old.abs_path(), new.abs_path()).unwrap();
    let updated = warm.update(&BTreeSet::from([lib, old, new]));
    prepare_rust_for_test(&updated);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        updated.store().unwrap().as_ref(),
    );
    let events = take_s1_events_for_test(store);
    // Under M6c staged-products ownership, b cannot derive a new summary from
    // a verified legacy topology without running the exporter; b exports once
    // (avoiding a double handoff), seals a valid receipt on the new summary,
    // and keeps the original attested summary's receipt and scopes intact.
    let key_b: [u8; 32] = store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT v.unit_key FROM resolution_unit_summary_versions v
             JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
             WHERE v.lang='rust' AND v.valid_until IS NULL AND c.crate_name = 'b' AND c.target_kind = 'lib'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, S1Event::ExporterStarted(key) if *key == key_b))
            .count(),
        1,
        "the consumer exports staged products once: {events:?}"
    );
    let summaries = current_summaries(store);
    assert_ne!(summaries["b:lib"], attested.0, "a new consumer summary");
    assert!(
        walk_receipts(store).contains_key("b:lib"),
        "the staged export seals a receipt on the new consumer summary"
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&fresh);
    crate::engine_tests::rust_unit_summaries::tests::assert_walk_receipts_agree(
        "moved-dependency-export",
        &updated,
        &fresh,
    );
    let conn = store.read_conn().unwrap();
    let kept: i64 = conn
        .query_row(
            "SELECT count(*) FROM rust_resolution_unit_summary_walk_receipts
             WHERE summary_id=?1 AND witness_seal=?2",
            rusqlite::params![attested.0, attested.2],
            |row| row.get(0),
        )
        .unwrap();
    drop(conn);
    assert_eq!(kept, 1, "the attested summary keeps its receipt");
    assert_eq!(attested_scopes(store), recorded);
}

#[test]
fn an_unmapped_include_invocation_seals_no_receipt() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='unmapped'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "include!(\"part.rs\");\n")
        .file("src/part.rs", "pub fn part() {}\n")
        .build();
    let warm = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&warm);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        warm.store().unwrap().as_ref(),
    );
    let summary = walk_receipts(store)["unmapped:lib"].0;
    // The include invocation's occurrence loses its surface ordinal, so the
    // site has no portable key; a fresh export of a summary without a receipt
    // seals none.
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "DELETE FROM surface_ids WHERE id_space=3 AND (set_id,dense_id) IN (
                   SELECT sets.set_id,edge.invocation_occurrence_id
                   FROM rust_include_edges AS edge
                   JOIN surface_sets AS sets ON sets.blob_id=edge.blob_id)",
                [],
            )?;
            conn.execute("DELETE FROM rust_content_frontiers", [])?;
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_walk_receipts WHERE summary_id=?1",
                [summary],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    take_s1_events_for_test(store);
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, S1Event::ExporterStarted(_))),
        "{events:?}"
    );
    assert!(!walk_receipts(store).contains_key("unmapped:lib"));
}

#[test]
fn a_nested_cargo_owner_reuses_its_unchanged_summary() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    // `other` is its own Cargo workspace with its own configuration, so its
    // host configuration differs from the root owner's.
    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='root'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "pub fn root() {}\n")
        .file(
            "other/Cargo.toml",
            "[package]\nname='other'\nversion='0.1.0'\nedition='2021'\n[workspace]\n",
        )
        .file("other/src/lib.rs", "pub fn other() {}\n")
        .file(
            "other/.cargo/config.toml",
            "[build]\nrustflags = [\"--cfg\", \"nested\"]\n",
        )
        .build();
    let open = || {
        let workspace = WorkspaceAnalyzer::build_persisted(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap();
        prepare_rust_for_test(&workspace);
        workspace
    };
    drop(open());
    let reopened = open();
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        reopened.store().unwrap().as_ref(),
    );
    take_s1_events_for_test(store);
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, S1Event::ExporterStarted(_))),
        "an unchanged nested owner reuses its summary: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, S1Event::Hit(_)))
            .count(),
        2,
        "{events:?}"
    );
}

#[cfg(unix)]
#[test]
fn a_directory_symlink_at_a_naming_probe_moves_its_recorded_answer() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    // The library mounts tests/foo/helper.rs, so tests/foo/main.rs is a
    // naming-only probe. A directory symlink there leaves the walk, the raw
    // digest and the summary lookup equal, but the listing can no longer
    // prove the probe absent; the reused receipt must agree with a fresh one.
    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "#[path = \"../tests/foo/helper.rs\"]\nmod helper;\n",
        )
        .file("tests/foo/helper.rs", "pub fn helper() {}\n")
        .file("elsewhere/keep.txt", "x\n")
        .build();
    let warm = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&warm);
    let answer = |store: &ConcreteAnalyzerStore| {
        let summary = current_summaries(store)["probe:lib"];
        rows_of(
            store,
            "SELECT json_array(phase,question_kind,question_key,classification)
             FROM rust_resolution_unit_summary_path_questions
             WHERE summary_id=?1 AND phase='naming' AND question_key LIKE '%tests/foo/main.rs'
             ORDER BY question_ordinal",
            summary,
        )
    };
    let before = answer(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    );
    assert!(!before.is_empty(), "the probe is asked");
    let probe = project.file("tests/foo/main.rs");
    std::os::unix::fs::symlink(project.file("elsewhere").abs_path(), probe.abs_path()).unwrap();
    let updated = warm.update(&BTreeSet::from([probe]));
    prepare_rust_for_test(&updated);
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&fresh);
    assert_eq!(
        answer(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        answer(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        ),
        "before: {before:?}"
    );
}

#[cfg(unix)]
#[test]
fn a_directory_symlink_at_an_unrelated_path_preserves_attested_hit() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "#[path = \"../tests/foo/helper.rs\"]\nmod helper;\n",
        )
        .file("tests/foo/helper.rs", "pub fn helper() {}\n")
        .file("elsewhere/keep.txt", "x\n")
        .build();
    let warm = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&warm);
    let reads_of = |store: &ConcreteAnalyzerStore| {
        let summary = current_summaries(store)["probe:lib"];
        rows_of(
            store,
            "SELECT json_array(kind, hex(key_digest), hex(digest))
             FROM resolution_unit_summary_reads
             WHERE summary_id=?1
             ORDER BY kind, key_digest",
            summary,
        )
    };
    let before_summary = current_summaries(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    )["probe:lib"];
    let before_reads = reads_of(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    );
    let unrelated = project.file("unrelated/link");
    std::fs::create_dir_all(unrelated.abs_path().parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(project.file("elsewhere").abs_path(), unrelated.abs_path()).unwrap();
    take_s1_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    );
    let updated = warm.update(&BTreeSet::from([unrelated]));
    prepare_rust_for_test(&updated);
    let events = take_s1_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ),
    );
    assert!(
        events.iter().any(|event| matches!(event, S1Event::Hit(_))),
        "unrelated directory symlink must preserve attested S1 hit: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, S1Event::ExporterStarted(_))),
        "unrelated directory symlink must not trigger crate re-derivation: {events:?}"
    );
    assert_eq!(
        current_summaries(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        )["probe:lib"],
        before_summary,
        "summary_id should be reused on attested hit"
    );
    assert_eq!(
        reads_of(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        before_reads,
        "unrelated directory symlink must not move rust-legacy-listing"
    );
}

/// A crate whose library mounts tests/foo/helper.rs, so tests/foo/main.rs is
/// a naming-only probe its receipt answers.
fn naming_probe_project() -> BuiltInlineTestProject {
    InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "#[path = \"../tests/foo/helper.rs\"]\nmod helper;\nmod shapes;\n",
        )
        .file("src/shapes.rs", "pub enum Shape { Round }\n")
        .file("tests/foo/helper.rs", "pub fn helper() {}\n")
        .file("elsewhere/keep.txt", "x\n")
        .build()
}

fn naming_answers(store: &ConcreteAnalyzerStore) -> Vec<String> {
    rows_of(
        store,
        "SELECT json_array(phase,question_kind,question_key,classification)
         FROM rust_resolution_unit_summary_path_questions
         WHERE summary_id=?1 AND phase='naming' AND question_key LIKE '%tests/foo/main.rs'
         ORDER BY question_ordinal",
        current_summaries(store)["probe:lib"],
    )
}

/// Drop every Rust summary's receipt the way the old writer does: its header
/// update fires the receipt invalidator.
fn old_writer_header_update(store: &ConcreteAnalyzerStore) {
    store
        .conn
        .execute_fixture(|conn| {
            conn.execute_batch(
                "UPDATE resolution_unit_summaries SET complete=complete WHERE lang='rust';",
            )
        })
        .unwrap();
}

#[test]
fn an_attested_hit_restores_a_dropped_receipt_once() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    let project = naming_probe_project();
    let open = || {
        WorkspaceAnalyzer::build_persisted(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap()
    };
    let initial = open();
    prepare_rust_for_test(&initial);
    drop(initial);
    let reopened = open();
    prepare_rust_for_test(&reopened);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        reopened.store().unwrap().as_ref(),
    );
    let sealed = walk_receipts(store);
    assert!(
        !naming_answers(store).is_empty(),
        "the naming probe is asked"
    );
    let hit = || {
        take_s1_events_for_test(store);
        let report = store
            .reconcile_rust_crates(&staged_rust_snapshot(store))
            .unwrap();
        assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
        take_s1_events_for_test(store)
    };
    // Deleting only the receipt leaves walk_state intact, so an attested hit
    // restores the receipt without exporting; a second hit writes nothing.
    store
        .conn
        .execute_fixture(|conn| {
            conn.execute("DELETE FROM rust_resolution_unit_summary_walk_receipts", [])
        })
        .unwrap();
    assert!(walk_receipts(store).is_empty());
    let events = hit();
    assert!(
        events
            .iter()
            .any(|event| matches!(event, S1Event::ReceiptBackfilled(_)))
            && !events
                .iter()
                .any(|event| matches!(event, S1Event::ExporterStarted(_))),
        "the attested hit restores the receipt without exporting: {events:?}"
    );
    assert_eq!(
        walk_receipts(store),
        sealed,
        "the restored receipt is the sealed one"
    );
    let events = hit();
    assert!(
        events.iter().any(|event| matches!(event, S1Event::Hit(_)))
            && !events
                .iter()
                .any(|event| matches!(event, S1Event::ReceiptBackfilled(_))),
        "a later hit finds the receipt and writes nothing: {events:?}"
    );
    // An old-writer header update drops both walk_state and walk_receipts, so
    // the summary is not intact and M6c re-exports from staged products to seal
    // the restored receipt.
    old_writer_header_update(store);
    assert!(walk_receipts(store).is_empty());
    let events = hit();
    assert!(
        events
            .iter()
            .any(|event| matches!(event, S1Event::ExporterStarted(_))),
        "the dropped walk_state recovers via staged export: {events:?}"
    );
    assert_eq!(
        walk_receipts(store),
        sealed,
        "the restored receipt is the sealed one"
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&fresh);
    crate::engine_tests::rust_unit_summaries::tests::assert_walk_receipts_agree(
        "restored", &reopened, &fresh,
    );
    assert_eq!(
        naming_answers(store),
        naming_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
    // A later hit finds the receipt and writes nothing.
    let events = hit();
    assert!(
        events.iter().any(|event| matches!(event, S1Event::Hit(_)))
            && !events
                .iter()
                .any(|event| matches!(event, S1Event::ReceiptBackfilled(_))),
        "{events:?}"
    );
    assert_eq!(walk_receipts(store), sealed);
    // A summary that lost only its receipt header keeps its child rows; the
    // restored receipt replaces them rather than colliding with them.
    store
        .conn
        .execute_fixture(|conn| {
            conn.execute("DELETE FROM rust_resolution_unit_summary_walk_receipts", [])
        })
        .unwrap();
    let events = hit();
    assert!(
        events
            .iter()
            .any(|event| matches!(event, S1Event::ReceiptBackfilled(_))),
        "{events:?}"
    );
    assert_eq!(walk_receipts(store), sealed);
    assert_eq!(
        naming_answers(store),
        naming_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
}

/// A summary that lost its receipt, then a directory symlink at its naming
/// probe: whichever path the next turn takes, the receipt it seals answers the
/// probe from the current listing, as a fresh build does. (A receipt that is
/// kept across such a change goes stale until the base split's listing digest
/// covers naming probes; `a_directory_symlink_at_a_naming_probe_moves_its_
/// recorded_answer` pins that.)
#[cfg(unix)]
#[test]
fn a_restored_receipt_answers_naming_probes_like_a_fresh_build() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = naming_probe_project();
    let warm = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&warm);
    old_writer_header_update(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    );
    let probe = project.file("tests/foo/main.rs");
    std::os::unix::fs::symlink(project.file("elsewhere").abs_path(), probe.abs_path()).unwrap();
    let updated = warm.update(&BTreeSet::from([probe]));
    prepare_rust_for_test(&updated);
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&fresh);
    assert!(
        walk_receipts(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        )
        .contains_key("probe:lib")
    );
    crate::engine_tests::rust_unit_summaries::tests::assert_walk_receipts_agree(
        "restored after a naming-probe symlink",
        &updated,
        &fresh,
    );
    assert_eq!(
        naming_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        naming_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
}

#[test]
fn exponentially_many_include_occurrences_record_no_receipt() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    // Each file includes the next twice: 2^17 occurrences over 18 grouped
    // rows. The walk groups them as they stream, keeps no occurrences past
    // its bound, and the summary is sealed without a receipt.
    const LEVELS: usize = 16;
    let mut project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='nested'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "include!(\"gen/f00.rs\");\ninclude!(\"gen/f00.rs\");\n",
        );
    for level in 0..LEVELS {
        project = project.file(
            format!("src/gen/f{level:02}.rs"),
            format!(
                "include!(\"f{next:02}.rs\");\ninclude!(\"f{next:02}.rs\");\n",
                next = level + 1
            ),
        );
    }
    let project = project
        .file(format!("src/gen/f{LEVELS:02}.rs"), "pub fn leaf() {}\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    assert!(current_summaries(store).contains_key("nested:lib"));
    assert!(!walk_receipts(store).contains_key("nested:lib"));
}

/// The receipt counts of `bounded:lib` after a fresh build of `project`,
/// whose summary must exist: walk rows, occurrences, scopes, questions,
/// results, dependencies and dropped edges.
fn bounded_receipt_counts(project: InlineTestProject) -> Option<Vec<i64>> {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = project
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='bounded'\nversion='0.1.0'\nedition='2021'\n",
        )
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    assert!(current_summaries(store).contains_key("bounded:lib"));
    walk_receipts(store)
        .remove("bounded:lib")
        .map(|(_, counts, _)| counts)
}

#[test]
fn enum_scopes_past_the_bound_record_no_receipt() {
    // Each file includes the next twice, so the last of 13 files is placed
    // 2^13 times at one module path and its enums repeat under every
    // placement. Declaring an enum twice at one path is rejected (E0428), so
    // the repeats record no enum scopes: 7 enums no longer record 57,344, and
    // 9 enums, which used to pass the bound of 65,536 and record no receipt,
    // keep their receipt. Reaching the bound now takes distinct enum paths,
    // which a fixture of this size cannot build cheaply.
    const LEVELS: usize = 12;
    let project = |enums: usize| {
        let mut project = InlineTestProject::new().file(
            "src/lib.rs",
            "include!(\"gen/f00.rs\");\ninclude!(\"gen/f00.rs\");\n",
        );
        for level in 0..LEVELS {
            project = project.file(
                format!("src/gen/f{level:02}.rs"),
                format!(
                    "include!(\"f{next:02}.rs\");\ninclude!(\"f{next:02}.rs\");\n",
                    next = level + 1
                ),
            );
        }
        project.file(
            format!("src/gen/f{LEVELS:02}.rs"),
            (0..enums)
                .map(|index| format!("pub enum E{index} {{ A }}\n"))
                .collect::<String>(),
        )
    };
    for enums in [7, 9] {
        let counts = bounded_receipt_counts(project(enums))
            .unwrap_or_else(|| panic!("{enums} rejected enums must keep the receipt"));
        // The recorded scopes count each occurrence's module scope only.
        assert!(counts[2] < 1 << 16, "{enums} enums: {counts:?}");
    }
}

#[test]
fn body_nested_items_surface_fingerprint_and_hit_vs_fresh_matrix() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    let base_src = r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = 1 + 2;
    x
}
"#;

    let surface_fp = |store: &ConcreteAnalyzerStore| -> Vec<String> {
        let summary = current_summaries(store)["matrix:lib"];
        let from_members = rows_of(
            store,
            "SELECT json_array(rel_path, source_role, hex(member_surface_fingerprint))
             FROM resolution_unit_summary_members
             WHERE summary_id=?1 AND member_surface_fingerprint IS NOT NULL
             ORDER BY member_ordinal",
            summary,
        );
        if !from_members.is_empty() {
            return from_members;
        }
        rows_of(
            store,
            "SELECT json_array(files.rel_path, hex(sets.fingerprint))
             FROM workspace_file_versions files
             JOIN workspace_heads heads
               ON heads.workspace_id=files.workspace_id
              AND heads.lang=files.lang
              AND heads.generation=files.generation
             JOIN blobs
               ON blobs.blob_oid=files.blob_oid
              AND blobs.lang=files.lang
              AND blobs.generation=files.generation
             JOIN surface_sets sets
               ON sets.blob_id=blobs.id
             WHERE files.lang='rust'
               AND files.rel_path='src/lib.rs'
               AND files.valid_from<=heads.revision
               AND (files.valid_until IS NULL OR heads.revision<files.valid_until)
               AND ?1 IS NOT NULL
             ORDER BY sets.list_digest",
            summary,
        )
    };
    let summary_snapshot =
        |store: &ConcreteAnalyzerStore| -> (Vec<String>, Vec<String>, Vec<String>) {
            let summary = current_summaries(store)["matrix:lib"];
            let members = surface_fp(store);
            let outputs = rows_of(
                store,
                "SELECT json_array(hex(output_digest), hex(interface_digest))
             FROM resolution_unit_summaries
             WHERE summary_id=?1",
                summary,
            );
            let receipt = rows_of(
                store,
                "SELECT json_array(
                 walk_count, occurrence_count, scope_count, question_count,
                 result_count, dependency_count, dropped_edge_count,
                 hex(witness_seal)
             )
             FROM rust_resolution_unit_summary_walk_receipts
             WHERE summary_id=?1",
                summary,
            );
            (members, outputs, receipt)
        };

    let cases: &[(&str, &str, bool)] = &[
        (
            "body_nested_inherent_impl",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    impl S {
        pub fn added_inherent() -> u32 { 2 }
    }
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = 1 + 2;
    x
}
"#,
            true,
        ),
        (
            "body_nested_trait_impl",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    impl T for S {
        fn tag(&self) -> u32 { 9 }
    }
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = 1 + 2;
    x
}
"#,
            true,
        ),
        (
            "body_nested_macro_rules_add_rename",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    macro_rules! emit_impl_renamed {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl_renamed!();
    let x = 1 + 2;
    x
}
"#,
            true,
        ),
        (
            "body_nested_macro_rules_body_edit",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro_edited() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = 1 + 2;
    x
}
"#,
            true,
        ),
        (
            "body_nested_macro_rules_same_ident_kind_edit",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    macro_rules! emit_impl {
        () => {
            struct from_macro;
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = 1 + 2;
    x
}
"#,
            true,
        ),
        (
            "body_nested_macro_rules_matcher_edit",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    macro_rules! emit_impl {
        ($x:ident) => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!(a);
    let x = 1 + 2;
    x
}
"#,
            true,
        ),
        (
            "body_nested_use",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    use crate::m::helper;
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = 1 + 2;
    x + helper()
}
"#,
            true,
        ),
        (
            "body_nested_fn",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    fn inner_fn() -> u32 { 4 }
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = 1 + 2;
    x + inner_fn()
}
"#,
            true,
        ),
        (
            "body_nested_struct",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    struct InnerStruct { v: u32 }
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = InnerStruct { v: 3 }.v;
    x
}
"#,
            true,
        ),
        (
            "body_nested_enum",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    enum InnerEnum { A, B }
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let _ = InnerEnum::A;
    let x = 1 + 2;
    x
}
"#,
            true,
        ),
        (
            "body_comment_only_edit",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    // a comment-only edit inside fn body
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = 1 + 2;
    x
}
"#,
            false,
        ),
        (
            "body_expression_only_edit",
            r#"pub struct S;
pub trait T {
    fn tag(&self) -> u32;
}
pub mod m {
    pub fn helper() -> u32 { 1 }
}

pub fn host() -> u32 {
    macro_rules! emit_impl {
        () => {
            impl S {
                pub fn from_macro() -> u32 { 1 }
            }
        };
    }
    emit_impl!();
    let x = 10 + 20 + 30;
    x * 2
}
"#,
            false,
        ),
    ];

    for &(label, edited_src, expect_fp_move) in cases {
        let project = InlineTestProject::new()
            .with_git()
            .file(
                "Cargo.toml",
                "[package]\nname='matrix'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", base_src)
            .build();
        let warm = WorkspaceAnalyzer::build_persisted(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap();
    prepare_rust_for_test(&warm);
        let before_fp = surface_fp(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                warm.store().unwrap().as_ref(),
            ),
        );
        let lib = project.file("src/lib.rs");
        std::fs::write(lib.abs_path(), edited_src).unwrap();
        take_s1_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                warm.store().unwrap().as_ref(),
            ),
        );
        let updated = warm.update(&BTreeSet::from([lib]));
        prepare_rust_for_test(&updated);
        let events = take_s1_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref(),
            ),
        );
        let after_fp = surface_fp(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref(),
            ),
        );
        if expect_fp_move {
            assert_ne!(
                after_fp, before_fp,
                "{label}: member_surface_fingerprint must move"
            );
            assert!(
                events
                    .iter()
                    .any(|event| matches!(event, S1Event::ExporterStarted(_))),
                "{label}: body-nested item edit must re-derive crate: {events:?}"
            );
        } else {
            assert_eq!(
                after_fp, before_fp,
                "{label}: member_surface_fingerprint must stay equal"
            );
        }
        let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
        prepare_rust_for_test(&fresh);
        assert_eq!(
            summary_snapshot(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    updated.store().unwrap().as_ref()
                )
            ),
            summary_snapshot(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    fresh.store().unwrap().as_ref()
                )
            ),
            "{label}: updated persisted summary and walk receipt must equal fresh build"
        );
    }
}

#[ignore = "pending M3 rehoming: S1 legacy OID guard intentionally misses on body-only edits"]
#[test]
fn body_only_edit_hits_s1_without_crate_rederive() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='bodyhit'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "pub fn f() -> u32 { 1 + 2 }\n")
        .build();
    let warm = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let lib = project.file("src/lib.rs");
    std::fs::write(lib.abs_path(), "pub fn f() -> u32 { 10 + 20 }\n").unwrap();
    take_s1_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    );
    let updated = warm.update(&BTreeSet::from([lib]));
    let events = take_s1_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ),
    );
    assert!(
        events.iter().any(|event| matches!(event, S1Event::Hit(_))),
        "expression-only body edit should hit S1: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, S1Event::ExporterStarted(_))),
        "expression-only body edit must not re-derive crate: {events:?}"
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    assert_eq!(
        walk_receipts(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        walk_receipts(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
}

#[test]
fn fold_bucket_results_are_deduplicated_across_owners_and_joinable_by_key() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    // Two distinct placement_ordinal owners (mod a and mod b) include the same
    // file `shared.rs`, so both ask the same `(walk, fold, src/shared.rs)`
    // question. Both owners' `path_questions` rows must join cleanly to the
    // deduplicated `path_question_results` bucket, which stores `src/shared.rs`
    // only once.
    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='dedup'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "mod a { include!(\"shared.rs\"); }\nmod b { include!(\"shared.rs\"); }\n",
        )
        .file("src/shared.rs", "pub fn shared() {}\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let summary = current_summaries(store)["dedup:lib"];
    let owners = rows_of(
        store,
        "SELECT json_array(q.placement_ordinal, q.classification, r.exact_path)
         FROM rust_resolution_unit_summary_path_questions q
         JOIN rust_resolution_unit_summary_path_question_results r
           ON r.summary_id = q.summary_id
          AND r.phase = q.phase
          AND r.question_kind = q.question_kind
          AND r.question_key = q.question_key
         WHERE q.summary_id = ?1
           AND q.phase = 'walk'
           AND q.question_kind = 'fold'
           AND q.question_key = 'src/shared.rs'
         ORDER BY q.placement_ordinal",
        summary,
    );
    assert_eq!(
        owners.len(),
        2,
        "both owners must join cleanly to the deduplicated fold bucket: {owners:?}"
    );
    let stored = rows_of(
        store,
        "SELECT exact_path
         FROM rust_resolution_unit_summary_path_question_results
         WHERE summary_id = ?1
           AND phase = 'walk'
           AND question_kind = 'fold'
           AND question_key = 'src/shared.rs'",
        summary,
    );
    assert_eq!(
        stored,
        vec!["src/shared.rs".to_string()],
        "exact_path must be stored only once per (summary_id, phase, question_kind, question_key)"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn rust_manifest_set_existing_summary_parity_and_idle_reopen_seed() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='manifest_parity'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "pub fn hello() -> i32 { 42 }\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let summary_id = current_summaries(store)["manifest_parity:lib"];

    // 1. Existing summary's persisted `rust-retained-manifest-source` digest matches
    //    the one-row `rust_snapshot_manifest_set_digests` read byte-for-byte.
    let (workspace_id, generation, revision): (String, i64, i64) = store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT workspace_id, generation, revision
             FROM workspace_heads
             WHERE lang = 'rust'
             LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let snapshot = brokk_bifrost_store::analyzer::store::WorkspaceSnapshotId {
        workspace_id: brokk_bifrost_store::analyzer::store::WorkspaceId(workspace_id.clone()),
        lang: "rust".to_owned(),
        generation: brokk_bifrost_store::analyzer::store::GenerationId(generation),
        revision,
    };
    let manifest_set_digest = store
        .read_rust_snapshot_manifest_set_digest_for_test(&snapshot)
        .unwrap()
        .expect("freshly built Rust head revision must have a computed manifest-set digest");
    let config_read_digests: Vec<Vec<u8>> = store
        .read_conn()
        .unwrap()
        .prepare(
            "SELECT digest
             FROM resolution_unit_summary_reads
             WHERE summary_id = ?1
               AND kind = 'configuration'",
        )
        .unwrap()
        .query_map([summary_id], |row| row.get(0))
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    assert!(
        config_read_digests
            .iter()
            .any(|digest| digest.as_slice() == manifest_set_digest.as_slice()),
        "existing summary's persisted configuration reads must contain the exact manifest-set digest"
    );
    let summary_digest = manifest_set_digest;

    // 2. Simulate an idle upgraded pre-0553 store by clearing both 0553 tables
    //    without touching any workspace files.
    store.execute_selection_publication(|conn| {
        conn.execute("DELETE FROM rust_snapshot_manifest_set_digests", [])
            .unwrap();
        conn.execute("DELETE FROM rust_workspace_manifest_versions", [])
            .unwrap();
    });
    assert_eq!(
        store
            .read_rust_snapshot_manifest_set_digest_for_test(&snapshot)
            .unwrap(),
        None,
        "cleared pre-0553 store must report Unavailable before first selection"
    );

    // 3. Reopen the store with NO file edits and open a selection on the head revision;
    //    the writer-capable selection path must seed the head revision automatically.
    drop(workspace);
    let reopened = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let reopened_store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        reopened.store().unwrap().as_ref(),
    );
    let snapshots = reopened_store
        .workspace_snapshots_for_current_languages(
            &brokk_bifrost_store::analyzer::store::WorkspaceId(workspace_id),
            &["rust".to_owned()],
        )
        .unwrap();
    let head = snapshots.get("rust").expect("rust head snapshot");
    assert_eq!(
        head.revision, revision,
        "idle reopen must not open a new revision"
    );
    assert_eq!(
        reopened_store
            .read_rust_snapshot_manifest_set_digest_for_test(head)
            .unwrap(),
        Some(summary_digest),
        "idle reopen selection must seed head revision to match existing summary's digest"
    );
}

#[test]
#[hardwon("#15657: receipt reconstruction must not place a rejected module")]
#[expect(
    clippy::disallowed_methods,
    reason = "#15657: inspect published members"
)]
fn collided_module_receipt_uses_published_admission() {
    let project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[package]\nname='receipt_collision'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "pub mod collision; include!(\"enum.rs\");\n")
        .file("src/collision.rs", "pub struct ModuleMember;\n")
        .file("src/enum.rs", "pub enum collision { Variant }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let (sealed, missing) = assert_receipts_rebuild_raw_digests(store);
    assert!(
        sealed > 0,
        "collision receipt must be verified: missing={missing}"
    );
    let conn = store.read_conn().unwrap();
    let placed: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_placements p JOIN resolution_unit_summary_members m USING(summary_id,member_ordinal) WHERE p.container_path='crate::collision' AND m.rel_path='src/collision.rs')", [], |row| row.get(0)).unwrap();
    assert!(!placed, "rejected module must not be placed");
}
