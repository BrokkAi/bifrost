// Compare only products selected at the live revision. Physical products from
// older revisions intentionally remain in the store for pinned readers.
#[expect(
    clippy::disallowed_methods,
    reason = "#17076: inspect the publisher's selected rows in a differential test"
)]
fn selected_incremental_root_rows(workspace: &WorkspaceAnalyzer) -> Vec<String> {
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let conn = store.read_conn().unwrap();
    conn.prepare(
        "SELECT json_array(s.rel_path,r.member_ordinal,r.module_path,r.route_key,
                           r.reference_source_site,hex(r.target_unit_key),r.target_module_path,r.target_name)
         FROM rust_placement_root_route_selections s
         JOIN workspace_heads h USING(workspace_id,lang,generation)
         JOIN rust_placement_root_routes r
           ON r.summary_id=s.summary_id AND r.rel_path=s.rel_path AND r.blob_id=s.blob_id
          AND r.authority_digest=s.product_digest
         WHERE s.lang='rust' AND s.valid_from<=h.revision
           AND (s.valid_until IS NULL OR h.revision<s.valid_until)
         ORDER BY 1",
    )
    .unwrap()
    .query_map([], |row| row.get(0))
    .unwrap()
    .collect::<rusqlite::Result<Vec<_>>>()
    .unwrap()
}

fn contains_root_endpoint(rows: &[String], source: &str, module: &str, name: &str) -> bool {
    rows.iter().any(|row| {
        let fields: Vec<serde_json::Value> = serde_json::from_str(row).unwrap();
        fields[0] == source && fields[6] == module && fields[7] == name
    })
}

fn incremental_root_reader_answers(
    workspace: &WorkspaceAnalyzer,
    fixture: &crate::inline_project::BuiltInlineTestProject,
    source: &str,
) -> (String, String, String, Vec<(String, usize, usize)>) {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
    };
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;
    use brokk_bifrost_rust_analysis::analyzer::rust::selected_reverse::{
        RustSelectedReverseOutcome, with_rust_selected_reverse_queries,
    };

    let file = fixture.file("client/src/lib.rs");
    let request = |name: &str| {
        let needle = format!("base::{name}");
        let start = source.find(&needle).unwrap() + "base::".len();
        DefinitionLookupRequest {
            file: file.clone(),
            start_byte: Some(start),
            end_byte: Some(start + name.len()),
            line: None,
            column: None,
        }
    };
    let answers = resolve_definition_batch_with_trace(
        workspace.analyzer(),
        vec![request("Target"), request("NewExport")],
        file,
        std::sync::Arc::<str>::from(source),
        &CancellationToken::new(),
    );
    let point = |index: usize| {
        let answer = &answers[index].0;
        format!(
            "{:?}:{:?}",
            answer.status,
            answer
                .definitions
                .iter()
                .map(|unit| (unit.source().rel_path(), unit.identifier()))
                .collect::<Vec<_>>()
        )
    };
    let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(
        workspace.analyzer(),
    )
    .unwrap();
    let target = rust
        .declarations(&fixture.file("base/src/lib.rs"))
        .into_iter()
        .find(|unit| unit.identifier() == "Target")
        .unwrap();
    let result = with_rust_selected_reverse_queries(rust, &CancellationToken::new(), |queries| {
        queries.inverse_for(&[target])
    });
    let RustSelectedReverseOutcome::Ready(Some(mut rows)) = result else {
        panic!("reverse route unavailable: {result:?}")
    };
    assert_eq!(rows.len(), 1);
    let row = rows.remove(0);
    let complete = format!("{:?}", row.completeness);
    let mut paths: Vec<_> = row
        .edges
        .into_iter()
        .map(|edge| {
            (
                brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                    edge.site.file.rel_path(),
                ),
                edge.site.range.start_byte,
                edge.site.range.end_byte,
            )
        })
        .collect();
    paths.sort();
    (point(0), point(1), complete, paths)
}

type RootRouteReverse = (String, Vec<(String, usize, usize)>);

fn incremental_root_binding_answers(
    workspace: &WorkspaceAnalyzer,
    fixture: &crate::inline_project::BuiltInlineTestProject,
    source: &str,
) -> (String, Vec<String>, Vec<RootRouteReverse>) {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
    };
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;
    use brokk_bifrost_rust_analysis::analyzer::rust::selected_reverse::{
        RustSelectedReverseOutcome, with_rust_selected_reverse_queries,
    };

    let file = fixture.file("client/src/lib.rs");
    let start = source.rfind("Target").unwrap();
    let answers = resolve_definition_batch_with_trace(
        workspace.analyzer(),
        vec![DefinitionLookupRequest {
            file: file.clone(),
            start_byte: Some(start),
            end_byte: Some(start + "Target".len()),
            line: None,
            column: None,
        }],
        file,
        std::sync::Arc::<str>::from(source),
        &CancellationToken::new(),
    );
    let point = &answers[0].0;
    let mut definitions: Vec<_> = point
        .definitions
        .iter()
        .map(|unit| {
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(unit.source().rel_path())
        })
        .collect();
    definitions.sort();
    let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(
        workspace.analyzer(),
    )
    .unwrap();
    let targets: Vec<_> = ["base/src/glob.rs", "base/src/local.rs"]
        .iter()
        .map(|path| {
            rust.declarations(&fixture.file(path))
                .into_iter()
                .find(|unit| unit.identifier() == "Target")
                .unwrap()
        })
        .collect();
    let result = with_rust_selected_reverse_queries(rust, &CancellationToken::new(), |queries| {
        queries.inverse_for(&targets)
    });
    let RustSelectedReverseOutcome::Ready(Some(rows)) = result else {
        panic!("reverse routes unavailable: {result:?}")
    };
    assert_eq!(rows.len(), 2);
    let reverse = rows
        .into_iter()
        .map(|row| {
            let status = format!("{:?}", row.completeness);
            let mut sites: Vec<_> = row
                .edges
                .into_iter()
                .map(|edge| {
                    (
                        brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                            edge.site.file.rel_path(),
                        ),
                        edge.site.range.start_byte,
                        edge.site.range.end_byte,
                    )
                })
                .collect();
            sites.sort();
            (status, sites)
        })
        .collect();
    (format!("{:?}", point.status), definitions, reverse)
}

#[test]
#[hardwon("#17076: a one-file update re-resolved and rewrote unrelated placement products")]
fn incremental_root_products_and_readers_match_fresh_without_rewriting_unrelated_files() {
    let client = "pub fn probe() -> base::Target { base::Target }\npub fn new_name(_: base::NewExport) {}\npub fn masked(_: base::exposed::Target) {}\n";
    let bindings = "pub mod glob; pub mod local; pub mod choice { pub use crate::glob::*; } pub use choice as exposed;\n";
    let fixture = InlineTestProject::new()
        .file("Cargo.toml", "[workspace]\nmembers=['base','client','sibling']\nresolver='2'\n")
        .file("base/Cargo.toml", "[package]\nname='base'\nversion='0.1.0'\nedition='2021'\n")
        .file("base/src/lib.rs", format!("pub struct Target; pub fn changed() -> u32 {{ 1 }}\n{bindings}"))
        .file("base/src/glob.rs", "pub struct Target;\n")
        .file("base/src/local.rs", "pub struct Target;\n")
        .file("client/Cargo.toml", "[package]\nname='client'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nbase={path='../base'}\n")
        .file("client/src/lib.rs", client)
        .file("sibling/Cargo.toml", "[package]\nname='sibling'\nversion='0.1.0'\nedition='2021'\n")
        .file("sibling/src/lib.rs", "pub struct S; pub fn use_s() -> crate::S { crate::S }\n")
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let store_handle = workspace.store().unwrap().clone();
    let store =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_handle.as_ref());
    let baseline = selected_incremental_root_rows(&workspace);
    assert!(
        contains_root_endpoint(&baseline, "client/src/lib.rs", "crate", "exposed"),
        "{baseline:?}"
    );
    assert!(
        baseline
            .iter()
            .any(|row| row.contains("sibling/src/lib.rs") && row.contains("S")),
        "{baseline:?}"
    );
    let initial = incremental_root_reader_answers(&workspace, &fixture, client);
    assert!(
        initial.0.starts_with("Resolved:") && initial.0.contains("Target"),
        "{initial:?}"
    );
    assert!(!initial.1.starts_with("Resolved:"), "{initial:?}");
    assert!(
        initial
            .3
            .iter()
            .any(|(path, _, _)| path == "client/src/lib.rs"),
        "{initial:?}"
    );
    let initial_fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(initial_fresh.analyzer());
    assert_eq!(baseline, selected_incremental_root_rows(&initial_fresh));
    assert_eq!(
        initial,
        incremental_root_reader_answers(&initial_fresh, &fixture, client)
    );
    store.take_rust_root_route_measurements_for_test();
    store.conn.execute(|conn| {
        conn.execute_batch("CREATE TEMP TABLE root_route_write_counts(rel_path TEXT NOT NULL);
            CREATE TEMP TRIGGER root_route_count_writes AFTER INSERT ON main.rust_placement_root_routes
            BEGIN INSERT INTO root_route_write_counts VALUES(new.rel_path); END;").unwrap();
    });

    let mut current = workspace;
    for (step, source) in [
        "pub struct Target; pub fn changed() -> u32 { 2 }\n",
        "pub struct Target; pub struct NewExport; pub fn changed() -> u32 { 2 }\n",
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(
            fixture.root().join("base/src/lib.rs"),
            format!("{source}{bindings}"),
        )
        .unwrap();
        current = current.update(&BTreeSet::from([fixture.file("base/src/lib.rs")]));
        crate::engine_tests::ensure_test_analyzer_resolution(current.analyzer());
        let measured = store.take_rust_root_route_measurements_for_test();
        assert!(
            measured.iter().any(|(_, path)| path == "base/src/lib.rs"),
            "changed group must reach the counter at step {step}: {measured:?}"
        );
        assert!(
            !measured
                .iter()
                .any(|(_, path)| path == "sibling/src/lib.rs"),
            "unrelated file must not be resolved again: {measured:?}"
        );
        let sibling_writes: i64 = store.conn.execute(|conn| {
            conn.query_row(
                "SELECT count(*) FROM root_route_write_counts WHERE rel_path='sibling/src/lib.rs'",
                [],
                |row| row.get(0),
            )
            .unwrap()
        });
        assert_eq!(
            sibling_writes, 0,
            "unrelated file's products must not be rewritten"
        );
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(fresh.analyzer());
        let selected = selected_incremental_root_rows(&current);
        assert!(
            contains_root_endpoint(&selected, "client/src/lib.rs", "crate", "exposed"),
            "{selected:?}"
        );
        assert_eq!(selected, selected_incremental_root_rows(&fresh));
        let incremental = incremental_root_reader_answers(&current, &fixture, client);
        let rebuilt = incremental_root_reader_answers(&fresh, &fixture, client);
        assert_eq!(incremental, rebuilt);
        assert!(
            incremental.0.contains("Resolved") && incremental.0.contains("Target"),
            "{incremental:?}"
        );
        if step == 1 {
            assert!(
                incremental.1.contains("Resolved") && incremental.1.contains("NewExport"),
                "{incremental:?}"
            );
        } else {
            assert!(
                !incremental.1.contains("Resolved"),
                "name must start unresolved: {incremental:?}"
            );
        }
        assert!(
            incremental
                .3
                .iter()
                .any(|(path, _, _)| path == "client/src/lib.rs"),
            "{incremental:?}"
        );
        // A local fresh store can publish on this thread too.
        store.take_rust_root_route_measurements_for_test();
    }

    // A named reexport masks the glob, and removing it must expose the glob
    // again. The last two steps remove and restore the module reexport through
    // which the client reaches either declaration.
    for (label, direct_binding, reexported, expected) in [
        ("glob", false, true, Some("base/src/glob.rs")),
        ("masked", true, true, Some("base/src/local.rs")),
        ("unmasked", false, true, Some("base/src/glob.rs")),
        ("reexport removed", false, false, None),
        ("reexport restored", false, true, Some("base/src/glob.rs")),
    ] {
        let direct = if direct_binding {
            "pub use crate::local::Target;"
        } else {
            ""
        };
        let exported = if reexported {
            "pub use choice as exposed;"
        } else {
            ""
        };
        let source = format!(
            "pub struct Target; pub struct NewExport; pub fn changed() -> u32 {{ 2 }}\npub mod glob; pub mod local; pub mod choice {{ pub use crate::glob::*; {direct} }} {exported}\n"
        );
        std::fs::write(fixture.root().join("base/src/lib.rs"), source).unwrap();
        current = current.update(&BTreeSet::from([fixture.file("base/src/lib.rs")]));
        crate::engine_tests::ensure_test_analyzer_resolution(current.analyzer());
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(fresh.analyzer());
        let selected = selected_incremental_root_rows(&current);
        assert!(
            contains_root_endpoint(&selected, "client/src/lib.rs", "crate", "exposed"),
            "{label}: {selected:?}"
        );
        assert_eq!(
            contains_root_endpoint(&selected, "base/src/lib.rs", "crate", "local"),
            direct_binding,
            "{label}: direct binding endpoint: {selected:?}"
        );
        assert_eq!(
            contains_root_endpoint(&selected, "base/src/lib.rs", "crate", "choice"),
            reexported,
            "{label}: module reexport endpoint: {selected:?}"
        );
        assert_eq!(
            selected,
            selected_incremental_root_rows(&fresh),
            "{label}: selected endpoints"
        );
        let actual = incremental_root_binding_answers(&current, &fixture, client);
        let rebuilt = incremental_root_binding_answers(&fresh, &fixture, client);
        assert_eq!(actual, rebuilt, "{label}: point and reverse answers");
        let site = (
            "client/src/lib.rs".to_owned(),
            client.rfind("Target").unwrap(),
            client.rfind("Target").unwrap() + "Target".len(),
        );
        if let Some(expected) = expected {
            assert_eq!(actual.0, "Resolved", "{label}: {actual:?}");
            assert_eq!(actual.1, [expected], "{label}: {actual:?}");
            let winner = usize::from(expected == "base/src/local.rs");
            assert!(actual.2[winner].1.contains(&site), "{label}: {actual:?}");
            assert!(
                !actual.2[1 - winner].1.contains(&site),
                "{label}: {actual:?}"
            );
        } else {
            assert_ne!(actual.0, "Resolved", "{label}: {actual:?}");
            assert!(
                actual.2.iter().all(|(_, sites)| !sites.contains(&site)),
                "{label}: {actual:?}"
            );
        }
    }
}
