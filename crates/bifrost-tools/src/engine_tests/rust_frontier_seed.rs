// Included inside rust_crates::tests, like rust_crates_content_witnesses.rs, to reuse the
// real workspace fixtures. Direct dependencies enter the frontier up front. The seed
// prefetches their published re-export routes so a reached transitive crate can join the
// same pass. The recorded frontier is the final fixpoint, so a warm incremental derive
// and a fresh derive agree.
use brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::{
    DeriveEvent, take_derive_events_for_test,
};

/// `name:kind` of a crate key, from its topology rows.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn crate_label(store: &AnalyzerStore, key: &[u8; 32]) -> String {
    store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT crate_name || ':' || target_kind FROM rust_crate_topologies WHERE crate_key = ?1 LIMIT 1",
            [key.as_slice()],
            |row| row.get(0),
        )
        .unwrap()
}

/// Per live crate: its content key and recorded frontier providers, named.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn recorded_frontiers(store: &AnalyzerStore) -> Vec<(String, String, Vec<String>)> {
    let conn = store.read_conn().unwrap();
    let live: Vec<(String, [u8; 32], [u8; 32])> = conn
        .prepare(
            "SELECT t.crate_name || ':' || t.target_kind, t.crate_key, t.topology_digest
             FROM rust_crate_versions v JOIN rust_crate_topologies t USING(topology_id)
             WHERE v.valid_until IS NULL ORDER BY 1",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    live.into_iter()
        .map(|(name, key, digest)| {
            let providers: Vec<[u8; 32]> = conn
                .prepare(
                    "SELECT p.provider_unit FROM rust_content_frontiers f
                     JOIN rust_frontier_providers p USING(frontier_id)
                     WHERE f.consumer_unit=?1 AND f.content_key=?2",
                )
                .unwrap()
                .query_map(
                    rusqlite::params![key.as_slice(), digest.as_slice()],
                    |row| row.get(0),
                )
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            let mut providers: Vec<String> = providers
                .iter()
                .map(|provider| crate_label(store, provider))
                .collect();
            providers.sort();
            (name, lower_hex(&digest), providers)
        })
        .collect()
}

fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Per live crate: its derived export rows, as text, independent of topology ids.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn export_answers(store: &AnalyzerStore) -> Vec<(String, Vec<String>)> {
    let conn = store.read_conn().unwrap();
    let live: Vec<(String, i64)> = conn
        .prepare(
            "SELECT t.crate_name || ':' || t.target_kind, t.topology_id
             FROM rust_crate_versions v JOIN rust_crate_topologies t USING(topology_id)
             WHERE v.valid_until IS NULL ORDER BY 1",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    live.into_iter()
        .map(|(name, topology)| {
            let mut rows: Vec<String> = conn
                .prepare(
                    "SELECT module_path || '|' || namespace || '|' || name || '|' || origin || '|' || visibility
                            || '|' || coalesce(target_module_path, '') || '|' || coalesce(target_name, '')
                     FROM rust_crate_exports WHERE topology_id = ?1",
                )
                .unwrap()
                .query_map([topology], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            rows.sort();
            (name, rows)
        })
        .collect()
}

fn describe(store: &AnalyzerStore, events: &[DeriveEvent]) -> Vec<String> {
    let mut lines: Vec<String> = events
        .iter()
        .map(|event| {
            format!(
                "{} passes={} restarts={:?} recorded={:?}",
                crate_label(store, &event.consumer),
                event.passes,
                event
                    .restarts
                    .iter()
                    .map(|(key, cause)| (crate_label(store, key), *cause))
                    .collect::<Vec<_>>(),
                event
                    .frontier
                    .iter()
                    .map(|key| crate_label(store, key))
                    .collect::<Vec<_>>()
            )
        })
        .collect();
    lines.sort();
    lines
}

fn store_of(workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer) -> &AnalyzerStore {
    workspace.store().unwrap()
}

/// A crate that imports through a re-export reaches the declaring crate in its first pass.
/// `a` (`pub use b::Inner`, b globs c) and `top` (`use mid::{Thing, Other}`, mid globs d) name
/// an item that is only reachable through a glob re-export, which the targeted seed does not
/// predict: each restarts once, by its own demand.
fn assert_pass_budget(store: &AnalyzerStore, event: &DeriveEvent, text: &[String]) {
    let label = crate_label(store, &event.consumer);
    if label == "a:lib" || label == "top:lib" {
        assert!(event.passes <= 2, "{label}: {text:#?}");
        assert!(
            event.restarts.iter().all(|(_, cause)| *cause == "demand"),
            "{label}: {text:#?}"
        );
    } else {
        assert_eq!((event.passes, event.restarts.len()), (1, 0), "{label}: {text:#?}");
    }
}

fn frontier_seed_project() -> BuiltInlineTestProject {
    InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b','c','app','stdlib','nostd','glob','d','e','mid','top']\nresolver='2'\n")
        .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nc={path='../c'}\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\n")
        .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("stdlib/Cargo.toml", "[package]\nname='stdlib'\nversion='0.1.0'\nedition='2021'\n")
        .file("nostd/Cargo.toml", "[package]\nname='nostd'\nversion='0.1.0'\nedition='2021'\n")
        .file("d/Cargo.toml", "[package]\nname='d'\nversion='0.1.0'\nedition='2021'\n")
        .file("e/Cargo.toml", "[package]\nname='e'\nversion='0.1.0'\nedition='2021'\n")
        .file("glob/Cargo.toml", "[package]\nname='glob'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nd={path='../d'}\ne={path='../e'}\n")
        .file("mid/Cargo.toml", "[package]\nname='mid'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nd={path='../d'}\ne={path='../e'}\n")
        .file("top/Cargo.toml", "[package]\nname='top'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nmid={path='../mid'}\n")
        // `mid` shadows the glob's `Thing` with an explicit import; `top` reaches both through `mid`.
        .file("mid/src/lib.rs", "pub use d::*;\npub use e::Thing;\n")
        .file("top/src/lib.rs", "use mid::{Thing, Other};\npub fn f(_: Thing, _: Other) {}\n")
        .file("c/src/lib.rs", "pub struct Inner;\npub fn deep() -> u8 { 1 }\n")
        .file("b/src/lib.rs", "pub use c::*;\n")
        .file("a/src/lib.rs", "pub use b::Inner;\npub fn shallow() -> u8 { 1 }\n")
        .file("a/tests/t.rs", "use a::Inner;\n#[test]\nfn t() { let _ = Inner; }\n")
        .file("app/src/main.rs", "use a::Inner;\nfn main() { let _ = Inner; }\n")
        .file("stdlib/src/lib.rs", "use std::collections::HashMap;\npub fn m() -> HashMap<u8, u8> { HashMap::new() }\n")
        .file("nostd/src/lib.rs", "#![no_std]\npub fn n() -> u8 { 1 }\n")
        .file("d/src/lib.rs", "pub struct Thing;\npub struct Other;\n")
        .file("e/src/lib.rs", "pub struct Thing;\n")
        // An explicit import shadows the glob's `Thing`; the glob still supplies `Other`.
        .file("glob/src/lib.rs", "pub use d::*;\npub use e::Thing;\n")
        .build()
}


#[test]
#[hardwon("#14219: derive_exports restarted the whole pipeline for crates reached through dependency re-exports")]
fn reexport_closure_seed_derives_in_one_pass_cold_and_warm() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = frontier_seed_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let cold = take_derive_events_for_test(workspace.store().unwrap());
    let cold_text = describe(workspace.store().unwrap(), &cold);
    for name in ["a:lib", "t:test", "app:bin", "stdlib:lib", "nostd:lib", "top:lib"] {
        assert!(
            cold_text.iter().any(|line| line.starts_with(&format!("{name} "))),
            "{name} must derive cold: {cold_text:#?}"
        );
    }
    for event in &cold {
        assert!(
            event.restarts.iter().all(|(_, cause)| *cause != "capture"),
            "no capture-only demand: {cold_text:#?}"
        );
        assert_pass_budget(store_of(&workspace), event, &cold_text);
    }
    // Body edits only: every demand is unchanged, but each crate's raw input changes.
    let edits = [
        ("a/src/lib.rs", "pub use b::Inner;\npub fn shallow() -> u8 { 2 }\n"),
        ("a/tests/t.rs", "use a::Inner;\n#[test]\nfn t() { let _ = Inner; let _ = 1; }\n"),
        ("app/src/main.rs", "use a::Inner;\nfn main() { let _ = Inner; let _ = 1; }\n"),
        (
            "stdlib/src/lib.rs",
            "use std::collections::HashMap;\npub fn m() -> HashMap<u8, u8> { let _ = 1; HashMap::new() }\n",
        ),
        ("nostd/src/lib.rs", "#![no_std]\npub fn n() -> u8 { 2 }\n"),
        ("top/src/lib.rs", "use mid::{Thing, Other};\npub fn f(_: Thing, _: Other) { let _ = 1; }\n"),
    ];
    let files: BTreeSet<_> = edits
        .iter()
        .map(|(path, text)| {
            let file = project.file(path);
            file.write(text).unwrap();
            file
        })
        .collect();
    let updated = workspace.update(&files);
    let warm = take_derive_events_for_test(updated.store().unwrap());
    let warm_text = describe(updated.store().unwrap(), &warm);
    for name in ["a:lib", "t:test", "app:bin", "stdlib:lib", "nostd:lib", "top:lib"] {
        assert!(
            warm_text.iter().any(|line| line.starts_with(&format!("{name} "))),
            "{name} must derive again after its edit: cold={cold_text:#?} warm={warm_text:#?}"
        );
    }
    for event in &warm {
        assert_pass_budget(store_of(&updated), event, &warm_text);
        assert!(
            event.restarts.iter().all(|(_, cause)| *cause != "capture"),
            "no capture-only demand: {warm_text:#?}"
        );
    }
    // The recorded frontier is what was read: app reads a and the declaring crate c, which
    // a re-exports from b. The seed may prefetch b without admitting it.
    let app = recorded_frontiers(updated.store().unwrap())
        .into_iter()
        .find(|(name, ..)| name == "app:bin")
        .unwrap();
    for name in ["a:lib", "c:lib"] {
        assert!(app.2.iter().any(|provider| provider == name), "{app:?}");
    }
}

#[test]
#[hardwon("#14219: derive_exports restarted the whole pipeline for crates reached through dependency re-exports")]
fn incremental_and_fresh_derives_agree_across_seeded_route_edits() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = frontier_seed_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let _ = take_derive_events_for_test(workspace.store().unwrap());
    // (path, text, crate that must be derived again by this step)
    // 1. provider route edit after seeding: b narrows its glob to a named route;
    // 2. a pure route-row change on the closure member b that nothing in app reads.
    //    It is a type reexport: foreign reexport steps capture only type-namespace
    //    routes (#14219), so a value-only alias would leave a's inputs unchanged;
    // 3. app names `c`, a crate it does not depend on but which is seeded: it stays
    //    unresolved, exactly as in a fresh derive;
    // 4. restore b's glob, so the closure again carries every c export.
    let steps: [(&str, &str, &str); 4] = [
        ("b/src/lib.rs", "pub use c::Inner;\n", "a:lib"),
        (
            "b/src/lib.rs",
            "pub use c::Inner;\npub use c::Inner as UnusedAlias;\n",
            "a:lib",
        ),
        (
            "app/src/main.rs",
            "use a::Inner;\nuse c::deep;\nfn main() { let _ = Inner; let _ = deep(); }\n",
            "app:bin",
        ),
        ("b/src/lib.rs", "pub use c::*;\n", "a:lib"),
    ];
    let mut current = workspace;
    for (path, text, rederived) in steps {
        let file = project.file(path);
        file.write(text).unwrap();
        let updated = current.update(&BTreeSet::from([file]));
        let events = take_derive_events_for_test(updated.store().unwrap());
        let event_text = describe(updated.store().unwrap(), &events);
        assert!(
            event_text.iter().any(|line| line.starts_with(&format!("{rederived} "))),
            "{path}: {rederived} must derive again: {event_text:#?}"
        );
        for event in &events {
            assert!(
                event.restarts.iter().all(|(_, cause)| *cause != "capture"),
                "{path}: no capture-only demand: {event_text:#?}"
            );
        }
        let warm = recorded_frontiers(updated.store().unwrap());
        let warm_answers = export_answers(updated.store().unwrap());
        let fresh_analyzer = project.certified_workspace_analyzer(config.clone());
        let fresh = recorded_frontiers(fresh_analyzer.store().unwrap());
        assert_eq!(warm, fresh, "{path}: incremental vs fresh frontier rows and content keys");
        assert_eq!(
            warm_answers,
            export_answers(fresh_analyzer.store().unwrap()),
            "{path}: incremental vs fresh derived exports"
        );
        current = updated;
    }
}

#[test]
#[hardwon("#14219: derive_exports restarted the whole pipeline for crates reached through dependency re-exports")]
fn body_path_use_without_an_import_needs_no_seed_and_matches_fresh() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b','body','imp']\nresolver='2'\n")
        .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\n")
        .file("body/Cargo.toml", "[package]\nname='body'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("imp/Cargo.toml", "[package]\nname='imp'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("b/src/lib.rs", "pub struct Inner;\n")
        .file("a/src/lib.rs", "pub use b::Inner;\n")
        // body names the re-exported item in a type path, with no import row.
        .file("body/src/lib.rs", "pub type T = a::Inner;\n")
        // imp imports it, so the seed admits the declaring crate before the first pass.
        .file("imp/src/lib.rs", "use a::Inner;\npub fn g() { let _ = Inner; }\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let events = take_derive_events_for_test(workspace.store().unwrap());
    let text = describe(workspace.store().unwrap(), &events);
    let find = |name: &str| {
        events
            .iter()
            .find(|event| crate_label(workspace.store().unwrap(), &event.consumer) == name)
            .unwrap_or_else(|| panic!("{name} derived: {text:#?}"))
    };
    let imp = find("imp:lib");
    assert_eq!((imp.passes, imp.restarts.len()), (1, 0), "{text:#?}");
    let body = find("body:lib");
    assert!(
        body.restarts
            .iter()
            .all(|(key, cause)| *cause == "demand"
                && crate_label(workspace.store().unwrap(), key) == "b:lib"),
        "a body path restarts for the declaring crate, by its own demand: {text:#?}"
    );
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(
        recorded_frontiers(workspace.store().unwrap()),
        recorded_frontiers(fresh.store().unwrap())
    );
    assert_eq!(
        export_answers(workspace.store().unwrap()),
        export_answers(fresh.store().unwrap())
    );
    eprintln!("BODY RESTARTS: {:?} passes={}", body.restarts.len(), body.passes);
}

/// The live published summary id of every lib crate, by crate name.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn live_summary_ids(store: &AnalyzerStore) -> std::collections::BTreeMap<String, i64> {
    let conn = store.read_conn().unwrap();
    conn.prepare(
        "SELECT topology.crate_name, summary_versions.summary_id
         FROM rust_crate_versions AS topology_versions
         JOIN rust_crate_topologies AS topology USING(topology_id)
         JOIN resolution_unit_summary_versions AS summary_versions
           ON summary_versions.workspace_id = topology_versions.workspace_id
          AND summary_versions.lang = topology_versions.lang
          AND summary_versions.generation = topology_versions.generation
          AND summary_versions.unit_key = topology_versions.crate_key
          AND summary_versions.valid_until IS NULL
         WHERE topology_versions.lang = 'rust' AND topology_versions.valid_until IS NULL
           AND topology.target_kind = 'lib'",
    )
    .unwrap()
    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

#[test]
#[hardwon("#14219: a seeded but unnamed re-exported crate made its consumer republish")]
fn a_re_exported_crate_the_consumer_never_names_stays_out_of_its_frontier() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // leaf depends on alpha, which re-exports base's `first`; leaf names only alpha's own
    // `alpha`, in a body path, and has no import row that reaches the re-export.
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['base','alpha','leaf']\nresolver='2'\n")
        .file("base/Cargo.toml", "[package]\nname='base_unit'\nversion='0.1.0'\nedition='2021'\n")
        .file("base/src/lib.rs", "pub fn first() -> u32 { 1 }\n")
        .file("alpha/Cargo.toml", "[package]\nname='alpha_unit'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nbase_unit={path='../base'}\n")
        .file("alpha/src/lib.rs", "pub use base_unit::first;\npub fn alpha() -> u32 { crate::first() }\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf_unit'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalpha_unit={path='../alpha'}\n")
        .file("leaf/src/lib.rs", "pub fn leaf() -> u32 { alpha_unit::alpha() }\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let cold = take_derive_events_for_test(workspace.store().unwrap());
    let cold_text = describe(workspace.store().unwrap(), &cold);
    let leaf = cold
        .iter()
        .find(|event| crate_label(workspace.store().unwrap(), &event.consumer) == "leaf_unit:lib")
        .unwrap();
    let frontier: Vec<String> = leaf
        .frontier
        .iter()
        .map(|key| crate_label(workspace.store().unwrap(), key))
        .collect();
    assert_eq!(frontier, ["alpha_unit:lib"], "{cold_text:#?}");
    let recorded = recorded_frontiers(workspace.store().unwrap());
    let leaf_recorded = recorded.iter().find(|(name, ..)| name == "leaf_unit:lib").unwrap();
    assert_eq!(leaf_recorded.2, ["alpha_unit:lib"], "{recorded:#?}");
    let before = live_summary_ids(workspace.store().unwrap());

    // A new public item in base changes its interface.
    let file = project.file("base/src/lib.rs");
    file.write("pub fn first() -> u32 { 1 }\npub struct Second;\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    let warm = take_derive_events_for_test(updated.store().unwrap());
    let warm_text = describe(updated.store().unwrap(), &warm);
    assert!(
        !warm_text.iter().any(|line| line.starts_with("leaf_unit:lib ")),
        "no derive of leaf: {warm_text:#?}"
    );
    let after = live_summary_ids(updated.store().unwrap());
    assert_eq!(
        before["leaf_unit"], after["leaf_unit"],
        "leaf is not republished by a change to a crate it never names: {before:?} -> {after:?}"
    );
    assert_ne!(before["base_unit"], after["base_unit"]);
}

/// `deep` imports `Wanted` through `hub`'s glob re-exports (`pub use left::*; pub use
/// right::*;`, only `left` declares it), and through its own `pub use hub::api` plus a
/// `crate::api::Wanted` path. `shadow` imports a name that `hub2` declares locally while its
/// glob target `left` also declares it: the glob target must stay out of the frontier.
fn glob_seed_project() -> BuiltInlineTestProject {
    let package = |name: &str, dependencies: &[&str]| {
        let mut text =
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n");
        for dependency in dependencies {
            text.push_str(&format!("{dependency}={{path='../{dependency}'}}\n"));
        }
        text
    };
    InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['left','right','hub','hub2','deep','rel','shadow','leaf2','shadowed','actual','alias','cyc','als']\nresolver='2'\n")
        .file("left/Cargo.toml", package("left", &[]))
        .file("right/Cargo.toml", package("right", &[]))
        .file("hub/Cargo.toml", package("hub", &["left", "right"]))
        .file("hub2/Cargo.toml", package("hub2", &["left"]))
        .file("deep/Cargo.toml", package("deep", &["hub"]))
        .file("rel/Cargo.toml", package("rel", &["hub"]))
        .file("shadow/Cargo.toml", package("shadow", &["hub2"]))
        .file("leaf2/Cargo.toml", package("leaf2", &[]))
        .file("shadowed/Cargo.toml", package("shadowed", &["leaf2"]))
        .file("actual/Cargo.toml", package("actual", &[]))
        .file("alias/Cargo.toml", package("alias", &["shadowed", "actual"]))
        .file("cyc/Cargo.toml", package("cyc", &["hub"]))
        // Two imports bind `a`, each expanding it to itself plus a suffix: the seed walk
        // must stop on its step budget instead of branching without bound.
        .file("cyc/src/lib.rs", "use a::x as a;\nuse a::y as a;\nuse a::z;\n")
        .file("als/Cargo.toml", package("als", &["hub"]))
        // A crate-root alias of a dependency, reached through a crate-relative path.
        .file("als/src/lib.rs", "use hub as h;\nuse crate::h::Wanted;\npub fn w(_: Wanted) {}\n")
        .file("leaf2/src/lib.rs", "pub struct Api;\n")
        .file("shadowed/src/lib.rs", "pub use leaf2::Api;\n")
        .file("actual/src/lib.rs", "pub struct Api;\n")
        // `extern crate actual as shadowed;` replaces the manifest `shadowed` for this
        // crate, so `shadowed::Api` is `actual`'s and `leaf2` must stay out of the seed.
        .file("alias/src/lib.rs", "extern crate actual as shadowed;\nuse shadowed::Api;\npub fn a(_: Api) {}\n")
        .file("left/src/lib.rs", "pub struct Wanted;\npub struct Local;\n")
        .file("right/src/lib.rs", "pub struct Unrelated;\n")
        .file("hub/src/lib.rs", "pub use left::*;\npub use right::*;\npub mod api { pub use left::*; }\n")
        .file("hub2/src/lib.rs", "pub use left::*;\npub struct Local;\n")
        // Several modules import the same dependency path: the seed reads its rows once.
        .file("deep/src/lib.rs", "use hub::Wanted;\npub fn f(_: Wanted) {}\nmod m1 { use hub::Wanted; pub fn a(_: Wanted) {} }\nmod m2 { use hub::Wanted; pub fn b(_: Wanted) {} }\n")
        .file("rel/src/lib.rs", "pub use hub::api;\npub mod user {\n    use crate::api::Wanted;\n    pub fn g(_: Wanted) {}\n}\n")
        .file("shadow/src/lib.rs", "use hub2::Local;\npub fn h(_: Local) {}\n")
        .build()
}

#[test]
#[hardwon("#14219: the frontier seed missed crates reached through glob re-exports and crate-relative imports")]
fn seed_follows_globs_and_relative_heads_and_stays_precise() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = glob_seed_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let events = take_derive_events_for_test(workspace.store().unwrap());
    let text = describe(workspace.store().unwrap(), &events);
    let find = |name: &str| {
        events
            .iter()
            .find(|event| crate_label(workspace.store().unwrap(), &event.consumer) == name)
            .unwrap_or_else(|| panic!("{name} derived: {text:#?}"))
    };
    // (i) a name only a glob supplies, (ii) a crate:: path through the consumer's own
    // re-export: one pass each.
    for name in ["deep:lib", "rel:lib", "shadow:lib", "alias:lib", "cyc:lib", "als:lib"] {
        let event = find(name);
        assert_eq!((event.passes, event.restarts.len()), (1, 0), "{name}: {text:#?}");
    }
    let frontier = |name: &str| -> Vec<String> {
        find(name)
            .frontier
            .iter()
            .map(|key| crate_label(workspace.store().unwrap(), key))
            .collect()
    };
    // (iii) `right` is a glob target without `Wanted`: neither seeded nor recorded.
    assert!(!frontier("deep:lib").contains(&"right:lib".to_owned()), "{text:#?}");
    assert!(frontier("deep:lib").contains(&"left:lib".to_owned()), "{text:#?}");
    // (iv) hub2 declares `Local` itself, which shadows the glob's `left::Local`.
    assert!(!frontier("shadow:lib").contains(&"left:lib".to_owned()), "{text:#?}");
    // An extern-crate alias shadows the manifest `shadowed`: its re-export target is not
    // part of what `alias` demands.
    assert!(!frontier("alias:lib").contains(&"leaf2:lib".to_owned()), "{text:#?}");
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(
        recorded_frontiers(workspace.store().unwrap()),
        recorded_frontiers(fresh.store().unwrap())
    );
    assert_eq!(
        export_answers(workspace.store().unwrap()),
        export_answers(fresh.store().unwrap())
    );
}

#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn staged_rust_snapshot(store: &AnalyzerStore) -> WorkspaceSnapshotId {
    store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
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
        .unwrap()
}

#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn staged_rust_lookup(store: &AnalyzerStore) -> Vec<u8> {
    store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT s.lookup_digest FROM resolution_unit_summaries s
             JOIN resolution_unit_summary_versions v USING(summary_id)
             WHERE v.lang='rust' AND v.valid_until IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn rust_staged_s1_hit_skips_export_and_summary_and_repairs_lost_proof() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='s1_seam'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "pub struct Original;\npub fn get() -> crate::Original { Original }",
        )
        .build();
    let config = AnalyzerConfig::default();
    let open = || {
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone()).unwrap()
    };
    let definition = |workspace: &WorkspaceAnalyzer| {
        let answer = crate::searchtools::get_definitions_by_location(
            workspace.analyzer(),
            crate::searchtools::GetDefinitionParams {
                references: vec![crate::searchtools::DefinitionReferenceQuery {
                    path: "src/lib.rs".into(),
                    line: Some(2),
                    column: Some(25),
                }],
            },
        );
        assert_eq!(answer.results[0].status, "resolved", "{answer:?}");
        assert_eq!(answer.results[0].definitions.len(), 1, "{answer:?}");
        serde_json::to_value(answer).unwrap()
    };
    let fresh_original = project.certified_workspace_analyzer(config.clone());
    let original_definition = definition(&fresh_original);
    let first = open();
    let original = export_answers(first.store().unwrap());
    drop(first);

    let reopened = open();
    let store = reopened.store().unwrap();
    let before = staged_rust_lookup(store);
    take_s1_events_for_test(store);
    // The currency certificate can skip the scheduler entirely on reopen.
    // Run the full staged turn to observe the actual candidate and barrier.
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    let [S1Event::Hit(unit)] = events.as_slice() else {
        panic!("expected a staged hit with no exporter or summary starts: {events:?}");
    };
    assert_eq!(staged_rust_lookup(store), before);
    assert_eq!(export_answers(store), original);
    assert_eq!(definition(&reopened), original_definition);

    store
        .conn
        .execute_fixture(|conn| {
            conn.execute("DELETE FROM rust_content_frontiers", [])?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert_eq!(
        events,
        [S1Event::ExporterStarted(*unit), S1Event::Refused(*unit)]
    );
    assert_eq!(export_answers(store), original);
    assert_eq!(definition(&reopened), original_definition);
    assert_eq!(staged_rust_lookup(store), before);

    let file = project.file("src/lib.rs");
    file.write("pub struct Changed;\npub fn get() -> crate::Changed { Changed }")
        .unwrap();
    let changed = reopened.update(&BTreeSet::from([file]));
    let store = changed.store().unwrap();
    let events = take_s1_events_for_test(store);
    assert!(
        events.contains(&S1Event::ExporterStarted(*unit)),
        "{events:?}"
    );
    assert!(
        events.contains(&S1Event::SummaryDeriveStarted(*unit)),
        "{events:?}"
    );
    assert!(!events.contains(&S1Event::Hit(*unit)), "{events:?}");
    assert_ne!(staged_rust_lookup(store), before);
    let edited = export_answers(store);
    assert_ne!(edited, original);
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(edited, export_answers(fresh.store().unwrap()));
    assert_ne!(definition(&changed), original_definition);
    assert_eq!(definition(&changed), definition(&fresh));
}

#[test]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn rust_scheduled_s1_declared_reads_match_the_worker_until_a_body_edit() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    use brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::declared_input_key_for_test;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='s1_declared'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "mod child; pub use child::value;")
        .file("src/child.rs", "pub fn value() -> u8 { 1 }")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let store = workspace.store().unwrap();
    let before = staged_rust_lookup(store);
    take_s1_events_for_test(store);
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    let [S1Event::Hit(unit)] = events.as_slice() else {
        panic!("expected the writer to settle the early declaration without deriving: {events:?}");
    };
    assert_eq!(staged_rust_lookup(store), before);

    let fold_key = declared_input_key_for_test("rust-case-fold-candidates", unit);
    let fold_digest = |store: &AnalyzerStore| -> Vec<u8> {
        store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT reads.digest FROM resolution_unit_summary_reads reads
             JOIN resolution_unit_summary_versions version USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL
               AND version.unit_key=?1 AND reads.key_digest=?2",
                rusqlite::params![unit.as_slice(), fold_key.as_slice()],
                |row| row.get(0),
            )
            .unwrap()
    };
    let old_fold_digest = fold_digest(store);

    let file = project.file("src/child.rs");
    file.write("pub fn value() -> u8 { 2 }").unwrap();
    let edited = workspace.update(&BTreeSet::from([file]));
    let store = edited.store().unwrap();
    let events = take_s1_events_for_test(store);
    assert!(
        events.contains(&S1Event::ExporterStarted(*unit)),
        "{events:?}"
    );
    assert!(
        events.contains(&S1Event::SummaryDeriveStarted(*unit)),
        "{events:?}"
    );
    assert!(!events.contains(&S1Event::Hit(*unit)), "{events:?}");
    assert_ne!(fold_digest(store), old_fold_digest);
    assert_ne!(staged_rust_lookup(store), before);
}

#[test]
#[hardwon(
    "#11173: the summary barrier refused a detached hit after the Cargo retry loop had finished"
)]
fn rust_detached_s1_writer_refusal_retries_export_once() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    let project = InlineTestProject::new()
        .with_git()
        .file("detached.rs", "pub struct Original;")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let store = workspace.store().unwrap();
    let (snapshot, unit) = store.conn.execute_fixture(|conn| -> Result<_> {
        let snapshot = conn.query_row(
            "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
            [],
            |row| {
                Ok(WorkspaceSnapshotId {
                    workspace_id: brokk_bifrost_analysis::analyzer::store::WorkspaceId(row.get(0)?),
                    lang: "rust".into(),
                    generation: brokk_bifrost_analysis::analyzer::store::GenerationId::from_persisted(row.get(1)?),
                    revision: row.get(2)?,
                })
            },
        )?;
        let unit = conn.query_row(
            "SELECT f.consumer_unit FROM rust_content_frontiers f
             JOIN rust_crate_topologies t USING(topology_id)
             JOIN resolution_unit_summaries s USING(summary_id)
             WHERE t.target_kind='detached' AND s.complete=1",
            [],
            |row| row.get::<_, [u8; 32]>(0),
        )?;
        assert_eq!(conn.execute(
            "UPDATE rust_content_frontiers SET publication_context=zeroblob(32) WHERE consumer_unit=?1",
            [unit.as_slice()],
        )?, 1);
        Ok((snapshot, unit))
    }).unwrap();
    take_s1_events_for_test(store);

    let before = export_answers(store);
    let report = store.reconcile_rust_crates(&snapshot).unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    assert_eq!(
        take_s1_events_for_test(store),
        [S1Event::ReplayRefused(unit), S1Event::ExporterStarted(unit)]
    );
    assert_eq!(export_answers(store), before);

    let report = store.reconcile_rust_crates(&snapshot).unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    assert_eq!(take_s1_events_for_test(store), [S1Event::Hit(unit)]);
}

/// `units` crates in a dependency chain: `p0` declares `f`, each later crate re-exports it.
fn carried_chain_project(units: usize) -> BuiltInlineTestProject {
    let members = (0..units)
        .map(|index| format!("'p{index}'"))
        .collect::<Vec<_>>()
        .join(",");
    let mut project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", format!("[workspace]\nmembers=[{members}]\nresolver='2'\n"));
    for index in 0..units {
        let dependency = if index > 0 {
            format!("[dependencies]\np{0}={{path='../p{0}'}}\n", index - 1)
        } else {
            String::new()
        };
        project = project
            .file(
                format!("p{index}/Cargo.toml"),
                format!("[package]\nname='p{index}'\nversion='0.1.0'\nedition='2021'\n{dependency}"),
            )
            .file(
                format!("p{index}/src/lib.rs"),
                if index == 0 {
                    "pub fn f() -> u8 { 1 }\n".to_owned()
                } else {
                    format!("pub use p{}::f;\n", index - 1)
                },
            );
    }
    project.build()
}

/// Batch iterations and VM steps of the carried-reuse statement for a body edit at the
/// base of a chain, and whether the warm answers equal a fresh derive.
fn carried_reuse_chain_cost(units: usize) -> (u64, u64) {
    use brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::take_carried_reuse_batch_stats_for_test;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = carried_chain_project(units);
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let _ = take_carried_reuse_batch_stats_for_test(store_of(&workspace));
    let base = project.file("p0/src/lib.rs");
    base.write("pub fn f() -> u8 { 2 }\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([base]));
    let stats = take_carried_reuse_batch_stats_for_test(store_of(&updated));
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(
        recorded_frontiers(updated.store().unwrap()),
        recorded_frontiers(fresh.store().unwrap())
    );
    assert_eq!(
        export_answers(updated.store().unwrap()),
        export_answers(fresh.store().unwrap()),
        "an interface-preserving edit keeps every derived answer"
    );
    stats
}

#[test]
#[hardwon("#14219: the carried-reuse batch re-evaluated every candidate and the blocked closure on each iteration, quadratic on a chain")]
fn carried_reuse_batch_cost_is_linear_in_chain_depth() {
    let (short_iterations, short_steps) = carried_reuse_chain_cost(12);
    let (long_iterations, long_steps) = carried_reuse_chain_cost(24);
    eprintln!("CARRIED REUSE: 12 -> {short_iterations} iterations {short_steps} steps; 24 -> {long_iterations} iterations {long_steps} steps");
    assert!(
        short_iterations >= 10,
        "the chain settles one consumer per iteration: {short_iterations}"
    );
    // Linear work doubles with the chain; quadratic work quadruples.
    assert!(
        long_steps < short_steps * 3,
        "work grew faster than linearly: 12 -> {short_steps}, 24 -> {long_steps}"
    );
}

#[test]
#[hardwon("#14219: an edition-2015 head naming a local module was seeded as the same-named dependency")]
fn a_head_the_scope_binds_locally_does_not_seed_the_same_named_dependency() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // `old` is edition 2015: `use facade::Item` names its own `mod facade`, though a
    // dependency of the same name re-exports `Item` from `leaf`. The dependency's route
    // must not seed `leaf`, which `old` never reads.
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['leaf','facade','old']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub struct Item;\n")
        .file("facade/Cargo.toml", "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\n")
        .file("facade/src/lib.rs", "pub use leaf::Item;\n")
        .file("old/Cargo.toml", "[package]\nname='old'\nversion='0.1.0'\nedition='2015'\n[dependencies]\nfacade={path='../facade'}\n")
        .file("old/src/lib.rs", "mod facade { pub struct Item; }\nuse facade::Item;\npub fn f(_: Item) {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let frontier = |workspace: &WorkspaceAnalyzer| {
        recorded_frontiers(workspace.store().unwrap())
            .into_iter()
            .find(|(name, ..)| name == "old:lib")
            .unwrap()
            .2
    };
    assert!(
        !frontier(&workspace).contains(&"leaf:lib".to_owned()),
        "{:?}",
        recorded_frontiers(workspace.store().unwrap())
    );
    let edit = project.file("facade/src/lib.rs");
    edit.write("pub use leaf::Item;\npub fn extra() {}\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([edit]));
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(
        recorded_frontiers(updated.store().unwrap()),
        recorded_frontiers(fresh.store().unwrap())
    );
    assert_eq!(
        export_answers(updated.store().unwrap()),
        export_answers(fresh.store().unwrap())
    );
}

#[test]
#[hardwon("#14219: the frontier seed ran an import query per member blob for crates with no workspace dependency")]
fn a_crate_without_workspace_dependencies_runs_no_seed_statements() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::take_seed_statements_for_test;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // `solo` has no dependency and `detached` is a crate with its own workspace root.
    let standalone = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['solo']\nexclude=['detached']\nresolver='2'\n")
        .file("solo/Cargo.toml", "[package]\nname='solo'\nversion='0.1.0'\nedition='2021'\n")
        .file("solo/src/lib.rs", "use std::collections::HashMap;\npub mod inner { pub use std::fmt::Debug; }\npub fn f(_: HashMap<u8, u8>) {}\n")
        .file("detached/Cargo.toml", "[package]\nname='detached'\nversion='0.1.0'\nedition='2021'\n[workspace]\n")
        .file("detached/src/lib.rs", "use std::collections::HashSet;\npub fn g(_: HashSet<u8>) {}\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        standalone.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let events = take_derive_events_for_test(workspace.store().unwrap());
    assert!(!events.is_empty(), "the standalone crates derive");
    // The counter belongs to this store, so concurrent seeding tests do not reach it.
    assert_eq!(take_seed_statements_for_test(workspace.store().unwrap()), 0);

    // A crate with a workspace dependency does seed.
    let with_dependency = frontier_seed_project();
    let seeding = WorkspaceAnalyzer::build_persisted(
        with_dependency.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    assert!(take_seed_statements_for_test(seeding.store().unwrap()) > 0);
    // And what one store executed is not visible through the other.
    assert_eq!(take_seed_statements_for_test(workspace.store().unwrap()), 0);
}

#[test]
#[hardwon("#14219: bootstrap-reader witnesses of seeded units made the recorded frontier depend on seeding")]
fn a_glob_consumer_naming_nothing_keeps_warm_and_cold_frontiers_equal() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // `fnlocal` globs `hub` and names nothing from it. Whatever the seed admits, the
    // recorded frontier is what the derivation's own routes reach, so an edit to `left`
    // leaves the warm frontier equal to a cold derive.
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['left','hub','fnlocal']\nresolver='2'\n")
        .file("left/Cargo.toml", "[package]\nname='left'\nversion='0.1.0'\nedition='2021'\n")
        .file("left/src/lib.rs", "pub struct Wanted;\n")
        .file("hub/Cargo.toml", "[package]\nname='hub'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleft={path='../left'}\n")
        .file("hub/src/lib.rs", "pub use left::*;\n")
        .file("fnlocal/Cargo.toml", "[package]\nname='fnlocal'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("fnlocal/src/lib.rs", "use hub::*;\npub fn f() {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let edit = project.file("left/src/lib.rs");
    edit.write("pub struct Wanted;\npub struct Other;\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([edit]));
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(
        recorded_frontiers(updated.store().unwrap()),
        recorded_frontiers(fresh.store().unwrap()),
        "warm and cold frontiers agree after an edit to the speculative unit"
    );
    assert_eq!(
        export_answers(updated.store().unwrap()),
        export_answers(fresh.store().unwrap())
    );
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn rust_workspace_id(store: &AnalyzerStore) -> String {
    store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT workspace_id FROM workspace_heads WHERE lang='rust'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// `pairs` providers `p{i}` declaring `f`, each re-exported by its own consumer `c{i}`.
fn certificate_pairs_project(pairs: usize) -> BuiltInlineTestProject {
    let members = (0..pairs)
        .flat_map(|index| [format!("'p{index}'"), format!("'c{index}'")])
        .collect::<Vec<_>>()
        .join(",");
    let mut project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", format!("[workspace]\nmembers=[{members}]\nresolver='2'\n"));
    for index in 0..pairs {
        project = project
            .file(
                format!("p{index}/Cargo.toml"),
                format!("[package]\nname='p{index}'\nversion='0.1.0'\nedition='2021'\n"),
            )
            .file(format!("p{index}/src/lib.rs"), "pub fn f() -> u8 { 1 }\n")
            .file(
                format!("c{index}/Cargo.toml"),
                format!(
                    "[package]\nname='c{index}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\np{index}={{path='../p{index}'}}\n"
                ),
            )
            .file(format!("c{index}/src/lib.rs"), format!("pub use p{index}::f;\n"));
    }
    project.build()
}

/// Warm-path costs of one update that edits every provider's body, keeping its
/// interface: (certificates, membership VM steps) of the family shortcut and
/// (carried selection, proven owners) VM steps of the carried-reuse setup. The
/// warm result must equal a fresh derive.
fn family_certificate_cost(pairs: usize) -> ((u64, u64), (u64, u64)) {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::take_warm_path_stats_for_test;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = certificate_pairs_project(pairs);
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    // The counters are kept per workspace, so parallel tests never mix samples.
    let workspace_id = rust_workspace_id(workspace.store().unwrap());
    let _ = take_warm_path_stats_for_test(&workspace_id);
    let files: BTreeSet<_> = (0..pairs)
        .map(|index| {
            let file = project.file(format!("p{index}/src/lib.rs"));
            file.write("pub fn f() -> u8 { 2 }\n").unwrap();
            file
        })
        .collect();
    let updated = workspace.update(&files);
    let [certificates, membership, carried, proven, _] =
        take_warm_path_stats_for_test(&workspace_id);
    let stats = ((certificates, membership), (carried, proven));
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(
        recorded_frontiers(updated.store().unwrap()),
        recorded_frontiers(fresh.store().unwrap()),
        "pairs={pairs}: incremental vs fresh frontier rows and content keys"
    );
    assert_eq!(
        export_answers(updated.store().unwrap()),
        export_answers(fresh.store().unwrap()),
        "pairs={pairs}: an interface-preserving edit keeps every derived answer"
    );
    stats
}

#[test]
#[hardwon(
    "#14219: the family shortcut searched the whole certificate array for every changed provider-reader row, quadratic in changed providers"
)]
fn family_certificate_membership_is_linear_in_changed_providers() {
    let costs: Vec<_> = [1, 8, 64]
        .into_iter()
        .map(|pairs| (pairs, family_certificate_cost(pairs)))
        .collect();
    eprintln!("FAMILY CERTIFICATES (pairs, (certificates, membership VM steps)): {costs:?}");
    for &(pairs, ((certificates, steps), _)) in &costs {
        assert!(
            certificates >= pairs as u64 && steps > 0,
            "pairs={pairs}: every interface-preserving provider transition is certified: {costs:?}"
        );
    }
    let steps_8 = costs[1].1.0.1;
    let steps_64 = costs[2].1.0.1;
    // Eight times the providers: linear work measures about 8x; a per-row scan
    // measured 16.1x here, because the linear part still dominates at 8.
    assert!(
        steps_64 < steps_8 * 12,
        "membership work grew faster than linearly: {costs:?}"
    );
}

/// Family-comparison VM steps of one update that edits a function body in a
/// provider declaring `declarations` functions in one file, which moves every
/// export's blob coordinate and keeps the interface. The warm result must
/// equal a fresh derive.
fn body_edit_family_diff_cost(declarations: usize) -> (u64, u64) {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::take_warm_path_stats_for_test;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let source = |first: u8| {
        (0..declarations)
            .map(|index| {
                let value = if index == 0 { first } else { 1 };
                format!("pub fn f{index}() -> u8 {{ {value} }}\n")
            })
            .collect::<String>()
    };
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['p','c']\nresolver='2'\n")
        .file("p/Cargo.toml", "[package]\nname='p'\nversion='0.1.0'\nedition='2021'\n")
        .file("p/src/lib.rs", source(1))
        .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\np={path='../p'}\n")
        .file("c/src/lib.rs", "pub use p::*;\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let workspace_id = rust_workspace_id(workspace.store().unwrap());
    let _ = take_warm_path_stats_for_test(&workspace_id);
    let file = project.file("p/src/lib.rs");
    file.write(source(2)).unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    let [certificates, _, _, _, steps] = take_warm_path_stats_for_test(&workspace_id);
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(
        recorded_frontiers(updated.store().unwrap()),
        recorded_frontiers(fresh.store().unwrap()),
        "declarations={declarations}: incremental vs fresh frontier rows and content keys"
    );
    assert_eq!(
        export_answers(updated.store().unwrap()),
        export_answers(fresh.store().unwrap()),
        "declarations={declarations}: a body edit keeps every derived answer"
    );
    (certificates, steps)
}

#[test]
#[hardwon(
    "#14219: certifying a body edit scanned every change bucket for every export selector, quadratic in a file's declarations"
)]
fn body_edit_family_comparison_is_linear_in_declarations() {
    let costs: Vec<_> = [1, 8, 64, 128]
        .into_iter()
        .map(|declarations| (declarations, body_edit_family_diff_cost(declarations)))
        .collect();
    eprintln!("BODY EDIT FAMILY DIFF (declarations, (certificates, VM steps)): {costs:?}");
    for &(declarations, (certificates, steps)) in &costs {
        assert!(
            certificates >= 1 && steps > 0,
            "declarations={declarations}: the interface-preserving body edit is compared and certified: {costs:?}"
        );
    }
    let [steps_8, steps_64, steps_128] = [1, 2, 3].map(|index| costs[index].1.1);
    // Eight times the declarations measures 7.0x when linear; scanning every
    // bucket per selector measured 15.7x. Doubling measures 2.0x when linear;
    // a name key that read its whole module measured 2.75x.
    assert!(
        steps_64 < steps_8 * 12 && steps_128 * 4 < steps_64 * 10,
        "family comparison work grew faster than linearly: {costs:?}"
    );
}

#[test]
#[hardwon(
    "#14219: carried-reuse setup scanned every staged pass read and every proof owner per carried unit, quadratic in the workspace"
)]
fn carried_reuse_setup_is_linear_in_carried_units() {
    let costs: Vec<_> = [1, 8, 64]
        .into_iter()
        .map(|pairs| (pairs, family_certificate_cost(pairs).1))
        .collect();
    eprintln!("CARRIED SETUP (pairs, (carried selection, proven owners) VM steps): {costs:?}");
    for &(pairs, (carried, proven)) in &costs {
        assert!(carried > 0 && proven > 0, "pairs={pairs}: both statements ran: {costs:?}");
    }
    // Eight times the units: linear work measures about 8x; a per-unit scan
    // measured 15.8x and 16.4x here, because the linear part still dominates
    // at 8.
    let ((carried_8, proven_8), (carried_64, proven_64)) = (costs[1].1, costs[2].1);
    assert!(
        carried_64 < carried_8 * 12,
        "carried selection grew faster than linearly: {costs:?}"
    );
    assert!(
        proven_64 < proven_8 * 12,
        "proven owners grew faster than linearly: {costs:?}"
    );
}

/// The blob ids and module scopes of every Rust file with imports, from the persisted store.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn import_blobs(store: &AnalyzerStore) -> Vec<(i64, Vec<(i64, String)>)> {
    let conn = store.read_conn().unwrap();
    let blobs: Vec<i64> = conn
        .prepare("SELECT DISTINCT blob_id FROM source_rust_import_targets ORDER BY blob_id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    blobs
        .into_iter()
        .map(|blob| {
            let scopes = conn
                .prepare("SELECT ordinal FROM source_rust_module_scopes WHERE blob_id = ?1 ORDER BY ordinal")
                .unwrap()
                .query_map([blob], |row| Ok((row.get::<_, i64>(0)?, "crate".to_owned())))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            (blob, scopes)
        })
        .collect()
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn probe_blob(
    store: &AnalyzerStore,
    blob: i64,
    scopes: &[(i64, String)],
    reference: bool,
) -> brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::SeedImportsProbe {
    brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::probe_seed_imports(
        &store.read_conn().unwrap(),
        blob,
        scopes,
        "[]",
        reference,
    )
    .unwrap()
}

fn seed_import_project(unrelated_modules: usize) -> BuiltInlineTestProject {
    let mut lib = String::from(
        "use hub as h;\nuse hub::*;\nuse hub::inner::Thing as Renamed;\nuse crate::h::Wanted;\npub mod local { pub use hub::Wanted; }\n",
    );
    for index in 0..unrelated_modules {
        lib.push_str(&format!("mod m{index};\n"));
    }
    let mut project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['hub','solo']\nresolver='2'\n")
        .file("hub/Cargo.toml", "[package]\nname='hub'\nversion='0.1.0'\nedition='2021'\n")
        .file("hub/src/lib.rs", "pub struct Wanted;\npub mod inner { pub struct Thing; }\n")
        .file("solo/Cargo.toml", "[package]\nname='solo'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("solo/src/lib.rs", lib);
    for index in 0..unrelated_modules {
        project = project.file(
            format!("solo/src/m{index}.rs"),
            // Each module is its own blob: identical text would share one.
            format!("use std::fmt::Debug;\nuse std::collections::HashMap;\npub fn f{index}() {{}}\n"),
        );
    }
    project.build()
}

#[test]
#[hardwon("#14219: seed_imports LEFT JOIN materialized the import-segment view per blob")]
fn seed_import_scan_keeps_rows_plan_and_cost_independent_of_unrelated_blobs() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let probe = |unrelated: usize, reference: bool| {
        let project = seed_import_project(unrelated);
        let workspace = WorkspaceAnalyzer::build_persisted(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let store = store_of(&workspace);
        let blobs = import_blobs(store);
        // The root file of `solo` has the most imports.
        blobs
            .iter()
            .map(|(blob, scopes)| probe_blob(store, *blob, scopes, reference))
            .collect::<Vec<_>>()
    };
    let few = probe(0, false);
    let few_reference = probe(0, true);
    // (a) the same imports as the LEFT JOIN query, alias and glob imports included.
    assert_eq!(few.len(), few_reference.len());
    let mut with_alias = false;
    for (new, old) in few.iter().zip(&few_reference) {
        assert_eq!(new.rows, old.rows);
        with_alias |= new.rows.iter().any(|row| row.starts_with("[] "));
    }
    assert!(
        with_alias || few.iter().any(|probe| probe.rows.iter().any(|row| row.starts_with("[]|"))),
        "an alias import with no module segments is kept: {:#?}",
        few.iter().map(|probe| probe.rows.clone()).collect::<Vec<_>>()
    );
    // (b) no materialized view and no scan of the import tables on the per-blob path.
    for result in &few {
        for line in &result.plan {
            assert!(
                !line.contains("MATERIALIZE")
                    && !(line.starts_with("SCAN") && line.contains("rust_import_targets")),
                "{line}\n{:#?}",
                result.plan
            );
        }
    }
    // (c) the cost of one blob does not grow with the number of unrelated blobs.
    let many = probe(200, false);
    let root = |results: &[brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::SeedImportsProbe]| {
        results
            .iter()
            .filter(|probe| probe.rows.len() >= 4)
            .map(|probe| probe.vm_steps)
            .max()
            .unwrap()
    };
    let (small, large) = (root(&few), root(&many));
    // The LEFT JOIN it replaced materialized the segment view per blob: with every module
    // its own blob its cost grows with the store (about 75x at 200 blobs), the case E
    // shape, so the flatness check below fails on that SQL.
    let reference_large = root(&probe(200, true));
    assert!(
        reference_large > small * 10,
        "the LEFT JOIN baseline must grow with the number of blobs: {reference_large} vs {small}"
    );
    assert!(
        large <= small + small / 2 + 50,
        "VM steps grew with unrelated blobs: {small} -> {large}"
    );
}

#[test]
#[hardwon("#14219: `use facade; use facade::Item;` treated the head as shadowed and missed the dependency's re-export provider")]
fn a_self_binding_of_the_extern_crate_keeps_the_head_a_dependency() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // `facade` re-exports `Item` from `leaf`, which `reader` does not depend on. `reader`
    // imports the crate itself (a binding of the extern-prelude name) and then an item
    // through it: the seed must still reach `leaf`, so there is no second pass. `local`
    // really shadows the name with its own module and must not seed `leaf2`.
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['leaf','leaf2','facade','facade2','reader','local']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub struct Item;\n")
        .file("leaf2/Cargo.toml", "[package]\nname='leaf2'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf2/src/lib.rs", "pub struct Item;\n")
        .file("facade/Cargo.toml", "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\n")
        .file("facade/src/lib.rs", "pub use leaf::Item;\n")
        .file("facade2/Cargo.toml", "[package]\nname='facade2'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf2={path='../leaf2'}\n")
        .file("facade2/src/lib.rs", "pub use leaf2::Item;\n")
        .file("reader/Cargo.toml", "[package]\nname='reader'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\n")
        .file("reader/src/lib.rs", "use facade;\nuse facade::Item;\npub fn f(_: Item) {}\n")
        .file("local/Cargo.toml", "[package]\nname='local'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade2={path='../facade2'}\n")
        .file("local/src/lib.rs", "mod facade2 { pub struct Item; }\nuse facade2::Item;\npub fn g(_: Item) {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let events = take_derive_events_for_test(workspace.store().unwrap());
    let text = describe(workspace.store().unwrap(), &events);
    let reader = events
        .iter()
        .find(|event| crate_label(workspace.store().unwrap(), &event.consumer) == "reader:lib")
        .unwrap_or_else(|| panic!("reader derived: {text:#?}"));
    assert_eq!(
        (reader.passes, reader.restarts.len()),
        (1, 0),
        "the provider is seeded in one pass: {text:#?}"
    );
    let local = recorded_frontiers(workspace.store().unwrap())
        .into_iter()
        .find(|(name, ..)| name == "local:lib")
        .unwrap();
    assert!(!local.2.contains(&"leaf2:lib".to_owned()), "{local:?}");
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(
        recorded_frontiers(workspace.store().unwrap()),
        recorded_frontiers(fresh.store().unwrap())
    );
    assert_eq!(
        export_answers(workspace.store().unwrap()),
        export_answers(fresh.store().unwrap())
    );
}

fn value_reexport_project() -> BuiltInlineTestProject {
    InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['consumer','hub','val_crate']\nresolver='2'\n")
        .file("val_crate/Cargo.toml", "[package]\nname='val_crate'\nversion='0.1.0'\nedition='2021'\n")
        .file("val_crate/src/lib.rs", "pub fn api() -> u32 { 1 }\n")
        .file("hub/Cargo.toml", "[package]\nname='hub'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nval_crate={path='../val_crate'}\n")
        .file("hub/src/lib.rs", "pub mod api { pub struct Thing; }\npub use val_crate::api;\n")
        .file("consumer/Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("consumer/src/lib.rs", "use hub::api::Thing;\npub fn consume(_: Thing) {}\n")
        .build()
}

fn value_reexport_definition(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
) -> serde_json::Value {
    let answer = crate::searchtools::get_definitions_by_location(
        workspace.analyzer(),
        crate::searchtools::GetDefinitionParams {
            references: vec![crate::searchtools::DefinitionReferenceQuery {
                path: "consumer/src/lib.rs".into(),
                line: Some(2),
                column: Some(20),
            }],
        },
    );
    assert_eq!(answer.results[0].status, "resolved", "{answer:?}");
    assert_eq!(answer.results[0].definitions.len(), 1, "{answer:?}");
    serde_json::to_value(answer).unwrap()
}

#[test]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
#[hardwon(
    "#15125: a value re-export sharing a module's name widened a type-path consumer's frontier"
)]
fn a_value_reexport_does_not_supply_an_intermediate_module() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::take_foreign_verification_events_for_test;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = value_reexport_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let definition = value_reexport_definition(&workspace);
    let store = store_of(&workspace);
    let cold = recorded_frontiers(store);
    let found: bool = store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT EXISTS(
            SELECT 1 FROM rust_crate_imports i
            JOIN rust_crate_versions v USING(topology_id)
            JOIN rust_crate_topologies owner USING(topology_id)
            JOIN rust_crate_topologies target ON target.crate_key=i.target_crate_key
            WHERE v.valid_until IS NULL AND owner.crate_name='consumer' AND target.crate_name='hub'
              AND i.namespace='type' AND i.bound_name='Thing'
              AND i.target_module_path='crate::api' AND i.target_name='Thing')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(found, "the type path resolves to hub's Thing");
    let consumer = cold
        .iter()
        .find(|(name, ..)| name == "consumer:lib")
        .unwrap();
    let _ = take_derive_events_for_test(store);
    let _ = take_foreign_verification_events_for_test(store);
    let file = project.file("val_crate/src/lib.rs");
    file.write("pub fn api() -> u32 { 2 }\npub mod changed {}\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    let events = take_derive_events_for_test(store_of(&updated));
    let warm_text = describe(store_of(&updated), &events);
    let verification: Vec<_> = take_foreign_verification_events_for_test(store_of(&updated))
        .into_iter()
        .filter(|event| crate_label(store_of(&updated), &event.consumer) == "consumer:lib")
        .map(|event| {
            (
                crate_label(store_of(&updated), &event.consumed),
                event.reader,
                event.skipped_unchanged,
            )
        })
        .collect();
    assert_eq!(
        consumer.2,
        ["hub:lib"],
        "cold={cold:#?}, warm events={warm_text:#?}, consumer verification={verification:#?}"
    );
    assert!(
        verification
            .iter()
            .all(|(name, ..)| name != "val_crate:lib"),
        "{verification:#?}"
    );
    assert!(
        warm_text
            .iter()
            .all(|line| !line.starts_with("consumer:lib ")),
        "{warm_text:#?}"
    );
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(value_reexport_definition(&updated), definition);
    assert_eq!(value_reexport_definition(&fresh), definition);
    assert_eq!(
        recorded_frontiers(store_of(&updated)),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(
        export_answers(store_of(&updated)),
        export_answers(store_of(&fresh))
    );
}

#[test]
#[hardwon("#15125: reached aliases must promote their provider even for an empty lookup or glob")]
fn reached_module_aliases_preserve_negative_lookups_and_globs() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['consumer','glob','hub','leaf','unrelated_crate']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub mod api { pub struct Existing; pub struct Hidden; }\n")
        .file("unrelated_crate/Cargo.toml", "[package]\nname='unrelated_crate'\nversion='0.1.0'\nedition='2021'\n")
        .file("unrelated_crate/src/lib.rs", "pub struct Hidden;\n")
        .file("hub/Cargo.toml", "[package]\nname='hub'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\nunrelated_crate={path='../unrelated_crate'}\n")
        .file("hub/src/lib.rs", "pub use leaf::api;\npub use leaf::api::*;\npub use unrelated_crate;\nuse unrelated_crate::Hidden;\n")
        .file("consumer/Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("consumer/src/lib.rs", "pub use hub::{api::Missing, Hidden};\n")
        .file("glob/Cargo.toml", "[package]\nname='glob'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("glob/src/lib.rs", "pub use hub::api::*;\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let store = store_of(&workspace);
    let events = take_derive_events_for_test(store);
    let cold = recorded_frontiers(store);
    for name in ["consumer:lib", "glob:lib"] {
        let event = events
            .iter()
            .find(|event| crate_label(store, &event.consumer) == name)
            .unwrap();
        assert_eq!(
            (event.passes, event.restarts.len()),
            (1, 0),
            "{:#?}",
            describe(store, &events)
        );
        let (_, _, providers) = cold.iter().find(|(unit, ..)| unit == name).unwrap();
        assert_eq!(providers, &["hub:lib", "leaf:lib"], "{cold:#?}");
    }
    let rows = export_answers(store);
    let exports = |name: &str, rows: &[(String, Vec<String>)], prefix: &str| {
        rows.iter()
            .any(|(unit, rows)| unit == name && rows.iter().any(|row| row.starts_with(prefix)))
    };
    assert!(
        exports("glob:lib", &rows, "crate|type|Existing|"),
        "{rows:#?}"
    );
    assert!(
        !exports("consumer:lib", &rows, "crate|type|Missing|"),
        "{rows:#?}"
    );
    assert!(
        !exports("consumer:lib", &rows, "crate|type|Hidden|"),
        "{rows:#?}"
    );

    let file = project.file("leaf/src/lib.rs");
    file.write("pub mod api { pub struct Existing; pub struct Hidden; pub struct Missing; }\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    let fresh = project.certified_workspace_analyzer(config);
    let updated_rows = export_answers(store_of(&updated));
    assert!(
        exports("consumer:lib", &updated_rows, "crate|type|Missing|"),
        "{updated_rows:#?}"
    );
    assert!(
        !exports("consumer:lib", &updated_rows, "crate|type|Hidden|"),
        "{updated_rows:#?}"
    );
    assert_eq!(
        recorded_frontiers(store_of(&updated)),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(updated_rows, export_answers(store_of(&fresh)));
}

#[test]
#[hardwon(
    "#15125: a selected but unpublished seed must not become an unavailable frontier provider"
)]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn an_unpublished_speculative_provider_stays_out_of_the_frontier() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::{
        derive_exports_with_selected_units_for_test, resolve_publications_for_test,
        take_selected_publication_events_for_test,
    };

    let project = value_reexport_project();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let definition = value_reexport_definition(&workspace);
    let store = store_of(&workspace);
    let snapshot = staged_rust_snapshot(store);
    let conn = store.read_conn().unwrap();
    let selected = |name: &str| -> ([u8; 32], i64) {
        conn.query_row(
            "SELECT t.crate_key,t.topology_id FROM rust_crate_topologies t
             JOIN rust_crate_versions v USING(topology_id)
             WHERE t.crate_name=?1 AND t.target_kind='lib' AND v.valid_until IS NULL",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    };
    let (consumer, topology) = selected("consumer");
    let hub = selected("hub");
    let value_crate = selected("val_crate");
    let root = conn
        .query_row(
            "SELECT blob_id,scope_ordinal,rel_path FROM rust_crate_container_sources
         WHERE topology_id=?1 AND container_path='crate'",
            [topology],
            |row| {
                Ok(Member {
                    module_path: "crate".into(),
                    blob_id: row.get(0)?,
                    scope: row.get(1)?,
                    rel_path: row.get(2)?,
                    placement: "root".into(),
                    parent_path: None,
                })
            },
        )
        .unwrap();
    drop(conn);
    let derive = |selected: &[([u8; 32], i64)]| {
        derive_exports_with_selected_units_for_test(
            store,
            &snapshot,
            consumer,
            std::slice::from_ref(&root),
            vec![("hub".into(), "normal", Some(hub.0))],
            selected,
        )
        .unwrap()
    };
    let baseline = derive(&[hub]);
    assert!(
        baseline.answers["imports"]
            .iter()
            .any(|row| row.contains("Thing"))
    );
    assert_eq!(baseline.providers, [hub.0]);
    assert_eq!(baseline.witness_providers, BTreeSet::from([hub.0]));
    assert_eq!(
        derive(&[hub, value_crate]),
        baseline,
        "published speculative unit"
    );
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_versions WHERE unit_key=?1",
                [value_crate.0.as_slice()],
            )
        })
        .unwrap();
    let _ = take_selected_publication_events_for_test(store);
    let unpublished = derive(&[hub, value_crate]);
    let events = take_selected_publication_events_for_test(store);
    assert!(
        events.iter().any(|event| event.consumer == consumer
            && event
                .resolved
                .contains(&(value_crate.0, value_crate.1, None))),
        "{events:#?}"
    );
    assert_eq!(unpublished, baseline, "unpublished speculative unit");
    assert_eq!(value_reexport_definition(&workspace), definition);
    assert_eq!(
        resolve_publications_for_test(&store.read_conn().unwrap(), &snapshot, &[value_crate])
            .unwrap(),
        [(value_crate.0, None)],
        "the definition query must observe the unpublished state"
    );
}

#[test]
#[hardwon(
    "#15125: same-count valid footprint mutation on a changed provider passed the family shortcut instead of failing StoreError::corrupt"
)]
fn family_shortcut_detects_same_count_footprint_corruption_on_cold_reopen() {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::take_warm_path_stats_for_test;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let make_project = || {
        InlineTestProject::new()
            .with_git()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['p','c']\nresolver='2'\n",
            )
            .file(
                "p/Cargo.toml",
                "[package]\nname='p'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("p/src/lib.rs", "pub fn f() -> u8 { 1 }\n")
            .file(
                "c/Cargo.toml",
                "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\np={path='../p'}\n",
            )
            .file("c/src/lib.rs", "pub use p::f;\n")
            .build()
    };

    // Baseline control: untampered cold reopen after a body-only edit to `p`
    // takes the family shortcut and succeeds cleanly.
    {
        let project = make_project();
        let config = AnalyzerConfig::default();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
                .unwrap();
        let workspace_id = rust_workspace_id(workspace.store().unwrap());
        let _ = take_warm_path_stats_for_test(&workspace_id);
        drop(workspace);
        project
            .file("p/src/lib.rs")
            .write("pub fn f() -> u8 { 2 }\n")
            .unwrap();
        let reopened =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config).unwrap();
        let [certificates, membership, ..] = take_warm_path_stats_for_test(&workspace_id);
        assert!(
            certificates >= 1 && membership > 0,
            "body-only edit on cold reopen must take the family shortcut: certificates={certificates} membership={membership}"
        );
        drop(reopened);
    }

    // Tampered case: mutate one footprint row of consumer `c`'s changed provider
    // `p` in place with a different schema-valid value (same row count and PK).
    let project = make_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let store = workspace.store().unwrap();
    let workspace_id = rust_workspace_id(store);
    let _ = take_warm_path_stats_for_test(&workspace_id);
    store
        .conn
        .execute_fixture(|conn| -> Result<()> {
            let (reader_id, family, module_any, module_path, name_any, name): (
                i64,
                String,
                i64,
                String,
                i64,
                String,
            ) = conn.query_row(
                "SELECT x.reader_id, x.family, x.module_any, x.module_path, x.name_any, x.name
                 FROM rust_frontier_footprints_v2 x
                 JOIN rust_frontier_readers r USING(reader_id)
                 JOIN rust_frontier_providers p USING(provider_id)
                 JOIN rust_content_frontiers f USING(frontier_id)
                 JOIN rust_crate_topologies t USING(topology_id)
                 WHERE t.crate_name = 'c' AND (x.module_any = 0 OR x.name_any = 0)
                 ORDER BY x.reader_id, x.family, x.module_any, x.module_path, x.name_any, x.name
                 LIMIT 1",
                [],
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
            let updated = if module_any == 0 {
                conn.execute(
                    "UPDATE rust_frontier_footprints_v2
                     SET module_path = ?1
                     WHERE (reader_id, family, module_any, module_path, name_any, name) = (?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![format!("{module_path}::__tampered"), reader_id, family, module_any, module_path, name_any, name],
                )?
            } else {
                assert_eq!(name_any, 0);
                conn.execute(
                    "UPDATE rust_frontier_footprints_v2
                     SET name = ?1
                     WHERE (reader_id, family, module_any, module_path, name_any, name) = (?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![format!("{name}__tampered"), reader_id, family, module_any, module_path, name_any, name],
                )?
            };
            assert_eq!(updated, 1);
            Ok(())
        })
        .unwrap();
    drop(workspace);

    project
        .file("p/src/lib.rs")
        .write("pub fn f() -> u8 { 2 }\n")
        .unwrap();
    let error = match WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config) {
        Ok(_) => panic!("same-count footprint corruption must fail StoreError::corrupt on the family shortcut"),
        Err(error) => error,
    };
    assert!(
        error.is_corrupt(),
        "expected StoreError::corrupt on tampered shortcut footprint, got: {error}"
    );
}

#[test]
#[hardwon(
    "#15125: legacy v2 frontiers with NULL footprint_digest must miss and regenerate cleanly on reopen, while current-producer NULL footprint_digest must fail StoreError::corrupt"
)]
fn rust_frontier_legacy_null_digest_regenerates_and_current_null_fails_corrupt() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let make_project = || {
        InlineTestProject::new()
            .with_git()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['p','c']\nresolver='2'\n",
            )
            .file(
                "p/Cargo.toml",
                "[package]\nname='p'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("p/src/lib.rs", "pub fn f() -> u8 { 1 }\n")
            .file(
                "c/Cargo.toml",
                "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\np={path='../p'}\n",
            )
            .file("c/src/lib.rs", "pub use p::f;\n")
            .build()
    };

    // Case 1: Populated upgrade/reopen with legacy v2 frontier rows whose
    // `footprint_digest` is NULL -> misses cleanly (not corrupt!) and
    // regenerates current-producer rows with non-NULL 32-byte `footprint_digest`.
    {
        let project = make_project();
        let config = AnalyzerConfig::default();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
                .unwrap();
        let store = workspace.store().unwrap();
        let legacy_producer = {
            let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"bifrost-rust-frontier-evidence:v2",
            );
            hash.field(
                "summary-producer",
                &brokk_bifrost_analysis::analyzer::store::rust_crates::derivation_identity(),
            );
            hash.finish()
        };
        let (initial_frontiers, initial_readers) = store
            .conn
            .execute_fixture(move |conn| -> Result<(i64, i64)> {
                let frontiers: i64 = conn.query_row(
                    "SELECT count(*) FROM rust_content_frontiers",
                    [],
                    |row| row.get(0),
                )?;
                let readers: i64 = conn.query_row(
                    "SELECT count(*) FROM rust_frontier_readers WHERE footprint_digest IS NOT NULL",
                    [],
                    |row| row.get(0),
                )?;
                assert!(frontiers >= 1 && readers >= 1);
                // Simulate upgraded pre-migration legacy v2 rows: old derivation_identity
                // and NULL footprint_digest on every reader.
                conn.execute(
                    "UPDATE rust_content_frontiers SET derivation_identity = ?1",
                    [legacy_producer.as_slice()],
                )?;
                conn.execute(
                    "UPDATE rust_frontier_readers SET footprint_digest = NULL",
                    [],
                )?;
                Ok((frontiers, readers))
            })
            .unwrap();
        drop(workspace);

        // Edit provider body and reopen cold: legacy rows must miss cleanly
        // (no StoreError::corrupt) and regenerate with non-NULL 32-byte digests.
        project
            .file("p/src/lib.rs")
            .write("pub fn f() -> u8 { 2 }\n")
            .unwrap();
        let reopened =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
                .expect("legacy v2 NULL footprint_digest rows must miss and regenerate cleanly");
        let fresh = project.certified_workspace_analyzer(config);
        assert_eq!(
            export_answers(reopened.store().unwrap()),
            export_answers(fresh.store().unwrap())
        );
        reopened
            .store()
            .unwrap()
            .conn
            .execute_fixture(move |conn| -> Result<()> {
                let (non_null_readers, null_readers): (i64, i64) = conn.query_row(
                    "SELECT
                        count(*) FILTER (WHERE r.footprint_digest IS NOT NULL),
                        count(*) FILTER (WHERE r.footprint_digest IS NULL)
                     FROM rust_frontier_readers r
                     JOIN rust_frontier_providers p USING(provider_id)
                     JOIN rust_content_frontiers f USING(frontier_id)
                     WHERE f.derivation_identity <> ?1",
                    [legacy_producer.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                assert!(
                    non_null_readers >= initial_readers && initial_frontiers >= 1,
                    "regenerated current-producer readers must carry 32-byte footprint_digest: non_null={non_null_readers}, initial={initial_readers}"
                );
                assert_eq!(
                    null_readers, 0,
                    "no regenerated current-producer reader may leave footprint_digest NULL"
                );
                Ok(())
            })
            .unwrap();
    }

    // Case 2: Current-producer row with NULL footprint_digest -> fails
    // StoreError::corrupt on cold reopen (never treated as matching).
    {
        let project = make_project();
        let config = AnalyzerConfig::default();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
                .unwrap();
        workspace
            .store()
            .unwrap()
            .conn
            .execute_fixture(|conn| -> Result<()> {
                let updated = conn.execute(
                    "UPDATE rust_frontier_readers SET footprint_digest = NULL
                     WHERE reader_id = (
                         SELECT r.reader_id
                         FROM rust_frontier_readers r
                         JOIN rust_frontier_providers p USING(provider_id)
                         JOIN rust_content_frontiers f USING(frontier_id)
                         JOIN rust_crate_topologies t USING(topology_id)
                         WHERE t.crate_name = 'c'
                         ORDER BY r.reader_id
                         LIMIT 1
                     )",
                    [],
                )?;
                assert_eq!(updated, 1);
                Ok(())
            })
            .unwrap();
        drop(workspace);

        project
            .file("p/src/lib.rs")
            .write("pub fn f() -> u8 { 2 }\n")
            .unwrap();
        let error = match WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config)
        {
            Ok(_) => panic!("current-producer NULL footprint_digest must fail StoreError::corrupt"),
            Err(error) => error,
        };
        assert!(
            error.is_corrupt(),
            "expected StoreError::corrupt on current-producer NULL footprint_digest, got: {error}"
        );
    }
}

fn public_container_project(body: &str) -> BuiltInlineTestProject {
    InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['consumer','facade','leaf','leaf2']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf2/Cargo.toml", "[package]\nname='leaf2'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub struct Item; fn private() -> u8 { 1 }\n")
        .file("leaf2/src/lib.rs", "pub struct Other;\n")
        .file("facade/Cargo.toml", "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\nleaf2={path='../leaf2'}\n")
        .file("facade/src/lib.rs", "pub mod sub { pub use leaf::Item; pub mod inner { pub use leaf2::Other; } }\n")
        .file("consumer/Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\n")
        .file("consumer/src/lib.rs", body)
        .build()
}

#[test]
#[hardwon("#15548: canonical public surface demands must restart before authority spooling")]
fn rust_frontier_seed_public_container_flow_early_restart() {
    let project = public_container_project("pub use facade::sub;");
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let store = store_of(&workspace);
    let events = take_derive_events_for_test(store);
    let event = events
        .iter()
        .find(|e| crate_label(store, &e.consumer) == "consumer:lib")
        .unwrap();
    assert_eq!(event.early_restarts, 1, "{:#?}", describe(store, &events));
    assert_eq!(event.passes, 2);
    assert_public_container_baseline(store, false);
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    assert_eq!(
        recorded_frontiers(store),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(export_answers(store), export_answers(store_of(&fresh)));
    let _ = take_derive_events_for_test(store);
    let file = project.file("leaf/src/lib.rs");
    file.write("pub struct Item; fn private() -> u8 { 2 }")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    let events = take_derive_events_for_test(store_of(&updated));
    assert!(
        !events
            .iter()
            .any(|e| crate_label(store_of(&updated), &e.consumer) == "consumer:lib")
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    assert_eq!(
        recorded_frontiers(store_of(&updated)),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(
        export_answers(store_of(&updated)),
        export_answers(store_of(&fresh))
    );
    let file = project.file("leaf/src/lib.rs");
    file.write("pub struct Item; pub struct Added; fn private() -> u8 { 2 }")
        .unwrap();
    let updated = updated.update(&BTreeSet::from([file]));
    let events = take_derive_events_for_test(store_of(&updated));
    assert!(
        events
            .iter()
            .any(|e| crate_label(store_of(&updated), &e.consumer) == "consumer:lib")
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    assert_eq!(
        recorded_frontiers(store_of(&updated)),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(
        export_answers(store_of(&updated)),
        export_answers(store_of(&fresh))
    );
}

#[test]
#[hardwon(
    "#15125+#15548: restarting before authority spooling must not admit shadowed glob providers"
)]
fn rust_frontier_seed_shadowed_glob_stays_out() {
    let consumer = "pub use facade::sub;";
    let facade = "pub mod sub { pub fn f() {} pub use leaf::*; }";
    {
        let project = public_container_project(consumer);
        project
            .file("leaf/src/lib.rs")
            .write("pub fn f() {}")
            .unwrap();
        project.file("facade/src/lib.rs").write(facade).unwrap();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let store = store_of(&workspace);
        assert_public_container_baseline(store, true);
        let frontiers = recorded_frontiers(store);
        let consumer_frontier = frontiers
            .iter()
            .find(|(name, ..)| name == "consumer:lib")
            .unwrap();
        assert!(
            !consumer_frontier.2.iter().any(|name| name == "leaf:lib"),
            "{facade}: {frontiers:?}"
        );
        let _ = take_derive_events_for_test(store);
        let file = project.file("leaf/src/lib.rs");
        file.write("pub fn f() { let _ = 1; }").unwrap();
        let updated = workspace.update(&BTreeSet::from([file]));
        let events = take_derive_events_for_test(store_of(&updated));
        assert!(
            !events
                .iter()
                .any(|e| crate_label(store_of(&updated), &e.consumer) == "consumer:lib"),
            "{facade}: {:?}",
            describe(store_of(&updated), &events)
        );
        let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            recorded_frontiers(store_of(&updated)),
            recorded_frontiers(store_of(&fresh))
        );
        assert_eq!(
            export_answers(store_of(&updated)),
            export_answers(store_of(&fresh))
        );
    }
}

#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn assert_public_container_baseline(store: &AnalyzerStore, absent_leaf: bool) {
    use brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::derive_exports_with_selected_units_for_test;
    let snapshot = staged_rust_snapshot(store);
    let conn = store.read_conn().unwrap();
    let selected: Vec<(String, [u8; 32], i64)> = conn
        .prepare(
            "SELECT t.crate_name,t.crate_key,t.topology_id FROM rust_crate_topologies t
         JOIN rust_crate_versions v USING(topology_id)
         WHERE t.target_kind='lib' AND v.valid_until IS NULL ORDER BY t.crate_name",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let (_, consumer, topology) = selected.iter().find(|r| r.0 == "consumer").unwrap();
    let (_, facade, facade_topology) = selected.iter().find(|r| r.0 == "facade").unwrap();
    let members = conn.prepare(
        "SELECT container_path,blob_id,scope_ordinal,rel_path FROM rust_crate_container_sources WHERE topology_id=?1"
    ).unwrap().query_map([topology], |r| Ok(Member {
        module_path:r.get(0)?,blob_id:r.get(1)?,scope:r.get(2)?,rel_path:r.get(3)?,
        placement:"root".into(),parent_path:None,
    })).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    drop(conn);
    let derive = |units: &[([u8; 32], i64)]| {
        derive_exports_with_selected_units_for_test(
            store,
            &snapshot,
            *consumer,
            &members,
            vec![("facade".into(), "normal", Some(*facade))],
            units,
        )
        .unwrap()
    };
    let baseline = derive(&[(*facade, *facade_topology)]);
    let all: Vec<_> = selected
        .iter()
        .filter(|r| r.1 != *consumer)
        .map(|r| (r.1, r.2))
        .collect();
    assert_eq!(
        derive(&all),
        baseline,
        "advisory selection must preserve canonical authenticated products"
    );
    if absent_leaf {
        let leaf = selected.iter().find(|r| r.0 == "leaf").unwrap().1;
        assert!(!baseline.providers.contains(&leaf));
        assert!(!baseline.witness_providers.contains(&leaf));
    }
}
