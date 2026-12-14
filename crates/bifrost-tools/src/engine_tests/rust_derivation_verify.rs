//! Native Rust derivation read certification and fresh-result verification.
//! The corpus covers modules, imports, impls, macros and unresolved names.
use std::collections::BTreeSet;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_store::analyzer::store::rust_crates::derivation_verify::input_spec::INPUT_SPEC;
use brokk_bifrost_store::analyzer::store::rust_crates::derivation_verify::recorder::unlisted_reads;
use brokk_bifrost_store::analyzer::store::rust_crates::derivation_verify::take_reads_for_test;

use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};

fn corpus() -> BuiltInlineTestProject {
    InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['dep','app']\nresolver='2'\n")
        .file("dep/Cargo.toml", "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n")
        .file(
            "dep/src/lib.rs",
            "pub mod shapes;\npub trait Area { fn area(&self) -> u32; }\npub use shapes::Square;\n\
             #[macro_export]\nmacro_rules! make_unit { ($n:ident) => { pub struct $n; }; }\n\
             pub fn helper() -> u8 { 1 }\n",
        )
        .file(
            "dep/src/shapes.rs",
            "pub struct Square(pub u32);\nimpl super::Area for Square { fn area(&self) -> u32 { self.0 * self.0 } }\n\
             pub enum Kind { A, B }\n",
        )
        .file(
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[features]\nextra=[]\n[dependencies]\ndep={path='../dep'}\n",
        )
        .file(
            "app/src/lib.rs",
            "mod geometry;\nmod util;\nmod ghost;\n#[path = \"renamed_file.rs\"]\nmod renamed;\n\
             #[cfg(feature = \"extra\")]\nmod extra;\n\
             pub use dep::Square;\nuse dep::{Area, helper as h};\nuse geometry::*;\n\
             use util::{Thing, make as build};\nuse missing::Nope;\n\
             dep::make_unit!(Generated);\nunknown_macro!();\n\
             pub struct Local;\nimpl Local { pub fn go() {} }\nimpl Area for Local { fn area(&self) -> u32 { 0 } }\n\
             pub mod nested { pub use super::util::Thing; pub fn f() { let _ = super::h(); } }\n\
             extern crate dep as depcrate;\n",
        )
        .file(
            "app/src/geometry.rs",
            "use crate::util::Thing;\npub struct Circle;\nimpl Circle { pub fn r(&self) -> Thing { Thing } }\n\
             pub fn area_of(a: &dyn dep::Area) -> u32 { a.area() }\n",
        )
        .file(
            "app/src/util.rs",
            "pub struct Thing;\npub fn make() -> Thing { Thing }\npub enum E { A, B }\n",
        )
        .file("app/src/renamed_file.rs", "pub struct Renamed;\n")
        .file("app/src/extra.rs", "pub struct Extra;\n")
        .build()
}

#[test]
fn native_derivation_reads_are_covered_by_the_input_spec() {
    use brokk_bifrost_store::analyzer::store::rust_crates::derivation::take_derive_events_for_test;
    let project = corpus();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&workspace);
    let store_handle = workspace.store().unwrap();
    let store =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_handle.as_ref());
    let cold = take_reads_for_test(store);
    take_derive_events_for_test(store);
    let edits = [
        (
            "dep/src/shapes.rs",
            "pub struct Square(pub u32);\nimpl super::Area for Square { fn area(&self) -> u32 { self.0 * self.0 + 1 } }\npub enum Kind { A, B }\n",
        ),
        (
            "app/src/util.rs",
            "pub struct Thing;\npub fn make() -> Thing { Thing }\npub enum E { A, B }\npub fn extra() {}\n",
        ),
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
    crate::engine_tests::prepare_rust_resolution(&updated);
    let updated_store_handle = updated.store().unwrap();
    let updated_store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        updated_store_handle.as_ref(),
    );
    let warm = take_reads_for_test(updated_store);
    let consumers: BTreeSet<_> = take_derive_events_for_test(updated_store)
        .into_iter()
        .map(|event| event.consumer)
        .collect();
    assert!(
        consumers.len() >= 2,
        "the edits must derive both crates: {consumers:?}"
    );
    assert!(
        !cold.is_empty() && !warm.is_empty(),
        "both cold and edited derivations must record reads"
    );
    assert!(unlisted_reads(&cold).is_empty());
    assert!(unlisted_reads(&warm).is_empty());
    let reached: BTreeSet<&str> = cold
        .iter()
        .chain(&warm)
        .map(|read| read.relation.as_str())
        .collect();
    for relation in [
        "source_declarations",
        "source_rust_import_targets",
        "source_rust_module_declarations",
        "source_rust_item_macro_expansions",
        "source_rust_impl_items",
        "resolution_paths",
    ] {
        assert!(
            reached.contains(relation),
            "{relation} not read: {reached:#?}"
        );
    }
    eprintln!(
        "native input relations read: {}/{}",
        INPUT_SPEC
            .iter()
            .filter(|relation| reached.contains(relation.name))
            .count(),
        INPUT_SPEC.len()
    );
}

/// The live summary digest and binding names of a crate, by name.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn live_crate(
    store: &brokk_bifrost_store::analyzer::store::AnalyzerStore,
    name: &str,
) -> (Vec<u8>, Vec<String>) {
    let conn = store.read_conn().unwrap();
    let (summary, digest): (i64, Vec<u8>) = conn
        .query_row(
            "SELECT s.summary_id, s.summary_digest
             FROM resolution_unit_summary_versions v
             JOIN resolution_unit_summaries s USING(summary_id)
             JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
             WHERE v.valid_until IS NULL AND t.crate_name = ?1 AND t.target_kind = 'lib'",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let mut names: Vec<String> = conn
        .prepare("SELECT DISTINCT name FROM rust_resolution_unit_summary_binding_alternatives WHERE summary_id = ?1")
        .unwrap()
        .query_map([summary], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    names.sort();
    (digest, names)
}

/// On a mismatch the fresh rows are the ones served. A new topology is
/// published from them; a stored topology with the same content key cannot be
/// replaced, so the crate is refused and keeps what it had.
#[test]
fn a_verify_mismatch_serves_the_fresh_rows_or_refuses_the_stored_topology() {
    use brokk_bifrost_store::analyzer::store::rust_crates::derivation_verify::verify::{
        VerifyFault, VerifyMode, scope_for_test, take_outcomes_for_test,
    };
    let project = corpus();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&workspace);
    let original = std::fs::read_to_string(project.root().join("app/src/util.rs")).unwrap();
    let (original_digest, original_exports) = live_crate(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
        "app",
    );
    let _scope = scope_for_test(
        project.root(),
        std::path::Path::new("app/Cargo.toml"),
        "app",
        std::path::Path::new("app/src/lib.rs"),
        VerifyMode::Every(std::num::NonZeroU64::MIN),
        Some(VerifyFault {
            relation: "exports",
            column: "name",
        }),
    );
    let edit = |workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
                text: &str| {
        let file = project.file("app/src/util.rs");
        file.write(text).unwrap();
        workspace.update(&BTreeSet::from([file]))
    };
    // A new content key: the fresh rows are published and served.
    let updated = edit(&workspace, &format!("{original}\n// content-only edit\n"));
    crate::engine_tests::prepare_rust_resolution(&updated);
    let store_handle = updated.store().unwrap();
    let store =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_handle.as_ref());
    let outcomes = take_outcomes_for_test(store);
    let previous_mismatches = store.rust_derivation_verify_counts().verify_mismatch;
    assert!(
        outcomes
            .iter()
            .any(|outcome| outcome.crate_name == "app" && outcome.mismatch.is_some()),
        "{outcomes:#?}"
    );
    let fault_key = |outcomes: &[brokk_bifrost_store::analyzer::store::rust_crates::derivation_verify::verify::VerifyOutcome]| {
        use brokk_bifrost_store::analyzer::store::rust_crates::derivation_verify::parity::Cell;
        let diff = outcomes.iter().find(|outcome| outcome.crate_name == "app" && outcome.mismatch.is_some())
            .unwrap().mismatch.as_ref().unwrap().diffs.iter().find(|diff| diff.relation == "exports").unwrap();
        let row = &diff.only_in_candidate[0].0;
        let cell = |name: &str| &row[diff.columns.iter().position(|column| column == name).unwrap()];
        let text = |name: &str| match cell(name) { Cell::Text(value) => value.clone(), value => panic!("expected text in {name}: {value:?}") };
        let Cell::Blob(target_crate_key) = cell("target_crate_key") else { panic!("target key is a blob") };
        (text("module_path"), text("namespace"), text("name"), target_crate_key.clone(), text("target_module_path"), text("target_name"))
    };
    let wrong_key = fault_key(&outcomes);
    let correct_name = wrong_key.2.strip_suffix('~').unwrap().to_owned();
    let (edited_digest, edited_exports) = live_crate(store, "app");
    assert_ne!(edited_digest, original_digest);
    assert!(
        edited_exports.iter().all(|name| !name.ends_with('~')),
        "the faulted candidate rows were served: {edited_exports:?}"
    );
    assert!(edited_exports.len() >= original_exports.len());
    // Damage the already-published original summary to match the faulted
    // candidate's wrong export spelling. Reusing it would serve wrong rows.
    let damaged = store.conn.execute_fixture({
        let digest = original_digest.clone();
        let name = correct_name.clone();
        let key = wrong_key.clone();
        move |conn| {
            conn.execute(
                "UPDATE rust_resolution_unit_summary_exports_surface SET name = name || '~'
                 WHERE summary_id = (SELECT summary_id FROM resolution_unit_summaries WHERE summary_digest = ?1)
                   AND module_path = ?2 AND namespace = ?3 AND name = ?4
                   AND COALESCE(target_unit_key,(SELECT unit_key FROM resolution_unit_summaries WHERE summary_digest=?1)) = ?5
                   AND COALESCE(target_module_path,module_path) = ?6 AND COALESCE(target_name,name) = ?7
                   AND surface='test'",
                rusqlite::params![digest, key.0, key.1, name, key.3, key.4, key.5],
            )
        }
    }).unwrap();
    assert_eq!(damaged, 1);
    // The original content again: its topology is stored under this content
    // key, so the fresh rows cannot be published, and the crate keeps the
    // topology it had.
    let reverted = edit(&updated, &original);
    let store_handle = reverted.store().unwrap();
    let store =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_handle.as_ref());
    let token = brokk_bifrost_core::CancellationToken::new();
    let error = reverted
        .ensure_resolution_for_languages(
            &[brokk_bifrost_core::analyzer::Language::Rust],
            &token,
            &token,
        )
        .expect_err("the suspect topology must not be served");
    assert_eq!(
        error.kind(),
        brokk_bifrost_core::analyzer::store_error::StoreErrorKind::RustDerivationVerifyMismatch
    );
    let outcomes = take_outcomes_for_test(store);
    assert!(store.rust_derivation_verify_counts().verify_mismatch > previous_mismatches);
    assert!(
        outcomes
            .iter()
            .any(|outcome| outcome.crate_name == "app" && outcome.mismatch.is_some()),
        "{outcomes:#?}"
    );
    assert_eq!(
        fault_key(&outcomes),
        wrong_key,
        "the stored wrong row matches the candidate fault"
    );
    let (reverted_digest, reverted_exports) = live_crate(store, "app");
    assert_eq!(
        reverted_digest, edited_digest,
        "a refused crate keeps its previous topology"
    );
    assert!(reverted_exports.iter().all(|name| !name.ends_with('~')));
}

#[test]
fn scoped_fault_skips_a_relation_absent_from_the_attempt() {
    use brokk_bifrost_store::analyzer::store::rust_crates::derivation_verify::verify::{
        VerifyFault, VerifyMode, scope_for_test, take_outcomes_for_test,
    };
    let project = corpus();
    let _scope = scope_for_test(
        project.root(),
        std::path::Path::new("app/Cargo.toml"),
        "app",
        std::path::Path::new("app/src/lib.rs"),
        VerifyMode::Every(std::num::NonZeroU64::MIN),
        Some(VerifyFault {
            relation: "not_a_relation",
            column: "name",
        }),
    );
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&workspace);
    let outcomes = take_outcomes_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    assert!(outcomes.iter().any(|outcome| outcome.crate_name == "app"));
    assert!(
        outcomes.iter().all(|outcome| outcome.mismatch.is_none()),
        "{outcomes:#?}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: fixture snapshots summary-native publication versions to inject a race"
)]
fn a_dependency_summary_published_between_attempts_reports_inputs_moved() {
    use brokk_bifrost_store::analyzer::store::rust_crates::derivation_verify::verify::{
        VerifyDisposition, VerifyFault, VerifyMode, before_fresh_for_test, fault_once_for_test,
        scope_for_test, take_outcomes_for_test,
    };
    let project = corpus();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&workspace);
    let store_handle = workspace.store().unwrap().clone();
    let store =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_handle.as_ref());
    let dep_key: Vec<u8> = store.read_conn().unwrap().query_row(
        "SELECT unit_key FROM rust_resolution_unit_summary_contexts JOIN resolution_unit_summaries USING(summary_id) WHERE crate_name='dep' AND target_kind='lib'", [], |row| row.get(0),
    ).unwrap();
    store.conn.execute_fixture({
        let dep_key = dep_key.clone();
        move |conn| {
            conn.execute_batch("CREATE TEMP TABLE verify_saved_dep AS SELECT * FROM rust_resolution_unit_summary_versions WHERE 0")?;
            let saved = conn.execute("INSERT INTO temp.verify_saved_dep SELECT * FROM rust_resolution_unit_summary_versions WHERE unit_key=?1", [dep_key.as_slice()])?;
            assert!(saved > 0);
            conn.execute("DELETE FROM resolution_unit_summary_versions WHERE unit_key=?1", [dep_key.as_slice()])?;
            conn.execute_batch("CREATE TRIGGER verify_keep_dep_unpublished BEFORE INSERT ON rust_resolution_unit_summary_versions WHEN NEW.unit_key = (SELECT unit_key FROM rust_resolution_unit_summary_contexts JOIN resolution_unit_summaries USING(summary_id) WHERE crate_name='dep' AND target_kind='lib' LIMIT 1) BEGIN SELECT RAISE(IGNORE); END;")?;
            Ok::<_, rusqlite::Error>(())
        }
    }).unwrap();
    let scope = scope_for_test(
        project.root(),
        std::path::Path::new("app/Cargo.toml"),
        "app",
        std::path::Path::new("app/src/lib.rs"),
        VerifyMode::Every(std::num::NonZeroU64::MIN),
        Some(VerifyFault {
            relation: "exports",
            column: "name",
        }),
    );
    fault_once_for_test(&scope);
    before_fresh_for_test(
        &scope,
        Arc::new({
            let store_handle = store_handle.clone();
            move || {
                let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    store_handle.as_ref(),
                );
                let changed = store.conn.execute_fixture(move |conn| {
                    conn.execute_batch("DROP TRIGGER verify_keep_dep_unpublished")?;
                    // Normal publication may have reopened the generic version
                    // at a newer valid_from. Reattach the saved immutable payload
                    // only to that exact summary's CURRENT generic parent.
                    let changed = conn.execute(
                        "INSERT INTO rust_resolution_unit_summary_versions(
                           workspace_id,lang,generation,unit_key,profile_digest,valid_from,
                           summary_id,manifest_file_version_id)
                         SELECT current.workspace_id,current.lang,current.generation,
                           current.unit_key,current.profile_digest,current.valid_from,
                           saved.summary_id,saved.manifest_file_version_id
                         FROM resolution_unit_summary_versions current
                         JOIN temp.verify_saved_dep saved
                           ON saved.workspace_id=current.workspace_id AND saved.lang=current.lang
                          AND saved.generation=current.generation AND saved.unit_key=current.unit_key
                          AND saved.profile_digest=current.profile_digest
                          AND saved.summary_id=current.summary_id
                         WHERE current.valid_until IS NULL", [],
                    )?;
                    conn.execute_batch("DROP TABLE temp.verify_saved_dep")?;
                    Ok::<_, rusqlite::Error>(changed)
                }).unwrap();
                assert!(
                    changed > 0,
                    "publish the dependency summary between attempts"
                );
            }
        }),
    );
    let original = std::fs::read_to_string(project.root().join("app/src/util.rs")).unwrap();
    let file = project.file("app/src/util.rs");
    file.write(format!("{original}\n// change the candidate input\n"))
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    crate::engine_tests::prepare_rust_resolution(&updated);
    drop(scope);
    let outcomes = take_outcomes_for_test(store);
    assert!(
        outcomes.iter().any(|outcome| outcome.crate_name == "app"
            && outcome.disposition == VerifyDisposition::InputsMoved),
        "{outcomes:#?}"
    );
    assert!(
        outcomes.iter().all(|outcome| outcome.mismatch.is_none()),
        "{outcomes:#?}"
    );
    assert!(
        outcomes.iter().any(|outcome| outcome.crate_name == "app"
            && outcome.disposition == VerifyDisposition::Equal),
        "{outcomes:#?}"
    );
    let counts = store.rust_derivation_verify_counts();
    assert_eq!(counts.inputs_moved, 1);
    assert_eq!(counts.verify_mismatch, 0);
    let (_, candidate_exports) = live_crate(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ),
        "app",
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&fresh);
    let (_, fresh_exports) = live_crate(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            fresh.store().unwrap().as_ref(),
        ),
        "app",
    );
    assert_eq!(
        candidate_exports, fresh_exports,
        "the full retry must match a fresh build"
    );
    assert!(
        fresh_exports.contains(&"Square".to_owned()),
        "fresh attempt sees the published dependency: {fresh_exports:?}"
    );
}

#[test]
fn changed_foreign_read_set_with_stable_publications_is_a_mismatch() {
    use brokk_bifrost_store::analyzer::store::rust_crates::derivation_verify::verify::{
        VerifyDisposition, VerifyFault, VerifyMode, scope_for_test, take_outcomes_for_test,
    };
    let project = corpus();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&workspace);
    let scope = scope_for_test(
        project.root(),
        std::path::Path::new("app/Cargo.toml"),
        "app",
        std::path::Path::new("app/src/lib.rs"),
        VerifyMode::Every(std::num::NonZeroU64::MIN),
        Some(VerifyFault {
            relation: "foreign_reads",
            column: "omit_last",
        }),
    );
    let file = project.file("app/src/util.rs");
    let original = std::fs::read_to_string(project.root().join("app/src/util.rs")).unwrap();
    file.write(format!("{original}\n// force a new topology\n"))
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    crate::engine_tests::prepare_rust_resolution(&updated);
    drop(scope);
    let store_handle = updated.store().unwrap();
    let store =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_handle.as_ref());
    let outcomes = take_outcomes_for_test(store);
    let outcome = outcomes
        .iter()
        .find(|outcome| outcome.crate_name == "app")
        .expect("app verified");
    assert_eq!(
        outcome.disposition,
        VerifyDisposition::Mismatch,
        "{outcomes:#?}"
    );
    assert!(outcome.mismatch.as_ref().unwrap().foreign_frontier_differs);
    let counts = store.rust_derivation_verify_counts();
    assert_eq!(counts.verify_mismatch, 1);
    assert_eq!(counts.inputs_moved, 0);
}
