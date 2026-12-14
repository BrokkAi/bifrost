use super::inline_project::BuiltInlineTestProject;
use super::*;
use crate::analyzer::CodeUnitIndex;
use brokk_bifrost_analysis::analyzer::{
    PersistedImportGraphBase, PersistedImportGraphRefreshOutcome, PersistedImportGraphRefusal,
    store::StoreError,
};
use brokk_bifrost_test_macros::hardwon;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

fn reexport_workspace() -> BuiltInlineTestProject {
    InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[workspace]\nmembers = [\"source\", \"facade\", \"chain\", \"glob_facade\", \"module_facade\", \"single_client\", \"chain_client\", \"glob_client\", \"module_client\", \"chain_helper_client\"]\nresolver = \"2\"\n",
        )
        .file(
            "source/Cargo.toml",
            "[package]\nname = \"source\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "source/src/lib.rs",
            "pub mod inner;\npub mod other;\npub fn root_marker() {}\n",
        )
        .file("source/src/inner.rs", "pub fn exported_target() {}\n")
        .file("source/src/other.rs", "pub fn alternate_target() {}\n")
        .file(
            "facade/Cargo.toml",
            "[package]\nname = \"facade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsource = { path = \"../source\" }\n",
        )
        .file(
            "facade/src/lib.rs",
            "pub use source::inner::exported_target;\n",
        )
        .file(
            "chain/Cargo.toml",
            "[package]\nname = \"chain\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nfacade = { path = \"../facade\" }\n",
        )
        .file(
            "chain/src/lib.rs",
            "pub use facade::exported_target;\npub fn helper() {}\n",
        )
        .file(
            "glob_facade/Cargo.toml",
            "[package]\nname = \"glob_facade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsource = { path = \"../source\" }\n",
        )
        .file(
            "glob_facade/src/lib.rs",
            "pub use source::inner::*;\n",
        )
        .file(
            "module_facade/Cargo.toml",
            "[package]\nname = \"module_facade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsource = { path = \"../source\" }\n",
        )
        .file(
            "module_facade/src/lib.rs",
            "pub use source::inner;\n",
        )
        .file(
            "single_client/Cargo.toml",
            "[package]\nname = \"single_client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nfacade = { path = \"../facade\" }\n",
        )
        .file(
            "single_client/src/lib.rs",
            "use facade::exported_target;\npub fn run() { exported_target(); }\n",
        )
        .file(
            "chain_client/Cargo.toml",
            "[package]\nname = \"chain_client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nchain = { path = \"../chain\" }\n",
        )
        .file(
            "chain_client/src/lib.rs",
            "use chain::exported_target;\npub fn run() { exported_target(); }\n",
        )
        .file(
            "glob_client/Cargo.toml",
            "[package]\nname = \"glob_client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nglob_facade = { path = \"../glob_facade\" }\n",
        )
        .file(
            "glob_client/src/lib.rs",
            "use glob_facade::exported_target;\npub fn run() { exported_target(); }\n",
        )
        .file(
            "module_client/Cargo.toml",
            "[package]\nname = \"module_client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmodule_facade = { path = \"../module_facade\" }\n",
        )
        .file(
            "module_client/src/lib.rs",
            "pub use module_facade::inner::exported_target;\npub fn run() { exported_target(); }\n",
        )
        .file(
            "chain_helper_client/Cargo.toml",
            "[package]\nname = \"chain_helper_client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nchain = { path = \"../chain\" }\n",
        )
        .file(
            "chain_helper_client/src/lib.rs",
            "use chain::helper;\npub fn run() { helper(); }\n",
        )
        .build()
}

fn assert_incremental_matches_fresh(
    project: &BuiltInlineTestProject,
    workspace: &WorkspaceAnalyzer,
    changed_files: impl IntoIterator<Item = ProjectFile>,
    query: &CodeQuery,
) -> (WorkspaceAnalyzer, DetailedCodeQueryResult) {
    let updated = workspace.update(&changed_files.into_iter().collect());
    let incremental = execute_code_query_with_access_mode(
        updated.analyzer(),
        query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("incremental persisted import graph query");
    let fresh_workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let fresh = execute_code_query_detailed_eager_index(
        fresh_workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        serde_json::to_value(&incremental.result).expect("incremental result"),
        serde_json::to_value(&fresh.result).expect("from-scratch result")
    );
    (updated, incremental)
}

fn candidate_dependency_workspace() -> BuiltInlineTestProject {
    InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[workspace]\nmembers = [\"source\", \"facade\", \"client\"]\nresolver = \"2\"\n",
        )
        .file(
            "source/Cargo.toml",
            "[package]\nname = \"source\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "source/src/lib.rs",
            "pub mod api;\npub mod parent;\npub mod glob_one;\npub mod glob_two;\npub mod file_pending;\n",
        )
        .file("source/src/api.rs", "pub fn existing() {}\n")
        .file("source/src/parent.rs", "pub fn parent_marker() {}\n")
        .file("source/src/glob_one.rs", "pub fn shadowed() {}\n")
        .file("source/src/glob_two.rs", "pub fn other() {}\n")
        .file("source/src/new_module.rs", "pub fn added() {}\n")
        .file(
            "facade/Cargo.toml",
            "[package]\nname = \"facade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsource = { path = \"../source\" }\n",
        )
        .file("facade/src/lib.rs", "pub use source::api::existing;\n")
        .file(
            "client/Cargo.toml",
            "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsource = { path = \"../source\" }\nfacade = { path = \"../facade\" }\n",
        )
        .file(
            "client/src/lib.rs",
            "use source::new_module::added;\nuse source::file_pending::file_added;\nuse source::api::late_item;\nuse source::parent::inline_child::inline_item;\nuse facade::late_export;\nuse source::glob_one::*;\nuse source::glob_two::*;\npub fn run() { added(); file_added(); late_item(); inline_item(); late_export(); shadowed(); }\n",
        )
        .build()
}

fn local_import_workspace() -> BuiltInlineTestProject {
    InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[workspace]\nmembers = [\"source\", \"client\"]\nresolver = \"2\"\n",
        )
        .file(
            "source/Cargo.toml",
            "[package]\nname = \"source\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("source/src/lib.rs", "pub mod api;\npub mod inner;\npub mod other;\n")
        .file(
            "source/src/api.rs",
            "pub use crate::inner::target;\npub struct Datum;\n",
        )
        .file("source/src/inner.rs", "pub fn target() {}\n")
        .file("source/src/other.rs", "pub struct A;\npub struct B;\n")
        .file(
            "client/Cargo.toml",
            "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsource = { path = \"../source\" }\n",
        )
        .file(
            "client/src/lib.rs",
            "use source::other::{A, B};\npub fn caller() { use source::api::Datum; let _: Option<Datum> = None; let _: Option<(A, B)> = None; }\n",
        )
        .build()
}

#[test]
#[hardwon(
    "fcca28debcc7: an unrelated import refresh refusal tainted a healthy forward query; 94c3bc91badc: except accepted an incomplete import operand"
)]
fn rust_import_refresh_refusal_is_scoped_to_the_demand() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[workspace]\nmembers=['a','b','c']\nresolver='2'\n",
        )
        .file(
            "a/Cargo.toml",
            "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "a/src/lib.rs",
            "mod dep; use crate::dep::Thing; pub fn healthy(_: Thing) {}\n",
        )
        .file("a/src/dep.rs", "pub struct Thing;\n")
        .file(
            "b/Cargo.toml",
            "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "b/src/lib.rs",
            "mod dep; use crate::dep::Thing; pub fn bad(_: Thing) {}\n#[cfg(custom_cfg)] pub fn unknown() {}\n",
        )
        .file("b/src/dep.rs", "pub struct Thing;\n")
        .file(
            "c/Cargo.toml",
            "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("c/src/lib.rs", "pub fn empty() {}\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let identity = workspace
        .analyzer()
        .workspace_content_identity()
        .expect("workspace identity");
    let file_count = workspace.analyzer().analyzed_files().len();
    let placement_capture =
        crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let refresh = workspace
        .analyzer()
        .refresh_persisted_import_graph(identity, None, file_count, usize::MAX)
        .expect("refresh");
    drop(placement_capture);
    assert!(
        !refresh.durable
            && refresh.work.recomputed_files == 0
            && refresh.work.recomputed_edges == 0,
        "uncertified surfaces decline before charging: {refresh:?}"
    );
    let query = |name: &str, path: &str, step: &str| {
        CodeQuery::from_json(&json!({
            "languages": ["rust"], "where": [path],
            "match": {"kind": "function", "name": name},
            "steps": [{"op": "file_of"}, {"op": step}], "result_detail": "full"
        }))
        .unwrap()
    };
    let run = |query: &CodeQuery, mode| {
        execute_code_query_with_access_mode(
            workspace.analyzer(),
            query,
            CodeQueryExecutionLimits::default(),
            mode,
            true,
        )
        .unwrap()
    };
    let healthy = query("healthy", "a/src/lib.rs", "imports_of");
    let scan = run(&healthy, StructuralAccessMode::ScanOnly);
    let auto = run(&healthy, StructuralAccessMode::Auto);
    assert_eq!(scan.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(auto.result.completion(), scan.result.completion());
    assert_eq!(file_paths(&auto), file_paths(&scan));
    assert!(file_paths(&auto).contains("a/src/dep.rs"));
    assert!(
        import_refresh_work(&auto).0 == import_refresh_work(&scan).0,
        "an unpublishable refresh must not charge extra file work"
    );
    let exact = execute_code_query_with_access_mode(
        workspace.analyzer(),
        &healthy,
        CodeQueryExecutionLimits {
            max_scanned_files: file_count,
            ..CodeQueryExecutionLimits::default()
        },
        StructuralAccessMode::Auto,
        true,
    )
    .unwrap();
    assert_eq!(
        exact.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        exact.result
    );
    assert!(file_paths(&exact).contains("a/src/dep.rs"));
    let chained = CodeQuery::from_json(&json!({
        "languages": ["rust"], "where": ["a/src/lib.rs"],
        "match": {"kind": "function", "name": "healthy"},
        "steps": [{"op": "file_of"}, {"op": "imports_of"}, {"op": "importers_of"}],
        "result_detail": "full"
    }))
    .unwrap();
    let chained_scan = run(&chained, StructuralAccessMode::ScanOnly);
    let chained_auto = run(&chained, StructuralAccessMode::Auto);
    assert_eq!(file_paths(&chained_auto), file_paths(&chained_scan));
    assert!(file_paths(&chained_auto).contains("a/src/lib.rs"));
    assert_eq!(
        chained_auto.result.completion(),
        chained_scan.result.completion()
    );
    assert_eq!(
        import_refresh_work(&chained_auto),
        import_refresh_work(&chained_scan),
        "declined refresh must not add file or edge work across steps"
    );
    let bad_auto = run(
        &query("bad", "b/src/lib.rs", "imports_of"),
        StructuralAccessMode::Auto,
    );
    assert!(
        file_paths(&bad_auto).contains("b/src/dep.rs"),
        "{:?}",
        bad_auto.result
    );
    assert!(
        matches!(bad_auto.result.completion(), CodeQueryCompletion::Incomplete { ref codes } if codes.contains(&CodeQueryDiagnosticCode::SemanticAnalysisPartial)),
        "{:?}",
        bad_auto.result
    );
    let reverse_auto = run(
        &query("healthy", "a/src/lib.rs", "importers_of"),
        StructuralAccessMode::Auto,
    );
    assert!(
        matches!(reverse_auto.result.completion(), CodeQueryCompletion::Incomplete { ref codes } if codes.contains(&CodeQueryDiagnosticCode::SemanticAnalysisPartial)),
        "{:?}",
        reverse_auto.result
    );
    for query in [
        query("bad", "b/src/lib.rs", "imports_of"),
        query("healthy", "a/src/lib.rs", "importers_of"),
    ] {
        let result = run(&query, StructuralAccessMode::ScanOnly);
        assert!(
            matches!(result.result.completion(), CodeQueryCompletion::Incomplete { ref codes }
            if codes.contains(&CodeQueryDiagnosticCode::SemanticAnalysisPartial)
                && !codes.contains(&CodeQueryDiagnosticCode::UnsupportedImportAnalysis)),
            "the demanded unavailable route must report Provider: {:?}",
            result.result
        );
    }
    let operand = |name: &str, path: &str| {
        json!({
            "languages": ["rust"], "where": [path],
            "match": {"kind": "function", "name": name},
            "steps": [{"op": "file_of"}, {"op": "imports_of"}]
        })
    };
    let except = |name: &str, path: &str| {
        CodeQuery::from_json(&json!({
            "except": [operand("healthy", "a/src/lib.rs"), operand(name, path)],
            "result_detail": "full"
        }))
        .unwrap()
    };
    let complete = run(
        &except("empty", "c/src/lib.rs"),
        StructuralAccessMode::ScanOnly,
    );
    assert_eq!(complete.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        file_paths(&complete),
        BTreeSet::from(["a/src/dep.rs".to_owned()])
    );
    let incomplete = run(
        &except("bad", "b/src/lib.rs"),
        StructuralAccessMode::ScanOnly,
    );
    assert!(
        file_paths(&incomplete).is_empty(),
        "{:#?}",
        incomplete.result
    );
    assert!(
        matches!(incomplete.result.completion(), CodeQueryCompletion::Incomplete { ref codes }
        if codes.contains(&CodeQueryDiagnosticCode::SemanticAnalysisPartial)),
        "an unproven exclusion must report its provider gap: {:#?}",
        incomplete.result
    );

    // A refusing source ordered before the demanded file must not spend the
    // entire exact-fit refresh allowance on the unvisited suffix.
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[workspace]\nmembers=['a','z']\nresolver='2'\n",
        )
        .file(
            "a/Cargo.toml",
            "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "a/src/lib.rs",
            "pub fn bad() {}\n#[cfg(custom_cfg)] pub fn unknown() {}\n",
        )
        .file(
            "z/Cargo.toml",
            "[package]\nname='z'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "z/src/lib.rs",
            "mod dep; use crate::dep::Thing; pub fn healthy(_: Thing) {}\n",
        )
        .file("z/src/dep.rs", "pub struct Thing;\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let limits = CodeQueryExecutionLimits {
        max_scanned_files: 3,
        ..CodeQueryExecutionLimits::default()
    };
    let run = |query: &CodeQuery, mode| {
        execute_code_query_with_access_mode(workspace.analyzer(), query, limits, mode, true)
            .unwrap()
    };
    let healthy = query("healthy", "z/src/lib.rs", "imports_of");
    let scan = run(&healthy, StructuralAccessMode::ScanOnly);
    let auto = run(&healthy, StructuralAccessMode::Auto);
    assert_eq!(scan.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        auto.result.completion(),
        scan.result.completion(),
        "{:#?}",
        auto.result
    );
    assert_eq!(file_paths(&auto), file_paths(&scan));
    assert!(file_paths(&auto).contains("z/src/dep.rs"));
    let bad = run(
        &query("bad", "a/src/lib.rs", "imports_of"),
        StructuralAccessMode::ScanOnly,
    );
    assert!(
        matches!(bad.result.completion(), CodeQueryCompletion::Incomplete { ref codes }
        if codes.contains(&CodeQueryDiagnosticCode::SemanticAnalysisPartial)),
        "{:#?}",
        bad.result
    );
    assert!(
        bad.result.diagnostics.iter().any(|diagnostic| diagnostic
            .message()
            .contains("import route evidence unavailable")),
        "{:#?}",
        bad.result
    );
}

fn file_paths(result: &DetailedCodeQueryResult) -> BTreeSet<String> {
    result
        .result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::File { value } => value.path.clone(),
            other => panic!("expected file result, got {other:?}"),
        })
        .collect()
}

fn import_refresh_work(result: &DetailedCodeQueryResult) -> (u64, u64) {
    let profile = result.execution_profile().expect("import query profile");
    let adjacency_rows = u64::try_from(result.result.results.len()).expect("result count fits u64");
    (
        profile.work.import_files_resolved,
        profile
            .work
            .import_edges_resolved
            .saturating_sub(adjacency_rows),
    )
}

fn file_ref_path(reference: &CodeQueryResultRef) -> &str {
    match reference {
        CodeQueryResultRef::File { path } => path,
        other => panic!("expected file provenance, got {other:?}"),
    }
}

fn importer_query(name: &str, hops: usize) -> CodeQuery {
    let mut steps = vec![json!({"op": "file_of"})];
    steps.extend((0..hops).map(|_| json!({"op": "importers_of"})));
    CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": { "kind": "function", "name": name },
        "steps": steps,
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("Rust importer query")
}

fn importer_query_at(name: &str, path: &str) -> CodeQuery {
    CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "where": [path],
        "match": { "kind": "function", "name": name },
        "steps": [{ "op": "file_of" }, { "op": "importers_of" }],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("Rust importer query at path")
}

// Each recipe-rotation regression must own its entire process, including the
// restored-identity assertions. Other libtest tests must never see the override.
fn run_recipe_rotation_in_child(test_name: &str) -> bool {
    const CHILD: &str = "BIFROST_14255_RECIPE_CHILD";
    if std::env::var(CHILD).ok().as_deref() == Some(test_name) {
        return true;
    }
    let (_, module) = module_path!().split_once("::").expect("test module");
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", &format!("{module}::{test_name}"), "--nocapture"])
        .env(CHILD, test_name)
        .output()
        .expect("run isolated recipe-rotation test");
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
        "isolated recipe test failed: {status}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        status = output.status,
        stdout = String::from_utf8_lossy(&output.stdout),
        stderr = String::from_utf8_lossy(&output.stderr),
    );
    false
}

struct OldRustCrateRecipe;

impl OldRustCrateRecipe {
    fn install() -> Self {
        use brokk_bifrost_analysis::analyzer::store::rust_crates::{
            derivation_identity_before_last_token, set_derivation_identity,
        };
        set_derivation_identity(Some(derivation_identity_before_last_token()));
        Self
    }
}

impl Drop for OldRustCrateRecipe {
    fn drop(&mut self) {
        brokk_bifrost_analysis::analyzer::store::rust_crates::set_derivation_identity(None);
    }
}

fn indexed_import_query(
    workspace: &WorkspaceAnalyzer,
    query: &CodeQuery,
) -> DetailedCodeQueryResult {
    let result = execute_code_query_with_access_mode(
        workspace.analyzer(),
        query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("run indexed import query");
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:#?}",
        result.result
    );
    result
}

#[test]
#[hardwon(
    "#14255: persisted import adjacency survived a Rust derivation recipe change and was served before refresh"
)]
fn persisted_rust_import_adjacency_refreshes_after_derivation_rotation() {
    if !run_recipe_rotation_in_child(
        "persisted_rust_import_adjacency_refreshes_after_derivation_rotation",
    ) {
        return;
    }
    let project = reexport_workspace();
    let query = importer_query_at("exported_target", "source/src/inner.rs");
    // The recipe is the producer identity of every Rust summary since #11173
    // M6-0, so it must be in force while the store is built. A recipe change in
    // production is a new process that reconciles on open.
    let old_recipe = OldRustCrateRecipe::install();
    let workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("build persisted Rust workspace");
    let initial = indexed_import_query(&workspace, &query);
    assert!(import_refresh_work(&initial).0 > 0);
    assert!(file_paths(&initial).contains("facade/src/lib.rs"));

    let warm = indexed_import_query(&workspace, &query);
    assert_eq!(import_refresh_work(&warm).0, 0);
    let store = workspace.store().expect("import graph store");
    assert_eq!(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .take_import_graph_resolver_checks_for_test(),
        (2, 0)
    );
    drop(workspace);
    drop(old_recipe);

    let workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("build persisted Rust workspace");
    let store = workspace.store().expect("import graph store");
    let refreshed = indexed_import_query(&workspace, &query);
    assert!(
        import_refresh_work(&refreshed).0 > 0,
        "old graph was served without refresh"
    );
    assert_eq!(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .take_import_graph_resolver_checks_for_test(),
        (2, 1)
    );
    let fresh = indexed_import_query(
        &project.certified_workspace_analyzer(AnalyzerConfig::default()),
        &query,
    );
    assert_eq!(
        serde_json::to_value(refreshed.result).unwrap(),
        serde_json::to_value(fresh.result).unwrap()
    );
}

#[test]
#[hardwon(
    "#14255: a warm import graph could retain the included file as a re-exported declaration's origin after M5 corrected its member ordinal"
)]
fn persisted_rust_import_adjacency_refreshes_m5_reexport_origin() {
    if !run_recipe_rotation_in_child("persisted_rust_import_adjacency_refreshes_m5_reexport_origin")
    {
        return;
    }
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "pub struct Own;\nmod missing;\ninclude!(\"inc.rs\");\nmod child;\npub mod facade;\nmod client;\n",
        )
        .file("src/inc.rs", "pub struct Included;\npub fn included_fn() {}\n")
        .file("src/missing.rs", "")
        .file("src/child.rs", "pub struct Child;\n")
        .file("src/facade.rs", "pub use crate::Own;\n")
        .file("src/client.rs", "use crate::facade::Own;\npub fn run(_: Own) {}\n")
        .build();
    // Installed before the build: the recipe is also the summary producer
    // identity, so the old-recipe summaries must be built and seeded under it.
    let old_recipe = OldRustCrateRecipe::install();
    let workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("build persisted Rust workspace");
    crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace);
    let store = workspace.store().expect("import graph store");
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "where": ["src/client.rs"],
        "match": {"kind": "function", "name": "run"},
        "steps": [{"op": "file_of"}, {"op": "imports_of"}],
        "result_detail": "full"
    }))
    .expect("consumer imports query");

    // Reproduce the old writer's result for the fragment-local collision in
    // #11173. The two recipe versions share source bytes and declaration sites.
    use brokk_bifrost_analysis::analyzer::store::surface_relations::{RUST_RELATIONS, list_digest};
    let rust_list = list_digest(RUST_RELATIONS);
    let collided: bool =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .conn
            .execute_fixture(move |connection| {
                connection
                    .query_row(
                        "SELECT EXISTS (
                SELECT 1 FROM rust_resolution_unit_summary_exports_surface AS export
                JOIN resolution_unit_summary_members AS declaring
                  ON declaring.summary_id = export.summary_id
                 AND declaring.member_ordinal = export.declaration_member_ordinal
                JOIN resolution_unit_summary_members AS included
                  ON included.summary_id = export.summary_id AND included.rel_path = 'src/inc.rs'
                JOIN surface_sets AS declaring_set
                  ON declaring_set.blob_id = declaring.blob_id AND declaring_set.list_digest = ?1
                JOIN surface_ids AS declaring_site
                  ON declaring_site.set_id = declaring_set.set_id AND declaring_site.id_space = 0
                 AND declaring_site.surface_ordinal = export.declaration_site_surface_ordinal
                JOIN resolution_semantic_sites AS own_site
                  ON own_site.blob_id = declaring.blob_id
                 AND own_site.source_site = declaring_site.dense_id
                 AND own_site.semantic_role = 'definition'
                JOIN resolution_semantic_sites AS inc_site
                  ON inc_site.blob_id = included.blob_id
                 AND inc_site.source_site = own_site.source_site
                 AND inc_site.semantic_role = 'definition'
                JOIN resolution_semantic_catalog AS own
                  ON own.blob_id = own_site.blob_id AND own.local_key = own_site.semantic_key
                JOIN resolution_semantic_catalog AS inc
                  ON inc.blob_id = inc_site.blob_id AND inc.local_key = inc_site.semantic_key
                 AND inc.identity_digest = own.identity_digest
                WHERE export.module_path = 'crate' AND export.namespace = 'type'
                  AND export.origin = 'declaration' AND export.name = 'Own'
                  AND declaring.rel_path = 'src/lib.rs'
                  AND included.member_ordinal < declaring.member_ordinal
            )",
                        [rust_list],
                        |row| row.get(0),
                    )
                    .expect("check fragment-local collision")
            });
    assert!(
        collided,
        "old writer must prefer the included file at the colliding site"
    );

    let replace_origin = |from: &'static str, to: &'static str| {
        let changed =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .conn
                .execute_fixture(move |connection| {
                    connection
                        .execute(
                            "UPDATE rust_resolution_unit_summary_exports_surface AS export
                 SET (declaration_member_ordinal, declaration_site_surface_ordinal) = (
                     SELECT replacement.member_ordinal, replacement_site.surface_ordinal
                     FROM resolution_unit_summary_members AS declaring
                     JOIN surface_sets AS declaring_set
                       ON declaring_set.blob_id = declaring.blob_id AND declaring_set.list_digest = ?3
                     JOIN surface_ids AS declaring_site
                       ON declaring_site.set_id = declaring_set.set_id AND declaring_site.id_space = 0
                      AND declaring_site.surface_ordinal = export.declaration_site_surface_ordinal
                     JOIN resolution_unit_summary_members AS replacement
                       ON replacement.summary_id = export.summary_id AND replacement.rel_path = ?2
                     JOIN surface_sets AS replacement_set
                       ON replacement_set.blob_id = replacement.blob_id AND replacement_set.list_digest = ?3
                     JOIN surface_ids AS replacement_site
                       ON replacement_site.set_id = replacement_set.set_id AND replacement_site.id_space = 0
                      AND replacement_site.dense_id = declaring_site.dense_id
                     WHERE declaring.summary_id = export.summary_id
                       AND declaring.member_ordinal = export.declaration_member_ordinal
                 )
                 WHERE export.module_path = 'crate'
                   AND export.origin = 'declaration' AND export.name = 'Own'
                   AND export.declaration_member_ordinal = (
                     SELECT member_ordinal FROM resolution_unit_summary_members
                     WHERE summary_id = export.summary_id AND rel_path = ?1
                   )",
                            (from, to, rust_list),
                        )
                        .expect("install declaration member and site ordinals")
                });
        assert!(changed > 0, "expected Own's declaration in {from}");
    };
    replace_origin("src/lib.rs", "src/inc.rs");
    let initial = indexed_import_query(&workspace, &query);
    assert!(import_refresh_work(&initial).0 > 0);
    assert_eq!(
        file_paths(&initial),
        BTreeSet::from(["src/facade.rs".to_owned(), "src/inc.rs".to_owned()])
    );

    assert_eq!(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .take_import_graph_resolver_checks_for_test(),
        (1, 0)
    );
    drop(workspace);
    drop(old_recipe);

    // A new process reconciles the old-recipe summaries on open.
    let workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("reopen persisted Rust workspace under the current recipe");
    let store = workspace.store().expect("import graph store");
    let refreshed = indexed_import_query(&workspace, &query);
    assert_eq!(
        file_paths(&refreshed),
        BTreeSet::from(["src/facade.rs".to_owned(), "src/lib.rs".to_owned()])
    );
    assert_eq!(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .take_import_graph_resolver_checks_for_test(),
        (2, 1)
    );
    let fresh = indexed_import_query(
        &project.certified_workspace_analyzer(AnalyzerConfig::default()),
        &query,
    );
    assert_eq!(
        serde_json::to_value(refreshed.result).unwrap(),
        serde_json::to_value(fresh.result).unwrap()
    );
}

#[test]
#[hardwon(
    "#14219: an incremental import graph publish checked only previous content_identity, stamping a concurrent resolver swap's untouched edges with the new resolver"
)]
fn incremental_rust_import_refresh_rejects_concurrent_resolver_swap() {
    if !run_recipe_rotation_in_child(
        "incremental_rust_import_refresh_rejects_concurrent_resolver_swap",
    ) {
        return;
    }
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "pub struct Own;\nmod missing;\ninclude!(\"inc.rs\");\nmod child;\npub mod facade;\nmod client;\npub mod unrelated;\n",
        )
        .file(
            "src/inc.rs",
            "pub struct Included;\npub fn included_fn() {}\n",
        )
        .file("src/missing.rs", "")
        .file("src/child.rs", "pub struct Child;\n")
        .file("src/facade.rs", "pub use crate::Own;\n")
        .file(
            "src/client.rs",
            "use crate::facade::Own;\npub fn run(_: Own) {}\n",
        )
        .file("src/unrelated.rs", "pub fn before() {}\n")
        .build();
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "where": ["src/client.rs"],
        "match": {"kind": "function", "name": "run"},
        "steps": [{"op": "file_of"}, {"op": "imports_of"}],
        "result_detail": "full"
    }))
    .expect("consumer imports query");

    let workspace_x = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("build persisted Rust workspace at content X");
    crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace_x);
    let initial_x = indexed_import_query(&workspace_x, &query);
    assert_eq!(
        file_paths(&initial_x),
        BTreeSet::from(["src/facade.rs".to_owned(), "src/lib.rs".to_owned()])
    );
    assert_eq!(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace_x.store().expect("workspace X store").as_ref()
        )
        .take_import_graph_resolver_checks_for_test(),
        (1, 0)
    );

    project
        .file("src/unrelated.rs")
        .write("pub fn after() {}\n")
        .expect("edit unrelated source for content Y");
    let workspace_y = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("build persisted Rust workspace at content Y");
    crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace_y);
    let store_y = workspace_y.store().expect("workspace Y store").clone();

    // Install the pre-M5 colliding declaration_member_ordinal and the older
    // unified derivation identity only on content X's superseded summary row,
    // leaving content Y's summary untouched.
    let old_derivation =
        brokk_bifrost_analysis::analyzer::store::rust_crates::derivation_identity_before_last_token(
        );
    let changed =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_y.as_ref())
            .conn
            .execute_fixture(move |connection| {
                let changed = connection
                    .execute(
                        "UPDATE rust_resolution_unit_summary_exports_surface AS export
                 SET declaration_member_ordinal = (
                     SELECT member_ordinal FROM resolution_unit_summary_members
                     WHERE summary_id = export.summary_id AND rel_path = 'src/inc.rs'
                 )
                 WHERE export.module_path = 'crate'
                   AND export.origin = 'declaration' AND export.name = 'Own'
                   AND export.summary_id IN (
                       SELECT summary_id FROM resolution_unit_summary_versions
                       WHERE valid_until IS NOT NULL
                   )",
                        [],
                    )
                    .expect("install pre-M5 declaration_member_ordinal on superseded X summary");
                let walk_rows: Vec<[i64; 4]> = connection
                    .prepare(
                        "SELECT summary_id, forced, walk_unbounded, depth_capped
                 FROM rust_resolution_unit_summary_walk_state
                 WHERE summary_id IN (
                     SELECT summary_id FROM resolution_unit_summary_versions
                     WHERE valid_until IS NOT NULL
                 )",
                    )
                    .unwrap()
                    .query_map([], |row| {
                        Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                connection
                    .execute(
                        "UPDATE resolution_unit_summaries
                 SET derivation_identity = ?1
                 WHERE summary_id IN (
                     SELECT summary_id FROM resolution_unit_summary_versions
                     WHERE valid_until IS NOT NULL
                 )",
                        [old_derivation.as_slice()],
                    )
                    .expect("stamp superseded X summary with old recipe");
                // The simulated old producer also published X's roster receipts.
                let receipts = connection.execute(
                    "INSERT INTO rust_unit_manifest_binding_receipts
                     SELECT workspace_id, lang, generation, revision, roster, ?1, discovery_complete
                     FROM rust_unit_manifest_binding_receipts
                     WHERE revision = (SELECT MIN(valid_from) FROM resolution_unit_summary_versions WHERE lang = 'rust')
                       AND discovery_complete = 1",
                    [old_derivation.as_slice()],
                ).expect("install historical old-recipe roster receipts");
                assert_eq!(receipts, 2, "the simulated X roster must be certified");
                let routes = connection.execute(
                    "INSERT INTO rust_package_route_publications
                     SELECT workspace_id,lang,generation,revision,?1,complete
                     FROM rust_package_route_publications
                     WHERE revision=(SELECT MIN(valid_from) FROM resolution_unit_summary_versions WHERE lang='rust')",
                    [old_derivation.as_slice()],
                ).expect("install the historical old-recipe route publication");
                assert_eq!(routes, 1);
                for row in walk_rows {
                    connection
                        .execute(
                            "INSERT INTO rust_resolution_unit_summary_walk_state
                     VALUES (?1, ?2, ?3, ?4)",
                            row,
                        )
                        .expect("restore superseded X summary walk state");
                }
                changed
            });
    assert!(
        changed > 0,
        "expected superseded X summary export rows for Own"
    );

    let query_for_hook = query.clone();
    let store_for_hook = store_y.clone();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_y.as_ref()).set_before_import_graph_publish_hook_for_test(move || {
        let _old_recipe = OldRustCrateRecipe::install();
        // #14928 requires an exact reconciliation marker for the selected Rust
        // revision and recipe when projecting `function` declarations. Save Y's
        // marker while simulating X's concurrent read under the older recipe,
        // then restore Y's marker before Y resumes.
        type ReconciliationMarker = (String, i64, i64, Vec<u8>);
        type DiscoveryMarker = (String, i64, Vec<u8>, i64);
        let (saved, discoveries): (Vec<ReconciliationMarker>, Vec<DiscoveryMarker>) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_for_hook.as_ref()).conn.execute_fixture(move |conn| {
                let rows = conn
                    .prepare(
                        "SELECT workspace_id, generation, revision, derivation_identity
                     FROM rust_crate_reconciliations",
                    )
                    .unwrap()
                    .query_map([], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let x_rev: i64 = conn
                    .query_row(
                        "SELECT MIN(valid_from) FROM resolution_unit_summary_versions WHERE lang = 'rust'",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                conn.execute(
                    "UPDATE rust_crate_reconciliations SET revision = ?1, derivation_identity = ?2",
                    (x_rev, old_derivation.as_slice()),
                )
                .unwrap();
                let discoveries = conn.prepare("SELECT workspace_id,generation,input_digest,publication_revision FROM rust_feature_discoveries")
                    .unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
                    .unwrap().collect::<Result<Vec<_>, _>>().unwrap();
                conn.execute("UPDATE rust_feature_discoveries SET publication_revision=?1", [x_rev]).unwrap();
                (rows, discoveries)
            });
        struct RestoreMarker {
            store: std::sync::Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
            saved: Vec<(String, i64, i64, Vec<u8>)>,
            discoveries: Vec<(String, i64, Vec<u8>, i64)>,
        }
        impl Drop for RestoreMarker {
            fn drop(&mut self) {
                let saved = self.saved.clone();
                let discoveries = self.discoveries.clone();
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(self.store.as_ref()).conn.execute_fixture(move |conn| {
                    for (workspace_id, generation, revision, derivation_identity) in saved {
                        conn.execute(
                            "UPDATE rust_crate_reconciliations
                             SET revision = ?3, derivation_identity = ?4
                             WHERE workspace_id = ?1 AND generation = ?2",
                            (workspace_id, generation, revision, derivation_identity),
                        )
                        .unwrap();
                    }
                    for (workspace_id, generation, digest, revision) in discoveries {
                        conn.execute("UPDATE rust_feature_discoveries SET publication_revision=?4 WHERE workspace_id=?1 AND generation=?2 AND input_digest=?3", (workspace_id, generation, digest, revision)).unwrap();
                    }
                });
            }
        }
        let _restore = RestoreMarker {
            store: store_for_hook.clone(),
            saved,
            discoveries,
        };
        let swapped_x = indexed_import_query(&workspace_x, &query_for_hook);
        assert_eq!(
            file_paths(&swapped_x),
            BTreeSet::from(["src/facade.rs".to_owned(), "src/inc.rs".to_owned()]),
            "older resolver replaces content X's graph with its own origin edge"
        );
        assert_eq!(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(workspace_x
                .store()
                .expect("workspace X store").as_ref())
                .take_import_graph_resolver_checks_for_test(),
            (2, 1),
            "older resolver misses on (X, new_resolver) before replacing it with (X, old_resolver)"
        );
    });

    let refreshed_y = indexed_import_query(&workspace_y, &query);
    assert_eq!(
        file_paths(&refreshed_y),
        BTreeSet::from(["src/facade.rs".to_owned(), "src/lib.rs".to_owned()]),
        "untouched importer must not keep the swapped resolver's edge under the new resolver"
    );

    let warm_y = indexed_import_query(&workspace_y, &query);
    assert_eq!(
        import_refresh_work(&warm_y).0,
        0,
        "repaired durable graph must serve subsequent warm queries without refresh work"
    );
    assert_eq!(
        file_paths(&warm_y),
        BTreeSet::from(["src/facade.rs".to_owned(), "src/lib.rs".to_owned()])
    );

    let fresh_y = indexed_import_query(
        &project.certified_workspace_analyzer(AnalyzerConfig::default()),
        &query,
    );
    assert_eq!(
        serde_json::to_value(refreshed_y.result).unwrap(),
        serde_json::to_value(fresh_y.result).unwrap()
    );
}

#[test]
#[hardwon("a0211e4871b7: body-only Rust edits reuse persisted import edges without refresh work")]
fn persistent_rust_import_graph_reuses_edges_and_invalidates_reexport_routes() {
    let project = reexport_workspace();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let original_query = importer_query_at("exported_target", "source/src/inner.rs");
    let limits = CodeQueryExecutionLimits::default();
    let first = execute_code_query_with_access_mode(
        workspace.analyzer(),
        &original_query,
        limits,
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("build the persisted import graph");
    assert_eq!(first.result.completion(), CodeQueryCompletion::Complete);
    let original_importers = file_paths(&first);
    assert!(original_importers.contains("facade/src/lib.rs"));

    let warm = execute_code_query_with_access_mode(
        workspace.analyzer(),
        &original_query,
        limits,
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("read warm import adjacency");
    assert_eq!(
        serde_json::to_value(&warm.result).expect("warm result"),
        serde_json::to_value(&first.result).expect("first result")
    );
    let warm_profile = warm.execution_profile().expect("warm profile");
    assert_eq!(warm_profile.work.import_files_resolved, 0);
    assert_eq!(
        warm_profile.work.import_edges_resolved,
        u64::try_from(file_paths(&warm).len()).expect("result count fits u64")
    );

    let reexport = project.file("facade/src/lib.rs");
    reexport
        .write("pub use source::other::alternate_target as exported_target;\n")
        .expect("edit facade route");
    let updated = workspace.update(&BTreeSet::from([reexport]));
    let moved_route = execute_code_query_with_access_mode(
        updated.analyzer(),
        &importer_query_at("alternate_target", "source/src/other.rs"),
        limits,
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("rebuild graph after the non-local re-export edit");
    assert_eq!(
        moved_route.result.completion(),
        CodeQueryCompletion::Complete
    );
    let moved_importers = file_paths(&moved_route);
    for importer in [
        "facade/src/lib.rs",
        "chain/src/lib.rs",
        "chain_client/src/lib.rs",
        "single_client/src/lib.rs",
    ] {
        assert!(
            moved_importers.contains(importer),
            "updated route did not include {importer}: {moved_importers:#?}"
        );
    }
    let (reexport_files_resolved, reexport_edges_resolved) = import_refresh_work(&moved_route);
    assert_eq!(
        reexport_files_resolved, 4,
        "only route dependents are refreshed"
    );
    assert_eq!(
        reexport_edges_resolved, 7,
        "only refreshed file edges are resolved"
    );
    let fresh_moved_route = execute_code_query_detailed_eager_index(
        updated.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &importer_query_at("alternate_target", "source/src/other.rs"),
        limits,
        None,
    );
    assert_eq!(
        serde_json::to_value(&moved_route.result).expect("incremental route result"),
        serde_json::to_value(&fresh_moved_route.result).expect("fresh route result")
    );

    let leaf = project.file("chain_helper_client/src/lib.rs");
    leaf.write("use chain::helper;\npub fn run() { helper(); helper(); }\n")
        .expect("edit leaf importer");
    let leaf_updated = updated.update(&BTreeSet::from([leaf]));
    let leaf_query = importer_query_at("helper", "chain/src/lib.rs");
    let leaf_result = execute_code_query_with_access_mode(
        leaf_updated.analyzer(),
        &leaf_query,
        limits,
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("refresh graph after a leaf edit");
    assert_eq!(
        leaf_result.result.completion(),
        CodeQueryCompletion::Complete
    );
    assert!(file_paths(&leaf_result).contains("chain_helper_client/src/lib.rs"));
    // #4431 advances graph identity when the structured Rust import
    // inputs are unchanged, retaining the persisted leaf edge.
    let (leaf_files_resolved, leaf_edges_resolved) = import_refresh_work(&leaf_result);
    assert_eq!(
        leaf_files_resolved, 0,
        "body-only edit does not refresh the unchanged leaf importer"
    );
    assert_eq!(
        leaf_edges_resolved, 0,
        "body-only edit reuses the unchanged leaf import edge"
    );
    let fresh_leaf_result = execute_code_query_detailed_eager_index(
        leaf_updated.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &leaf_query,
        limits,
        None,
    );
    assert_eq!(
        serde_json::to_value(&leaf_result.result).expect("incremental leaf result"),
        serde_json::to_value(&fresh_leaf_result.result).expect("fresh leaf result")
    );
}

#[test]
#[hardwon("#4955: reused Rust consumer summaries lost moved re-export origins")]
fn auto_import_queries_reuse_persisted_sql_graph_across_workspace_builds() {
    let project = reexport_workspace();
    let query = importer_query_at("exported_target", "source/src/inner.rs");
    let limits = CodeQueryExecutionLimits::default();
    let first_workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("open first persisted workspace");
    let first = execute_code_query_with_access_mode(
        first_workspace.analyzer(),
        &query,
        limits,
        StructuralAccessMode::Auto,
        true,
    )
    .expect("build durable import graph for Auto query");
    assert_eq!(first.result.completion(), CodeQueryCompletion::Complete);
    assert!(
        first
            .execution_profile()
            .unwrap()
            .work
            .import_files_resolved
            > 0
    );
    assert!(file_paths(&first).contains("facade/src/lib.rs"));

    // MCP may rebuild its WorkspaceAnalyzer between requests. The durable
    // SQLite rows must still serve the next Auto query without graph work.
    let reopened_workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("reopen persisted workspace for the next request");
    let warm = execute_code_query_with_access_mode(
        reopened_workspace.analyzer(),
        &query,
        limits,
        StructuralAccessMode::Auto,
        true,
    )
    .expect("read warm SQL adjacency in Auto mode");
    assert_eq!(
        serde_json::to_value(&warm.result).expect("warm result"),
        serde_json::to_value(&first.result).expect("first result")
    );
    assert_eq!(
        warm.execution_profile().unwrap().work.import_files_resolved,
        0
    );
    assert_eq!(
        warm.execution_profile().unwrap().work.import_edges_resolved,
        u64::try_from(file_paths(&warm).len()).expect("returned rows fit u64")
    );

    let reexport = project.file("facade/src/lib.rs");
    reexport
        .write("pub use source::other::alternate_target as exported_target;\n")
        .expect("edit re-export source");
    let edited_workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("refresh persisted workspace after edit");
    let edited_query = importer_query_at("alternate_target", "source/src/other.rs");
    let edited = execute_code_query_with_access_mode(
        edited_workspace.analyzer(),
        &edited_query,
        limits,
        StructuralAccessMode::Auto,
        true,
    )
    .expect("incrementally update durable graph in Auto mode");
    assert_eq!(edited.result.completion(), CodeQueryCompletion::Complete);
    let (files_resolved, edges_resolved) = import_refresh_work(&edited);
    assert_eq!(files_resolved, 4);
    assert_eq!(edges_resolved, 7);
    assert!(file_paths(&edited).contains("chain_client/src/lib.rs"));
}

#[test]
#[hardwon(
    "#4955+#5661+#5898: missing modules and scoped glob ambiguity forced whole-workspace refreshes"
)]
fn rust_candidate_dependencies_cover_add_edit_reexport_and_glob_changes() {
    let project = candidate_dependency_workspace();
    let mut workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let baseline = execute_code_query_with_access_mode(
        workspace.analyzer(),
        &importer_query_at("existing", "source/src/api.rs"),
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("build the baseline persisted import graph");
    assert_eq!(baseline.result.completion(), CodeQueryCompletion::Complete);

    let pending_module = project.file("source/src/file_pending.rs");
    pending_module
        .write("pub fn file_added() {}\n")
        .expect("add the previously missing module file");
    let file_add_query = importer_query_at("file_added", "source/src/file_pending.rs");
    let (updated, file_added) =
        assert_incremental_matches_fresh(&project, &workspace, [pending_module], &file_add_query);
    assert!(file_paths(&file_added).contains("client/src/lib.rs"));
    assert_eq!(
        file_added
            .execution_profile()
            .expect("file add profile")
            .work
            .import_files_resolved,
        2,
        "the added module and its missing-module dependent are recomputed"
    );
    workspace = updated;

    let source_root = project.file("source/src/lib.rs");
    source_root
        .write("pub mod api;\npub mod parent;\npub mod glob_one;\npub mod glob_two;\npub mod file_pending;\npub mod new_module;\n")
        .expect("add the module declaration that resolves the earlier import");
    let add_query = importer_query_at("added", "source/src/new_module.rs");
    let (updated, added) =
        assert_incremental_matches_fresh(&project, &workspace, [source_root], &add_query);
    assert!(file_paths(&added).contains("client/src/lib.rs"));
    assert_eq!(
        added
            .execution_profile()
            .expect("module declaration profile")
            .work
            .import_files_resolved,
        2,
        "the changed module declaration and the importer that looked up its name are recomputed"
    );
    workspace = updated;

    let api = project.file("source/src/api.rs");
    api.write("pub fn existing() {}\npub fn late_item() {}\n")
        .expect("add the previously missing item");
    let item_query = importer_query_at("late_item", "source/src/api.rs");
    let (updated, item) =
        assert_incremental_matches_fresh(&project, &workspace, [api], &item_query);
    assert!(file_paths(&item).contains("client/src/lib.rs"));
    assert_eq!(
        item.execution_profile()
            .expect("item profile")
            .work
            .import_files_resolved,
        2,
        "only the changed item file and the importer that looked up its name are recomputed"
    );
    workspace = updated;

    let parent = project.file("source/src/parent.rs");
    parent
        .write("pub fn parent_marker() {}\npub mod inline_child { pub fn inline_item() {} }\n")
        .expect("add an inline module that resolves an earlier import");
    let module_query = importer_query_at("inline_item", "source/src/parent.rs");
    let (updated, inline_module) =
        assert_incremental_matches_fresh(&project, &workspace, [parent], &module_query);
    assert!(file_paths(&inline_module).contains("client/src/lib.rs"));
    assert_eq!(
        inline_module
            .execution_profile()
            .expect("inline module profile")
            .work
            .import_files_resolved,
        2,
        "only the changed module file and its importer are recomputed"
    );
    workspace = updated;

    let facade = project.file("facade/src/lib.rs");
    facade
        .write("pub use source::api::existing;\npub use source::api::late_item as late_export;\n")
        .expect("add a re-export for the formerly unresolved import");
    let reexport_query = importer_query_at("late_item", "source/src/api.rs");
    let (updated, reexport) =
        assert_incremental_matches_fresh(&project, &workspace, [facade], &reexport_query);
    assert!(file_paths(&reexport).contains("facade/src/lib.rs"));
    assert!(file_paths(&reexport).contains("client/src/lib.rs"));
    assert_eq!(
        reexport
            .execution_profile()
            .expect("re-export profile")
            .work
            .import_files_resolved,
        2,
        "only the re-exporting file and its dependent importer are recomputed"
    );
    workspace = updated;

    let glob_source = project.file("source/src/glob_two.rs");
    glob_source
        .write("pub fn other() {}\npub fn shadowed() {}\n")
        .expect("introduce a name that shadows the other glob source");
    let glob_query = importer_query_at("shadowed", "source/src/glob_two.rs");
    let (_, glob_change) =
        assert_incremental_matches_fresh(&project, &workspace, [glob_source], &glob_query);
    assert!(file_paths(&glob_change).contains("client/src/lib.rs"));
    assert_eq!(
        glob_change
            .execution_profile()
            .expect("glob profile")
            .work
            .import_files_resolved,
        2,
        "only the changed glob source and its importer are recomputed"
    );
}

#[test]
#[hardwon("#3829+#4955: follow Rust module and named re-exports back to the defining file")]
fn rust_importers_follow_named_chained_glob_and_module_reexports_across_crates() {
    let project = reexport_workspace();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    let target = execute_code_query_detailed_eager_index(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &importer_query("exported_target", 1),
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(target.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        file_paths(&target),
        BTreeSet::from([
            "chain/src/lib.rs".to_string(),
            "chain_client/src/lib.rs".to_string(),
            "facade/src/lib.rs".to_string(),
            "glob_client/src/lib.rs".to_string(),
            "glob_facade/src/lib.rs".to_string(),
            "module_client/src/lib.rs".to_string(),
            "module_facade/src/lib.rs".to_string(),
            "single_client/src/lib.rs".to_string(),
        ])
    );

    let module = execute_code_query_detailed_eager_index(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &importer_query("root_marker", 1),
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(module.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        file_paths(&module),
        BTreeSet::from(["module_facade/src/lib.rs".to_string()])
    );

    let chained = execute_code_query_detailed_eager_index(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &importer_query("exported_target", 2),
        CodeQueryExecutionLimits::default(),
        None,
    );
    let helper = chained
        .result
        .results
        .iter()
        .find(|item| matches!(&item.value, CodeQueryResultValue::File { value } if value.path == "chain_helper_client/src/lib.rs"))
        .expect("the file importing the chain's helper is reachable in two file hops");
    let trace = helper
        .provenance
        .iter()
        .find(|trace| {
            trace.steps.len() == 3
                && file_ref_path(&trace.steps[1].result) == "chain/src/lib.rs"
                && file_ref_path(&trace.steps[2].result) == "chain_helper_client/src/lib.rs"
        })
        .expect("both importers-of links remain in result provenance");
    assert_eq!(trace.steps[0].op, "file_of");
    assert_eq!(trace.steps[1].op, "importers_of");
    assert_eq!(trace.steps[2].op, "importers_of");
    assert_eq!(file_ref_path(&trace.steps[0].result), "source/src/inner.rs");

    let source_root = project.file("source/src/lib.rs");
    source_root
        .write("pub fn root_marker() {}\npub mod other;\npub mod inner;\n")
        .expect("reorder source declarations without changing its exported names");
    let updated = workspace.update(&BTreeSet::from([source_root]));
    let module_after_reorder = execute_code_query_detailed_eager_index(
        updated.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &importer_query("root_marker", 1),
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        file_paths(&module_after_reorder),
        BTreeSet::from(["module_facade/src/lib.rs".to_string()])
    );
}

#[test]
fn rust_import_graph_includes_block_local_importers() {
    let project = local_import_workspace();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = importer_query("target", 2);

    let persisted = execute_code_query_with_access_mode(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("persist the Rust import graph");
    let fresh = execute_code_query_detailed_eager_index(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );

    assert_eq!(persisted.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(fresh.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(file_paths(&persisted), file_paths(&fresh));
    assert!(file_paths(&persisted).contains("client/src/lib.rs"));
}

mod import_graph_properties {
    use super::*;

    /// Every one- and two-edit sequence over the strategy's three edit choices.
    ///
    /// The old proptest drew `vec(0u8..3, 1..=2)`; its entire input space is
    /// these twelve sequences, so random draws repeated them.
    fn edit_sequences() -> Vec<Vec<u8>> {
        let mut sequences = Vec::new();
        for first in 0..3u8 {
            sequences.push(vec![first]);
            for second in 0..3u8 {
                sequences.push(vec![first, second]);
            }
        }
        sequences
    }

    // #18818: this was a proptest at PROPTEST_CASES=96. The strategy's whole
    // input space is the twelve sequences above, so the nightly run drew the
    // same states about eight times, and every state rebuilds a fresh
    // analyzer. Enumerating the twelve sequences checks every distinct state
    // once while preserving the incremental-vs-fresh comparison at each edit.
    // The analyzer builds make it too costly for per-push runs; the RQL
    // property-stress step runs it with --run-ignored all.
    #[test]
    #[ignore = "#18818: nightly-only exhaustive import-graph edit sequences"]
    fn incremental_import_graph_matches_fresh_after_edit_sequences() {
        for edits in edit_sequences() {
            check_import_graph_matches_fresh_after_edits(&edits);
        }
    }

    fn check_import_graph_matches_fresh_after_edits(edits: &[u8]) {
        eprintln!("checking import-graph edit sequence {edits:?}");
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"source\", \"client\"]\nresolver = \"2\"\n",
            )
            .file(
                "source/Cargo.toml",
                "[package]\nname = \"source\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "source/src/lib.rs",
                "pub mod first;\npub mod second;\npub mod dynamic;\n",
            )
            .file("source/src/first.rs", "pub fn stable() {}\n")
            .file("source/src/second.rs", "pub fn stable() {}\n")
            .file("source/src/dynamic.rs", "")
            .file(
                "client/Cargo.toml",
                "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsource = { path = \"../source\" }\n",
            )
            .file(
                "client/src/lib.rs",
                "use source::first::stable;\nuse source::dynamic::arriving;\npub fn call() { stable(); arriving(); }\n",
            )
            .build();
        let mut workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let baseline = execute_code_query_with_access_mode(
            workspace.analyzer(),
            &importer_query_at("stable", "source/src/first.rs"),
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::IndexedRequired,
            true,
        )
        .expect("build the baseline persisted graph");
        assert_eq!(
            baseline.result.completion(),
            CodeQueryCompletion::Complete,
            "baseline must complete for edits {edits:?}",
        );
        let mut target = "source/src/first.rs";
        for &edit in edits {
            let changed = match edit {
                0 => {
                    let file = project.file("client/src/lib.rs");
                    file.write("use source::second::stable;\nuse source::dynamic::arriving;\npub fn call() { stable(); arriving(); }\n")
                        .expect("change the selected crate route");
                    target = "source/src/second.rs";
                    file
                }
                1 => {
                    let file = project.file("source/src/dynamic.rs");
                    file.write("pub fn arriving() {}\n")
                        .expect("add the previously unresolved item");
                    target = "source/src/dynamic.rs";
                    file
                }
                _ => {
                    let file = project.file("source/src/second.rs");
                    file.write("pub fn stable() {}\npub fn extra_second() {}\n")
                        .expect("edit the second target");
                    file
                }
            };
            let query = importer_query_at("stable", target);
            let (updated, result) =
                assert_incremental_matches_fresh(&project, &workspace, [changed], &query);
            assert_eq!(
                result.result.completion(),
                CodeQueryCompletion::Complete,
                "incremental step {edit} must complete for edits {edits:?}",
            );
            workspace = updated;
        }
    }
}

/// Stored (content, resolver) identity of the durable import graph of `store`.
fn stored_import_graph_identity(
    store: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore,
) -> Option<([u8; 32], [u8; 32])> {
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store)
        .conn
        .execute_fixture(|connection| {
            connection
                .query_row(
                    "SELECT content_identity, resolver_identity FROM workspace_import_graphs",
                    [],
                    |row| Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, [u8; 32]>(1)?)),
                )
                // No row: no graph has been published.
                .ok()
        })
}

#[test]
#[hardwon(
    "#3737: file graph and import queries must prepare deferred Rust before reusing evidence"
)]
fn rust_lazy_file_graph_then_import_queries() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='query_retry'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "mod dep; use crate::dep::Thing; pub fn seed(_: Thing) {}\n",
        )
        .file("src/dep.rs", "pub struct Thing; pub fn target() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    assert!(!workspace.analyzer().rust_declaration_placement_ready());
    let token = brokk_bifrost_core::cancellation::CancellationToken::new();
    let first = brokk_bifrost_tools::file_graph::file_graph_with_cancellation(
        workspace.analyzer(),
        Default::default(),
        &token,
    )
    .unwrap();
    assert!(first.complete, "{first:?}");
    assert!(workspace.analyzer().rust_declaration_placement_ready());
    let forward = CodeQuery::from_json(&json!({"languages":["rust"], "where":["src/lib.rs"],
        "match":{"kind":"function", "name":"seed"},
        "steps":[{"op":"file_of"},{"op":"imports_of"}], "result_detail":"full"}))
    .unwrap();
    let imports = indexed_import_query(&workspace, &forward);
    assert!(file_paths(&imports).contains("src/dep.rs"));
    let reverse = indexed_import_query(&workspace, &importer_query_at("target", "src/dep.rs"));
    assert!(file_paths(&reverse).contains("src/lib.rs"));
    let second = brokk_bifrost_tools::file_graph::file_graph_with_cancellation(
        workspace.analyzer(),
        Default::default(),
        &token,
    )
    .unwrap();
    assert_eq!(first, second);
}

#[test]
#[hardwon("#20700: incremental refresh must not publish a dirty uncertified importer")]
fn rust_imports_incremental_refresh_rejects_uncertified_importer() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname='guard_fixture'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='src/client.rs'\n")
        .file("src/client.rs", "mod dep; use crate::dep::Thing; pub fn seed(_: Thing) {}\n")
        .file("src/dep.rs", "pub struct Thing;\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace);
    let old_identity = workspace.analyzer().workspace_content_identity().unwrap();
    let initial = workspace
        .analyzer()
        .refresh_persisted_import_graph(old_identity, None, usize::MAX, usize::MAX)
        .unwrap();
    assert!(
        initial.durable,
        "fixture must start with a published graph: {initial:?}"
    );
    let store = workspace.store().unwrap();
    let changed = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .conn.execute_fixture(|connection| connection.execute(
            "UPDATE rust_resolution_unit_summary_binding_completeness SET complete=0, gap_kind='fixture_incomplete', gap_subject='client' WHERE (summary_id,member_ordinal) IN (SELECT summary_id,member_ordinal FROM resolution_unit_summary_members WHERE rel_path='src/client.rs') AND complete=1", []).unwrap());
    assert!(changed > 0, "client certificate must be changed");
    let dep = project.file("src/dep.rs");
    dep.write("pub struct Extra;\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([dep]));
    crate::structural::search::tests::prepare_rust_resolution_for_test(&updated);
    // Updating the dependency can derive a new summary generation for the
    // unchanged importer; make its selected certificate incomplete too.
    let changed = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(updated.store().unwrap().as_ref())
        .conn.execute_fixture(|connection| connection.execute(
            "UPDATE rust_resolution_unit_summary_binding_completeness SET complete=0, gap_kind='fixture_incomplete', gap_subject='client' WHERE (summary_id,member_ordinal) IN (SELECT summary_id,member_ordinal FROM resolution_unit_summary_members WHERE rel_path='src/client.rs') AND complete=1", []).unwrap());
    assert!(changed > 0, "updated client certificate must be changed");
    let identity = updated.analyzer().workspace_content_identity().unwrap();
    assert_ne!(identity, old_identity);
    let outcome = updated
        .analyzer()
        .refresh_persisted_import_graph(identity, None, usize::MAX, usize::MAX)
        .unwrap();
    assert!(
        outcome.error.is_none()
            && outcome.work.recomputed_files >= 2
            && outcome.work.recomputed_imports > 0,
        "must resolve dependency and dirty importer after surface preflight: {outcome:?}"
    );
    assert!(
        !outcome.durable,
        "uncertified importer must prevent publication: {outcome:?}"
    );
    assert!(
        updated
            .analyzer()
            .read_persisted_import_adjacency(
                identity,
                PersistedImportDirection::Forward,
                &[project.file("src/client.rs")],
                usize::MAX
            )
            .unwrap()
            .is_none()
    );
    let query = CodeQuery::from_json(&json!({ "languages":["rust"], "where":["src/client.rs"],
        "match":{"kind":"function", "name":"seed"},
        "steps":[{"op":"file_of"}, {"op":"imports_of"}], "result_detail":"full" }))
    .unwrap();
    let result = execute_code_query_with_access_mode(
        updated.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::Auto,
        true,
    )
    .unwrap();
    assert!(
        file_paths(&result).contains("src/dep.rs"),
        "proven direct edge must survive: {:?}",
        result.result
    );
    assert!(
        matches!(result.result.completion(), CodeQueryCompletion::Incomplete { ref codes }
        if codes.contains(&CodeQueryDiagnosticCode::SemanticAnalysisPartial)),
        "{:?}",
        result.result
    );
}

#[test]
#[hardwon(
    "#20700: exhausted real import refresh must return a proven seed or an explicit budget gap"
)]
fn rust_imports_real_one_edge_refresh_budget_fails_closed() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='one_edge'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "mod dep; use crate::dep::Thing; pub fn seed(_: Thing) {}\n",
        )
        .file("src/dep.rs", "pub struct Thing;\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    assert!(stored_import_graph_identity(workspace.store().unwrap().as_ref()).is_none());
    let identity = workspace.analyzer().workspace_content_identity().unwrap();
    let placement_capture =
        crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let outcome = workspace
        .analyzer()
        .refresh_persisted_import_graph(identity, None, usize::MAX, 0)
        .unwrap();
    drop(placement_capture);
    assert!(
        !outcome.durable,
        "zero edge budget cannot publish: {outcome:?}"
    );
    assert!(stored_import_graph_identity(workspace.store().unwrap().as_ref()).is_none());
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"], "where": ["src/lib.rs"],
        "match": {"kind":"function", "name":"seed"},
        "steps": [{"op":"file_of"}, {"op":"imports_of"}], "result_detail":"full"
    }))
    .unwrap();
    let result = execute_code_query_with_access_mode(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits {
            max_pipeline_rows: 1,
            ..Default::default()
        },
        StructuralAccessMode::Auto,
        true,
    )
    .unwrap();
    let paths = file_paths(&result);
    assert!(
        paths.is_empty() || paths == BTreeSet::from(["src/dep.rs".to_owned()]),
        "no false edges: {paths:?}"
    );
    assert!(
        paths.contains("src/dep.rs")
            || matches!(
                result.result.completion(),
                CodeQueryCompletion::Incomplete { ref codes } | CodeQueryCompletion::ProvenSubset { ref codes }
                    if codes.contains(&CodeQueryDiagnosticCode::ImportGraphBudgetExhausted)
                        || codes.contains(&CodeQueryDiagnosticCode::PipelineBudgetExhausted)
            ),
        "a missing seed edge requires an explicit budget gap: {:?}",
        result.result
    );
}

#[test]
#[hardwon(
    "#14219: a refresh whose stale files exceeded the file allowance resolved and charged them without publishing, leaving the fallback no allowance"
)]
fn refresh_over_its_file_allowance_spends_nothing_and_a_fitting_one_publishes() {
    let project = reexport_workspace();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = importer_query_at("exported_target", "source/src/inner.rs");
    indexed_import_query(&workspace, &query);
    let facade = project.file("facade/src/lib.rs");
    facade
        .write("pub use source::inner::exported_target;\npub fn extra() {}\n")
        .expect("body edit");
    let updated = workspace.update(&BTreeSet::from([facade]));
    crate::structural::search::tests::prepare_rust_resolution_for_test(&updated);
    let identity = updated
        .analyzer()
        .workspace_content_identity()
        .expect("persisted workspace has a content identity");
    // The edit leaves at least one stale file, which no file allowance of zero fits.
    let skipped = updated
        .analyzer()
        .refresh_persisted_import_graph(identity, None, 0, usize::MAX)
        .expect("refresh");
    assert!(
        skipped.refused.is_some() && !skipped.durable,
        "an over-budget refresh is skipped: {skipped:?}"
    );
    assert!(
        skipped.work.recomputed_files == 0 && skipped.work.recomputed_edges == 0,
        "a skipped refresh resolves and charges nothing: {skipped:?}"
    );
    let fitting = updated
        .analyzer()
        .refresh_persisted_import_graph(identity, None, usize::MAX, usize::MAX)
        .expect("refresh");
    assert!(
        fitting.durable && fitting.refused.is_none(),
        "a refresh that fits publishes durably: {fitting:?}"
    );
    assert!(
        fitting.work.recomputed_files > 0,
        "a published refresh charges the files it resolved: {fitting:?}"
    );
}

#[test]
#[hardwon(
    "#14219: a store failure in the import resolver identity recheck became Ok(false), so callers read a database failure as an unavailable graph"
)]
fn resolver_recheck_failure_is_reported_as_the_refresh_error() {
    let project = reexport_workspace();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = importer_query_at("exported_target", "source/src/inner.rs");
    indexed_import_query(&workspace, &query);
    let facade = project.file("facade/src/lib.rs");
    facade
        .write("pub use source::inner::exported_target;\npub fn extra() {}\n")
        .expect("body edit");
    let updated = workspace.update(&BTreeSet::from([facade]));
    let identity = updated
        .analyzer()
        .workspace_content_identity()
        .expect("persisted workspace has a content identity");
    let store = updated.store().expect("store").clone();
    // The refresh's first identity read succeeds; its recheck fails.
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .fail_import_resolver_identity_read_after_for_test(1);
    let outcome = updated
        .analyzer()
        .refresh_persisted_import_graph(identity, None, usize::MAX, usize::MAX)
        .expect("a store failure after work began is reported in the outcome");
    let error = outcome.error.as_ref().map(ToString::to_string);
    assert!(
        error
            .as_deref()
            .is_some_and(|error| error.contains("injected import resolver identity read failure")),
        "the recheck failure is the refresh error: {outcome:?}"
    );
    assert!(!outcome.durable, "{outcome:?}");
}

#[test]
#[hardwon(
    "#14219: a refresh that lost both publish races returned no work, so the caller's fallback started with the full allowance"
)]
fn refresh_that_loses_every_publish_race_still_reports_its_work() {
    let project = reexport_workspace();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = importer_query_at("exported_target", "source/src/inner.rs");
    indexed_import_query(&workspace, &query);
    let facade = project.file("facade/src/lib.rs");
    facade
        .write("pub use source::inner::exported_target;\npub fn extra() {}\n")
        .expect("body edit");
    let updated = workspace.update(&BTreeSet::from([facade]));
    crate::structural::search::tests::prepare_rust_resolution_for_test(&updated);
    let store = updated.store().expect("store").clone();

    // A concurrent publisher moves the stored manifest before each of this refresh's
    // two publishes, so both compare-and-swaps lose.
    fn rival(
        store: std::sync::Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        rounds_left: usize,
    ) {
        let again = store.clone();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .set_before_import_graph_publish_hook_for_test(move || {
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(again.as_ref())
                    .conn
                    .execute_fixture(|connection| {
                        connection
                    .execute(
                        "UPDATE workspace_import_graphs SET content_identity = randomblob(32)",
                        [],
                    )
                    .expect("rival publisher moves the manifest");
                    });
                if rounds_left > 1 {
                    rival(again.clone(), rounds_left - 1);
                }
            });
    }
    rival(store.clone(), 2);
    let identity = updated
        .analyzer()
        .workspace_content_identity()
        .expect("persisted workspace has a content identity");
    let outcome = updated
        .analyzer()
        .refresh_persisted_import_graph(identity, None, usize::MAX, usize::MAX)
        .expect("refresh");
    assert!(
        !outcome.durable,
        "the rival won, nothing durable: {outcome:?}"
    );
    assert!(
        outcome.work.recomputed_files > 0 && outcome.work.recomputed_edges > 0,
        "the failed refresh still resolved files and edges and must report them: {outcome:?}"
    );
}

#[test]
#[hardwon(
    "#14219: the import graph refresh retry kept attempt 0's input digests and stamped a changed resolver identity onto them"
)]
fn refresh_retry_with_a_changed_resolver_identity_publishes_nothing() {
    if !run_recipe_rotation_in_child(
        "refresh_retry_with_a_changed_resolver_identity_publishes_nothing",
    ) {
        return;
    }
    let project = reexport_workspace();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = importer_query_at("exported_target", "source/src/inner.rs");
    indexed_import_query(&workspace, &query);
    let facade = project.file("facade/src/lib.rs");
    facade
        .write("pub use source::inner::exported_target;\npub fn extra() {}\n")
        .expect("body edit");
    let updated = workspace.update(&BTreeSet::from([facade]));
    let store = updated.store().expect("store").clone();
    let before = stored_import_graph_identity(store.as_ref());

    // Between the two attempts a concurrent publisher both moves the manifest (this
    // refresh's first publish loses) and rotates the resolver recipe, which stays
    // rotated for the retry.
    let recipe = std::sync::Arc::new(std::sync::Mutex::new(None));
    let installed = recipe.clone();
    let again = store.clone();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .set_before_import_graph_publish_hook_for_test(move || {
            *installed.lock().unwrap() = Some(OldRustCrateRecipe::install());
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(again.as_ref())
                .conn
                .execute_fixture(|connection| {
                    connection
                        .execute(
                            "UPDATE workspace_import_graphs SET content_identity = randomblob(32)",
                            [],
                        )
                        .expect("rival publisher moves the manifest");
                });
        });
    let identity = updated
        .analyzer()
        .workspace_content_identity()
        .expect("persisted workspace has a content identity");
    let placement_capture =
        crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(updated.analyzer());
    let outcome = updated
        .analyzer()
        .refresh_persisted_import_graph(identity, None, usize::MAX, usize::MAX)
        .expect("refresh");
    drop(placement_capture);
    assert!(
        !outcome.durable,
        "a retry under a different resolver identity must not publish: {outcome:?}"
    );
    let after = stored_import_graph_identity(store.as_ref());
    let rotated = after.map(|(_, resolver)| resolver);
    assert!(
        rotated.is_none() || rotated == before.map(|(_, resolver)| resolver),
        "no graph may be stamped with the rotated resolver identity: before={before:?} after={after:?}"
    );
    drop(recipe.lock().unwrap().take());
}

/// A persisted workspace whose import graph is stale after a body edit to the facade.
fn stale_reexport_workspace() -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
    let project = reexport_workspace();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    indexed_import_query(
        &workspace,
        &importer_query_at("exported_target", "source/src/inner.rs"),
    );
    let facade = project.file("facade/src/lib.rs");
    facade
        .write("pub use source::inner::exported_target;\npub fn extra() {}\n")
        .expect("body edit");
    let updated = workspace.update(&BTreeSet::from([facade]));
    crate::structural::search::tests::prepare_rust_resolution_for_test(&updated);
    (project, updated)
}

#[test]
#[hardwon(
    "#14219: a store failure after the refresh resolved files dropped the work, so the fallback re-spent the allowance"
)]
fn refresh_store_failure_after_resolution_reports_the_consumed_work() {
    let (_project, updated) = stale_reexport_workspace();
    let store = updated.store().expect("store").clone();
    // The first publish fails on the manifest write: the refresh has already resolved its
    // dirty files, and the failure must arrive together with that work.
    let hook_store = store.clone();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .set_before_import_graph_publish_hook_for_test(move || {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(hook_store.as_ref())
                .conn
                .execute_fixture(|connection| {
                    connection
                .execute_batch(
                    "CREATE TRIGGER fail_manifest_update BEFORE UPDATE ON workspace_import_graphs
                     BEGIN SELECT RAISE(ABORT, 'injected store failure'); END;
                     CREATE TRIGGER fail_manifest_insert BEFORE INSERT ON workspace_import_graphs
                     BEGIN SELECT RAISE(ABORT, 'injected store failure'); END;",
                )
                .expect("install the failing triggers");
                });
        });
    let identity = updated
        .analyzer()
        .workspace_content_identity()
        .expect("persisted workspace has a content identity");
    let outcome = updated
        .analyzer()
        .refresh_persisted_import_graph(identity, None, usize::MAX, usize::MAX)
        .expect("a failure after work is reported in the outcome");
    assert!(!outcome.durable);
    assert!(outcome.error.is_some(), "{outcome:?}");
    assert!(
        outcome.work.recomputed_files > 0 && outcome.work.recomputed_edges > 0,
        "{outcome:?}"
    );
}

#[test]
#[hardwon(
    "#14219: the importer adjacency was reread with the pre-refresh edge limit after a refresh was charged"
)]
fn adjacency_reread_after_a_refresh_uses_the_remaining_edge_allowance() {
    let query = importer_query_at("exported_target", "source/src/inner.rs");
    let (_project, updated) = stale_reexport_workspace();
    let unlimited = indexed_import_query(&updated, &query);
    let (_, refresh_edges) = import_refresh_work(&unlimited);
    assert!(refresh_edges > 0 && file_paths(&unlimited).len() > 1);

    // The same refresh on a fresh stale workspace, with an edge allowance that only the
    // refresh's own charge and one more row fit in: the adjacency read must see the
    // remainder, so it cannot return every importer as a complete answer.
    let (_project, updated) = stale_reexport_workspace();
    let limits = CodeQueryExecutionLimits {
        max_pipeline_rows: usize::try_from(refresh_edges).expect("edge count fits") + 1,
        ..CodeQueryExecutionLimits::default()
    };
    let limited = execute_code_query_with_access_mode(
        updated.analyzer(),
        &query,
        limits,
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("limited importer query");
    assert_ne!(
        limited.result.completion(),
        CodeQueryCompletion::Complete,
        "the reread must be bounded by what the refresh left: {:?}",
        limited.result
    );
}

struct ImportRevisionAnalyzer {
    first: WorkspaceAnalyzer,
    reverted_files: BTreeSet<ProjectFile>,
    next: std::sync::OnceLock<WorkspaceAnalyzer>,
    fallback_revalidations: AtomicUsize,
    attempts: std::sync::Mutex<Vec<ImportRefreshAttempt>>,
}

#[derive(Debug)]
struct ImportRefreshAttempt {
    content: WorkspaceContentIdentity,
    max_files: usize,
    base: PersistedImportGraphBase,
    refusal: Option<PersistedImportGraphRefusal>,
    durable: bool,
}

impl ImportRevisionAnalyzer {
    fn current(&self) -> &dyn IAnalyzer {
        self.next.get().unwrap_or(&self.first).analyzer()
    }
}

impl CodeUnitIndex for ImportRevisionAnalyzer {
    fn project(&self) -> &dyn crate::analyzer::Project {
        CodeUnitIndex::project(self.current())
    }

    fn analyzed_files(&self) -> Vec<ProjectFile> {
        self.current().analyzed_files()
    }

    fn languages(&self) -> BTreeSet<Language> {
        CodeUnitIndex::languages(self.current())
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        CodeUnitIndex::all_declarations(self.current())
    }

    fn get_top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit> {
        self.current().get_top_level_declarations(file)
    }

    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
        CodeUnitIndex::search_definitions(self.current(), pattern, auto_quote)
    }

    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
        CodeUnitIndex::enclosing_code_unit(self.current(), file, range)
    }

    fn enclosing_code_unit_for_lines(
        &self,
        file: &ProjectFile,
        start_line: usize,
        end_line: usize,
    ) -> Option<CodeUnit> {
        CodeUnitIndex::enclosing_code_unit_for_lines(self.current(), file, start_line, end_line)
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        CodeUnitIndex::get_skeleton(self.current(), code_unit)
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        CodeUnitIndex::get_skeleton_header(self.current(), code_unit)
    }

    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        CodeUnitIndex::get_source(self.current(), code_unit, include_comments)
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        CodeUnitIndex::get_sources(self.current(), code_unit, include_comments)
    }
}

impl IAnalyzer for ImportRevisionAnalyzer {
    fn update_with_listing(
        &self,
        _changed_files: &BTreeSet<ProjectFile>,
        _listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        unreachable!("the query cannot update the analyzer")
    }

    fn update_all(&self) -> Self {
        unreachable!("the query cannot update the analyzer")
    }

    fn is_access_expression(&self, file: &ProjectFile, start_byte: usize, end_byte: usize) -> bool {
        IAnalyzer::is_access_expression(self.current(), file, start_byte, end_byte)
    }

    fn find_nearest_declaration(
        &self,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
        ident: &str,
    ) -> Option<crate::analyzer::DeclarationInfo> {
        IAnalyzer::find_nearest_declaration(self.current(), file, start_byte, end_byte, ident)
    }

    fn structural_fact_providers(
        &self,
    ) -> Vec<&dyn crate::analyzer::structural::StructuralFactProvider> {
        IAnalyzer::structural_fact_providers(self.current())
    }

    fn import_analysis_provider_for_file(
        &self,
        file: &ProjectFile,
    ) -> Option<&dyn crate::analyzer::ImportAnalysisProvider> {
        self.current().import_analysis_provider_for_file(file)
    }

    fn workspace_content_identity(&self) -> Option<WorkspaceContentIdentity> {
        self.current().workspace_content_identity()
    }

    fn workspace_content_matches(&self, expected: WorkspaceContentIdentity) -> bool {
        // ImportsOf and the empty union arm's FileOf both revalidate the
        // cached forward graph on exit. Switch when ImportersOf checks that
        // graph on entry, before it reads the target content identity.
        if !self.reverted_files.is_empty()
            && self
                .attempts
                .lock()
                .unwrap()
                .iter()
                .any(|attempt| attempt.refusal.is_some())
            && self.fallback_revalidations.fetch_add(1, Ordering::Relaxed) == 2
        {
            self.next
                .get_or_init(|| revert_import_edits(&self.first, &self.reverted_files));
        }
        self.current().workspace_content_matches(expected)
    }

    fn persisted_import_graph_base(&self) -> Result<PersistedImportGraphBase, StoreError> {
        self.current().persisted_import_graph_base()
    }

    fn refresh_persisted_import_graph(
        &self,
        content: WorkspaceContentIdentity,
        cancellation: Option<&CancellationToken>,
        max_files: usize,
        max_edges: usize,
    ) -> Result<PersistedImportGraphRefreshOutcome, StoreError> {
        let base = self.persisted_import_graph_base()?;
        let outcome = self.current().refresh_persisted_import_graph(
            content,
            cancellation,
            max_files,
            max_edges,
        )?;
        self.attempts.lock().unwrap().push(ImportRefreshAttempt {
            content,
            max_files,
            base,
            refusal: outcome.refused,
            durable: outcome.durable,
        });
        Ok(outcome)
    }

    fn read_persisted_import_adjacency(
        &self,
        content: WorkspaceContentIdentity,
        direction: PersistedImportDirection,
        files: &[ProjectFile],
        edge_limit: usize,
    ) -> Result<Option<PersistedImportAdjacency>, StoreError> {
        self.current()
            .read_persisted_import_adjacency(content, direction, files, edge_limit)
    }
}

fn revert_import_edits(
    first: &WorkspaceAnalyzer,
    reverted_files: &BTreeSet<ProjectFile>,
) -> WorkspaceAnalyzer {
    for file in reverted_files {
        file.write("pub fn marker() {}\n").unwrap();
    }
    let reverted = first.update(reverted_files);
    crate::structural::search::tests::prepare_rust_resolution_for_test(&reverted);
    reverted
}

fn refused_refresh_workspace() -> (
    BuiltInlineTestProject,
    WorkspaceAnalyzer,
    BTreeSet<ProjectFile>,
    PersistedImportGraphBase,
) {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = 'test_app'\nversion = '0.1.0'\nedition = '2021'\n",
        )
        .file("src/lib.rs", "mod client; mod api; mod one; mod two;\n")
        .file(
            "src/client.rs",
            "use crate::api::target;\npub fn caller() { target(); }\n",
        )
        .file("src/api.rs", "pub fn target() {}\n")
        .file("src/one.rs", "pub fn marker() {}\n")
        .file("src/two.rs", "pub fn marker() {}\n")
        .build();
    let base = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let reverse = importer_query_at("target", "src/api.rs");
    indexed_import_query(&base, &reverse);
    let stored_base = base.analyzer().persisted_import_graph_base().unwrap();
    assert!(stored_base.is_some());
    let reverted_files = BTreeSet::from([project.file("src/one.rs"), project.file("src/two.rs")]);
    let mut changed = reverted_files.clone();
    for file in &changed {
        file.write("pub fn marker() { use crate::api::target; target(); }\n")
            .unwrap();
    }
    let client = project.file("src/client.rs");
    client
        .write("use crate::api::target; use crate::api::target as alias;\npub fn caller() { target(); alias(); }\n")
        .unwrap();
    changed.insert(client);
    let first = base.update(&changed);
    crate::structural::search::tests::prepare_rust_resolution_for_test(&first);
    (project, first, reverted_files, stored_base)
}

#[test]
#[hardwon(
    "#15125: a forward refresh refusal for one Rust revision suppressed a fitting reverse refresh against the same stored graph"
)]
fn import_refresh_refusal_is_scoped_to_target_revision() {
    let (project, first, reverted_files, stored_base) = refused_refresh_workspace();
    let initial_content = first.analyzer().workspace_content_identity().unwrap();
    let query = CodeQuery::from_json(&json!({
        "union": [
            {
                "languages": ["rust"],
                "where": ["src/client.rs"],
                "match": {"kind": "function", "name": "caller"},
                "steps": [{"op": "file_of"}, {"op": "imports_of"}]
            },
            {
                "languages": ["java"],
                "match": {"kind": "function"},
                "steps": [{"op": "file_of"}]
            }
        ],
        "steps": [{"op": "importers_of"}],
        "result_detail": "full"
    }))
    .unwrap();
    let analyzer = ImportRevisionAnalyzer {
        first,
        reverted_files,
        next: Default::default(),
        fallback_revalidations: Default::default(),
        attempts: Default::default(),
    };
    // The forward union arm receives one file. Its fallback spends that file,
    // leaving a one-file allowance for the suffix after the empty Java arm.
    let limits = CodeQueryExecutionLimits {
        max_scanned_files: 2,
        ..CodeQueryExecutionLimits::default()
    };
    let result = execute_code_query_with_access_mode(
        &analyzer,
        &query,
        limits,
        StructuralAccessMode::Auto,
        true,
    )
    .expect("execute the revision-switch query");
    let attempts = analyzer.attempts.into_inner().unwrap();
    assert_eq!(attempts[0].content, initial_content);
    assert_eq!(attempts[0].max_files, 1);
    assert_eq!(
        attempts[0].refusal,
        Some(PersistedImportGraphRefusal {
            files: 3,
            base: stored_base
        })
    );
    let next = analyzer.next.get().expect("second source revision");
    let next_content = next.analyzer().workspace_content_identity().unwrap();
    assert_ne!(next_content, initial_content);
    assert_eq!(
        attempts.len(),
        2,
        "refresh must be attempted for both revisions: {attempts:?}; query: {:?}",
        result.result
    );
    assert_eq!(attempts[1].content, next_content);
    assert_eq!(attempts[1].base, stored_base);
    assert_eq!(attempts[1].max_files, 1);
    assert!(attempts[1].durable);
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        result.result.diagnostics
    );
    assert_eq!(
        result
            .execution_profile()
            .unwrap()
            .cache
            .import_reverse
            .complete_hits,
        1
    );
    assert_eq!(
        file_paths(&result),
        BTreeSet::from(["src/client.rs".to_owned()])
    );
    let fresh = indexed_import_query(
        &project.certified_workspace_analyzer(AnalyzerConfig::default()),
        &query,
    );
    assert_eq!(
        serde_json::to_value(result.result).unwrap(),
        serde_json::to_value(fresh.result).unwrap()
    );
}

#[test]
#[hardwon(
    "#15125: import refresh refusal reuse depends on allowance, persisted base, and target content"
)]
fn import_refresh_refusal_retries_and_clears_on_durable_publication() {
    use crate::structural::execution::plan::StepOutputCap;

    let (project, first, reverted_files, original_base) = refused_refresh_workspace();
    let analyzer = ImportRevisionAnalyzer {
        first,
        reverted_files: BTreeSet::new(),
        next: Default::default(),
        fallback_revalidations: Default::default(),
        attempts: Default::default(),
    };
    let store = analyzer.first.store().expect("persisted store");
    let initial_content = analyzer.workspace_content_identity().unwrap();
    let mut state = super::semantic_inventory_limits::retention_query_state(&analyzer.first);
    state.analyzer = &analyzer;
    state.access_mode = StructuralAccessMode::Auto;
    let scope = AnalyzerQueryScope::new(&analyzer);
    let client = project.file("src/client.rs");
    let run = |state: &mut QueryExecutionState<'_>, max_scanned_files| {
        let rows = vec![PipelineRow {
            value: PipelineValue::File(client.clone()),
            call_path_evidence: None,
            traces: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
            tracked_bytes: 0,
        }];
        let input_reservation = brokk_bifrost_core::execution_memory_budget::MemoryReservation::new(
            state.memory_budget.clone(),
        );
        pipeline::apply_plan_step(
            &QueryStep::ImportsOf,
            false,
            false,
            PythonReceiverDemand::Full,
            None,
            scope.token(),
            None,
            &[],
            true,
            rows,
            false,
            input_reservation,
            state,
            CodeQueryExecutionLimits {
                max_scanned_files,
                ..CodeQueryExecutionLimits::default()
            },
            StepOutputCap::PipelineRows,
            &mut Vec::new(),
            None,
            None,
        )
    };

    run(&mut state, 2);
    let first_refusal = PersistedImportGraphRefusal {
        files: 3,
        base: original_base,
    };
    assert_eq!(
        analyzer.attempts.lock().unwrap()[0].refusal,
        Some(first_refusal)
    );
    assert!(state.import_refresh_refusal.is_some());
    assert_eq!(state.budget.import_files_resolved, 1);
    run(&mut state, 2);
    assert_eq!(analyzer.attempts.lock().unwrap().len(), 1);
    assert_eq!(
        analyzer.attempts.lock().unwrap()[0].refusal,
        Some(first_refusal)
    );
    assert!(state.import_refresh_refusal.is_some());

    // Change the stored resolver identity while keeping the source revision
    // fixed. This models an intervening publication under another recipe.
    let (_, original_resolver) = original_base.unwrap();
    let replace_resolver = |resolver: [u8; 32]| {
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .conn
            .execute_fixture(move |connection| {
                connection
                    .execute(
                        "UPDATE workspace_import_graphs SET resolver_identity = ?1",
                        [resolver.as_slice()],
                    )
                    .unwrap()
            });
    };
    replace_resolver([0; 32]);
    run(&mut state, 2);
    {
        let attempts = analyzer.attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[1].content, initial_content);
        assert_ne!(attempts[1].base, original_base);
        assert_eq!(attempts[1].max_files, 1);
        assert_eq!(attempts[1].refusal.unwrap().base, attempts[1].base);
    }

    run(&mut state, 2);
    assert_eq!(analyzer.attempts.lock().unwrap().len(), 2);
    replace_resolver(original_resolver);
    assert!(
        analyzer
            .next
            .set(revert_import_edits(&analyzer.first, &reverted_files))
            .is_ok()
    );
    let next_content = analyzer.workspace_content_identity().unwrap();
    assert_ne!(next_content, initial_content);
    run(&mut state, 1);
    let next_refusal = PersistedImportGraphRefusal {
        files: 1,
        base: original_base,
    };
    assert!(state.import_refresh_refusal.is_some());
    run(&mut state, 1);
    assert_eq!(analyzer.attempts.lock().unwrap().len(), 3);

    run(&mut state, 2);
    let attempts = analyzer.attempts.lock().unwrap();
    assert_eq!(attempts.len(), 4, "{attempts:?}");
    assert_eq!(attempts[2].content, next_content);
    assert_eq!(attempts[2].max_files, 0);
    assert_eq!(attempts[2].refusal, Some(next_refusal));
    assert_eq!(attempts[3].content, next_content);
    assert_eq!(attempts[3].max_files, 1);
    assert!(attempts[3].durable);
    assert_eq!(state.import_refresh_refusal, None);
}

#[test]
#[hardwon(
    "#14948: read_import_graph computed the resolver identity outside the transaction that read the graph manifest, so rotating the epoch between them reused stale adjacency"
)]
fn read_import_graph_checks_resolver_epoch_in_the_same_snapshot_as_graph_rows() {
    let project = reexport_workspace();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = importer_query_at("exported_target", "source/src/inner.rs");
    indexed_import_query(&workspace, &query);

    let identity = workspace
        .analyzer()
        .workspace_content_identity()
        .expect("persisted workspace has a content identity");
    let client = project.file("single_client/src/lib.rs");
    let store = workspace.store().expect("store").clone();

    // Baseline: current manifest is reusable.
    let baseline = workspace
        .analyzer()
        .read_persisted_import_adjacency(
            identity,
            brokk_bifrost_analysis::analyzer::PersistedImportDirection::Forward,
            std::slice::from_ref(&client),
            100,
        )
        .expect("baseline persisted adjacency read")
        .expect("baseline persisted adjacency hits");
    assert!(
        baseline.rows_read > 0,
        "expected stored forward edges for single_client"
    );
    let _ = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .take_import_graph_resolver_checks_for_test();

    // Hide the manifest under a different content identity at T0 while leaving its
    // source/edge rows intact, then in the hook after reading analysis_epochs commit
    // both (C, H_old) and a rotated Rust analysis_epochs row at T1.
    // Neither T0 (no manifest for C) nor T1 (H_old != H_new) can legally reuse the
    // graph; only a split-snapshot read mixing T0's epoch with T1's manifest can hit.
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .conn
        .execute_fixture(|connection| {
            connection
                .execute(
                    "UPDATE workspace_import_graphs SET content_identity = randomblob(32)",
                    [],
                )
                .expect("park manifest under another content identity at T0");
        });

    let hook_store = store.clone();
    let expected_identity = *identity.as_bytes();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .set_after_import_resolver_identity_read_hook_for_test(move || {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(hook_store.as_ref())
                .conn
                .execute_fixture(move |connection| {
                    let tx = connection
                        .transaction()
                        .expect("start concurrent T1 transaction");
                    tx.execute(
                        "UPDATE workspace_import_graphs SET content_identity = ?1",
                        [expected_identity.as_slice()],
                    )
                    .expect("publish old-epoch manifest for C at T1");
                    tx.execute(
                        "UPDATE analysis_epochs
                 SET epoch = epoch || '-rotated-14948', generation = generation + 1
                 WHERE lang = 'rust'",
                        [],
                    )
                    .expect("rotate rust analysis_epochs at T1");
                    tx.commit().expect("commit T1");
                });
        });

    let racing = workspace
        .analyzer()
        .read_persisted_import_adjacency(
            identity,
            brokk_bifrost_analysis::analyzer::PersistedImportDirection::Forward,
            std::slice::from_ref(&client),
            100,
        )
        .expect("racing persisted adjacency read");
    assert!(
        racing.is_none(),
        "must not mix pre-rotation epoch with post-rotation manifest: {racing:?}"
    );

    // A subsequent read starts at T1 (post-rotation epoch vs old manifest) and must
    // also reject the stale manifest.
    let _ = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .take_import_graph_resolver_checks_for_test();
    let post_rotation = workspace
        .analyzer()
        .read_persisted_import_adjacency(
            identity,
            brokk_bifrost_analysis::analyzer::PersistedImportDirection::Forward,
            std::slice::from_ref(&client),
            100,
        )
        .expect("post-rotation persisted adjacency read");
    assert!(
        post_rotation.is_none(),
        "post-rotation read must reject old-epoch manifest: {post_rotation:?}"
    );
    assert_eq!(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .take_import_graph_resolver_checks_for_test(),
        (1, 1),
        "post-rotation read must observe and reject the stale resolver identity"
    );
}
