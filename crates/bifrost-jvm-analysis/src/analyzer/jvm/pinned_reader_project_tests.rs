//! A `--sources` run serves the workspace from a `FileSetProject`, and pinning
//! the query view replaces the analyzer's project with a read facade that has
//! no view stamp. The JVM catalog reader must still read through the project
//! that stamped the selection answers (#22074).

use std::path::PathBuf;
use std::sync::Arc;

use crate::analyzer::kotlin::KotlinAnalyzer;
use crate::analyzer::scala::ScalaAnalyzer;
use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
    CatalogOptions, SemanticPackCatalog,
};
use brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels;
use brokk_bifrost_analysis::analyzer::store::cache_budget::StoreCacheBudget;
use brokk_bifrost_core::analyzer::config::{AnalyzerConfig, JvmDependencyDiscoveryMode};
use brokk_bifrost_core::analyzer::external_selection::{
    ExternalSelectionQuestionKind, SelectionRetry,
};
use brokk_bifrost_core::analyzer::outer_request::OuterRequest;
use brokk_bifrost_core::analyzer::project::{
    FileSetProject, FilesystemProject, Project, ProjectViewStamp,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::retention_budget::RetentionBudget;
use brokk_bifrost_test_macros::hardwon;

/// A `--sources` workspace of one empty file and a fake JDK, so a complete JDK
/// selection exists without a host JDK.
fn sources_workspace(
    root: &std::path::Path,
    source_file: &str,
) -> (AnalyzerConfig, Arc<FileSetProject>) {
    let home = root.join("jdk");
    super::external::tests::write_test_jdk_jmods(&home, &[]);
    std::fs::write(root.join(source_file), "").unwrap();
    let mut config = AnalyzerConfig::default();
    config.jvm.standard_library_discovery.jdk_homes = vec![home];
    config.jvm.standard_library_discovery.discover_java_home = false;
    config.jvm.dependency_discovery.mode = JvmDependencyDiscoveryMode::Disabled;
    (config, sources_project(root, source_file))
}

/// The project of a `--sources` run: the named file over a live build, which
/// gives it a view stamp of its own.
fn sources_project(root: &std::path::Path, source_file: &str) -> Arc<FileSetProject> {
    let build = Arc::new(FilesystemProject::new(root).unwrap());
    Arc::new(FileSetProject::new(root, [PathBuf::from(source_file)]).with_project_build(build))
}

/// Open a request reader on a pinned view of a one-file `--sources` workspace
/// and return what the reader source answered.
fn pinned_sources_reader_outcome(source_file: &str) -> Result<(), &'static str> {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let (config, project) = sources_workspace(&root, source_file);
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(project, config).unwrap();
    let view = workspace
        .pin_current_view(&CancellationToken::new())
        .unwrap();
    let analyzer = view.analyzer().analyzer();
    assert!(
        analyzer.project().view_stamp().is_none(),
        "the pinned view serves a listing through a read facade without a stamp"
    );
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let source = analyzer
        .request_row_reader_source(
            &catalog.pinned_catalog_source(&StoreCacheBudget::new(&RetentionBudget::for_tests())),
        )
        .expect("a JVM analyzer owns a row reader source");
    let _scope = AnalyzerQueryScope::with_outer_request(analyzer, OuterRequest::new());
    source
        .jvm_reader(&ResolvedActiveSemanticModels::default())
        .map(|_| ())
        .map_err(|open| open.reason)
}

#[test]
#[hardwon(
    "#22074: a --sources Scala/Kotlin analyzer read the JVM catalog through a project whose view stamp differed from the selection authority, so every provider publication was refused as stale"
)]
fn a_pinned_sources_reader_reads_through_the_selection_authority_project() {
    for file in ["App.scala", "App.kt"] {
        // The refusal below is raised after the reader's guard accepted the
        // handle: the fake JDK has no installed pack, so its shard row is not
        // present. A project mismatch would refuse as stale before this point.
        assert_eq!(
            pinned_sources_reader_outcome(file),
            Err("JVM selection shards unavailable"),
            "{file}"
        );
    }
}

/// The dependency answer is stamped by the analyzer's selection authority, so
/// its stamp names the project the authority holds.
fn authority_stamp(analyzer: &dyn IAnalyzer) -> Option<ProjectViewStamp> {
    let request = OuterRequest::new();
    let _scope = AnalyzerQueryScope::with_outer_request(analyzer, request.clone());
    let authority = *analyzer
        .external_selection_authorities()
        .first()
        .expect("a JVM analyzer has a selection authority");
    let question = authority
        .questions()
        .into_iter()
        .find(|question| question.kind == ExternalSelectionQuestionKind::Dependencies)
        .unwrap();
    authority
        .answer(
            &request,
            &question,
            &SelectionRetry::default(),
            &CancellationToken::new(),
        )
        .unwrap()
        .view_stamp
        .clone()
}

#[test]
#[hardwon(
    "#22074: a Scala or Kotlin clone onto another project kept the selection authority of the project it was cloned from"
)]
fn a_cloned_jvm_analyzer_selects_through_its_own_project() {
    macro_rules! check {
        ($analyzer:ident, $file:literal) => {{
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let (config, first) = sources_workspace(&root, $file);
            let second = sources_project(&root, $file);
            let analyzer = $analyzer::new_with_config(first.clone(), config.clone());
            assert_ne!(first.view_stamp(), second.view_stamp());
            assert_eq!(authority_stamp(&analyzer), first.view_stamp());
            let moved = $analyzer::new_with_config(second.clone(), config);
            assert_eq!(authority_stamp(&moved), second.view_stamp(), "{}", $file);
        }};
    }
    check!(ScalaAnalyzer, "App.scala");
    check!(KotlinAnalyzer, "App.kt");
}

#[test]
#[hardwon(
    "#22118: scoped revision dependency selection must validate the revision tree rather than its synthetic filesystem root"
)]
fn scoped_revision_selection_uses_committed_build_inventory() {
    use brokk_bifrost_analysis::revision_input::export_revision;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let git = |args: &[&str]| {
        assert!(
            std::process::Command::new("git")
                .args(args)
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "test"]);
    git(&["config", "user.email", "test@example.com"]);
    for file in ["App.scala", "App.kt", "App.java"] {
        std::fs::write(root.join(file), "").unwrap();
    }
    std::fs::create_dir(root.join("module")).unwrap();
    std::fs::write(root.join("module/pom.xml"), r#"<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>example</groupId><artifactId>lib</artifactId><version>1</version></dependency></dependencies></project>"#).unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "base"]);
    std::fs::remove_file(root.join("module/pom.xml")).unwrap();
    let export = export_revision(&root, "HEAD").unwrap();
    let home = temp.path().join("jdk");
    super::external::tests::write_test_jdk_jmods(&home, &[]);
    let mut config = AnalyzerConfig::default();
    config.jvm.standard_library_discovery.jdk_homes = vec![home];
    config.jvm.standard_library_discovery.discover_java_home = false;
    config.jvm.external_dependencies.repository_roots = vec![temp.path().join("empty-repo")];
    config.jvm.external_dependencies.gradle_cache_roots = vec![temp.path().join("empty-gradle")];
    let cancellation = CancellationToken::new();
    let budget = RetentionBudget::for_tests();
    for source in ["App.scala", "App.kt", "App.java"] {
        let revision = export
            .build_workspace_for_sources(
                &root,
                config.clone(),
                &[PathBuf::from(source)],
                &cancellation,
                &budget,
            )
            .unwrap();
        let view = revision
            .workspace()
            .pin_current_view(&cancellation)
            .unwrap();
        let analyzer = view.analyzer().analyzer();
        let authority = *analyzer.external_selection_authorities().first().unwrap();
        let question = authority
            .questions()
            .into_iter()
            .find(|q| q.kind == ExternalSelectionQuestionKind::Dependencies)
            .unwrap();
        let retry = SelectionRetry::default();
        let answer = authority
            .answer(&OuterRequest::new(), &question, &retry, &cancellation)
            .unwrap();
        assert_eq!(
            answer.view_stamp,
            view.authority().project().view_stamp(),
            "{source}"
        );
        assert!(retry.retry(), "selection must not need a retry: {source}");
        let basis =
            super::external::jvm_dependency_basis(&config.jvm, view.authority().project().as_ref())
                .unwrap();
        assert!(
            basis.entries.iter().any(|entry| entry.version == "1"),
            "{source}: {basis:?}"
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("missing", root.join("module/build.gradle")).unwrap();
        git(&["add", "module/build.gradle"]);
        git(&["commit", "-qm", "omitted manifest"]);
        let export = export_revision(&root, "HEAD").unwrap();
        let revision = export
            .build_workspace_for_sources(
                &root,
                config,
                &[PathBuf::from("App.scala")],
                &cancellation,
                &budget,
            )
            .unwrap();
        let view = revision
            .workspace()
            .pin_current_view(&cancellation)
            .unwrap();
        let analyzer = view.analyzer().analyzer();
        let authority = *analyzer.external_selection_authorities().first().unwrap();
        let question = authority
            .questions()
            .into_iter()
            .find(|q| q.kind == ExternalSelectionQuestionKind::Dependencies)
            .unwrap();
        let answer = authority
            .answer(
                &OuterRequest::new(),
                &question,
                &SelectionRetry::default(),
                &cancellation,
            )
            .unwrap();
        assert!(!answer.complete && !answer.replayable(), "{answer:?}");
    }
}
