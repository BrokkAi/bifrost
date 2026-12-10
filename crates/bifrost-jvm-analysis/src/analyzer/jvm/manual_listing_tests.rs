//! JVM dependency selection in a Manual-mode resident reads the listing of the
//! generation the request pinned, which every `update_paths` refreshes, instead
//! of walking the workspace twice per fill (#12889).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::config::JvmAnalyzerConfig;
use brokk_bifrost_core::analyzer::external_selection::{
    ExternalSelectionQuestionKind, SelectionRefused, SelectionRetry, VerifiedSelection,
};
use brokk_bifrost_core::analyzer::outer_request::OuterRequest;
use brokk_bifrost_core::analyzer::project::{
    FileSetProject, FilesystemProject, Project, WorkspaceFileListingCache,
};
use brokk_bifrost_core::analyzer::project_reads::{
    capture_published_inventory_reads, file_set_receipt, measure_workspace_walks,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_test_macros::hardwon;

use super::dependency_discovery::{ListingSource, manifest_scope_from};
use super::external::{ExternalInventorySelection, test_digests};
use super::verified_selection::verify_selection_from;

fn pom(artifact: &str, parent: Option<&str>, dependencies: &[&str]) -> String {
    let parent = parent.map_or_else(String::new, |relative| {
        format!(
            "<parent><groupId>app</groupId><artifactId>parent</artifactId><version>1</version><relativePath>{relative}</relativePath></parent>"
        )
    });
    let dependencies = dependencies
        .iter()
        .map(|name| {
            format!(
                "<dependency><groupId>com.example</groupId><artifactId>{name}</artifactId><version>1</version></dependency>"
            )
        })
        .collect::<String>();
    format!(
        "<project><modelVersion>4.0.0</modelVersion>{parent}<groupId>app</groupId><artifactId>{artifact}</artifactId><version>1</version><dependencies>{dependencies}</dependencies></project>"
    )
}

/// A Maven checkout whose dependencies resolve to jars in a repository beside
/// it, served by a project without a listing cache (what a Manual session owns).
struct Checkout {
    _temp: tempfile::TempDir,
    root: PathBuf,
    config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
}

impl Checkout {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repository = root.join("repo");
        for name in ["lib-a", "lib-b"] {
            let jar = repository.join(format!("com/example/{name}/1/{name}-1.jar"));
            std::fs::create_dir_all(jar.parent().unwrap()).unwrap();
            super::verified_selection::tests::write_fixture_jar(&jar, name.as_bytes());
        }
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(workspace.join("pom.xml"), pom("app", None, &["lib-a"])).unwrap();
        std::fs::write(workspace.join("App.java"), "class App {}").unwrap();
        let mut config = brokk_bifrost_core::analyzer::config::AnalyzerConfig::default();
        config.jvm.standard_library_discovery.discover_java_home = false;
        config.jvm.external_dependencies.repository_roots = vec![repository];
        Self {
            _temp: temp,
            root: workspace,
            config,
        }
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// A Manual session's project: a fresh listing on every observation.
    fn manual_project(&self) -> Arc<FilesystemProject> {
        Arc::new(FilesystemProject::new(&self.root).unwrap())
    }

    /// A watching session's project: a listing that events maintain.
    fn watched_project(&self) -> Arc<FilesystemProject> {
        let listing = Arc::new(WorkspaceFileListingCache::new(self.root.clone()));
        Arc::new(FilesystemProject::with_cached_listing(self.root.clone(), listing).unwrap())
    }

    fn build(&self, project: Arc<FilesystemProject>) -> WorkspaceAnalyzer {
        WorkspaceAnalyzer::build_ephemeral_footgun(project, self.config.clone()).unwrap()
    }
}

/// What the dependency question answers in a request opened on `workspace`'s
/// generation, and how many times the workspace was walked to answer it.
struct Asked {
    answer: Result<Arc<VerifiedSelection>, SelectionRefused>,
    walks: usize,
    retry_left: bool,
    offered: bool,
}

fn ask_in(workspace: &WorkspaceAnalyzer, request: &Arc<OuterRequest>, root: &Path) -> Asked {
    let analyzer = workspace.analyzer();
    let authorities = analyzer.external_selection_authorities();
    let authority = authorities.first().expect("Java selection authority");
    let question = authority
        .questions()
        .into_iter()
        .find(|question| question.kind == ExternalSelectionQuestionKind::Dependencies)
        .unwrap();
    let retry = SelectionRetry::default();
    let (answer, walks) = measure_workspace_walks(root, || {
        authority.answer(request, &question, &retry, &CancellationToken::new())
    });
    Asked {
        answer,
        walks,
        retry_left: retry.retry(),
        offered: request.manual_listing().is_some(),
    }
}

/// Open a request on `workspace` (which pins the generation) and ask once.
fn ask(workspace: &WorkspaceAnalyzer, root: &Path) -> Asked {
    let request = OuterRequest::new();
    let _scope = AnalyzerQueryScope::with_outer_request(workspace.analyzer(), request.clone());
    ask_in(workspace, &request, root)
}

/// The dependency question answered by walking, as a watching session does.
fn ask_by_walking(config: &JvmAnalyzerConfig, project: &dyn Project) -> Arc<VerifiedSelection> {
    let question =
        brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestion::for_jvm(
            config,
        )
        .remove(0);
    Arc::new(
        verify_selection_from(
            config,
            project,
            &ListingSource::Walk,
            &test_digests(),
            &Default::default(),
            &question,
            &SelectionRetry::default(),
            &CancellationToken::new(),
        )
        .unwrap(),
    )
}

fn digest(asked: &Asked) -> [u8; 32] {
    asked.answer.as_ref().unwrap().answer_digest
}

#[cfg(unix)]
fn coordinates(answer: &VerifiedSelection) -> Vec<String> {
    answer
        .records
        .downcast_ref::<Option<ExternalInventorySelection>>()
        .unwrap()
        .as_ref()
        .unwrap()
        .inputs
        .coordinate_ids()
}

fn failure_names(answer: &VerifiedSelection) -> Vec<&'static str> {
    answer
        .records
        .downcast_ref::<Option<ExternalInventorySelection>>()
        .unwrap()
        .as_ref()
        .unwrap()
        .completeness
        .failures()
        .iter()
        .map(|failure| failure.name())
        .collect()
}

/// The contract in both directions: between `update_paths` calls the answer is
/// for the listing of the last call, so a manifest created and reported to no
/// call is not selected, and an empty `update_paths` selects it.
#[test]
fn an_unreported_nested_manifest_waits_for_the_next_update_paths() {
    let checkout = Checkout::new();
    checkout.write("module/App2.java", "class App2 {}");
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());

    let first = ask(&workspace, project.root());
    assert!(first.offered, "a Manual generation's listing is offered");
    let original = digest(&first);
    assert!(first.answer.as_ref().unwrap().certified);

    checkout.write("module/pom.xml", &pom("module", None, &["lib-b"]));
    let between = ask(&workspace, project.root());
    assert_eq!(
        digest(&between),
        original,
        "a manifest no update_paths reported is not selected"
    );
    let walked = ask_by_walking(&checkout.config.jvm, project.as_ref());
    assert_ne!(
        walked.answer_digest, original,
        "a walk would have selected it, so the comparison above has force"
    );

    let updated = workspace.update(&BTreeSet::new());
    let after = ask(&updated, project.root());
    assert_eq!(digest(&after), walked.answer_digest);
    assert!(after.answer.unwrap().certified);
}

/// Both listing reads of a fill, the first read and `validate_scope`'s, come
/// from the pinned listing: no walk at all in Manual mode.
#[test]
fn a_manual_selection_walks_nothing() {
    let checkout = Checkout::new();
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    let asked = ask(&workspace, project.root());
    assert!(asked.answer.unwrap().certified);
    assert_eq!(asked.walks, 0);
}

/// A structural index census prices its workspace denominator from the
/// request's pinned Manual listing, so an index build the query performs walks
/// nothing. A census outside any request still walks to find the denominator.
#[test]
#[hardwon("#17715: a structural index census re-walked the workspace during a Manual query")]
fn a_structural_index_census_reads_the_requests_pinned_listing() {
    let checkout = Checkout::new();
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    let providers = workspace.analyzer().structural_fact_providers();
    let provider = providers.first().expect("Java structural provider");
    let files = provider.structural_files();

    let request = OuterRequest::new();
    let scope = AnalyzerQueryScope::with_outer_request(workspace.analyzer(), request.clone());
    assert!(
        request.manual_listing().is_some(),
        "the query pins the generation's listing"
    );
    let (census, walks) =
        measure_workspace_walks(project.root(), || provider.structural_index_census(&files));
    drop(scope);
    assert!(census.is_some(), "the pinned listing prices the census");
    assert_eq!(walks, 0, "a pinned census reads the generation listing");

    let (census, walks) =
        measure_workspace_walks(project.root(), || provider.structural_index_census(&files));
    assert!(census.is_some(), "a census without a request still walks");
    assert!(
        walks >= 1,
        "a census without a pinned listing walks: {walks}"
    );
}

/// A request that opened on generation G keeps reading G's listing while
/// generation G+1 publishes, however the session moves on.
#[test]
fn a_request_pinned_to_one_generation_reads_that_generations_listing() {
    let checkout = Checkout::new();
    let project = checkout.manual_project();
    let generation = checkout.build(project.clone());
    let request = OuterRequest::new();
    let _scope = AnalyzerQueryScope::with_outer_request(generation.analyzer(), request.clone());
    let original = digest(&ask_in(&generation, &request, project.root()));

    checkout.write("module/pom.xml", &pom("module", None, &["lib-b"]));
    let successor = generation.update(&BTreeSet::new());
    // Ask through the successor's authority, in the request G opened.
    let pinned = request.manual_listing().expect("pinned at open");
    let in_g = ask_in(&successor, &request, project.root());
    assert_eq!(digest(&in_g), original);
    assert!(
        !pinned
            .files()
            .iter()
            .any(|file| file.rel_path().ends_with("module/pom.xml")),
        "the pinned listing is G's"
    );
    // A request opened on the successor reads the successor's.
    let in_successor = ask(&successor, project.root());
    assert_ne!(digest(&in_successor), original);
}

/// A listing that a watcher maintains is never offered, and the same request
/// walks.
#[test]
fn a_watched_generation_still_walks() {
    let checkout = Checkout::new();
    let project = checkout.watched_project();
    let workspace = checkout.build(project.clone());
    let asked = ask(&workspace, project.root());
    assert!(!asked.offered);
    assert!(asked.answer.unwrap().certified);
    assert!(asked.walks >= 1, "walks: {}", asked.walks);
}

/// A generation whose last update failed keeps its predecessor's membership. It
/// offers nothing, so its readers walk (and, in the service, see the failure).
#[test]
fn a_failed_update_offers_no_listing() {
    let checkout = Checkout::new();
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    assert!(ask(&workspace, project.root()).offered);

    let failed =
        workspace.failed_update_for_test(std::io::Error::other("injected"), &BTreeSet::new());
    assert!(failed.has_update_failure());
    let asked = ask(&failed, project.root());
    assert!(!asked.offered);
    assert!(asked.walks >= 1, "walks: {}", asked.walks);
}

/// A listed manifest that is gone from the disk is membership drift that no
/// retry can clear: refused before any fill, without spending the retry.
#[test]
fn a_deleted_listed_manifest_is_refused_before_the_fill_without_a_retry() {
    let checkout = Checkout::new();
    checkout.write("module/pom.xml", &pom("module", None, &["lib-b"]));
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    assert!(ask(&workspace, project.root()).answer.unwrap().certified);

    std::fs::remove_file(checkout.root.join("module/pom.xml")).unwrap();
    let asked = ask(&workspace, project.root());
    assert!(matches!(
        asked.answer,
        Err(SelectionRefused::StaleMembership)
    ));
    assert!(asked.retry_left, "the refusal does not spend the retry");
    assert_eq!(asked.walks, 0);

    // The next update_paths republishes the listing without the manifest.
    let updated = workspace.update(&BTreeSet::new());
    assert!(ask(&updated, project.root()).answer.unwrap().certified);
}

/// A manifest replaced by a link inside the workspace after the update is
/// still reported as an omission that could hide a manifest. The fallback
/// walk excludes the link; Git walking differs (#19461).
#[cfg(unix)]
#[test]
fn a_manifest_replaced_by_a_link_is_an_omission() {
    let checkout = Checkout::new();
    // A malformed gitfile stops discovery at this fixture, even under an
    // ancestor repository, without changing process-wide Git settings.
    checkout.write(".git", "fixture discovery boundary\n");
    assert!(git2::Repository::discover(&checkout.root).is_err());
    checkout.write("module/pom.xml", &pom("module", None, &[]));
    // Not a manifest name, so nothing lists it as one.
    checkout.write("other-pom.xml", &pom("elsewhere", None, &["lib-b"]));
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    let before = ask(&workspace, project.root()).answer.unwrap();
    assert!(before.certified);
    assert_eq!(coordinates(&before).len(), 1);
    assert!(coordinates(&before).iter().any(|id| id.contains("lib-a")));
    assert!(!coordinates(&before).iter().any(|id| id.contains("lib-b")));

    std::fs::remove_file(checkout.root.join("module/pom.xml")).unwrap();
    std::os::unix::fs::symlink(
        checkout.root.join("other-pom.xml"),
        checkout.root.join("module/pom.xml"),
    )
    .unwrap();
    let answer = ask(&workspace, project.root()).answer.unwrap();
    assert!(!answer.complete && !answer.certified, "{answer:?}");
    assert!(failure_names(&answer).contains(&"listing_omitted"));
    // The fallback walk excludes the alias; Git walking admits it (#19461).
    assert!(!coordinates(&answer).iter().any(|id| id.contains("lib-b")));
    let walked = ask_by_walking(&checkout.config.jvm, project.as_ref());
    assert_eq!(coordinates(&answer), coordinates(&walked));
}

/// Git walking admits an in-tree file alias, while the pinned Manual listing
/// must exclude the reclassified manifest and report the omission (#19461).
#[cfg(unix)]
#[test]
#[hardwon("#19430: Git and fallback walks differ for a symlinked manifest")]
fn a_manifest_replaced_by_a_link_in_git_is_an_omission() {
    let checkout = Checkout::new();
    let repo = git2::Repository::init(&checkout.root).unwrap();
    checkout.write("module/pom.xml", &pom("module", None, &[]));
    checkout.write("other-pom.xml", &pom("elsewhere", None, &["lib-b"]));
    // Track fixture files so host-wide Git excludes cannot change the listing.
    let mut index = repo.index().unwrap();
    for path in ["pom.xml", "App.java", "module/pom.xml", "other-pom.xml"] {
        index.add_path(Path::new(path)).unwrap();
    }
    index.write().unwrap();
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    let before = ask(&workspace, project.root()).answer.unwrap();
    assert!(before.certified);
    assert_eq!(coordinates(&before).len(), 1);
    assert!(coordinates(&before).iter().any(|id| id.contains("lib-a")));
    assert!(!coordinates(&before).iter().any(|id| id.contains("lib-b")));

    std::fs::remove_file(checkout.root.join("module/pom.xml")).unwrap();
    std::os::unix::fs::symlink(
        checkout.root.join("other-pom.xml"),
        checkout.root.join("module/pom.xml"),
    )
    .unwrap();
    let answer = ask(&workspace, project.root()).answer.unwrap();
    assert!(!answer.complete && !answer.certified, "{answer:?}");
    assert!(failure_names(&answer).contains(&"listing_omitted"));
    assert_eq!(coordinates(&answer), coordinates(&before));
    let walked = ask_by_walking(&checkout.config.jvm, project.as_ref());
    let walked_coordinates = coordinates(&walked);
    assert_eq!(walked_coordinates.len(), 2, "{walked_coordinates:?}");
    assert!(walked_coordinates.iter().any(|id| id.contains("lib-a")));
    assert!(walked_coordinates.iter().any(|id| id.contains("lib-b")));
}

/// A local parent the child names, that is a file now but was not listed at the
/// last update, leaves the selection incomplete: the child was read without
/// its properties and managed versions.
#[test]
fn a_parent_created_since_the_update_leaves_the_selection_incomplete() {
    let checkout = Checkout::new();
    checkout.write(
        "module/pom.xml",
        &pom("module", Some("../parent/pom.xml"), &["lib-b"]),
    );
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    let before = ask(&workspace, project.root()).answer.unwrap();
    assert!(
        !failure_names(&before).contains(&"listing_omitted"),
        "a parent that is nowhere on disk is an ordinary outside parent"
    );

    checkout.write("parent/pom.xml", &pom("parent", None, &[]));
    let answer = ask(&workspace, project.root()).answer.unwrap();
    assert!(!answer.complete && !answer.certified, "{answer:?}");
    assert!(failure_names(&answer).contains(&"listing_omitted"));

    // After update_paths the parent is listed, and the selection is whole.
    let updated = workspace.update(&BTreeSet::new());
    let answer = ask(&updated, project.root()).answer.unwrap();
    assert!(!failure_names(&answer).contains(&"listing_omitted"));
}

/// A project with missing revision build authority keeps its walks: the pinned
/// pair does not describe what it reads.
#[test]
fn a_missing_revision_project_keeps_its_walk() {
    let checkout = Checkout::new();
    let project = checkout.manual_project();
    let listing = project.all_files_with_omissions().unwrap();
    let config = JvmAnalyzerConfig::default();
    assert!(
        manifest_scope_from(
            project.as_ref(),
            &config,
            &ListingSource::Retained(listing.clone())
        )
        .reads_retained_listing()
    );
    let missing_revision = FileSetProject::new(project.root(), Vec::<PathBuf>::new())
        .with_missing_revision_build_authority();
    assert!(
        !manifest_scope_from(
            &missing_revision,
            &config,
            &ListingSource::Retained(listing)
        )
        .reads_retained_listing()
    );
}

/// The retained path publishes no project-read receipt for the listing. What
/// keeps a recorded answer honest is replay: the lookup key re-asks the
/// authority of the head and compares the answer digest. A head whose
/// membership gained a manifest must not confirm the answer recorded before.
#[test]
#[hardwon("#17715: a dependency-selection replay re-walked the workspace during read verification")]
fn replay_after_an_update_that_changes_membership_does_not_return_the_old_answer() {
    use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
    use brokk_bifrost_analysis::analyzer::read_verification::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
    };
    use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;

    let checkout = Checkout::new();
    let project = checkout.manual_project();
    let generation = checkout.build(project.clone());
    let analyzer = generation.analyzer();
    let question = analyzer.external_selection_authorities()[0]
        .questions()
        .into_iter()
        .find(|question| question.kind == ExternalSelectionQuestionKind::Dependencies)
        .unwrap();
    let recorded = digest(&ask(&generation, project.root()));
    let key = ReadKey::Lookup {
        kind: LookupKind::ExternalSelection,
        question: LookupQuestion::ExternalSelection {
            question_digest: question.digest,
        },
        digest: StableDigest::from_array(recorded),
    };
    let zero = StableDigest::from_array([0; 32]);
    let inputs = HeadInputs {
        models: zero,
        policy_semantic_hash: zero,
        policy_source: zero,
        configuration: zero,
        epoch: zero,
    };
    let verify = |head: &WorkspaceAnalyzer| {
        let (unchanged, walks) = measure_workspace_walks(project.root(), || {
            verify_read_set(
                head,
                &ChangedFacts::without_base(),
                &inputs,
                std::slice::from_ref(&key),
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
            .is_unchanged()
        });
        (unchanged, walks)
    };
    let (unchanged, walks) = verify(&generation);
    assert!(unchanged);
    assert_eq!(
        walks, 0,
        "a replay reads the generation's retained listing instead of walking"
    );

    checkout.write("module/pom.xml", &pom("module", None, &["lib-b"]));
    let successor = generation.update(&BTreeSet::new());
    let (unchanged, walks) = verify(&successor);
    assert!(
        !unchanged,
        "the successor's membership changes the answer, so the key is stale"
    );
    assert_eq!(walks, 0);
}

/// A request reading the pinned generation's listing must answer per-file
/// ignore observations from the rules recorded with that listing. Delegating
/// them to the live project re-observed ignore inputs and walked the workspace
/// whenever the retained matcher receipt was no longer reusable (aged, racy or
/// invalidated), which made `workspace_template_listing` walk under load.
#[test]
#[hardwon(
    "#20157: a pinned Manual listing re-observed live ignore rules while publishing its file set"
)]
fn reading_the_pinned_generation_listing_never_reobserves_live_ignore_rules() {
    let checkout = Checkout::new();
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    let view = brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(
        workspace.analyzer(),
    );
    // The pinned listing is self-sufficient. Make the raw project unable to
    // answer from its retained matcher without a fresh walk.
    project.invalidate_cached_file_listing();
    let receipts_before =
        brokk_bifrost_core::analyzer::project_reads::file_set_receipt_call_count();
    let (files, walks) = measure_workspace_walks(project.root(), || {
        view.all_files_shared()
            .expect("the generation listing is available")
    });
    assert!(
        brokk_bifrost_core::analyzer::project_reads::file_set_receipt_call_count()
            > receipts_before,
        "the request published its file-set receipt"
    );
    assert!(!files.is_empty(), "the fixture lists workspace files");
    assert_eq!(walks, 0);
}

/// A checkout whose `.bifrostignore` excludes both an analyzable source and a
/// `Language::None` manifest, which the listing still holds.
fn checkout_with_ignored_files() -> Checkout {
    let checkout = Checkout::new();
    checkout.write(".bifrostignore", "Hidden.java\nignored/\n");
    checkout.write("Hidden.java", "class Hidden {}");
    checkout.write("Kept.java", "class Kept {}");
    checkout.write("ignored/pom.xml", &pom("ignored", None, &[]));
    checkout.write("ignored/Gone.java", "class Gone {}");
    checkout
}

fn listed(files: &BTreeSet<ProjectFile>, names: &[&str]) -> BTreeSet<ProjectFile> {
    let picked = files
        .iter()
        .filter(|file| names.iter().any(|name| file.rel_path() == Path::new(name)))
        .cloned()
        .collect::<BTreeSet<_>>();
    assert_eq!(picked.len(), names.len(), "the listing holds {names:?}");
    picked
}

/// The generation's listing keeps `.bifrostignore`-excluded paths, so the
/// per-file decisions the pinned view answers must be the ones that listing was
/// selected with, for the whole listing and for any subset of it, and the
/// file-set receipt published from them must match the live project's.
#[test]
#[hardwon(
    "#20216: generation facade fabricated unignored decisions for .bifrostignore-excluded files"
)]
fn the_pinned_generation_view_answers_the_ignore_decisions_it_was_selected_with() {
    let checkout = checkout_with_ignored_files();
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    let view = brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(
        workspace.analyzer(),
    );
    let files = view.all_files_shared().unwrap();
    let subset = listed(
        &files,
        &["Hidden.java", "ignored/pom.xml", "Kept.java", "pom.xml"],
    );
    let mut ignored_somewhere = false;
    for set in [&*files, &subset] {
        let got = view.ignore_observation_for_files(set).unwrap();
        let want = project.ignore_observation_for_files(set).unwrap();
        ignored_somewhere |= want.ignored.iter().any(|ignored| *ignored);
        assert_eq!(got.ignored, want.ignored);
        assert_eq!(got.selected, want.selected);
        assert_eq!(
            format!("{:?}", got.rules_evidence),
            format!("{:?}", want.rules_evidence)
        );
        assert_eq!(
            format!("{:?}", file_set_receipt(&*view, set)),
            format!("{:?}", file_set_receipt(&*project, set))
        );
    }
    assert!(ignored_somewhere, "the fixture ignores listed files");
    let (_, published) = capture_published_inventory_reads(|| view.all_files_shared());
    let (_, expected) = capture_published_inventory_reads(|| project.all_files_shared());
    assert_eq!(format!("{published:?}"), format!("{expected:?}"));
}

#[test]
#[hardwon(
    "#20216: generation retained stale ignore decisions after a manifest-only ignore rule change"
)]
fn manifest_only_ignore_rule_change_refreshes_generation() {
    let checkout = Checkout::new();
    checkout.write(".bifrostignore", "# initially unignored\n");
    let project = checkout.manual_project();
    let mut workspace = checkout.build(project.clone());
    for (rules, ignored) in [("pom.xml\n", true), ("# unignored again\n", false)] {
        checkout.write(".bifrostignore", rules);
        assert!(
            workspace.revalidate_listing_membership().unwrap(),
            "ignore evidence changed"
        );
        workspace = workspace.update(&BTreeSet::new());
        assert!(!workspace.has_update_failure());
        let view =
            brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(
                workspace.analyzer(),
            );
        let files = view.all_files_shared().unwrap();
        let manifest = listed(&files, &["pom.xml"]);
        let got = view.ignore_observation_for_files(&manifest).unwrap();
        let want = project.ignore_observation_for_files(&manifest).unwrap();
        assert_eq!(want.ignored, [ignored]);
        assert_eq!(got.ignored, want.ignored);
        assert_eq!(got.selected, want.selected);
        assert_eq!(
            format!("{:?}", got.rules_evidence),
            format!("{:?}", want.rules_evidence)
        );
        assert_eq!(
            format!("{:?}", file_set_receipt(&*view, &manifest)),
            format!("{:?}", file_set_receipt(&*project, &manifest))
        );
    }
}

/// The pinned view keeps #20157's guarantee when the rules ignore listed
/// files: no walk, and the ignored files are still reported as ignored.
#[test]
#[hardwon(
    "#20216: generation facade fabricated unignored decisions for .bifrostignore-excluded files"
)]
fn the_pinned_generation_view_reports_ignored_files_without_walking() {
    let checkout = checkout_with_ignored_files();
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    let view = brokk_bifrost_analysis::analyzer::workspace::generation_dependency_discovery_project(
        workspace.analyzer(),
    );
    let files = view.all_files_shared().unwrap();
    project.invalidate_cached_file_listing();
    let (observation, walks) = measure_workspace_walks(project.root(), || {
        view.ignore_observation_for_files(&files).unwrap()
    });
    assert_eq!(walks, 0);
    let ignored = files
        .iter()
        .zip(&observation.ignored)
        .filter(|(_, ignored)| **ignored)
        .map(|(file, _)| file.rel_path().to_path_buf())
        .collect::<Vec<_>>();
    assert_eq!(
        ignored,
        [
            PathBuf::from("Hidden.java"),
            PathBuf::from("ignored/Gone.java"),
            PathBuf::from("ignored/pom.xml"),
        ]
    );
    assert!(
        observation
            .selected
            .iter()
            .all(|file| !ignored.contains(&file.rel_path().to_path_buf()))
    );
}

/// A directory above a listed manifest replaced by a link inside the workspace
/// hides the manifest from a walk; the selection must not certify the link
/// target's manifest in its place.
#[cfg(unix)]
#[test]
fn a_directory_above_a_manifest_replaced_by_a_link_is_an_omission() {
    let checkout = Checkout::new();
    checkout.write("module/pom.xml", &pom("module", None, &[]));
    // A directory the ignore rules hide, so a walk lists none of its files.
    checkout.write(".gitignore", "hidden/\n");
    checkout.write("hidden/pom.xml", &pom("hidden", None, &["lib-b"]));
    let project = checkout.manual_project();
    assert!(
        !project
            .all_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path().starts_with("hidden")),
        "the fixture's target directory is not listed"
    );
    let workspace = checkout.build(project.clone());
    assert!(ask(&workspace, project.root()).answer.unwrap().certified);

    std::fs::remove_dir_all(checkout.root.join("module")).unwrap();
    std::os::unix::fs::symlink(checkout.root.join("hidden"), checkout.root.join("module")).unwrap();
    let answer = ask(&workspace, project.root()).answer.unwrap();
    assert!(!answer.complete && !answer.certified, "{answer:?}");
    assert!(failure_names(&answer).contains(&"listing_omitted"));
    assert!(!coordinates(&answer).iter().any(|id| id.contains("lib-b")));
    let walked = ask_by_walking(&checkout.config.jvm, project.as_ref());
    assert_eq!(coordinates(&answer), coordinates(&walked));
}

/// The classification is part of the validated capture: a manifest replaced by
/// a link to an identical file between the selection and its validation is
/// drift that only update_paths clears, with no retry.
#[cfg(unix)]
#[test]
fn a_link_made_between_selection_and_validation_is_membership_drift() {
    use super::verified_selection::verify_dependencies_with_evidence;
    let checkout = Checkout::new();
    let project = checkout.manual_project();
    let listing = project.all_files_with_omissions().unwrap();
    let config = checkout.config.jvm.clone();
    let question =
        brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestion::for_jvm(
            &config,
        )
        .remove(0);
    let retry = SelectionRetry::default();
    let manifest = checkout.root.join("pom.xml");
    let identical = checkout.root.join("identical-pom.xml");
    let attempts = std::sync::atomic::AtomicUsize::new(0);
    let answer = verify_dependencies_with_evidence(
        &config,
        project.as_ref(),
        &ListingSource::Retained(listing),
        &question,
        &retry,
        || {
            attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::fs::copy(&manifest, &identical).unwrap();
            std::fs::remove_file(&manifest).unwrap();
            std::os::unix::fs::symlink(&identical, &manifest).unwrap();
        },
    );
    assert!(matches!(answer, Err(SelectionRefused::StaleMembership)));
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(retry.retry(), "the refusal does not spend the retry");
}

/// With discovery disabled the selection reads no manifest, so a listed
/// manifest that is gone changes nothing: the configured dependencies answer,
/// as a walk would answer.
#[test]
fn a_vanished_manifest_does_not_refuse_a_selection_that_reads_none() {
    let mut checkout = Checkout::new();
    checkout.config.jvm.dependency_discovery.mode =
        brokk_bifrost_core::analyzer::config::JvmDependencyDiscoveryMode::Disabled;
    checkout.config.jvm.external_dependencies.coordinates = vec![
        brokk_bifrost_core::analyzer::config::JvmMavenCoordinate::new(
            "com.example".to_owned(),
            "lib-a".to_owned(),
            "1".to_owned(),
        ),
    ];
    checkout.write("module/pom.xml", &pom("module", None, &["lib-b"]));
    let project = checkout.manual_project();
    let workspace = checkout.build(project.clone());
    std::fs::remove_file(checkout.root.join("module/pom.xml")).unwrap();
    let asked = ask(&workspace, project.root());
    assert!(asked.offered);
    let answer = asked
        .answer
        .expect("answers from the configured dependencies");
    assert!(answer.complete, "{answer:?}");
    assert_eq!(asked.walks, 0);
}
