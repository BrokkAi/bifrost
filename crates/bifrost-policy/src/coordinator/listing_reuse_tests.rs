//! #14587: a warm request on an unchanged workspace reuses every language's
//! analyzed-file listing instead of deriving it again.
//!
//! Each test runs requests the way MCP does: one long-lived analyzer on a
//! persisted store, and a fresh per-request clone for each request
//! (`WorkspaceQueryScope::with_context`). Counters are read around each
//! request: cold listing derivations per language, and the store calls that
//! check parsed-blob membership.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer;
use brokk_bifrost_analysis::analyzer::read_verification::ChangedDelta;
use brokk_bifrost_analysis::analyzer::{
    AnalyzerConfig, AnalyzerQueryContext, AnalyzerQueryScope, FilesystemProject, Language, Project,
    ProjectFile, ReadLedger, WorkspaceAnalyzer,
};
use brokk_bifrost_core::path_normalization::NormalizePath;
use brokk_bifrost_test_macros::hardwon;

use super::{
    PolicyEvaluationInput, PolicyEvaluationOptions, evaluate_policy_inputs_for_host_session,
};
use crate::finding::PolicyRunCompletion;
use crate::inline_project::run_git;
use crate::suppression::PolicyEvaluationDate;
use crate::write_policy_json;

fn listing_policy() -> String {
    r#"(policy
  :schema-version 1
  :id "test.listing"
  :name "Listing test"
  :message "Avoid target"
  :severity warning
  :analysis
    (analysis
      :type match
      :selector
        (rql :schema-version 1
          (language typescript (function :name "target")))))"#
        .to_owned()
}

const LANGUAGES: [Language; 3] = [Language::TypeScript, Language::Python, Language::Rust];

/// One request's counters, taken as deltas around the request.
#[derive(Debug, Default)]
struct RequestCounts {
    /// Cold `analyzed_live_files` derivations (request-memo misses) per language.
    cold_derivations: BTreeMap<Language, usize>,
    /// Calls that checked parsed-blob membership in the store.
    store_calls: usize,
}

impl RequestCounts {
    fn cold(&self, language: Language) -> usize {
        self.cold_derivations.get(&language).copied().unwrap_or(0)
    }

    fn total_cold(&self) -> usize {
        self.cold_derivations.values().sum()
    }
}

fn multi_analyzer(host: &WorkspaceAnalyzer) -> &MultiAnalyzer {
    (host.analyzer() as &dyn std::any::Any)
        .downcast_ref::<MultiAnalyzer>()
        .expect("host session analyzer is a multi-analyzer")
}

fn reset_counters(host: &WorkspaceAnalyzer) {
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        host.store().expect("persisted host store").as_ref(),
    )
    .take_parsed_blob_membership_calls_for_test();
    for delegate in multi_analyzer(host).delegates().values() {
        delegate
            .analyzer()
            .test_hooks()
            .reset_analyzed_listing_cold_derivation_count_for_test();
    }
}

fn take_counts(host: &WorkspaceAnalyzer) -> RequestCounts {
    RequestCounts {
        cold_derivations: multi_analyzer(host)
            .delegates()
            .iter()
            .map(|(language, delegate)| {
                (
                    *language,
                    delegate
                        .analyzer()
                        .test_hooks()
                        .analyzed_listing_cold_derivation_count_for_test(),
                )
            })
            .collect(),
        store_calls: brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            host.store().expect("persisted host store").as_ref(),
        )
        .take_parsed_blob_membership_calls_for_test(),
    }
}

fn canonical_report_bytes(outcome: &super::PolicyBatchOutcome) -> Vec<u8> {
    let mut output = Vec::new();
    write_policy_json(
        outcome.report(),
        &mut output,
        outcome.max_serialized_report_bytes(),
    )
    .expect("bounded canonical policy report");
    output
}

struct ListingFixture {
    _temp: tempfile::TempDir,
    workspace: PathBuf,
    project: Arc<dyn Project>,
    host: WorkspaceAnalyzer,
    inputs: Vec<PolicyEvaluationInput>,
    options: PolicyEvaluationOptions,
}

fn build_listing_fixture() -> ListingFixture {
    build_listing_fixture_over(|root| Arc::new(FilesystemProject::new(root).expect("host project")))
}

fn build_listing_fixture_over(
    project_for: impl FnOnce(&std::path::Path) -> Arc<dyn Project>,
) -> ListingFixture {
    let temp = tempfile::tempdir().expect("workspace");
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace root");
    // Analyzers canonicalize their root (macOS /private/var, Windows long
    // names), so every fixture path below must use that same spelling.
    let workspace = workspace
        .canonicalize()
        .expect("canonical workspace root")
        .normalize();
    run_git(&workspace, &["init"]);
    run_git(&workspace, &["config", "user.email", "test@example.com"]);
    run_git(&workspace, &["config", "user.name", "Test User"]);
    fs::write(workspace.join("app.ts"), "export function target() {}\n").expect("typescript");
    fs::write(workspace.join("tool.py"), "def helper():\n    pass\n").expect("python");
    fs::create_dir_all(workspace.join("src")).expect("rust source directory");
    fs::write(workspace.join("src/lib.rs"), "pub fn helper() {}\n").expect("rust");
    fs::write(
        workspace.join("Cargo.toml"),
        "[package]\nname = \"listing-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("rust manifest");
    let policy_path = workspace.join("policies/listing.rqlp");
    fs::create_dir_all(policy_path.parent().expect("policy parent")).expect("policy directory");
    fs::write(&policy_path, listing_policy()).expect("policy");
    run_git(&workspace, &["add", "."]);
    run_git(&workspace, &["commit", "-m", "base"]);
    // Create the default workspace-local store directory first and age the
    // fixture out of the listing capture's racy window, so no request
    // re-lists to rebuild the ignore matcher (#15187's class).
    fs::create_dir_all(
        workspace
            .join(brokk_bifrost_core::gitblob::PROJECT_DIR_NAME)
            .join(brokk_bifrost_core::gitblob::CACHE_SUBDIR_NAME),
    )
    .expect("default workspace-local store directory");
    brokk_bifrost_core::analyzer::project::age_ignore_test_inputs(&workspace);

    let project = project_for(workspace.as_path());
    let host = WorkspaceAnalyzer::build_persisted(Arc::clone(&project), AnalyzerConfig::default())
        .expect("host analyzer");
    let inputs = [PolicyEvaluationInput::workspace_file(PathBuf::from(
        "policies/listing.rqlp",
    ))]
    .into_iter()
    .collect();
    let options = PolicyEvaluationOptions::new(
        PolicyEvaluationDate::from_ymd(2026, 7, 27).expect("fixed test date"),
    );
    ListingFixture {
        _temp: temp,
        workspace,
        project,
        host,
        inputs,
        options,
    }
}

/// One request through a fresh per-request clone of `host`, the shape MCP
/// gives every query: the clone keeps the snapshot's shared caches but starts
/// a new request-scoped `QueryReadCache`.
fn request<T>(
    host: &WorkspaceAnalyzer,
    body: impl FnOnce(&WorkspaceAnalyzer) -> T,
) -> (T, RequestCounts) {
    let request_host = host.clone();
    let context = Arc::new(AnalyzerQueryContext::root());
    // Query registration requires the context to be current, as the MCP
    // WorkspaceQueryScope establishes before it begins the query.
    let attribution = context.enter();
    reset_counters(&request_host);
    request_host.begin_query(&context);
    let answer = body(&request_host);
    request_host.end_query(&context);
    drop(attribution);
    let counts = take_counts(&request_host);
    (answer, counts)
}

fn typescript_files(host: &WorkspaceAnalyzer) -> Vec<ProjectFile> {
    host.analyzer()
        .analyzed_files_for_language(Language::TypeScript)
}

fn names(files: &[ProjectFile]) -> Vec<String> {
    files
        .iter()
        .map(|file| file.rel_path().to_string_lossy().replace('\\', "/"))
        .collect()
}

impl ListingFixture {
    fn evaluate_request(&self) -> (super::PolicyBatchOutcome, RequestCounts) {
        let (outcome, counts) = request(&self.host, |host| {
            evaluate_policy_inputs_for_host_session(
                &self.workspace,
                &self.inputs,
                host,
                &self.options,
                None,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .expect("host policy evaluation")
        });
        assert_eq!(outcome.report().runs().len(), 1, "{:?}", outcome.report());
        assert_eq!(
            outcome.report().runs()[0].completion(),
            &PolicyRunCompletion::Complete
        );
        assert_eq!(outcome.report().runs()[0].findings().len(), 1);
        (outcome, counts)
    }

    /// A second analyzer on the same workspace and store, standing for another
    /// process that shares the cache.
    fn second_handle(&self) -> WorkspaceAnalyzer {
        WorkspaceAnalyzer::build_persisted(Arc::clone(&self.project), AnalyzerConfig::default())
            .expect("second analyzer on the shared store")
    }

    fn blob_key(
        &self,
        rel_path: &str,
        storage_language: &str,
    ) -> brokk_bifrost_core::gitblob::BlobKey {
        let oid =
            brokk_bifrost_core::gitblob::working_tree_file_oid(&self.workspace.join(rel_path))
                .expect("hash fixture file")
                .expect("fixture file exists");
        brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, storage_language)
    }
}

/// M0: on an unchanged workspace, request 2 derives no language's listing and
/// asks the store exactly once (the fence for every language), answers
/// byte-identically, and every later listing read in the request is a memo hit.
#[test]
fn warm_request_reuses_every_language_listing() {
    let fixture = build_listing_fixture();
    let fallback_before =
        brokk_bifrost_analysis::analyzer::i_analyzer::read_attribution_fallback_count();

    let (first_outcome, first) = fixture.evaluate_request();
    let (second_outcome, second) = fixture.evaluate_request();

    assert_eq!(
        canonical_report_bytes(&first_outcome),
        canonical_report_bytes(&second_outcome),
        "an unchanged workspace answers both requests byte-identically"
    );
    for language in LANGUAGES {
        assert_eq!(
            first.cold(language),
            1,
            "request 1 derives the {language:?} listing once: {first:?}"
        );
    }
    assert_eq!(
        second.total_cold(),
        0,
        "request 2 reuses every listing: {second:?}"
    );
    assert_eq!(
        second.store_calls, 1,
        "request 2 asks the store once, for every language together: {second:?}"
    );

    // Within one request, the first hit seeds the delegates: any later listing
    // read, including the two a full `ChangedDelta::between` makes per
    // language, is a memo hit that asks the store nothing.
    let ((files_a, files_b, delta), third) = request(&fixture.host, |host| {
        let files_a = host.analyzer().analyzed_files();
        let files_b = host.analyzer().analyzed_files();
        let delta = ChangedDelta::between(host, host);
        (files_a, files_b, delta)
    });
    assert_eq!(files_a, files_b);
    assert_eq!(names(&files_a), ["app.ts", "src/lib.rs", "tool.py"]);
    assert!(delta.is_complete());
    assert_eq!(delta.changed_path_count(), 0);
    assert_eq!(third.total_cold(), 0, "{third:?}");
    assert_eq!(third.store_calls, 1, "{third:?}");

    assert_eq!(
        fallback_before,
        brokk_bifrost_analysis::analyzer::i_analyzer::read_attribution_fallback_count(),
        "listing reads stay attributed to a request ledger"
    );
}

/// Another process withdrew a blob the retained listing names. The fence must
/// notice, so the next request drops the file as a cold derivation would.
#[hardwon("#14587: a retained listing kept naming a blob another handle withdrew (#14901 review)")]
#[test]
fn a_withdrawn_listed_blob_leaves_the_listing_on_the_next_request() {
    let fixture = build_listing_fixture();
    let (before, _) = request(&fixture.host, typescript_files);
    assert_eq!(names(&before), ["app.ts"]);
    let (warm, counts) = request(&fixture.host, typescript_files);
    assert_eq!(warm, before);
    assert_eq!(counts.total_cold(), 0, "{counts:?}");

    let other = fixture.second_handle();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        other.store().expect("second handle store").as_ref(),
    )
    .mark_parsed_blob_incomplete_for_test(&fixture.blob_key("app.ts", "typescript:ts"));

    let (after, counts) = request(&fixture.host, typescript_files);
    assert_eq!(names(&after), Vec::<String>::new());
    assert_eq!(counts.cold(Language::TypeScript), 1, "{counts:?}");
    assert_eq!(counts.cold(Language::Python), 0, "{counts:?}");

    // The refilled (now empty) listing is retained again.
    let (again, counts) = request(&fixture.host, typescript_files);
    assert!(again.is_empty());
    assert_eq!(counts.total_cold(), 0, "{counts:?}");
}

/// Another process published a blob the retained listing had omitted, at the
/// same generation. The fence queries omitted candidates too, so the next
/// request lists the file as a cold derivation would.
#[hardwon(
    "#14587: a retained listing kept omitting a blob another handle published (#14901 review)"
)]
#[test]
fn a_blob_published_for_an_omitted_candidate_joins_the_listing() {
    let fixture = build_listing_fixture();
    let other = fixture.second_handle();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        other.store().expect("second handle store").as_ref(),
    )
    .mark_parsed_blob_incomplete_for_test(&fixture.blob_key("app.ts", "typescript:ts"));
    let (omitting, _) = request(&fixture.host, typescript_files);
    assert!(omitting.is_empty());
    let (warm, counts) = request(&fixture.host, typescript_files);
    assert!(warm.is_empty());
    assert_eq!(counts.total_cold(), 0, "{counts:?}");

    // Opening the workspace again parses and publishes the missing blob.
    let _republished = fixture.second_handle();

    let (after, counts) = request(&fixture.host, typescript_files);
    assert_eq!(names(&after), ["app.ts"]);
    assert_eq!(counts.cold(Language::TypeScript), 1, "{counts:?}");
}

/// One language's store generation rotates. That language fails closed and
/// refills by itself; its siblings keep their retained listings.
#[test]
fn a_rotated_language_fails_alone() {
    let fixture = build_listing_fixture();
    request(&fixture.host, |host| host.analyzer().analyzed_files());
    let (_, warm) = request(&fixture.host, |host| host.analyzer().analyzed_files());
    assert_eq!(warm.total_cold(), 0, "{warm:?}");

    fixture
        .host
        .store()
        .expect("host store")
        .ensure_language_epoch_value("python", "rotated by another handle")
        .expect("rotate the python generation");

    let ((files, delta), counts) = request(&fixture.host, |host| {
        (
            host.analyzer().analyzed_files(),
            ChangedDelta::between(host, host),
        )
    });
    assert!(counts.cold(Language::Python) >= 1, "{counts:?}");
    assert_eq!(counts.cold(Language::TypeScript), 0, "{counts:?}");
    assert_eq!(counts.cold(Language::Rust), 0, "{counts:?}");
    assert_eq!(
        names(&files),
        ["app.ts", "src/lib.rs"],
        "the rotated language lists nothing it cannot prove"
    );
    assert!(
        !delta.is_complete(),
        "the rotated language is reported missing, not empty"
    );
}

/// A language that listed no key at all (TypeScript's TSX storage language
/// holds no file here) is still fenced: its rotation retires the listing.
#[test]
fn a_rotated_storage_language_without_a_listed_key_retires_the_listing() {
    let fixture = build_listing_fixture();
    request(&fixture.host, |host| host.analyzer().analyzed_files());
    let (_, warm) = request(&fixture.host, |host| host.analyzer().analyzed_files());
    assert_eq!(warm.total_cold(), 0, "{warm:?}");

    fixture
        .host
        .store()
        .expect("host store")
        .ensure_language_epoch_value("typescript:tsx", "rotated by another handle")
        .expect("rotate the tsx generation");

    let (files, counts) = request(&fixture.host, |host| host.analyzer().analyzed_files());
    assert_eq!(counts.cold(Language::TypeScript), 1, "{counts:?}");
    assert_eq!(counts.cold(Language::Python), 0, "{counts:?}");
    assert_eq!(names(&files), ["app.ts", "src/lib.rs", "tool.py"]);
}

/// `update` advances the analyzer; the new snapshot lists the added file and
/// then reuses its own listing.
#[test]
fn an_added_file_is_listed_and_then_reused() {
    let fixture = build_listing_fixture();
    request(&fixture.host, |host| host.analyzer().analyzed_files());
    let added = fixture.workspace.join("extra.py");
    fs::write(&added, "def extra():\n    pass\n").expect("added python file");
    let updated = fixture.host.update(&BTreeSet::from([ProjectFile::new(
        fixture.workspace.clone(),
        PathBuf::from("extra.py"),
    )]));

    let (files, cold) = request(&updated, |host| host.analyzer().analyzed_files());
    assert_eq!(
        names(&files),
        ["app.ts", "extra.py", "src/lib.rs", "tool.py"]
    );
    assert_eq!(cold.cold(Language::Python), 1, "{cold:?}");
    let (again, warm) = request(&updated, |host| host.analyzer().analyzed_files());
    assert_eq!(again, files);
    assert_eq!(warm.total_cold(), 0, "{warm:?}");
}

/// Another request published a listing between this request's probe and its
/// acquisition, and the store moved on after that request's membership read.
/// A listing this request did not derive is fenced before it is adopted.
#[hardwon(
    "#14587: a request adopted a listing another request published without checking it against the store (review)"
)]
#[test]
fn a_listing_published_by_another_request_is_fenced_before_adoption() {
    let fixture = build_listing_fixture();
    let cold_host =
        WorkspaceAnalyzer::build_persisted(Arc::clone(&fixture.project), AnalyzerConfig::default())
            .expect("cold persisted host");
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        fixture
            .second_handle()
            .store()
            .expect("second handle store")
            .as_ref(),
    )
    .mark_parsed_blob_incomplete_for_test(&fixture.blob_key("app.ts", "typescript:ts"));
    // A cold snapshot, so this request's probe finds nothing to validate.
    let other_request = cold_host.clone();
    let project = Arc::clone(&fixture.project);
    multi_analyzer(&cold_host).set_before_listing_fill_hook_for_test(move || {
        // The other request retains a listing that omits app.ts ...
        let (stale, _) = request(&other_request, typescript_files);
        assert!(stale.is_empty());
        // ... and then another process publishes app.ts's blob.
        WorkspaceAnalyzer::build_persisted(project, AnalyzerConfig::default())
            .expect("republishing analyzer");
    });

    let (files, _) = request(&cold_host, typescript_files);
    assert_eq!(names(&files), ["app.ts"]);
}

/// Every memo hit in a request replays the retained receipt: a second policy
/// unit's ledger names what the first unit's does.
#[test]
fn a_second_ledger_in_a_warm_request_records_the_full_receipt() {
    let fixture = build_listing_fixture();
    request(&fixture.host, |host| host.analyzer().analyzed_files());

    let ((first, second), counts) = request(&fixture.host, |host| {
        let record = || {
            let ledger = Arc::new(ReadLedger::new());
            let _scope = AnalyzerQueryScope::with_read_ledger(host.analyzer(), Arc::clone(&ledger));
            host.analyzer().analyzed_files();
            format!("{:?}", ledger.keys())
        };
        (record(), record())
    });
    assert_eq!(counts.total_cold(), 0, "{counts:?}");
    assert_eq!(first, second, "both units' ledgers hold the same reads");
    assert!(
        first.len() > 400,
        "the ledger holds the derivation's reads, not just three scopes: {first}"
    );
}

/// A workspace whose C# file has an undecided conditional branch: the #16598
/// shape, where deriving the C# file listing used to record an unseen-branch
/// gap on an unrelated request.
fn build_undecided_csharp_listing_fixture() -> (tempfile::TempDir, PathBuf, WorkspaceAnalyzer) {
    let temp = tempfile::tempdir().expect("workspace");
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace root");
    let workspace = workspace
        .canonicalize()
        .expect("canonical workspace root")
        .normalize();
    run_git(&workspace, &["init"]);
    run_git(&workspace, &["config", "user.email", "test@example.com"]);
    run_git(&workspace, &["config", "user.name", "Test User"]);
    fs::create_dir_all(workspace.join("src")).expect("rust source directory");
    fs::write(
        workspace.join("src/lib.rs"),
        "pub fn compute() -> i32 {\n    23\n}\n",
    )
    .expect("rust source");
    fs::write(
        workspace.join("Conditional.cs"),
        "#if EARLY\nclass Hidden { }\n#else\nclass Visible { }\n#endif\n",
    )
    .expect("csharp source");
    run_git(&workspace, &["add", "."]);
    run_git(&workspace, &["commit", "-m", "base"]);
    fs::create_dir_all(
        workspace
            .join(brokk_bifrost_core::gitblob::PROJECT_DIR_NAME)
            .join(brokk_bifrost_core::gitblob::CACHE_SUBDIR_NAME),
    )
    .expect("default workspace-local store directory");
    brokk_bifrost_core::analyzer::project::age_ignore_test_inputs(&workspace);
    let project: Arc<dyn Project> =
        Arc::new(FilesystemProject::new(workspace.clone()).expect("host project"));
    let host = WorkspaceAnalyzer::build_persisted(project, AnalyzerConfig::default())
        .expect("host analyzer");
    (temp, workspace, host)
}

/// A file-path listing is membership only: deriving the C# analyzed-file
/// listing inside a request records no `csharp_conditional_branch_unseen`
/// obligation (#16598).
///
/// The listing stays request-owned regardless: `listing_retention` refuses a
/// configured-parse-variant language, so C# re-derives its listing per request
/// by design and this pins the captured read, not cross-request retention.
#[test]
#[hardwon(
    "#16598: deriving the C# analyzed-file listing recorded an unseen-branch gap on an unrelated request"
)]
fn csharp_listing_records_membership_without_conditional_gap() {
    let (_temp, _workspace, host) = build_undecided_csharp_listing_fixture();
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(host.analyzer());
    let files = host
        .analyzer()
        .analyzed_files_for_language(Language::CSharp);
    assert_eq!(names(&files), ["Conditional.cs"], "{files:?}");
    let gaps = scope.captured_read_incompleteness();
    assert!(
        gaps.is_empty(),
        "a file-path listing must not carry the C# conditional gap: {gaps:?}"
    );
}

/// A listing asked for a language the workspace does not install yet must
/// verify while that language is absent and invalidate when it appears.
///
/// The absent language cannot name its own scope key: that key would carry the
/// unattested identity, so every later revision would refuse the unit (#16598
/// review). One attested scope over the requested and installed sets folds the
/// whole installed content and changes when the requested delegate appears.
#[test]
#[hardwon("#16598: listing for an absent requested language made the unit unverifiable (review)")]
fn absent_requested_language_listing_verifies_then_invalidates_when_it_appears() {
    use brokk_bifrost_analysis::analyzer::ChangedFacts;
    use brokk_bifrost_analysis::analyzer::ReadKey;
    use brokk_bifrost_analysis::analyzer::content_identity::WorkspaceContentIdentity;
    use brokk_bifrost_analysis::analyzer::read_verification::{
        HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict, verify_read_set,
    };
    use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;

    let temp = tempfile::tempdir().expect("workspace");
    let workspace = temp.path().join("workspace");
    fs::create_dir_all(workspace.join("src")).expect("rust source directory");
    let workspace = workspace
        .canonicalize()
        .expect("canonical workspace root")
        .normalize();
    fs::write(
        workspace.join("src/lib.rs"),
        "pub fn value() -> i32 {\n    1\n}\n",
    )
    .expect("rust source");
    let project: Arc<dyn Project> =
        Arc::new(FilesystemProject::new(workspace.clone()).expect("host project"));
    let base =
        WorkspaceAnalyzer::build_persisted(project, AnalyzerConfig::default()).expect("base");
    let (files, ledger) =
        brokk_bifrost_analysis::analyzer::capture_query_reads(base.analyzer(), || {
            base.analyzer()
                .analyzed_files_for_languages(&[Language::Rust, Language::CSharp])
        });
    assert_eq!(names(&files), ["src/lib.rs"], "{files:?}");
    let reads = ledger.keys();
    let scope_keys: Vec<&ReadKey> = reads
        .iter()
        .filter(|key| matches!(key, ReadKey::Scope { .. }))
        .collect();
    assert!(
        scope_keys.iter().any(|key| matches!(
            key,
            ReadKey::Scope { languages, .. } if languages.contains(&Language::CSharp)
        )),
        "the listing must name the requested C# scope: {scope_keys:?}"
    );
    assert!(
        scope_keys.iter().all(|key| match key {
            ReadKey::Scope { identity, .. } => {
                *identity != WorkspaceContentIdentity::unattested()
            }
            _ => true,
        }),
        "no listing scope may carry the unattested identity: {scope_keys:?}"
    );

    let zero = StableDigest::sha256(b"unused verifier inputs");
    let inputs = HeadInputs {
        models: zero,
        policy_semantic_hash: zero,
        policy_source: zero,
        configuration: zero,
        epoch: zero,
    };
    let unchanged = verify_read_set(
        &base,
        &ChangedFacts::between(&base, &base),
        &inputs,
        &reads,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    assert!(matches!(unchanged, ReadVerdict::Unchanged), "{unchanged:?}");

    fs::write(
        workspace.join("Conditional.cs"),
        "#if EARLY\nclass Hidden { }\n#else\nclass Visible { }\n#endif\n",
    )
    .expect("csharp source");
    let head_project: Arc<dyn Project> =
        Arc::new(FilesystemProject::new(workspace.clone()).expect("head project"));
    let head =
        WorkspaceAnalyzer::build_persisted(head_project, AnalyzerConfig::default()).expect("head");
    let changed = verify_read_set(
        &head,
        &ChangedFacts::between(&base, &head),
        &inputs,
        &reads,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    let ReadVerdict::Changed(changed) = changed else {
        panic!("a new C# delegate must invalidate the listing: {changed:?}");
    };
    assert!(
        matches!(changed.key, ReadKey::Scope { .. }),
        "the changed input is the listing scope: {changed:?}"
    );
}
