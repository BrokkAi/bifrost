//! Refusal after listing must withdraw the content behind a warm policy unit.
use super::*;
use brokk_bifrost_analysis::analyzer::{
    AnalyzerConfig, FilesystemProject, Language, Project, ProjectFile,
};
use brokk_bifrost_core::analyzer::project::{
    AsProject, ObservedWorkspaceFileListing, SharedWorkspaceFileListing, WorkspaceFileOmission,
    WorkspaceFileOmissionReason,
};
use brokk_bifrost_test_macros::hardwon;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

// This wrapper keeps the filesystem project's persistent store and source
// authority while varying only the files and omission evidence it publishes.
struct ListingProject {
    delegate: FilesystemProject,
    omissions: Vec<WorkspaceFileOmission>,
    hide: BTreeSet<PathBuf>,
    project_reads: brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot,
}

impl ListingProject {
    fn new(root: &Path, omissions: Vec<WorkspaceFileOmission>, hide: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            delegate: FilesystemProject::new(root.to_path_buf()).unwrap(),
            omissions,
            hide: hide.iter().map(PathBuf::from).collect(),
            project_reads: Default::default(),
        })
    }

    fn selected(&self, mut files: BTreeSet<ProjectFile>) -> BTreeSet<ProjectFile> {
        files.retain(|file| !self.hide.contains(file.rel_path()));
        files
    }
}

impl Project for ListingProject {
    fn project_read_slot(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot> {
        Some(&self.project_reads)
    }
    fn install_read_recorder(
        &self,
        capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
    ) -> bool {
        self.delegate.install_read_recorder(capability.clone());
        self.project_reads.install(capability);
        true
    }
    fn root(&self) -> &Path {
        self.delegate.root()
    }
    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.delegate.analyzer_languages())
    }
    fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _read = self.project_reads.inventory(self.as_project());
        self.delegate.all_files().map(|files| self.selected(files))
    }
    fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _read = brokk_bifrost_core::analyzer::project_reads::listing_read(self);
        self.delegate
            .analyzable_files(language)
            .map(|files| self.selected(files))
    }
    fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
        let _read = self.project_reads.path(self.as_project(), path);
        if self.hide.contains(path) {
            None
        } else {
            self.delegate.file_by_rel_path(path)
        }
    }
    fn all_files_with_omissions(&self) -> std::io::Result<SharedWorkspaceFileListing> {
        let _read = self.project_reads.inventory(self.as_project());
        let listing = self.delegate.all_files_with_omissions()?;
        let mut omissions = listing.omissions().as_ref().clone();
        omissions.extend(self.omissions.iter().cloned());
        Ok(SharedWorkspaceFileListing::from_parts(
            Arc::new(self.selected(listing.files().as_ref().clone())),
            Arc::new(omissions),
            Arc::clone(listing.aliases()),
        ))
    }
    fn all_files_with_ignore_observation_for(
        &self,
        additional: &BTreeSet<ProjectFile>,
    ) -> std::io::Result<ObservedWorkspaceFileListing> {
        let _read = self.project_reads.inventory(self.as_project());
        let mut observed = self
            .delegate
            .all_files_with_ignore_observation_for(additional)?;
        let mut omissions = observed.listing.omissions().as_ref().clone();
        omissions.extend(self.omissions.iter().cloned());
        observed.listing = SharedWorkspaceFileListing::from_parts(
            Arc::new(self.selected(observed.listing.files().as_ref().clone())),
            Arc::new(omissions),
            Arc::clone(observed.listing.aliases()),
        );
        observed.omission_digest = None;
        Ok(observed)
    }
    fn bind_listing(
        &self,
        listing: &SharedWorkspaceFileListing,
    ) -> std::io::Result<ObservedWorkspaceFileListing> {
        let observed = self.all_files_with_ignore_observation()?;
        if observed.listing == *listing {
            Ok(observed)
        } else {
            Err(std::io::Error::other("listing changed"))
        }
    }
}

fn omission(path: &str, reason: WorkspaceFileOmissionReason) -> WorkspaceFileOmission {
    WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: path.into(),
        reason,
        bounded: None,
    }
}

/// A global exactly-one assertion over `query`.
fn exactly_one_policy(query: &str) -> String {
    format!(
        r#"(policy
      :schema-version 1 :id "test.listing-omission" :name "one target"
      :message "unexpected target count" :severity warning
      :analysis (analysis :type assertion
        (bind :name fns :query
          (rql :schema-version 1 {query}))
        (group :name by-kind :by (fns.kind)
          (aggregate :name total :op count))
        (assert :group by-kind :value total :cardinality (exactly 1))))"#
    )
}

/// Write `files` into a fresh git repository and return its canonical root.
fn fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for (relative, source) in files {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, source).unwrap();
    }
    crate::inline_project::run_git(&root, &["init"]);
    crate::inline_project::run_git(&root, &["config", "user.email", "test@example.com"]);
    crate::inline_project::run_git(&root, &["config", "user.name", "Test User"]);
    crate::inline_project::run_git(&root, &["add", "."]);
    crate::inline_project::run_git(&root, &["commit", "-m", "fixture"]);
    (temp, root)
}

fn evaluate_exactly_one(
    root: &Path,
    workspace: &WorkspaceAnalyzer,
    query: &str,
    incremental: bool,
) -> PolicyBatchOutcome {
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("policies/listing-omission.rqlp"),
        exactly_one_policy(query),
    );
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options =
        crate::test_support::evaluation_options("2026-11-24").with_incremental(incremental);
    evaluate_policy_inputs_with_analyzer(
        root,
        std::slice::from_ref(&input),
        workspace,
        &flow,
        &options,
        None,
        &budget,
    )
    .unwrap()
}

fn source_refusal_messages(run: &PolicyRun) -> Vec<String> {
    run.diagnostics()
        .iter()
        .filter(|diagnostic| {
            matches!(
                diagnostic.code(),
                PolicyDiagnosticCode::CodeQuery { code }
                    if code.raw_code()
                        == brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::SourceAdmissionRefused
            )
        })
        .map(|diagnostic| diagnostic.message().to_owned())
        .collect()
}

fn assert_inconclusive_with_refusal(run: &PolicyRun, names: &[&str]) {
    assert!(
        !run.completion().is_complete(),
        "the run must not certify a complete answer: {run:?}"
    );
    assert!(
        run.findings().is_empty(),
        "the omitted target cannot be reported: {run:?}"
    );
    let messages = source_refusal_messages(run);
    assert!(
        !messages.is_empty(),
        "the run must report the listing omission: {run:?}"
    );
    for name in names {
        assert!(
            messages.iter().any(|message| message.contains(name)),
            "the refusal must name {name}: {messages:?}"
        );
    }
}

#[test]
#[hardwon(
    "#15969: a persisted policy unit must not retain a source withdrawn by a newly reported omission"
)]
fn persisted_absence_policy_rechecks_a_new_listing_omission() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::write(root.join("keep.py"), "def target():\n    pass\n").unwrap();
    std::fs::write(root.join("device.py"), "def target():\n    pass\n").unwrap();
    crate::inline_project::run_git(&root, &["init"]);
    crate::inline_project::run_git(&root, &["config", "user.email", "test@example.com"]);
    crate::inline_project::run_git(&root, &["config", "user.name", "Test User"]);
    crate::inline_project::run_git(&root, &["add", "keep.py", "device.py"]);
    crate::inline_project::run_git(&root, &["commit", "-m", "fixture"]);

    // A normal portable filename models the reserved path so this exercises
    // the same withdrawal on every host without creating a Windows device name.
    let project = |omissions, hide_device| {
        let hide: &[&str] = if hide_device { &["device.py"] } else { &[] };
        ListingProject::new(&root, omissions, hide)
    };
    let build = |omissions, hide_device| {
        WorkspaceAnalyzer::build_persisted(
            project(omissions, hide_device),
            AnalyzerConfig::default(),
        )
        .unwrap()
    };
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("policies/omission.rqlp"),
        r#"(policy
          :schema-version 1 :id "test.omission-replay" :name "one target"
          :message "unexpected target count" :severity warning
          :analysis (analysis :type assertion
            (bind :name fns :query
              (rql :schema-version 1 (language python (function :name "target"))))
            (group :name by-kind :by (fns.kind)
              (aggregate :name total :op count))
            (assert :group by-kind :value total :cardinality (exactly 1))))"#,
    );
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = crate::test_support::evaluation_options("2026-11-24");
    let evaluate = |workspace: &WorkspaceAnalyzer, options: &PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            &root,
            std::slice::from_ref(&input),
            workspace,
            &flow,
            options,
            None,
            &budget,
        )
        .unwrap()
    };

    let omitted = || {
        vec![WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: "device.py".into(),
            reason: WorkspaceFileOmissionReason::NotSupplied,
            bounded: None,
        }]
    };
    // First model an old silent omission, with exactly the same selected
    // files and bytes as the new listing. The omission alone changes identity.
    let silent = build(vec![], true);
    let silent_identity = silent.analyzer().workspace_content_identity().unwrap();
    drop(silent);
    let now_reported = build(omitted(), true);
    assert_ne!(
        silent_identity,
        now_reported
            .analyzer()
            .workspace_content_identity()
            .unwrap()
    );
    assert!(!now_reported.analyzer().indexed_source_files().complete);
    drop(now_reported);

    // In the discriminating case the old generation admitted both files.
    let old = build(vec![], false);
    let old_identity = old.analyzer().workspace_content_identity().unwrap();
    let original = evaluate(&old, &options);
    let run = &original.report().runs()[0];
    assert!(run.completion().is_complete(), "old listing: {run:?}");
    assert_eq!(
        run.findings().len(),
        1,
        "two targets violate exactly one: {run:?}"
    );
    assert!(
        brokk_bifrost_analysis::test_support::cache_row_count(&root, "policy_units") > 0,
        "the old answer must actually publish persisted policy units"
    );
    drop(old);
    let old_reopened = build(vec![], false);
    let old_replayed = evaluate(&old_reopened, &options);
    assert!(
        old_replayed.incremental().unwrap().reused_units() > 0,
        "positive control must replay the old persisted unit"
    );
    assert_eq!(old_replayed.report().runs()[0].findings().len(), 1);
    drop(old_reopened);

    let reopened = build(omitted(), true);
    assert_ne!(
        old_identity,
        reopened.analyzer().workspace_content_identity().unwrap()
    );
    let listing = reopened
        .analyzer()
        .generation_membership()
        .listing()
        .unwrap();
    assert_eq!(listing.omissions().as_ref(), &omitted());
    assert!(!reopened.analyzer().indexed_source_files().complete);
    let warm = evaluate(&reopened, &options);
    drop(reopened);

    // A separate in-memory analyzer store cannot hydrate any policy, ICFG,
    // definition, or source product from the old persistent store.
    let fresh = WorkspaceAnalyzer::build_ephemeral_footgun(
        project(omitted(), true),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let reference = evaluate(&fresh, &options.clone().with_incremental(false));
    let warm_run = &warm.report().runs()[0];
    let fresh_run = &reference.report().runs()[0];
    assert_eq!(
        serde_json::to_vec(&(warm_run.completion(), warm_run.findings())).unwrap(),
        serde_json::to_vec(&(fresh_run.completion(), fresh_run.findings())).unwrap(),
        "reopened persisted policy must match a fresh evaluation: warm={warm_run:?}; fresh={fresh_run:?}"
    );
    assert!(
        fresh_run.findings().is_empty(),
        "withdrawn source changes the policy result: {fresh_run:?}"
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#14723: a warm policy evaluation replayed a path whose live OID was refused")]
fn incremental_contained_refusal_withdraws_primed_policy_result() {
    use crate::inline_project::InlineTestProject;
    use std::os::unix::fs::symlink;
    let fixture = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("victim.py", "def target():\n    return 1\n")
        .file("healthy.py", "def target():\n    return 1\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        fixture.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("policies/contained.rqlp"),
        r#"(policy
      :schema-version 1 :id "test.contained" :name "target" :message "target" :severity warning
      :analysis (analysis :type match :selector
        (rql :schema-version 1 (language python (function :name "target")))))"#,
    );
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = crate::test_support::evaluation_options("2026-11-24");
    let evaluate = |workspace: &WorkspaceAnalyzer, options: &PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            fixture.root(),
            std::slice::from_ref(&input),
            workspace,
            &flow,
            options,
            None,
            &budget,
        )
        .unwrap()
    };
    let first = evaluate(&workspace, &options);
    assert_eq!(first.report().runs()[0].findings().len(), 2);
    assert!(first.report().runs()[0].completion().is_complete());
    let warm = evaluate(&workspace, &options);
    assert_eq!(warm.report().runs()[0].findings().len(), 2);
    // Narrowing by a healthy sibling must retain the refused in-scope path's gap.
    let mut scoped_options = options.clone();
    scoped_options.set_scope_override(Some(Some(
        crate::scope::parse_policy_scope_document(
            r#"{"schema_version":1,"scopes":[{"path":"healthy.py","reason":"exclude sibling","exclude_roots":true}]}"#,
        )
        .unwrap(),
    )));
    let scoped_before = evaluate(&workspace, &scoped_options);
    let scoped_run = &scoped_before.report().runs()[0];
    assert!(scoped_run.completion().is_complete());
    assert_eq!(scoped_run.findings().len(), 1);
    assert_eq!(scoped_run.findings()[0].primary().path(), "victim.py");
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(
        outside.path().join("victim.py"),
        "def outside():\n    return 2\n",
    )
    .unwrap();
    let victim = fixture.file("victim.py");
    let swap = victim.abs_path();
    let target = outside.path().join("victim.py");
    brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::before_next_captured_selection(
        move || {
            std::fs::remove_file(&swap).unwrap();
            symlink(&target, &swap).unwrap();
        },
    );
    let refused = workspace.update(&std::collections::BTreeSet::from([victim.clone()]));
    let inventory = refused.analyzer().indexed_source_files();
    let denials = refused.analyzer().selected_path_evidence_denials();
    assert!(
        denials
            .iter()
            .any(|(_, file)| file.rel_path() == std::path::Path::new("victim.py")),
        "late refusal retains a path witness: {denials:?}; inventory: {inventory:?}"
    );
    assert!(!inventory.complete);
    let query =
        brokk_bifrost_rql::CodeQuery::from_sexp("(language python (function :name \"target\"))")
            .unwrap();
    let gaps = brokk_bifrost_rql::structural::plan_refused_source_gaps(
        refused.analyzer(),
        &query.plan,
        |_| true,
        None,
    );
    assert!(
        !gaps.diagnostics.is_empty(),
        "path-only RQL refusal gap: {gaps:?}"
    );
    let after = evaluate(&refused, &options);
    let run = &after.report().runs()[0];
    assert!(
        !run.completion().is_complete(),
        "refusal cannot certify a complete policy result: {run:?}"
    );
    assert!(
        run.findings()
            .iter()
            .all(|finding| finding.primary().path() != "victim.py")
    );
    assert!(
        run.findings()
            .iter()
            .all(|finding| finding.primary().path() != "outside.py")
    );
    let scoped_after = evaluate(&refused, &scoped_options);
    let scoped_run = &scoped_after.report().runs()[0];
    assert!(
        !scoped_run.completion().is_complete(),
        "an in-scope denial stays incomplete when another admitted file is excluded: {scoped_run:?}"
    );
    assert!(scoped_run.findings().is_empty());
}

#[test]
#[hardwon(
    "#17169: a NotSupplied listing omission let a global exactly-one assertion report complete"
)]
fn listing_omission_makes_a_global_exactly_one_assertion_inconclusive() {
    let python_query = r#"(language python (function :name "target"))"#;
    let global_query = r#"(function :name "target")"#;
    let python = "def target():\n    pass\n";
    let typescript = "export function target(): void {}\n";
    let omitted = |path: &str, reason| vec![omission(path, reason)];

    // The defect: one visible target, one target hidden by a `NotSupplied`
    // listing row, and a global exactly-one assertion that certified the
    // count it could not see. The reopened persisted analyzer must give the
    // same answer as a fresh ephemeral one.
    let (_devices, devices_root) = fixture(&[("keep.py", python), ("device.py", python)]);
    let old = WorkspaceAnalyzer::build_persisted(
        ListingProject::new(&devices_root, vec![], &[]),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let old_outcome = evaluate_exactly_one(&devices_root, &old, python_query, true);
    let old_run = &old_outcome.report().runs()[0];
    assert!(
        old_run.completion().is_complete(),
        "a complete two-target listing violates exactly one: {old_run:?}"
    );
    assert_eq!(
        old_run.findings().len(),
        1,
        "two visible targets violate exactly one: {old_run:?}"
    );
    drop(old);
    let reopened = WorkspaceAnalyzer::build_persisted(
        ListingProject::new(
            &devices_root,
            omitted("device.py", WorkspaceFileOmissionReason::NotSupplied),
            &["device.py"],
        ),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let warm_outcome = evaluate_exactly_one(&devices_root, &reopened, python_query, true);
    drop(reopened);
    let warm_run = &warm_outcome.report().runs()[0];
    assert_inconclusive_with_refusal(warm_run, &["device.py"]);

    let fresh = WorkspaceAnalyzer::build_ephemeral_footgun(
        ListingProject::new(
            &devices_root,
            omitted("device.py", WorkspaceFileOmissionReason::NotSupplied),
            &["device.py"],
        ),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let fresh_outcome = evaluate_exactly_one(&devices_root, &fresh, python_query, false);
    let fresh_run = &fresh_outcome.report().runs()[0];
    assert_inconclusive_with_refusal(fresh_run, &["device.py"]);
    assert!(
        fresh_run.work().scanned_files() > 0,
        "the production evaluation must actually run: {fresh_run:?}"
    );
    assert_eq!(
        serde_json::to_vec(&(
            fresh_run.completion(),
            fresh_run.findings(),
            fresh_run.diagnostics(),
        ))
        .unwrap(),
        serde_json::to_vec(&(
            warm_run.completion(),
            warm_run.findings(),
            warm_run.diagnostics(),
        ))
        .unwrap(),
        "the reopened persisted run must agree with a fresh run: warm={warm_run:?}; fresh={fresh_run:?}"
    );

    // Control: two visible targets with no omission still reports the
    // violation, and the production path ran.
    let (_two, two_root) = fixture(&[("keep.py", python), ("other.py", python)]);
    let two = WorkspaceAnalyzer::build_ephemeral_footgun(
        ListingProject::new(&two_root, vec![], &[]),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let two_outcome = evaluate_exactly_one(&two_root, &two, python_query, false);
    let two_run = &two_outcome.report().runs()[0];
    assert!(
        two_run.completion().is_complete(),
        "a complete two-target listing is complete: {two_run:?}"
    );
    assert_eq!(
        two_run.findings().len(),
        1,
        "two visible targets violate exactly one: {two_run:?}"
    );
    assert!(
        two_run.work().scanned_files() > 0,
        "the control must execute the query: {two_run:?}"
    );

    // Control: one visible target with no omission is complete and clean.
    let (_one, one_root) = fixture(&[("keep.py", python)]);
    let one = WorkspaceAnalyzer::build_ephemeral_footgun(
        ListingProject::new(&one_root, vec![], &[]),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let one_outcome = evaluate_exactly_one(&one_root, &one, python_query, false);
    let one_run = &one_outcome.report().runs()[0];
    assert!(
        one_run.completion().is_complete(),
        "a complete one-target listing is complete: {one_run:?}"
    );
    assert!(
        one_run.findings().is_empty(),
        "one target satisfies exactly one: {one_run:?}"
    );
    assert!(
        one_run.work().scanned_files() > 0,
        "the control must execute the query: {one_run:?}"
    );

    // A Python query is complete when the omitted path can only hide a
    // TypeScript source.
    let (_cross, cross_root) = fixture(&[("keep.py", python), ("device.ts", typescript)]);
    let cross = WorkspaceAnalyzer::build_ephemeral_footgun(
        ListingProject::new(
            &cross_root,
            omitted("device.ts", WorkspaceFileOmissionReason::NotSupplied),
            &["device.ts"],
        ),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let cross_outcome = evaluate_exactly_one(&cross_root, &cross, python_query, false);
    let cross_run = &cross_outcome.report().runs()[0];
    assert!(
        cross_run.completion().is_complete(),
        "a TypeScript omission is outside a Python seed: {cross_run:?}"
    );
    assert!(
        cross_run.findings().is_empty(),
        "one visible Python target satisfies exactly one: {cross_run:?}"
    );
    assert!(
        cross_run.work().scanned_files() > 0,
        "the control must execute the query: {cross_run:?}"
    );

    // The same omission covers a language-less seed, which selects every
    // language.
    let language_less = WorkspaceAnalyzer::build_ephemeral_footgun(
        ListingProject::new(
            &cross_root,
            omitted("device.ts", WorkspaceFileOmissionReason::NotSupplied),
            &["device.ts"],
        ),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let language_less_outcome =
        evaluate_exactly_one(&cross_root, &language_less, global_query, false);
    let language_less_run = &language_less_outcome.report().runs()[0];
    assert_inconclusive_with_refusal(language_less_run, &["device.ts"]);

    // A walk error may hide source anywhere under the unentered directory, so
    // it is a global gap that no seed language or `where` scope narrows.
    let (_walk, walk_root) = fixture(&[("keep.py", python), ("subdir/device.py", python)]);
    let walk = WorkspaceAnalyzer::build_ephemeral_footgun(
        ListingProject::new(
            &walk_root,
            omitted("subdir", WorkspaceFileOmissionReason::WalkError),
            &["subdir/device.py"],
        ),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let walk_outcome = evaluate_exactly_one(&walk_root, &walk, python_query, false);
    let walk_run = &walk_outcome.report().runs()[0];
    assert_inconclusive_with_refusal(walk_run, &["subdir"]);
}

#[test]
#[hardwon("#17352: an unentered non-UTF-8 directory must remain relevant to policy evaluation")]
fn non_utf8_directory_omission_withholds_policy() {
    let (_temp, root) = fixture(&[("keep.py", "def target():\n    pass\n")]);
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        ListingProject::new(
            &root,
            vec![omission(
                "subdir",
                WorkspaceFileOmissionReason::NonUtf8Directory,
            )],
            &[],
        ),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let outcome = evaluate_exactly_one(
        &root,
        &workspace,
        r#"(language python (function :name "target"))"#,
        false,
    );
    let run = &outcome.report().runs()[0];
    assert_inconclusive_with_refusal(run, &["subdir"]);
}

#[test]
fn sources_projection_evaluates_its_domain_and_fails_closed_on_real_omissions() {
    use brokk_bifrost_core::analyzer::project::FileSetProject;

    let global_query = r#"(function :name "target")"#;
    let python = "def target():\n    pass\n";
    let (_temp, root) = fixture(&[("keep.py", python), ("other.py", python)]);
    // A `--sources` request constructs an isolated projection from the named
    // files and records its own selection as one root `NotSelected` row.
    let projection = |omissions: Vec<WorkspaceFileOmission>| {
        Arc::new(
            FileSetProject::from_listing(root.clone(), [PathBuf::from("keep.py")], omissions)
                .with_live_sources_subset(),
        )
    };
    let selected = WorkspaceAnalyzer::build_ephemeral_footgun(
        projection(vec![WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::new(),
            reason: WorkspaceFileOmissionReason::NotSelected,
            bounded: None,
        }]),
        AnalyzerConfig::default(),
    )
    .unwrap();
    // The domain is the projection: the unselected second target is not in it.
    assert_eq!(
        selected
            .analyzer()
            .analyzed_files()
            .iter()
            .map(|file| file.rel_path().to_path_buf())
            .collect::<Vec<_>>(),
        [PathBuf::from("keep.py")]
    );
    let query = brokk_bifrost_rql::CodeQuery::from_sexp(global_query).unwrap();
    let response = brokk_bifrost_rql::structural::execute_workspace_request(
        &selected,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().expect("ordinary result");
    // The answer states the frame it was drawn from, not a whole-workspace one.
    assert_eq!(
        result.session_subset,
        Some(brokk_bifrost_analysis::analyzer::SubsetCoverage { files: 1 }),
        "{result:#?}"
    );
    // The policy run evaluates the same selected domain: one target satisfies
    // exactly one, and the selection's own root row is not a source gap.
    let outcome = evaluate_exactly_one(&root, &selected, global_query, false);
    let run = &outcome.report().runs()[0];
    assert!(run.completion().is_complete(), "{run:#?}");
    assert!(run.findings().is_empty(), "{run:#?}");

    // Every real omission inside the selection still fails closed.
    let refused = WorkspaceAnalyzer::build_ephemeral_footgun(
        projection(vec![WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("keep.py"),
            reason: WorkspaceFileOmissionReason::WalkError,
            bounded: None,
        }]),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let refused_outcome = evaluate_exactly_one(&root, &refused, global_query, false);
    let refused_run = &refused_outcome.report().runs()[0];
    assert!(!refused_run.completion().is_complete(), "{refused_run:#?}");
    assert!(
        refused_run
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.message().contains("keep.py")),
        "{refused_run:#?}"
    );

    // A known-path row for a path the root did not supply stays a real hidden
    // source, not selection metadata.
    let unsupplied = WorkspaceAnalyzer::build_ephemeral_footgun(
        projection(vec![
            WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::from("ghost.py"),
                reason: WorkspaceFileOmissionReason::NotSupplied,
                bounded: None,
            },
            WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::NotSelected,
                bounded: None,
            },
        ]),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let unsupplied_outcome = evaluate_exactly_one(&root, &unsupplied, global_query, false);
    let unsupplied_run = &unsupplied_outcome.report().runs()[0];
    assert!(
        !unsupplied_run.completion().is_complete(),
        "{unsupplied_run:#?}"
    );
    assert!(
        unsupplied_run
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.message().contains("ghost.py")),
        "{unsupplied_run:#?}"
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#20816: scoped policies retain non-exact known-path omission evidence")]
fn non_exact_listing_omissions_follow_native_scope() {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::symlink;
    struct Case<'a> {
        omitted: PathBuf,
        allow_eilseq: bool,
        checks: &'a [(&'a str, bool)],
    }
    let cases = [
        Case {
            omitted: PathBuf::from(r"a\b.js"),
            allow_eilseq: false,
            checks: &[("vendor", false), ("a", false)],
        },
        Case {
            omitted: PathBuf::from(r"sub/a\b.js"),
            allow_eilseq: false,
            checks: &[("vendor", false), ("sub", true)],
        },
        Case {
            omitted: PathBuf::from(std::ffi::OsString::from_vec(b"bad\xff.js".to_vec())),
            allow_eilseq: true,
            checks: &[("vendor", false)],
        },
    ];
    for Case {
        omitted,
        allow_eilseq,
        checks,
    } in cases
    {
        let (_temp, root) = fixture(&[
            ("healthy.js", "export function target() {}\n"),
            ("vendor/ignored.js", "export function ignored() {}\n"),
        ]);
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("external.js"),
            "export function external() {}\n",
        )
        .unwrap();
        let link = root.join(&omitted);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        match symlink(outside.path().join("external.js"), &link) {
            Ok(()) => {}
            // APFS refuses non-UTF-8 directory entries with EILSEQ (#10379).
            Err(error) if allow_eilseq && error.raw_os_error() == Some(libc::EILSEQ) => continue,
            Err(error) => panic!("create omitted symlink {}: {error}", link.display()),
        }
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(FilesystemProject::new(root.clone()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let input = PolicyEvaluationInput::embedded(
            PolicySourceIdentity::new("policies/omission.rqlp"),
            exactly_one_policy("(function :name \"target\")"),
        );
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        for (exclude, should_complete) in checks {
            let mut options = crate::test_support::evaluation_options("2026-11-24");
            let document = format!(
                r#"{{"schema_version":1,"scopes":[{{"path":"{exclude}","reason":"test exclusion","exclude_roots":true}}]}}"#
            );
            options.set_scope_override(Some(Some(
                crate::scope::parse_policy_scope_document(&document).unwrap(),
            )));
            let outcome = evaluate_policy_inputs_with_analyzer(
                &root,
                std::slice::from_ref(&input),
                &workspace,
                &flow,
                &options,
                None,
                &budget,
            )
            .unwrap();
            let run = &outcome.report().runs()[0];
            assert_eq!(
                run.completion().is_complete(),
                *should_complete,
                "omitted={omitted:?} exclude={exclude}: {run:?}"
            );
            if !should_complete {
                assert!(!source_refusal_messages(run).is_empty(), "{run:?}");
            }
        }
    }
}
