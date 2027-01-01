use super::*;
use crate::finding::PolicyRunScopeKind;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_test_macros::hardwon;
use std::fs;
use std::process::Command;

fn rel(path: &str) -> WorkspaceRelativePath {
    WorkspaceRelativePath::new(path).expect("valid test workspace-relative path")
}

fn eval_options() -> PolicyEvaluationOptions {
    PolicyEvaluationOptions::new(PolicyEvaluationDate::from_ymd(2026, 11, 19).unwrap())
}

fn embedded_input(name: &str, source: &str) -> PolicyEvaluationInput {
    PolicyEvaluationInput::embedded(PolicySourceIdentity::new(name), source)
}

fn run_git_cmd(root: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .expect("git command should spawn");
    assert!(status.success(), "git {args:?} failed");
}

fn init_and_commit_git_repo(root: &Path) {
    run_git_cmd(root, &["init"]);
    run_git_cmd(root, &["config", "user.email", "test@example.com"]);
    run_git_cmd(root, &["config", "user.name", "Test User"]);
    run_git_cmd(root, &["add", "."]);
    run_git_cmd(root, &["commit", "-m", "initial"]);
}

fn build_persisted_workspace(root: &Path) -> WorkspaceAnalyzer {
    let project = Arc::new(
        FilesystemProject::new(root.to_path_buf()).expect("filesystem project should construct"),
    );
    WorkspaceAnalyzer::build_persisted(project, AnalyzerConfig::default())
        .expect("persisted workspace analyzer should build")
}

fn rust_match_target_policy(id: &str) -> String {
    format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Match target"
  :message "Avoid target"
  :severity warning
  :analysis
    (analysis
      :type match
      :selector
        (rql :schema-version 1
          (language rust (function :name "target")))))"#
    )
}

#[test]
fn unprepared_rust_policy_unit_is_refused_and_not_stored() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname=\"policy-test\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();
    init_and_commit_git_repo(root.path());
    let workspace = build_persisted_workspace(root.path());
    let token = CancellationToken::new();
    let pinned = workspace.pin_current_view(&token).unwrap();
    let inputs = [embedded_input(
        "match.rqlp",
        &rust_match_target_policy("test.unprepared"),
    )];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let count = || {
        #[allow(clippy::disallowed_methods)]
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap();
        conn.query_row("SELECT count(*) FROM policy_units", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    let evaluate = |analyzer: &WorkspaceAnalyzer| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            analyzer,
            &flow,
            &eval_options().with_incremental(true),
            None,
            &budget,
        )
    };
    let error = match evaluate(pinned.analyzer()) {
        Ok(_) => panic!("unprepared read-only policy must refuse"),
        Err(error) => error,
    };
    assert!(
        matches!(
            error.kind(),
            PolicyCoordinatorErrorKind::ResolutionNotPrepared { .. }
        ),
        "{error:?}"
    );
    assert_eq!(count(), 0);
    let ready = workspace
        .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
        .unwrap();
    assert!(
        matches!(
            ready,
            brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionEnsureOutcome::Ready(
                _
            )
        ),
        "{ready:?}"
    );
    let outcome = evaluate(&workspace).unwrap();
    let run = run_by_id(outcome.report(), "test.unprepared");
    assert_eq!(run.findings().len(), 1, "{run:#?}");
    assert!(count() > 0, "prepared policy unit must be stored");
}

fn rust_inside_decl_policy(id: &str) -> String {
    format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Match PriceCalculator methods"
  :message "Found PriceCalculator method"
  :severity warning
  :analysis
    (analysis
      :type match
      :selector
        (rql :schema-version 1
          (language rust
            (inside-decl
              (class :name "PriceCalculator" :has (declaration :name "subtotal"))
              (method))))))"#
    )
}

fn rust_per_file_assertion_policy(id: &str) -> String {
    format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Per-file assertion"
  :message "Identifier has value reference"
  :severity warning
  :analysis
    (analysis
      :type assertion
      :subject (rql :schema-version 1 (language rust (identifier :name "x" :capture "site")))
      :asserts [(assert :id no-reads :at "site" :role value_reference :expect none)]))"#,
    )
}

fn rust_nested_except_fallback_policy(id: &str) -> String {
    // Nest the difference on the exclusion side, where it still requires
    // whole-workspace fallback.
    format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Except fallback"
  :message "Non-helper function"
  :severity warning
  :analysis
    (analysis
      :type match
      :selector
        (rql :schema-version 1
          (except
            (language rust (function))
            (except
              (union
                (language rust (function :name "excluded"))
                (language rust (function :name "helper")))
              (where "tests/helpers.rs" (language rust (function :name "helper"))))))))"#
    )
}

fn rust_relational_assertion_policy(id: &str) -> String {
    format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Relational fallback"
  :message "Relational call count"
  :severity warning
  :analysis
    (analysis :type assertion
      (bind :name fns :query (rql :schema-version 1 (language rust (function :name "target"))))
      (group :name by-kind :by (fns.kind)
        (aggregate :name total :op count))
      (assert :group by-kind :value total :cardinality (exactly 0))))"#
    )
}

fn rust_require_both_policy(id: &str) -> String {
    format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Require both"
  :message "Dangerous call with properties config"
  :severity warning
  :analysis
    (analysis
      :type match
      :selector
        (rql :schema-version 1
          (require-both
            :code (language rust (call :callee (name "dangerous")))
            :configuration (configuration-facts :format properties)))))"#
    )
}

fn rust_taint_policy(id: &str) -> String {
    format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Taint fallback"
  :message "Tainted value reaches sink"
  :severity error
  :analysis
    (analysis
      :type taint
      :mode may
      :call-modeling (call-modeling :unmodeled optimistic)
      :sources (endpoint-set :entries [
        (source :id raw-input :display-name "raw input" :categories [input.user]
          :selector (rql :schema-version 1
            (language rust (call :callee (name "source"))))
          :bind return-value :labels [attacker-controlled])])
      :sinks (endpoint-set :entries [
        (sink :id sink :display-name "sink" :categories [data.sensitive]
          :selector (rql :schema-version 1
            (language rust (call :callee (name "sink"))))
          :dangerous-operand (argument :index 0)
          :accepts [attacker-controlled])])))"#
    )
}

fn finding_signatures(run: &PolicyRun) -> Vec<(PolicyFindingId, String, String)> {
    let mut sigs = run
        .findings()
        .iter()
        .map(|f| {
            (
                f.id(),
                f.primary().path().to_owned(),
                f.message().to_owned(),
            )
        })
        .collect::<Vec<_>>();
    sigs.sort();
    sigs
}

fn run_by_id<'a>(report: &'a PolicyReportDocument, id: &str) -> &'a PolicyRun {
    report
        .runs()
        .iter()
        .find(|run| run.policy_id().as_str() == id)
        .unwrap_or_else(|| panic!("missing run for policy `{id}`"))
}

fn assert_selected_findings_match_whole_slice(
    selected: &PolicyRun,
    whole: &PolicyRun,
    roots: &[&str],
) {
    let whole_findings: Vec<_> = whole
        .findings()
        .iter()
        .filter(|finding| roots.contains(&finding.primary().path()))
        .collect();
    assert_eq!(
        serde_json::to_vec(selected.findings()).unwrap(),
        serde_json::to_vec(&whole_findings).unwrap(),
        "all finding JSON, including locations, classification, certainty, and evidence, must match"
    );
}

fn assert_selected_run_matches_whole(selected: &PolicyRun, whole: &PolicyRun) {
    if let Some(scope) = selected
        .scope()
        .filter(|scope| scope.kind() == PolicyRunScopeKind::SelectedRoots)
    {
        let roots: Vec<_> = scope
            .seed_files()
            .iter()
            .map(|path| path.as_str())
            .collect();
        assert_selected_findings_match_whole_slice(selected, whole, &roots);
    } else {
        assert_eq!(
            serde_json::to_vec(selected.findings()).unwrap(),
            serde_json::to_vec(whole.findings()).unwrap()
        );
    }
    assert_eq!(
        serde_json::to_vec(selected.obligations()).unwrap(),
        serde_json::to_vec(whole.obligations()).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(selected.diagnostics()).unwrap(),
        serde_json::to_vec(whole.diagnostics()).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(selected.completion()).unwrap(),
        serde_json::to_vec(whole.completion()).unwrap()
    );
}

#[test]
fn resident_selected_roots_matches_fresh_whole_u_for_eligible_and_falls_back_for_ineligible() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "pub mod pricing;\npub mod taxes;\npub struct PriceCalculator { pub subtotal: i32 }\npub fn target() {}\npub fn helper() {}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/pricing.rs"),
        "use crate::PriceCalculator;\nimpl PriceCalculator { pub fn total(&self) -> i32 { self.subtotal } }\npub fn target() { let x = 1; let _ = x; }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/taxes.rs"),
        "use crate::PriceCalculator;\nimpl PriceCalculator { pub fn tax(&self) -> i32 { self.subtotal } }\npub fn target() {}\n",
    )
    .unwrap();

    let inputs = [
        embedded_input("match.rqlp", &rust_match_target_policy("test.match-target")),
        embedded_input(
            "inside.rqlp",
            &rust_inside_decl_policy("test.match-inside-decl"),
        ),
        embedded_input(
            "assert.rqlp",
            &rust_per_file_assertion_policy("test.assert-per-file"),
        ),
        embedded_input(
            "except.rqlp",
            &rust_nested_except_fallback_policy("test.except-fallback"),
        ),
        embedded_input(
            "rel.rqlp",
            &rust_relational_assertion_policy("test.relational-fallback"),
        ),
    ];

    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let fresh_whole_workspace = build_persisted_workspace(root.path());
    let fresh_whole_flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let fresh_whole = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &fresh_whole_workspace,
        &fresh_whole_flow,
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();

    let resident_workspace = build_persisted_workspace(root.path());
    let resident_flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let selected_options = eval_options().with_resident_selected_roots([rel("src/pricing.rs")]);
    let selected = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &resident_workspace,
        &resident_flow,
        &selected_options,
        None,
        &budget,
    )
    .unwrap();

    // Eligible Match + cross-file inside-decl Match + per-file Assertion:
    // scope is SelectedRoots(["src/pricing.rs"]) and findings equal the
    // src/pricing.rs slice of fresh whole-U.
    for eligible_id in [
        "test.match-target",
        "test.match-inside-decl",
        "test.assert-per-file",
    ] {
        let sel_run = run_by_id(selected.report(), eligible_id);
        let whole_run = run_by_id(fresh_whole.report(), eligible_id);

        assert_eq!(sel_run.completion(), &PolicyRunCompletion::Complete);
        let scope = sel_run.scope().expect("selected run must carry scope");
        assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);
        assert_eq!(scope.seed_files(), &[rel("src/pricing.rs")]);
        assert!(!scope.is_resident_workspace_fallback());

        let expected: Vec<_> = finding_signatures(whole_run)
            .into_iter()
            .filter(|(_, path, _)| path == "src/pricing.rs")
            .collect();
        assert!(
            !expected.is_empty(),
            "test fixture must produce at least one finding in src/pricing.rs for `{eligible_id}`"
        );
        assert_eq!(
            finding_signatures(sel_run),
            expected,
            "selected-roots findings for `{eligible_id}` must match fresh whole-U findings rooted in S"
        );
    }

    // Fallback evaluates whole(U), then fences anchored output to the selected root.
    for fallback_id in ["test.except-fallback", "test.relational-fallback"] {
        let sel_run = run_by_id(selected.report(), fallback_id);
        let whole_run = run_by_id(fresh_whole.report(), fallback_id);

        let scope = sel_run.scope().expect("fallback run must carry scope");
        assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);
        assert_eq!(scope.seed_files(), &[rel("src/pricing.rs")]);
        assert_selected_findings_match_whole_slice(sel_run, whole_run, &["src/pricing.rs"]);
        assert_eq!(sel_run.completion(), whole_run.completion());
    }
}

#[test]
#[hardwon(
    "#15246: selected roots preserve file-keyed call-shape union findings for byte-identical files"
)]
fn resident_selected_roots_call_shape_union_matches_fresh_whole_findings() {
    let root = tempfile::tempdir().unwrap();
    let source = "import math\ndef hyp(a, b):\n    return math.sqrt(a ** 2 + b ** 2)\n";
    fs::write(root.path().join("a.py"), source).unwrap();
    fs::write(root.path().join("b.py"), source).unwrap();
    let policy = r#"(policy :schema-version 1 :id "test.call-shape-union" :name "Call shape" :message "Call shape" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (filter :where ((resolved_external_callee eq "math.sqrt"))
          (union
            (exact-external-callee (call-shape (language python (call :arity 1))))
            (exact-external-callee (call-shape (language python (call :arity 2)))))))))"#;
    let inputs = [embedded_input("call-shape.rqlp", policy)];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let whole_workspace = build_persisted_workspace(root.path());
    let whole = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &whole_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();

    let whole_run = run_by_id(whole.report(), "test.call-shape-union");
    for (selected_paths, selected_names) in [
        (vec!["a.py"], vec!["a.py"]),
        (vec!["a.py", "b.py"], vec!["a.py", "b.py"]),
    ] {
        let selected_workspace = build_persisted_workspace(root.path());
        let selected = evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &selected_workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &eval_options()
                .with_resident_selected_roots(selected_paths.iter().map(|path| rel(path))),
            None,
            &budget,
        )
        .unwrap();
        let selected_run = run_by_id(selected.report(), "test.call-shape-union");
        if selected_names.len() == 2 {
            assert_eq!(
                selected_run.scope().unwrap().kind(),
                PolicyRunScopeKind::SelectedRoots
            );
            assert_selected_run_matches_whole(selected_run, whole_run);
        } else {
            assert_eq!(
                selected_run.scope().unwrap().kind(),
                PolicyRunScopeKind::SelectedRoots
            );
            assert_selected_findings_match_whole_slice(selected_run, whole_run, &selected_names);
        }
        assert!(
            !selected_run.findings().is_empty(),
            "fixture must produce a call finding"
        );
    }
}

#[test]
#[hardwon(
    "#15246: selected-root assertion and Python local-variable union findings match fresh whole JSON"
)]
fn resident_selected_roots_effect_and_uninitialized_unions_match_full_finding_json() {
    let root = tempfile::tempdir().unwrap();
    let source = "def helper(x):\n    return x\n\ndef fetch(url):\n    for _ in [1, 2]:\n        helper(url)\n\ndef uninit(flag):\n    if flag:\n        value = 1\n    return value\n";
    fs::write(root.path().join("a.py"), source).unwrap();
    fs::write(root.path().join("b.py"), source).unwrap();
    let effect = r#"(policy :schema-version 1 :id "test.effect-union" :name "Effect" :message "Effect" :severity warning
      :analysis (analysis :type assertion
        :subject (rql :schema-version 1
          (call-effects (call-shape (union
            (language python (call :arity 1 :capture "site"))
            (language python (call :arity 2 :capture "site"))))))
        :asserts [(assert :id must-declare :at "site" :role declaration_name :expect declaration :cardinality (exactly 1))]))"#;
    let uninitialized = r#"(policy :schema-version 1 :id "test.uninitialized-union" :name "Uninitialized" :message "Uninitialized" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (filter :where ((relation eq undefined_placeholder_variable)
                        (outcome eq may_be_uninitialized) (completeness eq complete))
          (language python (python-uninitialized-variable
            (union (binding-uses (bindings))
                   (occurrences :class reference :role [value_reference receiver_position]))))))))"#;
    let inputs = [
        embedded_input("effect.rqlp", effect),
        embedded_input("uninitialized.rqlp", uninitialized),
    ];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let whole_workspace = build_persisted_workspace(root.path());
    let whole = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &whole_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    for selected_paths in [vec!["a.py"], vec!["a.py", "b.py"]] {
        let selected_workspace = build_persisted_workspace(root.path());
        let selected = evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &selected_workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &eval_options()
                .with_resident_selected_roots(selected_paths.iter().map(|path| rel(path))),
            None,
            &budget,
        )
        .unwrap();
        for id in ["test.effect-union", "test.uninitialized-union"] {
            let selected_run = run_by_id(selected.report(), id);
            let whole_run = run_by_id(whole.report(), id);
            assert_eq!(
                selected_run.scope().unwrap().kind(),
                PolicyRunScopeKind::SelectedRoots,
                "{id}"
            );
            if id == "test.effect-union" {
                assert_eq!(
                    selected_run.scope().unwrap().fallback_origin(),
                    None,
                    "the network-call Assertion subject must not be refused as cross-seed"
                );
            }
            assert!(
                !selected_run.findings().is_empty(),
                "`{id}` fixture must produce non-empty findings so byte-identical parity is non-vacuous; completion={:?}, diagnostics={:?}",
                selected_run.completion(),
                selected_run.diagnostics(),
            );
            if selected_paths.len() == 2 {
                assert_selected_run_matches_whole(selected_run, whole_run);
            } else {
                assert_selected_findings_match_whole_slice(selected_run, whole_run, &["a.py"]);
            }
        }
    }

    fs::write(root.path().join("refused.py"), b"\0").unwrap();
    let refused_workspace = build_persisted_workspace(root.path());
    let refused = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &refused_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("a.py"), rel("refused.py")]),
        None,
        &budget,
    )
    .unwrap();
    let refused_run = run_by_id(refused.report(), "test.uninitialized-union");
    assert!(matches!(
        refused_run.completion(),
        PolicyRunCompletion::Inconclusive { reasons, .. }
            if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
    ));
    assert!(
        refused_run
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.message().contains("refused.py"))
    );
}

#[test]
#[hardwon(
    "#15246: cross-file recursive call-site unions retain whole-workspace findings on selected roots"
)]
fn resident_selected_roots_recursive_call_union_stays_selected_roots_scoped() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='recursion'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub mod a; pub mod b;\n").unwrap();
    fs::write(
        root.path().join("src/a.rs"),
        "pub fn entry(_s: &str) { crate::b::rec(); }\n",
    )
    .unwrap();
    fs::write(root.path().join("src/b.rs"), "pub fn rec() { rec(); }\n").unwrap();
    let policy = r#"(policy :schema-version 1 :id "test.recursive-union" :name "Recursive" :message "Recursive" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (filter :where ((caller_id eq (field callee_id)))
          (call-sites-from :proof proven
            (union (enclosing-decl (language rust (function :visibility public :parameter-type/regex "^&str$")))
                   (callees :depth 2 (enclosing-decl (language rust (function :visibility public :parameter-type/regex "^&str$"))))))))))"#;
    let inputs = [embedded_input("recursive.rqlp", policy)];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let whole_workspace = build_persisted_workspace(root.path());
    let whole = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &whole_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    let selected_workspace = build_persisted_workspace(root.path());
    let selected = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &selected_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("src/b.rs")]),
        None,
        &budget,
    )
    .unwrap();
    let selected_run = run_by_id(selected.report(), "test.recursive-union");
    let whole_run = run_by_id(whole.report(), "test.recursive-union");
    let scope = selected_run.scope().unwrap();
    assert_eq!(
        scope.kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{:?}",
        scope.widened()
    );
    assert!(
        whole_run
            .findings()
            .iter()
            .any(|finding| finding.primary().path() == "src/b.rs")
    );
    assert_eq!(
        serde_json::to_vec(selected_run.findings()).unwrap(),
        serde_json::to_vec(whole_run.findings()).unwrap(),
    );
}

#[test]
fn resident_selected_roots_require_both_counterexample_preserves_whole_u_truth() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"reqboth\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "fn dangerous() {}\npub fn entry() { dangerous(); }\n",
    )
    .unwrap();
    // Operand B lives ONLY outside S!
    fs::write(root.path().join("app.properties"), "debug=true\n").unwrap();

    let inputs = [embedded_input(
        "reqboth.rqlp",
        &rust_require_both_policy("test.require-both"),
    )];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    let whole = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    let selected = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options().with_resident_selected_roots([rel("src/lib.rs")]),
        None,
        &budget,
    )
    .unwrap();

    let whole_run = run_by_id(whole.report(), "test.require-both");
    let sel_run = run_by_id(selected.report(), "test.require-both");
    assert!(
        !whole_run.findings().is_empty(),
        "whole-U require-both must fire when A is in src/lib.rs and B is in app.properties"
    );
    let scope = sel_run
        .scope()
        .expect("require-both must carry fallback scope");
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);
    assert_eq!(scope.seed_files(), &[rel("src/lib.rs")]);
    assert_selected_findings_match_whole_slice(sel_run, whole_run, &["src/lib.rs"]);
    assert_eq!(sel_run.completion(), whole_run.completion());
}

#[test]
fn resident_selected_roots_warm_s1_s2_whole_isolation_and_persistence_guards() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"iso\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub mod s1;\npub mod s2;\n").unwrap();
    fs::write(root.path().join("src/s1.rs"), "pub fn target() {}\n").unwrap();
    fs::write(root.path().join("src/s2.rs"), "pub fn target() {}\n").unwrap();
    init_and_commit_git_repo(root.path());

    let inputs = [embedded_input(
        "match.rqlp",
        &rust_match_target_policy("test.match-target"),
    )];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let warm_workspace = build_persisted_workspace(root.path());
    let warm_flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    let count_rows = |table: &str| -> i64 {
        #[allow(clippy::disallowed_methods)]
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm_workspace.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap();
        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };

    // 1. S1 on a clean persisted store: zero whole-domain unit writes, zero aggregate writes.
    let s1_outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &warm_workspace,
        &warm_flow,
        &eval_options().with_resident_selected_roots([rel("src/s1.rs")]),
        None,
        &budget,
    )
    .unwrap();
    assert_eq!(count_rows("policy_units"), 0);
    assert_eq!(count_rows("policy_evaluations"), 0);
    assert!(s1_outcome.published_snapshot().is_none());
    let s1_run = run_by_id(s1_outcome.report(), "test.match-target");
    assert_eq!(s1_run.findings().len(), 1);
    assert_eq!(s1_run.findings()[0].primary().path(), "src/s1.rs");

    // 2. Disjoint S2 on the SAME warm analyzer/store: zero output mixing, zero store writes.
    let s2_outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &warm_workspace,
        &warm_flow,
        &eval_options().with_resident_selected_roots([rel("src/s2.rs")]),
        None,
        &budget,
    )
    .unwrap();
    assert_eq!(count_rows("policy_units"), 0);
    assert_eq!(count_rows("policy_evaluations"), 0);
    assert!(s2_outcome.published_snapshot().is_none());
    let s2_run = run_by_id(s2_outcome.report(), "test.match-target");
    assert_eq!(s2_run.findings().len(), 1);
    assert_eq!(s2_run.findings()[0].primary().path(), "src/s2.rs");

    // 3. Direct guard checks: SelectedRoots runs never enter exhaustive_run_identities
    //    and head_evaluation_publication refuses any report containing SelectedRoots.
    assert!(
        exhaustive_run_identities(s1_outcome.report().runs()).is_empty(),
        "SelectedRoots runs must never enter exhaustive_run_identities"
    );

    // 4. Positive control: normal whole run on the SAME warm analyzer DOES publish
    //    both policy_units and policy_evaluations, and a diff_base run reuses it.
    let whole_outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &warm_workspace,
        &warm_flow,
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    let units_after_whole = count_rows("policy_units");
    let evals_after_whole = count_rows("policy_evaluations");
    assert!(
        units_after_whole > 0,
        "positive control: whole run must publish policy_units"
    );
    assert!(
        evals_after_whole > 0,
        "positive control: whole run must publish policy_evaluations"
    );
    assert!(whole_outcome.published_snapshot().is_some());
    let whole_run = run_by_id(whole_outcome.report(), "test.match-target");
    assert_eq!(whole_run.findings().len(), 2);

    // Verify diff_base route replays the persisted aggregate evaluation row.
    let diff_outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &warm_workspace,
        &warm_flow,
        &eval_options().with_diff_base("HEAD".to_owned()),
        None,
        &budget,
    )
    .unwrap();
    assert_eq!(
        diff_outcome.incremental().unwrap().base(),
        IncrementalBaseState::Reused
    );

    // 5. Re-run S1 and S2 AFTER the whole run populated the store:
    //    selected runs must NOT read/reuse whole-domain units or write new rows.
    let s1_after = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &warm_workspace,
        &warm_flow,
        &eval_options().with_resident_selected_roots([rel("src/s1.rs")]),
        None,
        &budget,
    )
    .unwrap();
    let s2_after = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &warm_workspace,
        &warm_flow,
        &eval_options().with_resident_selected_roots([rel("src/s2.rs")]),
        None,
        &budget,
    )
    .unwrap();
    assert_eq!(
        finding_signatures(run_by_id(s1_after.report(), "test.match-target")),
        finding_signatures(s1_run)
    );
    assert_eq!(
        finding_signatures(run_by_id(s2_after.report(), "test.match-target")),
        finding_signatures(s2_run)
    );
    assert_eq!(count_rows("policy_units"), units_after_whole);
    assert_eq!(count_rows("policy_evaluations"), evals_after_whole);
}

#[test]
fn resident_selected_roots_empty_selection_differs_from_absent_selection() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"empty\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();

    let inputs = [
        embedded_input("match.rqlp", &rust_match_target_policy("test.match-target")),
        embedded_input(
            "except.rqlp",
            &rust_nested_except_fallback_policy("test.except-fallback"),
        ),
    ];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    // Absent selection (`None`): scope is None and report is byte-identical across runs.
    let absent_a = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    let absent_b = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_vec(absent_a.report()).unwrap(),
        serde_json::to_vec(absent_b.report()).unwrap()
    );
    assert!(
        run_by_id(absent_a.report(), "test.match-target")
            .scope()
            .is_none()
    );
    assert_eq!(
        run_by_id(absent_a.report(), "test.match-target")
            .findings()
            .len(),
        1
    );

    // Present-empty selection (`Some([])`): eligible policy has SelectedRoots([]) with 0 findings;
    // ineligible policy evaluates whole(U) but emits no anchored findings.
    let empty_opts =
        eval_options().with_resident_selected_roots(Vec::<WorkspaceRelativePath>::new());
    let empty = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &empty_opts,
        None,
        &budget,
    )
    .unwrap();
    let empty_match = run_by_id(empty.report(), "test.match-target");
    assert_eq!(empty_match.completion(), &PolicyRunCompletion::Complete);
    assert!(empty_match.findings().is_empty());
    let empty_scope = empty_match
        .scope()
        .expect("empty selection must attach scope");
    assert_eq!(empty_scope.kind(), PolicyRunScopeKind::SelectedRoots);
    assert!(empty_scope.seed_files().is_empty());

    let empty_except = run_by_id(empty.report(), "test.except-fallback");
    let scope = empty_except.scope().unwrap();
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);
    assert!(scope.seed_files().is_empty());
    assert!(empty_except.findings().is_empty());
}

#[test]
fn resident_selected_roots_rejects_diff_base_changed_range_and_legacy_scoped_files() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"reject\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();
    fs::write(root.path().join("src/other.rs"), "pub fn target() {}\n").unwrap();

    let inputs = [embedded_input(
        "match.rqlp",
        &rust_match_target_policy("test.match-target"),
    )];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    // 1. S + PolicyRangeRequest::DiffBase
    let err = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options()
            .with_resident_selected_roots([rel("src/lib.rs")])
            .with_range(PolicyRangeRequest::DiffBase),
        None,
        &budget,
    )
    .err()
    .expect("S + DiffBase range must be rejected");
    assert!(err.to_string().contains("resident selected roots"), "{err}");

    // 2. S + diff_base("HEAD")
    let err = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options()
            .with_resident_selected_roots([rel("src/lib.rs")])
            .with_diff_base("HEAD".to_owned()),
        None,
        &budget,
    )
    .err()
    .expect("S + diff_base must be rejected");
    assert!(err.to_string().contains("resident selected roots"), "{err}");

    // 3. S + PolicyRangeRequest::Files (CLI explicit file range)
    let err = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options()
            .with_resident_selected_roots([rel("src/lib.rs")])
            .with_range(PolicyRangeRequest::Files(vec!["src/lib.rs".to_owned()])),
        None,
        &budget,
    )
    .err()
    .expect("S + Files range must be rejected");
    assert!(err.to_string().contains("resident selected roots"), "{err}");
}

#[test]
fn resident_selected_roots_composes_with_authored_policy_scope_exclusions() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"authored\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "pub mod kept;\npub mod excluded;\npub mod unselected;\n",
    )
    .unwrap();
    fs::write(root.path().join("src/kept.rs"), "pub fn target() {}\n").unwrap();
    fs::write(root.path().join("src/excluded.rs"), "pub fn target() {}\n").unwrap();
    fs::write(
        root.path().join("src/unselected.rs"),
        "pub fn target() {}\n",
    )
    .unwrap();
    fs::create_dir_all(root.path().join(".bifrost")).unwrap();
    fs::write(
        root.path().join(".bifrost/policy-scope.json"),
        r#"{
  "schema_version": 1,
  "scopes": [
    {
      "path": "src/excluded.rs",
      "reason": "authored exclusion",
      "exclude_roots": true
    },
    {
      "path": "src/excluded_missing.rs",
      "reason": "authored exclusion of absent file",
      "exclude_roots": true
    }
  ]
}"#,
    )
    .unwrap();
    init_and_commit_git_repo(root.path());

    let inputs = [
        embedded_input("match.rqlp", &rust_match_target_policy("test.match-target")),
        embedded_input(
            "except.rqlp",
            &rust_nested_except_fallback_policy("test.except-fallback"),
        ),
    ];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    // Run S + authored exclusions first on a clean persisted store to prove
    // zero aggregate/eligible-unit writes before running the whole baseline.
    let selected = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options().with_resident_selected_roots([
            rel("src/kept.rs"),
            rel("src/excluded.rs"),
            rel("src/excluded_missing.rs"),
        ]),
        None,
        &budget,
    )
    .unwrap();

    // Persistence guards still hold.
    assert!(selected.published_snapshot().is_none());
    let sel_match = run_by_id(selected.report(), "test.match-target");
    let match_hash = sel_match.policy_hash().to_string();
    #[allow(clippy::disallowed_methods)]
    let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    )
    .read_conn()
    .unwrap();
    let eval_rows: i64 = conn
        .query_row("SELECT count(*) FROM policy_evaluations", [], |r| r.get(0))
        .unwrap();
    let eligible_unit_rows: i64 = conn
        .query_row(
            "SELECT count(*) FROM policy_units WHERE policy_semantic_hash = ?1",
            [&match_hash],
            |r| r.get(0),
        )
        .unwrap();
    drop(conn);
    assert_eq!(eval_rows, 0);
    assert_eq!(eligible_unit_rows, 0);

    // Baseline authored-exclusion run without S.
    let baseline = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();

    // Eligible policy: positive roots = (authored domain) intersected with
    // S = [src/kept.rs].
    // Excluded selected files (including absent src/excluded_missing.rs) yield
    // neither roots nor incompleteness gaps.
    assert_eq!(sel_match.completion(), &PolicyRunCompletion::Complete);
    let scope = sel_match.scope().expect("selected run must carry scope");
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);
    assert_eq!(scope.seed_files(), &[rel("src/kept.rs")]);
    assert_eq!(sel_match.findings().len(), 1);
    assert_eq!(sel_match.findings()[0].primary().path(), "src/kept.rs");

    // Fallback respects both the authored domain and the output fence.
    let sel_except = run_by_id(selected.report(), "test.except-fallback");
    let base_except = run_by_id(baseline.report(), "test.except-fallback");
    let scope = sel_except.scope().unwrap();
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);
    assert_eq!(scope.seed_files(), &[rel("src/kept.rs")]);
    assert_selected_findings_match_whole_slice(sel_except, base_except, &["src/kept.rs"]);
}

#[test]
#[hardwon("0c633dbfa1cd: the exclusion audit counted unselected files as removed roots")]
fn resident_selected_roots_exclusion_audit_counts_only_removed_roots() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("excluded.ts"),
        "export function target() {}",
    )
    .unwrap();
    fs::create_dir_all(root.path().join(".bifrost")).unwrap();
    fs::write(
        root.path().join(".bifrost/policy-scope.json"),
        r#"{
  "schema_version": 1,
  "scopes": [{"path": "excluded.ts", "reason": "authored exclusion", "exclude_roots": true}]
}"#,
    )
    .unwrap();
    let policy_source = rust_match_target_policy("test.match-target")
        .replace("language rust", "language typescript");
    let inputs = [embedded_input("match.rqlp", &policy_source)];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    for (options, expected) in [
        (eval_options().with_resident_selected_roots([]), 0),
        (
            eval_options().with_resident_selected_roots([rel("excluded.ts")]),
            1,
        ),
        (eval_options(), 1),
    ] {
        let outcome = evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            None,
            &budget,
        )
        .unwrap();
        let [review] = outcome.report().scope() else {
            panic!("expected one scope audit entry");
        };
        assert_eq!(review.excluded_root_files(), expected, "{review:?}");
        assert_eq!(review.applied(), expected > 0, "{review:?}");
    }
}

#[test]
#[hardwon("d3d43d18c8ed: authored exclusion audit omitted selected sources refused at admission")]
fn resident_selected_roots_exclusion_audit_counts_refused_selected_source() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"selected_roster\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();
    fs::write(
        root.path().join("src/refused.rs"),
        b"pub fn target() {\0}\n",
    )
    .unwrap();
    fs::create_dir_all(root.path().join(".bifrost")).unwrap();
    fs::write(
        root.path().join(".bifrost/policy-scope.json"),
        r#"{
  "schema_version": 1,
  "scopes": [{"path": "src/refused.rs", "reason": "authored exclusion", "exclude_roots": true}]
}"#,
    )
    .unwrap();

    let inputs = [embedded_input(
        "match.rqlp",
        &rust_match_target_policy("test.match-target"),
    )];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    assert!(
        !workspace
            .analyzer()
            .analyzed_files()
            .iter()
            .any(|file| file.rel_path() == Path::new("src/refused.rs")),
        "binary-refused source must be absent from analyzed files"
    );
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = eval_options().with_resident_selected_roots([rel("src/refused.rs")]);
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &options,
        None,
        &budget,
    )
    .unwrap();
    let [review] = outcome.report().scope() else {
        panic!("expected one scope audit entry");
    };
    assert!(review.excluded_root_files() >= 1, "{review:?}");
    assert!(review.applied(), "{review:?}");
}

#[test]
fn resident_selected_roots_reserves_mandatory_roster_before_execution() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"budget\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();

    let policy_path = PathBuf::from("policies/match.rqlp");
    fs::create_dir_all(root.path().join("policies")).unwrap();
    fs::write(
        root.path().join(&policy_path),
        rust_match_target_policy("test.match-target"),
    )
    .unwrap();

    // Construct enough selected roots to exceed a tiny per-policy retention cap.
    let many_roots: Vec<WorkspaceRelativePath> = (0..128)
        .map(|i| rel(&format!("src/very_long_selected_root_path_{i:04}.rs")))
        .collect();
    let tight_per_policy = PolicyBudget::builder()
        .with_max_retained_report_bytes(1024)
        .unwrap()
        .build()
        .unwrap();
    let tight_batch = PolicyBatchBudget::builder()
        .with_per_policy(tight_per_policy)
        .unwrap()
        .with_max_retained_report_bytes(2048)
        .unwrap()
        .build()
        .unwrap();

    let err = evaluate_policy_files_with_limits(
        root.path(),
        &[policy_path],
        &eval_options().with_resident_selected_roots(many_roots),
        tight_batch,
        PolicyRegistryLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .err()
    .expect("oversized mandatory selected-roots roster must fail before execution");
    assert!(
        err.to_string()
            .contains("reserve resident selected-roots scope"),
        "{err}"
    );
}

#[test]
fn resident_selected_roots_taint_fallback_keeps_whole_u_findings_and_summary_metrics() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"taint\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "fn source() -> i32 { 1 }\nfn sink(_x: i32) {}\nfn forward(v: i32) -> i32 { v }\npub fn entry() { let a = source(); let b = forward(a); sink(b); }\n",
    )
    .unwrap();
    fs::write(root.path().join("src/other.rs"), "pub fn unused() {}\n").unwrap();

    let inputs = [embedded_input(
        "taint.rqlp",
        &rust_taint_policy("test.taint-fallback"),
    )];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    let whole = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    let resident_first = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options()
            .with_incremental(false)
            .with_resident_selected_roots([rel("src/other.rs")]),
        None,
        &budget,
    )
    .unwrap();
    let resident_second = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options()
            .with_incremental(false)
            .with_resident_selected_roots([rel("src/other.rs")]),
        None,
        &budget,
    )
    .unwrap();

    let whole_run = run_by_id(whole.report(), "test.taint-fallback");
    let first_run = run_by_id(resident_first.report(), "test.taint-fallback");
    let second_run = run_by_id(resident_second.report(), "test.taint-fallback");

    assert!(
        !whole_run.findings().is_empty(),
        "taint fixture must produce a finding"
    );
    assert_eq!(
        first_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    assert_selected_findings_match_whole_slice(first_run, whole_run, &["src/other.rs"]);
    assert_selected_findings_match_whole_slice(second_run, whole_run, &["src/other.rs"]);
    assert_eq!(first_run.completion(), whole_run.completion());
    assert!(
        !resident_second.taint_output_rows().is_empty(),
        "taint fallback run must retain composed taint output rows"
    );
}

#[test]
fn resident_selected_roots_unindexed_absent_inactive_and_embedding_paths_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::create_dir_all(root.path().join("app/views")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"gaps\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();
    fs::write(root.path().join("README.md"), "# Readme\n").unwrap();
    fs::write(root.path().join("app/views/show.erb"), "<%= target() %>\n").unwrap();
    fs::write(
        root.path().join("src/App.vue"),
        "<script lang=\"ts\">function target() {}</script>\n",
    )
    .unwrap();

    let ruby_match = r#"(policy
  :schema-version 1
  :id "test.ruby-only"
  :name "Ruby match"
  :message "Avoid target"
  :severity warning
  :analysis
    (analysis
      :type match
      :selector
        (rql :schema-version 1
          (language ruby (function :name "target")))))"#;
    let ts_match = r#"(policy
  :schema-version 1
  :id "test.ts-only"
  :name "TypeScript match"
  :message "Avoid target"
  :severity warning
  :analysis
    (analysis
      :type match
      :selector
        (rql :schema-version 1
          (language typescript (function :name "target")))))"#;
    let any_lang_match = r#"(policy
  :schema-version 1
  :id "test.any-lang"
  :name "Any language match"
  :message "Avoid target"
  :severity warning
  :analysis
    (analysis
      :type match
      :selector
        (rql :schema-version 1
          (function :name "target"))))"#;

    let inputs = [
        embedded_input("rust.rqlp", &rust_match_target_policy("test.rust-only")),
        embedded_input("ruby.rqlp", ruby_match),
        embedded_input("ts.rqlp", ts_match),
        embedded_input("any.rqlp", any_lang_match),
    ];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    let run_selected = |paths: &[&str]| {
        let opts = eval_options().with_resident_selected_roots(paths.iter().map(|p| rel(p)));
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &opts,
            None,
            &budget,
        )
        .unwrap()
    };

    // 1. Out-of-domain workspace file (`README.md`): does NOT affect code policies.
    let readme = run_selected(&["README.md"]);
    for id in ["test.rust-only", "test.ruby-only", "test.any-lang"] {
        let run = run_by_id(readme.report(), id);
        assert_eq!(
            run.completion(),
            &PolicyRunCompletion::Complete,
            "README.md is outside `{id}` domain and must leave run Complete"
        );
        assert!(run.findings().is_empty());
    }

    // 2. Unanalyzed embedding (`app/views/show.erb` embeds Ruby):
    //    Ruby and multi-language policies become Inconclusive with CapabilityIncomplete;
    //    Rust-only policy is unaffected.
    let erb = run_selected(&["app/views/show.erb"]);
    assert_eq!(
        run_by_id(erb.report(), "test.rust-only").completion(),
        &PolicyRunCompletion::Complete
    );
    for id in ["test.ruby-only", "test.any-lang"] {
        let run = run_by_id(erb.report(), id);
        assert!(
            matches!(
                run.completion(),
                PolicyRunCompletion::Inconclusive { reasons, .. }
                    if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
            ),
            "selected .erb must make `{id}` inconclusive with CapabilityIncomplete, got {:?}",
            run.completion()
        );
        assert!(
            run.diagnostics()
                .iter()
                .any(|d| d.message().contains("show.erb")),
            "`{id}` must emit a typed diagnostic naming show.erb"
        );
    }

    // 3. Inactive-language source (`src/new_script.py` when workspace only has Rust):
    //    multi-language policy becomes Inconclusive; Rust-only is unaffected.
    let inactive = run_selected(&["src/new_script.py"]);
    assert_eq!(
        run_by_id(inactive.report(), "test.rust-only").completion(),
        &PolicyRunCompletion::Complete
    );
    let any_inactive = run_by_id(inactive.report(), "test.any-lang");
    assert!(
        matches!(
            any_inactive.completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
        ),
        "selected inactive-language .py must make multi-lang policy inconclusive, got {:?}",
        any_inactive.completion()
    );

    // 4. Absent Rust file (`src/missing.rs`) and absent unknown-ext path (`src/absent.zig`):
    //    covered policies fail closed with CapabilityIncomplete.
    let missing_rs = run_selected(&["src/missing.rs"]);
    for id in ["test.rust-only", "test.any-lang"] {
        let run = run_by_id(missing_rs.report(), id);
        assert!(
            matches!(
                run.completion(),
                PolicyRunCompletion::Inconclusive { reasons, .. }
                    if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
            ),
            "absent src/missing.rs must make `{id}` inconclusive, got {:?}",
            run.completion()
        );
    }
    let absent_zig = run_selected(&["src/absent.zig"]);
    assert!(
        matches!(
            run_by_id(absent_zig.report(), "test.rust-only").completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
        ),
        "absent path not in generation must fail closed"
    );

    // 5. Multi-language embedding (`src/App.vue` embeds both JavaScript and TypeScript):
    //    TypeScript-only policy must also emit a typed gap (not only JavaScript).
    let vue = run_selected(&["src/App.vue"]);
    assert_eq!(
        run_by_id(vue.report(), "test.rust-only").completion(),
        &PolicyRunCompletion::Complete
    );
    let ts_vue = run_by_id(vue.report(), "test.ts-only");
    assert!(
        matches!(
            ts_vue.completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
        ),
        "TypeScript-only policy with selected .vue must be inconclusive, got {:?}",
        ts_vue.completion()
    );
    assert!(
        ts_vue
            .diagnostics()
            .iter()
            .any(|d| d.message().contains("App.vue") && d.message().contains("typescript")),
        "TypeScript-only policy must emit a typed diagnostic naming App.vue and typescript"
    );
}

#[test]
#[hardwon("35827bfdb8d1: refused extensionless C++ header reported as out-of-domain, run complete")]
fn resident_selected_roots_reports_refused_extensionless_cpp_header() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("app.cc"),
        "#include \"detail\"\nint caller() { return target(); }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("detail"),
        format!(
            "inline int target() {{ {} return 1; }}\n",
            "int code;".repeat(2000)
        ),
    )
    .unwrap();

    let workspace = build_persisted_workspace(root.path());
    let analyzer = workspace.analyzer();
    let header = ProjectFile::new(analyzer.project().root(), "detail");
    assert!(analyzer.owns_source_file(&header));
    assert!(analyzer.indexed_blob_oid(&header).is_some());
    assert!(!analyzer.analyzed_files().contains(&header));
    // Admission refused the header: it is known membership, not indexed (#14589).
    let inventory = analyzer.indexed_source_files();
    assert!(
        inventory.known_non_indexed.iter().any(|entry| {
            entry.path() == header.rel_path()
                && matches!(
                    entry.reason(),
                    brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedReason::SourceAdmissionRefused { .. }
                )
        }),
        "{inventory:?}"
    );

    let policy_id = "test.cpp-refused-header";
    let source = rust_match_target_policy(policy_id).replace("language rust", "language cpp");
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &[embedded_input("cpp.rqlp", &source)],
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("detail")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(outcome.report(), policy_id);
    assert!(
        matches!(
            run.completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
        ),
        "a refused selected header must make the run inconclusive, got {:?}",
        run.completion()
    );
    assert!(run.diagnostics().iter().any(|diagnostic| {
        diagnostic.code() == &PolicyDiagnosticCode::CodeQuery {
            code:
                brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::PathDerivationIncomplete
                    .try_into()
                    .unwrap(),
        } && diagnostic.message().contains("`detail`")
    }));
}

#[test]
fn resident_selected_roots_many_unindexed_gap_diagnostics_truncate_without_aborting_batch() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"gapbudget\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();
    fs::create_dir_all(root.path().join("policies")).unwrap();
    let match_path = PathBuf::from("policies/match.rqlp");
    fs::write(
        root.path().join(&match_path),
        rust_match_target_policy("test.match-target"),
    )
    .unwrap();

    // 32 unindexed Rust paths: baseline PolicyRun + work.metrics + rule
    // descriptor + mandatory scope (~7.7 KiB) fit 12_000 bytes with room for a
    // subset of gap diagnostics, while retaining all 32 gaps (~23 KiB) would
    // exceed the per-policy byte budget.
    let unindexed_roots: Vec<WorkspaceRelativePath> = (0..32)
        .map(|i| rel(&format!("src/missing_module_{i:02}.rs")))
        .collect();
    let tight_per_policy_bytes = 12_000;
    let tight_per_policy = PolicyBudget::builder()
        .with_max_retained_report_bytes(tight_per_policy_bytes)
        .unwrap()
        .build()
        .unwrap();
    let tight_batch = PolicyBatchBudget::builder()
        .with_per_policy(tight_per_policy)
        .unwrap()
        .with_max_retained_report_bytes(tight_per_policy_bytes + 32_768)
        .unwrap()
        .build()
        .unwrap();

    let outcome = evaluate_policy_files_with_limits(
        root.path(),
        &[match_path],
        &eval_options().with_resident_selected_roots(unindexed_roots),
        tight_batch,
        PolicyRegistryLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("gap diagnostic byte-budget overflow must truncate diagnostics, never abort batch");

    let run = run_by_id(outcome.report(), "test.match-target");
    assert!(
        matches!(
            run.completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
        ),
        "run must remain inconclusive with CapabilityIncomplete, got {:?}, diagnostics={:?}",
        run.completion(),
        run.diagnostics()
    );
    assert!(
        run.diagnostics_truncated(),
        "gap diagnostics exceeding per-policy byte budget must mark diagnostics_truncated"
    );
    assert!(
        run.diagnostics().len() < 32,
        "tight byte budget must bound retained gap diagnostics (got {})",
        run.diagnostics().len()
    );
}

#[test]
fn resident_selected_roots_mixed_eligible_and_fallback_batch_budget_refuses_before_execution() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"mixbudget\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();
    fs::create_dir_all(root.path().join("policies")).unwrap();

    let match_path = PathBuf::from("policies/match.rqlp");
    let except_path = PathBuf::from("policies/except.rqlp");
    let taint_path = PathBuf::from("policies/taint.rqlp");
    fs::write(
        root.path().join(&match_path),
        rust_match_target_policy("test.match-target"),
    )
    .unwrap();
    fs::write(
        root.path().join(&except_path),
        rust_nested_except_fallback_policy("test.except-fallback"),
    )
    .unwrap();
    fs::write(
        root.path().join(&taint_path),
        rust_taint_policy("test.taint-fallback"),
    )
    .unwrap();

    // Compute exact mandatory bytes for 1 eligible scope so batch_budget fits
    // the eligible run alone + emergency allowance, but overflows once the two
    // WholeFallback mandatory scopes are reserved together with it.
    let selected_scope = PolicyRunScope::selected_roots([rel("src/lib.rs")]);
    let one_run_mandatory = size_of::<PolicyRun>() + retained_extra(&selected_scope);
    let per_policy = PolicyBudget::builder()
        .with_max_retained_report_bytes(one_run_mandatory + 2048)
        .unwrap()
        .build()
        .unwrap();
    // Enough for 1 run + emergency allowance (~1024), NOT enough for 3 runs.
    let tight_mixed_batch = PolicyBatchBudget::builder()
        .with_per_policy(per_policy)
        .unwrap()
        .with_max_retained_report_bytes(one_run_mandatory + 2048)
        .unwrap()
        .build()
        .unwrap();

    let err = evaluate_policy_files_with_limits(
        root.path(),
        &[match_path, except_path.clone(), taint_path.clone()],
        &eval_options().with_resident_selected_roots([rel("src/lib.rs")]),
        tight_mixed_batch,
        PolicyRegistryLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .err()
    .expect("mixed eligible + fallback batch exceeding batch_budget must fail before execution");
    assert!(
        err.to_string()
            .contains("reserve resident selected-roots scope in batch budget"),
        "{err}"
    );

    // Fallback-only batch under a tight batch budget must also refuse before execution.
    let fallback_only_err = evaluate_policy_files_with_limits(
        root.path(),
        &[except_path, taint_path],
        &eval_options().with_resident_selected_roots([rel("src/lib.rs")]),
        tight_mixed_batch,
        PolicyRegistryLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .err()
    .expect("fallback-only batch exceeding batch_budget must fail before execution");
    assert!(
        fallback_only_err
            .to_string()
            .contains("reserve resident selected-roots scope in batch budget"),
        "{fallback_only_err}"
    );
}

#[test]
fn resident_selected_roots_mixed_eligible_and_fallback_persistence_isolation() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"mixpersist\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub mod s1;\npub mod s2;\n").unwrap();
    fs::write(root.path().join("src/s1.rs"), "pub fn target() {}\n").unwrap();
    fs::write(root.path().join("src/s2.rs"), "pub fn target() {}\n").unwrap();
    init_and_commit_git_repo(root.path());

    let inputs = [
        embedded_input("match.rqlp", &rust_match_target_policy("test.match-target")),
        embedded_input(
            "except.rqlp",
            &rust_nested_except_fallback_policy("test.except-fallback"),
        ),
    ];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options().with_resident_selected_roots([rel("src/s1.rs")]),
        None,
        &budget,
    )
    .unwrap();
    assert!(outcome.published_snapshot().is_none());

    let match_hash = run_by_id(outcome.report(), "test.match-target")
        .policy_hash()
        .to_string();

    #[allow(clippy::disallowed_methods)]
    let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    )
    .read_conn()
    .unwrap();
    let eval_rows: i64 = conn
        .query_row("SELECT count(*) FROM policy_evaluations", [], |r| r.get(0))
        .unwrap();
    let eligible_unit_rows: i64 = conn
        .query_row(
            "SELECT count(*) FROM policy_units WHERE policy_semantic_hash = ?1",
            [&match_hash],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        eval_rows, 0,
        "mixed batch with SelectedRoots must publish zero aggregate policy_evaluations rows"
    );
    assert_eq!(
        eligible_unit_rows, 0,
        "eligible SelectedRoots policy must publish zero policy_units rows"
    );
}

#[test]
fn resident_selected_roots_orphan_suppression_guard_does_not_mark_unselected_root_orphaned() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"orphan\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub mod s1;\npub mod s2;\n").unwrap();
    fs::write(root.path().join("src/s1.rs"), "pub fn target() {}\n").unwrap();
    fs::write(root.path().join("src/s2.rs"), "pub fn target() {}\n").unwrap();

    let inputs = [embedded_input(
        "match.rqlp",
        &rust_match_target_policy("test.match-target"),
    )];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

    let whole = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    let whole_run = run_by_id(whole.report(), "test.match-target");
    let s2_finding = whole_run
        .findings()
        .iter()
        .find(|f| f.primary().path() == "src/s2.rs")
        .expect("whole run must find target in src/s2.rs");
    let policy_hash = whole_run.policy_hash().to_string();
    let finding_id = s2_finding.id().to_string();

    crate::policy_suppressions::write_policy_suppressions(
        root.path(),
        crate::suppression::DEFAULT_POLICY_SUPPRESSION_PATH,
        vec![crate::policy_suppressions::accepted_suppression_record(
            "test.match-target",
            &finding_id,
            Some(&policy_hash),
            "accepted in s2",
            None,
            None,
            Some("src/s2.rs"),
        )],
    );

    // Selecting only src/s1.rs must NOT flag the src/s2.rs suppression as Orphaned.
    let selected = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options().with_resident_selected_roots([rel("src/s1.rs")]),
        None,
        &budget,
    )
    .unwrap();
    let review = &selected.report().suppressions()[0];
    assert_eq!(
        review.orphan_state(),
        PolicySuppressionOrphanState::PathNotAnalyzed,
        "SelectedRoots run must not mark an unselected root's suppression as Orphaned"
    );
    assert!(!review.is_orphaned());
}

// Hard-won: #16935: pure file-set policies must audit the entire workspace.
#[test]
fn resident_selected_roots_pure_file_set_audits_absent_findings_exhaustively() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"pure_audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "pub fn target() { let x = 1; let _ = x; }\n",
    )
    .unwrap();
    let policy = r#"(policy :schema-version 1 :id "test.pure-audit" :name "Pure audit" :message "Rewrite cycle" :severity warning
      :analysis (analysis :type assertion
        :subject (rql :schema-version 1 (language rust (identifier :name "x" :capture "site")))
        :asserts [(assert-rewrite-termination :id term :domain rust-import-alias)]))"#;
    let inputs = [embedded_input("pure.rqlp", policy)];
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options: &PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(&eval_options());
    let whole_run = run_by_id(whole.report(), "test.pure-audit");
    assert!(whole_run.completion().is_exhaustive(), "{whole_run:#?}");
    assert!(whole_run.findings().is_empty());
    let hash = whole_run.policy_hash().to_string();
    let absent_id = "a".repeat(64);
    let baseline_path = root
        .path()
        .join(crate::baseline::DEFAULT_POLICY_BASELINE_PATH);
    fs::create_dir_all(baseline_path.parent().unwrap()).unwrap();
    fs::write(
        baseline_path,
        serde_json::json!({
            "schema_version": 1,
            "reason": "Previously reviewed",
            "accepted_at": "2026-11-19",
            "policies": [{
                "policy_id": "test.pure-audit",
                "policy_hash_at_acceptance": hash,
                "finding_ids": [absent_id],
            }],
        })
        .to_string(),
    )
    .unwrap();
    crate::policy_suppressions::write_policy_suppressions(
        root.path(),
        crate::suppression::DEFAULT_POLICY_SUPPRESSION_PATH,
        vec![crate::policy_suppressions::accepted_suppression_record(
            "test.pure-audit",
            &absent_id,
            Some(&hash),
            "previously reviewed",
            None,
            None,
            Some("src/lib.rs"),
        )],
    );

    let selected = evaluate(&eval_options().with_resident_selected_roots([]));
    let run = run_by_id(selected.report(), "test.pure-audit");
    assert_eq!(run.scope().unwrap().kind(), PolicyRunScopeKind::Workspace);
    assert!(run.completion().is_exhaustive(), "{run:#?}");
    assert_eq!(
        run.work().omitted_findings_lower_bound(),
        whole_run.work().omitted_findings_lower_bound()
    );
    assert_eq!(
        run.work().semantic_omitted_findings_lower_bound(),
        whole_run.work().semantic_omitted_findings_lower_bound()
    );
    assert_eq!(
        run.work().retention_omitted_findings_lower_bound(),
        whole_run.work().retention_omitted_findings_lower_bound()
    );
    assert_eq!(
        run.work().retention_omitted_findings_by_dimension(),
        whole_run.work().retention_omitted_findings_by_dimension()
    );
    assert_eq!(
        selected.report().suppressions()[0].orphan_state(),
        PolicySuppressionOrphanState::Orphaned
    );
    let baseline = selected.report().baseline().unwrap();
    assert_eq!(baseline.stale_count(), 1);
    assert!(baseline.entries().iter().any(|entry| {
        entry.finding_id().to_string() == absent_id
            && entry.match_state() == PolicyBaselineMatchState::FindingAbsent
    }));
}

// Hard-won: #16935: mixed file-set assertions falsely orphaned fenced findings
#[test]
fn resident_selected_roots_mixed_assertion_audits_only_observed_findings() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"mixed_audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub mod outside;\n").unwrap();
    fs::write(
        root.path().join("src/outside.rs"),
        "pub fn outside() { let x = 1; let _ = x; }\n",
    )
    .unwrap();
    let policy = r#"(policy :schema-version 1 :id "test.mixed-audit" :name "Mixed audit" :message "Unexpected read" :severity warning
      :analysis (analysis :type assertion
        :subject (rql :schema-version 1 (language rust (identifier :name "x" :capture "site")))
        :asserts [(assert :id no-reads :at "site" :role value_reference :expect none)
                  (assert-rewrite-termination :id term :domain rust-import-alias)]))"#;
    let inputs = [embedded_input("mixed.rqlp", policy)];
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options: &PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(&eval_options());
    let run = run_by_id(whole.report(), "test.mixed-audit");
    let finding = run
        .findings()
        .iter()
        .find(|f| f.primary().path() == "src/outside.rs")
        .expect("the ordinary assertion must produce a real outside finding");
    let finding_id = finding.id().to_string();
    let hash = run.policy_hash().to_string();
    let (baseline, weak) = PolicyBaselineDocument::from_completed_report(
        whole.report(),
        "Reviewed mixed assertion",
        None,
        eval_options().evaluation_date(),
    )
    .unwrap();
    assert_eq!(weak, 0);
    assert!(
        baseline.entry_count() >= 1,
        "fixture must baseline the ordinary finding"
    );
    let path = root
        .path()
        .join(crate::baseline::DEFAULT_POLICY_BASELINE_PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, baseline.to_canonical_json()).unwrap();
    crate::policy_suppressions::write_policy_suppressions(
        root.path(),
        crate::suppression::DEFAULT_POLICY_SUPPRESSION_PATH,
        vec![crate::policy_suppressions::accepted_suppression_record(
            "test.mixed-audit",
            &finding_id,
            Some(&hash),
            "reviewed outside",
            None,
            None,
            Some("src/outside.rs"),
        )],
    );

    let empty = evaluate(&eval_options().with_resident_selected_roots([]));
    let empty_run = run_by_id(empty.report(), "test.mixed-audit");
    assert_eq!(
        empty_run.scope().unwrap().kind(),
        PolicyRunScopeKind::Workspace
    );
    assert!(empty_run.scope().unwrap().widened().iter().any(|reason| reason == "File-set conclusions cover the workspace. Ordinary findings are restricted to the request's selected_roots."));
    assert!(
        !empty_run
            .findings()
            .iter()
            .any(|f| f.primary().path() == "src/outside.rs")
    );
    let review = &empty.report().suppressions()[0];
    assert_eq!(
        review.orphan_state(),
        PolicySuppressionOrphanState::PathNotAnalyzed
    );
    assert!(!report_has_orphaned_suppression(empty.report()));
    let baseline_review = empty.report().baseline().unwrap();
    assert_eq!(baseline_review.stale_count(), 0);
    assert!(baseline_review.entries().iter().any(|entry| {
        entry.finding_id().to_string() == finding_id
            && entry.match_state() == PolicyBaselineMatchState::PolicyIncomplete
    }));

    // The real finding remains observable and its accepted suppression applies
    // both when its file is selected and in a nonresident evaluation.
    for options in [
        eval_options().with_resident_selected_roots([rel("src/outside.rs")]),
        eval_options(),
    ] {
        let outcome = evaluate(&options);
        let selected_run = run_by_id(outcome.report(), "test.mixed-audit");
        assert!(
            selected_run
                .findings()
                .iter()
                .any(|f| f.id().to_string() == finding_id && f.suppression().is_some()),
            "{selected_run:#?}"
        );
        assert!(outcome.report().suppressions()[0].applied());
        assert!(!report_has_orphaned_suppression(outcome.report()));
    }
}

#[test]
fn resident_selected_roots_classification_table_rejects_all_ineligible_families() {
    use crate::evaluator::{
        ResidentSelectedRootsEligibility, ResidentSelectedRootsFallbackReason,
        classify_resident_selected_roots_eligibility,
    };

    let root = tempfile::tempdir().unwrap();
    let catalogs = Arc::new(TaintCatalogRegistry::new_without_workspace(
        CatalogRegistryLimits::default(),
    ));
    let mut registry = PolicyRegistry::new_for_workspace(
        root.path().to_path_buf(),
        catalogs,
        PolicyRegistryLimits::default(),
    )
    .unwrap();

    type FallbackCheck = fn(ResidentSelectedRootsFallbackReason) -> bool;
    let cases: &[(&str, &str, FallbackCheck)] = &[
        (
            "cross-file-intersect",
            r#"(policy :schema-version 1 :id "test.cls-intersect" :name "I" :message "m" :severity warning
              :analysis (analysis :type match :selector (rql :schema-version 1
                (language rust
                  (intersect (callers (enclosing-decl (function :name "target")))
                             (enclosing-decl (function)))))))"#,
            |r| {
                matches!(
                    r,
                    ResidentSelectedRootsFallbackReason::NonPositiveRootSource
                )
            },
        ),
        (
            "correlate",
            r#"(policy :schema-version 1 :id "test.cls-correlate" :name "C" :message "m" :severity warning
              :analysis (analysis :type match :selector (rql :schema-version 1
                (correlate
                  :relation (configuration-key :documents ["app.properties"])
                  :code (call-input :parameter-index 0
                    (call-sites-to :proof proven (enclosing-decl (method (name "get")))))
                  :configuration (configuration-facts :format properties)))))"#,
            |r| {
                matches!(
                    r,
                    ResidentSelectedRootsFallbackReason::NonPositiveRootSource
                )
            },
        ),
        (
            "call_reachability",
            r#"(policy :schema-version 1 :id "test.cls-reach" :name "R" :message "m" :severity warning
              :analysis (analysis :type match :selector (rql :schema-version 1
                (call-reachability
                  :sources (language rust (function :name "a"))
                  :sinks (language rust (function :name "b"))))))"#,
            |r| {
                matches!(
                    r,
                    ResidentSelectedRootsFallbackReason::NonPositiveRootSource
                )
            },
        ),
        (
            "flow",
            r#"(policy :schema-version 1 :id "test.cls-flow" :name "F" :message "m" :severity warning
              :analysis (analysis :type flow :mode may
                :origins (endpoint-set :entries [
                  (origin :id o :display-name "o"
                    :selector (rql :schema-version 1 (language rust (call :callee (name "src"))))
                    :bind return-value)])
                :observations (endpoint-set :entries [
                  (observation :id obs :display-name "obs"
                    :selector (rql :schema-version 1 (language rust (call :callee (name "dst"))))
                    :observed-operand (argument :index 0))])))"#,
            |r| matches!(r, ResidentSelectedRootsFallbackReason::FlowAnalysis),
        ),
        (
            "typestate",
            r#"(policy :schema-version 1 :id "test.cls-typestate" :name "TS" :message "m" :severity warning
              :analysis (analysis :type typestate :mode may
                :subjects (subject-set :entries [
                  (subject :id resource
                    :selector (rql :schema-version 1 (language rust (call :callee (name "open"))))
                    :subject return-value)])
                :uncertainty (uncertainty :escape inconclusive)
                :automaton (automaton :states [open closed violated] :initial open
                  :accepting-states [open closed] :error-states [violated]
                  :events [(event :id close :calls (calls :selector (rql :schema-version 1 (language rust (call :callee (name "close")))) :subject receiver :phase after-normal-return))]
                  :transitions [(transition :from open :on close :to closed)]
                  :terminal-expectations [])))"#,
            |r| matches!(r, ResidentSelectedRootsFallbackReason::TypestateAnalysis),
        ),
        (
            "file-local-except-assertion",
            r#"(policy :schema-version 1 :id "test.cls-except-assert" :name "EA" :message "m" :severity warning
              :analysis (analysis :type assertion
                :subject (rql :schema-version 1 (language rust
                  (except (identifier :name "x" :capture "site") (identifier :name "y" :capture "site"))))
                :asserts [(assert :id no-reads :at "site" :role value_reference :expect none)]))"#,
            |r| {
                matches!(
                    r,
                    ResidentSelectedRootsFallbackReason::NonPositiveRootSource
                )
            },
        ),
        (
            "assertion_over_file_set",
            r#"(policy :schema-version 1 :id "test.cls-rewrite-term" :name "RT" :message "m" :severity warning
              :analysis (analysis :type assertion
                :subject (rql :schema-version 1 (language rust (function :capture "at")))
                :asserts [(assert-rewrite-termination :id term :domain rust-import-alias)])) "#,
            |r| matches!(r, ResidentSelectedRootsFallbackReason::AssertionOverFileSet),
        ),
        (
            "non_file_local_assertion",
            r#"(policy :schema-version 1 :id "test.cls-nonlocal-assert" :name "NL" :message "m" :severity warning
              :analysis (analysis :type assertion
                :subject (rql :schema-version 1 (dispatch-targets (language rust (call :capture "at"))))
                :asserts [(assert :id no-reads :at "at" :role value_reference :expect none)]))"#,
            |r| {
                matches!(
                    r,
                    ResidentSelectedRootsFallbackReason::AssertionSubjectMayLeaveSeedFile
                )
            },
        ),
    ];

    for (label, source, check_reason) in cases {
        let identity = PolicySourceIdentity::new(format!("{label}.rqlp"));
        let policy = registry
            .register_policy_bytes(identity, source.as_bytes())
            .unwrap_or_else(|e| panic!("case `{label}` failed to register: {e:?}"));
        match classify_resident_selected_roots_eligibility(policy) {
            ResidentSelectedRootsEligibility::WholeFallback(reason) => {
                assert!(
                    check_reason(reason),
                    "case `{label}` got unexpected fallback reason {reason:?}"
                );
            }
            ResidentSelectedRootsEligibility::Eligible
            | ResidentSelectedRootsEligibility::BoundedForwardReachability(_) => {
                panic!("case `{label}` must NOT be eligible for resident selected roots");
            }
        }
    }
}

#[test]
#[hardwon("a9735139813e: selected runs marked unseen baseline entries stale")]
fn resident_selected_roots_only_apply_observed_baseline_matches() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("selected.ts"),
        "export function target() {}",
    )
    .unwrap();
    fs::write(
        root.path().join("unselected.ts"),
        "export function target() {}",
    )
    .unwrap();
    fs::write(root.path().join("clean.ts"), "export function clean() {}").unwrap();
    let policy =
        rust_match_target_policy("test.baseline").replace("language rust", "language typescript");
    let paths = [PathBuf::from("match.rqlp")];
    fs::write(root.path().join(&paths[0]), policy).unwrap();
    let options = eval_options();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let initial = evaluate_policy_files(root.path(), &paths, &options, &budget).unwrap();
    let (baseline, weak) = PolicyBaselineDocument::from_completed_report(
        initial.report(),
        "Reviewed targets",
        None,
        options.evaluation_date(),
    )
    .unwrap();
    assert_eq!(weak, 0);
    let path = root
        .path()
        .join(crate::baseline::DEFAULT_POLICY_BASELINE_PATH);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, baseline.to_canonical_json()).unwrap();

    for (selected, expected_applied) in [("clean.ts", 0), ("selected.ts", 1)] {
        let outcome = evaluate_policy_files(
            root.path(),
            &paths,
            &options
                .clone()
                .with_resident_selected_roots([rel(selected)]),
            &budget,
        )
        .unwrap();
        let run = &outcome.report().runs()[0];
        assert_eq!(run.completion(), &PolicyRunCompletion::Complete);
        assert_eq!(run.findings().len(), expected_applied);
        assert!(
            run.findings()
                .iter()
                .all(|finding| finding.baseline().is_some())
        );
        let review = outcome.report().baseline().unwrap();
        assert_eq!(review.stale_count(), 0);
        assert_eq!(review.applied_count(), expected_applied as u64);
        assert_eq!(
            review.policy_incomplete_count(),
            2 - expected_applied as u64
        );
    }
}

#[cfg(unix)]
#[test]
#[hardwon("a9735139813e: a literal backslash filename could replace a nested seed")]
fn resident_selected_roots_match_native_path_components() {
    let root = tempfile::tempdir().unwrap();
    let catalogs = Arc::new(TaintCatalogRegistry::new_without_workspace(
        CatalogRegistryLimits::default(),
    ));
    let mut registry = PolicyRegistry::new_for_workspace(
        root.path().to_path_buf(),
        catalogs,
        PolicyRegistryLimits::default(),
    )
    .unwrap();
    let source = rust_match_target_policy("test.seed");
    let policy = registry
        .register_policy_bytes(PolicySourceIdentity::new("match.rqlp"), source.as_bytes())
        .unwrap();

    let nested = ProjectFile::new(root.path(), "src/check.rs");
    let alias = ProjectFile::new(root.path(), r"src\check.rs");
    for (files, expected) in [
        (vec![nested.clone(), alias.clone()], vec![nested.clone()]),
        (vec![alias.clone()], vec![]),
    ] {
        let selection = ResidentSelectionBatch::build(
            &[rel("src/check.rs")],
            root.path(),
            None,
            &files,
            None,
            &HashMap::new(),
            [policy],
            &PolicyBudget::default(),
            &eval_options(),
            None,
        )
        .unwrap();
        let ResidentPolicyDispatch::SelectedRoots {
            seed_files,
            unindexed_paths,
            ..
        } = selection
            .dispatch(&policy.definition().metadata.id)
            .unwrap()
        else {
            panic!("test policy must execute over selected roots");
        };
        assert_eq!(seed_files, &expected);
        assert_eq!(unindexed_paths.is_empty(), !expected.is_empty());
    }
}

#[test]
#[hardwon("a9735139813e: scope-only batch reservation admitted runs the report could not register")]
fn resident_selected_roots_reserve_full_batch_skeleton_before_streaming() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("clean.ts"), "export function clean() {}").unwrap();
    let inputs = ["test.first", "test.second"].map(|id| {
        let source = rust_match_target_policy(id).replace("language rust", "language typescript");
        embedded_input(&format!("{id}.rqlp"), &source)
    });
    let roots = (0..64)
        .map(|i| rel(&format!("src/{}/module_{i:02}.ts", "a".repeat(160))))
        .chain([rel("clean.ts")])
        .collect::<Vec<_>>();
    let scope = PolicyRunScope::selected_roots(roots.clone());
    // The old scope-only preflight charged exactly this much for both runs.
    // The descriptors and report metadata must also fit before any emission.
    let old_scope_only_bytes = 2 * (size_of::<PolicyRun>() + retained_extra(&scope)) + 4096;
    let per_policy = PolicyBudget::builder()
        .with_max_retained_report_bytes(old_scope_only_bytes / 2 + 4096)
        .unwrap()
        .with_max_diagnostics(1)
        .unwrap()
        .build()
        .unwrap();
    let batch_budget = PolicyBatchBudget::builder()
        .with_per_policy(per_policy)
        .unwrap()
        .with_max_retained_report_bytes(old_scope_only_bytes)
        .unwrap()
        .build()
        .unwrap();
    let streamed = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&streamed);
    let token = CancellationToken::new().with_result_sink(move |kind, _| {
        if kind == POLICY_RUN_RESULT_KIND {
            count.fetch_add(1, Ordering::Relaxed);
        }
    });
    let outcome = evaluate_policy_inputs_with_limits(
        root.path(),
        &inputs,
        &eval_options()
            .with_resident_selected_roots(roots)
            .with_run_streaming(true),
        batch_budget,
        PolicyRegistryLimits::default(),
        PolicyWorkspaceSource::Root,
        None,
        None,
        None,
        None,
        None,
        Some(&token),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    );
    assert_eq!(streamed.load(Ordering::Relaxed), 0);
    let error = outcome
        .err()
        .expect("full mandatory report exceeds batch budget");
    assert!(
        error
            .to_string()
            .contains("failed to reserve resident selected-roots scope in batch budget"),
        "{error}"
    );
}

#[test]
#[hardwon("a9735139813e: one root gap crowded out the mandatory fail-closed diagnostic")]
fn resident_selected_roots_prioritize_the_fail_closed_diagnostic() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("clean.ts"), "export function clean() {}").unwrap();
    let source = rust_match_target_policy("test.fail-closed")
        .replace("language rust", "language typescript")
        .replace(
            ":type match",
            ":type match\n      :on-unknown (on-unknown :verdict fail-closed)",
        );
    let paths = [PathBuf::from("match.rqlp")];
    fs::write(root.path().join(&paths[0]), source).unwrap();
    let evaluate = |per_policy| {
        let batch_budget = PolicyBatchBudget::builder()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        let outcome = evaluate_policy_files_with_limits(
            root.path(),
            &paths,
            &eval_options()
                .with_fail_on(PolicyFailOn::Warning)
                .with_resident_selected_roots([rel("clean.ts"), rel("missing.ts")]),
            batch_budget,
            PolicyRegistryLimits::default(),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let [run] = outcome.report().runs() else {
            panic!(
                "expected one fail-closed run: {:?}",
                outcome.report().diagnostics()
            );
        };
        assert_eq!(run.unknown_verdict(), Some(UnknownVerdict::FailClosed));
        assert!(matches!(
            run.completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
        ));
        assert!(run.diagnostics_truncated());
        assert_eq!(run.diagnostics().len(), 1);
        assert_eq!(
            run.diagnostics()[0].code(),
            &PolicyDiagnosticCode::UnknownVerdictFailClosed
        );
        assert_eq!(outcome.status(), PolicyReportStatus::Finding);
        outcome
    };
    let count_limited = evaluate(
        PolicyBudget::builder()
            .with_max_diagnostics(1)
            .unwrap()
            .build()
            .unwrap(),
    );
    let report = count_limited.report();
    let verdict_only_bytes = report.runs()[0].retained_size()
        + report.rules()[0].retained_size()
        + crate::report::PER_POLICY_INCOMPLETE_REASON_ALLOWANCE;
    evaluate(
        PolicyBudget::builder()
            .with_max_diagnostics(2)
            .unwrap()
            .with_max_retained_report_bytes(verdict_only_bytes)
            .unwrap()
            .build()
            .unwrap(),
    );
}

#[test]
#[hardwon(
    "cfd4b1616f83: an admitted suppression audit crowded out the mandatory selected-roots roster"
)]
fn resident_selected_roots_roll_back_audits_that_do_not_fit_the_registered_skeleton() {
    check_resident_audit_rollback("");
}

#[test]
#[hardwon("400d74045b41: rolling back an exact audit did not reconsider inline acceptance")]
fn resident_selected_roots_recompute_inline_audit_after_exact_rollback() {
    check_resident_audit_rollback("// bifrost: ignore[test.audit-budget] -- reviewed\n");
}

fn check_resident_audit_rollback(inline: &str) {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("selected.ts"),
        format!("{inline}export function target() {{}}"),
    )
    .unwrap();
    let policy_id = "test.audit-budget";
    let source =
        rust_match_target_policy(policy_id).replace("language rust", "language typescript");
    let paths = [PathBuf::from("match.rqlp")];
    fs::write(root.path().join(&paths[0]), source).unwrap();
    // These Rust paths contribute to the roster without adding TypeScript
    // coverage gaps. The only evaluated finding comes from selected.ts.
    let roots = (0..100)
        .map(|i| rel(&format!("src/{}/module_{i:03}.rs", "a".repeat(160))))
        .chain([rel("selected.ts")])
        .collect::<Vec<_>>();
    let options = eval_options()
        .with_fail_on(PolicyFailOn::Warning)
        .with_resident_selected_roots(roots.clone());
    let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let initial = evaluate_policy_files(root.path(), &paths, &options, &retention).unwrap();
    let run = run_by_id(initial.report(), policy_id);
    let [finding] = run.findings() else {
        panic!("expected one finding")
    };
    let records = [finding.id().to_string(), format!("{:064x}", 1)]
        .into_iter()
        .map(|id| {
            crate::policy_suppressions::accepted_suppression_record(
                policy_id,
                &id,
                Some(&run.policy_hash().to_string()),
                &"a".repeat(4096),
                None,
                None,
                Some("selected.ts"),
            )
        })
        .collect();
    crate::policy_suppressions::write_policy_suppressions(
        root.path(),
        crate::suppression::DEFAULT_POLICY_SUPPRESSION_PATH,
        records,
    );
    let roomy = evaluate_policy_files(root.path(), &paths, &options, &retention).unwrap();
    assert!(
        run_by_id(roomy.report(), policy_id).findings()[0]
            .suppression()
            .is_some()
    );

    let make_budget = |bytes: usize| {
        PolicyBatchBudget::builder()
            .with_per_policy(
                PolicyBudget::builder()
                    .with_max_retained_report_bytes(bytes)
                    .unwrap()
                    .build()
                    .unwrap(),
            )
            .unwrap()
            .with_max_retained_report_bytes(bytes)
            .unwrap()
            .build()
            .unwrap()
    };
    // Measure the mandatory boundary, then leave room for the finding and
    // rollback diagnostic while the two 4 KiB suppression reasons cannot fit.
    let (skeleton, _) = roomy.report().runs()[0]
        .clone()
        .into_report_parts_for_test();
    let mut probe = PolicyReportBuilder::new_with_suppression_audit(
        make_budget(26_000),
        1,
        roomy.report().evaluation().clone(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let Err(PolicyReportBuilderError::BatchRetentionExceeded { retained_bytes, .. }) =
        probe.register_policy(roomy.report().rules()[0].clone(), skeleton)
    else {
        panic!("the large roster must exceed the probe batch cap");
    };
    let budget = make_budget(retained_bytes + 6_500);
    let outcome = evaluate_policy_files_with_limits(
        root.path(),
        &paths,
        &options,
        budget,
        PolicyRegistryLimits::default(),
        &retention,
    )
    .unwrap();
    let report = outcome.report();
    let run = run_by_id(report, policy_id);
    assert_eq!(run.scope().unwrap().seed_files().len(), roots.len());
    assert!(report.suppressions().is_empty());
    assert!(report.diagnostics().iter().any(|diag| {
        diag.code() == PolicyReportDiagnosticCode::SuppressionAuditRetentionExceeded
    }));
    let [finding] = run.findings() else {
        panic!(
            "expected the finding to survive audit rollback: {:?}",
            run.completion()
        );
    };
    assert_eq!(finding.inline_suppression().is_some(), !inline.is_empty());
    assert_eq!(finding.is_accepted(), !inline.is_empty());
}

#[test]
#[hardwon("212aa264d54f: selected runs streamed before report construction could refuse")]
fn resident_selected_roots_emit_nothing_before_report_refusal() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("selected.ts"),
        "export function target() {}",
    )
    .unwrap();
    let source =
        rust_match_target_policy("test.buffered").replace("language rust", "language typescript");
    let inputs = [embedded_input("match.rqlp", &source)];
    let streamed = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&streamed);
    let reached_report = Arc::new(AtomicBool::new(false));
    let reached = Arc::clone(&reached_report);
    let token = CancellationToken::new();
    let stop = token.clone();
    let token = token
        .with_phase_sink(move |phase| {
            if phase == "assembling the policy report" {
                reached.store(true, Ordering::Relaxed);
                stop.cancel();
            }
        })
        .with_result_sink(move |kind, _| {
            if kind == POLICY_RUN_RESULT_KIND {
                count.fetch_add(1, Ordering::Relaxed);
            }
        });
    let outcome = evaluate_policy_inputs_with_limits(
        root.path(),
        &inputs,
        &eval_options()
            .with_resident_selected_roots([rel("selected.ts")])
            .with_run_streaming(true),
        PolicyBatchBudget::default(),
        PolicyRegistryLimits::default(),
        PolicyWorkspaceSource::Root,
        None,
        None,
        None,
        None,
        None,
        Some(&token),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    );
    assert!(reached_report.load(Ordering::Relaxed));
    assert!(outcome.is_err(), "the report admission was cancelled");
    assert_eq!(streamed.load(Ordering::Relaxed), 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "212aa264d54f: registering whole-workspace runs first changed tight-budget audit admission"
)]
fn non_resident_tight_budget_preserves_legacy_audit_rollback() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("selected.ts"),
        "export function target() {}",
    )
    .unwrap();
    let policy_id = "test.audit-budget-control";
    let source =
        rust_match_target_policy(policy_id).replace("language rust", "language typescript");
    let paths = [PathBuf::from("match.rqlp")];
    fs::write(root.path().join(&paths[0]), source).unwrap();
    let options = eval_options().with_fail_on(PolicyFailOn::Warning);
    let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let initial = evaluate_policy_files(root.path(), &paths, &options, &retention).unwrap();
    let run = run_by_id(initial.report(), policy_id);
    let finding = &run.findings()[0];
    let records = [finding.id().to_string(), format!("{:064x}", 1)]
        .into_iter()
        .map(|id| {
            crate::policy_suppressions::accepted_suppression_record(
                policy_id,
                &id,
                Some(&run.policy_hash().to_string()),
                &"a".repeat(4096),
                None,
                None,
                Some("selected.ts"),
            )
        })
        .collect();
    crate::policy_suppressions::write_policy_suppressions(
        root.path(),
        crate::suppression::DEFAULT_POLICY_SUPPRESSION_PATH,
        records,
    );
    let budget = PolicyBatchBudget::builder()
        .with_per_policy(
            PolicyBudget::builder()
                .with_max_retained_report_bytes(27_000)
                .unwrap()
                .build()
                .unwrap(),
        )
        .unwrap()
        .with_max_retained_report_bytes(27_000)
        .unwrap()
        .build()
        .unwrap();
    let outcome = evaluate_policy_files_with_limits(
        root.path(),
        &paths,
        &options,
        budget,
        PolicyRegistryLimits::default(),
        &retention,
    )
    .unwrap();
    assert!(outcome.report().suppressions().is_empty());
    assert_eq!(outcome.report().diagnostics().len(), 1);
    assert_eq!(
        outcome.report().diagnostics()[0].code(),
        PolicyReportDiagnosticCode::SuppressionAuditRetentionExceeded
    );
    let run = run_by_id(outcome.report(), policy_id);
    assert_eq!(run.completion(), &PolicyRunCompletion::Complete);
    assert!(!run.findings()[0].is_accepted());
}

#[test]
#[hardwon(
    "400d74045b41: resident selected-root streaming emitted reviewed runs under the pre-review payload key"
)]
fn resident_selected_roots_only_emit_the_final_report() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("selected.ts"),
        "export function target() {}",
    )
    .unwrap();
    let source = rust_match_target_policy("test.final-report")
        .replace("language rust", "language typescript");
    let inputs = [embedded_input("match.rqlp", &source)];
    let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let options = eval_options().with_run_streaming(true);
    for (options, expected_notifications) in [
        (
            options
                .clone()
                .with_resident_selected_roots([rel("selected.ts")]),
            0,
        ),
        (options, 1),
    ] {
        let streamed = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&streamed);
        let token = CancellationToken::new().with_result_sink(move |kind, _| {
            if kind == POLICY_RUN_RESULT_KIND {
                count.fetch_add(1, Ordering::Relaxed);
            }
        });
        let outcome = evaluate_policy_inputs_with_limits(
            root.path(),
            &inputs,
            &options,
            PolicyBatchBudget::default(),
            PolicyRegistryLimits::default(),
            PolicyWorkspaceSource::Root,
            None,
            None,
            None,
            None,
            None,
            Some(&token),
            &retention,
        )
        .unwrap();
        assert_eq!(outcome.report().runs()[0].findings().len(), 1);
        assert_eq!(streamed.load(Ordering::Relaxed), expected_notifications);
    }
}

#[test]
#[hardwon(
    "#15238: resident selected_roots panicked with `runnable policy has a scope` when any policy was marked not_run for an unavailable capability"
)]
fn resident_selected_roots_reports_capability_unavailable_policy_as_not_run_without_panicking() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();
    fs::write(root.path().join("src/other.rs"), "pub fn target() {}\n").unwrap();
    fs::write(root.path().join("script.py"), "x = 1\n").unwrap();

    let runnable_source = rust_match_target_policy("test.resident.runnable");
    let py_models_source = rust_match_target_policy("test.resident.unavailable.python-models");
    let unknown_cap_source = rust_match_target_policy("test.resident.unavailable.unknown-cap");

    let inputs = [
        embedded_input("runnable.rqlp", &runnable_source),
        PolicyEvaluationInput::embedded_with_selection(
            PolicySourceIdentity::new("py-models.rqlp"),
            &py_models_source,
            vec!["python-declaration-models".to_owned()],
            Some(PolicySelectionProvenance::PackCategoryOrDefault),
        ),
        PolicyEvaluationInput::embedded_with_selection(
            PolicySourceIdentity::new("unknown-cap.rqlp"),
            &unknown_cap_source,
            vec!["future-unshipped-capability".to_owned()],
            Some(PolicySelectionProvenance::ExplicitPolicyId),
        ),
    ];

    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();

    let whole_outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options(),
        None,
        &retention,
    )
    .expect("whole-workspace run with capability-unavailable policies must succeed");

    let resident_outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options().with_resident_selected_roots([rel("src/lib.rs")]),
        None,
        &retention,
    )
    .expect("resident selected_roots run with capability-unavailable policies must not panic");

    // Runnable policy ran on selected_roots (`src/lib.rs` only, not `src/other.rs`).
    let resident_runnable = run_by_id(resident_outcome.report(), "test.resident.runnable");
    assert_eq!(
        resident_runnable.completion(),
        &PolicyRunCompletion::Complete
    );
    assert_eq!(resident_runnable.findings().len(), 1);
    assert_eq!(
        resident_runnable.findings()[0].primary().path(),
        "src/lib.rs"
    );
    let scope = resident_runnable
        .scope()
        .expect("runnable policy under selected_roots must carry a scope");
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);

    // Both unavailable policies report identical NotRun runs and report accounting
    // to the whole-workspace path, and carry no resident scope.
    for id in [
        "test.resident.unavailable.python-models",
        "test.resident.unavailable.unknown-cap",
    ] {
        let whole_run = run_by_id(whole_outcome.report(), id);
        let resident_run = run_by_id(resident_outcome.report(), id);
        assert!(
            matches!(
                resident_run.completion(),
                PolicyRunCompletion::NotRun { .. }
            ),
            "expected NotRun completion for {id}, got {:?}",
            resident_run.completion()
        );
        assert_eq!(resident_run.scope(), None);
        assert_eq!(
            resident_run, whole_run,
            "resident selected_roots not_run accounting for {id} must match whole-workspace"
        );
    }

    assert_eq!(
        serde_json::to_value(resident_outcome.report().rules()).unwrap(),
        serde_json::to_value(whole_outcome.report().rules()).unwrap(),
        "rule descriptors must match whole-workspace accounting"
    );
    assert_eq!(
        resident_outcome.report().runs().len(),
        whole_outcome.report().runs().len()
    );
    assert_eq!(resident_outcome.status(), whole_outcome.status());
    assert_eq!(resident_outcome.exit_status(), whole_outcome.exit_status());
}

#[test]
#[hardwon(
    "#15238: resident selected_roots with zero runnable policies (all not_run) must complete cleanly"
)]
fn resident_selected_roots_all_not_run_policies_complete_without_panicking() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();
    fs::write(root.path().join("script.py"), "x = 1\n").unwrap();

    let py_models_source = rust_match_target_policy("test.resident.only-not-run");
    let inputs = [PolicyEvaluationInput::embedded_with_selection(
        PolicySourceIdentity::new("py-models.rqlp"),
        &py_models_source,
        vec!["python-declaration-models".to_owned()],
        Some(PolicySelectionProvenance::PackCategoryOrDefault),
    )];

    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();

    let whole_outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options(),
        None,
        &retention,
    )
    .expect("whole-workspace all-not-run must succeed");
    let resident_outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &eval_options().with_resident_selected_roots([rel("src/lib.rs")]),
        None,
        &retention,
    )
    .expect("resident selected_roots all-not-run must succeed");

    assert_eq!(
        resident_outcome.report().runs(),
        whole_outcome.report().runs()
    );
    assert_eq!(
        serde_json::to_value(resident_outcome.report().rules()).unwrap(),
        serde_json::to_value(whole_outcome.report().rules()).unwrap()
    );
    assert_eq!(resident_outcome.status(), whole_outcome.status());
    assert_eq!(resident_outcome.exit_status(), whole_outcome.exit_status());
}

#[test]
#[hardwon(
    "#15238: internal resident dispatch mismatch must fail closed with typed error instead of panicking"
)]
fn resident_scope_reservation_and_dispatch_fail_closed_on_internal_mismatch() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub fn target() {}\n").unwrap();

    let source = rust_match_target_policy("test.resident.missing-dispatch");
    let mut registry = PolicyRegistry::new_without_workspace(
        Arc::new(TaintCatalogRegistry::new_without_workspace(
            CatalogRegistryLimits::default(),
        )),
        PolicyRegistryLimits::default(),
    );
    let policy_id = registry
        .register_policy_bytes(PolicySourceIdentity::new("missing.rqlp"), source.as_bytes())
        .expect("policy registers cleanly")
        .definition()
        .metadata
        .id
        .clone();

    // Deliberately build ResidentSelectionBatch with an empty runnable slice so
    // `policy_id` is absent from `dispatch_by_policy`.
    let batch_budget = PolicyBatchBudget::default();
    let selection = ResidentSelectionBatch::build(
        &[rel("src/lib.rs")],
        root.path(),
        None,
        &[],
        None,
        &HashMap::new(),
        std::iter::empty(),
        batch_budget.per_policy(),
        &eval_options(),
        None,
    )
    .expect("empty selection batch builds");

    let dispatch_err = selection
        .require_dispatch(&policy_id)
        .expect_err("missing dispatch must fail closed rather than panic");
    assert_eq!(
        dispatch_err.kind(),
        PolicyCoordinatorErrorKind::InternalDispatchMismatch
    );
    assert!(
        dispatch_err
            .to_string()
            .contains("internal_dispatch_mismatch"),
        "expected named mismatch reason, got: {dispatch_err}"
    );

    let report_evaluation = PolicyReportEvaluationContext::new(
        PolicyEvaluationDate::from_ymd(2026, 11, 22).unwrap(),
        Vec::new(),
        eval_options().scope(),
        PolicyScopeDocumentState::NotFound,
    );
    let reserve_err = reserve_resident_selection_scopes(
        batch_budget,
        &report_evaluation,
        &[InputOutcome::Runnable(policy_id.clone())],
        &registry,
        &selection,
        &HashMap::new(),
    )
    .expect_err("mismatched Runnable input without dispatch must fail closed");
    assert_eq!(
        reserve_err.kind(),
        PolicyCoordinatorErrorKind::InternalDispatchMismatch
    );
    assert!(
        reserve_err.to_string().contains(policy_id.as_str()),
        "expected failing policy id in error message, got: {reserve_err}"
    );

    // A NotRun input missing its preconstructed run must also fail closed, never panic.
    let missing_not_run_err = reserve_resident_selection_scopes(
        batch_budget,
        &report_evaluation,
        &[InputOutcome::NotRun(policy_id)],
        &registry,
        &selection,
        &HashMap::new(),
    )
    .expect_err("NotRun input missing its preconstructed run must fail closed");
    assert_eq!(
        missing_not_run_err.kind(),
        PolicyCoordinatorErrorKind::InternalDispatchMismatch
    );
}

fn selected_set_policy(id: &str, selector: &str) -> PolicyEvaluationInput {
    embedded_input(
        &format!("{id}.rqlp"),
        &format!(
            r#"(policy :schema-version 1 :id "{id}" :name "Set fixture" :message "Selected row"
              :severity warning :analysis (analysis :type match :selector (rql :schema-version 1
                {selector})))"#
        ),
    )
}

fn run_selected_set_fixture(
    root: &Path,
    inputs: &[PolicyEvaluationInput],
    options: &PolicyEvaluationOptions,
) -> PolicyBatchOutcome {
    evaluate_policy_inputs_with_analyzer(
        root,
        inputs,
        &build_persisted_workspace(root),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        options,
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap()
}

#[test]
#[hardwon("#15246: unsupported exclusion seed features require whole-workspace evaluation")]
fn resident_selected_roots_except_routes_by_seed_feature_support() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("keep.py"), "value = {'keep': 1}\n").unwrap();
    fs::write(root.path().join("out.py"), "value = {'out': 1, 'out': 2}\n").unwrap();
    let inputs = [
        selected_set_policy(
            "test.unbounded-duplicate-key",
            r#"(except (where "keep.py" (language python (object_property)))
                (object_property :duplicate-key true))"#,
        ),
        selected_set_policy(
            "test.python-duplicate-key",
            r#"(except (where "keep.py" (language python (object_property)))
                (language python (object_property :duplicate-key true)))"#,
        ),
    ];
    let whole = run_selected_set_fixture(root.path(), &inputs, &eval_options());
    let selected = run_selected_set_fixture(
        root.path(),
        &inputs,
        &eval_options().with_resident_selected_roots([rel("keep.py")]),
    );
    let fallback = run_by_id(selected.report(), "test.unbounded-duplicate-key");
    assert_eq!(
        fallback.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    assert_selected_run_matches_whole(
        fallback,
        run_by_id(whole.report(), "test.unbounded-duplicate-key"),
    );
    let local = run_by_id(selected.report(), "test.python-duplicate-key");
    assert_eq!(
        local.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    assert_eq!(local.findings().len(), 1, "{local:?}");
    assert_selected_findings_match_whole_slice(
        local,
        run_by_id(whole.report(), "test.python-duplicate-key"),
        &["keep.py"],
    );
}

#[test]
#[hardwon("#15246: a refused selected root must preserve definite Except findings on clean roots")]
fn resident_selected_roots_except_retains_clean_finding_with_refused_root() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("clean.rs"), "fn keep() {}\n").unwrap();
    fs::write(root.path().join("refused.rs"), b"fn skip() {\0}\n").unwrap();
    let id = "test.except-mixed-refusal";
    let inputs = [selected_set_policy(
        id,
        r#"(language rust (except (function) (function :name "skip")))"#,
    )];
    let paths = ["clean.rs", "refused.rs"];
    let whole = run_selected_set_fixture(root.path(), &inputs, &eval_options());
    let selected = run_selected_set_fixture(
        root.path(),
        &inputs,
        &eval_options().with_resident_selected_roots(paths.map(rel)),
    );
    let selected_run = run_by_id(selected.report(), id);
    assert_eq!(
        selected_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    assert_eq!(selected_run.findings().len(), 1, "{selected_run:?}");
    assert_eq!(selected_run.findings()[0].primary().path(), "clean.rs");
    assert!(
        matches!(selected_run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. }
            if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)),
        "{selected_run:?}"
    );
    assert!(
        selected_run.diagnostics().iter().any(|diagnostic| {
            diagnostic.code().stable_label() == "code_query/path_derivation_incomplete"
                && diagnostic.message().contains("refused.rs")
        }),
        "{selected_run:?}"
    );
    assert_selected_findings_match_whole_slice(selected_run, run_by_id(whole.report(), id), &paths);
}

#[test]
#[hardwon(
    "#15246: nested differences and undecoded values outside selected roots must preserve findings"
)]
fn resident_selected_roots_family_two_differences_match_whole_finding_json() {
    let root = tempfile::tempdir().unwrap();
    for (path, source) in [
        (
            "manager.py",
            concat!(
                "class NeedsManager:\n    def __del__(self): pass\n\n",
                "class HasEnter:\n    def __del__(self): pass\n    def __enter__(self): pass\n\n",
                "class HasExit:\n    def __del__(self): pass\n    def __exit__(self, *args): pass\n",
            ),
        ),
        ("other.py", "class Other:\n    def __del__(self): pass\n"),
        (
            "clean.rs",
            r#"fn clean() { let url = "http://example.com"; format("http://{host}"); }"#,
        ),
        (
            "dirty.rs",
            concat!(
                r#"fn dirty() { let url = "http://dirty.example"; format("\"#,
                "\u{1f4a9}",
                r#""); }"#,
            ),
        ),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let inputs = [
        selected_set_policy(
            "test.should-be-context-manager",
            r#"(language python
                (except
                    (except
                        (class :has (method :name "__del__"))
                        (class :has (method :name "__enter__")))
                    (class :has (method :name "__exit__"))))"#,
        ),
        selected_set_policy(
            "test.non-https-url",
            r#"(language rust
                (except
                    (string_literal (value/regex "^http://")
                        (not (value/regex "^http://localhost(?::|/|$)")))
                    (inside (call :callee (name "format"))
                        (string_literal (value/regex "^http://\\{[^{]")))))"#,
        ),
    ];
    let paths = ["manager.py", "clean.rs"];
    let whole = run_selected_set_fixture(root.path(), &inputs, &eval_options());
    let whole_context = run_by_id(whole.report(), "test.should-be-context-manager");
    assert_eq!(whole_context.findings().len(), 2, "{whole_context:?}");
    let whole_url = run_by_id(whole.report(), "test.non-https-url");
    assert_eq!(whole_url.findings().len(), 1, "{whole_url:?}");
    assert!(
        whole_url.diagnostics().iter().any(|diagnostic| {
            diagnostic.code().stable_label() == "code_query/unsupported_structural_feature"
                && diagnostic
                    .message()
                    .contains("decoded string-value comparison")
        }),
        "{whole_url:?}"
    );

    let selected = run_selected_set_fixture(
        root.path(),
        &inputs,
        &eval_options().with_resident_selected_roots(paths.map(rel)),
    );
    for (id, path) in [
        ("test.should-be-context-manager", "manager.py"),
        ("test.non-https-url", "clean.rs"),
    ] {
        let selected_run = run_by_id(selected.report(), id);
        assert_eq!(
            selected_run.scope().unwrap().kind(),
            PolicyRunScopeKind::SelectedRoots
        );
        assert_eq!(selected_run.completion(), &PolicyRunCompletion::Complete);
        assert_eq!(selected_run.findings().len(), 1, "{selected_run:?}");
        assert_eq!(selected_run.findings()[0].primary().path(), path);
        assert_selected_findings_match_whole_slice(
            selected_run,
            run_by_id(whole.report(), id),
            &paths,
        );
    }
}

#[test]
#[hardwon(
    "#15246: recovered syntax outside the selection erased otherwise definite Except findings"
)]
fn resident_selected_roots_except_matches_whole_finding_json_with_recovery_outside_selection() {
    let root = tempfile::tempdir().unwrap();
    for (path, contents) in [
        (
            "good.rs",
            r#"fn good() { let url = "http://example.com"; }"#,
        ),
        ("safe.rs", r#"fn safe() { emit("http://safe.example"); }"#),
        (
            "broken.rs",
            r#"fn broken() { let url = "http://broken.example"; emit("https://example.org"); let x = @; }"#,
        ),
    ] {
        fs::write(root.path().join(path), contents).unwrap();
    }
    let seed = r#"(string_literal (value/regex "^http://"))"#;
    let inputs = [selected_set_policy(
        "test.url-difference",
        &format!(r#"(language rust (except {seed} (inside (call :callee "emit") {seed})))"#),
    )];
    let run =
        |options: &PolicyEvaluationOptions| run_selected_set_fixture(root.path(), &inputs, options);
    let whole = run(&eval_options());
    let whole_run = run_by_id(whole.report(), "test.url-difference");
    assert_eq!(whole_run.findings().len(), 1, "{whole_run:?}");
    assert_eq!(whole_run.findings()[0].primary().path(), "good.rs");
    assert!(
        whole_run.diagnostics().iter().any(|diagnostic| {
            diagnostic.code().stable_label() == "code_query/recovered_syntax_incomplete"
                && diagnostic.message().contains("broken.rs")
        }),
        "{whole_run:?}"
    );

    for paths in [
        &["good.rs", "safe.rs"][..],
        &["good.rs", "safe.rs", "broken.rs"][..],
    ] {
        let selected =
            run(&eval_options().with_resident_selected_roots(paths.iter().map(|p| rel(p))));
        let selected_run = run_by_id(selected.report(), "test.url-difference");
        assert_eq!(
            selected_run.scope().unwrap().kind(),
            PolicyRunScopeKind::SelectedRoots
        );
        assert_selected_findings_match_whole_slice(selected_run, whole_run, paths);
        if paths.contains(&"broken.rs") {
            assert_selected_run_matches_whole(selected_run, whole_run);
        } else {
            assert_eq!(selected_run.completion(), &PolicyRunCompletion::Complete);
        }
    }
}

#[test]
#[hardwon("#15246: file-keyed Python variable differences must preserve their full finding JSON")]
fn resident_selected_roots_python_except_matches_whole_finding_json() {
    let root = tempfile::tempdir().unwrap();
    let source = "value = 1\ndef shadow():\n    value = 2\n    list = []\n    return value, list\n";
    for path in ["a.py", "b.py"] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let inputs = [
        selected_set_policy(
            "test.variable-peers",
            r#"
          (language python (except
            (filter :where ((scope_kind eq function) (related_scope_kind eq module) (name eq "value"))
              (python-variable-peers (python-variable-of (bindings))))
            (filter :where ((definition_kind eq import) (related_has_import eq true))
              (python-variable-peers (python-variable-of (bindings))))))"#,
        ),
        selected_set_policy(
            "test.variable-definitions",
            r#"
          (language python (except
            (filter :where ((scope_kind eq function) (is_builtin eq true))
              (python-variable-definitions (python-variable-of (bindings))))
            (filter :where ((name eq "id"))
              (python-variable-definitions (python-variable-of (bindings))))))"#,
        ),
    ];
    let run =
        |options: &PolicyEvaluationOptions| run_selected_set_fixture(root.path(), &inputs, options);
    let whole = run(&eval_options());
    for paths in [&["a.py"][..], &["a.py", "b.py"][..]] {
        let selected =
            run(&eval_options().with_resident_selected_roots(paths.iter().map(|p| rel(p))));
        for id in ["test.variable-peers", "test.variable-definitions"] {
            let whole_run = run_by_id(whole.report(), id);
            let selected_run = run_by_id(selected.report(), id);
            assert_eq!(
                selected_run.scope().unwrap().kind(),
                PolicyRunScopeKind::SelectedRoots
            );
            assert!(
                !selected_run.findings().is_empty(),
                "{id}: {selected_run:?}"
            );
            assert_selected_findings_match_whole_slice(selected_run, whole_run, paths);
        }
    }
}

#[test]
#[hardwon(
    "#15246: selected-root intersections must keep findings and report later-branch syntax recovery"
)]
fn resident_selected_roots_intersect_matches_whole_finding_json_and_reports_recovery() {
    let root = tempfile::tempdir().unwrap();
    for path in ["a.kt", "b.kt"] {
        fs::write(root.path().join(path), "fun target(): Int = 1\n").unwrap();
    }
    fs::write(
        root.path().join("broken.kt"),
        "fun broken(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
    )
    .unwrap();
    let inputs = [
        selected_set_policy(
            "test.intersect-findings",
            r#"(language kotlin (intersect (function) (function :name "target")))"#,
        ),
        selected_set_policy(
            "test.intersect-recovery",
            r#"(language kotlin (intersect (where "a.kt" (function)) (if)))"#,
        ),
    ];
    let run =
        |options: &PolicyEvaluationOptions| run_selected_set_fixture(root.path(), &inputs, options);
    let whole = run(&eval_options());
    for paths in [&["a.kt"][..], &["a.kt", "b.kt", "broken.kt"][..]] {
        let selected =
            run(&eval_options().with_resident_selected_roots(paths.iter().map(|p| rel(p))));
        let selected_run = run_by_id(selected.report(), "test.intersect-findings");
        assert_eq!(
            selected_run.scope().unwrap().kind(),
            PolicyRunScopeKind::SelectedRoots
        );
        assert!(!selected_run.findings().is_empty(), "{selected_run:?}");
        assert_selected_findings_match_whole_slice(
            selected_run,
            run_by_id(whole.report(), "test.intersect-findings"),
            paths,
        );
    }

    let selected = run(&eval_options().with_resident_selected_roots([rel("broken.kt")]));
    let selected_run = run_by_id(selected.report(), "test.intersect-recovery");
    assert_eq!(
        selected_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    assert!(selected_run.findings().is_empty(), "{selected_run:?}");
    assert!(matches!(
        selected_run.completion(),
        PolicyRunCompletion::Inconclusive { .. }
    ));
    assert!(
        selected_run.diagnostics().iter().any(|diagnostic| {
            diagnostic.code().stable_label() == "code_query/recovered_syntax_incomplete"
                && diagnostic.message().contains("broken.kt")
        }),
        "{selected_run:?}"
    );
}

#[test]
#[hardwon("#15246: unsearched selected roots in a later set operand lost their typed coverage gap")]
fn resident_selected_roots_set_operands_report_capability_gaps() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("ordinary.rs"), "fn entry() {}").unwrap();
    fs::write(root.path().join("embedded.erb"), "<%= entry() %>").unwrap();
    fs::write(root.path().join("refused.rs"), b"fn refused() {\0}\n").unwrap();
    let inputs = [
        selected_set_policy(
            "test.except-gaps",
            r#"(except (where "ordinary.rs" (language rust (function)))
                (union (language rust (function)) (language ruby (method))))"#,
        ),
        selected_set_policy(
            "test.intersect-gaps",
            r#"(intersect (where "ordinary.rs" (language rust (function))) (function))"#,
        ),
    ];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let workspace = build_persisted_workspace(root.path());
    for path in ["refused.rs", "absent.rs", "embedded.erb"] {
        let run = evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &eval_options().with_resident_selected_roots([rel(path)]),
            None,
            &budget,
        )
        .unwrap();
        for id in ["test.except-gaps", "test.intersect-gaps"] {
            let run = run_by_id(run.report(), id);
            assert_eq!(
                run.scope().unwrap().kind(),
                PolicyRunScopeKind::SelectedRoots
            );
            assert!(
                matches!(run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)),
                "{path}: {run:?}"
            );
            let code = if path.ends_with(".erb") {
                "code_query/missing_structural_adapter"
            } else {
                "code_query/path_derivation_incomplete"
            };
            assert!(
                run.diagnostics().iter().any(|diagnostic| {
                    diagnostic.code().stable_label() == code && diagnostic.message().contains(path)
                }),
                "{path}: {run:?}"
            );
        }
    }
}

#[test]
#[hardwon("#15246: admitting cross-file or value-dependent sets can hide findings or exclusions")]
fn resident_selected_roots_nonlocal_sets_preserve_whole_workspace_fallback() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"set-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"lib.rs\"\n",
    ).unwrap();
    for (path, source) in [
        ("lib.rs", "pub mod a; pub mod b;"),
        ("a.rs", "pub fn target() {}"),
        ("b.rs", "pub fn caller() { crate::a::target(); }"),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let inputs = [
        selected_set_policy(
            "test.cross-file-except",
            r#"(language rust (call-sites-to :proof proven (enclosing-decl
              (except (function :name "target") (function :name "helper")))))"#,
        ),
        selected_set_policy(
            "test.cross-file-intersect",
            r#"(language rust (intersect (callers (enclosing-decl (function :name "target")))
              (enclosing-decl (function :name "caller"))))"#,
        ),
        selected_set_policy(
            "test.value-dependent-except",
            r#"(language rust (except (occurrences :role callee_position)
              (filter :where ((target_kind eq (enum resolved))) (occurrences :role callee_position))))"#,
        ),
    ];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &build_persisted_workspace(root.path()),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("b.rs")]),
        None,
        &budget,
    )
    .unwrap();
    for id in [
        "test.cross-file-except",
        "test.cross-file-intersect",
        "test.value-dependent-except",
    ] {
        let run = run_by_id(outcome.report(), id);
        let scope = run.scope().unwrap();
        assert_eq!(
            scope.kind(),
            PolicyRunScopeKind::SelectedRoots,
            "{id}: {run:?}"
        );
        assert_eq!(scope.fallback_origin(), None);
    }
    let run = run_by_id(outcome.report(), "test.cross-file-except");
    assert!(
        run.findings()
            .iter()
            .any(|finding| finding.primary().path() == "b.rs"),
        "{run:?}"
    );
}

#[test]
#[hardwon(
    "#15246: an incomplete lexical environment in another file must preserve selected alert findings"
)]
fn resident_selected_roots_alert_call_preserves_findings_after_outside_var_recovery() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("keep.js"), "alert(\"hi\");\n").unwrap();
    fs::write(
        root.path().join("broken.js"),
        "alert(\"x\");\nvar bad = ;\n",
    )
    .unwrap();
    // The same JavaScript alert selector is public in the RQL set-tree tests.
    // Keep it inline: the open-core projection refuses a public file that
    // references the private CodeQL-parity fixture.
    let inputs = [selected_set_policy(
        "test.alert-call",
        r#"(except
              (occurrences-in :class reference :role value_reference
                (language javascript
                  (filter :where ((call_kind ne constructor))
                    (call-shape
                      (call :callee (identifier :name "alert"))))))
              (binding-occurrence
                (binding-of
                  (occurrences-in :class reference :role value_reference
                    (language javascript
                      (call :callee (identifier :name "alert")))))))"#,
    )];
    let whole = run_selected_set_fixture(root.path(), &inputs, &eval_options());
    let whole = run_by_id(whole.report(), "test.alert-call");
    assert!(
        whole.diagnostics().iter().any(|gap| {
            let message = gap.message();
            message.contains("broken.js")
                && message.contains("an activation interval could not be stated")
        }),
        "{whole:#?}"
    );
    let selected = run_selected_set_fixture(
        root.path(),
        &inputs,
        &eval_options().with_resident_selected_roots([rel("keep.js")]),
    );
    let selected = run_by_id(selected.report(), "test.alert-call");
    assert_eq!(
        selected.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    assert_eq!(selected.findings().len(), 1, "{selected:#?}");
    assert_selected_findings_match_whole_slice(selected, whole, &["keep.js"]);

    let workspace = build_persisted_workspace(root.path());
    let exclusion = brokk_bifrost_rql_api::query::CodeQuery::from_sexp(
        r#"(binding-occurrence
              (binding-of
                (occurrences-in :class reference :role value_reference
                  (language javascript (call :callee (identifier :name "alert"))))))"#,
    )
    .unwrap();
    let result = brokk_bifrost_rql::structural::search::execute_code_query_detailed(
        workspace.analyzer(),
        &exclusion,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(result.result.diagnostics.iter().any(|gap| {
        gap.code() == brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
            && gap.message().contains("an activation interval could not be stated")
            && gap.withheld_rows_path() == Some("broken.js")
    }), "{result:#?}");
}

#[test]
#[hardwon("#15246: a Ruby path exclusion can hide a whole-workspace adapter diagnostic")]
fn resident_selected_roots_ruby_path_exclusions_fall_back_to_workspace() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("keep.rs"),
        "fn keep() { let v = 1; let _ = v; }\n",
    )
    .unwrap();
    fs::write(root.path().join("other.rb"), "def example; 1; end\n").unwrap();
    let inputs = [
        selected_set_policy(
            "test.ruby-path-occurrences",
            r#"(except
            (where "keep.rs" (language rust (occurrences)))
            (occurrences-in (file-of (language ruby (paths)))))"#,
        ),
        selected_set_policy(
            "test.ruby-path-files",
            r#"(except
            (file-of (where "keep.rs" (language rust (function))))
            (file-of (language ruby (paths))))"#,
        ),
    ];
    let selected = run_selected_set_fixture(
        root.path(),
        &inputs,
        &eval_options().with_resident_selected_roots([rel("keep.rs")]),
    );
    let occurrence = run_by_id(selected.report(), "test.ruby-path-occurrences");
    assert_eq!(
        occurrence.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    let files = run_by_id(selected.report(), "test.ruby-path-files");
    assert_eq!(
        files.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
}

fn relational_root_policy(id: &str, plan: &str) -> String {
    format!(
        r#"(policy :schema-version 1 :id "{id}" :name "Relational roots" :message "Observed row"
          :severity warning :analysis (analysis :type assertion
            {plan}
            (group :name per-row :by (site.id) (aggregate :name n :op count))
            (assert :group per-row :value n :cardinality (exactly 0))))"#
    )
}

#[test]
#[hardwon("#15246: resident admission must prove all prepared bindings and relational operators")]
fn resident_relational_roots_require_prepared_bindings_and_file_isolating_keys() {
    use crate::evaluator::{
        ResidentSelectedRootsEligibility::{Eligible, WholeFallback},
        ResidentSelectedRootsFallbackReason::RelationalAssertion,
    };

    let check_source = |source: &str, label: &str, expected| {
        let registry =
            crate::test_support::registry_with_policy("relational-locality.rqlp", source, label);
        let policy = registry.policies().next().unwrap();
        assert_eq!(
            classify_resident_selected_roots_eligibility(policy),
            expected,
            "{label}",
        );
        if expected == Eligible {
            assert!(policy_supports_execution_scope(policy), "{label}");
        }
    };
    let check = |plan: &str, expected| {
        let source = relational_root_policy("test.relational-locality", plan);
        check_source(&source, plan, expected);
    };
    let binding = |query: &str| format!("(bind :name site :query (rql :schema-version 1 {query}))");
    for (operator, languages, seed) in [
        (
            "branch-relations :relation [redundant-boolean-return]",
            &[
                "java",
                "javascript",
                "typescript",
                "php",
                "ruby",
                "kotlin",
                "scala",
            ][..],
            "if",
        ),
        (
            "failure-handler-state",
            &[
                "java",
                "javascript",
                "typescript",
                "python",
                "php",
                "cpp",
                "kotlin",
                "scala",
                "ruby",
            ][..],
            "catch",
        ),
    ] {
        for language in languages {
            let query = format!("({operator} (language {language} ({seed})))");
            check(&binding(&query), Eligible);
        }
    }

    // Procedure IDs are not certified as own-file group keys. Exercise these
    // value-local producers as second bindings of a plan grouped by site.id.
    let seed = binding("(language java (callable))");
    for language in ["java", "javascript", "typescript", "php", "ruby", "kotlin"] {
        check(
            &format!(
                "{seed} (bind :name proc :query (rql :schema-version 1
                (procedure-of (language {language} (callable)))))"
            ),
            Eligible,
        );
    }
    for kind in ["inner", "left", "anti"] {
        check(
            &format!(
                "{seed}
                (bind :name peer :query (rql :schema-version 1 (language java (callable))))
                (join :left site :right peer :kind {kind} :on ((id id)))"
            ),
            Eligible,
        );
    }

    let fallback = WholeFallback(RelationalAssertion);
    for query in [
        "(loop-relations (procedure-of (language java (callable))))",
        "(assignment-relations :relation [failed-swap] (procedure-of (language java (callable))))",
        "(call-bindings (call-shape (language java (call))))",
    ] {
        check(&binding(query), Eligible);
    }
    check_source(
        include_str!(
            "../policy-packs/bifrost.code-smells/policies/redundant-boolean-branches.rqlp"
        ),
        "mixed-language redundant-boolean-branches",
        Eligible,
    );
    for language in ["cpp", "rust"] {
        // Every prepared binding is checked even when it is not used by the assertion.
        check(
            &binding(&format!(
                "(loop-relations (procedure-of (language {language} (callable))))"
            )),
            Eligible,
        );
        check(
            &format!(
                "{seed} (bind :name unused :query (rql :schema-version 1
                (procedure-of (language {language} (callable)))))"
            ),
            Eligible,
        );
    }
    // Every prepared binding must pass, including an unused batched binding.
    check(
        &format!(
            "{seed} (bind :name unused :query (rql :schema-version 1
                (result-contract-failure-uses
                    (call-result-contracts (call-shape (language go (call)))))))"
        ),
        fallback,
    );
    check(
        &format!("{seed} (group :name unasserted :by (site.kind) (aggregate :name n :op count))"),
        fallback,
    );
    check(
        &format!(
            "{seed}
            (bind :name peer :query (rql :schema-version 1 (language java (callable))))
            (join :left site :right peer :kind inner :on ((ast_id ast_id)))"
        ),
        fallback,
    );

    let occurrences = binding(
        "(occurrences-in :class reference :role value_reference (language python (identifier)))",
    );
    check(&occurrences, Eligible);
    // The ID alone proves file isolation. Merely reading target_id in an
    // unasserted group makes the prepared occurrence query nonlocal.
    check(
        &format!(
            "{occurrences}
            (group :name unasserted :by (site.id site.target_id) (aggregate :name n :op count))"
        ),
        fallback,
    );
}

#[test]
#[hardwon("#15246: foreign syntax recovery changed findings for file-isolating groups and joins")]
fn resident_relational_findings_match_whole_with_broken_file_outside_selection() {
    let root = tempfile::tempdir().unwrap();
    for (path, source) in [
        (
            "Clean.kt",
            "fun clean(c: Boolean): Boolean { if (c) return true; return false }\n",
        ),
        (
            "Broken.kt",
            "fun broken(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
        ),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let single = "(bind :name site :query (rql :schema-version 1 (language kotlin (if))))";
    let inputs = [
        ("test.relational-single", single.to_owned()),
        (
            "test.relational-left",
            format!("{single}
                (bind :name peer :query (rql :schema-version 1 (language kotlin (if))))
                (join :left site :right peer :kind left :on ((id id)))"),
        ),
        (
            "test.relational-anti",
            format!("{single}
                (bind :name peer :query (rql :schema-version 1 (where \"Broken.kt\" (language kotlin (if)))))
                (join :left site :right peer :kind anti :on ((id id)))"),
        ),
    ]
    .map(|(id, plan)| embedded_input(&format!("{id}.rqlp"), &relational_root_policy(id, &plan)));

    let whole = run_selected_set_fixture(root.path(), &inputs, &eval_options());
    let selected = run_selected_set_fixture(
        root.path(),
        &inputs,
        &eval_options().with_resident_selected_roots([rel("Clean.kt")]),
    );
    for id in [
        "test.relational-single",
        "test.relational-left",
        "test.relational-anti",
    ] {
        let whole = run_by_id(whole.report(), id);
        let selected = run_by_id(selected.report(), id);
        assert!(matches!(
            whole.completion(),
            PolicyRunCompletion::Inconclusive { .. }
        ));
        assert!(whole.diagnostics().iter().any(|diagnostic| {
            diagnostic.code().stable_label() == "code_query/recovered_syntax_incomplete"
                && diagnostic.message().contains("Broken.kt")
        }));
        assert_eq!(
            selected.scope().unwrap().kind(),
            PolicyRunScopeKind::SelectedRoots
        );
        assert_eq!(selected.scope().unwrap().seed_files(), &[rel("Clean.kt")]);
        assert_eq!(selected.completion(), &PolicyRunCompletion::Complete);
        let [finding] = selected.findings() else {
            panic!("expected exactly one finding: {selected:?}");
        };
        assert_eq!(finding.primary().path(), "Clean.kt");
        let crate::finding::PolicyFindingEvidence::Assertion { evidence } = finding.evidence()
        else {
            panic!("expected assertion evidence");
        };
        assert!(evidence.capability().is_empty());
        assert_eq!(
            serde_json::to_vec(selected.findings()).unwrap(),
            serde_json::to_vec(whole.findings()).unwrap(),
            "{id}",
        );
    }

    let incomplete = run_selected_set_fixture(
        root.path(),
        &inputs[..1],
        &eval_options().with_resident_selected_roots([rel("Broken.kt")]),
    );
    let run = run_by_id(incomplete.report(), "test.relational-single");
    assert_eq!(
        run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    assert!(run.findings().is_empty(), "{run:?}");
    assert!(matches!(
        run.completion(),
        PolicyRunCompletion::Inconclusive { .. }
    ));
    assert!(
        run.obligations().iter().any(|obligation| {
            obligation.kind()
                == crate::finding::PolicyObligationKind::AbsenceRequiresExhaustiveCoverage
        }),
        "{run:?}"
    );
    assert!(
        !run.diagnostic_causes()
            .iter()
            .any(|cause| cause.code() == "empty_selection")
    );
}

#[test]
#[hardwon("#15246: selected source coverage must include every relational binding exactly once")]
fn resident_relational_root_gap_includes_second_binding_without_duplicate_diagnostics() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("Clean.kt"), "fun clean() = false\n").unwrap();
    let inputs = [("test.second-only", "Clean.kt"), ("test.both-bindings", "Missing.kt")]
        .map(|(id, first_path)| {
            let source = relational_root_policy(
                id,
                &format!(
                    r#"(bind :name site :query (rql :schema-version 1 (where "{first_path}" (language kotlin (if)))))
                       (bind :name peer :query (rql :schema-version 1 (where "Missing.kt" (language kotlin (if)))))"#
                ),
            );
            embedded_input(&format!("{id}.rqlp"), &source)
        });
    let outcome = run_selected_set_fixture(
        root.path(),
        &inputs,
        &eval_options().with_resident_selected_roots([rel("Missing.kt")]),
    );
    for id in ["test.second-only", "test.both-bindings"] {
        let run = run_by_id(outcome.report(), id);
        assert_eq!(
            run.scope().unwrap().kind(),
            PolicyRunScopeKind::SelectedRoots
        );
        assert!(matches!(
            run.completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)
        ));
        assert_eq!(
            run.diagnostics()
                .iter()
                .filter(|diagnostic| {
                    diagnostic.code().stable_label() == "code_query/path_derivation_incomplete"
                        && diagnostic.message().contains("Missing.kt")
                })
                .count(),
            1,
            "{run:?}",
        );
    }
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#15246: a foreign nonportable native path can disable whole-run relational file coverage"
)]
fn resident_relational_roots_fall_back_for_nonportable_workspace_path() {
    let root = tempfile::tempdir().unwrap();
    let foreign = r"foreign\Other.kt";
    let source = "fun sample(c: Boolean): Boolean { if (c) return true; return false }\n";
    for path in ["Clean.kt", foreign] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let id = "test.relational-native-path";
    let policy = relational_root_policy(
        id,
        "(bind :name site :query (rql :schema-version 1 (language kotlin (if))))",
    );
    let inputs = [embedded_input("native-path.rqlp", &policy)];
    let workspace = build_persisted_workspace(root.path());
    assert!(
        workspace
            .analyzer()
            .selected_path_evidence_denials()
            .iter()
            .any(|(_, file)| file.rel_path() == Path::new(foreign)),
        "a non-exact Unix path must be refused as path evidence"
    );
    assert!(
        !workspace
            .analyzer()
            .analyzed_files()
            .iter()
            .any(|file| file.rel_path() == Path::new(foreign))
    );
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |options: &PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = run(&eval_options());
    let selected = run(&eval_options().with_resident_selected_roots([rel("Clean.kt")]));
    let whole = run_by_id(whole.report(), id);
    let selected = run_by_id(selected.report(), id);
    let scope = selected.scope().unwrap();
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);
    assert_eq!(scope.fallback_origin(), None);
    assert!(
        whole
            .findings()
            .iter()
            .any(|finding| finding.primary().path() == "Clean.kt")
    );
    assert_selected_run_matches_whole(selected, whole);
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#15246: a native path alias can be absent from analyzed roots yet present in the whole census"
)]
fn resident_relational_roots_reject_nonportable_census_paths() {
    let id = "test.nonportable-census";
    let policy = relational_root_policy(
        id,
        "(bind :name site :query (rql :schema-version 1
            (loop-relations (procedure-of (language rust (callable))))))",
    );
    let inputs = [embedded_input("native-census.rqlp", &policy)];
    for (foreign, source, expected_scope) in [
        (
            r"foreign\view.erb",
            b"<%= x %>".to_vec(),
            PolicyRunScopeKind::SelectedRoots,
        ),
        (
            r"foreign\Long.kt",
            vec![b'x'; 1024 * 1024 + 1],
            PolicyRunScopeKind::SelectedRoots,
        ),
        (
            r"foreign\logo.png",
            b"\x89PNG\r\n".to_vec(),
            PolicyRunScopeKind::SelectedRoots,
        ),
        (
            r"foreign\binary.kt",
            b"\0\x01\x02".to_vec(),
            PolicyRunScopeKind::SelectedRoots,
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("lib.rs"), "pub fn f() {}").unwrap();
        fs::write(root.path().join(foreign), source).unwrap();
        let workspace = build_persisted_workspace(root.path());
        assert!(
            !workspace
                .analyzer()
                .analyzed_files()
                .iter()
                .any(|file| { file.rel_path() == Path::new(foreign) })
        );
        let outcome = evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &eval_options().with_resident_selected_roots([rel("lib.rs")]),
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let run = run_by_id(outcome.report(), id);
        let scope = run.scope().unwrap();
        assert_eq!(scope.kind(), expected_scope, "{foreign}");
        assert_eq!(scope.fallback_origin(), None, "{foreign}",);
    }
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#15246: an unindexed nonportable template path can disable whole-run relational file coverage"
)]
fn resident_relational_roots_fall_back_for_unindexed_nonportable_template() {
    let root = tempfile::tempdir().unwrap();
    let foreign_template = r"foreign\view.erb";
    fs::write(
        root.path().join("Clean.rb"),
        "def sample(c)\n  if c\n    return true\n  end\n  false\nend\n",
    )
    .unwrap();
    fs::write(
        root.path().join(foreign_template),
        "<% if c %>ok<% end %>\n",
    )
    .unwrap();
    let id = "test.relational-unindexed-native-template";
    let policy = format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Relational unindexed nonportable template"
  :message "need at least two rows"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name site :query (rql :schema-version 1 (language ruby (if))))
    (group :name per-row :by (site.id) (aggregate :name n :op count))
    (assert :group per-row :value n :cardinality (at-least 2))))"#
    );
    let inputs = [embedded_input("unindexed-native-template.rqlp", &policy)];
    let workspace = build_persisted_workspace(root.path());
    assert!(
        !workspace
            .analyzer()
            .analyzed_files()
            .iter()
            .any(|file| file.rel_path() == Path::new(foreign_template))
    );
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |options: &PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = run(&eval_options());
    let selected = run(&eval_options().with_resident_selected_roots([rel("Clean.rb")]));
    let whole = run_by_id(whole.report(), id);
    let selected = run_by_id(selected.report(), id);
    let scope = selected.scope().unwrap();
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);
    assert_eq!(scope.fallback_origin(), None);
    assert_selected_run_matches_whole(selected, whole);

    // A non-exact Unix source is refused as path evidence instead of entering
    // the analyzed or content-refused inventories.
    let refused_root = tempfile::tempdir().unwrap();
    let foreign_refused = r"foreign\Long.kt";
    fs::write(
        refused_root.path().join("Clean.kt"),
        "fun sample(c: Boolean): Boolean { if (c) return true; return false }\n",
    )
    .unwrap();
    fs::write(
        refused_root.path().join(foreign_refused),
        format!("// {}\nfun huge() = 1\n", "a".repeat(20_000)),
    )
    .unwrap();
    let refused_id = "test.relational-refused-native-source";
    let refused_policy = format!(
        r#"(policy
  :schema-version 1
  :id "{refused_id}"
  :name "Relational refused nonportable source"
  :message "need at least two rows"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name site :query (rql :schema-version 1 (language kotlin (if))))
    (group :name per-row :by (site.id) (aggregate :name n :op count))
    (assert :group per-row :value n :cardinality (at-least 2))))"#
    );
    let refused_inputs = [embedded_input("refused-native.rqlp", &refused_policy)];
    let refused_workspace = build_persisted_workspace(refused_root.path());
    assert!(
        !refused_workspace
            .analyzer()
            .analyzed_files()
            .iter()
            .any(|file| file.rel_path() == Path::new(foreign_refused))
    );
    assert!(
        refused_workspace
            .analyzer()
            .selected_path_evidence_denials()
            .iter()
            .any(|(_, file)| file.rel_path() == Path::new(foreign_refused)),
        "a non-exact Unix path must be refused as path evidence"
    );
    let run_refused = |options: &PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            refused_root.path(),
            &refused_inputs,
            &refused_workspace,
            &flow,
            options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole_refused = run_refused(&eval_options());
    let selected_refused =
        run_refused(&eval_options().with_resident_selected_roots([rel("Clean.kt")]));
    let whole_refused = run_by_id(whole_refused.report(), refused_id);
    let selected_refused = run_by_id(selected_refused.report(), refused_id);
    let refused_scope = selected_refused.scope().unwrap();
    assert_eq!(refused_scope.kind(), PolicyRunScopeKind::SelectedRoots);
    assert_eq!(refused_scope.fallback_origin(), None);
    assert!(whole_refused.findings().is_empty());
    assert_selected_run_matches_whole(selected_refused, whole_refused);

    // An unrelated non-source, non-template asset with a backslash does NOT force fallback.
    let asset_root = tempfile::tempdir().unwrap();
    fs::write(
        asset_root.path().join("Clean.kt"),
        "fun sample(c: Boolean): Boolean { if (c) return true; return false }\n",
    )
    .unwrap();
    fs::write(asset_root.path().join(r"foreign\logo.png"), b"\x89PNG\r\n").unwrap();
    let asset_workspace = build_persisted_workspace(asset_root.path());
    let asset_selected = evaluate_policy_inputs_with_analyzer(
        asset_root.path(),
        &refused_inputs,
        &asset_workspace,
        &flow,
        &eval_options().with_resident_selected_roots([rel("Clean.kt")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    assert_eq!(
        run_by_id(asset_selected.report(), refused_id)
            .scope()
            .unwrap()
            .kind(),
        PolicyRunScopeKind::SelectedRoots,
    );
}

#[test]
#[hardwon("#15246: a complete empty resident selection is not workspace assertion vacuity")]
fn resident_relational_empty_roots_skip_vacuity_but_whole_reports_it() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("Clean.kt"), "fun clean() = false\n").unwrap();
    let id = "test.relational-vacuity";
    let policy = relational_root_policy(
        id,
        "(bind :name site :query (rql :schema-version 1 (language kotlin (if))))",
    );
    let inputs = [embedded_input("vacuity.rqlp", &policy)];
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |options: &PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = run(&eval_options());
    let selected = run(&eval_options().with_resident_selected_roots([rel("Clean.kt")]));
    for (report, vacuous) in [(whole.report(), true), (selected.report(), false)] {
        let run = run_by_id(report, id);
        assert_eq!(run.completion(), &PolicyRunCompletion::Complete);
        assert!(run.findings().is_empty());
        assert!(run.obligations().is_empty());
        assert_eq!(
            run.diagnostics()
                .iter()
                .any(|d| d.code() == &PolicyDiagnosticCode::EmptySelection),
            vacuous,
        );
        assert_eq!(
            run.diagnostic_causes()
                .iter()
                .any(|cause| cause.code() == "empty_selection"),
            vacuous,
        );
    }
    assert_eq!(
        run_by_id(selected.report(), id).scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots,
    );
}

const OPTION_III_LOOPS: &str =
    include_str!("../policy-packs/bifrost.code-smells/policies/loop-body-never-repeats.rqlp");

// Test-only policies capturing the published pack query shapes audited in
// #15246. The analysis blocks (binding query, group key, aggregate, asserted
// cardinality) are byte-identical to the published shapes; metadata is
// trimmed to what the test exercises.
const OPTION_III_C_ASSIGNMENT: &str = r#"(policy
  :schema-version 1
  :id "bifrost.correctness.c-self-assignment"
  :name "C self-assignment"
  :message "this assignment writes an initialized C local back to itself"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name self-assignment
      :query (rql :schema-version 1
        (filter :where ((relation_kind eq self_assignment)
                        (storage_kind eq ordinary_local)
                        (verdict eq self_assignment)
                        (proof eq exact)
                        (coverage eq exhaustive))
          (language cpp
            (assignment-relations
              (filter :where ((dialect eq cpp-c))
                (procedure-of
                  (callable))))))))
    (group :name by-assignment :by (self-assignment.id)
      (aggregate :name self-assignments :op count))
    (assert :group by-assignment :value self-assignments :cardinality (exactly 0))))"#;

const OPTION_III_CALL_WRONG_NAMED_CLASS_ARGUMENT: &str = r#"(policy
  :schema-version 1
  :id "bifrost.python-codeql-quality.call-wrong-named-class-argument"
  :name "Python constructor keyword has no matching parameter"
  :message "constructor keyword does not match an __init__ parameter"
  :severity error
  :analysis (analysis
    :type assertion
    (bind :name mismatch
      :query (rql :schema-version 1
        (filter :where ((reason eq unknown_keyword))
          (call-bindings
            (filter :where ((call_kind eq constructor))
              (call-shape (language python (call))))))))
    (group :name by-site :by (mismatch.site_ast_id)
      (aggregate :name violations :op count))
    (assert :group by-site :value violations :cardinality (exactly 0))))"#;

const OPTION_III_CATCH_NULLREFERENCEEXCEPTION: &str = r#"(policy
  :schema-version 1
  :id "bifrost.csharp-codeql-quality.catch-nullreferenceexception"
  :name "C# catch of NullReferenceException"
  :message "catch clause handles NullReferenceException instead of preventing the null dereference"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name catch
      :query (rql :schema-version 1
        (filter :where ((caught_type eq "System.NullReferenceException"))
          (failure-handler-state
            (language csharp (catch))))))
    (group :name by-catch :by (catch.id)
      (aggregate :name null-reference-catches :op count))
    (assert :group by-catch :value null-reference-catches :cardinality (exactly 0))))"#;

const OPTION_III_CATCH_OF_ALL_EXCEPTIONS: &str = r#"(policy
  :schema-version 1
  :id "bifrost.csharp-codeql-quality.catch-of-all-exceptions"
  :name "C# catch of all exceptions"
  :message "catch-all exception handler does not rethrow"
  :severity note
  :analysis (analysis
    :type assertion
    (bind :name catch
      :query (rql :schema-version 1
        (filter :where ((caught_type_relation eq system_exception)
                        (caught_type eq "System.Exception")
                        (has_filter eq false)
                        (rethrow_kind ne bare)
                        (rethrow_kind ne both)
                        (rethrow_kind ne unknown)
                        (proof eq exact)
                        (coverage eq exhaustive))
          (failure-handler-state
            (language csharp (catch))))))
    (group :name by-catch :by (catch.id)
      (aggregate :name catch-all-handlers :op count))
    (assert :group by-catch :value catch-all-handlers :cardinality (exactly 0))))"#;

const OPTION_III_RETHROWN_EXCEPTION_VARIABLE: &str = r#"(policy
  :schema-version 1
  :id "bifrost.csharp-codeql-quality.rethrown-exception-variable"
  :name "C# rethrown exception variable"
  :message "throw statement rethrows its exception variable, losing the original stack trace"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name site
      :query (rql :schema-version 1
        (filter :where ((throw_relation eq caught_variable))
          (failure-handler-state
            (language csharp (throw))))))
    (group :name by-throw :by (site.id)
      (aggregate :name variable-rethrows :op count))
    (assert :group by-throw :value variable-rethrows :cardinality (exactly 0))))"#;

#[test]
#[hardwon(
    "#15246: Option III must admit the published single-binding rules without admitting absence or cross-file groups"
)]
fn option_iii_relational_mode_classifies_pack_policies() {
    use crate::evaluator::RelationalResidentMode::{
        PresenceOnlyOptionIii, StrictlyValueLocal, Unsupported,
    };
    use crate::evaluator::relational_policy_resident_mode;

    let mode = |source: &str| {
        let registry =
            crate::test_support::registry_with_policy("option-iii.rqlp", source, "Option III");
        relational_policy_resident_mode(registry.policies().next().unwrap())
    };
    for source in [
        OPTION_III_LOOPS,
        OPTION_III_C_ASSIGNMENT,
        include_str!("../policy-packs/bifrost.code-smells/policies/empty-failure-handler.rqlp"),
        include_str!("../policy-packs/bifrost.code-smells/policies/failed-swap.rqlp"),
        include_str!(
            "../policy-packs/bifrost.code-smells/policies/identical-conditional-branches.rqlp"
        ),
        include_str!("../policy-packs/bifrost.code-smells/policies/local-self-assignment.rqlp"),
        include_str!(
            "../policy-packs/bifrost.code-smells/policies/redundant-boolean-branches.rqlp"
        ),
        include_str!("../policy-packs/bifrost.code-smells/policies/repeated-branch-condition.rqlp"),
        OPTION_III_CALL_WRONG_NAMED_CLASS_ARGUMENT,
        OPTION_III_CATCH_NULLREFERENCEEXCEPTION,
        OPTION_III_CATCH_OF_ALL_EXCEPTIONS,
        OPTION_III_RETHROWN_EXCEPTION_VARIABLE,
    ] {
        assert!(
            matches!(mode(source), PresenceOnlyOptionIii | StrictlyValueLocal),
            "{source}"
        );
    }
    assert_eq!(mode(OPTION_III_LOOPS), PresenceOnlyOptionIii);
    assert_eq!(
        mode(&OPTION_III_LOOPS.replace("(exactly 0)", "(at-most 0)")),
        PresenceOnlyOptionIii
    );
    for cardinality in ["(exactly 1)", "(at-least 1)", "(at-most 1)", "(at-most 2)"] {
        assert_eq!(
            mode(&OPTION_III_LOOPS.replace("(exactly 0)", cardinality)),
            Unsupported
        );
    }
    for cardinality in ["(at-most 1)", "(at-most 2)"] {
        let source = OPTION_III_LOOPS.replace("(exactly 0)", cardinality);
        let registry = crate::test_support::registry_with_policy(
            "positive-upper.rqlp",
            &source,
            "upper bound",
        );
        let prepared =
            prepared_relational_policy_bindings(registry.policies().next().unwrap()).unwrap();
        // Whole-workspace evaluation retains the file-aware witness path;
        // only selected-roots admission declines these absence claims.
        assert_eq!(prepared.mode, PresenceOnlyOptionIii);
        assert_eq!(prepared.selected_roots_mode(), Unsupported);
    }
    let site = "(bind :name site :query (rql :schema-version 1
        (loop-relations (procedure-of (language go (callable))))))";
    let join = format!(
        "{site}
        (bind :name peer :query (rql :schema-version 1
            (loop-relations (procedure-of (language go (callable))))))
        (join :left site :right peer :kind inner :on ((id id)))"
    );
    assert_eq!(
        mode(&relational_root_policy("test.option-iii-join", &join)),
        PresenceOnlyOptionIii
    );
    let left = join.replace(":kind inner", ":kind left");
    assert_eq!(
        mode(&relational_root_policy("test.option-iii-left-join", &left)),
        Unsupported
    );
    let unproven = join.replace("((id id))", "((verdict verdict))");
    assert_eq!(
        mode(&relational_root_policy(
            "test.option-iii-unproven-inner-join",
            &unproven
        )),
        Unsupported
    );
    let cross_file = relational_root_policy("test.option-iii-cross-file", site)
        .replace("site.id", "site.verdict");
    assert_eq!(mode(&cross_file), Unsupported);
    let batched = relational_root_policy(
        "test.option-iii-batched",
        "(bind :name site :query (rql :schema-version 1
            (result-contract-failure-uses
                (call-result-contracts (call-shape (language go (call)))))))",
    );
    assert_eq!(mode(&batched), Unsupported);
}

#[test]
#[hardwon(
    "#15246: Option III preserves the whole-workspace capability census for the selected source family"
)]
fn option_iii_relational_findings_match_whole_across_source_families() {
    fn verify(
        root: &Path,
        workspace: &WorkspaceAnalyzer,
        source: &str,
        id: &str,
        path: &str,
        expected_refusal: Option<&str>,
    ) {
        let inputs = [embedded_input("option-iii.rqlp", source)];
        let evaluate = |options| {
            evaluate_policy_inputs_with_analyzer(
                root,
                &inputs,
                workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &options,
                None,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap()
        };
        let whole = evaluate(eval_options());
        let selected = evaluate(eval_options().with_resident_selected_roots([rel(path)]));
        let whole = run_by_id(whole.report(), id);
        let selected = run_by_id(selected.report(), id);
        assert_eq!(
            selected.scope().unwrap().kind(),
            PolicyRunScopeKind::SelectedRoots,
            "{selected:#?}"
        );
        let projected = whole
            .findings()
            .iter()
            .filter(|finding| finding.primary().path() == path)
            .collect::<Vec<_>>();
        assert_eq!(
            serde_json::to_vec(&projected).unwrap(),
            serde_json::to_vec(selected.findings()).unwrap(),
            "{selected:#?}"
        );
        let [finding] = selected.findings() else {
            panic!("expected one violation in {path}: {selected:#?}");
        };
        assert_eq!(
            finding.certainty(),
            &crate::finding::FindingCertainty::Definite
        );
        let crate::finding::PolicyFindingEvidence::Assertion { evidence } = finding.evidence()
        else {
            panic!("expected relational assertion evidence");
        };
        if let Some(language) = expected_refusal {
            let expected = crate::finding::PolicyCapability::query_feature(
                language,
                "source_admission_refused",
            )
            .unwrap();
            assert!(evidence.capability().contains(&expected), "{evidence:#?}");
            assert!(matches!(
                selected.completion(),
                PolicyRunCompletion::Inconclusive { .. }
            ));
        } else {
            assert!(evidence.capability().is_empty(), "{evidence:#?}");
            assert_eq!(
                selected.completion(),
                &PolicyRunCompletion::Complete,
                "{selected:#?}"
            );
        }
    }

    // The size limit gives a reportable admission refusal; binary inputs are
    // intentionally omitted from the RQL census.
    let refused_source = vec![b'x'; 1024 * 1024 + 1];
    let loop_id = "bifrost.correctness.loop-body-never-repeats";
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    for (path, source) in [
        ("go.mod", "module example.org/optioniii\n\ngo 1.22\n"),
        (
            "main.go",
            "package main\nfunc f(flag bool) int { for flag { return helper() }; return 0 }\n",
        ),
        (
            "helper.go",
            "package main\nfunc helper() int { return 1 }\n",
        ),
        (
            "src/lib.rs",
            "pub fn f(flag: bool) -> i32 { while flag { return 1; } 0 }\n",
        ),
        ("view.erb", "<%= helper() %>\n"),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    fs::write(root.path().join("refused.py"), &refused_source).unwrap();
    let workspace = build_persisted_workspace(root.path());
    verify(
        root.path(),
        &workspace,
        OPTION_III_LOOPS,
        loop_id,
        "main.go",
        None,
    );
    fs::write(root.path().join("helper.go"), &refused_source).unwrap();
    let workspace = build_persisted_workspace(root.path());
    verify(
        root.path(),
        &workspace,
        OPTION_III_LOOPS,
        loop_id,
        "main.go",
        Some("go"),
    );
    verify(
        root.path(),
        &workspace,
        OPTION_III_LOOPS,
        loop_id,
        "src/lib.rs",
        None,
    );

    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("main.c"),
        "#include \"donor.h\"\nint main(void) { int n = 1; n = n; return n; }\n",
    )
    .unwrap();
    fs::write(root.path().join("donor.h"), &refused_source).unwrap();
    let workspace = build_persisted_workspace(root.path());
    verify(
        root.path(),
        &workspace,
        OPTION_III_C_ASSIGNMENT,
        "bifrost.correctness.c-self-assignment",
        "main.c",
        Some("cpp"),
    );

    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("app.ts"),
        "import { helper } from './helper.js';\nexport function f(flag: boolean): number { while (flag) { return helper(); } return 0; }\n").unwrap();
    fs::write(root.path().join("helper.js"), &refused_source).unwrap();
    let project = Arc::new(FilesystemProject::new(root.path().to_path_buf()).unwrap());
    let workspace =
        WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
    verify(
        root.path(),
        &workspace,
        OPTION_III_LOOPS,
        loop_id,
        "app.ts",
        Some("javascript"),
    );
}

#[test]
#[hardwon("#16040: refused Go sibling type evidence stays incomplete without contaminating Rust")]
fn option_iii_go_predeclared_refusal_keeps_go_family_incomplete() {
    use brokk_bifrost_rql::structural::search::{
        CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact, DiagnosticLanguageFamily,
        DiagnosticOriginPaths, execute_code_query_detailed_eager_index_workspace,
    };
    let root = tempfile::tempdir().unwrap();
    for (path, source) in [
        ("go.mod", "module example.org/refusedsibling\n\ngo 1.22\n"),
        (
            "main.go",
            "package main\nfunc f(flag bool) int { for flag { return 1 }; return 0 }\n",
        ),
        (
            "lib.rs",
            "pub fn f(flag: bool) -> i32 { while flag { return 1; } 0 }\n",
        ),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    fs::write(root.path().join("helper.go"), vec![b'x'; 1024 * 1024 + 1]).unwrap();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query = brokk_bifrost_rql::structural::CodeQuery::from_source(
        "(loop-relations (procedure-of (language go (callable))))",
    )
    .unwrap();
    let detailed = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &flow,
        &query,
        crate::budget::PolicyBudget::default().query_limits(),
        None,
    );
    let diagnostics = detailed
        .result
        .diagnostics
        .iter()
        .filter_map(|diagnostic| match diagnostic {
            brokk_bifrost_rql::structural::search::DiagnosticRef::Semantic(diagnostic) => {
                Some(diagnostic)
            }
            brokk_bifrost_rql::structural::search::DiagnosticRef::Presentation(_) => None,
        })
        .collect::<Vec<_>>();
    assert!(
        !diagnostics.iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                && diagnostic.origin_paths() == &DiagnosticOriginPaths::Global
        }),
        "{:?}",
        detailed.result.diagnostics
    );
    assert!(
        diagnostics.iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                && diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                && diagnostic.withheld_rows_path.is_none()
                && diagnostic.origin_paths()
                    == &DiagnosticOriginPaths::LanguageFamily(
                        DiagnosticLanguageFamily::of_language(
                            brokk_bifrost_analysis::analyzer::Language::Go,
                        )
                        .unwrap(),
                    )
        }),
        "{:?}",
        detailed.result.diagnostics
    );
    let inputs = [embedded_input("loops.rqlp", OPTION_III_LOOPS)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let go = evaluate(eval_options().with_resident_selected_roots([rel("main.go")]));
    let go = run_by_id(go.report(), "bifrost.correctness.loop-body-never-repeats");
    assert!(!go.findings().is_empty(), "{go:#?}");
    assert!(
        matches!(go.completion(), PolicyRunCompletion::Inconclusive { .. }),
        "{go:#?}"
    );
    let whole = evaluate(eval_options());
    let rust = evaluate(eval_options().with_resident_selected_roots([rel("lib.rs")]));
    let whole = run_by_id(
        whole.report(),
        "bifrost.correctness.loop-body-never-repeats",
    );
    let rust = run_by_id(rust.report(), "bifrost.correctness.loop-body-never-repeats");
    assert_eq!(
        rust.completion(),
        &PolicyRunCompletion::Complete,
        "{rust:#?}"
    );
    let projected = whole
        .findings()
        .iter()
        .filter(|finding| finding.primary().path() == "lib.rs")
        .collect::<Vec<_>>();
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(rust.findings()).unwrap()
    );
}

#[test]
#[hardwon(
    "#16166: skipping property reaching for loop relations dropped the Go predeclared-scope check that the panic terminator's dominance depends on"
)]
fn loop_relations_panic_terminator_keeps_refused_go_sibling_incomplete() {
    use brokk_bifrost_rql::structural::search::{
        CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact, DiagnosticLanguageFamily,
        DiagnosticOriginPaths, DiagnosticRef, execute_code_query_detailed_eager_index_workspace,
    };
    let root = tempfile::tempdir().unwrap();
    for (path, source) in [
        ("go.mod", "module example.org/panicsibling\n\ngo 1.22\n"),
        (
            "main.go",
            "package main\nfunc f(flag bool) { for flag { panic(\"x\") } }\n",
        ),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    fs::write(root.path().join("helper.go"), vec![b'x'; 1024 * 1024 + 1]).unwrap();
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query = brokk_bifrost_rql::structural::CodeQuery::from_source(
        "(loop-relations (procedure-of (language go (callable))))",
    )
    .unwrap();
    let detailed = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &flow,
        &query,
        crate::budget::PolicyBudget::default().query_limits(),
        None,
    );
    assert!(
        detailed.result.diagnostics.iter().any(|diagnostic| {
            let DiagnosticRef::Semantic(diagnostic) = diagnostic else {
                return false;
            };
            diagnostic.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                && diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                && diagnostic.origin_paths()
                    == &DiagnosticOriginPaths::LanguageFamily(
                        DiagnosticLanguageFamily::of_language(
                            brokk_bifrost_analysis::analyzer::Language::Go,
                        )
                        .unwrap(),
                    )
        }),
        "{:?}",
        detailed.result.diagnostics
    );
}

#[test]
#[hardwon(
    "#15246: cold and warm Option III policy runs are byte-identical across persisted unit and evaluation replay"
)]
fn option_iii_cold_and_warm_replayed_runs_are_byte_identical() {
    let refused_source = vec![b'x'; 1024 * 1024 + 1];
    let loop_id = "bifrost.correctness.loop-body-never-repeats";
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    for (path, source) in [
        ("go.mod", "module example.org/optioniiiwarm\n\ngo 1.22\n"),
        (
            "main.go",
            "package main\nfunc f(flag bool) int { for flag { return helper() }; return 0 }\n",
        ),
        (
            "src/lib.rs",
            "pub fn f(flag: bool) -> i32 { while flag { return 1; } 0 }\n",
        ),
        ("view.erb", "<%= helper() %>\n"),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    fs::write(root.path().join("helper.go"), &refused_source).unwrap();
    fs::write(root.path().join("refused.py"), &refused_source).unwrap();

    let inputs = [embedded_input("option-iii.rqlp", OPTION_III_LOOPS)];
    let evaluate = |workspace: &WorkspaceAnalyzer, options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };

    let cold_workspace = build_persisted_workspace(root.path());
    let cold_whole = evaluate(&cold_workspace, eval_options());
    let cold_go = evaluate(
        &cold_workspace,
        eval_options().with_resident_selected_roots([rel("main.go")]),
    );
    let cold_rust = evaluate(
        &cold_workspace,
        eval_options().with_resident_selected_roots([rel("src/lib.rs")]),
    );
    drop(cold_workspace);

    let warm_workspace = build_persisted_workspace(root.path());
    let warm_whole = evaluate(&warm_workspace, eval_options());
    let warm_go = evaluate(
        &warm_workspace,
        eval_options().with_resident_selected_roots([rel("main.go")]),
    );
    let warm_rust = evaluate(
        &warm_workspace,
        eval_options().with_resident_selected_roots([rel("src/lib.rs")]),
    );

    let canonical = |run: &PolicyRun| {
        serde_json::to_vec(&(
            run.findings(),
            run.completion(),
            run.diagnostics(),
            run.scope(),
        ))
        .unwrap()
    };
    assert_eq!(
        serde_json::to_vec(run_by_id(cold_whole.report(), loop_id)).unwrap(),
        serde_json::to_vec(run_by_id(warm_whole.report(), loop_id)).unwrap(),
        "cold and warm whole-workspace Option III runs must be byte-identical"
    );
    assert_eq!(
        canonical(run_by_id(cold_go.report(), loop_id)),
        canonical(run_by_id(warm_go.report(), loop_id)),
        "cold and warm selected-roots Option III Go runs must be byte-identical"
    );
    assert_eq!(
        canonical(run_by_id(cold_rust.report(), loop_id)),
        canonical(run_by_id(warm_rust.report(), loop_id)),
        "cold and warm selected-roots Option III Rust runs must be byte-identical"
    );

    let warm_whole_run = run_by_id(warm_whole.report(), loop_id);
    for (path, selected_run) in [
        ("main.go", run_by_id(warm_go.report(), loop_id)),
        ("src/lib.rs", run_by_id(warm_rust.report(), loop_id)),
    ] {
        let projected = warm_whole_run
            .findings()
            .iter()
            .filter(|finding| finding.primary().path() == path)
            .collect::<Vec<_>>();
        assert_eq!(
            serde_json::to_vec(&projected).unwrap(),
            serde_json::to_vec(selected_run.findings()).unwrap(),
            "warm whole-workspace findings projected to {path} must match warm selected_roots"
        );
    }
}

#[test]
#[hardwon(
    "#15246: CallShape Go multi-result expansion must not depend on an unrelated Rust macro sibling in the batch"
)]
fn option_iii_call_shape_go_multi_result_matches_whole_with_rust_macro_sibling() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("go.mod"),
        "module example.org/optioniiicallshape\n\ngo 1.22\n",
    )
    .unwrap();
    fs::write(
        root.path().join("main.go"),
        "package main\nfunc pair() (int, int) { return 1, 2 }\nfunc take(a, b int) {}\nfunc main() { take(pair()) }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "pub fn donor(x: i32) -> bool { matches!(x, 1) }\n",
    )
    .unwrap();

    let id = "test.option-iii.call-shape-go-multi-result";
    let policy = relational_root_policy(
        id,
        r#"(bind :name site
            :query (rql :schema-version 1
              (filter :where ((argument_count eq 2))
                (call-shape
                  (union (language go (call)) (language rust (call)))))))"#,
    );
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("call-shape.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("main.go")]));
    let whole_run = run_by_id(whole.report(), id);
    let selected_run = run_by_id(selected.report(), id);
    assert_eq!(
        selected_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{selected_run:#?}"
    );
    let projected = whole_run
        .findings()
        .iter()
        .filter(|finding| finding.primary().path() == "main.go")
        .collect::<Vec<_>>();
    assert_eq!(
        projected.len(),
        1,
        "expected Go take(pair()) finding: {whole_run:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(selected_run.findings()).unwrap(),
        "{selected_run:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: CallBindings path_identity must not leak unselected cpp occurrence_role_unsupported onto another file"
)]
fn option_iii_call_bindings_path_identity_does_not_leak_cpp_role_unsupported() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("clean.js"),
        "function take(p) { return p; }\nfunction run(p) { return take(p); }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("donor.cpp"),
        "int take(int p) { return p; }\nint run(int p) { return take(p); }\n",
    )
    .unwrap();

    let id = "test.option-iii.call-bindings-path-identity";
    let policy = relational_root_policy(
        id,
        r#"(bind :name site
            :query (rql :schema-version 1
              (filter :where ((path_identity is-not-null))
                (call-bindings
                  (call-shape
                    (union (language javascript (call)) (language cpp (call))))))))"#,
    );
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("call-bindings.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("clean.js")]));
    let whole_run = run_by_id(whole.report(), id);
    let selected_run = run_by_id(selected.report(), id);
    assert_eq!(
        selected_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{selected_run:#?}"
    );
    let projected = whole_run
        .findings()
        .iter()
        .filter(|finding| finding.primary().path() == "clean.js")
        .collect::<Vec<_>>();
    assert!(
        !projected.is_empty(),
        "expected clean.js finding: {whole_run:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(selected_run.findings()).unwrap(),
        "{selected_run:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: incremental sliced whole-workspace units must report embedded templates identically to unsliced whole and Option III selected_roots"
)]
fn option_iii_incremental_sliced_whole_matches_selected_with_vue_template() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("app.ts"),
        "export function f(flag: boolean): number { while (flag) { return 1; } return 0; }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("Widget.vue"),
        "<template><div/></template><script lang=\"ts\">export const x = 1;</script>\n",
    )
    .unwrap();

    let loop_id = "bifrost.correctness.loop-body-never-repeats";
    let inputs = [embedded_input("option-iii.rqlp", OPTION_III_LOOPS)];
    let workspace = build_persisted_workspace(root.path());
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole_sliced = evaluate(eval_options().with_incremental(true));
    let whole_unsliced = evaluate(eval_options().with_incremental(false));
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("app.ts")]));
    let sliced_review = whole_sliced
        .incremental()
        .expect("incremental review recorded for sliced whole run");
    assert!(
        sliced_review.policies().iter().any(|entry| {
            entry.policy_id.as_str() == loop_id
                && entry.widen_reason.is_none()
                && entry.units_total > 0
        }),
        "expected sliced whole run to execute via units without widening: {sliced_review:#?}"
    );
    let whole_run = run_by_id(whole_sliced.report(), loop_id);
    let unsliced_run = run_by_id(whole_unsliced.report(), loop_id);
    let selected_run = run_by_id(selected.report(), loop_id);
    assert_eq!(
        selected_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{selected_run:#?}"
    );
    // LoopRelations withdraws withheld_rows_path on Widget.vue, so BOTH sliced
    // and unsliced whole runs must report InconclusiveScope::Run (not Files).
    assert_eq!(
        whole_run.completion(),
        unsliced_run.completion(),
        "sliced and unsliced whole completions must agree: sliced={whole_run:#?} unsliced={unsliced_run:#?}"
    );
    assert!(
        matches!(
            whole_run.completion(),
            PolicyRunCompletion::Inconclusive {
                scope: crate::finding::InconclusiveScope::Run,
                ..
            }
        ),
        "expected run-scoped InconclusiveScope after LoopRelations withdrawal: {whole_run:#?}"
    );
    let projected = whole_run
        .findings()
        .iter()
        .filter(|finding| finding.primary().path() == "app.ts")
        .collect::<Vec<_>>();
    let unsliced_projected = unsliced_run
        .findings()
        .iter()
        .filter(|finding| finding.primary().path() == "app.ts")
        .collect::<Vec<_>>();
    assert_eq!(projected.len(), 1, "{whole_run:#?}");
    let crate::finding::PolicyFindingEvidence::Assertion { evidence } = projected[0].evidence()
    else {
        panic!("expected assertion evidence");
    };
    let expected_ts =
        crate::finding::PolicyCapability::query_feature("typescript", "missing_structural_adapter")
            .unwrap();
    let expected_js =
        crate::finding::PolicyCapability::query_feature("javascript", "missing_structural_adapter")
            .unwrap();
    assert!(
        evidence.capability().contains(&expected_ts)
            || evidence.capability().contains(&expected_js),
        "expected sliced whole run to include embedded-template capability: {evidence:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(&unsliced_projected).unwrap(),
        "sliced whole findings must match unsliced whole findings"
    );
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(selected_run.findings()).unwrap(),
        "{selected_run:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: PolicyScopeDocument excluding only an unindexed embedded template must apply identically to whole and Option III selected_roots"
)]
fn option_iii_scope_document_excluding_only_template_matches_whole() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("app.ts"),
        "export function f(flag: boolean): number { while (flag) { return 1; } return 0; }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("Hidden.vue"),
        "<template><div/></template><script lang=\"ts\">export const x = 1;</script>\n",
    )
    .unwrap();
    fs::create_dir_all(root.path().join(".bifrost")).unwrap();
    fs::write(
        root.path().join(".bifrost/policy-scope.json"),
        r#"{
  "schema_version": 1,
  "scopes": [{"path": "Hidden.vue", "reason": "excluded template", "exclude_roots": true}]
}"#,
    )
    .unwrap();

    let loop_id = "bifrost.correctness.loop-body-never-repeats";
    let inputs = [embedded_input("option-iii.rqlp", OPTION_III_LOOPS)];
    let workspace = build_persisted_workspace(root.path());
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("app.ts")]));
    let whole_run = run_by_id(whole.report(), loop_id);
    let selected_run = run_by_id(selected.report(), loop_id);
    assert_eq!(
        selected_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{selected_run:#?}"
    );
    let projected = whole_run
        .findings()
        .iter()
        .filter(|finding| finding.primary().path() == "app.ts")
        .collect::<Vec<_>>();
    assert_eq!(projected.len(), 1, "{whole_run:#?}");
    let crate::finding::PolicyFindingEvidence::Assertion { evidence } = projected[0].evidence()
    else {
        panic!("expected assertion evidence");
    };
    assert!(
        evidence.capability().is_empty(),
        "excluded Hidden.vue must not leak into whole or selected finding capability: {evidence:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(selected_run.findings()).unwrap(),
        "{selected_run:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: Option III finding language must use file ownership rather than an authored project alias named language"
)]
fn option_iii_projected_language_alias_uses_file_ownership_not_column() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("app.ts"),
        "function go() { return 1; }\nexport function run() { return go(); }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("go.mod"),
        "module example.org/optioniiiproject\n\ngo 1.22\n",
    )
    .unwrap();
    fs::write(root.path().join("clean.go"), "package main\nfunc ok() {}\n").unwrap();
    fs::write(root.path().join("refused.go"), vec![b'x'; 1024 * 1024 + 1]).unwrap();

    let id = "test.option-iii.projected-language-alias";
    let policy = format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Projected language alias"
  :message "Violation"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name site
      :query (rql :schema-version 1
        (project :columns (site_ast_id (callee_name language))
          (call-shape (language typescript go (call))))))
    (group :name by-site :by (site.site_ast_id)
      (aggregate :name violations :op count))
    (assert :group by-site :value violations :cardinality (exactly 0))))"#
    );
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("project-language.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("app.ts")]));
    let whole_run = run_by_id(whole.report(), id);
    let selected_run = run_by_id(selected.report(), id);
    assert_eq!(
        selected_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{selected_run:#?}"
    );
    let projected = whole_run
        .findings()
        .iter()
        .filter(|finding| finding.primary().path() == "app.ts")
        .collect::<Vec<_>>();
    assert_eq!(projected.len(), 1, "{whole_run:#?}");
    let crate::finding::PolicyFindingEvidence::Assertion { evidence } = projected[0].evidence()
    else {
        panic!("expected assertion evidence");
    };
    assert!(
        evidence.capability().is_empty(),
        "TypeScript finding must not adopt Go refusal via projected language alias: {evidence:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(selected_run.findings()).unwrap(),
        "{selected_run:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: Option III must decline a policy carrying an unused second relational binding (CE4)"
)]
fn option_iii_declines_unused_second_relational_binding() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "pub fn f(flag: bool) -> i32 { while flag { return 1; } 0 }\n",
    )
    .unwrap();
    let id = "test.option-iii.unused-second-binding";
    let policy = format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Unused second binding"
  :message "Violation"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name site
      :query (rql :schema-version 1
        (loop-relations (procedure-of (language rust (callable))))))
    (bind :name unused
      :query (rql :schema-version 1
        (loop-relations (procedure-of (language go (callable))))))
    (group :name by-site :by (site.id)
      (aggregate :name violations :op count))
    (assert :group by-site :value violations :cardinality (exactly 0))))"#
    );
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("unused-binding.rqlp", &policy)];
    let selected = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("src/lib.rs")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(selected.report(), id);
    let scope = run.scope().unwrap();
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots, "{run:#?}");
    assert_eq!(scope.fallback_origin(), None, "{run:#?}");
}

#[test]
#[hardwon(
    "#15246: sequential Union arms sharing OccurrenceTraversalCache must preserve origin_paths for later arms"
)]
fn option_iii_sequential_union_cpp_call_bindings_preserves_later_arm_origin_paths() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("a.cpp"),
        "int take_a(const char* p) { return *p; }\nint run_a() { return take_a(\"a\"); }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("b.cpp"),
        "int take_b(const char* p) { return *p; }\nint run_b() { return take_b(\"b\"); }\n",
    )
    .unwrap();

    let id = "test.option-iii.union-cpp-call-bindings";
    let policy = relational_root_policy(
        id,
        r#"(bind :name site
            :query (rql :schema-version 1
              (filter :where ((path_identity is-not-null))
                (union
                  (call-bindings (call-shape (where "a.cpp" (language cpp (call)))))
                  (call-bindings (call-shape (where "b.cpp" (language cpp (call)))))))))"#,
    );
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("union-cpp.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = evaluate(eval_options().with_incremental(false));
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("b.cpp")]));
    let whole_run = run_by_id(whole.report(), id);
    let selected_run = run_by_id(selected.report(), id);
    assert_eq!(
        selected_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{selected_run:#?}"
    );
    let projected = whole_run
        .findings()
        .iter()
        .filter(|finding| finding.primary().path() == "b.cpp")
        .collect::<Vec<_>>();
    assert!(
        !projected.is_empty(),
        "expected b.cpp finding: {whole_run:#?}"
    );
    let expected =
        crate::finding::PolicyCapability::query_feature("cpp", "occurrence_role_unsupported")
            .unwrap();
    let crate::finding::PolicyFindingEvidence::Assertion { evidence } = projected[0].evidence()
    else {
        panic!("expected assertion evidence");
    };
    assert!(
        evidence.capability().contains(&expected),
        "later Union arm b.cpp must retain cpp/occurrence_role_unsupported: {evidence:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(selected_run.findings()).unwrap(),
        "{selected_run:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: CallBindings lexical argument reassignment in donor file must not leak occurrence_resolution_incomplete onto clean file"
)]
fn option_iii_call_bindings_lexical_reassignment_does_not_leak_across_files() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("clean.js"),
        "function take(p) { return p; }\nfunction run(p) { return take(p); }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("donor.js"),
        "function takeDonor(p) { return p; }\nfunction runDonor(p) { p = \"changed\"; return takeDonor(p); }\n",
    )
    .unwrap();

    let id = "test.option-iii.call-bindings-lexical-reassignment";
    let policy = relational_root_policy(
        id,
        r#"(bind :name site
            :query (rql :schema-version 1
              (filter :where ((path_identity is-not-null))
                (call-bindings (call-shape (language javascript (call)))))))"#,
    );
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("reassignment.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = evaluate(eval_options().with_incremental(false));
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("clean.js")]));
    let whole_run = run_by_id(whole.report(), id);
    let selected_run = run_by_id(selected.report(), id);
    assert_eq!(
        selected_run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{selected_run:#?}"
    );
    let projected = whole_run
        .findings()
        .iter()
        .filter(|finding| finding.primary().path() == "clean.js")
        .collect::<Vec<_>>();
    assert!(
        !projected.is_empty(),
        "expected clean.js finding: {whole_run:#?}"
    );
    let leaked = crate::finding::PolicyCapability::query_feature(
        "javascript",
        "occurrence_resolution_incomplete",
    )
    .unwrap();
    let crate::finding::PolicyFindingEvidence::Assertion { evidence } = projected[0].evidence()
    else {
        panic!("expected assertion evidence");
    };
    assert!(
        !evidence.capability().contains(&leaked),
        "donor.js lexical reassignment must not leak onto clean.js: {evidence:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(selected_run.findings()).unwrap(),
        "{selected_run:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: sliced incremental units must widen and withhold Except LHS when an unattributed embedded template matches RHS"
)]
fn sliced_units_widen_and_clear_except_with_unattributed_vue_template() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("app.ts"), "export function present() {}\n").unwrap();
    fs::write(
        root.path().join("Widget.vue"),
        "<script lang=\"ts\">export function t() {}</script>\n",
    )
    .unwrap();

    let id = "test.sliced-except-vue-template";
    let policy = relational_root_policy(
        id,
        r#"(bind :name site
            :query (rql :schema-version 1
              (except
                (enclosing-decl (language typescript (function)))
                (enclosing-decl (where "Widget.vue" (language typescript (function)))))))"#,
    );
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("except-vue.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let sliced = evaluate(eval_options().with_incremental(true));
    let unsliced = evaluate(eval_options().with_incremental(false));
    let sliced_run = run_by_id(sliced.report(), id);
    let unsliced_run = run_by_id(unsliced.report(), id);
    assert!(
        unsliced_run.findings().is_empty(),
        "unsliced Except must withhold LHS on unattributed RHS template: {unsliced_run:#?}"
    );
    assert!(
        sliced_run.findings().is_empty(),
        "sliced Except must match unsliced and emit zero findings: {sliced_run:#?}"
    );
    assert_eq!(
        sliced_run.completion(),
        unsliced_run.completion(),
        "sliced Except completion must match unsliced: sliced={sliced_run:#?} unsliced={unsliced_run:#?}"
    );
    let review = sliced
        .incremental()
        .expect("incremental review recorded for sliced Except");
    assert!(
        review.policies().iter().any(|entry| {
            entry.policy_id.as_str() == id
                && entry.widen_reason == Some(crate::units::WidenReason::PlanCrossesSeeds)
        }),
        "expected template_gaps.requires_whole_execution to widen Except via PlanCrossesSeeds: {review:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: sliced Intersect short-circuiting on empty operand 0 must not fabricate a right-branch embedded-template gap"
)]
fn sliced_units_widen_intersect_short_circuit_with_vue_template() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("app.ts"), "function present() {}\n").unwrap();
    fs::write(
        root.path().join("Widget.vue"),
        "<script lang=\"ts\">function t() {}</script>\n",
    )
    .unwrap();

    let id = "test.sliced-intersect-vue-short-circuit";
    let policy = relational_root_policy(
        id,
        r#"(bind :name site
            :query (rql :schema-version 1
              (intersect
                (enclosing-decl (where "app.ts" (language typescript (function :name "missing"))))
                (enclosing-decl (where "Widget.vue" (language typescript (function)))))))"#,
    );
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("intersect-vue.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let sliced = evaluate(eval_options().with_incremental(true));
    let unsliced = evaluate(eval_options().with_incremental(false));
    let sliced_run = run_by_id(sliced.report(), id);
    let unsliced_run = run_by_id(unsliced.report(), id);
    assert_eq!(
        unsliced_run.completion(),
        &PolicyRunCompletion::Complete,
        "unsliced Intersect must short-circuit cleanly on empty operand 0: {unsliced_run:#?}"
    );
    assert_eq!(
        sliced_run.completion(),
        unsliced_run.completion(),
        "sliced Intersect must match unsliced Complete instead of fabricating right-branch Widget.vue gap: sliced={sliced_run:#?} unsliced={unsliced_run:#?}"
    );
    assert!(sliced_run.findings().is_empty(), "{sliced_run:#?}");
    assert!(unsliced_run.findings().is_empty(), "{unsliced_run:#?}");
}

#[test]
#[hardwon(
    "#15246: unsliced whole, sliced whole, and Option III selected_roots must share one coherent template listing even if a template file changes on disk after build"
)]
fn option_iii_template_listing_stays_coherent_when_vue_added_after_build() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("app.ts"),
        "export function f(flag: boolean): number { while (flag) { return 1; } return 0; }\n",
    )
    .unwrap();

    let loop_id = "bifrost.correctness.loop-body-never-repeats";
    let inputs = [embedded_input("option-iii.rqlp", OPTION_III_LOOPS)];
    let workspace = build_persisted_workspace(root.path());
    // Mutate disk after WorkspaceAnalyzer built its generation membership.
    fs::write(
        root.path().join("Widget.vue"),
        "<template><div/></template><script lang=\"ts\">export const x = 1;</script>\n",
    )
    .unwrap();

    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole_unsliced = evaluate(eval_options().with_incremental(false));
    let whole_sliced = evaluate(eval_options().with_incremental(true));
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("app.ts")]));
    let unsliced_findings = run_by_id(whole_unsliced.report(), loop_id).findings();
    let sliced_findings = run_by_id(whole_sliced.report(), loop_id).findings();
    let selected_findings = run_by_id(selected.report(), loop_id).findings();
    assert_eq!(unsliced_findings.len(), 1);
    assert_eq!(
        serde_json::to_vec(unsliced_findings).unwrap(),
        serde_json::to_vec(sliced_findings).unwrap(),
        "unsliced and sliced whole findings must agree on the coherent workspace snapshot"
    );
    assert_eq!(
        serde_json::to_vec(unsliced_findings).unwrap(),
        serde_json::to_vec(selected_findings).unwrap(),
        "unsliced whole and Option III selected_roots must agree on the coherent workspace snapshot"
    );
}

const BOUNDED_REACHABILITY_ID: &str = "test.bounded-reachability";
const RECURSIVE_B: &str = "pub(super) fn rec() { rec(); }";
const RECURSIVE_ENTRY: &str = "pub fn entry(_s: &str) { crate::b::rec(); }";
const AMBIGUOUS_IMPORTS: &str = "
    mod left { pub fn ambiguous() {} }
    mod right { pub fn ambiguous() {} }
    use left::*;
    use right::*;
";

fn bounded_reachability_policy(language_outside: bool) -> String {
    let seed = r#"(function :visibility public :parameter-type/regex "^&str$")"#;
    let leaf = if language_outside {
        seed.to_owned()
    } else {
        format!("(language rust {seed})")
    };
    let selector = format!(
        "(filter :where ((caller_id eq (field callee_id)))
            (call-sites-from :proof proven
                (union (enclosing-decl {leaf})
                       (callees :depth 2 (enclosing-decl {leaf})))))"
    );
    let selector = if language_outside {
        format!("(language rust {selector})")
    } else {
        selector
    };
    format!(
        r#"(policy :schema-version 1 :id "{BOUNDED_REACHABILITY_ID}" :name "Recursive calls"
            :message "Recursive call" :severity warning
            :analysis (analysis :type match :selector (rql :schema-version 1 {selector})))"#
    )
}

fn bounded_reachability_fixture(modules: &[(&str, &str)]) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = 'bounded_recursion'\nversion = '0.1.0'\nedition = '2021'\n",
    )
    .unwrap();
    let lib = modules
        .iter()
        .map(|(module, _)| format!("mod {module};\n"))
        .collect::<String>();
    fs::write(root.path().join("src/lib.rs"), lib).unwrap();
    for (module, source) in modules {
        fs::write(root.path().join(format!("src/{module}.rs")), source).unwrap();
    }
    root
}

thread_local! {
    static LAST_RESIDENT_ROLLBACKS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn with_resident_rollback_probe<T>(evaluate: impl FnOnce(&CancellationToken) -> T) -> T {
    let token = CancellationToken::new();
    let reasons = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed = Arc::clone(&reasons);
    let _guard = install_resident_rollback_probe(
        &token,
        Arc::new(move |reason| {
            observed.lock().unwrap().push(reason.to_owned());
        }),
    );
    let result = evaluate(&token);
    LAST_RESIDENT_ROLLBACKS.with(|last| *last.borrow_mut() = reasons.lock().unwrap().clone());
    result
}

fn evaluate_bounded_reachability_fixture(
    root: &Path,
    workspace: &WorkspaceAnalyzer,
    policy: &str,
    options: &PolicyEvaluationOptions,
    budget: PolicyBatchBudget,
) -> PolicyBatchOutcome {
    with_resident_rollback_probe(|token| {
        evaluate_policy_inputs_with_limits(
            root,
            &[embedded_input("bounded-reachability.rqlp", policy)],
            options,
            budget,
            PolicyRegistryLimits::default(),
            PolicyWorkspaceSource::Supplied(workspace),
            Some(&brokk_bifrost_flow::FlowWorkspaceState::default()),
            None,
            None,
            None,
            None,
            Some(token),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    })
}

fn bounded_reachability_pair(
    root: &Path,
    seed: &str,
    language_outside: bool,
) -> (PolicyRun, PolicyRun) {
    let workspace = build_persisted_workspace(root);
    let policy = bounded_reachability_policy(language_outside);
    let evaluate = |options: PolicyEvaluationOptions| {
        let outcome = evaluate_bounded_reachability_fixture(
            root,
            &workspace,
            &policy,
            &options,
            PolicyBatchBudget::default(),
        );
        run_by_id(outcome.report(), BOUNDED_REACHABILITY_ID).clone()
    };
    let whole = evaluate(eval_options());
    let selected = evaluate(eval_options().with_resident_selected_roots([rel(seed)]));
    (whole, selected)
}

fn assert_bounded_reachability_parity(
    whole: &PolicyRun,
    selected: &PolicyRun,
    seed: &str,
    count: usize,
) {
    let scope = selected.scope().unwrap();
    assert_eq!(
        scope.kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{:?}",
        scope.widened()
    );
    let whole_seed_findings: Vec<_> = whole
        .findings()
        .iter()
        .filter(|row| row.primary().path() == seed)
        .collect();
    assert_eq!(whole_seed_findings.len(), count, "{whole:#?}");
    assert_eq!(selected.findings().len(), count, "{selected:#?}");
    assert_eq!(
        serde_json::to_vec(&whole_seed_findings).unwrap(),
        serde_json::to_vec(selected.findings()).unwrap(),
    );
}

fn has_bounded_reachability_code(run: &PolicyRun, code: &str) -> bool {
    run.diagnostics().iter().any(|diagnostic| {
        matches!(
            diagnostic.code(),
            PolicyDiagnosticCode::CodeQuery { code: actual } if actual.as_str() == code
        )
    })
}

#[test]
#[hardwon("#17647: withdrawal during bounded phase two must force fallback")]
fn bounded_reachability_withdrawal_during_phase_two() {
    let root = bounded_reachability_fixture(&[
        ("a", RECURSIVE_ENTRY),
        ("b", RECURSIVE_B),
        ("z", "pub fn unrelated() {}"),
    ]);
    let workspace = build_persisted_workspace(root.path());
    let store = Arc::clone(workspace.store().expect("store"));
    crate::evaluator::PHASE_TWO_TEST_HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(move || {
        use brokk_bifrost_analysis::analyzer::store::{concrete_store_for_test, BlobKey, Oid, StoreError};
        let store = concrete_store_for_test(&*store);
        let oid: String = store.conn.execute(|conn| conn.query_row(
            "SELECT b.blob_oid FROM blobs b JOIN blob_meta m ON m.blob_id=b.id WHERE b.lang='rust' AND length(b.parse_variant)=0 AND m.is_complete=1 LIMIT 1", [], |row| row.get(0)).unwrap());
        let key = BlobKey::unvaried(oid.parse::<Oid>().unwrap(), "rust");
        let generation = store.current_generation("rust").unwrap();
        assert!(store.read_blob_source_transaction::<()>(&key, generation, |_| Err(StoreError::corrupt("test withdrawal"))).unwrap_err().is_corrupt());
    })));
    let outcome = evaluate_bounded_reachability_fixture(
        root.path(),
        &workspace,
        &bounded_reachability_policy(false),
        &eval_options().with_resident_selected_roots([rel("src/b.rs")]),
        PolicyBatchBudget::default(),
    );
    let run = run_by_id(outcome.report(), BOUNDED_REACHABILITY_ID);
    assert_bounded_reachability_fallback(
        run,
        "bounded-reachability-workspace-source-stamp-changed",
    );
}

#[test]
#[hardwon(
    "#15246: an ambiguous call in an unrelated file lowered the certainty of a definite finding"
)]
fn bounded_reachability_ambiguity_in_another_file() {
    let other = format!("{AMBIGUOUS_IMPORTS} pub fn other(_s: &str) {{ ambiguous(); }}");
    let root =
        bounded_reachability_fixture(&[("a", RECURSIVE_ENTRY), ("b", RECURSIVE_B), ("z", &other)]);
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/b.rs", true);
    assert_bounded_reachability_parity(&whole, &selected, "src/b.rs", 1);
    assert!(
        has_bounded_reachability_code(&whole, "call_relation_targets_ambiguous"),
        "{whole:#?}"
    );
    assert_eq!(
        selected.findings()[0].certainty(),
        &crate::FindingCertainty::Definite
    );
}

#[test]
#[hardwon(
    "#15246: an ambiguous procedure beside a two-hop ancestor poisoned its file's other procedures"
)]
fn bounded_reachability_ambiguity_in_ancestor_file() {
    let mid = format!(
        "{AMBIGUOUS_IMPORTS}
        pub(super) fn mid() {{ crate::b::rec(); }}
        pub(super) fn u_bad() {{ ambiguous(); }}"
    );
    let root = bounded_reachability_fixture(&[
        ("a", "pub fn entry(_s: &str) { crate::m::mid(); }"),
        ("b", RECURSIVE_B),
        ("m", &mid),
        ("z", "pub fn other(_s: &str) { crate::m::u_bad(); }"),
    ]);
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    assert_bounded_reachability_parity(&whole, &selected, "src/b.rs", 1);
    assert!(
        has_bounded_reachability_code(&whole, "call_relation_targets_ambiguous"),
        "{whole:#?}"
    );
    assert_eq!(
        selected.findings()[0].certainty(),
        &crate::FindingCertainty::Definite
    );
}

#[test]
#[hardwon("#15246: ambiguity in a real contributing ancestor must still lower finding certainty")]
fn bounded_reachability_ambiguity_on_real_provenance() {
    let entry = format!(
        "{AMBIGUOUS_IMPORTS}
        pub fn entry(_s: &str) {{ crate::b::rec(); ambiguous(); }}"
    );
    let root = bounded_reachability_fixture(&[("a", &entry), ("b", RECURSIVE_B)]);
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    assert_bounded_reachability_parity(&whole, &selected, "src/b.rs", 1);
    let ambiguous =
        crate::CertaintyReason::analyzer_ambiguity("call_relation_targets_ambiguous").unwrap();
    assert_eq!(
        selected.findings()[0].certainty(),
        &crate::FindingCertainty::possible(vec![ambiguous]).unwrap()
    );
}

#[test]
#[hardwon(
    "#15246: an output reached at two hops from multiple seed files and both union branches keeps every trace"
)]
fn bounded_reachability_two_hops_merge_all_provenance() {
    let root = bounded_reachability_fixture(&[
        ("a1", "pub fn entry(_s: &str) { crate::m::mid(); }"),
        ("a2", "pub fn entry(_s: &str) { crate::m::mid(); }"),
        ("b", "pub fn rec(s: &str) { rec(s); }"),
        ("m", "pub(super) fn mid() { crate::b::rec(\"\"); }"),
    ]);
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    assert_bounded_reachability_parity(&whole, &selected, "src/b.rs", 1);
    let crate::PolicyFindingEvidence::Match { evidence } = selected.findings()[0].evidence() else {
        panic!("expected match evidence");
    };
    let traces = evidence.provenance();
    assert_eq!(traces.len(), 4, "{traces:#?}");
}

#[test]
#[hardwon(
    "#15246: no selected candidates skips reverse expansion even with a recursive declaration outside the selection"
)]
fn bounded_reachability_empty_candidate_set() {
    for (entry, external_finding_count) in [("pub fn entry(_s: &str) {}", 0), (RECURSIVE_ENTRY, 1)]
    {
        let root = bounded_reachability_fixture(&[("a", entry), ("b", RECURSIVE_B)]);
        let (whole, selected) = bounded_reachability_pair(root.path(), "src/a.rs", false);
        assert_eq!(whole.findings().len(), external_finding_count, "{whole:#?}");
        assert_bounded_reachability_parity(&whole, &selected, "src/a.rs", 0);
    }
}

#[test]
#[hardwon("#15246: the probe must observe self-recursion through a closure")]
fn bounded_reachability_closure_self_recursion() {
    let root = bounded_reachability_fixture(&[
        ("a", RECURSIVE_ENTRY),
        ("b", "pub(super) fn rec() { let f = || rec(); f(); }"),
    ]);
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    assert_bounded_reachability_parity(&whole, &selected, "src/b.rs", 1);
}

#[test]
#[hardwon("#15246: a non-recursive selected function can still contribute a call-analysis gap")]
fn bounded_reachability_macro_contributes_incompleteness() {
    let root = bounded_reachability_fixture(&[
        ("a", "pub fn entry(_s: &str) { crate::b::helper(); }"),
        (
            "b",
            "pub(super) fn helper() { let f = || matches!(1, 1); }
             pub(super) struct CallFree;",
        ),
    ]);
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    assert_bounded_reachability_parity(&whole, &selected, "src/b.rs", 0);
    for run in [&whole, &selected] {
        assert!(
            matches!(run.completion(), PolicyRunCompletion::Inconclusive { .. }),
            "{run:#?}"
        );
        assert!(
            has_bounded_reachability_code(run, "call_relation_analysis_failed"),
            "{run:#?}"
        );
    }
}

// A macro-owning seed leaf in a file that is neither selected nor an ancestor
// makes the whole run Inconclusive (`call_relation_analysis_failed`, origin
// Global). The selected run must report the same completion and diagnostics.
#[test]
#[hardwon(
    "#16168: selected bounded reachability reported Complete while whole was Inconclusive (unrelated macro owner)"
)]
fn bounded_reachability_macro_owner_in_unrelated_file() {
    let root = bounded_reachability_fixture(&[
        ("f", "pub fn rec(s: &str) { rec(s); }"),
        ("g", "pub fn other(_s: &str) { let _ = format!(\"x\"); }"),
    ]);
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/f.rs", false);
    let scope = selected.scope().unwrap();
    assert_eq!(
        scope.kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{:?}",
        scope.widened()
    );
    assert_eq!(whole.findings().len(), 1, "{whole:#?}");
    assert!(
        matches!(whole.completion(), PolicyRunCompletion::Inconclusive { .. }),
        "the unrelated macro owner must make the whole run Inconclusive: {whole:#?}"
    );
    assert!(
        has_bounded_reachability_code(&whole, "call_relation_analysis_failed"),
        "{whole:#?}"
    );
    assert_selected_run_matches_whole(&selected, &whole);
}

// Control for the test above: the macro owner is three hops from the only
// outside leaf, beyond `callees :depth 2`, so the whole run is Complete and the
// selected run, which evaluates that outside leaf, must be too.
#[test]
fn bounded_reachability_macro_owner_beyond_two_hops_stays_scoped() {
    let root = bounded_reachability_fixture(&[
        ("f", "pub fn rec(s: &str) { rec(s); }"),
        (
            "h",
            "pub fn leaf(_s: &str) { crate::h::c1(); }
             pub(super) fn c1() { crate::h::c2(); }
             pub(super) fn c2() { crate::h::owner(); }
             pub(super) fn owner() { let _ = format!(\"x\"); }",
        ),
    ]);
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/f.rs", false);
    let scope = selected.scope().unwrap();
    assert_eq!(
        scope.kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{:?}",
        scope.widened()
    );
    assert_eq!(whole.findings().len(), 1, "{whole:#?}");
    assert!(
        matches!(whole.completion(), PolicyRunCompletion::Complete),
        "{whole:#?}"
    );
    assert_selected_run_matches_whole(&selected, &whole);
}

// More than 128 outside leaf files exceed the seed cap, so the run declines
// with the leaf-specific reason and the whole answer stands. A detached
// recovered-syntax file sorts after every leaf file: a full scan would reach it
// and decline with `leaf-scan-incomplete` instead, so the cap reason proves the
// scan stopped before the last chunk.
#[test]
fn bounded_reachability_outside_leaf_seed_cap_declines_early() {
    let leaves: Vec<(String, String)> = (0..200)
        .map(|index| {
            (
                format!("l{index}"),
                format!("pub fn leaf{index}(_s: &str) {{}}"),
            )
        })
        .collect();
    let mut modules: Vec<(&str, &str)> = vec![("f", "pub fn rec(s: &str) { rec(s); }")];
    modules.extend(
        leaves
            .iter()
            .map(|(name, source)| (name.as_str(), source.as_str())),
    );
    let root = bounded_reachability_fixture(&modules);
    fs::create_dir_all(root.path().join("tests/fixtures")).unwrap();
    fs::write(
        root.path().join("tests/fixtures/recovered.rs"),
        "pub fn corrupted( {",
    )
    .unwrap();
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/f.rs", false);
    assert_bounded_reachability_fallback(&selected, "bounded-reachability-outside-leaf-seed-cap");
    assert_eq!(whole.findings().len(), 1, "{whole:#?}");
    assert_selected_findings_match_whole_slice(&selected, &whole, &["src/f.rs"]);
}

#[test]
#[hardwon(
    "#15246: expanding to an authored-excluded ancestor changes the selector's positive roots"
)]
fn bounded_reachability_respects_authored_exclusion() {
    let root = bounded_reachability_fixture(&[("a", RECURSIVE_ENTRY), ("b", RECURSIVE_B)]);
    fs::create_dir_all(root.path().join(".bifrost")).unwrap();
    fs::write(
        root.path().join(".bifrost/policy-scope.json"),
        r#"{ "schema_version": 1, "scopes": [
            { "path": "src/a.rs", "reason": "authored exclusion", "exclude_roots": true }
        ] }"#,
    )
    .unwrap();
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    assert!(whole.findings().is_empty(), "{whole:#?}");
    assert_bounded_reachability_parity(&whole, &selected, "src/b.rs", 0);
}

// Hard-won: #16935: fallback output entered reusable evaluation and unit rows
#[test]
fn selected_fallbacks_do_not_publish_fenced_results() {
    let mut entries = String::from(AMBIGUOUS_IMPORTS);
    for idx in 1..=16 {
        entries.push_str(&format!(
            "pub fn f{idx:02}(_s: &str) {{ f{idx:02}(_s); crate::b::rec(); }}\n"
        ));
    }
    entries
        .push_str("pub fn f17(_s: &str) { ambiguous(); crate::b::rec(); }\npub fn target() {}\n");
    for dynamic in [false, true] {
        let root = bounded_reachability_fixture(&[("a", &entries), ("b", RECURSIVE_B)]);
        init_and_commit_git_repo(root.path());
        let workspace = build_persisted_workspace(root.path());
        let policy = if dynamic {
            bounded_reachability_policy(true)
        } else {
            rust_nested_except_fallback_policy("test.except-fallback")
        };
        let id = if dynamic {
            BOUNDED_REACHABILITY_ID
        } else {
            "test.except-fallback"
        };
        let input = [embedded_input("fallback.rqlp", &policy)];
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let outcome = with_resident_rollback_probe(|token| {
            evaluate_policy_inputs_with_analyzer(
                root.path(),
                &input,
                &workspace,
                &flow,
                &eval_options().with_resident_selected_roots([rel("src/b.rs")]),
                Some(token),
                &budget,
            )
            .unwrap()
        });
        let run = run_by_id(outcome.report(), id);
        assert_eq!(
            run.scope().unwrap().kind(),
            PolicyRunScopeKind::SelectedRoots
        );
        if dynamic {
            assert_bounded_reachability_fallback(run, "bounded-reachability-truncated-provenance");
        }
        assert!(outcome.published_snapshot().is_none());
        assert!(exhaustive_run_identities(outcome.report().runs()).is_empty());
        #[allow(clippy::disallowed_methods)]
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap();
        let rows: i64 = conn
            .query_row("SELECT count(*) FROM policy_evaluations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0, "dynamic={dynamic}");
        drop(conn);
        let whole = evaluate_policy_inputs_with_analyzer(
            root.path(),
            &input,
            &workspace,
            &flow,
            &eval_options(),
            None,
            &budget,
        )
        .unwrap();
        let whole_run = run_by_id(whole.report(), id);
        assert!(
            whole_run
                .findings()
                .iter()
                .any(|finding| finding.primary().path() == "src/a.rs"),
            "whole run must retain an outside finding: {whole_run:#?}"
        );
        assert_selected_findings_match_whole_slice(run, whole_run, &["src/b.rs"]);
        assert!(whole.published_snapshot().is_some());
        let fresh_workspace = build_persisted_workspace(root.path());
        let fresh = evaluate_policy_inputs_with_analyzer(
            root.path(),
            &input,
            &fresh_workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &eval_options().with_incremental(false),
            None,
            &budget,
        )
        .unwrap();
        assert_eq!(
            finding_signatures(whole_run),
            finding_signatures(run_by_id(fresh.report(), id))
        );
    }
}

fn assert_bounded_reachability_fallback(run: &PolicyRun, reason: &str) {
    let scope = run.scope().unwrap();
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots, "{run:#?}");
    LAST_RESIDENT_ROLLBACKS.with(|last| {
        assert_eq!(
            last.borrow().as_slice(),
            [reason],
            "runtime fallback reason"
        )
    });
}

#[test]
#[hardwon(
    "#15246: recovered syntax inside a candidate's crate can hide callers, while detached syntax cannot"
)]
fn bounded_reachability_recovered_syntax_cone() {
    let root = bounded_reachability_fixture(&[
        ("a", RECURSIVE_ENTRY),
        ("b", RECURSIVE_B),
        ("broken", "pub fn corrupted( {"),
    ]);
    let (_, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    assert_bounded_reachability_fallback(
        &selected,
        "bounded-reachability-rust-recovered-syntax-in-cone",
    );

    let root = bounded_reachability_fixture(&[("a", RECURSIVE_ENTRY), ("b", RECURSIVE_B)]);
    fs::create_dir_all(root.path().join("tests/fixtures")).unwrap();
    fs::write(
        root.path().join("tests/fixtures/recovered.rs"),
        "pub fn corrupted( {",
    )
    .unwrap();
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    // A detached recovered file is still evaluated by the whole run, whose
    // `RecoveredSyntaxIncomplete` diagnostic makes it Inconclusive (#16168).
    // The leaf scan sees the same gap, so the run declines instead of
    // reporting a stronger completion.
    assert_bounded_reachability_fallback(&selected, "bounded-reachability-leaf-scan-incomplete");
    assert_selected_run_matches_whole(&selected, &whole);
}

fn build_persisted_workspace_without_index_budget(root: &Path) -> WorkspaceAnalyzer {
    // A retention budget whose memo quarter is below the structural-index
    // preflight estimate for this fixture (2 bytes per source byte plus 4096
    // per file), so the index's acquisition path is always rejected.
    let project = Arc::new(
        FilesystemProject::new(root.to_path_buf()).expect("filesystem project should construct"),
    );
    WorkspaceAnalyzer::build_persisted(
        project,
        AnalyzerConfig {
            retention_budget_bytes: Some(32 * 1024),
            ..AnalyzerConfig::default()
        },
    )
    .expect("persisted workspace analyzer should build")
}

// The series-5 393.7 MiB index rejection is a performance gap, not a wrong
// answer, so these regression pins carry no hardwon tag.
#[test]
fn bounded_reachability_recovered_inventory_reads_the_store_without_the_index() {
    let evaluate = |root: &Path, workspace: &WorkspaceAnalyzer, selected_roots: bool| {
        let options = if selected_roots {
            eval_options().with_resident_selected_roots([rel("src/b.rs")])
        } else {
            eval_options()
        };
        run_by_id(
            evaluate_bounded_reachability_fixture(
                root,
                workspace,
                &bounded_reachability_policy(false),
                &options,
                PolicyBatchBudget::default(),
            )
            .report(),
            BOUNDED_REACHABILITY_ID,
        )
        .clone()
    };

    // Recovered file outside the reverse cone: without any structural index
    // the recovered inventory still answers from the store. The detached
    // file's recovery gap makes the whole run Inconclusive, so the leaf scan
    // declines and the answer is the whole run's (#16168).
    let root = bounded_reachability_fixture(&[("a", RECURSIVE_ENTRY), ("b", RECURSIVE_B)]);
    fs::create_dir_all(root.path().join("tests/fixtures")).unwrap();
    fs::write(
        root.path().join("tests/fixtures/recovered.rs"),
        "pub fn corrupted( {",
    )
    .unwrap();
    let workspace = build_persisted_workspace_without_index_budget(root.path());
    let whole = evaluate(root.path(), &workspace, false);
    let selected = evaluate(root.path(), &workspace, true);
    assert_bounded_reachability_fallback(&selected, "bounded-reachability-leaf-scan-incomplete");
    assert_selected_run_matches_whole(&selected, &whole);

    // Recovered file inside a candidate's crate: the store inventory reports
    // it and the guard falls back with the recovered-in-cone reason.
    let root = bounded_reachability_fixture(&[
        ("a", RECURSIVE_ENTRY),
        ("b", RECURSIVE_B),
        ("broken", "pub fn corrupted( {"),
    ]);
    let workspace = build_persisted_workspace_without_index_budget(root.path());
    let selected = evaluate(root.path(), &workspace, true);
    assert_bounded_reachability_fallback(
        &selected,
        "bounded-reachability-rust-recovered-syntax-in-cone",
    );
}

#[test]
#[hardwon("#15246: a recursive dispatch target can have unenumerable dynamic callers")]
fn bounded_reachability_unenumerable_dyn_caller_falls_back() {
    let root = bounded_reachability_fixture(&[
        (
            "a",
            "pub fn entry(_s: &str) { crate::b::Rec.rec(); }\n
            fn dynamic(target: &dyn crate::b::Trait) { target.rec(); }",
        ),
        (
            "b",
            "pub trait Trait { fn rec(&self); }
            pub struct Rec;
            impl Trait for Rec { fn rec(&self) { self.rec(); } }",
        ),
    ]);
    // The trait is in scope both for the known call and the dynamic dispatch.
    let entry = root.path().join("src/a.rs");
    let source = fs::read_to_string(&entry).unwrap();
    fs::write(entry, format!("use crate::b::Trait;\n{source}")).unwrap();
    let (_, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    assert_bounded_reachability_fallback(
        &selected,
        "bounded-reachability-incomplete-caller-inventory",
    );
}

// Hard-won: #16935: runtime rollback leaked a capped finding from an unselected root
#[test]
#[hardwon("#15246: an external recursive row can consume the query limit before the selected row")]
fn bounded_reachability_external_row_consumes_finding_limit() {
    let root = bounded_reachability_fixture(&[
        ("a", "pub fn entry(s: &str) { entry(s); crate::b::rec(); }"),
        ("b", RECURSIVE_B),
    ]);
    // Exercise the coordinator's dispatch with an exact grant. The batch
    // entry point scales any smaller finding limit to its source census.
    let budget = PolicyBudget::builder()
        .with_max_findings(1)
        .unwrap()
        .build()
        .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let workspace_files = workspace.analyzer().analyzed_files();
    let mut registry = PolicyRegistry::new_without_workspace(
        Arc::new(TaintCatalogRegistry::new_without_workspace(
            CatalogRegistryLimits::default(),
        )),
        PolicyRegistryLimits::default(),
    );
    let policy = registry
        .register_policy_bytes(
            PolicySourceIdentity::new("bounded-reachability.rqlp"),
            bounded_reachability_policy(false).as_bytes(),
        )
        .unwrap();
    let options = eval_options().with_resident_selected_roots([rel("src/b.rs")]);
    let selection = ResidentSelectionBatch::build(
        &[rel("src/b.rs")],
        root.path(),
        Some(&workspace),
        &workspace_files,
        None,
        &HashMap::new(),
        [policy],
        &budget,
        &options,
        None,
    )
    .unwrap();
    assert!(matches!(
        selection
            .require_dispatch(&policy.definition().metadata.id)
            .unwrap(),
        ResidentPolicyDispatch::BoundedForwardReachability { .. }
    ));
    let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let inline = super::super::inline_suppression::InlineDirectiveScan::new(
        options.inline_suppressions(),
        Some(&workspace),
        &retention,
    );
    let acceptance = crate::AcceptanceHint::new(
        &policy.definition().metadata.id,
        None,
        None,
        None,
        &[],
        &inline,
    );
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let resources = brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources::from_workspace_state(&flow);
    let taint = ProductionTaintPolicyEvaluator::prepare(
        resources,
        [],
        &workspace,
        Ok(
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::Activation(
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    None,
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus::NoModels,
                ),
            ),
        ),
        None,
        &budget,
    );
    let evaluated = with_resident_rollback_probe(|token| {
        evaluate_policy_once(
            policy,
            &DefaultPolicyEvaluator::new(),
            &taint,
            Some(&workspace),
            &flow,
            &brokk_bifrost_rql_api::structural::search::root_memo::TypeFlowRootMemo::default(),
            Some(token),
            None,
            &HashMap::new(),
            Some(&selection),
            &workspace_files,
            budget,
            None,
            &options,
            true,
            &ChangedRangeResolution::Unrequested,
            &acceptance,
        )
        .unwrap()
    });
    assert!(
        !evaluated.selected_execution,
        "bounded dispatch must roll back at runtime"
    );
    assert_bounded_reachability_fallback(
        &evaluated.run,
        "bounded-reachability-external-truncation-or-budget",
    );
    assert!(evaluated.run.findings().is_empty());
}

#[test]
#[hardwon("#15246: persisted Match units must retain the provenance sites of ambiguity advisories")]
fn bounded_reachability_cold_vs_warm_policy_units() {
    let other = format!("{AMBIGUOUS_IMPORTS} pub fn other(_s: &str) {{ ambiguous(); }}");
    let root =
        bounded_reachability_fixture(&[("a", RECURSIVE_ENTRY), ("b", RECURSIVE_B), ("z", &other)]);
    init_and_commit_git_repo(root.path());
    // The linear selector uses the same traversal and suffix on this fixture
    // and lets the ordinary whole-workspace evaluator publish reusable units.
    let policy = r#"(policy :schema-version 1 :id "test.bounded-reachability" :name "Recursive calls"
        :message "Recursive call" :severity warning
        :analysis (analysis :type match :selector
            (rql :schema-version 1
                (filter :where ((caller_id eq (field callee_id)))
                    (call-sites-from :proof proven
                        (callees :depth 2
                            (enclosing-decl
                                (language rust (function :visibility public :parameter-type/regex "^&str$")))))))))"#;
    let evaluate = || {
        let workspace = build_persisted_workspace(root.path());
        evaluate_bounded_reachability_fixture(
            root.path(),
            &workspace,
            policy,
            &eval_options(),
            PolicyBatchBudget::default(),
        )
    };
    let cold = evaluate();
    assert!(cold.incremental().unwrap().recomputed_units() > 0);
    assert!(brokk_bifrost_analysis::test_support::cache_row_count(root.path(), "policy_units") > 0);
    let warm = evaluate();
    let replay = warm.incremental().unwrap();
    // The ambiguous seed records a provider diagnostic and can recompute.
    // Its advisory still has to compose with findings from replayed units.
    assert!(replay.reused_units() > 0, "{replay:?}");
    let cold = run_by_id(cold.report(), BOUNDED_REACHABILITY_ID);
    let warm = run_by_id(warm.report(), BOUNDED_REACHABILITY_ID);
    assert_eq!(cold.findings().len(), 1, "{cold:#?}");
    for run in [cold, warm] {
        assert!(
            has_bounded_reachability_code(run, "call_relation_targets_ambiguous"),
            "{run:#?}"
        );
    }
    assert_eq!(
        cold.findings()[0].certainty(),
        &crate::FindingCertainty::Definite
    );
    assert_eq!(
        serde_json::to_vec(cold.findings()).unwrap(),
        serde_json::to_vec(warm.findings()).unwrap()
    );
}

#[test]
#[hardwon(
    "#15246: truncated provenance must preserve branch ambiguity and fail closed on selected roots"
)]
fn bounded_reachability_truncated_provenance_preserves_ambiguity_and_falls_back() {
    let mut entries = String::from(AMBIGUOUS_IMPORTS);
    for idx in 1..=16 {
        entries.push_str(&format!(
            "pub fn f{idx:02}(_s: &str) {{ crate::b::rec(); }}\n"
        ));
    }
    // 17th contributing ancestor exceeds the 16-trace provenance cap and emits
    // an advisory call-relation ambiguity; selected-roots must fail closed to
    // Workspace fallback and match whole-workspace findings and completion.
    entries.push_str("pub fn f17(_s: &str) { ambiguous(); crate::b::rec(); }\n");
    let root = bounded_reachability_fixture(&[("a", &entries), ("b", RECURSIVE_B)]);
    let (whole_run, selected_run) = bounded_reachability_pair(root.path(), "src/b.rs", true);
    assert_bounded_reachability_fallback(
        &selected_run,
        "bounded-reachability-truncated-provenance",
    );
    assert_selected_findings_match_whole_slice(&selected_run, &whole_run, &["src/b.rs"]);
    assert_eq!(selected_run.completion(), whole_run.completion());
}

#[test]
#[hardwon("#15246: CallReachability lifted sink-plan ambiguity must retain Possible certainty")]
fn bounded_reachability_call_reachability_lifted_sink_ambiguity_remains_possible() {
    let root = bounded_reachability_fixture(&[
        (
            "left",
            "pub fn sink() {}\npub fn candidate() { sink(); }\npub fn entry() { candidate(); }\n",
        ),
        ("right", "pub fn candidate() {}\n"),
        (
            "chooser",
            "use crate::left::*;\nuse crate::right::*;\npub fn choose() { candidate(); }\n",
        ),
    ]);
    let policy = r#"(policy :schema-version 1 :id "test.bounded-reachability" :name "Reachability"
        :message "Reachable sink" :severity warning
        :analysis (analysis :type match :selector
            (rql :schema-version 1
                (call-reachability
                    :sources (language rust (function :name "entry"))
                    :sinks (call-sites-from :proof proven
                        (callees :depth 1
                            (enclosing-decl (language rust (function :name "choose")))))))))"#;
    let workspace = build_persisted_workspace(root.path());
    let outcome = evaluate_bounded_reachability_fixture(
        root.path(),
        &workspace,
        policy,
        &eval_options(),
        PolicyBatchBudget::default(),
    );
    let run = run_by_id(outcome.report(), BOUNDED_REACHABILITY_ID);
    assert_eq!(run.findings().len(), 1, "{run:#?}");
    assert!(
        has_bounded_reachability_code(run, "call_relation_targets_ambiguous"),
        "{run:#?}"
    );
    assert!(
        matches!(
            run.findings()[0].certainty(),
            crate::FindingCertainty::Possible { .. }
        ),
        "lifted CallReachability sink-plan ambiguity must keep finding Possible: {run:#?}"
    );
}

// `build` resolves std names through the file's imports, which takes many
// resolution rounds in one native proof; `rec` and `entry` need few. The cap sits
// between them, so only `build` reaches its per-site limit.
const PER_SITE_ENTRY: &str = "pub fn entry(_s: &str) { crate::b::rec(); crate::b::build(); }";
const PER_SITE_B: &str = r#"
    use std::collections::HashMap;
    pub(super) fn build() {
        let mut m = HashMap::new();
        m.insert(1, 2);
        let _ = m.get(&1).clone();
        let s = String::from("x");
        let _ = s.clone().len();
    }
    pub(super) fn rec() { rec(); }"#;
const PER_SITE_ROUND_CAP: usize = 20;

fn with_native_round_cap<T>(rounds: usize, run: impl FnOnce() -> T) -> T {
    brokk_bifrost_rust_analysis::with_rust_native_proof_round_cap_for_test(rounds, run)
}

fn evaluate_selected_with_cancellation(root: &Path, cancellation: &CancellationToken) -> PolicyRun {
    let workspace = build_persisted_workspace(root);
    let outcome = evaluate_policy_inputs_with_limits(
        root,
        &[embedded_input(
            "bounded-reachability.rqlp",
            &bounded_reachability_policy(false),
        )],
        &eval_options().with_resident_selected_roots([rel("src/b.rs")]),
        PolicyBatchBudget::default(),
        PolicyRegistryLimits::default(),
        PolicyWorkspaceSource::Supplied(&workspace),
        Some(&brokk_bifrost_flow::FlowWorkspaceState::default()),
        None,
        None,
        None,
        None,
        Some(cancellation),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    run_by_id(outcome.report(), BOUNDED_REACHABILITY_ID).clone()
}

#[test]
#[hardwon("#16074: one site over its native resolution budget stopped the whole Phase-1 probe")]
fn bounded_reachability_per_site_resolution_budget_leaves_one_declaration_incomplete() {
    let root = bounded_reachability_fixture(&[("a", PER_SITE_ENTRY), ("b", PER_SITE_B)]);
    // Control: within its native allowance every declaration closes.
    let (whole, selected) = bounded_reachability_pair(root.path(), "src/b.rs", false);
    assert_bounded_reachability_parity(&whole, &selected, "src/b.rs", 1);
    for run in [&whole, &selected] {
        assert!(
            !has_bounded_reachability_code(run, "resolution_budget_exhausted"),
            "{run:#?}"
        );
    }

    let (whole, selected) = with_native_round_cap(PER_SITE_ROUND_CAP, || {
        bounded_reachability_pair(root.path(), "src/b.rs", false)
    });
    // The selected run keeps its scope instead of widening to the workspace,
    // and the recursive `rec` answer is identical to the whole run's.
    assert_bounded_reachability_parity(&whole, &selected, "src/b.rs", 1);
    // `build` alone is incomplete, with the typed reason, in both runs.
    for run in [&whole, &selected] {
        assert!(
            has_bounded_reachability_code(run, "resolution_budget_exhausted"),
            "{run:#?}"
        );
        assert!(
            !has_bounded_reachability_code(run, "execution_budget_exhausted"),
            "{run:#?}"
        );
        assert!(
            matches!(run.completion(), PolicyRunCompletion::Inconclusive { .. }),
            "{run:#?}"
        );
    }
}

#[test]
fn bounded_reachability_soft_deadline_still_stops_the_whole_probe() {
    let root = bounded_reachability_fixture(&[("a", PER_SITE_ENTRY), ("b", PER_SITE_B)]);
    let token = CancellationToken::default().with_soft_deadline(std::time::Instant::now());
    let selected = with_native_round_cap(PER_SITE_ROUND_CAP, || {
        evaluate_selected_with_cancellation(root.path(), &token)
    });
    // A per-site stop plus a global soft deadline is a global stop.
    let scope = selected.scope().unwrap();
    assert_eq!(
        scope.kind(),
        PolicyRunScopeKind::SelectedRoots,
        "{selected:#?}"
    );
    assert_eq!(scope.fallback_origin(), None);
}

const SELECTOR_PERMISSIONS: &str =
    include_str!("../tests/fixtures/option-iii-call-selectors/overly-permissive-file.rqlp");
const SELECTOR_TEMPORARY: &str =
    include_str!("../tests/fixtures/option-iii-call-selectors/insecure-temporary-file.rqlp");

fn selector_policy_registry(workspace: &WorkspaceAnalyzer, source: &str) -> crate::PolicyRegistry {
    if workspace.analyzer().languages().contains(&Language::Rust) {
        let token = CancellationToken::default();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        assert!(workspace.analyzer().all_declarations().next().is_some());
    }
    let catalogs = Arc::new(crate::TaintCatalogRegistry::new_without_workspace(
        crate::CatalogRegistryLimits::default(),
    ));
    let mut registry = crate::PolicyRegistry::new_without_workspace(
        catalogs,
        crate::PolicyRegistryLimits::default(),
    );
    registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("test:call-selectors"),
            source.as_bytes(),
            workspace.analyzer(),
        )
        .unwrap();
    registry
}

#[test]
fn option_iii_call_selector_admission() {
    use crate::evaluator::{
        ResidentSelectedRootsEligibility::{Eligible, WholeFallback},
        ResidentSelectedRootsFallbackReason::RelationalAssertion,
    };
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("fixture.py"), "value = 1\n").unwrap();
    let workspace = build_persisted_workspace(root.path());
    let _catalog = activate_selector_test_models(&workspace);
    let index = SELECTOR_PERMISSIONS.replace(":formal-name \"mode\"", ":formal-index 1");
    let annotation = SELECTOR_PERMISSIONS.replace(
        ":formal-name \"mode\"",
        ":formal-annotation-type \"builtins.int\"",
    );
    let lower = SELECTOR_PERMISSIONS.replace("(exactly 0)", "(at-least 1)");
    let multiple = SELECTOR_PERMISSIONS.replace(
        "(group :name by-call",
        "(bind :name other :query (rql (language python (call))))\n    (group :name by-call",
    );
    for (label, source) in [
        ("permissions", SELECTOR_PERMISSIONS),
        ("temporary", SELECTOR_TEMPORARY),
        ("index", &index),
        ("annotation", &annotation),
        ("lower", &lower),
        ("multiple", &multiple),
    ] {
        let registry = selector_policy_registry(&workspace, source);
        let expected = if matches!(label, "permissions" | "temporary" | "index" | "multiple") {
            Eligible
        } else {
            WholeFallback(RelationalAssertion)
        };
        assert_eq!(
            classify_resident_selected_roots_eligibility(registry.policies().next().unwrap()),
            expected,
            "{label}"
        );
    }
}

// Pinned external declaration fixture is test-only and activated explicitly.
fn activate_selector_test_models(workspace: &WorkspaceAnalyzer) -> SemanticPackCatalog {
    activate_selector_test_model_sources(
        workspace,
        &[
            (
                "stdlib",
                include_str!(
                    "../tests/fixtures/option-iii-call-selectors/stdlib-declarations.json"
                ),
            ),
            (
                "os",
                include_str!("../tests/fixtures/option-iii-call-selectors/os-declarations.json"),
            ),
        ],
    )
}

fn activate_selector_test_model_sources(
    workspace: &WorkspaceAnalyzer,
    sources: &[(&str, &str)],
) -> SemanticPackCatalog {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogCoordinate, CatalogOptions, CompilerOptions, HostActivationContext,
        SemanticModelActivationEvidence, SemanticModelRuntimeLimits, SessionPackSource,
        SessionPackSourceKind, SourceFormat, compile_source,
    };
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    for (name, source) in sources {
        let pack = compile_source(
            SourceFormat::Json,
            source.as_bytes(),
            &CompilerOptions::default(),
        )
        .unwrap();
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: format!("test:option-iii-call-selectors:{name}"),
                },
            )
            .unwrap();
    }
    let runtime = acquire_active_semantic_models(
        workspace.analyzer(),
        &catalog,
        None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
            evidence: ["python", "pypi"]
                .map(|ecosystem| SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "python".to_owned(),
                    ecosystem: ecosystem.to_owned(),
                    package: None,
                    module: None,
                    toolchain: Some(CatalogCoordinate {
                        name: "cpython".to_owned(),
                        version: Some("3.13.5".parse().unwrap()),
                    }),
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                })
                .to_vec(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        },
        &CancellationToken::default(),
    );
    assert!(
        matches!(runtime, SemanticModelRuntimeOutcome::Ready { .. }),
        "{runtime:#?}"
    );
    catalog
}

#[test]
fn option_iii_call_selector_differential() {
    for source in [SELECTOR_PERMISSIONS, SELECTOR_TEMPORARY] {
        let root = tempfile::tempdir().unwrap();
        let duplicate = "import os\nimport tempfile\nos.chmod('x', 0o777)\ntempfile.mktemp()\n";
        fs::write(root.path().join("a.py"), duplicate).unwrap();
        fs::write(root.path().join("b.py"), duplicate).unwrap();
        fs::write(root.path().join("lib.rs"), "pub fn clean() {}\n").unwrap();
        let workspace = build_persisted_workspace(root.path());
        let _catalog = activate_selector_test_models(&workspace);
        let inputs = [embedded_input("selectors.rqlp", source)];
        let evaluate = |options| {
            evaluate_policy_inputs_with_analyzer(
                root.path(),
                &inputs,
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &options,
                None,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap()
        };
        let registry = selector_policy_registry(&workspace, source);
        let id = registry
            .policies()
            .next()
            .unwrap()
            .definition()
            .metadata
            .id
            .to_string();
        let whole = evaluate(eval_options().with_incremental(false));
        let whole = run_by_id(whole.report(), &id);
        assert_eq!(
            whole.findings().len(),
            2,
            "duplicate files must retain distinct file-scoped groups: {whole:#?}"
        );
        for path in ["a.py", "b.py", "lib.rs"] {
            let selected = evaluate(eval_options().with_resident_selected_roots([rel(path)]));
            let selected = run_by_id(selected.report(), &id);
            assert_eq!(
                selected.scope().unwrap().kind(),
                PolicyRunScopeKind::SelectedRoots,
                "{selected:#?}"
            );
            assert_selected_findings_match_whole_slice(selected, whole, &[path]);
            assert_eq!(
                selected.completion(),
                &PolicyRunCompletion::Complete,
                "{selected:#?}"
            );
            assert!(!selected.diagnostics().iter().any(
                |diagnostic| diagnostic.code() == &crate::PolicyDiagnosticCode::EmptySelection
            ));
            if path != "lib.rs" {
                assert_eq!(
                    serde_json::to_vec(selected.diagnostics()).unwrap(),
                    serde_json::to_vec(whole.diagnostics()).unwrap()
                );
                assert_eq!(
                    serde_json::to_vec(selected.completion()).unwrap(),
                    serde_json::to_vec(whole.completion()).unwrap()
                );
            }
        }
    }
}

#[test]
fn option_iii_possible_family_union_preserves_file_evidence() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("a.py"),
        "import os\nos.chmod('x', 0o777)\n",
    )
    .unwrap();
    fs::write(
        root.path().join("b.py"),
        "def ordinary():\n    pass\nordinary()\n",
    )
    .unwrap();
    let workspace = build_persisted_workspace(root.path());
    // A known but uncertified overload family must affect only a.py.
    let mut partial: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/option-iii-call-selectors/os-declarations.json"
    ))
    .unwrap();
    let members = partial["shards"][0]["payload"]["members"]
        .as_array_mut()
        .unwrap();
    for member in members.iter_mut() {
        member["callable_family_complete"] = false.into();
    }
    // A single Python declaration certifies its own shape. Two known overloads
    // with the same binding layout exercise an uncertified possible family.
    let mut overload = members[0].clone();
    overload["id"] = "member.python.os.chmod.string-path".into();
    overload["signature"]["parameters"][0]["type"]["name"] = "builtins.str".into();
    members.push(overload);
    let partial = serde_json::to_string(&partial).unwrap();
    let _catalog = activate_selector_test_model_sources(
        &workspace,
        &[
            ("partial-os", &partial),
            (
                "stdlib",
                include_str!(
                    "../tests/fixtures/option-iii-call-selectors/stdlib-declarations.json"
                ),
            ),
        ],
    );
    let source = r#"(policy :schema-version 1 :id "test.possible-union" :name "Possible union"
        :message "Selected call" :severity warning
        :analysis (analysis :type assertion
          (bind :name site :query (rql :schema-version 1
            (union
              (resolved-call :resolves-to "os.chmod" :proof exact
                (call-bindings (call-shape (language python (call :callee (name "chmod"))))))
              (call-bindings (call-shape (language python (call :callee (name "ordinary"))))))))
          (group :name by-call :by (site.site_id) (aggregate :name calls :op count))
          (assert :group by-call :value calls :cardinality (exactly 0))))"#;
    let inputs = [embedded_input("possible-union.rqlp", source)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = evaluate(eval_options().with_incremental(false));
    let whole = run_by_id(whole.report(), "test.possible-union");
    assert_eq!(whole.findings().len(), 2, "{whole:#?}");
    assert!(
        whole
            .diagnostics()
            .iter()
            .any(|d| d.message().contains("possible overload family")),
        "{whole:#?}"
    );
    for path in ["a.py", "b.py"] {
        let selected = evaluate(eval_options().with_resident_selected_roots([rel(path)]));
        let selected = run_by_id(selected.report(), "test.possible-union");
        assert_eq!(
            selected.scope().unwrap().kind(),
            PolicyRunScopeKind::SelectedRoots
        );
        assert_selected_findings_match_whole_slice(selected, whole, &[path]);
        if path == "a.py" {
            assert_eq!(
                serde_json::to_vec(selected.diagnostics()).unwrap(),
                serde_json::to_vec(whole.diagnostics()).unwrap()
            );
            assert_eq!(selected.completion(), whole.completion());
        } else {
            assert!(selected.diagnostics().is_empty(), "{selected:#?}");
            assert_eq!(
                selected.completion(),
                &PolicyRunCompletion::Complete,
                "{selected:#?}"
            );
        }
    }
}

#[test]
fn option_iii_unresolved_locator_uses_workspace_fallback() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("lib.rs"), "pub fn clean() {}\n").unwrap();
    let workspace = build_persisted_workspace(root.path());
    // With no analyzed Python file the loaded registry leaves these qualified
    // locators inert and unresolved (#8854); admission must see that same IR.
    let inputs = [embedded_input("unresolved.rqlp", SELECTOR_TEMPORARY)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = evaluate(eval_options().with_incremental(false));
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("lib.rs")]));
    let whole = run_by_id(
        whole.report(),
        "bifrost.security.python.insecure-temporary-file",
    );
    let selected = run_by_id(
        selected.report(),
        "bifrost.security.python.insecure-temporary-file",
    );
    assert_eq!(
        selected.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    assert_eq!(selected.scope().unwrap().fallback_origin(), None);
    assert_selected_run_matches_whole(selected, whole);
}

#[test]
#[hardwon(
    "#15246: AtMost positive bounds must retain global absence coverage when an unselected file has recovered syntax"
)]
fn option_iii_atmost_recovered_sibling_matches_whole() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("f.rs"),
        "fn target() {}\nfn f() { target(); }\n",
    )
    .unwrap();
    fs::write(root.path().join("g.rs"), "fn broken(\n").unwrap();
    let policy = relational_root_policy(
        "test.atmost-recovery",
        "(bind :name site :query (rql (call-shape (language rust (call)))))",
    )
    .replace("site.id", "site.site_id")
    .replace("(exactly 0)", "(at-most 1)");
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("atmost.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let whole = evaluate(eval_options().with_incremental(false));
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("f.rs")]));
    let whole = run_by_id(whole.report(), "test.atmost-recovery");
    let selected = run_by_id(selected.report(), "test.atmost-recovery");
    assert!(matches!(
        whole.completion(),
        PolicyRunCompletion::Inconclusive { .. }
    ));
    assert_selected_run_matches_whole(selected, whole);
    assert_eq!(
        selected.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    );
    assert_eq!(selected.scope().unwrap().fallback_origin(), None);
}

// Hard-won: #16935: projecting a typestate finding must not invent an unknown verdict.
#[test]
fn resident_selected_roots_typestate_projection_keeps_run_complete_and_subject_uncertain() {
    use crate::finding::{FurtherFindingsAbsent, SubjectVerdict};

    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("go.mod"),
        "module example.com/lifecycle\n\ngo 1.23\n",
    )
    .unwrap();
    fs::write(
        root.path().join("app.go"),
        "package lifecycle\ntype Res struct{}\nfunc OpenRes() *Res { return &Res{} }\nfunc Run() { r := OpenRes(); _ = r }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("clean.go"),
        "package lifecycle\nfunc Clean() {}\n",
    )
    .unwrap();
    let source = r#"(policy
  :schema-version 1 :id "test.typestate-fence" :name "Lifecycle"
  :message "Resource remains open" :severity error
  :analysis (analysis :type typestate :mode may
    :on-unknown (on-unknown :verdict fail-closed)
    :call-modeling (call-modeling :unmodeled optimistic)
    :subjects (subject-set :entries [
      (subject :id res :selector (rql :schema-version 1
        (language go (call :callee (name "OpenRes")))) :subject return-value)])
    :uncertainty (uncertainty :escape inconclusive)
    :automaton (automaton :states [open closed violated] :initial open
      :accepting-states [closed] :error-states [violated]
      :events [(event :id close :calls (calls :selector (rql :schema-version 1
        (language go (call :callee (name "CloseRes"))))
        :subject (argument :index 0) :phase after-normal-return))]
      :transitions [(transition :from open :on close :to closed)
        (transition :from closed :on close :to violated)]
      :terminal-expectations [(terminal-expectation :id normal-exit
        :on (normal-procedure-exit :scope analysis-root) :expected-states [closed])])))"#;
    let inputs = [embedded_input("lifecycle.rqlp", source)];
    let evaluate = |options: PolicyEvaluationOptions, per_policy: PolicyBudget| {
        let budget = PolicyBatchBudget::builder()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        let outcome = evaluate_policy_inputs_with_limits(
            root.path(),
            &inputs,
            &options.with_fail_on(PolicyFailOn::Warning),
            budget,
            PolicyRegistryLimits::default(),
            PolicyWorkspaceSource::Root,
            None,
            None,
            None,
            None,
            None,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert!(
            outcome
                .report()
                .runs()
                .iter()
                .any(|run| run.policy_id().as_str() == "test.typestate-fence"),
            "missing typestate run; report diagnostics: {:#?}",
            outcome.report().diagnostics()
        );
        outcome
    };
    let whole = evaluate(eval_options(), PolicyBudget::default());
    let whole_run = run_by_id(whole.report(), "test.typestate-fence");
    assert!(
        matches!(whole_run.completion(), PolicyRunCompletion::Complete),
        "{whole_run:#?}"
    );
    assert!(
        !whole_run.findings().is_empty(),
        "fixture must produce a real finding: {whole_run:#?}"
    );
    assert!(
        whole_run
            .findings()
            .iter()
            .all(|f| f.primary().path() == "app.go")
    );
    assert_eq!(whole.status(), PolicyReportStatus::Finding);
    assert_eq!(whole.exit_status(), POLICY_EXIT_FINDING);

    let selected = evaluate(
        eval_options().with_resident_selected_roots([rel("clean.go")]),
        PolicyBudget::default(),
    );
    let run = run_by_id(selected.report(), "test.typestate-fence");
    assert!(matches!(
        run.scope().unwrap().kind(),
        PolicyRunScopeKind::SelectedRoots
    ));
    assert!(run.findings().is_empty());
    assert!(
        matches!(run.completion(), PolicyRunCompletion::Complete),
        "{run:#?}"
    );
    assert_ne!(run.unknown_verdict(), Some(UnknownVerdict::FailClosed));
    assert_eq!(selected.status(), PolicyReportStatus::Clean);
    assert_eq!(selected.exit_status(), POLICY_EXIT_CLEAN);
    let subjects = run
        .subjects()
        .expect("typestate retains its subject verdicts");
    assert!(subjects.entries.iter().any(|subject| matches!(
        &subject.verdict,
        SubjectVerdict::Selected { findings, further_findings_absent: FurtherFindingsAbsent::Partial { .. }, .. }
            if findings.is_empty()
    )), "a subject whose finding was cut cannot prove further findings absent: {subjects:#?}");

    let retained = evaluate(
        eval_options().with_resident_selected_roots([rel("app.go")]),
        PolicyBudget::default(),
    );
    assert_eq!(retained.status(), PolicyReportStatus::Finding);
    assert_eq!(retained.exit_status(), POLICY_EXIT_FINDING);
    assert!(
        !run_by_id(retained.report(), "test.typestate-fence")
            .findings()
            .is_empty()
    );

    let limits = CodeQueryExecutionLimits {
        max_scanned_files: 0,
        ..Default::default()
    };
    let limited = PolicyBudget::builder()
        .with_query_limits(limits)
        .unwrap()
        .build()
        .unwrap();
    let failed = evaluate(
        eval_options().with_resident_selected_roots([rel("clean.go")]),
        limited,
    );
    let failed_run = run_by_id(failed.report(), "test.typestate-fence");
    assert!(
        matches!(
            failed_run.completion(),
            PolicyRunCompletion::Inconclusive { .. }
        ),
        "{failed_run:#?}"
    );
    assert_eq!(
        failed_run.unknown_verdict(),
        Some(UnknownVerdict::FailClosed)
    );
    assert_eq!(failed.status(), PolicyReportStatus::Finding);
    assert_eq!(failed.exit_status(), POLICY_EXIT_FINDING);
}

// Hard-won: #16935: workspace fallback reported complete coverage of a refused selected source.
#[test]
fn resident_whole_fallback_reports_selected_unindexed_roots() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("clean.rs"), "fn keep() {}\n").unwrap();
    fs::write(root.path().join("refused.rs"), b"fn skip() {\0}\n").unwrap();
    fs::write(root.path().join("README.md"), "ordinary asset\n").unwrap();
    let mixed = r#"(policy :schema-version 1 :id "test.gap-mixed" :name "Mixed" :message "Read" :severity warning
      :analysis (analysis :type assertion
        :subject (rql :schema-version 1 (language rust (identifier :name "x" :capture "site")))
        :asserts [(assert :id no-reads :at "site" :role value_reference :expect none)
                  (assert-rewrite-termination :id term :domain rust-import-alias)]))"#;
    let inputs = [
        embedded_input(
            "nested.rqlp",
            &rust_nested_except_fallback_policy("test.gap-nested"),
        ),
        embedded_input("mixed.rqlp", mixed),
    ];
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options: &PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(&eval_options());
    let selected = evaluate(&eval_options().with_resident_selected_roots([rel("refused.rs")]));
    for id in ["test.gap-nested", "test.gap-mixed"] {
        let run = run_by_id(selected.report(), id);
        assert!(
            run.diagnostics()
                .iter()
                .any(|d| d.message().contains("selected root `refused.rs`")),
            "{id}: selected={run:#?}; whole={:#?}",
            run_by_id(whole.report(), id)
        );
        assert!(
            matches!(run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)),
            "{run:#?}"
        );
    }
    for paths in [vec![], vec![rel("README.md")], vec![rel("clean.rs")]] {
        let control = evaluate(&eval_options().with_resident_selected_roots(paths));
        for id in ["test.gap-nested", "test.gap-mixed"] {
            let run = run_by_id(control.report(), id);
            assert!(
                !run.diagnostics()
                    .iter()
                    .any(|d| d.message().contains("selected root `")),
                "{run:#?}"
            );
        }
    }
}

// Hard-won: #16935: runtime rollback lost the selected source refusal.
#[test]
fn resident_bounded_rollback_reports_selected_unindexed_roots() {
    let mut entries = String::from(AMBIGUOUS_IMPORTS);
    for idx in 1..=16 {
        entries.push_str(&format!(
            "pub fn f{idx:02}(_s: &str) {{ f{idx:02}(_s); crate::b::rec(); }}\n"
        ));
    }
    entries.push_str("pub fn f17(_s: &str) { ambiguous(); crate::b::rec(); }\n");
    let root = bounded_reachability_fixture(&[("a", &entries), ("b", RECURSIVE_B)]);
    fs::write(root.path().join("src/refused.rs"), b"fn skip() {\0}\n").unwrap();
    let workspace = build_persisted_workspace(root.path());
    let outcome = evaluate_bounded_reachability_fixture(
        root.path(),
        &workspace,
        &bounded_reachability_policy(true),
        &eval_options().with_resident_selected_roots([rel("src/b.rs"), rel("src/refused.rs")]),
        PolicyBatchBudget::default(),
    );
    let run = run_by_id(outcome.report(), BOUNDED_REACHABILITY_ID);
    assert_bounded_reachability_fallback(
        run,
        "bounded-reachability-rust-source-admission-incomplete",
    );
    assert!(
        matches!(run.completion(), PolicyRunCompletion::Failed { .. }),
        "{run:#?}"
    );
    assert!(
        run.diagnostics().iter().any(|d| d.code().stable_label()
            == "code_query/path_derivation_incomplete"
            && d.message().contains("src/refused.rs")),
        "{run:#?}"
    );
}

// Hard-won: #16935: missing output-domain evidence concealed a refused source.
#[test]
fn resident_fallback_unknown_domain_and_file_fact_controls() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("clean.rs"), "fn keep() {}\n").unwrap();
    fs::write(root.path().join("refused.py"), b"x = 1\0\n").unwrap();
    fs::write(root.path().join("app.properties"), "key=value\n").unwrap();
    fs::write(root.path().join("README.md"), "asset\n").unwrap();
    let files = r#"(policy :schema-version 1 :id "test.gap-files" :name "Files" :message "Config" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (configuration-facts :format properties))))"#;
    let inputs = [
        embedded_input(
            "unknown.rqlp",
            &rust_require_both_policy("test.gap-unknown"),
        ),
        embedded_input(
            "known.rqlp",
            &rust_nested_except_fallback_policy("test.gap-known"),
        ),
        embedded_input("files.rqlp", files),
    ];
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |paths: Vec<WorkspaceRelativePath>| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &eval_options().with_resident_selected_roots(paths),
            None,
            &budget,
        )
        .unwrap()
    };
    let selected = evaluate(vec![rel("refused.py")]);
    let unknown = run_by_id(selected.report(), "test.gap-unknown");
    assert!(
        unknown.diagnostics().iter().any(|d| d
            .message()
            .contains("selected-file coverage could not be established for `refused.py`")),
        "{unknown:#?}"
    );
    for id in ["test.gap-known", "test.gap-files"] {
        let run = run_by_id(selected.report(), id);
        assert!(
            !run.diagnostics()
                .iter()
                .any(|d| d.message().contains("selected-file coverage")
                    || d.message().contains("selected root `refused.py`")),
            "{run:#?}"
        );
    }
    let docs = evaluate(vec![rel("README.md"), rel("app.properties")]);
    for run in docs.report().runs() {
        assert!(
            !run.diagnostics()
                .iter()
                .any(|d| d.message().contains("selected-file coverage")),
            "{run:#?}"
        );
    }
}

// Hard-won: #16935: an unsearched right operand fabricated a selected output gap.
#[test]
fn resident_fallback_intersect_rhs_only_template_is_not_an_output_gap() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("app.ts"), "function present() {}\n").unwrap();
    fs::write(
        root.path().join("Widget.vue"),
        "<script lang=\"ts\">function t() {}</script>\n",
    )
    .unwrap();
    let id = "test.gap-intersect";
    let policy = relational_root_policy(
        id,
        r#"(bind :name site :query (rql :schema-version 1 (intersect (enclosing-decl (where "app.ts" (language typescript (function :name "missing")))) (enclosing-decl (where "Widget.vue" (language typescript (function)))))))"#,
    );
    let workspace = build_persisted_workspace(root.path());
    let inputs = [embedded_input("intersect.rqlp", &policy)];
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("Widget.vue")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(outcome.report(), id);
    assert_eq!(run.completion(), &PolicyRunCompletion::Complete, "{run:#?}");
}

// Hard-won: #16935: a nonportable filename rendered as a different selected file.
#[test]
#[cfg(unix)]
fn resident_fallback_rejects_lossy_native_alias() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src\\check.js"), "function target() {}\n").unwrap();
    let workspace = build_persisted_workspace(root.path());
    fs::write(root.path().join("src/check.js"), "// clean\n").unwrap();
    let policy = rust_nested_except_fallback_policy("test.native-alias")
        .replace("language rust", "language javascript");
    let second_policy = policy.replace("test.native-alias", "test.second-native-alias");
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &[
            embedded_input("alias.rqlp", &policy),
            embedded_input("second-alias.rqlp", &second_policy),
        ],
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("src/check.js")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    for policy_id in ["test.native-alias", "test.second-native-alias"] {
        let run = run_by_id(outcome.report(), policy_id);
        assert!(run.findings().is_empty(), "misattributed finding: {run:#?}");
        assert!(
            matches!(run.completion(), PolicyRunCompletion::Inconclusive { .. }),
            "{run:#?}"
        );
        assert!(
            run.diagnostics()
                .iter()
                .any(|d| d.message().contains("lossy rendered identity")),
            "{run:#?}"
        );
    }
    fs::create_dir_all(root.path().join(".bifrost")).unwrap();
    fs::write(root.path().join(".bifrost/policy-scope.json"), r#"{
      "schema_version": 1, "scopes": [{"path":"src/check.js", "reason":"excluded", "exclude_roots":true}]
    }"#).unwrap();
    let excluded = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &[embedded_input("alias.rqlp", &policy)],
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("src/check.js")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let excluded = run_by_id(excluded.report(), "test.native-alias");
    assert!(excluded.findings().is_empty());
    assert!(
        !excluded
            .diagnostics()
            .iter()
            .any(|d| d.message().contains("lossy rendered identity")),
        "{excluded:#?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17352: a non-UTF-8 directory can hide paths behind a resident selected root"
)]
fn resident_fallback_non_utf8_directory_fences_rendered_descendant() {
    use brokk_bifrost_core::analyzer::project::MultiRootProject;
    use std::os::unix::ffi::OsStrExt;
    let root = tempfile::tempdir().unwrap();
    let base = root.path().canonicalize().unwrap();
    let src = base.join("src");
    let other = base.join("other");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&other).unwrap();
    let visible = src.join("\u{fffd}");
    fs::create_dir(&visible).unwrap();
    fs::write(visible.join("check.js"), "function target() {}\n").unwrap();
    let raw = src.join(std::ffi::OsStr::from_bytes(b"\xff"));
    fs::create_dir(&raw).unwrap();
    fs::write(raw.join("check.js"), "function target() {}\n").unwrap();
    let project = MultiRootProject::new(vec![src, other]).unwrap();
    let workspace =
        WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(project), AnalyzerConfig::default())
            .unwrap();
    let policy = rust_nested_except_fallback_policy("test.nonutf8-dir")
        .replace("language rust", "language javascript");
    let outcome = evaluate_policy_inputs_with_analyzer(
        &base,
        &[embedded_input("dir.rqlp", &policy)],
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("src/\u{fffd}/check.js")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(outcome.report(), "test.nonutf8-dir");
    assert!(
        matches!(run.completion(), PolicyRunCompletion::Inconclusive { .. }),
        "{run:#?}"
    );
    assert!(
        run.diagnostics()
            .iter()
            .any(|d| d.message().contains("lossy rendered identity")),
        "{run:#?}"
    );
}

// Hard-won: #16935: alias handling could withhold a uniquely attributable finding.
#[test]
fn resident_fallback_unique_native_path_keeps_finding() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/unique.js"), "function target() {}\n").unwrap();
    let workspace = build_persisted_workspace(root.path());
    let policy = rust_nested_except_fallback_policy("test.unique-native")
        .replace("language rust", "language javascript");
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &[embedded_input("unique.rqlp", &policy)],
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("src/unique.js")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(outcome.report(), "test.unique-native");
    assert_eq!(run.completion(), &PolicyRunCompletion::Complete, "{run:#?}");
    assert!(
        run.findings()
            .iter()
            .any(|finding| finding.primary().path() == "src/unique.js"),
        "{run:#?}"
    );
    assert!(
        !run.diagnostics()
            .iter()
            .any(|d| d.message().contains("lossy rendered identity")),
        "{run:#?}"
    );
}

// Hard-won: #16935: distinct native names shared a report path.
#[test]
#[cfg(unix)]
fn resident_native_identity_detects_lossy_aliases_and_keeps_exact_paths() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let root = Path::new("/workspace");
    let selected = rel("src/check.rs");
    assert!(selected_may_have_lossy_alias(&selected));
    assert!(!selected_may_have_lossy_alias(&rel("unique.rs")));
    assert!(selected_may_have_lossy_alias(&rel("x\u{fffd}.rs")));
    assert!(native_path_is_render_alias(
        &ProjectFile::new(root, "src\\check.rs"),
        &selected
    ));
    assert!(!native_path_is_render_alias(
        &ProjectFile::new(root, "src/check.rs"),
        &selected
    ));
    assert!(!native_path_is_render_alias(
        &ProjectFile::new(root, "src/other.rs"),
        &selected
    ));
    let invalid = OsString::from_vec(b"src/\xff.rs".to_vec());
    let selected_unicode = rel("src/\u{fffd}.rs");
    assert!(native_path_is_render_alias(
        &ProjectFile::new(root, Path::new(&invalid)),
        &selected_unicode
    ));
    assert!(WorkspaceRelativePath::try_from_path(Path::new(&invalid)).is_err());
}

// Hard-won: #16935: a known refusal hid an unrelated selected finding.
#[test]
#[cfg(unix)]
fn resident_fallback_unrelated_live_refusal_keeps_nested_finding() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/unique.js"), "function target() {}\n").unwrap();
    fs::write(root.path().join("victim.py"), "def target(): pass\n").unwrap();
    let workspace = build_persisted_workspace(root.path());
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("victim.py"), "def outside(): pass\n").unwrap();
    let victim = ProjectFile::new(root.path(), "victim.py");
    let swap = victim.abs_path().to_path_buf();
    let target = outside.path().join("victim.py");
    brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::before_next_captured_selection(
        move || {
            fs::remove_file(&swap).unwrap();
            symlink(&target, &swap).unwrap();
        },
    );
    let workspace = workspace.update(&BTreeSet::from([victim]));
    assert!(
        !workspace.analyzer().source_file_inventory().complete,
        "fixture must expose unrelated live refusal"
    );
    assert!(
        workspace
            .analyzer()
            .selected_path_evidence_denials()
            .iter()
            .any(|(_, file)| file.rel_path() == Path::new("victim.py"))
    );
    let policy = rust_nested_except_fallback_policy("test.unique-native")
        .replace("language rust", "language javascript");
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &[embedded_input("unique.rqlp", &policy)],
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("src/unique.js")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(outcome.report(), "test.unique-native");
    assert_eq!(run.completion(), &PolicyRunCompletion::Complete, "{run:#?}");
    assert!(
        run.findings()
            .iter()
            .any(|finding| finding.primary().path() == "src/unique.js"),
        "{run:#?}"
    );
}

// Hard-won: #16935: a dangling symlink hid a regular file’s finding.
#[test]
#[cfg(unix)]
fn resident_fallback_dangling_alias_does_not_hide_selected_finding() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/check.js"), "function target() {}\n").unwrap();
    symlink(
        root.path().join("absent.js"),
        root.path().join("src\\check.js"),
    )
    .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let policy = rust_nested_except_fallback_policy("test.dangling-native")
        .replace("language rust", "language javascript");
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &[embedded_input("dangling.rqlp", &policy)],
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("src/check.js")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(outcome.report(), "test.dangling-native");
    assert_eq!(run.completion(), &PolicyRunCompletion::Complete, "{run:#?}");
    assert!(
        run.findings()
            .iter()
            .any(|finding| finding.primary().path() == "src/check.js"),
        "{run:#?}"
    );
}

// Hard-won: #16935: an unrelated omitted directory hid a selected native finding.
#[test]
#[cfg(unix)]
fn resident_fallback_omitted_directory_uses_rendered_component_boundary() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src/nested")).unwrap();
    fs::write(root.path().join("src/main.js"), "function target() {}\n").unwrap();
    fs::write(
        root.path().join("src/nested/main.js"),
        "function target() {}\n",
    )
    .unwrap();
    symlink(outside.path(), root.path().join("docs-link")).unwrap();
    symlink(outside.path(), root.path().join("src\\nested")).unwrap();
    let workspace = build_persisted_workspace(root.path());
    let listing = workspace
        .analyzer()
        .generation_membership()
        .listing()
        .unwrap();
    let omissions = listing.omissions();
    assert!(omissions.iter().any(|o| o.path == Path::new("docs-link")));
    assert!(omissions.iter().any(|o| o.path == Path::new("src\\nested")));
    let unrelated = ProjectFile::new(root.path(), "docs-link");
    let relevant = ProjectFile::new(root.path(), "src\\nested");
    assert!(!omission_hides_render_alias(
        &unrelated,
        &rel("src/main.js")
    ));
    assert!(omission_hides_render_alias(
        &relevant,
        &rel("src/nested/main.js")
    ));
    assert!(!omission_hides_render_alias(
        &relevant,
        &rel("src/nestedness/main.js")
    ));
    let portable = ProjectFile::new(root.path(), "src");
    assert!(!omission_hides_render_alias(&portable, &rel("src/main.js")));
    assert!(omission_hides_render_alias(
        &portable,
        &rel("src/nested/main.js")
    ));
    let policy = rust_nested_except_fallback_policy("test.omission-boundary")
        .replace("language rust", "language javascript");
    let inputs = [embedded_input("omission.rqlp", &policy)];
    let evaluate = |path| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &eval_options().with_resident_selected_roots([rel(path)]),
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let unrelated = evaluate("src/main.js");
    let unrelated = run_by_id(unrelated.report(), "test.omission-boundary");
    assert!(
        unrelated
            .findings()
            .iter()
            .any(|f| f.primary().path() == "src/main.js"),
        "{unrelated:#?}"
    );
    assert!(
        !unrelated
            .diagnostics()
            .iter()
            .any(|d| d.message().contains("lossy rendered identity")),
        "{unrelated:#?}"
    );
    let relevant = evaluate("src/nested/main.js");
    let relevant = run_by_id(relevant.report(), "test.omission-boundary");
    assert!(relevant.findings().is_empty(), "{relevant:#?}");
    assert!(
        relevant
            .diagnostics()
            .iter()
            .any(|d| d.message().contains("lossy rendered identity")),
        "{relevant:#?}"
    );
}

#[path = "coordinator_resident_selected_roots/certified_disjoint.rs"]
mod certified_disjoint;

#[test]
#[hardwon("#13920: kind function silently excluded Rust methods with no advisory")]
fn kind_excluded_advisory_does_not_change_whole_or_sliced_policy() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("lib.rs"),
        "struct Owner; impl Owner { fn target(&self) {} }\n",
    )
    .unwrap();
    let id = "test.kind-excluded";
    let policy = rust_match_target_policy(id);
    let inputs = [embedded_input("kind-excluded.rqlp", &policy)];
    let workspace = build_persisted_workspace(root.path());
    let query = brokk_bifrost_rql::structural::CodeQuery::from_source(
        r#"(language rust (function :name "target"))"#,
    )
    .unwrap();
    let direct = brokk_bifrost_rql::structural::search::execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        direct
            .result
            .diagnostics
            .iter()
            .any(|d| d.code() == brokk_bifrost_rql_api::CodeQueryDiagnosticCode::KindExcludedName),
        "{direct:#?}"
    );
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let sliced = evaluate(eval_options().with_incremental(true));
    let whole = evaluate(eval_options().with_incremental(false));
    let review = sliced
        .incremental()
        .expect("sliced run has incremental review");
    assert!(
        review
            .policies()
            .iter()
            .any(|entry| entry.policy_id.as_str() == id
                && entry.widen_reason.is_none()
                && entry.units_total > 0),
        "{review:#?}"
    );
    let sliced_run = run_by_id(sliced.report(), id);
    let whole_run = run_by_id(whole.report(), id);
    assert_eq!(sliced_run.completion(), whole_run.completion());
    assert_eq!(
        serde_json::to_value(sliced_run.findings()).unwrap(),
        serde_json::to_value(whole_run.findings()).unwrap()
    );
    for run in [sliced_run, whole_run] {
        let serialized = serde_json::to_string(run).unwrap();
        assert!(!serialized.contains("kind_excluded_name"), "{serialized}");
    }
}

fn rust_where_match_policy(id: &str, where_entries: &str) -> String {
    format!(
        r#"(policy
  :schema-version 1
  :id "{id}"
  :name "Where-scoped target"
  :message "Found target"
  :severity warning
  :analysis
    (analysis
      :type match
      :where {where_entries}
      :selector
        (rql :schema-version 1
          (language rust (function :name "target")))))"#
    )
}

fn write_where_fixture(root: &Path) {
    fs::create_dir_all(root.join("src/inner")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub mod inner;\n").unwrap();
    fs::write(root.join("src/inner/mod.rs"), "pub fn target() {}\n").unwrap();
}

#[test]
#[hardwon(
    "#13919: a where entry naming a directory matched no file and returned a silent empty answer"
)]
fn literal_directory_where_selects_the_subtree() {
    let root = tempfile::tempdir().unwrap();
    write_where_fixture(root.path());
    let workspace = build_persisted_workspace(root.path());
    for entry in ["src", "src/", "src/inner"] {
        let query = brokk_bifrost_rql::structural::CodeQuery::from_source(&format!(
            r#"(where "{entry}" (language rust (function :name "target")))"#
        ))
        .unwrap();
        let detailed = brokk_bifrost_rql::structural::search::execute_code_query_detailed(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(
            detailed.result.results.len(),
            1,
            "where `{entry}` must select the directory subtree: {detailed:#?}"
        );
        assert!(
            detailed
                .result
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.code()
                    != brokk_bifrost_rql_api::CodeQueryDiagnosticCode::WherePatternMatchedNoFiles),
            "a live literal entry must not advise: {detailed:#?}"
        );
    }

    let id = "test.where-literal-directory";
    let policy = rust_where_match_policy(id, r#"["src"]"#);
    let inputs = [embedded_input("where-literal-directory.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let sliced = evaluate(eval_options().with_incremental(true));
    let whole = evaluate(eval_options().with_incremental(false));
    let review = sliced
        .incremental()
        .expect("sliced run has incremental review");
    assert!(
        review
            .policies()
            .iter()
            .any(|entry| entry.policy_id.as_str() == id
                && entry.widen_reason.is_none()
                && entry.units_total > 0),
        "the policy must run in slices: review={review:#?} sliced={:#?} whole={:#?}",
        sliced.report(),
        whole.report()
    );
    for report in [sliced.report(), whole.report()] {
        let run = run_by_id(report, id);
        let findings = run.findings();
        assert_eq!(findings.len(), 1, "{run:#?}");
        assert_eq!(findings[0].primary().path(), "src/inner/mod.rs");
    }
}

#[test]
#[hardwon("#13919: a dead where entry silently dropped files inside an OR group")]
fn where_pattern_advisory_does_not_change_whole_or_sliced_policy() {
    let root = tempfile::tempdir().unwrap();
    write_where_fixture(root.path());
    let workspace = build_persisted_workspace(root.path());
    let query = brokk_bifrost_rql::structural::CodeQuery::from_source(
        r#"(where "missing/**" "src" (language rust (function :name "target")))"#,
    )
    .unwrap();
    let direct = brokk_bifrost_rql::structural::search::execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(direct.result.results.len(), 1, "{direct:#?}");
    let advisories: Vec<_> = direct
        .result
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            diagnostic.code()
                == brokk_bifrost_rql_api::CodeQueryDiagnosticCode::WherePatternMatchedNoFiles
        })
        .collect();
    assert_eq!(advisories.len(), 1, "{direct:#?}");
    assert!(
        advisories[0].message().contains("missing/**"),
        "{direct:#?}"
    );

    let id = "test.where-pattern-advisory";
    let policy = rust_where_match_policy(id, r#"["missing/**" "src"]"#);
    let inputs = [embedded_input("where-pattern-advisory.rqlp", &policy)];
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let sliced = evaluate(eval_options().with_incremental(true));
    let whole = evaluate(eval_options().with_incremental(false));
    let review = sliced
        .incremental()
        .expect("sliced run has incremental review");
    assert!(
        review
            .policies()
            .iter()
            .any(|entry| entry.policy_id.as_str() == id
                && entry.widen_reason.is_none()
                && entry.units_total > 0),
        "review={review:#?} sliced={:#?} whole={:#?}",
        sliced.report(),
        whole.report()
    );
    let sliced_run = run_by_id(sliced.report(), id);
    let whole_run = run_by_id(whole.report(), id);
    assert_eq!(sliced_run.completion(), whole_run.completion());
    assert_eq!(
        serde_json::to_value(sliced_run.findings()).unwrap(),
        serde_json::to_value(whole_run.findings()).unwrap()
    );
    assert_eq!(sliced_run.findings().len(), 1, "{sliced_run:#?}");
    for run in [sliced_run, whole_run] {
        let serialized = serde_json::to_string(run).unwrap();
        assert!(
            !serialized.contains("where_pattern_matched_no_files"),
            "{serialized}"
        );
    }
}

#[test]
#[hardwon("#17330: conditional sanitizer selector gaps were discarded")]
fn issue_17330_gap_warm_fresh_parity() {
    // The debug build's bounded evaluation chain needs about 2.08 MB on x86_64
    // and 2.10 MB on aarch64, more than libtest's 2 MiB thread (#23622).
    crate::run_with_product_evaluation_stack(issue_17330_gap_warm_fresh_parity_body);
}

fn issue_17330_gap_warm_fresh_parity_body() {
    use crate::taint_policy::{
        OutputAnchorOrder, OutputOrderProbe, with_composition_taint_engine_for_test,
    };
    use crate::units::OutputRefusalCause;
    for (source, policy) in [
        (
            crate::taint_kill_selector_test_fixtures::KILL_GAP_APP,
            crate::taint_kill_selector_test_fixtures::KILL_GAP_POLICY,
        ),
        (
            crate::taint_kill_selector_test_fixtures::CONDITIONAL_GAP_APP,
            crate::taint_kill_selector_test_fixtures::CONDITIONAL_GAP_POLICY,
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("app.py"), source).unwrap();
        init_and_commit_git_repo(root.path());
        let inputs = [embedded_input("kill-gap.rqlp", policy)];
        let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let run = |incremental, probe| {
            with_composition_taint_engine_for_test(|| {
                evaluate_policy_inputs(
                    root.path(),
                    &inputs,
                    &eval_options()
                        .with_incremental(incremental)
                        .with_output_order_probe(probe),
                    &CancellationToken::default(),
                    &retention,
                )
                .unwrap()
            })
        };
        let first_probe = OutputOrderProbe::new(OutputAnchorOrder::Default);
        let first = run(true, first_probe.clone());
        assert!(
            !first_probe.computed().is_empty(),
            "cold Output must execute"
        );
        let warm_probe = OutputOrderProbe::new(OutputAnchorOrder::Default);
        let warm = run(true, warm_probe.clone());
        let fresh = run(false, OutputOrderProbe::new(OutputAnchorOrder::Default));
        assert!(
            !warm_probe.computed().is_empty(),
            "unusable receipt must recompute Output"
        );
        let review = warm
            .incremental()
            .expect("incremental review")
            .policy(&PolicyId::new("test.kill-gaps").unwrap())
            .unwrap();
        assert!(
            review
                .output_refusals
                .contains_key(&OutputRefusalCause::UnusableReceipt)
                || review
                    .output_refusals
                    .contains_key(&OutputRefusalCause::ExecutionDependentReceipt),
            "{review:#?}"
        );
        let [warm_run] = warm.report().runs() else {
            panic!("one warm run")
        };
        let [fresh_run] = fresh.report().runs() else {
            panic!("one fresh run")
        };
        assert_eq!(warm_run.completion(), fresh_run.completion());
        assert_eq!(warm_run.findings(), fresh_run.findings());
        assert_eq!(first.report().runs()[0].findings(), warm_run.findings());
        let [finding] = warm_run.findings() else {
            panic!("one retained flow: {warm_run:#?}")
        };
        let certainty = serde_json::to_string(finding.certainty()).unwrap();
        assert!(
            certainty.contains("taint-kill-selector-incomplete"),
            "{certainty}"
        );
    }
}

#[test]
fn issue_17330_proven_false_reuses_output() {
    use crate::taint_policy::{
        OutputAnchorOrder, OutputOrderProbe, with_composition_taint_engine_for_test,
    };
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname=\"d5-reuse\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        crate::taint_kill_selector_test_fixtures::CONDITIONAL_PROVEN_FALSE_LIB,
    )
    .unwrap();
    let policy = crate::taint_kill_selector_test_fixtures::CONDITIONAL_PROVEN_FALSE_POLICY;
    init_and_commit_git_repo(root.path());
    let inputs = [embedded_input("decline.rqlp", policy)];
    let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let run = |incremental, probe| {
        with_composition_taint_engine_for_test(|| {
            evaluate_policy_inputs(
                root.path(),
                &inputs,
                &eval_options()
                    .with_incremental(incremental)
                    .with_output_order_probe(probe),
                &CancellationToken::default(),
                &retention,
            )
            .unwrap()
        })
    };
    let first_probe = OutputOrderProbe::new(OutputAnchorOrder::Default);
    let first = run(true, first_probe.clone());
    let warm_probe = OutputOrderProbe::new(OutputAnchorOrder::Default);
    let warm = run(true, warm_probe.clone());
    let fresh = run(false, OutputOrderProbe::new(OutputAnchorOrder::Default));
    let review = warm
        .incremental()
        .unwrap()
        .policy(&PolicyId::new("test.kill-gaps").unwrap())
        .unwrap();
    assert!(
        !first_probe.computed().is_empty()
            && warm_probe.computed().is_empty()
            && review.units_reused > 0,
        "{review:#?}"
    );
    assert_eq!(
        warm.report().runs()[0].findings(),
        fresh.report().runs()[0].findings()
    );
    assert_eq!(
        first.report().runs()[0].findings(),
        warm.report().runs()[0].findings()
    );
    assert!(
        warm.report().runs()[0]
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic
                .message()
                .contains("required operand does not equal the authored literal")),
        "the false requirement must be evaluated"
    );
    let [finding] = warm.report().runs()[0].findings() else {
        panic!("one finding")
    };
    assert_eq!(
        finding.certainty(),
        &crate::finding::FindingCertainty::Definite
    );
}

#[test]
#[hardwon("#17330: unproven conditional sanitizer declines on a witness were reported definite")]
fn issue_17330_unproven_guard_icfg() {
    use crate::taint_policy::with_icfg_taint_engine_for_test;
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("app.py"),
        crate::taint_kill_selector_test_fixtures::CONDITIONAL_UNPROVEN_APP,
    )
    .unwrap();
    let policy = crate::taint_kill_selector_test_fixtures::CONDITIONAL_UNPROVEN_POLICY;
    init_and_commit_git_repo(root.path());
    let inputs = [embedded_input("guard.rqlp", policy)];
    let retention = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |incremental| {
        with_icfg_taint_engine_for_test(|| {
            evaluate_policy_inputs(
                root.path(),
                &inputs,
                &eval_options().with_incremental(incremental),
                &CancellationToken::default(),
                &retention,
            )
            .unwrap()
        })
    };
    let cold = evaluate(true);
    let warm = evaluate(true);
    let fresh = evaluate(false);
    let [run] = warm.report().runs() else {
        panic!("one run")
    };
    assert_eq!(cold.report().runs()[0].findings(), run.findings());
    assert_eq!(fresh.report().runs()[0].findings(), run.findings());
    assert_eq!(fresh.report().runs()[0].completion(), run.completion());
    let [finding] = run.findings() else {
        panic!("one flow: {run:#?}")
    };
    assert!(
        finding.related().iter().any(|location| location
            .label()
            .is_some_and(|label| label.contains("sanitizer guard declined"))),
        "the decline must cross the retained witness: {finding:#?}"
    );
    assert!(
        serde_json::to_string(finding.certainty())
            .unwrap()
            .contains("taint-sanitizer-proof-unproven"),
        "{finding:#?}"
    );
}

#[test]
#[hardwon("#16759: relational effects scanned unrelated language files for selected roots")]
fn issue_16759_effects_family_disjoint() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"xlang\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    for (path, content) in [
        ("src/lib.rs", "pub fn seed() {}\n"),
        ("a.py", "def alpha():\n    pass\n"),
        ("b.py", "def beta():\n    pass\n"),
        ("a.js", "function alpha() {}\n"),
        ("A.java", "class A {}\n"),
        ("A.cs", "class A {}\n"),
    ] {
        fs::write(root.path().join(path), content).unwrap();
    }
    init_and_commit_git_repo(root.path());
    let workspace = build_persisted_workspace(root.path());
    let inputs = [
        embedded_input(
            "python.rqlp",
            include_str!("../tests/fixtures/selected-root-relational/network-python.rqlp"),
        ),
        embedded_input(
            "javascript.rqlp",
            include_str!("../tests/fixtures/selected-root-relational/network-javascript.rqlp"),
        ),
        embedded_input(
            "java.rqlp",
            include_str!("../tests/fixtures/selected-root-relational/network-java.rqlp"),
        ),
        embedded_input(
            "csharp.rqlp",
            include_str!("../tests/fixtures/selected-root-relational/network-csharp.rqlp"),
        ),
        embedded_input(
            "rust.rqlp",
            include_str!("../tests/fixtures/selected-root-relational/network-rust.rqlp"),
        ),
    ];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = eval_options().with_resident_selected_roots([rel("src/lib.rs")]);
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let result = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &options,
        None,
        &budget,
    )
    .unwrap();
    for language in ["python", "javascript", "java", "csharp"] {
        let id = format!("bifrost.effects.{language}.selected-boundary-no-network-io");
        let run = run_by_id(result.report(), &id);
        assert_eq!(run.work().scanned_files(), 0, "{id}: {run:#?}");
        assert_eq!(run.completion(), &PolicyRunCompletion::Complete, "{id}");
        assert!(run.findings().is_empty(), "{id}");
    }
    let rust = run_by_id(
        result.report(),
        "bifrost.effects.rust.selected-boundary-no-network-io",
    );
    assert!(rust.work().scanned_files() > 0, "{rust:#?}");
}

#[test]
#[hardwon(
    "#16759: statement reachability must evaluate selected roots without scanning the workspace"
)]
fn resident_selected_roots_statement_reachability_matches_whole() {
    use crate::evaluator::ResidentSelectedRootsEligibility::Eligible;

    let root = tempfile::tempdir().unwrap();
    let source = "fn target() -> i32 { return 1; 2 }\n";
    for name in ["a.rs", "b.rs", "c.rs", "d.rs", "e.rs", "f.rs"] {
        fs::write(root.path().join(name), source).unwrap();
    }
    let policy =
        include_str!("../tests/fixtures/selected-root-relational/unreachable-statement.rqlp");
    let registry = crate::test_support::registry_with_policy(
        "unreachable.rqlp",
        policy,
        "statement reachability",
    );
    assert_eq!(
        classify_resident_selected_roots_eligibility(registry.policies().next().unwrap()),
        Eligible
    );
    let inputs = [embedded_input("unreachable.rqlp", policy)];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options: PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &build_persisted_workspace(root.path()),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("a.rs")]));
    let whole_run = run_by_id(whole.report(), "bifrost.correctness.unreachable-statement");
    let selected_run = run_by_id(
        selected.report(),
        "bifrost.correctness.unreachable-statement",
    );
    assert!(
        !selected_run
            .scope()
            .unwrap()
            .is_resident_workspace_fallback()
    );
    assert_selected_findings_match_whole_slice(selected_run, whole_run, &["a.rs"]);
    assert!(!selected_run.findings().is_empty(), "{selected_run:#?}");
    assert!(
        selected_run.work().scanned_files() > 0 && selected_run.work().scanned_files() <= 2,
        "{selected_run:#?}"
    );
}

#[test]
#[hardwon(
    "#16759: selected statement reachability must retain seed control gaps and workspace dependencies"
)]
fn resident_selected_roots_statement_reachability_open_and_cross_file() {
    let policy =
        include_str!("../tests/fixtures/selected-root-relational/unreachable-statement.rqlp");
    for (seed, source, dependency, expect_open) in [
        (
            "seed.c",
            "void f(void) {\n#define STOP() return\n STOP(); removed();\n}",
            "void other(void) {}",
            true,
        ),
        (
            "seed.c",
            "extern void stop(void); void removed(void) {} void f(void) { stop(); removed(); }",
            "_Noreturn void stop(void) { for (;;) {} }",
            false,
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(seed), source).unwrap();
        fs::write(root.path().join("dependency.c"), dependency).unwrap();
        let inputs = [embedded_input("unreachable.rqlp", policy)];
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let evaluate = |options: PolicyEvaluationOptions| {
            evaluate_policy_inputs_with_analyzer(
                root.path(),
                &inputs,
                &build_persisted_workspace(root.path()),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &options,
                None,
                &budget,
            )
            .unwrap()
        };
        let whole = evaluate(eval_options());
        let selected = evaluate(eval_options().with_resident_selected_roots([rel(seed)]));
        let whole = run_by_id(whole.report(), "bifrost.correctness.unreachable-statement");
        let selected = run_by_id(
            selected.report(),
            "bifrost.correctness.unreachable-statement",
        );
        assert_eq!(
            selected.work().scanned_files(),
            whole.work().scanned_files()
        );
        assert_selected_findings_match_whole_slice(selected, whole, &[seed]);
        assert!(selected.work().scanned_files() > 0, "{selected:#?}");
        if expect_open {
            assert!(
                matches!(
                    selected.completion(),
                    PolicyRunCompletion::ProvenSubset { .. }
                        | PolicyRunCompletion::Inconclusive { .. }
                ),
                "{selected:#?}"
            );
            assert!(!selected.diagnostics().is_empty(), "{selected:#?}");
        } else {
            // The content-retained assessment does not consume the workspace
            // infeasible-edge hook, even though the callee never returns.
            assert!(whole.findings().is_empty(), "{whole:#?}");
            assert_eq!(selected.completion(), whole.completion());
        }
    }
}

#[test]
#[hardwon("#16759: selected statement reachability must preserve all supported language roots")]
fn resident_selected_roots_statement_reachability_languages() {
    let cases = [
        (
            "Sample.java",
            "class Sample { void f() { return; removed(); } }",
        ),
        ("a.js", "function f() { return 1; g(); }"),
        ("a.ts", "function f() { return 1; g(); }"),
        ("a.py", "def f():\n    return 1\n    g()\n"),
        (
            "Sample.cs",
            "class Sample { int F() { return 1; G(); } void G() {} }",
        ),
        (
            "Sample.kt",
            "fun g() {}\nfun f(): Int {\n return 1\n g()\n}\n",
        ),
        (
            "main.go",
            "package main\nfunc g() {}\nfunc f() int {\n return 1\n g()\n}\n",
        ),
        ("lib.rs", "fn g() {}\nfn f() -> i32 { return 1; g(); }\n"),
        (
            "sample.php",
            "<?php\nfunction g() {}\nfunction f() { return 1; g(); }\n",
        ),
        (
            "Sample.scala",
            "object Sample { def f(): Int = { return 1; 2 } }",
        ),
        ("sample.rb", "def f\n  return 1\n  removed\nend\n"),
        ("sample.c", "void f(void) { return; removed(); }"),
        (
            "sample.cpp",
            "void removed() {} void f() { throw 1; removed(); }",
        ),
    ];
    let policy =
        include_str!("../tests/fixtures/selected-root-relational/unreachable-statement.rqlp");
    for (path, source) in cases {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(path), source).unwrap();
        fs::create_dir(root.path().join("other")).unwrap();
        fs::write(root.path().join("other").join(path), source).unwrap();
        let inputs = [embedded_input("unreachable.rqlp", policy)];
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let evaluate = |options: PolicyEvaluationOptions| {
            evaluate_policy_inputs_with_analyzer(
                root.path(),
                &inputs,
                &build_persisted_workspace(root.path()),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &options,
                None,
                &budget,
            )
            .unwrap()
        };
        let whole = evaluate(eval_options());
        let selected = evaluate(eval_options().with_resident_selected_roots([rel(path)]));
        let whole = run_by_id(whole.report(), "bifrost.correctness.unreachable-statement");
        let selected = run_by_id(
            selected.report(),
            "bifrost.correctness.unreachable-statement",
        );
        if path == "lib.rs" {
            assert_eq!(selected.work().scanned_files(), 1, "{selected:#?}");
            assert!(whole.work().scanned_files() > 1, "{whole:#?}");
        } else {
            assert!(whole.work().scanned_files() > 1, "{path}: {whole:#?}");
            assert_eq!(
                selected.work().scanned_files(),
                whole.work().scanned_files(),
                "{path}"
            );
        }
        assert_selected_findings_match_whole_slice(selected, whole, &[path]);
        assert!(!selected.findings().is_empty(), "{path}: {selected:#?}");
    }
}

#[test]
#[hardwon("#16759: selected statement reachability must preserve incomplete seed diagnostics")]
fn resident_selected_roots_statement_reachability_incomplete_language_fixtures() {
    // Cases from the whole-workspace unreachable-statement acceptance suite.
    let cases = [
        (
            "Sample.java",
            "class Sample { void f(boolean flag) { synchronized(this) { if(flag) return; } return; missed(); } }",
        ),
        (
            "a.js",
            "function* f() { try { yield 1; } finally { cleanup(); } return; h(); }",
        ),
        (
            "a.py",
            "def f(n):\n    match n:\n        case 1:\n            return 1\n        case _:\n            return 2\n    g()\n",
        ),
        (
            "Sample.cs",
            "class Sample { void F() { try { G(); } catch (System.Exception) { return; } H(); } void G() {} void H() {} }",
        ),
        (
            "main.go",
            "package main\nfunc g() {}\nfunc f() {\n goto done\n g()\ndone:\n return\n}\n",
        ),
        (
            "Sample.scala",
            "object Sample { def f(): Int = { val g = () => { return 1; 2 }; g(); 0 } }",
        ),
        (
            "sample.rb",
            "def f\n  catch(:done) do\n    throw :done\n  end\n  removed\nend\n",
        ),
        (
            "sample.c",
            "void f(void) {\n#define STOP() return\n STOP(); removed();\n}",
        ),
        (
            "sample.cpp",
            "void f(int (&values)[2]) { for (int value : values) { return; } removed(); }",
        ),
    ];
    let policy =
        include_str!("../tests/fixtures/selected-root-relational/unreachable-statement.rqlp");
    for (path, source) in cases {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(path), source).unwrap();
        let inputs = [embedded_input("unreachable.rqlp", policy)];
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let evaluate = |options: PolicyEvaluationOptions| {
            evaluate_policy_inputs_with_analyzer(
                root.path(),
                &inputs,
                &build_persisted_workspace(root.path()),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &options,
                None,
                &budget,
            )
            .unwrap()
        };
        let whole = evaluate(eval_options());
        let selected = evaluate(eval_options().with_resident_selected_roots([rel(path)]));
        let whole = run_by_id(whole.report(), "bifrost.correctness.unreachable-statement");
        let selected = run_by_id(
            selected.report(),
            "bifrost.correctness.unreachable-statement",
        );
        assert_eq!(
            selected.work().scanned_files(),
            whole.work().scanned_files(),
            "{path}"
        );
        assert_selected_findings_match_whole_slice(selected, whole, &[path]);
        assert_eq!(selected.completion(), whole.completion(), "{path}");
        assert!(!selected.diagnostics().is_empty(), "{path}: {selected:#?}");
        let codes = |run: &PolicyRun| {
            let mut codes = run
                .diagnostics()
                .iter()
                .map(|d| format!("{:?}", d.code()))
                .collect::<Vec<_>>();
            codes.sort();
            codes
        };
        assert_eq!(codes(selected), codes(whole), "{path}");
    }
}

#[test]
#[hardwon(
    "#16759: Rust selected statement reachability must preserve macro, recovery and dependency gaps"
)]
fn resident_selected_roots_statement_reachability_rust_risky_fixtures() {
    let recovery = "fn broken() { let value = ; }\nfn good() { return; sink(); }\n";
    let cases = [
        (
            "macro",
            "fn f() { unknown_macro!(); let x = 1; }",
            "pub fn helper() {}",
            true,
        ),
        ("recovery", recovery, "pub fn helper() {}", true),
        (
            "dependency",
            "mod helper; fn after() {} fn f() { helper::stop(); after(); }",
            "pub fn stop() -> ! { loop {} }",
            false,
        ),
    ];
    let policy =
        include_str!("../tests/fixtures/selected-root-relational/unreachable-statement.rqlp");
    for (label, source, dependency, expect_open) in cases {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::write(root.path().join("src/lib.rs"), source).unwrap();
        fs::write(root.path().join("src/helper.rs"), dependency).unwrap();
        for name in ["extra1.rs", "extra2.rs", "extra3.rs"] {
            fs::write(root.path().join("src").join(name), "fn extra() {}\n").unwrap();
        }
        let inputs = [embedded_input("unreachable.rqlp", policy)];
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let evaluate = |options: PolicyEvaluationOptions| {
            evaluate_policy_inputs_with_analyzer(
                root.path(),
                &inputs,
                &build_persisted_workspace(root.path()),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &options,
                None,
                &budget,
            )
            .unwrap()
        };
        let whole = evaluate(eval_options());
        let selected = evaluate(eval_options().with_resident_selected_roots([rel("src/lib.rs")]));
        let whole = run_by_id(whole.report(), "bifrost.correctness.unreachable-statement");
        let selected = run_by_id(
            selected.report(),
            "bifrost.correctness.unreachable-statement",
        );
        assert!(
            !selected.scope().unwrap().is_resident_workspace_fallback(),
            "{label}: {selected:#?}"
        );
        assert_eq!(selected.work().scanned_files(), 1, "{label}: {selected:#?}");
        assert!(whole.work().scanned_files() > 1, "{label}: {whole:#?}");
        assert_selected_findings_match_whole_slice(selected, whole, &["src/lib.rs"]);
        assert_eq!(
            selected.completion(),
            whole.completion(),
            "{label}: whole={whole:#?}; selected={selected:#?}"
        );
        if expect_open {
            assert!(!selected.diagnostics().is_empty(), "{label}: {selected:#?}");
        } else {
            assert!(whole.findings().is_empty(), "{whole:#?}");
        }
    }
}

#[test]
#[hardwon(
    "#16759: unaudited statement reachability language families must keep workspace fallback"
)]
fn resident_selected_roots_statement_reachability_unaudited_family_falls_back() {
    let root = tempfile::tempdir().unwrap();
    for path in ["a.py", "b.py", "c.py"] {
        fs::write(root.path().join(path), "def f():\n    return 1\n    g()\n").unwrap();
    }
    fs::write(root.path().join("lib.rs"), "fn f() { return; g(); }\n").unwrap();
    let policy =
        include_str!("../tests/fixtures/selected-root-relational/unreachable-statement.rqlp");
    let inputs = [embedded_input("unreachable.rqlp", policy)];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options: PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &build_persisted_workspace(root.path()),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let whole = run_by_id(whole.report(), "bifrost.correctness.unreachable-statement");
    for roots in [vec!["a.py"], vec!["a.py", "lib.rs"]] {
        let selected = evaluate(
            eval_options().with_resident_selected_roots(roots.iter().map(|path| rel(path))),
        );
        let selected = run_by_id(
            selected.report(),
            "bifrost.correctness.unreachable-statement",
        );
        assert!(
            selected.work().scanned_files() > roots.len() as u64,
            "{selected:#?}"
        );
        assert_eq!(
            selected.work().scanned_files(),
            whole.work().scanned_files()
        );
        assert_selected_findings_match_whole_slice(selected, whole, &roots);
    }
}

#[test]
#[hardwon("#16759: a selected Rust statement scan budget stop must remain incomplete")]
fn resident_selected_roots_statement_reachability_budget_stop() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("lib.rs"),
        "fn f() -> i32 { return 1; 2 }\n",
    )
    .unwrap();
    for name in ["other1.rs", "other2.rs", "other3.rs"] {
        fs::write(root.path().join(name), "fn other() {}\n").unwrap();
    }
    let policy =
        include_str!("../tests/fixtures/selected-root-relational/unreachable-statement.rqlp");
    let inputs = [embedded_input("unreachable.rqlp", policy)];
    let evaluate = |per_policy: PolicyBudget| {
        let batch = PolicyBatchBudget::builder()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        evaluate_policy_inputs_with_limits(
            root.path(),
            &inputs,
            &eval_options().with_resident_selected_roots([rel("lib.rs")]),
            batch,
            PolicyRegistryLimits::default(),
            PolicyWorkspaceSource::Root,
            None,
            None,
            None,
            None,
            None,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let baseline = evaluate(PolicyBudget::default());
    let baseline = run_by_id(
        baseline.report(),
        "bifrost.correctness.unreachable-statement",
    );
    assert!(!baseline.findings().is_empty(), "{baseline:#?}");
    assert_eq!(baseline.work().scanned_files(), 1, "{baseline:#?}");
    let limits = CodeQueryExecutionLimits {
        max_scanned_files: 0,
        ..Default::default()
    };
    let budget = PolicyBudget::builder()
        .with_query_limits(limits)
        .unwrap()
        .build()
        .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let workspace_files = workspace.analyzer().analyzed_files();
    assert!(workspace_files.len() > 1);
    let registry = crate::test_support::registry_with_policy(
        "unreachable.rqlp",
        policy,
        "statement reachability",
    );
    let loaded = registry.policies().next().unwrap();
    let options = eval_options().with_resident_selected_roots([rel("lib.rs")]);
    let selection = ResidentSelectionBatch::build(
        &[rel("lib.rs")],
        root.path(),
        Some(&workspace),
        &workspace_files,
        None,
        &HashMap::new(),
        [loaded],
        &budget,
        &options,
        None,
    )
    .unwrap();
    assert!(matches!(
        selection.require_dispatch(&loaded.definition().metadata.id).unwrap(),
        ResidentPolicyDispatch::SelectedRoots { seed_files, .. }
            if seed_files.len() == 1 && seed_files[0].rel_path() == Path::new("lib.rs")
    ));
    let stopped = evaluate(budget);
    let stopped = run_by_id(
        stopped.report(),
        "bifrost.correctness.unreachable-statement",
    );
    assert_eq!(stopped.work().scanned_files(), 0, "{stopped:#?}");
    assert!(
        matches!(
            stopped.completion(),
            PolicyRunCompletion::Inconclusive { .. } | PolicyRunCompletion::ProvenSubset { .. }
        ),
        "{stopped:#?}"
    );
    assert!(
        stopped
            .diagnostics()
            .iter()
            .flat_map(|diagnostic| diagnostic.exhausted_roots())
            .any(|root| root.lane == "query/scanned_files"),
        "{stopped:#?}"
    );
}

#[test]
#[hardwon("#16759: call-result obligations must retain selected-root findings and gaps")]
fn resident_selected_roots_call_result_obligations() {
    let policies = [
        (
            "ignored-status-result.rqlp",
            include_str!("../tests/fixtures/selected-root-relational/ignored-status-result.rqlp"),
            "bifrost.correctness.ignored-status-result",
        ),
        (
            "discarded-pure-result.rqlp",
            include_str!("../tests/fixtures/selected-root-relational/discarded-pure-result.rqlp"),
            "bifrost.correctness.discarded-pure-result",
        ),
    ];
    for (name, policy, id) in policies {
        for (label, source) in [
            (
                "cross-file",
                "mod helper; fn run() { helper::fallible(); helper::must_use_value(); }",
            ),
            (
                "missing-model",
                "fn run() { Vec::<i32>::new(); unknown(); }",
            ),
            (
                "dispatch",
                "trait T { fn f(&self) -> Result<(), ()>; } fn run(x: &dyn T) { x.f(); }",
            ),
            ("drop", "fn run() { std::mem::drop(1); }"),
        ] {
            let root = tempfile::tempdir().unwrap();
            fs::write(
                root.path().join("Cargo.toml"),
                "[package]\nname = \"selected\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .unwrap();
            fs::create_dir_all(root.path().join("src")).unwrap();
            fs::write(root.path().join("src/lib.rs"), source).unwrap();
            fs::write(root.path().join("src/helper.rs"), "pub fn fallible() -> Result<(), ()> { Ok(()) }\n#[must_use] pub fn must_use_value() -> i32 { 1 }\n").unwrap();
            for path in ["extra1.rs", "extra2.rs", "extra3.rs"] {
                fs::write(root.path().join("src").join(path), "fn unrelated() {}\n").unwrap();
            }
            let inputs = [embedded_input(name, policy)];
            let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
            let evaluate = |options: PolicyEvaluationOptions| {
                evaluate_policy_inputs_with_analyzer(
                    root.path(),
                    &inputs,
                    &build_persisted_workspace(root.path()),
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    &options,
                    None,
                    &budget,
                )
                .unwrap()
            };
            let whole = evaluate(eval_options());
            let selected =
                evaluate(eval_options().with_resident_selected_roots([rel("src/lib.rs")]));
            let whole = run_by_id(whole.report(), id);
            let selected = run_by_id(selected.report(), id);
            assert!(
                !selected.scope().unwrap().is_resident_workspace_fallback(),
                "{label}: {selected:#?}"
            );
            assert_eq!(selected.work().scanned_files(), 1, "{label}: {selected:#?}");
            assert!(whole.work().scanned_files() > 1, "{label}: {whole:#?}");
            assert_selected_findings_match_whole_slice(selected, whole, &["src/lib.rs"]);
            assert_eq!(
                selected.completion(),
                whole.completion(),
                "{label}: selected={selected:#?}; whole={whole:#?}"
            );
            let diagnostics = |run: &PolicyRun| {
                let mut result = run
                    .diagnostics()
                    .iter()
                    .map(|d| format!("{d:?}"))
                    .collect::<Vec<_>>();
                result.sort();
                result
            };
            assert_eq!(diagnostics(selected), diagnostics(whole), "{label}");
            if label == "cross-file" {
                assert!(!selected.findings().is_empty(), "{selected:#?}");
            } else if label != "drop" {
                assert!(!selected.diagnostics().is_empty(), "{label}: {selected:#?}");
            }
        }
    }
}

#[test]
#[hardwon("#16759: a selected Rust obligation scan budget stop must remain incomplete")]
fn resident_selected_roots_call_result_obligations_budget_stop() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("lib.rs"),
        "#[must_use] fn value() -> i32 { 1 } fn f() { value(); }\n",
    )
    .unwrap();
    for name in ["other1.rs", "other2.rs", "other3.rs"] {
        fs::write(root.path().join(name), "fn other() {}\n").unwrap();
    }
    let policy =
        include_str!("../tests/fixtures/selected-root-relational/discarded-pure-result.rqlp");
    let inputs = [embedded_input("pure.rqlp", policy)];
    let evaluate = |per_policy: PolicyBudget| {
        let batch = PolicyBatchBudget::builder()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        evaluate_policy_inputs_with_limits(
            root.path(),
            &inputs,
            &eval_options().with_resident_selected_roots([rel("lib.rs")]),
            batch,
            PolicyRegistryLimits::default(),
            PolicyWorkspaceSource::Root,
            None,
            None,
            None,
            None,
            None,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    };
    let baseline = evaluate(PolicyBudget::default());
    let baseline = run_by_id(
        baseline.report(),
        "bifrost.correctness.discarded-pure-result",
    );
    assert!(!baseline.findings().is_empty(), "{baseline:#?}");
    assert_eq!(baseline.work().scanned_files(), 1, "{baseline:#?}");
    let limits = CodeQueryExecutionLimits {
        max_scanned_files: 0,
        ..Default::default()
    };
    let budget = PolicyBudget::builder()
        .with_query_limits(limits)
        .unwrap()
        .build()
        .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let workspace_files = workspace.analyzer().analyzed_files();
    assert!(workspace_files.len() > 1);
    let registry =
        crate::test_support::registry_with_policy("pure.rqlp", policy, "call result obligation");
    let loaded = registry.policies().next().unwrap();
    let options = eval_options().with_resident_selected_roots([rel("lib.rs")]);
    let selection = ResidentSelectionBatch::build(
        &[rel("lib.rs")],
        root.path(),
        Some(&workspace),
        &workspace_files,
        None,
        &HashMap::new(),
        [loaded],
        &budget,
        &options,
        None,
    )
    .unwrap();
    assert!(matches!(
        selection.require_dispatch(&loaded.definition().metadata.id).unwrap(),
        ResidentPolicyDispatch::SelectedRoots { seed_files, .. }
            if seed_files.len() == 1 && seed_files[0].rel_path() == Path::new("lib.rs")
    ));
    let stopped = evaluate(budget);
    let stopped = run_by_id(
        stopped.report(),
        "bifrost.correctness.discarded-pure-result",
    );
    assert_eq!(stopped.work().scanned_files(), 0, "{stopped:#?}");
    assert!(
        matches!(
            stopped.completion(),
            PolicyRunCompletion::Inconclusive { .. } | PolicyRunCompletion::ProvenSubset { .. }
        ),
        "{stopped:#?}"
    );
    assert!(
        stopped
            .diagnostics()
            .iter()
            .flat_map(|diagnostic| diagnostic.exhausted_roots())
            .any(|root| root.lane == "query/scanned_files"),
        "{stopped:#?}"
    );
}

#[test]
#[hardwon("#16759: C and C++ obligation selections must keep whole fallback")]
fn resident_selected_roots_call_result_obligations_cpp_fallback() {
    let root = tempfile::tempdir().unwrap();
    for (path, source) in [
        (
            "lib.rs",
            "#[must_use] fn f() -> i32 { 1 } fn run() { f(); }",
        ),
        (
            "one.c",
            "__attribute__((warn_unused_result)) int f(void); void run(void) { f(); }",
        ),
        ("two.cpp", "[[nodiscard]] int f(); void run() { f(); }"),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let policy =
        include_str!("../tests/fixtures/selected-root-relational/discarded-pure-result.rqlp");
    let inputs = [embedded_input("pure.rqlp", policy)];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options: PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &build_persisted_workspace(root.path()),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let whole = run_by_id(whole.report(), "bifrost.correctness.discarded-pure-result");
    for roots in [vec!["one.c"], vec!["two.cpp"], vec!["lib.rs", "two.cpp"]] {
        let selected = evaluate(
            eval_options().with_resident_selected_roots(roots.iter().map(|path| rel(path))),
        );
        let selected = run_by_id(
            selected.report(),
            "bifrost.correctness.discarded-pure-result",
        );
        assert_eq!(
            selected.work().scanned_files(),
            whole.work().scanned_files(),
            "{selected:#?}"
        );
        assert_selected_findings_match_whole_slice(selected, whole, &roots);
    }
}

#[test]
fn resident_selected_roots_go_nilness_matches_whole_with_neighbor_files() {
    let root = tempfile::tempdir().unwrap();
    for (path, source) in [
        ("go.mod", "module example.com/test\n\ngo 1.21\n"),
        (
            "main.go",
            "package main\nfunc f() { var p *int; *p = helper() }\n",
        ),
        (
            "helper.go",
            "package main\nfunc helper() int { return 1 }\n",
        ),
        (
            "other.go",
            "package main\nfunc other() { var p *int; *p = 2 }\n",
        ),
        ("lib.rs", "fn other() {}\n"),
        ("README.md", "test\n"),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let policy = relational_root_policy(
        "test.go-nilness",
        "(bind :name site :query (rql :schema-version 1 (nilness-operations (procedure-of (language go (callable))))))",
    );
    let inputs = [embedded_input("nilness.rqlp", &policy)];
    let workspace = build_persisted_workspace(root.path());
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let whole = run_by_id(whole.report(), "test.go-nilness");
    assert!(
        whole
            .findings()
            .iter()
            .any(|finding| finding.primary().path() == "main.go"),
        "{whole:#?}"
    );
    for roots in [
        vec!["main.go"],
        vec!["main.go", "go.mod"],
        vec!["main.go", "README.md"],
        vec!["main.go", "lib.rs"],
        vec!["lib.rs"],
        vec![],
    ] {
        let selected =
            evaluate(eval_options().with_resident_selected_roots(roots.iter().map(|p| rel(p))));
        let selected = run_by_id(selected.report(), "test.go-nilness");
        assert!(
            !selected.scope().unwrap().is_resident_workspace_fallback(),
            "{roots:?}: {selected:#?}"
        );
        assert_selected_findings_match_whole_slice(selected, whole, &roots);
    }
    fs::create_dir_all(root.path().join(".bifrost")).unwrap();
    fs::write(root.path().join(".bifrost/policy-scope.json"),
        r#"{ "schema_version": 1, "scopes": [{ "path": "main.go", "reason": "excluded", "exclude_roots": true }] }"#).unwrap();
    let excluded = evaluate(eval_options().with_resident_selected_roots([rel("main.go")]));
    let excluded = run_by_id(excluded.report(), "test.go-nilness");
    assert!(
        !excluded.scope().unwrap().is_resident_workspace_fallback(),
        "{excluded:#?}"
    );
    assert!(excluded.scope().unwrap().seed_files().is_empty());
    assert!(excluded.findings().is_empty());
}

#[test]
fn resident_selected_roots_go_failure_uses_match_whole() {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogOptions, CompilerOptions, HostActivationContext, SemanticModelActivationEvidence,
        SemanticModelRuntimeLimits, SessionPackSource, SessionPackSourceKind, SourceFormat,
        compile_source,
    };
    let root = tempfile::tempdir().unwrap();
    for (path, source) in [
        ("go.mod", "module example.com/test\n\ngo 1.21\n"),
        (
            "helper.go",
            "package main\ntype opener struct{}\nfunc (opener) Open(name string) (int, error) { return 0, nil }\nfunc (opener) PartialOpen(name string) (int, error) { return 0, nil }\n",
        ),
        (
            "main.go",
            "package main\nimport missing \"example.com/missing\"\nfunc f(o opener) error { _, err := o.Open(\"a\"); if err != nil { var other error; return other }; return nil }\nfunc h() { _, _ = missing.Open(\"b\") }\n",
        ),
        (
            "partial_caller.go",
            "package main\nfunc p(o opener) error { _, err := o.PartialOpen(\"c\"); if err != nil { var other error; return other }; return nil }\n",
        ),
        (
            "other.go",
            "package main\nfunc g(o opener) error { _, err := o.Open(\"b\"); if err != nil { var other error; return other }; return nil }\n",
        ),
        ("README.md", "test\n"),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let workspace = build_persisted_workspace(root.path());
    let decls = workspace.analyzer().get_all_declarations();
    let target = decls
        .iter()
        .find(|unit| unit.identifier() == "Open" && unit.owner_is_type_scope())
        .unwrap();
    let partial_target = decls
        .iter()
        .find(|unit| {
            unit.identifier() == "PartialOpen"
                && unit.owner_is_type_scope()
                && !unit.fq_name().contains("partialOpener")
        })
        .unwrap();
    let symbol = format!("{}(name string)", target.fq_name());
    let partial_symbol = format!("{}(name string)", partial_target.fq_name());
    let model = serde_json::json!({
        "schema_version": 2, "pack_id": "test.go.result-contract", "version": "1.0.0",
        "producer": {"name": "test", "version": "1.0.0"}, "language": "go", "ecosystem": "go",
        "compatibility": {"bifrost": "*", "toolchains": []},
        "provenance": {"source": "test:go-result-contract"}, "license": "NOASSERTION",
        "completeness": "complete", "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{"id": "result", "activation": [{}], "payload": {
            "kind": "procedure_summaries", "summaries": [{"id": "open", "target": {
                "path": "helper.go", "symbol": symbol, "has_receiver": true,
                "variadic": false, "parameter_count": 1}, "completeness": "complete",
                "normal_result_count": 2, "transfers": [], "effects": [], "result_contracts": [{
                    "result_ordinal": 0, "condition_result_ordinal": 1,
                    "predicate": "null", "member_contracts": []}]},
                {"id": "partial-open", "target": {
                    "path": "helper.go", "symbol": partial_symbol, "has_receiver": true,
                    "variadic": false, "parameter_count": 1}, "completeness": "partial",
                    "normal_result_count": 2, "transfers": [], "effects": [], "result_contracts": [{
                        "result_ordinal": 0, "condition_result_ordinal": 1,
                        "predicate": "null", "member_contracts": []}]},
                {"id": "external-open", "target": {
                    "path": "missing.go", "symbol": "example.com/missing.Open(name string)",
                    "has_receiver": false, "variadic": false, "parameter_count": 1},
                    "completeness": "complete", "normal_result_count": 2,
                    "transfers": [], "effects": [], "result_contracts": [{
                        "result_ordinal": 0, "condition_result_ordinal": 1,
                        "predicate": "null", "member_contracts": []}]}]}}]
    });
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&model).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let conflict_model = serde_json::json!({
        "schema_version": 2, "pack_id": "test.go.result-contract-conflict", "version": "1.0.0",
        "producer": {"name": "test-conflict", "version": "1.0.0"}, "language": "go", "ecosystem": "go",
        "compatibility": {"bifrost": "*", "toolchains": []},
        "provenance": {"source": "test:go-result-contract-conflict"}, "license": "NOASSERTION",
        "completeness": "complete", "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{"id": "result", "activation": [{}], "payload": {
            "kind": "procedure_summaries", "summaries": [{"id": "partial-open-conflict", "target": {
                "path": "helper.go", "symbol": partial_symbol, "has_receiver": true,
                "variadic": false, "parameter_count": 1}, "completeness": "complete",
                "normal_result_count": 3, "transfers": [], "effects": [], "result_contracts": [{
                    "result_ordinal": 0, "condition_result_ordinal": 1,
                    "predicate": "null", "member_contracts": []}]}]}}]
    });
    let conflict_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&conflict_model).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test.go.result-contract".into(),
            },
        )
        .unwrap();
    catalog
        .register_session_pack(
            &conflict_pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test.go.result-contract-conflict".into(),
            },
        )
        .unwrap();
    let runtime = acquire_active_semantic_models(
        workspace.analyzer(),
        &catalog,
        None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
            evidence: vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".into(),
                ecosystem: "go".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        },
        &CancellationToken::default(),
    );
    assert!(
        matches!(runtime, SemanticModelRuntimeOutcome::Ready { .. }),
        "{runtime:#?}"
    );
    let policy = relational_root_policy(
        "test.go-failure-use",
        "(bind :name site :query (rql :schema-version 1 (result-contract-failure-uses (call-result-contracts (result-contract-calls (call-shape (language go (call))))))))",
    );
    let inputs = [embedded_input("failure.rqlp", &policy)];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let whole = run_by_id(whole.report(), "test.go-failure-use");
    assert!(
        whole
            .findings()
            .iter()
            .any(|f| f.primary().path() == "main.go"),
        "failure-use row must reach the debug assertion: {whole:#?}"
    );
    for roots in [
        vec!["main.go"],
        vec!["main.go", "go.mod"],
        vec!["main.go", "README.md"],
    ] {
        let selected =
            evaluate(eval_options().with_resident_selected_roots(roots.iter().map(|p| rel(p))));
        let selected = run_by_id(selected.report(), "test.go-failure-use");
        assert!(
            !selected.scope().unwrap().is_resident_workspace_fallback(),
            "{selected:#?}"
        );
        assert_selected_findings_match_whole_slice(selected, whole, &roots);
        assert!(
            !selected.diagnostics().is_empty(),
            "unknown callee must remain open: {selected:#?}"
        );
    }
    // Under Option III (55a31d5c967), main.go's content-level open dispatch
    // carries single_file provenance so it must not leak onto other.go's
    // finding evidence across selected_roots subsets. Whole-workspace mode
    // stays at RelationalResidentMode::Unsupported per assertion.rs:10085
    // (#16759), so subset consistency compares against selecting all Go files.
    let other_selected = evaluate(eval_options().with_resident_selected_roots([rel("other.go")]));
    let other_selected = run_by_id(other_selected.report(), "test.go-failure-use");
    assert!(
        !other_selected
            .scope()
            .unwrap()
            .is_resident_workspace_fallback(),
        "{other_selected:#?}"
    );
    assert!(
        !other_selected.findings().is_empty(),
        "other.go must emit a finding so subset slice parity is non-vacuous: {other_selected:#?}"
    );

    // A selected caller whose resolved callee lives in an unselected file with
    // conflicting modeled summaries (ModelAnswer::Conflict) must retain the
    // incomplete diagnostic on the caller file (not the callee file).
    let partial_selected =
        evaluate(eval_options().with_resident_selected_roots([rel("partial_caller.go")]));
    let partial_selected = run_by_id(partial_selected.report(), "test.go-failure-use");
    assert!(
        !partial_selected
            .scope()
            .unwrap()
            .is_resident_workspace_fallback(),
        "{partial_selected:#?}"
    );
    assert_ne!(
        partial_selected.completion(),
        &PolicyRunCompletion::Complete,
        "partial callee contract in unselected helper.go must keep caller incomplete: {partial_selected:#?}"
    );
    assert!(
        serde_json::to_string(partial_selected.diagnostics())
            .unwrap()
            .contains("partial_caller.go"),
        "diagnostic must record caller file partial_caller.go: {partial_selected:#?}"
    );

    let all_selected = evaluate(
        eval_options().with_resident_selected_roots(
            ["main.go", "helper.go", "partial_caller.go", "other.go"]
                .into_iter()
                .map(rel),
        ),
    );
    let all_selected = run_by_id(all_selected.report(), "test.go-failure-use");
    assert!(
        !all_selected
            .scope()
            .unwrap()
            .is_resident_workspace_fallback(),
        "{all_selected:#?}"
    );
    assert!(
        !all_selected.diagnostics().is_empty(),
        "selecting all Go files must retain main.go's open-dispatch diagnostic: {all_selected:#?}"
    );
    assert_selected_findings_match_whole_slice(other_selected, all_selected, &["other.go"]);
    let main_findings_json = |run: &PolicyRun| {
        let findings: Vec<_> = run
            .findings()
            .iter()
            .filter(|finding| finding.primary().path() == "main.go")
            .collect();
        serde_json::to_vec(&findings).unwrap()
    };
    assert_eq!(main_findings_json(all_selected), main_findings_json(whole));
    assert_eq!(
        serde_json::to_vec(all_selected.diagnostics()).unwrap(),
        serde_json::to_vec(whole.diagnostics()).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(all_selected.completion()).unwrap(),
        serde_json::to_vec(whole.completion()).unwrap()
    );
}

#[test]
fn resident_selected_roots_effect_family_gate_fails_closed_for_unscoped_and_unaudited() {
    use brokk_bifrost_rql_api::query::CodeQuery;
    let root = tempfile::tempdir().unwrap();
    for (path, content) in [
        ("main.go", "package main\nfunc f() {}\n"),
        ("lib.rs", "fn f() {}\n"),
        ("Main.java", "class Main {}\n"),
        ("Cargo.toml", ""),
        ("unknown.zzz", ""),
    ] {
        fs::write(root.path().join(path), content).unwrap();
    }
    let workspace = build_persisted_workspace(root.path());
    let go = CodeQuery::from_sexp("(nilness-operations (procedure-of (language go (callable))))")
        .unwrap();
    let unscoped = CodeQuery::from_sexp("(nilness-operations (procedure-of (callable)))").unwrap();
    let rust_java = CodeQuery::from_sexp("(union (call-result-obligations (call-shape (language rust (call)))) (call-result-obligations (call-shape (language java (call)))))").unwrap();
    let check = |query: &CodeQuery, paths: &[&str]| {
        selected_roots_effect_families_are_audited(
            std::slice::from_ref(query),
            Some(&workspace),
            root.path(),
            || paths.iter().map(|p| rel(p)).collect(),
        )
    };
    assert!(check(&go, &["main.go", "Cargo.toml", "lib.rs"]));
    assert!(!check(&unscoped, &["unknown.zzz"]));
    assert!(check(&rust_java, &["lib.rs", "Cargo.toml"]));
    assert!(!check(&rust_java, &["lib.rs", "Main.java"]));
    assert!(selected_roots_effect_families_are_audited(
        std::slice::from_ref(&go),
        None,
        root.path(),
        Vec::new
    ));
    assert!(!selected_roots_effect_families_are_audited(
        &[go],
        None,
        root.path(),
        || vec![rel("main.go")]
    ));
}

#[test]
fn resident_selected_roots_go_nilness_content_gap_then_budget_stop_is_not_persisted() {
    use crate::finding::PolicyDiagnosticExecutionCause;
    use brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause;
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("go.mod"),
        "module example.com/test\n\ngo 1.21\n",
    )
    .unwrap();
    fs::write(
        root.path().join("main.go"),
        "package main\nfunc f() { var p *int; *p = 1; *p = 2; *p = 3; *p = 4 }\nfunc broken( {\n",
    )
    .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let policy = relational_root_policy(
        "test.go-nilness-budget",
        "(bind :name site :query (rql :schema-version 1 (nilness-operations (procedure-of (language go (callable))))))",
    );
    let inputs = [embedded_input("nilness-budget.rqlp", &policy)];
    let per_policy = PolicyBudget::builder()
        .with_query_limits(CodeQueryExecutionLimits {
            max_fact_nodes: 1,
            ..Default::default()
        })
        .unwrap()
        .build()
        .unwrap();
    let batch = PolicyBatchBudget::builder()
        .with_per_policy(per_policy)
        .unwrap()
        .build()
        .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let outcome = evaluate_policy_inputs_with_limits(
        root.path(),
        &inputs,
        &eval_options().with_resident_selected_roots([rel("main.go")]),
        batch,
        PolicyRegistryLimits::default(),
        PolicyWorkspaceSource::Supplied(&workspace),
        Some(&flow),
        None,
        None,
        None,
        None,
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(outcome.report(), "test.go-nilness-budget");
    assert!(
        !run.scope().unwrap().is_resident_workspace_fallback(),
        "{run:#?}"
    );
    assert!(
        matches!(
            run.completion(),
            PolicyRunCompletion::Inconclusive { .. } | PolicyRunCompletion::ProvenSubset { .. }
        ),
        "{run:#?}"
    );
    assert!(
        run.diagnostics()
            .iter()
            .any(|d| d.execution_cause() == PolicyDiagnosticExecutionCause::Known(None)),
        "content gap: {run:#?}"
    );
    assert!(
        run.diagnostics().iter().any(|d| d.execution_cause()
            == PolicyDiagnosticExecutionCause::Known(Some(DiagnosticExecutionCause::Budget))),
        "budget stop: {run:#?}"
    );
    assert!(outcome.published_snapshot().is_none());
    #[allow(clippy::disallowed_methods)]
    let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    )
    .read_conn()
    .unwrap();
    let units: i64 = conn
        .query_row("SELECT count(*) FROM policy_units", [], |r| r.get(0))
        .unwrap();
    assert_eq!(units, 0);
}

#[test]
fn resident_selected_roots_go_nilness_partial_package_matches_whole() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("go.mod"),
        "module example.com/test\n\ngo 1.21\n",
    )
    .unwrap();
    fs::write(
        root.path().join("main.go"),
        "package main\nfunc f() { var p *int; *p = helper() }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("other.go"),
        "package main\nfunc g() { var p *int; *p = 2 }\n",
    )
    .unwrap();
    fs::write(root.path().join("helper.go"), vec![b'x'; 1024 * 1024 + 1]).unwrap();
    let workspace = build_persisted_workspace(root.path());
    let policy = relational_root_policy(
        "test.go-nilness-open",
        "(bind :name site :query (rql :schema-version 1 (nilness-operations (procedure-of (language go (callable))))))",
    );
    let inputs = [embedded_input("nilness-open.rqlp", &policy)];
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let selected = evaluate(eval_options().with_resident_selected_roots([rel("main.go")]));
    let whole = run_by_id(whole.report(), "test.go-nilness-open");
    let selected = run_by_id(selected.report(), "test.go-nilness-open");
    assert!(
        !selected.scope().unwrap().is_resident_workspace_fallback(),
        "{selected:#?}"
    );
    assert_selected_findings_match_whole_slice(selected, whole, &["main.go"]);
    assert!(
        matches!(whole.completion(), PolicyRunCompletion::Inconclusive { .. }),
        "{whole:#?}"
    );
    assert!(
        matches!(
            selected.completion(),
            PolicyRunCompletion::Inconclusive { .. }
        ),
        "{selected:#?}"
    );
}

#[test]
fn resident_selected_roots_rust_effect_empty_after_root_exclusion() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("lib.rs"),
        "fn f() { return; let _x = 1; }\n",
    )
    .unwrap();
    fs::create_dir_all(root.path().join(".bifrost")).unwrap();
    fs::write(root.path().join(".bifrost/policy-scope.json"), r#"{ "schema_version": 1, "scopes": [{"path":"lib.rs","reason":"excluded","exclude_roots":true}] }"#).unwrap();
    let policy = relational_root_policy(
        "test.rust-reach-excluded",
        "(bind :name site :query (rql :schema-version 1 (statement-reachability (procedure-of (language rust (callable))))))",
    );
    let inputs = [embedded_input("reach.rqlp", &policy)];
    let workspace = build_persisted_workspace(root.path());
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("lib.rs")]),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(outcome.report(), "test.rust-reach-excluded");
    assert!(
        !run.scope().unwrap().is_resident_workspace_fallback(),
        "{run:#?}"
    );
    assert!(run.scope().unwrap().seed_files().is_empty());
    assert!(run.findings().is_empty());
}

#[test]
fn resident_selected_roots_js_control_call_binding_intersect() {
    let root = tempfile::tempdir().unwrap();
    let source =
        "function check(x) {}\nfunction use(x) {}\nexport function run(x) { check(x); use(x); }\n";
    for path in ["one.js", "two.js"] {
        fs::write(root.path().join(path), source).unwrap();
    }
    fs::write(
        root.path().join("package.json"),
        "{\"name\":\"test\",\"type\":\"module\"}\n",
    )
    .unwrap();
    fs::write(root.path().join("other.rs"), "fn f() {}\n").unwrap();
    let policy = relational_root_policy(
        "test.js-control-binding",
        r#"
      (bind :name site :query (rql :schema-version 1
        (filter :where ((program_point_id is-not-null))
          (call-bindings (call-shape (language javascript (call :callee (name "check"))))))))
      (bind :name reach :query (rql :schema-version 1
        (control-relations :relation [reaches] (intersect
          (procedure-of (language javascript (call :callee (name "check"))))
          (procedure-of (language javascript (call :callee (name "use"))))))))
      (join :left site :right reach :kind inner :on ((program_point_id source_id)))"#,
    );
    let inputs = [embedded_input("js-control.rqlp", &policy)];
    let workspace = build_persisted_workspace(root.path());
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let whole = run_by_id(whole.report(), "test.js-control-binding");
    assert!(
        whole
            .findings()
            .iter()
            .any(|f| f.primary().path() == "one.js"),
        "{whole:#?}"
    );
    for roots in [
        vec!["one.js"],
        vec!["one.js", "package.json"],
        vec!["two.js"],
        vec!["other.rs"],
    ] {
        let selected =
            evaluate(eval_options().with_resident_selected_roots(roots.iter().map(|p| rel(p))));
        let selected = run_by_id(selected.report(), "test.js-control-binding");
        assert!(
            !selected.scope().unwrap().is_resident_workspace_fallback(),
            "{selected:#?}"
        );
        assert_selected_findings_match_whole_slice(selected, whole, &roots);
    }
    fs::write(root.path().join("broken.js"),
        "function check(x) {}\nfunction use(x) {}\nexport function run(x) { check(x); use(x); if ( }\n").unwrap();
    let broken_workspace = build_persisted_workspace(root.path());
    let partial = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &broken_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_resident_selected_roots([rel("broken.js")]),
        None,
        &budget,
    )
    .unwrap();
    let partial = run_by_id(partial.report(), "test.js-control-binding");
    assert!(
        !partial.scope().unwrap().is_resident_workspace_fallback(),
        "{partial:#?}"
    );
    assert!(
        matches!(
            partial.completion(),
            PolicyRunCompletion::Inconclusive { .. } | PolicyRunCompletion::ProvenSubset { .. }
        ),
        "{partial:#?}"
    );
    assert!(
        partial
            .diagnostics()
            .iter()
            .any(|d| d.code().stable_label() == "code_query/recovered_syntax_incomplete"),
        "{partial:#?}"
    );
    let broken_whole = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &broken_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    let broken_whole = run_by_id(broken_whole.report(), "test.js-control-binding");
    assert_eq!(partial.completion(), broken_whole.completion());
    assert!(
        broken_whole
            .diagnostics()
            .iter()
            .any(|d| d.code().stable_label() == "code_query/recovered_syntax_incomplete")
    );
}

#[test]
fn resident_selected_roots_csharp_empty_branch_inner_join() {
    let root = tempfile::tempdir().unwrap();
    let source = "class C { void F(bool b) { if (b) { } } }\n";
    for path in ["One.cs", "Two.cs"] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let policy = relational_root_policy(
        "test.cs-empty-branch",
        r#"
      (bind :name site :query (rql :schema-version 1 (language csharp (if))))
      (bind :name branch :query (rql :schema-version 1
        (branch-relations :relation [empty-arm] (language csharp (if)))))
      (join :left site :right branch :kind inner :on ((ast_id owner_id)))"#,
    );
    let inputs = [embedded_input("cs-branch.rqlp", &policy)];
    let registry =
        crate::test_support::registry_with_policy("cs-branch.rqlp", &policy, "C# fixture");
    let loaded = registry.policies().next().unwrap();
    let prepared = prepared_relational_policy_bindings(loaded).unwrap();
    assert_eq!(
        prepared.mode,
        crate::evaluator::RelationalResidentMode::PresenceOnlyOptionIii
    );
    assert_eq!(
        prepared.selected_roots_mode(),
        crate::evaluator::RelationalResidentMode::PresenceOnlyOptionIii
    );
    let workspace = build_persisted_workspace(root.path());
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let whole = run_by_id(whole.report(), "test.cs-empty-branch");
    assert_eq!(
        whole.completion(),
        &PolicyRunCompletion::Complete,
        "{whole:#?}"
    );
    assert!(
        whole
            .findings()
            .iter()
            .any(|f| f.primary().path() == "One.cs"),
        "{whole:#?}"
    );
    for root in ["One.cs", "Two.cs"] {
        let selected = evaluate(eval_options().with_resident_selected_roots([rel(root)]));
        let selected = run_by_id(selected.report(), "test.cs-empty-branch");
        assert!(
            !selected.scope().unwrap().is_resident_workspace_fallback(),
            "{selected:#?}"
        );
        assert_selected_findings_match_whole_slice(selected, whole, &[root]);
    }
    fs::write(root.path().join("Broken.cs"), vec![b'x'; 1024 * 1024 + 1]).unwrap();
    let partial_workspace = build_persisted_workspace(root.path());
    let partial = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &partial_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options(),
        None,
        &budget,
    )
    .unwrap();
    let partial = run_by_id(partial.report(), "test.cs-empty-branch");
    let finding = partial
        .findings()
        .iter()
        .find(|f| f.primary().path() == "One.cs")
        .expect("clean-file finding");
    assert!(
        matches!(
            partial.completion(),
            PolicyRunCompletion::Inconclusive { .. }
        ),
        "{partial:#?}"
    );
    assert!(
        partial
            .diagnostics()
            .iter()
            .any(|d| d.code().stable_label() == "code_query/source_admission_refused"),
        "{partial:#?}"
    );
    assert_eq!(
        finding.certainty(),
        &crate::finding::FindingCertainty::Definite
    );
    let crate::finding::PolicyFindingEvidence::Assertion { evidence } = finding.evidence() else {
        panic!("assertion evidence");
    };
    assert!(
        evidence.capability().contains(
            &crate::finding::PolicyCapability::query_feature("csharp", "source_admission_refused")
                .unwrap()
        )
    );
    eprintln!(
        "PRD-CS-PARTIAL completion={:?} diagnostics={:?} certainty={:?} evidence={:?}",
        partial.completion(),
        partial.diagnostics(),
        finding.certainty(),
        finding.evidence()
    );
}

#[test]
fn resident_selected_roots_js_control_content_gap_is_file_local() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("package.json"), "{\"type\":\"module\"}\n").unwrap();
    let prefix = "function check(x) {}\nfunction use(x) {}\n";
    fs::write(
        root.path().join("clean.js"),
        format!("{prefix}export function run(x) {{ check(x); use(x); }}\n"),
    )
    .unwrap();
    fs::write(
        root.path().join("gap.js"),
        format!("{prefix}export function run(x) {{ check(x); use(x); while (true) {{}} }}\n"),
    )
    .unwrap();
    let policy = relational_root_policy(
        "test.js-control-gap",
        r#"
      (bind :name site :query (rql :schema-version 1
        (filter :where ((program_point_id is-not-null))
          (call-bindings (call-shape (language javascript (call :callee (name "check"))))))))
      (bind :name reach :query (rql :schema-version 1
        (control-relations :relation [reaches postdominates] (intersect
          (procedure-of (language javascript (call :callee (name "check"))))
          (procedure-of (language javascript (call :callee (name "use"))))))))
      (join :left site :right reach :kind inner :on ((program_point_id source_id)))"#,
    );
    let inputs = [embedded_input("js-gap.rqlp", &policy)];
    let workspace = build_persisted_workspace(root.path());
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = |options| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let whole = evaluate(eval_options());
    let all =
        evaluate(eval_options().with_resident_selected_roots([rel("gap.js"), rel("clean.js")]));
    let clean = evaluate(eval_options().with_resident_selected_roots([rel("clean.js")]));
    let whole = run_by_id(whole.report(), "test.js-control-gap");
    let all = run_by_id(all.report(), "test.js-control-gap");
    let clean = run_by_id(clean.report(), "test.js-control-gap");
    assert!(
        !all.scope().unwrap().is_resident_workspace_fallback(),
        "{all:#?}"
    );
    assert!(
        !clean.scope().unwrap().is_resident_workspace_fallback(),
        "{clean:#?}"
    );
    assert!(!clean.findings().is_empty(), "{clean:#?}");
    assert!(
        all.diagnostics().iter().any(
            |d| d.code().stable_label() == "code_query/control_relation_exit_partition_partial"
        ),
        "{all:#?}"
    );
    assert_selected_findings_match_whole_slice(clean, all, &["clean.js"]);
    let gap = |run: &PolicyRun| {
        run.findings()
            .iter()
            .filter(|f| f.primary().path() == "gap.js")
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(gap(all), gap(whole), "all={all:#?} whole={whole:#?}");
    assert_eq!(
        all.completion(),
        whole.completion(),
        "all={all:#?} whole={whole:#?}"
    );
    assert_eq!(
        all.diagnostics(),
        whole.diagnostics(),
        "all={all:#?} whole={whole:#?}"
    );
}

#[test]
fn resident_selected_roots_js_control_capacity_stop_is_not_persisted() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("package.json"), "{\"type\":\"module\"}\n").unwrap();
    let source = format!(
        "function check(x) {{}}\nfunction use(x) {{}}\nexport function run(x) {{ check(x); {} use(x); }}\n",
        "x += 1;\n".repeat(1200)
    );
    fs::write(root.path().join("main.js"), source).unwrap();
    let policy = relational_root_policy(
        "test.js-control-capacity",
        r#"
      (bind :name site :query (rql :schema-version 1
        (filter :where ((program_point_id is-not-null))
          (call-bindings (call-shape (language javascript (call :callee (name "check"))))))))
      (bind :name reach :query (rql :schema-version 1
        (control-relations :relation [reaches postdominates] (intersect
          (procedure-of (language javascript (call :callee (name "check"))))
          (procedure-of (language javascript (call :callee (name "use"))))))))
      (join :left site :right reach :kind inner :on ((program_point_id source_id)))"#,
    );
    let inputs = [embedded_input("js-capacity.rqlp", &policy)];
    let workspace = build_persisted_workspace(root.path());
    let mut limits = CodeQueryExecutionLimits::default();
    limits.semantic.max_retained_bytes = 1;
    let per_policy = PolicyBudget::builder()
        .with_query_limits(limits)
        .unwrap()
        .build()
        .unwrap();
    let batch = PolicyBatchBudget::builder()
        .with_per_policy(per_policy)
        .unwrap()
        .build()
        .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let outcome = evaluate_policy_inputs_with_limits(
        root.path(),
        &inputs,
        &eval_options().with_resident_selected_roots([rel("main.js")]),
        batch,
        PolicyRegistryLimits::default(),
        PolicyWorkspaceSource::Supplied(&workspace),
        Some(&flow),
        None,
        None,
        None,
        None,
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let run = run_by_id(outcome.report(), "test.js-control-capacity");
    assert!(
        !run.scope().unwrap().is_resident_workspace_fallback(),
        "{run:#?}"
    );
    assert!(
        run.diagnostics().iter().any(|d| {
            d.code().stable_label() == "code_query/control_relation_derivation_incomplete"
            && d.execution_cause() == crate::finding::PolicyDiagnosticExecutionCause::Known(Some(
                brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget,
            ))
        }),
        "{run:#?}"
    );
    assert!(
        matches!(
            run.completion(),
            PolicyRunCompletion::Inconclusive { .. } | PolicyRunCompletion::ProvenSubset { .. }
        ),
        "{run:#?}"
    );
    assert!(outcome.published_snapshot().is_none());
    #[allow(clippy::disallowed_methods)]
    let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    )
    .read_conn()
    .unwrap();
    let units: i64 = conn
        .query_row("SELECT count(*) FROM policy_units", [], |r| r.get(0))
        .unwrap();
    assert_eq!(units, 0);
}

#[test]
#[hardwon("#22850: a single indexed policy lost Scala findings and reported Kotlin complete")]
fn selection_call_policy_preserves_findings_and_gaps() {
    for (file, source, selector) in [
        (
            "Use.scala",
            r#"class Holder { def computed: Int = 1 }
class Use { def read(holder: Holder): Int = holder.computed }"#,
            r#"(language scala (intersect (call :callee (name "computed")) (call)))"#,
        ),
        (
            "Use.kt",
            "fun read(entry: MissingEntry): String = entry.name",
            r#"(language kotlin (intersect (call :callee (name "name")) (call)))"#,
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(file), source).unwrap();
        let batch = run_selected_set_fixture(
            root.path(),
            &[selected_set_policy("test.selection", selector)],
            &eval_options(),
        );
        let run = run_by_id(batch.report(), "test.selection");
        if file == "Use.scala" {
            assert_eq!(run.completion(), &PolicyRunCompletion::Complete);
            assert_eq!(run.findings().len(), 1);
        } else {
            assert!(
                matches!(run.completion(),PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)),
                "{run:?}"
            );
        }
    }
}
