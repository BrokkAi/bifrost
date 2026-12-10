//! Public-run controls for incomplete endpoint evidence and regional scope.
//! The fixture names are unique because artifact rejection is process-wide.
use super::*;
use crate::finding::{InconclusiveScope, PolicyWorkUnit};
use crate::selector_compiler::IncompleteTaintSelector;

fn policy(language: &str, extra_sinks: &str) -> String {
    let sink_selector = if language == "python" {
        r#"(call-argument :formal-index 0 (call-bindings (call-shape (call :callee (name "regional_sink")))))"#
    } else {
        r#"(call :callee (name "regional_sink"))"#
    };
    format!(
        r#"(policy :schema-version 1 :id "test.regional-controls" :name "Regional controls"
          :message "synthetic flow" :severity warning
          :analysis (analysis :type taint :mode may
            :call-modeling (call-modeling :unmodeled optimistic)
            :sources (endpoint-set :entries [
              (source :id input :display-name "input" :categories [input.user]
                :selector (rql :schema-version 1 (language {language} (call :callee (name "regional_source"))))
                :bind return-value :labels [untrusted])])
            :sinks (endpoint-set :entries [
              (sink :id output :display-name "output" :categories [data.sensitive]
                :selector (rql :schema-version 1 (language {language} {sink_selector}))
                :dangerous-operand (argument :index 0) :accepts [untrusted])
              {extra_sinks}])))"#
    )
}

fn evaluate(
    files: &[(&str, &str)],
    language: Language,
    text: &str,
) -> (PolicyRunCompletion, usize, Vec<String>) {
    let project = InlineTestProject::with_language(language);
    let project = if language == Language::Rust {
        project.file(
            "Cargo.toml",
            "[package]\nname=\"regional-controls\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
    } else {
        project
    };
    let project = files
        .iter()
        .fold(project, |project, (path, source)| {
            project.file(*path, *source)
        })
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let options = PolicyEvaluationOptions::new(
        PolicyEvaluationDate::from_ymd(2026, 11, 1).expect("fixed date"),
    );
    let outcome = evaluate_policy_source(
        project.root(),
        PolicySourceIdentity::new("test:regional-controls.rqlp"),
        text,
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &options,
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("evaluate synthetic policy");
    let [run] = outcome.report().runs() else {
        panic!("one policy run")
    };
    (
        run.completion().clone(),
        run.findings().len(),
        run.diagnostics()
            .iter()
            .map(|d| d.message().to_owned())
            .chain(std::iter::once(
                serde_json::to_string(run.diagnostic_causes()).expect("serialize causes"),
            ))
            .collect(),
    )
}

fn assert_scope_covers(completion: &PolicyRunCompletion, paths: &[&str]) {
    match completion {
        PolicyRunCompletion::Inconclusive {
            scope: InconclusiveScope::Run,
            ..
        } => {}
        PolicyRunCompletion::Inconclusive {
            scope: InconclusiveScope::Files { files, truncated },
            ..
        } => {
            assert!(
                *truncated
                    || paths
                        .iter()
                        .all(|path| files.iter().any(|file| file == path)),
                "scope {files:?} omitted {paths:?}"
            );
        }
        other => panic!("expected incomplete verdict, got {other:?}"),
    }
}

const PYTHON_FLOW: &str = "def regional_source():\n    return 'x'\n\ndef regional_sink(value):\n    pass\n\ndef retained():\n    regional_sink(regional_source())\n";

#[test]
#[hardwon(
    "#16955+c67f95987bf3: a selected candidate in the same file suppressed CallBindingSelectorRejected for an undecided sibling"
)]
fn mixed_workspace_calls_preserve_the_unmasked_rejection() {
    let source = "class Widget { int create() { return 1; } static void regional_sink(int x) {} void run() { regional_sink(this.create()); } }";
    let policy = r#"(policy :schema-version 1 :id "test.mixed" :name "Mixed" :message "flow" :severity warning
      :analysis (analysis :type taint :mode may
        :call-modeling (call-modeling :unmodeled optimistic)
        :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.user]
          :selector (rql :schema-version 1 (language java (resolved-call :resolves-to "Widget.create" :proof exact :receiver-type "Widget" (call-bindings (call-shape (call :callee (name "create")))))))
          :bind return-value :labels [untrusted])])
        :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.sensitive]
          :selector (rql :schema-version 1 (language java (call :callee (name "regional_sink"))))
          :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
    let result = evaluate(&[("Widget.java", source)], Language::Java, policy);
    assert_eq!(result.0, PolicyRunCompletion::Complete, "{result:#?}");
    assert_eq!(result.1, 1, "{result:#?}");
    // The implicit-receiver call is a witnessed but undecided candidate for the
    // exact receiver-type filter, in the same file as the selected call.
    let mixed = source.replace(
        "regional_sink(this.create());",
        "regional_sink(this.create()); regional_sink(create());",
    );
    let (completion, findings, diagnostics) =
        evaluate(&[("Widget.java", &mixed)], Language::Java, policy);
    match completion {
        PolicyRunCompletion::Inconclusive { reasons, scope, .. } => {
            assert_eq!(
                reasons,
                vec![crate::finding::PolicyIncompleteReason::PartialDiscovery]
            );
            assert_eq!(scope, InconclusiveScope::Run);
        }
        other => panic!("expected partial discovery, got {other:?}: {diagnostics:?}"),
    }
    assert_eq!(findings, 1, "{diagnostics:?}");
    assert_eq!(
        diagnostics.len(),
        2,
        "no other policy diagnostics or procedure coverage gap: {diagnostics:?}"
    );
    assert!(
        diagnostics[0].contains("codes: [CallBindingSelectorRejected]"),
        "{diagnostics:?}"
    );

    // Execute the same resolved public policy selector to inspect its native
    // per-call witnesses, which the policy's human-readable diagnostic omits.
    let project = InlineTestProject::with_language(Language::Java)
        .file("Widget.java", &mixed)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let mut registry = crate::registry::test_registry_for_workspace(project.root());
    let loaded = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("test:mixed.rqlp"),
            policy.as_bytes(),
            workspace.analyzer(),
        )
        .expect("resolve workspace locator");
    let selector = loaded
        .resolved_selectors()
        .iter()
        .find(|selector| selector.path.to_string().contains("sources/entries/input"))
        .expect("source selector");
    let (_, query) = selector.as_query().unwrap();
    let result =
        brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            query,
            CodeQueryExecutionLimits::default(),
            None,
        );
    assert_eq!(result.result.results.len(), 1, "{result:#?}");
    let gaps: Vec<_> = result
        .result
        .diagnostics
        .semantic()
        .iter()
        .filter(|d| d.impact == brokk_bifrost_rql_api::CodeQueryDiagnosticImpact::Incomplete)
        .collect();
    assert_eq!(gaps.len(), 1, "{result:#?}");
    let gap = gaps[0];
    assert_eq!(
        gap.code,
        brokk_bifrost_rql_api::CodeQueryDiagnosticCode::CallBindingSelectorRejected
    );
    assert!(!gap.undecided_call_sites.lost_sites);
    let sites = gap.undecided_call_sites.sites();
    assert_eq!(sites.len(), 1, "{sites:#?}");
    let start = mixed.rfind("create()").unwrap();
    let site = sites.first().unwrap();
    assert_eq!(site.call_range, (start, start + "create()".len()));
    assert_eq!(site.file, project.file("Widget.java"));
}

#[test]
fn python_control_flow_is_observable_without_a_rejected_artifact() {
    let (completion, findings, diagnostics) = evaluate(
        &[("regional_controls_clean.py", PYTHON_FLOW)],
        Language::Python,
        &policy("python", ""),
    );
    assert_eq!(completion, PolicyRunCompletion::Complete, "{diagnostics:?}");
    assert_eq!(findings, 1, "{diagnostics:?}");
}

const RUST_FLOW: &str = "fn regional_source() -> i32 { 1 }\nfn regional_sink(_: i32) {}\nfn run() { regional_sink(regional_source()); }\n";
const REFUSED_SINK: &str = r#"(sink :id invalid :display-name "invalid" :categories [data.sensitive]
    :selector (rql :schema-version 1 (language rust (string_literal :text/regex "regional_refusal")))
    :dangerous-operand (argument :index 0) :accepts [untrusted])"#;

#[test]
fn a_refused_sink_in_the_same_file_does_not_hide_the_valid_flow() {
    let source = RUST_FLOW.replace("fn run() {", "fn run() { \"regional_refusal\";");
    let (completion, findings, diagnostics) = evaluate(
        &[("src/lib.rs", &source)],
        Language::Rust,
        &policy("rust", REFUSED_SINK),
    );
    assert_scope_covers(&completion, &["src/lib.rs"]);
    assert_eq!(findings, 1, "valid sink survives: {diagnostics:?}");
    assert!(
        diagnostics
            .iter()
            .any(|message| message.contains("does not identify a semantic call site")),
        "{diagnostics:?}"
    );
}

#[test]
fn independent_refusals_cover_both_sink_files() {
    let source = RUST_FLOW.replace("fn run() {", "fn run() { \"regional_refusal\";");
    let root = format!("mod regional_second;\n{source}");
    let (completion, findings, diagnostics) = evaluate(
        &[("src/lib.rs", &root), ("src/regional_second.rs", &source)],
        Language::Rust,
        &policy("rust", REFUSED_SINK),
    );
    assert_scope_covers(&completion, &["src/lib.rs", "src/regional_second.rs"]);
    assert_eq!(findings, 2, "both valid sinks survive: {diagnostics:?}");
    for path in ["src/lib.rs", "src/regional_second.rs"] {
        assert!(
            diagnostics.iter().any(|message| message.contains(path)),
            "missing refusal for {path}: {diagnostics:?}"
        );
    }
}

#[test]
fn certified_uncalled_rust_roots_prove_disconnected_isolation() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"regional-closed\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "fn left(regional_input: i32) {}\nfn right(regional_output: i32) {}\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let text = r#"(policy :schema-version 1 :id "test.regional-closed" :name "Closed roots"
      :message "synthetic flow" :severity warning
      :analysis (analysis :type taint :mode may
        :sources (endpoint-set :entries [
          (source :id input :display-name "input" :categories [input.user]
            :selector (rql :schema-version 1 (language rust (parameter :name "regional_input")))
            :bind matched-value :labels [untrusted])])
        :sinks (endpoint-set :entries [
          (sink :id output :display-name "output" :categories [data.sensitive]
            :selector (rql :schema-version 1 (language rust (parameter :name "regional_output")))
            :dangerous-operand matched-value :accepts [untrusted])])))"#
        .to_owned();
    let mut registry = crate::registry::test_registry_for_workspace(project.root());
    let policy = registry
        .register_policy_bytes(
            PolicySourceIdentity::new("test:regional-closed.rqlp"),
            text.as_bytes(),
        )
        .expect("register policy");
    let spec = policy.resolved_taint().expect("taint policy");
    let cancellation = CancellationToken::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let compiled = super::super::with_icfg_taint_engine_for_test(|| {
        TaintPolicyCompiler::new(
            &workspace,
            &flow,
            None,
            CodeQueryExecutionLimits::default(),
            64,
            &cancellation,
        )
        .compile(policy, spec, None)
    })
    .unwrap_or_else(|failure| panic!("compile: {:?}", failure.error));
    let TaintPolicyCompilation::Plans { roots, .. } = compiled else {
        panic!("expected plans")
    };
    assert!(!roots.is_empty());
    assert!(
        roots
            .iter()
            .all(|root| root.disconnected_fallback && root.fallback_isolation_certified),
        "closed fallback proof must be produced"
    );
    let options =
        PolicyEvaluationOptions::new(PolicyEvaluationDate::from_ymd(2026, 11, 1).unwrap());
    let outcome = super::super::with_icfg_taint_engine_for_test(|| {
        evaluate_policy_source(
            project.root(),
            PolicySourceIdentity::new("test:regional-closed-run.rqlp"),
            &text,
            &workspace,
            &flow,
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
    })
    .expect("evaluate policy");
    let [run] = outcome.report().runs() else {
        panic!("one run")
    };
    assert_eq!(
        run.completion(),
        &PolicyRunCompletion::Complete,
        "{:?}",
        run.diagnostics()
    );
    assert!(run.findings().is_empty());
}

#[test]
fn python_undecided_call_binding_in_a_sibling_root_stays_incomplete() {
    // `take` has a known formal; `target` has two undecided actuals. This is
    // the native RQL mixed-binding fixture, with a synthetic taint source.
    let source = "def regional_source():\n    return 1\n\ndef take(wanted):\n    pass\n\ndef retained():\n    take(regional_source())\n\ndef uncertain(target):\n    target(11, 22)\n\ndef common(target):\n    retained()\n    uncertain(target)\n";
    let policy = r#"(policy :schema-version 1 :id "test.regional-python-undecided" :name "Undecided binding"
      :message "synthetic flow" :severity warning
      :analysis (analysis :type taint :mode may
        :call-modeling (call-modeling :unmodeled optimistic)
        :sources (endpoint-set :entries [
          (source :id input :display-name "input" :categories [input.user]
            :selector (rql :schema-version 1 (language python (call :callee (name "regional_source"))))
            :bind return-value :labels [untrusted])])
        :sinks (endpoint-set :entries [
          (sink :id output :display-name "output" :categories [data.sensitive]
            :selector (rql :schema-version 1
              (call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call))))) )
            :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
    let (completion, findings, diagnostics) = evaluate(
        &[("regional_controls_undecided.py", source)],
        Language::Python,
        policy,
    );
    assert_scope_covers(&completion, &["regional_controls_undecided.py"]);
    assert_eq!(
        findings, 1,
        "selected known binding must survive: {diagnostics:?}"
    );
    assert!(
        diagnostics.iter().any(|d| d.contains("undecided")),
        "missing native rejection: {diagnostics:?}"
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.contains("semantic_analysis_partial")),
        "the separate semantic gap must remain visible: {diagnostics:?}"
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("regional_controls_undecided.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let options =
        PolicyEvaluationOptions::new(PolicyEvaluationDate::from_ymd(2026, 11, 1).unwrap());
    let signature = |analyzer: &WorkspaceAnalyzer| {
        let outcome = evaluate_policy_source(
            project.root(),
            PolicySourceIdentity::new("test:regional-python-update.rqlp"),
            policy,
            analyzer,
            &flow,
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("evaluate gap policy");
        let [run] = outcome.report().runs() else {
            panic!("one run")
        };
        (
            run.completion().clone(),
            run.findings().len(),
            serde_json::to_value(run.diagnostic_causes()).expect("serialize gap identity"),
        )
    };
    let before = signature(&workspace);
    let changed = project.file("regional_controls_undecided.py");
    changed
        .write(format!("{source}\n# new source identity\n"))
        .expect("edit fixture");
    let updated = workspace.update(&std::collections::BTreeSet::from([changed]));
    let warm = signature(&updated);
    let fresh = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    assert_eq!(
        warm,
        signature(&fresh),
        "incremental and fresh selector gaps agree"
    );
    assert_eq!(
        before, warm,
        "unrelated edit preserves selector gap identity"
    );
}

#[test]
fn ordinary_mixed_language_run_scopes_open_python_away_from_closed_rust() {
    // The Rust source owner is private, uncalled and call-free. Its forward
    // closure must be certified before the public scope may omit it.
    let project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[package]\nname=\"regional-mixed\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file("src/lib.rs", "fn closed(regional_input: i32) {}\n")
        .file(
            "regional_mixed.py",
            "def take(wanted):\n    pass\n\ndef open_root():\n    take(1)\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let text = r#"(policy :schema-version 1 :id "test.regional-mixed" :name "Mixed closed root"
      :message "synthetic flow" :severity warning
      :analysis (analysis :type taint :mode may
        :call-modeling (call-modeling :unmodeled optimistic)
        :sources (endpoint-set :entries [
          (source :id input :display-name "input" :categories [input.user]
            :selector (rql :schema-version 1 (language rust (parameter :name "regional_input")))
            :bind matched-value :labels [untrusted])])
        :sinks (endpoint-set :entries [
          (sink :id output :display-name "output" :categories [data.sensitive]
            :selector (rql :schema-version 1
              (call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call))))))
            :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
    let mut registry = crate::registry::test_registry_for_workspace(project.root());
    let policy = registry
        .register_policy_bytes(
            PolicySourceIdentity::new("test:regional-mixed.rqlp"),
            text.as_bytes(),
        )
        .expect("register policy");
    let spec = policy.resolved_taint().expect("taint policy");
    let cancellation = CancellationToken::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let compiled = TaintPolicyCompiler::new(
        &workspace,
        &flow,
        None,
        CodeQueryExecutionLimits::default(),
        64,
        &cancellation,
    )
    .compile(policy, spec, None)
    .unwrap_or_else(|failure| panic!("compile: {:?}", failure.error));
    let TaintPolicyCompilation::Plans { roots, .. } = compiled else {
        panic!("expected plans")
    };
    assert!(
        roots
            .iter()
            .any(|root| root.disconnected_fallback && root.fallback_isolation_certified),
        "Rust root needs a closed isolation certificate"
    );
    assert!(
        roots
            .iter()
            .any(|root| root.disconnected_fallback && !root.fallback_isolation_certified),
        "Python root must remain open"
    );
    let options =
        PolicyEvaluationOptions::new(PolicyEvaluationDate::from_ymd(2026, 11, 1).unwrap());
    let outcome = evaluate_policy_source(
        project.root(),
        PolicySourceIdentity::new("test:regional-mixed-run.rqlp"),
        text,
        &workspace,
        &flow,
        &options,
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("evaluate policy");
    let [run] = outcome.report().runs() else {
        panic!("one run")
    };
    assert_eq!(run.engine().map(TaintEngine::name), Some("icfg"));
    match run.completion() {
        PolicyRunCompletion::Inconclusive {
            scope:
                InconclusiveScope::Files {
                    files,
                    truncated: false,
                },
            ..
        } => {
            assert!(
                files.iter().any(|file| file == "regional_mixed.py"),
                "{files:?}"
            );
            assert!(
                !files.iter().any(|file| file == "src/lib.rs"),
                "closed Rust root must be excluded: {files:?}"
            );
        }
        other => panic!(
            "expected precisely scoped incomplete run, got {other:?}: {:?}",
            run.diagnostics()
        ),
    }
    assert!(run.findings().is_empty());

    // A new revision of the same gap must have the same public result on a
    // warm update as it does from a fresh analyzer.
    let changed = project.file("regional_mixed.py");
    changed.write("def take(wanted):\n    pass\n\ndef open_root():\n    take(1)\n\n# new source identity\n").expect("edit fixture");
    let updated = workspace.update(&std::collections::BTreeSet::from([changed]));
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let signature = |analyzer: &WorkspaceAnalyzer| {
        let outcome = evaluate_policy_source(
            project.root(),
            PolicySourceIdentity::new("test:regional-mixed-update.rqlp"),
            text,
            analyzer,
            &flow,
            &options,
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("evaluate updated policy");
        let [run] = outcome.report().runs() else {
            panic!("one run")
        };
        (run.completion().clone(), run.findings().len())
    };
    assert_eq!(
        signature(&updated),
        signature(&fresh),
        "incremental and fresh runs agree"
    );
}

#[test]
fn injected_native_rejection_localizes_an_authentic_compiled_region() {
    // Boundary control: only the selector diagnostic is injected. The file,
    // source identity, call range, lowerings, compiler and region discovery
    // are real. Ordinary-path controls above cover a real selector rejection.
    use crate::selector_compiler::SelectorIncompleteCause;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use brokk_bifrost_rql_api::structural::results::{
        CodeQueryDiagnosticCode, Incompleteness, UndecidedCallSite, UndecidedCallSites,
    };

    for (same_file, terminal, unattributed) in [
        (false, true, false),
        (true, true, false),
        (true, false, false),
        (false, true, true),
    ] {
        let project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[package]\nname=\"regional-injected\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file(
            "src/lib.rs",
            if same_file { "mod rejected;\n" } else { "mod rejected;\nfn closed(regional_input: i32) {}\n" },
        )
        .file(
            "src/rejected.rs",
            if !terminal { "fn marker(_: i32) {}\nfn rejected(regional_input: i32) { marker(1); }\n" } else if same_file { "fn marker(_: i32) {}\nfn rejected() { marker(1); }\nfn closed(regional_input: i32) {}\n" } else { "fn marker(_: i32) {}\nfn rejected() { marker(1); }\n" },
        )
        .file(
            "regional_injected.py",
            "def take(wanted):\n    pass\n\ndef open_root():\n    take(1)\n",
        )
        .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let text = r#"(policy :schema-version 1 :id "test.regional-injected" :name "Injected native rejection"
      :message "synthetic flow" :severity warning
      :analysis (analysis :type taint :mode may
        :sources (endpoint-set :entries [
          (source :id input :display-name "input" :categories [input.user]
            :selector (rql :schema-version 1 (language rust (parameter :name "regional_input")))
            :bind matched-value :labels [untrusted])])
        :sinks (endpoint-set :entries [
          (sink :id output :display-name "output" :categories [data.sensitive]
            :selector (rql :schema-version 1 (language python (call :callee (name "take"))))
            :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
        let mut registry = crate::registry::test_registry_for_workspace(project.root());
        let policy = registry
            .register_policy_bytes(
                PolicySourceIdentity::new("test:regional-injected.rqlp"),
                text.as_bytes(),
            )
            .expect("register policy");
        let spec = policy.resolved_taint().expect("taint policy");
        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut compiler = TaintPolicyCompiler::new(
            &workspace,
            &flow,
            None,
            CodeQueryExecutionLimits::default(),
            64,
            &cancellation,
        );
        let file = ProjectFile::new(project.root(), "src/rejected.rs");
        let artifact = compiler
            .selectors
            .materialize(&file)
            .expect("materialize real rejected file");
        let (procedure, call) = artifact
            .procedures()
            .iter()
            .find_map(|p| p.call_sites().first().map(|call| (p, call)))
            .expect("real call");
        let span = procedure
            .source_mapping(call.source)
            .unwrap()
            .locator
            .anchor()
            .span();
        let expected_owner = artifact
            .procedure_handle(procedure.id())
            .unwrap()
            .durable_key();
        let site = UndecidedCallSite {
            file,
            source_identity: Some(artifact.key().revision().content()),
            call_range: (span.start_byte() as usize, span.end_byte() as usize),
            actual_range: None,
            actual_id: None,
        };
        let memory = ExecutionMemoryBudget::unlimited();
        let witnesses = UndecidedCallSites::freeze(
            [site].into_iter().collect(),
            false,
            memory.try_reserve(1024).unwrap(),
            memory,
        );
        let gap = IncompleteTaintSelector {
            effect: TaintSelectorEffect::FindingReducing,
            path: crate::PolicySelectorPath::new("/analysis/sources/entries/input/selector")
                .unwrap(),
            message: "injected native selector rejection".to_owned(),
            original_diagnostic_messages: Default::default(),
            discovery: Vec::new(),
            refusal_subjects: Vec::new(),
            has_non_utf8_refusal: false,
            has_unattributed_withheld_rows: unattributed,
            metadata_reservation: None,
            gap_sites: None,
            refusal_reason: String::new(),
            truncated: false,
            typed_causes: vec![SelectorIncompleteCause {
                code: CodeQueryDiagnosticCode::CallBindingSelectorRejected,
                incompleteness: Incompleteness::Content,
                undecided_call_sites: witnesses,
                terminal_withheld_rows_path: terminal.then(|| "src/rejected.rs".into()),
            }]
            .into(),
            incompleteness: vec![Incompleteness::Content],
        };
        let refusals = compiler
            .selector_call_refusals(std::slice::from_ref(&gap))
            .expect("optional mapping is admitted");
        let [refusal] = refusals.as_slice() else {
            panic!("one refusal")
        };
        if terminal {
            let [site] = refusal.sites.as_slice() else {
                panic!("one exact native refusal")
            };
            assert!(
                site.refusal.procedures.contains(&expected_owner),
                "real owner must bind"
            );
            if unattributed {
                assert!(
                    matches!(refusal.owners, super::super::SelectorCallOwners::Unknown),
                    "an independent lost row prevents aggregate localization"
                );
            }
        } else {
            assert!(matches!(
                refusal.owners,
                super::super::SelectorCallOwners::Unknown
            ));
            assert!(
                refusal.sites.is_empty(),
                "upstream witness cannot identify downstream endpoint"
            );
        }
        drop(refusals);
        compiler
            .selectors
            .extend_incomplete_taint_selectors(vec![gap]);
        let compiled = compiler
            .compile(policy, spec, None)
            .unwrap_or_else(|failure| panic!("compile: {:?}", failure.error));
        let TaintPolicyCompilation::Plans {
            roots,
            selector_gap_scope,
            incomplete_selectors,
            work,
            refusals,
            authored_selector_summary,
            ..
        } = compiled
        else {
            panic!("expected plans")
        };
        assert_eq!(incomplete_selectors.len(), 1);
        assert!(
            roots.iter().any(|root| !root.sources.is_empty()),
            "valid source must survive, including in upstream owner"
        );
        if terminal && !unattributed {
            assert!(
                roots
                    .iter()
                    .any(|root| root.fallback_isolation_certified
                        && !root.selector_gap_affects_region),
                "closed sibling must be certified"
            );
        } else {
            assert!(
                selector_gap_scope.is_none(),
                "nonlocal downstream result must remain global"
            );
            assert!(roots.iter().all(|root| root.selector_gap_affects_region));
        }
        let mut payload = super::super::compiled_payload(
            &policy.definition().metadata.id,
            work,
            refusals,
            None,
            authored_selector_summary,
            incomplete_selectors,
            Vec::new(),
            |path| path.to_string(),
            PolicyBudget::default().max_related_locations_per_finding(),
        );
        if !terminal || unattributed {
            assert!(matches!(
                payload.completion,
                PolicyRunCompletion::Inconclusive {
                    scope: InconclusiveScope::Run,
                    ..
                }
            ));
            continue;
        }
        let Some(scope) = selector_gap_scope else {
            panic!("expected localized injected selector scope")
        };
        if let PolicyRunCompletion::Inconclusive { reasons, .. } = &payload.completion {
            payload.completion =
                PolicyRunCompletion::inconclusive_in(reasons.clone(), scope).unwrap();
        } else {
            panic!(
                "injected rejection must remain inconclusive: {:?}",
                payload.completion
            );
        }
        match payload.completion {
            PolicyRunCompletion::Inconclusive {
                scope:
                    InconclusiveScope::Files {
                        files,
                        truncated: false,
                    },
                ..
            } => {
                assert!(
                    files.iter().any(|path| path == "src/rejected.rs"),
                    "{files:?}"
                );
                assert!(
                    !files.iter().any(|path| path == "src/lib.rs"),
                    "closed sibling excluded: {files:?}"
                );
            }
            other => panic!("expected localized injected selector scope, got {other:?}"),
        }
    }
}

#[test]
fn same_owner_undecided_call_preserves_the_definite_flow() {
    // A real rejected call-binding candidate and a real, independent
    // source-to-sink flow belong to the same procedure. The latter must still
    // be solved even though the selector keeps the policy incomplete.
    let project = InlineTestProject::with_language(Language::Python)
        .file("regional_same_owner.py", "def regional_source():\n    return 1\n\ndef take(wanted):\n    pass\n\ndef probe(target):\n    take(regional_source())\n    target(11, 22)\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let text = r#"(policy :schema-version 1 :id "test.regional-same-owner" :name "Same owner"
      :message "synthetic flow" :severity warning
      :analysis (analysis :type taint :mode may
        :call-modeling (call-modeling :unmodeled optimistic)
        :sources (endpoint-set :entries [
          (source :id input :display-name "input" :categories [input.user]
            :selector (rql :schema-version 1 (language python (call :callee (name "regional_source"))))
            :bind return-value :labels [untrusted])])
        :sinks (endpoint-set :entries [
          (sink :id output :display-name "output" :categories [data.sensitive]
            :selector (rql :schema-version 1
              (call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call))))))
            :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
    let options =
        PolicyEvaluationOptions::new(PolicyEvaluationDate::from_ymd(2026, 11, 1).unwrap());
    let (outcome, owner_attempts, mapping_attempts) =
        super::super::with_zero_optional_owner_index_budget_details_for_test(|| {
            evaluate_policy_source(
                project.root(),
                PolicySourceIdentity::new("test:regional-same-owner.rqlp"),
                text,
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::new(),
                &options,
                None,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
        });
    assert_eq!(
        (owner_attempts, mapping_attempts),
        (0, 0),
        "covering flow must not request optional localization"
    );
    let outcome = outcome.expect("evaluate policy");
    let [run] = outcome.report().runs() else {
        panic!("one run")
    };
    assert_scope_covers(run.completion(), &["regional_same_owner.py"]);
    let [finding] = run.findings() else {
        panic!("the specific source-to-sink flow must survive: {run:#?}")
    };
    assert_eq!(finding.primary().path(), "regional_same_owner.py");
    assert_eq!(
        finding.certainty(),
        &crate::finding::FindingCertainty::Definite,
        "{finding:#?}"
    );
    assert!(
        run.diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.message().contains("undecided")),
        "the call-binding rejection must remain diagnosed: {:?}",
        run.diagnostics()
    );
}

#[test]
fn optional_index_zero_budget_does_not_block_a_covering_finding() {
    let ((completion, findings, diagnostics), attempts) =
        super::super::with_zero_optional_owner_index_budget_for_test(|| {
            evaluate(
                &[("regional_covering.py", PYTHON_FLOW)],
                Language::Python,
                &policy("python", ""),
            )
        });
    assert_eq!(completion, PolicyRunCompletion::Complete, "{diagnostics:?}");
    assert_eq!(findings, 1, "covering flow survives: {diagnostics:?}");
    assert_eq!(
        attempts, 0,
        "covering discovery never asks for optional index admission"
    );
}

#[test]
fn optional_index_real_denial_keeps_disconnected_endpoints_incomplete() {
    let text = r#"(policy :schema-version 1 :id "test.regional-index-denied" :name "Index denied"
      :message "synthetic flow" :severity warning
      :analysis (analysis :type taint :mode may
        :sources (endpoint-set :entries [
          (source :id input :display-name "input" :categories [input.user]
            :selector (rql :schema-version 1 (language rust (parameter :name "regional_input")))
            :bind matched-value :labels [untrusted])])
        :sinks (endpoint-set :entries [
          (sink :id output :display-name "output" :categories [data.sensitive]
            :selector (rql :schema-version 1 (language rust (parameter :name "regional_output")))
            :dangerous-operand matched-value :accepts [untrusted])])))"#;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"regional-denied\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "fn left(regional_input: i32) {}\nfn right(regional_output: i32) {}\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let mut registry = crate::registry::test_registry_for_workspace(project.root());
    let policy = registry
        .register_policy_bytes(
            PolicySourceIdentity::new("test:regional-denied.rqlp"),
            text.as_bytes(),
        )
        .unwrap();
    let spec = policy.resolved_taint().unwrap();
    let cancellation = CancellationToken::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let ((compiled, attempts), reads) =
        brokk_bifrost_analysis::analyzer::capture_query_reads(workspace.analyzer(), || {
            super::super::with_zero_optional_owner_index_budget_for_test(|| {
                super::super::with_icfg_taint_engine_for_test(|| {
                    TaintPolicyCompiler::new(
                        &workspace,
                        &flow,
                        None,
                        CodeQueryExecutionLimits::default(),
                        64,
                        &cancellation,
                    )
                    .compile(policy, spec, None)
                })
            })
        });
    assert!(
        attempts > 0,
        "the eligible fallback must attempt the real denied grant"
    );
    assert!(
        reads.execution_dependences() > 0,
        "denial must mark execution dependence: {reads:?}"
    );
    assert!(
        reads.budget_dependences() > 0,
        "denial must mark budget dependence: {reads:?}"
    );
    assert!(
        reads.reuse_refused(),
        "denied proof must not be reused: {reads:?}"
    );
    let TaintPolicyCompilation::Plans {
        roots, mut work, ..
    } = compiled
        .unwrap_or_else(|failure| panic!("denial must not abort compilation: {:?}", failure.error))
    else {
        panic!("expected retained plans")
    };
    assert!(
        roots.iter().any(|root| !root.sources.is_empty()),
        "source remains bound"
    );
    assert!(
        roots.iter().any(|root| !root.sinks.is_empty()),
        "sink remains bound"
    );
    assert!(
        roots.iter().all(|root| !root.fallback_isolation_certified),
        "denied proof stays uncertified"
    );
    assert!(
        work.take_budget_refusals()
            .iter()
            .any(|lane| lane == "policy/optional_proof"),
        "proof denial must expose its work-budget lane"
    );
    let options =
        PolicyEvaluationOptions::new(PolicyEvaluationDate::from_ymd(2026, 11, 1).unwrap());
    let (outcome, attempts) = super::super::with_zero_optional_owner_index_budget_for_test(|| {
        super::super::with_icfg_taint_engine_for_test(|| {
            evaluate_policy_source(
                project.root(),
                PolicySourceIdentity::new("test:regional-denied-run.rqlp"),
                text,
                &workspace,
                &flow,
                &options,
                None,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
        })
    });
    assert!(attempts > 0);
    let outcome = outcome.expect("denial must not fail the run");
    let [run] = outcome.report().runs() else {
        panic!("one run")
    };
    assert!(
        matches!(run.completion(), PolicyRunCompletion::Inconclusive { .. }),
        "{run:#?}"
    );
    assert!(run.findings().is_empty());
}

#[test]
fn repeated_metric_increments_keep_preexisting_budget_refusals() {
    let mut work = PolicyWorkReport::default();
    work.record_budget_refusal("semantic/materialized_files");
    work.add_omitted_findings(3);
    work.add_retention_omitted_findings_for_dimension("policy/first", 2);
    work.add_retention_omitted_findings_for_dimension("policy/second", 4);
    super::super::increment_work_metric(&mut work, "taint.first", PolicyWorkUnit::Count, 1)
        .unwrap();
    super::super::increment_work_metric(&mut work, "taint.second", PolicyWorkUnit::Count, 1)
        .unwrap();
    assert_eq!(work.semantic_omitted_findings_lower_bound(), 3);
    assert_eq!(work.retention_omitted_findings_lower_bound(), 6);
    assert_eq!(
        work.retention_omitted_findings_by_dimension()
            .get("policy/first"),
        Some(&2)
    );
    assert_eq!(
        work.retention_omitted_findings_by_dimension()
            .get("policy/second"),
        Some(&4)
    );
    let before_failure = work.clone();
    assert!(super::super::increment_work_metric(&mut work, "", PolicyWorkUnit::Count, 1).is_err());
    assert_eq!(
        work, before_failure,
        "failed metric must preserve all accounting"
    );
    assert_eq!(work.take_budget_refusals(), ["semantic/materialized_files"]);
}

#[test]
fn isolation_requires_complete_snapshot_and_binding_status() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        SemanticBudgetDimension, SemanticBudgetExceeded, SemanticCapability,
    };
    use brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus;
    assert!(super::super::isolation_input_status_complete(
        SemanticInputStatus::Complete
    ));
    for status in [
        SemanticInputStatus::Ambiguous,
        SemanticInputStatus::Unknown,
        SemanticInputStatus::Unsupported {
            capability: SemanticCapability::Calls,
        },
        SemanticInputStatus::Unproven,
        SemanticInputStatus::ExceededBudget {
            exceeded: SemanticBudgetExceeded::new(SemanticBudgetDimension::Procedures, 1, 2),
        },
        SemanticInputStatus::Cancelled,
    ] {
        assert!(
            !super::super::isolation_input_status_complete(status),
            "partial inputs cannot certify isolation: {status:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17330: configured result caps on conditional sanitizers were discarded"
)]
fn configured_cap_on_kill_selectors_is_visible_and_downgrades() {
    use super::super::{ProductionTaintPolicyEvaluator, with_icfg_taint_engine_for_test};
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationRead, SemanticModelInput, SemanticModelOverlayStatus,
    };
    let source = "def regional_source():\n    return 1\ndef regional_sink(value):\n    pass\ndef clean(value):\n    return value\ndef run():\n    clean(1)\n    clean(2)\n    regional_sink(regional_source())\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("cap.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let budget = PolicyBudget::builder()
        .with_max_selector_results(1)
        .unwrap()
        .build()
        .unwrap();
    let selector = r#"(language python (call :callee (name "clean")))"#;
    for clause in [
        format!(
            r#"(sanitizer :id clean :selector (rql :schema-version 1 {selector}) :input (argument :index 0) :output return-value :removes [untrusted])"#
        ),
        format!(
            r#"(sanitizer :id clean :selector (rql :schema-version 1 {selector}) :when (result true) :sanitizes (argument :index 0) :removes [untrusted])"#
        ),
    ] {
        let text = policy("python", "").replacen(
            ":sinks",
            &format!(":sanitizers (endpoint-set :entries [{clause}]) :sinks"),
            1,
        );
        let registry = super::registry_for(&text);
        let evaluator = with_icfg_taint_engine_for_test(|| {
            ProductionTaintPolicyEvaluator::prepare(
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                registry.policies(),
                &workspace,
                Ok(SemanticModelInput::Activation(
                    SemanticModelActivationRead::for_test(
                        None,
                        SemanticModelOverlayStatus::NoModels,
                    ),
                )),
                None,
                &budget,
            )
        });
        let payloads = evaluator.prepared.lock().unwrap();
        let [(_, payload)] = payloads.iter().collect::<Vec<_>>()[..] else {
            panic!("one policy")
        };
        assert!(
            matches!(&payload.completion, PolicyRunCompletion::Inconclusive { reasons, .. } if reasons == &[crate::finding::PolicyIncompleteReason::PartialDiscovery]),
            "both selector roles keep the regular configured-cap reason: {:?}",
            payload.completion
        );
        let diagnostic = format!("{:?}", payload.diagnostics);
        assert!(
            diagnostic.contains("result_limit_reached"),
            "selector must reach its result cap: {diagnostic}"
        );
        let [projection] = payload.projections.as_slice() else {
            panic!("one projected flow")
        };
        let [pair] = projection.pairs.as_slice() else {
            panic!("one source pair")
        };
        assert!(
            serde_json::to_string(&pair.report.certainty)
                .unwrap()
                .contains("taint-kill-selector-incomplete")
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17330: shared batches imported another policy's kill-selector gap"
)]
fn issue_17330_shared_batch_certainty_is_per_policy() {
    use super::super::{ProductionTaintPolicyEvaluator, with_icfg_taint_engine_for_test};
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationRead, SemanticModelInput, SemanticModelOverlayStatus,
    };
    let project = InlineTestProject::with_language(Language::Python)
        .file("batch.py", "def regional_source():\n    return 1\ndef regional_sink(v):\n    pass\ndef clean(v):\n    return v\ndef uncertain(target):\n    target(11, 22)\ndef run():\n    clean(1)\n    clean(2)\n    regional_sink(regional_source())\n").build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let plain = policy("python", "");
    let gap = plain.replace("test.regional-controls", "test.gap").replacen(":sinks", r#":sanitizers (endpoint-set :entries [(sanitizer :id clean :selector (rql :schema-version 1 (call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call)))))) :input (argument :index 0) :output return-value :removes [untrusted])]) :sinks"#, 1);
    let registry = super::registry_for_sources(&[("plain.rqlp", &plain), ("gap.rqlp", &gap)]);
    let budget = PolicyBudget::default();
    let evaluator = with_icfg_taint_engine_for_test(|| {
        ProductionTaintPolicyEvaluator::prepare(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            registry.policies(),
            &workspace,
            Ok(SemanticModelInput::Activation(
                SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels),
            )),
            None,
            &budget,
        )
    });
    let payloads = evaluator.prepared.lock().unwrap();
    assert_eq!(payloads.len(), 2);
    for (id, payload) in payloads.iter() {
        assert!(
            payload
                .work
                .metrics()
                .iter()
                .any(|m| m.name() == "taint.propagation_shared_memberships" && m.value() > 0),
            "policies must share a solve: {:?}",
            payload.work
        );
        let certainties = payload
            .projections
            .iter()
            .flat_map(|p| &p.pairs)
            .map(|pair| serde_json::to_string(&pair.report.certainty).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(certainties.len(), 1);
        assert_eq!(
            certainties[0].contains("taint-kill-selector-incomplete"),
            id.as_str() == "test.gap",
            "{id}: {certainties:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17330: payload-free constants were ProvenFalse and declines affected unrelated labels"
)]
fn issue_17330_named_constant_and_decline_labels() {
    use super::super::{ProductionTaintPolicyEvaluator, with_icfg_taint_engine_for_test};
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationRead, SemanticModelInput, SemanticModelOverlayStatus,
    };
    let template = crate::taint_kill_selector_test_fixtures::CONDITIONAL_PROVEN_FALSE_POLICY;
    for operand in ["OK", "false"] {
        {
            let project = InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", "[package]\nname=\"decline-labels\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")
                .file("src/lib.rs", format!("const OK: bool = true;\nfn regional_source() -> &'static str {{ \"input\" }}\nfn regional_sink(_: &str) {{}}\nfn other_sink(_: &str) {{}}\nfn check(_: &str, _: bool) -> bool {{ true }}\npub fn run() {{ let v: &str = regional_source(); if check(v, {operand}) {{ regional_sink(v); other_sink(v); }} }}\n")).build();
            let workspace = project.workspace_analyzer(AnalyzerConfig {
                parallelism: Some(1),
                ..AnalyzerConfig::default()
            });
            crate::test_support::ensure_test_semantic_ir(&workspace);
            let text = template.replace(":labels [untrusted]", ":labels [untrusted other]").replace(":sinks (endpoint-set :entries [", r#":sinks (endpoint-set :entries [(sink :id other :display-name "other" :categories [data.sensitive] :selector (rql :schema-version 1 (language rust (call :callee (name "other_sink")))) :dangerous-operand (argument :index 0) :accepts [other]) "#);
            let registry = super::registry_for(&text);
            let budget = PolicyBudget::default();
            let prepare = || {
                ProductionTaintPolicyEvaluator::prepare(
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    registry.policies(),
                    &workspace,
                    Ok(SemanticModelInput::Activation(
                        SemanticModelActivationRead::for_test(
                            None,
                            SemanticModelOverlayStatus::NoModels,
                        ),
                    )),
                    None,
                    &budget,
                )
            };
            let evaluator = with_icfg_taint_engine_for_test(prepare);
            let payloads = evaluator.prepared.lock().unwrap();
            let certainties = payloads
                .values()
                .flat_map(|payload| &payload.projections)
                .flat_map(|projection| &projection.pairs)
                .map(|pair| serde_json::to_string(&pair.report.certainty).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(certainties.len(), 2, "{operand}: {certainties:?}");
            assert_eq!(
                certainties
                    .iter()
                    .filter(|c| c.contains("taint-sanitizer-proof-unproven"))
                    .count(),
                usize::from(operand == "OK"),
                "{operand}: {certainties:?}"
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17330: sink labels hid an Unproven sanitizer before a relabeling transform"
)]
fn issue_17330_decline_before_relabeling_transform() {
    use super::super::{ProductionTaintPolicyEvaluator, with_icfg_taint_engine_for_test};
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationRead, SemanticModelInput, SemanticModelOverlayStatus,
    };
    let template = crate::taint_kill_selector_test_fixtures::CONDITIONAL_PROVEN_FALSE_POLICY;
    let text = template.replace("[untrusted]", "[raw]").replace(":accepts [raw]", ":accepts [derived]").replacen(":sinks", r#":transforms (endpoint-set :entries [(transform :id relabel :selector (rql :schema-version 1 (language rust (call :callee (name "convert")))) :input (argument :index 0) :output return-value :removes [raw] :adds [derived])]) :sinks"#, 1);
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname=\"relabel-decline\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")
        .file("src/lib.rs", "const OK: bool = true;\nfn regional_source() -> &'static str { \"input\" }\nfn regional_sink(_: &str) {}\nfn check(_: &str, _: bool) -> bool { true }\nfn convert(v: &str) -> &str { v }\npub fn run() { let v: &str = regional_source(); if check(v, OK) { regional_sink(convert(v)); } }\n").build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let registry = super::registry_for(&text);
    let evaluator = with_icfg_taint_engine_for_test(|| {
        ProductionTaintPolicyEvaluator::prepare(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            registry.policies(),
            &workspace,
            Ok(SemanticModelInput::Activation(
                SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels),
            )),
            None,
            &PolicyBudget::default(),
        )
    });
    let payloads = evaluator.prepared.lock().unwrap();
    let pairs = payloads
        .values()
        .flat_map(|payload| &payload.projections)
        .flat_map(|projection| &projection.pairs)
        .collect::<Vec<_>>();
    assert_eq!(pairs.len(), 1);
    let certainty = serde_json::to_string(&pairs[0].report.certainty).unwrap();
    assert!(
        certainty.contains("taint-sanitizer-proof-unproven"),
        "{certainty}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17330: a guard proof decline contaminated flows bypassing the guard via selector gaps"
)]
fn issue_17330_guard_proof_decline_only_affects_crossing_flow() {
    // A bypass inside guarded() is conservatively Possible: guard proof
    // declines use procedure crossing because witnesses omit identity CFG steps.
    let policy = super::authored_guard_policy(
        r#"(call-guard :selector (rql :schema-version 1 (language rust (call :callee (name "allowed")))) :operand (argument :index 0))"#,
        true,
    );
    let source = "static mut VALUE: usize = 42;\nfn source() -> &'static mut usize { unsafe { &mut VALUE } }\nfn allowed(n: &usize) -> bool { *n == 42 }\nfn touch(n: &mut usize) { *n = 100; }\nfn sink(_: &usize) {}\npub fn guarded() { let n: &mut usize = source(); if allowed(n) { touch(n); sink(n); } }\n pub fn bypass() { let n: &mut usize = source(); sink(n); }\n";
    for run in super::engine_runs_in_context(&policy, source, "optimistic", true) {
        assert_eq!(run.2.len(), 2, "{run:#?}");
        let certainties = run
            .2
            .iter()
            .map(|(_, certainty, _)| serde_json::to_string(certainty).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            certainties
                .iter()
                .filter(|c| c.contains("taint-sanitizer-proof-unproven"))
                .count(),
            1,
            "{run:#?}"
        );
        assert!(
            certainties
                .iter()
                .all(|c| !c.contains("taint-kill-selector-incomplete")),
            "{run:#?}"
        );
    }
}
