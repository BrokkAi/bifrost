//! A failure that removes evidence must leave a gap on every endpoint side it
//! can hide, so an empty side is never "proven" empty over a lost file (#12571).
use super::*;
use crate::taint_policy::PolicyChangedFile;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus;

// The rejection registry is process-wide and tests run in parallel, so each
// test names its own files.
const PROBE: &str = "fn source_12571() -> i32 { 1 }\n\
                     fn sink_12571(_: i32) {}\n\
                     fn main() { sink_12571(source_12571()); }\n";
const SOURCES_PATH: &str = "/analysis/sources/entries/input/selector";
const SINKS_PATH: &str = "/analysis/sinks/entries/out/selector";

/// A policy whose sink selector needs the semantic provider (`call-bindings`)
/// and whose source selector names `source`.
fn policy(source: &str, sink: &str) -> String {
    format!(
        r#"(policy :schema-version 1 :id "test.issue-12571" :name "Empty selection"
          :message "tainted data reached sink" :severity warning
          :analysis (analysis :type taint :mode may
            :call-modeling (call-modeling :unmodeled optimistic)
            :sources (endpoint-set :entries [
              (source :id input :display-name "input" :categories [input.user]
                :selector (rql :schema-version 1 (language rust (call :callee (name "{source}"))))
                :bind return-value :labels [attacker-controlled])])
            :sinks (endpoint-set :entries [
              (sink :id out :display-name "out" :categories [data.sensitive]
                :selector (rql :schema-version 1 (language rust
                  (call-argument :formal-index 0
                    (call-bindings (call-shape (call :callee (name "{sink}")))))))
                :dangerous-operand (argument :index 0) :accepts [attacker-controlled])])))"#
    )
}

#[derive(Clone, Copy, Debug)]
enum Engine {
    Composition,
    Icfg,
}

struct Outcome {
    completion: PolicyRunCompletion,
    findings: usize,
    /// The file and certainty of each finding, in path order.
    sites: Vec<(String, crate::FindingCertainty)>,
    diagnostics: Vec<PolicyDiagnostic>,
    causes: serde_json::Value,
}

impl Outcome {
    fn messages(&self) -> Vec<&str> {
        self.diagnostics
            .iter()
            .map(PolicyDiagnostic::message)
            .collect()
    }

    fn mentions(&self, path: &str) -> bool {
        self.messages().iter().any(|message| message.contains(path))
    }

    fn run_incomplete_mentions(&self, path: &str) -> bool {
        self.diagnostics.iter().any(|diagnostic| {
            diagnostic.impact() == PolicyDiagnosticImpact::RunIncomplete
                && diagnostic.message().contains(path)
        })
    }

    fn assert_inconclusive(&self) {
        assert!(
            matches!(self.completion, PolicyRunCompletion::Inconclusive { .. }),
            "{:?} {:?}",
            self.completion,
            self.messages()
        );
    }
}

fn run(files: &[(&str, &str)], policy_text: &str) -> Outcome {
    let (_project, analyzer) = fixture(files);
    evaluate(&analyzer, policy_text, Engine::Composition, None)
}

fn fixture(files: &[(&str, &str)]) -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
    let project = files
        .iter()
        .fold(
            InlineTestProject::with_language(Language::Rust).file(
                "Cargo.toml",
                "[package]\nname=\"probe12571\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            |project, (path, source)| project.file(*path, *source),
        )
        .build();
    let analyzer = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    (project, analyzer)
}

fn evaluate(
    analyzer: &WorkspaceAnalyzer,
    policy_text: &str,
    engine: Engine,
    changed: Option<&[PolicyChangedFile]>,
) -> Outcome {
    let registry = registry_for(policy_text);
    let budget = PolicyBudget::builder().build().expect("default budget");
    let prepare = || {
        ProductionTaintPolicyEvaluator::prepare_in_range(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            registry.policies(),
            analyzer,
            Ok(SemanticModelInput::Activation(
                SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels),
            )),
            None,
            &budget,
            None,
            &crate::coordinator::PolicyDeadlines::default(),
            changed,
            None,
            None,
        )
    };
    let evaluator = match engine {
        Engine::Composition => super::super::with_composition_taint_engine_for_test(prepare),
        Engine::Icfg => super::super::with_icfg_taint_engine_for_test(prepare),
    };
    let payloads = evaluator.prepared.lock().expect("prepared payloads");
    let [(_, payload)] = payloads.iter().collect::<Vec<_>>()[..] else {
        panic!("one taint policy produces one payload");
    };
    let mut sites = payload
        .projections
        .iter()
        .flat_map(|finding| &finding.pairs)
        .map(|pair| {
            (
                pair.report.primary.path().to_owned(),
                pair.report.certainty.clone(),
            )
        })
        .collect::<Vec<_>>();
    sites.sort_by(|left, right| left.0.cmp(&right.0));
    Outcome {
        sites,
        completion: payload.completion.clone(),
        findings: payload.projections.len(),
        diagnostics: payload.diagnostics.iter().cloned().collect(),
        causes: serde_json::to_value(payload.diagnostics.causes()).expect("causes serialize"),
    }
}

#[test]
fn the_fixture_flows_when_nothing_fails() {
    let outcome = run(
        &[("src/bin/flows_12571.rs", PROBE)],
        &policy("source_12571", "sink_12571"),
    );
    assert_eq!(outcome.findings, 1, "{:?}", outcome.messages());
    assert_eq!(outcome.completion, PolicyRunCompletion::Complete);
}

#[test]
fn a_selection_that_binds_nothing_is_complete_and_says_so() {
    let outcome = run(
        &[("src/bin/empty_12571.rs", PROBE)],
        &policy("never_12571", "never_sink_12571"),
    );
    assert_eq!(outcome.completion, PolicyRunCompletion::Complete);
    assert_eq!(outcome.findings, 0);
    assert!(
        outcome.messages().iter().any(|m| m.contains("bound no")),
        "{:?}",
        outcome.messages()
    );
}

#[test]
#[hardwon(
    "#12571: a rejected file hid every sink, so the never-run source side counted as empty and the sink gap was cleared"
)]
#[hardwon("#13215: a provider failure hiding an empty role was treated as a clean advisory")]
fn a_rejected_file_that_hid_every_sink_is_inconclusive_with_both_sides_diagnosed() {
    // The source selector matches nothing and is active; the only sink calls
    // sit in the file whose artifact the validator rejects.
    let rejected = "src/bin/hidden_12571.rs";
    let _rejection =
        brokk_bifrost_analysis::analyzer::semantic::reject_artifacts_at_path_for_test(rejected);
    let outcome = run(&[(rejected, PROBE)], &policy("never_12571", "sink_12571"));
    outcome.assert_inconclusive();
    assert!(
        matches!(&outcome.completion, PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&crate::PolicyIncompleteReason::PartialDiscovery))
    );
    assert_eq!(outcome.findings, 0);
    assert!(
        outcome.run_incomplete_mentions(SINKS_PATH),
        "the selector that ran records the failure: {:?}",
        outcome.messages()
    );
    assert!(
        outcome.run_incomplete_mentions(SOURCES_PATH),
        "the failure can hide a source too: {:?}",
        outcome.messages()
    );
    // The propagated gap carries the origin's typed cause and class exactly.
    let causes = outcome.causes.as_array().expect("causes are a list");
    let provider: Vec<_> = causes
        .iter()
        .filter(|cause| cause["code"] == "evaluation_failure")
        .map(|cause| cause["execution_cause"].clone())
        .collect();
    assert!(
        !provider.is_empty()
            && provider
                .iter()
                .all(|cause| cause == &serde_json::json!("provider")),
        "{:?}",
        outcome.causes
    );
}

#[test]
fn sinks_that_survive_leave_the_plans_arm_without_propagated_source_gaps() {
    // The rejected file holds a sink call with no source; the intact file holds
    // the source and a sink call. Sinks and sources both bind, so the compile
    // produces plans and the failure's own gap alone makes the run inconclusive.
    let rejected = "src/bin/lost_sink_12571.rs";
    let _rejection =
        brokk_bifrost_analysis::analyzer::semantic::reject_artifacts_at_path_for_test(rejected);
    let outcome = run(
        &[
            (
                rejected,
                "fn sink_12571(_: i32) {}\nfn main() { sink_12571(2); }\n",
            ),
            ("src/bin/kept_12571.rs", PROBE),
        ],
        &policy("source_12571", "sink_12571"),
    );
    outcome.assert_inconclusive();
    assert_eq!(outcome.findings, 1, "{:?}", outcome.messages());
    assert!(
        outcome.run_incomplete_mentions(SINKS_PATH),
        "{:?}",
        outcome.messages()
    );
    assert!(
        !outcome.mentions(SOURCES_PATH),
        "propagation applies only where a side is judged empty: {:?}",
        outcome.messages()
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "#14989: taint policy through mounted unmodeled external-crate call reports Incomplete with typed reason"
)]
#[test]
fn taint_policy_through_mounted_unmodeled_external_call_is_inconclusive() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"probe14989\"\nversion=\"0.1.0\"\nedition=\"2021\"\n\n[dependencies]\nserde_json = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            "use serde_json::to_value as external_call;\n\
             pub fn source_14989() -> i32 { 1 }\n\
             pub fn sink_14989(_: i32) {}\n\
             pub fn probe() { let v = external_call(source_14989()); sink_14989(v); }\n",
        )
        .build();
    let analyzer = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let policy_text = r#"(policy :schema-version 1 :id "test.issue-14989" :name "External boundary taint"
      :message "tainted data reached sink" :severity warning
      :analysis (analysis :type taint :mode may
        :sources (endpoint-set :entries [
          (source :id input :display-name "input" :categories [input.user]
            :selector (rql :schema-version 1 (language rust (call :callee (name "source_14989"))))
            :bind return-value :labels [attacker-controlled])])
        :sinks (endpoint-set :entries [
          (sink :id out :display-name "out" :categories [data.sensitive]
            :selector (rql :schema-version 1 (language rust
              (call-argument :formal-index 0
                (call-bindings (call-shape (call :callee (name "sink_14989")))))))
            :dangerous-operand (argument :index 0) :accepts [attacker-controlled])])))"#;
    let registry = registry_for(policy_text);
    let budget = PolicyBudget::builder().build().expect("default budget");
    let evaluator = super::super::with_composition_taint_engine_for_test(|| {
        ProductionTaintPolicyEvaluator::prepare(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            registry.policies(),
            &analyzer,
            Ok(SemanticModelInput::Activation(
                SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels),
            )),
            None,
            &budget,
        )
    });
    let payloads = evaluator.prepared.lock().expect("prepared payloads");
    let [(_, payload)] = payloads.iter().collect::<Vec<_>>()[..] else {
        panic!("one taint policy produces one payload");
    };
    assert!(
        matches!(payload.completion, PolicyRunCompletion::Inconclusive { .. }),
        "expected Inconclusive taint policy through unmodeled serde_json::to_value, got {:?} with diagnostics {:?}",
        payload.completion,
        payload.diagnostics
    );
    assert!(
        !payload.diagnostics.is_empty(),
        "expected typed diagnostic cause for unmodeled external call, got {:?}",
        payload.diagnostics
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "#14999: match policy over Rust call-sites-from :proof proven is Inconclusive on a consulted unresolved import and Complete on unrelated imports"
)]
#[test]
fn match_policy_consulted_rust_import_gap_is_inconclusive_without_poisoning_unrelated_calls() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"probe14999\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file("src/lib.rs", "pub mod caller;\npub mod de;\npub mod ser;\n")
        .file(
            "src/caller.rs",
            "use crate::missing::open_probe;\npub fn invoke() { open_probe(1); }\n",
        )
        .file(
            "src/ser.rs",
            "use self::fmt::Write;\npub fn serialize_marker() {}\n",
        )
        .file(
            "src/de.rs",
            "fn from_slice(_: &[u8]) {}\nfn finish_parse() {}\npub fn from_str(s: &str) { from_slice(s.as_bytes()); finish_parse(); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let flow_state = brokk_bifrost_flow::FlowWorkspaceState::new();
    let context = crate::evaluator::PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: workspace.analyzer(),
        workspace: Some(&workspace),
        flow_state: &flow_state,
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };

    let consulted_policy = registry_for(
        r#"(policy :schema-version 1 :id "test.issue-14999.consulted" :name "Consulted gap"
          :message "proven call" :severity warning
          :analysis (analysis :type match
            :selector (rql :schema-version 1
              (call-sites-from :proof proven
                (enclosing-decl (language rust (function (name "invoke"))))))))"#,
    );
    let mut budget = PolicyBudget::default();
    let consulted_run = crate::evaluator::DefaultPolicyEvaluator::new()
        .evaluate(
            consulted_policy.policies().next().unwrap(),
            &context,
            &mut budget,
        )
        .expect("evaluate consulted-gap match policy");
    assert!(
        matches!(
            consulted_run.completion(),
            PolicyRunCompletion::Inconclusive { .. }
        ),
        "consulted unresolved import must make match policy Inconclusive, got {:?} with diagnostics {:?}",
        consulted_run.completion(),
        consulted_run.diagnostics()
    );

    let control_policy = registry_for(
        r#"(policy :schema-version 1 :id "test.issue-14999.control" :name "Unrelated import control"
          :message "proven call" :severity warning
          :analysis (analysis :type match
            :selector (rql :schema-version 1
              (call-sites-from :proof proven
                (enclosing-decl (language rust (function (name "from_str"))))))))"#,
    );
    let mut control_budget = PolicyBudget::default();
    let control_run = crate::evaluator::DefaultPolicyEvaluator::new()
        .evaluate(
            control_policy.policies().next().unwrap(),
            &context,
            &mut control_budget,
        )
        .expect("evaluate unrelated-import control match policy");
    assert_eq!(
        control_run.completion(),
        &PolicyRunCompletion::Complete,
        "unrelated unresolved import in src/ser.rs must not poison from_str policy, got diagnostics {:?}",
        control_run.diagnostics()
    );
    assert_eq!(
        control_run.findings().len(),
        2,
        "expected both local proven calls in from_str"
    );
}

/// The intact file, whose finding no other file may take away (#22811).
const API: &str = "pub fn source_22811() -> i32 { 1 }\n\
                   pub fn sink_22811(_: i32) {}\n\
                   pub fn clean_22811(_: i32) -> i32 { 0 }\n";
const DIRECT: &str = "use crate::api::*;\npub fn direct() { sink_22811(source_22811()); }\n";
const INTACT: &str = "src/direct.rs";

/// A policy whose selectors match plain calls, with a sanitizer.
fn call_policy() -> String {
    let text = policy("source_22811", "sink_22811").replace(
        r#"(call-argument :formal-index 0
                    (call-bindings (call-shape (call :callee (name "sink_22811")))))"#,
        r#"(call :callee (name "sink_22811"))"#,
    );
    let sinks = "            :sinks (";
    assert!(text.contains(sinks));
    text.replace(
        sinks,
        &format!(
            r#"            :sanitizers (endpoint-set :entries [
              (sanitizer :id clean
                :selector (rql :schema-version 1 (language rust (call :callee (name "clean_22811"))))
                :input (argument :index 0) :output return-value :removes [attacker-controlled])])
{sinks}"#
        ),
    )
}

fn crate_with<'a>(
    lib: &'a str,
    others: &[(&'a str, &'a str)],
) -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
    let mut files = vec![("src/lib.rs", lib), ("src/api.rs", API), (INTACT, DIRECT)];
    files.extend_from_slice(others);
    fixture(&files)
}

fn definite(paths: &[&str]) -> Vec<(String, crate::FindingCertainty)> {
    paths
        .iter()
        .map(|path| ((*path).to_owned(), crate::FindingCertainty::Definite))
        .collect()
}

/// Evaluate the same crate twice: intact, and with every artifact of `bad`
/// refused by the validator, as it refuses a file the lowerer got wrong.
fn intact_and_refused(
    lib: &str,
    others: &[(&str, &str)],
    bad: &str,
    engine: Engine,
    changed: Option<&[&str]>,
) -> [Outcome; 2] {
    [false, true].map(|refused| {
        let _rejection = refused.then(|| {
            brokk_bifrost_analysis::analyzer::semantic::reject_artifacts_at_path_for_test(bad)
        });
        let (project, analyzer) = crate_with(lib, others);
        crate::test_support::ensure_test_semantic_ir(&analyzer);
        let changed = changed.map(|paths| {
            paths
                .iter()
                .map(|path| PolicyChangedFile {
                    file: ProjectFile::new(project.root().to_path_buf(), path),
                    hunks: None,
                })
                .collect::<Vec<_>>()
        });
        evaluate(&analyzer, &call_policy(), engine, changed.as_deref())
    })
}

#[test]
#[hardwon("#22811: one file that cannot be lowered lost the taint findings of every file")]
fn rows_in_a_file_that_cannot_be_lowered_leave_one_gap_and_keep_other_findings() {
    // Sources, sinks and sanitizers all match rows in the refused file.
    let rows = "use crate::api::*;\n\
                pub fn first() { sink_22811(source_22811()); }\n\
                pub fn second() { sink_22811(clean_22811(source_22811())); }\n\
                pub fn third() { clean_22811(source_22811()); }\n";
    for (engine, bad) in [
        (Engine::Composition, "src/rows_a_22811.rs"),
        (Engine::Icfg, "src/rows_b_22811.rs"),
    ] {
        let module = bad.trim_start_matches("src/").trim_end_matches(".rs");
        let lib = format!("pub mod api;\npub mod direct;\npub mod {module};\n");
        let [intact, refused] = intact_and_refused(&lib, &[(bad, rows)], bad, engine, None);
        assert_eq!(intact.sites, definite(&[INTACT, bad]), "{engine:?}");
        assert_eq!(intact.completion, PolicyRunCompletion::Complete);

        assert_eq!(refused.sites, definite(&[INTACT]), "{engine:?}");
        refused.assert_inconclusive();
        let naming = refused
            .messages()
            .into_iter()
            .filter(|message| message.contains(bad))
            .collect::<Vec<_>>();
        assert_eq!(naming.len(), 1, "one gap for all rows: {naming:?}");
        assert!(refused.run_incomplete_mentions(bad));
    }
}

#[test]
#[hardwon(
    "#22811: a call into a file that cannot be lowered lost the taint findings of every file"
)]
fn a_callee_that_cannot_be_lowered_is_an_open_boundary() {
    let via = |module: &str| {
        format!(
            "use crate::api::*;\nuse crate::{module}::*;\n\
             pub fn passes() {{ sink_22811(wrap(source_22811())); }}\n\
             pub fn cleans() {{ sink_22811(scrub(source_22811())); }}\n"
        )
    };
    let callee = "pub fn wrap(v: i32) -> i32 { v }\n\
                  pub fn scrub(v: i32) -> i32 { crate::api::clean_22811(v) }\n";
    for (engine, bad) in [
        (Engine::Composition, "src/callee_a_22811.rs"),
        (Engine::Icfg, "src/callee_b_22811.rs"),
    ] {
        let module = bad.trim_start_matches("src/").trim_end_matches(".rs");
        let lib = format!("pub mod api;\npub mod direct;\npub mod {module};\npub mod via;\n");
        let via = via(module);
        let [intact, refused] = intact_and_refused(
            &lib,
            &[(bad, callee), ("src/via.rs", via.as_str())],
            bad,
            engine,
            None,
        );
        assert_eq!(
            intact.sites,
            definite(&[INTACT, "src/via.rs"]),
            "{engine:?}"
        );
        // Neither the lost flow nor the lost sanitizer is guessed.
        assert_eq!(refused.sites, definite(&[INTACT]), "{engine:?}");
        refused.assert_inconclusive();
        assert!(
            refused.run_incomplete_mentions(bad),
            "{engine:?} {:?}",
            refused.messages()
        );
    }
}

#[test]
#[hardwon("#22811: a caller that cannot be lowered lost the taint findings of every file")]
fn a_caller_that_cannot_be_lowered_leaves_its_callee_open() {
    let bad = "src/glue_22811.rs";
    let [intact, refused] = intact_and_refused(
        "pub mod api;\npub mod direct;\npub mod get;\npub mod put;\npub mod glue_22811;\n",
        &[
            (
                "src/get.rs",
                "use crate::api::*;\npub fn get() -> i32 { source_22811() }\n",
            ),
            (
                "src/put.rs",
                "use crate::api::*;\npub fn put(v: i32) { sink_22811(v); }\n",
            ),
            (
                bad,
                "pub fn glue() { crate::put::put(crate::get::get()); }\n",
            ),
        ],
        bad,
        Engine::Composition,
        None,
    );
    assert_eq!(intact.sites, definite(&[INTACT, "src/put.rs"]));
    assert_eq!(refused.sites, definite(&[INTACT]));
    refused.assert_inconclusive();
    assert!(
        refused
            .messages()
            .iter()
            .any(|message| message.contains("src/put.rs") && message.contains(bad)),
        "{:?}",
        refused.messages()
    );
}

#[test]
#[hardwon("#22811: a changed file that cannot be lowered lost the findings of the whole change")]
fn a_changed_file_that_cannot_be_lowered_is_never_a_clean_change() {
    // The changed file has no selected row, so only the change scope reads it.
    // The ICFG engine then binds every sink again without that scope.
    for (engine, bad) in [
        (Engine::Composition, "src/plain_a_22811.rs"),
        (Engine::Icfg, "src/plain_b_22811.rs"),
    ] {
        let module = bad.trim_start_matches("src/").trim_end_matches(".rs");
        let lib = format!("pub mod api;\npub mod direct;\npub mod {module};\n");
        let [intact, refused] = intact_and_refused(
            &lib,
            &[(bad, "pub fn plain() {}\n")],
            bad,
            engine,
            Some(&[bad, INTACT]),
        );
        assert_eq!(intact.completion, PolicyRunCompletion::Complete);
        assert_eq!(intact.sites, definite(&[INTACT]), "{engine:?}");
        assert_eq!(refused.sites, definite(&[INTACT]), "{engine:?}");
        refused.assert_inconclusive();
        assert!(refused.run_incomplete_mentions(bad), "{engine:?}");
    }
}

const CPP_INTACT: &str = "const char* source_22811() { return \"x\"; }\n\
                          void sink_22811(const char* value) {}\n\
                          void direct() { sink_22811(source_22811()); }\n";
/// The C++ lowerer answers `Unknown` with no value for this file, because the
/// grammar cannot recover the class declaration.
const CPP_BAD: &str = "class EXPORT Foo : public Bar {\npublic:\n  Foo();\n\
                       \x20 void f() { sink_22811(source_22811()); }\n};\n";

fn cpp_with_bad_file() -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
    cpp_with(CPP_BAD)
}

fn cpp_analyzer(analyzer: &WorkspaceAnalyzer) -> &brokk_bifrost_cpp_analysis::CppAnalyzer {
    brokk_bifrost_analysis::analyzer::resolve_analyzer::<brokk_bifrost_cpp_analysis::CppAnalyzer>(
        analyzer.analyzer(),
    )
    .expect("C++ analyzer")
}

fn lowerings(analyzer: &WorkspaceAnalyzer, path: &str) -> u64 {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks;
    cpp_analyzer(analyzer)
        .inner()
        .semantic_materialization_census_for_test()
        .into_iter()
        .find(|(file, _)| file.as_str() == path)
        .map_or(0, |(_, census)| census.lowerings)
}

fn cpp_with(bad: &str) -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("intact.cpp", CPP_INTACT)
        .file("bad.cpp", bad)
        .build();
    let analyzer = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&analyzer);
    (project, analyzer)
}

fn assert_bad_cpp_file_leaves_a_gap(analyzer: &WorkspaceAnalyzer, engine: Engine) {
    let text = call_policy().replace("(language rust", "(language cpp");
    let outcome = evaluate(analyzer, &text, engine, None);
    assert_eq!(
        outcome.sites,
        definite(&["intact.cpp"]),
        "{engine:?}: {:?}",
        outcome.messages()
    );
    outcome.assert_inconclusive();
    assert!(outcome.run_incomplete_mentions("bad.cpp"), "{engine:?}");
}

#[test]
#[hardwon("#22811: a file whose lowerer returns no artifact lost the taint findings of every file")]
fn a_lowerer_without_an_artifact_leaves_a_gap() {
    let (_project, analyzer) = cpp_with_bad_file();
    assert_bad_cpp_file_leaves_a_gap(&analyzer, Engine::Icfg);
}

#[test]
#[hardwon("#22811: every selected row of a file without an artifact lowered the file again")]
fn the_rows_of_a_file_without_an_artifact_lower_it_once() {
    // The matched-value source has rows that never bind a call.
    let matched_value = call_policy()
        .replace("(language rust", "(language cpp")
        .replace(":bind return-value", ":bind matched-value");
    assert_ne!(
        matched_value,
        call_policy().replace("(language rust", "(language cpp")
    );
    for engine in [Engine::Composition, Engine::Icfg] {
        for text in [
            call_policy().replace("(language rust", "(language cpp"),
            matched_value.clone(),
        ] {
            let [one, many] = [1, 12].map(|calls| {
                let bad = CPP_BAD.replace(
                    "sink_22811(source_22811());",
                    &"sink_22811(source_22811()); ".repeat(calls),
                );
                let (_project, analyzer) = cpp_with(&bad);
                let before = lowerings(&analyzer, "bad.cpp");
                let outcome = evaluate(&analyzer, &text, engine, None);
                assert_eq!(outcome.sites, definite(&["intact.cpp"]), "{engine:?}");
                outcome.assert_inconclusive();
                assert!(outcome.run_incomplete_mentions("bad.cpp"), "{engine:?}");
                lowerings(&analyzer, "bad.cpp") - before
            });
            assert!(one > 0, "the policy must read the bad file");
            assert_eq!(one, many, "{engine:?} {text}");
        }
    }
}

#[test]
#[hardwon("#22811: every selected row of a file without an artifact lowered the file again")]
fn a_recorded_file_without_an_artifact_keeps_its_reads_and_yields_to_a_stop() {
    use crate::selector_compiler::{PolicySelectorSession, PolicySelectorSessionError};
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
    use brokk_bifrost_rql_api::structural::search::scope::CodeQueryExecutionScope;

    type Materialize = fn(&mut PolicySelectorSession<'_>, &ProjectFile) -> String;
    fn refusal<T>(result: Result<T, PolicySelectorSessionError>) -> String {
        match result {
            Err(PolicySelectorSessionError::FileNotLowered(detail)) => detail,
            Err(error) => format!("stopped: {error:?}"),
            Ok(_) => panic!("the file has no artifact"),
        }
    }
    let plain: Materialize = |session, file| refusal(session.materialize(file));
    let continued: Materialize =
        |session, file| refusal(session.materialize_with_artifact_continuation(file));
    for (first, second) in [
        (plain, plain),
        (plain, continued),
        (continued, plain),
        (continued, continued),
    ] {
        let (project, workspace) = cpp_with_bad_file();
        let file = ProjectFile::new(project.root().to_path_buf(), "bad.cpp");
        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let before = lowerings(&workspace, "bad.cpp");
        let analyzer = workspace.analyzer();
        let (cold, cold_reads) = capture_query_reads(analyzer, || first(&mut session, &file));
        let charged = session.semantic_used();
        let (warm, warm_reads) = capture_query_reads(analyzer, || second(&mut session, &file));
        assert!(cold.contains("bad.cpp"), "{cold}");
        assert_eq!(cold, warm);
        assert_eq!(lowerings(&workspace, "bad.cpp") - before, 1);
        assert_eq!(session.semantic_used(), charged);
        assert!(!cold_reads.keys().is_empty());
        assert_eq!(cold_reads.keys(), warm_reads.keys());
        assert_eq!(cold_reads.channels(), warm_reads.channels());

        cancellation.cancel();
        assert!(second(&mut session, &file).starts_with("stopped: "));
    }
}

#[test]
#[hardwon("#22811: a read that cannot be replayed was mistaken for a failed read")]
fn a_file_without_a_reusable_identity_and_artifact_leaves_a_gap() {
    let (project, analyzer) = cpp_with_bad_file();
    let cpp = cpp_analyzer(&analyzer).inner();
    let bad = ProjectFile::new(project.root().to_path_buf(), "bad.cpp");
    let oid = cpp.reusable_live_oid(&bad).expect("indexed file");
    cpp.store_context.live_paths.refresh([
        brokk_bifrost_analysis::analyzer::store::liveness::LivePathEntry::overlay(bad.clone(), oid),
    ]);
    assert!(cpp.reusable_live_oid(&bad).is_none());
    for engine in [Engine::Composition, Engine::Icfg] {
        assert_bad_cpp_file_leaves_a_gap(&analyzer, engine);
    }
}

#[test]
#[hardwon(
    "#22811: an entry point in a file with no artifact lost the taint findings of every file"
)]
fn an_entry_point_in_a_file_without_an_artifact_leaves_a_gap() {
    let intact = "const char* source_22811() { return \"x\"; }\n\
                  void sink_22811(const char* value) {}\n\
                  void direct() { sink_22811(source_22811()); }\n\
                  void handler_22811(const char* v) { sink_22811(v); }\n";
    let bad = "class EXPORT Foo : public Bar {\npublic:\n  Foo();\n\
               \x20 void handler_22811(const char* v) { sink_22811(v); }\n};\n";
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("intact.cpp", intact)
        .file("bad.cpp", bad)
        .build();
    let analyzer = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&analyzer);
    // The execution root adds no source. The parameter source adds the flow
    // inside the intact handler.
    for (binding, sites) in [
        ("", vec!["intact.cpp"]),
        (
            ":parameter (argument :index 0) :labels [attacker-controlled]",
            vec!["intact.cpp", "intact.cpp"],
        ),
    ] {
        let sinks = "            :sinks (";
        let text = call_policy()
            .replace("(language rust", "(language cpp")
            .replace(
                sinks,
                &format!(
                    r#"            :entry-points (endpoint-set :entries [
              (entry-point :id handler
                :selector (rql :schema-version 1 (language cpp (function :name "handler_22811")))
                {binding})])
{sinks}"#
                ),
            );
        for engine in [Engine::Composition, Engine::Icfg] {
            let outcome = evaluate(&analyzer, &text, engine, None);
            assert_eq!(
                outcome.sites,
                definite(&sites),
                "{engine:?} {binding:?}: {:?}",
                outcome.messages()
            );
            outcome.assert_inconclusive();
            assert!(outcome.run_incomplete_mentions("bad.cpp"), "{engine:?}");
        }
    }
}

#[test]
#[hardwon("#22811: an unlowered file that only a source selector matched must not vanish")]
fn a_source_file_outside_every_sink_frontier_still_leaves_a_gap() {
    // No path leads from the refused file to a sink, so only the binding of
    // the source inventory reads it.
    let source_only = "pub fn lone() -> i32 { crate::api::source_22811() }\n";
    for (engine, bad) in [
        (Engine::Composition, "src/lone_a_22811.rs"),
        (Engine::Icfg, "src/lone_b_22811.rs"),
    ] {
        let module = bad.trim_start_matches("src/").trim_end_matches(".rs");
        let lib = format!("pub mod api;\npub mod direct;\npub mod {module};\n");
        let [intact, refused] = intact_and_refused(&lib, &[(bad, source_only)], bad, engine, None);
        assert_eq!(intact.completion, PolicyRunCompletion::Complete);
        assert_eq!(intact.sites, definite(&[INTACT]), "{engine:?}");
        assert_eq!(refused.sites, definite(&[INTACT]), "{engine:?}");
        refused.assert_inconclusive();
        assert!(refused.run_incomplete_mentions(bad), "{engine:?}");
    }
}

/// The rows of one file, stored before `fault` is installed.
fn evaluate_over_stored_rows(bad: &str, fault: impl FnOnce()) -> Outcome {
    let module = bad.trim_start_matches("src/").trim_end_matches(".rs");
    let lib = format!("pub mod api;\npub mod direct;\npub mod {module};\n");
    let rows = "use crate::api::*;\npub fn stored() { sink_22811(source_22811()); }\n";
    let (_project, analyzer) = crate_with(&lib, &[(bad, rows)]);
    crate::test_support::ensure_test_semantic_ir(&analyzer);
    fault();
    evaluate(&analyzer, &call_policy(), Engine::Composition, None)
}

#[test]
fn stored_rows_that_do_not_validate_still_fail_the_policy() {
    // The store answered with rows no lowering could have written. That is a
    // fault of the store, so nothing it says about other files is trusted.
    let bad = "src/stored_22811.rs";
    let mut rejection = None;
    let outcome = evaluate_over_stored_rows(bad, || {
        rejection = Some(
            brokk_bifrost_analysis::analyzer::semantic::reject_artifacts_at_path_for_test(bad),
        );
    });
    assert!(
        matches!(outcome.completion, PolicyRunCompletion::Failed { .. }),
        "{:?} {:?}",
        outcome.completion,
        outcome.messages()
    );
    assert!(
        outcome
            .messages()
            .iter()
            .any(|message| message.contains("stored semantic rows are invalid")),
        "{:?}",
        outcome.messages()
    );
}

#[test]
#[should_panic(expected = "injected materialization panic")]
fn a_panic_while_a_file_is_materialized_is_not_a_gap() {
    use brokk_bifrost_analysis::analyzer::semantic::service::on_before_stored_semantic_hydration;
    evaluate_over_stored_rows("src/panics_22811.rs", || {
        on_before_stored_semantic_hydration(|| panic!("injected materialization panic"));
    });
}

#[test]
#[hardwon(
    "#22811: a stored result that changed under the read was reported as an unlowerable file"
)]
fn a_stored_publication_that_changes_under_the_read_is_not_a_gap() {
    use brokk_bifrost_analysis::analyzer::semantic::service::{
        on_before_stored_semantic_hydration, on_stored_read_after_observation,
        override_stored_read_variant,
    };
    use brokk_bifrost_core::gitblob::ParseVariant;
    use std::cell::Cell;
    use std::rc::Rc;

    // One changed read is retried. The second one stops.
    let other = ParseVariant::Digest([42; 32]);
    let second_change = Rc::new(Cell::new(false));
    let changed = Rc::clone(&second_change);
    let outcome = evaluate_over_stored_rows("src/changes_22811.rs", || {
        on_before_stored_semantic_hydration(move || {
            override_stored_read_variant(Some(other));
            on_stored_read_after_observation(move || {
                override_stored_read_variant(None);
                on_before_stored_semantic_hydration(move || {
                    override_stored_read_variant(Some(other));
                    on_stored_read_after_observation(move || {
                        override_stored_read_variant(None);
                        changed.set(true);
                    });
                });
            });
        });
    });
    assert!(second_change.get(), "both reads must see a change");
    outcome.assert_inconclusive();
    // A lost sanitizer in the changed file could make a finding wrong.
    assert_eq!(outcome.sites, definite(&[]), "{:?}", outcome.messages());
    assert!(
        outcome
            .messages()
            .iter()
            .all(|message| !message.contains("could not be lowered")),
        "{:?}",
        outcome.messages()
    );
}
