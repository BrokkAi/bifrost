//! Ruby modeled singleton calls remain open in typestate, while the shared
//! summary lookup retains its member-domain evidence rules.
//!
//! The pack is the `ruby-member-domains.json` analysis fixture, trimmed in test
//! to one member domain and rewritten to a legacy dot or explicit summary.
use std::collections::BTreeSet;

use brokk_bifrost_analysis::analyzer::semantic_model::{
    CatalogOptions, CompiledSemanticModelPack, CompilerOptions, HostActivationContext,
    ProcedureSummaryMemberKey, SemanticModelActivationControl, SemanticModelActivationEvidence,
    SemanticModelActivationRequest, SemanticModelControlAction, SemanticModelControlScope,
    SemanticModelInput, SemanticModelMatchDisposition, SemanticModelPackSelector,
    SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome, SemanticPackCatalog,
    SessionPackSource, SessionPackSourceKind, SourceFormat,
    acquire_active_semantic_models_with_read, compile_source,
    procedure_summaries_with_workspace_domain,
};
use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language, WorkspaceAnalyzer};
use brokk_bifrost_core::CancellationToken;
use serde_json::{Value, json};

use crate::PolicySourceIdentity;
use crate::coordinator::{
    PolicyEvaluationInput, PolicySemanticModelContext,
    evaluate_policy_inputs_with_analyzer_and_semantic_models,
};
use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};

const POLICY: &str = r#"(policy
  :schema-version 1
  :id "test.ruby-dot"
  :name "Ruby dot summary"
  :message "resource was not closed"
  :severity warning
  :analysis
    (analysis
      :type typestate
      :mode may
      :subjects
        (subject-set
          :entries [
            (subject :id res
              :selector (rql :schema-version 1
                (language ruby (call-bindings (call-shape (call :callee (name "render"))))))
              :subject return-value)])
      :uncertainty (uncertainty :escape inconclusive)
      :automaton
        (automaton
          :states [open closed violated]
          :initial open
          :accepting-states [closed]
          :error-states [violated]
          :events [
            (event :id close
              :calls (calls
                :selector (rql :schema-version 1
                  (language ruby (call :callee (name "close_res"))))
                :subject (argument :index 0)
                :phase after-normal-return))]
          :transitions [
            (transition :from open :on close :to closed)
            (transition :from closed :on close :to violated)]
          :terminal-expectations [
            (terminal-expectation :id normal-exit
              :on (normal-procedure-exit :scope analysis-root)
              :expected-states [closed])])))"#;

const PACK_ID: &str = "test.ruby.issue-17742";
const SINGLETON_CALL: &str = "def caller\n  Mustache.render('value', user: {})\nend\n";

/// The fixture pack keeps one `render` domain. A legacy pack spells its
/// summary `Mustache.render`; an explicit pack keeps `Mustache::render` or
/// `Mustache#render`. The summary allocates the call result.
fn pack(is_static: bool, legacy: bool) -> CompiledSemanticModelPack {
    let mut source: Value = serde_json::from_str(include_str!(
        "../../bifrost-analysis/testdata/semantic-model-packs/ruby-member-domains.json"
    ))
    .unwrap();
    source["shards"][0]["payload"]["members"]
        .as_array_mut()
        .unwrap()
        .retain(|member| member["name"] != "render" || member["is_static"] == is_static);
    let summaries = source["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap();
    summaries.retain(|summary| {
        summary["id"]
            != if is_static {
                "summary.mustache-instance-render"
            } else {
                "summary.mustache-class-render"
            }
    });
    let summary = &mut summaries[0];
    if legacy {
        summary["target"]["symbol"] = json!("Mustache.render");
        summary["target"]["formals"] = json!([]);
    }
    summary["effects"] =
        json!([{"kind":"allocation", "event":"test.allocate", "output":{"kind":"normal_return"}}]);
    compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap()
}

struct Warm {
    project: BuiltInlineTestProject,
    workspace: WorkspaceAnalyzer,
    catalog: SemanticPackCatalog,
    request: SemanticModelActivationRequest,
    flow: brokk_bifrost_flow::FlowWorkspaceState,
}

impl Warm {
    fn new(files: &[(&str, &str)], pack: &CompiledSemanticModelPack) -> Self {
        let mut project = InlineTestProject::with_language(Language::Ruby);
        for (path, source) in files {
            project = project.file(*path, *source);
        }
        let project = project.build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .register_session_pack(
                pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:ruby-dot".into(),
                },
            )
            .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
            evidence: vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "ruby".into(),
                ecosystem: "rubygems".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            controls: vec![SemanticModelActivationControl {
                scope: SemanticModelControlScope::Workspace,
                action: SemanticModelControlAction::Enable,
                selector: SemanticModelPackSelector {
                    pack_id: PACK_ID.into(),
                    version: None,
                    manifest_digest: None,
                },
            }],
            limits: SemanticModelRuntimeLimits::default(),
        };
        Self {
            project,
            workspace,
            catalog,
            request,
            flow: brokk_bifrost_flow::FlowWorkspaceState::new(),
        }
    }

    /// The workspace and flow state stay warm across the edit.
    fn edit(&mut self, path: &str, source: &str) {
        std::fs::write(self.project.root().join(path), source).unwrap();
        let file = self.project.file(path);
        self.workspace = self.workspace.update(&BTreeSet::from([file]));
    }

    /// The finding's proof state: Proven only when the call result is a
    /// reviewed fresh allocation, which needs the summary to bind.
    fn assert_open(&self) -> usize {
        let input =
            PolicyEvaluationInput::embedded(PolicySourceIdentity::new("policies/dot.rqlp"), POLICY);
        let outcome = evaluate_policy_inputs_with_analyzer_and_semantic_models(
            self.project.root(),
            &[input],
            &self.workspace,
            &self.flow,
            &crate::test_support::evaluation_options("2026-08-23"),
            PolicySemanticModelContext {
                catalog: &self.catalog,
                request: &self.request,
                persistence: None,
            },
            Some(&CancellationToken::default()),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let run = &outcome.report().runs()[0];
        assert!(
            matches!(
                run.completion(),
                crate::finding::PolicyRunCompletion::Inconclusive { .. }
            ),
            "{run:#?}"
        );
        assert!(!run.diagnostics().is_empty(), "{run:#?}");
        let findings = run.findings();
        assert!(
            findings.iter().all(|finding| matches!(
                finding.proof().state(),
                brokk_bifrost_policy_api::ProofState::Unproven
            )),
            "{run:#?}"
        );
        findings.len()
    }
}

#[test]
fn an_external_legacy_dot_singleton_summary_stays_open_in_typestate() {
    let warm = Warm::new(&[("app.rb", SINGLETON_CALL)], &pack(true, true));
    assert_eq!(warm.assert_open(), 0);
}

/// A workspace owner edit cannot restore singleton exactness.
#[test]
fn singleton_summary_stays_open_across_workspace_owner_edits() {
    let mut warm = Warm::new(
        &[("app.rb", SINGLETON_CALL), ("other.rb", "x = 1\n")],
        &pack(true, true),
    );
    assert_eq!(warm.assert_open(), 0);
    assert_eq!(warm.assert_open(), 0);
    for shadow in [
        "class Mustache\n  def render(a, b); a; end\nend\n",
        "class Mustache\n  def self.render(a, b); a; end\nend\n",
        "class Mustache\n  def render(a, b); a; end\n  def self.render(a, b); a; end\nend\n",
    ] {
        warm.edit("other.rb", shadow);
        warm.assert_open();
        warm.edit("other.rb", "x = 1\n");
        assert_eq!(warm.assert_open(), 0, "{shadow}");
    }
}

/// An explicit singleton summary also cannot close the call's dispatch.
#[test]
fn an_explicit_singleton_summary_stays_open_without_workspace_evidence() {
    let warm = Warm::new(&[("app.rb", SINGLETON_CALL)], &pack(true, false));
    assert_eq!(warm.assert_open(), 0);
}

const SHARED_INSTANCE: &str = "class Mustache\n  def render(a, b); a; end\nend\n";
const SHARED_SINGLETON: &str = "class Mustache\n  def self.render(a, b); a; end\nend\n";
// #18041: identical parameters would collapse the two domains' identities.
const SHARED_BOTH: &str =
    "class Mustache\n  def render(a, b); a; end\n  def self.render(c, d); c; end\nend\n";

/// The shadow, `Both` and cancelled refusals of the shared lookup, which the
/// selection above never reaches for a workspace-owned `Mustache`.
#[test]
fn the_shared_lookup_refuses_shadowed_and_unproven_domains() {
    let cancelled = CancellationToken::default();
    cancelled.cancel();
    let live = CancellationToken::default();
    // (model is static, legacy spelling, workspace declaration, token, expected)
    for (is_static, legacy, decl, token, expected) in [
        (true, true, None, &live, "Unique"),
        (true, true, Some(SHARED_SINGLETON), &live, "Unique"),
        (true, true, Some(SHARED_INSTANCE), &live, "Conflict"),
        (true, true, Some(SHARED_BOTH), &live, "Conflict"),
        (true, true, None, &cancelled, "Open"),
        // An explicit summary names its domain, so the evidence is ignored.
        (true, false, Some(SHARED_BOTH), &live, "Unique"),
        (false, false, Some(SHARED_BOTH), &live, "Unique"),
        (false, false, None, &cancelled, "Unique"),
    ] {
        let files = decl.map_or_else(Vec::new, |decl| vec![("mustache.rb", decl)]);
        let warm = Warm::new(&files, &pack(is_static, legacy));
        let observed = disposition(&warm, token, is_static);
        assert_eq!(
            observed,
            expected,
            "static={is_static} legacy={legacy} {decl:?} cancelled={}",
            token.is_cancelled()
        );
    }
}

fn disposition(warm: &Warm, token: &CancellationToken, is_static: bool) -> &'static str {
    let analyzer = warm.workspace.analyzer();
    let (outcome, read) = acquire_active_semantic_models_with_read(
        analyzer,
        &warm.catalog,
        None,
        &warm.request,
        &CancellationToken::default(),
    );
    assert!(matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }));
    let input = SemanticModelInput::Activation(read);
    let models = input.snapshot().unwrap().active_models();
    let matched = procedure_summaries_with_workspace_domain(
        analyzer,
        models,
        Some(token),
        ProcedureSummaryMemberKey::new("ruby", "Mustache", "render", true, 2)
            .with_ruby_member_domain(Some(is_static)),
    );
    match matched.disposition {
        SemanticModelMatchDisposition::Unique => "Unique",
        SemanticModelMatchDisposition::Conflict => "Conflict",
        SemanticModelMatchDisposition::Open(_) => "Open",
        SemanticModelMatchDisposition::Empty => "Empty",
    }
}

/// An explicit `Mustache::render` summary beside a legacy `Mustache.render`
/// summary whose only declared domain is the instance one. Without evidence the
/// legacy summary is unknown, which makes the match `Conflict`; with an empty
/// workspace it is the wrong domain, leaving the explicit summary `Unique`.
#[test]
fn a_legacy_summary_that_is_the_wrong_domain_leaves_the_explicit_summary_unique() {
    let mut source: Value = serde_json::from_str(include_str!(
        "../../bifrost-analysis/testdata/semantic-model-packs/ruby-member-domains.json"
    ))
    .unwrap();
    source["shards"][0]["payload"]["members"]
        .as_array_mut()
        .unwrap()
        .retain(|member| member["is_static"] == false);
    let legacy = &mut source["shards"][1]["payload"]["summaries"][1];
    legacy["target"]["symbol"] = json!("Mustache.render");
    legacy["target"]["formals"] = json!([]);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let warm = Warm::new(&[], &pack);
    assert_eq!(
        disposition(&warm, &CancellationToken::default(), true),
        "Unique"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22050: composition treated a possible singleton summary as closed"
)]
fn composition_possible_singleton_transfer_stays_open() {
    let mut source: Value = serde_json::from_str(include_str!(
        "../../bifrost-analysis/testdata/semantic-model-packs/ruby-member-domains.json"
    ))
    .unwrap();
    source["shards"][0]["payload"]["members"]
        .as_array_mut()
        .unwrap()
        .retain(|m| m["is_static"] == true);
    let summaries = source["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap();
    summaries.retain(|s| s["id"] == "summary.mustache-class-render");
    summaries[0]["target"]["symbol"] = json!("Mustache.render");
    summaries[0]["target"]["formals"] = serde_json::json!([]);
    summaries[0]["transfers"] = json!([{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}]);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let warm = Warm::new(
        &[(
            "app.rb",
            "def source\n 'x'\nend\ndef sink(x)\nend\ndef run\n sink(Mustache.render(source(), user: {}))\nend\n",
        )],
        &pack,
    );
    let policy = r#"(policy :schema-version 1 :id "test.22050.composition" :name "Possible summary" :message "flow" :severity warning
      :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled require-model)
        :sources (endpoint-set :entries [(source :id src :display-name "source" :categories [input.user]
          :selector (rql :schema-version 1 (language ruby (call :callee (name "source")))) :bind return-value :labels [untrusted])])
        :sinks (endpoint-set :entries [(sink :id dst :display-name "sink" :categories [data.sensitive]
          :selector (rql :schema-version 1 (language ruby (call :callee (name "sink")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("policies/composition.rqlp"),
        policy,
    );
    let outcome = crate::taint_policy::with_composition_taint_engine_for_test(|| {
        evaluate_policy_inputs_with_analyzer_and_semantic_models(
            warm.project.root(),
            &[input],
            &warm.workspace,
            &warm.flow,
            &crate::test_support::evaluation_options("2026-08-23"),
            PolicySemanticModelContext {
                catalog: &warm.catalog,
                request: &warm.request,
                persistence: None,
            },
            Some(&CancellationToken::default()),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    });
    let run = &outcome.report().runs()[0];
    assert!(
        matches!(
            run.completion(),
            crate::finding::PolicyRunCompletion::Inconclusive { .. }
        ),
        "{run:#?}"
    );
    assert_eq!(run.findings().len(), 1, "{run:#?}");
    let finding = &run.findings()[0];
    assert!(
        matches!(
            finding.certainty(),
            brokk_bifrost_policy_api::FindingCertainty::Possible { .. }
        ),
        "{finding:#?}"
    );
    assert_eq!(
        finding.proof().state(),
        brokk_bifrost_policy_api::ProofState::Unproven,
        "{finding:#?}"
    );
}
