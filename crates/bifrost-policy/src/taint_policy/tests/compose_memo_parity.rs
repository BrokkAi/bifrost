//! The composition memo's hit paths record the reads their fills recorded
//! (#7262). The engine and the criterion are in
//! `brokk_bifrost_analysis::test_support::hit_parity`.
//!
//! One policy run holds one `CompositionMemo`, and each of its composed
//! batches builds its own provider over it. The first batch fills the memo's
//! entries. A second batch over the same memo is the hit: it asks the same
//! questions and must record the same reads, because every entry is a
//! `ReplayingMemoEntry` that the hit replays into the active ledger. The six
//! maps are class R rows; each is a row when the fixture exercises it and a
//! comment row, with its reason, when it cannot.
//!
//! | map | class | fixture | hit counter |
//! | --- | --- | --- | --- |
//! | matches, dispatches | R | `COMPOSED_SOURCE`, a source and a sink across one call | `CompositionMemo::hit_counts_for_test` |
//! | execution | R | the sink inside a closure, so execution roots are discovered | same |
//! | widened | R | a source selected by `callers`, which no per-file slice answers | same |
//! | std_builtins | R | a second policy over the same memo: dispatch is per policy, the builtin classification is shared | same |
//! | matches, dispatches, filled with no capture | R | `COMPOSED_SOURCE`; a fill under a capture on a fresh memo is the reference (#10647) | same |
//! | evidence | R | not a row: needs a source judged with unknown points-to evidence, which no Rust fixture here reaches | |

use super::*;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus;
use std::sync::Arc;
type PolicyFlowSignature = Vec<(
    bool,
    brokk_bifrost_analysis::analyzer::semantic::partial_flow::ProcedurePartialFlows,
)>;
use crate::taint_compose_provider::CompositionMemo;
use brokk_bifrost_analysis::test_support::hit_parity::{Class, Evidence, Head, Rows};
use brokk_bifrost_test_macros::hardwon;

const CLOSURE_SINK_SOURCE: &str = r#"fn source() -> String {
    String::new()
}

fn sink(text: String) -> usize {
    text.len()
}

pub fn run() {
    let raw = source();
    let later = move || {
        sink(raw);
    };
    later();
}
"#;

const CALLERS_SOURCE: &str = r#"fn produce() -> String {
    String::new()
}

fn sink(text: String) -> usize {
    text.len()
}

pub fn run() {
    let raw = produce();
    sink(raw);
}
"#;

/// A source selected by its callers, which no per-file slice answers.
const CALLERS_POLICY: &str = r#"(policy
      :schema-version 1
      :id "test.composed-callers"
      :name "Composed callers"
      :message "tainted data reached sink"
      :severity warning
      :analysis (analysis
        :type taint
        :mode may
        :call-modeling (call-modeling :unmodeled optimistic)
        :sources (endpoint-set :entries [
          (source :id raw-input :display-name "raw input" :categories [input.user]
            :selector (rql :schema-version 1
              (language rust (callers (enclosing-decl (function :name "produce")))))
            :bind return-value :labels [attacker-controlled])])
        :sinks (endpoint-set :entries [
          (sink :id sink :display-name "sink" :categories [data.sensitive]
            :selector (rql :schema-version 1
              (language rust (call :callee (name "sink"))))
            :dangerous-operand (argument :index 0)
            :accepts [attacker-controlled])])))"#;

/// `COMPOSED_POLICY` under another id: the dispatch memo is keyed by policy,
/// the std builtin classification is not.
fn second_composed_policy() -> String {
    COMPOSED_POLICY.replace("test.composed", "test.composed-second")
}

/// Composes each of `policies` over `source` in turn, all over one memo, as the
/// batches of one policy run do. The first run of the row's operation composes
/// `policies[0]` and fills the memo; the second composes `policies[1]`, or
/// `policies[0]` again when there is one, and hits.
fn assert_memo_hits_replay_their_fills(source: &str, policies: &[&str], maps: &[&'static str]) {
    with_composed_batches(source, policies, |rows, batch, _analyzer| {
        let memo = CompositionMemo::default();
        let counters: Vec<_> = maps.iter().map(|name| hit_counter(&memo, name)).collect();
        let evidence: Vec<(&str, &dyn Fn() -> u64)> = maps
            .iter()
            .zip(&counters)
            .map(|(name, counter)| (*name, counter as &dyn Fn() -> u64))
            .collect();
        rows.row(
            &format!("composition memo: {maps:?}"),
            Class::Replay,
            Evidence::EachHits(&evidence),
            || batch(&memo),
        );
        eprintln!("hit counts: {:?}", memo.hit_counts_for_test());
    });
}

/// The named map's hit count in `memo`.
fn hit_counter<'m>(memo: &'m CompositionMemo, name: &'static str) -> impl Fn() -> u64 + 'm {
    move || {
        memo.hit_counts_for_test()
            .into_iter()
            .find(|(map, _)| *map == name)
            .map(|(_, hits)| hits)
            .expect("a named memo map")
    }
}

/// Builds the fixture and hands `rows_for` the hit-parity rows and one composed
/// batch over a given memo: a fresh discovery cache and provider over that
/// memo, as each batch of a policy run builds them.
fn with_composed_batches(
    source: &str,
    policies: &[&str],
    rows_for: impl FnOnce(
        &mut Rows<'_>,
        &dyn Fn(&CompositionMemo) -> PolicyFlowSignature,
        &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    ),
) {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname=\"memo-fixture\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n")
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        )),
        policies,
        rows_for,
        compose_fixture,
    );
}

fn with_composed_project<Signature>(
    project: &BuiltInlineTestProject,
    workspace: &WorkspaceAnalyzer,
    activation_read: SemanticModelInput,
    policies: &[&str],
    rows_for: impl FnOnce(
        &mut Rows<'_>,
        &dyn Fn(&CompositionMemo) -> Signature,
        &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    ),
    run: impl Fn(
        &crate::taint_compose_provider::PolicyCompositionProvider<'_>,
        &brokk_bifrost_flow::taint::TaintAnalysisPlan,
        &mut SemanticRequest<'_>,
    ) -> Signature,
) {
    crate::test_support::ensure_test_semantic_ir(workspace);
    use crate::registry::test_registry_for_workspace;
    use crate::taint_compose_provider::PolicyCompositionProvider;
    use brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionBudget;

    let _models = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        activation_read.clone(),
    );
    let active_snapshot = activation_read.snapshot().cloned();
    let cancellation = CancellationToken::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let mut registries: Vec<_> = policies
        .iter()
        .map(|_| test_registry_for_workspace(project.root()))
        .collect();
    let loaded: Vec<_> = registries
        .iter_mut()
        .zip(policies)
        .enumerate()
        .map(|(index, (registry, text))| {
            let policy = registry
                .register_policy_bytes(
                    PolicySourceIdentity::new(format!("test:composed-{index}.rqlp")),
                    text.as_bytes(),
                )
                .expect("the policy registers");
            let spec = policy
                .resolved_taint()
                .expect("the policy is a taint policy");
            let TaintPolicyCompilation::Plans { roots, .. } = TaintPolicyCompiler::new(
                workspace,
                &flow,
                active_snapshot
                    .as_ref()
                    .map(|snapshot| std::sync::Arc::clone(snapshot.active_models())),
                CodeQueryExecutionLimits::default(),
                64,
                &cancellation,
            )
            .with_semantic_model_input(activation_read.clone())
            .compile(policy, spec, None)
            .unwrap_or_else(|failure| panic!("the policy compiles: {:?}", failure.error)) else {
                panic!("the policy compiles to analysis plans");
            };
            (policy, spec, roots)
        })
        .collect();
    let runs = std::cell::Cell::new(0_usize);
    let batch = |memo: &CompositionMemo| {
        let at = runs.get();
        runs.set(at + 1);
        let (policy, spec, roots) = &loaded[at % loaded.len()];
        let [root] = roots.as_slice() else {
            panic!("the policy has one root, found {}", roots.len());
        };
        let plan = root.plan.analysis();
        let cache = DiscoveryMaterializationCache::default();
        let provider = PolicyCompositionProvider::new(
            workspace,
            SemanticExecutionBudget::new(usize::MAX),
            &cache,
            plan,
            &root.external_models,
            64,
            super::super::FrontierEndpointBinder::new(
                TaintPolicyCompiler::new(
                    workspace,
                    &flow,
                    active_snapshot
                        .as_ref()
                        .map(|snapshot| std::sync::Arc::clone(snapshot.active_models())),
                    CodeQueryExecutionLimits::default(),
                    64,
                    &cancellation,
                )
                .with_semantic_model_input(activation_read.clone()),
                policy,
                spec,
                plan.universe().clone(),
            ),
            memo,
        );
        let mut budget = SemanticBudget::default();
        run(
            &provider,
            plan,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
    };

    let head = Head::of(project.project_dyn(), workspace);
    let mut rows = Rows::new(workspace.analyzer(), &head);
    rows_for(&mut rows, &batch, workspace.analyzer());
    rows.finish();
}

fn compose_fixture(
    provider: &crate::taint_compose_provider::PolicyCompositionProvider<'_>,
    plan: &brokk_bifrost_flow::taint::TaintAnalysisPlan,
    request: &mut SemanticRequest<'_>,
) -> PolicyFlowSignature {
    use brokk_bifrost_flow::taint::compose::{CompositionBudget, compose_taint_batch};
    compose_taint_batch(
        plan,
        provider,
        CompositionBudget {
            max_procedures: 64,
            max_hops: 4096,
            max_callers_per_procedure: 64,
        },
        request,
    )
    .expect("the composition runs");
    let signature = provider.assert_partial_receipts_for_test(request);
    assert!(
        provider.failure().is_none(),
        "the provider failed: {:?}",
        provider.failure()
    );
    signature
}

fn read_fixture_partials(
    provider: &crate::taint_compose_provider::PolicyCompositionProvider<'_>,
    _plan: &brokk_bifrost_flow::taint::TaintAnalysisPlan,
    request: &mut SemanticRequest<'_>,
) -> PolicyFlowSignature {
    provider.seed_partial_receipts_for_test(request);
    provider.assert_partial_receipts_for_test(request)
}

#[test]
#[hardwon("#7262: a composition memo hit recorded fewer reads than the fill that built the entry")]
fn composition_matches_and_dispatches_hits_replay_their_fills() {
    assert_memo_hits_replay_their_fills(
        COMPOSED_SOURCE,
        &[COMPOSED_POLICY],
        &["matches", "dispatches"],
    );
}

#[test]
#[hardwon("#7262: a composition memo hit recorded fewer reads than the fill that built the entry")]
fn composition_execution_discovery_hit_replays_its_fill() {
    assert_memo_hits_replay_their_fills(CLOSURE_SINK_SOURCE, &[COMPOSED_POLICY], &["execution"]);
}

#[test]
#[hardwon("#7262: a composition memo hit recorded fewer reads than the fill that built the entry")]
fn composition_widened_rows_hit_replays_its_fill() {
    assert_memo_hits_replay_their_fills(CALLERS_SOURCE, &[CALLERS_POLICY], &["widened"]);
}

#[test]
#[hardwon("#7262: a composition memo hit recorded fewer reads than the fill that built the entry")]
fn composition_std_builtin_hit_replays_its_fill() {
    let second = second_composed_policy();
    assert_memo_hits_replay_their_fills(
        COMPOSED_SOURCE,
        &[COMPOSED_POLICY, &second],
        &["std_builtins"],
    );
}

#[test]
fn composition_hit_after_an_uncaptured_fill_replays_the_fill() {
    // The policy cold fallback composes with no Output capture (#10647). An
    // entry it fills must replay, inside a later unit's capture, the reads a
    // captured fill records.
    with_composed_batches(
        COMPOSED_SOURCE,
        &[COMPOSED_POLICY],
        |rows, batch, _analyzer| {
            let reference = CompositionMemo::default();
            let memo = CompositionMemo::default();
            let (matches, dispatches) = (
                hit_counter(&memo, "matches"),
                hit_counter(&memo, "dispatches"),
            );
            let evidence: [(&str, &dyn Fn() -> u64); 2] =
                [("matches", &matches), ("dispatches", &dispatches)];
            rows.row_after_uncaptured_fill(
                "composition memo filled with no capture: [matches, dispatches]",
                Evidence::EachHits(&evidence),
                || batch(&reference),
                || batch(&memo),
            );
        },
    );
}

#[test]
fn composition_partial_flow_hit_replays_admission_reads() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
    let source =
        COMPOSED_SOURCE.replace("sink(moved);", "log::info!(\"{}\", &moved); sink(moved);");
    with_composed_batches(&source, &[COMPOSED_POLICY], |_rows, batch, analyzer| {
        let memo = CompositionMemo::default();
        let (_, reads) = capture_query_reads(analyzer, || batch(&memo));
        let (_, hit_reads) = capture_query_reads(analyzer, || batch(&memo));
        assert_eq!(
            reads.digest(),
            hit_reads.digest(),
            "policy cache consumers must retain admission reads"
        );
    });
}

#[test]
fn optional_head_receipt_refusal_preserves_lenient_finding() {
    use brokk_bifrost_flow::taint::compose::{
        BudgetLane, CompositionBudget, IncompleteCause, OperationalCause, compose_taint_batch,
    };

    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", COMPOSED_SOURCE)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let run = std::cell::Cell::new(0);
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        )),
        &[COMPOSED_POLICY],
        |_rows, batch, _| {
            let memo = CompositionMemo::default();
            let (refused, (attempts, consults)): (
                brokk_bifrost_flow::taint::compose::ComposeOutcome,
                (usize, usize),
            ) = batch(&memo);
            let (accepted, _) = batch(&memo);
            let (fresh, _) = batch(&CompositionMemo::default());
            assert!(
                attempts > 0 && consults > 0,
                "the refused witness must be consumed"
            );
            let before = accepted.report.findings();
            let after = refused.report.findings();
            assert!(!before.is_empty(), "the control reaches the sink");
            assert_eq!(
                before.len(),
                after.len(),
                "optional refusal must retain every finding"
            );
            for (before, after) in before.iter().zip(after) {
                assert_eq!(before.key(), after.key());
                assert_eq!(before.classes(), after.classes());
            }
            assert!(
                after
                    .iter()
                    .any(|finding| finding.origins().witness_unavailable()),
                "the refused receipt must not fabricate witness evidence"
            );
            let receipt_budget =
                |reasons: &[brokk_bifrost_flow::taint::compose::Incompleteness]| {
                    reasons.iter().any(|reason| {
                        reason.cause()
                            == IncompleteCause::Operational(OperationalCause::Budget(
                                BudgetLane::Semantic,
                            ))
                    })
                };
            assert!(
                receipt_budget(&refused.finding_incompleteness),
                "consumed witness refusal must be a finding-level operational budget: {:?}",
                refused.finding_incompleteness
            );
            assert!(
                !receipt_budget(&accepted.finding_incompleteness),
                "a larger-budget query must retry the receipt"
            );
            assert_eq!(
                refused.incompleteness, accepted.incompleteness,
                "a report-only receipt refusal must not change search reasons"
            );
            assert!(super::super::composition_reasons_budget_stopped(
                &refused.incompleteness,
                &refused.finding_incompleteness
            ));
            assert_eq!(
                accepted.report, fresh.report,
                "the prior refusal must not poison memo reuse"
            );
        },
        |provider, plan, request| {
            if run.replace(run.get() + 1) == 0 {
                provider.refuse_head_receipts_for_test();
            }
            let outcome = compose_taint_batch(
                plan,
                provider,
                CompositionBudget {
                    max_procedures: 64,
                    max_hops: 4096,
                    max_callers_per_procedure: 64,
                },
                request,
            )
            .expect("composition runs");
            (outcome, provider.refused_receipt_counts_for_test())
        },
    );
}

#[test]
fn ordinary_stored_interior_reuses_file_local_relations() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort;
    use brokk_bifrost_flow::taint::compose::{
        CompositionProvider, InteriorObservation, InteriorSeed,
    };

    let direct = COMPOSED_SOURCE.replace("let moved = pass_through(raw);", "let moved = raw;");
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", direct)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        )),
        &[COMPOSED_POLICY],
        |_rows, batch, _| {
            let memo = CompositionMemo::default();
            let cold = batch(&memo);
            let warm = batch(&memo);
            assert_eq!(cold, warm, "stored and warm witness inputs agree");
        },
        |provider, plan, request| {
            let (_, sink) = plan.value_flow().sinks().next().expect("bound sink");
            let handle = sink.point().procedure();
            assert!(handle.semantics().certified_calls().is_empty());
            let source_call = handle
                .semantics()
                .call_sites()
                .iter()
                .find(|call| call.result.is_some())
                .expect("source call has a result");
            let seeds = [InteriorSeed::Port(PartialFlowPort::CallResult {
                call: source_call.id,
                ordinal: None,
            })];
            let observations = [InteriorObservation::Sink {
                point: sink.point().id(),
                phase: sink.phase(),
                carrier: sink.carrier().clone(),
            }];
            let key = handle.durable_key();
            let cold_status = provider
                .local_witness_outcome_for_test(handle, request)
                .expect("cold file-local snapshot");
            assert_ne!(
                cold_status,
                brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus::Complete,
                "this control exercises stable content-partial replay"
            );
            let stored = provider
                .stored_interior_flows(&key, &seeds, &observations, true, request)
                .expect("stored interior");
            assert_eq!(provider.local_witness_materializations_for_test(), 1);
            let workspace = provider
                .interior_flows(&key, &seeds, &observations, true, request)
                .expect("workspace interior");
            assert!(
                !stored.flows.is_empty(),
                "the native source port reaches an output"
            );
            assert_eq!(stored.flows, workspace.flows, "flow and witness evidence");
            assert_eq!(stored.completeness, workspace.completeness);
            let observed = stored
                .flows
                .iter()
                .find(|flow| {
                    flow.seed == 0
                        && matches!(
                            flow.target,
                            brokk_bifrost_flow::taint::compose::InteriorTarget::Observation(0)
                        )
                })
                .expect("the requested sink observation is reached");
            assert!(
                observed.witness.is_some(),
                "the requested observation has witness evidence"
            );
            assert!(!observed.uncertain, "the requested observation is certain");
            let warm = provider
                .stored_interior_flows(&key, &seeds, &observations, true, request)
                .expect("repeated stored interior");
            assert_eq!(provider.local_witness_materializations_for_test(), 1);
            assert_eq!(stored.flows, warm.flows);
            assert_eq!(
                stored.completeness, warm.completeness,
                "content gaps survive the memo hit"
            );
            assert_eq!(
                cold_status,
                provider
                    .local_witness_outcome_for_test(handle, request)
                    .expect("warm file-local snapshot")
            );

            let other_row = handle
                .artifact()
                .procedures()
                .iter()
                .find(|row| row.locator().declaration().last_segment_name() == Some("pass_through"))
                .expect("distinct procedure");
            let other = handle.artifact().procedure_handle(other_row.id()).unwrap();
            provider
                .local_witness_outcome_for_test(&other, request)
                .expect("separate selection");
            assert_eq!(
                provider.local_witness_materializations_for_test(),
                2,
                "a different selected procedure cannot reuse this snapshot"
            );

            let mut tiny = SemanticBudget::new(
                brokk_bifrost_analysis::analyzer::semantic::SemanticWork::uniform(1),
            )
            .unwrap();
            let still_live = CancellationToken::default();
            let limited = provider
                .local_witness_outcome_for_test(
                    handle,
                    &mut SemanticRequest::new(&mut tiny, &still_live),
                )
                .expect("admission refusal returns a typed verdict");
            assert!(
                matches!(
                    limited,
                    brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus::ExceededBudget { .. }
                ),
                "a tight request must not reuse an inadmissible snapshot: {limited:?}"
            );

            let cancelled = CancellationToken::default();
            cancelled.cancel();
            let mut cancelled_budget = SemanticBudget::default();
            let cancelled_status = provider
                .local_witness_outcome_for_test(
                    handle,
                    &mut SemanticRequest::new(&mut cancelled_budget, &cancelled),
                )
                .expect("cancelled snapshot returns a typed verdict");
            assert_eq!(
                cancelled_status,
                brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus::Cancelled
            );
            (stored.flows, stored.completeness)
        },
    );
}

#[test]
fn ordinary_stored_port_replays_the_selected_head_edge() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort;
    use brokk_bifrost_flow::taint::compose::{CompositionProvider, InteriorSeed, InteriorTarget};
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", COMPOSED_SOURCE)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        )),
        &[COMPOSED_POLICY],
        |_rows, batch, _| {
            batch(&CompositionMemo::default());
        },
        |provider, plan, request| {
            let (_, sink) = plan.value_flow().sinks().next().expect("bound sink");
            let artifact = sink.point().procedure().artifact();
            let row = artifact
                .procedures()
                .iter()
                .find(|row| row.locator().declaration().last_segment_name() == Some("pass_through"))
                .expect("pass_through procedure");
            let handle = artifact.procedure_handle(row.id()).expect("live procedure");
            let key = handle.durable_key();
            let from = PartialFlowPort::Parameter { ordinal: 0 };
            let to = PartialFlowPort::NormalReturn;
            let before_reads = provider.partial_flow_counts().0;
            let head = provider
                .partial_flows(&key, request)
                .expect("selected head");
            assert!(
                provider.partial_flow_counts().0 > before_reads,
                "the selected head must be an actual stored-row hit"
            );
            assert!(
                head.flows
                    .iter()
                    .any(|flow| head.ports[flow.from.index()] == from
                        && head.ports[flow.to.index()] == to),
                "selected head must contain the exact stored port edge"
            );
            let replay = provider
                .stored_interior_flows(&key, &[InteriorSeed::Port(from)], &[], true, request)
                .expect("stored replay");
            let flow = replay
                .flows
                .iter()
                .find(|flow| flow.seed == 0 && flow.target == InteriorTarget::Port(to.clone()))
                .expect("the requested stored output is reached");
            assert!(
                flow.witness.is_some(),
                "the stored port edge has witness evidence"
            );
            assert!(!flow.uncertain, "the stored port edge is certain");
        },
    );
}

#[test]
fn native_overwrites_have_distinct_local_and_workspace_flows() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::file_local_procedure_relations;
    use brokk_bifrost_analysis::analyzer::semantic::*;
    for (language, filename, source) in [
        (
            Language::Rust,
            "main.rs",
            "fn run(x: i32) -> i32 { let mut values = [0i32; 2]; values[0] = x; values[0] = 0; values[0] }",
        ),
        (
            Language::JavaScript,
            "main.js",
            "function run(x) { const values = {}; values.value = x; values.value = 0; return values.value; }",
        ),
        (
            Language::Go,
            "main.go",
            "package main\nfunc run(x int) int { values := [2]int{}; values[0] = x; values[0] = 0; return values[0] }",
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(filename, source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file(filename),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("artifact");
        let row = artifact
            .procedures()
            .iter()
            .find(|row| row.locator().declaration().last_segment_name() == Some("run"))
            .expect("run");
        let handle = artifact.procedure_handle(row.id()).expect("handle");
        assert!(handle.semantics().certified_indexed_writes().is_empty());
        assert!(handle.semantics().certified_calls().is_empty());
        let local = file_local_procedure_relations(
            &handle,
            &OracleCallContext::empty(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("local relations");
        let workspace_outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &handle,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("workspace relations");
        let local = local.available_value().expect("local snapshot");
        let global = workspace_outcome
            .available_value()
            .expect("workspace snapshot");
        let local_flows =
            brokk_bifrost_analysis::analyzer::semantic::partial_flow::compute_partial_flows(
                &handle,
                local,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            );
        let workspace_flows =
            brokk_bifrost_analysis::analyzer::semantic::partial_flow::compute_partial_flows(
                &handle,
                global,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            );
        let reaches_return = |flows: &brokk_bifrost_analysis::analyzer::semantic::partial_flow::ProcedurePartialFlows| {
            use brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort;
            flows.flows.iter().any(|flow| matches!(flows.ports[flow.from.index()], PartialFlowPort::Parameter { ordinal: 0 })
                && flows.ports[flow.to.index()] == PartialFlowPort::NormalReturn)
        };
        assert!(
            reaches_return(&local_flows),
            "{language:?}: file-local retained the old value"
        );
        assert!(
            !reaches_return(&workspace_flows),
            "{language:?}: workspace applied the strong overwrite"
        );
    }
}

#[test]
fn native_stored_overwrite_replays_its_requested_head_edge() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort;
    use brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin;
    use brokk_bifrost_flow::taint::compose::{CompositionProvider, InteriorSeed, InteriorTarget};
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", r#"
            fn source() -> i32 { 1 }
            fn overwrite(x: i32) -> i32 { let mut values = [0i32; 2]; values[0] = x; values[0] = 0; values[0] }
            fn sink(x: i32) { let _ = x; }
            pub fn run() { let raw = source(); sink(overwrite(raw)); }
        "#)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        )),
        &[COMPOSED_POLICY],
        |_rows, batch, _| {
            batch(&CompositionMemo::default());
        },
        |provider, plan, request| {
            let (_, sink) = plan.value_flow().sinks().next().unwrap();
            let artifact = sink.point().procedure().artifact();
            let row = artifact
                .procedures()
                .iter()
                .find(|row| row.locator().declaration().last_segment_name() == Some("overwrite"))
                .unwrap();
            let handle = artifact.procedure_handle(row.id()).unwrap();
            assert!(handle.semantics().certified_indexed_writes().is_empty());
            let key = handle.durable_key();
            let before = provider.partial_flow_counts().0;
            let products = provider.projected_partial_flows(&key, request).unwrap();
            assert!(
                provider.partial_flow_counts().0 > before,
                "selected head came from stored rows"
            );
            let from = PartialFlowPort::Parameter { ordinal: 0 };
            let to = PartialFlowPort::NormalReturn;
            let (ordinal, (function, _head, origin, receipt)) = products
                .iter()
                .enumerate()
                .find(|(_, (_, head, _, _))| {
                    head.flows.iter().any(|flow| {
                        head.ports[flow.from.index()] == from && head.ports[flow.to.index()] == to
                    })
                })
                .expect("stored head contains the old-value edge");
            assert_eq!(*origin, PartialFlowOrigin::FileLocal);
            let replay = provider
                .projected_head_witness_flows(
                    &key,
                    &[InteriorSeed::Port(from.clone())],
                    &[],
                    *origin,
                    *receipt,
                    ordinal,
                    function.as_ref(),
                    None,
                    request,
                )
                .unwrap()
                .expect("selected receipt remains available");
            let (_, flows) = replay.partitions.into_iter().next().unwrap();
            let flow = flows
                .flows
                .iter()
                .find(|flow| flow.seed == 0 && flow.target == InteriorTarget::Port(to.clone()))
                .expect("the exact stored output is reached");
            assert!(
                flow.witness.is_some(),
                "the requested stored edge has a witness"
            );
            assert!(!flow.uncertain, "the stored witness is certain");
            let workspace = provider
                .interior_flows(&key, &[InteriorSeed::Port(from)], &[], true, request)
                .unwrap();
            assert!(
                !workspace
                    .flows
                    .iter()
                    .any(|flow| flow.target == InteriorTarget::Port(to.clone())),
                "the workspace strong update removes the old value"
            );
        },
    );
}

#[test]
fn certified_write_without_exact_call_keeps_stored_interior() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort;
    use brokk_bifrost_flow::taint::compose::{
        CompositionProvider, InteriorObservation, InteriorSeed,
    };

    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            "def source():\n    return 'raw'\n\ndef sink(value):\n    pass\n\ndef run():\n    param = source()\n    values = ['old']\n    values[0] = param\n    result = values[0]\n    sink(result)\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let policy = COMPOSED_POLICY.replace("language rust", "language python");
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        )),
        &[&policy],
        |_rows, batch, _| {
            let memo = CompositionMemo::default();
            let cold = batch(&memo);
            let warm = batch(&memo);
            assert_eq!(cold, warm, "write-only stored witness is stable");
        },
        |provider, plan, request| {
            let (_, sink) = plan.value_flow().sinks().next().expect("bound sink");
            let handle = sink.point().procedure();
            assert_eq!(handle.semantics().certified_indexed_writes().len(), 1);
            assert!(handle.semantics().certified_calls().is_empty());
            let source_call = handle
                .semantics()
                .call_sites()
                .iter()
                .find(|call| call.result.is_some())
                .expect("source call has a result");
            let seeds = [InteriorSeed::Port(PartialFlowPort::CallResult {
                call: source_call.id,
                ordinal: None,
            })];
            let observations = [InteriorObservation::Sink {
                point: sink.point().id(),
                phase: sink.phase(),
                carrier: sink.carrier().clone(),
            }];
            let stored = provider
                .stored_interior_flows(&handle.durable_key(), &seeds, &observations, true, request)
                .expect("certified-write stored interior");
            assert_eq!(provider.local_witness_materializations_for_test(), 1);
            assert!(
                stored.flows.iter().any(|flow| flow.witness.is_some()),
                "the write-only path retains witness evidence"
            );
            (stored.flows, stored.completeness)
        },
    );
}

#[test]
fn composition_partial_flow_manifest_edit_warm_equals_cold() {
    const ORIGINAL: &str = "[package]\nname=\"memo-fixture\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n";
    let source =
        COMPOSED_SOURCE.replace("sink(moved);", "log::info!(\"{}\", &moved); sink(moved);");
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", ORIGINAL)
        .file("src/lib.rs", &source)
        .build();
    let cold_workspace = || {
        WorkspaceAnalyzer::build_ephemeral_footgun(
            std::sync::Arc::new(
                brokk_bifrost_analysis::FilesystemProject::new(project.root()).unwrap(),
            ),
            AnalyzerConfig::default(),
        )
        .unwrap()
    };
    let mut workspace = cold_workspace();
    let mut previous = None;
    for dependency in [
        "log=\"0.4\"",
        "log={package=\"not-log\",version=\"0.4\"}",
        "log=\"0.4\"",
    ] {
        let manifest = ORIGINAL.replace("log=\"0.4\"", dependency);
        std::fs::write(project.root().join("Cargo.toml"), &manifest).unwrap();
        workspace = workspace.update(&std::collections::BTreeSet::from([
            project.file("Cargo.toml")
        ]));
        let signature = |workspace: &WorkspaceAnalyzer| {
            let mut signature = None;
            with_composed_project(
                &project,
                workspace,
                SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
                    None,
                    SemanticModelOverlayStatus::NoModels,
                )),
                &[COMPOSED_POLICY],
                |_rows, batch, _analyzer| {
                    signature = Some(batch(&CompositionMemo::default()));
                },
                read_fixture_partials,
            );
            signature.unwrap()
        };
        let warm = signature(&workspace);
        let cold = cold_workspace();
        assert_eq!(
            warm,
            signature(&cold),
            "manifest-only edit must give the same cached policy flows as cold acquisition"
        );
        assert_eq!(
            warm.iter().any(|(alternate, _)| *alternate),
            dependency == "log=\"0.4\""
        );
        if let Some(previous) = previous {
            assert_ne!(
                warm, previous,
                "admission-only edit must invalidate the selected policy flow interpretation"
            );
        }
        previous = Some(warm);
    }
}

#[test]
fn selectors_enumerate_selected_alternate_before_binding() {
    let source =
        COMPOSED_SOURCE.replace("sink(moved);", "log::info!(\"{}\", &moved); sink(moved);");
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname=\"locator-refusal\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n")
        .file("src/lib.rs", &source).build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        std::sync::Arc::new(
            brokk_bifrost_analysis::FilesystemProject::new(project.root()).unwrap(),
        ),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let outcome = super::super::with_icfg_taint_engine_for_test(|| {
        evaluate_policy_source(
            project.root(),
            PolicySourceIdentity::new("test:locator-refusal"),
            COMPOSED_POLICY,
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &PolicyEvaluationOptions::new(PolicyEvaluationDate::from_ymd(2026, 11, 9).unwrap()),
            None,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
    })
    .unwrap();
    let [run] = outcome.report().runs() else {
        panic!("one policy run");
    };
    assert!(!run.findings().is_empty(), "{run:#?}");
    assert!(
        !run.diagnostics().iter().any(|diagnostic| diagnostic
            .message()
            .contains("candidate_alternate_locator_untranslated")),
        "{run:#?}"
    );
}

#[test]
#[hardwon("#11842: policy sweep memo must retain each interpretation gap set in both fill orders")]
fn composition_openness_sweep_interpretations() {
    use brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionBudget;
    use brokk_bifrost_flow::composition::{
        LocalOpennessClient, LocalTransferDiscovery, WorkspaceCompositionDiscovery,
    };
    use brokk_bifrost_flow::value_flow::{ValueFlowCache, WorkspaceValueFlowProvider};
    let source = format!(
        "{COMPOSED_SOURCE}\nfn emit(mut target:u32, value:u32) {{ log::info!(\"{{}}\", sink(log::debug!(\"{{}}\", {{target=value;value}}))); }}"
    );
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname=\"memo-fixture\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n")
        .file("src/lib.rs", &source).build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        )),
        &[COMPOSED_POLICY],
        |_rows, batch, _| {
            batch(&CompositionMemo::default());
        },
        |provider, _, request| {
            let artifact = workspace
                .materialize_program_semantics(&project.file("src/lib.rs"), request)
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let discovery = WorkspaceCompositionDiscovery::new(
                &workspace,
                WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
            );
            let base = artifact
                .procedures()
                .iter()
                .filter_map(|p| artifact.procedure_handle(p.id()))
                .find(|h| {
                    h.semantics()
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some("emit")
                })
                .unwrap();
            let selected = discovery
                .selected_procedure(&base.durable_key(), request)
                .unwrap();
            assert!(selected.is_candidate_alternate());
            assert_ne!(base.durable_key(), selected.durable_key());
            let execution = SemanticExecutionBudget::new(8);
            let expected = [&base, &selected].map(|h| {
                brokk_bifrost_flow::composition::openness_sweep(&discovery, h, &execution, request)
                    .unwrap()
            });
            assert_ne!(expected[0], expected[1]);
            for order in [[0, 1], [1, 0]] {
                provider.clear_sweeps_for_test();
                for index in order {
                    assert_eq!(
                        LocalOpennessClient::openness_sweep(
                            provider,
                            [&base, &selected][index],
                            request
                        )
                        .unwrap(),
                        expected[index]
                    );
                }
            }
            PolicyFlowSignature::new()
        },
    );
}

#[test]
#[hardwon(
    "#12107: returned-member refusal certification lacked a model-set receipt on dispatch memo hits"
)]
fn model_content_certificate_records_hits_and_invalidates_after_pack_content_changes() {
    use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogCoordinate, CatalogPackSourceKind, SemanticModelActivationEvidence,
        test_snapshot_from_compiled_pack,
    };
    use brokk_bifrost_analysis::analyzer::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
        capture_query_reads, verify_read_set,
    };
    use brokk_bifrost_flow::taint::compose::{CompositionProvider, IncompleteCause};
    let evidence = SemanticModelActivationEvidence {
        authored_block: None,
        language: "rust".into(),
        ecosystem: "cargo".into(),
        package: Some(CatalogCoordinate {
            name: "other".into(),
            version: Some("0.4.24".parse().unwrap()),
        }),
        module: None,
        toolchain: None,
        target: Some("x86_64-unknown-linux-gnu".into()),
        configuration: None,
        production_input_digest: None,
        verified_raw_artifacts: Vec::new(),
    };
    // Same pack identity, different callable parameter content.
    let before = test_snapshot_from_compiled_pack(
        crate::test_support::exact_other_callable_pack(),
        evidence.clone(),
        CatalogPackSourceKind::EphemeralWorkspace,
    );
    let after = test_snapshot_from_compiled_pack(
        crate::test_support::exact_other_unary_callable_pack(),
        evidence,
        CatalogPackSourceKind::EphemeralWorkspace,
    );
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"model-receipt\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file("src/lib.rs", COMPOSED_SOURCE)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let before_unpublished = Arc::clone(&before);
    let before_unpublished_digest = workspace
        .analyzer()
        .model_snapshot_digest(Some(&before_unpublished));
    let publish_overlay = |snapshot: Arc<
        brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
    >| {
        let overlay =
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlay::build(
                workspace.analyzer(),
                snapshot.active_models(),
                &CancellationToken::default(),
                u64::MAX,
                workspace.retention_budget(),
            )
            .unwrap();
        snapshot.test_with_overlay(Arc::new(overlay))
    };
    let before = publish_overlay(before);
    let after = publish_overlay(after);
    let before_digest = workspace.analyzer().model_snapshot_digest(Some(&before));
    let after_digest = workspace.analyzer().model_snapshot_digest(Some(&after));
    assert_ne!(before_digest, after_digest);
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            Some(Arc::clone(&before)),
            SemanticModelOverlayStatus::Ready,
        )),
        &[COMPOSED_POLICY],
        |_rows, batch, analyzer| {
            let memo = CompositionMemo::default();
            let (_, fill) = capture_query_reads(analyzer, || batch(&memo));
            memo.assert_content_dispatches_for_test();
            let hits = hit_counter(&memo, "dispatches")();
            let (_, replay) = capture_query_reads(analyzer, || batch(&memo));
            assert!(
                hit_counter(&memo, "dispatches")() > hits,
                "exercise the dispatch memo hit"
            );
            let model_key = ReadKey::Models(before_digest);
            for receipt in [&fill, &replay] {
                assert!(
                    receipt.keys().contains(&model_key),
                    "certified consult must carry the actual model publication"
                );
                // Verify this consult's certificate independently of other
                // publication views recorded by the source-absent fixture.
                let model_reads = receipt
                    .keys()
                    .into_iter()
                    .filter(|key| key == &model_key)
                    .collect::<Vec<_>>();
                let verify = |models| {
                    verify_read_set(
                        &workspace,
                        &ChangedFacts::between(&workspace, &workspace),
                        &HeadInputs {
                            models,
                            policy_semantic_hash: before_digest,
                            policy_source: before_digest,
                            configuration: before_digest,
                            epoch: before_digest,
                        },
                        &model_reads,
                        LookupReplayLimits::default(),
                        &NoSummaryAnswers,
                        &mut LookupMemo::new(),
                    )
                };
                assert!(verify(before_digest).is_unchanged());
                assert!(
                    !verify(after_digest).is_unchanged(),
                    "a changed pack payload must invalidate the consulting unit, including after a memo hit"
                );
            }
        },
        |provider, plan, request| {
            // Consult after composition so the second invocation exercises a
            // dispatch memo hit. Isolate the certificate's own receipt: model
            // lookups made elsewhere cannot stand in for this consult's read.
            let signature = compose_fixture(provider, plan, request);
            provider.assert_content_partial_flows_for_test();
            let (cause, proof) = capture_query_reads(workspace.analyzer(), || {
                provider.certify_model_content_refusal(request)
            });
            assert_eq!(cause, IncompleteCause::Content);
            assert_eq!(proof.keys(), vec![ReadKey::Models(before_digest)]);
            signature
        },
    );
    // This snapshot deliberately has no overlay, so the actual projected
    // source consult must stay Provider. Its model-set read must nevertheless
    // reach each consumer when the unit retains and replays the entry.
    let projected = COMPOSED_POLICY
        .replace(
            ":schema-version 1\n      :id",
            ":schema-version 2\n      :id",
        )
        .replace(
            ":bind return-value",
            ":bind (return-value :path [(tuple :index 0)])",
        );
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            Some(before_unpublished),
            SemanticModelOverlayStatus::Ready,
        )),
        &[&projected],
        |_rows, batch, analyzer| {
            let memo = CompositionMemo::default();
            let (_, fill) = capture_query_reads(analyzer, || batch(&memo));
            let (_, replay) = capture_query_reads(analyzer, || batch(&memo));
            for receipt in [&fill, &replay] {
                assert!(
                    receipt
                        .keys()
                        .contains(&ReadKey::Models(before_unpublished_digest)),
                    "the projection's creation read must reach the consuming unit on fill and replay: {:?}",
                    receipt.keys()
                );
            }
        },
        |provider, plan, request| {
            use brokk_bifrost_flow::taint::compose::{CompositionBudget, compose_taint_batch};
            compose_taint_batch(
                plan,
                provider,
                CompositionBudget {
                    max_procedures: 64,
                    max_hops: 4096,
                    max_callers_per_procedure: 64,
                },
                request,
            )
            .expect("the composition runs");
            let signature = provider.assert_retained_partial_receipts_for_test(request);
            assert!(
                provider
                    .consulted_refusal_messages()
                    .iter()
                    .any(|notice| matches!(
                        &notice.record,
                        Some(crate::taint_policy::output_diagnostic::OutputDiagnosticRecord::ProviderRefusal {
                            reason: crate::taint_policy::RefusalReason::ReturnProjection { .. },
                            cause: IncompleteCause::Operational(
                                brokk_bifrost_flow::taint::compose::OperationalCause::Provider
                            ),
                            ..
                        })
                    )),
                "missing overlay must refuse the actual projected source as Provider"
            );
            signature
        },
    );
}

#[test]
#[hardwon("#12846: returned-member uncertainty must survive a dispatch memo hit")]
fn returned_member_certainty_and_reason_survive_dispatch_memo_hit() {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogOptions, CompilerOptions, SemanticModelActivationControl,
        SemanticModelActivationEvidence, SemanticModelActivationRequest,
        SemanticModelControlAction, SemanticModelControlScope, SemanticModelPackSelector,
        SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome, SemanticPackCatalog,
        SessionPackSource, SessionPackSourceKind, SourceFormat, compile_source,
    };
    use brokk_bifrost_flow::taint::compose::{
        CompositionBudget, Incompleteness, compose_taint_batch,
    };
    use serde_json::json;

    // Inline synthetic declarations keep this source-owned test independent
    // of private root fixtures. A complete factory describes no return content;
    // the reader nevertheless projects a member of that return across a path
    // from `source()` to `unwrap()` that crosses `factory`.
    let locator = |symbol: &str| json!({"kind":"artifact", "path":"fixture.rs", "symbol":symbol});
    let types: Vec<_> = [
        ("std", "module"),
        ("std.memo_fixture", "module"),
        ("std.memo_fixture.Api", "module"),
        ("std.memo_fixture.Outcome", "enum"),
    ]
    .into_iter()
    .map(|(name, kind)| {
        json!({"id":name.to_lowercase(), "name":name,
            "type_kind":kind, "visibility":"public", "locator":locator(name),
            "callable_surface_complete":true})
    })
    .collect();
    let members = vec![
        json!({"id":"ok", "owner":"std.memo_fixture.outcome", "name":"Ok",
            "member_kind":"constant", "visibility":"public",
            "signature":{"parameters":[{"type":{"kind":"tuple", "elements":[{"kind":"named", "name":"u64"},{"kind":"named", "name":"u64"}]}}]},
            "locator":locator("std.memo_fixture.Outcome.Ok")}),
        json!({"id":"factory", "owner":"std.memo_fixture.api", "name":"factory",
            "member_kind":"function", "visibility":"public", "callable_family_complete":true,
            "signature":{"parameters":[], "returns":{"kind":"declared",
                "id":"std.memo_fixture.outcome", "arguments":[]}},
            "locator":locator("std.memo_fixture.Api.factory")}),
        json!({"id":"read", "owner":"std.memo_fixture.outcome", "name":"unwrap",
            "member_kind":"method", "visibility":"public", "callable_family_complete":true,
            "receiver":{"pointer":true},
            "signature":{"parameters":[], "returns":{"kind":"tuple", "elements":[{"kind":"named", "name":"u64"},{"kind":"named", "name":"u64"}]}},
            "locator":locator("std.memo_fixture.Outcome.unwrap")}),
    ];
    let pack = json!({"schema_version":35, "pack_id":"test.memo-return-content",
    "version":"1.0.0", "producer":{"name":"test", "version":"1.0.0"},
    "language":"rust", "ecosystem":"cargo", "compatibility":{"toolchains":[]},
    "provenance":{"source":"test-only synthetic declarations"}, "license":"NOASSERTION",
    "completeness":"complete", "safety":{"generated_code_only":false,"review_required":false},
    "shards":[
        {"id":"declarations", "activation":[{}], "payload":{"kind":"declaration_facts",
            "types":types, "members":members}},
        {"id":"summaries", "activation":[{}], "payload":{"kind":"procedure_summaries",
            "summaries":[
                {"id":"summary.factory", "target":{"path":"fixture.rs",
                    "symbol":"std.memo_fixture.Api.factory", "parameter_count":0,"has_receiver":false},
                    "completeness":"complete", "transfers":[], "effects":[]},
                {"id":"summary.read", "target":{"path":"fixture.rs",
                    "symbol":"std.memo_fixture.Outcome.unwrap", "parameter_count":0,"has_receiver":true},
                    "completeness":"complete", "covers_overrides":true, "effects":[],
                    "transfers":[{"input":{"kind":"receiver", "path":[
                        {"variant":{"declaration":"ok"}}, {"tuple":0}]},
                        "exit_kind":"normal", "output":{"kind":"normal_return"}, "value_transfer":{"kind":{"kind":"aggregate_copy"},"operation":{"kind":"none"}}}]}
            ]}}
    ]});
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let mut activation = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
        evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "rust".into(),
            ecosystem: "cargo".into(),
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
    };
    for kind in ["declaration_facts", "procedure_summaries"] {
        let mut source = pack.clone();
        let id = format!("test.memo-return-{kind}").replace('_', "-");
        source["pack_id"] = json!(id);
        source["shards"]
            .as_array_mut()
            .unwrap()
            .retain(|shard| shard["payload"]["kind"] == kind);
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        catalog
            .register_session_pack(
                &compiled,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: id.clone(),
                },
            )
            .unwrap();
        activation.controls.push(SemanticModelActivationControl {
            scope: SemanticModelControlScope::Workspace,
            action: SemanticModelControlAction::Enable,
            selector: SemanticModelPackSelector {
                pack_id: id,
                version: None,
                manifest_digest: None,
            },
        });
    }
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname=\"memo-return\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")
        .file("src/lib.rs", "use std::memo_fixture::{Api, Outcome};\nfn source() -> Outcome { Api::factory() }\npub fn run(c: bool) { let t = source(); let mut out = Api::factory(); if c { out = t; } sink(out.unwrap().0); }\nfn sink(value:u64) {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let (outcome, activation_read) =
        brokk_bifrost_analysis::analyzer::semantic_model::acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &activation,
            &CancellationToken::default(),
        );
    let SemanticModelRuntimeOutcome::Ready { .. } = outcome else {
        panic!("synthetic models activate")
    };

    let policy = COMPOSED_POLICY
        .replace(
            ":schema-version 1\n      :id",
            ":schema-version 2\n      :id",
        )
        .replace(
            ":bind return-value :labels [attacker-controlled])",
            r#":bind return-value :labels [attacker-controlled])
          (source :id unused-projection :display-name "unused projection" :categories [input.user]
            :selector (rql :schema-version 1 (language rust (call :callee (name "unused"))))
            :bind (return-value :path [(tuple :index 0)]) :labels [attacker-controlled])"#,
        );

    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(activation_read),
        &[&policy],
        |_rows, batch, _| {
            let memo = CompositionMemo::default();
            let cold = batch(&memo);
            let before = hit_counter(&memo, "dispatches")();
            let warm = batch(&memo);
            assert!(
                hit_counter(&memo, "dispatches")() > before,
                "exercise an actual memo hit"
            );
            assert_eq!(cold, warm, "certainty and the Model reason survive the hit");
            assert_eq!(cold, (vec![false], true));
        },
        |provider, plan, request| {
            let outcome = compose_taint_batch(
                plan,
                provider,
                CompositionBudget {
                    max_procedures: 64,
                    max_hops: 4096,
                    max_callers_per_procedure: 64,
                },
                request,
            )
            .unwrap();
            let certain: Vec<_> = outcome
                .report
                .findings()
                .iter()
                .flat_map(|f| f.origins().evidence().iter().map(|o| o.has_certain_path()))
                .collect();
            let reason = outcome.incompleteness.iter().any(|note| matches!(note,
                Incompleteness::Model {reason,..} if reason.as_ref()=="a call model does not describe a returned member"));
            (certain, reason)
        },
    );
}

#[test]
#[hardwon(
    "#12986: first initialization of an uninitialized place counted as a droppable replacement"
)]
fn first_initialization_keeps_policy_execution_inventory_complete() {
    use brokk_bifrost_flow::taint::compose::CompositionProvider;
    let source = format!("{COMPOSED_SOURCE}\nfn first() {{ let x; x = 10; }}");
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"first-init\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file("src/lib.rs", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        )),
        &[COMPOSED_POLICY],
        |_rows, batch, _| {
            batch(&CompositionMemo::default());
        },
        |provider, _, request| {
            let artifact = workspace
                .materialize_program_semantics(&project.file("src/lib.rs"), request)
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let first = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure.locator().declaration().last_segment_name() == Some("first")
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .unwrap();
            let inventory = provider.invocations(&first.durable_key(), request).unwrap();
            assert!(
                matches!(
                    inventory.coverage,
                    brokk_bifrost_flow::taint::compose::Completeness::Complete
                ),
                "{inventory:?}"
            );
            assert!(inventory.sites.is_empty());
        },
    );
}

#[test]
#[hardwon("#18181: Run gate dropped run-constant Other / unit-owned stores mislabelled")]
fn refused_dispatch_budget_is_local_to_its_unit() {
    use brokk_bifrost_analysis::analyzer::semantic::SemanticWork;
    use brokk_bifrost_flow::taint::compose::CompositionProvider;
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", COMPOSED_SOURCE)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let units = std::cell::Cell::new(0);
    with_composed_project(
        &project,
        &workspace,
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        )),
        &[COMPOSED_POLICY],
        |_rows, batch, _| {
            let memo = CompositionMemo::default();
            batch(&memo);
            assert_eq!(
                memo.dispatch_count_for_test(),
                0,
                "the run must not retain A's budget-dependent dispatch"
            );
            batch(&memo);
            assert_eq!(units.get(), 2);
        },
        |provider, plan, request| {
            let unit = units.get();
            units.set(unit + 1);
            let (_, sink) = plan.value_flow().sinks().next().expect("bound sink");
            let handle = sink.point().procedure();
            let call = handle
                .semantics()
                .call_sites()
                .iter()
                .find(|call| call.result.is_some())
                .expect("source call");
            let key = (handle.durable_key(), call.id);
            if unit == 0 {
                provider.force_dispatch_budget_stop_for_test();
                let cancellation = CancellationToken::default();
                let mut budget = SemanticBudget::new(SemanticWork::uniform(12000)).unwrap();
                let (first, _) = provider
                    .dispatch(&key, &mut SemanticRequest::new(&mut budget, &cancellation))
                    .expect("the budget-stopped build returns its partial dispatch");
                assert!(matches!(
                    first.completeness,
                    brokk_bifrost_flow::taint::compose::Completeness::Incomplete { .. }
                ));
                assert!(
                    budget.refusal_count() > 0,
                    "the fill recorded a semantic budget refusal"
                );
                assert_eq!(provider.dispatch_builds_for_test(), 1);
                assert_eq!(
                    provider.retained_dispatches_for_test(),
                    0,
                    "the successful budget-dependent dispatch must not enter the run memo"
                );
                // Model the exhausted lane after the partial result: a second
                // read must stop before it can repeat charged inner work.
                let before_fill = budget.performed();
                assert!(
                    before_fill.program_points > 0,
                    "the first build must perform real work"
                );
                budget
                    .admit(budget.remaining())
                    .expect("fill the remaining semantic lanes");
                let first_work = budget.performed();
                assert!(
                    first_work.program_points > 0,
                    "the first build must perform real work"
                );
                let _second =
                    provider.dispatch(&key, &mut SemanticRequest::new(&mut budget, &cancellation));
                assert_eq!(
                    budget.performed(),
                    first_work,
                    "a repeated refusal must not repeat charged inner work"
                );
            } else {
                let before = provider.dispatches_made();
                let (answer, _) = provider
                    .dispatch(&key, request)
                    .expect("larger-budget dispatch completes");
                assert!(matches!(
                    answer.completeness,
                    brokk_bifrost_flow::taint::compose::Completeness::Complete
                ));
                assert!(
                    provider.dispatches_made() > before,
                    "unit B builds its own dispatch"
                );
                assert_eq!(
                    request.budget.refusal_count(),
                    0,
                    "unit B must not inherit A's refusal"
                );
            }
        },
    );
}
