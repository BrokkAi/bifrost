//! Integration tests for explanation schemas, adapters, and the host entry point.
//!
//! The fixtures build a real analyzer over real source, load real policies,
//! and evaluate them, so the `why` parity test compares against evidence the
//! production evaluator actually retained rather than against a hand-built
//! stand-in.

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus;
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::{
    AnalyzerConfig, Language, Project, ProjectFile, TestProject, WorkspaceAnalyzer,
};
use brokk_bifrost_js_ts_analysis::TypescriptAnalyzer;
use brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits;

use crate::budget::PolicyBudget;
use crate::coordinator::{PolicyEvaluationInput, PolicyEvaluationOptions, evaluate_policy_inputs};
use crate::definition::PolicyAnalysisType;
use crate::evaluator::{DefaultPolicyEvaluator, PolicyEvaluationContext, PolicyEvaluator};
use crate::finding::{
    PolicyFindingEvidence, PolicyIncompleteReason, PolicyObligation, PolicyObligationKind,
    PolicyRun, PolicyRunCompletion, PolicySourceLocation,
};
use crate::finding_identity::PolicyFindingId;
use crate::registry::PolicyRegistry;
use crate::report::PolicyReportDiagnosticCode;
use crate::resolved::LoadedPolicy;
use crate::source::PolicySourceIdentity;

use super::host::{ExplanationTarget, explain_policy_inputs, rank_policy_near_misses};
use super::model::{
    ExplainError, ExplanationBudgetLimit, ExplanationGeneration, ExplanationLimits,
    ExplanationNodeKind, ExplanationOutcome, ExplanationQuestion, ExplanationSubject,
    POLICY_EXPLANATION_FORMAT, PolicyExplanation,
};
use super::near_miss::{
    NearMissCandidates, NearMissEnumeration, PolicyNearMissRanking, rank_near_misses,
};
use super::why::{explain_finding, explain_match_finding};
use super::why_not::{
    ExplanationCandidate, MATCH_SELECTOR_PATH, PrefixExecution, explain_candidate,
    explain_match_candidate, row_covers_candidate, run_prefixes,
};

use crate::inline_project::InlineTestProject;

/// The status these explanations state. These tests check evidence projection,
/// not semantic-model coverage.
const NO_MODELS: &SemanticModelOverlayStatus = &SemanticModelOverlayStatus::NoModels;

#[cfg(test)]
mod typestate_contract_tests;

/// One class with one member plus a free function, so a candidate can sit
/// inside a class but outside every member.
const MEMBERS_POLICY: &str = r#"(policy
  :id "test.explain.members"
  :name "Members"
  :message "Widget members are reported"
  :severity warning
  :analysis (analysis :type match :selector
    (rql (members (enclosing-decl (class :name "Widget"))))))"#;

const REFERENCE_TARGET_POLICY: &str = r#"(policy
  :id "test.explain.reference-target"
  :name "Render reference targets"
  :message "render reference targets are reported"
  :severity warning
  :analysis (analysis :type match :selector
    (rql (occurrence-target
      (occurrences-of (enclosing-decl (function :name "render")))))))"#;

const ASSERTION_POLICY: &str = r#"(policy
  :id "test.explain.assertion"
  :name "Assertion"
  :message "render must be a declaration name"
  :severity warning
  :analysis (analysis
    :type assertion
    :subject (rql (identifier :text/regex "^render$" :capture "target"))
    :asserts [
      (assert :id declared :at "target" :role declaration_name :expect declaration
              :cardinality (exactly 1))
    ]))"#;

const TAINT_POLICY: &str = r#"(policy
  :id "test.explain.taint"
  :name "Taint"
  :message (generated-message :relation can-reach)
  :severity warning
  :analysis (analysis
    :type taint
    :mode may
    :sources (endpoint-set :entries [
      (source :id alpha :display-name "user input" :categories [input.user]
        :selector (rql (name "alpha")) :bind return-value :labels [untrusted])])
    :sinks (endpoint-set :entries [
      (sink :id store :display-name "sensitive store" :categories [data.sensitive]
        :selector (rql (name "store")) :dangerous-operand matched-value
        :accepts [untrusted])])))"#;

const CANDIDATE_HIERARCHY_RELATIONAL: &str = r#"(policy
  :id "test.explain.relational.candidate-hierarchy"
  :name "Declaration sites have candidate hierarchy hops"
  :message "every declaration occurrence must produce a candidate hierarchy row"
  :severity error
  :analysis (analysis
    :type assertion
    (bind :name site :query (rql (occurrences :role [declaration_name])))
    (bind :name hop :query
      (rql (candidate-hierarchy (occurrences :role [declaration_name]))))
    (join :left site :right hop :kind anti :on ((ast_id ast_id)))
    (group :name orphaned :by (site.ast_id)
      (aggregate :name sites :op count))
    (assert :group orphaned :value sites :cardinality (exactly 0))))"#;

const RELATIONAL_TWO_DECLARATIONS: &str = "export function render(): number {\n  return 1;\n}\n\nexport function second(): number {\n  return 2;\n}\n";

const UNSCOPED_POLICY: &str = r#"(policy
  :id "test.near-miss.unscoped"
  :name "Anything called render"
  :message "render is reported"
  :severity warning
  :analysis (analysis :type match :selector (rql (name "render"))))"#;

const FIXTURE: &str = "export class Widget {\n  render() {}\n}\nexport function loose() {}\n";

/// A one-stage selector: the seed alone decides everything.
const LOOSE_POLICY: &str = r#"(policy
  :id "test.explain.loose"
  :name "Loose"
  :message "loose is reported"
  :severity warning
  :analysis (analysis :type match :selector (rql (function :name "loose"))))"#;

/// A selector whose relation moves from the declaration anchor to a reference
/// anchor elsewhere in the file.
const REFERENCES_POLICY: &str = r#"(policy
  :id "test.explain.references"
  :name "Render references"
  :message "render references are reported"
  :severity warning
  :analysis (analysis :type match :selector
    (rql (references-of (enclosing-decl (function :name "render"))))))"#;

/// A two-prefix selector used to pin execution accounting when presentation
/// stops after the source stage.
const WIDGET_DECLARATION_POLICY: &str = r#"(policy
  :id "test.explain.widget-declaration"
  :name "Widget declaration"
  :message "Widget is reported"
  :severity warning
  :analysis (analysis :type match :selector
    (rql (enclosing-decl (class :name "Widget")))))"#;

/// A relational assertion source: one `render` declaration plus one value read
/// of it, so the value-read plan below has exactly one violating group.
const RELATIONAL_FIXTURE: &str =
    "export function render(): number {\n  return 1;\n}\n\nexport const alias = render;\n";

/// The same shape with a second value read, so a one-row pipeline budget
/// truncates the binding and leaves the run inconclusive with a finding.
const RELATIONAL_TWO_READS: &str = "export function render(): number {\n  return 1;\n}\n\nexport const alias = render;\nexport const second = render;\n";

/// Two reference sites with the same semantic target. Their detailed semantic
/// key is shared, so exact why-not lineage must also retain source identity.
const TWO_RENDER_REFERENCES: &str = "export function render(): number {\n  return 1;\n}\n\nexport const first = render;\nexport const second = render;\n";

/// A member access, so both the occurrence binding and the receiver-outcome
/// binding's RQL pipeline retain the candidate.
const MEMBER_FIXTURE: &str = "class Service {\n  run(): number {\n    return 1;\n  }\n}\n\nexport function caller(service: Service) {\n  return service.run();\n}\n";

/// Forbid value reads through a relational row plan. One binding, one group,
/// one assertion, so each read violates on its own exact source range.
const FORBID_READS_RELATIONAL: &str = r#"(policy
  :id "test.explain.relational"
  :name "No value reads"
  :message "value reads are forbidden in this fixture"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name read :query (rql (occurrences :role [value_reference])))
    (group :name by-read :by (read.ast_id)
      (aggregate :name reads :op count))
    (assert :group by-read :value reads :cardinality (exactly 0))))"#;

/// The same invariant, but the binding admits the declaration name as well as
/// the value reference and an authored `filter` narrows it back to the reads.
/// The declaration name's row therefore exists in the binding's query, and a
/// predicate rather than the query is what removes it.
const FILTERED_READS_RELATIONAL: &str = r#"(policy
  :id "test.explain.relational.filter"
  :name "No value reads"
  :message "value reads are forbidden in this fixture"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name read :query
      (rql (filter :where ((role eq value_reference))
        (occurrences :role [declaration_name value_reference]))))
    (group :name by-read :by (read.ast_id)
      (aggregate :name reads :op count))
    (assert :group by-read :value reads :cardinality (exactly 0))))"#;

/// Two bindings that both retain a value reference, with a filter over the
/// second one only. A filter narrows the relation it names and no other, so the
/// first binding's row must reach the unreplayed join untouched.
const SCOPED_FILTER_RELATIONAL: &str = r#"(policy
  :id "test.explain.relational.scoped-filter"
  :name "Scoped filter"
  :message "a filter narrows only the relation it names"
  :severity warning
  :analysis (analysis
    :type assertion
    (bind :name read :query (rql (occurrences :role [value_reference])))
    (bind :name other :query
      (rql (filter :where ((role eq declaration_name))
        (occurrences :role [declaration_name value_reference]))))
    (join :left read :right other :kind inner :on ((ast_id ast_id)))
    (group :name by-read :by (read.ast_id)
      (aggregate :name reads :op count))
    (assert :group by-read :value reads :cardinality (exactly 0))))"#;

/// The same invariant over two bindings, with the second projecting the
/// first binding's sites through receiver analysis into outcome rows.
const TWO_BINDING_RELATIONAL: &str = r#"(policy
  :id "test.explain.relational.two"
  :name "Member sites have receiver outcomes"
  :message "every member occurrence must produce a receiver outcome row"
  :severity error
  :analysis (analysis
    :type assertion
    (bind :name site :query (rql (occurrences :role [member_position])))
    (bind :name receiver :query
      (rql (receiver-outcome (occurrences :role [member_position]))))
    (join :left site :right receiver :kind anti :on ((ast_id site_ast_id)))
    (group :name orphaned :by (site.ast_id)
      (aggregate :name sites :op count))
    (assert :group orphaned :value sites :cardinality (exactly 0))))"#;

struct Fixture {
    _temp: tempfile::TempDir,
    analyzer: TypescriptAnalyzer,
    flow_state: brokk_bifrost_flow::FlowWorkspaceState,
}

impl Fixture {
    fn new() -> Self {
        Self::with_source(FIXTURE)
    }

    fn with_source(source: &str) -> Self {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "app.ts")
            .write(source)
            .expect("write fixture");
        let analyzer =
            TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
        Self {
            _temp: temp,
            analyzer,
            flow_state: brokk_bifrost_flow::FlowWorkspaceState::new(),
        }
    }

    fn context(&self) -> PolicyEvaluationContext<'_> {
        PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: &self.analyzer,
            workspace: None,
            flow_state: &self.flow_state,
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &[],
            incremental: None,
            identifier_typos: None,
        }
    }

    fn run(&self, source: &str) -> PolicyRun {
        self.run_with_budget(source, PolicyBudget::default())
    }

    fn run_with_budget(&self, source: &str, mut budget: PolicyBudget) -> PolicyRun {
        let registry = registry(source);
        let policy = registry.policies().next().expect("one loaded policy");
        DefaultPolicyEvaluator::new()
            .evaluate(policy, &self.context(), &mut budget)
            .expect("policy evaluation")
    }
}

fn registry(source: &str) -> PolicyRegistry {
    crate::test_support::registry_with_policy("test:explain", source, "valid policy source")
}

fn with_policy<R>(source: &str, body: impl FnOnce(&LoadedPolicy) -> R) -> R {
    let registry = registry(source);
    let policy = registry.policies().next().expect("one loaded policy");
    body(policy)
}

fn candidate(needle: &str) -> ExplanationCandidate {
    candidate_in(FIXTURE, needle)
}

fn only_finding(run: &PolicyRun) -> PolicyFindingId {
    assert_eq!(run.findings().len(), 1, "fixture expects one finding");
    run.findings()[0].id()
}

fn stage_labels(explanation: &PolicyExplanation) -> Vec<(String, ExplanationOutcome)> {
    explanation
        .root()
        .children()
        .iter()
        .filter(|node| node.kind() == ExplanationNodeKind::SelectorStage)
        .map(|node| (node.label().to_string(), node.outcome()))
        .collect()
}

fn assert_node_limit_truncation(
    full: &PolicyExplanation,
    bounded: &PolicyExplanation,
    max_nodes: usize,
) {
    let max_nodes = u64::try_from(max_nodes).expect("test node limit fits u64");
    assert!(full.node_count() > max_nodes);
    assert_eq!(bounded.node_count(), max_nodes);
    assert!(bounded.truncation().nodes_truncated());
    assert_eq!(
        bounded.truncation().omitted_nodes_lower_bound(),
        full.node_count() - max_nodes
    );
}

fn assert_explanation_locations_are_retained(
    explanation: &PolicyExplanation,
    retained: &[PolicySourceLocation],
) {
    for node in explanation.nodes() {
        if let Some(location) = node.location() {
            assert!(
                retained.contains(location),
                "node {} carries a location the finding never retained: {location:?}",
                node.label()
            );
        }
    }
}

fn assert_explanations_serialize_identically(
    first: &PolicyExplanation,
    second: &PolicyExplanation,
) {
    assert_eq!(first.to_json(), second.to_json());
}

// --- schema and determinism -------------------------------------------------

// --- why: parity with retained evidence -------------------------------------

// --- why: error conditions --------------------------------------------------

// --- bounds -----------------------------------------------------------------

// --- candidate containment --------------------------------------------------

#[test]
fn a_point_candidate_is_covered_by_a_half_open_row_span() {
    let point = ExplanationCandidate::at_offset("app.ts", 10).expect("candidate");
    assert!(point.is_point());
    assert!(row_covers_candidate(Some(&(10..11)), &point));
    assert!(row_covers_candidate(Some(&(0..20)), &point));
    assert!(row_covers_candidate(Some(&(10..10 + 1)), &point));
    // The end is exclusive, so a point at the end is outside.
    assert!(!row_covers_candidate(Some(&(0..10)), &point));
    assert!(!row_covers_candidate(Some(&(11..20)), &point));
}

#[test]
fn a_degenerate_empty_row_covers_only_its_own_point() {
    let point = ExplanationCandidate::at_offset("app.ts", 10).expect("candidate");
    assert!(row_covers_candidate(Some(&(10..10)), &point));
    assert!(!row_covers_candidate(Some(&(9..9)), &point));

    let region = ExplanationCandidate::in_range("app.ts", 10, 11).expect("candidate");
    assert!(!row_covers_candidate(Some(&(10..10)), &region));
}

#[test]
fn a_range_candidate_needs_full_containment_not_overlap() {
    let region = ExplanationCandidate::in_range("app.ts", 10, 20).expect("candidate");
    assert!(!region.is_point());
    assert!(row_covers_candidate(Some(&(10..20)), &region));
    assert!(row_covers_candidate(Some(&(0..30)), &region));
    // Overlap is not containment.
    assert!(!row_covers_candidate(Some(&(15..25)), &region));
    assert!(!row_covers_candidate(Some(&(5..15)), &region));
    assert!(!row_covers_candidate(Some(&(11..20)), &region));
}

// --- why-not ----------------------------------------------------------------

fn why_not(
    fixture: &Fixture,
    source: &str,
    candidate: &ExplanationCandidate,
    budget: &PolicyBudget,
) -> PolicyExplanation {
    with_policy(source, |policy| {
        explain_match_candidate(
            policy,
            &fixture.context(),
            candidate,
            budget,
            &ExplanationLimits::default(),
        )
        .expect("explanation")
    })
}

#[test]
fn why_not_lineage_distinguishes_sibling_sites_with_the_same_semantic_key() {
    let fixture = Fixture::with_source(TWO_RENDER_REFERENCES);
    let first = TWO_RENDER_REFERENCES
        .find("render;")
        .expect("fixture contains the first reference");
    let second = TWO_RENDER_REFERENCES
        .rfind("render;")
        .expect("fixture contains the second reference");
    assert_ne!(first, second);
    let reference = ExplanationCandidate::at_offset(
        "app.ts",
        u64::try_from(second).expect("fixture offsets fit u64"),
    )
    .expect("candidate");
    let explanation = why_not(
        &fixture,
        REFERENCES_POLICY,
        &reference,
        &PolicyBudget::default(),
    );

    let reference_stage = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "references_of")
        .expect("reference stage");
    let actual = reference_stage.actual().expect("retained row identity");
    let second_range = format!("bytes [{second}, {})", second + "render".len());
    let first_range = format!("bytes [{first}, {})", first + "render".len());
    assert!(actual.contains(&second_range), "{actual}");
    assert!(!actual.contains(&first_range), "{actual}");

    let repeated = why_not(
        &fixture,
        REFERENCES_POLICY,
        &reference,
        &PolicyBudget::default(),
    );
    assert_eq!(explanation.to_json(), repeated.to_json());
    let other_fixture = Fixture::with_source(TWO_RENDER_REFERENCES);
    let independent = why_not(
        &other_fixture,
        REFERENCES_POLICY,
        &reference,
        &PolicyBudget::default(),
    );
    assert_eq!(explanation.to_json(), independent.to_json());
}

#[test]
fn why_not_does_not_blame_a_complete_seed_when_a_later_anchor_change_is_incomplete() {
    let fixture = Fixture::with_source(TWO_RENDER_REFERENCES);
    let second = TWO_RENDER_REFERENCES
        .rfind("render;")
        .expect("fixture contains the second reference");
    let reference = ExplanationCandidate::at_offset(
        "app.ts",
        u64::try_from(second).expect("fixture offsets fit u64"),
    )
    .expect("candidate");
    let budget = PolicyBudget::builder()
        .with_max_findings(1)
        .expect("one retained finding")
        .build()
        .expect("bounded policy budget");

    let explanation = why_not(&fixture, REFERENCES_POLICY, &reference, &budget);

    assert_eq!(
        stage_labels(&explanation),
        vec![(String::from("seed"), ExplanationOutcome::Unknown)],
        "the complete declaration seed cannot exclude a reference candidate that the bounded relation may have omitted"
    );
    assert_eq!(explanation.outcome(), ExplanationOutcome::Unknown);
    assert!(
        !explanation.root().children_truncated(),
        "every prefix executed; uncertainty comes from the later query's completion, not the prefix budget"
    );
    let seed = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "seed")
        .expect("seed stage");
    assert!(
        seed.reasons()
            .contains(&PolicyIncompleteReason::QueryResultLimit),
        "the seed carries the exact reason the later anchor-changing prefix could not prove absence: {seed:?}"
    );
}

#[test]
fn prefix_walk_charges_preexecuted_prefixes_that_are_not_presented() {
    let fixture = Fixture::new();
    let budget = PolicyBudget::default();
    with_policy(WIDGET_DECLARATION_POLICY, |policy| {
        let selector = policy
            .resolved_selectors()
            .iter()
            .find(|selector| selector.path.as_str() == MATCH_SELECTOR_PATH)
            .expect("match selector");
        let (_, query) = selector.as_query().expect("query selector");
        let walk = run_prefixes(
            query,
            &fixture.context(),
            &candidate("loose"),
            &budget,
            2,
            PrefixExecution::AnalyzerOnly,
            budget.max_findings(),
            false,
        );

        assert_eq!(walk.executed(), 2, "the seed and deepest prefix both ran");
        assert_eq!(
            walk.into_stages().len(),
            1,
            "presentation stops when the source proves the candidate absent"
        );
    });
}

#[test]
fn why_not_reports_unknown_rather_than_failed_when_the_prefix_query_is_incomplete() {
    let fixture = Fixture::new();
    let budget = PolicyBudget::builder()
        .with_query_limits(CodeQueryExecutionLimits {
            max_scanned_source_bytes: 1,
            ..CodeQueryExecutionLimits::default()
        })
        .expect("query limits")
        .build()
        .expect("budget");
    let explanation = why_not(&fixture, LOOSE_POLICY, &candidate("Widget"), &budget);

    assert_eq!(
        explanation.outcome(),
        ExplanationOutcome::Unknown,
        "an incomplete query never proves absence"
    );
    let stage = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.kind() == ExplanationNodeKind::SelectorStage)
        .expect("one stage");
    assert_eq!(stage.outcome(), ExplanationOutcome::Unknown);
    assert!(
        !stage.reasons().is_empty(),
        "an unknown stage names why it could not decide"
    );
    let obligation = stage
        .children()
        .iter()
        .find(|node| node.kind() == ExplanationNodeKind::CoverageObligation)
        .expect("a coverage obligation under the undecided stage");
    assert_eq!(obligation.outcome(), ExplanationOutcome::Unknown);
}

// --- relational assertions: why ---------------------------------------------

/// A fixture over `RELATIONAL_FIXTURE`, so a relational plan has a real
/// violating group to explain.
fn relational_fixture() -> Fixture {
    Fixture::with_source(RELATIONAL_FIXTURE)
}

fn candidate_in(source: &str, needle: &str) -> ExplanationCandidate {
    let offset = u64::try_from(source.find(needle).expect("fixture contains the needle"))
        .expect("fixture offsets fit u64");
    ExplanationCandidate::at_offset("app.ts", offset).expect("workspace-relative path")
}

fn relational_candidate(needle: &str) -> ExplanationCandidate {
    candidate_in(RELATIONAL_FIXTURE, needle)
}

fn child_labels(
    node: &super::model::ExplanationNode,
    kind: ExplanationNodeKind,
) -> Vec<(String, ExplanationOutcome)> {
    node.children()
        .iter()
        .filter(|child| child.kind() == kind)
        .map(|child| (child.label().to_string(), child.outcome()))
        .collect()
}

#[test]
fn why_carries_every_retained_representative_row_with_its_exact_location() {
    let fixture = relational_fixture();
    let run = fixture.run(FORBID_READS_RELATIONAL);
    let id = only_finding(&run);
    let explanation =
        explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("explanation");
    let finding = &run.findings()[0];

    let assertion = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.kind() == ExplanationNodeKind::Assertion)
        .expect("one assertion node");
    let rows = assertion
        .children()
        .iter()
        .filter(|node| node.kind() == ExplanationNodeKind::SourceFact)
        .collect::<Vec<_>>();
    assert_eq!(
        rows.len(),
        finding.related().len() + 1,
        "the anchor row plus every retained related location"
    );
    assert_eq!(rows[0].label(), "anchor_row");
    assert_eq!(rows[0].location(), Some(finding.primary()));
    for (row, related) in rows[1..].iter().zip(finding.related()) {
        assert_eq!(row.location(), Some(related.location()));
        assert!(
            row.label() == "subject_row" || row.label() == "evidence_row",
            "the relational driver tags rows subject or evidence: {}",
            row.label()
        );
        assert_eq!(row.outcome(), ExplanationOutcome::Satisfied);
    }
    // Every location an explanation publishes was retained by the finding.
    let retained: Vec<PolicySourceLocation> = std::iter::once(finding.primary().clone())
        .chain(finding.related().iter().map(|r| r.location().clone()))
        .collect();
    assert_explanation_locations_are_retained(&explanation, &retained);
}

#[test]
fn why_joins_the_runs_unmet_obligations_for_the_same_assertion() {
    // A truncated binding leaves the run inconclusive while the witnessed
    // positive violation survives (the milestone-1 contract), which is the run
    // shape that can carry both a finding and an unmet obligation.
    let budget = PolicyBudget::builder()
        .with_query_limits(CodeQueryExecutionLimits {
            max_pipeline_rows: 1,
            ..CodeQueryExecutionLimits::default()
        })
        .expect("query limits")
        .build()
        .expect("budget");
    let fixture = Fixture::with_source(RELATIONAL_TWO_READS);
    let mut run = fixture.run_with_budget(FORBID_READS_RELATIONAL, budget);
    assert!(
        matches!(run.completion(), PolicyRunCompletion::Inconclusive { .. }),
        "{:?}",
        run.completion()
    );
    let finding = run.findings()[0].clone();
    let PolicyFindingEvidence::Assertion { evidence } = finding.evidence() else {
        panic!("a relational run retains assertion evidence");
    };
    let assert_id = evidence.anchor().assert_id().to_string();

    // The canonical obligation list is the join key this adapter reads. A run
    // that carries one for this assertion and one for another must publish
    // exactly the first: an unrelated blocked verdict says nothing about this
    // finding.
    let mine = PolicyObligation::try_new(
        &assert_id,
        PolicyObligationKind::AbsenceRequiresExhaustiveCoverage,
        "by-read",
        Some("app.ts#alias"),
        Vec::new(),
        false,
        vec![PolicyIncompleteReason::PipelineRowBudget],
        None,
        None,
    )
    .expect("a valid obligation");
    let other = PolicyObligation::try_new(
        "some-other-assertion",
        PolicyObligationKind::VerdictRequiresWitnessedRows,
        "by-read",
        None,
        Vec::new(),
        false,
        vec![PolicyIncompleteReason::PartialDiscovery],
        None,
        None,
    )
    .expect("a valid obligation");
    run.set_obligations(&[mine, other], false, 0, &PolicyBudget::default())
        .expect("the run accepts its obligations");

    let explanation = explain_finding(
        &run,
        &finding.id(),
        NO_MODELS,
        &ExplanationLimits::default(),
    )
    .expect("explanation");
    let obligations = child_labels(explanation.root(), ExplanationNodeKind::CoverageObligation);
    assert_eq!(
        obligations,
        vec![
            (String::from("run_completion"), ExplanationOutcome::Unknown),
            (
                String::from("absence_requires_exhaustive_coverage"),
                ExplanationOutcome::Unknown
            ),
        ],
        "only this assertion's obligation is joined, and an unmet obligation is unknown"
    );
    let obligation = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "absence_requires_exhaustive_coverage")
        .expect("the joined obligation");
    assert_eq!(
        obligation.reasons(),
        [PolicyIncompleteReason::PipelineRowBudget]
    );
    assert!(
        obligation
            .actual()
            .expect("obligation prose")
            .contains("app.ts#alias"),
        "the blocked group key is named"
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn relational_why_explanations_serialize_byte_identically_across_runs() {
    let fixture = relational_fixture();
    let run = fixture.run(FORBID_READS_RELATIONAL);
    let id = only_finding(&run);
    let first =
        explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("first");
    let second =
        explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("second");
    assert_explanations_serialize_identically(&first, &second);

    let other_fixture = relational_fixture();
    let other_run = other_fixture.run(FORBID_READS_RELATIONAL);
    let other_id = only_finding(&other_run);
    let third = explain_finding(
        &other_run,
        &other_id,
        NO_MODELS,
        &ExplanationLimits::default(),
    )
    .expect("third");
    assert_explanations_serialize_identically(&first, &third);
    assert_eq!(first.root().id(), third.root().id());
}

// --- relational assertions: why-not -----------------------------------------

fn relational_why_not(
    fixture: &Fixture,
    source: &str,
    candidate: &ExplanationCandidate,
    limits: &ExplanationLimits,
) -> PolicyExplanation {
    relational_why_not_with_budget(fixture, source, candidate, limits, &PolicyBudget::default())
}

fn relational_why_not_with_budget(
    fixture: &Fixture,
    source: &str,
    candidate: &ExplanationCandidate,
    limits: &ExplanationLimits,
    budget: &PolicyBudget,
) -> PolicyExplanation {
    with_policy(source, |policy| {
        explain_candidate(policy, &fixture.context(), candidate, budget, limits)
            .expect("explanation")
    })
}

fn binding_labels(explanation: &PolicyExplanation) -> Vec<(String, ExplanationOutcome)> {
    child_labels(explanation.root(), ExplanationNodeKind::RelationBinding)
}

fn join_replay_gap(explanation: &PolicyExplanation) -> Option<&super::model::ExplanationNode> {
    explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "join_replay_unavailable")
}

#[test]
fn why_not_names_the_rql_filter_step_that_removed_the_candidates_row() {
    let fixture = relational_fixture();
    // The occurrence source retains the declaration name, then the row-local
    // filter step removes it.
    let explanation = relational_why_not(
        &fixture,
        FILTERED_READS_RELATIONAL,
        &relational_candidate("render("),
        &ExplanationLimits::default(),
    );

    assert_eq!(
        binding_labels(&explanation),
        vec![(String::from("read"), ExplanationOutcome::Failed)]
    );
    assert_eq!(explanation.outcome(), ExplanationOutcome::Failed);
    assert!(
        join_replay_gap(&explanation).is_none(),
        "a filter decided the candidate, so no join replay is owed: {:?}",
        explanation.root().children()
    );

    let binding = &explanation.root().children()[0];
    assert!(
        binding
            .actual()
            .expect("binding prose")
            .contains("stage filter dropped it"),
        "{:?}",
        binding.actual()
    );
    assert_eq!(
        child_labels(binding, ExplanationNodeKind::SelectorStage),
        vec![
            (String::from("occurrences"), ExplanationOutcome::Satisfied),
            (String::from("filter"), ExplanationOutcome::Failed),
        ]
    );
}

#[test]
fn why_not_executes_the_right_bindings_filter_under_the_join_key() {
    let fixture = relational_fixture();
    let explanation = relational_why_not(
        &fixture,
        SCOPED_FILTER_RELATIONAL,
        &relational_candidate("render;"),
        &ExplanationLimits::default(),
    );
    assert_eq!(
        binding_labels(&explanation),
        vec![(String::from("read"), ExplanationOutcome::Satisfied)]
    );
    assert_eq!(
        explanation.outcome(),
        ExplanationOutcome::Failed,
        "{explanation:#?}"
    );
    let join = &explanation.root().children()[1];
    assert_eq!(join.label(), "inner_join");
    assert_eq!(join.outcome(), ExplanationOutcome::Failed);
}

#[test]
fn why_not_reports_a_filter_drop_over_a_non_exhaustive_binding_as_unknown() {
    // A one-row pipeline budget truncates the binding's query, so a row it did
    // not return may still cover the candidate and pass the filter.
    let budget = PolicyBudget::builder()
        .with_query_limits(CodeQueryExecutionLimits {
            max_pipeline_rows: 1,
            ..CodeQueryExecutionLimits::default()
        })
        .expect("query limits")
        .build()
        .expect("budget");
    let fixture = Fixture::with_source(RELATIONAL_TWO_READS);
    let explanation = relational_why_not_with_budget(
        &fixture,
        FILTERED_READS_RELATIONAL,
        &candidate_in(RELATIONAL_TWO_READS, "render("),
        &ExplanationLimits::default(),
        &budget,
    );

    assert_eq!(
        binding_labels(&explanation),
        vec![(String::from("read"), ExplanationOutcome::Unknown)]
    );
    assert_eq!(explanation.outcome(), ExplanationOutcome::Unknown);
    let binding = &explanation.root().children()[0];
    assert!(
        binding
            .actual()
            .expect("binding prose")
            .contains("stage filter"),
        "{:?}",
        binding.actual()
    );
    assert_eq!(
        child_labels(binding, ExplanationNodeKind::SelectorStage),
        vec![
            (String::from("occurrences"), ExplanationOutcome::Satisfied),
            (String::from("filter"), ExplanationOutcome::Unknown),
        ]
    );
    assert!(
        !binding.reasons().is_empty(),
        "an undecided filter drop names why it is undecided"
    );
}

#[test]
fn why_not_filters_only_the_candidates_query_rows() {
    let fixture = Fixture::with_source(MEMBER_FIXTURE);
    for (source_query, outcome) in [
        (
            "(occurrences :role [declaration_name member_position])",
            ExplanationOutcome::Failed,
        ),
        // Lexical occurrences-in reports incomplete coverage. The pipeline
        // still locates and filters the exact candidate row, but cannot prove
        // absence.
        (
            "(occurrences-in (file-of (class :name \"Service\")))",
            ExplanationOutcome::Unknown,
        ),
    ] {
        let policy = format!(
            r#"(policy
          :id "test.explain.expansion-filter"
          :name "Only member positions"
          :message "only expanded member positions are reported"
          :severity warning
          :analysis (analysis :type assertion
            (bind :name site :query (rql {source_query}))
            (bind :name selection :query
              (rql (filter :where ((role eq member_position))
                (member-selection {source_query}))))
            (join :left site :right selection :on ((ast_id site_ast_id)))
            (group :name by-site :by (site.ast_id) (aggregate :name sites :op count))
            (assert :group by-site :value sites :cardinality (exactly 0))))"#
        );
        let dropped = relational_why_not(
            &fixture,
            &policy,
            &candidate_in(MEMBER_FIXTURE, "run():"),
            &ExplanationLimits::default(),
        );
        assert_eq!(dropped.outcome(), outcome, "{source_query}: {dropped:#?}");
        let join = &dropped.root().children()[1];
        assert_eq!(join.label(), "inner_join");
        assert_eq!(join.outcome(), outcome);
        let survived = relational_why_not(
            &fixture,
            &policy,
            &candidate_in(MEMBER_FIXTURE, "run();"),
            &ExplanationLimits::default(),
        );
        assert!(
            join_replay_gap(&survived).is_none(),
            "{source_query}: {survived:#?}"
        );
    }
}

#[test]
fn why_not_shares_one_prefix_budget_across_relational_bindings() {
    let fixture = Fixture::with_source(MEMBER_FIXTURE);
    let limits = ExplanationLimits::default().with_max_prefix_executions(1);
    let explanation = relational_why_not(
        &fixture,
        TWO_BINDING_RELATIONAL,
        &candidate_in(MEMBER_FIXTURE, "run();"),
        &limits,
    );

    assert_eq!(
        binding_labels(&explanation).len(),
        1,
        "one execution funds one binding's single stage"
    );
    assert_eq!(explanation.outcome(), ExplanationOutcome::Unknown);
    assert!(explanation.root().children_truncated());
    assert!(explanation.root().omitted_children_lower_bound() >= 1);
    assert!(
        explanation
            .root()
            .actual()
            .expect("root prose")
            .contains("prefix-execution limit"),
        "{:?}",
        explanation.root().actual()
    );
}

// --- the host entry point ---------------------------------------------------

/// A workspace on disk holding one source file and one `.rqlp` policy, which
/// is what the CLI and MCP surfaces hand to [`explain_policy_inputs`].
fn host_workspace(source: &str, policy: &str) -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    std::fs::write(root.join("app.ts"), source).expect("write source");
    std::fs::create_dir_all(root.join("policies")).expect("policy directory");
    std::fs::write(root.join("policies").join("explain.rqlp"), policy).expect("write policy");
    temp
}

#[test]
fn cancellation_after_registration_wins_over_ambiguous_selection() {
    let temp = host_workspace(RELATIONAL_FIXTURE, FORBID_READS_RELATIONAL);
    let root = temp.path().canonicalize().expect("canonical root");
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::TypeScript));
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
        .expect("ephemeral workspace");
    let cancellation = brokk_bifrost_analysis::CancellationToken::cancel_after_checks_for_test(5);
    let candidate = ExplanationCandidate::at_offset("app.ts", 0).expect("candidate");

    let error = explain_policy_inputs(
        &root,
        &[
            PolicyEvaluationInput::workspace_file("policies/explain.rqlp"),
            PolicyEvaluationInput::embedded(
                PolicySourceIdentity::new("test:explain-second"),
                LOOSE_POLICY,
            ),
        ],
        &ExplanationTarget::Candidate(candidate),
        None,
        Some(&workspace),
        None,
        Some(&cancellation),
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect_err("cancellation after the final registration wins before selection");

    assert_eq!(
        error,
        ExplainError::PolicyUnavailable {
            message: "policy explanation cancelled".to_string()
        }
    );
}

#[test]
fn the_host_explains_a_retained_finding_after_a_malformed_packs_document() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", FIXTURE)
        .file("policies/explain.rqlp", LOOSE_POLICY)
        .file(".bifrost/packs.json", "{ not json")
        .build();
    let root = project.root();
    let inputs = [PolicyEvaluationInput::workspace_file(
        "policies/explain.rqlp",
    )];

    let options =
        PolicyEvaluationOptions::new("2026-08-28".parse().expect("fixed explanation parity date"));
    let outcome = evaluate_policy_inputs(
        root,
        &inputs,
        &options,
        &Default::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("normal evaluation diagnoses packs and continues");
    assert!(
        outcome
            .report()
            .diagnostics()
            .iter()
            .any(|diagnostic| { diagnostic.code() == PolicyReportDiagnosticCode::PacksLoadFailed })
    );
    let [run] = outcome.report().runs() else {
        panic!("one normal policy run");
    };
    let finding_id = only_finding(run);

    let explanation = explain_policy_inputs(
        root,
        &inputs,
        &ExplanationTarget::Finding(finding_id),
        None,
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("the retained unreliable finding remains explainable");
    assert_eq!(explanation.question(), ExplanationQuestion::Why);
    assert!(matches!(
        explanation.subject(),
        ExplanationSubject::Finding { finding_id: explained, .. } if *explained == finding_id
    ));
}

// --- flow and taint: why ----------------------------------------------------

/// A flow policy over the same fixture. The solver is faked below, so what the
/// selectors spell only has to load and resolve.
const FLOW_POLICY: &str = r#"(policy
  :id "test.explain.flow"
  :name "Flow"
  :message "the tracked value reached the observation"
  :severity warning
  :analysis (analysis
    :type flow
    :mode may
    :origins (endpoint-set :entries [
      (origin :id reader :display-name "Reader.read"
        :selector (rql (name "alpha")) :bind return-value)])
    :observations (endpoint-set :entries [
      (observation :id writer :display-name "Store.put"
        :selector (rql (name "store")) :observed-operand matched-value)])))"#;

/// How much retained evidence one faked projection carries.
///
/// Every field is a retained fact the adapter must project honestly, so each
/// test names the shape it wants rather than sharing one maximal fixture. The
/// fake is the solver, not the projection: the run below is assembled,
/// validated, and retained by the production evaluator.
#[derive(Debug, Clone, Copy)]
struct FakePath {
    /// Retain one witness with three steps.
    witness: bool,
    /// That witness itself dropped steps.
    witness_steps_truncated: bool,
    /// The finding dropped whole witnesses.
    witnesses_truncated: bool,
    /// The path is reported but not proved.
    unproven: bool,
    /// Retain one related site no origin states.
    extra_related: bool,
}

impl FakePath {
    const fn proved() -> Self {
        Self {
            witness: true,
            witness_steps_truncated: false,
            witnesses_truncated: false,
            unproven: false,
            extra_related: false,
        }
    }
}

struct FakePathAdapter {
    shape: FakePath,
}

impl crate::projection::sealed::TaintAdapter for FakePathAdapter {}

impl crate::evaluator::TaintPolicyEvaluator for FakePathAdapter {
    fn evaluate_taint(
        &self,
        _authority: &crate::projection::TaintProjectionAuthority,
        _policy: &LoadedPolicy,
        spec: &crate::resolved::ResolvedTaintPolicySpec,
        _context: &PolicyEvaluationContext<'_>,
        _budget: &PolicyBudget,
    ) -> crate::projection::TaintProjectionPayload {
        crate::projection::TaintProjectionPayload {
            gap_sites: Default::default(),
            engine: None,
            scope: None,
            projections: vec![fake_projection(spec, self.shape)],
            completion: PolicyRunCompletion::Complete,
            diagnostics: Vec::new().into(),
            diagnostics_truncated: false,
            work: crate::finding::PolicyWorkReport::default(),
            authored_arm_closures: Vec::new(),
        }
    }
}

/// The observation site, which is the finding's own anchor.
fn observation_location() -> PolicySourceLocation {
    crate::test_support::policy_test_location("app.ts", 40, 41, 4)
}

fn origin_location() -> PolicySourceLocation {
    crate::test_support::policy_test_location("app.ts", 0, 1, 1)
}

fn fake_projection(
    spec: &crate::resolved::ResolvedTaintPolicySpec,
    shape: FakePath,
) -> crate::projection::TaintProjectedFinding {
    use crate::definition::TaintLabel;
    use crate::finding::{
        BoundedWitness, CertaintyReason, FindingCertainty, FindingCompleteness,
        FindingIncompleteReason, PolicyLocationRelationship, ProofMetadata, ProofReason,
        ProofState, RelatedPolicyLocation, WitnessStep, WitnessStepKind,
    };
    use crate::finding_identity::{
        AnalysisEventRef, AnalysisFindingId, EvidenceRef, SourceScenarioId, StableSemanticIdentity,
        WitnessId,
    };
    use crate::future_evidence::{
        TaintFindingAnchor, TaintPolicyProjectionFacts, TaintSourceProjectionFact,
    };

    let source = &spec.sources[0];
    let sink = &spec.sinks[0];
    let label = source
        .definition
        .labels
        .first()
        .cloned()
        .unwrap_or_else(|| TaintLabel::new("untrusted").expect("a valid label"));
    let scenario = SourceScenarioId::try_new("test", "root").expect("a scenario id");
    let evidence_ref = EvidenceRef::try_new("test", "origin-alpha").expect("an evidence ref");
    let source_fact = TaintSourceProjectionFact::try_new(
        source.identity.clone(),
        source.semantic_hash,
        source.analysis_projection_hash,
        source.definition.display_name.clone(),
        source.definition.categories.clone(),
        label.clone(),
        source.definition.evidence.clone(),
        vec![scenario.clone()],
        evidence_ref.clone(),
    )
    .expect("a valid source fact");
    let facts = TaintPolicyProjectionFacts::try_new(
        sink.identity.clone(),
        sink.semantic_hash,
        sink.analysis_projection_hash,
        sink.definition.display_name.clone(),
        sink.definition.categories.clone(),
        sink.definition.tags.clone(),
        sink.definition.impacts.clone(),
        vec![label.clone()],
        vec![source_fact],
        &PolicyBudget::default(),
    )
    .expect("valid projection facts");
    let anchor = TaintFindingAnchor::strong(
        StableSemanticIdentity::analyzer_declaration_id(
            "typescript",
            brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::new("app.ts")
                .expect("workspace-relative path"),
            format!("decl:v1:{}", "2".repeat(64)),
        )
        .expect("a stable sink identity"),
        0,
        source.analysis_projection_hash,
        sink.analysis_projection_hash,
        crate::cvss::SourceScenarioSetHash::try_from_scenarios(vec![scenario.clone()])
            .expect("a scenario set hash"),
    )
    .expect("a strong anchor");

    let witnesses = if shape.witness {
        vec![
            BoundedWitness::try_new(
                WitnessId::try_new("test", "path-0").expect("a witness id"),
                vec![
                    WitnessStep::try_new(
                        WitnessStepKind::Source,
                        Some(origin_location()),
                        "value read",
                        vec![evidence_ref.clone()],
                    )
                    .expect("a valid step"),
                    WitnessStep::try_new(
                        WitnessStepKind::Call,
                        Some(crate::test_support::policy_test_location(
                            "app.ts", 20, 21, 2,
                        )),
                        "helper call",
                        Vec::new(),
                    )
                    .expect("a valid step"),
                    WitnessStep::try_new(
                        WitnessStepKind::Propagation,
                        Some(observation_location()),
                        "reaches the observed operand",
                        Vec::new(),
                    )
                    .expect("a valid step"),
                ],
                shape.witness_steps_truncated,
                u64::from(shape.witness_steps_truncated),
            )
            .expect("a valid witness"),
        ]
    } else {
        Vec::new()
    };
    let witness_refs = witnesses
        .iter()
        .map(|witness| witness.id().clone())
        .collect::<Vec<_>>();

    let mut incomplete = Vec::new();
    if shape.unproven {
        incomplete.push(FindingIncompleteReason::ProofPartial);
    }
    if shape.witness_steps_truncated || shape.witnesses_truncated {
        incomplete.push(FindingIncompleteReason::WitnessTruncated);
    }
    incomplete.sort();
    incomplete.dedup();
    let completeness = if incomplete.is_empty() {
        FindingCompleteness::Complete
    } else {
        FindingCompleteness::partial(incomplete).expect("canonical reasons")
    };
    let certainty = if shape.unproven {
        FindingCertainty::possible(vec![
            CertaintyReason::analyzer_ambiguity("flow-unproven-path")
                .expect("a valid ambiguity code"),
        ])
        .expect("canonical reasons")
    } else {
        FindingCertainty::Definite
    };
    let mut related = vec![
        RelatedPolicyLocation::try_new(
            PolicyLocationRelationship::Source,
            origin_location(),
            Vec::new(),
        )
        .expect("a valid related location"),
    ];
    if shape.extra_related {
        related.push(
            RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::Source,
                crate::test_support::policy_test_location("app.ts", 60, 61, 6),
                Vec::new(),
            )
            .expect("a valid related location"),
        );
    }

    let reached_labels = facts.reached_source_labels.clone();
    crate::projection::TaintProjectedFinding {
        facts,
        pairs: vec![crate::projection::TaintPairProjection {
            source_endpoint: source.identity.clone(),
            analysis_finding_id: AnalysisFindingId::try_new("test", "path-finding")
                .expect("an analysis finding id"),
            anchor,
            sink: AnalysisEventRef::try_new("test", "observation-0").expect("an event ref"),
            reached_labels,
            origins: vec![crate::projection::TaintOriginProjection {
                source_endpoint: source.identity.clone(),
                source_label: label,
                source_threat_model: source.definition.threat_model,
                source_evidence: source.definition.evidence.clone(),
                primary: origin_location(),
                scenario_id: scenario,
                evidence_refs: vec![evidence_ref],
                certainty: crate::FindingCertainty::Definite,
            }],
            origins_truncated: false,
            witness_refs,
            // The projection authority requires this to equal the report's own
            // witness truncation flag (`validate_witness_references`).
            witness_refs_truncated: shape.witnesses_truncated,
            model_attribution: None,
            report: crate::projection::ProjectedFindingReport {
                evaluation_location: None,
                value_type_barrier_notes: Default::default(),
                primary: observation_location(),
                certainty,
                completeness,
                related,
                related_truncated: false,
                omitted_related_locations_lower_bound: 0,
                evidence_refs_truncated: false,
                omitted_evidence_refs_lower_bound: 0,
                proof: ProofMetadata::try_new(
                    if shape.unproven {
                        ProofState::Unproven
                    } else {
                        ProofState::Proven
                    },
                    vec![ProofReason::DataflowWitness],
                    Vec::new(),
                )
                .expect("valid proof metadata"),
                witnesses,
                witnesses_truncated: shape.witnesses_truncated,
                omitted_witnesses_lower_bound: u64::from(shape.witnesses_truncated),
                display_path: None,
            },
        }],
    }
}

/// One evaluated run of `source` whose solver is the fake above.
fn path_run(fixture: &Fixture, source: &str, shape: FakePath) -> PolicyRun {
    let registry = registry(source);
    let policy = registry.policies().next().expect("one loaded policy");
    let adapter = FakePathAdapter { shape };
    let run = DefaultPolicyEvaluator::new()
        .with_taint(&adapter)
        .evaluate(policy, &fixture.context(), &mut PolicyBudget::default())
        .expect("policy evaluation");
    assert_eq!(
        run.findings().len(),
        1,
        "the fake solver projects one finding; completion={:?} diagnostics={:?}",
        run.completion(),
        run.diagnostics()
    );
    run
}

fn root_child<'a>(
    explanation: &'a PolicyExplanation,
    label: &str,
) -> &'a super::model::ExplanationNode {
    explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == label)
        .unwrap_or_else(|| panic!("a {label} node: {:#?}", explanation.root().children()))
}

#[test]
fn why_explains_a_flow_finding_from_its_retained_witness_path() {
    let fixture = Fixture::new();
    let run = path_run(&fixture, FLOW_POLICY, FakePath::proved());
    assert_eq!(run.analysis_type(), PolicyAnalysisType::Flow);
    let id = only_finding(&run);
    let explanation = explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default())
        .expect("the flow adapter answers");

    assert_eq!(explanation.format(), POLICY_EXPLANATION_FORMAT);
    assert_eq!(explanation.question(), ExplanationQuestion::Why);
    assert_eq!(explanation.analysis_type(), PolicyAnalysisType::Flow);
    assert_eq!(explanation.outcome(), ExplanationOutcome::Satisfied);
    assert_eq!(explanation.root().label(), "flow_finding");

    let finding = &run.findings()[0];
    assert_eq!(explanation.root().location(), Some(finding.primary()));
    assert_eq!(explanation.root().actual(), Some(finding.message()));
    let expected = explanation.root().expected().expect("root prose");
    assert!(expected.contains("Reader.read"), "{expected}");
    assert!(expected.contains("Store.put"), "{expected}");

    // The origin is a satisfied source fact at the exact site the run kept.
    assert_eq!(
        child_labels(explanation.root(), ExplanationNodeKind::SourceFact),
        vec![(String::from("origin"), ExplanationOutcome::Satisfied)]
    );
    assert_eq!(
        root_child(&explanation, "origin").location(),
        Some(&origin_location())
    );

    // The witness path is one derivation whose children are its steps in path
    // order, each carrying the step's own kind and exact site.
    let path = root_child(&explanation, "witness_path");
    assert_eq!(path.kind(), ExplanationNodeKind::Derivation);
    let witness = &finding.witnesses()[0];
    assert!(
        path.actual()
            .expect("path prose")
            .contains(witness.id().as_str())
    );
    let steps: Vec<(String, Option<&PolicySourceLocation>)> = path
        .children()
        .iter()
        .map(|node| (node.label().to_string(), node.location()))
        .collect();
    assert_eq!(
        steps,
        witness
            .steps()
            .iter()
            .map(|step| (step.kind().label().to_string(), step.location()))
            .collect::<Vec<_>>(),
        "the path nodes are the retained steps, in the retained order"
    );
    assert!(
        path.children()
            .iter()
            .all(|step| step.outcome() == ExplanationOutcome::Satisfied)
    );

    // A proved, complete, definite finding over a reliable run has no unknown.
    assert!(
        explanation
            .nodes()
            .iter()
            .all(|node| node.outcome() == ExplanationOutcome::Satisfied),
        "{:#?}",
        explanation
            .nodes()
            .iter()
            .filter(|node| node.outcome() != ExplanationOutcome::Satisfied)
            .collect::<Vec<_>>()
    );
}

#[test]
fn every_why_adapter_names_policy_declared_certainty() {
    let fixture = Fixture::new();
    let relational = relational_fixture();
    let runs = [
        path_run(&fixture, FLOW_POLICY, FakePath::proved()),
        fixture.run(MEMBERS_POLICY),
        relational.run(FORBID_READS_RELATIONAL),
    ];
    for mut run in runs {
        let mut findings = run.take_findings();
        findings[0].declare_possible("review the result");
        run.replace_findings(findings);
        let explanation = explain_finding(
            &run,
            &only_finding(&run),
            NO_MODELS,
            &ExplanationLimits::default(),
        )
        .unwrap();
        let declared = root_child(&explanation, "finding_certainty")
            .children()
            .iter()
            .find(|node| node.label() == "policy_declared_certainty")
            .unwrap_or_else(|| panic!("{:?}: {explanation:#?}", run.analysis_type()));
        assert_eq!(declared.actual(), Some("review the result"));
    }
}

/// Truncated and unproven evidence is `unknown`, never `failed`, and each
/// obligation says what is missing.
#[test]
fn flow_why_reports_missing_evidence_as_unknown_obligations() {
    let fixture = Fixture::new();
    let shape = FakePath {
        witness_steps_truncated: true,
        witnesses_truncated: true,
        unproven: true,
        ..FakePath::proved()
    };
    let run = path_run(&fixture, FLOW_POLICY, shape);
    let id = only_finding(&run);
    let explanation =
        explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("explanation");

    assert!(
        explanation
            .nodes()
            .iter()
            .all(|node| node.outcome() != ExplanationOutcome::Failed),
        "a why answer never reports a retained finding's limits as failure"
    );
    assert_eq!(
        child_labels(explanation.root(), ExplanationNodeKind::CoverageObligation),
        vec![
            (
                String::from("finding_certainty"),
                ExplanationOutcome::Unknown
            ),
            (String::from("path_proof"), ExplanationOutcome::Unknown),
            (
                String::from("retained_witnesses"),
                ExplanationOutcome::Unknown
            ),
            (
                String::from("finding_completeness"),
                ExplanationOutcome::Unknown
            ),
            (
                String::from("run_completion"),
                ExplanationOutcome::Satisfied
            ),
        ]
    );
    let prose = |label: &str| {
        root_child(&explanation, label)
            .actual()
            .expect("obligation prose")
            .to_string()
    };
    assert!(
        prose("finding_certainty").contains("flow-unproven-path"),
        "the may-evidence reason stays visible: {}",
        prose("finding_certainty")
    );
    assert!(prose("path_proof").contains("unproven"));
    assert!(
        prose("retained_witnesses").contains("omitted"),
        "{}",
        prose("retained_witnesses")
    );
    assert!(
        prose("finding_completeness").contains("witness_truncated"),
        "{}",
        prose("finding_completeness")
    );

    // The truncated path states its own dropped steps, and the root states the
    // whole paths the finding dropped.
    let path = root_child(&explanation, "witness_path");
    assert!(path.children_truncated());
    assert_eq!(path.omitted_children_lower_bound(), 1);
    assert!(explanation.root().children_truncated());
    assert!(explanation.root().omitted_children_lower_bound() >= 1);
}

/// A finding with no retained witness explains what is missing instead of
/// pretending the path is walkable.
#[test]
fn flow_why_states_an_absent_witness_rather_than_an_empty_path() {
    let fixture = Fixture::new();
    let shape = FakePath {
        witness: false,
        ..FakePath::proved()
    };
    let run = path_run(&fixture, FLOW_POLICY, shape);
    let id = only_finding(&run);
    let explanation =
        explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("explanation");

    assert!(
        !explanation
            .nodes()
            .iter()
            .any(|node| node.kind() == ExplanationNodeKind::Derivation),
        "no witness was retained, so no path is invented"
    );
    let node = root_child(&explanation, "retained_witnesses");
    assert_eq!(node.outcome(), ExplanationOutcome::Unknown);
    assert!(
        node.actual()
            .expect("prose")
            .contains("no path is available to walk"),
        "{:?}",
        node.actual()
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn flow_why_explanations_serialize_byte_identically_across_runs() {
    let fixture = Fixture::new();
    let run = path_run(&fixture, FLOW_POLICY, FakePath::proved());
    let id = only_finding(&run);
    let first =
        explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("first");
    let second =
        explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("second");
    assert_explanations_serialize_identically(&first, &second);

    let other_fixture = Fixture::new();
    let other_run = path_run(&other_fixture, FLOW_POLICY, FakePath::proved());
    let other_id = only_finding(&other_run);
    let third = explain_finding(
        &other_run,
        &other_id,
        NO_MODELS,
        &ExplanationLimits::default(),
    )
    .expect("third");
    assert_explanations_serialize_identically(&first, &third);
    assert_eq!(first.root().id(), third.root().id());
}

// --- near-miss ranking (issue 2500) -----------------------------------------

/// Three methods across two classes: the exact target, a near miss that shares
/// the member name on the wrong class, and a member that shares neither. This
/// is the P0 near-miss shape in miniature.
const NEAR_MISS_FIXTURE: &str = "export class Widget {\n  render() {}\n}\nexport class Gadget {\n  render() {}\n  reset() {}\n}\n";

/// A seed with exactly two declared predicates over a bounded kind scope, so
/// the ladder is `scope`, `root.name`, `inside_decl` and the three fixture
/// members land at three distinct distances.
const EXACT_MEMBER_POLICY: &str = r#"(policy
  :id "test.near-miss.exact-member"
  :name "Widget.render"
  :message "Widget.render is reported"
  :severity warning
  :analysis (analysis :type match :selector
    (rql (inside-decl (class :name "Widget") (method :name "render")))))"#;

fn near_miss_fixture() -> Fixture {
    Fixture::with_source(NEAR_MISS_FIXTURE)
}

fn rank(
    fixture: &Fixture,
    source: &str,
    candidates: &NearMissCandidates,
    limits: &ExplanationLimits,
) -> PolicyNearMissRanking {
    with_policy(source, |policy| {
        rank_near_misses(
            policy,
            &fixture.context(),
            candidates,
            &PolicyBudget::default(),
            limits,
        )
        .expect("the fixture policy ranks")
    })
}

#[test]
fn a_supplied_candidate_outside_the_scope_fails_the_scope_conjunct() {
    let fixture = near_miss_fixture();
    let inside = u64::try_from(NEAR_MISS_FIXTURE.find("reset").expect("fixture")).unwrap();
    let outside = u64::try_from(NEAR_MISS_FIXTURE.find("export").expect("fixture")).unwrap();
    let ranking = rank(
        &fixture,
        EXACT_MEMBER_POLICY,
        &NearMissCandidates::Supplied(vec![
            ExplanationCandidate::at_offset("app.ts", outside).expect("candidate"),
            ExplanationCandidate::at_offset("app.ts", inside).expect("candidate"),
        ]),
        &ExplanationLimits::default(),
    );

    assert_eq!(
        ranking.enumeration(),
        &NearMissEnumeration::Supplied { supplied: 2 },
        "a supplied list is never searched for"
    );
    assert_eq!(ranking.entries().len(), 2);
    assert_eq!(ranking.entries()[0].failing_conjunct(), Some("root.name"));
    assert_eq!(ranking.entries()[0].unsatisfied_conjuncts(), 2);
    let refused = &ranking.entries()[1];
    assert_eq!(
        refused.failing_conjunct(),
        Some("scope"),
        "a subject the policy's own kind pruning excludes fails the scope conjunct: {refused:#?}"
    );
    assert_eq!(refused.unsatisfied_conjuncts(), 3);
}

#[test]
fn the_execution_limit_leaves_every_surviving_subject_unknown_rather_than_selected() {
    let bounded = rank(
        &near_miss_fixture(),
        EXACT_MEMBER_POLICY,
        &NearMissCandidates::PolicySeedSearch,
        &ExplanationLimits::default().with_max_near_miss_executions(1),
    );

    assert_eq!(bounded.executions_used(), 1);
    assert!(bounded.truncation().executions_truncated());
    assert_eq!(bounded.truncation().omitted_executions_lower_bound(), 2);
    for entry in bounded.entries() {
        assert_eq!(
            entry.outcome(),
            ExplanationOutcome::Unknown,
            "a ladder the budget cut short can never report selection: {entry:#?}"
        );
        assert_eq!(
            entry.reasons(),
            [PolicyIncompleteReason::ReportRetentionBudget]
        );
        assert_eq!(entry.satisfied_conjuncts(), 1);
        assert_eq!(entry.unsatisfied_conjuncts(), 2);
        assert_eq!(entry.failing_conjunct(), None);
    }
}

#[test]
fn an_undecided_subject_never_outranks_a_decided_one_at_the_same_distance() {
    // A one-row pipeline budget makes every rung non-exhaustive, so an absence
    // inside it is undecided rather than evidence of absence.
    let budget = PolicyBudget::builder()
        .with_query_limits(CodeQueryExecutionLimits {
            max_pipeline_rows: 1,
            ..CodeQueryExecutionLimits::default()
        })
        .expect("query limits")
        .build()
        .expect("budget");
    let fixture = near_miss_fixture();
    let ranking = with_policy(EXACT_MEMBER_POLICY, |policy| {
        rank_near_misses(
            policy,
            &fixture.context(),
            &NearMissCandidates::PolicySeedSearch,
            &budget,
            &ExplanationLimits::default(),
        )
        .expect("a truncated ranking is still well formed")
    });

    let NearMissEnumeration::PolicySeed { exhaustive, .. } = ranking.enumeration() else {
        panic!("the seed search reports its scope");
    };
    assert!(
        !exhaustive,
        "a truncated scope query is not an exhaustive candidate set: {ranking:#?}"
    );
    for entry in ranking.entries() {
        if entry.outcome() == ExplanationOutcome::Unknown {
            assert!(
                !entry.reasons().is_empty(),
                "an undecided subject names why: {entry:#?}"
            );
        }
        assert!(
            entry.unsatisfied_conjuncts() <= entry.declared_conjuncts(),
            "incompleteness never inflates distance past the declared conjuncts: {entry:#?}"
        );
    }
    // Ordering: distance first, then decidedness, so incompleteness never
    // reorders two subjects that are equally far away.
    let keys = ranking
        .entries()
        .iter()
        .map(|entry| (entry.unsatisfied_conjuncts(), entry.outcome()))
        .collect::<Vec<_>>();
    let mut sorted = keys.clone();
    sorted.sort_by_key(|(distance, outcome)| {
        (
            *distance,
            match outcome {
                ExplanationOutcome::Satisfied => 0u8,
                ExplanationOutcome::Failed => 1,
                ExplanationOutcome::Unknown => 2,
            },
        )
    });
    assert_eq!(keys, sorted, "{ranking:#?}");
}

#[test]
fn a_relational_ranking_measures_binding_membership_without_claiming_a_finding() {
    let fixture = Fixture::with_source(RELATIONAL_FIXTURE);
    let ranking = rank(
        &fixture,
        FORBID_READS_RELATIONAL,
        &NearMissCandidates::PolicySeedSearch,
        &ExplanationLimits::default(),
    );
    assert_eq!(ranking.analysis_type(), PolicyAnalysisType::Assertion);
    assert_eq!(
        ranking.conjuncts()[0],
        "binding:read/scope",
        "a relational ladder is scoped by the first binding's source query: {ranking:#?}"
    );
    assert!(!ranking.entries().is_empty(), "{ranking:#?}");
    for entry in ranking.entries() {
        if entry.unsatisfied_conjuncts() == 0 {
            assert_eq!(
                entry.outcome(),
                ExplanationOutcome::Unknown,
                "row-binding membership is not a finding: {entry:#?}"
            );
            assert_eq!(
                entry.reasons(),
                [PolicyIncompleteReason::CapabilityIncomplete]
            );
            assert!(entry.actual().contains("join"), "{entry:#?}");
        }
    }
}

#[test]
fn why_not_replays_join_witness_at_a_different_source_position() {
    let fixture = Fixture::with_source(TWO_RENDER_REFERENCES);
    let candidate = candidate_in(TWO_RENDER_REFERENCES, "render;\nexport const second");
    let ast_id = with_policy(FORBID_READS_RELATIONAL, |policy| {
        let (_, query) = policy.resolved_selectors()[0].as_query().unwrap();
        let walk = run_prefixes(
            query,
            &fixture.context(),
            &candidate,
            &PolicyBudget::default(),
            64,
            PrefixExecution::PreferWorkspace,
            1024,
            false,
        );
        let value = walk.terminal_rows[walk.candidate_rows[0]]
            .field("ast_id")
            .unwrap()
            .unwrap();
        crate::relational::RowScalar::from(value).to_string()
    });
    // The other binding explicitly excludes the candidate's AST identity.
    // The second reference still has the same declaration target.
    let policy = SCOPED_FILTER_RELATIONAL
        .replace("((ast_id ast_id))", "((target_id target_id))")
        .replace(
            "role eq declaration_name",
            &format!("ast_id ne \"{ast_id}\""),
        );
    let explanation =
        relational_why_not(&fixture, &policy, &candidate, &ExplanationLimits::default());
    assert_eq!(
        explanation.outcome(),
        ExplanationOutcome::Satisfied,
        "{explanation:#?}"
    );
    let join = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "inner_join")
        .expect("join replay");
    assert_eq!(join.outcome(), ExplanationOutcome::Satisfied);
    assert!(
        join.children()
            .iter()
            .any(|node| node.label() == "representative")
    );
    assert!(!fixture.run(&policy).findings().is_empty());
}

/// Build IR directly: left joins are deliberately not authored policy syntax.
fn replay_ir_plan(kind: crate::relational::IrJoinKind) -> crate::relational::RelationalPlanIr {
    use crate::relational::*;
    use brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain;
    let mut plan = with_policy(SCOPED_FILTER_RELATIONAL, |policy| {
        let crate::definition::PolicyAnalysis::Assertion { spec } = &policy.definition().analysis
        else {
            panic!("assertion")
        };
        lower_relational_assertion_plan(spec.relational.as_ref().unwrap()).unwrap()
    });
    let left_schema = domain_schema("read", DetailedCodeQueryDomain::Occurrence);
    let mut right_schema = domain_schema("other", DetailedCodeQueryDomain::Occurrence);
    if kind == IrJoinKind::Left {
        right_schema = crate::relational::IrSchema::new(
            right_schema
                .fields()
                .iter()
                .cloned()
                .map(|mut field| {
                    field.nullable = true;
                    field
                })
                .collect(),
        );
    }
    let joined = &mut plan.relations[2];
    let IrRelationOp::Join {
        kind: actual, on, ..
    } = &mut joined.op
    else {
        panic!("join")
    };
    *actual = kind;
    *on = vec![IrEquiKey {
        left: IrColumn::new("read", "target_id"),
        right: IrColumn::new("other", "target_id"),
    }];
    joined.schema = IrSchema::new(
        left_schema
            .fields()
            .iter()
            .cloned()
            .chain(
                right_schema
                    .fields()
                    .iter()
                    .filter(|_| matches!(kind, IrJoinKind::Inner | IrJoinKind::Left))
                    .cloned(),
            )
            .collect(),
    );
    validate_plan_ir(&plan).unwrap();
    plan
}

fn replay_occurrence(
    path: &str,
    ast: &str,
    role: &str,
) -> brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItem {
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowField;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItem;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowScalar;
    UnitRowItem {
        domain: brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain::Occurrence,
        path: path.into(),
        range: None,
        evidence: None,
        coverage: None,
        fields: vec![
            UnitRowField {
                name: "target_id".into(),
                value: UnitRowScalar::DeclarationIdentity(path.into()),
            },
            UnitRowField {
                name: "ast_id".into(),
                value: UnitRowScalar::StableId(ast.into()),
            },
            UnitRowField {
                name: "role".into(),
                value: UnitRowScalar::ConstrainedEnum(role.into()),
            },
        ],
        projected_field_names: Vec::new(),
        unknown_fields: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    }
}

#[brokk_bifrost_test_macros::hardwon(
    "#15052: replay must retain row-file identity for group and anti-join keys"
)]
#[test]
fn replay_keeps_row_file_scoped_group_and_anti_join_keys_separate() {
    use crate::relational::*;
    let mut plan = replay_ir_plan(IrJoinKind::Anti);
    // Join and group on Occurrence.ast_id, which is naturally RowFile-scoped.
    let IrRelationOp::Join { on, .. } = &mut plan.relations[2].op else {
        panic!("join")
    };
    *on = vec![IrEquiKey {
        left: IrColumn::new("read", "ast_id"),
        right: IrColumn::new("other", "ast_id"),
    }];
    let agg_outputs: Vec<_> = {
        let IrRelationOp::Group { by, aggregates, .. } = &mut plan.relations[3].op else {
            panic!("group")
        };
        *by = vec![IrColumn::new("read", "ast_id")];
        aggregates.iter().map(|agg| agg.output.clone()).collect()
    };
    let key_field = plan.relations[2]
        .schema
        .field(&IrColumn::new("read", "ast_id"))
        .expect("ast_id field")
        .clone();
    let agg_fields: Vec<_> = plan.relations[3]
        .schema
        .fields()
        .iter()
        .filter(|field| agg_outputs.contains(&field.column))
        .cloned()
        .collect();
    plan.relations[3].schema =
        IrSchema::new(std::iter::once(key_field).chain(agg_fields).collect());
    validate_plan_ir(&plan).unwrap();

    // Candidate in a.py has ast_id="same". The right anti-join source returns a
    // row with the same ast_id in b.py (plus incomplete right coverage); b.py
    // must NOT match a.py's anti-join or trigger the anti-join coverage override.
    // The peer source returns both a.py and b.py with ast_id="same"; group
    // replay must keep only a.py's peer (count=1, not 2).
    let replay = replay_candidate_ir(
        &plan,
        ReplayInput {
            rows: vec![replay_occurrence("a.py", "same", "value_reference")],
            coverage: RelationCoverage::exhaustive(),
        },
        &[0],
        &mut |binding, _| {
            if binding.as_str() == "read" {
                Ok(ReplayInput {
                    rows: vec![
                        replay_occurrence("a.py", "same", "value_reference"),
                        replay_occurrence("b.py", "same", "value_reference"),
                    ],
                    coverage: RelationCoverage::exhaustive(),
                })
            } else {
                Ok(ReplayInput {
                    rows: vec![replay_occurrence("b.py", "same", "declaration_name")],
                    coverage: RelationCoverage::incomplete(vec![
                        PolicyIncompleteReason::CapabilityIncomplete,
                    ]),
                })
            }
        },
        None,
    )
    .unwrap();
    let anti = replay
        .observations
        .iter()
        .find(|observation| observation.label == "anti_join")
        .expect("anti_join observation");
    assert_eq!(
        anti.outcome,
        ExplanationOutcome::Unknown,
        "b.py right row must not satisfy a.py's anti-join: {anti:#?}"
    );
    assert!(
        anti.actual.contains("matching row absent")
            && anti.actual.contains("candidate output retained"),
        "{anti:#?}"
    );
    let group = replay
        .observations
        .iter()
        .find(|observation| observation.label.starts_with("group:"))
        .expect("group observation");
    assert!(
        group.actual.contains("aggregate Some(Integer(1))"),
        "group replay must not pool b.py's row into a.py's group: {group:#?}"
    );
}

#[test]
fn why_not_ir_replays_each_join_kind_and_absence_coverage() {
    use crate::relational::*;
    for kind in [
        IrJoinKind::Inner,
        IrJoinKind::Semi,
        IrJoinKind::Anti,
        IrJoinKind::Left,
    ] {
        for matched in [false, true] {
            for exhaustive in [false, true] {
                let plan = replay_ir_plan(kind);
                let seed = || ReplayInput {
                    rows: vec![replay_occurrence("app.ts", "candidate", "value_reference")],
                    coverage: RelationCoverage::exhaustive(),
                };
                let mut queried = Vec::new();
                let replay = replay_candidate_ir(
                    &plan,
                    seed(),
                    &[0],
                    &mut |binding, constraints| {
                        if binding.as_str() == "read" {
                            return Ok(seed());
                        }
                        queried.push(constraints.clone());
                        assert_eq!(
                            constraints,
                            &vec![(
                                IrColumn::new("other", "target_id"),
                                Some(RowScalar::DeclarationIdentity("app.ts".into()))
                            )]
                        );
                        Ok(ReplayInput {
                            rows: if matched {
                                vec![replay_occurrence(
                                    "app.ts",
                                    "other-position",
                                    "declaration_name",
                                )]
                            } else {
                                Vec::new()
                            },
                            coverage: if exhaustive {
                                RelationCoverage::exhaustive()
                            } else {
                                RelationCoverage::proven_subset()
                            },
                        })
                    },
                    None,
                )
                .unwrap();
                let expected = match (kind, matched, exhaustive) {
                    (IrJoinKind::Anti, true, _) => ExplanationOutcome::Failed,
                    (IrJoinKind::Inner | IrJoinKind::Semi, false, true) => {
                        ExplanationOutcome::Failed
                    }
                    (_, false, false) => ExplanationOutcome::Unknown,
                    _ => ExplanationOutcome::Satisfied,
                };
                assert_eq!(
                    replay.outcome, expected,
                    "{kind:?}, matched={matched}, exhaustive={exhaustive}: {replay:#?}"
                );
                let join = &replay.observations[0];
                assert_eq!(
                    join.outcome,
                    if matched {
                        ExplanationOutcome::Satisfied
                    } else if exhaustive {
                        ExplanationOutcome::Failed
                    } else {
                        ExplanationOutcome::Unknown
                    }
                );
                assert_eq!(join.representative.is_some(), matched);
                assert!(!queried.is_empty());
                if !exhaustive {
                    assert_eq!(join.reasons, vec![PolicyIncompleteReason::PartialDiscovery]);
                }
            }
        }
    }
}

#[test]
fn why_not_ir_group_counts_peers_and_proves_zero_only_with_coverage() {
    use crate::relational::*;
    for exhaustive in [false, true] {
        for zero in [false, true] {
            let mut plan = replay_ir_plan(IrJoinKind::Semi);
            let IrRelationOp::Group { by, aggregates, .. } = &mut plan.relations[3].op else {
                panic!("group")
            };
            *by = vec![IrColumn::new("read", "target_id")];
            if zero {
                aggregates[0].predicates = vec![IrPredicate::Compare {
                    left: IrColumn::new("read", "role"),
                    op: IrCompareOp::Eq,
                    right: IrOperand::Literal(crate::definition::RowLiteral::ConstrainedEnum(
                        "declaration_name".into(),
                    )),
                }];
            }
            plan.assertions[0].cardinality =
                crate::definition::AssertCardinality::Exactly(if zero { 0 } else { 1 });
            let mut fields = vec![
                plan.relations[2]
                    .schema
                    .field(&IrColumn::new("read", "target_id"))
                    .unwrap()
                    .clone(),
            ];
            fields.extend_from_slice(&plan.relations[3].schema.fields()[1..]);
            plan.relations[3].schema = IrSchema::new(fields);
            validate_plan_ir(&plan).unwrap();

            let seed = || ReplayInput {
                rows: vec![replay_occurrence("app.ts", "candidate", "value_reference")],
                coverage: RelationCoverage::exhaustive(),
            };
            let replay = replay_candidate_ir(
                &plan,
                seed(),
                &[0],
                &mut |binding, _| {
                    Ok(ReplayInput {
                        rows: if binding.as_str() == "read" {
                            vec![
                                replay_occurrence("app.ts", "candidate", "value_reference"),
                                replay_occurrence("app.ts", "peer", "value_reference"),
                            ]
                        } else {
                            vec![replay_occurrence("app.ts", "right", "declaration_name")]
                        },
                        coverage: if exhaustive {
                            RelationCoverage::exhaustive()
                        } else {
                            RelationCoverage::proven_subset()
                        },
                    })
                },
                None,
            )
            .unwrap();
            let expected = if zero {
                if exhaustive {
                    ExplanationOutcome::Failed
                } else {
                    ExplanationOutcome::Unknown
                }
            } else {
                ExplanationOutcome::Satisfied
            };
            assert_eq!(replay.outcome, expected, "{replay:#?}");
            assert!(
                replay
                    .observations
                    .last()
                    .unwrap()
                    .actual
                    .contains(if zero { "Integer(0)" } else { "Integer(2)" })
            );
        }
    }
}

#[test]
fn why_not_ir_replay_preserves_composite_nullable_key_equality() {
    use crate::relational::*;
    let mut plan = replay_ir_plan(IrJoinKind::Inner);
    let IrRelationOp::Join { on, .. } = &mut plan.relations[2].op else {
        panic!("join")
    };
    on.push(IrEquiKey {
        left: IrColumn::new("read", "ast_id"),
        right: IrColumn::new("other", "ast_id"),
    });
    for matched in [false, true] {
        let seed = || {
            let mut row = replay_occurrence("app.ts", "candidate", "value_reference");
            row.fields
                .retain(|field| field.name.as_ref() != "target_id");
            ReplayInput {
                rows: vec![row],
                coverage: RelationCoverage::exhaustive(),
            }
        };
        let replay = replay_candidate_ir(
            &plan,
            seed(),
            &[0],
            &mut |binding, constraints| {
                let mut input = seed();
                if binding.as_str() == "other" {
                    assert_eq!(
                        constraints,
                        &vec![
                            (IrColumn::new("other", "target_id"), None),
                            (
                                IrColumn::new("other", "ast_id"),
                                Some(RowScalar::StableId("candidate".into()))
                            )
                        ]
                    );
                    if !matched {
                        input.rows[0] = replay_occurrence("app.ts", "candidate", "value_reference");
                    }
                }
                Ok(input)
            },
            None,
        )
        .unwrap();
        assert_eq!(
            replay.outcome,
            if matched {
                ExplanationOutcome::Satisfied
            } else {
                ExplanationOutcome::Failed
            },
            "{replay:#?}"
        );
    }
}

// --- typestate: why ---------------------------------------------------------

/// A typestate policy over the same fixture. The protocol solver is faked
/// below, so what the selector spells only has to load and resolve.
const TYPESTATE_POLICY: &str = r#"(policy
  :id "test.explain.typestate"
  :name "Typestate"
  :message "the resource was not closed"
  :severity error
  :analysis (analysis
    :type typestate
    :mode may
    :subjects (subject-set :entries [
      (subject :id resource :selector (rql (name "alpha"))
        :subject return-value)])
    :uncertainty (uncertainty :escape inconclusive)
    :automaton (automaton
      :states [open closed violated]
      :initial open
      :accepting-states [closed]
      :error-states [violated]
      :events [
        (event :id finish :on (normal-procedure-exit :scope analysis-root))
        (event :id fail :on (exceptional-procedure-exit :scope analysis-root))]
      :transitions [
        (transition :from open :on finish :to closed)
        (transition :from open :on fail :to violated)]
      :terminal-expectations [
        (terminal-expectation :id normal-exit
          :on (normal-procedure-exit :scope analysis-root)
          :expected-states [closed])])))"#;

/// Every child of one node, in producer order. The typestate answer mixes
/// kinds by design -- a source fact, the violating comparison, the witness
/// paths, and the obligations are one ordered story -- so the kind-filtered
/// [`child_labels`] would hide the order under test.
fn every_child_label(node: &super::model::ExplanationNode) -> Vec<(String, ExplanationOutcome)> {
    node.children()
        .iter()
        .map(|child| (child.label().to_string(), child.outcome()))
        .collect()
}

/// Which retained shape one faked protocol projection carries.
#[derive(Debug, Clone, Copy)]
struct FakeProtocol {
    /// Report an error transition instead of an unmet terminal expectation.
    error_transition: bool,
    /// Retain one witness with two protocol steps.
    witness: bool,
}

struct FakeProtocolAdapter {
    shape: FakeProtocol,
}

impl crate::projection::sealed::TypestateAdapter for FakeProtocolAdapter {}

impl crate::evaluator::TypestatePolicyEvaluator for FakeProtocolAdapter {
    fn compilation_hashes(
        &self,
        _policy: &LoadedPolicy,
        _spec: &crate::resolved::ResolvedTypestatePolicySpec,
        _context: &PolicyEvaluationContext<'_>,
        _subject_scope: brokk_bifrost_rql_api::structural::search::scope::CodeQueryExecutionScope<
            '_,
        >,
        _budget: &PolicyBudget,
    ) -> Result<
        crate::projection::TypestateCompilationHashes,
        crate::evaluator::TypestateCompilationFailure,
    > {
        Ok(crate::projection::TypestateCompilationHashes::new(
            protocol_hash(),
            binding_plan_hash(),
        ))
    }

    fn evaluate_typestate(
        &self,
        _authority: &crate::projection::TypestateProjectionAuthority,
        _policy: &LoadedPolicy,
        spec: &crate::resolved::ResolvedTypestatePolicySpec,
        _context: &PolicyEvaluationContext<'_>,
        _budget: &PolicyBudget,
    ) -> crate::projection::TypestateProjectionPayload {
        crate::projection::TypestateProjectionPayload {
            projections: vec![fake_protocol_projection(spec, self.shape)],
            completion: PolicyRunCompletion::Complete,
            diagnostics: Vec::new().into(),
            diagnostics_truncated: false,
            work: crate::finding::PolicyWorkReport::default(),
            subjects: None,
        }
    }
}

fn protocol_hash() -> crate::future_evidence::TypestateProtocolHash {
    crate::future_evidence::TypestateProtocolHash::from_canonical_bytes(b"protocol")
}

fn binding_plan_hash() -> crate::future_evidence::TypestateBindingPlanHash {
    crate::future_evidence::TypestateBindingPlanHash::from_canonical_bytes(b"bindings")
}

fn fake_protocol_projection(
    spec: &crate::resolved::ResolvedTypestatePolicySpec,
    shape: FakeProtocol,
) -> crate::projection::TypestateProjectedFinding {
    use crate::definition::{
        PolicySemanticEvent, TypestateEventId, TypestateExitScope, TypestateExpectationId,
        TypestateStateId,
    };
    use crate::finding::{
        BoundedWitness, FindingCertainty, FindingCompleteness, PolicyLocationRelationship,
        ProofMetadata, ProofReason, ProofState, RelatedPolicyLocation, WitnessStep,
        WitnessStepKind,
    };
    use crate::finding_identity::{
        AnalysisFindingId, AnalysisSubjectRef, StableSemanticIdentity, TypestateScenarioId,
        WitnessId,
    };
    use crate::future_evidence::{
        ResolvedTypestateTerminal, TypestateFindingAnchor, TypestatePolicyProjectionFacts,
        TypestateViolationEvidence,
    };

    let path = brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::new("app.ts")
        .expect("workspace-relative path");
    let subject = &spec.subjects[0];
    let dependency = spec
        .endpoint_dependencies
        .iter()
        .find(|dependency| dependency.identity() == &subject.identity)
        .expect("the subject endpoint is a declared dependency");
    let site =
        StableSemanticIdentity::protocol_violation_site("typescript", path.clone(), "normal-exit")
            .expect("a violation-site identity");
    let violation = if shape.error_transition {
        TypestateViolationEvidence::error_transition(
            TypestateEventId::new("fail").expect("an event id"),
            None,
            TypestateStateId::new("open").expect("a state id"),
            TypestateStateId::new("violated").expect("a state id"),
        )
    } else {
        TypestateViolationEvidence::try_terminal_expectation(
            TypestateExpectationId::new("normal-exit").expect("an expectation id"),
            ResolvedTypestateTerminal::SemanticEvent {
                event: PolicySemanticEvent::NormalProcedureExit {
                    scope: TypestateExitScope::AnalysisRoot,
                },
            },
            TypestateStateId::new("open").expect("a state id"),
            vec![TypestateStateId::new("closed").expect("a state id")],
        )
        .expect("a normalized terminal expectation")
    };
    let scenarios = vec![TypestateScenarioId::try_new("test", "root").expect("a scenario id")];
    let facts = TypestatePolicyProjectionFacts::try_new(
        spec.authoring_projection_hash,
        protocol_hash(),
        binding_plan_hash(),
        subject.identity.clone(),
        subject.semantic_hash,
        subject.analysis_projection_hash,
        dependency.model().categories.clone(),
        dependency.model().display_name.clone(),
        Some(site.clone()),
        violation.clone(),
        scenarios,
        &PolicyBudget::default(),
    )
    .expect("valid projection facts");
    let anchor = TypestateFindingAnchor::strong(
        protocol_hash(),
        StableSemanticIdentity::protocol_subject("typescript", path, "resource-instance")
            .expect("a subject identity"),
        site,
        facts.scenario_set_hash,
        &violation,
    )
    .expect("a strong anchor");

    let witnesses = if shape.witness {
        vec![
            BoundedWitness::try_new(
                WitnessId::try_new("test", "protocol-0").expect("a witness id"),
                vec![
                    WitnessStep::try_new(
                        WitnessStepKind::Source,
                        Some(origin_location()),
                        "typestate seed",
                        Vec::new(),
                    )
                    .expect("a valid step"),
                    WitnessStep::try_new(
                        WitnessStepKind::Propagation,
                        Some(observation_location()),
                        "typestate propagation",
                        Vec::new(),
                    )
                    .expect("a valid step"),
                ],
                false,
                0,
            )
            .expect("a valid witness"),
        ]
    } else {
        Vec::new()
    };
    let witness_refs = witnesses
        .iter()
        .map(|witness| witness.id().clone())
        .collect::<Vec<_>>();

    crate::projection::TypestateProjectedFinding {
        facts,
        analysis_finding_id: AnalysisFindingId::try_new("test", "protocol-finding")
            .expect("an analysis finding id"),
        anchor,
        subject: AnalysisSubjectRef::try_new("test", "resource-instance").expect("a subject ref"),
        witness_refs,
        witness_refs_truncated: false,
        model_attribution: None,
        report: crate::projection::ProjectedFindingReport {
            evaluation_location: None,
            value_type_barrier_notes: Default::default(),
            primary: observation_location(),
            certainty: FindingCertainty::Definite,
            completeness: FindingCompleteness::Complete,
            related: vec![
                RelatedPolicyLocation::try_new(
                    PolicyLocationRelationship::Source,
                    origin_location(),
                    Vec::new(),
                )
                .expect("a valid related location"),
            ],
            related_truncated: false,
            omitted_related_locations_lower_bound: 0,
            evidence_refs_truncated: false,
            omitted_evidence_refs_lower_bound: 0,
            proof: ProofMetadata::try_new(
                ProofState::Proven,
                vec![ProofReason::TypestateWitness],
                Vec::new(),
            )
            .expect("valid proof metadata"),
            witnesses,
            witnesses_truncated: false,
            omitted_witnesses_lower_bound: 0,
            display_path: None,
        },
    }
}

/// One evaluated typestate run whose protocol solver is the fake above.
fn protocol_run(fixture: &Fixture, shape: FakeProtocol) -> PolicyRun {
    let registry = registry(TYPESTATE_POLICY);
    let policy = registry.policies().next().expect("one loaded policy");
    let adapter = FakeProtocolAdapter { shape };
    let run = DefaultPolicyEvaluator::new()
        .with_typestate(&adapter)
        .evaluate(policy, &fixture.context(), &mut PolicyBudget::default())
        .expect("policy evaluation");
    assert_eq!(
        run.findings().len(),
        1,
        "the fake solver projects one finding; completion={:?} diagnostics={:?}",
        run.completion(),
        run.diagnostics()
    );
    run
}

/// Issue 3207 item 2. A typestate finding used to be the one family `why`
/// refused; it now projects the retained protocol witness the same way the
/// flow adapter projects a reachability witness.
#[test]
fn why_explains_a_typestate_finding_from_its_retained_protocol_witness() {
    let fixture = Fixture::new();
    let run = protocol_run(
        &fixture,
        FakeProtocol {
            error_transition: false,
            witness: true,
        },
    );
    let finding = &run.findings()[0];
    let explanation = explain_finding(
        &run,
        &finding.id(),
        NO_MODELS,
        &ExplanationLimits::default(),
    )
    .expect("a typestate finding is explainable from its retained evidence");

    assert_eq!(explanation.analysis_type(), PolicyAnalysisType::Typestate);
    assert_eq!(explanation.root().label(), "typestate_finding");
    assert_eq!(explanation.root().outcome(), ExplanationOutcome::Satisfied);

    let labels = every_child_label(explanation.root());
    assert_eq!(
        labels,
        vec![
            (
                "protocol_subject".to_string(),
                ExplanationOutcome::Satisfied
            ),
            ("source_row".to_string(), ExplanationOutcome::Satisfied),
            (
                "terminal_expectation".to_string(),
                ExplanationOutcome::Failed
            ),
            ("witness_path".to_string(), ExplanationOutcome::Satisfied),
            (
                "protocol_scenarios".to_string(),
                ExplanationOutcome::Satisfied
            ),
            (
                "finding_certainty".to_string(),
                ExplanationOutcome::Satisfied
            ),
            ("path_proof".to_string(), ExplanationOutcome::Satisfied),
            (
                "retained_witnesses".to_string(),
                ExplanationOutcome::Satisfied
            ),
            (
                "finding_completeness".to_string(),
                ExplanationOutcome::Satisfied
            ),
            ("run_completion".to_string(), ExplanationOutcome::Satisfied),
        ]
    );

    // The violating comparison is stated as expected-beside-actual, not as a
    // bare "unexpected".
    let violation = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "terminal_expectation")
        .expect("the violating expectation node");
    assert_eq!(violation.kind(), ExplanationNodeKind::Assertion);
    assert_eq!(
        violation.expected(),
        Some(
            "expectation `normal-exit` requires state `closed` at semantic event `normal_procedure_exit/analysis_root`"
        )
    );
    assert_eq!(
        violation.actual(),
        Some("the subject was observed in state `open`")
    );
    assert_eq!(violation.location(), Some(finding.primary()));

    // The witness projects with the same node kinds and step labels the flow
    // adapter publishes, because it is the same retained type.
    let witness = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "witness_path")
        .expect("the retained witness path");
    assert_eq!(witness.kind(), ExplanationNodeKind::Derivation);
    assert_eq!(
        every_child_label(witness),
        vec![
            ("source".to_string(), ExplanationOutcome::Satisfied),
            ("propagation".to_string(), ExplanationOutcome::Satisfied),
        ]
    );
}

/// The error-transition family names the event and both states, which is the
/// whole content of an automaton verdict.
#[test]
fn why_names_the_event_and_states_of_a_violating_transition() {
    let fixture = Fixture::new();
    let run = protocol_run(
        &fixture,
        FakeProtocol {
            error_transition: true,
            witness: false,
        },
    );
    let finding = &run.findings()[0];
    let explanation = explain_finding(
        &run,
        &finding.id(),
        NO_MODELS,
        &ExplanationLimits::default(),
    )
    .expect("an error-transition finding is explainable");

    let transition = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "error_transition")
        .expect("the violating transition node");
    assert_eq!(transition.outcome(), ExplanationOutcome::Failed);
    assert_eq!(
        transition.expected(),
        Some("event `fail` does not move the subject out of state `open` into an error state")
    );
    assert_eq!(
        transition.actual(),
        Some("event `fail` moved the subject from `open` to `violated`")
    );

    // A complete scenario set is named in full.
    let scenarios = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "protocol_scenarios")
        .expect("the scenario obligation");
    assert_eq!(scenarios.outcome(), ExplanationOutcome::Satisfied);
    assert_eq!(
        scenarios.actual(),
        Some("1 retained scenario(s): test:root")
    );

    // A finding with no retained witness says so rather than showing an empty
    // path, exactly as the flow adapter does.
    let retained = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.label() == "retained_witnesses")
        .expect("the witness-retention obligation");
    assert_eq!(retained.outcome(), ExplanationOutcome::Unknown);
    assert!(
        retained
            .actual()
            .is_some_and(|actual| actual.contains("no path is available to walk")),
        "{:?}",
        retained.actual()
    );
}

#[test]
fn typestate_why_explanations_serialize_byte_identically_across_runs() {
    let fixture = Fixture::new();
    let shape = FakeProtocol {
        error_transition: false,
        witness: true,
    };
    let first = protocol_run(&fixture, shape);
    let second = protocol_run(&fixture, shape);
    let limits = ExplanationLimits::default();
    let first =
        explain_finding(&first, &first.findings()[0].id(), NO_MODELS, &limits).expect("first");
    let second =
        explain_finding(&second, &second.findings()[0].id(), NO_MODELS, &limits).expect("second");
    assert_explanations_serialize_identically(&first, &second);
}

// --- stale-generation rejection ---------------------------------------------

/// A generation no analyzer serves: the all-zero digest is a well-formed
/// spelling that no analyzed file set can produce.
fn absent_generation() -> ExplanationGeneration {
    "0".repeat(64)
        .parse::<ExplanationGeneration>()
        .expect("64 lowercase hex characters are a generation")
}

/// Issue 3207 item 1 (and the remainder of issue 2509). An explanation
/// re-evaluates against whatever the analyzer holds now, so a caller that
/// obtained its finding identity under one workspace must be able to say so and
/// be refused rather than answered about a different run.
#[test]
fn the_host_refuses_an_explanation_pinned_to_a_generation_the_workspace_lost() {
    let temp = host_workspace(RELATIONAL_FIXTURE, FORBID_READS_RELATIONAL);
    let root = temp.path().canonicalize().expect("canonical root");
    let inputs = vec![PolicyEvaluationInput::workspace_file(
        "policies/explain.rqlp",
    )];
    let candidate = ExplanationCandidate::at_offset("app.ts", 0).expect("candidate");

    // An unpinned request answers and states the generation it answered under,
    // which is where a caller gets the value to pin.
    let unpinned = explain_policy_inputs(
        &root,
        &inputs,
        &ExplanationTarget::Candidate(candidate.clone()),
        None,
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("an unpinned explanation answers");
    let current = unpinned
        .workspace_generation()
        .expect("the host states the generation it answered under");

    // Pinning that same generation answers identically.
    let pinned = explain_policy_inputs(
        &root,
        &inputs,
        &ExplanationTarget::Candidate(candidate.clone()),
        Some(current),
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("the current generation is accepted");
    assert_eq!(pinned.to_json(), unpinned.to_json());

    // Pinning any other generation is refused with the typed condition, and
    // the error names both sides so a caller can re-run and retry.
    let stale = explain_policy_inputs(
        &root,
        &inputs,
        &ExplanationTarget::Candidate(candidate),
        Some(absent_generation()),
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect_err("a workspace that moved must not be silently explained");
    assert_eq!(
        stale,
        ExplainError::StaleWorkspaceGeneration {
            requested: absent_generation(),
            current: Some(current),
        }
    );
    assert!(stale.to_string().contains(&current.to_string()), "{stale}");
}

/// The `why` target crosses the same gate, and the refusal happens before the
/// policy is evaluated rather than after a finding lookup fails.

#[test]
fn a_reopened_disk_workspace_rejects_a_generation_from_before_an_edit() {
    let temp = host_workspace(RELATIONAL_FIXTURE, FORBID_READS_RELATIONAL);
    let root = temp.path().canonicalize().unwrap();
    let inputs = vec![PolicyEvaluationInput::workspace_file(
        "policies/explain.rqlp",
    )];
    let target =
        ExplanationTarget::Candidate(ExplanationCandidate::at_offset("app.ts", 0).unwrap());
    let limits = ExplanationLimits::default();
    let old = explain_policy_inputs(
        &root,
        &inputs,
        &target,
        None,
        None,
        None,
        None,
        &limits,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap()
    .workspace_generation()
    .unwrap();
    std::fs::write(
        root.join("app.ts"),
        format!("{RELATIONAL_FIXTURE}\nfunction newFunction() {{ return 42; }}\n"),
    )
    .unwrap();
    let result = explain_policy_inputs(
        &root,
        &inputs,
        &target,
        Some(old),
        None,
        None,
        None,
        &limits,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    );
    assert!(
        matches!(result, Err(ExplainError::StaleWorkspaceGeneration { .. })),
        "stale generation must be rejected after source change and workspace reopen: {result:?}"
    );
}

#[test]
fn why_rejects_a_finding_the_run_does_not_retain() {
    let fixture = Fixture::new();
    let run = fixture.run(LOOSE_POLICY);
    let absent = "0".repeat(64).parse::<PolicyFindingId>().expect("parsable");
    assert_eq!(
        explain_match_finding(&run, &absent, &ExplanationLimits::default()),
        Err(ExplainError::FindingNotFound { finding: absent })
    );
}

#[test]
fn the_match_only_why_adapter_still_refuses_a_non_match_run() {
    let fixture = Fixture::new();
    let run = fixture.run(ASSERTION_POLICY);
    assert_eq!(run.analysis_type(), PolicyAnalysisType::Assertion);
    let absent = "0".repeat(64).parse::<PolicyFindingId>().expect("parsable");
    let error = explain_match_finding(&run, &absent, &ExplanationLimits::default())
        .expect_err("the match-only adapter refuses an assertion run");
    assert_eq!(
        error,
        ExplainError::adapter_unavailable(PolicyAnalysisType::Assertion, ExplanationQuestion::Why)
    );
}

#[test]
fn why_not_reports_a_missing_row_plan_for_a_capture_assertion_policy() {
    let fixture = Fixture::new();
    let candidate = candidate("render");
    let error = with_policy(ASSERTION_POLICY, |policy| {
        explain_candidate(
            policy,
            &fixture.context(),
            &candidate,
            &PolicyBudget::default(),
            &ExplanationLimits::default(),
        )
        .expect_err("a capture-oriented assertion policy has no row bindings")
    });
    assert_eq!(error, ExplainError::RelationalPlanUnavailable);
}

#[test]
fn the_node_limit_truncates_and_reports_a_lower_bound() {
    let fixture = Fixture::new();
    let run = fixture.run(MEMBERS_POLICY);
    let id = only_finding(&run);
    let full =
        explain_match_finding(&run, &id, &ExplanationLimits::default()).expect("full explanation");
    let limits = ExplanationLimits::default().with_max_nodes(3);
    let bounded = explain_match_finding(&run, &id, &limits).expect("bounded explanation");
    assert_node_limit_truncation(&full, &bounded, 3);
    assert_eq!(u64::try_from(bounded.nodes().len()).unwrap(), 3);
    assert!(
        bounded
            .nodes()
            .iter()
            .any(|node| node.children_truncated() && node.omitted_children_lower_bound() > 0)
    );
}

#[test]
fn the_depth_limit_truncates_and_reports_omitted_levels() {
    let fixture = Fixture::new();
    let run = fixture.run(MEMBERS_POLICY);
    let id = only_finding(&run);
    let limits = ExplanationLimits::default().with_max_depth(2);
    let bounded = explain_match_finding(&run, &id, &limits).expect("bounded explanation");

    assert!(bounded.truncation().depth_truncated());
    assert!(bounded.truncation().omitted_depth_levels_lower_bound() >= 1);
    assert!(bounded.truncation().nodes_truncated());
    for child in bounded.root().children() {
        assert!(
            child.children().is_empty(),
            "depth 2 retains no grandchildren"
        );
    }
}

#[test]
fn the_child_limit_truncates_and_reports_a_lower_bound() {
    let fixture = Fixture::new();
    let run = fixture.run(MEMBERS_POLICY);
    let id = only_finding(&run);
    let limits = ExplanationLimits::default().with_max_children_per_node(1);
    let bounded = explain_match_finding(&run, &id, &limits).expect("bounded explanation");

    assert_eq!(bounded.root().children().len(), 1);
    assert!(bounded.root().children_truncated());
    assert!(bounded.root().omitted_children_lower_bound() >= 1);
    assert!(bounded.truncation().nodes_truncated());
}

#[test]
fn the_retained_byte_limit_truncates_and_reports_omitted_bytes() {
    let fixture = Fixture::new();
    let run = fixture.run(MEMBERS_POLICY);
    let id = only_finding(&run);
    let limits = ExplanationLimits::default()
        .with_max_retained_bytes(size_of::<super::model::ExplanationNode>() + 512);
    let bounded = explain_match_finding(&run, &id, &limits).expect("bounded explanation");

    assert!(bounded.truncation().bytes_truncated());
    assert!(bounded.truncation().omitted_bytes_lower_bound() > 0);
    assert!(bounded.node_count() >= 1);
}

#[test]
fn the_text_limit_truncates_prose_on_a_character_boundary() {
    let fixture = Fixture::new();
    let run = fixture.run(MEMBERS_POLICY);
    let id = only_finding(&run);
    let limits = ExplanationLimits::default().with_max_text_bytes(8);
    let bounded = explain_match_finding(&run, &id, &limits).expect("bounded explanation");

    assert!(bounded.truncation().text_truncated());
    assert!(bounded.truncation().omitted_text_bytes_lower_bound() > 0);
    for node in bounded.nodes() {
        assert!(node.label().len() <= 8);
        assert!(node.expected().is_none_or(|text| text.len() <= 8));
        assert!(node.actual().is_none_or(|text| text.len() <= 8));
    }
}

#[test]
fn impossible_limits_report_budget_exhaustion_instead_of_an_empty_tree() {
    let fixture = Fixture::new();
    let run = fixture.run(LOOSE_POLICY);
    let id = only_finding(&run);

    assert_eq!(
        explain_match_finding(&run, &id, &ExplanationLimits::default().with_max_nodes(0)),
        Err(ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::Nodes
        })
    );
    assert_eq!(
        explain_match_finding(&run, &id, &ExplanationLimits::default().with_max_depth(0)),
        Err(ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::Depth
        })
    );
    assert_eq!(
        explain_match_finding(
            &run,
            &id,
            &ExplanationLimits::default().with_max_retained_bytes(1)
        ),
        Err(ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::RetainedBytes
        })
    );

    let candidate = candidate("Widget");
    let error = with_policy(LOOSE_POLICY, |policy| {
        explain_match_candidate(
            policy,
            &fixture.context(),
            &candidate,
            &PolicyBudget::default(),
            &ExplanationLimits::default().with_max_prefix_executions(0),
        )
        .expect_err("no prefix may be executed")
    });
    assert_eq!(
        error,
        ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::PrefixExecutions
        }
    );
}

#[test]
fn why_not_reports_the_seed_stage_that_dropped_the_candidate() {
    let fixture = Fixture::new();
    let explanation = why_not(
        &fixture,
        LOOSE_POLICY,
        &candidate("Widget"),
        &PolicyBudget::default(),
    );

    assert_eq!(explanation.question(), ExplanationQuestion::WhyNot);
    assert_eq!(explanation.outcome(), ExplanationOutcome::Failed);
    let stages = stage_labels(&explanation);
    assert_eq!(
        stages,
        vec![(String::from("seed"), ExplanationOutcome::Failed)]
    );
    assert!(matches!(
        explanation.subject(),
        ExplanationSubject::Candidate { path, .. } if path == "app.ts"
    ));
}

#[test]
fn why_not_tracks_a_candidate_across_an_anchor_changing_relation() {
    let fixture = Fixture::with_source(RELATIONAL_FIXTURE);
    let reference_offset = u64::try_from(
        RELATIONAL_FIXTURE
            .rfind("render")
            .expect("fixture contains the reference"),
    )
    .expect("fixture offsets fit u64");
    let reference = ExplanationCandidate::at_offset("app.ts", reference_offset).expect("candidate");
    let explanation = why_not(
        &fixture,
        REFERENCES_POLICY,
        &reference,
        &PolicyBudget::default(),
    );

    assert_eq!(
        stage_labels(&explanation),
        vec![
            (String::from("seed"), ExplanationOutcome::Satisfied),
            (
                String::from("enclosing_decl"),
                ExplanationOutcome::Satisfied,
            ),
            (String::from("references_of"), ExplanationOutcome::Satisfied),
        ],
        "typed provenance, not terminal source containment, correlates the reference with its seed"
    );
    assert_eq!(explanation.outcome(), ExplanationOutcome::Satisfied);

    let bounded = with_policy(REFERENCES_POLICY, |policy| {
        explain_match_candidate(
            policy,
            &fixture.context(),
            &reference,
            &PolicyBudget::default(),
            &ExplanationLimits::default().with_max_prefix_executions(2),
        )
        .expect("bounded explanation")
    });
    assert_eq!(
        bounded.outcome(),
        ExplanationOutcome::Unknown,
        "an omitted anchor-changing relation leaves the terminal-site candidate undecided"
    );
    assert_eq!(
        stage_labels(&bounded),
        vec![(String::from("seed"), ExplanationOutcome::Unknown)]
    );
    assert!(bounded.root().children_truncated());
    assert_eq!(bounded.root().omitted_children_lower_bound(), 2);

    let budget = PolicyBudget::default();
    with_policy(REFERENCES_POLICY, |policy| {
        let selector = policy
            .resolved_selectors()
            .iter()
            .find(|selector| selector.path.as_str() == MATCH_SELECTOR_PATH)
            .expect("match selector");
        let (_, query) = selector.as_query().expect("query selector");
        let walk = run_prefixes(
            query,
            &fixture.context(),
            &reference,
            &budget,
            2,
            PrefixExecution::AnalyzerOnly,
            budget.max_findings(),
            false,
        );
        assert_eq!(walk.executed(), 2);
        assert!(walk.prefixes_truncated());
        assert_eq!(walk.omitted_prefixes(), 2);
        assert_eq!(walk.into_stages().len(), 1);
    });
}

#[test]
fn why_not_uses_intermediate_lineage_when_a_later_relation_changes_anchor_again() {
    let fixture = Fixture::with_source(RELATIONAL_FIXTURE);
    let reference_offset = u64::try_from(
        RELATIONAL_FIXTURE
            .rfind("render")
            .expect("fixture contains the reference"),
    )
    .expect("fixture offsets fit u64");
    let reference = ExplanationCandidate::at_offset("app.ts", reference_offset).expect("candidate");
    let explanation = why_not(
        &fixture,
        REFERENCE_TARGET_POLICY,
        &reference,
        &PolicyBudget::default(),
    );

    assert_eq!(
        stage_labels(&explanation),
        vec![
            (String::from("seed"), ExplanationOutcome::Satisfied),
            (
                String::from("enclosing_decl"),
                ExplanationOutcome::Satisfied,
            ),
            (
                String::from("occurrences_of"),
                ExplanationOutcome::Satisfied,
            ),
            (
                String::from("occurrence_target"),
                ExplanationOutcome::Unknown,
            ),
        ],
        "the deepest candidate-bearing prefix supplies lineage before the final anchor change"
    );
    assert_eq!(explanation.outcome(), ExplanationOutcome::Unknown);
    assert!(
        explanation
            .root()
            .actual()
            .expect("root prose")
            .contains("occurrence_target")
    );
}

#[test]
fn why_not_explanations_serialize_byte_identically_across_runs() {
    let fixture = Fixture::new();
    let first = why_not(
        &fixture,
        MEMBERS_POLICY,
        &candidate("Widget"),
        &PolicyBudget::default(),
    );
    let second = why_not(
        &fixture,
        MEMBERS_POLICY,
        &candidate("Widget"),
        &PolicyBudget::default(),
    );
    assert_explanations_serialize_identically(&first, &second);

    let other_fixture = Fixture::new();
    let third = why_not(
        &other_fixture,
        MEMBERS_POLICY,
        &candidate("Widget"),
        &PolicyBudget::default(),
    );
    assert_explanations_serialize_identically(&first, &third);
}

#[test]
fn why_not_stops_at_the_prefix_limit_and_reports_unknown() {
    let fixture = Fixture::new();
    let candidate = candidate("render");
    let explanation = with_policy(MEMBERS_POLICY, |policy| {
        explain_match_candidate(
            policy,
            &fixture.context(),
            &candidate,
            &PolicyBudget::default(),
            &ExplanationLimits::default().with_max_prefix_executions(2),
        )
        .expect("explanation")
    });

    assert_eq!(stage_labels(&explanation).len(), 2);
    assert_eq!(explanation.outcome(), ExplanationOutcome::Unknown);
    assert!(explanation.root().children_truncated());
    assert_eq!(explanation.root().omitted_children_lower_bound(), 1);
}

#[test]
fn why_explains_a_relational_assertion_finding_from_retained_evidence() {
    let fixture = relational_fixture();
    let run = fixture.run(FORBID_READS_RELATIONAL);
    assert_eq!(run.analysis_type(), PolicyAnalysisType::Assertion);
    let id = only_finding(&run);
    let explanation = explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default())
        .expect("the relational adapter answers why");

    assert_eq!(explanation.format(), POLICY_EXPLANATION_FORMAT);
    assert_eq!(explanation.question(), ExplanationQuestion::Why);
    assert_eq!(explanation.analysis_type(), PolicyAnalysisType::Assertion);
    // The finding is established, so the projection root is satisfied.
    assert_eq!(explanation.outcome(), ExplanationOutcome::Satisfied);
    assert_eq!(explanation.root().label(), "assertion_finding");

    let finding = &run.findings()[0];
    let PolicyFindingEvidence::Assertion { evidence } = finding.evidence() else {
        panic!("a relational run retains assertion evidence");
    };
    let assertion = explanation
        .root()
        .children()
        .iter()
        .find(|node| node.kind() == ExplanationNodeKind::Assertion)
        .expect("one assertion node");
    // The assertion itself failed; that is exactly why the finding exists.
    assert_eq!(assertion.outcome(), ExplanationOutcome::Failed);
    assert_eq!(assertion.label(), evidence.anchor().assert_id());
    let expected = assertion.expected().expect("an authored expectation");
    assert!(expected.contains(evidence.expectation()), "{expected}");
    assert!(expected.contains(evidence.expected_class()), "{expected}");
    assert!(
        !expected.contains(evidence.anchor().subject_ast_id()),
        "the anchor subject is an identity digest, not the group key: {expected}"
    );
    assert_eq!(
        assertion.actual(),
        evidence.observed(),
        "the observed aggregate is published verbatim"
    );
    assert_eq!(assertion.location(), Some(finding.primary()));
}

#[test]
fn the_node_limit_bounds_a_relational_why_answer() {
    let fixture = relational_fixture();
    let run = fixture.run(FORBID_READS_RELATIONAL);
    let id = only_finding(&run);
    let full = explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("full");
    let bounded = explain_finding(
        &run,
        &id,
        NO_MODELS,
        &ExplanationLimits::default().with_max_nodes(2),
    )
    .expect("bounded");
    assert_node_limit_truncation(&full, &bounded, 2);
}

#[test]
fn why_not_reports_the_binding_the_candidate_is_absent_from() {
    let fixture = relational_fixture();
    // `return` is a keyword, so no value-reference occurrence covers it.
    let explanation = relational_why_not(
        &fixture,
        FORBID_READS_RELATIONAL,
        &relational_candidate("return 1"),
        &ExplanationLimits::default(),
    );

    assert_eq!(explanation.question(), ExplanationQuestion::WhyNot);
    assert_eq!(explanation.analysis_type(), PolicyAnalysisType::Assertion);
    assert_eq!(explanation.root().label(), "relational_candidate");
    assert_eq!(explanation.outcome(), ExplanationOutcome::Failed);
    assert_eq!(
        binding_labels(&explanation),
        vec![(String::from("read"), ExplanationOutcome::Failed)]
    );
    assert!(
        explanation
            .root()
            .actual()
            .expect("root prose")
            .contains("absent from row binding `read`"),
        "{:?}",
        explanation.root().actual()
    );

    // The binding's own stages say which stage inside it dropped the row.
    let binding = &explanation.root().children()[0];
    let stages = child_labels(binding, ExplanationNodeKind::SelectorStage);
    assert_eq!(
        stages,
        vec![(String::from("occurrences"), ExplanationOutcome::Failed)]
    );
}

#[test]
fn why_not_reports_a_candidate_absent_from_the_expansion_source_before_expanding() {
    let fixture = relational_fixture();
    let explanation = relational_why_not(
        &fixture,
        CANDIDATE_HIERARCHY_RELATIONAL,
        &relational_candidate("return 1"),
        &ExplanationLimits::default(),
    );

    assert_eq!(explanation.outcome(), ExplanationOutcome::Failed);
    assert_eq!(
        binding_labels(&explanation),
        vec![(String::from("site"), ExplanationOutcome::Failed)]
    );
    let site = &explanation.root().children()[0];
    assert_eq!(
        child_labels(site, ExplanationNodeKind::SelectorStage),
        vec![(String::from("occurrences"), ExplanationOutcome::Failed)]
    );
    assert_eq!(
        explanation
            .root()
            .children()
            .iter()
            .filter(|node| node.kind() == ExplanationNodeKind::RelationBinding)
            .count(),
        1,
        "the expansion is not reached after the source binding drops the candidate"
    );
}

#[test]
fn why_not_keeps_a_missing_join_row_unknown_when_its_source_is_truncated() {
    let budget = PolicyBudget::builder()
        .with_query_limits(CodeQueryExecutionLimits {
            max_pipeline_rows: 1,
            ..CodeQueryExecutionLimits::default()
        })
        .unwrap()
        .build()
        .unwrap();
    let fixture = Fixture::with_source(RELATIONAL_TWO_DECLARATIONS);
    let explanation = relational_why_not_with_budget(
        &fixture,
        CANDIDATE_HIERARCHY_RELATIONAL,
        &candidate_in(RELATIONAL_TWO_DECLARATIONS, "render"),
        &ExplanationLimits::default(),
        &budget,
    );
    assert_eq!(
        explanation.outcome(),
        ExplanationOutcome::Unknown,
        "{explanation:#?}"
    );
    let join = &explanation.root().children()[1];
    assert_eq!(join.outcome(), ExplanationOutcome::Unknown);
    assert!(
        join.reasons()
            .contains(&PolicyIncompleteReason::PipelineRowBudget)
    );
}

#[test]
fn why_not_reports_prefix_budget_between_query_source_and_step() {
    let fixture = relational_fixture();
    let explanation = relational_why_not(
        &fixture,
        FILTERED_READS_RELATIONAL,
        &relational_candidate("render;"),
        &ExplanationLimits::default().with_max_prefix_executions(1),
    );
    assert_eq!(explanation.outcome(), ExplanationOutcome::Unknown);
    assert!(explanation.root().children_truncated());
    assert_eq!(explanation.root().children()[0].children().len(), 1);
}

#[test]
fn relational_why_not_explanations_serialize_byte_identically_across_runs() {
    let fixture = relational_fixture();
    let candidate = relational_candidate("return 1");
    let first = relational_why_not(
        &fixture,
        FORBID_READS_RELATIONAL,
        &candidate,
        &ExplanationLimits::default(),
    );
    let second = relational_why_not(
        &fixture,
        FORBID_READS_RELATIONAL,
        &candidate,
        &ExplanationLimits::default(),
    );
    assert_explanations_serialize_identically(&first, &second);

    let other = relational_fixture();
    let third = relational_why_not(
        &other,
        FORBID_READS_RELATIONAL,
        &candidate,
        &ExplanationLimits::default(),
    );
    assert_explanations_serialize_identically(&first, &third);
}

#[test]
fn a_relational_why_not_refuses_an_impossible_prefix_budget() {
    let fixture = relational_fixture();
    let candidate = relational_candidate("render;");
    let error = with_policy(FORBID_READS_RELATIONAL, |policy| {
        explain_candidate(
            policy,
            &fixture.context(),
            &candidate,
            &PolicyBudget::default(),
            &ExplanationLimits::default().with_max_prefix_executions(0),
        )
        .expect_err("no prefix may be executed")
    });
    assert_eq!(
        error,
        ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::PrefixExecutions
        }
    );
}

#[test]
fn the_host_reports_an_unloadable_policy_as_a_stated_condition() {
    let temp = host_workspace(RELATIONAL_FIXTURE, FORBID_READS_RELATIONAL);
    let root = temp.path().canonicalize().expect("canonical root");
    let candidate = ExplanationCandidate::at_offset("app.ts", 0).expect("candidate");
    let error = explain_policy_inputs(
        &root,
        &[PolicyEvaluationInput::workspace_file(
            "policies/absent.rqlp",
        )],
        &ExplanationTarget::Candidate(candidate),
        None,
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect_err("a missing policy file is a stated condition, not a panic");
    assert!(
        matches!(error, ExplainError::PolicyUnavailable { .. }),
        "{error:?}"
    );
}

#[test]
fn the_host_honors_front_door_cancellation_before_loading_policy_inputs() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", FIXTURE)
        .build();
    let candidate = ExplanationCandidate::at_offset("app.ts", 0).expect("candidate");
    let cancellation = brokk_bifrost_analysis::CancellationToken::new();
    cancellation.cancel();

    let error = explain_policy_inputs(
        project.root(),
        &[PolicyEvaluationInput::workspace_file(
            "policies/absent.rqlp",
        )],
        &ExplanationTarget::Candidate(candidate),
        None,
        None,
        None,
        Some(&cancellation),
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect_err("explicit cancellation wins before the absent input is loaded");
    assert_eq!(
        error,
        ExplainError::PolicyUnavailable {
            message: "policy explanation cancelled".to_string()
        }
    );
}

#[test]
fn the_host_resolves_qualified_call_and_receiver_locators_with_its_owned_analyzer() {
    const SOURCE: &str = r#"class Widget {
    int create(int value) { return value; }
}

class Caller {
    int run(Widget widget) { return widget.create(1); }
}
"#;
    const POLICY: &str = r#"(policy
  :id "test.explain.qualified-locators"
  :name "Qualified locators"
  :message "Widget.create is selected"
  :severity warning
  :analysis (analysis :type assertion
    (bind :name calls :query
      (rql (resolved-call :resolves-to "Widget.create" :proof exact
            :receiver-type "Widget"
        (call-bindings (call-shape (call :callee "create"))))))))"#;

    let project = InlineTestProject::with_language(Language::Java)
        .file("Example.java", SOURCE)
        .file("policies/qualified.rqlp", POLICY)
        .build();
    let root = project.root();
    let inputs = [PolicyEvaluationInput::workspace_file(
        "policies/qualified.rqlp",
    )];
    let offset = u64::try_from(SOURCE.find("widget.create").expect("call site"))
        .expect("fixture offset fits u64");
    let candidate =
        ExplanationCandidate::at_offset("Example.java", offset).expect("candidate location");

    let explanation = explain_policy_inputs(
        root,
        &inputs,
        &ExplanationTarget::Candidate(candidate),
        None,
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("owned-analyzer registration resolves both qualified locators");
    assert_eq!(explanation.question(), ExplanationQuestion::WhyNot);
    assert_eq!(
        explanation.policy_id().as_str(),
        "test.explain.qualified-locators"
    );
}

#[test]
fn flow_why_locations_all_trace_back_to_retained_finding_evidence() {
    let fixture = Fixture::new();
    let shape = FakePath {
        extra_related: true,
        ..FakePath::proved()
    };
    let run = path_run(&fixture, FLOW_POLICY, shape);
    let id = only_finding(&run);
    let explanation =
        explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("explanation");
    let finding = &run.findings()[0];
    let PolicyFindingEvidence::Flow { evidence } = finding.evidence() else {
        panic!("a flow run retains flow evidence");
    };

    let mut retained: Vec<PolicySourceLocation> = vec![finding.primary().clone()];
    retained.extend(
        evidence
            .origins()
            .iter()
            .map(|origin| origin.primary().clone()),
    );
    retained.extend(
        finding
            .related()
            .iter()
            .map(|related| related.location().clone()),
    );
    for witness in finding.witnesses() {
        retained.extend(
            witness
                .steps()
                .iter()
                .filter_map(|step| step.location().cloned()),
        );
    }
    assert_explanation_locations_are_retained(&explanation, &retained);
    let published: Vec<&PolicySourceLocation> = explanation
        .nodes()
        .iter()
        .filter_map(|node| node.location())
        .collect();
    for location in &retained {
        assert!(
            published.contains(&location),
            "the explanation drops a retained site: {location:?}"
        );
    }

    // The related site no origin states is published exactly once, and the
    // origin's own site is not published twice as a bare row.
    let rows = explanation
        .root()
        .children()
        .iter()
        .filter(|node| node.label() == "source_row")
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(
        rows[0].location(),
        Some(&crate::test_support::policy_test_location(
            "app.ts", 60, 61, 6
        ))
    );
}

#[test]
fn why_explains_a_taint_finding_in_the_security_vocabulary() {
    let fixture = Fixture::new();
    let run = path_run(&fixture, TAINT_POLICY, FakePath::proved());
    assert_eq!(run.analysis_type(), PolicyAnalysisType::Taint);
    let id = only_finding(&run);
    let explanation = explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default())
        .expect("the taint adapter answers");

    assert_eq!(explanation.analysis_type(), PolicyAnalysisType::Taint);
    assert_eq!(explanation.root().label(), "taint_finding");
    let expected = explanation.root().expected().expect("root prose");
    assert!(expected.contains("user input"), "{expected}");
    assert!(expected.contains("sensitive store"), "{expected}");

    let PolicyFindingEvidence::Taint { evidence } = run.findings()[0].evidence() else {
        panic!("a taint run retains taint evidence");
    };
    let origin = root_child(&explanation, "taint_origin");
    assert!(
        origin
            .actual()
            .expect("origin prose")
            .contains(evidence.origins()[0].scenario_id().as_str()),
        "the retained source scenario is named: {:?}",
        origin.actual()
    );
    assert!(
        origin
            .expected()
            .expect("origin prose")
            .contains(evidence.origins()[0].source_label().as_str())
    );
}

#[test]
fn the_node_limit_bounds_a_flow_why_answer() {
    let fixture = Fixture::new();
    let run = path_run(&fixture, FLOW_POLICY, FakePath::proved());
    let id = only_finding(&run);
    let full = explain_finding(&run, &id, NO_MODELS, &ExplanationLimits::default()).expect("full");
    let bounded = explain_finding(
        &run,
        &id,
        NO_MODELS,
        &ExplanationLimits::default().with_max_nodes(3),
    )
    .expect("bounded");
    assert_node_limit_truncation(&full, &bounded, 3);
}

#[test]
fn a_policy_with_no_bounded_scope_is_refused_rather_than_scanned() {
    let fixture = near_miss_fixture();
    let error = with_policy(UNSCOPED_POLICY, |policy| {
        rank_near_misses(
            policy,
            &fixture.context(),
            &NearMissCandidates::PolicySeedSearch,
            &PolicyBudget::default(),
            &ExplanationLimits::default(),
        )
        .expect_err("an unscoped seed has nothing bounded to enumerate")
    });
    assert!(
        matches!(error, ExplainError::NearMissScopeUnavailable { .. }),
        "{error:?}"
    );
    assert!(error.to_string().contains("kind union"), "{error}");
}

#[test]
fn a_ranking_that_cannot_hold_one_execution_or_one_candidate_is_refused() {
    let fixture = near_miss_fixture();
    for (limits, expected) in [
        (
            ExplanationLimits::default().with_max_near_miss_executions(0),
            ExplanationBudgetLimit::NearMissExecutions,
        ),
        (
            ExplanationLimits::default().with_max_near_miss_candidates(0),
            ExplanationBudgetLimit::NearMissCandidates,
        ),
    ] {
        let error = with_policy(EXACT_MEMBER_POLICY, |policy| {
            rank_near_misses(
                policy,
                &fixture.context(),
                &NearMissCandidates::PolicySeedSearch,
                &PolicyBudget::default(),
                &limits,
            )
            .expect_err("a zero bound cannot hold a ranking")
        });
        assert_eq!(error, ExplainError::BudgetExhausted { limit: expected });
    }
}

#[test]
fn why_not_relation_query_limit_cannot_prove_absence() {
    let fixture = relational_fixture();
    let explanation = relational_why_not(
        &fixture,
        SCOPED_FILTER_RELATIONAL,
        &relational_candidate("render;"),
        &ExplanationLimits::default().with_max_relation_executions(0),
    );
    assert_eq!(explanation.outcome(), ExplanationOutcome::Unknown);
    assert!(explanation.root().children().iter().any(|node| {
        node.reasons()
            .contains(&PolicyIncompleteReason::ReportRetentionBudget)
    }));
}

#[test]
fn why_not_ir_replay_honors_comparison_and_group_budgets() {
    use crate::relational::*;
    for bound in [
        |limits: &mut IrLimits| limits.max_join_comparisons = 1,
        |limits: &mut IrLimits| limits.max_values_per_group = 1,
    ] {
        let mut plan = replay_ir_plan(IrJoinKind::Semi);
        bound(&mut plan.limits);
        let seed = || ReplayInput {
            rows: vec![replay_occurrence("app.ts", "candidate", "value_reference")],
            coverage: RelationCoverage::exhaustive(),
        };
        let replay = replay_candidate_ir(
            &plan,
            seed(),
            &[0],
            &mut |binding, _| {
                let mut input = seed();
                if binding.as_str() == "read" {
                    input.rows.push(input.rows[0].clone());
                }
                Ok(input)
            },
            None,
        )
        .unwrap();
        assert_eq!(replay.outcome, ExplanationOutcome::Unknown, "{replay:#?}");
        assert!(replay.observations.iter().any(|node| {
            node.reasons
                .contains(&PolicyIncompleteReason::PipelineRowBudget)
        }));
    }
}

#[test]
fn why_not_ir_replay_propagates_cancellation() {
    use crate::relational::*;
    let token = brokk_bifrost_analysis::CancellationToken::new();
    token.cancel();
    let result = replay_candidate_ir(
        &replay_ir_plan(IrJoinKind::Left),
        ReplayInput {
            rows: vec![replay_occurrence("app.ts", "candidate", "value_reference")],
            coverage: RelationCoverage::exhaustive(),
        },
        &[0],
        &mut |_, _| panic!("cancelled replay must not execute another source"),
        Some(&token),
    );
    assert_eq!(
        result.unwrap_err(),
        RelationalAssertionEvaluationError::Cancelled
    );
}

#[test]
fn a_workspace_generation_round_trips_through_its_wire_spelling() {
    let generation = absent_generation();
    assert_eq!(generation.to_string(), "0".repeat(64));
    assert_eq!(
        generation.to_string().parse::<ExplanationGeneration>(),
        Ok(generation)
    );
    for rejected in [
        "",
        "0",
        &"0".repeat(63),
        &"0".repeat(65),
        &"A".repeat(64),
        &format!("{}zz", "0".repeat(62)),
    ] {
        assert!(
            rejected.parse::<ExplanationGeneration>().is_err(),
            "{rejected:?} is not a workspace generation"
        );
    }
}

#[test]
fn a_stale_generation_refuses_a_why_request_before_evaluating_the_policy() {
    let temp = host_workspace(RELATIONAL_FIXTURE, FORBID_READS_RELATIONAL);
    let root = temp.path().canonicalize().expect("canonical root");
    let inputs = vec![PolicyEvaluationInput::workspace_file(
        "policies/explain.rqlp",
    )];
    let fixture = Fixture::with_source(RELATIONAL_FIXTURE);
    let id = only_finding(&fixture.run(FORBID_READS_RELATIONAL));

    let stale = explain_policy_inputs(
        &root,
        &inputs,
        &ExplanationTarget::Finding(id),
        Some(absent_generation()),
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect_err("a stale pin is refused");
    assert!(
        matches!(stale, ExplainError::StaleWorkspaceGeneration { .. }),
        "{stale:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19297: standalone explain lost a typed preparation store failure"
)]
fn loaded_explain_preserves_preparation_store_failure() {
    use brokk_bifrost_analysis::analyzer::store::StoreError;
    let fixture = Fixture::new();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(
        fixture._temp.path().to_path_buf(),
        Language::TypeScript,
    ));
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
        .expect("workspace");
    let mut context = fixture.context();
    context.workspace = Some(&workspace);
    let registry = registry(LOOSE_POLICY);
    let policy = registry.policies().next().expect("policy");
    let cause = StoreError::stale_generation("injected preparation failure");
    crate::coordinator::EXPLAIN_PREPARATION_STORE_ERROR
        .with(|slot| *slot.borrow_mut() = Some(cause.clone()));
    let error = super::host::explain_loaded_policy(
        policy,
        &context,
        &ExplanationTarget::Candidate(ExplanationCandidate::at_offset("app.ts", 0).unwrap()),
        None,
        &mut PolicyBudget::default(),
        &ExplanationLimits::default(),
    )
    .unwrap_err();
    assert_eq!(error, ExplainError::Store(cause));
}

#[test]
fn a_near_miss_ranking_honours_the_same_workspace_generation_pin() {
    let temp = host_workspace(NEAR_MISS_FIXTURE, EXACT_MEMBER_POLICY);
    let root = temp.path().canonicalize().expect("canonical root");
    let inputs = vec![PolicyEvaluationInput::workspace_file(
        "policies/explain.rqlp",
    )];

    let ranking = rank_policy_near_misses(
        &root,
        &inputs,
        &NearMissCandidates::PolicySeedSearch,
        None,
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("an unpinned ranking answers");
    let current = ranking
        .workspace_generation()
        .expect("the host states the generation it ranked under");

    rank_policy_near_misses(
        &root,
        &inputs,
        &NearMissCandidates::PolicySeedSearch,
        Some(current),
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("the current generation is accepted");

    let stale = rank_policy_near_misses(
        &root,
        &inputs,
        &NearMissCandidates::PolicySeedSearch,
        Some(absent_generation()),
        None,
        None,
        None,
        &ExplanationLimits::default(),
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect_err("a stale pin is refused for a ranking too");
    assert_eq!(
        stale,
        ExplainError::StaleWorkspaceGeneration {
            requested: absent_generation(),
            current: Some(current),
        }
    );
}

#[path = "why_projection_contract_tests.rs"]
mod why_projection_contract_tests;

#[path = "why_not_identity_contract_tests.rs"]
mod why_not_identity_contract_tests;

#[path = "why_not_completion_contract_tests.rs"]
mod why_not_completion_contract_tests;

#[test]
fn why_not_reports_a_declared_violation_without_relation_coverage() {
    let fixture = relational_fixture();
    let policy = FORBID_READS_RELATIONAL.replace(
        ":cardinality (exactly 0)",
        ":cardinality (exactly 0) :on-violation (inconclusive :reason \"module cannot be checked\")",
    );
    let explanation = relational_why_not(
        &fixture,
        &policy,
        &relational_candidate("render;"),
        &ExplanationLimits::default(),
    );
    assert_eq!(
        explanation.outcome(),
        ExplanationOutcome::Unknown,
        "{explanation:#?}"
    );
    let text = serde_json::to_string(&explanation).unwrap();
    assert!(text.contains("declared_inconclusive"), "{text}");
    assert!(text.contains("module cannot be checked"), "{text}");
    assert!(!text.contains("relation_coverage"), "{text}");
    assert!(!text.contains("capability_incomplete"), "{text}");
}

#[test]
fn why_not_retains_declared_reason_before_a_long_composite_key() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let path = format!(
        "{}/{}/{}/app.ts",
        "a".repeat(190),
        "b".repeat(190),
        "c".repeat(190)
    );
    std::fs::create_dir_all(root.join(&path).parent().unwrap()).unwrap();
    ProjectFile::new(root.clone(), &path)
        .write(RELATIONAL_FIXTURE)
        .unwrap();
    let fixture = Fixture {
        _temp: temp,
        analyzer: TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript)),
        flow_state: brokk_bifrost_flow::FlowWorkspaceState::new(),
    };
    let policy = FORBID_READS_RELATIONAL
        .replace(
            ":by (read.ast_id)",
            ":by (read.ast_id read.id)",
        )
        .replace(
            ":cardinality (exactly 0)",
            ":cardinality (exactly 0) :on-violation (inconclusive :reason \"module cannot be checked\")",
        );
    let explanation = relational_why_not(
        &fixture,
        &policy,
        &ExplanationCandidate::at_offset(&path, RELATIONAL_FIXTURE.find("render;").unwrap() as u64)
            .unwrap(),
        &ExplanationLimits::default(),
    );
    assert_eq!(
        explanation.outcome(),
        ExplanationOutcome::Unknown,
        "{explanation:#?}"
    );
    let node = explanation
        .nodes()
        .into_iter()
        .find(|node| {
            node.reasons()
                .contains(&PolicyIncompleteReason::DeclaredInconclusive)
        })
        .expect("declared replay observation");
    let actual = node.actual().expect("observation detail");
    assert!(actual.starts_with("module cannot be checked;"), "{actual}");
    assert!(
        explanation.truncation().text_truncated(),
        "{explanation:#?}"
    );
}

#[test]
fn why_not_prefers_publishing_assertion_over_a_declared_violation() {
    let fixture = relational_fixture();
    let policy = FORBID_READS_RELATIONAL.replace(
        "(assert :group by-read :value reads :cardinality (exactly 0))",
        "(assert :id declared :group by-read :value reads :cardinality (exactly 0) :on-violation (inconclusive :reason \"module cannot be checked\"))\n    (assert :id published :group by-read :value reads :cardinality (exactly 0))",
    );
    let explanation = relational_why_not(
        &fixture,
        &policy,
        &relational_candidate("render;"),
        &ExplanationLimits::default(),
    );
    assert_eq!(
        explanation.outcome(),
        ExplanationOutcome::Satisfied,
        "{explanation:#?}"
    );
    let summary = explanation.root().actual().expect("root summary");
    assert!(summary.contains("assertion `published`"), "{summary}");
    let text = explanation.to_json();
    assert!(text.contains("module cannot be checked"), "{text}");
    assert!(text.contains("declared_inconclusive"), "{text}");

    let legacy = relational_why_not(
        &fixture,
        FORBID_READS_RELATIONAL,
        &relational_candidate("render;"),
        &ExplanationLimits::default(),
    );
    assert_eq!(legacy.outcome(), ExplanationOutcome::Satisfied);
    assert_eq!(
        legacy.root().actual(),
        Some("the candidate reaches a witnessed violated group")
    );
}

#[test]
fn why_distinguishes_declared_obligations_by_group_key() {
    let budget = PolicyBudget::builder()
        .with_query_limits(CodeQueryExecutionLimits {
            max_pipeline_rows: 1,
            ..CodeQueryExecutionLimits::default()
        })
        .unwrap()
        .build()
        .unwrap();
    let fixture = Fixture::with_source(RELATIONAL_TWO_READS);
    let mut run = fixture.run_with_budget(FORBID_READS_RELATIONAL, budget);
    let finding = run.findings()[0].clone();
    let PolicyFindingEvidence::Assertion { evidence } = finding.evidence() else {
        panic!("expected assertion evidence");
    };
    let assert_id = evidence.anchor().assert_id().to_string();
    let long_key = "k".repeat(512);
    let obligations = ["key-one", "key-two", long_key.as_str()].map(|key| {
        PolicyObligation::try_new(
            &assert_id,
            PolicyObligationKind::DeclaredInconclusive,
            "by-read",
            Some(key),
            Vec::new(),
            false,
            vec![PolicyIncompleteReason::DeclaredInconclusive],
            Some("module cannot be checked"),
            Some(brokk_bifrost_policy_api::PolicyObligationCertainty::Definite),
        )
        .unwrap()
    });
    run.set_obligations(&obligations, false, 0, &PolicyBudget::default())
        .unwrap();
    let explanation = explain_finding(
        &run,
        &finding.id(),
        NO_MODELS,
        &ExplanationLimits::default(),
    )
    .unwrap();
    let nodes = explanation
        .root()
        .children()
        .iter()
        .filter(|node| node.label() == "declared_inconclusive")
        .collect::<Vec<_>>();
    assert_eq!(nodes.len(), 3, "{explanation:#?}");
    for key in ["key-one", "key-two"] {
        assert!(
            nodes.iter().any(|node| node.actual().is_some_and(|actual| {
                actual.contains(key) && actual.contains("module cannot be checked")
            })),
            "{nodes:#?}"
        );
    }
    let long_node = nodes
        .iter()
        .find(|node| {
            node.actual()
                .is_some_and(|actual| actual.contains(&"k".repeat(100)))
        })
        .expect("long-key obligation");
    let actual = long_node.actual().expect("obligation detail");
    assert!(actual.starts_with("module cannot be checked;"), "{actual}");
    assert!(actual.len() == 512 && explanation.truncation().text_truncated());
}
