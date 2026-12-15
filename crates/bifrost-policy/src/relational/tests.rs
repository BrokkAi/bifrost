//! Unit coverage for the relational IR: the verdict truth table, the coverage
//! transfer rules, the operators the syntax cannot spell yet, every plan bound,
//! and determinism.
//!
//! The plans here are built as IR directly rather than through the authoring
//! model, because that is the only way to exercise the capabilities milestone 2
//! will make authorable. The lowering path is covered by the seam's own tests in
//! `crate::assertion_policy`.

use std::str::FromStr;

use brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain;
use brokk_bifrost_rql_api::structural::results::{
    CodeQueryCallShapeArgument, CodeQueryClassSetRow, CodeQueryCompletion, CodeQueryDiagnostic,
    CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact, CodeQueryFlowCarrierSymbol,
    CodeQueryFlowCertainty, CodeQueryFlowEndpoint, CodeQueryFlowEvent, CodeQueryFlowReachability,
    CodeQueryFlowStatus, CodeQueryFlowSymbolSite, CodeQueryRange, CodeQueryResultItem,
    CodeQueryResultValue, CodeQueryRowCoverage, CodeQueryRowCoverageExtent,
    CodeQuerySemanticCompleteness, CodeQuerySemanticEvidence, CodeQuerySemanticProof,
    CodeQuerySourceSite, CodeQueryTaintFinding, CodeQueryTypestateCertainty,
    CodeQueryTypestateFinding, CodeQueryTypestateFindingKind, CodeQueryTypestateSubject,
    DetailedCodeQueryKey, GapAttribution, GapCapture, GapReceipt, NonEmptyPaths,
};
use brokk_bifrost_rql_api::structural::search::unit_rows::{
    UnitRowEvidence, UnitRowField, UnitRowIdentities, UnitRowItem, UnitRowScalar,
};
use brokk_bifrost_test_macros::hardwon;

use brokk_bifrost_flow::type_flow::ClassSetStatus;

#[test]
fn site_constant_scalar_never_equals_raw_string() {
    use brokk_bifrost_rql_api::structural::results::{CodeQueryRowScalarRef, SiteConstantRef};

    let site = RowScalar::from(CodeQueryRowScalarRef::SiteValue(SiteConstantRef::Str("1")));
    assert_ne!(site, RowScalar::String("1".into()));
    assert_ne!(site, RowScalar::DeclarationIdentity("1".into()));
    let integer = RowScalar::from(CodeQueryRowScalarRef::SiteValue(
        SiteConstantRef::integer("1", false).unwrap(),
    ));
    assert_ne!(site, integer);
}

#[test]
fn unknown_site_values_keep_only_presence_per_file() {
    use brokk_bifrost_analysis::site_context::ProviderErrorKind;
    use brokk_bifrost_rql_api::structural::results::{
        CodeQueryRowFieldUnknownReason, SiteValueNotAnalyzedReason, SiteValueUnknownReason,
    };

    let arg = source(0, "arg");
    let grouped = group(
        1,
        "by-site",
        &arg,
        vec![column("arg", "site.value")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let check = assertion("one-call", &grouped, "calls", AssertCardinality::Exactly(0));
    let plan = plan(vec![arg, grouped], vec![check]);
    let mut rows = (0..4)
        .map(|i| argument("site", &format!("arg-{i}"), i, None, false))
        .collect::<Vec<_>>();
    for (i, row) in rows.iter_mut().enumerate() {
        row.path = format!("{i}.py").into();
        let site = row
            .unknown_fields
            .iter_mut()
            .find(|field| field.name.as_ref() == "site.value")
            .unwrap();
        site.reason = CodeQueryRowFieldUnknownReason::SiteValue(Box::new(
            SiteValueUnknownReason::NotAnalyzed {
                cause: SiteValueNotAnalyzedReason::ProviderFailed {
                    error: ProviderErrorKind::Internal,
                    message: "x".repeat(4096).into_boxed_str(),
                },
            },
        ));
        assert!(row.field_is_unknown("site.value"));
    }
    let evidence = rows.iter().map(file_row_evidence).collect::<Vec<_>>();
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    let file_inputs = std::collections::HashMap::from([(
        name.as_str(),
        FilePartitionedInput {
            owner_gaps: None,
            evidence: &evidence,
            coverage: None,
        },
    )]);
    let evaluated =
        evaluate_plan_ir_with_file_inputs(&plan, &inputs, None, Some(&file_inputs)).unwrap();
    assert!(!evaluated.exhaustive, "{evaluated:?}");
    assert!(evaluated.violations.is_empty(), "{evaluated:?}");
    // The relation and each file entry carry no copy of the cause payload.
    assert_eq!(super::eval::unknown_input_marker_size(), 1);
}

#[test]
fn defaulted_site_key_cannot_prove_policy_anti_join_absence() {
    use brokk_bifrost_rql_api::structural::results::SiteConstant;
    let binding_row = |id: &str, value: Option<&str>| UnitRowItem {
        domain: DetailedCodeQueryDomain::CallBinding,
        path: "app.ts".into(),
        range: None,
        evidence: None,
        coverage: None,
        fields: std::iter::once(UnitRowField {
            name: "site_id".into(),
            value: UnitRowScalar::StableId(id.into()),
        })
        .chain(value.map(|value| UnitRowField {
            name: "site.value".into(),
            value: UnitRowScalar::SiteValue(SiteConstant::Str(value.into())),
        }))
        .collect(),
        projected_field_names: Vec::new(),
        unknown_fields: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    };
    let left = domain_source(0, "left", DetailedCodeQueryDomain::CallBinding);
    let right = domain_source(1, "right", DetailedCodeQueryDomain::CallBinding);
    let anti = join(
        2,
        &left,
        &right,
        IrJoinKind::Anti,
        vec![IrEquiKey {
            left: column("left", "site.value"),
            right: column("right", "site.value"),
        }],
    );
    let grouped = group(
        3,
        "by-site",
        &anti,
        vec![column("left", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let check = assertion(
        "unmatched",
        &grouped,
        "calls",
        AssertCardinality::Exactly(0),
    );
    let plan = plan(vec![left, right, anti, grouped], vec![check]);
    let left_rows = [binding_row("left", Some("written"))];
    for (right_value, violations, unavailable) in [
        (None, 0, true),
        (Some("written"), 0, false),
        (Some("other"), 1, false),
    ] {
        let right_rows = [binding_row("default", right_value)];
        let result = evaluate(
            &plan,
            &[
                ("left", &left_rows, RelationCoverage::exhaustive()),
                ("right", &right_rows, RelationCoverage::exhaustive()),
            ],
        );
        assert_eq!(result.violations.len(), violations, "{result:?}");
        assert_eq!(
            !result.unmet_obligations.is_empty(),
            unavailable,
            "{result:?}"
        );
    }
    let left_rows = [binding_row("default", None)];
    let right_rows = [binding_row("right", Some("written"))];
    let result = evaluate(
        &plan,
        &[
            ("left", &left_rows, RelationCoverage::exhaustive()),
            ("right", &right_rows, RelationCoverage::exhaustive()),
        ],
    );
    assert!(
        !result.exhaustive && result.violations.is_empty(),
        "{result:?}"
    );
}

#[test]
fn defaulted_sites_remain_visible_to_null_tests_but_not_group_keys() {
    let mut row = argument("site", "default", 0, None, false);
    row.domain = DetailedCodeQueryDomain::CallBinding;
    row.unknown_fields.clear();
    row.fields
        .retain(|field| field.name.as_ref() != "site.value");
    let rows = [row];
    for negated in [false, true] {
        let source = domain_source(0, "item", DetailedCodeQueryDomain::CallBinding);
        let filtered = filter(
            1,
            "filtered",
            &source,
            vec![IrPredicate::IsNull {
                column: column("item", "site.value"),
                negated,
            }],
        );
        let grouped = group(
            2,
            "by-site",
            &filtered,
            vec![column("item", "site_id")],
            vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
        );
        let check = assertion("check", &grouped, "calls", AssertCardinality::Exactly(0));
        let plan = plan(vec![source, filtered, grouped], vec![check]);
        let result = evaluate(&plan, &[("item", &rows, RelationCoverage::exhaustive())]);
        assert_eq!(result.violations.len(), usize::from(!negated), "{result:?}");
        assert!(result.exhaustive, "{result:?}");
    }
    let source = domain_source(0, "item", DetailedCodeQueryDomain::CallBinding);
    let grouped = group(
        1,
        "by-value",
        &source,
        vec![column("item", "site.value")],
        vec![fold("by-value", "calls", IrAggregateOp::Count, None)],
    );
    let check = assertion("check", &grouped, "calls", AssertCardinality::Exactly(0));
    let plan = plan(vec![source, grouped], vec![check]);
    let result = evaluate(&plan, &[("item", &rows, RelationCoverage::exhaustive())]);
    assert!(
        !result.exhaustive && result.violations.is_empty(),
        "{result:?}"
    );
}

#[test]
fn defaulted_site_comparison_is_unavailable_unless_another_conjunct_is_false() {
    use brokk_bifrost_rql_api::structural::results::SiteConstant;
    let mut known = argument("site", "known", 0, None, false);
    known.domain = DetailedCodeQueryDomain::CallBinding;
    known.unknown_fields.clear();
    known.fields.push(UnitRowField {
        name: "site.value".into(),
        value: UnitRowScalar::SiteValue(SiteConstant::Str("written".into())),
    });
    let mut missing = known.clone();
    missing
        .fields
        .retain(|field| field.name.as_ref() != "site.value");
    let left_rows = [known];
    let right_rows = [missing];
    for false_conjunct in [false, true] {
        let left = domain_source(0, "left", DetailedCodeQueryDomain::CallBinding);
        let right = domain_source(1, "right", DetailedCodeQueryDomain::CallBinding);
        let joined = join(
            2,
            &left,
            &right,
            IrJoinKind::Inner,
            vec![IrEquiKey {
                left: column("left", "site_id"),
                right: column("right", "site_id"),
            }],
        );
        let mut predicates = vec![IrPredicate::Compare {
            left: column("left", "site.value"),
            op: IrCompareOp::Eq,
            right: IrOperand::Column(column("right", "site.value")),
        }];
        if false_conjunct {
            predicates.push(IrPredicate::Compare {
                left: column("left", "site_id"),
                op: IrCompareOp::Eq,
                right: IrOperand::Literal(RowLiteral::String("different".into())),
            });
        }
        let filtered = filter(3, "filtered", &joined, predicates);
        let grouped = group(
            4,
            "by-site",
            &filtered,
            vec![column("left", "site_id")],
            vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
        );
        let check = assertion("check", &grouped, "calls", AssertCardinality::Exactly(0));
        let plan = plan(vec![left, right, joined, filtered, grouped], vec![check]);
        let result = evaluate(
            &plan,
            &[
                ("left", &left_rows, RelationCoverage::exhaustive()),
                ("right", &right_rows, RelationCoverage::exhaustive()),
            ],
        );
        assert!(result.violations.is_empty(), "{result:?}");
        assert_eq!(result.exhaustive, false_conjunct, "{result:?}");
    }
}

use crate::definition::{AssertCardinality, PolicyAssertId, RowBindingName, RowLiteral};
use crate::finding::PolicyIncompleteReason;

use super::coverage::{
    FilePartitionedCoverage, FilePartitionedInput, RelationCoverage, RelationalInput,
    RelationalObligationKind,
};
use super::eval::{
    MayEvidencePolicy, RelationalAssertionEvaluation, RelationalViolationRow, ReplayInput,
    evaluate_plan_ir, evaluate_plan_ir_with_file_inputs, evaluate_plan_ir_with_owner_inputs,
    replay_candidate_ir, replay_candidate_ir_with_may_evidence,
};
use super::ir::{
    IrAggregate, IrAggregateOp, IrAssertion, IrColumn, IrCompareOp, IrEquiKey, IrJoinKind,
    IrLimits, IrOperand, IrPredicate, IrRelation, IrRelationId, IrRelationOp, RelationalPlanIr,
    RowScalar, domain_schema, group_schema, join_schema,
};
use super::validate::{RelationalAssertionPlanError, validate_plan_ir};

fn ten_matching_join_pairs() -> (Vec<UnitRowItem>, Vec<UnitRowItem>) {
    let left = vec![
        argument("site", "arg-0", 0, None, false),
        argument("site", "arg-1", 1, None, false),
    ];
    let right = (0..5)
        .map(|index| argument("site", &format!("other-{index}"), index, None, false))
        .collect();
    (left, right)
}

fn indexed_rows() -> Vec<UnitRowItem> {
    vec![
        argument("site", "arg-0", 0, Some("name"), false),
        argument("site", "arg-1", 1, None, true),
        argument("site", "arg-2", 2, Some("greeting"), false),
    ]
}

fn filtered_count(predicates: Vec<IrPredicate>, rows: &[UnitRowItem]) -> u64 {
    let arg = source(0, "arg");
    let filtered = filter(1, "kept", &arg, predicates);
    let grouped = group(
        2,
        "by-site",
        &filtered,
        vec![column("arg", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let assert = assertion("kept", &grouped, "calls", AssertCardinality::AtMost(0));
    let plan = plan(vec![arg, filtered, grouped], vec![assert]);
    let evaluation = evaluate(&plan, &[("arg", rows, RelationCoverage::exhaustive())]);
    evaluation
        .violations
        .first()
        .map(|violation| violation.actual)
        .unwrap_or(0)
}

fn flow_counting_plan(cardinality: AssertCardinality) -> RelationalPlanIr {
    let flow = IrRelation {
        id: IrRelationId(0),
        name: "flow".to_string(),
        op: IrRelationOp::Source {
            binding: binding("flow"),
            schema: domain_schema("flow", DetailedCodeQueryDomain::FlowEndpoint),
            undecided_selections: Vec::new(),
        },
        schema: domain_schema("flow", DetailedCodeQueryDomain::FlowEndpoint),
    };
    let grouped = group(
        1,
        "by-plan",
        &flow,
        vec![column("flow", "plan_ref")],
        vec![fold("by-plan", "endpoints", IrAggregateOp::Count, None)],
    );
    let assert = assertion("flow-endpoints", &grouped, "endpoints", cardinality);
    plan(vec![flow, grouped], vec![assert])
}

/// Anti join one call-site relation against the flow endpoints reaching it, and
/// assert that no site is left unmatched. `(at-most 0)` over the anti join is
/// the shape a "no unguarded sink" policy takes.
const DOMAIN: DetailedCodeQueryDomain = DetailedCodeQueryDomain::CallArgument;

fn binding(name: &str) -> RowBindingName {
    RowBindingName::from_str(name).expect("valid binding name")
}

fn column(qualifier: &str, name: &str) -> IrColumn {
    IrColumn::new(qualifier, name)
}

/// A placeholder site for a hand-built row: the policy projection never reads it.
fn placeholder_site() -> brokk_bifrost_analysis::site_context::SiteContextView {
    use brokk_bifrost_analysis::site_context::{
        SiteContextView, SiteLocationView, SiteRoleView, SiteValueView, UnknownValueCauseView,
    };
    SiteContextView {
        site: SiteLocationView::Source {
            path: brokk_bifrost_core::admitted_text::AdmittedText::from_static("app.py"),
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 2,
            text: brokk_bifrost_core::admitted_text::AdmittedText::empty(),
        },
        role: SiteRoleView::Value,
        value: SiteValueView::Unknown {
            cause: UnknownValueCauseView::NotConstant,
        },
    }
}

/// One call-argument row. That domain is used throughout because it is the one
/// registry domain carrying an identity, an integer, a nullable string and a
/// boolean at once, which is exactly the typing surface under test.
pub(super) fn argument(
    site: &str,
    id: &str,
    index: usize,
    name: Option<&str>,
    spread: bool,
) -> UnitRowItem {
    UnitRowItem::project(&CodeQueryResultItem {
        value: CodeQueryResultValue::CallArgument {
            value: Box::new(CodeQueryCallShapeArgument {
                id: id.to_string(),
                group_id: format!("{site}-group"),
                site_id: site.to_string(),
                path: "app.py".to_string(),
                range: CodeQueryRange {
                    start_line: 1,
                    start_column: 1,
                    end_line: 1,
                    end_column: 2,
                },
                argument_index: index,
                name: name.map(str::to_string),
                literal_value: None,
                spread,
                site: placeholder_site(),
            }),
        },
        provenance: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
    })
}

fn source(id: usize, name: &str) -> IrRelation {
    IrRelation {
        id: IrRelationId(id),
        name: name.to_string(),
        op: IrRelationOp::Source {
            binding: binding(name),
            schema: domain_schema(name, DOMAIN),
            undecided_selections: Vec::new(),
        },
        schema: domain_schema(name, DOMAIN),
    }
}

fn filter(id: usize, name: &str, input: &IrRelation, predicates: Vec<IrPredicate>) -> IrRelation {
    IrRelation {
        id: IrRelationId(id),
        name: name.to_string(),
        op: IrRelationOp::Filter {
            input: input.id,
            predicates,
        },
        schema: input.schema.clone(),
    }
}

fn join(
    id: usize,
    left: &IrRelation,
    right: &IrRelation,
    kind: IrJoinKind,
    on: Vec<IrEquiKey>,
) -> IrRelation {
    IrRelation {
        id: IrRelationId(id),
        name: format!("{}-{}-{}", left.name, kind.label(), right.name),
        op: IrRelationOp::Join {
            left: left.id,
            right: right.id,
            kind,
            on,
        },
        schema: join_schema(&left.schema, &right.schema, kind),
    }
}

fn fold(group: &str, name: &str, op: IrAggregateOp, value: Option<IrColumn>) -> IrAggregate {
    IrAggregate {
        name: FromStr::from_str(name).expect("valid aggregate name"),
        op,
        value,
        sequences: None,
        sets: None,
        predicates: Vec::new(),
        output: column(group, name),
    }
}

fn group(
    id: usize,
    name: &str,
    input: &IrRelation,
    by: Vec<IrColumn>,
    aggregates: Vec<IrAggregate>,
) -> IrRelation {
    let schema =
        group_schema(&input.schema, &by, &aggregates).expect("group keys are input columns");
    IrRelation {
        id: IrRelationId(id),
        name: name.to_string(),
        op: IrRelationOp::Group {
            input: input.id,
            by,
            aggregates,
        },
        schema,
    }
}

fn assertion(
    id: &str,
    relation: &IrRelation,
    aggregate: &str,
    cardinality: AssertCardinality,
) -> IrAssertion {
    IrAssertion {
        declared_inconclusive: None,
        id: PolicyAssertId::from_str(id).expect("valid assert id"),
        relation: relation.id,
        group: FromStr::from_str(&relation.name).expect("valid group name"),
        aggregate: FromStr::from_str(aggregate).expect("valid aggregate name"),
        column: column(&relation.name, aggregate),
        cardinality,
    }
}

fn plan(relations: Vec<IrRelation>, assertions: Vec<IrAssertion>) -> RelationalPlanIr {
    RelationalPlanIr {
        relations,
        assertions,
        limits: IrLimits::default(),
    }
}

/// One source binding, grouped by call site, counting its rows.
fn counting_plan(cardinality: AssertCardinality) -> RelationalPlanIr {
    let arg = source(0, "arg");
    let grouped = group(
        1,
        "by-site",
        &arg,
        vec![column("arg", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let assert = assertion("one-call", &grouped, "calls", cardinality);
    plan(vec![arg, grouped], vec![assert])
}

fn evaluate(
    plan: &RelationalPlanIr,
    inputs: &[(&str, &[UnitRowItem], RelationCoverage)],
) -> RelationalAssertionEvaluation {
    validate_plan_ir(plan).expect("the plan under test validates");
    let names = inputs
        .iter()
        .map(|(name, _, _)| binding(name))
        .collect::<Vec<_>>();
    let inputs = inputs
        .iter()
        .zip(&names)
        .map(|((_, rows, coverage), name)| RelationalInput {
            binding: name,
            rows,
            coverage: coverage.clone(),
        })
        .collect::<Vec<_>>();
    evaluate_plan_ir(plan, &inputs, None).expect("evaluation concludes")
}

fn file_row_evidence(row: &UnitRowItem) -> UnitRowEvidence {
    UnitRowEvidence {
        call_path_evidence: None,
        domain: row.domain,
        key: DetailedCodeQueryKey::File,
        rel_path: row.path.clone(),
        nonportable_native_path: false,
        byte_span: None,
        stable_owner_candidate: None,
        identities: UnitRowIdentities::None,
        source_slice_sha256: None,
        provenance: Vec::new(),
        source_occurrence: None,
    }
}

fn file_gap(path: Option<&str>) -> CodeQueryDiagnostic {
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        uses_omissions: Vec::new(),
        call_relation_facts: None,
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
        code: CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: "python",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("recovered syntax"),
        source: None,
        related: Vec::new(),
        exhausted_roots: Vec::new(),
        withheld_rows_path: path.map(str::to_owned),
        origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

fn file_receipt(path: &str) -> GapReceipt {
    GapReceipt::Gap(GapAttribution::Files(NonEmptyPaths::new(
        [brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::new(path).unwrap()]
            .into_iter()
            .collect(),
    )))
}

#[test]
#[hardwon("#15246: CE2 - a foreign gap blocked an exhaustive file's clean Exactly 0 verdict")]
fn file_local_absence_uses_only_its_own_coverage() {
    let mut plan = counting_plan(AssertCardinality::Exactly(0));
    let IrRelationOp::Group { aggregates, .. } = &mut plan.relations[1].op else {
        unreachable!("counting plan ends in a group")
    };
    aggregates[0].predicates.push(IrPredicate::Compare {
        left: column("arg", "spread"),
        op: IrCompareOp::Eq,
        right: IrOperand::Literal(RowLiteral::Boolean(false)),
    });
    let mut rows = [
        argument("clean", "clean-arg", 0, None, true),
        argument("broken", "broken-arg", 0, None, true),
    ];
    rows[0].path = "clean.py".into();
    rows[1].path = "broken.py".into();
    let evidence = rows.iter().map(file_row_evidence).collect::<Vec<_>>();
    let name = binding("arg");
    let completion = CodeQueryCompletion::Incomplete {
        codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
    };
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::from_query(&rows, &completion, false),
    }];
    let diagnostics = [file_gap(Some("broken.py"))];
    let file_inputs = std::collections::HashMap::from([(
        name.as_str(),
        FilePartitionedInput {
            owner_gaps: None,
            evidence: &evidence,
            coverage: Some(FilePartitionedCoverage::from_query(
                &rows,
                &evidence,
                &completion,
                false,
                &file_receipt("broken.py"),
                &diagnostics,
            )),
        },
    )]);
    let global = evaluate_plan_ir(&plan, &inputs, None).unwrap();
    assert_eq!(global.unmet_obligations.len(), 2);
    let local =
        evaluate_plan_ir_with_file_inputs(&plan, &inputs, None, Some(&file_inputs)).unwrap();
    assert_eq!(local.work.assertion_checks, 2);
    assert!(!local.exhaustive);
    assert!(local.violations.is_empty());
    let [obligation] = local.unmet_obligations.as_slice() else {
        panic!("only the broken file has an unmet obligation: {local:?}");
    };
    assert_eq!(obligation.key, [Some(RowScalar::StableId("broken".into()))]);
    assert_eq!(
        obligation.kind,
        RelationalObligationKind::AbsenceRequiresExhaustiveCoverage,
    );

    plan.limits.max_source_rows = 1;
    let capped =
        evaluate_plan_ir_with_file_inputs(&plan, &inputs, None, Some(&file_inputs)).unwrap();
    assert!(capped.limit_exceeded);
    assert_eq!(
        capped.unmet_obligations[0].key,
        [Some(RowScalar::StableId("clean".into()))],
    );
    assert!(
        capped.unmet_obligations[0]
            .reasons
            .contains(&PolicyIncompleteReason::PipelineRowBudget)
    );
}

#[test]
#[hardwon("#15246: CE3 - a dropped right row must block its own unmatched Left and Anti witness")]
fn file_local_join_remembers_dropped_right_rows() {
    use brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown;
    use brokk_bifrost_rql_api::structural::results::CodeQueryRowFieldUnknownReason;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowUnknownField;
    let mut left_rows = [
        argument("left-a", "arg-a", 0, None, false),
        argument("left-b", "arg-b", 0, None, false),
    ];
    left_rows[0].path = "a.py".into();
    left_rows[1].path = "b.py".into();
    let mut right_row = argument("left-a", "arg-r", 0, None, false);
    right_row.path = "a.py".into();
    right_row.unknown_fields.push(UnitRowUnknownField {
        name: "site_id".into(),
        reason: CodeQueryRowFieldUnknownReason::CallConversion(
            ConversionUnknown::UnresolvedSourceType,
        ),
    });
    let right_rows = [right_row];
    let names = [binding("left"), binding("right")];
    let input_rows = [left_rows.as_slice(), right_rows.as_slice()];
    let evidence = input_rows.map(|rows| rows.iter().map(file_row_evidence).collect::<Vec<_>>());
    let inputs = names
        .iter()
        .zip(input_rows)
        .map(|(binding, rows)| RelationalInput {
            binding,
            rows,
            coverage: RelationCoverage::exhaustive(),
        })
        .collect::<Vec<_>>();
    let file_inputs = names
        .iter()
        .zip(input_rows)
        .zip(&evidence)
        .map(|((name, rows), evidence)| {
            (
                name.as_str(),
                FilePartitionedInput {
                    owner_gaps: None,
                    evidence,
                    coverage: Some(FilePartitionedCoverage::from_query(
                        rows,
                        evidence,
                        &CodeQueryCompletion::Complete,
                        false,
                        &GapReceipt::NoGap,
                        &[],
                    )),
                },
            )
        })
        .collect();
    for kind in [IrJoinKind::Left, IrJoinKind::Anti] {
        let left = source(0, "left");
        let right = source(1, "right");
        let joined = join(
            2,
            &left,
            &right,
            kind,
            vec![IrEquiKey {
                left: column("left", "site_id"),
                right: column("right", "site_id"),
            }],
        );
        let grouped = group(
            3,
            "by-site",
            &joined,
            vec![column("left", "site_id")],
            vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
        );
        let claim = assertion("no-calls", &grouped, "calls", AssertCardinality::Exactly(0));
        let plan = plan(vec![left, right, joined, grouped], vec![claim]);
        validate_plan_ir(&plan).unwrap();
        let evaluation =
            evaluate_plan_ir_with_file_inputs(&plan, &inputs, None, Some(&file_inputs)).unwrap();
        assert_eq!(verdicts(&evaluation), [("left-b".to_owned(), 1)]);
        let [obligation] = evaluation.unmet_obligations.as_slice() else {
            panic!("file a has an unmet witness obligation: {evaluation:?}");
        };
        assert_eq!(obligation.key, [Some(RowScalar::StableId("left-a".into()))]);
        assert_eq!(
            obligation.kind,
            RelationalObligationKind::VerdictRequiresWitnessedRows
        );
        assert_eq!(
            obligation.reasons,
            [PolicyIncompleteReason::CapabilityIncomplete]
        );

        let mut unlocated = right_rows.clone();
        unlocated[0].path = "../a.py".into();
        let unlocated_evidence = [file_row_evidence(&unlocated[0])];
        let unlocated_inputs = [
            inputs[0].clone(),
            RelationalInput {
                rows: &unlocated,
                ..inputs[1].clone()
            },
        ];
        let unlocated_file_inputs = std::collections::HashMap::from([
            (
                names[0].as_str(),
                FilePartitionedInput {
                    owner_gaps: None,
                    evidence: &evidence[0],
                    coverage: file_inputs[names[0].as_str()].coverage.clone(),
                },
            ),
            (
                names[1].as_str(),
                FilePartitionedInput {
                    owner_gaps: None,
                    evidence: &unlocated_evidence,
                    coverage: Some(FilePartitionedCoverage::from_query(
                        &unlocated,
                        &unlocated_evidence,
                        &CodeQueryCompletion::Complete,
                        false,
                        &GapReceipt::NoGap,
                        &[],
                    )),
                },
            ),
        ]);
        let evaluation = evaluate_plan_ir_with_file_inputs(
            &plan,
            &unlocated_inputs,
            None,
            Some(&unlocated_file_inputs),
        )
        .unwrap();
        assert!(evaluation.violations.is_empty());
        assert_eq!(evaluation.unmet_obligations.len(), 2);
    }
}

#[test]
#[hardwon("#20030: a memory-only truncation must not report PipelineRowBudget")]
fn file_coverage_distinguishes_memory_and_row_truncation() {
    use CodeQueryDiagnosticCode::{ExecutionMemoryBudgetExhausted, PipelineBudgetExhausted};
    use PolicyIncompleteReason::{ExecutionMemoryBudget, PipelineRowBudget};

    for (codes, expected) in [
        (
            vec![ExecutionMemoryBudgetExhausted],
            vec![ExecutionMemoryBudget],
        ),
        (vec![PipelineBudgetExhausted], vec![PipelineRowBudget]),
        (
            vec![ExecutionMemoryBudgetExhausted, PipelineBudgetExhausted],
            vec![ExecutionMemoryBudget, PipelineRowBudget],
        ),
        (vec![], vec![PipelineRowBudget]),
    ] {
        let completion = CodeQueryCompletion::Incomplete {
            codes: codes.clone(),
        };
        // The receipt comes from the production query path, which attributes
        // every truncated query globally.
        let receipt = GapCapture::current(&completion, true, &[]);
        assert_eq!(receipt, GapReceipt::Gap(GapAttribution::Unknown));
        let coverage =
            FilePartitionedCoverage::from_query(&[], &[], &completion, true, &receipt, &[]);
        let reasons = coverage
            .effective_for_file(Some("a.py"))
            .incomplete_reasons();
        for reason in [ExecutionMemoryBudget, PipelineRowBudget] {
            assert_eq!(
                reasons.contains(&reason),
                expected.contains(&reason),
                "{codes:?}: {reasons:?}"
            );
        }
        assert!(!coverage.file_is_exhaustive(Some("a.py")), "{codes:?}");
    }
}

#[test]
#[hardwon("#15246: file-local coverage cannot excuse a global or unattributed query gap")]
fn query_file_coverage_needs_complete_attribution() {
    let code = CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete;
    let incomplete = CodeQueryCompletion::Incomplete { codes: vec![code] };
    let subset = CodeQueryCompletion::ProvenSubset { codes: vec![code] };
    let unaccounted = CodeQueryCompletion::Incomplete {
        codes: vec![code, CodeQueryDiagnosticCode::ExecutionBudgetExhausted],
    };
    let unknown = GapReceipt::Gap(GapAttribution::Unknown);
    for (completion, truncated, receipt, diagnostics) in [
        (&subset, false, &GapReceipt::NoGap, vec![]),
        (&incomplete, false, &GapReceipt::NoGap, vec![]),
        (&unaccounted, false, &unknown, vec![file_gap(Some("a.py"))]),
        (
            &incomplete,
            false,
            &unknown,
            vec![file_gap(Some("../a.py"))],
        ),
        (
            &incomplete,
            false,
            &unknown,
            vec![file_gap(Some("a.py")), file_gap(None)],
        ),
        (&incomplete, true, &unknown, vec![file_gap(Some("a.py"))]),
        (&CodeQueryCompletion::Cancelled, false, &unknown, vec![]),
        (
            &CodeQueryCompletion::Invalid { codes: vec![code] },
            false,
            &unknown,
            vec![],
        ),
    ] {
        let coverage = FilePartitionedCoverage::from_query(
            &[],
            &[],
            completion,
            truncated,
            receipt,
            &diagnostics,
        );
        assert!(!coverage.file_is_exhaustive(Some("b.py")), "{completion:?}");
    }
    let coverage = FilePartitionedCoverage::from_query(
        &[],
        &[],
        &incomplete,
        false,
        &file_receipt("a.py"),
        &[file_gap(Some("a.py"))],
    );
    assert!(!coverage.file_is_exhaustive(Some("a.py")));
    assert!(coverage.file_is_exhaustive(Some("b.py")));
    assert!(!coverage.file_is_exhaustive(None));
}

#[test]
#[hardwon("#15246: a file-attributed gap masked a global declared subset")]
fn declared_subset_blocks_a_local_absence_verdict_even_with_an_attributed_gap() {
    use brokk_bifrost_rql_api::structural::results::code_query_completion;

    let plan = counting_plan(AssertCardinality::AtLeast(2));
    let mut row = argument("site", "arg-0", 0, None, false);
    row.path = "keep.py".into();
    let evidence = [file_row_evidence(&row)];
    let rows = [row];
    let declared_subset = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        code: CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
        impact: CodeQueryDiagnosticImpact::DeclaredNonExhaustive,
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
            brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider,
        ),
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "the query omits candidates without an exact indexed range",
        ),
        ..file_gap(None)
    });
    let diagnostics = [file_gap(Some("other.py")), declared_subset];
    let completion = code_query_completion(false, &diagnostics);
    assert_eq!(
        completion,
        CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
        }
    );

    let coverage = FilePartitionedCoverage::from_query(
        &rows,
        &evidence,
        &completion,
        false,
        &file_receipt("other.py"),
        &diagnostics,
    );
    // keep.py has no file-specific restriction, so this is the global extent.
    assert_eq!(
        coverage.effective_for_file(Some("keep.py")).extent(),
        &super::coverage::CoverageExtent::ProvenSubset,
    );
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::from_query(&rows, &completion, false),
    }];
    let file_inputs = std::collections::HashMap::from([(
        name.as_str(),
        FilePartitionedInput {
            owner_gaps: None,
            evidence: &evidence,
            coverage: Some(coverage),
        },
    )]);
    let evaluation =
        evaluate_plan_ir_with_file_inputs(&plan, &inputs, None, Some(&file_inputs)).unwrap();
    assert_eq!(evaluation.work.assertion_checks, 1);
    assert!(evaluation.violations.is_empty(), "{evaluation:?}");
    let [obligation] = evaluation.unmet_obligations.as_slice() else {
        panic!("expected one unmet obligation: {evaluation:?}");
    };
    assert_eq!(
        obligation.kind,
        RelationalObligationKind::AbsenceRequiresExhaustiveCoverage,
    );
}

#[test]
#[hardwon("#15246: explicit row coverage can restrict a complete query envelope")]
fn row_coverage_is_independent_of_the_query_completion() {
    for extent in [
        CodeQueryRowCoverageExtent::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
        },
        CodeQueryRowCoverageExtent::Unsupported {
            capability: "unsupported".into(),
        },
    ] {
        let mut row = argument("site", "arg", 0, None, false);
        row.coverage = Some(CodeQueryRowCoverage {
            partition: "site".into(),
            extent,
        });
        for (path, nonportable, other_file_is_exhaustive) in [
            ("a.py", false, true),
            ("../a.py", false, false),
            ("a.py", true, false),
        ] {
            row.path = path.into();
            let mut evidence = file_row_evidence(&row);
            evidence.nonportable_native_path = nonportable;
            let coverage = FilePartitionedCoverage::from_query(
                std::slice::from_ref(&row),
                &[evidence],
                &CodeQueryCompletion::Complete,
                false,
                &GapReceipt::NoGap,
                &[],
            );
            assert!(!coverage.file_is_exhaustive(Some("a.py")));
            assert_eq!(
                coverage.file_is_exhaustive(Some("b.py")),
                other_file_is_exhaustive,
            );
        }
    }
}

#[test]
#[hardwon("#15246: CE4 - an unused nonlocal binding invalidates the plan's file partition")]
fn file_partition_proof_reads_unused_prepared_bindings() {
    use brokk_bifrost_rql_api::query::CodeQuery;
    use brokk_bifrost_rql_api::query::CodeQueryResultDetail;

    let primary = domain_source(0, "primary", DetailedCodeQueryDomain::StructuralMatch);
    let unused = domain_source(1, "unused", DetailedCodeQueryDomain::Occurrence);
    let grouped = group(
        2,
        "by-id",
        &primary,
        vec![column("primary", "id")],
        vec![fold("by-id", "rows", IrAggregateOp::Count, None)],
    );
    let claim = assertion("rows", &grouped, "rows", AssertCardinality::Exactly(0));
    let plan = plan(vec![primary, unused, grouped], vec![claim]);
    let mut primary = CodeQuery::from_sexp("(language python (function))").unwrap();
    primary.result_detail = CodeQueryResultDetail::Full;
    let occurrences = "(occurrences-in :class reference :role value_reference
                        (language python (identifier)))";
    let local = CodeQuery::from_sexp(occurrences).unwrap();
    let nonlocal = CodeQuery::from_sexp(&format!(
        "(project :columns ((target_id target)) {occurrences})"
    ))
    .unwrap();
    let prove = |primary: &CodeQuery, unused: &CodeQuery| {
        super::lower::relational_file_partitioning_is_proved(
            &plan,
            [("primary", primary), ("unused", unused)],
        )
    };
    assert!(prove(&primary, &local));
    assert!(!prove(&primary, &nonlocal));
    primary.result_detail = CodeQueryResultDetail::Compact;
    assert!(!prove(&primary, &local));
}

#[test]
fn owner_join_proof_requires_exact_join_and_owner_determined_group() {
    use super::lower::prove_owner_join;
    use brokk_bifrost_rql_api::query::CodeQuery;

    let site_query = CodeQuery::from_sexp("(language python (if))").unwrap();
    let branch_query = CodeQuery::from_sexp(
        "(branch-relations :relation [identical-bodies] (language python (if)))",
    )
    .unwrap();
    let site = domain_source(0, "site", DetailedCodeQueryDomain::StructuralMatch);
    let branch = domain_source(1, "branch", DetailedCodeQueryDomain::BranchRelation);
    let joined = join(
        2,
        &site,
        &branch,
        IrJoinKind::Left,
        vec![IrEquiKey {
            left: column("site", "ast_id"),
            right: column("branch", "owner_id"),
        }],
    );
    let grouped = group(
        3,
        "g",
        &joined,
        vec![column("site", "ast_id")],
        vec![fold("g", "n", IrAggregateOp::Count, None)],
    );
    let mut ir = plan(
        vec![site, branch, joined, grouped.clone()],
        vec![assertion("a", &grouped, "n", AssertCardinality::AtLeast(1))],
    );
    let prove = |ir: &RelationalPlanIr| {
        prove_owner_join(ir, [("site", &site_query), ("branch", &branch_query)]).is_some()
    };
    assert!(prove(&ir));
    let IrRelationOp::Group { by, .. } = &mut ir.relations[3].op else {
        unreachable!()
    };
    by[0] = column("branch", "id");
    assert!(!prove(&ir));
    let IrRelationOp::Group { by, .. } = &mut ir.relations[3].op else {
        unreachable!()
    };
    by[0] = column("site", "ast_id");
    let IrRelationOp::Join { on, .. } = &mut ir.relations[2].op else {
        unreachable!()
    };
    on[0].left = column("site", "parent_ast_id");
    assert!(!prove(&ir));
}

#[test]
fn owner_self_join_proof_requires_both_keys_and_candidate_id() {
    use super::lower::prove_owner_join;
    use brokk_bifrost_rql_api::query::CodeQuery;

    let query = CodeQuery::from_sexp(
        "(branch-relations :relation [identical-bodies] (language python (if)))",
    )
    .unwrap();
    let left = domain_source(0, "candidate", DetailedCodeQueryDomain::BranchRelation);
    let right = domain_source(1, "other", DetailedCodeQueryDomain::BranchRelation);
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Left,
        vec![
            IrEquiKey {
                left: column("candidate", "owner_id"),
                right: column("other", "owner_id"),
            },
            IrEquiKey {
                left: column("candidate", "earlier_ordinal"),
                right: column("other", "earlier_ordinal"),
            },
        ],
    );
    let grouped = group(
        3,
        "g",
        &joined,
        vec![column("candidate", "id")],
        vec![fold("g", "n", IrAggregateOp::Count, None)],
    );
    let mut ir = plan(
        vec![left, right, joined, grouped.clone()],
        vec![assertion("a", &grouped, "n", AssertCardinality::AtMost(0))],
    );
    let prove = |ir: &RelationalPlanIr| {
        prove_owner_join(ir, [("candidate", &query), ("other", &query)]).is_some()
    };
    assert!(prove(&ir));
    let IrRelationOp::Join { on, .. } = &mut ir.relations[2].op else {
        unreachable!()
    };
    on.pop();
    assert!(!prove(&ir));
}

fn owner_site(path: &str, owner: &str) -> UnitRowItem {
    UnitRowItem {
        domain: DetailedCodeQueryDomain::StructuralMatch,
        path: path.into(),
        range: None,
        evidence: None,
        coverage: None,
        fields: vec![UnitRowField {
            name: "ast_id".into(),
            value: UnitRowScalar::StableId(owner.into()),
        }],
        projected_field_names: Vec::new(),
        unknown_fields: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    }
}

fn owner_left_join_plan() -> RelationalPlanIr {
    let left = domain_source(0, "site", DetailedCodeQueryDomain::StructuralMatch);
    let right = domain_source(1, "branch", DetailedCodeQueryDomain::BranchRelation);
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Left,
        vec![IrEquiKey {
            left: column("site", "ast_id"),
            right: column("branch", "owner_id"),
        }],
    );
    let mut count = fold("g", "n", IrAggregateOp::Count, None);
    count.predicates.push(IrPredicate::IsNull {
        column: column("branch", "id"),
        negated: true,
    });
    let grouped = group(3, "g", &joined, vec![column("site", "ast_id")], vec![count]);
    let claim = assertion("a", &grouped, "n", AssertCardinality::AtLeast(1));
    plan(vec![left, right, joined, grouped], vec![claim])
}

fn evaluate_owner_left(
    plan: &RelationalPlanIr,
    sites: &[UnitRowItem],
    left_coverage: RelationCoverage,
    right_coverage: RelationCoverage,
    left_gaps: Option<&std::collections::BTreeSet<String>>,
    right_gaps: Option<&std::collections::BTreeSet<String>>,
) -> RelationalAssertionEvaluation {
    use super::lower::OwnerJoinProof;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let left = binding("site");
    let right = binding("branch");
    let inputs = [
        RelationalInput {
            binding: &left,
            rows: sites,
            coverage: left_coverage,
        },
        RelationalInput {
            binding: &right,
            rows: &[],
            coverage: right_coverage,
        },
    ];
    // Production requires one evidence item per projected row.
    let site_evidence = sites.iter().map(file_row_evidence).collect::<Vec<_>>();
    let evidence = std::collections::HashMap::from([
        (
            "site",
            FilePartitionedInput {
                evidence: &site_evidence,
                coverage: None,
                owner_gaps: left_gaps,
            },
        ),
        (
            "branch",
            FilePartitionedInput {
                evidence: &[],
                coverage: None,
                owner_gaps: right_gaps,
            },
        ),
    ]);
    let proof = OwnerJoinProof {
        join: IrRelationId(2),
        group: IrRelationId(3),
        left_owner: column("site", "ast_id"),
        right_owner: column("branch", "owner_id"),
    };
    super::eval::evaluate_plan_ir_with_owner_inputs(
        plan,
        &inputs,
        None,
        ExecutionMemoryBudget::unlimited(),
        Some(&evidence),
        Some(&proof),
        MayEvidencePolicy::WithholdAsObligation,
    )
    .unwrap()
}

#[test]
fn owner_left_join_localizes_both_sides_but_unknown_stays_global() {
    let plan = owner_left_join_plan();
    let sites = [owner_site("a.py", "a"), owner_site("b.py", "b")];
    let gaps = [String::from("a")].into_iter().collect();
    let incomplete = RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]);
    for left_gap in [true, false] {
        let result = evaluate_owner_left(
            &plan,
            &sites,
            if left_gap {
                incomplete.clone()
            } else {
                RelationCoverage::exhaustive()
            },
            if left_gap {
                RelationCoverage::exhaustive()
            } else {
                incomplete.clone()
            },
            left_gap.then_some(&gaps),
            (!left_gap).then_some(&gaps),
        );
        assert_eq!(result.violations.len(), 1, "{result:?}");
        assert_eq!(
            result.violations[0].key,
            [Some(RowScalar::StableId("b".into()))]
        );
        assert_eq!(result.unmet_obligations.len(), 1, "{result:?}");
        assert_eq!(
            result.unmet_obligations[0].key,
            [Some(RowScalar::StableId("a".into()))]
        );
        assert!(!result.exhaustive);
    }
    let unknown = evaluate_owner_left(
        &plan,
        &sites,
        RelationCoverage::exhaustive(),
        incomplete,
        None,
        None,
    );
    assert!(unknown.violations.is_empty(), "{unknown:?}");
    assert_eq!(unknown.unmet_obligations.len(), 2);
    let stopped = evaluate_owner_left(
        &plan,
        &sites,
        RelationCoverage::exhaustive(),
        RelationCoverage::incomplete(vec![PolicyIncompleteReason::Cancelled]),
        None,
        None,
    );
    assert!(stopped.violations.is_empty(), "{stopped:?}");
    assert_eq!(stopped.unmet_obligations.len(), 2);
}

#[test]
fn owner_coverage_does_not_treat_equal_content_keys_as_file_local() {
    use brokk_bifrost_analysis::analyzer::semantic::ContentIdentity;
    use brokk_bifrost_analysis::analyzer::structural::occurrence_rows::ast_id;

    let plan = owner_left_join_plan();
    // The two files have the same content identity and node index. The
    // producer consequently emits the same owner scalar for each path.
    let same = ast_id(ContentIdentity::hash_bytes(b"identical content"), 1);
    let clean = ast_id(ContentIdentity::hash_bytes(b"other content"), 1);
    let sites = [
        owner_site("a.py", &same),
        owner_site("b.py", &same),
        owner_site("c.py", &clean),
    ];
    let complete = evaluate_owner_left(
        &plan,
        &sites,
        RelationCoverage::exhaustive(),
        RelationCoverage::exhaustive(),
        None,
        None,
    );
    let same_subjects = complete
        .violations
        .iter()
        .filter(|violation| violation.key == [Some(RowScalar::StableId(same.clone()))])
        .flat_map(|violation| violation.representatives.iter().flatten())
        .map(|row| row.row)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        same_subjects,
        std::collections::BTreeSet::from([0_usize, 1]),
        "{complete:?}"
    );
    assert!(complete.exhaustive, "{complete:?}");
    let gaps = [same.clone()].into_iter().collect();
    let result = evaluate_owner_left(
        &plan,
        &sites,
        RelationCoverage::exhaustive(),
        RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]),
        None,
        Some(&gaps),
    );
    assert_eq!(result.violations.len(), 1, "{result:?}");
    assert_eq!(result.violations[0].key, [Some(RowScalar::StableId(clean))]);
    // RowFile identity makes the equal scalars two groups. Since the receipt
    // has no path, either one can be affected and both must be withheld.
    assert_eq!(result.work.produced_groups, 3, "{result:?}");
    assert_eq!(result.unmet_obligations.len(), 2, "{result:?}");
    assert!(
        result.unmet_obligations.iter().all(|obligation| {
            obligation.key == [Some(RowScalar::StableId(same.clone()))]
                && obligation.kind == RelationalObligationKind::VerdictRequiresWitnessedRows
        }),
        "{result:?}"
    );
    assert!(!result.exhaustive);
}

#[test]
fn owner_coverage_does_not_override_execution_limits() {
    let mut plan = owner_left_join_plan();
    plan.limits.max_source_rows = 1;
    let sites = [owner_site("a.py", "a"), owner_site("b.py", "b")];
    let gaps = [String::from("other")].into_iter().collect();
    let result = evaluate_owner_left(
        &plan,
        &sites,
        RelationCoverage::exhaustive(),
        RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]),
        None,
        Some(&gaps),
    );
    assert!(result.violations.is_empty(), "{result:?}");
    assert!(result.limit_exceeded);
    assert!(!result.unmet_obligations.is_empty());
}

#[test]
fn owner_coverage_keeps_other_groups_complete_after_a_group_value_cut() {
    let mut plan = owner_left_join_plan();
    plan.limits.max_values_per_group = 1;
    let gaps = [String::from("unrelated")].into_iter().collect();
    // Two rows have the same file-scoped group key; only that group is cut.
    // Reverse their relative position to ensure input order does not affect
    // the independent group's result.
    for sites in [
        vec![
            owner_site("a.py", "a"),
            owner_site("a.py", "a"),
            owner_site("b.py", "b"),
        ],
        vec![
            owner_site("b.py", "b"),
            owner_site("a.py", "a"),
            owner_site("a.py", "a"),
        ],
    ] {
        let result = evaluate_owner_left(
            &plan,
            &sites,
            RelationCoverage::exhaustive(),
            RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]),
            None,
            Some(&gaps),
        );
        assert!(result.limit_exceeded && !result.exhaustive, "{result:?}");
        assert_eq!(result.violations.len(), 1, "{result:?}");
        assert_eq!(
            result.violations[0].key,
            [Some(RowScalar::StableId("b".into()))]
        );
        assert_eq!(result.unmet_obligations.len(), 1, "{result:?}");
        assert_eq!(
            result.unmet_obligations[0].key,
            [Some(RowScalar::StableId("a".into()))]
        );
        assert_eq!(
            result.unmet_obligations[0].kind,
            RelationalObligationKind::VerdictRequiresWitnessedRows
        );
        assert!(
            result.unmet_obligations[0]
                .reasons
                .contains(&PolicyIncompleteReason::PipelineRowBudget)
        );
    }
}

#[test]
fn owner_coverage_keeps_relation_wide_cuts_global() {
    let sites = [
        owner_site("a.py", "a"),
        owner_site("b.py", "b"),
        owner_site("c.py", "c"),
    ];
    let gaps = [String::from("unrelated")].into_iter().collect();
    for cut in ["source", "join", "groups"] {
        let mut plan = owner_left_join_plan();
        match cut {
            "source" => plan.limits.max_source_rows = 2,
            "join" => plan.limits.max_joined_rows = 2,
            "groups" => plan.limits.max_groups = 2,
            _ => unreachable!(),
        }
        let result = evaluate_owner_left(
            &plan,
            &sites,
            RelationCoverage::exhaustive(),
            RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]),
            None,
            Some(&gaps),
        );
        assert!(
            result.limit_exceeded && !result.exhaustive,
            "{cut}: {result:?}"
        );
        assert!(result.violations.is_empty(), "{cut}: {result:?}");
        assert_eq!(result.unmet_obligations.len(), 2, "{cut}: {result:?}");
        assert!(
            result
                .unmet_obligations
                .iter()
                .all(|obligation| !obligation.key.is_empty()),
            "{cut}: {result:?}"
        );
    }
}

#[test]
fn owner_coverage_does_not_override_unavailable_input_fields() {
    use brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown;
    use brokk_bifrost_rql_api::structural::results::CodeQueryRowFieldUnknownReason;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowUnknownField;
    let plan = owner_left_join_plan();
    let mut missing = owner_site("a.py", "unknown");
    missing.unknown_fields.push(UnitRowUnknownField {
        name: "ast_id".into(),
        reason: CodeQueryRowFieldUnknownReason::CallConversion(
            ConversionUnknown::UnresolvedSourceType,
        ),
    });
    let sites = [owner_site("b.py", "clean"), missing];
    let gaps = [String::from("other")].into_iter().collect();
    let result = evaluate_owner_left(
        &plan,
        &sites,
        RelationCoverage::exhaustive(),
        RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]),
        None,
        Some(&gaps),
    );
    assert!(result.violations.is_empty(), "{result:?}");
    assert_eq!(result.unmet_obligations.len(), 1, "{result:?}");
    assert_eq!(
        result.unmet_obligations[0].key,
        [Some(RowScalar::StableId("clean".into()))]
    );
    assert!(!result.exhaustive);
}

fn owner_branch(path: &str, id: &str, owner: &str, earlier: u64, later: u64) -> UnitRowItem {
    UnitRowItem {
        domain: DetailedCodeQueryDomain::BranchRelation,
        path: path.into(),
        range: None,
        evidence: None,
        coverage: None,
        fields: vec![
            UnitRowField {
                name: "id".into(),
                value: UnitRowScalar::StableId(id.into()),
            },
            UnitRowField {
                name: "owner_id".into(),
                value: UnitRowScalar::StableId(owner.into()),
            },
            UnitRowField {
                name: "earlier_ordinal".into(),
                value: UnitRowScalar::Integer(earlier),
            },
            UnitRowField {
                name: "later_ordinal".into(),
                value: UnitRowScalar::Integer(later),
            },
            UnitRowField {
                name: "verdict".into(),
                value: UnitRowScalar::ConstrainedEnum("open".into()),
            },
        ],
        projected_field_names: Vec::new(),
        unknown_fields: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    }
}

#[test]
fn owner_self_join_local_group_cut_preserves_other_group_but_global_cut_does_not() {
    use super::lower::OwnerJoinProof;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

    let left = domain_source(0, "candidate", DetailedCodeQueryDomain::BranchRelation);
    let right = domain_source(1, "other", DetailedCodeQueryDomain::BranchRelation);
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Left,
        vec![
            IrEquiKey {
                left: column("candidate", "owner_id"),
                right: column("other", "owner_id"),
            },
            IrEquiKey {
                left: column("candidate", "earlier_ordinal"),
                right: column("other", "earlier_ordinal"),
            },
        ],
    );
    let mut count = fold("g", "n", IrAggregateOp::Count, None);
    count.predicates.push(IrPredicate::Compare {
        left: column("other", "later_ordinal"),
        op: IrCompareOp::Lt,
        right: IrOperand::Column(column("candidate", "later_ordinal")),
    });
    let grouped = group(
        3,
        "g",
        &joined,
        vec![column("candidate", "id")],
        vec![count],
    );
    let mut plan = plan(
        vec![left, right, joined, grouped.clone()],
        vec![assertion("a", &grouped, "n", AssertCardinality::AtLeast(1))],
    );
    let candidate = [
        owner_branch("a.py", "candidate-a", "a", 0, 3),
        owner_branch("b.py", "candidate-b", "b", 0, 3),
    ];
    // Two distinct observed right rows contribute to candidate-a's group.
    let other = [
        owner_branch("a.py", "other-1", "a", 0, 1),
        owner_branch("a.py", "other-2", "a", 0, 2),
    ];
    let cn = binding("candidate");
    let on = binding("other");
    let inputs = [
        RelationalInput {
            binding: &cn,
            rows: &candidate,
            coverage: RelationCoverage::exhaustive(),
        },
        RelationalInput {
            binding: &on,
            rows: &other,
            coverage: RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]),
        },
    ];
    let gaps = [String::from("unrelated")].into_iter().collect();
    let candidate_evidence = candidate.iter().map(file_row_evidence).collect::<Vec<_>>();
    let other_evidence = other.iter().map(file_row_evidence).collect::<Vec<_>>();
    let evidence = std::collections::HashMap::from([
        (
            "candidate",
            FilePartitionedInput {
                coverage: None,
                evidence: &candidate_evidence,
                owner_gaps: None,
            },
        ),
        (
            "other",
            FilePartitionedInput {
                coverage: None,
                evidence: &other_evidence,
                owner_gaps: Some(&gaps),
            },
        ),
    ]);
    let proof = OwnerJoinProof {
        join: IrRelationId(2),
        group: IrRelationId(3),
        left_owner: column("candidate", "owner_id"),
        right_owner: column("other", "owner_id"),
    };
    let evaluate = |plan: &RelationalPlanIr| {
        super::eval::evaluate_plan_ir_with_owner_inputs(
            plan,
            &inputs,
            None,
            ExecutionMemoryBudget::unlimited(),
            Some(&evidence),
            Some(&proof),
            MayEvidencePolicy::WithholdAsObligation,
        )
        .unwrap()
    };

    plan.limits.max_values_per_group = 1;
    let local = evaluate(&plan);
    assert!(local.limit_exceeded && !local.exhaustive, "{local:?}");
    assert_eq!(local.violations.len(), 1, "{local:?}");
    assert_eq!(
        local.violations[0].key,
        [Some(RowScalar::StableId("candidate-b".into()))]
    );
    assert_eq!(local.unmet_obligations.len(), 1, "{local:?}");
    assert_eq!(
        local.unmet_obligations[0].key,
        [Some(RowScalar::StableId("candidate-a".into()))]
    );

    // The first candidate consumes the join output cap, so the second might
    // have been omitted. No observed group may claim complete coverage.
    plan.limits.max_values_per_group = 10;
    plan.limits.max_joined_rows = 2;
    plan.assertions[0].cardinality = AssertCardinality::Exactly(2);
    let global = evaluate(&plan);
    assert!(global.limit_exceeded && !global.exhaustive, "{global:?}");
    assert!(global.violations.is_empty(), "{global:?}");
    assert!(!global.unmet_obligations.is_empty(), "{global:?}");
}

#[test]
fn owner_self_join_keeps_open_rows_with_known_ordinals_as_count_witnesses() {
    use super::lower::OwnerJoinProof;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let left = domain_source(0, "candidate", DetailedCodeQueryDomain::BranchRelation);
    let right = domain_source(1, "other", DetailedCodeQueryDomain::BranchRelation);
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Left,
        vec![
            IrEquiKey {
                left: column("candidate", "owner_id"),
                right: column("other", "owner_id"),
            },
            IrEquiKey {
                left: column("candidate", "earlier_ordinal"),
                right: column("other", "earlier_ordinal"),
            },
        ],
    );
    let mut count = fold("g", "n", IrAggregateOp::Count, None);
    count.predicates.push(IrPredicate::Compare {
        left: column("other", "later_ordinal"),
        op: IrCompareOp::Lt,
        right: IrOperand::Column(column("candidate", "later_ordinal")),
    });
    let grouped = group(
        3,
        "g",
        &joined,
        vec![column("candidate", "id")],
        vec![count],
    );
    let ir = plan(
        vec![left, right, joined, grouped.clone()],
        vec![assertion(
            "inverse",
            &grouped,
            "n",
            AssertCardinality::AtMost(0),
        )],
    );
    let candidate = [owner_branch("a.py", "candidate", "owner", 0, 2)];
    let other = [owner_branch("a.py", "open", "owner", 0, 1)];
    let cn = binding("candidate");
    let on = binding("other");
    let inputs = [
        RelationalInput {
            binding: &cn,
            rows: &candidate,
            coverage: RelationCoverage::exhaustive(),
        },
        RelationalInput {
            binding: &on,
            rows: &other,
            coverage: RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]),
        },
    ];
    let gaps = [String::from("owner")].into_iter().collect();
    let candidate_evidence = candidate.iter().map(file_row_evidence).collect::<Vec<_>>();
    let other_evidence = other.iter().map(file_row_evidence).collect::<Vec<_>>();
    let evidence = std::collections::HashMap::from([
        (
            "candidate",
            FilePartitionedInput {
                coverage: None,
                evidence: &candidate_evidence,
                owner_gaps: None,
            },
        ),
        (
            "other",
            FilePartitionedInput {
                coverage: None,
                evidence: &other_evidence,
                owner_gaps: Some(&gaps),
            },
        ),
    ]);
    let proof = OwnerJoinProof {
        join: IrRelationId(2),
        group: IrRelationId(3),
        left_owner: column("candidate", "owner_id"),
        right_owner: column("other", "owner_id"),
    };
    let result = super::eval::evaluate_plan_ir_with_owner_inputs(
        &ir,
        &inputs,
        None,
        ExecutionMemoryBudget::unlimited(),
        Some(&evidence),
        Some(&proof),
        MayEvidencePolicy::WithholdAsObligation,
    )
    .unwrap();
    assert_eq!(result.violations.len(), 1, "{result:?}");
    assert_eq!(result.violations[0].actual, 1);
    assert!(!result.exhaustive);
}

#[test]
#[hardwon("#15246: evaluated groups without assertions must still prove file isolation")]
fn file_partition_proof_includes_unasserted_authored_groups() {
    use crate::definition::{PolicyAnalysis, RqlpDocument};
    use crate::source::{PolicySourceIdentity, parse_rqlp_source};

    let source = r#"(policy :schema-version 1
      :id "test.unasserted-group" :name "Unasserted group" :message "M" :severity warning
      :analysis (analysis :type assertion
        (bind :name s :query (rql :schema-version 1 (language python (function))))
        (group :name per-id :by (s.id) (aggregate :name rows :op count))
        (group :name unused :by (s.kind) (aggregate :name rows :op count))
        (assert :group per-id :value rows :cardinality (exactly 0))))"#;
    let document = parse_rqlp_source(source, PolicySourceIdentity::new("test.rqlp")).unwrap();
    let RqlpDocument::Policy { definition } = document.into_document() else {
        panic!("expected a policy");
    };
    let PolicyAnalysis::Assertion { spec } = definition.analysis else {
        panic!("expected an assertion policy");
    };
    let authored = spec.relational.expect("relational plan");
    let mut ir = super::lower::lower_relational_assertion_plan(&authored).unwrap();
    validate_plan_ir(&ir).unwrap();
    let by_id = |binding: &RowBindingName, _: &super::ir::IrSchema| {
        std::collections::HashMap::from([(
            column(binding.as_str(), "id"),
            super::ir::FileKeyProof {
                identity: super::ir::OwnFileIdentity::RowFile,
                non_null: true,
            },
        )])
    };
    assert!(!ir.has_file_isolating_keys(by_id));
    assert_eq!(ir.relations.pop().unwrap().name, "unused");
    assert!(ir.has_file_isolating_keys(by_id));
}

#[test]
#[hardwon("#15246: a join can cross files even when the plan has no assertions")]
fn file_partition_proof_includes_joins_without_any_assertions() {
    let left = domain_source(0, "a", DetailedCodeQueryDomain::StructuralMatch);
    let right = domain_source(1, "b", DetailedCodeQueryDomain::StructuralMatch);
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Inner,
        vec![IrEquiKey {
            left: column("a", "kind"),
            right: column("b", "kind"),
        }],
    );
    let ir = plan(vec![left, right, joined], vec![]);
    validate_plan_ir(&ir).unwrap();
    assert!(!ir.has_file_isolating_keys(|_, _| super::ir::FileKeyProofs::new()));
}

#[test]
#[hardwon("#15246: duplicate projection outputs can disagree with a unique published schema")]
fn validation_rejects_duplicate_projection_outputs() {
    use super::ir::{IrProjection, IrSchema};

    let source = domain_source(0, "s", DetailedCodeQueryDomain::StructuralMatch);
    let id = column("s", "id");
    let projection = IrRelation {
        id: IrRelationId(1),
        name: "projected".to_owned(),
        op: IrRelationOp::Project {
            input: source.id,
            columns: vec![
                IrProjection {
                    source: id.clone(),
                    output: id.clone(),
                },
                IrProjection {
                    source: column("s", "ast_id"),
                    output: id.clone(),
                },
            ],
        },
        schema: IrSchema::new(vec![source.schema.field(&id).unwrap().clone()]),
    };
    assert_eq!(
        validate_plan_ir(&plan(vec![source, projection], vec![])),
        Err(RelationalAssertionPlanError::DuplicateProjectionColumn {
            relation: "projected".to_owned(),
            column: "s.id".to_owned(),
        }),
    );
}

#[test]
#[hardwon("#15246: mixed identity scopes or nullable equality can match across files")]
fn file_partition_join_needs_compatible_keys_and_a_present_operand() {
    use brokk_bifrost_rql_api::query::CodeQuery;
    use brokk_bifrost_rql_api::query::CodeQueryResultDetail;

    let mut query = CodeQuery::from_sexp("(language python (function))").unwrap();
    query.result_detail = CodeQueryResultDetail::Full;
    for (left_key, right_key, left_present, expected) in [
        ("id", "id", false, true),
        ("id", "ast_id", false, false),
        ("ast_id", "ast_id", false, false),
        ("ast_id", "ast_id", true, true),
    ] {
        let left = domain_source(0, "left", DetailedCodeQueryDomain::StructuralMatch);
        let right = domain_source(1, "right", DetailedCodeQueryDomain::StructuralMatch);
        let predicates = if left_present {
            vec![IrPredicate::IsNull {
                column: column("left", left_key),
                negated: true,
            }]
        } else {
            Vec::new()
        };
        let filtered = filter(2, "left-filter", &left, predicates);
        let joined = join(
            3,
            &filtered,
            &right,
            IrJoinKind::Inner,
            vec![IrEquiKey {
                left: column("left", left_key),
                right: column("right", right_key),
            }],
        );
        let grouped = group(
            4,
            "by-id",
            &joined,
            vec![column("left", "id")],
            vec![fold("by-id", "rows", IrAggregateOp::Count, None)],
        );
        let claim = assertion("rows", &grouped, "rows", AssertCardinality::Exactly(0));
        let plan = plan(vec![left, right, filtered, joined, grouped], vec![claim]);
        validate_plan_ir(&plan).unwrap();
        assert_eq!(
            super::lower::relational_file_partitioning_is_proved(
                &plan,
                [("left", &query), ("right", &query)],
            ),
            expected,
            "left={left_key}, right={right_key}, left_present={left_present}",
        );
    }
}

/// The observed key/value pairs of every published violation.
fn verdicts(evaluation: &RelationalAssertionEvaluation) -> Vec<(String, u64)> {
    evaluation
        .violations
        .iter()
        .map(|violation| {
            let key = violation
                .key
                .iter()
                .map(|scalar| match scalar {
                    Some(RowScalar::StableId(value)) => value.clone(),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
                .join("|");
            (key, violation.actual)
        })
        .collect()
}

fn two_rows_at_one_site() -> Vec<UnitRowItem> {
    vec![
        argument("site", "arg-0", 0, Some("name"), false),
        argument("site", "arg-1", 1, Some("greeting"), false),
    ]
}

// ---------------------------------------------------------------------------
// The verdict truth table.
// ---------------------------------------------------------------------------

/// A count above an upper bound is positive evidence: the rows that produced it
/// were read, and unread rows could only raise it further.
#[test]
fn an_exceeded_upper_bound_is_published_from_a_proven_subset() {
    let plan = counting_plan(AssertCardinality::AtMost(1));
    let rows = two_rows_at_one_site();
    for coverage in [
        RelationCoverage::exhaustive(),
        RelationCoverage::proven_subset(),
        RelationCoverage::incomplete(vec![PolicyIncompleteReason::Cancelled]),
    ] {
        let evaluation = evaluate(&plan, &[("arg", &rows, coverage.clone())]);
        assert_eq!(
            verdicts(&evaluation),
            vec![("site".to_string(), 2)],
            "{coverage:?}"
        );
        assert!(evaluation.unmet_obligations.is_empty(), "{coverage:?}");
    }
}

/// A clean upper-bound verdict states that no further row exists, which only an
/// exhaustive relation can support.
#[test]
fn a_clean_upper_bound_needs_exhaustive_coverage() {
    let plan = counting_plan(AssertCardinality::AtMost(2));
    let rows = two_rows_at_one_site();

    let exhaustive = evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())]);
    assert!(exhaustive.violations.is_empty());
    assert!(exhaustive.unmet_obligations.is_empty());

    let subset = evaluate(&plan, &[("arg", &rows, RelationCoverage::proven_subset())]);
    assert!(subset.violations.is_empty());
    assert_eq!(subset.unmet_obligations.len(), 1);
    assert_eq!(
        subset.unmet_obligations[0].kind,
        RelationalObligationKind::AbsenceRequiresExhaustiveCoverage
    );
    assert_eq!(
        subset.unmet_obligations[0].reasons,
        vec![PolicyIncompleteReason::PartialDiscovery]
    );
}

/// Zero is the sharpest absence claim and is treated identically.
#[test]
fn a_clean_zero_verdict_needs_exhaustive_coverage() {
    let plan = counting_plan(AssertCardinality::Exactly(0));
    let rows: Vec<UnitRowItem> = Vec::new();

    let exhaustive = evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())]);
    assert!(exhaustive.unmet_obligations.is_empty());

    // No group exists at all, so the clean verdict is a claim about rows nobody
    // read.
    let subset = evaluate(&plan, &[("arg", &rows, RelationCoverage::proven_subset())]);
    assert_eq!(subset.violations.len(), 0);
    assert_eq!(subset.unmet_obligations.len(), 1);
    assert!(subset.unmet_obligations[0].key.is_empty());
}

/// Too few rows is an absence claim, so it is published only from an exhaustive
/// relation.
#[test]
fn a_lower_bound_violation_needs_exhaustive_coverage() {
    for cardinality in [AssertCardinality::AtLeast(3), AssertCardinality::Exactly(3)] {
        let plan = counting_plan(cardinality);
        let rows = two_rows_at_one_site();

        let exhaustive = evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())]);
        assert_eq!(verdicts(&exhaustive), vec![("site".to_string(), 2)]);
        assert!(exhaustive.unmet_obligations.is_empty());

        let subset = evaluate(&plan, &[("arg", &rows, RelationCoverage::proven_subset())]);
        assert!(subset.violations.is_empty(), "{cardinality:?}");
        assert_eq!(
            subset.unmet_obligations[0].kind,
            RelationalObligationKind::AbsenceRequiresExhaustiveCoverage
        );
    }
}

/// A satisfied lower bound is positive evidence and needs no exhaustive
/// relation: rows nobody read cannot take the observed rows away.
#[test]
fn a_clean_lower_bound_is_conclusive_from_a_proven_subset() {
    let plan = counting_plan(AssertCardinality::AtLeast(2));
    let rows = two_rows_at_one_site();
    let subset = evaluate(&plan, &[("arg", &rows, RelationCoverage::proven_subset())]);
    assert!(subset.violations.is_empty());
    assert!(
        subset.unmet_obligations.is_empty(),
        "{:?}",
        subset.unmet_obligations
    );
}

/// An unsupported relation is not a partial one: nothing it produces supports a
/// verdict either way.
#[test]
fn an_unsupported_relation_blocks_the_clean_verdict_with_a_capability_reason() {
    let plan = counting_plan(AssertCardinality::AtMost(2));
    let rows = two_rows_at_one_site();
    let evaluation = evaluate(
        &plan,
        &[("arg", &rows, RelationCoverage::unsupported_row_set())],
    );
    assert_eq!(
        evaluation.unmet_obligations[0].reasons,
        vec![PolicyIncompleteReason::CapabilityIncomplete]
    );
}

// ---------------------------------------------------------------------------
// Joins.
// ---------------------------------------------------------------------------

pub(super) fn join_plan(kind: IrJoinKind, cardinality: AssertCardinality) -> RelationalPlanIr {
    join_plan_with_keys(
        kind,
        cardinality,
        vec![IrEquiKey {
            left: column("arg", "site_id"),
            right: column("other", "site_id"),
        }],
    )
}

fn join_plan_with_keys(
    kind: IrJoinKind,
    cardinality: AssertCardinality,
    on: Vec<IrEquiKey>,
) -> RelationalPlanIr {
    let left = source(0, "arg");
    let right = source(1, "other");
    let joined = join(2, &left, &right, kind, on);
    let grouped = group(
        3,
        "by-site",
        &joined,
        vec![column("arg", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let assert = assertion("joined", &grouped, "calls", cardinality);
    plan(vec![left, right, joined, grouped], vec![assert])
}

/// A semi join filters without multiplying: two partners on the right keep the
/// left row once, where an inner join would report it twice.
#[test]
fn a_semi_join_keeps_each_left_row_once() {
    let left = vec![argument("site", "arg-0", 0, None, false)];
    let right = vec![
        argument("site", "other-0", 0, None, false),
        argument("site", "other-1", 1, None, false),
    ];
    let semi = evaluate(
        &join_plan(IrJoinKind::Semi, AssertCardinality::AtMost(0)),
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&semi), vec![("site".to_string(), 1)]);

    let inner = evaluate(
        &join_plan(IrJoinKind::Inner, AssertCardinality::AtMost(0)),
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&inner), vec![("site".to_string(), 2)]);
}

/// A left join retains a left row with a null right side when no key matches.
/// The null test also proves that the right schema was widened, including for
/// a field that is required in the source domain.
#[test]
fn a_left_join_keeps_an_unmatched_left_row_with_null_right_fields() {
    let left = source(0, "arg");
    let right = source(1, "other");
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Left,
        vec![IrEquiKey {
            left: column("arg", "site_id"),
            right: column("other", "site_id"),
        }],
    );
    assert!(
        !right
            .schema
            .field(&column("other", "argument_index"))
            .expect("call-argument schema has argument_index")
            .nullable
    );
    assert!(
        joined
            .schema
            .field(&column("other", "argument_index"))
            .expect("left join carries the right schema")
            .nullable
    );
    let filtered = filter(
        3,
        "unmatched",
        &joined,
        vec![IrPredicate::IsNull {
            column: column("other", "argument_index"),
            negated: false,
        }],
    );
    let grouped = group(
        4,
        "by-site",
        &filtered,
        vec![column("arg", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let assertion = assertion("left-zero", &grouped, "calls", AssertCardinality::AtMost(0));
    let plan = plan(
        vec![left, right, joined, filtered, grouped],
        vec![assertion],
    );
    let left_rows = vec![argument("site", "arg-0", 0, None, false)];
    let right_rows = vec![argument("elsewhere", "other-0", 0, None, false)];

    let evaluation = evaluate(
        &plan,
        &[
            ("arg", &left_rows, RelationCoverage::exhaustive()),
            ("other", &right_rows, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&evaluation), vec![("site".to_string(), 1)]);
    assert_eq!(
        evaluation.violations[0].representatives,
        vec![vec![RelationalViolationRow {
            binding: binding("arg"),
            row: 0,
        }]]
    );
}

#[test]
fn optional_earliest_contributor_cannot_bound_primary_language() {
    // The source declarations determine contributor order, not join sides.
    // An absent right row leaves the later-declared left row as the primary.
    let optional = source(0, "optional");
    let preserved = source(1, "preserved");
    let joined = join(
        2,
        &preserved,
        &optional,
        IrJoinKind::Left,
        vec![IrEquiKey {
            left: column("preserved", "site_id"),
            right: column("optional", "site_id"),
        }],
    );
    let grouped = group(
        3,
        "by-site",
        &joined,
        vec![column("preserved", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let claim = assertion("no-calls", &grouped, "calls", AssertCardinality::Exactly(0));
    let plan = plan(vec![optional, preserved, joined, grouped], vec![claim]);
    assert_eq!(plan.mandatory_primary_binding(), None);

    let left_rows = vec![argument("site", "left", 0, None, false)];
    let no_right = Vec::new();
    let missing = evaluate(
        &plan,
        &[
            ("optional", &no_right, RelationCoverage::exhaustive()),
            ("preserved", &left_rows, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(missing.violations.len(), 1);
    assert_eq!(
        missing.violations[0].representatives,
        vec![vec![RelationalViolationRow {
            binding: binding("preserved"),
            row: 0,
        }]],
    );

    // When that right row exists, declaration order puts it first even though
    // the join is driven by the later source. The proof must refuse both.
    let right_rows = vec![argument("site", "right", 0, None, false)];
    let matched = evaluate(
        &plan,
        &[
            ("optional", &right_rows, RelationCoverage::exhaustive()),
            ("preserved", &left_rows, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(matched.violations.len(), 1);
    assert_eq!(
        matched.violations[0].representatives,
        vec![vec![
            RelationalViolationRow {
                binding: binding("optional"),
                row: 0,
            },
            RelationalViolationRow {
                binding: binding("preserved"),
                row: 0,
            },
        ]],
    );
}

/// A matching left row still expands once per duplicate right row, just like
/// an inner join, while an unmatched row would expand only once.
#[test]
fn a_left_join_retains_each_matching_right_duplicate() {
    let left = vec![argument("site", "arg-0", 0, None, false)];
    let right = vec![
        argument("site", "other-0", 0, None, false),
        argument("site", "other-1", 1, None, false),
    ];
    let evaluation = evaluate(
        &join_plan(IrJoinKind::Left, AssertCardinality::AtMost(0)),
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&evaluation), vec![("site".to_string(), 2)]);
    assert_eq!(evaluation.violations[0].representatives.len(), 2);
}

/// An unmatched left row is only a witness when the right relation was
/// exhaustively searched, because an unseen right row could have matched it.
#[test]
fn an_unmatched_left_join_row_is_witness_unsound_over_a_partial_right_relation() {
    let left = vec![argument("site", "arg-0", 0, None, false)];
    let right = vec![argument("elsewhere", "other-0", 0, None, false)];
    let evaluation = evaluate(
        &join_plan(IrJoinKind::Left, AssertCardinality::AtMost(0)),
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::proven_subset()),
        ],
    );
    assert!(evaluation.violations.is_empty());
    assert_eq!(evaluation.unmet_obligations.len(), 1);
    assert_eq!(
        evaluation.unmet_obligations[0].kind,
        RelationalObligationKind::VerdictRequiresWitnessedRows
    );
    assert_eq!(
        evaluation.unmet_obligations[0].reasons,
        vec![PolicyIncompleteReason::PartialDiscovery]
    );
}

/// A matched pair can still carry an unsound right tuple from an earlier
/// derivation. A left join keeps both that witness reason and its own partial
/// coverage reason when it blocks the resulting verdict.
#[test]
fn a_left_join_retains_right_witness_and_coverage_reasons() {
    let arg = source(0, "arg");
    let other = source(1, "other");
    let blocker = source(2, "blocker");
    let right = join(
        3,
        &other,
        &blocker,
        IrJoinKind::Anti,
        vec![IrEquiKey {
            left: column("other", "site_id"),
            right: column("blocker", "site_id"),
        }],
    );
    let joined = join(
        4,
        &arg,
        &right,
        IrJoinKind::Left,
        vec![IrEquiKey {
            left: column("arg", "site_id"),
            right: column("other", "site_id"),
        }],
    );
    let grouped = group(
        5,
        "by-site",
        &joined,
        vec![column("arg", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let assertion = assertion(
        "left-reasons",
        &grouped,
        "calls",
        AssertCardinality::AtMost(0),
    );
    let plan = plan(
        vec![arg, other, blocker, right, joined, grouped],
        vec![assertion],
    );
    let arg_rows = vec![argument("site", "arg-0", 0, None, false)];
    let other_rows = vec![argument("site", "other-0", 0, None, false)];
    let blocker_rows = vec![argument("elsewhere", "blocker-0", 0, None, false)];

    let evaluation = evaluate(
        &plan,
        &[
            ("arg", &arg_rows, RelationCoverage::exhaustive()),
            ("other", &other_rows, RelationCoverage::proven_subset()),
            (
                "blocker",
                &blocker_rows,
                RelationCoverage::incomplete(vec![PolicyIncompleteReason::Cancelled]),
            ),
        ],
    );
    assert!(evaluation.violations.is_empty());
    assert_eq!(evaluation.unmet_obligations.len(), 1);
    assert_eq!(
        evaluation.unmet_obligations[0].kind,
        RelationalObligationKind::VerdictRequiresWitnessedRows
    );
    assert_eq!(
        evaluation.unmet_obligations[0].reasons,
        vec![
            PolicyIncompleteReason::Cancelled,
            PolicyIncompleteReason::PartialDiscovery,
        ]
    );
}

/// A composite key only joins when every equality component matches; matching
/// the site while differing in argument position is a near miss.
#[test]
fn a_composite_key_rejects_a_partial_match() {
    let left = vec![
        argument("site", "arg-0", 0, None, false),
        argument("site", "arg-1", 1, None, false),
    ];
    let right = vec![
        argument("site", "other-0", 0, None, false),
        argument("site", "other-1", 2, None, false),
    ];
    let evaluation = evaluate(
        &join_plan_with_keys(
            IrJoinKind::Inner,
            AssertCardinality::AtMost(0),
            vec![
                IrEquiKey {
                    left: column("arg", "site_id"),
                    right: column("other", "site_id"),
                },
                IrEquiKey {
                    left: column("arg", "argument_index"),
                    right: column("other", "argument_index"),
                },
            ],
        ),
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&evaluation), vec![("site".to_string(), 1)]);
}

/// `None` is a real equality-key value, just as it was in the nested loop.
#[test]
fn nullable_join_keys_use_option_equality() {
    let left = vec![argument("site", "arg-0", 0, None, false)];
    let right = vec![argument("site", "other-0", 0, None, false)];
    let evaluation = evaluate(
        &join_plan_with_keys(
            IrJoinKind::Inner,
            AssertCardinality::AtMost(0),
            vec![IrEquiKey {
                left: column("arg", "name"),
                right: column("other", "name"),
            }],
        ),
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&evaluation), vec![("site".to_string(), 1)]);
}

/// Anti-join output over a non-exhaustive right relation exists only because
/// nothing was found to remove it, so it can support no verdict at all.
#[test]
fn anti_join_output_is_witness_unsound_over_a_partial_right_relation() {
    let left = vec![argument("site", "arg-0", 0, None, false)];
    let right = vec![argument("elsewhere", "other-0", 0, None, false)];
    let evaluation = evaluate(
        &join_plan(IrJoinKind::Anti, AssertCardinality::AtMost(0)),
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::proven_subset()),
        ],
    );
    assert!(
        evaluation.violations.is_empty(),
        "an unmatched row is not evidence when the right relation was a subset"
    );
    assert_eq!(
        evaluation.unmet_obligations[0].kind,
        RelationalObligationKind::VerdictRequiresWitnessedRows
    );
    assert_eq!(
        evaluation.unmet_obligations[0].reasons,
        vec![PolicyIncompleteReason::PartialDiscovery]
    );
}

/// An inner join is no more covered than its weaker side.
#[test]
fn an_inner_join_meets_both_coverages() {
    let rows = vec![argument("site", "arg-0", 0, None, false)];
    let evaluation = evaluate(
        &join_plan(IrJoinKind::Inner, AssertCardinality::AtMost(1)),
        &[
            ("arg", &rows, RelationCoverage::exhaustive()),
            ("other", &rows, RelationCoverage::proven_subset()),
        ],
    );
    assert!(evaluation.violations.is_empty());
    assert_eq!(
        evaluation.unmet_obligations[0].kind,
        RelationalObligationKind::AbsenceRequiresExhaustiveCoverage,
        "the clean verdict inherits the weaker side's coverage"
    );
}

// ---------------------------------------------------------------------------
// Bounds.
// ---------------------------------------------------------------------------

/// Duplicate matches can produce a Cartesian number of output rows without
/// consuming one comparison budget unit per pair.
#[test]
fn the_probe_budget_allows_a_large_duplicate_cartesian_output() {
    let left = vec![
        argument("site", "arg-0", 0, None, false),
        argument("site", "arg-1", 0, None, false),
    ];
    let right = vec![
        argument("site", "other-0", 0, None, false),
        argument("site", "other-1", 0, None, false),
    ];
    let mut plan = join_plan(IrJoinKind::Inner, AssertCardinality::AtMost(0));
    plan.limits.max_join_comparisons = 2;
    let evaluation = evaluate(
        &plan,
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&evaluation), vec![("site".to_string(), 4)]);
    assert!(!evaluation.limit_exceeded);
    assert!(evaluation.exhaustive);
}

/// Per-group truncation degrades exactly the group it truncated. The other
/// group's verdict is untouched, which is the whole point of tracking the
/// witness per group rather than per run.
#[test]
fn a_truncated_group_loses_its_verdict_and_no_other_group_does() {
    let mut plan = counting_plan(AssertCardinality::AtMost(0));
    plan.limits.max_values_per_group = 1;
    let rows = vec![
        argument("site-a", "arg-0", 0, None, false),
        argument("site-a", "arg-1", 1, None, false),
        argument("site-b", "arg-2", 0, None, false),
    ];
    let evaluation = evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())]);
    assert_eq!(verdicts(&evaluation), vec![("site-b".to_string(), 1)]);
    assert_eq!(evaluation.unmet_obligations.len(), 1);
    assert_eq!(
        evaluation.unmet_obligations[0].kind,
        RelationalObligationKind::VerdictRequiresWitnessedRows
    );
    assert_eq!(
        evaluation.unmet_obligations[0].key,
        vec![Some(RowScalar::StableId("site-a".to_string()))]
    );
}

// ---------------------------------------------------------------------------
// Determinism.
// ---------------------------------------------------------------------------

/// Group order is one sort over keys, so the published sequence does not depend
/// on the order rows arrived in.
#[test]
fn published_verdicts_do_not_depend_on_input_row_order() {
    let plan = counting_plan(AssertCardinality::AtMost(0));
    // Rows are respecified rather than cloned: a query result item is not
    // `Clone`, which is also why the evaluator never holds one twice.
    let specification = [
        ("site-a", "arg-0", 0),
        ("site-b", "arg-1", 0),
        ("site-b", "arg-2", 1),
        ("site-c", "arg-3", 0),
    ];
    let build = |rotation: usize| {
        (0..specification.len())
            .map(|index| specification[(index + rotation) % specification.len()])
            .map(|(site, id, position)| argument(site, id, position, None, false))
            .collect::<Vec<_>>()
    };
    let ordered = build(0);
    let expected = verdicts(&evaluate(
        &plan,
        &[("arg", &ordered, RelationCoverage::exhaustive())],
    ));
    assert_eq!(
        expected,
        vec![
            ("site-a".to_string(), 1),
            ("site-b".to_string(), 2),
            ("site-c".to_string(), 1),
        ]
    );
    for rotation in 1..specification.len() {
        let shuffled = build(rotation);
        assert_eq!(
            verdicts(&evaluate(
                &plan,
                &[("arg", &shuffled, RelationCoverage::exhaustive())]
            )),
            expected,
            "rotation {rotation}"
        );
    }
}

// ---------------------------------------------------------------------------
// Predicates the syntax cannot spell yet.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Folds the syntax cannot spell yet.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Validation.
// ---------------------------------------------------------------------------

/// Cancel at each checkpoint until execution completes. The work ledger shows
/// which operator was interrupted, without timers or races with another thread.
fn cancellation_witness(
    plan: &RelationalPlanIr,
    inputs: &[RelationalInput<'_>],
    interrupted: impl Fn(&super::eval::RelationalEvaluationWork) -> bool,
) -> usize {
    use brokk_bifrost_analysis::CancellationToken;
    validate_plan_ir(plan).unwrap();
    let mut witnessed = 0;
    for checks in 1..2048 {
        let token = CancellationToken::cancel_after_checks_for_test(checks);
        let result = evaluate_plan_ir(plan, inputs, Some(&token)).unwrap();
        if result.exhaustive {
            assert!(witnessed > 0, "never cancelled during the target operator");
            return witnessed;
        }
        assert!(
            result.violations.is_empty(),
            "cancelled evaluation leaked findings: {result:?}"
        );
        assert!(!result.limit_exceeded);
        assert!(!result.unmet_obligations.is_empty());
        assert!(
            result
                .unmet_obligations
                .iter()
                .all(|o| o.reasons == vec![PolicyIncompleteReason::Cancelled])
        );
        witnessed += usize::from(interrupted(&result.work));
    }
    panic!("bounded fixture never completed");
}

#[test]
fn cancellation_during_source_discards_partial_rows() {
    let plan = counting_plan(AssertCardinality::Exactly(0));
    let rows = two_rows_at_one_site();
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    cancellation_witness(&plan, &inputs, |work| {
        work.input_rows == 1 && work.materialized_rows == 0
    });
}

#[test]
fn cancellation_during_filter_discards_partial_rows() {
    let arg = source(0, "arg");
    let filtered = filter(
        1,
        "filtered",
        &arg,
        vec![IrPredicate::Compare {
            left: column("arg", "spread"),
            op: IrCompareOp::Eq,
            right: IrOperand::Literal(RowLiteral::Boolean(false)),
        }],
    );
    let grouped = group(
        2,
        "site",
        &filtered,
        vec![column("arg", "site_id")],
        vec![fold("site", "count", IrAggregateOp::Count, None)],
    );
    let assertion = assertion("empty", &grouped, "count", AssertCardinality::Exactly(0));
    let plan = plan(vec![arg, filtered, grouped], vec![assertion]);
    let rows = two_rows_at_one_site();
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    let checkpoints = cancellation_witness(&plan, &inputs, |work| {
        work.input_rows == 2 && work.materialized_rows == 2
    });
    assert!(checkpoints >= 3, "filter must check within the row loop");
}

#[test]
fn cancellation_during_join_discards_partial_matches() {
    let left = source(0, "left");
    let right = source(1, "right");
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Inner,
        vec![IrEquiKey {
            left: column("left", "site_id"),
            right: column("right", "site_id"),
        }],
    );
    let grouped = group(
        3,
        "site",
        &joined,
        vec![column("left", "site_id")],
        vec![fold("site", "count", IrAggregateOp::Count, None)],
    );
    let assertion = assertion("empty", &grouped, "count", AssertCardinality::Exactly(0));
    let plan = plan(vec![left, right, joined, grouped], vec![assertion]);
    let rows = two_rows_at_one_site();
    let left = binding("left");
    let right = binding("right");
    let inputs = [
        RelationalInput {
            binding: &left,
            rows: &rows,
            coverage: RelationCoverage::exhaustive(),
        },
        RelationalInput {
            binding: &right,
            rows: &rows,
            coverage: RelationCoverage::exhaustive(),
        },
    ];
    let checkpoints = cancellation_witness(&plan, &inputs, |work| {
        work.join_key_probes == 1 && work.materialized_rows == 4
    });
    assert!(
        checkpoints >= 3,
        "join must check while emitting one key's matches"
    );
}

#[test]
fn cancellation_during_group_discards_partial_groups() {
    let plan = counting_plan(AssertCardinality::Exactly(0));
    let rows = two_rows_at_one_site();
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    cancellation_witness(&plan, &inputs, |work| {
        work.produced_groups == 1 && work.materialized_rows == 2
    });
}

#[test]
fn cancellation_during_assertion_discards_already_computed_violations() {
    let plan = counting_plan(AssertCardinality::Exactly(0));
    let rows = vec![
        argument("first", "a", 0, None, false),
        argument("second", "b", 0, None, false),
    ];
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    cancellation_witness(&plan, &inputs, |work| work.assertion_checks == 1);
}

/// Certainty must come from all contributing rows, not the bounded source
/// locations retained for display. Coverage limits remain independent.
fn evaluate_with_may_evidence(
    plan: &RelationalPlanIr,
    inputs: &[(&str, &[UnitRowItem], RelationCoverage)],
    may_evidence: MayEvidencePolicy,
) -> RelationalAssertionEvaluation {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    validate_plan_ir(plan).expect("the plan under test validates");
    let names = inputs
        .iter()
        .map(|(name, _, _)| binding(name))
        .collect::<Vec<_>>();
    let inputs = inputs
        .iter()
        .zip(&names)
        .map(|((_, rows, coverage), name)| RelationalInput {
            binding: name,
            rows,
            coverage: coverage.clone(),
        })
        .collect::<Vec<_>>();
    evaluate_plan_ir_with_owner_inputs(
        plan,
        &inputs,
        None,
        ExecutionMemoryBudget::unlimited(),
        None,
        None,
        may_evidence,
    )
    .expect("evaluation concludes")
}

#[test]
fn may_evidence_survives_grouping_beyond_retained_representatives() {
    let mut rows = two_rows_at_one_site();
    rows[1].fields.push(UnitRowField {
        name: "certainty".into(),
        value: UnitRowScalar::ConstrainedEnum("possible".into()),
    });
    rows[1].fields.push(UnitRowField {
        name: "reason".into(),
        value: UnitRowScalar::String("An explicitly modeled alternative".into()),
    });
    let mut plan = counting_plan(AssertCardinality::AtMost(0));
    plan.limits.max_representative_tuples = 1;
    // Definite row 0 independently exceeds AtMost(0) under default withholding,
    // reporting only the definite count and definite representative row.
    let definite = evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())]);
    assert_eq!(definite.violations.len(), 1, "{definite:?}");
    assert_eq!(definite.violations[0].actual, 1);
    assert!(definite.violations[0].is_lower_bound);
    assert_eq!(
        definite.violations[0].certainty,
        crate::finding::FindingCertainty::Definite
    );
    assert_eq!(definite.violations[0].representatives.len(), 1);
    assert_eq!(definite.violations[0].representatives[0][0].row, 0);
    assert!(definite.unmet_obligations.is_empty(), "{definite:?}");
    for candidate_index in [0usize, 1usize] {
        let replay_definite = replay_candidate_ir(
            &plan,
            ReplayInput {
                rows: rows.clone(),
                coverage: RelationCoverage::exhaustive(),
            },
            &[candidate_index],
            &mut |_, _| {
                Ok(ReplayInput {
                    rows: rows.clone(),
                    coverage: RelationCoverage::exhaustive(),
                })
            },
            None,
        )
        .expect("replay concludes");
        assert_eq!(
            replay_definite.outcome,
            crate::explain::ExplanationOutcome::Satisfied,
            "candidate {candidate_index}: {replay_definite:?}"
        );
    }
    // Definite row 0 alone also discharges AtLeast(1).
    let satisfied = evaluate(
        &counting_plan(AssertCardinality::AtLeast(1)),
        &[("arg", &rows, RelationCoverage::exhaustive())],
    );
    assert!(satisfied.violations.is_empty(), "{satisfied:?}");
    assert!(satisfied.unmet_obligations.is_empty(), "{satisfied:?}");

    // When the definite row alone does not decide AtMost(1), withhold the verdict.
    let boundary_plan = counting_plan(AssertCardinality::AtMost(1));
    let withheld = evaluate(
        &boundary_plan,
        &[("arg", &rows, RelationCoverage::exhaustive())],
    );
    assert!(withheld.violations.is_empty());
    assert_eq!(withheld.unmet_obligations.len(), 1);
    assert_eq!(
        withheld.unmet_obligations[0].kind,
        RelationalObligationKind::VerdictRequiresWitnessedRows
    );
    assert!(withheld.unmet_obligations[0].withheld_may_evidence);
    assert_eq!(
        withheld.unmet_obligations[0].reasons,
        vec![PolicyIncompleteReason::CapabilityIncomplete]
    );
    assert!(withheld.exhaustive);

    let replay_withheld = replay_candidate_ir(
        &boundary_plan,
        ReplayInput {
            rows: rows.clone(),
            coverage: RelationCoverage::exhaustive(),
        },
        &[0],
        &mut |_, _| {
            Ok(ReplayInput {
                rows: rows.clone(),
                coverage: RelationCoverage::exhaustive(),
            })
        },
        None,
    )
    .expect("replay concludes");
    assert_eq!(
        replay_withheld.outcome,
        crate::explain::ExplanationOutcome::Unknown,
        "{replay_withheld:?}"
    );
    assert!(
        replay_withheld.observations.iter().any(|obs| {
            obs.reasons
                .contains(&PolicyIncompleteReason::CapabilityIncomplete)
                && obs.actual.contains("only may")
                && obs.representative.is_none()
        }),
        "{replay_withheld:?}"
    );
    let replay_published = replay_candidate_ir_with_may_evidence(
        &boundary_plan,
        ReplayInput {
            rows: rows.clone(),
            coverage: RelationCoverage::exhaustive(),
        },
        &[0],
        &mut |_, _| {
            Ok(ReplayInput {
                rows: rows.clone(),
                coverage: RelationCoverage::exhaustive(),
            })
        },
        None,
        MayEvidencePolicy::PublishAsPossible,
    )
    .expect("replay concludes");
    assert_eq!(
        replay_published.outcome,
        crate::explain::ExplanationOutcome::Satisfied,
        "{replay_published:?}"
    );

    let result = evaluate_with_may_evidence(
        &plan,
        &[("arg", &rows, RelationCoverage::exhaustive())],
        MayEvidencePolicy::PublishAsPossible,
    );
    assert_eq!(result.violations.len(), 1);
    assert_eq!(result.violations[0].actual, 2);
    assert!(!result.violations[0].is_lower_bound);
    assert_eq!(result.violations[0].representatives.len(), 1);
    assert_eq!(
        result.violations[0].certainty,
        crate::finding::FindingCertainty::possible(vec![
            crate::finding::CertaintyReason::MayEvidence {
                reason: "An explicitly modeled alternative".to_string(),
            }
        ])
        .unwrap()
    );
    assert!(result.exhaustive);

    plan.limits.max_values_per_group = 1;
    let truncated = evaluate_with_may_evidence(
        &plan,
        &[("arg", &rows, RelationCoverage::exhaustive())],
        MayEvidencePolicy::PublishAsPossible,
    );
    assert!(truncated.violations.is_empty());
    assert!(!truncated.unmet_obligations.is_empty());
    assert!(!truncated.exhaustive);
}

fn budgeted_may_reason_group(distinct: bool) -> RelationalAssertionEvaluation {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let rows = (0..24)
        .map(|index| {
            let mut row = argument("same-site", &format!("arg-{index}"), index, None, false);
            row.fields.push(UnitRowField {
                name: "certainty".into(),
                value: UnitRowScalar::ConstrainedEnum("possible".into()),
            });
            let mut reason = "x".repeat(if distinct { 2996 } else { 128 });
            if distinct {
                reason.push_str(&format!("-{index}"));
            }
            row.fields.push(UnitRowField {
                name: "reason".into(),
                value: UnitRowScalar::String(reason.into()),
            });
            row
        })
        .collect::<Vec<_>>();
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    let budget = ExecutionMemoryBudget::new(64 * 1024, None);
    super::evaluate_plan_ir_with_owner_inputs(
        &counting_plan(AssertCardinality::AtMost(0)),
        &inputs,
        None,
        budget,
        None,
        None,
        MayEvidencePolicy::PublishAsPossible,
    )
    .unwrap()
}

#[test]
#[hardwon("#20974: duplicate may reasons must be deduplicated before budgeted cloning")]
fn duplicate_may_reasons_fit_tight_group_budget() {
    let result = budgeted_may_reason_group(false);
    assert!(
        result.exhaustive && !result.memory_budget_refused,
        "{result:?}"
    );
    assert_eq!(result.work.produced_groups, 1);
    assert_eq!(result.violations.len(), 1, "{result:?}");
    assert_eq!(
        result.violations[0].certainty,
        crate::finding::FindingCertainty::Possible {
            reasons: vec![crate::finding::CertaintyReason::MayEvidence {
                reason: "x".repeat(128)
            }],
        }
    );
}

#[test]
#[hardwon("#20974: distinct may reasons must truncate when live payloads exceed the budget")]
fn distinct_may_reasons_truncate_tight_group_budget() {
    let result = budgeted_may_reason_group(true);
    assert!(
        result.memory_budget_refused && !result.exhaustive,
        "{result:?}"
    );
    assert!(
        result
            .incomplete_reasons
            .contains(&PolicyIncompleteReason::ExecutionMemoryBudget),
        "{result:?}"
    );
    assert!(result.work.input_rows < 24, "{result:?}");
}

#[hardwon(
    "#20974: aggregate :where filters isolate may uncertainty from unrelated rows in the same group"
)]
#[test]
fn filtered_aggregate_may_evidence_ignores_unmatched_may_rows() {
    use crate::definition::RowLiteral;
    let filtered_plan = |wanted: &str, cardinality: AssertCardinality| {
        let arg = source(0, "arg");
        let mut agg = fold("by-site", "calls", IrAggregateOp::Count, None);
        agg.predicates.push(IrPredicate::Compare {
            left: column("arg", "name"),
            op: IrCompareOp::Eq,
            right: IrOperand::Literal(RowLiteral::String(wanted.to_string())),
        });
        let grouped = group(
            1,
            "by-site",
            &arg,
            vec![column("arg", "site_id")],
            vec![agg],
        );
        let check = assertion("one-call", &grouped, "calls", cardinality);
        plan(vec![arg, grouped], vec![check])
    };
    let mut mixed = two_rows_at_one_site();
    mixed[1].fields.push(UnitRowField {
        name: "certainty".into(),
        value: UnitRowScalar::ConstrainedEnum("possible".into()),
    });
    mixed[1].fields.push(UnitRowField {
        name: "reason".into(),
        value: UnitRowScalar::String("unrelated may row".into()),
    });
    let match_definite = filtered_plan("name", AssertCardinality::Exactly(0));
    for policy in [
        MayEvidencePolicy::WithholdAsObligation,
        MayEvidencePolicy::PublishAsPossible,
    ] {
        let result = evaluate_with_may_evidence(
            &match_definite,
            &[("arg", &mixed, RelationCoverage::exhaustive())],
            policy,
        );
        assert_eq!(result.violations.len(), 1, "{policy:?}: {result:?}");
        assert_eq!(
            result.violations[0].certainty,
            crate::finding::FindingCertainty::Definite,
            "{policy:?}: {result:?}"
        );
        assert!(
            result.unmet_obligations.is_empty(),
            "{policy:?}: {result:?}"
        );
    }
    let mut match_none = filtered_plan("other", AssertCardinality::AtLeast(1));
    match_none.limits.max_representative_tuples = 1;
    let may_first = vec![mixed[1].clone(), mixed[0].clone()];
    let mixed_empty = evaluate(
        &match_none,
        &[("arg", &may_first, RelationCoverage::exhaustive())],
    );
    assert_eq!(mixed_empty.violations.len(), 1, "{mixed_empty:?}");
    assert_eq!(
        mixed_empty.violations[0].certainty,
        crate::finding::FindingCertainty::Definite
    );
    assert_eq!(mixed_empty.violations[0].representatives.len(), 1);
    assert_eq!(
        mixed_empty.violations[0].representatives[0][0].row, 1,
        "empty-aggregate definite verdict must cite the definite group row, not a leading may row: {mixed_empty:?}"
    );
    let mut all_may = mixed;
    all_may[0].fields.push(UnitRowField {
        name: "certainty".into(),
        value: UnitRowScalar::ConstrainedEnum("possible".into()),
    });
    all_may[0].fields.push(UnitRowField {
        name: "reason".into(),
        value: UnitRowScalar::String("may-only group".into()),
    });
    let may_only_empty = evaluate(
        &match_none,
        &[("arg", &all_may, RelationCoverage::exhaustive())],
    );
    assert!(may_only_empty.violations.is_empty(), "{may_only_empty:?}");
    assert_eq!(may_only_empty.unmet_obligations.len(), 1);
    assert!(may_only_empty.unmet_obligations[0].withheld_may_evidence);
}

// ---------------------------------------------------------------------------
// Flow, taint, typestate and type-flow rows in the coverage envelope (#3205).
//
// These families run a solver, and the solver's outcome is a statement about
// the partition it enumerated, not about the row set the query returned. A
// query can therefore complete cleanly over rows whose solve abstained, ran out
// of budget, or retained only part of a finding's evidence. Before #3205 the
// envelope was derived from `CodeQueryCompletion` alone, so exactly those runs
// read as exhaustive and an absence verdict over them passed clean.
// ---------------------------------------------------------------------------

fn range() -> CodeQueryRange {
    CodeQueryRange {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 2,
    }
}

fn flow_symbol_site(id: &str) -> CodeQueryFlowSymbolSite {
    CodeQueryFlowSymbolSite {
        id: id.to_string(),
        path: "app.py".to_string(),
        language: "python",
        declaration: Vec::new(),
        role: "value",
        start_byte: 0,
        end_byte: 1,
        occurrence: 0,
        range: range(),
    }
}

fn flow_event(id: &str, phase: &'static str) -> CodeQueryFlowEvent {
    CodeQueryFlowEvent {
        id: id.to_string(),
        site: flow_symbol_site(id),
        path: "app.py".to_string(),
        range: range(),
        phase,
        ordinal: 0,
        carrier: CodeQueryFlowCarrierSymbol::Value {
            id: format!("{id}-carrier"),
            site: flow_symbol_site(id),
            role: "value".to_string(),
            ordinal: None,
        },
    }
}

/// One value-flow endpoint row exactly as the projector publishes it, so the
/// coverage under test is derived from the real row, not from a hand-written
/// envelope.
fn flow_endpoint(id: &str, plan_ref: &str, status: CodeQueryFlowStatus) -> UnitRowItem {
    UnitRowItem::project(&CodeQueryResultItem {
        value: CodeQueryResultValue::FlowEndpoint {
            value: Box::new(CodeQueryFlowEndpoint {
                id: id.to_string(),
                plan_ref: plan_ref.to_string(),
                source: Some(flow_event(&format!("{id}-source"), "source")),
                sink: flow_event(&format!("{id}-sink"), "sink"),
                reachability: CodeQueryFlowReachability::Reached,
                certainty: Some(CodeQueryFlowCertainty::Exact),
                ambiguous: false,
                status,
                reason: None,
                path: "app.py".to_string(),
                language: "python",
                range: range(),
                path_qualities: Vec::new(),
                retained_witnesses: 0,
                omitted_witnesses: 0,
            }),
        },
        provenance: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
    })
}

fn typestate_finding(
    id: &str,
    protocol_ref: &str,
    analysis_complete: bool,
    abstained: bool,
) -> UnitRowItem {
    UnitRowItem::project(&CodeQueryResultItem {
        value: CodeQueryResultValue::TypestateFinding {
            value: Box::new(CodeQueryTypestateFinding {
                id: id.to_string(),
                protocol_ref: protocol_ref.to_string(),
                protocol_hash: "protocol-hash".to_string(),
                binding_plan_hash: "binding-hash".to_string(),
                subject: CodeQueryTypestateSubject {
                    class: "Resource".to_string(),
                    identity: "app.Resource".to_string(),
                },
                finding_kind: CodeQueryTypestateFindingKind::TerminalExpectation {
                    expectation: "closed".to_string(),
                    actual_states: vec!["open".to_string()],
                },
                certainty: CodeQueryTypestateCertainty::May,
                path: "app.py".to_string(),
                language: "python",
                range: range(),
                path_proven: true,
                path_complete: true,
                analysis_complete,
                uncertainty: Vec::new(),
                abstained,
                retained_witnesses: 0,
                omitted_witnesses: 0,
            }),
        },
        provenance: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
    })
}

fn taint_finding(id: &str, sink_event_id: &str, origins_truncated: bool) -> UnitRowItem {
    let complete = !origins_truncated;
    UnitRowItem::project(&CodeQueryResultItem {
        value: CodeQueryResultValue::TaintFinding {
            value: Box::new(CodeQueryTaintFinding {
                id: id.to_string(),
                path: "app.py".to_string(),
                language: "python",
                range: range(),
                sink_event_id: sink_event_id.to_string(),
                sink: CodeQuerySourceSite {
                    path: "app.py".to_string(),
                    range: range(),
                },
                reached_labels: vec!["tainted".to_string()],
                origins: Vec::new(),
                origins_truncated,
                witnesses: Vec::new(),
                witnesses_truncated: false,
                evidence: CodeQuerySemanticEvidence::new(
                    CodeQuerySemanticProof::Proven,
                    if complete {
                        CodeQuerySemanticCompleteness::Complete
                    } else {
                        CodeQuerySemanticCompleteness::Partial
                    },
                    None,
                ),
                ambiguous: false,
            }),
        },
        provenance: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
    })
}

fn class_set_row(id: &str, status: ClassSetStatus) -> UnitRowItem {
    UnitRowItem::project(&CodeQueryResultItem {
        value: CodeQueryResultValue::ClassSetRow {
            value: Box::new(CodeQueryClassSetRow {
                id: id.to_string(),
                file: "app.py".to_string(),
                range: range(),
                member: "close".to_string(),
                class: Some("app.Resource".to_string()),
                origin: "workspace".to_string(),
                status: status.label(),
                guard_only: Some(false),
            }),
        },
        provenance: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
    })
}

/// The envelope the relational seam builds for one executed binding, with the
/// query envelope a clean run hands it.
fn envelope_of_complete_query(rows: &[UnitRowItem]) -> RelationCoverage {
    RelationCoverage::from_query(rows, &CodeQueryCompletion::Complete, false)
}

/// The regression. A value-flow binding whose solve stopped against the solver
/// budget publishes rows the query returned in full; the envelope must still
/// refuse to call the relation exhaustive, and must name the plan it is about.
#[test]
fn a_flow_solve_that_stopped_against_a_budget_is_not_an_exhaustive_relation() {
    let rows = vec![
        flow_endpoint("endpoint-0", "plan-a", CodeQueryFlowStatus::Complete),
        flow_endpoint(
            "endpoint-1",
            "plan-b",
            CodeQueryFlowStatus::SolverBudgetExhausted,
        ),
    ];
    let coverage = envelope_of_complete_query(&rows);
    assert!(
        !coverage.is_exhaustive(),
        "a complete query over an unfinished solve is not an exhaustive relation"
    );
    assert_eq!(
        coverage.incomplete_reasons(),
        vec![PolicyIncompleteReason::PartialDiscovery]
    );
    let named = coverage
        .partition()
        .roots()
        .iter()
        .map(|root| (root.family.label(), root.root.as_ref()))
        .collect::<Vec<_>>();
    assert_eq!(
        named,
        vec![("flow_endpoint", "plan-b")],
        "the envelope names the plan whose solve did not finish, not the one that did"
    );
}

/// Every other flow status that is not `complete` is a frontier, a limit or a
/// stop, and none of them establishes the endpoint set.
#[test]
fn only_a_complete_flow_status_establishes_the_endpoint_set() {
    for status in [
        CodeQueryFlowStatus::Partial,
        CodeQueryFlowStatus::Ambiguous,
        CodeQueryFlowStatus::Unknown,
        CodeQueryFlowStatus::Unproven,
        CodeQueryFlowStatus::Unsupported,
        CodeQueryFlowStatus::SemanticBudgetExhausted,
        CodeQueryFlowStatus::SolverBudgetExhausted,
        CodeQueryFlowStatus::SemanticCancelled,
        CodeQueryFlowStatus::SolverCancelled,
        CodeQueryFlowStatus::QueryCancelled,
    ] {
        let rows = vec![flow_endpoint("endpoint", "plan-a", status)];
        assert!(
            !envelope_of_complete_query(&rows).is_exhaustive(),
            "{}",
            status.label()
        );
    }
    let complete = vec![flow_endpoint(
        "endpoint",
        "plan-a",
        CodeQueryFlowStatus::Complete,
    )];
    assert!(
        envelope_of_complete_query(&complete).is_exhaustive(),
        "a finished solve over a complete query is exhaustive"
    );
}

/// The typestate report's completeness and a finding's own abstention are both
/// per-partition facts that a clean query envelope does not carry.
#[test]
fn an_abstained_or_incomplete_typestate_finding_is_not_an_exhaustive_relation() {
    let complete = vec![typestate_finding("finding", "protocol-a", true, false)];
    assert!(envelope_of_complete_query(&complete).is_exhaustive());

    for (analysis_complete, abstained) in [(false, false), (true, true), (false, true)] {
        let rows = vec![typestate_finding(
            "finding",
            "protocol-a",
            analysis_complete,
            abstained,
        )];
        let coverage = envelope_of_complete_query(&rows);
        assert!(
            !coverage.is_exhaustive(),
            "analysis_complete={analysis_complete} abstained={abstained}"
        );
        assert_eq!(
            coverage
                .partition()
                .roots()
                .iter()
                .map(|root| (root.family.label(), root.root.as_ref()))
                .collect::<Vec<_>>(),
            vec![("typestate_finding", "protocol-a")]
        );
    }
}

/// A taint finding's retained origins are bounded per finding, so a projection
/// that dropped some of them leaves the query envelope complete while this
/// sink's evidence set is not.
#[test]
fn a_taint_finding_with_truncated_origins_is_not_an_exhaustive_relation() {
    let complete = vec![taint_finding("finding", "sink-a", false)];
    assert!(envelope_of_complete_query(&complete).is_exhaustive());

    let truncated = vec![taint_finding("finding", "sink-a", true)];
    let coverage = envelope_of_complete_query(&truncated);
    assert!(!coverage.is_exhaustive());
    assert_eq!(
        coverage
            .partition()
            .roots()
            .iter()
            .map(|root| (root.family.label(), root.root.as_ref()))
            .collect::<Vec<_>>(),
        vec![("taint_finding", "sink-a")]
    );
}

/// A class set that is anything but fully known is missing atoms, so the member
/// access it describes cannot support an absence claim.
#[test]
fn only_a_known_class_set_establishes_the_receiver_atoms() {
    let known = vec![class_set_row("row", ClassSetStatus::Known)];
    assert!(envelope_of_complete_query(&known).is_exhaustive());

    for status in [
        ClassSetStatus::Partial,
        ClassSetStatus::NoInformation,
        ClassSetStatus::Inconclusive,
    ] {
        let rows = vec![class_set_row("row", status)];
        assert!(
            !envelope_of_complete_query(&rows).is_exhaustive(),
            "{}",
            status.label()
        );
    }
}

/// Anti join one call-site relation against the flow endpoints reaching it, and
/// assert that no site is left unmatched. `(at-most 0)` over the anti join is
/// the shape a "no unguarded sink" policy takes.
fn flow_anti_join_plan() -> RelationalPlanIr {
    let sites = IrRelation {
        id: IrRelationId(0),
        name: "sites".to_string(),
        op: IrRelationOp::Source {
            binding: binding("sites"),
            schema: domain_schema("sites", DOMAIN),
            undecided_selections: Vec::new(),
        },
        schema: domain_schema("sites", DOMAIN),
    };
    let flow = IrRelation {
        id: IrRelationId(1),
        name: "flow".to_string(),
        op: IrRelationOp::Source {
            binding: binding("flow"),
            schema: domain_schema("flow", DetailedCodeQueryDomain::FlowEndpoint),
            undecided_selections: Vec::new(),
        },
        schema: domain_schema("flow", DetailedCodeQueryDomain::FlowEndpoint),
    };
    let joined = join(
        2,
        &sites,
        &flow,
        IrJoinKind::Anti,
        vec![IrEquiKey {
            left: column("sites", "id"),
            right: column("flow", "id"),
        }],
    );
    let grouped = group(
        3,
        "by-site",
        &joined,
        vec![column("sites", "site_id")],
        vec![fold("by-site", "unmatched", IrAggregateOp::Count, None)],
    );
    let assert = assertion(
        "no-unmatched-site",
        &grouped,
        "unmatched",
        AssertCardinality::AtMost(0),
    );
    plan(vec![sites, flow, joined, grouped], vec![assert])
}

/// An anti join is a claim about the right relation's absent rows, so an
/// unfinished flow solve on that side blocks the verdict -- and the obligation
/// names the flow partition, not the exhaustive left side it was joined from.
#[test]
fn an_anti_join_over_an_unfinished_flow_solve_names_the_flow_partition() {
    let plan = flow_anti_join_plan();
    let sites = vec![argument("site", "arg-0", 0, Some("name"), false)];

    let complete = vec![flow_endpoint(
        "other-endpoint",
        "plan-a",
        CodeQueryFlowStatus::Complete,
    )];
    let clean = evaluate(
        &plan,
        &[
            ("sites", &sites, RelationCoverage::exhaustive()),
            ("flow", &complete, envelope_of_complete_query(&complete)),
        ],
    );
    assert_eq!(
        verdicts(&clean),
        vec![("site".to_string(), 1)],
        "a finished solve establishes the unmatched row, which is the violation"
    );
    assert!(clean.unmet_obligations.is_empty());

    let stopped = vec![flow_endpoint(
        "other-endpoint",
        "plan-a",
        CodeQueryFlowStatus::SolverBudgetExhausted,
    )];
    let blocked = evaluate(
        &plan,
        &[
            ("sites", &sites, RelationCoverage::exhaustive()),
            ("flow", &stopped, envelope_of_complete_query(&stopped)),
        ],
    );
    assert!(
        blocked.violations.is_empty(),
        "an unmatched row over an unfinished right relation is not a witness"
    );
    let obligation = blocked
        .unmet_obligations
        .first()
        .expect("the blocked verdict is reported as an obligation");
    assert_eq!(
        obligation.kind,
        RelationalObligationKind::VerdictRequiresWitnessedRows
    );
    assert_eq!(
        obligation
            .partition
            .roots()
            .iter()
            .map(|root| (root.family.label(), root.root.as_ref()))
            .collect::<Vec<_>>(),
        vec![("flow_endpoint", "plan-a")],
        "the anti join names the right relation's solve, not the left relation's scope"
    );
}

#[test]
fn an_inner_join_preserves_duplicate_order_and_contributors() {
    let left = vec![
        argument("site", "arg-0", 0, None, false),
        argument("site", "arg-1", 0, None, false),
    ];
    let right = vec![
        argument("site", "other-0", 0, None, false),
        argument("site", "other-1", 0, None, false),
    ];
    let evaluation = evaluate(
        &join_plan(IrJoinKind::Inner, AssertCardinality::AtMost(0)),
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&evaluation), vec![("site".to_string(), 4)]);
    assert_eq!(
        evaluation.violations[0].representatives,
        vec![
            vec![
                RelationalViolationRow {
                    binding: binding("arg"),
                    row: 0,
                },
                RelationalViolationRow {
                    binding: binding("other"),
                    row: 0,
                },
            ],
            vec![
                RelationalViolationRow {
                    binding: binding("arg"),
                    row: 0,
                },
                RelationalViolationRow {
                    binding: binding("other"),
                    row: 1,
                },
            ],
            vec![
                RelationalViolationRow {
                    binding: binding("arg"),
                    row: 1,
                },
                RelationalViolationRow {
                    binding: binding("other"),
                    row: 0,
                },
            ],
            vec![
                RelationalViolationRow {
                    binding: binding("arg"),
                    row: 1,
                },
                RelationalViolationRow {
                    binding: binding("other"),
                    row: 1,
                },
            ],
        ]
    );
}

#[test]
fn the_source_bound_truncates_and_degrades_coverage() {
    let mut plan = counting_plan(AssertCardinality::AtMost(2));
    plan.limits.max_source_rows = 1;
    let rows = two_rows_at_one_site();
    let evaluation = evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())]);
    assert!(evaluation.limit_exceeded);
    assert!(!evaluation.exhaustive);
    assert_eq!(
        evaluation.unmet_obligations[0].reasons,
        vec![PolicyIncompleteReason::PipelineRowBudget]
    );
}

#[test]
fn too_many_left_probes_still_truncate_the_join() {
    let left = vec![
        argument("site-a", "arg-0", 0, None, false),
        argument("site-b", "arg-1", 0, None, false),
        argument("site-c", "arg-2", 0, None, false),
    ];
    let right = Vec::new();
    let mut plan = join_plan(IrJoinKind::Semi, AssertCardinality::AtMost(0));
    plan.limits.max_join_comparisons = 2;
    let evaluation = evaluate(
        &plan,
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert!(evaluation.limit_exceeded);
    assert!(!evaluation.exhaustive);
}

#[test]
fn representative_tuple_retention_defaults_to_eight() {
    assert_eq!(IrLimits::default().max_representative_tuples, 8);
    let (left, right) = ten_matching_join_pairs();
    let evaluation = evaluate(
        &join_plan(IrJoinKind::Inner, AssertCardinality::AtMost(0)),
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&evaluation), vec![("site".to_string(), 10)]);
    assert_eq!(evaluation.violations[0].representatives.len(), 8);
}

#[test]
fn representative_tuple_retention_accepts_a_bound_above_eight() {
    let (left, right) = ten_matching_join_pairs();
    let mut plan = join_plan(IrJoinKind::Inner, AssertCardinality::AtMost(0));
    plan.limits.max_representative_tuples = 12;
    let evaluation = evaluate(
        &plan,
        &[
            ("arg", &left, RelationCoverage::exhaustive()),
            ("other", &right, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(verdicts(&evaluation), vec![("site".to_string(), 10)]);
    assert_eq!(evaluation.violations[0].representatives.len(), 10);
}

#[test]
fn an_absent_value_satisfies_no_comparison() {
    let rows = indexed_rows();
    assert_eq!(
        filtered_count(
            vec![IrPredicate::Compare {
                left: column("arg", "name"),
                op: IrCompareOp::Ne,
                right: IrOperand::Literal(RowLiteral::String("name".to_string())),
            }],
            &rows,
        ),
        1,
        "only the row that states a different name qualifies"
    );
}

#[test]
fn a_relation_that_reads_a_later_relation_is_rejected() {
    let arg = source(0, "arg");
    let mut grouped = group(
        1,
        "by-site",
        &arg,
        vec![column("arg", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let IrRelationOp::Group { input, .. } = &mut grouped.op else {
        panic!("the relation under test is a group");
    };
    *input = IrRelationId(1);
    let assert = assertion("calls", &grouped, "calls", AssertCardinality::AtMost(0));
    assert_eq!(
        validate_plan_ir(&plan(vec![arg, grouped], vec![assert])),
        Err(RelationalAssertionPlanError::RelationCycle {
            relation: "by-site".to_string(),
        })
    );
}

#[test]
fn cancellation_without_assertions_still_reports_cancelled() {
    let mut plan = counting_plan(AssertCardinality::Exactly(0));
    plan.assertions.clear();
    let token = brokk_bifrost_analysis::CancellationToken::new();
    token.cancel();
    let result = evaluate_plan_ir(&plan, &[], Some(&token)).unwrap();
    assert!(!result.exhaustive);
    assert!(result.violations.is_empty());
    assert_eq!(
        result.incomplete_reasons,
        vec![PolicyIncompleteReason::Cancelled]
    );
}

#[test]
fn an_unsupported_flow_capability_dominates_the_relation_envelope() {
    let rows = vec![
        flow_endpoint("endpoint-0", "plan-a", CodeQueryFlowStatus::Complete),
        flow_endpoint("endpoint-1", "plan-b", CodeQueryFlowStatus::Unsupported),
    ];
    let coverage = envelope_of_complete_query(&rows);
    assert_eq!(
        coverage.incomplete_reasons(),
        vec![PolicyIncompleteReason::CapabilityIncomplete]
    );
    assert!(matches!(
        coverage.extent(),
        super::coverage::CoverageExtent::Unsupported { .. }
    ));
}

#[test]
fn the_flow_backed_truth_table_matches_the_row_set_table() {
    let plan_exceeded = flow_counting_plan(AssertCardinality::AtMost(1));
    let plan_clean = flow_counting_plan(AssertCardinality::AtMost(5));
    for status in [
        CodeQueryFlowStatus::Complete,
        CodeQueryFlowStatus::SolverBudgetExhausted,
    ] {
        let rows = vec![
            flow_endpoint("endpoint-0", "plan-a", status),
            flow_endpoint("endpoint-1", "plan-a", status),
        ];
        let coverage = envelope_of_complete_query(&rows);

        let exceeded = evaluate(&plan_exceeded, &[("flow", &rows, coverage.clone())]);
        assert_eq!(
            verdicts(&exceeded),
            vec![("plan-a".to_string(), 2)],
            "{}",
            status.label()
        );
        assert!(exceeded.unmet_obligations.is_empty(), "{}", status.label());

        let clean = evaluate(&plan_clean, &[("flow", &rows, coverage)]);
        assert!(clean.violations.is_empty(), "{}", status.label());
        match status {
            CodeQueryFlowStatus::Complete => {
                assert!(clean.unmet_obligations.is_empty(), "{}", status.label());
                assert!(clean.exhaustive);
            }
            _ => {
                let obligation = clean
                    .unmet_obligations
                    .first()
                    .expect("an unenumerated partition blocks the clean upper bound");
                assert_eq!(
                    obligation.kind,
                    RelationalObligationKind::AbsenceRequiresExhaustiveCoverage
                );
                assert_eq!(
                    obligation
                        .partition
                        .roots()
                        .iter()
                        .map(|root| (root.family.label(), root.root.as_ref()))
                        .collect::<Vec<_>>(),
                    vec![("flow_endpoint", "plan-a")],
                    "the blocked verdict names the flow partition that blocked it"
                );
                assert!(!clean.exhaustive);
            }
        }
    }
}

#[test]
fn a_persisted_row_replays_the_coverage_the_live_row_published() {
    let rows = vec![
        flow_endpoint("endpoint-0", "plan-a", CodeQueryFlowStatus::Complete),
        flow_endpoint(
            "endpoint-1",
            "plan-b",
            CodeQueryFlowStatus::SolverBudgetExhausted,
        ),
        typestate_finding("finding", "protocol-a", true, true),
        taint_finding("taint", "sink-a", true),
        class_set_row("class-set", ClassSetStatus::Partial),
    ];
    let encoded = serde_json::to_string(&rows).expect("a unit product serializes");
    let replayed: Vec<UnitRowItem> =
        serde_json::from_str(&encoded).expect("a published unit product is readable");
    assert_eq!(
        replayed
            .iter()
            .map(|row| row.coverage.clone())
            .collect::<Vec<_>>(),
        rows.iter()
            .map(|row| row.coverage.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        envelope_of_complete_query(&replayed),
        envelope_of_complete_query(&rows)
    );
}

#[test]
fn unavailable_conversion_inputs_survive_join_without_a_definite_assertion() {
    use brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown;
    use brokk_bifrost_rql_api::structural::results::CodeQueryRowFieldUnknownReason;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowUnknownField;

    let source = |id, name: &str| {
        let schema = domain_schema(name, DetailedCodeQueryDomain::CallBinding);
        IrRelation {
            id: IrRelationId(id),
            name: name.into(),
            op: IrRelationOp::Source {
                binding: binding(name),
                schema: schema.clone(),
                undecided_selections: Vec::new(),
            },
            schema,
        }
    };
    let left = source(0, "left");
    let right = source(1, "right");
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Inner,
        vec![IrEquiKey {
            left: column("left", "conversion"),
            right: column("right", "conversion"),
        }],
    );
    let grouped = group(
        3,
        "by-site",
        &joined,
        vec![column("left", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let assertion = assertion("unknown", &grouped, "calls", AssertCardinality::Exactly(1));
    let plan = plan(vec![left, right, joined, grouped], vec![assertion]);
    let rows = (0..2)
        .map(|index| UnitRowItem {
            domain: DetailedCodeQueryDomain::CallBinding,
            path: "app.cs".into(),
            range: None,
            evidence: None,
            coverage: None,
            fields: vec![UnitRowField {
                name: "site_id".into(),
                value: UnitRowScalar::StableId(format!("site-{index}").into()),
            }],
            projected_field_names: vec![],
            unknown_fields: vec![UnitRowUnknownField {
                name: "conversion".into(),
                reason: CodeQueryRowFieldUnknownReason::CallConversion(
                    ConversionUnknown::UnresolvedSourceType,
                ),
            }],
            terminal: None,
            provenance: vec![],
            provenance_truncated: false,
        })
        .collect::<Vec<_>>();
    let result = evaluate(
        &plan,
        &[
            ("left", &rows, RelationCoverage::exhaustive()),
            ("right", &rows, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(result.work.input_rows, 4, "{result:?}");
    assert!(!result.exhaustive, "{result:?}");
    assert!(result.violations.is_empty(), "{result:?}");
    assert!(result.vacuous_assertions.is_empty(), "{result:?}");
    assert!(!result.unmet_obligations.is_empty(), "{result:?}");
    assert_eq!(
        result.incomplete_reasons,
        vec![PolicyIncompleteReason::CapabilityIncomplete],
        "{result:?}"
    );
}

fn call_shape_row_at(path: &str, site_id: &str, site_ast_id: Option<&str>) -> UnitRowItem {
    let mut fields = vec![UnitRowField {
        name: "site_id".into(),
        value: UnitRowScalar::StableId(site_id.into()),
    }];
    if let Some(ast) = site_ast_id {
        fields.push(UnitRowField {
            name: "site_ast_id".into(),
            value: UnitRowScalar::StableId(ast.into()),
        });
    }
    UnitRowItem {
        domain: DetailedCodeQueryDomain::CallShape,
        path: path.into(),
        range: None,
        evidence: None,
        coverage: None,
        fields,
        projected_field_names: Vec::new(),
        unknown_fields: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    }
}

fn binding_row_at(path: &str, id: &str, name: &str, declaring_scope_index: u64) -> UnitRowItem {
    UnitRowItem {
        domain: DetailedCodeQueryDomain::Binding,
        path: path.into(),
        range: None,
        evidence: None,
        coverage: None,
        fields: vec![
            UnitRowField {
                name: "id".into(),
                value: UnitRowScalar::StableId(id.into()),
            },
            UnitRowField {
                name: "name".into(),
                value: UnitRowScalar::String(name.into()),
            },
            UnitRowField {
                name: "declaring_scope_index".into(),
                value: UnitRowScalar::Integer(declaring_scope_index),
            },
        ],
        projected_field_names: Vec::new(),
        unknown_fields: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    }
}

fn domain_source(id: usize, name: &str, domain: DetailedCodeQueryDomain) -> IrRelation {
    let schema = domain_schema(name, domain);
    IrRelation {
        id: IrRelationId(id),
        name: name.to_owned(),
        op: IrRelationOp::Source {
            binding: RowBindingName::from_str(name).unwrap(),
            schema: schema.clone(),
            undecided_selections: Vec::new(),
        },
        schema,
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15052: row-file-scoped joins and groups must keep equal ids from different files separate"
)]
fn row_file_scoped_joins_and_groups_keep_identical_files_separate() {
    let left = domain_source(0, "left", DetailedCodeQueryDomain::CallShape);
    let right = domain_source(1, "right", DetailedCodeQueryDomain::CallShape);

    // Inner join on row-file-scoped site_id across a.py and b.py: each file
    // pairs only with itself (count=1 per file, 2 groups, not 1 group of 4).
    let inner = join(
        2,
        &left,
        &right,
        IrJoinKind::Inner,
        vec![IrEquiKey {
            left: column("left", "site_id"),
            right: column("right", "site_id"),
        }],
    );
    let grouped = group(
        3,
        "by-site",
        &inner,
        vec![column("left", "site_id")],
        vec![fold("by-site", "pairs", IrAggregateOp::Count, None)],
    );
    let exact_one = assertion("one-each", &grouped, "pairs", AssertCardinality::Exactly(1));
    let plan_inner = plan(
        vec![left.clone(), right.clone(), inner, grouped],
        vec![exact_one],
    );
    let rows = vec![
        call_shape_row_at("a.py", "same-site", Some("same-ast")),
        call_shape_row_at("b.py", "same-site", Some("same-ast")),
    ];
    let result = evaluate(
        &plan_inner,
        &[
            ("left", &rows, RelationCoverage::exhaustive()),
            ("right", &rows, RelationCoverage::exhaustive()),
        ],
    );
    assert!(result.exhaustive, "{result:?}");
    assert!(
        result.violations.is_empty(),
        "inner join must not cross-pair a.py and b.py: {result:?}"
    );

    // Anti join: b.py on the right must not remove a.py on the left.
    let anti = join(
        2,
        &left,
        &right,
        IrJoinKind::Anti,
        vec![IrEquiKey {
            left: column("left", "site_id"),
            right: column("right", "site_id"),
        }],
    );
    let anti_group = group(
        3,
        "unmatched",
        &anti,
        vec![column("left", "site_id")],
        vec![fold("unmatched", "count", IrAggregateOp::Count, None)],
    );
    let anti_assert = assertion(
        "retained",
        &anti_group,
        "count",
        AssertCardinality::Exactly(0),
    );
    let plan_anti = plan(
        vec![left.clone(), right.clone(), anti, anti_group],
        vec![anti_assert],
    );
    let left_only = vec![call_shape_row_at("a.py", "same-site", Some("same-ast"))];
    let right_other = vec![call_shape_row_at("b.py", "same-site", Some("same-ast"))];
    let anti_result = evaluate(
        &plan_anti,
        &[
            ("left", &left_only, RelationCoverage::exhaustive()),
            ("right", &right_other, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(
        anti_result.violations.len(),
        1,
        "b.py right row must not eliminate a.py left row in anti join: {anti_result:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15052: column Eq/Ne and distinct/set/ordered aggregates respect row-file scope"
)]
fn row_file_scoped_predicates_and_aggregates_distinguish_files() {
    use crate::definition::RowAggregateName;
    let left = domain_source(0, "left", DetailedCodeQueryDomain::Binding);
    let right = domain_source(1, "right", DetailedCodeQueryDomain::Binding);
    // Join on unscoped `name` so one tuple carries left (a.py) and right (b.py)
    // with equal row-file-scoped `id`.
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Inner,
        vec![IrEquiKey {
            left: column("left", "name"),
            right: column("right", "name"),
        }],
    );
    let grouped = group(
        3,
        "by-name",
        &joined,
        vec![column("left", "name")],
        vec![
            IrAggregate {
                name: RowAggregateName::from_str("eq-count").unwrap(),
                output: column("by-name", "eq-count"),
                op: IrAggregateOp::Count,
                value: None,
                sets: None,
                sequences: None,
                predicates: vec![IrPredicate::Compare {
                    left: column("left", "id"),
                    op: IrCompareOp::Eq,
                    right: IrOperand::Column(column("right", "id")),
                }],
            },
            IrAggregate {
                name: RowAggregateName::from_str("ne-count").unwrap(),
                output: column("by-name", "ne-count"),
                op: IrAggregateOp::Count,
                value: None,
                sets: None,
                sequences: None,
                predicates: vec![IrPredicate::Compare {
                    left: column("left", "id"),
                    op: IrCompareOp::Ne,
                    right: IrOperand::Column(column("right", "id")),
                }],
            },
            IrAggregate {
                name: RowAggregateName::from_str("distinct-ids").unwrap(),
                output: column("by-name", "distinct-ids"),
                op: IrAggregateOp::CountDistinct,
                value: Some(column("left", "id")),
                sets: None,
                sequences: None,
                predicates: Vec::new(),
            },
            IrAggregate {
                name: RowAggregateName::from_str("sets-eq").unwrap(),
                output: column("by-name", "sets-eq"),
                op: IrAggregateOp::SetEqual,
                value: None,
                sets: Some((column("left", "id"), column("right", "id"))),
                sequences: None,
                predicates: Vec::new(),
            },
            IrAggregate {
                name: RowAggregateName::from_str("ordered-eq").unwrap(),
                output: column("by-name", "ordered-eq"),
                op: IrAggregateOp::OrderedEqual,
                value: None,
                sets: None,
                sequences: Some(super::ir::IrOrderedSequencePair {
                    left: super::ir::IrOrderedSequence {
                        position: column("left", "declaring_scope_index"),
                        value: column("left", "id"),
                    },
                    right: super::ir::IrOrderedSequence {
                        position: column("right", "declaring_scope_index"),
                        value: column("right", "id"),
                    },
                }),
                predicates: Vec::new(),
            },
        ],
    );
    // Cross-file (a.py vs b.py): eq-count=0, ne-count=1, sets-eq=0, ordered-eq=0.
    // Distinct across (a.py, b.py) on left when both files appear on left = 2.
    let plan_cross = plan(
        vec![left.clone(), right.clone(), joined.clone(), grouped.clone()],
        vec![
            assertion(
                "eq-zero",
                &grouped,
                "eq-count",
                AssertCardinality::Exactly(0),
            ),
            assertion(
                "ne-one",
                &grouped,
                "ne-count",
                AssertCardinality::Exactly(1),
            ),
            assertion(
                "sets-diff",
                &grouped,
                "sets-eq",
                AssertCardinality::Exactly(0),
            ),
            assertion(
                "ordered-diff",
                &grouped,
                "ordered-eq",
                AssertCardinality::Exactly(0),
            ),
        ],
    );
    let a_rows = vec![binding_row_at("a.py", "bind-1", "x", 0)];
    let b_rows = vec![binding_row_at("b.py", "bind-1", "x", 0)];
    let cross = evaluate(
        &plan_cross,
        &[
            ("left", &a_rows, RelationCoverage::exhaustive()),
            ("right", &b_rows, RelationCoverage::exhaustive()),
        ],
    );
    assert!(
        cross.violations.is_empty(),
        "cross-file equal scoped ids must compare unequal: {cross:?}"
    );

    // CountDistinct over left.id when a.py and b.py share name="x" and id="bind-1" -> 2.
    let plan_distinct = plan(
        vec![left, right, joined, grouped.clone()],
        vec![assertion(
            "distinct-two",
            &grouped,
            "distinct-ids",
            AssertCardinality::Exactly(2),
        )],
    );
    let both_left = vec![
        binding_row_at("a.py", "bind-1", "x", 0),
        binding_row_at("b.py", "bind-1", "x", 0),
    ];
    let distinct = evaluate(
        &plan_distinct,
        &[
            ("left", &both_left, RelationCoverage::exhaustive()),
            ("right", &a_rows, RelationCoverage::exhaustive()),
        ],
    );
    assert!(
        distinct.violations.is_empty(),
        "CountDistinct on RowFile-scoped column must count distinct files separately: {distinct:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15052: nullable row-file-scoped None values preserve file-independent null grouping"
)]
fn nullable_row_file_scoped_none_groups_together_across_files() {
    let left = domain_source(0, "left", DetailedCodeQueryDomain::CallShape);
    let grouped = group(
        1,
        "by-ast",
        &left,
        vec![column("left", "site_ast_id")],
        vec![fold("by-ast", "rows", IrAggregateOp::Count, None)],
    );
    let plan_nulls = plan(
        vec![left, grouped.clone()],
        vec![assertion(
            "nulls-pool",
            &grouped,
            "rows",
            AssertCardinality::Exactly(2),
        )],
    );
    let rows = vec![
        call_shape_row_at("a.py", "site-a", None),
        call_shape_row_at("b.py", "site-b", None),
    ];
    let result = evaluate(
        &plan_nulls,
        &[("left", &rows, RelationCoverage::exhaustive())],
    );
    assert!(
        result.violations.is_empty(),
        "None values on a nullable RowFile column must still group together: {result:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15052: one-sided scoped OrderedEqual strips scope before duplicate-position agreement"
)]
fn ordered_equal_one_sided_scope_agrees_across_duplicate_file_positions() {
    use crate::RowAggregateName;
    use std::str::FromStr;

    let call_binding_row =
        |path: &str, site_id: &str, program_point_id: &str, pos: u64| UnitRowItem {
            domain: DetailedCodeQueryDomain::CallBinding,
            path: path.into(),
            range: None,
            evidence: None,
            coverage: None,
            fields: vec![
                UnitRowField {
                    name: "site_id".into(),
                    value: UnitRowScalar::StableId(site_id.into()),
                },
                UnitRowField {
                    name: "program_point_id".into(),
                    value: UnitRowScalar::StableId(program_point_id.into()),
                },
                UnitRowField {
                    name: "dispatch_target_count".into(),
                    value: UnitRowScalar::Integer(pos),
                },
            ],
            unknown_fields: Vec::new(),
            projected_field_names: Vec::new(),
            terminal: None,
            provenance: Vec::new(),
            provenance_truncated: false,
        };

    let left = domain_source(0, "left", DetailedCodeQueryDomain::CallBinding);
    let right = domain_source(1, "right", DetailedCodeQueryDomain::ProgramPoint);
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Inner,
        vec![IrEquiKey {
            left: column("left", "dispatch_target_count"),
            right: column("right", "event_count"),
        }],
    );
    // Left compares RowFile-scoped `site_id`; right compares PathScoped `id`.
    // Two left rows from different files share position 1 and scalar value "site-1",
    // which must agree once same_file is false and match right's id "site-1".
    let grouped = group(
        3,
        "by-pos",
        &joined,
        vec![column("right", "id")],
        vec![IrAggregate {
            name: RowAggregateName::from_str("ordered-eq").unwrap(),
            output: column("by-pos", "ordered-eq"),
            op: IrAggregateOp::OrderedEqual,
            value: None,
            sets: None,
            sequences: Some(super::ir::IrOrderedSequencePair {
                left: super::ir::IrOrderedSequence {
                    position: column("left", "dispatch_target_count"),
                    value: column("left", "site_id"),
                },
                right: super::ir::IrOrderedSequence {
                    position: column("right", "event_count"),
                    value: column("right", "id"),
                },
            }),
            predicates: Vec::new(),
        }],
    );
    let plan_ordered = plan(
        vec![left, right, joined, grouped.clone()],
        vec![assertion(
            "ordered-one-sided",
            &grouped,
            "ordered-eq",
            AssertCardinality::Exactly(1),
        )],
    );
    let left_rows = vec![
        call_binding_row("a.py", "site-1", "pp-a", 1),
        call_binding_row("b.py", "site-1", "pp-b", 1),
    ];
    let mut right_row = call_binding_row("c.py", "other", "site-1", 1);
    right_row.domain = DetailedCodeQueryDomain::ProgramPoint;
    right_row.fields = vec![
        UnitRowField {
            name: "id".into(),
            value: UnitRowScalar::StableId("site-1".into()),
        },
        UnitRowField {
            name: "event_count".into(),
            value: UnitRowScalar::Integer(1),
        },
    ];
    let right_rows = vec![right_row];
    let result = evaluate(
        &plan_ordered,
        &[
            ("left", &left_rows, RelationCoverage::exhaustive()),
            ("right", &right_rows, RelationCoverage::exhaustive()),
        ],
    );
    assert!(
        result.violations.is_empty(),
        "one-sided scoped OrderedEqual must agree across duplicate same-position rows from different files: {result:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15250: relational group contributors included tuples filtered out by aggregate :where"
)]
fn aggregate_where_filters_violation_representatives_and_primary() {
    let make_row = |id: &str, path_identity: &str| UnitRowItem {
        domain: DetailedCodeQueryDomain::CallBinding,
        path: "main.js".into(),
        range: None,
        evidence: None,
        coverage: None,
        fields: vec![
            UnitRowField {
                name: "id".into(),
                value: UnitRowScalar::StableId(id.into()),
            },
            UnitRowField {
                name: "site_id".into(),
                value: UnitRowScalar::StableId("shared-site".into()),
            },
            UnitRowField {
                name: "path_identity".into(),
                value: UnitRowScalar::String(path_identity.into()),
            },
        ],
        unknown_fields: Vec::new(),
        projected_field_names: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    };

    let checks = domain_source(0, "checks", DetailedCodeQueryDomain::CallBinding);
    let uses = domain_source(1, "uses", DetailedCodeQueryDomain::CallBinding);
    let joined = join(
        2,
        &checks,
        &uses,
        IrJoinKind::Inner,
        vec![IrEquiKey {
            left: column("checks", "site_id"),
            right: column("uses", "site_id"),
        }],
    );
    let grouped = group(
        3,
        "by-use",
        &joined,
        vec![column("uses", "id")],
        vec![IrAggregate {
            name: FromStr::from_str("unsafe-uses").unwrap(),
            output: column("by-use", "unsafe-uses"),
            op: IrAggregateOp::Count,
            value: None,
            sets: None,
            sequences: None,
            predicates: vec![IrPredicate::Compare {
                left: column("checks", "path_identity"),
                op: IrCompareOp::Eq,
                right: IrOperand::Column(column("uses", "path_identity")),
            }],
        }],
    );
    let mut plan = plan(
        vec![checks, uses, joined, grouped.clone()],
        vec![assertion(
            "by-use-unsafe-uses",
            &grouped,
            "unsafe-uses",
            AssertCardinality::Exactly(0),
        )],
    );
    // Keep max_representative_tuples tiny so non-matching tuples ahead of the
    // matching tuple would crowd out the real match if :where were not applied
    // before collecting contributors.
    plan.limits.max_representative_tuples = 2;

    let check_rows = vec![
        make_row("check-wrong-0", "/tmp/checked"),
        make_row("check-wrong-1", "/tmp/other-1"),
        make_row("check-wrong-2", "/tmp/other-2"),
        make_row("check-match", "/tmp/literal"),
    ];
    let use_rows = vec![make_row("use-literal", "/tmp/literal")];

    let evaluation = evaluate(
        &plan,
        &[
            ("checks", &check_rows, RelationCoverage::exhaustive()),
            ("uses", &use_rows, RelationCoverage::exhaustive()),
        ],
    );
    assert_eq!(evaluation.violations.len(), 1, "{evaluation:?}");
    assert_eq!(evaluation.violations[0].actual, 1);
    assert_eq!(
        evaluation.violations[0].representatives,
        vec![vec![
            RelationalViolationRow {
                binding: binding("checks"),
                row: 3,
            },
            RelationalViolationRow {
                binding: binding("uses"),
                row: 0,
            },
        ]],
        "only the :where-matching check row may appear in violation representatives"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15250: multiple aggregates in one group must keep distinct :where-filtered representatives"
)]
fn multiple_aggregates_in_one_group_keep_distinct_where_representatives() {
    let make_row = |tag: &str| UnitRowItem {
        domain: DetailedCodeQueryDomain::CallBinding,
        path: "main.js".into(),
        range: None,
        evidence: None,
        coverage: None,
        fields: vec![
            UnitRowField {
                name: "site_id".into(),
                value: UnitRowScalar::StableId("site-1".into()),
            },
            UnitRowField {
                name: "path_identity".into(),
                value: UnitRowScalar::String(tag.into()),
            },
        ],
        unknown_fields: Vec::new(),
        projected_field_names: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    };

    let rows_rel = domain_source(0, "item", DetailedCodeQueryDomain::CallBinding);
    let grouped = group(
        1,
        "by-site",
        &rows_rel,
        vec![column("item", "site_id")],
        vec![
            IrAggregate {
                name: FromStr::from_str("alpha-count").unwrap(),
                output: column("by-site", "alpha-count"),
                op: IrAggregateOp::Count,
                value: None,
                sets: None,
                sequences: None,
                predicates: vec![IrPredicate::Compare {
                    left: column("item", "path_identity"),
                    op: IrCompareOp::Eq,
                    right: IrOperand::Literal(RowLiteral::String("alpha".into())),
                }],
            },
            IrAggregate {
                name: FromStr::from_str("beta-count").unwrap(),
                output: column("by-site", "beta-count"),
                op: IrAggregateOp::Count,
                value: None,
                sets: None,
                sequences: None,
                predicates: vec![IrPredicate::Compare {
                    left: column("item", "path_identity"),
                    op: IrCompareOp::Eq,
                    right: IrOperand::Literal(RowLiteral::String("beta".into())),
                }],
            },
        ],
    );
    let plan = plan(
        vec![rows_rel, grouped.clone()],
        vec![
            assertion(
                "no-alpha",
                &grouped,
                "alpha-count",
                AssertCardinality::Exactly(0),
            ),
            assertion(
                "no-beta",
                &grouped,
                "beta-count",
                AssertCardinality::Exactly(0),
            ),
        ],
    );
    let rows = vec![make_row("alpha"), make_row("beta")];
    let evaluation = evaluate(&plan, &[("item", &rows, RelationCoverage::exhaustive())]);
    assert_eq!(evaluation.violations.len(), 2, "{evaluation:?}");
    let alpha = evaluation
        .violations
        .iter()
        .find(|v| v.assertion.as_str() == "no-alpha")
        .expect("alpha violation");
    let beta = evaluation
        .violations
        .iter()
        .find(|v| v.assertion.as_str() == "no-beta")
        .expect("beta violation");
    assert_eq!(
        alpha.representatives,
        vec![vec![RelationalViolationRow {
            binding: binding("item"),
            row: 0,
        }]]
    );
    assert_eq!(
        beta.representatives,
        vec![vec![RelationalViolationRow {
            binding: binding("item"),
            row: 1,
        }]]
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15250: empty :where fold violating an absence/minimum assertion must still retain group subject rows"
)]
fn empty_where_fold_violation_retains_group_subject_representatives() {
    let rows = vec![UnitRowItem {
        domain: DetailedCodeQueryDomain::CallBinding,
        path: "main.js".into(),
        range: None,
        evidence: None,
        coverage: None,
        fields: vec![
            UnitRowField {
                name: "site_id".into(),
                value: UnitRowScalar::StableId("site-1".into()),
            },
            UnitRowField {
                name: "path_identity".into(),
                value: UnitRowScalar::String("unmatched".into()),
            },
        ],
        unknown_fields: Vec::new(),
        projected_field_names: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    }];
    let rows_rel = domain_source(0, "item", DetailedCodeQueryDomain::CallBinding);
    let grouped = group(
        1,
        "by-site",
        &rows_rel,
        vec![column("item", "site_id")],
        vec![IrAggregate {
            name: FromStr::from_str("required-count").unwrap(),
            output: column("by-site", "required-count"),
            op: IrAggregateOp::Count,
            value: None,
            sets: None,
            sequences: None,
            predicates: vec![IrPredicate::Compare {
                left: column("item", "path_identity"),
                op: IrCompareOp::Eq,
                right: IrOperand::Literal(RowLiteral::String("expected".into())),
            }],
        }],
    );
    let plan = plan(
        vec![rows_rel, grouped.clone()],
        vec![assertion(
            "require-one",
            &grouped,
            "required-count",
            AssertCardinality::AtLeast(1),
        )],
    );
    let evaluation = evaluate(&plan, &[("item", &rows, RelationCoverage::exhaustive())]);
    assert_eq!(evaluation.violations.len(), 1, "{evaluation:?}");
    assert_eq!(evaluation.violations[0].actual, 0);
    assert_eq!(
        evaluation.violations[0].representatives,
        vec![vec![RelationalViolationRow {
            binding: binding("item"),
            row: 0,
        }]]
    );
}

#[path = "assertion_coverage_tests.rs"]
mod assertion_coverage_tests;
mod authoring_contract;

#[test]
#[hardwon(
    "#15246: a foreign unavailable row field must preserve positive count violations and global absence obligations"
)]
fn presence_only_file_witness_ignores_foreign_unknown_inputs() {
    use brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown;
    use brokk_bifrost_rql::structural::search::{
        CodeQueryRowFieldUnknownReason, UnitRowUnknownField,
    };

    for (op, cardinality) in [
        (IrAggregateOp::Count, AssertCardinality::Exactly(0)),
        (IrAggregateOp::CountDistinct, AssertCardinality::AtMost(1)),
    ] {
        let mut plan = counting_plan(cardinality);
        let IrRelationOp::Group { aggregates, .. } = &mut plan.relations[1].op else {
            unreachable!();
        };
        aggregates[0] = fold(
            "by-site",
            "calls",
            op,
            op.reads_value().then(|| column("arg", "argument_index")),
        );
        aggregates[0].predicates.push(IrPredicate::Compare {
            left: column("arg", "spread"),
            op: IrCompareOp::Eq,
            right: IrOperand::Literal(RowLiteral::Boolean(false)),
        });
        let mut rows = [
            argument("violation", "a", 0, None, false),
            argument("violation", "b", 1, None, false),
            argument("clean", "c", 0, None, true),
            argument("foreign", "d", 0, None, false),
        ];
        for row in &mut rows[..3] {
            row.path = "selected.py".into();
        }
        rows[3].path = "foreign.py".into();
        rows[3].unknown_fields.push(UnitRowUnknownField {
            name: "site_id".into(),
            reason: CodeQueryRowFieldUnknownReason::CallConversion(
                ConversionUnknown::UnresolvedSourceType,
            ),
        });
        let evidence = rows.iter().map(file_row_evidence).collect::<Vec<_>>();
        let name = binding("arg");
        let evaluate = |rows, evidence| {
            let inputs = [RelationalInput {
                binding: &name,
                rows,
                coverage: RelationCoverage::exhaustive(),
            }];
            let file_inputs = std::collections::HashMap::from([(
                name.as_str(),
                FilePartitionedInput {
                    owner_gaps: None,
                    evidence,
                    coverage: None,
                },
            )]);
            evaluate_plan_ir_with_file_inputs(&plan, &inputs, None, Some(&file_inputs)).unwrap()
        };
        let whole = evaluate(&rows[..], &evidence[..]);
        let selected = evaluate(&rows[..3], &evidence[..3]);
        assert_eq!(whole.violations, selected.violations);
        let [violation] = &whole.violations[..] else {
            panic!("expected exactly one violation: {whole:?}");
        };
        assert_eq!(
            violation.certainty,
            crate::finding::FindingCertainty::Definite
        );
        assert_eq!(violation.actual, 2);
        assert!(!whole.exhaustive);
        assert!(whole.unmet_obligations.iter().any(|obligation| {
            obligation.kind == RelationalObligationKind::AbsenceRequiresExhaustiveCoverage
                && obligation.key == [Some(RowScalar::StableId("clean".into()))]
        }));
        assert!(selected.exhaustive);
    }
}

#[test]
#[hardwon("#15246: Option III IR must reject composed Group -> Filter -> Group plans")]
fn presence_only_ir_rejects_composed_nested_groups() {
    let mut arg = source(0, "arg");
    if let IrRelationOp::Source { schema, .. } = &mut arg.op {
        schema.source_file_keys.insert(
            column("arg", "site_id"),
            super::ir::FileKeyProof {
                identity: super::ir::OwnFileIdentity::RowFile,
                non_null: true,
            },
        );
    }
    let inner = group(
        1,
        "by-site",
        &arg,
        vec![column("arg", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let filtered = filter(2, "filtered", &inner, Vec::new());
    let outer = group(
        3,
        "outer-group",
        &filtered,
        vec![column("arg", "site_id")],
        vec![fold("outer-group", "groups", IrAggregateOp::Count, None)],
    );
    let nested = plan(
        vec![arg.clone(), inner.clone(), filtered, outer.clone()],
        vec![assertion(
            "outer-check",
            &outer,
            "groups",
            AssertCardinality::Exactly(0),
        )],
    );
    assert!(!nested.is_presence_only_monotone());

    let mut single = plan(
        vec![arg, inner.clone()],
        vec![assertion(
            "inner-check",
            &inner,
            "calls",
            AssertCardinality::Exactly(0),
        )],
    );
    assert!(single.is_presence_only_monotone());
    single.relations.push(source(2, "unused"));
    assert!(single.is_presence_only_monotone());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15244: matching wide Cartesian rows exhausted bytes before the join row count"
)]
fn cartesian_join_cuts_at_execution_bytes() {
    let site = "wide".repeat(1024);
    let rows = (0..8)
        .map(|index| argument(&site, &format!("arg-{index}"), index, None, false))
        .collect::<Vec<_>>();
    let plan = join_plan(IrJoinKind::Inner, AssertCardinality::AtLeast(64));
    let left = binding("arg");
    let right = binding("other");
    let inputs = [&left, &right].map(|binding| RelationalInput {
        binding,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    });
    let budget =
        brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::new(96 * 1024, None);
    let result = super::evaluate_plan_ir_with_budget(&plan, &inputs, None, budget.clone()).unwrap();
    assert_eq!(result.work.input_rows, 16, "both sources fit");
    assert!(result.work.join_key_probes > 0, "the index fits");
    assert!(!result.limit_exceeded && !result.exhaustive);
    assert_eq!(
        result.incomplete_reasons,
        vec![PolicyIncompleteReason::ExecutionMemoryBudget]
    );
    assert!(result.memory_budget_refused);
    assert!(result.work.materialized_rows < 16 + 64);
    assert!(result.violations.is_empty());
    assert!(!result.unmet_obligations.is_empty());
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15244: set-fold scratch can exceed the byte grant while the source and output fit"
)]
fn set_group_fold_cuts_at_execution_bytes() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

    let src = source(0, "arg");
    let mut equal = fold("folded", "equal", IrAggregateOp::SetEqual, None);
    let id_column = column("arg", "id");
    equal.sets = Some((id_column.clone(), id_column));
    let grouped = group(
        1,
        "folded",
        &src,
        vec![column("arg", "site_id")],
        vec![equal],
    );
    let check = assertion("set-match", &grouped, "equal", AssertCardinality::AtMost(0));
    let plan = plan(vec![src, grouped], vec![check]);
    let id = "wide".repeat(2048);
    let rows = std::iter::once(argument("a-small", "first", 0, None, false))
        .chain((0..16).map(|index| argument("b-wide", &format!("{id}{index}"), index, None, false)))
        .collect::<Vec<_>>();
    let arg = binding("arg");
    let inputs = [RelationalInput {
        binding: &arg,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    let complete = super::evaluate_plan_ir(&plan, &inputs, None).unwrap();
    assert!(complete.exhaustive);
    assert_eq!(complete.violations.len(), 2);

    let budget = ExecutionMemoryBudget::new(160 * 1024, None);
    let result = super::evaluate_plan_ir_with_budget(&plan, &inputs, None, budget.clone()).unwrap();
    assert_eq!(
        result.work.materialized_rows, 18,
        "the source and one complete group fit"
    );
    assert_eq!(result.work.produced_groups, 2, "group indexing fits");
    assert!(!result.limit_exceeded && !result.exhaustive);
    assert_eq!(
        result.incomplete_reasons,
        vec![PolicyIncompleteReason::ExecutionMemoryBudget]
    );
    assert!(result.memory_budget_refused);
    assert!(result.violations.is_empty());
    assert_eq!(result.unmet_obligations.len(), 1);
    drop(result);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15244: an anti join cannot witness absence after a source or right-index byte cut"
)]
fn anti_join_never_witnesses_absence_after_a_byte_cut() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let arg = source(0, "arg");
    let other = source(1, "other");
    let filtered = filter(
        2,
        "named",
        &other,
        vec![IrPredicate::IsNull {
            column: column("other", "name"),
            negated: true,
        }],
    );
    let anti = join(
        3,
        &arg,
        &filtered,
        IrJoinKind::Anti,
        vec![IrEquiKey {
            left: column("arg", "site_id"),
            right: column("other", "site_id"),
        }],
    );
    let grouped = group(
        4,
        "by-site",
        &anti,
        vec![column("arg", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let assertion = assertion("anti", &grouped, "calls", AssertCardinality::AtMost(0));
    let source_cut_plan = plan(vec![arg, other, filtered, anti, grouped], vec![assertion]);
    let left = binding("arg");
    let right = binding("other");
    let large_name = "wide".repeat(1024);
    let left_rows = [argument("site", "arg", 0, None, false)];
    let right_rows = [argument("site", "other", 0, Some(&large_name), false)];
    let inputs = [(&left, &left_rows[..]), (&right, &right_rows[..])].map(|(binding, rows)| {
        RelationalInput {
            binding,
            rows,
            coverage: RelationCoverage::exhaustive(),
        }
    });
    let budget = ExecutionMemoryBudget::new(2048, None);
    let result =
        super::evaluate_plan_ir_with_budget(&source_cut_plan, &inputs, None, budget.clone())
            .unwrap();
    assert!(result.memory_budget_refused && !result.limit_exceeded && !result.exhaustive);
    assert!(result.violations.is_empty());
    assert_eq!(
        result.unmet_obligations[0].kind,
        RelationalObligationKind::VerdictRequiresWitnessedRows
    );
    assert_eq!(budget.local_live_bytes(), 0);

    let wide_site = "wide".repeat(1024);
    let right_rows = [
        argument("miss", "first", 0, None, false),
        argument(&wide_site, "second", 0, None, false),
    ];
    let left_rows = [argument(&wide_site, "arg", 0, None, false)];
    let inputs = [(&left, &left_rows[..]), (&right, &right_rows[..])].map(|(binding, rows)| {
        RelationalInput {
            binding,
            rows,
            coverage: RelationCoverage::exhaustive(),
        }
    });
    let budget = ExecutionMemoryBudget::new(11 * 1024, None);
    let result = super::evaluate_plan_ir_with_budget(
        &join_plan(IrJoinKind::Anti, AssertCardinality::AtMost(0)),
        &inputs,
        None,
        budget.clone(),
    )
    .unwrap();
    assert_eq!(
        result.work.materialized_rows, 3,
        "both sources fit and join emits no rows"
    );
    assert_eq!(
        result.work.join_key_probes, 0,
        "the join aborts before probing"
    );
    assert!(result.memory_budget_refused && !result.limit_exceeded && !result.exhaustive);
    assert!(result.violations.is_empty());
    assert!(!result.unmet_obligations.is_empty());
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15244: non-monotone folds can exceed an upper bound only in the truncated view"
)]
fn truncated_non_monotone_folds_need_exhaustive_coverage() {
    let src = source(0, "arg");
    let mut equal = fold("folded", "same", IrAggregateOp::OrderedEqual, None);
    equal.sequences = Some(super::ir::IrOrderedSequencePair {
        left: super::ir::IrOrderedSequence {
            position: column("arg", "argument_index"),
            value: column("arg", "id"),
        },
        right: super::ir::IrOrderedSequence {
            position: column("arg", "argument_index"),
            value: column("arg", "group_id"),
        },
    });
    let grouped = group(
        1,
        "folded",
        &src,
        vec![column("arg", "site_id")],
        vec![
            equal,
            fold(
                "folded",
                "smallest",
                IrAggregateOp::Min,
                Some(column("arg", "argument_index")),
            ),
            fold(
                "folded",
                "spread",
                IrAggregateOp::All,
                Some(column("arg", "spread")),
            ),
        ],
    );
    let checks = [("same", 0), ("smallest", 1), ("spread", 0)]
        .map(|(name, max)| assertion(name, &grouped, name, AssertCardinality::AtMost(max)));
    let mut plan = plan(vec![src, grouped], checks.to_vec());
    let rows = [
        argument("site", "site-group", 2, None, true),
        argument("site", "other", 0, None, false),
    ];
    let incomplete = RelationCoverage::row_budget();
    let observed = evaluate(
        &plan,
        &[("arg", &rows[..1], RelationCoverage::exhaustive())],
    );
    assert_eq!(
        observed.violations.len(),
        3,
        "the observed values exceed all bounds"
    );
    assert!(
        evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())])
            .violations
            .is_empty()
    );
    let result = evaluate(&plan, &[("arg", &rows[..1], incomplete)]);
    assert!(result.violations.is_empty());
    assert_eq!(result.unmet_obligations.len(), 3);
    assert!(
        result
            .unmet_obligations
            .iter()
            .all(|obligation| obligation.kind
                == RelationalObligationKind::AbsenceRequiresExhaustiveCoverage)
    );
    plan.limits.max_source_rows = 1;
    let cut = evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())]);
    assert!(cut.limit_exceeded && cut.violations.is_empty());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15244: a filter over an incomplete group cannot witness the predicate's membership"
)]
fn filtering_truncated_groups_does_not_witness_rows() {
    let src = source(0, "arg");
    let initial = group(
        1,
        "initial",
        &src,
        vec![column("arg", "site_id")],
        vec![fold("initial", "count", IrAggregateOp::Count, None)],
    );
    let selected = filter(
        2,
        "small",
        &initial,
        vec![IrPredicate::Compare {
            left: column("initial", "count"),
            op: IrCompareOp::Lt,
            right: IrOperand::Literal(RowLiteral::Integer(2)),
        }],
    );
    let final_group = group(
        3,
        "final",
        &selected,
        vec![column("arg", "site_id")],
        vec![fold("final", "count", IrAggregateOp::Count, None)],
    );
    let check = assertion("small", &final_group, "count", AssertCardinality::AtMost(0));
    let mut plan = plan(vec![src, initial, selected, final_group], vec![check]);
    let rows = two_rows_at_one_site();
    assert!(
        evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())])
            .violations
            .is_empty()
    );
    plan.limits.max_source_rows = 1;
    let cut = evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())]);
    assert!(cut.limit_exceeded && cut.violations.is_empty());
    assert_eq!(
        cut.unmet_obligations[0].kind,
        RelationalObligationKind::VerdictRequiresWitnessedRows
    );
}

fn file_system_race_demand_plan(two_sided: bool) -> RelationalPlanIr {
    let checks = domain_source(0, "checks", DetailedCodeQueryDomain::CallBinding);
    let uses = domain_source(1, "uses", DetailedCodeQueryDomain::CallBinding);
    let reaches = domain_source(2, "reaches", DetailedCodeQueryDomain::ControlRelation);
    let source = IrEquiKey {
        left: column("checks", "program_point_id"),
        right: column("reaches", "source_id"),
    };
    let target = IrEquiKey {
        left: column("reaches", "target_id"),
        right: column("uses", "program_point_id"),
    };
    let path = IrEquiKey {
        left: column("checks", "path_identity"),
        right: column("uses", "path_identity"),
    };
    let (first, last, predicate) = if two_sided {
        let first = join(3, &checks, &reaches, IrJoinKind::Inner, vec![source]);
        let last = join(4, &first, &uses, IrJoinKind::Inner, vec![target]);
        (first, last, path)
    } else {
        let first = join(3, &checks, &uses, IrJoinKind::Inner, vec![path]);
        let last = join(4, &first, &reaches, IrJoinKind::Inner, vec![source]);
        (first, last, target)
    };
    let mut count = fold("by-use", "races", IrAggregateOp::Count, None);
    count.predicates.push(IrPredicate::Compare {
        left: predicate.left,
        op: IrCompareOp::Eq,
        right: IrOperand::Column(predicate.right),
    });
    let grouped = group(5, "by-use", &last, vec![column("uses", "id")], vec![count]);
    let assertion = assertion("race", &grouped, "races", AssertCardinality::Exactly(0));
    plan(
        vec![checks, uses, reaches, first, last, grouped],
        vec![assertion],
    )
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15414: both file-system-race join chains qualify without pushing aggregate predicates"
)]
fn control_reaches_demand_uses_only_mandatory_inner_join_equalities() {
    use super::ControlReachesPlan;
    use brokk_bifrost_rql_api::query::CodeQuery;
    use brokk_bifrost_rql_api::query::QueryStep;

    let procedure = "(procedure-of (language javascript (function :name \"subject\")))";
    let query = |kind| {
        CodeQuery::from_source(&format!(
            "(control-relations :relation [{kind}] {procedure})"
        ))
        .unwrap()
    };
    let queries = [query("reaches"), query("reaches"), query("reaches")];
    for two_sided in [false, true] {
        let ir = file_system_race_demand_plan(two_sided);
        validate_plan_ir(&ir).unwrap();
        let demand = ControlReachesPlan::admit(&ir, &queries).unwrap();
        assert_eq!(demand.binding, 2);
        assert_eq!(demand.source.binding, 0);
        assert_eq!(demand.source.field, "program_point_id");
        assert_eq!(
            demand.target.as_ref().map(|target| target.binding),
            two_sided.then_some(1)
        );

        for kind in [IrJoinKind::Left, IrJoinKind::Semi, IrJoinKind::Anti] {
            let mut non_inner = ir.clone();
            let IrRelationOp::Join { kind: authored, .. } = &mut non_inner.relations[3].op else {
                unreachable!()
            };
            *authored = kind;
            assert!(ControlReachesPlan::admit(&non_inner, &queries).is_none());
        }

        let mut duplicate = ir.clone();
        duplicate.relations.push(domain_source(
            6,
            "reaches",
            DetailedCodeQueryDomain::ControlRelation,
        ));
        assert!(ControlReachesPlan::admit(&duplicate, &queries).is_none());
        let mut branched = ir.clone();
        branched
            .relations
            .push(filter(6, "unused-observer", &ir.relations[2], vec![]));
        assert!(ControlReachesPlan::admit(&branched, &queries).is_none());

        let mut changed = queries.clone();
        if two_sided {
            changed[2] = CodeQuery::from_source(&format!(
                "(control-relations :relation [reaches] (intersect {procedure} {procedure}))"
            ))
            .unwrap();
            assert_eq!(ControlReachesPlan::admit(&ir, &changed), Some(demand));
        }
        changed[2] = query("dominates");
        assert!(ControlReachesPlan::admit(&ir, &changed).is_none());
        changed[2] = query("reaches");
        changed[2].limit -= 1;
        assert!(ControlReachesPlan::admit(&ir, &changed).is_none());
        changed[2] = query("reaches");
        for suffix in [QueryStep::Filter(vec![]), QueryStep::Project(vec![])] {
            changed[2] = query("reaches");
            changed[2].plan.steps.push(suffix);
            assert!(ControlReachesPlan::admit(&ir, &changed).is_none());
        }
        let mut limited = ir;
        limited.limits.max_expanded_rows = 1;
        assert!(ControlReachesPlan::admit(&limited, &queries).is_none());
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15414: endpoint deduplication does not deduplicate sibling tuples or reorder witnesses"
)]
fn guarded_reaches_preserves_findings_multiplicity_and_witness_order() {
    let call = |id: &str, point: &str, path: &str| {
        let mut row = argument("site", id, 0, None, false);
        row.domain = DetailedCodeQueryDomain::CallBinding;
        row.path = path.into();
        row.fields = vec![
            UnitRowField {
                name: "id".into(),
                value: UnitRowScalar::StableId(id.into()),
            },
            UnitRowField {
                name: "program_point_id".into(),
                value: UnitRowScalar::StableId(point.into()),
            },
            UnitRowField {
                name: "path_identity".into(),
                value: UnitRowScalar::String("same-file-handle".into()),
            },
        ];
        row
    };
    let edge = |id: &str, source: &str, target: &str, path: &str| {
        let mut row = call(id, source, path);
        row.domain = DetailedCodeQueryDomain::ControlRelation;
        row.fields.truncate(1);
        for (name, value) in [("source_id", source), ("target_id", target)] {
            row.fields.push(UnitRowField {
                name: name.into(),
                value: UnitRowScalar::StableId(value.into()),
            });
        }
        row
    };
    let checks = [call("c1", "s", "app.js"), call("c2", "s", "app.js")];
    let uses = [call("u1", "t", "app.js"), call("u2", "t", "app.js")];
    let all = [
        edge("other-start", "q", "t", "app.js"),
        edge("race-1", "s", "t", "app.js"),
        edge("other-target", "s", "r", "app.js"),
        edge(
            "distinct-wire-id-other-file",
            "foreign-s",
            "foreign-t",
            "other.js",
        ),
        edge("race-2", "s", "t", "app.js"),
    ];
    for two_sided in [false, true] {
        let ir = file_system_race_demand_plan(two_sided);
        let restricted: Vec<_> = if two_sided {
            vec![all[1].clone(), all[4].clone()]
        } else {
            vec![all[1].clone(), all[2].clone(), all[4].clone()]
        };
        let signature = |edges: &[UnitRowItem]| {
            let evaluated = evaluate(
                &ir,
                &[
                    ("checks", &checks, RelationCoverage::exhaustive()),
                    ("uses", &uses, RelationCoverage::exhaustive()),
                    ("reaches", edges, RelationCoverage::exhaustive()),
                ],
            );
            assert!(evaluated.exhaustive);
            evaluated.violations.into_iter().map(|violation| {
                let witnesses = violation.representatives.into_iter().map(|tuple| {
                    tuple.into_iter().map(|row| {
                        let input: &[UnitRowItem] = match row.binding.as_str() {
                            "checks" => &checks,
                            "uses" => &uses,
                            "reaches" => edges,
                            name => panic!("unexpected binding {name}"),
                        };
                        let Some(brokk_bifrost_rql_api::structural::results::CodeQueryRowScalarRef::StableId(id)) =
                            input[row.row].field("id").unwrap() else { panic!("missing id") };
                        id.to_owned()
                    }).collect::<Vec<_>>()
                }).collect::<Vec<_>>();
                (violation.key, violation.actual, witnesses)
            }).collect::<Vec<_>>()
        };
        let full = signature(&all);
        assert_eq!(full.len(), 2);
        assert!(
            full.iter()
                .all(|(_, count, witnesses)| *count == 4 && witnesses.len() == 4)
        );
        assert_eq!(signature(&restricted), full);
    }
}

#[test]
fn recursion_bound_requires_explicit_binding_projection() {
    use crate::definition::{PolicyAnalysis, RqlpDocument};
    use crate::source::{PolicySourceIdentity, parse_rqlp_source};

    let build = |query: &str| {
        let source = format!(
            r#"(policy :schema-version 1 :id "test.recursion-bound-schema" :name "Schema" :message "M" :severity warning
          :analysis (analysis :type assertion
            (bind :name calls :query (rql {query}))
            (group :name by-site :by (calls.site_id)
              (aggregate :name matches :op count :where ((calls.self_recursion_bound eq proven))))
            (assert :group by-site :value matches :cardinality (exactly 0))))"#
        );
        let document = parse_rqlp_source(&source, PolicySourceIdentity::new("test.rqlp"))
            .map_err(|error| format!("{error:?}"))?;
        let RqlpDocument::Policy { definition } = document.into_document() else {
            panic!("policy")
        };
        let PolicyAnalysis::Assertion { spec } = definition.analysis else {
            panic!("assertion")
        };
        super::lower::lower_relational_assertion_plan(&spec.relational.unwrap())
            .map_err(|error| format!("{error:?}"))
    };
    let unprojected = "(call-sites-from (enclosing-decl (function)))";
    let rejected =
        build(unprojected).expect_err("an unprojected row does not emit the demand-only field");
    assert!(
        format!("{rejected:?}").contains("self_recursion_bound"),
        "{rejected:?}"
    );
    let projected = "(project :columns (site_id self_recursion_bound) (call-sites-from (enclosing-decl (function))))";
    let accepted = build(projected).expect("an explicit projection supplies the predicate field");
    validate_plan_ir(&accepted).unwrap();
    let filtered = brokk_bifrost_rql_api::query::CodeQuery::from_sexp(
        "(filter :where ((self_recursion_bound eq unknown)) (call-sites-from (enclosing-decl (function))))",
    ).expect("an explicit filter can read the demand-only field");
    assert!(
        !filtered
            .validate_row_fields()
            .unwrap()
            .1
            .iter()
            .any(|(name, _)| name == "self_recursion_bound")
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16266: independent row and memory stops collapsed into one reason"
)]
fn independent_row_and_memory_refusals() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let rows = vec![
        argument("one", "a", 0, None, false),
        argument("two", "b", 1, None, false),
    ];
    let arg = binding("arg");
    let inputs = [RelationalInput {
        binding: &arg,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    let mut plan = counting_plan(AssertCardinality::AtMost(0));
    plan.limits.max_source_rows = 1;
    let row = super::evaluate_plan_ir(&plan, &inputs, None).unwrap();
    assert!(row.limit_exceeded);
    assert_eq!(
        row.incomplete_reasons,
        vec![PolicyIncompleteReason::PipelineRowBudget]
    );
    let both = super::evaluate_plan_ir_with_budget(
        &plan,
        &inputs,
        None,
        ExecutionMemoryBudget::new(1, None),
    )
    .unwrap();
    assert!(both.limit_exceeded && both.memory_budget_refused && !both.exhaustive);
    assert_eq!(both.work.input_rows, 1);
    assert!(
        both.incomplete_reasons
            .contains(&PolicyIncompleteReason::PipelineRowBudget)
    );
    assert!(
        both.incomplete_reasons
            .contains(&PolicyIncompleteReason::ExecutionMemoryBudget)
    );
    assert_eq!(both.incomplete_reasons.len(), 2);
    plan.limits.max_source_rows = 2;
    let memory = super::evaluate_plan_ir_with_budget(
        &plan,
        &inputs,
        None,
        ExecutionMemoryBudget::new(1, None),
    )
    .unwrap();
    assert!(memory.memory_budget_refused && !memory.exhaustive && !memory.limit_exceeded);
    assert_eq!(memory.work.input_rows, 1);
    assert_eq!(
        memory.incomplete_reasons,
        vec![PolicyIncompleteReason::ExecutionMemoryBudget]
    );
}

#[test]
fn missed_row_anchor_requires_an_own_file_key_even_for_present_cross_file_ids() {
    use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryResultDetail};

    for (domain, query, key, expected) in [
        (
            DetailedCodeQueryDomain::Guard,
            "(guards-of (procedure-of (language rust (function))))",
            "procedure_id",
            true,
        ),
        (
            DetailedCodeQueryDomain::Guard,
            "(guards-of (procedure-of (language rust (function))))",
            "point_id",
            true,
        ),
        (
            DetailedCodeQueryDomain::CallBinding,
            "(call-bindings (call-shape (language typescript (call))))",
            "semantic_target_id",
            false,
        ),
    ] {
        let input = domain_source(0, "rows", domain);
        let present = filter(
            1,
            "present",
            &input,
            vec![IrPredicate::IsNull {
                column: column("rows", key),
                negated: true,
            }],
        );
        let grouped = group(
            2,
            "by-key",
            &present,
            vec![column("rows", key)],
            vec![fold("by-key", "count", IrAggregateOp::Count, None)],
        );
        let claim = assertion("count", &grouped, "count", AssertCardinality::Exactly(0));
        let mut ir = plan(vec![input, present, grouped], vec![claim]);
        let mut query = CodeQuery::from_sexp(query).unwrap();
        query.result_detail = CodeQueryResultDetail::Full;
        super::lower::prove_prepared_relational_source_keys(&mut ir, [("rows", &query)]);
        assert_eq!(
            ir.anchors_missed_findings_at_missed_rows(),
            expected,
            "{domain:?}.{key}"
        );
    }
}

#[test]
fn presence_only_ir_requires_file_isolation_and_pre_group_inner_joins() {
    use super::ir::{FileKeyProof, OwnFileIdentity};
    let mut left = source(0, "left");
    let mut right = source(1, "right");
    for (rel, name) in [(&mut left, "left"), (&mut right, "right")] {
        let IrRelationOp::Source { schema, .. } = &mut rel.op else {
            unreachable!()
        };
        schema.source_file_keys.insert(
            column(name, "site_id"),
            FileKeyProof {
                identity: OwnFileIdentity::ProgramPointWireId,
                non_null: true,
            },
        );
    }
    let edge = || {
        vec![IrEquiKey {
            left: column("left", "site_id"),
            right: column("right", "site_id"),
        }]
    };
    let make = |kind, on| {
        let joined = join(2, &left, &right, kind, on);
        let grouped = group(
            3,
            "by-site",
            &joined,
            vec![column("left", "site_id")],
            vec![fold("by-site", "n", IrAggregateOp::Count, None)],
        );
        plan(
            vec![left.clone(), right.clone(), joined, grouped.clone()],
            vec![assertion(
                "check",
                &grouped,
                "n",
                AssertCardinality::Exactly(0),
            )],
        )
    };
    assert!(make(IrJoinKind::Inner, edge()).is_presence_only_monotone());
    assert!(!make(IrJoinKind::Inner, Vec::new()).is_presence_only_monotone());
    for kind in [IrJoinKind::Left, IrJoinKind::Semi, IrJoinKind::Anti] {
        assert!(!make(kind, edge()).is_presence_only_monotone());
    }
    let grouped = group(
        2,
        "first",
        &left,
        vec![column("left", "site_id")],
        vec![fold("first", "n", IrAggregateOp::Count, None)],
    );
    let joined = join(3, &grouped, &right, IrJoinKind::Inner, edge());
    let final_group = group(
        4,
        "last",
        &joined,
        vec![column("left", "site_id")],
        vec![fold("last", "n", IrAggregateOp::Count, None)],
    );
    let post = plan(
        vec![left, right, grouped, joined, final_group.clone()],
        vec![assertion(
            "check",
            &final_group,
            "n",
            AssertCardinality::Exactly(0),
        )],
    );
    assert!(!post.is_presence_only_monotone());
}

#[test]
fn nullable_program_point_inner_join_preserves_incomplete_coverage() {
    let left = domain_source(0, "site", DetailedCodeQueryDomain::CallBinding);
    let right = domain_source(1, "reach", DetailedCodeQueryDomain::ControlRelation);
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Inner,
        vec![IrEquiKey {
            left: column("site", "program_point_id"),
            right: column("reach", "source_id"),
        }],
    );
    let grouped = group(
        3,
        "by-site",
        &joined,
        vec![column("site", "id")],
        vec![fold("by-site", "n", IrAggregateOp::Count, None)],
    );
    let plan = plan(
        vec![left, right, joined, grouped.clone()],
        vec![assertion(
            "check",
            &grouped,
            "n",
            AssertCardinality::Exactly(0),
        )],
    );
    let mut call = binding_row_at("one.js", "call", "check", 0);
    call.domain = DetailedCodeQueryDomain::CallBinding;
    call.fields.retain(|f| f.name.as_ref() == "id"); // No program_point_id: the production wire lookup was incomplete.
    let mut relation = binding_row_at("one.js", "relation", "check", 0);
    relation.domain = DetailedCodeQueryDomain::ControlRelation;
    relation.fields = vec![UnitRowField {
        name: "source_id".into(),
        value: UnitRowScalar::StableId("point".into()),
    }];
    let result = evaluate(
        &plan,
        &[
            (
                "site",
                &[call],
                RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]),
            ),
            ("reach", &[relation], RelationCoverage::exhaustive()),
        ],
    );
    assert!(result.violations.is_empty());
    assert!(
        !result.exhaustive,
        "a null key with a producer gap must not yield a clean result: {result:#?}"
    );
    assert!(!result.unmet_obligations.is_empty(), "{result:#?}");
}

#[test]
#[hardwon("#20974: terminal groups must not charge unused may reasons excluded by :where")]
fn terminal_group_does_not_charge_excluded_may_reasons() {
    use crate::definition::RowLiteral;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let arg = source(0, "arg");
    let mut agg = fold("by-site", "calls", IrAggregateOp::Count, None);
    agg.predicates.push(IrPredicate::Compare {
        left: column("arg", "argument_index"),
        op: IrCompareOp::Eq,
        right: IrOperand::Literal(RowLiteral::Integer(0)),
    });
    let grouped = group(
        1,
        "by-site",
        &arg,
        vec![column("arg", "site_id")],
        vec![agg],
    );
    let check = assertion("one-call", &grouped, "calls", AssertCardinality::AtMost(0));
    let filtered = plan(vec![arg, grouped], vec![check]);
    let mut rows = vec![argument("same-site", "wanted", 0, None, false)];
    for index in 1..=24 {
        let mut excluded = argument(
            "same-site",
            &format!("excluded-{index}"),
            index,
            None,
            false,
        );
        excluded.fields.push(UnitRowField {
            name: "certainty".into(),
            value: UnitRowScalar::ConstrainedEnum("possible".into()),
        });
        excluded.fields.push(UnitRowField {
            name: "reason".into(),
            value: UnitRowScalar::String(format!("{}-{index}", "x".repeat(4096)).into()),
        });
        rows.push(excluded);
    }
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    // 24 excluded 4 KiB reasons live in the source relation (~108 KiB);
    // cloning them into unused group-wide tuple.may_reasons would add ~98 KiB
    // and exceed 160 KiB.
    let result = super::evaluate_plan_ir_with_budget(
        &filtered,
        &inputs,
        None,
        ExecutionMemoryBudget::new(160 * 1024, None),
    )
    .unwrap();
    assert!(
        result.exhaustive && !result.memory_budget_refused,
        "{result:?}"
    );
    assert_eq!(result.violations.len(), 1, "{result:?}");
    assert_eq!(
        result.violations[0].certainty,
        crate::finding::FindingCertainty::Definite
    );
    assert!(result.unmet_obligations.is_empty(), "{result:?}");
}

#[test]
#[hardwon("#20974: a second definite fold must not retain the first fold's scratch")]
fn mixed_count_distinct_lower_bound_fits_tight_budget() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let mut plan = counting_plan(AssertCardinality::AtMost(0));
    let IrRelationOp::Group { aggregates, .. } = &mut plan.relations[1].op else {
        unreachable!();
    };
    aggregates[0] = fold(
        "by-site",
        "calls",
        IrAggregateOp::CountDistinct,
        Some(column("arg", "argument_index")),
    );
    let rows = (0..256)
        .map(|index| {
            let mut row = argument("same-site", &format!("id-{index}"), index, None, false);
            if index >= 128 {
                row.fields.push(UnitRowField {
                    name: "certainty".into(),
                    value: UnitRowScalar::ConstrainedEnum("possible".into()),
                });
                row.fields.push(UnitRowField {
                    name: "reason".into(),
                    value: UnitRowScalar::String("uncertain".into()),
                });
            }
            row
        })
        .collect::<Vec<_>>();
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    // All-definite withholding performs one fold with the same zero-byte markers.
    let definite_rows = (0..256)
        .map(|index| argument("same-site", &format!("id-{index}"), index, None, false))
        .collect::<Vec<_>>();
    let definite_inputs = [RelationalInput {
        binding: &name,
        rows: &definite_rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    let control_budget = ExecutionMemoryBudget::new(64 * 1024 * 1024, None);
    let control = super::evaluate_plan_ir_with_owner_inputs(
        &plan,
        &definite_inputs,
        None,
        std::sync::Arc::clone(&control_budget),
        None,
        None,
        MayEvidencePolicy::WithholdAsObligation,
    )
    .unwrap();
    assert!(
        control.exhaustive && !control.memory_budget_refused,
        "{control:?}"
    );
    let single_fold_peak = control_budget.local_peak_bytes();
    let second_fold_set_bytes =
        128 * (std::mem::size_of::<(Option<RowScalar>, Option<std::sync::Arc<str>>)>() + 32);
    // Allow bounded headroom for definite contributor rows (capped at
    // max_representative_tuples), strictly less than keeping both distinct
    // sets live simultaneously.
    let independent_limit = single_fold_peak + second_fold_set_bytes / 2;
    assert!(independent_limit < single_fold_peak + second_fold_set_bytes);
    let budget = ExecutionMemoryBudget::new(independent_limit, None);
    let result =
        super::evaluate_plan_ir_with_budget(&plan, &inputs, None, std::sync::Arc::clone(&budget))
            .unwrap();
    assert!(
        result.exhaustive && !result.memory_budget_refused,
        "{result:?}"
    );
    assert!(budget.local_peak_bytes() <= independent_limit);
    assert_eq!(result.violations.len(), 1, "{result:?}");
    assert!(result.violations[0].is_lower_bound);
    assert_eq!(result.violations[0].actual, 128);
}

#[test]
#[hardwon(
    "#20974: aggregate values above u32::MAX must compare consistently across certainty paths"
)]
fn max_aggregate_above_u32_max_agrees_across_certainty_paths_and_replay() {
    let arg = source(0, "arg");
    let grouped = group(
        1,
        "by-site",
        &arg,
        vec![column("arg", "site_id")],
        vec![fold(
            "by-site",
            "max_arg",
            IrAggregateOp::Max,
            Some(column("arg", "argument_index")),
        )],
    );
    let check = assertion(
        "max-check",
        &grouped,
        "max_arg",
        AssertCardinality::AtMost(u32::MAX),
    );
    let max_plan = plan(vec![arg, grouped], vec![check]);
    let arg_with_value = |id: &str, value: u64| {
        let mut row = argument("same-site", id, 0, None, false);
        let field = row
            .fields
            .iter_mut()
            .find(|field| field.name.as_ref() == "argument_index")
            .expect("argument row carries argument_index");
        field.value = UnitRowScalar::Integer(value);
        row
    };
    let above_max = u64::from(u32::MAX) + 1;
    let definite_above = arg_with_value("big", above_max);
    let mut may_small = arg_with_value("small", 1);
    may_small.fields.push(UnitRowField {
        name: "certainty".into(),
        value: UnitRowScalar::ConstrainedEnum("possible".into()),
    });
    may_small.fields.push(UnitRowField {
        name: "reason".into(),
        value: UnitRowScalar::String("uncertain".into()),
    });

    // Definite-only rows exceeding u32::MAX must violate AtMost(u32::MAX).
    let definite_only_rows = vec![definite_above.clone()];
    let definite_only = evaluate_with_may_evidence(
        &max_plan,
        &[("arg", &definite_only_rows, RelationCoverage::exhaustive())],
        MayEvidencePolicy::WithholdAsObligation,
    );
    assert_eq!(definite_only.violations.len(), 1, "{definite_only:?}");
    assert_eq!(definite_only.violations[0].actual, above_max);
    assert!(!definite_only.violations[0].is_lower_bound);
    assert_eq!(
        definite_only.violations[0].certainty,
        crate::finding::FindingCertainty::Definite
    );

    // Adding an unchanged may row must agree across both abstain and treat-may-as-finding.
    let mixed_rows = vec![definite_above, may_small];
    let withheld = evaluate_with_may_evidence(
        &max_plan,
        &[("arg", &mixed_rows, RelationCoverage::exhaustive())],
        MayEvidencePolicy::WithholdAsObligation,
    );
    assert_eq!(withheld.violations.len(), 1, "{withheld:?}");
    assert_eq!(withheld.violations[0].actual, above_max);
    assert!(withheld.violations[0].is_lower_bound);
    assert_eq!(
        withheld.violations[0].certainty,
        crate::finding::FindingCertainty::Definite
    );

    let published = evaluate_with_may_evidence(
        &max_plan,
        &[("arg", &mixed_rows, RelationCoverage::exhaustive())],
        MayEvidencePolicy::PublishAsPossible,
    );
    assert_eq!(published.violations.len(), 1, "{published:?}");
    assert_eq!(published.violations[0].actual, above_max);
    assert!(!published.violations[0].is_lower_bound);
    assert!(matches!(
        published.violations[0].certainty,
        crate::finding::FindingCertainty::Possible { .. }
    ));

    for (rows, policy) in [
        (&definite_only_rows, MayEvidencePolicy::WithholdAsObligation),
        (&mixed_rows, MayEvidencePolicy::WithholdAsObligation),
        (&mixed_rows, MayEvidencePolicy::PublishAsPossible),
    ] {
        let replayed = replay_candidate_ir_with_may_evidence(
            &max_plan,
            ReplayInput {
                rows: rows.clone(),
                coverage: RelationCoverage::exhaustive(),
            },
            &[0],
            &mut |_, _| {
                Ok(ReplayInput {
                    rows: rows.clone(),
                    coverage: RelationCoverage::exhaustive(),
                })
            },
            None,
            policy,
        )
        .expect("replay concludes");
        assert_eq!(
            replayed.outcome,
            crate::explain::ExplanationOutcome::Satisfied,
            "{policy:?}: {replayed:?}"
        );
    }

    // Boundary: u32::MAX itself satisfies AtMost(u32::MAX) in both eval and replay.
    let at_max_rows = vec![arg_with_value("exact", u64::from(u32::MAX))];
    let at_max = evaluate_with_may_evidence(
        &max_plan,
        &[("arg", &at_max_rows, RelationCoverage::exhaustive())],
        MayEvidencePolicy::WithholdAsObligation,
    );
    assert!(at_max.violations.is_empty(), "{at_max:?}");
    let replayed_at_max = replay_candidate_ir_with_may_evidence(
        &max_plan,
        ReplayInput {
            rows: at_max_rows.clone(),
            coverage: RelationCoverage::exhaustive(),
        },
        &[0],
        &mut |_, _| {
            Ok(ReplayInput {
                rows: at_max_rows.clone(),
                coverage: RelationCoverage::exhaustive(),
            })
        },
        None,
        MayEvidencePolicy::WithholdAsObligation,
    )
    .expect("replay concludes");
    assert_eq!(
        replayed_at_max.outcome,
        crate::explain::ExplanationOutcome::Failed,
        "{replayed_at_max:?}"
    );
}

#[test]
#[hardwon("#20974: unasserted aggregates must not charge certainty evidence against tight budgets")]
fn terminal_group_does_not_charge_unasserted_aggregate_may_reasons() {
    use crate::definition::RowLiteral;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let arg = source(0, "arg");
    let mut asserted_agg = fold("by-site", "wanted_calls", IrAggregateOp::Count, None);
    asserted_agg.predicates.push(IrPredicate::Compare {
        left: column("arg", "argument_index"),
        op: IrCompareOp::Eq,
        right: IrOperand::Literal(RowLiteral::Integer(0)),
    });
    let unasserted_agg = fold("by-site", "all_calls", IrAggregateOp::Count, None);
    let grouped = group(
        1,
        "by-site",
        &arg,
        vec![column("arg", "site_id")],
        vec![asserted_agg, unasserted_agg],
    );
    let check = assertion(
        "one-call",
        &grouped,
        "wanted_calls",
        AssertCardinality::AtMost(0),
    );
    let multi_agg_plan = plan(vec![arg, grouped], vec![check]);
    let mut rows = vec![argument("same-site", "wanted", 0, None, false)];
    for index in 1..=24 {
        let mut excluded = argument(
            "same-site",
            &format!("excluded-{index}"),
            index,
            None,
            false,
        );
        excluded.fields.push(UnitRowField {
            name: "certainty".into(),
            value: UnitRowScalar::ConstrainedEnum("possible".into()),
        });
        excluded.fields.push(UnitRowField {
            name: "reason".into(),
            value: UnitRowScalar::String(format!("{}-{index}", "x".repeat(4096)).into()),
        });
        rows.push(excluded);
    }
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    // 24 distinct 4 KiB may reasons match `all_calls` (unasserted); charging
    // them into AggregateEvidence would add ~98 KiB and exceed 160 KiB.
    let result = super::evaluate_plan_ir_with_budget(
        &multi_agg_plan,
        &inputs,
        None,
        ExecutionMemoryBudget::new(160 * 1024, None),
    )
    .unwrap();
    assert!(
        result.exhaustive && !result.memory_budget_refused,
        "{result:?}"
    );
    assert_eq!(result.violations.len(), 1, "{result:?}");
    assert_eq!(
        result.violations[0].certainty,
        crate::finding::FindingCertainty::Definite
    );
    assert!(result.unmet_obligations.is_empty(), "{result:?}");
}

#[test]
#[hardwon("#20974: overlapping possible aggregates share reason payloads")]
fn publish_possible_overlapping_asserted_aggregates_share_reasons_and_preserve_sorted_output() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let source_rel = source(0, "arg");
    let mut first = fold("by-site", "first", IrAggregateOp::Count, None);
    let mut second = fold("by-site", "second", IrAggregateOp::Count, None);
    let mut third = fold("by-site", "third", IrAggregateOp::Count, None);
    let fourth = fold("by-site", "fourth", IrAggregateOp::Count, None);
    for (aggregate, excluded) in [(&mut first, 0), (&mut second, 2), (&mut third, 1)] {
        aggregate.predicates.push(IrPredicate::Compare {
            left: column("arg", "argument_index"),
            op: IrCompareOp::Ne,
            right: IrOperand::Literal(RowLiteral::Integer(excluded)),
        });
    }
    let grouped = group(
        1,
        "by-site",
        &source_rel,
        vec![column("arg", "site_id")],
        vec![first, second, third, fourth],
    );
    let checks = vec![
        assertion("first", &grouped, "first", AssertCardinality::AtMost(0)),
        assertion("second", &grouped, "second", AssertCardinality::AtMost(0)),
        assertion("third", &grouped, "third", AssertCardinality::AtMost(100)),
        assertion("fourth", &grouped, "fourth", AssertCardinality::AtMost(100)),
    ];
    let plan = plan(vec![source_rel, grouped], checks);
    let rows = (0..24)
        .map(|index| {
            let mut row = argument("same-site", &format!("row-{index}"), index % 3, None, false);
            row.fields.push(UnitRowField {
                name: "certainty".into(),
                value: UnitRowScalar::ConstrainedEnum("possible".into()),
            });
            row.fields.push(UnitRowField {
                name: "reason".into(),
                value: UnitRowScalar::String(format!("{index:02}{}", "x".repeat(2990)).into()),
            });
            row
        })
        .collect::<Vec<_>>();
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    // 24 distinct ~3 KiB shared reasons (~73 KiB) plus owned copies for the two
    // violating assertions (~96 KiB) fit within 192 KiB; cloning reason strings
    // into all four overlapping asserted aggregates would exceed 280 KiB.
    let result = super::evaluate_plan_ir_with_owner_inputs(
        &plan,
        &inputs,
        None,
        ExecutionMemoryBudget::new(192 * 1024, None),
        None,
        None,
        MayEvidencePolicy::PublishAsPossible,
    )
    .unwrap();
    assert!(
        result.exhaustive && !result.memory_budget_refused,
        "{result:?}"
    );
    assert_eq!(result.violations.len(), 2, "{result:?}");
    for (violation, excluded) in result.violations.iter().zip([0, 2]) {
        let expected = (0..24)
            .filter(|index| index % 3 != excluded)
            .map(|index| crate::finding::CertaintyReason::MayEvidence {
                reason: format!("{index:02}{}", "x".repeat(2990)),
            })
            .collect::<Vec<_>>();
        assert_eq!(
            violation.certainty,
            crate::finding::FindingCertainty::Possible { reasons: expected }
        );
    }
}

#[test]
#[hardwon("#20974: withholding must not retain unreferenced may reason text")]
fn withhold_definite_lower_bound_is_invariant_to_unreferenced_may_reason_text_length() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let source_rel = source(0, "arg");
    let grouped = group(
        1,
        "by-site",
        &source_rel,
        vec![column("arg", "site_id")],
        vec![
            fold("by-site", "first", IrAggregateOp::Count, None),
            fold("by-site", "second", IrAggregateOp::Count, None),
        ],
    );
    let checks = vec![
        assertion("first", &grouped, "first", AssertCardinality::AtMost(0)),
        assertion("second", &grouped, "second", AssertCardinality::AtMost(0)),
    ];
    let plan = plan(vec![source_rel, grouped], checks);
    let run = |len: usize| {
        let mut rows = vec![argument("same-site", "definite", 0, None, false)];
        for index in 0..24 {
            let mut row = argument("same-site", &format!("may-{index}"), index + 1, None, false);
            row.fields.push(UnitRowField {
                name: "certainty".into(),
                value: UnitRowScalar::ConstrainedEnum("possible".into()),
            });
            row.fields.push(UnitRowField {
                name: "reason".into(),
                value: UnitRowScalar::String(format!("{index:02}{}", "x".repeat(len - 2)).into()),
            });
            rows.push(row);
        }
        let name = binding("arg");
        let inputs = [RelationalInput {
            binding: &name,
            rows: &rows,
            coverage: RelationCoverage::exhaustive(),
        }];
        let budget = ExecutionMemoryBudget::new(64 * 1024, None);
        let result = super::evaluate_plan_ir_with_owner_inputs(
            &plan,
            &inputs,
            None,
            std::sync::Arc::clone(&budget),
            None,
            None,
            MayEvidencePolicy::WithholdAsObligation,
        )
        .unwrap();
        assert!(
            result.exhaustive && !result.memory_budget_refused,
            "{result:?}"
        );
        assert_eq!(result.violations.len(), 2);
        assert!(result.violations.iter().all(|v| v.is_lower_bound
            && v.actual == 1
            && v.certainty == crate::finding::FindingCertainty::Definite));
        (result.violations, budget.local_peak_bytes())
    };
    assert_eq!(run(16), run(3000));
}

#[test]
#[hardwon("#20974: at-least lower bounds do not need violation representatives")]
fn at_least_definite_lower_bound_skips_unused_representatives_under_tight_budget() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let mut rows = (0..128)
        .map(|index| argument("same-site", &format!("row-{index}"), index, None, false))
        .collect::<Vec<_>>();
    for index in 0..24 {
        let mut row = argument(
            "same-site",
            &format!("may-{index}"),
            index + 128,
            None,
            false,
        );
        row.fields.push(UnitRowField {
            name: "certainty".into(),
            value: UnitRowScalar::ConstrainedEnum("possible".into()),
        });
        rows.push(row);
    }
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    let make_plan = |cardinality| {
        let mut p = counting_plan(cardinality);
        p.limits.max_representative_tuples = 128;
        p
    };
    let at_least = make_plan(AssertCardinality::AtLeast(1));
    let at_most = make_plan(AssertCardinality::AtMost(0));
    let control_budget = ExecutionMemoryBudget::new(16 * 1024 * 1024, None);
    let control = super::evaluate_plan_ir_with_budget(
        &at_least,
        &inputs,
        None,
        std::sync::Arc::clone(&control_budget),
    )
    .unwrap();
    assert!(
        control.exhaustive && control.violations.is_empty() && control.unmet_obligations.is_empty(),
        "{control:?}"
    );
    let limit = control_budget.local_peak_bytes();
    let bounded = super::evaluate_plan_ir_with_budget(
        &at_least,
        &inputs,
        None,
        ExecutionMemoryBudget::new(limit, None),
    )
    .unwrap();
    assert!(
        bounded.exhaustive && bounded.violations.is_empty() && bounded.unmet_obligations.is_empty(),
        "{bounded:?}"
    );
    let needs_rows = super::evaluate_plan_ir_with_budget(
        &at_most,
        &inputs,
        None,
        ExecutionMemoryBudget::new(limit, None),
    )
    .unwrap();
    assert!(
        needs_rows.memory_budget_refused && !needs_rows.exhaustive,
        "{needs_rows:?}"
    );
}

#[test]
#[hardwon("#20974: possible violation reason copies must obey the execution memory budget")]
fn publish_possible_join_fanout_budgets_owned_violation_reason_copies() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    let may_side = source(0, "may_side");
    let fanout = source(1, "fanout");
    let joined = join(
        2,
        &may_side,
        &fanout,
        IrJoinKind::Inner,
        vec![IrEquiKey {
            left: column("may_side", "site_id"),
            right: column("fanout", "site_id"),
        }],
    );
    let grouped = group(
        3,
        "by-fanout",
        &joined,
        vec![column("fanout", "argument_index")],
        vec![fold("by-fanout", "calls", IrAggregateOp::Count, None)],
    );
    let check = assertion("no-fanout", &grouped, "calls", AssertCardinality::AtMost(0));
    let fanout_plan = plan(vec![may_side, fanout, joined, grouped], vec![check]);

    let mut may_row = argument("shared", "may-0", 0, None, false);
    may_row.fields.push(UnitRowField {
        name: "certainty".into(),
        value: UnitRowScalar::ConstrainedEnum("possible".into()),
    });
    may_row.fields.push(UnitRowField {
        name: "reason".into(),
        value: UnitRowScalar::String("r".repeat(4096).into()),
    });
    let may_rows = [may_row];
    let fanout_rows = (0..32)
        .map(|index| argument("shared", &format!("fan-{index}"), index, None, false))
        .collect::<Vec<_>>();
    let may_binding = binding("may_side");
    let fanout_binding = binding("fanout");
    let inputs = [
        RelationalInput {
            binding: &may_binding,
            rows: &may_rows,
            coverage: RelationCoverage::exhaustive(),
        },
        RelationalInput {
            binding: &fanout_binding,
            rows: &fanout_rows,
            coverage: RelationCoverage::exhaustive(),
        },
    ];

    // One 4 KiB shared reason fans out to 32 groups (~132 KiB of owned copies
    // in violations). A 64 KiB execution budget comfortably holds the join and
    // groups, then refuses excess possible violation copies cleanly.
    let tight_budget = ExecutionMemoryBudget::new(64 * 1024, None);
    let tight = super::evaluate_plan_ir_with_owner_inputs(
        &fanout_plan,
        &inputs,
        None,
        std::sync::Arc::clone(&tight_budget),
        None,
        None,
        MayEvidencePolicy::PublishAsPossible,
    )
    .unwrap();
    assert!(
        tight.memory_budget_refused && !tight.exhaustive,
        "{tight:?}"
    );
    assert!(
        tight
            .incomplete_reasons
            .contains(&PolicyIncompleteReason::ExecutionMemoryBudget),
        "{tight:?}"
    );
    assert!(
        !tight.violations.is_empty() && tight.violations.len() < 32,
        "{tight:?}"
    );
    assert_eq!(
        tight.violations.len() + tight.unmet_obligations.len(),
        32,
        "{tight:?}"
    );
    assert!(
        tight.unmet_obligations.iter().all(|obligation| {
            !obligation.withheld_may_evidence
                && obligation.reasons == vec![PolicyIncompleteReason::ExecutionMemoryBudget]
        }),
        "{tight:?}"
    );
    assert!(tight_budget.local_peak_bytes() <= 64 * 1024);
    let expected_live_bytes: usize = tight
        .violations
        .iter()
        .map(|violation| match &violation.certainty {
            crate::finding::FindingCertainty::Possible { reasons } => reasons
                .iter()
                .map(crate::retained::RetainedSize::retained_size)
                .sum::<usize>(),
            crate::finding::FindingCertainty::Definite => 0,
        })
        .sum();
    assert_eq!(tight_budget.local_live_bytes(), expected_live_bytes);
    drop(tight);
    assert_eq!(tight_budget.local_live_bytes(), 0);

    let full_budget = ExecutionMemoryBudget::new(256 * 1024, None);
    let full = super::evaluate_plan_ir_with_owner_inputs(
        &fanout_plan,
        &inputs,
        None,
        std::sync::Arc::clone(&full_budget),
        None,
        None,
        MayEvidencePolicy::PublishAsPossible,
    )
    .unwrap();
    assert!(full.exhaustive && !full.memory_budget_refused, "{full:?}");
    assert_eq!(full.violations.len(), 32, "{full:?}");
    assert!(full.unmet_obligations.is_empty(), "{full:?}");
    assert!(full_budget.local_live_bytes() > 0);
    drop(full);
    assert_eq!(full_budget.local_live_bytes(), 0);
}

#[test]
fn declared_violation_preserves_certainty_and_replay_mixed_may() {
    use brokk_bifrost_policy_api::PolicyObligationCertainty;
    let mut rows = two_rows_at_one_site();
    let mut may = argument("site", "third", 2, None, false);
    may.fields.push(UnitRowField {
        name: "certainty".into(),
        value: UnitRowScalar::ConstrainedEnum("possible".into()),
    });
    may.fields.push(UnitRowField {
        name: "reason".into(),
        value: UnitRowScalar::String("alternative".into()),
    });
    rows.push(may);
    let mut plan = counting_plan(AssertCardinality::AtMost(1));
    plan.assertions[0].declared_inconclusive = Some("cannot check module".to_owned());
    let result = evaluate(&plan, &[("arg", &rows, RelationCoverage::exhaustive())]);
    assert!(result.violations.is_empty());
    assert_eq!(result.unmet_obligations.len(), 1);
    assert_eq!(
        result.unmet_obligations[0].kind,
        RelationalObligationKind::DeclaredInconclusive
    );
    assert_eq!(
        result.unmet_obligations[0].declared_certainty,
        Some(PolicyObligationCertainty::Definite)
    );
    let replay = replay_candidate_ir(
        &plan,
        ReplayInput {
            rows: rows.clone(),
            coverage: RelationCoverage::exhaustive(),
        },
        &[0],
        &mut |_, _| {
            Ok(ReplayInput {
                rows: rows.clone(),
                coverage: RelationCoverage::exhaustive(),
            })
        },
        None,
    )
    .unwrap();
    assert_eq!(replay.outcome, crate::explain::ExplanationOutcome::Unknown);
    assert!(replay.observations.iter().any(|obs| {
        obs.reasons
            .contains(&PolicyIncompleteReason::DeclaredInconclusive)
            && obs.actual.contains("cannot check module")
    }));
    assert!(replay.observations.iter().all(|obs| {
        !obs.reasons
            .contains(&PolicyIncompleteReason::CapabilityIncomplete)
    }));

    let may_only = &rows[2..];
    plan.assertions[0].cardinality = AssertCardinality::AtMost(0);
    let possible = evaluate_with_may_evidence(
        &plan,
        &[("arg", may_only, RelationCoverage::exhaustive())],
        MayEvidencePolicy::PublishAsPossible,
    );
    assert!(possible.violations.is_empty());
    assert_eq!(
        possible.unmet_obligations[0].declared_certainty,
        Some(PolicyObligationCertainty::Possible)
    );
    let withheld = evaluate_with_may_evidence(
        &plan,
        &[("arg", may_only, RelationCoverage::exhaustive())],
        MayEvidencePolicy::WithholdAsObligation,
    );
    assert_eq!(
        withheld.unmet_obligations[0].kind,
        RelationalObligationKind::VerdictRequiresWitnessedRows
    );
}

#[test]
#[hardwon("#21535: file coverage gaps must share global payloads and account their lifetimes")]
fn witness_gap_memo_matches_file_coverage_and_releases_reservations() {
    use super::eval::WitnessGapMemo;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;

    let mut files = FilePartitionedCoverage::from_query(
        &[],
        &[],
        &CodeQueryCompletion::Complete,
        false,
        &GapReceipt::NoGap,
        &[],
    );
    files.restrict(
        None,
        RelationCoverage::incomplete(vec![PolicyIncompleteReason::PartialDiscovery]),
    );
    files.restrict(Some(Arc::from("local.py")), RelationCoverage::row_budget());
    for index in 0..100 {
        files.restrict(
            Some(Arc::from(format!("local-{index}.py"))),
            RelationCoverage::row_budget(),
        );
    }
    let budget = ExecutionMemoryBudget::new(1 << 20, None);
    let mut memo = WitnessGapMemo::new(&budget);
    let shared = memo.effective(&files, Some("missing.py"), None).unwrap();
    for index in 0..1000 {
        let path = format!("missing-{index}.py");
        let gap = memo.effective(&files, Some(&path), None).unwrap();
        assert!(Arc::ptr_eq(&shared, &gap));
        assert_eq!(&**gap, &files.effective_for_file(Some(&path)));
    }
    assert_eq!(memo.locals.len(), 0);
    let local_shared = memo.effective(&files, Some("local.py"), None).unwrap();
    for index in 0..100 {
        let path = format!("local-{index}.py");
        let same = memo.effective(&files, Some(&path), None).unwrap();
        assert!(Arc::ptr_eq(&local_shared, &same));
        assert_eq!(&**same, &files.effective_for_file(Some(&path)));
    }
    assert_eq!(memo.locals.len(), 1);
    assert_eq!(memo.pairs.len(), 0);
    for file in [Some("local.py"), Some("missing.py"), None] {
        let gap = memo.effective(&files, file, None).unwrap();
        assert_eq!(&**gap, &files.effective_for_file(file));
    }
    assert_eq!(memo.pairs.len(), 0);
    let first = memo.effective(&files, Some("local.py"), None).unwrap();
    let second = memo.effective(&files, Some("local.py"), None).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    let merged = memo
        .meet(Some(shared.clone()), Some(first.clone()))
        .unwrap()
        .unwrap();
    let repeated = memo
        .meet(Some(first.clone()), Some(shared.clone()))
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&merged, &repeated));
    drop(memo);
    assert!(budget.local_live_bytes() > 0);
    drop((shared, local_shared, first, second, merged, repeated));
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[hardwon("#21535: dominated witness gap meets allocated copies and memo entries")]
fn witness_gap_memo_reuses_dominating_operand_without_pair_entry() {
    use super::coverage::{CoveragePartition, CoverageRoot};
    use super::eval::WitnessGapMemo;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;

    let budget = ExecutionMemoryBudget::new(4096, None);
    let mut memo = WitnessGapMemo::new(&budget);
    let unsupported = memo
        .allocate(RelationCoverage::unsupported_row_set())
        .unwrap();
    for reverse in [false, true] {
        for index in 0..32 {
            let partition = CoveragePartition::of_root(CoverageRoot {
                family: DetailedCodeQueryDomain::CallBinding,
                root: format!("owner-{index}").into_boxed_str(),
            });
            let incomplete = memo
                .allocate(
                    RelationCoverage::incomplete(vec![PolicyIncompleteReason::Cancelled])
                        .in_partition(partition),
                )
                .unwrap();
            let gap = if reverse {
                memo.meet(Some(incomplete), Some(Arc::clone(&unsupported)))
            } else {
                memo.meet(Some(Arc::clone(&unsupported)), Some(incomplete))
            }
            .unwrap()
            .unwrap();
            assert!(Arc::ptr_eq(&gap, &unsupported));
        }
    }
    assert!(memo.pairs.is_empty());
    assert!(budget.local_peak_bytes() <= 4096);
    drop(memo);
    drop(unsupported);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[hardwon("#21535: dominating file coverages allocated redundant effective gaps")]
fn witness_gap_memo_effective_reuses_dominating_global_without_local_entry() {
    use super::coverage::{CoveragePartition, CoverageRoot};
    use super::eval::WitnessGapMemo;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;

    let mut files = FilePartitionedCoverage::from_query(
        &[],
        &[],
        &CodeQueryCompletion::Complete,
        false,
        &GapReceipt::NoGap,
        &[],
    );
    files.restrict(None, RelationCoverage::unsupported_row_set());
    for index in 0..32 {
        let partition = CoveragePartition::of_root(CoverageRoot {
            family: DetailedCodeQueryDomain::CallBinding,
            root: format!("owner-{index}").into_boxed_str(),
        });
        files.restrict(
            Some(Arc::from(format!("{index}.py"))),
            RelationCoverage::row_budget().in_partition(partition),
        );
    }
    let budget = ExecutionMemoryBudget::new(64 * 1024, None);
    let mut memo = WitnessGapMemo::new(&budget);
    let global = memo.effective(&files, Some("missing.py"), None).unwrap();
    for index in 0..32 {
        let gap = memo
            .effective(&files, Some(&format!("{index}.py")), None)
            .unwrap();
        assert!(Arc::ptr_eq(&gap, &global));
    }
    assert!(memo.locals.is_empty());
    assert!(memo.pairs.is_empty());

    let mut local_files = FilePartitionedCoverage::from_query(
        &[],
        &[],
        &CodeQueryCompletion::Complete,
        false,
        &GapReceipt::NoGap,
        &[],
    );
    local_files.restrict(None, RelationCoverage::row_budget());
    local_files.restrict(
        Some(Arc::from("local.py")),
        RelationCoverage::unsupported_row_set(),
    );
    let mut local_memo = WitnessGapMemo::new(&budget);
    let local = local_memo
        .effective(&local_files, Some("local.py"), None)
        .unwrap();
    let repeated = local_memo
        .effective(&local_files, Some("local.py"), None)
        .unwrap();
    assert!(Arc::ptr_eq(&local, &repeated));
    assert_eq!(&**local, &local_files.effective_for_file(Some("local.py")));
    assert_eq!(local_memo.locals.len(), 1);
    assert!(local_memo.pairs.is_empty());
    drop((memo, local_memo, global, local, repeated));
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[hardwon("#21535: a late dominating witness gap did not release fold intermediates")]
fn witness_gap_fold_reuses_dominating_arc_in_reverse_order() {
    use super::coverage::{CoveragePartition, CoverageRoot};
    use super::eval::{GapInput, WitnessGapMemo};
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;

    let budget = ExecutionMemoryBudget::new(4096, None);
    let memo = WitnessGapMemo::new(&budget);
    let unsupported = memo
        .allocate(RelationCoverage::unsupported_row_set())
        .unwrap();
    let unsupported_bytes = budget.local_live_bytes();
    let make = |name: &str, reason| {
        memo.allocate(RelationCoverage::incomplete(vec![reason]).in_partition(
            CoveragePartition::of_root(CoverageRoot {
                family: DetailedCodeQueryDomain::CallBinding,
                root: name.into(),
            }),
        ))
        .unwrap()
    };
    let first = make("first", PolicyIncompleteReason::Cancelled);
    let second = make("second", PolicyIncompleteReason::PipelineRowBudget);
    let folded = memo
        .fold_uncached(
            None,
            [
                Some(GapInput::Shared(&first)),
                Some(GapInput::Shared(&second)),
                Some(GapInput::Shared(&unsupported)),
            ],
            None,
        )
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&folded, &unsupported));
    drop((first, second, memo));
    assert_eq!(budget.local_live_bytes(), unsupported_bytes);
    drop((folded, unsupported));
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[hardwon("#21535: unsound groups allocated identical extra gaps independently")]
fn evaluate_group_shares_extra_gap_across_unsound_groups() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;

    let mut plan = counting_plan(AssertCardinality::Exactly(0));
    plan.limits.max_values_per_group = 1;
    validate_plan_ir(&plan).unwrap();
    let rows = (0..96)
        .flat_map(|index| {
            (0..2).map(move |duplicate| {
                argument(
                    &format!("site-{index}"),
                    &format!("arg-{duplicate}"),
                    duplicate,
                    None,
                    false,
                )
            })
        })
        .collect::<Vec<_>>();
    let name = binding("arg");
    let inputs = [RelationalInput {
        binding: &name,
        rows: &rows,
        coverage: RelationCoverage::exhaustive(),
    }];
    let baseline_budget = ExecutionMemoryBudget::unlimited();
    let baseline =
        super::evaluate_plan_ir_with_budget(&plan, &inputs, None, Arc::clone(&baseline_budget))
            .unwrap();
    assert_eq!(baseline.work.produced_groups, 96);
    assert_eq!(baseline.unmet_obligations.len(), 64);
    let baseline_peak = baseline_budget.local_peak_bytes();
    drop(baseline);
    assert_eq!(baseline_budget.local_live_bytes(), 0);

    let evidence = rows.iter().map(file_row_evidence).collect::<Vec<_>>();
    let file_coverage = FilePartitionedCoverage::from_query(
        &rows,
        &evidence,
        &CodeQueryCompletion::Complete,
        false,
        &GapReceipt::NoGap,
        &[],
    );
    let file_inputs = std::collections::HashMap::from([(
        name.as_str(),
        FilePartitionedInput {
            evidence: &evidence,
            owner_gaps: None,
            coverage: Some(file_coverage),
        },
    )]);
    let tight = ExecutionMemoryBudget::new(baseline_peak + 2048, None);
    let result = super::eval::evaluate_plan_ir_with_budget_and_file_inputs(
        &plan,
        &inputs,
        None,
        Arc::clone(&tight),
        Some(&file_inputs),
    )
    .unwrap();
    assert_eq!(result.work.produced_groups, 96);
    assert_eq!(result.unmet_obligations.len(), 64);
    assert!(!result.memory_budget_refused, "{result:?}");
    assert!(tight.local_peak_bytes() <= baseline_peak + 2048);
    drop(result);
    assert_eq!(tight.local_live_bytes(), 0);
}

#[test]
#[hardwon("#21535: distinct witness gaps must be refused when their retained bytes exceed budget")]
fn witness_gap_payload_budget_refusal_releases_every_reservation() {
    use super::coverage::{CoveragePartition, CoverageRoot};
    use super::eval::WitnessGapMemo;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

    let budget = ExecutionMemoryBudget::new(512, None);
    let memo = WitnessGapMemo::new(&budget);
    let mut gaps = Vec::new();
    for index in 0..100 {
        let partition = CoveragePartition::of_root(CoverageRoot {
            family: DetailedCodeQueryDomain::CallBinding,
            root: format!("file-{index}-{}", "x".repeat(100)).into_boxed_str(),
        });
        let coverage = RelationCoverage::row_budget().in_partition(partition);
        match memo.allocate(coverage) {
            Ok(gap) => gaps.push(gap),
            Err(_) => break,
        }
    }
    assert!(!gaps.is_empty());
    assert!(gaps.len() < 100);
    assert!(budget.local_live_bytes() > 0);
    drop(memo);
    drop(gaps);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[hardwon(
    "#21535: unknown-file witness gap folding must honor cancellation and release its reservations"
)]
fn witness_gap_unknown_file_fold_is_cancellable() {
    use super::eval::{WitnessGapError, WitnessGapMemo};
    use brokk_bifrost_analysis::CancellationToken;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;

    let mut files = FilePartitionedCoverage::from_query(
        &[],
        &[],
        &CodeQueryCompletion::Complete,
        false,
        &GapReceipt::NoGap,
        &[],
    );
    for index in 0..30 {
        files.restrict(
            Some(Arc::from(format!("{index}.py"))),
            RelationCoverage::row_budget(),
        );
    }
    let budget = ExecutionMemoryBudget::new(1 << 20, None);
    let mut memo = WitnessGapMemo::new(&budget);
    let cancellation = CancellationToken::cancel_after_checks_for_test(5);
    assert!(matches!(
        memo.effective(&files, None, Some(&cancellation)),
        Err(WitnessGapError::Cancelled)
    ));
    drop(memo);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[hardwon("#21535: distinct joined witness gaps must stop at the execution memory budget")]
fn joined_distinct_witness_gaps_refuse_tight_budget() {
    use super::coverage::{CoveragePartition, CoverageRoot};
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;
    let left = source(0, "left");
    let right = source(1, "right");
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Anti,
        vec![IrEquiKey {
            left: column("left", "site_id"),
            right: column("right", "site_id"),
        }],
    );
    let grouped = group(
        3,
        "by-site",
        &joined,
        vec![column("left", "site_id")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let claim = assertion("no-calls", &grouped, "calls", AssertCardinality::Exactly(0));
    let plan = plan(vec![left, right, joined, grouped], vec![claim]);
    let rows = (0..40)
        .map(|index| {
            let mut row = argument(
                &format!("site-{index}"),
                &format!("arg-{index}"),
                0,
                None,
                false,
            );
            row.path = format!("file-{index}.py").into();
            row
        })
        .collect::<Vec<_>>();
    let evidence = rows.iter().map(file_row_evidence).collect::<Vec<_>>();
    let names = [binding("left"), binding("right")];
    let inputs = [
        RelationalInput {
            binding: &names[0],
            rows: &rows,
            coverage: RelationCoverage::exhaustive(),
        },
        RelationalInput {
            binding: &names[1],
            rows: &[],
            coverage: RelationCoverage::exhaustive(),
        },
    ];
    let mut right_coverage = FilePartitionedCoverage::from_query(
        &[],
        &[],
        &CodeQueryCompletion::Complete,
        false,
        &GapReceipt::NoGap,
        &[],
    );
    for (index, row) in rows.iter().enumerate() {
        let partition = CoveragePartition::of_root(CoverageRoot {
            family: DetailedCodeQueryDomain::CallBinding,
            root: format!("owner-{index}-{}", "x".repeat(512)).into_boxed_str(),
        });
        right_coverage.restrict(
            Some(Arc::from(row.path.as_ref())),
            RelationCoverage::row_budget().in_partition(partition),
        );
    }
    let file_inputs = std::collections::HashMap::from([
        (
            names[0].as_str(),
            FilePartitionedInput {
                evidence: &evidence,
                owner_gaps: None,
                coverage: Some(FilePartitionedCoverage::from_query(
                    &rows,
                    &evidence,
                    &CodeQueryCompletion::Complete,
                    false,
                    &GapReceipt::NoGap,
                    &[],
                )),
            },
        ),
        (
            names[1].as_str(),
            FilePartitionedInput {
                evidence: &[],
                owner_gaps: None,
                coverage: Some(right_coverage),
            },
        ),
    ]);
    let open = ExecutionMemoryBudget::unlimited();
    let result = super::eval::evaluate_plan_ir_with_budget_and_file_inputs(
        &plan,
        &inputs,
        None,
        Arc::clone(&open),
        Some(&file_inputs),
    )
    .unwrap();
    assert!(!result.memory_budget_refused);
    assert!(result.work.join_key_probes > 0);
    let peak = open.local_peak_bytes();
    drop(result);
    assert_eq!(open.local_live_bytes(), 0);
    let mut found_join_refusal = false;
    for percent in 1..100 {
        let tight = ExecutionMemoryBudget::new(peak.saturating_mul(percent) / 100, None);
        let result = super::eval::evaluate_plan_ir_with_budget_and_file_inputs(
            &plan,
            &inputs,
            None,
            Arc::clone(&tight),
            Some(&file_inputs),
        )
        .unwrap();
        if result.memory_budget_refused
            && result.work.join_key_probes > 1
            && result.work.join_key_probes < 40
        {
            assert!(
                result
                    .incomplete_reasons
                    .contains(&PolicyIncompleteReason::ExecutionMemoryBudget)
            );
            found_join_refusal = true;
        }
        drop(result);
        assert_eq!(tight.local_live_bytes(), 0);
        if found_join_refusal {
            break;
        }
    }
    assert!(
        found_join_refusal,
        "expected a budget refusal while joining distinct gaps"
    );
}

#[test]
#[hardwon("#21535: exhaustive local coverage can still carry a distinct partition")]
fn witness_gap_exhaustive_local_partition_is_preserved() {
    use super::coverage::{CoveragePartition, CoverageRoot};
    use super::eval::WitnessGapMemo;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;
    let mut files = FilePartitionedCoverage::from_query(
        &[],
        &[],
        &CodeQueryCompletion::Complete,
        false,
        &GapReceipt::NoGap,
        &[],
    );
    let partition = CoveragePartition::of_root(CoverageRoot {
        family: DetailedCodeQueryDomain::CallBinding,
        root: "partition".into(),
    });
    files.restrict(
        Some(Arc::from("local.py")),
        RelationCoverage::exhaustive().in_partition(partition),
    );
    let budget = ExecutionMemoryBudget::new(65536, None);
    let mut memo = WitnessGapMemo::new(&budget);
    for file in [Some("local.py"), None] {
        let got = memo.effective(&files, file, None).unwrap();
        assert_eq!(&**got, &files.effective_for_file(file));
    }
    assert_eq!(memo.pairs.len(), 0);
    drop(memo);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[hardwon("#21535: a large group must release intermediate witness gaps before budget exhaustion")]
fn large_group_distinct_gaps_fit_tight_budget() {
    use super::coverage::{CoveragePartition, CoverageRoot};
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;
    let left = source(0, "left");
    let right = source(1, "right");
    let joined = join(
        2,
        &left,
        &right,
        IrJoinKind::Anti,
        vec![IrEquiKey {
            left: column("left", "site_id"),
            right: column("right", "site_id"),
        }],
    );
    let grouped = group(
        3,
        "by-site",
        &joined,
        vec![column("left", "argument_index")],
        vec![fold("by-site", "calls", IrAggregateOp::Count, None)],
    );
    let claim = assertion("no-calls", &grouped, "calls", AssertCardinality::Exactly(0));
    let plan = plan(vec![left, right, joined, grouped], vec![claim]);
    let rows = (0..40)
        .map(|index| {
            let mut row = argument("same-site", &format!("arg-{index}"), 0, None, false);
            row.path = format!("file-{index}.py").into();
            row
        })
        .collect::<Vec<_>>();
    let evidence = rows.iter().map(file_row_evidence).collect::<Vec<_>>();
    let names = [binding("left"), binding("right")];
    let inputs = [
        RelationalInput {
            binding: &names[0],
            rows: &rows,
            coverage: RelationCoverage::exhaustive(),
        },
        RelationalInput {
            binding: &names[1],
            rows: &[],
            coverage: RelationCoverage::exhaustive(),
        },
    ];
    let mut right_coverage = FilePartitionedCoverage::from_query(
        &[],
        &[],
        &CodeQueryCompletion::Complete,
        false,
        &GapReceipt::NoGap,
        &[],
    );
    for (index, row) in rows.iter().enumerate() {
        let partition = CoveragePartition::of_root(CoverageRoot {
            family: DetailedCodeQueryDomain::CallBinding,
            root: format!("owner-{index}-{}", "x".repeat(512)).into_boxed_str(),
        });
        right_coverage.restrict(
            Some(Arc::from(row.path.as_ref())),
            RelationCoverage::row_budget().in_partition(partition),
        );
    }
    let file_inputs = std::collections::HashMap::from([
        (
            names[0].as_str(),
            FilePartitionedInput {
                evidence: &evidence,
                owner_gaps: None,
                coverage: Some(FilePartitionedCoverage::from_query(
                    &rows,
                    &evidence,
                    &CodeQueryCompletion::Complete,
                    false,
                    &GapReceipt::NoGap,
                    &[],
                )),
            },
        ),
        (
            names[1].as_str(),
            FilePartitionedInput {
                evidence: &[],
                owner_gaps: None,
                coverage: Some(right_coverage),
            },
        ),
    ]);
    let open = ExecutionMemoryBudget::unlimited();
    let result = super::eval::evaluate_plan_ir_with_budget_and_file_inputs(
        &plan,
        &inputs,
        None,
        Arc::clone(&open),
        Some(&file_inputs),
    )
    .unwrap();
    assert!(!result.memory_budget_refused);
    assert!(result.work.join_key_probes > 0);
    let peak = open.local_peak_bytes();
    drop(result);
    assert_eq!(open.local_live_bytes(), 0);
    let tight = ExecutionMemoryBudget::new(peak, None);
    let result = super::eval::evaluate_plan_ir_with_budget_and_file_inputs(
        &plan,
        &inputs,
        None,
        Arc::clone(&tight),
        Some(&file_inputs),
    )
    .unwrap();
    assert!(!result.memory_budget_refused, "{result:?}");
    assert_eq!(result.work.produced_groups, 1);
    let obligation = result.unmet_obligations.first().expect("group has a gap");
    assert!(obligation.partition.truncated());
    assert_eq!(obligation.partition.roots().len(), 8);
    drop(result);
    assert_eq!(tight.local_live_bytes(), 0);
}

#[test]
#[hardwon("#21535: coverage meet must reserve both root buffers during union")]
fn witness_gap_meet_bound_covers_simultaneous_partition_buffers() {
    use super::coverage::{CoveragePartition, CoverageRoot};
    let make = |prefix: &str| {
        let partition = (0..8)
            .map(|i| {
                CoveragePartition::of_root(CoverageRoot {
                    family: DetailedCodeQueryDomain::CallBinding,
                    root: format!("{prefix}-{i}-{}", "x".repeat(64)).into_boxed_str(),
                })
            })
            .reduce(CoveragePartition::union)
            .unwrap();
        RelationCoverage::row_budget().in_partition(partition)
    };
    let left = make("a");
    let right = make("b");
    let strings = left
        .partition()
        .roots()
        .iter()
        .chain(right.partition().roots())
        .map(|root| root.root.len())
        .sum::<usize>();
    let expected = left.retained_heap_bytes()
        + right.retained_heap_bytes()
        + (16 + 16) * std::mem::size_of::<CoverageRoot>()
        + strings;
    assert!(left.meet_heap_bound(&right) >= expected);
}

#[test]
#[hardwon("#21535: witness gap memo growth must reserve both hash tables during reallocation")]
fn witness_gap_memo_table_growth_is_budgeted() {
    use super::coverage::{CoveragePartition, CoverageRoot};
    use super::eval::WitnessGapMemo;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use std::sync::Arc;

    let make = |index| {
        RelationCoverage::row_budget().in_partition(CoveragePartition::of_root(CoverageRoot {
            family: DetailedCodeQueryDomain::CallBinding,
            root: format!("owner-{index:02}").into_boxed_str(),
        }))
    };
    let mut files = FilePartitionedCoverage::from_query(
        &[],
        &[],
        &CodeQueryCompletion::Complete,
        false,
        &GapReceipt::NoGap,
        &[],
    );
    for index in 0..29 {
        files.restrict(Some(Arc::from(format!("{index:02}.py"))), make(index));
    }
    for local in [false, true] {
        let run = |cap: usize| {
            let budget = ExecutionMemoryBudget::new(cap, None);
            let mut memo = WitnessGapMemo::new(&budget);
            let first = memo.allocate(make(100)).unwrap();
            let mut reached = 0;
            let mut before = 0;
            let mut after = 0;
            for index in 0..29 {
                if index == 28 {
                    before = budget.local_live_bytes();
                }
                let result = if local {
                    memo.effective(&files, Some(&format!("{index:02}.py")), None)
                        .map(|_| ())
                } else {
                    match memo.allocate(make(index)) {
                        Ok(other) => memo
                            .meet(Some(first.clone()), Some(other))
                            .map(|_| ())
                            .map_err(|_| super::eval::WitnessGapError::Memory),
                        Err(_) => Err(super::eval::WitnessGapError::Memory),
                    }
                };
                if result.is_err() {
                    break;
                }
                reached += 1;
                if index == 28 {
                    after = budget.local_live_bytes();
                }
            }
            let peak = budget.local_peak_bytes();
            let capacity = if local {
                memo.locals.capacity()
            } else {
                memo.pairs.capacity()
            };
            drop(memo);
            drop(first);
            assert_eq!(budget.local_live_bytes(), 0);
            (reached, before, after, peak, capacity)
        };
        let (reached, before, after, peak, capacity) = run(1 << 20);
        assert_eq!(reached, 29);
        assert_eq!(capacity, 56);
        assert!(peak > after, "growth peak must exceed steady live bytes");
        assert!(after > before);
        let (reached, _, _, tight_peak, capacity) = run(peak - 1);
        assert_eq!(reached, 28, "the 29th growth must refuse");
        assert_eq!(capacity, 28);
        assert!(tight_peak < peak);
    }
}
