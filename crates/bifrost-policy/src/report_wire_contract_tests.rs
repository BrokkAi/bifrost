use super::*;
use crate::budget::PolicyBatchBudgetReplayCaps;
use crate::definition::{
    DirectoryScope, EndpointId, GeneratedRelation, PolicyCategoryId, TaintEntryId,
};
use crate::resolved::PolicyDependencyPath;
use crate::retained::RetainedSize;
use crate::test_support::load_match_policy;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_policy_api::{
    EndpointAnalysisProjectionHash, EndpointSemanticHash, TaintCatalogHash,
};
use brokk_bifrost_test_macros::hardwon;
use serde_json::Value;

const POLICY: &str = r#"(policy
  :id "test.report-wire"
  :name "Wire contract"
  :message "wire"
  :severity warning
  :analysis (analysis :type match :selector (rql (language python (call :callee (name "eval")))))
)"#;

fn report_with_descriptor(edit: impl FnOnce(&mut PolicyRuleDescriptor)) -> Value {
    let loaded = load_match_policy(POLICY);
    let mut descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
    edit(&mut descriptor);
    report_from_loaded(&loaded, descriptor, Vec::new())
}

fn report_from_loaded(
    loaded: &LoadedPolicy,
    descriptor: PolicyRuleDescriptor,
    diagnostics: Vec<PolicyReportDiagnostic>,
) -> Value {
    let run = PolicyRun::try_new(
        None,
        loaded.definition().metadata.id.clone(),
        loaded.semantic_hash(),
        loaded.definition().analysis.analysis_type(),
        PolicyRunCompletion::Complete,
        Vec::new(),
        Vec::new(),
        false,
        crate::finding::PolicyWorkReport::default(),
        &crate::budget::PolicyBudget::default(),
    )
    .unwrap();
    let report =
        PolicyReportDocument::try_new(vec![descriptor], vec![run], diagnostics, false, 0, None)
            .unwrap();
    serde_json::to_value(report).unwrap()
}

#[test]
#[hardwon("#10984: canonical report JSON must carry omission knowledge on both diagnostic types")]
fn report_json_serializes_run_and_root_diagnostic_omission_values() {
    let loaded = load_match_policy(POLICY);
    let descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
    let run_diagnostic = crate::PolicyDiagnostic::try_new(
        crate::PolicyDiagnosticCode::EmptySelection,
        crate::PolicyDiagnosticSeverity::Note,
        crate::PolicyDiagnosticImpact::Advisory,
        "empty selector",
        None,
        Vec::new(),
        crate::RelatedLocationOmissions::Known(2),
    )
    .unwrap();
    let run = PolicyRun::try_new(
        None,
        loaded.definition().metadata.id.clone(),
        loaded.semantic_hash(),
        loaded.definition().analysis.analysis_type(),
        PolicyRunCompletion::Complete,
        Vec::new(),
        vec![run_diagnostic],
        false,
        crate::finding::PolicyWorkReport::default(),
        &crate::budget::PolicyBudget::default(),
    )
    .unwrap();
    let report_diagnostic = PolicyReportDiagnostic::try_new(
        crate::PolicyReportDiagnosticCode::PolicyLoadFailed,
        crate::PolicyDiagnosticSeverity::Error,
        "policy source failed",
        None,
        None,
        Vec::new(),
        crate::RelatedLocationOmissions::Unknown,
    )
    .unwrap();
    let report = PolicyReportDocument::try_new(
        vec![descriptor],
        vec![run],
        vec![report_diagnostic],
        false,
        0,
        None,
    )
    .unwrap();
    let json = serde_json::to_value(report).unwrap();

    assert_eq!(json["schema_version"], PolicyReportDocument::SCHEMA_VERSION);
    assert_eq!(
        json["runs"][0]["diagnostics"][0]["omitted_related_locations_lower_bound"],
        2
    );
    assert_eq!(
        json["diagnostics"][0]["omitted_related_locations_lower_bound"],
        serde_json::json!({"kind": "unknown"})
    );
}

#[test]
fn catalog_endpoint_report_preserves_name_schema_and_receiver_binding() {
    let catalog = ResolvedCatalogIdentity::try_new(
        PolicyId::new("test.catalog").unwrap(),
        1,
        TaintCatalogHash::from_bytes([7; 32]),
    )
    .unwrap();
    let json = report_with_descriptor(|descriptor| {
        let dependency = ResolvedEndpointDependency::new(
            ResolvedEndpointIdentity::Catalog {
                catalog: catalog.clone(),
                entry_id: TaintEntryId::new("entry").unwrap(),
            },
            EndpointDefinitionSchemaResolution::CatalogDocument { schema_version: 1 },
            PolicySelectorPath::new("/analysis/selector").unwrap(),
            ResolvedEndpointSelectorSchemas::Query(descriptor.policy_schema()),
            ResolvedEndpointModel::new(
                EndpointRole::Source,
                "Catalog receiver".to_owned(),
                vec![PolicyCategoryId::new("input.user").unwrap()],
                PolicyEndpointBinding::Receiver,
                None,
                Vec::new(),
            ),
            EndpointSemanticHash::from_bytes([1; 32]),
            EndpointAnalysisProjectionHash::from_bytes([2; 32]),
            vec![EndpointOrigin::Catalog {
                catalog: catalog.clone(),
            }],
        );
        descriptor
            .endpoint_dependencies_mut_for_test()
            .push(dependency);
    });
    let endpoint = &json["rules"][0]["endpoint_dependencies"][0];
    assert_eq!(endpoint["identity"]["catalog"]["name"], "test.catalog");
    assert_eq!(endpoint["definition_schema"]["type"], "catalog_document");
    assert_eq!(endpoint["model"]["binding"]["type"], "receiver");
}

#[test]
fn directory_manifest_report_preserves_any_and_all_category_meaning() {
    let json = report_with_descriptor(|descriptor| {
        for (path, categories) in [
            (
                "/directory/any",
                CategoryPredicate::Any {
                    categories: vec![
                        PolicyCategoryId::new("input.one").unwrap(),
                        PolicyCategoryId::new("input.two").unwrap(),
                    ],
                },
            ),
            (
                "/directory/all",
                CategoryPredicate::All {
                    categories: vec![
                        PolicyCategoryId::new("input.one").unwrap(),
                        PolicyCategoryId::new("input.two").unwrap(),
                    ],
                },
            ),
        ] {
            let policy_schema = descriptor.policy_schema();
            descriptor.match_directory_manifests_mut_for_test().push(
                ResolvedMatchDirectoryManifest::try_new(
                    PolicyDependencyPath::new(path).unwrap(),
                    WorkspaceRelativePath::new("src").unwrap(),
                    DirectoryScope::Recursive,
                    None,
                    categories,
                    vec![ResolvedEndpointManifestEntry {
                        identity: ResolvedEndpointIdentity::MatchEndpoint {
                            endpoint_id: EndpointId::new("test.manifest-entry").unwrap(),
                        },
                        definition_schema: EndpointDefinitionSchemaResolution::PolicyDocument {
                            resolution: policy_schema,
                        },
                        selector_schemas: ResolvedEndpointSelectorSchemas::Query(policy_schema),
                        semantic_hash: EndpointSemanticHash::from_bytes([3; 32]),
                        analysis_projection_hash: EndpointAnalysisProjectionHash::from_bytes(
                            [if path == "/directory/any" { 4 } else { 5 }; 32],
                        ),
                    }],
                )
                .unwrap(),
            );
        }
    });
    let manifests = json["rules"][0]["match_directory_manifests"]
        .as_array()
        .unwrap();
    assert_eq!(manifests.len(), 2);
    assert_eq!(
        manifests[0]["selected"][0]["semantic_hash"],
        manifests[1]["selected"][0]["semantic_hash"]
    );
    assert_ne!(
        manifests[0]["selected"][0]["analysis_projection_hash"],
        manifests[1]["selected"][0]["analysis_projection_hash"]
    );
    for manifest in manifests {
        let expected = if manifest["path"] == "/directory/any" {
            "any"
        } else {
            "all"
        };
        assert_eq!(manifest["categories"]["type"], expected);
        assert_eq!(manifest["directory"], "src");
        assert_ne!(manifest["path"], manifest["directory"]);
        let selected = &manifest["selected"][0];
        assert_eq!(selected["identity"]["endpoint_id"], "test.manifest-entry");
        assert_eq!(selected["identity"]["type"], "match_endpoint");
        assert_ne!(
            selected["semantic_hash"],
            selected["analysis_projection_hash"]
        );
        assert_eq!(
            manifest["categories"]["categories"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
}

#[test]
fn endpoint_set_origin_and_generated_rule_fields_survive_report_serialization() {
    let json = report_with_descriptor(|descriptor| {
        descriptor.set_message_for_test(PolicyMessageSpec::Generated {
            relation: GeneratedRelation::CanReach,
        });
        descriptor.set_severity_for_test(PolicySeveritySpec::Unrated);
        let policy_schema = descriptor.policy_schema();
        descriptor
            .endpoint_dependencies_mut_for_test()
            .push(ResolvedEndpointDependency::new(
                ResolvedEndpointIdentity::MatchEndpoint {
                    endpoint_id: EndpointId::new("test.file-endpoint").unwrap(),
                },
                EndpointDefinitionSchemaResolution::PolicyDocument {
                    resolution: policy_schema,
                },
                PolicySelectorPath::new("/analysis/selector").unwrap(),
                ResolvedEndpointSelectorSchemas::Query(policy_schema),
                ResolvedEndpointModel::new(
                    EndpointRole::Source,
                    "File endpoint".to_owned(),
                    Vec::new(),
                    PolicyEndpointBinding::MatchedValue,
                    None,
                    Vec::new(),
                ),
                EndpointSemanticHash::from_bytes([5; 32]),
                EndpointAnalysisProjectionHash::from_bytes([6; 32]),
                vec![EndpointOrigin::EndpointSetFile {
                    path: PolicyDependencyPath::new("/files/endpoints.rqlp").unwrap(),
                    source: crate::source::PolicySourceIdentity::new("endpoints.rqlp"),
                }],
            ));
    });
    let rule = &json["rules"][0];
    assert_eq!(rule["message"]["relation"], "can_reach");
    assert_eq!(rule["severity"]["type"], "unrated");
    let endpoint = &rule["endpoint_dependencies"][0];
    assert_eq!(endpoint["identity"]["endpoint_id"], "test.file-endpoint");
    assert_eq!(endpoint["origins"][0]["type"], "endpoint_set_file");
}

#[test]
fn descriptor_tags_count_toward_the_exact_policy_skeleton_byte_limit() {
    let loaded = load_match_policy(POLICY);
    let mut descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
    *descriptor.tags_mut_for_test() = vec!["long-tag".repeat(256)];
    let mut without_tags = descriptor.clone();
    without_tags.tags_mut_for_test().clear();
    assert!(descriptor.retained_size() >= without_tags.retained_size() + 256 * "long-tag".len());
    let run = PolicyRun::try_new(
        None,
        loaded.definition().metadata.id.clone(),
        loaded.semantic_hash(),
        PolicyAnalysisType::Match,
        PolicyRunCompletion::Complete,
        Vec::new(),
        Vec::new(),
        false,
        crate::finding::PolicyWorkReport::default(),
        &crate::budget::PolicyBudget::default(),
    )
    .unwrap();
    let bound = descriptor.retained_size()
        + run.retained_size()
        + super::PER_POLICY_INCOMPLETE_REASON_ALLOWANCE;
    for (max_bytes, admitted) in [(bound, true), (bound - 1, false)] {
        let per_policy = crate::budget::PolicyBudget::builder()
            .with_max_retained_report_bytes(max_bytes)
            .unwrap()
            .build()
            .unwrap();
        let budget = PolicyBatchBudget::builder()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        let mut builder = PolicyReportBuilder::new(budget, 1).unwrap();
        assert_eq!(
            builder
                .register_policy(descriptor.clone(), run.clone())
                .is_ok(),
            admitted
        );
    }
}

#[test]
fn related_diagnostic_allocations_count_toward_the_report_byte_limit() {
    let source = crate::source::PolicySourceIdentity::new("policy.rqlp");
    let make_diagnostic = |related_message: Option<&str>| {
        let related = related_message
            .into_iter()
            .map(|message| crate::source::PolicySourceRelatedDiagnostic {
                source: source.clone(),
                range: 2..4,
                message: message.to_owned(),
            })
            .collect();
        PolicyReportDiagnostic::try_new(
            PolicyReportDiagnosticCode::PolicyValidationFailed,
            PolicyDiagnosticSeverity::Error,
            "invalid policy",
            Some(source.clone()),
            None,
            related,
            crate::RelatedLocationOmissions::Known(0),
        )
        .unwrap()
    };
    let long_message = "x".repeat(4096);
    let diagnostic = make_diagnostic(Some(&long_message));
    let without_related = make_diagnostic(None);
    let compact = make_diagnostic(Some("x"));
    assert!(diagnostic.retained_size() > without_related.retained_size() + 4096);
    assert_eq!(diagnostic.retained_size() - compact.retained_size(), 4095);

    let probe = PolicyReportBuilder::new(PolicyBatchBudget::default(), 0).unwrap();
    let candidate = vec![make_diagnostic(Some(&long_message))];
    let bound = super::report_storage_size(
        &probe.evaluation,
        &probe.rules,
        &probe.runs,
        &probe.suppressions,
        &probe.scope,
        &candidate,
    ) + probe.emergency_allowance;
    for (max_bytes, admitted) in [(bound, true), (bound - 1, false)] {
        let per_policy = crate::budget::PolicyBudget::builder()
            .with_max_retained_report_bytes(max_bytes)
            .unwrap()
            .build()
            .unwrap();
        let budget = PolicyBatchBudget::builder()
            .with_max_retained_report_bytes(max_bytes)
            .unwrap()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        let mut builder = PolicyReportBuilder::new(budget, 0).unwrap();
        let outcome = builder
            .retain_report_diagnostic(make_diagnostic(Some(&long_message)))
            .unwrap();
        assert_eq!(outcome == PolicyRetentionOutcome::Retained, admitted);
        let report = builder.finish().unwrap();
        assert_eq!(report.diagnostics_truncated(), !admitted);
    }
}

#[test]
fn related_diagnostic_message_and_source_have_distinct_report_fields() {
    let loaded = load_match_policy(POLICY);
    let diagnostic = PolicyReportDiagnostic::try_new(
        PolicyReportDiagnosticCode::PolicyValidationFailed,
        PolicyDiagnosticSeverity::Error,
        "invalid policy",
        Some(crate::source::PolicySourceIdentity::new("policy.rqlp")),
        None,
        vec![crate::source::PolicySourceRelatedDiagnostic {
            source: crate::source::PolicySourceIdentity::new("related.rqlp"),
            range: 2..4,
            message: "Related explanation".to_owned(),
        }],
        crate::RelatedLocationOmissions::Known(0),
    )
    .unwrap();
    let json = report_from_loaded(
        &loaded,
        PolicyRuleDescriptor::from_loaded(&loaded),
        vec![diagnostic],
    );
    let related = &json["diagnostics"][0]["related"][0];
    assert_eq!(related["source"], "related.rqlp");
    assert_eq!(related["message"], "Related explanation");
}

#[test]
fn authored_endpoint_precedence_keeps_its_direction_in_the_report() {
    use std::sync::Arc;
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(temp.path().join("matches")).unwrap();
    std::fs::create_dir_all(temp.path().join("policies")).unwrap();
    for (file, id, supersedes) in [
        ("old.rqlp", "test.endpoint.old", ""),
        ("new.rqlp", "test.endpoint.new", "test.endpoint.old"),
    ] {
        let source = format!(
            r#"(endpoint :schema-version 1 :id "{id}" :name "Input"
                :display-name "Input" :role source :categories [input.user]
                :selector (rql :schema-version 1 (call :callee (name "input")))
                :binding return-value :taint (source-semantics :labels [untrusted])
                :supersedes [{supersedes}])"#
        );
        std::fs::write(temp.path().join("matches").join(file), source).unwrap();
    }
    let policy = r#"(policy :schema-version 1 :id "test.precedence"
        :name "Precedence" :message "M" :severity warning
        :analysis (analysis :type taint :mode may
          :sources (endpoint-set :include-matches [
            (match-directory :path "matches" :scope direct :categories (any [input.user]))])
          :sinks (endpoint-set :entries [
            (sink :id sink :display-name "Sink" :categories [sink.data]
              :selector (rql :schema-version 1 (call :callee (name "sink")))
              :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
    std::fs::write(temp.path().join("policies/policy.rqlp"), policy).unwrap();
    let catalogs = Arc::new(crate::catalog::TaintCatalogRegistry::new_without_workspace(
        crate::catalog::CatalogRegistryLimits::default(),
    ));
    let mut registry = crate::registry::PolicyRegistry::new_for_workspace(
        temp.path().to_path_buf(),
        catalogs,
        crate::registry::PolicyRegistryLimits::default(),
    )
    .unwrap();
    let loaded = registry.load_policy_path("policies/policy.rqlp").unwrap();
    let json = report_from_loaded(
        loaded,
        PolicyRuleDescriptor::from_loaded(loaded),
        Vec::new(),
    );
    let edges = json["rules"][0]["precedence_manifest"]["edges"]
        .as_array()
        .unwrap();
    assert_eq!(edges.len(), 1, "one authored supersedes edge: {json:#}");
    let edge = &edges[0];
    assert_eq!(edge["type"], "endpoint");
    assert_eq!(edge["dominant"]["endpoint_id"], "test.endpoint.new");
    assert_eq!(edge["dominated"]["endpoint_id"], "test.endpoint.old");
}

#[test]
fn authored_typestate_expectation_precedence_uses_its_own_type_label() {
    let policy = r#"(policy :schema-version 1 :id "test.expectation-precedence"
        :name "Expectation precedence" :message "M" :severity warning
        :analysis (analysis :type typestate :mode may
          :subjects (subject-set :entries [
            (subject :id resource
              :selector (rql :schema-version 1
                (language typescript (call :callee (name "openResource"))))
              :subject return-value)])
          :uncertainty (uncertainty :escape inconclusive)
          :automaton (automaton :states [open closed error] :initial open
            :accepting-states [closed] :error-states [error]
            :events [(event :id finish :on (normal-procedure-exit :scope analysis-root))]
            :transitions [(transition :from open :on finish :to closed)]
            :terminal-expectations [
              (terminal-expectation :id base
                :on (normal-procedure-exit :scope analysis-root)
                :expected-states [closed])
              (terminal-expectation :id preferred
                :on (normal-procedure-exit :scope analysis-root)
                :expected-states [closed] :supersedes [base])])))"#;
    let registry = crate::test_support::registry_with_policy(
        "test:expectation-precedence",
        policy,
        "valid typestate precedence policy",
    );
    let loaded = registry.policies().next().unwrap();
    let json = report_from_loaded(
        loaded,
        PolicyRuleDescriptor::from_loaded(loaded),
        Vec::new(),
    );
    let edges = json["rules"][0]["precedence_manifest"]["edges"]
        .as_array()
        .unwrap();
    assert_eq!(edges.len(), 1, "one authored expectation edge: {json:#}");
    assert_eq!(edges[0]["type"], "typestate_expectation");
    assert_eq!(edges[0]["dominant"], "preferred");
    assert_eq!(edges[0]["dominated"], "base");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11321: unbounded family root evidence overflowed retention or erased refused lanes"
)]
fn budget_telemetry_survives_diagnostic_family_folding() {
    use crate::budget::{PolicyBatchBudget, PolicySourceCensus, effective_grant};
    use crate::finding::{
        PolicyDiagnostic, PolicyDiagnosticCode, PolicyDiagnosticImpact, PolicyDiagnosticSeverity,
        PolicyIncompleteReason, PolicyWorkReport, normalize_policy_diagnostics_bounded,
    };
    use brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode;
    use brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedCharge;
    use brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot;
    let census = PolicySourceCensus {
        bytes: 60_000_000,
        files: 4000,
    };
    let grant = effective_grant(PolicyBatchBudget::default(), census);
    let telemetry = crate::budget::PolicyBudgetTelemetry {
        effective_grant: grant.replay_caps(crate::registry::PolicyRegistryLimits::default()),
        census: Some(census),
        policy_deadlines_ms: [("test.report-wire".to_string(), 1234)].into(),
        policy_pipeline_rows: [("test.report-wire".to_string(), 50_000)].into(),
        batch_remaining_ms: None,
        batch_refusals: Default::default(),
    };
    let diagnostics = (0..6000)
        .map(|index| {
            let (lane, limit) = if index % 2 == 0 {
                ("query/fact_nodes", 10_000_000)
            } else {
                ("query/scanned_files", 20_000)
            };
            PolicyDiagnostic::try_new(
                PolicyDiagnosticCode::CodeQuery {
                    code: CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                        .try_into()
                        .unwrap(),
                },
                PolicyDiagnosticSeverity::Warning,
                PolicyDiagnosticImpact::RunIncomplete,
                format!("cut {index}"),
                None,
                Vec::new(),
                crate::RelatedLocationOmissions::Known(0),
            )
            .unwrap()
            .with_exhausted_roots(vec![CodeQueryExhaustedRoot {
                path: format!("src/site{index}.rs"),
                procedure: Some(format!("{}root{index}", "scope::".repeat(450))),
                lane: lane.to_string(),
                stage: None,
                budget: None,
                charge: Some(CodeQueryExhaustedCharge {
                    attempted: limit + 1,
                    limit,
                }),
                feedback_iteration: None,
            }])
        })
        .collect::<Vec<_>>();
    let raw_witness_bytes = diagnostics
        .iter()
        .flat_map(PolicyDiagnostic::exhausted_roots)
        .map(RetainedSize::retained_size)
        .sum::<usize>();
    assert!(raw_witness_bytes > grant.per_policy().max_retained_report_bytes());
    let mut diagnostics: PolicyDiagnostics = diagnostics.into();
    assert!(normalize_policy_diagnostics_bounded(&mut diagnostics, 256));
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].exhausted_roots().len(), 1);
    // Both lanes survive even though only one large witness fits the sample.
    let loaded = load_match_policy(POLICY);
    let mut work = PolicyWorkReport::default();
    work.record_budget_refusal("policy/diagnostics");
    let run = PolicyRun::try_new(
        None,
        loaded.definition().metadata.id.clone(),
        loaded.semantic_hash(),
        loaded.definition().analysis.analysis_type(),
        PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::ReportRetentionBudget])
            .unwrap(),
        Vec::new(),
        diagnostics,
        true,
        work,
        grant.per_policy(),
    )
    .unwrap();
    let evaluation = default_test_evaluation_context().with_budget(telemetry);
    let report = PolicyReportDocument::try_new_with_suppression_audit(
        evaluation,
        vec![PolicyRuleDescriptor::from_loaded(&loaded)],
        vec![run],
        Vec::new(),
        Vec::new(),
        false,
        0,
        None,
    )
    .unwrap();
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["evaluation"]["budget"]["effective_grant"]["query.max_fact_nodes"],
        10_000_000
    );
    assert_eq!(json["evaluation"]["budget"]["census"]["bytes"], 60_000_000);
    assert_eq!(
        json["evaluation"]["budget"]["policy_deadlines_ms"]["test.report-wire"],
        1234
    );
    assert_eq!(
        json["evaluation"]["budget"]["policy_pipeline_rows"]["test.report-wire"],
        50_000
    );
    assert_eq!(
        json["runs"][0]["budget_refusals"],
        serde_json::json!([
            "policy/diagnostics",
            "query/fact_nodes",
            "query/scanned_files"
        ])
    );
    assert_eq!(
        json["runs"][0]["diagnostics"][0]["exhausted_roots"][0]["charge"]["limit"],
        10_000_000
    );
    assert_eq!(json["runs"][0]["diagnostics"][0]["family_count"], 6000);
    assert_eq!(
        json["runs"][0]["diagnostics"][0]["exhausted_roots"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mut batch_run = report.runs()[0].clone();
    batch_run.record_budget_refusal("batch/retained_report_bytes");
    let batch = PolicyReportDocument::try_new_with_suppression_audit(
        report.evaluation().clone(),
        report.rules().to_vec(),
        vec![batch_run],
        Vec::new(),
        Vec::new(),
        false,
        0,
        None,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(batch).unwrap()["evaluation"]["budget"]["batch_refusals"],
        serde_json::json!(["batch/retained_report_bytes"])
    );
    let mut builder = PolicyReportBuilder::new_with_suppression_audit(
        grant,
        1,
        report.evaluation().clone(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    builder
        .register_policy(report.rules()[0].clone(), report.runs()[0].clone())
        .unwrap();
    builder
        .set_execution(
            PolicyExecutionMetadata::try_new(
                1,
                Vec::new(),
                Some(PolicyExecutionTermination::DeadlineExceeded),
                Some(PolicyExecutionStage::ReportConstruction),
                None,
                PolicyExecutionProgress::default(),
            )
            .unwrap(),
        )
        .unwrap();
    let deadline = serde_json::to_value(builder.finish().unwrap()).unwrap();
    assert_eq!(
        deadline["evaluation"]["budget"]["batch_refusals"],
        serde_json::json!(["time/batch_deadline_ms"])
    );
}

#[test]
fn mandatory_selected_roots_roster_refuses_batch_reservation_and_registration_without_truncation() {
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;

    let loaded = load_match_policy(POLICY);
    let paths: Vec<WorkspaceRelativePath> = (0..64)
        .map(|i| WorkspaceRelativePath::new(format!("src/module_{i:03}/file_{i:03}.rs")).unwrap())
        .collect();
    let scope = crate::PolicyRunScope::selected_roots(paths);
    let scope_extra = crate::retained::retained_extra(&scope);

    // Batch pre-execution reservation refuses when per-policy budget cannot hold
    // the mandatory roster.
    let tight_per_policy = crate::PolicyBudget::builder()
        .with_max_retained_report_bytes(std::mem::size_of::<PolicyRun>() + scope_extra - 1)
        .unwrap()
        .build()
        .unwrap();
    let tight_batch = PolicyBatchBudget::builder()
        .with_per_policy(tight_per_policy)
        .unwrap()
        .with_max_retained_report_bytes(1024 * 1024)
        .unwrap()
        .build()
        .unwrap();
    assert!(matches!(
        PolicyReportBuilder::new(tight_batch, 1)
            .unwrap()
            .reserve_mandatory_policy_scope(&loaded, &scope),
        Err(PolicyReportBuilderError::RunBudgetViolation(
            crate::PolicyRunError::RetainedReportBytesExceeded { .. }
        ))
    ));

    // When the roster fits, register_policy preserves the exact seed_files roster
    // with zero truncation and serializes schema_version == SCHEMA_VERSION.
    let default_batch = PolicyBatchBudget::default();
    let run = PolicyRun::try_new(
        None,
        loaded.definition().metadata.id.clone(),
        loaded.semantic_hash(),
        loaded.definition().analysis.analysis_type(),
        PolicyRunCompletion::Complete,
        Vec::new(),
        Vec::new(),
        false,
        crate::PolicyWorkReport::default(),
        default_batch.per_policy(),
    )
    .unwrap()
    .with_scope(Some(scope));
    let mut builder = PolicyReportBuilder::new_with_suppression_audit(
        default_batch,
        1,
        default_test_evaluation_context(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    builder
        .register_policy(PolicyRuleDescriptor::from_loaded(&loaded), run)
        .unwrap();
    let doc = builder.finish().unwrap();
    assert_eq!(doc.schema_version(), PolicyReportDocument::SCHEMA_VERSION);
    let json = serde_json::to_value(&doc).unwrap();
    assert_eq!(json["schema_version"], PolicyReportDocument::SCHEMA_VERSION);
    assert_eq!(json["runs"][0]["scope"]["kind"], "selected-roots");
    assert_eq!(
        json["runs"][0]["scope"]["seed_files"]
            .as_array()
            .unwrap()
            .len(),
        64
    );
}
