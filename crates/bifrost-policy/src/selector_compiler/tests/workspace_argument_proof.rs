//! Controls for admission of selected rows from an incomplete workspace-call query.

use super::*;
use brokk_bifrost_rql_api::query::{CallIdentity, ResolvedCallReceiverType, SetOperator};

#[test]
fn executed_workspace_call_proof_rejects_uncertified_plans() {
    // This inline fixture belongs to the public policy crate and needs no
    // repository-level golden files in a projected public workspace.
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Example.java",
            "class Example { static String input() { return \"x\"; } void run(Worker worker) { worker.consume(input()); } }\nclass Worker { void consume(String value) {} }\nclass Child extends Worker {}\n",
        )
        .file(
            "policy.rqlp",
            r#"(policy :schema-version 1 :id "test.workspace-argument" :name "Workspace argument"
              :message "input reaches consume" :severity warning
              :analysis (analysis :type taint :mode may
                :sources (endpoint-set :entries [
                  (source :id input :display-name "input" :categories [input.user]
                    :selector (rql :schema-version 1 (language java (call :callee "input")))
                    :bind return-value :labels [untrusted])])
                :sinks (endpoint-set :entries [
                  (sink :id consume :display-name "consume" :categories [data.sensitive]
                    :selector (rql :schema-version 1
                      (call-argument :formal-index 0
                        (resolved-call :resolves-to "Worker.consume" :proof exact
                          :receiver-type (assignable-to "Worker")
                          (language java (call-bindings (call-shape (call :callee "consume")))))))
                    :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let catalogs = Arc::new(crate::catalog::TaintCatalogRegistry::new_without_workspace(
        Default::default(),
    ));
    let mut registry = crate::registry::PolicyRegistry::new_for_workspace(
        project.root().to_path_buf(),
        catalogs,
        Default::default(),
    )
    .unwrap();
    let policy = registry
        .load_policy_path_with_analyzer("policy.rqlp", workspace.analyzer())
        .expect("resolve the authored workspace declaration and receiver family");
    let sink = &policy.resolved_taint().unwrap().sinks[0];
    let selector = policy
        .resolved_selectors()
        .iter()
        .find(|selector| selector.path == sink.definition.selector_path)
        .unwrap();
    let (_, query) = selector.as_query().unwrap();
    let plan = query.plan.clone();
    assert!(executed_workspace_call_argument_proof(&plan));

    let mut bare = plan.clone();
    bare.steps.truncate(2);
    assert!(
        !executed_workspace_call_argument_proof(&bare),
        "bare call-bindings do not prove the target or actual"
    );

    let mut call_site = plan.clone();
    call_site.steps.pop();
    assert!(
        !executed_workspace_call_argument_proof(&call_site),
        "the call itself is not a written-actual row"
    );

    let mut missing_receiver = plan.clone();
    let filter = missing_receiver
        .steps
        .iter_mut()
        .find_map(|step| match step {
            QueryStep::ResolvedCall(filter) => Some(filter),
            _ => None,
        })
        .unwrap();
    filter.receiver_type = None;
    assert!(!executed_workspace_call_argument_proof(&missing_receiver));

    let mut unresolved_receiver = plan.clone();
    let filter = unresolved_receiver
        .steps
        .iter_mut()
        .find_map(|step| match step {
            QueryStep::ResolvedCall(filter) => Some(filter),
            _ => None,
        })
        .unwrap();
    let Some(ResolvedCallReceiverType::AssignableTo {
        resolved_identities,
        ..
    }) = &mut filter.receiver_type
    else {
        panic!("fixture uses an assignable receiver family");
    };
    resolved_identities.clear();
    assert!(!executed_workspace_call_argument_proof(
        &unresolved_receiver
    ));

    let mut unresolved_target = plan.clone();
    let filter = unresolved_target
        .steps
        .iter_mut()
        .find_map(|step| match step {
            QueryStep::ResolvedCall(filter) => Some(filter),
            _ => None,
        })
        .unwrap();
    let CallIdentity::Qualified { resolved, .. } = &mut filter.resolves_to else {
        panic!("fixture uses a qualified workspace target");
    };
    *resolved = None;
    assert!(!executed_workspace_call_argument_proof(&unresolved_target));

    let mut declared = plan.clone();
    let filter = declared
        .steps
        .iter_mut()
        .find_map(|step| match step {
            QueryStep::ResolvedCall(filter) => Some(filter),
            _ => None,
        })
        .unwrap();
    filter.proof = ResolvedCallProof::Declared;
    assert!(!executed_workspace_call_argument_proof(&declared));

    let projection = CodeQuery::from_source(
        "(project :columns [id] (language java (call-bindings (call-shape (call :callee \"consume\")))))",
    )
    .expect("valid projection")
    .plan
    .steps
    .pop()
    .expect("projection step");
    let mut projected = plan.clone();
    projected.steps.push(projection);
    assert!(
        !executed_workspace_call_argument_proof(&projected),
        "projection is not a certified binding row"
    );

    let mut branched = plan.clone();
    branched.source = CodeQueryPlanSource::Set {
        op: SetOperator::Union,
        branches: vec![plan.clone(), bare],
    };
    branched.steps.clear();
    assert!(
        !executed_workspace_call_argument_proof(&branched),
        "a set branch cannot inherit another branch's proof"
    );
}

#[test]
fn certified_workspace_actual_requires_a_located_exact_exhaustive_binding() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "App.java",
            "class App { void sink(String value) {} void run() { sink(\"value\"); } }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let selector = resolved_selector(
        "(language java (call-bindings (call-shape (call :callee (name \"sink\")))))",
        "/analysis/sinks/entries/sink/selector",
    );
    let cancellation = CancellationToken::default();
    let mut session = PolicySelectorSession::new(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        "taint",
        PolicyBudget::default().query_limits(),
        16,
        &cancellation,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let (_, query) = selector.as_query().unwrap();
    let (detailed, _) = session
        .execute_selector_query_core(query, CodeQueryExecutionScope::whole_workspace())
        .expect("execute the actual binding query");
    let evidence = detailed
        .evidence
        .iter()
        .find(|evidence| {
            matches!(
                &detailed.result.results[evidence.result_index].value,
                CodeQueryResultValue::CallBinding { value }
                    if value.argument_id.is_some() && value.formal_index == Some(0)
            )
        })
        .expect("a real written actual with a formal binding");
    let item = detailed.result.results[evidence.result_index].clone();
    assert!(certified_workspace_argument_row(&item, evidence));

    type BindingMutation = fn(&mut CodeQueryCallBinding);
    let mutations: [(&str, BindingMutation); 8] = [
        ("missing argument", |row| row.argument_id = None),
        ("missing actual index", |row| row.actual_index = None),
        ("missing formal index", |row| row.formal_index = None),
        ("missing formal layout", |row| row.formal_layout_id = None),
        ("terminal", |row| row.terminal = true),
        ("receiver", |row| row.binding_kind = Some("receiver")),
        ("partial mapping", |row| row.mapping = "incomplete"),
        ("partial coverage", |row| row.coverage = "incomplete"),
    ];
    for (name, mutate) in mutations {
        let mut candidate = item.clone();
        let CodeQueryResultValue::CallBinding { value } = &mut candidate.value else {
            unreachable!();
        };
        mutate(value);
        assert!(
            !certified_workspace_argument_row(&candidate, evidence),
            "{name} must not be admitted by an executed-plan certificate"
        );
    }
    // The new certificate is additive: failing its stricter coverage check
    // must not revoke a pre-existing, independently established site proof.
    let mut previously_usable = item.clone();
    let CodeQueryResultValue::CallBinding { value } = &mut previously_usable.value else {
        unreachable!();
    };
    value.coverage = "incomplete";
    value.semantic_target_id = Some("existing-target".into());
    assert!(!certified_workspace_argument_row(
        &previously_usable,
        evidence
    ));
    for executed_workspace_argument in [false, true] {
        assert!(usable_taint_row(
            &previously_usable,
            evidence,
            TaintBindingProof {
                existing: Some("resolved_workspace"),
                executed_workspace_argument,
            },
            None,
        ));
    }

    let mut unlocated = evidence.clone();
    unlocated.byte_span = None;
    assert!(!certified_workspace_argument_row(&item, &unlocated));
    let mut file = evidence.clone();
    file.domain = DetailedCodeQueryDomain::File;
    assert!(!certified_workspace_argument_row(&item, &file));
}
