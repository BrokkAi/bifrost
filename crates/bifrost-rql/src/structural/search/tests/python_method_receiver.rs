use super::*;

const PYTHON_RECEIVER_SOURCE: &str = concat!(
    "class Factory:\n",
    "    @staticmethod\n",
    "    def static(value):\n",
    "        return value\n",
    "    @classmethod\n",
    "    def wrong_classmethod(wrong):\n",
    "        return wrong\n",
    "    @classmethod\n",
    "    def empty_classmethod():\n",
    "        return 1\n",
    "    def instance(wrong):\n",
    "        return wrong\n",
    "    def static_assigned(wrong):\n",
    "        return wrong\n",
    "    static_assigned = staticmethod(static_assigned)\n",
    "    def class_assigned(wrong):\n",
    "        return wrong\n",
    "    class_assigned = classmethod(class_assigned)\n",
    "class Meta(type):\n",
    "    def meta_receiver(wrong):\n",
    "        return wrong\n",
    "class Helpers:\n",
    "    def helper(value):\n",
    "        return value\n",
    "    helper(1)\n",
    "    @helper()\n",
    "    def decorated(self):\n",
    "        return self\n",
    "import zope.interface\n",
    "class ZopeRoot(zope.interface.Interface):\n",
    "    def interface_method(argument):\n",
    "        return argument\n",
    "class ObjectRoot(object):\n",
    "    def object_method(argument):\n",
    "        return argument\n",
);

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#4644: static and class receivers collapsed in method policy evidence"
)]
fn callable_signature_rows_preserve_python_receiver_kind_and_source_evidence() {
    let (_project, workspace) =
        inline_project::python_workspace(&[("src/main.py", PYTHON_RECEIVER_SOURCE)]);
    assert_python_receiver_evidence(&workspace);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#7347: Python import hydration reacquired the single store connection"
)]
fn python_receiver_evidence_on_pooled_store() {
    // This regression now runs on the pooled store.
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;

    let project = InlineTestProject::with_language(Language::Python)
        .file("src/main.py", PYTHON_RECEIVER_SOURCE)
        .build();
    let context = store_context_from_store(
        project.project_dyn().as_ref(),
        std::sync::Arc::new(
            brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_ephemeral()
                .unwrap(),
        ),
        false,
    );
    let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
        project.project_dyn(),
        AnalyzerConfig::default(),
        context,
    )
    .expect("Python workspace on the single connection store");
    assert_python_receiver_evidence(&workspace);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "bc55b2a7120b: callable-signature must prepare Python resolution for inherited class hierarchies"
)]
fn callable_signature_prepares_python_resolution_on_cold_workspace() {
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_python_analysis::analyzer::PythonAnalyzer;
    use brokk_bifrost_python_analysis::analyzer::python::native_request::{
        PythonNativeOpen, open_python_native_request,
    };
    let (_project, workspace) = inline_project::python_workspace(&[
        ("base.py", "class Base:\n    pass\n"),
        (
            "main.py",
            concat!(
                "from base import Base\n",
                "class Child(Base):\n",
                "    def inherited_method(wrong):\n",
                "        return wrong\n",
            ),
        ),
    ]);
    let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).expect("Python delegate");
    assert!(matches!(
        open_python_native_request(python, &CancellationToken::new()).unwrap(),
        PythonNativeOpen::Unavailable {
            kind: "python_environment_unreconciled",
            ..
        }
    ));
    let query =
        CodeQuery::from_source("(callable-signature (enclosing-decl (language python (method))))")
            .expect("callable-signature query");
    let first = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(first.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(first.result.results.len(), 1);
    let CodeQueryResultValue::CallableSignature { value } = &first.result.results[0].value else {
        panic!("callable-signature returns signature rows");
    };
    assert_eq!(value.python_method_kind, Some("instance"));
    // Resolving `from base import Base` through the native hierarchy provider
    // requires prepared Python resolution; fallback returns None for local bases.
    assert_eq!(value.python_owner_is_metaclass, Some(false));
    assert_eq!(value.python_owner_is_zope_interface, Some(false));
    assert!(matches!(
        open_python_native_request(python, &CancellationToken::new()).unwrap(),
        PythonNativeOpen::Ready(_)
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#23259: each method derived its class's hierarchy and body callees again, so 38 small files outlasted a 60 s rule deadline"
)]
fn methods_of_a_class_share_its_receiver_evidence() {
    use crate::analyzer::usages::get_definition::{
        reset_value_context_test_counts, value_context_test_counts,
    };
    use std::fmt::Write as _;

    let mut source = String::from("class Factory:\n    def helper(value):\n        return value\n");
    for index in 0..12 {
        writeln!(
            source,
            "    @helper\n    def method_{index}(self):\n        return self"
        )
        .expect("write to a String");
    }
    let (_project, workspace) = inline_project::python_workspace(&[("main.py", &source)]);
    let query =
        CodeQuery::from_source("(callable-signature (enclosing-decl (language python (method))))")
            .expect("callable-signature query");
    reset_value_context_test_counts();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let used = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::CallableSignature { value } => value.python_used_in_class_body,
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(used.len(), 13, "{}", result.render_text());
    assert_eq!(
        used.iter().filter(|used| **used).count(),
        1,
        "only the helper is called by the class body: {}",
        result.render_text()
    );
    assert_eq!(
        value_context_test_counts().1,
        12,
        "each decorator is resolved once for the class, not once per method"
    );
}

fn assert_python_receiver_evidence(workspace: &WorkspaceAnalyzer) {
    let source = PYTHON_RECEIVER_SOURCE;
    let query =
        CodeQuery::from_source("(callable-signature (enclosing-decl (language python (method))))")
            .expect("callable-signature query");
    let detailed = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(detailed.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        detailed.result.results.len(),
        11,
        "{}",
        detailed.result.render_text()
    );

    let mut by_name = std::collections::HashMap::new();
    for (index, item) in detailed.result.results.iter().enumerate() {
        let CodeQueryResultValue::CallableSignature { value } = &item.value else {
            panic!("callable-signature returns signature rows");
        };
        let name = value
            .declaration
            .fq_name
            .rsplit('.')
            .next()
            .expect("method name");
        assert!(by_name.insert(name.to_owned(), (index, value)).is_none());
        let evidence = &detailed.evidence[index];
        assert_eq!(evidence.domain, DetailedCodeQueryDomain::CallableSignature);
        let byte_span = evidence.byte_span.as_ref().expect("method source span");
        assert_eq!(
            evidence.source_slice_sha256,
            Some(Sha256::digest(&source.as_bytes()[byte_span.clone()]).into())
        );
    }

    let (_, static_method) = by_name.get("static").expect("static method");
    assert_eq!(static_method.python_method_kind, Some("static"));
    assert_eq!(static_method.python_owner_is_metaclass, Some(false));

    let (_, class_method) = by_name.get("wrong_classmethod").expect("class method");
    assert_eq!(class_method.python_method_kind, Some("class"));
    assert_eq!(class_method.first_parameter.as_deref(), Some("wrong"));

    let (_, empty_class_method) = by_name
        .get("empty_classmethod")
        .expect("zero-parameter class method");
    assert_eq!(empty_class_method.python_method_kind, Some("class"));
    assert_eq!(empty_class_method.parameter_count, 0);

    let (_, instance_method) = by_name.get("instance").expect("instance method");
    assert_eq!(instance_method.python_method_kind, Some("instance"));

    let (_, assigned_static_method) = by_name
        .get("static_assigned")
        .expect("assigned static method");
    assert_eq!(assigned_static_method.python_method_kind, Some("static"));

    let (_, assigned_class_method) = by_name
        .get("class_assigned")
        .expect("assigned class method");
    assert_eq!(assigned_class_method.python_method_kind, Some("class"));

    let (_, metaclass_method) = by_name.get("meta_receiver").expect("metaclass method");
    assert_eq!(metaclass_method.python_method_kind, Some("instance"));
    assert_eq!(metaclass_method.python_owner_is_metaclass, Some(true));

    let (_, helper_method) = by_name.get("helper").expect("class-body helper");
    assert_eq!(helper_method.python_used_in_class_body, Some(true));

    let (_, interface_method) = by_name
        .get("interface_method")
        .expect("method on an imported Zope interface");
    assert_eq!(interface_method.python_owner_is_metaclass, Some(false));
    assert_eq!(interface_method.python_owner_is_zope_interface, Some(true));

    let (_, object_method) = by_name
        .get("object_method")
        .expect("method on an explicit object subclass");
    assert_eq!(object_method.python_owner_is_metaclass, Some(false));
    assert_eq!(object_method.python_owner_is_zope_interface, Some(false));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "6cef7ccd8373: Java callable signatures must not prepare unrelated resolution"
)]
fn callable_signature_java_cold_pinned_view_needs_no_resolution() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Example.java",
            "class Example { int f(int x) { return x; } }\n",
        )
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        project.project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("Java workspace");
    let pinned = workspace
        .pin_current_view(&CancellationToken::new())
        .expect("pinned view");
    let query =
        CodeQuery::from_source("(callable-signature (enclosing-decl (language java (method))))")
            .expect("query");
    let result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        result.result
    );
    assert!(!result.result.results.is_empty());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "985868e1e7d7: union of Java callable-signature and Python declarations must not require Python resolution"
)]
fn callable_signature_union_with_python_declarations_needs_no_python_resolution() {
    let project = InlineTestProject::new()
        .file(
            "Example.java",
            "class Example { int f(int x) { return x; } }\n",
        )
        .file("helper.py", "def greet():\n    return 1\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        project.project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("mixed workspace");
    let pinned = workspace
        .pin_current_view(&CancellationToken::new())
        .expect("pinned view");
    let query = CodeQuery::from_source(
        "(union (callable-signature (enclosing-decl (language java (method)))) (enclosing-decl (language python (function))))",
    )
    .expect("query");
    let result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        result.result
    );
    assert!(
        result
            .result
            .results
            .iter()
            .any(|item| matches!(item.value, CodeQueryResultValue::CallableSignature { .. }))
    );
    assert!(
        result
            .result
            .results
            .iter()
            .any(|item| matches!(item.value, CodeQueryResultValue::Declaration { .. }))
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "84cc6dba9a81: top-level Python callable signatures must stay complete on a cold pinned view"
)]
fn callable_signature_python_top_level_function_cold_pinned_view_is_complete() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("helper.py", "def greet(name):\n    return name\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        project.project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("Python workspace");
    let pinned = workspace
        .pin_current_view(&CancellationToken::new())
        .expect("pinned view");
    let query = CodeQuery::from_source(
        "(callable-signature (enclosing-decl (language python (function))))",
    )
    .expect("query");
    let result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        result.result
    );
    assert_eq!(result.result.results.len(), 1, "{:?}", result.result);
    assert!(matches!(
        result.result.results[0].value,
        CodeQueryResultValue::CallableSignature { .. }
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "84cc6dba9a81: mixed cold pinned callable-signature query must keep persisted signatures and fail closed on Python receiver evidence"
)]
fn callable_signature_mixed_cold_pinned_view_keeps_signatures_and_marks_method_receiver_unknown() {
    let project = InlineTestProject::new()
        .file(
            "Example.java",
            "class Example { int f(int x) { return x; } }\n",
        )
        .file(
            "service.py",
            "class Service:\n    def run(self, value):\n        return value\n",
        )
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        project.project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("mixed workspace");
    let pinned = workspace
        .pin_current_view(&CancellationToken::new())
        .expect("pinned view");
    let query =
        CodeQuery::from_source("(callable-signature (enclosing-decl (method)))").expect("query");
    let result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        matches!(
            result.result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{:?}",
        result.result
    );
    let signatures: Vec<_> = result
        .result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::CallableSignature { value } => Some(value),
            _ => None,
        })
        .collect();
    assert!(
        signatures
            .iter()
            .any(|sig| sig.declaration.fq_name == "Example.f"),
        "Java signature must remain available: {signatures:?}"
    );
    let python_sig = signatures
        .iter()
        .find(|sig| sig.declaration.fq_name.ends_with("Service.run"))
        .unwrap_or_else(|| panic!("Python signature must remain available: {signatures:?}"));
    assert_eq!(python_sig.python_method_kind, Some("unknown"));
    assert_eq!(python_sig.python_owner_is_metaclass, None);
    assert_eq!(python_sig.python_used_in_class_body, None);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "12d56e6ab6da: Python signature-parameters pipeline must stay complete without triggering Python resolution"
)]
fn signature_parameters_python_method_needs_no_python_resolution() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "service.py",
            "class Service:\n    def run(self, value):\n        return value\n",
        )
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("Python workspace");
    let query = CodeQuery::from_source(
        "(signature-parameters (callable-signature (enclosing-decl (language python (method)))))",
    )
    .expect("query");

    // Cold read-only pinned view: parameter rows stay complete with no incomplete diagnostic.
    let pinned = workspace
        .pin_current_view(&CancellationToken::new())
        .expect("pinned view");
    let pinned_result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        pinned_result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        pinned_result.result
    );
    assert_eq!(
        pinned_result.result.results.len(),
        2,
        "{:?}",
        pinned_result.result
    );

    // Cold writable workspace: parameter-only pipeline must not trigger Python resolution build.
    let writable_result = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        writable_result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        writable_result.result
    );
    assert_eq!(
        writable_result.result.results.len(),
        2,
        "{:?}",
        writable_result.result
    );
    let token = CancellationToken::new();
    let after_pin = workspace.pin_current_view(&token).expect("after pin");
    assert!(matches!(
        after_pin
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .expect("readiness check"),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared { .. }
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "12d56e6ab6da: signature-parameters filtered by Python receiver evidence must still prepare Python resolution"
)]
fn signature_parameters_filtered_by_python_receiver_prepares_python_resolution() {
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_python_analysis::analyzer::PythonAnalyzer;
    use brokk_bifrost_python_analysis::analyzer::python::native_request::{
        PythonNativeOpen, open_python_native_request,
    };
    let (_project, workspace) = inline_project::python_workspace(&[
        ("base.py", "class Base:\n    pass\n"),
        (
            "main.py",
            "from base import Base\n\nclass Child(Base):\n    def create(self, item):\n        return item\n",
        ),
    ]);
    let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).expect("Python delegate");
    assert!(matches!(
        open_python_native_request(python, &CancellationToken::new()).expect("open native request"),
        PythonNativeOpen::Unavailable {
            kind: "python_environment_unreconciled",
            ..
        }
    ));
    let query = CodeQuery::from_source(
        "(signature-parameters (filter :where ((python_owner_is_metaclass eq false)) (callable-signature (enclosing-decl (language python (method))))))",
    )
    .expect("query");
    let result = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        result.result
    );
    let labels: Vec<_> = result
        .result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::SignatureParameter { value } => value.label.as_str(),
            other => panic!("expected signature parameter, got {other:?}"),
        })
        .collect();
    assert_eq!(labels, vec!["self", "item"]);
    assert!(matches!(
        open_python_native_request(python, &CancellationToken::new()).expect("open native request"),
        PythonNativeOpen::Ready(_)
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "6aee9db4b286: decorated zero-argument evidence was lost on cold pinned Python views"
)]
fn decorated_zero_argument_syntax_is_available_without_python_resolution() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "service.py",
            "class Service:\n    @custom\n    def ping(): pass\n    def handle(self, item): pass\n",
        )
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("workspace");
    let token = CancellationToken::new();
    let pinned = workspace.pin_current_view(&token).expect("pin");
    let signatures = CodeQuery::from_source("(filter :where ((python_no_args_with_decorator eq true)) (callable-signature (enclosing-decl (language python (method)))))").expect("signature query");
    let result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &signatures,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        matches!(
            result.result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{:?}",
        result.result
    );
    assert_eq!(result.result.results.len(), 1, "{:?}", result.result);
    let CodeQueryResultValue::CallableSignature { value } = &result.result.results[0].value else {
        panic!("expected signature");
    };
    assert!(value.declaration.fq_name.ends_with("Service.ping"));
    assert_eq!(value.python_no_args_with_decorator, Some(true));
    assert_eq!(value.python_method_kind, Some("unknown"));
    let parameters = CodeQuery::from_source("(signature-parameters (filter :where ((python_no_args_with_decorator eq false)) (callable-signature (enclosing-decl (language python (method))))))").expect("parameter query");
    for analyzer in [pinned.analyzer().analyzer(), workspace.analyzer()] {
        let result = execute_code_query_detailed(
            analyzer,
            &parameters,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(
            result.result.completion(),
            CodeQueryCompletion::Complete,
            "{:?}",
            result.result
        );
        assert!(result.result.diagnostics.is_empty(), "{:?}", result.result);
        let labels: Vec<_> = result
            .result
            .results
            .iter()
            .map(|item| match &item.value {
                CodeQueryResultValue::SignatureParameter { value } => value.label.as_str(),
                other => panic!("expected signature parameter, got {other:?}"),
            })
            .collect();
        assert_eq!(labels, vec!["self", "item"]);
    }
    let after = workspace.pin_current_view(&token).expect("pin after query");
    assert!(matches!(
        after
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .expect("verify"),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared { .. }
    ));
}

#[test]
fn projected_callable_signature_demands_only_selected_python_receiver_columns() {
    let build_workspace = || {
        let project = InlineTestProject::with_language(Language::Python)
            .file("base.py", "class Base:\n    pass\n")
            .file(
                "service.py",
                concat!(
                    "from base import Base\n",
                    "class Service(Base):\n",
                    "    @custom\n",
                    "    def ping():\n",
                    "        pass\n",
                    "    def handle(self, item):\n",
                    "        return item\n",
                ),
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("workspace");
        (project, workspace)
    };
    let token = CancellationToken::new();

    // Ordinary and syntax-only projections stay complete on pinned and cold
    // writable workspaces without preparing Python resolution.
    let (_project, workspace) = build_workspace();
    let pinned = workspace.pin_current_view(&token).expect("pin");
    let ordinary = CodeQuery::from_source(
        "(project :columns (parameter_count) (callable-signature (enclosing-decl (language python (method)))))",
    )
    .expect("ordinary projection query");
    let syntax_only = CodeQuery::from_source(
        "(project :columns (python_no_args_with_decorator) (callable-signature (enclosing-decl (language python (method)))))",
    )
    .expect("syntax-only projection query");
    for query in [&ordinary, &syntax_only] {
        for analyzer in [pinned.analyzer().analyzer(), workspace.analyzer()] {
            let result = execute_code_query_detailed(
                analyzer,
                query,
                CodeQueryExecutionLimits::default(),
                None,
            );
            assert_eq!(
                result.result.completion(),
                CodeQueryCompletion::Complete,
                "{:?}",
                result.result
            );
            assert!(result.result.diagnostics.is_empty(), "{:?}", result.result);
            assert_eq!(result.result.results.len(), 2, "{:?}", result.result);
        }
    }
    let syntax_result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &syntax_only,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let mut decorated = syntax_result
        .result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::CallableSignature { value } => {
                value.python_no_args_with_decorator
            }
            other => panic!("expected signature, got {other:?}"),
        })
        .collect::<Vec<_>>();
    decorated.sort();
    assert_eq!(decorated, vec![Some(false), Some(true)]);
    let after = workspace.pin_current_view(&token).expect("pin after query");
    assert!(matches!(
        after
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .expect("verify"),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared { .. }
    ));

    // A nested projection aliasing a full receiver field or a pre-projection
    // filter on a full receiver field still prepares Python resolution.
    for source in [
        "(project :columns (kind) (project :columns ((python_method_kind kind)) (callable-signature (enclosing-decl (language python (method))))))",
        "(project :columns (parameter_count) (filter :where ((python_owner_is_metaclass eq false)) (callable-signature (enclosing-decl (language python (method))))))",
    ] {
        let (_project, workspace) = build_workspace();
        let query = CodeQuery::from_source(source).expect("full-demand projection query");
        let result = execute_code_query_detailed(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(
            result.result.completion(),
            CodeQueryCompletion::Complete,
            "{source}: {:?}",
            result.result
        );
        assert_eq!(
            result.result.results.len(),
            2,
            "{source}: {:?}",
            result.result
        );
        let after = workspace
            .pin_current_view(&token)
            .expect("pin after full query");
        assert!(matches!(
            after
                .analyzer()
                .ensure_resolution_for_languages(&[Language::Python], &token, &token)
                .expect("verify"),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "396b657ac032: right-hand filter field operands must contribute to Python receiver demand"
)]
fn signature_parameters_rhs_field_operand_prepares_python_resolution() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("base.py", "class Base:\n    pass\n")
        .file(
            "child.py",
            "from base import Base\n\nclass Child(Base):\n    def handle(self, item):\n        return item\n",
        )
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("workspace");
    let token = CancellationToken::new();
    let pinned = workspace.pin_current_view(&token).expect("pin");
    let query = CodeQuery::from_source(
        "(signature-parameters (filter :where ((python_no_args_with_decorator eq (field python_owner_is_metaclass))) (callable-signature (enclosing-decl (language python (method))))))",
    )
    .expect("query");
    let cold_pinned = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        matches!(
            cold_pinned.result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "cold pinned view must report incomplete when RHS filter field needs resolution: {:?}",
        cold_pinned.result
    );
    let result = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        result.result
    );
    let labels: Vec<_> = result
        .result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::SignatureParameter { value } => value.label.as_str(),
            other => panic!("expected signature parameter, got {other:?}"),
        })
        .collect();
    assert_eq!(labels, vec!["self", "item"]);
    let after = workspace.pin_current_view(&token).expect("pin after query");
    assert!(matches!(
        after
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .expect("verify"),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "1c86f7ccde38: file-of over Python callable signatures must not trigger native resolution"
)]
fn file_of_callable_signature_python_method_needs_no_python_resolution() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "service.py",
            "class Service:\n    def handle(self, item):\n        return item\n",
        )
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("workspace");
    let token = CancellationToken::new();
    let pinned = workspace.pin_current_view(&token).expect("pin");
    let query = CodeQuery::from_source(
        "(file-of (callable-signature (enclosing-decl (language python (method)))))",
    )
    .expect("query");
    for analyzer in [pinned.analyzer().analyzer(), workspace.analyzer()] {
        let result = execute_code_query_detailed(
            analyzer,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(
            result.result.completion(),
            CodeQueryCompletion::Complete,
            "{:?}",
            result.result
        );
        assert!(result.result.diagnostics.is_empty(), "{:?}", result.result);
        assert_eq!(result.result.results.len(), 1, "{:?}", result.result);
    }
    let after = workspace.pin_current_view(&token).expect("pin after query");
    assert!(matches!(
        after
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .expect("verify"),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared { .. }
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "1c86f7ccde38: occurrence target filter and projection must prepare lazy Python resolution"
)]
fn python_occurrence_target_fields_prepare_resolution_while_syntax_occurrences_stay_cold() {
    let build_workspace = || {
        let project = InlineTestProject::with_language(Language::Python)
            .file("base.py", "def target():\n    return 1\n")
            .file(
                "main.py",
                "from base import target\n\ndef use():\n    return target()\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("workspace");
        (project, workspace)
    };
    let token = CancellationToken::new();

    // 1. Syntax-only occurrence query stays complete on cold pinned view and
    // leaves a cold writable workspace unprepared.
    let (_project, workspace) = build_workspace();
    let pinned = workspace.pin_current_view(&token).expect("pin");
    let syntax_only =
        CodeQuery::from_source("(occurrences :class reference :role [value_reference])")
            .expect("syntax query");
    for analyzer in [pinned.analyzer().analyzer(), workspace.analyzer()] {
        let result = execute_code_query_detailed(
            analyzer,
            &syntax_only,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(
            result.result.completion(),
            CodeQueryCompletion::Complete,
            "{:?}",
            result.result
        );
        assert_eq!(result.result.results.len(), 1, "{:?}", result.result);
    }
    let still_cold = workspace
        .pin_current_view(&token)
        .expect("pin after syntax");
    assert!(matches!(
        still_cold
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .expect("verify"),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared { .. }
    ));

    // 2. Filtering on target_kind fails closed on a cold pinned view and
    // prepares Python resolution on a cold writable workspace.
    let target_filter = CodeQuery::from_source(
        "(filter :where ((target_kind eq (enum resolved))) (occurrences :class reference :role [value_reference]))",
    )
    .expect("target filter");
    let cold_filtered = execute_code_query_detailed(
        still_cold.analyzer().analyzer(),
        &target_filter,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        matches!(
            cold_filtered.result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{:?}",
        cold_filtered.result
    );
    let warm_filtered = execute_code_query_detailed(
        workspace.analyzer(),
        &target_filter,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        warm_filtered.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        warm_filtered.result
    );
    assert_eq!(
        warm_filtered.result.results.len(),
        1,
        "{:?}",
        warm_filtered.result
    );
    let after_filter = workspace
        .pin_current_view(&token)
        .expect("pin after filter");
    assert!(matches!(
        after_filter
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .expect("verify"),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
    ));

    // 3. Projecting target_kind on a fresh cold workspace also prepares Python
    // resolution and resolves the callee occurrence.
    let (_project2, workspace2) = build_workspace();
    let target_project = CodeQuery::from_source(
        "(project :columns (target_kind) (occurrences :class reference :role [value_reference]))",
    )
    .expect("target project");
    let projected = execute_code_query_detailed(
        workspace2.analyzer(),
        &target_project,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        projected.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        projected.result
    );
    assert_eq!(projected.result.results.len(), 1, "{:?}", projected.result);
    assert_eq!(
        projected.result.results[0]
            .value
            .row()
            .field("target_kind")
            .expect("target_kind"),
        Some(
            brokk_bifrost_rql_api::structural::results::CodeQueryRowScalarRef::ConstrainedEnum(
                "resolved"
            )
        )
    );
    let after_project = workspace2
        .pin_current_view(&token)
        .expect("pin after project");
    assert!(matches!(
        after_project
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .expect("verify"),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18626: a Python occurrence projection on a pinned mixed workspace must not require cold Go resolution"
)]
fn python_occurrence_target_projection_ignores_cold_go_on_pinned_view() {
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    use brokk_bifrost_rql_api::structural::results::CodeQueryRowScalarRef;

    let project = InlineTestProject::new()
        .file("base.py", "def target():\n    return 1\n")
        .file(
            "main.py",
            "from base import target\n\ndef use():\n    return target()\n",
        )
        .file("main.go", "package main\nfunc main() {}\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        project.project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("mixed workspace");
    let token = CancellationToken::new();
    assert!(matches!(
        workspace
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .unwrap(),
        ResolutionEnsureOutcome::Ready(_)
    ));
    let pinned = workspace.pin_current_view(&token).expect("pin");
    assert!(matches!(
        pinned
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Go], &token, &token)
            .unwrap(),
        ResolutionEnsureOutcome::NotPrepared { .. }
    ));
    let query = CodeQuery::from_source(
        "(project :columns (target_kind) (language python (occurrences :class reference :role [value_reference])))",
    )
    .expect("query");
    let result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        result.result
    );
    assert_eq!(result.result.results.len(), 1, "{:?}", result.result);
    assert_eq!(
        result.result.results[0]
            .value
            .row()
            .field("target_kind")
            .unwrap(),
        Some(CodeQueryRowScalarRef::ConstrainedEnum("resolved"))
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18660: parse deadline reported as content Unavailable, so consumers reused it as no syntax"
)]
fn python_signature_parse_deadline_is_incomplete_and_retries() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FORCED_PARSE_TIMEOUT_PATHS;
    struct ForcedPath(std::path::PathBuf);
    impl Drop for ForcedPath {
        fn drop(&mut self) {
            FORCED_PARSE_TIMEOUT_PATHS
                .lock()
                .unwrap()
                .retain(|path| path != &self.0);
        }
    }
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "main.py",
            "class C:\n    def __len__(self):\n        return 1\n",
        )
        .build();
    let analyzer = language_analyzer(Language::Python, project.project().clone());
    let seed =
        CodeQuery::from_sexp("(enclosing-decl (language python (method :name \"__len__\")))")
            .unwrap();
    let seeded = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &seed,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap()
    .result;
    assert_eq!(seeded.results.len(), 1, "{seeded:#?}");
    let guard = ForcedPath(project.file("main.py").abs_path());
    FORCED_PARSE_TIMEOUT_PATHS
        .lock()
        .unwrap()
        .push(guard.0.clone());
    let query = CodeQuery::from_sexp(
        "(callable-signature (enclosing-decl (language python (method :name \"__len__\"))))",
    )
    .unwrap();
    let run = || {
        execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result
    };
    let stopped = run();
    assert_ne!(
        stopped.completion(),
        CodeQueryCompletion::Complete,
        "{stopped:#?}"
    );
    assert!(
        stopped.diagnostics.iter().any(|d| d.code()
            == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
            && d.message().contains("syntax_preparation_deadline")),
        "{stopped:#?}"
    );
    assert!(stopped.results.iter().any(|row| matches!(&row.value, CodeQueryResultValue::CallableSignature { value } if value.special_method_reason == Some("syntax_preparation_deadline"))), "{stopped:#?}");
    drop(guard);
    let recovered = run();
    assert_eq!(
        recovered.completion(),
        CodeQueryCompletion::Complete,
        "{recovered:#?}"
    );
    assert!(
        recovered
            .results
            .iter()
            .any(|row| matches!(&row.value, CodeQueryResultValue::CallableSignature { value } if value.special_method_status == Some("compatible") && value.special_method_reason.is_none())),
        "{recovered:#?}"
    );
}

#[test]
fn occurrence_target_union_prepares_only_surviving_language() {
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    let project = InlineTestProject::new()
        .file("base.py", "def target():\n    return 1\n")
        .file("main.py", "from base import target\ntarget()\n")
        .file(
            "main.go",
            "package main\nfunc go_target() {}\nfunc main() { go_target() }\n",
        )
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        project.project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let token = CancellationToken::new();
    assert!(matches!(
        workspace
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .unwrap(),
        ResolutionEnsureOutcome::Ready(_)
    ));
    let pinned = workspace.pin_current_view(&token).unwrap();
    let query = CodeQuery::from_source("(union (project :columns (id) (filter :where ((target_kind eq (enum resolved))) (language python (occurrences :class reference :role [value_reference])))) (project :columns (id) (language go (occurrences :class reference :role [value_reference]))))").unwrap();
    let result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:?}",
        result.result
    );
    for expected in ["target", "go_target"] {
        assert!(
            result.result.results.iter().any(|item| matches!(
                &item.value,
                CodeQueryResultValue::Occurrence { value } if value.raw_spelling == expected
            )),
            "missing {expected}: {:?}",
            result.result
        );
    }
    assert!(matches!(
        pinned
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Go], &token, &token)
            .unwrap(),
        ResolutionEnsureOutcome::NotPrepared { .. }
    ));
}

#[test]
fn filtered_empty_occurrences_do_not_prepare_python() {
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def target():\n    return 1\ntarget()\n")
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .unwrap();
    let token = CancellationToken::new();
    let pinned = workspace.pin_current_view(&token).unwrap();
    let query = CodeQuery::from_source("(project :columns (target_kind) (filter :where ((class eq (enum declaration))) (occurrences :class reference :role [value_reference])))").unwrap();
    for analyzer in [pinned.analyzer().analyzer(), workspace.analyzer()] {
        let result = execute_code_query_detailed(
            analyzer,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(
            result.result.completion(),
            CodeQueryCompletion::Complete,
            "{:?}",
            result.result
        );
        assert!(result.result.results.is_empty());
    }
    let after = workspace.pin_current_view(&token).unwrap();
    assert!(matches!(
        after
            .analyzer()
            .ensure_resolution_for_languages(&[Language::Python], &token, &token)
            .unwrap(),
        ResolutionEnsureOutcome::NotPrepared { .. }
    ));
}

#[test]
fn cold_pinned_occurrence_target_reports_provider_unavailable() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def target():\n    return 1\ntarget()\n")
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .unwrap();
    let pinned = workspace
        .pin_current_view(&CancellationToken::new())
        .unwrap();
    let query = CodeQuery::from_source(
        "(project :columns (target_kind) (occurrences :class reference :role [value_reference]))",
    )
    .unwrap();
    let result = execute_code_query_detailed(
        pinned.analyzer().analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        matches!(
            result.result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{:?}",
        result.result
    );
    assert!(
        result
            .result
            .diagnostics
            .iter()
            .any(|d| d.code() == CodeQueryDiagnosticCode::SemanticProviderFailed),
        "{:?}",
        result.result
    );
}
