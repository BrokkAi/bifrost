use super::*;

#[brokk_bifrost_test_macros::hardwon(
    "54da9184f4aa: receiver stores and returned receiver values were classified as no read"
)]
#[test]
fn receiver_evaluation_includes_attribute_stores_and_return_values() {
    let source = "class Base:\n    def __init__(self):\n        self.setup()\n    def setup(self):\n        pass\nclass Store(Base):\n    def setup(self):\n        self.field = 1\nclass Return(Base):\n    def setup(self):\n        return self\nclass Argument(Base):\n    def setup(self):\n        consume(self)\nclass Augmented(Base):\n    def setup(self):\n        self.field += 1\n";
    let (_project, workspace) = inline_project::python_workspace(&[("sample.py", source)]);
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &CodeQuery::from_source(
            "(python-call-relations (enclosing-decl (language python (identifier))))",
        )
        .expect("query"),
    );
    let reads = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::PythonHierarchyFact { value }
                if value.outcome == "init_calls_subclass" =>
            {
                Some(value.target_reads_self)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        reads,
        [Some(true), Some(true), Some(true), Some(true)],
        "{}",
        result.render_text()
    );
}

fn query(files: &[(&str, &str)], source: &str) -> CodeQueryResult {
    let (_project, workspace) = inline_project::python_workspace(files);
    execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &CodeQuery::from_source(source).expect("query"),
    )
}

fn rule_rows(result: &CodeQueryResult) -> Vec<&CodeQueryPythonRuleFact> {
    result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::PythonRuleFact { value } => Some(value.as_ref()),
            _ => None,
        })
        .collect()
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18083: python_documentation script_module ignored path-evidence denials and listing omissions"
)]
fn python_documentation_script_module_hidden_importers() {
    use brokk_bifrost_analysis::analyzer::FileSetProject;
    use brokk_bifrost_core::analyzer::project::{
        WorkspaceFileOmission, WorkspaceFileOmissionReason,
    };
    use std::{path::PathBuf, sync::Arc};

    for (path, reason, visible_importer, expected) in [
        (
            "hidden",
            WorkspaceFileOmissionReason::WalkError,
            false,
            "unknown",
        ),
        (
            "hidden.py",
            WorkspaceFileOmissionReason::NotSupplied,
            false,
            "unknown",
        ),
        (
            "hidden.rs",
            WorkspaceFileOmissionReason::NotSupplied,
            false,
            "yes",
        ),
        (
            "hidden.py",
            WorkspaceFileOmissionReason::NotSupplied,
            true,
            "unknown", // Accepted limitation: hidden sources can invalidate visible edges.
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(
            root.join("candidate.py"),
            "\"\"\"A script.\"\"\"\nif __name__ == '__main__':\n    print('hello')\n",
        )
        .unwrap();
        if path == "hidden" {
            std::fs::create_dir(root.join(path)).unwrap();
            std::fs::write(root.join(path).join("importer.py"), "import candidate\n").unwrap();
        } else {
            std::fs::write(root.join(path), "import candidate\n").unwrap();
        }
        let mut supplied = vec![PathBuf::from("candidate.py")];
        if visible_importer {
            std::fs::write(root.join("visible.py"), "import candidate\n").unwrap();
            supplied.push(PathBuf::from("visible.py"));
        }
        let project = FileSetProject::from_listing(
            root,
            supplied,
            vec![WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: path.into(),
                reason,
                bounded: None,
            }],
        )
        .with_live_sources_subset();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(project),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let query = CodeQuery::from_source(
            "(python-documentation (enclosing-decl (where \"candidate.py\" (language python (module)))))",
        )
        .unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        );
        let rows = rule_rows(&result);
        assert!(!rows.is_empty(), "{path}: {}", result.render_text());
        assert!(
            rows.iter().all(|row| row.script_module == Some(expected)),
            "{path}: {}",
            result.render_text()
        );
        let gaps = result
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic
                    .message()
                    .starts_with("python_script_module: source inventory incomplete")
            })
            .collect::<Vec<_>>();
        assert_eq!(
            gaps.len(),
            usize::from(expected == "unknown"),
            "{path}: {}",
            result.render_text()
        );
        if expected == "unknown" {
            assert_eq!(
                semantic_diagnostic(gaps[0]).origin_paths(),
                &DiagnosticOriginPaths::LanguageFamily(DiagnosticLanguageFamily::Python)
            );
            assert!(!matches!(
                result.completion(),
                CodeQueryCompletion::Complete
            ));
        }
    }
}

#[cfg(unix)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18083: python_documentation script_module ignored path-evidence denials and listing omissions"
)]
fn python_documentation_script_module_path_denial() {
    use std::{collections::BTreeSet, os::unix::fs::symlink};
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file(
            "candidate.py",
            "\"\"\"A script.\"\"\"\nif __name__ == '__main__':\n    print('hello')\n",
        )
        .file("importer.py", "import candidate\n")
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("importer.py"), "import candidate\n").unwrap();
    let victim = project.file("importer.py");
    let swap = victim.abs_path();
    let target = outside.path().join("importer.py");
    brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::before_next_captured_selection(
        move || {
            std::fs::remove_file(&swap).unwrap();
            symlink(&target, &swap).unwrap();
        },
    );
    let workspace = workspace.update(&BTreeSet::from([victim]));
    assert!(
        !workspace
            .analyzer()
            .selected_path_evidence_denials()
            .is_empty()
    );
    let query = CodeQuery::from_source(
        "(python-documentation (enclosing-decl (language python (module))))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let rows = rule_rows(&result);
    assert!(!rows.is_empty(), "{}", result.render_text());
    assert!(
        rows.iter().all(|row| row.script_module == Some("unknown")),
        "{}",
        result.render_text()
    );
    assert!(
        result.diagnostics.iter().any(|diagnostic| diagnostic
            .message()
            .starts_with("python_script_module: source inventory incomplete")
            && diagnostic.message().contains("importer.py")),
        "{}",
        result.render_text()
    );
    assert!(!matches!(
        result.completion(),
        CodeQueryCompletion::Complete
    ));
    let gap = result
        .diagnostics
        .iter()
        .find(|d| {
            d.message()
                .starts_with("python_script_module: source inventory incomplete")
        })
        .unwrap();
    assert_eq!(
        semantic_diagnostic(gap).origin_paths(),
        &DiagnosticOriginPaths::LanguageFamily(DiagnosticLanguageFamily::Python)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18083: python_documentation script_module ignored path-evidence denials and listing omissions"
)]
fn python_documentation_script_module_admission_refusal() {
    let large = format!("# {}\n", "x".repeat(20_000));
    for (path, contents, language, expected) in [
        ("importer.py", large.as_str(), Language::Python, "unknown"),
        // The shared inventory drops binary refusals; a binary Python file
        // still hides a possible importer.
        ("binary.py", "\0", Language::Python, "unknown"),
        ("large.js", large.as_str(), Language::JavaScript, "yes"),
    ] {
        let project = InlineTestProject::new()
            .file(
                "candidate.py",
                "\"\"\"A script.\"\"\"\nif __name__ == '__main__':\n    print('hello')\n",
            )
            .file(path, contents)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        assert!(
            workspace
                .analyzer()
                .known_refused_sources()
                .iter()
                .any(|(lang, _)| *lang == language)
        );
        let query = CodeQuery::from_source(
            "(python-documentation (enclosing-decl (language python (module))))",
        )
        .unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        );
        let rows = rule_rows(&result);
        assert!(!rows.is_empty(), "{}", result.render_text());
        assert!(
            rows.iter().all(|row| row.script_module == Some(expected)),
            "{}",
            result.render_text()
        );
        let gaps = result
            .diagnostics
            .iter()
            .filter(|d| {
                d.message()
                    .starts_with("python_script_module: source inventory incomplete")
            })
            .collect::<Vec<_>>();
        assert_eq!(gaps.len(), usize::from(language == Language::Python));
        if let Some(gap) = gaps.first() {
            assert_eq!(
                semantic_diagnostic(*gap).origin_paths(),
                &DiagnosticOriginPaths::LanguageFamily(DiagnosticLanguageFamily::Python)
            );
        }
    }
}

#[test]
fn unittest_assertions_recognize_imported_test_case_spellings() {
    for import in [
        "from unittest import TestCase",
        "from unittest.case import TestCase",
        "from unittest.case import TestCase as TC",
    ] {
        let base = if import.ends_with("TC") {
            "TC"
        } else {
            "TestCase"
        };
        let source = format!(
            "{import}\nclass Checks({base}):\n    def check(self):\n        assert False\n"
        );
        let result = query(
            &[("sample.py", &source)],
            "(python-assertion-context (language python (assertion)))",
        );
        assert_eq!(
            rule_rows(&result)
                .iter()
                .map(|r| r.test_scope)
                .collect::<Vec<_>>(),
            [Some("yes")],
            "{import}: {}",
            result.render_text()
        );
    }
}

#[test]
fn class_state_tracks_store_targets_and_constructor_names() {
    for (body, stateful, special) in [
        (
            "def run(self, mapping, key):\n        mapping[key] = 1",
            true,
            false,
        ),
        (
            "def run(self, mapping, key):\n        return mapping[key]",
            false,
            false,
        ),
        (
            "def run(self, obj):\n        return (local := obj.field)",
            false,
            false,
        ),
        ("def run(self, obj):\n        obj.field = 1", true, false),
        (
            "def run(self, resource):\n        with resource.context as local:\n            pass",
            false,
            false,
        ),
        (
            "def __new__(cls):\n        return object.__new__(cls)",
            false,
            false,
        ),
        ("def __str__(self):\n        return 'value'", false, true),
    ] {
        let source = format!("class Ordinary:\n    {body}\n");
        let result = query(
            &[("sample.py", &source)],
            "(python-useless-class (enclosing-decl (language python (identifier))))",
        );
        let rows = rule_rows(&result);
        assert_eq!(
            rows.iter()
                .map(|r| (r.is_stateful, r.has_special_method))
                .collect::<Vec<_>>(),
            [(Some(stateful), Some(special))],
            "{body}: {}",
            result.render_text()
        );
    }
}

#[test]
fn literal_destructor_conditions_prune_only_impossible_branches() {
    for (condition, expected) in [
        ("10", 2),
        ("0x10", 2),
        ("True", 2),
        ("not False", 2),
        ("0", 1),
        ("False", 1),
        ("not True", 1),
    ] {
        let source = format!(
            "class Destructor:\n    def __del__(self, flag):\n        if {condition}:\n            if flag:\n                pass\n"
        );
        let result = query(
            &[("sample.py", &source)],
            "(python-overly-complex-delete (enclosing-decl (language python (identifier))))",
        );
        assert_eq!(
            rule_rows(&result)
                .iter()
                .map(|r| r.cyclomatic_complexity)
                .collect::<Vec<_>>(),
            [Some(expected)],
            "{condition}: {}",
            result.render_text()
        );
    }
}

#[test]
fn fact_identity_includes_owner_and_anchor_extent() {
    let fact = |source: &str, selector: &str| {
        let result = query(&[("sample.py", source)], selector);
        let rows = rule_rows(&result);
        assert_eq!(rows.len(), 1, "{}", result.render_text());
        rows[0].clone()
    };
    let selector = "(python-documentation (enclosing-decl (language python (identifier))))";
    let first = fact("def alpha():\n    x = 1\n    return x\n", selector);
    let replay = fact("def alpha():\n    x = 1\n    return x\n", selector);
    let renamed = fact("def bravo():\n    x = 1\n    return x\n", selector);
    assert_eq!(first.id, replay.id);
    assert_ne!(first.owner_id, renamed.owner_id);
    assert_eq!(first.range, renamed.range);
    assert_ne!(first.id, renamed.id);
    let selector = "(python-assertion-context (language python (assertion)))";
    let short = fact("assert True\n", selector);
    let long = fact("assert True or False\n", selector);
    assert_eq!(short.range.start_column, long.range.start_column);
    assert_eq!(short.owner_id, long.owner_id);
    assert_ne!(short.range.end_column, long.range.end_column);
    assert_ne!(short.id, long.id);
}

#[test]
fn documentation_diagnostics_deduplicate_per_file_and_namespace() {
    let source = "def first():\n    return 1\ndef second():\n    return 2\nbroken = (\n";
    let result = query(
        &[("one.py", source), ("two.py", source)],
        "(python-documentation (enclosing-decl (language python (identifier))))",
    );
    let messages = result
        .diagnostics
        .iter()
        .filter(|d| d.message().contains("syntax"))
        .map(|d| d.message())
        .collect::<Vec<_>>();
    assert_eq!(
        messages,
        [
            "python_documentation_incomplete: syntax unavailable at one.py",
            "python_documentation_incomplete: syntax unavailable at two.py"
        ],
        "{}\n{:#?}",
        result.render_text(),
        result.diagnostics
    );
}

#[test]
fn lexical_super_parameter_does_not_prove_trivial_delegation() {
    let source = "class Middle:\n    def __init__(self, super):\n        super().__init__()\nclass Child(Middle):\n    def __init__(self, factory):\n        Middle.__init__(self, factory)\n        Middle.__init__(self, factory)\n";
    let result = query(
        &[("sample.py", source)],
        "(python-call-relations (enclosing-decl (language python (identifier))))",
    );
    let flags = result
        .results
        .iter()
        .filter_map(|i| match &i.value {
            CodeQueryResultValue::PythonHierarchyFact { value }
                if value.outcome == "multiple_calls" =>
            {
                Some(value.target_non_trivial)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(flags, [Some(true)], "{}", result.render_text());
}
#[brokk_bifrost_test_macros::hardwon(
    "54da9184f4aa: unknown receiver reads emitted an unregistered hierarchy reason and panicked"
)]
#[test]
fn receiver_global_declarations_keep_reads_unknown() {
    let result = query(
        &[(
            "sample.py",
            "class Base:\n    def __init__(self):\n        self.setup()\n    def setup(self):\n        pass\nclass Child(Base):\n    def setup(self):\n        global external\n        external = 1\n",
        )],
        "(python-call-relations (enclosing-decl (language python (identifier))))",
    );
    let reads = result
        .results
        .iter()
        .filter_map(|i| match &i.value {
            CodeQueryResultValue::PythonHierarchyFact { value }
                if value.outcome == "init_calls_subclass" =>
            {
                Some((value.target_reads_self, value.coverage, value.reason))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        reads,
        [(None, "open", Some("target_receiver_read_unavailable"))],
        "{}",
        result.render_text()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21235: call bindings solved type flow for receiver calls whose dispatch answer could not use the proof"
)]
fn receiver_type_flow_runs_only_when_the_dispatch_answer_can_use_it() {
    let bindings = |source: &str| {
        let (_project, workspace) = inline_project::python_workspace(&[("sample.py", source)]);
        let mut query =
            CodeQuery::from_source("(call-bindings (call-shape (language python (call))))")
                .expect("query");
        query.execution_mode = CodeQueryExecutionMode::Profile;
        let CodeQueryResponse::Profile(profile) = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        ) else {
            panic!("expected profile")
        };
        let last = profile
            .result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::CallBinding { value } => Some(value.as_ref().clone()),
                _ => None,
            })
            .max_by_key(|value| value.range.start_line)
            .unwrap_or_else(|| panic!("{source}: {}", profile.result.render_text()));
        (last, profile.work.semantic.type_flow.solves)
    };

    // The callee lookup is incomplete and dispatch names no closable target.
    for source in [
        "def f(obj):\n    obj.close()\n",
        "class A:\n    def close(self): pass\nclass B(A):\n    def close(self): pass\ndef f(flag):\n    a = A() if flag else B()\n    a.close()\n",
        "class A:\n    def __init__(self, x):\n        self.x = x\n    def g(self):\n        self.x.go()\n",
    ] {
        let (row, solves) = bindings(source);
        assert_eq!(row.reason, Some("callee_incomplete"), "{source}: {row:#?}");
        assert_eq!(row.dispatch_outcome, "unproven", "{source}: {row:#?}");
        assert_eq!(row.dispatch_coverage, "open", "{source}: {row:#?}");
        assert_eq!(solves, 0, "{source}: {row:#?}");
    }

    // A complete lookup still asks for the proof, whichever way it decides.
    let (row, solves) =
        bindings("class A:\n    def close(self): pass\ndef f():\n    a = A()\n    a.close()\n");
    assert_eq!(solves, 1, "{row:#?}");
    assert_eq!(row.dispatch_outcome, "resolved", "{row:#?}");
    assert_eq!(row.dispatch_proof, Some("proven"), "{row:#?}");
    let (row, solves) = bindings(
        "class A:\n    def close(self): pass\n    def g(self):\n        self.close()\nclass B(A):\n    def close(self): pass\n",
    );
    assert_eq!(solves, 1, "{row:#?}");
    assert_eq!(row.dispatch_outcome, "unproven", "{row:#?}");
}
