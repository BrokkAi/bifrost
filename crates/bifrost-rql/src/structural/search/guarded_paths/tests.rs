use super::super::tests::inline_project::{BuiltInlineTestProject, InlineTestProject};
use super::*;
use crate::analyzer::AnalyzerConfig;

fn prepare_rust_for_test(workspace: &crate::analyzer::WorkspaceAnalyzer) {
    let token = crate::cancellation::CancellationToken::new();
    let outcome = workspace
        .ensure_resolution_for_languages(&[crate::analyzer::Language::Rust], &token, &token)
        .unwrap();
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
}

/// The rows and query-level outcome of one guarded-paths query.
struct Run {
    store_error: Option<String>,
    rows: Vec<CodeQueryGuardedPath>,
    completion: CodeQueryCompletion,
    diagnostics: Vec<(CodeQueryDiagnosticCode, String)>,
    files: Vec<String>,
    text: String,
    feasibility_advisories: usize,
    projection_incompleteness: usize,
    /// Each diagnostic's code and incompleteness class, as `Debug` text.
    causes: Vec<(CodeQueryDiagnosticCode, String)>,
    execution_dependences: usize,
}

fn run(language: Language, file: &str, source: &str, query: &str) -> Run {
    run_with_oracle(language, file, source, query, true)
}

/// Run one query with the test-only family oracle optionally disabled. A
/// counted test disables it so the oracle's own proof work is not measured.
fn run_with_oracle(language: Language, file: &str, source: &str, query: &str, oracle: bool) -> Run {
    let mut files = vec![(file, source)];
    if language == Language::Rust {
        // Without a manifest the implicit prelude is unproven, and an
        // unqualified standard macro correctly stays unresolved.
        files.push((
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ));
    }
    run_files_with_oracle(language, &files, query, oracle)
}

fn run_files(language: Language, files: &[(&str, &str)], query: &str) -> Run {
    run_files_with_oracle(language, files, query, true)
}

fn run_files_with_oracle(
    language: Language,
    files: &[(&str, &str)],
    query: &str,
    oracle: bool,
) -> Run {
    traverse::ORACLE.with(|enabled| enabled.set(oracle));
    LAST_STATES.with(|count| count.set(0));
    LAST_REACH_VISITS.with(|count| count.set(0));
    LAST_BFS_CHECKS.with(|count| count.set(0));
    let mut project = InlineTestProject::with_language(language);
    for (file, source) in files {
        project = project.file(*file, *source);
    }
    let project = project.build();
    run_project_with_oracle(&project, query, oracle)
}

fn run_project(project: &BuiltInlineTestProject, query: &str) -> Run {
    run_project_with_oracle(project, query, true)
}

fn run_project_with_oracle(project: &BuiltInlineTestProject, query: &str, oracle: bool) -> Run {
    traverse::ORACLE.with(|enabled| enabled.set(oracle));
    LAST_STATES.with(|count| count.set(0));
    LAST_REACH_VISITS.with(|count| count.set(0));
    LAST_BFS_CHECKS.with(|count| count.set(0));
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    if workspace.analyzer().languages().contains(&Language::Rust) {
        prepare_rust_for_test(&workspace);
    }
    let mut query = crate::structural::CodeQuery::from_sexp(query).unwrap();
    // Inspect the whole admitted family, beyond the product default display limit.
    query.limit = 10_000;
    let scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
    let (response, reads) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        )
    });
    let result = response.result().unwrap();
    Run {
        store_error: scope.store_error().map(|error| error.to_string()),
        execution_dependences: reads.execution_dependences(),
        text: result.render_text(),
        projection_incompleteness: result
            .diagnostics
            .iter()
            .filter(|d| {
                d.code() == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    && d.impact() == CodeQueryDiagnosticImpact::Incomplete
                    && d.incompleteness() == Incompleteness::Content
                    && d.message().contains("file-of projected a guarded-path")
            })
            .count(),
        feasibility_advisories: result
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.code() == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    && diagnostic.impact() == CodeQueryDiagnosticImpact::Advisory
                    && diagnostic.message().contains("does not SMT-decide")
            })
            .count(),
        rows: result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::GuardedPath { value } => Some((**value).clone()),
                _ => None,
            })
            .collect(),
        files: result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::File { value } => Some(value.path.clone()),
                _ => None,
            })
            .collect(),
        completion: result.completion(),
        causes: result
            .diagnostics
            .iter()
            .map(|d| (d.code(), format!("{:?}", d.incompleteness())))
            .collect(),
        diagnostics: result
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code(), diagnostic.message().to_owned()))
            .collect(),
    }
}

fn rust(source: &str, function: &str, event: &str) -> Run {
    run(
        Language::Rust,
        "src/lib.rs",
        source,
        &format!(
            "(guarded-paths :event {event} :depth 0 (procedure-of (function :name \"{function}\")))"
        ),
    )
}

fn rows_for<'r>(run: &'r Run, target: &str) -> Vec<&'r CodeQueryGuardedPath> {
    run.rows
        .iter()
        .filter(|row| row.event.target_or_place.as_deref() == Some(target))
        .collect()
}

fn one_row_for<'r>(run: &'r Run, target: &str) -> &'r CodeQueryGuardedPath {
    let rows = rows_for(run, target);
    assert_eq!(rows.len(), 1, "{target}: {:?}", run.rows);
    rows[0]
}

fn opens(row: &CodeQueryGuardedPath) -> Vec<GuardedPathOpenKind> {
    row.open.iter().map(|open| open.kind).collect()
}

fn is_incomplete(run: &Run) -> bool {
    matches!(run.completion, CodeQueryCompletion::Incomplete { .. })
}

fn has_partial(run: &Run, needle: &str) -> bool {
    run.diagnostics.iter().any(|(code, message)| {
        *code == CodeQueryDiagnosticCode::SemanticAnalysisPartial && message.contains(needle)
    })
}

/// The guards of a row and of every arm of every folded decision.
fn all_guards(row: &CodeQueryGuardedPath) -> Vec<&GuardedPathGuard> {
    let mut guards: Vec<&GuardedPathGuard> = row.guards.iter().collect();
    let mut pending: Vec<&GuardedPathAlternatives> = row.alternatives.iter().collect();
    while let Some(entry) = pending.pop() {
        for arm in &entry.arms {
            guards.extend(arm.guards.iter());
            pending.extend(arm.alternatives.iter());
        }
    }
    guards
}

fn guard_texts(row: &CodeQueryGuardedPath) -> Vec<(Option<String>, Option<bool>)> {
    row.guards
        .iter()
        .map(|guard| (guard.normalized.clone(), guard.polarity))
        .collect()
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a98a6bfc82db: non-call guarded-paths seeds must be invalid even when no rows survive"
)]
fn non_call_structural_seed_is_invalid() {
    use super::super::tests::inline_project::InlineTestProject;
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def run():\n    pass\n")
        .build();
    let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        "(guarded-paths :direction outgoing :event call :depth 0 (function))",
    )
    .unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Invalid { codes }
        if codes.contains(&CodeQueryDiagnosticCode::InvalidPlan)),
        "{result:?}"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message().contains("call expression"))
    );
}

#[test]
fn guarded_path_projections_use_the_event_location() {
    let root = tempfile::tempdir().unwrap();
    let row = brokk_bifrost_rql_api::structural::results::guarded_path_fixture();
    let json = serde_json::to_value(&row).unwrap();
    assert_eq!(json["direction"], "incoming");
    assert_eq!(json["event"]["raise_certainty"], "explicit_throw");
    assert_eq!(
        serde_json::from_value::<CodeQueryGuardedPath>(json).unwrap(),
        row
    );
    let procedure_file = ProjectFile::new(root.path(), &row.procedure.file);
    let event_file = ProjectFile::new(root.path(), row.event.file.as_ref().unwrap());
    let mut value = GuardedPathValue {
        procedure_file,
        event_location: Some((event_file.clone(), None)),
        row,
    };
    for direction in [
        GuardedPathDirection::Outgoing,
        GuardedPathDirection::Incoming,
    ] {
        value.row.direction = direction;
        let public_row = CodeQueryResultValue::GuardedPath {
            value: Box::new(value.row.clone()),
        };
        assert_eq!(public_row.display_range(), value.row.event.range);
        let fields = public_row.row();
        assert_eq!(
            fields.field("event_file").unwrap(),
            Some(CodeQueryRowScalarRef::String("event.rs"))
        );
        assert_eq!(
            fields.field("event_kind").unwrap(),
            Some(CodeQueryRowScalarRef::ConstrainedEnum("raise"))
        );
        assert_eq!(fields.field("event_async_mode").unwrap(), None);
        assert_eq!(
            fields.field("guard_count").unwrap(),
            Some(CodeQueryRowScalarRef::Integer(0))
        );
        assert_eq!(value.result_ref().path(), "event.rs");
        assert_eq!(value.event_file(), Some(&event_file));
    }
    value.event_location = None;
    value.row.event.file = None;
    value.row.event.range = None;
    assert!(value.row.pivot.is_some());
    assert_eq!(value.event_file(), None);
}

#[test]
fn rspack_stylesheet_call_carries_its_guards_and_reaching_definitions() {
    let source = "function load(installedChunks, chunkId, CSS_MATCHER, promises) {\n  var installedChunkData = installedChunks[chunkId] ? installedChunks[chunkId] : undefined;\n  if (installedChunkData !== 0) {\n    if (!installedChunkData) {\n      if (CSS_MATCHER) {\n        var promise = new Promise(function (resolve, reject) {\n          installedChunkData = installedChunks[chunkId] = [resolve, reject];\n        });\n        promises.push(promise);\n        loadStylesheet(chunkId);\n      }\n    }\n  }\n}\n";
    let run = run(
        Language::JavaScript,
        "css_loading_with_loading.js",
        source,
        r#"(guarded-paths :event "call" :depth 0 (call :name "loadStylesheet"))"#,
    );
    assert!(!run.rows.is_empty(), "{:?}", run.diagnostics);
    for row in &run.rows {
        assert_eq!(row.event.target_or_place.as_deref(), Some("loadStylesheet"));
        let texts: Vec<_> = row
            .guards
            .iter()
            .map(|guard| guard.normalized.clone().unwrap_or_default())
            .collect();
        assert!(
            texts.ends_with(&[
                "installedChunkData !== 0".to_owned(),
                "!installedChunkData".to_owned(),
                "CSS_MATCHER".to_owned()
            ]),
            "{texts:?}"
        );
        let first = row
            .guards
            .iter()
            .find(|guard| guard.normalized.as_deref() == Some("installedChunkData !== 0"))
            .unwrap();
        assert!(!first.reaching_defs.is_empty(), "{first:?}");
        let snippets: Vec<_> = first
            .reaching_defs
            .iter()
            .map(|definition| definition.snippet.clone().unwrap_or_default())
            .collect();
        assert!(
            snippets
                .iter()
                .all(|snippet| !snippet.contains("[resolve, reject]")),
            "the callback write must not reach the decision: {snippets:?}"
        );
        assert!(
            snippets
                .iter()
                .any(|snippet| snippet
                    .starts_with("installedChunkData = installedChunks[chunkId] ?")),
            "{snippets:?}"
        );
    }
}

#[test]
fn restore_snapshot_calls_carry_guards_and_ordered_predecessors() {
    let source = "fn restore_git_snapshot_for_session(repo: &Repo, committed_bundle: &[u8], branch: Option<&str>) -> Result<(), Error> {\n    restore_contents(repo)?;\n    if committed_bundle.is_empty() {\n        return Ok(());\n    }\n    if let Some(branch) = branch {\n        verify_ref(repo, branch)?;\n        let checkout_target = branch_ref(branch);\n        checkout(repo, checkout_target);\n    } else {\n        checkout(repo, head_ref());\n    }\n    Ok(())\n}\n";
    let run = rust(source, "restore_git_snapshot_for_session", "call");
    let restore = rows_for(&run, "restore_contents");
    assert_eq!(restore.len(), 1, "{:?}", run.rows.len());
    let checkouts = rows_for(&run, "checkout");
    let bound = checkouts
        .iter()
        .find(|row| row.event.operands == ["repo", "checkout_target"])
        .expect("the branch checkout binds checkout_target");
    let texts = guard_texts(bound);
    assert!(
        texts.contains(&(Some("committed_bundle.is_empty()".to_owned()), Some(false))),
        "{texts:?}"
    );
    assert!(
        bound.guards.iter().any(
            |guard| guard.kind == GuardedPathGuardKind::PatternTestOpaque
                && guard.normalized.as_deref() == Some("let Some(branch) = branch")
                && guard.polarity == Some(true)
        ),
        "{:?}",
        bound.guards
    );
    let verify = bound
        .prior
        .iter()
        .find(|prior| prior.target_or_place.as_deref() == Some("verify_ref"))
        .expect("the ref check precedes the checkout");
    assert_eq!(
        verify.ordering,
        GuardedPathPriorOrdering::AlwaysBeforeOnRepresentedGraph
    );
    let absent = checkouts
        .iter()
        .find(|row| row.event.operands == ["repo", "head_ref()"])
        .expect("the branch-absent checkout exists");
    assert!(
        absent.guards.iter().any(
            |guard| guard.kind == GuardedPathGuardKind::PatternTestOpaque
                && guard.polarity == Some(false)
        ),
        "{:?}",
        absent.guards
    );
}

#[test]
fn declaration_initializers_are_not_writes() {
    let source = "fn classify_prompt_completion(prompt: &str) -> Kind {\n    let normalized = prompt.trim().to_lowercase();\n    let kind = if normalized.starts_with(\"y\") { Kind::Yes } else { Kind::No };\n    let t = (kind, 1);\n    kind\n}\n";
    let run = rust(source, "classify_prompt_completion", "write");
    assert!(run.rows.is_empty(), "{:?}", run.rows);
}

#[test]
fn reassignments_and_stores_are_writes_and_try_is_not() {
    for (source, function, count) in [
        ("fn f() { let mut x = 0; x = 1; }\n", "f", 1),
        ("fn f() { let mut x; x = 1; }\n", "f", 1),
        (
            "fn f(x: Option<i32>) -> Option<i32> {\n    let y = x?;\n    Some(y)\n}\n",
            "f",
            0,
        ),
        (
            "struct S { view: i32 }\nfn f(s: &mut S) { s.view = 1; }\n",
            "f",
            1,
        ),
    ] {
        let run = rust(source, function, "write");
        assert_eq!(run.rows.len(), count, "{source}: {:?}", run.rows);
    }
}

#[test]
fn guarded_match_arms_never_exclude_earlier_patterns() {
    let source = "fn f(n: i32) {\n    match n { 0 if p() => a(), 0 => b(), _ => c() }\n}\nfn g(n: i32) {\n    match n { 0 => a(), 1 => b(), _ => c() }\n}\n";
    let guarded = rust(source, "f", "call");
    let rows = rows_for(&guarded, "b");
    assert!(!rows.is_empty());
    for row in &rows {
        assert!(
            all_guards(row)
                .iter()
                .all(|guard| guard.prior_arms_unselected.is_empty()),
            "{:?}",
            row.guards
        );
    }
    assert!(rows.iter().any(|row| {
        opens(row).contains(&GuardedPathOpenKind::GuardedMatchDispatchOpen)
            && all_guards(row).iter().any(|guard| {
                guard.kind == GuardedPathGuardKind::MatchArmSelected
                    && guard.pattern_text.as_deref() == Some("0")
                    && guard.prior_arm_guards_possible.len() == 1
            })
    }));
    assert!(is_incomplete(&guarded));
    assert!(has_partial(&guarded, "GuardedMatchDispatchOpen"));

    let plain = rust(source, "g", "call");
    let row = one_row_for(&plain, "c");
    let arm = row
        .guards
        .iter()
        .find(|guard| guard.kind == GuardedPathGuardKind::MatchArmSelected)
        .unwrap();
    assert_eq!(arm.pattern_text.as_deref(), Some("_"));
    assert_eq!(arm.prior_arms_unselected.len(), 2);
    assert!(!opens(row).contains(&GuardedPathOpenKind::GuardedMatchDispatchOpen));
}

#[test]
fn guarded_match_open_keeps_each_frames_file_for_equal_ranges() {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        ("src/lib.rs", "mod a; mod b;"),
        (
            "src/a.rs",
            "pub fn outer(n: i32) { match n { 0 if p() => {}, _ => crate::b::inner(n) } } fn p() -> bool { true }",
        ),
        (
            "src/b.rs",
            "pub fn inner(n: i32) { match n { 0 if p() => {}, _ => hit() } } fn p() -> bool { true }",
        ),
    ];
    let result = run_files(
        Language::Rust,
        &files,
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name "outer")))"#,
    );
    let row = one_row_for(&result, "hit");
    let mut guarded: Vec<_> = all_guards(row)
        .into_iter()
        .flat_map(|guard| {
            guard
                .prior_arm_guards_possible
                .iter()
                .map(|range| (guard.file.clone(), *range))
        })
        .collect();
    guarded.sort_unstable();
    guarded.dedup();
    assert_eq!(guarded.len(), 2, "{row:#?}");
    assert_eq!(guarded[0].0.as_deref(), Some("src/a.rs"));
    assert_eq!(guarded[1].0.as_deref(), Some("src/b.rs"));
    assert_eq!(guarded[0].1, guarded[1].1);
    let open = row
        .open
        .iter()
        .find(|open| open.kind == GuardedPathOpenKind::GuardedMatchDispatchOpen)
        .expect("both frames' guarded arms are reported");
    for item in &guarded {
        assert!(open.detail.contains(&format!("{item:?}")), "{open:#?}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15732: a fact-less edge fabricated a wrong-polarity Condition guard of the arm's own pattern"
)]
fn selected_unguarded_match_arm_has_no_phantom_guard() {
    // Every unguarded Rust arm lowers to decision -> pattern -> body. The
    // second edge has no guard fact. Its gap stays (nothing proves it is no
    // choice), but it must not show a `Condition` guard (polarity false, the
    // arm's own pattern text): the only guard is MatchArmSelected(true).
    let source = "enum I { Cancel, Submit(u32) }\nfn f(i: Option<I>) {\n    match i {\n        Some(I::Submit(_)) => a(),\n        Some(I::Cancel) => b(),\n        _ => c(),\n    }\n}\n";
    let run = rust(source, "f", "call");
    assert!(is_incomplete(&run));
    for target in ["a", "b", "c"] {
        let row = one_row_for(&run, target);
        assert!(!row.complete, "{target}");
        assert!(
            opens(row).contains(&GuardedPathOpenKind::SemanticGap),
            "{target}"
        );
        assert_eq!(row.guards.len(), 1, "{target}: {:?}", row.guards);
        assert_eq!(row.guards[0].kind, GuardedPathGuardKind::MatchArmSelected);
        assert_eq!(row.guards[0].polarity, Some(true));
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15732: a single-arm Rust match must keep its MatchArmSelected guard"
)]
fn single_arm_match_keeps_its_arm_guard() {
    // One variant: the match decision has a single successor, and that edge is
    // the real dispatch edge, which has a rendering (the arm guard).
    let source = "enum E { A }\nfn f(e: E) {\n    match e {\n        E::A => a(),\n    }\n}\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "a");
    assert!(
        row.guards
            .iter()
            .any(|guard| guard.kind == GuardedPathGuardKind::MatchArmSelected
                && guard.polarity == Some(true))
    );
    assert!(
        row.guards
            .iter()
            .all(|guard| guard.kind == GuardedPathGuardKind::MatchArmSelected)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16466: `if let` used to continue through a fact-less conditional edge, leaving the row incomplete"
)]
fn if_let_has_only_its_pattern_test() {
    let source = "fn f(o: Option<u32>) {\n    if let Some(x) = o {\n        a(x);\n    }\n}\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "a");
    assert_eq!(row.guards.len(), 1, "{:?}", row.guards);
    assert_eq!(row.guards[0].kind, GuardedPathGuardKind::PatternTestOpaque);
    assert_eq!(row.guards[0].polarity, Some(true));
    assert!(
        row.complete,
        "the pattern-success continuation is normal, so no gap remains: {:?}",
        row.open
    );
    assert!(!opens(row).contains(&GuardedPathOpenKind::SemanticGap));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16466: `while let` keeps its pattern guard and stays open for loop history, not for a guard gap"
)]
fn while_let_keeps_its_pattern_guard_and_loop_history_open() {
    let source = "fn f(o: Option<u32>) {\n    while let Some(x) = o {\n        a(x);\n    }\n}\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "a");
    assert_eq!(row.guards.len(), 1, "{:?}", row.guards);
    assert_eq!(row.guards[0].kind, GuardedPathGuardKind::PatternTestOpaque);
    assert_eq!(row.guards[0].polarity, Some(true));
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
    assert!(!opens(row).contains(&GuardedPathOpenKind::SemanticGap));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15732: a fact-less matches! decision fabricated Condition guards of its own text"
)]
fn factless_decision_shows_only_its_gap() {
    // `matches!` lowers to a decision with no guard fact of its own. Its gap
    // keeps both rows incomplete, but the only guard a row may show is the
    // `if` condition itself, true in `a` and false in `b`; the fact-less edge
    // shows nothing, so no row holds both polarities of the condition text.
    let source = "fn f(o: Option<u32>) {\n    if matches!(o, Some(_)) {\n        a();\n    } else {\n        b();\n    }\n}\n";
    let run = rust(source, "f", "call");
    for (target, polarity) in [("a", true), ("b", false)] {
        let rows = rows_for(&run, target);
        assert!(!rows.is_empty(), "{target}");
        for row in rows {
            assert_eq!(row.guards.len(), 1, "{target}: {:?}", row.guards);
            assert_eq!(row.guards[0].polarity, Some(polarity), "{target}");
            assert!(opens(row).contains(&GuardedPathOpenKind::SemanticGap));
            assert!(!row.complete);
        }
    }
}

#[test]
fn folded_arms_crossing_factless_decisions_keep_the_gap_and_invent_no_guard() {
    // Independent `matches!` diamonds fold into arm groups. Each arm crosses a
    // decision with no guard fact: the families path takes its guards from the
    // one cached edge rendering, which keeps the gap and shows no `Condition`
    // of the decision's own text.
    let params = (0..8)
        .map(|i| format!("o{i}: Option<u32>"))
        .collect::<Vec<_>>()
        .join(", ");
    let diamonds = (0..8)
        .map(|i| format!("if matches!(o{i}, Some(_)) {{ a{i}(); }} else {{ b{i}(); }} "))
        .collect::<String>();
    let run = rust(
        &format!("fn f({params}) {{ {diamonds} hit(); }}"),
        "f",
        "call",
    );
    let rows = rows_for(&run, "hit");
    assert!(!rows.is_empty());
    assert!(is_incomplete(&run));
    assert!(
        rows.iter().any(|row| row.route_count > 1),
        "the diamonds fold: {:?}",
        rows.iter().map(|row| row.route_count).collect::<Vec<_>>()
    );
    for row in rows {
        assert!(!row.complete, "{row:?}");
        assert!(opens(row).contains(&GuardedPathOpenKind::SemanticGap));
        // One polarity per decision: a fabricated edge guard would add the
        // opposite polarity of the `if` condition at the same range.
        let mut polarities = std::collections::HashMap::new();
        for guard in &row.guards {
            polarities
                .entry(format!("{:?} {:?}", guard.range, guard.kind))
                .or_insert_with(std::collections::HashSet::new)
                .insert(guard.polarity);
        }
        assert!(
            polarities.values().all(|seen| seen.len() == 1),
            "{:?}",
            row.guards
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15732: a failed Rust match guard bypasses the next pattern test; its route stays open, with no invented guard"
)]
fn guard_false_bypass_keeps_the_next_arm_open() {
    // Arm 0's guard-false edge goes straight to arm 1's pattern point, so the
    // route to `b()` is not proven to follow the `1` test. It keeps its gap
    // and is incomplete, and shows no invented guard.
    let source =
        "fn f(n: i32, take: bool) {\n    match n { 0 if take => a(), 1 => b(), _ => c() }\n}\n";
    let run = rust(source, "f", "call");
    let rows = rows_for(&run, "b");
    assert!(!rows.is_empty());
    for row in rows {
        assert!(!row.complete, "{:?}", row.guards);
        assert!(opens(row).contains(&GuardedPathOpenKind::SemanticGap));
        assert!(
            row.guards
                .iter()
                .all(|guard| guard.kind != GuardedPathGuardKind::Condition
                    || guard.normalized.as_deref() == Some("take")),
            "{:?}",
            row.guards
        );
    }
}

#[test]
fn switch_fallthrough_carries_the_preceding_case() {
    let source =
        "function f(x) {\n  switch (x) { case 0: a(); case 1: b(); break; default: c(); }\n}\n";
    let run = run(
        Language::JavaScript,
        "a.js",
        source,
        r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
    );
    let rows = rows_for(&run, "b");
    let fallthroughs: Vec<_> = rows
        .iter()
        .flat_map(|row| all_guards(row))
        .filter(|guard| guard.kind == GuardedPathGuardKind::SwitchFallthrough)
        .collect();
    assert!(!fallthroughs.is_empty(), "{rows:#?}");
    assert!(
        fallthroughs
            .iter()
            .all(|guard| guard.normalized.as_deref() == Some("x == 0"))
    );
    assert!(rows.iter().any(|row| all_guards(row).iter().any(|guard| {
        guard.kind == GuardedPathGuardKind::SwitchCase
            && guard.normalized.as_deref() == Some("x == 1")
            && guard.polarity == Some(true)
    })));
}

#[test]
fn mutable_or_independent_guards_report_represented_feasibility() {
    for source in [
        "fn f(mut b: bool) { if b { if !b { hit(); } } }\n",
        "fn f(a: bool, b: bool) { if a { if b { hit(); } } }\n",
    ] {
        let run = rust(source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert_eq!(row.guards.len(), 2);
        assert_eq!(row.feasibility, GuardedPathFeasibility::RepresentedCfgPath);
        assert!(row.open.is_empty());
        assert!(row.complete);
        assert!(!is_incomplete(&run));
        assert_eq!(run.feasibility_advisories, 1);
        assert!(run.text.contains("complete; represented_cfg_path]"));
    }
}

#[test]
fn constant_proven_paths_are_structurally_complete_without_feasibility_advisory() {
    let run = rust("fn f() { hit(); }\n", "f", "call");
    let row = one_row_for(&run, "hit");
    assert_eq!(row.feasibility, GuardedPathFeasibility::ConstantProven);
    assert!(row.complete);
    assert!(!is_incomplete(&run));
    assert_eq!(run.feasibility_advisories, 0);
    assert!(run.text.contains("constant_proven"));
}

#[test]
fn single_non_constant_guard_reports_feasibility_advisory() {
    let run = rust("fn f(b: bool) { if b { hit(); } }\n", "f", "call");
    let row = one_row_for(&run, "hit");
    assert_eq!(row.feasibility, GuardedPathFeasibility::RepresentedCfgPath);
    assert!(row.complete);
    assert!(!is_incomplete(&run));
    assert_eq!(run.feasibility_advisories, 1);
}

#[test]
fn multiple_seeds_share_one_feasibility_advisory() {
    let run = run(
        Language::Rust,
        "src/lib.rs",
        "fn f(a: bool) { if a { hit(); hit(); } } fn g(b: bool) { if b { hit(); } }",
        "(guarded-paths :event call :depth 0 (procedure-of (function)))",
    );
    assert!(run.rows.len() >= 3);
    assert_eq!(run.feasibility_advisories, 1);
    assert!(!is_incomplete(&run));
}

#[test]
fn truncated_non_constant_rows_do_not_emit_feasibility_advisory() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn f(a: bool) { first(); if a { hit(); } }")
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        "(guarded-paths :event call :depth 0 (procedure-of (function)))",
    )
    .unwrap();
    let response = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits {
            max_pipeline_rows: 3,
            ..CodeQueryExecutionLimits::default()
        },
    );
    let result = response.result().unwrap();
    assert_eq!(result.results.len(), 1);
    assert!(
        matches!(&result.results[0].value, CodeQueryResultValue::GuardedPath { value }
        if value.feasibility == GuardedPathFeasibility::ConstantProven)
    );
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.message().contains("does not SMT-decide"))
    );
}

#[test]
fn file_of_guarded_paths_preserves_feasibility_uncertainty() {
    for source in [
        "fn f(mut b: bool) { if b { if !b { hit(); } } }",
        "fn f(b: bool) { if b { hit(); } }",
        "fn f(b: bool) { if b { hit(); hit(); } } fn g(b: bool) { if b { hit(); } }",
    ] {
        let run = run(
            Language::Rust,
            "src/lib.rs",
            source,
            "(file-of (guarded-paths :event call :depth 0 (procedure-of (function))))",
        );
        assert_eq!(run.files, vec!["src/lib.rs"]);
        assert!(is_incomplete(&run));
        assert_eq!(run.projection_incompleteness, 1);
    }
}

#[test]
fn file_of_constant_proven_guarded_paths_stays_complete() {
    let run = run(
        Language::Rust,
        "src/lib.rs",
        "fn f() { hit(); }",
        "(file-of (guarded-paths :event call :depth 0 (procedure-of (function))))",
    );
    assert_eq!(run.files, vec!["src/lib.rs"]);
    assert!(!is_incomplete(&run));
    assert_eq!(run.projection_incompleteness, 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15733: review: lexical cleanup suppressed an unmodeled receiver-chain escape"
)]
fn held_receiver_chain_escape_before_inner_scope_cleanup_stays_open() {
    let run = rust(
        "struct Guard;
impl Drop for Guard { fn drop(&mut self) {} }
impl Guard { fn take(&mut self) -> i32 { 0 } }
struct M;
impl M { fn lock(&self) -> Result<Guard, ()> { Err(()) } }
fn f(m: M) {
    { let g = m.lock().unwrap(); drop(g.take()); }
    hit();
}
",
        "f",
        "call",
    );
    let row = one_row_for(&run, "hit");
    assert!(
        opens(row).contains(&GuardedPathOpenKind::HeldOwnershipEscaped),
        "{row:#?}"
    );
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Open),
        "{row:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15733: field loads do not escape the guard while receiver-call ownership is unknown"
)]
fn held_load_and_receiver_chains_before_explicit_release() {
    for (body, escaped) in [
        ("log(g.len()); drop(g);", true),
        ("use_val(g.field); drop(g);", false),
        ("drop(g.take());", true),
    ] {
        let source = format!(
            "struct Guard {{ field: i32 }}
impl Drop for Guard {{ fn drop(&mut self) {{}} }}
impl Guard {{ fn len(&self) -> i32 {{ 0 }} fn take(&mut self) -> i32 {{ 0 }} }}
struct M;
impl M {{ fn lock(&self) -> Result<Guard, ()> {{ Err(()) }} }}
fn f(m: M) {{ let g = m.lock().unwrap(); {body} hit(); }}"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert_eq!(
            opens(row).contains(&GuardedPathOpenKind::HeldOwnershipEscaped),
            escaped,
            "{body}: {row:#?}"
        );
        assert_eq!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Open),
            escaped,
            "{body}: {row:#?}"
        );
        if !escaped {
            assert!(row.held.is_empty(), "{body}: {row:#?}");
            assert!(row.open.is_empty(), "{body}: {row:#?}");
        }
    }
}

#[test]
fn held_values_are_keyed_by_exact_place() {
    let header = "struct Guard;\nimpl Drop for Guard {\n    fn drop(&mut self) {}\n}\nimpl Guard {\n    fn push(&mut self, _v: i32) {}\n    fn take(&mut self) -> i32 { 0 }\n}\nstruct M;\nimpl M {\n    fn lock(&self) -> Result<Guard, ()> { Err(()) }\n}\nfn f(m: M, n: M) {\n";
    let cases: &[(
        &str,
        Option<GuardedPathOpenKind>,
        Option<GuardedPathHeldProofBasis>,
    )] = &[
        (
            "    let g = m.lock().unwrap();\n    hit();\n    g.push(1);\n",
            None,
            Some(GuardedPathHeldProofBasis::PostEventUse),
        ),
        (
            // Shadowing in Rust does not drop the earlier guard: it stays held
            // until the enclosing scope ends, never via a read of the shadow.
            "    let g = m.lock().unwrap();\n    let g = 0;\n    hit();\n    let _ = g;\n",
            None,
            Some(GuardedPathHeldProofBasis::UnreleasedOnPrefixUntilScopeEnd),
        ),
        (
            // A same-named shadow after the guard's inner block ends cannot
            // witness the dropped inner guard.
            "    { let g = m.lock().unwrap(); }\n    let g = 0;\n    hit();\n    let _ = g;\n",
            None,
            None,
        ),
        (
            "    let mut g = m.lock().unwrap();\n    g = n.lock().unwrap();\n    hit();\n",
            Some(GuardedPathOpenKind::HeldReplacementUnmodeled),
            None,
        ),
        (
            "    let g = m.lock().unwrap();\n    drop(g);\n    hit();\n",
            None,
            None,
        ),
        (
            "    let g = m.lock().unwrap();\n    std::mem::forget(g);\n    hit();\n",
            Some(GuardedPathOpenKind::HeldForgottenOwner),
            None,
        ),
        (
            "    let g = m.lock().unwrap();\n    drop(g.take());\n    hit();\n",
            Some(GuardedPathOpenKind::HeldOwnershipEscaped),
            None,
        ),
        (
            "    let t = (m.lock().unwrap(), 1);\n    hit();\n",
            Some(GuardedPathOpenKind::HeldProjectionUnmodeled),
            None,
        ),
        (
            "    m.lock().unwrap().push(1);\n    hit();\n",
            Some(GuardedPathOpenKind::HeldTemporaryLifetimeOpen),
            None,
        ),
    ];
    for (body, expected_open, expected_basis) in cases {
        let source = format!("{header}{body}}}\n");
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert_eq!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Proven),
            expected_basis.is_some(),
            "{body}: {:?}",
            row.held
        );
        if let Some(basis) = expected_basis {
            assert_eq!(row.held[0].proof_basis, *basis, "{body}: {:?}", row.held);
        }
        for kind in [
            GuardedPathOpenKind::HeldReplacementUnmodeled,
            GuardedPathOpenKind::HeldForgottenOwner,
            GuardedPathOpenKind::HeldOwnershipEscaped,
            GuardedPathOpenKind::HeldProjectionUnmodeled,
            GuardedPathOpenKind::HeldTemporaryLifetimeOpen,
        ] {
            assert_eq!(
                opens(row).contains(&kind),
                *expected_open == Some(kind),
                "{body}: {kind:?} in {:?}",
                row.open
            );
        }
    }
}

#[test]
fn loops_keep_cross_iteration_history_open() {
    let looped = rust(
        "fn f() { loop { if b() { a(); continue; } hit(); } }\n",
        "f",
        "call",
    );
    let rows = rows_for(&looped, "hit");
    assert!(!rows.is_empty());
    for row in rows {
        assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
        assert!(
            row.loops
                .iter()
                .all(|summary| summary.cross_iteration_state_open)
        );
        assert!(row.loops.iter().any(|summary| summary.contains_event));
    }
    let spinning = rust("fn f() { loop { hit(); } }\n", "f", "call");
    let rows = rows_for(&spinning, "hit");
    assert!(
        rows.iter()
            .all(|row| opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen))
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16593: review: a body write the simple path skips was omitted as a prior"
)]
fn a_loop_body_event_that_the_path_skips_keeps_the_row_open() {
    // The immediate-exit path never enters the body, but a run that iterates
    // reports `i += 1` as a prior write. The row cannot claim completeness
    // while it omits that prior, so the original issue repro stays open.
    let run = rust(
        "fn f(n: i32) {\n    let mut i = 0;\n    while i < n {\n        i += 1;\n    }\n    target();\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
    assert!(
        row.loops
            .iter()
            .any(|summary| summary.cross_iteration_state_open)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16593: review: a region with no reportable event still closes"
)]
fn a_region_with_no_reportable_event_closes_after_the_loop() {
    // `while n > 0 {}` has no classified event in the region, so no iteration
    // adds a prior the immediate-exit path omits.
    let run = rust(
        "fn f(n: i32) {\n    while n > 0 { }\n    target();\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(row.complete, "{:?}", row.open);
    assert!(!opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
    assert!(
        row.loops
            .iter()
            .any(|summary| !summary.cross_iteration_state_open)
    );
    assert!(!is_incomplete(&run), "{:?}", run.completion);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16593: review: a collapsed branch before the loop misaligned the exit edge"
)]
fn a_collapsed_branch_before_the_loop_keeps_the_exit_edge_aligned() {
    // The empty `if` collapses into a point without an edge, so `path.edges`
    // is no longer index-aligned with `path.points`. The exit edge must be
    // found by its source point; otherwise the proof picks a later edge or
    // runs past the end.
    let run = rust(
        "fn f(n: i32, c: bool) {\n    if c { }\n    while n > 0 { }\n    target();\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(row.complete, "{:?}", row.open);
    assert!(!opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
    assert!(
        row.loops
            .iter()
            .any(|summary| !summary.cross_iteration_state_open)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16593: review: a subjectless opaque guard was treated as reading nothing"
)]
fn a_subjectless_opaque_guard_stays_open() {
    // `let ... else` records an opaque guard with no subject. Its operands are
    // not modeled, so the guard counts as carried and the loop open stays.
    let run = rust(
        "fn f(v: Option<u32>, n: i32) {\n    let mut i = 0;\n    while i < n { i += 1; }\n    let Some(_x) = v.get(i) else { return; };\n    target();\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16593: review: a store location read from the loop was not modeled"
)]
fn a_store_location_read_from_the_loop_stays_open() {
    // `a[i] = 0` reads `i` through the store's structured location, not only
    // its right-hand side.
    let run = rust(
        "fn f(n: i32) {\n    let mut i = 0;\n    let mut a = [0; 4];\n    while i < n { i += 1; }\n    a[i] = 0;\n}\n",
        "f",
        "write",
    );
    let row = run
        .rows
        .iter()
        .find(|row| {
            row.event.kind == GuardedPathEventKind::Write
                && row.event.range.is_some_and(|range| range.start_line == 5)
        })
        .expect("the store after the loop is an event");
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16593: review: folding the loop-entering arm with its bypass made a call-bearing loop's family falsely complete"
)]
fn a_family_with_a_loop_entering_arm_stays_open() {
    // The wave folds the `if c` decision into one family of two member routes:
    // one bypasses the loop, one enters it. A family is complete only when
    // every member route is, so the family stays open because of the entering
    // route; the bypass route is represented by its own arm, which carries
    // only the negated condition and no loop state. This test fails when the
    // fold-interior rule in `irrelevance.rs` (the `path.folds` check that
    // keeps a region alive when a fold interior holds one of its members) is
    // off: the family becomes complete with no open frontier.
    let run = rust(
        "fn f(n: i32, c: bool) {\n    let mut i = 0;\n    if c {\n        while i < n { helper(); i += 1; }\n    }\n    target();\n}\n",
        "f",
        "call",
    );
    let rows = rows_for(&run, "target");
    assert_eq!(rows.len(), 1, "{rows:#?}");
    let family = rows[0];
    assert_eq!(family.route_count, 2, "{family:#?}");
    assert!(!family.complete, "{family:#?}");
    assert!(
        opens(family).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen),
        "{family:#?}"
    );
    assert!(
        family
            .loops
            .iter()
            .any(|summary| summary.cross_iteration_state_open),
        "{family:#?}"
    );
    assert_eq!(family.alternatives.len(), 1, "{family:#?}");
    let arms = &family.alternatives[0].arms;
    assert_eq!(arms.len(), 2, "{family:#?}");
    let bypass = arms
        .iter()
        .find(|arm| {
            arm.guards.iter().any(|guard| {
                guard.normalized.as_deref() == Some("c") && guard.polarity == Some(false)
            })
        })
        .expect("the arm that never enters the loop");
    assert!(
        bypass
            .guards
            .iter()
            .all(|guard| guard.normalized.as_deref() != Some("i < n")),
        "{bypass:#?}"
    );
    let entered = arms
        .iter()
        .find(|arm| {
            arm.guards
                .iter()
                .any(|guard| guard.normalized.as_deref() == Some("i < n"))
        })
        .expect("the arm that enters the loop");
    assert!(
        entered.guards.iter().any(|guard| {
            guard.normalized.as_deref() == Some("c") && guard.polarity == Some(true)
        }),
        "{entered:#?}"
    );
}

#[test]
fn a_loop_bypass_row_stays_complete_when_the_decision_cannot_fold() {
    // The guard acquisition in the entering arm makes the wave's fold region
    // non-neutral, so the `if` does not fold and each route keeps its own row.
    // The bypass route never enters the loop region, so #16593's proof drops
    // its loop-history open and the row is complete. This pins the precision
    // that the folded family tested above cannot represent per route.
    let run = rust(
        "fn f(n: i32, c: bool, m: Mutex<u32>) {\n    let mut i = 0;\n    if c {\n        let _g = m.lock();\n        while i < n { helper(); i += 1; }\n    }\n    target();\n}\n",
        "f",
        "call",
    );
    let rows = rows_for(&run, "target");
    assert_eq!(rows.len(), 2, "{rows:#?}");
    let bypass = rows
        .iter()
        .find(|row| row.complete)
        .expect("the path that never enters the loop is complete");
    assert!(
        !opens(bypass).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen),
        "{bypass:#?}"
    );
    assert!(
        bypass
            .loops
            .iter()
            .all(|summary| !summary.cross_iteration_state_open),
        "{bypass:#?}"
    );
    let entered = rows
        .iter()
        .find(|row| !row.complete)
        .expect("the path that enters the loop stays open");
    assert!(
        opens(entered).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen),
        "{entered:#?}"
    );
}

#[test]
fn a_guard_before_the_loop_does_not_carry_loop_state() {
    let run = rust(
        "fn f(n: i32, b: bool) {\n    if b {\n        while n > 0 { }\n        target();\n    }\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(row.complete, "{:?}", row.open);
    assert!(
        row.guards
            .iter()
            .any(|guard| guard.normalized.as_deref() == Some("b"))
    );
}

#[test]
fn a_guard_after_the_loop_that_reads_a_counter_stays_open() {
    let run = rust(
        "fn f(n: i32) {\n    let mut i = 0;\n    while i < n { i += 1; }\n    if i > 3 { target(); }\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
    assert!(
        row.guards
            .iter()
            .any(|guard| guard.normalized.as_deref() == Some("i > 3"))
    );
}

#[test]
fn an_event_operand_from_the_loop_stays_open() {
    let run = rust(
        "fn f(n: i32) {\n    let mut i = 0;\n    while i < n { i += 1; }\n    target(i);\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
}

#[test]
fn an_event_inside_the_loop_stays_open() {
    let run = rust(
        "fn f(n: i32) {\n    let mut i = 0;\n    while i < n { i += 1; target(); }\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
    assert!(
        row.loops
            .iter()
            .any(|summary| summary.contains_event && summary.cross_iteration_state_open)
    );
}

#[test]
fn a_loop_that_can_change_state_keeps_the_history_open() {
    for source in [
        // A call in the region.
        "fn f(n: i32) {\n    let mut i = 0;\n    while i < n { helper(); i += 1; }\n    target();\n}\n",
        // A non-trivial drop in the region.
        "struct G;\nimpl Drop for G { fn drop(&mut self) {} }\nfn f(n: i32) {\n    let mut i = 0;\n    while i < n { let _g = G; i += 1; }\n    target();\n}\n",
        // A memory store in the region.
        "fn f(n: i32) {\n    let mut i = 0;\n    let mut a = [0; 4];\n    while i < n { a[0] = i; i += 1; }\n    target();\n}\n",
        // An await in the region.
        "async fn tick() {}\nasync fn f(n: i32) {\n    let mut i = 0;\n    while i < n { tick().await; i += 1; }\n    target();\n}\n",
    ] {
        let run = rust(source, "f", "call");
        let row = one_row_for(&run, "target");
        assert!(!row.complete, "{source}");
        assert!(
            opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen),
            "{source}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16593: review: a truth-test call gap in the loop condition was ignored"
)]
fn a_python_truth_test_gap_in_the_loop_stays_open() {
    // Python records a `Calls` gap at `while obj` because truth testing may
    // invoke `__bool__` or `__len__`. The condition is the loop's exit guard,
    // which the proof exempts, so without the gap the row would close.
    let run = run(
        Language::Python,
        "main.py",
        "def f(obj):\n    while obj:\n        pass\n    target()\n",
        r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
    );
    let row = one_row_for(&run, "target");
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
}

#[test]
fn a_loop_break_route_does_not_exempt_the_condition() {
    // The path leaves the region through `break`, not through the loop
    // condition's false edge, so the true arm of `i < n` is not forced by
    // leaving and its carried counter keeps the row open.
    let run = rust(
        "fn f(n: i32, c: bool) {\n    let mut i = 0;\n    while i < n {\n        i += 1;\n        if c { break; }\n    }\n    if i > 0 { target(); }\n}\n",
        "f",
        "call",
    );
    let rows = rows_for(&run, "target");
    assert!(!rows.is_empty());
    assert!(rows.iter().all(|row| {
        !row.complete && opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen)
    }));
    // The prior filter reports a write for a `:event call` query. The wave's
    // family folding makes the loop condition and the break arm one folded
    // decision, so the body write is reported as an arm event of the family
    // (`may_prior`), not as a direct `prior`. It must not disappear, and the
    // row above must still be incomplete with the loop history open: nothing
    // about the break route exempts the carried condition.
    assert!(
        rows.iter().any(|row| {
            row.prior
                .iter()
                .any(|prior| prior.kind == GuardedPathEventKind::Write)
                || row
                    .may_prior
                    .iter()
                    .any(|prior| prior.kind == GuardedPathEventKind::Write)
        }),
        "{rows:#?}"
    );

    // The same exit route with no post-loop read stays open too: the loop
    // body's prior write is inside the region.
    let exit_only = rust(
        "fn f(n: i32, c: bool) {\n    let mut i = 0;\n    while i < n {\n        i += 1;\n        if c { break; }\n    }\n    target();\n}\n",
        "f",
        "call",
    );
    assert!(exit_only.rows.iter().any(|row| {
        row.event.target_or_place.as_deref() == Some("target")
            && opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen)
    }));
}

#[test]
fn a_value_computed_after_the_loop_from_a_counter_stays_open() {
    let run = rust(
        "fn f(n: i32) {\n    let mut i = 0;\n    while i < n { i += 1; }\n    let j = i + 1;\n    if j > 3 { target(); }\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16593: review: a multi-source value followed only its first incoming flow"
)]
fn a_multi_source_value_after_the_loop_stays_open() {
    // `x` is a phi of a constant and the loop counter. Following only the
    // first incoming flow can see the constant arm and clear the loop history;
    // every source must be followed.
    let run = rust(
        "fn f(n: i32, c: bool) {\n    let mut i = 0;\n    while i < n { i += 1; }\n    let x = if c { 0 } else { i };\n    target(x);\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(!row.complete);
    assert!(opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
}

#[test]
fn a_loop_break_with_no_carried_read_closes() {
    // `loop { if c { break; } }` leaves through the `if`, not through a loop
    // condition, and `c` is a parameter: nothing carried reaches the event.
    let run = rust(
        "fn f(c: bool) {\n    loop {\n        if c { break; }\n    }\n    target();\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "target");
    assert!(row.complete, "{:?}", row.open);
    assert!(!opens(row).contains(&GuardedPathOpenKind::LoopCrossIterationHistoryOpen));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16593: a conditional edge open was reported without its source location"
)]
fn a_factless_conditional_gap_carries_its_source_range() {
    // Every unguarded Rust match arm lowers to decision -> pattern -> body.
    // The second edge has no guard fact; its gap used to be reported with no
    // file or range.
    let source = "enum I { Cancel, Submit(u32) }\nfn f(i: Option<I>) {\n    match i {\n        Some(I::Submit(_)) => a(),\n        Some(I::Cancel) => b(),\n        _ => c(),\n    }\n}\n";
    let run = rust(source, "f", "call");
    let gap = run
        .rows
        .iter()
        .flat_map(|row| &row.open)
        .find(|open| {
            open.kind == GuardedPathOpenKind::SemanticGap
                && open.detail == "a conditional edge has no guard fact"
        })
        .expect("the fact-less match decision keeps its gap");
    assert_eq!(gap.file.as_deref(), Some("src/lib.rs"));
    let range = gap.range.expect("the gap is located");
    assert!(
        range.start_line >= 1 && range.end_line <= source.lines().count(),
        "{range:?}"
    );
}

#[test]
fn unmodeled_macros_leave_predecessors_open() {
    let run = rust(
        "fn f(b: bool) {\n    if b { opaque_macro!(); }\n    mark();\n    hit();\n}\n",
        "f",
        "call",
    );
    // One family folds the two routes; its open is the union over its arms.
    let row = one_row_for(&run, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert!(opens(row).contains(&GuardedPathOpenKind::OmittedPredecessorOpen));
    assert!(!row.complete);
    assert!(row.prior.iter().any(|prior| {
        prior.target_or_place.as_deref() == Some("mark")
            && prior.ordering == GuardedPathPriorOrdering::AlwaysBeforeOnRepresentedGraph
    }));
}

#[test]
fn omitted_predecessors_keep_their_files_across_frames() {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        ("src/lib.rs", "mod a; mod b;"),
        (
            "src/a.rs",
            "pub fn outer() { opaque_macro!(); crate::b::inner(); }",
        ),
        ("src/b.rs", "pub fn inner() { opaque_macro!(); hit(); }"),
    ];
    let result = run_files(
        Language::Rust,
        &files,
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name "outer")))"#,
    );
    let row = one_row_for(&result, "hit");
    let macro_locations: Vec<_> = row
        .prior
        .iter()
        .filter(|prior| prior.target_or_place.as_deref() == Some("opaque_macro!"))
        .map(|prior| (prior.file.clone(), prior.range))
        .collect();
    assert_eq!(macro_locations.len(), 2, "{row:#?}");
    let omitted: Vec<_> = row
        .open
        .iter()
        .filter(|open| open.kind == GuardedPathOpenKind::OmittedPredecessorOpen)
        .collect();
    // The two frames' macro-specific opens share one detail, so they collapse
    // to the least location, and the union is one aggregate outside the macro
    // call locations.
    assert_eq!(omitted.len(), 2, "{row:#?}");
    let open = omitted
        .iter()
        .find(|open| !macro_locations.contains(&(open.file.clone(), open.range)))
        .expect("the aggregate is the omitted open outside the macro call locations");
    assert!(open.detail.contains("src/a.rs"), "{open:#?}");
    assert!(open.detail.contains("src/b.rs"), "{open:#?}");
    assert_eq!(open.detail.matches("opaque_macro").count(), 2, "{open:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16292: multi-frame merge dropped macro-specific omitted-expansion opens"
)]
fn multi_frame_rows_keep_macro_specific_omitted_opens() {
    fn omitted_opens(
        row: &CodeQueryGuardedPath,
    ) -> Vec<(String, Option<String>, Option<CodeQueryRange>)> {
        row.open
            .iter()
            .filter(|open| open.kind == GuardedPathOpenKind::OmittedPredecessorOpen)
            .map(|open| (open.detail.clone(), open.file.clone(), open.range))
            .collect()
    }
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "src/lib.rs",
            concat!(
                "macro_rules! local_macro { () => {} }\n",
                "fn outer(b: bool) { inner(b); }\n",
                "fn inner(b: bool) {\n",
                "    if b {\n",
                "        local_macro!();\n",
                "    }\n",
                "    hit();\n",
                "}\n",
            ),
        ),
    ];
    let multi = run_files(
        Language::Rust,
        &files,
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name "outer")))"#,
    );
    let row = one_row_for(&multi, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    // The single-frame query is the independent record of this path's opens:
    // the multi-frame row must carry exactly the same entries.
    let single = run_files(
        Language::Rust,
        &files,
        r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "inner")))"#,
    );
    let single_row = one_row_for(&single, "hit");
    assert_eq!(omitted_opens(row), omitted_opens(single_row), "{row:#?}");
    let entries = omitted_opens(row);
    assert_eq!(entries.len(), 2, "{row:#?}");
    // The aggregate keeps the event's location; the macro-specific open keeps
    // the macro call's own location and its reason.
    let (aggregate, macro_open): (Vec<_>, Vec<_>) = entries
        .iter()
        .partition(|(_, file, range)| file == &row.event.file && *range == row.event.range);
    assert_eq!(aggregate.len(), 1, "{row:#?}");
    assert_eq!(macro_open.len(), 1, "{row:#?}");
    assert_eq!(
        aggregate[0].2.map(|range| range.start_line),
        Some(7),
        "{row:#?}"
    );
    assert_eq!(
        macro_open[0].2.map(|range| range.start_line),
        Some(5),
        "{row:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15733: review: a macro after an event left the continuation Fallthrough and complete"
)]
fn unmodeled_macro_after_the_event_leaves_the_continuation_open() {
    let run = rust(
        "fn f() {\n    hit();\n    opaque_macro!();\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "hit");
    assert!(!row.complete, "{row:#?}");
    assert!(!row.continuation.complete, "{:?}", row.continuation);
    assert_eq!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(
        opens(row).contains(&GuardedPathOpenKind::UnresolvedContinuation),
        "{:?}",
        row.open
    );
    assert!(is_incomplete(&run), "{:?}", run.completion);
    // A modeled call after the event still settles the continuation.
    let settled = rust("fn f() {\n    hit();\n    mark();\n}\n", "f", "call");
    assert!(one_row_for(&settled, "hit").continuation.complete);
}

/// Run a query with selected-syntax acquisition forced to fail with `cause`.
fn run_without_syntax(
    cause: brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause,
    source: &str,
    function: &str,
    event: &str,
) -> Run {
    super::super::language_rules::FORCED_SYNTAX_FAILURE.with(|forced| forced.set(Some(cause)));
    let run = rust(source, function, event);
    super::super::language_rules::FORCED_SYNTAX_FAILURE.with(|forced| forced.set(None));
    run
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15733: review: a procedure analyzed without syntax produced complete rows"
)]
fn missing_selected_syntax_leaves_every_row_open() {
    use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause as Cause;
    let source = "fn f(b: bool) {\n    if b { opaque_macro!(); }\n    mark();\n    hit();\n}\n";
    for cause in [Cause::Budget, Cause::Provider] {
        let run = run_without_syntax(cause, source, "f", "call");
        let rows = rows_for(&run, "hit");
        assert!(!rows.is_empty(), "{cause:?}: {:?}", run.rows);
        for row in rows {
            assert!(!row.complete, "{cause:?}: {row:#?}");
            assert!(
                row.open
                    .iter()
                    .any(|open| open.kind == GuardedPathOpenKind::SemanticGap
                        && open.detail.contains("selected syntax")),
                "{cause:?}: {:?}",
                row.open
            );
        }
        assert!(is_incomplete(&run), "{cause:?}: {:?}", run.completion);
    }
    // A raise the missing syntax hides cannot make the query complete.
    let hidden = run_without_syntax(Cause::Budget, "fn f() { panic!(\"x\"); }\n", "f", "raise");
    assert!(is_incomplete(&hidden), "{:?}", hidden.completion);
    // Cancellation follows the typed cancelled path and yields no complete row.
    let cancelled = run_without_syntax(Cause::Cancelled, source, "f", "call");
    assert!(has_code(&cancelled, CodeQueryDiagnosticCode::Cancelled));
    assert!(
        matches!(cancelled.completion, CodeQueryCompletion::Cancelled),
        "{:?}",
        cancelled.completion
    );
    assert!(cancelled.rows.iter().all(|row| !row.complete));
}

#[test]
fn rust_macros_raise_only_by_standard_identity() {
    for (source, certainty, gate, expected_feasibility, expected_advisories) in [
        (
            "fn f() { std::assert!(true); }\n",
            GuardedPathRaiseCertainty::ConditionalAssertion,
            None,
            GuardedPathFeasibility::RepresentedCfgPath,
            1,
        ),
        (
            "fn f() { debug_assert!(false); }\n",
            GuardedPathRaiseCertainty::ConditionalDebugAssertion,
            Some("debug_assertions"),
            GuardedPathFeasibility::RepresentedCfgPath,
            1,
        ),
        (
            "fn f() { panic!(\"x\"); }\n",
            GuardedPathRaiseCertainty::UnconditionalOnEntry,
            None,
            GuardedPathFeasibility::ConstantProven,
            0,
        ),
    ] {
        let run = rust(source, "f", "raise");
        let [row] = run.rows.as_slice() else {
            panic!("{source}: {:?} {:?}", run.rows, run.diagnostics);
        };
        assert_eq!(row.event.raise_certainty, Some(certainty), "{source}");
        assert_eq!(row.event.cfg_gate.as_deref(), gate, "{source}");
        assert_eq!(row.feasibility, expected_feasibility, "{source}");
        assert_eq!(run.feasibility_advisories, expected_advisories, "{source}");
    }
    let local = rust(
        "fn f() {\n    macro_rules! panic { () => {} }\n    panic!();\n}\n",
        "f",
        "raise",
    );
    assert!(local.rows.is_empty(), "{:?}", local.rows);
    let calls = rust(
        "fn f() {\n    macro_rules! panic { () => {} }\n    panic!();\n}\n",
        "f",
        "call",
    );
    assert_eq!(calls.rows.len(), 1);
    // The shared identity authority does not resolve a renamed import of a
    // standard macro, so it stays an unmodeled call, never a raise.
    let renamed = rust(
        "use std::panic as fatal;\nfn f() { fatal!(); }\n",
        "f",
        "raise",
    );
    assert!(renamed.rows.is_empty(), "{:?}", renamed.rows);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16300: standard macros other than the panic and assert families were treated as raise-free"
)]
fn standard_macros_are_classified_by_one_table() {
    // The print family and `vec![x; n]` raise only on a runtime failure; the
    // certainty names the cause and execution continues past them.
    for (source, certainty, origin) in [
        (
            "fn f() { println!(\"x\"); }\n",
            GuardedPathRaiseCertainty::ConditionalOutputWriteFailure,
            "std::println!",
        ),
        (
            "fn f() { eprint!(\"x\"); }\n",
            GuardedPathRaiseCertainty::ConditionalOutputWriteFailure,
            "std::eprint!",
        ),
        (
            "fn f(n: usize) { let _v = vec![0u8; n]; }\n",
            GuardedPathRaiseCertainty::ConditionalCapacityOverflow,
            "alloc::vec!",
        ),
    ] {
        let run = rust(source, "f", "raise");
        let row = one_row_for_raise(&run);
        assert_eq!(row.event.raise_certainty, Some(certainty), "{source}");
        assert_eq!(
            row.event.exit_or_panic_origin.as_deref(),
            Some(origin),
            "{source}"
        );
        assert_eq!(
            row.continuation.kind,
            GuardedPathContinuationKind::Fallthrough,
            "{source}"
        );
    }
    // A conditional raise is not a diverging macro: a path past it stays
    // complete (unlike a path past `panic!`).
    for body in ["println!(\"x\");", "let _v = vec![0u8; n];"] {
        let source = format!("fn f(n: usize) {{ {body} hit(); }}\n");
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert!(row.complete, "{body}: {row:#?}");
        assert!(
            !opens(row).contains(&GuardedPathOpenKind::SemanticGap),
            "{body}: {row:#?}"
        );
    }
    // The element-list `vec!` cannot panic, and the formatting macros follow
    // the operator's rule that std calling back into user code is not
    // followed: no raise and no open.
    for source in [
        "fn f() { let _v = vec![1, 2]; }\n",
        "fn f(x: i32) { let _s = format!(\"{}\", x); }\n",
    ] {
        let run = rust(source, "f", "raise");
        assert!(run.rows.is_empty(), "{source}: {:?}", run.rows);
        assert!(
            !is_incomplete(&run),
            "{source}: {:?} {:?}",
            run.completion,
            run.diagnostics
        );
    }
    // A certified standard macro without a model (`dbg!`) and a compile-time
    // macro the identity authority does not certify (`line!`) are omitted
    // expansions: the raise query reports incomplete instead of complete.
    for (source, name) in [
        ("fn f(x: i32) { dbg!(x); }\n", "dbg"),
        ("fn f() { let _n = line!(); }\n", "line"),
    ] {
        let run = rust(source, "f", "raise");
        assert!(run.rows.is_empty(), "{source}: {:?}", run.rows);
        assert!(
            is_incomplete(&run),
            "{source}: {:?} {:?}",
            run.completion,
            run.diagnostics
        );
        assert!(has_partial(&run, name), "{source}: {:?}", run.diagnostics);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16274: a user macro expanding to panic! left a raise query complete with no rows"
)]
fn user_macro_expanding_to_panic_leaves_a_raise_query_incomplete() {
    let run = rust(
        "macro_rules! fail { () => { panic!() } }\nfn f() {\n    fail!();\n}\n",
        "f",
        "raise",
    );
    assert!(run.rows.is_empty(), "{:?}", run.rows);
    assert!(is_incomplete(&run), "{:?}", run.completion);
    assert!(
        format!("{:?} {:?}", run.completion, run.diagnostics).contains("fail"),
        "{:?} {:?}",
        run.completion,
        run.diagnostics
    );
}

#[test]
fn paths_above_the_former_cap_are_complete() {
    let result = run(
        Language::Rust,
        "src/lib.rs",
        &branching_source(7),
        r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#,
    );
    assert_eq!(result.rows.len(), 128);
    assert!(!has_code(
        &result,
        CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    ));
}

fn at_depth(
    language: Language,
    file: &str,
    source: &str,
    function: &str,
    direction: &str,
    event: &str,
    depth: u8,
) -> Run {
    run(
        language,
        file,
        source,
        &format!(
            "(guarded-paths :direction {direction} :event {event} :depth {depth} (procedure-of (function :name \"{function}\")))"
        ),
    )
}

fn rust_at(source: &str, function: &str, direction: &str, event: &str, depth: u8) -> Run {
    at_depth(
        Language::Rust,
        "src/lib.rs",
        source,
        function,
        direction,
        event,
        depth,
    )
}

fn has_code(run: &Run, code: CodeQueryDiagnosticCode) -> bool {
    run.diagnostics.iter().any(|(found, _)| *found == code)
}

fn range_text(source: &str, range: CodeQueryRange) -> &str {
    let line = source.lines().nth(range.start_line - 1).unwrap_or_default();
    &line[range.start_column - 1..]
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16411: unreachable calls published dispatch frontiers and made the query incomplete"
)]
fn guarded_paths_unreachable_calls_do_not_publish_frontiers() {
    let source = "fn f(b: bool, out: &mut i32) { *out = 1; if b { if !b { missing(); } } panic!(); missing(); }";
    let result = rust_at(source, "f", "outgoing", "write", 1);
    assert!(!result.rows.is_empty(), "{:?}", result.diagnostics);
    assert!(
        matches!(result.completion, CodeQueryCompletion::Complete),
        "{:?}: {:?}",
        result.completion,
        result.diagnostics
    );
    assert!(
        result
            .rows
            .iter()
            .all(|row| { !opens(row).contains(&GuardedPathOpenKind::IncompleteDispatch) })
    );

    let reachable = rust_at(
        "fn f(out: &mut i32) { *out = 1; missing(); }",
        "f",
        "outgoing",
        "write",
        1,
    );
    assert!(is_incomplete(&reachable), "{:?}", reachable.diagnostics);
    assert!(
        has_partial(&reachable, "IncompleteDispatch"),
        "{:?}",
        reachable.diagnostics
    );
}

#[test]
fn unresolved_and_bounded_calls_report_their_frontiers() {
    let unresolved = rust_at("fn f() { hit(); }\n", "f", "outgoing", "call", 1);
    assert!(
        unresolved
            .rows
            .iter()
            .all(|row| opens(row).contains(&GuardedPathOpenKind::IncompleteDispatch)),
        "{:?}",
        unresolved.rows
    );
    assert!(is_incomplete(&unresolved));

    let source = "fn f() { g(); }\nfn g() { h(); }\nfn h() { leaf(); }\n";
    let bounded = rust_at(source, "f", "outgoing", "call", 1);
    let h = one_row_for(&bounded, "h");
    assert_eq!(h.depth, 1);
    assert!(opens(h).contains(&GuardedPathOpenKind::DepthBoundReached));
    assert!(
        bounded
            .rows
            .iter()
            .all(|row| row.event.target_or_place.as_deref() != Some("leaf"))
    );
    let deep = rust_at(source, "f", "outgoing", "call", 3);
    let leaf = one_row_for(&deep, "leaf");
    assert_eq!(leaf.depth, 2);
    assert_eq!(leaf.calls.len(), 2);
    assert_eq!(leaf.calls[1].callee.name, "h");
    assert_eq!(leaf.procedure.name, "f");
    assert!(!opens(leaf).contains(&GuardedPathOpenKind::DepthBoundReached));
}

#[test]
fn recursion_stops_at_the_repeated_procedure() {
    let run = rust_at("fn f() { f(); }\n", "f", "outgoing", "call", 2);
    let rows = rows_for(&run, "f");
    assert_eq!(rows.len(), 1, "{:?}", run.rows);
    assert!(opens(rows[0]).contains(&GuardedPathOpenKind::RecursionCycle));
    assert!(is_incomplete(&run));
    assert!(has_partial(&run, "RecursionCycle"));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: a continuation reaching a cut diverging macro was shown as Fallthrough"
)]
fn guarded_paths_continuation_reaching_a_diverging_macro() {
    for diverging in ["panic!()", "unreachable!()", "assert!(false)"] {
        let source = format!("fn f() {{ observe(); {diverging}; }}");
        let result = rust(&source, "f", "call");
        let row = one_row_for(&result, "observe");
        assert_eq!(
            row.continuation.kind,
            GuardedPathContinuationKind::Diverges,
            "{diverging}: {row:#?}"
        );
        assert!(row.continuation.complete, "{diverging}: {row:#?}");
    }
}

#[test]
fn continuations_classify_returns_loops_and_throws() {
    let propagated = rust(
        "fn f(x: Option<i32>) -> Option<i32> {\n    let y = x?;\n    Some(y)\n}\n",
        "f",
        "return",
    );
    let kinds: Vec<_> = propagated
        .rows
        .iter()
        .map(|row| row.continuation.kind)
        .collect();
    assert!(
        kinds.contains(&GuardedPathContinuationKind::ErrorPropagation),
        "{kinds:?}"
    );
    assert!(
        kinds.contains(&GuardedPathContinuationKind::Return),
        "{kinds:?}"
    );

    let looped = rust(
        "fn f() { loop { if b() { a(); continue; } hit(); } }\n",
        "f",
        "call",
    );
    assert_eq!(
        one_row_for(&looped, "a").continuation.kind,
        GuardedPathContinuationKind::Continue
    );
    assert_eq!(
        one_row_for(&looped, "hit").continuation.kind,
        GuardedPathContinuationKind::Fallthrough
    );

    let thrown = run(
        Language::JavaScript,
        "a.js",
        "function f(c) {\n  if (c) {\n    throw new Error(\"x\");\n  }\n}\n",
        r#"(guarded-paths :event raise :depth 0 (procedure-of (function :name "f")))"#,
    );
    let row = one_row_for_raise(&thrown);
    assert_eq!(
        row.event.raise_certainty,
        Some(GuardedPathRaiseCertainty::ExplicitThrow)
    );
    assert_eq!(row.continuation.kind, GuardedPathContinuationKind::Raise);
    assert_eq!(row.guards.len(), 1);
    assert_eq!(row.guards[0].normalized.as_deref(), Some("c"));
}

fn one_row_for_raise(run: &Run) -> &CodeQueryGuardedPath {
    assert_eq!(run.rows.len(), 1, "{:?} {:?}", run.rows, run.diagnostics);
    &run.rows[0]
}

#[test]
fn rows_are_deterministic_across_runs() {
    let source = "fn f(a: bool, b: bool) {\n    if a { x(); }\n    if b { y(); }\n    hit();\n}\n";
    let ids = |run: &Run| {
        run.rows
            .iter()
            .map(|row| row.path_id.clone())
            .collect::<Vec<_>>()
    };
    let first = rust(source, "f", "call");
    let second = rust(source, "f", "call");
    assert_eq!(ids(&first), ids(&second));
    let hit = one_row_for(&first, "hit");
    assert_eq!((hit.route_count, hit.alternatives.len()), (4, 2));
    let unique: BTreeSet<_> = ids(&first).into_iter().collect();
    assert_eq!(unique.len(), first.rows.len());
}

#[test]
fn multi_entry_loops_are_reported() {
    let run = run(
        Language::Cpp,
        "a.cpp",
        "void f(int a) {\n  if (a) goto inner;\n outer:\n  mark();\n inner:\n  hit();\n  goto outer;\n}\n",
        r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
    );
    let rows = rows_for(&run, "hit");
    assert!(!rows.is_empty(), "{:?}", run.diagnostics);
    assert!(rows.iter().all(|row| {
        opens(row).contains(&GuardedPathOpenKind::MultiEntryLoopOpen)
            && row.loops.iter().any(|summary| summary.has_multiple_entries)
    }));
}

const WORKSPACE_MANAGER: &str = r#"enum WorkspaceManagerView { List, Detail }
enum Interaction { Close, Cancel, Open }
enum Mode { Idle, WorkspaceManager }
struct WorkspaceManager { view: WorkspaceManagerView }
struct App { mode: Mode, manager: WorkspaceManager }
impl WorkspaceManager {
    fn close(&mut self) {}
    fn reset_to_list(&mut self) {
        self.view = WorkspaceManagerView::List;
    }
}
fn handle_workspace_manager_event(app: &mut App, interaction: Option<Interaction>, locked: bool) {
    let manager: &mut WorkspaceManager = &mut app.manager;
    match (&app.mode, interaction) {
        (Mode::WorkspaceManager, Some(Interaction::Close)) => {
            manager.close();
        }
        (Mode::WorkspaceManager, Some(Interaction::Cancel)) if !locked && !matches!(manager.view, WorkspaceManagerView::List) => {
            manager.reset_to_list();
        }
        _ => {}
    }
}
"#;

#[test]
fn outgoing_write_across_a_helper_carries_both_frames_guards() {
    let run = rust_at(
        WORKSPACE_MANAGER,
        "handle_workspace_manager_event",
        "outgoing",
        "write",
        1,
    );
    assert!(!run.rows.is_empty(), "{:?}", run.diagnostics);
    for row in &run.rows {
        assert_eq!(row.depth, 1);
        assert_eq!(row.event.target_or_place.as_deref(), Some("self.view"));
        assert_eq!(row.procedure.name, "handle_workspace_manager_event");
        assert_eq!(row.entry.name, "handle_workspace_manager_event");
        assert_eq!(row.calls.len(), 1);
        assert_eq!(row.calls[0].callee.name, "reset_to_list");
        assert_eq!(row.calls[0].bindings[0].actual.as_deref(), Some("manager"));
        let arm = row
            .guards
            .iter()
            .find(|guard| guard.kind == GuardedPathGuardKind::MatchArmSelected)
            .expect("the caller's selected match arm");
        assert!(
            arm.pattern_text
                .as_deref()
                .unwrap()
                .contains("Interaction::Cancel")
        );
        assert_eq!(
            arm.prior_arms_unselected.len(),
            1,
            "the unguarded Close arm"
        );
        let texts = guard_texts(row);
        assert!(
            texts.contains(&(Some("locked".to_owned()), Some(false))),
            "{texts:?}"
        );
        assert!(
            texts.iter().any(|(text, polarity)| text
                .as_deref()
                .is_some_and(|text| text.starts_with("matches!"))
                && *polarity == Some(false)),
            "{texts:?}"
        );
    }
    // The helper's write is reported at the helper's own location.
    assert!(
        run.rows
            .iter()
            .all(|row| row.event.range.unwrap().start_line == 9)
    );
}

#[test]
fn deferred_async_bodies_are_never_inlined() {
    let source = "async fn a() { x(); }\nasync fn b() { y(); }\nasync fn caller(flag: bool) {\n    let fa = a();\n    let fb = b();\n    if flag { fa.await } else { fb.await }\n}\n";
    let run = rust_at(source, "caller", "outgoing", "call", 2);
    assert!(
        run.rows
            .iter()
            .all(|row| !matches!(row.event.target_or_place.as_deref(), Some("x" | "y"))),
        "{:?}",
        run.rows
    );
    for name in ["a", "b"] {
        let row = one_row_for(&run, name);
        assert_eq!(row.depth, 0);
        assert!(row.calls.is_empty());
        assert!(
            matches!(
                row.event.async_mode,
                Some(GuardedPathAsyncMode::DeferredConstruction)
            ),
            "{:?}",
            row.event.async_mode
        );
        assert!(opens(row).contains(&GuardedPathOpenKind::AsyncActivationUnproven));
    }
    assert!(is_incomplete(&run));
    assert!(has_partial(&run, "AsyncActivationUnproven"));

    // A construction that is never awaited does not execute the body either.
    let unawaited = rust_at(
        "async fn a() { x(); }\nfn caller() { let _future = a(); }\n",
        "caller",
        "outgoing",
        "call",
        2,
    );
    assert!(unawaited.rows.iter().all(|row| row.depth == 0));
    assert!(
        opens(one_row_for(&unawaited, "a")).contains(&GuardedPathOpenKind::AsyncActivationUnproven)
    );

    // The same shape with a synchronous callee is entered.
    let sync = rust_at(
        "fn a() { x(); }\nfn caller() { a(); }\n",
        "caller",
        "outgoing",
        "call",
        2,
    );
    assert_eq!(one_row_for(&sync, "x").depth, 1);
}

fn method_query(source: &str, name: &str, direction: &str, event: &str, depth: u8) -> Run {
    run(
        Language::Rust,
        "src/lib.rs",
        source,
        &format!(
            "(guarded-paths :direction {direction} :event {event} :depth {depth} (procedure-of (method :name \"{name}\")))"
        ),
    )
}

const BRANCHING_CALLER: &str = "fn seed() {\n    hit();\n}\nfn caller(b: bool) {\n    if b {\n        seed();\n        left();\n    } else {\n        seed();\n        right();\n    }\n}\n";

#[test]
fn incoming_depth_zero_has_no_rows_and_no_caller_scan() {
    let run = rust_at(BRANCHING_CALLER, "seed", "incoming", "call", 0);
    assert!(run.rows.is_empty());
    assert!(!is_incomplete(&run), "{:?}", run.diagnostics);
}

#[test]
fn every_caller_site_is_its_own_chain_with_its_own_continuation() {
    let run = rust_at(BRANCHING_CALLER, "seed", "incoming", "call", 1);
    let rows = rows_for(&run, "hit");
    assert_eq!(rows.len(), 2, "{:?}", run.rows);
    let polarity: BTreeSet<_> = rows
        .iter()
        .map(|row| guard_texts(row))
        .map(|guards| guards.into_iter().next().unwrap())
        .collect();
    assert_eq!(
        polarity,
        BTreeSet::from([
            (Some("b".to_owned()), Some(true)),
            (Some("b".to_owned()), Some(false)),
        ])
    );
    let mut resumed = Vec::new();
    for row in &rows {
        assert_eq!(row.depth, 1);
        assert_eq!(row.entry.name, "caller");
        assert_eq!(row.procedure.name, "seed");
        assert_eq!(row.calls.len(), 1);
        assert_eq!(row.calls[0].callee.name, "seed");
        let pivot = row.pivot.as_ref().expect("an incoming row names its pivot");
        assert_eq!(row.calls[0].call_site.call_site_id, pivot.call_site_id);
        assert_eq!(row.event.file.as_deref(), Some("src/lib.rs"));
        let continuation = row.continuation.range.expect("a matched return is located");
        resumed.push(range_text(BRANCHING_CALLER, continuation).to_owned());
    }
    resumed.sort();
    assert!(resumed[0].starts_with("left"), "{resumed:?}");
    assert!(resumed[1].starts_with("right"), "{resumed:?}");
    let ids: BTreeSet<_> = rows.iter().map(|row| &row.path_id).collect();
    assert_eq!(ids.len(), 2);
}

#[test]
fn a_diverging_callee_never_joins_the_callers_next_statement() {
    let source =
        "fn seed() {\n    std::panic!(\"x\");\n}\nfn caller() {\n    seed();\n    after();\n}\n";
    let run = rust_at(source, "seed", "incoming", "raise", 1);
    let [row] = run.rows.as_slice() else {
        panic!("{:?} {:?}", run.rows, run.diagnostics);
    };
    assert_eq!(row.event.kind, GuardedPathEventKind::Raise);
    assert!(
        matches!(
            row.continuation.kind,
            GuardedPathContinuationKind::Raise | GuardedPathContinuationKind::Diverges
        ),
        "{:?}",
        row.continuation
    );
    assert!(
        row.continuation
            .range
            .is_none_or(|range| !range_text(source, range).starts_with("after")),
        "{:?}",
        row.continuation
    );
}

#[test]
fn error_propagation_in_the_callee_is_a_normal_return_into_the_callers_own_branch() {
    let source = "fn seed(x: Option<()>) -> Option<()> {\n    x?;\n    Some(())\n}\nfn caller(x: Option<()>) -> Option<()> {\n    seed(x)?;\n    after();\n    Some(())\n}\n";
    let run = rust_at(source, "seed", "incoming", "return", 1);
    assert!(!run.rows.is_empty(), "{:?}", run.diagnostics);
    for row in &run.rows {
        assert_eq!(row.event.kind, GuardedPathEventKind::Return);
        assert_eq!(row.depth, 1);
        // Both exits are normal returns that resume the caller at its own
        // `?` decision, never at a raise.
        assert_ne!(row.continuation.kind, GuardedPathContinuationKind::Raise);
        let range = row.continuation.range.unwrap();
        assert_eq!(range.start_line, 6, "{:?}", row.continuation);
    }
    // The `?` residual return carries a cleanup gap the matched return keeps.
    assert!(
        run.rows
            .iter()
            .any(|row| opens(row).contains(&GuardedPathOpenKind::UnresolvedContinuation))
    );
    assert!(has_partial(&run, "UnresolvedContinuation"));
}

#[test]
fn a_thrown_exception_with_one_catch_reports_possible_propagation() {
    let source = "class A {\n  void seed() {\n    throw new RuntimeException(\"x\");\n  }\n  void caller() {\n    try {\n      seed();\n      after();\n    } catch (RuntimeException e) {\n      recover();\n    }\n  }\n  void after() {}\n  void recover() {}\n}\n";
    let run = run(
        Language::Java,
        "A.java",
        source,
        "(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (method :name \"seed\")))",
    );
    let [row] = run.rows.as_slice() else {
        panic!("{:?} {:?}", run.rows, run.diagnostics);
    };
    assert_eq!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(!row.continuation.complete, "{:?}", row.continuation);
    assert_eq!(
        row.continuation.detail.as_deref(),
        Some("the exception may resume in the handler or propagate out of the caller")
    );
    assert_eq!(row.continuation.range.unwrap().start_line, 7);
    assert_eq!(row.event.file.as_deref(), Some("A.java"));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15732: a single typed handler was reported as the exception's resumption although propagation was also reachable"
)]
fn a_typed_handler_with_possible_propagation_is_incomplete() {
    let typed = "class A {\n  void seed() {\n    throw new RuntimeException(\"x\");\n  }\n  void caller() {\n    try {\n      seed();\n    } catch (IllegalArgumentException e) {\n      recover();\n    }\n  }\n  void recover() {}\n}\n";
    let typed_run = run(
        Language::Java,
        "A.java",
        typed,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (method :name "seed")))"#,
    );
    let [row] = typed_run.rows.as_slice() else {
        panic!("{:?} {:?}", typed_run.rows, typed_run.diagnostics);
    };
    assert_eq!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(!row.continuation.complete, "{:?}", row.continuation);
    assert_eq!(
        row.continuation.detail.as_deref(),
        Some("the exception may resume in the handler or propagate out of the caller")
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16521: a catch-all handler was reported as possibly propagating"
)]
fn a_catch_all_handler_resumes_in_the_handler() {
    let catch_all = "class A {\n  void seed() {\n    throw new RuntimeException(\"x\");\n  }\n  void caller() {\n    try {\n      seed();\n    } catch (Throwable e) {\n      recover();\n    }\n  }\n  void recover() {}\n}\n";
    let catch_all_run = run(
        Language::Java,
        "A.java",
        catch_all,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (method :name "seed")))"#,
    );
    let [row] = catch_all_run.rows.as_slice() else {
        panic!("{:?} {:?}", catch_all_run.rows, catch_all_run.diagnostics);
    };
    // Catch (Throwable) leaves no exception that can bypass the handler, so
    // the raw CFG's propagation edge past it is not live.
    assert_ne!(
        row.continuation.kind,
        GuardedPathContinuationKind::Unknown,
        "{:?}",
        row.continuation
    );
    assert_eq!(row.continuation.detail, None, "{:?}", row.continuation);
    assert_eq!(
        row.continuation.range.unwrap().start_line,
        8,
        "{:?}",
        row.continuation
    );
    assert_eq!(row.event.file.as_deref(), Some("A.java"));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16521: a Python catch-all handler was reported as possibly propagating"
)]
fn a_python_catch_all_handler_resumes_in_the_handler() {
    let bare = "def seed():\n    raise ValueError(\"x\")\n\ndef caller():\n    try:\n        seed()\n    except:\n        recover()\n\ndef recover():\n    pass\n";
    let bare_run = run(
        Language::Python,
        "m.py",
        bare,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
    );
    let [row] = bare_run.rows.as_slice() else {
        panic!("{:?} {:?}", bare_run.rows, bare_run.diagnostics);
    };
    assert_ne!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(row.continuation.complete, "{:?}", row.continuation);

    // `except BaseException:` is the builtin root and catches everything too.
    let base = "def seed():\n    raise ValueError(\"x\")\n\ndef caller():\n    try:\n        seed()\n    except BaseException:\n        recover()\n\ndef recover():\n    pass\n";
    let base_run = run(
        Language::Python,
        "m.py",
        base,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
    );
    let [row] = base_run.rows.as_slice() else {
        panic!("{:?} {:?}", base_run.rows, base_run.diagnostics);
    };
    assert_ne!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(row.continuation.complete, "{:?}", row.continuation);

    // `except BaseException as e:` binds the caught value and still catches
    // everything.
    let aliased = "def seed():\n    raise ValueError(\"x\")\n\ndef caller():\n    try:\n        seed()\n    except BaseException as error:\n        recover()\n\ndef recover():\n    pass\n";
    let aliased_run = run(
        Language::Python,
        "m.py",
        aliased,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
    );
    let [row] = aliased_run.rows.as_slice() else {
        panic!("{:?} {:?}", aliased_run.rows, aliased_run.diagnostics);
    };
    assert_ne!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(row.continuation.complete, "{:?}", row.continuation);

    // `Exception` leaves BaseException-only subclasses such as
    // KeyboardInterrupt and SystemExit able to propagate.
    let typed = "def seed():\n    raise ValueError(\"x\")\n\ndef caller():\n    try:\n        seed()\n    except Exception:\n        recover()\n\ndef recover():\n    pass\n";
    let typed_run = run(
        Language::Python,
        "m.py",
        typed,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
    );
    let [row] = typed_run.rows.as_slice() else {
        panic!("{:?} {:?}", typed_run.rows, typed_run.diagnostics);
    };
    assert_eq!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(!row.continuation.complete, "{:?}", row.continuation);
    assert_eq!(
        row.continuation.detail.as_deref(),
        Some("the exception may resume in the handler or propagate out of the caller")
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16521: a PHP catch-all handler was reported as possibly propagating"
)]
fn a_php_throwable_handler_resumes_in_the_handler() {
    let catch_all = "<?php\nfunction seed(): void {\n    throw new RuntimeException(\"x\");\n}\nfunction caller(): void {\n    try {\n        seed();\n    } catch (\\Throwable $e) {\n        recover();\n    }\n}\nfunction recover(): void {}\n";
    let catch_all_run = run(
        Language::Php,
        "m.php",
        catch_all,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
    );
    let [row] = catch_all_run.rows.as_slice() else {
        panic!("{:?} {:?}", catch_all_run.rows, catch_all_run.diagnostics);
    };
    assert_ne!(
        row.continuation.kind,
        GuardedPathContinuationKind::Unknown,
        "{:?}",
        row.continuation
    );
    assert_eq!(row.continuation.detail, None, "{:?}", row.continuation);
    assert_eq!(
        row.continuation.range.unwrap().start_line,
        8,
        "{:?}",
        row.continuation
    );

    // The unqualified spelling resolves against the namespace and imports, so
    // it is not proof of the global Throwable interface.
    let typed = "<?php\nfunction seed(): void {\n    throw new RuntimeException(\"x\");\n}\nfunction caller(): void {\n    try {\n        seed();\n    } catch (RuntimeException $e) {\n        recover();\n    }\n}\nfunction recover(): void {}\n";
    let typed_run = run(
        Language::Php,
        "m.php",
        typed,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
    );
    let [row] = typed_run.rows.as_slice() else {
        panic!("{:?} {:?}", typed_run.rows, typed_run.diagnostics);
    };
    assert_eq!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(!row.continuation.complete, "{:?}", row.continuation);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16521: review: a tuple except clause evaluates before it selects a handler"
)]
fn python_except_tuples_do_not_prove_exhaustiveness() {
    for (label, clause) in [
        ("undefined member", "except (BaseException, missing_name):"),
        ("nested tuple", "except ((BaseException,),):"),
        ("non-class member", "except (BaseException, None):"),
    ] {
        let source = format!(
            "def seed():\n    raise ValueError(\"x\")\n\ndef caller():\n    try:\n        seed()\n    {clause}\n        recover()\n\ndef recover():\n    pass\n"
        );
        let run = run(
            Language::Python,
            "m.py",
            &source,
            r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
        );
        let [row] = run.rows.as_slice() else {
            panic!("{label}: {:?} {:?}", run.rows, run.diagnostics);
        };
        // Python evaluates the whole tuple before it selects a handler, so an
        // undefined or non-class member raises there and never enters it.
        assert_eq!(
            row.continuation.kind,
            GuardedPathContinuationKind::Unknown,
            "{label}: {:?}",
            row.continuation
        );
        assert_eq!(
            row.continuation.detail.as_deref(),
            Some("the exception may resume in the handler or propagate out of the caller"),
            "{label}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16521: review: an exhaustive inner dispatcher's unmatched edge collected an outer handler"
)]
fn an_inner_catch_all_handler_resumes_without_collecting_the_outer_handler() {
    let source = "class A {\n  void seed() {\n    throw new RuntimeException(\"x\");\n  }\n  void caller() {\n    try {\n      try {\n        seed();\n      } catch (Throwable e) {\n        recover();\n      }\n    } catch (RuntimeException e) {\n      outer();\n    }\n  }\n  void recover() {}\n  void outer() {}\n}\n";
    let run = run(
        Language::Java,
        "A.java",
        source,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (method :name "seed")))"#,
    );
    let [row] = run.rows.as_slice() else {
        panic!("{:?} {:?}", run.rows, run.diagnostics);
    };
    // The inner catch (Throwable) catches everything, so the outer catch is
    // never entered and must not make the resumption ambiguous.
    assert_ne!(
        row.continuation.kind,
        GuardedPathContinuationKind::Unknown,
        "{:?}",
        row.continuation
    );
    assert_eq!(row.continuation.detail, None, "{:?}", row.continuation);
    assert_eq!(
        row.continuation.range.unwrap().start_line,
        9,
        "{:?}",
        row.continuation
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#16521: review: PHP class names are case-insensitive")]
fn a_lowercase_php_throwable_handler_resumes_in_the_handler() {
    let source = "<?php\nfunction seed(): void {\n    throw new RuntimeException(\"x\");\n}\nfunction caller(): void {\n    try {\n        seed();\n    } catch (\\throwable $e) {\n        recover();\n    }\n}\nfunction recover(): void {}\n";
    let run = run(
        Language::Php,
        "m.php",
        source,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
    );
    let [row] = run.rows.as_slice() else {
        panic!("{:?} {:?}", run.rows, run.diagnostics);
    };
    assert_ne!(
        row.continuation.kind,
        GuardedPathContinuationKind::Unknown,
        "{:?}",
        row.continuation
    );
    assert_eq!(row.continuation.detail, None, "{:?}", row.continuation);
    assert_eq!(
        row.continuation.range.unwrap().start_line,
        8,
        "{:?}",
        row.continuation
    );
}

#[test]
fn incomplete_caller_inventory_is_reported_with_and_without_rows() {
    let source = "class A {\n  void seed() {\n    hit();\n  }\n}\n";
    let alone = run(
        Language::Java,
        "A.java",
        source,
        "(guarded-paths :direction incoming :event call :depth 1 (procedure-of (method :name \"seed\")))",
    );
    assert!(alone.rows.is_empty());
    assert!(
        is_incomplete(&alone),
        "{:?} {:?}",
        alone.completion,
        alone.diagnostics
    );
    assert!(has_code(
        &alone,
        CodeQueryDiagnosticCode::CallRelationCandidatesOmitted
    ));

    let called =
        "class A {\n  void seed() {\n    hit();\n  }\n  void caller() {\n    seed();\n  }\n}\n";
    let with_rows = run(
        Language::Java,
        "A.java",
        called,
        "(guarded-paths :direction incoming :event call :depth 1 (procedure-of (method :name \"seed\")))",
    );
    assert!(!with_rows.rows.is_empty());
    assert!(
        with_rows.rows.iter().all(|row| opens(row)
            .contains(&GuardedPathOpenKind::IncompleteCallers)
            && !row.complete)
    );
    let filtered = run(
        Language::Java,
        "A.java",
        called,
        "(filter :where ((event_kind eq return)) (guarded-paths :direction incoming :event call :depth 1 (procedure-of (method :name \"seed\"))))",
    );
    assert!(filtered.rows.is_empty());
    assert!(is_incomplete(&filtered), "{:?}", filtered.completion);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21540: missing file-initializer callers made filtered incoming paths look complete"
)]
fn file_initializer_caller_boundary_stays_open() {
    let source = "<?php\nfunction hit() {}\nfunction seed() { hit(); }\nseed();\n";
    let file = run(
        Language::Php,
        "m.php",
        source,
        r#"(guarded-paths :direction incoming :event call :depth 1 (procedure-of (call :callee (name "seed"))))"#,
    );
    assert!(file.rows.is_empty(), "{:?}", file.rows);
    assert!(is_incomplete(&file), "{:?}", file.diagnostics);
    assert!(
        file.diagnostics
            .iter()
            .any(|(_, message)| message.contains("IncompleteCallers")),
        "{:?}",
        file.diagnostics
    );
    assert!(has_code(
        &file,
        CodeQueryDiagnosticCode::CallRelationCandidatesOmitted
    ));

    let query = r#"(guarded-paths :direction incoming :event call :depth 2 (procedure-of (function :name "seed")))"#;
    let named = run(Language::Php, "m.php", source, query);
    assert!(
        named.rows.iter().any(|row| row.entry.name == "<file>"
            && opens(row).contains(&GuardedPathOpenKind::IncompleteCallers)),
        "{:?} {:?}",
        named.rows,
        named.diagnostics
    );
    assert!(is_incomplete(&named), "{:?}", named.diagnostics);
    assert!(has_code(
        &named,
        CodeQueryDiagnosticCode::CallRelationCandidatesOmitted
    ));

    let filtered = run(
        Language::Php,
        "m.php",
        source,
        r#"(filter :where ((event_kind eq return)) (guarded-paths :direction incoming :event call :depth 2 (procedure-of (function :name "seed"))))"#,
    );
    assert!(filtered.rows.is_empty(), "{:?}", filtered.rows);
    assert!(is_incomplete(&filtered), "{:?}", filtered.diagnostics);
    assert!(has_code(
        &filtered,
        CodeQueryDiagnosticCode::CallRelationCandidatesOmitted
    ));
}

#[test]
fn caller_chains_compose_frames_root_first() {
    let source = "fn seed() {\n    hit();\n}\nfn middle(m: bool) {\n    if m {\n        seed();\n    }\n}\nfn root(r: bool) {\n    if !r {\n        middle(r);\n    }\n}\n";
    let run = rust_at(source, "seed", "incoming", "call", 2);
    let rows = rows_for(&run, "hit");
    let depths: Vec<_> = rows.iter().map(|row| row.depth).collect();
    assert_eq!(depths, [1, 2], "{:?}", run.diagnostics);
    let deep = rows[1];
    assert_eq!(deep.entry.name, "root");
    assert_eq!(deep.procedure.name, "seed");
    let callees: Vec<_> = deep
        .calls
        .iter()
        .map(|call| call.callee.name.as_str())
        .collect();
    assert_eq!(callees, ["middle", "seed"]);
    assert_eq!(deep.calls[0].bindings[0].actual.as_deref(), Some("r"));
    assert_eq!(deep.calls[0].bindings[0].formal, "m");
    let texts = guard_texts(deep);
    assert_eq!(
        texts,
        [
            (Some("r".to_owned()), Some(false)),
            (Some("m".to_owned()), Some(true))
        ]
    );
    assert_eq!(rows[0].entry.name, "middle");
}

#[test]
fn recursive_callers_stop_at_the_first_repeat() {
    let run = rust_at(
        "fn f() {\n    f();\n    hit();\n}\n",
        "f",
        "incoming",
        "call",
        3,
    );
    let rows = rows_for(&run, "hit");
    assert_eq!(rows.len(), 1, "{:?}", run.rows);
    assert!(opens(rows[0]).contains(&GuardedPathOpenKind::RecursionCycle));
    assert!(has_partial(&run, "recursive caller chain"));
}

const SESSION_PROJECTION: &str = "struct App { controller: std::sync::Mutex<Vec<i32>> }\nimpl App {\n    fn session_projection(&self) -> usize {\n        let controller = self.controller.lock().unwrap();\n        let lifecycles = self.active_lifecycles();\n        controller.len() + lifecycles\n    }\n    fn active_lifecycles(&self) -> usize {\n        self.refresh();\n        1\n    }\n    fn refresh(&self) {}\n}\n";

#[test]
fn a_lock_held_across_the_pivot_call_is_proven_by_its_later_use() {
    let expected = SESSION_PROJECTION.replace(
        "self.controller.lock().unwrap()",
        "self.controller.lock().expect(\"poisoned\")",
    );
    let unextracted =
        SESSION_PROJECTION.replace("self.controller.lock().unwrap()", "self.controller.lock()");
    // A LockResult that is not extracted holds a guard only on its Ok path.
    let run = method_query(&unextracted, "active_lifecycles", "incoming", "call", 1);
    let row = one_row_for(&run, "self.refresh");
    assert!(
        row.held
            .iter()
            .all(|held| held.status != GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
    for source in [SESSION_PROJECTION, expected.as_str()] {
        let run = method_query(source, "active_lifecycles", "incoming", "call", 1);
        let rows = rows_for(&run, "self.refresh");
        let [row] = rows.as_slice() else {
            panic!("{:?} {:?}", run.rows, run.diagnostics);
        };
        assert_eq!(row.entry.name, "session_projection");
        assert_eq!(row.depth, 1);
        let [held] = row.held.as_slice() else {
            panic!("{:?}", row.held);
        };
        assert_eq!(held.status, GuardedPathHeldStatus::Proven);
        assert_eq!(held.proof_basis, GuardedPathHeldProofBasis::PostEventUse);
        assert_eq!(held.binding_name.as_deref(), Some("controller"));
        assert!(row.prior.iter().any(|prior| {
            prior
                .target_or_place
                .as_deref()
                .is_some_and(|t| t.contains("lock"))
        }));
    }
}

#[test]
fn a_cross_file_incoming_row_is_located_in_the_callee_file() {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        ("src/lib.rs", "mod callee;\nmod caller;\n"),
        (
            "src/caller.rs",
            "pub fn caller(b: bool) {\n    if b {\n        crate::callee::seed();\n    }\n}\n",
        ),
        ("src/callee.rs", "pub fn seed() {\n    hit();\n}\n"),
    ];
    let query = r#"(guarded-paths :direction incoming :event call :depth 1 (procedure-of (function :name "seed")))"#;
    let run = run_files(Language::Rust, &files, query);
    let [row] = run.rows.as_slice() else {
        panic!("{:?} {:?}", run.rows, run.diagnostics);
    };
    assert_eq!(row.event.file.as_deref(), Some("src/callee.rs"));
    assert_eq!(row.pivot.as_ref().unwrap().file, "src/caller.rs");
    assert_eq!(row.entry.file, "src/caller.rs");
    assert_eq!(row.procedure.file, "src/callee.rs");

    let file_of = run_files(Language::Rust, &files, &format!("(file-of {query})"));
    assert_eq!(
        file_of.files,
        ["src/callee.rs"],
        "{:?}",
        file_of.diagnostics
    );
}

#[test]
fn downstream_operators_consume_interprocedural_rows() {
    let source = "fn f(b: bool) {\n    if b {\n        g();\n    }\n}\nfn g() {\n    h();\n}\n";
    let base = "(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name \"f\")))";
    let all = run(Language::Rust, "src/lib.rs", source, base);
    assert_eq!(all.rows.len(), 2, "{:?}", all.rows);
    let deep = run(
        Language::Rust,
        "src/lib.rs",
        source,
        &format!("(filter :where ((depth ge 1)) {base})"),
    );
    assert_eq!(deep.rows.len(), 1);
    assert_eq!(deep.rows[0].event.target_or_place.as_deref(), Some("h"));
    let projected = run(
        Language::Rust,
        "src/lib.rs",
        source,
        &format!(
            "(project :columns (event_file depth complete) (filter :where ((depth ge 1)) {base}))"
        ),
    );
    assert_eq!(projected.rows.len(), 1);
    let files = run(
        Language::Rust,
        "src/lib.rs",
        source,
        &format!("(file-of (filter :where ((depth ge 1)) {base}))"),
    );
    assert_eq!(files.files, ["src/lib.rs"]);
}

#[test]
fn other_languages_expand_calls_and_callers() {
    let python = run(
        Language::Python,
        "m.py",
        "def seed():\n    hit()\n\ndef caller(b):\n    if b:\n        seed()\n",
        r#"(guarded-paths :direction incoming :event call :depth 1 (procedure-of (function :name "seed")))"#,
    );
    let row = one_row_for(&python, "hit");
    assert_eq!((row.depth, row.entry.name.as_str()), (1, "caller"));
    let python_out = run(
        Language::Python,
        "m.py",
        "def seed():\n    helper()\n\ndef helper():\n    hit()\n",
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name "seed")))"#,
    );
    assert_eq!(one_row_for(&python_out, "hit").depth, 1);

    let go = run(
        Language::Go,
        "m.go",
        "package m\n\nfunc seed() {\n\thit()\n}\n\nfunc caller(b bool) {\n\tif b {\n\t\tseed()\n\t}\n}\n",
        r#"(guarded-paths :direction incoming :event call :depth 1 (procedure-of (function :name "seed")))"#,
    );
    assert_eq!(one_row_for(&go, "hit").depth, 1, "{:?}", go.diagnostics);

    let ts = run(
        Language::TypeScript,
        "m.ts",
        "function seed() {\n  hit();\n}\nfunction caller(b: boolean) {\n  if (b) {\n    seed();\n  }\n}\n",
        r#"(guarded-paths :direction incoming :event call :depth 1 (procedure-of (function :name "seed")))"#,
    );
    assert_eq!(one_row_for(&ts, "hit").depth, 1, "{:?}", ts.diagnostics);

    let js = run(
        Language::JavaScript,
        "m.js",
        "function seed() {\n  helper();\n}\nfunction helper() {\n  hit();\n}\n",
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name "seed")))"#,
    );
    assert_eq!(one_row_for(&js, "hit").depth, 1);

    let java = run(
        Language::Java,
        "A.java",
        "class A {\n  void seed() {\n    helper();\n  }\n  void helper() {\n    hit();\n  }\n}\n",
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (method :name "seed")))"#,
    );
    assert_eq!(one_row_for(&java, "hit").depth, 1, "{:?}", java.diagnostics);
}

#[test]
fn a_call_seed_expands_its_own_callee_and_ids_are_stable() {
    let source = "fn f(b: bool) {\n    if b {\n        g();\n    }\n}\nfn g() {\n    h();\n}\n";
    let query = r#"(guarded-paths :direction outgoing :event call :depth 1 (call :name "g"))"#;
    let first = run(Language::Rust, "src/lib.rs", source, query);
    let second = run(Language::Rust, "src/lib.rs", source, query);
    let shape: Vec<_> = first
        .rows
        .iter()
        .map(|row| (row.depth, row.event.target_or_place.clone()))
        .collect();
    assert_eq!(
        shape,
        [(0, Some("g".to_owned())), (1, Some("h".to_owned()))],
        "{:?}",
        first.diagnostics
    );
    let ids = |run: &Run| {
        run.rows
            .iter()
            .map(|row| row.path_id.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&first), ids(&second));
    assert_eq!(first.rows[1].guards.len(), 1);
}

#[test]
fn open_overridable_dispatch_withholds_rows_and_reports_the_gap() {
    // #18194 keeps every statically bound overridable body unproven while
    // dispatch is open, and guarded paths enter only proven transfers. The
    // call therefore contributes no row, but the dispatch gap must still be
    // reported for the run rather than silently omitted.
    let source = "class A {\n  int v;\n  void go() { v = 1; }\n  void f(A a) { a.go(); }\n}\nclass B extends A {\n  void go() { v = 2; }\n}\n";
    let run = run(
        Language::Java,
        "A.java",
        source,
        r#"(guarded-paths :direction outgoing :event write :depth 1 (procedure-of (method :name "f")))"#,
    );
    assert!(run.rows.is_empty(), "{:?}", run.diagnostics);
    assert!(
        has_partial(&run, "IncompleteDispatch"),
        "{:?}",
        run.diagnostics
    );
    assert!(is_incomplete(&run), "{:?}", run.diagnostics);
}

#[test]
fn an_await_certifies_activation_only_when_no_path_bypasses_it() {
    let source = "async fn a() { x(); }\nasync fn straight() {\n    a().await;\n}\nasync fn branched(flag: bool) {\n    if flag {\n        a().await;\n    } else {\n        hit();\n    }\n}\nasync fn bound(flag: bool) {\n    let f = a();\n    if flag {\n        f.await;\n    } else {\n        hit();\n    }\n}\nasync fn dead() {\n    let f = a();\n    if false {\n        f.await;\n    }\n}\n";
    let mode = |function: &str| {
        let run = rust_at(source, function, "outgoing", "call", 0);
        let row = one_row_for(&run, "a");
        row.event.async_mode
    };
    assert_eq!(mode("straight"), Some(GuardedPathAsyncMode::Awaited));
    // The call exists only on the `flag` path, where nothing bypasses its await.
    assert_eq!(mode("branched"), Some(GuardedPathAsyncMode::Awaited));
    assert_ne!(mode("bound"), Some(GuardedPathAsyncMode::Awaited));
    assert_ne!(mode("dead"), Some(GuardedPathAsyncMode::Awaited));
}

#[test]
fn only_guard_acquisitions_are_held_values() {
    for body in [
        "    let s = input.trim().to_owned();\n    hit();\n    use_it(s);\n",
        "    let n = input.trim().len();\n    hit();\n    consume(n);\n",
        "    let n = writer.write(buf);\n    hit();\n    use_it(n);\n",
        // A resolvable non-guard read() is proven not to be an acquisition.
        "    let n = reader.read();\n    hit();\n    use_it(n);\n",
    ] {
        let source = format!(
            "struct R;\nimpl R {{ fn read(&self) -> i32 {{ 1 }} }}\nfn f(input: &str, writer: W, reader: R, buf: &[u8]) {{\n{body}}}\n"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert!(row.held.is_empty(), "{body}: {:?}", row.held);
        assert!(
            row.open.iter().all(|open| !matches!(
                open.kind,
                GuardedPathOpenKind::HeldTemporaryLifetimeOpen
                    | GuardedPathOpenKind::HeldProjectionUnmodeled
                    | GuardedPathOpenKind::SemanticGap
            )),
            "{body}: {:?}",
            row.open
        );
    }
    // Intentional: a bare read() whose receiver type cannot be resolved may
    // return a guard, so it is an Open held entry with a SemanticGap, the same
    // fail-closed treatment lock() and borrow() get.
    let run = rust(
        "fn f(reader: Unresolved) {\n    let n = reader.read();\n    hit();\n    use_it(n);\n}\n",
        "f",
        "call",
    );
    let row = one_row_for(&run, "hit");
    assert_eq!(row.held.len(), 1, "{:?}", row.held);
    assert_eq!(row.held[0].status, GuardedPathHeldStatus::Open);
    assert!(
        opens(row).contains(&GuardedPathOpenKind::SemanticGap),
        "{:?}",
        row.open
    );
}

#[test]
fn a_deferred_body_is_not_entered_by_a_caller_that_only_constructs_it() {
    let python = run(
        Language::Python,
        "m.py",
        "async def seed():\n    hit()\n\ndef caller():\n    coroutine = seed()\n",
        r#"(guarded-paths :direction incoming :event call :depth 1 (procedure-of (function :name "seed")))"#,
    );
    assert!(python.rows.is_empty(), "{:?}", python.rows);
    assert!(
        has_partial(&python, "AsyncActivationUnproven"),
        "{:?}",
        python.diagnostics
    );
    assert!(is_incomplete(&python));

    let rust_source = "async fn seed() { hit(); }\nfn caller() { let _future = seed(); }\n";
    let rust = rust_at(rust_source, "seed", "incoming", "call", 1);
    assert!(rust.rows.is_empty(), "{:?}", rust.rows);
    assert!(has_partial(&rust, "AsyncActivationUnproven"));
}

#[test]
fn a_small_row_limit_stops_the_walk_and_reports_the_truncation() {
    let source = branching_source(7);
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source.as_str())
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#,
    )
    .unwrap();
    let limits = CodeQueryExecutionLimits {
        max_pipeline_rows: 3,
        ..CodeQueryExecutionLimits::default()
    };
    let response = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        limits,
    );
    let result = response.result().unwrap();
    assert!(
        !result.results.is_empty() && result.results.len() <= 3,
        "{}",
        result.results.len()
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::PipelineBudgetExhausted),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn oversized_reaching_definition_tables_are_refused_before_allocation() {
    super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|ceiling| ceiling.set(8_000));
    let mut source = String::from("fn f(c: i32) {\n");
    for n in 0..12 {
        source.push_str(&format!("    let mut v{n} = {n};\n    v{n} = {n} + 1;\n"));
    }
    source.push_str("    if c > 0 { hit(); }\n}\n");
    let run = rust(&source, "f", "call");
    super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|ceiling| ceiling.set(usize::MAX));
    assert!(run.rows.is_empty());
    assert!(has_code(
        &run,
        CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    ));
    assert!(is_incomplete(&run));
}

#[test]
fn lock_named_methods_are_guards_only_on_positive_identity() {
    let body = "    let g = m.lock();\n    hit();\n    use_it(g);\n";
    for (decl, unwrapped, expect) in [
        ("fn lock(&self) -> bool { true }", false, None),
        ("fn lock(&self) -> i32 { 1 }", false, None),
        ("fn lock(&self) -> Result<i32, ()> { Ok(1) }", true, None),
        ("fn lock(&self) -> Plain { Plain }", false, None),
        (
            "fn lock(&self) -> Result<Guard, ()> { Err(()) }",
            true,
            Some(GuardedPathHeldStatus::Proven),
        ),
        (
            "fn lock(&self) -> Guard { Guard }",
            false,
            Some(GuardedPathHeldStatus::Proven),
        ),
    ] {
        let acquire = if unwrapped {
            "m.lock().unwrap()"
        } else {
            "m.lock()"
        };
        let source = format!(
            "struct Plain;\nstruct Guard;\nimpl Drop for Guard {{\n    fn drop(&mut self) {{}}\n}}\nstruct M;\nimpl M {{\n    {decl}\n}}\nfn f(m: M) {{\n{}}}\n",
            body.replace("m.lock()", acquire)
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        match expect {
            None => {
                assert!(row.held.is_empty(), "{decl}: {:?}", row.held);
                assert!(
                    row.open
                        .iter()
                        .all(|open| !matches!(open.kind, GuardedPathOpenKind::SemanticGap)),
                    "{decl}: {:?}",
                    row.open
                );
            }
            Some(status) => {
                assert_eq!(row.held.len(), 1, "{decl}: {:?}", row.held);
                assert_eq!(row.held[0].status, status, "{decl}");
            }
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16274: a bare read() or write() returning a guard directly was dropped without an open"
)]
fn bare_read_and_write_are_guards_only_on_positive_identity() {
    for method in ["read", "write"] {
        for (decl, expect) in [
            // A workspace callee returning a Drop guard directly is held.
            (
                format!("fn {method}(&self) -> Guard {{ Guard }}"),
                Some(GuardedPathHeldStatus::Proven),
            ),
            // A callee proven not to return a guard is not an acquisition.
            (format!("fn {method}(&self) -> i32 {{ 1 }}"), None),
            (format!("fn {method}(&self) -> Plain {{ Plain }}"), None),
        ] {
            let source = format!(
                "struct Plain;\nstruct Guard;\nimpl Drop for Guard {{\n    fn drop(&mut self) {{}}\n}}\nstruct M;\nimpl M {{\n    {decl}\n}}\nfn f(m: M) {{\n    let g = m.{method}();\n    hit();\n    use_it(g);\n}}\n"
            );
            let run = rust(&source, "f", "call");
            let row = one_row_for(&run, "hit");
            match expect {
                None => {
                    assert!(row.held.is_empty(), "{decl}: {:?}", row.held);
                    assert!(
                        row.open
                            .iter()
                            .all(|open| !matches!(open.kind, GuardedPathOpenKind::SemanticGap)),
                        "{decl}: {:?}",
                        row.open
                    );
                }
                Some(status) => {
                    assert_eq!(row.held.len(), 1, "{decl}: {:?}", row.held);
                    assert_eq!(row.held[0].status, status, "{decl}");
                }
            }
        }
    }
    // A standard RwLock's read() returns a Result: held only on its Ok path.
    let source =
        "fn f(l: std::sync::RwLock<i32>) {\n    let g = l.read();\n    hit();\n    use_it(g);\n}\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert_eq!(row.held.len(), 1, "{:?}", row.held);
    assert_eq!(row.held[0].status, GuardedPathHeldStatus::Open);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15733: review: one extraction of Result<Option<Guard>> was treated as holding the guard"
)]
fn one_extraction_of_a_nested_fallible_guard_is_not_proven_held() {
    let source = |returned: &str, acquire: &str| {
        format!(
            "struct Guard;\nimpl Drop for Guard {{\n    fn drop(&mut self) {{}}\n}}\nstruct M;\nimpl M {{\n    fn lock(&self) -> {returned} {{ loop {{}} }}\n}}\nfn f(m: M) {{\n    let g = {acquire};\n    hit();\n    use_it(g);\n}}\n"
        )
    };
    let held_status = |returned: &str, acquire: &str| {
        let run = rust(&source(returned, acquire), "f", "call");
        let row = one_row_for(&run, "hit");
        row.held.iter().map(|held| held.status).collect::<Vec<_>>()
    };
    // One layer, one extraction: the binding holds the guard.
    assert_eq!(
        held_status("Result<Guard, ()>", "m.lock().unwrap()"),
        [GuardedPathHeldStatus::Proven]
    );
    // Two layers, one extraction: the binding holds an `Option<Guard>`.
    assert!(
        held_status("Result<Option<Guard>, ()>", "m.lock().unwrap()")
            .iter()
            .all(|status| *status != GuardedPathHeldStatus::Proven)
    );
    assert!(
        held_status("Option<Result<Guard, ()>>", "m.lock().expect(\"locked\")")
            .iter()
            .all(|status| *status != GuardedPathHeldStatus::Proven)
    );
    // An inner type that cannot be a guard, under wrappers recognized by name
    // only, may still sit inside a workspace wrapper that drops: until the
    // wrappers are proven to be the std types (#16190) it stays open, never
    // proven held.
    assert!(
        held_status("Result<Option<bool>, ()>", "m.lock().unwrap()")
            .iter()
            .all(|status| *status != GuardedPathHeldStatus::Proven)
    );
    // An unextracted wrapper whose error type or inner fields can drop may
    // still hold a guard, so it stays open.
    assert!(
        held_status("Result<bool, Guard>", "m.lock()")
            .iter()
            .any(|status| *status != GuardedPathHeldStatus::Proven)
    );
    // A workspace wrapper merely named `Option` may itself be a guard.
    let custom = source("Option<bool>", "m.lock()").replace(
        "struct M;",
        "struct Option<T>(T);\nimpl<T> Drop for Option<T> {\n    fn drop(&mut self) {}\n}\nstruct M;",
    );
    let run = rust(&custom, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        !row.held.is_empty()
            && row
                .held
                .iter()
                .all(|held| held.status != GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
    let holder = source("Option<Holder>", "m.lock()")
        .replace("struct M;", "struct Holder {\n    g: Guard,\n}\nstruct M;");
    let run = rust(&holder, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        !row.held.is_empty()
            && row
                .held
                .iter()
                .all(|held| held.status != GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
}

#[test]
fn an_unresolved_lock_method_is_open_never_proven() {
    let source =
        "fn f(m: Unknown) {\n    let g = m.lock().unwrap();\n    hit();\n    use_it(g);\n}\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    let [held] = row.held.as_slice() else {
        panic!("{:?}", row.held);
    };
    assert_eq!(held.status, GuardedPathHeldStatus::Open);
    assert_eq!(held.proof_basis, GuardedPathHeldProofBasis::Open);
    assert!(opens(row).contains(&GuardedPathOpenKind::SemanticGap));
    assert!(has_partial(&run, "guard identity"));
    assert!(is_incomplete(&run));
}

fn branching_source(branches: usize) -> String {
    let mut source = String::from("fn f(");
    source.push_str(
        &(1..=branches)
            .map(|n| format!("a{n}: bool"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    source.push_str(") {\n");
    // The arms write, so a branch is not a collapsible hammock, and each
    // condition is tested again before `hit`, so every polarity stays relevant
    // and the routes cannot fold into fewer families: one family per route.
    source.push_str("    let mut v = 0;\n");
    for n in 1..=branches {
        source.push_str(&format!("    if a{n} {{ v = {n}; }}\n"));
    }
    for n in 1..=branches {
        source.push_str(&format!("    if a{n} {{ v = {n}; }}\n"));
    }
    source.push_str("    hit();\n}\n");
    source
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "619b56826578: the 64th path was reported as a path-cap truncation"
)]
fn former_path_cap_boundary_and_larger_family_both_complete() {
    let exact = run(
        Language::Rust,
        "src/lib.rs",
        &branching_source(6),
        r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#,
    );
    assert_eq!(exact.rows.len(), 64);
    assert!(
        exact
            .rows
            .iter()
            .all(|row| !opens(row).contains(&GuardedPathOpenKind::BudgetExceeded)),
        "{:?}",
        exact.diagnostics
    );
    assert!(!has_code(
        &exact,
        CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    ));
    let over = run(
        Language::Rust,
        "src/lib.rs",
        &branching_source(7),
        r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#,
    );
    assert_eq!(over.rows.len(), 128);
    assert!(!has_code(
        &over,
        CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "619b56826578: a summary budget hit before the seed slot panicked the expansion"
)]
fn summary_budget_exhaustion_stops_cleanly_inside_a_procedure() {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "src/lib.rs",
            "mod a;\npub fn seed() {\n    crate::a::helper();\n    one();\n    two();\n    three();\n}\n",
        ),
        ("src/a.rs", "pub fn helper() {\n    inner();\n}\n"),
    ];
    for (direction, depth) in [("outgoing", 1), ("incoming", 1)] {
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|ceiling| ceiling.set(2500));
        let run = run_files(
            Language::Rust,
            &files,
            &format!(
                r#"(guarded-paths :direction {direction} :event call :depth {depth} (procedure-of (function :name "seed")))"#
            ),
        );
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|ceiling| ceiling.set(usize::MAX));
        assert!(
            has_code(&run, CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
            "{direction}: {:?}",
            run.diagnostics
        );
        assert!(is_incomplete(&run), "{direction}");
        assert!(
            run.rows
                .iter()
                .all(|row| opens(row).contains(&GuardedPathOpenKind::BudgetExceeded)),
            "{direction}: {:?}",
            run.rows
        );
    }
}

#[test]
fn fallible_lock_results_are_held_only_after_extraction() {
    let fallible = |declaration: &str, acquire: &str| {
        let source = format!(
            "use std::sync::Mutex;\nuse std::cell::RefCell;\n{declaration}\nfn f(m: &Mutex<i32>, c: &RefCell<i32>) {{\n    {acquire}\n    if g.is_err() {{ hit(); }}\n    use_it(g);\n}}\n"
        );
        let run = rust(&source, "f", "call");
        let row = rows_for(&run, "hit")
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("{:?}", run.diagnostics));
        row.held.clone()
    };
    for acquire in ["let g = m.try_lock();", "let g = m.lock();"] {
        let held = fallible("", acquire);
        assert!(
            held.iter()
                .all(|held| held.status != GuardedPathHeldStatus::Proven),
            "{acquire}: {held:?}"
        );
    }
    let source = "use std::sync::Mutex;\nfn f(m: &Mutex<i32>) {\n    let g = m.lock().unwrap();\n    hit();\n    use_it(g);\n}\n";
    let run = rust(source, "f", "call");
    assert_eq!(
        one_row_for(&run, "hit").held[0].status,
        GuardedPathHeldStatus::Proven
    );
    let cell = "use std::cell::RefCell;\nfn f(c: &RefCell<i32>) {\n    let g = c.borrow_mut();\n    hit();\n    use_it(g);\n}\n";
    let run = rust(cell, "f", "call");
    assert_eq!(
        one_row_for(&run, "hit").held[0].status,
        GuardedPathHeldStatus::Proven
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17741: literal blocks made guarded-path argument bindings falsely exact"
)]
fn ruby_literal_block_keeps_formal_bindings_uncertain() {
    let source = "class Example\n  def post_rest(*items, tail)\n    inner()\n  end\n  def target(item, &blk)\n    inner()\n  end\n  def caller\n    post_rest(1, 2, 3) { work }\n    target(1) { work }\n  end\nend\n";
    let run = run(
        Language::Ruby,
        "app.rb",
        source,
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (method :name "caller")))"#,
    );
    let bindings: Vec<_> = run
        .rows
        .iter()
        .filter(|row| row.depth == 1)
        .flat_map(|row| row.calls.iter())
        .flat_map(|call| call.bindings.iter())
        .map(|binding| {
            (
                binding.formal.as_str(),
                binding.actual.as_deref(),
                binding.kind.as_str(),
            )
        })
        .collect();
    for formal in ["items", "tail", "item", "blk"] {
        assert!(
            bindings.contains(&(formal, None, "spread")),
            "{bindings:?} {:?}",
            run.diagnostics
        );
    }
}

#[test]
fn ruby_block_pass_keeps_formal_bindings_uncertain() {
    let source = "class Example\n  def target(item, &blk)\n    inner()\n  end\n  def caller(block)\n    target(1, &block)\n  end\nend\n";
    let run = run(
        Language::Ruby,
        "app.rb",
        source,
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (method :name "caller")))"#,
    );
    let bindings: Vec<_> = run
        .rows
        .iter()
        .filter(|row| row.depth == 1)
        .flat_map(|row| row.calls.iter())
        .flat_map(|call| call.bindings.iter())
        .map(|binding| {
            (
                binding.formal.as_str(),
                binding.actual.as_deref(),
                binding.kind.as_str(),
            )
        })
        .collect();
    for formal in ["item", "blk"] {
        assert!(
            bindings.contains(&(formal, None, "spread")),
            "{bindings:?} {:?}",
            run.diagnostics
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17741: an unnamed Ruby hash pair made preceding guarded-path arguments uncertain"
)]
fn ruby_unnamed_hash_pair_preserves_positional_bindings() {
    let source = "class Example\n  def target(first, options)\n    inner()\n  end\n  def caller\n    target(1, \"x\" => 2)\n  end\nend\n";
    let run = run(
        Language::Ruby,
        "app.rb",
        source,
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (method :name "caller")))"#,
    );
    let bindings: Vec<_> = run
        .rows
        .iter()
        .filter(|row| row.depth == 1)
        .flat_map(|row| row.calls.iter())
        .flat_map(|call| call.bindings.iter())
        .map(|binding| {
            (
                binding.formal.as_str(),
                binding.actual.as_deref(),
                binding.kind.as_str(),
            )
        })
        .collect();
    assert!(
        bindings.contains(&("first", Some("1"), "positional")),
        "{bindings:?} {:?}",
        run.diagnostics
    );
}

#[test]
fn a_rest_formal_binds_the_whole_remaining_group() {
    // The callee calls something so the frame is visible on a depth-1 row.
    let source = "def callee(first, *args, **kwargs):\n    inner()\n\ndef caller(a, b, c):\n    callee(a, b, c, key=a)\n";
    let run = run(
        Language::Python,
        "m.py",
        source,
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name "caller")))"#,
    );
    let row = run
        .rows
        .iter()
        .find(|row| row.depth == 1)
        .unwrap_or_else(|| panic!("{:?} {:?}", run.rows, run.diagnostics));
    let bindings: Vec<_> = row.calls[0]
        .bindings
        .iter()
        .map(|binding| {
            (
                binding.formal.as_str(),
                binding.actual.as_deref(),
                binding.kind.as_str(),
            )
        })
        .collect();
    assert!(
        bindings.contains(&("first", Some("a"), "positional")),
        "{bindings:?}"
    );
    assert!(
        bindings.contains(&("args", Some("b, c"), "variadic")),
        "{bindings:?}"
    );
    assert!(
        bindings.contains(&("kwargs", Some("key=a"), "keyword_variadic")),
        "{bindings:?}"
    );
}

#[test]
fn keyword_arguments_naming_a_formal_stay_out_of_kwargs() {
    let source = "def callee(x, **kw):\n    inner()\n\ndef caller():\n    callee(x=1, y=2)\n";
    let run = run(
        Language::Python,
        "m.py",
        source,
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name "caller")))"#,
    );
    let row = run
        .rows
        .iter()
        .find(|row| row.depth == 1)
        .unwrap_or_else(|| panic!("{:?} {:?}", run.rows, run.diagnostics));
    let bindings: Vec<_> = row.calls[0]
        .bindings
        .iter()
        .map(|binding| {
            (
                binding.formal.as_str(),
                binding.actual.as_deref(),
                binding.kind.as_str(),
            )
        })
        .collect();
    assert!(
        bindings.contains(&("x", Some("1"), "keyword")),
        "{bindings:?}"
    );
    assert!(
        bindings.contains(&("kw", Some("y=2"), "keyword_variadic")),
        "{bindings:?}"
    );
}

#[test]
fn a_continuation_search_that_runs_out_of_horizon_is_incomplete() {
    let mut source = String::from("fn f() {\n    hit();\n");
    for n in 0..120 {
        source.push_str(&format!("    let v{n} = {n};\n"));
    }
    source.push_str("}\n");
    let run = rust(&source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert_eq!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(!row.continuation.complete);
    assert!(
        row.continuation
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("horizon"))
    );
    assert!(opens(row).contains(&GuardedPathOpenKind::UnresolvedContinuation));
    assert!(has_partial(&run, "UnresolvedContinuation"));
}

#[test]
fn an_await_inside_a_catching_try_is_still_certified() {
    let source = "async function a() { x(); }\nasync function f() {\n  try {\n    await a();\n  } catch (e) {\n    recover();\n  }\n}\n";
    let run = run(
        Language::JavaScript,
        "a.js",
        source,
        r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
    );
    let row = one_row_for(&run, "a");
    assert_eq!(row.event.async_mode, Some(GuardedPathAsyncMode::Awaited));
}

const JAVA_CATCH: &str = "class A {\n  void seed() {\n    throw new RuntimeException(\"x\");\n  }\n  void caller(int n) {\n    try {\n      seed();\n    } catch (RuntimeException e) {\n      switch (n) {\n        case 1: recover(); break;\n        default: other();\n      }\n    }\n  }\n  void recover() {}\n  void other() {}\n}\n";

#[test]
fn a_switch_inside_one_catch_body_is_not_another_handler() {
    let run = run(
        Language::Java,
        "A.java",
        JAVA_CATCH,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (method :name "seed")))"#,
    );
    let [row] = run.rows.as_slice() else {
        panic!("{:?} {:?}", run.rows, run.diagnostics);
    };
    assert_eq!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(!row.continuation.complete, "{:?}", row.continuation);
    assert_eq!(
        row.continuation.detail.as_deref(),
        Some("the exception may resume in the handler or propagate out of the caller")
    );
    assert_eq!(row.continuation.range.unwrap().start_line, 7);
}

#[test]
fn several_catch_handlers_keep_the_resumption_incomplete() {
    let source = "class A {\n  void seed() {\n    throw new RuntimeException(\"x\");\n  }\n  void caller() {\n    try {\n      seed();\n    } catch (IllegalStateException e) {\n      first();\n    } catch (RuntimeException e) {\n      second();\n    }\n  }\n  void first() {}\n  void second() {}\n}\n";
    let run = run(
        Language::Java,
        "A.java",
        source,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (method :name "seed")))"#,
    );
    let [row] = run.rows.as_slice() else {
        panic!("{:?} {:?}", run.rows, run.diagnostics);
    };
    assert!(!row.continuation.complete, "{:?}", row.continuation);
    assert!(opens(row).contains(&GuardedPathOpenKind::UnresolvedContinuation));
    assert!(!row.complete);
}

#[test]
fn only_panicking_extractors_make_a_lock_result_a_guard() {
    let header = "struct Guard;\nimpl Drop for Guard {\n    fn drop(&mut self) {}\n}\nstruct M;\nimpl M {\n    fn lock(&self) -> Result<Guard, ()> { Err(()) }\n}\n";
    for (acquire, proven) in [
        ("m.lock().unwrap()", true),
        ("m.lock().expect(\"poisoned\")", true),
        ("m.lock().ok()", false),
    ] {
        let source = format!(
            "{header}fn f(m: M) {{\n    let g = {acquire};\n    hit();\n    use_it(g);\n}}\n"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        let is_proven = row
            .held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Proven);
        assert_eq!(is_proven, proven, "{acquire}: {:?}", row.held);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16274: unwrap_or_else with an arbitrary fallback was treated as extracting the lock guard"
)]
fn unwrap_or_else_extracts_the_guard_only_through_into_inner() {
    let header = "struct Guard;\nimpl Drop for Guard {\n    fn drop(&mut self) {}\n}\nstruct M;\nimpl M {\n    fn lock(&self) -> Result<Guard, ()> { Err(()) }\n}\nfn recover(e: ()) -> Guard { Guard }\n";
    for (acquire, proven) in [
        ("m.lock().unwrap()", true),
        ("m.lock().unwrap_or_else(|e| e.into_inner())", false),
        ("m.lock().unwrap_or_else(|e| { e.into_inner() })", false),
        (
            "m.lock().unwrap_or_else(|e| { /* poisoned */ e.into_inner() })",
            false,
        ),
        (
            "m.lock().unwrap_or_else(/* recover */ |/* p */ e| e.into_inner() /* guard */)",
            false,
        ),
        (
            "m.lock().unwrap_or_else(|e| { drop(e); other.lock().unwrap() })",
            false,
        ),
        ("m.lock().unwrap_or_else(recover)", false),
    ] {
        let source = format!(
            "{header}fn f(m: M, other: M) {{\n    let g = {acquire};\n    hit();\n    use_it(g);\n}}\n"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        let is_proven = row
            .held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Proven);
        assert_eq!(is_proven, proven, "{acquire}: {:?}", row.held);
        if !proven {
            // An unrecognized fallback keeps the acquisition: g is held on the
            // Ok path, so the held set is non-empty and open, never dropped.
            assert!(!row.held.is_empty(), "{acquire}: {:?}", row);
            assert!(
                row.held
                    .iter()
                    .all(|held| held.status == GuardedPathHeldStatus::Open),
                "{acquire}: {:?}",
                row.held
            );
            assert!(
                opens(row).contains(&GuardedPathOpenKind::HeldProjectionUnmodeled),
                "{acquire}: {:?}",
                row.open
            );
        }
    }
    for (ty, method, recovery) in [
        ("Mutex", "lock", "|e| e.into_inner()"),
        ("Mutex", "lock", "|e| { e.into_inner() }"),
        ("Mutex", "lock", "|e| { /* poisoned */ e.into_inner() }"),
        (
            "Mutex",
            "lock",
            "/* recover */ |/* p */ e| e.into_inner() /* guard */",
        ),
        ("RwLock", "read", "|e| e.into_inner()"),
        ("RwLock", "write", "|e| e.into_inner()"),
    ] {
        let source = format!(
            "use std::sync::{ty};\nfn f(m: &{ty}<i32>) {{\n    let g = m.{method}().unwrap_or_else({recovery});\n    hit();\n    use_it(g);\n}}\n"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Proven),
            "{ty}::{method}({recovery}): {:?}",
            row.held
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15732: function-path poison recovery was not recognized on real code (E3)"
)]
fn poison_recovery_function_paths_require_the_standard_error() {
    for recovery in [
        "|e| e.into_inner()",
        "PoisonError::into_inner",
        "std::sync::PoisonError::into_inner",
    ] {
        let source = format!(
            "use std::sync::{{Mutex, PoisonError}};\nfn f(m: &Mutex<i32>) {{\n    let g = m.lock().unwrap_or_else({recovery});\n    hit();\n    use_it(g);\n}}\n"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Proven),
            "{recovery}: {:?}",
            row.held
        );
    }
    let source = "use std::sync::Mutex;\nstruct PoisonError;\nimpl PoisonError { fn into_inner<'a>(e: std::sync::PoisonError<std::sync::MutexGuard<'a, i32>>) -> std::sync::MutexGuard<'a, i32> { e.into_inner() } }\nfn f(m: &Mutex<i32>) { let g = m.lock().unwrap_or_else(PoisonError::into_inner); hit(); use_it(g); }\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(!row.held.is_empty(), "{row:?}");
    assert!(
        row.held
            .iter()
            .all(|held| held.status == GuardedPathHeldStatus::Open),
        "{:?}",
        row.held
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16821: a lifetime-only generic struct lost its field guard proof"
)]
fn lifetime_generic_field_guard_is_proven() {
    let source = "struct S<'a> { m: std::sync::Mutex<i32>, r: &'a str }
fn f(s: &S) { let g = s.m.lock().unwrap(); hit(); use_it(g); }";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16821: an unrelated generic parameter blocked a fixed-type field's guard proof"
)]
fn unrelated_generic_field_guard_is_proven() {
    let source = "struct S<T = ()> { m: std::sync::Mutex<i32>, other: T }
fn f(s: &S) { let g = s.m.lock().unwrap(); hit(); use_it(g); }";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
}

#[test]
fn generic_dependent_field_guards_remain_open() {
    for declaration in [
        "struct W<T> { m: std::sync::Mutex<T> } fn f<T>(s: &W<T>)",
        "trait Tr { type Assoc; } struct W<T: Tr> { m: std::sync::Mutex<T::Assoc> } fn f<T: Tr>(s: &W<T>)",
        "trait Tr { type Assoc; } struct W<T: Tr> { m: std::sync::Mutex<<T as Tr>::Assoc> } fn f<T: Tr>(s: &W<T>)",
        "struct A<const N: usize> { m: std::sync::Mutex<[u8; N]> } fn f<const N: usize>(s: &A<N>)",
    ] {
        let source = format!("{declaration} {{ let g = s.m.lock().unwrap(); hit(); use_it(g); }}");
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert!(!row.held.is_empty(), "{declaration}");
        assert!(
            row.held
                .iter()
                .all(|held| held.status == GuardedPathHeldStatus::Open),
            "{declaration}: {:?}",
            row.held
        );
    }
}

#[test]
fn receiver_field_walk_budget_is_execution_dependent() {
    use crate::analyzer::{AnalyzerQueryScope, ReadLedger};
    let source = format!(
        "struct S {{ /*{}*/ m: std::sync::Mutex<i32> }}\nfn f(s: &S) {{ let g = s.m.lock().unwrap(); hit(); use_it(g); }}",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
            .repeat(super::guard_identity::OWNERSHIP_WORK_LIMIT / 64 + 1)
    );
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let ledger = Arc::new(ReadLedger::new());
    let scope = AnalyzerQueryScope::with_policy_unit_read_ledger(
        workspace.analyzer(),
        ledger.clone(),
        "policy=field-walk-budget".to_owned(),
    );
    let query = crate::structural::CodeQuery::from_sexp(
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))",
    )
    .unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    drop(scope);
    let result = format!("{:?}", response.result().unwrap());
    assert!(
        result.contains("receiver field declaration walk stopped"),
        "{result}"
    );
    assert!(
        !result.contains("receiver's declared type was not found"),
        "{result}"
    );
    assert!(ledger.execution_dependences() > 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16910: conditional tuple fields must report incomplete field declaration truthfully"
)]
#[brokk_bifrost_test_macros::hardwon(
    "#16821: a std Mutex field of a struct in another file stayed 'declared type not found'"
)]
#[brokk_bifrost_test_macros::hardwon(
    "#16821: guard identity read the synthetic field-member locator as a file, aborting the query"
)]
fn receiver_identity_projects_cross_file_fields() {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "src/model.rs",
            "pub struct Shared { pub m: std::sync::Mutex<i32>, pub a: std::sync::Arc<std::sync::Mutex<i32>> }\npub struct Pair(pub std::sync::Mutex<i32>);\npub struct W<T> { pub m: std::sync::Mutex<T> }\n",
        ),
        (
            "src/conditional.rs",
            "#[cfg(all())]\n// A comment separates the attribute from its item.\npub struct Shared { pub m: std::sync::Mutex<i32> }\n",
        ),
        (
            "src/siblings.rs",
            "pub struct Named { pub m: std::sync::Mutex<i32>, #[cfg(feature = \"x\")] pub other: u8 }\npub struct Tuple(#[cfg(feature = \"x\")] pub u8, pub std::sync::Mutex<i32>);\n",
        ),
        (
            "src/lib.rs",
            "mod siblings;\nmod conditional;\nmod model;\nfn f(s: &model::Shared, p: &model::Pair) { let a = s.m.lock().unwrap(); hit_m(); use_it(a); let b = s.a.lock().unwrap(); hit_a(); use_it(b); let c = p.0.lock().unwrap(); hit_tuple(); use_it(c); }\nimpl model::Shared { fn named_self(&self) { let g = self.m.lock().unwrap(); hit_self(); use_it(g); } }\nfn local_field(input: model::Shared) { let local: model::Shared = input; let g = local.m.lock().unwrap(); hit_local(); use_it(g); }\nfn generic<T>(w: &model::W<T>) { let g = w.m.lock().unwrap(); hit_generic(); use_it(g); }\nfn conditional(c: &conditional::Shared) { let g = c.m.lock().unwrap(); hit_conditional(); use_it(g); }\nfn sibling(s: &siblings::Named) { let g = s.m.lock().unwrap(); hit_sibling(); use_it(g); }\nfn tuple_cfg(s: &siblings::Tuple) { let g = s.1.lock().unwrap(); hit_tuple_cfg(); use_it(g); }\n",
        ),
    ];
    // This is the lowering path that used to send the artifact-independent
    // member locator to indexed_source as though it were a real file.
    let mut project = InlineTestProject::new().file("src/control.cpp", "// C++ delegate\n");
    for (path, source) in files {
        project = project.file(path, source);
    }
    let project = project.build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outcome = workspace
        .materialize_program_semantics(
            &project.file("src/lib.rs"),
            &mut crate::analyzer::semantic::SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("fixture semantics");
    let artifact = outcome.available_value().expect("fixture artifact");
    let canonical_fields = artifact.procedures().iter()
        .filter(|procedure| procedure.locator().declaration().last_segment_name() == Some("f"))
        .flat_map(|procedure| procedure.memory_locations())
        .filter(|location| matches!(&location.kind, crate::analyzer::semantic::MemoryLocationKind::Field { member, .. } if member.is_artifact_independent_field()))
        .count();
    assert!(canonical_fields >= 3, "{canonical_fields} canonical fields");
    let run = run_project(
        &project,
        "(guarded-paths :event call :depth 0 (procedure-of (callable)))",
    );
    assert!(run.store_error.is_none(), "{:?}", run.store_error);
    assert!(
        run.diagnostics
            .iter()
            .all(|(code, _)| *code != CodeQueryDiagnosticCode::SemanticProviderFailed),
        "{:?}",
        run.diagnostics
    );
    for target in [
        "hit_m",
        "hit_a",
        "hit_tuple",
        "hit_self",
        "hit_local",
        "hit_sibling",
    ] {
        let row = one_row_for(&run, target);
        assert!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Proven),
            "{target}: {:?}",
            row.held
        );
    }
    for target in ["hit_generic", "hit_conditional"] {
        let row = one_row_for(&run, target);
        assert!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Open
                    && held.detail.as_deref().is_some_and(
                        |detail| detail.contains("the receiver's declared type was not found")
                    )),
            "{target}: {:?}",
            row.held
        );
    }
    let row = one_row_for(&run, "hit_tuple_cfg");
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Open
                && held
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("field declaration incomplete: the owner's declarations could not be read completely"))),
        "{:?}",
        row.held
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16821: an extension method on a standard Mutex is not necessarily an acquisition"
)]
fn receiver_identity_refuses_extension_methods_on_standard_mutex() {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "src/model.rs",
            "pub struct Shared { pub m: std::sync::Mutex<i32> }\n",
        ),
        (
            "src/extension.rs",
            "pub trait Ext { fn lock_arc(&self) -> Result<u8, ()>; }\nmacro_rules! method { () => { fn lock_arc(&self) -> Result<u8, ()> { Ok(1) } }; }\nimpl Ext for std::sync::Mutex<i32> { method!(); }\n",
        ),
        (
            "src/lib.rs",
            "mod model; mod extension; use extension::Ext;\nstruct Local { m: std::sync::Mutex<i32> }\nfn cross(s: &model::Shared) { let g = s.m.lock_arc().unwrap(); hit_cross(); use_it(g); }\nfn local(s: &Local) { let g = s.m.lock_arc().unwrap(); hit_local(); use_it(g); }\nfn param(m: &std::sync::Mutex<i32>) { let g = m.lock_arc().unwrap(); hit_param(); use_it(g); }\n",
        ),
    ];
    let run = run_files(
        Language::Rust,
        &files,
        "(guarded-paths :event call :depth 0 (procedure-of (callable)))",
    );
    for target in ["hit_cross", "hit_local", "hit_param"] {
        let row = one_row_for(&run, target);
        assert!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Open
                    && held.detail.as_deref().is_some_and(|detail| detail.contains(
                        "the acquisition method is not supported by the receiver's standard type"
                    ))),
            "{target}: {:?}",
            row.held
        );
    }
}

#[test]
fn renamed_std_dependency_lookalike_mutex_field_is_a_known_gap() {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nstd = { package = \"fake-std\", path = \"fake-std\" }\n",
        ),
        (
            "fake-std/Cargo.toml",
            "[package]\nname = \"fake-std\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        // The macro-generated method has no materialized workspace body, so
        // this exercises the source-only proof rather than workspace dispatch.
        (
            "fake-std/src/lib.rs",
            "pub mod sync { pub struct Mutex<T>(T); macro_rules! lock_impl { () => { pub fn lock(&self) -> Result<&T, ()> { Ok(&self.0) } }; } impl<T> Mutex<T> { lock_impl!(); } }\n",
        ),
        (
            "src/model.rs",
            "pub struct Shared { pub m: std::sync::Mutex<i32> }\n",
        ),
        (
            "src/lib.rs",
            "mod model;\nfn f(s: &model::Shared) { let g = s.m.lock().unwrap(); hit(); use_it(g); }\n",
        ),
    ];
    let run = run_files(
        Language::Rust,
        &files,
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))",
    );
    let row = one_row_for(&run, "hit");
    // KNOWN GAP (#16498): a Cargo dependency renamed to std makes this lookalike Mutex pass the source-only std-path proof. #16498's certified route must turn this into refused; flip this assertion then.
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
}

#[test]
fn arc_mutex_trait_lock_lookalike_is_a_known_gap() {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "src/model.rs",
            "pub struct Shared { pub m: std::sync::Arc<std::sync::Mutex<i32>> }\n",
        ),
        (
            "src/lib.rs",
            "pub mod model;\nmod lockish { pub trait Lockish { fn lock(&self) -> Result<u8, ()>; } }\nuse lockish::Lockish;\nmacro_rules! impl_lockish { () => { impl Lockish for std::sync::Arc<std::sync::Mutex<i32>> { fn lock(&self) -> Result<u8, ()> { Ok(0) } } }; }\nimpl_lockish!();\nfn before() {}\nfn work() {}\nfn f(s: &model::Shared) { before(); let g = s.m.lock().unwrap(); work(); drop(g); }\n",
        ),
    ];
    let run = run_files(
        Language::Rust,
        &files,
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))",
    );
    let row = one_row_for(&run, "work");
    // KNOWN GAP (#16862): a trait method named lock implemented for Arc<Mutex<T>> itself (macro-generated, so dispatch sees no body) wins method lookup before auto-deref, yet the receiver-type fallback reads it as std's Mutex::lock. When #16862 is fixed this must become refused; flip this assertion then.
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16910: an item macro must refuse std-path proof even when the field resolves"
)]
fn receiver_identity_item_macro_refuses_std_path() {
    let source = "struct Shared { m: std::sync::Mutex<i32> }\nunknown_macro!();\nfn f(s: &Shared) { let g = s.m.lock().unwrap(); hit(); use_it(g); }\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    // The macro can bind std, but cannot add fields to the authored struct.
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Open
                && held
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("the std-path proof was refused"))),
        "{:?}",
        row.held
    );
    let without_macro = source.replace("unknown_macro!();\n", "");
    let control = rust(&without_macro, "f", "call");
    let row = one_row_for(&control, "hit");
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16910: a macro-generated owner must not resolve a field from absent source"
)]
fn receiver_identity_macro_generated_owner_is_open() {
    let source =
        "unknown_macro!();\nfn f(s: &Shared) { let g = s.m.lock().unwrap(); hit(); use_it(g); }\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Open
                && held
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("field declaration incomplete"))),
        "{:?}",
        row.held
    );
}

#[test]
fn receiver_identity_reports_missing_field_declared_type() {
    let source = "struct Shared { other: i32 }\nfn f(s: &Shared) { let g = s.m.lock().unwrap(); hit(); use_it(g); }\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Open
                && held.detail.as_deref().is_some_and(
                    |detail| detail.contains("the receiver's declared type was not found")
                )),
        "{:?}",
        row.held
    );
}

#[test]
fn receiver_identity_reports_missing_declared_type() {
    let source = "use std::sync::Mutex;\nfn f() { let m = Mutex::new(0); let g = m.lock().unwrap(); hit(); use_it(g); }\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Open
                && held.detail.as_deref().is_some_and(
                    |detail| detail.contains("the receiver's declared type was not found")
                )),
        "{:?}",
        row.held
    );
}

#[test]
fn receiver_identity_reports_refused_standard_path() {
    let source = "use std::sync::Mutex;\n#[derive(Clone)] struct X;\nfn f(m: &Mutex<i32>) { let g = m.lock().unwrap(); hit(); use_it(g); }\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Open
                && held
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("the std-path proof was refused"))),
        "{:?}",
        row.held
    );
}

#[test]
fn receiver_identity_with_glob_stays_open_without_certified_roots() {
    // #14438 supplies selected roots; #16498 replaces the source-only route.
    let source = "use std::sync::*;\nuse std::sync::Mutex;\nfn f(m: &Mutex<i32>) { let g = m.lock().unwrap(); hit(); use_it(g); }\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(!row.held.is_empty(), "{row:?}");
    assert!(
        row.held
            .iter()
            .all(|held| held.status == GuardedPathHeldStatus::Open),
        "{:?}",
        row.held
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16274: a workspace error type's into_inner was trusted as poison recovery"
)]
fn workspace_error_into_inner_does_not_prove_the_original_lock_held() {
    let source = "struct Guard(std::sync::MutexGuard<'static, ()>);\nimpl Drop for Guard { fn drop(&mut self) {} }\nstruct M;\nstruct CustomError;\nstatic OTHER: std::sync::Mutex<()> = std::sync::Mutex::new(());\nimpl M { fn lock(&self) -> Result<Guard, CustomError> { Err(CustomError) } }\nimpl CustomError { fn into_inner(self) -> Guard { Guard(OTHER.lock().unwrap()) } }\nfn f(m: M) {\n    let g = m.lock().unwrap_or_else(|e| e.into_inner());\n    hit();\n    use_it(g);\n}\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(!row.held.is_empty(), "{row:?}");
    assert!(
        row.held
            .iter()
            .all(|held| held.status == GuardedPathHeldStatus::Open),
        "{:?}",
        row.held
    );
    assert!(
        opens(row).contains(&GuardedPathOpenKind::HeldProjectionUnmodeled),
        "{:?}",
        row.open
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16274: a folded family proved a custom into_inner fallback held the original lock"
)]
fn folded_families_preserve_into_inner_lock_identity() {
    let custom = "struct Guard(std::sync::MutexGuard<'static, ()>);\n\
        impl Drop for Guard { fn drop(&mut self) {} }\n\
        struct M; struct CustomError;\n\
        static OTHER: std::sync::Mutex<()> = std::sync::Mutex::new(());\n\
        impl M { fn lock(&self) -> Result<Guard, CustomError> { Err(CustomError) } }\n\
        impl CustomError { fn into_inner(self) -> Guard { Guard(OTHER.lock().unwrap()) } }\n\
        fn f(c: bool, m: M) { let g = m.lock().unwrap_or_else(|e| e.into_inner()); if c { a(); } else { b(); } hit(); use_it(g); }";
    let standard = "use std::sync::Mutex;\n\
        fn f(c: bool, m: &Mutex<i32>) { let g = m.lock().unwrap_or_else(|e| e.into_inner()); if c { a(); } else { b(); } hit(); use_it(g); }";
    for (source, proven) in [(custom, false), (standard, true)] {
        let run = rust(source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert_eq!(row.route_count, 2, "{row:#?}");
        assert_eq!(row.alternatives.len(), 1, "{row:#?}");
        assert!(!row.held.is_empty(), "{row:#?}");
        assert_eq!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Proven),
            proven,
            "{row:#?}"
        );
        if !proven {
            assert!(
                row.held
                    .iter()
                    .all(|held| held.status == GuardedPathHeldStatus::Open)
            );
            assert!(opens(row).contains(&GuardedPathOpenKind::HeldProjectionUnmodeled));
        }
    }
}

#[test]
fn external_lock_owners_return_a_guard_only_where_the_method_is_infallible() {
    use guard_identity::{GuardIdentity, external_lock_identity};
    let guard = |owner, method, extracted| external_lock_identity(owner, Some(method), extracted);
    // Async locks return a future, whatever follows.
    for method in ["lock", "read", "write", "lock_owned"] {
        assert_eq!(
            guard("tokio::sync::Mutex", method, false),
            GuardIdentity::Fallible
        );
        assert_eq!(
            guard("tokio::sync::RwLock", method, true),
            GuardIdentity::Fallible
        );
    }
    // std locks and every try_* return a Result: a guard only once extracted.
    for method in ["lock", "read", "write", "try_lock"] {
        assert_eq!(
            guard("std::sync::Mutex", method, false),
            GuardIdentity::Fallible
        );
        assert_eq!(
            guard("std::sync::Mutex", method, true),
            GuardIdentity::Guard
        );
    }
    assert_eq!(
        guard("parking_lot::Mutex", "try_lock", false),
        GuardIdentity::Fallible
    );
    assert_eq!(
        guard("std::cell::RefCell", "try_borrow", false),
        GuardIdentity::Fallible
    );
    // Infallible synchronous acquisitions are guards directly.
    for method in ["lock", "read", "write", "lock_arc"] {
        assert_eq!(
            guard("parking_lot::Mutex", method, false),
            GuardIdentity::Guard
        );
    }
    for method in ["borrow", "borrow_mut"] {
        assert_eq!(
            guard("core::cell::RefCell", method, false),
            GuardIdentity::Guard
        );
    }
}

#[test]
fn a_held_guard_is_not_witnessed_by_a_read_after_reassignment() {
    let header = "struct Guard;\nimpl Drop for Guard {\n    fn drop(&mut self) {}\n}\nstruct M;\nimpl M {\n    fn lock(&self) -> Result<Guard, ()> { Err(()) }\n}\n";
    let kept = format!(
        "{header}fn f(m: M) {{\n    let g = m.lock().unwrap();\n    hit();\n    use_it(g);\n}}\n"
    );
    let run = rust(&kept, "f", "call");
    assert_eq!(
        one_row_for(&run, "hit").held[0].proof_basis,
        GuardedPathHeldProofBasis::PostEventUse
    );
    let replaced = format!(
        "{header}fn f(m: M, n: M) {{\n    let mut g = m.lock().unwrap();\n    hit();\n    g = n.lock().unwrap();\n    use_it(g);\n}}\n"
    );
    let run = rust(&replaced, "f", "call");
    let row = one_row_for(&run, "hit");
    // The original guard survives until reassignment drops it (scope/drop end),
    // never via `PostEventUse` from the read of the reassigned binding.
    assert!(
        row.held
            .iter()
            .all(|held| held.proof_basis != GuardedPathHeldProofBasis::PostEventUse),
        "{:?}",
        row.held
    );
    let dropped_then_reassigned = format!(
        "{header}fn f(m: M, n: M) {{\n    let mut g = m.lock().unwrap();\n    drop(g);\n    hit();\n    g = n.lock().unwrap();\n    use_it(g);\n}}\n"
    );
    let run = rust(&dropped_then_reassigned, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .all(|held| held.status != GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
}

#[test]
fn a_pinned_call_seed_spends_budget_only_on_its_own_site() {
    let source = "fn f() {\n    pinned();\n    a1();\n    a2();\n    a3();\n    a4();\n}\n";
    super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|ceiling| ceiling.set(64000));
    let run = run(
        Language::Rust,
        "src/lib.rs",
        source,
        r#"(guarded-paths :event call :depth 0 (call :name "pinned"))"#,
    );
    super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|ceiling| ceiling.set(usize::MAX));
    assert_eq!(run.rows.len(), 1, "{:?}", run.diagnostics);
    assert!(!has_code(
        &run,
        CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    ));
}

#[test]
fn a_pinned_macro_call_stays_eligible_as_a_reclassified_raise() {
    let source = "fn f(c: bool) {\n    if c {\n        panic!(\"x\");\n    }\n}\n";
    let query =
        |event: &str| format!(r#"(guarded-paths :event {event} :depth 0 (call :name "panic"))"#);
    let all = run(Language::Rust, "src/lib.rs", source, &query("all"));
    let [row] = all.rows.as_slice() else {
        panic!("{:?} {:?}", all.rows, all.diagnostics);
    };
    assert_eq!(row.event.kind, GuardedPathEventKind::Raise);
    let calls = run(Language::Rust, "src/lib.rs", source, &query("call"));
    assert!(calls.rows.is_empty(), "{:?}", calls.rows);
}

#[test]
fn composed_rows_collapse_to_an_anchor_on_pool_refusal() {
    // The smallest pool in the ladder that admits every local family but not
    // the composed rows built from them.
    let run = (150_000..=2_000_000)
        .step_by(10_000)
        .find_map(|bytes| {
            let _pool = PoolOverride::new(bytes);
            let run = run(
                Language::Rust,
                "src/lib.rs",
                &branching_source(5),
                r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#,
            );
            run.diagnostics
                .iter()
                .any(|(_, message)| message.contains("composed rows"))
                .then_some(run)
        })
        .expect("a resident limit refuses composed rows after admitting the local families");
    assert_eq!(
        run.rows.len(),
        1,
        "a refused leaf must retain only its composed anchor"
    );
    assert!(has_code(
        &run,
        CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    ));
    assert!(
        run.rows
            .iter()
            .all(|row| opens(row).contains(&GuardedPathOpenKind::BudgetExceeded))
    );
    assert!(is_incomplete(&run));
    assert!(
        run.diagnostics
            .iter()
            .any(|(_, message)| message.contains("composed rows")),
        "the local paths must fit before exercising composed-row refusal: {:?}",
        run.diagnostics
    );
}

#[test]
fn csharp_increments_are_writes_and_negation_is_not() {
    let source = "class A {\n  void F() {\n    int n = 0;\n    n++;\n    ++n;\n    int m = -n;\n    bool b = !true;\n  }\n}\n";
    let run = run(
        Language::CSharp,
        "A.cs",
        source,
        r#"(guarded-paths :event write :depth 0 (procedure-of (method :name "F")))"#,
    );
    let lines: Vec<_> = run
        .rows
        .iter()
        .map(|row| row.event.range.unwrap().start_line)
        .collect();
    assert_eq!(lines, [4, 5], "{:?}", run.diagnostics);
}

#[test]
fn a_local_arc_does_not_stand_for_the_standard_pointer() {
    let source = "struct Arc<T>(T);\nimpl<T> Arc<T> {\n    fn lock(&self) -> Option<bool> { Some(false) }\n}\nstruct S {\n    field: Arc<std::sync::Mutex<()>>,\n}\nfn f(s: &S) {\n    let g = s.field.lock().unwrap();\n    hit();\n    use_it(g);\n}\n";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .all(|held| held.status != GuardedPathHeldStatus::Proven),
        "{:?}",
        row.held
    );
    // The standard pointer around the same lock is still looked through.
    let standard = "use std::sync::{Arc, Mutex};\nstruct S {\n    field: Arc<Mutex<()>>,\n}\nfn f(s: &S) {\n    let g = s.field.lock().unwrap();\n    hit();\n    use_it(g);\n}\n";
    let run = rust(standard, "f", "call");
    assert_eq!(
        one_row_for(&run, "hit").held[0].status,
        GuardedPathHeldStatus::Proven
    );
}

#[test]
fn guarded_paths_immutable_binding_contradictions() {
    for source in [
        "fn f(b: bool) { if b { if !b { hit(); } } }",
        "fn f() { let flag: bool = cond(); if flag { if !flag { hit(); } } }",
        "fn f(b: bool) { if b == true { if b == false { hit(); } } }",
        "fn f(b: bool) { if b != false { if !b { hit(); } } }",
        "fn f(a: bool, b: bool) { let flag = a && b; if flag { if !flag { hit(); } } }",
        "fn f(x: i32) { let flag = x == 0; if flag { if !flag { hit(); } } }",
    ] {
        let result = run(
            Language::Rust,
            "main.rs",
            source,
            r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            rows_for(&result, "hit").is_empty(),
            "{source}: {:?}",
            result.rows
        );
    }
    let source = "fn f(b: bool) { if b { if !b { hit(); } } else { clean(); } }";
    let normal = rust(source, "f", "call");
    let previous = traverse::MEMO_HEADROOM.with(|limit| limit.replace(0));
    let without_memo = rust(source, "f", "call");
    traverse::MEMO_HEADROOM.with(|limit| limit.set(previous));
    assert_eq!(
        (
            &without_memo.rows,
            &without_memo.completion,
            &without_memo.diagnostics
        ),
        (&normal.rows, &normal.completion, &normal.diagnostics),
        "zero memo headroom must preserve rows and completion"
    );
}

#[test]
fn guarded_paths_mutable_shadowed_and_call_guards_are_not_pruned() {
    for source in [
        "fn f() { let mut x = true; if x { let p = &mut x; *p = false; if !x { hit(); } } }",
        "fn f(a: bool, b: bool) { let x = a; if x { let x = b; if !x { hit(); } } }",
        "fn f() { if check() { if !check() { hit(); } } }",
        "fn f() { let mut flag = true; while flag { flag = false; if !flag { helper(); } } if !flag { hit(); } }",
    ] {
        let result = run(
            Language::Rust,
            "main.rs",
            source,
            r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            !rows_for(&result, "hit").is_empty(),
            "{source}: {:?}",
            result.rows
        );
    }
}

#[test]
fn guarded_paths_reaching_refusal_disables_immutable_pruning() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "fn f(b: bool) { if b { if !b { hit(); } } }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
    let mut semantic =
        SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
    let artifact = semantic
        .materialized_outcome(&project.file("src/lib.rs"))
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
    let selected = artifact
        .procedures()
        .iter()
        .find(|procedure| procedure.locator().declaration().last_segment_name() == Some("f"))
        .unwrap();
    let handle = artifact.procedure_handle(selected.id()).unwrap();
    let procedure = semantic.procedure_value_of_handle(&handle).unwrap();
    let account = super::super::semantic::GuardedPathsResidentAccount::new(&mut semantic);
    let cancel = CancellationToken::new();
    let analysis = {
        let mut semantic = account.semantic.borrow_mut();
        let mut admit_view = true;
        analysis::analyze_procedure(
            workspace.analyzer(),
            scope.token(),
            &procedure,
            &std::cell::RefCell::new(super::calls::CallNameCache::default()),
            &cancel,
            None,
            &mut |residency, bytes| {
                // Only the control view fits; memo entries are refused.
                if matches!(residency, super::calls::Residency::Optional(_)) {
                    return false;
                }
                let admit = admit_view && account.admit_using(&mut semantic, bytes);
                admit_view = false;
                admit
            },
        )
        .unwrap()
    };
    assert!(analysis.reaching_skipped.is_some());
    assert!(analysis.edge_immutable_guard.is_empty());
    let event_index = analysis
        .events
        .iter()
        .position(|event| event.target_or_place.as_deref() == Some("hit"))
        .unwrap();
    let mut builder =
        traverse::RowBuilder::new(&analysis, &cancel, vec![true; analysis.events.len()]);
    let reaches = builder
        .reverse_reach(analysis.events[event_index].point)
        .unwrap();
    let mut parts = Vec::new();
    let mut states = 0;
    let outcome = builder.visit_local_paths(
        traverse::WitnessTarget::Event(event_index),
        &reaches,
        &mut states,
        &mut account.semantic.borrow_mut(),
        &account,
        |_, part, _bytes, _, _| {
            parts.push(part);
            Ok(())
        },
    );
    assert_eq!(outcome, Truncation::None);
    assert_eq!(
        parts.len(),
        1,
        "unknown reaching definitions must not prune the contradictory-looking path"
    );
}

#[test]
fn guarded_paths_non_rust_immutability_fails_closed() {
    let result = run(
        Language::Python,
        "main.py",
        "def f(b):\n    if b:\n        if not b:\n            hit()\n",
        r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
    );
    one_row_for(&result, "hit");
}

#[test]
fn guarded_paths_pure_hammocks_are_complete_families() {
    for source in [
        "fn f(a: bool) { if a {} hit(); }",
        "fn f(a: bool, b: bool) { let flag = a && b; hit(); }",
    ] {
        let result = rust(source, "f", "call");
        let row = one_row_for(&result, "hit");
        assert!(!row.collapsed_branches.is_empty(), "{source}: {row:?}");
        assert_eq!(row.feasibility, GuardedPathFeasibility::ConstantProven);
        assert!(row.complete, "{source}: {row:?}");
        assert_eq!(result.feasibility_advisories, 0);
    }
}

#[test]
fn guarded_paths_effectful_hammocks_stay_explicit() {
    // An effectful hammock is not collapsed: its routes stay visible, either as
    // the arms of one family or, where the decision cannot fold, as rows.
    for source in [
        "fn f(c: bool) { let mut x = 0; if c { x = 1; } hit(); }",
        "fn f(c: bool) { if c { helper(); } hit(); }",
        "fn f(c: bool, r: Result<(), ()>) -> Result<(), ()> { if c { r?; } hit(); Ok(()) }",
    ] {
        let result = rust(source, "f", "call");
        let row = one_row_for(&result, "hit");
        assert_eq!(row.route_count, 2, "{source}: {row:?}");
        assert_eq!(row.alternatives.len(), 1, "{source}: {row:?}");
        assert!(row.collapsed_branches.is_empty(), "{source}: {row:?}");
    }
    // A decision that changes a held value stays explicit as folded arms.
    for source in [
        "fn f(c: bool, m: &Mutex<i32>) { let g = m.lock().unwrap(); if c { drop(g); } hit(); }",
        "fn f(c: bool, m: &Mutex<i32>) { let g = m.lock().unwrap(); if c { let h = g; } hit(); }",
    ] {
        let result = rust(source, "f", "call");
        let row = one_row_for(&result, "hit");
        assert_eq!(row.route_count, 2, "{source}: {row:?}");
        assert!(row.collapsed_branches.is_empty(), "{source}: {row:?}");
        assert_eq!(row.alternatives.len(), 1, "{source}: {row:?}");
    }
}

/// One row of a family, for the golden: guards by text and polarity, then each
/// folded decision with its arms, nested arms indented.
fn render_family(row: &CodeQueryGuardedPath) -> String {
    fn guard(guard: &GuardedPathGuard) -> String {
        let text = guard
            .normalized
            .as_deref()
            .or(guard.pattern_text.as_deref())
            .unwrap_or("?");
        match guard.polarity {
            Some(false) => format!("!{text}"),
            _ => text.to_owned(),
        }
    }
    fn alternatives(entries: &[GuardedPathAlternatives], depth: usize, out: &mut String) {
        let pad = "  ".repeat(depth);
        for entry in entries {
            out.push_str(&format!(
                "{pad}decision after guard {}:\n",
                entry.after_guard
            ));
            for arm in &entry.arms {
                let guards: Vec<_> = arm.guards.iter().map(guard).collect();
                out.push_str(&format!(
                    "{pad}  arm guards={guards:?} events={:?} collapsed={}\n",
                    targets(&arm.events),
                    arm.collapsed_branches.len()
                ));
                alternatives(&arm.alternatives, depth + 2, out);
            }
        }
    }
    let mut out = String::new();
    let guards: Vec<_> = row.guards.iter().map(guard).collect();
    out.push_str(&format!(
        "routes={} guards={guards:?} prior={:?} may_prior={:?} collapsed={} feasibility={} complete={}\n",
        row.route_count,
        prior_targets(row),
        targets(&row.may_prior),
        row.collapsed_branches.len(),
        row.feasibility.label(),
        row.complete,
    ));
    alternatives(&row.alternatives, 1, &mut out);
    out
}

/// The golden: every family of the event `target` of each function of `input.rs`.
#[test]
fn guarded_paths_branch_rich_family_fixture() {
    let source = include_str!("../tests/fixtures/guarded-paths/branch-rich/input.rs");
    let mut rendered = String::new();
    for (function, event, target) in [
        ("f", "call", "hit"),
        ("f", "call", "impossible"),
        ("g", "return", "return"),
        ("twelve", "call", "hit"),
        ("shared", "call", "hit"),
        ("locked", "call", "hit"),
        ("early", "call", "hit"),
        ("value_guarded", "call", "hit"),
        ("value_ignored", "call", "hit"),
    ] {
        let result = rust(source, function, event);
        let rows: Vec<_> = if target == "return" {
            result
                .rows
                .iter()
                .filter(|row| row.event.kind == GuardedPathEventKind::Return)
                .collect()
        } else {
            rows_for(&result, target)
        };
        rendered.push_str(&format!("{function} {target}: {} families\n", rows.len()));
        let mut lines: Vec<_> = rows.iter().map(|row| render_family(row)).collect();
        lines.sort();
        for line in lines {
            for line in line.lines() {
                rendered.push_str(&format!("  {line}\n"));
            }
        }
    }
    for function in ["held_ten", "held_mixed", "held_disjoint"] {
        let result = rust(source, function, "call");
        let row = one_row_for(&result, "hit");
        let expected_routes = if function == "held_ten" { 1024 } else { 2 };
        assert_eq!(row.route_count, expected_routes, "{row:#?}");
        if function == "held_disjoint" {
            assert!(row.held.is_empty(), "{row:#?}");
            assert_eq!(row.held_count_range(), (1, 1), "{row:#?}");
        }
        rendered.push_str(&format!(
            "{function}: routes={} held_count_range={:?} held={:?} complete={} opens={:?}\n",
            row.route_count,
            row.held_count_range(),
            row.held
                .iter()
                .map(|v| (&v.binding_name, v.status))
                .collect::<Vec<_>>(),
            row.complete,
            row.open
                .iter()
                .map(|o| (o.kind, &o.detail))
                .collect::<Vec<_>>()
        ));
        for alternative in &row.alternatives {
            rendered.push_str(&format!(
                "  arms={:?}\n",
                alternative
                    .arms
                    .iter()
                    .map(|arm| {
                        arm.held
                            .iter()
                            .map(|v| (&v.binding_name, v.status))
                            .collect::<Vec<_>>()
                    })
                    .collect::<Vec<_>>()
            ));
        }
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/structural/search/tests/fixtures/guarded-paths/branch-rich/expected.txt");
    if std::env::var_os("BIFROST_BLESS").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    assert_eq!(rendered, std::fs::read_to_string(&path).unwrap());
}

#[test]
fn guarded_paths_overloaded_not_is_not_an_immutable_boolean() {
    let source = "use std::cell::Cell; use std::ops::Not; #[derive(Clone, Copy)] struct Toggle<'a>(&'a Cell<bool>); impl Not for Toggle<'_> { type Output = bool; fn not(self) -> bool { let v = !self.0.get(); self.0.set(v); v } } fn f(c: &Cell<bool>) { let x = Toggle(c); if !x { if !x {} else { hit(); } } }";
    let result = rust(source, "f", "call");
    one_row_for(&result, "hit");
    let unproven = rust(
        "fn f() { let flag = cond(); if flag { if !flag { hit(); } } }",
        "f",
        "call",
    );
    one_row_for(&unproven, "hit");
}

#[test]
fn guarded_paths_collapsed_branches_preserve_each_frame_file() {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        ("src/lib.rs", "mod a; mod b;"),
        ("src/a.rs", "pub fn a(c: bool) { if c {} crate::b::b(c); }"),
        ("src/b.rs", "pub fn b(c: bool) { if c {} hit(); }"),
    ];
    let result = run_files(
        Language::Rust,
        &files,
        r#"(guarded-paths :direction incoming :event call :depth 1 (procedure-of (function :name "b")))"#,
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.collapsed_branches.len(), 2);
    let value = CodeQueryResultValue::GuardedPath {
        value: Box::new(row.clone()),
    };
    assert!(matches!(
        value.row().field("collapsed_branch_count").unwrap(),
        Some(super::super::results::CodeQueryRowScalarRef::Integer(2))
    ));
    assert_eq!(
        row.collapsed_branches[0].range,
        row.collapsed_branches[1].range
    );
    assert_eq!(
        row.collapsed_branches
            .iter()
            .map(|branch| branch.file.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("src/a.rs"), Some("src/b.rs")]
    );
}

fn targets(events: &[GuardedPathMayPriorEvent]) -> Vec<&str> {
    events
        .iter()
        .filter_map(|event| event.target_or_place.as_deref())
        .collect()
}

#[test]
fn guarded_paths_unselected_hammock_calls_are_may_prior() {
    // A Rust call has an unwind edge to the procedure exit that cannot reach the return.
    for source in [
        "fn f(c: bool) { if c { check_b(); } return; }",
        "fn f(c: bool, d: bool) { if c { if d { check_b(); } } return; }",
    ] {
        let result = rust(source, "f", "return");
        let row = one_row_for_return(&result);
        assert_eq!(row.collapsed_branches.len(), 1, "{source}: {row:?}");
        assert_eq!(row.feasibility, GuardedPathFeasibility::ConstantProven);
        // `prior` keeps its definite, execution-ordered meaning.
        assert!(row.prior.is_empty(), "{source}: {row:?}");
        assert_eq!(targets(&row.may_prior), ["check_b"], "{source}: {row:?}");
        let value = CodeQueryResultValue::GuardedPath {
            value: Box::new(row.clone()),
        };
        assert!(matches!(
            value.row().field("prior_count").unwrap(),
            Some(super::super::results::CodeQueryRowScalarRef::Integer(0))
        ));
        assert!(matches!(
            value.row().field("may_prior_count").unwrap(),
            Some(super::super::results::CodeQueryRowScalarRef::Integer(1))
        ));
    }
    // The same call is a definite prior event on an uncollapsed path.
    let explicit = rust("fn f(c: bool) { if c { check_b(); } return; }", "f", "call");
    assert!(explicit.rows.iter().all(|row| row.may_prior.is_empty()));

    // Statically infeasible arms are never collapsed into `may_prior`.
    let dead_top = rust("fn f() { if false { check_b(); } return; }", "f", "return");
    let dead_top_row = one_row_for_return(&dead_top);
    assert!(
        dead_top_row.collapsed_branches.is_empty(),
        "{dead_top_row:?}"
    );
    assert!(dead_top_row.may_prior.is_empty(), "{dead_top_row:?}");

    let dead_nested = rust(
        "fn f(c: bool) { if c { if false { check_b(); } } return; }",
        "f",
        "return",
    );
    let dead_nested_row = one_row_for_return(&dead_nested);
    assert_eq!(
        dead_nested_row.collapsed_branches.len(),
        1,
        "{dead_nested_row:?}"
    );
    assert!(dead_nested_row.may_prior.is_empty(), "{dead_nested_row:?}");
}

fn one_row_for_return(run: &Run) -> &CodeQueryGuardedPath {
    let rows: Vec<_> = run
        .rows
        .iter()
        .filter(|row| row.event.kind == GuardedPathEventKind::Return)
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", run.rows);
    rows[0]
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn guarded_paths_hammock_calls_stay_explicit_unless_proven_harmless() {
    // A panic arm cannot rejoin: the surviving return has the false guard.
    let panic = rust(
        "fn f(c: bool) { if c { panic!(); } return; }",
        "f",
        "return",
    );
    assert_eq!(panic.rows.len(), 1);
    assert!(
        panic.rows[0]
            .guards
            .iter()
            .any(|guard| guard.normalized.as_deref() == Some("c") && guard.polarity == Some(false))
    );
    for source in [
        // A held-value lifecycle change.
        "fn f(c: bool, m: &Mutex<i32>) { let g = m.lock().unwrap(); if c { drop(g); } return; }",
        // An unmodeled macro expansion, with and without an unresolved identity.
        "fn f(c: bool) { if c { mystery!(); } return; }",
        "macro_rules! m { () => {}; } fn f(c: bool) { if c { m!(); } return; }",
        // Early exits and raises leave the hammock.
        "fn f(c: bool) { if c { return; } return; }",
        "fn f(c: bool, r: Result<(), ()>) -> Result<(), ()> { if c { r?; } return Ok(()); }",
        // A write is an interior event.
        "fn f(c: bool) { let mut x = 0; if c { x = 1; } return; }",
    ] {
        let result = rust(source, "f", "return");
        // Nothing is collapsed: every route is a row or an arm of a family.
        assert!(
            result.rows.iter().map(|row| row.route_count).sum::<u64>() >= 2,
            "{source}: {:?}",
            result.rows
        );
        assert!(
            result
                .rows
                .iter()
                .all(|row| row.collapsed_branches.is_empty()),
            "{source}: {:?}",
            result.rows
        );
    }
}

#[test]
fn guarded_paths_expanded_hammock_calls_stay_explicit() {
    let source = "fn callee() { let mut x = 0; x = 1; } fn f(c: bool) { let mut y = 0; if c { callee(); } y = 2; }";
    let shallow = rust_at(source, "f", "outgoing", "write", 0);
    assert_eq!(shallow.rows.len(), 1, "{:?}", shallow.rows);
    assert_eq!(targets(&shallow.rows[0].may_prior), ["callee"]);
    // At depth 1 the walk expands `callee`, so its write may not be summarized away.
    let deep = rust_at(source, "f", "outgoing", "write", 1);
    assert!(
        deep.rows
            .iter()
            .all(|row| row.collapsed_branches.is_empty()),
        "{:?}",
        deep.rows
    );
    // The call is an arm of a folded decision (or a prior event of one route).
    assert!(
        deep.rows.iter().any(|row| row.route_count >= 2
            && row.alternatives.iter().any(|alt| alt
                .arms
                .iter()
                .any(|arm| targets(&arm.events) == ["callee"]))),
        "{:?}",
        deep.rows
    );
}

#[test]
fn guarded_paths_hammock_exceptional_exits_must_not_reach_the_event() {
    let returns = |language, file, source: &str, function, kind| {
        let query = format!(
            "(guarded-paths :event return :depth 0 (procedure-of ({kind} :name \"{function}\")))"
        );
        run(language, file, source, &query)
    };
    // A call whose failure leaves the procedure collapses.
    for (language, file, source, function, kind) in [
        (
            Language::Java,
            "A.java",
            "class A { void f(boolean c) { if (c) { check(); } return; } }",
            "f",
            "method",
        ),
        (
            Language::JavaScript,
            "a.js",
            "function f(c) { if (c) { check(); } return; }",
            "f",
            "function",
        ),
    ] {
        let result = returns(language, file, source, function, kind);
        let row = one_row_for_return(&result);
        assert_eq!(targets(&row.may_prior), ["check"], "{source}: {row:?}");
    }
    // A handler that can reach the return is a second way to get there.
    for (language, file, source, function, kind) in [
        (
            Language::Java,
            "A.java",
            "class A { void f(boolean c) { if (c) { try { check(); } catch (Exception e) { } } return; } }",
            "f",
            "method",
        ),
        (
            Language::JavaScript,
            "a.js",
            "function f(c) { if (c) { try { check(); } catch (e) { } } return; }",
            "f",
            "function",
        ),
        (
            Language::Python,
            "a.py",
            "def f(c):\n    if c:\n        try:\n            check()\n        except Exception:\n            pass\n    return\n",
            "f",
            "function",
        ),
        (
            Language::CSharp,
            "A.cs",
            "class A { void F(bool c) { if (c) { try { Check(); } catch (System.Exception e) { } } return; } }",
            "F",
            "method",
        ),
    ] {
        let result = returns(language, file, source, function, kind);
        assert!(
            result.rows.iter().map(|row| row.route_count).sum::<u64>() >= 2,
            "{source}: {:?}",
            result.rows
        );
        assert!(
            result
                .rows
                .iter()
                .all(|row| row.collapsed_branches.is_empty()),
            "{source}: {:?}",
            result.rows
        );
    }
}

struct PoolOverride(usize);
impl PoolOverride {
    fn new(bytes: usize) -> Self {
        Self(super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|limit| limit.replace(bytes)))
    }
}
impl Drop for PoolOverride {
    fn drop(&mut self) {
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|limit| limit.set(self.0));
    }
}

#[test]
fn skipped_anchor_diagnostic_identifies_the_event() {
    // The pool admits the procedure's own tables but not the event's header.
    let identified = (0..200usize).map(|step| step * 100).any(|bytes| {
        let _pool = PoolOverride::new(bytes);
        let result = rust("fn f() { hit(); }", "f", "call");
        result.rows.is_empty()
            && result.diagnostics.iter().any(|(code, text)| {
                *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    && text.contains("src/lib.rs")
                    && text.contains("CodeQueryRange")
            })
    });
    assert!(identified);
}

#[test]
fn event_refusal_rolls_back_without_tainting_its_sibling_in_either_order() {
    for reversed in [false, true] {
        let _pool = PoolOverride::new(300_000);
        let params = (0..9)
            .map(|i| format!("c{i}: bool"))
            .collect::<Vec<_>>()
            .join(", ");
        // Tested twice, so every polarity stays relevant and the routes do not fold.
        let diamonds = (0..2)
            .flat_map(|_| 0..9)
            .map(|i| format!("if c{i} {{ x = {i}; }}"))
            .collect::<String>();
        let body = if reversed {
            format!("if flag {{ clean(); return; }} {diamonds} refused();")
        } else {
            format!("if flag {{ {diamonds} refused(); return; }} clean();")
        };
        let result = rust(
            &format!("fn f(flag: bool, {params}) {{ let mut x = 0; {body} }}"),
            "f",
            "call",
        );
        let anchor = one_row_for(&result, "refused");
        assert!(
            opens(anchor).contains(&GuardedPathOpenKind::BudgetExceeded),
            "{anchor:?}"
        );
        assert_eq!(
            anchor.feasibility,
            GuardedPathFeasibility::RepresentedCfgPath
        );
        assert!(anchor.guards.is_empty() && anchor.prior.is_empty());
        assert!(!anchor.complete);
        let clean = one_row_for(&result, "clean");
        assert!(clean.complete, "{clean:?}");
        assert!(!opens(clean).contains(&GuardedPathOpenKind::BudgetExceeded));
    }
}

#[test]
fn a_loop_guard_is_not_held_after_its_inner_scope_ends() {
    let header = "struct Guard;\nimpl Drop for Guard {\n    fn drop(&mut self) {}\n}\nimpl Guard {\n    fn read(&self) {}\n}\nstruct M;\nimpl M {\n    fn lock(&self) -> Guard { Guard }\n}\n";
    for source in [
        format!(
            "{header}fn f(m: &M) {{\n    loop {{\n        {{\n            let g = m.lock();\n            inside();\n            g.read();\n        }}\n        hit();\n    }}\n}}\n"
        ),
        "use std::sync::Mutex;\nfn f(m: &Mutex<i32>) {\n    loop {\n        {\n            let g = m.lock().unwrap();\n            inside();\n            let _ = *g;\n        }\n        hit();\n    }\n}\n"
            .to_owned(),
    ] {
        let run = rust(&source, "f", "call");
        let outside = one_row_for(&run, "hit");
        assert!(
            outside
                .held
                .iter()
                .all(|held| held.status != GuardedPathHeldStatus::Proven),
            "{source}: {:?}",
            outside.held
        );
        let inside = one_row_for(&run, "inside");
        assert!(
            inside
                .held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Proven),
            "{source}: {:?}",
            inside.held
        );
    }
}

#[test]
fn refused_caller_frame_only_marks_dependent_leaf_rows() {
    let params = (0..9)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    // Tested twice, so every polarity stays relevant and the routes do not fold:
    // the first call has 512 caller families, the second has one.
    let diamonds = (0..2)
        .flat_map(|_| 0..9)
        .map(|i| format!("if c{i} {{ x = {i}; }}"))
        .collect::<String>();
    let source = format!(
        "fn leaf() {{ return; }} fn seed(flag: bool, {params}) {{ let mut x = 0; if flag {{ {diamonds} leaf(); }} else {{ leaf(); }} }}"
    );
    // The smallest pool in the ladder where the walk refuses one caller frame.
    let result = (50_000..=3_000_000)
        .step_by(25_000)
        .find_map(|bytes| {
            let _pool = PoolOverride::new(bytes);
            let result = at_depth(
                Language::Rust,
                "src/lib.rs",
                &source,
                "seed",
                "outgoing",
                "return",
                1,
            );
            let leaves: Vec<_> = result
                .rows
                .iter()
                .filter(|row| row.depth == 1 && row.event.kind == GuardedPathEventKind::Return)
                .collect();
            let anchored = leaves
                .iter()
                .filter(|row| opens(row).contains(&GuardedPathOpenKind::BudgetExceeded))
                .count();
            (leaves.len() == 2 && anchored == 1).then_some(result)
        })
        .expect("a resident limit refuses one caller frame and keeps the other leaf");
    let leaves: Vec<_> = result
        .rows
        .iter()
        .filter(|row| row.depth == 1 && row.event.kind == GuardedPathEventKind::Return)
        .collect();
    assert_eq!(leaves.iter().filter(|row| row.complete).count(), 1);
}

#[test]
fn high_arity_event_metadata_is_admitted_before_retention() {
    let _pool = PoolOverride::new(24_000);
    let argument = "argument_with_a_long_name_for_budget";
    let small = rust(
        &format!("fn f({argument}: i32) {{ hit({argument}); }}"),
        "f",
        "call",
    );
    assert_eq!(small.rows.len(), 1, "{:?}", small.diagnostics);
    let operands = vec![argument; 256].join(", ");
    let large = rust(
        &format!("fn f({argument}: i32) {{ hit({operands}); }}"),
        "f",
        "call",
    );
    assert!(large.rows.is_empty());
    assert!(
        large.diagnostics.iter().any(|(code, text)| *code
            == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
            && text.contains("resident admission refused event")),
        "{:?}",
        large.diagnostics
    );
}

/// Observe typed completion and enumeration counts through the product surface.
fn counted_guarded_paths(source: &str, cancellation: &CancellationToken) -> CodeQueryResponse {
    LAST_STATES.with(|count| count.set(0));
    LAST_REACH_VISITS.with(|count| count.set(0));
    LAST_BFS_CHECKS.with(|count| count.set(0));
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
    )
    .unwrap();
    execute_workspace_request_with_cancellation(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        cancellation,
    )
}

#[test]
fn guarded_paths_loop_backedges_have_linear_search_counts() {
    traverse::VERIFY_SCC_FAST_PATH.with(|verify| verify.set(true));
    for count in [8, 16, 32] {
        let params = (0..count)
            .map(|i| format!("c{i}: bool"))
            .collect::<Vec<_>>()
            .join(", ");
        let diamonds = (0..count)
            .map(|i| format!("if c{i} {{}} "))
            .collect::<String>();
        let source = format!(
            "fn f(gate: bool, {params}) {{ loop {{ if gate {{ hit(); break; }} {diamonds} continue; }} }}"
        );
        // A broken traversal fails by check count instead of hanging on 2^32 paths.
        let cancel = CancellationToken::cancel_after_checks_for_test(2_000_000);
        let response = counted_guarded_paths(&source, &cancel);
        assert!(!cancel.cancel_after_checks_tripped_for_test());
        assert_eq!(response.result().unwrap().results.len(), 1);
        let states = LAST_STATES.with(std::cell::Cell::get);
        let reach_visits = LAST_REACH_VISITS.with(std::cell::Cell::get);
        let bfs_checks = LAST_BFS_CHECKS.with(std::cell::Cell::get);
        eprintln!(
            "loop_count n={count} states={states} bfs_checks={bfs_checks} reach_node_visits={reach_visits}"
        );
        assert!(states <= 256 * (count + 1), "n={count}, states={states}");
        assert!(
            reach_visits <= 256 * (count + 1),
            "n={count}, reach_node_visits={reach_visits}"
        );
    }
    traverse::VERIFY_SCC_FAST_PATH.with(|verify| verify.set(false));
}

#[test]
fn guarded_paths_forty_diamonds_before_constant_false_have_bounded_search() {
    let params = (0..40)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let diamonds = (0..40)
        .map(|i| format!("if c{i} {{}} "))
        .collect::<String>();
    let cancel = CancellationToken::cancel_after_checks_for_test(2_000_000);
    let response = counted_guarded_paths(
        &format!("fn f({params}) {{ {diamonds} if false {{ hit(); }} }}"),
        &cancel,
    );
    assert!(!cancel.cancel_after_checks_tripped_for_test());
    assert!(response.result().unwrap().results.is_empty());
    let states = LAST_STATES.with(std::cell::Cell::get);
    let reach_visits = LAST_REACH_VISITS.with(std::cell::Cell::get);
    eprintln!("constant_false_count diamonds=40 states={states} reach_node_visits={reach_visits}");
    assert!(states <= 256 * 41);
    assert!(reach_visits <= 256 * 41);
}

#[test]
fn guarded_paths_forbidden_pairs_cancel_during_search_with_operational_completion() {
    let params = (0..22)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let branches = (0..22)
        .map(|i| format!("if c{i} {{ value = {i}; }} "))
        .collect::<String>();
    // Each decision is tested again after all of them, so every polarity stays
    // relevant and folding cannot merge the routes: only the final contradiction
    // of `anchor` rules them all out.
    let retests = (0..22)
        .map(|i| format!("if c{i} {{ value = {i}; }} "))
        .collect::<String>();
    let source = format!(
        "fn f(anchor: bool, {params}) {{ let mut value = 0; {branches} {retests} if anchor {{ if !anchor {{ hit(); }} }} }}"
    );
    let cancel = CancellationToken::cancel_after_checks_for_test(50_000);
    let response = counted_guarded_paths(&source, &cancel);
    let result = response.result().unwrap();
    assert!(cancel.cancel_after_checks_tripped_for_test());
    assert!(
        LAST_STATES.with(std::cell::Cell::get) > 0,
        "cancellation must occur after enumeration starts"
    );
    assert_eq!(result.completion(), CodeQueryCompletion::Cancelled);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.incompleteness()
                == Incompleteness::Operational(DerivationExecutionCause::Cancelled)
                && diagnostic.impact() == CodeQueryDiagnosticImpact::Incomplete),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn guarded_paths_incoming_budget_anchor_keeps_caller_resume() {
    let params = (0..5)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(",");
    // Tested twice, so every polarity stays relevant and the routes do not fold.
    let branches = (0..2)
        .flat_map(|_| 0..5)
        .map(|i| format!("if c{i} {{ x = {i}; }}"))
        .collect::<String>();
    let source = format!(
        "fn seed() {{ return; }} fn caller({params}) {{ let mut x = 0; loop {{ {branches} seed(); after(); break; }} }}"
    );
    let result = (50_000..=2_000_000)
        .step_by(25_000)
        .find_map(|bytes| {
            let _pool = PoolOverride::new(bytes);
            let result = rust_at(&source, "seed", "incoming", "return", 1);
            let composed = result.diagnostics.iter().any(|(code, text)| {
                *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    && text.contains("composed rows")
            });
            let anchored = result.rows.iter().any(|row| {
                row.open.iter().any(|open| {
                    open.kind == GuardedPathOpenKind::BudgetExceeded
                        && open.range == row.event.range
                })
            });
            (composed && anchored).then_some(result)
        })
        .expect("a resident limit refuses leaf composition after admitting its local paths");
    for row in &result.rows {
        let range = row.continuation.range.expect("caller continuation");
        assert!(
            range_text(&source, range).starts_with("after"),
            "{:?}",
            row.continuation
        );
    }
}

#[test]
fn guard_drop_and_consuming_move_after_event_still_witness_held_lifetime() {
    let header = "struct Guard;\nimpl Drop for Guard {\n    fn drop(&mut self) {}\n}\nstruct M;\nimpl M {\n    fn lock(&self) -> Guard { Guard }\n    fn try_lock(&self) -> Result<Guard, ()> { Err(()) }\n}\n";
    for body in [
        "let g = m.lock(); hit();",
        "let g: Guard = m.try_lock().unwrap(); hit();",
        "let g = m.lock(); hit(); drop(g);",
        "let g = m.lock(); hit(); let moved = g; let _ = moved;",
    ] {
        let source = format!("{header}fn f(m: &M) {{ {body} }}\n");
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Proven),
            "{body}: {:?}",
            row.held
        );
    }
}

#[test]
fn escaped_or_forgotten_guard_in_inner_scope_stays_open_after_block_end() {
    let local_header = "struct Guard;\nimpl Drop for Guard {\n    fn drop(&mut self) {}\n}\nimpl Guard {\n    fn read(&self) {}\n}\nstruct M;\nimpl M {\n    fn lock(&self) -> Guard { Guard }\n}\nfn take<T>(_x: T) {}\n";
    let open_cases: &[(String, GuardedPathOpenKind)] = &[
        (
            format!(
                "{local_header}fn f(m: &M) {{\n    {{ let g = m.lock(); std::mem::forget(g); }}\n    hit();\n}}\n"
            ),
            GuardedPathOpenKind::HeldForgottenOwner,
        ),
        (
            "use std::sync::Mutex;\nfn f(m: &Mutex<i32>) {\n    { let g = m.lock().unwrap(); std::mem::forget(g); }\n    hit();\n}\n"
                .to_owned(),
            GuardedPathOpenKind::HeldForgottenOwner,
        ),
        (
            format!(
                "{local_header}fn f(m: &M) {{\n    {{ let g = m.lock(); take(g); }}\n    hit();\n}}\n"
            ),
            GuardedPathOpenKind::HeldOwnershipEscaped,
        ),
        (
            "use std::sync::Mutex;\nfn take<T>(_x: T) {}\nfn f(m: &Mutex<i32>) {\n    { let g = m.lock().unwrap(); take(g); }\n    hit();\n}\n"
                .to_owned(),
            GuardedPathOpenKind::HeldOwnershipEscaped,
        ),
        (
            format!(
                "{local_header}fn f(m: &M) {{\n    let outer = {{ let g = m.lock(); g }};\n    hit();\n    let _ = outer;\n}}\n"
            ),
            GuardedPathOpenKind::HeldOwnershipEscaped,
        ),
        (
            "use std::sync::Mutex;\nfn f(m: &Mutex<i32>) {\n    let outer = { let g = m.lock().unwrap(); g };\n    hit();\n    let _ = outer;\n}\n"
                .to_owned(),
            GuardedPathOpenKind::HeldOwnershipEscaped,
        ),
        (
            format!(
                "{local_header}fn f(m: &M) {{\n    let mut slot = None;\n    {{ let g = m.lock(); slot = Some(g); }}\n    hit();\n    let _ = slot;\n}}\n"
            ),
            GuardedPathOpenKind::HeldOwnershipEscaped,
        ),
        (
            "use std::sync::Mutex;\nfn f(m: &Mutex<i32>) {\n    let mut slot = None;\n    { let g = m.lock().unwrap(); slot = Some(g); }\n    hit();\n    let _ = slot;\n}\n"
                .to_owned(),
            GuardedPathOpenKind::HeldOwnershipEscaped,
        ),
        // Nothing proves a shared receiver borrow, so a `&self` method call on
        // the held place may have moved it (#15733 receiver-call rule).
        (
            format!(
                "{local_header}fn f(m: &M) {{\n    {{ let g = m.lock(); g.read(); }}\n    hit();\n}}\n"
            ),
            GuardedPathOpenKind::HeldOwnershipEscaped,
        ),
    ];
    for (source, expected_open) in open_cases {
        let run = rust(source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Open),
            "expected open held entry for:\n{source}\ngot held={:?}, open={:?}",
            row.held,
            row.open
        );
        assert!(
            row.open.iter().any(|open| open.kind == *expected_open),
            "expected open {:?} for:\n{source}\ngot held={:?}, open={:?}",
            expected_open,
            row.held,
            row.open
        );
    }

    // Ordinary scoped releases (including external std::sync::MutexGuard and
    // explicit drop(g) inside a block) remain cleanly released with no opens.
    for source in [
        format!(
            "{local_header}fn f(m: &M) {{\n    {{ let g = m.lock(); drop(g); }}\n    hit();\n}}\n"
        ),
        "use std::sync::Mutex;\nfn f(m: &Mutex<i32>) {\n    { let g = m.lock().unwrap(); let _ = *g; }\n    hit();\n}\n"
            .to_owned(),
        "use std::sync::Mutex;\nfn f(m: &Mutex<i32>) {\n    { let g = m.lock().unwrap(); drop(g); }\n    hit();\n}\n"
            .to_owned(),
    ] {
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert!(
            row.held.is_empty() && row.open.is_empty(),
            "expected clean release for:\n{source}\ngot held={:?}, open={:?}",
            row.held,
            row.open
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15987: review: a collapsed hammock hid a call that passed the guard on"
)]
fn guarded_paths_hammock_receiver_escape_stays_explicit() {
    let declarations = "struct Guard;
impl Drop for Guard { fn drop(&mut self) {} }
impl Guard { fn len(&self) -> i32 { 0 } fn take(&mut self) -> i32 { 0 } }
struct M;
impl M { fn lock(&self) -> Result<Guard, ()> { Err(()) } }";
    for body in ["stash(g.take());", "log(g.len());"] {
        let source = format!(
            "{declarations} fn f(c: bool, m: M) {{ let g = m.lock().unwrap(); if c {{ {body} }} hit(); }}"
        );
        let result = run(
            Language::Rust,
            "src/lib.rs",
            &source,
            r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#,
        );
        let row = one_row_for(&result, "hit");
        assert_eq!(row.route_count, 2, "{body}: {row:?}");
        assert!(
            opens(row).contains(&GuardedPathOpenKind::HeldOwnershipEscaped)
                && row
                    .alternatives
                    .iter()
                    .flat_map(|alt| &alt.arms)
                    .flat_map(|arm| &arm.held)
                    .any(|held| held.status == GuardedPathHeldStatus::Open),
            "{body}: {row:#?}"
        );
    }
    let result = run(
        Language::Rust,
        "src/lib.rs",
        "fn f(c: bool, m: &Mutex<i32>) { let g = m.lock().unwrap(); if c { pure(); } hit(); }",
        r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#,
    );
    assert_eq!(result.rows.len(), 1);
    assert!(!result.rows[0].collapsed_branches.is_empty());
    let result = run(
        Language::Rust,
        "src/lib.rs",
        "#[derive(Clone, Copy)] struct Value;
impl Value { fn len(&self) -> i32 { 0 } }
struct Reader;
impl Reader { fn read(&self) -> Result<Value, ()> { Err(()) } }
fn f(c: bool, r: Reader) { let x = r.read().unwrap(); if c { use_it(x.len()); } hit(); }",
        r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#,
    );
    let row = one_row_for(&result, "hit");
    assert!(!row.collapsed_branches.is_empty(), "{row:#?}");
    assert!(row.held.is_empty(), "{row:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
#[brokk_bifrost_test_macros::hardwon(
    "#16335: a path past assert!(false) was reported constant_proven"
)]
fn guarded_paths_diverging_calls_fixture() {
    let source = include_str!("../tests/fixtures/guarded-paths/diverging-calls/input.rs");
    super::analysis::PROCEDURE_ANALYSES.with(|count| count.set(0));
    super::control::VIEW_CONSTRUCTIONS.with(|count| count.set(0));
    super::control::EDGE_VISITS.with(|count| count.set(0));
    super::control::EXCEPTION_EDGES_PRESERVED.with(|count| count.set(0));
    let mut rendered = String::new();
    for function in [
        "panic_case",
        "unreachable_case",
        "todo_case",
        "unimplemented_case",
        "assertion_case",
        "qualified_assertion_case",
        "dead_loop",
    ] {
        let result = rust(source, function, "call");
        one_row_for(&result, "before");
        assert!(
            rows_for(&result, "after").is_empty(),
            "{function}: {:?}",
            result.rows
        );
        assert!(
            result.rows.iter().all(|row| row.loops.is_empty()),
            "{function}: {:?}",
            result.rows
        );
        rendered.push_str(&format!(
            "{function}: before={} after={} loop_rows={}\n",
            rows_for(&result, "before").len(),
            rows_for(&result, "after").len(),
            result
                .rows
                .iter()
                .filter(|row| !row.loops.is_empty())
                .count()
        ));
    }
    let debug_assertion = rust(source, "debug_assertion_case", "call");
    one_row_for(&debug_assertion, "after");
    let conditional_assertion = rust(source, "conditional_assertion_case", "call");
    one_row_for(&conditional_assertion, "after");
    let shadow_assertion = rust(source, "shadowed_assert", "call");
    one_row_for(&shadow_assertion, "super::after");
    for (function, certainty, continuation, gate) in [
        (
            "assertion_case",
            GuardedPathRaiseCertainty::UnconditionalOnEntry,
            GuardedPathContinuationKind::Raise,
            None,
        ),
        (
            "qualified_assertion_case",
            GuardedPathRaiseCertainty::UnconditionalOnEntry,
            GuardedPathContinuationKind::Raise,
            None,
        ),
        (
            "debug_assertion_case",
            GuardedPathRaiseCertainty::ConditionalDebugAssertion,
            GuardedPathContinuationKind::Fallthrough,
            Some("debug_assertions"),
        ),
        (
            "conditional_assertion_case",
            GuardedPathRaiseCertainty::ConditionalAssertion,
            GuardedPathContinuationKind::Fallthrough,
            None,
        ),
    ] {
        let result = rust(source, function, "raise");
        let [row] = result.rows.as_slice() else {
            panic!("{function}: {:?}", result.rows);
        };
        assert_eq!(row.event.raise_certainty, Some(certainty), "{function}");
        assert_eq!(row.event.cfg_gate.as_deref(), gate, "{function}");
        assert_eq!(row.continuation.kind, continuation, "{function}");
    }
    let shadow = rust(source, "shadowed", "call");
    one_row_for(&shadow, "super::after");
    let functions = rust(source, "function_controls", "call");
    assert_eq!(
        rows_for(&functions, "after").len(),
        5,
        "{:?}",
        functions.rows
    );
    let constant = rust(source, "constant_sibling", "call");
    let constant_hit = one_row_for(&constant, "hit");
    assert!(
        constant_hit
            .guards
            .iter()
            .all(|guard| guard.avoids_early_exit.is_none()),
        "{:?}",
        constant_hit.guards
    );
    let branch = rust(source, "branch_case", "call");
    let hit = one_row_for(&branch, "hit");
    assert!(
        hit.guards
            .iter()
            .any(|g| g.normalized.as_deref() == Some("flag") && g.polarity == Some(true)),
        "{:?}",
        hit.guards
    );
    let held = rust(source, "held_case", "call");
    let hit = one_row_for(&held, "hit");
    assert!(
        hit.held
            .iter()
            .all(|held| held.proof_basis != GuardedPathHeldProofBasis::PostEventUse),
        "{:?}",
        hit.held
    );
    let released = rust(source, "released_case", "call");
    assert!(
        one_row_for(&released, "hit")
            .held
            .iter()
            .all(|held| held.status != GuardedPathHeldStatus::Proven)
    );
    let incoming = rust_at(source, "seed", "incoming", "return", 1);
    assert!(
        incoming.rows.iter().any(|row| row
            .open
            .iter()
            .any(|open| open.detail.contains("local-control-refinement"))),
        "{:?}",
        incoming.rows
    );
    rendered.push_str(&format!(
        "debug assertion after={} conditional assertion after={} shadow assertion after={} shadow after={}\n",
        rows_for(&debug_assertion, "after").len(),
        rows_for(&conditional_assertion, "after").len(),
        rows_for(&shadow_assertion, "super::after").len(),
        rows_for(&shadow, "super::after").len()
    ));
    rendered.push_str(&format!(
        "function controls after={} constant hit={}\n",
        rows_for(&functions, "after").len(),
        rows_for(&constant, "hit").len()
    ));
    rendered.push_str(&format!(
        "branch guards={:?}\n",
        guard_texts(one_row_for(&branch, "hit"))
    ));
    rendered.push_str(&format!(
        "held statuses={:?}\n",
        hit.held.iter().map(|held| held.status).collect::<Vec<_>>()
    ));
    rendered.push_str(&format!(
        "incoming refined={}\n",
        incoming.rows.iter().any(|row| row
            .open
            .iter()
            .any(|open| open.detail.contains("local-control-refinement")))
    ));
    let golden = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/structural/search/tests/fixtures/guarded-paths/diverging-calls/expected.txt"
    );
    if std::env::var_os("BIFROST_BLESS").is_some() {
        std::fs::write(golden, &rendered).unwrap();
    } else {
        assert_eq!(
            rendered,
            include_str!("../tests/fixtures/guarded-paths/diverging-calls/expected.txt")
        );
    }
    let analyses = super::analysis::PROCEDURE_ANALYSES.with(|count| count.get());
    let views = super::control::VIEW_CONSTRUCTIONS.with(|count| count.get());
    let edges = super::control::EDGE_VISITS.with(|count| count.get());
    assert!(analyses > 0);
    assert!(super::control::EXCEPTION_EDGES_PRESERVED.with(|count| count.get()) > 0);
    assert_eq!(views, analyses);
    eprintln!("diverging-calls family: analyses={analyses} views={views} visited-edges={edges}");
    for depth in [0, 1] {
        super::analysis::PROCEDURE_ANALYSES.with(|count| count.set(0));
        super::control::VIEW_CONSTRUCTIONS.with(|count| count.set(0));
        super::control::EDGE_VISITS.with(|count| count.set(0));
        let result = rust_at(source, "branch_case", "outgoing", "call", depth);
        assert!(!result.rows.is_empty());
        let analyses = super::analysis::PROCEDURE_ANALYSES.with(|count| count.get());
        let views = super::control::VIEW_CONSTRUCTIONS.with(|count| count.get());
        let edges = super::control::EDGE_VISITS.with(|count| count.get());
        assert!(analyses > 0);
        assert_eq!(views, analyses);
        eprintln!(
            "diverging-calls branch_case depth={depth}: analyses={analyses} views={views} visited-edges={edges}"
        );
    }
}

fn never_returning_files() -> [(&'static str, &'static str); 5] {
    [
        (
            "src/reexports.rs",
            include_str!("../tests/fixtures/guarded-paths/never-returning-calls/src/reexports.rs"),
        ),
        (
            "src/lib.rs",
            include_str!("../tests/fixtures/guarded-paths/never-returning-calls/src/lib.rs"),
        ),
        (
            "src/stops.rs",
            include_str!("../tests/fixtures/guarded-paths/never-returning-calls/src/stops.rs"),
        ),
        (
            "src/calm.rs",
            include_str!("../tests/fixtures/guarded-paths/never-returning-calls/src/calm.rs"),
        ),
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ]
}

fn never_returning_run(function: &str, event: &str, depth: u8) -> Run {
    run_files(
        Language::Rust,
        &never_returning_files(),
        &format!(
            "(guarded-paths :event {event} :depth {depth} (procedure-of (function :name \"{function}\")))"
        ),
    )
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn guarded_paths_never_returning_calls_fixture() {
    super::analysis::PROCEDURE_ANALYSES.with(|count| count.set(0));
    super::control::VIEW_CONSTRUCTIONS.with(|count| count.set(0));
    super::control::EXCEPTION_EDGES_PRESERVED.with(|count| count.set(0));
    let mut rendered = String::new();
    let mut failures = Vec::new();
    // Cut: every possible target is a workspace `-> !` function. Not cut: an
    // open target set, a returning alternative, or no declaration to read.
    for (function, cut) in [
        ("local_case", true),
        ("cross_file_case", true),
        ("alias_case", true),
        ("method_case", true),
        ("dead_loop_case", true),
        ("returning_case", false),
        ("reexport_case", true),
        ("returning_alias_case", false),
        ("ambiguous_case", false),
        ("trait_object_case", false),
        ("generic_case", false),
        ("async_case", false),
        ("pointer_case", false),
        ("closure_case", false),
        ("never_alias_case", false),
        ("wrapped_case", false),
        ("unresolved_case", false),
        ("exit_case", false),
        ("abort_case", false),
    ] {
        let result = never_returning_run(function, "call", 0);
        let ambiguous = function == "ambiguous_case";
        let before = rows_for(&result, if ambiguous { "super::before" } else { "before" });
        let after = rows_for(&result, if ambiguous { "super::after" } else { "after" });
        rendered.push_str(&format!(
            "{function}: {} rows={} before={} after={}\n",
            if cut { "cut" } else { "open" },
            result.rows.len(),
            before.len(),
            after.len()
        ));
        if before.len() != 1
            || after.len() != usize::from(!cut)
            || result.rows.len() != 3 - usize::from(cut)
            || result.rows.iter().any(|row| !row.loops.is_empty())
        {
            failures.push(function);
        }
    }
    eprintln!("{rendered}");
    assert!(failures.is_empty(), "{failures:?}");
    // Depth one expands the callee without changing the cut.
    for function in ["local_case", "cross_file_case"] {
        let deep = never_returning_run(function, "call", 1);
        assert!(
            rows_for(&deep, "after").is_empty(),
            "{function}: {:?}",
            deep.rows
        );
        one_row_for(&deep, "before");
    }
    let branch = never_returning_run("branch_case", "call", 0);
    let hit = one_row_for(&branch, "hit");
    assert!(
        hit.guards.iter().any(
            |guard| guard.normalized.as_deref() == Some("flag") && guard.polarity == Some(true)
        ),
        "{:?}",
        hit.guards
    );
    rendered.push_str(&format!("branch guards={:?}\n", guard_texts(hit)));
    let held = never_returning_run("held_case", "call", 0);
    let hit = one_row_for(&held, "hit");
    assert!(
        hit.held
            .iter()
            .all(|held| held.proof_basis != GuardedPathHeldProofBasis::PostEventUse),
        "{:?}",
        hit.held
    );
    rendered.push_str(&format!(
        "held statuses={:?}\n",
        hit.held.iter().map(|held| held.status).collect::<Vec<_>>()
    ));
    let incoming = run_files(
        Language::Rust,
        &never_returning_files(),
        "(guarded-paths :direction incoming :event return :depth 1 (procedure-of (function :name \"seed_case\")))",
    );
    let refined = incoming.rows.iter().any(|row| {
        row.open
            .iter()
            .any(|open| open.detail.contains("local-control-refinement"))
    });
    assert!(refined, "{:?}", incoming.rows);
    rendered.push_str(&format!("incoming refined={refined}\n"));
    let golden = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/structural/search/tests/fixtures/guarded-paths/never-returning-calls/expected.txt"
    );
    if std::env::var_os("BIFROST_BLESS").is_some() {
        std::fs::write(golden, &rendered).unwrap();
    } else {
        assert_eq!(
            rendered,
            include_str!("../tests/fixtures/guarded-paths/never-returning-calls/expected.txt")
        );
    }
    let analyses = super::analysis::PROCEDURE_ANALYSES.with(|count| count.get());
    let views = super::control::VIEW_CONSTRUCTIONS.with(|count| count.get());
    assert!(analyses > 0);
    assert_eq!(views, analyses);
    assert!(super::control::EXCEPTION_EDGES_PRESERVED.with(|count| count.get()) > 0);
}

/// A test-only pack that declares `fixturelib::{bail, carry_on}` and gives each
/// an authored procedure summary. `bail_absent` sets the divergence claim of
/// `bail`; `carry_on` never claims it.
fn never_returning_pack(pack_id: &str, bail_absent: bool) -> String {
    format!(
        r#"{{
          "schema_version": 2,
          "pack_id": "{pack_id}",
          "version": "0.1.0",
          "producer": {{ "name": "fixture", "version": "1.0.0" }},
          "language": "rust",
          "ecosystem": "cargo",
          "compatibility": {{ "bifrost": ">=0.8.0, <1.0.0", "toolchains": [] }},
          "provenance": {{ "source": "test fixture", "revision": "fixture" }},
          "license": "Apache-2.0",
          "completeness": "complete",
          "safety": {{ "generated_code_only": false, "review_required": false }},
          "shards": [{{
            "id": "api",
            "activation": [{{}}],
            "payload": {{
              "kind": "declaration_facts",
              "types": [{{
                "id": "fixturelib",
                "name": "fixturelib",
                "type_kind": "module",
                "visibility": "public",
                "locator": {{ "kind": "artifact", "path": "fixturelib/src/lib.rs", "symbol": "fixturelib" }}
              }}],
              "members": [{{
                "id": "fixturelib.bail.callable",
                "owner": "fixturelib",
                "name": "bail",
                "member_kind": "function",
                "visibility": "public",
                "is_static": true,
                "callable_family_complete": true,
                "signature": {{ "parameters": [] }},
                "locator": {{ "kind": "artifact", "path": "fixturelib/src/bail.rs", "symbol": "fixturelib::bail" }}
              }}, {{
                "id": "fixturelib.carry_on.callable",
                "owner": "fixturelib",
                "name": "carry_on",
                "member_kind": "function",
                "visibility": "public",
                "is_static": true,
                "callable_family_complete": true,
                "signature": {{ "parameters": [] }},
                "locator": {{ "kind": "artifact", "path": "fixturelib/src/carry_on.rs", "symbol": "fixturelib::carry_on" }}
              }}],
              "relations": []
            }}
          }}, {{
            "id": "summaries",
            "activation": [{{}}],
            "payload": {{ "kind": "procedure_summaries", "summaries": [{{
              "id": "bail",
              "target": {{ "path": "fixturelib/src/bail.rs", "symbol": "fixturelib.bail", "has_receiver": false, "parameter_count": 0 }},
              "completeness": "complete",
              "normal_continuation_absent": {bail_absent},
              "transfers": []
            }}, {{
              "id": "carry_on",
              "target": {{ "path": "fixturelib/src/carry_on.rs", "symbol": "fixturelib.carry_on", "has_receiver": false, "parameter_count": 0 }},
              "completeness": "complete",
              "transfers": []
            }}] }}
          }}]
        }}"#
    )
}

/// Run guarded-paths over `source` with the given packs registered in one
/// catalog and activated for the query. `approximate` names a pack whose
/// activation is approximate rather than exact.
fn run_with_packs(
    source: &str,
    function: &str,
    packs: &[String],
    approximate: Option<&str>,
) -> Run {
    use crate::analyzer::semantic_model::{
        ApproximateSemanticModelExpectation, ApproximateStandardLibrarySelection, CatalogOptions,
        CompilerOptions, SemanticModelActivationRequest, SemanticModelRuntimeLimits,
        SemanticModelRuntimeOutcome, SemanticPackCatalog, SessionPackSource, SessionPackSourceKind,
        SourceFormat, acquire_active_semantic_models, compile_source,
    };
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nfixturelib = \"1\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    for (index, pack) in packs.iter().enumerate() {
        let pack = compile_source(
            SourceFormat::Json,
            pack.as_bytes(),
            &CompilerOptions::default(),
        )
        .unwrap_or_else(|diagnostics| panic!("test pack compiles: {diagnostics:#?}"));
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: format!("test:never-returning-{index}"),
                },
            )
            .unwrap();
    }
    let snapshot = match acquire_active_semantic_models(
        workspace.analyzer(),
        &catalog,
        None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: approximate
                .into_iter()
                .map(|pack_id| ApproximateSemanticModelExpectation {
                    pinned_release: None,
                    reasons: crate::analyzer::semantic_model::ApproximationReasons::only(
                        crate::analyzer::semantic_model::ApproximationReason::TargetUnknown,
                    ),
                    toolchain: None,
                    language: "rust".to_owned(),
                    ecosystem: "cargo".to_owned(),
                    selection: ApproximateStandardLibrarySelection::Pack(pack_id.to_owned()),
                })
                .collect(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: vec![
                crate::analyzer::semantic_model::SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "rust".to_owned(),
                    ecosystem: "cargo".to_owned(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                },
            ],
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        },
        &CancellationToken::default(),
    ) {
        SemanticModelRuntimeOutcome::Ready { snapshot, .. } => snapshot,
        other => panic!("test packs activate: {other:#?}"),
    };
    let activation_scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_activation_read(
        workspace.analyzer(),
        crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
            Some(snapshot),
            crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
        ),
    );
    let query = crate::structural::CodeQuery::from_sexp(&format!(
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"{function}\")))"
    ))
    .unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    Run {
        store_error: activation_scope
            .store_error()
            .map(|error| error.to_string()),
        execution_dependences: 0,
        text: result.render_text(),
        projection_incompleteness: 0,
        feasibility_advisories: 0,
        rows: result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::GuardedPath { value } => Some((**value).clone()),
                _ => None,
            })
            .collect(),
        files: Vec::new(),
        completion: result.completion(),
        causes: result
            .diagnostics
            .iter()
            .map(|d| (d.code(), format!("{:?}", d.incompleteness())))
            .collect(),
        diagnostics: result
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code(), diagnostic.message().to_owned()))
            .collect(),
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn authored_summaries_cut_only_when_unique_and_exact() {
    let source = "fn before() {}\nfn after() {}\n\
        fn bail_case() { before(); fixturelib::bail(); after(); }\n\
        fn carry_case() { before(); fixturelib::carry_on(); after(); }\n";
    let exact = [never_returning_pack("test.fixturelib", true)];
    // A unique summary of an exactly bound pack that claims the absence cuts.
    let cut = run_with_packs(source, "bail_case", &exact, None);
    one_row_for(&cut, "before");
    assert!(rows_for(&cut, "after").is_empty(), "{:?}", cut.rows);
    assert_eq!(cut.rows.len(), 2, "{:?}", cut.rows);
    // A summary without the claim keeps the continuation.
    let carry = run_with_packs(source, "carry_case", &exact, None);
    one_row_for(&carry, "after");
    // No active pack: the callee has no exact summary at all.
    let none = run_with_packs(source, "bail_case", &[], None);
    one_row_for(&none, "after");
    // Two packs that disagree about the same member do not match uniquely.
    let conflicting = [
        never_returning_pack("test.fixturelib", true),
        never_returning_pack("test.fixturelib-conflict", false),
    ];
    let conflict = run_with_packs(source, "bail_case", &conflicting, None);
    one_row_for(&conflict, "after");
    // An approximately bound pack is never evidence.
    let approximate = run_with_packs(source, "bail_case", &exact, Some("test.fixturelib"));
    one_row_for(&approximate, "after");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn function_resolution_is_filtered_by_name_and_batched_per_procedure() {
    let batches = || super::calls::LOOKUP_BATCHES.with(std::cell::Cell::get);
    let spans = || super::calls::LOOKUP_SPANS.with(std::cell::Cell::get);
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    // Macro cuts pay nothing: a procedure of macros alone resolves no function.
    let macros = rust("fn f() { panic!(); }", "f", "all");
    assert!(!macros.rows.is_empty(), "{:?}", macros.rows);
    assert_eq!((batches(), spans()), (0, 0));
    // Calls whose names no never-returning declaration could be behind are
    // never resolved, however many there are.
    let plain = rust("fn a() {}\nfn f() { a(); a(); a(); }", "f", "call");
    assert!(!plain.rows.is_empty(), "{:?}", plain.rows);
    assert_eq!((batches(), spans()), (0, 0));
    // The calls that could be share one batch, with the others left out.
    let candidates = rust(
        "fn stop() -> ! { loop {} }\nfn a() {}\nfn f() { a(); stop(); a(); panic!(); stop(); }",
        "f",
        "call",
    );
    assert!(!candidates.rows.is_empty(), "{:?}", candidates.rows);
    assert_eq!((batches(), spans()), (1, 2));
    // An import alias is read back to the name it renames.
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    let aliased = rust(
        "use self::inner::stop as halt;\nmod inner { pub fn stop() -> ! { loop {} } }\nfn f() { halt(); }",
        "f",
        "call",
    );
    assert!(!aliased.rows.is_empty(), "{:?}", aliased.rows);
    assert_eq!((batches(), spans()), (1, 1));
}

/// Run a guarded-paths query under a policy-unit read ledger and return the
/// `after` rows with the per-file reads the unit recorded, as
/// `(relative path, blob)`.
fn run_recording_reads(files: &[(&str, &str)], function: &str) -> (usize, Vec<(String, String)>) {
    use crate::analyzer::{ReadKey, ReadLedger};
    let mut project = InlineTestProject::with_language(Language::Rust);
    for (file, source) in files {
        project = project.file(*file, *source);
    }
    let project = project.build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let ledger = Arc::new(ReadLedger::new());
    let scope = crate::analyzer::AnalyzerQueryScope::with_policy_unit_read_ledger(
        workspace.analyzer(),
        ledger.clone(),
        "policy=test.never-returning-reads".to_owned(),
    );
    let query = crate::structural::CodeQuery::from_sexp(&format!(
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"{function}\")))"
    ))
    .unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    drop(scope);
    let after = response
        .result()
        .unwrap()
        .results
        .iter()
        .filter(|item| {
            matches!(&item.value, CodeQueryResultValue::GuardedPath { value }
                if value.event.target_or_place.as_deref() == Some("after"))
        })
        .count();
    let reads = ledger
        .keys()
        .into_iter()
        .filter_map(|key| match key {
            ReadKey::File { rel_path, blob, .. } => Some((rel_path.to_string(), blob.to_string())),
            _ => None,
        })
        .collect();
    (after, reads)
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn name_filter_records_the_callee_signature_facts_it_read() {
    // A callee that returns normally is a NEGATIVE answer of the name filter.
    // Its file's facts must still be in the unit's read set, keyed by the blob
    // that was read, so that editing the callee to `-> !` invalidates a cached
    // unit instead of leaving a stale "returns" answer.
    let caller = "mod callee;\nfn after() {}\nfn f() { callee::run(); after(); }\n";
    let manifest = "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let returning = [
        ("Cargo.toml", manifest),
        ("src/lib.rs", caller),
        ("src/callee.rs", "pub fn run() {}\n"),
        // Not reachable from the caller's module tree: only the name filter
        // reads its facts, because it declares a function of the same name.
        ("src/orphan.rs", "pub fn run() {}\n"),
    ];
    let diverging = [
        ("Cargo.toml", manifest),
        ("src/lib.rs", caller),
        ("src/callee.rs", "pub fn run() -> ! { loop {} }\n"),
        ("src/orphan.rs", "pub fn run() {}\n"),
    ];
    let (after_returning, reads_returning) = run_recording_reads(&returning, "f");
    let (after_diverging, reads_diverging) = run_recording_reads(&diverging, "f");
    // Fresh evaluation of each version of the callee.
    assert_eq!(after_returning, 1);
    assert_eq!(after_diverging, 0);
    // The recorded dependency names the callee file, and its blob moves with
    // the edit, which is what makes the cached answer verifiably stale.
    let blob_of = |reads: &[(String, String)]| {
        reads
            .iter()
            .find(|(path, _)| path == "src/callee.rs")
            .map(|(_, blob)| blob.clone())
    };
    let before = blob_of(&reads_returning).unwrap_or_else(|| panic!("{reads_returning:?}"));
    let after = blob_of(&reads_diverging).unwrap_or_else(|| panic!("{reads_diverging:?}"));
    assert_ne!(before, after);
    // The same holds for a declaration the call cannot reach: the filter read
    // its facts, found a returning function, and recorded that read.
    assert!(
        reads_returning
            .iter()
            .any(|(path, _)| path == "src/orphan.rs"),
        "{reads_returning:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn a_call_whose_never_return_check_stopped_leaves_later_rows_open() {
    let source = "fn stop() -> ! { loop {} }\n\
        fn before() {}\nfn after() {}\n\
        fn f() { before(); stop(); after(); }\n";
    let files = [
        ("src/lib.rs", source),
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ];
    let query = "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))";
    let cut = run_files(Language::Rust, &files, query);
    assert!(rows_for(&cut, "after").is_empty(), "{:?}", cut.rows);
    assert!(
        cut.rows.iter().all(|row| row.complete),
        "a finished proof that cuts is complete: {:?}",
        cut.rows
    );
    // A target limit of zero makes the resolver stop on its candidate budget.
    // The proof did not finish, the edge stays, and every row after the call
    // says so instead of reporting a complete answer.
    super::calls::TARGET_LIMIT.with(|limit| limit.set(0));
    let stopped = run_files(Language::Rust, &files, query);
    super::calls::TARGET_LIMIT.with(|limit| limit.set(8));
    let after = one_row_for(&stopped, "after");
    assert!(!after.complete, "{after:?}");
    assert!(
        after
            .open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded
                && open.detail.contains("work budget")),
        "{:?}",
        after.open
    );
    // The row before the call walks through the stopped call's retained
    // normal edge on its way to the return, so its continuation is not
    // settled. The call's own row follows that edge too.
    let before_row = one_row_for(&stopped, "before");
    assert!(
        !before_row.continuation.complete,
        "{:?}",
        before_row.continuation
    );
    assert!(
        before_row
            .continuation
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("work budget")),
        "{:?}",
        before_row.continuation
    );
    let call = one_row_for(&stopped, "stop");
    assert!(!call.continuation.complete, "{:?}", call.continuation);
    assert!(!call.complete, "{call:?}");
    assert!(
        call.open.iter().any(
            |open| open.kind == GuardedPathOpenKind::UnresolvedContinuation
                && open.detail.contains("work budget")
        ),
        "{:?}",
        call.open
    );
    // The stop reaches the query level as operational budget exhaustion, not
    // as a content gap, and it does so even when the event filter keeps none
    // of the affected rows.
    let operational_budget = |run: &Run| {
        run.causes.iter().any(|(code, cause)| {
            *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && cause == "Operational(Budget)"
        })
    };
    assert!(operational_budget(&stopped), "{:?}", stopped.causes);
    super::calls::TARGET_LIMIT.with(|limit| limit.set(0));
    let filtered = run_files(
        Language::Rust,
        &files,
        "(guarded-paths :event write :depth 0 (procedure-of (function :name \"f\")))",
    );
    super::calls::TARGET_LIMIT.with(|limit| limit.set(8));
    assert!(filtered.rows.is_empty(), "{:?}", filtered.rows);
    assert!(operational_budget(&filtered), "{:?}", filtered.causes);
    assert!(!operational_budget(&cut), "{:?}", cut.causes);
    // A stopped call inside one arm of a decision that folds into a family
    // opens the rows after the decision as well.
    let fold_files = [
        (
            "src/lib.rs",
            "fn stop() -> ! { loop {} }\nfn b() {}\nfn hit() {}\n\
             fn f(c: bool) { if c { stop(); } else { b(); } hit(); }\n",
        ),
        files[1],
    ];
    let fold_query = "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))";
    let folded_cut = run_files(Language::Rust, &fold_files, fold_query);
    assert!(
        one_row_for(&folded_cut, "hit")
            .open
            .iter()
            .all(|open| open.kind != GuardedPathOpenKind::BudgetExceeded),
        "{:?}",
        folded_cut.rows
    );
    super::calls::TARGET_LIMIT.with(|limit| limit.set(0));
    let folded_stopped = run_files(Language::Rust, &fold_files, fold_query);
    super::calls::TARGET_LIMIT.with(|limit| limit.set(8));
    let folded_hit = rows_for(&folded_stopped, "hit");
    assert!(!folded_hit.is_empty(), "{:?}", folded_stopped.rows);
    assert!(
        folded_hit.iter().all(|row| !row.complete
            && row
                .open
                .iter()
                .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded)),
        "{:?}",
        folded_hit
    );
    // A proof that finished and found a returning target is an answer, not a
    // stop: the same call to a function that returns carries no open.
    let returns = run_files(
        Language::Rust,
        &[
            (
                "src/lib.rs",
                "fn stop() {}\nfn before() {}\nfn after() {}\n\
                 fn f() { before(); stop(); after(); }\n",
            ),
            files[1],
        ],
        query,
    );
    assert!(one_row_for(&returns, "after").complete);
}

/// The rows of one event, as `(target of each prior call, route count)`.
fn prior_targets(row: &CodeQueryGuardedPath) -> Vec<&str> {
    row.prior
        .iter()
        .filter_map(|prior| prior.target_or_place.as_deref())
        .collect()
}

#[test]
fn guarded_paths_independent_effectful_diamonds_fold_into_one_family() {
    let params = (0..12)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let diamonds = (0..12)
        .map(|i| format!("if c{i} {{ a{i}(); }} else {{ b{i}(); }} "))
        .collect::<String>();
    let result = rust(
        &format!("fn f({params}) {{ {diamonds} hit(); }}"),
        "f",
        "call",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 4096);
    assert_eq!(row.alternatives.len(), 12);
    assert!(row.alternatives.iter().all(|alt| alt.arms.len() == 2));
    // Rendered size is linear in the number of decisions, not in the routes.
    assert_eq!(
        row.alternatives
            .iter()
            .map(|alt| alt.arms.len())
            .sum::<usize>(),
        24
    );
    assert!(row.prior.is_empty(), "{:?}", row.prior);
    assert_eq!(row.may_prior.len(), 24);
    assert_eq!(row.guard_count_range(), (12, 12));
    assert_eq!(row.prior_count_range(), (12, 12));
    assert!(row.complete, "{row:?}");
}

#[test]
fn guarded_paths_many_folds_release_each_prefix_scan_before_the_next() {
    let params = (0..24)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let diamonds = (0..24)
        .map(|i| format!("if c{i} {{ s.n = {i}; a{i}(); }} else {{ s.n = {i}; b{i}(); }} "))
        .collect::<String>();
    let source = format!(
        "use std::sync::Mutex; struct S {{ n: u32 }} fn f({params}, m: &Mutex<i32>, s: &mut S) {{ let g = m.lock().unwrap(); {diamonds} hit(); }}"
    );
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#,
    )
    .unwrap();
    // The exhaustive oracle is covered by the smaller families; this test
    // exercises admission over a much larger represented route set.
    traverse::ORACLE.with(|enabled| enabled.set(false));
    let _pool = PoolOverride::new(2_000_000);
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    assert!(
        !result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
        }),
        "{:?}",
        result.diagnostics
    );
    let rows: Vec<_> = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::GuardedPath { value }
                if value.event.target_or_place.as_deref() == Some("hit") =>
            {
                Some(value.as_ref())
            }
            _ => None,
        })
        .collect();
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0].route_count, 1 << 24, "{:#?}", rows[0]);
    assert!(
        !rows[0]
            .open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded),
        "{:#?}",
        rows[0]
    );
}

#[test]
fn guarded_paths_decisions_on_one_binding_never_combine_polarities() {
    let result = rust(
        "fn f() { let c: bool = cond(); if c { a1(); } else { a2(); } if c { t1(); } else { t2(); } hit(); }",
        "f",
        "call",
    );
    let rows = rows_for(&result, "hit");
    assert_eq!(rows.len(), 2, "{:?}", result.rows);
    let mut routes: Vec<_> = rows.iter().map(|row| prior_targets(row)).collect();
    routes.sort();
    assert_eq!(
        routes,
        vec![vec!["cond", "a1", "t1"], vec!["cond", "a2", "t2"]]
    );
    assert!(rows.iter().all(|row| row.route_count == 1));
}

#[test]
fn guarded_paths_an_arm_that_leaves_by_try_does_not_stop_the_fold() {
    let result = rust(
        "fn f(c: bool, r: Result<(), ()>) -> Result<(), ()> { if c { r?; } else { other(); } hit(); Ok(()) }",
        "f",
        "call",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.alternatives.len(), 1, "{row:?}");
    assert_eq!(row.route_count, 2);
}

#[test]
fn guarded_paths_a_lock_dropped_inside_one_arm_has_arm_local_held() {
    let result = rust(
        "use std::sync::Mutex; fn f(c: bool, m: &Mutex<i32>) { let g = m.lock().unwrap(); if c { drop(g); } else { work(); } hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert_eq!(row.alternatives.len(), 1, "{row:#?}");
    assert!(row.held.is_empty(), "{row:#?}");
    assert_eq!(row.held_count_range(), (0, 1));
    assert_eq!(
        row.alternatives[0]
            .arms
            .iter()
            .map(|arm| arm.held.len())
            .sum::<usize>(),
        1,
        "{row:#?}"
    );
}

#[test]
fn guarded_paths_sequential_folds_meet_each_binding_independently() {
    let result = rust(
        "use std::sync::Mutex; fn f(a: bool, b: bool, m: &Mutex<i32>, n: &Mutex<i32>) { let g1 = m.lock().unwrap(); let g2 = n.lock().unwrap(); if a { drop(g1); } else { a_work(); } if b { drop(g2); } else { b_work(); } hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 4, "{row:#?}");
    assert_eq!(row.alternatives.len(), 2, "{row:#?}");
    assert!(row.held.is_empty(), "{row:#?}");
    assert_eq!(row.held_count_range(), (0, 2));
}

#[test]
fn guarded_paths_later_common_guard_is_not_owned_by_earlier_fold() {
    let result = rust(
        "use std::sync::Mutex; fn f(c: bool, m: &Mutex<i32>, n: &Mutex<i32>) { let g1 = m.lock().unwrap(); if c { drop(g1); } else { work(); } let g2 = n.lock().unwrap(); hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert_eq!(row.held_count_range(), (1, 2), "{row:#?}");
    assert_eq!(row.held.len(), 1, "{row:#?}");
    assert_eq!(row.held[0].binding_name.as_deref(), Some("g2"));
    assert_eq!(row.alternatives.len(), 1, "{row:#?}");
    assert_eq!(
        row.alternatives[0]
            .arms
            .iter()
            .flat_map(|arm| &arm.held)
            .filter(|held| held.binding_name.as_deref() == Some("g1"))
            .count(),
        1,
        "{row:#?}"
    );
}

#[test]
fn guarded_paths_common_guard_across_frames_keeps_its_own_binding() {
    let source = "use std::sync::Mutex; fn inner(n: &Mutex<i32>) { let g2 = n.lock().unwrap(); hit(); } fn outer(c: bool, m: &Mutex<i32>, n: &Mutex<i32>) { let g1 = m.lock().unwrap(); if c { drop(g1); } else { work(); } inner(n); }";
    let result = rust_at(source, "outer", "outgoing", "call", 1);
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert_eq!(row.held_count_range(), (1, 2), "{row:#?}");
    assert_eq!(row.held.len(), 1, "{row:#?}");
    assert_eq!(row.held[0].binding_name.as_deref(), Some("g2"));
    assert!(
        row.alternatives
            .iter()
            .flat_map(|alt| &alt.arms)
            .flat_map(|arm| &arm.held)
            .any(|held| held.binding_name.as_deref() == Some("g1")),
        "{row:#?}"
    );
}

#[test]
fn guarded_paths_held_fold_reaches_a_cyclic_join_and_target_after_it() {
    let result = rust(
        "use std::sync::Mutex; fn f(c: bool, repeat: bool, m: &Mutex<i32>) { let g = m.lock().unwrap(); if c { drop(g); } else { work(); } while repeat { inside(); } after(); }",
        "f",
        "call",
    );
    for target in ["inside", "after"] {
        let rows = rows_for(&result, target);
        assert!(!rows.is_empty(), "{target}: {:?}", result.rows);
        assert!(
            rows.iter().map(|row| row.route_count).sum::<u64>() >= 2,
            "{target}: {rows:#?}"
        );
    }
}

#[test]
fn guarded_paths_held_escape_is_open_on_its_own_arm() {
    let result = rust(
        "use std::sync::Mutex; fn f(c: bool, m: &Mutex<i32>) { let g = m.lock().unwrap(); if c { stash(g); } else { work(); } hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert_eq!(row.alternatives.len(), 1, "{row:#?}");
    assert!(row.held.is_empty(), "{row:#?}");
    assert_eq!(row.held_count_range(), (0, 1));
    assert!(!row.complete, "{row:#?}");
    let value = CodeQueryResultValue::GuardedPath {
        value: Box::new(row.clone()),
    };
    for (name, expected) in [("held_count_min", 0), ("held_count_max", 1)] {
        assert!(matches!(
            value.row().field(name).unwrap(),
            Some(super::super::results::CodeQueryRowScalarRef::Integer(actual))
                if actual == expected
        ));
    }
    let held: Vec<_> = row.alternatives[0]
        .arms
        .iter()
        .flat_map(|arm| &arm.held)
        .collect();
    assert!(
        held.iter()
            .any(|value| value.status == GuardedPathHeldStatus::Proven)
    );
    let open = held
        .iter()
        .find(|value| value.status == GuardedPathHeldStatus::Open)
        .expect("one arm reports the escaped guard");
    assert_eq!(
        row.open
            .iter()
            .filter(|frontier| Some(&frontier.detail) == open.detail.as_ref())
            .count(),
        1,
        "{row:#?}"
    );
}

#[test]
fn guarded_paths_disjoint_arm_held_values_have_equal_counts() {
    let result = rust(
        "use std::sync::Mutex; fn f(c: bool, m: &Mutex<i32>, n: &Mutex<i32>) { let g1 = m.lock().unwrap(); let g2 = n.lock().unwrap(); if c { drop(g1); } else { drop(g2); } hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert!(row.held.is_empty(), "{row:#?}");
    assert_eq!(row.held_count_range(), (1, 1), "{row:#?}");
    assert_eq!(row.alternatives.len(), 1, "{row:#?}");
    assert!(
        row.alternatives[0]
            .arms
            .iter()
            .all(|arm| arm.held.len() == 1),
        "{row:#?}"
    );
}

#[test]
fn guarded_paths_sequential_folds_on_one_binding_are_split() {
    let source = "struct Guard; impl Drop for Guard { fn drop(&mut self) {} } impl Guard { fn len(&self) -> i32 { 0 } } struct M; impl M { fn lock(&self) -> Guard { Guard } } fn f(a: bool, b: bool, m: M) { let g = m.lock(); if a { first(g.len()); } else { a_work(); } if b { second(g.len()); } else { b_work(); } hit(); }";
    let result = rust(source, "f", "call");
    let rows = rows_for(&result, "hit");
    assert_eq!(rows.len(), 2, "{rows:#?}");
    assert_eq!(rows.iter().map(|row| row.route_count).sum::<u64>(), 4);
    assert!(rows.iter().all(|row| row.route_count == 2), "{rows:#?}");
}

#[test]
fn guarded_paths_nested_folds_on_one_binding_stay_in_one_family() {
    let result = rust(
        "use std::sync::Mutex; fn f(a: bool, b: bool, m: &Mutex<i32>) { let g = m.lock().unwrap(); if a { if b { drop(g); } else { inner_work(); } } else { outer_work(); } hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 3, "{row:#?}");
    assert_eq!(row.held_count_range(), (0, 1), "{row:#?}");
    assert!(
        row.alternatives
            .iter()
            .any(|entry| entry.arms.iter().any(|arm| !arm.alternatives.is_empty())),
        "{row:#?}"
    );
}

#[test]
fn guarded_paths_held_folds_have_stable_ids_across_memo_and_target_order() {
    let source = "use std::sync::Mutex; fn f(c: bool, m: &Mutex<i32>) { let g = m.lock().unwrap(); if c { drop(g); } else { work(); } t1(); t2(); }";
    let baseline = rust(source, "f", "call");
    for reverse in [false, true] {
        for without_memo in [false, true] {
            traverse::REVERSE_EVENT_ORDER.with(|flag| flag.set(reverse));
            traverse::NO_CROSS_EVENT_MEMO.with(|flag| flag.set(without_memo));
            let compared = rust(source, "f", "call");
            traverse::REVERSE_EVENT_ORDER.with(|flag| flag.set(false));
            traverse::NO_CROSS_EVENT_MEMO.with(|flag| flag.set(false));
            for target in ["t1", "t2"] {
                assert_eq!(
                    rows_with_ids(&compared, target),
                    rows_with_ids(&baseline, target),
                    "{target}: reverse={reverse} without_memo={without_memo}"
                );
                let row = one_row_for(&compared, target);
                assert_eq!(row.route_count, 2, "{row:#?}");
                assert_eq!(row.held_count_range(), (0, 1));
            }
        }
    }
}

/// Rows of one event with their ids, for comparing runs.
fn rows_with_ids(run: &Run, target: &str) -> Vec<(String, u64, usize)> {
    let mut rows: Vec<_> = rows_for(run, target)
        .into_iter()
        .map(|row| (row.path_id.clone(), row.route_count, row.alternatives.len()))
        .collect();
    rows.sort();
    rows
}

#[test]
fn guarded_paths_memoized_arms_do_not_depend_on_which_event_built_them() {
    // The decision on `outer()` has the same arms for `t1` and `t2`, but only
    // `t1` has a later test of `c`, so only `t1` may export the polarity of `c`.
    // `t2` comes first, so its arms are memoized before `t1` asks for them.
    let source = "fn f() { let c: bool = cond(); if outer() { if c { a1(); } else { a2(); } } else { other(); } t2(); if c { t1(); } }";
    let all = rust(source, "f", "call");
    for reverse in [false, true] {
        for without_memo in [false, true] {
            traverse::REVERSE_EVENT_ORDER.with(|flag| flag.set(reverse));
            traverse::NO_CROSS_EVENT_MEMO.with(|flag| flag.set(without_memo));
            let compared = rust(source, "f", "call");
            traverse::REVERSE_EVENT_ORDER.with(|flag| flag.set(false));
            traverse::NO_CROSS_EVENT_MEMO.with(|flag| flag.set(false));
            for target in ["t1", "t2", "a1", "a2", "other"] {
                assert_eq!(
                    rows_with_ids(&compared, target),
                    rows_with_ids(&all, target),
                    "{target}: reverse={reverse} without_memo={without_memo}"
                );
            }
        }
    }
    // `t1` exports the polarity of `c`: the arm that never tests it stays its
    // own family, apart from the arms that set `c`.
    let t1: Vec<_> = rows_for(&all, "t1");
    assert_eq!(
        t1.iter().map(|row| row.route_count).sum::<u64>(),
        2,
        "{t1:?}"
    );
    assert_eq!(t1.len(), 2, "{t1:?}");
    let t2 = one_row_for(&all, "t2");
    assert_eq!(t2.route_count, 3, "{t2:?}");
}

#[test]
fn guarded_paths_an_exceptional_edge_into_a_handler_keeps_its_arms_in_the_family() {
    // The handler is the only join of the decision towards `hit`: the routes
    // that fail inside the `try` meet there, which post-dominance over normal
    // flow alone would not show.
    let source = "class A {\n  void f(boolean c) {\n    try {\n      if (c) { a(); } else { b(); }\n      t();\n    } catch (RuntimeException e) {\n      h();\n      hit();\n    }\n  }\n  void a() {}\n  void b() {}\n  void t() {}\n  void h() {}\n}\n";
    let result = run(
        Language::Java,
        "A.java",
        source,
        r#"(guarded-paths :event call :depth 0 (procedure-of (method :name "f")))"#,
    );
    let rows = rows_for(&result, "hit");
    assert_eq!(
        rows.iter().map(|row| row.route_count).sum::<u64>(),
        4,
        "{rows:?}"
    );
}

#[test]
fn guarded_paths_a_region_with_too_many_arms_is_refused_while_its_arms_are_found() {
    // One decision with 120 arms: the event after it fits only if its arms do.
    let arms = (0..120)
        .map(|i| format!("{i} => arm{i}(),"))
        .collect::<String>();
    let source = format!("fn f(x: i32) {{ first(); match x {{ {arms} _ => other(), }} hit(); }}");
    let complete = rust(&source, "f", "call");
    let hit = one_row_for(&complete, "hit");
    assert_eq!(hit.route_count, 121, "{hit:?}");
    let refused = (60_000..=1_200_000).step_by(20_000).find_map(|bytes| {
        let _pool = PoolOverride::new(bytes);
        let result = rust(&source, "f", "call");
        let anchored = rows_for(&result, "hit")
            .iter()
            .all(|row| opens(row).contains(&GuardedPathOpenKind::BudgetExceeded));
        let kept = rows_for(&result, "first").len() == 1;
        (anchored && kept && !rows_for(&result, "hit").is_empty()).then_some(result)
    });
    let result = refused.expect("a resident limit refuses the arms of the decision");
    let anchor = one_row_for(&result, "hit");
    assert!(anchor.alternatives.is_empty());
    assert_eq!(
        anchor.feasibility,
        GuardedPathFeasibility::RepresentedCfgPath
    );
    assert!(!anchor.complete);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17491: a statement-end temporary Drop blocked an unrelated hammock collapse"
)]
fn guarded_paths_fold_blockers_keep_their_points_on_the_skeleton() {
    // Neither `a` nor `b` is selected for a return query, so the decision is a
    // pure hammock and collapses.
    let source = "fn f(c: bool) { if c { a(); } else { b(); } return; }";
    let free = rust(source, "f", "return");
    let row = one_row_for_return(&free);
    assert_eq!(row.collapsed_branches.len(), 1, "{row:?}");
    // A blocker inside the decision stops both the collapse and the fold, so
    // each route stays its own row.
    traverse::FOLD_BLOCKER_TARGETS.with(|targets| targets.borrow_mut().push("a".to_owned()));
    let blocked = rust(source, "f", "return");
    traverse::FOLD_BLOCKER_TARGETS.with(|targets| targets.borrow_mut().clear());
    assert_eq!(blocked.rows.len(), 2, "{:?}", blocked.rows);
    assert!(
        blocked
            .rows
            .iter()
            .all(|row| row.collapsed_branches.is_empty() && row.alternatives.is_empty()),
        "{:?}",
        blocked.rows
    );
}

#[test]
fn guarded_paths_row_scalars_report_the_fewest_and_most_over_member_routes() {
    // One arm tests one more condition than the other.
    let result = rust(
        "fn f(c: bool, d: bool) { if c { if d { a(); } } else { b(); } hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&result, "hit");
    assert!(!row.alternatives.is_empty(), "{row:?}");
    let scalar = |name: &str| {
        let value = CodeQueryResultValue::GuardedPath {
            value: Box::new(row.clone()),
        };
        match value.row().field(name).unwrap() {
            Some(super::super::results::CodeQueryRowScalarRef::Integer(count)) => count,
            other => panic!("{name}: {other:?}"),
        }
    };
    assert_eq!(scalar("route_count"), row.route_count);
    assert_eq!(scalar("alternatives_count"), row.alternatives_total());
    let (fewest, most) = row.guard_count_range();
    assert!(fewest < most, "{row:?}");
    assert_eq!(scalar("guard_count"), fewest);
    assert_eq!(scalar("guard_count_max"), most);
    let (fewest, most) = row.prior_count_range();
    assert_eq!(scalar("prior_count"), fewest);
    assert_eq!(scalar("prior_count_max"), most);
}

#[test]
fn guarded_paths_a_refused_guard_cache_never_costs_an_event_its_rows() {
    let params = (0..8)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let diamonds = (0..8)
        .map(|i| format!("if c{i} {{ a{i}(); }} else {{ b{i}(); }} "))
        .collect::<String>();
    let source = format!("fn f({params}) {{ {diamonds} hit(); }}");
    let ids = |run: &Run| -> Vec<(String, u64)> {
        let mut ids: Vec<_> = run
            .rows
            .iter()
            .map(|row| (row.path_id.clone(), row.route_count))
            .collect();
        ids.sort();
        ids
    };
    let full = rust(&source, "f", "call");
    assert!(
        full.rows
            .iter()
            .all(|row| !opens(row).contains(&GuardedPathOpenKind::BudgetExceeded))
    );
    // A pool that refuses the guard cache but admits everything the rows need.
    let found = (10..=200usize).rev().map(|step| step * 2_000).any(|bytes| {
        let _pool = PoolOverride::new(bytes);
        traverse::GUARD_CACHE_REFUSALS.with(|count| count.set(0));
        let run = rust(&source, "f", "call");
        let refusals = traverse::GUARD_CACHE_REFUSALS.with(std::cell::Cell::get);
        let anchored = run
            .rows
            .iter()
            .any(|row| opens(row).contains(&GuardedPathOpenKind::BudgetExceeded));
        // A refused optional cache is silent: it neither poisons the query's
        // budget nor leaves a diagnostic, so the run stays complete.
        refusals > 0
            && !anchored
            && ids(&run) == ids(&full)
            && !is_incomplete(&run)
            && !has_code(&run, CodeQueryDiagnosticCode::ExecutionBudgetExhausted)
            && run.rows.iter().all(|row| row.complete)
    });
    assert!(
        found,
        "some pool size drops the cache and still returns every row, with no anchor, complete and silent"
    );
}

#[test]
fn guarded_paths_an_earlier_events_cache_never_costs_a_later_event_its_header() {
    let params = (0..8)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let diamonds = (0..8)
        .map(|i| format!("if c{i} {{ a{i}(); }} else {{ b{i}(); }} "))
        .collect::<String>();
    let source = format!("fn f({params}) {{ {diamonds} hit(); }}");
    let ids = |run: &Run| -> Vec<(String, u64)> {
        let mut ids: Vec<_> = run
            .rows
            .iter()
            .map(|row| (row.path_id.clone(), row.route_count))
            .collect();
        ids.sort();
        ids
    };
    let full = rust(&source, "f", "call");
    // A pool where an event's header or scratch is refused until the cache that
    // earlier events filled is released, and nothing else is refused.
    let found = (1..=400usize).rev().map(|step| step * 1_000).any(|bytes| {
        let _pool = PoolOverride::new(bytes);
        traverse::EVENT_ADMISSION_RETRIES.with(|count| count.set(0));
        let run = rust(&source, "f", "call");
        let retried = traverse::EVENT_ADMISSION_RETRIES.with(std::cell::Cell::get) > 0;
        retried
            && !has_code(&run, CodeQueryDiagnosticCode::ExecutionBudgetExhausted)
            && ids(&run) == ids(&full)
    });
    assert!(
        found,
        "some pool size releases the cache for a later event and keeps every row"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15733: review: a path through an exceptional edge was labeled constant_proven"
)]
fn a_path_into_a_handler_depends_on_a_call_throwing() {
    let thrown = run(
        Language::Python,
        "a.py",
        "def f():\n    try:\n        g()\n    except ValueError:\n        hit()\n",
        r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
    );
    let row = one_row_for(&thrown, "hit");
    assert_ne!(
        row.feasibility,
        GuardedPathFeasibility::ConstantProven,
        "{row:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn the_return_proof_is_affirmative_only_for_async_calls() {
    use crate::analyzer::i_analyzer::RustCallReturn;
    let source = "fn plain_never() -> ! { loop {} }\n\
        fn plain_unit() {}\n\
        fn plain_i32() -> i32 { 1 }\n\
        async fn async_never() -> ! { loop {} }\n\
        async fn async_value() -> u32 { 1 }\n\
        struct S;\nimpl S { fn inherent_unit(&self) {} }\n\
        trait Stopper { fn t_halt(&self) -> !; fn t_unit(&self) {} }\n\
        impl Stopper for S { fn t_halt(&self) -> ! { loop {} } }\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let analyzer = workspace.analyzer();
    let _scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
    let answers = |name: &str| -> Vec<RustCallReturn> {
        let units: Vec<_> = analyzer
            .lookup_candidates_by_identifier(name)
            .into_iter()
            .filter(|unit| unit.is_function())
            .collect();
        assert!(!units.is_empty(), "{name}");
        units
            .iter()
            .map(|unit| {
                let (answer, cause) = analyzer
                    .rust_function_never_returns(analyzer, unit)
                    .expect("the Rust analyzer answers");
                assert!(cause.is_none(), "{name}: {cause:?}");
                answer
            })
            .collect()
    };
    assert_eq!(answers("plain_never"), [RustCallReturn::Diverges]);
    assert_eq!(answers("plain_unit"), [RustCallReturn::Unknown]);
    assert_eq!(answers("plain_i32"), [RustCallReturn::Unknown]);
    // An ordinary signature, unit or `i32`, does not show that the body returns
    // (it may loop forever), so it is Unknown, not Returns. Only an `async fn`
    // call, which builds a future, affirmatively returns, `-> !` or not.
    assert_eq!(answers("async_never"), [RustCallReturn::Returns]);
    // An `async fn` with an ordinary output builds a future too.
    assert_eq!(answers("async_value"), [RustCallReturn::Returns]);
    assert_eq!(answers("inherent_unit"), [RustCallReturn::Unknown]);
    // A trait item and its impl member have open runtime targets: neither
    // diverges nor returns, even though both declare `-> !` or have a body.
    assert!(
        answers("t_halt")
            .iter()
            .all(|answer| *answer == RustCallReturn::Unknown),
        "{:?}",
        answers("t_halt")
    );
    assert_eq!(answers("t_unit"), [RustCallReturn::Unknown]);
    // The file-wide index the name filter reads agrees with the per-target
    // proof: its `-> !` functions are the ones the proof calls divergent,
    // plus the async one and both trait members (the declaration and its impl),
    // which only the signature shows.
    let file = crate::analyzer::ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
    let (never, cause) = analyzer
        .rust_never_return_units_in_file(analyzer, &file)
        .expect("the Rust analyzer answers");
    assert!(cause.is_none(), "{cause:?}");
    let mut names: Vec<_> = never
        .iter()
        .map(|unit| unit.identifier().to_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["async_never", "plain_never", "t_halt", "t_halt"],
        "{names:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15733: review: a by-value or &mut self receiver call moved the held value but it still read as held"
)]
fn held_receiver_call_on_the_place_may_move_it() {
    for (body, escaped) in [
        // A by-value `self` method moves the guard.
        ("g.consume();", true),
        ("let _x = g.consume();", true),
        // A `&mut self` method can mem::replace or mem::take the value.
        ("let _x = g.take_inner();", true),
        // Precision cost: nothing proves a shared receiver borrow, so even a
        // `&self` method on the held place reads as possibly moved.
        ("let _n = g.len();", true),
        // A field load alone does not transfer the guard.
        ("let _v = g.field;", false),
    ] {
        let source = format!(
            "struct Guard {{ field: i32 }}
impl Drop for Guard {{ fn drop(&mut self) {{}} }}
impl Guard {{
    fn consume(self) -> i32 {{ 0 }}
    fn take_inner(&mut self) -> i32 {{ std::mem::replace(&mut self.field, 0) }}
    fn len(&self) -> i32 {{ 0 }}
}}
struct M;
impl M {{ fn lock(&self) -> Result<Guard, ()> {{ Err(()) }} }}
fn f(m: M) {{ let g = m.lock().unwrap(); {body} hit(); }}"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert_eq!(
            opens(row).contains(&GuardedPathOpenKind::HeldOwnershipEscaped),
            escaped,
            "{body}: {row:#?}"
        );
        assert_eq!(
            row.held
                .iter()
                .all(|held| held.status != GuardedPathHeldStatus::Proven),
            escaped,
            "{body}: {row:#?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16521: review: an unsafe except prefix can raise and skip a later catch-all"
)]
fn python_except_prefix_must_be_safe_to_evaluate() {
    use crate::analyzer::semantic::SemanticRequest;
    use crate::analyzer::{AnalyzerQueryScope, QueryScope};

    // The row for a multi-clause try is ambiguous because several handlers are
    // reachable, so this pins the language fact the resumption search prunes
    // with: the dispatcher is exhaustive only when every earlier clause's type
    // expression cannot raise.
    let certified = |source: &str| -> bool {
        let project = InlineTestProject::with_language(Language::Python)
            .file("m.py", source)
            .build();
        let file = project.file("m.py");
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Python artifact materialization");
        let artifact = outcome
            .available_value()
            .expect("Python artifact remains available");
        let syntax = crate::structural::search::language_rules::selected_syntax(
            workspace.analyzer(),
            &file,
            source,
        )
        .ok()
        .expect("fixture syntax");
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        let _token = scope.token();
        artifact.procedures().iter().any(|procedure| {
            !crate::analyzer::semantic::exhaustive_handler_dispatchers(
                workspace.analyzer(),
                &file,
                &syntax,
                procedure,
                Language::Python,
            )
            .is_empty()
        })
    };
    let with_prefix = |clause: &str| {
        format!(
            "class UserError(Exception):\n    pass\n\ndef seed():\n    raise ValueError(\"x\")\n\ndef caller():\n    try:\n        seed()\n    {clause}\n        recover()\n    except:\n        fallback()\n\ndef recover():\n    pass\n\ndef fallback():\n    pass\n"
        )
    };

    // An unresolved name raises NameError while the later bare `except:` is
    // still being selected, so the hander is never entered.
    assert!(
        !certified(&with_prefix("except missing_name:")),
        "an unresolved earlier type can raise NameError and skip the catch-all"
    );
    // A user class is a bound name, but matching a non-builtin is not proof
    // that the catch-all is reached (the earlier clause may raise on match).
    assert!(
        !certified(&with_prefix("except UserError:")),
        "a user class is not an unshadowed builtin exception class"
    );
    assert!(
        !certified(&with_prefix("except package.missing_name:")),
        "an attribute path can run user code or raise AttributeError"
    );
    assert!(
        !certified(&with_prefix("except make_type():")),
        "a call can raise while the type expression is evaluated"
    );
    // An unshadowed builtin exception class, alone or in a flat tuple of such
    // names, is bound and valid to match.
    assert!(certified(&with_prefix("except ValueError:")));
    assert!(certified(&with_prefix("except (ValueError, TypeError):")));
    // CPython requires every direct member of the tuple to be an exception
    // class, so a nested tuple raises TypeError while matching.
    assert!(
        !certified(&with_prefix("except ((ValueError,), TypeError):")),
        "a nested tuple raises TypeError while matching"
    );

    // The reviewer's row-level fixture: the dispatcher is not exhaustive, so
    // the exception may skip the bare handler and propagate.
    let source = with_prefix("except missing_name:");
    let run = run(
        Language::Python,
        "m.py",
        &source,
        r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
    );
    let [row] = run.rows.as_slice() else {
        panic!("{:?} {:?}", run.rows, run.diagnostics);
    };
    assert_eq!(row.continuation.kind, GuardedPathContinuationKind::Unknown);
    assert!(!row.continuation.complete, "{:?}", row.continuation);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15732: an exceptional edge in a family row came out constant_proven"
)]
fn guarded_paths_exceptional_edges_in_family_rows_are_not_constant_proven() {
    let query = r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#;
    // The skeleton route enters the handler through an exceptional edge.
    let plain = run(
        Language::JavaScript,
        "a.js",
        "function f() { try { g(); } catch (e) { hit(); } }",
        query,
    );
    let row = one_row_for(&plain, "hit");
    assert_eq!(
        row.feasibility,
        GuardedPathFeasibility::RepresentedCfgPath,
        "{row:#?}"
    );
    // The exceptional edges are on the arms of a folded decision.
    let folded = run(
        Language::JavaScript,
        "a.js",
        "function f(c) { try { if (c) { a(); } else { b(); } g(); } catch (e) { hit(); } }",
        query,
    );
    for row in rows_for(&folded, "hit") {
        assert_eq!(
            row.feasibility,
            GuardedPathFeasibility::RepresentedCfgPath,
            "{row:#?}"
        );
    }
    // An explicit throw always takes its exceptional edge: no choice.
    let thrown = run(
        Language::JavaScript,
        "a.js",
        "function f(e) { try { throw e; } catch (x) { hit(); } }",
        query,
    );
    let row = one_row_for(&thrown, "hit");
    assert_eq!(
        row.feasibility,
        GuardedPathFeasibility::ConstantProven,
        "{row:#?}"
    );
}

#[test]
fn witnessless_guard_before_write_never_held_rule_fails_closed() {
    // A write before a call-free infinite loop has no reachable post-event
    // lifetime witness. #16286 keeps this uncertainty open.
    let source = "struct Guard;\nimpl Drop for Guard { fn drop(&mut self) {} }\nstruct M;\nimpl M { fn lock(&self) -> Guard { Guard } }\nstruct S { n: u32 }\nfn f(m: M, s: &mut S) { let g = m.lock(); s.n = 1; loop {} }\n";
    let run = rust(source, "f", "write");
    assert!(!run.rows.is_empty(), "{:?}", run.diagnostics);
    for row in run.rows {
        let detail = "no post-event lifetime witness";
        assert!(
            row.held.iter().any(|held| {
                held.status == GuardedPathHeldStatus::Open && held.detail.as_deref() == Some(detail)
            }),
            "{row:#?}"
        );
        assert!(
            row.open
                .iter()
                .any(|open| open.kind == GuardedPathOpenKind::SemanticGap && open.detail == detail),
            "{row:#?}"
        );
        let (_, max) = row.held_count_range();
        assert_eq!(max, 0);
        assert!(!row.complete);
        assert!(!(max == 0 && row.complete), "{row:#?}");
    }
}

#[test]
fn guarded_paths_three_way_fold_keeps_region_when_selecting_a_subset() {
    let run = rust(
        "fn f(x: u32) { match x { 0 => a(), 1 => b(), _ => c(), }; hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&run, "hit");
    assert_eq!(row.route_count, 3, "{row:#?}");
    assert!(
        row.alternatives.iter().any(|entry| entry.arms.len() >= 3),
        "{row:#?}"
    );
}

#[test]
fn guarded_paths_nested_fold_keeps_region_when_inlining_a_child() {
    let run = rust(
        "fn f(x: bool, y: bool) { if x { if y { a(); } else { b(); } } else { c(); } hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&run, "hit");
    assert_eq!(row.route_count, 3, "{row:#?}");
    assert!(
        row.alternatives
            .iter()
            .any(|entry| entry.arms.iter().any(|arm| !arm.alternatives.is_empty())),
        "{row:#?}"
    );
}

#[test]
fn guarded_paths_nested_inline_recomputes_raw_held_summary() {
    traverse::RAW_SUMMARY_UPDATES.with(|count| count.set(0));
    let run = rust(
        "struct V; struct M; impl M { fn lock(&self) -> V { V } }\n\
         fn f(x: bool, y: bool, m: &M) { if x { if y { let v = m.lock(); a(); } else { b(); } } else { c(); } hit(); }",
        "f",
        "call",
    );
    let row = one_row_for(&run, "hit");
    assert_eq!(row.route_count, 3, "{row:#?}");
    assert!(
        traverse::RAW_SUMMARY_UPDATES.with(|count| count.get()) > 0,
        "nested inlining must expose the acquisition to the enclosing summary"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16844: guard prewalk rescanned the parent family for every singleton split"
)]
fn guarded_paths_split_prewalks_each_held_group_once() {
    const ARMS: usize = 64;
    let params = (0..ARMS)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let arms = (0..ARMS)
        .map(|i| {
            format!("{i} => {{ let g = m.lock(); if c{i} {{ a(g.len()); }} else {{ b(); }} }}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    let source = format!(
        "struct Guard; impl Drop for Guard {{ fn drop(&mut self) {{}} }} impl Guard {{ fn len(&self) -> i32 {{ 0 }} }} struct M; impl M {{ fn lock(&self) -> Guard {{ Guard }} }} fn f(x: u32, m: &M, {params}) {{ match x {{ {arms}, _ => z(), }}; hit(); }}"
    );
    traverse::families::HELD_PREWALK_GROUPS.with(|count| count.set(0));
    let result = rust(&source, "f", "call");
    let visits = traverse::families::HELD_PREWALK_GROUPS.with(std::cell::Cell::get);
    eprintln!("held prewalk group visits: {visits}");
    let rows = rows_for(&result, "hit");
    assert_eq!(
        rows.iter().map(|row| row.route_count).sum::<u64>(),
        (2 * ARMS + 1) as u64,
        "{rows:#?}"
    );
    assert!(
        visits <= 3 * (ARMS + 1),
        "splits of one family prewalk each distinct group O(1) times in total, \
         not once per split: {visits} group visits for {} arms",
        ARMS + 1
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn an_ordinary_signature_does_not_clear_a_stopped_resolution() {
    // Both globbed `halt` functions are candidates. `b::halt` has an ordinary
    // signature, which does not show that it returns (a body may loop forever),
    // so it must not discard the stop of a truncated resolution.
    let source = "mod a { pub fn halt() -> ! { loop {} } }\n\
        mod b { pub fn halt() { loop {} } }\n\
        use a::*;\nuse b::*;\n\
        fn before() {}\nfn after() {}\n\
        fn f() { before(); halt(); after(); }\n";
    let files = [
        ("src/lib.rs", source),
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ];
    let query = "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))";
    // Complete resolution: nothing is cut and nothing is opened by the proof.
    let complete = run_files(Language::Rust, &files, query);
    one_row_for(&complete, "after");
    // Truncated resolution keeping the ordinary target: crossing stays open.
    super::calls::TARGET_LIMIT.with(|limit| limit.set(1));
    let truncated = run_files(Language::Rust, &files, query);
    super::calls::TARGET_LIMIT.with(|limit| limit.set(8));
    let after = one_row_for(&truncated, "after");
    assert!(!after.complete, "{after:?}");
    assert!(
        after
            .open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded),
        "{:?}",
        after.open
    );
    assert!(
        complete.rows.iter().all(|row| row.complete),
        "{:?}",
        complete.rows
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16521: review: a finally that returns is a second completion of the handler search"
)]
fn a_returning_finally_leaves_the_handler_not_the_only_completion() {
    let java = "class A {\n  void seed() {\n    throw new RuntimeException(\"x\");\n  }\n  void caller(boolean c) {\n    try {\n      try {\n        seed();\n      } finally {\n        if (c) {\n          return;\n        }\n      }\n    } catch (Throwable t) {\n      recover();\n    }\n  }\n  void recover() {}\n}\n";
    let python = "def seed():\n    raise ValueError(\"x\")\n\ndef caller(c):\n    try:\n        try:\n            seed()\n        finally:\n            if c:\n                return\n    except BaseException:\n        recover()\n\ndef recover():\n    pass\n";
    for (language, file, source, query) in [
        (
            Language::Java,
            "A.java",
            java,
            r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (method :name "seed")))"#,
        ),
        (
            Language::Python,
            "m.py",
            python,
            r#"(guarded-paths :direction incoming :event raise :depth 1 (procedure-of (function :name "seed")))"#,
        ),
    ] {
        let run = run(language, file, source, query);
        let [row] = run.rows.as_slice() else {
            panic!("{file}: {:?} {:?}", run.rows, run.diagnostics);
        };
        // The finally can return before the enclosing catch-all handler is
        // entered, so the handler is not the only completion the exception
        // can reach.
        assert_eq!(
            row.continuation.kind,
            GuardedPathContinuationKind::Unknown,
            "{file}: {:?}",
            row.continuation
        );
        assert!(!row.continuation.complete, "{file}: {:?}", row.continuation);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16274: a &mut borrow of a held guard passed to a call left it proven held"
)]
fn mut_borrow_of_a_held_guard_passed_to_a_call_may_move_it() {
    for (body, escaped) in [
        // The callee can mem::replace the guard and drop the old one.
        ("inspect(&mut g);", true),
        // A shared borrow cannot replace the value.
        ("peek(&g);", false),
    ] {
        let source = format!(
            "struct Guard;
impl Drop for Guard {{ fn drop(&mut self) {{}} }}
fn inspect(_t: &mut Guard) {{}}
fn peek(_t: &Guard) {{}}
struct M;
impl M {{ fn lock(&self) -> Result<Guard, ()> {{ Err(()) }} }}
fn f(m: M) {{ let mut g = m.lock().unwrap(); {body} hit(); }}"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert_eq!(
            opens(row).contains(&GuardedPathOpenKind::HeldOwnershipEscaped),
            escaped,
            "{body}: {row:#?}"
        );
        assert_eq!(
            row.held
                .iter()
                .all(|held| held.status != GuardedPathHeldStatus::Proven),
            escaped,
            "{body}: {row:#?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16519: review: raw address of a held guard was treated as shared"
)]
fn raw_address_of_a_held_guard_passed_to_a_call_may_move_it() {
    let mut results = Vec::new();
    for address in ["&raw const g", "&raw mut g"] {
        let source = format!(
            "struct Guard;
impl Drop for Guard {{ fn drop(&mut self) {{}} }}
struct M;
impl M {{ fn lock(&self) -> Guard {{ Guard }} }}
fn opaque(_p: *const Guard) {{}}
fn f(m: M) {{ let mut g = m.lock(); opaque({address}); hit(); }}"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        let status = row
            .held
            .iter()
            .find(|held| held.binding_name.as_deref() == Some("g"))
            .map(|held| held.status);
        results.push((address, status, format!("{row:#?}")));
    }
    assert!(
        results
            .iter()
            .all(|(_, status, _)| *status == Some(GuardedPathHeldStatus::Open)),
        "{results:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16286: a reassigned &mut binding resolved to its first referent and left a replaced guard proven held"
)]
fn reassigned_mut_reference_may_replace_a_held_guard() {
    let mut results = Vec::new();
    for (body, expected_proven) in [
        (
            "let mut r = &mut other; r = &mut g; std::mem::replace(r, Guard);",
            false,
        ),
        ("let mut r = &mut other; r = &mut g; inspect(r);", false),
        ("let r = &mut other; inspect(r);", true),
        ("let mut x = other; x = g; consume(x);", false),
        ("let mut x = other; x = g; x.touch();", false),
    ] {
        let source = format!(
            "struct Guard;
impl Drop for Guard {{ fn drop(&mut self) {{}} }}
impl Guard {{ fn touch(&mut self) {{}} }}
fn inspect(_t: &mut Guard) {{}}
fn consume(_t: Guard) {{}}
struct M;
impl M {{ fn lock(&self) -> Guard {{ Guard }} }}
fn f(m: M) {{ let mut g = m.lock(); let mut other = Guard; {body} hit(); }}"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        let proven = row
            .held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Proven);
        results.push((body, proven, expected_proven, format!("{row:#?}")));
    }
    assert!(
        results
            .iter()
            .all(|(_, actual, expected, _)| actual == expected),
        "{results:#?}"
    );
}

fn reassigned_unrelated_argument_keeps_guard_proven(body: &str) {
    let source = format!(
        "struct Guard;
impl Drop for Guard {{ fn drop(&mut self) {{}} }}
struct M;
impl M {{ fn lock(&self) -> Guard {{ Guard }} }}
fn consume(_n: i32) {{}}
fn peek(_r: &i32) {{}}
fn f(m: M) {{ let g = m.lock(); {body} hit(); }}"
    );
    let run = rust(&source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .any(|held| held.status == GuardedPathHeldStatus::Proven),
        "{body}: {row:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16286: review found a reassigned scalar argument opened an unrelated held guard"
)]
fn reassigned_scalar_argument_keeps_guard_proven() {
    reassigned_unrelated_argument_keeps_guard_proven("let mut n = 0; n = 1; consume(n);");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16286: review found a reassigned shared reference opened an unrelated held guard"
)]
fn reassigned_shared_reference_keeps_guard_proven() {
    reassigned_unrelated_argument_keeps_guard_proven(
        "let a = 0; let b = 1; let mut r = &a; r = &b; peek(r);",
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16286: review found that ambiguous argument flows need an unresolved-source fallback"
)]
fn reassigned_reference_with_unknown_source_stays_open() {
    let source = "struct Guard;
impl Drop for Guard { fn drop(&mut self) {} }
struct M;
impl M { fn lock(&self) -> Guard { Guard } }
fn inspect(_r: &mut Guard) {}
fn f(m: M, unknown: &mut Guard) {
    let g = m.lock();
    let mut other = Guard;
    let mut r = &mut other;
    r = unknown;
    inspect(r);
    hit();
}";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    assert!(
        row.held
            .iter()
            .all(|held| held.status != GuardedPathHeldStatus::Proven),
        "{row:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16519: review: passing a scalar parameter opened an unrelated held guard"
)]
fn scalar_parameter_call_keeps_held_guard_proven() {
    let source = "use std::sync::Mutex;
fn log(_n: i32) {}
fn f(m: &Mutex<i32>, n: i32) {
    let g = m.lock().unwrap();
    log(n);
    hit();
    drop(g);
}";
    let run = rust(source, "f", "call");
    let row = one_row_for(&run, "hit");
    let held = row
        .held
        .iter()
        .find(|held| held.binding_name.as_deref() == Some("g"));
    assert_eq!(
        held.map(|held| held.status),
        Some(GuardedPathHeldStatus::Proven),
        "{row:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16519: review: field and call-result arguments opened unrelated held guards"
)]
fn ordinary_single_source_arguments_keep_guard_proven() {
    let cases = [
        (
            "field",
            "use std::sync::Mutex;
fn log(_n: i32) {}
struct S { count: i32 }
impl S { fn f(&self, m: &Mutex<i32>) {
    let g = m.lock().unwrap(); log(self.count); hit(); drop(g);
} }",
        ),
        (
            "call result",
            "use std::sync::Mutex;
fn log(_n: i32) {}
fn make() -> i32 { 1 }
fn f(m: &Mutex<i32>) {
    let g = m.lock().unwrap(); log(make()); hit(); drop(g);
}",
        ),
    ];
    let mut results = Vec::new();
    for (name, source) in cases {
        let run = if name == "field" {
            run(
                Language::Rust,
                "src/lib.rs",
                source,
                r#"(guarded-paths :event call :depth 0 (procedure-of (method :name "f")))"#,
            )
        } else {
            rust(source, "f", "call")
        };
        let row = one_row_for(&run, "hit");
        let status = row
            .held
            .iter()
            .find(|held| held.binding_name.as_deref() == Some("g"))
            .map(|held| held.status);
        results.push((name, status, format!("{row:#?}")));
    }
    assert!(
        results
            .iter()
            .all(|(_, status, _)| *status == Some(GuardedPathHeldStatus::Proven)),
        "{results:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16519: review: reassigned scalar and shared-reference formals opened unrelated held guards"
)]
fn reassigned_safe_formals_keep_guard_proven() {
    let cases = [
        "use std::sync::Mutex;
fn log(_n: i32) {}
fn f(m: &Mutex<i32>, n: i32) {
    let g = m.lock().unwrap(); let mut v = 0; v = n; log(v); hit(); drop(g);
}",
        "use std::sync::Mutex;
fn peek(_n: &i32) {}
fn f(m: &Mutex<i32>, n: &i32) {
    let g = m.lock().unwrap(); let a = 0; let mut v = &a; v = n; peek(v); hit(); drop(g);
}",
    ];
    for source in cases {
        let run = rust(source, "f", "call");
        let row = one_row_for(&run, "hit");
        assert!(
            row.held
                .iter()
                .any(|held| held.binding_name.as_deref() == Some("g")
                    && held.status == GuardedPathHeldStatus::Proven),
            "{source}: {row:#?}"
        );
    }
}

#[test]
fn ambiguous_mutable_call_in_a_fold_opens_every_tracked_binding() {
    let source = "use std::sync::{Mutex, MutexGuard}; fn inspect(_: &mut MutexGuard<'_, i32>) {} fn f(c: bool, a: &Mutex<i32>, b: &Mutex<i32>, d: &Mutex<i32>) { let mut g1 = a.lock().unwrap(); let mut g2 = b.lock().unwrap(); let mut other = d.lock().unwrap(); if c { let mut r = &mut other; r = &mut g1; inspect(r); } else { work(); } hit(); }";
    let result = rust(source, "f", "call");
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert_eq!(row.alternatives.len(), 1, "{row:#?}");
    assert!(row.held.is_empty(), "{row:#?}");
    let arms = &row.alternatives[0].arms;
    for name in ["g1", "g2", "other"] {
        let outcomes: Vec<_> = arms
            .iter()
            .map(|arm| {
                arm.held
                    .iter()
                    .find(|held| held.binding_name.as_deref() == Some(name))
                    .map(|held| held.status)
            })
            .collect();
        assert!(
            outcomes.contains(&Some(GuardedPathHeldStatus::Open)),
            "{name}: {outcomes:?} {row:#?}"
        );
        assert!(
            outcomes.contains(&Some(GuardedPathHeldStatus::Proven)),
            "{name}: {outcomes:?} {row:#?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16550: a non-shared borrow of a reference binding was not followed to the held referent"
)]
fn non_shared_borrow_of_a_reference_binding_may_replace_its_referent() {
    let header = "struct Guard;
impl Drop for Guard { fn drop(&mut self) {} }
struct M;
impl M { fn lock(&self) -> Guard { Guard } }
fn replace(r: &mut &mut Guard) { **r = Guard; }
fn replace_deep(r: &mut &mut &mut Guard) { ***r = Guard; }
fn inspect(r: &mut &mut Guard) { **r = Guard; }
fn opaque(_p: *mut &mut Guard) {}
fn opaque_const(_p: *const &mut Guard) {}
";
    let mut results = Vec::new();
    for (name, body) in [
        (
            "mut borrow of a reference binding",
            "let mut r = &mut g; replace(&mut r);",
        ),
        (
            "mut borrow of a reassigned reference binding",
            "let mut other = Guard; let mut r = &mut other; r = &mut g; inspect(&mut r);",
        ),
        (
            "mut borrow of a reference chain",
            "let mut q = &mut g; let mut r = &mut q; replace_deep(&mut r);",
        ),
        (
            "raw mut address of a reference binding",
            "let mut alias = &mut g; opaque(&raw mut alias);",
        ),
        (
            "raw const address of a reference binding",
            "let mut alias = &mut g; opaque_const(&raw const alias);",
        ),
        (
            "mut borrow of a reference of unknown provenance",
            "let mut r = unknown; replace(&mut r);",
        ),
        (
            "mut borrow of a reference parameter",
            "replace(&mut unknown);",
        ),
    ] {
        let source = format!(
            "{header}fn f(m: M, mut unknown: &mut Guard) {{ let mut g = m.lock(); {body} hit(); }}"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        let held = row
            .held
            .iter()
            .find(|held| held.binding_name.as_deref() == Some("g"));
        results.push((name, held.map(|held| held.status), format!("{row:#?}")));
    }
    assert!(
        results
            .iter()
            .all(|(_, status, _)| *status == Some(GuardedPathHeldStatus::Open)),
        "{results:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16550: following a borrowed reference must not widen the plain-value precision of #16519"
)]
fn non_shared_borrow_of_a_plain_value_keeps_guard_proven() {
    let header = "struct Guard;
impl Drop for Guard { fn drop(&mut self) {} }
struct M;
impl M { fn lock(&self) -> Guard { Guard } }
fn inspect(_r: &mut &mut Guard) {}
fn bump(_n: &mut i32) {}
";
    let mut results = Vec::new();
    for (name, body) in [
        ("integer local", "let mut n = 0; bump(&mut n);"),
        (
            "reference to an unrelated local",
            "let mut other = Guard; let mut r = &mut other; inspect(&mut r);",
        ),
    ] {
        let source =
            format!("{header}fn f(m: M) {{ let mut g = m.lock(); {body} hit(); drop(g); }}");
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        let held = row
            .held
            .iter()
            .find(|held| held.binding_name.as_deref() == Some("g"));
        results.push((name, held.map(|held| held.status), format!("{row:#?}")));
    }
    assert!(
        results
            .iter()
            .all(|(_, status, _)| *status == Some(GuardedPathHeldStatus::Proven)),
        "{results:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16550: review: a later definition and a non-reference formal were followed as possible references"
)]
fn definitions_reaching_the_call_keep_guard_proven() {
    let header = "struct Guard;
impl Drop for Guard { fn drop(&mut self) {} }
struct M;
impl M { fn lock(&self) -> Guard { Guard } }
fn inspect(_r: &mut &mut Guard) {}
fn bump(_n: &mut i32) {}
";
    let mut results = Vec::new();
    for (name, parameters, body) in [
        (
            "assignment after the event",
            "m: M",
            "let mut other = Guard; let mut r = &mut other; inspect(&mut r); hit(); r = &mut g; drop(g);",
        ),
        (
            "borrow after the event",
            "m: M",
            "let mut other = Guard; let mut r = &mut other; inspect(&mut r); hit(); inspect(&mut r); drop(g);",
        ),
        (
            "integer parameter",
            "m: M, mut n: i32",
            "bump(&mut n); hit(); drop(g);",
        ),
    ] {
        let source = format!("{header}fn f({parameters}) {{ let mut g = m.lock(); {body} }}");
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        let held = row
            .held
            .iter()
            .find(|held| held.binding_name.as_deref() == Some("g"));
        results.push((name, held.map(|held| held.status), format!("{row:#?}")));
    }
    assert!(
        results
            .iter()
            .all(|(_, status, _)| *status == Some(GuardedPathHeldStatus::Proven)),
        "{results:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16550: review: a copied raw pointer was resolved at the call instead of at the copy"
)]
fn copied_reference_binding_uses_the_read_point() {
    let header = "struct Guard;
impl Drop for Guard { fn drop(&mut self) {} }
struct M;
impl M { fn lock(&self) -> Guard { Guard } }
fn opaque(_p: &mut *mut Guard) {}
";
    let mut results = Vec::new();
    for (name, body, expected) in [
        (
            "copy read before the held address is taken",
            "let mut p = &raw mut g; let mut q = p; p = &raw mut other; opaque(&mut q);",
            GuardedPathHeldStatus::Open,
        ),
        (
            "copy read before an unrelated address is taken",
            "let mut p = &raw mut other; let mut q = p; p = &raw mut g; opaque(&mut q);",
            GuardedPathHeldStatus::Proven,
        ),
    ] {
        let source = format!(
            "{header}fn f(m: M) {{ let mut g = m.lock(); let mut other = Guard; {body} hit(); drop(g); }}"
        );
        let run = rust(&source, "f", "call");
        let row = one_row_for(&run, "hit");
        let held = row
            .held
            .iter()
            .find(|held| held.binding_name.as_deref() == Some("g"));
        results.push((
            name,
            held.map(|held| held.status),
            expected,
            format!("{row:#?}"),
        ));
    }
    assert!(
        results
            .iter()
            .all(|(_, status, expected, _)| *status == Some(*expected)),
        "{results:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: a path past panic!() was reported complete and constant_proven"
)]
fn a_path_past_a_diverging_std_macro_is_cut() {
    for diverging in ["panic!()", "unreachable!()", "todo!()", "unimplemented!()"] {
        let source = format!("fn f() {{\n    {diverging};\n    hit();\n}}\n");
        let run = rust(&source, "f", "call");
        assert!(
            rows_for(&run, "hit").is_empty(),
            "{diverging}: {:?}",
            run.rows
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15732: a diverging macro inside a folded arm left the family complete"
)]
fn a_diverging_macro_on_an_arm_is_cut_from_the_family() {
    let run = rust(
        "fn f(c: bool) { if c { panic!(); } return; }",
        "f",
        "return",
    );
    let row = one_row_for_return(&run);
    assert_eq!(row.route_count, 1, "{row:#?}");
    assert!(
        row.guards
            .iter()
            .any(|guard| guard.normalized.as_deref() == Some("c") && guard.polarity == Some(false)),
        "{row:#?}"
    );

    // The inner diverging route stays cut even when families are reused for a later event.
    let nested = "fn f(c: bool, d: bool) { if c { if d { panic!(); } else { a(); } } else { b(); } one(); two(); }";
    for without_memo in [false, true] {
        traverse::NO_CROSS_EVENT_MEMO.with(|flag| flag.set(without_memo));
        let run = rust(nested, "f", "call");
        traverse::NO_CROSS_EVENT_MEMO.with(|flag| flag.set(false));
        for target in ["one", "two"] {
            let rows = rows_for(&run, target);
            assert_eq!(
                rows.iter().map(|row| row.route_count).sum::<u64>(),
                2,
                "{target}: {rows:#?}"
            );
            assert!(
                rows.iter().all(|row| row
                    .prior
                    .iter()
                    .all(|event| event.target_or_place.as_deref() != Some("panic!"))),
                "{target}: {rows:#?}"
            );
        }
    }
}

#[test]
fn witnessless_guard_survives_a_held_neutral_fold() {
    // The arms contain no facts about `g`: both members have the same Open
    // held entry, evaluated on the family skeleton after the common join.
    let source = "struct Guard; impl Drop for Guard { fn drop(&mut self) {} }\n\
        struct M; impl M { fn lock(&self) -> Guard { Guard } }\n\
        struct S { n: u32 }\n\
        fn f(c: bool, m: M, s: &mut S) { let g = m.lock(); if c { a(); } else { b(); } s.n = 1; loop {} }";
    let run = rust(source, "f", "write");
    let row = run
        .rows
        .iter()
        .find(|row| row.route_count == 2)
        .expect("folded family");
    assert!(!row.complete, "{row:#?}");
    assert!(
        row.held.iter().any(|held| {
            held.status == GuardedPathHeldStatus::Open
                && held.detail.as_deref() == Some("no post-event lifetime witness")
        }),
        "{row:#?}"
    );
    assert!(
        row.open.iter().any(|open| {
            open.kind == GuardedPathOpenKind::SemanticGap
                && open.detail == "no post-event lifetime witness"
        }),
        "{row:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: a guard held at the event with no post-event lifetime witness was omitted, leaving the row complete"
)]
fn a_held_guard_without_a_post_event_witness_stays_open() {
    // A write followed by a loop that never exits and calls nothing: no later
    // read, scope end, drop or unwind cleanup of the guard is reachable from
    // the event, yet the guard is held there.
    let source = "struct Guard;\nimpl Drop for Guard {\n    fn drop(&mut self) {}\n}\nstruct M;\nimpl M {\n    fn lock(&self) -> Guard { Guard }\n}\nstruct S {\n    n: u32,\n}\nfn f(m: M, s: &mut S) {\n    let g = m.lock();\n    s.n = 1;\n    loop {}\n}\n";
    let run = rust(source, "f", "write");
    let rows = &run.rows;
    assert!(!rows.is_empty(), "{:?}", run.diagnostics);
    for row in rows {
        assert!(!row.complete, "{row:#?}");
        assert!(
            row.held
                .iter()
                .any(|held| held.status == GuardedPathHeldStatus::Open),
            "{:?}",
            row.held
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16704: a discarded split generation kept its parent's resident charge until the family finished emitting"
)]
fn guarded_paths_split_generations_refund_their_replaced_views() {
    let header = "struct Guard;\nimpl Drop for Guard { fn drop(&mut self) {} }\nimpl Guard { fn len(&self) -> i32 { 0 } }\nstruct M;\nimpl M { fn lock(&self) -> Guard { Guard } }\n";
    let params = (0..6)
        .map(|i| format!("a{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let body = (0..6)
        .map(|i| format!("if a{i} {{ u{i}(g.len()); }} else {{ w{i}(); }} "))
        .collect::<String>();
    let source = format!("{header}fn f({params}, m: M) {{ let g = m.lock(); {body} hit(); }}");
    let query = r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#;
    let _pool = PoolOverride::new(2_200_000);
    let run = run(Language::Rust, "src/lib.rs", &source, query);
    let rows: Vec<_> = rows_for(&run, "hit");
    assert_eq!(rows.len(), 32, "{:?}", run.diagnostics);
    assert!(
        rows.iter()
            .all(|row| !opens(row).contains(&GuardedPathOpenKind::BudgetExceeded)),
        "{rows:#?}"
    );
    assert_eq!(rows.iter().map(|row| row.route_count).sum::<u64>(), 64);
    assert!(
        !has_code(&run, CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        run.diagnostics
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16704: admit_representative reserved fold_measure^2 bytes over sibling folds that never share a route"
)]
fn guarded_paths_sibling_folds_bound_the_representative_by_its_route() {
    let params = (0..100)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let diamonds = (0..100)
        .map(|i| format!("if c{i} {{ s.n = {i}; a{i}(); }} else {{ s.n = {i}; b{i}(); }} "))
        .collect::<String>();
    let source = format!(
        "use std::sync::Mutex; struct S {{ n: u32 }} fn f({params}, m: &Mutex<i32>, s: &mut S) {{ let g = m.lock().unwrap(); {diamonds} hit(); }}"
    );
    let query = r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#;
    // #17410's statement-end cleanup facts add about 190 KB to this
    // 100-diamond view; the ceiling still proves the fold admission is
    // route-bounded rather than fold-measure-squared.
    let _pool = PoolOverride::new(7_000_000);
    let run = run(Language::Rust, "src/lib.rs", &source, query);
    let rows: Vec<_> = rows_for(&run, "hit");
    assert_eq!(rows.len(), 1, "{:?}", run.diagnostics);
    let row = rows[0];
    assert_eq!(row.route_count, u64::MAX, "{row:#?}");
    assert_eq!(row.alternatives.len(), 100, "{row:#?}");
    assert!(!opens(row).contains(&GuardedPathOpenKind::BudgetExceeded));
    assert!(
        !has_code(&run, CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        run.diagnostics
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn a_continuation_walk_that_reaches_a_proven_call_cut_diverges() {
    // `observe()`'s walk reaches `stop()`, whose normal edge the view cut
    // because stop is proven `-> !`; the walk must say it diverges, not that it
    // falls through.
    let source = "fn stop() -> ! { loop {} }\n\
        fn observe() {}\n\
        fn call_form() { observe(); stop(); }\n";
    let files = [
        ("src/lib.rs", source),
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ];
    let query =
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"call_form\")))";
    let run = run_files(Language::Rust, &files, query);
    let observe = one_row_for(&run, "observe");
    assert_eq!(
        observe.continuation.kind,
        GuardedPathContinuationKind::Diverges,
        "{:?}",
        observe.continuation
    );
    assert!(observe.continuation.complete);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: review: a never-return call through a re-export alias was not cut"
)]
fn a_never_return_call_through_a_reexport_alias_is_cut() {
    // The call names `renamed_halt`, which no workspace function declares; the
    // name is bound by a `pub use ... as ...` in another file. The name gate
    // admits the qualified calls through the caller's module names and the
    // bare call through the caller's own import, then exact resolution follows
    // the re-export chain, including a chain of two re-exports, so the
    // continuation is cut.
    let files = [
        (
            "src/lib.rs",
            "mod chained;\nmod reexports;\nmod stops;\n\
             mod facade { pub use crate::stops::halt as renamed_halt; }\n\
             mod outer { pub mod facade { pub use crate::stops::halt as renamed_halt; } }\n\
             use crate::reexports as imported_facade;\n\
             use crate::reexports::renamed_halt as imported_halt;\n\
             fn before() {}\nfn after() {}\n\
             fn direct() { before(); reexports::renamed_halt(); after(); }\n\
             fn imported() { before(); imported_halt(); after(); }\n\
             fn chained() { before(); chained::chained_halt(); after(); }\n\
             fn nested() { before(); outer::facade::renamed_halt(); after(); }\n\
             fn declared_module() { before(); facade::renamed_halt(); after(); }\n\
             fn imported_module() { before(); imported_facade::renamed_halt(); after(); }\n",
        ),
        (
            "src/reexports.rs",
            "pub use crate::stops::halt as renamed_halt;\n",
        ),
        (
            "src/chained.rs",
            "pub use crate::reexports::renamed_halt as chained_halt;\n",
        ),
        ("src/stops.rs", "pub fn halt() -> ! { loop {} }\n"),
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ];
    for function in [
        "direct",
        "imported",
        "chained",
        "nested",
        "declared_module",
        "imported_module",
    ] {
        let run = run_files(
            Language::Rust,
            &files,
            &format!(
                "(guarded-paths :event call :depth 0 (procedure-of (function :name \"{function}\")))"
            ),
        );
        assert!(
            rows_for(&run, "after").is_empty(),
            "{function}: {:?}",
            run.rows
        );
        assert_eq!(rows_for(&run, "before").len(), 1, "{function}");
        assert!(
            run.rows.iter().all(|row| row.complete),
            "{function}: {:?}",
            run.rows
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: a qualified trait call skipped the never-return name check"
)]
fn a_qualified_trait_call_reaches_the_name_check() {
    // The callee path starts with a `bracketed_type`, which is not a plain
    // module chain. The terminal name must still reach the name check and
    // exact resolution rather than being skipped. The inherent form has a
    // closed `-> !` target and is cut. The trait form's impl is deliberately
    // Unknown under the proof's trait-member rule, so it only asserts
    // admission, never that the resolver's chosen target diverges.
    let inherent_source = "struct Halter;\n\
        impl Halter { fn halt() -> ! { loop {} } }\n\
        fn before() {}\n\
        fn after() {}\n\
        fn inherent() { before(); <Halter>::halt(); after(); }\n";
    let inherent = rust(inherent_source, "inherent", "call");
    assert!(
        rows_for(&inherent, "after").is_empty(),
        "the qualified inherent call was not cut: {:?}",
        inherent.rows
    );
    assert_eq!(rows_for(&inherent, "before").len(), 1);
    assert!(
        inherent.rows.iter().all(|row| row.complete),
        "{:?}",
        inherent.rows
    );
    let trait_source = "trait Stop { fn halt(&self) -> !; }\n\
        struct Halter;\n\
        impl Stop for Halter { fn halt(&self) -> ! { loop {} } }\n\
        fn before() {}\n\
        fn after() {}\n\
        fn trait_call(h: &Halter) { before(); <Halter as Stop>::halt(h); after(); }\n";
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    let trait_call = rust(trait_source, "trait_call", "call");
    assert_eq!(
        super::calls::LOOKUP_SPANS.with(std::cell::Cell::get),
        1,
        "the qualified trait call did not reach exact resolution"
    );
    assert_eq!(rows_for(&trait_call, "before").len(), 1);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: workspace-qualified calls bypassed the never-return name gate"
)]
fn workspace_qualified_calls_require_a_reexport() {
    // `crate::helpers::log` names a function the module declares directly, so
    // the module's imports never bind the terminal name and the ordinary calls
    // must stay out of exact resolution. `service::log` sits behind a private
    // prelude glob, which is not a re-export. `crate::facade::renamed_halt`
    // names a re-export of a `-> !` function, so that call is admitted and cut.
    let files = [
        (
            "src/lib.rs",
            "mod facade;\nmod helpers;\nmod service;\nmod stops;\n\
             use crate::helpers::*;\n\
             fn before() {}\nfn after() {}\nfn helpers() {}\n\
             fn normal() {\n\
                 before();\n\
                 crate::helpers::log();\n\
                 crate::helpers::log();\n\
                 crate::helpers::log();\n\
                 after();\n\
             }\n\
             fn private_use() {\n\
                 before();\n\
                 service::log();\n\
                 service::log();\n\
                 after();\n\
             }\n\
             fn bare_glob_conflict() { before(); helpers(); after(); }\n\
             fn reexported() { before(); crate::facade::renamed_halt(); after(); }\n",
        ),
        (
            "src/helpers.rs",
            "pub fn log() {}\nmod tests { use super::*; }\n",
        ),
        (
            "src/service.rs",
            "use crate::helpers::*;\npub fn log() {}\n",
        ),
        (
            "src/facade.rs",
            "pub use crate::stops::halt as renamed_halt;\n",
        ),
        ("src/stops.rs", "pub fn halt() -> ! { loop {} }\n"),
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ];
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    let normal = run_files(
        Language::Rust,
        &files,
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"normal\")))",
    );
    assert_eq!(
        super::calls::LOOKUP_BATCHES.with(std::cell::Cell::get),
        0,
        "ordinary module-qualified calls reached exact resolution: {:?}",
        normal.rows
    );
    assert_eq!(super::calls::LOOKUP_SPANS.with(std::cell::Cell::get), 0);
    assert_eq!(rows_for(&normal, "after").len(), 1);
    assert!(
        normal.rows.iter().all(|row| row.complete),
        "{:?}",
        normal.rows
    );
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    let private_use = run_files(
        Language::Rust,
        &files,
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"private_use\")))",
    );
    assert_eq!(
        super::calls::LOOKUP_BATCHES.with(std::cell::Cell::get),
        0,
        "a private prelude glob admitted ordinary service::log calls: {:?}",
        private_use.rows
    );
    assert_eq!(super::calls::LOOKUP_SPANS.with(std::cell::Cell::get), 0);
    assert_eq!(rows_for(&private_use, "after").len(), 1);
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    let bare_glob = run_files(
        Language::Rust,
        &files,
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"bare_glob_conflict\")))",
    );
    assert_eq!(
        super::calls::LOOKUP_SPANS.with(std::cell::Cell::get),
        0,
        "a glob import's path tail admitted a bare local call: {:?}",
        bare_glob.rows
    );
    assert_eq!(rows_for(&bare_glob, "after").len(), 1);
    let reexported = run_files(
        Language::Rust,
        &files,
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"reexported\")))",
    );
    assert!(
        rows_for(&reexported, "after").is_empty(),
        "the module re-export was not cut: {:?}",
        reexported.rows
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: std-qualified calls ran module discovery before the call budget"
)]
fn std_qualified_calls_run_no_module_discovery() {
    // None of these qualifiers can name a workspace module: `String` and
    // `Vec` are prelude types, `std` is an external root, and `HashMap` is an
    // import whose target is rooted at `std`. Discovery must not run at all.
    let source = "use std::collections::HashMap;\n\
        fn f() {\n\
            let _ = String::from(\"x\");\n\
            let _ = Vec::<i32>::new();\n\
            let _ = std::sync::Arc::new(1);\n\
            let _ = HashMap::<i32, i32>::new();\n\
        }\n";
    super::calls::MODULE_DISCOVERIES.with(|count| count.set(0));
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    super::calls::DECLARATION_FILES_READ.with(|count| count.set(0));
    super::calls::DECLARATION_NAME_LOOKUPS.with(|count| count.set(0));
    let run = rust(source, "f", "call");
    assert_eq!(
        super::calls::MODULE_DISCOVERIES.with(std::cell::Cell::get),
        0,
        "a non-module qualifier ran module discovery: {:?}",
        run.rows
    );
    assert_eq!(super::calls::LOOKUP_BATCHES.with(std::cell::Cell::get), 0);
    assert_eq!(super::calls::LOOKUP_SPANS.with(std::cell::Cell::get), 0);
    // `String`, `Vec` and the imported `HashMap` use the name-keyed lookup;
    // no whole declaration set is materialized.
    assert_eq!(
        super::calls::DECLARATION_FILES_READ.with(std::cell::Cell::get),
        0
    );
    assert!(
        super::calls::DECLARATION_NAME_LOOKUPS.with(std::cell::Cell::get) > 0,
        "the non-std qualifiers did not use the name-keyed lookup"
    );
    assert!(!run.rows.is_empty());
    assert!(run.rows.iter().all(|row| row.complete), "{:?}", run.rows);
    // External roots are rejected before any declaration lookup.
    super::calls::MODULE_DISCOVERIES.with(|count| count.set(0));
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    super::calls::DECLARATION_FILES_READ.with(|count| count.set(0));
    super::calls::DECLARATION_NAME_LOOKUPS.with(|count| count.set(0));
    let external = rust(
        "fn e() {\n\
             std::process::exit(1);\n\
             let _ = std::sync::Arc::new(1);\n\
             let _ = core::mem::size_of::<u8>();\n\
         }\n",
        "e",
        "call",
    );
    assert_eq!(
        super::calls::MODULE_DISCOVERIES.with(std::cell::Cell::get),
        0
    );
    assert_eq!(
        super::calls::DECLARATION_FILES_READ.with(std::cell::Cell::get),
        0
    );
    assert_eq!(
        super::calls::DECLARATION_NAME_LOOKUPS.with(std::cell::Cell::get),
        0,
        "an external root reached the declaration lookup: {:?}",
        external.rows
    );
    assert_eq!(super::calls::LOOKUP_BATCHES.with(std::cell::Cell::get), 0);
    assert_eq!(super::calls::LOOKUP_SPANS.with(std::cell::Cell::get), 0);
    // A bare call and a receiver call have no module qualifier, so they must
    // not enumerate the caller's declarations either.
    super::calls::DECLARATION_FILES_READ.with(|count| count.set(0));
    super::calls::DECLARATION_NAME_LOOKUPS.with(|count| count.set(0));
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    let bare = rust(
        "struct S;\nimpl S { fn len(&self) {} }\nfn helper() {}\n\
         fn g() { helper(); let s = S; s.len(); }\n",
        "g",
        "call",
    );
    assert_eq!(
        super::calls::DECLARATION_FILES_READ.with(std::cell::Cell::get),
        0,
        "a bare or receiver call enumerated the caller's declarations: {:?}",
        bare.rows
    );
    assert_eq!(
        super::calls::DECLARATION_NAME_LOOKUPS.with(std::cell::Cell::get),
        0,
        "a bare or receiver call reached the declaration lookup: {:?}",
        bare.rows
    );
    assert_eq!(super::calls::LOOKUP_BATCHES.with(std::cell::Cell::get), 0);
    assert_eq!(super::calls::LOOKUP_SPANS.with(std::cell::Cell::get), 0);
    assert!(!bare.rows.is_empty());
    assert!(bare.rows.iter().all(|row| row.complete), "{:?}", bare.rows);
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#16000: a name-gate miss loaded every file's imports")]
fn a_name_gate_miss_reads_only_the_callers_imports() {
    // The fixture has three Rust files; only the caller's may have its imports
    // read to decide admission. `std::process::exit` is a name-gate miss whose
    // first path segment is an external root, so it is rejected before
    // workspace reads and exact resolution never runs.
    let files = [
        (
            "src/lib.rs",
            "mod alpha;\nmod beta;\nfn f() { std::process::exit(1); }\n",
        ),
        (
            "src/alpha.rs",
            "use crate::beta::helper as alpha_helper;\npub fn caller() { alpha_helper(); }\n",
        ),
        ("src/beta.rs", "pub fn helper() {}\n"),
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ];
    super::calls::IMPORT_FILES_LOADED.with(|count| count.set(0));
    super::calls::LOOKUP_BATCHES.with(|count| count.set(0));
    super::calls::LOOKUP_SPANS.with(|count| count.set(0));
    let run = run_files(
        Language::Rust,
        &files,
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))",
    );
    assert_eq!(
        super::calls::IMPORT_FILES_LOADED.with(std::cell::Cell::get),
        1,
        "the gate read imports for more than the caller's file"
    );
    assert_eq!(
        super::calls::LOOKUP_BATCHES.with(std::cell::Cell::get),
        0,
        "an external qualified call reached exact resolution"
    );
    assert_eq!(super::calls::LOOKUP_SPANS.with(std::cell::Cell::get), 0);
    assert_eq!(rows_for(&run, "std::process::exit").len(), 1);
    assert!(run.rows.iter().all(|row| row.complete), "{:?}", run.rows);
    assert!(run.diagnostics.is_empty(), "{:?}", run.diagnostics);
}

fn never_return_fixture() -> [(&'static str, &'static str); 2] {
    [
        (
            "src/lib.rs",
            "fn stop() -> ! { loop {} }\nfn before() {}\nfn after() {}\n\
             fn f() { before(); stop(); after(); }\n",
        ),
        (
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
    ]
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16704: every attach_contributions Finish billed its whole subtree again although its children moved into the parent"
)]
fn guarded_paths_nested_alternatives_charge_each_retained_view_once() {
    let params = (0..16)
        .map(|i| format!("a{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut inner = "drop(g);".to_owned();
    for i in (0..16).rev() {
        inner = format!("if a{i} {{ {inner} }} else {{ w{i}(); }}");
    }
    let source = format!(
        "use std::sync::Mutex; fn f({params}, m: &Mutex<i32>) {{ let g = m.lock().unwrap(); {inner} hit(); }}"
    );
    let query = r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#;
    let _pool = PoolOverride::new(2_950_000);
    let run = run(Language::Rust, "src/lib.rs", &source, query);
    let rows: Vec<_> = rows_for(&run, "hit");
    assert_eq!(rows.len(), 1, "{:?}", run.diagnostics);
    let row = rows[0];
    assert_eq!(row.route_count, 17, "{row:#?}");
    assert!(!opens(row).contains(&GuardedPathOpenKind::BudgetExceeded));
    assert!(
        !has_code(&run, CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        run.diagnostics
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16704: a refused split family was lost instead of falling back to the smaller unsplit family"
)]
fn guarded_paths_a_refused_split_family_falls_back_to_the_unsplit_family() {
    let header = "struct Guard;\nimpl Drop for Guard { fn drop(&mut self) {} }\nimpl Guard { fn len(&self) -> i32 { 0 } }\nstruct M;\nimpl M { fn lock(&self) -> Guard { Guard } }\n";
    let params = (0..6)
        .map(|i| format!("a{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let body = (0..6)
        .map(|i| format!("if a{i} {{ u{i}(g.len()); }} else {{ w{i}(); }} "))
        .collect::<String>();
    let source = format!("{header}fn f({params}, m: M) {{ let g = m.lock(); {body} hit(); }}");
    let query = r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#;
    let _pool = PoolOverride::new(1_500_000);
    let run = run(Language::Rust, "src/lib.rs", &source, query);
    let rows: Vec<_> = rows_for(&run, "hit");
    assert_eq!(rows.len(), 1, "{:?}", run.diagnostics);
    let row = rows[0];
    assert_eq!(row.alternatives.len(), 6, "{row:#?}");
    assert_eq!(row.route_count, 1 << 6, "{row:#?}");
    assert!(row.held.is_empty(), "{row:#?}");
    assert!(
        row.alternatives
            .iter()
            .flat_map(|alt| &alt.arms)
            .all(|arm| arm.held.is_empty()),
        "{row:#?}"
    );
    assert!(
        row.open.iter().any(|open| {
            open.kind == GuardedPathOpenKind::BudgetExceeded
                && open.detail.contains("per-route held refinement")
        }),
        "{row:#?}"
    );
    assert!(!row.complete, "{row:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn a_refused_memo_admission_leaves_the_never_return_answer_unchanged() {
    let query = "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))";
    let files = never_return_fixture();
    let kept = run_files(Language::Rust, &files, query);
    super::calls::REFUSE_MEMO.with(|refuse| refuse.set(true));
    let refused = run_files(Language::Rust, &files, query);
    super::calls::REFUSE_MEMO.with(|refuse| refuse.set(false));
    // Same cut, same rows, no budget open and no diagnostic from the memo.
    assert!(rows_for(&refused, "after").is_empty(), "{:?}", refused.rows);
    assert_eq!(kept.rows.len(), refused.rows.len());
    assert!(
        refused.rows.iter().all(|row| row.complete),
        "{:?}",
        refused.rows
    );
    assert_eq!(kept.diagnostics, refused.diagnostics);
    assert!(refused.diagnostics.is_empty(), "{:?}", refused.diagnostics);
    // Nothing is retained when every admission is refused.
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", files[0].1)
        .file("Cargo.toml", files[1].1)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let analyzer = workspace.analyzer();
    let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
    let file = project.file("src/lib.rs");
    let mut names = super::calls::CallNameCache::default();
    let verdict =
        names.may_diverge_for_test(analyzer, scope.token(), &file, "stop", &mut |_, _| false);
    assert!(verdict, "the answer is computed even when nothing is kept");
    assert_eq!(names.retained_entries_for_test(), 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16705: a budget fallback anchor composed into a route_count claim without a route witness"
)]
fn guarded_paths_a_budget_anchor_has_no_route_count_to_predicate_on() {
    let params = (0..5)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(",");
    let branches = (0..2)
        .flat_map(|_| 0..5)
        .map(|i| format!("if c{i} {{ x = {i}; }}"))
        .collect::<String>();
    let source = format!(
        "fn seed() {{ return; }} fn caller({params}) {{ let mut x = 0; loop {{ {branches} seed(); after(); break; }} }}"
    );
    let base = r#"(guarded-paths :direction incoming :event return :depth 1 (procedure-of (function :name "seed")))"#;
    let filtered =
        |predicate: &str| format!(r#"(filter :where ((route_count {predicate})) {base})"#);
    let found = (50_000..=2_000_000)
        .step_by(25_000)
        .find_map(|bytes| {
            let _pool = PoolOverride::new(bytes);
            let unfiltered = run(Language::Rust, "src/lib.rs", &source, base);
            let anchored = unfiltered
                .rows
                .iter()
                .filter(|row| opens(row).contains(&GuardedPathOpenKind::BudgetExceeded))
                .count();
            let composed = unfiltered.diagnostics.iter().any(|(code, text)| {
                *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    && text.contains("composed rows")
            });
            if !composed || anchored == 0 {
                return None;
            }
            let runs: Vec<_> = ["eq 0", "lt 1", "ge 1"]
                .into_iter()
                .map(|predicate| run(Language::Rust, "src/lib.rs", &source, &filtered(predicate)))
                .collect();
            Some((bytes, unfiltered, runs))
        })
        .expect("a resident limit refuses caller composition and keeps anchor rows");
    let (bytes, unfiltered, runs) = found;
    let anchored: Vec<_> = unfiltered
        .rows
        .iter()
        .filter(|row| opens(row).contains(&GuardedPathOpenKind::BudgetExceeded))
        .collect();
    for row in &anchored {
        assert_eq!(row.route_count, 0, "pool {bytes}: {row:#?}");
        let value = CodeQueryResultValue::GuardedPath {
            value: Box::new((*row).clone()),
        };
        assert!(
            value
                .row()
                .field("route_count")
                .expect("route_count is a registered field")
                .is_none(),
            "pool {bytes}: a witness-less anchor projected a route count: {row:#?}"
        );
    }
    for (predicate, run) in ["eq 0", "lt 1", "ge 1"].into_iter().zip(runs) {
        assert!(
            run.rows
                .iter()
                .all(|row| !opens(row).contains(&GuardedPathOpenKind::BudgetExceeded)),
            "pool {bytes}: route_count {predicate} selected a witness-less anchor: {:#?}",
            run.rows
        );
    }
    // A real family still reports and satisfies a positive route count.
    let clean = run(Language::Rust, "src/lib.rs", &source, base);
    let clean_rows: Vec<_> = clean
        .rows
        .iter()
        .filter(|row| !opens(row).contains(&GuardedPathOpenKind::BudgetExceeded))
        .collect();
    assert!(!clean_rows.is_empty(), "{:?}", clean.diagnostics);
    for row in &clean_rows {
        assert!(row.route_count >= 1, "{row:#?}");
        let value = CodeQueryResultValue::GuardedPath {
            value: Box::new((*row).clone()),
        };
        assert!(matches!(
            value.row().field("route_count").expect("route_count field"),
            Some(super::super::results::CodeQueryRowScalarRef::Integer(count)) if count == row.route_count
        ));
    }
    let positive = run(Language::Rust, "src/lib.rs", &source, &filtered("ge 1"));
    assert!(
        !positive.rows.is_empty(),
        "route_count ge 1 selects real families: {:?}",
        positive.diagnostics
    );
    assert!(
        positive.rows.iter().all(
            |row| !opens(row).contains(&GuardedPathOpenKind::BudgetExceeded)
                && row.route_count >= 1
        ),
        "{:#?}",
        positive.rows
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn memo_residency_stays_reserved_across_a_window_reset_and_is_released() {
    let files = never_return_fixture();
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", files[0].1)
        .file("Cargo.toml", files[1].1)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let analyzer = workspace.analyzer();
    let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
    let file = project.file("src/lib.rs");
    let mut semantic = SemanticQueryContext::new(
        &workspace,
        None,
        CodeQuerySemanticLimits {
            max_retained_bytes: 1 << 20,
            ..Default::default()
        },
    );
    let account = super::super::semantic::GuardedPathsResidentAccount::new(&mut semantic);
    let mut names = super::calls::CallNameCache::default();
    let mut memo_bytes = 0usize;
    let verdict = {
        let mut semantic = account.semantic.borrow_mut();
        names.may_diverge_for_test(analyzer, scope.token(), &file, "stop", &mut |_, bytes| {
            let admitted = account.try_admit_using(&mut semantic, bytes);
            if admitted {
                memo_bytes += bytes;
            }
            admitted
        })
    };
    assert!(verdict);
    assert!(memo_bytes > 0 && names.retained_entries_for_test() > 0);
    let reserved = |account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>| {
        account
            .semantic
            .borrow()
            .guarded_paths_retained_bytes_for_test()
    };
    assert_eq!(reserved(&account), memo_bytes);
    // A window reset keeps the memo's residency reserved.
    account.semantic.borrow_mut().release_artifact_window();
    assert_eq!(reserved(&account), memo_bytes);
    // Dropping the memo releases exactly what it was charged.
    drop(names);
    account.release(memo_bytes);
    assert_eq!(reserved(&account), 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16704: representative_scratch bounded one arm instead of one arm of every sequential fold"
)]
fn guarded_paths_the_representative_reservation_covers_every_sequential_arm() {
    let folds = 8;
    let writes = 24;
    let params = (0..folds)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut body = String::new();
    for fold in 0..folds {
        let then = (0..writes)
            .map(|index| format!("s.n = {};", fold * writes + index))
            .collect::<String>();
        let otherwise = (0..writes)
            .map(|index| format!("s.n = {};", 512 + fold * writes + index))
            .collect::<String>();
        body.push_str(&format!(
            "if c{fold} {{ {then} u{fold}(); }} else {{ {otherwise} v{fold}(); }} "
        ));
    }
    let source = format!(
        "use std::sync::Mutex; struct S {{ n: u32 }} fn f({params}, m: &Mutex<i32>, s: &mut S) {{ let g = m.lock().unwrap(); {body} hit(); }}"
    );
    let query = r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#;
    let run = run(Language::Rust, "src/lib.rs", &source, query);
    let rows: Vec<_> = rows_for(&run, "hit");
    assert_eq!(rows.len(), 1, "{:?}", run.diagnostics);
    let row = rows[0];
    assert_eq!(row.route_count, 1 << folds, "{row:#?}");
    assert_eq!(row.alternatives.len(), folds, "{row:#?}");
    assert!(!opens(row).contains(&GuardedPathOpenKind::BudgetExceeded));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
)]
fn the_memo_yields_to_a_required_admission_that_fits_without_it() {
    let query = "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))";
    let files = never_return_fixture();
    let set_ceiling = |bytes: usize| {
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|ceiling| ceiling.set(bytes));
    };
    let complete = |run: &Run| {
        rows_for(run, "after").is_empty()
            && !run.rows.is_empty()
            && run.rows.iter().all(|row| row.complete)
            && run.diagnostics.is_empty()
    };
    // The smallest ceiling at which the query is complete with the memo refused
    // outright: what the required allocations need by themselves. Completeness
    // only grows with the ceiling, so a search finds it.
    super::calls::REFUSE_MEMO.with(|refuse| refuse.set(true));
    let (mut low, mut high) = (16_000usize, 48_000usize);
    set_ceiling(high);
    assert!(complete(&run_files(Language::Rust, &files, query)));
    set_ceiling(low);
    assert!(!complete(&run_files(Language::Rust, &files, query)));
    while low + 512 < high {
        let middle = (low + high) / 2;
        set_ceiling(middle);
        if complete(&run_files(Language::Rust, &files, query)) {
            high = middle;
        } else {
            low = middle;
        }
    }
    super::calls::REFUSE_MEMO.with(|refuse| refuse.set(false));
    // At that ceiling the memo would not fit beside the required allocations.
    // It must yield, and the query stays complete with the cut intact.
    set_ceiling(high);
    super::calls::MEMO_YIELDS.with(|n| n.set(0));
    let run = run_files(Language::Rust, &files, query);
    let yields = super::calls::MEMO_YIELDS.with(std::cell::Cell::get);
    set_ceiling(usize::MAX);
    assert!(
        complete(&run),
        "ceiling {high}: {:?} {:?}",
        run.rows,
        run.diagnostics
    );
    assert!(yields > 0, "ceiling {high}: the memo never had to yield");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16704: the unsplit fallback was admitted while refinement views and scratch were still charged"
)]
fn guarded_paths_the_unsplit_fallback_releases_the_refinement_work() {
    let header = "struct Guard;\nimpl Drop for Guard { fn drop(&mut self) {} }\nimpl Guard { fn len(&self) -> i32 { 0 } }\nstruct M;\nimpl M { fn lock(&self) -> Guard { Guard } }\n";
    let params = (0..6)
        .map(|i| format!("a{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let body = (0..6)
        .map(|i| format!("if a{i} {{ u{i}(g.len()); }} else {{ w{i}(); }} "))
        .collect::<String>();
    let source = format!("{header}fn f({params}, m: M) {{ let g = m.lock(); {body} hit(); }}");
    let query = r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#;
    // The split families and their scratch no longer fit here; the raw family
    // does, but only after the fallback releases that refinement work. With
    // the release disabled this pool returns the budget anchor instead.
    let _pool = PoolOverride::new(1_100_000);
    let run = run(Language::Rust, "src/lib.rs", &source, query);
    let rows: Vec<_> = rows_for(&run, "hit");
    assert_eq!(rows.len(), 1, "{:?}", run.diagnostics);
    let row = rows[0];
    assert_eq!(row.alternatives.len(), 6, "{row:#?}");
    assert_eq!(row.route_count, 1 << 6, "{row:#?}");
    assert!(
        row.open.iter().any(|open| {
            open.kind == GuardedPathOpenKind::BudgetExceeded
                && open.detail.contains("per-route held refinement")
        }),
        "{row:#?}"
    );
    assert!(!row.complete, "{row:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16704: a refused first split returned through `?` instead of the unsplit fallback"
)]
fn guarded_paths_a_refused_first_split_still_emits_the_unsplit_family() {
    let header = "struct Guard;\nimpl Drop for Guard { fn drop(&mut self) {} }\nimpl Guard { fn len(&self) -> i32 { 0 } }\nstruct M;\nimpl M { fn lock(&self) -> Guard { Guard } }\n";
    let params = (0..6)
        .map(|i| format!("a{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let body = (0..6)
        .map(|i| format!("if a{i} {{ u{i}(g.len()); }} else {{ w{i}(); }} "))
        .collect::<String>();
    let source = format!("{header}fn f({params}, m: M) {{ let g = m.lock(); {body} hit(); }}");
    let query = r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#;
    // The first split cannot reserve its seed view here, but the raw family
    // fits once that split work is released.
    let _pool = PoolOverride::new(300_000);
    let run = run(Language::Rust, "src/lib.rs", &source, query);
    let rows: Vec<_> = rows_for(&run, "hit");
    assert_eq!(rows.len(), 1, "{:?}", run.diagnostics);
    let row = rows[0];
    assert_eq!(row.alternatives.len(), 6, "{row:#?}");
    assert_eq!(row.route_count, 1 << 6, "{row:#?}");
    assert!(
        row.open.iter().any(|open| {
            open.kind == GuardedPathOpenKind::BudgetExceeded
                && open.detail.contains("per-route held refinement")
        }),
        "{row:#?}"
    );
    assert!(!row.complete, "{row:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: review: a continuation walk that reached a proven cut dropped the uncertainty it had crossed"
)]
fn a_walk_to_a_proven_cut_keeps_the_uncertainty_it_crossed() {
    let manifest = "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    let query = |function: &str| {
        format!(
            "(guarded-paths :event call :depth 0 (procedure-of (function :name \"{function}\")))"
        )
    };
    // An opaque user macro before a proven `panic!` may itself raise or return.
    let macro_source = "macro_rules! user_macro { () => {} }\n\
        fn observe() {}\n\
        fn f() { observe(); user_macro!(); panic!(); }\n";
    let run = run_files(
        Language::Rust,
        &[("src/lib.rs", macro_source), ("Cargo.toml", manifest)],
        &query("f"),
    );
    let observe = one_row_for(&run, "observe");
    // An unsettled continuation is Unknown, whatever the walk reached.
    assert_eq!(
        observe.continuation.kind,
        GuardedPathContinuationKind::Unknown
    );
    assert!(!observe.continuation.complete, "{:?}", observe.continuation);
    assert!(
        observe
            .continuation
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("unmodeled expansion")),
        "{:?}",
        observe.continuation
    );
    // A call whose never-return check stopped, before a proven `-> !` call.
    let call_source = "mod a { pub fn halt() -> ! { loop {} } }\n\
        mod b { pub fn halt() -> ! { loop {} } }\n\
        use a::*;\nuse b::*;\n\
        fn stop() -> ! { loop {} }\n\
        fn observe() {}\n\
        fn g() { observe(); halt(); stop(); }\n";
    super::calls::TARGET_LIMIT.with(|limit| limit.set(1));
    let run = run_files(
        Language::Rust,
        &[("src/lib.rs", call_source), ("Cargo.toml", manifest)],
        &query("g"),
    );
    super::calls::TARGET_LIMIT.with(|limit| limit.set(8));
    let observe = one_row_for(&run, "observe");
    assert_eq!(
        observe.continuation.kind,
        GuardedPathContinuationKind::Unknown
    );
    assert!(!observe.continuation.complete, "{:?}", observe.continuation);
    assert!(
        observe
            .continuation
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("never-return check")),
        "{:?}",
        observe.continuation
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16704: dropped refined views kept their charge until the event exited"
)]
fn guarded_paths_dropped_refined_views_release_their_charge() {
    let header = "struct Guard;\nimpl Drop for Guard { fn drop(&mut self) {} }\nimpl Guard { fn len(&self) -> i32 { 0 } }\nstruct M;\nimpl M { fn lock(&self) -> Guard { Guard } }\n";
    let params = (0..6)
        .map(|i| format!("a{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let body = (0..6)
        .map(|i| format!("if a{i} {{ u{i}(g.len()); }} else {{ w{i}(); }} "))
        .collect::<String>();
    let source = format!("{header}fn f({params}, m: M) {{ let g = m.lock(); {body} hit(); }}");
    let query = r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#;
    // Every view is rendered and dropped here; without releasing each view's
    // charge as it is dropped, the stale charges force the raw fallback.
    let _pool = PoolOverride::new(1_800_000);
    let run = run(Language::Rust, "src/lib.rs", &source, query);
    let rows: Vec<_> = rows_for(&run, "hit");
    assert_eq!(rows.len(), 32, "{:?}", run.diagnostics);
    assert!(
        rows.iter()
            .all(|row| !opens(row).contains(&GuardedPathOpenKind::BudgetExceeded)),
        "{rows:#?}"
    );
    assert_eq!(rows.iter().map(|row| row.route_count).sum::<u64>(), 64);
    assert!(
        rows.iter().all(|row| row.alternatives.len() == 1),
        "every row stays a refined family: {rows:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16000: review: a memo left charged while the next file window was acquired could starve it"
)]
fn the_memo_keeps_name_answers_and_yields_file_indexes_at_a_file_change() {
    let manifest = "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
    // `f` (in lib.rs) and `g` (in other.rs) both ask about `common`.
    let files = [
        (
            "src/lib.rs",
            "mod other;\nfn common() {}\nfn before() {}\nfn after() {}\n\
             fn f() { before(); other::g(); common(); after(); }\n",
        ),
        ("src/other.rs", "pub fn g() { crate::common(); }\n"),
        ("Cargo.toml", manifest),
    ];
    let query = "(guarded-paths :event call :depth 1 (procedure-of (function :name \"f\")))";
    super::calls::FILE_INDEX_YIELDS.with(|n| n.set(0));
    super::calls::WORKSPACE_SEARCHES.with(|n| n.set(0));
    let run = run_files(Language::Rust, &files, query);
    let index_yields = super::calls::FILE_INDEX_YIELDS.with(std::cell::Cell::get);
    let searches = super::calls::WORKSPACE_SEARCHES.with(std::cell::Cell::get);
    // The per-file indexes gave their residency back at the file change.
    assert!(index_yields > 0, "the per-file indexes stayed charged");
    // The name answers survived it. `f` asks about `before`, `g`, `common` and
    // `after`; `g` then asks about `common` again and finds it in the memo
    // instead of searching the workspace a fifth time.
    assert_eq!(
        searches, 4,
        "name answers were thrown away at the file change"
    );
    // Yielding for room does not change the answer.
    super::calls::REFUSE_MEMO.with(|refuse| refuse.set(true));
    let uncached = run_files(Language::Rust, &files, query);
    super::calls::REFUSE_MEMO.with(|refuse| refuse.set(false));
    assert_eq!(run.rows.len(), uncached.rows.len());
    assert_eq!(run.diagnostics, uncached.diagnostics);
    assert!(!run.rows.is_empty());
}

// A primitive literal index keeps the JS value hammock pure; a non-primitive
// computed key carries an implicit conversion call and is not a pure hammock.
#[test]
fn value_hammock_later_guard_has_two_arms() {
    let result = run(
        Language::JavaScript,
        "src/f.js",
        "function f(t, k) { let v = has(t, k) ? t[0] : 0; if (v !== 0) { if (!v) { hit(); } } }",
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert!(row.collapsed_branches.is_empty(), "{row:#?}");
    assert_eq!(row.alternatives.len(), 1, "{row:#?}");
    let arms = &row.alternatives[0].arms;
    assert_eq!(arms.len(), 2);
    let mut polarities = arms
        .iter()
        .flat_map(|arm| arm.guards.iter().filter_map(|guard| guard.polarity))
        .collect::<Vec<_>>();
    polarities.sort_unstable();
    assert_eq!(polarities, vec![false, true], "{row:#?}");
}

#[test]
fn value_hammock_only_promotes_for_a_skeleton_guard() {
    for (source, expected_alternatives) in [
        (
            "function f(t, k) { let v = has(t, k) ? t[0] : 0; hit(); }",
            0,
        ),
        (
            "function f(t, k, c) { let v = has(t, k) ? t[0] : 0; if (c) { if (v) { foo(); } } else { bar(); } hit(); }",
            0,
        ),
        (
            "function f(c) { if (c) { foo(); } else { bar(); } let v = 0; if (v) { hit(); } }",
            0,
        ),
    ] {
        let result = run(
            Language::JavaScript,
            "src/f.js",
            source,
            "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
        );
        let row = one_row_for(&result, "hit");
        assert_eq!(
            row.alternatives.len(),
            expected_alternatives,
            "{source}: {row:#?}"
        );
        assert!(!row.collapsed_branches.is_empty(), "{source}: {row:#?}");
    }
}

#[test]
fn rust_value_hammock_later_guard_has_two_arms() {
    let result = run(
        Language::Rust,
        "src/lib.rs",
        "fn f(t: &[i32], k: usize) { let v = if has(t, k) { t[k] } else { 0 }; if v != 0 { if v == 1 { hit(); } } }",
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert_eq!(row.alternatives.len(), 1, "{row:#?}");
    assert_eq!(row.alternatives[0].arms.len(), 2, "{row:#?}");
}

#[test]
fn value_hammock_memo_and_target_order_keep_path_ids() {
    let source =
        "function f(t, k) { let v = has(t, k) ? t[0] : 0; before(); if (v !== 0) { t1(); t2(); } }";
    let query = "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))";
    let baseline = run(Language::JavaScript, "src/f.js", source, query);
    for reverse in [false, true] {
        for without_memo in [false, true] {
            traverse::REVERSE_EVENT_ORDER.with(|flag| flag.set(reverse));
            traverse::NO_CROSS_EVENT_MEMO.with(|flag| flag.set(without_memo));
            let compared = run(Language::JavaScript, "src/f.js", source, query);
            traverse::REVERSE_EVENT_ORDER.with(|flag| flag.set(false));
            traverse::NO_CROSS_EVENT_MEMO.with(|flag| flag.set(false));
            for target in ["before", "t1", "t2"] {
                assert_eq!(
                    rows_with_ids(&compared, target),
                    rows_with_ids(&baseline, target),
                    "{target}: reverse={reverse} without_memo={without_memo}"
                );
                let row = one_row_for(&compared, target);
                if target == "before" {
                    assert!(row.alternatives.is_empty(), "{row:#?}");
                } else {
                    assert_eq!(row.route_count, 2, "{row:#?}");
                    assert_eq!(row.alternatives.len(), 1, "{row:#?}");
                }
            }
        }
    }
}

#[test]
fn value_hammock_guard_inside_later_fold_is_not_promoted() {
    let source = "function f(t, k, c, o) { let v = has(t, k) ? t[0] : 0; if (c) { if (v) { o.n = 1; } else { o.n = 2; } } else { o.n = 3; } hit(); }";
    let result = run(
        Language::JavaScript,
        "src/f.js",
        source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.collapsed_branches.len(), 1, "{row:#?}");
    assert!(!row.alternatives.is_empty(), "{row:#?}");
    assert!(
        row.alternatives
            .iter()
            .all(|alt| alt.arms.iter().all(|arm| arm
                .guards
                .iter()
                .all(|guard| guard.normalized.as_deref() != Some("has(t, k)")))),
        "{row:#?}"
    );
}

/// The golden pins every field of the row except its three semantic ids.
/// `procedure_id` and `point_id` hash the JavaScript adapter identity, and
/// `path_id` hashes those two, so every `javascript-adapter.tokens` line rotates
/// all three without changing the row. Each id becomes a placeholder numbered by
/// first appearance, so equal ids stay equal and distinct ids stay distinct.
/// `rows_are_deterministic_across_runs` and
/// `value_hammock_memo_and_target_order_keep_path_ids` pin raw id stability.
#[test]
fn value_hammock_unused_matches_prechange_golden() {
    let result = run(
        Language::JavaScript,
        "src/f.js",
        "function f(t, k) { let v = has(t, k) ? t[0] : 0; hit(); }",
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    let mut row = one_row_for(&result, "hit").clone();
    let mut aliases = std::collections::HashMap::new();
    let mut alias = |id: &mut String| {
        assert!(
            id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "semantic id is not a 64-digit hex digest: {id:?}"
        );
        let next = aliases.len() + 1;
        *id = aliases
            .entry(std::mem::take(id))
            .or_insert_with(|| format!("<id{next}>"))
            .clone();
    };
    alias(&mut row.path_id);
    for id in [
        &mut row.procedure.procedure_id,
        &mut row.entry.procedure_id,
        &mut row.event.point_id,
    ] {
        alias(id.as_mut().expect("JavaScript rows carry semantic ids"));
    }
    let rendered = format!("{}\n", serde_json::to_string_pretty(&row).unwrap());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/structural/search/tests/fixtures/guarded-paths/value-hammock-unused.txt");
    if std::env::var_os("BIFROST_BLESS").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    assert_eq!(rendered, std::fs::read_to_string(path).unwrap());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16753: promotion success kept temporary charges across split families"
)]
fn held_split_promotion_keeps_only_output_charge() {
    traverse::PROMOTED_CHARGES.with(|charges| charges.borrow_mut().clear());
    let source = "use std::sync::Mutex; fn f(a: bool, b: bool, t: &[i32], k: usize, m: &Mutex<i32>) { let v = if has(t, k) { t[k] } else { 0 }; let g = m.lock().unwrap(); if b { drop(g); } else { other3(); } if a { if v != 0 { drop(g); } else { other1(); } } else { other2(); } hit(); }";
    let result = run(
        Language::Rust,
        "src/lib.rs",
        source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    assert!(rows_for(&result, "hit").len() >= 2);
    traverse::PROMOTED_CHARGES.with(|charges| {
        let charges = charges.borrow();
        assert!(!charges.is_empty(), "expected a promoted held family");
        for &(before, after, output) in charges.iter() {
            assert_eq!(after - before, output, "only output remains charged");
        }
    });
}

#[test]
fn value_hammock_uses_skeleton_after_held_splitting() {
    let source = "use std::sync::Mutex; fn f(a: bool, b: bool, t: &[i32], k: usize, m: &Mutex<i32>) { let v = if has(t, k) { t[k] } else { 0 }; let g = m.lock().unwrap(); if b { drop(g); } else { other3(); } if a { if v != 0 { drop(g); } else { other1(); } } else { other2(); } hit(); }";
    let result = run(
        Language::Rust,
        "src/lib.rs",
        source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    let rows = rows_for(&result, "hit");
    assert!(rows.len() >= 2, "{:?}", result.rows);
    let promoted = rows
        .iter()
        .filter(|row| {
            row.guards
                .iter()
                .any(|guard| guard.normalized.as_deref() == Some("v != 0"))
                && row.alternatives.iter().any(|alt| {
                    alt.arms
                        .iter()
                        .flat_map(|arm| &arm.guards)
                        .any(|guard| guard.normalized.as_deref() == Some("has(t, k)"))
                })
        })
        .count();
    assert!(promoted > 0, "{rows:#?}");
    for row in rows.iter().filter(|row| {
        !row.guards
            .iter()
            .any(|guard| guard.normalized.as_deref() == Some("v != 0"))
    }) {
        assert!(
            row.alternatives.iter().all(|alt| alt
                .arms
                .iter()
                .flat_map(|arm| &arm.guards)
                .all(|guard| guard.normalized.as_deref() != Some("has(t, k)"))),
            "{row:#?}"
        );
    }
}

#[test]
fn value_hammock_reaches_guard_through_binding_alias() {
    for (body, expected) in [
        ("let w = v;", 2),
        ("let w = v; w = w;", 2),
        ("let w = v; v = 0;", 2),
        ("let w = v; w = 1;", 1),
    ] {
        let source = format!(
            "function f(t, k) {{ let v = has(t, k) ? t[0] : 0; {body} if (w !== 0) {{ hit(); }} }}"
        );
        let result = run(
            Language::JavaScript,
            "src/f.js",
            &source,
            "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
        );
        let row = one_row_for(&result, "hit");
        assert_eq!(row.route_count, expected, "{body}: {row:#?}");
        assert_eq!(
            row.alternatives.len(),
            usize::from(expected == 2),
            "{body}: {row:#?}"
        );
    }
}

#[test]
fn value_hammock_does_not_cross_immutable_key_inside_later_fold() {
    let source = "struct S { n: i32 } fn f(d: bool, s: &mut S) { let c: bool = cond(); let v = if c { 1 } else { 0 }; if d { if c { s.n = 1; } else { s.n = 2; } } else { s.n = 3; } if v != 0 { hit(); } }";
    let result = run(
        Language::Rust,
        "src/lib.rs",
        source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    let row = one_row_for(&result, "hit");
    assert!(!row.collapsed_branches.is_empty(), "{row:#?}");
    assert!(!row.alternatives.is_empty(), "{row:#?}");
    assert!(
        row.alternatives.iter().all(|alt| alt
            .arms
            .iter()
            .flat_map(|arm| &arm.guards)
            .all(|guard| guard.normalized.as_deref() != Some("c"))),
        "{row:#?}"
    );
}

#[test]
fn value_hammock_overwritten_family_stays_collapsed() {
    let source = "use std::sync::Mutex; fn f(a: bool, b: bool, m: &Mutex<i32>) { let mut v = if cond() { 1 } else { 0 }; let g = m.lock().unwrap(); if b { drop(g); } else { work1(); } if a { drop(g); v = 1; } else { work2(); } if v != 0 { hit(); } }";
    let result = run(
        Language::Rust,
        "src/lib.rs",
        source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    let rows = rows_for(&result, "hit");
    let mut overwrite = 0;
    let mut preserved = 0;
    for row in rows {
        let a = row
            .guards
            .iter()
            .find(|guard| guard.normalized.as_deref() == Some("a"))
            .expect("held split exposes a");
        if a.polarity == Some(true) {
            overwrite += 1;
            assert!(!row.collapsed_branches.is_empty(), "{row:#?}");
        } else {
            preserved += 1;
            assert!(row.collapsed_branches.is_empty(), "{row:#?}");
            assert!(
                row.alternatives.iter().any(|alt| alt
                    .arms
                    .iter()
                    .flat_map(|arm| &arm.guards)
                    .any(|guard| guard.normalized.as_deref() == Some("cond()"))),
                "{row:#?}"
            );
        }
    }
    assert!(overwrite > 0 && preserved > 0, "{overwrite} {preserved}");
}

/// A family of N sequential, call-free conditional assignments that no
/// skeleton guard ever tests still emits its collapsed row. The promotion
/// proof must not scan the whole deferred list for every candidate: before
/// #16614 that overlap scan ran O(N^2) times here. This counts the scan's
/// iterations instead of timing, so the regression does not move with the host.
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16614: deferred value-hammock candidates scanned quadratically"
)]
fn value_hammock_unused_candidates_scan_linearly() {
    const N: usize = 1000;
    let params = (0..N)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(",\n    ");
    let declarations = (0..N)
        .map(|i| format!("let v{i} = if c{i} {{ 1 }} else {{ 0 }};\n    "))
        .collect::<String>();
    let source = format!("fn f(\n    {params}\n) {{\n    {declarations}hit();\n}}");
    traverse::VALUE_OVERLAP_CHECKS.with(|count| count.set(0));
    // The family oracle re-runs the proof for every unpromoted candidate, so
    // disable it to count only the product path.
    let result = run_with_oracle(
        Language::Rust,
        "src/lib.rs",
        &source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
        false,
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.collapsed_branches.len(), N, "{row:#?}");
    assert!(row.alternatives.is_empty(), "{row:#?}");
    let checks = traverse::VALUE_OVERLAP_CHECKS.with(std::cell::Cell::get);
    assert!(
        checks <= N,
        "no candidate reaches a later skeleton guard, so the deferred-list overlap scan must stay linear: {checks} iterations"
    );
}

/// N guards nested along the route to the event, each testing a copy further
/// down an N-link copy chain, plus many guarded skeleton edges on one
/// parameter. Closing every guard binding back through the chain must finalize
/// each binding once, not re-propagate later positions through the same
/// upstream links, and repeated guards on one binding must retain and
/// propagate nothing per guard edge.
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16614: guard-reach seeding re-propagated later positions through the copy chain"
)]
fn value_hammock_guard_reach_propagates_linearly() {
    // Scenario 1: N guards on the route to the event, each testing a further
    // copy down an N-link copy chain. Latest-first finalization makes each link
    // propagate once instead of re-propagating later positions through it.
    const N: usize = 32;
    let copies = (1..=N)
        .map(|i| format!("let v{i} = v{};\n    ", i - 1))
        .collect::<String>();
    let mut guards = String::new();
    for i in 1..=N {
        guards.push_str(&format!("if v{i} != 0 {{\n    "));
    }
    guards.push_str("hit();\n");
    for _ in 1..=N {
        guards.push_str("}\n    ");
    }
    let source = format!(
        "fn f(c: bool) {{\n    let v0 = if c {{ 1 }} else {{ 0 }};\n    {copies}{guards}}}\n"
    );
    traverse::VALUE_GUARD_REACH_EDGES.with(|count| count.set(0));
    traverse::VALUE_GUARD_REACH_ROOTS.with(|count| count.set(0));
    traverse::VALUE_GUARD_REACH_STEPS.with(|count| count.set(0));
    let result = run_with_oracle(
        Language::Rust,
        "src/lib.rs",
        &source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
        false,
    );
    let row = one_row_for(&result, "hit");
    assert!(row.collapsed_branches.is_empty(), "{row:#?}");
    assert!(!row.alternatives.is_empty(), "{row:#?}");
    let steps = traverse::VALUE_GUARD_REACH_STEPS.with(std::cell::Cell::get);
    assert!(
        steps <= N,
        "each copy must propagate once: {steps} steps for {N} guards"
    );

    // Scenario 2: many guarded skeleton edges on one parameter. The latest
    // edge finalizes the binding and every earlier edge is already covered, so
    // nothing is retained or propagated per guard edge.
    const REPEATED: usize = 64;
    let mut repeated = String::new();
    for _ in 0..REPEATED {
        repeated.push_str("if v {\n    ");
    }
    repeated.push_str("hit();\n");
    for _ in 0..REPEATED {
        repeated.push_str("}\n    ");
    }
    let source = format!(
        "fn f(v: bool, c: bool) {{\n    let x = if c {{ 1 }} else {{ 0 }};\n    {repeated}}}\n"
    );
    traverse::VALUE_GUARD_REACH_EDGES.with(|count| count.set(0));
    traverse::VALUE_GUARD_REACH_ROOTS.with(|count| count.set(0));
    traverse::VALUE_GUARD_REACH_STEPS.with(|count| count.set(0));
    let result = run_with_oracle(
        Language::Rust,
        "src/lib.rs",
        &source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
        false,
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.collapsed_branches.len(), 1, "{row:#?}");
    let examined = traverse::VALUE_GUARD_REACH_EDGES.with(std::cell::Cell::get);
    let roots = traverse::VALUE_GUARD_REACH_ROOTS.with(std::cell::Cell::get);
    assert_eq!(examined, REPEATED, "one guarded skeleton edge per guard");
    assert_eq!(
        roots, 1,
        "one binding finalizes once, not once per guard edge"
    );
    assert_eq!(
        traverse::VALUE_GUARD_REACH_STEPS.with(std::cell::Cell::get),
        0,
        "a parameter guard binding has no copy chain"
    );
}

#[test]
fn value_hammock_unused_groups_do_not_exhaust_small_pool() {
    let params = (0..32)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let declarations = (0..32)
        .map(|i| format!("let v{i} = if c{i} {{ 1 }} else {{ 0 }}; "))
        .collect::<String>();
    let source = format!("fn f({params}) {{ {declarations} hit(); }}");
    traverse::VALUE_INDEX_BUILDS.with(|count| count.set(0));
    traverse::VALUE_INDEX_WORK.with(|count| count.set(0));
    traverse::VALUE_INDEX_LOOKUPS.with(|count| count.set(0));
    traverse::VALUE_RAW_REFUSALS.with(|count| count.set(0));
    traverse::VALUE_RAW_EVICTIONS.with(|count| count.set(0));
    traverse::VALUE_RAW_REGION_LIVE.with(|value| value.set(0));
    traverse::VALUE_RAW_REGION_ACTUAL.with(|value| value.set(0));
    let _pool = PoolOverride::new(600_000);
    let result = run(
        Language::Rust,
        "src/lib.rs",
        &source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        result.diagnostics
    );
    let row = one_row_for(&result, "hit");
    assert!(
        traverse::VALUE_INDEX_BUILDS.with(std::cell::Cell::get) > 0,
        "the conditional index must be admitted"
    );
    let indexed_work = traverse::VALUE_INDEX_WORK.with(std::cell::Cell::get);
    let indexed_lookups = traverse::VALUE_INDEX_LOOKUPS.with(std::cell::Cell::get);
    assert!(
        indexed_work > 0 && indexed_lookups >= 32,
        "{indexed_work} {indexed_lookups}"
    );
    assert!(LAST_STATES.with(std::cell::Cell::get) >= indexed_work + indexed_lookups);
    let optional_releases = traverse::VALUE_RAW_REFUSALS.with(std::cell::Cell::get)
        + traverse::VALUE_RAW_EVICTIONS.with(std::cell::Cell::get);
    assert!(
        optional_releases > 0,
        "the test must exercise optional raw admission or eviction"
    );
    assert!(
        result.execution_dependences > 0,
        "the constrained result must not be reused"
    );
    assert_eq!(
        traverse::VALUE_RAW_REGION_ACTUAL.with(std::cell::Cell::get),
        0
    );
    assert_eq!(
        traverse::VALUE_RAW_REGION_LIVE.with(std::cell::Cell::get),
        0
    );
    assert_eq!(row.collapsed_branches.len(), 32, "{row:#?}");
    assert!(row.alternatives.is_empty(), "{row:#?}");
    assert!(
        !row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded),
        "{row:#?}"
    );
}

#[test]
fn value_hammock_overwrite_inside_fold_stays_collapsed() {
    for body in [
        "if c { v = 1; } else { work(); }",
        "let mut w = v; if c { w = 1; } else { work(); } v = w;",
    ] {
        let source = format!(
            "fn f(c: bool) {{ let mut v = if cond() {{ 1 }} else {{ 0 }}; {body} if v != 0 {{ hit(); }} }}"
        );
        let result = run(
            Language::Rust,
            "src/lib.rs",
            &source,
            "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
        );
        let row = one_row_for(&result, "hit");
        assert!(!row.collapsed_branches.is_empty(), "{body}: {row:#?}");
        assert!(
            row.alternatives.iter().all(|alt| alt
                .arms
                .iter()
                .flat_map(|arm| &arm.guards)
                .all(|guard| guard.normalized.as_deref() != Some("cond()"))),
            "{body}: {row:#?}"
        );
    }
}

#[test]
fn value_hammock_optional_refusal_unwinds_nested_region() {
    let source = "struct S { n: i32 } fn f(a: bool, b: bool, s: &mut S) { if a { let v = if b { 1 } else { 0 }; s.n = v; } else { s.n = 2; } hit(); }";
    traverse::VALUE_RAW_REFUSALS.with(|count| count.set(0));
    traverse::VALUE_RAW_HEADROOM.with(|limit| limit.set(0));
    let result = run(
        Language::Rust,
        "src/lib.rs",
        source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    traverse::VALUE_RAW_HEADROOM.with(|limit| limit.set(usize::MAX));
    assert!(
        traverse::VALUE_RAW_REFUSALS.with(std::cell::Cell::get) > 0,
        "the nested raw arm must be refused"
    );
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        result.diagnostics
    );
    let row = one_row_for(&result, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert!(
        !row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded),
        "{row:#?}"
    );
}

/// Many guard facts after the event inflate the procedure's immutable-guard
/// universe without changing the route to the event. The raw walk for the
/// small value hammock allocates two polarity arrays sized to that universe;
/// they must be charged with the optional region admission. #16844 lets a
/// refused raw candidate release the optional guard-render cache and retry, so
/// a pool sized to the account plus the request minus half the arrays now keeps
/// the walk instead of falling back; the fallback itself is exercised through
/// the test-only headroom seam, because a pool small enough to survive the
/// cache release can no longer admit the walk at all.
#[test]
fn value_hammock_raw_walk_charges_its_guard_universe_arrays() {
    const GUARDS: usize = 512;
    let params = (0..GUARDS)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(",\n    ");
    let unrelated = (0..GUARDS)
        .map(|i| format!("if c{i} {{}}\n    "))
        .collect::<String>();
    let source = format!(
        "fn f(\n    {params}\n) {{\n    let v = if c0 {{ 1 }} else {{ 0 }};\n    hit();\n    {unrelated}}}\n"
    );
    let query = "(guarded-paths :event call :depth 0 (call :name \"hit\"))";
    traverse::VALUE_RAW_REGION_BUILDS.with(|count| count.set(0));
    traverse::VALUE_RAW_REGION_REFUSALS.with(|count| count.set(0));
    traverse::VALUE_RAW_ADMISSION_BASE.with(|base| base.set(0));
    traverse::VALUE_RAW_ADMISSION_REQUEST.with(|request| request.set(0));
    traverse::VALUE_RAW_ARRAY_PEAK.with(|peak| peak.set(0));
    traverse::VALUE_RAW_ARRAY_LIVE.with(|live| live.set(0));
    let baseline = run(Language::Rust, "src/lib.rs", &source, query);
    let builds = traverse::VALUE_RAW_REGION_BUILDS.with(std::cell::Cell::get);
    let base = traverse::VALUE_RAW_ADMISSION_BASE.with(std::cell::Cell::get);
    let request = traverse::VALUE_RAW_ADMISSION_REQUEST.with(std::cell::Cell::get);
    let arrays = traverse::VALUE_RAW_ARRAY_PEAK.with(std::cell::Cell::get);
    assert!(builds > 0, "the shape must build a raw region");
    assert!(
        arrays > 0,
        "the raw walk must hold its guard-universe arrays"
    );
    assert!(request > arrays, "{request} {arrays}");
    assert_eq!(
        traverse::VALUE_RAW_ARRAY_LIVE.with(std::cell::Cell::get),
        0,
        "a finished raw walk must release its arrays"
    );
    let baseline_row = one_row_for(&baseline, "hit");
    assert_eq!(
        baseline_row.collapsed_branches.len(),
        1,
        "{baseline_row:#?}"
    );
    assert!(baseline_row.alternatives.is_empty(), "{baseline_row:#?}");

    // A pool that fits the region and the arrays only after the optional
    // guard-render cache is released keeps the walk (#16844).
    let pool = base + request - arrays / 2;
    traverse::VALUE_RAW_REGION_REFUSALS.with(|count| count.set(0));
    let _pool = PoolOverride::new(pool);
    let tight = run(Language::Rust, "src/lib.rs", &source, query);
    assert_eq!(
        traverse::VALUE_RAW_REGION_REFUSALS.with(std::cell::Cell::get),
        0,
        "the raw candidate releases the optional guard-render cache before refusing"
    );
    assert_eq!(
        tight.rows, baseline.rows,
        "releasing the guard cache keeps the same collapse"
    );
    assert_eq!(
        traverse::VALUE_RAW_ARRAY_LIVE.with(std::cell::Cell::get),
        0,
        "a finished raw walk must release its arrays"
    );

    // With the region admission refused outright, the walk falls back and the
    // arrays are still released.
    traverse::VALUE_RAW_REGION_REFUSALS.with(|count| count.set(0));
    traverse::VALUE_RAW_REGION_HEADROOM.with(|limit| limit.set(request.saturating_sub(1)));
    let refused = run(Language::Rust, "src/lib.rs", &source, query);
    traverse::VALUE_RAW_REGION_HEADROOM.with(|limit| limit.set(usize::MAX));
    assert!(
        traverse::VALUE_RAW_REGION_REFUSALS.with(std::cell::Cell::get) > 0,
        "a raw region beyond the headroom must be refused"
    );
    assert_eq!(
        refused.rows, baseline.rows,
        "a refused raw walk keeps the collapse"
    );
    assert_eq!(
        traverse::VALUE_RAW_ARRAY_LIVE.with(std::cell::Cell::get),
        0,
        "a refused raw walk must release its arrays"
    );
    let row = one_row_for(&refused, "hit");
    assert_eq!(row.collapsed_branches.len(), 1, "{row:#?}");
    assert!(row.alternatives.is_empty(), "{row:#?}");
    assert!(refused.execution_dependences > 0);
    assert!(
        !refused
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        refused.diagnostics
    );
}

#[test]
fn value_hammock_raw_refusal_is_local_to_one_event() {
    let source = "fn f(c: bool) { let v = if c { 1 } else { 0 }; before(); if v != 0 { hit(); } }";
    traverse::VALUE_RAW_REFUSALS.with(|count| count.set(0));
    traverse::VALUE_RAW_REFUSE_ONCE.with(|flag| flag.set(true));
    let result = rust(source, "f", "call");
    traverse::VALUE_RAW_REFUSE_ONCE.with(|flag| flag.set(false));
    assert_eq!(traverse::VALUE_RAW_REFUSALS.with(std::cell::Cell::get), 1);
    let before = one_row_for(&result, "before");
    assert_eq!(before.collapsed_branches.len(), 1, "{before:#?}");
    assert!(before.alternatives.is_empty(), "{before:#?}");
    let hit = one_row_for(&result, "hit");
    assert_eq!(hit.route_count, 2, "{hit:#?}");
    assert_eq!(hit.alternatives.len(), 1, "{hit:#?}");
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn value_hammock_key_inside_collapsed_arm_stays_collapsed() {
    let source = "struct S { n: i32 } fn f(d: bool, s: &mut S) { let c: bool = cond(); let v = if c { 1 } else { 0 }; if d { if c { foo(); } else { bar(); } s.n = 1; } else { s.n = 2; } if v != 0 { hit(); } }";
    let result = run(
        Language::Rust,
        "src/lib.rs",
        source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    let row = one_row_for(&result, "hit");
    assert!(!row.collapsed_branches.is_empty(), "{row:#?}");
    assert!(
        row.alternatives
            .iter()
            .flat_map(|alt| &alt.arms)
            .any(|arm| !arm.collapsed_branches.is_empty()),
        "{row:#?}"
    );
}

#[test]
fn value_hammock_refusal_prevents_reuse_without_a_budget_diagnostic() {
    let source = "fn f(c: bool) { let v = if c { 1 } else { 0 }; if v != 0 { hit(); } }";
    let query = "(guarded-paths :event call :depth 0 (call :name \"hit\"))";
    let healthy = run(Language::Rust, "src/lib.rs", source, query);
    assert_eq!(one_row_for(&healthy, "hit").route_count, 2);
    assert_eq!(healthy.execution_dependences, 0);
    traverse::VALUE_RAW_HEADROOM.with(|limit| limit.set(0));
    let refused = run(Language::Rust, "src/lib.rs", source, query);
    traverse::VALUE_RAW_HEADROOM.with(|limit| limit.set(usize::MAX));
    assert_eq!(one_row_for(&refused, "hit").route_count, 1);
    assert!(
        !refused
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted)
    );
    assert!(
        refused.execution_dependences > 0,
        "refused result must not be reusable"
    );
}

#[test]
fn value_hammock_index_and_promotion_refusal_fall_back_without_reuse() {
    let source = "fn f(c: bool) { let v = if c { 1 } else { 0 }; if v != 0 { hit(); } }";
    let query = "(guarded-paths :event call :depth 0 (call :name \"hit\"))";
    for headroom in [
        &traverse::VALUE_INDEX_HEADROOM,
        &traverse::VALUE_RAW_REGION_HEADROOM,
        &traverse::VALUE_PROMOTION_HEADROOM,
        &traverse::VALUE_OUTPUT_HEADROOM,
    ] {
        headroom.with(|limit| limit.set(0));
        let refused = run(Language::Rust, "src/lib.rs", source, query);
        headroom.with(|limit| limit.set(usize::MAX));
        let row = one_row_for(&refused, "hit");
        assert_eq!(row.route_count, 1, "{row:#?}");
        assert!(row.alternatives.is_empty(), "{row:#?}");
        assert!(
            !refused
                .diagnostics
                .iter()
                .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
            "{:?}",
            refused.diagnostics
        );
        assert!(
            refused.execution_dependences > 0,
            "refused result must not be reusable"
        );
    }
}

#[test]
fn value_hammock_held_family_falls_back_when_promoted_output_is_refused() {
    let source = "use std::sync::Mutex; fn f(c: bool, m: &Mutex<i32>) { let _g = m.lock().unwrap(); let v = if c { 1 } else { 0 }; if v != 0 { hit(); } }";
    let query = "(guarded-paths :event call :depth 0 (call :name \"hit\"))";
    let healthy = run(Language::Rust, "src/lib.rs", source, query);
    let row = one_row_for(&healthy, "hit");
    assert_eq!(row.route_count, 2, "{row:#?}");
    assert!(!row.held.is_empty(), "{row:#?}");
    traverse::VALUE_OUTPUT_HEADROOM.with(|limit| limit.set(0));
    let refused = run(Language::Rust, "src/lib.rs", source, query);
    traverse::VALUE_OUTPUT_HEADROOM.with(|limit| limit.set(usize::MAX));
    let row = one_row_for(&refused, "hit");
    assert_eq!(row.route_count, 1, "{row:#?}");
    assert!(!row.held.is_empty(), "{row:#?}");
    assert!(row.alternatives.is_empty(), "{row:#?}");
    assert!(
        !refused
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        refused.diagnostics
    );
    assert!(refused.execution_dependences > 0);
}

#[test]
fn value_hammock_refused_raw_regions_release_their_charges() {
    let params = (0..70)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    let declarations = (0..70)
        .map(|i| format!("let v{i} = if c{i} {{ 1 }} else {{ 0 }}; "))
        .collect::<String>();
    let source = format!("fn f({params}) {{ {declarations} hit(); }}");
    traverse::VALUE_RAW_REGION_LIVE.with(|value| value.set(0));
    traverse::VALUE_RAW_REGION_ACTUAL.with(|value| value.set(0));
    traverse::VALUE_RAW_REGION_ACTUAL_PEAK.with(|value| value.set(0));
    traverse::VALUE_RAW_REGION_PEAK.with(|value| value.set(0));
    traverse::VALUE_RAW_REGION_BUILDS.with(|value| value.set(0));
    traverse::VALUE_RAW_REGION_REFUSALS.with(|value| value.set(0));
    traverse::VALUE_RAW_REFUSALS.with(|value| value.set(0));
    traverse::VALUE_RAW_HEADROOM.with(|value| value.set(0));
    let _pool = PoolOverride::new(1_800_000);
    let result = run(
        Language::Rust,
        "src/lib.rs",
        &source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    traverse::VALUE_RAW_HEADROOM.with(|value| value.set(usize::MAX));
    let builds = traverse::VALUE_RAW_REGION_BUILDS.with(std::cell::Cell::get);
    let refused = traverse::VALUE_RAW_REFUSALS.with(std::cell::Cell::get);
    let peak = traverse::VALUE_RAW_REGION_PEAK.with(std::cell::Cell::get);
    let actual = traverse::VALUE_RAW_REGION_ACTUAL.with(std::cell::Cell::get);
    let actual_peak = traverse::VALUE_RAW_REGION_ACTUAL_PEAK.with(std::cell::Cell::get);
    let charged = traverse::VALUE_RAW_REGION_LIVE.with(std::cell::Cell::get);
    assert!(builds >= 64 && refused >= 64, "{builds} {refused}");
    assert!(peak > 0 && peak < 8192, "{peak}");
    assert_eq!(
        actual_peak, peak,
        "peak live allocation must match its resident charge"
    );
    assert_eq!(actual, 0, "raw regions must be dropped after each refusal");
    assert_eq!(
        charged, actual,
        "region storage must match its resident charge"
    );
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        result.diagnostics
    );
    assert!(result.execution_dependences > 0);
    assert_eq!(one_row_for(&result, "hit").collapsed_branches.len(), 70);
}

#[test]
fn unused_conditional_index_refusal_does_not_change_reuse() {
    let source = "fn f(c: bool) { let mut x = 0; if c { x = 1; } else { x = 2; } hit(x); }";
    let query = "(guarded-paths :event call :depth 0 (call :name \"hit\"))";
    let healthy = run(Language::Rust, "src/lib.rs", source, query);
    traverse::VALUE_INDEX_WORK.with(|work| work.set(0));
    traverse::VALUE_INDEX_HEADROOM.with(|limit| limit.set(0));
    let refused = run(Language::Rust, "src/lib.rs", source, query);
    traverse::VALUE_INDEX_HEADROOM.with(|limit| limit.set(usize::MAX));
    assert_eq!(one_row_for(&healthy, "hit"), one_row_for(&refused, "hit"));
    let work = traverse::VALUE_INDEX_WORK.with(std::cell::Cell::get);
    assert!(work > 0 && LAST_STATES.with(std::cell::Cell::get) >= work);
    assert_eq!(
        refused.execution_dependences, 0,
        "no conditional value candidate exists"
    );
    assert!(
        !refused
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted)
    );
}

/// Measure the resident peak without an index, then charge additional optional
/// bytes so the real pool admits either the index or held tables, not both.
#[test]
fn required_held_tables_win_against_an_optional_index() {
    let source = "use std::sync::Mutex; fn f(c: bool, m: &Mutex<i32>) { let _g = m.lock().unwrap(); if c { let x = 1; } else { let y = 2; } hit(); }";
    let query = "(guarded-paths :event call :depth 0 (call :name \"hit\"))";
    super::super::semantic::GUARDED_PATHS_POOL_PEAK.with(|n| n.set(0));
    traverse::VALUE_INDEX_HEADROOM.with(|n| n.set(0));
    let baseline = run(Language::Rust, "src/lib.rs", source, query);
    traverse::VALUE_INDEX_HEADROOM.with(|n| n.set(usize::MAX));
    let peak = super::super::semantic::GUARDED_PATHS_POOL_PEAK.with(std::cell::Cell::get);
    let pre = traverse::VALUE_INDEX_PRE_BYTES.with(std::cell::Cell::get);
    let held = traverse::VALUE_HELD_INDEX_BYTES.with(std::cell::Cell::get);
    let original_index = traverse::VALUE_INDEX_REQUEST_BYTES.with(std::cell::Cell::get);
    let base = pre
        .checked_sub(held)
        .expect("held tables are already charged");
    let pool = peak + held / 4;
    let index = pool - base - held / 2;
    assert!(held >= 4 && index >= original_index);
    assert!(base + held <= pool && base + index <= pool && base + held + index > pool);
    traverse::VALUE_INDEX_EXTRA_BYTES.with(|n| n.set(index - original_index));
    traverse::VALUE_INDEX_REFUSALS.with(|n| n.set(0));
    let _pool = PoolOverride::new(pool);
    let actual = run(Language::Rust, "src/lib.rs", source, query);
    traverse::VALUE_INDEX_EXTRA_BYTES.with(|n| n.set(0));
    assert!(traverse::VALUE_INDEX_REFUSALS.with(std::cell::Cell::get) > 0);
    assert_eq!(
        actual.rows, baseline.rows,
        "collapsed paths must match the pre-index path"
    );
    let row = one_row_for(&actual, "hit");
    assert!(!row.collapsed_branches.is_empty(), "{row:#?}");
    assert!(!row.held.is_empty(), "{row:#?}");
    assert_eq!(
        actual.execution_dependences, 0,
        "no conditional value can use the index"
    );
    assert!(
        !actual
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        actual.diagnostics
    );
}

#[test]
fn required_event_retries_after_evicting_conditional_index() {
    let source = "use std::sync::Mutex; fn f(c: bool, m: &Mutex<i32>) { let _g = m.lock().unwrap(); let v = if c { 1 } else { 0 }; if v != 0 { hit(); } }";
    let query = "(guarded-paths :event call :depth 0 (call :name \"hit\"))";
    super::super::semantic::GUARDED_PATHS_POOL_PEAK.with(|n| n.set(0));
    traverse::VALUE_INDEX_HEADROOM.with(|n| n.set(0));
    let baseline = run(Language::Rust, "src/lib.rs", source, query);
    traverse::VALUE_INDEX_HEADROOM.with(|n| n.set(usize::MAX));
    let peak = super::super::semantic::GUARDED_PATHS_POOL_PEAK.with(std::cell::Cell::get);
    let pre = traverse::VALUE_INDEX_PRE_BYTES.with(std::cell::Cell::get);
    let original_index = traverse::VALUE_INDEX_REQUEST_BYTES.with(std::cell::Cell::get);
    let pool = peak + 4096;
    let index = pool - pre;
    assert!(index >= original_index);
    traverse::VALUE_INDEX_EXTRA_BYTES.with(|n| n.set(index - original_index));
    traverse::VALUE_INDEX_EVICTIONS.with(|n| n.set(0));
    let _pool = PoolOverride::new(pool);
    let actual = run(Language::Rust, "src/lib.rs", source, query);
    traverse::VALUE_INDEX_EXTRA_BYTES.with(|n| n.set(0));
    assert!(traverse::VALUE_INDEX_EVICTIONS.with(std::cell::Cell::get) > 0);
    assert_eq!(
        actual.rows, baseline.rows,
        "required-event retry must preserve the collapse"
    );
    assert!(actual.execution_dependences > 0);
    assert!(
        !actual
            .diagnostics
            .iter()
            .any(|(code, _)| *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{:?}",
        actual.diagnostics
    );
}

fn contract_case_rows(source: &str, function: &str) -> Vec<CodeQueryContractCase> {
    contract_case_rows_for_kind(source, function, "all")
}

fn contract_case_rows_for_kind(
    source: &str,
    function: &str,
    kind: &str,
) -> Vec<CodeQueryContractCase> {
    contract_case_rows_with(source, function, kind, "function")
}

fn contract_case_rows_with(
    source: &str,
    function: &str,
    kind: &str,
    selector: &str,
) -> Vec<CodeQueryContractCase> {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"contract_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(&format!(
        "(contract-cases :kind {kind} :depth 0 (procedure-of ({selector} :name \"{function}\")))"
    ))
    .unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::ContractCase { value } => Some((**value).clone()),
            _ => None,
        })
        .collect()
}

fn value_transfer_rows(source: &str, function: &str, depth: u8) -> Vec<CodeQueryValueTransfer> {
    value_transfer_result(source, function, depth).0
}

/// The rows and the step diagnostics of `(value-transfers ...)` over `function`.
fn value_transfer_result(
    source: &str,
    function: &str,
    depth: u8,
) -> (Vec<CodeQueryValueTransfer>, Vec<StepDiagnostic>) {
    value_transfer_query(
        source,
        &format!("(value-transfers :depth {depth} (procedure-of (function :name \"{function}\")))"),
    )
}

/// The rows and the step diagnostics of any RQL query over `source`.
fn value_transfer_query(
    source: &str,
    sexp: &str,
) -> (Vec<CodeQueryValueTransfer>, Vec<StepDiagnostic>) {
    value_transfer_query_with(source, sexp, CodeQueryExecutionLimits::default())
}

fn value_transfer_query_with(
    source: &str,
    sexp: &str,
    limits: CodeQueryExecutionLimits,
) -> (Vec<CodeQueryValueTransfer>, Vec<StepDiagnostic>) {
    let (rows, diagnostics, _) = value_transfer_query_with_completion(source, sexp, limits);
    (rows, diagnostics)
}

fn value_transfer_query_with_completion(
    source: &str,
    sexp: &str,
    limits: CodeQueryExecutionLimits,
) -> (
    Vec<CodeQueryValueTransfer>,
    Vec<StepDiagnostic>,
    CodeQueryCompletion,
) {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"transfer_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(sexp).unwrap();
    let response = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        limits,
    );
    let result = response.result().unwrap();
    let rows = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::ValueTransfer { value } => Some((**value).clone()),
            _ => None,
        })
        .collect();
    let diagnostics = result
        .diagnostics
        .iter()
        .map(|diagnostic| {
            (
                diagnostic.code(),
                diagnostic.incompleteness(),
                diagnostic.message().to_owned(),
            )
        })
        .collect();
    (rows, diagnostics, result.completion())
}

/// The messages of the operational budget stops among `diagnostics`.
fn budget_stops(diagnostics: &[StepDiagnostic]) -> Vec<&str> {
    diagnostics
        .iter()
        .filter(|(code, incompleteness, _)| {
            *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *incompleteness == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
        })
        .map(|(_, _, message)| message.as_str())
        .collect()
}

/// A diagnostic's code, incompleteness and message.
type StepDiagnostic = (CodeQueryDiagnosticCode, Incompleteness, String);

/// A chain the cap cut reports an operational budget stop naming the cap that
/// cut it, and not also a content gap for the same open.
fn assert_cut_is_an_operational_budget_stop(diagnostics: &[StepDiagnostic], cap: usize) {
    assert!(
        diagnostics
            .iter()
            .any(|(code, incompleteness, message)| message
                .contains(&format!("{cap}-transfer cap"))
                && *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *incompleteness
                    == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
        "{diagnostics:?}"
    );
    assert!(
        !diagnostics
            .iter()
            .any(
                |(_, incompleteness, message)| *incompleteness == Incompleteness::Content
                    && message.contains("BudgetExceeded")
            ),
        "{diagnostics:?}"
    );
}

#[test]
fn value_transfer_chain_past_the_cap_is_an_open_prefix() {
    // A copy chain longer than the transfer cap must not be returned as a
    // closed origin with transfers silently dropped from its middle.
    let short = value_transfer_rows("fn f(x: i32) -> i32 { let a = x; a }", "f", 0);
    assert_eq!(short.len(), 1, "{short:?}");
    assert_eq!(short[0].proof, ValueTransferProof::Closed);
    assert_eq!(short[0].source.kind, ValueTransferEndpointKind::EntryValue);
    let mut body = String::from("let a0 = x;");
    for index in 1..=40 {
        body.push_str(&format!(" let a{index} = a{};", index - 1));
    }
    let source = format!("fn f(x: i32) -> i32 {{ {body} a40 }}");
    let (rows, diagnostics) = value_transfer_result(&source, "f", 0);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_cut_is_an_operational_budget_stop(&diagnostics, 32);
    let row = &rows[0];
    assert_eq!(row.source.kind, ValueTransferEndpointKind::Open);
    assert_eq!(row.proof, ValueTransferProof::OpenPrefix);
    assert!(!row.complete);
    assert!(
        row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded),
        "{:?}",
        row.open
    );
    assert!(row.transfers.len() <= 32, "{}", row.transfers.len());
    assert_connected_to_the_port(row);
}

/// A cut chain keeps the end nearest the selected port, and says it was cut.
fn assert_connected_to_the_port(row: &CodeQueryValueTransfer) {
    assert!(row.transfers_truncated, "{row:?}");
    let sink = row.sink.site.as_ref().expect("the exit has a site");
    let last = row
        .transfers
        .last()
        .expect("a cut chain keeps its port end");
    assert_eq!(
        last.site.as_ref().and_then(|site| site.range),
        sink.range,
        "the last kept transfer is the one into the selected port"
    );
}

#[test]
fn an_untyped_closure_formal_is_a_closed_single_binding() {
    // `|x|` is the pattern itself under `closure_parameters`, not a `parameter`
    // node; `|(a, b)|` is a destructuring formal and stays open.
    // A comment inside `mut y` is an extra and leaves the binder single.
    let source =
        "fn host() { let f = |x| x; let h = |mut /* c */ y| y; let g = |(a, b): (i32, i32)| a; }";
    let (rows, _) = value_transfer_query(
        source,
        r#"(value-transfers :port input :depth 0 (procedure-of (lambda)))"#,
    );
    let summary: Vec<_> = rows
        .iter()
        .map(|row| (row.selected_port.written_operand.clone(), row.proof.label()))
        .collect();
    assert!(
        summary
            .iter()
            .any(|(name, proof)| name.contains('x') && *proof == "closed"),
        "{summary:?}"
    );
    assert!(
        summary
            .iter()
            .any(|(name, proof)| name.contains('y') && *proof == "closed"),
        "{summary:?}"
    );
    assert!(
        !summary
            .iter()
            .any(|(name, proof)| name.contains('a') && *proof == "closed"),
        "{summary:?}"
    );
}

/// A procedure with exactly `count` counted live gaps, 16 or 17: each dynamic
/// index store is two gaps and the bitwise expression one more.
fn indexed_stores_source(count: usize) -> String {
    assert!(matches!(count, 16 | 17), "{count}");
    let stores: String = (0..8).map(|i| format!("a[i{i}] = x; ")).collect();
    let idx: String = (0..8).map(|i| format!(", i{i}: usize")).collect();
    let extra = if count == 17 { "let _y = x & 1;" } else { "" };
    format!("fn f(mut a: [i32; 3], x: i32{idx}) {{ {stores} {extra} }}")
}

const ONE_PAST_THE_CAP: &str = "value-transfers listed only the first 16 live semantic gaps of f at src/lib.rs:1:1: 1 more are not listed";

/// One gap past the cap keeps the first 16 frontiers, adds a counted one and a
/// content diagnostic naming the procedure; the cap is never an execution-
/// dependent budget stop that would refuse reuse.
#[test]
fn counted_gaps_past_the_cap_fail_closed() {
    let mut first_gaps = None;
    for count in [16, 17] {
        let (rows, diagnostics) = value_transfer_query(
            &indexed_stores_source(count),
            r#"(value-transfers :port write :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(!rows.is_empty(), "{diagnostics:?}");
        for row in &rows {
            assert!(!row.complete, "{row:?}");
            let gaps: Vec<_> = row
                .open
                .iter()
                .filter(|open| open.detail.starts_with("semantic_gap:"))
                .collect();
            assert_eq!(gaps.len(), if count == 16 { 16 } else { 17 }, "{gaps:?}");
            let listed: Vec<_> = gaps
                .iter()
                .filter(|open| open.range.is_some())
                .map(|open| (open.detail.clone(), open.range))
                .collect();
            if let Some(first) = &first_gaps {
                assert_eq!(&listed, first);
            } else {
                first_gaps = Some(listed);
            }
            assert_eq!(
                gaps.iter()
                    .filter(|open| open.detail.contains("1 more live gaps are not listed"))
                    .count(),
                count - 16,
                "{gaps:?}"
            );
        }
        let listing: Vec<_> = diagnostics
            .iter()
            .filter(|(_, _, message)| message.contains("listed only the first"))
            .collect();
        assert_eq!(listing.len(), count - 16, "{diagnostics:?}");
        if count == 17 {
            assert_eq!(
                *listing[0],
                (
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    Incompleteness::Content,
                    ONE_PAST_THE_CAP.to_owned()
                )
            );
        }
        assert!(
            diagnostics.iter().all(|(code, incompleteness, _)| *code
                != CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && incompleteness.execution_cause().is_none()),
            "{diagnostics:?}"
        );
    }
}

#[test]
fn counted_gaps_with_no_rows_remain_incomplete() {
    let (rows, diagnostics, completion) = value_transfer_query_with_completion(
        &indexed_stores_source(17),
        r#"(value-transfers :port argument :depth 0 (procedure-of (function :name "f")))"#,
        CodeQueryExecutionLimits::default(),
    );
    assert!(rows.is_empty(), "{rows:?}");
    // The production path ran: the listing diagnostic is there, and the empty
    // answer is incomplete, never a proof of absence.
    assert!(
        diagnostics.contains(&(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Incompleteness::Content,
            ONE_PAST_THE_CAP.to_owned()
        )),
        "{diagnostics:?}"
    );
    assert!(
        matches!(completion, CodeQueryCompletion::Incomplete { .. }),
        "{completion:?}"
    );
}

/// A name that overflows the diagnostic bound keeps the cap and the omitted
/// count in the summary, the procedure id and coordinates in the context and
/// the file as a whole detail, so two same-named procedures stay two
/// diagnostics that each name a file to open.
#[test]
fn an_overflowing_gap_cap_diagnostic_keeps_its_count_and_procedure() {
    let name = "f".repeat(brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES + 1);
    let stores: String = (0..8).map(|i| format!("a[i{i}] = x; ")).collect();
    let idx: String = (0..8).map(|i| format!(", i{i}: usize")).collect();
    let method =
        format!("    fn {name}(mut a: [i32; 3], x: i32{idx}) {{ {stores} let _y = x & 1; }}");
    let source = format!(
        "struct Left;\nimpl Left {{\n{method}\n}}\nstruct Right;\nimpl Right {{\n{method}\n}}\n"
    );
    let (rows, diagnostics, completion) = value_transfer_query_with_completion(
        &source,
        // A query string cannot spell the name: it is longer than the
        // query's own literal bound.
        r#"(value-transfers :port argument :depth 0 (procedure-of (method :name/regex "^f")))"#,
        CodeQueryExecutionLimits::default(),
    );
    assert!(rows.is_empty(), "{rows:?}");
    let listing: Vec<_> = diagnostics
        .iter()
        .filter(|(_, _, message)| {
            message.starts_with(
                "value-transfers listed only the first 16 live semantic gaps of a procedure: 1 more are not listed; ",
            )
        })
        .collect();
    assert_eq!(listing.len(), 2, "{diagnostics:?}");
    for ((code, incompleteness, message), line) in listing.iter().zip([3, 7]) {
        assert_eq!(*code, CodeQueryDiagnosticCode::SemanticAnalysisPartial);
        assert_eq!(*incompleteness, Incompleteness::Content);
        assert!(
            message.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES,
            "{}",
            message.len()
        );
        assert!(
            message.contains(&format!(
                " {line}:5; total_items=2, retained_items=[\"src/lib.rs\"], omitted_items=1"
            )),
            "{message}"
        );
    }
    assert_ne!(listing[0].2, listing[1].2);
    assert!(
        diagnostics.iter().all(|(code, incompleteness, _)| *code
            != CodeQueryDiagnosticCode::ExecutionBudgetExhausted
            && incompleteness.execution_cause().is_none()),
        "{diagnostics:?}"
    );
    assert!(
        matches!(completion, CodeQueryCompletion::Incomplete { .. }),
        "{completion:?}"
    );
}

#[test]
fn a_row_limit_keeps_a_prefix_of_the_unlimited_answer() {
    // The `let` initializer is added after the assignments' events, and the
    // events are put back in source order before the limit applies.
    let source = "fn f(x: i32) { let mut y = 1; y = x; y = 2; }";
    let query = r#"(value-transfers :port write :depth 0 (procedure-of (function :name "f")))"#;
    let (all, _) = value_transfer_query(source, query);
    let (one, _) = value_transfer_query_with(
        source,
        query,
        CodeQueryExecutionLimits {
            // The function and its procedure are the first two pipeline rows.
            max_pipeline_rows: 3,
            ..CodeQueryExecutionLimits::default()
        },
    );
    assert_eq!(all.len(), 3, "{all:?}");
    assert_eq!(one.len(), 1, "{one:?}");
    assert_eq!(one[0].transfer_id, all[0].transfer_id);
    assert_eq!(one[0].source.written_operand.as_deref(), Some("1"));
}

#[test]
fn a_dropped_gap_table_leaves_every_row_open_with_a_budget_stop() {
    // The summary's gaps cannot be retained: every row of the procedure,
    // whichever builder made it, is open with a budget frontier.
    let source = "fn f(x: i32, s: String) -> i32 { let moved = s; x }";
    super::summary::REFUSE_RETENTION.with(|refuse| refuse.set(true));
    let returns = value_transfer_result(source, "f", 0);
    let inputs = value_transfer_query(
        source,
        r#"(value-transfers :port input :depth 0 (procedure-of (function :name "f")))"#,
    );
    super::summary::REFUSE_RETENTION.with(|refuse| refuse.set(false));
    for (rows, diagnostics) in [&returns, &inputs] {
        assert!(
            diagnostics.iter().any(|(code, incompleteness, message)| {
                *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    && *incompleteness
                        == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
                    && message.contains("could not retain")
            }),
            "{diagnostics:?}"
        );
        // The refused summary drops the formals; the event rows remain.
        for row in rows {
            assert!(!row.complete, "{row:?}");
            assert!(
                row.open
                    .iter()
                    .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded),
                "{:?}",
                row.open
            );
        }
    }
    assert!(!returns.0.is_empty());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22745: a repeated receiver panicked every value-transfers query over the file"
)]
fn a_repeated_receiver_is_not_a_second_input_port() {
    let (rows, _) = value_transfer_query(
        "struct S; impl S { fn f(self, &self, x: u8) -> u8 { x } }",
        r#"(value-transfers :port input :depth 0 (procedure-of (method :name "f")))"#,
    );
    let ports: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row.selected_port.written_operand.as_str(),
                row.selected_port.ordinal,
            )
        })
        .collect();
    assert_eq!(ports, [("self", None), ("x: u8", Some(0))]);
    for row in &rows {
        assert!(!row.complete, "{row:?}");
        assert!(
            row.open
                .iter()
                .any(|open| open.detail.contains("repeats its receiver")),
            "{:?}",
            row.open
        );
    }
}

#[test]
fn a_callee_with_no_return_rows_keeps_its_route_open() {
    // Nothing proves `never` never returns, so the route through the call stays
    // open and says so; a gap in the callee's own summary is attached too,
    // because a row-less set carries no procedure-level incompleteness itself.
    let source = "fn never() -> i32 { loop {} }\nfn f(c: bool) -> i32 { let x = if c { 1 } else { never() }; x }";
    let (plain, _) = value_transfer_result(source, "f", 1);
    super::summary::FORCE_SELECTION_GAP.with(|forced| forced.set(true));
    let (gapped, _) = value_transfer_result(source, "f", 1);
    super::summary::FORCE_SELECTION_GAP.with(|forced| forced.set(false));
    let details = |rows: &[CodeQueryValueTransfer]| -> Vec<String> {
        rows.iter()
            .filter(|row| !row.complete)
            .flat_map(|row| row.open.iter().map(|open| open.detail.clone()))
            .collect()
    };
    let (plain_open, gapped_open) = (details(&plain), details(&gapped));
    assert!(
        plain_open
            .iter()
            .any(|d| d.contains("never yields no return rows")),
        "{plain:?}"
    );
    assert!(
        !plain_open
            .iter()
            .any(|d| d.contains("forced partial materialization")),
        "{plain:?}"
    );
    assert!(
        gapped_open
            .iter()
            .any(|d| d.contains("never yields no return rows"))
            && gapped_open
                .iter()
                .any(|d| d.contains("forced partial materialization")),
        "{gapped:?}"
    );
}

#[test]
fn a_selection_gap_leaves_every_port_open() {
    // A partially materialized seed procedure: the declaration rows of the
    // input port and the event rows of the others all carry the gap.
    super::summary::FORCE_SELECTION_GAP.with(|forced| forced.set(true));
    let source = "fn f(x: i32) -> i32 { x }";
    let mut seen = Vec::new();
    for port in ["input", "return", "argument", "write"] {
        let (rows, _) = value_transfer_query(
            source,
            &format!(
                r#"(value-transfers :port {port} :depth 0 (procedure-of (function :name "f")))"#
            ),
        );
        seen.push((port, rows));
    }
    super::summary::FORCE_SELECTION_GAP.with(|forced| forced.set(false));
    for (port, rows) in &seen {
        for row in rows {
            assert!(!row.complete, "{port}: {row:?}");
            assert!(
                row.open
                    .iter()
                    .any(|open| open.kind == GuardedPathOpenKind::SemanticGap
                        && open.detail.contains("forced partial materialization")),
                "{port}: {:?}",
                row.open
            );
        }
    }
    assert!(
        seen.iter()
            .any(|(port, rows)| *port == "input" && !rows.is_empty())
    );
    assert!(
        seen.iter()
            .any(|(port, rows)| *port == "return" && !rows.is_empty())
    );
}

#[test]
fn a_cut_callee_row_set_leaves_the_composed_rows_open() {
    // The callee has five returns and the intermediate allowance admits two: the
    // rows composed from the cut set are open with a budget frontier, and the cut
    // is one operational budget stop.
    let source = "fn many(c: i32) -> i32 { if c == 0 { return 1; } if c == 1 { return 2; } if c == 2 { return 3; } if c == 3 { return 4; } 5 }\nfn f(c: i32) -> i32 { many(c) }";
    super::value_transfers_interproc::ROW_ALLOWANCE.with(|allowance| allowance.set(2));
    let (rows, diagnostics) = value_transfer_result(source, "f", 1);
    super::value_transfers_interproc::ROW_ALLOWANCE.with(|allowance| allowance.set(1024));
    assert!(!rows.is_empty(), "{diagnostics:?}");
    for row in &rows {
        assert!(!row.complete, "{row:?}");
        assert!(
            row.open
                .iter()
                .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded
                    && open.detail.contains("cut at the row cap")),
            "{:?}",
            row.open
        );
    }
    let stops = budget_stops(&diagnostics);
    assert_eq!(stops.len(), 1, "{diagnostics:?}");
    assert!(
        stops[0].contains("cut a row set at the row cap"),
        "{stops:?}"
    );
}

/// The rows of `f` with the intermediate allowance at `allowance`, and whether
/// the walk reported a budget stop.
fn rows_under_allowance(
    source: &str,
    allowance: usize,
) -> (Vec<CodeQueryValueTransfer>, Vec<String>) {
    super::value_transfers_interproc::ROW_ALLOWANCE.with(|held| held.set(allowance));
    let (rows, diagnostics) = value_transfer_result(source, "f", 1);
    super::value_transfers_interproc::ROW_ALLOWANCE.with(|held| held.set(1024));
    let stops = diagnostics
        .into_iter()
        .filter(|(code, incompleteness, _)| {
            *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *incompleteness == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
        })
        .map(|(_, _, message)| message)
        .collect();
    (rows, stops)
}

#[test]
fn a_callee_with_exactly_the_allowance_of_rows_is_not_cut() {
    // Two returns under an allowance of two fill it and ask for no third: no cut,
    // no budget stop and complete rows. A third return is the refused attempt.
    let two = "fn two(c: bool) -> i32 { if c { return 1; } 2 }\nfn f(c: bool) -> i32 { two(c) }";
    let (rows, stops) = rows_under_allowance(two, 2);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|row| row.complete), "{rows:?}");
    assert!(stops.is_empty(), "{stops:?}");
    let three = "fn three(c: i32) -> i32 { if c == 0 { return 1; } if c == 1 { return 2; } 3 }\nfn f(c: i32) -> i32 { three(c) }";
    let (rows, stops) = rows_under_allowance(three, 2);
    assert!(
        !rows.is_empty() && rows.iter().all(|row| !row.complete),
        "{rows:?}"
    );
    assert!(
        stops.iter().any(|stop| stop.contains("at the row cap")),
        "{stops:?}"
    );
}

#[test]
fn recurrence_rows_are_admitted_against_the_allowance() {
    // Both calls of `f` reach `f` itself: each is a recurrence row, which is a
    // new row like any composed one. One slot admits the first and refuses the
    // second, which is the cut.
    let source = "fn f(c: bool) -> i32 { if c { return f(c); } f(c) }";
    let (rows, stops) = rows_under_allowance(source, 2);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(stops.is_empty(), "{stops:?}");
    let (rows, stops) = rows_under_allowance(source, 1);
    assert!(
        stops
            .iter()
            .any(|stop| stop.contains("at the intermediate row allowance")),
        "{rows:?} {stops:?}"
    );
    assert!(rows.iter().all(|row| !row.complete), "{rows:?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20594: rejecting non-unit fallthrough made written returns look exhaustive"
)]
fn upstream_rejected_fallthrough_prevents_a_complete_return_set() {
    use super::value_transfers_interproc::FORCE_CONTRADICTION;

    let source =
        "fn g(x: i32) -> i32 { if x > 0 { return x; } let _ = x; }\nfn f(a: i32) -> i32 { g(a) }";
    let (rows, diagnostics) = value_transfer_result(source, "f", 1);
    assert!(
        diagnostics.iter().any(|(_, cause, message)| {
            *cause == Incompleteness::Content && message.contains("unmodeled divergence")
        }),
        "{diagnostics:?}"
    );
    assert!(
        rows.iter().any(|row| !row.call_frames.is_empty()),
        "{rows:?}"
    );
    FORCE_CONTRADICTION.set(true);
    let (contradicted, _) = value_transfer_result(source, "f", 1);
    FORCE_CONTRADICTION.set(false);
    assert!(
        contradicted.iter().any(|row| row.open.iter().any(|open| {
            open.detail
                .contains("the route sets are not proven complete")
        })),
        "{contradicted:?}"
    );
    for set in [&rows, &contradicted] {
        assert!(
            set.iter().all(|row| !row.complete
                && row.open.iter().any(|open| {
                    open.kind == GuardedPathOpenKind::SemanticGap
                        && open.detail.contains("unmodeled divergence")
                })),
            "{set:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20594: a prior target's live bindings were refunded before the next target"
)]
fn a_rowless_target_keeps_its_own_open_row_beside_the_other_targets_rows() {
    use super::value_transfers_interproc::BINDING_EVENTS;

    // The call is entered through two targets; the summary of the first fails once,
    // so it has no rows and a cut, and the second has its row. Each stands alone:
    // the second's composed row is kept, and the first has an open row of its own
    // that says why, instead of its reasons being lost in the other's rows.
    let source = "fn g(x: i32) -> i32 { 7 }\nfn f() -> i32 { g(1) }";
    BINDING_EVENTS.with_borrow_mut(Vec::clear);
    super::value_transfers_interproc::ENTER_TARGET_TWICE.with(|twice| twice.set(true));
    super::exit_run::FAIL_SUMMARY_OF.with(|name| {
        *name.borrow_mut() = Some((
            "g".to_owned(),
            Incompleteness::Operational(DiagnosticExecutionCause::Budget),
        ))
    });
    super::exit_run::FAIL_SUMMARY_ONCE.with(|once| once.set(true));
    let (rows, diagnostics) = value_transfer_result(source, "f", 1);
    super::exit_run::FAIL_SUMMARY_ONCE.with(|once| once.set(false));
    super::exit_run::FAIL_SUMMARY_OF.with(|name| *name.borrow_mut() = None);
    super::value_transfers_interproc::ENTER_TARGET_TWICE.with(|twice| twice.set(false));
    let composed: Vec<_> = rows
        .iter()
        .filter(|row| row.source.kind == ValueTransferEndpointKind::Literal)
        .collect();
    let open: Vec<_> = rows
        .iter()
        .filter(|row| {
            row.source.kind != ValueTransferEndpointKind::Literal
                && row.open.iter().any(|open| {
                    open.kind == GuardedPathOpenKind::BudgetExceeded
                        && open.detail.contains("summary could not be made")
                })
        })
        .collect();
    assert_eq!(composed.len(), 1, "{rows:?} {diagnostics:?}");
    assert_eq!(open.len(), 1, "{rows:?} {diagnostics:?}");
    let ids: std::collections::HashSet<_> = rows.iter().map(|row| &row.transfer_id).collect();
    assert_eq!(ids.len(), rows.len(), "{rows:?}");
    BINDING_EVENTS.with_borrow(|events| {
        assert_eq!(events.as_slice(), ["drop", "refund", "drop"]);
    });
}

#[test]
fn a_row_is_charged_for_the_cut_frontiers_it_may_still_get() {
    // Two distinct cut frontiers of any kind, with the row's own file, grow the
    // row's retained bytes by no more than the reserve it was charged.
    let (rows, _) = value_transfer_result("fn f() -> i32 { 7 }", "f", 0);
    let row = rows.first().expect("a row");
    let reserve = super::value_transfers::cut_frontier_reserve(&row.procedure.file);
    let before = super::value_transfers::row_bytes(row);
    let mut worst = 0;
    let kinds: Vec<_> = super::value_transfers::Cut::ALL
        .into_iter()
        .filter(|cut| !cut.is_cancellation())
        .collect();
    for first in kinds.iter().copied() {
        for second in kinds.iter().copied() {
            let mut grown = row.clone();
            for cut in [first, second] {
                let (kind, detail) = cut.open();
                super::traverse::push_open(
                    &mut grown.open,
                    kind,
                    detail,
                    Some(grown.procedure.file.clone()),
                    None,
                );
            }
            worst = worst.max(super::value_transfers::row_bytes(&grown) - before);
        }
    }
    assert!(worst <= reserve, "{worst} > {reserve}");
    // The reserve is the two largest frontiers, not a loose bound.
    assert_eq!(worst, reserve, "the reserve is exact");
}

#[test]
fn cut_frontiers_stay_inside_the_charge_under_every_ceiling() {
    // The cut frontier attached on the way out is covered by the row's charge
    // (the attach asserts it), whatever the ceiling refuses; a ceiling that fits
    // an answer fits every larger one.
    let source = "fn many(c: i32) -> i32 { if c == 0 { return 1; } if c == 1 { return 2; } if c == 2 { return 3; } if c == 3 { return 4; } 5 }\nfn f(c: i32) -> i32 { many(c) }";
    super::value_transfers_interproc::ROW_ALLOWANCE.with(|allowance| allowance.set(2));
    let mut answered = false;
    for ceiling in [25_000, 26_500, 27_000, 27_500, 30_000, 60_000] {
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(ceiling));
        let (rows, _) = value_transfer_result(source, "f", 1);
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(usize::MAX));
        assert!(rows.iter().all(|row| !row.complete), "{ceiling}: {rows:?}");
        assert!(
            !answered || !rows.is_empty(),
            "{ceiling}: a larger ceiling lost the answer"
        );
        answered |= !rows.is_empty();
    }
    super::value_transfers_interproc::ROW_ALLOWANCE.with(|allowance| allowance.set(1024));
    assert!(answered);
}

#[test]
fn tracing_one_actual_does_not_enumerate_the_callers_other_calls() {
    // `f` makes six calls besides the one whose actual is traced. The actual's
    // summary is pinned to its own call, so a ceiling that fits that one completes;
    // enumerating every call of the caller needs far more.
    let calls = (0..6)
        .map(|i| format!("u(a, a + {i}, a);"))
        .collect::<Vec<_>>()
        .join(" ");
    let source = format!(
        "fn id(x: i32) -> i32 {{ x }}\nfn u(a: i32, b: i32, c: i32) {{}}\nfn f(a: i32) -> i32 {{ {calls} id(a) }}"
    );
    super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(170_000));
    let (rows, diagnostics) = value_transfer_query(
        &source,
        r#"(value-transfers :port return :depth 1 (procedure-of (function :name "f")))"#,
    );
    super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(usize::MAX));
    let stopped = diagnostics.iter().any(|(code, incompleteness, _)| {
        *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
            && *incompleteness == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
    });
    assert!(!stopped, "{diagnostics:?}");
    assert!(!rows.is_empty(), "{diagnostics:?}");
}

#[test]
fn a_draft_kept_open_is_never_lost_to_a_ceiling_that_fits_it() {
    // The call has no workspace callee, so the caller row is the one row the call
    // gives: it is moved and kept open, paying only for the frontier it gains.
    // Wherever the seed row itself fits, the open row comes back, never a bare cut.
    let source = "fn f() -> usize { \"text\".len() }";
    let mut open_rows = 0;
    for ceiling in (0..5).map(|step| 25_000 + step * 100) {
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(ceiling));
        let (seed, _) = value_transfer_result(source, "f", 0);
        let (rows, diagnostics) = value_transfer_result(source, "f", 1);
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(usize::MAX));
        if seed.is_empty() {
            continue;
        }
        assert!(
            !rows.is_empty() && rows.iter().all(|row| !row.complete),
            "{ceiling}: the seed row fits but its open row was lost: {rows:?} {diagnostics:?}"
        );
        open_rows += 1;
    }
    assert!(open_rows > 0);
}

#[test]
fn a_contradiction_over_an_incomplete_set_keeps_the_caller_route_open() {
    // `x` is 1 on the route that takes the branch and 2 on the other, so the
    // caller route that took it contradicts the second origin: dropped while
    // the actual's set is proven complete, kept open when it is not.
    let source = "fn id(x: i32) -> i32 { x }\nfn f(flag: bool) -> i32 { let x; if flag { x = 1; } else { x = 2; } let r = id(x); if flag { return r; } 0 }";
    let (plain, _) = value_transfer_result(source, "f", 1);
    super::summary::FORCE_SELECTION_GAP.with(|forced| forced.set(true));
    let (gapped, _) = value_transfer_result(source, "f", 1);
    super::summary::FORCE_SELECTION_GAP.with(|forced| forced.set(false));
    assert!(
        plain
            .iter()
            .all(|row| row.source.written_operand.as_deref() != Some("2")),
        "{plain:?}"
    );
    assert!(
        gapped.iter().any(|row| {
            !row.complete
                && row.open.iter().any(|open| {
                    open.detail
                        .contains("the route sets are not proven complete")
                })
        }),
        "{gapped:?}"
    );
}

#[test]
fn a_summary_that_fails_for_content_is_a_gap_and_never_a_budget_stop() {
    // The callee's summary fails for a content reason: the row stays open at a
    // semantic gap, and nothing says the budget was exhausted.
    let source = "fn g() -> i32 { 7 }\nfn f() -> i32 { g() }";
    super::exit_run::FAIL_SUMMARY_OF.with(|name| {
        *name.borrow_mut() = Some(("g".to_owned(), Incompleteness::Content));
    });
    let (rows, diagnostics) = value_transfer_result(source, "f", 1);
    super::exit_run::FAIL_SUMMARY_OF.with(|name| *name.borrow_mut() = None);
    assert!(!rows.is_empty(), "{diagnostics:?}");
    for row in &rows {
        assert!(!row.complete, "{row:?}");
        assert!(
            row.open.iter().any(|open| {
                open.kind == GuardedPathOpenKind::SemanticGap
                    && open.detail.contains("summary could not be made")
            }),
            "{:?}",
            row.open
        );
        assert!(
            row.open
                .iter()
                .all(|open| open.kind != GuardedPathOpenKind::BudgetExceeded),
            "{:?}",
            row.open
        );
    }
    assert!(
        diagnostics
            .iter()
            .all(|(code, _, _)| *code != CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{diagnostics:?}"
    );
    assert!(
        diagnostics.iter().any(|(code, incompleteness, _)| {
            *code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                && *incompleteness == Incompleteness::Content
        }),
        "{diagnostics:?}"
    );
}

#[test]
fn the_nested_summary_cap_cuts_the_walk_with_a_budget_stop() {
    // Three nested summaries are wanted (two callees and a third) and two are
    // allowed: the rest are open under one operational budget stop.
    let source = "fn a() -> i32 { 1 }\nfn b() -> i32 { 2 }\nfn c() -> i32 { 3 }\nfn f(k: i32) -> i32 { if k == 0 { return a(); } if k == 1 { return b(); } c() }";
    super::value_transfers_interproc::NESTED_SUMMARY_CAP.with(|cap| cap.set(2));
    let (rows, diagnostics) = value_transfer_result(source, "f", 1);
    super::value_transfers_interproc::NESTED_SUMMARY_CAP.with(|cap| cap.set(256));
    assert!(!rows.is_empty(), "{diagnostics:?}");
    // Every row says the walk was cut, so none is complete.
    assert!(
        rows.iter().all(|row| {
            !row.complete
                && row.open.iter().any(|open| {
                    open.kind == GuardedPathOpenKind::BudgetExceeded
                        && open.detail.contains("at the cap of nested summaries")
                })
        }),
        "{rows:?}"
    );
    let stops = diagnostics
        .iter()
        .filter(|(code, incompleteness, _)| {
            *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *incompleteness == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
        })
        .count();
    assert_eq!(stops, 1, "{diagnostics:?}");
}

#[test]
fn a_cancellation_in_a_callee_summary_is_reported_as_one_and_leaves_no_complete_row() {
    // The query is cancelled while the callee's summary is read: its rows are
    // missing, not absent, so none is composed as complete and nothing says the
    // budget was exhausted.
    let source = "fn g(c: i32) -> i32 { if c == 0 { return 1; } if c == 1 { return 2; } 3 }\nfn f(c: i32) -> i32 { g(c) }";
    super::value_transfers::CANCEL_IN_SUMMARY_OF
        .with(|name| *name.borrow_mut() = Some("g".to_owned()));
    let (rows, diagnostics) = value_transfer_result(source, "f", 1);
    super::value_transfers::CANCEL_IN_SUMMARY_OF.with(|name| *name.borrow_mut() = None);
    assert!(
        diagnostics
            .iter()
            .any(|(code, _, _)| *code == CodeQueryDiagnosticCode::Cancelled),
        "{diagnostics:?}"
    );
    assert!(
        diagnostics
            .iter()
            .all(|(code, _, _)| *code != CodeQueryDiagnosticCode::ExecutionBudgetExhausted),
        "{diagnostics:?}"
    );
    // A cancelled query returns no rows, so none carries a cancellation as a
    // budget frontier.
    assert!(rows.is_empty(), "{rows:?}");
}

#[test]
fn a_composed_row_keeps_the_callers_route_count() {
    // The callee folds both arms of its branch into one row standing for two
    // routes. The composed row does not carry that fold, so it stands for the
    // caller's single route.
    let callee = "fn same(flag: bool) -> i32 { if flag { opaque_macro!(); } 7 }\n";
    let (alone, _) = value_transfer_query(
        &format!("{callee}fn f() -> i32 {{ 0 }}"),
        r#"(value-transfers :depth 0 (procedure-of (function :name "same")))"#,
    );
    assert!(alone.iter().any(|row| row.route_count > 1), "{alone:?}");
    let (rows, _) = value_transfer_result(
        &format!("{callee}fn f(flag: bool) -> i32 {{ same(flag) }}"),
        "f",
        1,
    );
    assert!(
        rows.iter().any(|row| !row.call_frames.is_empty()),
        "{rows:?}"
    );
    for row in rows.iter().filter(|row| !row.call_frames.is_empty()) {
        assert_eq!(row.route_count, 1, "{row:?}");
    }
}

/// Run `f(a) -> g(a)` with every pairing forced to a contradiction.
fn forced_contradiction_rows(
    gap_in: Option<&str>,
    dispatch_gap: bool,
) -> Vec<CodeQueryValueTransfer> {
    let source = "fn g(x: i32) -> i32 { x }\nfn f(a: i32) -> i32 { g(a) }";
    super::value_transfers_interproc::FORCE_CONTRADICTION.with(|forced| forced.set(true));
    super::value_transfers_interproc::EXTRA_DISPATCH_OPEN.with(|forced| forced.set(dispatch_gap));
    super::summary::FORCE_SELECTION_GAP_OF
        .with(|name| *name.borrow_mut() = gap_in.map(str::to_owned));
    let (rows, _) = value_transfer_result(source, "f", 1);
    super::summary::FORCE_SELECTION_GAP_OF.with(|name| *name.borrow_mut() = None);
    super::value_transfers_interproc::EXTRA_DISPATCH_OPEN.with(|forced| forced.set(false));
    super::value_transfers_interproc::FORCE_CONTRADICTION.with(|forced| forced.set(false));
    rows
}

#[test]
fn a_contradiction_is_dropped_only_against_complete_sets_and_dispatch() {
    // Every route through the callee contradicts the caller route. With complete
    // sets and a closed dispatch the target is dropped.
    assert!(forced_contradiction_rows(None, false).is_empty());
    // An incomplete callee (its own summary has a gap): its known return
    // contradicts, but the set is not all the routes, so the target stays open.
    let rows = forced_contradiction_rows(Some("g"), false);
    assert!(
        rows.iter().any(|row| row.open.iter().any(|open| {
            open.detail.contains("forced partial materialization")
                && rows.iter().any(|row| {
                    row.open
                        .iter()
                        .any(|o| o.detail.contains("the route sets are not proven complete"))
                })
        })),
        "{rows:?}"
    );
    // An incomplete dispatch is never dropped with the route it leaves open.
    let rows = forced_contradiction_rows(None, true);
    assert!(
        rows.iter().any(|row| row
            .open
            .iter()
            .any(|open| open.detail.contains("a forced dispatch gap"))),
        "{rows:?}"
    );
}

#[test]
fn a_capped_route_discarded_by_a_contradiction_still_reports_its_cap() {
    // The actual's chain of copies is longer than a row may keep, so its row is
    // cut at the transfer cap and is not complete: a contradiction does not drop
    // the caller route over it, and the open row that stays reports the cap.
    let lets: String = (1..=40)
        .map(|i| format!("let a{i} = a{}; ", i - 1))
        .collect();
    let source = format!("fn g(x: i32) -> i32 {{ x }}\nfn f(a0: i32) -> i32 {{ {lets} g(a40) }}");
    super::value_transfers_interproc::FORCE_CONTRADICTION.with(|forced| forced.set(true));
    let (rows, diagnostics) = value_transfer_result(&source, "f", 1);
    super::value_transfers_interproc::FORCE_CONTRADICTION.with(|forced| forced.set(false));
    assert!(
        rows.iter().any(|row| {
            row.open.iter().any(|open| {
                open.detail
                    .contains("the route sets are not proven complete")
            })
        }),
        "{rows:?}"
    );
    assert!(
        diagnostics.iter().any(|(code, incompleteness, message)| {
            *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *incompleteness == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
                && message.contains("transfer cap")
        }),
        "{diagnostics:?}"
    );
}

#[test]
fn a_composed_row_does_not_merge_the_loops_of_another_invocation() {
    // The callee's return is inside a loop; its loop summary names no file or
    // frame, so it is not appended to the caller's: the row keeps its own loops
    // and says the callee's route is not merged.
    let callee = "fn spin(n: i32) -> i32 { let mut i = 0; while i < n { if i == 3 { return 7; } i += 1; } 9 }\n";
    let (alone, _) = value_transfer_query(
        &format!("{callee}fn f() -> i32 {{ 0 }}"),
        r#"(value-transfers :depth 0 (procedure-of (function :name "spin")))"#,
    );
    assert!(alone.iter().any(|row| !row.loops.is_empty()), "{alone:?}");
    let (rows, _) = value_transfer_result(
        &format!("{callee}fn f(n: i32) -> i32 {{ spin(n) }}"),
        "f",
        1,
    );
    let composed: Vec<_> = rows
        .iter()
        .filter(|row| !row.call_frames.is_empty())
        .collect();
    assert!(!composed.is_empty(), "{rows:?}");
    for row in composed {
        assert!(row.loops.is_empty(), "{row:?}");
        assert!(
            row.open
                .iter()
                .any(|open| open.detail.contains("route_fold_across_calls")),
            "{:?}",
            row.open
        );
    }
}

#[test]
fn a_looping_actual_still_contributes_its_loops_without_a_fold_frontier() {
    // The actual is traced in the caller's own frame, so its loops are the
    // caller's: they join the composed row, and nothing is merged across
    // invocations, so no route_fold_across_calls frontier is added.
    let source = "fn id(x: i32) -> i32 { x }\nfn f(n: i32) -> i32 { let mut x = 0; let mut i = 0; while i < n { x = 1; i += 1; } id(x) }";
    let (rows, _) = value_transfer_result(source, "f", 1);
    let composed: Vec<_> = rows
        .iter()
        .filter(|row| !row.call_frames.is_empty())
        .collect();
    assert!(!composed.is_empty(), "{rows:?}");
    assert!(
        composed.iter().any(|row| !row.loops.is_empty()),
        "{composed:?}"
    );
    for row in composed {
        assert!(
            row.open
                .iter()
                .all(|open| !open.detail.contains("route_fold_across_calls")),
            "{:?}",
            row.open
        );
    }
}

#[test]
fn contradiction_reasons_are_distinct_and_capped_as_they_are_collected() {
    let mut reasons = super::value_transfers_interproc::Reasons::default();
    for _round in 0..3 {
        for index in 0..40 {
            reasons.add(GuardedPathOpenKind::SemanticGap, &format!("reason {index}"));
        }
    }
    let (kept, omitted, _) = reasons.finish();
    // 16 distinct reasons, then the one entry that counts the 24 left out, once
    // each however often they were seen.
    assert_eq!(kept.len(), 17, "{kept:?}");
    let details: std::collections::HashSet<_> = kept[..16].iter().map(|(_, d)| d).collect();
    assert_eq!(details.len(), 16);
    assert_eq!(kept[16].0, GuardedPathOpenKind::BudgetExceeded);
    assert_eq!(kept[16].1, format!("{omitted} more reasons omitted"));
    assert_eq!(omitted, 24);
}

#[test]
fn every_value_transfer_frontier_with_a_range_is_built_from_its_site() {
    // A frontier's range comes with the file of the site it is in: the value
    // transfer code builds one only through `FrontierAt`, never from a file and
    // a range chosen apart. `push_open` and the frontier literal are the helper's.
    let helper = include_str!("value_transfers.rs");
    for (name, source) in [
        (
            "value_transfers_interproc.rs",
            include_str!("value_transfers_interproc.rs"),
        ),
        (
            "value_transfers_downstream.rs",
            include_str!("value_transfers_downstream.rs"),
        ),
    ] {
        assert!(
            !source.contains("push_open("),
            "{name} pushes a frontier directly"
        );
        assert!(
            !source.contains("GuardedPathOpenFrontier {\n"),
            "{name} builds a frontier directly"
        );
    }
    assert_eq!(
        helper.matches("push_open(").count(),
        1,
        "one use, in push_open_at"
    );
    assert_eq!(
        helper.matches("\n    GuardedPathOpenFrontier {\n").count(),
        1,
        "one literal, in frontier_at"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20594: refused working bindings produced a spurious content diagnostic"
)]
fn bindings_that_do_not_fit_leave_the_target_open_with_a_retention_cut() {
    // The target's bindings are held while its summaries are built, so they are
    // charged as working bytes. When that is refused the target is not entered:
    // its row stays open and the set is cut by the resident budget, once.
    let source = "fn callee(x: i32) -> i32 { x }\nfn f(a: i32) -> i32 { callee(a) }";
    let (whole, _) = value_transfer_result(source, "f", 1);
    assert!(whole.iter().any(|row| row.complete), "{whole:?}");
    super::value_transfers_interproc::REFUSE_BINDING_CHARGE.with(|refuse| refuse.set(true));
    let (rows, diagnostics) = value_transfer_result(source, "f", 1);
    super::value_transfers_interproc::REFUSE_BINDING_CHARGE.with(|refuse| refuse.set(false));
    assert!(!rows.is_empty(), "{diagnostics:?}");
    for row in &rows {
        assert!(!row.complete, "{row:?}");
        assert!(
            row.call_frames.is_empty(),
            "the target was not entered: {row:?}"
        );
        assert!(
            row.open.iter().any(|open| {
                open.kind == GuardedPathOpenKind::BudgetExceeded
                    && open
                        .detail
                        .contains("bindings of callee could not be retained")
            }),
            "{:?}",
            row.open
        );
    }
    assert!(
        !diagnostics.iter().any(|(_, cause, message)| {
            *cause == Incompleteness::Content && message.contains("bindings of callee")
        }),
        "{diagnostics:?}"
    );
    let stops = budget_stops(&diagnostics);
    assert_eq!(stops.len(), 1, "{diagnostics:?}");
    assert!(stops[0].contains("by the resident budget"), "{stops:?}");
}

#[test]
fn a_field_projection_frontier_is_in_the_file_of_its_site() {
    // The seed returns `read_n(make())`, `make` returns `other::make_inner()` from
    // another file, and `read_n` reads a field of its formal: the origin the
    // frontier names is in `src/other.rs`, so the frontier is too. (The value is
    // not a struct: only a closed origin without a place reaches this frontier.)
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"transfer_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "mod other;\nstruct S { n: i32 }\nfn make() -> S { other::make_inner() }\nfn read_n(s: S) -> i32 { s.n }\nfn cross_file() -> i32 { read_n(make()) }\n",
        )
        .file("src/other.rs", "use crate::S;\npub fn make_inner() -> S { 7 }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        r#"(value-transfers :port return :depth 3 (procedure-of (function :name "cross_file")))"#,
    )
    .unwrap();
    let response = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
    );
    let result = response.result().unwrap();
    let projection: Vec<_> = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::ValueTransfer { value } => Some(value),
            _ => None,
        })
        .flat_map(|row| row.open.iter())
        .filter(|open| open.detail.contains("unmodeled_field_projection"))
        .collect();
    assert!(!projection.is_empty(), "{result:?}");
    for open in projection {
        assert_eq!(open.file.as_deref(), Some("src/other.rs"), "{open:?}");
        assert!(open.range.is_some(), "{open:?}");
    }
}

/// The rows and diagnostics of the input port of the one procedure `kind` `name`.
fn input_port_rows(
    source: &str,
    kind: &str,
    name: &str,
    depth: u8,
) -> (Vec<CodeQueryValueTransfer>, Vec<StepDiagnostic>) {
    value_transfer_query(
        source,
        &format!(
            "(value-transfers :port input :depth {depth} (procedure-of ({kind} :name \"{name}\")))"
        ),
    )
}

#[test]
fn a_trait_implementation_is_never_a_complete_caller_discovery() {
    // Callers through the trait outside the workspace are not enumerated.
    let source = "struct S;\ntrait T { fn m(&self, x: i32); }\nimpl T for S { fn m(&self, x: i32) {} }\nfn use_it(s: S) { s.m(1); }";
    let (rows, _) = input_port_rows(source, "method", "m", 1);
    assert!(!rows.is_empty());
    for row in &rows {
        assert!(!row.complete, "{row:?}");
        assert!(
            row.open.iter().any(|open| {
                open.kind == GuardedPathOpenKind::IncompleteCallers
                    && open.detail.contains("implements a trait")
            }),
            "{:?}",
            row.open
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20609: a local helper inherited its enclosing trait method's external callers"
)]
fn incoming_trait_membership_stops_at_the_method_body() {
    let source = r#"
        struct S;
        trait T { fn run(&self, x: i32); }
        impl T for S {
            #[inline]
            fn run(&self, x: i32) {
                fn helper(v: i32) {}
                helper(1);
            }
        }
    "#;
    for (kind, name, member) in [("method", "run", true), ("function", "helper", false)] {
        let (rows, _) = input_port_rows(source, kind, name, 1);
        assert!(!rows.is_empty(), "{name}");
        for row in rows {
            assert_eq!(
                row.open.iter().any(|open| {
                    open.kind == GuardedPathOpenKind::IncompleteCallers
                        && open.detail.contains("implements a trait")
                }),
                member,
                "{name}: {row:?}"
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20609: composed input rows restored caller gaps omitted by the discovery cap"
)]
fn incoming_composed_rows_respect_the_caller_reason_cap() {
    use super::value_transfers_interproc::REASON_CAP;

    // The incomplete caller inventory contributes a shared discovery gap.
    // Omit it at the seed and check the composed row does not restore it.
    let source = "const fn sink(x: i32) { if x > 0 { sink(x - 1); } } fn caller() { sink(1); }
                  const A: () = sink(2);";
    let previous = REASON_CAP.replace(0);
    let (rows, _) = input_port_rows(source, "function", "sink", 1);
    REASON_CAP.set(previous);
    let row = rows
        .iter()
        .find(|row| !row.call_frames.is_empty())
        .expect("composed caller");
    assert!(
        row.open.iter().any(|open| {
            open.kind == GuardedPathOpenKind::BudgetExceeded
                && open.detail == "1 more reasons omitted"
        }),
        "{row:?}"
    );
    assert!(
        !row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::IncompleteCallers),
        "{row:?}"
    );
    // The recursive edge also has a chain-local discovery gap. Its own
    // call-site frontier remains separate from the two omitted reasons.
    let recursive = rows
        .iter()
        .find(|row| row.call_frames.is_empty())
        .expect("recursive caller");
    assert!(
        recursive.open.iter().any(|open| {
            open.kind == GuardedPathOpenKind::BudgetExceeded
                && open.detail == "2 more reasons omitted"
        }),
        "{recursive:?}"
    );
}

#[test]
fn a_caller_already_on_the_chain_is_a_recurrence_not_an_expansion() {
    let source = "fn a(x: i32) { b(x); }\nfn b(x: i32) { a(x); }";
    let (rows, _) = input_port_rows(source, "function", "a", 3);
    assert!(
        rows.iter().any(|row| row
            .open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::RecursionCycle)),
        "{rows:?}"
    );
    assert!(rows.iter().all(|row| !row.complete), "{rows:?}");
}

#[test]
fn what_one_caller_cannot_prove_is_that_callers_own_open_row() {
    // `direct` calls `get` as a method, `ufcs` as an associated function whose
    // receiver the binding does not map exactly: the first composes a row, the
    // second is its own open row, and its reason is on no other.
    let source = "struct S { n: i32 }\nimpl S { fn get(&self) -> i32 { self.n } }\nfn direct(s: &S) -> i32 { s.get() }\nfn ufcs(s: &S) -> i32 { S::get(s) }";
    let (rows, _) = input_port_rows(source, "method", "get", 1);
    let disagree = |row: &CodeQueryValueTransfer| {
        row.open
            .iter()
            .any(|open| open.detail.contains("disagree about the receiver"))
    };
    let composed: Vec<_> = rows
        .iter()
        .filter(|row| !row.call_frames.is_empty())
        .collect();
    let own: Vec<_> = rows
        .iter()
        .filter(|row| row.call_frames.is_empty())
        .collect();
    assert_eq!(composed.len(), 1, "{rows:?}");
    assert_eq!(own.len(), 1, "{rows:?}");
    assert!(!disagree(composed[0]) && disagree(own[0]), "{rows:?}");
}

#[test]
fn bindings_of_callers_that_do_not_fit_leave_the_entry_open_with_a_retention_cut() {
    let source = "fn sink_in(v: i32) {}\nfn caller(z: i32) { sink_in(z); }";
    let (whole, _) = input_port_rows(source, "function", "sink_in", 1);
    assert!(
        whole.iter().all(|row| !row.call_frames.is_empty()),
        "{whole:?}"
    );
    super::value_transfers_interproc::REFUSE_BINDING_CHARGE.with(|refuse| refuse.set(true));
    let (rows, diagnostics) = input_port_rows(source, "function", "sink_in", 1);
    super::value_transfers_interproc::REFUSE_BINDING_CHARGE.with(|refuse| refuse.set(false));
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0].call_frames.is_empty() && !rows[0].complete,
        "{rows:?}"
    );
    assert!(
        rows[0].open.iter().any(|open| {
            open.kind == GuardedPathOpenKind::BudgetExceeded
                && open
                    .detail
                    .contains("bindings of the callers could not be retained")
        }),
        "{:?}",
        rows[0].open
    );
    let stops = budget_stops(&diagnostics);
    assert_eq!(stops.len(), 1, "{diagnostics:?}");
    assert!(stops[0].contains("by the resident budget"), "{stops:?}");
}

#[test]
fn a_cancellation_while_a_caller_is_summarized_returns_no_rows() {
    let source = "fn sink_in(v: i32) {}\nfn caller_formal(z: i32) { sink_in(z); }";
    super::value_transfers::CANCEL_IN_SUMMARY_OF
        .with(|name| *name.borrow_mut() = Some("caller_formal".to_owned()));
    let (rows, diagnostics) = input_port_rows(source, "function", "sink_in", 1);
    super::value_transfers::CANCEL_IN_SUMMARY_OF.with(|name| *name.borrow_mut() = None);
    assert!(rows.is_empty(), "{rows:?}");
    assert!(
        diagnostics
            .iter()
            .any(|(code, _, _)| *code == CodeQueryDiagnosticCode::Cancelled),
        "{diagnostics:?}"
    );
    assert!(budget_stops(&diagnostics).is_empty(), "{diagnostics:?}");
}

/// Whether the whole query reports complete, as the response states it.
fn value_transfer_is_complete(source: &str, sexp: &str) -> bool {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"transfer_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(sexp).unwrap();
    let response = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
    );
    matches!(
        response.result().unwrap().completion(),
        CodeQueryCompletion::Complete
    )
}

#[test]
fn a_recursive_input_matches_the_port_it_selected_not_its_source() {
    // The callers' actual replaces the source: `middle(42)` makes the literal the
    // origin, and the continued row is found by the formal it was made for.
    let source = "fn sink(x: i32) {}\nfn middle(x: i32) { sink(x); }\nfn outer() { middle(42); }";
    let (rows, _) = input_port_rows(source, "function", "sink", 2);
    let literal: Vec<_> = rows
        .iter()
        .filter(|row| row.source.written_operand.as_deref() == Some("42"))
        .collect();
    assert_eq!(literal.len(), 1, "{rows:?}");
    assert_eq!(literal[0].call_frames.len(), 2, "{literal:?}");
    assert!(literal[0].complete, "{literal:?}");
    // A different formal of the intermediate caller is not selected.
    let source =
        "fn sink(x: i32) {}\nfn middle(a: i32, b: i32) { sink(b); }\nfn outer() { middle(1, 2); }";
    let (rows, _) = input_port_rows(source, "function", "sink", 2);
    let origins: Vec<_> = rows
        .iter()
        .map(|row| row.source.written_operand.as_deref())
        .collect();
    assert_eq!(origins, [Some("2")], "{rows:?}");
}

#[test]
fn a_recursive_caller_does_not_open_an_unrelated_proven_caller() {
    // `sink` calls itself and `start` calls it: the self-call is its own open row
    // and `start`'s row carries nothing of it.
    let source = "fn sink(x: i32) { if x > 0 { sink(x - 1); } }\nfn start() { sink(42); }";
    let (rows, _) = input_port_rows(source, "function", "sink", 1);
    let proven: Vec<_> = rows
        .iter()
        .filter(|row| row.source.written_operand.as_deref() == Some("42"))
        .collect();
    assert_eq!(proven.len(), 1, "{rows:?}");
    assert!(
        proven[0]
            .open
            .iter()
            .all(|open| open.kind != GuardedPathOpenKind::RecursionCycle),
        "{:?}",
        proven[0].open
    );
    assert!(
        rows.iter().any(|row| row
            .open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::RecursionCycle)),
        "{rows:?}"
    );
}

#[test]
fn a_caller_that_cannot_be_bound_makes_the_query_incomplete() {
    // The UFCS call's receiver is not mapped exactly, so that caller's row is
    // open; the query says so, in a diagnostic and in its completion.
    let source = "struct S { n: i32 }\nimpl S { fn get(&self) -> i32 { self.n } }\nfn ufcs(s: &S) -> i32 { S::get(s) }";
    let sexp = r#"(value-transfers :port input :depth 1 (procedure-of (method :name "get")))"#;
    let (rows, diagnostics) = value_transfer_query(source, sexp);
    assert!(
        rows.iter().any(|row| row
            .open
            .iter()
            .any(|open| open.detail.contains("disagree about the receiver"))),
        "{rows:?}"
    );
    assert!(
        diagnostics.iter().any(|(code, incompleteness, message)| {
            *code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                && *incompleteness == Incompleteness::Content
                && message.contains("disagree about the receiver")
        }),
        "{diagnostics:?}"
    );
    assert!(!value_transfer_is_complete(source, sexp));
}

#[test]
fn a_field_read_through_a_forwarded_formal_keeps_its_path() {
    // `middle` reads `t.n` and `outer` passes its own formal (or a field of it):
    // the origin is outer's formal with the path the read named, not the whole
    // formal.
    let tail =
        "struct S { n: i32, inner: Box<S> }\nfn sink(x: i32) {}\nfn middle(t: S) { sink(t.n); }\n";
    for (outer, path) in [
        ("fn outer(s: S) { middle(s); }", vec!["n"]),
        ("fn outer(s: S) { middle(s.inner); }", vec!["inner", "n"]),
    ] {
        let (rows, _) = input_port_rows(&format!("{tail}{outer}"), "function", "sink", 2);
        assert_eq!(rows.len(), 1, "{outer}: {rows:?}");
        let source = &rows[0].source;
        assert_eq!(
            source.kind,
            ValueTransferEndpointKind::InputField,
            "{outer}"
        );
        let place = source.place.as_ref().expect("a place");
        assert_eq!(place.port, ContractPort::Formal { index: 0 }, "{outer}");
        assert_eq!(place.path, path, "{outer}");
        assert!(rows[0].complete, "{outer}: {rows:?}");
    }
    // An origin that is not a formal place cannot be projected: it stays open.
    let (rows, _) = input_port_rows(
        &format!("{tail}fn outer() {{ middle(5); }}"),
        "function",
        "sink",
        2,
    );
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].source.kind, ValueTransferEndpointKind::Open);
    assert!(
        rows[0].open.iter().any(|open| {
            open.detail.contains("unmodeled_field_projection") && open.file.is_some()
        }),
        "{:?}",
        rows[0].open
    );
}

#[test]
fn a_forwarded_formal_expands_only_the_input_it_came_from() {
    // Three-parameter forwarders, one formal forwarded: each level builds the one
    // input row it needs, so the nested summaries are about the depth (two per
    // level and the last caller's actual) and not the parameters to the depth.
    let source = "fn sink(x: i32) {}\nfn f1(a: i32, b: i32, c: i32) { sink(a); }\nfn f2(a: i32, b: i32, c: i32) { f1(a, b, c); }\nfn f3(a: i32, b: i32, c: i32) { f2(a, b, c); }\nfn top() { f3(1, 2, 3); }";
    super::value_transfers_interproc::NESTED_SUMMARY_CAP.with(|cap| cap.set(7));
    let (rows, diagnostics) = input_port_rows(source, "function", "sink", 4);
    super::value_transfers_interproc::NESTED_SUMMARY_CAP.with(|cap| cap.set(256));
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].complete, "{rows:?}");
    assert_eq!(rows[0].source.written_operand.as_deref(), Some("1"));
    assert!(budget_stops(&diagnostics).is_empty(), "{diagnostics:?}");
}

#[test]
fn a_function_with_external_linkage_is_never_a_complete_caller_discovery() {
    // A private function can still be called from outside the workspace by its
    // ABI or its exported symbol, in each spelling.
    for source in [
        "extern \"C\" fn f(x: i32) {}",
        "extern fn f(x: i32) {}",
        "#[no_mangle]\nfn f(x: i32) {}",
        "#[export_name = \"x\"]\nfn f(x: i32) {}",
        "#[unsafe(no_mangle)]\nextern \"C\" fn f(x: i32) {}",
        "#[unsafe(export_name = \"x\")]\nfn f(x: i32) {}",
    ] {
        let (rows, _) = input_port_rows(source, "function", "f", 1);
        assert_eq!(rows.len(), 1, "{source}: {rows:?}");
        assert!(!rows[0].complete, "{source}: {rows:?}");
        assert!(
            rows[0].open.iter().any(|open| {
                open.kind == GuardedPathOpenKind::IncompleteCallers
                    && open
                        .detail
                        .contains("called by the runtime, the linker or a macro")
            }),
            "{source}: {:?}",
            rows[0].open
        );
    }
    // A plain private function with no callers still closes.
    let (rows, _) = input_port_rows("fn f(x: i32) {}", "function", "f", 1);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].complete, "{rows:?}");
}

#[test]
fn a_partly_proven_incoming_transfer_stops_open_at_the_binding() {
    // `id_ref(w)` converts a `&Wrapper` to a `&i32` through a user `Deref`: the
    // caller's `w` is not the value the formal receives, so the input is open at
    // the binding and the actual is not traced.
    let source = "struct Wrapper(i32);\nimpl std::ops::Deref for Wrapper { type Target = i32; fn deref(&self) -> &i32 { &self.0 } }\nfn id_ref(x: &i32) -> &i32 { x }\nfn through_deref(w: &Wrapper) -> &i32 { id_ref(w) }";
    let sexp = r#"(value-transfers :port input :depth 1 (procedure-of (function :name "id_ref")))"#;
    let (rows, diagnostics) = value_transfer_query(source, sexp);
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert!(!row.complete, "{row:?}");
    assert!(
        row.call_frames.is_empty() && row.transfers.is_empty(),
        "{row:?}"
    );
    assert!(
        row.open.iter().any(|open| {
            open.kind == GuardedPathOpenKind::ExitOperandOpen
                && open
                    .detail
                    .contains("actual_binding: the transfer into id_ref is partial")
        }),
        "{:?}",
        row.open
    );
    assert!(
        row.open.iter().any(|open| {
            open.kind == GuardedPathOpenKind::SemanticGap
                && open.detail.contains("the transfer into id_ref is partial")
        }),
        "{:?}",
        row.open
    );
    assert!(!diagnostics.is_empty());
    assert!(!value_transfer_is_complete(source, sexp));
}

#[test]
fn an_actual_that_calls_the_callee_again_is_not_a_recurrence() {
    // `id(id(1))`: the outer call's actual is the inner call, evaluated in the
    // caller's frame before the outer callee is entered, so entering `id` for it
    // is not a recursion and the literal is the origin.
    let source = "fn id(x: i32) -> i32 { x }\nfn caller() { id(id(1)); }";
    let (rows, _) = input_port_rows(source, "function", "id", 2);
    let literal = rows
        .iter()
        .filter(|row| row.source.written_operand.as_deref() == Some("1"))
        .count();
    assert_eq!(literal, 2, "{rows:?}");
    assert!(
        rows.iter().all(|row| {
            row.source.kind != ValueTransferEndpointKind::Recurrence
                && row
                    .open
                    .iter()
                    .all(|open| open.kind != GuardedPathOpenKind::RecursionCycle)
        }),
        "{rows:?}"
    );
}

#[test]
fn a_field_of_a_formal_that_may_be_written_before_the_read_is_not_forwarded() {
    // `middle` reads `t.n` and `outer` passes its formal. Forwarded as the
    // formal's field only if nothing on the route before the read may write,
    // borrow, capture or call into the state.
    let head = "struct S { n: i32 }\nfn sink(x: i32) {}\nfn mutate(s: &mut S) {}\nfn other() {}\n";
    let forwarded = |middle: &str| -> Vec<CodeQueryValueTransfer> {
        let source = format!("{head}{middle}\nfn outer(s: S) {{ middle(s); }}");
        input_port_rows(&source, "function", "sink", 2).0
    };
    // Plain and a `let` before the read still forward: nothing can write.
    for middle in [
        "fn middle(t: S) { sink(t.n); }",
        "fn middle(t: S) { let k = 1; sink(t.n); }",
    ] {
        let rows = forwarded(middle);
        assert_eq!(rows.len(), 1, "{middle}: {rows:?}");
        assert_eq!(
            rows[0].source.kind,
            ValueTransferEndpointKind::InputField,
            "{middle}"
        );
        assert!(rows[0].complete, "{middle}: {rows:?}");
    }
    // A call, a borrow, a store through a mutable binding or `&mut` on the route
    // stay open.
    for middle in [
        "fn middle(t: S) { other(); sink(t.n); }",
        "fn middle(t: S) { let r = &t; sink(t.n); }",
        "fn middle(mut t: S) { t.n = 9; sink(t.n); }",
        "fn middle(mut t: S) { mutate(&mut t); sink(t.n); }",
    ] {
        let rows = forwarded(middle);
        assert_eq!(rows.len(), 1, "{middle}: {rows:?}");
        assert_ne!(
            rows[0].source.kind,
            ValueTransferEndpointKind::InputField,
            "{middle}"
        );
        assert!(!rows[0].complete, "{middle}: {rows:?}");
    }
    let rows = forwarded("fn middle(t: S) { other(); sink(t.n); }");
    assert!(
        rows[0]
            .open
            .iter()
            .any(|open| open.detail.contains("may be written before the read")),
        "{:?}",
        rows[0].open
    );
}

#[test]
fn only_a_plain_function_has_source_callers_alone() {
    // A strict allow-list: an extern ABI, the entry point, and any attribute
    // outside the inert set (an unknown or path-qualified one, `cfg_attr`,
    // `panic_handler`, `unsafe(..)`) keep the discovery open.
    for source in [
        "#[panic_handler]\nfn f(x: i32) {}",
        "#[something_unknown]\nfn f(x: i32) {}",
        "#[foo::inline]\nfn f(x: i32) {}",
        "#[cfg_attr(feature = \"x\", inline)]\nfn f(x: i32) {}",
        "#[inline]\n#[something_unknown]\nfn f(x: i32) {}",
        "fn main(x: i32) {}",
    ] {
        let name = if source.contains("fn main") {
            "main"
        } else {
            "f"
        };
        let (rows, _) = input_port_rows(source, "function", name, 1);
        assert_eq!(rows.len(), 1, "{source}: {rows:?}");
        assert!(!rows[0].complete, "{source}: {rows:?}");
        assert!(
            rows[0]
                .open
                .iter()
                .any(|open| open.kind == GuardedPathOpenKind::IncompleteCallers),
            "{source}: {:?}",
            rows[0].open
        );
    }
    // Inert attributes alone still close.
    for source in [
        "#[inline]\nfn f(x: i32) {}",
        "#[inline]\n#[allow(unused)]\n#[must_use]\nfn f(x: i32) {}",
    ] {
        let (rows, _) = input_port_rows(source, "function", "f", 1);
        assert_eq!(rows.len(), 1, "{source}: {rows:?}");
        assert!(rows[0].complete, "{source}: {rows:?}");
    }
}

#[test]
fn two_callers_that_cannot_be_bound_are_told_apart_by_their_call_sites() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"transfer_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "mod other;\npub struct S { n: i32 }\nimpl S { fn get(&self) -> i32 { self.n } }\nfn ufcs_a(s: &S) -> i32 { S::get(s) }\n",
        )
        .file("src/other.rs", "use crate::S;\nfn ufcs_b(s: &S) -> i32 { S::get(s) }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        r#"(value-transfers :port input :depth 1 (procedure-of (method :name "get")))"#,
    )
    .unwrap();
    let response = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
    );
    let result = response.result().unwrap();
    let mut places: Vec<(String, Option<usize>)> = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::ValueTransfer { value } => Some(value),
            _ => None,
        })
        .flat_map(|row| row.open.iter())
        .filter(|open| open.detail.contains("disagree about the receiver"))
        .map(|open| {
            (
                open.file.clone().unwrap_or_default(),
                open.range.map(|range| range.start_line),
            )
        })
        .collect();
    places.sort();
    assert_eq!(
        places,
        [
            ("src/lib.rs".to_owned(), Some(4)),
            ("src/other.rs".to_owned(), Some(2))
        ],
        "{result:?}"
    );
}

#[test]
fn a_single_result_can_use_the_last_pipeline_slot() {
    // The function and its procedure take two pipeline rows; one slot is left.
    // The rows composed in between must not spend it: the one seed row is
    // returned, closed and complete.
    let source = "fn h() -> i32 { 7 }\nfn g() -> i32 { h() }\nfn f() -> i32 { g() }";
    let (rows, diagnostics) = value_transfer_query_with(
        source,
        r#"(value-transfers :port return :depth 3 (procedure-of (function :name "f")))"#,
        CodeQueryExecutionLimits {
            max_pipeline_rows: 3,
            ..CodeQueryExecutionLimits::default()
        },
    );
    assert_eq!(rows.len(), 1, "{diagnostics:?}");
    assert!(rows[0].complete, "{:?}", rows[0]);
    assert_eq!(rows[0].source.written_operand.as_deref(), Some("7"));
}

#[test]
fn actuals_traced_inside_one_another_stop_at_a_bound() {
    // Each `let x = id(x)` traces the previous one at the same depth: past the
    // bound the origin is open with a budget frontier and one operational stop.
    let lets: String = (0..24).map(|_| "let x = id(x); ").collect();
    let source = format!("fn id(v: i32) -> i32 {{ v }}\nfn f(x: i32) -> i32 {{ {lets}x }}");
    let (rows, diagnostics) = value_transfer_result(&source, "f", 1);
    assert!(!rows.is_empty(), "{diagnostics:?}");
    assert!(
        rows.iter().all(|row| !row.complete
            && row
                .open
                .iter()
                .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded)),
        "{rows:?}"
    );
    // The bound is one stop; the transfer cap the long chain also hits is its own.
    let stops = budget_stops(&diagnostics);
    let bound = stops
        .iter()
        .filter(|stop| stop.contains("actuals traced inside one another"))
        .count();
    assert_eq!(bound, 1, "{diagnostics:?}");
    assert_eq!(stops.len(), 2, "{diagnostics:?}");
}

#[test]
fn a_cut_seed_row_set_is_reported_and_marked() {
    // The seed's own rows are cut at the pipeline's row cap, at depth 0 and at
    // depth 1 (where the expansion runs): the cut is one operational budget
    // stop and every row left carries its frontier.
    let source = "fn many(c: i32) -> i32 { if c == 0 { return 1; } if c == 1 { return 2; } if c == 2 { return 3; } 4 }";
    for depth in [0, 1] {
        let (rows, diagnostics) = value_transfer_query_with(
            source,
            &format!(
                r#"(value-transfers :port return :depth {depth} (procedure-of (function :name "many")))"#
            ),
            CodeQueryExecutionLimits {
                max_pipeline_rows: 3,
                ..CodeQueryExecutionLimits::default()
            },
        );
        assert!(!rows.is_empty(), "{depth}: {diagnostics:?}");
        for row in &rows {
            assert!(
                row.open
                    .iter()
                    .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded),
                "{depth}: {:?}",
                row.open
            );
        }
        let stops = budget_stops(&diagnostics);
        assert_eq!(stops.len(), 1, "{depth}: {diagnostics:?}");
        assert!(
            stops[0].contains("cut a row set at the row cap"),
            "{depth}: {stops:?}"
        );
    }
}

#[test]
fn a_nested_resident_refusal_never_leaves_a_complete_row() {
    // Sweep the resident ceiling across a seed that enters a callee: wherever the
    // pool refuses something, whether in the seed, the nested summary or the
    // walk's own charge, the answer is an operational budget stop and no row of
    // it is complete; where nothing is refused, the callee's literal is the origin.
    let source = "fn g() -> i32 { 7 }\nfn f() -> i32 { g() }";
    let (mut refused, mut whole) = (false, false);
    for ceiling in [6000, 12_000, 18_000, 24_000, 25_500, 30_000] {
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(ceiling));
        let (rows, diagnostics) = value_transfer_result(source, "f", 1);
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(usize::MAX));
        let stopped = diagnostics.iter().any(|(code, incompleteness, _)| {
            *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *incompleteness == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
        });
        for row in &rows {
            assert!(
                !stopped || !row.complete,
                "{ceiling}: a complete row after a budget stop: {row:?} {diagnostics:?}"
            );
        }
        refused |= stopped;
        whole |= !stopped && rows.iter().any(|row| row.complete);
    }
    assert!(
        refused && whole,
        "the sweep must cover a refusal and a whole answer"
    );
}

#[test]
fn a_callee_summary_that_fails_leaves_the_caller_row_open_with_the_cut() {
    // The callee's own summary cannot be made: its routes are unknown, not
    // absent, so the row that enters it stays open and reports one budget stop.
    let source = "fn g() -> i32 { 7 }\nfn f() -> i32 { g() }";
    let (whole, _) = value_transfer_result(source, "f", 1);
    super::exit_run::FAIL_SUMMARY_OF.with(|name| {
        *name.borrow_mut() = Some((
            "g".to_owned(),
            Incompleteness::Operational(DiagnosticExecutionCause::Budget),
        ))
    });
    let (cut, diagnostics) = value_transfer_result(source, "f", 1);
    super::exit_run::FAIL_SUMMARY_OF.with(|name| *name.borrow_mut() = None);
    assert!(whole.iter().all(|row| row.complete), "{whole:?}");
    assert!(!cut.is_empty(), "the caller row is kept: {diagnostics:?}");
    for row in &cut {
        assert!(!row.complete, "{row:?}");
        assert!(
            row.open.iter().any(|open| {
                open.kind == GuardedPathOpenKind::BudgetExceeded
                    && open.detail.contains("summary could not be made")
            }),
            "{:?}",
            row.open
        );
    }
    // The summary reported its own refusal with its specific root, and the walk
    // added nothing: exactly one stop.
    let stops = budget_stops(&diagnostics);
    assert_eq!(stops, ["a forced summary refusal"], "{diagnostics:?}");
}

#[test]
fn value_transfer_ports_never_share_an_identity() {
    // Two actuals with one source, an argument and the formal it reads, and the
    // port kinds at one site differ only by selected port.
    let source = "fn sink(a: i32, b: i32) {}\nfn f(x: i32) { sink(x, x); }";
    let (rows, _) = value_transfer_query(
        source,
        r#"(union (value-transfers :port argument :depth 0 (procedure-of (function :name "f")))
                  (value-transfers :port input :depth 0 (procedure-of (function :name "f"))))"#,
    );
    let mut kinds: Vec<_> = rows
        .iter()
        .map(|row| (row.selected_port.kind.label(), row.selected_port.ordinal))
        .collect();
    kinds.sort();
    assert_eq!(
        kinds,
        [
            ("argument", Some(0)),
            ("argument", Some(1)),
            ("formal", Some(0))
        ],
        "{rows:?}"
    );
    let mut ids: Vec<_> = rows.iter().map(|row| &row.transfer_id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3);
}

#[test]
fn value_transfers_of_different_depths_keep_distinct_identities() {
    // The transfer id is the pipeline key: the depth-boundary row and the row
    // the same call has at depth 2, which now enters the callee and ends at the
    // caller's own formal, must both survive a union.
    let source = "fn source(x: i32) -> i32 { x }\nfn f(x: i32) -> i32 { source(x) }";
    let (rows, _) = value_transfer_query(
        source,
        r#"(union (value-transfers :depth 0 (procedure-of (function :name "f")))
                  (value-transfers :depth 2 (procedure-of (function :name "f"))))"#,
    );
    let mut proofs: Vec<_> = rows
        .iter()
        .map(|row| (row.depth_requested, row.proof))
        .collect();
    proofs.sort_by_key(|(depth, _)| *depth);
    assert_eq!(
        proofs,
        [
            (0, ValueTransferProof::Closed),
            (2, ValueTransferProof::Closed)
        ],
        "{rows:?}"
    );
    assert_ne!(rows[0].transfer_id, rows[1].transfer_id);
}

#[test]
fn value_transfer_budget_anchors_emit_no_rows() {
    // A refused path enumeration leaves an anchor with no route, which still
    // carries a payload. It must not become a row, and the refusal is one
    // operational budget stop, not a content gap.
    let source = "fn f(c: bool, x: i32) -> i32 { let y = if c { x } else { 1 }; y }";
    let mut single_refusal = false;
    for ceiling in (0..13).map(|step| 11000 + step * 3000) {
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(ceiling));
        let (rows, diagnostics) = value_transfer_result(source, "f", 0);
        super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|pool| pool.set(usize::MAX));
        assert!(
            rows.iter().all(|row| row.route_count > 0),
            "{ceiling}: an anchor became a row: {rows:?}"
        );
        assert!(
            !diagnostics
                .iter()
                .any(
                    |(_, incompleteness, message)| *incompleteness == Incompleteness::Content
                        && message.contains("BudgetExceeded")
                ),
            "{ceiling}: {diagnostics:?}"
        );
        let budget_stops = diagnostics
            .iter()
            .filter(|(code, incompleteness, _)| {
                *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    && *incompleteness
                        == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
            })
            .count();
        single_refusal |= budget_stops == 1 && rows.is_empty();
    }
    assert!(
        single_refusal,
        "no ceiling refused the exit's paths with one operational budget diagnostic"
    );
}

#[test]
fn value_transfer_nested_constructors_past_the_cap_keep_the_port_end() {
    // 70 nested constructors compose more transfers than a row keeps. The kept
    // ones must be the end nearest the return, not the origin end.
    let depth = 70;
    let ty = format!("{}i32{}", "Option<".repeat(depth), ">".repeat(depth));
    let value = format!("{}x{}", "Some(".repeat(depth), ")".repeat(depth));
    let source = format!("fn f(x: i32) -> {ty} {{ {value} }}");
    let (rows, diagnostics) = value_transfer_result(&source, "f", 0);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_cut_is_an_operational_budget_stop(&diagnostics, 64);
    let row = &rows[0];
    assert_connected_to_the_port(row);
    assert_eq!(row.transfers.len(), 64);
    assert_eq!(row.source.kind, ValueTransferEndpointKind::Open);
    assert_eq!(row.proof, ValueTransferProof::OpenPrefix);
    assert!(!row.complete);
    assert!(
        row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded),
        "{:?}",
        row.open
    );
    // Every kept transfer after the first constructor is a construct nearest the
    // port: the chain was cut at the origin, which is where `x` is.
    assert_eq!(
        row.transfers[row.transfers.len() - 2].tag,
        ValueTransferTag::Construct
    );
}

#[test]
fn contract_case_ids_are_deterministic_and_distinguish_outcomes() {
    let source = "fn f(c: bool, x: i32) -> Result<i32, i32> { if c { Ok(x) } else { Err(x) } }";
    let first = contract_case_rows(source, "f");
    let second = contract_case_rows(source, "f");
    assert_eq!(
        first.iter().map(|row| &row.case_id).collect::<Vec<_>>(),
        second.iter().map(|row| &row.case_id).collect::<Vec<_>>()
    );
    assert!(
        first.iter().any(|row| row.kind == ContractCaseKind::Return),
        "{first:?}"
    );
    assert!(
        first.iter().any(|row| row.kind == ContractCaseKind::Error),
        "{first:?}"
    );
    let mut ids: Vec<_> = first.iter().map(|row| &row.case_id).collect();
    ids.sort_unstable();
    assert!(ids.windows(2).all(|pair| pair[0] != pair[1]));
}

#[test]
fn contract_case_payload_alternatives_stay_separate_across_held_arms() {
    let source = "fn f(c: bool, m: &std::sync::Mutex<i32>) -> Result<i32, i32> {\n\
        let g = m.lock().unwrap();\n\
        let r = if c { drop(g); Ok(1) } else { stash(g); Err(2) };\n\
        r\n\
    }";
    // #16292 folds these two arms for guarded-paths: they differ only in the
    // held outcome of `g`, and that difference moves to the arms.
    let guarded = rust(source, "f", "return");
    assert!(
        guarded.rows.iter().any(|row| {
            row.route_count == 2
                && row.alternatives.iter().any(|alt| {
                    alt.arms.len() == 2 && alt.arms.iter().any(|arm| !arm.held.is_empty())
                })
        }),
        "{:?}",
        guarded.rows
    );
    // Both constructors are in the payload slice, so a contract case may not
    // fold them: one row per returned payload.
    let rows = contract_case_rows(source, "f");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|row| row.route_count == 1), "{rows:?}");
    assert!(
        rows.iter().any(|row| row.kind == ContractCaseKind::Return),
        "{rows:?}"
    );
    assert!(
        rows.iter().any(|row| row.kind == ContractCaseKind::Error),
        "{rows:?}"
    );
}

#[test]
fn contract_case_fallthrough_does_not_repeat_a_prior_return() {
    let rows = contract_case_rows("fn f(c: bool) { if c { return; } let _n = 1; }", "f");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        rows.iter()
            .filter(|row| row.exit.exit_or_panic_origin.as_deref() == Some("fallthrough"))
            .count(),
        1,
        "{rows:?}"
    );
    let end = rows
        .iter()
        .find(|row| row.exit.exit_or_panic_origin.as_deref() == Some("fallthrough"))
        .unwrap();
    assert!(
        end.operands
            .iter()
            .any(|operand| operand.leaf == ContractOperandLeaf::Literal
                && operand.written == "()"
                && operand.flow == ContractOperandFlow::Proven),
        "{end:?}"
    );
    assert!(rows.iter().all(|row| row.kind == ContractCaseKind::Return));
}

#[test]
fn contract_case_open_operands_have_a_matching_frontier() {
    let rows = contract_case_rows(
        "fn g() -> i32 { 1 } fn f() -> Result<i32, i32> { Err(g()) }",
        "f",
    );
    assert!(!rows.is_empty());
    assert!(
        rows.iter()
            .flat_map(|row| &row.operands)
            .any(|operand| operand.flow == ContractOperandFlow::Open),
        "{rows:?}"
    );
    for row in &rows {
        for operand in &row.operands {
            if operand.flow == ContractOperandFlow::Open {
                assert!(
                    row.open
                        .iter()
                        .any(|open| open.kind == GuardedPathOpenKind::ExitOperandOpen
                            && open
                                .detail
                                .contains(&format!("operand {} (", operand.index))),
                    "{row:?}"
                );
            }
        }
    }
}

#[test]
fn contract_case_nonunit_fallthrough_reports_missing_divergence() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"contract_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "fn f() -> i32 {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        "(contract-cases :kind all :depth 0 (procedure-of (function :name \"f\")))",
    )
    .unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    assert!(!result.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::ContractCase { value } if value.exit.exit_or_panic_origin.as_deref() == Some("fallthrough"))));
    assert!(
        result.diagnostics.iter().any(|diagnostic| diagnostic.code()
            == CodeQueryDiagnosticCode::SemanticAnalysisPartial
            && diagnostic.message().contains("unmodeled divergence")),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn contract_case_traces_an_immutable_local_copy() {
    let rows = contract_case_rows("fn f(x: i32) -> Result<i32, i32> { let y = x; Ok(y) }", "f");
    let row = rows
        .iter()
        .find(|row| row.kind == ContractCaseKind::Return)
        .expect("a proven Ok exit");
    assert!(
        row.operands
            .iter()
            .any(|operand| operand.leaf == ContractOperandLeaf::Parameter
                && operand.formal_index == Some(0)
                && operand.flow == ContractOperandFlow::Proven),
        "{row:?}"
    );
}

#[test]
fn contract_case_mutable_parameter_is_open() {
    let rows = contract_case_rows("fn f(mut x: i32) -> Result<i32, i32> { Ok(x) }", "f");
    let row = rows
        .iter()
        .find(|row| row.kind == ContractCaseKind::Return)
        .expect("a proven Ok exit");
    assert!(
        row.operands
            .iter()
            .any(|operand| operand.leaf == ContractOperandLeaf::Parameter
                && operand.open_reason == Some(ContractOperandOpenReason::MutableBinding)
                && operand.flow == ContractOperandFlow::Open
                && !operand.reaching_defs.is_empty()),
        "{row:?}"
    );
}

#[test]
fn contract_case_method_result_is_open_without_constructor_lookup() {
    let rows = contract_case_rows("fn f(x: String) -> Result<usize, ()> { Ok(x.len()) }", "f");
    let row = rows
        .iter()
        .find(|row| row.kind == ContractCaseKind::Return)
        .expect("a proven Ok exit");
    assert!(
        row.operands
            .iter()
            .any(|operand| operand.leaf == ContractOperandLeaf::CallResult
                && operand.open_reason == Some(ContractOperandOpenReason::CallResultNotDescribed)
                && operand.flow == ContractOperandFlow::Open),
        "{row:?}"
    );
}

#[test]
fn contract_case_collapsed_and_folded_may_positions_follow_last_must() {
    use super::payload::{Position, Producer, ProducerKind, keep_positions};
    use crate::analyzer::semantic::ProgramPointId;
    let producers: Vec<_> = (0..4)
        .map(|index| Producer {
            point: ProgramPointId::new(index),
            effect: index as usize,
            kind: ProducerKind::Other,
        })
        .collect();
    let at = |index, must| Position {
        index,
        must,
        loop_carried: false,
    };
    let kept = keep_positions(vec![
        (&producers[0], at(1, false)),
        (&producers[1], at(2, true)),
        (&producers[2], at(2, false)),
        (&producers[3], at(4, false)),
    ]);
    assert_eq!(
        kept.iter()
            .map(|(producer, _)| producer.point)
            .collect::<Vec<_>>(),
        vec![producers[3].point, producers[2].point, producers[1].point]
    );
    let tied = keep_positions(vec![
        (&producers[0], at(2, true)),
        (&producers[1], at(2, true)),
    ]);
    assert_eq!(tied.len(), 2);
}

#[test]
fn contract_case_loop_candidates_use_the_final_path_position() {
    use super::payload::last_region_position;
    use crate::analyzer::semantic::ProgramPointId;
    let points: Vec<_> = (0..4).map(ProgramPointId::new).collect();
    let regions = [Some(0), None, Some(0), None];
    assert_eq!(last_region_position(&regions, &points, 3, 0), Some(2));
    assert_eq!(last_region_position(&regions, &points, 1, 0), Some(0));
}

#[test]
fn contract_case_hidden_exit_is_reported_without_rows() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"contract_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "fn f() { mystery!(); loop {} }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        "(contract-cases :kind return :depth 0 (procedure-of (function :name \"f\")))",
    )
    .unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    assert!(
        !result
            .results
            .iter()
            .any(|item| matches!(&item.value, CodeQueryResultValue::ContractCase { .. }))
    );
    assert!(
        result.diagnostics.iter().any(|diagnostic| diagnostic.code()
            == CodeQueryDiagnosticCode::SemanticAnalysisPartial
            && diagnostic.message().contains("HiddenExitOpen")),
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn contract_case_undetermined_survives_return_and_error_filters() {
    let source = "fn f(x: Result<i32, i32>) -> Result<i32, i32> { x }";
    for filter in ["return", "error"] {
        let rows = contract_case_rows_for_kind(source, "f", filter);
        assert!(
            rows.iter()
                .any(|row| row.kind == ContractCaseKind::Undetermined
                    && row.open.iter().any(|frontier| frontier.kind
                        == GuardedPathOpenKind::OutcomeConstructorUnresolved)),
            "{filter}: {rows:?}"
        );
    }
}

#[test]
fn contract_case_try_origin_indexes_the_outcome_operand() {
    let rows = contract_case_rows(
        "fn g() -> Result<i32, i32> { Ok(1) } fn f() -> Result<i32, i32> { Ok(g()?) }",
        "f",
    );
    let row = rows
        .iter()
        .find(|row| row.origin.kind == ContractErrorOriginKind::TryPropagation)
        .expect("a residual exit");
    let index = row
        .origin
        .try_operand
        .expect("the residual has its operand");
    assert_eq!(row.kind, ContractCaseKind::Error);
    assert!(
        row.outcome.as_ref().unwrap().operands.contains(&index),
        "{row:?}"
    );
    assert_eq!(
        row.operands[index as usize].open_reason,
        Some(ContractOperandOpenReason::ResidualConversion)
    );
}

/// The residual exits of one `?`-containing Rust function.
fn try_propagation_rows(source: &str) -> Vec<CodeQueryContractCase> {
    contract_case_rows_for_kind(source, "f", "error")
        .into_iter()
        .filter(|row| row.origin.kind == ContractErrorOriginKind::TryPropagation)
        .collect()
}

#[brokk_bifrost_test_macros::hardwon(
    "#16103: an Option `?` residual reported complete with a null try_operand because the lowering's fresh None carried no flow from the operand"
)]
#[test]
fn contract_case_option_try_operand_is_the_parameter_leaf() {
    let rows = try_propagation_rows("fn f(x: Option<i32>) -> Option<i32> { Some(x?) }");
    let row = rows
        .iter()
        .find(|row| row.origin.conversion == ContractErrorConversion::OptionNone)
        .expect("the Option residual");
    let index = row
        .origin
        .try_operand
        .expect("a complete row names its try operand");
    let operand = &row.operands[index as usize];
    assert_eq!(operand.leaf, ContractOperandLeaf::Parameter);
    assert_eq!(operand.formal_index, Some(0));
    assert_eq!(operand.written, "x");
    assert_eq!(operand.flow, ContractOperandFlow::Proven);
    assert!(row.open.is_empty(), "{:?}", row.open);
    assert!(row.complete);
}

#[brokk_bifrost_test_macros::hardwon(
    "#16103: an Option `?` operand with no unique exact-range value was claimed complete without a try operand"
)]
#[test]
fn contract_case_untraced_try_operand_stays_open() {
    // The outer `?` tests `x?`. That operand's range carries both the inner
    // continuation value and the inner residual's fresh None, so no unique
    // exact-range value exists and the operand must stay open.
    let rows = try_propagation_rows("fn f(x: Option<Option<i32>>) -> Option<i32> { Some(x??) }");
    assert!(rows.len() >= 2, "{rows:?}");
    let row = rows
        .iter()
        .find(|row| {
            row.origin
                .try_operand
                .and_then(|index| row.operands.get(index as usize))
                .is_some_and(|operand| operand.flow == ContractOperandFlow::Open)
        })
        .expect("the outer residual has an untraced operand");
    let index = row.origin.try_operand.expect("a row names its try operand");
    let operand = &row.operands[index as usize];
    assert_eq!(operand.leaf, ContractOperandLeaf::Opaque);
    assert_eq!(
        operand.open_reason,
        Some(ContractOperandOpenReason::TryOperandUntraced)
    );
    assert!(!row.complete);
    assert!(
        row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::ExitOperandOpen),
        "{:?}",
        row.open
    );
}

#[test]
fn contract_case_proofs_are_batched_once_per_file() {
    identities::FILE_BATCHES.with(|count| count.set(0));
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"contract_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "fn f1() -> Option<i32> { Some(1) } fn f2() -> Option<i32> { None }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        "(contract-cases :kind all :depth 0 (procedure-of (function :name/regex \"^f[12]$\")))",
    )
    .unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    assert!(result.results.len() >= 2, "{:?}", result.diagnostics);
    assert_eq!(identities::FILE_BATCHES.with(std::cell::Cell::get), 1);
}

#[brokk_bifrost_test_macros::hardwon(
    "#16103: per-file contract-case identity tables accumulated for the whole query and starved later files"
)]
#[test]
fn contract_case_identity_tables_do_not_accumulate_across_files() {
    identities::FILE_BATCHES.with(|count| count.set(0));
    let mut project = InlineTestProject::with_language(Language::Rust).file(
        "Cargo.toml",
        "[package]\nname = \"contract_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let mut lib = String::new();
    for index in 0..4 {
        lib.push_str(&format!("mod m{index};\n"));
        project = project.file(
            format!("src/m{index}.rs"),
            format!("pub fn f{index}() -> Option<i32> {{ Some({index}) }}"),
        );
    }
    let project = project.file("src/lib.rs", &lib).build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        "(contract-cases :kind all :depth 0 (procedure-of (function :name/regex \"^f[0-9]$\")))",
    )
    .unwrap();
    // One file's table fits; the tables of two files together do not.
    super::super::semantic::CONTRACT_CASE_IDENTITY_POOL_BYTES.with(|ceiling| ceiling.set(1_000));
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    super::super::semantic::CONTRACT_CASE_IDENTITY_POOL_BYTES
        .with(|ceiling| ceiling.set(usize::MAX));
    let result = response.result().unwrap();
    let files: BTreeSet<_> = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::ContractCase { value } => Some(value.exit.file.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(files.len(), 4, "{files:?} {:?}", result.diagnostics);
    assert!(
        result
            .diagnostics
            .iter()
            .all(|diagnostic| !format!("{diagnostic:?}")
                .contains("could not retain Rust identities")),
        "{:?}",
        result.diagnostics
    );
    assert_eq!(identities::FILE_BATCHES.with(std::cell::Cell::get), 4);
}

#[test]
fn contract_case_assertion_predicate_is_explicitly_open() {
    let rows = contract_case_rows("fn f(x: bool) { assert!(x); }", "f");
    let row = rows
        .iter()
        .find(|row| row.origin.kind == ContractErrorOriginKind::AssertMacro)
        .expect("an assertion exit");
    assert_eq!(row.origin.predicate.len(), 1);
    let index = row.origin.predicate[0];
    assert_eq!(row.operands[index as usize].written, "x");
    assert_eq!(
        row.operands[index as usize].leaf,
        ContractOperandLeaf::Parameter
    );
    assert_eq!(row.operands[index as usize].formal_index, Some(0));
    assert_eq!(
        row.operands[index as usize].open_reason,
        Some(ContractOperandOpenReason::PredicateNotInGuards)
    );
    assert!(
        row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::ExitOperandOpen
                && open.detail.contains("predicate_not_in_guards")),
        "{row:?}"
    );
    assert_eq!(
        row.open
            .iter()
            .filter(|open| open.kind == GuardedPathOpenKind::ExitOperandOpen)
            .count(),
        1,
        "{row:?}"
    );
}

#[test]
fn contract_case_field_leaf_names_the_base_and_load() {
    let rows = contract_case_rows(
        "struct S { value: i32 } fn f(s: S) -> Result<i32, i32> { Ok(s.value) }",
        "f",
    );
    let row = rows
        .iter()
        .find(|row| {
            row.operands
                .iter()
                .any(|operand| operand.leaf == ContractOperandLeaf::Field)
        })
        .unwrap_or_else(|| panic!("a proven field load: {rows:#?}"));
    let operand = row
        .operands
        .iter()
        .find(|operand| operand.leaf == ContractOperandLeaf::Field)
        .unwrap();
    assert_eq!(operand.base_binding.as_deref(), Some("s"));
    assert_eq!(operand.field_name.as_deref(), Some("value"));
    assert_eq!(operand.written, "s.value");
    assert!(operand.range.is_some());
}

#[test]
fn contract_case_equality_assertion_has_both_source_operands() {
    let rows = contract_case_rows("fn f(x: i32, y: i32) { assert_eq!(x, y); }", "f");
    let row = rows
        .iter()
        .find(|row| row.origin.kind == ContractErrorOriginKind::AssertMacro)
        .expect("an assertion exit");
    assert_eq!(row.origin.predicate.len(), 2, "{row:?}");
    for (position, index) in row.origin.predicate.iter().enumerate() {
        let operand = &row.operands[*index as usize];
        assert_eq!(operand.written, ["x", "y"][position]);
        assert_eq!(operand.leaf, ContractOperandLeaf::Parameter);
        assert_eq!(operand.formal_index, Some(position as u32));
        assert_eq!(
            operand.open_reason,
            Some(ContractOperandOpenReason::PredicateNotInGuards)
        );
    }
}

#[test]
fn contract_case_assertion_call_keeps_its_flow_and_guard_reasons() {
    let rows = contract_case_rows(
        "fn check(x: bool) -> bool { x } fn f(x: bool) { assert!(check(x)); }",
        "f",
    );
    let row = rows
        .iter()
        .find(|row| row.origin.kind == ContractErrorOriginKind::AssertMacro)
        .expect("an assertion exit");
    let operand = &row.operands[row.origin.predicate[0] as usize];
    assert_eq!(operand.leaf, ContractOperandLeaf::CallResult);
    assert_eq!(
        operand.open_reason,
        Some(ContractOperandOpenReason::CallResultNotDescribed)
    );
    assert!(
        row.open
            .iter()
            .any(|open| open.detail.contains("call_result_not_described")
                && open.detail.contains("predicate_not_in_guards"))
    );
}

#[test]
fn contract_case_unconditional_false_assertion_has_proven_literal() {
    let rows = contract_case_rows("fn f() { assert!(false); }", "f");
    let row = rows
        .iter()
        .find(|row| row.origin.kind == ContractErrorOriginKind::AssertMacro)
        .expect("an assertion exit");
    assert_eq!(row.origin.predicate.len(), 1);
    let operand = &row.operands[row.origin.predicate[0] as usize];
    assert_eq!(operand.written, "false");
    assert_eq!(operand.leaf, ContractOperandLeaf::Literal);
    assert_eq!(operand.flow, ContractOperandFlow::Proven);
    assert!(
        !row.open
            .iter()
            .any(|open| open.detail.contains("predicate_not_in_guards"))
    );
}

#[test]
fn contract_case_missing_assertion_operand_keeps_both_reasons() {
    let rows = contract_case_rows("fn f() { assert!(); }", "f");
    let row = rows
        .iter()
        .find(|row| row.origin.kind == ContractErrorOriginKind::AssertMacro)
        .expect("an assertion exit");
    assert_eq!(row.origin.predicate.len(), 1);
    let index = row.origin.predicate[0];
    assert_eq!(
        row.operands[index as usize].open_reason,
        Some(ContractOperandOpenReason::MacroOperandUnlowered)
    );
    assert!(
        row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::ExitOperandOpen
                && open.detail.contains("macro_operand_unlowered")),
        "{row:?}"
    );
    assert!(
        row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::ExitOperandOpen
                && open.detail.contains("predicate_not_in_guards")),
        "{row:?}"
    );
    assert_eq!(
        row.open
            .iter()
            .filter(|open| open.kind == GuardedPathOpenKind::ExitOperandOpen)
            .count(),
        1,
        "{row:?}"
    );
}

#[test]
fn contract_case_mutable_parameter_lists_its_latest_reaching_definition() {
    let rows = contract_case_rows(
        "fn f(mut x: i32) -> Result<i32, i32> { x = 1; x = 2; Ok(x) }",
        "f",
    );
    let row = rows
        .iter()
        .find(|row| row.kind == ContractCaseKind::Return)
        .expect("a proven Ok exit");
    let operand = row
        .operands
        .iter()
        .find(|operand| operand.leaf == ContractOperandLeaf::Parameter)
        .expect("a parameter leaf");
    assert_eq!(
        operand.open_reason,
        Some(ContractOperandOpenReason::MutableBinding)
    );
    assert_eq!(operand.reaching_defs.len(), 1, "{operand:?}");
    assert!(
        operand.reaching_defs[0]
            .snippet
            .as_deref()
            .is_some_and(|text| text.contains("x = 2")),
        "{operand:?}"
    );
}

#[brokk_bifrost_test_macros::hardwon(
    "#16103: a debug assertion required the traced `?` operand to end at the operand's own span, so a Result residual through a local copy or a nested `?` panicked"
)]
#[test]
fn contract_case_result_try_operand_traces_through_copies_and_nested_try() {
    for source in [
        "fn f(x: Result<i32, ()>) -> Result<i32, ()> { let y = x; Ok(y?) }",
        "fn f(x: Result<Result<i32, ()>, ()>) -> Result<i32, ()> { Ok(x??) }",
    ] {
        let rows = try_propagation_rows(source);
        assert!(!rows.is_empty(), "{source}: {rows:?}");
        for row in &rows {
            assert!(
                row.origin.try_operand.is_some(),
                "{source}: a residual names its try operand: {row:?}"
            );
        }
    }
}

#[brokk_bifrost_test_macros::hardwon(
    "#16103: a trace from an Option `?` operand suppressed `try_success`, so `let y = x?; Some(y?)` reported the outer residual's operand as plain `x`"
)]
#[test]
fn contract_case_option_try_operand_keeps_success_projection() {
    let rows = try_propagation_rows(
        "fn f(x: Option<Option<i32>>) -> Option<i32> { let y = x?; Some(y?) }",
    );
    // The outer residual tests `y`, the success payload of `x`: if its operand
    // is proven, it must carry the try_success projection.
    let outer = rows
        .iter()
        .filter_map(|row| {
            let index = row.origin.try_operand?;
            Some((row, &row.operands[index as usize]))
        })
        .filter(|(_, operand)| operand.written.contains('y'))
        .collect::<Vec<_>>();
    assert!(!outer.is_empty(), "{rows:?}");
    for (row, operand) in outer {
        if operand.flow == ContractOperandFlow::Proven {
            assert_eq!(
                operand.projection,
                ContractOperandProjection::TrySuccess,
                "{row:?}"
            );
        } else {
            assert!(!row.complete, "{row:?}");
        }
    }
}

#[brokk_bifrost_test_macros::hardwon(
    "#16103: two `?` success projections collapsed into one, so `let y = x?; let z = y?; Some(z?)` proved the outer operand as `x?` instead of `x??`"
)]
#[test]
fn contract_case_chained_try_success_projections_stay_open() {
    let rows = try_propagation_rows(
        "fn f(x: Option<Option<Option<i32>>>) -> Option<i32> { let y = x?; let z = y?; Some(z?) }",
    );
    let outer = rows
        .iter()
        .filter_map(|row| {
            let index = row.origin.try_operand?;
            Some((row, &row.operands[index as usize]))
        })
        .filter(|(_, operand)| operand.written.contains('z'))
        .collect::<Vec<_>>();
    assert!(!outer.is_empty(), "{rows:?}");
    for (row, operand) in outer {
        assert_eq!(operand.flow, ContractOperandFlow::Open, "{row:?}");
        assert_eq!(
            operand.open_reason,
            Some(ContractOperandOpenReason::NestedTrySuccess),
            "{row:?}"
        );
        assert!(!row.complete, "{row:?}");
    }
}

#[brokk_bifrost_test_macros::hardwon(
    "#16799: nested hammock discovery re-rendered edge guards past a guessed cache cap"
)]
#[test]
fn guarded_paths_nested_if_guard_render_work_is_bounded() {
    let n = 128;
    let copies = (1..=n)
        .map(|i| format!("let v{i} = v{};\n", i - 1))
        .collect::<String>();
    let mut guards = (1..=n)
        .map(|i| format!("if v{i} != 0 {{\n"))
        .collect::<String>();
    guards.push_str("hit();\n");
    guards.push_str(&"}\n".repeat(n));
    let source =
        format!("fn f(c: bool) {{ let v0 = if c {{ 1 }} else {{ 0 }};\n{copies}{guards}}}");
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut query = crate::structural::CodeQuery::from_sexp(
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    )
    .unwrap();
    query.limit = 10_000;
    traverse::ORACLE.with(|enabled| enabled.set(false));
    traverse::EDGE_RENDERS.with(|c| c.set(0));
    traverse::RENDERED_EDGES.with(|e| e.borrow_mut().clear());
    traverse::REACHING_ENTRIES.with(|c| c.set(0));
    let (response, _) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        )
    });
    assert!(!response.result().unwrap().results.is_empty());
    let renders = traverse::EDGE_RENDERS.with(std::cell::Cell::get);
    let edges = traverse::RENDERED_EDGES.with(|e| e.borrow().len());
    let scanned = traverse::REACHING_ENTRIES.with(std::cell::Cell::get);
    assert!(
        edges > 0 && renders <= 2 * edges,
        "{renders} renders for {edges} edges"
    );
    assert!(
        scanned <= 2 * renders,
        "{scanned} entries for {renders} renders"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16799: emitted prefix guards were rendered again for each event"
)]
fn guarded_paths_emitted_prefix_guards_are_cached_across_events() {
    let calls = "hit();\n".repeat(32);
    let source = format!("fn f(flag: bool) {{ if flag {{ {calls} }} }}");
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut query = crate::structural::CodeQuery::from_sexp(
        "(guarded-paths :event call :depth 0 (procedure-of (function :name \"f\")))",
    )
    .unwrap();
    query.limit = 10_000;
    traverse::ORACLE.with(|enabled| enabled.set(false));
    traverse::EDGE_RENDERS.with(|c| c.set(0));
    traverse::RENDERED_EDGES.with(|e| e.borrow_mut().clear());
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    assert_eq!(response.result().unwrap().results.len(), 32);
    let renders = traverse::EDGE_RENDERS.with(std::cell::Cell::get);
    let edges = traverse::RENDERED_EDGES.with(|e| e.borrow().len());
    assert!(
        edges > 0 && renders <= 2 * edges,
        "{renders} renders for {edges} edges"
    );
    traverse::RENDERED_EDGES.with(|counts| {
        assert!(
            counts.borrow().values().all(|count| *count <= 2),
            "{:?}",
            counts.borrow()
        )
    });
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16799: guessed guard-cache reservation inflated semantic retained peaks"
)]
fn guarded_paths_cache_peak_tracks_actual_admission() {
    let source = format!(
        "fn f(flag: bool) {{ if flag {{ hit(); }} }}\n{}",
        "// padding\n".repeat(1500)
    );
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
    let mut semantic =
        SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
    let artifact = semantic
        .materialized_outcome(&project.file("src/lib.rs"))
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
    let selected = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("f"))
        .unwrap();
    let handle = artifact.procedure_handle(selected.id()).unwrap();
    let procedure = semantic.procedure_value_of_handle(&handle).unwrap();
    let account = super::super::semantic::GuardedPathsResidentAccount::new(&mut semantic);
    let cancel = CancellationToken::new();
    let analysis = analysis::analyze_procedure(
        workspace.analyzer(),
        scope.token(),
        &procedure,
        &std::cell::RefCell::new(super::calls::CallNameCache::default()),
        &cancel,
        None,
        &mut |residency, bytes| match residency {
            super::calls::Residency::Required => {
                account.admit_using(&mut account.semantic.borrow_mut(), bytes)
            }
            super::calls::Residency::Optional(_) => false,
        },
    )
    .unwrap();
    let event = analysis
        .events
        .iter()
        .position(|event| event.target_or_place.as_deref() == Some("hit"))
        .unwrap();
    let mut builder =
        traverse::RowBuilder::new(&analysis, &cancel, vec![true; analysis.events.len()]);
    let reaches = builder.reverse_reach(analysis.events[event].point).unwrap();
    let (prior_peak, resident) = {
        let mut semantic = account.semantic.borrow_mut();
        let prior_peak = semantic.work().resident_retained_bytes_peak;
        let resident = semantic.resident_for_test().1;
        semantic.set_remaining_control_relation_bytes_for_test(100_000);
        (prior_peak, resident)
    };
    assert!(source.len() * analysis.sem.control_edges().len() > 100_000);
    super::super::semantic::GUARDED_PATHS_OBSERVED_RESIDENT.with(|peak| peak.set(resident));
    let mut parts = Vec::new();
    let outcome = builder.visit_local_paths(
        traverse::WitnessTarget::Event(event),
        &reaches,
        &mut 0,
        &mut account.semantic.borrow_mut(),
        &account,
        |_, part, _, _, _| {
            parts.push(part);
            Ok(())
        },
    );
    assert_eq!(outcome, Truncation::None);
    assert!(!parts.is_empty());
    let semantic = account.semantic.borrow();
    assert!(!semantic.budget_exhausted_for_test());
    let observed =
        super::super::semantic::GUARDED_PATHS_OBSERVED_RESIDENT.with(std::cell::Cell::get);
    assert!(semantic.work().resident_retained_bytes_peak <= prior_peak.max(observed as u64));
    assert!(
        semantic.work().resident_retained_bytes_peak <= prior_peak.max((resident + 50_000) as u64)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16844: guard-cache occupancy starved raw hammock arm admission"
)]
fn guarded_paths_raw_arm_outweighs_guard_cache() {
    let source = "fn f(c: bool) { let v = if c { 1 } else { 0 }; if v != 0 { hit(); } }";
    traverse::VALUE_RAW_REFUSALS.with(|count| count.set(0));
    traverse::RAW_ARM_CACHE_PRESSURE.with(|pressure| pressure.set(true));
    let result = run(
        Language::Rust,
        "src/lib.rs",
        source,
        "(guarded-paths :event call :depth 0 (call :name \"hit\"))",
    );
    assert!(!traverse::RAW_ARM_CACHE_PRESSURE.with(std::cell::Cell::get));
    assert_eq!(traverse::VALUE_RAW_REFUSALS.with(std::cell::Cell::get), 0);
    let row = one_row_for(&result, "hit");
    assert_eq!(row.alternatives.len(), 1, "{row:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16385: push_once dropped later procedures' exhausted_roots from a deduplicated budget diagnostic"
)]
fn push_once_merges_ordered_distinct_root_witnesses() {
    let diagnostic = |name: &str, count| {
        budget_diagnostic(
            "rust",
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("budget exhausted"),
            exhausted_root("src/lib.rs".to_owned(), name.to_owned(), "lane", count, 10),
        )
    };
    let mut diagnostics = Vec::new();
    let mut sink = DiagnosticSink::default();
    push_once(&mut diagnostics, &mut sink, diagnostic("first", 1));
    push_once(&mut diagnostics, &mut sink, diagnostic("second", 2));
    push_once(&mut diagnostics, &mut sink, diagnostic("first", 9));
    let mut other_step = diagnostic("third", 3);
    other_step.step_index = Some(1);
    push_once(&mut diagnostics, &mut sink, other_step);
    assert_eq!(diagnostics.len(), 2);
    let roots = &diagnostics[0].exhausted_roots;
    assert_eq!(roots.len(), 2);
    assert_eq!(roots[0].procedure.as_deref(), Some("first"));
    assert_eq!(roots[1].procedure.as_deref(), Some("second"));
    assert_eq!(roots[0].budget.unwrap().consumed, 1);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16385: push_once dropped later procedures' exhausted_roots from a deduplicated budget diagnostic"
)]
fn guarded_paths_budget_diagnostic_retains_multiple_procedures() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            format!(
                "fn f1() {{ {} }} fn f2() {{ {} }}",
                "hit();".repeat(30),
                "hit();".repeat(30)
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(
        "(guarded-paths :event call :depth 0 (procedure-of (function :name/regex \"^f[12]$\")))",
    )
    .unwrap();
    let procedures = crate::structural::CodeQuery::from_sexp(
        "(procedure-of (function :name/regex \"^f[12]$\"))",
    )
    .unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &procedures,
    );
    let ids: Vec<_> = response
        .result()
        .unwrap()
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Procedure { value } => value.id.clone(),
            _ => panic!("expected procedure"),
        })
        .collect();
    assert_eq!(ids.len(), 2);
    // This pool admits both procedure summaries but refuses their composed rows.
    let _pool = PoolOverride::new(60_000);
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    let matching: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.message() == "guarded-paths resident memory refused composed rows or caller frames; affected events retain anchors when possible")
        .collect();
    let [diagnostic] = matching.as_slice() else {
        panic!("expected one composed-row budget diagnostic, got {matching:?}");
    };
    let diagnostic = match diagnostic {
        brokk_bifrost_rql_api::structural::results::DiagnosticRef::Semantic(value) => *value,
        _ => unreachable!("the budget diagnostic is semantic"),
    };
    let names: Vec<_> = diagnostic
        .exhausted_roots
        .iter()
        .map(|root| root.procedure.as_deref().unwrap())
        .collect();
    assert_eq!(names, ids.iter().map(String::as_str).collect::<Vec<_>>());
}

fn linear_push_once(diagnostics: &mut Vec<CodeQueryDiagnostic>, diagnostic: CodeQueryDiagnostic) {
    if let Some(existing) = diagnostics.iter_mut().find(|d| {
        d.step_index == diagnostic.step_index
            && d.branch == diagnostic.branch
            && d.impact == diagnostic.impact
            && d.code == diagnostic.code
            && d.incompleteness == diagnostic.incompleteness
            && d.language == diagnostic.language
            && d.message == diagnostic.message
            && d.source == diagnostic.source
            && d.withheld_rows_path == diagnostic.withheld_rows_path
    }) {
        existing.origin_paths.merge(&diagnostic.origin_paths);
        for root in diagnostic.exhausted_roots {
            if !existing.exhausted_roots.iter().any(|seen| {
                seen.path == root.path
                    && seen.procedure == root.procedure
                    && seen.lane == root.lane
                    && seen.stage == root.stage
            }) {
                existing.exhausted_roots.push(root);
            }
        }
        for related in diagnostic.related {
            if !existing.related.contains(&related) {
                existing.related.push(related);
            }
        }
        for site in diagnostic.ambiguity_sites {
            if !existing.ambiguity_sites.contains(&site) {
                existing.ambiguity_sites.push(site);
            }
        }
    } else {
        diagnostics.push(diagnostic);
    }
}

fn sink_fixture(message: &str, name: &str, count: usize) -> CodeQueryDiagnostic {
    use brokk_bifrost_rql_api::structural::results::{
        CodeQueryAmbiguitySite, CodeQueryRange, CodeQueryRelatedSource, CodeQuerySourceSpan,
        DiagnosticOriginPaths,
    };
    let mut diagnostic = budget_diagnostic(
        "rust",
        CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
        brokk_bifrost_core::bounded_prose!("{message}"),
        exhausted_root("src/lib.rs".to_owned(), name.to_owned(), "lane", count, 10),
    );
    diagnostic.origin_paths =
        DiagnosticOriginPaths::single_portable_path(&format!("src/{name}.rs"));
    diagnostic.related.push(CodeQueryRelatedSource {
        source: CodeQuerySourceSpan {
            path: format!("src/{name}.rs"),
            range: CodeQueryRange {
                start_line: 1,
                start_column: 0,
                end_line: 1,
                end_column: 1,
            },
            start_byte: 0,
            end_byte: 1,
        },
        label: name.to_owned(),
    });
    diagnostic.ambiguity_sites.push(CodeQueryAmbiguitySite {
        path: format!("src/{name}.rs"),
        start_byte: Some(0),
        end_byte: Some(1),
        owner_fq_name: Some(name.to_owned()),
    });
    diagnostic
}

#[test]
fn diagnostic_sink_matches_linear_merge_with_direct_appends_and_shrink() {
    let initial = vec![
        sink_fixture("common", "first", 1),
        sink_fixture("common", "duplicate", 2),
    ];
    let mut indexed = initial.clone();
    let mut reference = initial;
    let mut sink = DiagnosticSink::default();
    let compare = |a: &[CodeQueryDiagnostic], b: &[CodeQueryDiagnostic]| {
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            serde_json::to_value(b).unwrap()
        );
        assert_eq!(
            a.iter().map(|d| &d.origin_paths).collect::<Vec<_>>(),
            b.iter().map(|d| &d.origin_paths).collect::<Vec<_>>()
        );
    };
    for d in [
        sink_fixture("common", "first", 9),
        sink_fixture("common", "second", 2),
    ] {
        push_once(&mut indexed, &mut sink, d.clone());
        linear_push_once(&mut reference, d);
    }
    // Other reporting code can append witnesses to an already indexed diagnostic.
    let external = sink_fixture("common", "external", 7);
    for entries in [&mut indexed, &mut reference] {
        entries[0]
            .exhausted_roots
            .extend(external.exhausted_roots.clone());
        entries[0].related.extend(external.related.clone());
        entries[0]
            .ambiguity_sites
            .extend(external.ambiguity_sites.clone());
    }
    push_once(&mut indexed, &mut sink, external.clone());
    linear_push_once(&mut reference, external);
    let tail = sink_fixture("tail", "tail", 3);
    indexed.push(tail.clone());
    reference.push(tail);
    for d in [
        sink_fixture("tail", "new", 4),
        sink_fixture("common", "third", 5),
    ] {
        push_once(&mut indexed, &mut sink, d.clone());
        linear_push_once(&mut reference, d);
    }
    compare(&indexed, &reference);
    indexed.truncate(1);
    reference.truncate(1);
    let d = sink_fixture("common", "after", 6);
    push_once(&mut indexed, &mut sink, d.clone());
    linear_push_once(&mut reference, d);
    compare(&indexed, &reference);
}

#[test]
fn diagnostic_sink_scales_for_distinct_messages_and_roots() {
    let start = std::time::Instant::now();
    let mut diagnostics = Vec::new();
    let mut sink = DiagnosticSink::default();
    for i in 0..5_000 {
        let d = budget_diagnostic(
            "rust",
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            brokk_bifrost_core::bounded_prose!("distinct {i}"),
            exhausted_root("src/lib.rs".to_owned(), i.to_string(), "lane", i, 5000),
        );
        push_once(&mut diagnostics, &mut sink, d);
    }
    for i in 0..5_000 {
        let d = budget_diagnostic(
            "rust",
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("common"),
            exhausted_root("src/lib.rs".to_owned(), i.to_string(), "lane", i, 5000),
        );
        push_once(&mut diagnostics, &mut sink, d);
    }
    eprintln!(
        "diagnostic sink 5000 distinct + 5000 roots: {:?}",
        start.elapsed()
    );
    assert_eq!(diagnostics.len(), 5_001);
    assert_eq!(diagnostics[5_000].exhausted_roots.len(), 5_000);
    for i in 0..5_000 {
        assert_eq!(
            diagnostics[i].message,
            brokk_bifrost_core::bounded_prose!("distinct {i}")
        );
        assert_eq!(
            diagnostics[5_000].exhausted_roots[i].procedure.as_deref(),
            Some(i.to_string().as_str())
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19123: Kotlin trailing lambda bound the defaulted middle formal instead of the last formal"
)]
fn kotlin_trailing_lambda_binds_last_formal() {
    let source = "fun inner() {}\nfun work() {}\nfun s(a: String, b: () -> Unit = {}, f: () -> Unit = {}) { inner() }\nfun run() { s(\"x\") { work() } }\n";
    let run = run(
        Language::Kotlin,
        "main.kt",
        source,
        r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name "run")))"#,
    );
    let bindings: Vec<_> = run
        .rows
        .iter()
        .filter(|row| row.depth == 1)
        .flat_map(|row| row.calls.iter())
        .flat_map(|call| call.bindings.iter())
        .map(|binding| {
            (
                binding.formal.as_str(),
                binding.actual.as_deref(),
                binding.kind.as_str(),
            )
        })
        .collect();
    assert!(
        bindings.contains(&("a", Some("\"x\""), "positional")),
        "{bindings:?} {:?}",
        run.diagnostics
    );
    assert!(
        bindings.contains(&("b", None, "positional")),
        "{bindings:?} {:?}",
        run.diagnostics
    );
    assert!(
        bindings.contains(&("f", Some("{ work() }"), "last_formal")),
        "{bindings:?} {:?}",
        run.diagnostics
    );
}

fn contract_case_rows_and_diagnostics(
    source: &str,
    query: &str,
) -> (Vec<CodeQueryContractCase>, Vec<String>) {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"contract_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = crate::structural::CodeQuery::from_sexp(query).unwrap();
    let response = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let result = response.result().unwrap();
    let rows = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::ContractCase { value } => Some((**value).clone()),
            _ => None,
        })
        .collect();
    let messages = result
        .diagnostics
        .iter()
        .map(|d| d.message().to_owned())
        .collect();
    (rows, messages)
}

#[brokk_bifrost_test_macros::hardwon(
    "#20308: depth>0 contract cases claimed complete for `?`-on-call and unused-result calls although callee substitution is unimplemented"
)]
#[test]
fn contract_cases_above_depth_zero_open_every_case_with_a_call_on_the_route() {
    let source = "fn source(x: i32) -> Result<i32, i32> { Ok(x) }\n\
        fn effect(x: i32) {}\n\
        fn tried(x: i32) -> Result<i32, i32> { source(x)?; Ok(0) }\n\
        fn unused(x: i32) -> Result<i32, i32> { effect(x); Ok(x) }\n\
        fn plain(x: i32) -> Result<i32, i32> { Ok(x) }";
    let cases = |function: &str, depth: u8| {
        let (rows, messages) = contract_case_rows_and_diagnostics(
            source,
            &format!(
                "(contract-cases :kind all :depth {depth} (procedure-of (function :name \"{function}\")))"
            ),
        );
        let partial = messages
            .iter()
            .any(|message| message.contains("callee substitution is not implemented"));
        (rows, partial)
    };
    let not_entered = |row: &CodeQueryContractCase| {
        row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::CalleeNotEntered)
    };
    for function in ["tried", "unused"] {
        let (rows, partial) = cases(function, 1);
        // The production path ran: the Result `?` overwrites the call-result
        // open reason, and the unused call has no operand at all.
        assert!(!rows.is_empty(), "{function}: {rows:?}");
        assert!(
            rows.iter().all(|row| not_entered(row) && !row.complete),
            "{function}: {rows:?}"
        );
        assert!(partial, "{function}: the query is partial");
        let (rows, partial) = cases(function, 0);
        assert!(!rows.is_empty() && rows.iter().all(|row| !not_entered(row)));
        assert!(!partial, "{function}: depth 0 asks for no substitution");
    }
    let (rows, partial) = cases("plain", 1);
    assert!(
        !rows.is_empty() && rows.iter().all(|row| !not_entered(row)),
        "{rows:?}"
    );
    assert!(!partial);
}

#[test]
fn guarded_paths_point_witness_requires_waypoint_before_target() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "fn f(b: bool) { if b { let x = 1; consume(x); } hit(); }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
    let mut semantic =
        SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
    let artifact = semantic
        .materialized_outcome(&project.file("src/lib.rs"))
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
    let selected = artifact
        .procedures()
        .iter()
        .find(|procedure| procedure.locator().declaration().last_segment_name() == Some("f"))
        .unwrap();
    let handle = artifact.procedure_handle(selected.id()).unwrap();
    let procedure = semantic.procedure_value_of_handle(&handle).unwrap();
    let account = super::super::semantic::GuardedPathsResidentAccount::new(&mut semantic);
    let cancel = CancellationToken::new();
    let analysis = {
        let mut semantic = account.semantic.borrow_mut();
        analysis::analyze_procedure(
            workspace.analyzer(),
            scope.token(),
            &procedure,
            &std::cell::RefCell::new(super::calls::CallNameCache::default()),
            &cancel,
            None,
            &mut |_, bytes| account.admit_using(&mut semantic, bytes),
        )
        .unwrap()
    };
    let source = analysis
        .events
        .iter()
        .find(|event| event.target_or_place.as_deref() == Some("consume"))
        .unwrap()
        .point;
    let sink = analysis
        .events
        .iter()
        .find(|event| event.target_or_place.as_deref() == Some("hit"))
        .unwrap();
    let target = traverse::PointTarget {
        point: sink.point,
        effect_index: sink.index,
        source: sink.source,
        operands: Vec::new(),
        operands_complete: true,
        call_site: sink.call_site,
    };
    let mut builder = traverse::RowBuilder::with_held(
        &analysis,
        &cancel,
        vec![true; analysis.events.len()],
        super::held::HeldContext::build(&analysis, &cancel),
        Some(source),
    );
    let reaches = builder.reverse_reach(target.point).unwrap();
    let mut observed = Vec::new();
    let outcome = builder.visit_witness_paths(
        traverse::WitnessTarget::Point(&target),
        &reaches,
        &mut 0,
        &mut account.semantic.borrow_mut(),
        &account,
        &mut |path, parts, _, _| {
            observed.push((path.points.to_vec(), parts.route_count));
            Ok(())
        },
    );
    assert_eq!(outcome, Truncation::None);
    assert!(!observed.is_empty(), "the waypoint route must be visited");
    for (points, route_count) in observed {
        let source_index = points.iter().position(|point| *point == source).unwrap();
        let sink_index = points
            .iter()
            .position(|point| *point == target.point)
            .unwrap();
        assert!(source_index < sink_index);
        assert_eq!(route_count, 1, "the bypass arm must not be counted");
    }
}
