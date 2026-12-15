use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationLimits, CallRelationService,
};
use brokk_bifrost_analysis::inline_project::InlineTestProject;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_js_ts_analysis::JavascriptAnalyzer;
use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon("#21557: file-scope callers were omitted from incoming call relations")]
fn same_file_hits_share_a_single_parse_and_cancel_cleanly() {
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", "function target() {}\ntarget();\ntarget();\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let target = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.fq_name().ends_with("target"))
        .unwrap();
    let javascript = resolve_analyzer::<JavascriptAnalyzer>(analyzer).unwrap();
    let scope = AnalyzerQueryScope::new(analyzer);
    let limits = CallRelationLimits {
        receiver_budget: Default::default(),
        max_files: usize::MAX,
        max_source_bytes: usize::MAX,
        max_candidates: 4096,
    };
    let before = javascript.inner().shared_usage_parse_counts();
    let answer =
        CallRelationService::incoming_bounded(analyzer, scope.token(), &target, limits, None);
    let after = javascript.inner().shared_usage_parse_counts();
    assert_eq!(answer.sites.len(), 2, "{answer:?}");
    assert!(
        answer.sites.iter().all(|site| site.caller.is_file_scope()),
        "{answer:?}"
    );
    assert_eq!(
        after.0 - before.0,
        1,
        "one whole-file parse: {before:?} {after:?}"
    );
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let stopped = CallRelationService::incoming_bounded(
        analyzer,
        scope.token(),
        &target,
        limits,
        Some(&cancelled),
    );
    assert!(stopped.cancelled, "{stopped:?}");
}

#[test]
fn compiled_language_file_scope_is_not_a_callable() {
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        is_call_relation_unit, nearest_call_relation_unit,
    };
    use brokk_bifrost_core::analyzer::model::CodeUnit;
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn target() {}\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let file = CodeUnit::file_scope(project.file("lib.rs"));
    assert!(!is_call_relation_unit(&file));
    assert!(nearest_call_relation_unit(workspace.analyzer(), file).is_none());
}
