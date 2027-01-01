use super::super::units::PrefixPayloadExt;
use super::inline_project::BuiltInlineTestProject;
use super::*;
use crate::structural::execution::plan::StepOutputCap;
use crate::structural::search::units::unit_row_key;
use crate::structural::search::{
    CodeQueryExecutionScope, MergedUnitRows, UnitExecutionResult, execute_code_query_unit,
    merge_unit_rows, plan_seed_files, seed_file_order,
};
use brokk_bifrost_test_macros::hardwon;

/// Eight files so the whole execution clears the auto structural-index
/// admission rule (`MIN_AUTO_STRUCTURAL_INDEX_FILES`), which a one-file unit
/// never can: the two access paths must agree on the match set.
fn eight_file_project() -> BuiltInlineTestProject {
    let mut project = InlineTestProject::with_language(Language::TypeScript);
    for index in 0..8 {
        project = project.file(
            format!("src/mod{index}.ts"),
            format!(
                "export function target{index}() {{\n  return {index};\n}}\n\
                 export function caller{index}() {{\n  return target{index}();\n}}\n"
            ),
        );
    }
    project.build()
}

fn function_query() -> CodeQuery {
    CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function" },
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("structural function query")
}

fn occurrence_query() -> CodeQuery {
    CodeQuery::from_json(&json!({
        "schema_version": 1,
        "occurrences": { "class": "reference" },
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("occurrence seed query")
}

fn callers_query() -> CodeQuery {
    CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function", "name": { "regex": "^target" } },
        "steps": [{ "op": "enclosing_decl" }, { "op": "callers" }],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("callers query")
}

fn overlapping_union_query() -> CodeQuery {
    CodeQuery::from_json(&json!({
        "schema_version": 1,
        "union": [
            { "match": { "kind": "function", "name": { "regex": "^target" } } },
            { "match": { "kind": "function" } }
        ],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("overlapping union query")
}

fn nested_union_query() -> CodeQuery {
    CodeQuery::from_json(&json!({
        "schema_version": 1,
        "union": [
            {
                "union": [
                    { "match": { "kind": "function", "name": { "regex": "^target" } } },
                    { "match": { "kind": "function" } }
                ]
            },
            { "match": { "kind": "function", "name": "caller0" } }
        ],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("nested union query")
}

#[test]
#[hardwon("#8925: reused occurrence prefixes dropped their resolved target payload")]
fn derived_occurrence_intersect_prefix_is_not_cacheable() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "pub fn target() {}\npub fn caller() { target(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp("(result-detail full (intersect (filter :where ((role eq (enum callee_position)) (target_kind eq (enum resolved))) (occurrences-in :class reference :role callee_position (language rust (call :callee (name \"target\"))))) (occurrences-in :class reference :role callee_position (language rust (call :callee (name \"target\"))))))")
        .expect("reviewer occurrence intersect");
    let whole = whole_execution(&workspace, &query);
    assert_eq!(
        whole.result.results.len(),
        1,
        "{}",
        whole.result.render_text()
    );
    assert!(!whole.result.render_text().is_empty());
    let CodeQueryResultValue::Occurrence { value } = &whole.result.results[0].value else {
        panic!("intersect must retain an occurrence");
    };
    let crate::structural::search::CodeQueryOccurrenceTarget::Resolved { units } = &value.target
    else {
        panic!("target must be resolved: {:?}", value.target);
    };
    assert_eq!(units.len(), 1);
    assert_eq!(units[0].path, "src/lib.rs");
    assert_eq!(units[0].start_line, 1);
    assert_eq!(units[0].fq_name, "target");
    let files = seed_files_of(&workspace);
    let prefixes: Vec<_> = files
        .iter()
        .map(|seed| {
            crate::structural::search::execute_intersect_prefix(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
            )
        })
        .collect();
    assert!(
        prefixes
            .iter()
            .any(|prefix| prefix.encode_product_json(&query.plan).is_err()),
        "derived occurrence payload must not be persisted"
    );
    let cold = crate::structural::search::continue_intersect_prefix(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        &files,
        prefixes,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let detailed = cold.detailed.expect("cold continuation");
    assert_eq!(detailed.result.render_text(), whole.result.render_text());
}

/// The whole execution's rows in the projection a unit product carries.
///
/// A unit merges projected rows, not rendered ones, so the partition property
/// compares what the merge actually produces against the same projection of
/// the whole run.
fn projected(items: &[CodeQueryResultItem]) -> Vec<UnitRowItem> {
    items.iter().map(UnitRowItem::project).collect()
}

fn whole_execution(workspace: &WorkspaceAnalyzer, query: &CodeQuery) -> DetailedCodeQueryResult {
    execute_code_query_detailed_eager_index(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        query,
        CodeQueryExecutionLimits::default(),
        None,
    )
}

fn decoded_intersect_execution(
    workspace: &WorkspaceAnalyzer,
    query: &CodeQuery,
) -> crate::structural::search::IntersectContinuationResult {
    let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
    let prefixes = files
        .iter()
        .map(|seed| {
            let prefix = crate::structural::search::execute_intersect_prefix(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                Some(workspace),
                query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
            );
            let product = prefix
                .encode_product_json(&query.plan)
                .expect("complete typed prefix product");
            crate::structural::search::IntersectPrefixProduct::decode_product_json_with_workspace(
                workspace.analyzer(),
                Some(workspace),
                &query.plan,
                seed.clone(),
                prefix.reads.clone(),
                product,
            )
            .expect("hydrate typed prefix")
        })
        .collect();
    crate::structural::search::continue_intersect_prefix(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        Some(workspace),
        query,
        CodeQueryExecutionLimits::default(),
        None,
        &files,
        prefixes,
        CodeQueryExecutionScope::whole_workspace(),
    )
}

fn units(
    workspace: &WorkspaceAnalyzer,
    query: &CodeQuery,
    seed_files: &[ProjectFile],
) -> Vec<UnitExecutionResult> {
    seed_files
        .iter()
        .map(|file| {
            execute_code_query_unit(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                None,
                query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), seed_files),
            )
        })
        .collect()
}

fn merged(
    workspace: &WorkspaceAnalyzer,
    query: &CodeQuery,
    seed_files: &[ProjectFile],
) -> MergedUnitRows {
    merge_unit_rows(query, units(workspace, query, seed_files))
}

fn assert_merged_units_match_whole(
    project: &BuiltInlineTestProject,
    workspace: &WorkspaceAnalyzer,
    query: &CodeQuery,
    files: &[ProjectFile],
    whole: &DetailedCodeQueryResult,
) -> MergedUnitRows {
    let merged = merged(workspace, query, files);
    assert_eq!(merged.items, projected(&whole.result.results));
    assert_eq!(merged.detailed_evidence(project.root()), whole.evidence);
    merged
}

fn seed_files_of(workspace: &WorkspaceAnalyzer) -> Vec<ProjectFile> {
    let mut files = workspace.analyzer().analyzed_files();
    files.sort_by(seed_file_order);
    files
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "853aed79cfec: partition-local frontier witnesses disagreed with the whole bounded answer"
)]
fn merged_call_depth_equals_whole_across_partition_seed_roots() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "mod mid; mod leaf;\nfn root() { mid::child(); }\n",
        )
        .file("src/mid.rs", "pub fn child() { crate::leaf::leaf(); }\n")
        .file("src/leaf.rs", "pub fn leaf() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_sexp("(callees :depth 1 (enclosing-decl (language rust (function))))")
            .unwrap();
    let whole = whole_execution(&workspace, &query);
    let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
    let merged = merged(&workspace, &query, &files);
    assert_eq!(whole.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        whole.result.depth_bound_status,
        Some(DepthBoundStatus::NotReached)
    );
    assert_eq!(merged.depth_bound_status, whole.result.depth_bound_status);
}

#[test]
fn depth_members_survive_projection_and_remain_traversal_local() {
    for colocated in [false, true] {
        let mut project = InlineTestProject::with_language(Language::Rust);
        if colocated {
            project = project
                .file("src/lib.rs", "mod mid; fn root() { mid::child(); }\n")
                .file(
                    "src/mid.rs",
                    "pub fn child() { leaf(); }\npub fn leaf() {}\n",
                );
        } else {
            project = project
                .file(
                    "src/lib.rs",
                    "mod mid; mod leaf; fn root() { mid::child(); }\n",
                )
                .file("src/mid.rs", "pub fn child() { crate::leaf::leaf(); }\n")
                .file("src/leaf.rs", "pub fn leaf() {}\n");
        }
        let project = project.build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let first = "(callees :depth 1 (enclosing-decl (language rust (function :name \"root\"))))";
        let filtered = format!("(filter :where ((fq_name regex \"^never/\")) {first})");
        let second =
            "(callees :depth 1 (enclosing-decl (language rust (function :name \"leaf\"))))";
        for (source, empty, prefix, expected) in [
            (filtered.clone(), true, false, DepthBoundStatus::Reached),
            (
                format!("(union {first} {second})"),
                false,
                false,
                DepthBoundStatus::Reached,
            ),
            (
                format!("(callees :depth 1 {first})"),
                false,
                false,
                DepthBoundStatus::Reached,
            ),
            (
                "(filter :where ((fq_name regex \"^never/\")) (intersect (callers :depth 1 (enclosing-decl (language rust (function :name \"leaf\")))) (enclosing-decl (language rust (function)))))".to_owned(),
                true,
                true,
                DepthBoundStatus::Reached,
            ),
            (
                "(callees :depth 1 (union (enclosing-decl (language rust (function :name \"root\"))) (enclosing-decl (language rust (function :name \"leaf\")))))".to_owned(),
                false,
                false,
                DepthBoundStatus::NotReached,
            ),
        ] {
            let query = CodeQuery::from_sexp(&source).unwrap();
            let whole = whole_execution(&workspace, &query);
            assert_eq!(
                whole.result.depth_bound_status,
                Some(expected),
                "{source}: {whole:?}"
            );
            if empty {
                assert!(whole.result.results.is_empty(), "{source}");
            }
            if prefix {
                let continued = decoded_intersect_execution(&workspace, &query);
                assert_eq!(
                    continued.depth_bound_status, whole.result.depth_bound_status,
                    "prefix: {source}"
                );
                continue;
            }
            let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
            let products = units(&workspace, &query, &files);
            let added_bytes = products
                .iter()
                .map(|product| {
                    let mut value = serde_json::to_value(product).unwrap();
                    let before = serde_json::to_vec(&value).unwrap().len();
                    value.as_object_mut().unwrap().remove("depth_answers");
                    before - serde_json::to_vec(&value).unwrap().len()
                })
                .sum::<usize>();
            eprintln!(
                "depth-product-size colocated={colocated} units={} bytes_added={added_bytes} query={source}",
                products.len()
            );
            for reverse in [false, true] {
                let mut replayed = products
                    .iter()
                    .map(|product| {
                        serde_json::from_slice::<UnitExecutionResult>(
                            &serde_json::to_vec(product).unwrap(),
                        )
                        .unwrap()
                    })
                    .collect::<Vec<_>>();
                if reverse {
                    replayed.reverse();
                }
                let actual = merge_unit_rows(&query, replayed);
                assert_eq!(
                    actual.depth_bound_status, whole.result.depth_bound_status,
                    "{source} reverse={reverse}"
                );
                if empty {
                    assert!(actual.items.is_empty());
                }
            }
        }
    }
}

#[test]
#[hardwon(
    "69e0507ebf4b: middle-empty intersects used depth answers from whole-query skipped operands"
)]
fn middle_empty_intersect_discards_skipped_frontier_answers() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn leaf() {}\nfn root() { leaf(); }\nfn beyond() { root(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for target in ["leaf", "root"] {
        let query = CodeQuery::from_sexp(&format!(
            "(intersect (enclosing-decl (language rust (function :name \"leaf\"))) (enclosing-decl (language rust (function :name \"missing\"))) (callers :depth 1 (enclosing-decl (language rust (function :name \"{target}\")))))"
        )).unwrap();
        let whole = whole_execution(&workspace, &query);
        assert!(whole.result.results.is_empty());
        assert_eq!(
            whole.result.depth_bound_status,
            Some(DepthBoundStatus::NotReached)
        );
        assert_eq!(whole.result.completion(), CodeQueryCompletion::Complete);
        let continued = decoded_intersect_execution(&workspace, &query);
        assert_eq!(
            continued.depth_bound_status, whole.result.depth_bound_status,
            "{target}"
        );
        assert_eq!(continued.completion, whole.result.completion());
        assert!(continued.detailed.unwrap().result.results.is_empty());
    }
}

#[test]
#[hardwon(
    "3b2d094964ec: suffix truncation lost negative depth uncertainty during prefix reconciliation"
)]
fn truncated_suffix_preserves_whole_depth_uncertainty() {
    for (beyond_body, expected) in [
        ("", DepthBoundStatus::Unknown),
        ("root();", DepthBoundStatus::Reached),
    ] {
        let calls = "other();".repeat(40);
        let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            format!("fn root() {{ leaf(); {calls} }}\nfn leaf() {{}}\nfn other() {{}}\nfn beyond() {{ {beyond_body} }}\n"),
        )
        .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_sexp(
        "(uses (intersect (callers :depth 1 (enclosing-decl (language rust (function :name \"leaf\")))) (enclosing-decl (language rust (function :name \"root\")))))"
    ).unwrap();
        let limits = CodeQueryExecutionLimits {
            max_pipeline_rows: 16,
            ..Default::default()
        };
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let files = seed_files_of(&workspace);
        let whole = execute_code_query_detailed_eager_index(
            workspace.analyzer(),
            &flow,
            &query,
            limits,
            None,
        );
        assert_eq!(whole.result.depth_bound_status, Some(expected));
        assert_ne!(whole.result.completion(), CodeQueryCompletion::Complete);
        let prefixes = files
            .iter()
            .map(|seed| {
                let prefix = crate::structural::search::execute_intersect_prefix(
                    workspace.analyzer(),
                    &flow,
                    Some(&workspace),
                    &query,
                    limits,
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
                );
                assert_eq!(prefix.completion, CodeQueryCompletion::Complete);
                assert_eq!(
                    prefix.depth_bound_status,
                    Some(if expected == DepthBoundStatus::Reached {
                        expected
                    } else {
                        DepthBoundStatus::NotReached
                    })
                );
                prefix
            })
            .collect();
        let continued = crate::structural::search::continue_intersect_prefix(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            &files,
            prefixes,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert!(continued.detailed.is_some());
        assert_eq!(
            continued.depth_bound_status,
            whole.result.depth_bound_status
        );
        assert_eq!(continued.completion, whole.result.completion());
        let withheld = crate::structural::search::continue_intersect_prefix(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            &files,
            Vec::new(),
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert!(withheld.detailed.is_none());
        assert_eq!(withheld.depth_bound_status, Some(DepthBoundStatus::Unknown));
    }
}

#[test]
fn merged_depth_retains_the_entire_natural_frontier() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "mod mid; mod leaves; fn root() { mid::child(); }\n",
        )
        .file(
            "src/mid.rs",
            "pub fn child() { crate::leaves::first(); crate::leaves::second(); }\n",
        )
        .file("src/leaves.rs", "pub fn first() {}\npub fn second() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"], "match": {"kind": "function", "name": {"regex": "^(root|first)$"}},
        "steps": [{"op":"enclosing_decl"}, {"op":"callees", "depth":1}]
    }))
    .unwrap();
    let whole = whole_execution(&workspace, &query);
    assert_eq!(
        whole.result.depth_bound_status,
        Some(DepthBoundStatus::Reached)
    );
    let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
    let products = units(&workspace, &query, &files);
    assert!(
        products
            .iter()
            .flat_map(|unit| &unit.depth_answers)
            .any(|answer| answer.frontier.len() >= 2)
    );
    assert_eq!(
        merge_unit_rows(&query, products).depth_bound_status,
        whole.result.depth_bound_status
    );
}

fn depth_status_rank(status: Option<DepthBoundStatus>) -> u8 {
    match status {
        Some(DepthBoundStatus::Reached) => 2,
        Some(DepthBoundStatus::Unknown) => 1,
        Some(DepthBoundStatus::NotReached) | None => 0,
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "e0b09002ed4d: empty-operand continuation rejected structural seed order exposed by pgcat"
)]
fn repeated_depth_selector_keeps_its_authored_branch_position() {
    use crate::analyzer::{AnalyzerQueryScope, read_ledger::ReadLedger};
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "mod mid; fn root() { mid::child(); }\n")
        .file(
            "src/mid.rs",
            "pub mod leaf; pub fn child() { leaf::leaf(); }\n",
        )
        .file("src/mid/leaf.rs", "pub fn leaf() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let branch = "(callers :depth 1 (enclosing-decl (language rust (function :name \"leaf\"))))";
    let query = CodeQuery::from_sexp(&format!(
        "(intersect (filter :where ((fq_name regex \"^never/\")) {branch}) {branch})"
    ))
    .unwrap();
    let whole = whole_execution(&workspace, &query);
    assert!(whole.result.results.is_empty());
    assert_eq!(
        whole.result.depth_bound_status,
        Some(DepthBoundStatus::Reached)
    );
    let CodeQueryPlanSource::Set { branches, .. } = &query.plan.source else {
        unreachable!()
    };
    let operand = CodeQuery {
        plan: branches[0].clone(),
        limit: usize::MAX,
        ..query.clone()
    };
    let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
    assert!(
        files.windows(2).any(|pair| pair[0] > pair[1]),
        "the structural scan order must differ from ProjectFile component order"
    );
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let probes = files
        .iter()
        .map(|file| {
            let ledger = std::sync::Arc::new(ReadLedger::new());
            let _capture = AnalyzerQueryScope::with_read_ledger(
                workspace.analyzer(),
                std::sync::Arc::clone(&ledger),
            );
            let seed_read = workspace
                .analyzer()
                .structural_fact_providers()
                .into_iter()
                .filter(|provider| provider.structural_language() == file.language())
                .find_map(|provider| provider.structural_file_read_key(file))
                .unwrap();
            workspace.analyzer().record_read(seed_read);
            let unit = execute_code_query_unit(
                workspace.analyzer(),
                &flow,
                None,
                &operand,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
            );
            (unit, ledger.keys())
        })
        .collect();
    let continued = crate::structural::search::continue_empty_operand_zero(
        workspace.analyzer(),
        &flow,
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        &files,
        crate::structural::search::CompleteEmptyFromOperandZero { probes },
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(
        continued.depth_bound_status,
        whole.result.depth_bound_status
    );
    assert!(continued.into_merged_rows(&query).items.is_empty());
}

#[test]
fn merged_call_depth_never_loses_a_whole_query_continuation() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "mod mid; mod leaf;\nfn root() { mid::child(); }\n",
        )
        .file("src/mid.rs", "pub fn child() { crate::leaf::leaf(); }\n")
        .file("src/leaf.rs", "pub fn leaf() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(callees :depth 1 (enclosing-decl (language rust (function (name \"root\")))))",
    )
    .unwrap();
    let whole = whole_execution(&workspace, &query);
    let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
    let merged = merged(&workspace, &query, &files);
    assert_eq!(
        whole.result.depth_bound_status,
        Some(DepthBoundStatus::Reached)
    );
    assert!(
        depth_status_rank(merged.depth_bound_status)
            >= depth_status_rank(whole.result.depth_bound_status)
    );
}

#[test]
fn merged_structural_units_reproduce_the_whole_execution() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = function_query();

    let whole = whole_execution(&workspace, &query);
    assert!(!whole.result.results.is_empty());

    let merged = assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
    assert_eq!(merged.completion(), whole.result.completion());
}

#[test]
fn merged_overlapping_union_units_reproduce_branch_order_and_evidence() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = plan_seed_files(
        &overlapping_union_query().plan,
        &workspace.analyzer().analyzed_files(),
    );
    let query = overlapping_union_query();
    let whole = whole_execution(&workspace, &query);
    let merged = assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
    assert_eq!(merged.completion(), whole.result.completion());
}

#[test]
fn merged_nested_union_units_reproduce_full_branch_paths() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = nested_union_query();
    let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
    let whole = whole_execution(&workspace, &query);
    assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
}

const BRANCH_UNION_SOURCE: &str = "class Example { int f(int x) { if (x == 0) { return 7; } else if (x == 1) { return 7; } else { return 7; } } }\n";

fn branch_union_project(paths: &[&str]) -> BuiltInlineTestProject {
    let mut project = InlineTestProject::with_language(Language::Java);
    for path in paths {
        project = project.file(*path, BRANCH_UNION_SOURCE);
    }
    project.build()
}

fn branch_union_query(left: Option<&str>, right: Option<&str>) -> CodeQuery {
    let arm = |path: Option<&str>, earlier: usize, later: usize| {
        let seed = match path {
            Some(path) => format!(r#"(where "{path}" (language java (if)))"#),
            None => "(language java (if))".to_owned(),
        };
        format!(
            "(filter :where ((verdict eq proven) (earlier_ordinal eq {earlier}) (later_ordinal eq {later})) (branch-relations :relation [identical-bodies] {seed}))"
        )
    };
    CodeQuery::from_sexp(&format!("(union {} {})", arm(left, 0, 1), arm(right, 1, 2)))
        .expect("filtered branch-relation union")
}

#[test]
#[hardwon("#13942: union leaf finalization must retain its shared site scan ledger")]
fn seed_union_unit_shares_site_scan_ledger_through_projection() {
    const SOURCE: &str = "function target(value: number) {}\ntarget(42);\n";
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", SOURCE)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let arm =
        "(call-arguments (call-argument-groups (call-shape (call :callee (name \"target\")))))";
    let query = CodeQuery::from_sexp(&format!("(union {arm} {arm})")).unwrap();
    assert!(crate::query::PlanPartitioning::classify(&query.plan).is_seed_union());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let result = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits {
            max_scanned_files: 1,
            max_scanned_source_bytes: SOURCE.len(),
            ..Default::default()
        },
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    assert!(!result.truncated, "{:?}", result.diagnostics);
    assert_eq!(result.rows.len(), 2, "{:?}", result.diagnostics);
    assert_eq!(result.budgeted_work.admission.scanned_files, 1);
    assert_eq!(
        result.budgeted_work.admission.scanned_source_bytes,
        SOURCE.len() as u64
    );
    assert!(result.rows.iter().any(|row| matches!(
        row.item.field("site.value"),
        Ok(Some(CodeQueryRowScalarRef::SiteValue(
            results::SiteConstantRef::Int {
                magnitude: "42",
                negative: false
            }
        )))
    )));
}

#[test]
#[hardwon("#16205: filtered union arms over the same seed must share its source scan")]
fn filtered_branch_relations_union_scan_budget() {
    let project = branch_union_project(&["Example.java"]);
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = branch_union_query(None, None);
    assert!(crate::query::PlanPartitioning::classify(&query.plan).is_seed_union());
    assert!(!crate::query::PlanPartitioning::union_has_post_merge_suffix(&query.plan));
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |bytes| {
        execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits {
                max_scanned_source_bytes: bytes,
                ..Default::default()
            },
            None,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        )
    };
    assert_eq!(files.len(), 1);
    let exact = run(BRANCH_UNION_SOURCE.len());
    assert!(
        !exact.truncated,
        "exact source bytes: {:?}",
        exact.diagnostics
    );
    assert_eq!(
        exact.budgeted_work.admission.scanned_source_bytes,
        BRANCH_UNION_SOURCE.len() as u64
    );
    assert_eq!(exact.rows.len(), 2);
    let short = run(BRANCH_UNION_SOURCE.len() - 1);
    assert!(short.truncated, "one byte short must fail closed");
    assert!(!short.diagnostics.is_empty());
}

#[test]
#[hardwon("#16205: whole-plan union fair shares still bound independent file scans")]
fn filtered_branch_relations_union_whole_plan_fair_share() {
    let project = branch_union_project(&["A.java", "B.java"]);
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = branch_union_query(Some("A.java"), Some("B.java"));
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |bytes| {
        execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits {
                max_scanned_source_bytes: bytes,
                ..Default::default()
            },
            None,
            CodeQueryExecutionScope::whole_workspace(),
        )
    };
    let exact = run(2 * BRANCH_UNION_SOURCE.len());
    assert!(
        !exact.truncated,
        "whole-plan exact budget: {:?}",
        exact.diagnostics
    );
    assert_eq!(exact.rows.len(), 2);
    assert_eq!(
        exact.budgeted_work.admission.scanned_source_bytes,
        (2 * BRANCH_UNION_SOURCE.len()) as u64
    );
    let short = run(2 * BRANCH_UNION_SOURCE.len() - 1);
    assert!(
        short.truncated,
        "whole-plan one-byte-short budget must fail closed"
    );
    assert!(
        short.budgeted_work.admission.scanned_source_bytes
            <= (2 * BRANCH_UNION_SOURCE.len() - 1) as u64
    );
    assert!(!short.diagnostics.is_empty());
}

#[test]
#[hardwon(
    "#16205: shared seed scans retain each union arm's authored file scope and reuse receipt"
)]
fn filtered_branch_relations_union_scope_and_receipts() {
    let project = branch_union_project(&["A.java", "B.java"]);
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    for (label, left, right, a_rows, b_rows) in [
        ("overlap", "*.java", "A.java", 2, 1),
        ("disjoint", "A.java", "B.java", 1, 1),
    ] {
        let query = branch_union_query(Some(left), Some(right));
        assert!(crate::query::PlanPartitioning::classify(&query.plan).is_seed_union());
        assert!(!crate::query::PlanPartitioning::union_has_post_merge_suffix(&query.plan));
        for (path, expected_rows) in [("A.java", a_rows), ("B.java", b_rows)] {
            let seed = project.file(path);
            let run = || {
                execute_code_query_unit(
                    workspace.analyzer(),
                    &flow,
                    Some(&workspace),
                    &query,
                    CodeQueryExecutionLimits {
                        max_scanned_source_bytes: BRANCH_UNION_SOURCE.len(),
                        ..Default::default()
                    },
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&seed), &files),
                )
            };
            let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
            let cold = {
                let _scope = AnalyzerQueryScope::with_read_ledger(
                    workspace.analyzer(),
                    std::sync::Arc::clone(&ledger),
                );
                run()
            };
            let seed_read = workspace
                .analyzer()
                .structural_fact_providers()
                .into_iter()
                .find(|provider| provider.structural_language() == seed.language())
                .and_then(|provider| provider.structural_file_read_key(&seed))
                .expect("seed read key");
            assert!(ledger.keys().contains(&seed_read), "{label} {path}");
            assert!(!cold.truncated, "{label} {path}: {:?}", cold.diagnostics);
            assert_eq!(cold.rows.len(), expected_rows, "{label} {path}");
            assert_eq!(
                cold.budgeted_work.admission.scanned_source_bytes,
                BRANCH_UNION_SOURCE.len() as u64
            );
            assert!(cold.reuse.is_content(), "{label} {path}: {:?}", cold.reuse);
            let encoded = serde_json::to_value(&cold).expect("store complete unit");
            let replayed: UnitExecutionResult =
                serde_json::from_value(encoded).expect("read stored unit");
            assert_eq!(replayed.rows, cold.rows);
            assert_eq!(replayed.completion, cold.completion);
            assert_eq!(replayed.budgeted_work, cold.budgeted_work);
            assert_eq!(replayed.gap_receipt, cold.gap_receipt);
            let remaining_limits = CodeQueryExecutionLimits {
                max_scanned_source_bytes: 2 * BRANCH_UNION_SOURCE.len(),
                ..Default::default()
            };
            let remaining =
                remaining_unit_limits(remaining_limits, &replayed.work, &replayed.budgeted_work)
                    .expect("one independent file remains affordable");
            assert_eq!(
                remaining.max_scanned_source_bytes,
                BRANCH_UNION_SOURCE.len()
            );
            // A second execution may use warm provider caches; it is not a policy cache hit.
            let recomputed = run();
            assert_eq!(recomputed.rows, cold.rows, "{label} {path}");
            assert_eq!(
                recomputed.budgeted_work.admission,
                cold.budgeted_work.admission
            );
            assert_eq!(recomputed.gap_receipt, cold.gap_receipt);
        }
    }
}

/// Seven TypeScript files under `big/` and one under `small/`, so a branch's
/// seed path scope sets its scanned-file charge (7, 1, or 8 for both), and a
/// branch over a language the project lacks charges nothing.
fn split_charge_project() -> BuiltInlineTestProject {
    let mut project = InlineTestProject::with_language(Language::TypeScript);
    for (dir, count) in [("big", 7), ("small", 1)] {
        for index in 0..count {
            project = project.file(
                format!("{dir}/mod{index}.ts"),
                format!("export function {dir}{index}() {{\n  return {index};\n}}\n"),
            );
        }
    }
    project.build()
}

/// Capped partitions return a defensible subset and report omitted rows.
#[test]
#[hardwon("#8287: merged-limit check summed every union branch against cap/max-divisor")]
fn union_merge_admission_is_sound_against_the_whole_executor() {
    let project = split_charge_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let branch = |languages: &str, path: Option<&str>| {
        let mut seed = json!({"languages": [languages], "match": {"kind": "function"}});
        if let Some(path) = path {
            seed["where"] = json!([path]);
        }
        seed
    };
    let big = branch("typescript", Some("big/*.ts"));
    let small = branch("typescript", Some("small/*.ts"));
    let all = branch("typescript", None);
    let none = |language: &str| branch(language, None);
    let union = |branches: Vec<serde_json::Value>| json!({"union": branches});
    let flask_shape = union(vec![
        none("python"),
        all.clone(),
        none("go"),
        none("java"),
        none("rust"),
        none("cpp"),
        none("csharp"),
        none("php"),
        none("ruby"),
    ]);
    // Exercise empty, dominant, overlapping and nested branch layouts.
    let cases = [
        (
            "union leaf exhausts allowance",
            union(vec![all.clone(), all.clone()]),
            1,
        ),
        (
            "late single branch",
            union(vec![none("python"), all.clone()]),
            9,
        ),
        ("equal branches", union(vec![all.clone(), all.clone()]), 17),
        (
            "equal branches at the cap",
            union(vec![all.clone(), all.clone()]),
            16,
        ),
        (
            "dominant first branch",
            union(vec![big.clone(), small.clone()]),
            12,
        ),
        (
            "dominant late branch",
            union(vec![small.clone(), big.clone()]),
            12,
        ),
        ("flask shape", flask_shape, 72),
        (
            "nested smaller cap",
            union(vec![union(vec![big.clone(), small.clone()]), none("go")]),
            24,
        ),
        (
            "nested larger cap",
            union(vec![union(vec![big.clone(), small.clone()]), none("go")]),
            30,
        ),
    ];
    for (layout, plan, cap) in cases {
        let mut json = plan;
        json["limit"] = json!(500);
        json["result_detail"] = json!("full");
        let query = CodeQuery::from_json(&json).expect("union layout query");
        let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
        let limits = CodeQueryExecutionLimits {
            max_scanned_files: cap,
            ..Default::default()
        };
        for result_limit in [500, 3] {
            let mut query = query.clone();
            query.limit = result_limit;
            let products = files.iter().map(|file| {
                execute_code_query_unit(
                    workspace.analyzer(),
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    None,
                    &query,
                    limits,
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
                )
            });
            let mut merged = merge_unit_rows(&query, products);
            merged.apply_result_limit(query.limit);
            let mut complete_query = query.clone();
            complete_query.limit = 500;
            let whole = whole_execution(&workspace, &complete_query);
            let complete = projected(&whole.result.results);
            assert!(
                merged
                    .items
                    .iter()
                    .all(|row| complete.iter().any(|candidate| {
                        let mut row = row.clone();
                        let mut candidate = candidate.clone();
                        row.provenance.clear();
                        candidate.provenance.clear();
                        row == candidate
                    })),
                "{layout}"
            );
            if !merged.truncated {
                assert_eq!(merged.items, complete, "{layout}");
            } else {
                assert!(
                    !merged.diagnostics.is_empty(),
                    "{layout}: truncation must be reported"
                );
            }
            assert!(merged.items.len() <= result_limit);
        }
    }

    // Both units cut, then the merged root can cut again. Even a root with
    // enough headroom must deduplicate diagnostics inherited from its units.
    let project = InlineTestProject::with_language(Language::Rust)
        .file("a.rs", "pub fn a() {} pub fn aa() {} pub fn aaa() {}")
        .file("b.rs", "pub fn b() {} pub fn bb() {} pub fn bbb() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"], "match": {"kind": "function"}, "limit": 1,
    }))
    .unwrap();
    let products: Vec<_> = files
        .iter()
        .map(|file| {
            execute_code_query_unit(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                Some(&workspace),
                &query,
                Default::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
            )
        })
        .collect();
    assert_eq!(products.len(), 2);
    assert!(
        products
            .iter()
            .all(|unit| unit.truncated && unit.rows.len() == 1)
    );
    for limit in [10, 1] {
        let mut merged = merge_unit_rows(&query, products.clone());
        assert_eq!(
            merged
                .diagnostics
                .iter()
                .filter(|d| d.code == CodeQueryDiagnosticCode::ResultLimitReached)
                .count(),
            2
        );
        merged.apply_result_limit(limit);
        assert_eq!(
            merged
                .diagnostics
                .iter()
                .filter(|d| d.code == CodeQueryDiagnosticCode::ResultLimitReached)
                .count(),
            1
        );
        assert_eq!(merged.items.len(), 2.min(limit));
    }
}

/// Isolate output headroom from independently charged work: counts are a
/// physical-plan certificate, and an exact intermediate boundary is unsafe.
#[test]
#[hardwon(
    "#2445: the merge proof compared intermediate step outputs with the findings cap, so complete policies ran in full"
)]
fn intermediate_step_outputs_report_truncation_at_the_pipeline_cap() {
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function" },
        "steps": [
            { "op": "enclosing_decl" },
            { "op": "filter", "where": [{ "field": "fq_name", "op": "eq", "value": { "string": "missing" } }] }
        ],
        "limit": 3
    }))
    .expect("inventory followed by empty filter");
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = workspace.analyzer().analyzed_files();
    for cap in [1, 20] {
        let limits = CodeQueryExecutionLimits {
            max_pipeline_rows: cap,
            ..Default::default()
        };
        let products = files.iter().map(|file| {
            execute_code_query_unit(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                None,
                &query,
                limits,
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
            )
        });
        let merged = merge_unit_rows(&query, products);
        assert!(merged.items.is_empty());
        if cap == 1 {
            assert!(merged.truncated);
            assert!(
                merged
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code.is_execution_state())
            );
        } else {
            assert!(!merged.truncated);
            assert_eq!(merged.completion(), CodeQueryCompletion::Complete);
        }
    }
}

#[test]
fn a_row_two_seed_files_reach_keeps_the_first_row_and_folds_both_traces() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("src/a.ts", "export function targetA() {\n  return 1;\n}\n")
        .file("src/b.ts", "export function targetB() {\n  return 2;\n}\n")
        .file(
            "src/caller.ts",
            "import { targetA } from './a';\nimport { targetB } from './b';\n\
             export function caller() {\n  return targetA() + targetB();\n}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = callers_query();

    let whole = whole_execution(&workspace, &query);
    assert_eq!(
        whole.result.results.len(),
        1,
        "both seeds reach the one caller, which the pipeline deduplicates"
    );
    assert_eq!(
        whole.result.results[0].provenance.len(),
        2,
        "the surviving row keeps a trace for each seed that reached it"
    );

    let merged = merged(&workspace, &query, &files);
    assert_eq!(merged.items, projected(&whole.result.results));
    assert_eq!(merged.detailed_evidence(project.root()), whole.evidence);
}

#[test]
fn a_unit_still_expands_a_derived_value_over_the_whole_workspace() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "src/callee.ts",
            "export function target() {\n  return 1;\n}\n",
        )
        .file(
            "src/caller.ts",
            "import { target } from './callee';\nexport function caller() {\n  return target();\n}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let callee = project.file("src/callee.ts");
    let files = seed_files_of(&workspace);

    let unit = execute_code_query_unit(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        None,
        &callers_query(),
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&callee), &files),
    );

    let callers: Vec<String> = unit
        .rows
        .iter()
        .map(|row| match &row.item.terminal {
            Some(UnitRowItemTerminal::Declaration { fq_name, .. }) => fq_name.to_string(),
            other => panic!("expected a declaration row, got {other:?}"),
        })
        .collect();
    assert_eq!(
        callers,
        vec!["caller".to_string()],
        "a unit seeded in one file still resolves callers in another"
    );
}

#[test]
fn a_seed_scope_outside_the_query_scope_yields_no_rows() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function" },
        "where": ["src/mod0.ts"],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("path-scoped structural query");

    let outside = project.file("src/mod3.ts");
    let unit = execute_code_query_unit(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&outside), &files),
    );
    assert!(
        unit.rows.is_empty(),
        "the seed scope narrows, it never widens the authored where-globs"
    );
}

#[test]
fn a_row_key_and_its_evidence_are_the_same_at_two_workspace_roots() {
    let sources = [
        (
            "src/callee.ts",
            "export function target() {\n  return 1;\n}\n",
        ),
        (
            "src/caller.ts",
            "import { target } from './callee';\nexport function caller() {\n  return target();\n}\n",
        ),
    ];
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function" },
        "steps": [{ "op": "enclosing_decl" }],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("declaration query");

    let rows_at_one_root = || {
        let mut project = InlineTestProject::with_language(Language::TypeScript);
        for (path, source) in sources {
            project = project.file(path, source);
        }
        let project = project.build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let files = seed_files_of(&workspace);
        let merged = merged(&workspace, &query, &files);
        let keys: Vec<_> = units(&workspace, &query, &files)
            .into_iter()
            .flat_map(|unit| unit.rows.into_iter().map(|row| row.key))
            .collect();
        (project.root().to_path_buf(), keys, merged.evidence)
    };

    let (first_root, first_keys, first_evidence) = rows_at_one_root();
    let (second_root, second_keys, second_evidence) = rows_at_one_root();

    assert_ne!(first_root, second_root, "the two projects have two roots");
    assert!(!first_keys.is_empty());
    assert_eq!(
        first_keys, second_keys,
        "a row key names workspace-relative and content-derived identities only"
    );
    assert_eq!(
        first_evidence, second_evidence,
        "an evidence projection carries no workspace root"
    );
}

#[test]
fn per_unit_counter_sums_cover_the_whole_execution() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function" },
        "steps": [{ "op": "enclosing_decl" }],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("declaration query");

    let whole = whole_execution(&workspace, &query);
    let merged = merged(&workspace, &query, &files);

    assert!(merged.work.scanned_files >= whole.work.scanned_files);
    assert!(merged.work.pipeline_rows >= whole.work.pipeline_rows);
    assert!(merged.budgeted_work.provenance_steps >= whole.budgeted_work.provenance_steps);
    assert!(
        merged.budgeted_work.import_files_resolved >= whole.budgeted_work.import_files_resolved
    );
    assert!(
        merged.budgeted_work.import_edges_resolved >= whole.budgeted_work.import_edges_resolved
    );
    let merged_steps = merged.budgeted_work.step_outputs.as_ref().unwrap();
    for (index, whole_outputs) in whole
        .budgeted_work
        .step_outputs
        .as_ref()
        .unwrap()
        .iter()
        .enumerate()
    {
        assert!(
            merged_steps[index] >= *whole_outputs,
            "per-unit sums over-count, so they can only widen more often than the whole run"
        );
    }
}

#[test]
#[hardwon(
    "#11709: a unit cancelled before it started counted no steps, and merging it with a counted unit panicked on the length"
)]
fn a_unit_stopped_before_it_started_merges_with_counted_units() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function" },
        "steps": [{ "op": "enclosing_decl" }],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("declaration query");
    let uncancelled = units(&workspace, &query, &files);

    let mut counted_and_unknown = 0;
    let mut finished = false;
    for checks in 0..2000 {
        let token = CancellationToken::cancel_after_checks_for_test(checks);
        let stopped: Vec<_> = files
            .iter()
            .map(|file| {
                execute_code_query_unit(
                    workspace.analyzer(),
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    None,
                    &query,
                    CodeQueryExecutionLimits::default(),
                    Some(&token),
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
                )
            })
            .collect();
        for (unit, whole) in stopped.iter().zip(&uncancelled) {
            if !unit.truncated {
                assert_eq!(
                    unit.budgeted_work, whole.budgeted_work,
                    "checks={checks}: a unit that finished counts what it counts uncancelled"
                );
            }
        }
        finished = stopped.iter().all(|unit| !unit.truncated);
        let any_unknown = stopped
            .iter()
            .any(|unit| unit.budgeted_work.step_outputs.is_none());
        let any_counted = stopped
            .iter()
            .any(|unit| unit.budgeted_work.step_outputs.is_some());

        let merged = merge_unit_rows(&query, stopped);
        if any_unknown {
            assert_eq!(merged.budgeted_work.step_outputs, None, "checks={checks}");
            assert_eq!(
                merged.reached_limit(&CodeQueryExecutionLimits::default(), query.limit),
                Some(MergedLimit::UnitTruncated),
                "checks={checks}: unknown per-step counts decide no cap"
            );
            counted_and_unknown += usize::from(any_counted);
        }
        if finished {
            break;
        }
    }
    assert!(finished, "the sweep reaches an undisturbed execution");
    assert!(
        counted_and_unknown > 0,
        "the sweep stops a unit mid-way and the units after it before they start"
    );
}

/// The one diagnostic a merge cannot reproduce, pinned as the behavior it is.
///
/// `BroadQuery` is a cost advisory: it fires when one unanchored execution
/// scanned at least `BROAD_QUERY_SCANNED_FILE_HINT_THRESHOLD` files, and its
/// message is a rendering of that execution's own scan counters. A unit scoped
/// to one seed file never scans that much, so a sliced evaluation of a broad
/// selector does not carry the advisory a whole evaluation carries, even though
/// the rows are identical. The advisory has `Advisory` impact, so it changes no
/// completion; it does reach the policy report as a `Note`, which is a contract
/// decision for the incremental report's equivalence rule, not an executor bug.
#[test]
fn a_broad_query_advises_on_the_execution_that_paid_for_it() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    // Unanchored on purpose: the advisory only fires for a query with no
    // source anchors, no where-globs and no language filter.
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function" },
        "steps": [{ "op": "enclosing_decl" }, { "op": "callers" }],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("unanchored callers query");

    let whole = whole_execution(&workspace, &query);
    let broad = |diagnostics: &[CodeQueryDiagnostic]| {
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::BroadQuery)
    };
    assert!(
        broad(whole.result.diagnostics.semantic()),
        "the whole execution scans past the broad-query hint threshold"
    );

    let units = units(&workspace, &query, &files);
    assert!(
        units.iter().all(|unit| !broad(&unit.diagnostics)),
        "no single-file unit scans enough to raise the advisory"
    );

    let merged = merge_unit_rows(&query, units);
    assert_eq!(
        merged.items,
        projected(&whole.result.results),
        "the rows are the same; only the cost advice differs"
    );
    assert_eq!(
        merged.completion(),
        whole.result.completion(),
        "an advisory changes no completion"
    );
}

/// The rendered detail a merge cannot reproduce, pinned as a deterministic
/// case.
///
/// `PipelineRenderCache` seals its source loads after the first row is
/// rendered, so a nested reference target's `node_range` is filled only when
/// some row of the same execution already retained that target's file. A whole
/// execution that renders a row in `src/a.ts` before the row in `src/b.ts`
/// that resolves into it therefore publishes a `node_range` no unit scoped to
/// `src/b.ts` can publish. The rows, their identities and their evidence are
/// otherwise identical; only this opportunistic coordinate differs.
///
/// This is not a cap the widening rule can see and not a defect the merge can
/// repair: it is the executor's own rule that rendered detail depends on what
/// the execution loaded, which already makes a path-scoped `query_code` answer
/// differ from an unscoped one for the same row. Closing it is a decision about
/// public `query_code` output -- either drop the opportunistic coordinate so a
/// row renders the same everywhere, or load the target's source for every
/// nested unit -- so it is reported rather than decided here.
#[test]
#[ignore = "finds a real divergence: nested target node_range depends on what else the execution rendered; needs a query_code output decision"]
fn a_nested_reference_target_renders_the_same_detail_in_a_unit_and_a_whole_run() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "src/a.ts",
            "import { helper } from './c';\nexport function target() {\n  return helper();\n}\n",
        )
        .file(
            "src/b.ts",
            "import { target } from './a';\nexport function caller() {\n  return target();\n}\n",
        )
        .file("src/c.ts", "export function helper() {\n  return 1;\n}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = occurrence_query();

    let whole = whole_execution(&workspace, &query);
    let merged = merged(&workspace, &query, &files);
    assert_eq!(merged.items, projected(&whole.result.results));
}

/// Execute one unit with a read ledger attached to the outermost request
/// boundary.
///
/// The executor opens nested scopes of its own and never carries a ledger on
/// them; the analyzer's broadcast is what puts their reads on this one.
fn unit_read_keys(
    workspace: &WorkspaceAnalyzer,
    query: &CodeQuery,
    seed: &ProjectFile,
    files: &[ProjectFile],
) -> Vec<crate::analyzer::ReadKey> {
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    {
        let _scope = crate::analyzer::AnalyzerQueryScope::with_read_ledger(
            workspace.analyzer(),
            std::sync::Arc::clone(&ledger),
        );
        execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), files),
        );
    }
    ledger.keys()
}

fn two_file_project() -> BuiltInlineTestProject {
    InlineTestProject::with_language(Language::TypeScript)
        .file(
            "src/callee.ts",
            "export function target() {\n  return 1;\n}\n",
        )
        .file(
            "src/caller.ts",
            "import { target } from './callee';\nexport function caller() {\n  return target();\n}\n",
        )
        .build()
}

#[test]
fn intersect_prefix_records_seed_file_and_keeps_typed_operands() {
    let project = two_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "intersect": [
            { "match": { "kind": "function" } },
            { "match": { "kind": "function" } }
        ],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("intersect query");
    let prefix = crate::structural::search::execute_intersect_prefix(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files[..1], &files),
    );
    assert_eq!(prefix.completion, CodeQueryCompletion::Complete);
    assert_eq!(prefix.operand_row_counts().count(), 2);
    assert!(prefix.reads_closed);
    let seed_read = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == files[0].language())
        .and_then(|provider| provider.structural_file_read_key(&files[0]))
        .expect("seed read key");
    assert!(prefix.reads.contains(&seed_read), "{:?}", prefix.reads);
}

#[test]
fn intersect_prefix_codec_properties() {
    let project = two_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "intersect": [
            { "match": { "kind": "function" } },
            { "match": { "kind": "function" } }
        ],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("raw structural intersect");
    for seed in &files {
        let run = || {
            crate::structural::search::execute_intersect_prefix(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                None,
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
            )
        };
        let mut prefix = run();
        let identity = |product: &crate::structural::search::IntersectPrefixProduct| {
            product
                .payload()
                .operands
                .iter()
                .map(|rows| {
                    rows.iter()
                        .map(|row| {
                            assert!(row.row_projection.is_empty());
                            (
                                row.value.key(),
                                row.traces
                                    .iter()
                                    .map(|trace| (trace.branch.clone(), trace.seed.fact_match.node))
                                    .collect::<Vec<_>>(),
                                row.provenance_truncated,
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let before = identity(&prefix);
        let product_json = prefix
            .encode_product_json(&query.plan)
            .expect("complete product");
        let mut old_product = product_json.clone();
        old_product.as_object_mut().unwrap().remove("admission");
        assert!(
            crate::structural::search::IntersectPrefixProduct::decode_product_json(
                workspace.analyzer(),
                &query.plan,
                seed.clone(),
                prefix.reads.clone(),
                old_product,
            )
            .is_err(),
            "old prefixes must recompute rather than assume zero admission"
        );
        let decoded = crate::structural::search::IntersectPrefixProduct::decode_product_json(
            workspace.analyzer(),
            &query.plan,
            seed.clone(),
            prefix.reads.clone(),
            product_json.clone(),
        )
        .expect("hydrate complete product");
        assert_eq!(identity(&decoded), before);
        assert_eq!(decoded.work, prefix.work);
        assert_eq!(decoded.budgeted_work, prefix.budgeted_work);
        let limits = CodeQueryExecutionLimits::default();
        let fresh_remaining = remaining_unit_limits(limits, &prefix.work, &prefix.budgeted_work);
        let mut stored_telemetry = decoded.work;
        stored_telemetry.scanned_source_bytes =
            stored_telemetry.scanned_source_bytes.saturating_add(10_000);
        assert_eq!(
            fresh_remaining,
            remaining_unit_limits(limits, &stored_telemetry, &decoded.budgeted_work),
            "decoded stored prefix and fresh prefix leave the same next-unit allowance despite telemetry differences",
        );
        assert_eq!(decoded.completion, prefix.completion);
        assert_eq!(decoded.reads, prefix.reads);
        assert_eq!(
            decoded.encode_product_json(&query.plan).unwrap(),
            product_json
        );
        let different_plan = CodeQuery::from_json(&json!({
            "schema_version": 1,
            "intersect": [
                { "match": { "kind": "function" } },
                { "match": { "kind": "function" } },
                { "match": { "kind": "function" } }
            ],
            "limit": 500
        }))
        .expect("different authored cut");
        assert!(
            crate::structural::search::IntersectPrefixProduct::decode_product_json(
                workspace.analyzer(),
                &different_plan.plan,
                seed.clone(),
                prefix.reads.clone(),
                product_json.clone(),
            )
            .is_err(),
            "operand slots must resolve against the authored cut"
        );
        let mut corrupt_product = product_json.clone();
        corrupt_product["read_set_digest"] = json!("wrong receipt");
        assert!(
            crate::structural::search::IntersectPrefixProduct::decode_product_json(
                workspace.analyzer(),
                &query.plan,
                seed.clone(),
                prefix.reads.clone(),
                corrupt_product,
            )
            .is_err()
        );
        let encoded = prefix
            .encode_rows_json(&query.plan)
            .expect("encode raw rows");
        prefix
            .payload_mut(crate::engine_impl::test_backend_access())
            .operands
            .iter_mut()
            .for_each(Vec::clear);
        prefix
            .decode_rows_json(workspace.analyzer(), &query.plan, encoded.clone())
            .expect("hydrate exact seed blob");
        assert_eq!(identity(&prefix), before);
        assert_eq!(
            prefix.encode_rows_json(&query.plan).expect("re-encode"),
            encoded
        );

        let reads = std::mem::take(&mut prefix.reads);
        assert!(
            prefix
                .decode_rows_json(workspace.analyzer(), &query.plan, encoded.clone())
                .is_err(),
            "hydration without the file receipt cannot authorize reuse"
        );
        prefix.reads = reads;

        let mut bad_slot = encoded.clone();
        bad_slot[0][0]["traces"][0]["steps"] = json!([{
            "source_path": [0],
            "index": usize::MAX,
            "value": { "type": "structural_match", "rel_path": "unused", "node": 0 },
            "via": null
        }]);
        assert!(
            prefix
                .decode_rows_json(workspace.analyzer(), &query.plan, bad_slot)
                .is_err(),
            "an unresolved authored step slot is corrupt"
        );

        let mut corrupt = encoded.clone();
        corrupt[0][0]["node"] = json!(u32::MAX);
        assert!(
            prefix
                .decode_rows_json(workspace.analyzer(), &query.plan, corrupt)
                .is_err()
        );
        let recomputed = run();
        assert_eq!(
            recomputed.encode_rows_json(&query.plan).expect("recompute"),
            encoded
        );
    }
}

#[test]
fn rust_call_intersect_decoded_prefix_matches_whole() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "pub fn target() {}\npub fn caller() { target(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    super::prepare_rust_resolution_for_test(&workspace);
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_sexp(
        "(result-detail full (intersect (language rust (call :callee (name \"target\"))) (language rust (call))))",
    )
    .expect("observed Rust call intersect shape");
    let prefixes = files
        .iter()
        .map(|seed| {
            let mut prefix = crate::structural::search::execute_intersect_prefix(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                None,
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
            );
            let encoded = prefix
                .encode_rows_json(&query.plan)
                .expect("Rust call identity codec");
            prefix
                .payload_mut(crate::engine_impl::test_backend_access())
                .operands
                .iter_mut()
                .for_each(Vec::clear);
            prefix
                .decode_rows_json(workspace.analyzer(), &query.plan, encoded)
                .expect("hydrate call facts");
            prefix
        })
        .collect();
    let continued = crate::structural::search::continue_intersect_prefix(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        &files,
        prefixes,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let whole = whole_execution(&workspace, &query);
    let detailed = continued.detailed.expect("complete decoded prefix");
    assert_eq!(continued.completion, whole.result.completion());
    assert_eq!(
        projected(&detailed.result.results),
        projected(&whole.result.results)
    );
    assert_eq!(detailed.evidence, whole.evidence);
}

#[test]
fn xmlreader_intersect_decoded_prefix_matches_whole() {
    let project = InlineTestProject::with_language(Language::CSharp)
        .file(
            "Readers.cs",
            r#"
using System.IO;
using System.Xml;
class Readers {
    XmlReader Open(Stream input) {
        XmlReaderSettings settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        return XmlReader.Create(input, settings);
    }
}

"#,
        )
        .file("Other.cs", "class Other { void Run() {} }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_sexp(
        r#"
    (result-detail full
      (intersect
        (binding-occurrence
          (binding-of
            (occurrences-in :class reference :role receiver_position
              (language csharp
                (assignment :left (field_access :name "DtdProcessing")
                            :right (field_access :name "Parse"))))))
        (binding-occurrence
          (binding-of
            (occurrences-in :class reference :role value_reference
              (language csharp (call :callee (name "Create"))))))))
    "#,
    )
    .expect("XMLReader selector");
    assert!(matches!(
        crate::query::PlanPartitioning::classify_for_prefix(&query.plan),
        crate::query::PlanPartitioning::Prefix { .. }
    ));
    let prefixes: Vec<_> = files
        .iter()
        .map(|seed| {
            let prefix = crate::structural::search::execute_intersect_prefix(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
            );
            let product = prefix
                .encode_product_json(&query.plan)
                .expect("XMLReader typed product");
            crate::structural::search::IntersectPrefixProduct::decode_product_json_with_workspace(
                workspace.analyzer(),
                Some(&workspace),
                &query.plan,
                seed.clone(),
                prefix.reads.clone(),
                product,
            )
            .expect("XMLReader hydrated product")
        })
        .collect();
    assert!(
        prefixes
            .iter()
            .flat_map(
                |prefix: &crate::structural::search::IntersectPrefixProduct| prefix
                    .payload()
                    .operands
                    .iter()
                    .flatten()
            )
            .flat_map(|row| row.traces.iter().flat_map(PipelineTrace::collect_steps))
            .any(|step| matches!(step.value, PipelineTraceValue::Binding(_)))
    );
    let continued = crate::structural::search::continue_intersect_prefix(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        &files,
        prefixes,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let whole = whole_execution(&workspace, &query);
    let detailed = continued.detailed.expect("complete XMLReader continuation");
    assert_eq!(continued.completion, whole.result.completion());
    assert_eq!(
        projected(&detailed.result.results),
        projected(&whole.result.results)
    );
    assert_eq!(detailed.evidence, whole.evidence);
    assert!(!detailed.result.results.is_empty());

    let changed_file = ProjectFile::new(project.root(), "Readers.cs");
    let changed_source = String::from_utf8(
        brokk_bifrost_core::contained_read::read(changed_file.root(), changed_file.rel_path())
            .expect("fixture source"),
    )
    .expect("utf8 fixture source")
    .replace("DtdProcessing.Parse", "DtdProcessing.Prohibit");
    changed_file.write(&changed_source).expect("edit one seed");
    let changed = project.workspace_analyzer(AnalyzerConfig::default());
    let continued = decoded_intersect_execution(&changed, &query);
    let whole = whole_execution(&changed, &query);
    let detailed = continued
        .detailed
        .expect("complete edited XMLReader continuation");
    assert_eq!(continued.completion, whole.result.completion());
    assert_eq!(
        projected(&detailed.result.results),
        projected(&whole.result.results)
    );
    assert_eq!(detailed.evidence, whole.evidence);
    assert!(detailed.result.results.is_empty());
}

#[test]
fn rust_ctor_intersect_decoded_prefix_matches_whole() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/startup.rs",
            r#"
#[ctor::ctor]
pub fn bad_ctor() { std_helper(); }
#[ctor::ctor]
pub fn good_ctor() { libc_helper(); }
pub fn libc_helper() {}
pub fn std_helper() { let _ = std::fs::read("startup-state"); }
"#,
        )
        .file("src/other.rs", "pub fn unrelated() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_sexp(
        r#"
      (result-detail full
        (intersect
          (enclosing-decl
            (language rust (function :decorators
              [(name/regex "^(ctor|ctor::ctor|dtor|dtor::dtor)$")])))
          (union
            (enclosing-decl
              (filter :where ((target_fq_name regex "^(std[.]|<std::)"))
                (language rust (dispatch-targets (call)))))
            (callers :depth 2 :proof proven
              (enclosing-decl
                (filter :where ((target_fq_name regex "^(std[.]|<std::)"))
                  (language rust (dispatch-targets (call)))))))))
    "#,
    )
    .expect("constructor selector");
    assert!(matches!(
        crate::query::PlanPartitioning::classify_for_prefix(&query.plan),
        crate::query::PlanPartitioning::Prefix { .. }
    ));
    let mut refused_file_caller = false;
    let prefixes: Vec<_> = files
        .iter()
        .map(|seed| {
            let mut prefix = crate::structural::search::execute_intersect_prefix(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
            );
            let product = prefix
                .encode_product_json(&query.plan)
                .expect("constructor typed product");
            if !refused_file_caller {
                let candidate =
                    prefix
                        .payload()
                        .operands
                        .iter()
                        .enumerate()
                        .find_map(|(operand, rows)| {
                            rows.iter().enumerate().find_map(|(row, value)| {
                                value.traces.iter().enumerate().find_map(|(trace, value)| {
                                    value
                                        .collect_steps()
                                        .iter()
                                        .any(|step| {
                                            matches!(step.via, Some(PipelineVia::CallSite(_)))
                                        })
                                        .then_some((operand, row, trace))
                                })
                            })
                        });
                if let Some((operand, row, trace_index)) = candidate {
                    let trace = &mut prefix
                        .payload_mut(crate::engine_impl::test_backend_access())
                        .operands[operand][row]
                        .traces[trace_index];
                    let original = trace.steps.clone();
                    let mut steps = trace
                        .collect_steps()
                        .into_iter()
                        .cloned()
                        .collect::<Vec<_>>();
                    let site = steps
                        .iter_mut()
                        .find_map(|step| match &mut step.via {
                            Some(PipelineVia::CallSite(site)) => Some(site),
                            _ => None,
                        })
                        .unwrap();
                    site.0.caller = CodeUnit::file_scope(site.0.file.clone());
                    let mut tail = None;
                    for (index, step) in steps.into_iter().enumerate() {
                        tail = Some(BudgetedArc::new_untracked(PipelineTraceStepNode {
                            parent: tail,
                            step: BudgetedArc::new_untracked(step),
                            len: index + 1,
                        }));
                    }
                    trace.steps = tail;
                    assert!(
                        prefix.encode_product_json(&query.plan).is_err(),
                        "file-scope via must refuse publication"
                    );
                    prefix
                        .payload_mut(crate::engine_impl::test_backend_access())
                        .operands[operand][row]
                        .traces[trace_index]
                        .steps = original;
                    refused_file_caller = true;
                }
            }
            crate::structural::search::IntersectPrefixProduct::decode_product_json_with_workspace(
                workspace.analyzer(),
                Some(&workspace),
                &query.plan,
                seed.clone(),
                prefix.reads.clone(),
                product,
            )
            .expect("constructor hydrated product")
        })
        .collect();
    assert!(refused_file_caller, "fixture must exercise a call-site via");
    let steps = prefixes
        .iter()
        .flat_map(
            |prefix: &crate::structural::search::IntersectPrefixProduct| {
                prefix.payload().operands.iter().flatten()
            },
        )
        .flat_map(|row| row.traces.iter().flat_map(PipelineTrace::collect_steps))
        .collect::<Vec<_>>();
    assert!(
        steps
            .iter()
            .any(|step| matches!(step.value, PipelineTraceValue::DispatchTarget(_)))
    );
    assert!(
        steps
            .iter()
            .any(|step| matches!(step.via, Some(PipelineVia::CallSite(_))))
    );
    let continued = crate::structural::search::continue_intersect_prefix(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        &files,
        prefixes,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let whole = crate::structural::search::execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let detailed = continued
        .detailed
        .expect("complete constructor continuation");
    assert_eq!(continued.completion, whole.result.completion());
    assert_eq!(
        projected(&detailed.result.results),
        projected(&whole.result.results)
    );
    assert_eq!(detailed.evidence, whole.evidence);
    assert!(!detailed.result.results.is_empty());

    let changed_file = ProjectFile::new(project.root(), "src/startup.rs");
    let changed_source = String::from_utf8(
        brokk_bifrost_core::contained_read::read(changed_file.root(), changed_file.rel_path())
            .expect("fixture source"),
    )
    .expect("utf8 fixture source")
    .replace("std::fs::read(\"startup-state\")", "libc_helper()");
    changed_file.write(&changed_source).expect("edit one seed");
    let changed = project.workspace_analyzer(AnalyzerConfig::default());
    let continued = decoded_intersect_execution(&changed, &query);
    let whole = crate::structural::search::execute_code_query_detailed_eager_index_workspace(
        &changed,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let detailed = continued
        .detailed
        .expect("complete edited constructor continuation");
    assert_eq!(continued.completion, whole.result.completion());
    assert_eq!(
        projected(&detailed.result.results),
        projected(&whole.result.results)
    );
    assert_eq!(detailed.evidence, whole.evidence);
    assert!(detailed.result.results.is_empty());
}

#[test]
#[hardwon("#10500: prefix continuation rejected structural order for mid.rs beside mid/leaf.rs")]
fn intersect_prefix_accepts_structural_seed_order() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "mod mid;\n")
        .file("src/mid.rs", "pub mod leaf; pub fn middle() {}\n")
        .file("src/mid/leaf.rs", "pub fn leaf() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (left, expected) in [("(function)", 2), ("(function :name \"absent\")", 0)] {
        let query = CodeQuery::from_sexp(&format!(
            "(intersect (enclosing-decl (language rust {left}))
                (enclosing-decl (language rust (function))))"
        ))
        .unwrap();
        let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
        assert!(files.windows(2).any(|pair| pair[0] > pair[1]));
        let whole = whole_execution(&workspace, &query);
        assert_eq!(whole.result.completion(), CodeQueryCompletion::Complete);
        let detailed = decoded_intersect_execution(&workspace, &query)
            .detailed
            .expect("valid structural prefix continuation");
        assert_eq!(detailed.result.results.len(), expected);
        assert_eq!(
            projected(&detailed.result.results),
            projected(&whole.result.results)
        );
        assert_eq!(detailed.evidence, whole.evidence);
    }
}

#[test]
fn intersect_continuation_matches_whole_before_and_after_one_seed_edit() {
    let project = two_file_project();
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "intersect": [
            { "match": { "kind": "function" } },
            { "union": [
                { "match": { "kind": "function", "name": { "regex": "^target" } } },
                { "match": { "kind": "function", "name": { "regex": "^caller" } } }
            ] }
        ],
        "steps": [{ "op": "filter", "where": [{ "field": "name", "op": "is_not_null" }] }],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("intersect query");
    let run = |workspace: &WorkspaceAnalyzer| {
        let files = seed_files_of(workspace);
        let prefixes = files
            .iter()
            .map(|seed| {
                let mut prefix = crate::structural::search::execute_intersect_prefix(
                    workspace.analyzer(),
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    None,
                    &query,
                    CodeQueryExecutionLimits::default(),
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
                );
                let encoded = prefix
                    .encode_rows_json(&query.plan)
                    .expect("raw structural codec");
                prefix
                    .payload_mut(crate::engine_impl::test_backend_access())
                    .operands
                    .iter_mut()
                    .for_each(Vec::clear);
                prefix
                    .decode_rows_json(workspace.analyzer(), &query.plan, encoded)
                    .expect("hydrate the seed facts");
                prefix
            })
            .collect();
        let continued = crate::structural::search::continue_intersect_prefix(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            &files,
            prefixes,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let whole = whole_execution(workspace, &query);
        let detailed = continued.detailed.expect("complete prefix continuation");
        assert_eq!(continued.completion, whole.result.completion());
        assert_eq!(
            projected(&detailed.result.results),
            projected(&whole.result.results)
        );
        assert_eq!(detailed.evidence, whole.evidence);
    };
    let base = project.workspace_analyzer(AnalyzerConfig::default());
    run(&base);
    let files = seed_files_of(&base);
    let mut prefixes: Vec<_> = files
        .iter()
        .map(|seed| {
            crate::structural::search::execute_intersect_prefix(
                base.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                None,
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
            )
        })
        .collect();
    // Reads never observed withhold; a refused prefix (reads_closed false)
    // keeps its exact rows (#12820).
    prefixes[0].reads.clear();
    let withheld = crate::structural::search::continue_intersect_prefix(
        base.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        &files,
        prefixes,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert!(withheld.detailed.is_none());
    assert!(matches!(
        withheld.completion,
        CodeQueryCompletion::Incomplete { .. }
    ));
    project
        .file("src/caller.ts")
        .write("export function changed() { return 2; }\n")
        .expect("edit one seed");
    let head = project.workspace_analyzer(AnalyzerConfig::default());
    run(&head);
}

#[test]
#[hardwon(
    "#12820: a reuse refusal made a complete intersect prefix incomplete and withheld its rows"
)]
fn a_refused_intersect_prefix_keeps_its_rows_and_is_unpublishable() {
    let project = two_file_project();
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "intersect": [
            { "match": { "kind": "function" } },
            { "match": { "kind": "function", "name": { "regex": "^(target|caller)" } } }
        ],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("intersect query");
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    crate::structural::search::units::REFUSE_INTERSECT_PREFIX.with(|flag| flag.set(true));
    let prefixes: Vec<_> = files
        .iter()
        .map(|seed| {
            crate::structural::search::execute_intersect_prefix(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                None,
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files),
            )
        })
        .collect();
    crate::structural::search::units::REFUSE_INTERSECT_PREFIX.with(|flag| flag.set(false));
    for prefix in &prefixes {
        assert!(
            !prefix.reads_closed,
            "the refusal leaves the reads unclosed"
        );
        assert_eq!(
            prefix.completion,
            CodeQueryCompletion::Complete,
            "a refusal never changes completion"
        );
        assert!(
            prefix.encode_rows_json(&query.plan).is_err(),
            "a refused prefix must not be published"
        );
    }
    let continued = crate::structural::search::continue_intersect_prefix(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        &files,
        prefixes,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let whole = whole_execution(&workspace, &query);
    let detailed = continued
        .detailed
        .expect("refused prefixes keep their rows");
    assert_eq!(continued.completion, whole.result.completion());
    assert_eq!(
        projected(&detailed.result.results),
        projected(&whole.result.results)
    );
    assert!(!whole.result.results.is_empty());
}

/// A unit's seed enumeration depends on the files it opened, not on the
/// language it enumerated over.
///
/// Recording the whole-language scope for a narrowed enumeration would make
/// every edit anywhere invalidate every unit, which is exactly the reuse this
/// plan exists to keep. A row-local plan over one seed file therefore records
/// `File` keys for what it hydrated and no `Scope` key at all.
#[test]
fn a_row_local_unit_records_no_language_scope() {
    let project = two_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let callee = project.file("src/callee.ts");
    let keys = unit_read_keys(&workspace, &function_query(), &callee, &files);

    assert!(
        keys.iter().any(
            |key| matches!(key, crate::analyzer::ReadKey::File { rel_path, .. }
                if rel_path.as_ref() == "src/callee.ts")
        ),
        "the unit must record the seed file it hydrated: {keys:?}"
    );
    assert!(
        !keys
            .iter()
            .any(|key| matches!(key, crate::analyzer::ReadKey::Scope { .. })),
        "a row-local unit must record no whole-scope dependency: {keys:?}"
    );
}

/// A caller expansion records the exact questions it asks, including the
/// empty at-bound question used to certify the frontier.
#[test]
#[hardwon("#11836: broad Scope reads invalidated unchanged caller expansions")]
fn a_callers_unit_records_every_consulted_answer() {
    let project = InlineTestProject::with_language(Language::Go)
        .with_git()
        .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
        .file("target.go", "package repro\nfunc target() {}\n")
        .file("caller.go", "package repro\nfunc caller() { target() }\n")
        .file("other.go", "package repro\nfunc other() {}\n")
        .build();
    let base = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::ensure_test_semantic_ir(&base);
    let keys = unit_read_keys(
        &base,
        &callers_query(),
        &project.file("target.go"),
        &seed_files_of(&base),
    );
    let callers = |keys: Vec<crate::analyzer::ReadKey>| {
        keys.into_iter()
            .filter(|key| {
                matches!(
                    key,
                    crate::analyzer::ReadKey::Lookup {
                        kind: crate::analyzer::LookupKind::Callers,
                        ..
                    }
                )
            })
            .collect::<Vec<_>>()
    };
    let reads = callers(keys);
    let mut names = reads
        .iter()
        .filter_map(|key| match key {
            crate::analyzer::ReadKey::Lookup {
                question: crate::analyzer::LookupQuestion::Declaration { fq_name, .. },
                ..
            } => Some(fq_name.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(
        names,
        ["example.com/repro.caller", "example.com/repro.target"],
        "{reads:?}"
    );
    // Verify only these relation dependencies so incidental provider reads
    // cannot make a missing caller question pass the staleness checks.
    for (path, source, expected_unchanged, truncated) in [
        (
            "other.go",
            "package repro\nfunc other() {}\nfunc added() { other() }\n",
            true,
            false,
        ),
        (
            "other.go",
            "package repro\nfunc other() {}\nfunc added() { target() }\n",
            false,
            false,
        ),
        (
            "other.go",
            "package repro\nfunc other() {}\nfunc added() { caller() }\n",
            false,
            false,
        ),
        (
            "caller.go",
            "package repro\nfunc caller() {}\n",
            false,
            false,
        ),
        (
            "other.go",
            "package repro\nfunc other() { var x = 1; _ = x }\n",
            false,
            true,
        ),
    ] {
        project
            .file("other.go")
            .write("package repro\nfunc other() {}\n")
            .expect("reset other");
        project
            .file("caller.go")
            .write("package repro\nfunc caller() { target() }\n")
            .expect("reset caller");
        project
            .file(path)
            .write(source)
            .expect("edit caller fixture");
        let head = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&head);
        let changed = crate::analyzer::ChangedFacts::between(&base, &head);
        let artifact = crate::analyzer::invalidation::DerivedArtifactId::new(
            crate::analyzer::invalidation::DerivedArtifactKind::PolicyEvaluationUnit,
            crate::analyzer::read_ledger::read_set_digest(&reads).digest(),
        );
        let mut replay_limits = crate::analyzer::LookupReplayLimits::default();
        if truncated {
            replay_limits.call_relations.max_candidates = 0;
        }
        let verdict = crate::analyzer::verify_read_set_for_artifact(
            artifact,
            &head,
            &changed,
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            &reads,
            replay_limits,
            &crate::analyzer::NoSummaryAnswers,
            &mut crate::analyzer::LookupMemo::new(),
        );
        assert_eq!(
            verdict == crate::analyzer::ReadVerdict::Unchanged,
            expected_unchanged,
            "{source}: {verdict:?}"
        );
    }
}

// A warm hierarchy memo must retain the cross-file authority of its cold build.
// Other initially has no edge to Target, so the unit never opens other.go.
#[test]
#[hardwon("#7496: warm Go hierarchy reads omit the interface that changes supertypes")]
fn go_warm_supertypes_unit_rejects_an_unread_interface_edit() {
    use crate::analyzer::invalidation::{DerivedArtifactId, DerivedArtifactKind};
    use crate::analyzer::{
        ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict,
        verify_read_set_for_artifact,
    };

    let project = InlineTestProject::with_language(Language::Go)
        .with_git()
        .file("go.mod", "module example.com/repro\n\ngo 1.23\n")
        .file(
            "target.go",
            "package repro\ntype Target struct {}\nfunc (Target) Ping() {}\n",
        )
        .file(
            "other.go",
            "package repro\ntype Other interface { Missing() }\n",
        )
        .build();
    let base = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "class", "name": { "regex": "Target$" } },
        "steps": [{ "op": "enclosing_decl" }, { "op": "supertypes" }],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("supertypes query");
    assert_eq!(
        crate::query::PlanPartitioning::classify(&query.plan),
        crate::query::PlanPartitioning::BySeed
    );
    let files = seed_files_of(&base);
    let seed = project.file("target.go");
    let run = |workspace: &WorkspaceAnalyzer, files: &[ProjectFile]| {
        execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&seed), files),
        )
    };
    // Warm the generation memo before attaching the unit's ledger.
    let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(base.analyzer())
        .expect("Go analyzer");
    assert_eq!(go.workspace_indexes_build_count_for_test(), 0);
    let warm = run(&base, &files);
    assert_eq!(go.workspace_indexes_build_count_for_test(), 1);
    assert!(
        warm.rows.is_empty(),
        "Target does not initially implement Other: {warm:?}"
    );
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let before = {
        let _scope = crate::analyzer::AnalyzerQueryScope::with_read_ledger(
            base.analyzer(),
            std::sync::Arc::clone(&ledger),
        );
        run(&base, &files)
    };
    assert_eq!(
        go.workspace_indexes_build_count_for_test(),
        1,
        "unit used warm memo"
    );
    assert_eq!(before.rows, warm.rows);
    assert!(ledger.is_bounded(), "unit must be publishable");
    let reads = ledger.keys();
    assert!(
        reads.iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::Lookup {
                question: crate::analyzer::LookupQuestion::WorkspaceFact {
                    family: crate::analyzer::WorkspaceFactFamily::GoWorkspaceIndexes,
                    language: Language::Go,
                    subject: crate::analyzer::FactSubject::Named { name },
                },
                ..
            } if name.as_ref() == "example.com/repro.Target"
        )),
        "the warm memo must record its replacement certificate: {reads:?}"
    );
    assert!(
        !reads.iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "other.go"
        )),
        "the edited file must not be directly read: {reads:?}"
    );
    project
        .file("other.go")
        .write("package repro\ntype Other interface { Ping() }\n")
        .expect("edit unread interface");
    let head = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let changed = ChangedFacts::between(&base, &head);
    assert!(changed.is_complete(), "{:?}", changed.incompleteness());
    assert_eq!(changed.changed_path_count(), 1);
    let artifact = DerivedArtifactId::new(
        DerivedArtifactKind::PolicyEvaluationUnit,
        crate::analyzer::read_ledger::read_set_digest(&reads).digest(),
    );
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let verdict = verify_read_set_for_artifact(
        artifact,
        &head,
        &changed,
        &inputs,
        &reads,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    let after = run(&head, &seed_files_of(&head));
    eprintln!("GO_AUTHORITY reads={reads:?} verdict={verdict:?}");
    eprintln!(
        "GO_AUTHORITY before={:?} after={:?}",
        before.rows, after.rows
    );
    assert_ne!(before.rows, after.rows, "mutation must change the answer");
    assert_ne!(verdict, ReadVerdict::Unchanged, "accepted stale unit");
}

// The ancestor memo depends on global aliases collected across the workspace.
// Its warm answer must retain the authority of the global-using scan.
#[test]
#[hardwon("#7496: warm C# ancestors omit the global alias that selects the base type")]
fn csharp_warm_global_alias_unit_rejects_an_unread_using_edit() {
    use crate::analyzer::invalidation::{DerivedArtifactId, DerivedArtifactKind};
    use crate::analyzer::{
        ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict,
        verify_read_set_for_artifact,
    };

    let project = InlineTestProject::with_language(Language::CSharp)
        .with_git()
        .file("Globals.cs", "global using Parent = A.Base;\n")
        .file(
            "Parents.cs",
            "namespace A { public class Base {} }\nnamespace B { public class Base {} }\n",
        )
        .file(
            "Warm.cs",
            "namespace Warm { public class Target : Parent {} }\n",
        )
        .file("Target.cs", "public class Target : Parent {}\n")
        .build();
    let base = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "class", "name": { "regex": "Target$" } },
        "steps": [{ "op": "enclosing_decl" }, { "op": "supertypes" }],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("supertypes query");
    assert_eq!(
        crate::query::PlanPartitioning::classify(&query.plan),
        crate::query::PlanPartitioning::BySeed
    );
    let files = seed_files_of(&base);
    let seed = project.file("Target.cs");
    let run = |workspace: &WorkspaceAnalyzer, seed: &ProjectFile, files: &[ProjectFile]| {
        execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), files),
        )
    };
    // Warm the workspace globals through a different seed, leaving Target's
    // own ancestor cache cold for the next evaluation.
    let warm = run(&base, &project.file("Warm.cs"), &files);
    assert_eq!(
        warm.rows.len(),
        1,
        "global alias resolves the warm seed: {warm:?}"
    );
    // Warm the captured seed too, so a cold per-type cache cannot contribute
    // incidental scope reads that disappear on the next unit evaluation.
    let warm_target = run(&base, &seed, &files);
    assert_eq!(warm_target.rows.len(), 1);
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let before = {
        let _scope = crate::analyzer::AnalyzerQueryScope::with_read_ledger(
            base.analyzer(),
            std::sync::Arc::clone(&ledger),
        );
        run(&base, &seed, &files)
    };
    assert_eq!(
        before.rows.len(),
        1,
        "global alias resolves Target: {before:?}"
    );
    assert_eq!(before.rows, warm_target.rows);
    assert!(ledger.is_bounded(), "unit must be publishable");
    let reads = ledger.keys();
    assert!(
        reads.iter().any(|key| matches!(
            key,
            crate::analyzer::ReadKey::Lookup {
                question: crate::analyzer::LookupQuestion::WorkspaceFact {
                    family: crate::analyzer::WorkspaceFactFamily::CSharpGlobalUsingAliases,
                    language: Language::CSharp,
                    subject: crate::analyzer::FactSubject::Whole,
                },
                ..
            }
        )),
        "the warm memo must record its replacement certificate: {reads:?}"
    );
    assert!(
        !reads.iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "Globals.cs"
        )),
        "the edited file must not be directly read: {reads:?}"
    );
    project
        .file("Globals.cs")
        .write("global using Parent = B.Base;\n")
        .expect("edit unread global alias");
    let head = project.workspace_analyzer(AnalyzerConfig::default());
    let changed = ChangedFacts::between(&base, &head);
    assert!(changed.is_complete(), "{:?}", changed.incompleteness());
    assert_eq!(changed.changed_path_count(), 1);
    let artifact = DerivedArtifactId::new(
        DerivedArtifactKind::PolicyEvaluationUnit,
        crate::analyzer::read_ledger::read_set_digest(&reads).digest(),
    );
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let verdict = verify_read_set_for_artifact(
        artifact,
        &head,
        &changed,
        &inputs,
        &reads,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    let after = run(&head, &seed, &seed_files_of(&head));
    eprintln!("CSHARP_AUTHORITY reads={reads:?} verdict={verdict:?}");
    eprintln!(
        "CSHARP_AUTHORITY before={:?} after={:?}",
        before.rows, after.rows
    );
    assert_ne!(before.rows, after.rows, "mutation must change the answer");
    assert_ne!(verdict, ReadVerdict::Unchanged, "accepted stale unit");
}

// The warm ancestor memo must retain the reads of its include-visible inputs.
#[test]
#[hardwon("#7496: warm C++ ancestors omit the included alias that selects the base type")]
fn cpp_warm_supertypes_unit_rejects_an_unread_header_edit() {
    use crate::analyzer::invalidation::{DerivedArtifactId, DerivedArtifactKind};
    use crate::analyzer::{
        ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict,
        verify_read_set_for_artifact,
    };

    let project = InlineTestProject::with_language(Language::Cpp)
        .with_git()
        .file(
            "parents.hpp",
            "namespace A { class Base {}; }\nnamespace B { class Base {}; }\n",
        )
        .file(
            "alias.hpp",
            "#include \"parents.hpp\"\nusing Parent = A::Base;\n",
        )
        .file(
            "target.cpp",
            "#include \"alias.hpp\"\nclass Target : public Parent {};\n",
        )
        .build();
    let base = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "class", "name": { "regex": "Target$" } },
        "steps": [{ "op": "enclosing_decl" }, { "op": "supertypes" }],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("supertypes query");
    assert_eq!(
        crate::query::PlanPartitioning::classify(&query.plan),
        crate::query::PlanPartitioning::BySeed
    );
    let files = seed_files_of(&base);
    let seed = project.file("target.cpp");
    let run = |workspace: &WorkspaceAnalyzer, seed: &ProjectFile, files: &[ProjectFile]| {
        execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), files),
        )
    };
    // Warm the include-visible type table and the per-type ancestor memo.
    let cpp = brokk_bifrost_analysis::analyzer::resolve_analyzer::<CppAnalyzer>(base.analyzer())
        .expect("C++ analyzer");
    assert_eq!(cpp.visible_type_units_build_count_for_test(), 0);
    let warm_target = run(&base, &seed, &files);
    assert_eq!(
        warm_target.rows.len(),
        1,
        "included alias resolves a base: {warm_target:?}"
    );
    assert_eq!(cpp.visible_type_units_build_count_for_test(), 1);
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let before = {
        let _scope = crate::analyzer::AnalyzerQueryScope::with_read_ledger(
            base.analyzer(),
            std::sync::Arc::clone(&ledger),
        );
        run(&base, &seed, &files)
    };
    assert_eq!(
        before.rows.len(),
        1,
        "included alias resolves Target: {before:?}"
    );
    assert_eq!(before.rows, warm_target.rows);
    assert_eq!(
        cpp.visible_type_units_build_count_for_test(),
        1,
        "captured unit uses warm memo"
    );
    assert!(ledger.is_bounded(), "unit must be publishable");
    let reads = ledger.keys();
    assert!(
        reads.iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "alias.hpp"
        )),
        "the warm memo must replay the edited header key: {reads:?}"
    );
    project
        .file("alias.hpp")
        .write("#include \"parents.hpp\"\nusing Parent = B::Base;\n")
        .expect("edit unread header alias");
    let head = project.workspace_analyzer(AnalyzerConfig::default());
    let changed = ChangedFacts::between(&base, &head);
    assert!(changed.is_complete(), "{:?}", changed.incompleteness());
    assert_eq!(changed.changed_path_count(), 1);
    let artifact = DerivedArtifactId::new(
        DerivedArtifactKind::PolicyEvaluationUnit,
        crate::analyzer::read_ledger::read_set_digest(&reads).digest(),
    );
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let verdict = verify_read_set_for_artifact(
        artifact,
        &head,
        &changed,
        &inputs,
        &reads,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    let after = run(&head, &seed, &seed_files_of(&head));
    eprintln!("CPP_AUTHORITY reads={reads:?} verdict={verdict:?}");
    eprintln!(
        "CPP_AUTHORITY before={:?} after={:?}",
        before.rows, after.rows
    );
    assert_ne!(before.rows, after.rows, "mutation must change the answer");
    assert_ne!(verdict, ReadVerdict::Unchanged, "accepted stale unit");
}

// A warm ancestor vector must retain the reads that resolved its imported base.
#[test]
#[hardwon("#7496: warm Java ancestors omit the imported base declaration")]
fn java_warm_supertypes_unit_rejects_an_unread_base_edit() {
    use crate::analyzer::invalidation::{DerivedArtifactId, DerivedArtifactKind};
    use crate::analyzer::{
        ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict,
        verify_read_set_for_artifact,
    };

    let project = InlineTestProject::with_language(Language::Java)
        .with_git()
        .file("lib/Base.java", "package lib; public class Base {}\n")
        .file(
            "app/Target.java",
            "package app; import lib.Base; public class Target extends Base {}\n",
        )
        .build();
    let base = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "class", "name": { "regex": "Target$" } },
        "steps": [{ "op": "enclosing_decl" }, { "op": "supertypes" }],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("supertypes query");
    assert_eq!(
        crate::query::PlanPartitioning::classify(&query.plan),
        crate::query::PlanPartitioning::BySeed
    );
    let files = seed_files_of(&base);
    let seed = project.file("app/Target.java");
    let run = |workspace: &WorkspaceAnalyzer, seed: &ProjectFile, files: &[ProjectFile]| {
        execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), files),
        )
    };
    // Warm the generation's per-type ancestor memo before attaching a ledger.
    let warm_target = run(&base, &seed, &files);
    assert_eq!(
        warm_target.rows.len(),
        1,
        "initial base resolves: {warm_target:?}"
    );
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let before = {
        let _scope = crate::analyzer::AnalyzerQueryScope::with_read_ledger(
            base.analyzer(),
            std::sync::Arc::clone(&ledger),
        );
        run(&base, &seed, &files)
    };
    assert_eq!(
        before.rows.len(),
        1,
        "warm base resolves Target: {before:?}"
    );
    assert_eq!(before.rows, warm_target.rows);
    assert!(ledger.is_bounded(), "unit must be publishable");
    let reads = ledger.keys();
    assert!(
        reads.iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "lib/Base.java"
        )),
        "the shared file-state hit must retain the base input: {reads:?}"
    );
    project
        .file("lib/Base.java")
        .write("package lib; class Replacement {}\n")
        .expect("edit unread base input");
    let head = project.workspace_analyzer(AnalyzerConfig::default());
    let changed = ChangedFacts::between(&base, &head);
    assert!(changed.is_complete(), "{:?}", changed.incompleteness());
    assert_eq!(changed.changed_path_count(), 1);
    let artifact = DerivedArtifactId::new(
        DerivedArtifactKind::PolicyEvaluationUnit,
        crate::analyzer::read_ledger::read_set_digest(&reads).digest(),
    );
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let verdict = verify_read_set_for_artifact(
        artifact,
        &head,
        &changed,
        &inputs,
        &reads,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    let after = run(&head, &seed, &seed_files_of(&head));
    eprintln!("JAVA_AUTHORITY reads={reads:?} verdict={verdict:?}");
    eprintln!(
        "JAVA_AUTHORITY before={:?} after={:?}",
        before.rows, after.rows
    );
    assert_ne!(before.rows, after.rows, "mutation must change the answer");
    assert_ne!(verdict, ReadVerdict::Unchanged, "accepted stale unit");
}

// A warm ancestor vector must retain the reads that resolved its imported base.
#[test]
#[hardwon("#7496: warm Kotlin ancestors omit the imported base declaration")]
fn kotlin_warm_supertypes_unit_rejects_an_unread_base_edit() {
    use crate::analyzer::invalidation::{DerivedArtifactId, DerivedArtifactKind};
    use crate::analyzer::{
        ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict,
        verify_read_set_for_artifact,
    };

    let project = InlineTestProject::with_language(Language::Kotlin)
        .with_git()
        .file("lib/Base.kt", "package lib\nopen class Base\n")
        .file(
            "app/Target.kt",
            "package app\nimport lib.Base\nclass Target : Base()\n",
        )
        .build();
    let base = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "class", "name": { "regex": "Target$" } },
        "steps": [{ "op": "enclosing_decl" }, { "op": "supertypes" }],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("supertypes query");
    assert_eq!(
        crate::query::PlanPartitioning::classify(&query.plan),
        crate::query::PlanPartitioning::BySeed
    );
    let files = seed_files_of(&base);
    let seed = project.file("app/Target.kt");
    let run = |workspace: &WorkspaceAnalyzer, seed: &ProjectFile, files: &[ProjectFile]| {
        execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), files),
        )
    };
    // Warm the generation's per-type ancestor memo before attaching a ledger.
    let warm_target = run(&base, &seed, &files);
    assert_eq!(
        warm_target.rows.len(),
        1,
        "initial base resolves: {warm_target:?}"
    );
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let before = {
        let _scope = crate::analyzer::AnalyzerQueryScope::with_read_ledger(
            base.analyzer(),
            std::sync::Arc::clone(&ledger),
        );
        run(&base, &seed, &files)
    };
    assert_eq!(
        before.rows.len(),
        1,
        "warm base resolves Target: {before:?}"
    );
    assert_eq!(before.rows, warm_target.rows);
    assert!(ledger.is_bounded(), "unit must be publishable");
    let reads = ledger.keys();
    assert!(
        reads.iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "lib/Base.kt"
        )),
        "the warm ancestor hit must replay the base input: {reads:?}"
    );
    project
        .file("lib/Base.kt")
        .write("package lib\nclass Replacement\n")
        .expect("edit unread base input");
    let head = project.workspace_analyzer(AnalyzerConfig::default());
    let changed = ChangedFacts::between(&base, &head);
    assert!(changed.is_complete(), "{:?}", changed.incompleteness());
    assert_eq!(changed.changed_path_count(), 1);
    let artifact = DerivedArtifactId::new(
        DerivedArtifactKind::PolicyEvaluationUnit,
        crate::analyzer::read_ledger::read_set_digest(&reads).digest(),
    );
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let verdict = verify_read_set_for_artifact(
        artifact,
        &head,
        &changed,
        &inputs,
        &reads,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    let after = run(&head, &seed, &seed_files_of(&head));
    eprintln!("KOTLIN_AUTHORITY reads={reads:?} verdict={verdict:?}");
    eprintln!(
        "KOTLIN_AUTHORITY before={:?} after={:?}",
        before.rows, after.rows
    );
    assert_ne!(before.rows, after.rows, "mutation must change the answer");
    assert_ne!(verdict, ReadVerdict::Unchanged, "accepted stale unit");
}

// Reexport resolution reads bridge.py on a cold build, beyond the seed file.
#[test]
#[hardwon("#7496: warm Python ancestors omit the reexport that selects the base class")]
fn python_warm_supertypes_unit_rejects_an_unread_reexport_edit() {
    use crate::analyzer::invalidation::{DerivedArtifactId, DerivedArtifactKind};
    use crate::analyzer::{
        ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadVerdict,
        verify_read_set_for_artifact,
    };

    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("a.py", "class Base:\n    pass\n")
        .file("b.py", "class Base:\n    pass\n")
        .file("bridge.py", "from a import Base as Parent\n")
        .file(
            "target.py",
            "from bridge import Parent\nclass Target(Parent):\n    pass\n",
        )
        .build();
    let base = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "class", "name": { "regex": "Target$" } },
        "steps": [{ "op": "enclosing_decl" }, { "op": "supertypes" }],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("supertypes query");
    assert_eq!(
        crate::query::PlanPartitioning::classify(&query.plan),
        crate::query::PlanPartitioning::BySeed
    );
    let files = seed_files_of(&base);
    let seed = project.file("target.py");
    let run = |workspace: &WorkspaceAnalyzer, seed: &ProjectFile, files: &[ProjectFile]| {
        execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), files),
        )
    };
    // Warm the generation's per-type ancestor memo before attaching a ledger.
    let warm_target = run(&base, &seed, &files);
    assert_eq!(
        warm_target.rows.len(),
        1,
        "initial base resolves: {warm_target:?}"
    );
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let before = {
        let _scope = crate::analyzer::AnalyzerQueryScope::with_read_ledger(
            base.analyzer(),
            std::sync::Arc::clone(&ledger),
        );
        run(&base, &seed, &files)
    };
    assert_eq!(
        before.rows.len(),
        1,
        "warm base resolves Target: {before:?}"
    );
    assert_eq!(before.rows, warm_target.rows);
    assert!(ledger.is_bounded(), "unit must be publishable");
    let reads = ledger.keys();
    assert!(
        reads.iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "bridge.py"
        )),
        "the warm ancestor hit must replay the reexport input: {reads:?}"
    );
    project
        .file("bridge.py")
        .write("from b import Base as Parent\n")
        .expect("edit unread base input");
    let head = project.workspace_analyzer(AnalyzerConfig::default());
    let changed = ChangedFacts::between(&base, &head);
    assert!(changed.is_complete(), "{:?}", changed.incompleteness());
    assert_eq!(changed.changed_path_count(), 1);
    let artifact = DerivedArtifactId::new(
        DerivedArtifactKind::PolicyEvaluationUnit,
        crate::analyzer::read_ledger::read_set_digest(&reads).digest(),
    );
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let verdict = verify_read_set_for_artifact(
        artifact,
        &head,
        &changed,
        &inputs,
        &reads,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    let after = run(&head, &seed, &seed_files_of(&head));
    eprintln!("PYTHON_AUTHORITY reads={reads:?} verdict={verdict:?}");
    eprintln!(
        "PYTHON_AUTHORITY before={:?} after={:?}",
        before.rows, after.rows
    );
    assert_ne!(before.rows, after.rows, "mutation must change the answer");
    assert_ne!(verdict, ReadVerdict::Unchanged, "accepted stale unit");
}

fn reference_kind_fixture() -> ReferenceSiteValue {
    let file = ProjectFile::new(std::env::temp_dir(), "reference-kind.rs");
    let range = Range {
        start_byte: 10,
        end_byte: 20,
        start_line: 2,
        end_line: 2,
    };
    ReferenceSiteValue {
        file: file.clone(),
        range,
        target: DeclarationValue::new(
            CodeUnit::new(file.clone(), CodeUnitType::Function, "", "target"),
            range,
        ),
        enclosing: Some(DeclarationValue::new(
            CodeUnit::new(file, CodeUnitType::Function, "", "caller"),
            range,
        )),
        usage_kind: UsageHitKind::Reference,
        proof: UsageProof::Proven,
        reference_facets: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(None),
    }
}

#[test]
#[hardwon("#15246: file-typed difference rows have a file key even without a source span")]
fn except_file_keys_withhold_only_validated_survivor_paths() {
    use crate::query::QueryValueKind;
    let root = std::env::temp_dir();
    let good = ProjectFile::new(root.clone(), "good.rs");
    let broken = ProjectFile::new(root, "broken.rs");
    let row = |value| PipelineRow {
        call_path_evidence: None,
        value,
        traces: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
        tracked_bytes: 0,
    };
    let mut rows = vec![
        row(PipelineValue::File(good.clone())),
        row(PipelineValue::File(broken)),
    ];
    assert!(except_key_names_its_file(QueryValueKind::File));
    assert_eq!(except_key_file(&rows[0].value), Some(&good));
    assert_eq!(
        withhold_except_paths(&mut rows, |path| path == "broken.rs"),
        1
    );
    assert_eq!(except_key_file(&rows[0].value), Some(&good));

    rows.push(row(PipelineValue::ReferenceSite(Box::new(
        reference_kind_fixture(),
    ))));
    assert!(except_key_file(&rows[1].value).is_none());
    assert_eq!(withhold_except_paths(&mut rows, |_| false), 2);
    assert!(rows.is_empty());

    let invalid = ProjectFile::new(std::env::temp_dir(), "bad:name.rs");
    rows.push(row(PipelineValue::File(good)));
    rows.push(row(PipelineValue::File(invalid)));
    assert_eq!(withhold_except_paths(&mut rows, |_| false), 2);
    assert!(rows.is_empty());

    assert!(!except_key_names_its_file(
        QueryValueKind::CallableSignature
    ));
    assert!(!except_key_names_its_file(QueryValueKind::MemberFamily));
}

#[test]
fn call_site_unit_key_distinguishes_external_target_arms() {
    let file = ProjectFile::new(std::env::temp_dir(), "target-arms.rs");
    let range = Range {
        start_byte: 20,
        end_byte: 32,
        start_line: 2,
        end_line: 2,
    };
    let site = CallSite {
        file: file.clone(),
        range,
        callee_range: range,
        caller: CodeUnit::new(file.clone(), CodeUnitType::Function, "", "root"),
        callee: CodeUnit::file_scope(file),
        kind: CallSyntaxKind::Function,
        proof: UsageProof::Proven,
        receiver: None,
        arguments: Vec::new(),
    };
    let mut first = CallSiteValue::new(
        site,
        CallBindingStatus::Unavailable,
        None,
        CallSiteIdentityFacts::default(),
    );
    first.6 = Some(CallSiteTargetEvidence {
        static_proof: None,
        target_id: Some("external-one".to_string()),
        target_fq_name: Some("std.io.stdout".to_string()),
        boundary_kind: Some("external"),
        proof: "proven",
        completeness: "partial",
        coverage: "exhaustive",
        reason: None,
    });
    let key = unit_row_key(&PipelineValue::CallSite(Box::new(first.clone())).key());
    for changed in [
        CallSiteTargetEvidence {
            target_id: Some("external-two".to_string()),
            ..first.6.clone().unwrap()
        },
        CallSiteTargetEvidence {
            boundary_kind: Some("unresolved"),
            ..first.6.clone().unwrap()
        },
        CallSiteTargetEvidence {
            coverage: "open",
            ..first.6.clone().unwrap()
        },
    ] {
        let mut other = first.clone();
        other.6 = Some(changed);
        assert_ne!(
            key,
            unit_row_key(&PipelineValue::CallSite(Box::new(other)).key())
        );
    }
}

#[test]
#[hardwon(
    "#15124: CallSiteValue equality and unit keys must key on site identity across call-sites-from and call-sites-to"
)]
fn call_site_from_and_to_merge_by_site_identity_and_preserve_external_arms() {
    let caller_file = ProjectFile::new(std::env::temp_dir(), "src/caller.rs");
    let callee_file = ProjectFile::new(std::env::temp_dir(), "src/lib.rs");
    let call_range = Range {
        start_byte: 40,
        end_byte: 72,
        start_line: 3,
        end_line: 3,
    };
    let receiver_range = Range {
        start_byte: 58,
        end_byte: 64,
        start_line: 3,
        end_line: 3,
    };
    let arg_range = Range {
        start_byte: 66,
        end_byte: 71,
        start_line: 3,
        end_line: 3,
    };
    let caller = CodeUnit::new(caller_file.clone(), CodeUnitType::Function, "", "caller");
    let callee = CodeUnit::new(callee_file, CodeUnitType::Function, "Worker", "handle");

    let mut from_site = CallSiteValue::new(
        CallSite {
            file: caller_file.clone(),
            range: call_range,
            callee_range: Range {
                start_byte: 40,
                end_byte: 57,
                start_line: 3,
                end_line: 3,
            },
            caller: caller.clone(),
            callee: callee.clone(),
            kind: CallSyntaxKind::Function,
            proof: UsageProof::Proven,
            receiver: None,
            arguments: vec![
                crate::analyzer::usages::call_relations::CallArgument {
                    range: receiver_range,
                    name: None,
                    position: Some(0),
                    written_position: Some(0),
                    formal_index: None,
                    formal_name: None,
                    variadic: false,
                    spread: false,
                },
                crate::analyzer::usages::call_relations::CallArgument {
                    range: arg_range,
                    name: None,
                    position: Some(1),
                    written_position: Some(1),
                    formal_index: None,
                    formal_name: None,
                    variadic: false,
                    spread: false,
                },
            ],
        },
        CallBindingStatus::Unavailable,
        Some(("site-1".to_string(), "pp-1".to_string())),
        CallSiteIdentityFacts::default(),
    );
    from_site.6 = Some(CallSiteTargetEvidence {
        static_proof: Some(StaticCallProof::DirectDeclaration),
        target_id: Some("decl:Worker::handle".to_string()),
        target_fq_name: None,
        boundary_kind: None,
        proof: "proven",
        completeness: "complete",
        coverage: "exhaustive",
        reason: None,
    });
    from_site.7 = Some(ClosureProvenance {
        range: Range {
            start_byte: 30,
            end_byte: 75,
            start_line: 2,
            end_line: 4,
        },
        callback: false,
    });

    let to_site = CallSiteValue::new(
        CallSite {
            file: caller_file,
            range: call_range,
            callee_range: Range {
                start_byte: 51,
                end_byte: 57,
                start_line: 3,
                end_line: 3,
            },
            caller,
            callee,
            kind: CallSyntaxKind::Function,
            proof: UsageProof::Unproven,
            receiver: Some(receiver_range),
            arguments: vec![
                crate::analyzer::usages::call_relations::CallArgument {
                    range: receiver_range,
                    name: None,
                    position: Some(0),
                    written_position: Some(0),
                    formal_index: None,
                    formal_name: None,
                    variadic: false,
                    spread: false,
                },
                crate::analyzer::usages::call_relations::CallArgument {
                    range: arg_range,
                    name: None,
                    position: Some(1),
                    written_position: Some(1),
                    formal_index: Some(0),
                    formal_name: Some("value".to_string()),
                    variadic: false,
                    spread: false,
                },
            ],
        },
        CallBindingStatus::Complete,
        None,
        CallSiteIdentityFacts {
            receiver_kind: "explicit",
            argument_identities: vec![
                Some("binding:worker".to_string()),
                Some("binding:v".to_string()),
            ],
            caller_parameter_identities: vec![None, Some("param:v".to_string())],
        },
    );

    let from_key = PipelineValue::CallSite(Box::new(from_site.clone())).key();
    let to_key = PipelineValue::CallSite(Box::new(to_site.clone())).key();
    assert_eq!(from_key, to_key);
    assert_eq!(unit_row_key(&from_key), unit_row_key(&to_key));

    let from_expr = ExpressionSiteValue {
        call_site: from_site.clone(),
        range: arg_range,
        input: ExpressionInput::Parameter {
            index: 0,
            name: Some("value".to_string()),
            actual_written_position: Some(1),
            actual_name: None,
        },
    };
    let to_expr = ExpressionSiteValue {
        call_site: to_site.clone(),
        range: arg_range,
        input: ExpressionInput::Parameter {
            index: 0,
            name: Some("value".to_string()),
            actual_written_position: Some(1),
            actual_name: None,
        },
    };
    let from_expr_key = PipelineValue::ExpressionSite(Box::new(from_expr)).key();
    let to_expr_key = PipelineValue::ExpressionSite(Box::new(to_expr.clone())).key();
    assert_eq!(from_expr_key, to_expr_key);
    assert_eq!(unit_row_key(&from_expr_key), unit_row_key(&to_expr_key));

    // An unsettled outgoing call-input row withholds formal `name: None` while
    // the incoming direction retains `name: Some("value")`. Both must still
    // share one ExpressionSite identity + UnitRowKey, merge commutatively with
    // `name: None`, and predict exact zero-clone byte growth.
    let mut unsettled_from_site = from_site.clone();
    unsettled_from_site.6.as_mut().unwrap().completeness = "partial";
    unsettled_from_site.6.as_mut().unwrap().coverage = "open";
    let unsettled_from_expr = ExpressionSiteValue {
        call_site: unsettled_from_site,
        range: arg_range,
        input: ExpressionInput::Parameter {
            index: 0,
            name: None,
            actual_written_position: Some(1),
            actual_name: None,
        },
    };
    let hash_of = |key: &PipelineKey| {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::hash::Hash::hash(key, &mut hasher);
        std::hash::Hasher::finish(&hasher)
    };
    let unsettled_expr_key =
        PipelineValue::ExpressionSite(Box::new(unsettled_from_expr.clone())).key();
    assert_eq!(unsettled_expr_key, to_expr_key);
    assert_eq!(hash_of(&unsettled_expr_key), hash_of(&to_expr_key));
    assert_eq!(
        unit_row_key(&unsettled_expr_key),
        unit_row_key(&to_expr_key)
    );
    let pred_expr_ft = super::super::memory_accounting::expression_site_merge_growth_bytes(
        &unsettled_from_expr,
        &to_expr,
    );
    let pred_expr_tf = super::super::memory_accounting::expression_site_merge_growth_bytes(
        &to_expr,
        &unsettled_from_expr,
    );
    let expr_from_before =
        super::super::memory_accounting::expression_site_heap_bytes(&unsettled_from_expr);
    let expr_to_before = super::super::memory_accounting::expression_site_heap_bytes(&to_expr);
    let mut expr_ft = PipelineValue::ExpressionSite(Box::new(unsettled_from_expr.clone()));
    expr_ft
        .merge_evidence(
            PipelineValue::ExpressionSite(Box::new(to_expr.clone())),
            &mut MemoryReservation::empty(),
            &mut SeedMemo::default(),
        )
        .unwrap();
    let mut expr_tf = PipelineValue::ExpressionSite(Box::new(to_expr));
    expr_tf
        .merge_evidence(
            PipelineValue::ExpressionSite(Box::new(unsettled_from_expr)),
            &mut MemoryReservation::empty(),
            &mut SeedMemo::default(),
        )
        .unwrap();
    let (PipelineValue::ExpressionSite(e_ft), PipelineValue::ExpressionSite(e_tf)) =
        (expr_ft, expr_tf)
    else {
        unreachable!()
    };
    assert_eq!(
        pred_expr_ft,
        super::super::memory_accounting::expression_site_heap_bytes(&e_ft)
            .saturating_sub(expr_from_before)
    );
    assert_eq!(
        pred_expr_tf,
        super::super::memory_accounting::expression_site_heap_bytes(&e_tf)
            .saturating_sub(expr_to_before)
    );
    for merged_expr in [&e_ft, &e_tf] {
        assert!(merged_expr.call_site.has_unsettled_target_evidence());
        assert!(
            matches!(
                &merged_expr.input,
                ExpressionInput::Parameter {
                    index: 0,
                    name: None,
                    ..
                }
            ),
            "merged unsettled expression input must withhold formal name: {:#?}",
            merged_expr.input
        );
    }

    let predicted_from_to_growth =
        super::super::memory_accounting::call_site_merge_growth_bytes(&from_site, &to_site);
    let predicted_to_from_growth =
        super::super::memory_accounting::call_site_merge_growth_bytes(&to_site, &from_site);
    let from_bytes_before = super::super::memory_accounting::call_site_heap_bytes(&from_site);
    let to_bytes_before = super::super::memory_accounting::call_site_heap_bytes(&to_site);

    let mut merged_from_to = PipelineValue::CallSite(Box::new(from_site.clone()));
    merged_from_to
        .merge_evidence(
            PipelineValue::CallSite(Box::new(to_site.clone())),
            &mut MemoryReservation::empty(),
            &mut SeedMemo::default(),
        )
        .unwrap();
    let mut merged_to_from = PipelineValue::CallSite(Box::new(to_site.clone()));
    merged_to_from
        .merge_evidence(
            PipelineValue::CallSite(Box::new(from_site.clone())),
            &mut MemoryReservation::empty(),
            &mut SeedMemo::default(),
        )
        .unwrap();

    let (PipelineValue::CallSite(a), PipelineValue::CallSite(b)) = (merged_from_to, merged_to_from)
    else {
        unreachable!()
    };
    assert_eq!(
        predicted_from_to_growth,
        super::super::memory_accounting::call_site_heap_bytes(&a).saturating_sub(from_bytes_before),
        "call_site_merge_growth_bytes(from, to) must match exact retained growth without cloning"
    );
    assert_eq!(
        predicted_to_from_growth,
        super::super::memory_accounting::call_site_heap_bytes(&b).saturating_sub(to_bytes_before),
        "call_site_merge_growth_bytes(to, from) must match exact retained growth without cloning"
    );
    // Atomic binding adoption + commutative evidence merge.
    for merged in [&a, &b] {
        assert_eq!(merged.1, CallBindingStatus::Complete);
        assert_eq!(merged.0.receiver, Some(receiver_range));
        assert_eq!(merged.0.arguments[1].formal_index, Some(0));
        assert_eq!(merged.0.arguments[1].formal_name.as_deref(), Some("value"));
        assert_eq!(merged.0.proof, UsageProof::Proven);
        assert_eq!(merged.3.as_deref(), Some("pp-1"));
        assert_eq!(merged.4.as_deref(), Some("site-1"));
        assert_eq!(merged.5.receiver_kind, "explicit");
        assert!(merged.6.is_some());
        assert!(merged.7.is_some());
    }
    assert_eq!(a.0.receiver, b.0.receiver);
    assert_eq!(a.0.arguments, b.0.arguments);
    assert_eq!(a.0.proof, b.0.proof);
    assert_eq!(a.1, b.1);
    assert_eq!(a.2, b.2);
    assert_eq!(a.3, b.3);
    assert_eq!(a.4, b.4);
    assert_eq!(a.5, b.5);
    assert_eq!(a.6, b.6);
    assert_eq!(a.7, b.7);

    // Commutative tie-breaking when BOTH operands carry populated evidence.
    let mut both_left = from_site;
    both_left.5 = CallSiteIdentityFacts {
        receiver_kind: "implicit",
        argument_identities: vec![Some("binding:z".to_string())],
        caller_parameter_identities: vec![Some("param:z".to_string())],
    };
    let mut both_right = to_site;
    both_right.3 = Some("pp-0".to_string());
    both_right.4 = Some("site-0".to_string());
    both_right.2 = "site-0".to_string();
    both_right.6 = Some(CallSiteTargetEvidence {
        static_proof: Some(StaticCallProof::NonvirtualReceiver),
        target_id: Some("decl:Worker::handle".to_string()),
        target_fq_name: None,
        boundary_kind: None,
        proof: "unproven",
        completeness: "partial",
        coverage: "open",
        reason: None,
    });
    both_right.7 = Some(ClosureProvenance {
        range: Range {
            start_byte: 28,
            end_byte: 75,
            start_line: 2,
            end_line: 4,
        },
        callback: true,
    });
    let predicted_lr_growth =
        super::super::memory_accounting::call_site_merge_growth_bytes(&both_left, &both_right);
    let predicted_rl_growth =
        super::super::memory_accounting::call_site_merge_growth_bytes(&both_right, &both_left);
    let left_bytes_before = super::super::memory_accounting::call_site_heap_bytes(&both_left);
    let right_bytes_before = super::super::memory_accounting::call_site_heap_bytes(&both_right);

    let mut tie_lr = PipelineValue::CallSite(Box::new(both_left.clone()));
    tie_lr
        .merge_evidence(
            PipelineValue::CallSite(Box::new(both_right.clone())),
            &mut MemoryReservation::empty(),
            &mut SeedMemo::default(),
        )
        .unwrap();
    let mut tie_rl = PipelineValue::CallSite(Box::new(both_right));
    tie_rl
        .merge_evidence(
            PipelineValue::CallSite(Box::new(both_left)),
            &mut MemoryReservation::empty(),
            &mut SeedMemo::default(),
        )
        .unwrap();
    let (PipelineValue::CallSite(lr), PipelineValue::CallSite(rl)) = (tie_lr, tie_rl) else {
        unreachable!()
    };
    assert_eq!(
        predicted_lr_growth,
        super::super::memory_accounting::call_site_heap_bytes(&lr)
            .saturating_sub(left_bytes_before),
        "call_site_merge_growth_bytes(lr) must match exact retained growth when unsettled strips formal names"
    );
    assert_eq!(
        predicted_rl_growth,
        super::super::memory_accounting::call_site_heap_bytes(&rl)
            .saturating_sub(right_bytes_before),
        "call_site_merge_growth_bytes(rl) must match exact retained growth when unsettled strips formal names"
    );
    // Unsettled dispatch target (partial/open) must strip formal parameter names
    // in both merge orders while keeping positional bindings intact.
    for unsettled_merged in [&lr, &rl] {
        assert_eq!(unsettled_merged.1, CallBindingStatus::Complete);
        assert!(unsettled_merged.has_unsettled_target_evidence());
        assert_eq!(unsettled_merged.0.arguments[1].formal_index, Some(0));
        assert!(
            unsettled_merged
                .0
                .arguments
                .iter()
                .all(|argument| argument.formal_name.is_none()),
            "merged unsettled dispatch target must strip formal names: {:#?}",
            unsettled_merged.0.arguments
        );
    }
    assert_eq!(lr.0.callee_range, rl.0.callee_range);
    assert_eq!(lr.0.receiver, rl.0.receiver);
    assert_eq!(lr.0.arguments, rl.0.arguments);
    assert_eq!(lr.0.proof, rl.0.proof);
    assert_eq!(lr.1, rl.1);
    assert_eq!(lr.2, rl.2);
    assert_eq!(lr.3, rl.3);
    assert_eq!(lr.4, rl.4);
    assert_eq!(lr.5, rl.5);
    assert_eq!(lr.6, rl.6);
    assert_eq!(lr.7, rl.7);
}

#[test]
#[hardwon(
    "#15124: call-sites-from and call-sites-to must deduplicate in union, match in intersect, and cancel in except for call_site and call-input rows"
)]
fn call_sites_from_and_to_union_intersect_and_except_match_same_call_and_inputs() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"call-site-identity\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub mod caller;\n",
                "pub fn callee_direct(value: u64) -> u64 { value + 1 }\n",
                "pub fn callee_closure(value: u64) -> u64 { value + 2 }\n",
                "pub struct Worker;\n",
                "impl Worker {\n",
                "    pub fn handle(&self, item: u64) -> u64 { item }\n",
                "}\n",
            ),
        )
        .file(
            "src/caller.rs",
            concat!(
                "pub fn call_direct(value: u64) -> u64 {\n",
                "    crate::callee_direct(value)\n",
                "}\n",
                "pub fn call_ufcs(worker: &crate::Worker, item: u64) -> u64 {\n",
                "    crate::Worker::handle(worker, item)\n",
                "}\n",
                "pub fn call_in_closure(value: u64) -> u64 {\n",
                "    let run = || crate::callee_closure(value);\n",
                "    run()\n",
                "}\n",
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let files = plan_seed_files(
        &CodeQuery::from_sexp(r#"(union (call-sites-from (enclosing-decl (function :name "call_direct"))) (call-sites-to (enclosing-decl (function :name "callee_direct"))))"#)
            .unwrap()
            .plan,
        &workspace.analyzer().analyzed_files(),
    );
    let whole_workspace = |query: &CodeQuery| {
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    let merged_workspace = |query: &CodeQuery| {
        let seed_files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
        let units = seed_files
            .iter()
            .map(|file| {
                execute_code_query_unit(
                    workspace.analyzer(),
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    Some(&workspace),
                    query,
                    CodeQueryExecutionLimits::default(),
                    None,
                    CodeQueryExecutionScope::for_seed_files(
                        std::slice::from_ref(file),
                        &seed_files,
                    ),
                )
            })
            .collect::<Vec<_>>();
        merge_unit_rows(query, units)
    };
    let _ = files;

    let cases = [
        (
            "direct",
            r#"(call-sites-from (enclosing-decl (function :name "call_direct")))"#,
            r#"(call-sites-to (enclosing-decl (function :name "callee_direct")))"#,
            1usize,
            1usize,
            1usize,
            "(call-input :parameter-index 0",
        ),
        (
            "ufcs",
            r#"(call-sites-from (enclosing-decl (function :name "call_ufcs")))"#,
            r#"(call-sites-to (enclosing-decl (method :name "handle")))"#,
            1usize,
            1usize,
            1usize,
            "(call-input :parameter-index 0",
        ),
        (
            "closure",
            r#"(call-sites-from (enclosing-decl (function :name "call_in_closure")))"#,
            r#"(call-sites-to (enclosing-decl (function :name "callee_closure")))"#,
            1usize,
            2usize, // deduplicated callee_closure(value) + run()
            1usize, // run() has no index-0 input
            "(call-input :parameter-index 0",
        ),
    ];

    for (
        label,
        from_expr,
        to_expr,
        expected_intersect,
        expected_union,
        expected_input_union,
        input_prefix,
    ) in cases
    {
        let from_only = whole_workspace(&CodeQuery::from_sexp(from_expr).unwrap());
        let to_only = whole_workspace(&CodeQuery::from_sexp(to_expr).unwrap());
        assert!(
            !from_only.result.results.is_empty(),
            "{label}: call-sites-from must find the call: {:#?}",
            from_only.result
        );
        assert!(
            !to_only.result.results.is_empty(),
            "{label}: call-sites-to must find the call: {:#?}",
            to_only.result
        );
        // 1. call_site rows: union deduplicates (and matches whole vs sliced!),
        //    intersect retains the shared call, except subtracts it cleanly.
        let union_ft = CodeQuery::from_sexp(&format!("(union {from_expr} {to_expr})")).unwrap();
        let union_tf = CodeQuery::from_sexp(&format!("(union {to_expr} {from_expr})")).unwrap();
        let whole_ft = whole_workspace(&union_ft);
        let whole_tf = whole_workspace(&union_tf);
        assert_eq!(
            whole_ft.result.results.len(),
            expected_union,
            "{label}: union(from, to) must deduplicate shared call: {:#?}",
            whole_ft.result.results
        );
        assert_eq!(
            whole_tf.result.results.len(),
            expected_union,
            "{label}: union(to, from) must deduplicate shared call: {:#?}",
            whole_tf.result.results
        );
        // Whole vs sliced parity on multi-file BySeedUnion.
        let merged_ft = merged_workspace(&union_ft);
        let merged_tf = merged_workspace(&union_tf);
        assert_eq!(
            merged_ft.items,
            projected(&whole_ft.result.results),
            "{label}: sliced union(from, to) must equal whole execution"
        );
        assert_eq!(
            merged_ft.detailed_evidence(project.root()),
            whole_ft.evidence,
            "{label}: sliced union(from, to) evidence must equal whole execution"
        );
        assert_eq!(
            merged_tf.items,
            projected(&whole_tf.result.results),
            "{label}: sliced union(to, from) must equal whole execution"
        );
        assert_eq!(
            merged_tf.detailed_evidence(project.root()),
            whole_tf.evidence,
            "{label}: sliced union(to, from) evidence must equal whole execution"
        );

        // Projected (including renamed) call-site fields over multi-file BySeedUnion
        // must also merge producer evidence identically between sliced and whole runs
        // in both branch orders (e.g. target_id from call-sites-from + receiver_kind
        // from call-sites-to).
        let proj_ft = CodeQuery::from_sexp(&format!(
            "(project :columns ((target_id tid) (receiver_kind rk) argument_identity caller_parameter_identity proof) (union {from_expr} {to_expr}))"
        ))
        .unwrap();
        let proj_tf = CodeQuery::from_sexp(&format!(
            "(project :columns ((target_id tid) (receiver_kind rk) argument_identity caller_parameter_identity proof) (union {to_expr} {from_expr}))"
        ))
        .unwrap();
        assert_eq!(
            crate::query::PlanPartitioning::classify(&proj_ft.plan),
            crate::query::PlanPartitioning::BySeedUnion,
            "{label}: uniform top-level projection over call-site union must remain sliceable"
        );
        assert_eq!(
            crate::query::PlanPartitioning::classify(&proj_tf.plan),
            crate::query::PlanPartitioning::BySeedUnion,
            "{label}: uniform top-level projection over reversed call-site union must remain sliceable"
        );
        let whole_proj_ft = whole_workspace(&proj_ft);
        let whole_proj_tf = whole_workspace(&proj_tf);
        let merged_proj_ft = merged_workspace(&proj_ft);
        let merged_proj_tf = merged_workspace(&proj_tf);
        assert_eq!(
            merged_proj_ft.items,
            projected(&whole_proj_ft.result.results),
            "{label}: sliced projected union(from, to) must equal whole execution"
        );
        assert_eq!(
            merged_proj_tf.items,
            projected(&whole_proj_tf.result.results),
            "{label}: sliced projected union(to, from) must equal whole execution"
        );
        if expected_union == 1 {
            assert_eq!(
                merged_proj_ft.items[0].fields, merged_proj_tf.items[0].fields,
                "{label}: projected sliced union fields must be identical in both branch orders"
            );
            assert!(
                merged_proj_tf.items[0]
                    .fields
                    .iter()
                    .any(|f| f.name.as_ref() == "tid"),
                "{label}: projected union(to, from) must retain target_id from call-sites-from: {:#?}",
                merged_proj_tf.items[0].fields
            );
            assert!(
                merged_proj_ft.items[0].fields.iter().any(|f| {
                    f.name.as_ref() == "rk"
                        && matches!(
                            &f.value,
                            UnitRowScalar::ConstrainedEnum(kind) if kind.as_ref() != "unknown"
                        )
                }),
                "{label}: projected union(from, to) must retain non-unknown receiver_kind from call-sites-to: {:#?}",
                merged_proj_ft.items[0].fields
            );

            // When union branches project different call-site fields under the
            // same alias (e.g. target_id as `id` on call-sites-to vs site_id as
            // `id` on call-sites-from), per-seed units lack the unprojected
            // source field needed for whole-execution parity. Partitioning must
            // widen to Whole, and direct merge_unit_rows must fail closed.
            let aliased_mismatch = CodeQuery::from_sexp(&format!(
                "(union (project :columns ((target_id id)) {to_expr}) (project :columns ((site_id id)) {from_expr}))"
            ))
            .unwrap();
            assert_eq!(
                crate::query::PlanPartitioning::classify(&aliased_mismatch.plan),
                crate::query::PlanPartitioning::Whole(
                    crate::query::PlanWidenDetail::UnionNonProjectSuffix
                ),
                "{label}: call-site union with mismatched branch projections must widen to Whole"
            );
            let whole_mismatch = whole_workspace(&aliased_mismatch);
            let whole_mismatch_items = projected(&whole_mismatch.result.results);
            assert_eq!(whole_mismatch_items.len(), 1);
            assert!(
                whole_mismatch_items[0]
                    .fields
                    .iter()
                    .any(|f| f.name.as_ref() == "id"),
                "{label}: whole execution must populate branch-0 target_id alias from merged call-sites-from evidence: {:#?}",
                whole_mismatch_items[0].fields
            );
            let direct_merged = merged_workspace(&aliased_mismatch);
            assert!(
                direct_merged.truncated,
                "{label}: direct merge_unit_rows on mismatched call-site projections must fail closed"
            );
            assert_ne!(
                direct_merged.completion(),
                CodeQueryCompletion::Complete,
                "{label}: direct merge_unit_rows on mismatched call-site projections must not report Complete"
            );
        }

        let inter_ft = CodeQuery::from_sexp(&format!("(intersect {from_expr} {to_expr})")).unwrap();
        let inter_tf = CodeQuery::from_sexp(&format!("(intersect {to_expr} {from_expr})")).unwrap();
        let whole_inter_ft = whole_workspace(&inter_ft);
        let whole_inter_tf = whole_workspace(&inter_tf);
        assert_eq!(
            whole_inter_ft.result.results.len(),
            expected_intersect,
            "{label}: intersect(from, to) must keep shared call: {:#?}",
            whole_inter_ft.result.results
        );
        assert_eq!(
            whole_inter_tf.result.results.len(),
            expected_intersect,
            "{label}: intersect(to, from) must keep shared call: {:#?}",
            whole_inter_tf.result.results
        );
        assert_eq!(
            serde_json::to_value(&whole_inter_ft.result.results[0].value).unwrap(),
            serde_json::to_value(&whole_inter_tf.result.results[0].value).unwrap(),
            "{label}: intersect(from, to) and intersect(to, from) must merge commutatively"
        );

        let except_ft = CodeQuery::from_sexp(&format!("(except {from_expr} {to_expr})")).unwrap();
        let except_tf = CodeQuery::from_sexp(&format!("(except {to_expr} {from_expr})")).unwrap();
        let whole_except_ft = whole_workspace(&except_ft);
        let whole_except_tf = whole_workspace(&except_tf);
        assert_eq!(
            whole_except_tf.result.results.len(),
            0,
            "{label}: except(to, from) must subtract the shared call: {:#?}",
            whole_except_tf.result.results
        );
        // call_in_closure also calls `run()` (not `callee_closure`), so only direct & ufcs become 0;
        // for closure, `crate::callee_closure(value)` is subtracted while `run()` remains.
        for item in &whole_except_ft.result.results {
            if let CodeQueryResultValue::CallSite { value } = &item.value {
                let callee_name = value
                    .callee
                    .as_ref()
                    .map(|c| c.fq_name.as_str())
                    .unwrap_or("");
                assert!(
                    !callee_name.ends_with("callee_direct")
                        && !callee_name.ends_with("callee_closure")
                        && !callee_name.ends_with("handle"),
                    "{label}: except(from, to) must subtract the shared call: {value:#?}"
                );
            }
        }

        // 2. call-input expression rows: both call-input-over-set and set-over-call-input.
        let from_in = format!("{input_prefix} {from_expr})");
        let to_in = format!("{input_prefix} {to_expr})");

        let union_in_ft = CodeQuery::from_sexp(&format!("(union {from_in} {to_in})")).unwrap();
        let union_in_tf = CodeQuery::from_sexp(&format!("(union {to_in} {from_in})")).unwrap();
        assert_eq!(
            whole_workspace(&union_in_ft).result.results.len(),
            expected_input_union,
            "{label}: union(call-input(from), call-input(to)) must deduplicate"
        );
        assert_eq!(
            whole_workspace(&union_in_tf).result.results.len(),
            expected_input_union,
            "{label}: union(call-input(to), call-input(from)) must deduplicate"
        );

        let inter_in_ft = CodeQuery::from_sexp(&format!("(intersect {from_in} {to_in})")).unwrap();
        let inter_in_tf = CodeQuery::from_sexp(&format!("(intersect {to_in} {from_in})")).unwrap();
        assert_eq!(
            whole_workspace(&inter_in_ft).result.results.len(),
            expected_intersect,
            "{label}: intersect(call-input(from), call-input(to)) must keep shared input"
        );
        assert_eq!(
            whole_workspace(&inter_in_tf).result.results.len(),
            expected_intersect,
            "{label}: intersect(call-input(to), call-input(from)) must keep shared input"
        );

        let except_in_ft = CodeQuery::from_sexp(&format!("(except {from_in} {to_in})")).unwrap();
        let except_in_tf = CodeQuery::from_sexp(&format!("(except {to_in} {from_in})")).unwrap();
        assert_eq!(
            whole_workspace(&except_in_ft).result.results.len(),
            0,
            "{label}: except(call-input(from), call-input(to)) must subtract shared input"
        );
        assert_eq!(
            whole_workspace(&except_in_tf).result.results.len(),
            0,
            "{label}: except(call-input(to), call-input(from)) must subtract shared input"
        );

        // Downstream call-input after union / intersect in both operand orders.
        let after_inter_ft = CodeQuery::from_sexp(&format!(
            "{input_prefix} (intersect {from_expr} {to_expr}))"
        ))
        .unwrap();
        let after_inter_tf = CodeQuery::from_sexp(&format!(
            "{input_prefix} (intersect {to_expr} {from_expr}))"
        ))
        .unwrap();
        assert_eq!(
            whole_workspace(&after_inter_ft).result.results.len(),
            expected_intersect,
            "{label}: call-input(intersect(from, to)) must bind cleanly"
        );
        assert_eq!(
            whole_workspace(&after_inter_tf).result.results.len(),
            expected_intersect,
            "{label}: call-input(intersect(to, from)) must bind cleanly"
        );
    }

    // UFCS receiver input (`:receiver true`) across both directions.
    let ufcs_from_recv = r#"(call-input :receiver true (call-sites-from (enclosing-decl (function :name "call_ufcs"))))"#;
    let ufcs_to_recv =
        r#"(call-input :receiver true (call-sites-to (enclosing-decl (method :name "handle"))))"#;
    let ufcs_union_recv =
        CodeQuery::from_sexp(&format!("(union {ufcs_from_recv} {ufcs_to_recv})")).unwrap();
    let ufcs_inter_recv =
        CodeQuery::from_sexp(&format!("(intersect {ufcs_from_recv} {ufcs_to_recv})")).unwrap();
    let ufcs_except_recv =
        CodeQuery::from_sexp(&format!("(except {ufcs_from_recv} {ufcs_to_recv})")).unwrap();
    assert_eq!(
        whole_workspace(&ufcs_union_recv).result.results.len(),
        1,
        "ufcs receiver union must deduplicate"
    );
    assert_eq!(
        whole_workspace(&ufcs_inter_recv).result.results.len(),
        1,
        "ufcs receiver intersect must keep shared receiver"
    );
    assert_eq!(
        whole_workspace(&ufcs_except_recv).result.results.len(),
        0,
        "ufcs receiver except must subtract shared receiver"
    );
}

#[test]
#[hardwon(
    "#3628: reference-site intersection must merge coarse and exact declaration-kind evidence"
)]
fn reference_site_intersection_merges_both_declaration_kinds() {
    let coarse = reference_kind_fixture();
    let mut exact = coarse.clone();
    exact.target = exact.target.with_structural_kind(NormalizedKind::Method);
    exact.enclosing = exact
        .enclosing
        .map(|decl| decl.with_structural_kind(NormalizedKind::Method));
    for enclosing in [false, true] {
        let mut coarse = coarse.clone();
        let mut exact = exact.clone();
        if !enclosing {
            coarse.enclosing = None;
            exact.enclosing = None;
        }
        for (left, right) in [
            (coarse.clone(), exact.clone()),
            (exact.clone(), coarse.clone()),
        ] {
            let mut value = PipelineValue::ReferenceSite(Box::new(left));
            let other = PipelineValue::ReferenceSite(Box::new(right));
            let key = value.key();
            assert_eq!(key, other.key());
            assert_eq!(unit_row_key(&key), unit_row_key(&other.key()));
            value
                .merge_intersect_evidence(
                    other,
                    &mut MemoryReservation::empty(),
                    &mut SeedMemo::default(),
                )
                .unwrap();
            assert_eq!(value.key(), key);
            let PipelineValue::ReferenceSite(site) = value else {
                unreachable!()
            };
            assert_eq!(site.target.kind_label(), "method");
            assert_eq!(
                site.enclosing.as_ref().map(DeclarationValue::kind_label),
                enclosing.then_some("method")
            );
        }
    }
}

/// The reference-site unit key is a persisted identity. Kind evidence and the
/// intersection merge must leave its recipe unchanged: the site, the target
/// declaration and range, the enclosing declaration by id alone, then usage
/// kind and proof; facet classification belongs to the row content.
#[test]
#[hardwon("#3628: declaration-kind evidence must not change persisted reference-site identity")]
fn reference_site_unit_key_is_independent_of_kind_evidence() {
    let coarse = reference_kind_fixture();
    let mut exact = coarse.clone();
    exact.target = exact.target.with_structural_kind(NormalizedKind::Method);
    exact.enclosing = exact
        .enclosing
        .map(|decl| decl.with_structural_kind(NormalizedKind::Method));
    let rendered = |value: &PipelineValue| {
        let key = unit_row_key(&value.key());
        std::iter::once(key.arm())
            .chain(key.parts().iter().map(|part| &**part))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let enclosing = coarse.enclosing.as_ref().unwrap();
    let expected = vec![
        "reference_site".to_string(),
        "reference-kind.rs".to_string(),
        "10:20:2:2".to_string(),
        coarse.target.unit.declaration_id().as_str().to_string(),
        "10:20:2:2".to_string(),
        format!("={}", enclosing.unit.declaration_id().as_str()),
        "reference".to_string(),
        "proven".to_string(),
    ];
    for (left, right) in [
        (coarse.clone(), exact.clone()),
        (exact.clone(), coarse.clone()),
    ] {
        let mut value = PipelineValue::ReferenceSite(Box::new(left));
        assert_eq!(rendered(&value), expected);
        value
            .merge_intersect_evidence(
                PipelineValue::ReferenceSite(Box::new(right)),
                &mut MemoryReservation::empty(),
                &mut SeedMemo::default(),
            )
            .unwrap();
        assert_eq!(rendered(&value), expected);
    }

    let key = unit_row_key(&PipelineValue::ReferenceSite(Box::new(coarse.clone())).key());
    let mut absent = coarse.clone();
    absent.enclosing = None;
    let mut changed_target = coarse.clone();
    changed_target.target.range.end_byte += 1;
    let mut changed_site = coarse;
    changed_site.range.start_byte += 1;
    for distinct in [absent, changed_target, changed_site] {
        assert_ne!(
            key,
            unit_row_key(&PipelineValue::ReferenceSite(Box::new(distinct)).key())
        );
    }
}

#[test]
#[hardwon("#3628: reference-site unions must preserve declaration and target evidence identity")]
fn reference_site_union_keeps_whole_and_sliced_evidence_equal() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"reference-kinds\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
        .file("src/lib.rs", "pub mod caller;\npub struct PriceCalculator;\nimpl PriceCalculator { pub fn total() -> u64 { 42 } }\n")
        .file("src/caller.rs", "pub fn price() -> u64 { crate::PriceCalculator::total() }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let members = r#"(references-of (members (enclosing-decl (class :name "PriceCalculator"))))"#;
    let structural = r#"(references-of (enclosing-decl (method :name "total")))"#;
    for (left, right, expected) in [
        (members, structural, "function"),
        (structural, members, "method"),
    ] {
        let query = CodeQuery::from_sexp(&format!("(union {left} {right})")).unwrap();
        let whole = whole_execution(&workspace, &query);
        assert_eq!(whole.result.results.len(), 1, "{:#?}", whole.result);
        let CodeQueryResultValue::ReferenceSite { value } = &whole.result.results[0].value else {
            panic!("expected a reference site")
        };
        assert_eq!(value.target.kind, expected);
        let merged = merged(&workspace, &query, &files);
        assert_eq!(merged.items, projected(&whole.result.results));
        assert_eq!(merged.detailed_evidence(project.root()), whole.evidence);
    }
}

#[test]
fn merged_occurrence_units_reproduce_the_whole_execution() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = occurrence_query();

    let whole = whole_execution(&workspace, &query);
    assert!(!whole.result.results.is_empty());

    let merged = merged(&workspace, &query, &files);
    assert_eq!(merged.items, projected(&whole.result.results));
    assert_eq!(merged.detailed_evidence(project.root()), whole.evidence);
}

#[test]
fn an_execution_exports_the_budgeted_lanes_its_public_work_drops() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "src/callee.ts",
            "export function target() {\n  return 1;\n}\n",
        )
        .file(
            "src/caller.ts",
            "import { target } from './callee';\nexport function caller() {\n  return target();\n}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = callers_query();

    let unit = execute_code_query_unit(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );

    assert!(
        unit.budgeted_work.provenance_steps > 0,
        "a call-expansion step charges provenance steps against max_pipeline_rows"
    );
    assert_eq!(
        unit.budgeted_work.max_step_outputs(),
        Some(u64::try_from(unit.rows.len()).expect("row count fits")),
        "the final step's output count is the row count it produced"
    );
    assert!(
        unit.budgeted_work.step_outputs.as_ref().unwrap().len() >= query.plan.steps.len(),
        "every plan operator has an entry, so every step has one"
    );
}

#[hardwon(
    "#5294: persisted query units must preserve exact diagnostic sites and optional source fields"
)]
#[test]
fn python_format_diagnostic_sources_survive_persisted_unit_round_trip() {
    let source = "message = get_template().format()\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("formatting.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_sexp(
        "(filter :where ((relation eq str_format_mixed_fields) (outcome eq issue))
            (python-format-issues (language python (call))))",
    )
    .expect("format diagnostic query");
    let [unit]: [UnitExecutionResult; 1] = units(&workspace, &query, &files)
        .try_into()
        .expect("one unit");
    let encoded = serde_json::to_value(&unit).expect("persisted row product");
    let decoded: UnitExecutionResult =
        serde_json::from_value(encoded.clone()).expect("read row product");
    assert_eq!(serde_json::to_value(&decoded).unwrap(), encoded);
    let [diagnostic, predicate] = decoded.diagnostics.as_slice() else {
        panic!("the selected format relation and its row predicate are incomplete: {decoded:#?}");
    };
    assert_eq!(
        predicate.code,
        CodeQueryDiagnosticCode::RowPredicateUndecided
    );
    assert_eq!(
        predicate.withheld_rows_path.as_deref(),
        Some("formatting.py")
    );
    let location = diagnostic.source.as_ref().expect("persisted source span");
    assert_eq!(location.path, "formatting.py");
    assert_eq!((location.start_byte, location.end_byte), (10, 33));
    assert_eq!(
        location.range,
        CodeQueryRange {
            start_line: 1,
            start_column: 11,
            end_line: 1,
            end_column: 34,
        }
    );
    assert_eq!(
        &source[location.start_byte..location.end_byte],
        "get_template().format()"
    );

    // A diagnostic with no source remains readable in the current unit shape.
    let mut legacy = encoded;
    for diagnostic in legacy["diagnostics"].as_array_mut().unwrap() {
        diagnostic.as_object_mut().unwrap().remove("source");
    }
    let decoded: UnitExecutionResult =
        serde_json::from_value(legacy).expect("read legacy row product");
    assert!(
        decoded
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.source.is_none())
    );
}

#[hardwon("#5294: flattened nested unions used inherited alias filters to hide diagnostic gaps")]
#[test]
fn python_format_nested_union_filters_preserve_whole_diagnostic_scope_and_aliases() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("first.py", "message = \"{0} {}\".format(*values)\n")
        .file("second.py", "message = \"{0} {}\".format(*values)\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let diagnostics = |items: &[CodeQueryDiagnostic]| {
        let mut items = items
            .iter()
            .filter(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
            })
            .map(|diagnostic| serde_json::to_string(diagnostic).expect("diagnostic wire value"))
            .collect::<Vec<_>>();
        items.sort();
        items
    };
    for (local_relation, expected_diagnostics, expected_rows) in [
        // *values leaves only the two positional argument relations open.
        (None, 12, 2),
        (Some("str_format_mixed_fields"), 0, 2),
        (Some("str_format_missing_argument"), 6, 0),
    ] {
        let source = "(project :columns ((relation selected) outcome proof completeness)
            (python-format-issues (language python (call))))";
        let selected = local_relation.map_or_else(
            || source.to_string(),
            |relation| format!("(filter :where ((selected eq {relation})) {source})"),
        );
        let leaf = selected;
        let nested = format!(
            "(project :columns ((selected renamed) outcome proof completeness)
              (filter :where ((selected eq str_format_mixed_fields))
                (union {leaf} {leaf})))"
        );
        let other =
            format!("(project :columns ((selected renamed) outcome proof completeness) {leaf})");
        let query = CodeQuery::from_sexp(&format!(
            "(filter :where ((renamed eq str_format_mixed_fields))
                (union {nested} {other}))"
        ))
        .expect("nested format union with source aliases");
        assert!(matches!(
            crate::query::PlanPartitioning::classify(&query.plan),
            crate::query::PlanPartitioning::Whole(_)
        ));
        let whole = whole_execution(&workspace, &query);
        assert_eq!(
            whole.result.results.len(),
            expected_rows,
            "{local_relation:?}"
        );
        let whole_diagnostics = diagnostics(whole.result.diagnostics.semantic());
        assert_eq!(
            whole_diagnostics.len(),
            expected_diagnostics,
            "{whole_diagnostics:#?}"
        );
        assert!(
            whole
                .result
                .diagnostics
                .iter()
                // The step-level no-rows advisory names a step, not a site.
                .filter(
                    |diagnostic| diagnostic.code() != CodeQueryDiagnosticCode::StepProducedNoRows
                )
                .all(|diagnostic| diagnostic.source().is_some()),
            "{:#?}",
            whole.result.diagnostics.semantic()
        );
    }
}

#[hardwon("#5310: union and intersection discarded projected aliases before outer filters")]
#[test]
fn set_operators_preserve_projected_aliases_and_survivor_evidence() {
    let source = "message = \"{0} {}\".format(\"a\", \"b\")\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("formatting.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let leaf = "(project :columns ((relation selected) outcome proof completeness)
        (python-format-issues (language python (call))))";
    for input in [
        leaf.to_string(),
        format!("(union {leaf} {leaf})"),
        format!("(intersect {leaf} {leaf})"),
        format!("(except {leaf} (filter :where ((outcome eq no_issue)) {leaf}))"),
    ] {
        let query = CodeQuery::from_sexp(&format!(
            "(result-detail full
                (filter :where ((renamed eq str_format_mixed_fields) (outcome eq issue))
                  (project :columns ((selected renamed) outcome proof completeness) {input})))"
        ))
        .expect("set query preserves the compatible projected schema");
        let whole = whole_execution(&workspace, &query);
        assert_eq!(
            whole.result.completion(),
            CodeQueryCompletion::Complete,
            "{whole:#?}"
        );
        let [item] = whole.result.results.as_slice() else {
            panic!("one mixed-fields issue for {input}: {whole:#?}");
        };
        let projected = UnitRowItem::project(item);
        assert!(matches!(
            projected.field("renamed").expect("surviving alias"),
            Some(CodeQueryRowScalarRef::ConstrainedEnum(
                "str_format_mixed_fields"
            ))
        ));
        let [evidence] = whole.evidence.as_slice() else {
            panic!("one source-backed row: {whole:#?}");
        };
        assert_eq!(evidence.result_index, 0);
        let span = evidence.byte_span.as_ref().expect("exact finding span");
        assert_eq!(&source[span.clone()], "\"{0} {}\"");
        assert!(evidence.source_slice_sha256.is_some());
        assert_eq!(evidence.provenance.len(), item.provenance.len());
        assert!(!item.provenance_truncated);
    }
}

#[hardwon("#5310: flattened union rows retained aliases that whole-query sets discarded")]
#[test]
fn projected_nested_union_units_match_whole_rows_and_detailed_evidence() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let leaf = "(filter :where ((selected is-not-null))
        (project :columns ((name selected)) (language typescript (call))))";
    let nested = format!("(project :columns ((selected renamed)) (union {leaf} {leaf}))");
    let query = CodeQuery::from_sexp(&format!(
        "(result-detail full
            (project :columns ((renamed final_name))
              (union {nested} (project :columns ((selected renamed)) {leaf}))))"
    ))
    .expect("nested union preserves compatible aliases across sets");
    assert_eq!(
        crate::query::PlanPartitioning::classify(&query.plan),
        crate::query::PlanPartitioning::BySeedUnion
    );
    let whole = whole_execution(&workspace, &query);
    assert_eq!(
        whole.result.completion(),
        CodeQueryCompletion::Complete,
        "{whole:#?}"
    );
    assert_eq!(whole.result.results.len(), 8, "{whole:#?}");
    let merged = assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
    assert_eq!(merged.completion(), whole.result.completion());
    for item in &merged.items {
        assert!(matches!(
            item.field("final_name").expect("nested alias"),
            Some(CodeQueryRowScalarRef::String(_))
        ));
        assert_eq!(item.provenance.len(), 3);
    }
}

#[hardwon("#5310: compatible schemas can map the survivor's alias to different native fields")]
#[test]
fn projected_set_collisions_keep_the_first_rows_native_field_mapping() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("calls.py", "print(\"a\")\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let named = "(project :columns ((name x)) (language python (call)))";
    let literal = "(project :columns ((string_value x)) (language python (call)))";
    for op in ["union", "intersect"] {
        for (first, second, expected) in [
            (named, literal, Some("print")),
            (literal, named, None),
            (named, named, Some("print")),
            (literal, literal, None),
        ] {
            let query =
                CodeQuery::from_sexp(&format!("(result-detail full ({op} {first} {second}))"))
                    .expect("native fields share one compatible optional-string schema");
            let whole = whole_execution(&workspace, &query);
            assert_eq!(
                whole.result.completion(),
                CodeQueryCompletion::Complete,
                "{whole:#?}"
            );
            if op == "union" {
                assert_eq!(
                    crate::query::PlanPartitioning::classify(&query.plan),
                    crate::query::PlanPartitioning::BySeedUnion
                );
                assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
                let renamed = CodeQuery::from_sexp(&format!(
                    "(result-detail full (project :columns ((x selected)) (union {first} {second})))"
                )).expect("project-only union suffix");
                assert_eq!(
                    crate::query::PlanPartitioning::classify(&renamed.plan),
                    crate::query::PlanPartitioning::BySeedUnion
                );
                let renamed_whole = whole_execution(&workspace, &renamed);
                assert_merged_units_match_whole(
                    &project,
                    &workspace,
                    &renamed,
                    &files,
                    &renamed_whole,
                );
            }
            let [item]: [UnitRowItem; 1] = projected(&whole.result.results)
                .try_into()
                .expect("one call");
            let actual = item.field("x").expect("first row owns the alias");
            match expected {
                Some(expected) => assert!(
                    matches!(actual, Some(CodeQueryRowScalarRef::String(value)) if value == expected)
                ),
                None => assert!(actual.is_none(), "{actual:#?}"),
            }
        }
    }
    for (first, second, expected_rows) in [(named, literal, 0), (literal, named, 1)] {
        let query = CodeQuery::from_sexp(&format!(
            "(result-detail full (filter :where ((x is-null)) (union {first} {second})))"
        ))
        .expect("compatible projection counterexample");
        assert!(matches!(
            crate::query::PlanPartitioning::classify(&query.plan),
            crate::query::PlanPartitioning::Whole(_)
        ));
        let whole = whole_execution(&workspace, &query);
        assert_eq!(
            whole.result.completion(),
            CodeQueryCompletion::Complete,
            "{whole:#?}"
        );
        assert_eq!(
            whole.result.results.len(),
            expected_rows,
            "first writer must be chosen before filtering"
        );
    }
}

#[test]
#[hardwon(
    "#15052: call-shape-derived rows of byte-identical files shared a content-only key, \
     so one file's rows were dropped while the result stayed Complete"
)]
fn byte_identical_files_keep_their_own_call_family_rows() {
    let source = "import math\n\n\ndef hyp(a, b):\n    total = len([a, b], 'x')\n    \
                  return math.sqrt(a ** 2 + b ** 2) + total\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", source)
        .file("b.py", source)
        .file(
            "c.py",
            "import math\n\n\ndef other(a, b):\n    total = len([a, b], 'x')\n    \
             return math.sqrt(a ** 2 + b ** 2) + total\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    for sexp in [
        "(call-shape (language python (call :arity 1)))",
        "(exact-external-callee (call-shape (language python (call :arity 1))))",
        "(call-argument-groups (call-shape (language python (call :arity 1))))",
        "(call-arguments (call-argument-groups (call-shape (language python (call :arity 1)))))",
        "(call-bindings (call-shape (language python (call))))",
        "(literal-occurrences (language python (literal)))",
    ] {
        let query = CodeQuery::from_sexp(&format!("(result-detail full {sexp})")).expect(sexp);
        // Same executor as `units` (no workspace oracles), so dispatch answers match.
        let whole = whole_execution(&workspace, &query);
        let mut per_file = std::collections::BTreeMap::<String, usize>::new();
        for evidence in &whole.evidence {
            *per_file.entry(rel_path_string(&evidence.file)).or_default() += 1;
        }
        // Every file holds the same calls, so each must report the same count.
        assert_eq!(
            per_file.keys().cloned().collect::<Vec<_>>(),
            ["a.py", "b.py", "c.py"],
            "{sexp}: {per_file:?}"
        );
        assert!(
            per_file.values().all(|count| *count == per_file["c.py"]),
            "{sexp}: {per_file:?}"
        );
        assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
    }
}

#[test]
#[hardwon(
    "#15246: call-shape union suffix slicing preserves byte-identical files in either branch order"
)]
fn byte_identical_call_shape_union_suffix_slices_in_both_branch_orders() {
    let source = "import math\ndef hyp(a, b):\n    return math.sqrt(a ** 2 + b ** 2)\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", source)
        .file("b.py", source)
        .file("c.py", "def other(x):\n    return x + 1\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    for sexp in [
        "(filter :where ((resolved_external_callee eq \"math.sqrt\")) (union (exact-external-callee (call-shape (language python (call :arity 1)))) (exact-external-callee (call-shape (language python (call :arity 2))))))",
        "(filter :where ((resolved_external_callee eq \"math.sqrt\")) (union (exact-external-callee (call-shape (language python (call :arity 2)))) (exact-external-callee (call-shape (language python (call :arity 1))))))",
        "(call-effects (call-shape (union (language python (call :arity 1)) (language python (call :arity 2)))))",
        "(call-effects (call-shape (union (language python (call :arity 2)) (language python (call :arity 1)))))",
    ] {
        let query = CodeQuery::from_sexp(&format!("(result-detail full {sexp})")).expect(sexp);
        let whole = whole_execution(&workspace, &query);
        assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
        if !sexp.starts_with("(call-effects") {
            let paths: std::collections::BTreeSet<_> = whole
                .evidence
                .iter()
                .map(|evidence| rel_path_string(&evidence.file))
                .collect();
            assert_eq!(paths, ["a.py".to_owned(), "b.py".to_owned()].into());
        }
    }
}

#[test]
#[hardwon(
    "#15246: call-shape and call-effect unit keys distinguish non-project files from equal-content project files"
)]
fn call_family_unit_keys_include_non_project_file_identity() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("same.py", "print('same')\n")
        .file("vendor/same.py", "print('same')\n")
        .build();
    let other_root = tempfile::tempdir().unwrap();
    std::fs::write(other_root.path().join("same.py"), "print('same')\n").unwrap();
    let same_path = ProjectFile::new(project.root(), "same.py");
    let other_path = ProjectFile::new(project.root(), "vendor/same.py");
    let other_checkout = ProjectFile::new(other_root.path(), "same.py");
    let constructors: [fn(ProjectFile, String) -> PipelineKey; 6] = [
        PipelineKey::CallShape,
        PipelineKey::CallEffect,
        PipelineKey::CallArgumentGroup,
        PipelineKey::CallArgument,
        PipelineKey::CallBinding,
        PipelineKey::LiteralOccurrence,
    ];
    for make_key in constructors {
        let same = make_key(same_path.clone(), "same-content".into());
        let different_rel_path = make_key(other_path.clone(), "same-content".into());
        let external = make_key(other_checkout.clone(), "same-content".into());

        assert_ne!(
            same, different_rel_path,
            "PipelineKey includes relative path"
        );
        assert_ne!(
            same, external,
            "PipelineKey includes ProjectFile root in memory"
        );
        assert_ne!(unit_row_key(&same), unit_row_key(&different_rel_path));
        assert_eq!(
            unit_row_key(&same),
            unit_row_key(&external),
            "unit row identity stays checkout-relocatable"
        );
    }
}

#[test]
#[hardwon("#15052: two unit rows under one key with different field evidence panicked the merge")]
fn conflicting_duplicate_unit_rows_merge_as_truncated_not_a_panic() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "print(\"a\")\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = CodeQuery::from_sexp("(result-detail full (language python (call)))").unwrap();
    let mut first = units(&workspace, &query, &files).remove(0);
    assert_eq!(first.rows.len(), 1, "{:?}", first.rows);
    assert_eq!(first.completion, CodeQueryCompletion::Complete);
    let mut second = first.clone();
    second.rows[0]
        .item
        .unknown_fields
        .push(crate::structural::search::UnitRowUnknownField {
            name: "callee".into(),
            reason: crate::structural::search::CodeQueryRowFieldUnknownReason::CallConversion(
                crate::analyzer::usages::call_conversion::ConversionUnknown::UnresolvedSignature,
            ),
        });
    first.rows[0].item.unknown_fields.clear();
    let merged = merge_unit_rows(&query, vec![first, second]);
    assert_eq!(merged.items.len(), 1);
    assert!(merged.truncated);
    assert_ne!(merged.completion(), CodeQueryCompletion::Complete);
}

#[test]
#[hardwon("#5310: a union filter must read the first merged native field mapping in each file")]
fn seed_local_union_filters_match_whole_after_first_writer_merge() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "print(\"a\")\n")
        .file("b.py", "print(\"b\")\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let named = "(project :columns ((name x)) (language python (call)))";
    let literal = "(project :columns ((string_value x)) (language python (call)))";
    for (first, second, expected_rows) in [(named, literal, 0), (literal, named, 2)] {
        let query = CodeQuery::from_sexp(&format!(
            "(result-detail full (filter :where ((x is-null)) (union {first} {second})))"
        ))
        .expect("compatible projection counterexample");
        assert_eq!(
            crate::query::PlanPartitioning::classify(&query.plan),
            crate::query::PlanPartitioning::Whole(
                crate::query::PlanWidenDetail::UnionNonProjectSuffix
            )
        );
        let whole = whole_execution(&workspace, &query);
        assert_eq!(whole.result.results.len(), expected_rows);
        assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
    }
}

/// Selectors of shipped rules whose union is followed by a row-local suffix
/// with a file-keyed output, each also with its branches reversed so a
/// unit's merge order is checked against the whole run's in both orders.
fn file_keyed_post_merge_union_queries() -> Vec<(&'static str, CodeQuery)> {
    let docstring = |branches: &str| {
        format!(
            "(result-detail full (filter :where ((relation eq documentation) (outcome eq issue) \
             (completeness eq complete) (scope_is_public eq true)) \
             (python-documentation (enclosing-decl (union {branches})))))"
        )
    };
    let cyclic = |branches: &str| {
        format!(
            "(result-detail full (filter :where ((relation eq unsafe_cyclic_import) (outcome eq issue) \
             (proof eq proven) (completeness eq complete)) \
             (python-unsafe-cyclic-import (union {branches}))))"
        )
    };
    let declarations =
        |branches: &str| format!("(result-detail full (enclosing-decl (union {branches})))");
    let docstring_branches = "(language python (module)) (language python (class)) \
                              (language python (function)) (language python (method))";
    let docstring_reversed = "(language python (method)) (language python (function)) \
                              (language python (class)) (language python (module))";
    // Overlapping branches: a call's enclosing declaration is also matched
    // as a function, so the merge sees duplicates from both branches.
    let overlapping = "(language python (call)) (language python (function))";
    let overlapping_reversed = "(language python (function)) (language python (call))";
    [
        ("missing-docstring", docstring(docstring_branches)),
        ("missing-docstring reversed", docstring(docstring_reversed)),
        (
            "unsafe-cyclic-import",
            cyclic("(language python (field_access)) (language python (import))"),
        ),
        (
            "unsafe-cyclic-import reversed",
            cyclic("(language python (import)) (language python (field_access))"),
        ),
        ("overlapping declarations", declarations(overlapping)),
        (
            "overlapping declarations reversed",
            declarations(overlapping_reversed),
        ),
    ]
    .into_iter()
    .map(|(label, sexp)| (label, CodeQuery::from_sexp(&sexp).expect(label)))
    .collect()
}

fn file_keyed_post_merge_union_project() -> BuiltInlineTestProject {
    InlineTestProject::with_language(Language::Python)
        .file(
            "a.py",
            "import b\n\nVALUE = b.OTHER\n\n\ndef documented():\n    \"\"\"Doc.\"\"\"\n    return helper()\n\n\n\
             def helper():\n    total = later\n    later = 1\n    return total\n\n\n\
             class Holder:\n    def method(self):\n        return helper()\n",
        )
        .file(
            "b.py",
            "import a\n\nOTHER = 1\nUSE = a.VALUE\n\n\ndef bare():\n    return len([])\n",
        )
        .build()
}

#[test]
#[hardwon(
    "#15033: a union whose suffix outputs file-keyed declarations or Python rule facts \
     was evaluated as one workspace unit on every check"
)]
fn file_keyed_post_merge_unions_slice_and_merge_like_the_whole_run() {
    let project = file_keyed_post_merge_union_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (label, query) in file_keyed_post_merge_union_queries() {
        assert_eq!(
            crate::query::PlanPartitioning::classify(&query.plan),
            crate::query::PlanPartitioning::BySeedUnion,
            "{label}"
        );
        assert!(
            crate::query::PlanPartitioning::union_has_post_merge_suffix(&query.plan),
            "{label}"
        );
        let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
        let whole = whole_execution(&workspace, &query);
        assert_eq!(
            whole.result.completion(),
            CodeQueryCompletion::Complete,
            "{label}"
        );
        if label.starts_with("overlapping declarations") {
            assert!(
                whole.result.results.len() >= 3,
                "{label}: {:?}",
                whole.result.results
            );
        }
        // Rows and detailed evidence, whose provenance traces record each
        // duplicate's branch in merge order: a unit that merged its file's
        // branches in another order than the whole run would differ here.
        assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
    }
}

#[test]
#[hardwon(
    "#15033: a widened whole-workspace unit call of a post-merge union dropped the result cap"
)]
fn a_whole_workspace_post_merge_union_unit_keeps_the_result_cap() {
    let project = file_keyed_post_merge_union_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (label, query) in file_keyed_post_merge_union_queries() {
        let uncapped = whole_execution(&workspace, &query);
        let rows = uncapped.result.results.len();
        if rows < 2 {
            continue;
        }
        let capped = CodeQuery {
            limit: rows - 1,
            ..query.clone()
        };
        let whole = whole_execution(&workspace, &capped);
        let unit = execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            &capped,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert_eq!(unit.rows.len(), whole.result.results.len(), "{label}");
        assert_eq!(unit.completion, whole.result.completion(), "{label}");
        assert_ne!(unit.completion, CodeQueryCompletion::Complete, "{label}");
    }
}

#[test]
#[hardwon(
    "#15033: units over a post-merge union suffix must never report a complete answer \
     smaller than the whole run's at a cap boundary"
)]
fn file_keyed_post_merge_unions_never_shrink_a_complete_answer_at_a_cap() {
    let project = file_keyed_post_merge_union_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (label, query) in file_keyed_post_merge_union_queries() {
        let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
        let whole = whole_execution(&workspace, &query);
        assert_eq!(
            whole.result.completion(),
            CodeQueryCompletion::Complete,
            "{label}"
        );
        let expected = projected(&whole.result.results);
        let uncapped = merged(&workspace, &query, &files);
        let pipeline_rows = usize::try_from(uncapped.work.pipeline_rows).unwrap();
        let rows = expected.len();
        for cap in 0..=pipeline_rows.saturating_add(2) {
            for result_limit in [rows.saturating_sub(1), rows, rows + 1] {
                let limits = CodeQueryExecutionLimits {
                    max_pipeline_rows: cap,
                    ..CodeQueryExecutionLimits::default()
                };
                let units: Vec<_> = files
                    .iter()
                    .map(|file| {
                        execute_code_query_unit(
                            workspace.analyzer(),
                            &brokk_bifrost_flow::FlowWorkspaceState::default(),
                            None,
                            &query,
                            limits,
                            None,
                            CodeQueryExecutionScope::for_seed_files(
                                std::slice::from_ref(file),
                                &files,
                            ),
                        )
                    })
                    .collect();
                let capped = merge_unit_rows(&query, units);
                // Either the merged-limit proof sends the policy to the whole
                // run, or the merged rows are reported incomplete, or they are
                // the whole run's complete answer. Never a smaller complete one.
                if capped.reached_limit(&limits, result_limit).is_none()
                    && capped.completion() == CodeQueryCompletion::Complete
                {
                    assert_eq!(
                        capped.items, expected,
                        "{label}: pipeline-row cap {cap}, result limit {result_limit}"
                    );
                }
            }
        }
    }
}

#[test]
#[hardwon("#2445: a warm negative posting answer skipped the selected file's read key")]
fn warm_negative_postings_record_selected_files_without_hydration() {
    use crate::analyzer::{AnalyzerQueryScope, ReadLedger};
    use brokk_bifrost_analysis::analyzer::structural::index::StructuralIndexAcquisition;
    use std::sync::Arc;

    let project = two_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let providers = analyzer.structural_fact_providers();
    let provider = providers
        .iter()
        .find(|provider| provider.structural_language() == Language::TypeScript)
        .unwrap();
    let cache = provider.snapshot_structural_index_cache().unwrap().inner();
    assert!(matches!(
        cache.acquire(*provider, &CancellationToken::default()),
        StructuralIndexAcquisition::Ready { .. }
    ));
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function", "name": { "regex": "^absent$" } },
        "limit": 100,
        "result_detail": "full"
    }))
    .unwrap();
    let seed = project.file("src/callee.ts");
    let files = seed_files_of(&workspace);
    for _ in 0..2 {
        let ledger = Arc::new(ReadLedger::new());
        let before = cache.verdicts().totals();
        let result = {
            let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            execute_code_query_unit(
                analyzer,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                None,
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&seed), &files),
            )
        };
        assert!(result.rows.is_empty());
        assert_eq!(result.completion, CodeQueryCompletion::Complete);
        assert_eq!(
            result.work.fact_nodes, 0,
            "the warmed index must avoid fact hydration"
        );
        assert!(
            cache.verdicts().totals().0 > before.0,
            "the complete cache must actually hit"
        );
        assert!(ledger.keys().iter().any(|key| matches!(key, crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "src/callee.ts")), "a negative hit still reads its selected file: {:?}", ledger.keys());
        assert!(
            !ledger
                .keys()
                .iter()
                .any(|key| matches!(key, crate::analyzer::ReadKey::Scope { .. }))
        );
    }
}

#[test]
fn dispatch_target_rows_keep_root_and_call_site_separate() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/startup.rs",
            "#[ctor]\n#[dtor]\n#[custom::ctor]\nfn startup() { let _ = std::fs::read(\"a\"); let _ = std::fs::read(\"b\"); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(result-detail full
          (filter :where ((target_fq_name regex "^std[.]"))
            (dispatch-targets
              (call-sites-from
                (enclosing-decl
                  (language rust
                    (decorator (name/regex "(^|::)(ctor|dtor)$"))))))))"#,
    )
    .expect("ctor root query");
    let detailed = crate::structural::search::execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let targets = detailed
        .result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::DispatchTarget { value } => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 6, "{}", detailed.result.render_text());
    let roots = targets
        .iter()
        .map(|row| row.root_id.as_str())
        .collect::<HashSet<_>>();
    let sites = targets
        .iter()
        .map(|row| row.site_id.as_str())
        .collect::<HashSet<_>>();
    assert_eq!(roots.len(), 3);
    assert_eq!(sites.len(), 2);
    assert!(targets.iter().all(|row| row.target_count == Some(1)));
    assert!(
        targets
            .iter()
            .all(|row| row.boundary_reason == Some("external_body_unavailable"))
    );
    assert!(targets.iter().all(|row| row.range.start_line == 4));
    assert!(
        targets
            .iter()
            .all(|row| row.range.start_column != row.range.end_column)
    );
}

#[test]
fn java_parameter_annotation_keeps_lexical_enclosing_method() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "A.java",
            "class A { void method(@Valid String value) {} }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp("(enclosing-decl (language java (decorator)))")
        .expect("Java parameter decorator query");
    let result = crate::structural::search::execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        result.result.results.iter().any(|item| matches!(
            &item.value,
            CodeQueryResultValue::Declaration { value }
                if value.fq_name.ends_with(".method")
        )),
        "{}",
        result.result.render_text()
    );
}

#[test]
fn rust_callees_depth_is_a_complete_query_bound() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn root() { helper(); }\nfn helper() { leaf(); }\nfn leaf() {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(callees :depth 1 (enclosing-decl (language rust (function (name "root")))))"#,
    )
    .expect("bounded callees query");
    let result = crate::structural::search::execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(result.result.completion(), CodeQueryCompletion::Complete);
    let names = result
        .result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::Declaration { value } => Some(value.fq_name.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 1, "{names:?}");
    assert_eq!(names[0], "helper");
}

#[test]
fn rust_call_sites_from_preserves_internal_external_and_unresolved_sites() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn root() { local(); let _ = std::fs::read(\"x\"); missing(); }\nfn local() {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(call-sites-from (enclosing-decl (language rust (function (name "root")))))"#,
    )
    .expect("source call sites query");
    let result = crate::structural::search::execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let sites = result
        .result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::CallSite { value } => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 3, "{}", result.result.render_text());
    assert_eq!(sites.iter().filter(|site| site.callee.is_some()).count(), 1);
    assert!(
        sites
            .iter()
            .any(|site| site.target_fq_name.as_deref() == Some("std.fs.read"))
    );
    assert!(
        sites
            .iter()
            .any(|site| site.boundary_kind == Some("unresolved"))
    );
}

#[test]
fn rust_call_sites_from_marks_opaque_macro_body_incomplete() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "macro_rules! invoke { () => { local(); } }\nfn root() { invoke!(); }\nfn local() {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(call-sites-from (enclosing-decl (language rust (function (name "root")))))"#,
    )
    .expect("macro call site query");
    let result = crate::structural::search::execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        matches!(
            result.result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{}",
        result.result.render_text()
    );
}

#[test]
#[hardwon(
    "#15442: call-sites-from must not resolve unused static-proof call targets for Rust macro invocations"
)]
fn rust_call_sites_from_skips_macro_static_proof() {
    let source = "macro_rules! invoke { () => { local(); } }\nfn root() { invoke!(); local(); }\nfn local() {}\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let unit = analyzer
        .get_declarations(&file)
        .into_iter()
        .find(|unit| unit.fq_name() == "root")
        .expect("root declaration");
    let range = analyzer.ranges_of(&unit)[0];
    let declaration = DeclarationValue::new(unit, range);
    let mut cache = CallTraversalCache::default();
    let mut diagnostics = Vec::new();
    // The real query provides the request this call runs in; bind the direct
    // source dispatch to one so its request-scoped carrier can be used.
    let (expansions, _) = {
        let _query_scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
        relations::source_call_site_expansions(
            analyzer,
            &declaration,
            &CallSiteTraversalFilter::default(),
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            usize::MAX,
            None,
            &mut diagnostics,
            &mut Some(SemanticQueryContext::new(
                &workspace,
                None,
                CodeQuerySemanticLimits::default(),
            )),
            relations::SourceCallInventoryMode::Legacy,
            None,
        )
    };
    let [macro_row, ordinary_row] = expansions.as_slice() else {
        panic!("expected a macro and an ordinary call");
    };
    let PipelineValue::CallSite(macro_site) = &macro_row.value else {
        panic!("expected a macro call site");
    };
    let PipelineValue::CallSite(ordinary_site) = &ordinary_row.value else {
        panic!("expected an ordinary call site");
    };
    let macro_range = macro_site.0.callee_range;
    assert_eq!(
        &source[macro_range.start_byte..macro_range.end_byte],
        "invoke"
    );
    let macro_evidence = macro_site.6.as_ref().expect("macro target evidence");
    assert_eq!(macro_evidence.static_proof, None);
    assert!(macro_evidence.target_id.is_some());
    assert_eq!(macro_evidence.target_fq_name, None);
    assert_eq!(macro_evidence.boundary_kind, None);
    assert_eq!(macro_evidence.proof, "proven");
    assert_eq!(macro_evidence.completeness, "partial");
    assert_eq!(macro_evidence.coverage, "exhaustive");
    assert_eq!(macro_evidence.reason, None);
    let ordinary_evidence = ordinary_site.6.as_ref().expect("ordinary target evidence");
    assert_eq!(
        ordinary_evidence.static_proof,
        Some(StaticCallProof::DirectDeclaration)
    );
    assert_eq!(ordinary_site.0.callee.fq_name(), "local");
    assert!(ordinary_evidence.target_id.is_some());
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.code == CodeQueryDiagnosticCode::CallRelationAnalysisFailed
            && diagnostic.incompleteness
                == Incompleteness::Operational(DiagnosticExecutionCause::Provider)
    }));

    let query = CodeQuery::from_sexp(
        r#"(call-sites-from (enclosing-decl (language rust (function (name "root")))))"#,
    )
    .expect("macro call site query");
    let result = crate::structural::search::execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        matches!(
            result.result.completion(),
            CodeQueryCompletion::Incomplete { codes }
                if codes.contains(&CodeQueryDiagnosticCode::CallRelationAnalysisFailed)
        ),
        "{}",
        result.result.render_text()
    );
    cache
        .bindings
        .read(&memo_attribution(analyzer), |bindings| {
            // The ordinary site's proof comes from the dispatch's own carrier;
            // the macro site must not have run a lookup at all.
            assert!(
                !bindings.has_call_target_for_test(&file, ordinary_site.0.callee_range),
                "an ordinary static proof started a second callee lookup"
            );
            assert!(
                !bindings.has_call_target_for_test(&file, macro_range),
                "macro callee entered the static call-target cache: {macro_evidence:?}"
            );
        });
}

#[test]
#[hardwon("#16074: a warm call-target cache hit must not pay the carrier source check")]
fn rust_call_sites_from_takes_a_warm_call_target_before_the_carrier_source_check() {
    use brokk_bifrost_analysis::analyzer::usages::call_relations::callee_binding_source_checks_for_test;

    let source = "fn root() { local(); }\nfn local() {}\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let unit = analyzer
        .get_declarations(&file)
        .into_iter()
        .find(|unit| unit.fq_name() == "root")
        .expect("root declaration");
    let range = analyzer.ranges_of(&unit)[0];
    let declaration = DeclarationValue::new(unit, range);
    let mut cache = CallTraversalCache::default();

    let run = |cache: &mut CallTraversalCache| {
        let _query_scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
        let mut diagnostics = Vec::new();
        let (expansions, _) = relations::source_call_site_expansions(
            analyzer,
            &declaration,
            &CallSiteTraversalFilter::default(),
            cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            usize::MAX,
            None,
            &mut diagnostics,
            &mut Some(SemanticQueryContext::new(
                &workspace,
                None,
                CodeQuerySemanticLimits::default(),
            )),
            relations::SourceCallInventoryMode::Legacy,
            None,
        );
        expansions
    };

    // The old lookup path fills this capture's call-target cache.
    let cold = relations::with_callee_binding_reuse_disabled_for_test(true, || run(&mut cache));
    let [row] = cold.as_slice() else {
        panic!("expected one ordinary call, got {}", cold.len());
    };
    let PipelineValue::CallSite(call) = &row.value else {
        panic!("expected a call site");
    };
    let callee_range = call.0.callee_range;
    assert_eq!(
        call.6.as_ref().and_then(|evidence| evidence.static_proof),
        Some(StaticCallProof::DirectDeclaration)
    );
    cache
        .bindings
        .read(&memo_attribution(analyzer), |bindings| {
            assert!(
                bindings.has_completed_call_target(&file, callee_range),
                "the old lookup path did not fill the call-target cache"
            );
        });

    // The second pass has both a carrier and the cached answer. It must take
    // the existing hit path and never consult the carrier's frozen source.
    let before = callee_binding_source_checks_for_test();
    let warm = run(&mut cache);
    assert_eq!(
        before,
        callee_binding_source_checks_for_test(),
        "a warm cache hit consulted the carrier's source check"
    );
    let [row] = warm.as_slice() else {
        panic!("expected one ordinary call, got {}", warm.len());
    };
    let PipelineValue::CallSite(call) = &row.value else {
        panic!("expected a call site");
    };
    assert_eq!(call.0.callee_range, callee_range);
    assert_eq!(
        call.6.as_ref().and_then(|evidence| evidence.static_proof),
        Some(StaticCallProof::DirectDeclaration),
        "the warm hit lost the static proof"
    );
}

#[hardwon(
    "#16074: reusing the dispatch callee-token lookup must preserve every target proof and receipt"
)]
#[test]
fn rust_call_sites_from_reused_callee_binding_matches_the_cold_lookup() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::resolver_batches;

    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub struct Worker;\n",
                "impl Worker { pub fn run(&self, value: u64) -> u64 { value } }\n",
                "pub fn direct_target(value: u64) -> u64 { value }\n",
                "pub fn probe(worker: Worker) {\n",
                "    let _ = serde_json::to_value(1);\n",
                "    let _ = direct_target(2);\n",
                "    let _ = worker.run(3);\n",
                "    let _ = unresolved_one(4);\n",
                "    let _ = unresolved_two(5);\n",
                "}\n",
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let declarations = analyzer.get_declarations(&file);
    let unit = declarations
        .iter()
        .find(|unit| unit.fq_name().ends_with(".probe"))
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "probe declaration; found {:?}",
                declarations
                    .iter()
                    .map(|unit| unit.fq_name())
                    .collect::<Vec<_>>()
            )
        });
    let range = analyzer.ranges_of(&unit)[0];
    let declaration = DeclarationValue::new(unit, range);

    let run = |disabled: bool| {
        let _query_scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
        let mut cache = CallTraversalCache::default();
        let mut diagnostics = Vec::new();
        let mut semantic = Some(SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits::default(),
        ));
        let before_batches = resolver_batches();
        let ((expansions, causes), receipt) =
            relations::with_callee_binding_reuse_disabled_for_test(disabled, || {
                QueryReadReceipt::capture(analyzer, || {
                    relations::source_call_site_expansions(
                        analyzer,
                        &declaration,
                        &CallSiteTraversalFilter::default(),
                        &mut cache,
                        &mut CodeQueryExecutionBudget::default(),
                        CodeQueryExecutionLimits::default(),
                        usize::MAX,
                        None,
                        &mut diagnostics,
                        &mut semantic,
                        relations::SourceCallInventoryMode::Legacy,
                        None,
                    )
                })
            });
        let evidence = expansions
            .iter()
            .filter_map(|row| match &row.value {
                PipelineValue::CallSite(site) => Some((
                    site.0.range.start_byte,
                    site.0.range.end_byte,
                    site.0.callee.fq_name(),
                    site.6.clone(),
                )),
                _ => None,
            })
            .collect::<Vec<_>>();
        let diagnostics = diagnostics
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.code,
                    diagnostic.message.clone(),
                    diagnostic.impact,
                )
            })
            .collect::<Vec<_>>();
        (
            evidence,
            diagnostics,
            causes,
            receipt,
            resolver_batches() - before_batches,
        )
    };

    let (reused, reused_diagnostics, reused_causes, reused_receipt, reused_batches) = run(false);
    let (fallback, fallback_diagnostics, fallback_causes, fallback_receipt, fallback_batches) =
        run(true);

    assert!(
        reused
            .iter()
            .filter_map(|(_, _, _, evidence)| evidence.as_ref())
            .any(|evidence| evidence.static_proof.is_some()),
        "the fixture must prove at least one static target: {reused:?}"
    );
    assert_eq!(
        reused_batches, 0,
        "a reused dispatch answer must not start a second callee lookup"
    );
    assert!(
        fallback_batches > 0,
        "the forced fallback must exercise the second lookup"
    );
    assert_eq!(reused, fallback, "emitted call-site target evidence");
    assert_eq!(
        reused_diagnostics, fallback_diagnostics,
        "dispatch carrier changed diagnostics"
    );
    assert_eq!(
        reused_causes, fallback_causes,
        "dispatch carrier changed causes"
    );
    assert_eq!(
        reused_receipt.digest(),
        fallback_receipt.digest(),
        "read and absence keys"
    );
    assert_eq!(
        reused_receipt.channels(),
        fallback_receipt.channels(),
        "completion channels"
    );
    assert_eq!(
        reused_receipt.incomplete_reasons(),
        fallback_receipt.incomplete_reasons()
    );
}

#[hardwon(
    "#16074: a request cancelled after dispatch must withhold the retained callee proof and report the cancellation"
)]
#[test]
fn rust_call_sites_from_cancelled_after_dispatch_withholds_static_proof() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;

    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            concat!(
                "pub fn local_target(value: u64) -> u64 { value }\n",
                "pub fn probe() { let _ = local_target(1); }\n",
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let unit = analyzer
        .get_declarations(&file)
        .into_iter()
        .find(|unit| unit.fq_name().ends_with("probe"))
        .expect("probe declaration");
    let range = analyzer.ranges_of(&unit)[0];
    let declaration = DeclarationValue::new(unit, range);

    // The hook cancels the token exactly after the source dispatch answer is
    // projected, which is the window the cold lookup still observes and the
    // retained carrier must not paper over.
    let run = |cancel_after_dispatch: bool| {
        let token = CancellationToken::new();
        let cancel = token.clone();
        let record = || {
            let _query_scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
            let mut cache = CallTraversalCache::default();
            let mut diagnostics = Vec::new();
            let mut semantic = Some(SemanticQueryContext::new(
                &workspace,
                None,
                CodeQuerySemanticLimits::default(),
            ));
            let (expansions, completion) = relations::source_call_site_expansions(
                analyzer,
                &declaration,
                &CallSiteTraversalFilter::default(),
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                usize::MAX,
                Some(&token),
                &mut diagnostics,
                &mut semantic,
                relations::SourceCallInventoryMode::Legacy,
                None,
            );
            (expansions, completion, diagnostics)
        };
        let (recorded, receipt) = QueryReadReceipt::capture(analyzer, || {
            if cancel_after_dispatch {
                relations::with_after_source_dispatch_hook_for_test(move || cancel.cancel(), record)
            } else {
                record()
            }
        });
        (recorded, receipt)
    };
    let target_evidence = |expansions: &[PipelineExpansion]| {
        expansions
            .iter()
            .filter_map(|row| match &row.value {
                PipelineValue::CallSite(site) => site.6.clone(),
                _ => None,
            })
            .collect::<Vec<_>>()
    };

    let ((control_expansions, control_completion, _), _) = run(false);
    let control = target_evidence(&control_expansions);
    assert_eq!(control.len(), 1, "one call site");
    assert_eq!(
        control[0].static_proof,
        Some(StaticCallProof::DirectDeclaration),
        "the uncancelled control must prove the direct callee"
    );
    assert!(control_completion.is_ok(), "{control_completion:?}");

    let ((cancelled_expansions, cancelled_completion, diagnostics), _) = run(true);
    let cancelled = target_evidence(&cancelled_expansions);
    assert_eq!(
        cancelled.len(),
        1,
        "the already-produced dispatch row is still emitted"
    );
    assert_eq!(cancelled[0].proof, "proven");
    assert_eq!(
        cancelled[0].static_proof, None,
        "a request cancelled after dispatch must not emit the retained static proof"
    );
    assert!(
        matches!(
            &cancelled_completion,
            Err(causes) if causes.contains(&DiagnosticExecutionCause::Cancelled)
        ),
        "the cancellation must be reported as a completion cause: {cancelled_completion:?}"
    );
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::Cancelled),
        "the cancellation must be reported as a diagnostic: {:?}",
        diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code)
            .collect::<Vec<_>>()
    );
}

#[hardwon(
    "#16074: a cancellation during the carrier's source read must withhold the static proof and report the cancellation"
)]
#[test]
fn rust_call_sites_from_cancelled_during_carrier_source_read_withholds_static_proof() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;

    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            concat!(
                "pub fn local_target(value: u64) -> u64 { value }\n",
                "pub fn probe() { let _ = local_target(1); }\n",
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let unit = analyzer
        .get_declarations(&file)
        .into_iter()
        .find(|unit| unit.fq_name().ends_with("probe"))
        .expect("probe declaration");
    let range = analyzer.ranges_of(&unit)[0];
    let declaration = DeclarationValue::new(unit, range);

    // The hook cancels after the carrier has read the live source but before
    // the consumer accepts or rejects the carrier, which is the window the
    // cold resolver can still answer Cancelled in.
    let run = |cancel_in_source_read: bool| {
        let token = CancellationToken::new();
        let cancel = token.clone();
        let record = || {
            let _query_scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
            let mut cache = CallTraversalCache::default();
            let mut diagnostics = Vec::new();
            let mut semantic = Some(SemanticQueryContext::new(
                &workspace,
                None,
                CodeQuerySemanticLimits::default(),
            ));
            let (expansions, completion) = relations::source_call_site_expansions(
                analyzer,
                &declaration,
                &CallSiteTraversalFilter::default(),
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                usize::MAX,
                Some(&token),
                &mut diagnostics,
                &mut semantic,
                relations::SourceCallInventoryMode::Legacy,
                None,
            );
            (expansions, completion, diagnostics)
        };
        let (recorded, receipt) = QueryReadReceipt::capture(analyzer, || {
            if cancel_in_source_read {
                brokk_bifrost_analysis::analyzer::usages::call_relations::with_after_callee_binding_source_read_hook_for_test(
                    move || cancel.cancel(),
                    record,
                )
            } else {
                record()
            }
        });
        (recorded, receipt)
    };
    let target_evidence = |expansions: &[PipelineExpansion]| {
        expansions
            .iter()
            .filter_map(|row| match &row.value {
                PipelineValue::CallSite(site) => site.6.clone(),
                _ => None,
            })
            .collect::<Vec<_>>()
    };

    let ((control_expansions, control_completion, _), _) = run(false);
    let control = target_evidence(&control_expansions);
    assert_eq!(control.len(), 1, "one call site");
    assert_eq!(
        control[0].static_proof,
        Some(StaticCallProof::DirectDeclaration),
        "the uncancelled control must prove the direct callee"
    );
    assert!(control_completion.is_ok(), "{control_completion:?}");

    let ((cancelled_expansions, cancelled_completion, diagnostics), _) = run(true);
    let cancelled = target_evidence(&cancelled_expansions);
    assert_eq!(
        cancelled.len(),
        1,
        "the already-produced dispatch row is still emitted"
    );
    assert_eq!(cancelled[0].proof, "proven");
    assert_eq!(
        cancelled[0].static_proof, None,
        "a request cancelled during the carrier's source read must not emit the static proof"
    );
    assert!(
        matches!(
            &cancelled_completion,
            Err(causes) if causes.contains(&DiagnosticExecutionCause::Cancelled)
        ),
        "the cancellation must be reported as a completion cause: {cancelled_completion:?}"
    );
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::Cancelled),
        "the cancellation must be reported as a diagnostic"
    );
}

#[test]
fn opaque_macro_does_not_hide_other_root_dispatch_targets() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "macro_rules! invoke { () => { hidden(); } }\n#[ctor]\nfn first() { invoke!(); }\n#[ctor]\nfn second() { let _ = std::fs::read(\"now\"); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(dispatch-targets (call-sites-from (enclosing-decl (language rust (decorator (name/regex "(^|::)ctor$"))))))"#,
    )
    .expect("ctor dispatch targets");
    let result = crate::structural::search::execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        result.result.results.iter().any(|item| matches!(
            &item.value,
            CodeQueryResultValue::DispatchTarget { value }
                if value.target_fq_name.as_deref() == Some("std.fs.read")
        )),
        "{}",
        result.result.render_text()
    );
    assert!(matches!(
        result.result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "dc6a9b891853: non-opt-in prefix replay synthesized depth evidence for a skipped operand"
)]
fn depth_consumer_absence_survives_encoded_prefix_replay() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "lib.rs",
            "pub fn target() {} pub fn middle() { target(); } pub fn root() { middle(); }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    // Empty operand zero exercises exact skipped-traversal reconciliation too.
    for name in ["middle", "missing"] {
        let query = CodeQuery::from_sexp(&format!(
            "(intersect (enclosing-decl (language rust (function :name \"{name}\"))) (callers :depth 1 :proof proven (enclosing-decl (language rust (function :name \"target\")))))"
        )).unwrap();
        let files = seed_files_of(&workspace);
        for opted_in in [false, true] {
            let scope =
                CodeQueryExecutionScope::whole_workspace().with_depth_bound_status(opted_in);
            let whole = execute_code_query_detailed_eager_index_workspace_in_scope(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                scope.clone(),
            );
            let prefixes = files.iter().map(|seed| {
                let prefix = crate::structural::search::execute_intersect_prefix(
                    workspace.analyzer(), &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    Some(&workspace), &query, CodeQueryExecutionLimits::default(), None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files).with_depth_bound_status(opted_in));
                let json = prefix.encode_product_json(&query.plan).unwrap();
                assert_eq!(json.get("depth_bound_status").is_some(), opted_in);
                assert_eq!(json.get("depth_answers").is_some(), opted_in);
                crate::structural::search::IntersectPrefixProduct::decode_product_json_with_workspace(
                    workspace.analyzer(), Some(&workspace), &query.plan, seed.clone(), prefix.reads.clone(), json).unwrap()
            }).collect();
            let continued = crate::structural::search::continue_intersect_prefix(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                &files,
                prefixes,
                scope,
            );
            assert_eq!(
                continued.depth_bound_status,
                whole.result.depth_bound_status
            );
            if !opted_in {
                assert_eq!(continued.depth_bound_status, None);
                assert!(continued.detailed.unwrap().depth_answers.is_empty());
            }
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "891ba9efd037: an absent selector language yielded no units and lost depth completion"
)]
fn empty_partition_depth_status_equals_whole_in_both_consumer_modes() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "pub fn unrelated() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let seed = "(enclosing-decl (language typescript (function :name \"missing\")))";
    for source in [
        seed.to_owned(),
        format!("(callers :depth 1 {seed})"),
        format!("(callees :depth 1 {seed})"),
        format!("(union {seed} (callers :depth 1 {seed}))"),
        format!("(except {seed} (callers :depth 1 {seed}))"),
        format!("(intersect {seed} (callers :depth 1 {seed}))"),
        format!("(callees :depth 1 (except {seed} (callers :depth 1 {seed})))"),
    ] {
        let query = CodeQuery::from_sexp(&source).unwrap();
        assert!(plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files()).is_empty());
        for opted_in in [false, true] {
            let scope =
                CodeQueryExecutionScope::whole_workspace().with_depth_bound_status(opted_in);
            let whole = execute_code_query_detailed_eager_index_workspace_in_scope(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                scope.clone(),
            );
            if matches!(
                crate::query::PlanPartitioning::classify_for_prefix(&query.plan),
                crate::query::PlanPartitioning::Prefix { .. }
            ) {
                let prefix = crate::structural::search::continue_intersect_prefix(
                    workspace.analyzer(),
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    Some(&workspace),
                    &query,
                    CodeQueryExecutionLimits::default(),
                    None,
                    &[],
                    Vec::new(),
                    scope.clone(),
                );
                assert_eq!(
                    prefix.depth_bound_status, whole.result.depth_bound_status,
                    "empty prefix: {source}, opted_in={opted_in}"
                );
            }
            let merged = merge_unit_rows_in_scope(&query, [], scope);
            assert_eq!(
                merged.depth_bound_status, whole.result.depth_bound_status,
                "{source}, opted_in={opted_in}"
            );
            if !opted_in {
                assert_eq!(merged.depth_bound_status, None);
            }
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "891ba9efd037: a cancelled union leaf lost Unknown when it retained no depth answer rows"
)]
fn cancelled_seed_union_preserves_leaf_depth_status_without_answers() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "pub fn target() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(union (callers :depth 1 (enclosing-decl (language rust (function :name \"target\")))) (callees :depth 1 (enclosing-decl (language rust (function :name \"target\")))))"
    ).unwrap();
    assert!(crate::query::PlanPartitioning::classify(&query.plan).is_seed_union());
    assert!(!crate::query::PlanPartitioning::union_has_post_merge_suffix(&query.plan));
    let files = workspace.analyzer().analyzed_files();
    assert_eq!(files.len(), 1);
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    for opted_in in [false, true] {
        let unit = execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            Some(&cancellation),
            CodeQueryExecutionScope::for_seed_files(&files, &files)
                .with_depth_bound_status(opted_in),
        );
        assert!(unit.truncated);
        assert!(unit.depth_answers.is_empty());
        assert_eq!(
            unit.depth_bound_status,
            opted_in.then_some(DepthBoundStatus::Unknown)
        );
    }
}

#[test]
#[hardwon("6e42bd3c51b4: incomplete upstream seed selection falsely certified a depth witness")]
fn incomplete_seed_selection_cannot_certify_depth_witness() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn target() {} fn middle() { target(); } pub fn root() { middle(); } pub fn extra() { let _unknown = || {}; }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for incomplete in [false, true] {
        let seed = if incomplete {
            "(enclosing-decl (language rust (callable :visibility public)))"
        } else {
            "(enclosing-decl (language rust (function :name \"root\")))"
        };
        let input = whole_execution(&workspace, &CodeQuery::from_sexp(seed).unwrap());
        assert!(!input.result.results.is_empty());
        assert_eq!(
            input.result.completion() != CodeQueryCompletion::Complete,
            incomplete
        );
        if incomplete {
            assert!(
                input
                    .result
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code()
                        == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                        && diagnostic.impact() == CodeQueryDiagnosticImpact::Incomplete)
            );
        }
        let query = CodeQuery::from_sexp(&format!("(callees :depth 1 {seed})")).unwrap();
        let whole = whole_execution(&workspace, &query);
        assert_eq!(
            whole.result.depth_bound_status,
            Some(if incomplete {
                DepthBoundStatus::Unknown
            } else {
                DepthBoundStatus::Reached
            })
        );
        let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
        let merged = merge_unit_rows(&query, units(&workspace, &query, &files));
        assert_eq!(merged.depth_bound_status, whole.result.depth_bound_status);
    }
}

#[test]
#[hardwon(
    "73424603f285: seed excepts retained right depth proofs after a merged complete-empty left"
)]
fn exact_empty_set_prefix_discards_only_skipped_depth_answers() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "lib.rs",
            "pub fn leaf() {} pub fn root() { leaf(); } pub fn beyond() { root(); }",
        )
        .file("other.rs", "pub fn unrelated() {}")
        .build();
    // The except proof remains omitted when disabled. The gap receipt is a
    // required policy-product field even when depth tracking is disabled.
    #[derive(serde::Serialize)]
    struct PreviousUnitProduct<'a> {
        rows: &'a Vec<crate::structural::search::units::UnitRow>,
        work: CodeQueryExecutionWork,
        budgeted_work: &'a CodeQueryBudgetedWork,
        completion: &'a CodeQueryCompletion,
        gap_receipt: &'a brokk_bifrost_rql_api::structural::results::GapReceipt,
        #[serde(skip_serializing_if = "Option::is_none")]
        depth_bound_status: Option<DepthBoundStatus>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        depth_answers: &'a Vec<crate::structural::search::units::BoundedCallAnswer>,
        diagnostics: &'a Vec<CodeQueryDiagnostic>,
        truncated: bool,
    }
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let empty = "(enclosing-decl (language rust (function :name \"missing\")))";
    let reached = "(callers :depth 1 (enclosing-decl (language rust (function :name \"leaf\"))))";
    let reached_empty = format!("(filter :where ((fq_name regex \"^never/\")) {reached})");
    for operator in ["except", "intersect"] {
        for (left, expected) in [
            (empty.to_owned(), DepthBoundStatus::NotReached),
            (reached_empty.clone(), DepthBoundStatus::Reached),
        ] {
            let query = CodeQuery::from_sexp(&format!("({operator} {left} {reached})")).unwrap();
            let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
            assert_eq!(
                files.len(),
                2,
                "a non-empty seed inventory must not be confused with no units"
            );
            for file in &files {
                let product = execute_code_query_unit(
                    workspace.analyzer(),
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    Some(&workspace),
                    &query,
                    CodeQueryExecutionLimits::default(),
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files)
                        .with_depth_bound_status(false),
                );
                assert_eq!(product.except_left_complete_empty, None);
                assert_eq!(product.depth_bound_status, None);
                assert!(product.depth_answers.is_empty());
                let previous = PreviousUnitProduct {
                    rows: &product.rows,
                    work: product.work,
                    budgeted_work: &product.budgeted_work,
                    completion: &product.completion,
                    gap_receipt: &product.gap_receipt,
                    depth_bound_status: product.depth_bound_status,
                    depth_answers: &product.depth_answers,
                    diagnostics: &product.diagnostics,
                    truncated: product.truncated,
                };
                assert_eq!(
                    serde_json::to_vec(&product).unwrap(),
                    serde_json::to_vec(&previous).unwrap(),
                    "opted-out wire bytes changed: {operator}: {left}"
                );
            }
            let whole = whole_execution(&workspace, &query);
            assert!(whole.result.results.is_empty());
            assert_eq!(whole.result.completion(), CodeQueryCompletion::Complete);
            assert_eq!(
                whole.result.depth_bound_status,
                Some(expected),
                "{operator}: {left}"
            );
            for _ in 0..2 {
                let products = units(&workspace, &query, &files);
                if operator == "except" {
                    assert!(
                        products
                            .iter()
                            .all(|product| product.except_left_complete_empty == Some(true))
                    );
                    let replayed = products
                        .iter()
                        .map(|product| {
                            serde_json::from_value::<UnitExecutionResult>(
                                serde_json::to_value(product).unwrap(),
                            )
                            .unwrap()
                        })
                        .collect::<Vec<_>>();
                    let merged = merge_unit_rows(&query, replayed);
                    assert_eq!(merged.depth_bound_status, Some(expected));
                }
                let continued = decoded_intersect_execution(&workspace, &query);
                assert_eq!(
                    continued.depth_bound_status,
                    Some(expected),
                    "prefix {operator}: {left}"
                );
                assert!(continued.detailed.unwrap().result.results.is_empty());
            }
        }
    }
    let local = CodeQuery::from_sexp(&format!(
        "(except {empty} (enclosing-decl (language rust (function))))"
    ))
    .unwrap();
    assert_eq!(
        crate::query::PlanPartitioning::classify(&local.plan),
        crate::query::PlanPartitioning::BySeedExcept
    );
    let files = plan_seed_files(&local.plan, &workspace.analyzer().analyzed_files());
    assert!(
        units(&workspace, &local, &files)
            .iter()
            .all(|unit| unit.except_left_complete_empty == Some(true))
    );
}

#[test]
#[hardwon(
    "7710ee31a0ec: empty union operands incorrectly discarded other operands' depth witnesses"
)]
fn union_empty_operand_never_discards_depth_witnesses() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "lib.rs",
            "pub fn root() { middle(); } fn middle() { target(); } fn target() {}",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let empty = "(callers :depth 1 (enclosing-decl (language rust (function :name \"missing\"))))";
    let reached = "(callers :depth 1 (enclosing-decl (language rust (function :name \"target\"))))";
    for source in [
        format!("(union {empty} {reached})"),
        format!("(union {reached} {empty})"),
    ] {
        let query = CodeQuery::from_sexp(&source).unwrap();
        let whole = whole_execution(&workspace, &query);
        assert_eq!(
            whole.result.depth_bound_status,
            Some(DepthBoundStatus::Reached)
        );
        for _ in 0..2 {
            let continued = decoded_intersect_execution(&workspace, &query);
            assert_eq!(
                continued.depth_bound_status, whole.result.depth_bound_status,
                "{source}"
            );
        }
    }
}

#[test]
#[hardwon("#11267: retained pointer rows lost source evidence and independent sources")]
fn pointer_sources_survive_retained_terminal_json() {
    // Pin legacy non-pointer bytes as well as the new, plural wire boundary.
    let legacy = r#"{"terminal_kind":"source_position"}"#;
    let old: UnitRowItemTerminal = serde_json::from_str(legacy).expect("legacy terminal");
    assert_eq!(serde_json::to_string(&old).unwrap(), legacy);
    let range = CodeQueryRange {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 3,
    };
    let sources = vec![
        CodeQuerySourceSpan {
            path: "first.rs".into(),
            range,
            start_byte: 0,
            end_byte: 2,
        },
        CodeQuerySourceSpan {
            path: "second.rs".into(),
            range,
            start_byte: 0,
            end_byte: 2,
        },
    ];
    let terminal = UnitRowItemTerminal::RustPointerFinding {
        source_ranges: sources.clone(),
        source_ranges_omitted: brokk_bifrost_core::omission::OmissionCount::lower_bound(1),
    };
    let bytes = serde_json::to_vec(&terminal).expect("retained pointer terminal");
    let decoded: UnitRowItemTerminal =
        serde_json::from_slice(&bytes).expect("replayed pointer terminal");
    assert_eq!(decoded, terminal);
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);
    let UnitRowItemTerminal::RustPointerFinding {
        source_ranges,
        source_ranges_omitted,
    } = decoded
    else {
        panic!("pointer terminal");
    };
    assert_eq!(source_ranges, sources);
    assert_eq!(
        source_ranges_omitted,
        brokk_bifrost_core::omission::OmissionCount::lower_bound(1)
    );
}

#[test]
#[hardwon("#11552: nested source diagnostics kept inner paths and panicked in an outer union leaf")]
fn call_reachability_nested_source_diagnostics_keep_the_outer_leaf_path() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("app.rs", "fn unrelated() { selected_sink_0(); unknown_external(); }\nfn selected_sink_0() {}\nfn entry_1() { selected_sink_1(); }\nfn selected_sink_1() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    assert_eq!(files.len(), 1);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let partial = r#"(callees (enclosing-decl (language rust (function :name "unrelated"))))"#;
    let definite = r#"(language rust (function :name "entry_1"))"#;
    for incomplete_branch in [0, 1] {
        let sources = if incomplete_branch == 0 {
            format!("(union {partial} {definite})")
        } else {
            format!("(union {definite} {partial})")
        };
        let query = CodeQuery::from_source(&format!(
            r#"(union (call-reachability
                    :sources (language rust (function :name "missing"))
                    :sinks (language rust (call :callee (name "selected_sink_1"))))
                (call-reachability :sources {sources}
                    :sinks (language rust (call :callee (name "selected_sink_1")))))"#,
        ))
        .unwrap();
        assert!(
            crate::query::PlanPartitioning::classify(&query.plan).is_seed_union(),
            "the regression must execute authored union leaves, not widen"
        );
        let cold = execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert_ne!(cold.completion, CodeQueryCompletion::Complete);
        assert_eq!(
            cold.rows.len(),
            1,
            "the independently certified path remains additive"
        );
        let CodeQueryPlanSource::Set { branches, .. } = &query.plan.source else {
            panic!("outer union");
        };
        let CodeQueryPlanSource::CallReachability(operator) = &branches[1].source else {
            panic!("projecting leaf");
        };
        for prepared in [false, true] {
            let mut scope = CodeQueryExecutionScope::for_seed_files(&files, &files);
            if prepared {
                let source_query = CodeQuery {
                    plan: operator.sources.clone(),
                    limit: usize::MAX,
                    ..query.clone()
                };
                let source = execute_call_reachability_source(
                    workspace.analyzer(),
                    &flow,
                    Some(&workspace),
                    &source_query,
                    CodeQueryExecutionLimits::default(),
                    None,
                    CodeQueryExecutionScope::for_seed_files(&files, &files),
                );
                let mut operands = CallReachabilityOperands::default();
                operands.insert_source(&operator.sources, source);
                scope = scope.with_call_reachability_operands(std::sync::Arc::new(operands));
            }
            // Inner branch 0 differs from the outer leaf's 1. Inner branch 1
            // coincides with it, so starts_with cannot detect an omitted prefix.
            // Prepared operands must receive that prefix exactly once as well.
            let narrowed = execute_code_query_unit(
                workspace.analyzer(),
                &flow,
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                scope,
            );
            assert_eq!(narrowed.completion, cold.completion);
            assert_eq!(
                serde_json::to_value(&narrowed.rows).unwrap(),
                serde_json::to_value(&cold.rows).unwrap()
            );
            let expected = vec![1, incomplete_branch];
            assert!(
                narrowed
                    .diagnostics
                    .iter()
                    .any(
                        |diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                            && diagnostic.branch == expected
                    ),
                "inner diagnostic belongs to {expected:?}: {:?}",
                narrowed.diagnostics
            );
            for diagnostic in &narrowed.diagnostics {
                if diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete {
                    assert!(
                        diagnostic.branch == [1] || diagnostic.branch == expected,
                        "an outer prefix is neither omitted nor duplicated: {diagnostic:?}"
                    );
                }
            }
        }
    }
}

#[test]
#[hardwon("#11836: an earlier caller query's scan work consumed a later query's allowance")]
fn caller_budget_ignores_unrelated_scan_work_increase() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .with_git()
        .file(
            "target.ts",
            "export function earlier() {}\nexport function later() {}\n",
        )
        .file(
            "caller.ts",
            "import { later } from './target';\nexport function caller() { later(); }\n",
        )
        .file("other.ts", "export function unrelated() { return 1; }\n")
        .build();
    // The aggregate user cap must cover both physical scans to isolate admission from scan work.
    let limits = CodeQueryExecutionLimits {
        max_scanned_source_bytes: 65_536,
        ..CodeQueryExecutionLimits::default()
    };
    let run = |workspace: &WorkspaceAnalyzer| {
        let analyzer = workspace.analyzer();
        let declarations = analyzer.declarations(&project.file("target.ts"));
        let earlier = declarations
            .iter()
            .find(|unit| unit.fq_name().to_string().ends_with("earlier"))
            .expect("earlier");
        let later = declarations
            .iter()
            .find(|unit| unit.fq_name().to_string().ends_with("later"))
            .expect("later");
        let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(analyzer, std::sync::Arc::clone(&ledger));
        let mut cache = CallTraversalCache::default();
        let mut budget = CodeQueryExecutionBudget::default();
        let first = cached_call_relation(
            analyzer,
            scope.token(),
            earlier,
            true,
            &mut cache,
            &mut budget,
            limits,
            None,
            &mut Vec::new(),
            &mut None,
        );
        let fresh = budgeted_execution_work(budget, Some(Vec::new()), Some(0), 0);
        let mut reused_budget = CodeQueryExecutionBudget::default();
        let reused = cached_call_relation(
            analyzer,
            scope.token(),
            earlier,
            true,
            &mut cache,
            &mut reused_budget,
            limits,
            None,
            &mut Vec::new(),
            &mut None,
        );
        assert!(!reused.truncated);
        let replayed = budgeted_execution_work(reused_budget, Some(Vec::new()), Some(0), 0);
        assert_eq!(fresh.admission, replayed.admission);
        assert_eq!(
            remaining_unit_limits(limits, &CodeQueryExecutionWork::default(), &fresh),
            remaining_unit_limits(limits, &CodeQueryExecutionWork::default(), &replayed),
            "fresh and reused earlier answers leave the same next-unit allowances",
        );
        let second = cached_call_relation(
            analyzer,
            scope.token(),
            later,
            true,
            &mut cache,
            &mut budget,
            limits,
            None,
            &mut Vec::new(),
            &mut None,
        );
        assert!(
            !first.truncated && !second.truncated,
            "{first:?} {second:?}"
        );
        let reads = ledger
            .keys()
            .into_iter()
            .filter(|key| {
                matches!(
                    key,
                    crate::analyzer::ReadKey::Lookup {
                        kind: crate::analyzer::LookupKind::Callers,
                        ..
                    }
                )
            })
            .collect::<Vec<_>>();
        (first.work.scanned_source_bytes, second.sites.len(), reads)
    };
    let base = project.workspace_analyzer(AnalyzerConfig::default());
    let before = run(&base);
    project
        .file("other.ts")
        .write(format!(
            "export function unrelated() {{ return 1; }}\n/*{}*/\n",
            "x\n".repeat(10_000)
        ))
        .expect("raise unrelated scan work");
    let head = project.workspace_analyzer(AnalyzerConfig::default());
    let after = run(&head);
    assert!(
        after.0 > before.0,
        "earlier scan work must increase: {before:?} {after:?}"
    );
    assert_eq!(before.1, after.1, "later fresh answer");
    assert_eq!(before.2, after.2, "both consumed answers stay equal");
    let changed = crate::analyzer::ChangedFacts::between(&base, &head);
    let artifact = crate::analyzer::invalidation::DerivedArtifactId::new(
        crate::analyzer::invalidation::DerivedArtifactKind::PolicyEvaluationUnit,
        crate::analyzer::read_ledger::read_set_digest(&before.2).digest(),
    );
    assert_eq!(
        crate::analyzer::verify_read_set_for_artifact(
            artifact,
            &head,
            &changed,
            &brokk_bifrost_analysis::test_support::read_ledger_test_inputs(),
            &before.2,
            crate::analyzer::LookupReplayLimits::default(),
            &crate::analyzer::NoSummaryAnswers,
            &mut crate::analyzer::LookupMemo::new(),
        ),
        crate::analyzer::ReadVerdict::Unchanged
    );
}

#[test]
#[hardwon("#11836: a single caller answer exceeded the remaining traversal allowance")]
fn caller_answer_allowance_cuts_warm_and_cold_identically() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("target.ts", "export function target() {}\nexport function caller() { target(); target(); target(); target(); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let declarations = analyzer.declarations(&project.file("target.ts"));
    let target = declarations
        .iter()
        .find(|unit| unit.fq_name().to_string().ends_with("target"))
        .unwrap();
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let scope = AnalyzerQueryScope::with_read_ledger(analyzer, std::sync::Arc::clone(&ledger));
    let mut cache = CallTraversalCache::default();
    let limits = CodeQueryExecutionLimits {
        max_call_answers: 3,
        ..CodeQueryExecutionLimits::default()
    };
    let mut answers = Vec::new();
    for _ in 0..2 {
        let mut budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let answer = cached_call_relation(
            analyzer,
            scope.token(),
            target,
            true,
            &mut cache,
            &mut budget,
            limits,
            None,
            &mut diagnostics,
            &mut None,
        );
        assert_eq!(answer.sites.len(), 2);
        assert!(answer.truncated);
        assert_eq!(
            budget.call_declarations + budget.call_sites + budget.call_terminals,
            3
        );
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code
                    == CodeQueryDiagnosticCode::ExecutionBudgetExhausted)
        );
        // A consumer joins the verdict of the diagnostics it reads.
        for diagnostic in &diagnostics {
            ledger.join_verdict(
                brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
                    diagnostic,
                ),
            );
        }
        answers.push(format!("{:?}", answer.sites));
    }
    assert_eq!(answers[0], answers[1]);
    cache
        .incoming
        .read_mut(&memo_attribution(analyzer), |memo| {
            assert_eq!(memo.get(target).unwrap().sites.len(), 4)
        });
}

#[test]
#[hardwon("#11836: incoming-file prefetch cached answers using default scan limits")]
fn caller_prefetch_uses_request_scan_limits() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"prefetch_limits\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "mod zcaller;\npub fn target() {}\n")
        .file(
            "src/zcaller.rs",
            format!(
                "pub fn caller() {{ crate::target(); }}\n/*{}*/\n",
                "padding".repeat(100)
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": {"kind": "callable", "name": "target"},
        "steps": [{"op": "enclosing_decl"}, {"op": "call_sites_to"}],
        "limit": 100
    }))
    .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let files = workspace.analyzer().analyzed_files();
    let file = project.file("src/zcaller.rs");
    let run = |limits| {
        execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            CodeQueryExecutionScope::for_reverse_entered_file(&file, &files),
        )
    };
    let full = run(CodeQueryExecutionLimits::default());
    assert_eq!(full.completion, CodeQueryCompletion::Complete, "{full:?}");
    assert_eq!(full.rows.len(), 1);
    let limited = run(CodeQueryExecutionLimits {
        max_scanned_source_bytes: 100,
        ..CodeQueryExecutionLimits::default()
    });
    assert_ne!(
        limited.completion,
        CodeQueryCompletion::Complete,
        "{limited:?}"
    );
    assert!(
        limited
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.incompleteness
                == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
        "{limited:?}"
    );
}

#[test]
#[hardwon(
    "#11836: a callers expansion could rescan the workspace once per declaration without an aggregate bound"
)]
fn callers_physical_allowance_memo_hits_and_retry() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "target.ts",
            "export function first() {}\nexport function second() {}\nexport function third() {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let declarations = analyzer.declarations(&project.file("target.ts"));
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let scope = AnalyzerQueryScope::with_read_ledger(analyzer, std::sync::Arc::clone(&ledger));
    let run = |cache: &mut CallTraversalCache, limits| {
        let mut budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let answers = declarations
            .iter()
            .map(|unit| {
                cached_call_relation(
                    analyzer,
                    scope.token(),
                    unit,
                    true,
                    cache,
                    &mut budget,
                    limits,
                    None,
                    &mut diagnostics,
                    &mut None,
                )
            })
            .collect::<Vec<_>>();
        // A consumer joins the verdict of the diagnostics it reads.
        for diagnostic in &diagnostics {
            ledger.join_verdict(
                brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
                    diagnostic,
                ),
            );
        }
        (answers, budget, diagnostics)
    };
    let mut cache = CallTraversalCache::default();
    let (cold, cold_work, diagnostics) = run(&mut cache, CodeQueryExecutionLimits::default());
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert!(cold.iter().all(|answer| !answer.truncated));
    assert!(cold_work.call_scanned_files > 0);
    let small = CodeQueryExecutionLimits {
        max_call_scanned_files: 0,
        max_call_scanned_source_bytes: 0,
        ..CodeQueryExecutionLimits::default()
    };
    let (warm, warm_work, diagnostics) = run(&mut cache, small);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(warm_work.call_scanned_files, 0);
    assert_eq!(warm_work.call_scanned_source_bytes, 0);
    assert_eq!(format!("{cold:?}"), format!("{warm:?}"));

    // Outgoing work earlier in the pipeline leaves the incoming allowance intact.
    let mut mixed_cache = CallTraversalCache::default();
    let mut mixed_budget = CodeQueryExecutionBudget::default();
    let mut mixed_diagnostics = Vec::new();
    for unit in &declarations {
        let answer = cached_call_relation(
            analyzer,
            scope.token(),
            unit,
            false,
            &mut mixed_cache,
            &mut mixed_budget,
            CodeQueryExecutionLimits::default(),
            None,
            &mut mixed_diagnostics,
            &mut None,
        );
        assert!(!answer.truncated);
    }
    assert!(
        mixed_budget.call_scanned_files > 0,
        "outgoing queries scanned source"
    );
    assert_eq!(mixed_budget.callers_scanned_files, 0);
    assert_eq!(mixed_budget.callers_scanned_source_bytes, 0);
    let exact = CodeQueryExecutionLimits {
        max_call_scanned_files: cold_work.callers_scanned_files,
        max_call_scanned_source_bytes: cold_work.callers_scanned_source_bytes,
        ..CodeQueryExecutionLimits::default()
    };
    let mixed = declarations
        .iter()
        .map(|unit| {
            cached_call_relation(
                analyzer,
                scope.token(),
                unit,
                true,
                &mut mixed_cache,
                &mut mixed_budget,
                exact,
                None,
                &mut mixed_diagnostics,
                &mut None,
            )
        })
        .collect::<Vec<_>>();
    assert!(mixed_diagnostics.is_empty(), "{mixed_diagnostics:?}");
    assert_eq!(format!("{cold:?}"), format!("{mixed:?}"));

    // This hardwon guard originally allowed one crossing scan. The allowance
    // now bounds the provider grant, so refusal must happen without overshoot.
    for (limits, code) in [
        (
            CodeQueryExecutionLimits {
                max_call_scanned_source_bytes: 1,
                max_scanned_files: 1,
                ..Default::default()
            },
            CodeQueryDiagnosticCode::SemanticBudgetExhausted,
        ),
        (
            CodeQueryExecutionLimits {
                max_call_scanned_files: 1,
                ..Default::default()
            },
            CodeQueryDiagnosticCode::SemanticBudgetExhausted,
        ),
        (
            CodeQueryExecutionLimits {
                max_scanned_source_bytes: 1,
                ..Default::default()
            },
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
        ),
        (
            CodeQueryExecutionLimits {
                max_scanned_source_bytes: 1,
                max_call_scanned_source_bytes: 1,
                ..Default::default()
            },
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
        ),
        (
            CodeQueryExecutionLimits {
                max_scanned_files: 1,
                ..Default::default()
            },
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
        ),
        (
            CodeQueryExecutionLimits {
                max_scanned_files: 1,
                max_call_scanned_files: 1,
                ..Default::default()
            },
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
        ),
    ] {
        let mut stopped_cache = CallTraversalCache::default();
        let (stopped, work, diagnostics) = run(&mut stopped_cache, limits);
        assert!(
            work.call_scanned_source_bytes
                <= limits
                    .max_scanned_source_bytes
                    .min(limits.max_call_scanned_source_bytes),
            "{limits:?}: {work:?}"
        );
        assert!(
            work.call_scanned_files <= limits.max_scanned_files.min(limits.max_call_scanned_files),
            "{limits:?}: {work:?}"
        );
        assert!(
            stopped.iter().all(|answer| answer.truncated),
            "{limits:?}: {stopped:?}"
        );
        assert!(!diagnostics.is_empty(), "{limits:?}");
        assert!(
            diagnostics.iter().all(|diagnostic| {
                diagnostic.code == code
                    && diagnostic.incompleteness
                        == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
            }),
            "{limits:?}: {diagnostics:?}"
        );
        stopped_cache
            .incoming
            .read_mut(&memo_attribution(analyzer), |memo| {
                assert!(declarations.iter().all(|unit| memo.get(unit).is_none()));
            });
        let (retry, _, diagnostics) = run(&mut stopped_cache, CodeQueryExecutionLimits::default());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(format!("{cold:?}"), format!("{retry:?}"));
    }
}

#[test]
#[hardwon(
    "#11836: a callers expansion could rescan the workspace once per declaration without an aggregate bound"
)]
fn callers_physical_allowance_marks_unit_operational() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "target.ts",
            "export function first() {}\nexport function second() {}\nexport function third() {}\nexport function driver() { first(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["typescript"],
        "match": {"kind": "callable"},
        "steps": [{"op": "enclosing_decl"}, {"op": "callers"}],
        "limit": 100
    }))
    .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let files = workspace.analyzer().analyzed_files();
    let run = |limits| {
        execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            CodeQueryExecutionScope::for_seed_files(
                std::slice::from_ref(&project.file("target.ts")),
                &files,
            ),
        )
    };
    let mixed_query = CodeQuery::from_json(&json!({
        "languages": ["typescript"],
        "match": {"kind": "callable", "name": "driver"},
        "steps": [{"op": "enclosing_decl"}, {"op": "callees"}, {"op": "callers"}],
        "limit": 100
    }))
    .unwrap();
    // One source file causes multiple physical file events: incoming candidate
    // scanning also reads outgoing edges to recover recursion. Measure that
    // cold incoming work, without any preceding outgoing pipeline work.
    let declarations = workspace
        .analyzer()
        .declarations(&project.file("target.ts"));
    let target = declarations
        .iter()
        .find(|unit| unit.fq_name().to_string().ends_with("first"))
        .unwrap();
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let mut cold_budget = CodeQueryExecutionBudget::default();
    let mut cold_diagnostics = Vec::new();
    let cold = cached_call_relation(
        workspace.analyzer(),
        scope.token(),
        target,
        true,
        &mut CallTraversalCache::default(),
        &mut cold_budget,
        CodeQueryExecutionLimits::default(),
        None,
        &mut cold_diagnostics,
        &mut None,
    );
    assert!(!cold.truncated, "{cold:?}");
    assert!(cold_diagnostics.is_empty(), "{cold_diagnostics:?}");
    assert!(cold_budget.callers_scanned_files > 1, "{cold_budget:?}");
    drop(scope);
    let mixed = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &mixed_query,
        CodeQueryExecutionLimits {
            max_call_scanned_files: cold_budget.callers_scanned_files,
            max_call_scanned_source_bytes: cold_budget.callers_scanned_source_bytes,
            ..CodeQueryExecutionLimits::default()
        },
        None,
        CodeQueryExecutionScope::for_seed_files(
            std::slice::from_ref(&project.file("target.ts")),
            &files,
        ),
    );
    assert_eq!(mixed.completion, CodeQueryCompletion::Complete, "{mixed:?}");
    assert!(
        mixed.work.scanned_files > cold_budget.callers_scanned_files as u64,
        "pipeline performs extra outgoing work without spending the incoming allowance: {mixed:?}"
    );
    assert_eq!(
        mixed.rows.len(),
        1,
        "outgoing then incoming pipeline returns driver"
    );

    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let ledger_scope = AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
    let stopped = run(CodeQueryExecutionLimits {
        max_call_scanned_files: 1,
        ..CodeQueryExecutionLimits::default()
    });
    assert_ne!(
        stopped.completion,
        CodeQueryCompletion::Complete,
        "{stopped:?}"
    );
    assert!(
        stopped.diagnostics.iter().any(|diagnostic| {
            diagnostic.incompleteness
                == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
                && diagnostic.message.contains("callers expansion")
        }),
        "{stopped:?}"
    );
    // The unit's consumer joins the verdict the execution returned.
    assert!(!stopped.reuse.is_content(), "{stopped:?}");
    ledger.join_verdict(stopped.reuse);
    assert!(
        !ledger.is_bounded(),
        "operationally stopped unit cannot be published"
    );
    drop(ledger_scope);
    let retry = run(CodeQueryExecutionLimits::default());
    assert_eq!(retry.completion, CodeQueryCompletion::Complete, "{retry:?}");
}

#[test]
#[hardwon("#11836: depth-probe memo hits bypassed call-answer admission")]
fn depth_probe_memo_hits_obey_call_answer_admission() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn root() { middle(); }\nfn middle() { a(); b(); c(); }\nfn a() {}\nfn b() {}\nfn c() {}\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace);
    let analyzer = workspace.analyzer();
    let root = analyzer
        .declarations(&project.file("src/lib.rs"))
        .into_iter()
        .find(|unit| unit.fq_name() == "root")
        .unwrap();
    let declaration = IndexedDeclarations::default().get(analyzer, &root).unwrap();
    let scope = AnalyzerQueryScope::new(analyzer);
    let filter = CallTraversalFilter::default();
    let step = QueryStep::Callees(filter.clone());
    let mut cache = CallTraversalCache::default();
    let mut run = || {
        let mut input = CallDepthProbeInput::default();
        let (_, exhausted) = call_declaration_expansions(
            analyzer,
            scope.token(),
            &declaration,
            &step,
            &filter,
            &mut IndexedDeclarations::default(),
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            16,
            None,
            &mut Vec::new(),
            &mut None,
            &mut input,
            None,
        );
        assert!(!exhausted);
        let mut budget = CodeQueryExecutionBudget::default();
        let status = probe_call_depth_bound(
            analyzer,
            scope.token(),
            &step,
            &filter,
            &mut cache,
            &mut budget,
            CodeQueryExecutionLimits {
                max_call_answers: 2,
                ..CodeQueryExecutionLimits::default()
            },
            None,
            &mut input,
        );
        let answer = input.answer.unwrap();
        assert!(answer.budget_stopped);
        assert_eq!(answer.frontier.len(), 1);
        assert_eq!(
            (
                budget.call_declarations,
                budget.call_sites,
                budget.call_terminals
            ),
            (1, 1, 0)
        );
        (status, format!("{answer:?}"), budget.call_scanned_files)
    };
    let cold = run();
    let warm = run();
    assert_eq!(cold.0, DepthBoundStatus::Reached);
    assert_eq!(cold.0, warm.0);
    assert_eq!(cold.1, warm.1);
    assert_eq!(warm.2, 0, "memo hits perform no physical scan");
}

#[test]
#[hardwon("#11836: the user's max_scanned_source_bytes stopped bounding call-relation scans")]
fn caller_scans_obey_user_physical_limits() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("old.ts", "export function target() {}\n")
        .file(
            "app.ts",
            "import { target } from './old';\nexport function caller() { target(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["typescript"],
        "match": {"kind": "callable", "name": "target"},
        "steps": [{"op": "enclosing_decl"}, {"op": "call_sites_to"}],
        "limit": 100
    }))
    .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let files = workspace.analyzer().analyzed_files();
    let run = |limits| {
        execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            CodeQueryExecutionScope::for_seed_files(
                std::slice::from_ref(&project.file("old.ts")),
                &files,
            ),
        )
    };
    for limits in [
        CodeQueryExecutionLimits {
            max_scanned_source_bytes: 1,
            ..Default::default()
        },
        CodeQueryExecutionLimits {
            max_scanned_files: 1,
            ..Default::default()
        },
    ] {
        let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
        let stopped = run(limits);
        assert_ne!(
            stopped.completion,
            CodeQueryCompletion::Complete,
            "{stopped:?}"
        );
        assert!(
            stopped.diagnostics.iter().any(|diagnostic| {
                diagnostic.incompleteness
                    == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
            }),
            "{stopped:?}"
        );
        assert!(!stopped.reuse.is_content(), "{stopped:?}");
        ledger.join_verdict(stopped.reuse);
        assert!(
            !ledger.is_bounded(),
            "operational stop must not be published"
        );
        drop(scope);
    }
    let retry = run(CodeQueryExecutionLimits::default());
    assert_eq!(retry.completion, CodeQueryCompletion::Complete, "{retry:?}");
    assert_eq!(retry.rows.len(), 1);
}

fn assert_call_projection_cancellation(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    provider: &dyn Fn(&CancellationToken) -> CallRelationResult,
    query: &dyn Fn(
        &CancellationToken,
        &mut CallTraversalCache,
        &mut Vec<CodeQueryDiagnostic>,
    ) -> CallRelationResult,
) {
    // Warm both routes before counting checkpoints, so memo initialization
    // cannot shift the provider's cancellation window between the two runs.
    let complete = provider(&CancellationToken::new());
    assert!(!complete.cancelled && !complete.truncated, "{complete:?}");
    assert_eq!(complete.sites.len(), 3, "{complete:?}");
    let warm = query(
        &CancellationToken::new(),
        &mut CallTraversalCache::default(),
        &mut Vec::new(),
    );
    assert_eq!(warm.sites, complete.sites);
    let mut projection_checkpoints = Vec::new();
    let mut finished = false;
    // The first untripped run counts the complete path. Every preceding
    // checkpoint must preserve the provider's cancellation and partial sites.
    for checks in 0..=4096 {
        let provider_token = CancellationToken::cancel_after_checks_for_test(checks);
        let expected = provider(&provider_token);
        let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
        let mut cache = CallTraversalCache::default();
        let mut diagnostics = Vec::new();
        let answer = query(&cancellation, &mut cache, &mut diagnostics);
        let tripped = provider_token.cancel_after_checks_tripped_for_test();
        assert_eq!(
            cancellation.cancel_after_checks_tripped_for_test(),
            tripped,
            "checks={checks}: provider and RQL must poll the same projection"
        );
        if !tripped {
            assert!(!expected.cancelled && !answer.cancelled);
            assert_eq!(expected.sites, complete.sites);
            assert_eq!(answer.sites, complete.sites);
            finished = true;
            break;
        }
        assert!(expected.cancelled, "checks={checks}: {expected:?}");
        assert!(
            answer.cancelled,
            "checks={checks}: {answer:?} {diagnostics:?}"
        );
        assert_eq!(answer.sites, expected.sites, "checks={checks}");
        assert_eq!(answer.diagnostics, expected.diagnostics, "checks={checks}");
        assert!(
            diagnostics.iter().all(|diagnostic| {
                diagnostic.code != CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    && diagnostic.code != CodeQueryDiagnosticCode::SemanticBudgetExhausted
            }),
            "checks={checks}: {diagnostics:?}"
        );
        for memo in [&mut cache.incoming, &mut cache.outgoing] {
            memo.read_mut(&memo_attribution(analyzer), |memo| {
                assert!(
                    memo.get(unit).is_none(),
                    "cancelled answers must not be memoized"
                );
            });
        }
        if expected.work.scanned_source_bytes > 0
            && !expected.sites.is_empty()
            && expected.sites.len() < complete.sites.len()
        {
            projection_checkpoints.push(checks);
        }
        let retry = query(&CancellationToken::new(), &mut cache, &mut Vec::new());
        assert!(!retry.cancelled, "checks={checks}: {retry:?}");
        assert_eq!(retry.sites, complete.sites, "checks={checks}: retry");
    }
    assert!(finished, "must reach the untripped complete projection");
    assert!(
        !projection_checkpoints.is_empty(),
        "must cancel inside projection after scanning and retaining a strict partial set of sites"
    );
}

#[test]
#[hardwon(
    "549ad74f88ba: a truncated call relation below the candidate cap was reported as a budget stop, hiding cancellation"
)]
fn call_relation_projection_preserves_cancellation() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("target.ts", "export function target() {}\n")
        .file("caller.ts", "import { target } from './target';\nexport function caller() { target(); target(); target(); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let target = analyzer
        .declarations(&project.file("target.ts"))
        .into_iter()
        .find(|unit| unit.identifier() == "target")
        .unwrap();
    let scope = AnalyzerQueryScope::new(analyzer);
    let limits = CodeQueryExecutionLimits::default();
    let relation_limits = remaining_call_scan_limits(&CodeQueryExecutionBudget::default(), limits);
    assert_call_projection_cancellation(
        analyzer,
        &target,
        &|cancellation| {
            CallRelationService::incoming_bounded(
                analyzer,
                scope.token(),
                &target,
                relation_limits,
                Some(cancellation),
            )
        },
        &|cancellation, cache, diagnostics| {
            cached_call_relation(
                analyzer,
                scope.token(),
                &target,
                true,
                cache,
                &mut CodeQueryExecutionBudget::default(),
                limits,
                Some(cancellation),
                diagnostics,
                &mut None,
            )
        },
    );
}

#[test]
#[hardwon(
    "549ad74f88ba: outgoing call projection stopped on cancellation but reported cancelled=false"
)]
fn outgoing_call_relation_projection_preserves_cancellation() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("target.ts", "export function target() {}\n")
        .file("caller.ts", "import { target } from './target';\nexport function caller() { target(); target(); target(); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let caller = analyzer
        .declarations(&project.file("caller.ts"))
        .into_iter()
        .find(|unit| unit.identifier() == "caller")
        .unwrap();
    let scope = AnalyzerQueryScope::new(analyzer);
    let limits = CodeQueryExecutionLimits::default();
    let relation_limits = remaining_call_scan_limits(&CodeQueryExecutionBudget::default(), limits);
    assert_call_projection_cancellation(
        analyzer,
        &caller,
        &|cancellation| {
            CallRelationService::outgoing_bounded(
                analyzer,
                scope.token(),
                &caller,
                relation_limits,
                Some(cancellation),
            )
        },
        &|cancellation, cache, diagnostics| {
            cached_call_relation(
                analyzer,
                scope.token(),
                &caller,
                false,
                cache,
                &mut CodeQueryExecutionBudget::default(),
                limits,
                Some(cancellation),
                diagnostics,
                &mut None,
            )
        },
    );
}

#[test]
fn a_step_after_an_incomplete_step_reports_its_own_empty_result() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("first.py", "message = \"{0} {}\".format(*values)\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(filter :where ((path eq \"other.py\"))
            (python-format-issues (language python (call))))",
    )
    .expect("format issues followed by a rejecting filter");
    let whole = whole_execution(&workspace, &query);
    assert!(whole.result.results.is_empty(), "{whole:#?}");
    let upstream: Vec<_> = whole
        .result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::SemanticAnalysisPartial)
        .collect();
    assert!(
        !upstream.is_empty(),
        "{:#?}",
        whole.result.diagnostics.semantic()
    );
    for diagnostic in upstream {
        assert_eq!(diagnostic.step_index(), Some(0));
        assert_eq!(diagnostic.step_op(), Some("python_format_issues"));
    }
    let [empty] = whole
        .result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::StepProducedNoRows)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap_or_else(|_| {
            panic!(
                "one empty-step diagnostic: {:#?}",
                whole.result.diagnostics.semantic()
            )
        });
    // The filter's own truth, not the upstream step's incompleteness.
    assert_eq!(empty.step_index(), Some(1));
    assert_eq!(empty.step_op(), Some("filter"));
    assert_eq!(
        empty.no_rows_reason(),
        Some(CodeQueryStepNoRowsReason::AllInputsFiltered)
    );
    assert!(empty.cause_codes().is_empty());
    assert_eq!(empty.impact(), CodeQueryDiagnosticImpact::Advisory);
}

#[test]
fn inherited_suffix_step_diagnostics_rebase_to_the_ancestor_that_owns_the_step() {
    let leaf = "(project :columns ((name selected)) (language typescript (call)))";
    let nested = format!("(project :columns ((selected renamed)) (union {leaf} {leaf}))");
    let query = CodeQuery::from_sexp(&format!(
        "(project :columns ((renamed final_name))
           (union {nested} (project :columns ((selected renamed)) {leaf})))"
    ))
    .expect("nested union with a suffix step at each level");
    let leaves =
        crate::query::PlanPartitioning::union_leaf_plans(&query.plan).expect("eligible union");
    let (deep_leaf, deep_path, inherited) = &leaves[0];
    assert_eq!(deep_path, &[0, 0]);
    assert_eq!(*inherited, 2);
    let local = deep_leaf.steps.len() - inherited;
    let at = |index: Option<usize>, branch: &[usize]| CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        undecided_call_sites: Default::default(),
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: branch.to_vec(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(""),
        source: None,
        related: Vec::new(),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: index,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    };
    let mut diagnostics = vec![
        at(None, deep_path),
        at(Some(local - 1), deep_path),
        at(Some(local), deep_path),
        at(Some(local + 1), deep_path),
    ];
    crate::structural::search::units::rebase_inherited_step_diagnostics(
        &query.plan,
        deep_path,
        local,
        &mut diagnostics,
    );
    let rebased: Vec<_> = diagnostics
        .iter()
        .map(|diagnostic| (diagnostic.step_index, diagnostic.branch.clone()))
        .collect();
    assert_eq!(
        rebased,
        vec![
            (None, vec![0, 0]),
            (Some(local - 1), vec![0, 0]),
            // The nearest ancestor's step runs once after its own union.
            (Some(0), vec![0]),
            (Some(0), vec![]),
        ]
    );
}

#[test]
#[hardwon("#15324: a file-local set unit must preserve the earlier withheld representative")]
fn projected_union_over_except_keeps_its_representative_in_whole_and_seed_units() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "case.py",
            "print(\"a\")\n\ndef other(a, b, c):\n    return a < b < c\n",
        )
        .file("clean.py", "print(\"clean\")\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    // Project the Except operands before subtracting so the set tree has only
    // an outer Project suffix. A filter following the root Union is Whole.
    let query = CodeQuery::from_sexp(
        r#"(result-detail full
             (project :columns ((x final_name))
               (union
                 (except
                   (project :columns ((name x))
                     (where "case.py" (language python (call))))
                   (project :columns ((name x))
                     (identical-operands (language python (comparison)))))
                 (project :columns ((string_value x)) (language python (call))))))"#,
    )
    .expect("file-local projecting set tree");
    assert_eq!(
        crate::query::PlanPartitioning::classify(&query.plan),
        crate::query::PlanPartitioning::BySeedSetUnion
    );
    let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
    assert_eq!(files.len(), 2);
    let whole = whole_execution(&workspace, &query);
    assert!(matches!(
        whole.result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
    let merged = assert_merged_units_match_whole(&project, &workspace, &query, &files, &whole);
    assert_eq!(merged.completion(), whole.result.completion());
    assert!(difference_scope_requires_whole(
        &query.plan,
        &merged.completion()
    ));
    assert!(!difference_scope_requires_whole(
        &query.plan,
        &CodeQueryCompletion::Complete,
    ));
    assert_eq!(whole.result.results.len(), 1, "{whole:#?}");
    assert_eq!(
        whole.evidence[0].file.rel_path(),
        std::path::Path::new("clean.py")
    );
}

#[test]
fn reserved_stable_sort_keeps_stable_order_and_owns_its_scratch() {
    use crate::structural::search::{stable_sort_scratch_bytes, stable_sort_with_reserved_scratch};
    use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryReservation};

    // Empty and single-item inputs take the same path and need no bytes,
    // even under a zero budget; two items already need admitted scratch.
    let zero = ExecutionMemoryBudget::new(0, None);
    for len in [0usize, 1] {
        let mut items = vec![7u8; len];
        let mut scratch = MemoryReservation::new(Arc::clone(&zero));
        scratch.reserve(stable_sort_scratch_bytes(len)).unwrap();
        stable_sort_with_reserved_scratch(&mut items, &scratch, Ord::cmp);
        assert_eq!(items, vec![7u8; len]);
    }
    let mut refused = MemoryReservation::new(Arc::clone(&zero));
    assert!(refused.reserve(stable_sort_scratch_bytes(2)).is_err());
    assert_eq!(zero.local_live_bytes(), 0);

    // Many duplicate keys: ties must keep their input order, exactly as the
    // standard stable sort does, with a budget sized to the scratch alone.
    let items = (0..257usize)
        .map(|index| (((index * 37) % 11) as u8, index))
        .collect::<Vec<_>>();
    let mut expected = items.clone();
    expected.sort_by_key(|item| item.0);
    let budget = ExecutionMemoryBudget::new(stable_sort_scratch_bytes(items.len()), None);
    let mut actual = items;
    let mut scratch = MemoryReservation::new(Arc::clone(&budget));
    scratch
        .reserve(stable_sort_scratch_bytes(actual.len()))
        .unwrap();
    stable_sort_with_reserved_scratch(&mut actual, &scratch, |left, right| left.0.cmp(&right.0));
    assert_eq!(actual, expected);
    assert_eq!(
        budget.local_peak_bytes(),
        stable_sort_scratch_bytes(actual.len())
    );
    drop(scratch);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
fn call_bindings_sort_scratch_refusal_is_incomplete_and_released() {
    let mut source = String::from("pub fn target(value: i32) -> i32 { value }\n");
    for index in 0..48 {
        source.push_str(&format!(
            "pub fn caller{index}() -> i32 {{ target({index}) }}\n"
        ));
    }
    let build = || {
        InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"sort_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", source.clone())
            .build()
    };
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "call", "name": "target" },
        "steps": [{ "op": "call_shape" }, { "op": "call_bindings" }],
        "limit": 500
    }))
    .expect("call bindings query");
    let run = |workspace: &WorkspaceAnalyzer, cap: usize, receipts: CallBindingReadReceipts| {
        let budget =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::new(cap, None);
        let scope = CodeQueryExecutionScope::whole_workspace()
            .with_execution_memory_budget(Arc::clone(&budget))
            .with_call_binding_receipts(receipts);
        let unit = execute_code_query_unit_only_in_scope(
            workspace.analyzer(),
            SemanticFlowResources::from_workspace_state(
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
            ),
            Some(workspace),
            &query,
            CodeQueryExecutionLimits {
                max_pipeline_bytes: cap,
                ..CodeQueryExecutionLimits::default()
            },
            None,
            scope,
        );
        (unit, budget)
    };

    // Calibrate the production path once, then refuse exactly at the sort:
    // the call rows fit, and one byte less than their scratch remains free.
    let calibration_project = build();
    let calibration_workspace = calibration_project.workspace_analyzer(AnalyzerConfig::default());
    let calibration_receipts = CallBindingReadReceipts::default();
    let cap = CodeQueryExecutionLimits::default().max_pipeline_bytes;
    let (calibration, _) = run(&calibration_workspace, cap, calibration_receipts.clone());
    assert!(!calibration.truncated, "{:?}", calibration.diagnostics);
    assert_eq!(calibration.rows.len(), 48);
    assert!(calibration_receipts.take().is_some());

    let project = build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let receipts = CallBindingReadReceipts::default();
    crate::structural::search::pipeline::set_call_bindings_sort_headroom(Some(
        crate::structural::search::stable_sort_scratch_bytes(48) - 1,
    ));
    let (unit, budget) = run(&workspace, cap, receipts.clone());
    crate::structural::search::pipeline::set_call_bindings_sort_headroom(None);
    assert!(
        unit.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
                && diagnostic
                    .exhausted_roots
                    .iter()
                    .any(|root| root.stage.as_deref() == Some("call_bindings_sort"))
        }),
        "cap={cap}: the refusal must come from the sort, got {:?}",
        unit.diagnostics
    );
    assert!(unit.truncated);
    assert!(unit.rows.is_empty(), "never continue with unsorted rows");
    assert_ne!(unit.completion, CodeQueryCompletion::Complete);
    assert!(matches!(unit.reuse, ReuseVerdict::ExecutionDependent(_)));
    // The split-receipt sink records the refusal as None. A consumer may only
    // read None as an empty setup partition when the batch is complete.
    assert!(receipts.take().is_none());
    drop(unit);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
fn memory_budget_cuts_pipeline_expansion_and_releases_on_drop() {
    let mut source = String::from("export function hub() {\n");
    for i in 0..20 {
        source.push_str(&format!("  leaf{i}();\n"));
    }
    source.push_str("}\n");
    for i in 0..20 {
        source.push_str(&format!("export function leaf{i}() {{ return {i}; }}\n"));
    }
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("src/hub.ts", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "call" },
        "steps": [{ "op": "enclosing_decl" }, { "op": "callees" }],
        "limit": 500,
        "result_detail": "full"
    }))
    .expect("fanout query");

    let cap = 4096;
    let budget = brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::new(cap, None);
    let limits = CodeQueryExecutionLimits {
        max_pipeline_bytes: cap,
        ..CodeQueryExecutionLimits::default()
    };
    let scope = CodeQueryExecutionScope::whole_workspace()
        .with_execution_memory_budget(Arc::clone(&budget));
    let unit = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
        ),
        Some(&workspace),
        &query,
        limits,
        None,
        scope,
    );
    assert!(unit.truncated, "tight byte budget must truncate expansion");
    assert!(
        unit.diagnostics
            .iter()
            .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted),
        "must emit ExecutionMemoryBudgetExhausted, got {:?}",
        unit.diagnostics
    );
    assert!(
        unit.budgeted_work.peak_tracked_bytes > 0 && unit.budgeted_work.peak_tracked_bytes <= cap,
        "peak_tracked_bytes={} must be in 1..={cap}",
        unit.budgeted_work.peak_tracked_bytes
    );
    drop(unit);
    assert_eq!(
        budget.local_live_bytes(),
        0,
        "all tracked bytes must be released after UnitExecutionResult drops"
    );
}

#[test]
fn memory_budget_streaming_render_preserves_prefix() {
    let mut source = String::new();
    for i in 0..40 {
        source.push_str(&format!("export function fn_{i}() {{ return {i}; }}\n"));
    }
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("src/many.ts", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = function_query();

    // First run uncapped to measure a budget that fits seeds + a few rendered rows.
    let uncapped = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
        ),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert!(!uncapped.truncated);
    assert_eq!(uncapped.rows.len(), 40);

    let cap = (uncapped.budgeted_work.peak_tracked_bytes / 2).max(2048);
    let budget = brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::new(cap, None);
    let limits = CodeQueryExecutionLimits {
        max_pipeline_bytes: cap,
        ..CodeQueryExecutionLimits::default()
    };
    let scope = CodeQueryExecutionScope::whole_workspace()
        .with_execution_memory_budget(Arc::clone(&budget));
    let cut = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
        ),
        Some(&workspace),
        &query,
        limits,
        None,
        scope,
    );
    assert!(cut.truncated);
    assert!(cut.rows.len() < 40);
    assert!(
        cut.diagnostics
            .iter()
            .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted)
    );
    drop(cut);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
fn memory_budget_except_right_exhaustion_clears_difference_rows() {
    let mut source = String::from("export function keep_me() { return 0; }\n");
    for i in 0..40 {
        source.push_str(&format!("export function excl_{i}() {{ return {i}; }}\n"));
    }
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("src/excl.ts", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "except": [
            { "match": { "kind": "function", "name": { "regex": "^keep_" } } },
            { "match": { "kind": "function", "name": { "regex": "^excl_" } } }
        ],
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("except query");

    let cap = 2048;
    let limits = CodeQueryExecutionLimits {
        max_pipeline_bytes: cap,
        ..CodeQueryExecutionLimits::default()
    };
    let unit = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
        ),
        Some(&workspace),
        &query,
        limits,
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert!(unit.truncated);
    assert!(
        unit.rows.is_empty(),
        "truncated exclusion branch must clear difference rows to prevent false findings"
    );
    assert!(
        unit.diagnostics
            .iter()
            .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted)
    );
}

#[test]
fn execute_code_query_unit_only_matches_semantic_unit_on_uncut_query() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = callers_query();
    let limits = CodeQueryExecutionLimits::default();
    let semantic = execute_code_query_semantic_unit_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
        ),
        Some(&workspace),
        &query,
        limits,
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let unit_only = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
        ),
        Some(&workspace),
        &query,
        limits,
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(unit_only.truncated, semantic.unit.truncated);
    assert_eq!(unit_only.completion, semantic.unit.completion);
    assert_eq!(unit_only.rows.len(), semantic.unit.rows.len());
    let sem_keys: Vec<_> = semantic.unit.rows.iter().map(|r| &r.key).collect();
    let only_keys: Vec<_> = unit_only.rows.iter().map(|r| &r.key).collect();
    assert_eq!(only_keys, sem_keys);
}

fn run_byte_budget_plan(
    workspace: &WorkspaceAnalyzer,
    query: &CodeQuery,
    cap: usize,
) -> (usize, usize, usize, usize, Vec<CodeQueryDiagnostic>) {
    let mut state = super::semantic_inventory_limits::retention_query_state(workspace);
    let budget = ExecutionMemoryBudget::new(cap, None);
    state.memory_budget = budget.clone();
    let plan = select_physical_plan(query, UnionExecutionStrategy::Sequential, 1, 0).unwrap();
    state.step_outputs = vec![0; plan.node_count()];
    let scope = AnalyzerQueryScope::with_semantic_model_input(
        state.analyzer,
        SemanticModelInput::capture(state.analyzer),
    );
    let mut diagnostics = Vec::new();
    let result = execute_plan(
        &plan,
        scope.token(),
        plan.root(),
        &mut state,
        CodeQueryExecutionLimits {
            max_pipeline_bytes: cap,
            ..CodeQueryExecutionLimits::default()
        },
        None,
        &mut diagnostics,
        &mut None,
    );
    let row_count = result.rows.len();
    let tracked: usize = result.rows.iter().map(|row| row.tracked_bytes).sum();
    assert_eq!(result.reservation.bytes(), tracked);
    let cached = state
        .seed_cache
        .read(&memo_attribution(state.analyzer), |cache| {
            cache
                .values()
                .map(|cached| cached._reservation.bytes())
                .sum::<usize>()
        });
    assert!(budget.local_live_bytes() >= tracked + cached);
    if diagnostics.iter().any(is_pipeline_byte_refusal) {
        assert!(result.is_truncated());
        assert!(matches!(state.reuse, ReuseVerdict::ExecutionDependent(_)));
    }
    drop(result);
    assert!(budget.local_live_bytes() >= cached);
    state
        .seed_cache
        .read_mut(&memo_attribution(state.analyzer), HashMap::clear);
    assert_eq!(budget.local_live_bytes(), 0);
    let peak = budget.local_peak_bytes();
    assert!(peak <= cap);
    (
        row_count,
        peak,
        state.budget.scanned_files,
        state.budget.pipeline_rows,
        diagnostics,
    )
}

fn assert_step_cuts_at_byte_ceiling(
    workspace: &WorkspaceAnalyzer,
    input: &CodeQuery,
    output: &CodeQuery,
    stage: &str,
) {
    let (input_rows, _, _, _, _) = run_byte_budget_plan(workspace, input, usize::MAX);
    let (output_rows, mut complete_cap, _, _, output_diagnostics) =
        run_byte_budget_plan(workspace, output, usize::MAX);
    assert!(output_rows > 1, "{output_diagnostics:?}");
    let mut cut_cap = 0;
    // The high-water mark can include an evictable seed copy. Find the
    // largest insufficient grant without relying on that optional peak.
    while complete_cap - cut_cap > 1 {
        let cap = cut_cap + (complete_cap - cut_cap) / 2;
        let (_, _, _, _, diagnostics) = run_byte_budget_plan(workspace, output, cap);
        if diagnostics.iter().any(is_pipeline_byte_refusal) {
            cut_cap = cap;
        } else {
            complete_cap = cap;
        }
    }
    let (retained_input, _, _, _, diagnostics) = run_byte_budget_plan(workspace, input, cut_cap);
    assert_eq!(retained_input, input_rows, "{diagnostics:?}");
    assert!(
        !diagnostics.iter().any(is_pipeline_byte_refusal),
        "{diagnostics:?}"
    );
    let (cut_rows, _, _, _, diagnostics) = run_byte_budget_plan(workspace, output, cut_cap);
    assert!(cut_rows > 0 && cut_rows < output_rows, "{diagnostics:?}");
    assert!(
        diagnostics
            .iter()
            .filter(|diagnostic| is_pipeline_byte_refusal(diagnostic))
            .any(|diagnostic| {
                diagnostic
                    .exhausted_roots
                    .iter()
                    .any(|root| root.stage.as_deref() == Some(stage))
            }),
        "expected byte cutoff at {stage}: {diagnostics:?}"
    );
}

#[test]
#[hardwon(
    "#15244: configuration_code built all Cartesian rows and dedup keys before charging them"
)]
fn memory_budget_stops_configuration_join_during_output_insertion() {
    let source = (0..12)
        .map(|i| format!("fn target_{i}() {{}}\n"))
        .collect::<String>();
    let project = InlineTestProject::with_language(Language::Rust)
        .file("app.rs", source)
        .file("config.json", r#"{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6}"#)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace);
    let query = CodeQuery::from_sexp(r#"(correlate
        :relation (configuration-code :match same-project)
        :code (where "app.rs" (enclosing-decl (language rust (function))))
        :configuration (where "config.json" (configuration-facts :format json :node-kind scalar)))"#)
        .unwrap();
    let (all, peak, _, all_attempts, _) = run_byte_budget_plan(&workspace, &query, usize::MAX);
    assert_eq!(all, 72);
    let (retained, _, _, attempts, diagnostics) =
        run_byte_budget_plan(&workspace, &query, peak / 2);
    assert!(retained > 0 && retained < all, "{diagnostics:?}");
    assert!(
        attempts < all_attempts,
        "attempted {attempts} of {all_attempts} rows"
    );
    assert!(
        diagnostics
            .iter()
            .filter(|d| is_pipeline_byte_refusal(d))
            .any(|d| {
                d.exhausted_roots
                    .iter()
                    .any(|root| root.stage.as_deref() == Some("configuration_join"))
            }),
        "{diagnostics:?}"
    );
}

#[test]
#[hardwon("#15244: prepared reachability sources owned native rows after dropping their charge")]
fn memory_budget_keeps_prepared_reachability_rows_charged_until_drop() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("app.rs", "fn entry() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query = CodeQuery::from_sexp("(enclosing-decl (language rust (function)))").unwrap();
    let limits = CodeQueryExecutionLimits::default();
    let memory = ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None);
    let product = execute_call_reachability_source(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files)
            .with_execution_memory_budget(memory.clone()),
    );
    assert_eq!(product.result.completion, CodeQueryCompletion::Complete);
    let mut prepared = CallReachabilityOperands::default();
    prepared.insert_source(&query.plan, product);
    let source = prepared.sources().values().next().unwrap();
    let (native, result) = (source.plan_execution(), &source.result);
    let charge = &native.reservation;
    assert_eq!(native.rows.len(), 1);
    assert!(charge.bytes() > 0);
    assert_eq!(charge.bytes(), native.rows[0].tracked_bytes);
    assert_eq!(
        memory.local_live_bytes(),
        charge.bytes()
            + result.memory_reservation.as_ref().unwrap().bytes()
            + native.rows[0].traces[0].seed.memory.owned.bytes()
            + native.rows[0].traces[0]
                .seed
                .memory
                .captures
                .as_ref()
                .unwrap()
                .bytes()
            + BudgetedArc::<PipelineTraceStepNode>::allocation_bytes(0)
            + BudgetedArc::<PipelineTraceStep>::allocation_bytes(
                memory_accounting::pipeline_trace_step_bytes(
                    native.rows[0].traces[0].last_step().unwrap()
                )
            )
    );
    drop(prepared);
    assert_eq!(memory.local_live_bytes(), 0);
}

#[test]
#[hardwon("#15244: call bindings and identical captures left live output rows uncharged")]
fn memory_budget_charges_call_bindings_and_identical_captures_outputs() {
    let source = format!(
        "def target(a, b):\n    return a + b\n\ndef caller():\n{}",
        "    target(1, 2)\n".repeat(32),
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("calls.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let input = CodeQuery::from_sexp("(call-shape (language python (call)))").unwrap();
    let output =
        CodeQuery::from_sexp("(call-bindings (call-shape (language python (call))))").unwrap();
    assert_step_cuts_at_byte_ceiling(&workspace, &input, &output, "call_bindings");

    let statements = (0..32)
        .map(|index| format!("int? x{index} = M(a) ?? M(a);\n"))
        .collect::<String>();
    let source = format!(
        "class C {{ int F(int a) {{ {statements} return a; }} int? M(int a) {{ return a; }} }}"
    );
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut query = json!({
        "match": {"kind": "binary_expression", "operator": {"text": {"regex": "^\\?\\?$"}},
            "left": {"each": {"kind": "identifier", "capture": "left"}},
            "right": {"each": {"kind": "identifier", "capture": "right"}}}
    });
    let input = CodeQuery::from_json(&query).unwrap();
    query["steps"] = json!([{"op": "identical_captures", "left": "left", "right": "right"}]);
    let output = CodeQuery::from_json(&query).unwrap();
    assert_step_cuts_at_byte_ceiling(&workspace, &input, &output, "identical_captures");
}

#[test]
#[hardwon("#15244: the set merge dropped the operand reservations before downstream expansion")]
fn memory_budget_holds_union_rows_through_downstream_step() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut query = json!({
        "union": [
            { "match": { "kind": "function", "name": { "regex": "^target" } } },
            { "match": { "kind": "function", "name": { "regex": "^caller" } } }
        ]
    });
    let input = CodeQuery::from_json(&query).unwrap();
    query["steps"] = json!([{"op": "enclosing_decl"}]);
    let output = CodeQuery::from_json(&query).unwrap();
    assert_step_cuts_at_byte_ceiling(&workspace, &input, &output, "pipeline_step");
}

#[test]
#[hardwon("#15244: the seed scan materialized every file's matches before reserving bytes")]
fn memory_budget_stops_broad_seed_scan_before_loading_remaining_files() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = function_query();
    let (all_rows, peak, all_files, _, _) = run_byte_budget_plan(&workspace, &query, usize::MAX);
    assert_eq!((all_rows, all_files), (16, 8));
    let (cut_rows, _, cut_files, _, diagnostics) =
        run_byte_budget_plan(&workspace, &query, peak / 4);
    assert!(cut_rows > 0 && cut_rows < all_rows, "{diagnostics:?}");
    assert!(
        cut_files < all_files,
        "scanned {cut_files} of {all_files} files"
    );
    assert!(
        diagnostics.iter().any(is_pipeline_byte_refusal),
        "{diagnostics:?}"
    );
}

#[test]
#[hardwon("#15244: independently budgeted seed-union leaves retained an uncharged merged result")]
fn memory_budget_seed_union_keeps_leaves_charged_and_reports_peak() {
    use brokk_bifrost_core::execution_memory_budget::RequestMemoryBudget;

    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "src/main.ts",
            (0..24)
                .map(|i| format!("export function target{i}() {{}}\n"))
                .collect::<String>(),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let query = overlapping_union_query();
    let run =
        |query: &CodeQuery, branch: &[usize], local, request: Option<Arc<RequestMemoryBudget>>| {
            let budget = ExecutionMemoryBudget::new(local, request);
            let unit = execute_code_query_unit(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                None,
                query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files_with_branch_path(&files, &files, branch)
                    .with_execution_memory_budget(budget.clone()),
            );
            assert_eq!(
                unit.budgeted_work.peak_tracked_bytes,
                budget.local_peak_bytes()
            );
            assert_eq!(
                unit.memory_reservation.as_ref().unwrap().bytes(),
                budget.local_live_bytes()
            );
            (unit, budget)
        };
    // A one-leaf grant is ample for each leaf in isolation, but the second
    // execution also has to fit alongside the first leaf's product.
    let mut cap = 0;
    for (plan, branch_path, _) in
        crate::query::PlanPartitioning::union_leaf_plans(&query.plan).unwrap()
    {
        let leaf = CodeQuery {
            plan,
            ..query.clone()
        };
        let (single, single_budget) = run(&leaf, &branch_path, usize::MAX, None);
        assert_eq!(single.rows.len(), 24);
        cap = cap.max(single_budget.local_peak_bytes());
    }
    let (full, full_budget) = run(&query, &[], usize::MAX, None);
    assert_eq!(full.rows.len(), 48);
    assert!(full_budget.local_peak_bytes() > cap);
    assert!(full_budget.local_live_bytes() >= full.rows.iter().map(estimated_unit_row_bytes).sum());
    drop(full);
    assert_eq!(full_budget.local_live_bytes(), 0);

    let request = RequestMemoryBudget::new(cap);
    let (cut, cut_budget) = run(&query, &[], usize::MAX, Some(request.clone()));
    assert!(cut.truncated);
    assert!((24..48).contains(&cut.rows.len()), "{:?}", cut.diagnostics);
    assert!(cut.diagnostics.iter().any(is_pipeline_byte_refusal));
    assert!(cut_budget.local_peak_bytes() <= cap);
    drop(cut);
    assert_eq!(request.live_bytes(), 0);
}

#[test]
#[hardwon("#15244: set capture dropped live operand charges before the continuation")]
fn memory_budget_captured_prefix_survives_continuation_without_recharging() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = plan_seed_files(
        &function_query().plan,
        &workspace.analyzer().analyzed_files(),
    );
    let query = CodeQuery::from_json(&json!({
        "intersect": [
            {"match": {"kind": "function"}},
            {"match": {"kind": "function", "name": {"regex": "^target"}}}
        ]
    }))
    .unwrap();
    let limits = CodeQueryExecutionLimits::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |budget: Arc<ExecutionMemoryBudget>| {
        let mut prefixes = Vec::new();
        let mut previous = 0;
        for file in &files {
            let prefix = execute_intersect_prefix(
                workspace.analyzer(),
                &flow,
                Some(&workspace),
                &query,
                limits,
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files)
                    .with_execution_memory_budget(budget.clone()),
            );
            assert_eq!(prefix.completion, CodeQueryCompletion::Complete);
            assert_eq!(prefix.operand_row_counts().sum::<usize>(), 3);
            assert!(budget.local_live_bytes() > previous);
            previous = budget.local_live_bytes();
            prefixes.push(prefix);
        }
        let result = continue_selector_intersect_prefix(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            &files,
            prefixes,
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(budget.clone()),
        );
        assert_eq!(
            result.completion,
            CodeQueryCompletion::Complete,
            "{:?}",
            result.diagnostics
        );
        let merged = result.into_merged_rows(&query);
        assert_eq!(merged.items.len(), 8);
        assert!(budget.local_live_bytes() > 0);
        drop(merged);
        assert_eq!(budget.local_live_bytes(), 0);
        budget.local_peak_bytes()
    };
    let peak = run(ExecutionMemoryBudget::unlimited());
    assert_eq!(run(ExecutionMemoryBudget::new(peak, None)), peak);
}

#[test]
#[hardwon("#15244: the seed memo retained an uncharged copy after the pipeline drained")]
fn memory_budget_seed_cache_keeps_charge_or_skips_tight_copy() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("src/one.ts", "export function target() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = function_query();
    let run = |cap| {
        let budget = ExecutionMemoryBudget::new(cap, None);
        let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
        state.memory_budget = budget.clone();
        let mut diagnostics = Vec::new();
        let execution = execute_seed(
            query.seed().unwrap(),
            None,
            &mut state,
            CodeQueryExecutionLimits::default(),
            &mut diagnostics,
        );
        assert!(!execution.is_truncated(), "{diagnostics:?}");
        assert_eq!(execution.rows.len(), 1);
        let returned_bytes = execution.rows[0].tracked_bytes;
        drop(execution);
        let cached = state
            .seed_cache
            .read(&memo_attribution(state.analyzer), |cache| {
                cache
                    .values()
                    .flat_map(|entry| &entry.rows)
                    .map(|row| row.tracked_bytes)
                    .sum::<usize>()
            });
        let retained_bytes = budget.local_live_bytes();
        drop(state);
        assert_eq!(budget.local_live_bytes(), 0);
        (returned_bytes, cached, retained_bytes)
    };
    let (returned_bytes, cache_bytes, total) = run(usize::MAX);
    assert_eq!(cache_bytes, returned_bytes);
    assert!(total > returned_bytes);
    assert_eq!(run(total + returned_bytes - 1), (returned_bytes, 0, 0));
}

#[test]
#[hardwon("#15244: a grant that admitted the seed copy could later fail a pipeline step")]
fn downstream_pressure_evicts_seed_memo_at_the_larger_grant() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("src/one.ts", "export function target() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = function_query();
    let seed = query.seed().unwrap();
    let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
    let ready = execute_seed(
        seed,
        None,
        &mut state,
        CodeQueryExecutionLimits::default(),
        &mut Vec::new(),
    );
    assert_eq!(ready.rows.len(), 1);
    let memo_threshold = state.memory_budget.local_live_bytes();
    // The filter's owned predicate leaves enough room only after the memo's
    // thin clone is reclaimed.
    let step = QueryStep::Project(vec![QueryRowProjectionColumn {
        source: "id".into(),
        name: "identity".into(),
    }]);
    let value = pipeline_trace_value(&ready.rows[0].value).unwrap();
    let trace_growth = BudgetedArc::<PipelineTraceStep>::allocation_bytes(
        memory_accounting::pipeline_trace_step_bytes_with_op(
            memory_accounting::query_step_heap_bytes(&step),
            &value,
            None,
        ),
    ) + BudgetedArc::<PipelineTraceStepNode>::allocation_bytes(0)
        + memory_accounting::pipeline_row_projection_bytes(&[QueryRowProjectionColumn {
            source: "id".into(),
            name: "identity".into(),
        }]);
    let exact_output_cap = memo_threshold - ready.rows[0].tracked_bytes + trace_growth;

    for cap in [exact_output_cap, exact_output_cap + 1] {
        let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
        state.memory_budget = ExecutionMemoryBudget::new(cap, None);
        let limits = CodeQueryExecutionLimits {
            max_pipeline_bytes: cap,
            ..CodeQueryExecutionLimits::default()
        };
        let scope = AnalyzerQueryScope::with_semantic_model_input(
            state.analyzer,
            SemanticModelInput::capture(state.analyzer),
        );
        let mut diagnostics = Vec::new();
        let input = execute_seed(seed, None, &mut state, limits, &mut diagnostics);
        assert_eq!(input.rows.len(), 1);
        assert_eq!(state.seed_cache.account(HashMap::len), 1);
        let output = apply_plan_step(
            &step,
            false,
            false,
            PythonReceiverDemand::Full,
            None,
            scope.token(),
            None,
            &[],
            true,
            input.rows,
            false,
            input.reservation,
            &mut state,
            limits,
            StepOutputCap::PipelineRows,
            &mut diagnostics,
            None,
            None,
        );
        assert!(!output.is_truncated(), "{diagnostics:?}");
        assert_eq!(output.rows.len(), 1);
        assert_eq!(state.seed_cache.account(HashMap::len), 0);
        assert_eq!(
            state.memory_budget.local_live_bytes(),
            cap.min(exact_output_cap)
        );
    }
}

#[test]
#[hardwon(
    "#15244: one-to-one pipeline expansion charged already-consumed inputs until the step ended"
)]
fn one_to_one_expansion_releases_consumed_rows() {
    let mut project = InlineTestProject::with_language(Language::TypeScript);
    for index in 0..8 {
        project = project.file(
            format!("src/file{index}.ts"),
            format!("export function target{index}() {{}}\n"),
        );
    }
    let project = project.build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = function_query();
    let run = |cap| {
        let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
        state.memory_budget = ExecutionMemoryBudget::new(cap, None);
        let limits = CodeQueryExecutionLimits {
            max_pipeline_bytes: cap,
            ..CodeQueryExecutionLimits::default()
        };
        let scope = AnalyzerQueryScope::with_semantic_model_input(
            state.analyzer,
            SemanticModelInput::capture(state.analyzer),
        );
        let mut diagnostics = Vec::new();
        let input = execute_seed(
            query.seed().unwrap(),
            None,
            &mut state,
            limits,
            &mut diagnostics,
        );
        assert_eq!(input.rows.len(), 8, "{diagnostics:?}");
        state.evict_seed_cache();
        let input_bytes = state.memory_budget.local_live_bytes();
        let input_reservation_bytes = input.reservation.bytes();
        let output = apply_plan_step(
            &QueryStep::FileOf,
            false,
            false,
            PythonReceiverDemand::Full,
            None,
            scope.token(),
            None,
            &[],
            true,
            input.rows,
            false,
            input.reservation,
            &mut state,
            limits,
            StepOutputCap::PipelineRows,
            &mut diagnostics,
            None,
            None,
        );
        assert!(!output.is_truncated(), "{diagnostics:?}");
        assert_eq!(output.rows.len(), 8);
        let output_bytes = state.memory_budget.local_live_bytes();
        let keys: usize = output
            .rows
            .iter()
            .map(|row| {
                assert!(matches!(row.value, PipelineValue::File(_)));
                super::super::memory_accounting::pipeline_key_bytes(&row.value.key())
            })
            .sum();
        (
            input_bytes,
            input_reservation_bytes,
            output_bytes,
            state.memory_budget.local_peak_bytes(),
            keys,
        )
    };
    let (input, input_reservation, output, peak, keys) = run(usize::MAX);
    // FileOf holds its dedup index until the step returns, charging each
    // distinct output key including its absolute project root. Holding every
    // consumed input row reservation until the last insertion would peak at
    // exactly output + input_reservation + keys. This strict bound proves
    // per-row release with a margin independent of the temp-dir path.
    assert!(peak < output + input_reservation + keys);
    assert_eq!(run(peak), (input, input_reservation, output, peak, keys));
}

#[test]
#[hardwon("d88e50e1519a+ef2cf841388f+c78dc640e43b: dropped call rows kept their input charge")]
fn dropped_call_sites_release_input_charge_before_valid_sites() {
    struct CaptureRows;
    impl QueryRowsFinalizer for CaptureRows {
        type Output = Vec<PipelineRow>;
        fn unexecuted(self, result: DetailedCodeQueryResult) -> Self::Output {
            panic!("fixture did not execute: {result:?}")
        }
        fn finish(
            self,
            rows: ExecutedQueryRows<'_>,
            _: QueryFinalizationContext<'_, '_>,
        ) -> Self::Output {
            rows.execution.rows
        }
    }
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", "function target(value: number) { return value; }\nfunction run() { target(1); target(2); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp("(call-sites-from (enclosing-decl (function :name \"run\")))")
        .unwrap();
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let original = execute_query_rows_with_finalizer(
        workspace.analyzer(),
        scope.token(),
        None,
        Some(&workspace),
        Some((&flow).into()),
        None,
        0,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        eager_structural_access_mode(),
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        None,
        None,
        CodeQueryExecutionScope::whole_workspace(),
        None,
        None,
        EdgeTraversalCache::default(),
        OwnerProofEligibility::QueryResult,
        CaptureRows,
    );
    assert_eq!(original.len(), 2);
    let input_query = CodeQuery::from_sexp("(call-input :parameter-index 0 (call-sites-from (enclosing-decl (function :name \"run\"))))").unwrap();
    for mode in 0..3 {
        let mut fixture = original.clone();
        let PipelineValue::CallSite(site) = &mut fixture[0].value else {
            panic!("call site")
        };
        let step = if mode == 0 {
            site.8 = CallerRevision::Missing;
            QueryStep::CallShape
        } else {
            site.6 = Some(CallSiteTargetEvidence {
                static_proof: None,
                target_id: None,
                target_fq_name: None,
                boundary_kind: Some(if mode == 1 { "unresolved" } else { "external" }),
                proof: "unknown",
                completeness: "partial",
                coverage: "open",
                reason: None,
            });
            input_query.plan.steps.last().unwrap().clone()
        };
        // A large real projection makes the skipped row's reservation the
        // difference between admitting and refusing the following output.
        fixture[0].row_projection = vec![QueryRowProjectionColumn {
            source: "id".into(),
            name: "x".repeat(256 * 1024),
        }];
        fixture[0].tracked_bytes +=
            memory_accounting::pipeline_row_projection_bytes(&fixture[0].row_projection);
        let run = |cap| {
            let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
            let memory = ExecutionMemoryBudget::new(cap, None);
            state.memory_budget = memory.clone();
            let (mut bound, reservation) =
                super::super::units::bind_pipeline_rows_to_budget(&[fixture.clone()], &memory)
                    .unwrap();
            let before = memory.local_live_bytes();
            let scope = AnalyzerQueryScope::with_semantic_model_input(
                state.analyzer,
                SemanticModelInput::capture(state.analyzer),
            );
            let mut diagnostics = Vec::new();
            let output = apply_plan_step(
                &step,
                false,
                false,
                PythonReceiverDemand::Full,
                None,
                scope.token(),
                None,
                &[],
                true,
                bound.pop().unwrap(),
                false,
                reservation,
                &mut state,
                CodeQueryExecutionLimits {
                    max_pipeline_bytes: cap,
                    ..Default::default()
                },
                StepOutputCap::PipelineRows,
                &mut diagnostics,
                None,
                None,
            );
            assert!(!output.is_truncated(), "mode={mode}, {diagnostics:?}");
            assert_eq!(output.rows.len(), 1, "mode={mode}, {diagnostics:?}");
            (before, memory.local_peak_bytes())
        };
        let (input_bytes, peak) = run(usize::MAX);
        assert!(input_bytes >= 256 * 1024);
        assert_eq!(
            peak, input_bytes,
            "mode={mode}: consumed input must fund the next output"
        );
        run(input_bytes);
    }
}

#[test]
#[hardwon("#15244: retained filter steps omitted the owned in-list strings from every trace")]
fn filter_in_list_charges_each_distinct_retained_step() {
    use crate::query::{
        QueryRowLiteral, QueryRowPredicate, QueryRowPredicateOp, QueryRowPredicateOperand,
    };

    let path = "src/functions.ts";
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(path, "export function one() {}\nexport function two() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = function_query();
    let alternatives = ["one", "two"]
        .map(|name| QueryRowLiteral::String(name.into()))
        .into_iter()
        .chain((0..62).map(|index| {
            let mut name = index.to_string();
            name.insert_str(0, "xx");
            name.push_str(&"x".repeat(1024 - name.len()));
            QueryRowLiteral::String(name.into_boxed_str().into_string())
        }))
        .collect::<Vec<_>>();
    let op_bytes = size_of::<QueryRowPredicate>()
        + "name".len()
        + alternatives.capacity() * size_of::<QueryRowLiteral>()
        + "one".len()
        + "two".len()
        + 62 * 1024;
    let step = QueryStep::Filter(vec![QueryRowPredicate {
        field: "name".into(),
        op: QueryRowPredicateOp::In,
        operand: QueryRowPredicateOperand::Set(alternatives),
    }]);
    assert_eq!(memory_accounting::query_step_heap_bytes(&step), op_bytes);

    let step_allocation =
        BudgetedArc::<PipelineTraceStep>::allocation_bytes(size_of::<QueryStep>() + op_bytes)
            + BudgetedArc::<PipelineTraceStepNode>::allocation_bytes(0);
    let mut initial_state = super::semantic_inventory_limits::retention_query_state(&workspace);
    let input = execute_seed(
        query.seed().unwrap(),
        None,
        &mut initial_state,
        CodeQueryExecutionLimits::default(),
        &mut Vec::new(),
    );
    assert_eq!(input.rows.len(), 2);
    initial_state.evict_seed_cache();
    let admitted_bytes = initial_state.memory_budget.local_live_bytes() + 2 * step_allocation;
    for (cap, expected_rows) in [(admitted_bytes - 1, 1), (admitted_bytes, 2)] {
        let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
        state.memory_budget = ExecutionMemoryBudget::new(cap, None);
        let input = execute_seed(
            query.seed().unwrap(),
            None,
            &mut state,
            CodeQueryExecutionLimits::default(),
            &mut Vec::new(),
        );
        state.evict_seed_cache();
        let scope = AnalyzerQueryScope::with_semantic_model_input(
            state.analyzer,
            SemanticModelInput::capture(state.analyzer),
        );
        let mut diagnostics = Vec::new();
        let output = apply_plan_step(
            &step,
            false,
            false,
            PythonReceiverDemand::Full,
            None,
            scope.token(),
            None,
            &[],
            true,
            input.rows,
            false,
            input.reservation,
            &mut state,
            CodeQueryExecutionLimits {
                max_pipeline_bytes: cap,
                ..Default::default()
            },
            StepOutputCap::PipelineRows,
            &mut diagnostics,
            None,
            None,
        );
        assert_eq!(output.rows.len(), expected_rows, "{diagnostics:?}");
        assert_eq!(output.is_truncated(), expected_rows == 1);
        assert_eq!(
            diagnostics.iter().any(is_pipeline_byte_refusal),
            expected_rows == 1
        );
        for row in &output.rows {
            assert_eq!(row.traces[0].last_step().unwrap().op.as_ref(), &step);
            assert_eq!(row.traces[0].tracked_bytes, size_of::<PipelineTrace>());
        }
        let seeds = output
            .rows
            .iter()
            .map(|row| {
                let seed = &row.traces[0].seed;
                seed.memory.owned.bytes() + seed.memory.captures.as_ref().unwrap().bytes()
            })
            .sum::<usize>();
        assert_eq!(
            state.memory_budget.local_live_bytes(),
            output.reservation.bytes() + seeds + expected_rows * step_allocation
        );
    }
}

fn control_relation_fanout_fixture() -> (BuiltInlineTestProject, CodeQuery) {
    let source = format!(
        "package sample\nfunc anchor() {{}}\nfunc run(x int) int {{\n  anchor()\n{}  return x\n}}",
        "  x = x + 1\n".repeat(12)
    );
    let project = InlineTestProject::with_language(Language::Go)
        .file("control.go", source)
        .build();
    let branches = ["(call :name \"anchor\")"; MAX_PROVENANCE_TRACES].join(" ");
    let mut query = CodeQuery::from_sexp(&format!(
        "(language go (control-relations :relation [reaches] (procedure-of (union {branches}))))"
    ))
    .unwrap();
    query.limit = 10_000;
    (project, query)
}

fn fanout_rss_bytes() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let rss = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    Some(rss.split_whitespace().next()?.parse::<usize>().ok()? * 1024)
}

fn control_relation_fanout_rows(
    workspace: &WorkspaceAnalyzer,
    query: &CodeQuery,
    cap: usize,
) -> UnitExecutionResult {
    let budget = ExecutionMemoryBudget::new(cap, None);
    execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
        ),
        Some(workspace),
        query,
        CodeQueryExecutionLimits {
            max_pipeline_bytes: cap,
            ..Default::default()
        },
        None,
        CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(budget),
    )
}

#[test]
#[hardwon(
    "#15244: a reaches expansion multiplied each of 16 procedure prefixes by every relation row"
)]
fn control_relation_fanout_shares_prefix_and_preserves_unit_rows() {
    let (project, query) = control_relation_fanout_fixture();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cap = 32 * 1024 * 1024;

    let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
    state.memory_budget = ExecutionMemoryBudget::new(cap, None);
    let native_rss_before = fanout_rss_bytes();
    let execution = super::semantic_inventory_limits::run_retention_plan(&query, &mut state);
    let native_rss_delta = native_rss_before
        .zip(fanout_rss_bytes())
        .map(|(before, after)| after.saturating_sub(before));
    let row_count = execution.rows.len();
    let peak = state.memory_budget.local_peak_bytes();
    let rss_ratio = native_rss_delta
        .filter(|delta| *delta != 0)
        .map(|delta| peak as f64 / delta as f64);
    assert!(
        row_count > 2000,
        "expected thousands of distinct control relations, got {row_count}"
    );
    assert!(peak < 24 * 1024 * 1024, "native peak {peak}");
    eprintln!(
        "native rows={row_count} peak_tracked_bytes={peak} bytes/row={} VmRSS_delta={native_rss_delta:?} tracked/RSS={rss_ratio:?}",
        peak / row_count
    );

    for row in execution.rows.iter().take(2) {
        let PipelineValue::ControlRelation(relation) = &row.value else {
            panic!("expected a relation")
        };
        assert_eq!(row.traces.len(), MAX_PROVENANCE_TRACES);
        for trace in &row.traces {
            let PipelineTraceValue::ControlRelation(traced) = &trace.last_step().unwrap().value
            else {
                panic!("expected a relation trace")
            };
            assert!(std::ptr::eq(relation.as_ref(), traced.as_ref()));
        }
    }
    let first_prefix = execution.rows[0].traces[0]
        .steps
        .as_ref()
        .unwrap()
        .parent
        .as_ref()
        .unwrap();
    let second_prefix = execution.rows[1].traces[0]
        .steps
        .as_ref()
        .unwrap()
        .parent
        .as_ref()
        .unwrap();
    assert!(std::ptr::eq(first_prefix.as_ref(), second_prefix.as_ref()));
    drop(execution);
    drop(state);

    // Finalized rows own their serialized provenance, so their grant is
    // separate from the tighter native allocation check above.
    let tight = control_relation_fanout_rows(&workspace, &query, 512 * 1024 * 1024);
    assert!(!tight.truncated, "{:?}", tight.diagnostics);
    assert_eq!(tight.rows.len(), row_count);
    assert!(
        tight
            .rows
            .iter()
            .all(|row| row.evidence.provenance.len() == MAX_PROVENANCE_TRACES)
    );
    let rendered_peak = tight.budgeted_work.peak_tracked_bytes;
    let tight_bytes = serde_json::to_vec(&tight.rows).unwrap();
    drop(tight);

    let wide = control_relation_fanout_rows(&workspace, &query, usize::MAX);
    assert_eq!(wide.rows.len(), row_count);
    assert!(!wide.truncated, "{:?}", wide.diagnostics);
    assert!(
        tight_bytes == serde_json::to_vec(&wide.rows).unwrap(),
        "the memory grant changed rendered UnitRows"
    );
    let digest = Sha256::digest(&tight_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    eprintln!(
        "UnitRow peak_tracked_bytes={} encoded_bytes={} sha256={digest}",
        rendered_peak,
        tight_bytes.len()
    );
}

#[test]
#[hardwon(
    "#15244: seed rows and the seed memo could release a seed payload while downstream provenance held it"
)]
fn seed_memo_hit_and_eviction_keep_live_shared_seed_charged() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("src/one.ts", "export function target() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
    let budget = Arc::clone(&state.memory_budget);
    let query = function_query();
    let seed = query.seed().unwrap();
    let mut diagnostics = Vec::new();
    let first = execute_seed(
        seed,
        None,
        &mut state,
        CodeQueryExecutionLimits::default(),
        &mut diagnostics,
    );
    let thin_bytes = first.rows[0].tracked_bytes;
    let seed_bytes = budget.local_live_bytes() - 2 * thin_bytes;
    assert!(seed_bytes > 0);
    assert_eq!(state.seed_cache.account(HashMap::len), 1);

    let hit = execute_seed(
        seed,
        None,
        &mut state,
        CodeQueryExecutionLimits::default(),
        &mut diagnostics,
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert!(Arc::ptr_eq(
        &first.rows[0].traces[0].seed,
        &hit.rows[0].traces[0].seed
    ));
    assert_eq!(budget.local_live_bytes(), seed_bytes + 3 * thin_bytes);
    let downstream_trace = hit.rows[0].traces[0].clone();
    drop(first);
    state.evict_seed_cache();
    assert_eq!(budget.local_live_bytes(), seed_bytes + thin_bytes);
    drop(hit);
    assert_eq!(budget.local_live_bytes(), seed_bytes);
    drop(downstream_trace);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
fn bind_pipeline_rows_to_budget_admits_semantic_intermediate_provenance() {
    let project = InlineTestProject::with_language(Language::Rust)
        .with_git()
        .file(
            "src/lib.rs",
            "pub fn helper() {}\npub fn entry() { helper(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    let query = CodeQuery::from_sexp(
        "(result-detail full (occurrence-target (occurrences-in :class reference :role callee_position (file-of (procedure-of (language rust (call)))))))",
    )
    .expect("semantic-intermediate declaration query");
    let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
    let source_budget = Arc::clone(&state.memory_budget);
    let execution = super::semantic_inventory_limits::run_retention_plan(&query, &mut state);
    assert!(!execution.rows.is_empty());
    assert!(
        execution
            .rows
            .iter()
            .flat_map(|row| row.traces.iter().flat_map(PipelineTrace::collect_steps))
            .any(|step| matches!(step.value, PipelineTraceValue::Semantic(_))),
        "fixture must retain a Semantic trace snapshot"
    );

    let consumer_budget = ExecutionMemoryBudget::new(64 * 1024 * 1024, None);
    let (bound, reservation) = crate::structural::search::units::bind_pipeline_rows_to_budget(
        std::slice::from_ref(&execution.rows),
        &consumer_budget,
    )
    .expect("rebind semantic intermediate provenance");
    assert_eq!(bound[0].len(), execution.rows.len());
    assert!(consumer_budget.local_live_bytes() > 0);

    let tiny_budget = ExecutionMemoryBudget::new(64, None);
    assert!(
        crate::structural::search::units::bind_pipeline_rows_to_budget(
            std::slice::from_ref(&execution.rows),
            &tiny_budget,
        )
        .is_err(),
        "rebind must refuse when consumer budget cannot fit semantic provenance"
    );
    assert_eq!(tiny_budget.local_live_bytes(), 0);

    // Dropping the producer frees the producer budget while the consumer retains its own charges.
    drop(execution);
    drop(state);
    assert_eq!(source_budget.local_live_bytes(), 0);
    assert!(consumer_budget.local_live_bytes() > 0);

    drop(bound);
    drop(reservation);
    assert_eq!(consumer_budget.local_live_bytes(), 0);
}

#[test]
#[hardwon(
    "#15414: sparse reaches must finish under a row and byte grant that stops the full closure"
)]
fn reaches_demand_is_sparse_and_scope_independent() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            format!(
                "fn subject(mut value: i32) -> i32 {{\n{}value\n}}",
                "value += 1;\n".repeat(45)
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let mut query = CodeQuery::from_source(
        "(control-relations :relation [reaches] (procedure-of (language rust (function :name \"subject\"))))",
    ).unwrap();
    query.limit = 100_000;
    query.result_detail = CodeQueryResultDetail::Full;
    let run = |limits, scope| {
        execute_code_query_unit_only_in_scope(
            workspace.analyzer(),
            SemanticFlowResources::from_workspace_state(&flow),
            Some(&workspace),
            &query,
            limits,
            None,
            scope,
        )
    };
    let oracle = run(
        CodeQueryExecutionLimits::default(),
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(
        oracle.completion,
        CodeQueryCompletion::Complete,
        "{:?}",
        oracle.diagnostics
    );
    assert!(oracle.rows.len() > 400);
    let limits = CodeQueryExecutionLimits {
        max_pipeline_rows: 2048,
        // Cover the ~3.9 MiB Rust artifact construction peak and sparse state,
        // while remaining well below the ~133.6 MiB full closure.
        max_pipeline_bytes: 16 * 1024 * 1024,
        ..CodeQueryExecutionLimits::default()
    };
    let cut = run(limits, CodeQueryExecutionScope::whole_workspace());
    assert!(cut.truncated || cut.completion != CodeQueryCompletion::Complete);
    assert!(
        cut.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic.code,
                CodeQueryDiagnosticCode::PipelineBudgetExhausted
                    | CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
            )
        }),
        "{:?}",
        cut.diagnostics
    );

    let files = [project.file("src/lib.rs")];
    for chosen in [Some(0), Some(oracle.rows.len() - 1), None, Some(0)] {
        for sliced in [false, true] {
            let memory = ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None);
            let mut demand = ControlReachesDemand::new(true, Arc::clone(&memory)).unwrap();
            if let Some(index) = chosen {
                let row = &oracle.rows[index].item;
                for (target, field) in [(false, "source_id"), (true, "target_id")] {
                    let Some(CodeQueryRowScalarRef::StableId(id)) = row.field(field).unwrap()
                    else {
                        panic!("expected stable endpoint: {field}");
                    };
                    demand.insert(target, &row.path, id).unwrap();
                }
            }
            let mut scope = CodeQueryExecutionScope::whole_workspace();
            if sliced {
                scope = scope.restrict_seed_files(&files);
            }
            let narrowed = run(
                limits,
                scope
                    .with_execution_memory_budget(Arc::clone(&memory))
                    .with_control_reaches_demand(Some(Ok(Arc::new(demand)))),
            );
            assert_eq!(
                narrowed.completion,
                CodeQueryCompletion::Complete,
                "{:?}",
                narrowed.diagnostics
            );
            assert!(!narrowed.truncated);
            assert_eq!(narrowed.rows.len(), usize::from(chosen.is_some()));
            if let Some(index) = chosen {
                assert_eq!(narrowed.rows[0].item, oracle.rows[index].item);
            }
            assert!(
                narrowed.diagnostics.iter().all(
                    |diagnostic| diagnostic.code != CodeQueryDiagnosticCode::StepProducedNoRows
                )
            );
            assert!(narrowed.budgeted_work.peak_tracked_bytes < limits.max_pipeline_bytes);
            drop(narrowed);
            assert_eq!(memory.local_live_bytes(), 0);
        }
    }
    let replayed = run(
        CodeQueryExecutionLimits::default(),
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(replayed.rows.len(), oracle.rows.len());
    assert!(
        replayed
            .rows
            .iter()
            .zip(&oracle.rows)
            .all(|(left, right)| left.item == right.item)
    );
}

#[test]
#[hardwon("#15414: empty reaches demand still observes procedure-selection gaps")]
fn empty_reaches_demand_preserves_terminal_procedure_admission_diagnostics() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "main.py",
            "marker()\nclass C:\n    marker()\n    def method(self):\n        marker()\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let mut query = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "name": "marker" },
        "steps": [{ "op": "procedure_of" }]
    }))
    .unwrap();
    let closure = CodeQuery::from_source(
        "(control-relations :relation [reaches] (procedure-of (language python (function :name \"method\"))))",
    ).unwrap();
    query
        .plan
        .steps
        .push(closure.plan.steps.last().unwrap().clone());
    let run = |scope| {
        execute_code_query_unit_only_in_scope(
            workspace.analyzer(),
            SemanticFlowResources::from_workspace_state(&flow),
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            scope,
        )
    };
    let full = run(CodeQueryExecutionScope::whole_workspace());
    let memory = ExecutionMemoryBudget::unlimited();
    let empty = ControlReachesDemand::new(false, Arc::clone(&memory)).unwrap();
    let demanded = run(CodeQueryExecutionScope::whole_workspace()
        .with_execution_memory_budget(Arc::clone(&memory))
        .with_control_reaches_demand(Some(Ok(Arc::new(empty)))));
    assert!(demanded.rows.is_empty());
    assert_eq!(full.completion, demanded.completion);
    let codes = |unit: &UnitExecutionResult| {
        unit.diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code)
            .collect::<Vec<_>>()
    };
    assert!(codes(&full).contains(&CodeQueryDiagnosticCode::NoEnclosingProcedure));
    assert_eq!(codes(&demanded), codes(&full));
}

#[test]
#[hardwon(
    "#15414: empty endpoint demand must keep recovered-syntax coverage from the reaches seed"
)]
fn empty_reaches_demand_preserves_recovered_syntax_coverage() {
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "bad.kt",
            "fun f(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query = CodeQuery::from_source(
        "(control-relations :relation [reaches] (procedure-of (language kotlin (if))))",
    )
    .unwrap();
    let memory = ExecutionMemoryBudget::unlimited();
    let demand = ControlReachesDemand::new(false, Arc::clone(&memory)).unwrap();
    let result = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace()
            .with_execution_memory_budget(memory)
            .with_control_reaches_demand(Some(Ok(Arc::new(demand)))),
    );
    assert!(result.rows.is_empty());
    assert_eq!(
        result.completion,
        CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
        },
        "{:?}",
        result.diagnostics
    );
}

#[test]
#[hardwon("#16074: a warm shared call-target peek must do no workspace identity work")]
fn rust_call_sites_from_takes_a_warm_shared_call_target_without_identity_work() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::workspace_content_identity_calls_for_test;
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallBindingCache, CallTargetOutcomeCache, callee_binding_source_checks_for_test,
    };

    let source = "fn root() { local(); }\nfn local() {}\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let unit = analyzer
        .get_declarations(&file)
        .into_iter()
        .find(|unit| unit.fq_name() == "root")
        .expect("root declaration");
    let range = analyzer.ranges_of(&unit)[0];
    let declaration = DeclarationValue::new(unit, range);

    let run = |cache: &mut CallTraversalCache| {
        let _query_scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
        let mut diagnostics = Vec::new();
        relations::source_call_site_expansions(
            analyzer,
            &declaration,
            &CallSiteTraversalFilter::default(),
            cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            usize::MAX,
            None,
            &mut diagnostics,
            &mut Some(SemanticQueryContext::new(
                &workspace,
                None,
                CodeQuerySemanticLimits::default(),
            )),
            relations::SourceCallInventoryMode::Legacy,
            None,
        )
        .0
    };

    // Learn the exact callee range from a probe expansion.
    let mut probe_cache = CallTraversalCache::default();
    let probe =
        relations::with_callee_binding_reuse_disabled_for_test(true, || run(&mut probe_cache));
    let [row] = probe.as_slice() else {
        panic!("expected one ordinary call, got {}", probe.len());
    };
    let PipelineValue::CallSite(call) = &row.value else {
        panic!("expected a call site");
    };
    let callee_range = call.0.callee_range;

    // Admit and seed a shared prefetch through the old lookup path, then move
    // it onto the tested traversal cache so only the shared answer is warm.
    let shared = CallTargetOutcomeCache::for_policy_compilation(
        analyzer,
        ExecutionMemoryBudget::new(16 * 1024 * 1024, None),
    )
    .expect("workspace identity for the shared cache");
    let mut seed = CallBindingCache::default().with_shared_call_target_outcomes(Some(shared));
    seed.resolved_call_target(analyzer, &file, callee_range, None)
        .expect("seeded scalar call target");
    assert!(
        seed.has_completed_call_target(&file, callee_range),
        "the seed prefetch did not contain the callee"
    );
    let shared = seed
        .take_shared_call_targets_for_test()
        .expect("seeded shared prefetch");
    let mut cache = CallTraversalCache::default();
    cache
        .bindings
        .read_mut(&memo_attribution(analyzer), |bindings| {
            let local = std::mem::take(bindings);
            *bindings = local.with_shared_call_target_outcomes(Some(shared));
        });

    let before_identity = workspace_content_identity_calls_for_test();
    let before_source = callee_binding_source_checks_for_test();
    let warm = run(&mut cache);
    assert_eq!(
        before_identity,
        workspace_content_identity_calls_for_test(),
        "a shared call-target peek recomputed the workspace identity"
    );
    assert_eq!(
        before_source,
        callee_binding_source_checks_for_test(),
        "a warm shared call target consulted the carrier source check"
    );
    let [row] = warm.as_slice() else {
        panic!("expected one ordinary call, got {}", warm.len());
    };
    let PipelineValue::CallSite(call) = &row.value else {
        panic!("expected a call site");
    };
    assert_eq!(call.0.callee_range, callee_range);
    assert_eq!(
        call.6.as_ref().and_then(|evidence| evidence.static_proof),
        Some(StaticCallProof::DirectDeclaration),
        "the warm shared target lost the static proof"
    );
}

/// Phase 1's open and proven JavaScript branches, evaluated as an ordinary
/// per-file unit. The unfiltered relation gives the owner identity independent
/// of the receipt the filtered relation is meant to publish.
fn branch_owner_receipt_unit() -> (UnitExecutionResult, String) {
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file(
            "sample.js",
            "function identical(x) { if (x === 1) return 7; else return 7; }\n\
             function open(x) { if (x === 1) return () => x; else return () => x; }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let relations = CodeQuery::from_sexp(
        "(branch-relations :relation [identical-bodies] (language javascript (if)))",
    )
    .expect("branch relation query");
    let [all]: [UnitExecutionResult; 1] = units(&workspace, &relations, &files)
        .try_into()
        .expect("one relation unit");
    let open = all
        .rows
        .iter()
        .find(|row| {
            row.item.field("verdict").unwrap()
                == Some(CodeQueryRowScalarRef::ConstrainedEnum("open"))
        })
        .expect("an open relation");
    let Some(CodeQueryRowScalarRef::StableId(owner)) = open.item.field("owner_id").unwrap() else {
        panic!("open relation must identify its owner");
    };
    let owner = owner.to_owned();
    let filtered = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    )
    .expect("filtered relation query");
    let [unit]: [UnitExecutionResult; 1] = units(&workspace, &filtered, &files)
        .try_into()
        .expect("one filtered unit");
    (unit, owner)
}

fn encoded_owner_causes(wire: &mut serde_json::Value) -> &mut serde_json::Value {
    let gap = &mut wire["gap_receipt"]["receipt"]["gap"];
    if gap.get("files_with_causes").is_some() {
        &mut gap["files_with_causes"]["causes"]
    } else {
        &mut gap["unknown_with_causes"]
    }
}

#[test]
#[hardwon("#16204: pressure-degraded owner receipts must not enter the unit cache")]
fn owner_receipt_budget_refusals_block_publication_and_retry_precisely() {
    use crate::analyzer::read_ledger::ReadLedger;
    use crate::analyzer::semantic::SemanticArtifactLeaseSet;
    use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use brokk_bifrost_rql_api::engine::wrappers::execute_code_query_selector_unit;
    use brokk_bifrost_rql_api::structural::search::root_allotment::CodeQueryRootAllotment;

    let project = InlineTestProject::with_language(Language::JavaScript)
        .file(
            "sample.js",
            "function open(x) { if (x === 1) return () => x; else return () => x; }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    )
    .unwrap();
    let limits = CodeQueryExecutionLimits::default();

    for site in [
        OwnerProofPressureSite::Capture,
        OwnerProofPressureSite::SelectorCopy,
    ] {
        let memory = ExecutionMemoryBudget::new(16 * 1024 * 1024, None);
        let hits = std::rc::Rc::new(std::cell::Cell::new(0));
        let run = || {
            let scope = CodeQueryExecutionScope::for_seed_files(&files, &files)
                .with_execution_memory_budget(memory.clone());
            match site {
                OwnerProofPressureSite::Capture => {
                    let unit = execute_code_query_unit(
                        workspace.analyzer(),
                        &flow,
                        Some(&workspace),
                        &query,
                        limits,
                        None,
                        scope,
                    );
                    (unit, None)
                }
                OwnerProofPressureSite::SelectorCopy => {
                    let semantic = SemanticBudget::default();
                    let execution = SemanticExecutionBudget::new(usize::MAX);
                    let leases = SemanticArtifactLeaseSet::new(usize::MAX);
                    let result = execute_code_query_selector_unit(
                        &workspace,
                        &flow,
                        &query,
                        limits,
                        CodeQueryRootAllotment::from_execution_limits(&limits),
                        None,
                        &semantic,
                        &execution,
                        leases.snapshot(),
                        scope,
                    );
                    (result.unit, Some(result.detailed))
                }
            }
        };

        let ledger = Arc::new(ReadLedger::new());
        let read_scope = AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
        OWNER_PROOF_PRESSURE.with(|slot| {
            assert!(slot.borrow().is_none());
            *slot.borrow_mut() = Some(OwnerProofPressure {
                site,
                budget: memory.clone(),
                hits: hits.clone(),
            });
        });
        let (degraded, detailed) = run();
        OWNER_PROOF_PRESSURE.with(|slot| *slot.borrow_mut() = None);
        assert_eq!(hits.get(), 1, "{site:?}");
        assert!(!degraded.truncated, "{site:?}: {degraded:?}");
        assert!(degraded.gap_receipt.affected_branch_owners().is_none());
        let degraded_files = degraded.gap_receipt.file_paths().cloned();
        assert_eq!(
            degraded.reuse,
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
            "{site:?}: {degraded:?}"
        );
        if let Some(detailed) = &detailed {
            assert_eq!(detailed.reuse, degraded.reuse);
            assert!(detailed.gap_receipt.affected_branch_owners().is_none());
        }
        assert!(ledger.budget_dependences() > 0, "{site:?}");
        assert!(ledger.publishable_keys().is_none(), "{site:?}");
        drop(read_scope);
        drop(detailed);
        drop(degraded);
        assert_eq!(memory.local_live_bytes(), 0, "{site:?}");

        // The same workspace and query regain the proof when the pressure is
        // gone; the incomplete run above must not become a warm cache hit.
        let (retry, detailed) = run();
        assert!(!retry.truncated, "{site:?}: {retry:?}");
        assert!(
            retry.gap_receipt.affected_branch_owners().is_some(),
            "{site:?}: {retry:?}"
        );
        assert_eq!(retry.gap_receipt.file_paths(), degraded_files.as_ref());
        assert_eq!(retry.reuse, ReuseVerdict::Content, "{site:?}");
        if let Some(detailed) = &detailed {
            assert_eq!(detailed.reuse, ReuseVerdict::Content);
            assert!(detailed.gap_receipt.affected_branch_owners().is_some());
        }
    }
}

#[test]
#[hardwon("#16204: optional owner evidence must not displace a retained result")]
fn finalizers_retry_rows_after_discarding_owner_proof() {
    use crate::analyzer::read_ledger::ReadLedger;
    use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use brokk_bifrost_rql_api::engine::wrappers::execute_code_query_detailed_eager_index_workspace_in_scope;

    // Long portable paths make the real retained row larger than the one
    // owner reservation, so the negative case can still fail after release.
    // 32 segments are 800 bytes, 809 with `sample.js`, leaving room under the
    // 1024-byte macOS PATH_MAX for a `/private/var` temp root.
    let long_path = format!("{}sample.js", "directory_name0123456789/".repeat(32));
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file(
            &long_path,
            "function open(x) { if (x === 1) return () => x; else return () => x; }\n\
             function proven(x) { if (x === 1) return 7; else return 7; }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    )
    .unwrap();

    // Whole presentation, policy's unit-only path, and selector/unit
    // projection all have separate finalizers sharing this admission rule.
    for route in 0..4 {
        for recoverable in [true, false] {
            let memory = ExecutionMemoryBudget::new(16 * 1024 * 1024, None);
            let observed = std::rc::Rc::new(std::cell::Cell::new(None));
            let ledger = Arc::new(ReadLedger::new());
            let read_scope =
                AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
            OWNER_OUTPUT_PRESSURE.with(|slot| {
                assert!(slot.borrow().is_none());
                *slot.borrow_mut() = Some(OwnerOutputPressure {
                    budget: memory.clone(),
                    recoverable,
                    metadata: route == 3,
                    observed: observed.clone(),
                });
            });
            let scope = if route == 0 || route == 3 {
                CodeQueryExecutionScope::whole_workspace()
            } else {
                CodeQueryExecutionScope::for_seed_files(&files, &files)
            }
            .with_execution_memory_budget(memory.clone());
            let (rows, truncated, receipt, has_owners, reuse, budget_diagnostic) =
                if route == 0 || route == 3 {
                    let detailed = execute_code_query_detailed_eager_index_workspace_in_scope(
                        &workspace,
                        &flow,
                        &query,
                        CodeQueryExecutionLimits::default(),
                        None,
                        scope,
                    );
                    let budget_diagnostic = detailed
                        .result
                        .diagnostics
                        .semantic()
                        .iter()
                        .any(is_pipeline_byte_refusal);
                    (
                        detailed.result.results.len(),
                        detailed.result.truncated,
                        detailed.gap_receipt.clone_without_branch_owners(),
                        detailed.gap_receipt.affected_branch_owners().is_some(),
                        detailed.reuse,
                        budget_diagnostic,
                    )
                } else {
                    let unit = if route == 1 {
                        execute_code_query_unit_only_in_scope(
                            workspace.analyzer(),
                            &flow,
                            Some(&workspace),
                            &query,
                            CodeQueryExecutionLimits::default(),
                            None,
                            scope,
                        )
                    } else {
                        execute_code_query_unit(
                            workspace.analyzer(),
                            &flow,
                            Some(&workspace),
                            &query,
                            CodeQueryExecutionLimits::default(),
                            None,
                            scope,
                        )
                    };
                    let budget_diagnostic = unit.diagnostics.iter().any(is_pipeline_byte_refusal);
                    (
                        unit.rows.len(),
                        unit.truncated,
                        unit.gap_receipt.clone_without_branch_owners(),
                        unit.gap_receipt.affected_branch_owners().is_some(),
                        unit.reuse,
                        budget_diagnostic,
                    )
                };
            OWNER_OUTPUT_PRESSURE.with(|slot| *slot.borrow_mut() = None);
            let (row_bytes, owner_bytes) = observed.get().expect("output pressure reached");
            assert!(
                row_bytes > owner_bytes,
                "route={route} row={row_bytes} owner={owner_bytes}"
            );
            assert_eq!(rows, usize::from(recoverable), "route={route}");
            assert_eq!(truncated, !recoverable, "route={route}");
            assert_eq!(budget_diagnostic, !recoverable, "route={route}");
            assert!(!has_owners);
            if recoverable {
                assert!(receipt.file_paths().is_some(), "route={route}: {receipt:?}");
            } else {
                assert!(receipt.is_unknown(), "route={route}: {receipt:?}");
            }
            if recoverable {
                assert_eq!(
                    reuse,
                    ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
                );
            } else {
                assert!(!reuse.is_content());
            }
            assert!(ledger.budget_dependences() > 0);
            assert!(ledger.publishable_keys().is_none());
            drop(read_scope);
            assert_eq!(memory.local_live_bytes(), 0, "route={route}");
        }
    }
}

#[test]
#[hardwon("#16204: owner evidence must not crowd out branch pipeline rows")]
fn branch_pipeline_reclaims_owner_evidence_for_mandatory_admission() {
    use crate::analyzer::read_ledger::ReadLedger;
    use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use brokk_bifrost_rql_api::engine::wrappers::execute_code_query_detailed_eager_index_workspace_in_scope;

    // 32 segments are 800 bytes, 809 with `sample.js`: under the 1024-byte
    // macOS PATH_MAX after the temp root, and still larger than the fixed
    // roughly 800-byte owner reservation.
    let long_path = format!("{}sample.js", "directory_name0123456789/".repeat(32));
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file(
            &long_path,
            "function open(x) { if (x === 1) return () => x; else return () => x; }\n\
             function proven(x) { if (x === 1) return 7; else return 7; }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    )
    .unwrap();

    for site in [
        OwnerPipelinePressureSite::Preflight,
        OwnerPipelinePressureSite::Row,
    ] {
        for sliced in [false, true] {
            for recoverable in [true, false] {
                let memory = ExecutionMemoryBudget::new(16 * 1024 * 1024, None);
                let observed = std::rc::Rc::new(std::cell::Cell::new(None));
                let ledger = Arc::new(ReadLedger::new());
                let read_scope =
                    AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
                OWNER_PIPELINE_PRESSURE.with(|slot| {
                    assert!(slot.borrow().is_none());
                    *slot.borrow_mut() = Some(OwnerPipelinePressure {
                        budget: memory.clone(),
                        site,
                        recoverable,
                        observed: observed.clone(),
                        competing_reservation: None,
                    });
                });
                let scope = if sliced {
                    CodeQueryExecutionScope::for_seed_files(&files, &files)
                } else {
                    CodeQueryExecutionScope::whole_workspace()
                }
                .with_execution_memory_budget(memory.clone());
                let (rows, truncated, receipt, has_owners, reuse, budget_diagnostic) = if sliced {
                    let unit = execute_code_query_unit_only_in_scope(
                        workspace.analyzer(),
                        &flow,
                        Some(&workspace),
                        &query,
                        CodeQueryExecutionLimits::default(),
                        None,
                        scope,
                    );
                    let budget_diagnostic = unit.diagnostics.iter().any(is_pipeline_byte_refusal);
                    (
                        unit.rows.len(),
                        unit.truncated,
                        unit.gap_receipt.clone_without_branch_owners(),
                        unit.gap_receipt.affected_branch_owners().is_some(),
                        unit.reuse,
                        budget_diagnostic,
                    )
                } else {
                    let detailed = execute_code_query_detailed_eager_index_workspace_in_scope(
                        &workspace,
                        &flow,
                        &query,
                        CodeQueryExecutionLimits::default(),
                        None,
                        scope,
                    );
                    let budget_diagnostic = detailed
                        .result
                        .diagnostics
                        .semantic()
                        .iter()
                        .any(is_pipeline_byte_refusal);
                    (
                        detailed.result.results.len(),
                        detailed.result.truncated,
                        detailed.gap_receipt.clone_without_branch_owners(),
                        detailed.gap_receipt.affected_branch_owners().is_some(),
                        detailed.reuse,
                        budget_diagnostic,
                    )
                };
                OWNER_PIPELINE_PRESSURE.with(|slot| *slot.borrow_mut() = None);
                let (bytes, owners) = observed.get().expect("branch admission was pressured");
                assert!(
                    bytes > 0 && owners > 0,
                    "site={site:?} row={bytes} owner={owners}"
                );
                assert_eq!(
                    rows,
                    usize::from(recoverable),
                    "site={site:?} sliced={sliced}"
                );
                assert_eq!(truncated, !recoverable, "site={site:?} sliced={sliced}");
                assert_eq!(
                    budget_diagnostic, !recoverable,
                    "site={site:?} sliced={sliced}"
                );
                assert!(!has_owners);
                if recoverable {
                    assert!(receipt.file_paths().is_some(), "{receipt:?}");
                    assert_eq!(
                        reuse,
                        ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
                    );
                } else {
                    assert!(receipt.is_unknown(), "{receipt:?}");
                    assert!(!reuse.is_content());
                }
                assert!(ledger.budget_dependences() > 0);
                assert!(ledger.publishable_keys().is_none());
                drop(read_scope);
                assert_eq!(memory.local_live_bytes(), 0);
            }
        }
    }
}

#[test]
#[hardwon("#16204: synthetic union operands must not allocate discarded owner proofs")]
fn synthetic_operands_do_not_capture_owner_proofs_under_pressure() {
    use crate::analyzer::read_ledger::ReadLedger;
    use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use brokk_bifrost_rql_api::engine::wrappers::{
        execute_call_reachability_sink, execute_call_reachability_source,
    };

    let source = (0..32)
        .map(|index| {
            format!("function f{index}(x) {{ if (x) return () => x; else return () => x; }}\n")
        })
        .collect::<String>();
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("sample.js", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let leaf = "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))";
    let root = CodeQuery::from_sexp(leaf).unwrap();
    let union = CodeQuery::from_sexp(&format!("(union {leaf} {leaf})")).unwrap();
    assert!(crate::query::PlanPartitioning::classify(&union.plan).is_seed_union());
    let limits = CodeQueryExecutionLimits::default();

    // Without pressure, the same leaf is an admitted top-level query and
    // retains all affected owners. It is not generally disabled.
    let root_result = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &root,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    assert_eq!(
        root_result
            .gap_receipt
            .affected_branch_owners()
            .unwrap()
            .len(),
        32
    );
    assert_eq!(root_result.reuse, ReuseVerdict::Content);
    drop(root_result);

    let mut outcomes = Vec::new();
    for sliced in [false, true] {
        let mut baseline_publishable = None;
        for pressured in [false, true] {
            let memory = ExecutionMemoryBudget::new(32 * 1024 * 1024, None);
            let hits = std::rc::Rc::new(std::cell::Cell::new(0));
            let ledger = Arc::new(ReadLedger::new());
            let read_scope =
                AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
            if pressured {
                OWNER_PROOF_PRESSURE.with(|slot| {
                    assert!(slot.borrow().is_none());
                    *slot.borrow_mut() = Some(OwnerProofPressure {
                        site: OwnerProofPressureSite::Capture,
                        budget: memory.clone(),
                        hits: hits.clone(),
                    });
                });
            }
            let scope = if sliced {
                CodeQueryExecutionScope::for_seed_files(&files, &files)
            } else {
                CodeQueryExecutionScope::whole_workspace()
            }
            .with_execution_memory_budget(memory.clone());
            let result = execute_code_query_unit(
                workspace.analyzer(),
                &flow,
                Some(&workspace),
                &union,
                limits,
                None,
                scope,
            );
            OWNER_PROOF_PRESSURE.with(|slot| *slot.borrow_mut() = None);
            assert_eq!(hits.get(), 0, "synthetic owner capture: sliced={sliced}");
            assert_eq!(ledger.budget_dependences(), 0, "sliced={sliced}");
            assert_eq!(
                result.reuse,
                ReuseVerdict::Content,
                "sliced={sliced}: {result:?}"
            );
            assert!(!result.truncated && result.rows.is_empty(), "{result:?}");
            assert!(result.gap_receipt.affected_branch_owners().is_none());
            let publishable = ledger.publishable_keys().is_some();
            if pressured {
                assert_eq!(
                    Some(publishable),
                    baseline_publishable,
                    "pressure changed publication"
                );
                outcomes.push((result.completion.clone(), result.reuse));
            } else {
                baseline_publishable = Some(publishable);
            }
            drop(read_scope);
            drop(result);
            assert_eq!(memory.local_live_bytes(), 0);
        }
    }
    assert_eq!(outcomes[0], outcomes[1], "whole and sliced union diverged");

    // Prepared reachability operands are also folded into another domain and
    // must not start a standalone owner ledger.
    for source_operand in [true, false] {
        let memory = ExecutionMemoryBudget::new(32 * 1024 * 1024, None);
        let hits = std::rc::Rc::new(std::cell::Cell::new(0));
        OWNER_PROOF_PRESSURE.with(|slot| {
            assert!(slot.borrow().is_none());
            *slot.borrow_mut() = Some(OwnerProofPressure {
                site: OwnerProofPressureSite::Capture,
                budget: memory.clone(),
                hits: hits.clone(),
            });
        });
        let scope = CodeQueryExecutionScope::for_seed_files(&files, &files)
            .with_execution_memory_budget(memory.clone());
        let result = if source_operand {
            execute_call_reachability_source(
                workspace.analyzer(),
                &flow,
                Some(&workspace),
                &root,
                limits,
                None,
                scope,
            )
            .result
        } else {
            execute_call_reachability_sink(
                workspace.analyzer(),
                &flow,
                Some(&workspace),
                &root,
                limits,
                None,
                scope,
            )
            .result
        };
        OWNER_PROOF_PRESSURE.with(|slot| *slot.borrow_mut() = None);
        assert_eq!(hits.get(), 0, "source_operand={source_operand}");
        assert_eq!(result.reuse, ReuseVerdict::Content);
        assert!(result.gap_receipt.affected_branch_owners().is_none());
    }

    // Positive pressure control: an admitted root still attempts the owner
    // charge and returns an execution-dependent result if it is refused.
    let memory = ExecutionMemoryBudget::new(32 * 1024 * 1024, None);
    let hits = std::rc::Rc::new(std::cell::Cell::new(0));
    OWNER_PROOF_PRESSURE.with(|slot| {
        assert!(slot.borrow().is_none());
        *slot.borrow_mut() = Some(OwnerProofPressure {
            site: OwnerProofPressureSite::Capture,
            budget: memory.clone(),
            hits: hits.clone(),
        });
    });
    let pressured = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &root,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files)
            .with_execution_memory_budget(memory),
    );
    OWNER_PROOF_PRESSURE.with(|slot| *slot.borrow_mut() = None);
    assert_eq!(hits.get(), 1);
    assert_eq!(
        pressured.reuse,
        ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
    );
}

#[test]
#[hardwon("#16204: unit replay must retain the exact affected branch-owner proof")]
fn branch_owner_receipt_survives_unit_product_round_trip() {
    let (unit, owner) = branch_owner_receipt_unit();
    assert!(
        !unit.rows.is_empty(),
        "the proven sibling must survive: {unit:#?}"
    );
    let owners = unit
        .gap_receipt
        .affected_branch_owners()
        .expect("owner proof");
    assert_eq!(owners.len(), 1, "{owners:?}");
    assert!(owners.contains(&owner), "{owners:?} vs {owner}");
    let mut wire = serde_json::to_value(&unit).expect("encode unit product");
    assert_eq!(wire["gap_receipt"]["version"], 3);
    let query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    ).unwrap();
    assert_eq!(
        encoded_owner_causes(&mut wire)["branch_owners"]["limit"],
        query.limit
    );
    let replayed: UnitExecutionResult = serde_json::from_value(wire.clone()).expect("replay unit");
    assert_eq!(replayed.gap_receipt, unit.gap_receipt);
    assert_eq!(replayed.gap_receipt.affected_branch_owners(), Some(owners));
    assert_eq!(serde_json::to_value(&replayed).unwrap(), wire);
}

#[test]
#[hardwon("#16204: old receipt semantics must not replay a unit as if they proved owner coverage")]
fn unit_product_rejects_v2_receipts_before_reuse() {
    let (unit, _) = branch_owner_receipt_unit();
    let wire = serde_json::to_value(&unit).unwrap();
    // Use genuine v2 variants, including a formerly complete receipt, rather
    // than an otherwise-new payload with its version number changed.
    for receipt in [
        json!("no_gap"),
        json!({"gap": "unknown"}),
        json!({"gap": {"files": ["sample.js"]}}),
    ] {
        let mut old = wire.clone();
        old["gap_receipt"] = json!({"version": 2, "receipt": receipt});
        assert!(
            serde_json::from_value::<UnitExecutionResult>(old).is_err(),
            "v2 must miss"
        );
    }
}

#[test]
#[hardwon("#16204: malformed owner proof cannot narrow an incomplete unit")]
fn unit_product_rejects_malformed_branch_owner_proofs() {
    let (unit, owner) = branch_owner_receipt_unit();
    let mut wire = serde_json::to_value(&unit).unwrap();
    let receipt = encoded_owner_causes(&mut wire);
    let valid = receipt["branch_owners"].clone();
    assert!(valid.is_object(), "{wire}");
    let valid_limit = valid["limit"].as_u64().expect("owner limit");
    assert!(valid_limit >= 1, "{valid}");

    let other = if owner == "0".repeat(64) {
        "1".repeat(64)
    } else {
        "0".repeat(64)
    };
    for malformed in [
        json!(null),
        json!([]),
        json!({"limit": 1, "owners": []}),
        json!({"limit": 0, "owners": [owner]}),
        json!({"limit": 1, "owners": [owner, other]}),
        json!({"limit": 1, "owners": [""]}),
        json!({"limit": 1, "owners": ["not-a-hash"]}),
        json!({"limit": 1, "owners": ["A".repeat(64)]}),
        json!({"limit": 1}),
        json!({"owners": [owner]}),
        json!({"limit": 1, "owners": [owner], "unexpected": true}),
    ] {
        let mut corrupt = wire.clone();
        encoded_owner_causes(&mut corrupt)["branch_owners"] = malformed.clone();
        assert!(
            serde_json::from_value::<UnitExecutionResult>(corrupt).is_err(),
            "accepted malformed proof: {malformed}"
        );
    }

    // A mixed-cause claim cannot carry an owner-only proof; removing the
    // proof instead preserves a valid but unlocalized gap.
    let mut mixed = wire.clone();
    let causes = encoded_owner_causes(&mut mixed);
    causes["codes"] = json!(["unclassified", "environment"]);
    assert!(serde_json::from_value::<UnitExecutionResult>(mixed.clone()).is_err());
    encoded_owner_causes(&mut mixed)
        .as_object_mut()
        .unwrap()
        .remove("branch_owners");
    let replayed: UnitExecutionResult = serde_json::from_value(mixed).unwrap();
    assert!(replayed.gap_receipt.affected_branch_owners().is_none());
}

fn empty_owner_unit(
    template: &UnitExecutionResult,
    owner: &str,
    limit: usize,
    memory: Option<&Arc<ExecutionMemoryBudget>>,
) -> UnitExecutionResult {
    let mut wire = serde_json::to_value(template).unwrap();
    wire["rows"] = json!([]);
    encoded_owner_causes(&mut wire)["branch_owners"] = json!({"limit": limit, "owners": [owner]});
    let mut unit: UnitExecutionResult = serde_json::from_value(wire).unwrap();
    if let Some(memory) = memory {
        unit.memory_reservation = Some(Arc::new(
            memory
                .try_reserve(unit.gap_receipt.estimated_branch_owner_bytes())
                .unwrap(),
        ));
    }
    unit
}

fn file_scoped_owner_unit(template: &UnitExecutionResult, owner: &str) -> UnitExecutionResult {
    let unit = empty_owner_unit(template, owner, 2, None);
    let mut wire = serde_json::to_value(unit).unwrap();
    let causes = encoded_owner_causes(&mut wire).clone();
    wire["gap_receipt"]["receipt"]["gap"] = json!({
        "files_with_causes": {"files": ["sample.js"], "causes": causes}
    });
    serde_json::from_value(wire).unwrap()
}

#[test]
#[hardwon("#16204: merging empty units dropped the live owner receipt's memory charge")]
fn merged_empty_owner_receipts_keep_and_release_their_charge() {
    let (template, _) = branch_owner_receipt_unit();
    let one = "1".repeat(64);
    let two = "2".repeat(64);
    let per_owner = empty_owner_unit(&template, &"1".repeat(64), 2, None)
        .gap_receipt
        .estimated_branch_owner_bytes();
    assert!(per_owner > 0);
    for (second, limit, retained) in [(&two, 2, 2), (&one, 2, 1), (&two, 1, 0)] {
        let mut query = function_query();
        query.limit = limit;
        let memory = ExecutionMemoryBudget::new(2 * per_owner, None);
        let first = empty_owner_unit(&template, &one, limit, Some(&memory));
        let second = empty_owner_unit(&template, second, limit, Some(&memory));
        assert_eq!(memory.local_live_bytes(), 2 * per_owner);
        let merged = merge_unit_rows_in_scope(
            &query,
            [first, second],
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
        );
        assert!(merged.items.is_empty());
        assert_eq!(
            merged
                .gap_receipt
                .affected_branch_owners()
                .map_or(0, |owners| owners.len()),
            retained
        );
        assert_eq!(
            merged.gap_receipt.estimated_branch_owner_bytes(),
            retained * per_owner
        );
        assert_eq!(memory.local_live_bytes(), retained * per_owner);
        assert_eq!(
            merged
                .owner_reservation
                .as_ref()
                .map_or(0, |charge| charge.bytes()),
            retained * per_owner
        );
        drop(merged);
        assert_eq!(memory.local_live_bytes(), 0);
    }
}

#[test]
#[hardwon("#16204: cached owner proofs must use the current query limit")]
fn merged_owner_receipts_rebind_cached_limits() {
    use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};

    let (template, _) = branch_owner_receipt_unit();
    let one = "1".repeat(64);
    let two = "2".repeat(64);
    let mut query = function_query();

    // A proof captured under a smaller allowance is exhaustive and can be
    // combined under a larger current allowance after a cache round trip.
    query.limit = 2;
    let small = empty_owner_unit(&template, &one, 1, None);
    let large = empty_owner_unit(&template, &two, 2, None);
    let merged = merge_unit_rows(&query, [small, large]);
    assert_eq!(
        merged.gap_receipt.affected_branch_owners().unwrap().len(),
        2
    );
    assert_eq!(merged.reuse, ReuseVerdict::Content);

    // The reverse replay must enforce the current global union cap, even
    // though both separately cached proofs fit it.
    query.limit = 1;
    let large_one = empty_owner_unit(&template, &one, 2, None);
    let large_two = empty_owner_unit(&template, &two, 2, None);
    let merged = merge_unit_rows(&query, [large_one, large_two]);
    assert!(merged.gap_receipt.affected_branch_owners().is_none());
    assert_eq!(
        merged.reuse,
        ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
    );

    // A single cached certificate larger than the current grant also fails
    // closed, without depending on there being a second unit to merge.
    let first = empty_owner_unit(&template, &one, 2, None);
    let second = empty_owner_unit(&template, &two, 2, None);
    query.limit = 2;
    let combined = merge_unit_rows(&query, [first, second]);
    let mut single = empty_owner_unit(&template, &one, 2, None);
    single.gap_receipt = combined.gap_receipt;
    query.limit = 1;
    let merged = merge_unit_rows(&query, [single]);
    assert!(merged.gap_receipt.affected_branch_owners().is_none());
    assert_eq!(
        merged.reuse,
        ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
    );
}

#[test]
#[hardwon("#16204: failed merge receipt admission must not publish an uncharged owner proof")]
fn merged_empty_owner_receipts_fail_closed_on_memory_refusal() {
    let (template, _) = branch_owner_receipt_unit();
    let per_owner = empty_owner_unit(&template, &"1".repeat(64), 2, None)
        .gap_receipt
        .estimated_branch_owner_bytes();
    assert!(per_owner > 0);
    let one = "1".repeat(64);
    let two = "2".repeat(64);
    // Deserialized units have no reservation; a grant for one owner cannot
    // admit the second. Both the partially merged proof and its charge go.
    let first = file_scoped_owner_unit(&template, &one);
    let second = file_scoped_owner_unit(&template, &two);
    let memory = ExecutionMemoryBudget::new(per_owner, None);
    let merged = merge_unit_rows_in_scope(
        &function_query(),
        [first, second],
        CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
    );
    assert!(merged.items.is_empty());
    assert!(merged.gap_receipt.affected_branch_owners().is_none());
    assert!(merged.gap_receipt.file_paths().is_some());
    assert!(matches!(&merged.gap_receipt, GapReceipt::Gap(_)));
    assert!(matches!(
        merged.reuse,
        ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
    ));
    assert_eq!(memory.local_live_bytes(), 0);
    assert!(merged.owner_reservation.is_none());
    drop(merged);
    assert_eq!(memory.local_live_bytes(), 0);
}

#[test]
#[hardwon("#16204: shared unit reservations must not be stolen from another live owner")]
fn merged_owner_receipt_copies_charge_when_input_is_shared() {
    let (template, _) = branch_owner_receipt_unit();
    let per_owner = empty_owner_unit(&template, &"1".repeat(64), 2, None)
        .gap_receipt
        .estimated_branch_owner_bytes();
    let memory = ExecutionMemoryBudget::new(2 * per_owner, None);
    let unit = empty_owner_unit(&template, &"1".repeat(64), 2, Some(&memory));
    let retained_input = Arc::clone(unit.memory_reservation.as_ref().unwrap());
    let merged = merge_unit_rows_in_scope(
        &function_query(),
        [unit],
        CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
    );
    assert!(merged.gap_receipt.affected_branch_owners().is_some());
    assert_eq!(memory.local_live_bytes(), 2 * per_owner);
    drop(merged);
    assert_eq!(memory.local_live_bytes(), per_owner);
    drop(retained_input);
    assert_eq!(memory.local_live_bytes(), 0);
}

#[test]
#[hardwon("#16204: widening a merged owner receipt kept its discarded memory charge")]
fn merged_owner_receipt_widening_releases_its_charge() {
    let (template, _) = branch_owner_receipt_unit();
    let per_owner = empty_owner_unit(&template, &"1".repeat(64), 2, None)
        .gap_receipt
        .estimated_branch_owner_bytes();
    let one = "1".repeat(64);
    for exact_limit in [false, true] {
        let memory = ExecutionMemoryBudget::new(per_owner, None);
        let unit = empty_owner_unit(&template, &one, 2, Some(&memory));
        let mut merged = merge_unit_rows_in_scope(
            &function_query(),
            [unit],
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
        );
        assert_eq!(memory.local_live_bytes(), per_owner);
        if exact_limit {
            merged.apply_result_limit(0);
            assert!(merged.truncated, "the exact boundary widens the result");
        } else {
            merged.mark_truncated();
            assert!(merged.truncated);
        }
        assert!(merged.gap_receipt.affected_branch_owners().is_none());
        assert_eq!(memory.local_live_bytes(), 0);
        drop(merged);
        assert_eq!(memory.local_live_bytes(), 0);
    }
}

#[test]
#[hardwon(
    "#15952: reused source operands must retain native undecided sites and their query charge"
)]
fn prepared_reachability_source_keeps_undecided_sites_charged() {
    let source = "def take(wanted):\n    pass\ntake(1)\ndef run(target):\n    target(11, 22)\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("sample.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query = CodeQuery::from_source(
        "(call-reachability :sources (language python (call)) :sinks (language python (call)))",
    )
    .unwrap();
    let CodeQueryPlanSource::CallReachability(operator) = &query.plan.source else {
        panic!("call reachability");
    };
    let source_query = CodeQuery {
        plan: operator.sources.clone(),
        limit: usize::MAX,
        ..query.clone()
    };
    let limits = CodeQueryExecutionLimits::default();
    let memory = ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None);
    // Selector rows cannot themselves be reachability sources. Exercise the
    // reuse boundary with a real selector diagnostic attached to a valid source.
    let selector = CodeQuery::from_source("(call-argument :formal-name \"wanted\" (call-bindings (call-shape (language python (call)))))").unwrap();
    let selected = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &flow,
        &selector,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files)
            .with_execution_memory_budget(memory.clone()),
    )
    .result;
    let diagnostic = selected
        .diagnostics
        .iter()
        .map(semantic_diagnostic)
        .find(|d| d.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected)
        .expect("selector produces witnessed diagnostic")
        .clone();
    drop(selected);
    let mut product = execute_call_reachability_source(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &source_query,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files)
            .with_execution_memory_budget(memory.clone()),
    );
    product.result.diagnostics.push(diagnostic);
    let mut operands = CallReachabilityOperands::default();
    operands.insert_source(&operator.sources, product);
    let prepared = std::sync::Arc::new(operands);
    let reused = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files)
            .with_execution_memory_budget(memory.clone())
            .with_call_reachability_operands(prepared.clone()),
    );
    let evidence = reused
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected)
        .expect("reused source retains selector diagnostic")
        .undecided_call_sites
        .clone();
    assert_eq!(evidence.sites().len(), 2, "{evidence:?}");
    assert!(!evidence.lost_sites);
    let call_start = source.find("target(11, 22)").unwrap();
    assert!(evidence.sites().iter().all(|site| site.file == files[0]
        && site.call_range == (call_start, call_start + "target(11, 22)".len())));
    drop(reused);
    drop(prepared);
    assert!(
        memory.local_live_bytes() > 0,
        "cloned evidence retains its grant"
    );
    assert_eq!(evidence.sites().len(), 2);
    drop(evidence);
    assert_eq!(
        memory.local_live_bytes(),
        0,
        "final evidence clone releases its grant"
    );
}

fn java_shared_parse_project() -> BuiltInlineTestProject {
    InlineTestProject::with_language(Language::Java)
        .file("Target.java", "class Target { static void first() {} static void second() {} static void third() {} static void fourth() {} static void fifth() {} static void sixth() {} }\n")
        .file("One.java", "class One { void run() { Target.first(); Target.second(); Target.third(); Target.fourth(); Target.fifth(); Target.sixth(); } }\n")
        .file("Two.java", "class Two { void run() { Target.first(); Target.second(); Target.third(); Target.fourth(); Target.fifth(); Target.sixth(); } }\n")
        .build()
}

#[test]
fn java_callers_shared_parse_request_isolation() {
    let project = java_shared_parse_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let query = CodeQuery::from_json(&json!({
        "languages": ["java"],
        "match": {"kind": "callable", "name": {"regex": "^(first|second|third)$"}},
        "steps": [{"op": "enclosing_decl"}, {"op": "callers"}],
        "limit": 100
    }))
    .unwrap();
    let files = analyzer.analyzed_files();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |query: &CodeQuery| {
        execute_code_query_unit(
            analyzer,
            &flow,
            Some(&workspace),
            query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(&[project.file("Target.java")], &files),
        )
    };
    let java = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        brokk_bifrost_jvm_analysis::analyzer::java::JavaAnalyzer,
    >(analyzer)
    .unwrap();
    let before = java.inner().shared_usage_parse_counts();
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let first = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, ledger.clone());
        run(&query)
    };
    let after = java.inner().shared_usage_parse_counts();
    assert_eq!(first.completion, CodeQueryCompletion::Complete, "{first:?}");
    assert!(!first.rows.is_empty(), "{first:?}");
    assert_eq!(after.0 - before.0, 3, "each candidate file is parsed once");
    assert!(
        after.1 > before.1,
        "overlapping declarations must hit the memo"
    );
    let mut baseline_rows = Vec::new();
    for name in ["first", "second", "third"] {
        let fresh = project.workspace_analyzer(AnalyzerConfig::default());
        let singleton = CodeQuery::from_json(&json!({
            "languages": ["java"],
            "match": {"kind": "callable", "name": {"regex": format!("^{name}$")}},
            "steps": [{"op": "enclosing_decl"}, {"op": "callers"}],
            "limit": 100
        }))
        .unwrap();
        let baseline_ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
        let result = {
            let _scope =
                AnalyzerQueryScope::with_read_ledger(fresh.analyzer(), baseline_ledger.clone());
            execute_code_query_unit(
                fresh.analyzer(),
                &flow,
                Some(&fresh),
                &singleton,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(&[project.file("Target.java")], &files),
            )
        };
        assert_eq!(
            result.completion,
            CodeQueryCompletion::Complete,
            "{result:?}"
        );
        assert_eq!(result.truncated, first.truncated);
        assert_eq!(
            format!("{:?}", result.diagnostics),
            format!("{:?}", first.diagnostics)
        );
        assert!(baseline_ledger.keys().iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "One.java"
        )));
        for row in result.rows {
            if !baseline_rows
                .iter()
                .any(|existing: &UnitRow| existing.key == row.key)
            {
                baseline_rows.push(row);
            }
        }
    }
    assert_eq!(first.rows.len(), baseline_rows.len());
    for row in &baseline_rows {
        assert!(
            first.rows.iter().any(|actual| actual.key == row.key),
            "missing singleton row {row:?}"
        );
    }
    assert!(ledger.keys().iter().any(|key| matches!(key,
        crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "One.java"
    )));

    // Compare each native answer produced under one request with an isolated
    // singleton. The later answers reuse the candidate-file parse.
    let shared = project.workspace_analyzer(AnalyzerConfig::default());
    let shared_analyzer = shared.analyzer();
    let shared_ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let shared_scope = AnalyzerQueryScope::with_read_ledger(shared_analyzer, shared_ledger.clone());
    let declarations = shared_analyzer.declarations(&project.file("Target.java"));
    let mut traversal = CallTraversalCache::default();
    let mut budget = CodeQueryExecutionBudget::default();
    for name in ["first", "second", "third"] {
        let unit = declarations
            .iter()
            .find(|unit| unit.fq_name().to_string().ends_with(name))
            .unwrap();
        let answer = cached_call_relation(
            shared_analyzer,
            shared_scope.token(),
            unit,
            true,
            &mut traversal,
            &mut budget,
            CodeQueryExecutionLimits::default(),
            None,
            &mut Vec::new(),
            &mut None,
        );
        let fresh = project.workspace_analyzer(AnalyzerConfig::default());
        let fresh_analyzer = fresh.analyzer();
        let fresh_ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(fresh_analyzer, fresh_ledger.clone());
        let fresh_declarations = fresh_analyzer.declarations(&project.file("Target.java"));
        let fresh_unit = fresh_declarations
            .iter()
            .find(|unit| unit.fq_name().to_string().ends_with(name))
            .unwrap();
        let expected = cached_call_relation(
            fresh_analyzer,
            scope.token(),
            fresh_unit,
            true,
            &mut CallTraversalCache::default(),
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            None,
            &mut Vec::new(),
            &mut None,
        );
        assert_eq!(answer.sites, expected.sites);
        assert_eq!(answer.truncated, expected.truncated);
        assert_eq!(answer.diagnostics, expected.diagnostics);
        use brokk_bifrost_analysis::analyzer::usages::call_relations::call_relation_answer_digest;
        assert_eq!(
            call_relation_answer_digest(&answer),
            call_relation_answer_digest(&expected)
        );
        let matching_keys: Vec<_> = fresh_ledger.keys().into_iter().filter(|key| {
            matches!(key,
                crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "One.java"
            )
        }).collect();
        assert!(!matching_keys.is_empty(), "singleton must record One.java");
        for key in matching_keys {
            assert!(
                shared_ledger.keys().contains(&key),
                "missing source read {key:?}"
            );
        }
    }
    drop(shared_scope);

    let other_query = CodeQuery::from_json(&json!({
        "languages": ["java"],
        "match": {"kind": "callable", "name": {"regex": "^(fourth|fifth|sixth)$"}},
        "steps": [{"op": "enclosing_decl"}, {"op": "callers"}],
        "limit": 100
    }))
    .unwrap();
    let second = run(&other_query);
    let end = java.inner().shared_usage_parse_counts();
    assert_eq!(
        second.completion,
        CodeQueryCompletion::Complete,
        "{second:?}"
    );
    assert_eq!(end.0 - after.0, 3, "a new request must fill again");
    assert!(end.1 > after.1);

    let changed_file = project.file("One.java");
    changed_file.write("class One { void run() { Target.first(); Target.second(); Target.third(); Target.fourth(); Target.fifth(); Target.sixth(); } void added() { Target.second(); } }\n").unwrap();
    let updated = shared.update(&std::iter::once(changed_file).collect());
    let updated_files = updated.analyzer().analyzed_files();
    let updated_result = execute_code_query_unit(
        updated.analyzer(),
        &flow,
        Some(&updated),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&[project.file("Target.java")], &updated_files),
    );
    assert_eq!(updated_result.completion, CodeQueryCompletion::Complete);
    assert!(
        updated_result.rows.len() > first.rows.len(),
        "new caller must appear: {updated_result:?}"
    );
}

#[test]
fn java_callers_shared_parse_cancellation_retry() {
    let project = java_shared_parse_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let declarations = analyzer.declarations(&project.file("Target.java"));
    let first = declarations
        .iter()
        .find(|unit| unit.fq_name().to_string().ends_with("first"))
        .unwrap();
    let second = declarations
        .iter()
        .find(|unit| unit.fq_name().to_string().ends_with("second"))
        .unwrap();
    let scope = AnalyzerQueryScope::with_read_ledger(
        analyzer,
        std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new()),
    );
    let mut traversal = CallTraversalCache::default();
    let mut budget = CodeQueryExecutionBudget::default();
    let run = |unit: &_,
               traversal: &mut CallTraversalCache,
               budget: &mut CodeQueryExecutionBudget,
               token: Option<&CancellationToken>| {
        cached_call_relation(
            analyzer,
            scope.token(),
            unit,
            true,
            traversal,
            budget,
            CodeQueryExecutionLimits::default(),
            token,
            &mut Vec::new(),
            &mut None,
        )
    };
    let initial = run(first, &mut traversal, &mut budget, None);
    assert!(!initial.cancelled && !initial.sites.is_empty());
    let token = CancellationToken::new();
    token.cancel();
    let stopped = run(second, &mut traversal, &mut budget, Some(&token));
    assert!(stopped.cancelled, "{stopped:?}");
    drop(scope);
    let retry_scope = AnalyzerQueryScope::with_read_ledger(
        analyzer,
        std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new()),
    );
    let retry = cached_call_relation(
        analyzer,
        retry_scope.token(),
        second,
        true,
        &mut CallTraversalCache::default(),
        &mut CodeQueryExecutionBudget::default(),
        CodeQueryExecutionLimits::default(),
        Some(&CancellationToken::new()),
        &mut Vec::new(),
        &mut None,
    );
    assert!(!retry.cancelled && !retry.truncated);
    drop(retry_scope);
    let expected_scope = AnalyzerQueryScope::with_read_ledger(
        analyzer,
        std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new()),
    );
    let expected = cached_call_relation(
        analyzer,
        expected_scope.token(),
        second,
        true,
        &mut CallTraversalCache::default(),
        &mut CodeQueryExecutionBudget::default(),
        CodeQueryExecutionLimits::default(),
        None,
        &mut Vec::new(),
        &mut None,
    );
    assert_eq!(retry.sites, expected.sites);
    assert_eq!(retry.diagnostics, expected.diagnostics);
    assert_eq!(retry.truncated, expected.truncated);
}

fn assert_e1a_stage_refuses(workspace: &WorkspaceAnalyzer, query: &CodeQuery, stage: &'static str) {
    let cap = CodeQueryExecutionLimits::default().max_pipeline_bytes;
    let memory = ExecutionMemoryBudget::new(cap, None);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    crate::structural::search::pipeline::set_e1a_pressure_stage(Some(stage));
    let unit = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(workspace),
        query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace()
            .with_execution_memory_budget(Arc::clone(&memory)),
    );
    crate::structural::search::pipeline::set_e1a_pressure_stage(None);
    assert!(
        unit.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
                && diagnostic
                    .exhausted_roots
                    .iter()
                    .any(|root| root.stage.as_deref() == Some(stage))
        }),
        "{stage}: {:?}",
        unit.diagnostics
    );
    assert!(unit.rows.is_empty());
    assert!(unit.truncated);
    assert_ne!(unit.completion, CodeQueryCompletion::Complete);
    assert!(matches!(unit.reuse, ReuseVerdict::ExecutionDependent(_)));
    drop(unit);
    assert_eq!(memory.local_live_bytes(), 0);
}

#[test]
fn call_bindings_selection_memory_refusal_is_incomplete_and_released() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='binding_memory'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "fn target(x: i32) -> i32 { x }\nfn caller() { target(1); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "call", "name": "target"},
        "steps": [{"op": "call_shape"}, {"op": "call_bindings"}],
        "limit": 100
    }))
    .unwrap();
    assert_e1a_stage_refuses(&workspace, &query, "call_bindings_selection");
}

#[test]
fn procedure_order_memory_refusal_is_incomplete_and_released() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def run():\n    marker()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "call", "name": "marker"},
        "steps": [{"op": "procedure_of"}]
    }))
    .unwrap();
    assert_e1a_stage_refuses(&workspace, &query, "pipeline_input_order");
}

#[test]
fn predicate_sites_memory_refusal_is_incomplete_and_released() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("formatting.py", "message = get_template().format()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(filter :where ((relation eq str_format_mixed_fields) (outcome eq issue)) (python-format-issues (language python (call))))",
    ).unwrap();
    assert_e1a_stage_refuses(&workspace, &query, "pipeline_predicate_sites");
}

#[test]
#[hardwon("#9440: output-order refusal left an artifact window open")]
fn output_order_refusal_closes_artifact_window() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def run():\n    marker()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "call", "name": "marker"},
        "steps": [{"op": "procedure_of"}]
    }))
    .unwrap();
    assert_e1a_stage_refuses(&workspace, &query, "pipeline_output_order");
    assert_eq!(
        crate::structural::search::pipeline::take_e1a_window_cleanup(),
        (true, true)
    );
}

#[test]
#[hardwon(
    "#17741: Ruby attached blocks lost callback provenance when removed from positional arguments"
)]
fn ruby_literal_block_callback_provenance() {
    let source = "def root(items)\n  items.each { |i| sink(i) }\n  (-> { sink(1) }).call\nend\n";
    let project = InlineTestProject::with_language(Language::Ruby)
        .file("app.rb", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let file = project.file("app.rb");
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Ruby)
        .and_then(|provider| provider.structural_facts(&file))
        .expect("Ruby structural facts");
    let closures: Vec<_> = facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, node)| node.kind == NormalizedKind::Lambda)
        .map(|(index, _)| {
            relations::closure_provenance(&facts, u32::try_from(index).unwrap()).callback
        })
        .collect();
    assert_eq!(closures, [true, false]);
}

#[test]
fn identical_captures_group_scratch_refusal_is_incomplete_and_released() {
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", "class C { int F(int a) { int? x = M(a) ?? M(a); return a; } int? M(int a) { return a; } }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "binary_expression", "operator": {"text": {"regex": "^\\?\\?$"}},
            "left": {"each": {"kind": "identifier", "capture": "left"}},
            "right": {"each": {"kind": "identifier", "capture": "right"}}},
        "steps": [{"op": "identical_captures", "left": "left", "right": "right"}]
    }))
    .unwrap();
    for stage in [
        "identical_captures_scratch",
        "identical_captures_groups",
        "identical_captures_group_indices",
        "identical_captures_decisions",
        "identical_captures_filtered_indices",
    ] {
        let memory = ExecutionMemoryBudget::new(
            CodeQueryExecutionLimits::default().max_pipeline_bytes,
            None,
        );
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        super::super::pipeline::set_e1a_pressure_stage(Some(stage));
        let unit = execute_code_query_unit_only_in_scope(
            workspace.analyzer(),
            SemanticFlowResources::from_workspace_state(&flow),
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
        );
        super::super::pipeline::set_e1a_pressure_stage(None);
        assert!(
            unit.diagnostics.iter().any(|d| d.code
                == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
                && d.exhausted_roots
                    .iter()
                    .any(|r| r.stage.as_deref() == Some("identical_captures_scratch"))),
            "{stage}: {:?}",
            unit.diagnostics
        );
        assert!(unit.rows.is_empty() && unit.truncated);
        assert_ne!(unit.completion, CodeQueryCompletion::Complete);
        assert!(matches!(unit.reuse, ReuseVerdict::ExecutionDependent(_)));
        drop(unit);
        assert_eq!(memory.local_live_bytes(), 0);
    }
}

#[test]
fn unit_merge_raw_rows_refusal_is_incomplete_and_released() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = function_query();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let mut unit = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert!(!unit.rows.is_empty());
    unit.memory_reservation = None;
    let memory =
        ExecutionMemoryBudget::new(CodeQueryExecutionLimits::default().max_pipeline_bytes, None);
    super::super::pipeline::set_e1a_pressure_stage(Some("unit_merge_raw_rows"));
    let merged = merge_unit_rows_in_scope(
        &query,
        [unit],
        CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
    );
    super::super::pipeline::set_e1a_pressure_stage(None);
    assert!(merged.diagnostics.iter().any(|d| {
        d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
            && d.exhausted_roots
                .iter()
                .any(|r| r.stage.as_deref() == Some("unit_merge_raw_rows"))
    }));
    assert!(merged.items.is_empty());
    assert!(merged.truncated);
    assert!(matches!(merged.reuse, ReuseVerdict::ExecutionDependent(_)));
    drop(merged);
    assert_eq!(memory.local_live_bytes(), 0);
}

#[test]
fn prepared_filter_decisions_refusal_is_incomplete_and_released() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "app.ts",
            "function target(value: number) {}\nfunction run() { target(42); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp("(filter :where ((site.value is-not-null)) (call-arguments (call-argument-groups (call-shape (call :callee (name \"target\"))))))").unwrap();
    assert_e1a_stage_refuses(&workspace, &query, "pipeline_filter_decisions");
}

#[test]
#[hardwon("#9440: duplicate unit rows released the live raw drain backing charge")]
fn unit_merge_keeps_raw_backing_charged_through_duplicate_drain() {
    let project = eight_file_project();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = function_query();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let mut unit = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let rows = unit.rows.len();
    assert!(rows > 0);
    unit.memory_reservation = None;
    let other = unit.clone();
    let memory =
        ExecutionMemoryBudget::new(CodeQueryExecutionLimits::default().max_pipeline_bytes, None);
    let merged = merge_unit_rows_in_scope(
        &query,
        [unit, other],
        CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
    );
    assert!(!merged.truncated, "{:?}", merged.diagnostics);
    assert_eq!(merged.items.len(), rows);
    let (capacity_bytes, min_charge, min_live, visited) =
        super::super::units::take_raw_drain_observation().expect("drain ran");
    assert_eq!(visited, rows * 2);
    assert!(capacity_bytes > 0 && min_charge >= capacity_bytes && min_live >= capacity_bytes);
    drop(merged);
    assert_eq!(memory.local_live_bytes(), 0);
}

#[test]
#[hardwon("#9440: optional branch-owner evidence blocked mandatory merge vector admission")]
fn unit_merge_reclaims_owners_for_vector_admission() {
    let (template, _) = branch_owner_receipt_unit();
    assert!(!template.rows.is_empty());
    let mut query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    ).unwrap();
    query.limit = 100;
    let owners: Vec<_> = (0..64).map(|index| format!("{index:064x}")).collect();
    for stage in ["unit_merge_source_retry", "unit_merge_raw_rows"] {
        let mut wire = serde_json::to_value(&template).unwrap();
        encoded_owner_causes(&mut wire)["branch_owners"] =
            json!({"limit": query.limit, "owners": owners});
        let unit: UnitExecutionResult = serde_json::from_value(wire).unwrap();
        let rows = unit.rows.len();
        let owner_bytes = unit.gap_receipt.estimated_branch_owner_bytes();
        let row_bytes = std::mem::size_of_val(&unit.rows[0]);
        assert!(owner_bytes >= unit.rows.capacity().max(4) * row_bytes);
        assert!(unit.gap_receipt.affected_branch_owners().is_some());
        let memory = ExecutionMemoryBudget::new(16 * 1024 * 1024, None);
        super::super::pipeline::set_e1a_pressure_stage(Some(stage));
        let merged = merge_unit_rows_in_scope(
            &query,
            [unit],
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
        );
        super::super::pipeline::set_e1a_pressure_stage(None);
        assert_eq!(
            merged.items.len(),
            rows,
            "{stage}: {:?}",
            merged.diagnostics
        );
        assert!(!merged.truncated, "{stage}: {:?}", merged.diagnostics);
        assert!(
            merged.gap_receipt.affected_branch_owners().is_none(),
            "{stage}"
        );
        assert!(matches!(merged.reuse, ReuseVerdict::ExecutionDependent(_)));
        assert!(
            !merged.diagnostics.iter().any(is_pipeline_byte_refusal),
            "{stage}: {:?}",
            merged.diagnostics
        );
        drop(merged);
        assert_eq!(memory.local_live_bytes(), 0);
    }
}

#[test]
fn value_transfer_evidence_is_located_at_the_selected_port() {
    // Two actuals of one call: each row's detailed byte span and source hash
    // are those of its own actual, not of the call event both share.
    let source = "fn sink(a: i32, b: i32) {}\nfn f(x: i32, y: i32) { sink(x, y); }\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"evidence_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(result-detail full (value-transfers :port argument :depth 0 (procedure-of (function :name "f"))))"#,
    )
    .unwrap();
    let whole = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(whole.evidence.len(), 2, "{whole:#?}");
    let slices: Vec<_> = whole
        .evidence
        .iter()
        .map(|evidence| {
            let span = evidence.byte_span.clone().expect("a located argument");
            (
                source[span].to_owned(),
                evidence.source_slice_sha256.expect("a hashed slice"),
            )
        })
        .collect();
    let mut texts: Vec<_> = slices.iter().map(|(text, _)| text.as_str()).collect();
    texts.sort_unstable();
    assert_eq!(texts, ["x", "y"], "{slices:?}");
    assert_ne!(slices[0].1, slices[1].1);
}

#[test]
fn invalidated_operands_withhold_rows_endpoints_and_native_prefixes() {
    use crate::structural::search::units::{
        reachability_operands::{
            call_reachability_source_encode, withhold_invalidated_call_reachability_sink,
            withhold_invalidated_call_reachability_source,
        },
        withhold_invalidated_intersect_prefix,
    };
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "sample.py",
            "def target():\n    pass\ndef caller():\n    target()\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = seed_files_of(&workspace);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query = CodeQuery::from_sexp("(enclosing-decl (language python (function)))").unwrap();
    let limits = CodeQueryExecutionLimits::default();
    let scope = || CodeQueryExecutionScope::for_seed_files(&files, &files);
    let source = execute_call_reachability_source(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        limits,
        None,
        scope(),
    );
    let access = crate::engine_impl::test_backend_access();
    assert!(
        !source.result.rows.is_empty(),
        "fixture must produce source rows: {:?}",
        source.result
    );
    let source =
        withhold_invalidated_call_reachability_source(access, workspace.analyzer(), None, source);
    assert!(source.result.rows.is_empty());
    assert!(matches!(
        source.result.completion,
        CodeQueryCompletion::Incomplete { .. }
    ));
    assert!(
        source
            .result
            .diagnostics
            .iter()
            .any(|d| d.code == CodeQueryDiagnosticCode::SemanticProviderFailed)
    );
    assert!(call_reachability_source_encode(access, &source, &query.plan).is_err());
    assert!(!source.native(access).reads_closed);
    assert!(
        source
            .native(access)
            .payload()
            .operands
            .iter()
            .all(Vec::is_empty)
    );
    assert!(matches!(
        source.result.reuse,
        ReuseVerdict::ExecutionDependent(_)
    ));
    let mut operands = CallReachabilityOperands::default();
    operands.insert_source(&query.plan, source);
    let prepared = operands.sources().values().next().unwrap();
    let execution = prepared
        .execution()
        .downcast_ref::<PlanExecution>()
        .unwrap();
    assert!(execution.rows.is_empty() && execution.is_truncated());
    let sink = execute_call_reachability_sink(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        limits,
        None,
        scope(),
    );
    assert!(
        !sink.result.rows.is_empty() || !sink.endpoints.is_empty(),
        "fixture must produce a sink: {sink:?}"
    );
    let sink = withhold_invalidated_call_reachability_sink(workspace.analyzer(), None, sink);
    assert!(sink.result.rows.is_empty() && sink.endpoints.is_empty());
    assert!(matches!(
        sink.result.completion,
        CodeQueryCompletion::Incomplete { .. }
    ));
    assert!(matches!(
        sink.result.reuse,
        ReuseVerdict::ExecutionDependent(_)
    ));
    let intersection = CodeQuery::from_sexp("(intersect (enclosing-decl (language python (function))) (enclosing-decl (language python (function))))").unwrap();
    let mut prefix = crate::structural::search::execute_intersect_prefix(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &intersection,
        limits,
        None,
        scope(),
    );
    assert!(
        prefix
            .payload()
            .operands
            .iter()
            .any(|rows| !rows.is_empty()),
        "fixture must produce prefix rows"
    );
    withhold_invalidated_intersect_prefix(access, workspace.analyzer(), None, &mut prefix);
    assert!(prefix.payload().operands.iter().all(Vec::is_empty) && !prefix.reads_closed);
    assert!(matches!(
        prefix.completion,
        CodeQueryCompletion::Incomplete { .. }
    ));
    assert!(matches!(prefix.reuse, ReuseVerdict::ExecutionDependent(_)));
}

#[test]
#[hardwon("#22111: prefix continuations use whole-plan step caps for root unions")]
fn prefix_continuation_union_22111() {
    use brokk_bifrost_rql_api::query::PlanPartitioning;
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("a.ts", "function a() {}\nfunction b() {}\n")
        .file("b.ts", "function c() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(union (enclosing-decl (function :name \"a\")) (enclosing-decl (function :name \"b\")) (enclosing-decl (function :name \"c\")))",
    ).unwrap();
    let engine = brokk_bifrost_rql_api::engine::engine();
    assert!(
        engine.unit_step_output_caps(&query).len()
            > engine.ordinary_plan_step_output_caps(&query).len()
    );
    assert!(matches!(
        PlanPartitioning::classify_for_prefix(&query.plan),
        PlanPartitioning::Prefix { .. }
    ));
    let files = plan_seed_files(&query.plan, &workspace.analyzer().analyzed_files());
    let limits = CodeQueryExecutionLimits::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let prefixes = || {
        files
            .iter()
            .map(|file| {
                let prefix = execute_intersect_prefix(
                    workspace.analyzer(),
                    &flow,
                    Some(&workspace),
                    &query,
                    limits,
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
                );
                assert_eq!(prefix.reached_limit(&query, &limits), None);
                let tight = CodeQueryExecutionLimits {
                    max_pipeline_rows: 1,
                    ..limits
                };
                assert!(matches!(
                    prefix.reached_limit(&query, &tight),
                    Some(MergedLimit::StepOutputs | MergedLimit::PipelineRows)
                ));
                prefix
            })
            .collect()
    };
    let selector = continue_selector_intersect_prefix(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        limits,
        None,
        &files,
        prefixes(),
        CodeQueryExecutionScope::whole_workspace(),
    )
    .into_merged_rows(&query);
    assert_eq!(
        selector.step_output_caps.len(),
        selector.budgeted_work.step_outputs.as_ref().unwrap().len()
    );
    assert_eq!(selector.reached_limit(&limits, query.limit), None);
    let detailed = continue_intersect_prefix(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        limits,
        None,
        &files,
        prefixes(),
        CodeQueryExecutionScope::whole_workspace(),
    )
    .into_merged_rows(&query);
    assert_eq!(
        detailed.step_output_caps.len(),
        detailed.budgeted_work.step_outputs.as_ref().unwrap().len()
    );
    assert_eq!(detailed.reached_limit(&limits, query.limit), None);
    let whole = whole_execution(&workspace, &query);
    assert_eq!(
        selector
            .items
            .iter()
            .map(|row| (&row.path, &row.terminal))
            .collect::<Vec<_>>(),
        projected(&whole.result.results)
            .iter()
            .map(|row| (&row.path, &row.terminal))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        detailed
            .items
            .iter()
            .map(|row| (&row.path, &row.terminal))
            .collect::<Vec<_>>(),
        selector
            .items
            .iter()
            .map(|row| (&row.path, &row.terminal))
            .collect::<Vec<_>>()
    );
    let withheld = continue_selector_intersect_prefix(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        limits,
        None,
        &files,
        Vec::new(),
        CodeQueryExecutionScope::whole_workspace(),
    )
    .into_merged_rows(&query);
    assert!(withheld.truncated);
    assert!(withheld.reached_limit(&limits, query.limit).is_some());
}
