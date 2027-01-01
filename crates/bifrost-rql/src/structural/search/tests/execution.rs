use super::contracts::assert_serial_profile_reconciles;
use super::*;
use crate::analyzer::CodeUnitIndex;
use crate::analyzer::semantic::{
    SemanticBudget, SemanticBudgetDimension, SemanticEffect, SemanticRequest, SemanticValueKind,
    ValueFlowKind,
};
use crate::analyzer::semantic_model::{
    CatalogOptions, CompilerOptions, DependencyPackLimits, SemanticModelActivationEvidence,
    SemanticModelActivationRequest, SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome,
    SemanticPackCatalog, SessionPackSource, SessionPackSourceKind, SourceFormat,
    acquire_active_semantic_models, compile_source,
};
use crate::analyzer::usages::effects::EffectCoverage;
use crate::cancellation::CancellationToken;
use brokk_bifrost_test_macros::hardwon;
use semver::Version;

#[test]
#[hardwon("#21117: occurrence-target diagnostics must not group sites across files")]
fn occurrence_target_diagnostics_are_grouped_per_file() {
    use crate::structural::search::{
        CodeQueryExecutionScope, execute_code_query_unit, merge_unit_rows,
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for path in ["a.py", "b.py"] {
        // #21178/#21307: the nested write is not an admitted receiver write,
        // so the annotation-only field stays runtime-unbound and the
        // occurrence target stays undecided.
        ProjectFile::new(root.clone(), path)
            .write("class Box:\n    field: object\n    def __init__(self):\n        def assign():\n            self.field = None\n        assign()\n")
            .unwrap();
    }
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
    let query = CodeQuery::from_sexp("(occurrence-target (occurrences-in :class reference :role member_position (language python (assignment :left (field_access :object (identifier (name \"self\")))))))").unwrap();
    let result = execute_internal(
        &analyzer,
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        false,
    );
    let diagnostics: Vec<_> = result
        .result
        .diagnostics
        .semantic()
        .iter()
        .filter(|d| d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial)
        .collect();
    assert_eq!(diagnostics.len(), 2, "{result:#?}");
    let paths: BTreeSet<_> = diagnostics
        .iter()
        .map(|d| d.source.as_ref().unwrap().path.as_str())
        .collect();
    assert_eq!(paths, BTreeSet::from(["a.py", "b.py"]));
    for diagnostic in diagnostics {
        assert_eq!(
            diagnostic.origin_paths,
            DiagnosticOriginPaths::single_portable_path(&diagnostic.source.as_ref().unwrap().path)
        );
    }
    let files = analyzer.analyzed_files();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let run = |scope| {
        execute_code_query_unit(
            &analyzer,
            &flow,
            None,
            &query,
            Default::default(),
            None,
            scope,
        )
    };
    let whole = run(CodeQueryExecutionScope::whole_workspace());
    let units: Vec<_> = files
        .iter()
        .map(|file| {
            run(CodeQueryExecutionScope::for_seed_files(
                std::slice::from_ref(file),
                &files,
            ))
        })
        .collect();
    let sliced = merge_unit_rows(&query, units);
    let canonical = |diagnostics: &[CodeQueryDiagnostic]| {
        let mut result: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial)
            .map(|d| serde_json::to_string(d).unwrap())
            .collect();
        result.sort();
        result
    };
    assert_eq!(
        canonical(&whole.diagnostics),
        canonical(&sliced.diagnostics)
    );
    let whole_sites = whole.gap_sites.select(32);
    assert_eq!(whole_sites.0.len(), 2, "{whole_sites:#?}");
    assert_eq!(whole_sites.1, 0);
    assert!(whole_sites.0.iter().all(|site| site.occurrences == 1));
    assert_eq!(whole_sites, sliced.gap_sites.select(32));
}

#[test]
#[hardwon("#21805: candidates-of returned a silent empty answer for an open member selection")]
fn candidate_trace_read_gap_only_has_no_selection_gap() {
    use crate::analyzer::structural::occurrence_rows::{
        OccurrenceDerivationOptions, occurrences_for_file_with_options,
    };
    use crate::analyzer::usages::get_definition::test_support::with_navigation_gap;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), "main.py");
    let source = "value = 1
result = value
";
    file.write(source).unwrap();
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
    let offset = source.rfind("value").unwrap();
    let rows = with_navigation_gap(offset, || {
        occurrences_for_file_with_options(
            &analyzer,
            &file,
            OccurrenceDerivationOptions::WITH_CANDIDATES,
            &CancellationToken::default(),
        )
        .unwrap()
    });
    let row = rows
        .rows
        .iter()
        .find(|row| row.range.start_byte == offset)
        .unwrap();
    assert!(row.candidates.is_some());
    assert!(row.resolution_incompleteness.is_some());
    assert!(row.selection_incompleteness.is_none(), "{row:#?}");
}

#[test]
#[hardwon("#21805: candidates-of returned a silent empty answer for an open member selection")]
fn candidate_selection_gap_refuses_exhausted_memory_budget() {
    use crate::analyzer::structural::occurrence_rows::occurrences_for_file;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), "main.py");
    file.write("object.member()\n").unwrap();
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
    let row = occurrences_for_file(&analyzer, &file, &CancellationToken::default())
        .unwrap()
        .rows
        .into_iter()
        .next()
        .unwrap();
    // Inline selection classes add no heap to candidate rows or trace copies.
    let candidate = Arc::new(
        crate::analyzer::usages::get_definition::TraceCandidate::selected(
            crate::analyzer::usages::get_definition::TraceCandidateRef::Intrinsic {
                name: "member".into(),
            },
            None,
        ),
    );
    let make_candidate =
        |row: crate::analyzer::structural::occurrence_rows::OccurrenceRow| CandidateValue {
            occurrence: Arc::new(row),
            candidate: Arc::clone(&candidate),
            ordinal: 0,
            completeness: crate::analyzer::usages::get_definition::TraceCompleteness::SelectionOnly,
        };
    let plain = make_candidate(row.clone());
    let mut open_row = row.clone();
    open_row.selection_incompleteness = Some(
        crate::analyzer::structural::occurrence_rows::SelectionIncompleteness {
            label: None,
            execution_cause: None,
        },
    );
    assert_eq!(
        std::mem::size_of_val(&row),
        std::mem::size_of_val(&open_row)
    );
    let open = make_candidate(open_row);
    let ordinary = memory_accounting::pipeline_value_heap_bytes(
        &PipelineValue::ResolutionCandidate(Box::new(plain.clone())),
    );
    let charged = memory_accounting::pipeline_value_heap_bytes(
        &PipelineValue::ResolutionCandidate(Box::new(open.clone())),
    );
    assert_eq!(charged, ordinary);
    assert_eq!(
        memory_accounting::pipeline_trace_value_heap_bytes(
            &PipelineTraceValue::ResolutionCandidate(Box::new(open))
        ) - memory_accounting::pipeline_trace_value_heap_bytes(
            &PipelineTraceValue::ResolutionCandidate(Box::new(plain))
        ),
        charged - ordinary,
    );

    let mut groups = pipeline::OccurrenceTargetGroups::new();
    let budget = ExecutionMemoryBudget::new(1, None);
    let mut seed_cache = SeedMemo::default();
    let mut diagnostics = Vec::new();
    let mut reuse = ReuseVerdict::Content;
    assert!(!pipeline::record_occurrence_gap(
        &mut groups,
        &budget,
        &mut seed_cache,
        &row,
        &analyzer,
        &mut diagnostics,
        &mut reuse,
        pipeline::OccurrenceGap::Selection,
        None,
        None,
    ));
    assert!(groups.is_empty());
    assert_eq!(reuse, EXECUTION_DEPENDENT);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted),
        "{diagnostics:#?}"
    );

    // A later row arriving first must not determine the primary site. Both
    // locations are recorded while one charged group holds the summary.
    let mut first = row.clone();
    first.range.start_byte = 1;
    first.range.end_byte = 2;
    first.range.start_line = 1;
    first.range.end_line = 1;
    first.start_column = 2;
    first.end_column = 3;
    let mut later = first.clone();
    later.range.start_byte = 4;
    later.range.end_byte = 5;
    later.start_column = 5;
    later.end_column = 6;
    let mut groups = pipeline::OccurrenceTargetGroups::new();
    let bytes = pipeline::occurrence_target_group_bytes(&groups, &file);
    let budget = ExecutionMemoryBudget::new(bytes, None);
    let mut diagnostics = Vec::new();
    let mut reuse = ReuseVerdict::Content;
    let capture = GapSiteCapture::enter();
    for row in [&later, &first] {
        assert!(pipeline::record_occurrence_gap(
            &mut groups,
            &budget,
            &mut seed_cache,
            row,
            &analyzer,
            &mut diagnostics,
            &mut reuse,
            pipeline::OccurrenceGap::Selection,
            None,
            None,
        ));
        assert_eq!(budget.local_live_bytes(), bytes);
    }
    pipeline::flush_occurrence_target_sites(&mut groups, &analyzer, &mut diagnostics, &mut reuse);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].source.as_ref().unwrap().start_byte, 1);
    assert!(
        diagnostics[0]
            .message
            .contains("candidate selection is incomplete (content; 2 observations)")
    );
    let (sites, omitted) = capture.finish().select(10);
    assert_eq!(sites.len(), 2);
    assert_eq!(omitted, 0);
}

#[test]
#[hardwon("#21117: operational occurrence-target gaps must retain global attribution")]
fn occurrence_target_operational_gap_is_global() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), "a.py");
    file.write("x = 1\n").unwrap();
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
    let mut groups = pipeline::OccurrenceTargetGroups::new();
    for cause in [None, Some(DerivationExecutionCause::Budget)] {
        groups
            .entry((
                file.clone(),
                pipeline::OccurrenceGap::Target("incomplete"),
                cause,
            ))
            .or_insert_with(pipeline::OccurrenceTargetSummary::with_capacity)
            .record(
                Some((
                    0,
                    1,
                    CodeQueryRange {
                        start_line: 1,
                        start_column: 1,
                        end_line: 1,
                        end_column: 2,
                    },
                )),
                "x",
            );
    }
    groups
        .get_mut(&(file, pipeline::OccurrenceGap::Target("incomplete"), None))
        .unwrap()
        .record(None, "unplaced");
    let mut diagnostics = Vec::new();
    let mut reuse = ReuseVerdict::Content;
    pipeline::flush_occurrence_target_sites(&mut groups, &analyzer, &mut diagnostics, &mut reuse);
    assert_eq!(diagnostics.len(), 2);
    assert!(diagnostics[0].message.contains("unplaced"));
    assert_eq!(diagnostics[0].incompleteness, Incompleteness::Content);
    assert_eq!(
        diagnostics[0].origin_paths,
        DiagnosticOriginPaths::single_portable_path("a.py")
    );
    assert_eq!(
        diagnostics[1].incompleteness,
        Incompleteness::Operational(DerivationExecutionCause::Budget)
    );
    assert_eq!(diagnostics[1].origin_paths, DiagnosticOriginPaths::Global);
}

#[cfg(unix)]
#[test]
#[hardwon("#21117: non-UTF-8 occurrence paths must not become lossy file attribution")]
fn occurrence_target_non_utf8_path_has_global_origin() {
    use std::os::unix::ffi::OsStringExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(
        root.clone(),
        std::ffi::OsString::from_vec(b"bad\xff.py".to_vec()),
    );
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
    let mut groups = pipeline::OccurrenceTargetGroups::new();
    groups
        .entry((file, pipeline::OccurrenceGap::Target("incomplete"), None))
        .or_insert_with(pipeline::OccurrenceTargetSummary::with_capacity)
        .record(None, "missing");
    let mut diagnostics = Vec::new();
    let mut reuse = ReuseVerdict::Content;
    pipeline::flush_occurrence_target_sites(&mut groups, &analyzer, &mut diagnostics, &mut reuse);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].origin_paths, DiagnosticOriginPaths::Global);
    assert!(diagnostics[0].source.is_none());
    assert!(diagnostics[0].message.contains("missing"));
}

#[test]
#[hardwon(
    "#21117: occurrence columns and duplicate gap observations must survive bounded sampling"
)]
fn occurrence_target_columns_and_duplicate_observations() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), "main.py");
    let long = "a".repeat(300);
    let source = format!(
        "# \u{e9}\r\nclass Box:\r    {long}: object\n    def run(self):\r\n        self.{long} = self.{long}\n"
    );
    file.write(&source).unwrap();
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
    let rows = crate::analyzer::structural::occurrence_rows::occurrences_for_file(
        &analyzer,
        &file,
        &CancellationToken::default(),
    )
    .unwrap();
    assert!(!rows.rows.is_empty());
    let starts = brokk_bifrost_core::text_utils::compute_line_starts(&source);
    for row in &rows.rows {
        assert_eq!(
            row.start_column,
            brokk_bifrost_core::text_utils::line_column_for_offset(
                &source,
                &starts,
                row.range.start_byte
            )
            .1
        );
        assert_eq!(
            row.end_column,
            brokk_bifrost_core::text_utils::line_column_for_offset(
                &source,
                &starts,
                row.range.end_byte
            )
            .1
        );
    }
    let query =
        CodeQuery::from_sexp("(occurrence-target (occurrences :role [member_position]))").unwrap();
    let result = execute_internal(
        &analyzer,
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        false,
    );
    let (sites, _) = result.gap_sites.select(32);
    let same_line: Vec<_> = sites.iter().filter(|site| {
        matches!(&site.site, GapSite::Site { location: Some(location), .. } if location.start_line == Some(5))
    }).collect();
    assert_eq!(same_line.len(), 2, "{sites:#?}");

    let run = |reverse: bool| {
        let capture = GapSiteCapture::enter();
        let mut groups = pipeline::OccurrenceTargetGroups::new();
        let mut indices: Vec<_> = (0..20).collect();
        indices.extend([0, 19]);
        if reverse {
            indices.reverse();
        }
        for i in indices {
            let range = CodeQueryRange {
                start_line: 1,
                start_column: i + 1,
                end_line: 1,
                end_column: i + 2,
            };
            let spelling = format!("name{i}");
            let group = groups
                .entry((
                    file.clone(),
                    pipeline::OccurrenceGap::Target("incomplete"),
                    None,
                ))
                .or_insert_with(pipeline::OccurrenceTargetSummary::with_capacity);
            GapCapture::record_gap_site(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                pipeline::occurrence_target_gap_site(
                    &file,
                    &pipeline::OccurrenceGap::Target("incomplete"),
                    i,
                    i + 1,
                    &spelling,
                    &range,
                ),
            );
            group.record(Some((i, i + 1, range)), &spelling);
        }
        let mut diagnostics = Vec::new();
        let mut reuse = ReuseVerdict::Content;
        pipeline::flush_occurrence_target_sites(
            &mut groups,
            &analyzer,
            &mut diagnostics,
            &mut reuse,
        );
        assert_eq!(diagnostics[0].source.as_ref().unwrap().start_byte, 0);
        assert!(diagnostics[0].message.contains("22 observations"));
        let result = capture.finish().select(32);
        assert_eq!(result.0.len(), 20);
        assert_eq!(result.1, 0);
        assert_eq!(
            result.0.iter().filter(|site| site.occurrences == 2).count(),
            2
        );
        result
    };
    assert_eq!(run(false), run(true));

    // A primary occurrence reached by two branches with different companions
    // must keep the same stable per-site cause and combine observations.
    let capture = GapSiteCapture::enter();
    let range_for = |i: usize| CodeQueryRange {
        start_line: 1,
        start_column: i + 1,
        end_line: 1,
        end_column: i + 2,
    };
    for companion in [None, Some(1usize)] {
        let mut groups = pipeline::OccurrenceTargetGroups::new();
        let group = groups
            .entry((
                file.clone(),
                pipeline::OccurrenceGap::Target("incomplete"),
                None,
            ))
            .or_insert_with(pipeline::OccurrenceTargetSummary::with_capacity);
        GapCapture::record_gap_site(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            pipeline::occurrence_target_gap_site(
                &file,
                &pipeline::OccurrenceGap::Target("incomplete"),
                0,
                1,
                "name0",
                &range_for(0),
            ),
        );
        group.record(Some((0, 1, range_for(0))), "name0");
        if let Some(other) = companion {
            let spelling = format!("name{other}");
            GapCapture::record_gap_site(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                pipeline::occurrence_target_gap_site(
                    &file,
                    &pipeline::OccurrenceGap::Target("incomplete"),
                    other,
                    other + 1,
                    &spelling,
                    &range_for(other),
                ),
            );
            group.record(Some((other, other + 1, range_for(other))), &spelling);
        }
        let mut diagnostics = Vec::new();
        let mut reuse = ReuseVerdict::Content;
        pipeline::flush_occurrence_target_sites(
            &mut groups,
            &analyzer,
            &mut diagnostics,
            &mut reuse,
        );
        assert!(diagnostics[0].source.is_some());
    }
    let (merged_sites, omitted) = capture.finish().select(32);
    assert_eq!(omitted, 0);
    assert_eq!(merged_sites.len(), 2, "{merged_sites:#?}");
    assert_eq!(merged_sites[0].occurrences, 2, "{merged_sites:#?}");
    assert_eq!(merged_sites[1].occurrences, 1, "{merged_sites:#?}");
}

#[test]
#[hardwon(
    "#21117: admitted occurrence groups must accept late long spellings without refusing while new-group refusal flushes and marks execution-dependent"
)]
fn occurrence_target_tight_budget_admitted_group_and_new_group_refusal() {
    use crate::analyzer::structural::occurrence_rows::{OccurrenceTarget, occurrences_for_file};
    use crate::analyzer::usages::get_definition::DefinitionLookupStatus;
    use crate::structural::search::{CodeQueryExecutionScope, execute_code_query_unit};
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let main_file = ProjectFile::new(root.clone(), "main.py");
    let other_file = ProjectFile::new(root.clone(), "other.py");
    let prefix = "z".repeat(300);
    let annotations = (0..25)
        .map(|i| format!("    {prefix}_{i:02}: object\n"))
        .collect::<String>();
    let writes = (0..25)
        // #21178/#21307: nested writes are not admitted receiver writes.
        .map(|i| format!("            self.{prefix}_{i:02} = None\n"))
        .collect::<String>();
    main_file
        .write(format!(
            "def helper():\n    return 1\n\nclass Box:\n{annotations}    def __init__(self):\n        def assign():\n{writes}        assign()\ndef call_helper():\n    return helper()\n"
        ))
        .unwrap();
    other_file.write("x = 1\n").unwrap();
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
    let query = CodeQuery::from_sexp("(occurrence-target (occurrences))").unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let unlimited = execute_code_query_unit(
        &analyzer,
        &flow,
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let has_helper = |rows: &[UnitRow]| {
        rows.iter().any(|row| {
            matches!(
                row.item.terminal.as_ref(),
                Some(UnitRowItemTerminal::Declaration { fq_name, .. })
                    if fq_name.as_ref() == "main.helper"
            )
        })
    };
    assert!(
        has_helper(&unlimited.rows),
        "resolved target must be returned: {:#?}",
        unlimited.rows
    );
    let tight_budget = ExecutionMemoryBudget::new(unlimited.budgeted_work.peak_tracked_bytes, None);
    let tight = execute_code_query_unit(
        &analyzer,
        &flow,
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(tight_budget),
    );
    assert!(
        !tight
            .diagnostics
            .iter()
            .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted),
        "{:#?}",
        tight.diagnostics
    );
    assert!(
        has_helper(&tight.rows),
        "resolved target must survive tight budget: {:#?}",
        tight.rows
    );
    let partial = tight
        .diagnostics
        .iter()
        .find(|d| d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial)
        .unwrap();
    assert!(partial.source.is_some());
    assert!(partial.message.contains("observations"), "{partial:#?}");

    // Directly prove zero additional reservation for 25 late 1,000-byte spellings
    // inside an admitted group, followed by genuine new-group refusal on other.py.
    let template = occurrences_for_file(&analyzer, &main_file, &CancellationToken::default())
        .unwrap()
        .rows
        .into_iter()
        .next()
        .unwrap();
    let make_row = |file: &ProjectFile, start_byte: usize, spelling: String| {
        let mut row = template.clone();
        row.file = file.clone();
        row.range.start_byte = start_byte;
        row.range.end_byte = start_byte + 4;
        row.range.start_line = 1;
        row.range.end_line = 1;
        row.start_column = start_byte + 1;
        row.end_column = start_byte + 5;
        row.raw_spelling = spelling;
        row.decoded_spelling = None;
        row.target = OccurrenceTarget::Unresolved(DefinitionLookupStatus::Incomplete);
        row.resolution_incompleteness = None;
        row
    };
    let mut groups = pipeline::OccurrenceTargetGroups::new();
    let one_group_bytes = pipeline::occurrence_target_group_bytes(&groups, &main_file);
    let budget = ExecutionMemoryBudget::new(one_group_bytes, None);
    let mut seed_cache = SeedMemo::default();
    let mut diagnostics = Vec::new();
    let mut reuse = ReuseVerdict::Content;
    let capture = GapSiteCapture::enter();

    let first = make_row(&main_file, 0, "first_site".to_owned());
    assert!(pipeline::record_occurrence_target_undecided(
        &mut groups,
        &budget,
        &mut seed_cache,
        &first,
        &analyzer,
        &mut diagnostics,
        &mut reuse,
    ));
    assert_eq!(budget.local_live_bytes(), one_group_bytes);
    for i in 1..=25usize {
        let late = make_row(&main_file, i * 10, format!("{}_{i}", "x".repeat(1_000)));
        assert!(pipeline::record_occurrence_target_undecided(
            &mut groups,
            &budget,
            &mut seed_cache,
            &late,
            &analyzer,
            &mut diagnostics,
            &mut reuse,
        ));
    }
    assert_eq!(budget.local_live_bytes(), one_group_bytes);
    assert!(diagnostics.is_empty());
    assert_eq!(reuse, ReuseVerdict::Content);

    let second_file_row = make_row(&other_file, 0, "other_site".to_owned());
    assert!(!pipeline::record_occurrence_target_undecided(
        &mut groups,
        &budget,
        &mut seed_cache,
        &second_file_row,
        &analyzer,
        &mut diagnostics,
        &mut reuse,
    ));
    assert!(groups.is_empty());
    assert_eq!(reuse, EXECUTION_DEPENDENT);
    assert!(
        budget.local_live_bytes() > 0 && budget.local_live_bytes() <= one_group_bytes,
        "retained occurrence diagnostic must remain charged while live: {} vs {}",
        budget.local_live_bytes(),
        one_group_bytes
    );
    assert!(
        diagnostics.iter().any(|d| {
            d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
                && d.exhausted_roots
                    .iter()
                    .any(|root| root.stage.as_deref() == Some("pipeline_occurrence_target_sites"))
        }),
        "{diagnostics:#?}"
    );
    let flushed = diagnostics
        .iter()
        .find(|d| d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial)
        .unwrap();
    assert_eq!(flushed.source.as_ref().unwrap().path, "main.py");
    assert!(flushed.message.contains("26 observations"), "{flushed:#?}");
    drop(diagnostics);
    assert_eq!(
        budget.local_live_bytes(),
        0,
        "dropping flushed occurrence diagnostics must release their retained charge"
    );
    let (sites, omitted) = capture.finish().select(32);
    assert_eq!(sites.len(), 27, "{sites:#?}");
    assert_eq!(omitted, 0);
    assert!(
        sites.iter().any(
            |site| matches!(&site.site, GapSite::Site { file, .. } if file.as_str() == "other.py")
        ),
        "refusing row must still be recorded in GapCapture: {sites:#?}"
    );
}

#[test]
#[hardwon("#21117: occurrence-target gaps retain sites beyond diagnostic related locations")]
fn occurrence_target_gap_sites_are_independent_of_related_limit() {
    for count in [1usize, 20, 35] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let annotations = (0..count)
            .map(|i| format!("    value_{i}: object\n"))
            .collect::<String>();
        let writes = (0..count)
            // #21178/#21307: nested writes are not admitted receiver writes.
            .map(|i| format!("            self.value_{i} = None\n"))
            .collect::<String>();
        ProjectFile::new(root.clone(), "main.py")
            .write(format!(
                "class Box:\n{annotations}    def __init__(self):\n        def assign():\n{writes}        assign()\n"
            ))
            .unwrap();
        let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
        let query = CodeQuery::from_sexp("(occurrence-target (occurrences-in :class reference :role member_position (language python (assignment :left (field_access :object (identifier (name \"self\")))))))").unwrap();
        let result = execute_internal(
            &analyzer,
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            None,
            false,
        );
        let diagnostics: Vec<_> = result
            .result
            .diagnostics
            .semantic()
            .iter()
            .filter(|d| d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial)
            .collect();
        assert_eq!(diagnostics.len(), 1, "{result:#?}");
        assert!(diagnostics[0].related.is_empty());
        assert!(diagnostics[0].source.is_some());
        let (sites, omitted) = result.gap_sites.select(32);
        assert_eq!(sites.len(), count.min(32), "{sites:#?}");
        assert!(sites.iter().all(|site| site.occurrences == 1), "{sites:#?}");
        assert_eq!(omitted, count.saturating_sub(32) as u64);
    }
}

#[test]
#[hardwon(
    "73e64410abdd: successful set retry retained the discarded attempt's reached depth status"
)]
fn set_retry_replaces_discarded_depth_status() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for file in 0..3 {
        let source = (0..8)
            .map(|item| format!("pub fn f{file}_{item}() {{}}\n"))
            .collect::<String>();
        ProjectFile::new(root.clone(), format!("part{file}.rs"))
            .write(&source)
            .unwrap();
    }
    ProjectFile::new(root.clone(), "lib.rs")
        .write("mod part0; mod part1; mod part2; mod part3; fn root() { part3::middle(); }\n")
        .unwrap();
    ProjectFile::new(root.clone(), "part3.rs")
        .write("pub fn middle() { leaf(); }\npub fn leaf() {}\n")
        .unwrap();
    ProjectFile::new(root.clone(), "tiny.py")
        .write("def tiny(): pass\n")
        .unwrap();
    let workspace = two_language_analyzer(&root);
    let analyzer = workspace.analyzer();
    let bounded = "(callees :depth 1 (enclosing-decl (language rust (function))))";
    let query = CodeQuery::from_sexp(bounded).unwrap();
    let full = scan_only_run(analyzer, &query, CodeQueryExecutionLimits::default());
    assert!(!full.result.truncated, "{full:?}");
    assert_eq!(
        full.result.depth_bound_status,
        Some(DepthBoundStatus::NotReached)
    );
    let second = CodeQuery::from_sexp("(enclosing-decl (language python (function)))").unwrap();
    let second_full = scan_only_run(analyzer, &second, CodeQueryExecutionLimits::default());
    let union = CodeQuery::from_sexp(&format!(
        "(union {bounded} (enclosing-decl (language python (function))))"
    ))
    .unwrap();
    // The first grant is below the complete Rust scan cost, but the total
    // leaves room to retry after the small Python branch returns its share.
    let scan_limit = usize::try_from(full.work.fact_nodes + second_full.work.fact_nodes)
        .unwrap()
        .saturating_mul(3)
        .div_ceil(2);
    assert!(scan_limit.div_ceil(2) < usize::try_from(full.work.fact_nodes).unwrap());
    let limited = scan_only_run(
        analyzer,
        &union,
        CodeQueryExecutionLimits {
            max_fact_nodes: scan_limit,
            ..CodeQueryExecutionLimits::default()
        },
    );
    assert!(!limited.result.truncated, "{limited:?}");
    assert_eq!(
        limited.result.depth_bound_status,
        full.result.depth_bound_status
    );
    let mut expected = result_identities(&full.result);
    expected.extend(result_identities(&second_full.result));
    expected.sort_by_key(ToString::to_string);
    assert_eq!(result_identities(&limited.result), expected);
}

#[test]
fn call_depth_status_uses_minimal_set_depth_without_changing_bounded_rows() {
    use sha2::Digest as _;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn root() { left(); right(); }\nfn left() { right(); }\nfn right() { leaf(); }\nfn leaf() {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    // The bounded BFS row path is unchanged from master; only the post-traversal
    // status probe is new. Freeze full serialized rows, including provenance.
    let mut prior_query_key_material = None;
    for (depth, expected_count, expected_status, expected_row_sha256) in [
        (
            1,
            2,
            DepthBoundStatus::Reached,
            "624e1062857e4cc2b2f4a79f06196d3acb6943e7b95b6a403c87e13a9003e3bd",
        ),
        (
            2,
            3,
            DepthBoundStatus::NotReached,
            "91b9ff93c08ea5beb923a9de933187242c3c9e0574ccf7f226802e6e3c944b1f",
        ),
        (
            3,
            3,
            DepthBoundStatus::NotReached,
            "8388a4a97da63cd24908b8410ab2da32c6785c491e6282ba5b148fcd16c2b7a1",
        ),
    ] {
        let query = CodeQuery::from_sexp(&format!(
            "(callees :depth {depth} (enclosing-decl (language rust (function (name \"root\")))))"
        ))
        .expect("bounded call query");
        let key_material = query.to_canonical_query_plan_json();
        if let Some(prior) = prior_query_key_material.replace(key_material) {
            assert_ne!(
                prior,
                query.to_canonical_query_plan_json(),
                "depth must enter prefix identity"
            );
        }
        let result = execute_workspace(&workspace, &flow, &query);
        let row_bytes = serde_json::to_vec(&result.results).expect("bounded rows serialize");
        assert_eq!(
            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                &sha2::Sha256::digest(&row_bytes).into(),
            ),
            expected_row_sha256,
            "bounded row bytes at depth {depth} changed"
        );
        assert_eq!(
            result.results.len(),
            expected_count,
            "depth {depth}: {result:#?}"
        );
        assert_eq!(result.depth_bound_status, Some(expected_status));
        assert_eq!(
            serde_json::to_value(&result).unwrap()["depth_bound_status"],
            serde_json::to_value(expected_status).unwrap()
        );
        assert_eq!(result.completion(), CodeQueryCompletion::Complete);
    }
}

#[test]
fn rust_module_decorator_query_selects_test_modules() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "#[cfg(test)] mod fixtures;\n#[cfg(test)] mod inline { fn helper() {} }\nmod prod;\n",
        )
        .file("src/fixtures.rs", "pub fn fixture_helper() {}\n")
        .file("src/prod.rs", "pub fn production_helper() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(language rust (module :decorators [(decorator (text/regex "^cfg\\(\\s*test\\s*\\)$"))]))"#,
    )
    .expect("Rust module decorator query");

    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(!result.truncated, "{result:#?}");
    assert!(result.diagnostics.is_empty(), "{result:#?}");
    let mut modules = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::StructuralMatch { value } => {
                assert_eq!(value.kind, "module", "{item:#?}");
                value.text.clone()
            }
            other => panic!("expected a structural module match, got {other:#?}"),
        })
        .collect::<Vec<_>>();
    modules.sort();
    assert_eq!(modules.len(), 2, "{result:#?}");
    assert!(
        modules.iter().any(|text| text.contains("fixtures")),
        "{modules:#?}"
    );
    assert!(
        modules.iter().any(|text| text.contains("inline")),
        "{modules:#?}"
    );
    assert!(
        modules.iter().all(|text| !text.contains("prod")),
        "{modules:#?}"
    );
}

#[test]
fn call_depth_status_ignores_edge_back_to_seed() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn root() { child(); }\nfn child() { root(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(callees :depth 1 (enclosing-decl (language rust (function (name \"root\")))))",
    )
    .expect("bounded call query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 1);
    assert_eq!(
        result.depth_bound_status,
        Some(DepthBoundStatus::NotReached)
    );
    assert_eq!(result.completion(), CodeQueryCompletion::Complete);
}

#[test]
fn call_depth_status_uses_all_seed_roots_as_one_bounded_set() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn root() { child(); }\nfn child() { leaf(); }\nfn leaf() {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_sexp("(callees :depth 1 (enclosing-decl (language rust (function))))")
            .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        result.depth_bound_status,
        Some(DepthBoundStatus::NotReached)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "73424603f285: an exact skipped intersect bound falsely made empty answers unknown"
)]
fn exact_short_circuit_does_not_reach_skipped_bound() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn root() { child(); }\nfn child() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(intersect (enclosing-decl (language rust (function (name \"missing\")))) (callees :depth 1 (enclosing-decl (language rust (function (name \"root\"))))))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty());
    assert_eq!(result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        result.depth_bound_status,
        Some(DepthBoundStatus::NotReached)
    );
}

#[test]
fn empty_bounded_call_query_still_reports_not_reached() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn present() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(callers :depth 1 (enclosing-decl (language rust (function (name \"missing\")))))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty());
    assert_eq!(result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        result.depth_bound_status,
        Some(DepthBoundStatus::NotReached)
    );
}

#[test]
fn call_depth_budget_stop_keeps_real_query_incompleteness() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn root() { child(); }\nfn child() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(callees :depth 1 (enclosing-decl (language rust (function (name \"root\")))))",
    )
    .unwrap();
    for max_pipeline_rows in 1..=3 {
        let result = execute_workspace_with_limits(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
            CodeQueryExecutionLimits {
                max_pipeline_rows,
                ..CodeQueryExecutionLimits::default()
            },
        );
        if max_pipeline_rows < 3 {
            assert!(matches!(
                result.completion(),
                CodeQueryCompletion::Incomplete { codes }
                    if codes.contains(&CodeQueryDiagnosticCode::PipelineBudgetExhausted)
            ));
            assert_eq!(result.depth_bound_status, Some(DepthBoundStatus::Unknown));
        } else {
            assert_eq!(result.completion(), CodeQueryCompletion::Complete);
            assert_eq!(
                result.depth_bound_status,
                Some(DepthBoundStatus::NotReached)
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#5113: procedure inventory references attributed class-body calls to the initializer"
)]
fn python_procedure_inventory_respects_class_body_ownership_holes() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "main.py",
            "marker()\nclass C:\n    marker()\n    def method(self):\n        marker()\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "name": "marker" },
        "steps": [{ "op": "procedure_of" }]
    }))
    .expect("enclosing procedure query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 2, "{result:#?}");
    assert_eq!(result.diagnostics.len(), 1, "{result:#?}");
    assert_eq!(
        result.diagnostics.semantic()[0].code,
        CodeQueryDiagnosticCode::NoEnclosingProcedure,
        "{result:#?}"
    );
}

#[test]
fn occurrence_targets_are_resolved_only_after_the_query_demands_them() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "struct Target;\nfn target() {}\nfn caller(_value: Target) { target(); missing(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();

    let identity_only = CodeQuery::from_sexp("(occurrences :role [type_operand callee_position])")
        .expect("identity-only occurrence query");
    let identity_result = execute_workspace(&workspace, &flow, &identity_only);
    assert_eq!(
        identity_result.results.len(),
        3,
        "{}",
        identity_result.render_text()
    );
    assert!(identity_result.results.iter().all(|item| {
        item.value
            .row()
            .field("target_kind")
            .expect("registered occurrence target field")
            == Some(CodeQueryRowScalarRef::ConstrainedEnum("not_derived"))
    }));

    let target_filter = CodeQuery::from_sexp(
        "(filter :where ((role eq (enum callee_position)) (target_kind eq (enum resolved))) (occurrences :role [type_operand callee_position]))",
    )
    .expect("target-dependent occurrence filter");
    let filtered = execute_workspace(&workspace, &flow, &target_filter);
    assert_eq!(filtered.results.len(), 1, "{}", filtered.render_text());
    let [resolved] = filtered.results.as_slice() else {
        panic!("the target filter keeps only the resolved call: {filtered:#?}");
    };
    let CodeQueryResultValue::Occurrence { value } = &resolved.value else {
        panic!("the filter keeps occurrence rows: {resolved:#?}");
    };
    assert_eq!(value.raw_spelling, "target");
    assert!(matches!(
        resolved.value.row().field("target_kind"),
        Ok(Some(CodeQueryRowScalarRef::ConstrainedEnum("resolved")))
    ));

    let target_step =
        CodeQuery::from_sexp("(occurrence-target (occurrences :role [callee_position]))")
            .expect("occurrence-target step");
    let targeted = execute_workspace(&workspace, &flow, &target_step);
    assert_eq!(targeted.results.len(), 1, "{}", targeted.render_text());
    let CodeQueryResultValue::Declaration { value } = &targeted.results[0].value else {
        panic!("the occurrence-target step returns declarations: {targeted:#?}");
    };
    assert_eq!(value.fq_name, "target");

    let target_projection = CodeQuery::from_sexp(
        "(project :columns (target_kind) (filter :where ((role eq (enum callee_position))) (occurrences :role [type_operand callee_position])))",
    )
    .expect("target projection after occurrence filtering");
    let projected = execute_workspace(&workspace, &flow, &target_projection);
    let mut target_kinds = projected
        .results
        .iter()
        .map(|item| {
            match item
                .value
                .row()
                .field("target_kind")
                .expect("registered occurrence target field")
            {
                Some(CodeQueryRowScalarRef::ConstrainedEnum(kind)) => kind,
                other => panic!("target projection has an enum value: {other:?}"),
            }
        })
        .collect::<Vec<_>>();
    target_kinds.sort_unstable();
    assert_eq!(target_kinds, ["resolved", "unresolved"]);
}

#[test]
fn java_result_obligation_keeps_unselected_jdk_calls_incomplete() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "App.java",
            "class App { void run(String value) { value.trim(); String kept = value.trim(); } }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_source(r#"(call-result-obligations (call-shape (call :callee "trim")))"#)
            .expect("reviewed obligation query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 2, "{}", result.render_text());
    let mut discarded = 0;
    let mut retained = 0;
    for item in &result.results {
        let CodeQueryResultValue::CallResultObligation { value } = &item.value else {
            panic!("the query publishes its own typed row: {item:#?}");
        };
        match value.result_use {
            "discarded" => {
                discarded += 1;
                assert!(value.terminal);
                assert_ne!(value.coverage, "exhaustive");
                assert!(value.reason.is_some());
            }
            "other_context" => {
                retained += 1;
                assert!(value.terminal);
                assert_eq!(value.coverage, "exhaustive");
                assert!(value.reason.is_none());
            }
            other => panic!("unexpected result-use classification: {other}"),
        }
    }
    assert_eq!((discarded, retained), (1, 1));
    assert!(matches!(
        result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
}

#[test]
fn native_go_result_obligation_projects_per_port_result_use() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "main.go",
            "package p\nfunc pair() (int, error) { return 1, nil }\nfunc sink(int, error) {}\nfunc run() { pair(); _, _ = pair(); sink(pair()); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_source(r#"(call-result-obligations (call-shape (call :callee "pair")))"#)
            .expect("native result-use query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let rows = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::CallResultObligation { value } => value,
            other => panic!("unexpected native result-use row: {other:#?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 6, "{}", result.render_text());
    assert_eq!(
        rows.iter()
            .filter(|row| row.result_use == "discarded")
            .count(),
        2
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row.result_use == "intentional_discard")
            .count(),
        2
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row.result_use == "consumed")
            .count(),
        2
    );
    assert!(rows.iter().all(|row| row.language == "go"));
    let native = rows
        .iter()
        .filter(|row| row.provenance == Some("native"))
        .collect::<Vec<_>>();
    assert_eq!(native.len(), 3, "{rows:#?}");
    assert!(native.iter().all(|row| {
        row.obligation_kind == Some("fallible_status")
            && row.obligation_basis == Some("static_signature")
            && !row.terminal
    }));
    assert!(
        native
            .iter()
            .any(|row| { row.result_use == "discarded" && row.result_ordinal == Some(1) })
    );
    assert!(native.iter().any(|row| {
        row.result_use == "intentional_discard"
            && row.result_use_detail == Some("go_blank_assignment")
            && row.result_ordinal == Some(1)
    }));
    assert!(rows.iter().any(|row| {
        row.result_use_detail == Some("go_blank_assignment") && row.result_ordinal == Some(0)
    }));
}

#[test]
#[hardwon("3c85d1e757bf: a bounded stop in the Go function-value proof surfaced as Content")]
fn go_function_value_proof_distinguishes_unsupported_content_from_cancellation() {
    use crate::analyzer::i_analyzer::capture_read_execution_cause;
    use crate::analyzer::read_ledger::DerivationExecutionCause;

    let source = "package p\ntype F func() error\ntype Fn[T any] func() error\nfunc named(f F) { f() }\nfunc generic(f Fn[int]) { f() }\n";
    let project = InlineTestProject::with_language(Language::Go)
        .file("main.go", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source(r#"(call-result-obligations (call-shape (call)))"#)
        .expect("Go function-value obligation query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.iter().any(|item| matches!(
        &item.value,
        CodeQueryResultValue::CallResultObligation { value }
            if value.range.start_line == 4
                && value.provenance == Some("native")
                && value.coverage == "exhaustive"
    )));
    assert!(result.results.iter().any(|item| matches!(
        &item.value,
        CodeQueryResultValue::CallResultObligation { value }
            if value.range.start_line == 5
                && value.reason == Some("dispatch_unresolved")
                && value.coverage == "open"
    )));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.incompleteness() == Incompleteness::Content })
    );

    let start_byte = source.find("f() }").expect("named function-value call");
    let file = ProjectFile::new(project.root().to_path_buf(), PathBuf::from("main.go"));
    let range = Range {
        start_byte,
        end_byte: start_byte + 3,
        start_line: 4,
        end_line: 4,
    };
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let semantic = SemanticQueryContext::new(
        &workspace,
        Some(&cancellation),
        CodeQuerySemanticLimits::default(),
    );
    let (obligations, cause) = capture_read_execution_cause(workspace.analyzer(), || {
        brokk_bifrost_go_analysis::analyzer::go_native_error_function_value_obligations(
            workspace.analyzer(),
            &file,
            range,
            semantic.cancellation(),
        )
    });
    assert!(obligations.is_none());
    assert_eq!(cause, Some(DerivationExecutionCause::Cancelled));
}

#[test]
#[hardwon(
    "#8036: native Go dropped the pre-#7954 stdlib callee identities, losing never-error exclusions"
)]
fn native_go_error_obligation_handles_signature_shapes_and_open_boundaries() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "main.go",
            "package p
import \"bytes\"
import \"fmt\"
import \"hash\"
import \"strings\"
type Runner interface { Run() error }
type Worker struct{}
type Fallible func() error
func (Worker) Run() error { return nil }
func fallible() (int, error) { return 1, nil }
func onlyError() error { return nil }
func corrected() error { if err := onlyError(); err != nil { return err }; return nil }
func blank() { _ = onlyError() }
func interfaceCall(r Runner) { r.Run() }
func knownFunctionValue() { var f func() error = onlyError; f() }
func excluded() { var b bytes.Buffer; b.Write(nil) }
func excludedBuilder() { var b strings.Builder; b.Write(nil) }
func excludedHash(h hash.Hash) { h.Write(nil) }
func fmtCall() { fmt.Print(\"\") }
func unresolved() { missing() }
func unknown(value any) { value() }
func direct() { fallible() }
func shadowed() {
    type error struct{}
    var f func() error = func() error { return error{} }
    f()
}
func parameterFunction(f func() error) { f() }
func namedFunctionValue(f Fallible) { f() }
func deferred() { defer onlyError() }
func spawned() { go onlyError() }
func recovered() { fallible( }
",
        )
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .expect("certified Go workspace");
    let query = CodeQuery::from_source(r#"(call-result-obligations (call-shape (call)))"#)
        .expect("native Go obligation query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let rows = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::CallResultObligation { value } => value,
            other => panic!("unexpected Go obligation row: {other:#?}"),
        })
        .collect::<Vec<_>>();
    let native_discarded = rows
        .iter()
        .filter(|row| row.provenance == Some("native") && row.result_use == "discarded")
        .collect::<Vec<_>>();
    assert!(
        native_discarded.len() >= 4,
        "expected direct, interface, and function-value native findings: {rows:#?}"
    );
    assert!(native_discarded.iter().all(|row| {
        row.obligation_kind == Some("fallible_status")
            && row.obligation_basis.is_some()
            && row.coverage == "exhaustive"
            && !row.terminal
    }));
    assert!(rows.iter().any(|row| {
        row.result_use == "intentional_discard"
            && row.result_use_detail == Some("go_blank_assignment")
            && row.provenance == Some("native")
    }));
    assert!(rows.iter().any(|row| {
        row.reason == Some("native_excluded_stdlib_never_error")
            && row.provenance.is_none()
            && row.terminal
    }));
    assert!(
        rows.iter()
            .filter(|row| {
                row.reason == Some("native_excluded_stdlib_never_error")
                    && row.provenance.is_none()
                    && row.terminal
            })
            .count()
            >= 3
    );
    assert!(rows.iter().any(|row| {
        row.range.start_line > 14
            && row.provenance == Some("native")
            && row.result_use == "discarded"
    }));
    assert!(rows.iter().any(|row| {
        row.range.start_line > 28
            && row.provenance == Some("native")
            && row.result_use == "discarded"
    }));
    assert!(rows.iter().any(|row| {
        row.reason == Some("dispatch_unresolved") || row.reason == Some("native_signature_unknown")
    }));
    assert!(rows.iter().any(|row| {
        row.range.start_line > 14
            && row.provenance.is_none()
            && row.reason == Some("dispatch_unresolved")
    }));
    assert!(rows.iter().any(|row| {
        row.result_use == "open" && row.range.start_line > 14 && row.coverage == "open"
    }));
}

fn java_result_obligation_workspace() -> (
    super::inline_project::BuiltInlineTestProject,
    crate::analyzer::WorkspaceAnalyzer,
) {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "src/App.java",
            "class App { void run(String value) { value.trim(); String kept = value.trim(); } void cleanup(String value) { try { System.out.println(value); } finally { value.trim(); } } }",
        )
        .file(
            "src/Lambdas.java",
            "class Lambdas { Runnable discarded(String value) { return () -> value.trim(); } java.util.function.Supplier<String> retained(String value) { return () -> value.trim(); } }",
        )
        .file(
            "src/SourceTargets.java",
            "class SourceTargets { interface Base<T> { T get(); } interface Runnable extends Base<String> {} interface Action { void run(); default int size() { return 1; } static int factory() { return 1; } } Runnable retained(String value) { return () -> value.trim(); } Action discarded(String value) { return () -> value.trim(); } }",
        )
        .file(
            "src/StatusTargets.java",
            "import java.nio.file.Files; import java.nio.file.Path; class StatusTargets { interface Action { void run() throws Exception; } interface Query { boolean run() throws Exception; } Action discarded(Path path) { return () -> Files.deleteIfExists(path); } Query retained(Path path) { return () -> Files.deleteIfExists(path); } }",
        )
        .file(
            "src/Streams.java",
            "class Streams { void run(java.util.stream.Stream<String> values, String value) { values.map(item -> item.trim()); values.forEach(ignored -> value.trim()); } }",
        )
        .file(
            "src/Arguments.java",
            "class Arguments { void run(String value) { Targets.consume(() -> value.trim()); Targets.retain(() -> value.trim()); } }",
        )
        .file(
            "src/Targets.java",
            "class Targets { static void consume(Runnable action) {} static void retain(java.util.function.Supplier<String> action) {} }",
        )
        .file(
            "src/DeleteApp.java",
            "import java.nio.file.Files; import java.nio.file.Path; class DeleteApp { void run(Path path) { Files.deleteIfExists(path); boolean deleted = Files.deleteIfExists(path); } }",
        )
        .file(
            "src/Virtual.java",
            "interface Trimmer { String trim(); } class Left implements Trimmer { public String trim() { return \"left\"; } } class Right implements Trimmer { public String trim() { return \"right\"; } } class Virtual { void run(Trimmer value) { value.trim(); } }",
        )
        .build();
    java_result_workspace_with_jdk(project)
}

fn java_result_workspace_with_jdk(
    project: super::inline_project::BuiltInlineTestProject,
) -> (
    super::inline_project::BuiltInlineTestProject,
    crate::analyzer::WorkspaceAnalyzer,
) {
    use crate::analyzer::{
        JvmAnalyzerConfig, JvmDependencyDiscoveryConfig, JvmDependencyDiscoveryMode,
        JvmStandardLibraryDiscoveryConfig,
    };
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    std::fs::create_dir_all(project.root().join(".bifrost")).expect("configuration directory");
    std::fs::write(
        project.root().join(".bifrost/jvm-toolchains.json"),
        r#"{"schema_version":1,"source_toolchains":[{"source_root":"src","jdk_home":"toolchains/jdk-21"}]}"#,
    ).expect("workspace toolchain document");
    let home = project.root().join("toolchains/jdk-21");
    std::fs::create_dir_all(home.join("lib")).expect("JDK lib directory");
    std::fs::write(home.join("release"), "JAVA_VERSION=\"21.0.8\"\n").expect("JDK release file");
    let archive = std::fs::File::create(home.join("lib/src.zip")).expect("JDK source archive");
    let mut archive = zip::ZipWriter::new(archive);
    for (path, source) in [
        (
            "java.base/module-info.java",
            "module java.base { exports java.lang; exports java.nio.file; exports java.util.function; exports java.util.stream; }",
        ),
        (
            "java.base/java/lang/Object.java",
            "package java.lang; public class Object { public boolean equals(Object other) { return this == other; } public int hashCode() { return 0; } public String toString() { return \"\"; } }",
        ),
        (
            "java.base/java/lang/Runnable.java",
            "package java.lang; public interface Runnable { void run(); }",
        ),
        (
            "java.base/java/util/function/Supplier.java",
            "package java.util.function; public interface Supplier<T> { T get(); }",
        ),
        (
            "java.base/java/util/function/Function.java",
            "package java.util.function; public interface Function<T, R> { R apply(T value); }",
        ),
        (
            "java.base/java/util/function/Consumer.java",
            "package java.util.function; public interface Consumer<T> { void accept(T value); }",
        ),
        (
            "java.base/java/util/stream/Stream.java",
            "package java.util.stream; public interface Stream<T> { <R> Stream<R> map(java.util.function.Function<? super T, ? extends R> mapper); void forEach(java.util.function.Consumer<? super T> action); }",
        ),
        (
            "java.base/java/lang/String.java",
            "package java.lang; public final class String { public String trim() { return this; } }",
        ),
        (
            "java.base/java/nio/file/Path.java",
            "package java.nio.file; public interface Path {}",
        ),
        (
            "java.base/java/nio/file/Files.java",
            "package java.nio.file; public final class Files { public static boolean deleteIfExists(Path path) { return false; } }",
        ),
    ] {
        archive
            .start_file(
                path,
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
            )
            .expect("JDK source entry");
        archive
            .write_all(source.as_bytes())
            .expect("JDK source bytes");
    }
    archive.finish().expect("finished source archive");

    let config = AnalyzerConfig {
        jvm: JvmAnalyzerConfig {
            dependency_discovery: JvmDependencyDiscoveryConfig {
                mode: JvmDependencyDiscoveryMode::Disabled,
                ..Default::default()
            },
            standard_library_discovery: JvmStandardLibraryDiscoveryConfig {
                discover_java_home: false,
                ..Default::default()
            },
            ..JvmAnalyzerConfig::default()
        },
        ..AnalyzerConfig::default()
    };
    let workspace = project.workspace_analyzer(config);
    (project, workspace)
}

fn activate_java_result_obligation_workspace(
    workspace: &crate::analyzer::WorkspaceAnalyzer,
    catalog: &SemanticPackCatalog,
) {
    use crate::analyzer::{DependencyPackEcosystem, DependencyPackWorkspaceContext};
    let activation = workspace.activate_dependency_packs(
        workspace
            .config()
            .expect("immutable workspace configuration"),
        &[DependencyPackEcosystem::Jvm],
        DependencyPackWorkspaceContext {
            catalog,
            persistence: None,
            activation: &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version"),
                evidence: Vec::new(),
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            },
            limits: DependencyPackLimits::default(),
            cancellation: &CancellationToken::default(),
        },
    );
    assert!(
        matches!(
            activation.runtime,
            Some(SemanticModelRuntimeOutcome::Ready { .. })
        ),
        "JDK source binding and pack activation: {activation:#?}"
    );
}

#[test]
#[hardwon("#20935: an empty dispatch arm must not hide a partial result summary")]
fn java_result_contract_partial_multi_arm_order() {
    for modeled_owner in ["Left", "Right"] {
        let (project, workspace) = java_result_obligation_workspace();
        let file = project.file("src/Virtual.java");
        let source = std::fs::read_to_string(project.root().join("src/Virtual.java"))
            .expect("virtual source");
        let start = source.find("value.trim()").expect("virtual call");
        let range = Range {
            start_byte: start,
            end_byte: start + "value.trim()".len(),
            start_line: 1,
            end_line: 1,
        };
        let mut semantic =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (dispatch, _) = semantic.dispatch_at_source_with_cause(&file, range);
        let targets = dispatch
            .arms
            .iter()
            .map(|arm| {
                arm.target_unit
                    .as_ref()
                    .map(|unit| unit.fq_name().to_string())
            })
            .collect::<Vec<_>>();
        let left = targets
            .iter()
            .position(|name| name.as_ref().is_some_and(|name| name.contains("Left")))
            .expect("dispatch includes Left");
        let right = targets
            .iter()
            .position(|name| name.as_ref().is_some_and(|name| name.contains("Right")))
            .expect("dispatch includes Right");
        assert!(left < right, "dispatch order: {targets:?}");
        let target = workspace
            .analyzer()
            .get_all_declarations()
            .into_iter()
            .find(|unit| {
                unit.identifier() == "trim"
                    && unit.owner_is_type_scope()
                    && unit.fq_name().to_string().contains(modeled_owner)
            })
            .expect("concrete virtual trim target");
        // Lightweight call resolution selects the interface declaration, while
        // semantic dispatch expands it to concrete implementations.
        let interface = workspace
            .analyzer()
            .get_all_declarations()
            .into_iter()
            .find(|unit| {
                unit.identifier() == "trim"
                    && unit.owner_is_type_scope()
                    && unit.fq_name().to_string().contains("Trimmer")
            })
            .expect("interface trim target");
        let source = serde_json::to_vec(&serde_json::json!({
            "schema_version": 27, "pack_id": "test.java.partial-contract", "version": "1.0.0",
            "producer": { "name": "test", "version": "1.0.0" },
            "language": "java", "ecosystem": "jdk", "compatibility": { "toolchains": [] },
            "provenance": { "source": "test:partial-contract", "revision": "reviewed" },
            "license": "Apache-2.0", "completeness": "complete",
            "safety": { "generated_code_only": false, "review_required": false },
            "shards": [{ "id": "partial", "activation": [{}], "payload": {
                "kind": "procedure_summaries", "summaries": [{ "id": "trim",
                    "target": { "path": "src/Virtual.java", "symbol": format!("{}()", target.fq_name()),
                        "has_receiver": true, "parameter_count": 0 },
                    "completeness": "partial", "normal_result_count": 1,
                    "transfers": [], "effects": [], "result_contracts": [{
                        "result_ordinal": 0, "result_success_predicate": "non_null", "member_contracts": []
                    }]
                }]
            }}]
        })).unwrap();
        let pack = compile_source(SourceFormat::Json, &source, &CompilerOptions::default())
            .unwrap_or_else(|diagnostics| panic!("pack: {diagnostics:#?}"));
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:java-partial-contract".to_owned(),
                },
            )
            .unwrap();
        activate_java_result_obligation_workspace(&workspace, &catalog);
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        for op in ["call-result-contracts", "result-contract-calls"] {
            if op == "result-contract-calls" {
                // Activate this only after the concrete-arm assertion above:
                // lightweight resolution selects the interface declaration.
                let mut interface_source: serde_json::Value =
                    serde_json::from_slice(&source).unwrap();
                interface_source["pack_id"] = "test.java.partial-interface".into();
                interface_source["shards"][0]["payload"]["summaries"][0]["target"]["symbol"] =
                    format!("{}()", interface.fq_name()).into();
                let interface_source = serde_json::to_vec(&interface_source).unwrap();
                let interface_pack = compile_source(
                    SourceFormat::Json,
                    &interface_source,
                    &CompilerOptions::default(),
                )
                .unwrap();
                catalog
                    .register_session_pack(
                        &interface_pack,
                        &SessionPackSource {
                            kind: SessionPackSourceKind::Embedded,
                            source_id: "test:java-partial-interface".to_owned(),
                        },
                    )
                    .unwrap();
                activate_java_result_obligation_workspace(&workspace, &catalog);
            }
            let query = CodeQuery::from_source(&format!(
                "({op} (call-shape (where \"src/Virtual.java\" (language java (call :callee \"trim\")))))"
            )).unwrap();
            let result = execute_workspace(&workspace, &flow, &query);
            assert!(
                matches!(result.completion(), CodeQueryCompletion::Incomplete { ref codes }
                if codes.contains(&CodeQueryDiagnosticCode::ResultContractDerivationIncomplete)),
                "{modeled_owner} {op}: {result:#?}"
            );
            if op == "result-contract-calls" {
                assert!(result.results.is_empty(), "{modeled_owner}: {result:#?}");
            } else {
                let [item] = result.results.as_slice() else {
                    panic!("{modeled_owner}: {result:#?}")
                };
                let row = call_result_contract_value(&item.value);
                assert!(row.arm_count >= 2, "{modeled_owner}: {row:#?}");
                assert_eq!(row.coverage, "open", "{modeled_owner}: {row:#?}");
                assert_eq!(
                    row.reason,
                    Some("model_summary_incomplete"),
                    "{modeled_owner}: {row:#?}"
                );
                assert!(row.result_ordinal.is_none(), "{modeled_owner}: {row:#?}");
            }
        }
    }
}

#[test]
fn java_result_obligation_requires_selected_jdk_source_and_discarded_use() {
    let (_project, workspace) = java_result_obligation_workspace();
    let pack = compile_source(
        SourceFormat::Json,
        br#"{
          "schema_version": 5,
          "pack_id": "bifrost.jdk21.result-use-obligations", "version": "1.0.0",
          "producer": {"name": "test", "version": "1.0.0"},
          "language": "java", "ecosystem": "jdk",
          "compatibility": {"bifrost": ">=0.12.0, <1.0.0", "toolchains": [{"name": "jdk", "requirement": ">=21.0.0, <22.0.0"}]},
          "provenance": {"source": "test:reviewed-jdk-result-use"},
          "license": "Apache-2.0", "completeness": "complete",
          "safety": {"generated_code_only": false, "review_required": false},
          "shards": [{
            "id": "result-use", "activation": [{"toolchain": {"name": "jdk", "version": ">=21.0.0, <22.0.0"}, "targets": ["jvm"]}],
            "payload": {"kind": "procedure_summaries", "summaries": [
              {"id": "trim", "target": {"path": "java.base/java/lang/String.java", "symbol": "java.lang.String.trim()", "has_receiver": true, "parameter_count": 0},
               "completeness": "complete", "ordinary_heap_unchanged": true, "covers_overrides": true,
               "normal_result_count": 1, "transfers": [], "effects": [],
               "result_use_obligations": [{"result_ordinal": 0, "kind": "pure_transformation_value"}]},
              {"id": "delete", "target": {"path": "java.base/java/nio/file/Files.java", "symbol": "java.nio.file.Files.deleteIfExists(java.nio.file.Path)", "has_receiver": false, "parameter_count": 1},
               "completeness": "partial", "normal_result_count": 1, "transfers": [],
               "result_use_obligations": [{"result_ordinal": 0, "kind": "fallible_status", "failure_predicate": "false"}]}
            ]}
          }]
        }"#,
        &CompilerOptions::default(),
    )
    .unwrap_or_else(|diagnostics| panic!("reviewed JDK pack compiles: {diagnostics:#?}"));
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
        .expect("ephemeral semantic-pack catalog");
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:reviewed-jdk-result-use".to_owned(),
            },
        )
        .expect("register reviewed pack");
    activate_java_result_obligation_workspace(&workspace, &catalog);

    let query =
        CodeQuery::from_source(r#"(call-result-obligations (call-shape (call :callee "trim")))"#)
            .expect("reviewed obligation query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 12, "{}", result.render_text());
    let mut positive = 0;
    let mut retained = 0;
    for item in &result.results {
        let CodeQueryResultValue::CallResultObligation { value } = &item.value else {
            panic!("the query publishes its own typed row: {item:#?}");
        };
        if value.path == "src/Virtual.java" {
            assert!(value.arm_count >= 2, "{value:#?}");
            assert_eq!(value.modeled_arm_count, 0, "{value:#?}");
            assert!(value.terminal, "{value:#?}");
            assert_eq!(value.coverage, "open", "{value:#?}");
            assert_eq!(value.reason, Some("target_unresolved"), "{value:#?}");
            continue;
        }
        match value.result_use {
            "discarded" => {
                positive += 1;
                assert!(!value.terminal, "{value:#?}");
                assert_eq!(value.coverage, "exhaustive");
                assert_eq!(value.obligation_kind, Some("pure_transformation_value"));
                assert_eq!(
                    value.pack_id.as_deref(),
                    Some("bifrost.jdk21.result-use-obligations")
                );
            }
            "other_context" => {
                retained += 1;
                assert!(value.terminal, "{value:#?}");
            }
            other => panic!("unexpected result-use classification: {other}"),
        }
    }
    assert_eq!((positive, retained), (6, 5));
    assert!(result.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::CallResultObligation { value } if value.arm_count > 1 && value.modeled_arm_count == value.arm_count && !value.terminal)), "{result:#?}");

    let status_query = CodeQuery::from_source(
        r#"(call-result-obligations (call-shape (call :callee "deleteIfExists")))"#,
    )
    .expect("reviewed status query");
    let status = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &status_query,
    );
    assert_eq!(status.results.len(), 4, "{}", status.render_text());
    let discarded = status
        .results
        .iter()
        .find_map(|item| match &item.value {
            CodeQueryResultValue::CallResultObligation { value }
                if value.result_use == "discarded" =>
            {
                Some(value)
            }
            _ => None,
        })
        .expect("discarded status result");
    assert!(!discarded.terminal, "{discarded:#?}");
    assert_eq!(discarded.coverage, "exhaustive");
    assert_eq!(discarded.obligation_kind, Some("fallible_status"));
    assert_eq!(discarded.failure_predicate, Some("false"));
    let filter = CodeQuery::from_source(
        r#"(filter :where ((failure_predicate eq (enum false)) (terminal eq false)) (call-result-obligations (call-shape (call :callee "deleteIfExists"))))"#,
    ).expect("typed enum obligation filter");
    let filtered = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &filter,
    );
    assert_eq!(filtered.results.len(), 2, "{}", filtered.render_text());
}

#[test]
#[hardwon("#22048: Java lambda result use ignored a same-package Kotlin functional interface")]
fn java_lambda_result_use_with_peer_targets() {
    use crate::analyzer::AnalyzerQueryScope;
    use crate::analyzer::read_ledger::{IndexFamily, ReadKey, ReadLedger};

    let query =
        CodeQuery::from_source(r#"(call-result-obligations (call-shape (call :callee "trim")))"#)
            .unwrap();
    for peer in [false, true] {
        let project = InlineTestProject::new()
            .file(
                "src/p/Action.java",
                "package p; public interface Action { void run(); }",
            )
            .file(
                "src/p/Query.java",
                "package p; public interface Query { String run(); }",
            )
            .file(
                "src/a/Use.java",
                r#"package a;
import p.*;
class Use {
    Action action(String value) { return () -> value.trim(); }
    Query query(String value) { return () -> value.trim(); }
}"#,
            );
        let project = if peer {
            project.file("src/a/Targets.kt", "package a\nfun interface Action { fun run(): String }\nfun interface Query { fun run() }")
        } else {
            project
        };
        let (_project, workspace) = java_result_workspace_with_jdk(project.build());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        activate_java_result_obligation_workspace(&workspace, &catalog);
        let ledger = std::sync::Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let rows: Vec<_> = result
            .results
            .iter()
            .map(|item| {
                let CodeQueryResultValue::CallResultObligation { value } = &item.value else {
                    panic!("{item:#?}");
                };
                (value.result_use, value.coverage, value.reason)
            })
            .collect();
        let expected = if peer {
            [("unknown", "open", Some("result_use_unclassified")); 2]
        } else {
            [
                ("discarded", "open", Some("model_unavailable")),
                ("other_context", "exhaustive", None),
            ]
        };
        assert_eq!(rows, expected, "peer={peer}: {result:#?}");
        for name in ["Action", "Query"] {
            assert!(
                ledger
                    .keys()
                    .contains(&ReadKey::index(IndexFamily::DefinitionIdentifier, name))
            );
        }
    }
}

#[test]
fn java_result_obligation_without_registered_pack_has_no_obligations() {
    let (_project, workspace) = java_result_obligation_workspace();
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    activate_java_result_obligation_workspace(&workspace, &catalog);
    let query =
        CodeQuery::from_source(r#"(call-result-obligations (call-shape (call :callee "trim")))"#)
            .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let mut table = Vec::new();
    for item in &result.results {
        let CodeQueryResultValue::CallResultObligation { value } = &item.value else {
            panic!("{item:#?}");
        };
        assert!(value.obligation_kind.is_none(), "{value:#?}");
        assert!(value.pack_id.is_none(), "{value:#?}");
        assert!(value.provenance.is_none(), "{value:#?}");
        if value.path == "src/Arguments.java" {
            assert_ne!(value.result_use, "unknown", "{value:#?}");
        }
        table.push((
            value.path.as_str(),
            value.result_use,
            value.coverage,
            value.reason,
        ));
    }
    assert_eq!(
        table,
        [
            (
                "src/App.java",
                "discarded",
                "open",
                Some("model_unavailable")
            ),
            ("src/App.java", "other_context", "exhaustive", None),
            (
                "src/App.java",
                "discarded",
                "open",
                Some("model_unavailable")
            ),
            (
                "src/Arguments.java",
                "discarded",
                "open",
                Some("model_unavailable")
            ),
            ("src/Arguments.java", "other_context", "exhaustive", None),
            (
                "src/Lambdas.java",
                "discarded",
                "open",
                Some("model_unavailable")
            ),
            ("src/Lambdas.java", "other_context", "exhaustive", None),
            (
                "src/SourceTargets.java",
                "other_context",
                "exhaustive",
                None
            ),
            (
                "src/SourceTargets.java",
                "discarded",
                "open",
                Some("model_unavailable")
            ),
            ("src/Streams.java", "other_context", "exhaustive", None),
            (
                "src/Streams.java",
                "discarded",
                "open",
                Some("model_unavailable")
            ),
            (
                "src/Virtual.java",
                "discarded",
                "open",
                Some("target_unresolved")
            ),
        ]
    );
    // These are precisely the six discarded sites with pack obligations in
    // the guard. Every one loses its model proof when the pack is absent.
    assert_eq!(
        table
            .iter()
            .filter(|row| row.3 == Some("model_unavailable"))
            .count(),
        6
    );
}

#[test]
#[hardwon("#17663: binding-uses expanded every occurrence once per binding")]
fn binding_uses_expands_occurrences_once_per_file() {
    let source = format!(
        "def run({}):\n    return {}\n",
        (0..80)
            .map(|i| format!("p{i}"))
            .collect::<Vec<_>>()
            .join(", "),
        (0..80)
            .map(|i| format!("p{i}"))
            .collect::<Vec<_>>()
            .join(" + ")
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(binding-uses (bindings :kind [parameter]))").unwrap();
    super::super::row_relations::BINDING_USES_EXPANSIONS.with(|count| count.set(0));
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let expansions = super::super::row_relations::BINDING_USES_EXPANSIONS.with(|count| count.get());
    assert_eq!(result.results.len(), 80, "{}", result.render_text());
    assert!((80..=160).contains(&expansions), "{expansions} expansions");
}

#[test]
fn python_binding_uses_joins_each_parameter_to_its_reference_occurrences() {
    let source = concat!(
        "def run(used, unused):\n",
        "    def inner():\n",
        "        used = 0\n",
        "        return used\n",
        "    return used\n",
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(binding-uses (bindings :kind [parameter]))")
        .expect("binding uses query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );

    assert_eq!(result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(result.results.len(), 1, "{}", result.render_text());
    let CodeQueryResultValue::Occurrence { value } = &result.results[0].value else {
        panic!(
            "binding_uses returns occurrence rows: {:?}",
            result.results[0]
        );
    };
    assert_eq!(value.raw_spelling, "used");
    assert_eq!(
        value.start_byte,
        source.rfind("return used").unwrap() + "return ".len()
    );
}

#[test]
fn python_binding_uses_joins_local_and_loop_bindings() {
    let source = concat!(
        "def run(items):\n",
        "    local = 1\n",
        "    for item in items:\n",
        "        consume(item)\n",
        "    return local\n",
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source(
        "(binding-uses (bindings :kind [local loop_variable] :name [local item]))",
    )
    .expect("local and loop binding uses query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );

    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "unresolved references in a scope make binding uses incomplete: {}",
        result.render_text()
    );
    let mut uses = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Occurrence { value } => {
                (value.raw_spelling.as_str(), value.start_byte)
            }
            other => panic!("binding_uses returns occurrence rows: {other:?}"),
        })
        .collect::<Vec<_>>();
    uses.sort_unstable();
    assert_eq!(
        uses,
        [
            ("item", source.find("item)").expect("loop-variable use")),
            (
                "local",
                source.rfind("return local").expect("local-variable use") + "return ".len()
            ),
        ]
    );
}

#[test]
fn rust_binding_access_keeps_macro_and_format_capture_evidence() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/format.rs",
            "fn f() { let x = 1; println!(\"{x}\"); println!(\"{x:?}\"); }\n",
        )
        .file(
            "src/macro.rs",
            "fn f() { let x = 1; macro_rules! m { () => { x } } m!(); }\n",
        )
        .file("src/proc.rs", "fn f() { let x = 1; paste!(); }\n")
        .file("src/todo.rs", "fn f(x: i32) { todo!() }\n")
        .file("src/comment.rs", "fn f(x: i32) { todo /* note */ !() }\n")
        .file(
            "src/unimplemented.rs",
            "fn f(x: i32) { unimplemented!() }\n",
        )
        .file(
            "src/attribute.rs",
            "#[unknown_attribute] fn f() { let x = 1; }\n",
        )
        .file(
            "src/method.rs",
            "struct S; impl S { #[unknown_attribute] fn f(&self, x: i32) {} }\n",
        )
        .file(
            "src/enclosing_attribute.rs",
            "#[unknown_attribute] mod m { fn f(x: i32) {} }\n",
        )
        .file(
            "src/resolved_macro.rs",
            "macro_rules! use_x { () => { () } } fn f() { let x = 1; use_x!(); }\n",
        )
        .file(
            "src/nested_closure.rs",
            "macro_rules! use_x { () => { () } } fn f() { let x = 1; let c = || use_x!(); c(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(binding-uses (bindings :name \"x\"))").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let use_paths: Vec<_> = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::Occurrence { value } => Some(value.path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        use_paths
            .iter()
            .filter(|&&path| path == "src/format.rs")
            .count(),
        2,
        "{}",
        result.render_text()
    );
    assert_eq!(
        use_paths
            .iter()
            .filter(|&&path| path == "src/macro.rs")
            .count(),
        1,
        "{}",
        result.render_text()
    );
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{}",
        result.render_text()
    );
    for path in [
        "src/proc.rs",
        "src/attribute.rs",
        "src/todo.rs",
        "src/comment.rs",
        "src/unimplemented.rs",
        "src/method.rs",
        "src/enclosing_attribute.rs",
        "src/resolved_macro.rs",
        "src/nested_closure.rs",
    ] {
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message().contains(path)),
            "{path}: {}",
            result.render_text()
        );
    }
}

#[test]
#[hardwon("#10389: a macro in a const initializer keeps non-callable binding access open")]
fn rust_const_initializer_macro_keeps_binding_access_open() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "macro_rules! hidden { () => { x } } const C: i32 = { let x = 1; hidden!(); 0 };\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source(
        "(except (bindings :kind local :name \"x\") (binding-of (binding-uses (bindings :kind local :name \"x\"))))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{}",
        result.render_text()
    );
    assert!(result.results.is_empty(), "{}", result.render_text());
}

#[test]
#[hardwon("#10389: ordinary test-module super glob keeps unused local decidable")]
fn rust_builtin_test_attribute_with_local_super_glob_keeps_unused_binding() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "mod tests { use super::*; #[test] fn t() { let unused = 1; } }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(except (bindings :kind local :name \"unused\") (binding-of (binding-uses (bindings :kind local :name \"unused\"))))").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 1, "{}", result.render_text());
}

#[test]
#[hardwon("#10389: let-else constant head is a reference, while a bare name binds")]
fn rust_let_else_constant_pattern_has_no_binding() {
    let source = "const MAX: i32 = 1; fn f(v: Option<i32>) { let Some(MAX) = v else { return }; let _ = MAX; let Some(x) = v else { return }; let _ = x; }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for kind in ["local", "pattern_binder"] {
        let query =
            CodeQuery::from_source(&format!("(bindings :kind {kind} :name \"MAX\")")).unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(result.results.is_empty(), "{}", result.render_text());
    }
    let query = CodeQuery::from_source("(bindings :name \"x\")").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 1, "{}", result.render_text());
    let query = CodeQuery::from_source("(occurrences :role pattern_position)").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::Occurrence { value } if value.start_byte == source.find("let Some(MAX)").unwrap() + 9)), "{}", result.render_text());
}

#[test]
#[hardwon("#10389: an unknown pattern binder cannot affect a disjoint callable")]
fn rust_unknown_pattern_binding_interval_is_local() {
    let prefix = "use external::*;\nstruct P { y: i32 }\n";
    let suffix = "\nfn g() -> i32 {\n let mut y: i32;\n { let mut y: i32; y = 1; return y; }\n}\n";
    let query = CodeQuery::from_source("(except (language rust (bindings :kind local :name \"y\")) (binding-of (binding-uses (language rust (bindings :kind local :name \"y\")))))").unwrap();
    for pattern in ["fn f(p: P) { match p { P { y } => {} } }", "fn f(_p: P) {}"] {
        let source = format!("{prefix}{pattern}{suffix}");
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/main.rs", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(
            result.results.len(),
            1,
            "{pattern}: {}",
            result.render_text()
        );
        let CodeQueryResultValue::Binding { value } = &result.results[0].value else {
            panic!("expected binding: {}", result.render_text());
        };
        assert_eq!(value.start_byte, source.find("let mut y").unwrap() + 8);
    }
}

#[test]
#[hardwon("#10389: an unknown pattern binder keeps references inside its arm open")]
fn rust_unknown_pattern_binding_interval_keeps_overlapping_reference_open() {
    let source = "use external::*;\nstruct P { y: i32 }\nfn f(p: P) { match p { P { y } => { let _ = y; } } }\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/main.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source(
        "(binding-of (language rust (occurrences :class reference :role value_reference)))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        !result.results.iter().any(|item| {
            matches!(&item.value, CodeQueryResultValue::Binding { value } if value.name == "y")
        }),
        "{}",
        result.render_text()
    );
    assert!(!result.diagnostics.is_empty(), "{}", result.render_text());
}

#[test]
#[hardwon("#10389: an ambiguous if-let binder token cannot resolve to an imported item")]
fn rust_ambiguous_if_let_binder_token_is_open() {
    let source = "use dep::Foo; fn f(value: i32) { let before = Foo; if let Foo = value { let later = Foo; } }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/main.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let token = execute_workspace(
        &workspace,
        &flow,
        &CodeQuery::from_source(
            "(binding-of (language rust (occurrences :role pattern_position)))",
        )
        .unwrap(),
    );
    assert!(token.results.is_empty(), "{}", token.render_text());
    assert_ne!(token.completion(), CodeQueryCompletion::Complete);
    let uses = execute_workspace(
        &workspace,
        &flow,
        &CodeQuery::from_source(
            "(binding-uses (language rust (bindings :kind import_binder :name \"Foo\")))",
        )
        .unwrap(),
    );
    let positions: Vec<_> = uses
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Occurrence { value } => value.start_byte,
            other => panic!("expected occurrence, got {other:?}"),
        })
        .collect();
    assert_eq!(positions, [source.find("before = Foo").unwrap() + 9]);
    assert_ne!(uses.completion(), CodeQueryCompletion::Complete);
}

#[test]
#[hardwon("#10389: macro operand patterns cannot invent a binding for an imported value")]
fn rust_macro_operand_pattern_binding_stays_open() {
    let source = "use m::C; mod m { pub const C: i32 = 1; } fn f(v: i32) { let s = format!(\"{}\", { let x = 1; let _ = match v { C => 1, _ => 0 }; x }); let _ = s; }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/main.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for query_source in [
        "(bindings :kind local :name \"C\")",
        "(except (bindings :kind import_binder :name \"C\") (binding-of (binding-uses (bindings :kind import_binder :name \"C\"))))",
    ] {
        let query = CodeQuery::from_source(query_source).unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(
            result.results.is_empty(),
            "{query_source}: {}",
            result.render_text()
        );
    }
    let query = CodeQuery::from_source("(bindings :kind local :name \"x\")").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 1, "{}", result.render_text());
}

#[test]
#[hardwon("#10389: Rust macro scope is scanned once per request")]
fn rust_macro_scope_presence_is_request_local_and_memoized() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn f() { let a = 1; let b = 2; hidden!(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
        .unwrap();
    let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
    let facts = provider.structural_facts(&file).unwrap();
    let mut cache = OccurrenceTraversalCache::default();
    for _ in 0..128 {
        assert_eq!(
            cache
                .rust_macro_ranges(&file, &facts, None)
                .map(|ranges| ranges.overlaps(0, usize::MAX)),
            Some(true)
        );
    }
    assert_eq!(cache.rust_macro_scope_scans, 1);
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#10389: inert Rust attributes do not open binding access")]
fn rust_binding_access_distinguishes_inert_and_rewriting_attributes() {
    for (source, complete) in [
        ("#[test] fn f() { let x = 1; }\n", true),
        (
            "use custom_macros::test; #[test] fn f() { let x = 1; }\n",
            false,
        ),
        (
            "use custom_macros::*; #[test] fn f() { let x = 1; }\n",
            false,
        ),
        (
            "macro_rules! test { () => {} } #[test] fn f() { let x = 1; }\n",
            false,
        ),
        ("#[cfg(test)] mod m { fn f() { let x = 1; } }\n", true),
        (
            "#[cfg_attr(test, allow(dead_code))] fn f() { let x = 1; }\n",
            true,
        ),
        (
            "#[cfg_attr(all(), allow(unused),)] fn f() { let x = 1; }\n",
            true,
        ),
        (
            "#[cfg_attr(all(), cfg_attr(any(), allow(unused),),)] fn f() { let x = 1; }\n",
            true,
        ),
        (
            "#[cfg_attr(all(), /* comment */ allow(unused),)] fn f() { let x = 1; }\n",
            true,
        ),
        ("#[unknown_attribute] fn f() { let x = 1; }\n", false),
        (
            "#[cfg_attr(test, some_proc_macro)] fn f() { let x = 1; }\n",
            false,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/main.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_source(
            "(except (bindings :kind local :name \"x\") (binding-of (binding-uses (bindings :kind local :name \"x\"))))",
        )
        .unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            complete,
            "{source}: {}",
            result.render_text()
        );
        if complete {
            assert_eq!(
                result.results.len(),
                1,
                "{source}: {}",
                result.render_text()
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#10389: reference parameters keep binding-of complete")]
fn rust_reference_parameter_binding_of_remains_complete() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/main.rs",
            "fn f(&x: &i32, &(a, b): &(i32, i32)) { let _ = (x, a, b); }\nfn g() { let closure = |&y: &i32| y; let _ = closure; }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source(
        "(binding-of (binding-uses (bindings :kind parameter :name [x a b y])))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{}",
        result.render_text()
    );
    assert_eq!(result.results.len(), 4, "{}", result.render_text());
}

#[test]
fn non_rust_binding_access_keeps_conservative_unresolved_scope() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "def f():\n    x = 1\n    missing()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(binding-uses (bindings :name \"x\"))").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty(), "{}", result.render_text());
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{}",
        result.render_text()
    );
}

#[test]
fn rust_shorthand_and_bare_arm_bindings_have_source_exact_rows() {
    let source =
        "struct Point { y: i32 } fn f(point: Point) { match point { Point { y } => (), p => () } }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(bindings :name [point y p])").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let rows: Vec<_> = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::Binding { value } => Some((
                value.name.as_str(),
                value.kind,
                value.immediate_parent_kind.as_deref(),
                value.start_byte,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        rows,
        [
            (
                "point",
                "parameter",
                Some("parameter"),
                source.find("point: Point").unwrap()
            ),
            (
                "y",
                "pattern_binder",
                Some("field_pattern"),
                source.find("{ y }").unwrap() + 2
            ),
            (
                "p",
                "pattern_binder",
                Some("match_pattern"),
                source.find("p =>").unwrap()
            ),
        ],
        "{}",
        result.render_text()
    );
}

#[test]
fn rust_bare_match_arm_names_respect_value_items_and_open_imports() {
    let source = "use other::Foo; const C: i32 = 1; struct U; fn f(x: i32) { match x { None => (), Option::None => (), E::V => (), C => (), U => (), Foo => (), p => (), _ => () } }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_source("(bindings :kind pattern_binder :name [None V C U Foo p])").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let names: Vec<_> = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::Binding { value } => Some(value.name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(names, ["p"], "{}", result.render_text());
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{}",
        result.render_text()
    );
}

#[test]
fn rust_glob_imported_constant_pattern_stays_open() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "mod other; fn C() {} fn f(n: i32) { use other::*; match n { C => (), _ => () } }",
        )
        .file("src/other.rs", "pub const C: i32 = 1;")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(bindings :kind pattern_binder :name \"C\")").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty(), "{}", result.render_text());
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{}",
        result.render_text()
    );
}

#[test]
#[hardwon("#10389: raw Rust pattern spellings share lexical item and import names")]
fn rust_raw_pattern_names_resolve_const_import_and_keyword_binder() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "const C: i32 = 1; mod m { pub const Foo: i32 = 2; } use m::r#Foo; fn f(x: i32) { match x { r#C => (), Foo => (), r#type => (), _ => () } }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for name in ["C", "Foo"] {
        let query =
            CodeQuery::from_source(&format!("(bindings :kind pattern_binder :name \"{name}\")"))
                .unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(
            result.results.is_empty(),
            "{name}: {}",
            result.render_text()
        );
    }
    let query = CodeQuery::from_source("(bindings :kind pattern_binder :name \"type\")").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 1, "{}", result.render_text());
}

#[test]
#[hardwon("#10389: pattern-position reference prevents a false unused Rust import")]
fn rust_pattern_reference_is_counted_as_import_access() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "mod m { pub const C: i32 = 1; } use m::C; fn f(value: Option<i32>) { match value { Some(C) => (), _ => () } }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(except (bindings :kind import_binder :name \"C\") (binding-of (binding-uses (bindings :kind import_binder :name \"C\"))))").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty(), "{}", result.render_text());
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{}",
        result.render_text()
    );
}

#[test]
#[hardwon("#10389: single glob-ambiguous binder reports neutral identity cause")]
fn rust_single_glob_binder_diagnostic_does_not_claim_disagreeing_alternatives() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "mod m { pub const C: i32 = 1; } use m::*; fn f(x: i32) { match x { C => (), _ => () } }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(bindings :kind pattern_binder :name \"C\")").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        result.diagnostics.iter().any(|diagnostic| diagnostic
            .message()
            .contains("a binder identity could not be proven")),
        "{}",
        result.render_text()
    );
}

#[test]
fn rust_warm_import_edit_reuses_binder_syntax_and_binder_edit_is_file_local() {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    let body = "mod items; use items::Foo; fn f(x: i32) { match x { Foo => (), p => () } }\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", body)
        .file("src/items.rs", "pub fn Foo() {}\n")
        .build();
    let binder_file = project.file("src/lib.rs");
    let imported_file = project.file("src/items.rs");
    let query = CodeQuery::from_source("(bindings :kind pattern_binder :name [Foo p q])").unwrap();
    let run = |workspace: &crate::analyzer::WorkspaceAnalyzer| {
        execute_workspace(
            workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        )
    };
    let facts = |workspace: &crate::analyzer::WorkspaceAnalyzer, file| {
        workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Rust)
            .unwrap()
            .structural_facts(file)
            .unwrap()
    };
    let binding_names = |result: &CodeQueryResult| {
        result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::Binding { value } => Some(value.name.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };

    let cold = project.workspace_analyzer(AnalyzerConfig::default());
    let before = run(&cold);
    assert_eq!(binding_names(&before), ["p"], "{}", before.render_text());
    let binder_facts = facts(&cold, &binder_file);
    let imported_facts = facts(&cold, &imported_file);

    imported_file.write("pub const Foo: i32 = 1;\n").unwrap();
    let imported_edit = cold.update(&BTreeSet::from([imported_file.clone()]));
    assert!(Arc::ptr_eq(
        &binder_facts,
        &facts(&imported_edit, &binder_file)
    ));
    assert!(!Arc::ptr_eq(
        &imported_facts,
        &facts(&imported_edit, &imported_file)
    ));
    let after_import = run(&imported_edit);
    assert_eq!(
        binding_names(&after_import),
        ["p"],
        "{}",
        after_import.render_text()
    );
    assert!(matches!(
        after_import.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));

    binder_file
        .write(
            "mod items; use items::Foo; fn f(x: i32) { match x { Foo => (), p => (), q => () } }\n",
        )
        .unwrap();
    let binder_edit = imported_edit.update(&BTreeSet::from([binder_file.clone()]));
    assert!(Arc::ptr_eq(
        &facts(&imported_edit, &imported_file),
        &facts(&binder_edit, &imported_file)
    ));
    assert!(!Arc::ptr_eq(
        &binder_facts,
        &facts(&binder_edit, &binder_file)
    ));
    let after_binder = run(&binder_edit);
    assert_eq!(
        binding_names(&after_binder),
        ["p", "q"],
        "{}",
        after_binder.render_text()
    );
    assert!(matches!(
        after_binder.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
}

#[test]
fn rust_used_parameter_cannot_be_reported_as_unused() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "mod other; use other::*; fn id(v: i32) -> i32 { v } fn assigned() { let mut x: i32; x = 1; } fn unused() { let a: i32; } fn guard() { if let Some(m) = Some(1) && m > 0 {} } fn ambiguous(n: i32) { match n { Foo => (), p => () } } fn shadow() { let y = 1; { let y = 2; consume(y); } }\n")
        .file("src/other.rs", "pub fn unrelated() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source(
        "(except (bindings :name [v x m]) (binding-of (binding-uses (bindings :name [v x m]))))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty(), "{}", result.render_text());
    let unused_query = CodeQuery::from_source(
        "(except (bindings :kind local :name \"a\") (binding-of (binding-uses (bindings :kind local :name \"a\"))))",
    )
    .unwrap();
    let unused = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &unused_query,
    );
    assert_eq!(unused.results.len(), 1, "{}", unused.render_text());
    let shadow_query = CodeQuery::from_source(
        "(except (bindings :kind local :name \"y\") (binding-of (binding-uses (bindings :kind local :name \"y\"))))",
    )
    .unwrap();
    let shadow = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &shadow_query,
    );
    assert_eq!(shadow.results.len(), 1, "{}", shadow.render_text());
}

#[test]
fn python_binding_difference_selects_bindings_without_resolved_reads() {
    let source = concat!(
        "def run(parameter_used, parameter_unused, items):\n",
        "    local_used = parameter_used\n",
        "    local_unused = 0\n",
        "    for loop_used in items:\n",
        "        local_used = loop_used\n",
        "    for loop_unused in items:\n",
        "        pass\n",
        "    return local_used\n",
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source(
        "(except (bindings :kind [parameter local loop_variable]) (binding-of (binding-uses (bindings :kind [parameter local loop_variable]))))",
    )
    .expect("unused-binding difference query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );

    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{}",
        result.render_text()
    );
    let mut unused = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Binding { value } => (value.name.as_str(), value.start_byte),
            other => panic!("unused-binding difference returns binding rows: {other:?}"),
        })
        .collect::<Vec<_>>();
    unused.sort_unstable_by_key(|(name, _)| *name);
    // Python loops do not open a scope, so the loop-body re-binding of
    // `local_used` is the same function local as the first assignment and wins
    // the `return local_used` read positionally. The superseded first binder is
    // therefore the one without a resolved read, exactly as in straight-line
    // re-assignment (#5339).
    assert_eq!(
        unused,
        [
            (
                "local_unused",
                source.find("local_unused").expect("unused local binder")
            ),
            (
                "local_used",
                source
                    .find("local_used = parameter_used")
                    .expect("first assignment binder without a resolved read")
            ),
            (
                "loop_unused",
                source.find("loop_unused").expect("unused loop binder")
            ),
            (
                "parameter_unused",
                source
                    .find("parameter_unused")
                    .expect("unused parameter binder")
            ),
        ]
    );
}

#[test]
fn rust_or_pattern_alternatives_have_one_logical_binding_row() {
    let source =
        "enum E { A(i32), B(i32) } fn f(v: E) { match v { E::A(x) | E::B(x) => { let _ = x; } } }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(language rust (bindings :name [x]))").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{}",
        result.render_text()
    );
    let rows: Vec<_> = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Binding { value } => (value.id.clone(), value.start_byte),
            other => panic!("expected binding row, got {other:?}"),
        })
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].0, rows[1].0, "alternatives share logical identity");
    assert_eq!(rows[0].1, source.find("A(x)").unwrap() + 2);
    assert_eq!(rows[1].1, source.find("B(x)").unwrap() + 2);
    let occurrences = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &CodeQuery::from_source("(binding-occurrence (language rust (bindings :name [x])))")
            .unwrap(),
    );
    let occurrence_starts: Vec<_> = occurrences
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Occurrence { value } => value.start_byte,
            other => panic!("expected binder occurrence, got {other:?}"),
        })
        .collect();
    assert_eq!(occurrence_starts, [rows[0].1, rows[1].1]);
    let round_trip = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &CodeQuery::from_source(
            "(binding-occurrence (binding-of (language rust (occurrences :class binding :role binder))))",
        )
        .unwrap(),
    );
    let selected_starts: Vec<_> = round_trip
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::Occurrence { value }
                if value.start_byte == rows[0].1 || value.start_byte == rows[1].1 =>
            {
                Some(value.start_byte)
            }
            _ => None,
        })
        .collect();
    assert_eq!(selected_starts, [rows[0].1, rows[1].1]);
    let from_use = CodeQuery::from_source(
        "(binding-of :include-shadowed true (binding-uses (bindings :name \"x\")))",
    )
    .unwrap();
    let reached = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &from_use,
    );
    assert_eq!(reached.results.len(), 1, "{}", reached.render_text());
    let CodeQueryResultValue::Binding { value } = &reached.results[0].value else {
        panic!(
            "binding-of returns the canonical binder: {}",
            reached.render_text()
        );
    };
    assert_eq!(value.id, rows[0].0);
    assert_eq!(value.start_byte, source.find("A(x)").unwrap() + 2);
}

#[test]
fn rust_or_pattern_constants_are_value_items() {
    let source = "const C: i32 = 1; const D: i32 = 2; enum E { A((i32,i32)), B((i32,i32)) } fn f(v: E) { match v { E::A((x,C)) | E::B((x,D)) => { let _ = x; } } }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_source("(language rust (bindings :kind pattern_binder :name [x C D]))")
            .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let names: Vec<_> = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::Binding { value } => Some(value.name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(names, ["x", "x"], "{}", result.render_text());
}

#[test]
fn rust_reference_pattern_alternatives_are_binders_not_uses() {
    let source =
        "enum E { A(&'static i32), B(i32) } fn f(v: E) { match v { E::A(&x) | E::B(x) => {} } }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let bindings =
        CodeQuery::from_source("(language rust (bindings :kind pattern_binder :name \"x\"))")
            .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &bindings,
    );
    assert_eq!(result.results.len(), 2, "{}", result.render_text());
    let CodeQueryResultValue::Binding { value } = &result.results[0].value else {
        panic!("expected a binding: {}", result.render_text());
    };
    assert_eq!(value.start_byte, source.find("&x").unwrap() + 1);
    let uses =
        CodeQuery::from_source("(language rust (binding-uses (bindings :name \"x\")))").unwrap();
    let used = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &uses,
    );
    assert!(used.results.is_empty(), "{}", used.render_text());
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#10389: reference parameter binder is complete")]
fn rust_reference_pattern_parameter_is_complete_binding() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", "fn f(&x: &i32) {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_source("(language rust (bindings :kind parameter :name \"x\"))").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 1, "{}", result.render_text());
    assert_eq!(result.completion(), CodeQueryCompletion::Complete);
}

#[test]
fn rust_binding_syntax_exposes_immediate_parent_and_narrow_initializer() {
    let source = "fn f() { let initialized = 1; let (left, right) = (1, 2); }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(language rust (bindings :name [initialized left right]))")
        .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{}",
        result.render_text()
    );
    let rows: std::collections::BTreeMap<_, _> = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Binding { value } => (
                value.name.as_str(),
                (
                    value.immediate_parent_kind.as_deref(),
                    value.whole_let_initializer,
                ),
            ),
            other => panic!("expected binding row, got {other:?}"),
        })
        .collect();
    assert_eq!(
        rows.get("initialized"),
        Some(&(Some("let_declaration"), true))
    );
    assert_eq!(rows.get("left"), Some(&(Some("tuple_pattern"), false)));
    assert_eq!(rows.get("right"), Some(&(Some("tuple_pattern"), false)));
}

#[test]
fn python_binding_difference_is_incomplete_for_unresolved_or_dynamic_scope_reads() {
    let query = CodeQuery::from_source(
        "(except (bindings :kind [parameter]) (binding-of (binding-uses (bindings :kind [parameter]))))",
    )
    .expect("unused-parameter difference query");

    for read in [
        "missing_name()",
        "locals()",
        "globals()",
        "eval('value')",
        "exec('value = 1')",
    ] {
        let source = format!("def run(value):\n    {read}\n");
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );

        assert!(
            result.results.is_empty(),
            "incomplete scope must not yield an unused finding for {read}: {:?}",
            result.results
        );
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic.code() == CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete
                    && diagnostic.impact() == CodeQueryDiagnosticImpact::Incomplete
            }),
            "incomplete scope must retain a typed diagnostic for {read}: {:?}",
            result.diagnostics
        );
    }

    let source = concat!(
        "def complete(value):\n",
        "    pass\n",
        "def dynamic(hidden):\n",
        "    locals()\n",
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(matches!(
        result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
    let unused = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Binding { value } => value.name.as_str(),
            other => panic!("unused-parameter difference returns bindings: {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(unused, ["value"]);
}

#[test]
fn python_parameter_kind_matches_exact_formal_name_nodes() {
    let source = concat!(
        "def call(\n",
        "    bare,\n",
        "    typed: T,\n",
        "    default=1,\n",
        "    typed_default: U = 2,\n",
        "    *args: V,\n",
        "    required_kw,\n",
        "    **kwargs: W,\n",
        "):\n",
        "    pass\n",
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": { "kind": "parameter" },
        "result_detail": "full"
    }))
    .expect("parameter kind query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let names = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::StructuralMatch { value } => {
                assert_eq!(value.kind, "parameter");
                let range = value.node_range.as_ref().expect("exact parameter range");
                assert_eq!(range.start_line, range.end_line);
                let line_index = range.start_line.checked_sub(1).expect("one-based line");
                let start = range.start_column.checked_sub(1).expect("one-based column");
                let end = range.end_column.checked_sub(1).expect("one-based column");
                source
                    .lines()
                    .nth(line_index)
                    .expect("parameter source line")
                    .get(start..end)
                    .expect("parameter columns select source text")
                    .to_owned()
            }
            other => panic!("parameter returns structural matches: {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            "bare",
            "typed",
            "default",
            "typed_default",
            "args",
            "required_kw",
            "kwargs"
        ]
    );

    let signature_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": { "kind": "function", "name": "call" },
        "steps": [
            { "op": "enclosing_decl" },
            { "op": "callable_signature" },
            { "op": "signature_parameters" }
        ]
    }))
    .expect("ordered signature parameter query");
    let signature_result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &signature_query,
    );
    let parameters = signature_result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::SignatureParameter { value } => {
                (value.parameter_index, value.label.as_str())
            }
            other => panic!("signature_parameters returns formal rows: {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        parameters,
        [
            (0, "bare"),
            (1, "typed"),
            (2, "default"),
            (3, "typed_default"),
            (4, "args"),
            (5, "required_kw"),
            (6, "kwargs")
        ]
    );
}

#[test]
fn python_all_exports_are_queryable_and_dynamic_surfaces_stay_incomplete() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "exports.py",
            "__all__ = [\"visible\", \"missing\"]\ndef visible(): pass\n",
        )
        .file("dynamic.py", "__all__ = [\"known\", *computed]\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(language \"python\" (exports :form python_all))")
        .expect("Python export query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );

    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::MaterializationDerivationIncomplete]
        }
    );
    let mut exports = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Export { value } => (
                value.path.as_str(),
                value.form,
                value.exported_name.as_str(),
                value
                    .local_definition
                    .as_ref()
                    .map(|definition| definition.status()),
            ),
            other => panic!("exports returns export rows: {other:?}"),
        })
        .collect::<Vec<_>>();
    exports.sort_unstable();
    assert_eq!(
        exports,
        [
            ("dynamic.py", "python_all", "known", Some("undefined")),
            ("exports.py", "python_all", "missing", Some("undefined")),
            ("exports.py", "python_all", "visible", Some("defined")),
        ]
    );
    let visible = result.results.iter().find_map(|item| match &item.value {
        CodeQueryResultValue::Export { value } if value.exported_name == "visible" => Some(value),
        _ => None,
    });
    assert!(matches!(
        visible.and_then(|value| value.local_definition.as_ref()),
        Some(brokk_bifrost_rql::structural::CodeQueryExportLocalDefinition::Defined { binding })
            if binding.name == "visible"
                && binding.kind == "function"
                && binding.range.start_line == 2
                && binding.range.start_column == 5
    ));
}

#[test]
fn where_globs_match_slash_normalized_paths() {
    let query = CodeQuery::from_json(&json!({
        "where": ["src/**/*.py"],
        "match": { "kind": "call" }
    }))
    .expect("query should parse");
    let file = ProjectFile::new(
        std::env::temp_dir().join("bifrost-structural-search"),
        std::path::PathBuf::from("src\\app.py"),
    );

    assert!(file_matches_globs(&file, query.seed().unwrap()));
}

#[test]
fn retained_execution_snapshot_wins_over_a_later_changed_source() {
    let directory = tempfile::tempdir().unwrap();
    let analyzer = JavascriptAnalyzer::from_project(TestProject::new(
        directory.path().to_path_buf(),
        Language::JavaScript,
    ));
    let file = ProjectFile::new(
        std::env::temp_dir().join("bifrost-retained-query-snapshot"),
        PathBuf::from("src/app.rs"),
    );
    let original = "fn before() {}\n";
    let changed = "// shifted\nfn before() {}\n";
    let loads = Cell::new(0);
    let mut cache = PipelineRenderCache::default();

    let coordinates = cache
        .coordinates_for(&analyzer, &file, || {
            loads.set(loads.get() + 1);
            Some(if loads.get() == 1 { original } else { changed }.to_string())
        })
        .expect("retained coordinates");

    assert_eq!(coordinates.source, original);
    let digest = source_slice_sha256(coordinates.source.as_str(), &(0..2));
    let coordinates = cache
        .coordinates_for(&analyzer, &file, || {
            loads.set(loads.get() + 1);
            Some(changed.to_string())
        })
        .expect("retained coordinates");
    assert_eq!(coordinates.source, original);
    assert_eq!(
        digest,
        source_slice_sha256(coordinates.source.as_str(), &(0..2))
    );
    assert_eq!(loads.get(), 1, "a later source loader must not run");
    assert!(
        !cache.retain_source_snapshot(&file, changed),
        "conflicting snapshots must not be treated as exact evidence"
    );
}

#[test]
fn conflicting_held_snapshots_are_negative_cached_and_typed_incomplete() {
    let analyzer = crate::analyzer::MultiAnalyzer::default();
    let file = ProjectFile::new(
        std::env::temp_dir().join("bifrost-conflicting-query-snapshot"),
        PathBuf::from("src/app.ts"),
    );
    let mut cache = PipelineRenderCache::default();
    let mut diagnostics = Vec::new();

    assert!(!retain_held_source_snapshot(
        &analyzer,
        &mut cache,
        &file,
        "fn before() {}\n",
        Language::Rust,
        Vec::new(),
        &mut diagnostics,
    ));
    assert!(retain_held_source_snapshot(
        &analyzer,
        &mut cache,
        &file,
        "// shifted\nfn before() {}\n",
        Language::Rust,
        vec![1],
        &mut diagnostics,
    ));
    assert!(cache.source_snapshot(&analyzer, &file).is_none());
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].code,
        CodeQueryDiagnosticCode::SemanticResultsOmitted
    );
    assert_eq!(diagnostics[0].impact, CodeQueryDiagnosticImpact::Incomplete);
    assert!(diagnostics[0].branch == vec![1]);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn sequential_profile_replays_a_shared_seed_for_each_union_branch() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write("export function shared() {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let branch = json!({ "match": { "kind": "function", "name": "shared" } });
    let query = CodeQuery::from_json(&json!({
        "union": [branch.clone(), branch],
        "limit": 10
    }))
    .expect("query");

    let detailed = execute_internal(
        &analyzer,
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        true,
    );

    assert_eq!(detailed.result.results.len(), 1);
    let profile = detailed
        .execution_profile()
        .expect("valid execution should be profiled");
    assert_serial_profile_reconciles(profile);
    assert_eq!(
        profile
            .operators
            .iter()
            .filter(|observation| {
                observation.operator == PhysicalQueryOperator::SequentialUnion
            })
            .count(),
        1
    );
    assert_eq!(
        profile
            .operators
            .iter()
            .filter(|observation| observation.operator == PhysicalQueryOperator::Limit)
            .count(),
        1
    );
    let seed_observations = profile
        .operators
        .iter()
        .filter(|observation| observation.operator == PhysicalQueryOperator::SeedScan)
        .collect::<Vec<_>>();
    assert_eq!(seed_observations.len(), 2);
    assert_eq!(seed_observations[0].node, seed_observations[1].node);
    assert_eq!(seed_observations[0].branch, vec![0]);
    assert_eq!(seed_observations[1].branch, vec![1]);
    assert!(
        seed_observations
            .iter()
            .all(|observation| { observation.disposition == QueryOperatorDisposition::Completed })
    );
    assert_eq!(seed_observations[0].cache.seed_result.lookups, 1);
    assert_eq!(seed_observations[0].cache.seed_result.misses, 1);
    assert_eq!(seed_observations[0].cache.seed_result.builds, 1);
    assert_eq!(seed_observations[0].cache.seed_result.complete_builds, 1);
    assert_eq!(seed_observations[1].cache.seed_result.lookups, 1);
    assert_eq!(seed_observations[1].cache.seed_result.hits, 1);
    assert_eq!(seed_observations[1].cache.seed_result.complete_hits, 1);
    assert_eq!(seed_observations[1].cache.seed_result.replayed_items, 1);
    assert_eq!(profile.cache.seed_result.lookups, 2);
    assert_eq!(profile.cache.seed_result.misses, 1);
    assert_eq!(profile.cache.seed_result.hits, 1);
    assert_eq!(profile.cache.seed_result.complete_builds, 1);
    assert_eq!(profile.cache.seed_result.complete_hits, 1);
    let union = profile
        .operators
        .iter()
        .find(|observation| observation.operator == PhysicalQueryOperator::SequentialUnion)
        .expect("union observation");
    assert_eq!(union.input_rows, 2);
    assert_eq!(union.output_rows, 1);
    assert_eq!(union.rows_discarded, Some(1));
    assert!(union.temporary_capacity_bytes_lower_bound > 0);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn parallel_seed_union_matches_serial_fair_budget_roll_forward() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("left.ts"))
        .write("export const left = 1;\n")
        .expect("write left source");
    ProjectFile::new(root.clone(), PathBuf::from("right.ts"))
        .write(
            "export function first() {}\nexport function second() {}\nexport function third() {}\n",
        )
        .expect("write right source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "union": [
            {
                "where": ["left.ts"],
                "match": { "kind": "function", "name": "missing" }
            },
            {
                "where": ["right.ts"],
                "match": { "kind": "function" }
            }
        ],
        "limit": 10
    }))
    .expect("query");
    let limits = CodeQueryExecutionLimits {
        max_pipeline_rows: 3,
        ..CodeQueryExecutionLimits::default()
    };

    let sequential = execute_code_query_with_union_strategy(
        &analyzer,
        &query,
        limits,
        UnionExecutionStrategy::Sequential,
        true,
    );
    let parallel = execute_code_query_with_union_strategy(
        &analyzer,
        &query,
        limits,
        UnionExecutionStrategy::Parallel,
        true,
    );

    assert_eq!(
        serde_json::to_value(&parallel.result).expect("parallel result serializes"),
        serde_json::to_value(&sequential.result).expect("sequential result serializes")
    );
    assert_eq!(parallel.work, sequential.work);
    assert_eq!(parallel.evidence, sequential.evidence);
    assert!(
        !parallel.result.truncated,
        "{:?}",
        parallel.result.diagnostics
    );
    assert_eq!(parallel.result.results.len(), 3);

    let profile = parallel.execution_profile().expect("parallel profile");
    assert_eq!(profile.format, "bifrost_code_query_execution_profile/v4");
    assert_eq!(profile.scheduler.worker_limit, 2);
    assert_eq!(profile.scheduler.tasks_enqueued, 2);
    assert_eq!(profile.scheduler.tasks_completed, 2);
    assert!((1..=2).contains(&profile.peak_concurrency));
    assert_eq!(profile.peak_concurrency, profile.scheduler.peak_concurrency);
    let parallel_union = profile
        .operators
        .iter()
        .find(|observation| observation.operator == PhysicalQueryOperator::ParallelUnion)
        .expect("parallel union observation");
    assert!(parallel_union.dependency_wait_ns > 0);
    assert!(parallel_union.scheduling_overhead_ns > 0);
    assert_eq!(
        parallel_union.total_elapsed_ns,
        parallel_union
            .elapsed_ns
            .saturating_add(parallel_union.dependency_wait_ns)
    );
    let operator_work = profile
        .operators
        .iter()
        .fold(QueryOperatorWorkProfile::default(), |work, observation| {
            work.saturating_add(observation.work)
        });
    assert_eq!(operator_work, profile.execution_work);
    assert!(
        sequential
            .execution_profile()
            .expect("sequential profile")
            .operators
            .iter()
            .any(|observation| { observation.operator == PhysicalQueryOperator::SequentialUnion })
    );
}

#[test]
fn parallel_seed_union_matches_serial_budget_exhaustion() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("left.ts"))
        .write("export function left_one() {}\nexport function left_two() {}\n")
        .expect("write left source");
    ProjectFile::new(root.clone(), PathBuf::from("right.ts"))
        .write("export function right_one() {}\nexport function right_two() {}\n")
        .expect("write right source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "union": [
            { "where": ["left.ts"], "match": { "kind": "function" } },
            { "where": ["right.ts"], "match": { "kind": "function" } }
        ]
    }))
    .expect("query");
    let limits = CodeQueryExecutionLimits {
        max_pipeline_rows: 3,
        ..CodeQueryExecutionLimits::default()
    };

    let sequential = execute_code_query_with_union_strategy(
        &analyzer,
        &query,
        limits,
        UnionExecutionStrategy::Sequential,
        false,
    );
    let parallel = execute_code_query_with_union_strategy(
        &analyzer,
        &query,
        limits,
        UnionExecutionStrategy::Parallel,
        false,
    );

    assert_eq!(
        serde_json::to_value(&parallel.result).expect("parallel result serializes"),
        serde_json::to_value(&sequential.result).expect("sequential result serializes")
    );
    assert_eq!(parallel.work, sequential.work);
    assert_eq!(parallel.evidence, sequential.evidence);
    assert!(parallel.result.truncated);
    assert_eq!(parallel.result.results.len(), 3);
}

fn shared_scan_union_fixture() -> (
    inline_project::BuiltInlineTestProject,
    TypescriptAnalyzer,
    CodeQuery,
    CodeQueryExecutionLimits,
    DetailedCodeQueryResult,
) {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "app.ts",
            "export function first() {}\nexport class Second {}\n",
        )
        .build();
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(
        project.root().to_path_buf(),
        Language::TypeScript,
    ));
    // Kind-only patterns provide no posting terms, so both branches take
    // Scan access over the same file with distinct seed cache keys.
    let probe = CodeQuery::from_json(&json!({ "match": { "kind": "function" }, "limit": 10 }))
        .expect("probe query");
    let probe_run = execute_internal(
        &analyzer,
        None,
        &probe,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        false,
    );
    assert!(!probe_run.result.truncated);
    assert_eq!(probe_run.result.results.len(), 1);
    let scan_facts = usize::try_from(probe_run.work.fact_nodes).expect("facts fit usize");
    assert!(scan_facts > 0);

    let union = CodeQuery::from_json(&json!({
        "union": [
            { "match": { "kind": "function" } },
            { "match": { "kind": "class" } }
        ],
        "limit": 10
    }))
    .expect("union query");
    // The fair split gives the first branch ceil(max/2) = one full scan;
    // without cross-branch sharing the second branch's identical full-file
    // charge pushes the total to twice the extraction and exhausts this cap.
    let limits = CodeQueryExecutionLimits {
        max_fact_nodes: scan_facts.saturating_mul(2).saturating_sub(1),
        ..CodeQueryExecutionLimits::default()
    };

    (project, analyzer, union, limits, probe_run)
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn sequential_union_charges_shared_scan_file_extraction_once() {
    let (_project, analyzer, union, limits, probe_run) = shared_scan_union_fixture();
    assert!(!probe_run.result.truncated);
    assert_eq!(probe_run.result.results.len(), 1);
    let detailed = execute_internal(&analyzer, None, &union, limits, None, None, false);

    assert!(
        !detailed.result.truncated,
        "{:?}",
        detailed.result.diagnostics
    );
    assert!(!detailed.result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    }));
    assert_eq!(detailed.result.results.len(), 2);
    assert_eq!(detailed.work.fact_nodes, probe_run.work.fact_nodes);
    assert_eq!(detailed.work.scanned_files, probe_run.work.scanned_files);
    assert_eq!(
        detailed.work.scanned_source_bytes,
        probe_run.work.scanned_source_bytes
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn sequential_union_still_charges_distinct_files_fully() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("left.ts"))
        .write("export function left() {}\n")
        .expect("write left source");
    ProjectFile::new(root.clone(), PathBuf::from("right.ts"))
        .write("export function right_one() {}\nexport function right_two() {}\n")
        .expect("write right source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let mut probe_work = CodeQueryExecutionWork::default();
    for file in ["left.ts", "right.ts"] {
        let probe = CodeQuery::from_json(&json!({
            "where": [file],
            "match": { "kind": "function" },
            "limit": 10
        }))
        .expect("probe query");
        let probe_run = execute_internal(
            &analyzer,
            None,
            &probe,
            CodeQueryExecutionLimits::default(),
            None,
            None,
            false,
        );
        assert!(!probe_run.result.truncated);
        probe_work = probe_work.saturating_add(probe_run.work);
    }

    let union = CodeQuery::from_json(&json!({
        "union": [
            { "where": ["left.ts"], "match": { "kind": "function" } },
            { "where": ["right.ts"], "match": { "kind": "function" } }
        ],
        "limit": 10
    }))
    .expect("union query");
    let detailed = execute_internal(
        &analyzer,
        None,
        &union,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        false,
    );

    assert!(!detailed.result.truncated);
    assert_eq!(detailed.result.results.len(), 3);
    // Genuinely distinct scans keep accumulating: sharing only applies to
    // files an earlier seed scan in the same execution already charged.
    assert_eq!(detailed.work.scanned_files, probe_work.scanned_files);
    assert_eq!(
        detailed.work.scanned_source_bytes,
        probe_work.scanned_source_bytes
    );
    assert_eq!(detailed.work.fact_nodes, probe_work.fact_nodes);
}

#[test]
fn parallel_seed_union_matches_serial_shared_scan_charges() {
    let (_project, analyzer, union, limits, probe_run) = shared_scan_union_fixture();

    let sequential = execute_code_query_with_union_strategy(
        &analyzer,
        &union,
        limits,
        UnionExecutionStrategy::Sequential,
        false,
    );
    let parallel = execute_code_query_with_union_strategy(
        &analyzer,
        &union,
        limits,
        UnionExecutionStrategy::Parallel,
        false,
    );

    assert_eq!(
        serde_json::to_value(&parallel.result).expect("parallel result serializes"),
        serde_json::to_value(&sequential.result).expect("sequential result serializes")
    );
    assert_eq!(parallel.work, sequential.work);
    assert_eq!(parallel.evidence, sequential.evidence);
    assert!(
        !parallel.result.truncated,
        "{:?}",
        parallel.result.diagnostics
    );
    assert_eq!(parallel.result.results.len(), 2);
    assert_eq!(parallel.work.fact_nodes, probe_run.work.fact_nodes);
    assert_eq!(parallel.work.scanned_files, probe_run.work.scanned_files);
}

#[test]
fn absolute_exact_globs_cannot_panic_parallel_selection() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("inside.ts"))
        .write("export function inside() {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));

    for (left, right) in [
        ("/outside/left.ts", "/outside/right.ts"),
        ("C:/outside/left.ts", "D:/outside/right.ts"),
    ] {
        let query = CodeQuery::from_json(&json!({
            "union": [
                {
                    "where": [left],
                    "languages": ["typescript"],
                    "match": { "kind": "function" }
                },
                {
                    "where": [right],
                    "languages": ["typescript"],
                    "match": { "kind": "function" }
                }
            ]
        }))
        .expect("absolute globs remain valid query syntax");
        let detailed = execute_internal(
            &analyzer,
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            None,
            true,
        );
        let profile = detailed.execution_profile().expect("profile");
        assert!(
            profile
                .operators
                .iter()
                .any(|operator| { operator.operator == PhysicalQueryOperator::SequentialUnion })
        );
        assert!(
            !profile
                .operators
                .iter()
                .any(|operator| { operator.operator == PhysicalQueryOperator::ParallelUnion })
        );
    }
}

#[test]
fn cancellation_bearing_parallel_union_runs_cancellation_safe_tasks() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("left.ts"))
        .write("export function left() {}\n")
        .expect("write left source");
    ProjectFile::new(root.clone(), PathBuf::from("right.ts"))
        .write("export function right() {}\n")
        .expect("write right source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "union": [
            { "where": ["left.ts"], "match": { "kind": "function" } },
            { "where": ["right.ts"], "match": { "kind": "function" } }
        ]
    }))
    .expect("query");
    let cancellation = CancellationToken::cancel_after_checks_for_test(2);

    let detailed = execute_internal_with_strategy(
        &analyzer,
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        Some(&cancellation),
        None,
        true,
        UnionExecutionStrategy::Parallel,
        2,
        StructuralAccessMode::Auto,
        None,
    );

    assert_eq!(detailed.result.completion(), CodeQueryCompletion::Cancelled);
    let profile = detailed
        .execution_profile()
        .expect("cancelled execution profile");
    assert!(
        profile
            .operators
            .iter()
            .any(|operator| { operator.operator == PhysicalQueryOperator::ParallelUnion })
    );
    assert_eq!(profile.scheduler.tasks_started, 2);
    assert_eq!(profile.scheduler.tasks_completed, 2);
    assert!(profile.scheduler.tasks_observed_cancelled_before_start > 0);
}

#[test]
fn fair_budget_wait_is_released_by_cancellation_and_worker_failure() {
    let limits = CodeQueryExecutionLimits {
        max_pipeline_rows: 1,
        ..CodeQueryExecutionLimits::default()
    };
    let projected = CodeQueryExecutionBudget {
        pipeline_rows: 1,
        ..CodeQueryExecutionBudget::default()
    };

    let cancellation = CancellationToken::default();
    let coordinator = FairSeedBudgetCoordinator::new(
        CodeQueryExecutionBudget::default(),
        limits,
        2,
        Some(&cancellation),
    );
    let lease = coordinator.lease(1);
    let cancelled_waiter = std::thread::spawn(move || lease.admit(projected));
    let deadline = Instant::now() + Duration::from_secs(1);
    while coordinator.waiting_branches() == 0 {
        assert!(
            Instant::now() < deadline,
            "budget branch did not start waiting"
        );
        std::thread::yield_now();
    }
    cancellation.cancel();
    assert!(matches!(
        cancelled_waiter.join().expect("cancelled waiter joins"),
        FairSeedBudgetAdmission::Cancelled
    ));

    let coordinator =
        FairSeedBudgetCoordinator::new(CodeQueryExecutionBudget::default(), limits, 2, None);
    let lease = coordinator.lease(1);
    let failed_waiter = std::thread::spawn(move || lease.admit(projected));
    let deadline = Instant::now() + Duration::from_secs(1);
    while coordinator.waiting_branches() == 0 {
        assert!(
            Instant::now() < deadline,
            "budget branch did not start waiting"
        );
        std::thread::yield_now();
    }
    coordinator.fail();
    assert!(matches!(
        failed_waiter.join().expect("failed waiter joins"),
        FairSeedBudgetAdmission::Cancelled
    ));
}

#[test]
fn profile_marks_truncated_seed_materialization_and_replay_incomplete() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write("function first() {}\nfunction second() {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let branch = json!({ "match": { "kind": "function" } });
    let query = CodeQuery::from_json(&json!({
        "union": [branch.clone(), branch]
    }))
    .expect("query");

    let detailed = execute_internal(
        &analyzer,
        None,
        &query,
        CodeQueryExecutionLimits {
            max_scanned_files: 1,
            max_pipeline_rows: 2,
            ..CodeQueryExecutionLimits::default()
        },
        None,
        None,
        true,
    );

    assert!(detailed.result.truncated);
    let profile = detailed.execution_profile().expect("profile");
    assert_serial_profile_reconciles(profile);
    assert_eq!(profile.cache.seed_result.lookups, 2);
    assert_eq!(profile.cache.seed_result.misses, 1);
    assert_eq!(profile.cache.seed_result.incomplete_builds, 1);
    assert_eq!(profile.cache.seed_result.hits, 1);
    assert_eq!(profile.cache.seed_result.incomplete_hits, 1);
    let seed_observations = profile
        .operators
        .iter()
        .filter(|observation| observation.operator == PhysicalQueryOperator::SeedScan)
        .collect::<Vec<_>>();
    assert_eq!(seed_observations.len(), 2);
    assert_eq!(seed_observations[0].cache.seed_result.incomplete_builds, 1);
    assert_eq!(seed_observations[1].cache.seed_result.incomplete_hits, 1);
    assert!(seed_observations.iter().all(|observation| {
        observation
            .terminations
            .contains(&QueryOperatorTermination::PipelineBudget)
    }));
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#2779: a root cap must not make an incomplete seed reusable as complete"
)]
fn profile_reports_terminal_cap_without_memoizing_single_seed() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write("function first() {}\nfunction second() {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "function" },
        "limit": 1
    }))
    .expect("query");

    let detailed =
        execute_code_query_profiled(&analyzer, &query, CodeQueryExecutionLimits::default());

    assert_eq!(detailed.result.results.len(), 1);
    assert!(detailed.result.truncated);
    // #2779 regression: the seed's own `TerminalCap` termination (below) is
    // an internal signal for the `Limit` operator above it, not a second
    // truncation to report -- the query must carry exactly the one
    // diagnostic the `Limit` operator names.
    assert_eq!(
        detailed
            .result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::ResultLimitReached)
            .count(),
        1,
        "exactly one truncation diagnostic, no double report: {:?}",
        detailed.result.diagnostics
    );
    let profile = detailed.execution_profile().expect("profile");
    assert_serial_profile_reconciles(profile);
    assert_eq!(profile.cache.seed_result, Default::default());
    let seed = profile
        .operators
        .iter()
        .find(|observation| observation.operator == PhysicalQueryOperator::SeedScan)
        .expect("seed observation");
    assert_eq!(seed.cache.seed_result, Default::default());
    assert_eq!(
        seed.terminations,
        vec![QueryOperatorTermination::TerminalCap]
    );
    let limit = profile
        .operators
        .iter()
        .find(|observation| observation.operator == PhysicalQueryOperator::Limit)
        .expect("limit observation");
    assert_eq!(
        limit.terminations,
        vec![QueryOperatorTermination::ResultLimit]
    );
}

#[derive(Clone)]
struct ImportUnsupportedAnalyzer {
    inner: PhpAnalyzer,
}

impl CodeUnitIndex for ImportUnsupportedAnalyzer {
    fn project(&self) -> &dyn crate::analyzer::Project {
        CodeUnitIndex::project(&self.inner)
    }

    fn languages(&self) -> BTreeSet<Language> {
        CodeUnitIndex::languages(&self.inner)
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        CodeUnitIndex::all_declarations(&self.inner)
    }

    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
        CodeUnitIndex::search_definitions(&self.inner, pattern, auto_quote)
    }

    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
        CodeUnitIndex::enclosing_code_unit(&self.inner, file, range)
    }

    fn enclosing_code_unit_for_lines(
        &self,
        file: &ProjectFile,
        start_line: usize,
        end_line: usize,
    ) -> Option<CodeUnit> {
        CodeUnitIndex::enclosing_code_unit_for_lines(&self.inner, file, start_line, end_line)
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        CodeUnitIndex::get_skeleton(&self.inner, code_unit)
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        CodeUnitIndex::get_skeleton_header(&self.inner, code_unit)
    }

    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        CodeUnitIndex::get_source(&self.inner, code_unit, include_comments)
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        CodeUnitIndex::get_sources(&self.inner, code_unit, include_comments)
    }
}

impl IAnalyzer for ImportUnsupportedAnalyzer {
    fn update_with_listing(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        Self {
            inner: IAnalyzer::update_with_listing(&self.inner, changed_files, listing),
        }
    }

    fn update_all(&self) -> Self {
        Self {
            inner: IAnalyzer::update_all(&self.inner),
        }
    }

    fn is_access_expression(&self, file: &ProjectFile, start_byte: usize, end_byte: usize) -> bool {
        IAnalyzer::is_access_expression(&self.inner, file, start_byte, end_byte)
    }

    fn find_nearest_declaration(
        &self,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
        ident: &str,
    ) -> Option<crate::analyzer::DeclarationInfo> {
        IAnalyzer::find_nearest_declaration(&self.inner, file, start_byte, end_byte, ident)
    }

    fn structural_fact_providers(
        &self,
    ) -> Vec<&dyn crate::analyzer::structural::StructuralFactProvider> {
        IAnalyzer::structural_fact_providers(&self.inner)
    }
}

#[test]
fn profile_marks_unsupported_import_builds_and_replays_incomplete() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.php"))
        .write("<?php\nfunction target() {}\n")
        .expect("write source");
    // Every shipped language now has an import provider. Hide PHP's provider
    // behind a test adapter while retaining its real structural facts so this
    // remains a capability-gap test instead of depending on a stale matrix.
    let analyzer = ImportUnsupportedAnalyzer {
        inner: PhpAnalyzer::from_project(TestProject::new(root, Language::Php)),
    };
    assert!(analyzer.import_analysis_provider().is_none());
    let imports = json!({
        "match": { "kind": "function", "name": "target" },
        "steps": [{ "op": "file_of" }, { "op": "imports_of" }]
    });
    let importers = json!({
        "match": { "kind": "function", "name": "target" },
        "steps": [{ "op": "file_of" }, { "op": "importers_of" }]
    });
    let query = CodeQuery::from_json(&json!({
        "union": [imports.clone(), imports, importers.clone(), importers]
    }))
    .expect("query");

    let detailed =
        execute_code_query_profiled(&analyzer, &query, CodeQueryExecutionLimits::default());

    assert!(matches!(
        detailed.result.completion(),
        CodeQueryCompletion::Incomplete { codes }
            if codes.contains(&CodeQueryDiagnosticCode::UnsupportedImportAnalysis)
    ));
    let profile = detailed.execution_profile().expect("profile");
    assert_serial_profile_reconciles(profile);
    assert_eq!(profile.cache.import_forward.lookups, 2);
    assert_eq!(profile.cache.import_forward.misses, 1);
    assert_eq!(profile.cache.import_forward.incomplete_builds, 1);
    assert_eq!(profile.cache.import_forward.complete_builds, 0);
    assert_eq!(profile.cache.import_forward.hits, 1);
    assert_eq!(profile.cache.import_forward.incomplete_hits, 1);
    assert_eq!(profile.cache.import_forward.complete_hits, 0);
    assert_eq!(profile.cache.import_reverse.lookups, 2);
    assert_eq!(profile.cache.import_reverse.misses, 1);
    assert_eq!(profile.cache.import_reverse.incomplete_builds, 1);
    assert_eq!(profile.cache.import_reverse.complete_builds, 0);
    assert_eq!(profile.cache.import_reverse.hits, 1);
    assert_eq!(profile.cache.import_reverse.incomplete_hits, 1);
    assert_eq!(profile.cache.import_reverse.complete_hits, 0);
    assert_eq!(profile.cache.direct_import_topology.lookups, 0);
    assert_eq!(profile.cache.direct_import_topology.misses, 0);
    assert_eq!(profile.cache.direct_import_topology.hits, 0);
    assert_eq!(profile.cache.direct_import_topology.builds, 0);
    assert_eq!(profile.cache.direct_import_topology.complete_builds, 0);
    assert_eq!(profile.cache.direct_import_topology.fallbacks, 0);
    assert_eq!(
        profile
            .operators
            .iter()
            .filter(|observation| {
                observation.operator == PhysicalQueryOperator::PipelineStep
                    && observation
                        .terminations
                        .contains(&QueryOperatorTermination::UnsupportedAnalysis)
            })
            .count(),
        4
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11321: telemetry-only global budget diagnostics triggered an extra union retry"
)]
fn profile_preserves_incomplete_reference_cache_state_for_a_sibling() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let source =
        "export function target() {}\nfunction one() { target(); }\nfunction two() { target(); }\n";
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let branch = json!({
        "match": { "kind": "function", "name": "target" },
        "steps": [
            { "op": "enclosing_decl" },
            { "op": "references_of" },
            { "op": "file_of" }
        ]
    });
    let query = CodeQuery::from_json(&json!({
        "union": [branch.clone(), branch]
    }))
    .expect("query");

    let detailed = execute_internal(
        &analyzer,
        None,
        &query,
        CodeQueryExecutionLimits {
            max_scanned_source_bytes: source.len().saturating_mul(2).saturating_add(4),
            ..CodeQueryExecutionLimits::default()
        },
        None,
        None,
        true,
    );

    assert!(detailed.result.truncated);
    assert!(
        detailed
            .result
            .results
            .iter()
            .all(|item| { !matches!(item.value, CodeQueryResultValue::File { .. }) })
    );
    let profile = detailed.execution_profile().expect("profile");
    assert_serial_profile_reconciles(profile);
    assert_eq!(profile.cache.inbound_reference.lookups, 2);
    assert_eq!(profile.cache.inbound_reference.misses, 1);
    assert_eq!(profile.cache.inbound_reference.incomplete_builds, 1);
    assert_eq!(profile.cache.inbound_reference.hits, 1);
    assert_eq!(profile.cache.inbound_reference.incomplete_hits, 1);
    let reference_steps = profile
        .operators
        .iter()
        .filter(|observation| observation.cache.inbound_reference.lookups > 0)
        .collect::<Vec<_>>();
    assert_eq!(reference_steps.len(), 2);
    assert!(
        reference_steps
            .iter()
            .all(|observation| observation.result_truncated)
    );
    for (branch, observation) in reference_steps.iter().enumerate() {
        assert!(
            observation
                .terminations
                .contains(&QueryOperatorTermination::AnalysisLimit),
            "branch {branch} terminations: {:?}",
            observation.terminations
        );
        assert!(
            detailed.result.diagnostics.iter().any(|diagnostic| {
                diagnostic.branch() == [branch]
                    && diagnostic.code() == CodeQueryDiagnosticCode::ReferenceSourceBytesTruncated
            }),
            "{:?}",
            detailed.result.diagnostics
        );
    }
    assert_eq!(
        profile
            .operators
            .iter()
            .filter(|observation| {
                observation
                    .terminations
                    .contains(&QueryOperatorTermination::DependencyPipelineHalted)
            })
            .count(),
        2,
        "neither branch may continue a known-incomplete reference layer"
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn profile_attributes_root_limit_probe_to_the_limit_operator() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write("function one() {}\nfunction two() {}\nfunction three() {}\nfunction four() {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let branch = json!({ "match": { "kind": "function" } });
    let query = CodeQuery::from_json(&json!({
        "union": [branch.clone(), branch],
        "limit": 2
    }))
    .expect("query");

    let detailed = execute_internal(
        &analyzer,
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        true,
    );

    assert_eq!(detailed.result.results.len(), 2);
    assert!(detailed.result.truncated);
    let profile = detailed.execution_profile().expect("profile");
    assert_serial_profile_reconciles(profile);
    let limit = profile
        .operators
        .iter()
        .find(|observation| observation.operator == PhysicalQueryOperator::Limit)
        .expect("limit observation");
    assert!(limit.branch.is_empty());
    assert_eq!(limit.disposition, QueryOperatorDisposition::Completed);
    assert_eq!(limit.input_rows, 3);
    assert_eq!(limit.output_rows, 2);
    assert!(limit.operator_truncated);
    assert!(limit.result_truncated);
    assert!(!limit.result_cancelled);
    assert_eq!(limit.rows_visited, 3);
    assert_eq!(limit.rows_discarded, Some(1));
    assert_eq!(
        limit.terminations,
        vec![QueryOperatorTermination::ResultLimit]
    );
    let union = profile
        .operators
        .iter()
        .find(|observation| observation.operator == PhysicalQueryOperator::SequentialUnion)
        .expect("union observation");
    assert_eq!(union.input_rows, 8);
    assert_eq!(union.output_rows, 3);
    assert!(union.operator_truncated);
    assert!(!union.result_truncated);
    assert_eq!(union.rows_visited, 8);
    assert_eq!(union.rows_discarded, Some(5));
    assert!(union.temporary_capacity_bytes_lower_bound > 0);
    assert_eq!(
        union.terminations,
        vec![QueryOperatorTermination::TerminalCap]
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn skipped_set_profile_forwards_cancellation_safe_partial_cardinality() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write(
            "function one() { sink(); }\nfunction two() { sink(); }\nfunction three() { sink(); }\n",
        )
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let branch = json!({
        "match": { "kind": "call" },
        "steps": [{ "op": "enclosing_decl" }]
    });
    let query = CodeQuery::from_json(&json!({
        "union": [branch.clone(), branch]
    }))
    .expect("query");

    let detailed = (2..256)
        .find_map(|checks| {
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let detailed = execute_internal(
                &analyzer,
                None,
                &query,
                CodeQueryExecutionLimits::default(),
                Some(&cancellation),
                None,
                true,
            );
            let profile = detailed.execution_profile()?;
            let union = profile.operators.iter().find(|observation| {
                observation.operator == PhysicalQueryOperator::SequentialUnion
            })?;
            let limit = profile
                .operators
                .iter()
                .find(|observation| observation.operator == PhysicalQueryOperator::Limit)?;
            (union.disposition == QueryOperatorDisposition::Skipped
                && union.output_rows > 0
                && union.output_rows == limit.input_rows)
                .then_some(detailed)
        })
        .expect("cancellation should interrupt a final branch step after a partial row");

    let profile = detailed.execution_profile().expect("profile");
    assert_serial_profile_reconciles(profile);
    let union = profile
        .operators
        .iter()
        .find(|observation| observation.operator == PhysicalQueryOperator::SequentialUnion)
        .expect("union observation");
    let limit = profile
        .operators
        .iter()
        .find(|observation| observation.operator == PhysicalQueryOperator::Limit)
        .expect("limit observation");
    assert_eq!(union.disposition, QueryOperatorDisposition::Skipped);
    assert!(union.result_cancelled);
    assert_eq!(union.output_rows, limit.input_rows);
    assert!(limit.result_cancelled);
    assert_eq!(
        union.terminations,
        vec![QueryOperatorTermination::DependencyCancelled]
    );
    assert_eq!(
        limit.terminations,
        vec![QueryOperatorTermination::DependencyCancelled]
    );
    assert!(profile.operators.iter().any(|observation| {
        observation.disposition == QueryOperatorDisposition::Cancelled
            && observation
                .terminations
                .contains(&QueryOperatorTermination::CancellationDuringWork)
    }));
    assert_eq!(detailed.result.completion(), CodeQueryCompletion::Cancelled);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#6418: empty language arms reserved pipeline rows from the only populated arm"
)]
fn sequential_union_pipeline_budget_ignores_absent_languages() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "main.rs",
            "fn first() {} fn second() {} fn third() {} fn fourth() {}",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "union": [functions_in("python"), functions_in("rust"), functions_in("ruby")],
        "limit": 100
    }))
    .expect("union query");
    let detailed = execute_code_query_with_union_strategy(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits {
            // Leave one row for the existing exhausted-budget preflight on
            // later empty arms; this test isolates the fair divisor.
            max_pipeline_rows: 5,
            ..CodeQueryExecutionLimits::default()
        },
        UnionExecutionStrategy::Sequential,
        true,
    );
    assert!(
        !detailed.result.truncated,
        "{:?}",
        detailed.result.diagnostics
    );
    assert_eq!(detailed.result.results.len(), 4);
    assert_eq!(detailed.work.pipeline_rows, 4);
}

#[test]
fn sequential_union_pipeline_budget_keeps_populated_arms_fair() {
    let project = InlineTestProject::new()
        .file(
            "main.rs",
            "fn first() {} fn second() {} fn third() {} fn fourth() {}",
        )
        .file(
            "main.py",
            "def first(): pass\ndef second(): pass\ndef third(): pass\ndef fourth(): pass\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    // A language set with a populated member and an unscoped seed both
    // keep their share. File scope does not imply language scope, and an
    // applicable arm keeps its share even when its match returns no rows.
    for (second, second_rows) in [
        (
            json!({ "languages": ["python", "ruby"], "match": { "kind": "function" } }),
            2,
        ),
        (
            json!({ "where": ["main.py"], "match": { "kind": "function" } }),
            2,
        ),
        (
            json!({ "languages": ["python"], "match": { "kind": "function", "name": "missing" } }),
            0,
        ),
    ] {
        let query = CodeQuery::from_json(&json!({
            "union": [functions_in("rust"), second],
            "limit": 100
        }))
        .expect("union query");
        let detailed = execute_code_query_with_union_strategy(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits {
                max_pipeline_rows: 4,
                ..CodeQueryExecutionLimits::default()
            },
            UnionExecutionStrategy::Sequential,
            true,
        );
        assert!(detailed.result.truncated);
        assert_eq!(
            detailed.work.pipeline_rows,
            u64::try_from(2 + second_rows).expect("row count fits u64")
        );
        for branch in [0, 1] {
            assert_eq!(
                detailed
                    .result
                    .results
                    .iter()
                    .filter(|row| {
                        row.provenance
                            .iter()
                            .any(|trace| trace.branch.first() == Some(&branch))
                    })
                    .count(),
                if branch == 0 { 2 } else { second_rows },
                "each applicable arm retains its half share: {:?}",
                detailed.result
            );
        }
    }
}

/// Two-language workspace whose volume is concentrated in the first-listed
/// union branch: the Rust files hold nearly all of the facts, the single
/// Python file almost none.
fn skewed_two_language_workspace(root: &std::path::Path) {
    for file in 0..8 {
        let mut source = String::new();
        for function in 0..12 {
            source.push_str(&format!(
                "pub fn rust_{file}_{function}(left: usize, right: usize) -> usize {{\n    let total = left.saturating_add(right);\n    total.saturating_mul({function} + 1)\n}}\n"
            ));
        }
        ProjectFile::new(root.to_path_buf(), PathBuf::from(format!("rust_{file}.rs")))
            .write(&source)
            .expect("write Rust source");
    }
    ProjectFile::new(root.to_path_buf(), PathBuf::from("tiny.py"))
        .write("def python_only():\n    return 1\n")
        .expect("write Python source");
}

/// A two-language workspace with the generation listing a real build owns.
///
/// The bare `MultiAnalyzer::new` form has no listing, so a plan over it could
/// not certify that the workspace was fully searched (`Unknown` inventory).
fn two_language_analyzer(root: &std::path::Path) -> WorkspaceAnalyzer {
    WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::with_languages(
            root.to_path_buf(),
            std::collections::BTreeSet::from([Language::Rust, Language::Python]),
        )),
        AnalyzerConfig::default(),
    )
    .expect("ephemeral two-language workspace")
}

fn functions_in(language: &str) -> serde_json::Value {
    json!({ "languages": [language], "match": { "kind": "function" } })
}

/// Result identity without provenance: a branch's rows carry the union branch
/// index, which a single-branch query has no reason to report.
fn result_identities(result: &CodeQueryResult) -> Vec<serde_json::Value> {
    let mut values = result
        .results
        .iter()
        .map(|item| {
            let mut value = serde_json::to_value(item).expect("result item serializes");
            value
                .as_object_mut()
                .expect("result item is an object")
                .remove("provenance");
            value
        })
        .collect::<Vec<_>>();
    values.sort_by_key(ToString::to_string);
    values
}

/// Scan access keeps the metered lanes proportional to the workspace; the
/// posting index an earlier query may build would charge candidates only and
/// make these budgets non-binding.
fn scan_only_run(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
) -> DetailedCodeQueryResult {
    execute_code_query_with_access_mode(
        analyzer,
        query,
        limits,
        StructuralAccessMode::ScanOnly,
        false,
    )
    .expect("scan access is always available")
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#1766: a starved union branch needs a second chance; #1771: the policy budget must scale to the workspace"
)]
fn sequential_union_retries_a_starved_first_branch() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    skewed_two_language_workspace(&root);
    let workspace = two_language_analyzer(&root);
    let analyzer = workspace.analyzer();

    // Calibrate: the union's total fact budget is exactly what the two
    // branches cost on their own, so only the fair split can truncate.
    let mut branch_facts = Vec::new();
    let mut branch_identities = Vec::new();
    for language in ["rust", "python"] {
        let query = CodeQuery::from_json(&json!({
            "languages": [language],
            "match": { "kind": "function" },
            "limit": 1000
        }))
        .expect("branch query");
        let run = scan_only_run(analyzer, &query, CodeQueryExecutionLimits::default());
        assert!(!run.result.truncated, "{:?}", run.result.diagnostics);
        branch_facts.push(usize::try_from(run.work.fact_nodes).expect("facts fit usize"));
        branch_identities.push(result_identities(&run.result));
    }
    let total_facts = branch_facts[0].saturating_add(branch_facts[1]);
    assert!(
        branch_facts[0] > total_facts.div_ceil(2),
        "the first branch must not fit inside its half share: {branch_facts:?}"
    );

    let union = CodeQuery::from_json(&json!({
        "union": [functions_in("rust"), functions_in("python")],
        "limit": 1000
    }))
    .expect("union query");
    let limits = CodeQueryExecutionLimits {
        max_fact_nodes: total_facts,
        ..CodeQueryExecutionLimits::default()
    };

    let detailed = scan_only_run(analyzer, &union, limits);

    assert!(
        !detailed.result.truncated,
        "{:?}",
        detailed.result.diagnostics
    );
    assert!(
        !detailed.result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
        }),
        "{:?}",
        detailed.result.diagnostics
    );
    let mut expected = branch_identities.concat();
    expected.sort_by_key(ToString::to_string);
    assert_eq!(result_identities(&detailed.result), expected);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#1771: a retry must preserve genuine workspace-budget exhaustion"
)]
fn sequential_union_retry_keeps_reporting_genuine_exhaustion() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    skewed_two_language_workspace(&root);
    let workspace = two_language_analyzer(&root);
    let analyzer = workspace.analyzer();
    let probe = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": { "kind": "function" },
        "limit": 1000
    }))
    .expect("probe query");
    let probe_run = scan_only_run(analyzer, &probe, CodeQueryExecutionLimits::default());
    assert!(!probe_run.result.truncated);
    let rust_facts = usize::try_from(probe_run.work.fact_nodes).expect("facts fit usize");

    let union = CodeQuery::from_json(&json!({
        "union": [functions_in("rust"), functions_in("python")],
        "limit": 1000
    }))
    .expect("union query");
    // Half of the first branch's own scan: no redistribution completes it.
    let limits = CodeQueryExecutionLimits {
        max_fact_nodes: rust_facts / 2,
        ..CodeQueryExecutionLimits::default()
    };

    let detailed = scan_only_run(analyzer, &union, limits);

    assert!(detailed.result.truncated);
    assert!(
        detailed.result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
        }),
        "{:?}",
        detailed.result.diagnostics
    );
    assert!(
        usize::try_from(detailed.work.fact_nodes).expect("facts fit usize") <= rust_facts,
        "a retry must not spend more than the branch's own uncapped scan"
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn flow_state_replays_the_exact_artifact_behind_result_handles() {
    use brokk_bifrost_core::analyzer::structural::flow_state::{FlowStateAxis, StateEventClass};

    let source = r#"package main

import "os"

func inspect(path string) bool {
    info, _ := os.Stat(path)
    return info.IsDir()
}

func unrelated(input int) int {
    value := input
    return value
}
"#;
    let project = InlineTestProject::with_language(Language::Go)
        .file("main.go", source)
        .build();
    let first_workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let exact_workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("main.go");
    let cancellation = CancellationToken::default();
    let mut flow_cache = super::super::flow_state::FlowStateTraversalCache::default();

    // Populate the traversal cache from a distinct analyzer allocation with
    // the same durable artifact key. This is the deterministic form of the
    // cache-pressure seam: equal keys do not make allocation-scoped handles
    // interchangeable.
    let stale_state = flow_cache.for_file(&first_workspace, &file, Some(&cancellation));
    let mut budget = SemanticBudget::default();
    let exact_outcome = exact_workspace
        .materialize_program_semantics(&file, &mut SemanticRequest::new(&mut budget, &cancellation))
        .expect("Go artifact materialization");
    let exact_artifact = exact_outcome
        .available_value()
        .cloned()
        .expect("Go artifact remains available");
    let exact_state = flow_cache.for_materialized_file(
        &exact_workspace,
        &file,
        exact_outcome.clone(),
        Some(&cancellation),
    );
    assert!(
        !Arc::ptr_eq(&stale_state, &exact_state),
        "an unbound cache entry must be replaced by exact-artifact state"
    );
    let exact_hit = flow_cache.for_materialized_file(
        &exact_workspace,
        &file,
        exact_outcome.clone(),
        Some(&cancellation),
    );
    assert!(
        Arc::ptr_eq(&exact_state, &exact_hit),
        "the same outcome and artifact allocation reuse full-file state"
    );
    let unknown_state = flow_cache.for_materialized_file(
        &exact_workspace,
        &file,
        crate::analyzer::semantic::SemanticOutcome::Unknown {
            partial: Some(Arc::clone(&exact_artifact)),
            work: exact_outcome.work(),
        },
        Some(&cancellation),
    );
    assert!(
        !Arc::ptr_eq(&exact_state, &unknown_state),
        "outcome quality remains part of cached completeness identity"
    );
    assert!(
        !unknown_state
            .completeness
            .covers(FlowStateAxis::BindingEvents),
        "an Unknown outcome cannot reuse Complete flow state"
    );

    let (exact_derivation, procedure, root, aliases) = exact_state
        .procedures
        .iter()
        .find_map(|derivation| {
            let procedure = exact_artifact.procedure_handle(derivation.procedure)?;
            derivation
                .events
                .iter()
                .filter(|event| event.event_class == StateEventClass::Establish)
                .find_map(|event| {
                    let aliases =
                        derivation.exact_local_value_alias_closure(&procedure, &[event.event]);
                    let reads_info = aliases.reads.iter().filter(|read| {
                        let site = &derivation.event(**read).site.range;
                        source.get(site.start_byte..site.end_byte) == Some("info")
                    });
                    (reads_info.count() == 1)
                        .then(|| (derivation, procedure.clone(), event.event, aliases))
                })
        })
        .expect("the os.Stat info result has one structured read");
    assert!(!aliases.proof_open);
    assert_eq!(aliases.reads.len(), 1);

    let scoped_state = flow_cache.for_materialized_procedure(
        &exact_workspace,
        &file,
        exact_outcome.clone(),
        &procedure,
        Some(&cancellation),
    );
    let [scoped_derivation] = scoped_state.procedures.as_slice() else {
        panic!("one procedure-scoped derivation is cached: {scoped_state:#?}");
    };
    assert_eq!(scoped_derivation.procedure, procedure.id());
    assert_eq!(scoped_derivation.events, exact_derivation.events);
    assert_eq!(scoped_derivation.relations, exact_derivation.relations);
    assert!(
        exact_state.procedures.len() > scoped_state.procedures.len(),
        "the full-file and procedure scopes must remain distinct"
    );
    assert!(
        !Arc::ptr_eq(&exact_state, &scoped_state),
        "the procedure cache entry must not reuse a full-file derivation"
    );
    let scoped_hit = flow_cache.for_materialized_procedure(
        &exact_workspace,
        &file,
        exact_outcome.clone(),
        &procedure,
        Some(&cancellation),
    );
    assert!(
        Arc::ptr_eq(&scoped_state, &scoped_hit),
        "the same procedure scope and artifact allocation reuse state"
    );

    let mut foreign_budget = SemanticBudget::default();
    let foreign_outcome = first_workspace
        .materialize_program_semantics(
            &file,
            &mut SemanticRequest::new(&mut foreign_budget, &cancellation),
        )
        .expect("foreign Go artifact materialization");
    let foreign_procedure = foreign_outcome
        .available_value()
        .expect("foreign Go artifact remains available")
        .procedure_handle(procedure.id())
        .expect("same durable procedure exists in the foreign allocation");
    assert_eq!(exact_artifact.key(), foreign_procedure.artifact().key());
    assert!(!Arc::ptr_eq(&exact_artifact, foreign_procedure.artifact()));
    let rebound = flow_cache.for_materialized_procedure(
        &exact_workspace,
        &file,
        exact_outcome.clone(),
        &foreign_procedure,
        Some(&cancellation),
    );
    assert!(!Arc::ptr_eq(&rebound, &scoped_state));
    let [rebound_derivation] = rebound.procedures.as_slice() else {
        panic!("the reloaded allocation has one derivation: {rebound:#?}");
    };
    let rebound_aliases =
        rebound_derivation.exact_local_value_alias_closure(&foreign_procedure, &[root]);
    assert!(!rebound_aliases.proof_open);
    assert_eq!(rebound_aliases.reads, aliases.reads);
    let rebound_hit = flow_cache.for_materialized_procedure(
        &exact_workspace,
        &file,
        exact_outcome,
        &foreign_procedure,
        Some(&cancellation),
    );
    assert!(Arc::ptr_eq(&rebound, &rebound_hit));

    let stale_derivation = stale_state
        .procedures
        .iter()
        .find(|candidate| candidate.procedure == exact_derivation.procedure)
        .expect("both allocations lower the same procedure");
    let root_site = &exact_derivation.event(root).site;
    let stale_root = stale_derivation
        .events
        .iter()
        .find(|event| {
            event.event_class == StateEventClass::Establish && event.site.range == root_site.range
        })
        .expect("both allocations lower the same result establishment");
    let stale_aliases =
        stale_derivation.exact_local_value_alias_closure(&procedure, &[stale_root.event]);
    assert!(
        stale_aliases.proof_open,
        "a same-key derivation from another allocation cannot validate exact handles"
    );
}

fn execute_conditional_result_contract_fixture(source: &str) -> CodeQueryResult {
    execute_conditional_result_contract_files(&[("main.go", source)])
}

fn execute_conditional_result_contract_files(files: &[(&str, &str)]) -> CodeQueryResult {
    execute_conditional_result_contract_files_with_operation(files, "result_contract_uses")
}

fn execute_conditional_result_contract_files_with_operation(
    files: &[(&str, &str)],
    operation: &str,
) -> CodeQueryResult {
    execute_conditional_result_contract_files_with_cancellation(files, operation, None)
}

fn execute_conditional_result_contract_files_with_cancellation(
    files: &[(&str, &str)],
    operation: &str,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResult {
    let mut project = InlineTestProject::with_language(Language::Go);
    for (path, source) in files {
        project = project.file(*path, *source);
    }
    let project = project.build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let pack_source = br#"{
        "schema_version": 2,
        "pack_id": "test.rql.go-conditional-result-contract",
        "version": "1.0.0",
        "producer": { "name": "bifrost-rql-test", "version": "1.0.0" },
        "language": "go",
        "ecosystem": "go",
        "compatibility": { "bifrost": ">=0.10.5, <1.0.0", "toolchains": [] },
        "provenance": {
            "source": "test:rql-conditional-result-contract",
            "revision": "reviewed"
        },
        "license": "Apache-2.0",
        "completeness": "complete",
        "safety": { "generated_code_only": false, "review_required": false },
        "shards": [{
            "id": "go.conditional-result-contract",
            "activation": [{}],
            "payload": {
                "kind": "procedure_summaries",
                "summaries": [
                    {
                        "id": "os.open",
                        "target": {
                            "path": "src/os/file.go",
                            "symbol": "os.Open(name string)",
                            "has_receiver": false,
                            "parameter_count": 1
                        },
                        "completeness": "complete",
                        "normal_result_count": 2,
                        "transfers": [],
                        "effects": [],
                        "result_contracts": [{
                            "result_ordinal": 0,
                            "condition_result_ordinal": 1,
                            "predicate": "null",
                            "result_success_predicate": "non_null",
                            "member_contracts": [
                                {
                                    "member": "Name",
                                    "parameter_count": 0,
                                    "completeness": "complete",
                                    "preconditions": [{
                                        "input": { "kind": "receiver" },
                                        "predicate": "non_null"
                                    }],
                                    "declared_effects": []
                                },
                                {
                                    "member": "Use",
                                    "parameter_count": 1,
                                    "completeness": "complete",
                                    "preconditions": [{
                                        "input": { "kind": "receiver" },
                                        "predicate": "non_null"
                                    }],
                                    "declared_effects": []
                                },
                                {
                                    "member": "UseTwo",
                                    "parameter_count": 2,
                                    "completeness": "complete",
                                    "preconditions": [{
                                        "input": { "kind": "receiver" },
                                        "predicate": "non_null"
                                    }],
                                    "declared_effects": []
                                }
                            ]
                        }]
                    },
                    {
                        "id": "errors.is",
                        "target": {
                            "path": "src/errors/wrap.go",
                            "symbol": "errors.Is(err, target error)",
                            "has_receiver": false,
                            "parameter_count": 2
                        },
                        "completeness": "complete",
                        "normal_result_count": 1,
                        "transfers": [],
                        "effects": [],
                        "conditional_result_refinements": [{
                            "result_ordinal": 0,
                            "outcome": false,
                            "parameter_ordinal": 0,
                            "predicate": "null",
                            "proof_effect": "does_not_establish"
                        }]
                    },
                    {
                        "id": "errors.as",
                        "target": {
                            "path": "src/errors/wrap.go",
                            "symbol": "errors.As(err error, target any)",
                            "has_receiver": false,
                            "parameter_count": 2
                        },
                        "completeness": "complete",
                        "normal_result_count": 1,
                        "transfers": [],
                        "effects": [],
                        "conditional_indirect_writes": [{
                            "result_ordinal": 0,
                            "outcome": true,
                            "parameter_ordinal": 1,
                            "target": "pointee"
                        }]
                    },
                    {
                        "id": "os-exec.exit-error-exit-code",
                        "target": {
                            "path": "src/os/exec/exec.go",
                            "symbol": "os/exec.ExitError.ExitCode()",
                            "has_receiver": true,
                            "parameter_count": 0
                        },
                        "completeness": "complete",
                        "normal_result_count": 1,
                        "transfers": [],
                        "effects": [],
                        "preconditions": [{
                            "input": { "kind": "receiver" },
                            "predicate": "non_null"
                        }]
                    },
                    {
                        "id": "require.no-error",
                        "target": {
                            "path": "require/require.go",
                            "symbol": "github.com/stretchr/testify/require.NoError(t TestingT, err error, msgAndArgs ...interface{})",
                            "has_receiver": false,
                            "variadic": true,
                            "parameter_count": 3
                        },
                        "completeness": "complete",
                        "transfers": [],
                        "effects": [],
                        "normal_return_refinements": [{
                            "parameter_ordinal": 1,
                            "predicate": "null"
                        }]
                    },
                    {
                        "id": "assert.no-error",
                        "target": {
                            "path": "assert/assertions.go",
                            "symbol": "github.com/stretchr/testify/assert.NoError(t TestingT, err error, msgAndArgs ...interface{})",
                            "has_receiver": false,
                            "variadic": true,
                            "parameter_count": 3
                        },
                        "completeness": "complete",
                        "normal_result_count": 1,
                        "transfers": [],
                        "effects": [],
                        "conditional_result_refinements": [
                            {
                                "result_ordinal": 0,
                                "outcome": true,
                                "parameter_ordinal": 1,
                                "predicate": "null",
                                "proof_effect": "establishes"
                            },
                            {
                                "result_ordinal": 0,
                                "outcome": false,
                                "parameter_ordinal": 1,
                                "predicate": "null",
                                "proof_effect": "does_not_establish"
                            }
                        ]
                    },
                    {
                        "id": "predicate.is-nil",
                        "target": {
                            "path": "predicate/predicate.go",
                            "symbol": "example.com/predicate.IsNil(value error)",
                            "has_receiver": false,
                            "parameter_count": 1
                        },
                        "completeness": "complete",
                        "normal_result_count": 1,
                        "transfers": [],
                        "effects": [],
                        "conditional_result_refinements": [{
                            "result_ordinal": 0,
                            "outcome": true,
                            "parameter_ordinal": 0,
                            "predicate": "null",
                            "proof_effect": "establishes"
                        }]
                    },
                    {
                        "id": "predicate.checked",
                        "target": {
                            "path": "predicate/predicate.go",
                            "symbol": "example.com/predicate.Checked(value error)",
                            "has_receiver": false,
                            "parameter_count": 1
                        },
                        "completeness": "complete",
                        "normal_result_count": 1,
                        "transfers": [],
                        "effects": [],
                        "normal_return_refinements": [{
                            "parameter_ordinal": 0,
                            "predicate": "null"
                        }]
                    },
                    {
                        "id": "consumer.require",
                        "target": {
                            "path": "consumer/consumer.go",
                            "symbol": "example.com/app/consumer.Require(label string, file *os.File)",
                            "has_receiver": false,
                            "parameter_count": 2
                        },
                        "completeness": "complete",
                        "transfers": [],
                        "effects": [],
                        "preconditions": [{
                            "input": { "kind": "parameter", "ordinal": 1 },
                            "predicate": "non_null"
                        }]
                    },
                    {
                        "id": "consumer.observe",
                        "target": {
                            "path": "consumer/consumer.go",
                            "symbol": "example.com/app/consumer.Observe(file *os.File)",
                            "has_receiver": false,
                            "parameter_count": 1
                        },
                        "completeness": "complete",
                        "transfers": [],
                        "effects": [],
                        "preconditions": []
                    },
                    {
                        "id": "os.file.consume",
                        "target": {
                            "path": "src/os/file.go",
                            "symbol": "os.File.Consume(file *os.File)",
                            "has_receiver": true,
                            "parameter_count": 1
                        },
                        "completeness": "complete",
                        "transfers": [],
                        "effects": [],
                        "preconditions": [{
                            "input": { "kind": "parameter", "ordinal": 0 },
                            "predicate": "non_null"
                        }]
                    },
                    {
                        "id": "consumer.require-many",
                        "target": {
                            "path": "consumer/consumer.go",
                            "symbol": "example.com/app/consumer.RequireMany(file *os.File, rest ...*os.File)",
                            "has_receiver": false,
                            "variadic": true,
                            "parameter_count": 2
                        },
                        "completeness": "complete",
                        "transfers": [],
                        "effects": [],
                        "preconditions": [{
                            "input": { "kind": "parameter", "ordinal": 0 },
                            "predicate": "non_null"
                        }]
                    }
                ]
            }
        }]
    }"#;
    let declaration_pack_source = br#"{
        "schema_version": 2,
        "pack_id": "test.rql.go-conditional-result-contract-declarations",
        "version": "1.0.0",
        "producer": { "name": "bifrost-rql-test", "version": "1.0.0" },
        "language": "go",
        "ecosystem": "go",
        "compatibility": { "bifrost": ">=0.10.5, <1.0.0", "toolchains": [] },
        "provenance": {
            "source": "test:rql-conditional-result-contract-declarations",
            "revision": "reviewed"
        },
        "license": "Apache-2.0",
        "completeness": "partial",
        "safety": { "generated_code_only": false, "review_required": false },
        "shards": [{
            "id": "go.conditional.declarations",
            "activation": [{}],
            "payload": {
                "kind": "declaration_facts",
                "types": [
                    {
                        "id": "type.c63a4fb7a5f3c55b371944a7bc438a3a8ed7e1810420d3fa514fdca43dd2135d",
                        "name": "os",
                        "type_kind": "module",
                        "visibility": "package",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": ["os"],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/os.go",
                            "symbol": "os"
                        }
                    },
                    {
                        "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                        "name": "os.File",
                        "type_kind": "struct",
                        "visibility": "public",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "underlying_type": {
                            "display": "struct{}",
                            "referenced_types": []
                        },
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": [],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/os.go",
                            "symbol": "os.File"
                        }
                    },
                    {
                        "id": "type.1eef3afbc23b6c534c6d054fc877197155006d5fdbdce518890a99d07a1f85d8",
                        "name": "errors",
                        "type_kind": "module",
                        "visibility": "package",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": ["errors"],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "errors/errors.go",
                            "symbol": "errors"
                        }
                    },
                    {
                        "id": "type.66dc4abf1c89685d48c53a4f98f69a160a61abbfad9f955c25a70a2bab3b79f8",
                        "name": "github.com/stretchr/testify/require",
                        "type_kind": "module",
                        "visibility": "package",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": ["require"],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "testify/require/require.go",
                            "symbol": "github.com/stretchr/testify/require"
                        }
                    },
                    {
                        "id": "type.test.rql.os-exec.module",
                        "name": "os/exec",
                        "type_kind": "module",
                        "visibility": "package",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": ["exec"],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/exec/exec.go",
                            "symbol": "os/exec"
                        }
                    },
                    {
                        "id": "type.test.rql.os-exec.exit-error",
                        "name": "os/exec.ExitError",
                        "type_kind": "struct",
                        "visibility": "public",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "underlying_type": {
                            "display": "struct{}",
                            "referenced_types": []
                        },
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": [],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/exec/exec.go",
                            "symbol": "os/exec.ExitError"
                        }
                    },
                    {
                        "id": "type.253e4ec2c267b0a4d8e7ffbcb21aa17d591dd6f2557d12e01e32ba70dbe923b9",
                        "name": "github.com/stretchr/testify/require.TestingT",
                        "type_kind": "interface",
                        "visibility": "public",
                        "is_abstract": true,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "underlying_type": {
                            "display": "interface{}",
                            "referenced_types": []
                        },
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": [],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "testify/require/require.go",
                            "symbol": "github.com/stretchr/testify/require.TestingT"
                        }
                    },
                    {
                        "id": "type.e7c2e010e38d28ef033ed9e87af4fc76e9606dc0ea77ccdfcf401bb586f3033b",
                        "name": "github.com/stretchr/testify/assert",
                        "type_kind": "module",
                        "visibility": "package",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": ["assert"],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "testify/assert/assertions.go",
                            "symbol": "github.com/stretchr/testify/assert"
                        }
                    },
                    {
                        "id": "type.a72411f16a9045f73eb852c72f53af4caada3eb3eeb9b350e4eef9665e913d08",
                        "name": "github.com/stretchr/testify/assert.TestingT",
                        "type_kind": "interface",
                        "visibility": "public",
                        "is_abstract": true,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "underlying_type": {
                            "display": "interface{}",
                            "referenced_types": []
                        },
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": [],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "testify/assert/assertions.go",
                            "symbol": "github.com/stretchr/testify/assert.TestingT"
                        }
                    },
                    {
                        "id": "type.test.rql.predicate.module",
                        "name": "example.com/predicate",
                        "type_kind": "module",
                        "visibility": "package",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": ["predicate"],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "predicate/predicate.go",
                            "symbol": "example.com/predicate"
                        }
                    },
                    {
                        "id": "type.test.rql.consumer.module",
                        "name": "example.com/app/consumer",
                        "type_kind": "module",
                        "visibility": "package",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": ["consumer"],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "consumer/consumer.go",
                            "symbol": "example.com/app/consumer"
                        }
                    }
                ],
                "members": [
                    {
                        "id": "member.e969c07a9215c885c075e9f2767d17d39f10922eb0ff1394d8222dd7dc40f38e",
                        "owner": "type.c63a4fb7a5f3c55b371944a7bc438a3a8ed7e1810420d3fa514fdca43dd2135d",
                        "name": "Open",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [{
                                "name": "name",
                                "type": {
                                    "kind": "named",
                                    "name": "string",
                                    "arguments": [],
                                    "nullable": false
                                },
                                "optional": false,
                                "variadic": false
                            }],
                            "returns": {
                                "kind": "tuple",
                                "elements": [
                                    {
                                        "kind": "pointer",
                                        "element": {
                                            "kind": "declared",
                                            "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                                            "arguments": [],
                                            "nullable": false
                                        }
                                    },
                                    {
                                        "kind": "named",
                                        "name": "error",
                                        "arguments": [],
                                        "nullable": false
                                    }
                                ]
                            }
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/os.go",
                            "symbol": "os.Open"
                        }
                    },
                    {
                        "id": "member.test.rql.os.file.name",
                        "owner": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                        "name": "Name",
                        "member_kind": "method",
                        "visibility": "public",
                        "is_static": false,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [],
                            "returns": {
                                "kind": "named",
                                "name": "string",
                                "arguments": [],
                                "nullable": false
                            }
                        },
                        "receiver": { "pointer": true },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/file.go",
                            "symbol": "os.File.Name"
                        }
                    },
                    {
                        "id": "member.test.rql.os.file.use",
                        "owner": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                        "name": "Use",
                        "member_kind": "method",
                        "visibility": "public",
                        "is_static": false,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [{
                                "name": "value",
                                "type": {
                                    "kind": "named",
                                    "name": "string",
                                    "arguments": [],
                                    "nullable": false
                                },
                                "optional": false,
                                "variadic": false
                            }]
                        },
                        "receiver": { "pointer": true },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/file.go",
                            "symbol": "os.File.Use"
                        }
                    },
                    {
                        "id": "member.test.rql.os.file.use_two",
                        "owner": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                        "name": "UseTwo",
                        "member_kind": "method",
                        "visibility": "public",
                        "is_static": false,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [
                                {
                                    "name": "first",
                                    "type": {
                                        "kind": "named",
                                        "name": "string",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                },
                                {
                                    "name": "second",
                                    "type": {
                                        "kind": "named",
                                        "name": "string",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                }
                            ]
                        },
                        "receiver": { "pointer": true },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/file.go",
                            "symbol": "os.File.UseTwo"
                        }
                    },
                    {
                        "id": "member.test.rql.os.file.consume",
                        "owner": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                        "name": "Consume",
                        "member_kind": "method",
                        "visibility": "public",
                        "is_static": false,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [{
                                "name": "file",
                                "type": {
                                    "kind": "pointer",
                                    "element": {
                                        "kind": "declared",
                                        "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                                        "arguments": [],
                                        "nullable": false
                                    }
                                },
                                "optional": false,
                                "variadic": false
                            }]
                        },
                        "receiver": { "pointer": true },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/file.go",
                            "symbol": "os.File.Consume"
                        }
                    },
                    {
                        "id": "member.f5464663c23ef077afc3ec4cc51c586c1df1ca48fbf68482840875b617208e4b",
                        "owner": "type.1eef3afbc23b6c534c6d054fc877197155006d5fdbdce518890a99d07a1f85d8",
                        "name": "Is",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [
                                {
                                    "name": "err",
                                    "type": {
                                        "kind": "named",
                                        "name": "error",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                },
                                {
                                    "name": "target",
                                    "type": {
                                        "kind": "named",
                                        "name": "error",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                }
                            ],
                            "returns": {
                                "kind": "named",
                                "name": "bool",
                                "arguments": [],
                                "nullable": false
                            }
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "errors/errors.go",
                            "symbol": "errors.Is"
                        }
                    },
                    {
                        "id": "member.9fd565756088ca91d69be236b28ee436db05c9fa5b505d121a26fcf7d151992d",
                        "owner": "type.1eef3afbc23b6c534c6d054fc877197155006d5fdbdce518890a99d07a1f85d8",
                        "name": "As",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [
                                {
                                    "name": "err",
                                    "type": {
                                        "kind": "named",
                                        "name": "error",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                },
                                {
                                    "name": "target",
                                    "type": {
                                        "kind": "named",
                                        "name": "any",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                }
                            ],
                            "returns": {
                                "kind": "named",
                                "name": "bool",
                                "arguments": [],
                                "nullable": false
                            }
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "errors/errors.go",
                            "symbol": "errors.As"
                        }
                    },
                    {
                        "id": "member.3de3ee8d4154a940e5cf65b19f308ef5e6ba51eb72c419b7fc1294389ba3bdfb",
                        "owner": "type.66dc4abf1c89685d48c53a4f98f69a160a61abbfad9f955c25a70a2bab3b79f8",
                        "name": "NoError",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [
                                {
                                    "name": "t",
                                    "type": {
                                        "kind": "declared",
                                        "id": "type.253e4ec2c267b0a4d8e7ffbcb21aa17d591dd6f2557d12e01e32ba70dbe923b9",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                },
                                {
                                    "name": "err",
                                    "type": {
                                        "kind": "named",
                                        "name": "error",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                },
                                {
                                    "name": "msgAndArgs",
                                    "type": {
                                        "kind": "named",
                                        "name": "interface{}",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": true
                                }
                            ]
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "testify/require/require.go",
                            "symbol": "github.com/stretchr/testify/require.NoError"
                        }
                    },
                    {
                        "id": "member.test.rql.os-exec.exit-error.exit-code",
                        "owner": "type.test.rql.os-exec.exit-error",
                        "name": "ExitCode",
                        "member_kind": "method",
                        "visibility": "public",
                        "is_static": false,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [],
                            "returns": {
                                "kind": "named",
                                "name": "int",
                                "arguments": [],
                                "nullable": false
                            }
                        },
                        "receiver": { "pointer": true },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/exec/exec.go",
                            "symbol": "os/exec.ExitError.ExitCode"
                        }
                    },
                    {
                        "id": "member.a122fd9a4bbd575d30d356130a13f0d70da5f107d578c96a97c583983c397b3f",
                        "owner": "type.e7c2e010e38d28ef033ed9e87af4fc76e9606dc0ea77ccdfcf401bb586f3033b",
                        "name": "NoError",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [
                                {
                                    "name": "t",
                                    "type": {
                                        "kind": "declared",
                                        "id": "type.a72411f16a9045f73eb852c72f53af4caada3eb3eeb9b350e4eef9665e913d08",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                },
                                {
                                    "name": "err",
                                    "type": {
                                        "kind": "named",
                                        "name": "error",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                },
                                {
                                    "name": "msgAndArgs",
                                    "type": {
                                        "kind": "named",
                                        "name": "interface{}",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": true
                                }
                            ],
                            "returns": {
                                "kind": "named",
                                "name": "bool",
                                "arguments": [],
                                "nullable": false
                            }
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "testify/assert/assertions.go",
                            "symbol": "github.com/stretchr/testify/assert.NoError"
                        }
                    },
                    {
                        "id": "member.test.rql.predicate.is_nil",
                        "owner": "type.test.rql.predicate.module",
                        "name": "IsNil",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [{
                                "name": "value",
                                "type": {
                                    "kind": "named",
                                    "name": "error",
                                    "arguments": [],
                                    "nullable": false
                                },
                                "optional": false,
                                "variadic": false
                            }],
                            "returns": {
                                "kind": "named",
                                "name": "bool",
                                "arguments": [],
                                "nullable": false
                            }
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "predicate/predicate.go",
                            "symbol": "example.com/predicate.IsNil"
                        }
                    },
                    {
                        "id": "member.test.rql.predicate.checked",
                        "owner": "type.test.rql.predicate.module",
                        "name": "Checked",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [{
                                "name": "value",
                                "type": {
                                    "kind": "named",
                                    "name": "error",
                                    "arguments": [],
                                    "nullable": false
                                },
                                "optional": false,
                                "variadic": false
                            }],
                            "returns": {
                                "kind": "named",
                                "name": "string",
                                "arguments": [],
                                "nullable": false
                            }
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "predicate/predicate.go",
                            "symbol": "example.com/predicate.Checked"
                        }
                    },
                    {
                        "id": "member.test.rql.consumer.require",
                        "owner": "type.test.rql.consumer.module",
                        "name": "Require",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [
                                {
                                    "name": "label",
                                    "type": {
                                        "kind": "named",
                                        "name": "string",
                                        "arguments": [],
                                        "nullable": false
                                    },
                                    "optional": false,
                                    "variadic": false
                                },
                                {
                                    "name": "file",
                                    "type": {
                                        "kind": "pointer",
                                        "element": {
                                            "kind": "declared",
                                            "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                                            "arguments": [],
                                            "nullable": false
                                        }
                                    },
                                    "optional": false,
                                    "variadic": false
                                }
                            ]
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "consumer/consumer.go",
                            "symbol": "example.com/app/consumer.Require"
                        }
                    },
                    {
                        "id": "member.test.rql.consumer.observe",
                        "owner": "type.test.rql.consumer.module",
                        "name": "Observe",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [{
                                "name": "file",
                                "type": {
                                    "kind": "pointer",
                                    "element": {
                                        "kind": "declared",
                                        "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                                        "arguments": [],
                                        "nullable": false
                                    }
                                },
                                "optional": false,
                                "variadic": false
                            }]
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "consumer/consumer.go",
                            "symbol": "example.com/app/consumer.Observe"
                        }
                    },
                    {
                        "id": "member.test.rql.consumer.unreviewed",
                        "owner": "type.test.rql.consumer.module",
                        "name": "Unreviewed",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [{
                                "name": "file",
                                "type": {
                                    "kind": "pointer",
                                    "element": {
                                        "kind": "declared",
                                        "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                                        "arguments": [],
                                        "nullable": false
                                    }
                                },
                                "optional": false,
                                "variadic": false
                            }]
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "consumer/consumer.go",
                            "symbol": "example.com/app/consumer.Unreviewed"
                        }
                    },
                    {
                        "id": "member.test.rql.consumer.require_many",
                        "owner": "type.test.rql.consumer.module",
                        "name": "RequireMany",
                        "member_kind": "function",
                        "visibility": "public",
                        "is_static": true,
                        "is_abstract": false,
                        "is_virtual": false,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [
                                {
                                    "name": "file",
                                    "type": {
                                        "kind": "pointer",
                                        "element": {
                                            "kind": "declared",
                                            "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                                            "arguments": [],
                                            "nullable": false
                                        }
                                    },
                                    "optional": false,
                                    "variadic": false
                                },
                                {
                                    "name": "rest",
                                    "type": {
                                        "kind": "pointer",
                                        "element": {
                                            "kind": "declared",
                                            "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                                            "arguments": [],
                                            "nullable": false
                                        }
                                    },
                                    "optional": false,
                                    "variadic": true
                                }
                            ]
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "consumer/consumer.go",
                            "symbol": "example.com/app/consumer.RequireMany"
                        }
                    }
                ]
            }
        }]
    }"#;
    let pack = compile_source(SourceFormat::Json, pack_source, &CompilerOptions::default())
        .unwrap_or_else(|diagnostics| {
            panic!("conditional result-contract pack failed: {diagnostics:#?}")
        });
    let declaration_pack = compile_source(
        SourceFormat::Json,
        declaration_pack_source,
        &CompilerOptions::default(),
    )
    .unwrap_or_else(|diagnostics| panic!("conditional declaration pack failed: {diagnostics:#?}"));
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
        .expect("ephemeral semantic-pack catalog");
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:rql-conditional-result-contract".to_owned(),
            },
        )
        .expect("register conditional result-contract pack");
    catalog
        .register_session_pack(
            &declaration_pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:rql-conditional-result-contract-declarations".to_owned(),
            },
        )
        .expect("register exact conditional-result declarations");
    let activation = acquire_active_semantic_models(
        workspace.analyzer(),
        &catalog,
        None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version"),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                language: "go".to_owned(),
                ecosystem: "go".to_owned(),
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
        },
        &CancellationToken::default(),
    );
    assert!(
        matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
        "test conditional result-contract pack activates: {activation:#?}"
    );

    let query = CodeQuery::from_json(&if operation == "nilness_operations" {
        json!({
            "languages": ["go"],
            "match": { "kind": "function", "name": "exitCode" },
            "steps": [
                { "op": "procedure_of" },
                { "op": operation }
            ],
            "result_detail": "full"
        })
    } else {
        json!({
            "languages": ["go"],
            "match": { "kind": "call", "callee": { "name": "Open" } },
            "steps": [
                { "op": "call_shape" },
                { "op": "call_result_contracts" },
                { "op": operation }
            ],
            "result_detail": "full"
        })
    })
    .expect("conditional result-contract use query");
    let flow_state = brokk_bifrost_flow::FlowWorkspaceState::new();
    let Some(cancellation) = cancellation else {
        return execute_workspace(&workspace, &flow_state, &query);
    };
    match execute_workspace_request_with_cancellation(
        &workspace,
        &flow_state,
        &query,
        CodeQueryExecutionLimits::default(),
        cancellation,
    ) {
        CodeQueryResponse::Results(result) => result,
        other => panic!("results mode returns results: {other:?}"),
    }
}

fn call_result_contract_value(value: &CodeQueryResultValue) -> &CodeQueryCallResultContract {
    let CodeQueryResultValue::CallResultContract { value } = value else {
        panic!("result-contract wrapper returns its typed row: {value:#?}")
    };
    value
}

fn open_unknown_result_contract(result: &CodeQueryResult) -> &CodeQueryCallResultContract {
    assert!(
        matches!(
            result.completion(),
            CodeQueryCompletion::Incomplete { ref codes }
                if codes.contains(&CodeQueryDiagnosticCode::ResultContractDerivationIncomplete)
        ),
        "{result:#?}"
    );
    let [item] = result.results.as_slice() else {
        panic!("one projected result contract: {result:#?}")
    };
    let value = call_result_contract_value(&item.value);
    assert_eq!(value.coverage, "exhaustive", "{value:#?}");
    assert_eq!(value.result_use_count, Some(1), "{value:#?}");
    assert_eq!(value.unguarded_result_use_count, None, "{value:#?}");
    assert_eq!(value.use_validation, Some("unknown"), "{value:#?}");
    assert_eq!(value.use_validation_coverage, Some("open"), "{value:#?}");
    value
}

fn assert_single_open_unknown_result_contract(result: &CodeQueryResult) {
    let value = open_unknown_result_contract(result);
    assert_eq!(value.success_guard_count, 0, "{value:#?}");
}

fn assert_single_guarded_open_unknown_result_contract(result: &CodeQueryResult) {
    let value = open_unknown_result_contract(result);
    assert_eq!(value.success_guard_count, 1, "{value:#?}");
    assert_eq!(
        value.success_guard_coverage,
        Some(EffectCoverage::Exhaustive),
        "{value:#?}"
    );
    assert_eq!(value.success_guard_edges.len(), 1, "{value:#?}");
    assert_eq!(value.possible_success_guard_edges.len(), 1, "{value:#?}");
}

fn assert_single_exhaustive_violated_result_contract(result: &CodeQueryResult) {
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let [item] = result.results.as_slice() else {
        panic!("one projected result contract: {result:#?}")
    };
    let value = call_result_contract_value(&item.value);
    assert_eq!(value.coverage, "exhaustive", "{value:#?}");
    assert_eq!(value.result_use_count, Some(1), "{value:#?}");
    assert_eq!(value.success_guard_count, 0, "{value:#?}");
    assert_eq!(
        value.success_guard_coverage,
        Some(EffectCoverage::Exhaustive),
        "{value:#?}"
    );
    assert!(value.success_guard_edges.is_empty(), "{value:#?}");
    assert!(value.possible_success_guard_edges.is_empty(), "{value:#?}");
    assert_eq!(value.unguarded_result_use_count, Some(1), "{value:#?}");
    assert_eq!(value.use_validation, Some("violated"), "{value:#?}");
    assert_eq!(
        value.use_validation_coverage,
        Some("exhaustive"),
        "{value:#?}"
    );
}

fn assert_single_exhaustive_satisfied_result_contract(result: &CodeQueryResult) {
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let [item] = result.results.as_slice() else {
        panic!("one projected result contract: {result:#?}")
    };
    let value = call_result_contract_value(&item.value);
    assert_eq!(value.coverage, "exhaustive", "{value:#?}");
    assert_eq!(value.result_use_count, Some(1), "{value:#?}");
    assert_eq!(value.success_guard_count, 0, "{value:#?}");
    assert_eq!(value.unguarded_result_use_count, Some(0), "{value:#?}");
    assert_eq!(value.use_validation, Some("satisfied"), "{value:#?}");
    assert_eq!(
        value.use_validation_coverage,
        Some("exhaustive"),
        "{value:#?}"
    );
}

fn assert_open_unknown_result_contract_uses(
    result: &CodeQueryResult,
    expected_use_counts: &[usize],
) {
    assert!(
        matches!(
            result.completion(),
            CodeQueryCompletion::Incomplete { ref codes }
                if codes.contains(&CodeQueryDiagnosticCode::ResultContractDerivationIncomplete)
        ),
        "{result:#?}"
    );
    assert_eq!(
        result.results.len(),
        expected_use_counts.len(),
        "{result:#?}"
    );
    for (item, expected_use_count) in result.results.iter().zip(expected_use_counts) {
        let value = call_result_contract_value(&item.value);
        assert_eq!(value.coverage, "exhaustive", "{value:#?}");
        assert_eq!(
            value.result_use_count,
            Some(*expected_use_count),
            "{value:#?}"
        );
        assert_eq!(value.success_guard_count, 0, "{value:#?}");
        assert_eq!(value.unguarded_result_use_count, None, "{value:#?}");
        assert_eq!(value.use_validation, Some("unknown"), "{value:#?}");
        assert_eq!(value.use_validation_coverage, Some("open"), "{value:#?}");
    }
}

#[test]
#[hardwon("#7379+#17915: pointer stores were missed and increments counted the same access twice")]
fn go_nilness_selects_pointer_stores_with_exact_and_unknown_facts() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "main.go",
            r#"package main
type holder struct{ p *int; a *nested }
type nested struct{ b int }
func ptrInc() { var c *int; (*c)++ }
func ptrDec() { var c *int; (*c)-- }
func fieldInc() { var c *counter; c.n++ }
func fieldDec() { var c *counter; c.n-- }
func ptrChain() { var c *holder; (*c.p)++ }
func fieldChain() { var s *holder; s.a.b++ }
func explicitAssignment() { var c *int; *c = *c + 1 }
func indexedField(a []*counter, i int) { a[i].n++ }
func nilStore(r *int) { var c *int; *c = *r }
func allocatedStore(r *int) { c := new(int); *c = *r }
func unknownStore(c *int, r *int) { *c = *r }
func nilReadModifyWrite() { var c *int; *c += 1 }
func parenthesizedRead() int { var c *int; return *(c) }
func parenthesizedStore() { var c *int; *(c) = 1 }
type counter struct{ n int }
func nilFieldReadModifyWrite() { var c *counter; c.n += 1 }
type callbackHolder struct{ callback func() }
func functionField(c *callbackHolder, p *int) { c.callback(); _ = *p }
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (name, expected_count, expected_fact, expected_proof, expected_coverage) in [
        ("ptrInc", 1, "nil", "exact", "exhaustive"),
        ("ptrDec", 1, "nil", "exact", "exhaustive"),
        ("fieldInc", 1, "nil", "exact", "exhaustive"),
        ("fieldDec", 1, "nil", "exact", "exhaustive"),
        ("ptrChain", 2, "nil", "exact", "exhaustive"),
        ("fieldChain", 2, "nil", "exact", "exhaustive"),
        ("explicitAssignment", 2, "nil", "exact", "exhaustive"),
        ("indexedField", 1, "unknown", "unknown", "open"),
        ("nilStore", 2, "nil", "exact", "exhaustive"),
        ("allocatedStore", 2, "non_nil", "exact", "exhaustive"),
        ("unknownStore", 2, "unknown", "unknown", "open"),
        ("nilReadModifyWrite", 1, "nil", "exact", "exhaustive"),
        ("parenthesizedRead", 1, "nil", "exact", "exhaustive"),
        ("parenthesizedStore", 1, "nil", "exact", "exhaustive"),
        ("nilFieldReadModifyWrite", 1, "nil", "exact", "exhaustive"),
        ("functionField", 1, "unknown", "unknown", "open"),
    ] {
        let query = CodeQuery::from_json(&json!({
            "languages": ["go"],
            "match": { "kind": "function", "name": name },
            "steps": [{ "op": "procedure_of" }, { "op": "nilness_operations" }],
            "result_detail": "full"
        }))
        .expect("Go nilness query");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{result:#?}"
        );
        let operations = result
            .results
            .iter()
            .map(|item| {
                let CodeQueryResultValue::NilnessOperation { value } = &item.value else {
                    panic!("expected nilness operation: {item:#?}");
                };
                value
            })
            .collect::<Vec<_>>();
        assert_eq!(operations.len(), expected_count, "{name}: {result:#?}");
        assert!(
            operations.iter().any(|value| value.fact == expected_fact
                && value.proof == expected_proof
                && value.coverage == expected_coverage),
            "{name}: {result:#?}"
        );
    }
}

#[test]
#[hardwon("#21582: cancellation inside nilness operations must stop before returning partial rows")]
fn nilness_operations_cancelled_in_pipeline_is_incomplete() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "main.go",
            "package main\nfunc dereference(p *int) int { return *p }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["go"], "match": {"kind": "function", "name": "dereference"},
        "steps": [{"op": "procedure_of"}, {"op": "nilness_operations"}]
    }))
    .unwrap();
    let live = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        !live.results.is_empty(),
        "the nilness producer must run: {live:#?}"
    );
    struct CancelNilnessGuard;
    impl Drop for CancelNilnessGuard {
        fn drop(&mut self) {
            effects::CANCEL_NILNESS_FOR_TEST.with(|slot| *slot.borrow_mut() = None);
        }
    }
    let cancellation = CancellationToken::new();
    let _guard = CancelNilnessGuard;
    effects::CANCEL_NILNESS_FOR_TEST.with(|slot| *slot.borrow_mut() = Some(cancellation.clone()));
    let stopped = execute_workspace_request_with_cancellation(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
        CodeQueryExecutionLimits::default(),
        &cancellation,
    );
    effects::CANCEL_NILNESS_FOR_TEST
        .with(|slot| assert!(slot.borrow().is_none(), "nilness producer was not entered"));
    let stopped = stopped.result().expect("results mode");
    assert_eq!(
        stopped.completion(),
        CodeQueryCompletion::Cancelled,
        "{stopped:#?}"
    );
}

#[test]
#[hardwon("#21582: wide nilness scans kept running after cancellation")]
fn nilness_wide_discovery_and_rows_stop_without_partial_results() {
    let source = format!(
        "package main\nfunc many(p *int) {{\n{}\n}}\n",
        "_ = *p\n".repeat(600)
    );
    let project = InlineTestProject::with_language(Language::Go)
        .file("main.go", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["go"], "match": {"kind": "function", "name": "many"},
        "steps": [{"op": "procedure_of"}, {"op": "nilness_operations"}], "limit": 2000
    }))
    .unwrap();
    let live = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        live.results.len() > 512,
        "wide producer must emit rows: {}",
        live.results.len()
    );
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            effects::CANCEL_NILNESS_STAGE_FOR_TEST.with(|slot| *slot.borrow_mut() = None);
        }
    }
    for stage in ["discovery", "rows"] {
        let cancellation = CancellationToken::new();
        let _reset = Reset;
        effects::CANCEL_NILNESS_STAGE_FOR_TEST
            .with(|slot| *slot.borrow_mut() = Some((stage, 300, cancellation.clone())));
        let stopped = execute_workspace_request_with_cancellation(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
            CodeQueryExecutionLimits::default(),
            &cancellation,
        );
        effects::CANCEL_NILNESS_STAGE_FOR_TEST
            .with(|slot| assert!(slot.borrow().is_none(), "stage {stage} was not reached"));
        let stopped = stopped.result().expect("results mode");
        assert_eq!(
            stopped.completion(),
            CodeQueryCompletion::Cancelled,
            "{stage}: {stopped:#?}"
        );
        assert!(stopped.results.is_empty(), "{stage} returned partial rows");
    }
}

#[test]
fn go_nilness_keeps_unconstrained_pointer_parameters_open() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "main.go",
            "package main\nfunc dereference(pointer *int) int { return *pointer }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["go"],
        "match": { "kind": "function", "name": "dereference" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "nilness_operations" }
        ],
        "result_detail": "full"
    }))
    .expect("Go nilness query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let [item] = result.results.as_slice() else {
        panic!(
            "one pointer dereference is reported: {}",
            result.render_text()
        );
    };
    let CodeQueryResultValue::NilnessOperation { value } = &item.value else {
        panic!("the query reports a nilness operation: {item:#?}");
    };
    assert_eq!(value.fact, "unknown");
    assert_eq!(value.proof, "unknown");
    assert_eq!(value.coverage, "open");
    assert_eq!(value.reason, Some("scalar_fact_unknown"));
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn go_exact_assignment_converted_result_and_condition_bindings_are_proven() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import "os"

func reusedCondition(path string) string {
    var err error
    file, err := os.Open(path)
    if err != nil { return "" }
    return file.Name()
}

func reusedResultAndCondition(path string) string {
    var file *os.File
    var err error
    file, err = os.Open(path)
    if err != nil { return "" }
    return file.Name()
}
"#,
    );

    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 2, "{result:#?}");
    for item in &result.results {
        let CodeQueryResultValue::CallResultContract { value } = &item.value else {
            panic!("result-contract wrapper returns its typed row: {item:#?}")
        };
        assert_eq!(value.coverage, "exhaustive", "{value:#?}");
        assert_eq!(value.result_use_count, Some(1), "{value:#?}");
        assert_eq!(value.success_guard_count, 1, "{value:#?}");
        assert_eq!(value.unguarded_result_use_count, Some(0), "{value:#?}");
        assert_eq!(value.use_validation, Some("satisfied"), "{value:#?}");
        assert_eq!(
            value.use_validation_coverage,
            Some("exhaustive"),
            "{value:#?}"
        );
        assert_eq!(
            value.success_guard_coverage,
            Some(EffectCoverage::Exhaustive),
            "{value:#?}"
        );
        assert_eq!(value.success_guard_edges.len(), 1, "{value:#?}");
        assert_eq!(value.possible_success_guard_edges.len(), 1, "{value:#?}");
    }
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "3ac44dca99bb: converted field and index assignments must not fabricate direct result proofs"
)]
fn go_assignment_converted_field_and_index_results_stay_open() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import "os"

type holder struct { file *os.File }

func storeField(target *holder, path string) string {
    target.file, _ = os.Open(path)
    return target.file.Name()
}

func storeIndex(target []*os.File, path string) {
    target[0], _ = os.Open(path)
}
"#,
    );

    assert_open_unknown_result_contract_uses(&result, &[1, 0]);
    for item in &result.results {
        let CodeQueryResultValue::CallResultContract { value } = &item.value else {
            panic!("result-contract wrapper returns its typed row: {item:#?}")
        };
        assert_eq!(
            value.success_guard_coverage,
            Some(EffectCoverage::Open),
            "the converted memory result can hide an unpositioned success guard: {value:#?}"
        );
        assert!(value.success_guard_edges.is_empty(), "{value:#?}");
        assert!(
            value.possible_success_guard_edges.is_empty(),
            "this fixture has no positioned null comparison to retain: {value:#?}"
        );
    }
}

#[test]
fn go_assertion_payload_workspace_proof_requires_current_source_and_budget() {
    use crate::analyzer::semantic::{SemanticOutcome, TransferKind, ValueTransfer};
    use brokk_bifrost_go_analysis::analyzer::workspace_reference_assertion_accepts_payload;

    for (asserted, expected) in [("*Cell", true), ("*Other", false)] {
        let source = format!(
            "package p\ntype Cell struct {{ n int }}\ntype Other struct {{ n int }}\nfunc f() {{ shared := &Cell{{}}; var boxed any = shared; _ = boxed.({asserted}); boxed = &Other{{}} }}\n"
        );
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("main.go");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Go artifact");
        let artifact = outcome.available_value().expect("available artifact");
        let mut payload = None;
        let mut assertion = None;
        for procedure in artifact.procedures() {
            let handle = artifact.procedure_handle(procedure.id()).unwrap();
            for event in procedure.points().iter().flat_map(|point| &point.events) {
                match event.effect {
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::ReferenceBoxing,
                        source,
                        ..
                    } if payload.is_none() => {
                        payload = handle.value_handle(source);
                    }
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::Transfer(ValueTransfer {
                                kind: TransferKind::Unboxing,
                                ..
                            }),
                        target,
                        ..
                    } => assertion = handle.value_handle(target),
                    _ => {}
                }
            }
        }
        let payload = payload.expect("boxed payload");
        let assertion = assertion.expect("mutable-interface assertion requires a query");
        let mut budget = SemanticBudget::default();
        let outcome = workspace_reference_assertion_accepts_payload(
            &workspace,
            &assertion,
            &payload,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
        assert!(
            matches!(outcome, SemanticOutcome::Complete { value, .. } if value == expected),
            "{outcome:?}"
        );
        assert_eq!(budget.used(), outcome.work(), "all query work is charged");
        assert_eq!(outcome.work().source_bytes, source.len());
        assert!(outcome.work().nested_entries > 0);

        let mut limits = SemanticBudget::default().limits();
        limits.source_bytes = 1;
        let mut bounded = SemanticBudget::new(limits).unwrap();
        assert!(matches!(
            workspace_reference_assertion_accepts_payload(
                &workspace,
                &assertion,
                &payload,
                &mut SemanticRequest::new(&mut bounded, &cancellation),
            )
            .unwrap(),
            SemanticOutcome::ExceededBudget { .. }
        ));
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        assert!(matches!(
            workspace_reference_assertion_accepts_payload(
                &workspace,
                &assertion,
                &payload,
                &mut SemanticRequest::new(&mut budget, &cancelled),
            )
            .unwrap(),
            SemanticOutcome::Cancelled { .. }
        ));

        file.write("package p\nfunc replacement() {}\n").unwrap();
        let changed_workspace = project.workspace_analyzer(AnalyzerConfig::default());
        assert!(
            workspace_reference_assertion_accepts_payload(
                &changed_workspace,
                &assertion,
                &payload,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .is_err(),
            "stale handles must not read the new source at old offsets"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "3ac44dca99bb: deferred captures must not be treated as direct assignment conversions"
)]
fn go_defer_capture_is_not_a_direct_assignment_conversion() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "main.go",
            r#"package main

import "os"

func deferred(path string) {
    file, _ := os.Open(path)
    defer file.Close()
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("main.go");
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let outcome = workspace
        .materialize_program_semantics(&file, &mut SemanticRequest::new(&mut budget, &cancellation))
        .expect("Go artifact materialization");
    let artifact = outcome
        .available_value()
        .expect("Go artifact remains available");
    let (procedure, defer_capture) = artifact
        .procedures()
        .iter()
        .find_map(|procedure| {
            procedure.points().iter().find_map(|point| {
                point.events.iter().find_map(|event| match &event.effect {
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source: _,
                        target,
                    } if procedure.value(*target).is_some_and(|value| {
                        matches!(
                            &value.kind,
                            SemanticValueKind::LanguageDefined(kind)
                                if kind.as_ref() == "go.defer_capture"
                        )
                    }) =>
                    {
                        Some((procedure, *target))
                    }
                    _ => None,
                })
            })
        })
        .expect("defer receiver capture has structured language-defined flow");

    assert!(
        !super::super::effects::is_go_assignment_conversion_target(procedure, defer_capture),
        "a defer capture must not be mistaken for a Go assignment conversion"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a6922f3a7094: preserve C assignment certainty across parenthesized and non-bare right sides"
)]
fn c_assignment_relations_support_parentheses_and_expression_exclusions() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "main.c",
            r#"void shapes(void) {
    int ordinary = 1;
    ordinary = ((ordinary));
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["cpp"],
        "match": { "kind": "function", "name": "shapes" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "assignment_relations" }
        ],
        "result_detail": "full"
    }))
    .expect("C assignment relation query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let rows = result
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::AssignmentRelation { value } = &item.value else {
                panic!("assignment relation row: {item:#?}");
            };
            (
                value.range.start_line,
                value.storage_kind,
                value.verdict,
                value.reason,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        [(3, "ordinary_local", "self_assignment", None)],
        "{result:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a6922f3a7094: bind a shadowed C assignment to the inner declaration identity"
)]
fn c_assignment_relations_resolve_nested_shadow_identity() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "main.c",
            r#"void shadows(void) {
    int shadow = 2;
    {
        int shadow = 3;
        shadow = shadow;
    }
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["cpp"],
        "match": { "kind": "function", "name": "shadows" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "assignment_relations" }
        ],
        "result_detail": "full"
    }))
    .expect("shadow query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let [item] = result.results.as_slice() else {
        panic!("one shadow assignment: {result:#?}");
    };
    let CodeQueryResultValue::AssignmentRelation { value } = &item.value else {
        panic!("assignment relation row: {item:#?}");
    };
    assert_eq!(value.storage_kind, "ordinary_local");
    assert_eq!(value.verdict, "self_assignment");
    assert_eq!(value.coverage, "exhaustive");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a6922f3a7094: keep compound and comma assignments out of bare-copy relations"
)]
fn c_assignment_relations_keep_compound_and_comma_rhs_complete_exclusions() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "main.c",
            r#"void excluded_shapes(void) {
    int value = 1;
    value += value;
    value = (value, value);
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["cpp"],
        "match": { "kind": "function", "name": "excluded_shapes" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "assignment_relations" }
        ],
        "result_detail": "full"
    }))
    .expect("expression exclusion query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 2, "{result:#?}");
    assert!(result.results.iter().all(|item| {
        matches!(
            &item.value,
            CodeQueryResultValue::AssignmentRelation { value }
                if value.verdict == "excluded" && value.coverage == "exhaustive"
        )
    }));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a6922f3a7094: classify call-shaped C assignment right sides without claiming a copy"
)]
fn c_assignment_relations_keep_call_rhs_as_a_complete_exclusion() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "main.c",
            r#"int identity(int value) { return value; }
void call_shape(void) {
    int value = 1;
    value = identity(value);
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["cpp"],
        "match": { "kind": "function", "name": "call_shape" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "assignment_relations" }
        ],
        "result_detail": "full"
    }))
    .expect("call exclusion query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let [item] = result.results.as_slice() else {
        panic!("one call exclusion: {result:#?}");
    };
    let CodeQueryResultValue::AssignmentRelation { value } = &item.value else {
        panic!("assignment relation row: {item:#?}");
    };
    assert_eq!(value.verdict, "excluded");
    assert_eq!(value.coverage, "exhaustive");
    assert_eq!(value.reason, Some("rhs_not_bare_identifier"));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a6922f3a7094: retain open coverage beside a proven C copy when another right side is unsupported"
)]
fn c_assignment_relations_keep_mixed_positive_and_call_coverage_incomplete() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "main.c",
            r#"int identity(int value) { return value; }
void mixed(void) {
    int value = 1;
    value = value;
    value = identity(value);
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["cpp"],
        "match": { "kind": "function", "name": "mixed" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "assignment_relations" }
        ],
        "result_detail": "full"
    }))
    .expect("mixed call coverage query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
    assert!(result.results.iter().any(|item| {
        matches!(
            &item.value,
            CodeQueryResultValue::AssignmentRelation { value }
                if value.range.start_line == 4
                    && value.verdict == "unknown"
                    && value.coverage == "open"
        )
    }));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a6922f3a7094: scope C qualifier evidence to the selected declarator"
)]
fn c_assignment_relations_scope_qualifiers_to_the_selected_declarator() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "main.c",
            r#"void selected_declarator(void) {
    int * volatile pointer, ordinary = 1;
    ordinary = ordinary;
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["cpp"],
        "match": { "kind": "function", "name": "selected_declarator" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "assignment_relations" }
        ],
        "result_detail": "full"
    }))
    .expect("selected declarator query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Complete),
        "{result:#?}"
    );
    let ordinary = result
        .results
        .iter()
        .find_map(|item| {
            let CodeQueryResultValue::AssignmentRelation { value } = &item.value else {
                return None;
            };
            (value.range.start_line == 3).then_some(value)
        })
        .expect("ordinary sibling assignment row");
    assert_eq!(ordinary.storage_kind, "ordinary_local", "{result:#?}");
    assert_eq!(ordinary.verdict, "self_assignment", "{result:#?}");
    assert_eq!(ordinary.proof, "exact", "{result:#?}");
    assert_eq!(ordinary.coverage, "exhaustive", "{result:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a9de523bc3d5: preserve C self-assignment uncertainty after row filtering"
)]
fn c_assignment_relations_keep_open_rows_incomplete_after_filtering() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "main.c",
            r#"typedef int Scalar;

void unknowns(int condition) {
    int maybe;
    if (condition) {
        maybe = 1;
    }
    maybe = maybe;
    Scalar alias = 1;
    alias = alias;
    int *pointer = 0;
    pointer = pointer;
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query_json = |filtered: bool| {
        let mut steps = vec![
            json!({ "op": "procedure_of" }),
            json!({ "op": "assignment_relations" }),
        ];
        if filtered {
            steps.push(json!({
                "op": "filter",
                "where": [{
                    "field": "verdict",
                    "op": "eq",
                    "value": { "enum": "self_assignment" }
                }]
            }));
        }
        json!({
            "languages": ["cpp"],
            "match": { "kind": "function", "name": "unknowns" },
            "steps": steps,
            "result_detail": "full"
        })
    };

    let raw_query = CodeQuery::from_json(&query_json(false)).expect("raw assignment query");
    let raw = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &raw_query,
    );
    assert!(
        matches!(raw.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{raw:#?}"
    );
    let open_reasons = raw
        .results
        .iter()
        .filter_map(|item| {
            let CodeQueryResultValue::AssignmentRelation { value } = &item.value else {
                return None;
            };
            (value.coverage == "open").then_some(value.reason)
        })
        .collect::<Vec<_>>();
    assert!(open_reasons.len() >= 3, "{raw:#?}");
    assert!(
        open_reasons.contains(&Some("flow_state_incomplete")),
        "{raw:#?}"
    );

    let filtered_query =
        CodeQuery::from_json(&query_json(true)).expect("filtered assignment query");
    let filtered = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &filtered_query,
    );
    assert!(filtered.results.is_empty(), "{filtered:#?}");
    assert!(
        matches!(
            filtered.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{filtered:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a9de523bc3d5: preserve preprocessor and recovered-syntax gaps in C assignment rows"
)]
fn c_assignment_relations_report_configuration_and_recovery_as_incomplete() {
    for (name, source) in [
        (
            "configured",
            r#"void configured(void) {
    int value = 1;
#if FEATURE
    value = value;
#endif
}
"#,
        ),
        (
            "recovered",
            r#"void recovered(void) {
    int value = 1;
    value = (value;
}
"#,
        ),
        (
            "macro_wrapped",
            r#"void macro_wrapped(void) {
    int value = 1;
#define SELF_ASSIGN(x) x = x
    SELF_ASSIGN(value);
}
"#,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("main.c", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_json(&json!({
            "languages": ["cpp"],
            "match": { "kind": "function", "name": name },
            "steps": [
                { "op": "procedure_of" },
                { "op": "assignment_relations" }
            ],
            "result_detail": "full"
        }))
        .expect("C uncertain syntax query");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(
            matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
            "{name}: {result:#?}"
        );
        if matches!(name, "configured" | "macro_wrapped") {
            assert!(
                result.diagnostics.iter().any(|diagnostic| {
                    diagnostic.code() == CodeQueryDiagnosticCode::EffectDerivationIncomplete
                        && diagnostic.message().contains("preprocessing_present")
                }),
                "content configuration gaps must retain their diagnostic class: {result:#?}"
            );
        }
    }
}

fn c_failed_swap_query(name: &str) -> CodeQuery {
    CodeQuery::from_json(&json!({
        "languages": ["cpp"],
        "match": { "kind": "function", "name": name },
        "steps": [
            { "op": "procedure_of" },
            {
                "op": "assignment_relations",
                "assignment_relation": ["failed_swap"]
            }
        ],
        "result_detail": "full"
    }))
    .expect("C failed-swap query")
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a7251c530cc6: unproved volatile C assignments must keep swap relations open"
)]
fn c_failed_swap_keeps_volatile_pair_open() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file(
            "main.c",
            r#"void volatile_pair(void) {
    volatile int first = 1;
    volatile int second = 2;
    first = second;
    second = first;
}
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &c_failed_swap_query("volatile_pair"),
    );
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
    let [item] = result.results.as_slice() else {
        panic!("one open volatile failed-swap relation: {result:#?}");
    };
    let CodeQueryResultValue::AssignmentRelation { value } = &item.value else {
        panic!("assignment relation row: {item:#?}");
    };
    assert_eq!(value.verdict, "unknown", "{result:#?}");
    assert_eq!(value.coverage, "open", "{result:#?}");
    assert_eq!(value.storage_kind, "volatile", "{result:#?}");
}

#[test]
fn assignment_relations_prove_ruby_local_self_assignment() {
    let project = InlineTestProject::with_language(Language::Ruby)
        .file("main.rb", "def check\n  value = 1\n  value = value\nend\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["ruby"],
        "match": { "kind": "function", "name": "check" },
        "steps": [{ "op": "procedure_of" }, { "op": "assignment_relations" }],
        "result_detail": "full"
    }))
    .expect("Ruby assignment relation query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert!(
        result.results.iter().any(|item| matches!(
            &item.value,
            CodeQueryResultValue::AssignmentRelation { value }
                if value.path == "main.rb" && value.verdict == "self_assignment"
        )),
        "{result:#?}"
    );
}

#[test]
fn assignment_relations_prove_ruby_overwritten_unread_local() {
    for (source, expected, complete) in [
        (
            "def check\n  value = 1\n  value = 2\n  value\nend\n",
            1,
            true,
        ),
        (
            "def check\n  value = 1\n  kept = value\n  value = 2\n  kept\nend\n",
            0,
            true,
        ),
        (
            "def check\n  value = 1\n  value += 2\n  value\nend\n",
            0,
            false,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_json(&json!({
            "languages": ["ruby"],
            "match": { "kind": "function", "name": "check" },
            "steps": [
                { "op": "procedure_of" },
                { "op": "assignment_relations", "assignment_relation": ["overwritten_unread"] }
            ],
            "result_detail": "full"
        }))
        .expect("Ruby overwritten-unread assignment relation query");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        if complete {
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Complete,
                "{source}: {result:#?}"
            );
        } else {
            assert!(
                !matches!(result.completion(), CodeQueryCompletion::Complete),
                "{source}: {result:#?}"
            );
        }
        let actual = result
            .results
            .iter()
            .filter(|item| {
                matches!(
                    &item.value,
                    CodeQueryResultValue::AssignmentRelation { value }
                        if value.verdict == "overwritten_unread"
                )
            })
            .count();
        assert_eq!(actual, expected, "{source}: {result:#?}");
    }
}

#[test]
fn java_overwritten_unread_assignment_relations_keep_replacement_event_witnesses() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Sample.java",
            "class Sample { void check(boolean flag) { int value = 1; if (flag) value = 2; else value = 3; } }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["java"],
        "match": { "kind": "method", "name": "check" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "assignment_relations", "assignment_relation": ["overwritten_unread"] }
        ],
        "result_detail": "full"
    }))
    .expect("Java overwrite query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let findings = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::AssignmentRelation { value }
                if value.verdict == "overwritten_unread" =>
            {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let [finding] = findings.as_slice() else {
        panic!("one first value overwritten on both branches: {result:#?}");
    };
    assert_eq!(finding.relation_kind, "overwritten_unread");
    assert_eq!(finding.replacement_events.len(), 2, "{finding:#?}");
    assert!(finding.replacement_events.iter().all(|event| {
        !event.id.is_empty()
            && event.path == "Sample.java"
            && event.event_class == "establish"
            && event.subject == "binding"
    }));
    assert_ne!(
        finding.replacement_events[0].id,
        finding.replacement_events[1].id
    );
}

#[test]
fn java_overwritten_unread_preserves_lambda_capture_reads() {
    for (body, expected) in [
        (
            "int captured = 1; return () -> { int observed = captured; };",
            0,
        ),
        (
            "int captured = 1; int changed = 1; Runnable task = () -> { int observed = captured; }; changed = 2; return task;",
            1,
        ),
        (
            "int captured = 1; int changed = 1; int observed = changed; Runnable task = () -> { int inside = captured; }; changed = 2; return task;",
            0,
        ),
        (
            "int changed = 1; Runnable task = () -> {}; changed = 2; return task;",
            1,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "Sample.java",
                format!("class Sample {{ Runnable check() {{ {body} }} }}"),
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        for (kind, count) in [("method", expected), ("lambda", 0)] {
            let query = CodeQuery::from_json(&json!({
                "languages": ["java"],
                "match": { "kind": kind },
                "steps": [
                    { "op": "procedure_of" },
                    { "op": "assignment_relations", "assignment_relation": ["overwritten_unread"] }
                ],
                "result_detail": "full"
            }))
            .unwrap();
            let result = execute_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::new(),
                &query,
            );
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Complete,
                "{body}: {result:#?}"
            );
            let actual = result.results.iter().filter(|item| matches!(&item.value,
            CodeQueryResultValue::AssignmentRelation { value } if value.verdict == "overwritten_unread"
        )).count();
            assert_eq!(actual, count, "{kind}: {body}: {result:#?}");
        }
    }
}

#[test]
fn java_overwritten_unread_requires_every_reachable_finally_copy() {
    for (body, expected) in [
        (
            "int value = 1; try { return value; } finally { value = 2; }",
            0,
        ),
        (
            "int value; try { if (flag) return 1; } finally { value = 1; value = 2; } return value;",
            1,
        ),
        (
            "int value; try { if (flag) return 1; } finally { value = 1; } return value;",
            0,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "Sample.java",
                format!("class Sample {{ int check(boolean flag) {{ {body} }} }}"),
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_json(&json!({
            "languages": ["java"],
            "match": { "kind": "method", "name": "check" },
            "steps": [
                { "op": "procedure_of" },
                { "op": "assignment_relations", "assignment_relation": ["overwritten_unread"] }
            ]
        }))
        .expect("Java overwrite query");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{body}: {result:#?}"
        );
        let findings = result
            .results
            .iter()
            .filter(|item| {
                matches!(
                    &item.value, CodeQueryResultValue::AssignmentRelation { value }
                        if value.verdict == "overwritten_unread"
                )
            })
            .count();
        assert_eq!(findings, expected, "{body}: {result:#?}");
    }
}

const GO_WRAPPER_MODULE: &str = "module example.com/app\n\ngo 1.22\n";
const EXACT_ERRORS_IS_WRAPPER: &str = r#"package errors

import stderrors "errors"

func Is(x, y error) bool { return stderrors.Is(x, y) }
"#;

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn pre_origin_gaps_do_not_hide_exact_failure_and_success_arm_uses() {
    let result = execute_conditional_result_contract_files_with_operation(
        &[(
            "main.go",
            r#"package main

import "os"

type holder struct { values []int }

func failureArmThenOpenTarget(path string, h *holder) error {
    for range h.values {
        _ = h.values
    }
    file, err := os.Open(path)
    if err != nil {
        return fmt.Errorf("open %s: %w", file.Name(), err)
    }
    _ = file.Name()
    return nil
}

func unrelatedEarlierConsumer(path string, h *holder) error {
    for range h.values {
        _ = h.values
    }
    file, err := os.Open(path)
    if err != nil {
        _ = fmt.Errorf("open: %w", err)
        _ = file.Name()
        return err
    }
    return nil
}
"#,
        )],
        "result_contract_operation_uses",
    );

    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let mut answers = result
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::ResultContractUse { value } = &item.value else {
                panic!("result_contract_operation_uses returns its typed row: {item:#?}")
            };
            assert_eq!(value.member.as_deref(), Some("Name"), "{value:#?}");
            assert_eq!(value.applicability, "required", "{value:#?}");
            (value.range.start_line, value.guard, value.coverage)
        })
        .collect::<Vec<_>>();
    answers.sort_unstable_by_key(|(line, _, _)| *line);
    let [failure_arm, success_arm, unrelated_failure_arm] = answers.as_slice() else {
        panic!("the two os.Open results have three exact Name operations: {result:#?}")
    };
    assert!(failure_arm.0 < success_arm.0, "{result:#?}");
    assert_eq!(
        (failure_arm.1, failure_arm.2),
        ("unguarded", "exhaustive"),
        "the closed failure-arm negative remains reportable: {result:#?}"
    );
    assert_eq!(
        (success_arm.1, success_arm.2),
        ("guarded", "exhaustive"),
        "strict acyclic pre-origin gaps cannot bypass the retained guard: {result:#?}"
    );
    assert_eq!(
        (unrelated_failure_arm.1, unrelated_failure_arm.2),
        ("unguarded", "exhaustive"),
        "the unrelated failure-arm use remains an exact negative: {result:#?}"
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "f8d76596f9f7: confine a modeled negative result arm despite a non-rejoining sibling call"
)]
fn modeled_negative_arm_closes_a_use_despite_a_nonrejoining_sibling_call() {
    let result = execute_conditional_result_contract_files_with_operation(
        &[
            ("go.mod", GO_WRAPPER_MODULE),
            ("internal/errors/errors.go", EXACT_ERRORS_IS_WRAPPER),
            (
                "main.go",
                r#"package main

import (
    wrapped "example.com/app/internal/errors"
    "os"
)

type Printer interface { Println(string) }

func useOnFalseOutcome(path string, printer Printer) string {
    file, err := os.Open(path)
    if wrapped.Is(err, os.ErrNotExist) {
        printer.Println(file.Name())
        return ""
    }
    return file.Name()
}
"#,
            ),
        ],
        "result_contract_operation_uses",
    );

    let mut answers = result
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::ResultContractUse { value } = &item.value else {
                panic!("result_contract_operation_uses returns its typed row: {item:#?}")
            };
            assert_eq!(value.member.as_deref(), Some("Name"), "{value:#?}");
            assert_eq!(value.applicability, "required", "{value:#?}");
            (value.range.start_line, value.guard, value.coverage)
        })
        .collect::<Vec<_>>();
    answers.sort_unstable_by_key(|(line, _, _)| *line);
    let [true_arm, false_arm] = answers.as_slice() else {
        panic!("two exact result operations: {result:#?}")
    };
    assert!(true_arm.0 < false_arm.0, "{result:#?}");
    assert_eq!(
        (true_arm.1, true_arm.2),
        ("unknown", "open"),
        "the open true arm remains unknown: {result:#?}"
    );
    assert_eq!(
        (false_arm.1, false_arm.2),
        ("unguarded", "exhaustive"),
        "the batched negative proof stays aligned to the false-arm and opposite-arm uses: {result:#?}"
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn failure_arm_modeled_conditional_positive_stays_open_without_a_collective_proof() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    "os"
    predicate "example.com/predicate"
)

func modeledConditionalOnFailureArm(path string) string {
    file, err := os.Open(path)
    if err != nil {
        if predicate.IsNil(err) {
        } else {
            return ""
        }
    }
    return file.Name()
}
"#,
    );

    assert_single_guarded_open_unknown_result_contract(&result);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "5c5d4e214494: operation validation must use exact Go preconditions and invocation results"
)]
fn modeled_member_argument_validator_guards_at_invocation() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    "os"
    predicate "example.com/predicate"
)

func guardedInArgument(path string) {
    file, err := os.Open(path)
    file.Use(predicate.Checked(err))
}
"#,
    );

    assert_single_exhaustive_satisfied_result_contract(&result);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "eb52f52ac7d4: detached calls cannot refine the parent continuation"
)]
fn detached_normal_return_refinement_does_not_guard_parent_continuation() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    "os"
    predicate "example.com/predicate"
)

func detachedValidation(path string) string {
    file, err := os.Open(path)
    go predicate.Checked(err)
    return file.Name()
}
"#,
    );

    assert_single_exhaustive_violated_result_contract(&result);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "5c5d4e214494: operation validation must use exact Go preconditions and invocation results"
)]
fn later_member_argument_mutation_does_not_preserve_modeled_validation() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    "errors"
    "os"
    predicate "example.com/predicate"
)

func invalidate(target *error) string {
    *target = errors.New("late failure")
    return "invalidated"
}

func invalidatedInLaterArgument(path string) {
    file, err := os.Open(path)
    file.UseTwo(predicate.Checked(err), invalidate(&err))
}
"#,
    );

    assert_single_open_unknown_result_contract(&result);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "5c5d4e214494: operation validation must use exact Go preconditions and invocation results"
)]
fn earlier_member_argument_escape_does_not_preserve_modeled_validation() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    "os"
    predicate "example.com/predicate"
)

type lateError struct{}
func (lateError) Error() string { return "late failure" }

func publish(target *error) string {
    go func() { *target = lateError{} }()
    return "published"
}

func escapedInEarlierArgument(path string) {
    file, err := os.Open(path)
    file.UseTwo(publish(&err), predicate.Checked(err))
}
"#,
    );

    assert_single_open_unknown_result_contract(&result);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "43e04492475f: captured cell loads and stores must preserve ordered result-use evidence"
)]
fn captured_member_argument_mutation_after_validation_preserves_the_modeled_result() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    "os"
    predicate "example.com/predicate"
)

type capturedError struct{}
func (capturedError) Error() string { return "captured failure" }

func mutatedThroughCapture(path string) {
    file, err := os.Open(path)
    mutate := func() string {
        err = capturedError{}
        return "mutated"
    }
    file.UseTwo(predicate.Checked(err), mutate())
}
"#,
    );

    assert_single_exhaustive_satisfied_result_contract(&result);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "5c5d4e214494: operation validation must use exact Go preconditions and invocation results"
)]
fn unmodeled_member_argument_validator_stays_open() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import "os"

func checked(err error) string {
    if err != nil { panic(err) }
    return "checked"
}

func maybeGuardedInArgument(path string) {
    file, err := os.Open(path)
    file.Use(checked(err))
}
"#,
    );

    assert_single_open_unknown_result_contract(&result);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "5c5d4e214494: operation validation must use exact Go preconditions and invocation results"
)]
fn parenthesized_direct_receiver_retains_exact_unguarded_use() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import "os"

func parenthesizedReceiver(path string) string {
    file, _ := os.Open(path)
    return (file).Name()
}
"#,
    );

    assert_single_exhaustive_violated_result_contract(&result);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "5c5d4e214494: operation validation must use exact Go preconditions and invocation results"
)]
fn captured_child_keeps_result_use_validation_unknown() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import "os"

func captured(path string) string {
    opened, _ := os.Open(path)
    file := opened
    invoke := func() string { return file.Name() }
    return invoke()
}
"#,
    );

    assert!(
        matches!(
            result.completion(),
            CodeQueryCompletion::Incomplete { ref codes }
                if codes.contains(&CodeQueryDiagnosticCode::ResultContractDerivationIncomplete)
        ),
        "{result:#?}"
    );
    assert!(result.diagnostics.iter().any(|d| d.code()
        == CodeQueryDiagnosticCode::ResultContractDerivationIncomplete
        && d.incompleteness() == Incompleteness::Content
        && semantic_diagnostic(d).origin_paths()
            == &DiagnosticOriginPaths::single_portable_path("main.go")));
    let [item] = result.results.as_slice() else {
        panic!("one projected result contract: {result:#?}")
    };
    let CodeQueryResultValue::CallResultContract { value } = &item.value else {
        panic!("result-contract wrapper returns its typed row: {item:#?}")
    };
    assert_eq!(value.unguarded_result_use_count, None, "{value:#?}");
    assert_eq!(value.use_validation, Some("unknown"), "{value:#?}");
    assert_eq!(value.use_validation_coverage, Some("open"), "{value:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "43e04492475f: captured cell loads and stores must preserve ordered result-use evidence"
)]
fn later_capture_retains_both_the_earlier_direct_and_captured_result_uses() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    check "github.com/stretchr/testify/assert"
    "os"
    "testing"
)

func observe(*os.File) {}

func useBeforeCapture(t *testing.T, path string) string {
    file, err := os.Open(path)
    check.NoError(t, err)
    name := file.Name()
    go func() { observe(file) }()
    return name
}
"#,
    );

    assert!(
        matches!(
            result.completion(),
            CodeQueryCompletion::Incomplete { ref codes }
                if codes.contains(&CodeQueryDiagnosticCode::ResultContractDerivationIncomplete)
        ),
        "the captured observation remains honestly open: {result:#?}"
    );
    let [item] = result.results.as_slice() else {
        panic!("one projected result contract: {result:#?}")
    };
    let CodeQueryResultValue::CallResultContract { value } = &item.value else {
        panic!("result-contract wrapper returns its typed row: {item:#?}")
    };
    assert_eq!(value.result_use_count, Some(2), "{value:#?}");
    assert_eq!(value.unguarded_result_use_count, Some(1), "{value:#?}");
    assert_eq!(value.use_validation, Some("violated"), "{value:#?}");
    assert_eq!(value.use_validation_coverage, Some("open"), "{value:#?}");
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn spawned_assertion_result_does_not_guard_later_result_use() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    check "github.com/stretchr/testify/assert"
    "os"
    "testing"
)

func observe(bool) {}

func spawnedAssertionConsumer(t *testing.T, path string) string {
    file, err := os.Open(path)
    go observe(check.NoError(t, err))
    return file.Name()
}
"#,
    );

    assert_single_exhaustive_violated_result_contract(&result);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "eb52f52ac7d4: detached calls cannot refine the parent continuation"
)]
fn detached_assertion_result_sent_back_to_parent_keeps_the_use_open() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    check "github.com/stretchr/testify/assert"
    "os"
    "testing"
)

func send(result bool, results chan bool) { results <- result }

func spawnedAssertionFeedback(t *testing.T, path string, results chan bool) string {
    file, err := os.Open(path)
    go send(check.NoError(t, err), results)
    if <-results {
        return file.Name()
    }
    return ""
}
"#,
    );

    assert_single_open_unknown_result_contract(&result);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "eb52f52ac7d4: detached calls cannot refine the parent continuation"
)]
fn detached_assertion_feedback_across_a_blocking_receive_stays_open() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    check "github.com/stretchr/testify/assert"
    "os"
    "testing"
)

func sendSuccess(result bool, results chan bool) {
    if result {
        results <- result
    }
}

func spawnedAssertionFeedback(t *testing.T, path string, results chan bool) string {
    file, err := os.Open(path)
    go sendSuccess(check.NoError(t, err), results)
    <-results
    return file.Name()
}
"#,
    );

    assert_single_open_unknown_result_contract(&result);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "eb52f52ac7d4: detached calls cannot refine the parent continuation"
)]
fn detached_assertion_feedback_across_an_ordinary_call_stays_open() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    check "github.com/stretchr/testify/assert"
    "os"
    "testing"
)

func send(result bool, results chan bool) { results <- result }
func waitForSuccess(results chan bool) { <-results }

func spawnedAssertionFeedback(t *testing.T, path string, results chan bool) string {
    file, err := os.Open(path)
    go send(check.NoError(t, err), results)
    waitForSuccess(results)
    return file.Name()
}
"#,
    );

    assert_single_open_unknown_result_contract(&result);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "eb52f52ac7d4: detached calls cannot refine the parent continuation"
)]
fn detached_assertion_feedback_across_unspecified_operand_order_stays_open() {
    let result = execute_conditional_result_contract_fixture(
        r#"package main

import (
    check "github.com/stretchr/testify/assert"
    "os"
    "testing"
)

func send(result bool, results chan bool) { results <- result }
func waitForSuccess(results chan bool) string { <-results; return "" }
func combine(left os.File, right string) string { return left.Name() + right }

func spawnedAssertionFeedback(t *testing.T, path string, results chan bool) string {
    file, err := os.Open(path)
    go send(check.NoError(t, err), results)
    return combine(*file, waitForSuccess(results))
}
"#,
    );

    assert_single_open_unknown_result_contract(&result);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn result_contract_uses_executes_the_projected_contract_wrapper() {
    let source = r#"package main

import "os"

func observe(error) {}

func unchecked() string {
    file, _ := os.Open("missing.xlsx")
    return file.Name()
}

func earlyUse() string {
    file, err := os.Open("missing.xlsx")
    name := file.Name()
    observe(err)
    file.Close()
    return name
}
"#;
    let project = InlineTestProject::with_language(Language::Go)
        .file("main.go", source)
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    // D2-2a (#18331) publishes Go per-file resolution lazily at the host
    // boundary. This direct query is below that boundary; prepare it before
    // calibrating the exact semantic ledger so the one-time preparation is not
    // charged as query work.
    let prepared = workspace
        .ensure_resolution_for_languages(
            &[Language::Go],
            &CancellationToken::new(),
            &CancellationToken::new(),
        )
        .expect("Go resolution fixture");
    assert!(
        matches!(
            prepared,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{prepared:?}"
    );
    let pack_source = br#"{
        "schema_version": 2,
        "pack_id": "test.rql.go-result-contract",
        "version": "1.0.0",
        "producer": { "name": "bifrost-rql-test", "version": "1.0.0" },
        "language": "go",
        "ecosystem": "go",
        "compatibility": { "bifrost": ">=0.10.5, <1.0.0", "toolchains": [] },
        "provenance": { "source": "test:rql-result-contract", "revision": "reviewed" },
        "license": "Apache-2.0",
        "completeness": "complete",
        "safety": { "generated_code_only": false, "review_required": false },
        "shards": [{
            "id": "go.os.open",
            "activation": [{}],
            "payload": {
                "kind": "procedure_summaries",
                "summaries": [{
                    "id": "os.open",
                    "target": {
                        "path": "src/os/file.go",
                        "symbol": "os.Open(name string)",
                        "has_receiver": false,
                        "parameter_count": 1
                    },
                    "completeness": "complete",
                    "normal_result_count": 2,
                    "transfers": [],
                    "effects": [],
                    "result_contracts": [{
                        "result_ordinal": 0,
                        "condition_result_ordinal": 1,
                        "predicate": "null",
                        "result_success_predicate": "non_null",
                        "member_contracts": [
                            {
                                "member": "Name",
                                "parameter_count": 0,
                                "completeness": "complete",
                                "preconditions": [{
                                    "input": { "kind": "receiver" },
                                    "predicate": "non_null"
                                }],
                                "declared_effects": []
                            },
                            {
                                "member": "Close",
                                "parameter_count": 0,
                                "completeness": "complete",
                                "preconditions": [],
                                "declared_effects": []
                            }
                        ]
                    }]
                }]
            }
        }]
    }"#;
    let declaration_pack_source = br#"{
        "schema_version": 2,
        "pack_id": "test.rql.go-result-contract-declarations",
        "version": "1.0.0",
        "producer": { "name": "bifrost-rql-test", "version": "1.0.0" },
        "language": "go",
        "ecosystem": "go",
        "compatibility": { "bifrost": ">=0.10.5, <1.0.0", "toolchains": [] },
        "provenance": {
            "source": "test:rql-result-contract-declarations",
            "revision": "reviewed"
        },
        "license": "Apache-2.0",
        "completeness": "partial",
        "safety": { "generated_code_only": false, "review_required": false },
        "shards": [{
            "id": "go.os.declarations",
            "activation": [{}],
            "payload": {
                "kind": "declaration_facts",
                "types": [
                    {
                        "id": "type.c63a4fb7a5f3c55b371944a7bc438a3a8ed7e1810420d3fa514fdca43dd2135d",
                        "name": "os",
                        "type_kind": "module",
                        "visibility": "package",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": ["os"],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/os.go",
                            "symbol": "os"
                        }
                    },
                    {
                        "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                        "name": "os.File",
                        "type_kind": "struct",
                        "visibility": "public",
                        "is_abstract": false,
                        "is_sealed": false,
                        "has_explicit_type_terms": false,
                        "type_parameters": [],
                        "type_parameter_constraints": [],
                        "underlying_type": {
                            "display": "struct{}",
                            "referenced_types": []
                        },
                        "embedded_types": [],
                        "hierarchy": [],
                        "aliases": [],
                        "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact",
                            "path": "os/os.go",
                            "symbol": "os.File"
                        }
                    }
                ],
                "members": [{
                    "id": "member.e969c07a9215c885c075e9f2767d17d39f10922eb0ff1394d8222dd7dc40f38e",
                    "owner": "type.c63a4fb7a5f3c55b371944a7bc438a3a8ed7e1810420d3fa514fdca43dd2135d",
                    "name": "Open",
                    "member_kind": "function",
                    "visibility": "public",
                    "is_static": true,
                    "is_abstract": false,
                    "is_virtual": false,
                    "signature": {
                        "type_parameters": [],
                        "parameters": [{
                            "name": "name",
                            "type": {
                                "kind": "named",
                                "name": "string",
                                "arguments": [],
                                "nullable": false
                            },
                            "optional": false,
                            "variadic": false
                        }],
                        "returns": {
                            "kind": "tuple",
                            "elements": [
                                {
                                    "kind": "pointer",
                                    "element": {
                                        "kind": "declared",
                                        "id": "type.98a1235b91e4f66cb179865e5a323fd24dce0996c65a2383595eb2373409b147",
                                        "arguments": [],
                                        "nullable": false
                                    }
                                },
                                {
                                    "kind": "named",
                                    "name": "error",
                                    "arguments": [],
                                    "nullable": false
                                }
                            ]
                        }
                    },
                    "aliases": [],
                    "locator": {
                        "kind": "artifact",
                        "path": "os/os.go",
                        "symbol": "os.Open"
                    }
                }]
            }
        }]
    }"#;
    let pack = compile_source(SourceFormat::Json, pack_source, &CompilerOptions::default())
        .unwrap_or_else(|diagnostics| panic!("result-contract pack failed: {diagnostics:#?}"));
    let declaration_pack = compile_source(
        SourceFormat::Json,
        declaration_pack_source,
        &CompilerOptions::default(),
    )
    .unwrap_or_else(|diagnostics| {
        panic!("result-contract declaration pack failed: {diagnostics:#?}")
    });
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
        .expect("ephemeral semantic-pack catalog");
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:rql-result-contract".to_owned(),
            },
        )
        .expect("register result-contract pack");
    catalog
        .register_session_pack(
            &declaration_pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:rql-result-contract-declarations".to_owned(),
            },
        )
        .expect("register exact result-contract declarations");
    let activation = acquire_active_semantic_models(
        workspace.analyzer(),
        &catalog,
        None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version"),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                language: "go".to_owned(),
                ecosystem: "go".to_owned(),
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
        },
        &CancellationToken::default(),
    );
    assert!(
        matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
        "test result-contract pack activates: {activation:#?}"
    );

    // Calibrate the exact nested-entry work of one artifact census plus the
    // three real source-dispatch operations: the two modeled calls plus the
    // `observe(err)` candidate that result-use validation checks for a normal-
    // return refinement. The RQL path below must fit that ledger exactly.
    // Calling materialization again inside any dispatch
    // adds one repeat-cache charge and therefore fails this regression even
    // though all genuine dispatch work still has room.
    let file = project.file("main.go");
    let cancellation = CancellationToken::default();
    let mut setup_budget = SemanticBudget::default();
    let materialized = workspace
        .materialize_program_semantics(
            &file,
            &mut SemanticRequest::new(&mut setup_budget, &cancellation),
        )
        .expect("Go artifact materialization");
    let artifact = materialized
        .available_value()
        .cloned()
        .expect("Go artifact remains available");
    let artifact_nested = artifact.work().nested_entries;
    let mut dispatch_ranges = Vec::new();
    for procedure in artifact.procedures() {
        for call in procedure.call_sites() {
            let mapping = procedure
                .source_mapping(call.source)
                .expect("validated semantic call has a source mapping");
            let span = mapping.locator.anchor().span();
            let start = span.start_byte() as usize;
            let end = span.end_byte() as usize;
            if source
                .get(start..end)
                .is_some_and(|text| text.starts_with("os.Open(") || text == "observe(err)")
                && !dispatch_ranges
                    .iter()
                    .any(|range: &Range| range.start_byte == start && range.end_byte == end)
            {
                dispatch_ranges.push(Range {
                    start_byte: start,
                    end_byte: end,
                    start_line: span.start().line() as usize,
                    end_line: span.end().line() as usize,
                });
            }
        }
    }
    dispatch_ranges.sort_by_key(|range| (range.start_byte, range.end_byte));
    assert_eq!(
        dispatch_ranges.len(),
        3,
        "two os.Open calls and one modeled-validator candidate"
    );

    let mut required_nested = artifact_nested;
    let mut calibrated_dispatch_nested = Vec::new();
    for range in dispatch_ranges {
        let mut direct_budget = SemanticBudget::default();
        let direct = workspace
            .semantic_oracle_provider()
            .dispatch_at_source(
                &file,
                range,
                &mut SemanticRequest::new(&mut direct_budget, &cancellation),
            )
            .expect("direct source dispatch");
        assert!(
            direct.available_value().is_some() && direct.budget_exceeded().is_none(),
            "calibration dispatch remains available: {direct:#?}"
        );
        let dispatch_nested = direct_budget
            .used()
            .nested_entries
            .checked_sub(artifact_nested)
            .expect("direct dispatch includes one artifact census");
        calibrated_dispatch_nested.push(dispatch_nested);
        required_nested = required_nested.saturating_add(dispatch_nested);
    }
    // The parent flow state that `result_contract_uses` derives runs under its
    // own `FlowStateTraversalCache` budget, so it is not charged to this
    // query's semantic ledger.
    // `result_contract_uses` is a second bounded artifact window. Reopening
    // the same artifact under the same semantic ledger performs one honest
    // repeat-cache lookup; unlike the removed per-dispatch materialization,
    // this lookup owns the next pipeline stage's artifact lifetime.
    required_nested = required_nested.saturating_add(1);
    assert!(required_nested > artifact_nested);

    let query = CodeQuery::from_json(&json!({
        "languages": ["go"],
        "match": { "kind": "call", "callee": { "name": "Open" } },
        "steps": [
            { "op": "call_shape" },
            { "op": "result_contract_calls" },
            { "op": "call_result_contracts" },
            { "op": "result_contract_uses" }
        ],
        "result_detail": "full"
    }))
    .expect("result-contract use query");

    let defaults = CodeQueryExecutionLimits::default();
    let default_rows = semantic::semantic_budget_limits(defaults.semantic);
    let limits = CodeQueryExecutionLimits {
        semantic: CodeQuerySemanticLimits {
            rows_per_dimension: Some(CodeQuerySemanticRowLimits::from_rows(|dimension| {
                if dimension == SemanticBudgetDimension::NestedEntries {
                    required_nested
                } else {
                    default_rows.get(dimension)
                }
            })),
            ..defaults.semantic
        },
        ..defaults
    };
    let execution = super::super::execute_internal(
        workspace.analyzer(),
        Some(&workspace),
        &query,
        limits,
        None,
        None,
        false,
    );
    let result = execution.result;

    assert_eq!(
        execution.work.semantic.nested_entries,
        u64::try_from(required_nested).expect("test semantic work fits u64"),
        "artifact={artifact_nested}, dispatch={calibrated_dispatch_nested:?}"
    );
    assert_eq!(execution.work.semantic.materialization_attempts, 2);
    assert_eq!(execution.work.semantic.unique_materialized_files, 1);
    assert!(execution.work.semantic.request_cache_hits > 0);
    assert!(
        result.diagnostics.iter().all(|diagnostic| {
            diagnostic.code() != CodeQueryDiagnosticCode::SemanticBudgetExhausted
        }),
        "cached full result-contract dispatch must fit its exact calibrated ledger: {result:#?}"
    );

    assert!(
        matches!(result.completion(), CodeQueryCompletion::Complete),
        "the exact early violation closes the only guarded operation: {result:#?}"
    );
    let [unchecked, early] = result.results.as_slice() else {
        panic!("two projected result contracts: {result:#?}")
    };
    let CodeQueryResultValue::CallResultContract { value: unchecked } = &unchecked.value else {
        panic!("result-contract wrapper returns its typed row: {unchecked:#?}")
    };
    assert_eq!(unchecked.result_use_count, Some(1));
    assert_eq!(unchecked.unguarded_result_use_count, Some(1));
    assert_eq!(unchecked.use_validation, Some("violated"));
    assert_eq!(unchecked.use_validation_coverage, Some("exhaustive"));

    let CodeQueryResultValue::CallResultContract { value: early } = &early.value else {
        panic!("result-contract wrapper returns its typed row: {early:#?}")
    };
    assert_eq!(
        early.result_use_count,
        Some(2),
        "Name and nil-tolerant Close are both exact structured operations"
    );
    assert_eq!(
        early.unguarded_result_use_count,
        Some(1),
        "only Name carries the reviewed non-null receiver precondition"
    );
    assert_eq!(early.use_validation, Some("violated"));
    assert_eq!(early.use_validation_coverage, Some("exhaustive"));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#2779: report one root-cap truncation diagnostic without a duplicate backstop"
)]
fn union_query_over_root_limit_reports_exactly_one_truncation_diagnostic() {
    // Regression for issue #2779: a query whose logical plan wraps a `union`
    // set operator directly in the root `Limit` (`query.limit`) must report
    // `truncated=true` and name the cap that caused it, exactly once. This is
    // the shape the OWASP xss selector hit: more matching rows than the
    // policy-overridden `query.limit`, executed through the same detailed
    // path a policy selector uses
    // (`execute_code_query_detailed_eager_index`). The `Limit` operator's own
    // `push_truncation_diagnostic` call already fires whenever its direct
    // child (here, the `union` set) returns more rows than `count`, so this
    // pins that the new root-terminal-cap backstop
    // (`needs_root_terminal_cap_diagnostic`) does not add a second, duplicate
    // diagnostic for the same truncation.
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    for i in 0..5 {
        ProjectFile::new(root.clone(), PathBuf::from(format!("f{i}.ts")))
            .write("function first() {}\nfunction second() {}\nfunction third() {}\n")
            .expect("write source");
    }
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let branches: Vec<_> = (0..5)
        .map(|i| json!({ "where": [format!("f{i}.ts")], "match": { "kind": "function" } }))
        .collect();
    let query = CodeQuery::from_json(&json!({
        "union": branches,
        "limit": 3
    }))
    .expect("query");

    let detailed = execute_code_query_detailed_eager_index(
        &analyzer,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );

    assert!(detailed.result.truncated);
    assert_eq!(detailed.result.results.len(), 3);
    assert_eq!(
        detailed
            .result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::ResultLimitReached)
            .count(),
        1,
        "exactly one truncation diagnostic, no double report: {:?}",
        detailed.result.diagnostics
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#2897: keep truncation diagnostics reproducible across cold and warm query runs"
)]
fn a_truncated_query_reports_identical_diagnostics_on_every_run() {
    // Regression for issue #2897: `result_limit_reached` interpolated the live
    // budget counters (`scanned_files`, `fact_nodes`, ...), which depend on
    // worker scheduling and on how far the scan got before the limit tripped.
    // Two executions of one query over an unchanged workspace reported
    // different messages (5178 facts on one run, 4927 on the next), so a
    // truncated result could not be documented, diffed, or snapshotted; the
    // #1132 cookbook had to drop its `limit: 2` example for that reason. The
    // second run below reuses the warm analyzer, which is the state that made
    // the counters diverge.
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    for i in 0..8 {
        ProjectFile::new(root.clone(), PathBuf::from(format!("f{i}.ts")))
            .write("function first() {}\nfunction second() {}\nfunction third() {}\n")
            .expect("write source");
    }
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "languages": ["typescript"],
        "match": { "kind": "function" },
        "limit": 2
    }))
    .expect("query");

    let first = execute(&analyzer, &query);
    let second = execute(&analyzer, &query);

    assert!(first.truncated, "{:?}", first.diagnostics);
    assert_eq!(first.results.len(), 2);
    assert_eq!(
        first
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code(), diagnostic.message()))
            .collect::<Vec<_>>(),
        vec![(
            CodeQueryDiagnosticCode::ResultLimitReached,
            "query_code reached the query limit of 2 and returned the first 2 results; results are ordered by project-relative path; refine the query with where, languages, exact names, or a narrower pattern",
        )],
    );
    assert_eq!(
        serde_json::to_value(&first).expect("serialize first run"),
        serde_json::to_value(&second).expect("serialize second run"),
        "two runs of one truncating query over an unchanged workspace must agree",
    );
}

/// A `builtins` subset in the schema the pack generator emits: `object` with
/// the members every class inherits, `int` with no members of its own, and
/// `str` with `strip`. The class-set steps need an active pack to classify
/// literals as `builtins.*`; the shipped typeshed pack is a generator spec, so
/// the tests compile this fixture pack the way `python_dependency_pack.rs`
/// does.
const TYPE_FLOW_BUILTINS_PACK: &str = r#"{
  "schema_version": 2,
  "pack_id": "fixture.type-flow-builtins",
  "version": "2026.9.2",
  "producer": { "name": "bifrost-fixture", "version": "1.0.0" },
  "language": "python",
  "ecosystem": "python",
  "compatibility": {
    "bifrost": ">=0.8.0, <1.0.0",
    "toolchains": [{ "name": "cpython", "requirement": ">=3.10.0, <3.15.0" }]
  },
  "provenance": { "source": "checked-in test source", "revision": "fixture-v1" },
  "license": "Apache-2.0",
  "completeness": "complete",
  "safety": { "generated_code_only": false, "review_required": false },
  "shards": [{
    "id": "python.builtins",
    "activation": [{
      "toolchain": { "name": "cpython", "version": ">=3.10.0, <3.15.0" },
      "targets": []
    }],
    "payload": {
      "kind": "declaration_facts",
      "types": [{
        "id": "type.builtins-object",
        "name": "builtins.object",
        "type_kind": "class",
        "visibility": "public",
        "type_parameters": [],
        "hierarchy": [],
        "aliases": [],
        "extension_surfaces": [],
        "locator": { "kind": "artifact", "path": "builtins.pyi", "symbol": "builtins.object" }
      }, {
        "id": "type.builtins-int",
        "name": "builtins.int",
        "type_kind": "class",
        "visibility": "public",
        "type_parameters": [],
        "hierarchy": [{ "hierarchy_kind": "extends", "target": { "kind": "named", "name": "builtins.object" } }],
        "aliases": [],
        "extension_surfaces": [],
        "locator": { "kind": "artifact", "path": "builtins.pyi", "symbol": "builtins.int" }
      }, {
        "id": "type.builtins-str",
        "name": "builtins.str",
        "type_kind": "class",
        "visibility": "public",
        "type_parameters": [],
        "hierarchy": [{ "hierarchy_kind": "extends", "target": { "kind": "named", "name": "builtins.object" } }],
        "aliases": [],
        "extension_surfaces": [],
        "locator": { "kind": "artifact", "path": "builtins.pyi", "symbol": "builtins.str" }
      }],
      "members": [{
        "id": "member.builtins-object.class",
        "owner": "type.builtins-object",
        "name": "__class__",
        "member_kind": "property",
        "visibility": "public",
        "is_static": false,
        "locator": { "kind": "artifact", "path": "builtins.pyi", "symbol": "builtins.object.__class__" }
      }, {
        "id": "member.builtins-object.eq",
        "owner": "type.builtins-object",
        "name": "__eq__",
        "member_kind": "method",
        "visibility": "public",
        "is_static": false,
        "locator": { "kind": "artifact", "path": "builtins.pyi", "symbol": "builtins.object.__eq__" }
      }, {
        "id": "member.builtins-str.strip",
        "owner": "type.builtins-str",
        "name": "strip",
        "member_kind": "method",
        "visibility": "public",
        "is_static": false,
        "locator": { "kind": "artifact", "path": "builtins.pyi", "symbol": "builtins.str.strip" }
      }],
      "relations": []
    }
  }]
}"#;

fn with_java_declaration_fixture(check: impl FnOnce(&WorkspaceAnalyzer)) {
    let project = InlineTestProject::with_language(Language::Java)
        .file("SourceClass.java", "class SourceClass {}\n")
        .build();
    let workspace =
        project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    // #18125 publishes per-file resolution lazily; the modeled declaration
    // overlay reads selected resolution, so prepare the fixture first.
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
    let languages = workspace
        .analyzer()
        .languages()
        .into_iter()
        .collect::<Vec<_>>();
    let resolution = workspace
        .ensure_resolution_for_languages(&languages, &cancellation, &cancellation)
        .expect("java declaration fixture resolution");
    assert!(
        matches!(
            resolution,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{resolution:?}"
    );
    // Engine-only model fixture: an ordinary public class has no source
    // declaration attributes for the source-only predicates below to inspect.
    let source = json!({
        "schema_version": 2,
        "pack_id": "test.rql.java-source-declaration-filters",
        "version": "1.0.0",
        "producer": { "name": "bifrost-rql-test", "version": "1.0.0" },
        "language": "java",
        "ecosystem": "maven",
        "compatibility": { "bifrost": ">=0.10.5, <1.0.0", "toolchains": [] },
        "provenance": { "source": "test:rql-4365-declaration-filters", "revision": "reviewed" },
        "license": "Apache-2.0",
        "completeness": "partial",
        "safety": { "generated_code_only": false, "review_required": false },
        "shards": [{
            "id": "java.declarations",
            "activation": [{}],
            "payload": {
                "kind": "declaration_facts",
                "types": [{
                    "id": "type.example.ordinary",
                    "name": "example.Ordinary",
                    "type_kind": "class",
                    "visibility": "public",
                    "is_abstract": false,
                    "is_sealed": false,
                    "type_parameters": [],
                    "hierarchy": [],
                    "aliases": [],
                    "extension_surfaces": [],
                    "locator": { "kind": "artifact", "path": "Ordinary.java", "symbol": "example.Ordinary" }
                }],
                "members": [],
                "relations": []
            }
        }]
    });
    let pack = compile_source(
        SourceFormat::Json,
        source.to_string().as_bytes(),
        &CompilerOptions::default(),
    )
    .unwrap_or_else(|diagnostics| panic!("declaration fixture compiles: {diagnostics:#?}"));
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
        .expect("ephemeral semantic-pack catalog");
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:rql-4365-declaration-filters".to_owned(),
            },
        )
        .expect("register engine-only declaration fixture");
    let (activation, activation_read) = brokk_bifrost_analysis::analyzer::semantic_model::acquire_active_semantic_models_with_read(
        workspace.analyzer(),
        &catalog,
        None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version"),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                language: "java".to_owned(),
                ecosystem: "maven".to_owned(),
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
        },
        &CancellationToken::default(),
    );
    let activation_read = SemanticModelInput::Activation(activation_read);
    let SemanticModelRuntimeOutcome::Ready { .. } = activation else {
        panic!("declaration fixture activates: {activation:#?}");
    };
    let _scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        workspace.analyzer(),
        activation_read,
    );
    check(&workspace);
}

#[test]
fn enclosing_decl_keeps_nested_source_filters_out_of_model_augmentation() {
    with_java_declaration_fixture(|workspace| {
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let baseline = execute_workspace(
            workspace,
            &flow,
            &CodeQuery::from_sexp("(enclosing-decl (language java (class)))")
                .expect("unfiltered modeled declarations"),
        );
        assert!(
            baseline.results.iter().any(|item| matches!(
                &item.value,
                CodeQueryResultValue::Declaration { value } if value.fq_name == "example.Ordinary"
            )),
            "the model must participate before testing exclusions: {baseline:#?}"
        );
        for source in [
            r#"(enclosing-decl (language java (class :and [(type-kind "interface")])))"#,
            r#"(enclosing-decl (language java (class :and [(modifier "abstract")])))"#,
            r#"(enclosing-decl (language java (class :or [(type-kind "interface") (modifier "abstract")])))"#,
            r#"(enclosing-decl (language java (class :not (type-kind "class"))))"#,
        ] {
            let query = CodeQuery::from_sexp(source).expect("composed declaration filter");
            let result = execute_workspace(workspace, &flow, &query);
            assert!(result.results.is_empty(), "{source}: {result:#?}");
        }
    });
}

#[test]
#[hardwon("#15819: semantic overlay bypassed a rendered-output refusal")]
fn modeled_declarations_obey_rendered_output_limit_in_both_modes() {
    with_java_declaration_fixture(|workspace| {
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let mut query = CodeQuery::from_sexp("(enclosing-decl (language java (class)))").unwrap();
        for mode in [
            CodeQueryExecutionMode::Results,
            CodeQueryExecutionMode::Profile,
        ] {
            query.execution_mode = mode;
            let execute = |cap| {
                execute_workspace_request_with_limits(
                    workspace,
                    &flow,
                    &query,
                    CodeQueryExecutionLimits {
                        max_rendered_output_bytes: cap,
                        ..Default::default()
                    },
                )
            };
            let unpack = |response| match response {
                CodeQueryResponse::Results(result) => result,
                CodeQueryResponse::Profile(profile) => profile.result,
                _ => panic!("result or profile"),
            };
            let full = unpack(execute(None));
            assert!(full.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::Declaration { value } if value.fq_name == "example.Ordinary")));
            // One byte rejects source presentation first. Overlay must not add a row afterward.
            let refused = unpack(execute(Some(1)));
            assert!(refused.truncated, "{refused:#?}");
            assert!(refused.results.is_empty(), "{refused:#?}");
            assert!(
                refused
                    .diagnostics
                    .iter()
                    .any(|d| d.code() == CodeQueryDiagnosticCode::PipelineBudgetExhausted),
                "{refused:#?}"
            );
            // An exact modeled name has no source row: the refusal is in overlay admission.
            let modeled = full.results.iter().find(|item| matches!(&item.value, CodeQueryResultValue::Declaration { value } if value.fq_name == "example.Ordinary")).unwrap();
            let modeled_bytes = serde_json::to_vec(modeled).unwrap().len();
            let mut modeled_query = CodeQuery::from_sexp(
                "(enclosing-decl (language java (class :name \"example.Ordinary\")))",
            )
            .unwrap();
            modeled_query.execution_mode = mode;
            let modeled_full = unpack(execute_workspace_request_with_limits(
                workspace,
                &flow,
                &modeled_query,
                CodeQueryExecutionLimits::default(),
            ));
            assert_eq!(modeled_full.results.len(), 1, "{modeled_full:#?}");
            let limited = unpack(execute_workspace_request_with_limits(
                workspace,
                &flow,
                &modeled_query,
                CodeQueryExecutionLimits {
                    max_rendered_output_bytes: Some(modeled_bytes.saturating_sub(1)),
                    ..Default::default()
                },
            ));
            assert!(limited.truncated, "{limited:#?}");
            assert!(!limited.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::Declaration { value } if value.fq_name == "example.Ordinary")), "{limited:#?}");
            assert!(
                limited
                    .diagnostics
                    .iter()
                    .any(|d| d.code() == CodeQueryDiagnosticCode::PipelineBudgetExhausted),
                "{limited:#?}"
            );
        }
    });
}

#[test]
fn inside_iteration_captures_the_loop_that_executes_each_call() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            "for a in A:\n    for b in work(a):\n        body(b)\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(result-detail full (language python (inside-iteration (loop :capture "region") (call))))"#,
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let mut matches = result
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::StructuralMatch { value } = &item.value else {
                panic!("expected structural match: {item:#?}");
            };
            let capture = value
                .captures
                .iter()
                .find(|capture| capture.name == "region")
                .unwrap();
            (value.text.as_str(), capture.range.unwrap())
        })
        .collect::<Vec<_>>();
    matches.sort_unstable();
    assert_eq!(
        matches,
        [
            (
                "body(b)",
                CodeQueryRange {
                    start_line: 2,
                    start_column: 5,
                    end_line: 3,
                    end_column: 16
                }
            ),
            (
                "work(a)",
                CodeQueryRange {
                    start_line: 1,
                    start_column: 1,
                    end_line: 3,
                    end_column: 16
                }
            ),
        ]
    );
}

#[test]
fn anchor_step_reports_a_named_capture_range_and_keeps_the_structural_root() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "if True:\n    nested = 1\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(result-detail full
             (anchor :capture "test"
               (language python
                 (if :test (literal :capture "test")))))"#,
    )
    .expect("captured conditional test query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );

    assert_eq!(result.results.len(), 1, "{}", result.render_text());
    let CodeQueryResultValue::StructuralMatch { value } = &result.results[0].value else {
        panic!(
            "anchor preserves the structural match result: {:#?}",
            result.results
        );
    };
    assert_eq!(value.kind, "if");
    assert_eq!(value.text, "True");
    assert_eq!(value.node_range.unwrap().start_column, 4);
    assert_eq!(value.node_range.unwrap().end_column, 8);
    assert_eq!(value.captures.len(), 1);
    assert_eq!(value.captures[0].text, "True");
}

#[test]
fn python_ordered_collection_index_selects_the_exact_element() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "pair = (\"first\", \"second\")\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "collection_literal",
            "elements": [{
                "kind": "string_literal",
                "index": 1,
                "capture": "selected"
            }]
        }
    }))
    .expect("indexed collection query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );

    assert_eq!(result.results.len(), 1, "{}", result.render_text());
    let CodeQueryResultValue::StructuralMatch { value } = &result.results[0].value else {
        panic!(
            "structural query returns a structural match: {:#?}",
            result.results
        );
    };
    assert_eq!(value.text, "(\"first\", \"second\")");
    assert_eq!(value.captures.len(), 1);
    assert_eq!(value.captures[0].name, "selected");
    assert_eq!(value.captures[0].text, "\"second\"");

    let tuple_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "tuple_literal",
            "elements": [{
                "kind": "string_literal",
                "index": 1,
                "capture": "selected"
            }]
        }
    }))
    .expect("tuple-literal element query");
    let tuple = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &tuple_query,
    );
    assert_eq!(tuple.results.len(), 1, "{}", tuple.render_text());
    let CodeQueryResultValue::StructuralMatch { value } = &tuple.results[0].value else {
        panic!("tuple query returns a structural match");
    };
    assert_eq!(value.text, "(\"first\", \"second\")");
    assert_eq!(value.captures.len(), 1);
    assert_eq!(value.captures[0].text, "\"second\"");
}

#[test]
fn python_dictionary_pairs_and_parenthesized_string_parts_are_structural() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            "mapping = {\"$where\": \"query\"}\nvalues = [\"left\" \"right\", (\"paren\" \"concat\")]\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let dictionary_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "collection_literal",
            "elements": [{
                "kind": "object_property",
                "index": 0,
                "key": { "kind": "string_literal", "capture": "key" },
                "value": { "kind": "string_literal", "capture": "value" }
            }]
        }
    }))
    .expect("dictionary key/value query");
    let dictionary = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &dictionary_query,
    );
    assert_eq!(dictionary.results.len(), 1, "{}", dictionary.render_text());
    let CodeQueryResultValue::StructuralMatch { value } = &dictionary.results[0].value else {
        panic!("dictionary query returns a structural match");
    };
    let mut captured_pair = value
        .captures
        .iter()
        .map(|capture| (capture.name.as_str(), capture.text.as_str()))
        .collect::<Vec<_>>();
    captured_pair.sort_unstable();
    assert_eq!(
        captured_pair,
        [("key", "\"$where\""), ("value", "\"query\"")]
    );

    let unparenthesized_concat_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "collection_literal",
            "elements": [{
                "kind": "string_literal",
                "index": 0,
                "parenthesized": false,
                "parts": [
                    { "kind": "string_literal", "index": 0, "capture": "first" },
                    { "kind": "string_literal", "index": 1, "capture": "second" }
                ]
            }]
        }
    }))
    .expect("unparenthesized list concatenation query");
    let unparenthesized_concat = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &unparenthesized_concat_query,
    );
    assert_eq!(
        unparenthesized_concat.results.len(),
        1,
        "{}",
        unparenthesized_concat.render_text()
    );
    let CodeQueryResultValue::StructuralMatch { value } = &unparenthesized_concat.results[0].value
    else {
        panic!("unparenthesized concatenation query returns a structural match");
    };
    assert_eq!(
        value
            .captures
            .iter()
            .map(|capture| (capture.name.as_str(), capture.text.as_str()))
            .collect::<Vec<_>>(),
        [("first", "\"left\""), ("second", "\"right\"")]
    );

    let concat_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "collection_literal",
            "elements": [{
            "kind": "string_literal",
            "index": 1,
            "parenthesized": true,
            "parts": [
                    { "kind": "string_literal", "index": 0, "capture": "first" },
                    { "kind": "string_literal", "index": 1, "capture": "second" }
                ]
            }]
        }
    }))
    .expect("parenthesized implicit-concatenation query");
    let concat = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &concat_query,
    );
    assert_eq!(concat.results.len(), 1, "{}", concat.render_text());
    let CodeQueryResultValue::StructuralMatch { value } = &concat.results[0].value else {
        panic!("concatenation query returns a structural match");
    };
    assert_eq!(
        value
            .captures
            .iter()
            .map(|capture| (capture.name.as_str(), capture.text.as_str()))
            .collect::<Vec<_>>(),
        [("first", "\"paren\""), ("second", "\"concat\"")]
    );
}

#[test]
fn python_duplicate_dictionary_keys_compare_decoded_literals_and_mark_unknowns_incomplete() {
    let source = r#"values = {
    "same": 0,
    "s\x61me": 1,
    0x10: 2,
    16: 3,
    True: 4,
    1: 5,
    None: 6,
    None: 7,
    (2, 3): 8,
    make_key(): 9,
    1.5: 10,
}
"#;
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "object_property",
            "duplicate_key": true,
            "key": { "capture": "key" }
        }
    }))
    .expect("duplicate dictionary key query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let mut keys = result
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::StructuralMatch { value } = &item.value else {
                panic!("duplicate-key query returns structural matches");
            };
            value
                .captures
                .iter()
                .find(|capture| capture.name == "key")
                .expect("key capture")
                .text
                .clone()
        })
        .collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(keys, ["\"s\\x61me\"", "1", "16", "None"]);
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                && diagnostic.impact() == CodeQueryDiagnosticImpact::Incomplete
                && diagnostic.message().contains("unsupported")
        }),
        "{}",
        result.render_text()
    );
}

#[test]
fn python_direct_assignment_shapes_pair_counts_and_keep_starred_state() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            "a, b = c, d, e\nx, *rest = y, z, w\n[left, right] = [one, two, three]\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mismatch_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "assignment",
            "assignment_unstarred_count_mismatch": true,
            "assignment_target_starred": false,
            "assignment_value_starred": false
        }
    }))
    .expect("direct assignment-shape query");
    let mismatch = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &mismatch_query,
    );
    assert_eq!(mismatch.results.len(), 2, "{}", mismatch.render_text());
    let mut assignments = mismatch
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::StructuralMatch { value } = &item.value else {
                panic!("assignment shape query returns structural rows");
            };
            value.text.as_str()
        })
        .collect::<Vec<_>>();
    assignments.sort_unstable();
    assert_eq!(
        assignments,
        ["[left, right] = [one, two, three]", "a, b = c, d, e"]
    );

    let starred_query = CodeQuery::from_sexp(
        "(language python (assignment :assignment-target-kind tuple :assignment-target-unstarred-count 1 :assignment-target-starred true))",
    )
    .expect("starred assignment RQL");
    let starred = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &starred_query,
    );
    assert_eq!(starred.results.len(), 1, "{}", starred.render_text());
    let CodeQueryResultValue::StructuralMatch { value } = &starred.results[0].value else {
        panic!("starred assignment query returns a structural row");
    };
    assert_eq!(value.text, "x, *rest = y, z, w");
}

#[test]
fn python_integer_literals_keep_exact_values_and_permission_bits_at_mode_arguments() {
    let overlong_hex = format!("0x{}", "f".repeat(3500));
    let source = format!(
        "import os\nimport other\nos.chmod('secret', 0o777)\nos.chmod('secret', 0o600)\nos.chmod('secret', 511)\nos.chmod('secret', 0x1ff)\nos.chmod('secret', 0b1_1111_1111)\nos.chmod('secret', 0x1_0000_0000_0000_0000_0000_0002)\nos.chmod('secret', {overlong_hex})\nos.chmod('secret', 0o020)\nos.chmod('secret', mode=0o666)\nother.chmod('secret', 0o777)\nos.open('secret', os.O_CREAT, 0o777)\nos.open('secret', os.O_CREAT, 0o600)\n"
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("permissions.py", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());

    let world_write_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "call",
            "name": "chmod",
            "receiver": { "name": "os" },
            "args": [{
                "index": 1,
                "kind": "numeric_literal",
                "integer_has_any_bits": 2
            }]
        }
    }))
    .expect("world-write mode query");
    let world_writes = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &world_write_query,
    );
    let mut calls = world_writes
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::StructuralMatch { value } = &item.value else {
                panic!("mode query returns structural call rows");
            };
            value.text.clone()
        })
        .collect::<Vec<_>>();
    calls.sort_unstable();
    let expected_calls = [
        "os.chmod('secret', 0b1_1111_1111)".to_owned(),
        "os.chmod('secret', 0o777)".to_owned(),
        "os.chmod('secret', 0x1_0000_0000_0000_0000_0000_0002)".to_owned(),
        "os.chmod('secret', 0x1ff)".to_owned(),
        "os.chmod('secret', 511)".to_owned(),
    ];
    assert_eq!(calls.len(), expected_calls.len() + 1);
    for expected_call in expected_calls {
        assert!(calls.contains(&expected_call), "{calls:?}");
    }

    let full_mask_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "call",
            "name": "chmod",
            "receiver": { "name": "os" },
            "args": [{
                "index": 1,
                "kind": "numeric_literal",
                "integer_has_all_bits": 4294967295u64
            }]
        }
    }))
    .expect("full-width permission mask query");
    let full_mask_matches = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &full_mask_query,
    );
    assert_eq!(full_mask_matches.results.len(), 1);
    let CodeQueryResultValue::StructuralMatch { value } = &full_mask_matches.results[0].value
    else {
        panic!("full mask query returns a structural call row");
    };
    assert!(value.text.starts_with("os.chmod('secret', 0x"));

    let canonical_value_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "call",
            "name": "chmod",
            "receiver": { "name": "os" },
            "args": [{
                "index": 1,
                "kind": "numeric_literal",
                "integer_value": "511"
            }]
        }
    }))
    .expect("canonical integer mode query");
    let canonical_values = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &canonical_value_query,
    );
    assert_eq!(canonical_values.results.len(), 4);

    let keyword_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "call",
            "name": "chmod",
            "receiver": { "name": "os" },
            "kwargs": {
                "mode": {
                    "kind": "numeric_literal",
                    "integer_has_all_bits": 2,
                    "integer_has_no_bits": 1
                }
            }
        }
    }))
    .expect("keyword mode query");
    let keyword_mode = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &keyword_query,
    );
    assert_eq!(keyword_mode.results.len(), 1);

    let group_write_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "call",
            "name": "chmod",
            "receiver": { "name": "os" },
            "args": [{
                "index": 1,
                "kind": "numeric_literal",
                "integer_has_any_bits": 16,
                "integer_has_no_bits": 7
            }]
        }
    }))
    .expect("group-write mode query");
    let group_writes = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &group_write_query,
    );
    assert_eq!(group_writes.results.len(), 1);

    let open_query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": {
            "kind": "call",
            "name": "open",
            "receiver": { "name": "os" },
            "args": [{
                "index": 2,
                "kind": "numeric_literal",
                "integer_has_any_bits": 2
            }]
        }
    }))
    .expect("os.open mode argument query");
    let open_modes = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &open_query,
    );
    assert_eq!(open_modes.results.len(), 1);
    let CodeQueryResultValue::StructuralMatch { value } = &open_modes.results[0].value else {
        panic!("open mode query returns structural call rows");
    };
    assert_eq!(value.text, "os.open('secret', os.O_CREAT, 0o777)");
}

/// The plan's Purpose example: `read_config` passes an `int` into a parameter
/// whose body calls `strip`, a member `builtins.int` does not declare.
const TYPE_FLOW_PURPOSE_FIXTURE: &str =
    "def normalize(x):\n    return x.strip()\n\ndef read_config():\n    return normalize(123)\n";

fn type_flow_workspace() -> (inline_project::BuiltInlineTestProject, WorkspaceAnalyzer) {
    type_flow_workspace_with_source(TYPE_FLOW_PURPOSE_FIXTURE)
}

#[test]
#[hardwon("#17685: module-qualified calls needlessly solved receiver type flow")]
fn python_module_qualifier_skips_receiver_solve() {
    for (source, writer, expected_solve) in [
        ("import os\ndef f(p):\n    os.chmod(p, 0o777)\n", "", false),
        (
            "import os as o\ndef f(p):\n    o.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "import os\ndef f(p):\n    os.chmod = repl\n    os.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "import os\nos.chmod = repl\ndef f(p):\n    os.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "import os\ndef f(p):\n    setattr(os, 'chmod', repl)\n    os.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "import os\ndef f(p):\n    del os.chmod\n    os.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "def f(p):\n    import os\n    os.chmod = repl\n    os.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "import os\ndef f(p):\n    os.chmod(p, 0o777)\n",
            "def mutate():\n    import os\n    os.chmod = repl\n",
            false,
        ),
        // A shadowed name is not a module qualifier, but its callee lookup is
        // incomplete and its dispatch answer cannot use a receiver proof.
        // `module_qualifier_requires_an_unshadowed_import` in the Python
        // adapter tells these two reasons apart.
        (
            "import os\ndef f(os, p):\n    os.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "import os\ndef f(p):\n    os = MyClass()\n    os.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "import os\ndef f(p):\n    global os\n    os = repl\n    os.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "if flag:\n    import os\ndef f(p):\n    os.chmod(p, 0o777)\n",
            "",
            false,
        ),
        (
            "from pkg import obj\ndef f(p):\n    obj.chmod(p, 0o777)\n",
            "",
            true,
        ),
        (
            "import helper\ndef f(p):\n    helper.chmod(p, 0o777)\n",
            "",
            true,
        ),
    ] {
        let (_project, workspace) = inline_project::python_workspace(&[
            ("app.py", source),
            ("writer.py", writer),
            ("helper.py", "def chmod(*args): pass\n"),
        ]);
        activate_type_flow_models(&workspace, true);
        let mut query = CodeQuery::from_sexp(
            "(call-bindings (call-shape (language python (call :callee (name \"chmod\")))))",
        )
        .unwrap();
        query.execution_mode = CodeQueryExecutionMode::Profile;
        let CodeQueryResponse::Profile(profile) = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        ) else {
            panic!("expected profile")
        };
        let bindings = profile
            .result
            .results
            .iter()
            .filter_map(|item| {
                if let CodeQueryResultValue::CallBinding { value } = &item.value {
                    Some(value)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        assert!(!bindings.is_empty(), "{source}: {profile:#?}");
        assert!(
            bindings
                .iter()
                .all(|binding| binding.dispatch_proof != Some("proven")),
            "{source}: {profile:#?}"
        );
        if !expected_solve {
            assert!(
                bindings
                    .iter()
                    .all(|binding| binding.dispatch_outcome == "unproven"
                        && binding.dispatch_coverage == "open"),
                "{source}: {profile:#?}"
            );
        }
        assert_eq!(
            profile.work.semantic.type_flow.solves > 0,
            expected_solve,
            "{source}: {profile:#?}"
        );
    }
    for (source, member, expected_solve) in [
        (
            "import os\ndef f(p):\n    os.path = Handler()\n    os.path.exists(p)\n",
            "exists",
            false,
        ),
        (
            "import os.path\ndef f(p):\n    os.path.join(p, 'x')\n",
            "join",
            true,
        ),
    ] {
        let (_project, workspace) = inline_project::python_workspace(&[("app.py", source)]);
        activate_type_flow_models(&workspace, true);
        let mut query = CodeQuery::from_sexp(&format!(
            "(call-bindings (call-shape (language python (call :callee (name \"{member}\")))))"
        ))
        .unwrap();
        query.execution_mode = CodeQueryExecutionMode::Profile;
        let CodeQueryResponse::Profile(profile) = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        ) else {
            panic!("expected profile")
        };
        assert!(!profile.result.results.is_empty(), "{source}: {profile:#?}");
        assert_eq!(
            profile.work.semantic.type_flow.solves > 0,
            expected_solve,
            "{source}: {profile:#?}"
        );
    }
}

fn type_flow_workspace_with_source(
    source: &str,
) -> (inline_project::BuiltInlineTestProject, WorkspaceAnalyzer) {
    let (project, workspace) = inline_project::python_workspace(&[("app.py", source)]);
    activate_type_flow_builtins(&workspace);
    (project, workspace)
}

fn activate_type_flow_builtins(workspace: &WorkspaceAnalyzer) {
    activate_type_flow_models(workspace, false);
}

fn activate_type_flow_models(workspace: &WorkspaceAnalyzer, with_os: bool) {
    activate_type_flow_models_with_os_source(
        workspace,
        with_os,
        include_str!(
            "../../../../../bifrost-policy/tests/fixtures/option-iii-call-selectors/os-declarations.json"
        ),
    );
}

fn activate_type_flow_models_with_os_source(
    workspace: &WorkspaceAnalyzer,
    with_os: bool,
    os_source: &str,
) {
    let pack = compile_source(
        SourceFormat::Json,
        TYPE_FLOW_BUILTINS_PACK.as_bytes(),
        &CompilerOptions::default(),
    )
    .unwrap_or_else(|diagnostics| panic!("builtins fixture pack compiles: {diagnostics:#?}"));
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
        .expect("ephemeral semantic-pack catalog");
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:rql-type-flow.builtins".to_owned(),
            },
        )
        .expect("register builtins fixture pack");
    if with_os {
        let os = compile_source(
            SourceFormat::Json,
            os_source.as_bytes(),
            &CompilerOptions::default(),
        )
        .expect("os fixture pack compiles");
        catalog
            .register_session_pack(
                &os,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:rql-type-flow.os".to_owned(),
                },
            )
            .expect("register os fixture pack");
    }
    let activation = acquire_active_semantic_models(
        workspace.analyzer(),
        &catalog,
        None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version"),
            evidence: (if with_os { vec!["python", "pypi"] } else { vec!["python"] }).into_iter().map(|ecosystem| SemanticModelActivationEvidence {
            authored_block: None,
                language: "python".to_owned(),
                ecosystem: ecosystem.to_owned(),
                package: None,
                module: None,
                toolchain: Some(crate::analyzer::semantic_model::CatalogCoordinate {
                    name: "cpython".to_owned(),
                    version: Some(Version::parse(if with_os { "3.13.5" } else { "3.12.0" }).expect("toolchain version parses")),
                }),
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }).collect(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        },
        &CancellationToken::default(),
    );
    assert!(
        matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
        "builtins fixture pack activates: {activation:#?}"
    );
}

fn type_flow_query(root: &str, op: &str) -> serde_json::Value {
    json!({
        "languages": ["python"],
        "match": { "kind": "function", "name": root },
        "steps": [
            { "op": "procedure_of" },
            { "op": op }
        ],
        "result_detail": "full"
    })
}

#[test]
fn conditional_declared_parameter_condition_states_its_closed_annotation() {
    // Keep the unrelated unbounded write on a non-generic class. A PEP 695
    // class with an unresolved `setattr` keeps its implicit typing.Generic
    // factory open, so every workspace class then has an open descendant
    // inventory and the closed-annotation premise this test checks is
    // correctly withheld (#12070). The generic method still makes its
    // receiver explicitly unbounded, so the write remains a Conditional
    // remainder.
    let (_project, workspace) = type_flow_workspace_with_source(concat!(
        "class C:\n    pass\n\n",
        "class Unbounded:\n",
        "    def write[A](self, agent: A, name, value):\n",
        "        setattr(agent, name, value)\n\n",
        "def check(space: C):\n",
        "    return space.missing\n",
    ));
    let mut query = type_flow_query("check", "absent_member");
    query["steps"][1]["finding_proof"] = json!("conditional");
    let query = CodeQuery::from_json(&query).expect("conditional absent-member query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let [item] = result.results.as_slice() else {
        panic!("the closed annotation yields one Conditional finding: {result:#?}");
    };
    let CodeQueryResultValue::AbsentMemberFinding { value } = &item.value else {
        panic!("absent_member returns its typed row: {item:#?}");
    };
    assert_eq!(value.proof, "conditional");
    let condition = value.condition.as_deref().expect("Conditional condition");
    assert!(
        condition.contains(
            "if `space` has type `C` (as annotated; no workspace subclass of `C` exists)"
        ),
        "the condition names the declared type and closed hierarchy: {condition}"
    );
}

#[hardwon("#8590: Go nilness proves uninitialized unresolved pointers nil")]
#[test]
fn go_nilness_treats_uninitialized_unresolved_pointers_as_nil_like_explicit_nil() {
    let zero_typedef_source = r#"package main

import "example.com/missing"

func uninitDirect() {
    var p *missing.Item
    _ = *p
}

func uninitParen() {
    var p ((*missing.Item))
    _ = *p
}

func uninitDouble() {
    var p **missing.Item
    _ = *p
}

func uninitBoxPtr() {
    var p *missing.Box[int]
    _ = *p
}

func uninitGrouped() {
    var (
        p *missing.Item
    )
    _ = *p
}

func uninitMultiBlank() {
    var _, p *missing.Item
    _ = *p
}

func uninitGenericTypeParam[T any]() {
    var p *T
    _ = *p
}

func unknownPtr(p *missing.Item) missing.Item {
    return *p
}
"#;
    let alias_source = r#"package main

import "example.com/missing"

type ptrAlias *missing.Item
type genericPtr[T any] *T

func uninitAlias() {
    var p ptrAlias
    _ = *p
}

func uninitGenericAlias() {
    var p genericPtr[missing.Item]
    _ = *p
}
"#;

    for (source, nil_functions) in [
        (
            zero_typedef_source,
            [
                "uninitDirect",
                "uninitParen",
                "uninitDouble",
                "uninitBoxPtr",
                "uninitGrouped",
                "uninitMultiBlank",
                "uninitGenericTypeParam",
            ]
            .as_slice(),
        ),
        (
            alias_source,
            ["uninitAlias", "uninitGenericAlias"].as_slice(),
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        for fn_name in nil_functions {
            let query = CodeQuery::from_json(&json!({
                "languages": ["go"],
                "match": { "kind": "function", "name": fn_name },
                "steps": [
                    { "op": "procedure_of" },
                    { "op": "nilness_operations" }
                ],
                "result_detail": "full"
            }))
            .expect("Go nilness query");
            let result = execute_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::new(),
                &query,
            );
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Complete,
                "{fn_name}: {result:#?}"
            );
            let [item] = result.results.as_slice() else {
                panic!(
                    "one pointer dereference in {fn_name}: {}",
                    result.render_text()
                );
            };
            let CodeQueryResultValue::NilnessOperation { value } = &item.value else {
                panic!("expected nilness operation in {fn_name}: {item:#?}");
            };
            assert_eq!(value.fact, "nil", "{fn_name}: {value:#?}");
            assert_eq!(value.proof, "exact", "{fn_name}: {value:#?}");
            assert_eq!(value.coverage, "exhaustive", "{fn_name}: {value:#?}");
        }
    }

    let control_project = InlineTestProject::with_language(Language::Go)
        .file("main.go", zero_typedef_source)
        .build();
    let control_workspace = control_project.workspace_analyzer(AnalyzerConfig::default());
    let control_query = CodeQuery::from_json(&json!({
        "languages": ["go"],
        "match": { "kind": "function", "name": "unknownPtr" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "nilness_operations" }
        ],
        "result_detail": "full"
    }))
    .expect("Go open control nilness query");
    let control_result = execute_workspace(
        &control_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &control_query,
    );
    let [control_item] = control_result.results.as_slice() else {
        panic!("one open pointer dereference: {control_result:#?}");
    };
    let CodeQueryResultValue::NilnessOperation { value } = &control_item.value else {
        panic!("expected nilness operation: {control_item:#?}");
    };
    assert_eq!(value.fact, "unknown");
    assert_eq!(value.proof, "unknown");
    assert_eq!(value.coverage, "open");
    assert_eq!(value.reason, Some("scalar_fact_unknown"));
}

#[hardwon(
    "#8590: Go result-contract validation treats uninitialized nil-zero declarations like = nil"
)]
#[test]
fn go_result_contract_validation_treats_uninitialized_nil_zero_declarations_like_explicit_nil() {
    use crate::analyzer::semantic_model::{
        ActivationSelector, ArtifactProducerLimits, ArtifactProductionRequest, Compatibility,
        Completeness, ExternalArtifactKind, Provenance, Safety, compile_pack,
        read_exact_source_set,
    };
    use brokk_bifrost_go_analysis::analyzer::{GoModulePackProducer, GoPinnedPackage};
    use std::path::PathBuf;

    let registry_source = r#"package registry

type FieldResult struct { Name string }
type Box[T any] struct { Value T }

func SliceField() ([]*FieldResult, bool) { return nil, false }
func MapField() (map[string]*FieldResult, bool) { return nil, false }
func ChanField() (chan *FieldResult, bool) { return nil, false }
func FuncField() (func(int) *FieldResult, bool) { return nil, false }
func PointerField() (*FieldResult, bool) { return nil, false }
func Byte() (uint8, bool) { return 0, false }
func AnyField() (any, bool) { return nil, false }
func BoxField() (Box[int], bool) { return Box[int]{}, false }
"#;
    let decl_project = InlineTestProject::with_language(Language::Go)
        .file("registry/registry.go", registry_source)
        .build();
    let limits = ArtifactProducerLimits::default();
    let relative_paths = [PathBuf::from("registry/registry.go")];
    let artifact = read_exact_source_set(decl_project.root(), &relative_paths, 1, 8, &limits)
        .expect("exact Go declaration source set");
    let request = ArtifactProductionRequest {
        path: decl_project.root().to_path_buf(),
        artifact_kind: ExternalArtifactKind::GoSourceSet,
        pack_id: "test.rql.go-nil-zero-declarations".to_owned(),
        pack_version: "1.0.0".to_owned(),
        ecosystem: "go".to_owned(),
        compatibility: Compatibility {
            bifrost: None,
            toolchains: Vec::new(),
        },
        activation: vec![ActivationSelector {
            package: None,
            module: None,
            toolchain: None,
            targets: Vec::new(),
            configurations: Vec::new(),
            artifact_sha256: None,
            production_input_digest: None,
        }],
        provenance: Provenance {
            rust_artifact_approximation: None,
            source: "test:rql-go-nil-zero-declarations".to_owned(),
            revision: Some("reviewed".to_owned()),
        },
        license: "Apache-2.0".to_owned(),
        safety: Safety {
            generated_code_only: false,
            review_required: false,
        },
    };
    let production = GoModulePackProducer.produce_loaded_source_set(
        &request,
        &limits,
        None,
        &artifact,
        &[GoPinnedPackage {
            import_path: "example.com/app/registry".to_owned(),
            name: "registry".to_owned(),
            files: vec!["registry/registry.go".to_owned()],
        }],
    );
    assert!(
        production.diagnostics.is_empty(),
        "Go declaration pack production failed: {:#?}",
        production.diagnostics
    );
    let mut authored_decls = production.pack.expect("generated Go declaration pack");
    authored_decls.completeness = Completeness::Partial;
    for shard in &mut authored_decls.shards {
        for selector in &mut shard.activation {
            selector.artifact_sha256 = None;
        }
    }
    let declaration_pack = compile_pack(&authored_decls, &CompilerOptions::default())
        .unwrap_or_else(|diagnostics| panic!("Go declaration pack failed: {diagnostics:#?}"));

    let summary_json = serde_json::to_vec(&json!({
        "schema_version": 2,
        "pack_id": "test.rql.go-nil-zero-result-contract",
        "version": "1.0.0",
        "producer": { "name": "bifrost-rql-test", "version": "1.0.0" },
        "language": "go",
        "ecosystem": "go",
        "compatibility": { "bifrost": ">=0.10.5, <1.0.0", "toolchains": [] },
        "provenance": { "source": "test:rql-go-nil-zero-result-contract", "revision": "reviewed" },
        "license": "Apache-2.0",
        "completeness": "complete",
        "safety": { "generated_code_only": false, "review_required": false },
        "shards": [{
            "id": "go.nil-zero-result-contract",
            "activation": [{}],
            "payload": {
                "kind": "procedure_summaries",
                "summaries": [
                    {
                        "id": "registry.slice-field",
                        "target": { "path": "registry/registry.go", "symbol": "example.com/app/registry.SliceField()", "has_receiver": false, "parameter_count": 0 },
                        "completeness": "complete",
                        "normal_result_count": 2,
                        "transfers": [],
                        "effects": [],
                        "result_contracts": [{ "result_ordinal": 0, "condition_result_ordinal": 1, "predicate": "true", "result_success_predicate": "non_null", "member_contracts": [] }]
                    },
                    {
                        "id": "registry.map-field",
                        "target": { "path": "registry/registry.go", "symbol": "example.com/app/registry.MapField()", "has_receiver": false, "parameter_count": 0 },
                        "completeness": "complete",
                        "normal_result_count": 2,
                        "transfers": [],
                        "effects": [],
                        "result_contracts": [{ "result_ordinal": 0, "condition_result_ordinal": 1, "predicate": "true", "result_success_predicate": "non_null", "member_contracts": [] }]
                    },
                    {
                        "id": "registry.chan-field",
                        "target": { "path": "registry/registry.go", "symbol": "example.com/app/registry.ChanField()", "has_receiver": false, "parameter_count": 0 },
                        "completeness": "complete",
                        "normal_result_count": 2,
                        "transfers": [],
                        "effects": [],
                        "result_contracts": [{ "result_ordinal": 0, "condition_result_ordinal": 1, "predicate": "true", "result_success_predicate": "non_null", "member_contracts": [] }]
                    },
                    {
                        "id": "registry.func-field",
                        "target": { "path": "registry/registry.go", "symbol": "example.com/app/registry.FuncField()", "has_receiver": false, "parameter_count": 0 },
                        "completeness": "complete",
                        "normal_result_count": 2,
                        "transfers": [],
                        "effects": [],
                        "result_contracts": [{ "result_ordinal": 0, "condition_result_ordinal": 1, "predicate": "true", "result_success_predicate": "non_null", "member_contracts": [] }]
                    },
                    {
                        "id": "registry.pointer-field",
                        "target": { "path": "registry/registry.go", "symbol": "example.com/app/registry.PointerField()", "has_receiver": false, "parameter_count": 0 },
                        "completeness": "complete",
                        "normal_result_count": 2,
                        "transfers": [],
                        "effects": [],
                        "result_contracts": [{ "result_ordinal": 0, "condition_result_ordinal": 1, "predicate": "true", "result_success_predicate": "non_null", "member_contracts": [] }]
                    },
                    {
                        "id": "registry.byte",
                        "target": { "path": "registry/registry.go", "symbol": "example.com/app/registry.Byte()", "has_receiver": false, "parameter_count": 0 },
                        "completeness": "complete",
                        "normal_result_count": 2,
                        "transfers": [],
                        "effects": [],
                        "result_contracts": [{ "result_ordinal": 0, "condition_result_ordinal": 1, "predicate": "true", "result_success_predicate": "non_null", "member_contracts": [] }]
                    },
                    {
                        "id": "registry.any-field",
                        "target": { "path": "registry/registry.go", "symbol": "example.com/app/registry.AnyField()", "has_receiver": false, "parameter_count": 0 },
                        "completeness": "complete",
                        "normal_result_count": 2,
                        "transfers": [],
                        "effects": [],
                        "result_contracts": [{ "result_ordinal": 0, "condition_result_ordinal": 1, "predicate": "true", "result_success_predicate": "non_null", "member_contracts": [] }]
                    },
                    {
                        "id": "registry.box-field",
                        "target": { "path": "registry/registry.go", "symbol": "example.com/app/registry.BoxField()", "has_receiver": false, "parameter_count": 0 },
                        "completeness": "complete",
                        "normal_result_count": 2,
                        "transfers": [],
                        "effects": [],
                        "result_contracts": [{ "result_ordinal": 0, "condition_result_ordinal": 1, "predicate": "true", "result_success_predicate": "non_null", "member_contracts": [] }]
                    }
                ]
            }
        }]
    }))
    .expect("registry pack json");
    let summary_pack = compile_source(
        SourceFormat::Json,
        &summary_json,
        &CompilerOptions::default(),
    )
    .expect("registry summary pack compiles");

    let run_registry_query = |main_source: &str, callee_name: &str| -> CodeQueryResult {
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/app\n")
            .file("main.go", main_source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
            .expect("ephemeral catalog");
        catalog
            .register_session_pack(
                &declaration_pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:rql-go-nil-zero-declarations".to_owned(),
                },
            )
            .expect("register declaration pack");
        catalog
            .register_session_pack(
                &summary_pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:rql-go-nil-zero-result-contract".to_owned(),
                },
            )
            .expect("register summary pack");
        let activation = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version"),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "go".to_owned(),
                    ecosystem: "go".to_owned(),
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
            },
            &CancellationToken::default(),
        );
        assert!(
            matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
            "pack activates: {activation:#?}"
        );
        let query = CodeQuery::from_json(&json!({
            "languages": ["go"],
            "match": { "kind": "call", "callee": { "name": callee_name } },
            "steps": [
                { "op": "call_shape" },
                { "op": "call_result_contracts" },
                { "op": "result_contract_uses" }
            ],
            "result_detail": "full"
        }))
        .expect("result-contract query");
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        )
    };

    for (callable, declared_type) in [
        ("SliceField", "[]*registry.FieldResult"),
        ("MapField", "map[string]*registry.FieldResult"),
        ("PointerField", "*registry.FieldResult"),
        ("Byte", "uint8"),
    ] {
        for initializer in ["", " = nil"] {
            if declared_type == "uint8" && !initializer.is_empty() {
                continue;
            }
            let main_source = format!(
                "package main\nimport registry \"example.com/app/registry\"\nfunc use() {{\n    var value {declared_type}{initializer}\n    var ok bool\n    value, ok = registry.{callable}()\n    if ok {{ _ = value }}\n}}\n"
            );
            let result = run_registry_query(&main_source, callable);
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Complete,
                "{callable} ({declared_type}{initializer}): {result:#?}"
            );
            let [item] = result.results.as_slice() else {
                panic!("one contract for {callable}: {result:#?}");
            };
            let value = call_result_contract_value(&item.value);
            assert_eq!(value.coverage, "exhaustive", "{callable}: {value:#?}");
            assert_eq!(value.result_use_count, Some(0), "{callable}: {value:#?}");
            assert_eq!(value.success_guard_count, 1, "{callable}: {value:#?}");
            assert_eq!(
                value.success_guard_coverage,
                Some(EffectCoverage::Exhaustive),
                "{callable}: {value:#?}"
            );
            assert_eq!(
                value.unguarded_result_use_count,
                Some(0),
                "{callable}: {value:#?}"
            );
            assert_eq!(
                value.use_validation,
                Some("unused"),
                "{callable}: {value:#?}"
            );
            assert_eq!(
                value.use_validation_coverage,
                Some("exhaustive"),
                "{callable}: {value:#?}"
            );
        }
    }

    // Channel and function callable results currently return None from
    // `selected_go_callable_result_types` in `go_model.rs`, so uninitialized and `= nil`
    // declarations still leave those contracts open, and both forms must agree identically.
    for (callable, declared_type) in [
        ("ChanField", "chan *registry.FieldResult"),
        ("FuncField", "func(int) *registry.FieldResult"),
    ] {
        let mut contracts = ["", " = nil"].into_iter().map(|initializer| {
            let main_source = format!(
                "package main\nimport registry \"example.com/app/registry\"\nfunc use() {{\n    var value {declared_type}{initializer}\n    var ok bool\n    value, ok = registry.{callable}()\n    if ok {{ _ = value }}\n}}\n"
            );
            let result = run_registry_query(&main_source, callable);
            let completion = result.completion();
            let [item] = result.results.as_slice() else {
                panic!("one contract for {callable} ({declared_type}{initializer}): {result:#?}");
            };
            let value = call_result_contract_value(&item.value);
            (
                completion,
                value.coverage.to_string(),
                value.success_guard_count,
                value.success_guard_coverage,
                value.use_validation.map(str::to_string),
                value.use_validation_coverage.map(str::to_string),
            )
        });
        let uninit = contracts.next().expect("uninitialized case");
        let explicit_nil = contracts.next().expect("explicit nil case");
        assert_eq!(uninit, explicit_nil, "{callable} ({declared_type})");
        assert_ne!(
            uninit.0,
            CodeQueryCompletion::Complete,
            "{callable}: {uninit:#?}"
        );
        assert_eq!(uninit.1, "exhaustive", "{callable}: {uninit:#?}");
        assert_eq!(uninit.2, 1, "{callable}: {uninit:#?}");
        assert_eq!(
            uninit.3,
            Some(EffectCoverage::Open),
            "{callable}: {uninit:#?}"
        );
        assert_eq!(
            uninit.4.as_deref(),
            Some("unknown"),
            "{callable}: {uninit:#?}"
        );
        assert_eq!(uninit.5.as_deref(), Some("open"), "{callable}: {uninit:#?}");
    }

    // Grouped, local alias, pointer alias, multi-name, and mixed blank forms.
    let forms_source = r#"package main

import registry "example.com/app/registry"

type (
    localAlias = []*registry.FieldResult
    ptrAlias   = *registry.FieldResult
)

func uninitGrouped() {
    var (
        value []*registry.FieldResult
        ok    bool
    )
    value, ok = registry.SliceField()
    if ok { _ = value }
}

func uninitAlias() {
    var value localAlias
    var ok bool
    value, ok = registry.SliceField()
    if ok { _ = value }
}

func uninitPtrAlias() {
    var value ptrAlias
    var ok bool
    value, ok = registry.PointerField()
    if ok { _ = value }
}

func uninitMultiName() {
    var value, extra []*registry.FieldResult
    var ok bool
    value, ok = registry.SliceField()
    if ok { _ = value }
    _ = extra
}

func uninitMixedBlank() {
    var _, value []*registry.FieldResult
    var ok bool
    value, ok = registry.SliceField()
    if ok { _ = value }
}
"#;
    for (callable, expected_count) in [("SliceField", 4), ("PointerField", 1)] {
        let result = run_registry_query(forms_source, callable);
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{callable}: {result:#?}"
        );
        assert_eq!(
            result.results.len(),
            expected_count,
            "{callable}: {result:#?}"
        );
        for item in &result.results {
            let value = call_result_contract_value(&item.value);
            assert_eq!(value.use_validation, Some("unused"), "{value:#?}");
            assert_eq!(
                value.use_validation_coverage,
                Some("exhaustive"),
                "{value:#?}"
            );
        }
    }

    let zero_typedef_paren_source = r#"package main

import registry "example.com/app/registry"

func uninitParenSlice() {
    var value ([]*registry.FieldResult)
    var ok bool
    value, ok = registry.SliceField()
    if ok { _ = value }
}

func uninitParenPtr() {
    var value ((*registry.FieldResult))
    var ok bool
    value, ok = registry.PointerField()
    if ok { _ = value }
}
"#;
    for callable in ["SliceField", "PointerField"] {
        let result = run_registry_query(zero_typedef_paren_source, callable);
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{callable} paren: {result:#?}"
        );
        let [item] = result.results.as_slice() else {
            panic!("one paren contract for {callable}: {result:#?}");
        };
        let value = call_result_contract_value(&item.value);
        assert_eq!(value.use_validation, Some("unused"), "{value:#?}");
        assert_eq!(
            value.use_validation_coverage,
            Some("exhaustive"),
            "{value:#?}"
        );
    }

    // Control cases: interface boxing (`Byte` -> `any`) and unresolved non-nil-zero generic
    // nominal types (`registry.Box[int]`) remain open rather than spuriously exhausting.
    for (callable, declared_type) in [("Byte", "any"), ("BoxField", "registry.Box[int]")] {
        let control_source = format!(
            "package main\nimport registry \"example.com/app/registry\"\nfunc use() {{\n    var value {declared_type}\n    var ok bool\n    value, ok = registry.{callable}()\n    if ok {{ _ = value }}\n}}\n"
        );
        let result = run_registry_query(&control_source, callable);
        assert_ne!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{callable} ({declared_type}): {result:#?}"
        );
        let [item] = result.results.as_slice() else {
            panic!("one control contract for {callable} ({declared_type}): {result:#?}");
        };
        let value = call_result_contract_value(&item.value);
        assert_eq!(
            value.use_validation,
            Some("unknown"),
            "{callable} ({declared_type}): {value:#?}"
        );
        assert_eq!(
            value.use_validation_coverage,
            Some("open"),
            "{callable} ({declared_type}): {value:#?}"
        );
    }
}

#[test]
fn conditional_dynamic_write_condition_names_each_possible_write_site() {
    // The write stays on a generic method rather than a PEP 695 class, whose
    // implicit typing.Generic factory this unresolved setattr would keep open.
    let (_project, workspace) = type_flow_workspace_with_source(concat!(
        "class ContinuousSpace:\n    pass\n\n",
        "class Unbounded:\n",
        "    def write[A](self, agent: A, name, value):\n",
        "        setattr(agent, name, value)\n\n",
        "def check_space():\n",
        "    return ContinuousSpace()._agent_to_index\n",
    ));
    let mut query = type_flow_query("check_space", "absent_member");
    query["steps"][1]["finding_proof"] = json!("conditional");
    let query = CodeQuery::from_json(&query).expect("conditional absent-member query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let [item] = result.results.as_slice() else {
        panic!("the unbounded write yields one Conditional finding: {result:#?}");
    };
    let CodeQueryResultValue::AbsentMemberFinding { value } = &item.value else {
        panic!("absent_member returns its typed row: {item:#?}");
    };
    assert_eq!(value.proof, "conditional");
    let condition = value.condition.as_deref().expect("Conditional condition");
    assert!(
        condition.contains("unless one of the dynamic writes at app.py:6:")
            && condition.contains("installs `_agent_to_index`"),
        "the condition names the possible write site and member: {condition}"
    );
}

#[test]
fn field_slot_profile_reopens_persisted_index_without_rebuild_or_republication() {
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", TYPE_FLOW_PURPOSE_FIXTURE)
        .build();
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "read_config" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "class_set" }
        ],
        "result_detail": "full"
    }))
    .expect("profile query");

    let cold_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("cold persisted workspace builds");
    activate_type_flow_builtins(&cold_workspace);
    let cold = execute_workspace_request(
        &cold_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    drop(cold_workspace);

    let warm_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("warm persisted workspace builds");
    activate_type_flow_builtins(&warm_workspace);
    let warm = execute_workspace_request(
        &warm_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let (CodeQueryResponse::Profile(cold), CodeQueryResponse::Profile(warm)) = (cold, warm) else {
        panic!("profile-mode queries return profiles");
    };
    assert_eq!(
        serde_json::to_value(&cold.result.results).expect("cold rows serialize"),
        serde_json::to_value(&warm.result.results).expect("warm rows serialize"),
        "persistent field-slot reuse must preserve canonical rows"
    );
    for result in [&cold.result, &warm.result] {
        assert!(
            result.diagnostics.iter().all(|diagnostic| !matches!(
                diagnostic.code(),
                CodeQueryDiagnosticCode::Cancelled
                    | CodeQueryDiagnosticCode::SemanticProviderFailed
            )),
            "field-slot persistence must not introduce failure diagnostics: {result:#?}"
        );
    }

    let cold = cold.work.semantic.type_flow;
    assert_eq!(cold.field_slot_builds, 1, "{cold:#?}");
    assert_eq!(cold.field_slot_memory_hits, 0, "{cold:#?}");
    assert_eq!(cold.field_slot_persistence_hits, 0, "{cold:#?}");
    assert_eq!(cold.field_slot_persistence_misses, 1, "{cold:#?}");
    assert_eq!(cold.field_slot_persistence_rejections, 0, "{cold:#?}");
    assert_eq!(cold.field_slot_publications, 1, "{cold:#?}");

    let warm = warm.work.semantic.type_flow;
    assert_eq!(warm.field_slot_builds, 0, "{warm:#?}");
    assert_eq!(warm.field_slot_memory_hits, 0, "{warm:#?}");
    assert_eq!(warm.field_slot_persistence_hits, 1, "{warm:#?}");
    assert_eq!(warm.field_slot_persistence_misses, 0, "{warm:#?}");
    assert_eq!(warm.field_slot_persistence_rejections, 0, "{warm:#?}");
    assert_eq!(warm.field_slot_publications, 0, "{warm:#?}");
}

#[test]
fn finding_free_root_result_persistence_reopens_before_discovery_and_serves_both_projections() {
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", "class Missing:\n    pass\ndef normalize(items):\n    ''.strip()\n    item = items[0]\n    if isinstance(item, Missing):\n        return item.absent\n")
        .build();
    let branch = json!({
        "languages": ["python"],
        "match": { "kind": "function", "name": "normalize" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "class_set" }
        ]
    });
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "union": [branch.clone(), branch],
        "result_detail": "full"
    }))
    .expect("combined type-flow profile query");

    let cold_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("cold persisted workspace builds");
    activate_type_flow_builtins(&cold_workspace);
    let cold = execute_workspace_request(
        &cold_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let cold_store_snapshot = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        cold_workspace
            .store()
            .expect("persisted workspace has a store")
            .as_ref(),
    )
    .class_set_root_result_store_snapshot_for_test()
    .expect("cold root-result store snapshot");
    assert_eq!(cold_store_snapshot.generations.len(), 1);
    assert_eq!(cold_store_snapshot.results.len(), 1);
    assert!(!cold_store_snapshot.results[0].result.rows.is_empty());
    drop(cold_workspace);

    let warm_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("warm persisted workspace builds");
    activate_type_flow_builtins(&warm_workspace);
    assert_eq!(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm_workspace
                .store()
                .expect("persisted workspace has a store")
                .as_ref()
        )
        .class_set_root_result_store_snapshot_for_test()
        .expect("pre-hit root-result store snapshot"),
        cold_store_snapshot
    );
    let warm = execute_workspace_request(
        &warm_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let absent_query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "normalize" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "absent_member" }
        ],
        "result_detail": "full"
    }))
    .expect("absent-member profile query");
    let warm_absent = execute_workspace_request(
        &warm_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &absent_query,
    );
    assert_eq!(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm_workspace
                .store()
                .expect("persisted workspace has a store")
                .as_ref()
        )
        .class_set_root_result_store_snapshot_for_test()
        .expect("post-hit root-result store snapshot"),
        cold_store_snapshot,
        "durable hits must not mutate rows or published_at"
    );
    let (CodeQueryResponse::Profile(cold), CodeQueryResponse::Profile(warm)) = (cold, warm) else {
        panic!("profile-mode queries return profiles");
    };
    let CodeQueryResponse::Profile(warm_absent) = warm_absent else {
        panic!("profile-mode query returns a profile");
    };
    assert!(
        cold.result.results.iter().any(|item| matches!(
            &item.value,
            CodeQueryResultValue::ClassSetRow { value }
                if value.class.as_deref() == Some("builtins.str")
                    && value.origin == "external"
                    && value.status == "known"
        )),
        "the cold solve must publish a nonempty known external projection: {cold:#?}"
    );
    assert!(
        cold.result.results.iter().any(|item| matches!(
            &item.value,
            CodeQueryResultValue::ClassSetRow { value }
                if value.class.as_deref() == Some("app.Missing")
                    && value.guard_only == Some(true)
        )),
        "guard-only evidence survives the projection: {cold:#?}"
    );
    assert!(
        cold.result
            .render_text()
            .contains("membership from guard only")
    );
    let guarded = cold
        .result
        .results
        .iter()
        .find(|item| {
            matches!(
                &item.value, CodeQueryResultValue::ClassSetRow { value }
                    if value.class.as_deref() == Some("app.Missing")
            )
        })
        .expect("guarded class row");
    assert!(matches!(
        guarded.value.row().field("guard_only"),
        Ok(Some(CodeQueryRowScalarRef::Boolean(true)))
    ));
    assert_eq!(
        serde_json::to_value(&cold.result.results).expect("cold rows serialize"),
        serde_json::to_value(&warm.result.results).expect("warm rows serialize"),
        "durable rows retain IDs, ordering, classes, reasons, status, and source ranges"
    );
    assert_eq!(
        serde_json::to_value(&cold.result.diagnostics).expect("cold diagnostics serialize"),
        serde_json::to_value(&warm.result.diagnostics).expect("warm diagnostics serialize")
    );

    let cold = cold.work.semantic.type_flow;
    // The union's second branch is a second semantic window. Handle-keyed
    // caches close with the first window, so that branch reopens the result
    // the first branch just published instead of reusing a query-local cache.
    assert_eq!(cold.root_result_persistence_hits, 1, "{cold:#?}");
    assert_eq!(cold.root_result_persistence_misses, 1, "{cold:#?}");
    assert_eq!(cold.root_result_persistence_rejections, 0, "{cold:#?}");
    assert_eq!(cold.root_result_store_failures, 0, "{cold:#?}");
    assert_eq!(cold.root_result_publications, 1, "{cold:#?}");
    assert_eq!(cold.solves, 1, "{cold:#?}");
    assert_eq!(cold.cache_hits, 0, "{cold:#?}");
    assert_eq!(cold.finding_rows, 0, "{cold:#?}");

    let warm = warm.work.semantic.type_flow;
    // Each union branch is its own semantic window, and both serve the
    // durable result before discovery.
    assert_eq!(warm.root_result_persistence_hits, 2, "{warm:#?}");
    assert_eq!(warm.root_result_persistence_misses, 0, "{warm:#?}");
    assert_eq!(warm.root_result_persistence_rejections, 0, "{warm:#?}");
    assert_eq!(warm.root_result_store_failures, 0, "{warm:#?}");
    assert_eq!(warm.root_result_publications, 0, "{warm:#?}");
    assert_eq!(warm.solves, 0, "{warm:#?}");
    assert_eq!(warm.cache_hits, 0, "{warm:#?}");
    assert_eq!(warm.snapshot_cache_hits, 0, "{warm:#?}");
    assert_eq!(warm.snapshot_cache_misses, 0, "{warm:#?}");
    assert_eq!(warm.dispatch_cache_hits, 0, "{warm:#?}");
    assert_eq!(warm.dispatch_cache_misses, 0, "{warm:#?}");
    assert_eq!(warm.binding_cache_hits, 0, "{warm:#?}");
    assert_eq!(warm.binding_cache_misses, 0, "{warm:#?}");
    assert_eq!(warm.summary_cache_hits, 0, "{warm:#?}");
    assert_eq!(warm.summary_cache_misses, 0, "{warm:#?}");
    assert_eq!(warm.root_summary_cache_hits, 0, "{warm:#?}");
    assert_eq!(warm.root_summary_observation_rejections, 0, "{warm:#?}");
    assert_eq!(warm.published_summaries, 0, "{warm:#?}");
    assert!(warm.summary_profile.is_empty(), "{warm:#?}");
    assert_eq!(warm.class_set_rows, cold.class_set_rows, "{warm:#?}");
    assert!(warm.class_set_rows > 0, "{warm:#?}");
    assert_eq!(warm.finding_rows, 0, "{warm:#?}");

    assert!(warm_absent.result.results.is_empty(), "{warm_absent:#?}");
    let warm_absent = warm_absent.work.semantic.type_flow;
    assert_eq!(
        warm_absent.root_result_persistence_hits, 1,
        "{warm_absent:#?}"
    );
    assert_eq!(warm_absent.solves, 0, "{warm_absent:#?}");
    assert_eq!(warm_absent.finding_rows, 0, "{warm_absent:#?}");
}

#[test]
fn finding_free_root_result_persistence_preserves_multiple_unknown_reason_order() {
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file(
            "app.py",
            "def commit(message, marker):\n    return message.split(marker)[0].rstrip()\n",
        )
        .build();
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "commit" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "class_set" }
        ],
        "result_detail": "full"
    }))
    .expect("class-set profile query");

    let mut runs = Vec::new();
    for _ in 0..2 {
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("persisted workspace builds");
        activate_type_flow_builtins(&workspace);
        let response = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let CodeQueryResponse::Profile(profile) = response else {
            panic!("profile-mode query returns a profile");
        };
        runs.push(profile);
    }
    let origins = |profile: &CodeQueryProfile| {
        profile
            .result
            .results
            .iter()
            .map(|item| {
                let CodeQueryResultValue::ClassSetRow { value } = &item.value else {
                    panic!("class_set returns typed rows: {item:#?}");
                };
                value.origin.clone()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        origins(&runs[0]),
        vec![
            "unknown:root_parameter".to_string(),
            "unknown:unmodeled_load".to_string(),
        ],
        "the root receiver and indexed element retain independent Unknown reasons; \
         an indexed load does not inherit the split call's container classification"
    );
    assert_eq!(
        serde_json::to_value(&runs[0].result.results).unwrap(),
        serde_json::to_value(&runs[1].result.results).unwrap(),
        "cold projection and store canonicalization use one atom order"
    );
    assert_eq!(
        runs[0].work.semantic.type_flow.root_result_publications, 1,
        "{:#?}",
        runs[0]
    );
    assert_eq!(
        runs[1].work.semantic.type_flow.root_result_persistence_hits, 1,
        "{:#?}",
        runs[1]
    );
    assert_eq!(runs[1].work.semantic.type_flow.solves, 0, "{:#?}", runs[1]);
}

#[test]
fn root_result_persistence_misses_when_non_root_workspace_content_changes() {
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", "def normalize():\n    return ''.strip()\n")
        .file("sibling.py", "VALUE = 1\n")
        .build();
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "normalize" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "class_set" }
        ],
        "result_detail": "full"
    }))
    .expect("class-set profile query");

    let cold_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("cold persisted workspace builds");
    activate_type_flow_builtins(&cold_workspace);
    let cold = execute_workspace_request(
        &cold_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let CodeQueryResponse::Profile(cold) = cold else {
        panic!("profile-mode query returns a profile");
    };
    assert_eq!(
        cold.work.semantic.type_flow.root_result_publications, 1,
        "{cold:#?}"
    );
    let expected = serde_json::to_value(&cold.result.results).expect("cold rows serialize");
    let before = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        cold_workspace
            .store()
            .expect("persisted workspace has a store")
            .as_ref(),
    )
    .class_set_root_result_store_snapshot_for_test()
    .expect("cold root-result snapshot");
    assert_eq!(before.results.len(), 1);
    drop(cold_workspace);

    project
        .file("sibling.py")
        .write("VALUE = 2\n")
        .expect("edit non-root file");
    project.commit("change sibling only");
    let changed_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("changed persisted workspace builds");
    activate_type_flow_builtins(&changed_workspace);
    let changed = execute_workspace_request(
        &changed_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let CodeQueryResponse::Profile(changed) = changed else {
        panic!("profile-mode query returns a profile");
    };
    assert_eq!(
        serde_json::to_value(&changed.result.results).unwrap(),
        expected,
        "a non-root edit rotates the generation without changing the root projection"
    );
    let changed_work = changed.work.semantic.type_flow;
    assert_eq!(
        changed_work.root_result_persistence_hits, 0,
        "{changed_work:#?}"
    );
    assert_eq!(
        changed_work.root_result_persistence_misses, 1,
        "{changed_work:#?}"
    );
    assert_eq!(
        changed_work.root_result_publications, 1,
        "{changed_work:#?}"
    );
    assert_eq!(changed_work.solves, 1, "{changed_work:#?}");

    let after = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        changed_workspace
            .store()
            .expect("persisted workspace has a store")
            .as_ref(),
    )
    .class_set_root_result_store_snapshot_for_test()
    .expect("changed root-result snapshot");
    assert_eq!(after.generations.len(), 2);
    assert_eq!(after.results.len(), 2);
    assert_eq!(
        after.results[0].result.key.root_public_digest,
        after.results[1].result.key.root_public_digest,
        "the unchanged root keeps its public identity"
    );
    assert_ne!(
        after.results[0]
            .result
            .key
            .generation
            .workspace_content_digest,
        after.results[1]
            .result
            .key
            .generation
            .workspace_content_digest,
        "the sibling edit rotates the whole-workspace generation"
    );
}

#[test]
fn zero_row_finding_free_root_result_persistence_reopens_as_a_hit() {
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", "def idle():\n    return 1\n")
        .build();
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "idle" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "class_set" }
        ],
        "result_detail": "full"
    }))
    .expect("class-set profile query");

    let mut work = Vec::new();
    for _ in 0..2 {
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("persisted workspace builds");
        activate_type_flow_builtins(&workspace);
        let response = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let CodeQueryResponse::Profile(profile) = response else {
            panic!("profile-mode query returns a profile");
        };
        assert!(profile.result.results.is_empty(), "{profile:#?}");
        work.push(profile.work.semantic.type_flow);
    }
    assert_eq!(work[0].root_result_publications, 1, "{:#?}", work[0]);
    assert_eq!(work[0].solves, 1, "{:#?}", work[0]);
    assert_eq!(work[1].root_result_persistence_hits, 1, "{:#?}", work[1]);
    assert_eq!(work[1].solves, 0, "{:#?}", work[1]);
}

#[test]
fn finding_bearing_root_result_persistence_never_publishes() {
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", TYPE_FLOW_PURPOSE_FIXTURE)
        .build();
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "read_config" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "absent_member" }
        ],
        "result_detail": "full"
    }))
    .expect("absent-member profile query");

    let mut runs = Vec::new();
    for _ in 0..2 {
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("persisted workspace builds");
        activate_type_flow_builtins(&workspace);
        let response = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let CodeQueryResponse::Profile(profile) = response else {
            panic!("profile-mode query returns a profile");
        };
        runs.push(profile);
    }
    assert_eq!(
        serde_json::to_value(&runs[0].result.results).unwrap(),
        serde_json::to_value(&runs[1].result.results).unwrap()
    );
    for run in runs {
        let work = run.work.semantic.type_flow;
        assert_eq!(work.root_result_persistence_hits, 0, "{work:#?}");
        assert_eq!(work.root_result_persistence_misses, 1, "{work:#?}");
        assert_eq!(work.root_result_publications, 0, "{work:#?}");
        assert_eq!(work.solves, 1, "{work:#?}");
        assert_eq!(work.finding_rows, 1, "{work:#?}");
    }
}

#[test]
fn root_result_persistence_store_failure_falls_back_without_mutating_durable_rows() {
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", TYPE_FLOW_PURPOSE_FIXTURE)
        .build();
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "normalize" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "class_set" }
        ],
        "result_detail": "full"
    }))
    .expect("class-set profile query");
    let cold_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("cold persisted workspace builds");
    activate_type_flow_builtins(&cold_workspace);
    let cold = execute_workspace_request(
        &cold_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let CodeQueryResponse::Profile(cold) = cold else {
        panic!("profile-mode query returns a profile");
    };
    assert_eq!(
        cold.work.semantic.type_flow.root_result_publications, 1,
        "{cold:#?}"
    );
    drop(cold_workspace);

    let warm_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("warm persisted workspace builds");
    activate_type_flow_builtins(&warm_workspace);
    let store = warm_workspace
        .store()
        .expect("persisted workspace has a store");
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .set_class_set_root_result_operational_failure_for_test(true);
    let flow_state = brokk_bifrost_flow::FlowWorkspaceState::new();
    let fallback = execute_workspace_request(&warm_workspace, &flow_state, &query);
    let CodeQueryResponse::Profile(fallback) = fallback else {
        panic!("profile-mode query returns a profile");
    };
    assert_eq!(
        serde_json::to_value(&cold.result.results).unwrap(),
        serde_json::to_value(&fallback.result.results).unwrap(),
        "an operational store failure falls back to the ordinary exact solve"
    );
    assert!(
        fallback
            .result
            .diagnostics
            .iter()
            .all(|diagnostic| !matches!(
                diagnostic.code(),
                CodeQueryDiagnosticCode::Cancelled
                    | CodeQueryDiagnosticCode::SemanticProviderFailed
            ))
    );
    let fallback_work = fallback.work.semantic.type_flow;
    assert_eq!(
        fallback_work.root_result_store_failures, 1,
        "{fallback_work:#?}"
    );
    assert_eq!(
        fallback_work.root_result_persistence_hits, 0,
        "{fallback_work:#?}"
    );
    assert_eq!(
        fallback_work.root_result_publications, 0,
        "{fallback_work:#?}"
    );
    assert_eq!(fallback_work.solves, 1, "{fallback_work:#?}");

    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .set_class_set_root_result_operational_failure_for_test(false);
    let recovered = execute_workspace_request(&warm_workspace, &flow_state, &query);
    let CodeQueryResponse::Profile(recovered) = recovered else {
        panic!("profile-mode query returns a profile");
    };
    assert_eq!(
        serde_json::to_value(&cold.result.results).unwrap(),
        serde_json::to_value(&recovered.result.results).unwrap()
    );
    let recovered = recovered.work.semantic.type_flow;
    assert_eq!(recovered.root_result_persistence_hits, 1, "{recovered:#?}");
    assert_eq!(recovered.root_result_store_failures, 0, "{recovered:#?}");
    assert_eq!(recovered.root_result_publications, 0, "{recovered:#?}");
    assert_eq!(recovered.solves, 0, "{recovered:#?}");
}

#[test]
fn root_result_persistence_corrupt_and_overcap_rows_fall_back_and_repair_atomically() {
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", "def normalize():\n    return ''.strip()\n")
        .build();
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "normalize" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "class_set" }
        ],
        "result_detail": "full"
    }))
    .expect("class-set profile query");
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("persisted workspace builds");
    activate_type_flow_builtins(&workspace);
    let run = || {
        let response = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let CodeQueryResponse::Profile(profile) = response else {
            panic!("profile-mode query returns a profile");
        };
        profile
    };

    let cold = run();
    assert_eq!(
        cold.work.semantic.type_flow.root_result_publications, 1,
        "{cold:#?}"
    );
    let expected = serde_json::to_value(&cold.result.results).expect("cold rows serialize");
    let store = workspace.store().expect("persisted workspace has a store");

    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .corrupt_only_class_set_root_result_content_digest_for_test()
        .expect("corrupt sole retained digest");
    let corrupt = run();
    assert_eq!(
        serde_json::to_value(&corrupt.result.results).unwrap(),
        expected
    );
    let corrupt_work = corrupt.work.semantic.type_flow;
    assert_eq!(
        corrupt_work.root_result_persistence_rejections, 1,
        "{corrupt_work:#?}"
    );
    assert_eq!(
        corrupt_work.root_result_store_failures, 0,
        "{corrupt_work:#?}"
    );
    assert_eq!(
        corrupt_work.root_result_publications, 1,
        "{corrupt_work:#?}"
    );
    assert_eq!(corrupt_work.solves, 1, "{corrupt_work:#?}");

    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .oversize_only_class_set_root_result_row_count_for_test()
        .expect("oversize sole retained row count");
    let overcap = run();
    assert_eq!(
        serde_json::to_value(&overcap.result.results).unwrap(),
        expected
    );
    let overcap_work = overcap.work.semantic.type_flow;
    assert_eq!(
        overcap_work.root_result_persistence_rejections, 1,
        "{overcap_work:#?}"
    );
    assert_eq!(
        overcap_work.root_result_store_failures, 0,
        "{overcap_work:#?}"
    );
    assert_eq!(
        overcap_work.root_result_publications, 1,
        "{overcap_work:#?}"
    );
    assert_eq!(overcap_work.solves, 1, "{overcap_work:#?}");

    let recovered = run();
    assert_eq!(
        serde_json::to_value(&recovered.result.results).unwrap(),
        expected
    );
    let recovered = recovered.work.semantic.type_flow;
    assert_eq!(recovered.root_result_persistence_hits, 1, "{recovered:#?}");
    assert_eq!(recovered.root_result_publications, 0, "{recovered:#?}");
    assert_eq!(recovered.solves, 0, "{recovered:#?}");
}

#[test]
#[hardwon("#11775: a store failure must not leave an authoritative class-set root")]
fn field_slot_store_failure_refuses_root_without_publishing_a_memory_hit() {
    let project = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", TYPE_FLOW_PURPOSE_FIXTURE)
        .build();
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "read_config" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "class_set" }
        ],
        "result_detail": "full"
    }))
    .expect("profile query");

    let cold_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("cold persisted workspace builds");
    activate_type_flow_builtins(&cold_workspace);
    let cold = execute_workspace_request(
        &cold_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let CodeQueryResponse::Profile(cold) = cold else {
        panic!("profile-mode query returns a profile");
    };
    assert_eq!(
        cold.work.semantic.type_flow.field_slot_publications, 1,
        "{cold:#?}"
    );
    drop(cold_workspace);

    let warm_workspace =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("warm persisted workspace builds");
    activate_type_flow_builtins(&warm_workspace);
    let store = warm_workspace
        .store()
        .expect("persisted workspace has a store");
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .set_class_set_field_slot_operational_failure_for_test(true);
    let flow_state = brokk_bifrost_flow::FlowWorkspaceState::new();
    let failed_store = execute_workspace_request(&warm_workspace, &flow_state, &query);
    let CodeQueryResponse::Profile(failed_store) = failed_store else {
        panic!("profile-mode query returns a profile");
    };
    // Field-slot fallback can recompute locally, but #11775 refuses the failed
    // root. Only the fresh request after disabling the fault may publish rows.
    assert!(
        matches!(
            failed_store.result.completion(),
            CodeQueryCompletion::Incomplete { ref codes }
                if codes.contains(&CodeQueryDiagnosticCode::SemanticProviderFailed)
        ),
        "{failed_store:#?}"
    );
    assert!(
        failed_store.result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::SemanticProviderFailed
                && diagnostic.impact() == CodeQueryDiagnosticImpact::Incomplete
                && matches!(
                    diagnostic.incompleteness(),
                    Incompleteness::Operational(DerivationExecutionCause::Provider)
                )
        }),
        "{failed_store:#?}"
    );
    assert!(failed_store.result.results.is_empty(), "{failed_store:#?}");
    let failed_work = failed_store.work.semantic.type_flow;
    assert_eq!(failed_work.root_result_publications, 0, "{failed_work:#?}");
    assert_eq!(failed_work.field_slot_builds, 1, "{failed_work:#?}");
    assert_eq!(failed_work.field_slot_memory_hits, 0, "{failed_work:#?}");
    assert_eq!(
        failed_work.field_slot_persistence_hits, 0,
        "{failed_work:#?}"
    );
    assert_eq!(
        failed_work.field_slot_persistence_misses, 0,
        "{failed_work:#?}"
    );
    assert_eq!(
        failed_work.field_slot_persistence_rejections, 0,
        "an operational failure is not rejected persisted evidence: {failed_work:#?}"
    );
    assert_eq!(failed_work.field_slot_publications, 0, "{failed_work:#?}");
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .set_class_set_field_slot_operational_failure_for_test(false);
    let recovered = execute_workspace_request(&warm_workspace, &flow_state, &query);
    let CodeQueryResponse::Profile(recovered) = recovered else {
        panic!("profile-mode query returns a profile");
    };
    assert_eq!(recovered.result.completion(), CodeQueryCompletion::Complete);
    assert_eq!(
        serde_json::to_value(&recovered.result.results).expect("recovered rows serialize"),
        serde_json::to_value(&cold.result.results).expect("cold rows serialize")
    );
    let recovered = recovered.work.semantic.type_flow;
    assert_eq!(recovered.field_slot_builds, 0, "{recovered:#?}");
    assert_eq!(recovered.field_slot_memory_hits, 0, "{recovered:#?}");
    assert_eq!(
        recovered.field_slot_persistence_hits, 1,
        "a failed durable acquisition must not leave a ready memory value: {recovered:#?}"
    );
    assert_eq!(recovered.field_slot_persistence_misses, 0, "{recovered:#?}");
    assert_eq!(
        recovered.field_slot_persistence_rejections, 0,
        "{recovered:#?}"
    );
    assert_eq!(recovered.field_slot_publications, 0, "{recovered:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#5113: point traversal work caused false semantic-budget exhaustion"
)]
fn semantic_scan_work_does_not_exhaust_the_resident_point_grant() {
    let (_project, workspace) = type_flow_workspace();
    let query = CodeQuery::from_json(&json!({
        "execution_mode": "profile",
        "languages": ["python"],
        "match": { "kind": "function", "name": "normalize" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "class_set" }
        ],
        "result_detail": "full"
    }))
    .expect("profile query");
    let response = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
        CodeQueryExecutionLimits {
            semantic: CodeQuerySemanticLimits {
                rows_per_dimension: Some(CodeQuerySemanticRowLimits::from_rows(|dimension| {
                    if dimension == SemanticBudgetDimension::ProgramPoints {
                        // This fixture retains 28 points but visits more than
                        // 30 during solving. Only retained points spend this
                        // grant; repeated visits remain work telemetry.
                        30
                    } else {
                        1 << 20
                    }
                })),
                ..CodeQuerySemanticLimits::default()
            },
            ..CodeQueryExecutionLimits::default()
        },
    );
    let CodeQueryResponse::Profile(profile) = response else {
        panic!("a profile-mode query returns its profile: {response:#?}");
    };
    assert!(
        !profile.work.semantic.budget_exhausted,
        "scan work cannot exhaust a resident grant: {profile:#?}"
    );
    assert!(
        !profile
            .result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::SemanticBudgetExhausted),
        "no false budget diagnostic is raised: {profile:#?}"
    );
    assert!(profile.work.semantic.resident_peaks.program_points <= 30);
    assert!(profile.work.semantic.root_work_peaks.program_points > 30);
    let origins: Vec<&str> = profile
        .result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::ClassSetRow { value } => Some(value.origin.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        origins.contains(&"unknown:root_parameter"),
        "the unresolved root parameter keeps its actual reason: {origins:?}"
    );
}

/// The reviewed try-acquire protocol pack shared by the TryLock guard tests:
/// sync.Mutex and sync.RWMutex with the call-result-true acquisition condition
/// on TryLock and TryRLock (issue #3369).
/// The reviewed conditional-spawn protocol pack shared by the TryGo guard
/// tests: `golang.org/x/sync/errgroup.Group` with `Go` spawning
/// unconditionally, `Wait` joining the group, and `TryGo` spawning exactly
/// when the call's boolean result reports that it did (issue #3371).
/// The reviewed timer protocol pack shared by the timer stop tests:
/// `time.AfterFunc` spawning with its timer, `Timer.Stop` cancelling on a
/// true result, and `Timer.Reset` re-arming (issue #3382).
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "fb68a2103438: prove repeated boxed integral conditions while leaving floating-point conditions open"
)]
fn java_repetition_projects_primitive_and_boxed_proofs_and_floating_gap() {
    let query = CodeQuery::from_source(
        "(branch-relations :relation [repeated-condition] (language java (if)))",
    )
    .expect("typed repeated-condition query");
    for (source, verdict, reason) in [
        (
            "class Sample { int f(int x, boolean ready) { if (ready && x > 5) return 1; else if (ready && x > 5) return 2; return 0; } }",
            "proven",
            None,
        ),
        (
            "class Sample { int f(Integer x) { if (x > 5) return 1; else if (x > 5) return 2; return 0; } }",
            "proven",
            None,
        ),
        (
            "class Sample { int f(Double x) { if (x > 5) return 1; else if (x > 5) return 2; return 0; } }",
            "open",
            Some("unsupported_condition"),
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Java)
            .file("Sample.java", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(
            result.results.len(),
            1,
            "{source}: {}",
            result.render_text()
        );
        let CodeQueryResultValue::BranchRelation { value } = &result.results[0].value else {
            panic!("expected branch relation row");
        };
        assert_eq!(value.verdict, verdict, "{source}: {}", result.render_text());
        assert_eq!(value.reason, reason, "{source}: {}", result.render_text());
        assert!(!value.owner_id.is_empty());
        assert!(value.earlier_ordinal < value.later_ordinal);
    }
}

#[test]
fn branch_relation_step_projects_boolean_return_orientation() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Sample.java",
            "class Sample { static boolean f(boolean x) { if (x) return false; else return true; } }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_source("(branch-relations :relation [redundant-boolean-return] (if))")
            .expect("typed branch query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.diagnostics.is_empty(), "{}", result.render_text());
    assert_eq!(result.results.len(), 1, "{}", result.render_text());
    let CodeQueryResultValue::BranchRelation { value } = &result.results[0].value else {
        panic!("expected branch relation row");
    };
    assert_eq!(value.relation, "redundant_boolean_return");
    assert_eq!(value.verdict, "proven");
    assert_eq!(value.orientation, Some("negated_condition"));
}

#[test]
fn branch_relation_step_does_not_reuse_stale_integer_facts_after_updates() {
    for (update, expected_orientation) in [
        ("x++;", None),
        ("x += 1;", None),
        ("x = 1;", Some("always_true")),
    ] {
        let source = format!(
            "class Sample {{ int f(int x) {{ if (x > 5) {{ {update} if (x < 3) return 1; }} return 0; }} }}"
        );
        let project = InlineTestProject::with_language(Language::Java)
            .file("Sample.java", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query =
            CodeQuery::from_source("(branch-relations :relation [contradictory-condition] (if))")
                .expect("typed branch query");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let inner = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::BranchRelation { value } => Some(value),
                _ => None,
            })
            .max_by_key(|value| value.owner_range.start_column)
            .expect("inner if produces a branch relation row");
        match expected_orientation {
            Some(orientation) => {
                assert_eq!(
                    inner.verdict,
                    "proven",
                    "{update}: {}",
                    result.render_text()
                );
                assert_eq!(
                    inner.orientation,
                    Some(orientation),
                    "{update}: {}",
                    result.render_text()
                );
            }
            None => assert_ne!(
                inner.verdict,
                "proven",
                "{update}: {}",
                result.render_text()
            ),
        }
    }
}

#[test]
fn branch_relation_step_qualifies_compound_java_conditions() {
    for (source, verdict, orientation, reason) in [
        (
            "class Sample { int f(int x) { if (x > 5 && x < 3) return 1; return 2; } }",
            "proven",
            Some("always_false"),
            None,
        ),
        (
            "class Sample { int f(int x) { if (x > 5 && x < 7) return 1; return 2; } }",
            "distinct",
            None,
            None,
        ),
        (
            "class Sample { int f(Object x) { if (x == null || x != null) return 1; return 2; } }",
            "proven",
            Some("always_true"),
            None,
        ),
        (
            "class Sample { int f(Object x, Object y) { if (x == null || y != null) return 1; return 2; } }",
            "distinct",
            None,
            None,
        ),
        (
            // The arithmetic operand refines nothing; both terminals stay
            // feasible, and that operand is undecided.
            "class Sample { int f(int x) { if (x * 2 > 5 && x < 3) return 1; return 2; } }",
            "open",
            None,
            Some("unknown_scalar"),
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Java)
            .file("Sample.java", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query =
            CodeQuery::from_source("(branch-relations :relation [contradictory-condition] (if))")
                .expect("typed branch query");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(
            result.results.len(),
            1,
            "{source}: {}",
            result.render_text()
        );
        let CodeQueryResultValue::BranchRelation { value } = &result.results[0].value else {
            panic!("expected branch relation row");
        };
        assert_eq!(value.verdict, verdict, "{source}: {}", result.render_text());
        assert_eq!(
            value.orientation,
            orientation,
            "{source}: {}",
            result.render_text()
        );
        assert_eq!(value.reason, reason, "{source}: {}", result.render_text());
        assert_eq!(
            result.diagnostics.is_empty(),
            reason.is_none(),
            "{source}: {}",
            result.render_text()
        );
    }
}

/// The contradictory-condition rows of `source`, ordered by owner position.
fn contradictory_condition_rows(
    language: Language,
    path: &str,
    source: &str,
) -> Vec<(&'static str, Option<&'static str>, Option<&'static str>)> {
    let project = InlineTestProject::with_language(language)
        .file(path, source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_source("(branch-relations :relation [contradictory-condition] (if))")
            .expect("typed branch query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let mut rows = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::BranchRelation { value } => Some((
                (value.owner_range.start_line, value.owner_range.start_column),
                value.later_ordinal,
                (value.verdict, value.orientation, value.reason),
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|(position, ordinal, _)| (*position, *ordinal));
    rows.into_iter().map(|(_, _, row)| row).collect()
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#6415: compound assignment left the target's scalar fact unchanged"
)]
fn branch_relation_step_forgets_rust_compound_assignment_scalar_values() {
    for (source, forbidden) in [
        (
            "fn f(mask: u8) { let mut x: u8 = 0; let mut y: u8 = 7; x |= mask; if x == 0 { y = 1; } let _ = y; }",
            "always_true",
        ),
        (
            "fn f(mask: u8) { let mut x: u8 = 0; let mut y: u8 = 7; x += mask; if x == 0 { y = 1; } let _ = y; }",
            "always_true",
        ),
        (
            "fn f() { let mut x: u8 = 5; x -= 3; if x == 2 {} }",
            "always_false",
        ),
    ] {
        let rows = contradictory_condition_rows(Language::Rust, "sample.rs", source);
        eprintln!("{source}: {rows:?}");
        assert_eq!(rows.len(), 1, "{source}: {rows:?}");
        assert_ne!(rows[0].1, Some(forbidden), "{source}: {rows:?}");
        assert!(
            rows[0].0 == "open" || rows[0] == ("distinct", None, None),
            "{source}: {rows:?}"
        );
    }
}

#[test]
fn branch_relation_step_qualifies_compound_conditions_in_every_pilot_language() {
    let always_false = ("proven", Some("always_false"), None);
    let always_true = ("proven", Some("always_true"), None);
    for (language, path, source, expected) in [
        (
            Language::JavaScript,
            "sample.js",
            "function f(x) { if (x === null && x !== null) return 1; return 2; }",
            vec![always_false],
        ),
        (
            Language::JavaScript,
            "sample.js",
            "function f(x) { if ((x === null) || x !== null) { return 1; } else { return 2; } }",
            vec![always_true],
        ),
        (
            Language::JavaScript,
            "sample.js",
            "function f(x, y) { if (x === null && y !== null) return 1; return 2; }",
            vec![("distinct", None, None)],
        ),
        (
            Language::TypeScript,
            "sample.ts",
            "function f(x: unknown) { if (x === null && (x !== null || x !== null)) return 1; return 2; }",
            vec![always_false],
        ),
        (
            Language::Python,
            "sample.py",
            "def f(x):\n    if x is None and x is not None:\n        return 1\n    return 2\n",
            vec![always_false],
        ),
        (
            Language::Python,
            "sample.py",
            "def f(x):\n    if not (x is None or x is not None):\n        return 1\n    else:\n        return 2\n",
            vec![always_false],
        ),
        (
            Language::Python,
            "sample.py",
            "def f(x):\n    if x is None:\n        return 0\n    elif x is not None or x is None:\n        return 1\n    return 2\n",
            vec![("distinct", None, None), always_true],
        ),
    ] {
        assert_eq!(
            contradictory_condition_rows(language, path, source),
            expected,
            "{language:?}: {source}"
        );
    }
}

#[test]
fn branch_relation_step_decides_python_truth_tests_of_known_and_unconstrained_scalars() {
    for (source, expected) in [
        (
            "def f():\n    x = None\n    if x:\n        return 1\n    return 2\n",
            ("proven", Some("always_false"), None),
        ),
        (
            "def f():\n    x = False\n    if not x:\n        return 1\n    return 2\n",
            ("proven", Some("always_true"), None),
        ),
        (
            "def f(x):\n    if x:\n        return 1\n    return 2\n",
            ("distinct", None, None),
        ),
    ] {
        assert_eq!(
            contradictory_condition_rows(Language::Python, "sample.py", source),
            vec![expected],
            "{source}"
        );
    }
}

#[test]
fn branch_relation_step_joins_java_locals_in_their_declared_domain() {
    // Both writes to `x` take the declared int domain, so the join is the
    // whole int range and no value exceeds its maximum.
    let rows = contradictory_condition_rows(
        Language::Java,
        "Sample.java",
        "class Sample { int f(int p, boolean c) { int x; if (c) x = p; else x = 5; if (x > 2147483647) return 1; return 0; } }",
    );
    assert_eq!(
        rows.last(),
        Some(&("proven", Some("always_false"), None)),
        "{rows:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "fb68a2103438: preserve signed and boxed Java integer condition proofs"
)]
fn branch_relation_step_qualifies_signed_java_int_constants() {
    for (source, row_count, verdict, orientation, reason) in [
        (
            "class Sample { int f(int x) { if (x < -1) { if (x > 1) return 1; } return 0; } }",
            2,
            "proven",
            Some("always_false"),
            None,
        ),
        (
            "class Sample { int f(int x) { if (x < -1) { if (x > -3) return 1; } return 0; } }",
            2,
            "distinct",
            None,
            None,
        ),
        (
            "class Sample { int f(int x) { if (x < -1) { if (x == -1) return 1; } return 0; } }",
            2,
            "proven",
            Some("always_false"),
            None,
        ),
        (
            "class Sample { int f(int x) { x = -2; if (x > -1) return 1; return 0; } }",
            1,
            "proven",
            Some("always_false"),
            None,
        ),
        (
            "class Sample { int f() { int x = -2147483648; if (x > -2147483647) return 1; return 0; } }",
            1,
            "proven",
            Some("always_false"),
            None,
        ),
        (
            "class Sample { int f(int x) { if (x < -2147483648) return 1; return 0; } }",
            1,
            "proven",
            Some("always_false"),
            None,
        ),
        (
            "class Sample { int f(int x) { if (x < +1) return 1; return 0; } }",
            1,
            "distinct",
            None,
            None,
        ),
        (
            "class Sample { int f(char x) { if (x < -1) return 1; return 0; } }",
            1,
            "proven",
            Some("always_false"),
            None,
        ),
        (
            "class Sample { int f() { byte x = -128; if (x > -127) return 1; return 0; } }",
            1,
            "proven",
            Some("always_false"),
            None,
        ),
        (
            "class Sample { int f(int x) { if (x < -2147483649) return 1; return 0; } }",
            1,
            "open",
            None,
            Some("unsupported_predicate"),
        ),
        (
            "class Sample { int f(int x) { if (x < +2147483648) return 1; return 0; } }",
            1,
            "open",
            None,
            Some("unsupported_predicate"),
        ),
        (
            "class Sample { int f(int x) { if (x < -(2147483648)) return 1; return 0; } }",
            1,
            "open",
            None,
            Some("unsupported_predicate"),
        ),
        (
            // A long constant compares with an int by value after promotion.
            "class Sample { int f(int x) { if (x < -1L) return 1; return 0; } }",
            1,
            "distinct",
            None,
            None,
        ),
        (
            // A radix literal is its type's bit pattern; unary minus negates it.
            "class Sample { int f(int x) { if (x < -0x1) return 1; return 0; } }",
            1,
            "distinct",
            None,
            None,
        ),
        (
            // An ordering unboxes; a null operand throws before it decides.
            "class Sample { int f(Integer x) { if (x < -1) return 1; return 0; } }",
            1,
            "distinct",
            None,
            None,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Java)
            .file("Sample.java", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query =
            CodeQuery::from_source("(branch-relations :relation [contradictory-condition] (if))")
                .expect("typed branch query");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(
            result.results.len(),
            row_count,
            "{source}: {}",
            result.render_text()
        );
        let row = result
            .results
            .iter()
            .filter_map(|result| match &result.value {
                CodeQueryResultValue::BranchRelation { value } => Some(value),
                _ => None,
            })
            .max_by_key(|value| value.owner_range.start_column)
            .expect("condition has a branch relation row");
        assert_eq!(row.verdict, verdict, "{source}: {}", result.render_text());
        assert_eq!(
            row.orientation,
            orientation,
            "{source}: {}",
            result.render_text()
        );
        assert_eq!(row.reason, reason, "{source}: {}", result.render_text());
    }
}

fn assert_java_branch_relation_case(source: &str, verdict: &str, reason: Option<&str>) {
    let project = InlineTestProject::with_language(Language::Java)
        .file("Sample.java", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(branch-relations :relation [identical-bodies] (if))")
        .expect("typed branch query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.results.len(),
        1,
        "{source}: {}",
        result.render_text()
    );
    let CodeQueryResultValue::BranchRelation { value } = &result.results[0].value else {
        panic!("expected branch relation row");
    };
    assert_eq!(value.verdict, verdict, "{source}: {}", result.render_text());
    assert_eq!(value.reason, reason, "{source}: {}", result.render_text());
}

#[test]
fn branch_relation_step_compares_java_members_by_receiver_and_resolved_target() {
    for (source, verdict, reason) in [
        (
            "class Sample { int value; int f(boolean flag) { if (flag) return this.value; else return this.value; } }",
            "proven",
            None,
        ),
        (
            "class Sample { int value; int other; int f(boolean flag) { if (flag) return this.value; else return this.other; } }",
            "distinct",
            None,
        ),
        (
            "class Sample { int value; int f(boolean flag, Sample other) { if (flag) return this.value; else return other.value; } }",
            "distinct",
            None,
        ),
        (
            "class Sample { int f(boolean flag, External object) { if (flag) return object.value; else return object.value; } }",
            "proven",
            None,
        ),
        (
            "class Sample { int value() { return 1; } int f(boolean flag) { if (flag) return this.value(); else return value(); } }",
            "proven",
            None,
        ),
        (
            "class Sample { int value; int f(boolean flag) { if (flag) return this.value; else return value; } }",
            "proven",
            None,
        ),
    ] {
        assert_java_branch_relation_case(source, verdict, reason);
    }
}

#[test]
fn branch_relation_field_budget_excludes_unrelated_java_accesses() {
    let unrelated = (0..257)
        .map(|index| format!("int local{index} = this.value;"))
        .collect::<String>();
    let source = format!(
        "class Sample {{ int value; int f(boolean flag) {{ {unrelated} if (flag) return this.value; else return this.value; }} }}"
    );
    let project = InlineTestProject::with_language(Language::Java)
        .file("Sample.java", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(branch-relations :relation [identical-bodies] (if))")
        .expect("typed branch query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 1, "{}", result.render_text());
    let CodeQueryResultValue::BranchRelation { value } = &result.results[0].value else {
        panic!("expected branch relation row");
    };
    assert_eq!(value.verdict, "proven", "{}", result.render_text());
    assert!(result.diagnostics.is_empty(), "{}", result.render_text());
}

#[test]
fn branch_relation_step_pairs_only_java_arm_local_bindings() {
    for (source, verdict, reason) in [
        (
            "class Sample { int f(boolean flag) { if (flag) { int left = 1; return left; } else { int right = 1; return right; } } }",
            "proven",
            None,
        ),
        (
            "class Sample { int f(boolean flag) { if (flag) { int local = 1; return local; } else { int local = 1; return local; } } }",
            "proven",
            None,
        ),
        (
            "class Sample { int f(boolean flag, int shared) { if (flag) { int left = shared; return left; } else { int right = shared; return right; } } }",
            "proven",
            None,
        ),
        (
            "class Sample { int f(boolean flag, int shared) { if (flag) { int left = 1; return left; } else { int right = 1; return shared; } } }",
            "distinct",
            None,
        ),
        (
            "class Sample { long f(boolean flag) { if (flag) { int left = 1; return left; } else { long right = 1; return right; } } }",
            "distinct",
            None,
        ),
        (
            "class Sample { java.util.function.IntSupplier f(boolean flag) { if (flag) { int left = 1; return () -> left; } else { int right = 1; return () -> right; } } }",
            "open",
            Some("deferred_body"),
        ),
    ] {
        assert_java_branch_relation_case(source, verdict, reason);
    }
}

#[test]
fn rust_async_property_excludes_the_sync_near_miss() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            include_str!("../../../../testdata/structural-search/mined-rust-rules/M03/src/lib.rs"),
        )
        .file(
            "src/io_helpers.rs",
            include_str!(
                "../../../../testdata/structural-search/mined-rust-rules/M03/src/io_helpers.rs"
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());

    let selected_names = |function: &str, predicate: &str| {
        let query = CodeQuery::from_source(&format!(
            "(language rust (function :name \"{function}\" :async {predicate}))"
        ))
        .expect("async callable predicate");
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        )
        .results
        .into_iter()
        .map(|item| match item.value {
            CodeQueryResultValue::StructuralMatch { value } => value.text,
            other => panic!("function query returns structural matches: {other:#?}"),
        })
        .collect::<Vec<_>>()
    };

    for function in ["async_entry", "async_near_miss"] {
        let asynchronous = selected_names(function, "true");
        assert_eq!(asynchronous.len(), 1, "{function}: {asynchronous:#?}");
        assert!(asynchronous[0].contains(function));
    }
    assert!(selected_names("sync_entry", "true").is_empty());

    let synchronous = selected_names("sync_entry", "false");
    assert_eq!(synchronous.len(), 1, "{synchronous:#?}");
    assert!(synchronous[0].contains("sync_entry"));
}

#[test]
fn rust_await_points_join_future_frame_binding_reads() {
    use std::collections::HashSet;

    let source =
        include_str!("../../../../testdata/structural-search/mined-rust-rules/M48/src/lib.rs");
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cases = [
        ("mutex_guard_across_await", "guard", true),
        ("refcell_borrow_across_await", "borrow", true),
        ("rc_across_await", "held", true),
        ("mutex_guard_dropped_before_await", "guard", false),
        ("refcell_borrow_dropped_before_await", "borrow", false),
        ("send_value_across_await", "held", true),
    ];

    for (function, binding, survives) in cases {
        let point_query = CodeQuery::from_source(&format!(
            "(language rust (program-point-of (inside (function :name \"{function}\" :async true) (await))))"
        ))
        .expect("await point query");
        let points = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &point_query,
        );
        assert_eq!(
            points.completion(),
            CodeQueryCompletion::Complete,
            "await projection is complete for {function}: {points:#?}"
        );
        let [point_item] = points.results.as_slice() else {
            panic!("one await maps to one suspend point for {function}: {points:#?}");
        };
        let CodeQueryResultValue::ProgramPoint { value: point } = &point_item.value else {
            panic!("program-point-of returns a program point: {point_item:#?}");
        };

        let events_query = CodeQuery::from_source(&format!(
            "(state-events-of :class [read] :subject [binding] (procedure-of (language rust (function :name \"{function}\" :async true))))"
        ))
        .expect("binding state-event query");
        let events = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &events_query,
        );
        assert_eq!(
            events.completion(),
            CodeQueryCompletion::Complete,
            "scope liveness projection is complete for {function}: {events:#?}"
        );
        let (binding_values, suspend_values, suspend_causes) = events.results.iter().fold(
            (HashSet::new(), HashSet::new(), Vec::new()),
            |(mut binding_values, mut suspend_values, mut suspend_causes), item| {
                let CodeQueryResultValue::StateEvent { value } = &item.value else {
                    panic!("state-events-of returns state-event rows: {item:#?}");
                };
                if source
                    .get(value.start_byte..value.end_byte)
                    .is_some_and(|text| text == binding)
                {
                    binding_values.insert(value.subject_value);
                }
                if value.program_point_id == point.id {
                    suspend_values.insert(value.subject_value);
                    suspend_causes.push((value.subject_value, value.read_cause));
                }
                (binding_values, suspend_values, suspend_causes)
            },
        );
        assert!(
            !binding_values.is_empty(),
            "the fixture has an ordinary read of {binding} in {function}: {events:#?}"
        );
        assert_eq!(
            binding_values
                .iter()
                .any(|value| suspend_values.contains(value)),
            survives,
            "future-frame read for {binding} at {function}, joined by {}: {events:#?}",
            point.id,
        );
        if survives {
            assert!(binding_values.iter().any(|binding| {
                suspend_values.contains(binding)
                    && suspend_causes.contains(&(*binding, Some("post_resume_use")))
            }));
        }
    }
}

#[test]
fn rust_scope_only_await_reads_follow_lexical_scope_and_move_paths() {
    let source = r#"
        async fn scope_only(awaitable: FutureStub, m: MutexStub) {
            let _g = m.lock().unwrap();
            awaitable.await;
        }

        async fn inner_scope(awaitable: FutureStub) {
            { let guard = lock(); }
            awaitable.await;
        }

        async fn explicit_drop(awaitable: FutureStub) {
            let guard = lock();
            drop(guard);
            awaitable.await;
        }

        async fn qualified_drop(awaitable: FutureStub) {
            let guard = lock();
            std::mem::drop(guard);
            awaitable.await;
        }

        async fn moved_then_dropped(awaitable: FutureStub) {
            let guard = lock();
            let held = guard;
            drop(held);
            awaitable.await;
        }

        async fn moved_into_await_operand(awaitable: FutureStub) {
            let guard = lock();
            consume(guard, awaitable).await;
        }

        async fn assignment_rhs_moves(awaitable: FutureStub) {
            let guard = lock();
            let mut target = lock();
            target = guard;
            awaitable.await;
        }

        async fn struct_field_moves(awaitable: FutureStub) {
            let guard = lock();
            let holder = Holder { field: guard };
            awaitable.await;
        }

        async fn one_branch_moves(awaitable: FutureStub, condition: bool) {
            let guard = lock();
            if condition { drop(guard); }
            awaitable.await;
        }

        async fn autoref_and_borrow(awaitable: FutureStub) {
            let guard = lock();
            guard.touch();
            let borrow = &guard;
            awaitable.await;
        }
    "#;
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());

    for (function, declaration, expected_live) in [
        ("scope_only", "let _g", true),
        ("inner_scope", "let guard", false),
        ("explicit_drop", "let guard", false),
        ("qualified_drop", "let guard", false),
        ("moved_then_dropped", "let guard", false),
        ("moved_into_await_operand", "let guard", false),
        ("assignment_rhs_moves", "let guard", false),
        ("struct_field_moves", "let guard", false),
        ("one_branch_moves", "let guard", true),
        ("autoref_and_borrow", "let guard", true),
    ] {
        let point_query = CodeQuery::from_source(&format!(
            "(language rust (program-point-of (inside (function :name \"{function}\" :async true) (await))))"
        ))
        .expect("unique await point query");
        let points = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &point_query,
        );
        let [point_item] = points.results.as_slice() else {
            panic!("one await point for {function}: {points:#?}");
        };
        let CodeQueryResultValue::ProgramPoint { value: point } = &point_item.value else {
            panic!("program-point-of returns a point: {point_item:#?}");
        };

        let events_query = CodeQuery::from_source(&format!(
            "(state-events-of :class [read] :subject [binding] :read-cause [scope_end_drop] (procedure-of (language rust (function :name \"{function}\" :async true))))"
        ))
        .expect("scope-only read-cause query");
        let events = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &events_query,
        );
        let establish_query = CodeQuery::from_source(&format!(
            "(state-events-of :class [establish] :subject [binding] (procedure-of (language rust (function :name \"{function}\" :async true))))"
        ))
        .expect("binding establishment query");
        let establishments = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &establish_query,
        );
        let guard = establishments
            .results
            .iter()
            .find_map(|item| {
                let CodeQueryResultValue::StateEvent { value } = &item.value else {
                    panic!("state-events-of returns state-event rows: {item:#?}");
                };
                source
                    .get(value.start_byte..value.end_byte)
                    .is_some_and(|text| text.contains(declaration))
                    .then_some(value.subject_value)
            })
            .unwrap_or_else(|| panic!("guard establishment for {function}: {establishments:#?}"));
        let suspend_reads = events
            .results
            .iter()
            .filter_map(|item| {
                let CodeQueryResultValue::StateEvent { value } = &item.value else {
                    panic!("state-events-of returns state-event rows: {item:#?}");
                };
                assert_eq!(value.read_cause, Some("scope_end_drop"));
                (value.program_point_id == point.id && value.subject_value == guard)
                    .then_some(value)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            !suspend_reads.is_empty(),
            expected_live,
            "scope-only future-frame read at {} in {function}: {events:#?}",
            point.id,
        );
    }
}

#[test]
#[hardwon(
    "#14156: releasing a semantic artifact between sibling flow operands rematerialized its native handle rows"
)]
fn sibling_native_flow_operands_keep_their_artifact_registered() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn selected(mut value: i32) { value = 2; consume(value); }\nfn consume(_: i32) {}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());

    let events = "(state-events-of (procedure-of (language rust (function :name \"selected\"))))";
    let relations =
        "(flow-relations-of (procedure-of (language rust (function :name \"selected\"))))";
    let execute = |source: &str| {
        let query = CodeQuery::from_source(source).expect("flow query");
        super::super::execute_internal(
            workspace.analyzer(),
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            None,
            false,
        )
    };
    let mut expected = Vec::new();
    let mut standalone_attempts = [0; 2];
    for (index, operand) in [events, relations].into_iter().enumerate() {
        let control = execute(operand);
        standalone_attempts[index] = control.work.semantic.materialization_attempts;
        // ProcedureOf first emits handle-free references from a file window.
        // Its flow consumer then resolves those references just in time. That
        // second acquisition precedes the native rows this test keeps alive.
        assert_eq!(
            control.work.semantic.materialization_attempts, 2,
            "each independent operand acquires its reference window and native rows"
        );
        expected.extend(
            control.result.results.iter().map(|row| {
                serde_json::to_string(&row.value).expect("public flow value serializes")
            }),
        );
    }
    expected.sort();

    for (index, (left, right)) in [(events, relations), (relations, events)]
        .into_iter()
        .enumerate()
    {
        // The left operand's real native rows must remain a holder while the
        // other same-file flow consumer resolves its own semantic handles.
        let execution = execute(&format!("(union {left} {right})"));
        assert_eq!(
            execution.work.semantic.materialization_attempts, standalone_attempts[index],
            "the sibling reuses the allocation retained by native rows: {:#?}",
            execution.result
        );
        assert!(
            execution.work.semantic.materialization_attempts
                < standalone_attempts.iter().copied().sum::<u64>(),
            "the union avoids repeating independent operand acquisition"
        );
        assert_eq!(
            execution.work.semantic.unique_materialized_files, 1,
            "both operands address the same source file"
        );
        assert!(
            execution
                .result
                .results
                .iter()
                .any(|row| matches!(&row.value, CodeQueryResultValue::StateEvent { .. })),
            "state-event native payload is present: {:#?}",
            execution.result
        );
        assert!(
            execution
                .result
                .results
                .iter()
                .any(|row| matches!(&row.value, CodeQueryResultValue::FlowRelation { .. })),
            "flow-relation native payload is present: {:#?}",
            execution.result
        );
        let mut actual = execution
            .result
            .results
            .iter()
            .map(|row| serde_json::to_string(&row.value).expect("public flow value serializes"))
            .collect::<Vec<_>>();
        actual.sort();
        assert_eq!(
            actual, expected,
            "both public operand answers survive reuse"
        );
    }
}

#[test]
fn cancellation_after_a_scoped_seed_stops_before_duplicate_reuse() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "subject.go",
            "package subject\nfunc consume(value int) {}\nfunc selected(value int) { value = 2; consume(value) }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let operand = "(state-events-of (procedure-of (language go (function :name \"selected\"))))";
    let query = CodeQuery::from_source(&format!("(union {operand} {operand})"))
        .expect("duplicate scoped flow seeds");
    let execute = |cancellation: Option<&CancellationToken>| {
        execute_internal(
            workspace.analyzer(),
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            cancellation,
            None,
            true,
        )
    };
    let baseline = execute(None);
    assert_eq!(baseline.result.completion(), CodeQueryCompletion::Complete);
    assert!(
        baseline
            .result
            .results
            .iter()
            .any(|row| matches!(&row.value, CodeQueryResultValue::StateEvent { .. }))
    );
    let baseline_profile = baseline
        .execution_profile()
        .expect("uncancelled seed profile");
    let plan = serde_json::to_value(&baseline_profile.plan).expect("physical plan serializes");
    let flow_nodes = plan["nodes"]
        .as_array()
        .expect("physical plan nodes")
        .iter()
        .filter(|node| node["logical_operator"]["step"]["op"] == "state_events_of")
        .map(|node| node["physical_node"].clone())
        .collect::<Vec<_>>();
    let is_flow = |observation: &QueryOperatorProfile| {
        flow_nodes.contains(
            &serde_json::to_value(observation.node).expect("physical operator id serializes"),
        )
    };
    let completed_seed = |execution: &DetailedCodeQueryResult| {
        execution.execution_profile().is_some_and(|profile| {
            profile.operators.iter().any(|observation| {
                is_flow(observation)
                    && observation.branch.as_slice() == [0]
                    && observation.disposition == QueryOperatorDisposition::Completed
                    && observation.input_rows == 1
                    && observation.rows_visited == 1
                    && observation.relation_expansions > 0
                    && observation.output_rows > 0
                    && !observation.result_cancelled
                    && !observation.result_truncated
            })
        })
    };
    assert!(completed_seed(&baseline));
    let baseline_flows = baseline_profile
        .operators
        .iter()
        .filter(|observation| is_flow(observation))
        .collect::<Vec<_>>();
    assert_eq!(baseline_flows.len(), 2, "both duplicate seed operators run");
    let prefix_rows = baseline_flows
        .iter()
        .find(|observation| observation.branch.as_slice() == [0])
        .expect("the first seed emitted its completed prefix")
        .output_rows;
    assert!(baseline_flows.iter().any(|observation| {
        observation.branch.as_slice() == [1]
            && observation.disposition == QueryOperatorDisposition::Completed
            && observation.relation_expansions > 0
    }));

    // The existing check-count token supplies a deterministic boundary without
    // timing. Find the first allowance that lets branch 0 finish; its completed
    // real flow rows mean the query-local paid scope is now cached. The next
    // cancellation check must stop the duplicate before it can reuse that scope.
    let probe = |checks| {
        let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
        let execution = execute(Some(&cancellation));
        let tripped = cancellation.cancel_after_checks_tripped_for_test();
        (execution, tripped)
    };
    let mut before = 0;
    let mut after = 1;
    while !completed_seed(&probe(after).0) {
        before = after;
        after *= 2;
        assert!(
            after <= 65_536,
            "the small fixture must finish its first seed"
        );
    }
    while after - before > 1 {
        let middle = before + (after - before) / 2;
        if completed_seed(&probe(middle).0) {
            after = middle;
        } else {
            before = middle;
        }
    }
    let (cancelled, tripped) = probe(after);
    assert!(tripped, "the calibrated token must actually cancel");
    assert!(
        completed_seed(&cancelled),
        "cancellation follows a paid seed"
    );
    assert_eq!(
        cancelled.result.completion(),
        CodeQueryCompletion::Cancelled
    );
    assert!(cancelled.result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code() == CodeQueryDiagnosticCode::Cancelled
            && diagnostic.incompleteness()
                == Incompleteness::Operational(DerivationExecutionCause::Cancelled)
    }));
    let profile = cancelled
        .execution_profile()
        .expect("cancelled seed profile");
    let prefix = profile
        .operators
        .iter()
        .find(|observation| is_flow(observation) && observation.branch.as_slice() == [0])
        .expect("the paid first seed remains in the profile");
    assert_eq!(prefix.output_rows, prefix_rows);
    assert!(
        profile
            .operators
            .iter()
            .filter(|observation| { is_flow(observation) && observation.branch.as_slice() == [1] })
            .all(|observation| {
                observation.rows_visited == 0 && observation.relation_expansions == 0
            }),
        "the duplicate cannot consume the cached scope after cancellation"
    );
    // The completed prefix remains visible in operator observations. Existing
    // cancellation stops rendering before publishing further public rows, and
    // the set executor forwards the cancelled child rather than merging an
    // earlier sibling, so this control does not demand a new prefix contract.
}

#[test]
fn guard_sibling_keeps_lazy_control_expansions_in_one_artifact_window() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn selected(mut value: i32) -> i32 { while value < 10 { value += 1; } value }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let procedure = "(procedure-of (language rust (function :name \"selected\")))";
    let guards = format!("(guards-of {procedure})");
    let controls = format!("(control-relations :relation [in-loop] {procedure})");
    let explicit_controls = format!(
        "(control-relations :relation [in-loop] :exit-partition [normal-and-exceptional] {procedure})"
    );
    let execute = |source: &str| {
        let query = CodeQuery::from_source(source).expect("guard/control lifetime query");
        super::super::execute_internal(
            workspace.analyzer(),
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            None,
            true,
        )
    };
    let mut expected = std::collections::BTreeSet::new();
    let mut standalone_attempts = [0; 3];
    for (index, operand) in [&guards, &controls, &explicit_controls]
        .into_iter()
        .enumerate()
    {
        let standalone = execute(operand);
        assert_eq!(
            standalone.result.completion(),
            CodeQueryCompletion::Complete,
            "standalone operand: {:#?}",
            standalone.result
        );
        assert!(!standalone.result.results.is_empty());
        standalone_attempts[index] = standalone.work.semantic.materialization_attempts;
        expected.extend(standalone.result.results.iter().map(|row| {
            serde_json::to_string(&row.value).expect("public guard/control value serializes")
        }));
    }

    // The Guard operand holds the native allocation while two distinct control
    // operators expand the same compact product. The second expansion can take
    // its exclusive workspace only after the first iterator has dropped.
    let execution = execute(&format!("(union {guards} {controls} {explicit_controls})"));
    assert_eq!(
        execution.result.completion(),
        CodeQueryCompletion::Complete,
        "{:#?}",
        execution.result
    );
    assert_eq!(
        execution.work.semantic.materialization_attempts, standalone_attempts[0],
        "control siblings reuse the allocation already acquired for Guard rows"
    );
    assert!(
        execution.work.semantic.materialization_attempts
            < standalone_attempts.iter().copied().sum::<u64>(),
        "sibling execution reuses work across independent operand contexts"
    );
    assert_eq!(execution.work.semantic.unique_materialized_files, 1);
    assert!(
        execution
            .result
            .results
            .iter()
            .any(|row| matches!(&row.value, CodeQueryResultValue::Guard { .. }))
    );
    assert!(
        execution
            .result
            .results
            .iter()
            .any(|row| matches!(&row.value, CodeQueryResultValue::ControlRelation { .. }))
    );
    let actual = execution
        .result
        .results
        .iter()
        .map(|row| {
            serde_json::to_string(&row.value).expect("public guard/control value serializes")
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        actual, expected,
        "all standalone public values survive reuse"
    );

    // Inspect executed operators, not just the authored union: duplicate public
    // control rows alone cannot prove that two lazy expansions actually ran.
    let profile = execution
        .execution_profile()
        .expect("lifetime execution profile");
    let plan = serde_json::to_value(&profile.plan).expect("physical plan serializes");
    let control_nodes = plan["nodes"]
        .as_array()
        .expect("physical plan nodes")
        .iter()
        .filter(|node| node["logical_operator"]["step"]["op"] == "control_relations")
        .collect::<Vec<_>>();
    assert_eq!(
        control_nodes.len(),
        2,
        "distinct authored control operators"
    );
    assert_ne!(
        control_nodes[0]["physical_node"],
        control_nodes[1]["physical_node"]
    );
    for node in control_nodes {
        let invocations = profile
            .operators
            .iter()
            .filter(|observation| {
                serde_json::to_value(observation.node).expect("operator id serializes")
                    == node["physical_node"]
            })
            .collect::<Vec<_>>();
        assert_eq!(invocations.len(), 1, "one expansion invocation: {node:#?}");
        let observation = invocations[0];
        assert_eq!(observation.disposition, QueryOperatorDisposition::Completed);
        assert_eq!(observation.input_rows, 1);
        assert_eq!(observation.rows_visited, 1);
        assert!(observation.relation_expansions > 0);
        assert!(observation.output_rows > 0);
        assert!(!observation.result_truncated);
        assert!(!observation.result_cancelled);
    }
}

#[test]
fn rust_binding_initializer_call_rows_reuse_call_site_ast_identity() {
    use std::collections::HashSet;

    let source = r#"
        use std::future::Future;
        use std::sync::Mutex;

        async fn held(lock: &Mutex<u32>, wait: impl Future<Output = ()>) {
            let _guard = lock.lock().unwrap();
            wait.await;
            std::hint::black_box(&_guard);
        }
    "#;
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());

    let initializer_query = CodeQuery::from_source(
        r#"(language rust
          (binding-initializer-calls-of
            (state-events-of :class [establish] :subject [binding]
              (procedure-of (function :name "held" :async true)))))"#,
    )
    .expect("binding initializer call query");
    let initializers = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &initializer_query,
    );
    assert_eq!(initializers.completion(), CodeQueryCompletion::Complete);
    assert_eq!(initializers.results.len(), 2, "{initializers:#?}");
    let mut initializer_site_ids = HashSet::new();
    let mut roles = Vec::new();
    for item in &initializers.results {
        let CodeQueryResultValue::BindingInitializerCall { value } = &item.value else {
            panic!("binding-initializer-calls-of returns its typed row: {item:#?}");
        };
        initializer_site_ids.insert(value.site_ast_id.as_str());
        roles.push(value.initializer_role);
    }
    roles.sort_unstable();
    assert_eq!(roles, ["receiver", "result"]);

    let call_shapes_query = CodeQuery::from_source(
        r#"(language rust
          (call-shape
            (inside (function :name "held" :async true) (call))))"#,
    )
    .expect("call-shape query");
    let call_shapes = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &call_shapes_query,
    );
    let call_site_ids = call_shapes
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::CallShape { value } = &item.value else {
                panic!("call-shape returns call rows: {item:#?}");
            };
            value.site_ast_id.as_str()
        })
        .collect::<HashSet<_>>();
    assert!(
        initializer_site_ids.is_subset(&call_site_ids),
        "initializer AST IDs must reuse the call-site identity: {initializer_site_ids:?} vs {call_site_ids:?}"
    );
}

#[test]
fn program_point_of_reports_an_incomplete_result_without_a_unique_suspend() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("src/module.py", "await task\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source("(language python (program-point-of (await)))")
        .expect("await point query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );

    assert!(result.results.is_empty(), "{result:#?}");
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "a missing suspend mapping is explicit: {result:#?}"
    );
}

#[test]
fn callee_provenance_filters_project_rust_and_state_python_unsupported() {
    let project = InlineTestProject::new()
        .file("src/lib.rs", "fn run<F: FnMut()>(mut f: F) { f(); }")
        .file("src/probe.py", "def run(f):\n    f()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (language, provenance, shape, supplier, bounds) in [
        (
            "rust",
            "caller_supplied",
            "fn_bound_generic",
            Some("parameter 0"),
            vec!["FnMut"],
        ),
        ("python", "unsupported", "unknown", None, vec![]),
    ] {
        let query = CodeQuery::from_sexp(&format!(
            "(filter :where ((callee_provenance eq {provenance}) (callee_type_shape eq {shape})) (call-shape (language {language} (call))))"
        )).expect("callee column filter");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(result.results.len(), 1, "{result:#?}");
        let CodeQueryResultValue::CallShape { value } = &result.results[0].value else {
            panic!("call shape row");
        };
        assert_eq!(value.callee_supplier.as_deref(), supplier);
        assert_eq!(value.callee_bounds, bounds);
    }
}

#[test]
fn unsafe_context_selects_rust_calls_and_reports_python_unsupported() {
    let project = InlineTestProject::new()
        .file("src/lib.rs", "fn helper() {} fn run() { helper(); unsafe { helper(); } } unsafe fn raw() { helper(); }")
        .file("src/probe.py", "def run():\n    helper()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (expected, count) in [(true, 2), (false, 1)] {
        let query = CodeQuery::from_sexp(&format!(
            "(language rust (call :unsafe-context {expected}))"
        ))
        .expect("Rust unsafe selector");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(result.results.len(), count, "{result:#?}");
    }
    let query = CodeQuery::from_sexp("(language python (call :unsafe-context true))")
        .expect("property parses before capability check");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty());
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message().contains("unsafe-context")),
        "{result:#?}"
    );
}

#[test]
fn dispatch_file_operations_in_memory_multi_file_query_completes() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname='dispatch_memory'\nversion='0.1.0'\nedition='2024'\n")
        .file("src/lib.rs", "mod other; pub fn first() {} pub fn second() {} pub fn caller() { first(); second(); }\n")
        .file("src/other.rs", "pub fn caller() { crate::first(); crate::second(); }\n")
        .build();
    let project_dyn = project.project_dyn();
    let store = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
        project_dyn.as_ref(),
    )
    .expect("in-memory store");
    let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
        project_dyn,
        AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        },
        store,
    )
    .expect("workspace");
    let query = CodeQuery::from_sexp(
        "(filter :where ((ordinal ge 0)) (language rust (dispatch-targets (call))))",
    )
    .expect("dispatch query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(!result.results.is_empty(), "{}", result.render_text());
}

#[test]
#[hardwon(
    "#14199: public named call evidence leaked store and parser-local IDs instead of stable source coordinates"
)]
fn call_diagnostic_evidence_is_independent_of_store_blob_ids() {
    // An open macro-generated module leaves `x.go()` incomplete with named
    // evidence that records the member file by store blob id.
    let source = "mod provider { generate!(); }\nuse crate::provider::Missing;\npub struct Gate;\nimpl Gate { pub fn go(&self) {} }\npub fn caller(x: Missing) { x.go(); }\n";
    let render = |source: &str, shifted: bool| {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"blob_ids\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let project_dyn = project.project_dyn();
        let store =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                project_dyn.as_ref(),
            )
            .expect("in-memory store");
        if shifted {
            // Blob row ids are store-local (max(id) + 1). Reserving a high id
            // before the build gives this store different ids for the same
            // source, as an incrementally populated store has.
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.store.as_ref())
                .conn
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO blobs(id, blob_oid, lang, generation) \
                     VALUES(1000, '0000000000000000000000000000000000000001', 'shift_test', 0)",
                    [],
                )
                .unwrap();
        }
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project_dyn,
            AnalyzerConfig {
                parallelism: Some(1),
                ..AnalyzerConfig::default()
            },
            store,
        )
        .expect("workspace");
        let query = CodeQuery::from_json(&json!({
            "languages": ["rust"],
            "match": {"kind": "method", "name": "go"},
            "steps": [{"op": "enclosing_decl"}, {"op": "call_sites_to"}],
            "limit": 100
        }))
        .unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let mut messages = result
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.message().to_owned())
            .collect::<Vec<_>>();
        messages.sort();
        messages
    };
    for (source, coordinate) in [
        (source, "invocation"),
        (
            "cfg_feature! { pub mod provider; }\nuse crate::provider::Missing;\npub struct Gate;\nimpl Gate { pub fn go(&self) {} }\npub fn caller(x: Missing) { x.go(); }\n",
            "invocation",
        ),
    ] {
        let fresh = render(source, false);
        let repeated = render(source, false);
        let shifted = render(source, true);
        assert!(
            fresh.iter().any(|message| message.contains(coordinate)
                && message.contains("column")
                && message.contains("src/lib.rs")),
            "admitted {coordinate} coordinates: {fresh:#?}"
        );
        assert!(
            fresh.iter().all(|message| !message.contains("member_blob")
                && !message.contains("declaration_site")
                && !message.contains("invocation_occurrence")),
            "{fresh:#?}"
        );
        assert_eq!(fresh, repeated, "repeated analysis of identical source");
        assert_eq!(
            fresh, shifted,
            "different store history for identical source"
        );
    }
}

#[test]
#[hardwon("#9559: cancellation from JVM row reads must reach the RQL diagnostic boundary")]
fn jvm_reader_cancellation_reaches_query_diagnostics() {
    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::acquire_active_semantic_models;
    use brokk_bifrost_analysis::analyzer::store::model_catalog::CatalogRowReader;
    let root = tempfile::tempdir().unwrap();
    // The empty ephemeral catalog below cannot satisfy a discovered host JDK's
    // selection shards, so keep this fixture hermetic like the other JVM tests.
    let analyzer: Box<dyn crate::analyzer::IAnalyzer> =
        Box::new(JavaAnalyzer::from_project_with_config(
            TestProject::new(root.path(), Language::Java),
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        ));
    // #18125 prepares per-file resolution lazily; the JVM catalog reader
    // below fails closed on unpinned selection shards without it.
    let prepared = analyzer
        .ensure_resolution_for_tool(&CancellationToken::new(), &CancellationToken::new())
        .expect("Java resolution fixture");
    assert!(
        matches!(
            prepared,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{prepared:?}"
    );
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let request = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        bifrost_version: Version::new(0, 15, 1),
        approximate_standard_libraries: Vec::new(),
        evidence: Vec::new(),
        controls: Vec::new(),
        limits: SemanticModelRuntimeLimits::default(),
    };
    let SemanticModelRuntimeOutcome::Ready { active, .. } = acquire_active_semantic_models(
        analyzer.as_ref(),
        &catalog,
        None,
        &request,
        &CancellationToken::new(),
    ) else {
        panic!("empty activation is ready")
    };
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer.as_ref());
    let source = analyzer
        .request_row_reader_source(&catalog.pinned_catalog_source(
            &crate::analyzer::store::cache_budget::StoreCacheBudget::new(
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            ),
        ))
        .unwrap();
    let reader = source.jvm_reader(&active).unwrap().reader;
    let cancellation = CancellationToken::cancel_after_checks_for_test(8);
    let answer = CatalogRowReader::owned_rows(
        reader.as_ref(),
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<100) SELECT x FROM n",
        &[],
        &cancellation,
    );
    let open = brokk_bifrost_analysis::analyzer::store::model_catalog::semantic_catalog_question(
        "cancelled RQL read",
        (),
        answer,
    )
    .unwrap_err();
    assert!(open.is_cancellation());
    let query =
        CodeQuery::from_json(&serde_json::json!({"match": {"kind": "call", "name": "marker"}}))
            .unwrap();
    let detailed = execute_internal_with_analysis(
        analyzer.as_ref(),
        scope.token(),
        Some(&scope),
        None,
        None,
        None,
        0,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        None,
        false,
    );
    assert!(
        detailed
            .result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::Cancelled),
        "{:?}",
        detailed.result
    );
}

#[test]
#[hardwon(
    "dc6a9b891853: a pre-cancelled opted-in traversal had no status and violated the product key invariant"
)]
fn cancelled_depth_consumer_preserves_unknown_or_typed_absence() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "pub fn target() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(callers :depth 1 (enclosing-decl (language rust (function :name \"target\"))))",
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    for opted_in in [false, true] {
        let result = execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            Some(&cancellation),
            CodeQueryExecutionScope::whole_workspace().with_depth_bound_status(opted_in),
        );
        assert!(result.result.truncated);
        assert_eq!(
            result.result.depth_bound_status,
            opted_in.then_some(DepthBoundStatus::Unknown)
        );
        assert!(result.depth_answers.is_empty());
    }
}

#[test]
fn qualifying_type_kleene_sites_agree_across_union_strategies() {
    let unknown =
        r#"(call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher")))"#;
    for (calls, pattern, findings, complete) in [
        (
            "Cipher::new();",
            format!("(union (call) {unknown})"),
            1,
            true,
        ),
        (
            "Cipher::new();",
            format!("(union {unknown} (call))"),
            1,
            true,
        ),
        (
            "Cipher::new();",
            format!("(union (call :callee (name/regex \"^never$\")) {unknown})"),
            0,
            false,
        ),
        (
            "Cipher::new();",
            format!("(call (or (call) {unknown}))"),
            1,
            true,
        ),
        (
            "Cipher::new();",
            format!("(call (or {unknown} (call)))"),
            1,
            true,
        ),
        (
            "Cipher::new();",
            format!("(call (and {unknown} (call :callee (name/regex \"^never$\"))))"),
            0,
            true,
        ),
        (
            "Cipher::new();",
            format!("(call (and (call :callee (name/regex \"^never$\")) {unknown}))"),
            0,
            true,
        ),
        ("Cipher::new();", format!("(call :not {unknown})"), 0, false),
        (
            "Cipher::new(); Missing::new();",
            format!("(union (call :receiver (identifier :name \"Cipher\")) {unknown})"),
            1,
            false,
        ),
    ] {
        let source = format!(
            "struct Cipher; impl Cipher {{ fn new() -> Self {{ Self }} }} fn run() {{ {calls} }}"
        );
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let query = CodeQuery::from_sexp(&format!("(language rust {pattern})")).unwrap();
        for strategy in [
            UnionExecutionStrategy::Sequential,
            UnionExecutionStrategy::Parallel,
        ] {
            let result = execute_code_query_with_union_strategy(
                &analyzer,
                &query,
                Default::default(),
                strategy,
                false,
            )
            .result;
            assert_eq!(result.results.len(), findings, "{pattern}: {result:#?}");
            assert_eq!(
                matches!(result.completion(), CodeQueryCompletion::Complete),
                complete,
                "{pattern}: {result:#?}"
            );
        }
    }
}

#[test]
#[hardwon(
    "05e11e22e629: nested qualifying relations lost Unknown or withheld a later proven existential witness"
)]
fn qualifying_type_nested_relations_preserve_and_discharge_unknown_per_candidate() {
    let unknown =
        r#"(call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher")))"#;
    let witness = format!(r#"(call (or (call :callee (name "known")) {unknown}))"#);
    for (calls, pattern, findings, complete) in [
        (
            "Cipher::new();",
            format!("(function :name \"run\" :has {unknown})"),
            0,
            false,
        ),
        (
            "Cipher::new();",
            format!("(function :name \"run\" :not-has {unknown})"),
            0,
            false,
        ),
        (
            "Cipher::new();",
            format!("(function :name \"run\" :not (function :has {unknown}))"),
            0,
            false,
        ),
        (
            "let value = Cipher::new();",
            format!("(assignment :right {unknown})"),
            0,
            false,
        ),
        (
            "Cipher::new(); known();",
            format!("(function :name \"run\" :has {witness})"),
            1,
            true,
        ),
        (
            "known(); Cipher::new();",
            format!("(function :name \"run\" :has {witness})"),
            1,
            true,
        ),
        (
            "Cipher::new(); known();",
            format!("(function :name \"run\" :not-has {witness})"),
            0,
            true,
        ),
        (
            "consume(Cipher::new());",
            format!("(call :callee (name \"consume\") :args [{unknown}])"),
            0,
            false,
        ),
        (
            "consume(Cipher::new(), known());",
            format!("(call :callee (name \"consume\") :args [{witness}])"),
            1,
            true,
        ),
    ] {
        let source = format!(
            "struct Cipher; impl Cipher {{ fn new() {{}} }} fn known() {{}} fn consume() {{}} fn run() {{ {calls} }}"
        );
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let query = CodeQuery::from_sexp(&format!("(language rust {pattern})")).unwrap();
        let result = execute_code_query_with_union_strategy(
            &analyzer,
            &query,
            Default::default(),
            UnionExecutionStrategy::Sequential,
            false,
        )
        .result;
        assert_eq!(result.results.len(), findings, "{pattern}: {result:#?}");
        assert_eq!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            complete,
            "{pattern}: {result:#?}"
        );
    }
}

#[test]
#[hardwon(
    "05e11e22e629: qualifier probes relabeled and discharged unrelated argument-mode incompleteness"
)]
fn qualifying_type_union_keeps_unrelated_capability_diagnostics() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "struct Cipher; impl Cipher { fn new(_: u8) {} } fn run(value: u8) { Cipher::new(value); }")
        .build();
    let analyzer = RustAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_sexp(r#"(language rust (union (call) (call :args [(identifier :argument-mode [out])] :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher")))))"#).unwrap();
    for strategy in [
        UnionExecutionStrategy::Sequential,
        UnionExecutionStrategy::Parallel,
    ] {
        let result = execute_code_query_with_union_strategy(
            &analyzer,
            &query,
            Default::default(),
            strategy,
            false,
        )
        .result;
        assert_eq!(result.results.len(), 1);
        assert!(
            matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
            "{result:#?}"
        );
        assert!(
            result.diagnostics.iter().any(|diagnostic| diagnostic.code()
                == CodeQueryDiagnosticCode::UnsupportedStructuralFeature),
            "{result:#?}"
        );
        assert!(
            !result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code()
                    == CodeQueryDiagnosticCode::QualifyingTypeUnresolved),
            "{result:#?}"
        );
    }
}

#[test]
#[hardwon(
    "fc307ec07e2c: ordered roles discarded an earlier unknown needed to leave a later known argument for the next pattern"
)]
fn qualifying_type_ordered_roles_preserve_possible_earlier_positions() {
    let unknown =
        r#"(call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher")))"#;
    let first = format!(r#"(call :capture "first" (or (call :callee (name "known")) {unknown}))"#);
    for (arguments, second, findings, complete) in [
        ("Missing::new(), known()", "known", 0, false),
        ("Missing::new(), known()", "absent", 0, true),
        ("known(), Missing::new()", "known", 0, true),
        ("known(), known()", "known", 1, true),
        ("Missing::new(), known(), known()", "known", 0, false),
    ] {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                format!("fn known() {{}} fn consume() {{}} fn run() {{ consume({arguments}); }}"),
            )
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let query = CodeQuery::from_sexp(&format!(r#"(language rust (call :callee (name "consume") :args [{first} (call :callee (name "{second}") :capture "second")]))"#)).unwrap();
        let result = execute_code_query_with_union_strategy(
            &analyzer,
            &query,
            Default::default(),
            UnionExecutionStrategy::Sequential,
            false,
        )
        .result;
        assert_eq!(result.results.len(), findings, "{arguments}: {result:#?}");
        assert_eq!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            complete,
            "{arguments}: {result:#?}"
        );
    }
}

#[test]
#[hardwon(
    "fc307ec07e2c: count relabeled qualifying-only child uncertainty as a sticky role-coverage gap"
)]
fn qualifying_type_counts_compose_without_fabricating_role_coverage_gaps() {
    let unknown =
        r#"(call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher")))"#;
    // C# certifies class-member coverage. Its unsupported qualifying-type hook
    // makes this child unknown without introducing a missing role-coverage fact.
    let count = format!("(class (count :members (method :has {unknown}) :min 1))");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("C.cs", "class C { void Probe() { Missing.New(); } }")
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    for (pattern, findings, complete) in [
        (format!("(class :name \"C\" (or (class) {count}))"), 1, true),
        (format!("(class :name \"C\" (or {count} (class)))"), 1, true),
        (
            format!("(class :name \"C\" (and {count} (class :name \"absent\")))"),
            0,
            true,
        ),
        (
            format!("(class :name \"C\" (and (class :name \"absent\") {count}))"),
            0,
            true,
        ),
        (format!("(class :name \"C\" :not {count})"), 0, false),
        (
            format!("(class :name \"C\" (count :members (method :has {unknown}) :min 2))"),
            0,
            true,
        ),
        (
            format!("(class :name \"C\" (count :members (method :has {unknown}) :min 0))"),
            1,
            true,
        ),
        (count, 0, false),
    ] {
        let query = CodeQuery::from_sexp(&format!("(language csharp {pattern})")).unwrap();
        let result = execute_code_query_with_union_strategy(
            &analyzer,
            &query,
            Default::default(),
            UnionExecutionStrategy::Sequential,
            false,
        )
        .result;
        assert_eq!(result.results.len(), findings, "{pattern}: {result:#?}");
        assert_eq!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            complete,
            "{pattern}: {result:#?}"
        );
        assert!(
            !result.diagnostics.iter().any(|diagnostic| diagnostic.code()
                == CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete),
            "{pattern}: {result:#?}"
        );
    }
}

#[test]
#[hardwon(
    "bff3b52c6074: language-rule selection failed to exclude qualifying diagnostics from documented methods"
)]
fn qualifying_type_unknown_sites_follow_language_relation_selection() {
    let unknown =
        r#"(call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher")))"#;
    for (body, complete) in [("", true), ("Missing.New();", false)] {
        let source = format!(
            r#"class C {{
/// <summary>Documented.</summary>
/// <param name="value">Value.</param>
void Documented(int value) {{ Missing.New(); }}
/// <summary>Missing parameter documentation.</summary>
void MissingDocs(int value) {{ {body} }}
}}"#
        );
        let project = InlineTestProject::with_language(Language::CSharp)
            .file("C.cs", &source)
            .build();
        let analyzer = CSharpAnalyzer::from_project(project.project().clone());
        let query = CodeQuery::from_sexp(&format!(r#"(language csharp (method :language-rule "csharp/missing-xmldoc-parameter" :has {unknown}))"#)).unwrap();
        let result = execute_code_query_with_union_strategy(
            &analyzer,
            &query,
            Default::default(),
            UnionExecutionStrategy::Sequential,
            false,
        )
        .result;
        assert!(result.results.is_empty(), "{result:#?}");
        assert_eq!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            complete,
            "{result:#?}"
        );
        let unknown_sites = result
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.code() == CodeQueryDiagnosticCode::QualifyingTypeUnresolved
            })
            .collect::<Vec<_>>();
        assert_eq!(unknown_sites.len(), usize::from(!complete), "{result:#?}");
        for diagnostic in unknown_sites {
            let span = diagnostic.source().unwrap();
            assert_eq!(
                &source[span.start_byte..span.end_byte],
                "int value",
                "same report span as the selected language relation"
            );
            assert!(span.start_byte > source.find("void MissingDocs").unwrap());
        }
    }
}

#[test]
#[hardwon(
    "bff3b52c6074: body-state filtering left qualifying diagnostics on excluded nonempty blocks"
)]
fn qualifying_type_unknown_sites_follow_body_state_selection() {
    let project = InlineTestProject::with_language(Language::CSharp)
        .file(
            "C.cs",
            "class C { void Code() { Missing.New(); } void Empty() {} }",
        )
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    for (state, complete) in [("empty", true), ("code", false)] {
        let query = CodeQuery::from_sexp(&format!(r#"(language csharp (method :body-state {state} :has (call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher")))))"#)).unwrap();
        let result = execute_code_query_with_union_strategy(
            &analyzer,
            &query,
            Default::default(),
            UnionExecutionStrategy::Sequential,
            false,
        )
        .result;
        assert!(result.results.is_empty(), "{result:#?}");
        assert_eq!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            complete,
            "{state}: {result:#?}"
        );
    }
}

#[test]
#[hardwon(
    "bff3b52c6074: a constraint for a nonexistent declared type slot was unknown instead of a nonmatch"
)]
fn qualifying_type_nonexistent_type_slots_are_proven_nonmatches() {
    for (source, name, slots) in [
        (
            "struct Cipher; impl Cipher { fn new() {} } fn run() { Cipher::new(); }",
            "Cipher",
            1,
        ),
        (
            "struct Pair<T>(T); impl<T> Pair<T> { fn new() {} } fn run() { Pair::<u8>::new(); }",
            "Pair",
            2,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let token = CancellationToken::new();
        let prepared =
            crate::analyzer::IAnalyzer::ensure_resolution_for_tool(&analyzer, &token, &token)
                .unwrap();
        assert!(
            matches!(
                prepared,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{prepared:?}"
        );
        let owner = analyzer
            .all_declarations()
            .find(|unit| unit.terminal_name() == name)
            .unwrap();
        let constraint = json!({"kind":"call", "qualifying_type":{"identity":{"workspace_declaration":owner.declaration_id().to_string()},"arguments":vec![json!({"identity":{"stable":"unqueried"}}); slots]}});
        for negated in [false, true] {
            let pattern = if negated {
                json!({"kind":"call","not":constraint})
            } else {
                constraint.clone()
            };
            let query =
                CodeQuery::from_json(&json!({"languages":["rust"],"match":pattern})).unwrap();
            let result = execute_code_query_with_union_strategy(
                &analyzer,
                &query,
                Default::default(),
                UnionExecutionStrategy::Sequential,
                false,
            )
            .result;
            assert_eq!(
                result.results.len(),
                usize::from(negated),
                "{name}: {result:#?}"
            );
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Complete,
                "{name}: {result:#?}"
            );
        }
    }
}

#[test]
#[hardwon(
    "a8fb0b1ba682: an earlier capture-free unknown union branch was discharged by a later captured row"
)]
fn qualifying_type_union_preserves_first_branch_capture_uncertainty() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "struct Cipher; impl Cipher { fn new() {} } fn run() { Cipher::new(); }",
        )
        .build();
    let analyzer = RustAnalyzer::from_project(project.project().clone());
    let unknown =
        r#"(call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher")))"#;
    for (branches, complete) in [
        (format!(r#"{unknown} (call :capture "chosen")"#), false),
        (format!(r#"(call :capture "chosen") {unknown}"#), true),
        (format!("{unknown} (call)"), true),
    ] {
        let query = CodeQuery::from_sexp(&format!("(language rust (union {branches}))")).unwrap();
        for strategy in [
            UnionExecutionStrategy::Sequential,
            UnionExecutionStrategy::Parallel,
        ] {
            let result = execute_code_query_with_union_strategy(
                &analyzer,
                &query,
                Default::default(),
                strategy,
                false,
            )
            .result;
            assert_eq!(result.results.len(), 1, "{branches}: {result:#?}");
            assert_eq!(
                matches!(result.completion(), CodeQueryCompletion::Complete),
                complete,
                "{branches}: {result:#?}"
            );
        }
    }
}

#[test]
#[hardwon(
    "668bc6da488b: later known alternatives discarded earlier possible captures, allowing anchor to report complete empty"
)]
fn qualifying_type_alternatives_preserve_possible_capture_witnesses() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn known() {} fn consume() {} fn run() { consume(Missing::new(), known(), known()); }",
        )
        .build();
    let analyzer = RustAnalyzer::from_project(project.project().clone());
    let unknown = r#"(call :capture "chosen" :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher")))"#;
    let known = r#"(call :callee (name "known"))"#;
    for (pattern, findings, complete) in [
        (format!("(call (or {unknown} (call)))"), 0, false),
        (format!("(call (or (call) {unknown}))"), 0, true),
        // The later witness binds a different argument. Its tentative binding
        // must not reject the earlier possible witness in a subsequent role.
        (
            format!(
                r#"(call :callee (name "consume") (or (call :args [{unknown}]) (call :args [(call :callee (name "known") :capture "chosen")])) :args [(call :capture "chosen") {known} {known}])"#
            ),
            0,
            false,
        ),
        (
            format!("(function :name \"run\" :has (call (or {unknown} {known})))"),
            0,
            false,
        ),
        (
            format!(
                "(call :callee (name \"consume\") :args [(call (or {unknown} {known})) {known}])"
            ),
            0,
            false,
        ),
    ] {
        let query = CodeQuery::from_sexp(&format!(
            "(anchor :capture \"chosen\" (language rust {pattern}))"
        ))
        .unwrap();
        let result = execute_code_query_with_union_strategy(
            &analyzer,
            &query,
            Default::default(),
            UnionExecutionStrategy::Sequential,
            false,
        )
        .result;
        assert_eq!(result.results.len(), findings, "{pattern}: {result:#?}");
        assert_eq!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            complete,
            "{pattern}: {result:#?}"
        );
    }
}

#[test]
#[hardwon(
    "b59a30c965b6: policy seed-union units retained 16 qualifying unknowns already decided by written-name branches"
)]
fn qualifying_type_seed_union_units_match_whole_rows_and_diagnostics() {
    use crate::structural::search::{
        CodeQueryExecutionScope, UnitExecutionResult, execute_code_query_unit, merge_unit_rows,
    };
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn run() { Rc4::<_>::new(); Rc4::new(); cbc::Encryptor::<Des>::new(); Aes128::new(); }")
        .build();
    let analyzer = RustAnalyzer::from_project(fixture.project().clone());
    let files = analyzer.analyzed_files();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let qualifier =
        r#":qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher"))"#;
    let unknown = format!(r#"(call :callee (name "new") {qualifier})"#);
    let unknown_rc4 = format!(r#"(call :callee (name "new") :receiver (name "Rc4") {qualifier})"#);
    let known = r#"(call :callee (name "new") :receiver (name "Rc4"))"#;
    let captured = r#"(call :capture "chosen" :callee (name "new") :receiver (name "Rc4"))"#;
    let written = r#"(call :callee (name "new") :type-arguments [(name "Des")])"#;
    for (label, branches, row_count, diagnostic_count) in [
        (
            "gate shape retains the undecided strong constructor",
            format!("{written} {known} {unknown}"),
            3,
            1,
        ),
        (
            "capture-free unknown before a deciding branch",
            format!("{unknown_rc4} {known}"),
            2,
            0,
        ),
        (
            "later capture-free row cannot replace captured representative",
            format!("{unknown_rc4} {captured} {known}"),
            2,
            2,
        ),
        (
            "earlier captured winner is stable",
            format!("{captured} {unknown_rc4}"),
            2,
            0,
        ),
    ] {
        let query = CodeQuery::from_sexp(&format!("(language rust (union {branches}))")).unwrap();
        let whole = execute_code_query_unit(
            &analyzer,
            &flow,
            None,
            &query,
            Default::default(),
            None,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let units = files
            .iter()
            .map(|file| {
                let unit = execute_code_query_unit(
                    &analyzer,
                    &flow,
                    None,
                    &query,
                    Default::default(),
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
                );
                // A kept unit must compose with the same evidence after reopening.
                serde_json::from_value::<UnitExecutionResult>(serde_json::to_value(unit).unwrap())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for unit in &units {
            assert_eq!(unit.gap_receipt, whole.gap_receipt, "receipt: {label}");
        }
        if diagnostic_count == 0 {
            assert_eq!(whole.gap_receipt, GapReceipt::NoGap, "whole: {label}");
            for unit in &units {
                assert_eq!(unit.gap_receipt, GapReceipt::NoGap, "unit: {label}");
            }
        }
        let whole = merge_unit_rows(&query, [whole]);
        let partitioned = merge_unit_rows(&query, units);
        assert_eq!(partitioned.items, whole.items, "{label}");
        assert_eq!(partitioned.evidence, whole.evidence, "{label}");
        assert_eq!(
            serde_json::to_value(&partitioned.diagnostics).unwrap(),
            serde_json::to_value(&whole.diagnostics).unwrap(),
            "{label}"
        );
        assert_eq!(partitioned.items.len(), row_count, "{label}");
        assert_eq!(
            partitioned.diagnostics.len(),
            diagnostic_count,
            "{label}: {:?}",
            partitioned.diagnostics
        );
        assert!(!partitioned.truncated, "{label}");
    }
}

#[test]
#[hardwon("#6522: guarded-path advisory must not create an incomplete receipt")]
fn guarded_path_advisory_keeps_the_unit_complete() {
    use crate::structural::search::{CodeQueryExecutionScope, execute_code_query_unit};
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "fn f(b: bool) { if b { hit(); } }")
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp(
        r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
    )
    .unwrap();
    let unit = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        Default::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert!(
        unit.diagnostics
            .iter()
            .any(|d| d.impact == CodeQueryDiagnosticImpact::Advisory),
        "{:?}",
        unit.diagnostics
    );
    assert_eq!(unit.completion, CodeQueryCompletion::Complete);
    assert_eq!(unit.gap_receipt, GapReceipt::NoGap);

    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "fn f() { g(); } fn g() { h(); } fn h() {}")
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(r#"(guarded-paths :direction outgoing :event call :depth 1 (procedure-of (function :name "f")))"#).unwrap();
    let unit = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        Default::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert!(
        unit.diagnostics
            .iter()
            .any(|d| d.impact == CodeQueryDiagnosticImpact::DeclaredNonExhaustive),
        "{:?}",
        unit.diagnostics
    );
    assert!(
        matches!(unit.completion, CodeQueryCompletion::Incomplete { .. }),
        "{:?}: {:?}",
        unit.completion,
        unit.diagnostics
    );
    assert!(matches!(unit.gap_receipt, GapReceipt::Gap(_)));
}

#[test]
#[hardwon("#6522: a gap at the global limit can displace a match in another file")]
fn file_gap_at_result_limit_agrees_between_whole_and_sliced() {
    use crate::structural::search::{
        CodeQueryExecutionScope, execute_code_query_unit, merge_unit_rows,
    };
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("src/a.rs", "fn broken() { let x = ; }")
        .file("src/b.rs", "fn f() { hit(); }")
        .build();
    let analyzer = RustAnalyzer::from_project(fixture.project().clone());
    let files = analyzer.analyzed_files();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    for limit in [1, 2] {
        let mut query = CodeQuery::from_sexp("(language rust (call))").unwrap();
        query.limit = limit;
        let whole = execute_code_query_unit(
            &analyzer,
            &flow,
            None,
            &query,
            Default::default(),
            None,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let units = files
            .iter()
            .map(|file| {
                execute_code_query_unit(
                    &analyzer,
                    &flow,
                    None,
                    &query,
                    Default::default(),
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
                )
            })
            .collect::<Vec<_>>();
        let mut sliced = merge_unit_rows(&query, units);
        sliced.apply_result_limit(limit);
        assert_eq!(whole.rows.len(), 1);
        assert_eq!(whole.gap_receipt, sliced.gap_receipt, "limit={limit}");
        if limit == 1 {
            assert!(whole.gap_receipt.is_unknown());
            assert!(whole.truncated && sliced.truncated);
            assert!(whole.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached
            }));
            assert!(sliced.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached
            }));
        } else {
            assert!(
                whole.gap_receipt.file_paths().is_some_and(|paths| paths
                    .paths()
                    .iter()
                    .any(|path| path.as_str() == "src/a.rs"))
            );
        }
    }
}

#[test]
#[hardwon("#6522: a union discharges qualifying sites while retaining another file's syntax gap")]
fn qualifying_union_preserves_other_file_gap_in_whole_and_sliced_runs() {
    use crate::structural::search::{
        CodeQueryExecutionScope, execute_code_query_unit, merge_unit_rows,
    };
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("src/a.rs", "fn run() { Cipher::new(); }")
        .file("src/b.rs", "fn broken() { let x = ; }")
        .build();
    let analyzer = RustAnalyzer::from_project(fixture.project().clone());
    let files = analyzer.analyzed_files();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp(r#"(union (where "src/a.rs" (language rust (call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher"))))) (language rust (call)))"#).unwrap();
    for limited in [false, true] {
        let limits = if limited {
            CodeQueryExecutionLimits {
                max_fact_nodes: 1,
                ..Default::default()
            }
        } else {
            CodeQueryExecutionLimits::default()
        };
        let whole = execute_code_query_unit(
            &analyzer,
            &flow,
            None,
            &query,
            limits,
            None,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let units = files
            .iter()
            .map(|file| {
                execute_code_query_unit(
                    &analyzer,
                    &flow,
                    None,
                    &query,
                    limits,
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
                )
            })
            .collect::<Vec<_>>();
        if limited {
            let broken = files
                .iter()
                .position(|file| {
                    brokk_bifrost_core::path_utils::rel_path_string(file) == "src/b.rs"
                })
                .unwrap();
            assert!(units[broken].gap_receipt.is_unknown());
            assert!(
                units[broken]
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code
                        == CodeQueryDiagnosticCode::ExecutionBudgetExhausted)
            );
        }
        let sliced = merge_unit_rows(&query, units);
        assert_eq!(
            whole.gap_receipt, sliced.gap_receipt,
            "limited={limited}, whole={:?}, sliced={:?}",
            whole.diagnostics, sliced.diagnostics
        );
        if limited {
            assert!(whole.gap_receipt.is_unknown());
        } else {
            assert!(
                whole
                    .gap_receipt
                    .file_paths()
                    .is_some_and(|paths| paths.paths().len() == 1
                        && paths.paths().iter().next().unwrap().as_str() == "src/b.rs"),
                "receipt={:?}, diagnostics={:?}",
                whole.gap_receipt,
                whole.diagnostics
            );
            assert!(
                whole
                    .diagnostics
                    .iter()
                    .any(|d| d.code == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete)
            );
            assert!(
                !whole
                    .diagnostics
                    .iter()
                    .any(|d| d.code == CodeQueryDiagnosticCode::QualifyingTypeUnresolved)
            );
        }
    }
}

#[test]
#[hardwon("#6522: discharge qualifying sites before bounding whole and sliced receipts")]
fn qualifying_union_discharge_agrees_across_258_files() {
    use crate::structural::search::{
        CodeQueryExecutionScope, execute_code_query_unit, merge_unit_rows,
    };
    for unresolved in [false, true] {
        let mut project = InlineTestProject::with_language(Language::Rust);
        for index in 0..258 {
            let call = if unresolved && index == 257 {
                "Cipher::other()"
            } else {
                "Cipher::new()"
            };
            project = project.file(
                format!("src/f{index}.rs"),
                format!("fn run() {{ {call}; }}"),
            );
        }
        let fixture = project.build();
        let analyzer = RustAnalyzer::from_project(fixture.project().clone());
        let files = analyzer.analyzed_files();
        assert_eq!(files.len(), 258);
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let mut query = CodeQuery::from_sexp(r#"(language rust (union (call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher"))) (call :callee (name "new"))))"#).unwrap();
        query.limit = 1000;
        let whole = execute_code_query_unit(
            &analyzer,
            &flow,
            None,
            &query,
            Default::default(),
            None,
            CodeQueryExecutionScope::whole_workspace(),
        );
        if !unresolved {
            assert_eq!(whole.gap_receipt, GapReceipt::NoGap, "whole overflow");
        }
        let units = files
            .iter()
            .map(|file| {
                execute_code_query_unit(
                    &analyzer,
                    &flow,
                    None,
                    &query,
                    Default::default(),
                    None,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
                )
            })
            .collect::<Vec<_>>();
        let sliced = merge_unit_rows(&query, units);
        assert_eq!(
            whole.gap_receipt, sliced.gap_receipt,
            "unresolved={unresolved}"
        );
        assert_eq!(matches!(whole.gap_receipt, GapReceipt::NoGap), !unresolved);
        assert_eq!(
            matches!(whole.completion, CodeQueryCompletion::Complete),
            !unresolved
        );
        assert_eq!(
            matches!(
                code_query_completion(sliced.truncated, &sliced.diagnostics),
                CodeQueryCompletion::Complete
            ),
            !unresolved,
            "sliced completion: unresolved={unresolved}"
        );
    }
}

#[test]
#[hardwon(
    "c931785ef074: rendered capture truncation falsely discharged earlier qualifying-type uncertainty in seed units"
)]
fn qualifying_type_seed_union_preserves_unknowns_after_capture_render_truncation() {
    use crate::structural::search::{
        CodeQueryExecutionScope, UnitExecutionResult, UnitRowItemTerminal, execute_code_query_unit,
        merge_unit_rows,
    };
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn run() { Rc4::new(); }")
        .build();
    let analyzer = RustAnalyzer::from_project(fixture.project().clone());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp(
        r#"(language rust (union
            (call :callee (name "new") :qualifying-type
                (instantiated-type :identity (qualified "unresolved.Cipher")))
            (call :capture "chosen" :callee (name "new"))))"#,
    )
    .unwrap();
    let unit = execute_code_query_unit(
        &analyzer,
        &flow,
        None,
        &query,
        Default::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let whole = merge_unit_rows(&query, [unit.clone()]);
    let mut truncated = unit;
    assert_eq!(truncated.rows.len(), 1);
    let Some(UnitRowItemTerminal::StructuralMatch { captures, .. }) =
        &mut truncated.rows[0].item.terminal
    else {
        panic!("expected structural row");
    };
    assert!(!captures.is_empty());
    // Exercise the persisted renderer/consumer boundary: an exhausted renderer
    // omits all captures and publishes this existing receipt. Reopening that
    // product must not reinterpret the omitted captures as proved absence.
    captures.clear();
    let render_cache = PipelineRenderCache {
        capture_truncated_rows: 1,
        ..Default::default()
    };
    render_cache.report_capture_truncation(&mut truncated.diagnostics);
    let reopened =
        serde_json::from_value::<UnitExecutionResult>(serde_json::to_value(truncated).unwrap())
            .unwrap();
    let reopened = merge_unit_rows(&query, [reopened]);
    let qualifying = |diagnostics: &[CodeQueryDiagnostic]| {
        diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::QualifyingTypeUnresolved
            })
            .map(|diagnostic| serde_json::to_value(diagnostic).unwrap())
            .collect::<Vec<_>>()
    };
    let expected = qualifying(&whole.diagnostics);
    assert_eq!(expected.len(), 1);
    assert_eq!(qualifying(&reopened.diagnostics), expected);
    assert_eq!(reopened.items.len(), whole.items.len());
    assert!(reopened.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == CodeQueryDiagnosticCode::RenderedCapturesTruncated
    }));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13055: an unsuffixed integer initializer was assumed to be i32"
)]
fn unsuffixed_integer_initializer_does_not_bound_later_values() {
    let rows = contradictory_condition_rows(
        Language::Rust,
        "sample.rs",
        "fn read_u64() -> u64 { 0 } fn f() { let mut x = 5; x = read_u64(); if x > 2_147_483_647 {} }",
    );
    assert_eq!(rows.len(), 1);
    assert_ne!(rows[0].1, Some("always_false"), "{rows:?}");
}

#[test]
#[hardwon("#15151: a Rust loop policy panicked on a foreign artifact allocation")]
fn rust_loop_in_cargo_package_reports_loop_relations() {
    let source = r#"fn scan(patch: &str) -> Vec<Hit> {
    for (path, lines) in files {
        for (index, line) in lines.iter().enumerate() {
            if previous.is_some_and(|previous| line.number != previous + 1) {
                while loops.last().is_some_and(|&loop_depth| depth <= loop_depth) {
                }
                if let Some(next) = lines.get(index + 1).filter(|next| next.number == line.number + 1) {
                    if matches!(next.text.trim(), "pass" | "..." | "continue") {
                    }
                }
            }
        }
    }
}
"#;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"repro\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(loop-relations (procedure-of (language rust (function :name \"scan\"))))",
    )
    .unwrap();
    let result = execute_workspace(&workspace, &Default::default(), &query);
    assert!(!result.truncated, "{result:#?}");
    let mut has_while = false;
    for item in &result.results {
        let CodeQueryResultValue::LoopRelation { value } = &item.value else {
            panic!("expected a loop relation: {item:#?}");
        };
        assert_eq!(value.path, "src/lib.rs");
        assert!(
            !value.reasons.iter().any(|reason| matches!(reason,
                CodeQueryLoopReason::Flow { detail } if detail == "flow_state_unavailable"
            )),
            "{value:#?}"
        );
        has_while |= value.range.start_line == 5 && value.loop_kind == "while";
    }
    assert!(has_while, "{result:#?}");
}

fn rust_dead_write_over_log_macro(main: &str) -> brokk_bifrost_rql::CodeQueryResult {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[workspace]\n[package]\nname = \"flow_panic\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[[bin]]\nname = \"flow_panic\"\npath = \"main.rs\"\n[dependencies]\nlog = \"0.4\"\n",
        )
        .file("main.rs", main)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": { "kind": "callable" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "assignment_relations", "assignment_relation": ["dead_write"] }
        ],
        "limit": 1000,
        "result_detail": "full"
    }))
    .expect("Rust dead-write query");
    execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    )
}

#[test]
#[hardwon("#13209: candidate macro handles panicked the flow cache")]
fn rust_dead_write_over_log_macro_call_does_not_panic() {
    // Issue #13209: this 29-byte input panicked the procedure-scoped flow cache.
    let result = rust_dead_write_over_log_macro("fn main() { log::info!(\"x\"); }");
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert!(result.results.is_empty(), "{result:#?}");
}

fn dead_write_rows(result: &brokk_bifrost_rql::CodeQueryResult) -> Vec<(usize, &'static str)> {
    result
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::AssignmentRelation { value } = &item.value else {
                panic!("assignment relation row: {item:#?}");
            };
            (value.range.start_line, value.verdict)
        })
        .collect()
}

#[test]
#[hardwon("#13209: candidate macro handles panicked the flow cache")]
fn rust_dead_write_beside_a_log_macro_call_keeps_shared_allocation_flow() {
    // Dead-write supplies the ownership handle's exact allocation. Preserve
    // its supported interpretation rather than refusing the macro procedure.
    let result = rust_dead_write_over_log_macro(
        "fn main() {\n    let mut x = 1;\n    x = 2;\n    log::info!(\"{}\", x);\n}\n",
    );
    assert_eq!(
        dead_write_rows(&result),
        [(2, "dead"), (3, "live")],
        "{result:#?}"
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
}

#[test]
#[hardwon("#13209: blanket alternate refusal lost main.rs:11 from unused-value")]
fn rust_certified_macro_rebind_keeps_dead_and_live_writes() {
    use super::super::flow_state::FlowStateTraversalCache;
    use brokk_bifrost_flow::flow_state::{
        FlowStateRequest, FlowStateRequestMemos, flow_state_for_materialized_procedure,
    };

    // Reduced from unusedentities/main.rs:10-27. The matches! guard selects
    // the alternate arena, and println! reads b from that interpretation.
    let source = "fn locals_1() {\n    let a = 1;\n    let b = 1;\n    if matches!(Some(0), Some(_)) { println!(\"use {}\", b); }\n}\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .with_git()
        .file("Cargo.toml", "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\npath=\"main.rs\"\n")
        .file("main.rs", source)
        .build();
    // The real listing receipt rejects ignore files changed within two seconds.
    // Let this fixture's new Git metadata leave that window before proving it.
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    use crate::analyzer::semantic_model::{
        CatalogCoordinate, CatalogPackSourceKind, test_snapshot_from_compiled_pack,
    };
    // The existing standard-macro audit fixture certifies println's semantics;
    // it adds no executable models or product declarations.
    let audit = json!({
        "schema_version": 2, "pack_id": "bifrost.rust-stdlib", "version": "1.100.0-nightly",
        "producer": {"name": "test-only", "version": "1.0.0"},
        "language": "rust", "ecosystem": "cargo",
        "compatibility": {"bifrost": "*", "toolchains": [{"name": "rust", "requirement": "=1.100.0-nightly"}]},
        "provenance": {"source": "test-only #13209 macro audit", "revision": "fb6531d550e0075b9eb9a51464f404805eec87d9"},
        "license": "NOASSERTION", "completeness": "complete",
        "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{"id": "audit-marker", "activation": [{"package": {"name": "app"}}],
            "payload": {"kind": "declaration_facts", "types": [{
                "id": "std.marker", "name": "std.Marker", "type_kind": "struct", "visibility": "public",
                "locator": {"kind": "artifact", "path": "fixture.json", "symbol": "std.Marker"}
            }], "members": [], "relations": []}}]
    });
    let compiled = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&audit).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let snapshot = test_snapshot_from_compiled_pack(
        compiled,
        SemanticModelActivationEvidence {
            authored_block: None,
            language: "rust".into(),
            ecosystem: "cargo".into(),
            package: Some(CatalogCoordinate {
                name: "app".into(),
                version: Some(Version::new(0, 1, 0)),
            }),
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "rust".into(),
                version: Some(Version::parse("1.100.0-nightly").unwrap()),
            }),
            target: None,
            configuration: None,
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
        },
        CatalogPackSourceKind::EphemeralWorkspace,
    );
    let _scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_activation_read(
        workspace.analyzer(),
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead::for_test(
            Some(snapshot),
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
        ),
    );
    let file = project.file("main.rs");
    let token = crate::cancellation::CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut budget, &token);
    let outcome = workspace
        .materialize_program_semantics(&file, &mut request)
        .unwrap();
    let artifact = outcome.available_value().unwrap();
    let base = artifact
        .procedure_handle(artifact.procedures()[0].id())
        .unwrap();
    let omissions =
        crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let selected = workspace
        .ownership_procedure_handle(&base, &mut request)
        .unwrap();
    assert!(
        selected.available_value().is_some(),
        "{selected:#?}; omissions: {:#?}",
        omissions.captured_read_incompleteness()
    );
    let selected = &selected.available_value().unwrap().handle;
    assert!(selected.is_candidate_alternate(), "{selected:#?}");
    assert_eq!(artifact.key(), selected.artifact().key());
    assert!(!std::sync::Arc::ptr_eq(artifact, selected.artifact()));
    let state = flow_state_for_materialized_procedure(
        &workspace,
        &file,
        outcome.clone(),
        selected,
        &mut FlowStateRequest::new(
            &token,
            FlowStateRequestMemos::new(workspace.retention_budget()),
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(
                workspace.analyzer(),
            ),
        ),
    );
    assert_eq!(state.procedures.len(), 1, "{state:#?}");

    // Use the same allocation and ID on both sides to exercise the
    // interpretation component of the cache scope independently.
    let mut cache = FlowStateTraversalCache::default();
    let base = selected.base_interpretation();
    let base_state =
        cache.for_materialized_procedure(&workspace, &file, outcome.clone(), &base, Some(&token));
    let alternate_state = cache.for_materialized_procedure(
        &workspace,
        &file,
        outcome.clone(),
        selected,
        Some(&token),
    );
    assert_eq!(base_state.procedures.len(), 1);
    assert_eq!(alternate_state.procedures.len(), 1);
    assert!(!Arc::ptr_eq(&base_state, &alternate_state));
    let base_hit =
        cache.for_materialized_procedure(&workspace, &file, outcome, &base, Some(&token));
    assert!(Arc::ptr_eq(&base_state, &base_hit));

    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"], "match": {"kind": "callable"},
        "steps": [{"op": "procedure_of"}, {"op": "assignment_relations", "assignment_relation": ["dead_write"]}],
        "result_detail": "full"
    })).unwrap();
    let result = execute_workspace(&workspace, &Default::default(), &query);
    assert_eq!(
        dead_write_rows(&result),
        [(2, "dead"), (3, "live")],
        "{result:#?}"
    );
}

#[test]
#[hardwon("#16371: Go nilness no-return omissions agree with proven semantic dispatch")]
fn go_rql_nonreturn_omission_requires_proven_semantic_dispatch() {
    use crate::analyzer::semantic::{CandidateCoverage, DispatchOracle, ProofStatus};
    use brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode;

    let source = r#"package main
import "embed"
var embedded embed.FS
func noReturn(flag bool, p *int) { var value *int; if flag { value = p; embedded.Open("stop") }; _ = *value }
type opener interface { Open(string) }
func openCall(value opener) { value.Open("other") }
"#;
    let project = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/dispatch\n")
        .file("main.go", source)
        .build();
    let mut config = AnalyzerConfig::default();
    config.go.dependency_discovery.mode = GoDependencyDiscoveryMode::Disabled;
    let workspace = project.workspace_analyzer(config);
    let catalog =
        brokk_bifrost_go_analysis::analyzer::go::native_points::activate_receiver_models_for_test(
            workspace.analyzer(),
        );
    let pack = compile_source(SourceFormat::Json, br#"{
      "schema_version":11,"pack_id":"test.go.16371-noreturn","version":"1.0.0",
      "producer":{"name":"test","version":"1.0.0"},"language":"go","ecosystem":"go-module",
      "compatibility":{},"provenance":{"source":"test-only #16371 Go RQL vs semantic dispatch"},
      "license":"Apache-2.0","completeness":"complete",
      "safety":{"generated_code_only":false,"review_required":false},
      "shards":[{"id":"summaries","activation":[{}],"payload":{"kind":"procedure_summaries","summaries":[{"id":"test.go.16371.open","target":{"path":"synthetic/receiver.go","symbol":"embed.FS.Open(name string)","has_receiver":true,"parameter_count":1},"completeness":"complete","normal_continuation_absent":true,"transfers":[],"effects":[]}]}}]
    }"#, &CompilerOptions::default()).expect("test-only Go model compiles");
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:go-16371-noreturn".into(),
            },
        )
        .unwrap();
    let activation = acquire_active_semantic_models(workspace.analyzer(), &catalog, None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,language:"go".into(), ecosystem:"go-module".into(), package:None, module:None, toolchain:None, target:None, configuration:None, production_input_digest:None, verified_raw_artifacts:Vec::new()}],
            controls:Vec::new(), limits:SemanticModelRuntimeLimits::default(),
        }, &CancellationToken::default());
    assert!(
        matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
        "{activation:#?}"
    );
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    let file = project.file("main.go");
    let facts = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find_map(|provider| provider.structural_facts(&file))
        .unwrap();
    let shapes = crate::analyzer::usages::call_shape::call_shapes_in_file(
        &facts,
        &file,
        facts.nodes().len(),
    );
    assert_eq!(shapes.len(), 2, "{shapes:#?}");
    for shape in &shapes {
        let text = &source[shape.outcome.range.start_byte..shape.outcome.range.end_byte];
        let lookup = crate::analyzer::usages::effects::modeled_call_targets_for_shape(
            workspace.analyzer(),
            shape,
            source.into(),
            crate::analyzer::usages::call_relations::CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 1,
                max_source_bytes: usize::MAX,
                max_candidates: 100,
            },
            None,
        );
        let omitted = super::super::effects::test_modeled_call_proves_normal_continuation_absent(
            workspace.analyzer(),
            shape,
        );
        assert_eq!(
            omitted,
            text.starts_with("embedded.Open("),
            "{text}: {lookup:#?}"
        );
    }

    let cancellation = CancellationToken::default();
    let outcome = workspace
        .materialize_program_semantics(
            &file,
            &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
        )
        .unwrap();
    let artifact = outcome.available_value().expect("Go artifact");
    let mut checked = 0;
    for procedure in artifact.procedures() {
        let handle = artifact.procedure_handle(procedure.id()).unwrap();
        for call in procedure.call_sites() {
            let span = procedure
                .source_mapping(call.source)
                .unwrap()
                .locator
                .anchor()
                .span();
            if !source
                .get(span.start_byte() as usize..span.end_byte() as usize)
                .is_some_and(|text| text.starts_with("embedded.Open("))
            {
                continue;
            }
            let normal = call
                .normal_continuation
                .target()
                .expect("the call has a normal continuation to omit");
            assert!(
                procedure
                    .successor_edges(call.point)
                    .any(|(_, control)| control.target_point == normal)
            );
            let call = handle.call_site_handle(call.id).unwrap();
            let dispatch = workspace
                .semantic_oracle_provider()
                .resolve_call(
                    &call,
                    &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
                )
                .unwrap();
            let selected = dispatch.available_value().expect("semantic dispatch");
            assert_eq!(
                selected.coverage(),
                CandidateCoverage::Exhaustive,
                "{selected:#?}"
            );
            assert!(!selected.boundaries().is_empty(), "{selected:#?}");
            assert!(
                selected
                    .boundaries()
                    .iter()
                    .all(|boundary| boundary.proof == ProofStatus::Proven),
                "{selected:#?}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 1, "compare the sole non-returning modeled call");
}

#[test]
fn gap_sites_are_not_duplicated_by_seed_memo_replay() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write("function broken( {\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let branch = json!({ "match": { "kind": "function" } });
    let cold_query = CodeQuery::from_json(&branch).expect("single seed");
    let replay_query =
        CodeQuery::from_json(&json!({"union": [branch.clone(), branch]})).expect("union");
    let run = |query| {
        execute_internal(
            &analyzer,
            None,
            query,
            CodeQueryExecutionLimits::default(),
            None,
            None,
            true,
        )
    };
    let cold = run(&cold_query);
    let replay = run(&replay_query);
    assert!(replay.execution_profile().unwrap().cache.seed_result.hits > 0);
    let expected = cold.gap_sites.select(32);
    assert!(
        !expected.0.is_empty(),
        "fixture must produce gap observations"
    );
    assert_eq!(expected, replay.gap_sites.select(32));
    struct ResetMemo;
    impl Drop for ResetMemo {
        fn drop(&mut self) {
            TEST_DISABLE_SEED_MEMO.with(|disabled| disabled.set(false));
        }
    }
    TEST_DISABLE_SEED_MEMO.with(|disabled| disabled.set(true));
    let _reset = ResetMemo;
    let no_memo = run(&replay_query);
    assert_eq!(
        no_memo.execution_profile().unwrap().cache.seed_result.hits,
        0
    );
    assert_eq!(expected, no_memo.gap_sites.select(32));
}

#[test]
fn cancelled_set_keeps_the_earlier_operands_gap_site() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write("function broken( {\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let branch = json!({ "match": { "kind": "function" } });
    let query = CodeQuery::from_json(&json!({"intersect": [branch.clone(), branch]})).unwrap();
    // Warm the fixture before choosing a deterministic cancellation check.
    let run = |cancellation: Option<&CancellationToken>| {
        execute_internal(
            &analyzer,
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            cancellation,
            None,
            true,
        )
    };
    let _ = run(None);
    let mut found = None;
    for checks in 1..=1024 {
        let token = CancellationToken::cancel_after_checks_for_test(checks);
        let result = run(Some(&token));
        let Some(profile) = result.execution_profile() else {
            continue;
        };
        let first_finished = profile.operators.iter().any(|op| {
            op.branch.as_slice() == [0]
                && op.operator == PhysicalQueryOperator::SeedScan
                && !op.result_cancelled
        });
        let later_cancelled = profile
            .operators
            .iter()
            .any(|op| op.branch.as_slice() == [1] && op.result_cancelled);
        if first_finished
            && later_cancelled
            && result.result.completion() == CodeQueryCompletion::Cancelled
        {
            found = Some(result);
            break;
        }
    }
    let result = found.expect("cancel after the first operand and during the second");
    assert!(
        result.result.diagnostics.semantic().iter().any(|d| d.code
            == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete
            && d.branch.first() == Some(&0)),
        "{:?}",
        result.result.diagnostics
    );
    let sites = result.gap_sites.select(32).0;
    assert!(
        sites.iter().any(
            |item| matches!(&item.site, GapSite::Site { file, .. } if file.as_str() == "app.ts")
        ),
        "{sites:?}"
    );
}

#[test]
fn gap_sites_survive_qualifying_unit_json_replay() {
    use crate::structural::search::{
        CodeQueryExecutionScope, execute_code_query_unit, merge_unit_rows,
    };
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("src/a.rs", "fn first() { Cipher::new(); }")
        .file("src/b.rs", "fn second() { Cipher::other(); }")
        .build();
    let analyzer = RustAnalyzer::from_project(fixture.project().clone());
    let files = analyzer.analyzed_files();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp(r#"(language rust (union (call :qualifying-type (instantiated-type :identity (qualified "unresolved.Cipher"))) (call :callee (name "new"))))"#).unwrap();
    let units: Vec<_> = files
        .iter()
        .map(|file| {
            execute_code_query_unit(
                &analyzer,
                &flow,
                None,
                &query,
                Default::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
            )
        })
        .collect();
    let replay: Vec<UnitExecutionResult> = units
        .iter()
        .map(|unit| serde_json::from_slice(&serde_json::to_vec(unit).unwrap()).unwrap())
        .collect();
    let cold = merge_unit_rows(&query, units).gap_sites.select(32);
    let warm = merge_unit_rows(&query, replay).gap_sites.select(32);
    assert!(
        cold.0
            .iter()
            .any(|item| item.group == CodeQueryDiagnosticCode::QualifyingTypeUnresolved),
        "fixture must leave one qualifying gap: {cold:#?}"
    );
    assert_eq!(cold, warm);
}

#[test]
#[hardwon("#17663: unwrapped Python selector prepared unrelated Rust semantic IR")]
fn intrinsic_python_selector_only_prepares_python_semantic_ir() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), "test.py")
        .write("def f(flag):\n    if flag:\n        value = 1\n    return value\n")
        .unwrap();
    ProjectFile::new(root.clone(), "lib.rs")
        .write("fn f() { let x = 1; }\n")
        .unwrap();
    let workspace = two_language_analyzer(&root);
    assert!(workspace.analyzer().languages().contains(&Language::Rust));
    assert!(workspace.analyzer().languages().contains(&Language::Python));
    let query = CodeQuery::from_sexp("(filter :where ((relation eq undefined_placeholder_variable) (outcome eq may_be_uninitialized) (proof eq proven) (completeness eq complete)) (python-uninitialized-variable (union (binding-uses (bindings)) (occurrences :class reference :role [value_reference receiver_position]))))").unwrap();
    TEST_ENSURE_LANGUAGES.with(|record| record.borrow_mut().clear());
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        !result.results.is_empty(),
        "Python production path must run: {result:?}"
    );
    TEST_ENSURE_LANGUAGES.with(|record| assert_eq!(&*record.borrow(), &[vec![Language::Python]]));
}

#[test]
#[hardwon("#17663: intrinsic narrowing must not recurse through invalid deep plans")]
fn intrinsic_narrowing_rejects_deep_programmatic_plan_without_stack_overflow() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "# value = 1\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut query = CodeQuery::from_source("(python-commented-out-code (comment))").unwrap();
    let leaf = CodeQuery::from_source("(comment)").unwrap().plan;
    let mut nested = std::mem::replace(&mut query.plan, leaf.clone());
    for _ in 0..100_000 {
        nested = CodeQueryPlan {
            source: CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches: vec![nested, leaf.clone()],
            },
            steps: Vec::new(),
        };
    }
    query.plan = nested;
    let detailed = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let has_depth_error = detailed.result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code() == CodeQueryDiagnosticCode::InvalidPlan
            && diagnostic.message().contains("depth")
    });
    // Dropping the authored box/vector tree recursively would itself overflow.
    let mut nested = std::mem::replace(&mut query.plan, leaf);
    while let CodeQueryPlanSource::Set { mut branches, .. } = nested.source {
        nested = branches.remove(0);
    }
    assert!(has_depth_error, "{:?}", detailed.result.diagnostics);
}

#[test]
fn assignment_relation_names_filter_dead_writes_in_rust_and_python() {
    for (language, label, path, source) in [
        (
            Language::Rust,
            "rust",
            "main.rs",
            "fn sample() { let _scratch = 1; let scratch = 2; }\n",
        ),
        (
            Language::Python,
            "python",
            "main.py",
            "def sample():\n    _scratch = 1\n    scratch = 2\n",
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(path, source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let run = |filter: bool| {
            let mut steps = vec![
                json!({"op":"procedure_of"}),
                json!({"op":"assignment_relations", "assignment_relation":["dead_write"]}),
            ];
            if filter {
                steps.push(json!({"op":"filter", "where":[{"field":"name", "op":"regex", "value":{"string":"^[^_]"}}]}));
            }
            let query = CodeQuery::from_json(&json!({"languages":[label], "match":{"kind":"function", "name":"sample"}, "steps":steps, "result_detail":"full"})).unwrap();
            execute_workspace(&workspace, &Default::default(), &query)
        };
        let unfiltered = run(false);
        let names = |result: &brokk_bifrost_rql::CodeQueryResult| {
            result
                .results
                .iter()
                .filter_map(|item| match &item.value {
                    CodeQueryResultValue::AssignmentRelation { value } => value.name.clone(),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(&unfiltered),
            ["_scratch", "scratch"],
            "{label}: {unfiltered:#?}"
        );
        let filtered = run(true);
        assert_eq!(names(&filtered), ["scratch"], "{label}: {filtered:#?}");
    }
}

#[test]
fn assignment_relation_member_write_has_no_binding_name() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Field.java",
            "class Field { int value; void check() { this.value = this.value; } }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["java"], "match": {"kind": "method", "name": "check"},
        "steps": [{"op":"procedure_of"}, {"op":"assignment_relations", "assignment_relation":["self_assignment"]}],
        "result_detail":"full"
    })).unwrap();
    let result = execute_workspace(&workspace, &Default::default(), &query);
    assert!(!result.results.is_empty(), "{result:#?}");
    for item in &result.results {
        let CodeQueryResultValue::AssignmentRelation { value } = &item.value else {
            panic!("{item:#?}")
        };
        assert_eq!(value.name, None, "{result:#?}");
        assert_eq!(value.name_reason, None, "{result:#?}");
        assert!(
            matches!(value.storage_kind, "member" | "element" | "indirect"),
            "{result:#?}"
        );
    }
}

#[test]
fn php_assignment_relation_uses_binding_token_inside_variable_name() {
    let project = InlineTestProject::with_language(Language::Php)
        .file(
            "sample.php",
            "<?php function sample() { $scratch = 1; $scratch = $scratch; }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["php"], "match": {"kind": "function", "name": "sample"},
        "steps": [{"op":"procedure_of"}, {"op":"assignment_relations", "assignment_relation":["self_assignment"]}],
        "result_detail":"full"
    })).unwrap();
    let result = execute_workspace(&workspace, &Default::default(), &query);
    let value = result
        .results
        .iter()
        .find_map(|item| match &item.value {
            CodeQueryResultValue::AssignmentRelation { value }
                if value.verdict == "self_assignment" =>
            {
                Some(value)
            }
            _ => None,
        })
        .expect("PHP self-assignment row");
    assert_eq!(value.name.as_deref(), Some("scratch"), "{result:#?}");
}

#[test]
fn assignment_name_unknown_is_not_a_complete_filter_mismatch() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "main.rs",
            "fn outer() { let mut scratch = 1; let mut c = || { scratch = scratch; }; c(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = |filter: bool| {
        let mut steps = vec![
            json!({"op":"procedure_of"}),
            json!({"op":"assignment_relations", "assignment_relation":["self_assignment"]}),
        ];
        if filter {
            steps.push(json!({"op":"filter", "where":[{"field":"name", "op":"regex", "value":{"string":"^[^_]"}}]}));
        }
        CodeQuery::from_json(&json!({"languages":["rust"], "match":{"kind":"callable"}, "steps":steps, "result_detail":"full"})).unwrap()
    };
    let raw = execute_workspace(&workspace, &Default::default(), &query(false));
    assert!(raw.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::AssignmentRelation { value } if value.name_reason.is_some())), "{raw:#?}");
    let filtered = execute_workspace(&workspace, &Default::default(), &query(true));
    assert_ne!(
        filtered.completion(),
        CodeQueryCompletion::Complete,
        "{filtered:#?}"
    );
    assert!(
        filtered.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::SemanticResultsOmitted
                && diagnostic.message().contains("BindingName")
        }),
        "{filtered:#?}"
    );
    assert!(filtered.results.iter().all(|item| !matches!(
        &item.value, CodeQueryResultValue::AssignmentRelation { value } if value.name_reason.is_some()
    )), "{filtered:#?}");
}

#[test]
fn assignment_name_filter_withholds_unresolved_cpp_initializer_target() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("sample.cpp", "void sample() { int a=a, b=b; }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = |filter: bool| {
        let mut steps = vec![
            json!({"op":"procedure_of"}),
            json!({"op":"assignment_relations", "assignment_relation":["self_initializer"]}),
        ];
        if filter {
            steps.push(json!({"op":"filter", "where":[{"field":"name", "op":"regex", "value":{"string":"^[^_]"}}]}));
        }
        CodeQuery::from_json(&json!({"languages":["cpp"], "match":{"kind":"function", "name":"sample"}, "steps":steps, "result_detail":"full"})).unwrap()
    };
    let raw = execute_workspace(&workspace, &Default::default(), &query(false));
    assert!(raw.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::AssignmentRelation { value } if value.name_reason == Some(results::BindingNameUnknownReason::TargetUnresolved))), "{raw:#?}");
    let filtered = execute_workspace(&workspace, &Default::default(), &query(true));
    assert!(
        filtered
            .diagnostics
            .iter()
            .any(
                |diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::SemanticResultsOmitted
                    && diagnostic.message().contains("TargetUnresolved")
            ),
        "{filtered:#?}"
    );
    assert!(filtered.results.iter().all(|item| !matches!(&item.value, CodeQueryResultValue::AssignmentRelation { value } if value.name_reason.is_some())), "{filtered:#?}");
}

#[test]
#[hardwon("#17762: exact Python external selector ignored writes to the imported module member")]
fn python_17762_external_member_replacement() {
    for (name, source, writer) in [
        (
            "function",
            "import os\ndef f(p):\n    os.chmod = repl\n    os.chmod(p, 0o777)\n",
            "",
        ),
        (
            "module",
            "import os\nos.chmod = repl\ndef f(p):\n    os.chmod(p, 0o777)\n",
            "",
        ),
        (
            "cross",
            "import os\ndef f(p):\n    os.chmod(p, 0o777)\n",
            "import os\nos.chmod = repl\n",
        ),
        (
            "setattr",
            "import os\ndef f(p):\n    setattr(os, 'chmod', repl)\n    os.chmod(p, 0o777)\n",
            "",
        ),
        (
            "clean",
            "import os\ndef f(p):\n    os.chmod(p, 0o777)\n",
            "",
        ),
        (
            "unrelated",
            "import os\nos.getcwd = repl\ndef f(p):\n    os.chmod(p, 0o777)\n",
            "",
        ),
        (
            "from",
            "from os import chmod\ndef f(p):\n    chmod(p, 0o777)\n",
            "",
        ),
        (
            "alias",
            "import os as o\ndef f(p):\n    o.chmod(p, 0o777)\n",
            "",
        ),
    ] {
        let (_project, workspace) =
            inline_project::python_workspace(&[("app.py", source), ("writer.py", writer)]);
        activate_type_flow_models(&workspace, true);
        let mut query = CodeQuery::from_sexp(
            "(call-bindings (call-shape (language python (call :callee (name \"chmod\")))))",
        )
        .unwrap();
        query.execution_mode = CodeQueryExecutionMode::Profile;
        let CodeQueryResponse::Profile(profile) = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        ) else {
            panic!("expected profile")
        };
        let bindings = profile
            .result
            .results
            .iter()
            .filter_map(|item| {
                if let CodeQueryResultValue::CallBinding { value } = &item.value {
                    Some(value)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        assert!(!bindings.is_empty(), "{name}: {profile:#?}");
        if matches!(name, "function" | "module" | "cross" | "setattr") {
            assert!(
                bindings.iter().all(|b| !b.selector_exact),
                "{name}: {profile:#?}"
            );
            assert!(
                matches!(
                    profile.result.completion(),
                    CodeQueryCompletion::Incomplete { .. }
                ),
                "{name}: {profile:#?}"
            );
            assert!(
                profile.result.diagnostics.iter().any(|d| d.code()
                    == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    && d.message().contains("python_runtime_provider_incomplete")),
                "{name}: {profile:#?}"
            );
        } else {
            assert!(
                bindings.iter().all(|b| b.selector_exact),
                "{name}: {profile:#?}"
            );
        }
    }
}

#[test]
#[hardwon("#17762: exact Python external selector ignored writes to the imported module member")]
fn python_17762_external_member_replacement_warm_edit() {
    use std::collections::BTreeSet;
    let (project, workspace) = inline_project::python_workspace(&[
        ("app.py", "import os\ndef f(p):\n    os.chmod(p, 0o777)\n"),
        ("writer.py", "import os\n"),
    ]);
    activate_type_flow_models(&workspace, true);
    let query = CodeQuery::from_sexp(
        "(call-bindings (call-shape (language python (call :callee (name \"chmod\")))))",
    )
    .unwrap();
    let run = |workspace: &WorkspaceAnalyzer| {
        execute_workspace(
            workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        )
    };
    let before = run(&workspace);
    let bindings = |result: &CodeQueryResult| {
        result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::CallBinding { value } => Some(value.selector_exact),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let initial = bindings(&before);
    assert!(
        !initial.is_empty() && initial.iter().all(|exact| *exact),
        "{before:#?}"
    );
    let writer = project.file("writer.py");
    writer.write("import os\nos.chmod = repl\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([writer]));
    let after = run(&updated);
    let changed = bindings(&after);
    assert!(
        !changed.is_empty() && changed.iter().all(|exact| !*exact),
        "{after:#?}"
    );
    assert!(
        matches!(after.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{after:#?}"
    );
}

#[test]
#[hardwon("#17762: exact Python external selector ignored writes to the imported module member")]
fn python_17762_external_member_replacement_model_alias() {
    let os_source = include_str!("../../../../../bifrost-policy/tests/fixtures/option-iii-call-selectors/os-declarations.json")
        .replace("\"name\": \"chmod\",", "\"name\": \"chmod\", \"aliases\": [\"os.change_permissions\"],");
    for (source, replaced) in [
        (
            "import os\ndef f(p):\n    os.change_permissions(p, 0o777)\n",
            false,
        ),
        (
            "import os\nos.change_permissions = repl\ndef f(p):\n    os.change_permissions(p, 0o777)\n",
            true,
        ),
    ] {
        let (_project, workspace) = inline_project::python_workspace(&[("app.py", source)]);
        activate_type_flow_models_with_os_source(&workspace, true, &os_source);
        let query = CodeQuery::from_sexp("(call-bindings (call-shape (language python (call :callee (name \"change_permissions\")))))").unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let bindings = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::CallBinding { value } => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(!bindings.is_empty(), "{result:#?}");
        assert!(
            bindings
                .iter()
                .all(|binding| binding.selector_exact != replaced),
            "{result:#?}"
        );
        if replaced {
            assert!(
                matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
                "{result:#?}"
            );
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.message().contains("python_runtime_provider_incomplete")),
                "{result:#?}"
            );
        }
    }
}

#[test]
fn resolved_value_ts_reuses_per_file_definition_context() {
    use crate::analyzer::semantic_model::CatalogCoordinate;
    let source = format!(
        "import {{ Request }} from 'express';\nexport function h(req: Request) {{ {} }}\n",
        "sink(req.body); ".repeat(24)
    );
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", source)
        .file(
            "package.json",
            include_str!("../../../../tests/fixtures/ts-model-parameter-field/package.json"),
        )
        .file(
            "package-lock.json",
            include_str!("../../../../tests/fixtures/ts-model-parameter-field/package-lock.json"),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let compiled = compile_source(
        SourceFormat::Json,
        include_bytes!("../../../../tests/fixtures/ts-model-parameter-field/model.json"),
        &CompilerOptions::default(),
    )
    .unwrap();
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    catalog
        .register_session_pack(
            &compiled,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:17730-window".into(),
            },
        )
        .unwrap();
    let activation = acquire_active_semantic_models(analyzer, &catalog, None, &SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "typescript".into(), ecosystem: "npm".into(),
            package: Some(CatalogCoordinate { name: "express".into(), version: Some(Version::new(0, 6, 0)) }),
            module: None, toolchain: None, target: None, configuration: None,
            verified_raw_artifacts: Vec::new(), production_input_digest: None,
        }],
        controls: Vec::new(), limits: SemanticModelRuntimeLimits::default(),
    }, &CancellationToken::default());
    assert!(
        matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
        "{activation:#?}"
    );
    let mut query = CodeQuery::from_sexp("(language typescript (resolved-value :resolves-to member.test.request.body :proof exact (field_access :field (name \"body\"))))").unwrap();
    query.limit = 24;
    use crate::analyzer::usages::get_definition::{
        reset_value_context_test_counts, value_context_test_counts,
    };
    reset_value_context_test_counts();
    let result = execute(analyzer, &query);
    assert_eq!(result.results.len(), 24, "{result:#?}");
    assert_eq!(value_context_test_counts(), (1, 24));

    // The terminal limit admits one extra row to establish truncation.
    query.limit = 1;
    reset_value_context_test_counts();
    let result = execute(analyzer, &query);
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert_eq!(value_context_test_counts(), (1, 2));
}

#[test]
fn resolved_value_python_reuses_tree_for_decorators_and_fields() {
    use super::super::resolved_value::{reset_tree_parse_count, tree_parse_count};
    use crate::analyzer::usages::get_definition::{
        reset_value_context_test_counts, value_context_test_counts,
    };
    let decorators = (0..24)
        .map(|i| format!("@deco\ndef decorated_{i}(): pass\n"))
        .collect::<String>();
    let source = format!(
        "import ssl\ndef deco(f): return f\n{decorators}\ndef f():\n{}",
        "    print(ssl.PROTOCOL_TLSv1)\n".repeat(24)
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let declaration = analyzer
        .all_declarations()
        .find(|unit| unit.terminal_name() == "deco")
        .unwrap();
    let mut query = CodeQuery::from_sexp(
        "(language python (resolved-value :resolves-to placeholder :proof exact (decorator)))",
    )
    .unwrap();
    for step in &mut query.plan.steps {
        if let QueryStep::ResolvedValue(filter) = step {
            filter.resolves_to =
                crate::query::CallIdentity::Stable(declaration.declaration_id().to_string());
        }
    }
    reset_tree_parse_count();
    let result = execute(analyzer, &query);
    assert_eq!(result.results.len(), 24, "{result:#?}");
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.message().contains("resolved_value")),
        "{result:#?}"
    );
    assert_eq!(tree_parse_count(), 1);
    query.limit = 1;
    reset_tree_parse_count();
    reset_value_context_test_counts();
    let limited = execute(analyzer, &query);
    assert_eq!(limited.results.len(), 1, "{limited:#?}");
    assert_eq!(tree_parse_count(), 1);
    assert_eq!(value_context_test_counts().1, 2);

    let query = CodeQuery::from_sexp("(language python (resolved-value :resolves-to placeholder :proof exact (field_access :field (name \"PROTOCOL_TLSv1\"))))").unwrap();
    reset_tree_parse_count();
    reset_value_context_test_counts();
    let result = execute(analyzer, &query);
    assert!(result.results.is_empty(), "{result:#?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message().contains("resolved_value")),
        "{result:#?}"
    );
    assert_eq!(tree_parse_count(), 1);
    assert_eq!(value_context_test_counts().1, 24);
}

#[test]
fn resolved_value_csharp_reuses_tree_for_decorators_and_fields() {
    use super::super::resolved_value::{reset_tree_parse_count, tree_parse_count};
    let decorators = (0..24)
        .map(|i| format!("[TagAttribute] class C{i} {{ }}\n"))
        .collect::<String>();
    let source = format!(
        "class TagAttribute : System.Attribute {{ }}\n{decorators}\nclass Other {{ void Run(dynamic obj) {{ {} }} }}\n",
        "Consume(obj.Value); ".repeat(24)
    );
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("app.cs", source)
        .file("app.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let declaration = analyzer
        .all_declarations()
        .find(|unit| unit.terminal_name() == "TagAttribute")
        .unwrap();
    let mut query = CodeQuery::from_sexp(
        "(language csharp (resolved-value :resolves-to placeholder :proof exact (decorator)))",
    )
    .unwrap();
    for step in &mut query.plan.steps {
        if let QueryStep::ResolvedValue(filter) = step {
            filter.resolves_to =
                crate::query::CallIdentity::Stable(declaration.declaration_id().to_string());
        }
    }
    reset_tree_parse_count();
    let result = execute(analyzer, &query);
    assert_eq!(result.results.len(), 24, "{result:#?}");
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.message().contains("resolved_value")),
        "{result:#?}"
    );
    assert_eq!(tree_parse_count(), 1);

    let query = CodeQuery::from_sexp("(language csharp (resolved-value :resolves-to placeholder :proof exact (field_access :field (name \"Value\"))))").unwrap();
    reset_tree_parse_count();
    let result = execute(analyzer, &query);
    assert!(result.results.is_empty(), "{result:#?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message().contains("resolved_value")),
        "{result:#?}"
    );
    assert_eq!(tree_parse_count(), 1);
}

#[derive(Clone)]
struct ImportGap19466 {
    inner: PythonAnalyzer,
    available: bool,
    provider_missing: bool,
}

impl CodeUnitIndex for ImportGap19466 {
    fn project(&self) -> &dyn crate::analyzer::Project {
        CodeUnitIndex::project(&self.inner)
    }

    fn languages(&self) -> BTreeSet<Language> {
        CodeUnitIndex::languages(&self.inner)
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        CodeUnitIndex::all_declarations(&self.inner)
    }

    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
        CodeUnitIndex::search_definitions(&self.inner, pattern, auto_quote)
    }

    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
        CodeUnitIndex::enclosing_code_unit(&self.inner, file, range)
    }

    fn enclosing_code_unit_for_lines(
        &self,
        file: &ProjectFile,
        start_line: usize,
        end_line: usize,
    ) -> Option<CodeUnit> {
        CodeUnitIndex::enclosing_code_unit_for_lines(&self.inner, file, start_line, end_line)
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        CodeUnitIndex::get_skeleton(&self.inner, code_unit)
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        CodeUnitIndex::get_skeleton_header(&self.inner, code_unit)
    }

    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        CodeUnitIndex::get_source(&self.inner, code_unit, include_comments)
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        CodeUnitIndex::get_sources(&self.inner, code_unit, include_comments)
    }
}

impl brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider for ImportGap19466 {
    fn imported_code_units_of(
        &self,
        file: &ProjectFile,
    ) -> std::sync::Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            brokk_bifrost_core::hash::HashSet<CodeUnit>,
        >,
    > {
        self.inner
            .import_analysis_provider()
            .unwrap()
            .imported_code_units_of(file)
    }

    fn referencing_files_of(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_core::hash::HashSet<ProjectFile> {
        self.inner
            .import_analysis_provider()
            .unwrap()
            .referencing_files_of(file)
    }

    fn import_info_of(
        &self,
        _: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        _: &ProjectFile,
    ) -> Vec<crate::analyzer::ImportInfo> {
        Vec::new()
    }

    fn import_info_of_checked(
        &self,
        _: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        _: &ProjectFile,
    ) -> Option<Vec<crate::analyzer::ImportInfo>> {
        None
    }
}

impl IAnalyzer for ImportGap19466 {
    fn import_analysis_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider> {
        if self.available {
            self.inner.import_analysis_provider()
        } else if self.provider_missing {
            None
        } else {
            Some(self)
        }
    }

    fn generation_membership(
        &self,
    ) -> &std::sync::Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership> {
        IAnalyzer::generation_membership(&self.inner)
    }

    fn update_with_listing(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        Self {
            inner: IAnalyzer::update_with_listing(&self.inner, changed_files, listing),
            available: self.available,
            provider_missing: self.provider_missing,
        }
    }

    fn update_all(&self) -> Self {
        Self {
            inner: IAnalyzer::update_all(&self.inner),
            available: self.available,
            provider_missing: self.provider_missing,
        }
    }

    fn is_access_expression(&self, file: &ProjectFile, start_byte: usize, end_byte: usize) -> bool {
        IAnalyzer::is_access_expression(&self.inner, file, start_byte, end_byte)
    }

    fn find_nearest_declaration(
        &self,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
        ident: &str,
    ) -> Option<crate::analyzer::DeclarationInfo> {
        IAnalyzer::find_nearest_declaration(&self.inner, file, start_byte, end_byte, ident)
    }

    fn structural_fact_providers(
        &self,
    ) -> Vec<&dyn crate::analyzer::structural::StructuralFactProvider> {
        IAnalyzer::structural_fact_providers(&self.inner)
    }
}

#[test]
#[hardwon("#19466: unavailable imports produced a false identical capture across scopes")]
fn missing_imports_do_not_prove_identical_captures() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), "lib.py").write("def f():\n    def one():\n        from a import V\n        sink1(V)\n    def two():\n        from b import V\n        sink2(V)\n").unwrap();
    let analyzer = ImportGap19466 {
        inner: PythonAnalyzer::from_project(TestProject::new(root.clone(), Language::Python)),
        available: true,
        provider_missing: false,
    };
    let query = CodeQuery::from_json(&json!({"match": {"kind": "function", "name": "f", "all": [{"has": {"kind": "call", "callee": {"name": "sink1"}, "args": [{"capture": "left"}]}}, {"has": {"kind": "call", "callee": {"name": "sink2"}, "args": [{"capture": "right"}]}}]}, "steps": [{"op": "identical_captures", "left": "left", "right": "right"}]})).unwrap();
    let file = ProjectFile::new(root, "lib.py");
    let scope = crate::analyzer::AnalyzerQueryScope::new(&analyzer);
    assert_eq!(
        analyzer
            .import_analysis_provider()
            .unwrap()
            .import_info_of(scope.token(), &file)
            .len(),
        2
    );
    drop(scope);
    let env =
        crate::analyzer::structural::lexical_environment::environment_for_file(&analyzer, &file);
    assert_eq!(
        env.bindings
            .iter()
            .filter(|b| b.name == "V" && b.import.is_some())
            .count(),
        2
    );
    let available = execute(&analyzer, &query);
    assert!(available.results.is_empty(), "{available:?}");
    assert!(
        matches!(
            available.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{available:?}"
    );
    for provider_missing in [false, true] {
        let analyzer = ImportGap19466 {
            available: false,
            provider_missing,
            ..analyzer.clone()
        };
        let unavailable = execute(&analyzer, &query);
        assert!(unavailable.results.is_empty(), "{unavailable:?}");
        assert!(
            matches!(
                unavailable.completion(),
                CodeQueryCompletion::Incomplete { .. }
            ),
            "{unavailable:?}"
        );
    }
}

#[test]
fn canonical_import_providers_witness_import_free_files() {
    for (language, filename, source) in [
        (Language::Cpp, "file.cpp", "int x;"),
        (Language::CSharp, "file.cs", "class C {}"),
        (Language::Go, "file.go", "package p\nvar x int\n"),
        (Language::JavaScript, "file.js", "const x = 1;"),
        (Language::TypeScript, "file.ts", "const x = 1;"),
        (Language::Java, "File.java", "class File {}"),
        (Language::Kotlin, "file.kt", "class C"),
        (Language::Scala, "file.scala", "class C"),
        (Language::Php, "file.php", "<?php class C {}"),
        (Language::Python, "file.py", "x = 1\n"),
        (Language::Rust, "file.rs", "fn f() {}"),
        (Language::Ruby, "file.rb", "x = 1\n"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), filename);
        let missing = ProjectFile::new(root.clone(), format!("missing-{filename}"));
        file.write(source).unwrap();
        let analyzer = language_analyzer(language, TestProject::new(root, language));
        let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer.as_ref());
        let imports = analyzer
            .import_analysis_provider_for_file(&file)
            .expect("provider")
            .import_info_of_checked(scope.token(), &file);
        assert_eq!(imports, Some(Vec::new()), "{language:?}");
        let unavailable = analyzer
            .import_analysis_provider_for_file(&missing)
            .expect("provider")
            .import_info_of_checked(scope.token(), &missing);
        assert_eq!(unavailable, None, "{language:?}");
    }
}

#[test]
#[hardwon("#19466: unavailable imports must not prove branch identity")]
fn branch_relations_with_missing_imports_are_open() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), "lib.py")
        .write("def f(c):\n    from a import V\n    if c:\n        V\n    else:\n        V\n")
        .unwrap();
    let analyzer = ImportGap19466 {
        inner: PythonAnalyzer::from_project(TestProject::new(root, Language::Python)),
        available: false,
        provider_missing: false,
    };
    let query = CodeQuery::from_sexp(
        "(branch-relations :relation [identical-bodies] (language python (if)))",
    )
    .unwrap();
    let result = execute(&analyzer, &query);
    assert!(!result.results.is_empty(), "{result:?}");
    assert!(
        result.results.iter().all(|row| matches!(
            &row.value, CodeQueryResultValue::BranchRelation { value } if value.verdict == "open"
        )),
        "{result:?}"
    );
}

#[test]
#[hardwon("#21001: repeated ancestor descendant scans exhaust the fact budget")]
fn containment_memo_thousand_calls() {
    for positive in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut source = "f()\n".repeat(1000);
        if positive {
            source.push_str("zzz = 1\n");
        }
        ProjectFile::new(root.clone(), "app.py")
            .write(&source)
            .unwrap();
        let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
        let mut query = CodeQuery::from_sexp(
            r#"(language python (inside (module (has (text/regex "zzz"))) (call)))"#,
        )
        .unwrap();
        query.limit = 2000;
        let result = execute_internal(
            &analyzer,
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            None,
            false,
        );
        assert_eq!(
            result.result.completion(),
            CodeQueryCompletion::Complete,
            "{:#?}",
            result.result
        );
        assert_eq!(result.result.results.len(), if positive { 1000 } else { 0 });
        assert_eq!(result.work.fact_nodes, if positive { 5005 } else { 5001 });
    }
}

#[test]
fn containment_memo_keeps_loop_frequency_candidate_specific() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "for x in header():\n    body()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(result-detail full (language python (inside-iteration (loop) (call))))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 1, "{result:#?}");
    let CodeQueryResultValue::StructuralMatch { value } = &result.results[0].value else {
        panic!("expected match")
    };
    assert_eq!(value.text, "body()");
}

#[test]
#[hardwon("#21001: a full containment memo excluded later common ancestors")]
fn containment_memo_keeps_module_after_many_function_ancestors() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut source = String::new();
    for index in 0..4200 {
        source.push_str(&format!("def f{index}():\n    call()\n"));
    }
    source.push_str(&"call()\n".repeat(1000));
    ProjectFile::new(root.clone(), "app.py")
        .write(&source)
        .unwrap();
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
    let mut query = CodeQuery::from_sexp(r#"(language python (not-inside (or (function) (module (has (text/regex "zzz")))) (call)))"#).unwrap();
    query.limit = 6000;
    let result = execute_internal(
        &analyzer,
        None,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        false,
    );
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{:#?}",
        result.result
    );
    assert_eq!(result.result.results.len(), 1000);
    assert!(
        result.work.fact_nodes < 2_000_000,
        "{}",
        result.work.fact_nodes
    );
}

#[test]
#[hardwon("#21805: a long location truncated the declared selection reason")]
fn candidate_selection_label_survives_bounding_and_primary_ties() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let analyzer = PythonAnalyzer::from_project(TestProject::new(root.clone(), Language::Python));
    let long_spelling = "s".repeat(6000);
    let range = CodeQueryRange {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 2,
    };
    let run = |reverse: bool, long: bool| {
        let file = ProjectFile::new(
            root.clone(),
            if long {
                format!("{}.py", "x".repeat(6000))
            } else {
                "short.py".to_owned()
            },
        );
        let spelling = if long { long_spelling.as_str() } else { "same" };
        let mut groups = pipeline::OccurrenceTargetGroups::new();
        let group = groups
            .entry((
                file.clone(),
                pipeline::OccurrenceGap::Selection,
                Some(DerivationExecutionCause::Provider),
            ))
            .or_insert_with(pipeline::OccurrenceTargetSummary::with_capacity);
        let mut rows = vec![
            (4, "late", Some("late")),
            (0, spelling, Some("z")),
            (0, spelling, Some("public_module_inventory_unavailable")),
        ];
        if reverse {
            rows.reverse();
        }
        for (start, spelling, label) in rows {
            group.record_with_label(Some((start, start + 1, range)), spelling, label);
        }
        let mut diagnostics = Vec::new();
        let mut reuse = ReuseVerdict::Content;
        pipeline::flush_occurrence_target_sites(
            &mut groups,
            &analyzer,
            &mut diagnostics,
            &mut reuse,
        );
        diagnostics.remove(0).message.to_string()
    };
    let first = run(false, false);
    assert_eq!(first, run(true, false));
    assert_eq!(first, run(false, true));
    assert_eq!(first, run(true, true));
    assert_eq!(
        first,
        "candidate selection is incomplete: public_module_inventory_unavailable (operational:provider; 3 observations)"
    );
    assert!(first.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22293: conditional pointee writes must invalidate the addressed local through an alias"
)]
fn go_conditional_pointee_write_alias_local() {
    let result = execute_conditional_result_contract_files_with_operation(
        &[(
            "main.go",
            r#"package main
import "errors"
type problem struct{}
func (*problem) Error() string { return "problem" }
func exitCode(err error) {
    var x *problem
    q := &x
    if errors.As(err, q) {
        _ = *x
    }
}
"#,
        )],
        "nilness_operations",
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let row = result
        .results
        .iter()
        .find_map(|item| match &item.value {
            CodeQueryResultValue::NilnessOperation { value } if value.range.start_line == 9 => {
                Some(value)
            }
            _ => None,
        })
        .expect("the target dereference is reported");
    assert_ne!(row.fact, "nil", "a successful As updates x: {result:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22293: conditional pointee writes must not ignore multi-origin pointers"
)]
fn go_conditional_pointee_write_multiple_origins() {
    let result = execute_conditional_result_contract_files_with_operation(
        &[(
            "main.go",
            r#"package main
import "errors"
type problem struct{}
func (*problem) Error() string { return "problem" }
func exitCode(err error, choose bool) {
    var x, y *problem
    p := &x
    if choose { p = &x } else { p = &y }
    if errors.As(err, p) {
        _ = *x
    }
}
"#,
        )],
        "nilness_operations",
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let row = result
        .results
        .iter()
        .find_map(|item| match &item.value {
            CodeQueryResultValue::NilnessOperation { value } if value.range.start_line == 10 => {
                Some(value)
            }
            _ => None,
        })
        .expect("the target dereference is reported");
    assert_ne!(row.fact, "nil", "As may update x: {result:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22293: direct addressed binding preserves false branch precision"
)]
fn go_conditional_pointee_write_direct_origin() {
    let result = execute_conditional_result_contract_files_with_operation(
        &[(
            "main.go",
            r#"package main
import "errors"
type problem struct{}
func (*problem) Error() string { return "problem" }
func exitCode(err error) {
 var x *problem
 if errors.As(err, &x) {
  _ = *x
 } else {
  _ = *x
 }
}
"#,
        )],
        "nilness_operations",
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let facts = result
        .results
        .iter()
        .filter_map(|row| match &row.value {
            CodeQueryResultValue::NilnessOperation { value }
                if value.range.start_line == 8 || value.range.start_line == 10 =>
            {
                Some((value.range.start_line, value.fact))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(facts.contains(&(8, "unknown")), "{result:#?}");
    assert!(facts.contains(&(10, "nil")), "{result:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22293: incomplete pointer origins must retain conservative address escape invalidation"
)]
fn go_conditional_pointee_write_partial_origin() {
    let result = execute_conditional_result_contract_files_with_operation(
        &[(
            "main.go",
            r#"package main
import "errors"
type problem struct{}
func (*problem) Error() string { return "problem" }
func exitCode(err error, choose bool, other **problem) {
 var x *problem
 p := &x
 if choose { p = other }
 if errors.As(err, p) {
  _ = *x
 }
}
"#,
        )],
        "nilness_operations",
    );
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let row = result
        .results
        .iter()
        .find_map(|row| match &row.value {
            CodeQueryResultValue::NilnessOperation { value } if value.range.start_line == 10 => {
                Some(value)
            }
            _ => None,
        })
        .expect("target dereference");
    assert_ne!(row.fact, "nil", "{result:#?}");
}

#[test]
#[hardwon(
    "#23398: result-contract guard, use-validation and failure-arm diagnostics reported a flow-state stop as a content gap"
)]
fn result_contract_flow_stop_diagnostics_are_operational() {
    use brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict;
    let source = "package main\n\nimport \"os\"\n\nfunc read(path string) string {\n\tf, err := os.Open(path)\n\tif err != nil {\n\t\treturn f.Name()\n\t}\n\treturn f.Name()\n}\n";
    for (operation, messages) in [
        (
            "result_contract_uses",
            [
                "success-guard projection did not establish one exhaustive result-contract answer in `main.go`",
                "result-use validation did not establish one exhaustive success-guard answer in `main.go`",
            ],
        ),
        (
            "result_contract_failure_uses",
            [
                "success-guard projection did not establish one exhaustive result-contract answer in `main.go`",
                "failure-arm projection did not establish an exact condition edge in `main.go`",
            ],
        ),
    ] {
        // The soft deadline passes during flow-state derivation, after the
        // contract row is projected, so the stop reaches the result-contract
        // projections as a flow-state reason.
        let cancellation = CancellationToken::soft_deadline_after_checks_for_test(8);
        let result = execute_conditional_result_contract_files_with_cancellation(
            &[("main.go", source)],
            operation,
            Some(&cancellation),
        );
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Cancelled,
            "{result:#?}"
        );
        assert!(!result.results.is_empty(), "{result:#?}");
        for message in messages {
            let diagnostic = result
                .diagnostics
                .iter()
                .find(|d| {
                    d.code() == CodeQueryDiagnosticCode::ResultContractDerivationIncomplete
                        && d.message() == message
                })
                .unwrap_or_else(|| panic!("{operation}: `{message}`: {result:#?}"));
            assert_eq!(
                diagnostic.incompleteness(),
                Incompleteness::Operational(DerivationExecutionCause::Cancelled),
                "{operation}: {diagnostic:#?}"
            );
            assert_eq!(
                semantic_diagnostic(diagnostic).origin_paths(),
                &DiagnosticOriginPaths::Global,
                "{operation}: {diagnostic:#?}"
            );
            assert!(
                !diagnostic.reuse_verdict().is_content(),
                "{operation}: {diagnostic:#?}"
            );
        }
    }
}

#[test]
#[hardwon(
    "#23398: a result-use index refused by an exhausted budget was reported as cancellation once the token was cancelled, including on a cached refusal"
)]
fn result_use_index_refusal_keeps_its_budget_cause() {
    use super::super::effects::EffectTraversalCache;
    use super::super::flow_state::FlowStateTraversalCache;
    use super::super::semantic::SemanticQueryContext;
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "main.go",
            "package main\n\nimport \"os\"\n\nfunc read(path string) string {\n\tf, _ := os.Open(path)\n\treturn f.Name()\n}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("main.go");
    let mut semantic =
        SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
    let outcome = semantic
        .materialized_outcome(&file)
        .unwrap_or_else(|_| panic!("Go artifact materializes"));
    let artifact = outcome
        .available_value()
        .cloned()
        .expect("Go artifact remains available");
    let procedure = artifact
        .procedure_handle(artifact.procedures().first().expect("one procedure").id())
        .expect("procedure handle");
    let mut flow_cache = FlowStateTraversalCache::default();
    let state = flow_cache.for_materialized_procedure(&workspace, &file, outcome, &procedure, None);
    let derivation = state
        .procedures
        .iter()
        .find(|candidate| candidate.procedure == procedure.id())
        .expect("flow state for read");

    // The resident budget refuses first; the token is cancelled afterwards.
    let cancellation = CancellationToken::default();
    let mut refused = SemanticQueryContext::new(
        &workspace,
        Some(&cancellation),
        CodeQuerySemanticLimits {
            max_rows_per_dimension: 1,
            ..CodeQuerySemanticLimits::default()
        },
    );
    assert!(refused.materialized_outcome(&file).is_err());
    assert!(refused.budget_exhausted_for_test());
    cancellation.cancel();
    let mut cache = EffectTraversalCache::default();
    assert_eq!(
        cache.result_use_index_refusal(&mut refused, &file, &procedure, derivation),
        Some(DerivationExecutionCause::Budget)
    );
    // A cached refusal keeps its cause even where a fresh charge would now
    // report the cancellation.
    let mut cancelled = SemanticQueryContext::new(
        &workspace,
        Some(&cancellation),
        CodeQuerySemanticLimits::default(),
    );
    assert_eq!(
        cache.result_use_index_refusal(&mut cancelled, &file, &procedure, derivation),
        Some(DerivationExecutionCause::Budget)
    );
}
