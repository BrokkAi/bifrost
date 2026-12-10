//! Whole-query advice for exact callable names excluded by their requested kind.
use super::*;

/// At most this many derived probe queries run for one query, each under the
/// caller's own limits; names beyond it get no advice.
const MAX_PROBES: usize = 4;
use brokk_bifrost_analysis::analyzer::i_analyzer::current_query_cancellation;
use brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary;
use brokk_bifrost_rql::StringPredicate;

pub(super) fn append_advisories(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    scope: &CodeQueryExecutionScope<'_>,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    result: &mut CodeQueryResult,
) {
    if scope.seed_files().is_some()
        || !scope.branch_path().is_empty()
        || !result.results.is_empty()
        || !matches!(result.completion(), CodeQueryCompletion::Complete)
    {
        return;
    }
    let Some(seed) = query.seed() else {
        return;
    };
    // An explicit token wins; otherwise keep the probes under the enclosing
    // query scope's token, because passing a fresh token to the nested
    // execution would replace that inherited deadline.
    let token = cancellation
        .cloned()
        .or_else(current_query_cancellation)
        .unwrap_or_default();
    let token = &token;
    let mut pending = Vec::new();
    // A probe's advice depends only on the name and the pattern's kind
    // filters, so a repeat (root and `inside` asking the same thing) would
    // only duplicate the advisory and spend a probe slot.
    let mut probed: Vec<(String, &[NormalizedKind], &[NormalizedKind])> = Vec::new();
    for pattern in std::iter::once(&seed.root).chain(seed.inside.iter()) {
        if !eligible_kinds(pattern) {
            continue;
        }
        let Some(names) = pattern
            .name
            .as_ref()
            .and_then(StringPredicate::exact_alternatives)
        else {
            continue;
        };
        for name in names {
            let key = (name, pattern.kinds.as_slice(), pattern.not_kinds.as_slice());
            if probed.contains(&key) {
                continue;
            }
            if probed.len() == MAX_PROBES {
                break;
            }
            probed.push(key);
            let name = &probed.last().expect("just pushed").0;
            let Some(advisory) = probe(
                analyzer,
                query.schema_version,
                seed,
                pattern,
                name,
                limits,
                token,
            ) else {
                continue;
            };
            pending.push(advisory);
        }
    }
    if !pending.is_empty() && !token.is_cancelled() {
        result.diagnostics.semantic_mut().extend(pending);
    }
}

fn eligible_kinds(pattern: &Pattern) -> bool {
    !pattern.kinds.is_empty()
        && pattern.kinds.iter().all(|kind| {
            *kind != NormalizedKind::Callable && kind.satisfies(NormalizedKind::Callable)
        })
}

fn probe(
    analyzer: &dyn IAnalyzer,
    schema_version: u64,
    seed: &CodeQuerySeed,
    pattern: &Pattern,
    name: &str,
    limits: CodeQueryExecutionLimits,
    cancellation: &CancellationToken,
) -> Option<CodeQueryDiagnostic> {
    // The callable root cannot qualify for this advisory, so this nested
    // whole-query execution cannot recursively start another probe.
    let probe_seed = CodeQuerySeed {
        where_globs: seed.where_globs.clone(),
        languages: seed.languages.clone(),
        root: Pattern {
            kinds: vec![NormalizedKind::Callable],
            name: Some(StringPredicate::Exact(name.to_owned())),
            ..Pattern::default()
        },
        inside: None,
        inside_decl: None,
        inside_iteration: None,
        not_inside: None,
    };
    assert!(
        !eligible_kinds(&probe_seed.root),
        "a callable probe must not recurse"
    );
    let probe_query = CodeQuery {
        schema_version,
        plan: CodeQueryPlan {
            source: CodeQueryPlanSource::Seed(Box::new(probe_seed)),
            steps: Vec::new(),
        },
        limit: 1_000,
        result_detail: CodeQueryResultDetail::Compact,
        execution_mode: CodeQueryExecutionMode::Results,
    };
    // The answer is already final, so a probe read failure must only withhold
    // the advice: the advisory read boundary keeps its completion and
    // store-error effects out of the enclosing query and policy owner.
    let probe = {
        let _isolate = AnalyzerQueryScope::for_advisory_read(analyzer);
        execute_code_query_detailed(analyzer, &probe_query, limits, Some(cancellation)).result
    };
    if probe.truncated
        || cancellation.is_cancelled()
        || !matches!(probe.completion(), CodeQueryCompletion::Complete)
    {
        return None;
    }
    let mut count = 0usize;
    let mut sites = BTreeSet::new();
    let mut sibling_kinds = BTreeSet::new();
    for row in probe.results {
        if cancellation.is_cancelled() {
            return None;
        }
        let CodeQueryResultValue::StructuralMatch { value } = row.value else {
            return None;
        };
        let kind = NormalizedKind::from_label(value.kind)?;
        if pattern
            .kinds
            .iter()
            .any(|requested| kind.satisfies(*requested))
        {
            return None;
        }
        if kind == NormalizedKind::Callable || !kind.satisfies(NormalizedKind::Callable) {
            // A coarse or unexpected kind cannot prove a sibling declaration.
            return None;
        }
        if pattern
            .not_kinds
            .iter()
            .any(|excluded| kind.satisfies(*excluded))
        {
            // The pattern excludes this kind itself, so suggesting it would
            // still produce no rows.
            continue;
        }
        sibling_kinds.insert(kind.label());
        count += 1;
        sites.insert((value.path, value.start_line));
        if sites.len() > 8 {
            sites.pop_last();
        }
    }
    if count == 0 || cancellation.is_cancelled() {
        return None;
    }
    let requested = pattern
        .kinds
        .iter()
        .map(|kind| format!("`{}`", kind.label()))
        .collect::<Vec<_>>()
        .join(", ");
    let siblings = sibling_kinds
        .iter()
        .map(|kind| format!("`{kind}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let suggestion = if sibling_kinds.len() == 1 {
        format!("`{}` or `callable`", sibling_kinds.first()?)
    } else {
        "`callable`".to_owned()
    };
    let preview = sites
        .iter()
        .map(|(path, line)| format!("{path}:{line}"))
        .collect::<Vec<_>>();
    let declaration = if count == 1 {
        "declaration"
    } else {
        "declarations"
    };
    let message = bounded_diagnostic_items_with_summary(
        format_args!(
            "no {requested} named `{name}` in the selected scope; found {count} {siblings} {declaration} named `{name}` in scope (showing {} of {count}: {}); use kind {suggestion}",
            preview.len(),
            preview.join(", ")
        ),
        // The items below are only the preview, so the summary (which an
        // overflow always keeps) counts the declarations left out before
        // formatting.
        &format!(
            "callable kind excludes an exact name; found {count} declarations; items preview the first {} by path and line, preview_omitted_items={}",
            preview.len(),
            count - preview.len()
        ),
        format_args!(
            "requested {requested}; name `{name}`; sibling kinds {siblings}; use {suggestion}"
        ),
        preview.iter(),
    );
    Some(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::KindExcludedName,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: Vec::new(),
        language: "workspace",
        message,
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    }))
}
