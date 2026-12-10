//! Whole-query advice for a `where` entry that selects no analyzed file.
//!
//! A `where` entry silently removes every file it does not select, including a
//! dead alternative inside an OR group. The advice reports each entry that has
//! no chance to contribute, and points a glob at the `<entry>/**` subtree glob
//! that would have matched. It is presentation-only: it is appended after unit
//! capture and replay, never enters a unit product, and a policy drops it.

use super::seeds::analyzed_files_for_seed_languages;
use super::*;
use crate::query::{QueryPathEntry, QueryPathSubtreeGlob};
use brokk_bifrost_analysis::analyzer::i_analyzer::{
    AnalyzerQueryScope, current_query_cancellation,
};
use brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary;
use brokk_bifrost_rql_api::structural::search::refusal_seed_scope;

/// How many suggested-glob matches the message previews. The summary counts
/// every match beyond the preview, so an overflow never understates them.
const MAX_SUGGESTION_PREVIEW: usize = 8;

/// One deduplicated `where` entry and what the inventory pass observed for it.
struct Observation<'entry> {
    entry: &'entry QueryPathEntry,
    matched: bool,
    /// Present only for a glob entry; a literal entry already selects its
    /// subtree, so it has no broader form to suggest.
    suggestion: Option<Suggestion>,
}

struct Suggestion {
    glob: QueryPathSubtreeGlob,
    matches: usize,
    preview: Vec<String>,
}

pub(super) fn append_advisories(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    scope: &CodeQueryExecutionScope<'_>,
    cancellation: Option<&CancellationToken>,
    result: &mut CodeQueryResult,
) {
    // A seed-file unit or a set branch is a slice of the answer; only the whole
    // execution can say that an entry has no file to select.
    if scope.seed_files().is_some() || !scope.branch_path().is_empty() {
        return;
    }
    // The advice is a claim about a complete answer. A truncated, incomplete,
    // proven-subset, cancelled or invalid answer cannot establish it.
    if result.truncated || !matches!(result.completion(), CodeQueryCompletion::Complete) {
        return;
    }
    // A seed family without a `where` and language scope, and a set or
    // correlated source whose operands own their own scopes, has no single
    // entry list to advise on.
    let Some((languages, where_globs, _)) = refusal_seed_scope(&query.plan.source) else {
        return;
    };
    if where_globs.is_empty() {
        return;
    }
    // An explicit token wins; otherwise keep observing the enclosing query
    // scope's token rather than substituting a fresh one, which would replace
    // the inherited deadline.
    let inherited = current_query_cancellation();
    let cancellation = cancellation.or(inherited.as_ref());
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return;
    }

    // The seed scan already enumerated this exact listing, so asking it again
    // reads only what the execution admitted and never starts a snapshot build
    // or bills the request for one. The advisory read boundary keeps a failed
    // listing's completion and store-error effects out of the answer; a failed
    // listing withholds the advice rather than guessing.
    let files = {
        let advisory = AnalyzerQueryScope::for_advisory_read(analyzer);
        let files = analyzed_files_for_seed_languages(analyzer, languages);
        if advisory.store_error().is_some() || advisory.read_completion().is_err() {
            return;
        }
        files
    };
    if files.is_empty() {
        // No analyzed file in the language scope: the language filter, not a
        // `where` entry, explains the empty answer.
        return;
    }

    let mut entries: Vec<&QueryPathEntry> = Vec::new();
    for entry in where_globs.entries().take(crate::query::MAX_WHERE_GLOBS) {
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    let mut observations: Vec<Observation<'_>> = entries
        .into_iter()
        .map(|entry| Observation {
            entry,
            matched: false,
            suggestion: entry.subtree_glob().map(|glob| Suggestion {
                glob,
                matches: 0,
                preview: Vec::new(),
            }),
        })
        .collect();
    let mut unmatched = observations.len();

    // One pass over the inventory, ending as soon as every entry matched.
    for file in &files {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return;
        }
        let path = rel_path_string(file);
        for observation in &mut observations {
            if observation.matched {
                continue;
            }
            if observation.entry.matches(&path) {
                observation.matched = true;
                unmatched -= 1;
                continue;
            }
            let Some(suggestion) = &mut observation.suggestion else {
                continue;
            };
            if suggestion.glob.matches(&path) {
                suggestion.matches += 1;
                if suggestion.preview.len() < MAX_SUGGESTION_PREVIEW {
                    suggestion.preview.push(path.clone());
                }
            }
        }
        if unmatched == 0 {
            break;
        }
    }
    if unmatched == 0 {
        return;
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return;
    }
    let advisories = observations
        .iter()
        .filter(|observation| !observation.matched)
        .map(advisory)
        .collect::<Vec<_>>();
    result.diagnostics.semantic_mut().extend(advisories);
}

fn analyzed_file_noun(count: usize) -> &'static str {
    if count == 1 {
        "analyzed file"
    } else {
        "analyzed files"
    }
}

fn advisory(observation: &Observation<'_>) -> CodeQueryDiagnostic {
    let entry = observation.entry.as_str();
    let message = match &observation.suggestion {
        Some(suggestion) if suggestion.matches > 0 => {
            let matched = suggestion.matches;
            let shown = suggestion.preview.len();
            let suggested = suggestion.glob.as_str();
            bounded_diagnostic_items_with_summary(
                format_args!(
                    "the `where` entry `{entry}` matches no analyzed file in the selected language scope; `{suggested}` matches {matched} {noun} (showing {shown} of {matched}: {}); use `{suggested}`",
                    suggestion.preview.join(", "),
                    noun = analyzed_file_noun(matched),
                ),
                // The items below are only the preview, so the summary (which
                // an overflow always keeps) counts the matches left out.
                &format!(
                    "where pattern matched no files; suggested_glob_matches={matched}, preview_items={shown}, preview_omitted_items={}",
                    matched.saturating_sub(shown)
                ),
                format_args!("entry `{entry}`; suggested glob `{suggested}`"),
                suggestion.preview.iter(),
            )
        }
        // The explanation follows the entry's kind, not whether a suggestion
        // exists: a glob near the length limit has no suggestion either.
        _ => match observation.entry {
            QueryPathEntry::Glob(_) => brokk_bifrost_core::bounded_prose!(
                "the `where` entry `{entry}` matches no analyzed file in the selected language scope"
            ),
            QueryPathEntry::LiteralPrefix(_) => brokk_bifrost_core::bounded_prose!(
                "the `where` entry `{entry}` matches no analyzed file in the selected language scope; a literal entry selects that path and every path under it"
            ),
        },
    };
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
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
        code: CodeQueryDiagnosticCode::WherePatternMatchedNoFiles,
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
    })
}
