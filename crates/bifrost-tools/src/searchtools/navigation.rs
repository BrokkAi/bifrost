use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelNamespace;

use crate::searchtools::definitions::*;

use crate::searchtools::selectors::*;

use crate::searchtools::sources::*;

use crate::searchtools::summaries::*;

use crate::searchtools::*;

use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;

use brokk_bifrost_core::analyzer::structural::kinds::Role;

use brokk_bifrost_analysis::analyzer::SearchSymbolTestVerdict;
use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchSymbolsParams {
    #[serde(deserialize_with = "deserialize_search_symbol_patterns")]
    pub patterns: Vec<String>,
    #[serde(default)]
    pub include_tests: bool,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Clone, Copy)]
struct BoundedStringListLimits {
    field: &'static str,
    item: &'static str,
    total: &'static str,
    max_items: usize,
    max_item_bytes: usize,
    max_total_bytes: usize,
}

fn deserialize_search_symbol_patterns<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_bounded_string_list(
        deserializer,
        BoundedStringListLimits {
            field: "patterns",
            item: "search pattern",
            total: "search patterns",
            max_items: SEARCH_SYMBOL_MAX_PATTERNS,
            max_item_bytes: SEARCH_SYMBOL_MAX_PATTERN_BYTES,
            max_total_bytes: SEARCH_SYMBOL_MAX_TOTAL_PATTERN_BYTES,
        },
    )
}

fn deserialize_bounded_string_list<'de, D>(
    deserializer: D,
    limits: BoundedStringListLimits,
) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let values = Vec::<String>::deserialize(deserializer)?;
    if values.len() > limits.max_items {
        return Err(serde::de::Error::custom(format!(
            "{} accepts at most {} entries",
            limits.field, limits.max_items
        )));
    }
    let mut total_bytes = 0usize;
    for value in &values {
        if value.len() > limits.max_item_bytes {
            return Err(serde::de::Error::custom(format!(
                "each {} must be at most {} bytes",
                limits.item, limits.max_item_bytes
            )));
        }
        total_bytes = total_bytes.saturating_add(value.len());
        if total_bytes > limits.max_total_bytes {
            return Err(serde::de::Error::custom(format!(
                "{} must total at most {} bytes",
                limits.total, limits.max_total_bytes
            )));
        }
    }
    Ok(values)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolLookupParams {
    #[serde(deserialize_with = "deserialize_symbol_lookup_names")]
    pub symbols: Vec<String>,
}

pub(crate) fn deserialize_symbol_lookup_names<'de, D>(
    deserializer: D,
) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_bounded_string_list(
        deserializer,
        BoundedStringListLimits {
            field: "symbols",
            item: "symbol",
            total: "symbols",
            max_items: SYMBOL_LOOKUP_MAX_SYMBOLS,
            max_item_bytes: SYMBOL_LOOKUP_MAX_SYMBOL_BYTES,
            max_total_bytes: SYMBOL_LOOKUP_MAX_TOTAL_BYTES,
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetDefinitionParams {
    pub references: Vec<DefinitionReferenceQuery>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetTypeParams {
    pub references: Vec<TypeReferenceQuery>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenameSymbolParams {
    pub path: String,
    #[serde(default)]
    pub line: Option<usize>,
    #[serde(default)]
    pub column: Option<usize>,
    pub new_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DefinitionReferenceQuery {
    pub path: String,
    #[serde(default)]
    pub line: Option<usize>,
    #[serde(default)]
    pub column: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeReferenceQuery {
    pub path: String,
    #[serde(default)]
    pub line: Option<usize>,
    #[serde(default)]
    pub column: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RenameSymbolResult {
    pub query: RenameSymbolParams,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<RenameSymbolTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_name: Option<String>,
    pub edits: Vec<RenameFileEdits>,
    pub diagnostics: Vec<DefinitionDiagnostic>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RenameSymbolTarget {
    pub symbol: String,
    pub kind: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RenameFileEdits {
    pub path: String,
    pub edits: Vec<RenameTextEdit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RenameTextEdit {
    pub old_text: String,
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
    pub new_text: String,
}

fn rust_language_support(
    hook: &str,
) -> &'static dyn brokk_bifrost_analysis::analyzer::languages::LanguageSupport {
    brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(Language::Rust, hook)
        .expect("the Rust language support is registered")
}

/// The advertised MCP output schema describes the semantic-model overlay as an
/// untyped object. The overlay tree evolves with analyzer semantics, so typing
/// it here would freeze an internal model into a published wire contract; a
/// permissive subschema narrows nothing away and can be replaced by a derive
/// once that surface stabilizes.
pub(crate) fn semantic_model_overlay_schema(
    _generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "description": "Semantic model overlay surface; evolving, not yet typed."
    })
}

pub(crate) fn semantic_model_overlay_array_schema(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    let items = semantic_model_overlay_schema(generator);
    schemars::json_schema!({
        "type": "array",
        "items": items
    })
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SearchSymbolsResult {
    pub patterns: Vec<String>,
    pub truncated: bool,
    /// Present only when this session covers an explicitly named subset of the
    /// workspace, in which case the patterns were matched against that many
    /// files rather than against the whole workspace (#2770).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_subset: Option<SubsetCoverage>,
    pub total_files: usize,
    pub files: Vec<SearchSymbolsFile>,
    pub total_model_symbols: usize,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    #[schemars(schema_with = "semantic_model_overlay_array_schema")]
    pub model_symbols: Vec<
        std::sync::Arc<
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
        >,
    >,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Request patterns that are neither valid regex nor a translatable glob,
    /// reported verbatim. They matched nothing because they could not be
    /// interpreted, not because the workspace lacks the symbols -- answering
    /// "no files matched" without this list is a false negative about the
    /// code (#3279).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub invalid_patterns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub too_many_matches: Option<TooManySymbolMatches>,
}

/// The patterns resolved to more deduplicated candidates than `search_symbols`
/// will rank. Ranking was skipped, not truncated, so no file is reported:
/// `total_candidates` is the true count the patterns reached.
///
/// There is no per-pattern breakdown. Which name spelling made a candidate
/// match is decided inside each language's `search_symbol_candidates`, and
/// re-deriving it here from `fq_name` alone would produce counts that disagree
/// with the total.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct TooManySymbolMatches {
    pub total_candidates: usize,
    pub cap: usize,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SearchSymbolsFile {
    pub path: String,
    pub loc: usize,
    pub classes: Vec<SearchSymbolHit>,
    pub functions: Vec<SearchSymbolHit>,
    pub fields: Vec<SearchSymbolHit>,
    pub modules: Vec<SearchSymbolHit>,
    pub macros: Vec<SearchSymbolHit>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SearchSymbolHit {
    pub symbol: String,
    pub signature: String,
    pub line: usize,
    pub is_type_alias: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "semantic_model_overlay_schema")]
    pub semantic_model:
        Option<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelProvenance>,
}

pub(crate) use brokk_bifrost_analysis::analyzer::search_pattern::{
    SearchPatternKind, classify_search_pattern, normalize_symbol_name_for_search,
    strip_global_qualifier,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SymbolMatchScore {
    tier: u8,
    exact_patterns: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SymbolCandidateScore {
    match_score: SymbolMatchScore,
    path_tier: u8,
    implementation_tier: u8,
    source_quality_tier: u8,
    synthetic_tier: u8,
}

#[derive(Debug, Clone)]
pub(crate) struct RankedSearchCandidate {
    code_unit: CodeUnit,
    score: SymbolCandidateScore,
    line: usize,
    primary_range: Range,
    is_type_alias: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FileRankingKey {
    top1: SymbolCandidateScore,
    cohesion_tier: u8,
    focus_tier: u8,
    top2: SymbolCandidateScore,
    top3: SymbolCandidateScore,
    git_tier: usize,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SymbolLocationsResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<crate::result_incomplete::ToolResultIncomplete>,

    pub locations: Vec<SymbolLocation>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub model_locations: Vec<
        std::sync::Arc<
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
        >,
    >,
    pub not_found: Vec<NotFoundInput>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ambiguous: Vec<AmbiguousSymbol>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SymbolAncestorsResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<crate::result_incomplete::ToolResultIncomplete>,

    pub ancestors: Vec<SymbolAncestors>,
    pub not_found: Vec<NotFoundInput>,
    pub ambiguous: Vec<AmbiguousSymbol>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SymbolAncestors {
    pub symbol: String,
    pub ancestors: Vec<String>,
    #[serde(skip_serializing_if = "definition_lookup_complete")]
    pub complete: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub incomplete_reasons: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct SymbolLocation {
    pub symbol: String,
    pub path: String,
    pub loc: usize,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct GetDefinitionResult {
    pub results: Vec<DefinitionLookupResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GetDeclarationResult {
    pub results: Vec<DeclarationLookupResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GetTypeResult {
    pub results: Vec<TypeLookupResult>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DefinitionLookupResult {
    pub query: DefinitionReferenceQuery,
    pub operation: NavigationOperation,
    /// Outcome of this lookup. Known values are `resolved`, `no_definition`,
    /// `no_declaration` (the declaration-operation counterpart of
    /// `no_definition`), `unresolvable_import_boundary`, `ambiguous`,
    /// `unsupported_language`, `invalid_location`, `not_found`, `incomplete`,
    /// `cancelled`, and `exceeded_budget`. The set is deliberately open: a new
    /// inconclusive state is an additive change, not a contract break, so this
    /// is not a closed enumeration.
    pub status: String,
    #[serde(flatten)]
    pub completion: DefinitionLookupCompletion,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<DefinitionReferenceSite>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub definitions: Vec<DefinitionCandidate>,
    #[serde(default)]
    pub diagnostics: Vec<DefinitionDiagnostic>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeclarationLookupResult {
    pub query: DefinitionReferenceQuery,
    pub operation: NavigationOperation,
    pub status: String,
    #[serde(flatten)]
    pub completion: DefinitionLookupCompletion,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<DefinitionReferenceSite>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub declarations: Vec<DefinitionCandidate>,
    #[serde(default)]
    pub diagnostics: Vec<DefinitionDiagnostic>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TypeLookupResult {
    pub query: TypeReferenceQuery,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<DefinitionReferenceSite>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub types: Vec<TypeLookupCandidate>,
    #[serde(default)]
    pub diagnostics: Vec<DefinitionDiagnostic>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TypeLookupCandidate {
    pub fqn: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub definitions: Vec<DefinitionCandidate>,
}

pub fn search_symbols(
    analyzer: &dyn IAnalyzer,
    params: SearchSymbolsParams,
) -> SearchSymbolsResult {
    search_symbols_with_cancellation(analyzer, params, None)
}

pub fn search_symbols_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: SearchSymbolsParams,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> SearchSymbolsResult {
    search_symbols_with_cap(
        analyzer,
        params,
        SEARCH_SYMBOLS_MAX_RANKED_CANDIDATES,
        cancellation,
    )
}

/// `max_ranked_candidates` bounds how many deduplicated candidates the tool
/// will rank. Over the bound it stops before ranking, before git-tier lookup,
/// and before the semantic-model overlay, and answers with the counts instead:
/// a top-100 slice of a pathological match is not a useful answer, and the
/// ranking pass that would produce it is the expensive half of the request.
pub(crate) fn search_symbols_with_cap(
    analyzer: &dyn IAnalyzer,
    params: SearchSymbolsParams,
    max_ranked_candidates: usize,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> SearchSymbolsResult {
    crate::result_incomplete::retry_rust_placement(
        analyzer,
        cancellation,
        || {
            search_symbols_once(
                analyzer,
                params.clone(),
                max_ranked_candidates,
                cancellation,
            )
        },
        |result, detail| {
            result.truncated = true;
            result.note = merge_invalid_patterns_note(Some(detail), &result.invalid_patterns);
        },
    )
}

/// Whether the path alone marks a file as test code. `search_symbols` drops
/// every declaration of such a path unless tests are included.
fn is_test_path(file: &ProjectFile) -> bool {
    test_paths::is_test_like_path(&rel_path_string(file), language_for_file(file))
}

fn search_symbols_once(
    analyzer: &dyn IAnalyzer,
    params: SearchSymbolsParams,
    max_ranked_candidates: usize,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> SearchSymbolsResult {
    let _query_scope = AnalyzerQueryScope::with_optional_cancellation(analyzer, cancellation);
    let _scope = profiling::scope("searchtools::search_symbols");
    // Matched declarations and their FQNs come from file reads that may be
    // incomplete (a C# `#if` branch that was never parsed can hold other
    // declarations or choose another namespace); the scope collects that.
    let analyzer_query = AnalyzerQueryScope::new(analyzer);
    let patterns: Vec<String> = strip_params(params.patterns)
        .into_iter()
        .filter(|pattern| !pattern.trim().is_empty())
        .collect();
    // The batch interprets a literal qualified spelling itself, so a request
    // like `Outer+Inner` reaches the stored `Outer.Inner` without a per-request
    // regex alternative here (#8697).
    let pattern_batch = SearchSymbolPatternBatch::compile(patterns.clone(), false, cancellation);
    let invalid_patterns = pattern_batch.invalid_patterns().to_vec();

    let definitions = {
        let _scope = profiling::scope("searchtools::search_symbols.resolve");
        brokk_bifrost_analysis::analyzer::name_coverage::record_pattern_coverage(
            analyzer,
            &pattern_batch,
            // The filter below drops every declaration of a test path unless
            // tests are included, so such a file cannot hide a result.
            &|file| params.include_tests || !is_test_path(file),
            cancellation,
        );
        analyzer.search_symbol_candidates(&pattern_batch, cancellation)
    };
    let mut complete = definitions.complete;
    let mut cancelled = false;

    let filtered: Vec<_> = {
        let _scope = profiling::scope("searchtools::search_symbols.filter_ranged");
        let mut seen = HashSet::default();
        let mut file_test_only_cache = HashMap::default();
        let mut filtered = Vec::new();
        let mut cpp_identity = CppIdentityRenderCache::default();
        for candidate in definitions.rows {
            if cancellation
                .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
            {
                complete = false;
                break;
            }
            // A search result is an implicit selector offer for source/location tools. Internal
            // graph identities without a unique range (for example replicated Go inline-struct
            // members) must not be advertised even when they intentionally remain resolvable.
            if !seen.insert(candidate.code_unit.clone()) {
                continue;
            }
            // Symbol-level test filtering (#1102): a declaration is treated as
            // a test symbol only when it is itself in a structurally-evidenced
            // test region, or lives under a test-tree path. The old whole-file
            // `contains_tests` gate hid the production API of any file carrying
            // an inline `#[cfg(test)] mod tests`.
            let path_is_test = is_test_path(candidate.code_unit.source());
            let is_test = match (path_is_test, candidate.test_verdict) {
                (true, _) | (_, SearchSymbolTestVerdict::Test) => true,
                (false, SearchSymbolTestVerdict::Production) => false,
                // Unknown file-level status ranks as production when tests are included (#11385).
                (false, _) if params.include_tests => false,
                (false, SearchSymbolTestVerdict::LocalProductionNeedsFileCheck) => {
                    match file_test_only_cache
                        .entry(candidate.code_unit.source().clone())
                        .or_insert_with(|| analyzer.file_is_test_only(candidate.code_unit.source()))
                    {
                        Ok(verdict) => *verdict,
                        Err(reason) => {
                            analyzer.record_query_incomplete(reason.clone());
                            complete = false;
                            continue;
                        }
                    }
                }
                (false, SearchSymbolTestVerdict::Unknown) => {
                    match analyzer.in_test_region(&candidate.code_unit) {
                        Ok(verdict) => verdict,
                        Err(reason) => {
                            analyzer.record_query_incomplete(reason);
                            complete = false;
                            continue;
                        }
                    }
                }
            };
            if !params.include_tests && is_test {
                continue;
            }
            // The persisted primary range is ordinal zero, which can be a C++
            // prototype or forward declaration (#1650, #3297). Run the
            // structured occurrence classifier only when persistence proves
            // there is another physical occurrence to choose from. A single
            // occurrence cannot be ambiguous, so its projected range is exact
            // without hydrating and parsing the complete source file (#3310).
            let is_cpp_identity_target = language_for_target(&candidate.code_unit) == Language::Cpp
                && (candidate.code_unit.is_callable() || candidate.code_unit.is_class());
            let selected_range = if is_cpp_identity_target
                && candidate.has_multiple_ranges
                && !candidate.all_ranges_are_definitions
            {
                if candidate.code_unit.is_callable()
                    && !candidate.has_more_ranges
                    && let (Some(primary), Some(secondary)) =
                        (candidate.primary_range, candidate.secondary_range)
                {
                    cpp_identity
                        .primary_range_from_projected_pair(
                            analyzer,
                            &candidate.code_unit,
                            primary,
                            secondary,
                        )
                        .or_else(|| cpp_identity.primary_range(analyzer, &candidate.code_unit))
                        .or(candidate.primary_range)
                } else {
                    cpp_identity
                        .primary_range(analyzer, &candidate.code_unit)
                        .or(candidate.primary_range)
                }
            } else {
                candidate
                    .primary_range
                    .or_else(|| primary_range(analyzer, &candidate.code_unit))
            };
            let Some(range) = selected_range else {
                continue;
            };
            filtered.push((candidate.code_unit, range, is_test, candidate.is_type_alias));
        }
        filtered
    };

    if filtered.len() > max_ranked_candidates {
        let mut note = too_many_symbol_matches_note();
        if let Err(reason) = analyzer_query.read_completion() {
            note.push_str(&format!(" Search results are partial: {reason:?}"));
        }
        return SearchSymbolsResult {
            patterns,
            // The same `complete = false` reporting `scan_usages` uses for
            // `TooManyCallsites`: the answer is deliberately partial.
            truncated: true,
            session_subset: session_subset(analyzer),
            total_files: 0,
            files: Vec::new(),
            total_model_symbols: 0,
            model_symbols: Vec::new(),
            note: merge_invalid_patterns_note(Some(note), &invalid_patterns),
            invalid_patterns,
            too_many_matches: Some(TooManySymbolMatches {
                total_candidates: filtered.len(),
                cap: max_ranked_candidates,
            }),
        };
    }

    let (ranked, ranking_complete) = {
        let _scope = profiling::scope("searchtools::search_symbols.rank");
        rank_search_symbol_candidates(analyzer, &patterns, filtered, cancellation)
    };
    complete &= ranking_complete;

    let mut grouped: HashMap<ProjectFile, Vec<RankedSearchCandidate>> = HashMap::default();
    for candidate in ranked {
        if cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            complete = false;
            break;
        }
        grouped
            .entry(candidate.code_unit.source().clone())
            .or_default()
            .push(candidate);
    }

    let effective_limit = params.limit.clamp(1, FILE_SEARCH_LIMIT);
    let authored_names: HashSet<String> = grouped
        .values()
        .flatten()
        .map(|candidate| candidate.code_unit.fq_name())
        .collect();
    let semantic_model_overlay = analyzer.semantic_model_overlay_read().published();
    // An incomplete model search without cancellation means a semantic-model
    // read was open; it is reported as such, not as a cancelled search.
    let mut model_inventory_open = false;
    let (model_symbols, total_model_symbols) = semantic_model_overlay
        .as_deref()
        .map(|overlay| {
            let (matched, total, model_complete) = overlay.search_with_limit_filter(
                &pattern_batch,
                effective_limit,
                cancellation,
                |symbol| !authored_names.contains(&symbol.qualified_name),
            );
            model_inventory_open = !model_complete
                && !brokk_bifrost_analysis::analyzer::semantic_model::overlay::search_cancelled(
                    cancellation,
                );
            complete &= model_complete || model_inventory_open;
            let rows = matched;
            (rows, total)
        })
        .unwrap_or_default();
    let total_files = grouped.len();
    let limit_truncated = total_files > effective_limit || total_model_symbols > effective_limit;
    let mut file_entries: Vec<_> = grouped.into_iter().collect();
    let mut history_status = crate::relevance::HistoryRankingStatus::Complete;
    let git_tiers = if cancellation
        .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
    {
        complete = false;
        HashMap::default()
    } else {
        let (tiers, git_ranking_status) = search_symbol_git_tiers(
            analyzer,
            &file_entries
                .iter()
                .map(|(file, _)| file.clone())
                .collect::<Vec<_>>(),
            cancellation,
        );
        match git_ranking_status {
            crate::relevance::HistoryRankingStatus::Complete => {}
            crate::relevance::HistoryRankingStatus::Cancelled => {
                cancelled = true;
                complete = false;
            }
            status => history_status = status,
        }
        tiers
    };
    if cancellation.is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled) {
        complete = false;
    } else {
        file_entries.sort_by(
            |(left_file, left_candidates), (right_file, right_candidates)| {
                compare_search_symbol_files(
                    left_file,
                    left_candidates,
                    right_file,
                    right_candidates,
                    &git_tiers,
                )
            },
        );
    }
    file_entries.truncate(effective_limit);

    let files: Vec<SearchSymbolsFile> = {
        let _scope = profiling::scope("searchtools::search_symbols.render");
        let mut files = Vec::new();
        if !cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            prefetch_display_symbols(
                analyzer,
                file_entries
                    .iter()
                    .flat_map(|(_, units)| units.iter().map(|candidate| &candidate.code_unit)),
            );
        }
        for (file, code_units) in file_entries {
            if cancellation
                .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
            {
                complete = false;
                break;
            }
            let render_context = {
                let _scope =
                    profiling::scope("searchtools::search_symbols.render.load_declaration_context");
                load_declaration_name_context(analyzer, &file)
            };
            let render_context = render_context.as_ref();
            let (classes, functions, fields, modules, macros) = {
                let _scope = profiling::scope("searchtools::search_symbols.render.collect_hits");
                (
                    collect_ranked_kind_names(
                        analyzer,
                        &code_units,
                        CodeUnitType::Class,
                        render_context,
                        semantic_model_overlay.as_deref(),
                    ),
                    collect_callable_kind_names(
                        analyzer,
                        &code_units,
                        render_context,
                        semantic_model_overlay.as_deref(),
                    ),
                    collect_ranked_kind_names(
                        analyzer,
                        &code_units,
                        CodeUnitType::Field,
                        render_context,
                        semantic_model_overlay.as_deref(),
                    ),
                    collect_ranked_kind_names(
                        analyzer,
                        &code_units,
                        CodeUnitType::Module,
                        render_context,
                        semantic_model_overlay.as_deref(),
                    ),
                    collect_ranked_kind_names(
                        analyzer,
                        &code_units,
                        CodeUnitType::Macro,
                        render_context,
                        semantic_model_overlay.as_deref(),
                    ),
                )
            };
            files.push(SearchSymbolsFile {
                path: rel_path_string(&file),
                loc: render_context
                    .map(|context| line_count(context.content()))
                    .unwrap_or(0),
                classes,
                functions,
                fields,
                modules,
                macros,
            });
        }
        files
    };
    if cancellation.is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled) {
        cancelled = true;
        complete = false;
    }
    let read_gap = match analyzer_query.read_completion() {
        Ok(()) => None,
        Err(reason)
            if matches!(
                reason.base_cause(),
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
            ) =>
        {
            cancelled = true;
            complete = false;
            None
        }
        Err(reason) => Some(reason),
    };
    let truncated = !complete || limit_truncated || model_inventory_open || read_gap.is_some();
    let mut note = search_symbols_note(
        cancelled,
        !complete || read_gap.is_some() || model_inventory_open,
        files.len(),
        total_files,
        model_symbols.len(),
        total_model_symbols,
        effective_limit,
        history_status,
    );
    if model_inventory_open {
        let open_note = "The active semantic-model inventory was incomplete, so modeled declarations may be missing.";
        note = Some(match note {
            Some(note) => format!("{note} {open_note}"),
            None => open_note.to_owned(),
        });
    }
    if let Some(reason) = read_gap {
        let gap_note = if matches!(
            reason.base_cause(),
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticModelsPending
        ) {
            format!(
                "Semantic models are still activating, so modeled declarations may be missing: {reason:?}"
            )
        } else {
            format!("Declarations may be missing or carry other qualified names: {reason:?}")
        };
        note = Some(match note {
            Some(note) => format!("{note} {gap_note}"),
            None => gap_note,
        });
    }

    if history_status == crate::relevance::HistoryRankingStatus::HistoryPartial {
        let partial = "Commit-history relevance ranking used partial history because a boundary commit could not be diffed.";
        note = Some(match note {
            Some(note) => format!("{note} {partial}"),
            None => partial.to_string(),
        });
    }

    SearchSymbolsResult {
        patterns,
        truncated,
        session_subset: session_subset(analyzer),
        total_files,
        files,
        total_model_symbols,
        model_symbols,
        note: merge_invalid_patterns_note(note, &invalid_patterns),
        invalid_patterns,
        too_many_matches: None,
    }
}

/// Put the invalid-pattern warning ahead of whatever else the result wants to
/// say: it is a request-shape problem, not a property of the search, and a
/// caller who fixes the patterns changes the answer regardless of the rest.
fn merge_invalid_patterns_note(
    note: Option<String>,
    invalid_patterns: &[String],
) -> Option<String> {
    if invalid_patterns.is_empty() {
        return note;
    }
    let invalid_note = format!(
        "{} request pattern(s) could not be interpreted as regex or wildcard and matched nothing: {}. Results cover only the remaining patterns.",
        invalid_patterns.len(),
        invalid_patterns
            .iter()
            .map(|pattern| format!("`{pattern}`"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    Some(match note {
        Some(note) => format!("{invalid_note} {note}"),
        None => invalid_note,
    })
}

/// Guidance for a request that tripped the candidate cap. The counts live in
/// the typed `too_many_matches` block; this is the "what do I do now" half,
/// carried in the same `note` channel every other partial result uses.
pub(crate) fn too_many_symbol_matches_note() -> String {
    "Ranking was skipped because the patterns matched too many symbols to rank. Re-run with more specific identifier, qualified, or regex-like patterns, or drop the broadest pattern; get_summaries or list_symbols on a subdirectory answers 'what is in here' without ranking."
        .to_string()
}

/// The note for the authored-file and model-overlay parts of a `search_symbols` answer.
/// The commit-history sentence is appended after whichever limit or model note applies, so
/// no branch can drop it: a truncated subset was also chosen without recency weighting.
#[allow(clippy::too_many_arguments)]
pub(crate) fn search_symbols_note(
    cancelled: bool,
    partial: bool,
    shown_files: usize,
    total_files: usize,
    shown_models: usize,
    total_model_symbols: usize,
    effective_limit: usize,
    history_status: crate::relevance::HistoryRankingStatus,
) -> Option<String> {
    let limit_truncated = total_files > effective_limit || total_model_symbols > effective_limit;
    let mut note = if cancelled {
        Some(format!(
            "Search was cancelled before all matching symbols could be examined. Results are partial; showing {shown_files} files observed before cancellation."
        ))
    } else if limit_truncated {
        Some(format!(
            "Showing {shown_files} of {total_files} matching files. Raise `limit` or use a more specific identifier, qualified, or regex-like pattern to see the rest."
        ))
    } else if partial {
        Some("Search results are partial.".to_string())
    } else if total_files == 0 {
        Some(
            "No files matched. Try a broader identifier, a wildcard pattern such as `*Name*`, a qualified name, or a regex; if the symbol is itself a test (or lives under a test-tree path), set `include_tests` to true."
                .to_string(),
        )
    } else {
        None
    };
    if total_model_symbols > effective_limit {
        let model_note = format!(
            "Showing {shown_models} of {total_model_symbols} declarations from the active semantic-model overlay."
        );
        note = Some(match note {
            Some(note) if partial || total_files > effective_limit => {
                format!("{note} {model_note}")
            }
            _ => model_note,
        });
    } else if !partial && total_files == 0 && total_model_symbols != 0 {
        note = Some(format!(
            "No authored files matched; showing {shown_models} of {total_model_symbols} declarations from the active semantic-model overlay."
        ));
    }
    // A cancelled search already says its results are partial, and an empty one has nothing
    // to order.
    if !cancelled
        && total_files > 0
        && let Some(history_note) = search_symbols_history_note(history_status)
    {
        note = Some(match note {
            Some(note) => format!("{note} {history_note}"),
            None => history_note.to_owned(),
        });
    }
    note
}

/// The sentence a `search_symbols` answer carries when its files were ranked without the
/// commit-history tier. Warming (issue #2327) and unavailable are worded apart so a caller
/// knows whether repeating the request can help.
fn search_symbols_history_note(
    history_status: crate::relevance::HistoryRankingStatus,
) -> Option<&'static str> {
    match history_status {
        crate::relevance::HistoryRankingStatus::HistoryWarming => Some(
            "Commit-history relevance ranking is still loading in the background, so matching files were ranked without recency weighting.",
        ),
        crate::relevance::HistoryRankingStatus::HistoryUnavailable => Some(
            "Commit-history relevance ranking was unavailable for this request, so matching files were ranked without recency weighting.",
        ),
        crate::relevance::HistoryRankingStatus::Complete
        | crate::relevance::HistoryRankingStatus::HistoryPartial
        | crate::relevance::HistoryRankingStatus::Cancelled => None,
    }
}

pub fn get_symbol_locations(
    analyzer: &dyn IAnalyzer,
    params: SymbolLookupParams,
) -> SymbolLocationsResult {
    get_symbol_locations_with_cancellation(analyzer, params, None)
}

fn published_model_uri_match(analyzer: &dyn IAnalyzer, symbol: &str) -> bool {
    symbol.starts_with("bifrost-model://") && analyzer.semantic_model_overlay_read().published().is_some_and(|overlay| {
        let matched = overlay.symbols_at_uri(symbol);
        !matched.records.is_empty() || matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_))
    })
}

pub fn get_symbol_locations_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: SymbolLookupParams,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> SymbolLocationsResult {
    let cancellation = observing_inherited_cancellation(analyzer, cancellation);
    crate::result_incomplete::retry_rust_placement(
        analyzer,
        cancellation.as_ref(),
        || get_symbol_locations_once(analyzer, params.clone(), cancellation.as_ref()),
        |_, _| {},
    )
}

fn get_symbol_locations_once(
    analyzer: &dyn IAnalyzer,
    params: SymbolLookupParams,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> SymbolLocationsResult {
    // The scope carries the caller's token so name coverage, which reads the
    // token from the scope, stops with the request (#21856).
    let scope = AnalyzerQueryScope::with_optional_cancellation(analyzer, cancellation);
    let token = scope.token();
    let outcomes = map_request_batch(params.symbols, |symbol| {
        if cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            return None;
        }
        if symbol.trim().is_empty() {
            return None;
        }
        if published_model_uri_match(analyzer, &symbol) {
            return Some(Err(path_like_symbol_not_found_input(
                symbol,
                PathLikeSymbolGuidanceContext::SymbolLookup,
            )));
        }

        // Every distinct definition the selector names is reported, not
        // just a lone one. A location row carries the definition's own
        // display symbol, so a name that several definitions answer (fmt's
        // `vformat`, which is both `fmt::vformat` and `fmt::detail::vformat`)
        // is answered completely here and has nothing for the caller to
        // disambiguate. The content-rendering surfaces still ambiguate:
        // they must choose one definition to render.
        let code_units = match resolve_selectable_definition_groups(
            analyzer,
            token,
            &symbol,
            resolve_codeunit_fuzzy,
        )
        .answer(analyzer)
        {
            SelectableDefinitionGroups::Groups(groups) => Some(
                groups
                    .into_iter()
                    .flat_map(|(_, units)| units)
                    .collect::<Vec<_>>(),
            ),
            SelectableDefinitionGroups::NotFound(_) => None,
        };
        let Some(code_units) = code_units else {
            return Some(Err(path_like_symbol_not_found_input(
                symbol,
                PathLikeSymbolGuidanceContext::SymbolLookup,
            )));
        };
        if cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            return None;
        }
        let locations: Vec<_> = code_units
            .into_iter()
            .filter_map(|code_unit| {
                let primary_range = primary_range(analyzer, &code_unit)?;
                // Line count is rendering metadata for an already-resolved
                // unit; the analyzed snapshot the unit was resolved
                // against is the consistent source, not a fresh disk read.
                let loc = analyzer
                    .indexed_source(code_unit.source())
                    .map(|content| line_count(&content))
                    .unwrap_or(0);
                Some(SymbolLocation {
                    symbol: display_symbol_for_target(analyzer, &code_unit),
                    path: rel_path_string(code_unit.source()),
                    loc,
                    start_line: primary_range.start_line,
                    end_line: primary_range.end_line,
                })
            })
            .collect();
        if locations.is_empty() {
            Some(Err(renderable_not_found_input(symbol)))
        } else {
            Some(Ok(locations))
        }
    });

    let mut locations = Vec::new();
    let mut not_found = Vec::new();
    for outcome in outcomes.into_iter().flatten() {
        match outcome {
            Ok(found) => locations.extend(found),
            Err(symbol) => not_found.push(symbol),
        }
    }

    let mut model_locations = Vec::new();
    let mut model_ambiguous = Vec::new();
    if let Some(overlay) = analyzer.semantic_model_overlay_read().published() {
        not_found.retain(|missing| {
            let mut matched = if missing.input.starts_with("bifrost-model://") {
                overlay.symbols_at_uri(&missing.input)
            } else {
                let mut records = overlay.symbols_with_id(&missing.input);
                if records.records.is_empty() && !matches!(records.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)) {
                    records = overlay.symbols_named(&missing.input);
                }
                records
            };
            if matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)) {
                model_ambiguous.push(AmbiguousSymbol {
                    target: missing.input.clone(),
                    matches: matched.records.iter().map(|record| record.location.identity().to_string()).collect(),
                    note: Some("semantic-model location inventory is incomplete".to_string()),
                });
                false
            } else if matched.records.is_empty() {
                true
            } else if matched.records.iter().any(|record| record.provenance.ambiguous)
                || matched.records.len() > 1
            {
                model_ambiguous.push(AmbiguousSymbol {
                    target: missing.input.clone(),
                    matches: matched.records
                        .iter()
                        .map(|record| record.location.identity().to_string())
                        .collect(),
                    note: Some(
                        "conflicting active semantic-model declarations have no authoritative location"
                            .to_string(),
                    ),
                });
                false
            } else {
                model_locations.append(&mut matched.records);
                false
            }
        });
    }

    let mut incomplete = crate::result_incomplete::query_read_incomplete(&scope);
    if cancellation.is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        && !incomplete.iter().any(|entry| {
            entry.reason == crate::result_incomplete::ToolResultIncompleteReason::Cancelled
        })
    {
        incomplete.push(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled.into());
    }
    SymbolLocationsResult {
        incomplete,
        locations,
        model_locations,
        not_found,
        ambiguous: model_ambiguous,
    }
}

pub fn get_definitions_by_location(
    analyzer: &dyn IAnalyzer,
    params: GetDefinitionParams,
) -> GetDefinitionResult {
    get_definitions_by_location_with_cancellation(analyzer, params, None)
}

pub fn get_definitions_by_location_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: GetDefinitionParams,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> GetDefinitionResult {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let _scope = profiling::scope("searchtools::get_definitions_by_location");
    let results = get_navigation_by_location_with_cancellation(
        analyzer,
        token,
        params,
        NavigationOperation::Definition,
        cancellation,
    );
    GetDefinitionResult { results }
}

// The LSP position path has already prepared the file's language family.
pub(super) fn get_definitions_by_location_prepared_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: GetDefinitionParams,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> GetDefinitionResult {
    let scope = AnalyzerQueryScope::new(analyzer);
    let results = get_navigation_by_location_prepared(
        analyzer,
        scope.token(),
        params,
        NavigationOperation::Definition,
        cancellation,
    );
    GetDefinitionResult { results }
}

pub fn get_declarations_by_location(
    analyzer: &dyn IAnalyzer,
    params: GetDefinitionParams,
) -> GetDeclarationResult {
    get_declarations_by_location_with_cancellation(analyzer, params, None)
}

pub fn get_declarations_by_location_with_cancellation(
    analyzer: &dyn IAnalyzer,
    params: GetDefinitionParams,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> GetDeclarationResult {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let _scope = profiling::scope("searchtools::get_declarations_by_location");
    let results = get_navigation_by_location_with_cancellation(
        analyzer,
        token,
        params,
        NavigationOperation::Declaration,
        cancellation,
    );
    GetDeclarationResult {
        results: results
            .into_iter()
            .map(|result| DeclarationLookupResult {
                query: result.query,
                operation: result.operation,
                status: result.status,
                completion: result.completion,
                reference: result.reference,
                declarations: result.definitions,
                diagnostics: result.diagnostics,
            })
            .collect(),
    }
}

fn get_navigation_by_location_with_cancellation(
    analyzer: &dyn IAnalyzer,
    _token: QueryToken<'_>,
    params: GetDefinitionParams,
    operation: NavigationOperation,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Vec<DefinitionLookupResult> {
    if let Some(refused) =
        refuse_navigation_request(analyzer, _token, &params, operation, cancellation)
    {
        return refused;
    }

    get_navigation_by_location_prepared(analyzer, _token, params, operation, cancellation)
}

/// The results for a request navigation refuses before resolving anything: too
/// many references, or definition resolution that cannot be prepared. `None`
/// when the request may run.
fn refuse_navigation_request(
    analyzer: &dyn IAnalyzer,
    _token: QueryToken<'_>,
    params: &GetDefinitionParams,
    operation: NavigationOperation,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Option<Vec<DefinitionLookupResult>> {
    let tool_name = match operation {
        NavigationOperation::Declaration => "get_declarations_by_location",
        NavigationOperation::Definition => "get_definitions_by_location",
    };

    if params.references.len() > DEFINITION_LOOKUP_MAX_REFERENCES {
        return Some(vec![DefinitionLookupResult {
            query: DefinitionReferenceQuery {
                path: String::new(),
                line: None,
                column: None,
            },
            operation,
            status: "invalid_location".to_string(),
            completion: Completion::COMPLETE,
            reference: None,
            definitions: Vec::new(),
            diagnostics: vec![DefinitionDiagnostic {
                claim: None,
                kind: "too_many_references".to_string(),
                message: format!(
                    "{tool_name} accepts at most {DEFINITION_LOOKUP_MAX_REFERENCES} references per call"
                ),
            }],
        }]);
    }

    let (reason, diagnostic) =
        crate::searchtools::definitions::ensure_definition_resolution(analyzer, cancellation)
            .err()?;
    Some(
        params
            .references
            .iter()
            .map(|query| DefinitionLookupResult {
                query: query.clone(),
                operation,
                status: crate::searchtools::definitions::preparation_status(reason).to_owned(),
                completion: Completion::incomplete(reason),
                reference: None,
                definitions: Vec::new(),
                diagnostics: vec![diagnostic.clone()],
            })
            .collect(),
    )
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub type NavigationResolvedHook = Box<dyn FnMut(Option<&str>)>;

#[cfg(feature = "test-support")]
thread_local! {
    static NAVIGATION_RESOLVED_HOOK: std::cell::RefCell<Option<NavigationResolvedHook>> = std::cell::RefCell::new(None);
}

/// Install a per-thread observer between resolution and structural rendering.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_navigation_resolved_hook(hook: Option<NavigationResolvedHook>) {
    NAVIGATION_RESOLVED_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

/// Exercise the prepared navigation boundary in a test-owned request scope.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn get_prepared_definitions_for_test(
    analyzer: &dyn IAnalyzer,
    params: GetDefinitionParams,
) -> GetDefinitionResult {
    get_definitions_by_location_prepared_with_cancellation(analyzer, params, None)
}

fn get_navigation_by_location_prepared(
    analyzer: &dyn IAnalyzer,
    _token: QueryToken<'_>,
    params: GetDefinitionParams,
    operation: NavigationOperation,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Vec<DefinitionLookupResult> {
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    get_navigation_by_location_observed(
        analyzer,
        _token,
        resolver,
        params,
        operation,
        cancellation,
        &mut |_, _, _, _| {},
    )
}

/// Receives each resolved row before that row is rendered: the query index,
/// request file, borrowed resolution outcome and borrowed resolution gap. The
/// observer must not read through the analyzer. A row that never reached the
/// resolver, because of a path failure or a model URI, is not observed.
type NavigationObserver<'a> = dyn FnMut(
        usize,
        &ProjectFile,
        &brokk_bifrost_analysis::analyzer::usages::get_definition::NavigationLookupOutcome,
        Option<&brokk_bifrost_analysis::analyzer::QueryReadIncomplete>,
    ) + 'a;

/// The navigation pass: the public results, with every resolved row's outcome
/// handed to `observe` before that row is rendered. The public entry points
/// pass an observer that drops the outcome (#22235).
fn get_navigation_by_location_observed(
    analyzer: &dyn IAnalyzer,
    _token: QueryToken<'_>,
    resolver: WorkspaceFileResolver<'_>,
    params: GetDefinitionParams,
    operation: NavigationOperation,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    observe: &mut NavigationObserver<'_>,
) -> Vec<DefinitionLookupResult> {
    let mut pending = Vec::new();
    let mut results: Vec<Option<DefinitionLookupResult>> = vec![None; params.references.len()];

    for (index, query) in params.references.into_iter().enumerate() {
        if cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            break;
        }
        let pre_scope = AnalyzerQueryScope::with_optional_cancellation(analyzer, cancellation);
        let token = pre_scope.token();
        if query.path.starts_with("bifrost-model://")
            && let Some(overlay) = analyzer.semantic_model_overlay_read().published()
        {
            let matched = overlay.symbols_at_uri(&query.path);
            if matched.records.is_empty()
                && matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_))
            {
                results[index] = Some(DefinitionLookupResult {
                    query,
                    operation,
                    status: "incomplete".to_string(),
                    completion: Completion::incomplete(open_model_inventory_reason(cancellation)),
                    reference: None,
                    definitions: Vec::new(),
                    diagnostics: vec![DefinitionDiagnostic {
                        claim: None,
                        kind: "semantic_model_incomplete".to_string(),
                        message: "the model URI has an incomplete declaration inventory".to_string(),
                    }],
                });
                if let Some(reason) = pre_scope.read_completion().err() {
                    let result = results[index].as_mut().unwrap();
                    record_query_read_incomplete(&mut result.completion, &mut result.diagnostics, reason, cancellation);
                }
                continue;
            }
            if !matched.records.is_empty() {
                let open = matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_));
                let conflict = matched.disposition
                    == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict;
                let navigation = if conflict || open {
                    Ok(None)
                } else {
                    semantic_model_navigation_candidates(
                        analyzer,
                        token,
                        &overlay,
                        &matched.records[0],
                    )
                };
                let navigation_conflict = navigation.as_ref().is_err();
                let navigation_open =
                    matches!(&navigation, Err(ModelNavigationFailure::Incomplete(_)));
                let (mut definitions, navigation_diagnostic) = match navigation {
                    Ok(Some(definitions)) => (definitions, None),
                    Ok(None) => (
                        vec![semantic_model_definition_candidate(
                            analyzer,
                            &matched.records[0],
                        )],
                        None,
                    ),
                    Err(
                        ModelNavigationFailure::Incomplete(diagnostic)
                        | ModelNavigationFailure::Other(diagnostic),
                    ) => (Vec::new(), Some(diagnostic)),
                };
                if conflict || open {
                    definitions.clear();
                }
                results[index] = Some(DefinitionLookupResult {
                    query: query.clone(),
                    operation,
                    status: if open || navigation_open {
                        "incomplete"
                    } else if conflict || navigation_conflict {
                        "ambiguous"
                    } else {
                        "resolved"
                    }
                    .to_string(),
                    reference: Some(DefinitionReferenceSite {
                        path: query.path.clone(),
                        target: matched.records[0].qualified_name.clone(),
                    }),
                    completion: if open || navigation_open {
                        Completion::incomplete(open_model_inventory_reason(cancellation))
                    } else {
                        Completion::COMPLETE
                    },
                    definitions,
                    diagnostics: if conflict || open {
                        vec![DefinitionDiagnostic {
                            claim: None,
                            kind: if open {
                                "semantic_model_incomplete"
                            } else {
                                "semantic_model_conflict"
                            }
                            .to_string(),
                            message: if open {
                                "the model URI has an incomplete declaration inventory"
                            } else {
                                "the model URI resolves to conflicting active declarations"
                            }
                            .to_string(),
                        }]
                    } else {
                        navigation_diagnostic.into_iter().collect()
                    },
                });
                if let Some(reason) = pre_scope.read_completion().err() {
                    let result = results[index].as_mut().unwrap();
                    record_query_read_incomplete(
                        &mut result.completion,
                        &mut result.diagnostics,
                        reason,
                        cancellation,
                    );
                }
                continue;
            }
        }
        match resolver.resolve_literal(&query.path) {
            ResolvedFileInput::File(file) => {
                pending.push((
                    index,
                    pre_scope.read_completion().err(),
                    query.clone(),
                    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest {
                        file,
                        line: query.line,
                        column: query.column,
                        start_byte: None,
                        end_byte: None,
                    },
                ));
            }
            ResolvedFileInput::Ambiguous(item) => {
                results[index] = Some(DefinitionLookupResult {
                    query,
                    operation,
                    status: "not_found".to_string(),
                    completion: Completion::COMPLETE,
                    reference: None,
                    definitions: Vec::new(),
                    diagnostics: vec![DefinitionDiagnostic {
                        claim: None,
                        kind: "ambiguous_path".to_string(),
                        message: format!(
                            "`{}` is ambiguous; matches: {}",
                            item.input,
                            item.matches.join(", ")
                        ),
                    }],
                });
            }
            ResolvedFileInput::AnalyzerOwned(item) => {
                results[index] = Some(DefinitionLookupResult {
                    query,
                    operation,
                    status: "not_found".to_string(),
                    completion: Completion::COMPLETE,
                    reference: None,
                    definitions: Vec::new(),
                    diagnostics: vec![analyzer_owned_path_diagnostic(&item)],
                });
            }
            ResolvedFileInput::NotFound(path) => {
                results[index] = Some(DefinitionLookupResult {
                    query,
                    operation,
                    status: "not_found".to_string(),
                    completion: Completion::COMPLETE,
                    reference: None,
                    definitions: Vec::new(),
                    diagnostics: vec![DefinitionDiagnostic {
                        claim: None,
                        kind: "path_not_found".to_string(),
                        message: format!("`{path}` does not resolve to a workspace file"),
                    }],
                });
            }
            ResolvedFileInput::Blocked { input, kind } => {
                results[index] = Some(DefinitionLookupResult {
                    query,
                    operation,
                    status: "not_found".to_string(),
                    completion: Completion::COMPLETE,
                    reference: None,
                    definitions: Vec::new(),
                    diagnostics: vec![DefinitionDiagnostic {
                        claim: None,
                        kind: blocked_input_kind(kind).to_string(),
                        message: blocked_input_message(&input, kind),
                    }],
                });
            }
        }
        if let (Some(result), Some(reason)) =
            (results[index].as_mut(), pre_scope.read_completion().err())
        {
            record_query_read_incomplete(
                &mut result.completion,
                &mut result.diagnostics,
                reason,
                cancellation,
            );
        }
    }

    for chunk in pending.chunks(8) {
        if cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            break;
        }
        // The chunk scope keeps request memos local to these eight lookups.
        // Completion stays per lookup: a gap one reference observed (for
        // example a JS property-reaching gap) says nothing about a sibling
        // request that never read that fact (#10917).
        let chunk_scope = AnalyzerQueryScope::new(analyzer);
        // The render cache is per chunk: a hit carried into a later chunk
        // would skip the reads that chunk's lookups must see.
        let mut render_cache = DefinitionCandidateRenderCache::default();
        let requests = chunk
            .iter()
            .map(|(_, _, _, request)| request.clone())
            .collect();
        let outcomes =
            brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_navigation_batch(
                analyzer,
                chunk_scope.token(),
                requests,
                operation,
                cancellation,
            );
        for ((index, pre_gap, query, request), (outcome, resolution_read_gap)) in
            chunk.iter().zip(outcomes)
        {
            #[cfg(feature = "test-support")]
            NAVIGATION_RESOLVED_HOOK.with(|slot| {
                if let Some(hook) = slot.borrow_mut().as_mut() {
                    hook(outcome.resolved_reference_target());
                }
            });
            // Rendering reads the target's declaration data and source. Its
            // gap belongs to this lookup, together with any gap this lookup's
            // own resolution recorded.
            let render_scope =
                AnalyzerQueryScope::with_optional_cancellation(analyzer, cancellation);
            observe(
                *index,
                &request.file,
                &outcome,
                resolution_read_gap.as_ref(),
            );
            let mut result = render_definition_lookup(
                analyzer,
                render_scope.token(),
                query.clone(),
                &request.file,
                outcome,
                operation,
                &mut render_cache,
            );
            if let Some(reason) =
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::merge_optional(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::merge_optional(
                        pre_gap.clone(),
                        resolution_read_gap,
                    ),
                    render_scope.read_completion().err(),
                )
            {
                record_query_read_incomplete(
                    &mut result.completion,
                    &mut result.diagnostics,
                    reason,
                    cancellation,
                );
            }
            results[*index] = Some(result);
        }
    }

    results.into_iter().flatten().collect()
}

/// Why a lookup against an open semantic-model inventory is incomplete. A
/// read stopped by cancellation reports the cancellation; otherwise the
/// inventory is open, the same `structure_unavailable` the location path
/// reports when the overlay is open.
fn open_model_inventory_reason(
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> DefinitionLookupIncompleteReason {
    if brokk_bifrost_analysis::analyzer::semantic_model::overlay::search_cancelled(cancellation) {
        DefinitionLookupIncompleteReason::Cancelled
    } else {
        DefinitionLookupIncompleteReason::StructureUnavailable
    }
}

enum ModelNavigationFailure {
    Incomplete(DefinitionDiagnostic),
    Other(DefinitionDiagnostic),
}

fn semantic_model_navigation_candidates(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
) -> Result<Option<Vec<DefinitionCandidate>>, ModelNavigationFailure> {
    let matched = overlay.relations_from_for(&symbol.id, &symbol.language);
    if matches!(
        matched.disposition,
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
    ) {
        return Err(ModelNavigationFailure::Incomplete(DefinitionDiagnostic {
            claim: None,
            kind: "semantic_model_incomplete".to_string(),
            message: format!(
                "`{}` has incomplete modeled navigation relations",
                symbol.qualified_name
            ),
        }));
    }
    let relations = matched
        .records
        .into_iter()
        .filter(|relation| relation.kind == "navigates_to")
        .collect::<Vec<_>>();
    if relations.is_empty() {
        return Ok(None);
    }
    if relations.len() != 1 || relations[0].provenance.ambiguous {
        return Err(ModelNavigationFailure::Other(DefinitionDiagnostic {
            claim: None,
            kind: "semantic_model_conflict".to_string(),
            message: format!(
                "`{}` has conflicting active semantic-model navigation targets; no definition was selected",
                symbol.qualified_name
            ),
        }));
    }
    let relation = &relations[0];
    let mut modeled_target = overlay.symbols_with_id_in_family(&relation.to, &symbol.language);
    if modeled_target.records.is_empty()
        && !matches!(
            modeled_target.disposition,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(
                _
            )
        )
    {
        modeled_target = overlay.symbols_named_in_family(
            &relation.to,
            &symbol.language,
            SemanticModelNamespace::Unknown,
        );
    }
    match modeled_target.disposition {
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique => {
            return Ok(Some(vec![semantic_model_definition_candidate(
                analyzer,
                &modeled_target.records[0],
            )]));
        }
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict => {
            return Err(ModelNavigationFailure::Other(DefinitionDiagnostic {
                claim: None,
                kind: "semantic_model_conflict".to_string(),
                message: format!(
                    "the navigation target `{}` resolves to conflicting active semantic-model declarations",
                    relation.to
                ),
            }));
        }
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty => {}
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_) => {
            return Err(ModelNavigationFailure::Incomplete(DefinitionDiagnostic {
                claim: None,
                kind: "semantic_model_incomplete".to_string(),
                message: format!("the navigation target `{}` has an incomplete semantic-model inventory", relation.to),
            }));
        }
    }

    match exact_codeunit_resolution(analyzer, &relation.to).answer(analyzer) {
        CodeUnitResolution::Resolved(units) => {
            let mut definitions = definition_candidates(analyzer, token, &units);
            for definition in &mut definitions {
                definition.semantic_model = Some(relation.provenance.clone());
            }
            if definitions.is_empty() {
                Err(ModelNavigationFailure::Other(
                    unresolved_semantic_model_navigation(symbol, &relation.to),
                ))
            } else {
                Ok(Some(definitions))
            }
        }
        CodeUnitResolution::Ambiguous(_) => {
            Err(ModelNavigationFailure::Other(DefinitionDiagnostic {
                claim: None,
                kind: "semantic_model_conflict".to_string(),
                message: format!(
                    "the navigation target `{}` is ambiguous in authored source; no definition was selected",
                    relation.to
                ),
            }))
        }
        CodeUnitResolution::NotFound => Err(ModelNavigationFailure::Other(
            unresolved_semantic_model_navigation(symbol, &relation.to),
        )),
    }
}

fn unresolved_semantic_model_navigation(
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
    target: &str,
) -> DefinitionDiagnostic {
    DefinitionDiagnostic {
        claim: None,
        kind: "semantic_model_target_not_found".to_string(),
        message: format!(
            "`{}` navigates to `{target}`, but that target is absent from authored source and the active semantic model",
            symbol.qualified_name
        ),
    }
}

pub fn get_type_by_location(analyzer: &dyn IAnalyzer, params: GetTypeParams) -> GetTypeResult {
    get_type_by_location_with_owners(analyzer, params).0
}

// Only the receiver-owner veto consumes this evidence. Keep the original
// declaration count here: rendering can omit declarations without a location.
#[derive(Clone)]
enum TypeOwner {
    Model(String),
    SingleDeclaration,
}

fn get_type_by_location_with_owners(
    analyzer: &dyn IAnalyzer,
    params: GetTypeParams,
) -> (GetTypeResult, Vec<Option<TypeOwner>>) {
    let _scope = profiling::scope("searchtools::get_type_by_location");

    if params.references.len() > TYPE_LOOKUP_MAX_REFERENCES {
        return (
            GetTypeResult {
                results: vec![TypeLookupResult {
                    query: TypeReferenceQuery {
                        path: String::new(),
                        line: None,
                        column: None,
                    },
                    status: "invalid_location".to_string(),
                    reference: None,
                    types: Vec::new(),
                    diagnostics: vec![DefinitionDiagnostic {
                        claim: None,
                        kind: "too_many_references".to_string(),
                        message: format!(
                            "get_type_by_location accepts at most {TYPE_LOOKUP_MAX_REFERENCES} references per call"
                        ),
                    }],
                }],
            },
            Vec::new(),
        );
    }

    if let Err(message) = crate::result_incomplete::ensure_resolution(analyzer, None) {
        return (
            GetTypeResult {
                results: params
                    .references
                    .into_iter()
                    .map(|query| TypeLookupResult {
                        query,
                        status: "incomplete".to_owned(),
                        reference: None,
                        types: Vec::new(),
                        diagnostics: vec![DefinitionDiagnostic {
                            claim: None,
                            kind: "analysis_incomplete".to_owned(),
                            message: message.clone(),
                        }],
                    })
                    .collect(),
            },
            Vec::new(),
        );
    }
    get_type_by_location_prepared_with_owners(analyzer, params)
}

// The LSP position path has already prepared the file's language family.
pub(super) fn get_type_by_location_prepared(
    analyzer: &dyn IAnalyzer,
    params: GetTypeParams,
) -> GetTypeResult {
    get_type_by_location_prepared_with_owners(analyzer, params).0
}

fn get_type_by_location_prepared_with_owners(
    analyzer: &dyn IAnalyzer,
    params: GetTypeParams,
) -> (GetTypeResult, Vec<Option<TypeOwner>>) {
    let mut owners = vec![None; params.references.len()];
    let query_scope = AnalyzerQueryScope::new(analyzer);
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    let mut pending = Vec::new();
    let mut results: Vec<Option<TypeLookupResult>> = vec![None; params.references.len()];

    for (index, query) in params.references.into_iter().enumerate() {
        let pre_scope = AnalyzerQueryScope::new(analyzer);
        match resolver.resolve_literal(&query.path) {
            ResolvedFileInput::File(file) => {
                pending.push((
                    index,
                    pre_scope.read_completion().err(),
                    query.clone(),
                    brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupRequest {
                        file,
                        source: None,
                        line: query.line,
                        column: query.column,
                        start_byte: None,
                        end_byte: None,
                    },
                ));
            }
            ResolvedFileInput::Ambiguous(item) => {
                results[index] = Some(TypeLookupResult {
                    query,
                    status: "not_found".to_string(),
                    reference: None,
                    types: Vec::new(),
                    diagnostics: vec![DefinitionDiagnostic {
                        claim: None,
                        kind: "ambiguous_path".to_string(),
                        message: format!(
                            "`{}` is ambiguous; matches: {}",
                            item.input,
                            item.matches.join(", ")
                        ),
                    }],
                });
            }
            ResolvedFileInput::AnalyzerOwned(item) => {
                results[index] = Some(TypeLookupResult {
                    query,
                    status: "not_found".to_string(),
                    reference: None,
                    types: Vec::new(),
                    diagnostics: vec![analyzer_owned_path_diagnostic(&item)],
                });
            }
            ResolvedFileInput::NotFound(path) => {
                results[index] = Some(TypeLookupResult {
                    query,
                    status: "not_found".to_string(),
                    reference: None,
                    types: Vec::new(),
                    diagnostics: vec![DefinitionDiagnostic {
                        claim: None,
                        kind: "path_not_found".to_string(),
                        message: format!("`{path}` does not resolve to a workspace file"),
                    }],
                });
            }
            ResolvedFileInput::Blocked { input, kind } => {
                results[index] = Some(TypeLookupResult {
                    query,
                    status: "not_found".to_string(),
                    reference: None,
                    types: Vec::new(),
                    diagnostics: vec![DefinitionDiagnostic {
                        claim: None,
                        kind: blocked_input_kind(kind).to_string(),
                        message: blocked_input_message(&input, kind),
                    }],
                });
            }
        }
        if let (Some(result), Some(reason)) =
            (results[index].as_mut(), pre_scope.read_completion().err())
        {
            mark_type_read_incomplete(result, reason);
        }
    }

    let requests: Vec<_> = pending
        .iter()
        .map(|(_, _, _, request)| request.clone())
        .collect();
    let outcomes =
        brokk_bifrost_analysis::analyzer::usages::get_type::resolve_type_batch(analyzer, requests);

    let mut render_cache = DefinitionCandidateRenderCache::default();
    for ((index, pre_gap, query, request), (outcome, resolution_gap)) in
        pending.into_iter().zip(outcomes)
    {
        let render_scope = AnalyzerQueryScope::new(analyzer);
        owners[index] = match outcome.types.as_slice() {
            [ty] => match &ty.semantic_model_id {
                Some(id) => Some(TypeOwner::Model(id.clone())),
                None if ty.definitions.len() == 1 => Some(TypeOwner::SingleDeclaration),
                None => None,
            },
            _ => None,
        };
        let mut result = render_type_lookup(
            analyzer,
            render_scope.token(),
            query,
            &request.file,
            outcome,
            &mut render_cache,
        );
        if let Some(reason) = brokk_bifrost_analysis::analyzer::QueryReadIncomplete::merge_optional(
            pre_gap,
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::merge_optional(
                resolution_gap,
                render_scope.read_completion().err(),
            ),
        ) {
            mark_type_read_incomplete(&mut result, reason);
        }
        results[index] = Some(result);
    }

    let mut result = GetTypeResult {
        results: results.into_iter().flatten().collect(),
    };
    // A read recorded outside the per-item scopes (the batch resolver) has no
    // item to belong to, so it marks them all.
    crate::searchtools::summaries::fold_root_read_gap(&mut result, &query_scope, None);
    (result, owners)
}

/// The diagnostic kind a type lookup carries once a read behind it failed. It
/// is the one signal `get_type_by_location` has for that, so the dispatch
/// tripwire reads it back to tell whether the result already says so.
const ANALYSIS_INCOMPLETE_DIAGNOSTIC: &str = "analysis_incomplete";

fn mark_type_read_incomplete(
    result: &mut TypeLookupResult,
    reason: brokk_bifrost_analysis::analyzer::QueryReadIncomplete,
) {
    mark_type_lookup_incomplete(
        result,
        format!("structured evidence incomplete: {reason:?}"),
    );
}

fn mark_type_lookup_incomplete(result: &mut TypeLookupResult, message: String) {
    if matches!(result.status.as_str(), "resolved" | "no_type" | "ambiguous") {
        result.status = "incomplete".to_owned();
    }
    result.diagnostics.push(DefinitionDiagnostic {
        claim: None,
        kind: ANALYSIS_INCOMPLETE_DIAGNOSTIC.to_owned(),
        message,
    });
}

impl crate::searchtools::summaries::ReadCompleted for GetTypeResult {
    fn reports_complete(&self) -> bool {
        !self.results.iter().any(|result| {
            result.status == "incomplete"
                || result
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == ANALYSIS_INCOMPLETE_DIAGNOSTIC)
        })
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        let notice = crate::searchtools::summaries::read_incomplete_notice(Some(reason));
        for result in &mut self.results {
            mark_type_lookup_incomplete(result, notice.clone());
        }
    }
}

impl crate::searchtools::summaries::ReadCompleted for GetDefinitionResult {
    fn reports_complete(&self) -> bool {
        self.results
            .iter()
            .all(|result| result.completion.is_complete())
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        for result in &mut self.results {
            super::definitions::mark_lookup_read_incomplete(
                &mut result.completion,
                &mut result.diagnostics,
                reason,
            );
        }
    }
}

impl crate::searchtools::summaries::ReadCompleted for GetDeclarationResult {
    fn reports_complete(&self) -> bool {
        self.results
            .iter()
            .all(|result| result.completion.is_complete())
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        for result in &mut self.results {
            super::definitions::mark_lookup_read_incomplete(
                &mut result.completion,
                &mut result.diagnostics,
                reason,
            );
        }
    }
}

impl crate::searchtools::summaries::ReadCompleted for SymbolLocationsResult {
    fn reports_complete(&self) -> bool {
        self.incomplete.is_empty()
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        self.incomplete.push(reason.into());
    }
}

impl crate::searchtools::summaries::ReadCompleted for SymbolAncestorsResult {
    fn reports_complete(&self) -> bool {
        self.incomplete.is_empty() && self.ancestors.iter().all(|ancestors| ancestors.complete)
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        // One top-level entry is the shape the tool already uses for a gap
        // that belongs to no single symbol.
        self.incomplete.push(reason.into());
    }
}

/// `truncated` is this tool's "the answer is partial" flag: it is also set by
/// the result limit, which only makes the check weaker, never a false panic.
impl crate::searchtools::summaries::ReadCompleted for SearchSymbolsResult {
    fn reports_complete(&self) -> bool {
        !self.truncated
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        let notice = crate::searchtools::summaries::read_incomplete_notice(Some(reason));
        self.truncated = true;
        self.note = Some(match self.note.take() {
            Some(note) => format!("{note} {notice}"),
            None => notice,
        });
    }
}

/// A rename that reports `ok` carries a complete edit set. A read gap
/// replaces it with a failure that carries no edits: a partial rename is the
/// worst false-complete answer.
impl crate::searchtools::summaries::ReadCompleted for RenameSymbolResult {
    fn reports_complete(&self) -> bool {
        self.status == "ok"
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        let query = self.query.clone();
        *self = rename_symbol_failure(
            query,
            "incomplete_analysis",
            crate::searchtools::summaries::read_incomplete_notice(Some(reason)),
        );
    }
}

/// A location whose file is in the analyzer-owned namespace. The result status
/// stays `not_found`: nothing in the namespace is workspace source.
fn analyzer_owned_path_diagnostic(
    item: &brokk_bifrost_analysis::path_utils::AnalyzerOwnedPathInput,
) -> DefinitionDiagnostic {
    DefinitionDiagnostic {
        claim: None,
        kind: "path_analyzer_owned".to_string(),
        message: format!(
            "`{}` is analyzer-owned ({}); it is not workspace source",
            item.input, item.class
        ),
    }
}

pub fn rename_symbol(analyzer: &dyn IAnalyzer, params: RenameSymbolParams) -> RenameSymbolResult {
    let _scope = profiling::scope("searchtools::rename_symbol");

    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    let file = match resolver.resolve_literal(params.path.trim()) {
        ResolvedFileInput::File(file) => file,
        ResolvedFileInput::Ambiguous(item) => {
            return rename_symbol_failure(
                params,
                "ambiguous_path",
                format!(
                    "`{}` is ambiguous; matches: {}",
                    item.input,
                    item.matches.join(", ")
                ),
            );
        }
        ResolvedFileInput::AnalyzerOwned(item) => {
            let diagnostic = analyzer_owned_path_diagnostic(&item);
            return rename_symbol_failure(params, "path_analyzer_owned", diagnostic.message);
        }
        ResolvedFileInput::NotFound(path) => {
            return rename_symbol_failure(
                params,
                "path_not_found",
                format!("`{path}` does not resolve to a workspace file"),
            );
        }
        ResolvedFileInput::Blocked { input, kind } => {
            return rename_symbol_failure(
                params,
                blocked_input_kind(kind),
                blocked_input_message(&input, kind),
            );
        }
    };

    let selection = match rename_selection_from_params(&params) {
        Ok(selection) => selection,
        Err(message) => return rename_symbol_failure(params, "invalid_location", message),
    };

    match crate::symbol_rename::rename_symbol(
        analyzer,
        analyzer.project(),
        file.clone(),
        selection,
        &params.new_name,
    ) {
        Ok(result) => render_rename_symbol_result(analyzer, params, result),
        Err(err) => {
            // Only a genuine location miss earns the retry advice. An
            // inconclusive definition status -- `cancelled`, `incomplete`,
            // `exceeded_budget`, `unavailable`, `ambiguous` -- now arrives as
            // itself from `symbol_rename::resolve_rename_target`, and telling
            // its caller to move to another identifier token would present
            // unproven absence as proven absence.
            let message = if matches!(err.kind, "invalid_location" | "not_found") {
                location_failure_message(
                    analyzer,
                    &file,
                    &params.path,
                    params.line,
                    params.column,
                    &err.message,
                    "move the location to an identifier token and retry rename_symbol; use get_definitions_by_location first if the target is uncertain.",
                )
                .unwrap_or(err.message)
            } else {
                err.message
            };
            rename_symbol_failure(params, err.kind, message)
        }
    }
}

pub(crate) fn rename_selection_from_params(
    params: &RenameSymbolParams,
) -> Result<brokk_bifrost_analysis::analyzer::rename::RenameSelection, String> {
    match (params.line, params.column) {
        (Some(line), Some(column)) => Ok(
            brokk_bifrost_analysis::analyzer::rename::RenameSelection::LineColumn { line, column },
        ),
        (Some(_), None) => Err("rename_symbol requires column when line is provided".to_string()),
        (None, Some(_)) => Err("rename_symbol requires line when column is provided".to_string()),
        _ => Err("rename_symbol requires line and column".to_string()),
    }
}

pub(crate) fn render_rename_symbol_result(
    analyzer: &dyn IAnalyzer,
    query: RenameSymbolParams,
    result: brokk_bifrost_analysis::analyzer::rename::RenameResult,
) -> RenameSymbolResult {
    let mut file_edits = Vec::new();
    for file_result in result.files {
        let source = match analyzer.project().read_source(&file_result.file) {
            Ok(source) => source,
            Err(err) => {
                return rename_symbol_failure(
                    query,
                    "read_failed",
                    format!(
                        "failed to read `{}` while rendering rename edits: {err}",
                        rel_path_string(&file_result.file)
                    ),
                );
            }
        };
        let line_starts = compute_line_starts(&source);
        let edits = file_result
            .edits
            .into_iter()
            .map(|edit| {
                let old_text = source
                    .get(edit.start_byte..edit.end_byte)
                    .unwrap_or_default()
                    .to_string();
                let (start_line, start_column) =
                    brokk_bifrost_core::text_utils::line_column_for_offset(
                        &source,
                        &line_starts,
                        edit.start_byte,
                    );
                let (end_line, end_column) = brokk_bifrost_core::text_utils::line_column_for_offset(
                    &source,
                    &line_starts,
                    edit.end_byte,
                );
                RenameTextEdit {
                    old_text,
                    start_line,
                    start_column,
                    end_line,
                    end_column,
                    new_text: edit.new_text,
                }
            })
            .collect();
        file_edits.push(RenameFileEdits {
            path: rel_path_string(&file_result.file),
            edits,
        });
    }

    let diagnostics = if language_for_target(&result.target) == Language::Python {
        vec![DefinitionDiagnostic {
            kind: "selected_environment_scope".into(),
            message: super::scan_usages::PYTHON_USAGE_SCOPE_NOTE.into(),
            claim: None,
        }]
    } else {
        Vec::new()
    };

    RenameSymbolResult {
        query,
        status: "ok".to_string(),
        target: Some(RenameSymbolTarget {
            symbol: result.target.fq_name().to_string(),
            kind: result.target.kind().display_lowercase().to_string(),
            path: rel_path_string(result.target.source()),
        }),
        old_name: Some(result.old_name),
        edits: file_edits,
        diagnostics,
    }
}

pub(crate) fn rename_symbol_failure(
    query: RenameSymbolParams,
    kind: &'static str,
    message: String,
) -> RenameSymbolResult {
    let mut diagnostics = vec![DefinitionDiagnostic {
        claim: None,
        kind: kind.to_string(),
        message,
    }];
    if kind == "incomplete_analysis"
        && Language::from_path(std::path::Path::new(&query.path)) == Language::Python
    {
        diagnostics.push(DefinitionDiagnostic {
            kind: "selected_environment_scope".into(),
            message: super::scan_usages::PYTHON_USAGE_SCOPE_NOTE.into(),
            claim: None,
        });
    }
    RenameSymbolResult {
        query,
        status: kind.to_string(),
        target: None,
        old_name: None,
        edits: Vec::new(),
        diagnostics,
    }
}

/// Re-attach the semantic-model evidence for a generated member that the
/// analyzer resolved to its own physical declaration.
///
/// Navigation for a generated member used to run through the overlay, which
/// carried the provenance with it. Once an analyzer resolves the member
/// itself -- Scala case-class `copy` maps to the case class since f54dd1f04 --
/// the physical candidate is the better navigation target, but it arrives
/// with no record of the rule that generated the member, so a consumer can no
/// longer tell that `copy` is generated or which rule produced it.
///
/// The match is deliberately narrow, because attributing a resolution to a
/// rule that did not produce it is worse than carrying no evidence.
///
/// Only records carrying a `rule_id` are considered, because those are the
/// generated ones; a pack declaration describing an existing symbol says
/// nothing about this resolution. The record must anchor to the very
/// declaration that was resolved, and be the only such record, so an overload
/// set or an ambiguous model leaves the candidate alone.
///
/// Crucially the candidate must not itself be a member of that name. That is
/// what separates this case from an authored member that legitimately wins:
/// when a user writes their own `getValue`, navigation lands on that method
/// and carries no generated provenance, because the resolved declaration *is*
/// the member. Re-attachment applies only where the analyzer redirected a
/// generated member to its owning declaration, as case-class `copy` resolves
/// to the case class itself.
fn attach_generated_member_provenance(
    overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    target: &str,
    definitions: &mut [DefinitionCandidate],
) {
    let member = target
        .rsplit(['.', '#', ':'])
        .find(|part| !part.is_empty())
        .unwrap_or(target);
    let suffix = format!(".{member}");
    // Keyed by language, not realm: sibling languages share a realm but the
    // overlay can report a language-specific gap, so each language keeps its
    // own completeness answer.
    let mut lookups = std::collections::HashMap::new();
    for candidate in definitions.iter_mut().filter(|candidate| {
        candidate.semantic_model.is_none()
            && candidate
                .fqn
                .as_deref()
                .is_some_and(|fqn| fqn != member && !fqn.ends_with(&suffix))
    }) {
        let language =
            brokk_bifrost_core::analyzer::model::Language::from_config_label(&candidate.language);
        let named = lookups.entry(language).or_insert_with(|| match language {
            Some(language) => overlay.symbols_named_in_family(
                member,
                language.config_label(),
                SemanticModelNamespace::Unknown,
            ),
            None => overlay.symbols_named(member),
        });
        if matches!(
            named.disposition,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(
                _
            )
        ) {
            continue;
        }
        let fqn = candidate
            .fqn
            .as_deref()
            .expect("eligible candidate has an FQN");
        let mut anchored = named.records.iter().filter(|record| {
            record.provenance.rule_id.is_some()
                && matches!(
                    &record.location,
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelLocation::Authored(anchor)
                        if anchor.symbol == fqn
                )
        });
        if let Some(record) = anchored.next()
            && anchored.next().is_none()
        {
            candidate.semantic_model = Some(record.provenance.clone());
        }
    }
}

/// Whether an incomplete binding stopped at an unexpanded attribute or derive.
///
/// A Rust attribute or derive generates members the index cannot see, so a
/// lookup that depends on one of them is incomplete rather than absent: the
/// analyzer keeps it open and names the generated surface in a
/// `GeneratedItemSurface` diagnostic (#5205), which is the only place that
/// diagnostic kind is minted.
///
/// That is exactly the case a reviewed model can answer, because its rule
/// declares the member the expansion produces. A generated getset getter is
/// the model's definition to give, so the overlay lookup below must still run
/// for this shape even though the analyzer reported the binding incomplete.
///
/// Every other terminal status keeps the existing gate. A cancelled or
/// budget-exceeded lookup examined nothing to match against, and an incomplete
/// binding with no generated surface to explain it already says, in its own
/// reasons, why nothing can resolve it.
fn stopped_at_generated_item_surface(
    outcome: &brokk_bifrost_analysis::analyzer::usages::get_definition::NavigationLookupOutcome,
) -> bool {
    matches!(
        outcome.status,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Incomplete
    ) && outcome
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == "GeneratedItemSurface")
}

pub(crate) fn render_definition_lookup(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    query: DefinitionReferenceQuery,
    file: &ProjectFile,
    outcome: brokk_bifrost_analysis::analyzer::usages::get_definition::NavigationLookupOutcome,
    operation: NavigationOperation,
    render_cache: &mut DefinitionCandidateRenderCache,
) -> DefinitionLookupResult {
    let model_language =
        brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(file.language())
            .semantic_pack_label();
    let _scope = profiling::scope("searchtools::render_definition_lookup");
    let terminal_incomplete = matches!(
        outcome.status,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Incomplete
            | brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Cancelled
            | brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Unavailable
            | brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::ExceededBudget(_)
    );
    let mut receiver_owner_doubt = None;
    // A generated item surface is the one terminal shape a reviewed model can
    // still answer, so the overlay lookup stays reachable for it; see
    // `stopped_at_generated_item_surface`.
    let overlay_lookup_allowed =
        !terminal_incomplete || stopped_at_generated_item_surface(&outcome);
    let mut status = if operation == NavigationOperation::Declaration
        && outcome.status
            == brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::NoDefinition
    {
        "no_declaration".to_string()
    } else {
        outcome.status.as_str().to_string()
    };
    let stopped_without_prefix = matches!(
        outcome.status,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::Cancelled
            | brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::ExceededBudget(_)
    );
    let mut definitions = {
        let _scope = profiling::scope("searchtools::render_definition_lookup.candidates");
        if stopped_without_prefix {
            Vec::new()
        } else {
            navigation_candidates_with_cache(analyzer, token, &outcome.targets, render_cache)
        }
    };
    let mut source_unavailable =
        !stopped_without_prefix && definitions.len() < outcome.targets.len();
    if !stopped_without_prefix {
        definitions.extend(
            outcome
                .modeled_definitions
                .iter()
                .map(|symbol| semantic_model_definition_candidate(analyzer, symbol)),
        );
    }
    if !stopped_without_prefix && let Some(definition) = outcome.lexical_definition.as_ref() {
        if let Some(candidate) = lexical_definition_candidate(analyzer, file, definition) {
            definitions.push(candidate);
        } else {
            source_unavailable = true;
        }
    }
    let reference_target = outcome.reference.as_ref().map(|site| site.text.clone());
    let imported_model_target = outcome
        .reference
        .as_ref()
        .and_then(|reference| explicit_import_model_target(analyzer, token, file, reference));
    let mut diagnostics: Vec<DefinitionDiagnostic> = outcome
        .diagnostics
        .into_iter()
        .map(|diagnostic| DefinitionDiagnostic {
            claim: diagnostic.claim,
            message: external_location_diagnostic_message(&diagnostic.kind, diagnostic.message),
            kind: diagnostic.kind,
        })
        .collect();
    if source_unavailable {
        diagnostics.push(DefinitionDiagnostic {
            claim: None,
            kind: "source_unavailable".to_string(),
            message: format!(
                "not all definition targets could be rendered: {:?}, lexical definition: {:?}",
                outcome.targets, outcome.lexical_definition
            ),
        });
    }
    if let Some(overlay) = analyzer.semantic_model_overlay_read().published() {
        if !definitions.is_empty()
            && let Some(target) = reference_target.as_deref()
        {
            attach_generated_member_provenance(&overlay, target, &mut definitions);
        }
        if definitions.is_empty() && overlay_lookup_allowed {
            if let Some(target) = reference_target.as_deref() {
                let member_name = target
                    .rsplit(['.', '#', ':'])
                    .find(|part| !part.is_empty())
                    .unwrap_or(target);
                // Receiver inference can materialize a file's complete
                // structural facts and recursively navigate the receiver. It
                // cannot produce a model match unless the overlay contains an
                // owned symbol with this member name, so consult the overlay's
                // indexed name postings before paying for that analysis. This
                // keeps cross-language ecosystems such as JVM eligible while
                // avoiding irrelevant work for names absent from every active
                // model (#2324).
                let same_leaf = overlay.symbols_named_in_family(
                    member_name,
                    model_language,
                    SemanticModelNamespace::Unknown,
                );
                let receiver_owner = same_leaf
                    .records
                    .iter()
                    .any(|record| record.owner_id.is_some())
                    .then(|| {
                        outcome
                            .reference
                            .as_ref()
                            .map(|reference| structured_receiver_owner(analyzer, file, reference))
                    })
                    .flatten();
                let receiver_owner = match receiver_owner {
                    Some(ReceiverOwner::Proven { id, fqn }) => Some((id, fqn)),
                    Some(ReceiverOwner::Doubtful(reason)) => {
                        receiver_owner_doubt = Some(reason);
                        None
                    }
                    Some(ReceiverOwner::Absent) | None => None,
                };
                // A doubtful receiver owner proves nothing, so it selects no
                // record by itself (#22216). The routes below are keyed on the
                // reference target, which resolvers rewrite to the identity
                // they bound (for example Go's canonical import path), so a
                // qualified target keeps them. A bare member name, or an
                // explicit import of that name, carries no binding for the
                // receiver and selects nothing under doubt.
                let doubtful_selection_blocked = receiver_owner_doubt.is_some()
                    && (target == member_name || imported_model_target.is_some());
                let jvm_reference = matches!(
                    language_for_file(file),
                    Language::Java | Language::Kotlin | Language::Scala
                );
                // Classify only when a lookup finds candidates. Both the ID
                // route and the post-filter binding check need the same facts.
                let bare_site = std::cell::LazyCell::new(|| {
                    raw_bare_call_site(
                        analyzer,
                        file,
                        outcome.reference.as_ref()?,
                        target != member_name,
                    )
                });
                let mut id_candidates = Vec::new();
                let mut matched = if doubtful_selection_blocked {
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayMatch {
                        records: Vec::new(),
                        disposition: brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty,
                    }
                } else {
                    let mut matched = receiver_owner
                        .as_ref()
                        .map(|(_, fqn)| overlay.members_named(fqn, member_name))
                        .filter(|matched| !matched.records.is_empty() || matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)))
                        .or_else(|| {
                            imported_model_target
                                .as_deref()
                                .map(|target| overlay.symbols_named_in_family(target, model_language, SemanticModelNamespace::Unknown))
                        })
                        .unwrap_or_else(|| {
                            let mut by_id = overlay.symbols_with_id_in_family(target, model_language);
                            // At a bare call keep IDs only for diagnostics
                            // before the name fallback (#22620). JVM files
                            // have no such fallback and keep ID precedence.
                            if !jvm_reference && !by_id.records.is_empty() && *bare_site != Some(false) {
                                id_candidates = std::mem::take(&mut by_id.records);
                                by_id = by_id.in_namespace(SemanticModelNamespace::Unknown);
                            }
                            by_id
                        });
                    // A visible explicit import names the binding. Its absence
                    // from the overlay must not select an unrelated declaration
                    // that merely shares the imported name (#3500).
                    if matched.records.is_empty() && !matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)) && imported_model_target.is_none() {
                        if jvm_reference {
                            // The JVM name index is discovery, not import evidence.
                            // Let the language's boundary ladder name the external
                            // identity before consulting its model records.
                            if let (_, Some(external_target)) =
                                brokk_bifrost_analysis::analyzer::usages::get_definition::trace::boundary_evidence(
                                    analyzer, file, target,
                                )
                            {
                                matched = overlay.symbols_named_in_family(&external_target, model_language, SemanticModelNamespace::Unknown);
                            }
                        } else {
                            matched = overlay.symbols_named_in_family(target, model_language, SemanticModelNamespace::Unknown);
                        }
                    }
                    if !jvm_reference && matched.records.is_empty() && target.contains("::") {
                        let dotted_target = target.replace("::", ".");
                        if language_for_file(file) == Language::Rust {
                            if let Some(symbol) =
                                rust_language_support("overlay_referenceable_symbol")
                                    .overlay_referenceable_symbol(Some(&overlay), &dotted_target)
                            {
                                matched.records.push(symbol);
                                matched.disposition = brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique;
                            }
                        } else {
                            // Ruby constant navigation shares this rendering arm,
                            // but Cargo crate-root visibility is Rust-specific.
                            matched = overlay.symbols_named_in_family(
                                &dotted_target,
                                model_language,
                                SemanticModelNamespace::Unknown,
                            );
                        }
                    }
                    if !jvm_reference && matched.records.is_empty() && target.contains('#') {
                        matched = overlay.symbols_named_in_family(
                            &target.replace('#', "."),
                            model_language,
                            SemanticModelNamespace::Unknown,
                        );
                    }
                    matched
                };
                // What the lookups found for the written name, before any filter.
                // On the JVM a posted leaf name alone is no evidence, because the
                // boundary ladder decides there.
                let mut candidates = if jvm_reference || same_leaf.records.is_empty() {
                    matched.records.clone()
                } else {
                    same_leaf.records
                };
                // The same declaration may appear in both indexes.
                id_candidates.retain(|record| !candidates.contains(record));
                candidates.extend(id_candidates);
                if language_for_file(file) == Language::Rust {
                    let rust = rust_language_support("is_generated_function");
                    matched
                        .records
                        .retain(|symbol| !rust.is_generated_function(symbol));
                    if !doubtful_selection_blocked
                        && let Some(reference) = outcome.reference.as_ref()
                    {
                        match rust.resolve_generated_functions(analyzer, &overlay, file, reference)
                        {
                            Ok(records) => matched.records.extend(records),
                            Err(error) => {
                                status = "incomplete".to_owned();
                                diagnostics.push(DefinitionDiagnostic {
                                    claim: None,
                                    kind: "rust_generated_route_unavailable".to_owned(),
                                    message: format!(
                                        "Rust generated declaration route failed: {error:?}"
                                    ),
                                });
                            }
                        }
                    }
                    matched.disposition = if matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)) {
                        matched.disposition
                    } else if matched.records.is_empty() {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty
                    } else if matched.records.len() == 1 && !matched.records[0].provenance.ambiguous
                    {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
                    } else {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict
                    };
                }
                if structured_reference_kind(analyzer, file, outcome.reference.as_ref())
                    == Some(NormalizedKind::FieldAccess)
                    && matched
                        .records
                        .iter()
                        .all(|record| record.language == "java")
                {
                    matched
                        .records
                        .retain(|record| !is_rule_generated_callable(record));
                    matched.disposition = if matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)) {
                        matched.disposition
                    } else if matched.records.is_empty() {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty
                    } else if matched.records.len() == 1 && !matched.records[0].provenance.ambiguous
                    {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
                    } else {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict
                    };
                }
                if let Some(arity) = outcome.reference.as_ref().and_then(|reference| {
                    structured_reference_call_arity(analyzer, file, reference)
                }) {
                    matched
                        .records
                        .retain(|record| model_record_accepts_call_arity(record, arity));
                    matched.disposition = if matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)) {
                        matched.disposition
                    } else if matched.records.is_empty() {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty
                    } else if matched.records.len() == 1 && !matched.records[0].provenance.ambiguous
                    {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
                    } else {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict
                    };
                }
                if matched
                    .records
                    .iter()
                    .all(|record| record.language == "ruby" && record.owner_id.is_some())
                {
                    let static_reference = target.contains('.') && !target.contains('#');
                    matched
                        .records
                        .retain(|record| record.is_static == static_reference);
                    matched.disposition = if matches!(matched.disposition, brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)) {
                        matched.disposition
                    } else if matched.records.is_empty() {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty
                    } else if matched.records.len() == 1 && !matched.records[0].provenance.ambiguous
                    {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
                    } else {
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict
                    };
                }
                // At a bare call the written name alone says nothing about which
                // record the call binds (#22346). The JVM boundary ladder can
                // name an implicit type without proving a callable (#23737).
                // Unless an import or a resolver rewrite names the binding,
                // this check decides, after all lookups and filters above: the
                // records stay only if the resolver claims one of them, as it
                // does for a language builtin. The claim ranks nothing, so other
                // records of that name keep the answer ambiguous. A site whose
                // structure cannot be read may be a bare call and accepts no
                // claim.
                if !candidates.is_empty() && imported_model_target.is_none() {
                    let bare = *bare_site;
                    let claimed = bare == Some(true)
                        && matched.records.iter().any(|record| {
                            diagnostics
                                .iter()
                                .filter_map(|diagnostic| diagnostic.claim.as_ref())
                                .filter(|claim| claim.kind == brokk_bifrost_analysis::analyzer::usages::get_definition::UnindexedClaimKind::ResolvedExternal)
                                .any(|claim| claim.subjects.contains(&record.qualified_name))
                        });
                    if bare != Some(false) && !claimed {
                        // The generated functions that are left come from the
                        // Rust route, which proves them on its own.
                        matched.records.retain(|record| {
                            language_for_file(file) == Language::Rust
                                && rust_language_support("is_generated_function")
                                    .is_generated_function(record)
                        });
                        // Settles the disposition; a failed read stays open.
                        matched = matched.in_namespace(SemanticModelNamespace::Unknown);
                        if matched.records.is_empty() {
                            // A status that already refuses an answer keeps its
                            // own cause. A closed negative does not survive:
                            // nothing proves that the name binds no candidate.
                            if matches!(
                                status.as_str(),
                                "resolved" | "no_definition" | "no_declaration" | "not_found"
                            ) {
                                status = "incomplete".to_owned();
                            }
                            let candidates: Vec<_> = candidates
                                .iter()
                                .map(|record| {
                                    format!(
                                        "{} (kind {:?}, owner {:?}, id {})",
                                        record.qualified_name,
                                        record.kind,
                                        record.owner_id,
                                        record.id
                                    )
                                })
                                .collect();
                            let site = match bare {
                                Some(_) => "bare call",
                                None => "unreadable call site",
                            };
                            diagnostics.push(DefinitionDiagnostic {
                                claim: None,
                                kind: "bare_call_binding_unproven".to_owned(),
                                message: format!(
                                    "{site} {member_name:?} has no proven binding to a model record; candidate records: {candidates:?}"
                                ),
                            });
                        }
                    }
                }
                let probe_exact = language_for_file(file) != Language::Rust
                    || matched.records.iter().all(|record| {
                        rust_language_support("model_navigation_candidate_is_exact")
                            .model_navigation_candidate_is_exact(analyzer, &overlay, record)
                    });
                match matched.disposition {
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique => {
                        definitions.push(semantic_model_definition_candidate(
                            analyzer,
                            &matched.records[0],
                        ));
                        status = if probe_exact { "resolved" } else { "incomplete" }.to_string();
                    }
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict => {
                        let overload_set = matched.records.first().is_some_and(|first| {
                            let mut callable_shapes = HashSet::default();
                            first.owner_id.is_some()
                                && matched.records.iter().all(|record| {
                                    record.owner_id == first.owner_id
                                        && record.name == first.name
                                        && record.qualified_name == first.qualified_name
                                        && record.kind == first.kind
                                        && record
                                            .callable_shape
                                            .as_ref()
                                            .is_some_and(|shape| callable_shapes.insert(shape))
                                })
                        });
                        if overload_set {
                            definitions.extend(matched.records.iter().map(|record| {
                                semantic_model_definition_candidate(analyzer, record)
                            }));
                            status = if probe_exact { "resolved" } else { "incomplete" }.to_string();
                        } else {
                            status = "ambiguous".to_string();
                            diagnostics.push(DefinitionDiagnostic {
            claim: None,
                                kind: "semantic_model_conflict".to_string(),
                                message: format!(
                                    "`{target}` matches conflicting active semantic-model declarations; no definition was selected"
                                ),
                            });
                        }
                    }
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty => {}
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_) => {
                        status = "incomplete".to_string();
                    }
                }
                // A complete negative must not stand while the proven
                // receiver's model record has this member or cannot rule it
                // out: the selection above is keyed by name and can miss a
                // member it should have found. Report it incomplete and
                // select nothing (#22235).
                if definitions.is_empty()
                    && !terminal_incomplete
                    && receiver_owner_doubt.is_none()
                    && matches!(
                        status.as_str(),
                        "no_definition" | "no_declaration" | "not_found"
                    )
                    && definition_result_completion(&status, &diagnostics).is_complete()
                    && let Some((Some(owner_id), _)) = receiver_owner.as_ref()
                {
                    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMemberTargetDisposition;
                    // Judge the owner's members in the domain the selection
                    // above admits for this call site: a member it filtered
                    // out (a generated callable under a Java field access, a
                    // generated signature that cannot take the call's
                    // argument count, a Ruby member of the other static-ness,
                    // a Rust generated function the generated route did not
                    // resolve) is no evidence against the negative.
                    let field_access =
                        structured_reference_kind(analyzer, file, outcome.reference.as_ref())
                            == Some(NormalizedKind::FieldAccess);
                    let arity = outcome.reference.as_ref().and_then(|reference| {
                        structured_reference_call_arity(analyzer, file, reference)
                    });
                    let static_reference = target.contains('.') && !target.contains('#');
                    let rust_reference = language_for_file(file) == Language::Rust;
                    let owner_members =
                        overlay.member_target_on_owner_matching(owner_id, member_name, |record| {
                            !(field_access
                                && record.language == "java"
                                && is_rule_generated_callable(record))
                                && arity.is_none_or(|arity| {
                                    model_record_accepts_call_arity(record, arity)
                                })
                                && !(record.language == "ruby"
                                    && record.owner_id.is_some()
                                    && record.is_static != static_reference)
                                && !(rust_reference
                                    && rust_language_support("is_generated_function")
                                        .is_generated_function(record))
                        });
                    if owner_members.disposition != SemanticModelMemberTargetDisposition::Absent {
                        let ids: Vec<_> = owner_members
                            .records
                            .iter()
                            .map(|record| &record.id)
                            .collect();
                        status = "incomplete".to_owned();
                        diagnostics.push(DefinitionDiagnostic {
                            claim: None,
                            kind: "receiver_owner_member_unselected".to_owned(),
                            message: format!("receiver owner {owner_id:?} member {member_name:?} was not selected; owner lookup: {:?}, candidates: {ids:?}", owner_members.disposition),
                        });
                    }
                }
                if !definitions.is_empty() {
                    receiver_owner_doubt = None;
                }
                if let Some(reason) = receiver_owner_doubt.as_ref() {
                    if status == "resolved"
                        || (definitions.is_empty()
                            && matches!(
                                status.as_str(),
                                "no_definition" | "no_declaration" | "not_found"
                            ))
                    {
                        status = "incomplete".to_string();
                    }
                    diagnostics.push(DefinitionDiagnostic {
                        claim: None,
                        kind: "receiver_owner_unknown".to_string(),
                        message: format!("receiver owner lookup was not conclusive: {reason}"),
                    });
                }
            }
        } else {
            for candidate in &mut definitions {
                let target = candidate.fqn.as_deref().unwrap_or(&candidate.name);
                let matched = overlay.symbols_named_in_family(
                    target,
                    model_language,
                    SemanticModelNamespace::Unknown,
                );
                if matched.disposition
                    == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
                    && matches!(
                        &matched.records[0].location,
                        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelLocation::Authored(anchor)
                            if candidate.fqn.as_deref() == Some(anchor.symbol.as_str())
                                && candidate.path == anchor.path
                                && candidate.start_line == anchor.range.start_line
                    )
                {
                    candidate.semantic_model = Some(matched.records[0].provenance.clone());
                }
            }
        }
    }
    if matches!(
        status.as_str(),
        "invalid_location" | "not_found" | "no_definition" | "no_declaration"
    ) {
        enrich_location_diagnostics(
            analyzer,
            file,
            &query.path,
            query.line,
            query.column,
            &mut diagnostics,
            match operation {
                NavigationOperation::Declaration => {
                    "the requested location did not resolve to a declaration"
                }
                NavigationOperation::Definition => {
                    "the requested location did not resolve to a definition"
                }
            },
            match operation {
                NavigationOperation::Declaration => {
                    "move the location to the intended reference token and retry get_declarations_by_location; use get_summaries on the file or search_symbols if the target is uncertain."
                }
                NavigationOperation::Definition => {
                    "move the location to the intended reference token and retry get_definitions_by_location; use get_summaries on the file or search_symbols if the target is uncertain."
                }
            },
        );
    }
    diagnostics.extend(unclosed_construct_diagnostic(&definitions));
    // A terminal outcome (incomplete, cancelled, exceeded_budget) is never
    // complete, even when a reviewed model answered a generated item surface
    // and `status` now says `resolved`; its own status names the reason.
    let completion = definition_result_completion(
        if terminal_incomplete {
            outcome.status.as_str()
        } else if receiver_owner_doubt.is_some() {
            "incomplete"
        } else {
            &status
        },
        &diagnostics,
    );
    DefinitionLookupResult {
        query,
        operation,
        status,
        completion,
        reference: outcome.reference.map(|site| DefinitionReferenceSite {
            path: site.path,
            target: site.text,
        }),
        definitions,
        diagnostics,
    }
}

/// A rule-generated method, function or constructor. A Java field access
/// cannot name one.
fn is_rule_generated_callable(
    record: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
) -> bool {
    record.provenance.rule_id.is_some()
        && matches!(
            record.kind,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Method
                | brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Function
                | brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Constructor
        )
}

/// Whether a call with `arity` arguments can name `record`. Only a
/// rule-generated record's structured signature is trusted to exclude it.
fn model_record_accepts_call_arity(
    record: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
    arity: usize,
) -> bool {
    record.provenance.rule_id.is_none()
        || record
            .structured_signature
            .as_ref()
            .is_none_or(|signature| {
                let required = signature
                    .parameters
                    .iter()
                    .filter(|parameter| !parameter.optional && !parameter.variadic)
                    .count();
                let has_variadic = signature
                    .parameters
                    .iter()
                    .any(|parameter| parameter.variadic);
                required <= arity && (has_variadic || arity <= signature.parameters.len())
            })
}

/// Whether the focused name is the callee of a bare call that its resolver left
/// as written: the site has no receiver or qualifier, it is not an
/// instance-creating application, and the reference text is no qualified
/// identity that the resolver put in place of the callee token.
///
/// Every input is structural: the smallest call node that names the focus, the
/// roles its adapter recorded, the grammar's refined call kind, and the
/// focus's own occurrence role. A call names its callee through grouping, so
/// `(modeled)()` and `(*modeled)()` are as bare as `modeled()`: where the call
/// node starts says nothing about the callee. Of the source text, only the
/// callee token itself is read.
///
/// The written site decides, not the resolver's rewritten reference text and
/// not ReceiverOwner::Absent, which also covers a receiver whose own lookup was
/// a complete no_definition and an object creation's self-reference.
///
/// `has_separator` states whether the reference text holds a path separator. A
/// text with one is a rewritten identity unless the callee token itself reads
/// so, as Rust `r#fetch` does.
///
/// `None` means that the file's structural facts could not be read, so the
/// site may be a bare call or not.
fn raw_bare_call_site(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    reference: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    has_separator: bool,
) -> Option<bool> {
    let focus = (reference.focus_start_byte, reference.focus_end_byte);
    // The site range covers a written qualifier; the focus is the name alone.
    if (reference.range.start_byte, reference.range.end_byte) != focus {
        return Some(false);
    }
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find_map(|provider| provider.structural_facts(file))?;
    // The callee token can be longer than the focus: a C# `@fetch` or a C++
    // `operator+` focuses the identifier characters alone.
    let Some((node_id, node, name)) = (0u32..)
        .zip(facts.nodes())
        .filter(|(_, node)| node.kind.satisfies(NormalizedKind::Call))
        .filter_map(|(id, node)| Some((id, node, node.name?)))
        .filter(|(_, _, name)| name.start_byte <= focus.0 && focus.1 <= name.end_byte)
        .min_by_key(|(_, node, _)| node.range.end_byte - node.range.start_byte)
    else {
        return Some(false);
    };
    if has_separator && name.text(facts.source()) != reference.text {
        return Some(false);
    }
    // The grammar's refined call kind decides what the application is. Only a
    // plain function application is bare; a method, an instance-creating
    // application, an extractor, an infix or operator application and a method
    // value are not. An adapter that refines nothing keeps the role evidence.
    if node
        .call_site
        .as_ref()
        .and_then(|site| site.call_kind)
        .is_some_and(|kind| {
            kind != brokk_bifrost_core::analyzer::structural::callable::CallKind::Function
        })
    {
        return Some(false);
    }
    if facts.roles(node_id).iter().any(|target| {
        matches!(
            target.role,
            Role::Receiver | Role::Object | Role::Module | Role::Field
        )
    }) {
        return Some(false);
    }
    // PHP refines no call kind for `new C()`, but its adapter classifies the
    // written name as a type operand and nothing else. A Go callee that syntax
    // cannot tell from a conversion also keeps its value reading, so it stays a
    // bare call.
    let only_type_operand = (0u32..).zip(facts.nodes()).any(|(id, node)| {
        (node.range.start_byte, node.range.end_byte) == (name.start_byte, name.end_byte)
            && facts.occurrence_roles(id)
                == [brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole::TypeOperand]
    });
    Some(!only_type_operand)
}

enum ReceiverOwner {
    Proven { id: Option<String>, fqn: String },
    Absent,
    Doubtful(String),
}

fn structured_receiver_owner(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    reference: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
) -> ReceiverOwner {
    let focus = reference.focus_start_byte;
    let receiver = analyzer
        .structural_fact_providers()
        .into_iter()
        .find_map(|provider| {
            let facts = provider.structural_facts(file)?;
            facts
                .nodes()
                .iter()
                .enumerate()
                .filter(|(_, node)| {
                    (node.kind.satisfies(NormalizedKind::Call)
                        || node.kind == NormalizedKind::FieldAccess)
                        && node.range.start_byte <= focus
                        && focus < node.range.end_byte
                })
                .min_by_key(|(_, node)| node.range.end_byte - node.range.start_byte)
                .and_then(|(index, node)| {
                    let node_id = u32::try_from(index).ok()?;
                    let names_reference = node
                        .name
                        .is_some_and(|span| span.start_byte <= focus && focus < span.end_byte)
                        || facts.roles(node_id).iter().any(|target| {
                            target.role == Role::Kwarg
                                && target.keyword.is_some_and(|span| {
                                    span.start_byte <= focus && focus < span.end_byte
                                })
                        });
                    if !names_reference {
                        return None;
                    }
                    // A producer that refines a call with a receiver role to
                    // function-call syntax (a Rust scoped path such as
                    // `CookieJar::new()`) records the path qualifier there,
                    // not a value. The reference names its own qualifier, so
                    // there is no receiver whose type picks the owner.
                    if node.call_site.as_ref().and_then(|site| site.call_kind)
                        == Some(
                            brokk_bifrost_core::analyzer::structural::callable::CallKind::Function,
                        )
                    {
                        return None;
                    }
                    let role = if node.construct.as_deref() == Some("java_object_creation") {
                        Role::Callee
                    } else if node.kind.satisfies(NormalizedKind::Call) {
                        Role::Receiver
                    } else {
                        Role::Object
                    };
                    let receiver_span = facts.role_targets(node_id, role).next()?.span;
                    let receiver_is_reference =
                        receiver_span.start_byte <= focus && focus < receiver_span.end_byte;
                    Some((
                        facts.line_column_of_byte(receiver_span.start_byte),
                        receiver_is_reference,
                    ))
                })
        });
    let Some(((line, column), receiver_is_reference)) = receiver else {
        return ReceiverOwner::Absent;
    };
    let (result, owners) = get_type_by_location_with_owners(
        analyzer,
        GetTypeParams {
            references: vec![TypeReferenceQuery {
                path: file.rel_path().to_string_lossy().replace('\\', "/"),
                line: Some(line),
                column: Some(column),
            }],
        },
    );
    let [result] = result.results.as_slice() else {
        return ReceiverOwner::Doubtful(
            "type lookup returned an unexpected result count".to_string(),
        );
    };
    // A failed read behind the type lookup leaves the type unproven as a
    // model record, so the owner gets no model ID and the owner-member veto
    // does not run. Member selection by FQN is unaffected.
    let type_read_gap = result
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == ANALYSIS_INCOMPLETE_DIAGNOSTIC);
    // A declaration without a model ID can only veto a negative via a
    // unique, top-level record in the same owner domain (#22418).
    let bridge = |definition: &DefinitionCandidate| {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            SemanticModelOverlayDisposition, SemanticModelSymbolKind,
        };

        let module = match definition.kind.as_str() {
            "module" => true,
            "type" | "class" | "struct" | "interface" | "enum" | "trait" => false,
            _ => return None,
        };
        let fqn = definition.fqn.as_deref()?;
        let dialect =
            brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(file.language());
        if !dialect.accepts_semantic_pack_language(&definition.language) {
            return None;
        }
        let overlay = analyzer.semantic_model_overlay_read().published()?;
        let matched = overlay.symbols_named_in_family(
            fqn,
            dialect.semantic_pack_label(),
            SemanticModelNamespace::TypeOrModule,
        );
        if matches!(
            matched.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        // A closed name bucket can include unrelated qualified names. Judge
        // uniqueness only after narrowing to the declaration's domain.
        let mut records = matched.records.iter().filter(|record| {
            record.owner_id.is_none()
                && record.qualified_name == fqn
                && (record.kind == SemanticModelSymbolKind::Module) == module
        });
        let record = records.next()?;
        (records.next().is_none() && !record.provenance.ambiguous).then(|| record.id.clone())
    };
    if result.status == "resolved"
        && let [candidate] = result.types.as_slice()
    {
        // Prefer the declaration identity to the written spelling, which may
        // contain an indirection such as `&Record`.
        let fqn = if let [definition] = candidate.definitions.as_slice()
            && let Some(fqn) = definition.fqn.as_ref()
        {
            fqn
        } else {
            &candidate.fqn
        };
        let id = if type_read_gap {
            None
        } else {
            match (
                owners.into_iter().next().flatten(),
                candidate.definitions.as_slice(),
            ) {
                (Some(TypeOwner::Model(id)), _) => Some(id),
                (Some(TypeOwner::SingleDeclaration), [definition]) => bridge(definition),
                _ => None,
            }
        };
        return ReceiverOwner::Proven {
            id,
            fqn: fqn.clone(),
        };
    }
    if !result.types.is_empty()
        || !matches!(
            result.status.as_str(),
            "no_type" | "unsupported_language" | "not_found" | "invalid_location"
        )
    {
        let candidates: Vec<_> = result
            .types
            .iter()
            .map(|candidate| &candidate.fqn)
            .collect();
        return ReceiverOwner::Doubtful(format!(
            "type status {}, candidates {:?}",
            result.status, candidates
        ));
    }
    // An object creation's owner is its own constructor type, so the receiver
    // span is the reference being rendered. A definition lookup there is the
    // lookup in progress and would re-enter this function without end.
    if receiver_is_reference {
        return ReceiverOwner::Absent;
    }
    let definition = get_definitions_by_location(
        analyzer,
        GetDefinitionParams {
            references: vec![DefinitionReferenceQuery {
                path: file.rel_path().to_string_lossy().replace('\\', "/"),
                line: Some(line),
                column: Some(column),
            }],
        },
    );
    let [result] = definition.results.as_slice() else {
        return ReceiverOwner::Doubtful(
            "definition lookup returned an unexpected result count".to_string(),
        );
    };
    if result.completion.is_complete() {
        if result.status == "resolved"
            && let [candidate] = result.definitions.as_slice()
            && let Some(fqn) = candidate.fqn.as_ref()
        {
            return ReceiverOwner::Proven {
                id: if type_read_gap {
                    None
                } else {
                    bridge(candidate)
                },
                fqn: fqn.clone(),
            };
        }
        if result.status == "no_definition" && result.definitions.is_empty() {
            return ReceiverOwner::Absent;
        }
    }
    let candidates: Vec<_> = result
        .definitions
        .iter()
        .map(|candidate| candidate.fqn.as_deref().unwrap_or(&candidate.name))
        .collect();
    ReceiverOwner::Doubtful(format!(
        "definition status {}, candidates {:?}, complete: {}",
        result.status,
        candidates,
        result.completion.is_complete()
    ))
}

/// One row of an observed navigation pass: the public result and the resolved
/// focus token, both from one resolution.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct ObservedDefinition {
    pub result: DefinitionLookupResult,
    /// The workspace path and byte range of the focus token the resolver
    /// chose. `None` for a row that never reached the resolver.
    pub focus: Option<(String, usize, usize)>,
}

/// One record per public result row, from a single production navigation pass.
/// Refused and unresolved rows have no focus. After the shared refusal check,
/// this repeats `get_navigation_by_location_prepared` from `let resolver` on.
/// A test entry point: no answer reads it yet (#22235).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn observe_definition_pass(
    analyzer: &dyn IAnalyzer,
    params: GetDefinitionParams,
) -> Vec<ObservedDefinition> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    if let Some(refused) = refuse_navigation_request(
        analyzer,
        token,
        &params,
        NavigationOperation::Definition,
        None,
    ) {
        return refused
            .into_iter()
            .map(|result| ObservedDefinition {
                result,
                focus: None,
            })
            .collect();
    }
    let rows = params.references.len();
    let mut observed: Vec<Option<Option<(String, usize, usize)>>> =
        (0..rows).map(|_| None).collect();
    let results = get_navigation_by_location_observed(
        analyzer,
        token,
        WorkspaceFileResolver::for_analyzer(analyzer),
        params,
        NavigationOperation::Definition,
        None,
        &mut |index, _file, outcome, _gap| {
            let focus = outcome.reference.as_ref().map(|reference| {
                (
                    reference.path.clone(),
                    reference.focus_start_byte,
                    reference.focus_end_byte,
                )
            });
            assert!(
                observed[index].replace(focus).is_none(),
                "row {index} was observed twice"
            );
        },
    );
    assert_eq!(results.len(), rows, "one public result per reference");
    results
        .into_iter()
        .zip(observed)
        .map(|(result, observed)| ObservedDefinition {
            result,
            focus: observed.flatten(),
        })
        .collect()
}

fn structured_reference_call_arity(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    reference: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
) -> Option<usize> {
    let reference_range = &reference.range;
    analyzer
        .structural_fact_providers()
        .into_iter()
        .find_map(|provider| {
            let facts = provider.structural_facts(file)?;
            facts
                .nodes()
                .iter()
                .enumerate()
                .filter(|(_, node)| {
                    node.kind.satisfies(NormalizedKind::Call)
                        && node.name.is_some_and(|name| {
                            name.start_byte < reference_range.end_byte
                                && reference_range.start_byte < name.end_byte
                        })
                        && node.range.start_byte < reference_range.end_byte
                        && reference_range.start_byte < node.range.end_byte
                })
                .min_by_key(|(_, node)| node.range.end_byte - node.range.start_byte)
                .and_then(|(index, node)| {
                    if node.construct.as_deref() == Some("java_method_reference") {
                        return None;
                    }
                    let node_id = u32::try_from(index).ok()?;
                    node.name.is_some().then(|| {
                        facts
                            .roles(node_id)
                            .iter()
                            .filter(|target| matches!(target.role, Role::Arg | Role::Kwarg))
                            .count()
                    })
                })
        })
}

fn structured_reference_kind(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    reference: Option<&brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite>,
) -> Option<NormalizedKind> {
    let reference = reference?;
    let reference_range = &reference.range;
    analyzer
        .structural_fact_providers()
        .into_iter()
        .find_map(|provider| {
            let facts = provider.structural_facts(file)?;
            facts
                .nodes()
                .iter()
                .filter(|node| {
                    (node.kind.satisfies(NormalizedKind::Call)
                        || node.kind == NormalizedKind::FieldAccess)
                        && node.name.is_some_and(|name| {
                            name.start_byte < reference_range.end_byte
                                && reference_range.start_byte < name.end_byte
                        })
                        && node.range.start_byte < reference_range.end_byte
                        && reference_range.start_byte < node.range.end_byte
                })
                .min_by_key(|node| {
                    let named_call =
                        node.kind.satisfies(NormalizedKind::Call) && node.name.is_some();
                    (!named_call, node.range.end_byte - node.range.start_byte)
                })
                .map(|node| node.kind)
        })
}

fn explicit_import_model_target(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    reference: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
) -> Option<String> {
    brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(
        language_for_file(file),
        "explicit_import_model_target",
    )?
    .explicit_import_model_target(analyzer, token, file, reference)
}

pub(crate) fn render_type_lookup(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    query: TypeReferenceQuery,
    file: &ProjectFile,
    outcome: brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome,
    render_cache: &mut DefinitionCandidateRenderCache,
) -> TypeLookupResult {
    let status = outcome.status.as_str().to_string();
    let mut diagnostics: Vec<DefinitionDiagnostic> = outcome
        .diagnostics
        .into_iter()
        .map(|diagnostic| DefinitionDiagnostic {
            claim: None,
            message: external_location_diagnostic_message(&diagnostic.kind, diagnostic.message),
            kind: diagnostic.kind,
        })
        .collect();
    if matches!(
        status.as_str(),
        "invalid_location" | "not_found" | "no_type"
    ) {
        enrich_location_diagnostics(
            analyzer,
            file,
            &query.path,
            query.line,
            query.column,
            &mut diagnostics,
            "the requested location did not resolve to a type",
            "move the location to the intended reference token and retry get_type_by_location; use get_definitions_by_location or get_summaries if the target is uncertain.",
        );
    }
    TypeLookupResult {
        query,
        status,
        reference: outcome.reference.map(|site| DefinitionReferenceSite {
            path: site.path,
            target: site.text,
        }),
        types: outcome
            .types
            .iter()
            .map(|item| type_lookup_candidate(analyzer, token, item, render_cache))
            .collect(),
        diagnostics,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn enrich_location_diagnostics(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    path: &str,
    line: Option<usize>,
    column: Option<usize>,
    diagnostics: &mut Vec<DefinitionDiagnostic>,
    fallback_reason: &str,
    recovery: &str,
) {
    let reason = diagnostics
        .first()
        .map(|diagnostic| diagnostic.message.as_str())
        .unwrap_or(fallback_reason);
    let Some(message) =
        location_failure_message(analyzer, file, path, line, column, reason, recovery)
    else {
        return;
    };
    if let Some(diagnostic) = diagnostics.first_mut() {
        diagnostic.message = message;
    } else {
        diagnostics.push(DefinitionDiagnostic {
            claim: None,
            kind: "location_context".to_string(),
            message,
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn location_failure_message(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    path: &str,
    line: Option<usize>,
    column: Option<usize>,
    reason: &str,
    recovery: &str,
) -> Option<String> {
    let line = line?;
    let source = analyzer.project().read_source(file).ok()?;
    Some(render_location_diagnostic(
        &source, path, line, column, reason, recovery,
    ))
}

pub(crate) fn type_lookup_candidate(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    item: &brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupType,
    render_cache: &mut DefinitionCandidateRenderCache,
) -> TypeLookupCandidate {
    let definitions =
        definition_candidates_with_cache(analyzer, token, &item.definitions, render_cache);
    let primary = definitions.first();
    TypeLookupCandidate {
        fqn: item.fqn.clone(),
        kind: primary.map(|candidate| candidate.kind.clone()),
        language: primary.map(|candidate| candidate.language.clone()),
        definitions,
    }
}

pub fn get_symbol_ancestors(
    analyzer: &dyn IAnalyzer,
    params: SymbolLookupParams,
) -> SymbolAncestorsResult {
    if let Err(message) = crate::result_incomplete::ensure_resolution(analyzer, None) {
        return SymbolAncestorsResult {
            incomplete: vec![crate::result_incomplete::ToolResultIncomplete {
                reason: crate::result_incomplete::ToolResultIncompleteReason::AnalysisFailure,
                detail: Some(message),
            }],
            ancestors: Vec::new(),
            not_found: Vec::new(),
            ambiguous: Vec::new(),
        };
    }
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        let mut ancestors = Vec::new();
        let mut not_found = Vec::new();
        for symbol in params
            .symbols
            .into_iter()
            .filter(|symbol| !symbol.trim().is_empty())
        {
            if let Some(model) = model_symbol_ancestors(analyzer, &symbol) {
                ancestors.push(model);
            } else {
                not_found.push(not_found_input(
                    symbol,
                    Some(
                        "no analyzer in this workspace supports ancestor (type hierarchy) queries for this symbol's language"
                            .to_string(),
                    ),
                ));
            }
        }
        return finish_symbol_ancestors(
            &scope,
            SymbolAncestorsResult {
                incomplete: Vec::new(),
                ancestors,
                not_found,
                ambiguous: Vec::new(),
            },
        );
    };

    let mut ancestors = Vec::new();
    let mut not_found = Vec::new();
    let mut ambiguous = Vec::new();

    for symbol in params
        .symbols
        .into_iter()
        .filter(|symbol| !symbol.trim().is_empty())
    {
        match resolve_selectable_definitions(analyzer, token, &symbol, resolve_codeunit_fuzzy)
            .answer(analyzer)
        {
            SelectableDefinitionResolution::Resolved(code_units) => {
                let mut resolved = Vec::new();
                let mut rejected_kind = None;
                for code_unit in code_units {
                    if !is_ancestor_target(&code_unit) {
                        rejected_kind.get_or_insert(code_unit_kind_name(code_unit.kind()));
                        continue;
                    }
                    let answer = provider.get_ancestors(&code_unit);
                    let mut ancestor_names = answer
                        .edges
                        .iter()
                        .map(|ancestor| display_symbol_for_target(analyzer, ancestor))
                        .collect::<Vec<_>>();
                    let mut incomplete_reasons = answer
                        .open
                        .iter()
                        .map(|reason| reason.description())
                        .collect::<Vec<_>>();
                    append_active_universal_root(
                        analyzer,
                        &code_unit,
                        &mut ancestor_names,
                        &mut incomplete_reasons,
                    );
                    resolved.push(SymbolAncestors {
                        symbol: display_symbol_for_target(analyzer, &code_unit),
                        ancestors: ancestor_names,
                        complete: answer.is_complete() && incomplete_reasons.is_empty(),
                        incomplete_reasons,
                        alternatives: answer
                            .ambiguous
                            .iter()
                            .map(|group| {
                                group
                                    .iter()
                                    .map(|unit| display_symbol_for_target(analyzer, unit))
                                    .collect()
                            })
                            .collect(),
                    });
                }
                if resolved.is_empty() {
                    if let Some(model) = model_symbol_ancestors(analyzer, &symbol) {
                        ancestors.push(model);
                        continue;
                    }
                    let note = rejected_kind.map(|kind| {
                        format!(
                            "resolves to a {kind}; get_symbol_ancestors only accepts class/module/type symbols"
                        )
                    });
                    not_found.push(not_found_input(symbol, note));
                } else {
                    ancestors.extend(resolved);
                }
            }
            SelectableDefinitionResolution::Ambiguous(item) => {
                if let Some(model) = model_symbol_ancestors(analyzer, &symbol) {
                    ancestors.push(model);
                } else {
                    ambiguous.push(item);
                }
            }
            SelectableDefinitionResolution::NotFound(target) => {
                if let Some(model) = model_symbol_ancestors(analyzer, &target.input) {
                    ancestors.push(model);
                    continue;
                }
                if path_like_symbol_guidance(
                    &target.input,
                    PathLikeSymbolGuidanceContext::SymbolLookup,
                )
                .is_some()
                {
                    not_found.push(path_like_symbol_not_found_input(
                        target.input,
                        PathLikeSymbolGuidanceContext::SymbolLookup,
                    ));
                } else {
                    not_found.push(target);
                }
            }
        }
    }

    finish_symbol_ancestors(
        &scope,
        SymbolAncestorsResult {
            incomplete: Vec::new(),
            ancestors,
            not_found,
            ambiguous,
        },
    )
}

fn finish_symbol_ancestors(
    scope: &AnalyzerQueryScope<'_>,
    mut result: SymbolAncestorsResult,
) -> SymbolAncestorsResult {
    result.incomplete = crate::result_incomplete::query_read_incomplete(scope);
    if !result.incomplete.is_empty() {
        for ancestor in &mut result.ancestors {
            ancestor.complete = false;
            ancestor.incomplete_reasons.push(format!(
                "structured evidence incomplete: {:?}",
                result.incomplete
            ));
        }
    }
    result
}

fn append_active_universal_root(
    analyzer: &dyn IAnalyzer,
    code_unit: &CodeUnit,
    ancestors: &mut Vec<String>,
    incomplete_reasons: &mut Vec<String>,
) {
    let Some(language) = code_unit
        .source()
        .rel_path()
        .extension()
        .and_then(|extension| extension.to_str())
        .and_then(|extension| match extension {
            "java" => Some("java"),
            "scala" => Some("scala"),
            _ => None,
        })
    else {
        return;
    };
    if language == "java"
        && matches!(
            analyzer.declaration_syntax_kind(code_unit),
            Some("interface_declaration" | "annotation_type_declaration")
        )
    {
        return;
    }
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return;
    };
    let root = overlay.universal_root_for_language(language);
    if let brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(
        open,
    ) = root.disposition
    {
        incomplete_reasons.push(if open.is_cancellation() {
            "cancelled".to_owned()
        } else {
            format!("hierarchy_open: {}", open.reason)
        });
    }
    if root.disposition
        != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
    {
        return;
    }
    let root_name = &root.records[0].qualified_name;
    if code_unit.fq_name() != *root_name && !ancestors.contains(root_name) {
        ancestors.push(root_name.clone());
    }
}

fn model_symbol_ancestors(analyzer: &dyn IAnalyzer, target: &str) -> Option<SymbolAncestors> {
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let matched = overlay.symbols_named(target);
    let open = match matched.disposition {
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(
            open,
        ) => Some(open),
        _ => None,
    };
    let model_targets = matched
        .records
        .iter()
        .filter(|&symbol| symbol.qualified_name == target && is_model_ancestor_target(symbol))
        .cloned();
    let mut found = false;
    let mut names = Vec::new();
    let mut alternatives = Vec::new();
    let mut incomplete_reasons = Vec::new();
    for model_symbol in model_targets {
        found = true;
        if model_symbol.provenance.ambiguous {
            incomplete_reasons.push(format!(
                "hierarchy_ambiguous: {}",
                model_symbol.qualified_name
            ));
        }
        let model_ancestors = overlay.ancestry_answer(&model_symbol);
        alternatives.extend(model_ancestors.alternatives.into_iter().map(|group| {
            group
                .into_iter()
                .map(|record| record.qualified_name.clone())
                .collect()
        }));
        incomplete_reasons.extend(
            model_ancestors
                .missing
                .into_iter()
                .map(|name| format!("unread_ancestor: {name}")),
        );
        names.extend(
            model_ancestors
                .records
                .into_iter()
                .map(|ancestor| ancestor.qualified_name.clone()),
        );
    }
    if !found {
        return None;
    }
    // Possible targets of an open lookup cannot certify a complete hierarchy.
    if let Some(open) = open {
        incomplete_reasons.push(if open.is_cancellation() {
            "cancelled".to_owned()
        } else {
            format!("hierarchy_open: {}", open.reason)
        });
    }
    names.sort();
    names.dedup();
    Some(SymbolAncestors {
        symbol: target.to_string(),
        ancestors: names,
        complete: incomplete_reasons.is_empty() && alternatives.is_empty(),
        incomplete_reasons,
        alternatives,
    })
}

fn is_model_ancestor_target(
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbolKind;
    matches!(
        symbol.kind,
        SemanticModelSymbolKind::Class
            | SemanticModelSymbolKind::Interface
            | SemanticModelSymbolKind::Trait
            | SemanticModelSymbolKind::Struct
            | SemanticModelSymbolKind::Enum
            | SemanticModelSymbolKind::Record
            | SemanticModelSymbolKind::Module
            | SemanticModelSymbolKind::TypeAlias
    )
}

pub(crate) fn rank_search_symbol_candidates(
    analyzer: &dyn IAnalyzer,
    patterns: &[String],
    code_units: Vec<(CodeUnit, Range, bool, bool)>,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> (Vec<RankedSearchCandidate>, bool) {
    let mut folder = SimpleCaseFolder::default();
    let queries: Vec<_> = patterns
        .iter()
        .map(|p| SearchQuery::new(p, &mut folder))
        .collect();
    let mut ranked = Vec::new();
    let mut complete = true;
    for (code_unit, primary_range, is_test, is_type_alias) in code_units {
        if cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            complete = false;
            break;
        }
        // The range arrives already selected by the filter above: for a C++
        // callable it is the structured definition-preferred range (#3183,
        // #3185), so no further classification happens here.
        ranked.push(RankedSearchCandidate {
            line: primary_range.start_line,
            score: score_search_symbol_candidate(
                analyzer,
                patterns,
                &queries,
                &code_unit,
                is_test,
                &mut folder,
            ),
            code_unit,
            primary_range,
            is_type_alias,
        });
    }
    ranked.sort_by(compare_ranked_search_candidates);
    (ranked, complete)
}

fn score_search_symbol_candidate(
    analyzer: &dyn IAnalyzer,
    patterns: &[String],
    queries: &[SearchQuery],
    code_unit: &CodeUnit,
    is_test: bool,
    folder: &mut SimpleCaseFolder,
) -> SymbolCandidateScore {
    let mut best_match = SymbolMatchScore {
        tier: 0,
        exact_patterns: 0,
    };
    let names = SearchNames::new(code_unit, folder);
    let mut components = SearchComponents::default();
    for query in queries {
        let match_score = score_symbol_match(query, &names, &mut components, code_unit, folder);
        if match_score > best_match {
            best_match = match_score;
        }
    }

    SymbolCandidateScore {
        match_score: best_match,
        path_tier: search_symbol_path_tier(patterns, code_unit.source()),
        implementation_tier: search_symbol_implementation_tier(analyzer, code_unit),
        source_quality_tier: search_symbol_source_quality_tier(code_unit.source(), is_test),
        synthetic_tier: u8::from(!code_unit.is_synthetic()),
    }
}

/// Maps each character to one representative of its Unicode simple case
/// folding class, the rule the regex candidate matcher uses for
/// case-insensitive search, so `\u{3a3}`, `\u{3c3}` and `\u{3c2}` fold alike.
/// ASCII folds to lowercase. Non-ASCII folds are cached per instance, so keep
/// one instance per request.
#[derive(Default)]
pub(crate) struct SimpleCaseFolder {
    cache: HashMap<char, char>,
}

impl SimpleCaseFolder {
    pub(crate) fn fold(&mut self, text: &str) -> String {
        text.chars().map(|ch| self.fold_char(ch)).collect()
    }

    pub(crate) fn fold_char(&mut self, ch: char) -> char {
        if ch.is_ascii() {
            return ch.to_ascii_lowercase();
        }
        *self.cache.entry(ch).or_insert_with(|| {
            use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange};
            let mut class = ClassUnicode::new([ClassUnicodeRange::new(ch, ch)]);
            class.case_fold_simple();
            class
                .iter()
                .next()
                .expect("nonempty fold class")
                .start()
                .to_ascii_lowercase()
        })
    }
}

struct SearchQuery {
    raw: String,
    kind: SearchPatternKind,
    folded: String,
    qualified: String,
}

impl SearchQuery {
    fn new(pattern: &str, folder: &mut SimpleCaseFolder) -> Self {
        let raw = pattern.trim();
        let folded = folder.fold(raw);
        let prefix_len = raw.len() - strip_global_qualifier(raw).len();
        let qualified = normalize_symbol_name_for_search(&folded[prefix_len..]);
        Self {
            raw: raw.to_string(),
            kind: classify_search_pattern(raw),
            folded,
            qualified,
        }
    }
}

struct SearchNames {
    identifier: String,
    short: String,
    fq: String,
    normalized_short: String,
    normalized_fq: String,
}

impl SearchNames {
    fn new(unit: &CodeUnit, folder: &mut SimpleCaseFolder) -> Self {
        let identifier = folder.fold(unit.identifier());
        let short_raw = unit.short_name();
        let fq_raw = unit.fq_name();
        let short = folder.fold(short_raw);
        let fq = folder.fold(&fq_raw);
        let normalized_short = normalize_symbol_name_for_search(&short);
        let normalized_fq = normalize_symbol_name_for_search(&fq);
        Self {
            identifier,
            short,
            fq,
            normalized_short,
            normalized_fq,
        }
    }
}

/// Folded name components, built on first use: only literal identifier
/// queries that miss the whole-name tiers read them.
#[derive(Default)]
struct SearchComponents(Option<Vec<String>>);

impl SearchComponents {
    fn get(&mut self, unit: &CodeUnit, folder: &mut SimpleCaseFolder) -> &[String] {
        self.0.get_or_insert_with(|| {
            let fq_raw = unit.fq_name();
            [unit.short_name(), fq_raw.as_str()]
                .into_iter()
                .flat_map(symbol_components)
                .map(|component| folder.fold(component))
                .collect()
        })
    }
}

fn score_symbol_match(
    pattern: &SearchQuery,
    names: &SearchNames,
    components: &mut SearchComponents,
    unit: &CodeUnit,
    folder: &mut SimpleCaseFolder,
) -> SymbolMatchScore {
    let normalized = pattern.raw.as_str();
    if normalized.is_empty() {
        return SymbolMatchScore {
            tier: 0,
            exact_patterns: 0,
        };
    }
    let pattern_kind = pattern.kind;
    let query = &pattern.folded;
    let qualified_query = &pattern.qualified;
    let identifier = &names.identifier;
    let short_name = &names.short;
    let fq_name = &names.fq;
    let normalized_short = &names.normalized_short;
    let normalized_fq = &names.normalized_fq;
    let tier = match pattern_kind {
        SearchPatternKind::LiteralIdentifier => {
            if query == identifier {
                9
            } else if query == short_name {
                8
            } else if query == fq_name {
                7
            } else if components
                .get(unit, folder)
                .iter()
                .any(|component| component == query)
            {
                6
            } else if components
                .get(unit, folder)
                .iter()
                .any(|component| component.starts_with(query))
            {
                5
            } else if short_name.contains(query) {
                3
            } else if fq_name.contains(query) {
                2
            } else {
                1
            }
        }
        SearchPatternKind::LiteralQualified => {
            if qualified_query == normalized_short || qualified_query == normalized_fq {
                9
            } else if normalized_short.starts_with(qualified_query)
                || normalized_fq.starts_with(qualified_query)
            {
                7
            } else if normalized_short.contains(qualified_query)
                || normalized_fq.contains(qualified_query)
            {
                5
            } else if query == identifier {
                3
            } else if identifier.starts_with(query) {
                2
            } else {
                1
            }
        }
        SearchPatternKind::RegexLike => {
            if normalized == ".*" {
                1
            } else if short_name.contains(query)
                || fq_name.contains(query)
                || identifier.contains(query)
            {
                2
            } else {
                1
            }
        }
    };

    SymbolMatchScore {
        tier,
        exact_patterns: usize::from(
            (pattern_kind == SearchPatternKind::LiteralIdentifier && query == identifier)
                || (pattern_kind == SearchPatternKind::LiteralQualified
                    && (qualified_query == normalized_short || qualified_query == normalized_fq)),
        ),
    }
}

fn symbol_components(haystack: &str) -> impl Iterator<Item = &str> {
    haystack
        .split(|ch: char| {
            ch == '_' || !brokk_bifrost_core::text_utils::is_unicode_identifier_char(ch)
        })
        .filter(|component| !component.is_empty())
        .flat_map(|component| {
            let mut starts = vec![0];
            let chars: Vec<_> = component.char_indices().collect();
            for window in chars.windows(2) {
                if window[0].1.is_lowercase() && window[1].1.is_uppercase() {
                    starts.push(window[1].0);
                }
            }
            starts.push(component.len());
            starts
                .windows(2)
                .map(|pair| &component[pair[0]..pair[1]])
                .collect::<Vec<_>>()
        })
}

pub(crate) fn search_symbol_source_quality_tier(file: &ProjectFile, is_test: bool) -> u8 {
    if is_generated_like_path(file) {
        return 0;
    }
    if is_test {
        return 1;
    }
    2
}

pub(crate) fn search_symbol_path_tier(patterns: &[String], file: &ProjectFile) -> u8 {
    let path = rel_path_string(file).to_ascii_lowercase();
    patterns
        .iter()
        .map(|pattern| pattern.trim())
        .filter(|pattern| !pattern.is_empty())
        .filter(|pattern| classify_search_pattern(pattern) != SearchPatternKind::RegexLike)
        .map(|pattern| pattern.to_ascii_lowercase())
        .map(|query| {
            if path.contains(&query) {
                3
            } else if path
                .split(|ch: char| {
                    ch == '_' || !brokk_bifrost_core::text_utils::is_unicode_identifier_char(ch)
                })
                .any(|component| !component.is_empty() && component.eq_ignore_ascii_case(&query))
            {
                2
            } else {
                0
            }
        })
        .max()
        .unwrap_or(0)
}

pub(crate) fn is_generated_like_path(file: &ProjectFile) -> bool {
    let path = rel_path_string(file).to_ascii_lowercase();
    path.split('/').any(|segment| {
        matches!(
            segment,
            "vendor"
                | "third_party"
                | "third-party"
                | "node_modules"
                | "dist"
                | "build"
                | "target"
                | "out"
                | "gen"
                | "generated"
        )
    })
}

pub(crate) fn search_symbol_implementation_tier(
    analyzer: &dyn IAnalyzer,
    code_unit: &CodeUnit,
) -> u8 {
    if language_for_target(code_unit) != Language::Cpp || code_unit.kind() != CodeUnitType::Function
    {
        return 1;
    }

    let signatures = display_signatures(analyzer, code_unit);
    let has_body = signatures
        .iter()
        .any(|signature| signature.ends_with("{...}"));
    let is_source_file = matches!(
        code_unit
            .source()
            .rel_path()
            .extension()
            .and_then(|extension| extension.to_str())
            .map(|extension| extension.to_ascii_lowercase())
            .as_deref(),
        Some("c" | "cc" | "cpp" | "cxx" | "m" | "mm")
    );

    match (has_body, is_source_file) {
        (true, true) => 3,
        (true, false) => 2,
        (false, true) => 1,
        (false, false) => 0,
    }
}

pub(crate) fn compare_ranked_search_candidates(
    left: &RankedSearchCandidate,
    right: &RankedSearchCandidate,
) -> Ordering {
    right
        .score
        .cmp(&left.score)
        .then(left.line.cmp(&right.line))
        .then_with(|| {
            left.code_unit
                .identifier()
                .cmp(right.code_unit.identifier())
        })
        .then_with(|| left.code_unit.fq_name().cmp(&right.code_unit.fq_name()))
        .then_with(|| left.code_unit.source().cmp(right.code_unit.source()))
}

pub(crate) fn search_symbol_git_tiers(
    analyzer: &dyn IAnalyzer,
    files: &[ProjectFile],
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> (
    HashMap<ProjectFile, usize>,
    crate::relevance::HistoryRankingStatus,
) {
    let (ranked, status) =
        most_important_project_files_with_cancellation(analyzer, files, files.len(), cancellation);
    let max_rank = ranked.len();
    (
        ranked
            .into_iter()
            .enumerate()
            .map(|(index, file)| (file, max_rank.saturating_sub(index)))
            .collect(),
        status,
    )
}

pub(crate) fn compare_search_symbol_files(
    left_file: &ProjectFile,
    left_candidates: &[RankedSearchCandidate],
    right_file: &ProjectFile,
    right_candidates: &[RankedSearchCandidate],
    git_tiers: &HashMap<ProjectFile, usize>,
) -> Ordering {
    search_symbol_file_ranking_key(left_file, left_candidates, git_tiers)
        .cmp(&search_symbol_file_ranking_key(
            right_file,
            right_candidates,
            git_tiers,
        ))
        .reverse()
        .then_with(|| left_file.cmp(right_file))
}

pub(crate) fn search_symbol_file_ranking_key(
    file: &ProjectFile,
    candidates: &[RankedSearchCandidate],
    git_tiers: &HashMap<ProjectFile, usize>,
) -> FileRankingKey {
    let top1 = candidates
        .first()
        .map(|candidate| candidate.score)
        .unwrap_or(SymbolCandidateScore {
            match_score: SymbolMatchScore {
                tier: 0,
                exact_patterns: 0,
            },
            path_tier: 0,
            implementation_tier: 0,
            source_quality_tier: 0,
            synthetic_tier: 0,
        });
    let top2 = candidates
        .get(1)
        .map(|candidate| candidate.score)
        .unwrap_or(top1);
    let top3 = candidates
        .get(2)
        .map(|candidate| candidate.score)
        .unwrap_or(top2);

    let cohesion_tier = if candidates.len() < 2 {
        2
    } else {
        let min_line = candidates
            .iter()
            .take(3)
            .map(|candidate| candidate.line)
            .min()
            .unwrap_or(0);
        let max_line = candidates
            .iter()
            .take(3)
            .map(|candidate| candidate.line)
            .max()
            .unwrap_or(0);
        let span = max_line.saturating_sub(min_line);
        if span <= 120 {
            2
        } else if span <= 400 {
            1
        } else {
            0
        }
    };

    let focus_tier = match candidates.len() {
        0..=4 => 2,
        5..=8 => 1,
        _ => 0,
    };

    FileRankingKey {
        top1,
        cohesion_tier,
        focus_tier,
        top2,
        top3,
        git_tier: git_tiers.get(file).cloned().unwrap_or(0),
    }
}

pub(crate) fn collect_ranked_kind_names(
    analyzer: &dyn IAnalyzer,
    code_units: &[RankedSearchCandidate],
    kind: CodeUnitType,
    render_context: Option<&DeclarationNameRangeContext>,
    semantic_model_overlay: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    >,
) -> Vec<SearchSymbolHit> {
    collect_ranked_names_by(
        analyzer,
        code_units,
        render_context,
        semantic_model_overlay,
        |unit| unit.kind() == kind,
    )
}

pub(crate) fn collect_callable_kind_names(
    analyzer: &dyn IAnalyzer,
    code_units: &[RankedSearchCandidate],
    render_context: Option<&DeclarationNameRangeContext>,
    semantic_model_overlay: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    >,
) -> Vec<SearchSymbolHit> {
    collect_ranked_names_by(
        analyzer,
        code_units,
        render_context,
        semantic_model_overlay,
        CodeUnit::is_callable,
    )
}

pub(crate) fn collect_ranked_names_by(
    analyzer: &dyn IAnalyzer,
    code_units: &[RankedSearchCandidate],
    render_context: Option<&DeclarationNameRangeContext>,
    semantic_model_overlay: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    >,
    matches_kind: impl Fn(&CodeUnit) -> bool,
) -> Vec<SearchSymbolHit> {
    let candidates: Vec<&RankedSearchCandidate> = code_units
        .iter()
        .filter(|candidate| matches_kind(&candidate.code_unit))
        .collect();
    // One pass over the file for every candidate's name range rather than a
    // root walk per candidate (see `name_ranges_for_declarations`).
    let display_lines: Vec<usize> = {
        let _scope = profiling::scope(
            "searchtools::search_symbols.render.collect_hits.declaration_name_range",
        );
        let name_ranges = render_context.map(|context| {
            let requests: Vec<(&CodeUnit, Range)> = candidates
                .iter()
                .map(|candidate| (&candidate.code_unit, candidate.primary_range))
                .collect();
            context.name_ranges_for_declarations(&requests)
        });
        candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                search_symbol_display_line(
                    candidate,
                    name_ranges.as_ref().and_then(|ranges| ranges[index]),
                )
            })
            .collect()
    };
    let mut hits: Vec<_> = candidates
        .iter()
        .zip(display_lines)
        .flat_map(|(candidate, line)| {
            let semantic_model = semantic_model_overlay.and_then(|overlay| {
                let matched = overlay.symbols_named_in_family(&candidate.code_unit.fq_name(),
                    brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(language_for_file(candidate.code_unit.source())).semantic_pack_label(), SemanticModelNamespace::Unknown);
                (matched.disposition
                    == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique)
                    .then(|| matched.records[0].provenance.clone())
            });
            let is_type_alias = candidate.is_type_alias;
            // One declaration, one selector: the hits below differ only by
            // rendered signature.
            let symbol = display_symbol_for_target(analyzer, &candidate.code_unit);
            let signatures = {
                let _scope = profiling::scope(
                    "searchtools::search_symbols.render.collect_hits.display_signatures",
                );
                display_signatures(analyzer, &candidate.code_unit)
            };
            signatures
                .into_iter()
                .map(move |signature| SearchSymbolHit {
                    symbol: symbol.clone(),
                    signature,
                    line,
                    is_type_alias,
                    semantic_model: semantic_model.clone(),
                })
        })
        .collect();
    hits.sort_by(|left, right| {
        left.line
            .cmp(&right.line)
            .then_with(|| left.symbol.cmp(&right.symbol))
            .then_with(|| left.signature.cmp(&right.signature))
    });
    hits.dedup_by(|left, right| {
        left.symbol == right.symbol && left.signature == right.signature && left.line == right.line
    });
    hits
}

pub(crate) fn load_declaration_name_context(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Option<DeclarationNameRangeContext> {
    let content = analyzer.project().read_source(file).ok()?;
    Some(DeclarationNameRangeContext::new(file, content))
}

/// The line a search hit is shown at: its declaration name's line (1-based)
/// when the file's tree yields one, else the declaration range's line.
fn search_symbol_display_line(
    candidate: &RankedSearchCandidate,
    name_range: Option<Range>,
) -> usize {
    match name_range {
        Some(name_range) => name_range.start_line + 1,
        None => candidate.primary_range.start_line,
    }
}

pub(crate) fn strip_params(symbols: Vec<String>) -> Vec<String> {
    symbols
        .into_iter()
        .map(|symbol| strip_trailing_call_suffix(&symbol))
        .collect()
}

#[cfg(test)]
mod read_completion_tests {
    use super::*;
    use crate::searchtools::summaries::{ReadCompleted, SummaryIncompleteReason};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#15918: a rename whose request saw an incomplete read must not keep its edit set")]
    fn an_incomplete_read_withdraws_the_rename_edits() {
        let mut result = RenameSymbolResult {
            query: RenameSymbolParams {
                path: "src/lib.rs".to_owned(),
                line: Some(1),
                column: Some(8),
                new_name: "renamed".to_owned(),
            },
            status: "ok".to_owned(),
            target: Some(RenameSymbolTarget {
                symbol: "demo.old".to_owned(),
                kind: "function".to_owned(),
                path: "src/lib.rs".to_owned(),
            }),
            old_name: Some("old".to_owned()),
            edits: vec![RenameFileEdits {
                path: "src/lib.rs".to_owned(),
                edits: vec![RenameTextEdit {
                    old_text: "old".to_owned(),
                    start_line: 1,
                    start_column: 8,
                    end_line: 1,
                    end_column: 11,
                    new_text: "renamed".to_owned(),
                }],
            }],
            diagnostics: Vec::new(),
        };
        assert!(result.reports_complete());
        result.mark_read_incomplete(SummaryIncompleteReason::SemanticEvidenceUnavailable);
        assert!(!result.reports_complete());
        assert_eq!(result.status, "incomplete_analysis");
        assert!(result.edits.is_empty());
        assert!(result.target.is_none());
    }
}

#[cfg(test)]
mod search_symbols_note_tests {
    use super::*;
    use crate::relevance::HistoryRankingStatus;
    use brokk_bifrost_test_macros::hardwon;

    /// When only the model-overlay declarations exceed `limit`, the model note used to
    /// replace the whole note, so an answer ranked without commit history did not say so.
    #[test]
    #[hardwon("#5321: the model-overlay limit note replaced the commit-history ranking sentence")]
    fn model_overlay_limit_note_keeps_the_history_sentence() {
        for models in [0, 1] {
            let note = search_symbols_note(
                false,
                true,
                0,
                0,
                models,
                models,
                1,
                HistoryRankingStatus::Complete,
            )
            .unwrap();
            assert!(
                note.contains("partial") && !note.contains("cancelled"),
                "{note}"
            );
            assert!(!note.contains("matched"), "{note}");
        }
        for (status, phrase) in [
            (HistoryRankingStatus::HistoryWarming, "is still loading"),
            (HistoryRankingStatus::HistoryUnavailable, "was unavailable"),
        ] {
            let note = search_symbols_note(false, false, 1, 1, 1, 3, 1, status).unwrap();
            assert!(
                note.contains(
                    "Showing 1 of 3 declarations from the active semantic-model overlay."
                ) && note.contains(phrase),
                "{note}"
            );
        }
        assert_eq!(
            search_symbols_note(false, false, 1, 1, 1, 3, 1, HistoryRankingStatus::Complete)
                .as_deref(),
            Some("Showing 1 of 3 declarations from the active semantic-model overlay.")
        );
    }
}

#[cfg(test)]
mod provenance_family_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::semantic_model::*;
    use brokk_bifrost_analysis::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_test_macros::hardwon;

    const MODEL: &str = r#"
schema_version: 2
pack_id: bifrost.fixture.19800
version: 1.0.0
producer: { name: engine-test-fixture, version: 1.0.0 }
language: scala
ecosystem: maven
compatibility: { bifrost: ">=0.8.21, <1.0.0", toolchains: [] }
provenance: { source: "issue 19800 test", revision: fixture-1 }
license: Apache-2.0
completeness: partial
safety: { generated_code_only: true, review_required: false }
shards:
  - id: copy
    activation: [{}]
    payload:
      kind: generator_rules
      rules:
        - id: fixture-copy
          trigger: { kind: language_construct, construct: scala_case_class }
          captures:
            - name: owner_id
              binding: { source: { kind: enclosing_declaration }, projection: stable_id }
              value_kind: stable_id
              cardinality: one
          emissions:
            - kind: declaration
              id: { op: concat, values: [{ op: capture, name: owner_id }, { op: literal, value: .copy }] }
              name: { op: literal, value: copy }
              anchor: { op: capture, name: owner_id }
              declaration: { kind: member, owner: { op: capture, name: owner_id }, member_kind: method, visibility: public }
"#;

    fn candidate(language: &str, fqn: &str) -> DefinitionCandidate {
        DefinitionCandidate {
            name: "Owner".into(),
            fqn: Some(fqn.into()),
            path: "src/Owner.scala".into(),
            start_line: 1,
            start_column: None,
            end_line: 1,
            end_column: None,
            kind: "class".into(),
            signature: None,
            language: language.into(),
            canonical_selector: None,
            occurrence_role: None,
            semantic_model: None,
            inside_unclosed_construct: None,
        }
    }

    #[test]
    #[hardwon("#19800: unrelated family records attached generated provenance to a same-FQN owner")]
    fn generated_provenance_uses_candidate_family_and_skips_ineligible_members() {
        let project = InlineTestProject::with_language(Language::Scala)
            .file(
                "src/Owner.scala",
                "package example\ncase class Owner(value: String)\n",
            )
            .file(".bifrost/semantic-models/copy.yaml", MODEL)
            .build();
        let workspace =
            project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let registration = register_workspace_semantic_models(
            project.root(),
            &catalog,
            WorkspaceSemanticModelOptions::default(),
        )
        .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: {
                let mut evidence = registration.evidence;
                evidence.push(SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "scala".into(),
                    ecosystem: "maven".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                });
                evidence
            },
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let outcome = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        assert!(
            matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }),
            "{outcome:?}"
        );
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let overlay = workspace.analyzer().semantic_model_overlay().unwrap();
        assert!(
            !overlay.symbols_named("copy").records.is_empty(),
            "generated Scala fixture must run"
        );
        let mut candidates = [
            candidate("python", "example.Owner"),
            candidate("kotlin", "example.Owner"),
            candidate("unknown", "example.Owner"),
        ];
        attach_generated_member_provenance(&overlay, "copy", &mut candidates);
        assert!(candidates[0].semantic_model.is_none(), "{candidates:?}");
        assert!(
            candidates[1].semantic_model.is_some(),
            "{candidates:?}; named={:?}; scoped={:?}",
            overlay.symbols_named("copy"),
            overlay.symbols_named_in_family("copy", "kotlin", SemanticModelNamespace::Unknown)
        );
        assert!(candidates[2].semantic_model.is_some(), "{candidates:?}");
        let mut ordinary = [candidate("scala", "example.Owner.copy")];
        let (_, reads) = capture_query_reads(workspace.analyzer(), || {
            attach_generated_member_provenance(&overlay, "copy", &mut ordinary)
        });
        assert!(reads.keys().is_empty(), "{:?}", reads.keys());
        assert!(ordinary[0].semantic_model.is_none());
    }

    #[test]
    #[hardwon("#19800: scoping generated provenance must retain non-JVM generator records")]
    fn generated_provenance_keeps_own_non_jvm_family() {
        let model = MODEL
            .replace("language: scala", "language: rust")
            .replace("ecosystem: maven", "ecosystem: cargo")
            .replace(
                "{ kind: language_construct, construct: scala_case_class }",
                "{ kind: macro_invocation, name: unknown }",
            );
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn owner() { unknown!(); }\n")
            .file(".bifrost/semantic-models/copy.yaml", model)
            .build();
        let workspace =
            project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let registration = register_workspace_semantic_models(
            project.root(),
            &catalog,
            WorkspaceSemanticModelOptions::default(),
        )
        .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: registration.evidence,
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let outcome = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        assert!(
            matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }),
            "{outcome:?}"
        );
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let overlay = workspace.analyzer().semantic_model_overlay().unwrap();
        let named =
            overlay.symbols_named_in_family("copy", "rust", SemanticModelNamespace::Unknown);
        let record = named
            .records
            .first()
            .expect("Rust generator must produce a member");
        let SemanticModelLocation::Authored(anchor) = &record.location else {
            panic!("expected authored anchor: {record:?}")
        };
        let mut candidates = [candidate("rust", &anchor.symbol)];
        attach_generated_member_provenance(&overlay, "copy", &mut candidates);
        assert!(
            candidates[0].semantic_model.is_some(),
            "{candidates:?}, {named:?}"
        );
    }
}
