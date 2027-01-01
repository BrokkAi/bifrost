use crate::searchtools::navigation::*;

use crate::searchtools::selectors::*;

use crate::searchtools::summaries::*;

use crate::searchtools::*;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolSourcesBudgetExceeded {
    max_source_bytes: usize,
}

impl SymbolSourcesBudgetExceeded {
    pub fn max_source_bytes(self) -> usize {
        self.max_source_bytes
    }
}

#[derive(Clone)]
struct SourceByteBudget {
    max_source_bytes: usize,
    used_source_bytes: Arc<AtomicUsize>,
    exceeded: Arc<AtomicBool>,
}

impl SourceByteBudget {
    fn unbounded() -> Self {
        Self::new(usize::MAX)
    }

    fn new(max_source_bytes: usize) -> Self {
        Self {
            max_source_bytes,
            used_source_bytes: Arc::new(AtomicUsize::new(0)),
            exceeded: Arc::new(AtomicBool::new(false)),
        }
    }

    fn reserve(&self, source_bytes: usize) -> bool {
        let mut used = self.used_source_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = used.checked_add(source_bytes) else {
                self.exceeded.store(true, Ordering::Release);
                return false;
            };
            if next > self.max_source_bytes {
                self.exceeded.store(true, Ordering::Release);
                return false;
            }
            match self.used_source_bytes.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(current) => used = current,
            }
        }
    }

    fn release(&self, source_bytes: usize) {
        self.used_source_bytes
            .fetch_sub(source_bytes, Ordering::AcqRel);
    }

    fn is_exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SymbolSourcesResult {
    pub sources: Vec<SourceBlock>,
    pub not_found: Vec<NotFoundInput>,
    pub ambiguous: Vec<AmbiguousSymbol>,
    pub complete: bool,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub incomplete: Vec<SymbolSourcesIncomplete>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ambiguous_paths: Vec<AmbiguousPathInput>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub too_broad: Vec<TooBroadScope>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolSourcesIncompleteReason {
    Cancelled,
    ReadIncomplete,
    SourceUnavailable,
    /// The declaration lies inside a construct its file's parse never closed,
    /// so its scope and nesting are a recovery claim (#3501).
    InsideUnclosedConstruct,
}

#[derive(Debug, Clone, Serialize)]
pub struct SymbolSourcesIncomplete {
    pub target: String,
    pub reason: SymbolSourcesIncompleteReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl crate::searchtools::summaries::ReadCompleted for SymbolSourcesResult {
    fn reports_complete(&self) -> bool {
        self.complete
    }

    fn mark_read_incomplete(
        &mut self,
        reason: crate::searchtools::summaries::SummaryIncompleteReason,
    ) {
        use crate::searchtools::summaries::SummaryIncompleteReason as S;
        self.complete = false;
        self.incomplete.push(SymbolSourcesIncomplete {
            target: "query".to_owned(),
            reason: match reason {
                S::Cancelled | S::TimeBudget => SymbolSourcesIncompleteReason::Cancelled,
                _ => SymbolSourcesIncompleteReason::ReadIncomplete,
            },
            detail: Some(crate::searchtools::summaries::read_incomplete_notice(Some(
                reason,
            ))),
        });
    }
}

/// Provenance used to decide whether a source can be refreshed from the workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceOrigin {
    Workspace,
    SemanticModel,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceBlock {
    #[serde(skip)]
    pub origin: SourceOrigin,
    pub label: String,
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presentation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_model:
        Option<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelProvenance>,
    /// Set when the declaration lies inside a construct the parse of its file
    /// never closed (#3501).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inside_unclosed_construct: Option<UnclosedConstruct>,
}

pub(crate) enum SourceLookupOutcome {
    Found(Vec<SourceBlock>),
    NotFound(NotFoundInput),
    Ambiguous(AmbiguousSymbol),
    AmbiguousPath(AmbiguousPathInput),
    TooBroad(TooBroadScope),
    BudgetExceeded,
    /// Resolution stopped on the request's cancellation, so this target has no
    /// verdict at all. Keep it separate from not-found: a cancellation is not
    /// evidence that the selector is absent.
    Cancelled(SymbolSourcesIncomplete),
    /// At least one file target hit a fallback source read failure, while any
    /// readable siblings remain valid results (#8711).
    Partial {
        blocks: Vec<SourceBlock>,
        incomplete: Vec<SymbolSourcesIncomplete>,
    },
}

/// The fan-out and cancellation budget one `get_symbol_sources` symbol
/// argument resolves under (#1908).
fn resolution_budget(keep_going: &dyn Fn() -> bool) -> FuzzyResolveBudget<'_> {
    FuzzyResolveBudget::new(keep_going, SYMBOL_TOOL_MAX_RESOLUTION_CANDIDATES)
}

/// What this tool answers with when resolution reported the caller's own limits
/// instead of a resolution.
fn stopped_source_outcome(symbol: &str, stop: FuzzyResolveStop) -> SourceLookupOutcome {
    match stop {
        FuzzyResolveStop::Cancelled => cancelled_source_outcome(symbol),
        FuzzyResolveStop::TooManyCandidates { total, limit } => {
            SourceLookupOutcome::TooBroad(too_broad_resolution_candidates(symbol, total, limit))
        }
    }
}

fn cancelled_source_outcome(symbol: &str) -> SourceLookupOutcome {
    SourceLookupOutcome::Cancelled(SymbolSourcesIncomplete {
        target: symbol.to_string(),
        reason: SymbolSourcesIncompleteReason::Cancelled,
        detail: None,
    })
}

fn source_blocks_for_resolved_units_with_budget(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    code_units: &[CodeUnit],
    source_budget: &SourceByteBudget,
) -> Result<Vec<SourceBlock>, SymbolSourcesBudgetExceeded> {
    let _scope = brokk_bifrost_core::profiling::scope("get_symbol_sources.source_extraction");
    let mut blocks = Vec::new();
    let mut module_units = Vec::new();
    let mut render_cache = SourceRenderCache::default();
    let mut seen_function_units: HashSet<(String, ProjectFile)> = HashSet::default();

    for code_unit in code_units {
        if is_file_listing_target(code_unit) {
            module_units.push(code_unit.clone());
            continue;
        }

        // Duplicate resolved function units sharing (fq_name, source) render
        // byte-identical blocks -- every input to the block is derived from
        // that pair -- and dedup_source_blocks collapses them downstream
        // anyway. Skip the repeats up front: against generated amalgamations
        // (#1689, phalcon's 9.5 MB phalcon.zep.c) N duplicate units each
        // re-collect N candidate ranges, an O(N^2) range render that dominated
        // both CPU and the multi-GB pre-dedup block heap.
        if code_unit.is_function()
            && !seen_function_units.insert((code_unit.fq_name(), code_unit.source().clone()))
        {
            continue;
        }

        let source_blocks = source_blocks_for_code_unit_with_cache(
            analyzer,
            token,
            code_unit,
            true,
            &mut render_cache,
            source_budget,
        )?;
        if source_blocks.is_empty() && is_scala_object_like(code_unit) && !code_unit.is_synthetic()
        {
            module_units.push(code_unit.clone());
        } else {
            blocks.extend(source_blocks);
        }
    }

    let module_blocks = module_file_listing_blocks(analyzer, &module_units);
    reserve_source_blocks(source_budget, &module_blocks)?;
    blocks.extend(module_blocks);
    Ok(blocks)
}

fn preferred_source_blocks_for_resolved_units_with_budget(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    code_units: &[CodeUnit],
    source_budget: &SourceByteBudget,
) -> Result<Vec<SourceBlock>, SymbolSourcesBudgetExceeded> {
    let blocks =
        source_blocks_for_resolved_units_with_budget(analyzer, token, code_units, source_budget)?;
    Ok(prefer_definition_source_blocks_with_budget(
        blocks,
        source_budget,
    ))
}

fn prefer_definition_source_blocks_with_budget(
    blocks: Vec<SourceBlock>,
    source_budget: &SourceByteBudget,
) -> Vec<SourceBlock> {
    let definition_groups: HashSet<_> = blocks
        .iter()
        .filter(|block| block.occurrence_role.as_deref() == Some("definition"))
        .filter_map(|block| block.canonical_selector.clone())
        .collect();
    blocks
        .into_iter()
        .filter_map(|block| {
            let keep = block.canonical_selector.as_ref().is_none_or(|selector| {
                !definition_groups.contains(selector)
                    || block.occurrence_role.as_deref() == Some("definition")
            });
            if !keep {
                source_budget.release(block.text.len());
                return None;
            }
            Some(block)
        })
        .collect()
}

pub fn symbol_source_candidate_files(
    analyzer: &dyn IAnalyzer,
    result: &SymbolSourcesResult,
) -> BTreeSet<ProjectFile> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    let mut files = BTreeSet::new();

    for source in result
        .sources
        .iter()
        .filter(|source| source.origin == SourceOrigin::Workspace)
    {
        if let Some(rel_path) = workspace_rel_path(&source.path) {
            files.insert(ProjectFile::new(
                analyzer.project().root().to_path_buf(),
                rel_path,
            ));
        }
    }

    for selector in result.ambiguous.iter().flat_map(|item| item.matches.iter()) {
        let target = match split_workspace_definition_selector(analyzer, selector) {
            DefinitionSelector::FileAnchored { anchor, .. } => {
                analyzer_for_anchor(analyzer, &anchor)
            }
            DefinitionSelector::Name(_) => Some(analyzer),
        };
        let Some(target) = target else { continue };
        // The candidate files only prefilter an answer the tool already gave.
        if let SelectableDefinitionResolution::Resolved(units) = resolve_selectable_definitions(
            target,
            token,
            selector,
            exact_then_fuzzy_codeunit_resolution,
        )
        .probe()
        {
            extend_candidate_unit_files(&mut files, units, None);
        }
    }

    for symbol in result
        .not_found
        .iter()
        .map(|item| item.input.trim())
        .filter(|symbol| !symbol.is_empty())
    {
        if symbol.starts_with("bifrost-model://") {
            continue;
        }
        let (mut anchor, mut lookup) =
            match split_definition_selector_with_workspace_files(&resolver, symbol) {
                DefinitionSelector::Name(name) => (None, name),
                DefinitionSelector::FileAnchored { anchor, lookup } => {
                    if let ResolvedFileInput::File(file) = resolver.resolve_literal(&anchor) {
                        files.insert(file);
                    }
                    (Some(anchor), lookup)
                }
            };

        if anchor.is_none()
            && let Some(
                PathQualifiedSelector::Resolved {
                    anchor: path_anchor,
                    lookup: path_lookup,
                }
                | PathQualifiedSelector::DottedGuess {
                    anchor: path_anchor,
                    lookup: path_lookup,
                },
            ) = split_path_qualified_definition_selector(analyzer, symbol)
        {
            if let ResolvedFileInput::File(file) = resolver.resolve_literal(&path_anchor) {
                files.insert(file);
            }
            anchor = Some(path_anchor);
            lookup = path_lookup;
        }

        if let Some(anchor) = anchor.as_deref() {
            if let Some(target) = analyzer_for_anchor(analyzer, anchor) {
                extend_candidate_unit_files(
                    &mut files,
                    resolve_enclosing_codeunits(target, lookup),
                    Some(anchor),
                );
            }
        } else if is_non_rust_selector_target(
            analyzer,
            symbol,
            split_explicit_path_qualified_definition_selector(analyzer, symbol).as_ref(),
        ) {
            if let Some(multi) = (analyzer as &dyn std::any::Any)
                .downcast_ref::<brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer>(
            ) {
                for (language, delegate) in multi.delegates() {
                    if *language != Language::Rust {
                        extend_candidate_unit_files(
                            &mut files,
                            resolve_enclosing_codeunits(delegate.analyzer(), lookup),
                            None,
                        );
                    }
                }
            } else if !analyzer.languages().contains(&Language::Rust) {
                extend_candidate_unit_files(
                    &mut files,
                    resolve_enclosing_codeunits(analyzer, lookup),
                    None,
                );
            }
        } else {
            extend_candidate_unit_files(
                &mut files,
                resolve_enclosing_codeunits(analyzer, lookup),
                None,
            );
        }
    }

    files
}

pub(crate) fn extend_candidate_unit_files(
    files: &mut BTreeSet<ProjectFile>,
    units: Vec<CodeUnit>,
    anchor: Option<&str>,
) {
    files.extend(units.into_iter().filter_map(|unit| {
        anchor
            .is_none_or(|anchor| rel_path_string(unit.source()) == anchor)
            .then(|| unit.source().clone())
    }));
}

/// The outcome of a lookup scoped to `anchor`, given that lookup's resolution.
/// The caller decides whether the lookup is the tool's answer (and records the
/// coverage it owes) or a discarded guess.
fn file_anchored_symbol_sources_outcome(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    input: &str,
    (anchor, lookup): (String, &str),
    source_budget: &SourceByteBudget,
    budget: FuzzyResolveBudget<'_>,
    resolution: CodeUnitResolution,
) -> SourceLookupOutcome {
    let code_units = match resolution {
        CodeUnitResolution::Resolved(code_units) | CodeUnitResolution::Ambiguous(code_units) => {
            code_units
        }
        CodeUnitResolution::NotFound => {
            // Nothing resolved in the anchor file. Check globally once for
            // diagnostics: candidates elsewhere mean the symbol exists but
            // not here (the anchor recovery note's case); nothing anywhere
            // falls through to the generated/unsupported/generic not-found
            // handling, as before.
            let (_, bare_lookup) = split_kind_qualified_lookup(lookup);
            let global = match analyzer_for_anchor(analyzer, &anchor) {
                Some(target) => {
                    match exact_then_fuzzy_codeunit_resolution_bounded(target, bare_lookup, budget)
                    {
                        // Only the "defined elsewhere" note reads it.
                        Ok(result) => result.probe(),
                        Err(stop) => return stopped_source_outcome(input, stop),
                    }
                }
                None => CodeUnitResolution::NotFound,
            };
            let global_candidates = match global {
                CodeUnitResolution::Resolved(units) | CodeUnitResolution::Ambiguous(units) => units,
                CodeUnitResolution::NotFound => Vec::new(),
            };
            if !global_candidates.is_empty() {
                return SourceLookupOutcome::NotFound(anchor_not_found_input(
                    input, &anchor, lookup,
                ));
            }
            if let Some(outcome) = semantic_model_source_outcome_with_anchor(
                analyzer,
                token,
                lookup,
                Some(&anchor),
                source_budget,
            ) {
                return outcome;
            }
            if let Some(item) = unsupported_selector_shape_not_found_input(analyzer, input) {
                return SourceLookupOutcome::NotFound(item);
            }
            return SourceLookupOutcome::NotFound(symbol_not_found_input(input));
        }
    };
    let narrowed: Vec<_> = code_units
        .into_iter()
        .filter(|unit| rel_path_string(unit.source()) == anchor)
        .collect();

    let groups = distinct_definitions(analyzer, token, narrowed);
    match groups.as_slice() {
        [] => SourceLookupOutcome::NotFound(symbol_not_found_input(input)),
        [(_, _)] => {
            let code_units: Vec<_> = groups.into_iter().flat_map(|(_, units)| units).collect();
            let sources = match source_blocks_for_resolved_units_with_budget(
                analyzer,
                token,
                &code_units,
                source_budget,
            ) {
                Ok(sources) => sources,
                Err(_) => return SourceLookupOutcome::BudgetExceeded,
            };
            if sources.is_empty() {
                SourceLookupOutcome::NotFound(renderable_not_found_input(input))
            } else {
                SourceLookupOutcome::Found(sources)
            }
        }
        _ => {
            let matches: Vec<_> = groups.into_iter().map(|(selector, _)| selector).collect();
            SourceLookupOutcome::Ambiguous(capped_ambiguous_symbol(input, matches))
        }
    }
}

pub fn get_symbol_sources(
    analyzer: &dyn IAnalyzer,
    params: SymbolLookupParams,
) -> SymbolSourcesResult {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    get_symbol_sources_with_budget(
        analyzer,
        token,
        params,
        &SourceByteBudget::unbounded(),
        None,
    )
    .expect("an unbounded source lookup must not exceed its budget")
}

pub fn get_symbol_sources_with_source_budget(
    analyzer: &dyn IAnalyzer,
    params: SymbolLookupParams,
    max_source_bytes: usize,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Result<SymbolSourcesResult, SymbolSourcesBudgetExceeded> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    get_symbol_sources_with_budget(
        analyzer,
        token,
        params,
        &SourceByteBudget::new(max_source_bytes),
        cancellation,
    )
}

fn file_pattern_source_outcome(
    analyzer: &dyn IAnalyzer,
    symbol: &str,
    matches: ResolvedFilePatterns,
    max_files: usize,
    source_budget: &SourceByteBudget,
    keep_going: &impl Fn() -> bool,
) -> Option<SourceLookupOutcome> {
    if let Some(item) = matches.ambiguous_paths.first() {
        return Some(SourceLookupOutcome::AmbiguousPath(item.clone()));
    }
    if !keep_going() {
        return Some(cancelled_source_outcome(symbol));
    }
    if let Some(fanout) = matches.glob_overflow {
        return Some(SourceLookupOutcome::TooBroad(
            fanout.too_broad_scope(symbol, max_files),
        ));
    }
    if !matches.files.is_empty() {
        if matches.files.len() > max_files {
            return Some(SourceLookupOutcome::TooBroad(too_broad_scope(
                symbol,
                &matches.files,
                max_files,
            )));
        }
        let extracted =
            match source_blocks_for_files_with_budget(analyzer, matches.files, source_budget) {
                Ok(extracted) => extracted,
                Err(_) => return Some(SourceLookupOutcome::BudgetExceeded),
            };
        if !keep_going() {
            return Some(cancelled_source_outcome(symbol));
        }
        return Some(if !extracted.incomplete.is_empty() {
            SourceLookupOutcome::Partial {
                blocks: extracted.blocks,
                incomplete: extracted.incomplete,
            }
        } else if extracted.blocks.is_empty() {
            SourceLookupOutcome::NotFound(renderable_not_found_input(symbol.to_owned()))
        } else {
            SourceLookupOutcome::Found(extracted.blocks)
        });
    }
    if looks_like_explicit_source_file_target(symbol) || is_non_rust_source_file_target(symbol) {
        return Some(SourceLookupOutcome::NotFound(
            unsupported_selector_shape_not_found_input(analyzer, symbol)
                .unwrap_or_else(|| file_not_found_input(symbol.to_owned())),
        ));
    }
    None
}

/// Two independent bounds apply here. `source_budget` caps the total bytes of
/// source text one call may return, and exceeding it fails the whole call.
/// `GET_SYMBOL_SOURCES_MAX_FILES_PER_TARGET` caps how many files ONE
/// glob-shaped symbol argument may expand to; a target over that bound is
/// reported through `too_broad` and contributes no source blocks at all,
/// because the full text of an arbitrary subset of a huge match looks complete
/// while meaning nothing. The per-target cap is checked first: a too-broad
/// target is a bad request, not an oversized answer.
fn get_symbol_sources_with_budget(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    params: SymbolLookupParams,
    source_budget: &SourceByteBudget,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Result<SymbolSourcesResult, SymbolSourcesBudgetExceeded> {
    crate::result_incomplete::retry_rust_placement(
        analyzer,
        cancellation,
        || {
            get_symbol_sources_once(
                analyzer,
                token,
                params.clone(),
                &SourceByteBudget::new(source_budget.max_source_bytes),
                cancellation,
            )
        },
        |answer, _| {
            if let Ok(answer) = answer {
                crate::searchtools::summaries::ReadCompleted::mark_read_incomplete(
                    answer,
                    crate::searchtools::summaries::SummaryIncompleteReason::StructureUnavailable,
                );
            }
        },
    )
}

/// The outcome of a dotted-file guess (`foo.kt.Bar` read as `Bar` in
/// `foo.kt`), or `None` when the guessed file names nothing and the caller's
/// symbol answer stands.
///
/// The guess is not an explicit path selector: when the guessed anchor names
/// nothing, the input is a dotted symbol spelling (a namespace path whose first
/// segment collides with a file's basename), so the caller keeps its symbol
/// answer instead of reporting anchor not-found (#2409). A guess counts only on
/// a usable hit, so a miss owes no coverage (#21856).
///
/// A hit renders like any unanchored symbol hit, preferring a definition over
/// declarations that share its selector (a C++ prototype). Only a miss goes
/// through the anchored path, where an authored model of the file can answer.
fn dotted_guess_source_outcome(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    symbol: &str,
    (anchor, lookup): (String, &str),
    source_budget: &SourceByteBudget,
    keep_going: &dyn Fn() -> bool,
) -> Option<SourceLookupOutcome> {
    let guess = match anchor_scoped_codeunit_resolution_bounded(
        analyzer,
        &anchor,
        lookup,
        resolution_budget(keep_going),
    ) {
        Err(stop) => return Some(stopped_source_outcome(symbol, stop)),
        Ok(guess) => guess,
    };
    // The definitions the guess names in the guessed file, kept beside the
    // resolution a miss still needs.
    let guess = guess.map(|resolution| {
        let in_anchor: Vec<_> = match &resolution {
            CodeUnitResolution::Resolved(units) | CodeUnitResolution::Ambiguous(units) => units
                .iter()
                .filter(|unit| rel_path_string(unit.source()) == anchor)
                .cloned()
                .collect(),
            CodeUnitResolution::NotFound => Vec::new(),
        };
        let groups = distinct_definitions(analyzer, token, in_anchor);
        (resolution, groups)
    });
    if guess.is(|(_, groups)| !groups.is_empty()) {
        let (_, groups) = guess.answer(analyzer);
        return Some(match groups.as_slice() {
            [_] => {
                let code_units: Vec<_> = groups.into_iter().flat_map(|(_, units)| units).collect();
                match preferred_source_blocks_for_resolved_units_with_budget(
                    analyzer,
                    token,
                    &code_units,
                    source_budget,
                ) {
                    Err(_) => SourceLookupOutcome::BudgetExceeded,
                    Ok(_) if !keep_going() => cancelled_source_outcome(symbol),
                    Ok(sources) if sources.is_empty() => {
                        SourceLookupOutcome::NotFound(renderable_not_found_input(symbol))
                    }
                    Ok(sources) => SourceLookupOutcome::Found(sources),
                }
            }
            _ => SourceLookupOutcome::Ambiguous(capped_ambiguous_symbol(
                symbol,
                groups.into_iter().map(|(selector, _)| selector).collect(),
            )),
        });
    }
    // A miss is judged on the outcome it renders: an authored model hit
    // answers for the anchor file (its coverage is owed), a miss falls through.
    let outcome = guess
        .map(|(resolution, _)| {
            file_anchored_symbol_sources_outcome(
                analyzer,
                token,
                symbol,
                (anchor, lookup),
                source_budget,
                resolution_budget(keep_going),
                resolution,
            )
        })
        .answer_if(analyzer, |outcome| {
            !matches!(outcome, SourceLookupOutcome::NotFound(_))
        });
    match outcome {
        SourceLookupOutcome::NotFound(_) if keep_going() => None,
        SourceLookupOutcome::NotFound(_) => Some(cancelled_source_outcome(symbol)),
        outcome => Some(outcome),
    }
}

fn get_symbol_sources_once(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    params: SymbolLookupParams,
    source_budget: &SourceByteBudget,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> Result<SymbolSourcesResult, SymbolSourcesBudgetExceeded> {
    let max_files_per_target = GET_SYMBOL_SOURCES_MAX_FILES_PER_TARGET;
    // One tool call is one read-only analyzer request. The scope is what lets
    // every `WorkspaceFileResolver` built below -- one per call site, times one
    // per symbol in the parallel loop -- share a single workspace listing
    // instead of each walking the repository (#1334), and it lets the per-symbol
    // fan-out reuse hydrated file states the way every other batched tool
    // already does. Nested scopes opened by callees do not clear the cache
    // while this outer scope is active.
    // With the caller's deadline, when it set one. The scope is how the token
    // reaches reads whose signatures do not carry one: on C++ the per-symbol
    // `definitions` read runs identity reconciliation, which is where #1908
    // spent 270 s with nothing polling it.
    let analyzer_query = match cancellation {
        Some(cancellation) => AnalyzerQueryScope::with_cancellation(analyzer, cancellation),
        None => AnalyzerQueryScope::new(analyzer),
    };

    let selected_symbols: Vec<_> = params
        .symbols
        .into_iter()
        .filter(|symbol| !symbol.trim().is_empty())
        .collect();

    let _batch_scope =
        brokk_bifrost_core::profiling::scope("get_symbol_sources.batch_selector_resolution");
    let outcomes = map_request_batch(selected_symbols, |symbol| {
        if source_budget.is_exceeded() {
            return SourceLookupOutcome::BudgetExceeded;
        }
        let keep_going = || {
            !cancellation
                .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        };
        if !keep_going() {
            return cancelled_source_outcome(&symbol);
        }
        if symbol.starts_with("bifrost-model://")
            && let Some(outcome) =
                semantic_model_source_outcome(analyzer, token, &symbol, source_budget)
        {
            return if keep_going() {
                outcome
            } else {
                cancelled_source_outcome(&symbol)
            };
        }
        let selector = split_workspace_definition_selector(analyzer, &symbol);
        let file_anchored = matches!(selector, DefinitionSelector::FileAnchored { .. });
        let lookup_analyzer = match &selector {
            DefinitionSelector::FileAnchored { anchor, lookup } => {
                let Some(target) = analyzer_for_anchor(analyzer, anchor) else {
                    if let Some(outcome) = semantic_model_source_outcome_with_anchor(
                        analyzer,
                        token,
                        lookup,
                        Some(anchor),
                        source_budget,
                    ) {
                        return if keep_going() {
                            outcome
                        } else {
                            cancelled_source_outcome(&symbol)
                        };
                    }
                    return SourceLookupOutcome::NotFound(symbol_not_found_input(&symbol));
                };
                target
            }
            DefinitionSelector::Name(_) => analyzer,
        };
        // Exact fully-qualified lookup wins before file patterns, so a
        // canonical symbol containing `/` (e.g. a Go import path) is never
        // misrouted as a filesystem path, and real namespace symbols like
        // `fmt::formatter` are never stolen by path-selector parsing.
        let exact_scope =
            brokk_bifrost_core::profiling::scope(format!("get_symbol_sources.exact[{symbol}]"));
        let exact = resolve_scoped_selectable_definitions_bounded(
            lookup_analyzer,
            token,
            &symbol,
            resolution_budget(&keep_going),
            |analyzer, lookup| {
                exact_codeunit_resolution_bounded(analyzer, lookup, resolution_budget(&keep_going))
            },
        );
        // A miss here is superseded by the file-pattern and fuzzy stages below.
        let exact = match exact {
            Ok(resolution) if resolution.is(SelectableDefinitionResolution::is_found) => {
                resolution.answer(analyzer)
            }
            Ok(resolution) => {
                // An authored model hit stands in for the miss in the anchor
                // file, so the anchor's coverage is owed with it.
                if let DefinitionSelector::FileAnchored { anchor, lookup } =
                    split_workspace_definition_selector(analyzer, &symbol)
                    && let Some(outcome) = semantic_model_source_outcome_with_anchor(
                        analyzer,
                        token,
                        lookup,
                        Some(&anchor),
                        source_budget,
                    )
                {
                    resolution.answer(analyzer);
                    return if keep_going() {
                        outcome
                    } else {
                        cancelled_source_outcome(&symbol)
                    };
                }
                resolution.probe()
            }
            Err(stop) => return stopped_source_outcome(&symbol, stop),
        };
        match exact {
            SelectableDefinitionResolution::Resolved(code_units) => {
                let sources = if file_anchored {
                    source_blocks_for_resolved_units_with_budget(
                        lookup_analyzer,
                        token,
                        &code_units,
                        source_budget,
                    )
                } else {
                    preferred_source_blocks_for_resolved_units_with_budget(
                        lookup_analyzer,
                        token,
                        &code_units,
                        source_budget,
                    )
                };
                let sources = match sources {
                    Ok(sources) => sources,
                    Err(_) => return SourceLookupOutcome::BudgetExceeded,
                };
                if !keep_going() {
                    return cancelled_source_outcome(&symbol);
                }
                return if sources.is_empty() {
                    SourceLookupOutcome::NotFound(renderable_not_found_input(symbol))
                } else {
                    SourceLookupOutcome::Found(sources)
                };
            }
            SelectableDefinitionResolution::Ambiguous(item) => {
                return SourceLookupOutcome::Ambiguous(item);
            }
            SelectableDefinitionResolution::NotFound(_) => {
                if !keep_going() {
                    return cancelled_source_outcome(&symbol);
                }
            }
        }

        drop(exact_scope);

        let path_scope = brokk_bifrost_core::profiling::scope(format!(
            "get_symbol_sources.path_qualified[{symbol}]"
        ));
        // Slash-free dotted prefixes wait until the fuzzy stage misses (#22681).
        let path_selector = split_explicit_path_qualified_definition_selector(analyzer, &symbol);
        let explicit_path = path_selector.is_some();
        match path_selector {
            Some(PathQualifiedSelector::Resolved { anchor, lookup }) => {
                let outcome = match anchor_scoped_codeunit_resolution_bounded(
                    analyzer,
                    &anchor,
                    lookup,
                    resolution_budget(&keep_going),
                ) {
                    Err(stop) => stopped_source_outcome(&symbol, stop),
                    Ok(resolved) => file_anchored_symbol_sources_outcome(
                        analyzer,
                        token,
                        &symbol,
                        (anchor, lookup),
                        source_budget,
                        resolution_budget(&keep_going),
                        resolved.answer(analyzer),
                    ),
                };
                return if !keep_going() {
                    cancelled_source_outcome(&symbol)
                } else {
                    outcome
                };
            }
            Some(PathQualifiedSelector::DottedGuess { anchor, lookup }) => {
                if let Some(outcome) = dotted_guess_source_outcome(
                    analyzer,
                    token,
                    &symbol,
                    (anchor, lookup),
                    source_budget,
                    &keep_going,
                ) {
                    return outcome;
                }
            }
            Some(PathQualifiedSelector::AmbiguousPath(item)) => {
                return SourceLookupOutcome::AmbiguousPath(item);
            }
            Some(PathQualifiedSelector::Blocked { input, kind }) => {
                return SourceLookupOutcome::NotFound(blocked_not_found_input(input, kind));
            }
            None => {}
        }

        let is_go_receiver_selector = analyzer.languages().contains(&Language::Go)
            && looks_like_go_receiver_selector(&symbol);
        if is_go_receiver_selector {
            match resolve_scoped_selectable_definitions_bounded(
                analyzer,
                token,
                &symbol,
                FuzzyResolveBudget::unbounded(),
                |analyzer, lookup| Ok(exact_then_fuzzy_codeunit_resolution(analyzer, lookup)),
            )
            .expect("an unbounded selectable resolution has no stop condition")
            .answer_if(analyzer, SelectableDefinitionResolution::is_found)
            {
                SelectableDefinitionResolution::Resolved(code_units) => {
                    let sources = match source_blocks_for_resolved_units_with_budget(
                        analyzer,
                        token,
                        &code_units,
                        source_budget,
                    ) {
                        Ok(sources) => sources,
                        Err(_) => return SourceLookupOutcome::BudgetExceeded,
                    };
                    if !keep_going() {
                        return cancelled_source_outcome(&symbol);
                    }
                    return if sources.is_empty() {
                        SourceLookupOutcome::NotFound(renderable_not_found_input(symbol))
                    } else {
                        SourceLookupOutcome::Found(sources)
                    };
                }
                SelectableDefinitionResolution::Ambiguous(item) => {
                    return SourceLookupOutcome::Ambiguous(item);
                }
                SelectableDefinitionResolution::NotFound(_) => {
                    if !keep_going() {
                        return cancelled_source_outcome(&symbol);
                    }
                }
            }
        }

        drop(path_scope);

        let file_pattern_scope = brokk_bifrost_core::profiling::scope(format!(
            "get_symbol_sources.file_patterns[{symbol}]"
        ));
        let file_matches = resolve_file_patterns(
            analyzer,
            std::slice::from_ref(&symbol),
            Some(max_files_per_target),
        );
        if let Some(outcome) = file_pattern_source_outcome(
            analyzer,
            &symbol,
            file_matches,
            max_files_per_target,
            source_budget,
            &keep_going,
        ) {
            return outcome;
        }

        // File *shape* only decides how an unresolvable target is
        // reported; it must never gate symbol resolution. A real member
        // name can end in a segment that also spells a file extension --
        // Autofac's `Autofac.Builder.MetadataConfiguration.Properties`
        // reads as a `.properties` file to `looks_like_file_target` -- so
        // short-circuiting here reported "no workspace file matched" for a
        // symbol that resolves perfectly well, and the strictly more
        // specific spelling failed where the bare name was ambiguous
        // (#1196). The file-shaped diagnostics now live in the not-found
        // arm below, after resolution has had its say; `resolve_file_patterns`
        // above has already ruled out every real file for this input, so
        // the file reading is dead by the time we get here anyway.
        drop(file_pattern_scope);

        let _fuzzy_scope =
            brokk_bifrost_core::profiling::scope(format!("get_symbol_sources.fuzzy[{symbol}]"));
        let fuzzy = resolve_scoped_selectable_definitions_bounded(
            analyzer,
            token,
            &symbol,
            resolution_budget(&keep_going),
            |analyzer, lookup| {
                resolve_codeunit_fuzzy_bounded(analyzer, lookup, resolution_budget(&keep_going))
            },
        );
        let fuzzy = match fuzzy {
            Ok(resolution) => resolution,
            Err(stop) => return stopped_source_outcome(&symbol, stop),
        };
        // Every symbol stage missed: only now may a slash-free dotted prefix
        // name a file (#21197, #22681). The whole-input file patterns above
        // keep their precedence: an input naming a real file or directory is
        // that path, not a guess (#3505). A guess that answers replaces the
        // miss, which then owes no coverage.
        if !explicit_path
            && fuzzy.is(|found| !found.is_found())
            && let Some(path_selector) = dotted_slash_free_file_symbol_selector(analyzer, &symbol)
        {
            let outcome = match path_selector {
                PathQualifiedSelector::DottedGuess { anchor, lookup } => {
                    dotted_guess_source_outcome(
                        analyzer,
                        token,
                        &symbol,
                        (anchor, lookup),
                        source_budget,
                        &keep_going,
                    )
                }
                PathQualifiedSelector::AmbiguousPath(item) => {
                    Some(SourceLookupOutcome::AmbiguousPath(item))
                }
                PathQualifiedSelector::Blocked { input, kind } => Some(
                    SourceLookupOutcome::NotFound(blocked_not_found_input(input, kind)),
                ),
                PathQualifiedSelector::Resolved { .. } => {
                    unreachable!("a slash-free dotted prefix is only ever a guess")
                }
            };
            if let Some(outcome) = outcome {
                fuzzy.probe();
                return outcome;
            }
        }
        match fuzzy.answer(analyzer) {
            SelectableDefinitionResolution::Resolved(code_units) => {
                let sources = match preferred_source_blocks_for_resolved_units_with_budget(
                    analyzer,
                    token,
                    &code_units,
                    source_budget,
                ) {
                    Ok(sources) => sources,
                    Err(_) => return SourceLookupOutcome::BudgetExceeded,
                };
                if !keep_going() {
                    return cancelled_source_outcome(&symbol);
                }
                if sources.is_empty() {
                    SourceLookupOutcome::NotFound(renderable_not_found_input(symbol))
                } else {
                    SourceLookupOutcome::Found(sources)
                }
            }
            SelectableDefinitionResolution::Ambiguous(item) => SourceLookupOutcome::Ambiguous(item),
            SelectableDefinitionResolution::NotFound(target) => {
                if !keep_going() {
                    return cancelled_source_outcome(&symbol);
                }
                let _diagnostics_scope = brokk_bifrost_core::profiling::scope(format!(
                    "get_symbol_sources.not_found_diagnostics[{symbol}]"
                ));
                if let Some(outcome) =
                    semantic_model_source_outcome(analyzer, token, &symbol, source_budget)
                {
                    return if keep_going() {
                        outcome
                    } else {
                        cancelled_source_outcome(&symbol)
                    };
                }
                if !keep_going() {
                    return cancelled_source_outcome(&symbol);
                }
                if let Some(item) = unsupported_selector_shape_not_found_input(analyzer, &symbol) {
                    return SourceLookupOutcome::NotFound(item);
                }
                if !keep_going() {
                    return cancelled_source_outcome(&symbol);
                }
                if looks_like_file_target(&symbol) && !is_go_receiver_selector {
                    return SourceLookupOutcome::NotFound(file_not_found_input(symbol));
                }
                if !keep_going() {
                    return cancelled_source_outcome(&symbol);
                }
                SourceLookupOutcome::NotFound(target)
            }
        }
    });

    drop(_batch_scope);
    let _result_scope =
        brokk_bifrost_core::profiling::scope("get_symbol_sources.result_collection");
    let mut sources = Vec::new();
    let mut not_found = Vec::new();
    let mut ambiguous = Vec::new();
    let mut ambiguous_paths = Vec::new();
    let mut too_broad = Vec::new();
    let mut incomplete = Vec::new();
    for outcome in outcomes {
        match outcome {
            SourceLookupOutcome::Found(blocks) => {
                push_found_source_blocks(&mut sources, &mut incomplete, blocks);
            }
            SourceLookupOutcome::Partial {
                blocks,
                incomplete: partial_incomplete,
            } => {
                push_found_source_blocks(&mut sources, &mut incomplete, blocks);
                for item in partial_incomplete {
                    push_unique_incomplete(&mut incomplete, item);
                }
            }
            SourceLookupOutcome::NotFound(symbol) => not_found.push(symbol),
            SourceLookupOutcome::Ambiguous(item) => ambiguous.push(item),
            SourceLookupOutcome::AmbiguousPath(item) => ambiguous_paths.push(item),
            SourceLookupOutcome::TooBroad(item) => too_broad.push(item),
            SourceLookupOutcome::Cancelled(item) => {
                let _scope = brokk_bifrost_core::profiling::scope(
                    "get_symbol_sources.cancellation_partial_completion",
                );
                push_unique_incomplete(&mut incomplete, item);
            }
            SourceLookupOutcome::BudgetExceeded => {
                return Err(SymbolSourcesBudgetExceeded {
                    max_source_bytes: source_budget.max_source_bytes,
                });
            }
        }
    }

    if let Err(reason) = analyzer_query.read_completion() {
        match reason {
            ref reason
                if matches!(
                    reason.base_cause(),
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
                ) =>
            {
                if !incomplete
                    .iter()
                    .any(|item| item.reason == SymbolSourcesIncompleteReason::Cancelled)
                {
                    incomplete.push(SymbolSourcesIncomplete {
                        target: "query".to_owned(),
                        reason: SymbolSourcesIncompleteReason::Cancelled,
                        detail: None,
                    });
                }
            }
            reason => incomplete.push(SymbolSourcesIncomplete {
                target: "query".to_owned(),
                reason: SymbolSourcesIncompleteReason::ReadIncomplete,
                detail: Some(format!("{reason:?}")),
            }),
        }
    }

    let complete = incomplete.is_empty()
        && !cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled);
    Ok(SymbolSourcesResult {
        sources,
        not_found,
        ambiguous,
        complete,
        incomplete,
        ambiguous_paths,
        too_broad,
    })
}

fn semantic_model_source_outcome(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    symbol: &str,
    source_budget: &SourceByteBudget,
) -> Option<SourceLookupOutcome> {
    semantic_model_source_outcome_with_anchor(analyzer, token, symbol, None, source_budget)
}

fn semantic_model_source_disposition(
    matched: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayMatch<
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    >,
) -> brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition;
    if matches!(
        matched.disposition,
        SemanticModelOverlayDisposition::Open(_)
    ) {
        matched.disposition
    } else {
        match matched.records.as_slice() {
            [] => SemanticModelOverlayDisposition::Empty,
            [record] if !record.provenance.ambiguous => SemanticModelOverlayDisposition::Unique,
            _ => SemanticModelOverlayDisposition::Conflict,
        }
    }
}

fn semantic_model_source_outcome_with_anchor(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    symbol: &str,
    required_path: Option<&str>,
    source_budget: &SourceByteBudget,
) -> Option<SourceLookupOutcome> {
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let matched = match required_path {
        Some(path) => overlay.symbols_for_reference_in_file(symbol, path),
        None => overlay.symbols_for_reference(symbol),
    };
    let disposition = semantic_model_source_disposition(&matched);
    let records = matched.records;
    match disposition {
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique => {
            let model = &records[0];
            match &model.location {
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelLocation::Model(_) => {
                    let blocks = vec![semantic_model_source_block(model)];
                    match reserve_source_blocks(source_budget, &blocks) {
                        Ok(()) => Some(SourceLookupOutcome::Found(blocks)),
                        Err(_) => Some(SourceLookupOutcome::BudgetExceeded),
                    }
                }
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelLocation::Authored(anchor) => {
                    let units = analyzer_for_anchor(analyzer, &anchor.path)
                        .into_iter().flat_map(|target| target.definitions(&anchor.symbol))
                        .filter(|unit| {
                            unit.source()
                                .rel_path()
                                .to_string_lossy()
                                .replace('\\', "/")
                                == anchor.path
                        })
                        .collect::<Vec<_>>();
                    match preferred_source_blocks_for_resolved_units_with_budget(
                        analyzer,
                        token,
                        &units,
                        source_budget,
                    ) {
                        Ok(sources) if !sources.is_empty() => {
                            // Workspace-backed text retains workspace origin
                            // and its source freshness checks.
                            Some(SourceLookupOutcome::Found(sources))
                        }
                        Ok(_) => {
                            let blocks = vec![semantic_model_source_block(model)];
                            match reserve_source_blocks(source_budget, &blocks) {
                                Ok(()) => Some(SourceLookupOutcome::Found(blocks)),
                                Err(_) => Some(SourceLookupOutcome::BudgetExceeded),
                            }
                        }
                        Err(_) => Some(SourceLookupOutcome::BudgetExceeded),
                    }
                }
            }
        }
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict => {
            Some(SourceLookupOutcome::Ambiguous(AmbiguousSymbol {
                target: symbol.to_string(),
                matches: records
                    .iter()
                    .map(|record| record.location.identity().to_string())
                    .collect(),
                note: Some(
                    "conflicting active semantic-model declarations have no authoritative source"
                        .to_string(),
                ),
            }))
        }
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Empty => None,
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_) => Some(SourceLookupOutcome::Ambiguous(AmbiguousSymbol {
            target: symbol.to_string(),
            matches: records.iter().map(|record| record.location.identity().to_string()).collect(),
            note: Some("semantic-model source inventory is incomplete".to_string()),
        })),
    }
}

#[derive(Default)]
struct SourceRenderCache {
    cpp_identity: CppIdentityRenderCache,
    unclosed_constructs: UnclosedConstructCache,
    line_starts: HashMap<ProjectFile, std::rc::Rc<Vec<usize>>>,
    function_ranges_by_name:
        HashMap<(String, Language), HashMap<ProjectFile, Vec<SourceOccurrence>>>,
}

#[derive(Clone)]
struct SourceOccurrence {
    range: Range,
    role: Option<String>,
}

fn source_ranges_for_code_unit(
    analyzer: &dyn IAnalyzer,
    code_unit: &CodeUnit,
    render_cache: &mut SourceRenderCache,
) -> Vec<SourceOccurrence> {
    // The unit's own recorded ranges are the floor for every unit, function or
    // not. A function additionally unions the ranges of its same-name siblings
    // in the same file (a C++ header declaration and its body definition), but
    // that union is an addition, never a replacement: `definitions()` matches
    // on `in_declarations` alone, so a unit the resolver reached through the
    // wider `(in_declarations OR in_definition_lookup)` membership -- a JS
    // member assignment whose receiver is a local binding, such as
    // `angular.mock.$LogProvider` inside an IIFE -- has no row there at all.
    // Deriving its ranges only from `definitions()` rendered nothing, so a
    // selector the resolver had just printed answered not_found (#1057).
    let mut ranges: Vec<_> = render_cache
        .cpp_identity
        .definition_ranges(analyzer, code_unit, analyzer.ranges(code_unit))
        .into_iter()
        .map(|range| SourceOccurrence {
            role: render_cache
                .cpp_identity
                .occurrence_role(analyzer, code_unit, &range),
            range,
        })
        .collect();
    if !code_unit.is_function() {
        return ranges;
    }

    let fq_name = code_unit.fq_name();
    let cache_key = (
        fq_name.clone(),
        analyzer.file_dispatch_language(code_unit.source()),
    );
    if let Some(ranges_by_source) = render_cache.function_ranges_by_name.get(&cache_key) {
        extend_with_sibling_ranges(&mut ranges, ranges_by_source, code_unit.source());
        return ranges;
    }

    // A broad macro or function name can resolve to many files. Collect each
    // candidate range set once per name. Looking up all same-name definitions
    // again for every file is quadratic on generated amalgamations such as
    // Phalcon's PHP_METHOD declarations.
    let mut ranges_by_source: HashMap<ProjectFile, Vec<SourceOccurrence>> = HashMap::default();
    // Only ranges in this file are consumed below, so querying another
    // language's delegate cannot contribute to the result.
    let anchor = rel_path_string(code_unit.source());
    let target = analyzer_for_anchor(analyzer, &anchor).unwrap_or(analyzer);
    for candidate in target.definitions(&fq_name) {
        ranges_by_source
            .entry(candidate.source().clone())
            .or_default()
            .extend(analyzer.ranges(&candidate).into_iter().map(|range| {
                SourceOccurrence {
                    // Sibling ranges belong to their exact overload. The caller
                    // renders the same-name family once, so retain each owner's
                    // canonical role before combining the physical occurrences.
                    role: render_cache
                        .cpp_identity
                        .occurrence_role(analyzer, &candidate, &range),
                    range,
                }
            }));
    }
    extend_with_sibling_ranges(&mut ranges, &ranges_by_source, code_unit.source());
    render_cache
        .function_ranges_by_name
        .insert(cache_key, ranges_by_source);
    ranges
}

/// Append this file's same-name declaration ranges to the unit's own. The sole
/// caller sorts and dedups by `(start_byte, end_byte)` before rendering, so the
/// overlap between the two sets needs no handling here.
fn extend_with_sibling_ranges(
    ranges: &mut Vec<SourceOccurrence>,
    ranges_by_source: &HashMap<ProjectFile, Vec<SourceOccurrence>>,
    source: &ProjectFile,
) {
    if let Some(siblings) = ranges_by_source.get(source) {
        ranges.extend(siblings.iter().cloned());
    }
}

fn source_blocks_for_code_unit_with_cache(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    code_unit: &CodeUnit,
    include_comments: bool,
    render_cache: &mut SourceRenderCache,
    source_budget: &SourceByteBudget,
) -> Result<Vec<SourceBlock>, SymbolSourcesBudgetExceeded> {
    let Some(content) = analyzer.indexed_source(code_unit.source()) else {
        return Ok(Vec::new());
    };

    let language = language_for_target(code_unit);
    let canonical_selector = render_cache
        .cpp_identity
        .canonical_selector(analyzer, token, code_unit);
    let inside_unclosed_construct =
        render_cache
            .unclosed_constructs
            .around(analyzer, code_unit, content.len());
    let note = inside_unclosed_construct.as_ref().map(|construct| {
        format!(
            "Placed by parser recovery: the parse of this file ended inside a construct it never closed, opened at byte {} (line {}), so this declaration's scope and nesting may be wrong.",
            construct.start_byte, construct.line
        )
    });

    let mut ranges = source_ranges_for_code_unit(analyzer, code_unit, render_cache);
    ranges.sort_by_key(|occurrence| (occurrence.range.start_byte, occurrence.range.end_byte));
    // definitions() can return the same candidate through multiple identity
    // paths; identical ranges render identical blocks, so drop the repeats
    // before paying for text extraction.
    ranges.dedup_by_key(|occurrence| (occurrence.range.start_byte, occurrence.range.end_byte));

    // The line-start table is derived data of the immutable indexed content;
    // compute it once per file per tool call instead of twice per range
    // (#1689: two full-file scans per range dominated get_symbol_sources on
    // multi-megabyte generated files).
    let line_starts = render_cache
        .line_starts
        .entry(code_unit.source().clone())
        .or_insert_with(|| std::rc::Rc::new(compute_line_starts(&content)))
        .clone();

    let mut blocks = Vec::new();
    for SourceOccurrence {
        range,
        role: occurrence_role,
    } in ranges
    {
        let start_byte = if include_comments {
            expanded_comment_start(language, &content, range.start_byte)
        } else {
            range.start_byte
        };
        let Some(source) = content.get(start_byte..range.end_byte) else {
            continue;
        };
        if source.is_empty() {
            continue;
        }

        // Reserve the indexed fragment before cloning it. A broad symbol can
        // resolve thousands of generated definitions. Do not allocate their
        // text after the transport limit can no longer contain the response.
        if !source_budget.reserve(source.len()) {
            return Err(SymbolSourcesBudgetExceeded {
                max_source_bytes: source_budget.max_source_bytes,
            });
        }
        let mut text = analyzer.render_source_fragment(
            code_unit,
            source.to_string(),
            range.start_byte.saturating_sub(start_byte),
        );
        if text.len() > source.len() {
            if !source_budget.reserve(text.len() - source.len()) {
                return Err(SymbolSourcesBudgetExceeded {
                    max_source_bytes: source_budget.max_source_bytes,
                });
            }
        } else {
            source_budget.release(source.len() - text.len());
        }

        let start_line = find_line_index_for_offset(&line_starts, start_byte) + 1;
        blocks.push(SourceBlock {
            origin: SourceOrigin::Workspace,
            label: display_symbol_for_target(analyzer, code_unit),
            path: rel_path_string(code_unit.source()),
            start_line,
            // Same CR-aware line table as start_line: the line-start index
            // counts both \n and CR-only row starts (#1431).
            end_line: find_line_index_for_offset(&line_starts, range.end_byte.saturating_sub(1))
                + 1,
            text: std::mem::take(&mut text),
            canonical_selector: canonical_selector.clone(),
            occurrence_role,
            presentation: None,
            note: note.clone(),
            semantic_model: None,
            inside_unclosed_construct: inside_unclosed_construct.clone(),
        });
    }
    Ok(blocks)
}

fn reserve_source_blocks(
    source_budget: &SourceByteBudget,
    blocks: &[SourceBlock],
) -> Result<(), SymbolSourcesBudgetExceeded> {
    for block in blocks {
        if !source_budget.reserve(block.text.len()) {
            return Err(SymbolSourcesBudgetExceeded {
                max_source_bytes: source_budget.max_source_bytes,
            });
        }
    }
    Ok(())
}

struct FileSourceBlocks {
    blocks: Vec<SourceBlock>,
    incomplete: Vec<SymbolSourcesIncomplete>,
}

fn push_unique_incomplete(
    incomplete: &mut Vec<SymbolSourcesIncomplete>,
    item: SymbolSourcesIncomplete,
) {
    if !incomplete
        .iter()
        .any(|existing| existing.target == item.target && existing.reason == item.reason)
    {
        incomplete.push(item);
    }
}

fn push_found_source_blocks(
    sources: &mut Vec<SourceBlock>,
    incomplete: &mut Vec<SymbolSourcesIncomplete>,
    blocks: Vec<SourceBlock>,
) {
    for block in &blocks {
        if block.inside_unclosed_construct.is_some() {
            push_unique_incomplete(
                incomplete,
                SymbolSourcesIncomplete {
                    target: block.label.clone(),
                    reason: SymbolSourcesIncompleteReason::InsideUnclosedConstruct,
                    detail: None,
                },
            );
        }
    }
    sources.extend(dedup_source_blocks(blocks));
}

fn source_blocks_for_files_with_budget(
    analyzer: &dyn IAnalyzer,
    files: Vec<ProjectFile>,
    source_budget: &SourceByteBudget,
) -> Result<FileSourceBlocks, SymbolSourcesBudgetExceeded> {
    let _scope = brokk_bifrost_core::profiling::scope("get_symbol_sources.source_extraction");
    let mut blocks = Vec::new();
    let mut incomplete = Vec::new();
    for file in files {
        if let Some(block) =
            file_outline_source_block(analyzer, &file, file_outline_source_note(&file), None, None)
        {
            blocks.push(block);
            continue;
        }

        match fallback_source_block(analyzer, &file) {
            Ok(Some(block)) => blocks.push(block),
            Ok(None) => {}
            Err(err) => incomplete.push(SymbolSourcesIncomplete {
                target: rel_path_string(&file),
                reason: SymbolSourcesIncompleteReason::SourceUnavailable,
                detail: Some(err.to_string()),
            }),
        }
    }
    reserve_source_blocks(source_budget, &blocks)?;
    Ok(FileSourceBlocks { blocks, incomplete })
}

pub(crate) fn file_outline_source_block(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    note: String,
    label: Option<String>,
    presentation: Option<String>,
) -> Option<SourceBlock> {
    let text = analyzer.list_top_level_symbols(file);
    if text.trim().is_empty() {
        return None;
    }
    let end_line = text.lines().count().max(1);
    let path = rel_path_string(file);
    Some(SourceBlock {
        origin: SourceOrigin::Workspace,
        label: label.unwrap_or_else(|| path.clone()),
        path,
        start_line: 1,
        end_line,
        text,
        canonical_selector: None,
        occurrence_role: None,
        presentation,
        note: Some(note),
        semantic_model: None,
        inside_unclosed_construct: None,
    })
}

pub(crate) fn file_outline_source_note(file: &ProjectFile) -> String {
    if UsageEcosystem::of(language_for_file(file)).is_module_scoped() {
        "file target: showing a flat outline of top-level symbols, not the full source; pass a symbol name for its full body (for JS/TS module-scoped symbols, use the full relative path selector such as src/plugin/relativeTime/index.js#default), or use get_summaries for structured summaries"
            .to_string()
    } else {
        "file target: showing a flat outline of top-level symbols, not the full source; pass a symbol name for its full body, or use get_summaries for structured summaries"
            .to_string()
    }
}

fn fallback_source_block(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> std::io::Result<Option<SourceBlock>> {
    let elements = include_fallback_elements(analyzer, file)?;
    if elements.is_empty() {
        return Ok(excerpt_fallback_element(analyzer, file)?
            .map(|(sampled, note)| excerpt_source_block(sampled, note)));
    }
    let start_line = elements
        .iter()
        .map(|element| element.start_line)
        .min()
        .unwrap_or(1);
    let end_line = elements
        .iter()
        .map(|element| element.end_line)
        .max()
        .unwrap_or(start_line);
    let text = elements
        .into_iter()
        .map(|element| element.text)
        .collect::<Vec<_>>()
        .join("\n");
    let path = rel_path_string(file);
    Ok(Some(SourceBlock {
        origin: SourceOrigin::Workspace,
        label: path.clone(),
        path,
        start_line,
        end_line,
        text,
        canonical_selector: None,
        occurrence_role: None,
        presentation: None,
        note: Some(
            "no indexed declarations found in this file; showing its top-level #include lines, not the full source"
                .to_string(),
        ),
        semantic_model: None,
        inside_unclosed_construct: None,
    }))
}

fn excerpt_source_block(sampled: SummaryElement, note: String) -> SourceBlock {
    SourceBlock {
        origin: SourceOrigin::Workspace,
        label: sampled.path.clone(),
        path: sampled.path,
        start_line: sampled.start_line,
        end_line: sampled.end_line,
        text: sampled.text,
        canonical_selector: None,
        occurrence_role: None,
        presentation: sampled.presentation,
        note: Some(note),
        semantic_model: None,
        inside_unclosed_construct: None,
    }
}

pub(crate) const MAX_MODULE_OUTLINE_FILES: usize = 10;

pub(crate) fn module_file_listing_blocks(
    analyzer: &dyn IAnalyzer,
    code_units: &[CodeUnit],
) -> Vec<SourceBlock> {
    let mut seen = BTreeSet::new();
    let mut files = Vec::new();
    for code_unit in code_units {
        // Every file that declares this module, which is what the outline
        // lists. `definitions` cannot answer it: its definition ordering keeps
        // one module per name on purpose. Scanning `all_declarations` for the
        // name instead hydrated the whole workspace -- 1.7 s and 360k units on
        // this repository -- to keep the handful that match (#2880).
        let mut definitions = analyzer
            .declarations_sharing_name(code_unit)
            .into_iter()
            .filter(|definition| definition.is_module() || is_scala_object_like(definition))
            .collect::<Vec<_>>();
        if definitions.is_empty() {
            definitions.push(code_unit.clone());
        }
        for definition in definitions {
            let file = definition.source().clone();
            if seen.insert(file.clone()) {
                files.push((file, display_symbol_for_target(analyzer, code_unit)));
            }
        }
    }

    let omitted = files.len().saturating_sub(MAX_MODULE_OUTLINE_FILES);
    files
        .into_iter()
        .take(MAX_MODULE_OUTLINE_FILES)
        .map(|(file, label)| {
            let note = module_outline_source_note(&file, omitted);
            file_outline_source_block(
                analyzer,
                &file,
                note.clone(),
                Some(label.clone()),
                Some("file_listing".to_string()),
            )
            .unwrap_or_else(|| {
                let path = rel_path_string(&file);
                SourceBlock {
                    origin: SourceOrigin::Workspace,
                    label,
                    path,
                    start_line: 1,
                    end_line: 1,
                    text: String::new(),
                    canonical_selector: None,
                    occurrence_role: None,
                    presentation: Some("file_listing".to_string()),
                    note: Some(note),
                    semantic_model: None,
                    inside_unclosed_construct: None,
                }
            })
        })
        .collect()
}

fn semantic_model_source_block(
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
) -> SourceBlock {
    let (heading, locator, note) = match &symbol.location {
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelLocation::Model(_) => (
            "Modeled declaration (not authored source)",
            String::new(),
            "This is a typed semantic-model description, not generated or authored source text.",
        ),
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelLocation::Authored(
            anchor,
        ) => (
            "External authored declaration",
            format!("\nSource locator: {}#{}", anchor.path, anchor.symbol),
            "The pack preserves an authored external source locator, but that archive entry is not a workspace file; showing its typed semantic description.",
        ),
    };
    let signature = symbol
        .signature
        .as_deref()
        .map(|signature| format!("\nSignature: {signature}"))
        .unwrap_or_default();
    let text = format!(
        "{heading}\nSymbol: {}\nKind: {:?}{}{locator}\nOrigin: {:?}\nPack: {}@{}\nProducer: {}@{}\nRecord: {}\nRule: {}\nProof: {:?}\nCompleteness: {:?}\nAmbiguous: {}\nActivation: {}\nMatched evidence: {:?}",
        symbol.qualified_name,
        symbol.kind,
        signature,
        symbol.provenance.origin,
        symbol.provenance.pack_id,
        symbol.provenance.pack_version,
        symbol.provenance.producer,
        symbol.provenance.producer_version,
        symbol.provenance.record_id,
        symbol.provenance.rule_id.as_deref().unwrap_or("none"),
        symbol.provenance.proof,
        symbol.provenance.completeness,
        symbol.provenance.ambiguous,
        symbol.provenance.activation.reason,
        symbol.provenance.activation.matched_evidence,
    );
    let range = symbol.location.range();
    SourceBlock {
        origin: SourceOrigin::SemanticModel,
        label: symbol.qualified_name.clone(),
        path: symbol.location.identity().to_string(),
        start_line: range.start_line,
        end_line: range.end_line,
        text,
        canonical_selector: Some(symbol.location.identity().to_string()),
        occurrence_role: None,
        presentation: Some("semantic_model".to_string()),
        note: Some(note.to_string()),
        semantic_model: Some(symbol.provenance.clone()),
        inside_unclosed_construct: None,
    }
}

pub(crate) fn module_outline_source_note(
    file: &ProjectFile,
    omitted_defining_files: usize,
) -> String {
    let mut note = if UsageEcosystem::of(language_for_file(file)).is_module_scoped() {
        "module target: showing an outline of top-level symbols, not a full source body; pass a member symbol using path#symbol for module-scoped JS/TS, or use get_summaries for structured summaries"
            .to_string()
    } else {
        "module target: showing an outline of top-level symbols, not a full source body; pass a member symbol for its full body, or use get_summaries for structured summaries"
            .to_string()
    };
    if omitted_defining_files > 0 {
        note.push_str(&format!(
            "; omitted {omitted_defining_files} additional defining files, so pass a more specific member symbol or file path to target them"
        ));
    }
    note
}

pub(crate) fn dedup_source_blocks(blocks: Vec<SourceBlock>) -> Vec<SourceBlock> {
    let mut seen = BTreeSet::new();
    let mut deduped = Vec::new();
    for block in blocks {
        let key = (
            block.label.clone(),
            block.path.clone(),
            block.start_line,
            block.end_line,
            block.text.clone(),
            block.canonical_selector.clone(),
            block.occurrence_role.clone(),
            block.presentation.clone(),
        );
        if seen.insert(key) {
            deduped.push(block);
        }
    }
    deduped
}

pub(crate) fn is_file_listing_target(code_unit: &CodeUnit) -> bool {
    code_unit.is_module()
}

pub(crate) fn is_ancestor_target(code_unit: &CodeUnit) -> bool {
    code_unit.is_class() || code_unit.is_module()
}

pub(crate) fn expanded_comment_start(language: Language, source: &str, start_byte: usize) -> usize {
    if language == Language::Python {
        return brokk_bifrost_python::declarations::python_expanded_comment_start(
            source, start_byte,
        );
    }
    // Share the analyzer's comment-walk so both source-rendering paths agree on
    // what counts as a declaration's attached comment block (and inherit fixes
    // like the blank-line terminator that excludes file-level license headers).
    brokk_bifrost_core::analyzer::tree_walk::expanded_comment_start(language, source, start_byte)
}

#[cfg(test)]
mod excerpt_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
    use brokk_bifrost_core::CancellationToken;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#12608: both file lookups silently dropped unreadable excerpts")]
    fn unreadable_excerpt_preserves_readable_sibling() {
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("good.h", "// readable note\n")
            .file("bad.h", "// unavailable note\n")
            .build();
        let path = project.root().join("bad.h");
        // Retained decoded text cannot stand in for these raw bytes.
        std::fs::write(&path, b"// unavailable note \xff\n").unwrap();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let pinned = workspace
            .pin_current_view(&CancellationToken::new())
            .unwrap();
        let analyzer = pinned.analyzer().analyzer();
        std::fs::write(&path, b"// \xff\x00").unwrap();
        assert!(
            analyzer
                .project()
                .read_source(&project.file("bad.h"))
                .is_err()
        );

        let targets = vec!["bad.h".to_string(), "good.h".to_string()];
        let sources = get_symbol_sources(
            analyzer,
            SymbolLookupParams {
                symbols: targets.clone(),
            },
        );
        let summaries = get_summaries(analyzer, SummariesParams { targets });
        assert!(
            !sources.complete && !summaries.complete,
            "{sources:?} {summaries:?}"
        );
        assert!(sources.not_found.is_empty() && summaries.not_found.is_empty());
        assert_eq!(sources.incomplete.len(), 1);
        assert_eq!(sources.incomplete[0].target, "bad.h");
        assert_eq!(
            sources.incomplete[0].reason,
            SymbolSourcesIncompleteReason::SourceUnavailable
        );
        assert_eq!(
            summaries.incomplete_reason,
            Some(SummaryIncompleteReason::SourceUnavailable)
        );
        assert_eq!(sources.sources.len(), 1);
        assert_eq!(sources.sources[0].path, "good.h");
        assert_eq!(summaries.summaries.len(), 1);
        assert_eq!(summaries.summaries[0].path, "good.h");
        assert_eq!(summaries.summaries[0].elements[0].kind, "excerpt");
    }
}

#[cfg(test)]
mod lazy_path_qualified_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerConfig, ResolutionEnsureOutcome, WorkspaceAnalyzer,
    };
    use brokk_bifrost_core::CancellationToken;

    #[test]
    fn python_member_with_js_extension_resolves_without_preparing_rust() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='source_mixed'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub struct RustMarker;\n")
            .file(
                "src/widget.py",
                "class Widget:\n    def js(self):\n        return 42\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let token = CancellationToken::new();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::Python], &token, &token)
                .unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        let pinned = workspace.pin_current_view(&token).unwrap();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let snapshot = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .clone();
        let stamp = store.publication_stamp();
        for target in ["src/widget.py::Widget.js", "src/widget.py:Widget.js"] {
            let answer = get_symbol_sources(
                pinned.analyzer().analyzer(),
                SymbolLookupParams {
                    symbols: vec![target.into()],
                },
            );
            assert!(
                answer.complete && answer.not_found.is_empty(),
                "{target}: {answer:?}"
            );
            assert!(
                answer
                    .sources
                    .iter()
                    .any(|source| source.path == "src/widget.py" && source.text.contains("def js")),
                "{answer:?}"
            );
        }
        assert_eq!(store.publication_stamp(), stamp);
        assert!(!store.rust_resolution_context_ready(&snapshot).unwrap());
        assert!(matches!(
            pinned
                .analyzer()
                .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
                .unwrap(),
            ResolutionEnsureOutcome::NotPrepared { .. }
        ));
    }

    #[test]
    fn jsx_with_typescript_only_delegate_leaves_rust_cold() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='jsx_mixed'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub struct RustMarker;\n")
            .file("src/anchor.ts", "export class Anchor {}\n")
            .file(
                "src/view.jsx",
                "export function View() { return <div/>; }\n",
            )
            .build();
        let workspace = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
            &std::collections::BTreeSet::from([Language::Rust, Language::TypeScript]),
        )
        .unwrap();
        assert!(
            workspace
                .analyzer()
                .languages()
                .contains(&Language::TypeScript)
        );
        assert!(
            !workspace
                .analyzer()
                .languages()
                .contains(&Language::JavaScript)
        );
        let token = CancellationToken::new();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::TypeScript], &token, &token)
                .unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        let pinned = workspace.pin_current_view(&token).unwrap();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let snapshot = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .clone();
        let stamp = store.publication_stamp();
        let answer = get_symbol_sources(
            pinned.analyzer().analyzer(),
            SymbolLookupParams {
                symbols: vec!["src/view.jsx".into()],
            },
        );
        assert!(answer.complete, "{answer:?}");
        assert!(
            !answer.sources.is_empty() || !answer.not_found.is_empty(),
            "{answer:?}"
        );
        assert_eq!(store.publication_stamp(), stamp);
        assert!(!store.rust_resolution_context_ready(&snapshot).unwrap());
        assert!(matches!(
            pinned
                .analyzer()
                .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
                .unwrap(),
            ResolutionEnsureOutcome::NotPrepared { .. }
        ));
    }
}
