use brokk_bifrost_analysis::analyzer::common::display_identifier_for_target;

use brokk_bifrost_analysis::analyzer::common::display_parent_symbol_for_target;

use brokk_bifrost_analysis::analyzer::common::display_symbol_for_target;

use brokk_bifrost_analysis::analyzer::common::display_symbol_name;

use brokk_bifrost_analysis::analyzer::common::is_scala_object_like;

use brokk_bifrost_core::analyzer::common::language_for_file;

use brokk_bifrost_core::analyzer::common::language_for_target;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::common::parent_fq_name_for_target;

use brokk_bifrost_analysis::analyzer::common::prefetch_display_symbols;

use brokk_bifrost_analysis::analyzer::declaration_range::DeclarationNameRangeContext;

use brokk_bifrost_analysis::analyzer::declaration_range::code_unit_declaration_name_range;

use brokk_bifrost_analysis::analyzer::languages::language_support_for_hook;

use brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalDefinition;

use brokk_bifrost_analysis::analyzer::symbol_lookup::CodeUnitResolution;

use brokk_bifrost_analysis::analyzer::symbol_lookup::FuzzyResolveBudget;

use brokk_bifrost_analysis::analyzer::symbol_lookup::FuzzyResolveStop;

use brokk_bifrost_analysis::analyzer::symbol_lookup::is_bare_symbol_query;

use brokk_bifrost_analysis::analyzer::symbol_lookup::resolve_codeunit_exact;

use brokk_bifrost_analysis::analyzer::symbol_lookup::resolve_codeunit_fuzzy;

use brokk_bifrost_analysis::analyzer::symbol_lookup::resolve_codeunit_fuzzy_bounded;

use brokk_bifrost_analysis::analyzer::symbol_lookup::resolve_enclosing_codeunits;

use brokk_bifrost_analysis::analyzer::symbol_lookup::strip_trailing_call_suffix;

use brokk_bifrost_core::analyzer::test_paths;

use brokk_bifrost_analysis::analyzer::usages::get_definition::SCALA_UNSUPPORTED_CALL_TARGET_SHAPE;

use brokk_bifrost_analysis::analyzer::usages::get_definition::SCALA_UNSUPPORTED_RECEIVER;

use brokk_bifrost_core::analyzer::usages::reference_site::reference_target_match_offsets;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageCatalog;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::WorkspaceUsageNode;

use brokk_bifrost_analysis::analyzer::usages::workspace_graph::is_graph_declaration;

use brokk_bifrost_analysis::analyzer::usages::traits::CandidateFileProvider;

use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_FILES;

use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_USAGES;

use brokk_bifrost_analysis::analyzer::usages::candidates::ExplicitCandidateProvider;

use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

use brokk_bifrost_analysis::analyzer::usages::finder::ReferenceEngine;

use brokk_bifrost_analysis::analyzer::usages::finder::UsageFinder;

use brokk_bifrost_core::analyzer::usages::model::UsageHit;

use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;

use brokk_bifrost_core::analyzer::usages::model::UsageHitSurface;

use brokk_bifrost_analysis::analyzer::usages::finder::UsageQueryCompletion;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::CodeUnitType;

use brokk_bifrost_core::analyzer::model::DeclarationKind;

use brokk_bifrost_go::packages::GO_MODULE_SCOPE_SEGMENT;

use brokk_bifrost_go::packages::GoModuleRoot;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolPatternBatch;

use brokk_bifrost_core::analyzer::project::SubsetCoverage;

use brokk_bifrost_core::analyzer::model::SummaryFileProjection;

use brokk_bifrost_go::packages::go_module_roots;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use crate::model_context;

pub use brokk_bifrost_analysis::navigation::NavigationOperation;

use brokk_bifrost_analysis::path_utils::AmbiguousPathInput;

use brokk_bifrost_analysis::path_utils::ResolvedFileInput;

use brokk_bifrost_analysis::path_utils::WorkspaceFileResolver;

use brokk_bifrost_analysis::path_utils::WorkspacePathSelector;

use brokk_bifrost_core::path_utils::has_drive_letter_prefix;

use brokk_bifrost_core::path_utils::selector_has_glob_syntax;

use brokk_bifrost_core::path_utils::normalize_pattern;

use brokk_bifrost_core::path_utils::percent_decode;

use brokk_bifrost_core::path_utils::rel_path_string;

use brokk_bifrost_analysis::path_utils::workspace_directory_path;

use brokk_bifrost_core::path_utils::workspace_rel_path;

use brokk_bifrost_core::profiling;

pub use crate::relevance::MostRelevantFilesRankingMode;

use crate::relevance::DEFAULT_RECENCY_HALF_LIFE;

use crate::relevance::MostRelevantProjectFilesOutcome;

use crate::relevance::most_important_project_files;

use crate::relevance::most_important_project_files_with_cancellation;

use crate::relevance::most_relevant_project_files_history_only;

use crate::relevance::most_relevant_project_files_with_half_life;

use crate::relevance::most_relevant_project_files_with_ranking_mode_and_cancellation;

use brokk_bifrost_core::text_utils::compute_line_starts;

use brokk_bifrost_core::text_utils::find_line_index_for_offset;

use brokk_bifrost_core::text_utils::render_location_diagnostic;
use glob::Pattern;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, OnceLock};

mod definitions;
pub mod lsp;
pub(crate) mod navigation;
#[cfg(test)]
mod navigation_schema_tests;
pub(crate) mod scan_usages;
pub(crate) mod selectors;
pub(crate) mod sources;
pub(crate) mod summaries;
#[cfg(test)]
mod tests;

/// Compose a caller's token with the enclosing query's token, retaining the
/// caller's phase and result observers when both are present.
pub(crate) fn observing_inherited_cancellation(
    analyzer: &dyn IAnalyzer,
    explicit: Option<&CancellationToken>,
) -> Option<CancellationToken> {
    let inherited = analyzer
        .active_query_cancellation()
        .or_else(brokk_bifrost_analysis::analyzer::i_analyzer::current_query_cancellation);
    match (explicit, inherited) {
        (Some(explicit), Some(inherited)) => {
            Some(explicit.combined_with_observing_self(&inherited))
        }
        (Some(explicit), None) => Some(explicit.clone()),
        (None, inherited) => inherited,
    }
}

// `refresh_result` and `looks_like_file_target` below (this file's own
// cross-family helpers) reach into `selectors` for these two.

use crate::searchtools::selectors::language_name;

use crate::searchtools::selectors::likely_file_target_extension;

// Internal wiring: hoist the handful of child-module items the moved test
// module (tests.rs) still reaches via a bare `super::name` path, exactly as
// it did when this was one flat file. This is private (not part of the
// external crate/pub surface below) and only referenced under `#[cfg(test)]`.

// Re-export the exact previous public/pub(crate) surface of `searchtools.rs`
// so that `crate::searchtools::X` keeps resolving for every existing
// consumer path unchanged.

pub use crate::searchtools::definitions::DefinitionByReferenceLookupResult;

pub use crate::searchtools::definitions::DefinitionContextReferenceQuery;

pub use crate::searchtools::definitions::DefinitionReferenceSite;

pub use crate::searchtools::definitions::GetDefinitionByReferenceParams;

pub use crate::searchtools::definitions::GetDefinitionByReferenceResult;

pub use crate::searchtools::definitions::get_definitions_by_reference;

pub use crate::searchtools::definitions::get_definitions_by_reference_with_cancellation;

pub use crate::searchtools::navigation::DeclarationLookupResult;

pub use crate::searchtools::navigation::DefinitionLookupResult;

pub use crate::searchtools::navigation::DefinitionReferenceQuery;

pub use crate::searchtools::navigation::GetDeclarationResult;

pub use crate::searchtools::navigation::GetDefinitionParams;

pub use crate::searchtools::navigation::GetDefinitionResult;
#[cfg(feature = "test-support")]
pub use crate::searchtools::navigation::get_prepared_definitions_for_test;
#[cfg(feature = "test-support")]
pub use crate::searchtools::navigation::set_navigation_resolved_hook;

pub use crate::searchtools::navigation::GetTypeParams;

pub use crate::searchtools::navigation::GetTypeResult;

pub use crate::searchtools::navigation::RenameFileEdits;

pub use crate::searchtools::navigation::RenameSymbolParams;

pub use crate::searchtools::navigation::RenameSymbolResult;

pub use crate::searchtools::navigation::RenameSymbolTarget;

pub use crate::searchtools::navigation::RenameTextEdit;

pub use crate::searchtools::navigation::SearchSymbolHit;

pub use crate::searchtools::navigation::SearchSymbolsFile;

pub use crate::searchtools::navigation::SearchSymbolsParams;

pub use crate::searchtools::navigation::SearchSymbolsResult;

pub use crate::searchtools::navigation::SymbolAncestors;

pub use crate::searchtools::navigation::SymbolAncestorsResult;

pub use crate::searchtools::navigation::SymbolLocation;

pub use crate::searchtools::navigation::SymbolLocationsResult;

pub use crate::searchtools::navigation::SymbolLookupParams;

pub use crate::searchtools::navigation::TooManySymbolMatches;

pub use crate::searchtools::navigation::TypeLookupCandidate;

pub use crate::searchtools::navigation::TypeLookupResult;

pub use crate::searchtools::navigation::TypeReferenceQuery;

pub use crate::searchtools::navigation::get_declarations_by_location;

pub use crate::searchtools::navigation::get_definitions_by_location;

pub use crate::searchtools::navigation::get_symbol_ancestors;

pub use crate::searchtools::navigation::get_symbol_locations;

pub use crate::searchtools::navigation::get_type_by_location;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use crate::searchtools::navigation::{ObservedDefinition, observe_definition_pass};

pub use crate::searchtools::navigation::rename_symbol;

pub use crate::searchtools::navigation::search_symbols;

pub use crate::searchtools::navigation::search_symbols_with_cancellation;

pub use crate::searchtools::navigation::get_declarations_by_location_with_cancellation;

pub use crate::searchtools::navigation::get_definitions_by_location_with_cancellation;

pub use crate::searchtools::navigation::get_symbol_locations_with_cancellation;

pub use crate::searchtools::scan_usages::AmbiguousUsageCandidate;

pub use crate::searchtools::scan_usages::AmbiguousUsageCandidateDetail;

pub use crate::searchtools::scan_usages::AmbiguousUsageSymbol;

pub use crate::searchtools::scan_usages::ClassifyTestFilesParams;

pub use crate::searchtools::scan_usages::ClassifyTestFilesResult;

pub use brokk_bifrost_store::analyzer::store::resolution_operation::graph_stage::GraphFileSkipReason;

pub use crate::searchtools::scan_usages::ScanUsagesAbsenceCaveat;

pub use crate::searchtools::scan_usages::ScanUsagesByLocationParams;

pub use crate::searchtools::scan_usages::ScanUsagesByReferenceParams;

pub use crate::searchtools::scan_usages::ScanUsagesCandidateFilesSample;

pub use crate::searchtools::scan_usages::ScanUsagesEntry;

pub use crate::searchtools::scan_usages::ScanUsagesIncompleteReason;

pub use crate::searchtools::scan_usages::ScanUsagesInput;

pub use crate::searchtools::scan_usages::ScanUsagesInputKind;

pub use crate::searchtools::scan_usages::ScanUsagesResult;

pub use crate::searchtools::scan_usages::ScanUsagesScope;

pub use crate::searchtools::scan_usages::ScanUsagesStatus;

pub use crate::searchtools::scan_usages::ScanUsagesSummary;

pub use crate::searchtools::scan_usages::ScanUsagesTarget;

pub use crate::searchtools::scan_usages::ScanUsagesTargetSuggestion;

pub use crate::searchtools::scan_usages::SymbolUsages;

pub use crate::searchtools::scan_usages::TestFileClassification;

pub use crate::searchtools::scan_usages::TestFileKind;

pub use crate::searchtools::scan_usages::TooManyCallsitesInfo;

pub use crate::searchtools::scan_usages::TooManyResolutionCandidates;

pub use crate::searchtools::scan_usages::UsageEnclosingCount;

pub use crate::searchtools::scan_usages::UsageFailureInfo;

pub use crate::searchtools::scan_usages::UsageFileGroup;

pub use crate::searchtools::scan_usages::UsageGraphCallSite;

pub use crate::searchtools::scan_usages::UsageGraphEdge;

pub use crate::searchtools::scan_usages::UsageGraphFileNote;

pub use crate::searchtools::scan_usages::UsageGraphIncompleteReason;
pub use crate::searchtools::scan_usages::UsageGraphScopeObligation;

pub use crate::searchtools::scan_usages::UsageGraphImplicitCallers;

pub use crate::searchtools::scan_usages::UsageGraphNode;

pub use crate::searchtools::scan_usages::UsageGraphParams;

pub use crate::searchtools::scan_usages::UsageGraphResult;

pub use crate::searchtools::scan_usages::UsageGraphTruncatedSymbol;

pub use crate::searchtools::scan_usages::{UsageGraphWithheldCallee, UsageGraphWithheldReference};

pub use crate::searchtools::scan_usages::UsageLocation;

pub use crate::searchtools::scan_usages::UsageRendering;

pub use crate::searchtools::scan_usages::classify_test_files;
#[doc = " Shared with `diff_scoring`, whose verification group must classify a"]
#[doc = " reference site's file exactly the way a usage scan does."]
pub use crate::searchtools::scan_usages::scan_usages_by_location;

pub use crate::searchtools::scan_usages::scan_usages_by_reference;
#[cfg(test)]
pub(crate) use crate::searchtools::scan_usages::selected_usage_graph_result;

#[cfg(any(test, feature = "test-support"))]
pub use crate::searchtools::scan_usages::SelectedUsageGraphBuildOutcome;
#[cfg(any(test, feature = "test-support"))]
pub use crate::searchtools::scan_usages::SelectedUsageGraphTelemetry;
#[cfg(any(test, feature = "test-support"))]
pub use crate::searchtools::scan_usages::build_selected_unscoped_usage_graph;

pub use crate::searchtools::scan_usages::scan_usages_by_location_with_cancellation;

pub use crate::searchtools::scan_usages::scan_usages_by_reference_with_cancellation;

#[cfg(feature = "test-support")]
pub use crate::searchtools::scan_usages::legacy_usage_graph_withheld_references_for_test;

pub use crate::searchtools::scan_usages::usage_graph;

pub use crate::searchtools::scan_usages::usage_graph_with_cancellation;
#[cfg(all(test, unix))]
pub(crate) use crate::searchtools::scan_usages::usage_graph_with_passes;

pub use crate::searchtools::selectors::AmbiguousSymbol;

pub use crate::searchtools::selectors::DefinitionCandidate;

pub use crate::searchtools::selectors::DefinitionDiagnostic;

pub use crate::searchtools::selectors::Completion;

pub use crate::searchtools::selectors::DefinitionLookupIncompleteReason;

pub use crate::searchtools::selectors::NotFoundInput;

pub use crate::searchtools::sources::{SourceBlock, SourceOrigin};

pub use crate::searchtools::sources::SymbolSourcesBudgetExceeded;

pub use crate::searchtools::sources::SymbolSourcesIncomplete;

pub use crate::searchtools::sources::SymbolSourcesIncompleteReason;

pub use crate::searchtools::sources::SymbolSourcesResult;

pub use crate::searchtools::sources::get_symbol_sources;

pub use crate::searchtools::sources::get_symbol_sources_with_source_budget;

pub use crate::searchtools::summaries::ContainerKind;

pub use crate::searchtools::summaries::ContainerListing;

pub use crate::searchtools::summaries::ContainerListingEntry;

pub use crate::searchtools::summaries::FilePatternsParams;

pub use crate::searchtools::summaries::MostRelevantFile;

pub use crate::searchtools::summaries::MostRelevantFilesIncompleteReason;

pub use crate::searchtools::summaries::MostRelevantFilesParams;

pub use crate::searchtools::summaries::MostRelevantFilesResult;

pub use crate::searchtools::summaries::SkimFile;

pub use crate::searchtools::summaries::ReadCompleted;

pub use crate::searchtools::summaries::SkimFilesResult;

pub use crate::searchtools::summaries::SummaryIncompleteReason;

pub use crate::searchtools::summaries::enforce_root_read_completion;

pub use crate::searchtools::summaries::read_incomplete_notice;

pub use crate::searchtools::summaries::SummariesParams;

pub use crate::searchtools::summaries::SummaryBlock;

pub use crate::searchtools::summaries::SummaryElement;

pub use crate::searchtools::summaries::SummaryResult;

pub use crate::searchtools::summaries::get_summaries;

pub use crate::searchtools::summaries::get_summaries_with_cancellation;

pub use crate::searchtools::summaries::list_symbols;

pub use crate::searchtools::summaries::most_relevant_files;

pub use crate::searchtools::summaries::most_relevant_files_history_only;

pub use crate::searchtools::summaries::most_relevant_files_with_cancellation;
#[cfg(any(test, feature = "test-support"))]
pub use crate::searchtools::summaries::most_relevant_files_with_selected_exact_graph_builder;
#[doc(hidden)]
pub use crate::searchtools::summaries::{
    MostRelevantFilesPreparationError, MostRelevantResolutionPreparation,
    most_relevant_files_with_cancellation_and_prepare,
};

// Only the moved `#[cfg(test)]` test module reaches this name through the
// `crate::searchtools::` path today; without a non-test crate consumer, a
// lib-only compilation (no `cfg(test)`) sees the re-export as unused. The
// original flat file never tripped this because a directly declared
// `pub(crate)` item is exempt from `dead_code`, unlike a `use` re-export
// under `unused_imports`. Keep the re-export (it preserves the previous
// `crate::searchtools::ScanUsagesSurface` path) and suppress the lint here.
#[allow(unused_imports)]
pub(crate) use crate::searchtools::scan_usages::ScanUsagesSurface;

pub use crate::searchtools::scan_usages::scan_usages_target_label;

pub use crate::searchtools::sources::symbol_source_candidate_files;

pub use crate::searchtools::summaries::summarize_files;

const FILE_SEARCH_LIMIT: usize = 100;

pub const SEARCH_SYMBOL_MAX_PATTERNS: usize = 64;
pub const SEARCH_SYMBOL_MAX_PATTERN_BYTES: usize = 4_096;
pub const SEARCH_SYMBOL_MAX_TOTAL_PATTERN_BYTES: usize = 65_536;
pub const SYMBOL_LOOKUP_MAX_SYMBOLS: usize = 64;
pub const SYMBOL_LOOKUP_MAX_SYMBOL_BYTES: usize = 4_096;
pub const SYMBOL_LOOKUP_MAX_TOTAL_BYTES: usize = 65_536;

const FILE_SKIM_LIMIT: usize = 20;

// Keep MCP structured JSON below Codex's default 10 KB function-output
// truncation limit after JSON escaping and tool wrapper overhead.
pub const SCAN_USAGES_RESPONSE_BUDGET_BYTES: usize = 8_192;

const SCAN_USAGES_MAX_CALLSITES: usize = DEFAULT_MAX_USAGES;

const SCAN_USAGES_PATH_SCOPED_MAX_FILES: usize = 10_000;

const SCAN_USAGES_MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;

const SCAN_USAGES_SUMMARY_FILE_LIMIT: usize = 20;

const SCAN_USAGES_TOP_ENCLOSING_LIMIT: usize = 10;

const SCAN_USAGES_AMBIGUOUS_DETAILS_LIMIT: usize = 3;

/// Declarations one `scan_usages` selector may resolve to before the tool
/// stops resolving and answers with the count.
///
/// Resolution costs one `definitions` store read per matched declaration, and
/// the reply that work produces is a `candidate_targets` list. Both ends fail
/// at scale: on the rustc tree the bare name `main` matched 20,935
/// declarations, charged one store read each, and ran for 653-749 s against a
/// 3 s budget (#1839), for a list far larger than the
/// `SCAN_USAGES_RESPONSE_BUDGET_BYTES` reply can carry. Above this cap the
/// candidate list is skipped, not truncated, and the true count is reported so
/// the caller knows to qualify the selector.
///
/// The value is provisional and deliberately well above any ambiguity a caller
/// can act on: an 8 KB reply holds on the order of a hundred selectors, so a
/// list of two hundred is already past the point of usefulness while staying
/// two orders of magnitude below the measured explosion.
pub const SCAN_USAGES_MAX_RESOLUTION_CANDIDATES: usize = 200;

/// Declarations one `get_symbol_sources` or `get_summaries` symbol selector may
/// name before the tool skips the expansion and answers with the count.
///
/// Same value and same policy as [`SCAN_USAGES_MAX_RESOLUTION_CANDIDATES`],
/// because it bounds the same phase: `resolution_from_matches` charges one
/// `definitions` store read per matched declaration. On C++ each of those reads
/// also runs identity reconciliation over every workspace declaration sharing
/// the terminal identifier, so the phase is quadratic in the same-terminal
/// declaration count. In the #1908 incident a bare `g` on llvm+clang named
/// 1,277 declarations over 2,898 same-terminal candidates: 3.70M candidate
/// evaluations and 1,277 repetitions of one 57 ms store read, 270 s for one
/// request, to build a candidate list nobody can act on.
///
/// These two tools were the last unbudgeted callers of the fuzzy resolver.
pub const SYMBOL_TOOL_MAX_RESOLUTION_CANDIDATES: usize = 200;

const SCAN_USAGES_PATH_SELECTOR_MATCH_LIMIT: usize = 5;

pub(crate) const SCAN_USAGES_SCOPE_PATH_LIMIT: usize = 5;

const SCAN_USAGES_SCOPE_PATH_MAX_BYTES: usize = 256;

/// How many matched paths a too-broad reply shows so the caller can narrow.
pub const FILE_PATTERN_FANOUT_SAMPLE: usize = 10;

/// Files a single `get_summaries` glob target may expand to before the tool
/// skips it. Mirrors `FILE_SKIM_LIMIT`, the bound `list_symbols` already puts
/// on the same expansion; a summary block is strictly larger than a skim
/// listing, so a larger cap needs new evidence first.
pub const GET_SUMMARIES_MAX_FILES_PER_TARGET: usize = 20;

/// Files a single `get_symbol_sources` glob target may expand to before the
/// tool skips it. Half the `get_summaries` cap because this tool answers with
/// full source text, the heaviest payload per file the searchtools produce.
pub const GET_SYMBOL_SOURCES_MAX_FILES_PER_TARGET: usize = 10;

/// Deduplicated `search_symbols` candidates that may be ranked before the tool
/// gives up and answers with counts instead. Broad multi-pattern search with
/// ranking is this tool's normal, intended use, so the cap only has to catch
/// pathological explosions.
///
/// The value is provisional because no candidate count is pinned for a broad
/// search workload. Record that count before retuning the cap.
pub const SEARCH_SYMBOLS_MAX_RANKED_CANDIDATES: usize = 10_000;

/// What a too-broad target matched more of than the tool will process.
///
/// The two overflows are reported through one shape but are not the same
/// request error, and the remedy differs: a file fan-out is narrowed by naming
/// a subdirectory, a resolution fan-out by qualifying the symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TooBroadMatch {
    /// A path or glob target expanded to more workspace files than the
    /// per-target file cap.
    Files,
    /// A symbol selector named more declarations than the resolution cap
    /// (#1908). There is no sample: producing one means expanding every
    /// matched declaration, which is exactly the work the cap exists to skip.
    Declarations,
}

impl TooBroadMatch {
    /// The corrective next step for this overflow. One wording, read by both
    /// the structured [`TooBroadScope::note`] and the rendered text, so the two
    /// channels can never state different remedies.
    pub(crate) fn remedy(self) -> &'static str {
        match self {
            TooBroadMatch::Files => {
                "Narrow the target to a subdirectory, list the specific files you want, or call list_symbols for an outline of the whole match."
            }
            TooBroadMatch::Declarations => {
                "Qualify the symbol (add its owner or module), or pick one declaration with `path#symbol`, and re-call."
            }
        }
    }
}

/// A single request target that matched more of the workspace than the
/// tool will process. The work was skipped, not truncated: `sample`
/// holds the first `FILE_PATTERN_FANOUT_SAMPLE` matched paths so the
/// caller can narrow, and `matched` is the true total.
#[derive(Debug, Clone, Serialize)]
pub struct TooBroadScope {
    pub target: String,
    pub matched: usize,
    pub cap: usize,
    pub matched_kind: TooBroadMatch,
    pub sample: Vec<String>,
    /// The corrective next step ([`TooBroadMatch::remedy`]), carried in the
    /// structured payload and not only in the rendered text.
    ///
    /// Every other failure shape a tool result carries states its remedy
    /// structurally -- `not_found` has its `note`, `ambiguous` its `matches`
    /// plus note. A too-broad target used to carry a bare count, so a caller
    /// reading the structured channel got a refusal with no next step in it
    /// (#2111).
    pub note: String,
}

/// The #1908 resolution fan-out reply: the selector's true declaration count
/// and the cap it passed, with no candidate list.
pub(crate) fn too_broad_resolution_candidates(
    target: &str,
    matched: usize,
    cap: usize,
) -> TooBroadScope {
    TooBroadScope {
        target: target.to_string(),
        matched,
        cap,
        matched_kind: TooBroadMatch::Declarations,
        sample: Vec::new(),
        note: TooBroadMatch::Declarations.remedy().to_string(),
    }
}

/// `matched` is already ordered (it comes out of a `BTreeSet<ProjectFile>`), so
/// the sample is the first `FILE_PATTERN_FANOUT_SAMPLE` paths; sorting those
/// few strings makes the rendered order path-lexicographic on every platform.
fn too_broad_scope(target: &str, matched: &[ProjectFile], cap: usize) -> TooBroadScope {
    let mut sample: Vec<_> = matched
        .iter()
        .take(FILE_PATTERN_FANOUT_SAMPLE)
        .map(rel_path_string)
        .collect();
    sample.sort();
    TooBroadScope {
        target: target.to_string(),
        matched: matched.len(),
        cap,
        matched_kind: TooBroadMatch::Files,
        sample,
        note: TooBroadMatch::Files.remedy().to_string(),
    }
}

pub const TYPE_LOOKUP_MAX_REFERENCES: usize = 100;

pub const DEFINITION_LOOKUP_MAX_REFERENCES: usize = 100;

/// Bare-name symbol resolution can legitimately surface far more candidates
/// than a caller can act on (e.g. dayjs's ~130 per-locale `formats` object
/// literals, #1088). Cap the rendered `AmbiguousSymbol.matches` list so the
/// response stays a manageable size; the note always carries the true total
/// so nothing is silently dropped.
pub const AMBIGUOUS_SYMBOL_MATCH_LIMIT: usize = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshParams {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivateWorkspaceParams {
    pub workspace_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetActiveWorkspaceParams {}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct RefreshResult {
    pub languages: Vec<String>,
    pub analyzed_files: usize,
    pub declarations: usize,
}

/// What an `update_paths` fence reports. It lists scopes, not coverage:
/// producing it reads no analyzer state, so its cost follows the request and
/// the delivered watcher edits, never the repository.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct UpdatePathsResult {
    /// Sorted, deduplicated workspace-relative names the fence applied: the
    /// requested names plus concrete watcher-delivered names combined into
    /// the same update. A directory name stays one scope and is never
    /// expanded to descendants; deleted names are kept. This is an at-least
    /// set, not a statement of which files were parsed, and it is empty when
    /// neither the request nor the applied watcher delta supplies a path scope.
    pub applied_paths: Vec<String>,
}

pub use brokk_bifrost_analysis::analyzer::semantic_model::{
    PendingSemanticPackAcquisition, SemanticModelOverlayStatus, SemanticModelWarmStage,
};

/// A superseded binding that still owns a construction or teardown slot.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct RetiringWorkspace {
    pub root: String,
    pub generation: u64,
    pub phase: String,
}

/// Initial analyzer construction, observed from the service's build progress.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct WorkspaceBuildStatus {
    pub status: String,
    pub generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ActiveWorkspaceResult {
    pub retiring_workspaces: Vec<RetiringWorkspace>,
    pub analyzer_ready: bool,
    pub workspace_build: WorkspaceBuildStatus,
    pub workspace_path: String,
    /// Present only when this session was built over an explicitly named
    /// subset of the workspace, in which case every cross-file answer it gives
    /// is relative to that many files rather than to the whole workspace
    /// (#2770).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_subset: Option<SubsetCoverage>,
    /// Whether a usage query would wait for background usage-analysis work.
    /// Under the per-file fact design this is false only while an
    /// above-threshold catch-up batch is being persisted; a tool that needs
    /// those facts blocks until it drains, which is the right default, and a
    /// caller that must not block asks this first (#1757). The field name is
    /// the tool contract and did not change when the implementation moved off
    /// the v1 usage index (ExecPlan Milestone 3).
    pub usage_index_ready: bool,
    /// Whether an answer that consults activated semantic models would wait
    /// for background work. A deferred workspace build publishes its analyzer
    /// as soon as it is ready and resolves the workspace's semantic packs on
    /// its own thread, because that resolution can read a local toolchain,
    /// verify a release bundle, and decode whole packs before it settles
    /// (issue #3372). Policy evaluation and a pack-scope refresh wait for it;
    /// everything else proceeds.
    /// This reports warm-up completion; `semantic_model_overlay` says whether models are active.
    pub semantic_packs_ready: bool,
    pub semantic_model_overlay: SemanticModelOverlayStatus,
}

pub use brokk_bifrost_analysis::analyzer::session_subset;

/// Requires prepared Rust placement. MCP's `handle_refresh` wraps this read
/// in the Rust placement retry.
pub fn refresh_result(analyzer: &dyn IAnalyzer) -> RefreshResult {
    let mut languages: Vec<_> = analyzer
        .languages()
        .into_iter()
        .map(language_name)
        .collect();
    languages.sort();

    let metrics = analyzer.metrics();
    RefreshResult {
        languages,
        analyzed_files: metrics.file_count,
        declarations: metrics.declaration_count,
    }
}

struct ResolvedFilePatterns {
    files: Vec<ProjectFile>,
    ambiguous_paths: Vec<AmbiguousPathInput>,
    /// Set when the caller supplied a fan-out budget and the glob patterns
    /// matched more of the workspace than the budget allows. The matches were
    /// counted but never validated against the store, which is the whole point:
    /// the caller is going to skip this target, so it must not first pay for it
    /// (#1738). `files` then carries only what the non-glob legs resolved.
    glob_overflow: Option<GlobFanout>,
}

/// A glob leg abandoned for matching more files than the caller's budget.
///
/// The caller turns this into the [`TooBroadScope`] it reports, supplying the
/// target as the user spelled it.
struct GlobFanout {
    /// Workspace files the patterns matched whose paths this analyzer's
    /// languages could analyze. Nothing was asked of the store, so this is an
    /// upper bound on how many of them are analyzed -- which is what a
    /// "narrow your target" reply needs, and all it can afford.
    matched: usize,
    /// The first [`FILE_PATTERN_FANOUT_SAMPLE`] matched paths, sorted so the
    /// rendered order is path-lexicographic on every platform.
    sample: Vec<String>,
}

impl GlobFanout {
    fn too_broad_scope(self, target: &str, cap: usize) -> TooBroadScope {
        TooBroadScope {
            target: target.to_string(),
            matched: self.matched,
            cap,
            matched_kind: TooBroadMatch::Files,
            sample: self.sample,
            note: TooBroadMatch::Files.remedy().to_string(),
        }
    }
}

fn code_unit_kind_name(kind: CodeUnitType) -> &'static str {
    kind.display_lowercase()
}

fn declaration_navigation_occurrences(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
) -> Option<Vec<brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationOccurrence>> {
    language_support_for_hook(
        language_for_target(unit),
        "declaration_navigation_occurrences",
    )?
    .declaration_navigation_occurrences(analyzer, unit)
}

fn primary_range(analyzer: &dyn IAnalyzer, code_unit: &CodeUnit) -> Option<Range> {
    let ranges = analyzer.ranges(code_unit);
    if ranges.len() < 2 {
        return ranges.into_iter().next();
    }
    let occurrences = if language_for_target(code_unit) == Language::Cpp
        && (code_unit.is_callable() || code_unit.is_class())
    {
        Some(declaration_navigation_occurrences(analyzer, code_unit)?)
    } else {
        None
    };
    primary_range_from_ranges(ranges, occurrences.as_deref())
}

fn primary_range_from_ranges(
    ranges: Vec<Range>,
    occurrences: Option<
        &[brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationOccurrence],
    >,
) -> Option<Range> {
    if let Some(occurrences) = occurrences
        && let Some(definition) = occurrences
            .iter()
            .filter(|occurrence| {
                occurrence.role == brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationRole::Definition
                    && ranges.contains(&occurrence.range)
            })
            .map(|occurrence| occurrence.range)
            .min_by_key(|range| (range.start_line, range.start_byte))
    {
        return Some(definition);
    }
    ranges
        .into_iter()
        .min_by_key(|range| (range.start_line, range.start_byte))
}

/// Expand `patterns` into workspace files the analyzer has analyzed.
///
/// `max_glob_matches` bounds how many files the glob patterns may match before
/// the whole glob leg is abandoned and reported through
/// [`ResolvedFilePatterns::glob_overflow`]. `None` means no bound; a caller that
/// reports its own total (`list_symbols`) must not have its match set silently
/// cut short.
fn resolve_file_patterns(
    analyzer: &dyn IAnalyzer,
    patterns: &[String],
    max_glob_matches: Option<usize>,
) -> ResolvedFilePatterns {
    let _scope = profiling::scope("searchtools::resolve_file_patterns");
    let mut matched = BTreeSet::new();
    let mut globs = Vec::new();
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    let go_modules = OnceLock::new();
    let has_go = analyzer.languages().contains(&Language::Go);
    let mut ambiguous_paths = Vec::new();

    for pattern in patterns {
        let trimmed = pattern.trim();
        let normalized = normalize_pattern(trimmed);
        if normalized.is_empty() {
            continue;
        }

        if selector_has_glob_syntax(trimmed) {
            if let Ok(glob) = Pattern::new(&normalized) {
                globs.push(glob);
            }
            continue;
        }

        // The literal keeps its native spelling, as `classify_selector` does.
        match resolver.resolve_literal(trimmed) {
            ResolvedFileInput::File(file) => {
                matched.insert(file);
                continue;
            }
            ResolvedFileInput::Ambiguous(item) => {
                ambiguous_paths.push(item);
                continue;
            }
            // Owned paths select nothing; the typed refusal is reported by the
            // tools whose result shape carries it. A blocked input claims the
            // pattern: no module, directory or glob fallback runs for a refused
            // or uncertain path.
            ResolvedFileInput::AnalyzerOwned(_) => continue,
            ResolvedFileInput::Blocked { .. } => continue,
            ResolvedFileInput::NotFound(_) => {
                let module_resolution = has_go
                    .then(|| {
                        let modules =
                            go_modules.get_or_init(|| go_module_roots(analyzer.project()));
                        resolve_go_module_prefixed_file(analyzer, modules, &normalized)
                    })
                    .flatten();
                match module_resolution {
                    Some(ResolvedFileInput::File(file)) => {
                        matched.insert(file);
                        continue;
                    }
                    Some(ResolvedFileInput::Ambiguous(item)) => {
                        ambiguous_paths.push(item);
                        continue;
                    }
                    Some(
                        ResolvedFileInput::AnalyzerOwned(_)
                        | ResolvedFileInput::NotFound(_)
                        | ResolvedFileInput::Blocked { .. },
                    )
                    | None => {}
                }
            }
        }

        let directory_matches = workspace_directory_path(&normalized)
            .filter(|directory| analyzer.project().has_directory(directory))
            .map(|_| resolve_directory_target(analyzer, &normalized))
            .unwrap_or_default();
        if !directory_matches.is_empty() {
            matched.extend(directory_matches);
        }
    }

    let mut glob_overflow = None;
    if !globs.is_empty() {
        let candidates = glob_candidates(analyzer, &globs);
        match max_glob_matches {
            // Over budget: the caller is going to skip this target, so counting
            // the matches is all the work it may cost. Validating them first is
            // what made a 1.3 KB `too_broad` reply take 248 s on a 250k-file
            // workspace (#1738). `matched` is therefore the eligible-candidate
            // count, which bounds the analyzed matches from above.
            Some(budget) if candidates.len() > budget => {
                let mut sample: Vec<_> = candidates
                    .iter()
                    .take(FILE_PATTERN_FANOUT_SAMPLE)
                    .map(rel_path_string)
                    .collect();
                sample.sort();
                glob_overflow = Some(GlobFanout {
                    matched: candidates.len(),
                    sample,
                });
            }
            _ => matched.extend(analyzer.retain_analyzed(&candidates)),
        }
    }

    ResolvedFilePatterns {
        files: matched.into_iter().collect(),
        ambiguous_paths,
        glob_overflow,
    }
}

/// Workspace files `globs` matches that this analyzer's languages could have
/// analyzed, in path order.
///
/// The universe is the session's cached workspace listing, not
/// `analyzer.analyzed_files()`. Both describe the same tree -- every analyzer
/// enumerates its files from `Project::analyzable_files`, which is this same
/// listing filtered by extension and `.bifrostignore` -- but the listing is
/// already materialized behind an `Arc` and costs a scan, while the analyzed set
/// costs a live-filesystem walk plus a whole-workspace store query per language,
/// per request (#1738). Candidates are only candidates: the caller confirms
/// membership with `retain_analyzed`, which applies exactly the rule
/// `analyzed_files` would have.
fn glob_candidates(analyzer: &dyn IAnalyzer, globs: &[Pattern]) -> Vec<ProjectFile> {
    let carried_context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
    let _scope = profiling::scope("searchtools::glob_candidates");
    let Ok(listing) = analyzer.project().all_files_shared() else {
        return Vec::new();
    };
    let languages = analyzer.languages();
    let mut candidates: Vec<_> = listing
        .par_iter()
        .filter(|file| {
            carried_context.run(|| {
                brokk_bifrost_core::analyzer::common::languages_may_analyze(&languages, file) && {
                    let path = rel_path_string(file);
                    globs.iter().any(|glob| glob.matches(&path))
                }
            })
        })
        .cloned()
        .collect();
    candidates.sort();
    candidates
}

fn resolve_go_module_prefixed_file(
    analyzer: &dyn IAnalyzer,
    modules: &[GoModuleRoot],
    input: &str,
) -> Option<ResolvedFileInput> {
    let longest_prefix = modules
        .iter()
        .filter(|module| {
            input
                .strip_prefix(&module.import_path)
                .is_some_and(|suffix| suffix.starts_with('/'))
        })
        .map(|module| module.import_path.len())
        .max()?;
    let mut matches = modules
        .iter()
        .filter(|module| module.import_path.len() == longest_prefix)
        .filter_map(|module| {
            let suffix = input.strip_prefix(&module.import_path)?.strip_prefix('/')?;
            let suffix = workspace_rel_path(suffix)?;
            analyzer
                .project()
                .file_by_rel_path(&module.workspace_dir.join(&suffix))
        })
        .collect::<Vec<_>>();
    matches.sort();
    matches.dedup();

    match matches.as_slice() {
        [] => None,
        [file] => Some(ResolvedFileInput::File(file.clone())),
        _ => Some(ResolvedFileInput::Ambiguous(AmbiguousPathInput {
            input: input.to_string(),
            matches: matches.iter().map(rel_path_string).collect(),
        })),
    }
}

fn resolve_directory_target(analyzer: &dyn IAnalyzer, target: &str) -> Vec<ProjectFile> {
    let _scope = profiling::scope("searchtools::resolve_directory_target");
    if target == "." {
        // The workspace root asks for the analyzed universe itself, so ask for
        // it directly. Routing this through the listing would validate every
        // file in the workspace, which is strictly more work.
        return analyzer.analyzed_files().into_iter().collect();
    }
    let normalized = target.trim_end_matches('/');
    let prefix = format!("{normalized}/");
    // Same universe swap as the glob leg: scan the session's cached listing and
    // confirm only what the prefix matched, instead of enumerating the analyzed
    // set of every language to answer a question about one subtree (#1738).
    let Ok(listing) = analyzer.project().all_files_shared() else {
        return Vec::new();
    };
    let languages = analyzer.languages();
    let candidates: Vec<_> = listing
        .iter()
        .filter(|file| {
            brokk_bifrost_core::analyzer::common::languages_may_analyze(&languages, file)
                && rel_path_string(file).starts_with(&prefix)
        })
        .cloned()
        .collect();
    analyzer.retain_analyzed(&candidates)
}

fn select_files_for_display(
    analyzer: &dyn IAnalyzer,
    mut files: Vec<ProjectFile>,
    limit: usize,
) -> Vec<ProjectFile> {
    files.sort();
    files.dedup();
    if files.len() <= limit {
        return files;
    }

    let mut selected = most_important_project_files(analyzer, &files, limit);
    let mut seen: BTreeSet<_> = selected.iter().cloned().collect();
    if selected.len() < limit {
        for file in &files {
            if selected.len() >= limit {
                break;
            }
            if seen.insert(file.clone()) {
                selected.push(file.clone());
            }
        }
    }
    selected.sort();
    selected.truncate(limit);
    selected
}

fn looks_like_file_target(target: &str) -> bool {
    if target == "."
        || target.starts_with("./")
        || target.starts_with("../")
        || target.starts_with('/')
        || target.starts_with('\\')
        || target.contains('*')
        || target.contains('?')
    {
        return true;
    }

    let normalized = target.replace('\\', "/");
    let leaf = normalized.rsplit('/').next().unwrap_or(target);
    let Some((_, extension)) = leaf.rsplit_once('.') else {
        return false;
    };
    !extension.is_empty() && likely_file_target_extension(extension)
}

fn looks_like_explicit_source_file_target(target: &str) -> bool {
    let normalized = target.replace('\\', "/");
    if !normalized.contains('/') {
        return false;
    }
    let Some(extension) = Path::new(&normalized)
        .extension()
        .and_then(|value| value.to_str())
    else {
        return false;
    };
    Language::is_source_extension(extension)
}

/// Map one batched request's items, fanning out on rayon only when there is
/// more than one of them.
///
/// A batched symbol tool is nearly always called with a single symbol. Rayon's
/// fan-out from a thread that is not already a pool worker injects the job into
/// the global pool and parks the caller on a latch until a worker takes it, so
/// a one-item batch pays a pool round trip for work it could have done on the
/// spot (#2115). Two or three symbols each cost tens to hundreds of
/// milliseconds, so the fan-out still pays from the second item onwards.
///
/// `Vec`'s parallel iterator is indexed and `map` keeps it indexed, so both arms
/// return the results in input order.
fn map_request_batch<T, R>(items: Vec<T>, map: impl Fn(T) -> R + Sync + Send) -> Vec<R>
where
    T: Send,
    R: Send,
{
    if items.len() <= 1 {
        return items.into_iter().map(map).collect();
    }
    let attribution = brokk_bifrost_analysis::analyzer::CarriedContext::current();
    items
        .into_par_iter()
        .map(|item| attribution.run(|| map(item)))
        .collect()
}

fn line_count(content: &str) -> usize {
    model_context::count_lines(content)
}

fn default_limit() -> usize {
    20
}
