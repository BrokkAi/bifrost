use crate::searchtools::navigation::*;
use brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill;

use crate::searchtools::*;
// The canonical-selector decision stays C++ specific. Its header and implementation
// evidence has no equivalent in another supported language. Bounded selector projections
// use the generic language capability, which keeps the framework out of C++ analyzer internals.

use brokk_bifrost_analysis::analyzer::languages::language_support_for_hook;

use brokk_bifrost_analysis::analyzer::symbol_lookup::FuzzyResolveBudget;

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::name_coverage::NameLookup;
use brokk_bifrost_analysis::analyzer::symbol_lookup::resolve_codeunit_fuzzy_bounded_with;
#[cfg(test)]
use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::model::CallableLinkage;

use brokk_bifrost_cpp::identity::CppCallableUnitRole;

use brokk_bifrost_core::analyzer::model::ParseCompleteness;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_cpp::identity::cpp_callable_unit_role;
use std::ops::ControlFlow;

pub(crate) type DefinitionCandidateKey = (
    String,
    Option<String>,
    String,
    usize,
    Option<usize>,
    usize,
    Option<usize>,
    String,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
);

pub(crate) type DefinitionOutcomeKey = (
    String,
    Vec<DefinitionCandidateKey>,
    Option<DefinitionLookupIncompleteReason>,
);

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DefinitionCandidate {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqn: Option<String>,
    pub path: String,
    pub start_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_column: Option<usize>,
    pub end_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub language: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::navigation::semantic_model_overlay_schema")]
    pub semantic_model:
        Option<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelProvenance>,
    /// Set when the declaration lies inside a construct the parse of its file
    /// never closed (#3501): its scope and nesting are then a recovery claim,
    /// not a reading of a completed tree.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inside_unclosed_construct: Option<UnclosedConstruct>,
}

/// Where the outermost construct a C/C++ file's parse left open begins
/// (#3501). The file's parse errors name its opening token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct UnclosedConstruct {
    pub start_byte: usize,
    pub line: usize,
}

/// The diagnostic kind a definition answer carries when a definition it reports
/// lies inside a construct its file's parse never closed (#3501).
pub(crate) const CPP_DECLARATION_INSIDE_UNCLOSED_CONSTRUCT: &str =
    "cpp_declaration_inside_unclosed_construct";

/// The diagnostic that makes a definition answer incomplete when any
/// definition it reports was placed by recovery inside an unclosed construct.
pub(crate) fn unclosed_construct_diagnostic(
    definitions: &[DefinitionCandidate],
) -> Option<DefinitionDiagnostic> {
    let inside: Vec<_> = definitions
        .iter()
        .filter_map(|candidate| {
            let construct = candidate.inside_unclosed_construct.as_ref()?;
            Some((candidate.fqn.as_deref(), candidate.path.as_str(), construct))
        })
        .collect();
    (!inside.is_empty()).then(|| DefinitionDiagnostic {
        claim: None,
        kind: CPP_DECLARATION_INSIDE_UNCLOSED_CONSTRUCT.to_string(),
        message: format!(
            "the parse of the file ended inside a construct it never closed, so these definitions are placed by parser recovery and their scope may be wrong (fqn, path, outermost unclosed construct): {inside:?}"
        ),
    })
}

/// Per request: for each C/C++ file persisted as partial, the declarations its
/// extraction recorded as recovered over an interval that runs to the end of
/// the file, which is the record a parse left inside an unclosed construct
/// produces (#3501). A file persisted as complete has none and is not read.
#[derive(Default)]
pub(crate) struct UnclosedConstructCache {
    files: HashMap<ProjectFile, HashMap<CodeUnit, UnclosedConstruct>>,
}

impl UnclosedConstructCache {
    /// The unclosed construct `unit` lies inside, given the length of the
    /// file content the answer reads.
    pub(crate) fn around(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        file_len: usize,
    ) -> Option<UnclosedConstruct> {
        if language_for_target(unit) != Language::Cpp {
            return None;
        }
        let mut uncached = None;
        if !self.files.contains_key(unit.source()) {
            match complete_query_cache_fill(analyzer, || {
                if analyzer.parse_completeness(unit.source()) != ParseCompleteness::Partial {
                    return HashMap::default();
                }
                analyzer
                    .materialization_records(unit.source())
                    .into_iter()
                    .filter_map(|record| match record {
                        brokk_bifrost_core::analyzer::structural::materialization::MaterializationRecord::RecoveredDeclaration {
                            recovery,
                            unit,
                        } if recovery.end_byte == file_len => Some((
                            unit,
                            UnclosedConstruct {
                                start_byte: recovery.start_byte,
                                line: recovery.start_line,
                            },
                        )),
                        _ => None,
                    })
                    .collect()
            }) {
                Ok(value) => {
                    self.files.insert(unit.source().clone(), value);
                }
                Err(value) => uncached = Some(value),
            }
        }
        uncached
            .as_ref()
            .or_else(|| self.files.get(unit.source()))
            .unwrap()
            .get(unit)
            .cloned()
    }
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct DefinitionDiagnostic {
    pub kind: String,
    pub message: String,
    /// The structured indexing claim, when this diagnostic makes one (see
    /// `UnindexedClaim`). Absent from the payload when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim: Option<brokk_bifrost_analysis::analyzer::usages::get_definition::UnindexedClaim>,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DefinitionLookupIncompleteReason {
    Cancelled,
    TimeBudget,
    ResolutionBudget,
    AnalysisFailure,
    SemanticModelsPending,
    StructureUnavailable,
    NavigationTargets,
}

pub type DefinitionLookupCompletion = Completion<DefinitionLookupIncompleteReason>;

/// Map the stable diagnostic kinds emitted by definition resolution to the
/// small public vocabulary used by both definition result surfaces.
pub(crate) fn definition_lookup_incomplete_reason_for_kind(
    kind: &str,
) -> Option<DefinitionLookupIncompleteReason> {
    Some(match kind {
        "cancelled" | "java_resolution_cancelled" => DefinitionLookupIncompleteReason::Cancelled,
        "definition_time_budget_exceeded" | "time_budget" => {
            DefinitionLookupIncompleteReason::TimeBudget
        }
        "resolution_budget_exceeded"
        | "cpp_receiver_budget_exhausted"
        | "import_bindings_truncated"
        | "scala_receiver_budget_exhausted"
        | "scala_resolution_budget_exceeded"
        | "ruby_resolution_budget_exhausted"
        | "csharp_resolution_stopped" => DefinitionLookupIncompleteReason::ResolutionBudget,
        "definition_candidate_lookup_failed"
        | "definition_candidate_lookup_incomplete"
        | "analysis_incomplete"
        // partial_import_unresolved stays here, unlike a boundary: it carries no
        // claim that the competing target lies outside the index, and its
        // candidate statuses (not found, invalid location, unsupported language)
        // do not all describe index coverage.
        | "partial_import_unresolved"
        | "cpp_analyzer_unavailable"
        | "csharp_analyzer_unavailable"
        | "go_analyzer_unavailable"
        | "java_analyzer_unavailable"
        | "jsts_analyzer_unavailable"
        | "kotlin_analyzer_unavailable"
        | "php_analyzer_unavailable"
        | "python_analyzer_unavailable"
        | "ruby_analyzer_unavailable"
        | "rust_analyzer_unavailable"
        | "scala_analyzer_unavailable"
        | "cpp_parse_failed"
        | "csharp_parse_failed"
        | "java_parse_failed"
        | "jsts_parse_failed"
        | "kotlin_parse_failed"
        | "php_parse_failed"
        | "python_parse_failed"
        | "ruby_parse_failed"
        | "scala_parse_failed"
        | "read_failed"
        | "file_read_failed" => DefinitionLookupIncompleteReason::AnalysisFailure,
        // One competing import reaches a module outside the indexed workspace.
        // The analysis ran; the candidate's structure is not indexed, the same
        // gap as `csharp_receiver_type_unindexed`. It is not an analysis failure.
        "cpp_navigation_structure_unavailable"
        | CPP_DECLARATION_INSIDE_UNCLOSED_CONSTRUCT
        | "source_unavailable"
        | "csharp_receiver_type_unindexed"
        | "partial_import_boundary"
        // The resolver examined a bare call and no proof named any posted model
        // record, so no answer was closed (#22346). The analysis ran; the
        // binding evidence is what is unavailable, the same reason the receiver
        // sibling `receiver_owner_unknown` carries through its `incomplete`
        // status. It is not an analysis failure.
        | "bare_call_binding_unproven" => {
            DefinitionLookupIncompleteReason::StructureUnavailable
        }
        "semantic_models_pending" => DefinitionLookupIncompleteReason::SemanticModelsPending,
        "navigation_targets_truncated" => DefinitionLookupIncompleteReason::NavigationTargets,
        _ => return None,
    })
}

pub(crate) fn definition_lookup_incomplete_reason(
    diagnostics: &[DefinitionDiagnostic],
) -> Option<DefinitionLookupIncompleteReason> {
    definition_lookup_incomplete_reason_for_kinds(
        diagnostics
            .iter()
            .map(|diagnostic| diagnostic.kind.as_str()),
    )
}

pub(crate) fn definition_lookup_incomplete_reason_for_kinds<'a>(
    kinds: impl IntoIterator<Item = &'a str>,
) -> Option<DefinitionLookupIncompleteReason> {
    kinds
        .into_iter()
        .find_map(definition_lookup_incomplete_reason_for_kind)
}

/// Whether one lookup or scan finished, and if not, why.
///
/// The reason is the only state: a lookup is complete exactly when it has no
/// incomplete reason, so no producer can report `complete: false` without a
/// reason, or a reason on a complete answer. Flattened into a result, this
/// writes `complete: false` and `incomplete_reason` when incomplete, and
/// nothing when complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Completion<R>(Option<R>);

impl<R: Copy> Completion<R> {
    pub const COMPLETE: Self = Self(None);

    pub const fn incomplete(reason: R) -> Self {
        Self(Some(reason))
    }

    pub const fn from_reason(reason: Option<R>) -> Self {
        Self(reason)
    }

    pub const fn is_complete(self) -> bool {
        self.0.is_none()
    }

    pub const fn incomplete_reason(self) -> Option<R> {
        self.0
    }

    /// Keep the reason already recorded; adopt `reason` only when complete.
    pub fn mark_incomplete(&mut self, reason: R) {
        self.0.get_or_insert(reason);
    }
}

impl<R: Serialize> Serialize for Completion<R> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let Some(reason) = &self.0 else {
            return serializer.serialize_map(Some(0))?.end();
        };
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("complete", &false)?;
        map.serialize_entry("incomplete_reason", reason)?;
        map.end()
    }
}

// The schema of the two keys `Completion` writes when flattened. A plain
// comment, not a doc comment: schemars would publish a doc comment as the
// schema's description. Never constructed: only its generated schema is used.
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
struct CompletionWireSchema<R> {
    #[serde(
        default = "completion_complete_default",
        skip_serializing_if = "definition_lookup_complete"
    )]
    complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    incomplete_reason: Option<R>,
}

const fn completion_complete_default() -> bool {
    true
}

impl<R: schemars::JsonSchema> schemars::JsonSchema for Completion<R> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        CompletionWireSchema::<R>::schema_name()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        CompletionWireSchema::<R>::json_schema(generator)
    }
}

pub(crate) fn definition_lookup_complete(value: &bool) -> bool {
    *value
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct NotFoundInput {
    pub input: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Set when the input is a path in the analyzer-owned namespace (git
    /// metadata, generated state, store files) rather than an absent one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analyzer_owned: Option<brokk_bifrost_analysis::path_utils::AnalyzerOwnedPathClass>,
}

pub(crate) const SYMBOL_NOT_FOUND_NOTE: &str =
    "no symbol matched; try search_symbols with a substring or regex pattern";

pub(crate) const FILE_NOT_FOUND_NOTE: &str =
    "no workspace file matched this path; check the relative path or pass a glob pattern";

pub(crate) const RESOLVED_BUT_NOT_RENDERABLE_NOTE: &str = "the selector resolved to a declaration, but this surface has no renderable content for it \
     (it may be a lookup-only or non-source-backed unit); re-call search_symbols to confirm the \
     selector, or retry with a more specific (e.g. file-anchored path#symbol) selector";

#[derive(Debug, Clone, Copy)]
pub(crate) enum PathLikeSymbolGuidanceContext {
    DefinitionByReference,
    ScanUsages,
    SymbolLookup,
}

pub(crate) fn not_found_input(input: impl Into<String>, note: Option<String>) -> NotFoundInput {
    NotFoundInput {
        input: input.into(),
        note,
        analyzer_owned: None,
    }
}

/// An input refused because it is analyzer-owned, whether or not it exists.
pub(crate) fn analyzer_owned_not_found_input(
    item: &brokk_bifrost_analysis::path_utils::AnalyzerOwnedPathInput,
) -> NotFoundInput {
    NotFoundInput {
        input: item.input.clone(),
        note: Some(format!(
            "analyzer-owned {} path; excluded from workspace source",
            item.class
        )),
        analyzer_owned: Some(item.class),
    }
}

pub(crate) fn symbol_not_found_input(input: impl Into<String>) -> NotFoundInput {
    not_found_input(input, Some(SYMBOL_NOT_FOUND_NOTE.to_string()))
}

pub(crate) fn unsupported_selector_shape_not_found_input(
    analyzer: &dyn IAnalyzer,
    input: &str,
) -> Option<NotFoundInput> {
    unsupported_selector_shape_guidance(analyzer, input)
        .map(|note| not_found_input(input.to_string(), Some(note)))
}

pub(crate) fn path_like_symbol_not_found_input(
    input: impl Into<String>,
    context: PathLikeSymbolGuidanceContext,
) -> NotFoundInput {
    let input = input.into();
    let note = path_like_symbol_guidance(&input, context)
        .unwrap_or_else(|| SYMBOL_NOT_FOUND_NOTE.to_string());
    not_found_input(input, Some(note))
}

pub(crate) fn path_like_symbol_guidance(
    input: &str,
    context: PathLikeSymbolGuidanceContext,
) -> Option<String> {
    if !looks_like_file_target(input) {
        return None;
    }
    Some(match context {
        PathLikeSymbolGuidanceContext::DefinitionByReference => {
            "`symbol` must be an enclosing workspace symbol, not a file path. `context` must be exact source text copied from inside that symbol. If you already have exact context, use get_summaries on the file to identify the enclosing symbol, then retry with the same context and a single-token target. If you do not have exact context, identify the enclosing symbol first, then call get_symbol_sources for that symbol and copy context from the returned source."
                .to_string()
        }
        PathLikeSymbolGuidanceContext::ScanUsages => {
            "`symbols` expects workspace symbols, not file paths. Use list_symbols or search_symbols to identify the declaration, then call scan_usages_by_reference with that symbol; use `paths` only to narrow where usages are searched."
                .to_string()
        }
        PathLikeSymbolGuidanceContext::SymbolLookup => {
            "this field expects a workspace symbol, not a file path; use list_symbols on the file to discover symbols, then retry with the symbol"
                .to_string()
        }
    })
}

pub(crate) fn file_not_found_input(input: impl Into<String>) -> NotFoundInput {
    not_found_input(input, Some(FILE_NOT_FOUND_NOTE.to_string()))
}

/// The diagnostic kind of a "ResolvedFileInput::Blocked" outcome: distinct
/// from `path_not_found`, because a blocked input is not a confident absence.
pub(crate) fn blocked_input_kind(
    kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
) -> &'static str {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    match kind {
        WorkspacePathKind::Refused => "path_refused",
        _ => "path_unavailable",
    }
}

/// The human-readable reason of a "ResolvedFileInput::Blocked" outcome.
pub(crate) fn blocked_input_message(
    input: &str,
    kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
) -> String {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    match kind {
        WorkspacePathKind::Refused => {
            format!("`{input}` resolves outside the workspace; it was refused")
        }
        WorkspacePathKind::Other => format!("`{input}` is not a regular file"),
        _ => format!("`{input}` is unavailable in the workspace view"),
    }
}

/// The `not_found` entry of a "ResolvedFileInput::Blocked" outcome, with
/// the refusal or uncertainty named rather than flattened to a normal miss.
pub(crate) fn blocked_not_found_input(
    input: impl Into<String>,
    kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
) -> NotFoundInput {
    let input = input.into();
    let message = blocked_input_message(&input, kind);
    not_found_input(input, Some(message))
}

pub(crate) fn anchor_not_found_input(
    input: impl Into<String>,
    anchor: &str,
    name: &str,
) -> NotFoundInput {
    not_found_input(
        input,
        Some(format!(
            "`{name}` resolved, but no definition is in `{anchor}`; re-call with the bare name to list valid selectors"
        )),
    )
}

pub(crate) fn symbol_source_anchor_not_found_input(
    input: impl Into<String>,
    anchor: &str,
    name: &str,
    candidate_names: &[String],
) -> NotFoundInput {
    if looks_like_extensionless_path_anchor(anchor)
        && let [canonical] = candidate_names
    {
        return not_found_input(
            input,
            Some(format!(
                "`{anchor}` looks like a source path missing its extension; retry with the canonical workspace symbol `{canonical}`"
            )),
        );
    }
    anchor_not_found_input(input, anchor, name)
}

pub(crate) fn renderable_not_found_input(input: impl Into<String>) -> NotFoundInput {
    not_found_input(input, Some(RESOLVED_BUT_NOT_RENDERABLE_NOTE.to_string()))
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AmbiguousSymbol {
    pub target: String,
    pub matches: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub(crate) fn external_location_diagnostic_message(kind: &str, message: String) -> String {
    if kind == "invalid_location" && (message.contains("byte") || message.contains("offset")) {
        "provide a positive line and, when needed, a positive character column".to_string()
    } else {
        message
    }
}

pub(crate) fn definition_candidate_key(candidate: &DefinitionCandidate) -> DefinitionCandidateKey {
    (
        candidate.name.clone(),
        candidate.fqn.clone(),
        candidate.path.clone(),
        candidate.start_line,
        candidate.start_column,
        candidate.end_line,
        candidate.end_column,
        candidate.kind.clone(),
        candidate.signature.clone(),
        candidate.language.clone(),
        candidate.canonical_selector.clone(),
        candidate.occurrence_role.clone(),
    )
}

pub(crate) fn lexical_definition_candidate(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    definition: &LexicalDefinition,
) -> Option<DefinitionCandidate> {
    let file = definition.source_file.as_ref().unwrap_or(file);
    let source = analyzer.indexed_source(file)?;
    let line_starts = compute_line_starts(&source);
    let signature = source
        .get(definition.declaration_range.start_byte..definition.declaration_range.end_byte)?
        .trim()
        .to_string();
    Some(DefinitionCandidate {
        name: definition.identifier.clone(),
        fqn: None,
        path: rel_path_string(file),
        start_line: definition.name_range.start_line,
        start_column: Some(
            brokk_bifrost_core::text_utils::line_column_for_offset(
                &source,
                &line_starts,
                definition.name_range.start_byte,
            )
            .1,
        ),
        end_line: definition.name_range.end_line,
        end_column: Some(
            brokk_bifrost_core::text_utils::line_column_for_offset(
                &source,
                &line_starts,
                definition.name_range.end_byte,
            )
            .1,
        ),
        kind: declaration_kind_name(definition.kind).to_string(),
        signature: (!signature.is_empty()).then_some(signature),
        canonical_selector: None,
        occurrence_role: None,
        semantic_model: None,
        inside_unclosed_construct: None,
        language: language_name(language_for_file(file)),
    })
}

pub(crate) fn declaration_kind_name(kind: DeclarationKind) -> &'static str {
    match kind {
        DeclarationKind::Parameter => "parameter",
        DeclarationKind::TypeParameter => "type_parameter",
        DeclarationKind::ReceiverParameter => "receiver_parameter",
        DeclarationKind::ImportAlias => "type",
        DeclarationKind::StatementLabel => "statement_label",
        DeclarationKind::LambdaParameter => "lambda_parameter",
        // A block-local item is an item, not a variable: naming it
        // local_variable would misreport a nested `fn` or `struct`.
        DeclarationKind::BlockLocalItem => "block_local_item",
        DeclarationKind::BlockLocalType => "block_local_type",
        DeclarationKind::Field => "field",
        DeclarationKind::LocalVariable
        | DeclarationKind::CatchParameter
        | DeclarationKind::EnhancedForVariable
        | DeclarationKind::PatternVariable
        | DeclarationKind::ResourceVariable => "local_variable",
    }
}

#[derive(Default)]
pub(crate) struct CppIdentityRenderCache {
    cpp_occurrences: HashMap<
        CodeUnit,
        Option<Vec<brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationOccurrence>>,
    >,
    canonical_selectors: HashMap<CodeUnit, String>,
    loaded_fqns: HashSet<String>,
}

impl CppIdentityRenderCache {
    pub(crate) fn canonical_selector(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        unit: &CodeUnit,
    ) -> Option<String> {
        if language_for_target(unit) != Language::Cpp || !unit.is_callable() {
            return None;
        }
        let fqn = unit.fq_name();
        if !self.loaded_fqns.contains(&fqn) {
            let fill = complete_query_cache_fill(analyzer, || {
                let definitions: Vec<_> = analyzer
                    .definitions(&fqn)
                    .filter(|candidate| language_for_target(candidate) == Language::Cpp)
                    .collect();
                cpp_canonical_selectors(analyzer, token, &definitions)
            });
            match fill {
                Ok(value) => {
                    self.loaded_fqns.insert(fqn);
                    self.canonical_selectors.extend(value);
                }
                Err(value) => {
                    return value
                        .get(unit)
                        .cloned()
                        .or_else(|| Some(file_anchored_definition_selector(unit)));
                }
            }
        }
        self.canonical_selectors
            .get(unit)
            .cloned()
            .or_else(|| Some(file_anchored_definition_selector(unit)))
    }

    fn occurrences(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
    ) -> Option<Vec<brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationOccurrence>>
    {
        if let Some(value) = self.cpp_occurrences.get(unit) {
            return value.clone();
        }
        match complete_query_cache_fill(analyzer, || {
            declaration_navigation_occurrences(analyzer, unit)
        }) {
            Ok(value) => {
                self.cpp_occurrences.insert(unit.clone(), value.clone());
                value
            }
            Err(value) => value,
        }
    }

    pub(crate) fn primary_range(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
    ) -> Option<Range> {
        let ranges = analyzer.ranges(unit);
        if ranges.len() < 2 {
            return ranges.into_iter().next();
        }
        let occurrences = if language_for_target(unit) == Language::Cpp
            && (unit.is_callable() || unit.is_class())
        {
            Some(self.occurrences(analyzer, unit)?)
        } else {
            None
        };
        primary_range_from_ranges(ranges, occurrences.as_deref())
    }

    pub(crate) fn primary_range_from_projected_pair(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        primary: Range,
        secondary: Range,
    ) -> Option<Range> {
        let occurrences = self.occurrences(analyzer, unit)?;
        primary_range_from_ranges(vec![primary, secondary], Some(&occurrences))
    }

    /// The physical declaration ranges to render for `unit`. A C++ class with
    /// a forward declaration above its definition carries both as declaration
    /// ranges (#3297); the definition is the one `get_symbol_sources` renders,
    /// exactly as it renders a callable's body rather than its prototype
    /// (#1650). Every other unit keeps all of its ranges.
    pub(crate) fn definition_ranges(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        ranges: Vec<Range>,
    ) -> Vec<Range> {
        if language_for_target(unit) != Language::Cpp || !unit.is_class() || ranges.len() < 2 {
            return ranges;
        }
        let Some(occurrences) = self.occurrences(analyzer, unit) else {
            return ranges;
        };
        let definitions = ranges
            .iter()
            .copied()
            .filter(|range| {
                occurrences.iter().any(|occurrence| {
                    occurrence.range == *range
                        && occurrence.role
                            == brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationRole::Definition
                })
            })
            .collect::<Vec<_>>();
        if definitions.is_empty() {
            ranges
        } else {
            definitions
        }
    }

    pub(crate) fn occurrence_role(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        range: &Range,
    ) -> Option<String> {
        if language_for_target(unit) != Language::Cpp || !unit.is_callable() {
            return None;
        }
        self.occurrences(analyzer, unit)?
            .iter()
            .find(|occurrence| occurrence.range == *range)
            .and_then(|occurrence| occurrence.role.api_label())
            .map(str::to_string)
    }
}

#[derive(Default)]
pub(crate) struct DefinitionCandidateRenderCache {
    contexts: HashMap<ProjectFile, Option<DeclarationNameRangeContext>>,
    cpp_identity: CppIdentityRenderCache,
    unclosed_constructs: UnclosedConstructCache,
}

impl DefinitionCandidateRenderCache {
    #[cfg(test)]
    pub(crate) fn declaration_context_count(&self) -> usize {
        self.contexts.len()
    }

    fn exact_display_range(
        context: &DeclarationNameRangeContext,
        mut name_range: Range,
    ) -> (Range, (usize, usize)) {
        let start_column = brokk_bifrost_core::text_utils::line_column_for_offset(
            context.content(),
            context.line_starts(),
            name_range.start_byte,
        )
        .1;
        let end_column = brokk_bifrost_core::text_utils::line_column_for_offset(
            context.content(),
            context.line_starts(),
            name_range.end_byte,
        )
        .1;
        name_range.start_line += 1;
        name_range.end_line += 1;
        (name_range, (start_column, end_column))
    }

    fn display_range(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
    ) -> Option<(Range, Option<(usize, usize)>)> {
        if unit.is_module()
            && brokk_bifrost_analysis::analyzer::languages::language_knowledge(language_for_target(
                unit,
            ))
            .and_then(|support| {
                support.path_synthetic_module_unit(analyzer.project(), unit.source())
            })
            .as_ref()
                == Some(unit)
        {
            return Some((
                Range {
                    start_byte: 0,
                    end_byte: 0,
                    start_line: 1,
                    end_line: 1,
                },
                Some((1, 1)),
            ));
        }
        let mut uncached = None;
        if !self.contexts.contains_key(unit.source()) {
            match complete_query_cache_fill(analyzer, || {
                load_declaration_name_context(analyzer, unit.source())
            }) {
                Ok(value) => {
                    self.contexts.insert(unit.source().clone(), value);
                }
                Err(value) => uncached = Some(value),
            }
        }
        let context = uncached
            .as_ref()
            .or_else(|| self.contexts.get(unit.source()))
            .unwrap();
        let name_range = context.as_ref().and_then(|context| {
            // A class with a forward declaration and a definition carries both
            // as declaration ranges; its name is displayed at the definition
            // occurrence, the same way a callable's is (#1650, #3297).
            if language_for_target(unit) == Language::Cpp && (unit.is_callable() || unit.is_class())
            {
                self.cpp_identity
                    .primary_range(analyzer, unit)
                    .and_then(|range| context.name_range_for_declaration(unit, range))
            } else {
                context.name_range(analyzer, unit)
            }
        });
        if let (Some(context), Some(name_range)) = (context.as_ref(), name_range) {
            let (name_range, columns) = Self::exact_display_range(context, name_range);
            return Some((name_range, Some(columns)));
        }
        Some((self.cpp_identity.primary_range(analyzer, unit)?, None))
    }

    pub(crate) fn navigation_display_range(
        &mut self,
        analyzer: &dyn IAnalyzer,
        target: &brokk_bifrost_analysis::analyzer::usages::get_definition::NavigationTarget,
    ) -> Option<(Range, Option<(usize, usize)>)> {
        let _scope = profiling::scope("searchtools::definition_candidate.display_range");
        let Some(declaration_range) = target.declaration_range else {
            return self.display_range(analyzer, &target.code_unit);
        };
        let mut uncached = None;
        if !self.contexts.contains_key(target.code_unit.source()) {
            match complete_query_cache_fill(analyzer, || {
                load_declaration_name_context(analyzer, target.code_unit.source())
            }) {
                Ok(value) => {
                    self.contexts
                        .insert(target.code_unit.source().clone(), value);
                }
                Err(value) => uncached = Some(value),
            }
        }
        let context = uncached
            .as_ref()
            .or_else(|| self.contexts.get(target.code_unit.source()))
            .unwrap();
        let name_range = context.as_ref().and_then(|context| {
            context.name_range_for_declaration(&target.code_unit, declaration_range)
        });
        if let (Some(context), Some(name_range)) = (context.as_ref(), name_range) {
            let (name_range, columns) = Self::exact_display_range(context, name_range);
            return Some((name_range, Some(columns)));
        }
        Some((declaration_range, None))
    }

    fn identity_metadata(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        unit: &CodeUnit,
        range: &Range,
    ) -> (Option<String>, Option<String>) {
        if language_for_target(unit) != Language::Cpp || !unit.is_callable() {
            return (None, None);
        }
        let canonical_selector = self.cpp_identity.canonical_selector(analyzer, token, unit);
        let occurrence_role = self.cpp_identity.occurrence_role(analyzer, unit, range);
        (canonical_selector, occurrence_role)
    }

    fn candidate_from_range(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        unit: &CodeUnit,
        range: Range,
        identity_range: &Range,
        columns: Option<(usize, usize)>,
    ) -> DefinitionCandidate {
        let _scope = profiling::scope("searchtools::definition_candidate.render");
        // Declaration-site navigation can select a physical extraction row.
        // Publish the shared structural identity for both FQN and selector.
        let unit = analyzer.canonical_code_unit(unit, None);
        let (canonical_selector, occurrence_role) =
            self.identity_metadata(analyzer, token, &unit, identity_range);
        let mut candidate = definition_candidate_from_range_base(analyzer, &unit, range, columns);
        candidate.canonical_selector = canonical_selector;
        candidate.occurrence_role = occurrence_role;
        let file_len = self
            .contexts
            .get(unit.source())
            .and_then(Option::as_ref)
            .map(|context| context.content().len());
        candidate.inside_unclosed_construct = file_len
            .and_then(|file_len| self.unclosed_constructs.around(analyzer, &unit, file_len));
        candidate
    }
}

pub(crate) fn definition_candidates(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    units: &[CodeUnit],
) -> Vec<DefinitionCandidate> {
    let mut render_cache = DefinitionCandidateRenderCache::default();
    definition_candidates_with_cache(analyzer, token, units, &mut render_cache)
}

pub(crate) fn definition_candidates_with_cache(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    units: &[CodeUnit],
    render_cache: &mut DefinitionCandidateRenderCache,
) -> Vec<DefinitionCandidate> {
    units
        .iter()
        .filter_map(|unit| definition_candidate_with_cache(analyzer, token, unit, render_cache))
        .collect()
}

pub(crate) fn definition_lookup_candidates_with_cache(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    outcome: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome,
    render_cache: &mut DefinitionCandidateRenderCache,
) -> (usize, Vec<DefinitionCandidate>) {
    if outcome.selected_sites.is_empty() {
        return (
            outcome.definitions.len(),
            definition_candidates_with_cache(analyzer, token, &outcome.definitions, render_cache),
        );
    }
    let mut targets = outcome.selected_sites.clone();
    targets.sort_by(|left, right| {
        (&left.code_unit, left.declaration_range).cmp(&(&right.code_unit, right.declaration_range))
    });
    targets.dedup();
    (
        targets.len(),
        navigation_candidates_with_cache(analyzer, token, &targets, render_cache),
    )
}

pub(crate) fn navigation_candidates_with_cache(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    targets: &[brokk_bifrost_analysis::analyzer::usages::get_definition::NavigationTarget],
    render_cache: &mut DefinitionCandidateRenderCache,
) -> Vec<DefinitionCandidate> {
    targets
        .iter()
        .filter_map(|target| {
            let (range, columns) = render_cache.navigation_display_range(analyzer, target)?;
            let identity_range = target.declaration_range.as_ref().cloned().or_else(|| {
                render_cache
                    .cpp_identity
                    .primary_range(analyzer, &target.code_unit)
            })?;
            Some(render_cache.candidate_from_range(
                analyzer,
                token,
                &target.code_unit,
                range,
                &identity_range,
                columns,
            ))
        })
        .collect()
}

pub(crate) fn definition_candidate_with_cache(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    render_cache: &mut DefinitionCandidateRenderCache,
) -> Option<DefinitionCandidate> {
    let (range, columns) = render_cache.display_range(analyzer, unit)?;
    let identity_range = render_cache.cpp_identity.primary_range(analyzer, unit)?;
    Some(render_cache.candidate_from_range(analyzer, token, unit, range, &identity_range, columns))
}

#[cfg(test)]
pub(crate) fn definition_candidate_from_range(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    range: Range,
    columns: Option<(usize, usize)>,
) -> DefinitionCandidate {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    DefinitionCandidateRenderCache::default()
        .candidate_from_range(analyzer, token, unit, range, &range, columns)
}

fn definition_candidate_from_range_base(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    range: Range,
    columns: Option<(usize, usize)>,
) -> DefinitionCandidate {
    let _scope = profiling::scope("searchtools::definition_candidate.base");
    let language = language_for_target(unit);
    let name = if language == Language::CSharp {
        brokk_bifrost_analysis::analyzer::common::display_identifier_for_target(unit)
    } else {
        unit.identifier().to_string()
    };
    DefinitionCandidate {
        name,
        fqn: Some(unit.fq_name()),
        path: rel_path_string(unit.source()),
        start_line: range.start_line,
        start_column: columns.map(|(start, _)| start),
        end_line: range.end_line,
        end_column: columns.map(|(_, end)| end),
        kind: code_unit_kind_name(unit.kind()).to_string(),
        signature: unit.signature().map(str::to_string).or_else(|| {
            let _scope = profiling::scope("searchtools::definition_candidate.signature");
            selector_signatures(analyzer, unit).into_iter().next()
        }),
        language: language_name(language),
        canonical_selector: None,
        occurrence_role: None,
        semantic_model: None,
        inside_unclosed_construct: None,
    }
}

pub(crate) fn semantic_model_definition_candidate(
    analyzer: &dyn IAnalyzer,
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol,
) -> DefinitionCandidate {
    let range = symbol.location.range();
    let columns = match &symbol.location {
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelLocation::Authored(
            anchor,
        ) => analyzer
            .project()
            .file_by_rel_path(std::path::Path::new(&anchor.path))
            .and_then(|file| analyzer.project().read_source(&file).ok())
            .map(|source| {
                let line_starts = compute_line_starts(&source);
                (
                    brokk_bifrost_core::text_utils::line_column_for_offset(
                        &source,
                        &line_starts,
                        anchor.range.start_byte,
                    )
                    .1,
                    brokk_bifrost_core::text_utils::line_column_for_offset(
                        &source,
                        &line_starts,
                        anchor.range.end_byte,
                    )
                    .1,
                )
            }),
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelLocation::Model(_) => None,
    };
    DefinitionCandidate {
        name: symbol.name.clone(),
        fqn: Some(symbol.qualified_name.clone()),
        path: symbol.location.identity().to_string(),
        start_line: range.start_line,
        start_column: columns.map(|(start, _)| start),
        end_line: range.end_line,
        end_column: columns.map(|(_, end)| end),
        kind: format!("{:?}", symbol.kind).to_ascii_lowercase(),
        signature: symbol.signature.clone(),
        language: symbol.language.clone(),
        canonical_selector: Some(symbol.location.identity().to_string()),
        occurrence_role: None,
        semantic_model: Some(symbol.provenance.clone()),
        inside_unclosed_construct: None,
    }
}

#[derive(Debug)]
pub(crate) enum SelectableDefinitionResolution {
    Resolved(Vec<CodeUnit>),
    Ambiguous(AmbiguousSymbol),
    NotFound(NotFoundInput),
}

impl SelectableDefinitionResolution {
    /// Whether the selector named a definition, for [`NameLookup::answer_if`]:
    /// a stage that found nothing is superseded by the stage after it.
    pub(crate) fn is_found(&self) -> bool {
        !matches!(self, Self::NotFound(_))
    }
}

/// Every distinct definition a selector names, before the one-vs-many verdict.
///
/// A surface whose per-result rows already name the definition they describe
/// (`get_symbol_locations`) answers a multi-definition selector completely and
/// has nothing to disambiguate; a surface that must pick one definition to
/// render content for (`get_symbol_sources`, `get_summaries`) folds this into
/// [`SelectableDefinitionResolution`] instead.
#[derive(Debug)]
pub(crate) enum SelectableDefinitionGroups {
    /// One entry per distinct definition: its requestable selector and units.
    /// Never empty.
    Groups(Vec<(String, Vec<CodeUnit>)>),
    NotFound(NotFoundInput),
}

/// Restrict an explicit file anchor to its owning language delegate.
pub(crate) fn analyzer_for_anchor<'a>(
    analyzer: &'a dyn IAnalyzer,
    anchor: &str,
) -> Option<&'a dyn IAnalyzer> {
    let mut language = Language::from_path(std::path::Path::new(anchor));
    if language == Language::None
        && let Some(rel) = brokk_bifrost_core::path_utils::native_workspace_rel_path(anchor)
        && let Some(file) = analyzer.project().file_by_rel_path(&rel)
    {
        language = analyzer.file_dispatch_language(&file);
    }
    if language == Language::None {
        return Some(analyzer);
    }
    if let Some(multi) = (analyzer as &dyn std::any::Any)
        .downcast_ref::<brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer>(
    ) {
        multi
            .delegates()
            .get(&language)
            .map(|delegate| delegate.analyzer())
    } else {
        analyzer.languages().contains(&language).then_some(analyzer)
    }
}

pub(crate) enum DefinitionSelector<'a> {
    Name(&'a str),
    FileAnchored { anchor: String, lookup: &'a str },
}

pub(crate) enum PathQualifiedSelector<'a> {
    Resolved {
        anchor: String,
        lookup: &'a str,
    },
    /// A match from the dotted-file fallback ([`dotted_file_symbol_selector`]):
    /// a *guess* that a dotted spelling means `file.symbol`, unlike the
    /// explicit `path::symbol` and `path:symbol` forms. When the guessed
    /// anchor's scoped lookup finds nothing, callers must fall through to
    /// plain symbol resolution on the full input instead of reporting anchor
    /// not-found: a dotted namespace path whose first segment happens to be
    /// the basename of an extensionless workspace file (SteamTools'
    /// `ref/ArchiSteamFarm` vs the `ArchiSteamFarm.IPC...` namespace) is a
    /// symbol spelling, not a path (#2409).
    DottedGuess {
        anchor: String,
        lookup: &'a str,
    },
    AmbiguousPath(AmbiguousPathInput),
    /// The anchor names a path the workspace refused or cannot certify. It is
    /// terminal: no shorter separator candidate, basename or directory
    /// fallback may stand in for it, and the caller reports the reason instead
    /// of a normal unmatched input.
    Blocked {
        input: String,
        kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
    },
}

pub(crate) fn has_non_rust_source_extension(symbol: &str) -> bool {
    let normalized = symbol.trim().replace('\\', "/");
    Path::new(&normalized)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| Language::is_source_extension(ext) && !ext.eq_ignore_ascii_case("rs"))
}

pub(crate) fn is_non_rust_source_path_name(symbol: &str) -> bool {
    let normalized = symbol.trim().replace('\\', "/");
    has_non_rust_source_extension(&normalized)
        || matches!(Language::from_path(Path::new(&normalized)), language if language != Language::None && language != Language::Rust)
}

fn is_resolved_non_rust_workspace_file(analyzer: &dyn IAnalyzer, input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.is_empty()
        || looks_like_go_receiver_selector(trimmed)
        || (!is_non_rust_source_path_name(trimmed)
            && !trimmed.contains('/')
            && !trimmed.contains('\\'))
    {
        return false;
    }
    match WorkspaceFileResolver::for_analyzer(analyzer).resolve_literal(trimmed) {
        ResolvedFileInput::File(file) => is_non_rust_anchor(analyzer, &rel_path_string(&file)),
        ResolvedFileInput::Ambiguous(item) => {
            !item.matches.is_empty()
                && item
                    .matches
                    .iter()
                    .all(|anchor| is_non_rust_anchor(analyzer, anchor))
        }
        ResolvedFileInput::Blocked { input, .. } => is_non_rust_source_path_name(&input),
        ResolvedFileInput::AnalyzerOwned(_) | ResolvedFileInput::NotFound(_) => false,
    }
}

pub(crate) fn is_non_rust_source_file_target(symbol: &str) -> bool {
    has_non_rust_source_extension(symbol)
        && !looks_like_go_receiver_selector(symbol)
        && (looks_like_explicit_source_file_target(symbol)
            || selector_has_glob_syntax(symbol.trim()))
}

pub(crate) fn has_explicit_non_rust_anchor_prefix(input: &str) -> bool {
    let trimmed = input.trim();
    for separator in ["::", ":", "#"] {
        for (index, _) in trimmed.match_indices(separator) {
            let path = trimmed[..index].trim();
            let name = trimmed[index + separator.len()..].trim();
            if !path.is_empty() && !name.is_empty() && is_non_rust_source_path_name(path) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn is_non_rust_selector_target(
    analyzer: &dyn IAnalyzer,
    input: &str,
    path_selector: Option<&PathQualifiedSelector<'_>>,
) -> bool {
    is_non_rust_source_file_target(input)
        || is_resolved_non_rust_workspace_file(analyzer, input)
        || is_non_rust_path_qualified_selector(analyzer, input, path_selector)
        || has_explicit_non_rust_anchor_prefix(input)
}

pub(crate) fn is_non_rust_anchor(analyzer: &dyn IAnalyzer, anchor: &str) -> bool {
    has_non_rust_source_extension(anchor)
        || analyzer_for_anchor(analyzer, anchor)
            .is_some_and(|target| !target.languages().contains(&Language::Rust))
}

pub(crate) fn is_non_rust_path_qualified_selector(
    analyzer: &dyn IAnalyzer,
    input: &str,
    selector: Option<&PathQualifiedSelector<'_>>,
) -> bool {
    match selector {
        Some(PathQualifiedSelector::Resolved { anchor, .. }) => {
            is_non_rust_anchor(analyzer, anchor)
        }
        Some(PathQualifiedSelector::DottedGuess { anchor, lookup }) => {
            let prefix = input
                .trim()
                .strip_suffix(lookup)
                .map(|s| s.trim_end_matches('.'))
                .unwrap_or("");
            (prefix.contains('/') || prefix.contains('\\')) && is_non_rust_anchor(analyzer, anchor)
        }
        Some(PathQualifiedSelector::AmbiguousPath(item)) => {
            is_non_rust_source_path_name(&item.input)
                || (!item.matches.is_empty()
                    && item
                        .matches
                        .iter()
                        .all(|anchor| is_non_rust_anchor(analyzer, anchor)))
        }
        Some(PathQualifiedSelector::Blocked { input, .. }) => is_non_rust_source_path_name(input),
        None => false,
    }
}

pub(crate) fn non_rust_exact_codeunit_resolution_bounded(
    analyzer: &dyn IAnalyzer,
    input: &str,
    budget: FuzzyResolveBudget<'_>,
) -> Result<NameLookup<CodeUnitResolution>, FuzzyResolveStop> {
    if !analyzer.languages().contains(&Language::Rust) {
        return exact_codeunit_resolution_bounded(analyzer, input, budget);
    }
    let languages: Vec<_> = analyzer
        .languages()
        .into_iter()
        .filter(|lang| *lang != Language::Rust)
        .collect();
    if languages.is_empty() {
        return Ok(NameLookup::workspace(CodeUnitResolution::NotFound, input));
    }
    let units = analyzer.get_definitions_for_languages(&languages, input.trim());
    Ok(NameLookup::workspace(
        if units.is_empty() {
            CodeUnitResolution::NotFound
        } else {
            CodeUnitResolution::Resolved(units)
        },
        input,
    ))
}

pub(crate) fn exact_codeunit_resolution(
    analyzer: &dyn IAnalyzer,
    input: &str,
) -> NameLookup<CodeUnitResolution> {
    exact_codeunit_resolution_bounded(analyzer, input, FuzzyResolveBudget::unbounded())
        .expect("an unbounded exact-then-bare resolution has no stop condition")
}

/// [`exact_codeunit_resolution`] under the caller's fan-out and cancellation
/// budget.
///
/// The bare-name leg is the one that needs it. It is the only leg that reaches
/// the workspace-wide fuzzy resolver, and until #1908 it reached it
/// `unbounded()`: `get_symbol_sources` was the last tool whose bare-identifier
/// route had neither a fan-out gate nor a deadline poll.
pub(crate) fn exact_codeunit_resolution_bounded(
    analyzer: &dyn IAnalyzer,
    input: &str,
    budget: FuzzyResolveBudget<'_>,
) -> Result<NameLookup<CodeUnitResolution>, FuzzyResolveStop> {
    // A bare terminal name must see same-named members so a lone top-level
    // namesake cannot silently win over a hidden member (#1057). The member-aware
    // fuzzy resolver unions the exact top-level hit with identifier-indexed
    // members and decides Resolved vs Ambiguous; qualified/multi-segment names
    // keep the exact-first path so canonical `/`- or `::`-bearing symbols (Go
    // import paths, `fmt::formatter`) are never misrouted as file patterns.
    if is_bare_symbol_query(analyzer, input) {
        return resolve_codeunit_fuzzy_bounded(analyzer, input, budget);
    }
    Ok(resolve_codeunit_exact(analyzer, input).map(resolution_of_exact_units))
}

fn resolution_of_exact_units(units: Vec<CodeUnit>) -> CodeUnitResolution {
    if units.is_empty() {
        CodeUnitResolution::NotFound
    } else {
        CodeUnitResolution::Resolved(units)
    }
}

pub(crate) fn exact_then_fuzzy_codeunit_resolution(
    analyzer: &dyn IAnalyzer,
    input: &str,
) -> NameLookup<CodeUnitResolution> {
    let exact = resolve_codeunit_exact(analyzer, input);
    // An exact miss is superseded by the fuzzy lookup of the same name.
    if exact.is(Vec::is_empty) {
        resolve_codeunit_fuzzy(analyzer, input)
    } else {
        exact.map(CodeUnitResolution::Resolved)
    }
}

pub(crate) fn exact_then_fuzzy_codeunit_resolution_bounded(
    analyzer: &dyn IAnalyzer,
    input: &str,
    budget: FuzzyResolveBudget<'_>,
) -> Result<NameLookup<CodeUnitResolution>, FuzzyResolveStop> {
    let exact = resolve_codeunit_exact(analyzer, input);
    if exact.is(Vec::is_empty) {
        resolve_codeunit_fuzzy_bounded(analyzer, input, budget)
    } else {
        Ok(exact.map(CodeUnitResolution::Resolved))
    }
}

/// Resolve `lookup` with every resolution stage scoped to the anchor file of
/// a `path#symbol` selector. Global-first resolution short-circuits on a
/// top-level namesake anywhere in the workspace, and members are invisible
/// to the exact/short-name stages (their short names are owner-qualified),
/// so an in-file member was hidden whenever a same-named top-level symbol
/// existed elsewhere -- `path#terminal` reported not_found on the very file
/// it named (issue #1056). Scoping every stage to the anchor file resolves
/// members by terminal name while preserving top-level-wins priority within
/// the file; `path#qualified` behavior is unchanged.
///
/// A *bare* terminal lookup runs the member-aware stage first (#1057). When
/// the anchor file holds both a top-level declaration whose fully qualified
/// name *is* that terminal and a member whose terminal identifier equals it --
/// angular's `src/ng/parse.js`, with a free `function ifDefined` and
/// `ASTCompiler.prototype.ifDefined` -- taking the exact hit unconditionally
/// reproduced, scoped to one file, the stage-1 blindness the unanchored bare
/// route fixed: the member was silently invisible while the qualified spelling
/// answered with it.
///
/// Reporting ambiguity for every such collision is not available either. The
/// selector this surface prints for the top-level candidate is `path#fq_name`,
/// and that candidate's fully qualified name *is* the bare terminal, so the
/// printed selector is byte-identical to the input: the report would offer
/// itself as its own recovery and the declaration would have no working
/// spelling at all. A printed selector is a promise (#1056, #1057), so the
/// input must resolve the candidate it names exactly -- the same exact-fq-wins
/// rule the C# arity-display collision already follows.
///
/// The carve-out is therefore scoped to exactly that forced case: when one
/// in-file candidate's fully qualified name equals the input's lookup, resolve
/// it. When no candidate is named exactly -- Go, whose module-path fq names
/// are never a bare terminal, or two same-named members -- every candidate
/// keeps a selector distinct from the input and the ambiguity report stands.
/// Unanchored bare spellings are untouched and stay Ambiguous over the whole
/// set, which is what keeps the set-aside declaration discoverable. Qualified
/// anchored spellings keep exact-first, which is what #2451 asked for.
pub(crate) fn anchor_scoped_codeunit_resolution(
    analyzer: &dyn IAnalyzer,
    anchor: &str,
    lookup: &str,
) -> NameLookup<CodeUnitResolution> {
    anchor_scoped_codeunit_resolution_bounded(
        analyzer,
        anchor,
        lookup,
        FuzzyResolveBudget::unbounded(),
    )
    .expect("an unbounded anchored resolution has no stop condition")
}

/// [`anchor_scoped_codeunit_resolution`] under the caller's fuzzy budget. The
/// anchor narrows the candidate set, not the work: a bare member name like
/// `flags` in a 224k-line kernel header matches hundreds of structs in that
/// one file, and expanding each match is a store read apiece, so the fan-out
/// gate applies here exactly as it does to an unanchored selector.
pub(crate) fn anchor_scoped_codeunit_resolution_bounded(
    analyzer: &dyn IAnalyzer,
    anchor: &str,
    lookup: &str,
    budget: FuzzyResolveBudget<'_>,
) -> Result<NameLookup<CodeUnitResolution>, FuzzyResolveStop> {
    let Some(anchor_analyzer) = analyzer_for_anchor(analyzer, anchor) else {
        return Ok(NameLookup::anchored(
            CodeUnitResolution::NotFound,
            lookup,
            analyzer,
            anchor,
        ));
    };
    let analyzer = anchor_analyzer;
    let (kind, lookup) = split_kind_qualified_lookup(lookup);
    let in_anchor = |unit: &CodeUnit| {
        rel_path_string(unit.source()) == anchor && kind.is_none_or(|kind| unit.kind() == kind)
    };
    // Every stage below sees only the anchor file, so a malformed file matters
    // to this lookup only when it is the anchor.
    let in_anchor_file = |resolution| NameLookup::anchored(resolution, lookup, analyzer, anchor);
    if !is_bare_symbol_query(analyzer, lookup) {
        let exact: Vec<_> = resolve_codeunit_exact(analyzer, lookup)
            .probe()
            .into_iter()
            .filter(in_anchor)
            .collect();
        if !exact.is_empty() {
            return Ok(in_anchor_file(CodeUnitResolution::Resolved(exact)));
        }
    }

    let resolution = resolve_codeunit_fuzzy_bounded_with(analyzer, lookup, in_anchor, budget)?;
    let CodeUnitResolution::Ambiguous(candidates) = resolution else {
        return Ok(in_anchor_file(resolution));
    };
    let lookup = lookup.trim();
    let named: Vec<_> = candidates
        .iter()
        .filter(|unit| unit.fq_name() == lookup)
        .cloned()
        .collect();
    if named.is_empty() {
        return Ok(in_anchor_file(CodeUnitResolution::Ambiguous(candidates)));
    }
    Ok(in_anchor_file(CodeUnitResolution::Resolved(named)))
}

/// Resolve a symbol input into one selectable definition group. A file anchor
/// (`src/plugin/relativeTime/index.js#default`) narrows same-name module-scoped
/// definitions to the exact relative path before grouping; a bare name that
/// spans multiple selectors is ambiguous and returns requestable selectors.
pub(crate) fn resolve_selectable_definitions(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    input: &str,
    resolve: impl Fn(&dyn IAnalyzer, &str) -> NameLookup<CodeUnitResolution>,
) -> NameLookup<SelectableDefinitionResolution> {
    resolve_selectable_definition_groups(analyzer, token, input, resolve)
        .map(|groups| selectable_resolution_from_groups(input, groups))
}

/// [`resolve_selectable_definitions`] with a resolver that can report the
/// caller's own limits instead of an answer. Both of this function's calls into
/// `resolve` propagate the stop: the second one is the not-found diagnostics
/// probe, which re-resolves the same selector globally and would otherwise pay
/// the whole fan-out the first call declined.
pub(crate) fn resolve_selectable_definitions_bounded(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    input: &str,
    budget: FuzzyResolveBudget<'_>,
    resolve: impl Fn(&dyn IAnalyzer, &str) -> Result<NameLookup<CodeUnitResolution>, FuzzyResolveStop>,
) -> Result<NameLookup<SelectableDefinitionResolution>, FuzzyResolveStop> {
    Ok(
        resolve_selectable_definition_groups_bounded(analyzer, token, input, budget, resolve)?
            .map(|groups| selectable_resolution_from_groups(input, groups)),
    )
}

fn selectable_resolution_from_groups(
    input: &str,
    groups: SelectableDefinitionGroups,
) -> SelectableDefinitionResolution {
    match groups {
        SelectableDefinitionGroups::NotFound(missing) => {
            SelectableDefinitionResolution::NotFound(missing)
        }
        SelectableDefinitionGroups::Groups(groups) => match groups.as_slice() {
            [_] => SelectableDefinitionResolution::Resolved(
                groups.into_iter().flat_map(|(_, units)| units).collect(),
            ),
            _ => SelectableDefinitionResolution::Ambiguous(capped_ambiguous_symbol(
                input,
                groups.into_iter().map(|(selector, _)| selector).collect(),
            )),
        },
    }
}

/// [`resolve_selectable_definitions`] without the one-vs-many verdict: every
/// distinct definition the selector names, each with its requestable selector.
pub(crate) fn resolve_selectable_definition_groups(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    input: &str,
    resolve: impl Fn(&dyn IAnalyzer, &str) -> NameLookup<CodeUnitResolution>,
) -> NameLookup<SelectableDefinitionGroups> {
    resolve_selectable_definition_groups_bounded(
        analyzer,
        token,
        input,
        FuzzyResolveBudget::unbounded(),
        |analyzer, lookup| Ok(resolve(analyzer, lookup)),
    )
    .expect("an unbounded selectable resolution has no stop condition")
}

fn resolve_selectable_definition_groups_bounded(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    input: &str,
    budget: FuzzyResolveBudget<'_>,
    resolve: impl Fn(&dyn IAnalyzer, &str) -> Result<NameLookup<CodeUnitResolution>, FuzzyResolveStop>,
) -> Result<NameLookup<SelectableDefinitionGroups>, FuzzyResolveStop> {
    let mut scoped = match scoped_name_lookup_bounded(analyzer, input, budget, &resolve)? {
        ControlFlow::Continue(scoped) => scoped,
        ControlFlow::Break(path_error) => return Ok(path_error),
    };
    // Slash-free dotted prefixes are basename guesses only after a symbol miss (#21197).
    if scoped.admits_slash_free_guess()
        && let Some(guess) = dotted_slash_free_file_symbol_selector(analyzer, input)
        && let ControlFlow::Break(path_error) =
            scoped.adopt_path_selector_bounded(analyzer, input, guess, budget)?
    {
        return Ok(path_error);
    }
    selectable_groups_from_scoped_lookup(analyzer, token, input, scoped, &resolve)
}

/// The first stage of [`resolve_selectable_definitions_bounded`]: the name
/// lookup in the selector's explicit scope (`#`, `::`, `:` or a path-bearing
/// dotted prefix), without the slash-free dotted basename guess. A caller that
/// runs another symbol stage after a miss (`get_symbol_sources`) uses this, so
/// an intermediate miss never probes basenames; the caller makes the slash-free
/// guess itself once its last symbol stage misses (#22681).
pub(crate) fn resolve_scoped_selectable_definitions_bounded(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    input: &str,
    budget: FuzzyResolveBudget<'_>,
    resolve: impl Fn(&dyn IAnalyzer, &str) -> Result<NameLookup<CodeUnitResolution>, FuzzyResolveStop>,
) -> Result<NameLookup<SelectableDefinitionResolution>, FuzzyResolveStop> {
    let groups = match scoped_name_lookup_bounded(analyzer, input, budget, &resolve)? {
        ControlFlow::Continue(scoped) => {
            selectable_groups_from_scoped_lookup(analyzer, token, input, scoped, &resolve)?
        }
        ControlFlow::Break(path_error) => path_error,
    };
    Ok(groups.map(|groups| selectable_resolution_from_groups(input, groups)))
}

/// A selector's name lookup in its explicit scope, before any slash-free
/// dotted guess.
struct ScopedNameLookup<'a> {
    anchor: Option<String>,
    lookup: &'a str,
    resolution: NameLookup<CodeUnitResolution>,
    /// An explicit path anchor claimed the input; no slash-free guess may
    /// stand in for it.
    explicit_path: bool,
}

impl<'a> ScopedNameLookup<'a> {
    fn admits_slash_free_guess(&self) -> bool {
        self.anchor.is_none()
            && !self.explicit_path
            && self
                .resolution
                .is(|found| matches!(found, CodeUnitResolution::NotFound))
    }

    /// Replace a workspace miss with the lookup in the file a path selector
    /// names, or break with the path error that answers instead.
    fn adopt_path_selector_bounded(
        &mut self,
        analyzer: &dyn IAnalyzer,
        input: &str,
        path_selector: PathQualifiedSelector<'a>,
        budget: FuzzyResolveBudget<'_>,
    ) -> Result<ControlFlow<NameLookup<SelectableDefinitionGroups>>, FuzzyResolveStop> {
        match path_selector {
            // The user named the file: its scoped lookup is the answer.
            PathQualifiedSelector::Resolved {
                anchor: path_anchor,
                lookup: path_lookup,
            } => {
                self.resolution = anchor_scoped_codeunit_resolution_bounded(
                    analyzer,
                    &path_anchor,
                    path_lookup,
                    budget,
                )?;
                self.anchor = Some(path_anchor);
                self.lookup = path_lookup;
            }
            // We inferred the file from a dotted prefix: the guess counts only
            // on a usable hit. A miss leaves the workspace lookup, and the
            // coverage it owes, as the answer (#2409, #21856).
            PathQualifiedSelector::DottedGuess {
                anchor: path_anchor,
                lookup: path_lookup,
            } => {
                let guess = anchor_scoped_codeunit_resolution_bounded(
                    analyzer,
                    &path_anchor,
                    path_lookup,
                    budget,
                )?;
                if guess.is(|found| matches!(found, CodeUnitResolution::NotFound)) {
                    guess.probe();
                } else {
                    self.resolution = guess;
                    self.anchor = Some(path_anchor);
                    self.lookup = path_lookup;
                }
            }
            // A path error answers no name question.
            PathQualifiedSelector::AmbiguousPath(item) => {
                return Ok(ControlFlow::Break(NameLookup::unasked(
                    SelectableDefinitionGroups::NotFound(not_found_input(
                        input,
                        Some(format!(
                            "path is ambiguous; retry with one of: {}",
                            item.matches.join(", ")
                        )),
                    )),
                )));
            }
            PathQualifiedSelector::Blocked {
                input: anchor,
                kind,
            } => {
                return Ok(ControlFlow::Break(NameLookup::unasked(
                    SelectableDefinitionGroups::NotFound(not_found_input(
                        input,
                        Some(blocked_input_message(&anchor, kind)),
                    )),
                )));
            }
        }
        Ok(ControlFlow::Continue(()))
    }
}

fn scoped_name_lookup_bounded<'a>(
    analyzer: &dyn IAnalyzer,
    input: &'a str,
    budget: FuzzyResolveBudget<'_>,
    resolve: &impl Fn(&dyn IAnalyzer, &str) -> Result<NameLookup<CodeUnitResolution>, FuzzyResolveStop>,
) -> Result<
    ControlFlow<NameLookup<SelectableDefinitionGroups>, ScopedNameLookup<'a>>,
    FuzzyResolveStop,
> {
    let (anchor, lookup) = match split_workspace_definition_selector(analyzer, input) {
        DefinitionSelector::Name(name) => (None, name),
        DefinitionSelector::FileAnchored { anchor, lookup } => (Some(anchor), lookup),
    };
    let explicit_path_selector = anchor
        .is_none()
        .then(|| split_explicit_path_qualified_definition_selector(analyzer, input))
        .flatten();
    let non_rust_only = anchor.is_none()
        && is_non_rust_selector_target(analyzer, input, explicit_path_selector.as_ref());
    let resolution = match &anchor {
        Some(anchor) => {
            anchor_scoped_codeunit_resolution_bounded(analyzer, anchor, lookup, budget)?
        }
        None if non_rust_only => {
            non_rust_exact_codeunit_resolution_bounded(analyzer, lookup, budget)?
        }
        None => resolve(analyzer, lookup)?,
    };
    let mut scoped = ScopedNameLookup {
        anchor,
        lookup,
        resolution,
        explicit_path: explicit_path_selector.is_some(),
    };
    if let Some(path_selector) = explicit_path_selector
        && scoped.anchor.is_none()
        && scoped
            .resolution
            .is(|found| matches!(found, CodeUnitResolution::NotFound))
        && let ControlFlow::Break(path_error) =
            scoped.adopt_path_selector_bounded(analyzer, input, path_selector, budget)?
    {
        return Ok(ControlFlow::Break(path_error));
    }
    Ok(ControlFlow::Continue(scoped))
}

fn selectable_groups_from_scoped_lookup(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    input: &str,
    scoped: ScopedNameLookup<'_>,
    resolve: &impl Fn(&dyn IAnalyzer, &str) -> Result<NameLookup<CodeUnitResolution>, FuzzyResolveStop>,
) -> Result<NameLookup<SelectableDefinitionGroups>, FuzzyResolveStop> {
    let ScopedNameLookup {
        anchor,
        lookup,
        resolution,
        ..
    } = scoped;
    // The caller decides whether the lookup's answer is the tool's answer; the
    // diagnostic probe below owes nothing.
    resolution.try_map(|resolution| {
        let code_units = match resolution {
            CodeUnitResolution::Resolved(code_units) => code_units,
            CodeUnitResolution::Ambiguous(matches) => matches,
            CodeUnitResolution::NotFound => {
                let Some(anchor) = &anchor else {
                    // No anchor can mean the splitter *refused* one: it only accepts
                    // an anchor that names exactly one file, so `path.c#VEC` with two
                    // `path.c` in the tree degrades to the plain name `path.c#VEC`
                    // and misses. Reporting "no symbol matched" hides the real
                    // problem, so name the candidate files instead.
                    if let Some(note) = ambiguous_selector_anchor_note(analyzer, input) {
                        return Ok(SelectableDefinitionGroups::NotFound(not_found_input(
                            input,
                            Some(note),
                        )));
                    }
                    return Ok(SelectableDefinitionGroups::NotFound(
                        symbol_not_found_input(input),
                    ));
                };
                // Nothing resolved in the anchor file. Resolve globally once
                // for diagnostics: candidates elsewhere mean the symbol exists
                // but not here (the anchor recovery note's case); nothing
                // anywhere is a genuine not-found.
                let (_, bare_lookup) = split_kind_qualified_lookup(lookup);
                let Some(diagnostic_analyzer) = analyzer_for_anchor(analyzer, anchor) else {
                    return Ok(SelectableDefinitionGroups::NotFound(
                        symbol_not_found_input(input),
                    ));
                };
                let global_candidates = match resolve(diagnostic_analyzer, bare_lookup)?.probe() {
                    CodeUnitResolution::Resolved(units) | CodeUnitResolution::Ambiguous(units) => {
                        units
                    }
                    CodeUnitResolution::NotFound => Vec::new(),
                };
                if global_candidates.is_empty() {
                    return Ok(SelectableDefinitionGroups::NotFound(
                        symbol_not_found_input(input),
                    ));
                }
                let candidate_names = if looks_like_extensionless_path_anchor(anchor) {
                    code_unit_match_names(diagnostic_analyzer, token, &global_candidates)
                } else {
                    Vec::new()
                };
                return Ok(SelectableDefinitionGroups::NotFound(
                    symbol_source_anchor_not_found_input(input, anchor, lookup, &candidate_names),
                ));
            }
        };

        // Anchored resolution is already scoped to the anchor file; the filter is
        // a no-op safeguard and keeps the unanchored path untouched.
        let code_units = match anchor {
            Some(anchor) => code_units
                .into_iter()
                .filter(|unit| rel_path_string(unit.source()) == anchor)
                .collect(),
            None => code_units,
        };

        let groups = distinct_definitions(analyzer, token, code_units);
        Ok(if groups.is_empty() {
            SelectableDefinitionGroups::NotFound(symbol_not_found_input(input))
        } else {
            SelectableDefinitionGroups::Groups(groups)
        })
    })
}

/// The `path is ambiguous` note for a `path#symbol` input whose anchor matches
/// several files by basename, or `None` when no split point names an ambiguous
/// path.
///
/// `split_definition_selector_with_resolver` requires an anchor that resolves to
/// exactly one file, so an ambiguous basename is not an anchor at all and the
/// whole input degrades to a bare name that resolves to nothing. Re-probe the
/// same split points, longest anchor first (the #1216 order), and answer with
/// the wording `PathQualifiedSelector::AmbiguousPath` already uses for
/// `path::symbol`, so both selector spellings teach the same recovery.
fn ambiguous_selector_anchor_note(analyzer: &dyn IAnalyzer, input: &str) -> Option<String> {
    if !input.contains('#') {
        return None;
    }
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    for (index, _) in input.match_indices('#').rev() {
        let (anchor, name) = input.split_at(index);
        let name = &name[1..];
        if anchor.is_empty() || name.is_empty() || !looks_like_path_selector_anchor(anchor) {
            continue;
        }
        if let ResolvedFileInput::Ambiguous(item) = resolver.resolve_literal(anchor) {
            return Some(format!(
                "path is ambiguous; retry with one of: {}",
                item.matches.join(", ")
            ));
        }
    }
    None
}

pub(crate) fn ambiguous_symbol_selector_note(matches: &[String]) -> Option<String> {
    matches.first().map(|example| {
        format!("Ambiguous; re-call with one selector from `matches` (e.g. {example}).")
    })
}

/// Build an [`AmbiguousSymbol`] from every distinct selector a bare name
/// resolved to, capping the rendered `matches` list at
/// [`AMBIGUOUS_SYMBOL_MATCH_LIMIT`]. The note always states the true total so
/// a truncated response is never mistaken for the complete candidate set.
pub(crate) fn capped_ambiguous_symbol(target: &str, mut matches: Vec<String>) -> AmbiguousSymbol {
    let total = matches.len();
    let note = if total > AMBIGUOUS_SYMBOL_MATCH_LIMIT {
        matches.truncate(AMBIGUOUS_SYMBOL_MATCH_LIMIT);
        Some(format!(
            "Ambiguous ({total} candidates, showing {AMBIGUOUS_SYMBOL_MATCH_LIMIT}); refine with path#name or a qualified spelling."
        ))
    } else {
        ambiguous_symbol_selector_note(&matches)
    };
    AmbiguousSymbol {
        target: target.to_string(),
        matches,
        note,
    }
}

/// Split a definition selector into an optional file anchor and the name to
/// resolve, checking candidate anchors against the real workspace file set. A
/// plain input (`Anchor`) has no anchor; a file-anchored selector
/// (`charts/Anchor.ts#Anchor`), returned in a prior ambiguity result, picks one
/// of several same-named definitions.
///
/// Every caller must split against the workspace, never against a
/// shape heuristic: the heuristic accepts an extensionless directory-shaped
/// prefix as an anchor, so a `#`-bearing *filename* (Autofac's
/// `…VerifyGeneratedCode#01.verified.cs`) truncated at its first `#` produced a
/// plausible-looking anchor that names nothing and the real file was never
/// tried (#1198).
///
/// The returned anchor is the *resolved* workspace-relative path whenever the
/// anchor names a real file, not the string the caller typed. See
/// [`split_definition_selector_with_workspace_files`] for why.
pub(crate) fn split_workspace_definition_selector<'a>(
    analyzer: &dyn IAnalyzer,
    input: &'a str,
) -> DefinitionSelector<'a> {
    split_definition_selector_with_workspace_files(
        &WorkspaceFileResolver::for_analyzer(analyzer),
        input,
    )
}

/// [`split_workspace_definition_selector`] for callers that already hold a
/// [`WorkspaceFileResolver`] (its basename index is built once per instance).
///
/// The anchor is normalized to the resolved workspace-relative path. Every
/// consumer narrows candidates with `rel_path_string(unit.source()) == anchor`
/// (`anchor_scoped_codeunit_resolution` here, plus `sources.rs` and
/// `definitions.rs`), so a raw anchor that is not already a full relative path
/// filters everything away. `resolve_literal` accepts a unique *basename*, so
/// `path.c#VEC` for `src/util/path.c` split cleanly and then matched no unit at
/// all, reporting "`VEC` resolved, but no definition is in `path.c`".
/// [`split_path_qualified_definition_selector`] has always normalized this way;
/// the `#` splitter was the odd one out.
///
/// An anchor that names no file keeps the raw spelling: a slash-bearing anchor
/// is accepted on shape alone precisely so a typo (`src/wrong.js#Widget`) still
/// reaches the anchor-recovery diagnostics that quote it back.
///
/// The *complete* input naming a real workspace file outranks every `#` split
/// here, exactly as it does for historical `REV:path#symbol` selectors in
/// `split_git_history_source_selector` (#1216): a repository chooses its file
/// names, and `#` is one legal character in a name (marked's
/// `bin-config#hash.js`, Autofac's `...VerifyGeneratedCode#01.verified.cs`).
/// So `src/Outer.Part#one.cs`, an existing file, stays that file and is not
/// read as symbol `one.cs` anchored in `src/Outer.Part` (#3505). When both
/// readings are possible -- the whole input names a real file *and* a
/// `path#symbol` split of it names another real file plus a symbol -- the
/// whole-file reading wins and that one selector spelling is shadowed; the
/// declaration stays reachable through a bare symbol query or through a
/// longer selector whose anchor is the real file.
pub(crate) fn split_definition_selector_with_workspace_files<'a>(
    resolver: &WorkspaceFileResolver<'_>,
    input: &'a str,
) -> DefinitionSelector<'a> {
    if input.contains('#') && matches!(resolver.resolve_literal(input), ResolvedFileInput::File(_))
    {
        return DefinitionSelector::Name(input);
    }
    match split_definition_selector_with_resolver(input, |anchor| {
        matches!(resolver.resolve_literal(anchor), ResolvedFileInput::File(_))
    }) {
        DefinitionSelector::FileAnchored { anchor, lookup } => DefinitionSelector::FileAnchored {
            anchor: match resolver.resolve_literal(&anchor) {
                ResolvedFileInput::File(file) => rel_path_string(&file),
                _ => anchor,
            },
            lookup,
        },
        selector @ DefinitionSelector::Name(_) => selector,
    }
}

/// File-aware split: `#`-bearing paths (marked's fixture
/// `bin-config#hash.js`) mean the first `#` is not always the anchor
/// boundary. Walk every split point and keep the *longest* anchor that names a
/// real file; fall back to the plain parse when none checks out (the
/// `file.rs#r#type` raw-identifier case keeps its first-`#` split because
/// `file.rs#r` is not a file while `file.rs` is).
///
/// Longest-first matches the rule #1216 settled on for historical
/// `REV:path#symbol` selectors against the revision tree: when both the short
/// prefix and the longer `#`-bearing path exist (`a.cs` and `a.cs#x.cs`), the
/// deeper filename is the one the user spelled out, and the shorter one stays
/// addressable by simply not typing the extra segment.
///
/// The single-`#` fallback below only re-checks `anchor_is_file` for a
/// slash-free anchor. A slash (or backslash) is an unambiguous, intentional
/// path signal -- callers rely on that shape reaching the anchor-recovery
/// diagnostics (`anchor_not_found_input`,
/// `unsupported_selector_shape_guidance`'s extensionless-path note) even when
/// the named file does not exist, e.g. a typo'd `src/wrong.js#Widget` or a
/// Java FQN-as-path missing its extension. A slash-free anchor, including an
/// extensionless header, must name a real file before it is treated as one.
/// This also keeps a bare Rust raw identifier such as `DbColumn.r#type` a name
/// when `DbColumn.r` does not name a file (#1128).
///
/// M2 note (fqname-interned-segments): the plan envisions this split as
/// "optional Path-prefix + symbol segments", retiring the `.r`-lookalike
/// heuristic once the Path/symbol boundary is a recorded segment-kind
/// transition. That retirement is deliberately deferred: this splitter runs
/// *before* the input is bound to a language, so it cannot parse `r#type` into
/// a single (raw-identifier) `Member` segment to prove the `#` is intra-token —
/// only a language-aware `parse_symbol_path_fq` could, and threading language
/// into the pre-resolution splitter is a larger change. The `anchor_is_file`
/// resolver check is the semantic validation and already resolves the
/// `DbColumn.r#type` case correctly (`DbColumn.r` is not a file), so the
/// heuristic is not yet redundant. The #1128/#1131 anchor canaries pin this
/// behavior unchanged.
fn split_definition_selector_with_resolver<'a>(
    input: &'a str,
    anchor_is_file: impl Fn(&str) -> bool,
) -> DefinitionSelector<'a> {
    if input.matches('#').count() > 1 {
        for (index, _) in input.match_indices('#').rev() {
            let (anchor, name) = input.split_at(index);
            let name = &name[1..];
            if !anchor.is_empty() && !name.is_empty() && anchor_is_file(anchor) {
                return DefinitionSelector::FileAnchored {
                    anchor: anchor.to_string(),
                    lookup: name,
                };
            }
        }
    }
    match input.split_once('#') {
        Some((anchor, name))
            if !anchor.is_empty()
                && !name.is_empty()
                && (anchor_is_file(anchor)
                    || (looks_like_path_selector_anchor(anchor)
                        && (anchor.contains('/') || anchor.contains('\\')))) =>
        {
            DefinitionSelector::FileAnchored {
                anchor: anchor.to_string(),
                lookup: name,
            }
        }
        _ => DefinitionSelector::Name(input),
    }
}

pub(crate) fn split_path_qualified_definition_selector<'a>(
    analyzer: &dyn IAnalyzer,
    input: &'a str,
) -> Option<PathQualifiedSelector<'a>> {
    split_explicit_path_qualified_definition_selector(analyzer, input)
        .or_else(|| dotted_slash_free_file_symbol_selector(analyzer, input))
}

pub(crate) fn split_explicit_path_qualified_definition_selector<'a>(
    analyzer: &dyn IAnalyzer,
    input: &'a str,
) -> Option<PathQualifiedSelector<'a>> {
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    for separator in ["::", ":"] {
        let Some((path, name)) = input.split_once(separator) else {
            continue;
        };
        let path = path.trim();
        let name = name.trim();
        if path.is_empty() || name.is_empty() {
            continue;
        }
        if !looks_like_path_selector_anchor(path) {
            continue;
        }
        return Some(match resolver.resolve_literal(path) {
            ResolvedFileInput::File(file) => PathQualifiedSelector::Resolved {
                anchor: rel_path_string(&file),
                lookup: name,
            },
            ResolvedFileInput::Ambiguous(item) => PathQualifiedSelector::AmbiguousPath(item),
            ResolvedFileInput::AnalyzerOwned(_) => continue,
            ResolvedFileInput::NotFound(_) => continue,
            // A blocked anchor claims the input: do not try another separator
            // or a shorter dotted guess for a refused or uncertain path; carry
            // the reason instead of flattening to a normal unmatched input.
            ResolvedFileInput::Blocked { input, kind } => {
                return Some(PathQualifiedSelector::Blocked { input, kind });
            }
        });
    }

    dotted_explicit_file_symbol_selector(analyzer, input)
}

pub(crate) fn looks_like_path_selector_anchor(path: &str) -> bool {
    if path.contains('/') || path.contains('\\') {
        return true;
    }
    let Some(rel) = workspace_rel_path(path) else {
        return false;
    };
    rel.file_name()
        .and_then(|name| std::path::Path::new(name).extension())
        .is_some_and(|extension| !extension.is_empty())
}

pub(crate) fn unsupported_path_qualified_scan_symbol(
    resolver: &WorkspaceFileResolver,
    input: &str,
) -> Option<NotFoundInput> {
    let (path, symbol) = input.trim().split_once("::")?;
    let path = path.trim();
    let symbol = symbol.trim();
    if path.is_empty() || symbol.is_empty() {
        return None;
    }

    match resolver.resolve_literal(path) {
        ResolvedFileInput::File(file) => {
            let path = rel_path_string(&file);
            Some(not_found_input(
                input,
                Some(format!(
                    "unsupported path::symbol selector; re-call scan_usages_by_reference with symbols:[\"{symbol}\"] and paths:[\"{path}\"]"
                )),
            ))
        }
        ResolvedFileInput::Ambiguous(item) => Some(not_found_input(
            input,
            Some(format!(
                "unsupported path::symbol selector; `{}` is ambiguous; choose one path from {} and re-call scan_usages_by_reference with symbols:[\"{symbol}\"] and paths:[\"chosen/path\"]",
                item.input,
                path_match_sample(&item.matches)
            )),
        )),
        ResolvedFileInput::AnalyzerOwned(_) => None,
        ResolvedFileInput::NotFound(_) => None,
        ResolvedFileInput::Blocked { kind, .. } => Some(not_found_input(
            input,
            Some(format!(
                "unsupported path::symbol selector; {}",
                blocked_input_message(path, kind)
            )),
        )),
    }
}

pub(crate) fn path_match_sample(matches: &[String]) -> String {
    let sample = matches
        .iter()
        .take(SCAN_USAGES_PATH_SELECTOR_MATCH_LIMIT)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if matches.len() > SCAN_USAGES_PATH_SELECTOR_MATCH_LIMIT {
        format!(
            "{sample} (showing first {SCAN_USAGES_PATH_SELECTOR_MATCH_LIMIT} of {})",
            matches.len()
        )
    } else {
        sample
    }
}

/// The preferred selector for one definition. Module-scoped ecosystems (JS/TS)
/// are always file-anchored. [`distinct_definitions`] also anchors other
/// ecosystems when the same FQN spans multiple language/file domains.
pub(crate) fn definition_selector(unit: &CodeUnit) -> String {
    if UsageEcosystem::of(language_for_target(unit)).is_module_scoped() {
        file_anchored_definition_selector(unit)
    } else {
        unit.fq_name()
    }
}

pub(crate) fn file_anchored_definition_selector(unit: &CodeUnit) -> String {
    format!("{}#{}", rel_path_string(unit.source()), unit.fq_name())
}

/// The file-anchored selector that names one unit by kind as well as name, for
/// a macro and a declaration that share a spelling in one file (#4413). The
/// kind word is the one the outputs print in their `kind` field.
pub(crate) fn kind_qualified_definition_selector(unit: &CodeUnit) -> String {
    format!(
        "{}#{}#{}",
        rel_path_string(unit.source()),
        unit.kind().display_lowercase(),
        unit.fq_name()
    )
}

/// Splits a kind qualifier off an anchored lookup: `macro#NAME` in a
/// `path#macro#NAME` selector names the macro `NAME` in that file. A lookup
/// whose first `#` segment is not a kind word is a plain name, so every legacy
/// selector keeps its meaning.
pub(crate) fn split_kind_qualified_lookup(lookup: &str) -> (Option<CodeUnitType>, &str) {
    let Some((keyword, name)) = lookup.split_once('#') else {
        return (None, lookup);
    };
    match CodeUnitType::ALL
        .into_iter()
        .find(|kind| kind.display_lowercase() == keyword)
    {
        Some(kind) => (Some(kind), name),
        None => (None, lookup),
    }
}

/// Rendered signatures for selector keying: the language's complete bounded
/// persisted projection when it provides one, otherwise the analyzer's full
/// read (which may hydrate the owning `FileState`).
pub(crate) fn selector_signatures(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Vec<String> {
    language_support_for_hook(language_for_target(unit), "signatures_limited")
        .and_then(|support| support.signatures_limited(analyzer, unit, usize::MAX))
        .filter(|signatures| signatures.complete)
        .map_or_else(|| analyzer.signatures(unit), |signatures| signatures.rows)
}

#[derive(Default)]
struct CppSelectorFacts {
    signatures: HashMap<CodeUnit, Vec<String>>,
    roles: HashMap<CodeUnit, CppCallableUnitRole>,
    linkages: HashMap<CodeUnit, Option<CallableLinkage>>,
    first_range_starts: HashMap<CodeUnit, usize>,
}

impl CppSelectorFacts {
    fn load(analyzer: &dyn IAnalyzer, units: &[CodeUnit]) -> Self {
        let support = language_support_for_hook(
            Language::Cpp,
            "signature_metadata_limited/declaration_ranges_limited",
        )
        .expect("C++ language support must be registered");
        let mut facts = Self::default();
        for unit in units
            .iter()
            .filter(|unit| language_for_target(unit) == Language::Cpp && unit.is_callable())
        {
            facts
                .signatures
                .insert(unit.clone(), selector_signatures(analyzer, unit));

            let metadata = support
                .signature_metadata_limited(analyzer, unit, usize::MAX)
                .filter(|metadata| metadata.complete)
                .map_or_else(
                    || analyzer.signature_metadata(unit),
                    |metadata| metadata.rows,
                );
            facts
                .roles
                .insert(unit.clone(), cpp_callable_unit_role(analyzer, unit));
            facts.linkages.insert(
                unit.clone(),
                brokk_bifrost_cpp::identity::cpp_callable_linkage_from_metadata(metadata),
            );

            let first_range_start = support
                .declaration_ranges_limited(analyzer, unit, usize::MAX)
                .filter(|ranges| ranges.complete)
                .map_or_else(|| analyzer.ranges(unit), |ranges| ranges.rows)
                .into_iter()
                .map(|range| range.start_byte)
                .min();
            if let Some(first_range_start) = first_range_start {
                facts
                    .first_range_starts
                    .insert(unit.clone(), first_range_start);
            }
        }
        facts
    }

    fn signature_key(&self, unit: &CodeUnit) -> Vec<String> {
        let signatures = self.signatures.get(unit).cloned().unwrap_or_default();
        if signatures.is_empty() {
            unit.signature().map(str::to_string).into_iter().collect()
        } else {
            signatures
        }
    }

    fn role(&self, unit: &CodeUnit) -> CppCallableUnitRole {
        self.roles
            .get(unit)
            .copied()
            .unwrap_or(CppCallableUnitRole::Unknown)
    }

    fn linkage(&self, unit: &CodeUnit) -> Option<CallableLinkage> {
        self.linkages.get(unit).copied().flatten()
    }

    fn first_range_start(&self, unit: &CodeUnit) -> usize {
        self.first_range_starts
            .get(unit)
            .copied()
            .unwrap_or(usize::MAX)
    }
}

fn cpp_language_support(
    hook: &str,
) -> &'static dyn brokk_bifrost_analysis::analyzer::languages::LanguageSupport {
    brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(
        brokk_bifrost_core::analyzer::model::Language::Cpp,
        hook,
    )
    .expect("the C++ language support is registered")
}

fn cpp_selector_definitions_share_identity_evidence(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    facts: &CppSelectorFacts,
    left: &CodeUnit,
    right: &CodeUnit,
) -> bool {
    left.source() == right.source()
        || (left.fq_name() == right.fq_name()
            && left.signature() == right.signature()
            && matches!(facts.linkage(left), Some(CallableLinkage::External))
            && matches!(facts.linkage(right), Some(CallableLinkage::External))
            && cpp_language_support("header_body_files_are_related").header_body_files_are_related(
                analyzer,
                token,
                left.source(),
                right.source(),
            ))
}

fn cpp_callable_family_selectors(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    facts: &CppSelectorFacts,
    same_signature: &[CodeUnit],
) -> HashMap<CodeUnit, String> {
    let roles: HashMap<_, _> = same_signature
        .iter()
        .map(|unit| (unit.clone(), facts.role(unit)))
        .collect();
    let declarations: Vec<_> = same_signature
        .iter()
        .filter(|unit| {
            matches!(roles.get(*unit), Some(CppCallableUnitRole::DeclarationOnly))
                && matches!(facts.linkage(unit), Some(CallableLinkage::External))
        })
        .collect();
    let definitions: Vec<_> = same_signature
        .iter()
        .filter(|unit| {
            matches!(
                roles.get(*unit),
                Some(CppCallableUnitRole::Definition | CppCallableUnitRole::Both)
            ) && matches!(facts.linkage(unit), Some(CallableLinkage::External))
        })
        .collect();

    let mut definitions_by_declaration: HashMap<CodeUnit, Vec<CodeUnit>> = HashMap::default();
    for declaration in declarations {
        let related = definitions
            .iter()
            .filter(|definition| {
                cpp_selector_definitions_share_identity_evidence(
                    analyzer,
                    token,
                    facts,
                    declaration,
                    definition,
                )
            })
            .map(|definition| (*definition).clone())
            .collect();
        definitions_by_declaration.insert(declaration.clone(), related);
    }

    let mut canonical_declaration_by_definition: HashMap<CodeUnit, CodeUnit> = HashMap::default();
    for definition in definitions {
        let mut declarations: Vec<_> = definitions_by_declaration
            .iter()
            .filter(|(_, related)| related.as_slice() == [(*definition).clone()])
            .map(|(declaration, _)| declaration.clone())
            .collect();
        declarations.sort_by_key(|candidate| {
            (
                rel_path_string(candidate.source()),
                facts.first_range_start(candidate),
            )
        });
        if let Some(declaration) = declarations.into_iter().next() {
            canonical_declaration_by_definition.insert((*definition).clone(), declaration);
        }
    }

    same_signature
        .iter()
        .map(|unit| {
            let canonical = match roles.get(unit) {
                Some(CppCallableUnitRole::Definition) => canonical_declaration_by_definition
                    .get(unit)
                    .map(file_anchored_definition_selector),
                Some(CppCallableUnitRole::DeclarationOnly) => {
                    definitions_by_declaration.get(unit).and_then(|related| {
                        let [definition] = related.as_slice() else {
                            return None;
                        };
                        canonical_declaration_by_definition
                            .get(definition)
                            .map(file_anchored_definition_selector)
                    })
                }
                Some(CppCallableUnitRole::Both | CppCallableUnitRole::Unknown) | None => None,
            }
            .unwrap_or_else(|| file_anchored_definition_selector(unit));
            (unit.clone(), canonical)
        })
        .collect()
}

fn cpp_canonical_selectors(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    units: &[CodeUnit],
) -> HashMap<CodeUnit, String> {
    let facts = CppSelectorFacts::load(analyzer, units);
    cpp_canonical_selectors_with_facts(analyzer, token, units, &facts)
}

fn cpp_canonical_selectors_with_facts(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    units: &[CodeUnit],
    facts: &CppSelectorFacts,
) -> HashMap<CodeUnit, String> {
    let mut by_fqn_signature: HashMap<(String, Vec<String>), Vec<CodeUnit>> = HashMap::default();
    for unit in units {
        if language_for_target(unit) == Language::Cpp && unit.is_callable() {
            by_fqn_signature
                .entry((unit.fq_name(), facts.signature_key(unit)))
                .or_default()
                .push(unit.clone());
        }
    }

    let mut family_by_unit = HashMap::default();
    let mut families_by_fqn_signature: HashMap<(String, Vec<String>), HashSet<String>> =
        HashMap::default();
    for ((fqn, signature), members) in &by_fqn_signature {
        for (member, family) in cpp_callable_family_selectors(analyzer, token, facts, members) {
            family_by_unit.insert(member, family.clone());
            families_by_fqn_signature
                .entry((fqn.clone(), signature.clone()))
                .or_default()
                .insert(family);
        }
    }

    let mut collision_fqns = HashSet::default();
    for ((fqn, _), families) in &families_by_fqn_signature {
        if families.len() > 1 {
            collision_fqns.insert(fqn.clone());
        }
    }

    let mut canonical_by_fqn = HashMap::default();
    for unit in units {
        if language_for_target(unit) != Language::Cpp
            || !unit.is_callable()
            || collision_fqns.contains(&unit.fq_name())
        {
            continue;
        }
        let family = family_by_unit
            .get(unit)
            .cloned()
            .unwrap_or_else(|| file_anchored_definition_selector(unit));
        let prefer = matches!(facts.role(unit), CppCallableUnitRole::DeclarationOnly);
        let entry = canonical_by_fqn
            .entry(unit.fq_name())
            .or_insert_with(|| (prefer, family.clone()));
        if (prefer && !entry.0) || (prefer == entry.0 && family < entry.1) {
            *entry = (prefer, family);
        }
    }

    let mut out = HashMap::default();
    for unit in units {
        if language_for_target(unit) != Language::Cpp || !unit.is_callable() {
            continue;
        }
        let canonical = if collision_fqns.contains(&unit.fq_name()) {
            family_by_unit
                .get(unit)
                .cloned()
                .unwrap_or_else(|| file_anchored_definition_selector(unit))
        } else {
            canonical_by_fqn
                .get(&unit.fq_name())
                .map(|(_, selector)| selector.clone())
                .unwrap_or_else(|| file_anchored_definition_selector(unit))
        };
        out.insert(unit.clone(), canonical);
    }
    out
}

/// Partition resolved declarations into predictable, addressable groups while
/// preserving first-seen order. Declarations from one source file share a
/// selector, including overloads. Declarations from independently addressable
/// files are file-anchored so every ambiguity candidate can be re-queried.
/// Structured canonical selectors may prove that declarations in several files
/// form one logical definition (currently C++ declaration/definition families).
/// The `(file, fqn)` spellings that name both a macro and a non-macro
/// declaration. A macro lives in the preprocessor's namespace, so these two
/// identities cannot share the plain `path#name` selector (#4413). Two units of
/// one kind keep sharing it, as overloads always have.
fn macro_spelling_collisions(overloads: &[CodeUnit]) -> HashSet<(String, String)> {
    let mut macro_spellings = HashSet::default();
    let mut declaration_spellings = HashSet::default();
    for unit in overloads {
        let spelling = (rel_path_string(unit.source()), unit.fq_name());
        if unit.kind() == CodeUnitType::Macro {
            macro_spellings.insert(spelling);
        } else {
            declaration_spellings.insert(spelling);
        }
    }
    macro_spellings.retain(|spelling| declaration_spellings.contains(spelling));
    macro_spellings
}

pub(crate) fn distinct_definitions(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    overloads: Vec<CodeUnit>,
) -> Vec<(String, Vec<CodeUnit>)> {
    // Rendered signature equality is deliberately absent from this decision.
    // It is an internal presentation detail, not proof that two declarations
    // are the same logical symbol, and callers cannot predict it. File identity
    // is structured and already addressable. The only cross-file coalescing
    // comes from a structured canonical selector established by the analyzer.
    let mut scala_fqns_by_display: HashMap<String, HashSet<String>> = HashMap::default();
    let cpp_facts = CppSelectorFacts::load(analyzer, &overloads);
    let cpp_canonical = cpp_canonical_selectors_with_facts(analyzer, token, &overloads, &cpp_facts);
    let macro_collisions = macro_spelling_collisions(&overloads);
    let mut addressable_sources_by_fqn: HashMap<String, HashSet<String>> = HashMap::default();
    for unit in &overloads {
        let language = language_for_target(unit);
        if language == Language::Scala {
            scala_fqns_by_display
                .entry(display_symbol_for_target(analyzer, unit))
                .or_default()
                .insert(unit.fq_name());
        }
        addressable_sources_by_fqn
            .entry(unit.fq_name())
            .or_default()
            .insert(
                cpp_canonical
                    .get(unit)
                    .cloned()
                    .unwrap_or_else(|| rel_path_string(unit.source())),
            );
    }

    let mut groups: Vec<(String, Vec<CodeUnit>)> = Vec::new();
    for unit in overloads {
        let fqn = unit.fq_name();
        let spans_addressable_sources = addressable_sources_by_fqn
            .get(&fqn)
            .is_some_and(|sources| sources.len() > 1);
        let scala_companion_display = (language_for_target(&unit) == Language::Scala)
            .then(|| display_symbol_for_target(analyzer, &unit))
            .filter(|display| {
                scala_fqns_by_display
                    .get(display)
                    .is_some_and(|fqns| fqns.len() > 1)
            });
        let selector = if macro_collisions.contains(&(rel_path_string(unit.source()), fqn.clone()))
        {
            kind_qualified_definition_selector(&unit)
        } else if spans_addressable_sources {
            cpp_canonical
                .get(&unit)
                .cloned()
                .unwrap_or_else(|| file_anchored_definition_selector(&unit))
        } else if let Some(display) = scala_companion_display {
            // Scala companion classes and objects have distinct indexed
            // identities (`Atom` and `Atom$`) but one source-written,
            // summary-visible name. Group only that pair under its addressable
            // spelling; constructors retain their distinct selector (#2451).
            display
        } else {
            definition_selector(&unit)
        };
        match groups
            .iter_mut()
            .find(|(existing, _)| *existing == selector)
        {
            Some((_, units)) => units.push(unit),
            None => groups.push((selector, vec![unit])),
        }
    }
    groups
}

pub(crate) fn prefer_exact_lookup_matches(overloads: Vec<CodeUnit>, lookup: &str) -> Vec<CodeUnit> {
    if overloads.iter().any(|unit| unit.fq_name() == lookup) {
        overloads
            .into_iter()
            .filter(|unit| unit.fq_name() == lookup)
            .collect()
    } else {
        overloads
    }
}

pub(crate) fn code_unit_match_names(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    matches: &[CodeUnit],
) -> Vec<String> {
    distinct_definitions(analyzer, token, matches.to_vec())
        .into_iter()
        .map(|(selector, _)| selector)
        .collect()
}

pub(crate) fn unsupported_selector_shape_guidance(
    analyzer: &dyn IAnalyzer,
    input: &str,
) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(anchor) = line_range_anchor_selector(trimmed) {
        return Some(format!(
            "`{}` is a line/range anchor, not a symbol selector. Use get_summaries or `{}` as a file target for an outline, or retry as path#symbol with a real symbol name.",
            anchor.anchor, anchor.file_path
        ));
    }
    let decoded = percent_decode(trimmed);
    if decoded != trimmed
        && let Some(anchor) = line_range_anchor_selector(&decoded)
    {
        return Some(format!(
            "`{trimmed}` contains a URL-encoded line/range anchor; decode it to `{decoded}`. Line/range anchors are not symbol selectors; use get_summaries or `{}` as a file target for an outline, or retry as path#symbol with a real symbol name.",
            anchor.file_path
        ));
    }
    if let Some(note) = invalid_file_anchored_selector_guidance(analyzer, trimmed) {
        return Some(note);
    }
    if selector_ends_with_go_module_scope_segment(trimmed) {
        return Some(format!(
            "`{GO_MODULE_SCOPE_SEGMENT}` is an outline grouping for Go module-scope declarations, not a selectable symbol. Use a file path as a file target for an outline, or select a member as `pkg.{GO_MODULE_SCOPE_SEGMENT}.<name>` or `pkg.<name>`."
        ));
    }
    if let Some(name) = signature_string_selector_name(trimmed) {
        return Some(format!(
            "signature strings are not supported as symbol selectors; retry with the bare function name `{name}`"
        ));
    }
    if let Some((symbol, path)) = malformed_at_joined_selector(trimmed) {
        return Some(format!(
            "`symbol@path` selectors are not supported; retry with the bare symbol `{symbol}` plus the `paths` parameter `{path}`, or use `{path}#{symbol}`"
        ));
    }
    if let Some(PathQualifiedSelector::DottedGuess {
        anchor: path,
        lookup: symbol,
    }) = dotted_file_symbol_selector(analyzer, trimmed)
    {
        return Some(format!(
            "`{symbol}` is not a symbol in `{path}`; use `{path}` as a file target for an outline, or call get_summaries on `{path}`"
        ));
    }
    if looks_like_absolute_path(trimmed) {
        return Some(absolute_path_selector_guidance(analyzer, trimmed));
    }
    None
}

pub(crate) fn selector_ends_with_go_module_scope_segment(input: &str) -> bool {
    input
        .rsplit_once('.')
        .is_some_and(|(_, segment)| segment == GO_MODULE_SCOPE_SEGMENT)
}

pub(crate) struct LineRangeAnchorSelector<'a> {
    file_path: &'a str,
    anchor: &'a str,
}

pub(crate) fn line_range_anchor_selector(input: &str) -> Option<LineRangeAnchorSelector<'_>> {
    let (file_path, anchor) = input
        .rsplit_once("::")
        .or_else(|| input.rsplit_once('#'))
        .or_else(|| input.rsplit_once(':'))?;
    if file_path.is_empty() || anchor.is_empty() {
        return None;
    }
    is_line_range_anchor(anchor).then_some(LineRangeAnchorSelector { file_path, anchor })
}

pub(crate) fn is_line_range_anchor(anchor: &str) -> bool {
    if let Some(line) = anchor
        .strip_prefix("line ")
        .or_else(|| anchor.strip_prefix("Line "))
    {
        return !line.is_empty() && line.chars().all(|ch| ch.is_ascii_digit());
    }
    let Some((start, end)) = anchor.split_once('-') else {
        return is_line_anchor_part(anchor);
    };
    is_line_anchor_part(start) && is_line_anchor_part(end)
}

pub(crate) fn invalid_file_anchored_selector_guidance(
    analyzer: &dyn IAnalyzer,
    input: &str,
) -> Option<String> {
    let (path, selector) = input.split_once('#')?;
    if path.is_empty() || selector.is_empty() {
        return None;
    }
    let file = match WorkspaceFileResolver::for_analyzer(analyzer).resolve_literal(path) {
        ResolvedFileInput::File(file) => file,
        ResolvedFileInput::Ambiguous(_)
        | ResolvedFileInput::AnalyzerOwned(_)
        | ResolvedFileInput::NotFound(_) => return None,
        ResolvedFileInput::Blocked { input, kind } => {
            return Some(blocked_input_message(&input, kind));
        }
    };
    let path = rel_path_string(&file);
    if let Some(shorter) = redundant_filename_selector(&file, selector) {
        return Some(format!(
            "`{selector}` redundantly repeats the file name; retry `{path}#{shorter}`"
        ));
    }
    Some(format!(
        "`{selector}` is not a symbol selector for existing file `{path}`; use `{path}` as a file target for an outline, or retry `{path}#<symbol>` with a real symbol name"
    ))
}

pub(crate) fn redundant_filename_selector<'a>(
    file: &ProjectFile,
    selector: &'a str,
) -> Option<&'a str> {
    let filename = file.rel_path().file_name()?.to_str()?;
    selector
        .strip_prefix(filename)?
        .strip_prefix('.')
        .filter(|shorter| !shorter.is_empty())
}

pub(crate) fn looks_like_extensionless_path_anchor(anchor: &str) -> bool {
    let Some(path) = workspace_rel_path(anchor) else {
        return false;
    };
    (anchor.contains('/') || anchor.contains('\\'))
        && path
            .file_name()
            .is_some_and(|name| std::path::Path::new(name).extension().is_none())
}

pub(crate) fn is_line_anchor_part(part: &str) -> bool {
    let digits = part
        .strip_prefix('L')
        .or_else(|| part.strip_prefix('l'))
        .unwrap_or(part);
    !digits.is_empty() && digits.chars().all(|ch| ch.is_ascii_digit())
}

pub(crate) fn signature_string_selector_name(input: &str) -> Option<&str> {
    if !input.contains('(') || !input.contains(')') || !input.chars().any(char::is_whitespace) {
        return None;
    }
    let before_paren = input.split_once('(')?.0.trim_end();
    let name_start = before_paren
        .char_indices()
        .rev()
        .find_map(|(index, ch)| (!is_symbol_identifier_char(ch)).then_some(index + ch.len_utf8()))
        .unwrap_or(0);
    let name = before_paren[name_start..].trim();
    (!name.is_empty()).then_some(name)
}

pub(crate) fn is_symbol_identifier_char(ch: char) -> bool {
    brokk_bifrost_core::text_utils::is_unicode_identifier_char(ch) || ch == '$'
}

pub(crate) fn malformed_at_joined_selector(input: &str) -> Option<(&str, &str)> {
    let (symbol, path) = input.split_once('@')?;
    if symbol.is_empty() || path.is_empty() || path.contains('@') {
        return None;
    }
    (looks_like_file_target(path) || path.contains('/') || path.contains('\\'))
        .then_some((symbol, path))
}

pub(crate) fn dotted_file_symbol_selector<'a>(
    analyzer: &dyn IAnalyzer,
    input: &'a str,
) -> Option<PathQualifiedSelector<'a>> {
    dotted_explicit_file_symbol_selector(analyzer, input)
        .or_else(|| dotted_slash_free_file_symbol_selector(analyzer, input))
}

fn dotted_file_symbol_prefixes(input: &str) -> impl Iterator<Item = (&str, &str)> {
    input.rmatch_indices('.').filter_map(|(separator, _)| {
        let path = &input[..separator];
        let symbol = &input[separator + 1..];
        (!path.is_empty() && !symbol.is_empty() && !likely_file_target_extension(symbol))
            .then_some((path, symbol))
    })
}

fn dotted_explicit_file_symbol_selector<'a>(
    analyzer: &dyn IAnalyzer,
    input: &'a str,
) -> Option<PathQualifiedSelector<'a>> {
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    dotted_file_symbol_prefixes(input)
        .take_while(|(path, _)| path.contains(['/', '\\']))
        .find_map(|(path, symbol)| resolve_dotted_file_symbol_prefix(&resolver, path, symbol))
}

pub(crate) fn dotted_slash_free_file_symbol_selector<'a>(
    analyzer: &dyn IAnalyzer,
    input: &'a str,
) -> Option<PathQualifiedSelector<'a>> {
    let resolver = WorkspaceFileResolver::for_analyzer(analyzer);
    dotted_file_symbol_prefixes(input)
        .skip_while(|(path, _)| path.contains(['/', '\\']))
        .find_map(|(path, symbol)| resolve_dotted_file_symbol_prefix(&resolver, path, symbol))
}

fn resolve_dotted_file_symbol_prefix<'a>(
    resolver: &WorkspaceFileResolver<'_>,
    path: &str,
    symbol: &'a str,
) -> Option<PathQualifiedSelector<'a>> {
    Some(match resolver.resolve_literal(path) {
        ResolvedFileInput::File(file) => PathQualifiedSelector::DottedGuess {
            anchor: rel_path_string(&file),
            lookup: symbol,
        },
        ResolvedFileInput::Ambiguous(item) => PathQualifiedSelector::AmbiguousPath(item),
        ResolvedFileInput::AnalyzerOwned(_) | ResolvedFileInput::NotFound(_) => return None,
        // A blocked candidate is terminal even when a shorter prefix would resolve.
        ResolvedFileInput::Blocked { input, kind } => {
            PathQualifiedSelector::Blocked { input, kind }
        }
    })
}

pub(crate) fn looks_like_absolute_path(input: &str) -> bool {
    input.starts_with('/') || input.starts_with('\\') || has_drive_letter_prefix(input)
}

pub(crate) fn absolute_path_selector_guidance(analyzer: &dyn IAnalyzer, input: &str) -> String {
    if let Some(relative_path) = unique_absolute_suffix_match(analyzer, input) {
        return format!(
            "this looks like an absolute path; strip the workspace-root prefix and retry `{relative_path}`"
        );
    }
    "this looks like an absolute path; strip the workspace-root prefix and retry the workspace-relative path".to_string()
}

pub(crate) fn unique_absolute_suffix_match(
    analyzer: &dyn IAnalyzer,
    input: &str,
) -> Option<String> {
    let normalized = normalize_pattern(input);
    let matches: Vec<_> = analyzer
        .analyzed_files()
        .into_iter()
        .map(|file| rel_path_string(&file))
        .filter(|relative| normalized.ends_with(relative))
        .collect();
    match matches.as_slice() {
        [relative] => Some(relative.clone()),
        _ => None,
    }
}

pub(crate) fn looks_like_go_receiver_selector(target: &str) -> bool {
    let trimmed = target.trim();
    trimmed.starts_with('(') || trimmed.contains(".(")
}

pub(crate) fn likely_file_target_extension(extension: &str) -> bool {
    matches!(
        extension.to_ascii_lowercase().as_str(),
        "c" | "cc"
            | "cpp"
            | "cs"
            | "css"
            | "cxx"
            | "dart"
            | "go"
            | "gradle"
            | "groovy"
            | "h"
            | "hpp"
            | "htm"
            | "html"
            | "java"
            | "js"
            | "json"
            | "jsx"
            | "kt"
            | "kts"
            | "less"
            | "m"
            | "md"
            | "mm"
            | "php"
            | "properties"
            | "py"
            | "rb"
            | "rs"
            | "sass"
            | "scala"
            | "scss"
            | "sh"
            | "sql"
            | "svelte"
            | "swift"
            | "toml"
            | "ts"
            | "tsx"
            | "txt"
            | "vue"
            | "xml"
            | "yaml"
            | "yml"
    )
}

pub(crate) fn language_name(language: Language) -> String {
    language.config_label().to_string()
}

#[cfg(test)]
mod tests {

    use crate::searchtools::selectors::*;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_csharp_analysis::analyzer::csharp::CSharpAnalyzer;

    use brokk_bifrost_cpp_analysis::analyzer::cpp::CppAnalyzer;

    use brokk_bifrost_go_analysis::analyzer::go::GoAnalyzer;

    use brokk_bifrost_jvm_analysis::analyzer::java::JavaAnalyzer;

    use brokk_bifrost_js_ts_analysis::analyzer::javascript::JavascriptAnalyzer;

    use brokk_bifrost_jvm_analysis::analyzer::kotlin::KotlinAnalyzer;

    use brokk_bifrost_php_analysis::analyzer::php::PhpAnalyzer;

    use brokk_bifrost_python_analysis::analyzer::python::PythonAnalyzer;

    use brokk_bifrost_ruby_analysis::analyzer::ruby::RubyAnalyzer;

    use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;

    use brokk_bifrost_jvm_analysis::analyzer::scala::ScalaAnalyzer;

    use brokk_bifrost_js_ts_analysis::analyzer::typescript::TypescriptAnalyzer;

    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use std::sync::Arc;

    #[test]
    fn unresolved_extensionless_anchors_return_not_found_without_panicking() {
        use crate::inline_project::InlineTestProject;
        use crate::searchtools::{SymbolLookupParams, get_symbol_locations, get_symbol_sources};
        let fixture = InlineTestProject::new()
            .file("module.py", "class Existing:\n    pass\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let outside = workspace
            .analyzer()
            .project()
            .root()
            .parent()
            .unwrap()
            .join("r17_missing_anchor");
        for selector in [
            format!("{}#Widget", outside.display()),
            "../outside#Widget".to_owned(),
        ] {
            let params = SymbolLookupParams {
                symbols: vec![selector.clone()],
            };
            let locations = get_symbol_locations(workspace.analyzer(), params.clone());
            assert!(
                locations.locations.is_empty() && locations.incomplete.is_empty(),
                "{locations:?}"
            );
            assert_eq!(locations.not_found.len(), 1, "{locations:?}");
            let sources = get_symbol_sources(workspace.analyzer(), params);
            assert!(
                sources.complete && sources.sources.is_empty(),
                "{sources:?}"
            );
            assert_eq!(sources.not_found.len(), 1, "{sources:?}");
        }
    }

    /// Prove that persisted selector projections match fresh grouping without
    /// hydrating file states from the reopened workspace.
    fn assert_selector_parity_without_full_hydration(
        language: Language,
        files: &[(&str, &str)],
        lookup: &str,
        reset_full_hydration_count: impl Fn(&dyn IAnalyzer),
        full_hydration_count: impl Fn(&dyn IAnalyzer) -> usize,
    ) {
        let fixture = AnalyzerFixture::new_for_language(language, files);
        let fresh = fixture.analyzer.analyzer();
        if language == Language::Rust {
            crate::engine_tests::ensure_test_analyzer_resolution(fresh);
        }
        let scope = AnalyzerQueryScope::new(fresh);
        let token = scope.token();
        let fresh_definitions: Vec<_> = fresh.definitions(lookup).collect();
        assert!(
            fresh_definitions.len() >= 2,
            "{language:?} fixture must produce at least two definitions for `{lookup}`, got {fresh_definitions:?}"
        );
        let expected = distinct_definitions(fresh, token, fresh_definitions);

        let reopened = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(fixture.test_project().clone()),
            AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace should build");
        let analyzer = reopened.analyzer();
        if language == Language::Rust {
            crate::engine_tests::ensure_test_analyzer_resolution(analyzer);
        }
        let definitions: Vec<_> = analyzer.definitions(lookup).collect();
        assert_eq!(
            expected.iter().map(|(_, units)| units.len()).sum::<usize>(),
            definitions.len(),
            "{language:?} reopened workspace must resolve the same definitions"
        );

        reset_full_hydration_count(analyzer);
        let groups = distinct_definitions(analyzer, token, definitions);
        assert_eq!(
            expected, groups,
            "{language:?} selectors must match between a fresh and a reopened workspace"
        );
        assert_eq!(
            0,
            full_hydration_count(analyzer),
            "{language:?} selector rendering must not hydrate persisted file states"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3078: Combines a conclusive missing definition with a cancelled miss and checks aggregation preserves ambiguous-but-incomplete status"
    )]
    fn definition_outcome_key_keeps_complete_and_incomplete_misses_distinct() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupDiagnostic;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
            .file("widget.cpp", "struct Widget {};\n")
            .build();
        let analyzer = CppAnalyzer::from_project(fixture.project().clone());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let complete = DefinitionLookupOutcome {
            selection_reason: None,
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: Vec::new(),
            status: DefinitionLookupStatus::NoDefinition,
            reference: None,
            definitions: Vec::new(),
            lexical_definition: None,
            diagnostics: Vec::new(),
        };
        let mut cancelled = complete.clone();
        cancelled.diagnostics.push(DefinitionLookupDiagnostic {
            kind: "cancelled".to_string(),
            message: "cancelled fixture lookup".to_string(),
            claim: None,
        });
        let result = crate::searchtools::definitions::collapse_context_outcomes(
            &analyzer,
            scope.token(),
            DefinitionContextReferenceQuery {
                symbol: "Widget".to_string(),
                context: "Missing Missing".to_string(),
                target: "Missing".to_string(),
            },
            vec![complete, cancelled],
        );
        assert_eq!(result.status, "ambiguous", "{result:?}");
        assert!(!result.completion.is_complete(), "{result:?}");
        assert_eq!(
            result.completion.incomplete_reason(),
            Some(DefinitionLookupIncompleteReason::Cancelled)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#1707: Checks C++ declaration and definition collapse to the canonical header selector using persisted facts only"
    )]
    fn cpp_canonical_selectors_use_persisted_facts_without_full_hydration() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Cpp,
            &[
                ("include/api.h", "int compute(int value);\n"),
                (
                    "src/api.cpp",
                    "#include \"../include/api.h\"\nint compute(int value) { return value; }\n",
                ),
            ],
        );
        let initial = fixture.analyzer.analyzer();
        assert_eq!(2, initial.definitions("compute").count());

        let reopened = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(fixture.test_project().clone()),
            AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace should build");
        let analyzer = reopened.analyzer();
        let cpp = resolve_analyzer::<CppAnalyzer>(analyzer).expect("C++ analyzer");
        let definitions: Vec<_> = analyzer.definitions("compute").collect();
        assert_eq!(2, definitions.len());

        cpp.reset_full_hydration_count_for_test();
        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let selectors = cpp_canonical_selectors(analyzer, token, &definitions);
        assert!(
            selectors
                .values()
                .all(|selector| selector == "include/api.h#compute")
        );
        assert_eq!(
            0,
            cpp.full_hydration_count_for_test(),
            "selector facts must not hydrate the persisted header or implementation"
        );
    }

    // Restored persisted-projection coverage for each removed language adapter.

    #[test]
    fn php_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::Php,
            &[
                (
                    "one.php",
                    "<?php\nnamespace Alpha;\n\nfunction compute($value) { return $value; }\n",
                ),
                (
                    "two.php",
                    "<?php\nnamespace Alpha;\n\nfunction compute($value) { return $value; }\n",
                ),
            ],
            "Alpha.compute",
            |analyzer| {
                resolve_analyzer::<PhpAnalyzer>(analyzer)
                    .expect("PHP analyzer")
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<PhpAnalyzer>(analyzer)
                    .expect("PHP analyzer")
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn ruby_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::Ruby,
            &[
                (
                    "one.rb",
                    "module Alpha\n  def self.compute(value)\n    value\n  end\nend\n",
                ),
                (
                    "two.rb",
                    "module Alpha\n  def self.compute(value)\n    value\n  end\nend\n",
                ),
            ],
            "Alpha.compute",
            |analyzer| {
                resolve_analyzer::<RubyAnalyzer>(analyzer)
                    .expect("Ruby analyzer")
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<RubyAnalyzer>(analyzer)
                    .expect("Ruby analyzer")
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn csharp_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::CSharp,
            &[
                (
                    "One.cs",
                    "namespace Alpha { public partial class Service { public int Compute(int value) { return value; } } }\n",
                ),
                (
                    "Two.cs",
                    "namespace Alpha { public partial class Service { public int Compute(string value) { return 0; } } }\n",
                ),
            ],
            "Alpha.Service.Compute",
            |analyzer| {
                resolve_analyzer::<CSharpAnalyzer>(analyzer)
                    .expect("C# analyzer")
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<CSharpAnalyzer>(analyzer)
                    .expect("C# analyzer")
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn scala_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::Scala,
            &[
                (
                    "alpha/One.scala",
                    "package alpha\n\nobject Alpha {\n  def compute(value: Int): Int = value\n}\n",
                ),
                (
                    "alpha/Two.scala",
                    "package alpha\n\nobject Alpha {\n  def compute(value: Int): Int = value\n}\n",
                ),
            ],
            "alpha.Alpha$.compute",
            |analyzer| {
                resolve_analyzer::<ScalaAnalyzer>(analyzer)
                    .expect("Scala analyzer")
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<ScalaAnalyzer>(analyzer)
                    .expect("Scala analyzer")
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn java_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::Java,
            &[
                (
                    "alpha/Service.java",
                    "package alpha;\n\npublic class Service {\n    public int compute(int value) { return value; }\n}\n",
                ),
                (
                    "alpha/ServiceDup.java",
                    "package alpha;\n\npublic class Service {\n    public int compute(int value) { return value; }\n}\n",
                ),
            ],
            "alpha.Service.compute",
            |analyzer| {
                resolve_analyzer::<JavaAnalyzer>(analyzer)
                    .expect("Java analyzer")
                    .inner()
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<JavaAnalyzer>(analyzer)
                    .expect("Java analyzer")
                    .inner()
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn javascript_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::JavaScript,
            &[
                (
                    "alpha.js",
                    "export function compute(value) { return value; }\n",
                ),
                (
                    "beta.js",
                    "export function compute(value) { return value; }\n",
                ),
            ],
            "compute",
            |analyzer| {
                resolve_analyzer::<JavascriptAnalyzer>(analyzer)
                    .expect("JavaScript analyzer")
                    .inner()
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<JavascriptAnalyzer>(analyzer)
                    .expect("JavaScript analyzer")
                    .inner()
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn typescript_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::TypeScript,
            &[
                (
                    "alpha.ts",
                    "export function compute(value: number): number { return value; }\n",
                ),
                (
                    "beta.ts",
                    "export function compute(value: number): number { return value; }\n",
                ),
            ],
            "compute",
            |analyzer| {
                resolve_analyzer::<TypescriptAnalyzer>(analyzer)
                    .expect("TypeScript analyzer")
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<TypescriptAnalyzer>(analyzer)
                    .expect("TypeScript analyzer")
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn go_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::Go,
            &[
                (
                    "alpha/one.go",
                    "package alpha\n\nfunc compute(value int) int { return value }\n",
                ),
                (
                    "alpha/two.go",
                    "package alpha\n\nfunc compute(value int) int { return value }\n",
                ),
            ],
            "alpha.compute",
            |analyzer| {
                resolve_analyzer::<GoAnalyzer>(analyzer)
                    .expect("Go analyzer")
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<GoAnalyzer>(analyzer)
                    .expect("Go analyzer")
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn python_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::Python,
            &[
                ("alpha.py", "def compute(value):\n    return value\n"),
                (
                    "alpha/__init__.py",
                    "def compute(value):\n    return value\n",
                ),
            ],
            "alpha.compute",
            |analyzer| {
                resolve_analyzer::<PythonAnalyzer>(analyzer)
                    .expect("Python analyzer")
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<PythonAnalyzer>(analyzer)
                    .expect("Python analyzer")
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn rust_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::Rust,
            &[
                (
                    "src/alpha.rs",
                    "pub fn compute(value: i32) -> i32 { value }\n",
                ),
                (
                    "src/alpha/mod.rs",
                    "pub fn compute(value: i32) -> i32 { value }\n",
                ),
            ],
            "alpha.compute",
            |analyzer| {
                resolve_analyzer::<RustAnalyzer>(analyzer)
                    .expect("Rust analyzer")
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<RustAnalyzer>(analyzer)
                    .expect("Rust analyzer")
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    fn kotlin_selectors_match_persisted_projection_without_full_hydration() {
        assert_selector_parity_without_full_hydration(
            Language::Kotlin,
            &[
                (
                    "alpha/One.kt",
                    "package alpha\n\nfun compute(value: Int): Int = value\n",
                ),
                (
                    "alpha/Two.kt",
                    "package alpha\n\nfun compute(value: Int): Int = value\n",
                ),
            ],
            "alpha.compute",
            |analyzer| {
                resolve_analyzer::<KotlinAnalyzer>(analyzer)
                    .expect("Kotlin analyzer")
                    .reset_full_hydration_count_for_test();
            },
            |analyzer| {
                resolve_analyzer::<KotlinAnalyzer>(analyzer)
                    .expect("Kotlin analyzer")
                    .full_hydration_count_for_test()
            },
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21197: dotted hits rebuilt the basename index")]
    fn dotted_symbol_locations_skip_workspace_index_on_each_request() {
        use crate::inline_project::InlineTestProject;

        for (file, source, symbol) in [
            (
                "Table.kt",
                "package org.jetbrains.exposed.v1.core\nclass Table\n",
                "org.jetbrains.exposed.v1.core.Table",
            ),
            (
                "lib/request.js",
                "const accepts = require('accepts');\n",
                "request.js.accepts",
            ),
            ("src/lib.rs", "pub fn to_value() {}\n", "value.to_value"),
        ] {
            let mut fixture = InlineTestProject::new().file(file, source);
            if file == "src/lib.rs" {
                fixture = fixture.file(
                    "Cargo.toml",
                    "[package]\nname='value'\nversion='0.1.0'\nedition='2021'\n",
                );
            }
            let fixture = fixture.build();
            let workspace = fixture.certified_workspace_analyzer(
                brokk_bifrost_analysis::test_support::no_host_jdk_config(),
            );
            let analyzer = workspace.analyzer();
            crate::engine_tests::ensure_test_analyzer_resolution(analyzer);
            for _ in 0..2 {
                let _scope = AnalyzerQueryScope::new(analyzer);
                let index = analyzer.workspace_file_index_cell().expect("active query");
                let result = get_symbol_locations(
                    analyzer,
                    SymbolLookupParams {
                        symbols: vec![symbol.into()],
                    },
                );
                assert!(result.incomplete.is_empty(), "{result:?}");
                assert!(
                    result.locations.iter().any(|loc| loc.path == file),
                    "{result:?}"
                );
                assert!(index.get().is_none(), "indexed workspace for {symbol}");
                // Positive control: this scope observes a real basename fallback.
                WorkspaceFileResolver::for_analyzer(analyzer).resolve_literal("missing");
                assert!(index.get().is_some());
            }
        }
    }

    #[test]
    fn dotted_selector_misses_preserve_path_diagnostics() {
        let fixture = crate::inline_project::InlineTestProject::new()
            .file("a/item.py", "class A: pass\n")
            .file("b/item.py", "class B: pass\n")
            .build();
        #[cfg(unix)]
        brokk_bifrost_analysis::test_support::create_fifo(&fixture.root().join("blocked"));
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        for (symbol, note) in [
            ("unknown.Missing", SYMBOL_NOT_FOUND_NOTE),
            (
                "item.py.Missing",
                "path is ambiguous; retry with one of: a/item.py, b/item.py",
            ),
            #[cfg(unix)]
            ("blocked.Missing", "`blocked` is not a regular file"),
        ] {
            let resolution = resolve_selectable_definition_groups(
                analyzer,
                scope.token(),
                symbol,
                resolve_codeunit_fuzzy,
            )
            .answer(analyzer);
            let SelectableDefinitionGroups::NotFound(missing) = resolution else {
                panic!("unexpected match for {symbol}");
            };
            assert_eq!(missing.input, symbol);
            assert_eq!(missing.note.as_deref(), Some(note), "{symbol}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21197: basename probes preempted dotted symbols")]
    fn dotted_selector_symbols_precede_slash_free_basename_guesses() {
        let fixture = crate::inline_project::InlineTestProject::new()
            .file("a/foo.kt", "package a\nclass A\n")
            .file("b/foo.kt", "package b\nclass B\n")
            .file("a/config", "")
            .file("b/config", "")
            .file("pkg/Bar.kt", "package pkg.foo.kt\nclass Bar\n")
            .file("pkg/Widget.kt", "package pkg.config\nclass Widget\n")
            .file("pkg/helper.kt", "package pkg\nclass Helper\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        );
        let analyzer = workspace.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let index = analyzer.workspace_file_index_cell().expect("active query");
        let resolve = |symbol| {
            resolve_selectable_definition_groups(
                analyzer,
                scope.token(),
                symbol,
                resolve_codeunit_fuzzy,
            )
            .answer(analyzer)
        };
        for symbol in ["foo.kt.Bar", "config.Widget"] {
            let SelectableDefinitionGroups::Groups(groups) = resolve(symbol) else {
                panic!("expected a symbol hit for {symbol}");
            };
            assert_eq!(groups[0].1[0].fq_name(), format!("pkg.{symbol}"));
            assert!(index.get().is_none(), "{symbol}");
        }
        let SelectableDefinitionGroups::Groups(groups) = resolve("helper.kt.Helper") else {
            panic!("expected file-scoped fallback");
        };
        assert_eq!(groups[0].1[0].fq_name(), "pkg.Helper");
        assert!(index.get().is_some());
        for (symbol, file) in [
            ("foo.kt.Missing", "foo.kt"),
            ("config.Missing", "config"),
            ("foo.kt::Bar", "foo.kt"),
        ] {
            let SelectableDefinitionGroups::NotFound(missing) = resolve(symbol) else {
                panic!("expected an ambiguous path for {symbol}");
            };
            assert_eq!(
                missing.note,
                Some(format!(
                    "path is ambiguous; retry with one of: a/{file}, b/{file}"
                ))
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21197: exact source hits built the basename index")]
    fn dotted_selector_sources_probe_basenames_only_after_an_exact_miss() {
        use crate::searchtools::{SymbolLookupParams, get_symbol_sources};

        let fixture = crate::inline_project::InlineTestProject::new()
            .file("lib/helper.kt", "package pkg\nclass Helper\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        );
        let analyzer = workspace.analyzer();
        crate::engine_tests::ensure_test_analyzer_resolution(analyzer);
        for (symbol, fallback) in [("pkg.Helper", false), ("helper.kt.Helper", true)] {
            let _scope = AnalyzerQueryScope::with_new_outer_request_and_cancellation(
                analyzer,
                &brokk_bifrost_core::CancellationToken::new(),
            );
            let index = analyzer.workspace_file_index_cell().expect("active query");
            assert!(index.get().is_none());
            let result = get_symbol_sources(
                analyzer,
                SymbolLookupParams {
                    symbols: vec![symbol.into()],
                },
            );
            assert!(result.complete, "{result:?}");
            assert!(
                result
                    .sources
                    .iter()
                    .any(|source| source.path == "lib/helper.kt"),
                "{result:?}"
            );
            assert_eq!(index.get().is_some(), fallback, "{symbol}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22681: source and definition-context lookups guessed dotted basenames before fuzzy symbols"
    )]
    fn dotted_selector_multi_stage_lookups_guess_slash_free_basenames_last() {
        use crate::searchtools::definitions::resolve_definition_context_symbol;
        use crate::searchtools::{SymbolLookupParams, get_symbol_sources};

        let fixture = crate::inline_project::InlineTestProject::new()
            .file("a/foo.kt", "package a\nclass A\n")
            .file("b/foo.kt", "package b\nclass B\n")
            .file("pkg/Bar.kt", "package pkg.foo.kt\nclass Bar\n")
            .file("pkg/helper.kt", "package pkg\nclass Helper\n")
            .file("foo.kt.gen/Gen.kt", "package gen\nclass Gen\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        );
        let analyzer = workspace.analyzer();
        crate::engine_tests::ensure_test_analyzer_resolution(analyzer);
        let sources = |symbol: &str| {
            get_symbol_sources(
                analyzer,
                SymbolLookupParams {
                    symbols: vec![symbol.into()],
                },
            )
        };
        {
            // A fuzzy hit never builds the workspace basename index.
            let scope = AnalyzerQueryScope::with_new_outer_request_and_cancellation(
                analyzer,
                &brokk_bifrost_core::CancellationToken::new(),
            );
            let index = analyzer.workspace_file_index_cell().expect("active query");
            let units = resolve_definition_context_symbol(analyzer, scope.token(), "foo.kt.Bar");
            assert!(units.is_ok(), "{units:?}");
            assert!(index.get().is_none());
        }
        let scope = AnalyzerQueryScope::new(analyzer);
        let context = |symbol| resolve_definition_context_symbol(analyzer, scope.token(), symbol);

        // A fuzzy symbol hit outranks the ambiguous `foo.kt` basename guess,
        // and a guess still answers once every symbol stage misses.
        for (symbol, path, fq_name) in [
            ("foo.kt.Bar", "pkg/Bar.kt", "pkg.foo.kt.Bar"),
            ("helper.kt.Helper", "pkg/helper.kt", "pkg.Helper"),
        ] {
            let result = sources(symbol);
            assert!(result.complete, "{symbol}: {result:?}");
            assert!(result.ambiguous_paths.is_empty(), "{symbol}: {result:?}");
            assert!(
                result.sources.iter().any(|source| source.path == path),
                "{symbol}: {result:?}"
            );
            let units = context(symbol).unwrap_or_else(|err| panic!("{symbol}: {err:?}"));
            assert_eq!(units.len(), 1, "{symbol}: {units:?}");
            assert_eq!(units[0].fq_name(), fq_name);
        }

        // A whole input that names a real directory is that directory, ahead
        // of a dotted prefix that names several files (#3505).
        let result = sources("foo.kt.gen");
        assert!(result.ambiguous_paths.is_empty(), "{result:?}");
        assert!(
            result
                .sources
                .iter()
                .any(|source| source.path == "foo.kt.gen/Gen.kt"),
            "{result:?}"
        );

        // On a symbol miss the typed ambiguous-path answer is kept.
        let result = sources("foo.kt.Missing");
        assert_eq!(result.ambiguous_paths.len(), 1, "{result:?}");
        assert_eq!(result.ambiguous_paths[0].input, "foo.kt");
        assert_eq!(result.ambiguous_paths[0].matches, ["a/foo.kt", "b/foo.kt"]);
        let diagnostics = context("foo.kt.Missing").expect_err("ambiguous path");
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(diagnostics[0].kind, "ambiguous_path");
        assert_eq!(
            diagnostics[0].message,
            "`foo.kt` is ambiguous; matches: a/foo.kt, b/foo.kt"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22681: a deferred dotted basename guess rendered a C++ prototype beside its definition"
    )]
    fn dotted_selector_slash_free_guess_keeps_the_definition_preference() {
        use crate::searchtools::{SymbolLookupParams, get_symbol_sources};

        let fixture = crate::inline_project::InlineTestProject::new()
            .file("src/widget.cpp", "void run();\n\nvoid run() {}\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        crate::engine_tests::ensure_test_analyzer_resolution(analyzer);
        let result = get_symbol_sources(
            analyzer,
            SymbolLookupParams {
                symbols: vec!["widget.cpp.run".into()],
            },
        );
        assert!(result.complete, "{result:?}");
        let [source] = result.sources.as_slice() else {
            panic!("expected only the definition: {result:?}");
        };
        assert_eq!(source.path, "src/widget.cpp");
        assert_eq!(source.text.trim(), "void run() {}");
    }
}
