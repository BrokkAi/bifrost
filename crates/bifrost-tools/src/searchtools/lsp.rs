//! The analyzer side of the `lsp` MCP tool (#16113).
//!
//! The tool copies the interface of Claude Code's built-in `LSP` tool: nine
//! operations over a `(filePath, line, character)` position. This module
//! answers them from Bifrost's analyzer and returns typed results; the MCP
//! crate renders them as the built-in tool's result text.
//!
//! Coordinates are Bifrost's own: 1-based lines and 1-based columns counted in
//! Unicode scalar values. Where Bifrost knows an answer is incomplete or
//! ambiguous, the response carries a note saying so, never a silently partial
//! list.

use crate::searchtools::navigation::{
    DefinitionLookupResult, DefinitionReferenceQuery, GetDefinitionParams, GetTypeParams,
    TypeReferenceQuery, get_definitions_by_location_prepared_with_cancellation,
    get_type_by_location_prepared,
};
use crate::searchtools::scan_usages::{
    ScanUsagesEntry, ScanUsagesIncompleteReason, ScanUsagesStatus, ScanUsagesTarget, UsageHitRow,
    scan_usage_rows_by_location,
};
use crate::searchtools::selectors::{DefinitionCandidate, language_name};
use brokk_bifrost_analysis::analyzer::common::{
    display_identifier_for_target, display_symbol_for_target, parent_fq_name_for_target,
};
use brokk_bifrost_analysis::analyzer::declaration_range::DeclarationNameRangeContext;
use brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolPatternBatch;
use brokk_bifrost_analysis::analyzer::structural::facts::{FileFacts, Span};
use brokk_bifrost_analysis::analyzer::structural::occurrence_rows::{
    OccurrenceFileResult, OccurrenceRow, OccurrenceTarget, OccurrencesCancelled,
    occurrences_for_file_at_lines,
};
use brokk_bifrost_analysis::analyzer::structural::occurrences::OccurrenceRole;
use brokk_bifrost_analysis::analyzer::structural::provider::StructuralFactsLimitedOutcome;
use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
    EdgeCompleteness, EdgeIncompleteReason, forward_axis_gate, forward_edges_from_occurrences,
};
use brokk_bifrost_analysis::analyzer::{CodeUnit, IAnalyzer, ProjectFile};
use brokk_bifrost_core::analyzer::common::language_for_target;
use brokk_bifrost_core::analyzer::model::ClassLikeKind;
use brokk_bifrost_core::analyzer::model::{CodeUnitType, Range};
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
use brokk_bifrost_core::analyzer::structural::resolution::MethodFamilyRelation;
use brokk_bifrost_core::analyzer::usages::model::{
    ReferenceFacets, ReferenceKind, ReferenceKindSet, Truth, UsageHitKind, UsageProof,
};
use brokk_bifrost_core::analyzer::usages::reference_site::{
    SourceLocationRequest, byte_offset_for_character_column, resolve_reference_site,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::text_utils::line_column_for_offset;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LspOperation {
    GoToDefinition,
    FindReferences,
    Hover,
    DocumentSymbol,
    WorkspaceSymbol,
    GoToImplementation,
    PrepareCallHierarchy,
    IncomingCalls,
    OutgoingCalls,
}

impl LspOperation {
    /// `documentSymbol` and `workspaceSymbol` take a position only because the
    /// built-in tool's schema requires one; they ignore it.
    pub fn uses_position(self) -> bool {
        !matches!(self, Self::DocumentSymbol | Self::WorkspaceSymbol)
    }
}

/// The arguments of one `lsp` call, as Claude Code's tool declares them.
#[derive(Debug, Clone, Deserialize)]
pub struct LspRequest {
    pub operation: LspOperation,
    #[serde(rename = "filePath")]
    pub file_path: String,
    pub line: usize,
    pub character: usize,
    #[serde(default)]
    pub query: Option<String>,
}

impl LspRequest {
    /// Parse and validate raw tool arguments. The error text is the detail the
    /// built-in tool reports after `Invalid input: `.
    pub fn parse(arguments: &serde_json::Value) -> Result<Self, String> {
        let request: Self = serde_json::from_value(arguments.clone()).map_err(|e| e.to_string())?;
        if request.line == 0 {
            return Err("line: Number must be greater than 0".to_string());
        }
        if request.character == 0 {
            return Err("character: Number must be greater than 0".to_string());
        }
        Ok(request)
    }
}

/// A 1-based position. `path` is workspace-relative with `/` separators.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LspLocation {
    pub path: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone)]
pub struct LspHover {
    /// Start of the hovered token.
    pub line: usize,
    pub column: usize,
    pub markdown: String,
}

/// The LSP `SymbolKind` names the built-in tool prints. Bifrost's coarse
/// declaration kinds map to the nearest one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LspSymbolKind {
    File,
    Module,
    Class,
    Method,
    Field,
    Constructor,
    Enum,
    Interface,
    Function,
    Variable,
    Constant,
    EnumMember,
    Struct,
    TypeParameter,
}

impl LspSymbolKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::File => "File",
            Self::Module => "Module",
            Self::Class => "Class",
            Self::Method => "Method",
            Self::Field => "Field",
            Self::Constructor => "Constructor",
            Self::Enum => "Enum",
            Self::Interface => "Interface",
            Self::Function => "Function",
            Self::Variable => "Variable",
            Self::Constant => "Constant",
            Self::EnumMember => "EnumMember",
            Self::Struct => "Struct",
            Self::TypeParameter => "TypeParameter",
        }
    }

    /// The kind of a local binding, named by the definition lookup's
    /// declaration kind. LSP has no kind for a parameter or a label, so those
    /// are variables.
    fn for_local(kind: &str) -> Self {
        match kind {
            "type_parameter" => Self::TypeParameter,
            "block_local_type" => Self::Class,
            _ => Self::Variable,
        }
    }
}

/// One declaration of a file's outline. `depth` is its nesting by
/// containment; entries are in outline order.
#[derive(Debug, Clone)]
pub struct LspDocumentSymbol {
    pub depth: usize,
    pub name: String,
    pub kind: LspSymbolKind,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct LspWorkspaceSymbol {
    pub name: String,
    pub kind: LspSymbolKind,
    pub path: String,
    pub line: usize,
    pub container: Option<String>,
}

/// A function or method as the call hierarchy names it.
#[derive(Debug, Clone)]
pub struct LspCallItem {
    pub name: String,
    pub kind: LspSymbolKind,
    pub path: String,
    /// First line of the declaration.
    pub line: usize,
}

/// One caller or callee and the sites that connect it to the prepared item,
/// as 1-based `(line, column)`.
#[derive(Debug, Clone)]
pub struct LspCall {
    pub item: LspCallItem,
    pub sites: Vec<(usize, usize)>,
}

#[derive(Debug, Clone)]
pub enum LspBody {
    CallItems(Vec<LspCallItem>),
    IncomingCalls {
        calls: Vec<LspCall>,
        /// The scan established that nothing calls the item: complete, with no
        /// undecided, unconfirmed or unlisted site. Only then may an empty
        /// list read "nothing calls this function".
        absence_proven: bool,
    },
    OutgoingCalls {
        calls: Vec<LspCall>,
        /// As for incoming calls: the item's body was fully examined and no
        /// reference to a callable was undecided, unproven or unresolved.
        absence_proven: bool,
    },
    DocumentSymbols(Vec<LspDocumentSymbol>),
    WorkspaceSymbols(Vec<LspWorkspaceSymbol>),
    Definitions(Vec<LspLocation>),
    References {
        /// Proven references, with the declaration's own name first.
        proven: Vec<LspLocation>,
        /// Sites Bifrost could not prove refer to the symbol.
        unproven: Vec<LspLocation>,
        /// Unconfirmed sites the scan counted but did not keep; the true
        /// number of unconfirmed sites is `unproven.len()` plus this.
        unproven_unlisted: usize,
    },
    Hover(Option<LspHover>),
}

/// A typed answer plus the notes that qualify it. Notes are rendered after the
/// built-in result text, one `Note:` line each.
#[derive(Debug, Clone)]
pub struct LspResponse {
    pub body: LspBody,
    pub notes: Vec<String>,
}

impl LspResponse {
    fn new(body: LspBody) -> Self {
        Self {
            body,
            notes: Vec::new(),
        }
    }
}

/// Why the tool could not even start answering. These are the built-in
/// tool's own error texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LspRefusal {
    /// `No LSP server available for file type: <.ext>`
    UnsupportedFileType {
        extension: String,
    },
    /// The path names no file of the analyzed workspace.
    NotInWorkspace {
        path: String,
    },
    ResolutionStillPreparing {
        completed: usize,
        total: usize,
    },
    ResolutionNotPrepared {
        cause: brokk_bifrost_analysis::analyzer::ResolutionNotPreparedCause,
        missing_count: usize,
    },
    ResolutionCancelled,
    ResolutionUnavailable {
        message: String,
    },
}

fn resolution_outcome(
    outcome: Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    >,
) -> Result<(), LspRefusal> {
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    match outcome {
        Ok(ResolutionEnsureOutcome::Ready(_)) => Ok(()),
        Ok(ResolutionEnsureOutcome::StillPreparing { completed, total }) => {
            Err(LspRefusal::ResolutionStillPreparing { completed, total })
        }
        Ok(ResolutionEnsureOutcome::NotPrepared {
            cause,
            missing_count,
        }) => Err(LspRefusal::ResolutionNotPrepared {
            cause,
            missing_count,
        }),
        Ok(ResolutionEnsureOutcome::Cancelled) => Err(LspRefusal::ResolutionCancelled),
        Err(error) => Err(LspRefusal::ResolutionUnavailable {
            message: format!("resolution preparation failed: {error}"),
        }),
    }
}

pub fn lsp(
    analyzer: &dyn IAnalyzer,
    request: &LspRequest,
    cancellation: &CancellationToken,
) -> Result<LspResponse, LspRefusal> {
    lsp_with_build_cancellation(analyzer, request, &CancellationToken::new(), cancellation)
}

fn lsp_resolution_languages(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Vec<brokk_bifrost_core::analyzer::Language> {
    use brokk_bifrost_core::analyzer::Language;
    let present = analyzer.languages();
    let dispatch = analyzer.file_dispatch_language(file);
    let family: &[Language] = match dispatch {
        Language::JavaScript | Language::TypeScript => {
            &[Language::JavaScript, Language::TypeScript]
        }
        Language::Java | Language::Kotlin | Language::Scala => {
            &[Language::Java, Language::Kotlin, Language::Scala]
        }
        _ => std::slice::from_ref(&dispatch),
    };
    family
        .iter()
        .copied()
        .filter(|language| *language != Language::None && present.contains(language))
        .collect()
}

fn lsp_symbols_with_ensure(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    request: &LspRequest,
    build_cancellation: &CancellationToken,
    cancellation: &CancellationToken,
    ensure: impl FnOnce() -> Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    >,
) -> Result<LspResponse, LspRefusal> {
    run_lsp_with_rust_placement_retry(
        analyzer,
        build_cancellation,
        cancellation,
        || {
            Ok(match request.operation {
                LspOperation::DocumentSymbol => document_symbols(analyzer, file),
                _ => workspace_symbols(analyzer, file, request, cancellation),
            })
        },
        ensure,
    )
}

fn run_lsp_with_rust_placement_retry(
    analyzer: &dyn IAnalyzer,
    build_cancellation: &CancellationToken,
    cancellation: &CancellationToken,
    attempt: impl FnMut() -> Result<LspResponse, LspRefusal>,
    ensure: impl FnOnce() -> Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    >,
) -> Result<LspResponse, LspRefusal> {
    brokk_bifrost_analysis::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        Some(cancellation),
        attempt,
        ensure,
        |outcome, _| {
            use brokk_bifrost_analysis::analyzer::i_analyzer::RustPlacementRetryUnready;
            let outcome = match outcome {
                RustPlacementRetryUnready::Ensure(outcome) => outcome,
                RustPlacementRetryUnready::InvalidatedAfterEnsure => {
                    return (
                        Err(
                            if cancellation.is_cancelled() || build_cancellation.is_cancelled() {
                                LspRefusal::ResolutionCancelled
                            } else {
                                LspRefusal::ResolutionStillPreparing {
                                    completed: 0,
                                    total: 1,
                                }
                            },
                        ),
                        false,
                    );
                }
            };
            (
                resolution_outcome(outcome).and_then(|()| unreachable!("ready retries")),
                false,
            )
        },
    )
}

pub fn lsp_with_build_cancellation(
    analyzer: &dyn IAnalyzer,
    request: &LspRequest,
    build_cancellation: &CancellationToken,
    cancellation: &CancellationToken,
) -> Result<LspResponse, LspRefusal> {
    let file = workspace_file(analyzer, &request.file_path)?;
    if !request.operation.uses_position() {
        if matches!(request.operation, LspOperation::WorkspaceSymbol)
            && request.query.as_deref().unwrap_or("").trim().is_empty()
        {
            return Ok(LspResponse::new(LspBody::WorkspaceSymbols(Vec::new())));
        }
        if cancellation.is_cancelled() || build_cancellation.is_cancelled() {
            return Err(LspRefusal::ResolutionCancelled);
        }
        return lsp_symbols_with_ensure(
            analyzer,
            &file,
            request,
            build_cancellation,
            cancellation,
            || {
                analyzer.ensure_resolution_for_languages_for_tool(
                    &[brokk_bifrost_core::analyzer::model::Language::Rust],
                    build_cancellation,
                    cancellation,
                )
            },
        );
    }
    let source = analyzer
        .project()
        .read_source(&file)
        .map_err(|_| LspRefusal::NotInWorkspace {
            path: request.file_path.clone(),
        })?;
    if cancellation.is_cancelled() || build_cancellation.is_cancelled() {
        return Err(LspRefusal::ResolutionCancelled);
    }
    let languages = lsp_resolution_languages(analyzer, &file);
    if !languages.is_empty() {
        resolution_outcome(analyzer.ensure_resolution_for_languages_for_tool(
            &languages,
            build_cancellation,
            cancellation,
        ))?;
    }
    let site = Site::new(&file, source, request);
    let run_positional = || {
        let mut response = match request.operation {
            LspOperation::GoToDefinition => go_to_definition(analyzer, &site, cancellation),
            LspOperation::FindReferences => find_references(analyzer, &site, cancellation),
            LspOperation::Hover => hover(analyzer, &site, cancellation),
            LspOperation::GoToImplementation => go_to_implementation(analyzer, &site, cancellation),
            LspOperation::PrepareCallHierarchy => {
                prepare_call_hierarchy(analyzer, &site, cancellation)
            }
            LspOperation::IncomingCalls => incoming_calls(analyzer, &site, cancellation),
            LspOperation::OutgoingCalls => outgoing_calls(analyzer, &site, cancellation),
            LspOperation::DocumentSymbol | LspOperation::WorkspaceSymbol => {
                unreachable!("answered above without a position")
            }
        };
        if response.is_empty() {
            site.note_missing_symbol(&mut response.notes);
        }
        Ok(response)
    };
    if languages.contains(&brokk_bifrost_core::analyzer::Language::Rust) {
        run_lsp_with_rust_placement_retry(
            analyzer,
            build_cancellation,
            cancellation,
            run_positional,
            || {
                analyzer.ensure_resolution_for_languages_for_tool(
                    &[brokk_bifrost_core::analyzer::Language::Rust],
                    build_cancellation,
                    cancellation,
                )
            },
        )
    } else {
        run_positional()
    }
}

impl LspResponse {
    fn is_empty(&self) -> bool {
        match &self.body {
            LspBody::CallItems(items) => items.is_empty(),
            LspBody::IncomingCalls { calls, .. } | LspBody::OutgoingCalls { calls, .. } => {
                calls.is_empty()
            }
            LspBody::DocumentSymbols(symbols) => symbols.is_empty(),
            LspBody::WorkspaceSymbols(symbols) => symbols.is_empty(),
            LspBody::Definitions(locations) => locations.is_empty(),
            LspBody::References {
                proven,
                unproven,
                unproven_unlisted,
            } => proven.is_empty() && unproven.is_empty() && *unproven_unlisted == 0,
            LspBody::Hover(hover) => hover.is_none(),
        }
    }
}

fn workspace_file(analyzer: &dyn IAnalyzer, path: &str) -> Result<ProjectFile, LspRefusal> {
    let extension = Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| format!(".{extension}"))
        .unwrap_or_default();
    let language = brokk_bifrost_core::analyzer::Language::from_path(Path::new(path));
    if language == brokk_bifrost_core::analyzer::Language::None {
        return Err(LspRefusal::UnsupportedFileType { extension });
    }
    // MCP and CLI callers pass a workspace-relative path: bifrost-mcp's
    // `normalize_lsp_request` rewrites `filePath` before this runs.
    debug_assert!(
        Path::new(path).is_relative(),
        "lsp expects a workspace-relative path, got {path}"
    );
    analyzer
        .project()
        .file_by_rel_path(Path::new(path))
        .ok_or_else(|| LspRefusal::NotInWorkspace {
            path: path.to_string(),
        })
}

/// The requested position inside one source file.
struct Site<'a> {
    file: &'a ProjectFile,
    path: String,
    context: DeclarationNameRangeContext,
    line: usize,
    character: usize,
    /// The byte under the requested position, when the position is inside the
    /// file.
    byte: Option<usize>,
}

impl<'a> Site<'a> {
    fn new(file: &'a ProjectFile, source: String, request: &LspRequest) -> Self {
        let context = DeclarationNameRangeContext::new(file, source);
        let line_starts = context.line_starts();
        let byte = (request.line <= line_starts.len())
            .then(|| {
                let start = line_starts[request.line - 1];
                let end = line_starts
                    .get(request.line)
                    .copied()
                    .unwrap_or(context.content().len());
                byte_offset_for_character_column(
                    context.content(),
                    start,
                    end,
                    request.line,
                    request.character,
                )
                .ok()
            })
            .flatten();
        Self {
            file,
            path: brokk_bifrost_core::path_utils::rel_path_string(file),
            context,
            line: request.line,
            character: request.character,
            byte,
        }
    }

    fn reference_query(&self) -> DefinitionReferenceQuery {
        DefinitionReferenceQuery {
            path: self.path.clone(),
            line: Some(self.line),
            column: Some(self.character),
        }
    }

    /// Start line and column of the token at the position, or `None` when the
    /// position is not on a token.
    fn token_start(&self) -> Option<(usize, usize)> {
        let request = SourceLocationRequest {
            file: self.file.clone(),
            line: Some(self.line),
            column: Some(self.character),
            start_byte: None,
            end_byte: None,
        };
        let site =
            resolve_reference_site(&request, self.context.content(), self.context.root_node())
                .ok()?;
        Some(line_column_for_offset(
            self.context.content(),
            self.context.line_starts(),
            site.focus_start_byte,
        ))
    }

    /// Whether a parsed identifier leaf covers the position.
    fn on_identifier(&self) -> bool {
        let (Some(byte), Some(root)) = (self.byte, self.context.root_node()) else {
            return false;
        };
        root.descendant_for_byte_range(byte, byte + 1)
            .is_some_and(|node| node.child_count() == 0 && is_identifier_kind(node.kind()))
    }

    /// When the position is not on an identifier, say where the identifiers of
    /// the line are, so a caller whose column is slightly off can correct it.
    fn note_missing_symbol(&self, notes: &mut Vec<String>) {
        if self.on_identifier() {
            return;
        }
        let identifiers = self.identifiers_on_line();
        let mut note = format!("Note: no symbol at {}:{}.", self.line, self.character);
        if identifiers.is_empty() {
            note.push_str(&format!(" Line {} holds no identifiers.", self.line));
        } else {
            let listed = identifiers
                .iter()
                .map(|(name, column)| format!("{name} ({column})"))
                .collect::<Vec<_>>()
                .join(", ");
            note.push_str(&format!(" Identifiers on line {}: {listed}.", self.line));
        }
        notes.push(note);
    }

    fn identifiers_on_line(&self) -> Vec<(String, usize)> {
        let (Some(root), Some(&start)) = (
            self.context.root_node(),
            self.context.line_starts().get(self.line - 1),
        ) else {
            return Vec::new();
        };
        let content = self.context.content();
        let end = self
            .context
            .line_starts()
            .get(self.line)
            .copied()
            .unwrap_or(content.len());
        let mut found = Vec::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if node.end_byte() <= start || node.start_byte() >= end {
                continue;
            }
            if node.child_count() == 0 {
                if is_identifier_kind(node.kind())
                    && let Some(name) = content.get(node.byte_range())
                {
                    let (_, column) = line_column_for_offset(
                        content,
                        self.context.line_starts(),
                        node.start_byte(),
                    );
                    found.push((node.start_byte(), name.to_string(), column));
                }
                continue;
            }
            let mut cursor = node.walk();
            stack.extend(node.children(&mut cursor));
        }
        found.sort();
        found
            .into_iter()
            .map(|(_, name, column)| (name, column))
            .collect()
    }
}

/// Grammar vocabulary: every tree-sitter grammar Bifrost ships names its
/// identifier leaves `identifier` or `<something>_identifier`.
fn is_identifier_kind(kind: &str) -> bool {
    kind.ends_with("identifier")
}

fn definition_location(candidate: &DefinitionCandidate) -> LspLocation {
    LspLocation {
        path: candidate.path.clone(),
        line: candidate.start_line,
        column: candidate.start_column.unwrap_or(1),
    }
}

/// What a position names: a declaration with a unit, or a local binding, which
/// has none.
struct Target {
    unit: Option<CodeUnit>,
    /// The definition lookup's rendering of the target, when the lookup found it.
    candidate: Option<DefinitionCandidate>,
    /// Where the target's name is declared.
    location: LspLocation,
}

struct ResolvedTargets {
    targets: Vec<Target>,
    lookup: DefinitionLookupResult,
}

impl ResolvedTargets {
    fn units(&self) -> impl Iterator<Item = &CodeUnit> {
        self.targets
            .iter()
            .filter_map(|target| target.unit.as_ref())
    }

    /// The notes the definition lookup contributes to any answer built on it.
    fn note_lookup(&self, notes: &mut Vec<String>, what: &str) {
        if self.lookup.status == "ambiguous" {
            notes.push("Note: ambiguous; Bifrost found several possible definitions.".to_string());
        }
        incomplete_note(&self.lookup, what, notes);
        if self.targets.is_empty() {
            note_unresolved_status(&self.lookup, notes);
        }
    }
}

/// Resolve the position to the declarations it names. The definition lookup
/// answers a reference; a position on a declaration's own name is answered by
/// that declaration, because the lookup of some languages does not answer
/// there (a JS/TS declaration name "does not reference indexed definitions").
fn targets_at(
    analyzer: &dyn IAnalyzer,
    syntax: &mut DeclarationSyntax<'_>,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> ResolvedTargets {
    let lookup = definitions_at(analyzer, site, cancellation);
    let mut targets: Vec<Target> = Vec::new();
    for candidate in &lookup.definitions {
        let target = Target {
            unit: declaration_for_candidate(analyzer, candidate),
            location: definition_location(candidate),
            candidate: Some(candidate.clone()),
        };
        if !targets
            .iter()
            .any(|existing| existing.unit == target.unit && existing.location == target.location)
        {
            targets.push(target);
        }
    }
    if targets.is_empty() {
        for unit in declarations_named_at(analyzer, site) {
            let Some((line, column)) = syntax.name_position(&unit) else {
                continue;
            };
            targets.push(Target {
                location: LspLocation {
                    path: brokk_bifrost_core::path_utils::rel_path_string(unit.source()),
                    line,
                    column,
                },
                unit: Some(unit),
                candidate: None,
            });
        }
    }
    ResolvedTargets { targets, lookup }
}

/// The declarations of the file whose name token covers the position.
fn declarations_named_at(analyzer: &dyn IAnalyzer, site: &Site<'_>) -> Vec<CodeUnit> {
    let Some(byte) = site.byte else {
        return Vec::new();
    };
    let covers = |range: &brokk_bifrost_core::analyzer::model::Range| {
        range.start_byte <= byte && byte < range.end_byte
    };
    let mut units: Vec<CodeUnit> = analyzer
        .location_declarations(site.file)
        .into_iter()
        .filter(|unit| !unit.is_synthetic() && !unit.is_file_scope())
        .filter(|unit| analyzer.location_ranges(unit).iter().any(covers))
        .filter(|unit| {
            site.context
                .location_name_ranges(analyzer, unit)
                .iter()
                .any(covers)
        })
        .collect();
    units.sort();
    units
}

fn definitions_at(
    analyzer: &dyn IAnalyzer,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> DefinitionLookupResult {
    let mut results = get_definitions_by_location_prepared_with_cancellation(
        analyzer,
        GetDefinitionParams {
            references: vec![site.reference_query()],
        },
        Some(cancellation),
    )
    .results;
    assert_eq!(results.len(), 1, "one reference yields one lookup result");
    results.pop().expect("one lookup result")
}

fn incomplete_note(result: &DefinitionLookupResult, what: &str, notes: &mut Vec<String>) {
    if let Some(reason) = result.completion.incomplete_reason() {
        let reason = serde_json::to_value(reason)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_default();
        notes.push(format!(
            "Note: incomplete ({reason}); there may be other {what}."
        ));
    }
}

fn go_to_definition(
    analyzer: &dyn IAnalyzer,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> LspResponse {
    let mut syntax = DeclarationSyntax::new(analyzer);
    let resolved = targets_at(analyzer, &mut syntax, site, cancellation);
    let mut seen = BTreeSet::new();
    let locations = resolved
        .targets
        .iter()
        .map(|target| target.location.clone())
        .filter(|location| seen.insert(location.clone()))
        .collect();
    let mut response = LspResponse::new(LspBody::Definitions(locations));
    resolved.note_lookup(&mut response.notes, "definitions");
    response
}

/// A lookup that found nothing says why when its answer was a gap rather than
/// "nothing is there", so an agent does not read an index gap as an absence.
fn note_unresolved_status(result: &DefinitionLookupResult, notes: &mut Vec<String>) {
    if !result.definitions.is_empty() || result.status == "invalid_location" {
        return;
    }
    if let Some(diagnostic) = result.diagnostics.first() {
        // The message continues with a source excerpt and a recovery hint
        // written for the batch tools.
        let reason = diagnostic.message.lines().next().unwrap_or("");
        notes.push(format!("Note: {}: {reason}", result.status));
    }
}

fn row_location(row: &UsageHitRow) -> LspLocation {
    LspLocation {
        path: row.path.clone(),
        line: row.line,
        column: row.column.unwrap_or(1),
    }
}

fn find_references(
    analyzer: &dyn IAnalyzer,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> LspResponse {
    let mut syntax = DeclarationSyntax::new(analyzer);
    let resolved = targets_at(analyzer, &mut syntax, site, cancellation);
    let mut notes = Vec::new();
    resolved.note_lookup(&mut notes, "references");
    if resolved.targets.len() > 1 {
        notes.push(format!(
            "Note: ambiguous; the position resolves to {} declarations and the references of all of them are listed.",
            resolved.targets.len()
        ));
    }

    let mut declarations = Vec::new();
    let mut proven = BTreeSet::new();
    let mut unproven = BTreeSet::new();
    let mut unproven_unlisted = 0usize;
    for target in &resolved.targets {
        let location = &target.location;
        if target.unit.is_none() {
            let name = target
                .candidate
                .as_ref()
                .map_or("", |candidate| &candidate.name);
            notes.push(format!(
                "Note: references of the local binding `{name}` at {}:{}:{} are not scanned.",
                location.path, location.line, location.column
            ));
            continue;
        }
        let scan = scan_usage_rows_by_location(
            analyzer,
            ScanUsagesTarget {
                path: location.path.clone(),
                line: location.line,
                column: Some(location.column),
                symbol: None,
            },
            cancellation.clone(),
        );
        let entry = &scan.entry;
        let subject = format!(
            "the declaration at {}:{}:{}",
            location.path, location.line, location.column
        );
        if !note_scan_outcome(entry, &subject, "references", &mut notes) {
            continue;
        }
        declarations.push(location.clone());
        if let Some(text) = &scan.reference_only_note {
            notes.push(format!("Note: {text}."));
        }
        note_scan_advisories(&scan.scan_notes, &mut notes);
        if entry.status == ScanUsagesStatus::VerifiedAbsent
            && scan.proven.is_empty()
            && scan.unproven.is_empty()
            && scan.unproven_unlisted == 0
            && scan.reference_only_note.is_none()
            && scan.scan_notes.is_empty()
        {
            // The declaration is listed as the built-in tool lists it, so say
            // that nothing else refers to it rather than leave "1 reference"
            // to be read as one use.
            notes.push(format!(
                "Note: the only location listed is the declaration at {}:{}:{} itself; Bifrost verified that nothing else refers to it.",
                location.path, location.line, location.column
            ));
        }
        proven.extend(scan.proven.iter().map(row_location));
        unproven.extend(scan.unproven.iter().map(row_location));
        unproven_unlisted += scan.unproven_unlisted;
    }
    declarations.sort();
    declarations.dedup();
    unproven.retain(|location| !proven.contains(location) && !declarations.contains(location));
    proven.retain(|location| !declarations.contains(location));
    let mut listed = declarations;
    listed.extend(proven);
    if unproven_unlisted > 0 {
        notes.push(format!(
            "Note: up to {unproven_unlisted} more unconfirmed candidate references may exist than are listed; the scan keeps a sample of them."
        ));
    }
    let mut response = LspResponse::new(LspBody::References {
        proven: listed,
        unproven: unproven.into_iter().collect(),
        unproven_unlisted,
    });
    response.notes = notes;
    response
}

/// Turn a usage scan's status into notes. Returns whether the scan resolved its
/// declaration, so that its rows may be listed.
fn note_scan_outcome(
    entry: &ScanUsagesEntry,
    subject: &str,
    what: &str,
    notes: &mut Vec<String>,
) -> bool {
    match entry.status {
        ScanUsagesStatus::Found
        | ScanUsagesStatus::NoExternalUsages
        | ScanUsagesStatus::VerifiedAbsent => {}
        ScanUsagesStatus::UnverifiedAbsent => {
            notes.push(format!(
                "Note: {what} of {subject} are not proven absent{}.",
                scan_caveat_suffix(entry)
            ));
        }
        ScanUsagesStatus::TooManyCallsites => {
            // The scan keeps only a sample once it passes its call-site cap, so
            // a nonempty list must not read as the whole answer.
            notes.push(format!(
                "Note: incomplete (too_many_callsites); the scan of {what} of {subject} \
                 stopped at its call-site limit, the list is a sample, and more {what} \
                 may exist{}.",
                scan_caveat_suffix(entry)
            ));
        }
        ScanUsagesStatus::NotFound | ScanUsagesStatus::Ambiguous | ScanUsagesStatus::Failure => {
            // The scan's message continues with a source excerpt and a
            // recovery hint written for `scan_usages_by_location`.
            let reason = entry
                .message
                .as_deref()
                .and_then(|message| message.lines().next())
                .unwrap_or("the declaration was not resolved");
            notes.push(format!("Note: no {what} scanned for {subject}: {reason}"));
            return false;
        }
    }
    if let Some(reason) = entry.completion.incomplete_reason()
        && entry.status != ScanUsagesStatus::UnverifiedAbsent
        && entry.status != ScanUsagesStatus::TooManyCallsites
    {
        notes.push(format!(
            "Note: incomplete ({}); there may be other {what}.",
            scan_reason_label(reason)
        ));
    }
    true
}

/// The scan's own notes about uses it does not list, such as a reference under
/// an inactive `#[cfg]`. The first line of each: the rest is written for the
/// scan tools.
fn note_scan_advisories(scan_notes: &[String], notes: &mut Vec<String>) {
    for note in scan_notes {
        notes.push(format!(
            "Note: the usage scan reports: {}",
            note.lines().next().unwrap_or(note)
        ));
    }
}

fn scan_reason_label(reason: ScanUsagesIncompleteReason) -> String {
    serde_json::to_value(reason)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn scan_caveat_suffix(entry: &ScanUsagesEntry) -> String {
    let mut reasons = Vec::new();
    if let Some(reason) = entry.completion.incomplete_reason() {
        reasons.push(scan_reason_label(reason));
    }
    reasons.extend(
        entry
            .absence_caveats
            .iter()
            .map(|caveat| caveat.as_str().to_string()),
    );
    if reasons.is_empty() {
        String::new()
    } else {
        format!(" ({})", reasons.join(", "))
    }
}

fn hover(
    analyzer: &dyn IAnalyzer,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> LspResponse {
    let Some((line, column)) = site.token_start() else {
        return LspResponse::new(LspBody::Hover(None));
    };
    let mut syntax = DeclarationSyntax::new(analyzer);
    let resolved = targets_at(analyzer, &mut syntax, site, cancellation);
    let mut notes = Vec::new();
    resolved.note_lookup(&mut notes, "definitions");
    let mut blocks: Vec<String> = resolved
        .targets
        .iter()
        .map(|target| hover_block(analyzer, &mut syntax, target))
        .collect();
    let types = get_type_by_location_prepared(
        analyzer,
        GetTypeParams {
            references: vec![TypeReferenceQuery {
                path: site.path.clone(),
                line: Some(site.line),
                column: Some(site.character),
            }],
        },
    );
    for result in &types.results {
        let fqns: Vec<&str> = result.types.iter().map(|ty| ty.fqn.as_str()).collect();
        let reason = result
            .diagnostics
            .first()
            .and_then(|diagnostic| diagnostic.message.lines().next())
            .map(|line| format!(": {line}"))
            .unwrap_or_default();
        match (result.status.as_str(), fqns.as_slice()) {
            ("resolved", [only]) => blocks.push(format!("Type: {only}")),
            ("resolved" | "ambiguous", []) => {}
            ("resolved" | "ambiguous", several) => {
                blocks.push(format!("Type: one of {}", several.join(", ")));
                notes.push(format!(
                    "Note: ambiguous; the type lookup found {} possible types.",
                    several.len()
                ));
            }
            // A definite absence of a type or a position that is not an
            // expression: nothing to say.
            ("no_type" | "not_found" | "invalid_location" | "unsupported_language", _) => {}
            // At a declaration's own name the type lookup has no reference site
            // to read; the declaration block already answers.
            ("unavailable", []) if !blocks.is_empty() => {}
            (status, []) => notes.push(format!(
                "Note: the type lookup did not finish ({status}{reason}); the type of this position is unknown."
            )),
            (status, several) => {
                blocks.push(format!("Type (incomplete: {status}): {}", several.join(" | ")));
                notes.push(format!(
                    "Note: incomplete ({status}{reason}); the type may be a different one."
                ));
            }
        }
    }
    let hover = (!blocks.is_empty()).then(|| LspHover {
        line,
        column,
        markdown: blocks.join("\n\n"),
    });
    let mut response = LspResponse::new(LspBody::Hover(hover));
    response.notes = notes;
    response
}

/// The declaration a definition candidate names, or `None` for a local
/// binding, which has no declaration unit.
fn declaration_for_candidate(
    analyzer: &dyn IAnalyzer,
    candidate: &DefinitionCandidate,
) -> Option<CodeUnit> {
    let fqn = candidate.fqn.as_deref()?;
    let target = super::selectors::analyzer_for_anchor(analyzer, &candidate.path)?;
    target
        .get_definitions(fqn)
        .into_iter()
        .filter(|unit| {
            brokk_bifrost_core::path_utils::rel_path_string(unit.source()) == candidate.path
        })
        .find(|unit| {
            analyzer.ranges(unit).iter().any(|range| {
                range.start_line <= candidate.start_line && candidate.start_line <= range.end_line
            })
        })
}

fn hover_block(
    analyzer: &dyn IAnalyzer,
    syntax: &mut DeclarationSyntax<'_>,
    target: &Target,
) -> String {
    let location = format!("{}:{}", target.location.path, target.location.line);
    let candidate = target.candidate.as_ref();
    let language = candidate.map_or_else(
        || {
            target
                .unit
                .as_ref()
                .map_or_else(String::new, |unit| language_name(language_for_target(unit)))
        },
        |candidate| candidate.language.clone(),
    );
    let Some(unit) = &target.unit else {
        // A local binding: its own declaration text is the header.
        let candidate = candidate.expect("a target without a unit came from the lookup");
        let header = candidate
            .signature
            .as_deref()
            .map_or_else(|| candidate.name.clone(), short_header);
        return format!(
            "```{language}\n{header}\n```\n\n({}) {} - defined at {location}",
            LspSymbolKind::for_local(&candidate.kind)
                .label()
                .to_ascii_lowercase(),
            candidate.name
        );
    };
    let header = hover_header(analyzer, unit)
        .or_else(|| candidate.and_then(|candidate| candidate.signature.clone()))
        .unwrap_or_else(|| display_identifier_for_target(unit));
    format!(
        "```{language}\n{header}\n```\n\n({}) {} - defined at {location}",
        syntax.symbol_kind(unit).label().to_ascii_lowercase(),
        display_symbol_for_target(analyzer, unit)
    )
}

fn primary_start_line(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Option<usize> {
    analyzer
        .ranges(unit)
        .into_iter()
        .map(|range| (range.start_line, range.start_byte))
        .min()
        .map(|(line, _)| line)
}

/// Reads the grammar node that declares a unit, one parse per file.
struct DeclarationSyntax<'a> {
    analyzer: &'a dyn IAnalyzer,
    contexts: HashMap<ProjectFile, Option<DeclarationNameRangeContext>>,
}

impl<'a> DeclarationSyntax<'a> {
    fn new(analyzer: &'a dyn IAnalyzer) -> Self {
        Self {
            analyzer,
            contexts: HashMap::new(),
        }
    }

    fn context_for(&mut self, file: &ProjectFile) -> Option<&DeclarationNameRangeContext> {
        let analyzer = self.analyzer;
        self.contexts
            .entry(file.clone())
            .or_insert_with(|| {
                analyzer
                    .project()
                    .read_source(file)
                    .ok()
                    .map(|source| DeclarationNameRangeContext::new(file, source))
            })
            .as_ref()
    }

    /// The 1-based line and column where the unit's declared name starts.
    fn name_position(&mut self, unit: &CodeUnit) -> Option<(usize, usize)> {
        let analyzer = self.analyzer;
        let context = self.context_for(unit.source())?;
        let name = context.name_range(analyzer, unit)?;
        Some(line_column_for_offset(
            context.content(),
            context.line_starts(),
            name.start_byte,
        ))
    }

    /// Grammar names around the unit's name token: the kind of the declaring
    /// node, the keyword tokens among its children, and the kinds of its named
    /// children. These are grammar vocabulary (`struct_item`, `trait`,
    /// `interface_type`), never source text.
    fn grammar_words(&mut self, unit: &CodeUnit) -> Vec<&'static str> {
        let analyzer = self.analyzer;
        let Some(context) = self.context_for(unit.source()) else {
            return Vec::new();
        };
        let (Some(root), Some(name)) = (context.root_node(), context.name_range(analyzer, unit))
        else {
            return Vec::new();
        };
        let Some(declaring) = root
            .descendant_for_byte_range(name.start_byte, name.end_byte)
            .and_then(|identifier| identifier.parent())
        else {
            return Vec::new();
        };
        let mut words = vec![declaring.kind()];
        let mut cursor = declaring.walk();
        words.extend(declaring.children(&mut cursor).map(|child| child.kind()));
        words
    }

    /// Map a declaration to the nearest LSP symbol kind. Bifrost's declaration
    /// kind is coarse (every type-like unit is a class, every value a field),
    /// so a type-like unit is refined by its recorded class-like kind and,
    /// failing that, by the grammar words of its declaring node.
    fn symbol_kind(&mut self, unit: &CodeUnit) -> LspSymbolKind {
        match unit.kind() {
            CodeUnitType::FileScope => LspSymbolKind::File,
            CodeUnitType::Module => LspSymbolKind::Module,
            CodeUnitType::Macro => LspSymbolKind::Function,
            CodeUnitType::Class => {
                let recorded =
                    self.analyzer
                        .signature_metadata_of(unit)
                        .iter()
                        .find_map(|metadata| {
                            metadata.class_like_kind().or_else(|| {
                                metadata
                                    .class_like_is_interface()
                                    .then_some(ClassLikeKind::Interface)
                            })
                        });
                match recorded {
                    Some(ClassLikeKind::Interface) => LspSymbolKind::Interface,
                    Some(ClassLikeKind::Struct) => LspSymbolKind::Struct,
                    Some(ClassLikeKind::Enum) => LspSymbolKind::Enum,
                    Some(ClassLikeKind::Class) => LspSymbolKind::Class,
                    None => class_kind_from_grammar(&self.grammar_words(unit)),
                }
            }
            CodeUnitType::Function => {
                if self
                    .analyzer
                    .signature_metadata_of(unit)
                    .iter()
                    .any(|metadata| metadata.callable_is_constructor())
                {
                    LspSymbolKind::Constructor
                } else if unit.owner_is_type_scope() {
                    LspSymbolKind::Method
                } else {
                    LspSymbolKind::Function
                }
            }
            CodeUnitType::Field => {
                let words = self.grammar_words(unit);
                let declaring = words.first().copied().unwrap_or("");
                if [
                    "variant",
                    "enum_constant",
                    "enumerator",
                    "enum_member",
                    "enum_case",
                ]
                .iter()
                .any(|word| declaring.contains(word))
                {
                    LspSymbolKind::EnumMember
                } else if declaring.contains("const") {
                    LspSymbolKind::Constant
                } else if unit.owner_is_type_scope() {
                    LspSymbolKind::Field
                } else {
                    LspSymbolKind::Variable
                }
            }
        }
    }
}

fn class_kind_from_grammar(words: &[&str]) -> LspSymbolKind {
    let declaring = words.first().copied().unwrap_or("");
    let has_word = |expected: &[&str]| words.iter().skip(1).any(|word| expected.contains(word));
    if ["interface", "trait", "protocol"]
        .iter()
        .any(|word| declaring.contains(word))
        || has_word(&["interface", "trait", "protocol", "interface_type"])
    {
        LspSymbolKind::Interface
    } else if ["struct", "union"]
        .iter()
        .any(|word| declaring.contains(word))
        || has_word(&["struct", "union", "struct_type"])
    {
        LspSymbolKind::Struct
    } else if declaring.contains("enum") || has_word(&["enum"]) {
        LspSymbolKind::Enum
    } else {
        LspSymbolKind::Class
    }
}

/// The outline of one file: its declarations nested by containment. A unit
/// that is a file scope or synthetic is not listed, and its children move up
/// one level.
fn document_symbols(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> LspResponse {
    let query = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
    let by_position = |units: Vec<CodeUnit>| {
        let mut keyed: Vec<(usize, String, CodeUnit)> = units
            .into_iter()
            .map(|unit| {
                (
                    primary_start_line(analyzer, &unit).unwrap_or(0),
                    unit.fq_name(),
                    unit,
                )
            })
            .collect();
        keyed.sort_by(|left, right| (left.0, &left.1).cmp(&(right.0, &right.1)));
        keyed
            .into_iter()
            .map(|(_, _, unit)| unit)
            .collect::<Vec<_>>()
    };
    let mut syntax = DeclarationSyntax::new(analyzer);
    let mut symbols = Vec::new();
    let mut seen = BTreeSet::new();
    let mut stack: Vec<(CodeUnit, usize)> = by_position(analyzer.get_top_level_declarations(file))
        .into_iter()
        .rev()
        .map(|unit| (unit, 0))
        .collect();
    while let Some((unit, depth)) = stack.pop() {
        if !seen.insert(unit.clone()) {
            continue;
        }
        let listed = !unit.is_synthetic() && !unit.is_file_scope();
        if listed && let Some(line) = primary_start_line(analyzer, &unit) {
            symbols.push(LspDocumentSymbol {
                depth,
                name: display_identifier_for_target(&unit),
                kind: syntax.symbol_kind(&unit),
                line,
            });
        }
        let child_depth = if listed { depth + 1 } else { depth };
        stack.extend(
            by_position(analyzer.direct_children_in_file(&unit))
                .into_iter()
                .rev()
                .map(|child| (child, child_depth)),
        );
    }
    let mut response = LspResponse::new(LspBody::DocumentSymbols(symbols));
    if let Err(reason) = query.read_completion() {
        response.notes.push(format!(
            "Note: incomplete ({}); document symbols may be missing.",
            reason.label()
        ));
    }
    response
}

const WORKSPACE_SYMBOL_LIMIT: usize = 100;

/// Declarations of the language of `file` whose name contains the query,
/// case-insensitively, best matches first. The built-in tool asks one language
/// server per file extension, so the search covers one language.
fn workspace_symbols(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    request: &LspRequest,
    cancellation: &CancellationToken,
) -> LspResponse {
    let query = request.query.as_deref().unwrap_or("").trim().to_lowercase();
    if query.is_empty() {
        return LspResponse::new(LspBody::WorkspaceSymbols(Vec::new()));
    }
    // The exact language of the file: other languages are filtered out before
    // the 100-result cap, so they cannot take it.
    let language = brokk_bifrost_core::analyzer::common::language_for_file(file);
    // Every name that contains the query contains it in its qualified name, so
    // the escaped query is a complete prefilter for the analyzer's search.
    let batch =
        SearchSymbolPatternBatch::compile(vec![regex::escape(&query)], false, Some(cancellation));
    let candidates =
        analyzer.search_symbol_candidates_for_languages(&[language], &batch, Some(cancellation));
    let mut syntax = DeclarationSyntax::new(analyzer);
    let mut matched: Vec<(u8, LspWorkspaceSymbol)> = Vec::new();
    for candidate in candidates.rows {
        let unit = candidate.code_unit;
        if unit.is_synthetic() || unit.is_file_scope() || language_for_target(&unit) != language {
            continue;
        }
        let name = display_identifier_for_target(&unit);
        let lowered = name.to_lowercase();
        if !lowered.contains(&query) {
            continue;
        }
        let rank = if lowered == query {
            0
        } else if lowered.starts_with(&query) {
            1
        } else {
            2
        };
        let Some(line) = primary_start_line(analyzer, &unit) else {
            continue;
        };
        matched.push((
            rank,
            LspWorkspaceSymbol {
                kind: syntax.symbol_kind(&unit),
                path: brokk_bifrost_core::path_utils::rel_path_string(unit.source()),
                line,
                container: parent_fq_name_for_target(&unit),
                name,
            },
        ));
    }
    matched.sort_by(|left, right| {
        (left.0, &left.1.path, left.1.line, &left.1.name).cmp(&(
            right.0,
            &right.1.path,
            right.1.line,
            &right.1.name,
        ))
    });
    let total = matched.len();
    let mut response = LspResponse::new(LspBody::WorkspaceSymbols(
        matched
            .into_iter()
            .take(WORKSPACE_SYMBOL_LIMIT)
            .map(|(_, symbol)| symbol)
            .collect(),
    ));
    if total > WORKSPACE_SYMBOL_LIMIT {
        response.notes.push(format!(
            "Note: showing the first {WORKSPACE_SYMBOL_LIMIT} of {total} matches; refine the query."
        ));
    }
    if !candidates.complete {
        response.notes.push(
            "Note: the symbol search was incomplete; there may be other matches.".to_string(),
        );
    }
    response
}

/// The analyzer's own header for a declaration: a callable's signature or a
/// type's header with its fields. A long header is cut to its first line, so a
/// type with many fields does not turn hover into a dump.
const MAX_HEADER_LINES: usize = 12;

/// A header of at most `MAX_HEADER_LINES` lines; a longer one (a loop
/// statement that declares the binding) is cut to its first line.
fn short_header(header: &str) -> String {
    if header.lines().count() <= MAX_HEADER_LINES {
        header.to_string()
    } else {
        header.lines().next().unwrap_or("").to_string()
    }
}

fn hover_header(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Option<String> {
    let header = analyzer.get_skeleton_header(unit)?;
    if header.lines().count() <= MAX_HEADER_LINES {
        return Some(header);
    }
    analyzer
        .signatures_of(unit)
        .into_iter()
        .next()
        .or_else(|| header.lines().next().map(str::to_string))
}

fn prepared_units(
    analyzer: &dyn IAnalyzer,
    syntax: &mut DeclarationSyntax<'_>,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> (Vec<CodeUnit>, ResolvedTargets) {
    let resolved = targets_at(analyzer, syntax, site, cancellation);
    let mut units: Vec<CodeUnit> = Vec::new();
    for unit in resolved.units() {
        if unit.is_callable() && !units.contains(unit) {
            units.push(unit.clone());
        }
    }
    (units, resolved)
}

fn call_item(
    analyzer: &dyn IAnalyzer,
    syntax: &mut DeclarationSyntax<'_>,
    unit: &CodeUnit,
) -> LspCallItem {
    LspCallItem {
        name: display_identifier_for_target(unit),
        kind: syntax.symbol_kind(unit),
        path: brokk_bifrost_core::path_utils::rel_path_string(unit.source()),
        line: primary_start_line(analyzer, unit).unwrap_or(1),
    }
}

fn prepare_call_hierarchy(
    analyzer: &dyn IAnalyzer,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> LspResponse {
    let mut syntax = DeclarationSyntax::new(analyzer);
    let (units, resolved) = prepared_units(analyzer, &mut syntax, site, cancellation);
    let items = units
        .iter()
        .map(|unit| call_item(analyzer, &mut syntax, unit))
        .collect();
    let mut response = LspResponse::new(LspBody::CallItems(items));
    resolved.note_lookup(&mut response.notes, "call hierarchy items");
    response
}

/// The caller declaration of each usage site, grouped: one entry per caller
/// with the sites at which it uses the item. A site outside any declaration is
/// grouped under its file.
fn group_by_caller(
    analyzer: &dyn IAnalyzer,
    syntax: &mut DeclarationSyntax<'_>,
    rows: &[UsageHitRow],
) -> Vec<LspCall> {
    let mut grouped: BTreeMap<(String, usize, String), LspCall> = BTreeMap::new();
    for row in rows {
        let enclosing = analyzer
            .project()
            .file_by_rel_path(Path::new(&row.path))
            .and_then(|file| {
                analyzer.enclosing_code_unit(
                    &file,
                    &brokk_bifrost_core::analyzer::model::Range {
                        start_byte: row.start_offset,
                        end_byte: row.end_offset,
                        start_line: 0,
                        end_line: 0,
                    },
                )
            });
        let item = match &enclosing {
            Some(unit) => call_item(analyzer, syntax, unit),
            None => LspCallItem {
                name: Path::new(&row.path).file_name().map_or_else(
                    || row.path.clone(),
                    |name| name.to_string_lossy().into_owned(),
                ),
                kind: LspSymbolKind::File,
                path: row.path.clone(),
                line: 1,
            },
        };
        let call = grouped
            .entry((item.path.clone(), item.line, item.name.clone()))
            .or_insert_with(|| LspCall {
                item,
                sites: Vec::new(),
            });
        let site = (row.line, row.column.unwrap_or(1));
        if !call.sites.contains(&site) {
            call.sites.push(site);
        }
    }
    grouped
        .into_values()
        .map(|mut call| {
            call.sites.sort_unstable();
            call
        })
        .collect()
}

fn incoming_calls(
    analyzer: &dyn IAnalyzer,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> LspResponse {
    let mut syntax = DeclarationSyntax::new(analyzer);
    let (units, resolved) = prepared_units(analyzer, &mut syntax, site, cancellation);
    let Some(unit) = units.first() else {
        let mut response = LspResponse::new(LspBody::CallItems(Vec::new()));
        resolved.note_lookup(&mut response.notes, "call hierarchy items");
        return response;
    };
    let mut notes = Vec::new();
    resolved.note_lookup(&mut notes, "call hierarchy items");
    if units.len() > 1 {
        notes.push(format!(
            "Note: {} call hierarchy items match this position; incoming calls are for the first, {}.",
            units.len(),
            unit.fq_name()
        ));
    }
    let Some((line, column)) = syntax.name_position(unit) else {
        notes.push(format!(
            "Note: the declaration of {} could not be located, so its callers were not scanned.",
            unit.fq_name()
        ));
        let mut response = LspResponse::new(LspBody::IncomingCalls {
            calls: Vec::new(),
            absence_proven: false,
        });
        response.notes = notes;
        return response;
    };
    let scan = scan_usage_rows_by_location(
        analyzer,
        ScanUsagesTarget {
            path: brokk_bifrost_core::path_utils::rel_path_string(unit.source()),
            line,
            column: Some(column),
            symbol: None,
        },
        cancellation.clone(),
    );
    // Only a site the analyzer proved is a call is a caller: a function passed
    // as a value, an import and an override declaration also name it.
    let callable_sites = |rows: &[UsageHitRow]| {
        rows.iter()
            .filter(|row| {
                matches!(
                    row.kind,
                    UsageHitKind::Reference
                        | UsageHitKind::SelfReceiver
                        | UsageHitKind::DeclaredReference
                )
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    let proven = split_by_call_evidence(callable_sites(&scan.proven), |row| row.reference_kind);
    let unproven = split_by_call_evidence(callable_sites(&scan.unproven), |row| row.reference_kind);
    let (proven_calls, proven_undecided, value_uses) =
        (proven.calls, proven.undecided, proven.not_calls);
    let (unproven_calls, unproven_undecided) = (unproven.calls, unproven.undecided);
    let resolved_target = note_scan_outcome(&scan.entry, &unit.fq_name(), "calls", &mut notes);
    let calls = if resolved_target {
        group_by_caller(analyzer, &mut syntax, &proven_calls)
    } else {
        Vec::new()
    };
    if !unproven_calls.is_empty() {
        notes.push(format!(
            "Note: also unconfirmed callers (Bifrost could not prove they call this function): {}.",
            describe_callers(&group_by_caller(analyzer, &mut syntax, &unproven_calls))
        ));
    }
    if resolved_target && scan.unproven_unlisted > 0 {
        notes.push(format!(
            "Note: up to {} more unconfirmed sites, which may include calls, were not examined; the scan keeps a sample of them.",
            scan.unproven_unlisted
        ));
    }
    let undecided: Vec<UsageHitRow> = proven_undecided
        .into_iter()
        .chain(unproven_undecided)
        .collect();
    if resolved_target && !undecided.is_empty() {
        notes.push(format!(
            "Note: incomplete (call_classification_undecided); {} not listed, because Bifrost could not tell whether each is a call: {}.",
            count_noun(undecided.len(), "reference site"),
            describe_callers(&group_by_caller(analyzer, &mut syntax, &undecided))
        ));
    }
    if resolved_target && !value_uses.is_empty() {
        notes.push(format!(
            "Note: {} used as a value; calls through that value are not tracked: {}.",
            unit.fq_name(),
            describe_callers(&group_by_caller(analyzer, &mut syntax, &value_uses))
        ));
    }
    if resolved_target && let Some(text) = &scan.reference_only_note {
        notes.push(format!("Note: {text}."));
    }
    if resolved_target {
        note_scan_advisories(&scan.scan_notes, &mut notes);
    }
    let absence_proven = resolved_target
        && value_uses.is_empty()
        && scan.reference_only_note.is_none()
        && scan.scan_notes.is_empty()
        && scan.entry.completion.is_complete()
        && matches!(
            scan.entry.status,
            ScanUsagesStatus::Found
                | ScanUsagesStatus::NoExternalUsages
                | ScanUsagesStatus::VerifiedAbsent
        )
        && undecided.is_empty()
        && unproven_calls.is_empty()
        && scan.unproven_unlisted == 0;
    let mut response = LspResponse::new(LspBody::IncomingCalls {
        calls,
        absence_proven,
    });
    response.notes = notes;
    response
}

fn describe_callers(calls: &[LspCall]) -> String {
    calls
        .iter()
        .map(|call| {
            format!(
                "{} ({}) at {}",
                call.item.name,
                call.item.path,
                format_sites(&call.sites)
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Sites split by what the analyzer proved about them being calls.
struct CallSplit<T> {
    /// Proved to be a method, constructor or super call.
    calls: Vec<T>,
    /// The analyzer left the classification undecided.
    undecided: Vec<T>,
    /// Proved not to be a call: a value reference or a type reference.
    not_calls: Vec<T>,
}

fn split_by_call_evidence<T>(
    sites: Vec<T>,
    facets: impl Fn(&T) -> ReferenceFacets,
) -> CallSplit<T> {
    let call_kinds = ReferenceKindSet::from_kinds([
        ReferenceKind::MethodCall,
        ReferenceKind::ConstructorCall,
        ReferenceKind::SuperCall,
    ]);
    let mut split = CallSplit {
        calls: Vec::new(),
        undecided: Vec::new(),
        not_calls: Vec::new(),
    };
    for site in sites {
        match facets(&site).matches(call_kinds) {
            Truth::True => split.calls.push(site),
            Truth::Unknown => split.undecided.push(site),
            Truth::False => split.not_calls.push(site),
        }
    }
    split
}

fn format_sites(sites: &[(usize, usize)]) -> String {
    sites
        .iter()
        .map(|(line, column)| format!("{line}:{column}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn outgoing_calls(
    analyzer: &dyn IAnalyzer,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> LspResponse {
    let mut syntax = DeclarationSyntax::new(analyzer);
    let (units, resolved) = prepared_units(analyzer, &mut syntax, site, cancellation);
    let Some(unit) = units.first() else {
        let mut response = LspResponse::new(LspBody::CallItems(Vec::new()));
        resolved.note_lookup(&mut response.notes, "call hierarchy items");
        return response;
    };
    let mut notes = Vec::new();
    resolved.note_lookup(&mut notes, "call hierarchy items");
    if units.len() > 1 {
        notes.push(format!(
            "Note: {} call hierarchy items match this position; outgoing calls are for the first, {}.",
            units.len(),
            unit.fq_name()
        ));
    }
    let file = unit.source();
    let generation = analyzer.project().analysis_generation();
    let mut response = LspResponse::new(LspBody::OutgoingCalls {
        calls: Vec::new(),
        absence_proven: false,
    });
    if let Some(unsupported) = forward_axis_gate(analyzer, file, generation) {
        notes.push(format!(
            "Note: Bifrost cannot derive outgoing references for this language, so an empty list proves nothing ({}).",
            edge_reason_labels(&unsupported.completeness)
        ));
        response.notes = notes;
        return response;
    }
    let Ok(source) = analyzer.project().read_source(file) else {
        notes.push("Note: the source of the declaration could not be read.".to_string());
        response.notes = notes;
        return response;
    };
    // Only the declaration's own lines are resolved: the definition batch is
    // the expensive part of a file's occurrences.
    let ranges = analyzer.ranges(unit);
    let lines: BTreeSet<usize> = ranges
        .iter()
        .flat_map(|range| range.start_line..=range.end_line)
        .collect();
    let Ok(occurrences) = occurrences_for_file_at_lines(analyzer, file, &lines, cancellation)
    else {
        notes.push("Note: incomplete (cancelled); outgoing calls were not derived.".to_string());
        response.notes = notes;
        return response;
    };
    let line_starts = brokk_bifrost_core::text_utils::compute_line_starts(&source);
    let rows: Vec<_> = occurrences
        .rows
        .into_iter()
        .filter(|row| row.enclosing.as_ref() == Some(unit))
        .collect();
    let unresolved = rows
        .iter()
        .filter(|row| {
            matches!(
                row.role,
                OccurrenceRole::CalleePosition | OccurrenceRole::MemberPosition
            ) && matches!(row.target, OccurrenceTarget::Unresolved(_))
        })
        .count();
    // A call through a local binding (a stored callback, a function pointer)
    // resolves to the binding, not to a callable, so no edge records it: it is
    // an unresolved call, not an absent one.
    let local_calls: Vec<(String, (usize, usize))> = rows
        .iter()
        .filter(|row| {
            row.role == OccurrenceRole::CalleePosition
                && matches!(row.target, OccurrenceTarget::Lexical(_))
        })
        .map(|row| {
            (
                row.raw_spelling.clone(),
                line_column_for_offset(&source, &line_starts, row.range.start_byte),
            )
        })
        .collect();
    let Ok(non_callable_callee) =
        has_non_callable_callee(analyzer, file, &source, &ranges, &rows, cancellation)
    else {
        notes.push("Note: incomplete (cancelled); outgoing calls were not derived.".to_string());
        response.notes = notes;
        return response;
    };
    let derived = forward_edges_from_occurrences(
        analyzer,
        file,
        OccurrenceFileResult {
            rows,
            completeness: occurrences.completeness,
        },
        generation,
    );
    let Ok(mut derived) = derived else {
        notes.push("Note: incomplete (cancelled); outgoing calls were not derived.".to_string());
        response.notes = notes;
        return response;
    };
    if non_callable_callee {
        match &mut derived.completeness {
            EdgeCompleteness::Complete => {
                derived.completeness = EdgeCompleteness::Incomplete {
                    reasons: vec![EdgeIncompleteReason::ForwardResolutionIncomplete],
                }
            }
            EdgeCompleteness::Incomplete { reasons } => {
                if !reasons.contains(&EdgeIncompleteReason::ForwardResolutionIncomplete) {
                    reasons.push(EdgeIncompleteReason::ForwardResolutionIncomplete);
                }
            }
        }
    }
    let line_starts = brokk_bifrost_core::text_utils::compute_line_starts(&source);
    let mut proven: BTreeMap<(String, usize, String), LspCall> = BTreeMap::new();
    let mut unproven: BTreeSet<(String, usize, String, (usize, usize))> = BTreeSet::new();
    let callee_edges: Vec<_> = derived
        .edges
        .iter()
        .filter(|edge| {
            edge.target.is_callable()
                && !matches!(
                    edge.usage_kind,
                    UsageHitKind::Import | UsageHitKind::Reexport | UsageHitKind::Definition
                )
        })
        .collect();
    // Only a site the analyzer proved is a call is listed: a function stored
    // or passed as a value also names it.
    let split = split_by_call_evidence(callee_edges, |edge| edge.reference_kind);
    let (call_edges, undecided_edges) = (split.calls, split.undecided);
    let mut place =
        |edge: &brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceEdgeRow| {
            (
                call_item(analyzer, &mut syntax, &edge.target),
                line_column_for_offset(&source, &line_starts, edge.site.range.start_byte),
            )
        };
    for edge in call_edges {
        let (item, position) = place(edge);
        if edge.proof == UsageProof::Proven {
            let call = proven
                .entry((item.path.clone(), item.line, item.name.clone()))
                .or_insert_with(|| LspCall {
                    item,
                    sites: Vec::new(),
                });
            if !call.sites.contains(&position) {
                call.sites.push(position);
            }
        } else {
            unproven.insert((item.path, item.line, item.name, position));
        }
    }
    let undecided: BTreeSet<(String, usize, String, (usize, usize))> = undecided_edges
        .into_iter()
        .map(|edge| {
            let (item, position) = place(edge);
            (item.path, item.line, item.name, position)
        })
        .collect();
    if !undecided.is_empty() {
        let listed = undecided
            .iter()
            .map(|(path, line, name, (site_line, site_column))| {
                format!("{name} ({path}:{line}) at {site_line}:{site_column}")
            })
            .collect::<Vec<_>>()
            .join("; ");
        notes.push(format!(
            "Note: incomplete (call_classification_undecided); {} not listed, because Bifrost could not tell whether each is a call: {listed}.",
            count_noun(undecided.len(), "reference to a callable")
        ));
    }
    if !unproven.is_empty() {
        let listed = unproven
            .iter()
            .map(|(path, line, name, (site_line, site_column))| {
                format!("{name} ({path}:{line}) at {site_line}:{site_column}")
            })
            .collect::<Vec<_>>()
            .join("; ");
        notes.push(format!(
            "Note: also possible callees Bifrost could not prove: {listed}."
        ));
    }
    if unresolved > 0 {
        notes.push(format!(
            "Note: {unresolved} call or member references in the body could not be resolved and are not listed."
        ));
    }
    for (name, (line, column)) in &local_calls {
        notes.push(format!(
            "Note: the call through local binding `{name}` at {line}:{column} is not resolved to a callee."
        ));
    }
    if !derived.completeness.is_complete() {
        notes.push(format!(
            "Note: incomplete ({}); there may be other outgoing calls.",
            edge_reason_labels(&derived.completeness)
        ));
    }
    response.body = LspBody::OutgoingCalls {
        calls: proven
            .into_values()
            .map(|mut call| {
                call.sites.sort_unstable();
                call
            })
            .collect(),
        absence_proven: derived.completeness.is_complete()
            && undecided.is_empty()
            && unproven.is_empty()
            && unresolved == 0
            && local_calls.is_empty(),
    };
    response.notes = notes;
    response
}

/// Detect field and other named value declarations at actual callee sites.
fn has_non_callable_callee(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    ranges: &[Range],
    rows: &[OccurrenceRow],
    cancellation: &CancellationToken,
) -> Result<bool, OccurrencesCancelled> {
    let mut value_ends = Vec::new();
    for row in rows {
        if cancellation.is_cancelled() {
            return Err(OccurrencesCancelled);
        }
        if matches!(&row.target, OccurrenceTarget::Resolved(units) if units.iter().any(CodeUnit::is_field))
        {
            value_ends.push((row.range.end_byte, row.range.start_byte));
        }
    }
    if cancellation.is_cancelled() {
        return Err(OccurrencesCancelled);
    }
    if value_ends.is_empty() {
        return Ok(false);
    }
    // Keep a second index by end, so only a value at the invoked operand's
    // trailing edge matches. Receivers inside that operand do not.
    value_ends.sort_unstable();
    let outcome = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| {
            provider.structural_language()
                == brokk_bifrost_core::analyzer::common::language_for_file(file)
        })
        .map(|provider| {
            provider.structural_facts_limited(file, source, usize::MAX, Some(cancellation))
        });
    let facts = match outcome {
        Some(StructuralFactsLimitedOutcome::Available { facts, .. }) => facts,
        Some(StructuralFactsLimitedOutcome::Cancelled) => return Err(OccurrencesCancelled),
        // Without facts, the value might be an invoked callee. Do not claim
        // the outgoing inventory is complete.
        Some(
            StructuralFactsLimitedOutcome::Unavailable
            | StructuralFactsLimitedOutcome::Exceeded { .. },
        )
        | None => {
            if cancellation.is_cancelled() {
                return Err(OccurrencesCancelled);
            }
            return Ok(true);
        }
    };
    for (id, node) in facts.nodes().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Err(OccurrencesCancelled);
        }
        if !node.kind.satisfies(NormalizedKind::Call)
            || !ranges.iter().any(|range| {
                range.start_byte <= node.range.start_byte && node.range.end_byte <= range.end_byte
            })
        {
            continue;
        }
        let call_id = u32::try_from(id).expect("structural fact id fits u32");
        for callee in facts.role_targets(call_id, Role::Callee) {
            if cancellation.is_cancelled() {
                return Err(OccurrencesCancelled);
            }
            // A directly named terminal already identifies the operand. For
            // structural wrappers, follow Value edges until the actual value.
            let operand = if let Some(target) = callee.node {
                Some(target)
            } else {
                unique_structural_child(&facts, call_id, callee.span, cancellation)?
            };
            let operand_span = if let Some(mut operand) = operand {
                loop {
                    if cancellation.is_cancelled() {
                        return Err(OccurrencesCancelled);
                    }
                    let current = facts.node(operand);
                    let mut values = facts.role_targets(operand, Role::Value);
                    if let Some(value) = values.next() {
                        if values.next().is_some() {
                            return Ok(true);
                        }
                        let next = match value.node {
                            Some(next) => Some(next),
                            None => {
                                unique_structural_child(&facts, operand, value.span, cancellation)?
                            }
                        };
                        let Some(next) = next else { return Ok(true) };
                        if next <= operand || next >= current.subtree_end {
                            return Ok(true);
                        }
                        operand = next;
                        continue;
                    }
                    if !matches!(
                        current.kind,
                        NormalizedKind::Identifier | NormalizedKind::FieldAccess
                    ) {
                        return Ok(true);
                    }
                    break current.span();
                }
            } else if let Some(name) = callee.name {
                name
            } else {
                // The operand or a wrapper's value is not represented well
                // enough to rule out a value call.
                return Ok(true);
            };
            let index = value_ends.partition_point(|(end, _)| *end <= operand_span.end_byte);
            if index > 0
                && value_ends.get(index - 1).is_some_and(|(end, start)| {
                    *end == operand_span.end_byte && *start >= operand_span.start_byte
                })
            {
                return Ok(true);
            }
        }
    }
    if cancellation.is_cancelled() {
        return Err(OccurrencesCancelled);
    }
    Ok(false)
}

/// Find a unique normalized direct child inside a role's raw source span.
fn unique_structural_child(
    facts: &FileFacts,
    parent: u32,
    span: Span,
    cancellation: &CancellationToken,
) -> Result<Option<u32>, OccurrencesCancelled> {
    let mut child = parent + 1;
    let mut found = None;
    while child < facts.node(parent).subtree_end {
        if cancellation.is_cancelled() {
            return Err(OccurrencesCancelled);
        }
        let node = facts.node(child);
        if span.start_byte <= node.range.start_byte
            && node.range.end_byte <= span.end_byte
            && found.replace(child).is_some()
        {
            return Ok(None);
        }
        child = node.subtree_end;
    }
    Ok(found)
}

/// The declarations that implement or extend the declaration at the position:
/// for a type, its transitive descendants; for a member, the members that
/// override or implement it.
fn go_to_implementation(
    analyzer: &dyn IAnalyzer,
    site: &Site<'_>,
    cancellation: &CancellationToken,
) -> LspResponse {
    let mut syntax = DeclarationSyntax::new(analyzer);
    let resolved = targets_at(analyzer, &mut syntax, site, cancellation);
    let mut notes = Vec::new();
    resolved.note_lookup(&mut notes, "implementations");
    let mut implementations: BTreeSet<CodeUnit> = BTreeSet::new();
    let mut inspected = BTreeSet::new();
    let notes_before = notes.len();
    for unit in resolved.units() {
        if !inspected.insert(unit.clone()) {
            continue;
        }
        match unit.kind() {
            CodeUnitType::Class => {
                implementations.extend(type_implementations(
                    analyzer,
                    unit,
                    cancellation,
                    &mut notes,
                ));
            }
            CodeUnitType::Function | CodeUnitType::Field => {
                implementations.extend(member_implementations(
                    analyzer,
                    unit,
                    cancellation,
                    &mut notes,
                ));
            }
            _ => notes.push(format!(
                "Note: {} is not a type or member, so it has no implementations.",
                display_symbol_for_target(analyzer, unit)
            )),
        }
    }
    let mut locations: Vec<LspLocation> = Vec::new();
    let mut unlocated: Vec<String> = Vec::new();
    for unit in &implementations {
        match syntax.name_position(unit) {
            Some((line, column)) => locations.push(LspLocation {
                path: brokk_bifrost_core::path_utils::rel_path_string(unit.source()),
                line,
                column,
            }),
            None => unlocated.push(unit.fq_name()),
        }
    }
    if !unlocated.is_empty() {
        notes.push(format!(
            "Note: incomplete (implementation_not_located); {} implementations exist but their declaration names could not be located, so they are not listed: {}.",
            unlocated.len(),
            unlocated.join(", ")
        ));
    }
    locations.sort();
    locations.dedup();
    // A note that already says the answer is unknown or open covers the empty list.
    if locations.is_empty() && !inspected.is_empty() && notes.len() == notes_before {
        notes.push(
            "Note: Bifrost found no implementations of the declaration at this position."
                .to_string(),
        );
    }
    let mut response = LspResponse::new(LspBody::Definitions(locations));
    response.notes = notes;
    response
}

/// A hierarchy walk is bounded: a type with more transitive descendants than
/// this is reported as cut short.
const MAX_HIERARCHY_VISITS: usize = 4_096;

fn type_implementations(
    analyzer: &dyn IAnalyzer,
    root: &CodeUnit,
    cancellation: &CancellationToken,
    notes: &mut Vec<String>,
) -> Vec<CodeUnit> {
    let name = display_symbol_for_target(analyzer, root);
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        notes.push(format!(
            "Note: Bifrost has no type hierarchy for this language, so the implementations of {name} are unknown."
        ));
        return Vec::new();
    };
    let mut found: Vec<CodeUnit> = Vec::new();
    let mut seen: BTreeSet<CodeUnit> = BTreeSet::from([root.clone()]);
    let mut frontier = vec![root.clone()];
    let mut open: BTreeSet<String> = BTreeSet::new();
    provider.with_hierarchy_query_for(root, &mut |query| {
        let mut visits = 0usize;
        while let Some(unit) = frontier.pop() {
            if cancellation.is_cancelled() {
                open.insert("cancelled".to_string());
                break;
            }
            visits += 1;
            if visits > MAX_HIERARCHY_VISITS {
                open.insert(format!("more than {MAX_HIERARCHY_VISITS} types visited"));
                break;
            }
            let answer = query.direct_descendants(&unit);
            for edge in answer.edges {
                if seen.insert(edge.clone()) {
                    found.push(edge.clone());
                    frontier.push(edge);
                }
            }
            if !answer.ambiguous.is_empty() {
                open.insert(format!(
                    "ambiguous descendants of {}: {:?}",
                    unit.fq_name(),
                    answer.ambiguous
                ));
            }
            open.extend(answer.open.iter().map(|reason| reason.description()));
        }
    });
    if !open.is_empty() {
        notes.push(format!(
            "Note: incomplete ({}); there may be other implementations of {name}.",
            open.into_iter().collect::<Vec<_>>().join("; ")
        ));
    }
    found
}

fn member_implementations(
    analyzer: &dyn IAnalyzer,
    member: &CodeUnit,
    cancellation: &CancellationToken,
    notes: &mut Vec<String>,
) -> Vec<CodeUnit> {
    let name = display_symbol_for_target(analyzer, member);
    let Some(provider) = analyzer.member_family_provider() else {
        notes.push(format!(
            "Note: Bifrost has no override relation for this language, so the implementations of {name} are unknown."
        ));
        return Vec::new();
    };
    let answer = provider.member_family(member, Some(cancellation));
    if !answer.descendants.is_proven() {
        notes.push(format!(
            "Note: incomplete ({}); there may be other implementations of {name}.",
            answer
                .descendants
                .reason
                .or(answer.reason)
                .map_or("unknown", |reason| reason.label())
        ));
    }
    answer
        .edges
        .into_iter()
        .filter(|edge| {
            matches!(
                edge.relation,
                MethodFamilyRelation::OverriddenBy | MethodFamilyRelation::ImplementedBy
            )
        })
        .map(|edge| edge.target)
        .collect()
}

/// The reasons of an incomplete edge derivation, as their snake_case labels.
fn edge_reason_labels(completeness: &EdgeCompleteness) -> String {
    match completeness {
        EdgeCompleteness::Complete => String::new(),
        EdgeCompleteness::Incomplete { reasons } => reasons
            .iter()
            .map(|reason| reason.label())
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn count_noun(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

#[cfg(test)]
mod lazy_workspace_symbol_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::AnalyzerConfig;

    #[test]
    fn external_summary_withdrawal_retries_or_refuses_positional_lsp() {
        use brokk_bifrost_analysis::analyzer::{
            Language, ResolutionEnsureOutcome, WorkspaceAnalyzer,
        };
        for operation in [LspOperation::GoToDefinition, LspOperation::Hover] {
            for read_only in [false, true] {
                let fixture = InlineTestProject::new()
                    .file(
                        "Cargo.toml",
                        "[package]\nname='external_positional'\nversion='0.1.0'\nedition='2021'\n",
                    )
                    .file(
                        "src/lib.rs",
                        "pub struct Marker;\npub fn make() -> Marker { Marker }\n",
                    )
                    .build();
                let workspace = WorkspaceAnalyzer::build_persisted(
                    fixture.certified_project_dyn(),
                    AnalyzerConfig::default(),
                )
                .unwrap();
                let token = CancellationToken::new();
                assert!(matches!(
                    workspace
                        .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
                        .unwrap(),
                    ResolutionEnsureOutcome::Ready(_)
                ));
                let pinned = workspace.pin_current_view(&token).unwrap();
                let analyzer = if read_only {
                    pinned.analyzer().analyzer()
                } else {
                    workspace.analyzer()
                };
                let request = LspRequest {
                    operation,
                    file_path: "src/lib.rs".into(),
                    line: 2,
                    character: 19,
                    query: None,
                };
                let warm = lsp(analyzer, &request, &token).unwrap();
                assert!(!warm.is_empty(), "{warm:?}");
                let store = workspace.store().unwrap();
                let epoch = store.rust_resolution_write_epoch();
                let conn =
                    rusqlite::Connection::open(workspace.persisted_store_path().unwrap()).unwrap();
                assert!(conn.execute("DELETE FROM resolution_unit_summary_versions WHERE lang='rust' AND valid_until IS NULL", []).unwrap() > 0);
                drop(conn);
                assert_eq!(store.rust_resolution_write_epoch(), epoch);
                let result = lsp(analyzer, &request, &token);
                if read_only {
                    assert!(
                        matches!(result, Err(LspRefusal::ResolutionNotPrepared { .. })),
                        "{operation:?}: {result:?}"
                    );
                } else {
                    let response = result.unwrap();
                    assert!(
                        match operation {
                            LspOperation::GoToDefinition =>
                                matches!(response.body, LspBody::Definitions(ref locations) if !locations.is_empty()),
                            LspOperation::Hover => matches!(response.body, LspBody::Hover(Some(_))),
                            _ => unreachable!(),
                        },
                        "{operation:?}: {response:?}"
                    );
                    assert!(response.notes.is_empty(), "{response:?}");
                }
            }
        }
    }

    #[test]
    fn external_summary_withdrawal_retries_or_refuses_lsp_symbols() {
        use brokk_bifrost_analysis::analyzer::{
            Language, ResolutionEnsureOutcome, WorkspaceAnalyzer,
        };
        for read_only in [false, true] {
            let fixture = InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[package]\nname='external_summary'\nversion='0.1.0'\nedition='2021'\n",
                )
                .file("src/lib.rs", "pub struct Marker;\n")
                .build();
            let workspace = WorkspaceAnalyzer::build_persisted(
                fixture.certified_project_dyn(),
                AnalyzerConfig::default(),
            )
            .unwrap();
            let token = CancellationToken::new();
            assert!(matches!(
                workspace
                    .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
                    .unwrap(),
                ResolutionEnsureOutcome::Ready(_)
            ));
            let request = LspRequest {
                operation: LspOperation::DocumentSymbol,
                file_path: "src/lib.rs".into(),
                line: 1,
                character: 1,
                query: None,
            };
            assert!(
                matches!(lsp(workspace.analyzer(), &request, &token).unwrap().body, LspBody::DocumentSymbols(ref symbols) if !symbols.is_empty())
            );
            let pinned = workspace.pin_current_view(&token).unwrap();
            let store = workspace.store().unwrap();
            let epoch = store.rust_resolution_write_epoch();
            let conn =
                rusqlite::Connection::open(workspace.persisted_store_path().unwrap()).unwrap();
            assert!(conn.execute("DELETE FROM resolution_unit_summary_versions WHERE lang='rust' AND valid_until IS NULL", []).unwrap() > 0);
            drop(conn);
            assert_eq!(store.rust_resolution_write_epoch(), epoch);
            let result = if read_only {
                lsp(pinned.analyzer().analyzer(), &request, &token)
            } else {
                lsp(workspace.analyzer(), &request, &token)
            };
            if read_only {
                assert!(
                    matches!(result, Err(LspRefusal::ResolutionNotPrepared { .. })),
                    "{result:?}"
                );
            } else {
                assert!(
                    matches!(result.unwrap().body, LspBody::DocumentSymbols(ref symbols) if !symbols.is_empty())
                );
            }
        }
    }

    #[test]
    fn cancelled_positional_requests_do_not_prepare_rust() {
        use brokk_bifrost_analysis::analyzer::{Language, ResolutionEnsureOutcome};
        use std::sync::atomic::{AtomicBool, Ordering};
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='cancel_lsp'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub struct Marker;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().unwrap().clone();
        let started = std::sync::Arc::new(AtomicBool::new(false));
        let observed = started.clone();
        let _gate = brokk_bifrost_analysis::analyzer::resolution_backfill::test_gate::pause(
            &store,
            move || {
                observed.store(true, Ordering::SeqCst);
            },
        );
        let stamp = store.publication_stamp();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let timed_out = CancellationToken::new().with_timeout(std::time::Duration::ZERO);
        for token in [&cancelled, &timed_out] {
            for operation in [LspOperation::Hover, LspOperation::GoToDefinition] {
                let request = LspRequest {
                    operation,
                    file_path: "src/lib.rs".into(),
                    line: 1,
                    character: 1,
                    query: None,
                };
                assert!(matches!(
                    lsp(workspace.analyzer(), &request, token),
                    Err(LspRefusal::ResolutionCancelled)
                ));
            }
        }
        assert!(!started.load(Ordering::SeqCst));
        assert_eq!(store.publication_stamp(), stamp);
        let live = CancellationToken::new();
        let pinned = workspace.pin_current_view(&live).unwrap();
        assert!(matches!(
            pinned
                .analyzer()
                .ensure_resolution_for_languages(&[Language::Rust], &live, &live)
                .unwrap(),
            ResolutionEnsureOutcome::NotPrepared { .. }
        ));
    }

    #[test]
    fn symbol_requests_refuse_if_placement_is_invalidated_after_ensure() {
        use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='retry_lsp'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub struct Marker;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let token = CancellationToken::new();
        let pinned = workspace.pin_current_view(&token).unwrap();
        let analyzer = pinned.analyzer().analyzer();
        let file = workspace_file(analyzer, "src/lib.rs").unwrap();
        for operation in [LspOperation::DocumentSymbol, LspOperation::WorkspaceSymbol] {
            let request = LspRequest {
                operation,
                file_path: "src/lib.rs".into(),
                line: 1,
                character: 1,
                query: Some("Marker".into()),
            };
            let response =
                lsp_symbols_with_ensure(analyzer, &file, &request, &token, &token, || {
                    Ok(ResolutionEnsureOutcome::Ready(Default::default()))
                });
            assert!(
                matches!(
                    response,
                    Err(LspRefusal::ResolutionStillPreparing {
                        completed: 0,
                        total: 1
                    })
                ),
                "{response:?}"
            );
        }
    }

    #[test]
    fn python_hover_and_invalid_paths_leave_rust_cold() {
        use brokk_bifrost_analysis::analyzer::{Language, ResolutionEnsureOutcome};
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='lsp_mixed'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub struct RustMarker;\n")
            .file("sample.py", "def greet():\n    return 1\n\ngreet()\n")
            .file("README.md", "readme\n")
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
        for analyzer in [workspace.analyzer(), pinned.analyzer().analyzer()] {
            let request = LspRequest {
                operation: LspOperation::Hover,
                file_path: "sample.py".into(),
                line: 4,
                character: 2,
                query: None,
            };
            let response = lsp(analyzer, &request, &token).unwrap();
            assert!(
                matches!(response.body, LspBody::Hover(Some(_))),
                "{response:?}"
            );
            assert_eq!(store.publication_stamp(), stamp, "python hover published");
            let missing = LspRequest {
                file_path: "missing.rs".into(),
                ..request.clone()
            };
            assert!(matches!(
                lsp(analyzer, &missing, &token),
                Err(LspRefusal::NotInWorkspace { .. })
            ));
            let unsupported = LspRequest {
                file_path: "README.md".into(),
                ..request
            };
            assert!(matches!(
                lsp(analyzer, &unsupported, &token),
                Err(LspRefusal::UnsupportedFileType { .. })
            ));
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
    fn blank_workspace_symbol_is_empty_on_unprepared_read_only_rust() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='blank_lsp'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub struct Marker;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let token = CancellationToken::new();
        let pinned = workspace.pin_current_view(&token).unwrap();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let stamp = store.publication_stamp();
        for query in [None, Some("   ".to_owned())] {
            let request = LspRequest {
                operation: LspOperation::WorkspaceSymbol,
                file_path: "src/lib.rs".into(),
                line: 1,
                character: 1,
                query,
            };
            let response = lsp(pinned.analyzer().analyzer(), &request, &token).unwrap();
            assert!(
                matches!(response.body, LspBody::WorkspaceSymbols(symbols) if symbols.is_empty())
            );
        }
        assert_eq!(store.publication_stamp(), stamp);
        let request = LspRequest {
            operation: LspOperation::WorkspaceSymbol,
            file_path: "src/lib.rs".into(),
            line: 1,
            character: 1,
            query: Some("Marker".into()),
        };
        assert!(matches!(
            lsp(pinned.analyzer().analyzer(), &request, &token),
            Err(LspRefusal::ResolutionNotPrepared { .. })
        ));
    }
}
