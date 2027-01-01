//! The `lsp` toolset (#16113): one tool that copies the interface and result
//! text of Claude Code's built-in `LSP` tool and answers it from Bifrost's
//! analyzer. The analysis lives in `brokk_bifrost_tools::searchtools::lsp`;
//! this module owns the descriptor, the argument checks and the text renderer.

use crate::mcp_common::tool_descriptor;
use crate::searchtools::lsp::{
    LspBody, LspCall, LspCallItem, LspDocumentSymbol, LspHover, LspLocation, LspRefusal,
    LspRequest, LspResponse, LspWorkspaceSymbol, lsp_with_build_cancellation,
};
use crate::searchtools_service::SearchToolsServiceError;
use crate::{CancellationToken, ToolOutput};
use brokk_bifrost_analysis::analyzer::IAnalyzer;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const DESCRIPTION: &str = "Interact with Language Server Protocol (LSP) style code intelligence, backed by Bifrost's code analyzer.

Supported operations:
- goToDefinition: Find where a symbol is defined
- findReferences: Find all references to a symbol
- hover: Get hover information (documentation, type info) for a symbol
- documentSymbol: Get all symbols (functions, classes, variables) in a document
- workspaceSymbol: Search for symbols matching a query across the workspace (in the language of filePath)
- goToImplementation: Find implementations of an interface or abstract method
- prepareCallHierarchy: Get call hierarchy item at a position (functions/methods)
- incomingCalls: Find all functions/methods that call the function at a position
- outgoingCalls: Find all functions/methods called by the function at a position

All operations require:
- filePath: The file to operate on
- line: The line number (1-based, as shown in editors)
- character: The character offset (1-based, as shown in editors)

The workspaceSymbol operation also takes:
- query: The symbol name or partial name to search for. Always provide it.

Results that Bifrost cannot prove complete end with a \"Note:\" line; do not treat them as exhaustive.";

pub(crate) fn lsp_tool_descriptors() -> Vec<Value> {
    vec![tool_descriptor(
        "lsp",
        DESCRIPTION,
        json!({
            "type": "object",
            "properties": {
                "operation": {
                    "type": "string",
                    "enum": [
                        "goToDefinition",
                        "findReferences",
                        "hover",
                        "documentSymbol",
                        "workspaceSymbol",
                        "goToImplementation",
                        "prepareCallHierarchy",
                        "incomingCalls",
                        "outgoingCalls"
                    ],
                    "description": "The LSP operation to perform"
                },
                "filePath": {
                    "type": "string",
                    "description": "The absolute or relative path to the file"
                },
                "line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "The line number (1-based, as shown in editors)"
                },
                "character": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "The character offset (1-based, as shown in editors)"
                },
                "query": {
                    "type": "string",
                    "description": "The symbol name or partial name to search for (workspaceSymbol only). Most language servers return no results for an empty query, so always provide it when using workspaceSymbol."
                }
            },
            "required": ["operation", "filePath", "line", "character"]
        }),
    )]
}

/// Check the arguments the way the built-in tool does and return its error
/// text for a bad one.
pub(crate) fn validate_arguments(arguments: &Value) -> Result<(), String> {
    LspRequest::parse(arguments)
        .map(|_| ())
        .map_err(|detail| format!("Invalid input: {detail}"))
}

/// Answer one `lsp` call. The result is text only: the built-in tool gives the
/// model its formatted string and nothing else.
#[allow(dead_code)]
pub(crate) fn call_lsp(
    analyzer: &dyn IAnalyzer,
    arguments: &Value,
    cancellation: Option<&CancellationToken>,
) -> Result<ToolOutput, SearchToolsServiceError> {
    call_lsp_with_build_cancellation(analyzer, arguments, None, cancellation)
}

pub(crate) fn call_lsp_with_build_cancellation(
    analyzer: &dyn IAnalyzer,
    arguments: &Value,
    build_cancellation: Option<&CancellationToken>,
    cancellation: Option<&CancellationToken>,
) -> Result<ToolOutput, SearchToolsServiceError> {
    let request = LspRequest::parse(arguments).map_err(|detail| {
        SearchToolsServiceError::invalid_params(format!("Invalid input: {detail}"))
    })?;
    let uncancelled = CancellationToken::default();
    let text = match lsp_with_build_cancellation(
        analyzer,
        &request,
        build_cancellation.unwrap_or(&uncancelled),
        cancellation.unwrap_or(&uncancelled),
    ) {
        Ok(response) => render(&response),
        Err(LspRefusal::UnsupportedFileType { extension }) => {
            format!("No LSP server available for file type: {extension}")
        }
        Err(LspRefusal::NotInWorkspace { path }) => {
            format!("File is not part of the analyzed workspace: {path}")
        }
        Err(LspRefusal::ResolutionStillPreparing { completed, total }) => {
            return Err(SearchToolsServiceError::resolution_still_preparing(
                completed, total,
            ));
        }
        Err(LspRefusal::ResolutionNotPrepared {
            cause,
            missing_count,
        }) => {
            return Err(SearchToolsServiceError::resolution_not_prepared(
                missing_count,
                cause,
            ));
        }
        Err(LspRefusal::ResolutionCancelled) => {
            return Err(
                if cancellation.is_some_and(CancellationToken::is_timed_out) {
                    SearchToolsServiceError::deadline_exceeded("resolution preparation timed out")
                } else {
                    SearchToolsServiceError::internal("resolution preparation cancelled")
                },
            );
        }
        Err(LspRefusal::ResolutionUnavailable { message }) => {
            return Err(SearchToolsServiceError::internal(message));
        }
    };
    Ok(ToolOutput::Text(text))
}

fn location(location: &LspLocation) -> String {
    format!("{}:{}:{}", location.path, location.line, location.column)
}

/// `Found N references across M files:`-style grouping, files in order of
/// first appearance.
fn grouped_lines(locations: &[LspLocation]) -> Vec<String> {
    let mut order: Vec<&str> = Vec::new();
    let mut by_file: BTreeMap<&str, Vec<&LspLocation>> = BTreeMap::new();
    for location in locations {
        if !by_file.contains_key(location.path.as_str()) {
            order.push(&location.path);
        }
        by_file.entry(&location.path).or_default().push(location);
    }
    let mut lines = Vec::new();
    for path in order {
        lines.push(format!("\n{path}:"));
        for location in &by_file[path] {
            lines.push(format!("  Line {}:{}", location.line, location.column));
        }
    }
    lines
}

fn file_count(locations: &[LspLocation]) -> usize {
    locations
        .iter()
        .map(|location| location.path.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}

pub(crate) fn render(response: &LspResponse) -> String {
    let mut text = match &response.body {
        LspBody::CallItems(items) => render_call_items(items),
        LspBody::IncomingCalls {
            calls,
            absence_proven,
        } => render_calls(calls, *absence_proven, "incoming", "calls at"),
        LspBody::OutgoingCalls {
            calls,
            absence_proven,
        } => render_calls(calls, *absence_proven, "outgoing", "called from"),
        LspBody::DocumentSymbols(symbols) => render_document_symbols(symbols),
        LspBody::WorkspaceSymbols(symbols) => render_workspace_symbols(symbols),
        LspBody::Definitions(locations) => render_definitions(locations),
        LspBody::References {
            proven,
            unproven,
            unproven_unlisted,
        } => render_references(proven, unproven, *unproven_unlisted),
        LspBody::Hover(hover) => render_hover(hover.as_ref()),
    };
    if !response.notes.is_empty() {
        text.push_str("\n\n");
        text.push_str(&response.notes.join("\n"));
    }
    text
}

fn render_definitions(locations: &[LspLocation]) -> String {
    match locations {
        [] => "No definition found. This may occur if the cursor is not on a symbol, or if the definition is in an external library not indexed by the LSP server.".to_string(),
        [only] => format!("Defined in {}", location(only)),
        many => {
            let lines = many
                .iter()
                .map(|item| format!("  {}", location(item)))
                .collect::<Vec<_>>()
                .join("\n");
            format!("Found {} definitions:\n{lines}", many.len())
        }
    }
}

fn render_references(
    proven: &[LspLocation],
    unproven: &[LspLocation],
    unproven_unlisted: usize,
) -> String {
    let mut text = match proven {
        [] => "No references found. This may occur if the symbol has no usages, or if the LSP server has not fully indexed the workspace.".to_string(),
        [only] => format!("Found 1 reference:\n  {}", location(only)),
        many => {
            let mut lines = vec![format!(
                "Found {} references across {} files:",
                many.len(),
                file_count(many)
            )];
            lines.extend(grouped_lines(many));
            lines.join("\n")
        }
    };
    let unconfirmed_total = unproven.len() + unproven_unlisted;
    if unconfirmed_total > 0 {
        // Unlisted candidates are counted per declaration, and one site can
        // be counted under several overloads, so the total is an upper bound.
        let (bound, shown) = if unproven_unlisted > 0 {
            ("up to ", format!(" (showing {})", unproven.len()))
        } else {
            ("", String::new())
        };
        let mut lines = vec![format!(
            "\n\nAlso {bound}{unconfirmed_total} unconfirmed candidate {}{shown} (Bifrost could not prove they refer to this symbol):",
            if unconfirmed_total == 1 {
                "reference"
            } else {
                "references"
            }
        )];
        lines.extend(grouped_lines(unproven));
        text.push_str(&lines.join("\n"));
    }
    text
}

fn render_hover(hover: Option<&LspHover>) -> String {
    match hover {
        None => "No hover information available. This may occur if the cursor is not on a symbol, or if the LSP server has not fully indexed the file.".to_string(),
        Some(hover) => format!(
            "Hover info at {}:{}:\n\n{}",
            hover.line, hover.column, hover.markdown
        ),
    }
}

fn render_document_symbols(symbols: &[LspDocumentSymbol]) -> String {
    if symbols.is_empty() {
        return "No symbols found in document. This may occur if the file is empty, not supported by the LSP server, or if the server has not fully indexed the file.".to_string();
    }
    let mut lines = vec!["Document symbols:".to_string()];
    for symbol in symbols {
        lines.push(format!(
            "{}{} ({}) - Line {}",
            "  ".repeat(symbol.depth),
            symbol.name,
            symbol.kind.label(),
            symbol.line
        ));
    }
    lines.join("\n")
}

fn render_workspace_symbols(symbols: &[LspWorkspaceSymbol]) -> String {
    if symbols.is_empty() {
        return "No symbols found in workspace. This may occur if the workspace is empty, or if the LSP server has not finished indexing the project.".to_string();
    }
    let mut order: Vec<&str> = Vec::new();
    let mut by_file: BTreeMap<&str, Vec<&LspWorkspaceSymbol>> = BTreeMap::new();
    for symbol in symbols {
        if !by_file.contains_key(symbol.path.as_str()) {
            order.push(&symbol.path);
        }
        by_file.entry(&symbol.path).or_default().push(symbol);
    }
    let mut lines = vec![format!(
        "Found {} {} in workspace:",
        symbols.len(),
        if symbols.len() == 1 {
            "symbol"
        } else {
            "symbols"
        }
    )];
    for path in order {
        lines.push(format!("\n{path}:"));
        for symbol in &by_file[path] {
            let mut line = format!(
                "  {} ({}) - Line {}",
                symbol.name,
                symbol.kind.label(),
                symbol.line
            );
            if let Some(container) = &symbol.container {
                line.push_str(&format!(" in {container}"));
            }
            lines.push(line);
        }
    }
    lines.join("\n")
}

fn render_call_item(item: &LspCallItem) -> String {
    format!(
        "{} ({}) - {}:{}",
        item.name,
        item.kind.label(),
        item.path,
        item.line
    )
}

fn render_call_items(items: &[LspCallItem]) -> String {
    match items {
        [] => "No call hierarchy item found at this position".to_string(),
        [only] => format!("Call hierarchy item: {}", render_call_item(only)),
        many => {
            let mut lines = vec![format!("Found {} call hierarchy items:", many.len())];
            lines.extend(
                many.iter()
                    .map(|item| format!("  {}", render_call_item(item))),
            );
            lines.join("\n")
        }
    }
}

/// Callers or callees grouped by file, files in order of first appearance.
fn render_calls(
    calls: &[LspCall],
    absence_proven: bool,
    direction: &str,
    site_label: &str,
) -> String {
    if calls.is_empty() {
        // The built-in absence text is a claim; use it only when the analysis
        // established absence, and otherwise let the notes say what is open.
        return match (direction, absence_proven) {
            ("incoming", true) => "No incoming calls found (nothing calls this function)",
            ("incoming", false) => "No incoming calls listed.",
            (_, true) => "No outgoing calls found (this function calls nothing)",
            (_, false) => "No outgoing calls listed.",
        }
        .to_string();
    }
    let mut order: Vec<&str> = Vec::new();
    let mut by_file: BTreeMap<&str, Vec<&LspCall>> = BTreeMap::new();
    for call in calls {
        if !by_file.contains_key(call.item.path.as_str()) {
            order.push(&call.item.path);
        }
        by_file.entry(&call.item.path).or_default().push(call);
    }
    let mut lines = vec![format!(
        "Found {} {direction} {}:",
        calls.len(),
        if calls.len() == 1 { "call" } else { "calls" }
    )];
    for path in order {
        lines.push(format!("\n{path}:"));
        for call in &by_file[path] {
            let mut line = format!(
                "  {} ({}) - Line {}",
                call.item.name,
                call.item.kind.label(),
                call.item.line
            );
            if !call.sites.is_empty() {
                let sites = call
                    .sites
                    .iter()
                    .map(|(line, column)| format!("{line}:{column}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                line.push_str(&format!(" [{site_label}: {sites}]"));
            }
            lines.push(line);
        }
    }
    lines.join("\n")
}
