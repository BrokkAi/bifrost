//! Source scopes for declarations emitted by explicitly activated Rust models.

use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelNamespace;

use brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix;
use std::sync::Arc;
use tree_sitter::Node;

use brokk_bifrost_analysis::analyzer::declaration_range::DeclarationNameRangeContext;

use crate::analyzer::semantic_model::GeneratedFunctionScope;

use crate::analyzer::semantic_model::SemanticModelLocation;

use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay;

use crate::analyzer::semantic_model::SemanticModelSymbol;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use crate::analyzer::RustAnalyzer;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_rust::declarations::rust_node_text;
use brokk_bifrost_rust::graph_support::{
    rust_path_is_leading_absolute, rust_path_segments, rust_reference_namespace,
};
use brokk_bifrost_rust::imports::{
    RustImportOwner, resolve_rust_module_segments_with_crate, rust_import_projection,
    rust_module_extents,
};
use brokk_bifrost_rust::rust_paths::RustReferenceNamespace;

#[doc(hidden)]
pub fn is_generated_function(symbol: &SemanticModelSymbol) -> bool {
    symbol.language == "rust" && symbol.is_rule_generated_function()
}

fn qualified(module: &str, name: &str) -> String {
    brokk_bifrost_core::analyzer::common::qualify_dotted_name(module, name)
}

fn module_at(extents: &[(String, usize, usize)], byte: usize) -> &str {
    &extents
        .iter()
        .filter(|(_, start, end)| *start <= byte && byte < *end)
        .min_by_key(|(_, start, end)| end - start)
        .expect("the source root contains every selected node")
        .0
}

/// The anchor must be an actual macro argument. A generated callable is owned
/// by the invocation's lexical scope, not by the spelling of its argument.
pub(crate) fn bind_generated_functions(
    package: &str,
    file: &ProjectFile,
    source: &str,
    symbols: &mut [SemanticModelSymbol],
) {
    if !symbols.iter().any(is_generated_function) {
        return;
    }
    let context = DeclarationNameRangeContext::new(file, source.to_owned());
    let Some(root) = context.root_node() else {
        return;
    };
    let extents = rust_module_extents(root, source, package);
    for symbol in symbols
        .iter_mut()
        .filter(|symbol| is_generated_function(symbol))
    {
        let SemanticModelLocation::Authored(anchor) = &symbol.location else {
            continue;
        };
        let Some(mut node) =
            root.named_descendant_for_byte_range(anchor.range.start_byte, anchor.range.end_byte)
        else {
            continue;
        };
        while node.kind() != "macro_invocation" {
            let Some(parent) = node.parent() else {
                break;
            };
            node = parent;
        }
        if node.kind() != "macro_invocation" {
            continue;
        }
        let mut local = None;
        let mut ancestor = node.parent();
        while let Some(parent) = ancestor {
            if matches!(parent.kind(), "mod_item" | "source_file") {
                break;
            }
            if parent.kind() == "block" {
                local = Some((parent.start_byte(), parent.end_byte()));
                break;
            }
            ancestor = parent.parent();
        }
        let module = module_at(&extents, node.start_byte()).to_owned();
        symbol.qualified_name = qualified(&module, &symbol.name);
        symbol.rust_generated_scope = Some(Box::new(GeneratedFunctionScope {
            file: brokk_bifrost_core::path_utils::rel_path_string(file),
            module,
            local,
        }));
    }
}

pub(crate) fn reference_path(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node.parent() {
        if !matches!(
            parent.kind(),
            "scoped_identifier" | "scoped_type_identifier" | "generic_function" | "generic_type"
        ) {
            break;
        }
        node = parent;
    }
    node
}

/// Resolve generated free functions using parser-derived paths, import binders,
/// module ownership, lexical visibility, and Cargo target reachability.
#[doc(hidden)]
pub fn resolve_generated_functions(
    analyzer: &dyn IAnalyzer,
    overlay: &SemanticModelOverlay,
    file: &ProjectFile,
    reference: &ResolvedReferenceSite,
) -> Result<Vec<Arc<SemanticModelSymbol>>, brokk_bifrost_rust::graph_support::RustCargoRouteError> {
    if !overlay.has_generated_functions("rust") {
        return Ok(Vec::new());
    }
    let anchors = overlay.symbols_at_authored_path(&brokk_bifrost_core::path_utils::rel_path_string(file))
        .records.into_iter().filter(|symbol| {
            symbol.rust_generated_scope.is_some() && matches!(&symbol.location,
                SemanticModelLocation::Authored(anchor) if anchor.range.start_byte == reference.focus_start_byte && anchor.range.end_byte == reference.focus_end_byte)
        }).collect::<Vec<_>>();
    if !anchors.is_empty() {
        return Ok(anchors);
    }
    let Some(source) = analyzer.indexed_source(file) else {
        return Ok(Vec::new());
    };
    let context = DeclarationNameRangeContext::new(file, source.to_string());
    let Some(root) = context.root_node() else {
        return Ok(Vec::new());
    };
    let Some(node) =
        root.named_descendant_for_byte_range(reference.focus_start_byte, reference.focus_end_byte)
    else {
        return Ok(Vec::new());
    };
    if rust_reference_namespace(node) != RustReferenceNamespace::Value {
        return Ok(Vec::new());
    }
    let node = reference_path(node);
    let Some(path) = rust_path_segments(node) else {
        return Ok(Vec::new());
    };
    let Some(last) = path.last() else {
        return Ok(Vec::new());
    };
    if last.start_byte() != reference.focus_start_byte
        || last.end_byte() != reference.focus_end_byte
    {
        return Ok(Vec::new());
    }
    // Member calls and macro input tokens do not denote a free function path.
    if node
        .parent()
        .is_some_and(|parent| matches!(parent.kind(), "field_expression" | "token_tree"))
    {
        return Ok(Vec::new());
    }
    let segments = path
        .iter()
        .map(|node| strip_raw_identifier_prefix(rust_node_text(*node, &source)).to_owned())
        .collect::<Vec<_>>();
    let rust = resolve_analyzer::<RustAnalyzer>(analyzer)
        .expect("Rust generated-function resolution requires a Rust analyzer");
    // The referencing file's package comes from the same checked naming as
    // its declarations; an unavailable manifest is a route gap, never a
    // path-derived package.
    let file_module = {
        use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
        use brokk_bifrost_rust::graph_support::RustCargoRouteError;
        match rust.inner.adapter().hydrate_content_qualifier("", file) {
            Ok(package) => package,
            Err(error) if error.is_cancelled() => return Err(RustCargoRouteError::Cancelled),
            Err(error) if error.is_unresolved_anchor() => {
                brokk_bifrost_analysis::analyzer::i_analyzer::record_current_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                        format!(
                            "generated Rust function references in `{}` cannot be named: {error}",
                            brokk_bifrost_core::path_utils::rel_path_string(file)
                        )
                        .into(),
                    ),
                );
                return Err(RustCargoRouteError::Unavailable);
            }
            Err(error) => {
                return rust.store_result_or_unavailable(Err(error), || {
                    "naming generated Rust function references".to_string()
                });
            }
        }
    };
    let extents = rust_module_extents(root, &source, &file_module);
    let module = module_at(&extents, node.start_byte());
    let crate_module = brokk_bifrost_rust::imports::rust_crate_root_package_with(
        &rust.inner.adapter().naming,
        file,
    );
    let mut routes = Vec::new();
    let mut imported = false;
    for projected in rust_import_projection(root, &source, &file_module) {
        let (owner_module, visible) = match &projected.owner {
            RustImportOwner::Module { module: owner, .. } => (owner.as_str(), owner == module),
            RustImportOwner::LocalOnly {
                module: owner,
                start,
                end,
                ..
            } => (
                owner.as_str(),
                owner == module && *start <= node.start_byte() && node.end_byte() <= *end,
            ),
        };
        if !visible
            || projected.import.info.is_wildcard
            || projected.import.info.local_name() != Some(segments[0].as_str())
        {
            continue;
        }
        imported = true;
        let mut imported_path = projected.import.path().to_vec();
        imported_path.extend_from_slice(&segments[1..]);
        if let Some(route) =
            resolve_rust_module_segments_with_crate(owner_module, &crate_module, &imported_path)
        {
            routes.push(route);
        }
    }
    if !imported {
        if matches!(segments[0].as_str(), "crate" | "self" | "super")
            || rust_path_is_leading_absolute(node)
        {
            if let Some(route) =
                resolve_rust_module_segments_with_crate(module, &crate_module, &segments)
            {
                routes.push(route);
            }
        } else {
            routes.push(qualified(module, &segments.join(".")));
        }
    }
    let rust = resolve_analyzer::<RustAnalyzer>(analyzer);
    let file_routes = rust.map(|rust| rust.file_routes(file, None)).transpose()?;
    let mut matches = Vec::new();
    for route in routes {
        for symbol in overlay
            .symbols_named_in_family(&route, "rust", SemanticModelNamespace::Unknown)
            .records
        {
            let Some(scope) = &symbol.rust_generated_scope else {
                continue;
            };
            if symbol.qualified_name != route {
                continue;
            }
            if let Some((start, end)) = scope.local
                && (scope.file != brokk_bifrost_core::path_utils::rel_path_string(file)
                    || scope.module != module
                    || node.start_byte() < start
                    || node.end_byte() > end)
            {
                continue;
            }
            if let (Some(rust), Some(file_routes)) = (rust, &file_routes) {
                let Some(target_file) = analyzer
                    .project()
                    .file_by_rel_path(std::path::Path::new(&scope.file))
                else {
                    continue;
                };
                let target_routes = rust.file_routes(&target_file, None)?;
                // Only a complete negative rejects the symbol: an omitted unit
                // could be the one that makes the target reachable.
                if !target_routes.target_roots(&target_file).is_empty()
                    && file_routes.file_can_reference_target_of(file, &target_routes, &target_file)
                        == Some(false)
                {
                    continue;
                }
            }
            if !matches
                .iter()
                .any(|candidate: &Arc<SemanticModelSymbol>| Arc::ptr_eq(candidate, &symbol))
            {
                matches.push(symbol);
            }
        }
    }
    Ok(matches)
}
