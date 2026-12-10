use crate::analyzer::semantic_model::AuthoredSemanticModelPack;

use crate::analyzer::semantic_model::Diagnostic;
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy};
use std::io::Cursor;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    Json,
    Yaml,
}

pub(crate) fn parse_source(
    format: SourceFormat,
    bytes: &[u8],
) -> Result<AuthoredSemanticModelPack, Vec<Diagnostic>> {
    let parsed = match format {
        SourceFormat::Json => serde_json::from_slice(bytes).map_err(|error| error.to_string()),
        SourceFormat::Yaml => {
            let options = serde_saphyr::options! {
                budget: serde_saphyr::budget! {
                    max_reader_input_bytes: Some(bytes.len()),
                    max_events: 2_000_000,
                    max_aliases: 0,
                    max_anchors: 0,
                    max_depth: 64,
                    max_inclusion_depth: 0,
                    max_documents: 1,
                    max_nodes: 1_000_000,
                    max_total_scalar_bytes: bytes.len(),
                    max_total_comment_bytes: bytes.len(),
                    max_merge_keys: 0,
                },
                duplicate_keys: DuplicateKeyPolicy::Error,
                merge_keys: MergeKeyPolicy::Error,
                alias_limits: serde_saphyr::alias_limits! {
                    max_total_replayed_events: 0,
                    max_replay_stack_depth: 0,
                    max_alias_expansions_per_anchor: 0,
                },
                strict_booleans: true,
                no_schema: true,
            };
            // Parse YAML into a generic JSON value first so serde_saphyr only
            // monomorphizes against serde_json::Value instead of the full
            // AuthoredSemanticModelPack type graph, then decode via the single
            // serde_json::from_slice path shared with SourceFormat::Json.
            serde_saphyr::from_reader_with_options::<_, serde_json::Value>(
                Cursor::new(bytes),
                options,
            )
            .map_err(|error| error.to_string())
            .and_then(|value| {
                serde_json::to_vec(&value)
                    .map_err(|error| error.to_string())
                    .and_then(|json| {
                        serde_json::from_slice(&json).map_err(|error| error.to_string())
                    })
            })
        }
    };

    parsed.map_err(|message| vec![Diagnostic::error("source.parse", "$", message)])
}
