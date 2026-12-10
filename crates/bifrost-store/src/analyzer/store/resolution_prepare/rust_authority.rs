//! Exact Rust authority prepared once per blob from canonical source facts.

use super::super::resolution::{
    PreparedResolutionBundleRows, PreparedResolutionRow, PreparedResolutionValue,
};
use super::super::{Result, StoreError, resolution_operation};
use crate::CancellationToken;
use crate::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog;
use crate::hash::HashMap;
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use brokk_bifrost_core::analyzer::rust_facts::{
    RustCfgCondition, RustCfgInstruction, RustVisibility,
};
use brokk_bifrost_core::analyzer::rust_facts::{RustImplSourceFact, RustTypeSourceShape};
use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId;
use serde_json::{Value, json};

pub(crate) const REFERENCES_SQL: &str = "SELECT semantic_key, source_site, source_occurrence, module_context, module_declaration, json(cfg_condition) FROM resolution_rust_reference_contexts WHERE blob_id=?1 AND semantic_key IN (SELECT value FROM json_each(?2)) ORDER BY semantic_key";
pub(crate) const DECLARATIONS_SQL: &str = "SELECT semantic_key, source_site, declaration, json(visibility), module_context, module_declaration, json(cfg_condition), activation_reason FROM resolution_rust_declaration_authorities WHERE blob_id=?1 AND semantic_key IN (SELECT value FROM json_each(?2)) ORDER BY semantic_key";

pub(super) enum InherentImplSource {
    Declaration(u32),
    Trait,
    Unbridged,
}

/// The same source bridge trait derivation reads in SQL: native subject site,
/// source occurrence, target type segment, impl item. Retain its source ID
/// while canonical source facts are borrowed; no CodeUnit parent name is used.
pub(super) fn inherent_impl_declarations(
    lowered: &LoweredResolutionFactsWithIdentityCatalog,
    source: &ParsedSourceFacts,
) -> HashMap<u32, InherentImplSource> {
    let mut targets = HashMap::<_, Vec<_>>::default();
    for item in &source.rust_items.impls {
        if let Some(target) = item.target_type {
            targets.entry(target).or_default().push(item);
        }
    }
    let mut declarations: HashMap<SourceOccurrenceId, Option<&RustImplSourceFact>> =
        HashMap::default();
    for target in &source.rust_types {
        let Some(items) = targets.get(&target.occurrence) else {
            continue;
        };
        let RustTypeSourceShape::Path { segments, .. } = &target.shape else {
            continue;
        };
        for segment in segments {
            for &item in items {
                declarations
                    .entry(segment.occurrence)
                    .and_modify(|previous| {
                        if previous.map(|item| item.declaration) != Some(item.declaration) {
                            *previous = None;
                        }
                    })
                    .or_insert(Some(item));
            }
        }
    }
    lowered
        .common()
        .inherent_implementations
        .iter()
        .map(|header| {
            let item = source
                .native_site_occurrences
                .get(header.impl_site as usize)
                .and_then(|occurrence| declarations.get(occurrence))
                .and_then(|item| *item);
            let declaration = match item {
                // Negative and speculative trait impls also withhold their native
                // trait half. They must not become inherent impls as a result.
                Some(item) if item.trait_type.is_some() => InherentImplSource::Trait,
                Some(item) => InherentImplSource::Declaration(item.declaration.get()),
                None => InherentImplSource::Unbridged,
            };
            (header.impl_site, declaration)
        })
        .collect()
}

pub(super) fn prepare(
    lowered: &LoweredResolutionFactsWithIdentityCatalog,
    source: &ParsedSourceFacts,
    rows: &mut PreparedResolutionBundleRows,
    cancellation: &CancellationToken,
) -> Result<bool> {
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    let scopes = source
        .rust_items
        .native_impl_scopes
        .iter()
        .copied()
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        scopes.len(),
        source.rust_items.native_impl_scopes.len(),
        "one native attachment per impl declaration"
    );
    for item in &source.rust_items.impls {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        rows.rust_impl_declarations
            .push(PreparedResolutionRow::new(vec![
                item.declaration.get().into(),
                scopes
                    .get(&item.declaration)
                    .map(|scope| scope.get())
                    .into(),
            ]));
    }
    let references = resolution_operation::rust_reference_context_sources(source, cancellation)?
        .into_iter()
        .map(|row| (row.source_site(), row))
        .collect();
    let declarations = resolution_operation::rust_declaration_context_sources(
        source,
        &source.native_declaration_sources,
        cancellation,
    )?
    .into_iter()
    .map(|row| (row.source_site(), row))
    .collect();
    let Some(authority) = resolution_operation::lower_rust_context_rows(
        "blob preparation",
        &references,
        &declarations,
        &source.native_declaration_sources,
        &source.rust_declaration_properties,
        lowered,
        cancellation,
    )?
    else {
        return Ok(false);
    };
    let (references, declarations) = authority.into_parts();
    for reference in references {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let row = reference.row();
        rows.rust_reference_contexts
            .push(PreparedResolutionRow::new(vec![
                row.reference()
                    .local_key()
                    .expect("reference is local")
                    .into(),
                row.source_site().get().into(),
                row.source_occurrence().get().into(),
                row.module_context().get().into(),
                row.module_declaration().map(|id| id.get()).into(),
                encode_cfg(row.cfg_condition()).into(),
            ]));
    }
    for declaration in declarations {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let row = declaration.row();
        rows.rust_declaration_authorities
            .push(PreparedResolutionRow::new(vec![
                row.definition()
                    .local_key()
                    .expect("definition is local")
                    .into(),
                row.source_site().get().into(),
                row.declaration().get().into(),
                row.visibility()
                    .map(encode_visibility)
                    .map_or(PreparedResolutionValue::Null, Into::into),
                row.module_context().get().into(),
                row.module_declaration().map(|id| id.get()).into(),
                encode_cfg(row.cfg_condition()).into(),
                row.activation_reason()
                    .map(|reason| reason.local_key().expect("activation reason is local"))
                    .into(),
            ]));
    }
    Ok(true)
}

// This family deliberately uses structured JSON arrays, distinct from the
// existing source tables' text codecs. SQL can inspect predicate instructions
// and visibility path segments without parsing embedded text. Compound cfg
// uses RustCfgInstruction's existing typed serde representation.
pub(crate) fn encode_cfg(condition: &RustCfgCondition) -> String {
    match condition {
        RustCfgCondition::Always => json!(["always"]),
        RustCfgCondition::Unknown => json!(["unknown"]),
        RustCfgCondition::Atom(atom) => json!(["atom", atom]),
        RustCfgCondition::NotAtom(atom) => json!(["not", atom]),
        RustCfgCondition::Expression(instructions) => json!(["expression", instructions]),
    }
    .to_string()
}

/// Decode a persisted `encode_cfg` body. Readers select `json(cfg_condition)`
/// because the column stores JSONB; any other body, including raw JSONB
/// bytes read as text, is corrupt persisted data.
#[doc(hidden)]
pub fn decode_cfg(body: &str) -> Result<RustCfgCondition> {
    let corrupt = |detail: &str| {
        StoreError::corrupt(format!(
            "stored Rust cfg condition {body:?} is malformed: {detail}"
        ))
    };
    let value: Value = serde_json::from_str(body).map_err(|error| corrupt(&error.to_string()))?;
    let cells = value.as_array().ok_or_else(|| corrupt("not an array"))?;
    let tag = cells
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| corrupt("missing tag"))?;
    let arity = if matches!(tag, "always" | "unknown") {
        1
    } else {
        2
    };
    if cells.len() != arity {
        return Err(corrupt("wrong arity"));
    }
    let atom = || {
        cells[1]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| corrupt("atom is not a string"))
    };
    Ok(match tag {
        "always" => RustCfgCondition::Always,
        "unknown" => RustCfgCondition::Unknown,
        "atom" => RustCfgCondition::Atom(atom()?),
        "not" => RustCfgCondition::NotAtom(atom()?),
        "expression" => {
            let program: Box<[RustCfgInstruction]> = serde_json::from_value(cells[1].clone())
                .map_err(|error| corrupt(&error.to_string()))?;
            if !RustCfgInstruction::is_complete_program(&program) {
                return Err(corrupt("incomplete cfg expression"));
            }
            RustCfgCondition::Expression(program)
        }
        _ => return Err(corrupt("unknown tag")),
    })
}

pub(crate) fn encode_visibility(visibility: &RustVisibility) -> String {
    match visibility {
        RustVisibility::Private => json!(["private"]),
        RustVisibility::Public => json!(["public"]),
        RustVisibility::Crate => json!(["crate"]),
        RustVisibility::SelfModule => json!(["self"]),
        RustVisibility::SuperModule => json!(["super"]),
        RustVisibility::InPath(path) => json!(["in", path]),
    }
    .to_string()
}

/// Decode a persisted `encode_visibility` body read through `json(visibility)`.
pub(crate) fn decode_visibility(body: &str) -> Result<RustVisibility> {
    let corrupt = |detail: &str| {
        StoreError::corrupt(format!(
            "stored Rust visibility {body:?} is malformed: {detail}"
        ))
    };
    let value: Value = serde_json::from_str(body).map_err(|error| corrupt(&error.to_string()))?;
    let cells = value.as_array().ok_or_else(|| corrupt("not an array"))?;
    let tag = cells
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| corrupt("missing tag"))?;
    if cells.len() != if tag == "in" { 2 } else { 1 } {
        return Err(corrupt("wrong arity"));
    }
    Ok(match tag {
        "private" => RustVisibility::Private,
        "public" => RustVisibility::Public,
        "crate" => RustVisibility::Crate,
        "self" => RustVisibility::SelfModule,
        "super" => RustVisibility::SuperModule,
        "in" => RustVisibility::InPath(
            serde_json::from_value(cells[1].clone())
                .map_err(|error| corrupt(&error.to_string()))?,
        ),
        _ => return Err(corrupt("unknown tag")),
    })
}
