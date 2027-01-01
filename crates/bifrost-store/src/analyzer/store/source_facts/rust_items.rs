//! Relational persistence for Rust's source-owned item and type facts.
//!
//! The producer has already assigned every occurrence and declaration id. This
//! module only writes those ids and the normalized source rows; it does not
//! recover identity from names, ranges, or display declarations.

use crate::CancellationToken;
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use brokk_bifrost_core::analyzer::rust_facts::{
    MacroFragmentKind, MacroIdentRole, RustImplCensusBoundaryKind, RustItemMacroExpansion,
    RustItemMacroSourcePosition, RustItemSourceFacts, RustMacroArgumentKey, RustMacroDelimiter,
    RustMacroPatternSourceKind, RustMacroRepetitionOperator, RustSourceContextKind,
    RustTypeCompoundSourceKind, RustTypeSourceFact, RustTypeSourceShape, RustTypeWrapperSourceKind,
};
use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId;
use rusqlite::{Transaction, params};

use super::super::{Result, usize_to_i64};
use super::check_cancelled;

#[doc(hidden)]
pub const RUST_ITEM_SOURCE_FACTS_VERSION: i64 = 2;
#[doc(hidden)]
pub const RUST_MACRO_FACTS_VERSION: i64 = 1;
#[doc(hidden)]
pub const RUST_TYPE_FORMS_VERSION: i64 = 1;
#[doc(hidden)]
pub const RUST_MACRO_CONTEXTS_VERSION: i64 = 1;

/// Stable discriminators for the schema54 source-owned item rows.
fn context_kind(kind: RustSourceContextKind) -> i64 {
    match kind {
        RustSourceContextKind::FileRoot => 0,
        RustSourceContextKind::Module => 1,
        RustSourceContextKind::Trait => 2,
        RustSourceContextKind::Impl => 3,
        RustSourceContextKind::Function => 4,
        RustSourceContextKind::Block => 5,
        RustSourceContextKind::DeclarationBody => 6,
        RustSourceContextKind::Type => 7,
    }
}

fn wrapper_kind(kind: RustTypeWrapperSourceKind) -> i64 {
    match kind {
        RustTypeWrapperSourceKind::Reference => 0,
        RustTypeWrapperSourceKind::Pointer => 1,
        RustTypeWrapperSourceKind::Array => 2,
        RustTypeWrapperSourceKind::Slice => 3,
    }
}

fn macro_expansion_kind(expansion: RustItemMacroExpansion) -> (i64, Option<i64>) {
    match expansion {
        RustItemMacroExpansion::NotRequested => (4, None),
        RustItemMacroExpansion::Parsed(root) => (0, Some(i64::from(root.get()))),
        RustItemMacroExpansion::EmptyInterior => (1, None),
        RustItemMacroExpansion::Unavailable(failure) => {
            let kind = match failure {
                brokk_bifrost_core::analyzer::rust_facts::RustMacroParseFailure::MissingInterior =>
                    2,
                brokk_bifrost_core::analyzer::rust_facts::RustMacroParseFailure::ParseUnavailable =>
                    3,
            };
            (kind, None)
        }
    }
}

fn path_kind(path: &RustTypeSourceShape) -> i64 {
    match path {
        RustTypeSourceShape::Path { .. } => 0,
        RustTypeSourceShape::Unsupported { .. } => 1,
        RustTypeSourceShape::Compound { kind, .. } => match kind {
            RustTypeCompoundSourceKind::Abstract => 2,
            RustTypeCompoundSourceKind::Dynamic => 3,
            RustTypeCompoundSourceKind::Bounded => 4,
            RustTypeCompoundSourceKind::HigherRanked => 5,
        },
    }
}

pub(in crate::analyzer::store) fn macro_fragment_kind(kind: MacroFragmentKind) -> i64 {
    match kind {
        MacroFragmentKind::Ident => 0,
        MacroFragmentKind::Path => 1,
        MacroFragmentKind::Expr => 2,
        MacroFragmentKind::Ty => 3,
        MacroFragmentKind::Pat => 4,
        MacroFragmentKind::Stmt => 5,
        MacroFragmentKind::Block => 6,
        MacroFragmentKind::Item => 7,
        MacroFragmentKind::Meta => 8,
        MacroFragmentKind::Tt => 9,
        MacroFragmentKind::Vis => 10,
        MacroFragmentKind::Lifetime => 11,
        MacroFragmentKind::Literal => 12,
    }
}

pub(in crate::analyzer::store) fn macro_ident_role(role: MacroIdentRole) -> i64 {
    match role {
        MacroIdentRole::Type => 0,
        MacroIdentRole::Value => 1,
        MacroIdentRole::Pattern => 2,
        MacroIdentRole::Declaration => 3,
        MacroIdentRole::Mixed => 4,
        MacroIdentRole::Unused => 5,
        MacroIdentRole::Undetermined => 6,
    }
}

pub(in crate::analyzer::store) fn macro_delimiter(
    delimiter: Option<RustMacroDelimiter>,
) -> Option<i64> {
    delimiter.map(|delimiter| match delimiter {
        RustMacroDelimiter::Parenthesis => 0,
        RustMacroDelimiter::Bracket => 1,
        RustMacroDelimiter::Brace => 2,
    })
}

pub(in crate::analyzer::store) fn macro_repetition_operator(
    operator: RustMacroRepetitionOperator,
) -> i64 {
    match operator {
        RustMacroRepetitionOperator::Star => 0,
        RustMacroRepetitionOperator::Plus => 1,
        RustMacroRepetitionOperator::Optional => 2,
    }
}

/// Logical item-family rows and UTF-8 string payload, including the item and
/// census markers. Read validation and publication use the same accounting;
/// the combined Rust extension cost accounts for their shared physical row.
#[doc(hidden)]
pub fn rust_item_source_cost(
    items: &RustItemSourceFacts,
    types: &[RustTypeSourceFact],
) -> (usize, usize) {
    let mut rows = 2usize
        .saturating_add(items.impl_census_boundaries.len())
        .saturating_add(items.syntax.len())
        .saturating_add(items.contexts.len())
        .saturating_add(items.impls.len())
        .saturating_add(items.traits.len())
        .saturating_add(items.aliases.len())
        .saturating_add(items.callables.len())
        .saturating_add(items.values.len())
        .saturating_add(items.macros.len())
        .saturating_add(items.macro_definitions.len())
        .saturating_add(items.import_contexts.len())
        .saturating_add(types.len());
    let mut payload = 0usize;
    for attribute in &items.macro_arguments {
        rows = rows
            .saturating_add(1)
            .saturating_add(attribute.path.len())
            .saturating_add(attribute.keys.len());
        for segment in &attribute.path {
            payload = payload.saturating_add(segment.len());
        }
        for key in &attribute.keys {
            if let RustMacroArgumentKey::Ident(name) = key {
                payload = payload.saturating_add(name.len());
            }
        }
    }
    for input in &items.macro_inputs {
        rows = rows
            .saturating_add(1)
            .saturating_add(input.tree.tokens.len());
        payload = payload.saturating_add(input.tree.source.len());
        for token in &input.tree.tokens {
            payload = payload.saturating_add(token.syntax_kind.len());
        }
    }
    for definition in &items.macro_definitions {
        for arm in &definition.arms {
            rows = rows
                .saturating_add(1)
                .saturating_add(arm.patterns.len())
                .saturating_add(arm.ident_roles.len());
            for pattern in &arm.patterns {
                payload = payload.saturating_add(match &pattern.kind {
                    RustMacroPatternSourceKind::Literal { syntax_kind, text } => {
                        syntax_kind.len().saturating_add(text.len())
                    }
                    RustMacroPatternSourceKind::Binding { name, .. } => name.len(),
                    RustMacroPatternSourceKind::Group { .. }
                    | RustMacroPatternSourceKind::Invalid => 0,
                    RustMacroPatternSourceKind::Repetition { separator, .. } => {
                        separator.as_ref().map_or(0, |separator| separator.len())
                    }
                });
            }
            for role in &arm.ident_roles {
                payload = payload.saturating_add(role.name.len());
            }
            payload =
                payload.saturating_add(arm.transcriber_identifiers.as_ref().map_or(0, |names| {
                    serde_json::to_string(names)
                        .expect("Rust macro transcriber identifiers serialize as JSON")
                        .len()
                }));
        }
    }
    for group in &items.generics {
        rows = rows.saturating_add(group.parameters.len());
        for parameter in &group.parameters {
            payload = payload
                .saturating_add(parameter.kind.len())
                .saturating_add(parameter.name.as_ref().map_or(0, |name| name.name.len()));
        }
    }
    for children in items
        .impls
        .iter()
        .map(|item| &item.body_children)
        .chain(items.traits.iter().map(|item| &item.body_children))
    {
        rows = rows.saturating_add(children.len());
        for child in children {
            payload = payload.saturating_add(child.syntax_kind.len());
        }
    }
    for callable in &items.callables {
        rows = rows.saturating_add(callable.parameter_children.len());
        for parameter in &callable.parameter_children {
            payload = payload
                .saturating_add(parameter.syntax_kind.len())
                .saturating_add(parameter.label.as_ref().map_or(0, |label| label.name.len()));
        }
    }
    for ty in types {
        rows = rows.saturating_add(ty.wrappers.len());
        match &ty.shape {
            RustTypeSourceShape::Path { segments, .. } => {
                rows = rows.saturating_add(segments.len());
                for segment in segments {
                    payload = payload.saturating_add(segment.name.len());
                    if let Some(arguments) = &segment.generic_arguments {
                        rows = rows
                            .saturating_add(1)
                            .saturating_add(arguments.arguments.len());
                    }
                }
            }
            RustTypeSourceShape::Unsupported { syntax_kind, .. } => {
                payload = payload.saturating_add(syntax_kind.len());
            }
            RustTypeSourceShape::Compound { children, .. } => {
                rows = rows.saturating_add(children.len());
            }
        }
    }
    (rows, payload)
}

/// Insert the schema54 source-owned Rust item/type rows for one Rust blob.
///
/// The caller inserts source occurrences, declarations, and the existing
/// source-facts manifest before this function. Every row below uses the exact
/// producer-assigned identity and is written with a prepared statement so the
/// cancellation boundary remains per physical row.
#[doc(hidden)]
pub fn insert_rust_item_source_facts_tx(
    tx: &Transaction<'_>,
    blob_id: i64,
    facts: &ParsedSourceFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    if facts.rust_modules.is_none() {
        assert!(
            facts.rust_types.is_empty(),
            "non-Rust facts contain Rust type rows"
        );
        assert!(
            facts.rust_items == RustItemSourceFacts::default(),
            "non-Rust facts contain Rust item rows"
        );
        return Ok(());
    }
    let item_facts = &facts.rust_items;
    // Type headers go before the items that name them. SQLite skips the child
    // probe of an insert into a referenced table (`FkIfZero`) only while no
    // deferred foreign key violation is pending. For the self-referencing
    // macro input tokens, that probe scans the invocation's earlier tokens
    // before the store's first ANALYZE, quadratic in its size (#21518).
    let mut type_headers = Vec::new();
    for row in facts.rust_types.iter() {
        check_cancelled(cancellation)?;
        let (leading_absolute, unsupported_occurrence, unsupported, compound, parameters) =
            match &row.shape {
                RustTypeSourceShape::Path {
                    leading_absolute, ..
                } => (Some(i64::from(*leading_absolute)), None, None, None, None),
                RustTypeSourceShape::Unsupported {
                    occurrence,
                    syntax_kind,
                } => (None, Some(*occurrence), Some(syntax_kind), None, None),
                RustTypeSourceShape::Compound {
                    occurrence,
                    type_parameters,
                    ..
                } => (None, None, None, Some(*occurrence), *type_parameters),
            };
        let inline_occurrence = facts.occurrences.occurrence(row.occurrence);
        let inline_unsupported_occurrence =
            (unsupported_occurrence).map(|id| facts.occurrences.occurrence(id));
        let inline_compound_occurrence = (compound).map(|id| facts.occurrences.occurrence(id));
        let inline_type_parameters_occurrence =
            (parameters).map(|id| facts.occurrences.occurrence(id));
        type_headers.push((
            blob_id,
            i64::from(row.occurrence.get()),
            path_kind(&row.shape),
            leading_absolute,
            unsupported_occurrence.map(|id| i64::from(id.get())),
            unsupported,
            compound.map(|id| i64::from(id.get())),
            parameters.map(|id| i64::from(id.get())),
            usize_to_i64(inline_occurrence.range.start_byte)?,
            usize_to_i64(inline_occurrence.range.end_byte)?,
            crate::analyzer::store::source_facts::provenance_code(inline_occurrence.provenance),
            inline_unsupported_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.start_byte))
                .transpose()?,
            inline_unsupported_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.end_byte))
                .transpose()?,
            inline_unsupported_occurrence.map(|occurrence| {
                crate::analyzer::store::source_facts::provenance_code(occurrence.provenance)
            }),
            inline_compound_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.start_byte))
                .transpose()?,
            inline_compound_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.end_byte))
                .transpose()?,
            inline_compound_occurrence.map(|occurrence| {
                crate::analyzer::store::source_facts::provenance_code(occurrence.provenance)
            }),
            inline_type_parameters_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.start_byte))
                .transpose()?,
            inline_type_parameters_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.end_byte))
                .transpose()?,
            inline_type_parameters_occurrence.map(|occurrence| {
                crate::analyzer::store::source_facts::provenance_code(occurrence.provenance)
            }),
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_types(
           blob_id, occurrence_id, path_kind, leading_absolute, unsupported_occurrence_id, unsupported_syntax_kind, compound_occurrence_id, type_parameters_occurrence_id, start_byte, end_byte, provenance, unsupported_start_byte, unsupported_end_byte, unsupported_provenance, compound_start_byte, compound_end_byte, compound_provenance, type_parameters_start_byte, type_parameters_end_byte, type_parameters_provenance
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &type_headers,
        cancellation,
    )?;

    let mut syntax = Vec::new();
    // Most occurrence ids below are either looked up in the arena for their
    // inline span or are foreign keys to rows whose ids were. The rest are
    // checked against the arena where they are written.
    let occurrence_count = facts.occurrences.occurrence_count();
    let assert_in_arena = |label: &str, id: SourceOccurrenceId| {
        assert!(
            id.index() < occurrence_count,
            "Rust {label} occurrence {id:?} is outside the blob's {occurrence_count} source occurrences"
        );
    };
    for row in &item_facts.syntax {
        check_cancelled(cancellation)?;
        assert_in_arena("item syntax", row.occurrence);
        syntax.push((blob_id, i64::from(row.occurrence.get()), row.has_error));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_item_syntax(
           blob_id, occurrence_id, has_error
         ) VALUES",
        "(?, ?, ?)",
        &syntax,
        cancellation,
    )?;

    // Spans go inline beside the occurrence id wherever a statement reads one
    // (milestone 5, lane ST); the arena is the facts value's own.
    let span_of = |occurrence: SourceOccurrenceId| {
        let range = facts.occurrences.occurrence(occurrence).range;
        (range.start_byte, range.end_byte)
    };
    let mut contexts = Vec::new();
    for (ordinal, row) in item_facts.contexts.iter().enumerate() {
        check_cancelled(cancellation)?;
        contexts.push((
            blob_id,
            i64::from(row.context.get()),
            usize_to_i64(ordinal)?,
            row.parent.map(|id| i64::from(id.get())),
            row.owner.map(|id| i64::from(id.get())),
            context_kind(row.kind),
            usize_to_i64(span_of(row.context).0)?,
            usize_to_i64(span_of(row.context).1)?,
            i64::from(super::provenance_code(
                facts.occurrences.occurrence(row.context).provenance,
            )),
            serde_json::to_string(&row.expanding_attribute_starts)
                .expect("Rust expanding attribute starts serialize as JSON"),
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_item_contexts(
           blob_id, occurrence_id, ordinal, parent_occurrence_id,
           owner_declaration_id, context_kind, start_byte, end_byte, provenance,
           expanding_attribute_starts
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, jsonb(?))",
        &contexts,
        cancellation,
    )?;

    let mut impls = Vec::new();
    for row in &item_facts.impls {
        check_cancelled(cancellation)?;
        let inline_body_occurrence = (row.body).map(|id| facts.occurrences.occurrence(id));
        let inline_negation_occurrence = (row.negation).map(|id| facts.occurrences.occurrence(id));
        impls.push((
            blob_id,
            i64::from(row.declaration.get()),
            i64::from(row.context.get()),
            row.trait_type.map(|id| i64::from(id.get())),
            row.negation.map(|id| i64::from(id.get())),
            row.target_type.map(|id| i64::from(id.get())),
            row.body.map(|id| i64::from(id.get())),
            inline_body_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.start_byte))
                .transpose()?,
            inline_body_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.end_byte))
                .transpose()?,
            inline_negation_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.start_byte))
                .transpose()?,
            inline_negation_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.end_byte))
                .transpose()?,
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_items(
           blob_id, item_kind, declaration_id, context_occurrence_id, trait_type_occurrence_id, negation_occurrence_id, target_type_occurrence_id, body_occurrence_id, body_start_byte, body_end_byte, negation_start_byte, negation_end_byte
         ) VALUES",
        "(?, 'impl', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &impls,
        cancellation,
    )?;

    let written_impls: i64 = tx.query_row(
        "SELECT COUNT(*) FROM source_rust_impl_items WHERE blob_id = ?1",
        [blob_id],
        |row| row.get(0),
    )?;
    assert_eq!(
        written_impls,
        usize_to_i64(item_facts.impls.len())?,
        "Rust impl census covers every written source impl"
    );
    let mut boundaries = Vec::with_capacity(item_facts.impl_census_boundaries.len());
    for (ordinal, boundary) in item_facts.impl_census_boundaries.iter().enumerate() {
        check_cancelled(cancellation)?;
        let kind = match boundary.kind {
            RustImplCensusBoundaryKind::Macro => 0,
            RustImplCensusBoundaryKind::Derive => 1,
            RustImplCensusBoundaryKind::ExpandingAttribute => 2,
            RustImplCensusBoundaryKind::InternalAttribute => 3,
            RustImplCensusBoundaryKind::SyntaxError => 4,
        };
        let is_macro = boundary.kind == RustImplCensusBoundaryKind::Macro;
        assert!(
            is_macro || (boundary.macro_path.is_empty() && !boundary.macro_absolute),
            "only a macro census boundary carries a macro path: {boundary:?}"
        );
        boundaries.push((
            blob_id,
            usize_to_i64(ordinal)?,
            kind,
            usize_to_i64(boundary.start_byte)?,
            is_macro.then(|| i64::from(boundary.macro_absolute)),
            is_macro.then(|| i64::from(boundary.macro_shadow_possible)),
            is_macro.then(|| {
                serde_json::to_string(&boundary.macro_path)
                    .expect("a string vector serializes as JSON")
            }),
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_impl_census_boundaries(
           blob_id, ordinal, kind, start_byte, macro_absolute, macro_shadow_possible, macro_path
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, jsonb(?))",
        &boundaries,
        cancellation,
    )?;

    if !item_facts.macro_arguments.is_empty() {
        let first_id: i64 = tx.query_row(
            "SELECT COALESCE(MAX(id), 0) + 1 FROM source_rust_macro_attributes",
            [],
            |row| row.get(0),
        )?;
        let mut attributes = Vec::new();
        let mut paths = Vec::new();
        let mut keys = Vec::new();
        for (ordinal, attribute) in item_facts.macro_arguments.iter().enumerate() {
            check_cancelled(cancellation)?;
            assert!(attribute.boundary_ordinal < item_facts.impl_census_boundaries.len());
            let id = first_id + usize_to_i64(ordinal)?;
            attributes.push((
                id,
                blob_id,
                usize_to_i64(attribute.boundary_ordinal)?,
                usize_to_i64(ordinal)?,
                attribute.from_cfg_attr,
            ));
            for (ordinal, segment) in attribute.path.iter().enumerate() {
                paths.push((id, usize_to_i64(ordinal)?, segment.as_str()));
            }
            for (ordinal, key) in attribute.keys.iter().enumerate() {
                let (kind, name) = match key {
                    RustMacroArgumentKey::Ident(name) => (0, Some(name.as_str())),
                    RustMacroArgumentKey::Unparsed => (1, None),
                };
                keys.push((id, usize_to_i64(ordinal)?, kind, name));
            }
        }
        super::insert_rows(
            tx,
            "INSERT INTO source_rust_macro_attributes(id, blob_id, boundary_ordinal, ordinal, from_cfg_attr) VALUES",
            "(?, ?, ?, ?, ?)",
            &attributes,
            cancellation,
        )?;
        super::insert_rows(
            tx,
            "INSERT INTO source_rust_macro_attribute_paths(attribute_id, ordinal, segment) VALUES",
            "(?, ?, ?)",
            &paths,
            cancellation,
        )?;
        super::insert_rows(
            tx,
            "INSERT INTO source_rust_macro_argument_keys(attribute_id, ordinal, kind, name) VALUES",
            "(?, ?, ?, ?)",
            &keys,
            cancellation,
        )?;
    }

    let mut traits = Vec::new();
    for row in &item_facts.traits {
        check_cancelled(cancellation)?;
        let inline_body_occurrence = (row.body).map(|id| facts.occurrences.occurrence(id));
        traits.push((
            blob_id,
            i64::from(row.declaration.get()),
            i64::from(row.context.get()),
            row.body.map(|id| i64::from(id.get())),
            inline_body_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.start_byte))
                .transpose()?,
            inline_body_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.end_byte))
                .transpose()?,
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_items(
           blob_id, item_kind, declaration_id, context_occurrence_id, body_occurrence_id, body_start_byte, body_end_byte
         ) VALUES",
        "(?, 'trait', ?, ?, ?, ?, ?)",
        &traits,
        cancellation,
    )?;

    let mut aliases = Vec::new();
    for row in &item_facts.aliases {
        check_cancelled(cancellation)?;
        aliases.push((
            blob_id,
            i64::from(row.declaration.get()),
            i64::from(row.context.get()),
            row.target_type.map(|id| i64::from(id.get())),
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_items(
           blob_id, item_kind, declaration_id, context_occurrence_id, target_type_occurrence_id
         ) VALUES",
        "(?, 'alias', ?, ?, ?)",
        &aliases,
        cancellation,
    )?;

    let mut callables = Vec::new();
    for row in &item_facts.callables {
        check_cancelled(cancellation)?;
        let inline_parameters_occurrence =
            (row.parameters).map(|id| facts.occurrences.occurrence(id));
        callables.push((
            blob_id,
            i64::from(row.declaration.get()),
            i64::from(row.context.get()),
            row.parameters.map(|id| i64::from(id.get())),
            row.return_type.map(|id| i64::from(id.get())),
            inline_parameters_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.start_byte))
                .transpose()?,
            inline_parameters_occurrence
                .map(|occurrence| usize_to_i64(occurrence.range.end_byte))
                .transpose()?,
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_items(
           blob_id, item_kind, declaration_id, context_occurrence_id, parameters_occurrence_id, return_type_occurrence_id, parameters_start_byte, parameters_end_byte
         ) VALUES",
        "(?, 'callable', ?, ?, ?, ?, ?, ?)",
        &callables,
        cancellation,
    )?;

    let mut values = Vec::new();
    for row in &item_facts.values {
        check_cancelled(cancellation)?;
        values.push((
            blob_id,
            i64::from(row.declaration.get()),
            i64::from(row.context.get()),
            row.declared_type.map(|id| i64::from(id.get())),
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_items(
           blob_id, item_kind, declaration_id, context_occurrence_id, declared_type_occurrence_id
         ) VALUES",
        "(?, 'value', ?, ?, ?)",
        &values,
        cancellation,
    )?;

    let mut generic_parameters = Vec::new();
    for group in &item_facts.generics {
        assert!(
            !group.parameters.is_empty(),
            "source generic groups contain at least one parameter"
        );
        for (ordinal, row) in group.parameters.iter().enumerate() {
            check_cancelled(cancellation)?;
            let inline_occurrence = facts.occurrences.occurrence(row.occurrence);
            let inline_name_occurrence = (row.name.as_ref().map(|name| name.occurrence))
                .map(|id| facts.occurrences.occurrence(id));
            generic_parameters.push((
                blob_id,
                i64::from(group.declaration.get()),
                usize_to_i64(ordinal)?,
                i64::from(row.occurrence.get()),
                &row.kind,
                row.name
                    .as_ref()
                    .map(|name| i64::from(name.occurrence.get())),
                row.name.as_ref().map(|name| &name.name),
                usize_to_i64(inline_occurrence.range.start_byte)?,
                usize_to_i64(inline_occurrence.range.end_byte)?,
                inline_name_occurrence
                    .map(|occurrence| usize_to_i64(occurrence.range.start_byte))
                    .transpose()?,
                inline_name_occurrence
                    .map(|occurrence| usize_to_i64(occurrence.range.end_byte))
                    .transpose()?,
            ));
        }
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_item_generic_parameters(
           blob_id, declaration_id, ordinal, occurrence_id, syntax_kind, name_occurrence_id, name, start_byte, end_byte, name_start_byte, name_end_byte
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &generic_parameters,
        cancellation,
    )?;

    let mut body_children = Vec::new();
    for (declaration, rows) in item_facts
        .impls
        .iter()
        .map(|row| (row.declaration, row.body_children.as_slice()))
        .chain(
            item_facts
                .traits
                .iter()
                .map(|row| (row.declaration, row.body_children.as_slice())),
        )
    {
        for (ordinal, row) in rows.iter().enumerate() {
            check_cancelled(cancellation)?;
            let inline_occurrence = facts.occurrences.occurrence(row.occurrence);
            body_children.push((
                blob_id,
                i64::from(declaration.get()),
                usize_to_i64(ordinal)?,
                i64::from(row.occurrence.get()),
                row.declaration.map(|id| i64::from(id.get())),
                &row.syntax_kind,
                usize_to_i64(inline_occurrence.range.start_byte)?,
                usize_to_i64(inline_occurrence.range.end_byte)?,
            ));
        }
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_item_body_children(
           blob_id, owner_declaration_id, ordinal, occurrence_id, declaration_id, syntax_kind, start_byte, end_byte
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?)",
        &body_children,
        cancellation,
    )?;

    let mut callable_parameters = Vec::new();
    for row in &item_facts.callables {
        for (ordinal, parameter) in row.parameter_children.iter().enumerate() {
            check_cancelled(cancellation)?;
            let inline_occurrence = facts.occurrences.occurrence(parameter.occurrence);
            let inline_label_occurrence = (parameter.label.as_ref().map(|label| label.occurrence))
                .map(|id| facts.occurrences.occurrence(id));
            callable_parameters.push((
                blob_id,
                i64::from(row.declaration.get()),
                usize_to_i64(ordinal)?,
                i64::from(parameter.occurrence.get()),
                &parameter.syntax_kind,
                parameter
                    .label
                    .as_ref()
                    .map(|label| i64::from(label.occurrence.get())),
                parameter.label.as_ref().map(|label| &label.name),
                usize_to_i64(inline_occurrence.range.start_byte)?,
                usize_to_i64(inline_occurrence.range.end_byte)?,
                inline_label_occurrence
                    .map(|occurrence| usize_to_i64(occurrence.range.start_byte))
                    .transpose()?,
                inline_label_occurrence
                    .map(|occurrence| usize_to_i64(occurrence.range.end_byte))
                    .transpose()?,
            ));
        }
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_callable_parameters(
           blob_id, declaration_id, ordinal, occurrence_id, syntax_kind, label_occurrence_id, label, start_byte, end_byte, label_start_byte, label_end_byte
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &callable_parameters,
        cancellation,
    )?;

    let mut macros = Vec::new();
    for row in &item_facts.macros {
        check_cancelled(cancellation)?;
        if let RustItemMacroExpansion::Parsed(root) = row.expansion {
            assert_in_arena("item macro expansion root", root);
        }
        let (kind, expansion) = macro_expansion_kind(row.expansion);
        macros.push((
            blob_id,
            i64::from(row.invocation.get()),
            i64::from(row.context.get()),
            kind,
            expansion,
            match row.position {
                RustItemMacroSourcePosition::DirectItem => 0,
                RustItemMacroSourcePosition::ItemStatement => 1,
                RustItemMacroSourcePosition::Other => 2,
            },
            usize_to_i64(span_of(row.invocation).0)?,
            usize_to_i64(span_of(row.invocation).1)?,
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_item_macro_expansions(
           blob_id, invocation_occurrence_id, context_occurrence_id,
           expansion_kind, root_occurrence_id, source_position,
           invocation_start_byte, invocation_end_byte
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?)",
        &macros,
        cancellation,
    )?;
    let mut inputs = Vec::new();
    // The blob's tokens go out together after its inputs, in multi-row
    // statements (#6390). Both of their foreign keys are deferred, and the
    // tokens keep their order among themselves.
    let mut token_rows = Vec::<(i64, i64, i64, Option<i64>, &str, i64, i64, i64)>::new();
    for input in &item_facts.macro_inputs {
        check_cancelled(cancellation)?;
        inputs.push((
            blob_id,
            i64::from(input.invocation.get()),
            input.macro_name.as_deref(),
            usize_to_i64(input.tree.start_byte)?,
            &input.tree.source,
            input.native_frontier.map(|(site, _)| i64::from(site.get())),
            input
                .native_frontier
                .map(|(_, scope)| i64::from(scope.get())),
            usize_to_i64(span_of(input.invocation).0)?,
            brokk_bifrost_core::analyzer::rust_facts::encode_rust_cfg_condition(
                &input.cfg_condition,
            ),
        ));
        assert_eq!(
            input.tree.tokens.len(),
            input.occurrences.len(),
            "each macro token has source identity"
        );
        for (ordinal, token) in input.tree.tokens.iter().enumerate() {
            check_cancelled(cancellation)?;
            let source = facts
                .occurrences
                .occurrence(input.occurrences[ordinal])
                .range;
            assert!(
                (source.start_byte, source.end_byte) == (token.start_byte, token.end_byte),
                "macro input token {ordinal} {token:?} disagrees with its source occurrence {:?} {source:?}",
                input.occurrences[ordinal]
            );
            token_rows.push((
                blob_id,
                i64::from(input.invocation.get()),
                usize_to_i64(ordinal)?,
                token.parent.map(i64::from),
                &token.syntax_kind,
                usize_to_i64(token.start_byte)?,
                usize_to_i64(token.end_byte)?,
                i64::from(input.occurrences[ordinal].get()),
            ));
        }
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_macro_inputs(blob_id, invocation_occurrence_id, macro_name, start_byte, source, native_gap_site, native_scope, invocation_start_byte, cfg_condition) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &inputs,
        cancellation,
    )?;
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_macro_input_tokens(blob_id, invocation_occurrence_id, ordinal, parent_ordinal, syntax_kind, start_byte, end_byte, source_occurrence_id) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?)",
        &token_rows,
        cancellation,
    )?;

    let mut macro_definitions = Vec::new();
    let mut macro_arms = Vec::new();
    let mut macro_pattern_nodes = Vec::new();
    let mut macro_ident_roles = Vec::new();
    for (definition_ordinal, definition) in item_facts.macro_definitions.iter().enumerate() {
        check_cancelled(cancellation)?;
        macro_definitions.push((
            blob_id,
            i64::from(definition.declaration.get()),
            usize_to_i64(definition_ordinal)?,
            definition.is_macro_rules,
            i64::from(definition.context.get()),
        ));
        for (arm_ordinal, arm) in definition.arms.iter().enumerate() {
            check_cancelled(cancellation)?;
            let inline_occurrence = facts.occurrences.occurrence(arm.occurrence);
            macro_arms.push((
                blob_id,
                i64::from(definition.declaration.get()),
                usize_to_i64(arm_ordinal)?,
                i64::from(arm.occurrence.get()),
                arm.pattern.map(|id| i64::from(id.get())),
                usize_to_i64(inline_occurrence.range.start_byte)?,
                usize_to_i64(inline_occurrence.range.end_byte)?,
                crate::analyzer::store::source_facts::provenance_code(inline_occurrence.provenance),
                arm.transcriber_identifiers.as_ref().map(|names| {
                    serde_json::to_string(names)
                        .expect("Rust macro transcriber identifiers serialize as JSON")
                }),
            ));
            for (pattern_ordinal, pattern) in arm.patterns.iter().enumerate() {
                check_cancelled(cancellation)?;
                let (
                    node_kind,
                    literal_kind,
                    literal_text,
                    binding_name,
                    fragment_kind,
                    delimiter,
                    separator,
                    operator,
                ) = match &pattern.kind {
                    RustMacroPatternSourceKind::Literal { syntax_kind, text } => (
                        0,
                        Some(syntax_kind),
                        Some(text),
                        None,
                        None,
                        None,
                        None,
                        None,
                    ),
                    RustMacroPatternSourceKind::Binding { name, fragment } => (
                        1,
                        None,
                        None,
                        Some(name),
                        Some(macro_fragment_kind(*fragment)),
                        None,
                        None,
                        None,
                    ),
                    RustMacroPatternSourceKind::Group { delimiter } => (
                        2,
                        None,
                        None,
                        None,
                        None,
                        macro_delimiter(*delimiter),
                        None,
                        None,
                    ),
                    RustMacroPatternSourceKind::Repetition {
                        separator,
                        operator,
                    } => (
                        3,
                        None,
                        None,
                        None,
                        None,
                        None,
                        separator.as_deref(),
                        Some(macro_repetition_operator(*operator)),
                    ),
                    RustMacroPatternSourceKind::Invalid => {
                        (4, None, None, None, None, None, None, None)
                    }
                };
                let inline_occurrence = facts.occurrences.occurrence(pattern.occurrence);
                macro_pattern_nodes.push((
                    blob_id,
                    i64::from(definition.declaration.get()),
                    usize_to_i64(arm_ordinal)?,
                    usize_to_i64(pattern_ordinal)?,
                    i64::from(pattern.occurrence.get()),
                    pattern.parent.map(|id| i64::from(id.get())),
                    node_kind,
                    literal_kind,
                    literal_text,
                    binding_name,
                    fragment_kind,
                    delimiter,
                    separator,
                    operator,
                    usize_to_i64(inline_occurrence.range.start_byte)?,
                    usize_to_i64(inline_occurrence.range.end_byte)?,
                    crate::analyzer::store::source_facts::provenance_code(
                        inline_occurrence.provenance,
                    ),
                ));
            }
            for (role_ordinal, role) in arm.ident_roles.iter().enumerate() {
                check_cancelled(cancellation)?;
                macro_ident_roles.push((
                    blob_id,
                    i64::from(definition.declaration.get()),
                    usize_to_i64(arm_ordinal)?,
                    usize_to_i64(role_ordinal)?,
                    &role.name,
                    macro_ident_role(role.role),
                ));
            }
        }
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_macro_definitions(
           blob_id, declaration_id, ordinal, is_macro_rules, context_occurrence_id
         ) VALUES",
        "(?, ?, ?, ?, ?)",
        &macro_definitions,
        cancellation,
    )?;
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_macro_arms(
           blob_id, declaration_id, ordinal, occurrence_id, pattern_occurrence_id,
           start_byte, end_byte, provenance, transcriber_identifiers
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &macro_arms,
        cancellation,
    )?;
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_macro_pattern_nodes(
           blob_id, declaration_id, arm_ordinal, ordinal, occurrence_id, parent_occurrence_id, node_kind, literal_kind, literal_text, binding_name, fragment_kind, delimiter, separator, operator, start_byte, end_byte, provenance
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &macro_pattern_nodes,
        cancellation,
    )?;
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_macro_ident_roles(
           blob_id, declaration_id, arm_ordinal, ordinal, name, role
         ) VALUES",
        "(?, ?, ?, ?, ?, ?)",
        &macro_ident_roles,
        cancellation,
    )?;

    let mut import_contexts = Vec::new();
    for row in &item_facts.import_contexts {
        check_cancelled(cancellation)?;
        assert_in_arena("item import declaration", row.declaration);
        import_contexts.push((
            blob_id,
            i64::from(row.declaration.get()),
            i64::from(row.context.get()),
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_item_import_contexts(
           blob_id, declaration_occurrence_id, context_occurrence_id
         ) VALUES",
        "(?, ?, ?)",
        &import_contexts,
        cancellation,
    )?;

    let mut type_children = Vec::new();
    for row in &facts.rust_types {
        check_cancelled(cancellation)?;
        let RustTypeSourceShape::Compound { children, .. } = &row.shape else {
            continue;
        };
        for (ordinal, child) in children.iter().enumerate() {
            check_cancelled(cancellation)?;
            type_children.push((
                blob_id,
                i64::from(row.occurrence.get()),
                usize_to_i64(ordinal)?,
                i64::from(child.get()),
            ));
        }
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_type_children(
           blob_id, type_occurrence_id, ordinal, occurrence_id
         ) VALUES",
        "(?, ?, ?, ?)",
        &type_children,
        cancellation,
    )?;

    let mut type_wrappers = Vec::new();
    for row in &facts.rust_types {
        for (ordinal, wrapper) in row.wrappers.iter().enumerate() {
            check_cancelled(cancellation)?;
            let inline_occurrence = facts.occurrences.occurrence(wrapper.occurrence);
            type_wrappers.push((
                blob_id,
                i64::from(row.occurrence.get()),
                usize_to_i64(ordinal)?,
                i64::from(wrapper.occurrence.get()),
                wrapper_kind(wrapper.kind),
                usize_to_i64(inline_occurrence.range.start_byte)?,
                usize_to_i64(inline_occurrence.range.end_byte)?,
                crate::analyzer::store::source_facts::provenance_code(inline_occurrence.provenance),
            ));
        }
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_type_wrappers(
           blob_id, type_occurrence_id, ordinal, occurrence_id, wrapper_kind, start_byte, end_byte, provenance
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?)",
        &type_wrappers,
        cancellation,
    )?;

    let mut type_segments = Vec::new();
    let mut type_generic_lists = Vec::new();
    let mut type_generic_arguments = Vec::new();
    for row in &facts.rust_types {
        let RustTypeSourceShape::Path { segments, .. } = &row.shape else {
            continue;
        };
        for (segment_ordinal, segment) in segments.iter().enumerate() {
            check_cancelled(cancellation)?;
            let inline_occurrence = facts.occurrences.occurrence(segment.occurrence);
            type_segments.push((
                blob_id,
                i64::from(row.occurrence.get()),
                usize_to_i64(segment_ordinal)?,
                i64::from(segment.occurrence.get()),
                &segment.name,
                usize_to_i64(inline_occurrence.range.start_byte)?,
                usize_to_i64(inline_occurrence.range.end_byte)?,
                crate::analyzer::store::source_facts::provenance_code(inline_occurrence.provenance),
            ));
            let Some(generic_arguments) = segment.generic_arguments.as_ref() else {
                continue;
            };
            check_cancelled(cancellation)?;
            let inline_occurrence = facts.occurrences.occurrence(generic_arguments.occurrence);
            type_generic_lists.push((
                blob_id,
                i64::from(row.occurrence.get()),
                usize_to_i64(segment_ordinal)?,
                i64::from(generic_arguments.occurrence.get()),
                usize_to_i64(inline_occurrence.range.start_byte)?,
                usize_to_i64(inline_occurrence.range.end_byte)?,
                crate::analyzer::store::source_facts::provenance_code(inline_occurrence.provenance),
            ));
            for (ordinal, argument) in generic_arguments.arguments.iter().enumerate() {
                check_cancelled(cancellation)?;
                type_generic_arguments.push((
                    blob_id,
                    i64::from(row.occurrence.get()),
                    usize_to_i64(segment_ordinal)?,
                    usize_to_i64(ordinal)?,
                    i64::from(argument.get()),
                ));
            }
        }
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_type_segments(
           blob_id, type_occurrence_id, ordinal, occurrence_id, name, start_byte, end_byte, provenance
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?)",
        &type_segments,
        cancellation,
    )?;
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_type_generic_lists(
           blob_id, type_occurrence_id, segment_ordinal, occurrence_id, start_byte, end_byte, provenance
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?)",
        &type_generic_lists,
        cancellation,
    )?;
    super::insert_rows(
        tx,
        "INSERT INTO source_rust_type_generic_arguments(
           blob_id, type_occurrence_id, segment_ordinal, ordinal,
           occurrence_id
         ) VALUES",
        "(?, ?, ?, ?, ?)",
        &type_generic_arguments,
        cancellation,
    )?;
    Ok(())
}

/// Decode an inclusive range of census sites within an already witnessed blob
/// transaction. Used by whole-file hydration and the single-site reader.
#[doc(hidden)]
pub fn read_rust_macro_argument_attributes(
    conn: &rusqlite::Connection,
    blob_id: i64,
    boundaries: std::ops::RangeInclusive<i64>,
    keep_going: &dyn Fn() -> bool,
) -> Result<Option<Vec<brokk_bifrost_core::analyzer::rust_facts::RustMacroAttributeSourceFact>>> {
    use super::super::StoreError;
    use brokk_bifrost_core::analyzer::carried_context::{
        RustProducerDimension, charge_rust_producer_work,
    };
    use brokk_bifrost_core::analyzer::rust_facts::RustMacroAttributeSourceFact;
    let (first, last) = boundaries.into_inner();
    let mut attributes = Vec::new();
    let mut by_id = std::collections::BTreeMap::new();
    let mut statement = conn.prepare_cached("SELECT id, from_cfg_attr, boundary_ordinal FROM source_rust_macro_attributes WHERE blob_id=?1 AND boundary_ordinal BETWEEN ?2 AND ?3 ORDER BY ordinal")?;
    assert!(
        charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1),
        "Rust producer accounting is observational"
    );
    let mut rows = statement.query(params![blob_id, first, last])?;
    while let Some(row) = rows.next()? {
        if !keep_going() {
            return Ok(None);
        }
        by_id.insert(row.get::<_, i64>(0)?, attributes.len());
        attributes.push(RustMacroAttributeSourceFact {
            boundary_ordinal: usize::try_from(row.get::<_, i64>(2)?)
                .expect("schema enforces nonnegative boundary ordinal"),
            path: Vec::new(),
            from_cfg_attr: row.get(1)?,
            keys: Vec::new(),
        });
    }
    let mut statement = conn.prepare_cached("SELECT a.id, p.segment FROM source_rust_macro_attributes a JOIN source_rust_macro_attribute_paths p ON p.attribute_id=a.id WHERE a.blob_id=?1 AND a.boundary_ordinal BETWEEN ?2 AND ?3 ORDER BY a.ordinal, p.ordinal")?;
    assert!(
        charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1),
        "Rust producer accounting is observational"
    );
    let mut rows = statement.query(params![blob_id, first, last])?;
    while let Some(row) = rows.next()? {
        if !keep_going() {
            return Ok(None);
        }
        attributes[by_id[&row.get::<_, i64>(0)?]]
            .path
            .push(row.get(1)?);
    }
    let mut statement = conn.prepare_cached("SELECT a.id, k.kind, k.name FROM source_rust_macro_attributes a JOIN source_rust_macro_argument_keys k ON k.attribute_id=a.id WHERE a.blob_id=?1 AND a.boundary_ordinal BETWEEN ?2 AND ?3 ORDER BY a.ordinal, k.ordinal")?;
    assert!(
        charge_rust_producer_work(RustProducerDimension::InventoryStatements, 1),
        "Rust producer accounting is observational"
    );
    let mut rows = statement.query(params![blob_id, first, last])?;
    while let Some(row) = rows.next()? {
        if !keep_going() {
            return Ok(None);
        }
        let key = match row.get::<_, i64>(1)? {
            0 => RustMacroArgumentKey::Ident(row.get(2)?),
            1 => {
                if row.get::<_, Option<String>>(2)?.is_some() {
                    return Err(StoreError::corrupt("unparsed macro key has a name"));
                }
                RustMacroArgumentKey::Unparsed
            }
            kind => return Err(StoreError::new(format!("invalid macro key kind {kind}"))),
        };
        attributes[by_id[&row.get::<_, i64>(0)?]].keys.push(key);
    }
    if !keep_going() {
        return Ok(None);
    }
    Ok(Some(attributes))
}

#[cfg(test)]
mod tests {
    use super::super::super::source_facts::{SourceDeclarationLinks, insert_source_facts_tx};
    use super::super::super::{AnalyzerStore, SourceFactWriterKind};
    use crate::CancellationToken;
    use brokk_bifrost_core::analyzer::{Language, ProjectFile};
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// VM steps of the macro input token inserts and the token rows stored
    /// when a cold store takes the source facts of one Rust file.
    fn token_insert_vm_steps(source: String) -> (u64, i64) {
        let dir = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(dir.path().canonicalize().unwrap(), "src/lib.rs");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let parsed = brokk_bifrost_rust::declarations::parse_rust_file(&file, &source, &tree);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute_fixture(move |conn| {
            let tx = conn.transaction().unwrap();
            tx.execute("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,printf('%040x',1),'rust',0)", []).unwrap();
            tx.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version,publication_witness,declaration_visibility_version) VALUES(1,'rust',0,'',0,0,0,0,0,0,0,0,1,?1,1,?2)", rusqlite::params![brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(Language::Rust).facts_version, brokk_bifrost_core::analyzer::source_facts::SOURCE_DECLARATION_VISIBILITY_VERSION]).unwrap();
            // Cumulative VM steps last seen per prepared token insert.
            let seen = Arc::new(Mutex::new(HashMap::<usize, u64>::new()));
            let observed = Arc::clone(&seen);
            let listener = attach_listener(
                &tx,
                Arc::new(move |event| {
                    if let ListenerEvent::Profile { statement, sql: Some(sql), .. } = event
                        && sql.starts_with("INSERT INTO source_rust_macro_input_tokens")
                    {
                        // SAFETY: SQLite passes the live statement that just finished.
                        let steps = unsafe {
                            rusqlite::ffi::sqlite3_stmt_status(
                                statement as *mut rusqlite::ffi::sqlite3_stmt,
                                rusqlite::ffi::SQLITE_STMTSTATUS_VM_STEP,
                                0,
                            )
                        };
                        observed
                            .lock()
                            .unwrap()
                            .insert(statement, u64::try_from(steps).unwrap());
                    }
                }),
            );
            insert_source_facts_tx(
                Some(SourceFactWriterKind::Rust),
                &tx,
                1,
                brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                    Language::Rust,
                ),
                parsed.source_facts.as_ref().unwrap(),
                SourceDeclarationLinks::default(),
                &CancellationToken::new(),
            )
            .unwrap();
            drop(listener);
            let rows: i64 = tx
                .query_row(
                    "SELECT count(*) FROM source_rust_macro_input_tokens WHERE blob_id=1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let steps = seen.lock().unwrap().values().sum();
            (steps, rows)
        })
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21518: pending items->types deferred FK made each macro input token insert scan its invocation's earlier tokens"
    )]
    fn cold_macro_input_token_inserts_stay_linear_in_invocation_size() {
        // Items name the types in their signatures; one invocation holds the
        // tokens. Any deferred violation pending at the token insert turns the
        // self-referencing token foreign key into a scan of the invocation.
        let source = |arguments: usize| {
            format!(
                "pub struct Input;\npub struct Output;\npub fn convert(value: Input) -> Output {{\n    let _ = items!({});\n    Output\n}}\n",
                vec!["value"; arguments].join(", ")
            )
        };
        let (small_steps, small_rows) = token_insert_vm_steps(source(1_000));
        let (large_steps, large_rows) = token_insert_vm_steps(source(2_000));
        assert!(small_rows > 1_900, "{small_rows} token rows");
        assert!(
            large_rows > 2 * small_rows - 10,
            "{small_rows} then {large_rows} token rows"
        );
        assert!(
            small_steps > 0,
            "the token inserts ran under the listener: {small_steps} VM steps"
        );
        // Twice the tokens cost about twice the steps; the quadratic scan cost
        // about four times as many.
        assert!(
            large_steps * 2 < small_steps * 5,
            "token insert VM steps grew from {small_steps} for {small_rows} rows to {large_steps} for {large_rows} rows"
        );
    }
}
