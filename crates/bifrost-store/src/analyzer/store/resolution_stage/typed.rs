//! One-fragment stage projection and keyed typed reads. No data survives a query.

use super::super::resolution::with_resolution_read_progress_handler;
use super::super::resolution_prepare::resolution_rows::{code, from_code, namespace_code};
use super::super::resolution_prepare::typed_rows::{self, TypedBodyDecoder};
use super::super::resolution_selection::SelectedResolutionMountInventory;
use super::super::resolution_typed::{PageOutcome, SelectedResolutionTypedSource};
use super::super::{Result, StoreError};
use super::StageFamily;
use super::codec;
use super::lexical::semantic_cells as semantic_pair;
use crate::CancellationToken;
use crate::analyzer::resolution::fact_source::TypedFactInventoryEvidence;
use crate::analyzer::resolution::*;
#[cfg(test)]
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::resolution_facts::*;
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use rusqlite::{Connection, Row, params_from_iter};
use serde_json::{Value, json};

#[derive(Clone, Copy)]
struct StageBodyDecoder;
impl TypedBodyDecoder for StageBodyDecoder {
    fn semantic(self, cell: i64) -> SemanticId {
        codec::decode_semantic(cell)
    }
    fn checked_semantic(self, cell: i64) -> Result<SemanticId> {
        codec::completion_semantic_cell(cell)
    }
    fn checked_signed_semantic(self, cell: i64) -> Result<SemanticId> {
        codec::completion_semantic_cell(cell)
    }
    fn completion(self, body: Option<&str>) -> Result<ResolutionCompletion> {
        codec::decode_completion(body)
    }
}

fn completion_value(completion: &ResolutionCompletion) -> Result<Value> {
    Ok(codec::encode_completion(completion)?
        .map(|body| serde_json::from_str(&body).expect("stage completion JSON"))
        .unwrap_or(Value::Null))
}

// The row builder is alive for one fragment conversion. Semantic pairs name
// their physical columns explicitly; JSON bodies use the shared BODY layout.
struct EncodedRow {
    columns: Vec<String>,
    values: Vec<Value>,
    json_columns: Vec<usize>,
}
impl EncodedRow {
    fn new() -> Self {
        Self {
            columns: Vec::new(),
            values: Vec::new(),
            json_columns: Vec::new(),
        }
    }
    fn cell(&mut self, name: &str, value: impl Into<Value>) {
        self.columns.push(name.to_owned());
        self.values.push(value.into());
    }
    fn semantic(&mut self, name: &str, value: SemanticId) {
        self.semantic_cells(name, semantic_pair(value));
    }
    fn optional_semantic(&mut self, name: &str, value: Option<SemanticId>) {
        let (key, shared) = value.map(semantic_pair).unwrap_or((None, None));
        self.semantic_cells(name, (key, shared));
    }
    fn semantic_cells(&mut self, name: &str, (key, shared): (Option<i64>, Option<i64>)) {
        self.cell(&format!("{name}_key"), json!(key));
        self.cell(&format!("{name}_shared"), json!(shared));
    }
    fn body(&mut self, name: &str, value: Value) {
        self.json_columns.push(self.values.len());
        self.cell(name, value);
    }
}

/// Visit complete canonical row descriptions without holding the whole fragment
/// twice. The callback either hashes a row or inserts it in the owner's transaction.
fn encode_rows(
    typed: &LoweredTypedFragment,
    cancellation: &CancellationToken,
    mut emit: impl FnMut(&str, usize, EncodedRow) -> Result<()>,
) -> Result<bool> {
    for (sequence, item) in typed.frontiers().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("slot", item.slot());
        row.cell("role", code(ALL_RESOLUTION_TYPE_SLOT_ROLES, item.role()));
        row.optional_semantic(
            "identity_reference",
            item.type_identity_reference().map(|(semantic, _)| semantic),
        );
        row.cell(
            "identity_reference_node",
            json!(
                item.type_identity_reference()
                    .map(|(_, node)| codec::encode_node(node))
            ),
        );
        emit("type_frontiers", sequence, row)?;
    }
    for (sequence, item) in typed.transfers().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("source_slot", item.source_slot());
        row.semantic("rule", item.rule().semantic());
        row.semantic("target_slot", item.rule().target_slot());
        row.cell(
            "kind",
            code(ALL_RESOLUTION_TYPE_TRANSFER_KINDS, item.kind()),
        );
        row.cell("indirection_delta", item.rule().indirection_delta());
        row.cell(
            "reference_indirection_delta",
            item.rule().reference_indirection_delta(),
        );
        row.cell(
            "value_transform",
            typed_rows::value_transform_code(item.rule().value_transform()),
        );
        row.body("completion", completion_value(item.rule().completion())?);
        emit("type_transfers", sequence, row)?;
    }
    for (sequence, item) in typed.binary_operations().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("output_slot", item.output);
        row.semantic("left_slot", item.left);
        row.semantic("right_slot", item.right);
        row.cell(
            "operator",
            code(
                brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_BINARY_OPERATORS,
                item.operator,
            ),
        );
        row.cell(
            "right_reference",
            code(
                brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_BINARY_REFERENCES,
                item.right_reference,
            ),
        );
        emit("binary_operations", sequence, row)?;
    }
    for (sequence, item) in typed.type_productions().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("output_slot", item.output);
        row.semantic("element_slot", item.element);
        row.cell(
            "constructor",
            code(ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS, item.constructor),
        );
        row.cell("length_token", json!(item.length));
        emit("type_productions", sequence, row)?;
    }
    for (sequence, item) in typed.type_components().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("container_slot", item.container());
        row.cell(
            "constructor",
            code(ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS, item.constructor()),
        );
        row.cell(
            "kind",
            code(ALL_RESOLUTION_TYPE_COMPONENT_KINDS, item.kind()),
        );
        row.semantic("component_slot", item.component());
        emit("type_components", sequence, row)?;
    }
    for (sequence, item) in typed.type_arguments().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("application_slot", item.application());
        row.semantic("argument_slot", item.argument());
        row.cell("ordinal", i64::from(item.ordinal()));
        row.cell("indirection_delta", item.indirection_delta());
        row.cell(
            "reference_indirection_delta",
            item.reference_indirection_delta(),
        );
        emit("type_arguments", sequence, row)?;
    }
    for (sequence, item) in typed.generic_type_alias_parameters().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("alias_definition", item.alias());
        row.semantic("parameter_definition", item.parameter());
        row.semantic("target_slot", item.target());
        row.cell("ordinal", i64::from(item.ordinal()));
        row.cell("indirection_delta", item.indirection_delta());
        row.cell(
            "reference_indirection_delta",
            item.reference_indirection_delta(),
        );
        emit("generic_type_alias_parameters", sequence, row)?;
    }
    for (sequence, item) in typed.generic_formals().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("owner_definition", item.owner());
        row.cell("ordinal", i64::from(item.ordinal()));
        row.semantic("parameter_definition", item.parameter());
        emit("generic_formals", sequence, row)?;
    }

    for (sequence, item) in typed.generic_formal_defaults().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("owner_definition", item.owner());
        row.cell("ordinal", i64::from(item.ordinal()));
        row.semantic("default_slot", item.default());
        emit("generic_formal_defaults", sequence, row)?;
    }
    for (sequence, item) in typed.intrinsic_seeds().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("slot", item.frontier().slot());
        assert_ne!(item.kind(), IntrinsicTypeKind::ExternalOwner);
        row.cell("kind", code(ALL_INTRINSIC_TYPE_KINDS, item.kind()));
        row.cell("spelling", item.spelling());
        row.body(
            "possible_values",
            Value::Array(
                item.frontier()
                    .possible_values()
                    .iter()
                    .map(|value| {
                        let ty = value.ty();
                        assert_eq!(
                            ty.unwrap_indirection(),
                            0,
                            "query-local unwrap indirection cannot be persisted"
                        );
                        json!([
                            i64::from(value.addressable().is_some()),
                            codec::encode_semantic(ty.identity()),
                            ty.indirection(),
                            ty.reference_indirection(),
                            i64::from(value.addressable().unwrap_or(false))
                        ])
                    })
                    .collect(),
            ),
        );
        row.body(
            "completion",
            completion_value(item.frontier().completion())?,
        );
        emit("intrinsic_seeds", sequence, row)?;
    }
    // Identity membership is a set even when different seed kinds share values.
    // This temporary set is bounded by this fragment conversion and released here.
    let mut identities = std::collections::BTreeSet::new();
    for seed in typed.intrinsic_seeds() {
        for value in seed.frontier().possible_values() {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            identities.insert((value.ty().identity(), seed.frontier().slot()));
        }
    }
    for (sequence, (identity, slot)) in identities.into_iter().enumerate() {
        let mut row = EncodedRow::new();
        row.semantic("identity", identity);
        row.semantic("slot", slot);
        emit("intrinsic_seed_identities", sequence, row)?;
    }
    for (sequence, item) in typed.projections().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("reference", item.reference());
        row.semantic("output_slot", item.output_slot());
        row.cell("kind", code(ALL_BINDING_PROJECTION_KINDS, item.kind()));
        emit("binding_projections", sequence, row)?;
    }
    for (sequence, item) in typed.qualified_routes().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("reference", item.reference());
        row.semantic("qualifier_slot", item.qualifier_slot());
        row.semantic("lookup", item.lookup());
        row.semantic("source_lookup", item.source_lookup());
        row.semantic("projection_output_slot", item.projection_output_slot());
        row.semantic("coarse_gap_reason", item.coarse_gap_reason());
        row.cell("precedence_ordinal", i64::from(item.precedence_ordinal()));
        row.cell("namespace", namespace_code(item.namespace()));
        row.cell(
            "projection_kind",
            code(ALL_BINDING_PROJECTION_KINDS, item.projection_kind()),
        );
        row.cell("open_member_surface", i64::from(item.open_member_surface()));
        emit("qualified_routes", sequence, row)?;
    }
    for (sequence, item) in typed.declaration_types().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.semantic("slot", item.slot());
        row.cell("role", code(ALL_DECLARATION_TYPE_ROLES, item.role()));
        emit("declaration_types", sequence, row)?;
    }
    for (sequence, item) in typed.declaration_visibilities().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.cell("visibility", item.visibility().label());
        use brokk_bifrost_core::analyzer::source_facts::DeclarationAccessBoundary;
        let (kind, package, template) = match item.boundary() {
            None => (None, None, None),
            Some(DeclarationAccessBoundary::Package(package)) => {
                (Some(0), Some(package.as_str()), None)
            }
            Some(DeclarationAccessBoundary::Template(template)) => (Some(1), None, Some(*template)),
        };
        row.cell("boundary_kind", json!(kind));
        row.cell("boundary_package", json!(package));
        row.optional_semantic("boundary_template", template);
        emit("declaration_visibilities", sequence, row)?;
    }
    for (sequence, item) in typed.member_scopes().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.cell("scope_head_node", codec::encode_node(item.scope_head()));
        row.cell("scope_kind", item.scope_kind_label());
        emit("member_scopes", sequence, row)?;
    }
    // Only JVM producers publish member-type claims, and no JVM fragment is
    // staged today: typed fragments reach the stage only through Rust macro
    // capsules. The family keeps a staged claim for symmetry; a staged owner
    // without a row reads Unknown through the readers' left join.
    for (sequence, (item, coverage)) in typed
        .member_scopes()
        .iter()
        .filter_map(|item| item.member_types().map(|coverage| (item, coverage)))
        .enumerate()
    {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.cell("scope_head_node", codec::encode_node(item.scope_head()));
        row.cell("coverage", coverage.label());
        row.cell(
            "open_reason",
            json!(coverage.open_reason().map(|reason| reason.label())),
        );
        emit("member_type_coverage", sequence, row)?;
    }
    for (sequence, item) in typed.member_owners().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.semantic("owner_definition", item.owner_definition());
        row.cell(
            "owner_scope_head_node",
            codec::encode_node(item.owner_scope_head()),
        );
        row.cell("member_name", item.member_name());
        row.cell("member_kind", item.kind().label());
        row.cell("member_access", item.access().label());
        row.cell(
            "qualifier_compatibility",
            item.qualifier_compatibility().label(),
        );
        emit("member_owners", sequence, row)?;
    }
    for (sequence, item) in typed.deferred_member_owners().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.semantic("lookup", item.lookup());
        row.body(
            "body",
            json!([
                codec::encode_semantic(item.owner_frontier()),
                item.hierarchy_frontier().map(codec::encode_semantic),
                code(ALL_RESOLUTION_MEMBER_KINDS, item.kind()),
                code(ALL_RESOLUTION_MEMBER_ACCESSES, item.access()),
                code(
                    ALL_RESOLUTION_MEMBER_QUALIFIER_COMPATIBILITIES,
                    item.qualifier_compatibility()
                )
            ]),
        );
        emit("deferred_member_owners", sequence, row)?;
    }
    for (sequence, item) in typed.construction_requirements().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.semantic(
            "required_owner_definition",
            item.required_owner_definition(),
        );
        row.cell(
            "kind",
            code(ALL_RESOLUTION_CONSTRUCTION_REQUIREMENT_KINDS, item.kind()),
        );
        emit("construction_requirements", sequence, row)?;
    }
    for (sequence, item) in typed.supertypes().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.semantic("reference", item.reference());
        row.semantic("frontier", item.frontier());
        row.cell("kind", code(ALL_RESOLUTION_SUPERTYPE_KINDS, item.kind()));
        row.cell("parent_ordinal", i64::from(item.parent_ordinal()));
        emit("supertypes", sequence, row)?;
    }
    for (sequence, item) in typed.property_gaps().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.semantic("frontier", item.frontier());
        row.semantic("reason", item.reason_semantic());
        row.cell("kind", code(ALL_RESOLUTION_GAP_KINDS, item.kind()));
        row.cell(
            "source_site",
            i64::try_from(item.source_site().index()).expect("site fits SQLite integer"),
        );
        emit("definition_property_gaps", sequence, row)?;
    }
    for (sequence, item) in typed.call_obligations().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("callee_reference", item.callee_reference());
        row.semantic("call", item.call());
        row.semantic("result_slot", item.result_slot());
        row.semantic("applicability_reason", item.applicability_reason());
        row.optional_semantic("receiver_slot", item.receiver_slot());
        row.cell(
            "explicit_type_argument_count",
            i64::from(item.explicit_type_argument_count()),
        );
        row.body(
            "argument_slots",
            json!([
                item.arguments()
                    .iter()
                    .map(|argument| json!([
                        argument.list_ordinal(),
                        argument.ordinal(),
                        codec::encode_semantic(argument.slot()),
                        argument.label(),
                    ]))
                    .collect::<Vec<_>>(),
                item.argument_lists(),
            ]),
        );
        row.body(
            "type_argument_slots",
            json!([
                item.type_argument_slots()
                    .iter()
                    .copied()
                    .map(codec::encode_semantic)
                    .collect::<Vec<_>>(),
                item.owner_type_argument_slots()
                    .iter()
                    .copied()
                    .map(codec::encode_semantic)
                    .collect::<Vec<_>>(),
                item.expected_result_slot().map(codec::encode_semantic),
                item.owner_type_segment().map(codec::encode_semantic),
                item.extra_result_slots()
                    .iter()
                    .copied()
                    .map(codec::encode_semantic)
                    .collect::<Vec<_>>()
            ]),
        );
        row.body(
            "eligible_rules",
            json!(
                item.eligible_rules()
                    .iter()
                    .map(|rule| code(ALL_RESOLUTION_ENGINE_RULE_KINDS, *rule))
                    .collect::<Vec<_>>()
            ),
        );
        row.body("completion", completion_value(item.completion())?);
        emit("call_obligations", sequence, row)?;
    }
    let mut parameter_sequence = 0;
    for (sequence, item) in typed.callable_signatures().iter().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut row = EncodedRow::new();
        row.semantic("definition", item.definition());
        row.body(
            "body",
            json!([
                item.type_parameter_count(),
                item.parameters()
                    .iter()
                    .map(|parameter| json!([
                        codec::encode_semantic(parameter.definition()),
                        codec::encode_semantic(parameter.slot()),
                        i64::from(parameter.repeated())
                    ]))
                    .collect::<Vec<_>>(),
                completion_value(item.completion())?,
                item.result_bindings()
                    .iter()
                    .map(|binding| json!([
                        binding.ordinal(),
                        binding.indirection_delta(),
                        binding.reference_indirection_delta()
                    ]))
                    .collect::<Vec<_>>(),
                item.receiver()
                    .map(|form| code(ALL_RESOLUTION_CALLABLE_RECEIVER_FORMS, form)),
                item.result_type_parameter().map(|parameter| json!([
                    parameter.ordinal(),
                    parameter.indirection_delta(),
                    parameter.reference_indirection_delta()
                ])),
                item.result_owner_type_parameter().map(|parameter| json!([
                    parameter.ordinal(),
                    parameter.indirection_delta(),
                    parameter.reference_indirection_delta()
                ])),
                item.result_types()
                    .iter()
                    .map(|result| json!([result.ordinal(), codec::encode_semantic(result.slot())]))
                    .collect::<Vec<_>>(),
                item.parameter_lists(),
                item.parameter_applicability()
                    .iter()
                    .map(|parameter| json!([
                        parameter.ordinal(),
                        parameter.list_ordinal(),
                        parameter.label(),
                        parameter.has_default(),
                        parameter.semantics_known(),
                    ]))
                    .collect::<Vec<_>>(),
                item.extension_receiver().map(codec::encode_semantic),
            ]),
        );
        emit("callable_signatures", sequence, row)?;
        for parameter in item.parameters() {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let mut row = EncodedRow::new();
            row.semantic("parameter_definition", parameter.definition());
            row.semantic("signature_definition", item.definition());
            row.semantic("slot", parameter.slot());
            emit("callable_parameters", parameter_sequence, row)?;
            parameter_sequence += 1;
        }
    }
    Ok(!cancellation.is_cancelled())
}

/// Hash the full typed descriptor, including the exact nested completion bodies.
/// Producer IDs are provenance assigned later and are not descriptor contents.
#[cfg(test)]
pub(in crate::analyzer::store) fn typed_fragment_digest(
    fragment: &LoweredTypedFragment,
    fragment_content: [u8; 32],
    cancellation: &CancellationToken,
) -> Result<Option<[u8; 32]>> {
    use crate::analyzer::resolution::CanonicalIdentityHasher;
    let mut digest = CanonicalHasher::new(b"bifrost-selected-stage-typed:v2-access-boundaries");
    digest.identity_field("fragment", fragment.fragment(), |_| Ok(fragment_content))?;
    digest.field("language", fragment.language().config_label().as_bytes());
    let completed = encode_rows(fragment, cancellation, |family, sequence, row| {
        digest.field("family", family.as_bytes());
        digest.field(
            "sequence",
            &u64::try_from(sequence)
                .expect("sequence fits u64")
                .to_le_bytes(),
        );
        digest.field(
            "columns",
            serde_json::to_string(&row.columns)
                .expect("column names serialize")
                .as_bytes(),
        );
        digest.field(
            "values",
            serde_json::to_string(&row.values)
                .expect("integer stage rows serialize")
                .as_bytes(),
        );
        Ok(())
    })?;
    Ok(completed.then(|| digest.finish()))
}

/// Insert the borrowed fragment inside SP's transaction. The caller must roll
/// back on false or error and must validate new-row authority before publication.
#[doc(hidden)]
pub fn insert_typed_fragment(
    connection: &Connection,
    producer_id: i64,
    host: SelectedResolutionMountOrdinal,
    fragment: &LoweredTypedFragment,
    cancellation: &CancellationToken,
) -> Result<bool> {
    assert!(
        !connection.is_autocommit(),
        "stage projection requires its owner's transaction"
    );
    assert_eq!(
        fragment.fragment().ordinal(),
        host.get(),
        "typed fragment belongs to its stage host"
    );
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    let producer_host: u32 = connection.query_row(
        "SELECT host_ordinal FROM temp.selected_resolution_stage_producers WHERE producer_id=?1",
        [producer_id],
        |row| row.get(0),
    )?;
    assert_eq!(
        producer_host,
        host.get(),
        "typed rows belong to their producer's host"
    );
    let inserted = encode_rows(fragment, cancellation, |family, sequence, row| {
        // Names come only from encode_rows, never from source or request text.
        let expressions = row
            .values
            .iter()
            .enumerate()
            .map(|(index, _)| {
                let parameter = index + 4;
                if row.json_columns.contains(&index) {
                    format!("jsonb(?{parameter})")
                } else {
                    format!("?{parameter}")
                }
            })
            .collect::<Vec<_>>();
        let sql = format!(
            "INSERT INTO temp.selected_resolution_stage_{family}(host_ordinal,producer_id,sequence,{}) VALUES(?1,?2,?3,{})",
            row.columns.join(","),
            expressions.join(","),
        );
        let mut values = vec![
            rusqlite::types::Value::Integer(i64::from(host.get())),
            rusqlite::types::Value::Integer(producer_id),
            rusqlite::types::Value::Integer(
                i64::try_from(sequence).expect("stage sequence fits SQLite integer"),
            ),
        ];
        for (index, value) in row.values.into_iter().enumerate() {
            values.push(if row.json_columns.contains(&index) && !value.is_null() {
                rusqlite::types::Value::Text(
                    serde_json::to_string(&value).expect("stage body serializes"),
                )
            } else {
                match value {
                    Value::Null => rusqlite::types::Value::Null,
                    Value::Number(number) => rusqlite::types::Value::Integer(
                        number.as_i64().expect("stage integer fits SQLite"),
                    ),
                    Value::String(value) => rusqlite::types::Value::Text(value),
                    other => panic!("unexpected scalar stage cell: {other:?}"),
                }
            });
        }
        connection
            .prepare_cached(&sql)?
            .execute(params_from_iter(values))?;
        Ok(())
    })?;
    if !inserted {
        return Ok(false);
    }
    if !validate_inserted_typed_rows(connection, producer_id, host, cancellation)? {
        return Ok(false);
    }
    validate_callable_parameter_owners(connection, fragment, cancellation)
}

pub(super) fn row_semantic(row: &Row<'_>, name: &str) -> Result<SemanticId> {
    let key: Option<i64> = row.get(format!("{name}_key").as_str())?;
    let shared: Option<i64> = row.get(format!("{name}_shared").as_str())?;
    Ok(match (key, shared) {
        (Some(key), None) => codec::decode_semantic(key),
        (None, Some(shared)) => codec::decode_semantic(-shared),
        other => panic!("stage semantic {name} has invalid coordinate pair {other:?}"),
    })
}

// A read owns only its answer. Decode the complete query before calling the
// visitor, so early termination retains evidence from every source-known row.
#[allow(clippy::too_many_arguments)]
pub(super) fn visit_stage_rows<T>(
    required: &[StageFamily],
    selection: &SelectedResolutionMountInventory<'_>,
    sql: &str,
    parameters: &[&dyn rusqlite::ToSql],
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<T>>,
    decode: impl Fn(&Row<'_>) -> Result<T>,
    include_evidence: impl Fn(&T, &mut PolledCompletionAccumulator<'_>),
) -> Result<TypedFactReadOutcome> {
    let mut evidence = PolledCompletionAccumulator::new(cancellation);
    if cancellation.is_cancelled() {
        return Ok(TypedFactReadOutcome::cancelled(
            ResolutionCompletion::Complete,
        ));
    }
    let Some(answer) = read_stage_rows(
        required,
        selection,
        sql,
        parameters,
        cancellation,
        &mut evidence,
        decode,
        include_evidence,
    )?
    else {
        return Ok(TypedFactReadOutcome::cancelled(
            evidence.finish_semantic().0,
        ));
    };
    page_stage_answer(&answer, cancellation, visitor, evidence)
}

#[doc(hidden)]
pub fn semantic_request_json(request: TypedFactRequest<'_, SemanticId>) -> String {
    serde_json::to_string(
        &request
            .as_slice()
            .iter()
            .copied()
            .map(semantic_pair)
            .collect::<Vec<_>>(),
    )
    .expect("bounded semantic request serializes")
}

#[doc(hidden)]
pub fn decode_frontier(row: &Row<'_>) -> Result<LoweredTypedFrontier> {
    let frontier = LoweredTypedFrontier::new(
        row_semantic(row, "slot")?,
        from_code(
            ALL_RESOLUTION_TYPE_SLOT_ROLES,
            row.get("role")?,
            "stage frontier role",
        )?,
    );
    let node: Option<i64> = row.get("identity_reference_node")?;
    Ok(match node {
        Some(node) => frontier.with_type_identity_reference(
            row_semantic(row, "identity_reference")?,
            codec::decode_node(node),
        ),
        None => frontier,
    })
}

#[doc(hidden)]
pub fn decode_transfer(row: &Row<'_>) -> Result<LoweredTypeTransfer> {
    let completion: Option<String> = super::super::stored_json_column(row, "completion_json")?;
    typed_rows::decode_type_transfer_fields(
        row_semantic(row, "source_slot")?,
        row_semantic(row, "rule")?,
        row_semantic(row, "target_slot")?,
        row.get("kind")?,
        row.get("indirection_delta")?,
        row.get("reference_indirection_delta")?,
        row.get("value_transform")?,
        codec::decode_completion(completion.as_deref())?,
    )
}
#[doc(hidden)]
pub fn decode_binary_operation(row: &Row<'_>) -> Result<LoweredBinaryOperation> {
    Ok(LoweredBinaryOperation {
        output: row_semantic(row, "output_slot")?,
        left: row_semantic(row, "left_slot")?,
        right: row_semantic(row, "right_slot")?,
        right_reference: from_code(
            brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_BINARY_REFERENCES,
            row.get("right_reference")?,
            "binary RHS reference",
        )?,
        operator: from_code(
            brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_BINARY_OPERATORS,
            row.get("operator")?,
            "binary operator",
        )?,
    })
}
#[doc(hidden)]
pub fn decode_type_production(row: &Row<'_>) -> Result<LoweredTypeProduction> {
    Ok(LoweredTypeProduction {
        output: row_semantic(row, "output_slot")?,
        element: row_semantic(row, "element_slot")?,
        constructor: from_code(
            ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS,
            row.get("constructor")?,
            "stage type production constructor",
        )?,
        length: row.get("length_token")?,
    })
}
fn decode_type_component(row: &Row<'_>) -> Result<LoweredTypeComponent> {
    Ok(LoweredTypeComponent::new(
        row_semantic(row, "container_slot")?,
        from_code(
            ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS,
            row.get("constructor")?,
            "stage type component constructor",
        )?,
        from_code(
            ALL_RESOLUTION_TYPE_COMPONENT_KINDS,
            row.get("kind")?,
            "stage type component kind",
        )?,
        row_semantic(row, "component_slot")?,
    ))
}
fn decode_declared_type_argument(row: &Row<'_>) -> Result<LoweredDeclaredTypeArgument> {
    let position: i64 = row.get("ordinal")?;
    Ok(LoweredDeclaredTypeArgument::new(
        row_semantic(row, "owner_slot")?,
        u32::try_from(position).expect("declared type argument ordinal fits u32"),
        row_semantic(row, "argument_slot")?,
    ))
}

fn decode_type_argument(row: &Row<'_>) -> Result<LoweredTypeArgument> {
    Ok(LoweredTypeArgument::new(
        row_semantic(row, "application_slot")?,
        u32::try_from(row.get::<_, i64>("ordinal")?).expect("stage type argument ordinal fits u32"),
        row_semantic(row, "argument_slot")?,
        row.get("indirection_delta")?,
        row.get("reference_indirection_delta")?,
    ))
}
fn decode_generic_type_alias_parameter(row: &Row<'_>) -> Result<LoweredGenericTypeAliasParameter> {
    Ok(LoweredGenericTypeAliasParameter::new(
        row_semantic(row, "alias_definition")?,
        u32::try_from(row.get::<_, i64>("ordinal")?)
            .expect("stage generic alias parameter ordinal fits u32"),
        row_semantic(row, "parameter_definition")?,
        row_semantic(row, "target_slot")?,
        row.get("indirection_delta")?,
        row.get("reference_indirection_delta")?,
    ))
}
fn decode_generic_formal(row: &Row<'_>) -> Result<LoweredGenericFormal> {
    Ok(LoweredGenericFormal::new(
        row_semantic(row, "owner_definition")?,
        u32::try_from(row.get::<_, i64>("ordinal")?)
            .expect("stage generic formal ordinal fits u32"),
        row_semantic(row, "parameter_definition")?,
    ))
}

fn decode_generic_formal_default(row: &Row<'_>) -> Result<LoweredGenericFormalDefault> {
    Ok(LoweredGenericFormalDefault::new(
        row_semantic(row, "owner_definition")?,
        u32::try_from(row.get::<_, i64>("ordinal")?)
            .expect("stage generic formal ordinal fits u32"),
        row_semantic(row, "default_slot")?,
    ))
}
fn decode_underlying_type(row: &Row<'_>) -> Result<LoweredUnderlyingType> {
    Ok(LoweredUnderlyingType::new(
        row_semantic(row, "definition")?,
        row_semantic(row, "slot")?,
    ))
}
#[doc(hidden)]
pub fn decode_intrinsic(row: &Row<'_>) -> Result<LoweredIntrinsicSeed> {
    let values: String = super::super::stored_json_column(row, "possible_values_json")?;
    let completion: Option<String> = super::super::stored_json_column(row, "completion_json")?;
    let spelling: String = row.get("spelling")?;
    typed_rows::decode_intrinsic_seed_fields(
        row_semantic(row, "slot")?,
        row.get("kind")?,
        &spelling,
        typed_rows::decode_intrinsic_values(StageBodyDecoder, &values)?,
        codec::decode_completion(completion.as_deref())?,
    )
}

fn decode_intrinsic_type_descriptor(row: &Row<'_>) -> Result<LoweredIntrinsicTypeDescriptor> {
    Ok(LoweredIntrinsicTypeDescriptor::new(
        row_semantic(row, "identity")?,
        typed_rows::decode_persisted_intrinsic_kind(row.get("kind")?)?,
        row.get::<_, String>("spelling")?,
    ))
}
#[doc(hidden)]
pub fn decode_projection(row: &Row<'_>) -> Result<LoweredBindingProjection> {
    typed_rows::decode_binding_projection_fields(
        row_semantic(row, "reference")?,
        row_semantic(row, "output_slot")?,
        row.get("kind")?,
    )
}

#[doc(hidden)]
pub fn decode_declaration_type(row: &Row<'_>) -> Result<LoweredDeclarationTypeProperty> {
    typed_rows::decode_declaration_type_fields(
        row_semantic(row, "definition")?,
        row_semantic(row, "slot")?,
        row.get("role")?,
    )
}
fn decode_visibility(row: &Row<'_>) -> Result<LoweredDeclarationVisibilityProperty> {
    let visibility: String = row.get("visibility")?;
    use brokk_bifrost_core::analyzer::source_facts::DeclarationAccessBoundary;
    let boundary = match row.get::<_, Option<i64>>("boundary_kind")? {
        None => None,
        Some(0) => Some(DeclarationAccessBoundary::Package(
            row.get("boundary_package")?,
        )),
        Some(1) => Some(DeclarationAccessBoundary::Template(row_semantic(
            row,
            "boundary_template",
        )?)),
        kind => {
            return Err(StoreError::corrupt(format!(
                "stage access boundary kind {kind:?} is outside its vocabulary"
            )));
        }
    };
    Ok(LoweredDeclarationVisibilityProperty::new(
        row_semantic(row, "definition")?,
        DeclaredVisibility::from_label(&visibility).ok_or_else(|| {
            StoreError::corrupt(format!(
                "stage visibility {visibility:?} is outside its vocabulary"
            ))
        })?,
    )
    .with_boundary(boundary))
}
fn decode_member_scope(row: &Row<'_>) -> Result<LoweredMemberScopeProperty> {
    let definition = row_semantic(row, "definition")?;
    let property = LoweredMemberScopeProperty::new(
        definition,
        codec::decode_node(row.get("scope_head_node")?),
    )
    .with_scope_kind_label(&row.get::<_, String>("scope_kind")?);
    let member_types = typed_rows::decode_member_types(
        definition,
        row.get("member_types_coverage")?,
        row.get("member_types_open_reason")?,
    )?;
    Ok(property.with_member_types(member_types))
}
fn decode_member_owner(row: &Row<'_>) -> Result<LoweredMemberOwnerProperty> {
    let kind: String = row.get("member_kind")?;
    let access: String = row.get("member_access")?;
    let compatibility: String = row.get("qualifier_compatibility")?;
    let member_name: String = row.get("member_name")?;
    typed_rows::decode_member_owner_fields(
        row_semantic(row, "definition")?,
        row_semantic(row, "owner_definition")?,
        codec::decode_node(row.get("owner_scope_head_node")?),
        &member_name,
        &kind,
        &access,
        &compatibility,
    )
}
#[doc(hidden)]
pub fn decode_deferred_owner(row: &Row<'_>) -> Result<LoweredDeferredMemberOwner> {
    let body: String = super::super::stored_json_column(row, "body_json")?;
    typed_rows::decode_deferred_owner_body(
        StageBodyDecoder,
        row_semantic(row, "definition")?,
        row_semantic(row, "lookup")?,
        &body,
    )
}
fn decode_construction_requirement(
    row: &Row<'_>,
) -> Result<LoweredConstructionRequirementProperty> {
    typed_rows::decode_construction_requirement_fields(
        row_semantic(row, "definition")?,
        row_semantic(row, "required_owner_definition")?,
        row.get("kind")?,
    )
}
fn decode_supertype(
    row: &Row<'_>,
    selection: &SelectedResolutionMountInventory<'_>,
) -> Result<LoweredSupertypeProperty> {
    let ordinal = SelectedResolutionMountOrdinal::new(row.get("host_ordinal")?);
    let host = selection
        .requested_mount_rows()
        .known_record(ordinal)
        .ok_or_else(|| {
            StoreError::new(format!(
                "staged supertype has no selected producer-language authority: {ordinal:?}"
            ))
        })?;
    let frontier = row_semantic(row, "frontier")?;
    let arguments: Vec<(Option<i64>, Option<i64>)> =
        serde_json::from_str(&row.get::<_, String>("applied_arguments")?).map_err(|error| {
            super::super::StoreError::new(format!("supertype arguments: {error}"))
        })?;
    let arguments = arguments
        .into_iter()
        .enumerate()
        .map(|(position, pair)| {
            let identity = match pair {
                (Some(key), None) => codec::decode_semantic(key),
                (None, Some(shared)) => codec::decode_semantic(-shared),
                _ => panic!("one argument semantic coordinate"),
            };
            LoweredDeclaredTypeArgument::new(frontier, position as u32, identity)
        })
        .collect::<Vec<_>>();
    Ok(LoweredSupertypeProperty::from_source(
        typed_rows::decode_supertype_fields(
            row_semantic(row, "definition")?,
            row_semantic(row, "reference")?,
            frontier,
            row.get("kind")?,
            row.get("parent_ordinal")?,
        )?,
        host.semantic_language(),
    )
    .with_source_arguments(&arguments))
}
fn decode_property_gap(row: &Row<'_>) -> Result<LoweredDefinitionPropertyGap> {
    typed_rows::decode_definition_property_gap_fields(
        row_semantic(row, "definition")?,
        row.get("kind")?,
        row_semantic(row, "frontier")?,
        row_semantic(row, "reason")?,
        row.get("source_site")?,
    )
}
#[doc(hidden)]
pub fn decode_signature(row: &Row<'_>) -> Result<LoweredCallableSignatureProperty> {
    let body: String = super::super::stored_json_column(row, "body_json")?;
    typed_rows::decode_callable_signature_body(
        StageBodyDecoder,
        row_semantic(row, "definition")?,
        &body,
    )
}

pub(in crate::analyzer::store) const VISIT_TYPED_FRONTIER_PAGES_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_type_frontiers fact ON fact.slot_key IS request.value->>0 AND fact.slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

#[doc(hidden)]
pub fn visit_typed_frontier_pages(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypedFrontier>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::TypeFrontiers],
        selection,
        VISIT_TYPED_FRONTIER_PAGES_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_frontier,
        |_, _| {},
    )
}

#[doc(hidden)]
pub const VISIT_TYPE_TRANSFER_PAGES_FROM_SOURCES_SQL: &str = "SELECT fact.*,json(fact.completion) AS completion_json FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_type_transfers fact ON fact.source_slot_key IS request.value->>0 AND fact.source_slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_type_transfer_pages_from_sources(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeTransfer>>,
) -> Result<TypedFactReadOutcome> {
    visit_type_transfer_pages(
        selection,
        VISIT_TYPE_TRANSFER_PAGES_FROM_SOURCES_SQL,
        request,
        cancellation,
        visitor,
    )
}

pub(in crate::analyzer::store) fn visit_type_transfer_pages_to_targets(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeTransfer>>,
) -> Result<TypedFactReadOutcome> {
    visit_type_transfer_pages(
        selection,
        VISIT_TYPE_TRANSFER_PAGES_TO_TARGETS_SQL,
        request,
        cancellation,
        visitor,
    )
}

fn visit_type_transfer_pages(
    selection: &SelectedResolutionMountInventory<'_>,
    sql: &str,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeTransfer>>,
) -> Result<TypedFactReadOutcome> {
    let request = semantic_request_json(request);
    visit_stage_rows(
        &[StageFamily::TypeTransfers],
        selection,
        sql,
        &[&request],
        cancellation,
        visitor,
        decode_transfer,
        |row, evidence| evidence.include(row.rule().completion()),
    )
}

#[doc(hidden)]
pub const VISIT_TYPE_TRANSFER_PAGES_TO_TARGETS_SQL: &str = "SELECT fact.*,json(fact.completion) AS completion_json FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_type_transfers fact ON fact.target_slot_key IS request.value->>0 AND fact.target_slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) const VISIT_TYPE_PRODUCTION_PAGES_FOR_OUTPUTS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_type_productions fact ON fact.output_slot_key IS request.value->>0 AND fact.output_slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_type_production_pages_for_outputs(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeProduction>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::TypeProductions],
        selection,
        VISIT_TYPE_PRODUCTION_PAGES_FOR_OUTPUTS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_type_production,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_BINARY_OPERATION_PAGES_FOR_OUTPUTS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_binary_operations fact ON fact.output_slot_key IS request.value->>0 AND fact.output_slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_binary_operation_pages_for_outputs(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredBinaryOperation>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::BinaryOperations],
        selection,
        VISIT_BINARY_OPERATION_PAGES_FOR_OUTPUTS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_binary_operation,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_TYPE_COMPONENT_PAGES_FOR_CONTAINERS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_type_components fact ON fact.container_slot_key IS request.value->>0 AND fact.container_slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_type_component_pages_for_containers(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeComponent>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::TypeComponents],
        selection,
        VISIT_TYPE_COMPONENT_PAGES_FOR_CONTAINERS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_type_component,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_DECLARED_TYPE_ARGUMENT_PAGES_FOR_OWNERS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_declared_type_arguments fact ON fact.owner_slot_key IS request.value->>0 AND fact.owner_slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_declared_type_argument_pages_for_owners(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeclaredTypeArgument>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::DeclaredTypeArguments],
        selection,
        VISIT_DECLARED_TYPE_ARGUMENT_PAGES_FOR_OWNERS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_declared_type_argument,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_TYPE_ARGUMENT_PAGES_FOR_APPLICATIONS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_type_arguments fact ON fact.application_slot_key IS request.value->>0 AND fact.application_slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_type_argument_pages_for_applications(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypeArgument>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::TypeArguments],
        selection,
        VISIT_TYPE_ARGUMENT_PAGES_FOR_APPLICATIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_type_argument,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_GENERIC_TYPE_ALIAS_PARAMETER_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_generic_type_alias_parameters fact ON fact.alias_definition_key IS request.value->>0 AND fact.alias_definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_generic_type_alias_parameter_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredGenericTypeAliasParameter>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::GenericTypeAliasParameters],
        selection,
        VISIT_GENERIC_TYPE_ALIAS_PARAMETER_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_generic_type_alias_parameter,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_GENERIC_FORMAL_PAGES_FOR_OWNERS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_generic_formals fact ON fact.owner_definition_key IS request.value->>0 AND fact.owner_definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";
pub(in crate::analyzer::store) const VISIT_GENERIC_FORMAL_DEFAULT_PAGES_FOR_OWNERS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_generic_formal_defaults fact ON fact.owner_definition_key IS request.value->>0 AND fact.owner_definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(in crate::analyzer::store) fn visit_generic_formal_pages_for_owners(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredGenericFormal>>,
) -> Result<TypedFactReadOutcome> {
    selection.ensure_generic_formals_schema(selection.connection())?;
    visit_stage_rows(
        &[StageFamily::GenericFormals],
        selection,
        VISIT_GENERIC_FORMAL_PAGES_FOR_OWNERS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_generic_formal,
        |_, _| {},
    )
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(in crate::analyzer::store) fn visit_generic_formal_default_pages_for_owners(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredGenericFormalDefault>>,
) -> Result<TypedFactReadOutcome> {
    selection.ensure_generic_formal_defaults_schema(selection.connection())?;
    visit_stage_rows(
        &[StageFamily::GenericFormalDefaults],
        selection,
        VISIT_GENERIC_FORMAL_DEFAULT_PAGES_FOR_OWNERS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_generic_formal_default,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_UNDERLYING_TYPE_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_underlying_types fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_underlying_type_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredUnderlyingType>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::UnderlyingTypes],
        selection,
        VISIT_UNDERLYING_TYPE_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_underlying_type,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_INTRINSIC_SEED_PAGES_FOR_SLOTS_SQL: &str = "SELECT fact.*,json(fact.possible_values) AS possible_values_json,json(fact.completion) AS completion_json FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_intrinsic_seeds fact ON fact.slot_key IS request.value->>0 AND fact.slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_intrinsic_seed_pages_for_slots(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredIntrinsicSeed>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::IntrinsicSeeds],
        selection,
        VISIT_INTRINSIC_SEED_PAGES_FOR_SLOTS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_intrinsic,
        |row, evidence| evidence.include(row.frontier().completion()),
    )
}

pub(in crate::analyzer::store) const VISIT_BINDING_PROJECTION_PAGES_FOR_REFERENCES_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_binding_projections fact ON fact.reference_key IS request.value->>0 AND fact.reference_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_binding_projection_pages_for_references(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredBindingProjection>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::BindingProjections],
        selection,
        VISIT_BINDING_PROJECTION_PAGES_FOR_REFERENCES_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_projection,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_BINDING_PROJECTION_PAGES_FOR_OUTPUTS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_binding_projections fact ON fact.output_slot_key IS request.value->>0 AND fact.output_slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_binding_projection_pages_for_outputs(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredBindingProjection>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::BindingProjections],
        selection,
        VISIT_BINDING_PROJECTION_PAGES_FOR_OUTPUTS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_projection,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_DECLARATION_TYPE_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_declaration_types fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_declaration_type_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeclarationTypeProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::DeclarationTypes],
        selection,
        VISIT_DECLARATION_TYPE_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_declaration_type,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_DECLARATION_TYPE_PAGES_FOR_SLOTS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_declaration_types fact ON fact.slot_key IS request.value->>0 AND fact.slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_declaration_type_pages_for_slots(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeclarationTypeProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::DeclarationTypes],
        selection,
        VISIT_DECLARATION_TYPE_PAGES_FOR_SLOTS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_declaration_type,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_DECLARATION_VISIBILITY_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_declaration_visibilities fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_declaration_visibility_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeclarationVisibilityProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::DeclarationVisibilities],
        selection,
        VISIT_DECLARATION_VISIBILITY_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_visibility,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_MEMBER_SCOPE_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.*,coverage.coverage AS member_types_coverage,coverage.open_reason AS member_types_open_reason FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_member_scopes fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal LEFT JOIN temp.selected_resolution_stage_member_type_coverage coverage ON coverage.definition_key IS fact.definition_key AND coverage.definition_shared IS fact.definition_shared AND coverage.host_ordinal=fact.host_ordinal WHERE fact.scope_kind='type_body'";

pub(in crate::analyzer::store) fn visit_member_scope_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberScopeProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::MemberScopes],
        selection,
        VISIT_MEMBER_SCOPE_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_member_scope,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_MEMBER_OWNER_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_member_owners fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_member_owner_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberOwnerProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::MemberOwners],
        selection,
        VISIT_MEMBER_OWNER_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_member_owner,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_MEMBER_OWNER_PAGES_FOR_OWNERS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_member_owners fact ON fact.owner_definition_key IS request.value->>0 AND fact.owner_definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_member_owner_pages_for_owners(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberOwnerProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::MemberOwners],
        selection,
        VISIT_MEMBER_OWNER_PAGES_FOR_OWNERS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_member_owner,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_DEFERRED_MEMBER_OWNER_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.*,json(fact.body) AS body_json FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_deferred_member_owners fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_deferred_member_owner_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeferredMemberOwner>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::DeferredMemberOwners],
        selection,
        VISIT_DEFERRED_MEMBER_OWNER_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_deferred_owner,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_CONSTRUCTION_REQUIREMENT_PAGES_FOR_DEFINITIONS_SQL:
    &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_construction_requirements fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_construction_requirement_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<
        '_,
        SelectedTypedRow<LoweredConstructionRequirementProperty>,
    >,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::ConstructionRequirements],
        selection,
        VISIT_CONSTRUCTION_REQUIREMENT_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_construction_requirement,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_SUPERTYPE_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.*, (SELECT json_group_array(json_array(argument_slot_key,argument_slot_shared)) FROM (SELECT argument_slot_key,argument_slot_shared FROM temp.selected_resolution_stage_declared_type_arguments args WHERE args.host_ordinal=fact.host_ordinal AND args.owner_slot_key IS fact.frontier_key AND args.owner_slot_shared IS fact.frontier_shared ORDER BY ordinal)) AS applied_arguments FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_supertypes fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_supertype_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredSupertypeProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::Supertypes, StageFamily::DeclaredTypeArguments],
        selection,
        VISIT_SUPERTYPE_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        |row| decode_supertype(row, selection),
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_SUPERTYPE_PAGES_FOR_REFERENCES_SQL: &str = "SELECT fact.*, (SELECT json_group_array(json_array(argument_slot_key,argument_slot_shared)) FROM (SELECT argument_slot_key,argument_slot_shared FROM temp.selected_resolution_stage_declared_type_arguments args WHERE args.host_ordinal=fact.host_ordinal AND args.owner_slot_key IS fact.frontier_key AND args.owner_slot_shared IS fact.frontier_shared ORDER BY ordinal)) AS applied_arguments FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_supertypes fact ON fact.reference_key IS request.value->>0 AND fact.reference_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_supertype_pages_for_references(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredSupertypeProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::Supertypes, StageFamily::DeclaredTypeArguments],
        selection,
        VISIT_SUPERTYPE_PAGES_FOR_REFERENCES_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        |row| decode_supertype(row, selection),
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_SUPERTYPE_PAGES_FOR_FRONTIERS_SQL: &str = "SELECT fact.*, (SELECT json_group_array(json_array(argument_slot_key,argument_slot_shared)) FROM (SELECT argument_slot_key,argument_slot_shared FROM temp.selected_resolution_stage_declared_type_arguments args WHERE args.host_ordinal=fact.host_ordinal AND args.owner_slot_key IS fact.frontier_key AND args.owner_slot_shared IS fact.frontier_shared ORDER BY ordinal)) AS applied_arguments FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_supertypes fact ON fact.frontier_key IS request.value->>0 AND fact.frontier_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_supertype_pages_for_frontiers(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredSupertypeProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::Supertypes, StageFamily::DeclaredTypeArguments],
        selection,
        VISIT_SUPERTYPE_PAGES_FOR_FRONTIERS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        |row| decode_supertype(row, selection),
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const VISIT_DEFINITION_PROPERTY_GAP_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_definition_property_gaps fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_definition_property_gap_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDefinitionPropertyGap>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::DefinitionPropertyGaps],
        selection,
        VISIT_DEFINITION_PROPERTY_GAP_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_property_gap,
        |row, evidence| {
            evidence.include_reason(ResolutionIncompleteReason::UnsupportedSemantic(
                row.reason_semantic(),
            ))
        },
    )
}

pub(in crate::analyzer::store) const VISIT_DEFINITION_PROPERTY_GAP_PAGES_FOR_REASONS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_definition_property_gaps fact ON fact.reason_key IS request.value->>0 AND fact.reason_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

#[doc(hidden)]
pub fn visit_definition_property_gap_pages_for_reasons(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDefinitionPropertyGap>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::DefinitionPropertyGaps],
        selection,
        VISIT_DEFINITION_PROPERTY_GAP_PAGES_FOR_REASONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_property_gap,
        |row, evidence| {
            evidence.include_reason(ResolutionIncompleteReason::UnsupportedSemantic(
                row.reason_semantic(),
            ))
        },
    )
}

pub(in crate::analyzer::store) const VISIT_CALLABLE_SIGNATURE_PAGES_FOR_DEFINITIONS_SQL: &str = "SELECT fact.*,json(fact.body) AS body_json FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_callable_signatures fact ON fact.definition_key IS request.value->>0 AND fact.definition_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

pub(in crate::analyzer::store) fn visit_callable_signature_pages_for_definitions(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredCallableSignatureProperty>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::CallableSignatures],
        selection,
        VISIT_CALLABLE_SIGNATURE_PAGES_FOR_DEFINITIONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_signature,
        |row, evidence| evidence.include(row.completion()),
    )
}

// This predicate deliberately matches the existing partial expression index.
pub(in crate::analyzer::store) const OBSERVATION_REFERENCE_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_type_frontiers fact INDEXED BY selected_resolution_stage_observation_reference ON COALESCE(fact.identity_reference_key,-1)=COALESCE(request.value->>0,-1) AND COALESCE(fact.identity_reference_shared,-1)=COALESCE(request.value->>1,-1) JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal WHERE fact.identity_reference_node IS NOT NULL";
pub(in crate::analyzer::store) fn visit_type_identity_observation_pages_for_references(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredTypedFrontier>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::TypeFrontiers],
        selection,
        OBSERVATION_REFERENCE_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_frontier,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const INTRINSIC_IDENTITY_SQL: &str = "SELECT fact.*,json(fact.possible_values) AS possible_values_json,json(fact.completion) AS completion_json FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_intrinsic_seed_identities named ON named.identity_key IS request.value->>0 AND named.identity_shared IS request.value->>1 JOIN temp.selected_resolution_stage_intrinsic_seeds fact ON fact.host_ordinal=named.host_ordinal AND fact.slot_key IS named.slot_key AND fact.slot_shared IS named.slot_shared JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";
pub(in crate::analyzer::store) fn visit_intrinsic_seed_pages_for_type_identities(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredIntrinsicSeed>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[
            StageFamily::IntrinsicSeedIdentities,
            StageFamily::IntrinsicSeeds,
        ],
        selection,
        INTRINSIC_IDENTITY_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_intrinsic,
        |row, evidence| evidence.include(row.frontier().completion()),
    )
}

pub(in crate::analyzer::store) const INTRINSIC_TYPE_DESCRIPTORS_SQL: &str = "SELECT DISTINCT fact.host_ordinal,named.identity_key AS identity_key,named.identity_shared AS identity_shared,fact.kind,fact.spelling FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_intrinsic_seed_identities named ON named.identity_key IS request.value->>0 AND named.identity_shared IS request.value->>1 JOIN temp.selected_resolution_stage_intrinsic_seeds fact ON fact.host_ordinal=named.host_ordinal AND fact.slot_key IS named.slot_key AND fact.slot_shared IS named.slot_shared JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal ORDER BY fact.host_ordinal,named.identity_key,named.identity_shared,fact.kind,fact.spelling";

pub(in crate::analyzer::store) fn visit_intrinsic_type_descriptor_pages_for_type_identities(
    selection: &SelectedResolutionMountInventory<'_>,
    type_identities: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredIntrinsicTypeDescriptor>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[
            StageFamily::IntrinsicSeedIdentities,
            StageFamily::IntrinsicSeeds,
        ],
        selection,
        INTRINSIC_TYPE_DESCRIPTORS_SQL,
        &[&semantic_request_json(type_identities)],
        cancellation,
        visitor,
        decode_intrinsic_type_descriptor,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const MEMBER_SCOPE_HEAD_SQL: &str = "SELECT fact.*,coverage.coverage AS member_types_coverage,coverage.open_reason AS member_types_open_reason FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_member_scopes fact ON fact.scope_head_node=request.value JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal LEFT JOIN temp.selected_resolution_stage_member_type_coverage coverage ON coverage.definition_key IS fact.definition_key AND coverage.definition_shared IS fact.definition_shared AND coverage.host_ordinal=fact.host_ordinal WHERE fact.scope_kind='type_body'";
pub(in crate::analyzer::store) fn visit_member_scope_pages_for_heads(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, BindingNodeId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredMemberScopeProperty>>,
) -> Result<TypedFactReadOutcome> {
    let keys = serde_json::to_string(
        &request
            .as_slice()
            .iter()
            .copied()
            .map(codec::encode_node)
            .collect::<Vec<_>>(),
    )
    .expect("node request serializes");
    visit_stage_rows(
        &[StageFamily::MemberScopes],
        selection,
        MEMBER_SCOPE_HEAD_SQL,
        &[&keys],
        cancellation,
        visitor,
        decode_member_scope,
        |_, _| {},
    )
}

pub(in crate::analyzer::store) const DEFERRED_LOOKUP_SQL: &str = "SELECT fact.*,json(fact.body) AS body_json FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_deferred_member_owners fact ON fact.lookup_key IS request.value->>0 AND fact.lookup_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";
pub(in crate::analyzer::store) fn visit_deferred_member_owner_pages_for_lookup_names(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, DeferredMemberOwnerLookupName>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredDeferredMemberOwner>>,
) -> Result<TypedFactReadOutcome> {
    let keys = serde_json::to_string(
        &request
            .as_slice()
            .iter()
            .map(|key| semantic_pair(key.lookup()))
            .collect::<Vec<_>>(),
    )
    .expect("lookup request serializes");
    visit_stage_rows(
        &[StageFamily::DeferredMemberOwners],
        selection,
        DEFERRED_LOOKUP_SQL,
        &[&keys],
        cancellation,
        visitor,
        decode_deferred_owner,
        |_, _| {},
    )
}

#[doc(hidden)]
pub fn decode_call_obligation(row: &Row<'_>) -> Result<LoweredCallApplicabilityObligation> {
    let arguments: String = super::super::stored_json_column(row, "argument_slots_json")?;
    let type_arguments: String = super::super::stored_json_column(row, "type_argument_slots_json")?;
    let rules: String = super::super::stored_json_column(row, "eligible_rules_json")?;
    let completion: Option<String> = super::super::stored_json_column(row, "completion_json")?;
    let receiver_key: Option<i64> = row.get("receiver_slot_key")?;
    let receiver_shared: Option<i64> = row.get("receiver_slot_shared")?;
    let receiver = match (receiver_key, receiver_shared) {
        (None, None) => None,
        _ => Some(row_semantic(row, "receiver_slot")?),
    };
    let language_label: String = row.get("semantic_language")?;
    let language = brokk_bifrost_core::analyzer::Language::from_config_label(&language_label)
        .ok_or_else(|| {
            StoreError::corrupt(format!("unknown selected language {language_label:?}"))
        })?;
    typed_rows::decode_call_obligation_body(
        StageBodyDecoder,
        language,
        row_semantic(row, "callee_reference")?,
        row_semantic(row, "call")?,
        receiver,
        row_semantic(row, "result_slot")?,
        row.get("explicit_type_argument_count")?,
        row_semantic(row, "applicability_reason")?,
        &arguments,
        &type_arguments,
        &rules,
        completion.as_deref(),
    )
}

pub(in crate::analyzer::store) const VISIT_CALL_APPLICABILITY_PAGES_FOR_CALLEE_REFERENCES_SQL:
    &str = "SELECT fact.*,mount.semantic_language,json(fact.argument_slots) AS argument_slots_json,json(fact.type_argument_slots) AS type_argument_slots_json,json(fact.eligible_rules) AS eligible_rules_json,json(fact.completion) AS completion_json FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_call_obligations fact ON fact.callee_reference_key IS request.value->>0 AND fact.callee_reference_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=fact.host_ordinal";
pub(in crate::analyzer::store) fn visit_call_applicability_pages_for_callee_references(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredCallApplicabilityObligation>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::CallObligations],
        selection,
        VISIT_CALL_APPLICABILITY_PAGES_FOR_CALLEE_REFERENCES_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_call_obligation,
        |row, evidence| evidence.include(row.completion()),
    )
}

pub(in crate::analyzer::store) const VISIT_CALL_APPLICABILITY_PAGES_FOR_GAP_REASONS_SQL: &str = "SELECT fact.*,mount.semantic_language,json(fact.argument_slots) AS argument_slots_json,json(fact.type_argument_slots) AS type_argument_slots_json,json(fact.eligible_rules) AS eligible_rules_json,json(fact.completion) AS completion_json FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_call_obligations fact ON fact.applicability_reason_key IS request.value->>0 AND fact.applicability_reason_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=fact.host_ordinal";
pub(in crate::analyzer::store) fn visit_call_applicability_pages_for_gap_reasons(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedTypedRow<LoweredCallApplicabilityObligation>>,
) -> Result<TypedFactReadOutcome> {
    visit_stage_rows(
        &[StageFamily::CallObligations],
        selection,
        VISIT_CALL_APPLICABILITY_PAGES_FOR_GAP_REASONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
        decode_call_obligation,
        |row, evidence| evidence.include(row.completion()),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[path = "typed_tests.rs"]
#[doc(hidden)]
pub mod tests;

#[allow(clippy::too_many_arguments)]
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn read_stage_rows<T>(
    required: &[StageFamily],
    selection: &SelectedResolutionMountInventory<'_>,
    sql: &str,
    parameters: &[&dyn rusqlite::ToSql],
    cancellation: &CancellationToken,
    evidence: &mut PolledCompletionAccumulator<'_>,
    decode: impl Fn(&Row<'_>) -> Result<T>,
    include_evidence: impl Fn(&T, &mut PolledCompletionAccumulator<'_>),
) -> Result<Option<Vec<SelectedTypedRow<T>>>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    if selection.stage_read_is_empty(required)? {
        return Ok(Some(Vec::new()));
    }
    let read =
        with_resolution_read_progress_handler(selection.connection(), cancellation, |connection| {
            let mut statement = connection.prepare_cached(sql)?;
            let mut rows = statement.query(parameters)?;
            let mut answer = Vec::new();
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let decoded = decode(row)?;
                include_evidence(&decoded, evidence);
                answer.push(SelectedTypedRow::new(
                    BindingFragmentId::at_ordinal(row.get("host_ordinal")?),
                    decoded,
                ));
            }
            Ok(Some(answer))
        });
    match read {
        Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => Ok(None),
        other => other,
    }
}

fn decode_route(row: &Row<'_>) -> Result<LoweredQualifiedSeededRoute> {
    typed_rows::decode_qualified_route_parts(
        row_semantic(row, "reference")?,
        row.get("precedence_ordinal")?,
        row_semantic(row, "qualifier_slot")?,
        row_semantic(row, "lookup")?,
        row.get("namespace")?,
        row_semantic(row, "source_lookup")?,
        row_semantic(row, "projection_output_slot")?,
        row.get("projection_kind")?,
        row_semantic(row, "coarse_gap_reason")?,
        row.get::<_, i64>("open_member_surface")? != 0,
    )
}

fn visit_route_rows(
    selection: &SelectedResolutionMountInventory<'_>,
    sql: &str,
    parameters: &[&dyn rusqlite::ToSql],
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
) -> Result<TypedFactReadOutcome> {
    let mut evidence = PolledCompletionAccumulator::new(cancellation);
    let Some(routes) = read_stage_rows(
        &[StageFamily::QualifiedRoutes],
        selection,
        sql,
        parameters,
        cancellation,
        &mut evidence,
        decode_route,
        |route, evidence| {
            evidence.include_reason(ResolutionIncompleteReason::UnsupportedSemantic(
                route.coarse_gap_reason(),
            ))
        },
    )?
    else {
        return Ok(TypedFactReadOutcome::cancelled(
            evidence.finish_semantic().0,
        ));
    };
    // Only this keyed query's answer is retained. Batch authority lookups once
    // per bounded page, never once per row or once per admitted capsule.
    let mut answer = Vec::with_capacity(routes.len());
    for batch in routes.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
        let requests = batch
            .iter()
            .map(|route| {
                (
                    SelectedResolutionMountOrdinal::new(route.fragment().ordinal()),
                    route.row().reference(),
                )
            })
            .collect::<Vec<_>>();
        let Some(nodes) = super::lexical::reference_nodes(selection, &requests, cancellation)?
        else {
            return Ok(TypedFactReadOutcome::cancelled(
                evidence.finish_semantic().0,
            ));
        };
        assert_eq!(
            nodes.len(),
            batch.len(),
            "lexical authority answers every requested position"
        );
        for (route, node) in batch.iter().zip(nodes) {
            let node = node.ok_or_else(||StoreError::new(format!("stage qualified route has no selected lexical reference authority: host={:?}, reference={:?}",route.fragment(),route.row().reference())))?;
            answer.push(
                SelectedQualifiedRoute::new(route.fragment(), node, *route.row()).with_language(
                    selection
                        .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(
                            route.fragment().ordinal(),
                        ))?
                        .semantic_language(),
                ),
            );
        }
    }
    page_stage_answer(&answer, cancellation, visitor, evidence)
}

pub(in crate::analyzer::store) const VISIT_QUALIFIED_ROUTE_PAGES_FOR_REFERENCES_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_qualified_routes fact ON fact.reference_key IS request.value->>0 AND fact.reference_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";
pub(in crate::analyzer::store) fn visit_qualified_route_pages_for_references(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
) -> Result<TypedFactReadOutcome> {
    visit_route_rows(
        selection,
        VISIT_QUALIFIED_ROUTE_PAGES_FOR_REFERENCES_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
    )
}

pub(in crate::analyzer::store) const VISIT_QUALIFIED_ROUTE_PAGES_FOR_QUALIFIER_SLOTS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_qualified_routes fact ON fact.qualifier_slot_key IS request.value->>0 AND fact.qualifier_slot_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";
pub(in crate::analyzer::store) fn visit_qualified_route_pages_for_qualifier_slots(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
) -> Result<TypedFactReadOutcome> {
    visit_route_rows(
        selection,
        VISIT_QUALIFIED_ROUTE_PAGES_FOR_QUALIFIER_SLOTS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
    )
}

pub(in crate::analyzer::store) const VISIT_QUALIFIED_ROUTE_PAGES_FOR_GAP_REASONS_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_qualified_routes fact ON fact.coarse_gap_reason_key IS request.value->>0 AND fact.coarse_gap_reason_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";
pub(in crate::analyzer::store) fn visit_qualified_route_pages_for_gap_reasons(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
) -> Result<TypedFactReadOutcome> {
    visit_route_rows(
        selection,
        VISIT_QUALIFIED_ROUTE_PAGES_FOR_GAP_REASONS_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
    )
}

pub(in crate::analyzer::store) const QUALIFIED_SLOT_LOOKUP_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_qualified_routes fact ON fact.qualifier_slot_key IS request.value->>0 AND fact.qualifier_slot_shared IS request.value->>1 AND fact.lookup_key IS request.value->>2 AND fact.lookup_shared IS request.value->>3 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal UNION SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_qualified_routes fact ON fact.qualifier_slot_key IS request.value->>0 AND fact.qualifier_slot_shared IS request.value->>1 AND fact.source_lookup_key IS request.value->>2 AND fact.source_lookup_shared IS request.value->>3 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";
pub(in crate::analyzer::store) fn visit_qualified_route_pages_for_slot_lookups(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, QualifiedRouteSlotLookup>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
) -> Result<TypedFactReadOutcome> {
    let keys = request
        .as_slice()
        .iter()
        .map(|request| {
            let slot = semantic_pair(request.qualifier_slot());
            let lookup = semantic_pair(request.lookup());
            (slot.0, slot.1, lookup.0, lookup.1)
        })
        .collect::<Vec<_>>();
    let keys = serde_json::to_string(&keys).expect("compound request serializes");
    visit_route_rows(
        selection,
        QUALIFIED_SLOT_LOOKUP_SQL,
        &[&keys],
        cancellation,
        visitor,
    )
}

pub(in crate::analyzer::store) const QUALIFIED_ROUTE_INVENTORY_SQL: &str = "SELECT fact.* FROM temp.selected_resolution_scope_mounts scope JOIN temp.selected_resolution_stage_qualified_routes fact ON fact.host_ordinal=scope.mount_ordinal";
pub(in crate::analyzer::store) fn visit_qualified_route_inventory_pages(
    selection: &SelectedResolutionMountInventory<'_>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
) -> Result<TypedFactReadOutcome> {
    visit_route_rows(
        selection,
        QUALIFIED_ROUTE_INVENTORY_SQL,
        &[],
        cancellation,
        visitor,
    )
}

/// RP's ordinary relation answers the actual reverse ownership question. A
/// Parameter declaration role and slot cannot prove which signature owns it.
/// Admission uses the full selection; mutable read scope cannot hide an owner.
pub(in crate::analyzer::store) const CALLABLE_PARAMETER_CONFLICT_SQL: &str = "SELECT input.value->>0,input.value->>1,owner.signature_definition,input.value->>2,input.value->>3 FROM json_each(?1) input CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=input.value->>0 JOIN main.resolution_callable_parameter_owners owner ON owner.blob_id=mount.blob_id AND owner.parameter_definition=input.value->>1 WHERE NOT(mount.mount_ordinal IS input.value->>2 AND owner.signature_definition IS input.value->>3)";

#[doc(hidden)]
pub fn validate_callable_parameter_owners(
    connection: &Connection,
    fragment: &LoweredTypedFragment,
    cancellation: &CancellationToken,
) -> Result<bool> {
    // This is one borrowed fragment's parameter query, dropped on return.
    // An ordinary producer admits only content-local parameter definitions.
    let mut parameters = Vec::new();
    for signature in fragment.callable_signatures() {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        for parameter in signature.parameters() {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            if let Some(ordinal) = parameter.definition().ordinal() {
                parameters.push((
                    ordinal,
                    parameter
                        .definition()
                        .local_key()
                        .expect("mounted parameter has a local key"),
                    signature.definition().ordinal(),
                    signature.definition().local_key(),
                ));
            }
        }
    }
    let read = with_resolution_read_progress_handler(connection, cancellation, |connection| {
        for batch in parameters.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let batch =
                serde_json::to_string(batch).expect("parameter ownership request serializes");
            let mut statement = connection.prepare_cached(CALLABLE_PARAMETER_CONFLICT_SQL)?;
            let mut rows = statement.query([&batch])?;
            let mut conflicts = Vec::new();
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(false);
                }
                conflicts.push((
                    row.get::<_, u32>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, u32>(2)?,
                    row.get::<_, Option<u32>>(3)?,
                    row.get::<_, Option<u32>>(4)?,
                ));
            }
            if !conflicts.is_empty() {
                return Err(StoreError::new(format!(
                    "stage callable parameters conflict with selected ordinary signature ownership (parameter mount/key, ordinary owner key, proposed owner mount/key): {conflicts:?}"
                )));
            }
        }
        Ok(!cancellation.is_cancelled())
    });
    match read {
        Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => Ok(false),
        other => other,
    }
}

pub(in crate::analyzer::store) const QUALIFIED_LOOKUP_SQL: &str = "SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_qualified_routes fact ON fact.lookup_key IS request.value->>0 AND fact.lookup_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal UNION SELECT fact.* FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_qualified_routes fact ON fact.source_lookup_key IS request.value->>0 AND fact.source_lookup_shared IS request.value->>1 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";
#[doc(hidden)]
pub fn visit_qualified_route_pages_for_lookups(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedQualifiedRoute>,
) -> Result<TypedFactReadOutcome> {
    // fact.* includes producer and sequence, so UNION suppresses only the
    // same physical row reached through both aliases or different request keys.
    visit_route_rows(
        selection,
        QUALIFIED_LOOKUP_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        visitor,
    )
}

/// Incoming fragments already satisfy their constructor's within-fragment
/// dependencies. These keyed checks prevent appending duplicate or conflicting
/// authority from the ordinary fragment at the same host. Runtime cells from
/// another host or another identity domain never become local keys by masking.
/// A fragment may own multiple projection outputs for one reference. A later
/// fragment still cannot append a second owner of that ordinary reference:
/// the reference-wide conflict checks intentionally remain stricter than the
/// within-fragment (reference, output) keys.
pub(in crate::analyzer::store) const ORDINARY_TYPED_CONFLICTS_SQL: &str = r#"
SELECT 'frontier slot' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_type_frontiers new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_type_frontiers old ON old.blob_id=mount.blob_id AND old.slot=new.slot_key-?3 WHERE new.producer_id=?1 AND new.slot_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'transfer rule' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_type_transfers new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_type_transfers old INDEXED BY resolution_type_transfers_rule ON old.blob_id=mount.blob_id AND old.rule=new.rule_key-?3 WHERE new.producer_id=?1 AND new.rule_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'projection reference' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_binding_projections new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_binding_projections old ON old.blob_id=mount.blob_id AND old.reference=new.reference_key-?3 WHERE new.producer_id=?1 AND new.reference_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'route reference/precedence' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_qualified_routes new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_qualified_routes old ON old.blob_id=mount.blob_id AND old.reference=new.reference_key-?3 AND old.precedence_ordinal=new.precedence_ordinal WHERE new.producer_id=?1 AND new.reference_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'declaration type role' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_declaration_types new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_declaration_types old ON old.blob_id=mount.blob_id AND old.definition=new.definition_key-?3 AND old.role=new.role WHERE new.producer_id=?1 AND new.definition_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'declaration visibility' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_declaration_visibilities new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_declaration_visibility_properties old ON old.blob_id=mount.blob_id AND old.definition_semantic_key=new.definition_key-?3 WHERE new.producer_id=?1 AND new.definition_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'member scope definition' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_member_scopes new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_member_scope_properties old ON old.blob_id=mount.blob_id AND old.definition_semantic_key=new.definition_key-?3 AND old.scope_kind='type_body' AND new.scope_kind='type_body' WHERE new.producer_id=?1 AND new.definition_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'member scope head' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_member_scopes new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_member_scope_properties old ON old.blob_id=mount.blob_id AND old.scope_head_node_key=new.scope_head_node-?3 WHERE new.producer_id=?1 AND new.scope_head_node BETWEEN ?3 AND ?4
UNION ALL
SELECT 'member owner tuple' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_member_owners new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_member_owner_properties old ON old.blob_id=mount.blob_id AND old.definition_semantic_key=new.definition_key-?3 AND new.owner_definition_key=?3+old.owner_definition_semantic_key AND new.owner_scope_head_node=?3+old.owner_scope_head_node_key AND new.member_name=old.member_name AND new.member_kind=old.member_kind AND new.member_access=old.member_access AND new.qualifier_compatibility=old.qualifier_compatibility WHERE new.producer_id=?1 AND new.definition_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'deferred owner definition' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_deferred_member_owners new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_deferred_member_owners old ON old.blob_id=mount.blob_id AND old.definition=new.definition_key-?3 WHERE new.producer_id=?1 AND new.definition_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'construction tuple' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_construction_requirements new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_construction_requirements old ON old.blob_id=mount.blob_id AND old.definition=new.definition_key-?3 AND new.required_owner_definition_key=?3+old.required_owner_definition AND new.kind=old.kind WHERE new.producer_id=?1 AND new.definition_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'supertype tuple' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_supertypes new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_supertypes old ON old.blob_id=mount.blob_id AND old.definition=new.definition_key-?3 AND new.reference_key=?3+old.reference AND new.frontier_key=?3+old.frontier AND new.kind=old.kind AND new.parent_ordinal=old.parent_ordinal WHERE new.producer_id=?1 AND new.definition_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'property gap tuple' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_definition_property_gaps new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_definition_property_gaps old ON old.blob_id=mount.blob_id AND old.definition=new.definition_key-?3 AND new.reason_key=?3+old.reason AND new.frontier_key=?3+old.frontier WHERE new.producer_id=?1 AND new.definition_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'call identity' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_call_obligations new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_call_obligations old INDEXED BY resolution_call_obligations_call ON old.blob_id=mount.blob_id AND old.call=new.call_key-?3 WHERE new.producer_id=?1 AND new.call_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'callee reference' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_call_obligations new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_call_obligations old ON old.blob_id=mount.blob_id AND old.callee_reference=new.callee_reference_key-?3 WHERE new.producer_id=?1 AND new.callee_reference_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'callable definition' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_callable_signatures new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_callable_signatures old ON old.blob_id=mount.blob_id AND old.definition=new.definition_key-?3 WHERE new.producer_id=?1 AND new.definition_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'observed reference' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_type_frontiers new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_type_frontiers old ON old.blob_id=mount.blob_id AND old.identity_reference=new.identity_reference_key-?3 AND old.identity_reference IS NOT NULL WHERE new.producer_id=?1 AND new.identity_reference_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'route reason owner' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_qualified_routes new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_qualified_routes old ON old.blob_id=mount.blob_id AND old.coarse_gap_reason=new.coarse_gap_reason_key-?3 AND new.reference_key IS NOT ?3+old.reference WHERE new.producer_id=?1 AND new.coarse_gap_reason_key BETWEEN ?3 AND ?4
UNION ALL
SELECT 'property provenance owner' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_definition_property_gaps new CROSS JOIN temp.selected_resolution_mounts mount ON mount.mount_ordinal=?2 CROSS JOIN main.resolution_definition_property_gaps old INDEXED BY resolution_definition_property_gaps_provenance ON old.blob_id=mount.blob_id AND old.reason=new.reason_key-?3 AND old.site=new.source_site AND old.kind=new.kind AND new.definition_key IS NOT ?3+old.definition WHERE new.producer_id=?1 AND new.reason_key BETWEEN ?3 AND ?4
"#;

pub(in crate::analyzer::store) const STAGE_TYPED_CONFLICTS_SQL: &str = r#"
SELECT 'route reason owner' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_qualified_routes new CROSS JOIN temp.selected_resolution_stage_qualified_routes old ON old.host_ordinal=new.host_ordinal AND old.coarse_gap_reason_key IS new.coarse_gap_reason_key AND old.coarse_gap_reason_shared IS new.coarse_gap_reason_shared WHERE new.producer_id=?1 AND (new.reference_key IS NOT old.reference_key OR new.reference_shared IS NOT old.reference_shared)
UNION ALL
SELECT 'property provenance owner' AS invariant,new.sequence AS sequence FROM temp.selected_resolution_stage_definition_property_gaps new CROSS JOIN temp.selected_resolution_stage_definition_property_gaps old ON old.host_ordinal=new.host_ordinal AND old.reason_key IS new.reason_key AND old.reason_shared IS new.reason_shared WHERE new.producer_id=?1 AND new.source_site=old.source_site AND new.kind=old.kind AND (new.definition_key IS NOT old.definition_key OR new.definition_shared IS NOT old.definition_shared)
"#;

fn validate_inserted_typed_rows(
    connection: &Connection,
    producer: i64,
    host: SelectedResolutionMountOrdinal,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let base = codec::encode_semantic(SemanticId::local(host.get(), 0));
    let maximum = codec::encode_semantic(SemanticId::local(host.get(), u32::MAX));
    let read = with_resolution_read_progress_handler(connection, cancellation, |connection| {
        for (sql, parameters) in [
            (
                ORDINARY_TYPED_CONFLICTS_SQL,
                vec![producer, i64::from(host.get()), base, maximum],
            ),
            (STAGE_TYPED_CONFLICTS_SQL, vec![producer]),
        ] {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let mut statement = connection.prepare_cached(sql)?;
            let mut rows = statement.query(params_from_iter(parameters))?;
            let mut conflicts = Vec::new();
            while let Some(row) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(false);
                }
                conflicts.push((row.get::<_, String>(0)?, row.get::<_, i64>(1)?));
            }
            if !conflicts.is_empty() {
                return Err(StoreError::new(format!(
                    "new typed rows violate selected host {host:?} authority (invariant,producer-local sequence): {conflicts:?}"
                )));
            }
        }
        Ok(!cancellation.is_cancelled())
    });
    match read {
        Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => Ok(false),
        other => other,
    }
}

fn page_stage_answer<T>(
    answer: &[T],
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, T>,
    evidence: PolledCompletionAccumulator<'_>,
) -> Result<TypedFactReadOutcome> {
    let outcome = SelectedResolutionTypedSource::page_out(answer, cancellation, visitor)?;
    Ok(match outcome {
        PageOutcome::Exhausted => TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete)
            .with_inventory_evidence(TypedFactInventoryEvidence::Established(
                ResolutionCompletion::Complete,
            )),
        PageOutcome::Stopped => TypedFactReadOutcome::stopped(evidence.finish_semantic().0),
        PageOutcome::Cancelled => TypedFactReadOutcome::cancelled(evidence.finish_semantic().0),
    })
}

/// Gap tuples can repeat a reason across coverage families. The public raw
/// provenance key is (host,reason), so deduplicate only identical authority.
pub(in crate::analyzer::store) const GAP_REASON_PROVENANCE_SQL: &str = "SELECT DISTINCT fact.host_ordinal,fact.reason_key,fact.source_site,fact.origin FROM json_each(?1) request CROSS JOIN temp.selected_resolution_stage_gaps fact ON fact.reason_key=request.value->>0 AND request.value->>1 IS NULL JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=fact.host_ordinal";

#[doc(hidden)]
pub fn visit_gap_reason_provenance_pages_for_reasons(
    selection: &SelectedResolutionMountInventory<'_>,
    request: TypedFactRequest<'_, SemanticId>,
    cancellation: &CancellationToken,
    visitor: &mut TypedFactPageVisitor<'_, SelectedGapReasonProvenance>,
) -> Result<TypedFactReadOutcome> {
    let mut evidence = PolledCompletionAccumulator::new(cancellation);
    let Some(mut rows) = read_stage_rows(
        &[StageFamily::Gaps],
        selection,
        GAP_REASON_PROVENANCE_SQL,
        &[&semantic_request_json(request)],
        cancellation,
        &mut evidence,
        |row| {
            Ok((
                codec::decode_semantic(row.get("reason_key")?),
                ResolutionSiteId::try_from_index(row.get("source_site")?)
                    .expect("stage gap source site fits"),
                super::super::resolution_prepare::resolution_rows::gap_origin_from_code(
                    row.get("origin")?,
                )?,
            ))
        },
        |_, _| {},
    )?
    else {
        return Ok(TypedFactReadOutcome::cancelled(
            evidence.finish_semantic().0,
        ));
    };
    rows.sort_unstable_by_key(|row| (row.fragment(), row.row().0));
    if rows
        .windows(2)
        .any(|pair| pair[0].fragment() == pair[1].fragment() && pair[0].row().0 == pair[1].row().0)
    {
        return Err(StoreError::new(format!(
            "stage gap reasons have conflicting source provenance: {rows:?}"
        )));
    }
    let answer = rows
        .into_iter()
        .map(|row| {
            let &(reason, site, origin) = row.row();
            SelectedGapReasonProvenance::new(row.fragment(), reason, site, origin)
        })
        .collect::<Vec<_>>();
    page_stage_answer(&answer, cancellation, visitor, evidence)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[path = "typed_tests_go_support.rs"]
pub mod typed_tests_go_support;
