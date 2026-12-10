//! Guard proof for a terminal reaches relation in a relational assertion.

use super::{IrJoinKind, IrRelationId, IrRelationOp, RelationalPlanIr};
use brokk_bifrost_core::analyzer::structural::control_relation::{
    ControlExitPartition, ControlRelationKind,
};
use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryPlanSource, DEFAULT_LIMIT, QueryStep};
use brokk_bifrost_rql_api::structural::rows::CodeQueryRowScalarType;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct EndpointInput {
    pub(crate) binding: usize,
    pub(crate) field: String,
    pub(crate) same_file: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ControlReachesPlan {
    pub(crate) binding: usize,
    pub(crate) source: EndpointInput,
    pub(crate) target: Option<EndpointInput>,
}

impl ControlReachesPlan {
    /// Only this shape has one observable consuming chain and publishes
    /// ordinary control-relation fields. Demand never consumes a group predicate.
    pub(crate) fn admit(ir: &RelationalPlanIr, queries: &[CodeQuery]) -> Option<Self> {
        if ir.limits
            != super::IrLimits::from(crate::definition::RelationalAssertionLimits::default())
        {
            return None;
        }
        let sources: Vec<_> = ir
            .relations
            .iter()
            .filter_map(|relation| match &relation.op {
                IrRelationOp::Source { binding, .. } => Some((binding.as_str(), relation.id)),
                _ => None,
            })
            .collect();
        if sources.len() != queries.len() {
            return None;
        }
        let by_name: BTreeMap<_, _> = sources
            .iter()
            .enumerate()
            .map(|(index, &(name, id))| (name, (index, id)))
            .collect();
        if by_name.len() != sources.len() {
            return None;
        }

        // All other bindings have been observed when the candidate executes.
        // Preserve authored binding execution order even when eligibility fails.
        let binding = queries.len().checked_sub(1)?;
        let (name, reach) = sources[binding];
        if !terminal_reaches(&queries[binding]) {
            return None;
        }
        let descriptor = ir.relation(reach)?;
        if !super::eval::referenced_columns(ir)
            .iter()
            .filter(|c| c.qualifier == name)
            .all(|c| {
                descriptor.schema.field(c).is_some()
                    && matches!(
                        c.name.as_str(),
                        "id" | "procedure_id"
                            | "language"
                            | "relation"
                            | "certainty"
                            | "exit_partition"
                            | "source_id"
                            | "target_id"
                            | "source_boundary"
                            | "target_boundary"
                            | "controlling_edge_id"
                            | "completeness"
                            | "generation"
                    )
            })
        {
            return None;
        }

        let mut chain = None;
        let mut grouped = false;
        let mut introduced = BTreeSet::new();
        let mut source = None;
        let mut target = None;
        let is_source = |id: IrRelationId| ir.source_binding(id).is_some();
        for relation in &ir.relations {
            match &relation.op {
                IrRelationOp::Source { .. } => {}
                IrRelationOp::Join {
                    left,
                    right,
                    kind: IrJoinKind::Inner,
                    on,
                } if !grouped && is_source(*right) => {
                    match chain {
                        Some(previous) if previous == *left => {}
                        None if is_source(*left) => {
                            introduced.insert(*left);
                        }
                        _ => return None,
                    }
                    if !introduced.insert(*right) {
                        return None;
                    }
                    for key in on {
                        let (endpoint, sibling) = if key.left.qualifier == name {
                            (&key.left, &key.right)
                        } else if key.right.qualifier == name {
                            (&key.right, &key.left)
                        } else {
                            continue;
                        };
                        let slot = match endpoint.name.as_str() {
                            "source_id" => &mut source,
                            "target_id" => &mut target,
                            _ => continue,
                        };
                        let (sibling_index, sibling_id) =
                            *by_name.get(sibling.qualifier.as_str())?;
                        let left_schema = &ir.relation(*left)?.schema;
                        let right_schema = &ir.relation(*right)?.schema;
                        let fields = [
                            left_schema.field(&key.left)?,
                            right_schema.field(&key.right)?,
                        ];
                        if sibling_index >= binding
                            || !introduced.contains(&sibling_id)
                            || !fields
                                .iter()
                                .all(|field| field.scalar_type == CodeQueryRowScalarType::StableId)
                        {
                            continue;
                        }
                        // Match the relational comparator even when the id
                        // already encodes a path and equality is global.
                        let same_file = fields.iter().all(|field| field.row_file_scoped);
                        // A single mandatory equality is a sufficient guard
                        // on this axis. Additional equalities still execute.
                        slot.get_or_insert_with(|| EndpointInput {
                            binding: sibling_index,
                            field: sibling.name.clone(),
                            same_file,
                        });
                    }
                    chain = Some(relation.id);
                }
                IrRelationOp::Group { input, .. } if Some(*input) == chain => grouped = true,
                // Count unused non-source nodes as observers too.
                _ => return None,
            }
        }
        if !grouped
            || !introduced.contains(&reach)
            || ir.assertions.iter().any(|assertion| {
                !matches!(ir.relation(assertion.relation).map(|relation| &relation.op),
                    Some(IrRelationOp::Group { input, .. }) if Some(*input) == chain)
            })
        {
            return None;
        }
        Some(Self {
            binding,
            source: source?,
            target,
        })
    }
}

fn terminal_reaches(query: &CodeQuery) -> bool {
    if query.limit != DEFAULT_LIMIT {
        return false;
    }
    let [prefix @ .., QueryStep::ControlRelations(filter)] = query.plan.steps.as_slice() else {
        return false;
    };
    if filter.relations.as_slice() != [ControlRelationKind::Reaches]
        || !(filter.exit_partitions.is_empty()
            || filter
                .exit_partitions
                .contains(&ControlExitPartition::DERIVED_TODAY))
    {
        return false;
    }
    let mut pending = vec![(&query.plan.source, prefix)];
    while let Some((source, steps)) = pending.pop() {
        if steps
            .iter()
            .any(|step| matches!(step, QueryStep::ControlRelations(_)))
            || matches!(source, CodeQueryPlanSource::CallReachability(_))
        {
            return false;
        }
        pending.extend(
            source
                .child_plans()
                .into_iter()
                .map(|plan| (&plan.source, plan.steps.as_slice())),
        );
    }
    true
}
