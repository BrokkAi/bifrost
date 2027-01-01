//! Lowering the authored plan into the internal IR.
//!
//! The authored model is a flat record set: named query bindings, a join list,
//! group records, and assertions. The IR is a dependency
//! graph. Lowering is where that translation happens once, so neither the
//! validator nor the evaluator has to re-derive "which rows does this group
//! actually see".
//!
//! Lowering only builds structure and resolves row domains. Typing is the
//! validator's job, so a lowered plan is well-formed but not yet known to be
//! type-correct.

use std::collections::{HashMap, HashSet};

use crate::definition::{
    DeclarationSelectionReference, PolicySelector, RelationalAssertionPlan, RowAggregate,
    RowAggregateOp, RowBinding, RowBindingSource, RowFieldRef, RowJoin, RowJoinKind, RowPredicate,
    RowPredicateOp, RowPredicateOperand,
};

use super::ir::{
    FileKeyProof, FileKeyProofs, IrAggregate, IrAggregateOp, IrAssertion, IrColumn, IrCompareOp,
    IrEquiKey, IrJoinKind, IrLimits, IrOperand, IrOrderedSequence, IrOrderedSequencePair,
    IrPredicate, IrRelation, IrRelationId, IrRelationOp, IrSchema, OwnFileIdentity,
    RelationalPlanIr, group_schema, join_schema, query_schema,
};
use super::validate::RelationalAssertionPlanError;

use brokk_bifrost_rql_api::query::partition::PlanPartitioning;
use brokk_bifrost_rql_api::query::{
    CodeQuery, CodeQueryPlan, CodeQueryPlanSource, CodeQueryResultDetail, DomainKind,
    QueryRowLiteral, QueryRowPredicate, QueryRowPredicateOp, QueryRowPredicateOperand, QueryStep,
    QueryValueKind, SetOperator,
};
use brokk_bifrost_rql_api::structural::rows::{CodeQueryIdentityScope, CodeQueryRowField};

/// One name the plan can still address, and the relation it currently stands
/// for.
///
struct RelationSlot {
    name: String,
    id: IrRelationId,
    /// The input domain of the binding's rows; `None` for heterogeneous
    /// cross-domain rows, which carry their own discriminated identities.
    domain: Option<DomainKind>,
}

fn lower_bindings(
    bindings: &[RowBinding],
) -> Result<(Vec<IrRelation>, Vec<RelationSlot>), RelationalAssertionPlanError> {
    let mut relations: Vec<IrRelation> = Vec::new();
    let mut slots: Vec<RelationSlot> = Vec::new();

    for binding in bindings {
        let name = binding.name.as_str().to_string();
        if slots.iter().any(|slot| slot.name == name) {
            return Err(RelationalAssertionPlanError::DuplicateBinding { name });
        }
        let id = IrRelationId(relations.len());
        let (op, schema, domain) = match &binding.source {
            RowBindingSource::Query(
                PolicySelector::Inline { query, .. }
                | PolicySelector::DeclarationSelection(DeclarationSelectionReference {
                    shape: query,
                    ..
                }),
            ) => {
                let (kind, fields) = query.validate_relational_row_fields().map_err(|error| {
                    RelationalAssertionPlanError::InvalidQuery {
                        binding: name.clone(),
                        message: error.to_string(),
                    }
                })?;
                let mut schema = query_schema(&name, &fields);
                schema.source_file_keys = source_file_key_proofs(query, &schema);
                let undecided_selections = undecided_selections(&name, query, &fields)?;
                (
                    IrRelationOp::Source {
                        binding: binding.name.clone(),
                        schema: schema.clone(),
                        undecided_selections,
                    },
                    schema,
                    kind.domain_kind(),
                )
            }
            RowBindingSource::Query(PolicySelector::File { .. }) => {
                return Err(RelationalAssertionPlanError::DeferredSelectorDomain { binding: name });
            }
        };
        relations.push(IrRelation {
            id,
            name: name.clone(),
            op,
            schema,
        });
        slots.push(RelationSlot { name, id, domain });
    }

    if bindings.is_empty() {
        return Err(RelationalAssertionPlanError::EmptyPlan);
    }

    Ok((relations, slots))
}

/// The `(field, label)` pairs where a `filter` over the binding's whole row
/// set names, with `eq` or `in`, a label that is undecided in that field's
/// domain. Each field is given under every name the binding's terminal rows
/// carry it, after projections; `fields` is that visible terminal schema.
/// Sorted.
///
/// The field and its domain are read from the schema at the filter's own step,
/// so a projection before the filter is accounted for. A filter inside a union
/// branch or another nested query that names an undecided label is rejected:
/// its selection would apply only to some of the binding's rows, and a row
/// cannot tell which branch produced it. A projection after the filter that
/// drops the selected field is rejected too, since the selected undecided row
/// could no longer be told from a decided one. For a union, a terminal column
/// must carry the selected field on every branch that supplies rows.
fn undecided_selections(
    binding: &str,
    query: &CodeQuery,
    fields: &[(String, CodeQueryRowField)],
) -> Result<Vec<(String, String)>, RelationalAssertionPlanError> {
    let invalid = |message: String| RelationalAssertionPlanError::InvalidQuery {
        binding: binding.to_owned(),
        message,
    };
    let mut selections = Vec::new();
    for (index, step) in query.plan.steps.iter().enumerate() {
        let QueryStep::Filter(predicates) = step else {
            continue;
        };
        let prefix = validated_prefix_fields(query, &query.plan, &query.plan.steps[..index]);
        let labels = undecided_labels(&prefix, predicates);
        if labels.is_empty() {
            continue;
        }

        let suffix = &query.plan.steps[index + 1..];
        let mut branches = Vec::new();
        contributing_branch_fields(
            query,
            &query.plan,
            &query.plan.steps[..index],
            &mut Vec::new(),
            &mut branches,
        );
        let keeps_row_kind = only_filters_and_projections(suffix);
        let terminals = branches
            .iter()
            .map(|branch| {
                if keeps_row_kind {
                    project_row_fields(&branch.fields, suffix)
                } else {
                    // A change of row kind cannot follow a projected or
                    // heterogeneous union. The terminal schema is shared.
                    fields.to_vec()
                }
            })
            .collect::<Vec<_>>();
        for (alias, first_field, label) in labels {
            let mut visible = fields.iter().map(|(name, _)| name).collect::<Vec<_>>();
            for (branch, terminal) in branches.iter().zip(&terminals) {
                let (_, selected) = branch
                    .fields
                    .iter()
                    .find(|(name, _)| name == alias)
                    .expect("a validated filter field is present in each contributing branch");
                // Row evaluation can only recognize the label by terminal
                // column name, so every branch must support the same name.
                visible.retain(|name| {
                    terminal.iter().any(|(terminal_name, field)| {
                        *name == terminal_name && field.name == selected.name
                    })
                });
                if visible.is_empty() {
                    let field = selected.name;
                    if branches.len() == 1 {
                        return Err(invalid(format!(
                            "the filter selects the undecided label `{label}` of `{field}`, but \
                             a projection removes `{field}` from the rows, so a selected undecided \
                             row could not be told from a decided one; keep `{field}` in the projection"
                        )));
                    }
                    return Err(invalid(format!(
                        "the filter selects the undecided label `{label}` of `{alias}`, but the \
                         projection leaves no common column carrying that field through set \
                         branch {:?} (`{alias}` reads `{field}` there and `{}` in branch \
                         {:?}); keep `{alias}` or a copy of its selected field from every \
                         branch under one common name",
                        branch.path, first_field.name, branches[0].path
                    )));
                }
            }
            selections.extend(
                visible
                    .into_iter()
                    .map(|name| (name.clone(), label.to_owned())),
            );
        }
    }
    let mut nested = query.plan.source.child_plans();
    while let Some(plan) = nested.pop() {
        for (index, step) in plan.steps.iter().enumerate() {
            let QueryStep::Filter(predicates) = step else {
                continue;
            };
            let prefix = validated_prefix_fields(query, plan, &plan.steps[..index]);
            if let Some((_, field, label)) = undecided_labels(&prefix, predicates).first() {
                return Err(invalid(format!(
                    "a filter inside a nested query selects the undecided label `{label}` of \
                     `{}`, which would make only that branch's rows possible findings; select \
                     undecided labels in a filter over the binding's whole row set",
                    field.name
                )));
            }
        }
        nested.extend(plan.source.child_plans());
    }
    selections.sort();
    selections.dedup();
    Ok(selections)
}

type RowFields = Vec<(String, CodeQueryRowField)>;

/// The only joins for which an owner-attributed producer gap can be carried
/// through to a group. This is an evaluation-only proof, not an authored IR
/// property: it is made again from the prepared queries.
#[derive(Debug, Clone)]
pub(crate) struct OwnerJoinProof {
    pub join: IrRelationId,
    pub group: IrRelationId,
    pub left_owner: IrColumn,
    pub right_owner: IrColumn,
}

/// Certify the two branch-owner shapes whose missing rows cannot cross owners.
/// Field origins are checked against every contributing query branch, so a
/// projection alias or a set operation cannot impersonate an owner or pair id.
pub(crate) fn prove_owner_join<'a>(
    plan: &RelationalPlanIr,
    queries: impl IntoIterator<Item = (&'a str, &'a CodeQuery)>,
) -> Option<OwnerJoinProof> {
    let queries = queries.into_iter().collect::<HashMap<_, _>>();
    if plan.relations.len() != 4 {
        return None;
    }
    let left = &plan.relations[0];
    let right = &plan.relations[1];
    let (IrRelationOp::Source { binding: lb, .. }, IrRelationOp::Source { binding: rb, .. }) =
        (&left.op, &right.op)
    else {
        return None;
    };
    let lq = *queries.get(lb.as_str())?;
    let rq = *queries.get(rb.as_str())?;
    let join = &plan.relations[2];
    let IrRelationOp::Join {
        left: l,
        right: r,
        kind: IrJoinKind::Left,
        on,
    } = &join.op
    else {
        return None;
    };
    if *l != left.id || *r != right.id {
        return None;
    }
    let group = &plan.relations[3];
    let IrRelationOp::Group {
        input,
        by,
        aggregates,
    } = &group.op
    else {
        return None;
    };
    if *input != join.id
        || by.len() != 1
        || aggregates
            .iter()
            .any(|a| !matches!(a.op, IrAggregateOp::Count | IrAggregateOp::CountDistinct))
    {
        return None;
    }
    if plan
        .assertions
        .iter()
        .any(|assertion| assertion.relation != group.id)
    {
        return None;
    }
    let origin = |query: &CodeQuery, col: &IrColumn, kind, native: &str| {
        if query.validate_row_kinds().ok().as_deref() != Some(&[kind]) {
            return false;
        }
        let mut branches = Vec::new();
        contributing_branch_fields(
            query,
            &query.plan,
            &query.plan.steps,
            &mut Vec::new(),
            &mut branches,
        );
        !branches.is_empty()
            && branches.iter().all(|branch| {
                branch
                    .fields
                    .iter()
                    .any(|(name, field)| name == &col.name && field.name == native)
            })
    };
    let pair = |key: &IrEquiKey, lkind, lname, rname| {
        key.left.qualifier == lb.as_str()
            && key.right.qualifier == rb.as_str()
            && origin(lq, &key.left, lkind, lname)
            && origin(rq, &key.right, QueryValueKind::BranchRelation, rname)
    };
    let group_is =
        |kind, native| by[0].qualifier == lb.as_str() && origin(lq, &by[0], kind, native);
    if on.len() == 1
        && pair(
            &on[0],
            QueryValueKind::StructuralMatch,
            "ast_id",
            "owner_id",
        )
        && group_is(QueryValueKind::StructuralMatch, "ast_id")
    {
        return Some(OwnerJoinProof {
            join: join.id,
            group: group.id,
            left_owner: on[0].left.clone(),
            right_owner: on[0].right.clone(),
        });
    }
    if on.len() == 2 && group_is(QueryValueKind::BranchRelation, "id") {
        let owner = on
            .iter()
            .find(|key| pair(key, QueryValueKind::BranchRelation, "owner_id", "owner_id"))?;
        if on.iter().any(|key| {
            pair(
                key,
                QueryValueKind::BranchRelation,
                "earlier_ordinal",
                "earlier_ordinal",
            )
        }) {
            return Some(OwnerJoinProof {
                join: join.id,
                group: group.id,
                left_owner: owner.left.clone(),
                right_owner: owner.right.clone(),
            });
        }
    }
    None
}

/// Prove the prepared binding inventory, including sources that no assertion
/// reaches. Preparation can append a projection that demands nonlocal values.
pub(crate) fn relational_file_partitioning_is_proved<'a>(
    plan: &RelationalPlanIr,
    queries: impl IntoIterator<Item = (&'a str, &'a CodeQuery)>,
) -> bool {
    let queries = queries.into_iter().collect::<HashMap<_, _>>();
    if plan.relations.iter().any(|relation| {
        if let IrRelationOp::Source { binding, .. } = &relation.op {
            queries
                .get(binding.as_str())
                .is_none_or(|query| !PlanPartitioning::is_strictly_value_local_binding(&query.plan))
        } else {
            false
        }
    }) {
        return false;
    }
    plan.has_file_isolating_keys(|binding, schema| {
        source_file_key_proofs(queries[binding.as_str()], schema)
    })
}

pub(crate) fn prove_prepared_relational_source_keys<'a>(
    plan: &mut RelationalPlanIr,
    queries: impl IntoIterator<Item = (&'a str, &'a CodeQuery)>,
) {
    let queries = queries.into_iter().collect::<HashMap<_, _>>();
    for relation in &mut plan.relations {
        if let IrRelationOp::Source {
            binding, schema, ..
        } = &mut relation.op
        {
            schema.source_file_keys = source_file_key_proofs(queries[binding.as_str()], schema);
            relation
                .schema
                .source_file_keys
                .clone_from(&schema.source_file_keys);
        }
    }
}

fn source_file_key_proofs(query: &CodeQuery, schema: &IrSchema) -> FileKeyProofs {
    let Ok(kinds) = query.validate_row_kinds() else {
        return FileKeyProofs::new();
    };
    let mut branches = Vec::new();
    contributing_branch_fields(
        query,
        &query.plan,
        &query.plan.steps,
        &mut Vec::new(),
        &mut branches,
    );
    schema
        .fields()
        .iter()
        .filter_map(|field| {
            let mut identity = match (field.identity_scope, kinds.as_slice()) {
                (CodeQueryIdentityScope::RowFile, _) if field.row_file_scoped => {
                    OwnFileIdentity::RowFile
                }
                (CodeQueryIdentityScope::RowFilePathScoped, [kind]) if !field.row_file_scoped => {
                    OwnFileIdentity::PathScoped(*kind)
                }
                _ => return None,
            };
            // Set schemas can retain the identity scope of their first branch.
            // Inspect the actual origin of the column on every emitting branch.
            let mut non_null = true;
            let mut program_point_wire_id = !branches.is_empty();
            for branch in &branches {
                let (_, origin) = branch
                    .fields
                    .iter()
                    .find(|(name, _)| name == &field.column.name)?;
                if origin.identity_scope != field.identity_scope {
                    return None;
                }
                program_point_wire_id &= origin.program_point_wire_id;
                let full_structural_id = kinds == [QueryValueKind::StructuralMatch]
                    && query.result_detail == CodeQueryResultDetail::Full
                    && origin.name == "id";
                non_null &= !origin.nullable || full_structural_id;
            }
            if program_point_wire_id {
                identity = OwnFileIdentity::ProgramPointWireId;
            }
            Some((field.column.clone(), FileKeyProof { identity, non_null }))
        })
        .collect()
}

struct BranchFields {
    path: Vec<usize>,
    fields: RowFields,
}

fn only_filters_and_projections(steps: &[QueryStep]) -> bool {
    steps
        .iter()
        .all(|step| matches!(step, QueryStep::Filter(_) | QueryStep::Project(_)))
}

fn project_row_fields(fields: &[(String, CodeQueryRowField)], steps: &[QueryStep]) -> RowFields {
    let mut fields = fields.to_vec();
    for step in steps {
        if let QueryStep::Project(columns) = step {
            fields = columns
                .iter()
                .map(|column| {
                    let (_, field) = fields
                        .iter()
                        .find(|(name, _)| *name == column.source)
                        .expect("a validated projection source exists in each contributing branch");
                    (column.name.clone(), *field)
                })
                .collect();
        }
    }
    fields
}

/// Only filters and projections can propagate branch-local column origins.
/// At an intersection or difference, the first branch supplies the column
/// values. Other branches constrain membership of its rows.
fn contributing_branch_fields(
    query: &CodeQuery,
    plan: &CodeQueryPlan,
    steps: &[QueryStep],
    path: &mut Vec<usize>,
    output: &mut Vec<BranchFields>,
) {
    if let CodeQueryPlanSource::Set { op, branches } = &plan.source
        && only_filters_and_projections(steps)
    {
        let start = output.len();
        let contributors = if *op == SetOperator::Union {
            branches.as_slice()
        } else {
            &branches[..1]
        };
        for (index, branch) in contributors.iter().enumerate() {
            path.push(index);
            contributing_branch_fields(query, branch, &branch.steps, path, output);
            path.pop();
        }
        for branch in &mut output[start..] {
            branch.fields = project_row_fields(&branch.fields, steps);
        }
    } else {
        output.push(BranchFields {
            path: path.clone(),
            fields: validated_prefix_fields(query, plan, steps),
        });
    }
}

fn validated_prefix_fields(
    query: &CodeQuery,
    plan: &CodeQueryPlan,
    steps: &[QueryStep],
) -> RowFields {
    let prefix = CodeQuery {
        plan: CodeQueryPlan {
            source: plan.source.clone(),
            steps: steps.to_vec(),
        },
        ..*query
    };
    prefix
        .validate_available_row_fields()
        .expect("a prefix of a validated query forms a validated query")
        .1
}

/// The alias, native field and undecided label that each `eq` or `in` filter
/// names in the schema of the rows reaching it.
fn undecided_labels<'a>(
    schema: &[(String, CodeQueryRowField)],
    predicates: &'a [QueryRowPredicate],
) -> Vec<(&'a str, CodeQueryRowField, &'a str)> {
    let mut labels = Vec::new();
    for predicate in predicates {
        let literals = match (predicate.op, &predicate.operand) {
            (QueryRowPredicateOp::Eq, QueryRowPredicateOperand::Literal(literal)) => {
                std::slice::from_ref(literal)
            }
            (QueryRowPredicateOp::In, QueryRowPredicateOperand::Set(literals)) => {
                literals.as_slice()
            }
            _ => continue,
        };
        let Some((_, field)) = schema.iter().find(|(name, _)| *name == predicate.field) else {
            continue;
        };
        for literal in literals {
            if let QueryRowLiteral::ConstrainedEnum(label) = literal
                && field
                    .value_domain
                    .is_some_and(|domain| domain.is_undecided(label))
            {
                labels.push((predicate.field.as_str(), *field, label.as_str()));
            }
        }
    }
    labels
}

fn lower_joins(
    relations: &mut Vec<IrRelation>,
    slots: &[RelationSlot],
    joins: &[RowJoin],
) -> Result<(IrRelationId, IrSchema), RelationalAssertionPlanError> {
    let mut chain = slots[0].id;
    let mut chain_schema = relations[chain.index()].schema.clone();
    // The single-input domains already joined into the chain.
    let mut chain_domains = slots[0].domain.into_iter().collect::<Vec<_>>();

    for join in joins {
        let left = join.left.as_str();
        let right = join.right.as_str();
        if !schema_binds(&chain_schema, left) {
            return Err(RelationalAssertionPlanError::DisconnectedBinding {
                binding: left.to_string(),
            });
        }
        if schema_binds(&chain_schema, right) {
            return Err(RelationalAssertionPlanError::RepeatedJoinBinding {
                binding: right.to_string(),
            });
        }
        let Some((right_id, right_domain)) = slots
            .iter()
            .find(|slot| slot.name == right)
            .map(|slot| (slot.id, slot.domain))
        else {
            return Err(RelationalAssertionPlanError::UnknownBinding {
                name: right.to_string(),
            });
        };
        if let Some(right_domain) = right_domain {
            if chain_domains.iter().any(|domain| *domain != right_domain) {
                return Err(RelationalAssertionPlanError::CrossDomainJoin {
                    left: left.to_string(),
                    right: right.to_string(),
                });
            }
            if !chain_domains.contains(&right_domain) {
                chain_domains.push(right_domain);
            }
        }
        let kind = match join.kind {
            RowJoinKind::Inner => IrJoinKind::Inner,
            RowJoinKind::Left => IrJoinKind::Left,
            RowJoinKind::Semi => IrJoinKind::Semi,
            RowJoinKind::Anti => IrJoinKind::Anti,
        };
        let on = join
            .on
            .iter()
            .map(|condition| IrEquiKey {
                left: IrColumn::new(left, condition.left_field.clone()),
                right: IrColumn::new(right, condition.right_field.clone()),
            })
            .collect::<Vec<_>>();
        chain_schema = join_schema(&chain_schema, &relations[right_id.index()].schema, kind);
        let id = IrRelationId(relations.len());
        relations.push(IrRelation {
            id,
            name: format!("{left}-{}-{right}", kind.label()),
            op: IrRelationOp::Join {
                left: chain,
                right: right_id,
                kind,
                on,
            },
            schema: chain_schema.clone(),
        });
        chain = id;
    }

    Ok((chain, chain_schema))
}

/// Lower one authored relational plan into its IR.
///
/// The lowering is total over well-formed authored plans: every authored
/// binding becomes a source relation, the authored join list becomes one
/// left-deep join chain seeded by the first remaining relation, and every
/// authored group becomes one group relation over that chain.
pub fn lower_relational_assertion_plan(
    plan: &RelationalAssertionPlan,
) -> Result<RelationalPlanIr, RelationalAssertionPlanError> {
    let (mut relations, slots) = lower_bindings(&plan.bindings)?;

    let (chain, chain_schema) = lower_joins(&mut relations, &slots, &plan.joins)?;

    let mut group_relations: Vec<(String, IrRelationId)> = Vec::new();
    for group in &plan.groups {
        let name = group.name.as_str().to_string();
        if group_relations.iter().any(|(bound, _)| bound == &name) {
            return Err(RelationalAssertionPlanError::DuplicateGroup { name });
        }
        if group.by.is_empty() {
            return Err(RelationalAssertionPlanError::EmptyGroupKey { group: name });
        }
        let mut by = Vec::with_capacity(group.by.len());
        for field in &group.by {
            by.push(lower_field(&chain_schema, field)?);
        }
        let mut aggregate_names = HashSet::new();
        let mut aggregates = Vec::with_capacity(group.aggregates.len());
        for aggregate in &group.aggregates {
            if !aggregate_names.insert(aggregate.name.as_str()) {
                return Err(RelationalAssertionPlanError::DuplicateAggregate {
                    group: name.clone(),
                    name: aggregate.name.as_str().to_string(),
                });
            }
            aggregates.push(lower_aggregate(&chain_schema, &name, aggregate)?);
        }
        let schema = group_schema(&chain_schema, &by, &aggregates)
            .expect("a lowered group key column is a column of its input");
        let id = IrRelationId(relations.len());
        relations.push(IrRelation {
            id,
            name: name.clone(),
            op: IrRelationOp::Group {
                input: chain,
                by,
                aggregates,
            },
            schema,
        });
        group_relations.push((name, id));
    }

    let mut assertion_ids = HashSet::new();
    let mut assertions = Vec::with_capacity(plan.assertions.len());
    for assertion in &plan.assertions {
        if !assertion_ids.insert(assertion.id.as_str()) {
            return Err(RelationalAssertionPlanError::DuplicateAssertion {
                id: assertion.id.as_str().to_string(),
            });
        }
        let Some(relation) = group_relations
            .iter()
            .find(|(name, _)| name == assertion.group.as_str())
            .map(|(_, id)| *id)
        else {
            return Err(RelationalAssertionPlanError::UnknownGroup {
                name: assertion.group.as_str().to_string(),
            });
        };
        let column = IrColumn::new(assertion.group.as_str(), assertion.aggregate.as_str());
        if relations[relation.index()]
            .schema
            .index_of(&column)
            .is_none()
            || !matches!(&relations[relation.index()].op, IrRelationOp::Group { aggregates, .. } if aggregates.iter().any(|aggregate| aggregate.output == column))
        {
            return Err(RelationalAssertionPlanError::UnknownAggregate {
                group: assertion.group.as_str().to_string(),
                name: assertion.aggregate.as_str().to_string(),
            });
        }
        assertions.push(IrAssertion {
            declared_inconclusive: assertion.declared_inconclusive.clone(),
            id: assertion.id.clone(),
            relation,
            group: assertion.group.clone(),
            aggregate: assertion.aggregate.clone(),
            column,
            cardinality: assertion.cardinality,
        });
    }

    Ok(RelationalPlanIr {
        relations,
        assertions,
        limits: IrLimits::from(plan.limits),
    })
}

/// Whether any column of this schema comes from the named binding.
fn schema_binds(schema: &IrSchema, qualifier: &str) -> bool {
    schema
        .fields()
        .iter()
        .any(|field| field.column.qualifier == qualifier)
}

/// Resolve one authored `binding.field` reference against the rows the groups
/// actually see.
///
/// A reference to a binding the join chain never brought in is rejected here
/// rather than at evaluation: the rows it names cannot reach the group, so no
/// row set makes the plan answerable.
fn lower_field(
    chain_schema: &IrSchema,
    field: &RowFieldRef,
) -> Result<IrColumn, RelationalAssertionPlanError> {
    let column = IrColumn::new(field.binding.as_str(), field.field.clone());
    if !schema_binds(chain_schema, &column.qualifier) {
        return Err(RelationalAssertionPlanError::DisconnectedBinding {
            binding: column.qualifier,
        });
    }
    if chain_schema.field(&column).is_none() {
        return Err(RelationalAssertionPlanError::UnknownField {
            known_fields: chain_schema.field_names_of(&column.qualifier),
            binding: column.qualifier,
            field: column.name,
        });
    }
    Ok(column)
}

fn lower_aggregate(
    chain_schema: &IrSchema,
    group: &str,
    aggregate: &RowAggregate,
) -> Result<IrAggregate, RelationalAssertionPlanError> {
    let op = match aggregate.op {
        RowAggregateOp::Min => IrAggregateOp::Min,
        RowAggregateOp::Max => IrAggregateOp::Max,
        RowAggregateOp::Count => IrAggregateOp::Count,
        RowAggregateOp::CountDistinct => IrAggregateOp::CountDistinct,
        RowAggregateOp::Any => IrAggregateOp::Any,
        RowAggregateOp::All => IrAggregateOp::All,
        RowAggregateOp::OrderedEqual => IrAggregateOp::OrderedEqual,
        RowAggregateOp::SetEqual => IrAggregateOp::SetEqual,
        RowAggregateOp::Subset => IrAggregateOp::Subset,
    };
    let value = aggregate
        .value
        .as_ref()
        .map(|field| lower_field(chain_schema, field))
        .transpose()?;
    let sequences = aggregate
        .sequences
        .as_ref()
        .map(|pair| {
            Ok::<_, RelationalAssertionPlanError>(IrOrderedSequencePair {
                left: IrOrderedSequence {
                    position: lower_field(chain_schema, &pair.left.position)?,
                    value: lower_field(chain_schema, &pair.left.value)?,
                },
                right: IrOrderedSequence {
                    position: lower_field(chain_schema, &pair.right.position)?,
                    value: lower_field(chain_schema, &pair.right.value)?,
                },
            })
        })
        .transpose()?;
    let predicates = aggregate
        .predicate
        .iter()
        .map(|predicate| lower_predicate(chain_schema, predicate))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(IrAggregate {
        name: aggregate.name.clone(),
        op,
        value,
        sequences,
        sets: aggregate
            .sets
            .as_ref()
            .map(|(left, right)| {
                Ok((
                    lower_field(chain_schema, left)?,
                    lower_field(chain_schema, right)?,
                ))
            })
            .transpose()?,
        predicates,
        output: IrColumn::new(group, aggregate.name.as_str()),
    })
}

/// Lower one authored row test.
///
/// Which operand an operator takes is fixed, and the decoder only builds the
/// admitted pairings. A hand-built authoring model that pairs them differently
/// is rejected here rather than silently reinterpreted.
fn lower_predicate(
    chain_schema: &IrSchema,
    predicate: &RowPredicate,
) -> Result<IrPredicate, RelationalAssertionPlanError> {
    let left = lower_field(chain_schema, &predicate.field)?;
    match (predicate.op, &predicate.operand) {
        (RowPredicateOp::IsNull, RowPredicateOperand::None) => Ok(IrPredicate::IsNull {
            column: left,
            negated: false,
        }),
        (RowPredicateOp::IsNotNull, RowPredicateOperand::None) => Ok(IrPredicate::IsNull {
            column: left,
            negated: true,
        }),
        (RowPredicateOp::In, RowPredicateOperand::Set(values)) => Ok(IrPredicate::InSet {
            column: left,
            values: values.clone(),
        }),
        (RowPredicateOp::In, RowPredicateOperand::ResolvedIdentitySet(identities)) => {
            Ok(IrPredicate::ResolvedIdentitySet {
                column: left,
                identities: identities.clone(),
            })
        }
        (op, RowPredicateOperand::Literal(value)) => Ok(IrPredicate::Compare {
            left,
            op: compare_op(op, &predicate.field)?,
            right: IrOperand::Literal(value.clone()),
        }),
        (op, RowPredicateOperand::Field(field)) => {
            let right = lower_field(chain_schema, field)?;
            Ok(IrPredicate::Compare {
                left,
                op: compare_op(op, &predicate.field)?,
                right: IrOperand::Column(right),
            })
        }
        (op, _) => Err(RelationalAssertionPlanError::MalformedPredicate {
            field: format!("{}.{}", predicate.field.binding, predicate.field.field),
            operator: op.label(),
        }),
    }
}

/// The IR comparison one authored operator names, for the operators that
/// compare two values at all.
fn compare_op(
    op: RowPredicateOp,
    field: &RowFieldRef,
) -> Result<IrCompareOp, RelationalAssertionPlanError> {
    match op {
        RowPredicateOp::Eq => Ok(IrCompareOp::Eq),
        RowPredicateOp::Ne => Ok(IrCompareOp::Ne),
        RowPredicateOp::Lt => Ok(IrCompareOp::Lt),
        RowPredicateOp::Le => Ok(IrCompareOp::Le),
        RowPredicateOp::Gt => Ok(IrCompareOp::Gt),
        RowPredicateOp::Ge => Ok(IrCompareOp::Ge),
        RowPredicateOp::IsNull | RowPredicateOp::IsNotNull | RowPredicateOp::In => {
            Err(RelationalAssertionPlanError::MalformedPredicate {
                field: format!("{}.{}", field.binding, field.field),
                operator: op.label(),
            })
        }
    }
}
