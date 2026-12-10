//! Plan-structure questions shared by policy and the executor.

use crate::query::{CodeQueryPlan, CodeQueryPlanSource, SetOperator};
use crate::structural::results::CodeQueryCompletion;

/// Whether a file-local unit can decide every representative of `plan`.
///
/// A file unit can only decide the representatives whose keys it saw. A
/// runtime gap below a representative-sensitive union can affect earlier
/// candidates in other files, and its row-only unit product carries no proof
/// that the gap is local.
pub fn difference_scope_requires_whole(
    plan: &CodeQueryPlan,
    completion: &CodeQueryCompletion,
) -> bool {
    if !matches!(
        completion,
        CodeQueryCompletion::Incomplete { .. } | CodeQueryCompletion::ProvenSubset { .. }
    ) {
        return false;
    }

    let mut pending = vec![(plan, false)];
    while let Some((plan, under_varying_union)) = pending.pop() {
        let under_varying_union = match &plan.source {
            CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches,
            } => under_varying_union || CodeQueryPlan::union_arms_can_vary_representative(branches),
            CodeQueryPlanSource::Set {
                op: SetOperator::Except,
                ..
            } if under_varying_union => return true,
            _ => under_varying_union,
        };
        pending.extend(
            plan.source
                .child_plans()
                .into_iter()
                .map(|child| (child, under_varying_union)),
        );
    }
    false
}

/// Whether `plan` contains a difference operator anywhere.
pub fn plan_contains_difference(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if matches!(
            plan.source,
            CodeQueryPlanSource::Set {
                op: SetOperator::Except,
                ..
            }
        ) {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}
