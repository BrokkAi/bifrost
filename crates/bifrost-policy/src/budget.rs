//! Backend-only replay cap assembly and budget telemetry.

use super::registry::PolicyRegistryLimits;
use crate::resolved::LoadedPolicy;
use brokk_bifrost_analysis::analyzer::Language;
use brokk_bifrost_flow_api::dataflow::budget::SolverBudgetDimension;
pub use brokk_bifrost_policy_api::{
    MAX_SUBJECT_VERDICTS, PolicyBatchBudget, PolicyBatchBudgetBuilder, PolicyBudget,
    PolicyBudgetBuilder, PolicyBudgetError, PolicyBudgetField,
};
#[cfg(test)]
pub(crate) use brokk_bifrost_policy_api::{
    SCALED_FINDINGS_PER_FILE, SCALED_SCAN_HEADROOM, SCALED_SEMANTIC_SOURCE_BYTES_PER_SOURCE_BYTE,
};
use brokk_bifrost_rql_api::query::CodeQueryPlanSource;
use brokk_bifrost_rql_api::structural::results::{
    CodeQueryExecutionLimits, CodeQuerySemanticLimits, CodeQuerySemanticRowLimits,
    CodeQueryTaintLimits, CodeQueryTypestateLimits, CodeQueryValueFlowLimits,
};
use std::collections::{BTreeMap, BTreeSet};

// Destructure every field, including explicitly handled nested limits, so
// adding a new cap cannot silently omit it from persisted replay evidence.
macro_rules! grant_caps {
    ($out:ident, $prefix:literal, $value:expr, $type:ident {
        $($field:ident),+ $(,)?
    } $(; $($nested:ident),+)? ) => {
        let $type { $($field,)+ $($($nested: _,)+)? } = $value;
        $($out.insert(concat!($prefix, stringify!($field)).to_string(), $field as u64);)+
    };
}

pub use brokk_bifrost_policy_api::PolicySourceCensus;

/// The source census of one analyzer snapshot, with its bytes split by
/// language so each policy's row lane can follow only the languages it can
/// match (#16267). Only the totals are persisted as replay evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicySourceVolume {
    pub(crate) census: PolicySourceCensus,
    bytes_by_language: BTreeMap<Language, u64>,
}

impl PolicySourceVolume {
    pub(crate) fn empty() -> Self {
        Self {
            census: PolicySourceCensus { bytes: 0, files: 0 },
            bytes_by_language: BTreeMap::new(),
        }
    }

    /// Count one analyzed file of `language` holding `bytes` source bytes.
    pub(crate) fn add_file(&mut self, language: Language, bytes: u64) {
        self.census.bytes = self.census.bytes.saturating_add(bytes);
        self.census.files += 1;
        let language_bytes = self.bytes_by_language.entry(language).or_default();
        *language_bytes = language_bytes.saturating_add(bytes);
    }

    /// The source bytes a policy can match: those of its named languages, or
    /// the whole census when it names none.
    fn policy_source_bytes(&self, policy: &LoadedPolicy) -> u64 {
        match policy_source_languages(policy) {
            Some(languages) => languages
                .iter()
                .filter_map(|language| self.bytes_by_language.get(language))
                .sum(),
            None => self.census.bytes,
        }
    }
}

/// The per-policy budget for one policy of a batch granted `batch`: the
/// workspace-scaled lanes, with the row lanes re-derived from the policy's own
/// languages. `caller` is the batch's per-policy budget before scaling.
pub(crate) fn policy_grant(
    batch: PolicyBudget,
    caller: PolicyBudget,
    volume: Option<&PolicySourceVolume>,
    policy: &LoadedPolicy,
) -> PolicyBudget {
    match volume {
        Some(volume) => batch.with_policy_source_bytes(caller, volume.policy_source_bytes(policy)),
        None => batch,
    }
}

/// The languages every row a policy's selectors seed is scoped to, or `None`
/// when any selector reads an unscoped or non-code source, or follows a step
/// whose rows may be in another language.
///
/// This names the languages the rule can match, not where its findings are
/// anchored, so it bounds the row budget rather than the output. Taint models,
/// endpoint catalogs and match guards can contribute rows outside the
/// selectors, so a policy with any of them names no languages.
pub(crate) fn policy_source_languages(policy: &LoadedPolicy) -> Option<BTreeSet<Language>> {
    use crate::definition::PolicyAnalysis;
    // Taint and flow rules compile in one batch pass under the batch budget,
    // so a narrower evaluation budget would disagree with their compile.
    if matches!(
        policy.definition().analysis,
        PolicyAnalysis::Taint { .. } | PolicyAnalysis::Flow { .. }
    ) || !policy.catalogs().is_empty()
        || !policy.endpoint_dependencies().is_empty()
        || !policy.endpoint_set_dependencies().is_empty()
        || !policy.match_guards().is_empty()
        || policy.resolved_selectors().is_empty()
    {
        return None;
    }
    let mut languages = BTreeSet::new();
    let mut pending = Vec::new();
    for selector in policy.resolved_selectors() {
        pending.push(&selector.as_query()?.1.plan);
    }
    while let Some(plan) = pending.pop() {
        // A step whose rows can leave the input's file (`callers`, `uses`,
        // ...) can reach another language, as can call reachability.
        if plan
            .steps
            .iter()
            .any(|step| step.op().may_change_row_language())
        {
            return None;
        }
        let seeded: &[Language] = match &plan.source {
            CodeQueryPlanSource::Seed(seed) => &seed.languages,
            CodeQueryPlanSource::Occurrences(seed) => &seed.languages,
            CodeQueryPlanSource::Scopes(seed) => &seed.languages,
            CodeQueryPlanSource::Bindings(seed) => &seed.languages,
            CodeQueryPlanSource::Paths(seed) => &seed.languages,
            CodeQueryPlanSource::GenerationSites(seed) => &seed.languages,
            CodeQueryPlanSource::Exports(seed) => &seed.languages,
            CodeQueryPlanSource::ConfigurationFacts(_)
            | CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::CallReachability(_) => return None,
            CodeQueryPlanSource::Set { .. }
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_)
            | CodeQueryPlanSource::Join(_) => {
                pending.extend(plan.source.child_plans());
                continue;
            }
        };
        // An empty scope means every language with a structural adapter.
        if seeded.is_empty() || seeded.contains(&Language::None) {
            return None;
        }
        languages.extend(seeded.iter().copied());
    }
    Some(languages)
}

/// Scale original caller limits once, then apply the batch retention clamp.
/// Replay uses the recorded snapshot's census, never the requesting head's.
pub(crate) fn effective_grant(
    caller: PolicyBatchBudget,
    census: PolicySourceCensus,
) -> PolicyBatchBudget {
    caller.with_scaled_per_policy(
        caller
            .per_policy()
            .scaled_for_workspace(census.bytes, census.files),
    )
}

pub(crate) trait PolicyBatchBudgetReplayCaps {
    fn replay_caps(self, registry: PolicyRegistryLimits) -> BTreeMap<String, u64>;
}

impl PolicyBatchBudgetReplayCaps for PolicyBatchBudget {
    fn replay_caps(self, registry: PolicyRegistryLimits) -> BTreeMap<String, u64> {
        let mut caps = self.budget_replay_caps();
        // Execution canonicalizes the raw semantic row table here.
        let query = self.per_policy().query_limits();
        grant_caps!(caps, "query.", query, CodeQueryExecutionLimits {
            max_scanned_files,
            max_scanned_source_bytes,
            max_fact_nodes,
            max_call_answers,
            max_call_scanned_files,
            max_call_scanned_source_bytes,
            max_pipeline_rows,
            max_pipeline_bytes,
        }; max_rendered_output_bytes, semantic, typestate, value_flow, taint, receiver_budget);
        caps.insert(
            "receiver.context_depth".into(),
            query.receiver_budget.context_depth as u64,
        );
        caps.insert(
            "receiver.max_targets".into(),
            query.receiver_budget.max_targets as u64,
        );
        caps.insert(
            "receiver.hierarchy_order_work".into(),
            query.receiver_budget.max_hierarchy_order_work as u64,
        );
        caps.insert(
            "receiver.hierarchy_order_steps".into(),
            query.receiver_budget.max_hierarchy_order_steps as u64,
        );
        caps.insert(
            "receiver.summary_expansions".into(),
            query.receiver_budget.max_summary_expansions as u64,
        );
        caps.insert(
            "receiver.resolution_rounds".into(),
            query.receiver_budget.max_resolution_rounds as u64,
        );
        grant_caps!(caps, "semantic.", query.semantic, CodeQuerySemanticLimits {
            max_materialized_files,
            max_source_bytes,
            max_retained_bytes,
        }; max_rows_per_dimension, rows_per_dimension);
        let rows = query
            .semantic
            .rows_per_dimension
            .expect("PolicyBudget::query_limits canonicalizes row limits");
        // SourceBytes and OwnedTextBytes are unused row-table sentinels;
        // the real semantic byte caps were recorded above.
        for dimension in CodeQuerySemanticRowLimits::ROW_DIMENSIONS {
            caps.insert(
                format!("semantic.rows.{}", dimension.label()),
                rows.get(dimension) as u64,
            );
        }
        for dimension in SolverBudgetDimension::ALL {
            caps.insert(
                format!("typestate.solver.{}", dimension.label()),
                query.typestate.solver_work.get(dimension) as u64,
            );
            caps.insert(
                format!("value_flow.solver.{}", dimension.label()),
                query.value_flow.solver_work.get(dimension) as u64,
            );
        }
        grant_caps!(caps, "typestate.", query.typestate, CodeQueryTypestateLimits {
            max_reached_rows,
            max_candidates,
            max_witness_steps,
            max_witness_expansions,
            max_total_witness_expansions,
            max_witness_bytes,
        }; solver_work);
        grant_caps!(caps, "value_flow.", query.value_flow, CodeQueryValueFlowLimits {
            max_retained_relations,
            max_retained_bytes,
            max_endpoints,
            max_witnesses,
            max_witness_steps,
            max_witness_expansions,
            max_witness_bytes,
            max_total_witness_steps,
            max_total_witness_expansions,
            max_total_witness_bytes,
        }; solver_work);
        grant_caps!(
            caps,
            "taint.",
            query.taint,
            CodeQueryTaintLimits {
                max_findings,
                max_projected_bytes,
                max_origins_per_finding,
                max_witnesses_per_finding,
                max_steps_per_witness,
                max_witness_bytes,
            }
        );
        caps.extend(
            registry
                .replay_caps()
                .map(|(name, value)| (name.to_string(), value)),
        );
        caps
    }
}

pub use brokk_bifrost_policy_api::{PolicyBatchBudgetRefusals, PolicyBudgetTelemetry};

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn languages(source: &str) -> Option<BTreeSet<Language>> {
        let registry =
            crate::test_support::registry_with_policy("rows.rqlp", source, "valid row policy");
        let policy = registry.policies().next().unwrap();
        policy_source_languages(policy)
    }

    /// The shipped JavaScript file-system-race rule (bifrost-packs) reached a
    /// 740,000-row grant from the Rust bytes of the same change (#16228).
    /// Its `reaches` binding scopes an intersection of `procedure-of` seeds
    /// with one outer `language` form, which must reach every nested seed.
    #[test]
    #[hardwon("#16267: a JavaScript rule's row budget was sized by every language's source bytes")]
    fn file_system_race_rule_names_only_javascript() {
        let source = r#"(policy :schema-version 1 :id "test.file-system-race" :name "Race"
  :message "race" :severity warning
  :analysis (analysis :type assertion
    (bind :name checks :query
      (rql :schema-version 1
        (filter :where ((path_identity is-not-null))
          (call-argument :formal-index 0
            (call-bindings (call-shape
              (language javascript (call :callee (name "existsSync")))))))))
    (bind :name uses :query
      (rql :schema-version 1
        (filter :where ((path_identity is-not-null))
          (call-argument :formal-index 0
            (call-bindings (call-shape
              (language javascript (call :callee (name "writeFileSync")))))))))
    (bind :name reaches :query
      (rql :schema-version 1
        (language javascript
          (control-relations :relation [reaches]
            (intersect
              (procedure-of
                (union
                  (call :callee (name "existsSync"))
                  (call :callee (name "statSync"))))
              (procedure-of
                (union
                  (call :callee (name "writeFileSync"))
                  (call :callee (name "openSync")))))))))
    (join :left checks :right reaches :on ((program_point_id source_id)))
    (join :left reaches :right uses :on ((target_id program_point_id)))
    (group :name by-use :by (uses.id)
      (aggregate :name unsafe-uses :op count
        :where ((checks.path_identity eq uses.path_identity))))
    (assert :group by-use :value unsafe-uses :cardinality (exactly 0))))"#;
        assert_eq!(
            languages(source),
            Some(BTreeSet::from([Language::JavaScript]))
        );
    }
}
