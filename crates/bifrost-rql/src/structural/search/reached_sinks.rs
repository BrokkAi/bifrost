//! Terminal endpoint demands for an ordinary sink plan. Nonlocal dependencies
//! retain their authored workspace scope; only proved location-preserving
//! operators pass the demand backwards to their inputs.
use super::*;

pub(super) trait ReachedSinkSitesExt {
    fn insert(
        &mut self,
        site: &CallSiteValue,
        budget: &mut CodeQueryExecutionBudget,
        limits: CodeQueryExecutionLimits,
    ) -> bool;
    fn contains(&self, value: &PipelineValue) -> bool;
}
impl ReachedSinkSitesExt for ReachedSinkSites {
    fn insert(
        &mut self,
        site: &CallSiteValue,
        budget: &mut CodeQueryExecutionBudget,
        limits: CodeQueryExecutionLimits,
    ) -> bool {
        if self.contains_range(&site.0.file, site.0.range) {
            return true;
        }
        // Include HashMap/HashSet spare capacity and the owned file key. This
        // inventory lives under the existing semantic retained-byte allowance.
        let bytes = 8 * std::mem::size_of::<(usize, usize)>() + 4 * site.0.file.retained_bytes();
        if budget.retained_evidence_bytes.saturating_add(bytes) > limits.semantic.max_retained_bytes
        {
            return false;
        }
        budget.retained_evidence_bytes += bytes;
        self.retained_bytes += bytes;
        let ranges = self.ranges.entry(site.0.file.clone()).or_insert_with(|| {
            self.files.push(site.0.file.clone());
            Default::default()
        });
        ranges.insert((site.0.range.start_byte, site.0.range.end_byte));
        true
    }
    fn contains(&self, value: &PipelineValue) -> bool {
        let (file, range) = match value {
            PipelineValue::StructuralMatch(seed) => (&seed.file, seed_range(seed)),
            PipelineValue::CallSite(site) => (&site.0.file, site.0.range),
            PipelineValue::DispatchTarget(target) => (target.file(), target.site.range),
            _ => return false,
        };
        self.contains_range(file, range)
    }
}
/// A demand is an output restriction, not a change to the ordinary seed scope
/// of arbitrary predecessors. Nodes beyond a nonlocal operator run normally.
#[derive(Debug)]
pub(super) struct SinkDemandExecution {
    pub(super) sites: Arc<ReachedSinkSites>,
    nodes: Vec<bool>,
}

impl SinkDemandExecution {
    pub(super) fn new(sites: Arc<ReachedSinkSites>, plan: &PhysicalQueryPlan) -> Self {
        let mut nodes = vec![false; plan.node_count()];
        let mut pending = vec![plan.root()];
        while let Some(id) = pending.pop() {
            if std::mem::replace(&mut nodes[id.index()], true) {
                continue;
            }
            let dependencies = plan.node(id).dependencies();
            match plan.logical_node(id).operator() {
                LogicalQueryOperator::Limit { .. } => {
                    pending.extend(dependencies.iter().copied());
                }
                LogicalQueryOperator::Set { op, .. } => {
                    if *op == SetOperator::Union {
                        pending.extend(dependencies.iter().copied());
                    } else {
                        // Intersections and exclusions prove their complete
                        // original dependency questions once. Restrict only
                        // the first relation at the final set merge.
                    }
                }
                LogicalQueryOperator::Step { step, .. } => {
                    // These steps retain the exact source anchor. Other steps
                    // may move it (including to another file), so their full
                    // input relation remains a global dependency evaluated
                    // once, never once for every demanded endpoint.
                    if matches!(
                        step,
                        QueryStep::Filter(_)
                            | QueryStep::Project(_)
                            | QueryStep::IdenticalCaptures { .. }
                    ) || (matches!(step, QueryStep::DispatchTargets)
                        && matches!(
                            plan.logical_node(dependencies[0]).output_kind(),
                            crate::query::QueryValueKind::StructuralMatch
                                | crate::query::QueryValueKind::CallSite
                        ))
                    {
                        pending.extend(dependencies.iter().copied());
                    }
                }
                LogicalQueryOperator::Correlate { .. }
                | LogicalQueryOperator::RequireBoth { .. } => {
                    // These produce composite identities. Their full original
                    // dependencies retain join/existence semantics. A later
                    // anchor-changing step must enumerate these predecessors.
                }
                LogicalQueryOperator::Seed(_)
                | LogicalQueryOperator::OccurrenceSeed(_)
                | LogicalQueryOperator::ScopeSeed(_)
                | LogicalQueryOperator::BindingSeed(_)
                | LogicalQueryOperator::GenerationSiteSeed(_)
                | LogicalQueryOperator::ExportSeed(_)
                | LogicalQueryOperator::PathSeed(_)
                | LogicalQueryOperator::ConfigurationFactsSeed(_)
                | LogicalQueryOperator::DependencyEvidenceSeed(_)
                | LogicalQueryOperator::CallReachability { .. }
                | LogicalQueryOperator::Join { .. } => {}
            }
        }
        Self { sites, nodes }
    }

    pub(super) fn for_node(&self, id: PhysicalQueryNodeId) -> Option<Arc<ReachedSinkSites>> {
        self.nodes[id.index()].then(|| Arc::clone(&self.sites))
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_rql_api::structural::search::test_hooks::{
    CallReachabilityDemandProbe, call_reachability_global_reference_active,
    with_global_call_reachability_reference,
};

pub use brokk_bifrost_rql_api::structural::search::reached_sinks::ReachedSinkSites;
