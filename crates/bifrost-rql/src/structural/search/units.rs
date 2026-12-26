//! Per-seed-file query execution: the narrowed execution scope and the entry
//! point one evaluation unit runs through.
//!
//! An incremental policy evaluation executes one unit per seed file instead of
//! one whole-workspace query, so every unit's recorded reads and rendered rows
//! belong to exactly one seed file (issue: impact-sliced `--diff-base`,
//! Milestone 2). Only the seed enumeration is narrowed: a step that asks for
//! callers, importers, descendants, dispatch, or references still sees the
//! whole workspace, because those answers are what make a finding in an
//! unedited file change.
pub use brokk_bifrost_rql_api::engine::wrappers::continue_selector_empty_operand_zero;
pub use brokk_bifrost_rql_api::engine::wrappers::continue_selector_intersect_prefix;
pub use brokk_bifrost_rql_api::engine::wrappers::execute_intersect_prefix;
pub use brokk_bifrost_rql_api::structural::search::intersect_prefix::{
    CompleteEmptyFromOperandZero, IntersectContinuationResult, QueryContinuationResult,
    SelectorContinuationResult,
};
pub use brokk_bifrost_rql_api::structural::search::intersect_prefix::{
    CorruptIntersectProduct, IntersectPrefixProduct,
};

use super::seeds::RefusalCoverage;
use super::*;
use crate::query::PlanPartitioning;
use crate::structural::execution::plan::StepOutputCap;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_rql_api::engine::handle::{BackendArc, BackendBox};
pub use brokk_bifrost_rql_api::engine::wrappers::continue_empty_operand_zero;
pub use brokk_bifrost_rql_api::engine::wrappers::continue_intersect_prefix;
use brokk_bifrost_rql_api::structural::results::GapAttribution;
use brokk_bifrost_rql_api::structural::search::refusal_gaps::RefusedDifferenceRows;
use std::path::Path;
pub(super) mod reachability_operands;
pub use reachability_operands::{
    CallReachabilitySourceProduct, execute_call_reachability_sink, execute_call_reachability_source,
};

// An exactly empty set prefix makes every later operand irrelevant to the answer.
pub(super) const EXACT_SHORT_CIRCUIT_DEPTH_STATUS: DepthBoundStatus = DepthBoundStatus::NotReached;

/// Whether a certified empty operand ends this set in authored order.
pub(super) fn empty_operand_ends_set(operator: SetOperator, operand: usize) -> bool {
    match operator {
        SetOperator::Intersect => true,
        SetOperator::Except => operand == 0,
        SetOperator::Union => false,
    }
}

fn skipped_depth_answers_at(plan: &CodeQueryPlan, path: &[usize]) -> Vec<BoundedCallAnswer> {
    let mut answers = unknown_depth_answers_at(plan, path);
    for answer in &mut answers {
        answer.membership_unknown = EXACT_SHORT_CIRCUIT_DEPTH_STATUS == DepthBoundStatus::Unknown;
    }
    answers
}

fn replace_skipped_depth_answers(
    answers: &mut Vec<BoundedCallAnswer>,
    plan: &CodeQueryPlan,
    operands: &[CodeQueryPlan],
) {
    for operand in operands {
        let skipped = skipped_depth_answers_at(operand, &authored_subplan_path(plan, operand));
        let keys = skipped
            .iter()
            .map(|answer| answer.traversal.as_str())
            .collect::<HashSet<_>>();
        answers.retain(|answer| !keys.contains(answer.traversal.as_str()));
        answers.extend(skipped);
    }
}

pub(super) fn bounded_member_row(unit: &CodeUnit) -> UnitRowKey {
    // Traversal membership is declaration identity, not a rendered source range.
    key("bounded_declaration").declaration(unit).finish()
}

pub(crate) use brokk_bifrost_rql_api::structural::search::authored_plan_nodes;

fn authored_subplan_path(root: &CodeQueryPlan, subplan: &CodeQueryPlan) -> Vec<usize> {
    authored_plan_nodes(root)
        .into_iter()
        .find(|(node, _)| std::ptr::eq(*node, subplan))
        .expect("the cut operand is an authored subtree")
        .1
}

fn unknown_depth_answers_at(plan: &CodeQueryPlan, base_path: &[usize]) -> Vec<BoundedCallAnswer> {
    let mut answers = Vec::new();
    for (node, path) in authored_plan_nodes(plan) {
        let mut absolute = base_path.to_vec();
        absolute.extend(path);
        for (position, step) in node.steps.iter().enumerate() {
            if let QueryStep::Callers(filter) | QueryStep::Callees(filter) = step {
                answers.push(BoundedCallAnswer {
                    traversal: traversal_key(node, position, &absolute),
                    members: Vec::new(),
                    frontier: Vec::new(),
                    bound: filter.depth.get(),
                    undecided_frontier: Vec::new(),
                    membership_unknown: true,
                    budget_stopped: false,
                });
            }
        }
    }
    answers
}

fn unknown_depth_answers(plan: &CodeQueryPlan) -> Vec<BoundedCallAnswer> {
    unknown_depth_answers_at(plan, &[])
}

fn rebased_traversal_keys(plan: &CodeQueryPlan, base_path: &[usize]) -> HashMap<String, String> {
    let mut rewrites = HashMap::default();
    for (node, path) in authored_plan_nodes(plan) {
        let mut absolute = base_path.to_vec();
        absolute.extend_from_slice(&path);
        for (position, step) in node.steps.iter().enumerate() {
            if matches!(step, QueryStep::Callers(_) | QueryStep::Callees(_)) {
                rewrites.insert(
                    traversal_key(node, position, &path),
                    traversal_key(node, position, &absolute),
                );
            }
        }
    }
    rewrites
}

/// Reconcile each authored traversal independently. A locally depth-N witness
/// survives exactly when its target is outside the union of the bounded answers.
/// If another seed reaches the source earlier, it must already include that
/// target within N, so no second merged-depth test is necessary.
pub(super) fn reconciled_depth_status(answers: &[BoundedCallAnswer]) -> Option<DepthBoundStatus> {
    let mut groups: HashMap<&str, Vec<&BoundedCallAnswer>> = HashMap::default();
    for answer in answers {
        groups.entry(&answer.traversal).or_default().push(answer);
    }
    let mut status = None;
    for group in groups.values() {
        let mut members: HashMap<&UnitRowKey, usize> = HashMap::default();
        for member in group.iter().flat_map(|answer| &answer.members) {
            members
                .entry(&member.identity)
                .and_modify(|depth| *depth = (*depth).min(member.depth))
                .or_insert(member.depth);
        }
        let observed = if group.iter().any(|answer| answer.membership_unknown) {
            DepthBoundStatus::Unknown
        } else if group
            .iter()
            .flat_map(|answer| &answer.frontier)
            .any(|(_, target)| !members.contains_key(target))
        {
            DepthBoundStatus::Reached
        // Uncertainty needs a frontier at the merged depth. Witnesses above
        // deliberately use only target membership, never a source-depth test.
        } else if group.iter().any(|answer| {
            answer.budget_stopped
                || answer.undecided_frontier.iter().any(|source| {
                    members
                        .get(source)
                        .is_none_or(|depth| *depth >= answer.bound)
                })
        }) {
            DepthBoundStatus::Unknown
        } else {
            DepthBoundStatus::NotReached
        };
        join_depth_bound_status(&mut status, Some(observed));
    }
    status
}

#[allow(clippy::too_many_arguments)]
trait PrefixBackendExt: Sized {
    fn reserve_decoded_rows(
        &mut self,
        access: BackendAccess,
        budget: Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded>;
    fn bind_rows_to_budget(
        &mut self,
        access: BackendAccess,
        budget: &Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded>;
    fn reached_limit(
        &self,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
    ) -> Option<MergedLimit>;
    fn require_file_receipt(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Result<(), CorruptIntersectProduct>;
    fn named_file(&self, rel_path: &str) -> Result<ProjectFile, CorruptIntersectProduct>;
    fn hydrate_declaration(
        &self,
        analyzer: &dyn IAnalyzer,
        rel_path: &str,
        declaration_id: &str,
        start_byte: usize,
        end_byte: usize,
        structural_kind: Option<NormalizedKind>,
    ) -> Result<DeclarationValue, CorruptIntersectProduct>;
    fn hydrate_occurrence(
        &self,
        analyzer: &dyn IAnalyzer,
        rel_path: &str,
        node: u32,
        role: &str,
    ) -> Result<OccurrenceValue, CorruptIntersectProduct>;
    fn hydrate_trace_value(
        &self,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        identity: IntersectTraceValueIdentity,
        seeds: &mut HashMap<(ProjectFile, u32), Arc<SeedMatch>>,
    ) -> Result<PipelineTraceValue, CorruptIntersectProduct>;
    fn hydrate_call_site(
        &self,
        analyzer: &dyn IAnalyzer,
        identity: IntersectTraceViaIdentity,
    ) -> Result<PipelineVia, CorruptIntersectProduct>;
    fn encode_product_json(
        &self,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct>;
    fn decode_product_json_with_limits(
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<crate::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<Self, CorruptIntersectProduct>;
    fn encode_rows_json(
        &self,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct>;
    fn decode_rows_json_with_limits(
        &mut self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct>;
}
impl PrefixBackendExt for IntersectPrefixProduct {
    fn reserve_decoded_rows(
        &mut self,
        access: BackendAccess,
        budget: Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded> {
        self.bind_rows_to_budget(access, &budget)
    }
    fn bind_rows_to_budget(
        &mut self,
        access: BackendAccess,
        budget: &Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded> {
        if self
            .payload()
            .allocation_budget
            .as_ref()
            .is_some_and(|owner| Arc::ptr_eq(owner, budget))
        {
            return Ok(());
        }

        let (operands, reservation) =
            bind_pipeline_rows_to_budget(&self.payload().operands, budget)?;
        self.payload_mut(access).operands = operands;
        self.payload_mut(access).reservation = reservation;
        self.payload_mut(access).allocation_budget = Some(Arc::clone(budget));
        Ok(())
    }
    fn reached_limit(
        &self,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
    ) -> Option<MergedLimit> {
        let effective_query = query.with_intrinsic_language_scopes();
        let query = effective_query.as_ref();
        if self
            .backend()
            .downcast_ref::<IntersectPrefixPayload>()
            .is_none()
        {
            return Some(MergedLimit::UnitTruncated);
        }
        let PlanPartitioning::Prefix { cut } = PlanPartitioning::classify_for_prefix(&query.plan)
        else {
            return Some(MergedLimit::UnitTruncated);
        };
        let whole = select_physical_plan(query, UnionExecutionStrategy::Sequential, 1, 0)
            .expect("eligible intersect has a physical plan");
        let whole_caps = whole.step_output_caps();
        let mut cut_node = whole.node(whole.root()).dependencies()[0];
        while matches!(
            whole.node(cut_node).operator(),
            PhysicalQueryOperator::PipelineStep
        ) {
            cut_node = whole.node(cut_node).dependencies()[0];
        }
        let mut steps = vec![0_u64; whole_caps.len()];
        for (branch, operand) in cut.operands(&query.plan).iter().enumerate() {
            let branch_query = CodeQuery {
                plan: operand.clone(),
                limit: usize::MAX,
                ..query.clone()
            };
            let branch_plan =
                select_physical_plan(&branch_query, UnionExecutionStrategy::Sequential, 1, 0)
                    .expect("eligible operand has a physical plan");
            let mut pending = vec![(
                branch_plan.node(branch_plan.root()).dependencies()[0],
                whole.node(cut_node).dependencies()[branch],
            )];
            while let Some((source, target)) = pending.pop() {
                steps[target.index()] = steps[target.index()]
                    .saturating_add(self.payload().operand_step_outputs[branch][source.index()]);
                pending.extend(
                    branch_plan
                        .node(source)
                        .dependencies()
                        .iter()
                        .copied()
                        .zip(whole.node(target).dependencies().iter().copied()),
                );
            }
        }
        let mut budgeted = self.budgeted_work.clone();
        budgeted.step_outputs = Some(steps);
        reached_limit_counters(
            &self.work,
            &budgeted,
            self.completion != CodeQueryCompletion::Complete,
            0,
            1,
            &whole_caps,
            limits,
            limits.max_pipeline_rows,
            usize::MAX,
        )
    }
    fn require_file_receipt(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Result<(), CorruptIntersectProduct> {
        let provider = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| {
                provider.structural_language()
                    == crate::analyzer::languages::analyzed_file_language(file)
            })
            .ok_or(CorruptIntersectProduct)?;
        let read = provider
            .structural_file_read_key(file)
            .ok_or(CorruptIntersectProduct)?;
        if !self.reads.contains(&read) {
            return Err(CorruptIntersectProduct);
        }
        analyzer.record_read(read);
        Ok(())
    }
    fn named_file(&self, rel_path: &str) -> Result<ProjectFile, CorruptIntersectProduct> {
        let file = self.payload().seed.with_rel_path(Path::new(rel_path));
        (rel_path_string(&file) == rel_path)
            .then_some(file)
            .ok_or(CorruptIntersectProduct)
    }
    fn hydrate_declaration(
        &self,
        analyzer: &dyn IAnalyzer,
        rel_path: &str,
        declaration_id: &str,
        start_byte: usize,
        end_byte: usize,
        structural_kind: Option<NormalizedKind>,
    ) -> Result<DeclarationValue, CorruptIntersectProduct> {
        let file = self.named_file(rel_path)?;
        self.require_file_receipt(analyzer, &file)?;
        let mut matches = analyzer
            .get_declarations(&file)
            .into_iter()
            .flat_map(|unit| {
                analyzer
                    .ranges_of(&unit)
                    .into_iter()
                    .map(move |range| (unit.clone(), range))
            })
            .filter(|(unit, range)| {
                unit.declaration_id().to_string() == declaration_id
                    && range.start_byte == start_byte
                    && range.end_byte == end_byte
            });
        let (unit, range) = matches.next().ok_or(CorruptIntersectProduct)?;
        if matches.next().is_some() {
            return Err(CorruptIntersectProduct);
        }
        Ok(DeclarationValue {
            unit,
            range,
            structural_kind,
        })
    }
    fn hydrate_occurrence(
        &self,
        analyzer: &dyn IAnalyzer,
        rel_path: &str,
        node: u32,
        role: &str,
    ) -> Result<OccurrenceValue, CorruptIntersectProduct> {
        let file = self.named_file(rel_path)?;
        self.require_file_receipt(analyzer, &file)?;
        let role = OccurrenceRole::from_label(role).ok_or(CorruptIntersectProduct)?;
        let mut cache =
            OccurrenceTraversalCache::with_options(OccurrenceDerivationOptions::IDENTITY_ONLY);
        let result = cache
            .rows_for_file(
                analyzer,
                &file,
                &OccurrenceFilter {
                    roles: vec![role],
                    ..OccurrenceFilter::default()
                },
                None,
            )
            .ok_or(CorruptIntersectProduct)?;
        let mut matches = result
            .rows
            .iter()
            .filter(|row| row.node == node && row.role == role);
        let row = matches.next().ok_or(CorruptIntersectProduct)?;
        if matches.next().is_some() {
            return Err(CorruptIntersectProduct);
        }
        Ok(OccurrenceValue {
            row: Arc::new(row.clone()),
        })
    }
    fn hydrate_trace_value(
        &self,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        identity: IntersectTraceValueIdentity,
        seeds: &mut HashMap<(ProjectFile, u32), Arc<SeedMatch>>,
    ) -> Result<PipelineTraceValue, CorruptIntersectProduct> {
        match identity {
            IntersectTraceValueIdentity::StructuralMatch { rel_path, node } => {
                let file = self.named_file(&rel_path)?;
                self.require_file_receipt(analyzer, &file)?;
                let provider = analyzer
                    .structural_fact_providers()
                    .into_iter()
                    .find(|provider| {
                        provider.structural_language()
                            == crate::analyzer::languages::analyzed_file_language(&file)
                    })
                    .ok_or(CorruptIntersectProduct)?;
                let facts = provider
                    .structural_facts(&file)
                    .ok_or(CorruptIntersectProduct)?;
                facts
                    .nodes()
                    .get(node as usize)
                    .ok_or(CorruptIntersectProduct)?;
                Ok(PipelineTraceValue::StructuralMatch(hydrated_seed(
                    seeds, &file, &facts, node,
                )))
            }
            IntersectTraceValueIdentity::Declaration {
                rel_path,
                declaration_id,
                start_byte,
                end_byte,
                structural_kind,
            } => Ok(PipelineTraceValue::Declaration(self.hydrate_declaration(
                analyzer,
                &rel_path,
                &declaration_id,
                start_byte,
                end_byte,
                structural_kind,
            )?)),
            IntersectTraceValueIdentity::Occurrence {
                rel_path,
                node,
                role,
                identity_only: true,
            } => Ok(PipelineTraceValue::Occurrence(
                self.hydrate_occurrence(analyzer, &rel_path, node, &role)?,
            )),
            IntersectTraceValueIdentity::Occurrence { .. } => Err(CorruptIntersectProduct),
            IntersectTraceValueIdentity::Binding {
                rel_path,
                index,
                id,
                shadowed,
                reached_from,
            } => {
                let file = self.named_file(&rel_path)?;
                self.require_file_receipt(analyzer, &file)?;
                let result = Arc::new(super::super::lexical_environment::environment_for_file(
                    analyzer, &file,
                ));
                result.bindings.get(index).ok_or(CorruptIntersectProduct)?;
                let value = BindingValue {
                    file,
                    result,
                    index,
                    shadowed,
                    reached_from,
                };
                if value.id() != id {
                    return Err(CorruptIntersectProduct);
                }
                Ok(PipelineTraceValue::Binding(value))
            }
            IntersectTraceValueIdentity::DispatchTarget {
                rel_path,
                site_id,
                root_id,
                start_byte,
                end_byte,
                ordinal,
                target_id,
            } => {
                let workspace = workspace.ok_or(CorruptIntersectProduct)?;
                let file = self.named_file(&rel_path)?;
                self.require_file_receipt(analyzer, &file)?;
                let provider = analyzer
                    .structural_fact_providers()
                    .into_iter()
                    .find(|provider| {
                        provider.structural_language()
                            == crate::analyzer::languages::analyzed_file_language(&file)
                    })
                    .ok_or(CorruptIntersectProduct)?;
                let facts = provider
                    .structural_facts(&file)
                    .ok_or(CorruptIntersectProduct)?;
                if start_byte >= end_byte || end_byte > facts.source().len() {
                    return Err(CorruptIntersectProduct);
                }
                let range = Range {
                    start_byte,
                    end_byte,
                    start_line: facts.line_column_of_byte(start_byte).0,
                    end_line: facts.line_column_of_byte(end_byte).0,
                };
                let (computed_id, site_ast_id) =
                    super::dispatch::dispatch_site_identity(analyzer, &file, range, Some(&facts))
                        .ok_or(CorruptIntersectProduct)?;
                if computed_id != site_id {
                    return Err(CorruptIntersectProduct);
                }
                let mut semantic = SemanticQueryContext::new_with_analysis(
                    workspace,
                    None,
                    limits.semantic,
                    limits.typestate,
                    limits.value_flow,
                    limits.taint,
                    0,
                    None,
                    SemanticModelInput::capture(analyzer),
                    None,
                    None,
                    super::type_flow::CodeQueryRootAllotment::from_execution_limits(&limits),
                    self.payload().allocation_budget.clone().unwrap_or_else(|| {
                        ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None)
                    }),
                );
                let (answer, incompleteness) = semantic.dispatch_at_source_with_cause(&file, range);
                if incompleteness.execution_cause().is_some() {
                    return Err(CorruptIntersectProduct);
                }
                let answer = Arc::new(answer);
                if answer
                    .arms
                    .get(ordinal)
                    .is_none_or(|arm| arm.target_id != target_id)
                {
                    return Err(CorruptIntersectProduct);
                }
                let enclosing = analyzer.enclosing_code_unit(&file, &range);
                Ok(PipelineTraceValue::DispatchTarget(Box::new(
                    DispatchTargetValue {
                        site: DispatchSiteValue {
                            file,
                            range,
                            site_id,
                            site_ast_id,
                            enclosing,
                            answer,
                        },
                        root_id,
                        ordinal,
                    },
                )))
            }
        }
    }
    fn hydrate_call_site(
        &self,
        analyzer: &dyn IAnalyzer,
        identity: IntersectTraceViaIdentity,
    ) -> Result<PipelineVia, CorruptIntersectProduct> {
        let IntersectTraceViaIdentity::CallSite {
            rel_path,
            site_id,
            start_byte,
            end_byte,
            caller_id,
            callee_rel_path,
            callee_id,
        } = identity;
        let file = self.named_file(&rel_path)?;
        let callee_file = self.named_file(&callee_rel_path)?;
        self.require_file_receipt(analyzer, &file)?;
        self.require_file_receipt(analyzer, &callee_file)?;
        let callers: Vec<_> = analyzer
            .get_declarations(&file)
            .into_iter()
            .filter(|unit| unit.declaration_id().to_string() == caller_id)
            .collect();
        let [caller] = callers.as_slice() else {
            return Err(CorruptIntersectProduct);
        };
        let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
        let result = CallRelationService::outgoing(analyzer, scope.token(), caller, usize::MAX);
        if result.truncated || result.cancelled {
            return Err(CorruptIntersectProduct);
        }
        let mut matches = result.sites.into_iter().filter(|site| {
            site.file == file
                && site.range.start_byte == start_byte
                && site.range.end_byte == end_byte
                && site.caller.declaration_id().to_string() == caller_id
                && site.callee.source() == &callee_file
                && site.callee.declaration_id().to_string() == callee_id
        });
        let site = matches.next().ok_or(CorruptIntersectProduct)?;
        if matches.next().is_some() {
            return Err(CorruptIntersectProduct);
        }
        let value = CallSiteValue::new(
            site,
            CallBindingStatus::Unavailable,
            None,
            CallSiteIdentityFacts::default(),
        );
        if value.2 != site_id {
            return Err(CorruptIntersectProduct);
        }
        Ok(PipelineVia::CallSite(Box::new(value)))
    }
    fn encode_product_json(
        &self,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        let payload = self
            .backend()
            .downcast_ref::<IntersectPrefixPayload>()
            .ok_or(CorruptIntersectProduct)?;
        let crate::query::PlanPartitioning::Prefix { cut } =
            PlanPartitioning::classify_for_prefix(plan)
        else {
            return Err(CorruptIntersectProduct);
        };
        if payload.operands.len() != cut.operands(plan).len() {
            return Err(CorruptIntersectProduct);
        }
        let envelope = IntersectPrefixEnvelope {
            admission: self.budgeted_work.admission,
            seed: rel_path_string(&payload.seed),
            operator: cut.operator(plan).label().to_string(),
            operands: self.encode_rows_json(plan)?,
            operand_step_outputs: payload.operand_step_outputs.clone(),
            work: self.work,
            budgeted_work: self.budgeted_work.clone(),
            completion: self.completion.clone(),
            depth_bound_status: self.depth_bound_status,
            depth_answers: self.depth_answers.clone(),
            diagnostics: self.diagnostics.clone(),
            gap_sites: self.gap_sites.clone(),
            reads_closed: self.reads_closed,
            read_set_digest: crate::analyzer::read_ledger::read_set_digest(&self.reads).to_string(),
        };
        serde_json::to_value(envelope).map_err(|_| CorruptIntersectProduct)
    }
    fn decode_product_json_with_limits(
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<crate::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<Self, CorruptIntersectProduct> {
        let envelope: IntersectPrefixEnvelope =
            serde_json::from_value(encoded).map_err(|_| CorruptIntersectProduct)?;
        let crate::query::PlanPartitioning::Prefix { cut } =
            PlanPartitioning::classify_for_prefix(plan)
        else {
            return Err(CorruptIntersectProduct);
        };
        if envelope.admission != envelope.budgeted_work.admission
            || envelope.operator != cut.operator(plan).label()
            || envelope.seed != rel_path_string(&seed)
            || !envelope.reads_closed
            || reads.is_empty()
            || envelope.read_set_digest
                != crate::analyzer::read_ledger::read_set_digest(&reads).to_string()
            || envelope.completion != CodeQueryCompletion::Complete
        {
            return Err(CorruptIntersectProduct);
        }
        let rows = envelope
            .operands
            .as_array()
            .ok_or(CorruptIntersectProduct)?;
        if rows.len() != envelope.operand_step_outputs.len()
            || rows.len() != cut.operands(plan).len()
        {
            return Err(CorruptIntersectProduct);
        }
        for (operand, slots) in cut
            .operands(plan)
            .iter()
            .zip(&envelope.operand_step_outputs)
        {
            let operand_query = CodeQuery {
                schema_version: 1,
                plan: operand.clone(),
                limit: usize::MAX,
                result_detail: crate::query::CodeQueryResultDetail::Compact,
                execution_mode: Default::default(),
            };
            let physical =
                select_physical_plan(&operand_query, UnionExecutionStrategy::Sequential, 1, 0)
                    .map_err(|_| CorruptIntersectProduct)?;
            if slots.len() != physical.step_output_caps().len() {
                return Err(CorruptIntersectProduct);
            }
        }
        let mut product = IntersectPrefixProduct::from_backend_parts(
            access,
            BackendBox::new(IntersectPrefixPayload {
                seed,
                operands: vec![Vec::new(); rows.len()],
                reservation: MemoryReservation::empty(),
                allocation_budget: None,
                operand_step_outputs: envelope.operand_step_outputs,
            }),
            envelope.work,
            envelope.budgeted_work,
            envelope.completion,
            envelope.depth_bound_status,
            envelope.depth_answers,
            envelope.diagnostics,
            reads,
            true,
            ReuseVerdict::Content,
        );
        product.gap_sites = envelope.gap_sites;
        product.decode_rows_json_with_limits(
            analyzer,
            workspace,
            limits,
            plan,
            envelope.operands,
        )?;
        Ok(product)
    }
    fn encode_rows_json(
        &self,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        let payload = self
            .backend()
            .downcast_ref::<IntersectPrefixPayload>()
            .ok_or(CorruptIntersectProduct)?;
        if !self.reads_closed || self.completion != CodeQueryCompletion::Complete {
            return Err(CorruptIntersectProduct);
        }
        let mut operands = Vec::with_capacity(payload.operands.len());
        for rows in &payload.operands {
            let mut encoded = Vec::with_capacity(rows.len());
            for row in rows {
                if row.provenance_truncated
                    || row.traces.is_empty()
                    || !row.row_projection.is_empty()
                    || row.traces.iter().any(|trace| {
                        trace.window_order.is_some()
                            || trace.seed.file != payload.seed
                            || trace.seed.python_import.is_some()
                            || !trace.seed.fact_match.captures.is_empty()
                            || trace.seed.fact_match.reported_range.is_some()
                            || trace.seed.fact_match.heuristic.is_some()
                            || !matches!(
                                trace.seed.fact_match.selected_pattern_source,
                                super::SelectedPatternSourceEvidence::NotRequired
                            )
                    })
                {
                    return Err(CorruptIntersectProduct);
                }
                let traces = row
                    .traces
                    .iter()
                    .map(|trace| {
                        Ok(IntersectTraceIdentity {
                            branch: trace.branch.clone(),
                            seed_rel_path: rel_path_string(&trace.seed.file),
                            seed_node: trace.seed.fact_match.node,
                            steps: encode_trace_steps(plan, trace)?,
                        })
                    })
                    .collect::<Result<Vec<_>, CorruptIntersectProduct>>()?;
                let identity = match &row.value {
                    PipelineValue::StructuralMatch(seed) => {
                        if !matches!(
                            seed.fact_match.selected_pattern_source,
                            super::SelectedPatternSourceEvidence::NotRequired
                        ) {
                            return Err(CorruptIntersectProduct);
                        }
                        if seed.file != payload.seed {
                            return Err(CorruptIntersectProduct);
                        }
                        let node = seed.facts.node(seed.fact_match.node);
                        IntersectRowIdentity::StructuralMatch {
                            rel_path: rel_path_string(&seed.file),
                            node: seed.fact_match.node,
                            kind: node.kind,
                            span: seed.fact_match.display_span(&seed.facts),
                            traces,
                        }
                    }
                    PipelineValue::Declaration(value) => IntersectRowIdentity::Declaration {
                        rel_path: rel_path_string(value.unit.source()),
                        declaration_id: value.declaration_id(),
                        start_byte: value.range.start_byte,
                        end_byte: value.range.end_byte,
                        structural_kind: value.structural_kind,
                        traces,
                    },
                    PipelineValue::Occurrence(value) => {
                        if !occurrence_is_identity_only(&value.row) {
                            return Err(CorruptIntersectProduct);
                        }
                        IntersectRowIdentity::Occurrence {
                            rel_path: rel_path_string(value.file()),
                            node: value.row.node,
                            role: value.row.role.label().to_owned(),
                            identity_only: true,
                            traces,
                        }
                    }
                    PipelineValue::Semantic(_)
                    | PipelineValue::File(_)
                    | PipelineValue::ReferenceSite(_)
                    | PipelineValue::CallSite(_)
                    | PipelineValue::ExpressionSite(_)
                    | PipelineValue::JsxAttributeValue(_)
                    | PipelineValue::ReceiverAnalysis(_)
                    | PipelineValue::MemberTargetAnalysis(_)
                    | PipelineValue::ReceiverOutcome(_)
                    | PipelineValue::ReceiverEvidence(_)
                    | PipelineValue::PointsToCandidate(_)
                    | PipelineValue::FieldWriteValue(_)
                    | PipelineValue::RuntimeKeyedReadValue(_)
                    | PipelineValue::CallShape(_)
                    | PipelineValue::CallArgumentGroup(_)
                    | PipelineValue::CallArgument(_)
                    | PipelineValue::CallBinding(_)
                    | PipelineValue::CallEffect(_)
                    | PipelineValue::CallResultContract(_)
                    | PipelineValue::CallResultObligation(_)
                    | PipelineValue::ResultSubjectUse(_)
                    | PipelineValue::ResultContractUse(_)
                    | PipelineValue::ResultContractFailureUse(_)
                    | PipelineValue::NilnessOperation(_)
                    | PipelineValue::SwitchCoverage(_)
                    | PipelineValue::AssignmentRelation(_)
                    | PipelineValue::ClassSetRow(_)
                    | PipelineValue::AbsentMemberFinding(_)
                    | PipelineValue::DetachedTaskTransfer(_)
                    | PipelineValue::ProcedureEffect(_)
                    | PipelineValue::CallableSignature(_)
                    | PipelineValue::LiteralOccurrence(_)
                    | PipelineValue::CallableMetrics(_)
                    | PipelineValue::SignatureParameter(_)
                    | PipelineValue::DecoratedParameter(_)
                    | PipelineValue::CallableApplicability(_)
                    | PipelineValue::OverloadSelection(_)
                    | PipelineValue::MemberSelection(_)
                    | PipelineValue::DispatchOutcome(_)
                    | PipelineValue::DispatchTarget(_)
                    | PipelineValue::MemberFamily(_)
                    | PipelineValue::MemberFamilyEdge(_)
                    | PipelineValue::PythonHierarchyFact(_)
                    | PipelineValue::LexicalScope(_)
                    | PipelineValue::Binding(_)
                    | PipelineValue::ResolutionCandidate(_)
                    | PipelineValue::CandidateHop(_)
                    | PipelineValue::GenerationSite(_)
                    | PipelineValue::Export(_)
                    | PipelineValue::DeclarationState(_)
                    | PipelineValue::ReferenceEdge(_)
                    | PipelineValue::StateEvent(_)
                    | PipelineValue::BindingInitializerCall(_)
                    | PipelineValue::FieldWrite(_)
                    | PipelineValue::FieldRead(_)
                    | PipelineValue::FlowRelation(_)
                    | PipelineValue::ControlRelation(_)
                    | PipelineValue::BranchRelation(_)
                    | PipelineValue::ContractCase(_)
                    | PipelineValue::ValueTransfer(_)
                    | PipelineValue::GuardedPath(_)
                    | PipelineValue::LoopRelation(_)
                    | PipelineValue::Directive(_)
                    | PipelineValue::CppExpression(_)
                    | PipelineValue::FailureHandlerState(_)
                    | PipelineValue::StatementReachability(_)
                    | PipelineValue::PendingCleanupFlow(_)
                    | PipelineValue::PythonRuleFact(_)
                    | PipelineValue::Guard(_)
                    | PipelineValue::LockHeld(_)
                    | PipelineValue::SourceSet(_)
                    | PipelineValue::BuildTarget(_)
                    | PipelineValue::FileTargetOwnership(_)
                    | PipelineValue::TopologyEdge(_)
                    | PipelineValue::BuildConfiguration(_)
                    | PipelineValue::RewritePath(_)
                    | PipelineValue::QualifiedPath(_)
                    | PipelineValue::PathSegment(_)
                    | PipelineValue::ConfigurationFact(_)
                    | PipelineValue::CrossDomain(_)
                    | PipelineValue::DependencyEvidence(_)
                    | PipelineValue::Pair(_) => return Err(CorruptIntersectProduct),
                };
                encoded.push(identity);
            }
            operands.push(encoded);
        }
        serde_json::to_value(operands).map_err(|_| CorruptIntersectProduct)
    }
    fn decode_rows_json_with_limits(
        &mut self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct> {
        self.backend()
            .downcast_ref::<IntersectPrefixPayload>()
            .ok_or(CorruptIntersectProduct)?;
        let operands: Vec<Vec<IntersectRowIdentity>> =
            serde_json::from_value(encoded).map_err(|_| CorruptIntersectProduct)?;
        if operands.len() != self.payload().operands.len() {
            return Err(CorruptIntersectProduct);
        }
        let provider = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| {
                provider.structural_language()
                    == crate::analyzer::languages::analyzed_file_language(&self.payload().seed)
            })
            .ok_or(CorruptIntersectProduct)?;
        self.require_file_receipt(analyzer, &self.payload().seed)?;
        let facts = provider
            .structural_facts(&self.payload().seed)
            .ok_or(CorruptIntersectProduct)?;
        // The wire format repeats identities for each operand and trace.
        // Reconstruct their sharing before admission under the recorded peak.
        let mut seeds = HashMap::default();
        let mut trace_steps = HashMap::default();
        let mut trace_nodes = HashMap::default();
        let mut hydrated = Vec::with_capacity(operands.len());
        for (branch, rows) in operands.into_iter().enumerate() {
            let mut output = Vec::with_capacity(rows.len());
            for row in rows {
                let (value, traces) = match row {
                    IntersectRowIdentity::StructuralMatch {
                        rel_path,
                        node: node_id,
                        kind,
                        span,
                        traces,
                    } => {
                        let node = facts
                            .nodes()
                            .get(node_id as usize)
                            .ok_or(CorruptIntersectProduct)?;
                        if rel_path != rel_path_string(&self.payload().seed)
                            || kind != node.kind
                            || span != node.span()
                        {
                            return Err(CorruptIntersectProduct);
                        }
                        let seed = hydrated_seed(&mut seeds, &self.payload().seed, &facts, node_id);
                        (PipelineValue::StructuralMatch(seed), traces)
                    }
                    IntersectRowIdentity::Declaration {
                        rel_path,
                        declaration_id,
                        start_byte,
                        end_byte,
                        structural_kind,
                        traces,
                    } => (
                        PipelineValue::Declaration(self.hydrate_declaration(
                            analyzer,
                            &rel_path,
                            &declaration_id,
                            start_byte,
                            end_byte,
                            structural_kind,
                        )?),
                        traces,
                    ),
                    IntersectRowIdentity::Occurrence {
                        rel_path,
                        node,
                        role,
                        identity_only: true,
                        traces,
                    } => (
                        PipelineValue::Occurrence(
                            self.hydrate_occurrence(analyzer, &rel_path, node, &role)?,
                        ),
                        traces,
                    ),
                    IntersectRowIdentity::Occurrence { .. } => return Err(CorruptIntersectProduct),
                };
                if traces.is_empty()
                    || traces.iter().any(|trace| {
                        trace.branch.first() != Some(&branch)
                            || trace.seed_rel_path != rel_path_string(&self.payload().seed)
                            || trace.steps.iter().any(|step| {
                                !trace.branch.starts_with(&step.source_path)
                                    || resolve_intersect_step_slot(
                                        plan,
                                        &step.source_path,
                                        step.index,
                                    )
                                    .is_none()
                            })
                    })
                {
                    return Err(CorruptIntersectProduct);
                }
                output.push(PipelineRow {
                    call_path_evidence: None,
                    value,
                    traces: traces
                        .into_iter()
                        .map(|trace| {
                            facts
                                .nodes()
                                .get(trace.seed_node as usize)
                                .ok_or(CorruptIntersectProduct)?;
                            let mut steps = None::<BudgetedArc<PipelineTraceStepNode>>;
                            for identity in trace.steps {
                                let step = match trace_steps.entry(identity) {
                                    std::collections::hash_map::Entry::Occupied(entry) => {
                                        entry.into_mut()
                                    }
                                    std::collections::hash_map::Entry::Vacant(entry) => {
                                        let identity = entry.key();
                                        let op = resolve_intersect_step_slot(
                                            plan,
                                            &identity.source_path,
                                            identity.index,
                                        )
                                        .ok_or(CorruptIntersectProduct)?
                                        .clone();
                                        let value = self.hydrate_trace_value(
                                            analyzer,
                                            workspace,
                                            limits,
                                            identity.value.clone(),
                                            &mut seeds,
                                        )?;
                                        let via = identity
                                            .via
                                            .clone()
                                            .map(|identity| {
                                                self.hydrate_call_site(analyzer, identity)
                                            })
                                            .transpose()?;
                                        entry.insert(BudgetedArc::new_untracked(
                                            PipelineTraceStep {
                                                op: Box::new(op),
                                                value,
                                                via,
                                            },
                                        ))
                                    }
                                };
                                let key = (
                                    steps.as_deref().map(std::ptr::from_ref),
                                    std::ptr::from_ref(step.as_ref()),
                                );
                                let len = steps.as_ref().map_or(1, |tail| tail.len + 1);
                                steps = Some(
                                    trace_nodes
                                        .entry(key)
                                        .or_insert_with(|| {
                                            BudgetedArc::new_untracked(PipelineTraceStepNode {
                                                len,
                                                parent: steps,
                                                step: step.clone(),
                                            })
                                        })
                                        .clone(),
                                );
                            }
                            Ok(PipelineTrace {
                                window_order: None,
                                branch: trace.branch,
                                seed: hydrated_seed(
                                    &mut seeds,
                                    &self.payload().seed,
                                    &facts,
                                    trace.seed_node,
                                ),
                                steps,
                                tracked_bytes: 0,
                            })
                        })
                        .collect::<Result<Vec<_>, CorruptIntersectProduct>>()?,
                    provenance_truncated: false,
                    row_projection: Vec::new(),
                    tracked_bytes: 0,
                });
            }
            hydrated.push(output);
        }
        self.payload_mut(access).operands = hydrated;
        self.payload_mut(access).reservation = MemoryReservation::empty();
        self.payload_mut(access).allocation_budget = None;
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct IntersectPrefixPayload {
    pub(super) seed: ProjectFile,
    pub(super) operands: Vec<Vec<PipelineRow>>,
    // Rows must drop before their live accounting reservation.
    pub(super) reservation: MemoryReservation,
    pub(super) allocation_budget: Option<Arc<ExecutionMemoryBudget>>,
    pub(super) operand_step_outputs: Vec<Vec<u64>>,
}

// BackendAccess is minted only by rql-api and delivered to this linked backend.
// Only this backend constructs/mutates prefixes, always using IntersectPrefixPayload.
pub(super) trait PrefixPayloadExt {
    fn payload(&self) -> &IntersectPrefixPayload;
    fn payload_mut(&mut self, access: BackendAccess) -> &mut IntersectPrefixPayload;
}
impl PrefixPayloadExt for IntersectPrefixProduct {
    fn payload(&self) -> &IntersectPrefixPayload {
        self.backend().downcast_ref().expect("prefix payload")
    }
    fn payload_mut(&mut self, access: BackendAccess) -> &mut IntersectPrefixPayload {
        self.backend_mut(access)
            .downcast_mut()
            .expect("prefix payload")
    }
}

pub(super) fn hydrated_seed(
    seeds: &mut HashMap<(ProjectFile, u32), Arc<SeedMatch>>,
    file: &ProjectFile,
    facts: &Arc<FileFacts>,
    node: u32,
) -> Arc<SeedMatch> {
    Arc::clone(seeds.entry((file.clone(), node)).or_insert_with(|| {
        Arc::new(SeedMatch {
            language: crate::analyzer::languages::analyzed_file_language(file),
            native_producer: None,
            file: file.clone(),
            facts: Arc::clone(facts),
            fact_match: FactMatch {
                selected_pattern_source: Default::default(),
                node,
                captures: Arc::from([]),
                reported_range: None,
                heuristic: None,
            },
            python_import: None,
            memory: Default::default(),
        })
    }))
}

struct BudgetRebinder<'a> {
    budget: &'a Arc<ExecutionMemoryBudget>,
    memo: SeedMemo,
    seeds: HashMap<*const SeedMatch, Arc<SeedMatch>>,
    semantic_snapshots: HashMap<*const SemanticTraceSnapshot, BudgetedArc<SemanticTraceSnapshot>>,
    control_relations: HashMap<*const ControlRelationValue, BudgetedArc<ControlRelationValue>>,
    steps: HashMap<*const PipelineTraceStep, BudgetedArc<PipelineTraceStep>>,
    nodes: HashMap<*const PipelineTraceStepNode, BudgetedArc<PipelineTraceStepNode>>,
    pairs: HashMap<*const PipelinePair, BudgetedArc<PipelinePair>>,
    #[cfg(test)]
    trace_nodes_examined: usize,
    #[cfg(test)]
    pair_discovery_walks: usize,
}

impl<'a> BudgetRebinder<'a> {
    fn new(budget: &'a Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            budget,
            memo: SeedMemo::default(),
            seeds: HashMap::default(),
            semantic_snapshots: HashMap::default(),
            control_relations: HashMap::default(),
            steps: HashMap::default(),
            nodes: HashMap::default(),
            pairs: HashMap::default(),
            #[cfg(test)]
            trace_nodes_examined: 0,
            #[cfg(test)]
            pair_discovery_walks: 0,
        }
    }

    fn bind_seed(&mut self, seed: &Arc<SeedMatch>) -> Result<Arc<SeedMatch>, MemoryBudgetExceeded> {
        let key = Arc::as_ptr(seed);
        if let Some(bound) = self.seeds.get(&key) {
            return Ok(Arc::clone(bound));
        }
        let mut bound = (**seed).clone();
        bound.memory.captures = None;
        bound.charge(
            &mut MemoryReservation::new(Arc::clone(self.budget)),
            &mut self.memo,
        )?;
        let bound = Arc::new(bound);
        self.seeds.insert(key, Arc::clone(&bound));
        Ok(bound)
    }

    fn bind_semantic_snapshot(
        &mut self,
        snapshot: &BudgetedArc<SemanticTraceSnapshot>,
    ) -> Result<BudgetedArc<SemanticTraceSnapshot>, MemoryBudgetExceeded> {
        let key = std::ptr::from_ref(snapshot.as_ref());
        if let Some(bound) = self.semantic_snapshots.get(&key) {
            return Ok(bound.clone());
        }
        let heap_bytes = memory_accounting::semantic_trace_snapshot_heap(snapshot);
        let bound =
            BudgetedArc::try_new_without_seed_cache(self.budget, (**snapshot).clone(), heap_bytes)?;
        self.semantic_snapshots.insert(key, bound.clone());
        Ok(bound)
    }

    fn bind_control_relation(
        &mut self,
        relation: &BudgetedArc<ControlRelationValue>,
    ) -> Result<BudgetedArc<ControlRelationValue>, MemoryBudgetExceeded> {
        let key = std::ptr::from_ref(relation.as_ref());
        if let Some(bound) = self.control_relations.get(&key) {
            return Ok(bound.clone());
        }
        let heap_bytes = memory_accounting::control_relation_heap(relation);
        let bound =
            BudgetedArc::try_new_without_seed_cache(self.budget, (**relation).clone(), heap_bytes)?;
        self.control_relations.insert(key, bound.clone());
        Ok(bound)
    }

    fn bind_cross_domain(
        &mut self,
        value: &mut CrossDomainValue,
    ) -> Result<(), MemoryBudgetExceeded> {
        match value {
            CrossDomainValue::Correlated { pair, .. } => {
                self.bind_pair(pair)?;
                *pair = self
                    .pairs
                    .get(&std::ptr::from_ref(pair.as_ref()))
                    .expect("pair descendants are rebound before their parent")
                    .clone();
                Ok(())
            }
            CrossDomainValue::ConfigurationCode { code, .. }
            | CrossDomainValue::CodeWitness(code) => self.bind_pipeline_value(code),
            CrossDomainValue::DependencyConfiguration(_)
            | CrossDomainValue::ConfigurationCodeAbsent { .. }
            | CrossDomainValue::ConfigurationWitness(_) => Ok(()),
        }
    }

    fn bind_pipeline_value(
        &mut self,
        value: &mut PipelineValue,
    ) -> Result<(), MemoryBudgetExceeded> {
        match value {
            PipelineValue::StructuralMatch(seed) => *seed = self.bind_seed(seed)?,
            PipelineValue::ControlRelation(relation) => {
                *relation = self.bind_control_relation(relation)?;
            }
            PipelineValue::CrossDomain(cross_domain) => self.bind_cross_domain(cross_domain)?,
            PipelineValue::Pair(pair) => {
                self.bind_pair(pair)?;
                *pair = self
                    .pairs
                    .get(&std::ptr::from_ref(pair.as_ref()))
                    .expect("pair descendants are rebound before their parent")
                    .clone();
            }
            _ => {}
        }
        Ok(())
    }

    fn bind_trace_value(
        &mut self,
        value: &mut PipelineTraceValue,
    ) -> Result<(), MemoryBudgetExceeded> {
        match value {
            PipelineTraceValue::StructuralMatch(seed) => *seed = self.bind_seed(seed)?,
            PipelineTraceValue::Semantic(snapshot) => {
                *snapshot = self.bind_semantic_snapshot(snapshot)?;
            }
            PipelineTraceValue::PreparedSemantic(snapshot) => {
                let heap_bytes = memory_accounting::semantic_trace_snapshot_heap(snapshot);
                let bound = BudgetedArc::try_new_without_seed_cache(
                    self.budget,
                    (**snapshot).clone(),
                    heap_bytes,
                )?;
                *value = PipelineTraceValue::Semantic(bound);
            }
            PipelineTraceValue::ControlRelation(relation) => {
                *relation = self.bind_control_relation(relation)?;
            }
            PipelineTraceValue::CrossDomain(cross_domain) => {
                self.bind_cross_domain(cross_domain)?;
            }
            _ => {}
        }
        Ok(())
    }
    fn bind_row(&mut self, row: &PipelineRow) -> Result<PipelineRow, MemoryBudgetExceeded> {
        let mut row = row.clone();
        self.bind_pipeline_value(&mut row.value)?;
        for trace in &mut row.traces {
            trace.seed = self.bind_seed(&trace.seed)?;
            let mut pending = Vec::new();
            let mut cursor = trace.steps.as_deref();
            let mut parent = None;
            while let Some(node) = cursor {
                #[cfg(test)]
                {
                    self.trace_nodes_examined += 1;
                }
                let key = std::ptr::from_ref(node);
                if let Some(bound) = self.nodes.get(&key) {
                    parent = Some(bound.clone());
                    break;
                }
                pending.push(node);
                cursor = node.parent.as_deref();
            }
            for node in pending.into_iter().rev() {
                let step_key = std::ptr::from_ref(node.step.as_ref());
                let step = if let Some(step) = self.steps.get(&step_key) {
                    step.clone()
                } else {
                    let mut step = node.step.as_ref().clone();
                    self.bind_trace_value(&mut step.value)?;
                    let heap_bytes = memory_accounting::pipeline_trace_step_bytes(&step);
                    let step =
                        BudgetedArc::try_new_without_seed_cache(self.budget, step, heap_bytes)?;
                    self.steps.insert(step_key, step.clone());
                    step
                };
                let bound = BudgetedArc::try_new_without_seed_cache(
                    self.budget,
                    PipelineTraceStepNode {
                        parent,
                        step,
                        len: node.len,
                    },
                    0,
                )?;
                self.nodes.insert(std::ptr::from_ref(node), bound.clone());
                parent = Some(bound);
            }
            trace.steps = parent;
        }
        refresh_pipeline_row_bytes(&mut row);
        Ok(row)
    }

    fn bind_pair(&mut self, pair: &BudgetedArc<PipelinePair>) -> Result<(), MemoryBudgetExceeded> {
        if self.pairs.contains_key(&std::ptr::from_ref(pair.as_ref())) {
            return Ok(());
        }
        #[cfg(test)]
        {
            self.pair_discovery_walks += 1;
        }
        // Already rebound trace prefixes and pairs need no second discovery
        // walk; ordinary rows never enter this path.
        let pending: Vec<_> = PipelineRowWalk::unbound_pair(pair, &self.nodes, &self.pairs)
            .filter_map(|event| match event {
                PipelineWalkEvent::Pair(pair) => Some(pair),
                _ => None,
            })
            .collect();
        for pair in pending {
            let key = std::ptr::from_ref(pair.as_ref());
            if self.pairs.contains_key(&key) {
                continue;
            }
            let bound = PipelinePair {
                left: self.bind_row(&pair.left)?,
                right: self.bind_row(&pair.right)?,
            };
            let heap_bytes = bound.heap_bytes();
            let bound = BudgetedArc::try_new_without_seed_cache(self.budget, bound, heap_bytes)?;
            self.pairs.insert(key, bound);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn rebind_work_for_test(rows: &[PipelineRow]) -> (usize, usize) {
    let budget = ExecutionMemoryBudget::unlimited();
    let mut rebinder = BudgetRebinder::new(&budget);
    let _bound: Vec<_> = rows
        .iter()
        .map(|row| rebinder.bind_row(row).expect("unlimited test budget"))
        .collect();
    (rebinder.trace_nodes_examined, rebinder.pair_discovery_walks)
}

/// Copy pipeline rows into their consuming policy budget while preserving
/// shared seed, snapshot, relation, step, and link aliases. Publication occurs
/// only after all charges fit.
pub(super) fn bind_pipeline_rows_to_budget(
    operands: &[Vec<PipelineRow>],
    budget: &Arc<ExecutionMemoryBudget>,
) -> Result<(Vec<Vec<PipelineRow>>, MemoryReservation), MemoryBudgetExceeded> {
    let mut reservation = MemoryReservation::new(Arc::clone(budget));
    let mut rebinder = BudgetRebinder::new(budget);

    let mut bound = Vec::with_capacity(operands.len());
    for operand in operands {
        let mut bound_rows = Vec::with_capacity(operand.len());
        for row in operand {
            let row = rebinder.bind_row(row)?;
            reservation.reserve(row.tracked_bytes)?;
            bound_rows.push(row);
        }
        bound.push(bound_rows);
    }
    Ok((bound, reservation))
}

fn occurrence_is_identity_only(row: &OccurrenceRow) -> bool {
    row.resolution_status.is_none()
        && row.candidates.is_none()
        && matches!(
            row.target,
            OccurrenceTarget::None | OccurrenceTarget::NotDerived
        )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntersectPrefixEnvelope {
    admission: super::results::CodeQueryAdmissionWork,
    seed: String,
    operator: String,
    operands: serde_json::Value,
    operand_step_outputs: Vec<Vec<u64>>,
    work: CodeQueryExecutionWork,
    budgeted_work: CodeQueryBudgetedWork,
    completion: CodeQueryCompletion,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    depth_bound_status: Option<DepthBoundStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    depth_answers: Vec<BoundedCallAnswer>,
    diagnostics: Vec<CodeQueryDiagnostic>,
    #[serde(default, skip_serializing_if = "GapSiteAccumulator::is_empty")]
    gap_sites: GapSiteAccumulator<CodeQueryDiagnosticCode>,
    reads_closed: bool,
    read_set_digest: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum IntersectRowIdentity {
    StructuralMatch {
        rel_path: String,
        node: u32,
        kind: NormalizedKind,
        span: Span,
        traces: Vec<IntersectTraceIdentity>,
    },
    Declaration {
        rel_path: String,
        declaration_id: String,
        start_byte: usize,
        end_byte: usize,
        structural_kind: Option<NormalizedKind>,
        traces: Vec<IntersectTraceIdentity>,
    },
    Occurrence {
        rel_path: String,
        node: u32,
        role: String,
        identity_only: bool,
        traces: Vec<IntersectTraceIdentity>,
    },
}

/// One provenance path stays separate from row identity: an intersect keeps
/// the first representative but may merge traces from several authored arms.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntersectTraceIdentity {
    branch: Vec<usize>,
    seed_rel_path: String,
    seed_node: u32,
    steps: Vec<IntersectTraceStepIdentity>,
}

/// The step slot is the path from the query root through authored set branches
/// and the index within that plan's `steps`, not a serialized `QueryStep`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntersectTraceStepIdentity {
    source_path: Vec<usize>,
    index: usize,
    value: IntersectTraceValueIdentity,
    via: Option<IntersectTraceViaIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum IntersectTraceValueIdentity {
    StructuralMatch {
        rel_path: String,
        node: u32,
    },
    Declaration {
        rel_path: String,
        declaration_id: String,
        start_byte: usize,
        end_byte: usize,
        structural_kind: Option<NormalizedKind>,
    },
    DispatchTarget {
        rel_path: String,
        site_id: String,
        root_id: String,
        start_byte: usize,
        end_byte: usize,
        ordinal: usize,
        target_id: String,
    },
    Occurrence {
        rel_path: String,
        node: u32,
        role: String,
        identity_only: bool,
    },
    Binding {
        rel_path: String,
        index: usize,
        id: String,
        shadowed: bool,
        reached_from: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum IntersectTraceViaIdentity {
    CallSite {
        rel_path: String,
        site_id: String,
        start_byte: usize,
        end_byte: usize,
        caller_id: String,
        callee_rel_path: String,
        callee_id: String,
    },
}

fn encode_trace_steps(
    plan: &crate::query::CodeQueryPlan,
    trace: &PipelineTrace,
) -> Result<Vec<IntersectTraceStepIdentity>, CorruptIntersectProduct> {
    let mut slots = Vec::new();
    for depth in (1..=trace.branch.len()).rev() {
        let path = &trace.branch[..depth];
        let mut current = plan;
        for &branch in path {
            let crate::query::CodeQueryPlanSource::Set { branches, .. } = &current.source else {
                return Err(CorruptIntersectProduct);
            };
            current = branches.get(branch).ok_or(CorruptIntersectProduct)?;
        }
        slots.extend((0..current.steps.len()).map(|index| (path.to_vec(), index)));
    }
    let mut cursor = 0;
    let mut encoded = Vec::with_capacity(trace.steps_len());
    for step in trace.collect_steps() {
        let found = slots[cursor..]
            .iter()
            .position(|(path, index)| {
                resolve_intersect_step_slot(plan, path, *index) == Some(step.op.as_ref())
            })
            .ok_or(CorruptIntersectProduct)?;
        cursor += found;
        let (source_path, index) = slots[cursor].clone();
        encoded.push(IntersectTraceStepIdentity {
            source_path,
            index,
            value: encode_trace_value(&step.value)?,
            via: step.via.as_ref().map(encode_trace_via).transpose()?,
        });
        if cursor + 1 < slots.len() && slots[cursor + 1].1 == index + 1 {
            cursor += 1;
        }
    }
    Ok(encoded)
}

fn encode_trace_value(
    value: &PipelineTraceValue,
) -> Result<IntersectTraceValueIdentity, CorruptIntersectProduct> {
    Ok(match value {
        PipelineTraceValue::StructuralMatch(seed)
            if seed.python_import.is_none()
                && seed.fact_match.captures.is_empty()
                && seed.fact_match.reported_range.is_none()
                && seed.fact_match.heuristic.is_none()
                && matches!(
                    seed.fact_match.selected_pattern_source,
                    super::SelectedPatternSourceEvidence::NotRequired
                ) =>
        {
            IntersectTraceValueIdentity::StructuralMatch {
                rel_path: rel_path_string(&seed.file),
                node: seed.fact_match.node,
            }
        }
        PipelineTraceValue::StructuralMatch(_) => return Err(CorruptIntersectProduct),
        PipelineTraceValue::Declaration(value) => IntersectTraceValueIdentity::Declaration {
            rel_path: rel_path_string(value.unit.source()),
            declaration_id: value.declaration_id(),
            start_byte: value.range.start_byte,
            end_byte: value.range.end_byte,
            structural_kind: value.structural_kind,
        },
        PipelineTraceValue::DispatchTarget(value) => IntersectTraceValueIdentity::DispatchTarget {
            rel_path: rel_path_string(value.file()),
            site_id: value.site.site_id.clone(),
            root_id: value.root_id.clone(),
            start_byte: value.site.range.start_byte,
            end_byte: value.site.range.end_byte,
            ordinal: value.ordinal,
            target_id: value.arm().target_id.clone(),
        },
        PipelineTraceValue::Occurrence(value) => {
            if !occurrence_is_identity_only(&value.row) {
                return Err(CorruptIntersectProduct);
            }
            IntersectTraceValueIdentity::Occurrence {
                rel_path: rel_path_string(value.file()),
                node: value.row.node,
                role: value.row.role.label().to_owned(),
                identity_only: true,
            }
        }
        PipelineTraceValue::Binding(value) => IntersectTraceValueIdentity::Binding {
            rel_path: rel_path_string(value.file()),
            index: value.index,
            id: value.id(),
            shadowed: value.shadowed,
            reached_from: value.reached_from.clone(),
        },
        PipelineTraceValue::Semantic(_)
        | PipelineTraceValue::PreparedSemantic(_)
        | PipelineTraceValue::File(_)
        | PipelineTraceValue::ReferenceSite(_)
        | PipelineTraceValue::CallSite(_)
        | PipelineTraceValue::ExpressionSite(_)
        | PipelineTraceValue::JsxAttributeValue(_)
        | PipelineTraceValue::ReceiverAnalysis(_)
        | PipelineTraceValue::MemberTargetAnalysis(_)
        | PipelineTraceValue::ReceiverOutcome(_)
        | PipelineTraceValue::ReceiverEvidence(_)
        | PipelineTraceValue::PointsToCandidate(_)
        | PipelineTraceValue::FieldWriteValue(_)
        | PipelineTraceValue::RuntimeKeyedReadValue(_)
        | PipelineTraceValue::CallShape(_)
        | PipelineTraceValue::CallArgumentGroup(_)
        | PipelineTraceValue::CallArgument(_)
        | PipelineTraceValue::CallBinding(_)
        | PipelineTraceValue::CallEffect(_)
        | PipelineTraceValue::CallResultContract(_)
        | PipelineTraceValue::CallResultObligation(_)
        | PipelineTraceValue::ResultSubjectUse(_)
        | PipelineTraceValue::ResultContractUse(_)
        | PipelineTraceValue::ResultContractFailureUse(_)
        | PipelineTraceValue::NilnessOperation(_)
        | PipelineTraceValue::SwitchCoverage(_)
        | PipelineTraceValue::AssignmentRelation(_)
        | PipelineTraceValue::ClassSetRow(_)
        | PipelineTraceValue::AbsentMemberFinding(_)
        | PipelineTraceValue::DetachedTaskTransfer(_)
        | PipelineTraceValue::ProcedureEffect(_)
        | PipelineTraceValue::CallableSignature(_)
        | PipelineTraceValue::LiteralOccurrence(_)
        | PipelineTraceValue::CallableMetrics(_)
        | PipelineTraceValue::SignatureParameter(_)
        | PipelineTraceValue::DecoratedParameter(_)
        | PipelineTraceValue::CallableApplicability(_)
        | PipelineTraceValue::OverloadSelection(_)
        | PipelineTraceValue::MemberSelection(_)
        | PipelineTraceValue::DispatchOutcome(_)
        | PipelineTraceValue::MemberFamily(_)
        | PipelineTraceValue::MemberFamilyEdge(_)
        | PipelineTraceValue::PythonHierarchyFact(_)
        | PipelineTraceValue::LexicalScope(_)
        | PipelineTraceValue::ResolutionCandidate(_)
        | PipelineTraceValue::CandidateHop(_)
        | PipelineTraceValue::GenerationSite(_)
        | PipelineTraceValue::Export(_)
        | PipelineTraceValue::DeclarationState(_)
        | PipelineTraceValue::ReferenceEdge(_)
        | PipelineTraceValue::StateEvent(_)
        | PipelineTraceValue::BindingInitializerCall(_)
        | PipelineTraceValue::FieldWrite(_)
        | PipelineTraceValue::FieldRead(_)
        | PipelineTraceValue::FlowRelation(_)
        | PipelineTraceValue::ControlRelation(_)
        | PipelineTraceValue::BranchRelation(_)
        | PipelineTraceValue::ContractCase(_)
        | PipelineTraceValue::ValueTransfer(_)
        | PipelineTraceValue::GuardedPath(_)
        | PipelineTraceValue::LoopRelation(_)
        | PipelineTraceValue::Directive(_)
        | PipelineTraceValue::CppExpression(_)
        | PipelineTraceValue::FailureHandlerState(_)
        | PipelineTraceValue::StatementReachability(_)
        | PipelineTraceValue::PendingCleanupFlow(_)
        | PipelineTraceValue::PythonRuleFact(_)
        | PipelineTraceValue::Guard(_)
        | PipelineTraceValue::LockHeld(_)
        | PipelineTraceValue::SourceSet(_)
        | PipelineTraceValue::BuildTarget(_)
        | PipelineTraceValue::FileTargetOwnership(_)
        | PipelineTraceValue::TopologyEdge(_)
        | PipelineTraceValue::BuildConfiguration(_)
        | PipelineTraceValue::RewritePath(_)
        | PipelineTraceValue::QualifiedPath(_)
        | PipelineTraceValue::PathSegment(_)
        | PipelineTraceValue::ConfigurationFact(_)
        | PipelineTraceValue::CrossDomain(_)
        | PipelineTraceValue::DependencyEvidence(_) => return Err(CorruptIntersectProduct),
    })
}

fn encode_trace_via(
    via: &PipelineVia,
) -> Result<IntersectTraceViaIdentity, CorruptIntersectProduct> {
    match via {
        PipelineVia::CallSite(value)
            if !value.0.caller.is_file_scope()
                && value.1 == CallBindingStatus::Unavailable
                && value.3.is_none()
                && value.4.is_none()
                && value.5 == CallSiteIdentityFacts::default() =>
        {
            Ok(IntersectTraceViaIdentity::CallSite {
                rel_path: rel_path_string(&value.0.file),
                site_id: value.2.clone(),
                start_byte: value.0.range.start_byte,
                end_byte: value.0.range.end_byte,
                caller_id: value.0.caller.declaration_id().to_string(),
                callee_rel_path: rel_path_string(value.0.callee.source()),
                callee_id: value.0.callee.declaration_id().to_string(),
            })
        }
        PipelineVia::CallSite(_) => Err(CorruptIntersectProduct),
        PipelineVia::ReferenceSite(_) => Err(CorruptIntersectProduct),
    }
}

fn resolve_intersect_step_slot<'a>(
    plan: &'a crate::query::CodeQueryPlan,
    source_path: &[usize],
    index: usize,
) -> Option<&'a crate::query::QueryStep> {
    let mut current = plan;
    for &branch in source_path {
        let crate::query::CodeQueryPlanSource::Set { branches, .. } = &current.source else {
            return None;
        };
        current = branches.get(branch)?;
    }
    current.steps.get(index)
}

// Every native variant must choose a persisted shape before admission.

trait ContinuationRows {
    type Item;
    fn detailed_mut(&mut self) -> &mut DetailedQueryResult<Self::Item>;
}
impl ContinuationRows for DetailedCodeQueryResult {
    type Item = CodeQueryResultItem;
    fn detailed_mut(&mut self) -> &mut DetailedCodeQueryResult {
        self
    }
}
impl ContinuationRows for SelectorUnitExecution {
    type Item = SelectorResultItem;
    fn detailed_mut(&mut self) -> &mut DetailedSelectorResult {
        &mut self.detailed
    }
}

#[allow(clippy::too_many_arguments)]
pub fn continue_empty_operand_zero_backend(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    empty: CompleteEmptyFromOperandZero,
    scope: CodeQueryExecutionScope<'_>,
) -> IntersectContinuationResult {
    continue_empty_operand_zero_with_finalizer(
        access,
        analyzer,
        flow_state,
        workspace,
        query,
        limits,
        cancellation,
        seeds,
        empty,
        scope,
        PresentQueryRows,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn continue_selector_empty_operand_zero_backend(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    empty: CompleteEmptyFromOperandZero,
    scope: CodeQueryExecutionScope<'_>,
) -> SelectorContinuationResult {
    continue_empty_operand_zero_with_finalizer(
        access,
        analyzer,
        flow_state,
        workspace,
        query,
        limits,
        cancellation,
        seeds,
        empty,
        scope,
        ProjectSelectorRows,
    )
}

#[allow(clippy::too_many_arguments)]
fn continue_empty_operand_zero_with_finalizer<F: QueryRowsFinalizer>(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    empty: CompleteEmptyFromOperandZero,
    scope: CodeQueryExecutionScope<'_>,
    finalizer: F,
) -> QueryContinuationResult<F::Output>
where
    F::Output: ContinuationRows,
{
    let PlanPartitioning::Prefix { cut } = PlanPartitioning::classify_for_prefix(&query.plan)
    else {
        panic!("empty operand continuation requires a prefix cut");
    };
    assert!(matches!(
        cut.operator(&query.plan),
        SetOperator::Intersect | SetOperator::Except
    ));
    assert_eq!(empty.probes.len(), seeds.len());
    let operands = cut.operands(&query.plan);
    let prefixes = seeds
        .iter()
        .cloned()
        .zip(empty.probes)
        .map(|(seed, (probe, reads))| {
            assert!(probe.rows.is_empty() && !probe.truncated);
            assert_eq!(probe.completion, CodeQueryCompletion::Complete);
            assert!(matches!(probe.gap_receipt, GapReceipt::NoGap));
            let mut slots = operands
                .iter()
                .map(|operand| {
                    let branch_query = CodeQuery {
                        plan: operand.clone(),
                        limit: usize::MAX,
                        ..query.clone()
                    };
                    let branch_plan = select_physical_plan(
                        &branch_query,
                        UnionExecutionStrategy::Sequential,
                        1,
                        0,
                    )
                    .expect("eligible operand has a physical plan");
                    vec![0; branch_plan.step_output_caps().len()]
                })
                .collect::<Vec<_>>();
            match &probe.budgeted_work.step_outputs {
                Some(counts) => {
                    assert_eq!(slots[0].len(), counts.len());
                    slots[0] = counts.clone();
                }
                // A stopped probe counted nothing, and a product built from it
                // is incomplete and never stored.
                None => assert!(
                    probe.completion != CodeQueryCompletion::Complete,
                    "an uncounted probe carries its own incompleteness"
                ),
            }
            let mut status = probe.depth_bound_status;
            let mut depth_answers = probe.depth_answers;
            let rewrites = rebased_traversal_keys(
                &operands[0],
                &authored_subplan_path(&query.plan, &operands[0]),
            );
            for answer in &mut depth_answers {
                if let Some(key) = rewrites.get(&answer.traversal) {
                    answer.traversal = key.clone();
                }
            }
            for operand in operands[1..]
                .iter()
                .filter(|_| scope.computes_depth_bound_status())
            {
                depth_answers.extend(skipped_depth_answers_at(
                    operand,
                    &authored_subplan_path(&query.plan, operand),
                ));
            }
            if scope.computes_depth_bound_status()
                && operands[1..]
                    .iter()
                    .any(super::query_plan_has_bounded_call_step)
            {
                join_depth_bound_status(&mut status, Some(EXACT_SHORT_CIRCUIT_DEPTH_STATUS));
            }
            let mut product = IntersectPrefixProduct::from_backend_parts(
                access,
                BackendBox::new(IntersectPrefixPayload {
                    seed,
                    operands: vec![Vec::new(); operands.len()],
                    reservation: MemoryReservation::empty(),
                    allocation_budget: None,
                    operand_step_outputs: slots,
                }),
                probe.work,
                probe.budgeted_work,
                probe.completion,
                status,
                depth_answers,
                probe.diagnostics,
                reads,
                true,
                probe.reuse,
            );
            product.gap_sites = probe.gap_sites;
            product
        })
        .collect();
    continue_intersect_prefix_with_finalizer(
        access,
        analyzer,
        flow_state,
        workspace,
        query,
        limits,
        cancellation,
        seeds,
        prefixes,
        scope,
        finalizer,
    )
}

/// Merge every seed's native operands in whole-run order, evaluate the
/// intersect once, then let the physical executor run the ancestor suffix.
#[allow(clippy::too_many_arguments)]
pub fn continue_intersect_prefix_backend(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    prefixes: Vec<IntersectPrefixProduct>,
    scope: CodeQueryExecutionScope<'_>,
) -> IntersectContinuationResult {
    continue_intersect_prefix_with_finalizer(
        access,
        analyzer,
        flow_state,
        workspace,
        query,
        limits,
        cancellation,
        seeds,
        prefixes,
        scope,
        PresentQueryRows,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn continue_selector_intersect_prefix_backend(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    prefixes: Vec<IntersectPrefixProduct>,
    scope: CodeQueryExecutionScope<'_>,
) -> SelectorContinuationResult {
    continue_intersect_prefix_with_finalizer(
        access,
        analyzer,
        flow_state,
        workspace,
        query,
        limits,
        cancellation,
        seeds,
        prefixes,
        scope,
        ProjectSelectorRows,
    )
}

#[allow(clippy::too_many_arguments)]
fn continue_intersect_prefix_with_finalizer<F: QueryRowsFinalizer>(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    mut prefixes: Vec<IntersectPrefixProduct>,
    scope: CodeQueryExecutionScope<'_>,
    finalizer: F,
) -> QueryContinuationResult<F::Output>
where
    F::Output: ContinuationRows,
{
    let crate::query::PlanPartitioning::Prefix { cut } =
        PlanPartitioning::classify_for_prefix(&query.plan)
    else {
        panic!("intersect continuation requires an eligible cut");
    };
    // Structural seeds use relative-path string order, which differs from
    // ProjectFile's component order for paths such as stats.rs/stats/client.rs.
    assert_eq!(seeds, plan_seed_files(&query.plan, seeds));
    assert!(seeds.windows(2).all(|pair| pair[0] != pair[1]));
    let mut reuse = prefixes
        .iter()
        .fold(ReuseVerdict::Content, |reuse, prefix| {
            reuse.join(prefix.reuse)
        });
    let mut diagnostics = Vec::new();
    let mut charged_work = CodeQueryExecutionWork::default();
    let mut charged_budgeted = CodeQueryBudgetedWork::default();
    let mut depth_bound_status = if seeds.is_empty() && scope.computes_depth_bound_status() {
        empty_partition_depth_status(&query.plan)
    } else {
        None
    };
    let mut depth_answers = prefixes
        .iter()
        .flat_map(|prefix| prefix.depth_answers.iter().cloned())
        .collect::<Vec<_>>();
    let mut prefix_sites = GapSiteAccumulator::default();
    for prefix in &prefixes {
        prefix_sites.merge(prefix.gap_sites.clone());
        if prefix.depth_answers.is_empty() {
            join_depth_bound_status(&mut depth_bound_status, prefix.depth_bound_status);
        }
        charged_work = charged_work.saturating_add(prefix.work);
        charged_budgeted = charged_budgeted.saturating_add(&prefix.budgeted_work);
    }
    join_depth_bound_status(
        &mut depth_bound_status,
        reconciled_depth_status(&depth_answers),
    );
    let complete = prefixes.len() == seeds.len()
        && prefixes.iter().zip(seeds).all(|(prefix, seed)| {
            // A prefix whose reads were never observed has no read proof at
            // all; a refused one still has its reads and its exact rows.
            prefix
                .backend()
                .downcast_ref::<IntersectPrefixPayload>()
                .is_some_and(|payload| payload.seed == *seed)
                && prefix.completion == CodeQueryCompletion::Complete
                && !prefix.reads.is_empty()
        });
    if !complete || cancellation.is_some_and(CancellationToken::is_cancelled) {
        // Withholding the continuation does not create a second cause when a
        // prefix already reported why its rows could not be enumerated. A
        // missing seed or read proof is a separate discovery failure.
        let missing_proof = prefixes.len() != seeds.len()
            || prefixes.iter().zip(seeds).any(|(prefix, seed)| {
                prefix
                    .backend()
                    .downcast_ref::<IntersectPrefixPayload>()
                    .is_none_or(|payload| payload.seed != *seed)
                    || prefix.reads.is_empty()
            });
        let unreported_prefix = prefixes.iter().any(|prefix| {
            prefix.completion != CodeQueryCompletion::Complete
                && !prefix.diagnostics.iter().any(|diagnostic| {
                    matches!(
                        diagnostic.impact,
                        CodeQueryDiagnosticImpact::Incomplete | CodeQueryDiagnosticImpact::Invalid
                    )
                })
        });
        let gap_sites = prefix_sites;
        for prefix in prefixes {
            diagnostics.extend(prefix.diagnostics);
        }
        if missing_proof
            || unreported_prefix
            || cancellation.is_some_and(CancellationToken::is_cancelled)
        {
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: if cancellation.is_some_and(CancellationToken::is_cancelled) {
                Incompleteness::Operational(DerivationExecutionCause::Cancelled)
            } else {
                diagnostics.iter().find_map(|d| d.incompleteness.execution_cause()).map_or(Incompleteness::Content, Incompleteness::Operational)
            },
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message:
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("intersect continuation withheld because a seed prefix or read proof is incomplete"),
            source: None,
            related: Vec::new(),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
            }));
        }
        // Unseen seed members can cancel an available local witness. A
        // withheld global traversal has no complete membership proof.
        if scope.computes_depth_bound_status()
            && super::query_plan_has_bounded_call_step(&query.plan)
        {
            depth_bound_status = Some(DepthBoundStatus::Unknown);
        }
        return QueryContinuationResult {
            detailed: None,
            gap_sites,
            completion: code_query_completion(true, &diagnostics),
            depth_bound_status,
            diagnostics: diagnostics.into(),
            work: charged_work,
            budgeted_work: charged_budgeted,
            reuse,
        };
    }
    let budget = scope
        .execution_memory_budget()
        .cloned()
        .unwrap_or_else(|| ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None));
    let mut merged_operands = Vec::new();
    let merge = (|| {
        for prefix in &mut prefixes {
            prefix.bind_rows_to_budget(access, &budget)?;
        }
        for (branch, plan) in cut.operands(&query.plan).iter().enumerate() {
            let mut rows = Vec::new();
            let mut reservation = MemoryReservation::new(Arc::clone(&budget));
            for prefix in &mut prefixes {
                let payload = prefix.payload_mut(access);
                let operand = &mut payload.operands[branch];
                for row in &*operand {
                    payload
                        .reservation
                        .transfer_to(row.tracked_bytes, &mut reservation);
                }
                rows.append(operand);
            }
            if PlanPartitioning::classify(plan).is_seed_union() {
                // Stable sorting preserves seed and scan order within
                // each nested branch. Move the traces to the deduplication
                // table so the original charges cover their payloads.
                let mut ordered: Vec<_> =
                    std::mem::take(&mut rows).into_iter().enumerate().collect();
                ordered.sort_by(|(_, left), (_, right)| {
                    left.traces
                        .first()
                        .map(|trace| &trace.branch[1..])
                        .cmp(&right.traces.first().map(|trace| &trace.branch[1..]))
                });
                let mut index_reservation = MemoryReservation::new(Arc::clone(&budget));
                let mut seed_cache = SeedMemo::default();
                let mut traces_by_key: HashMap<PipelineKey, Vec<(usize, PipelineTrace)>> =
                    HashMap::default();
                let mut indexes = HashMap::default();
                for (index, mut row) in ordered {
                    traces_by_key.entry(row.value.key()).or_default().extend(
                        std::mem::take(&mut row.traces)
                            .into_iter()
                            .map(|trace| (index, trace)),
                    );
                    let charged = row.tracked_bytes;
                    merge_pipeline_row_with_reserved_bytes(
                        &mut rows,
                        &mut indexes,
                        row,
                        &mut reservation,
                        &mut index_reservation,
                        charged,
                        &mut seed_cache,
                    )?;
                }
                for row in &mut rows {
                    let mut traces = traces_by_key
                        .remove(&row.value.key())
                        .expect("merged union row has input traces");
                    traces.sort_by(|left, right| {
                        left.1.branch[1..]
                            .cmp(&right.1.branch[1..])
                            .then_with(|| left.0.cmp(&right.0))
                    });
                    row.provenance_truncated |= traces.len() > MAX_PROVENANCE_TRACES;
                    row.traces = traces
                        .into_iter()
                        .take(MAX_PROVENANCE_TRACES)
                        .map(|(_, trace)| trace)
                        .collect();
                    refresh_pipeline_row_bytes(row);
                }
                let bytes = rows.iter().map(|row| row.tracked_bytes).sum::<usize>();
                if bytes > reservation.bytes() {
                    reservation.reserve(bytes - reservation.bytes())?;
                } else {
                    reservation.release(reservation.bytes() - bytes);
                }
            }
            merged_operands.push(PlanExecution::new(rows, false, reservation));
        }
        Ok::<_, MemoryBudgetExceeded>(())
    })();
    if let Err(exceeded) = merge {
        push_memory_budget_diagnostic(&mut diagnostics, exceeded, "intersect_replay");
        charged_budgeted.peak_tracked_bytes = charged_budgeted
            .peak_tracked_bytes
            .max(budget.local_peak_bytes());
        reuse.join_in(ReuseVerdict::ExecutionDependent(
            ExecutionCause::BudgetRefusal,
        ));
        return QueryContinuationResult {
            detailed: None,
            gap_sites: prefix_sites,
            completion: code_query_completion(true, &diagnostics),
            depth_bound_status: depth_bound_status.map(|_| DepthBoundStatus::Unknown),
            diagnostics: diagnostics.into(),
            work: charged_work,
            budgeted_work: charged_budgeted,
            reuse,
        };
    }
    if scope.computes_depth_bound_status()
        && let Some(empty) = merged_operands
            .iter()
            .position(|operand| operand.rows.is_empty())
        && empty_operand_ends_set(cut.operator(&query.plan), empty)
    {
        // Capture evaluates all operands. Only their merged, certified prefix
        // can reproduce the whole executor's exact short-circuit.
        replace_skipped_depth_answers(
            &mut depth_answers,
            &query.plan,
            &cut.operands(&query.plan)[empty + 1..],
        );
        depth_bound_status = reconciled_depth_status(&depth_answers);
        for prefix in &prefixes {
            if prefix.depth_answers.is_empty() {
                join_depth_bound_status(&mut depth_bound_status, prefix.depth_bound_status);
            }
        }
    }
    let mut row_keys = Vec::new();
    let mut prefix_work = CodeQueryExecutionWork::default();
    let mut prefix_budgeted = CodeQueryBudgetedWork::default();
    for prefix in &prefixes {
        prefix_work = prefix_work.saturating_add(prefix.work);
        prefix_budgeted.admission = prefix_budgeted
            .admission
            .saturating_add(prefix.budgeted_work.admission);
        prefix_budgeted.provenance_steps = prefix_budgeted
            .provenance_steps
            .saturating_add(prefix.budgeted_work.provenance_steps);
        prefix_budgeted.import_files_resolved = prefix_budgeted
            .import_files_resolved
            .saturating_add(prefix.budgeted_work.import_files_resolved);
        prefix_budgeted.import_edges_resolved = prefix_budgeted
            .import_edges_resolved
            .saturating_add(prefix.budgeted_work.import_edges_resolved);
    }
    let Some(suffix_limits) = remaining_unit_limits(limits, &prefix_work, &prefix_budgeted) else {
        push_unit_budget_diagnostic(&mut diagnostics, limits, &prefix_work, &prefix_budgeted);
        if scope.computes_depth_bound_status()
            && super::query_plan_has_bounded_call_step(&query.plan)
            && depth_bound_status != Some(DepthBoundStatus::Reached)
        {
            depth_bound_status = Some(DepthBoundStatus::Unknown);
        }
        return QueryContinuationResult {
            detailed: None,
            gap_sites: prefix_sites,
            completion: code_query_completion(true, &diagnostics),
            depth_bound_status,
            diagnostics: diagnostics.into(),
            work: charged_work,
            budgeted_work: charged_budgeted,
            reuse,
        };
    };
    let mut continued = execute_unit_with_finalizer(
        analyzer,
        flow_state,
        workspace,
        query,
        suffix_limits,
        cancellation,
        scope
            .with_execution_memory_budget(budget)
            .with_intersect_operands(merged_operands),
        &mut row_keys,
        None,
        OwnerProofEligibility::SyntheticOperand,
        finalizer,
    );
    let detailed = continued.detailed_mut();
    detailed.budgeted_work.peak_tracked_bytes = detailed
        .budgeted_work
        .peak_tracked_bytes
        .max(charged_budgeted.peak_tracked_bytes);
    let whole_plan = select_physical_plan(query, UnionExecutionStrategy::Sequential, 1, 0)
        .expect("eligible intersect has a physical plan");
    let mut cut_node = whole_plan.node(whole_plan.root()).dependencies()[0];
    while matches!(
        whole_plan.node(cut_node).operator(),
        PhysicalQueryOperator::PipelineStep
    ) {
        cut_node = whole_plan.node(cut_node).dependencies()[0];
    }
    assert_eq!(
        whole_plan.node(cut_node).operator(),
        match cut.operator(&query.plan) {
            SetOperator::Union => PhysicalQueryOperator::SequentialUnion,
            SetOperator::Intersect => PhysicalQueryOperator::SequentialIntersection,
            SetOperator::Except => PhysicalQueryOperator::SequentialExcept,
        }
    );
    // The injected cut output is charged while rendering the continuation so
    // its retained rows have budget evidence. The ordinary set operator does
    // not add that charge to published work.
    // A suffix that stopped before it counted any step charged no injected cut
    // output, and it carries its own typed incompleteness.
    if let Some(counts) = &detailed.budgeted_work.step_outputs {
        detailed.work.pipeline_rows = detailed
            .work
            .pipeline_rows
            .saturating_sub(counts[cut_node.index()]);
    } else {
        assert!(
            detailed.result.completion() != CodeQueryCompletion::Complete,
            "an uncounted suffix carries its own incompleteness"
        );
    }
    for (branch, operand) in cut.operands(&query.plan).iter().enumerate() {
        let branch_query = CodeQuery {
            plan: operand.clone(),
            limit: usize::MAX,
            ..query.clone()
        };
        let branch_plan =
            select_physical_plan(&branch_query, UnionExecutionStrategy::Sequential, 1, 0)
                .expect("eligible operand has a physical plan");
        for prefix in &prefixes {
            let slots = &prefix.payload().operand_step_outputs[branch];
            let mut pending = vec![(
                branch_plan.node(branch_plan.root()).dependencies()[0],
                whole_plan.node(cut_node).dependencies()[branch],
            )];
            while let Some((source, target)) = pending.pop() {
                if let Some(counts) = detailed.budgeted_work.step_outputs.as_mut() {
                    counts[target.index()] =
                        counts[target.index()].saturating_add(slots[source.index()]);
                }
                let source_children = branch_plan.node(source).dependencies();
                let target_children = whole_plan.node(target).dependencies();
                assert_eq!(source_children.len(), target_children.len());
                pending.extend(
                    source_children
                        .iter()
                        .copied()
                        .zip(target_children.iter().copied()),
                );
            }
        }
    }
    for prefix in &prefixes {
        detailed.work = detailed.work.saturating_add(prefix.work);
        detailed.budgeted_work.admission = detailed
            .budgeted_work
            .admission
            .saturating_add(prefix.budgeted_work.admission);
        detailed.budgeted_work.provenance_steps = detailed
            .budgeted_work
            .provenance_steps
            .saturating_add(prefix.budgeted_work.provenance_steps);
        detailed.budgeted_work.import_files_resolved = detailed
            .budgeted_work
            .import_files_resolved
            .saturating_add(prefix.budgeted_work.import_files_resolved);
        detailed.budgeted_work.import_edges_resolved = detailed
            .budgeted_work
            .import_edges_resolved
            .saturating_add(prefix.budgeted_work.import_edges_resolved);
        // The continuation ran no seed (its operands were injected), so its
        // own count is a measured zero and the prefixes carry the candidates.
        detailed.budgeted_work.candidate_sites = detailed
            .budgeted_work
            .candidate_sites
            .zip(prefix.budgeted_work.candidate_sites)
            .map(|(total, prefix)| total.saturating_add(prefix));
    }
    for branch in 0..cut.operands(&query.plan).len() {
        for prefix in &prefixes {
            diagnostics.extend(
                prefix
                    .diagnostics
                    .iter()
                    .filter(|diagnostic| diagnostic.branch.first() == Some(&branch))
                    .cloned(),
            );
        }
    }
    for prefix in &prefixes {
        diagnostics.extend(
            prefix
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.branch.is_empty())
                .cloned(),
        );
    }
    let mut diagnostics: QueryDiagnostics = diagnostics.into();
    diagnostics.append(std::mem::take(&mut detailed.result.diagnostics));
    detailed.result.diagnostics = diagnostics.clone();
    let suffix_depth_status = if detailed.depth_answers.is_empty() {
        detailed.result.depth_bound_status
    } else {
        None
    };
    detailed.depth_answers.extend(depth_answers);
    join_depth_bound_status(&mut depth_bound_status, suffix_depth_status);
    join_depth_bound_status(
        &mut depth_bound_status,
        reconciled_depth_status(&detailed.depth_answers),
    );
    detailed.result.depth_bound_status = depth_bound_status;
    let completion = detailed
        .gap_receipt
        .effective_completion(detailed.result.completion());
    if detailed.result.depth_bound_status == Some(DepthBoundStatus::NotReached)
        && !matches!(
            completion,
            CodeQueryCompletion::Complete | CodeQueryCompletion::ProvenSubset { .. }
        )
    {
        // Reconciliation must preserve the whole executor's uncertainty when
        // a later suffix stops before completion.
        detailed.result.depth_bound_status = Some(DepthBoundStatus::Unknown);
    }
    reuse.join_in(detailed.reuse);
    QueryContinuationResult {
        gap_sites: prefix_sites,
        reuse,
        depth_bound_status: detailed.result.depth_bound_status,
        detailed: Some(continued),
        completion,
        diagnostics,
        work: charged_work,
        budgeted_work: charged_budgeted,
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only refusal source standing in for an unrecorded read in a prefix.
    pub(crate) static REFUSE_INTERSECT_PREFIX: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Execute every operand below a root intersect for one narrowed seed. The
/// returned port preserves native values and branch order for continuation.
/// A caller must still prove complete seed enumeration before reuse.
#[allow(clippy::too_many_arguments)]
pub fn execute_intersect_prefix_backend(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> IntersectPrefixProduct {
    let build = scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            execute_intersect_prefix_backend_once(
                access,
                analyzer,
                flow_state.clone(),
                workspace,
                query,
                limits,
                cancellation,
                scope.clone(),
            )
        },
        || match workspace {
            Some(workspace) => {
                workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait)
            }
            None => {
                analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait)
            }
        },
        |outcome, mut result| {
            if matches!(
                outcome,
                crate::analyzer::i_analyzer::RustPlacementRetryUnready::InvalidatedAfterEnsure
            ) {
                withhold_invalidated_intersect_prefix(access, analyzer, cancellation, &mut result);
            }
            (result, true)
        },
    )
}

pub(in crate::structural::search) fn withhold_invalidated_intersect_prefix(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
    result: &mut IntersectPrefixProduct,
) {
    result.completion = CodeQueryCompletion::Incomplete {
        codes: vec![CodeQueryDiagnosticCode::SemanticProviderFailed],
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        result.completion = CodeQueryCompletion::Cancelled;
    }
    let refusal = rust_placement_unready_result(
        analyzer,
        crate::analyzer::i_analyzer::RustPlacementRetryUnready::InvalidatedAfterEnsure,
    );
    result
        .diagnostics
        .extend(refusal.diagnostics.semantic().iter().cloned());
    result.reads_closed = false;
    let payload = result.payload_mut(access);
    for rows in &mut payload.operands {
        rows.clear();
    }
    payload.reservation = MemoryReservation::empty();
    result
        .reuse
        .join_in(ReuseVerdict::ExecutionDependent(ExecutionCause::Other));
}

#[allow(clippy::too_many_arguments)]
fn execute_intersect_prefix_backend_once(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> IntersectPrefixProduct {
    let crate::query::PlanPartitioning::Prefix { cut } =
        PlanPartitioning::classify_for_prefix(&query.plan)
    else {
        panic!("intersect prefix requires an eligible cut");
    };
    assert_eq!(
        scope.seed_files().expect("prefix requires one seed").len(),
        1
    );
    let seed_file = scope.seed_files().expect("one seed")[0].clone();
    let ledger = std::sync::Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let _read_scope = crate::analyzer::AnalyzerQueryScope::with_read_ledger(
        analyzer,
        std::sync::Arc::clone(&ledger),
    );
    // Continuation checks the current seed list and merges every seed's operand
    // rows on each run. Membership therefore needs no per-prefix read key.
    // Pin this seed's content even when its operands produce no other reads.
    let seed_read = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| {
            provider.structural_language()
                == crate::analyzer::languages::analyzed_file_language(&seed_file)
        })
        .and_then(|provider| provider.structural_file_read_key(&seed_file))
        .expect("prefix seed must have a structural file read key");
    analyzer.record_read(seed_read);
    #[cfg(test)]
    if REFUSE_INTERSECT_PREFIX.with(std::cell::Cell::get) {
        analyzer.refuse_read_reuse();
    }
    let allocation_budget = scope
        .execution_memory_budget()
        .cloned()
        .unwrap_or_else(|| ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None));
    let scope = scope.with_execution_memory_budget(Arc::clone(&allocation_budget));
    let capture = CapturedOperands::new(None);
    let mut prefix_query = query.clone();
    prefix_query.plan.steps.clear();
    prefix_query.limit = usize::MAX;
    let mut row_keys = Vec::new();
    let detailed = execute_unit_with_finalizer(
        analyzer,
        flow_state,
        workspace,
        &prefix_query,
        limits,
        cancellation,
        scope.with_intersect_prefix_capture(Arc::clone(&capture)),
        &mut row_keys,
        None,
        OwnerProofEligibility::SyntheticOperand,
        ProjectSelectorRows,
    )
    .detailed;
    ledger.join_verdict(detailed.reuse);
    let captured = capture
        .rows
        .lock()
        .expect("prefix capture lock is not poisoned")
        .take()
        .unwrap_or_default();
    let mut reservation = MemoryReservation::empty();
    let mut contributions = GapSiteContributions::default();
    let operands: Vec<_> = captured
        .into_iter()
        .map(|mut branch| {
            contributions.merge(std::mem::take(&mut branch.gap_sites));
            branch.reservation.take_into(&mut reservation);
            branch.rows
        })
        .collect();
    let physical = select_physical_plan(&prefix_query, UnionExecutionStrategy::Sequential, 1, 0)
        .expect("eligible intersect has a physical plan");
    let cut_node = physical.node(physical.root()).dependencies()[0];
    assert_eq!(
        physical.node(cut_node).operator(),
        match cut.operator(&query.plan) {
            SetOperator::Union => PhysicalQueryOperator::SequentialUnion,
            SetOperator::Intersect => PhysicalQueryOperator::SequentialIntersection,
            SetOperator::Except => PhysicalQueryOperator::SequentialExcept,
        }
    );
    assert!(
        detailed.budgeted_work.step_outputs.is_some()
            || detailed.result.completion() != CodeQueryCompletion::Complete,
        "an uncounted prefix carries its own incompleteness"
    );
    let mut operand_step_outputs = Vec::with_capacity(cut.operands(&query.plan).len());
    for (branch, operand) in cut.operands(&query.plan).iter().enumerate() {
        let branch_query = CodeQuery {
            plan: operand.clone(),
            limit: usize::MAX,
            ..query.clone()
        };
        let branch_plan =
            select_physical_plan(&branch_query, UnionExecutionStrategy::Sequential, 1, 0)
                .expect("eligible operand has a physical plan");
        let mut slots = vec![0_u64; branch_plan.step_output_caps().len()];
        let mut pending = vec![(
            branch_plan.node(branch_plan.root()).dependencies()[0],
            physical.node(cut_node).dependencies()[branch],
        )];
        while let Some((source, target)) = pending.pop() {
            if let Some(counts) = &detailed.budgeted_work.step_outputs {
                slots[source.index()] = counts[target.index()];
            }
            pending.extend(
                branch_plan
                    .node(source)
                    .dependencies()
                    .iter()
                    .copied()
                    .zip(physical.node(target).dependencies().iter().copied()),
            );
        }
        operand_step_outputs.push(slots);
    }
    let complete = detailed.result.completion() == CodeQueryCompletion::Complete
        && operands.len() == cut.operands(&query.plan).len();
    let reads_closed =
        ledger.is_bounded() && ledger.first_refusal().is_none() && !ledger.is_empty();
    let mut gap_sites = detailed.gap_sites.clone();
    gap_sites.merge(contributions.into_sample());
    let mut product = IntersectPrefixProduct::from_backend_parts(
        access,
        BackendBox::new(IntersectPrefixPayload {
            seed: seed_file,
            operands,
            reservation,
            allocation_budget: Some(allocation_budget),
            operand_step_outputs,
        }),
        detailed.work,
        detailed.budgeted_work,
        if complete {
            CodeQueryCompletion::Complete
        } else {
            CodeQueryCompletion::Incomplete {
                codes: vec![CodeQueryDiagnosticCode::SemanticResultsOmitted],
            }
        },
        detailed.result.depth_bound_status,
        detailed.depth_answers,
        detailed.result.diagnostics.into_semantic(),
        ledger.keys(),
        reads_closed,
        detailed.reuse,
    );
    product.gap_sites = gap_sites;
    product
}

/// The two retained-prefix captures a scope carries for the executor. A named
/// struct, not a bare `Mutex` behind the scope's opaque handle, so the
/// workspace-authority census still sees the lock it guards.
pub(super) struct CapturedOperands {
    pub(super) rows: Mutex<Option<Vec<PlanExecution>>>,
}

impl CapturedOperands {
    pub(super) fn new(rows: Option<Vec<PlanExecution>>) -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(rows),
        })
    }
}

/// The executor's retained-prefix hooks on the contract crate's scope.
pub(super) trait ScopeBackendExt: Sized {
    fn with_intersect_operands(self, rows: Vec<PlanExecution>) -> Self;
    fn intersect_operands_retain_artifacts(&self) -> bool;
    fn take_intersect_operands(&self) -> Option<Vec<PlanExecution>>;
    fn with_intersect_prefix_capture(self, capture: Arc<CapturedOperands>) -> Self;
    fn intersect_prefix_capture(&self) -> Option<&CapturedOperands>;
}

impl ScopeBackendExt for CodeQueryExecutionScope<'_> {
    fn with_intersect_operands(mut self, rows: Vec<PlanExecution>) -> Self {
        self.backend_state_mut().intersect_operands =
            Some(BackendArc::new(CapturedOperands::new(Some(rows))));
        self
    }

    fn intersect_operands_retain_artifacts(&self) -> bool {
        self.backend_state()
            .intersect_operands
            .as_ref()
            .is_some_and(|operands| {
                pipeline_rows_retain_semantic_artifact(
                    operands
                        .downcast_ref::<CapturedOperands>()
                        .expect("intersect operands hold CapturedOperands")
                        .rows
                        .lock()
                        .expect("operand lock is not poisoned")
                        .as_ref()
                        .expect("operands not yet consumed")
                        .iter()
                        .flat_map(|operand| &operand.rows),
                )
            })
    }

    fn take_intersect_operands(&self) -> Option<Vec<PlanExecution>> {
        self.backend_state()
            .intersect_operands
            .as_ref()
            .map(|operands| {
                operands
                    .downcast_ref::<CapturedOperands>()
                    .expect("intersect operands hold CapturedOperands")
                    .rows
                    .lock()
                    .expect("operand lock is not poisoned")
                    .take()
                    .expect("operands consumed once")
            })
    }

    fn with_intersect_prefix_capture(mut self, capture: Arc<CapturedOperands>) -> Self {
        self.backend_state_mut().intersect_prefix_capture = Some(BackendArc::new(capture));
        self
    }

    fn intersect_prefix_capture(&self) -> Option<&CapturedOperands> {
        self.backend_state()
            .intersect_prefix_capture
            .as_ref()
            .map(|capture| {
                capture
                    .downcast_ref::<CapturedOperands>()
                    .expect("prefix capture holds CapturedOperands")
            })
    }
}

/// Execute one evaluation unit: `query` over exactly `scope`'s seed files.
///
/// This is `execute_code_query_detailed_eager_index` with a seed scope: the
/// `EagerAuto` access mode and full result detail the policy match path uses,
/// so a unit and the whole execution it partitions agree on everything except
/// which files the seed enumeration walked. The result carries each rendered
/// row's dedup key and evidence projection, every budgeted counter lane, and
/// the completion the whole run would derive, which is everything
/// [`merge_unit_rows`] needs.
///
/// `workspace` is the generation-bound workspace oracles, when the caller
/// holds them. It is not a mode: it is exactly the difference between
/// `execute_code_query_detailed_eager_index` and its `_workspace` sibling, and
/// a unit must run under whichever of the two its whole execution would have
/// used, or its rows would not be that execution's rows.
pub(crate) fn execute_code_query_unit_backend(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> UnitExecutionResult {
    let build = scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    *crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            Box::new(execute_code_query_unit_backend_once(
                analyzer,
                flow_state.clone(),
                workspace,
                query,
                limits,
                cancellation,
                scope.clone(),
            ))
        },
        || match workspace {
            Some(workspace) => {
                workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait)
            }
            None => {
                analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait)
            }
        },
        |outcome, _| {
            (
                Box::new(finish_unexecuted_query(
                    ProjectUnitOnlyRows,
                    rust_placement_unready_result(analyzer, outcome),
                    query,
                    &scope,
                )),
                false,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_code_query_unit_backend_once(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    mut scope: CodeQueryExecutionScope<'_>,
) -> UnitExecutionResult {
    if PlanPartitioning::classify(&query.plan).is_seed_union()
        && let Some(seed_files) = scope.seed_files()
    {
        assert_eq!(
            seed_files.len(),
            1,
            "a seed-union unit must narrow exactly one seed file"
        );
        if !PlanPartitioning::union_has_post_merge_suffix(&query.plan) {
            return execute_seed_union_unit(
                analyzer,
                flow_state.clone(),
                workspace,
                query,
                limits,
                cancellation,
                scope,
            );
        }
    }
    // A per-file unit lifts the result cap, because the merge applies it to
    // the union of every file's rows. A whole-workspace call (a widened
    // policy) is the whole execution itself and keeps the cap.
    let unit_query = if scope.seed_files().is_some()
        && (PlanPartitioning::classify(&query.plan) == PlanPartitioning::BySeedSetUnion
            || (PlanPartitioning::classify(&query.plan).is_seed_union()
                && PlanPartitioning::union_has_post_merge_suffix(&query.plan)))
    {
        Some(CodeQuery {
            limit: usize::MAX,
            ..query.clone()
        })
    } else {
        None
    };
    let except_left = scope.capture_except_left(query);
    let mut row_keys = Vec::new();
    let executed = execute_unit_with_finalizer(
        analyzer,
        flow_state.clone(),
        workspace,
        unit_query.as_ref().unwrap_or(query),
        limits,
        cancellation,
        scope,
        &mut row_keys,
        None,
        OwnerProofEligibility::QueryResult,
        ProjectQueryUnitRows {
            seed_scan_ledger: None,
            gap_contributions: None,
        },
    );
    drop(executed.detailed);
    let mut unit = executed.unit;
    unit.release_selector_detail_charge();
    unit.except_left_complete_empty = except_left
        .and_then(|capture| *capture.lock().expect("except capture lock is not poisoned"));
    unit
}

/// Name an exhausted unit budget as the cause of a truncated merge whose
/// remaining physical limits left no room for further units.
pub(crate) fn push_unit_budget_diagnostic_backend(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    limits: CodeQueryExecutionLimits,
    work: &CodeQueryExecutionWork,
    budgeted: &CodeQueryBudgetedWork,
) {
    let remaining = |cap: usize, used: u64| used >= cap as u64;
    let mut projected = CodeQueryExecutionBudget::default();
    // No new charge was attempted: the next unit could not start. Name only
    // lanes with no remaining allowance and leave the attempted charge absent.
    if remaining(
        limits.max_scanned_files,
        work.scanned_files.max(budgeted.import_files_resolved),
    ) {
        projected.scanned_files = limits.max_scanned_files.saturating_add(1);
    }
    if remaining(limits.max_scanned_source_bytes, work.scanned_source_bytes) {
        projected.scanned_source_bytes = limits.max_scanned_source_bytes.saturating_add(1);
    }
    if remaining(
        limits.max_fact_nodes,
        work.fact_nodes.saturating_add(work.examined_references),
    ) {
        projected.fact_nodes = limits.max_fact_nodes.saturating_add(1);
    }
    if remaining(
        limits.max_pipeline_rows,
        work.pipeline_rows
            .max(budgeted.provenance_steps)
            .max(budgeted.import_edges_resolved),
    ) {
        projected.pipeline_rows = limits.max_pipeline_rows.saturating_add(1);
    }
    let mut refused = Vec::new();
    let consumed = CodeQueryExecutionBudget {
        scanned_files: usize::try_from(work.scanned_files.max(budgeted.import_files_resolved))
            .unwrap_or(usize::MAX),
        scanned_source_bytes: usize::try_from(work.scanned_source_bytes).unwrap_or(usize::MAX),
        fact_nodes: usize::try_from(work.fact_nodes).unwrap_or(usize::MAX),
        examined_references: usize::try_from(work.examined_references).unwrap_or(usize::MAX),
        pipeline_rows: usize::try_from(
            work.pipeline_rows
                .max(budgeted.provenance_steps)
                .max(budgeted.import_edges_resolved),
        )
        .unwrap_or(usize::MAX),
        ..Default::default()
    };
    push_budget_diagnostic(
        &mut refused,
        &projected,
        limits,
        Some(&consumed),
        "unit_admission",
    );
    for diagnostic in &mut refused {
        for root in &mut diagnostic.exhausted_roots {
            root.charge = None;
        }
    }
    for diagnostic in refused {
        merge_budget_diagnostic(diagnostics, diagnostic);
    }
}

/// Report units or leaves omitted after a physical allowance ran out.
pub(crate) fn push_skipped_unit_diagnostic_backend(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    skipped: usize,
    limits: CodeQueryExecutionLimits,
    work: &CodeQueryExecutionWork,
    budgeted: &CodeQueryBudgetedWork,
) {
    push_unit_budget_diagnostic_backend(diagnostics, limits, work, budgeted);
    let diagnostic = diagnostics
        .iter_mut()
        .find(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted)
        .expect("budget diagnostic was installed");
    diagnostic.message = diagnostic
        .message
        .clone()
        .with_reserved_suffix(format_args!("; skipped {skipped} units"));
}

fn traversal_key(plan: &CodeQueryPlan, position: usize, path: &[usize]) -> String {
    crate::structural::execution::plan::depth_bound_traversal_key(plan, position, path)
}

fn leaf_traversal_rewrites(
    original: &CodeQueryPlan,
    leaf: &CodeQueryPlan,
    path: &[usize],
) -> HashMap<String, String> {
    let mut current = original;
    let mut current_path = Vec::new();
    let mut inherited = Vec::new();
    for &branch in path {
        let mut suffix = (0..current.steps.len())
            .map(|position| traversal_key(current, position, &current_path))
            .collect::<Vec<_>>();
        suffix.extend(inherited);
        inherited = suffix;
        let CodeQueryPlanSource::Set { branches, .. } = &current.source else {
            unreachable!("union branch path addresses a set")
        };
        current = &branches[branch];
        current_path.push(branch);
    }
    let mut rewrites = rebased_traversal_keys(leaf, path);
    let local_count = leaf.steps.len() - inherited.len();
    for (offset, global) in inherited.into_iter().enumerate() {
        rewrites.insert(traversal_key(leaf, local_count + offset, &[]), global);
    }
    rewrites
}

/// Rewrite the step attribution of diagnostics raised by a step the leaf
/// inherited from an ancestor union, so a leaf reports the same
/// `(branch, step_index)` as the whole execution, where that step runs once
/// after its union at the ancestor's own branch path.
pub(super) fn rebase_inherited_step_diagnostics(
    original: &CodeQueryPlan,
    leaf_path: &[usize],
    local_step_count: usize,
    diagnostics: &mut [CodeQueryDiagnostic],
) {
    // The leaf's inherited steps are the deepest ancestor's first.
    let mut ancestors = Vec::new();
    let mut current = original;
    for (depth, &branch) in leaf_path.iter().enumerate() {
        ancestors.push((current.steps.len(), &leaf_path[..depth]));
        let CodeQueryPlanSource::Set { branches, .. } = &current.source else {
            unreachable!("union branch path addresses a set")
        };
        current = &branches[branch];
    }
    ancestors.reverse();
    for diagnostic in diagnostics {
        let Some(index) = diagnostic.step_index else {
            continue;
        };
        // A diagnostic of a plan nested in the leaf, such as a branch of a
        // call-reachability source union, carries a longer branch and
        // indexes that nested plan's own steps, so it is not inherited.
        debug_assert!(diagnostic.branch.starts_with(leaf_path));
        if index < local_step_count || diagnostic.branch.len() != leaf_path.len() {
            continue;
        }
        let mut offset = index - local_step_count;
        for &(step_count, ancestor_path) in &ancestors {
            if offset < step_count {
                diagnostic.step_index = Some(offset);
                diagnostic.branch = ancestor_path.to_vec();
                break;
            }
            offset -= step_count;
        }
    }
}

// A Files receipt has already reconciled every producer event with its raw
// diagnostics. Unknown may include a hidden cause and is never discharged.
fn qualifying_only_receipt(receipt: &GapReceipt, diagnostics: &[CodeQueryDiagnostic]) -> bool {
    match receipt {
        GapReceipt::NoGap => !diagnostics.iter().any(|d| {
            matches!(
                d.impact,
                CodeQueryDiagnosticImpact::Incomplete | CodeQueryDiagnosticImpact::Invalid
            )
        }),
        GapReceipt::Gap(GapAttribution::Files(_) | GapAttribution::FilesWithCauses { .. }) => {
            diagnostics
                .iter()
                .any(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete)
                && diagnostics.iter().all(|d| {
                    d.impact != CodeQueryDiagnosticImpact::Invalid
                        && (d.impact != CodeQueryDiagnosticImpact::Incomplete
                            || d.code == CodeQueryDiagnosticCode::QualifyingTypeUnresolved)
                })
        }
        GapReceipt::Gap(GapAttribution::Unknown | GapAttribution::UnknownWithCauses(_)) => false,
    }
}

/// Execute one eligible union unit leaf by leaf, preserving branch rows until
/// the global unit merge. A leaf receives no result limit of its own: the
/// query's limit is a cap on the union after all branches have been composed.
fn execute_seed_union_unit(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> UnitExecutionResult {
    let leaves = PlanPartitioning::union_leaf_plans(&query.plan)
        .expect("seed-union execution requires an eligible union plan");
    let budget = scope
        .execution_memory_budget()
        .cloned()
        .unwrap_or_else(|| ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None));
    let memory_peak = budget.begin_scope_peak();
    let mut reservation = MemoryReservation::new(budget.clone());
    let mut rows = Vec::new();
    let mut work = CodeQueryExecutionWork::default();
    let mut budgeted_work = CodeQueryBudgetedWork::default();
    let mut diagnostics = Vec::new();
    let mut gap_receipt = GapReceipt::NoGap;
    let mut gap_contributions = GapSiteContributions::default();
    let mut qualifying_only = true;
    let mut truncated = false;
    let mut reuse = ReuseVerdict::Content;
    // Every leaf of a union is an anchor. Their counts cannot be added, because
    // one site two leaves both select counts once in the whole execution.
    let mut candidate_sites: Option<HashSet<SeedSite>> = Some(HashSet::default());

    let mut depth_answers = Vec::new();
    let mut depth_bound_status = None;
    let mut seed_scan_ledger = SeedScanLedger::default();

    let leaf_count = leaves.len();
    for (index, (leaf, branch_path, inherited_suffix_steps)) in leaves.into_iter().enumerate() {
        let remaining =
            if seed_scan_ledger.scanned.is_empty() && seed_scan_ledger.fully_charged.is_empty() {
                remaining_unit_limits(limits, &work, &budgeted_work)
            } else {
                remaining_seed_union_leaf_limits(limits, &budgeted_work)
            };
        let Some(remaining) = remaining else {
            push_skipped_unit_diagnostic(
                &mut diagnostics,
                leaf_count - index,
                limits,
                &work,
                &budgeted_work,
            );
            truncated = true;
            // A skipped leaf selected candidates nobody counted.
            candidate_sites = None;
            if scope.computes_depth_bound_status() {
                depth_answers.extend(unknown_depth_answers(&query.plan));
            }
            break;
        };
        let leaf_query = CodeQuery {
            schema_version: query.schema_version,
            plan: leaf,
            // A branch cannot apply the union's global result cap. The
            // physical pipeline cap still bounds intermediate output.
            limit: usize::MAX,
            result_detail: query.result_detail,
            execution_mode: query.execution_mode,
        };
        let mut row_keys = Vec::new();
        let mut leaf_scope = CodeQueryExecutionScope::for_seed_files_with_branch_path(
            scope
                .seed_files()
                .expect("a seed-union unit requires narrowed seed files"),
            scope
                .workspace_files()
                .expect("a seed-union unit requires whole-workspace files"),
            &branch_path,
        )
        .with_execution_memory_budget(budget.clone())
        .with_refusal_subject_limit(scope.refusal_subject_limit)
        .with_depth_bound_status(scope.computes_depth_bound_status())
        .with_barrier_out_at_sinks(scope.barrier_out_at_sinks)
        .with_native_producer_observer_from(&scope)
        .with_shared_call_target_outcomes_from(&scope)
        .with_spelling_inputs_from(&scope);
        leaf_scope.reachability_operands = scope.reachability_operands.clone();
        let leaf_scope = leaf_scope
            .with_inherited_suffix_steps(inherited_suffix_steps)
            .with_depth_key_rewrites(Arc::new(leaf_traversal_rewrites(
                &query.plan,
                &leaf_query.plan,
                &branch_path,
            )));
        let executed = execute_unit_with_finalizer(
            analyzer,
            flow_state.clone(),
            workspace,
            &leaf_query,
            remaining,
            cancellation,
            leaf_scope,
            &mut row_keys,
            None,
            OwnerProofEligibility::SyntheticOperand,
            ProjectQueryUnitRows {
                seed_scan_ledger: Some(&mut seed_scan_ledger),
                gap_contributions: Some(&mut gap_contributions),
            },
        );
        let detailed = executed.detailed;
        let mut leaf_result = executed.unit;
        // A seed union is not an audited owner-preserving query shape; its
        // synthetic leaf must not create the narrower proof at all.
        debug_assert!(leaf_result.gap_receipt.affected_branch_owners().is_none());
        // Keep the conservative boundary even in builds without assertions.
        if leaf_result.gap_receipt.affected_branch_owners().is_some() {
            leaf_result.gap_receipt = GapReceipt::Gap(GapAttribution::Unknown);
        }
        qualifying_only &=
            qualifying_only_receipt(&leaf_result.gap_receipt, &leaf_result.diagnostics);
        gap_receipt = gap_receipt.union(std::mem::replace(
            &mut leaf_result.gap_receipt,
            GapReceipt::NoGap,
        ));
        match (
            candidate_sites.as_mut(),
            leaf_result.budgeted_work.candidate_sites,
        ) {
            (Some(sites), Some(_)) => {
                sites.extend(detailed.candidate_sites().into_iter().flatten().cloned())
            }
            _ => candidate_sites = None,
        }
        if leaf_result.depth_answers.is_empty() {
            join_depth_bound_status(&mut depth_bound_status, leaf_result.depth_bound_status);
        }
        depth_answers.append(&mut leaf_result.depth_answers);
        work = work.saturating_add(leaf_result.work);
        budgeted_work.admission = budgeted_work
            .admission
            .saturating_add(leaf_result.budgeted_work.admission);
        budgeted_work.provenance_steps = budgeted_work
            .provenance_steps
            .saturating_add(leaf_result.budgeted_work.provenance_steps);
        budgeted_work.import_files_resolved = budgeted_work
            .import_files_resolved
            .saturating_add(leaf_result.budgeted_work.import_files_resolved);
        budgeted_work.import_edges_resolved = budgeted_work
            .import_edges_resolved
            .saturating_add(leaf_result.budgeted_work.import_edges_resolved);
        // A leaf that stopped before it counted its steps leaves its slots
        // unknown, and so the whole unit's.
        match (
            budgeted_work.step_outputs.as_mut(),
            leaf_result.budgeted_work.step_outputs,
        ) {
            (Some(counts), Some(leaf_counts)) => counts.extend(leaf_counts),
            _ => budgeted_work.step_outputs = None,
        }
        rebase_inherited_step_diagnostics(
            &query.plan,
            &branch_path,
            leaf_query.plan.steps.len() - inherited_suffix_steps,
            &mut leaf_result.diagnostics,
        );
        let mut byte_refusal = leaf_result.diagnostics.iter().any(is_pipeline_byte_refusal);
        diagnostics.append(&mut leaf_result.diagnostics);
        truncated |= leaf_result.truncated;
        reuse.join_in(leaf_result.reuse);
        budgeted_work.peak_tracked_bytes = budgeted_work
            .peak_tracked_bytes
            .max(leaf_result.budgeted_work.peak_tracked_bytes);
        drop(detailed);
        if let Some(leaf_reservation) = leaf_result.memory_reservation.take() {
            let mut leaf_reservation =
                Arc::into_inner(leaf_reservation).expect("leaf reservation is uniquely owned");
            let retained_bytes = leaf_result
                .rows
                .iter()
                .map(estimated_unit_row_bytes_backend)
                .sum();
            leaf_reservation.release(leaf_reservation.bytes().saturating_sub(retained_bytes));
            let uncharged = retained_bytes - leaf_reservation.bytes();
            match leaf_reservation.reserve(uncharged) {
                Ok(()) => {
                    leaf_reservation.take_into(&mut reservation);
                    rows.append(&mut leaf_result.rows);
                }
                Err(exceeded) => {
                    push_memory_budget_diagnostic(&mut diagnostics, exceeded, "seed_union_merge");
                    byte_refusal = true;
                }
            }
        } else {
            assert!(leaf_result.rows.is_empty(), "unexecuted leaf has no rows");
        }
        if byte_refusal {
            truncated = true;
            reuse.join_in(ReuseVerdict::ExecutionDependent(
                ExecutionCause::BudgetRefusal,
            ));
            brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
            candidate_sites = None;
            if scope.computes_depth_bound_status() && index + 1 < leaf_count {
                depth_answers.extend(unknown_depth_answers(&query.plan));
            }
            break;
        }
    }

    if !GapEvidence::qualifying_diagnostics_fit(&diagnostics) {
        qualifying_only = false;
        gap_receipt = gap_receipt.union(GapReceipt::Gap(GapAttribution::Unknown));
    }
    let qualifying_evidence = if qualifying_only
        && !truncated
        && matches!(
            gap_receipt,
            GapReceipt::Gap(GapAttribution::Files(_) | GapAttribution::FilesWithCauses { .. })
        ) {
        let evidence = GapEvidence::from_replayed(&gap_receipt, &diagnostics);
        if evidence.accounts_for_qualifying_diagnostics(&diagnostics) {
            Some(evidence)
        } else {
            gap_receipt = GapReceipt::Gap(GapAttribution::Unknown);
            None
        }
    } else {
        None
    };
    super::execution::discharge_decided_qualifying_sites(
        unit_qualifying_sites(&rows, &diagnostics),
        &mut diagnostics,
        0,
    );
    if let Some(evidence) = qualifying_evidence {
        gap_receipt = evidence.after_qualifying_discharge(&diagnostics).0;
    }

    // Skipped suffix leaves still occupy their physical-plan counter slots.
    if let Some(counts) = budgeted_work.step_outputs.as_mut() {
        counts.resize(unit_step_output_caps(query).len(), 0);
    }
    budgeted_work.candidate_sites =
        candidate_sites.map(|sites| u64::try_from(sites.len()).unwrap_or(u64::MAX));
    join_depth_bound_status(
        &mut depth_bound_status,
        reconciled_depth_status(&depth_answers),
    );
    if memory_peak.replay_unproven() {
        let refusal = ReuseVerdict::ExecutionDependent(ExecutionCause::ReuseRefused);
        reuse.join_in(refusal);
        analyzer.refuse_read_reuse();
        analyzer.join_reuse_verdict(refusal);
    }
    budgeted_work.peak_tracked_bytes = budgeted_work
        .peak_tracked_bytes
        .max(memory_peak.additional_bytes());
    let completion = code_query_completion(truncated, &diagnostics);
    if truncated || matches!(gap_receipt, GapReceipt::NoGap) {
        gap_receipt = gap_receipt.union(GapReceipt::from_completion(&completion));
    }
    UnitExecutionResult {
        except_left_complete_empty: None,
        rows,
        work,
        budgeted_work,
        gap_receipt,
        gap_sites: gap_contributions.into_sample(),
        completion,
        depth_bound_status,
        depth_answers,
        diagnostics,
        truncated,
        reuse,
        memory_reservation: Some(Arc::new(reservation)),
    }
    .checked_gap_receipt()
}

/// Execute one selector unit: `query` over exactly `scope`'s seed files, under
/// the caller's own semantic ledgers.
///
/// This is
/// [`execute_code_query_detailed_eager_index_workspace_with_semantic_receipt`]
/// with a seed scope and a unit projection, which is exactly what a policy
/// selector compiled one seed file at a time needs: the receipt is what lets
/// the session charge each unit's semantic work cumulatively, in seed order,
/// so the compile's remaining budget after the last unit is the budget one
/// whole-workspace selector execution would have left.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_code_query_selector_unit_backend(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: super::CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    scope: CodeQueryExecutionScope<'_>,
) -> SelectorUnitExecution {
    let build = scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        workspace.analyzer(),
        cancellation,
        || {
            execute_code_query_selector_unit_backend_once(
                workspace,
                flow_state.clone(),
                query,
                limits,
                root_allotment,
                cancellation,
                parent_semantic,
                parent_execution,
                artifact_leases.clone(),
                scope.clone(),
            )
        },
        || workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait),
        |outcome, _| {
            (
                finish_unexecuted_query(
                    ProjectSelectorRows,
                    rust_placement_unready_result(workspace.analyzer(), outcome),
                    query,
                    &scope,
                ),
                false,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_code_query_selector_unit_backend_once(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: super::CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    mut scope: CodeQueryExecutionScope<'_>,
) -> SelectorUnitExecution {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    let except_left = scope.capture_except_left(query);
    let mut executed = execute_detailed_selector_unit(
        workspace,
        flow_state.clone(),
        query,
        limits,
        root_allotment,
        cancellation,
        parent_semantic,
        parent_execution,
        artifact_leases,
        scope,
    );
    executed.unit.except_left_complete_empty = except_left
        .and_then(|capture| *capture.lock().expect("except capture lock is not poisoned"));
    executed
}

/// The detailed execution one selector unit runs, with its rows' dedup keys.
///
/// The whole-workspace sibling is
/// `execute_code_query_detailed_eager_index_workspace_with_semantic_receipt`;
/// only the seed scope and the dedup keys differ, and both must stay that way
/// or a unit would not be a partition of the execution it replaces.
#[allow(clippy::too_many_arguments)]
fn execute_detailed_selector_unit(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: super::CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    scope: CodeQueryExecutionScope<'_>,
) -> SelectorUnitExecution {
    let parent_scope = parent_semantic.scope_snapshot();
    let (execution_before, execution_child) =
        parent_execution.fork_with_materialized_file_limit(limits.semantic.max_materialized_files);
    let query_scope = AnalyzerQueryScope::new(workspace.analyzer());
    let token = query_scope.token();
    let access_mode = super::eager_structural_access_mode();
    execute_query_rows_with_finalizer(
        workspace.analyzer(),
        token,
        None,
        Some(workspace),
        Some(flow_state.into()),
        None,
        0,
        query,
        limits,
        cancellation,
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        access_mode,
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        Some(SemanticQueryContinuation {
            parent_scope,
            child_semantic_limits: parent_semantic.remaining(),
            root_allotment,
            execution_before,
            execution_child,
            artifact_leases,
        }),
        None,
        scope,
        None,
        None,
        EdgeTraversalCache::default(),
        OwnerProofEligibility::QueryResult,
        ProjectSelectorRows,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_unit_with_finalizer<F: QueryRowsFinalizer>(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
    row_keys: &mut Vec<UnitRowKey>,
    native_rows: Option<&mut PlanExecution>,
    owner_proof_eligibility: OwnerProofEligibility,
    finalizer: F,
) -> F::Output {
    let query_scope = AnalyzerQueryScope::new(analyzer);
    let token = query_scope.token();
    let access_mode = super::eager_structural_access_mode();
    execute_query_rows_with_finalizer(
        analyzer,
        token,
        None,
        workspace,
        Some(flow_state.into()),
        None,
        0,
        query,
        limits,
        cancellation,
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        access_mode,
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        None,
        None,
        scope,
        Some(row_keys),
        native_rows,
        EdgeTraversalCache::default(),
        owner_proof_eligibility,
        finalizer,
    )
}

/// Execute one whole policy query without applying partition-local cap rules
/// and without constructing site presentation. Seed scope remains explicit.
#[allow(clippy::too_many_arguments)]
pub fn execute_code_query_semantic_unit_in_scope(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> SelectorUnitExecution {
    let build = scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            execute_unit_with_finalizer(
                analyzer,
                flow_state.clone(),
                workspace,
                query,
                limits,
                cancellation,
                scope.clone(),
                &mut Vec::new(),
                None,
                OwnerProofEligibility::QueryResult,
                ProjectSelectorRows,
            )
        },
        || match workspace {
            Some(workspace) => {
                workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait)
            }
            None => {
                analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait)
            }
        },
        |outcome, _| {
            (
                finish_unexecuted_query(
                    ProjectSelectorRows,
                    rust_placement_unready_result(analyzer, outcome),
                    query,
                    &scope,
                ),
                false,
            )
        },
    )
}

/// Execute one whole policy query directly into `UnitExecutionResult` without
/// allocating `SelectorResultItem` or retaining a parallel
/// `Vec<DetailedCodeQueryEvidence>`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_code_query_unit_only_in_scope_backend(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> UnitExecutionResult {
    let build = scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            execute_unit_with_finalizer(
                analyzer,
                flow_state.clone(),
                workspace,
                query,
                limits,
                cancellation,
                scope.clone(),
                &mut Vec::new(),
                None,
                OwnerProofEligibility::QueryResult,
                ProjectUnitOnlyRows,
            )
        },
        || match workspace {
            Some(workspace) => {
                workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait)
            }
            None => {
                analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait)
            }
        },
        |outcome, _| {
            (
                finish_unexecuted_query(
                    ProjectUnitOnlyRows,
                    rust_placement_unready_result(analyzer, outcome),
                    query,
                    &scope,
                ),
                false,
            )
        },
    )
}

/// Builder for one `UnitRowKey` arm.
struct UnitRowKeyBuilder {
    arm: &'static str,
    parts: Vec<Box<str>>,
}

/// Start one key arm.
fn key(arm: &'static str) -> UnitRowKeyBuilder {
    UnitRowKeyBuilder {
        arm,
        parts: Vec::new(),
    }
}

impl UnitRowKeyBuilder {
    fn text(mut self, value: impl AsRef<str>) -> Self {
        self.parts.push(Box::from(value.as_ref()));
        self
    }

    /// Another family's complete key, length-prefixed so two nested keys
    /// cannot run into each other.
    fn nested(mut self, inner: UnitRowKey) -> Self {
        let (arm, parts) = inner.into_parts();
        self.parts.push(arm);
        self.parts.push(Box::from(parts.len().to_string()));
        self.parts.extend(parts);
        self
    }

    /// A component whose only rendering is its variant name.
    ///
    /// Used exclusively for field-less enumerations, whose `Debug` output is
    /// that name. Never for a value that carries a path, a root, or a handle.
    fn variant(self, value: impl std::fmt::Debug) -> Self {
        self.text(format!("{value:?}"))
    }

    fn number(self, value: impl std::fmt::Display) -> Self {
        self.text(value.to_string())
    }

    fn flag(self, value: bool) -> Self {
        self.text(if value { "true" } else { "false" })
    }

    /// A file, as its workspace-relative path: the one spelling of a file that
    /// is the same in every workspace holding the same content.
    fn path(self, file: &ProjectFile) -> Self {
        self.text(rel_path_string(file))
    }

    /// A declaration, as its content-derived declaration id.
    fn declaration(self, unit: &CodeUnit) -> Self {
        self.text(unit.declaration_id().as_str())
    }

    fn range(self, range: Range) -> Self {
        self.text(format!(
            "{}:{}:{}:{}",
            range.start_byte, range.end_byte, range.start_line, range.end_line
        ))
    }

    /// An optional component. `None` renders empty and `Some` renders with a
    /// leading `=`, so no value can collide with the absence of one.
    fn optional(self, value: Option<impl AsRef<str>>) -> Self {
        match value {
            Some(value) => self.text(format!("={}", value.as_ref())),
            None => self.text(""),
        }
    }

    fn declaration_value(self, value: &DeclarationValue) -> Self {
        // A declaration's stable row identity is the declaration and the range
        // it covers. The optional leaf kind a structural projection proved is
        // presentation metadata the executor merges into the surviving row, so
        // projecting it here would key two spellings of one declaration apart
        // again at the unit boundary.
        self.declaration(&value.unit).range(value.range)
    }

    fn call_site_value(self, value: &CallSiteValue) -> Self {
        let CallSiteValue(site, _, _, _, _, _, _, _, _, _, _) = value;
        // A call site is identified by the exact call expression it covers and
        // the two declarations it connects, independent of producer-specific
        // binding, identity facts, materialized target evidence, or closure
        // provenance (#15124). Source-backed dispatch can publish several
        // unmaterialized external or unresolved arms at one expression with the
        // same placeholder callee, so retain per-arm target evidence only for
        // unmaterialized arms.
        let key = self
            .path(&site.file)
            .range(site.range)
            .declaration(&site.caller)
            .declaration(&site.callee);
        match value.unmaterialized_target_evidence() {
            None => key,
            Some(target) => key
                .text("target")
                .optional(target.target_id.as_deref())
                .optional(target.target_fq_name.as_deref())
                .optional(target.boundary_kind)
                .text(target.proof)
                .text(target.completeness)
                .text(target.coverage)
                .optional(target.reason.as_deref()),
        }
    }

    fn finish(self) -> UnitRowKey {
        UnitRowKey::new(Box::from(self.arm), self.parts)
    }
}

/// Project one pipeline dedup key onto stable identities.
///
/// Exhaustive by construction: a new row family cannot reach the merge with a
/// key that silently equals another family's.
pub(super) fn unit_row_key(key_value: &PipelineKey) -> UnitRowKey {
    match key_value {
        PipelineKey::Pair(pair) => key("pair")
            .nested(unit_row_key(&pair[0]))
            .nested(unit_row_key(&pair[1]))
            .finish(),
        PipelineKey::StructuralMatch(file, node, reported_range) => key("structural_match")
            .path(file)
            .number(node)
            .optional(reported_range.map(|range| {
                format!(
                    "{}:{}:{}:{}",
                    range.start_byte, range.end_byte, range.start_line, range.end_line
                )
            }))
            .finish(),
        PipelineKey::Declaration(value) => key("declaration").declaration_value(value).finish(),
        PipelineKey::Semantic(value) => semantic_unit_row_key(value),
        PipelineKey::File(file) => key("file").path(file).finish(),
        PipelineKey::DependencyEvidence(id) => key("dependency_evidence").text(id).finish(),
        PipelineKey::ConfigurationFact(value) => key("configuration_fact")
            .path(&value.file)
            .number(value.fact_index)
            .finish(),
        PipelineKey::CrossDomain(value) => {
            let fact_key = |fact: &ConfigurationFactKey| {
                unit_row_key(&PipelineKey::ConfigurationFact(fact.clone()))
            };
            match value.as_ref() {
                CrossDomainKey::DependencyConfiguration(code, mapping) => key("cross_domain")
                    .text("dependency_configuration")
                    .nested(unit_row_key(code))
                    .text(mapping)
                    .finish(),
                CrossDomainKey::Correlated(code, fact) => key("cross_domain")
                    .text("correlated")
                    .nested(unit_row_key(code))
                    .nested(fact_key(fact))
                    .finish(),
                CrossDomainKey::ConfigurationCode(code, fact) => key("cross_domain")
                    .text("configuration_code")
                    .nested(unit_row_key(code))
                    .nested(fact_key(fact))
                    .finish(),
                CrossDomainKey::ConfigurationCodeAbsent(fact) => key("cross_domain")
                    .text("configuration_code_absent")
                    .nested(fact_key(fact))
                    .finish(),
                CrossDomainKey::CodeWitness(code) => key("cross_domain")
                    .text("code")
                    .nested(unit_row_key(code))
                    .finish(),
                CrossDomainKey::ConfigurationWitness(fact) => key("cross_domain")
                    .text("configuration")
                    .nested(fact_key(fact))
                    .finish(),
            }
        }
        PipelineKey::ReferenceSite(site) => key("reference_site")
            .path(&site.file)
            .range(site.range)
            .declaration_value(&site.target)
            .optional(
                site.enclosing
                    .as_ref()
                    .map(|enclosing| enclosing.unit.declaration_id().as_str().to_string()),
            )
            .text(site.usage_kind.wire_label())
            .text(usage_proof_label(site.proof))
            .finish(),
        PipelineKey::CallSite(value) => key("call_site").call_site_value(value).finish(),
        PipelineKey::ExpressionSite(value) => {
            let builder = key("expression_site")
                .call_site_value(&value.call_site)
                .range(value.range);
            match &value.input {
                ExpressionInput::Receiver => builder.text("receiver").finish(),
                ExpressionInput::Parameter {
                    index,
                    actual_written_position,
                    actual_name,
                    ..
                } => builder
                    .text("parameter")
                    .number(*index)
                    .optional(actual_written_position.map(|pos| pos.to_string()))
                    .optional(actual_name.as_deref())
                    .finish(),
            }
        }
        PipelineKey::JsxAttributeValue(id) => key("jsx_attribute_value").text(id).finish(),
        PipelineKey::ReceiverAnalysis(operation, file, range) => key("receiver_analysis")
            .variant(operation)
            .path(file)
            .range(*range)
            .finish(),
        PipelineKey::MemberTargetAnalysis(operation, file, range) => key("member_target_analysis")
            .variant(operation)
            .path(file)
            .range(*range)
            .finish(),
        PipelineKey::ReceiverOutcome(file, id) => {
            key("receiver_outcome").path(file).text(id).finish()
        }
        PipelineKey::ReceiverEvidence(file, id) => {
            key("receiver_evidence").path(file).text(id).finish()
        }
        PipelineKey::PointsToCandidate(file, id) => {
            key("points_to_candidate").path(file).text(id).finish()
        }
        PipelineKey::FieldWriteValue(file, id) => {
            key("field_write_value").path(file).text(id).finish()
        }
        PipelineKey::RuntimeKeyedReadValue(id) => key("keyed_read_value").text(id).finish(),
        PipelineKey::CallShape(file, id) => key("call_shape").path(file).text(id).finish(),
        PipelineKey::CallArgumentGroup(file, id) => {
            key("call_argument_group").path(file).text(id).finish()
        }
        PipelineKey::CallArgument(file, id) => key("call_argument").path(file).text(id).finish(),
        PipelineKey::CallBinding(file, id) => key("call_binding").path(file).text(id).finish(),
        PipelineKey::CallEffect(file, id) => key("call_effect").path(file).text(id).finish(),
        PipelineKey::CallResultContract(file, id) => {
            key("call_result_contract").path(file).text(id).finish()
        }
        PipelineKey::CallResultObligation(file, id) => {
            key("call_result_obligation").path(file).text(id).finish()
        }
        PipelineKey::PythonRuleFact(_, id) => key("python_rule_fact").text(id).finish(),
        PipelineKey::ResultSubjectUse(id) => key("result_subject_use").text(id).finish(),
        PipelineKey::ResultContractUse(id) => key("result_contract_use").text(id).finish(),
        PipelineKey::ResultContractFailureUse(id) => {
            key("result_contract_failure_use").text(id).finish()
        }
        PipelineKey::NilnessOperation(id) => key("nilness_operation").text(id).finish(),
        PipelineKey::SwitchCoverage(id) => key("switch_coverage").text(id).finish(),
        PipelineKey::AssignmentRelation(id) => key("assignment_relation").text(id).finish(),
        PipelineKey::DetachedTaskTransfer(id) => key("detached_task_transfer").text(id).finish(),
        PipelineKey::ProcedureEffect(id) => key("procedure_effect").text(id).finish(),
        PipelineKey::CallableSignature(id) => key("callable_signature").text(id).finish(),
        PipelineKey::LiteralOccurrence(file, id) => {
            key("literal_occurrence").path(file).text(id).finish()
        }
        PipelineKey::CallableMetrics(id) => key("callable_metrics").text(id).finish(),
        PipelineKey::SignatureParameter(id) => key("signature_parameter").text(id).finish(),
        PipelineKey::DecoratedParameter(id) => key("decorated_parameter").text(id).finish(),
        PipelineKey::CallableApplicability(file, id) => {
            key("callable_applicability").path(file).text(id).finish()
        }
        PipelineKey::OverloadSelection(file, id) => {
            key("overload_selection").path(file).text(id).finish()
        }
        PipelineKey::MemberSelection(file, id) => {
            key("member_selection").path(file).text(id).finish()
        }
        PipelineKey::DispatchOutcome(file, id) => {
            key("dispatch_outcome").path(file).text(id).finish()
        }
        PipelineKey::DispatchTarget(file, id, root_id) => key("dispatch_target")
            .path(file)
            .text(id)
            .text(root_id)
            .finish(),
        PipelineKey::MemberFamily(id) => key("member_family").text(id).finish(),
        PipelineKey::MemberFamilyEdge(id) => key("member_family_edge").text(id).finish(),
        PipelineKey::PythonHierarchyFact(id) => key("python_hierarchy_fact").text(id).finish(),
        PipelineKey::Occurrence(occurrence) => key("occurrence")
            .path(&occurrence.file)
            .number(occurrence.node)
            .text(occurrence.role.label())
            .finish(),
        PipelineKey::LexicalScope(scope) => key("lexical_scope")
            .path(&scope.file)
            .number(scope.index)
            .finish(),
        PipelineKey::Binding(binding) => key("binding")
            .path(&binding.file)
            .number(binding.index)
            .flag(binding.shadowed)
            .optional(binding.reached_from.as_deref())
            .finish(),
        PipelineKey::ResolutionCandidate(candidate) => key("resolution_candidate")
            .path(&candidate.file)
            .number(candidate.node)
            .text(candidate.role.label())
            .number(candidate.ordinal)
            .finish(),
        PipelineKey::CandidateHop(hop) => key("candidate_hop")
            .path(&hop.file)
            .number(hop.node)
            .text(hop.role.label())
            .number(hop.ordinal)
            .number(hop.hop)
            .finish(),
        PipelineKey::GenerationSite(site) => key("generation_site")
            .path(&site.file)
            .number(site.index)
            .finish(),
        PipelineKey::Export(export) => key("export")
            .path(&export.file)
            .number(export.index)
            .finish(),
        PipelineKey::DeclarationState(state) => key("declaration_state")
            .path(&state.file)
            .number(state.index)
            .finish(),
        PipelineKey::ReferenceEdge(edge) => key("reference_edge")
            .path(&edge.file)
            .number(edge.start_byte)
            .number(edge.end_byte)
            .declaration(&edge.target)
            .optional(
                edge.source
                    .as_ref()
                    .map(|source| source.declaration_id().as_str().to_string()),
            )
            .text(edge.provenance.label())
            .finish(),
        PipelineKey::StateEvent(event) => key("state_event")
            .path(&event.file)
            .text(&event.procedure)
            .number(event.event)
            .finish(),
        PipelineKey::BindingInitializerCall(id) => {
            key("binding_initializer_call").text(id).finish()
        }
        PipelineKey::FieldWrite(id) => key("field_write").text(id).finish(),
        PipelineKey::FieldRead(id) => key("field_read").text(id).finish(),
        PipelineKey::FlowRelation(relation) => key("flow_relation")
            .path(&relation.file)
            .text(&relation.procedure)
            .number(relation.relation)
            .finish(),
        PipelineKey::ControlRelation(relation) => key("control_relation")
            .text(&relation.procedure)
            .text(relation.relation.label())
            .number(relation.source.index())
            .number(relation.target.index())
            .number(
                relation
                    .controlling_edge
                    .map_or(usize::MAX, |edge| edge.index()),
            )
            .finish(),
        PipelineKey::BranchRelation(_, id) => key("branch_relation").text(id).finish(),
        PipelineKey::GuardedPath(path_id) => key("guarded_path").text(path_id).finish(),
        PipelineKey::ContractCase(case_id) => key("contract_case").text(case_id).finish(),
        PipelineKey::ValueTransfer(id) => key("value_transfer").text(id).finish(),
        PipelineKey::LoopRelation(id) => key("loop_relation").text(id).finish(),
        PipelineKey::Directive(id) => key("directive").text(id).finish(),
        PipelineKey::CppExpression(id) => key("cpp_expression").text(id).finish(),
        PipelineKey::FailureHandlerState(_, id) => key("failure_handler_state").text(id).finish(),
        PipelineKey::StatementReachability(id) => key("statement_reachability").text(id).finish(),
        PipelineKey::PendingCleanupFlow(id) => key("pending_cleanup_flow").text(id).finish(),
        PipelineKey::LockHeld(id) => key("lock_held").text(id).finish(),
        PipelineKey::Guard(guard) => key("guard")
            .text(&guard.procedure)
            .number(guard.guard.index())
            .finish(),
        PipelineKey::SourceSet(entity) => key("source_set").text(&entity.id).finish(),
        PipelineKey::BuildTarget(entity) => key("build_target").text(&entity.id).finish(),
        PipelineKey::FileTargetOwnership(path, target) => key("file_target_ownership")
            .text(path)
            .text(target)
            .finish(),
        PipelineKey::TopologyEdge(edge) => key("topology_edge").text(&edge.id).finish(),
        PipelineKey::BuildConfiguration(id) => key("build_configuration").text(id).finish(),
        PipelineKey::ClassSetRow(id) => key("class_set_row").text(id).finish(),
        PipelineKey::AbsentMemberFinding(id) => key("absent_member_finding").text(id).finish(),
        PipelineKey::RewritePath(path) => key("rewrite_path")
            .path(&path.file)
            .number(path.index)
            .finish(),
        PipelineKey::QualifiedPath(path) => key("qualified_path")
            .path(&path.file)
            .number(path.terminal_node)
            .finish(),
        PipelineKey::PathSegment(segment) => key("path_segment")
            .path(&segment.file)
            .number(segment.path_terminal_node)
            .number(segment.ordinal)
            .finish(),
    }
}

/// Project one semantic dedup key onto its mount-free wire identity.
///
/// The three handle-bearing arms are keyed by the same public wire ids the
/// rendered rows publish, which fold the artifact's public fingerprint rather
/// than its mount-bearing durable key.
fn semantic_unit_row_key(key_value: &SemanticPipelineKey) -> UnitRowKey {
    match key_value {
        SemanticPipelineKey::ProgramPointReference(id) => {
            key("semantic_program_point").text(id.clone()).finish()
        }
        SemanticPipelineKey::ControlEdgeReference(id) => {
            key("semantic_control_edge").text(id.clone()).finish()
        }
        SemanticPipelineKey::ProcedureReference(reference) => key("semantic_procedure")
            .text(reference.public_digest().to_string())
            .finish(),
        SemanticPipelineKey::Procedure(handle) => key("semantic_procedure")
            .text(semantic::procedure_wire_id(handle))
            .finish(),
        SemanticPipelineKey::ProgramPoint(handle) => key("semantic_program_point")
            .text(semantic::program_point_wire_id(handle))
            .finish(),
        SemanticPipelineKey::ControlEdge(handle) => key("semantic_control_edge")
            .text(semantic::control_edge_wire_id(handle))
            .finish(),
        SemanticPipelineKey::CallResult(id) => key("semantic_call_result").text(id).finish(),
        SemanticPipelineKey::TypestateFinding(id) => {
            key("semantic_typestate_finding").text(id).finish()
        }
        SemanticPipelineKey::TypestateWitness(id) => {
            key("semantic_typestate_witness").text(id).finish()
        }
        SemanticPipelineKey::FlowEndpoint(id) => key("semantic_flow_endpoint").text(id).finish(),
        SemanticPipelineKey::FlowWitness(id) => key("semantic_flow_witness").text(id).finish(),
        SemanticPipelineKey::AbsentMemberWitness(id) => {
            key("semantic_absent_member_witness").text(id).finish()
        }
        SemanticPipelineKey::TaintFinding(id) => key("semantic_taint_finding").text(id).finish(),
        SemanticPipelineKey::RustMarkerImpl(id) => {
            key("semantic_rust_marker_impl").text(id).finish()
        }
        SemanticPipelineKey::RustPointerFinding(id) => {
            key("semantic_rust_pointer_finding").text(id).finish()
        }
    }
}

pub(super) fn join_depth_bound_status(
    target: &mut Option<DepthBoundStatus>,
    observed: Option<DepthBoundStatus>,
) {
    if let Some(observed) = observed {
        *target = Some(target.map_or(observed, |prior| prior.join(observed)));
    }
}

/// The physical counter layout of an ordinary operand plan, which runs
/// directly rather than through flattened per-seed union leaves.
pub(crate) fn ordinary_plan_step_output_caps(query: &CodeQuery) -> Vec<Option<StepOutputCap>> {
    select_physical_plan(query, UnionExecutionStrategy::Sequential, 1, 0)
        .expect("an executed ordinary operand has a physical plan")
        .step_output_caps()
}

/// Estimate all retained payloads of a projected unit row.
pub(crate) fn estimated_unit_row_bytes_backend(row: &UnitRow) -> usize {
    memory_accounting::unit_row_bytes(row)
}

pub(crate) fn unit_step_output_caps(query: &CodeQuery) -> Vec<Option<StepOutputCap>> {
    let partitioning = PlanPartitioning::classify(&query.plan);
    let union = partitioning.is_seed_union() || partitioning == PlanPartitioning::BySeedSetUnion;
    let flattened_union =
        partitioning.is_seed_union() && !PlanPartitioning::union_has_post_merge_suffix(&query.plan);
    let mut caps = Vec::new();
    let plans = if flattened_union {
        PlanPartitioning::union_leaf_plans(&query.plan)
            .expect("a seed union has flattened leaves")
            .into_iter()
            .map(|(plan, _, inherited)| {
                (
                    CodeQuery {
                        plan,
                        limit: usize::MAX,
                        ..query.clone()
                    },
                    inherited,
                )
            })
            .collect::<Vec<_>>()
    } else {
        vec![(
            if union {
                CodeQuery {
                    limit: usize::MAX,
                    ..query.clone()
                }
            } else {
                query.clone()
            },
            0,
        )]
    };
    for (query, inherited) in plans {
        let plan = select_physical_plan(&query, UnionExecutionStrategy::Sequential, 1, inherited)
            .expect("executed unit queries have valid physical plans");
        caps.extend(plan.step_output_caps().into_iter().map(|cap| {
            cap.map(|cap| {
                if flattened_union {
                    StepOutputCap::PipelineRows
                } else {
                    cap
                }
            })
        }));
    }
    caps
}

// With no seed files, executed traversals have empty bounded sets. Later
// intersect/except operands can still be skipped rather than executed.
fn empty_partition_depth_status(plan: &CodeQueryPlan) -> Option<DepthBoundStatus> {
    if !super::query_plan_has_bounded_call_step(plan) {
        return None;
    }
    // With zero units, both executed empty traversals and exact skips are NotReached.
    Some(DepthBoundStatus::NotReached)
}

/// Prefer a row over optional owner precision when both compete for the same
/// grant. Once discarded, later units must not reintroduce a partial proof.
fn retry_merge_row_without_owners<T>(
    mut reserve: impl FnMut() -> Result<T, MemoryBudgetExceeded>,
    gap_receipt: &mut GapReceipt,
    owner_reservation: &mut MemoryReservation,
    reuse: &mut ReuseVerdict,
) -> Result<T, MemoryBudgetExceeded> {
    match reserve() {
        Err(_)
            if gap_receipt.estimated_branch_owner_bytes() > 0 && owner_reservation.bytes() > 0 =>
        {
            gap_receipt.discard_branch_owners();
            owner_reservation.release_all();
            // dual-write: reuse
            brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
            reuse.join_in(ReuseVerdict::ExecutionDependent(
                ExecutionCause::BudgetRefusal,
            ));
            reserve()
        }
        result => result,
    }
}

#[cfg(test)]
thread_local! {
    static RAW_DRAIN_OBSERVATION: std::cell::Cell<Option<(usize, usize, usize, usize)>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn take_raw_drain_observation() -> Option<(usize, usize, usize, usize)> {
    RAW_DRAIN_OBSERVATION.with(|observation| observation.take())
}

/// Merge with the consumer's depth-completion setting, including when there
/// are no seed products from which that setting could be inferred.
pub(crate) fn merge_unit_rows_in_scope_backend(
    query: &CodeQuery,
    units: impl IntoIterator<Item = UnitExecutionResult>,
    scope: CodeQueryExecutionScope<'_>,
) -> MergedUnitRows {
    let mut gap_receipt = GapReceipt::NoGap;
    let mut gap_sites = GapSiteAccumulator::default();
    let mut items: Vec<UnitRowItem> = Vec::new();
    let mut evidence: Vec<UnitRowEvidence> = Vec::new();
    let mut indexes: HashMap<UnitRowKey, usize> = HashMap::default();
    let mut work = CodeQueryExecutionWork::default();
    let mut budgeted_work: Option<CodeQueryBudgetedWork> = None;
    let mut diagnostics: Vec<CodeQueryDiagnostic> = Vec::new();
    let mut truncated = false;
    let mut depth_bound_status = None;
    let mut any_units = false;
    let mut except_left_complete_empty = true;
    let mut depth_answers = Vec::new();
    let partitioning = PlanPartitioning::classify(&query.plan);
    let union = partitioning.is_seed_union() || partitioning == PlanPartitioning::BySeedSetUnion;
    let fair_share_divisor = match partitioning {
        PlanPartitioning::BySeedUnion
        | PlanPartitioning::BySeedSetUnion
        | PlanPartitioning::BySeedExcept => PlanPartitioning::fair_share_divisor(&query.plan)
            .expect("a seed-partitioned set has a checked fair-share divisor"),
        PlanPartitioning::BySeed | PlanPartitioning::Prefix { .. } | PlanPartitioning::Whole(_) => {
            1
        }
    };
    let mut step_output_caps = unit_step_output_caps(query);
    let budget = scope
        .execution_memory_budget()
        .cloned()
        .unwrap_or_else(ExecutionMemoryBudget::unlimited);
    let mut reservation = MemoryReservation::new(budget.clone());
    // Receipts can be the only retained payload (there may be no rows). Keep
    // their charge separate while union discards duplicate or widened owners.
    let mut owner_reservation = MemoryReservation::new(budget.clone());
    let mut byte_refusal = false;
    let mut raw_reservation = MemoryReservation::new(budget.clone());
    let mut raw_rows = Vec::new();
    let mut reuse = ReuseVerdict::Content;
    for mut unit in units {
        gap_sites.merge(std::mem::take(&mut unit.gap_sites));
        // A uniquely owned unit reservation combines its rows and receipt.
        // Separate the receipt share before changing the proof. A shared Arc
        // cannot donate or release another holder's charge.
        let mut input = unit
            .memory_reservation
            .and_then(Arc::into_inner)
            .unwrap_or_default();
        let mut incoming_owners = MemoryReservation::empty();
        let charged_owners = unit
            .gap_receipt
            .estimated_branch_owner_bytes()
            .min(input.bytes());
        input.transfer_to(charged_owners, &mut incoming_owners);

        let prior_gap_without_owners = matches!(gap_receipt, GapReceipt::Gap(_))
            && gap_receipt.affected_branch_owners().is_none();
        if prior_gap_without_owners {
            unit.gap_receipt.discard_branch_owners();
        } else if unit.gap_receipt.rebind_branch_owner_limit(query.limit) {
            // Cached proofs are rebound to the current query's global limit.
            // dual-write: reuse
            brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
            reuse.join_in(ReuseVerdict::ExecutionDependent(
                ExecutionCause::BudgetRefusal,
            ));
        }
        let owner_bytes = unit.gap_receipt.estimated_branch_owner_bytes();
        incoming_owners.release(incoming_owners.bytes().saturating_sub(owner_bytes));
        if prior_gap_without_owners {
            // A later proof cannot make the earlier unattributed gap exhaustive.
            // Preserve the later file scope without admitting a useless owner set.
            gap_receipt = gap_receipt.union(unit.gap_receipt);
        } else {
            let transferred = incoming_owners.bytes();
            let owner_charge = owner_reservation
                .reserve(owner_bytes - transferred)
                .and_then(|()| {
                    let result =
                        incoming_owners.move_charge_to(transferred, &mut owner_reservation);
                    if result.is_err() {
                        owner_reservation.release(owner_bytes - transferred);
                    }
                    result
                });
            if owner_charge.is_err() {
                // Release the incoming source charge before admitting rows.
                // Preserve any independent file proof on the unowned gap.
                incoming_owners.release_all();
                unit.gap_receipt.discard_branch_owners();
                gap_receipt = gap_receipt.union(unit.gap_receipt);
                owner_reservation.release_all();
                // dual-write: reuse
                brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
                reuse.join_in(ReuseVerdict::ExecutionDependent(
                    ExecutionCause::BudgetRefusal,
                ));
            } else {
                let left_has_owners = gap_receipt.affected_branch_owners().is_some();
                let right_has_owners = unit.gap_receipt.affected_branch_owners().is_some();
                gap_receipt = gap_receipt.union(unit.gap_receipt);
                if left_has_owners
                    && right_has_owners
                    && gap_receipt.affected_branch_owners().is_none()
                {
                    // dual-write: reuse
                    brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
                    reuse.join_in(ReuseVerdict::ExecutionDependent(
                        ExecutionCause::BudgetRefusal,
                    ));
                }
                owner_reservation.release(
                    owner_reservation
                        .bytes()
                        .saturating_sub(gap_receipt.estimated_branch_owner_bytes()),
                );
            }
        }
        any_units = true;
        reuse.join_in(unit.reuse);
        except_left_complete_empty &= unit.except_left_complete_empty == Some(true);
        if unit.depth_answers.is_empty() {
            join_depth_bound_status(&mut depth_bound_status, unit.depth_bound_status);
        }
        depth_answers.extend(unit.depth_answers);
        work = work.saturating_add(unit.work);
        budgeted_work = Some(match budgeted_work {
            Some(summed) => summed.saturating_add(&unit.budgeted_work),
            None => unit.budgeted_work,
        });
        diagnostics.extend(unit.diagnostics); // Policy adaptation sorts in normalize_policy_diagnostics_bounded.
        truncated |= unit.truncated;
        if !byte_refusal {
            // Each transferred row charge includes one UnitRow slot. The
            // source allocation overlaps the raw backing during the drain,
            // so admit its capacity until the source iterator is dropped.
            let source_rows = std::mem::take(&mut unit.rows);
            let mut source_reservation = MemoryReservation::new(budget.clone());
            let source_admission = {
                #[cfg(test)]
                let _pressure = super::pipeline::e1a_pressure("unit_merge_source_retry", &budget);
                retry_merge_row_without_owners(
                    || {
                        source_reservation.reserve(
                            source_rows
                                .capacity()
                                .saturating_mul(std::mem::size_of::<UnitRow>()),
                        )
                    },
                    &mut gap_receipt,
                    &mut owner_reservation,
                    &mut reuse,
                )
            };
            if let Err(exceeded) = source_admission {
                push_memory_budget_diagnostic(&mut diagnostics, exceeded, "unit_merge_raw_rows");
                raw_rows.clear();
                byte_refusal = true;
                continue;
            }
            for row in source_rows {
                if raw_rows.len() == raw_rows.capacity() {
                    let old = raw_rows.capacity();
                    let next = old.saturating_mul(2).max(4);
                    #[cfg(test)]
                    let _pressure = super::pipeline::e1a_pressure("unit_merge_raw_rows", &budget);
                    if let Err(exceeded) = retry_merge_row_without_owners(
                        || {
                            raw_reservation
                                .reserve(next.saturating_mul(std::mem::size_of::<UnitRow>()))
                        },
                        &mut gap_receipt,
                        &mut owner_reservation,
                        &mut reuse,
                    ) {
                        push_memory_budget_diagnostic(
                            &mut diagnostics,
                            exceeded,
                            "unit_merge_raw_rows",
                        );
                        raw_rows.clear();
                        byte_refusal = true;
                        break;
                    }
                    raw_rows.reserve_exact(next - raw_rows.len());
                    assert!(raw_rows.capacity() <= next);
                    raw_reservation.release(old.saturating_mul(std::mem::size_of::<UnitRow>()));
                }
                let bytes = estimated_unit_row_bytes_backend(&row);
                let charged = bytes.min(input.bytes());
                let charge = retry_merge_row_without_owners(
                    || {
                        reservation.reserve(bytes - charged).and_then(|()| {
                            let transfer = input.move_charge_to(charged, &mut reservation);
                            if transfer.is_err() {
                                reservation.release(bytes - charged);
                            }
                            transfer
                        })
                    },
                    &mut gap_receipt,
                    &mut owner_reservation,
                    &mut reuse,
                );
                if let Err(exceeded) = charge {
                    push_memory_budget_diagnostic(&mut diagnostics, exceeded, "unit_merge");
                    byte_refusal = true;
                    break;
                }
                raw_rows.push(row);
            }
        }
    }

    diagnostics = super::merge_refused_sites(diagnostics);

    if any_units
        && except_left_complete_empty
        && scope.computes_depth_bound_status()
        && let CodeQueryPlanSource::Set {
            op: SetOperator::Except,
            branches,
        } = &query.plan.source
    {
        replace_skipped_depth_answers(&mut depth_answers, &query.plan, &branches[1..]);
        depth_bound_status = reconciled_depth_status(&depth_answers);
    }
    if !any_units && scope.computes_depth_bound_status() {
        depth_bound_status = empty_partition_depth_status(&query.plan);
    }
    join_depth_bound_status(
        &mut depth_bound_status,
        reconciled_depth_status(&depth_answers),
    );
    // Selector units execute the union as one scoped physical plan, whereas
    // ordinary row units execute its leaves separately. Both retain the same
    // typed rows. Select the counter layout actually carried by the products;
    // if layouts have equal length, use the stricter cap in each slot so an
    // ambiguous layout can only widen early.
    //
    // A unit that never counted its steps carries no layout; the merge is then
    // unknown whatever the caps, and reached_limit reports it as undecidable.
    let counted_layout = budgeted_work
        .as_ref()
        .and_then(|work| work.step_outputs.as_ref())
        .map(Vec::len)
        .filter(|&count| count > 0);
    if union && let Some(count) = counted_layout {
        let whole = select_physical_plan(query, UnionExecutionStrategy::Sequential, 1, 0)
            .expect("an eligible union has a physical plan")
            .step_output_caps();
        if count == whole.len() && count == step_output_caps.len() {
            for (cap, whole_cap) in step_output_caps.iter_mut().zip(whole) {
                *cap = match (*cap, whole_cap) {
                    (Some(left), Some(right)) => {
                        Some(if left.resolve(usize::MAX) <= right.resolve(usize::MAX) {
                            left
                        } else {
                            right
                        })
                    }
                    (Some(left), None) => Some(left),
                    (None, Some(right)) => Some(right),
                    (None, None) => None,
                };
            }
        } else if count == whole.len() {
            step_output_caps = whole;
        }
    }

    if union {
        for row in &raw_rows {
            row_representative_branch(row);
        }
        // A post-merge unit can carry traces from several branches. Its first
        // trace names the retained representative chosen by the shared set
        // executor. Stable sorting keeps seed and output order for ties.
        let mut sort_scratch = MemoryReservation::new(budget.clone());
        match retry_merge_row_without_owners(
            || sort_scratch.reserve(super::stable_sort_scratch_bytes(raw_rows.len())),
            &mut gap_receipt,
            &mut owner_reservation,
            &mut reuse,
        ) {
            Ok(()) => super::stable_sort_with_reserved_scratch(
                &mut raw_rows,
                &sort_scratch,
                |left, right| {
                    left.item.provenance[0]
                        .branch
                        .cmp(&right.item.provenance[0].branch)
                },
            ),
            Err(exceeded) => {
                // Unsorted rows would pick a different union representative.
                push_memory_budget_diagnostic(&mut diagnostics, exceeded, "unit_merge_sort");
                raw_rows.clear();
                byte_refusal = true;
            }
        }
    }
    if union {
        super::execution::discharge_decided_qualifying_sites(
            unit_qualifying_sites(&raw_rows, &diagnostics),
            &mut diagnostics,
            0,
        );
    }
    let mut conflicting_duplicates = false;
    // Keep the entire raw allocation admitted through the drain. Its backing
    // overlaps conservatively with the existing occupied-slot row charges.
    #[cfg(test)]
    RAW_DRAIN_OBSERVATION.with(|observation| {
        observation.set(Some((
            raw_rows
                .capacity()
                .saturating_mul(std::mem::size_of::<UnitRow>()),
            usize::MAX,
            usize::MAX,
            0,
        )));
    });
    for row in raw_rows {
        match indexes.get_key_value(&row.key) {
            Some((key, &index)) => {
                let before =
                    memory_accounting::unit_row_parts_bytes(&items[index], &evidence[index], key)
                        + estimated_unit_row_bytes_backend(&row);
                if !merge_duplicate_row(&query.plan, &mut items[index], &mut evidence[index], row) {
                    conflicting_duplicates = true;
                }
                let after =
                    memory_accounting::unit_row_parts_bytes(&items[index], &evidence[index], key);
                if after > before {
                    if let Err(exceeded) = retry_merge_row_without_owners(
                        || reservation.reserve(after - before),
                        &mut gap_receipt,
                        &mut owner_reservation,
                        &mut reuse,
                    ) {
                        // The expanded row has no full charge. Withdraw the
                        // partial merge before returning any rows.
                        push_memory_budget_diagnostic(&mut diagnostics, exceeded, "unit_merge");
                        items.clear();
                        evidence.clear();
                        byte_refusal = true;
                        break;
                    }
                } else {
                    reservation.release(before - after);
                }
            }
            None => {
                indexes.insert(row.key, items.len());
                items.push(row.item);
                evidence.push(row.evidence);
            }
        }
        #[cfg(test)]
        RAW_DRAIN_OBSERVATION.with(|observation| {
            let (capacity, minimum_charge, minimum_live, visited) =
                observation.get().expect("drain initialized");
            observation.set(Some((
                capacity,
                minimum_charge.min(raw_reservation.bytes()),
                minimum_live.min(budget.local_live_bytes()),
                visited + 1,
            )));
        });
    }

    // The source iterator and its raw backing have now been dropped.
    drop(raw_reservation);

    if byte_refusal {
        gap_receipt = gap_receipt.union(GapReceipt::Gap(
            brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
        ));
        brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
        reuse.join_in(ReuseVerdict::ExecutionDependent(
            ExecutionCause::BudgetRefusal,
        ));
        truncated = true;
        if matches!(
            &query.plan.source,
            CodeQueryPlanSource::Set {
                op: SetOperator::Except | SetOperator::Intersect,
                ..
            }
        ) {
            items.clear();
            evidence.clear();
        }
        if let Some(work) = &mut budgeted_work {
            work.candidate_sites = None;
        }
    }
    if items.is_empty() {
        reservation.release_all();
    }
    if conflicting_duplicates {
        gap_receipt = gap_receipt.union(GapReceipt::Gap(
            brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
        ));
        truncated = true;
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: Incompleteness::Operational(DerivationExecutionCause::Provider),
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "unit merge found rows of two files under one key with different field \
                      evidence; the merged answer is incomplete",
            ),
            source: None,
            related: Vec::new(),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
    }
    owner_reservation.release(
        owner_reservation
            .bytes()
            .saturating_sub(gap_receipt.estimated_branch_owner_bytes()),
    );
    if depth_bound_status == Some(DepthBoundStatus::NotReached)
        && !matches!(
            code_query_completion(truncated, &diagnostics),
            CodeQueryCompletion::Complete | CodeQueryCompletion::ProvenSubset { .. }
        )
    {
        depth_bound_status = Some(DepthBoundStatus::Unknown);
    }
    let mut budgeted_work = budgeted_work.unwrap_or_default();
    if scope.execution_memory_budget().is_some() {
        budgeted_work.peak_tracked_bytes = budgeted_work
            .peak_tracked_bytes
            .max(budget.local_peak_bytes());
    }
    append_qualifying_gap_sites(&mut gap_sites, &diagnostics);
    MergedUnitRows {
        gap_receipt,
        gap_sites,
        items,
        evidence,
        work,
        budgeted_work,
        diagnostics,
        truncated,
        depth_bound_status,
        fair_share_divisor,
        step_output_caps,
        reuse,
        memory_reservation: Some(Arc::new(reservation)),
        owner_reservation: (owner_reservation.bytes() > 0).then(|| Arc::new(owner_reservation)),
    }
}

/// Visit only the first row for each key, exactly as the subsequent union
/// merge does. A later capture-free row cannot decide an earlier captured
/// representative. The existing structural key records custom projections.
fn unit_qualifying_sites<'rows>(
    rows: &'rows [UnitRow],
    diagnostics: &[CodeQueryDiagnostic],
) -> impl Iterator<Item = super::execution::QualifyingDischargeSite> + use<'rows> {
    // Rendering can erase every capture in a row once its response budget is
    // exhausted. Existing unit diagnostics preserve that loss across replay;
    // without complete rendering, an empty list is no capture-absence proof.
    let captures_complete = !diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::RenderedCapturesTruncated);
    let mut seen = std::collections::HashSet::new();
    rows.iter()
        .filter(move |row| seen.insert(&row.key))
        .filter_map(move |row| {
            if row.key.arm() != "structural_match"
                || row.key.parts().len() != 3
                || !row.key.parts()[2].is_empty()
            {
                return None;
            }
            let Some(UnitRowItemTerminal::StructuralMatch { captures, .. }) = &row.item.terminal
            else {
                return None;
            };
            let span = row.evidence.byte_span.as_ref()?;
            Some(super::execution::QualifyingDischargeSite {
                path: row.evidence.rel_path.to_string(),
                start_byte: span.start,
                end_byte: span.end,
                empty_captures: captures_complete && captures.is_empty(),
                first_branch: row
                    .item
                    .provenance
                    .iter()
                    .map(|trace| &trace.branch)
                    .min()
                    .cloned(),
            })
        })
}

fn row_representative_branch(row: &UnitRow) -> &[usize] {
    assert!(
        !row.item.provenance.is_empty(),
        "union rows require provenance"
    );
    assert_eq!(
        row.item.provenance.len(),
        row.evidence.provenance.len(),
        "item and evidence provenance remain aligned"
    );
    let branch = &row.item.provenance[0].branch;
    assert!(!branch.is_empty(), "union rows require a full branch path");
    for (item_trace, evidence_trace) in row.item.provenance.iter().zip(&row.evidence.provenance) {
        assert_eq!(
            item_trace.branch, evidence_trace.branch,
            "item and evidence traces must carry the same branch"
        );
    }
    branch
}

/// Fold a repeated row into the row that first claimed its key.
///
/// This is `insert_pipeline_row`'s duplicate arm at the rendered level: the
/// first row wins, the later row contributes only its provenance traces, and
/// the same `MAX_PROVENANCE_TRACES` bound decides how many fit and whether the
/// row must report its provenance as truncated. Item and evidence traces are
/// extended together because the policy adapter rejects a row whose two
/// provenance vectors differ in length.
///
/// Returns `false`, merging nothing, when the two rows disagree on their
/// field evidence. One key then named two different rows, which file-keyed
/// row identities rule out (#15052). The caller reports the merge as
/// truncated rather than trusting either row as the whole answer.
#[must_use]
fn merge_duplicate_row(
    plan: &CodeQueryPlan,
    item: &mut UnitRowItem,
    evidence: &mut UnitRowEvidence,
    row: UnitRow,
) -> bool {
    if item.unknown_fields != row.item.unknown_fields {
        return false;
    }
    // A duplicate can arrive through an identity-only dispatch alternative.
    // Preserve that uncertainty even when the exact row was seen first.
    if item.domain == DetailedCodeQueryDomain::CallBinding && item.evidence.is_none() {
        item.evidence.clone_from(&row.item.evidence);
    }
    debug_assert_eq!(
        item.provenance.len(),
        evidence.provenance.len(),
        "a rendered row's provenance and its evidence provenance are one list"
    );
    assert_eq!(
        row.item.provenance.len(),
        row.evidence.provenance.len(),
        "a duplicate row's item and evidence provenance remain aligned"
    );
    if item.domain == DetailedCodeQueryDomain::CallSite
        && row.item.domain == DetailedCodeQueryDomain::CallSite
        && !merge_duplicate_call_site_row(plan, item, evidence, &row.item, &row.evidence)
    {
        return false;
    }
    if item.domain == DetailedCodeQueryDomain::ExpressionSite
        && row.item.domain == DetailedCodeQueryDomain::ExpressionSite
        && !merge_duplicate_expression_site_row(plan, item, evidence, &row.item, &row.evidence)
    {
        return false;
    }
    if let Some(incoming) = row.evidence.call_path_evidence {
        match &mut evidence.call_path_evidence {
            Some(existing) => existing.merge(incoming),
            slot @ None => *slot = Some(incoming),
        }
    }
    let remaining = MAX_PROVENANCE_TRACES.saturating_sub(item.provenance.len());
    if row.item.provenance.len() > remaining {
        item.provenance_truncated = true;
    }
    let incoming_traces = remaining.min(row.item.provenance.len());
    item.provenance.reserve_exact(incoming_traces);
    evidence.provenance.reserve_exact(incoming_traces);
    item.provenance
        .extend(row.item.provenance.into_iter().take(remaining));
    evidence
        .provenance
        .extend(row.evidence.provenance.into_iter().take(remaining));
    item.provenance_truncated |= row.item.provenance_truncated;
    true
}

fn call_kind_label_rank(label: &str) -> u8 {
    match label {
        "constructor" => 0,
        "method" => 1,
        "function" => 2,
        "super" => 3,
        _ => 4,
    }
}

fn unit_row_scalar_str(scalar: &UnitRowScalar) -> Option<&str> {
    match scalar {
        UnitRowScalar::StableId(s)
        | UnitRowScalar::String(s)
        | UnitRowScalar::ConstrainedEnum(s)
        | UnitRowScalar::DeclarationIdentity(s) => Some(s.as_ref()),
        _ => None,
    }
}

/// Resolve `(source_field, output_name)` column pairs for a duplicate unit row
/// merge when two rows share a compatible native or projected schema (#15124).
/// Returns `None` if the two rows carry incompatible projections so the caller
/// fails closed.
fn resolved_merge_columns(
    plan: &CodeQueryPlan,
    domain: DetailedCodeQueryDomain,
    item: &UnitRowItem,
    incoming_item: &UnitRowItem,
) -> Option<Vec<(String, String)>> {
    if item.projected_field_names.is_empty() && incoming_item.projected_field_names.is_empty() {
        Some(
            domain
                .stored_unit_row_fields()
                .map(|field| (field.name.to_string(), field.name.to_string()))
                .collect(),
        )
    } else if item.projected_field_names == incoming_item.projected_field_names {
        let left_branch = item
            .provenance
            .first()
            .map(|trace| trace.branch.as_slice())
            .unwrap_or(&[]);
        let right_branch = incoming_item
            .provenance
            .first()
            .map(|trace| trace.branch.as_slice())
            .unwrap_or(&[]);
        let left_proj = plan.effective_row_projection(left_branch);
        let right_proj = plan.effective_row_projection(right_branch);
        if !left_proj.is_empty() && left_proj == right_proj {
            Some(
                left_proj
                    .into_iter()
                    .map(|column| (column.source, column.name))
                    .collect(),
            )
        } else if left_proj.is_empty() && right_proj.is_empty() {
            Some(
                item.projected_field_names
                    .iter()
                    .map(|name| (name.to_string(), name.to_string()))
                    .collect(),
            )
        } else {
            None
        }
    } else {
        None
    }
}

/// Mirror [`CallSiteValue::merge_evidence`] on projected `UnitRow`s so sliced
/// `BySeedUnion` merges match whole execution byte-for-byte in either branch
/// order, including when a `project` step selects or renames call-site fields
/// identically across branches (#15124).
///
/// Returns `false` (merging nothing) if the two rows carry incompatible
/// projections (for example, distinct call-site source columns aliased to the
/// same output column name). `PlanPartitioning::classify` widens such unions
/// to `Whole`; failing closed here protects direct callers of `merge_unit_rows`.
#[must_use]
fn merge_duplicate_call_site_row(
    plan: &CodeQueryPlan,
    item: &mut UnitRowItem,
    evidence: &mut UnitRowEvidence,
    incoming_item: &UnitRowItem,
    incoming_evidence: &UnitRowEvidence,
) -> bool {
    let Some(columns) =
        resolved_merge_columns(plan, DetailedCodeQueryDomain::CallSite, item, incoming_item)
    else {
        return false;
    };

    let mut merged_fields = Vec::with_capacity(item.fields.len().max(incoming_item.fields.len()));
    for (source, name) in columns {
        let left = item
            .fields
            .iter()
            .find(|field| field.name.as_ref() == name.as_str());
        let right = incoming_item
            .fields
            .iter()
            .find(|field| field.name.as_ref() == name.as_str());
        let chosen = match (left, right) {
            (Some(left), Some(right)) => {
                let take_right = match (
                    source.as_str(),
                    unit_row_scalar_str(&left.value),
                    unit_row_scalar_str(&right.value),
                ) {
                    ("proof", Some(l), Some(r)) => match (l == "proven", r == "proven") {
                        (false, true) => true,
                        (true, false) => false,
                        _ => r < l,
                    },
                    ("completeness", Some(l), Some(r)) => {
                        match (l == "complete", r == "complete") {
                            (true, false) => true,
                            (false, true) => false,
                            _ => r < l,
                        }
                    }
                    ("coverage", Some(l), Some(r)) => {
                        match (l == "exhaustive", r == "exhaustive") {
                            (true, false) => true,
                            (false, true) => false,
                            _ => r < l,
                        }
                    }
                    ("receiver_kind", Some(l), Some(r)) => match (l == "unknown", r == "unknown") {
                        (true, false) => true,
                        (false, true) => false,
                        _ => r < l,
                    },
                    ("call_kind", Some(l), Some(r)) => {
                        call_kind_label_rank(r) < call_kind_label_rank(l)
                    }
                    (_, Some(l), Some(r)) => r < l,
                    _ => false,
                };
                Some(if take_right {
                    right.clone()
                } else {
                    left.clone()
                })
            }
            (Some(left), None) => Some(left.clone()),
            (None, Some(right)) => Some(right.clone()),
            (None, None) => None,
        };
        if let Some(field) = chosen {
            merged_fields.push(field);
        }
    }
    item.fields = merged_fields;

    if let (
        Some(UnitRowItemTerminal::CallSite {
            proof: left_proof, ..
        }),
        Some(UnitRowItemTerminal::CallSite {
            proof: right_proof, ..
        }),
    ) = (&mut item.terminal, &incoming_item.terminal)
        && right_proof.as_ref() == "proven"
    {
        *left_proof = boxed("proven");
    }

    if let (
        DetailedCodeQueryKey::CallSite {
            site_id: left_site_id,
            ..
        },
        DetailedCodeQueryKey::CallSite {
            site_id: right_site_id,
            ..
        },
    ) = (&mut evidence.key, &incoming_evidence.key)
    {
        match (&*left_site_id, right_site_id) {
            (Some(existing), Some(candidate)) if candidate < existing => {
                *left_site_id = Some(candidate.clone());
            }
            (None, Some(candidate)) => {
                *left_site_id = Some(candidate.clone());
            }
            _ => {}
        }
    }
    true
}

/// Mirror [`ExpressionSiteValue::merge_evidence`] on projected `UnitRow`s so
/// sliced `BySeedUnion` merges of `call-input` rows withhold `parameter_name`
/// whenever either direction withheld it (for example, unsettled Rust dispatch
/// on `call-sites-from` merged with `call-sites-to`) (#15124).
#[must_use]
fn merge_duplicate_expression_site_row(
    plan: &CodeQueryPlan,
    item: &mut UnitRowItem,
    evidence: &mut UnitRowEvidence,
    incoming_item: &UnitRowItem,
    incoming_evidence: &UnitRowEvidence,
) -> bool {
    let Some(columns) = resolved_merge_columns(
        plan,
        DetailedCodeQueryDomain::ExpressionSite,
        item,
        incoming_item,
    ) else {
        return false;
    };

    let mut merged_fields = Vec::with_capacity(item.fields.len().max(incoming_item.fields.len()));
    for (source, name) in columns {
        let left = item
            .fields
            .iter()
            .find(|field| field.name.as_ref() == name.as_str());
        let right = incoming_item
            .fields
            .iter()
            .find(|field| field.name.as_ref() == name.as_str());
        let chosen = if source.as_str() == "parameter_name" {
            match (left, right) {
                (Some(left), Some(right)) => {
                    let take_right = match (
                        unit_row_scalar_str(&left.value),
                        unit_row_scalar_str(&right.value),
                    ) {
                        (Some(l), Some(r)) => r < l,
                        _ => false,
                    };
                    Some(if take_right {
                        right.clone()
                    } else {
                        left.clone()
                    })
                }
                _ => None,
            }
        } else {
            left.or(right).cloned()
        };
        if let Some(field) = chosen {
            merged_fields.push(field);
        }
    }
    item.fields = merged_fields;

    if let (
        Some(UnitRowItemTerminal::ExpressionSite {
            parameter_name: left_name,
            ..
        }),
        Some(UnitRowItemTerminal::ExpressionSite {
            parameter_name: right_name,
            ..
        }),
    ) = (&mut item.terminal, &incoming_item.terminal)
    {
        match (&*left_name, right_name) {
            (Some(_), None) => *left_name = None,
            (Some(existing), Some(candidate)) if candidate < existing => {
                *left_name = Some(candidate.clone());
            }
            _ => {}
        }
    }

    if let (
        DetailedCodeQueryKey::ExpressionSite {
            parameter_name: left_name,
            ..
        },
        DetailedCodeQueryKey::ExpressionSite {
            parameter_name: right_name,
            ..
        },
    ) = (&mut evidence.key, &incoming_evidence.key)
    {
        match (&*left_name, right_name) {
            (Some(_), None) => *left_name = None,
            (Some(existing), Some(candidate)) if candidate < existing => {
                *left_name = Some(candidate.clone());
            }
            _ => {}
        }
    }
    true
}

/// The order the five `analyzed_files()` seed families enumerate files in.
///
/// Exposed so a caller that executes one unit per seed file can put its units
/// in the order the merge requires without restating the comparator.
/// How many refused sources the coverage pass matches between cancellation
/// polls.
const REFUSAL_CANCELLATION_STRIDE: usize = 256;

pub(crate) use brokk_bifrost_rql_api::structural::search::{
    WorkspaceDiscoveryDomain, plan_steps_preserve_file, refusal_seed_scope,
    step_language_restriction, step_workspace_discovery_domain,
};

// Discovery domains union; language-specific steps also restrict every
// surviving row to their language, so their restrictions intersect.
#[derive(Clone, Copy, Default)]
enum DiscoveryScope {
    #[default]
    None,
    Languages {
        discovery: u128,
        restriction: u128,
    },
}

impl DiscoveryScope {
    fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::None, value) | (value, Self::None) => value,
            (
                Self::Languages {
                    discovery: a,
                    restriction: ar,
                },
                Self::Languages {
                    discovery: b,
                    restriction: br,
                },
            ) => Self::Languages {
                discovery: a | b,
                restriction: ar & br,
            },
        }
    }

    fn for_step(step: &QueryStep, analyzer: &dyn IAnalyzer) -> Self {
        let Some(domain) = step_workspace_discovery_domain(step) else {
            return Self::None;
        };
        assert!(Language::ANALYZABLE.len() <= 128);
        let bits = Language::ANALYZABLE
            .iter()
            .enumerate()
            .fold(0, |bits, (i, &language)| {
                let selected = match domain {
                    WorkspaceDiscoveryDomain::SeedLanguageFamilies => true,
                    WorkspaceDiscoveryDomain::Language(required) => language == required,
                    WorkspaceDiscoveryDomain::CrossFileChildrenLanguages => {
                        analyzer.supports_cross_file_children(language)
                    }
                };
                bits | if selected { 1u128 << i } else { 0 }
            });
        let restriction = step_language_restriction(step).map_or(u128::MAX, |required| {
            Language::ANALYZABLE
                .iter()
                .position(|&language| language == required)
                .map_or(0, |i| 1u128 << i)
        });
        Self::Languages {
            discovery: bits,
            restriction,
        }
    }

    fn covers(self, language: Language, seed_languages: &[Language]) -> bool {
        let family = DiagnosticLanguageFamily::of_language(language);
        let seed_covers_family = seed_languages.is_empty()
            || family.is_some_and(|family| {
                seed_languages
                    .iter()
                    .any(|seed| family.matches_language(*seed))
            });
        seed_covers_family
            && match self {
                Self::Languages {
                    discovery,
                    restriction,
                } => Language::ANALYZABLE
                    .iter()
                    .position(|&candidate| candidate == language)
                    .is_some_and(|i| discovery & restriction & (1u128 << i) != 0),
                Self::None => false,
            }
    }

    fn has_discovery(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// The languages whose files a seed can start from, for bounding its discovery
/// steps to language families. Empty means every language.
///
/// A seed that names no language is bounded only by a path scope that names
/// individual files. Any other scope could be bounded only by listing the
/// workspace, which would make this refusal check depend on every file (#14646).
fn seed_discovery_languages(
    analyzer: &dyn IAnalyzer,
    sources: &[RefusedSource],
    present_languages: &BTreeSet<Language>,
    languages: &[Language],
    where_globs: &brokk_bifrost_rql_api::QueryPathScope,
) -> Vec<Language> {
    if !languages.is_empty() {
        return languages.to_vec();
    }
    // This does not report refused sources, whose paths
    // `named_file_languages` checks.
    if analyzer.live_source_render_aliases_may_exist() {
        return Vec::new();
    }
    // A path must match every group, so one group of named files is enough.
    where_globs
        .groups()
        .iter()
        .find_map(|group| named_file_languages(analyzer, sources, present_languages, group))
        .map(|bound| bound.into_iter().collect())
        .unwrap_or_default()
}

/// The languages of every file that `entries` select, or `None` unless each
/// entry provably names one file whose language is known.
fn named_file_languages(
    analyzer: &dyn IAnalyzer,
    sources: &[RefusedSource],
    present_languages: &BTreeSet<Language>,
    entries: &[crate::query::QueryPathEntry],
) -> Option<BTreeSet<Language>> {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::RenderAliasEvidence;
    let membership = analyzer.generation_membership();
    let mut bound = BTreeSet::new();
    for entry in entries {
        let crate::query::QueryPathEntry::LiteralPrefix(path) = entry else {
            return None;
        };
        if path.is_empty() || Path::new(path).is_absolute() || path.contains('\\') {
            return None;
        }
        let file = ProjectFile::new(analyzer.project().root(), path);
        // An entry also matches displayed paths below it. A file has none,
        // unless another native path is displayed there.
        if rel_path_string(&file) != *path
            || membership.listing_prefix_render_alias_evidence(path) != RenderAliasEvidence::Clear
        {
            return None;
        }
        // Only a file whose extension no language claims can be adopted by a
        // language other than its own.
        let language = crate::analyzer::common::language_for_file(&file);
        if language == Language::None {
            return None;
        }
        let is_file = analyzer.indexed_blob_oid(&file).is_some()
            || sources
                .iter()
                .any(|source| source.blob.is_some() && source.file == file);
        if !is_file {
            return None;
        }
        bound.insert(language);
        for source in sources.iter().filter(|source| entry.matches(&source.path)) {
            let owner = source.owner?;
            bound.insert(owner);
            bound.insert(Language::from_path(Path::new(&source.path)));
            match super::seeds::refused_source_coverage(source, owner, present_languages) {
                RefusalCoverage::AnyLanguage => return None,
                RefusalCoverage::Languages(covered) => bound.extend(covered),
            }
        }
    }
    bound.remove(&Language::None);
    (!bound.is_empty()).then_some(bound)
}

/// The `source_admission_refused` gaps of `plan`: one per source file that
/// admission refused inside a seed's language and path scope, or within its
/// language families and the discovery steps' domain, and accepted by
/// `in_scope` (#14646, #13956).
///
/// A refused source is never parsed, so it is not in the analyzed set that
/// seed scans enumerate; without these gaps a plan over its language would
/// answer complete without it. The gaps are a property of the plan and the
/// workspace's refusal inventory, not of any seed execution, so they are
/// computed once: a whole-workspace execution appends them at its root, and a
/// coordinator that runs the plan as units appends the same list to its
/// merged product on every run. Units never carry them, because charging a
/// unit with the workspace inventory would invalidate every unit whenever any
/// refusal changed. Widened gaps remain unattributed and are recomputed from
/// the inventory at plan level on every run.
///
/// A gap keeps the refused file as its `withheld_rows_path` only while every
/// operator between its seed and the root passes rows through, exactly the
/// attribution an executed seed diagnostic keeps (`passes_input_rows_through`
/// in execution.rs); otherwise rows of any file may be affected. A file that
/// several seeds reach is one gap, attributed only if every reaching seed is.
pub(crate) fn plan_refused_source_gaps_backend(
    analyzer: &dyn IAnalyzer,
    plan: &CodeQueryPlan,
    in_scope: impl Fn(&str) -> bool,
    cancellation: Option<&CancellationToken>,
) -> RefusedSourceGaps {
    let effective_plan = plan.with_intrinsic_language_scopes();
    let plan = effective_plan.as_ref();
    let cancelled = || cancellation.is_some_and(CancellationToken::is_cancelled);
    if cancelled() {
        return RefusedSourceGaps {
            cancelled: true,
            ..RefusedSourceGaps::default()
        };
    }
    // File-fact-only plans read no source inventory.
    if !authored_plan_nodes(plan)
        .iter()
        .any(|(node, _)| refusal_seed_scope(&node.source).is_some())
    {
        return RefusedSourceGaps::default();
    }
    let sources = match brokk_bifrost_analysis::analyzer::selected_source_gaps::reverse_source_inventory_with_cancellation(analyzer, cancellation) {
        Ok(sources) => sources,
        Err(_) => return RefusedSourceGaps { cancelled: true, ..RefusedSourceGaps::default() },
    };
    if sources.is_empty() {
        return RefusedSourceGaps::default();
    }
    let present_languages = analyzer.languages();

    struct Exclusion {
        authored_path: Vec<usize>,
        per_file: bool,
        left_spine: bool,
        withheld: RefusedDifferenceRows,
    }
    struct Visit<'a> {
        node: &'a CodeQueryPlan,
        authored_path: Vec<usize>,
        root_attributed: bool,
        local_suffix: bool,
        discovery_workspace: DiscoveryScope,
        left_spine: bool,
        // For each active exclusion, the discovery domain inside its operand.
        exclusions: Vec<(usize, DiscoveryScope)>,
        absence: bool,
        absence_discovery: DiscoveryScope,
    }

    let mut reached = HashMap::<usize, (bool, BTreeSet<_>)>::default();
    let mut exclusions = Vec::new();
    let mut withholds_absence_rows = false;
    let mut pending = vec![Visit {
        node: plan,
        authored_path: Vec::new(),
        root_attributed: true,
        local_suffix: true,
        discovery_workspace: DiscoveryScope::None,
        left_spine: true,
        exclusions: Vec::new(),
        absence: false,
        absence_discovery: DiscoveryScope::None,
    }];
    while let Some(visit) = pending.pop() {
        if cancelled() {
            return RefusedSourceGaps {
                cancelled: true,
                ..RefusedSourceGaps::default()
            };
        }
        let node = visit.node;
        // Steps after a set or correlation apply to every seed below it.
        // Discovered rows can originate outside those seeds' path filters.
        let node_discovery = node
            .steps
            .iter()
            .fold(DiscoveryScope::None, |domain, step| {
                domain.union(DiscoveryScope::for_step(step, analyzer))
            });
        let discovery_workspace = visit.discovery_workspace.union(node_discovery);
        let active_exclusions = visit
            .exclusions
            .iter()
            .map(|&(index, incoming)| (index, incoming.union(node_discovery)))
            .collect::<Vec<_>>();
        let absence_discovery = if visit.absence {
            visit.absence_discovery.union(node_discovery)
        } else {
            visit.absence_discovery
        };
        let step_ok = plan_steps_preserve_file(node);
        let root_attributed = visit.root_attributed
            && (step_ok
                || node.steps.iter().all(|step| {
                    execution::step_is_value_local(step, || crate::query::plan_code_languages(node))
                }));
        let local_suffix = visit.local_suffix && step_ok;
        let Some((languages, where_globs, structural)) = refusal_seed_scope(&node.source) else {
            let union = matches!(
                node.source,
                CodeQueryPlanSource::Set {
                    op: SetOperator::Union,
                    ..
                }
            );
            let except = if let CodeQueryPlanSource::Set {
                op: SetOperator::Except,
                branches,
            } = &node.source
            {
                let index = exclusions.len();
                exclusions.push(Exclusion {
                    authored_path: visit.authored_path.clone(),
                    per_file: local_suffix
                        && branches[0]
                            .value_kinds()
                            .into_iter()
                            .all(except_key_names_its_file)
                        && branches[1..].iter().all(exclusion_operand_preserves_file),
                    left_spine: visit.left_spine,
                    withheld: RefusedDifferenceRows::default(),
                });
                Some(index)
            } else {
                None
            };
            let absence = matches!(
                &node.source,
                CodeQueryPlanSource::Correlate(correlation)
                    if matches!(
                        &correlation.relation,
                        crate::query::CrossDomainRelation::ConfigurationCode(relation) if relation.absence
                    )
            );
            for (index, child) in node.source.child_plans().into_iter().enumerate() {
                let mut authored_path = visit.authored_path.clone();
                authored_path.push(index);
                let mut active_exclusions = active_exclusions.clone();
                if index > 0
                    && let Some(except) = except
                {
                    active_exclusions.push((except, DiscoveryScope::None));
                }
                pending.push(Visit {
                    node: child,
                    authored_path,
                    root_attributed: root_attributed && union,
                    local_suffix,
                    discovery_workspace,
                    left_spine: visit.left_spine && except.is_some() && index == 0,
                    exclusions: active_exclusions,
                    absence: visit.absence || (absence && index == 0),
                    absence_discovery,
                });
            }
            continue;
        };
        let discovery_languages = if discovery_workspace.has_discovery() {
            seed_discovery_languages(
                analyzer,
                &sources,
                &present_languages,
                languages,
                where_globs,
            )
        } else {
            languages.to_vec()
        };
        let row_local = !discovery_workspace.has_discovery()
            && root_attributed
            && match &node.source {
                CodeQueryPlanSource::Seed(seed) => execution::seed_is_value_local(seed),
                _ => true,
            };
        for (index, source) in sources.iter().enumerate() {
            if index % REFUSAL_CANCELLATION_STRIDE == 0 && cancelled() {
                return RefusedSourceGaps {
                    cancelled: true,
                    ..RefusedSourceGaps::default()
                };
            }
            // A language-wide gap has no path to classify; it is selected as
            // its owner language.
            let selected_as = if structural || source.language_wide() {
                source
                    .owner
                    .unwrap_or_else(|| Language::from_path(Path::new(&source.path)))
            } else {
                Language::from_path(Path::new(&source.path))
            };
            let seed_covered = super::seeds::seed_covers_refused_source(
                source,
                selected_as,
                languages,
                where_globs,
                &present_languages,
            );
            let unattributable = source.is_unattributable();
            let coverage =
                super::seeds::refused_source_coverage(source, selected_as, &present_languages);
            let widened = match &coverage {
                RefusalCoverage::AnyLanguage => true,
                RefusalCoverage::Languages(covered) => covered
                    .iter()
                    .any(|&language| discovery_workspace.covers(language, &discovery_languages)),
            };
            let covered = seed_covered || widened;
            // An omission that covers every language, or a language-wide
            // build input, is not narrowed by the admitted-scope filter: it
            // may have hidden or changed source inside that scope too.
            if !covered || (!source.bypasses_path_scope() && !in_scope(&source.path)) {
                continue;
            }
            // A source that may hide any language widens an absence only
            // through a language whose discovery domain both the workspace and
            // the absence reach; treating every language as widened would
            // over-report a correlated absence that is file-local.
            let absence_widened = match &coverage {
                RefusalCoverage::AnyLanguage => Language::ANALYZABLE.iter().any(|&language| {
                    discovery_workspace.covers(language, &discovery_languages)
                        && absence_discovery.covers(language, &discovery_languages)
                }),
                RefusalCoverage::Languages(covered) => covered.iter().any(|&language| {
                    discovery_workspace.covers(language, &discovery_languages)
                        && absence_discovery.covers(language, &discovery_languages)
                }),
            };
            withholds_absence_rows |=
                visit.absence && (unattributable || seed_covered || absence_widened);
            for &(except, operand_incoming) in &active_exclusions {
                // A source that may hide any language widens the operand only
                // through a language whose discovery domain both the workspace
                // and the operand reach. A path-bearing omission is not
                // automatically operand-wide: its hidden rows can still enter
                // the operand from another file through an incoming step.
                let operand_widened = match &coverage {
                    RefusalCoverage::AnyLanguage => Language::ANALYZABLE.iter().any(|&language| {
                        discovery_workspace.covers(language, &discovery_languages)
                            && operand_incoming.covers(language, &discovery_languages)
                    }),
                    RefusalCoverage::Languages(covered) => covered.iter().any(|&language| {
                        discovery_workspace.covers(language, &discovery_languages)
                            && operand_incoming.covers(language, &discovery_languages)
                    }),
                };
                // A step after Except can lose output rows, but cannot change
                // which keys its exclusion operand produced.
                if !seed_covered && !operand_widened {
                    continue;
                }
                let exclusion = &mut exclusions[except];
                // A missing incoming edge can change rows in any file, even
                // when the refused source itself is outside the seed scope.
                //
                // A path-bearing hiding omission takes the same branch as a
                // known-path refused source. Its path can be withheld only
                // when the omission is attributable to that path, the
                // exclusion is per-file, and no incoming step lets the
                // refusal reach the operand from another file; otherwise the
                // omission can change operand rows keyed anywhere and the
                // difference must fail closed globally. An unattributable
                // omission (a root omission, or one whose subtree supplied
                // files) can change the operand anywhere regardless.
                if unattributable {
                    exclusion.withheld.global = true;
                } else if exclusion.per_file && !operand_widened {
                    // No supplied file is under a hiding omission. A native
                    // path RQL cannot address therefore has no row to
                    // withhold, and keeping the difference intact is sound.
                    if let Some(path) = attributed_rows_path(&source.file) {
                        exclusion.withheld.paths.insert(path);
                    }
                } else {
                    exclusion.withheld.global = true;
                }
            }
            let (attributed, families) = reached
                .entry(index)
                .or_insert_with(|| (true, BTreeSet::new()));
            // Only an unattributable omission is unattributed. An attributable
            // path-bearing hiding omission can only add rows of files under its
            // own path.
            *attributed &= row_local && !unattributable;
            match &coverage {
                RefusalCoverage::AnyLanguage if unattributable => {
                    families.insert(None);
                }
                RefusalCoverage::AnyLanguage => {
                    // An attributable path-bearing hiding omission may hide any
                    // language under its path, so every selected family can be
                    // affected.
                    for language in Language::ANALYZABLE {
                        families.insert(DiagnosticLanguageFamily::of_language(language));
                    }
                }
                RefusalCoverage::Languages(covered) => {
                    for &language in covered {
                        families.insert(DiagnosticLanguageFamily::of_language(language));
                    }
                }
            }
        }
    }
    if cancelled() {
        return RefusedSourceGaps {
            cancelled: true,
            ..RefusedSourceGaps::default()
        };
    }

    let mut withholds_all_difference_rows = withholds_absence_rows;
    let mut withheld_difference_paths = BTreeSet::new();
    let mut requires_node_scoped_withholding = false;
    let mut difference_nodes = HashMap::default();
    for Exclusion {
        authored_path,
        left_spine,
        withheld,
        ..
    } in exclusions
    {
        if !withheld.global && withheld.paths.is_empty() {
            continue;
        }
        if withheld.global {
            // Clearing an inner arm globally can let a later union arm take
            // over a key's representative; fail closed at the query root.
            withholds_all_difference_rows = true;
        } else if left_spine {
            withheld_difference_paths.extend(withheld.paths.iter().cloned());
        } else {
            requires_node_scoped_withholding = true;
        }
        difference_nodes.insert(authored_path, withheld);
    }
    let mut reached = reached.into_iter().collect::<Vec<_>>();
    // Language-wide gaps share an empty path; their owner orders them.
    reached.sort_by_key(|&(index, _)| (&sources[index].path, sources[index].owner, index));
    let mut paths = Vec::with_capacity(reached.len());
    let mut diagnostics = Vec::with_capacity(reached.len());
    let mut reached_families = Vec::with_capacity(reached.len());
    let mut reached_global = Vec::with_capacity(reached.len());
    let mut gap_receipt = GapReceipt::NoGap;
    for (position, (index, (attributed, families))) in reached.into_iter().enumerate() {
        if position % REFUSAL_CANCELLATION_STRIDE == 0 && cancelled() {
            return RefusedSourceGaps {
                cancelled: true,
                ..RefusedSourceGaps::default()
            };
        }
        let source = &sources[index];
        super::seeds::record_refused_source_read(analyzer, source);
        let mut gap = super::seeds::refused_source_gap(source, attributed);
        let evidence = attributed
            .then(|| WorkspaceRelativePath::try_from_path(source.file.rel_path()).ok())
            .flatten()
            .map_or_else(
                || GapReceipt::Gap(GapAttribution::Unknown),
                GapReceipt::for_file,
            );
        gap_receipt = gap_receipt.union(evidence);
        if !attributed {
            gap.withheld_rows_path = None;
            if families.len() == 1
                && let Some(Some(family)) = families.first()
            {
                gap.origin_paths = DiagnosticOriginPaths::LanguageFamily(*family);
            } else {
                gap.origin_paths = DiagnosticOriginPaths::Global;
            }
        }
        reached_families.push(families);
        // Only an omission that may hide any language and is unattributable is
        // workspace-wide; a language-wide build input stays with the families
        // of the languages that claim it.
        reached_global.push(source.is_unattributable() && source.covers_any_language());
        paths.push(source.path.clone());
        diagnostics.push(gap);
    }
    if withholds_all_difference_rows {
        gap_receipt = GapReceipt::Gap(GapAttribution::Unknown);
    }
    RefusedSourceGaps {
        diagnostics,
        gap_receipt,
        paths,
        reached_families,
        reached_global,
        withholds_all_difference_rows,
        withheld_difference_paths,
        requires_node_scoped_withholding,
        difference_nodes,
        cancelled: false,
    }
}

/// Replay the snapshot diagnostics from outside the selected scope whose
/// language families can affect selected findings.
pub fn plan_option_iii_snapshot_diagnostics(
    analyzer: &dyn IAnalyzer,
    plan: &CodeQueryPlan,
    workspace_all_rel_paths: Option<&std::collections::HashSet<WorkspaceRelativePath>>,
    selected_families: &BTreeSet<DiagnosticLanguageFamily>,
    in_selected_scope: impl Fn(&str) -> bool,
    cancellation: &CancellationToken,
) -> Option<Vec<CodeQueryDiagnostic>> {
    let workspace_paths = workspace_all_rel_paths?;
    let gaps = plan_refused_source_gaps(
        analyzer,
        plan,
        |path| !in_selected_scope(path),
        Some(cancellation),
    );
    if gaps.cancelled || cancellation.is_cancelled() {
        return None;
    }
    let mut diagnostics = Vec::new();
    for ((mut gap, families), global) in gaps
        .diagnostics
        .into_iter()
        .zip(gaps.reached_families)
        .zip(gaps.reached_global)
    {
        if cancellation.is_cancelled() {
            return None;
        }
        gap.withheld_rows_path = None;
        // A global omission can affect any selected finding, so no selected
        // language family narrows it. Dropping it here would let Option III
        // treat an unknown listing as complete.
        if global {
            gap.origin_paths = DiagnosticOriginPaths::Global;
            diagnostics.push(gap);
            continue;
        }
        // Family-scoped diagnostics attach only to findings of the named
        // family, so every affected selected family needs its own copy; a
        // path-bearing hiding omission reaches every family.
        for family in families.into_iter().flatten() {
            if selected_families.contains(&family) {
                gap.origin_paths = DiagnosticOriginPaths::LanguageFamily(family);
                diagnostics.push(gap.clone());
            }
        }
    }

    diagnostics.extend(collect_unanalyzed_embedding_diagnostics(
        plan,
        workspace_paths
            .iter()
            .map(|path| (path.as_str(), None::<String>)),
        Some(selected_families),
        |path| !in_selected_scope(path),
        Some(cancellation),
    )?);
    (!cancellation.is_cancelled()).then_some(diagnostics)
}

pub(crate) fn plan_option_iii_snapshot_diagnostics_backend(
    analyzer: &dyn IAnalyzer,
    plan: &CodeQueryPlan,
    workspace_all_rel_paths: Option<
        &std::collections::HashSet<
            brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath,
        >,
    >,
    selected_families: &BTreeSet<DiagnosticLanguageFamily>,
    in_selected_scope: &dyn Fn(&str) -> bool,
    cancellation: &CancellationToken,
) -> Option<Vec<CodeQueryDiagnostic>> {
    plan_option_iii_snapshot_diagnostics(
        analyzer,
        plan,
        workspace_all_rel_paths,
        selected_families,
        in_selected_scope,
        cancellation,
    )
}

pub(crate) fn plan_has_unanalyzed_embedding_leaves_backend(plan: &CodeQueryPlan) -> bool {
    plan_has_unanalyzed_embedding_leaves(plan)
}

pub(crate) fn plan_unanalyzed_embedding_gaps_backend(
    plan: &CodeQueryPlan,
    workspace_files: &[ProjectFile],
    include_path: &dyn Fn(&str) -> bool,
    set_withheld_rows_path: bool,
    cancellation: Option<&CancellationToken>,
) -> UnanalyzedEmbeddingGaps {
    plan_unanalyzed_embedding_gaps(
        plan,
        workspace_files,
        include_path,
        set_withheld_rows_path,
        cancellation,
    )
}

pub use brokk_bifrost_rql_api::structural::search::UnanalyzedEmbeddingGaps;

pub(crate) use brokk_bifrost_rql_api::structural::search::plan_contains_difference;

/// Whether `plan` contains any seed leaf whose language scope covers an
/// unanalyzed embedded-template extension. Callers can check this before
/// reading the workspace file listing.
pub fn plan_has_unanalyzed_embedding_leaves(plan: &CodeQueryPlan) -> bool {
    authored_plan_nodes(plan).into_iter().any(|(node, _)| {
        refusal_seed_scope(&node.source).is_some_and(|(languages, _, _)| {
            !super::seeds::reference_only_embeddings(languages).is_empty()
        })
    })
}

/// Embedded-template coverage diagnostics for `plan` over `workspace_files`
/// matching `include_path`, withdrawing `withheld_rows_path` through
/// non-preserving seeds/steps/operators and requesting whole execution when a
/// matched template intersects an `Except`, `Intersect`, or absence correlation.
pub fn plan_unanalyzed_embedding_gaps(
    plan: &CodeQueryPlan,
    workspace_files: &[ProjectFile],
    include_path: impl Fn(&str) -> bool,
    set_withheld_rows_path: bool,
    cancellation: Option<&CancellationToken>,
) -> UnanalyzedEmbeddingGaps {
    let is_cancelled = || cancellation.is_some_and(CancellationToken::is_cancelled);
    if is_cancelled() {
        return UnanalyzedEmbeddingGaps {
            cancelled: true,
            ..UnanalyzedEmbeddingGaps::default()
        };
    }
    if !plan_has_unanalyzed_embedding_leaves(plan) {
        return UnanalyzedEmbeddingGaps::default();
    }
    struct TemplateLeaf<'a> {
        branch: Vec<usize>,
        where_globs: &'a crate::QueryPathScope,
        embedded: Vec<(&'static str, Language)>,
        root_attributed: bool,
        in_requires_whole_op: bool,
    }
    struct Visit<'a> {
        node: &'a CodeQueryPlan,
        authored_path: Vec<usize>,
        root_attributed: bool,
        in_requires_whole_op: bool,
    }

    let mut template_leaves = Vec::new();
    let mut pending = vec![Visit {
        node: plan,
        authored_path: Vec::new(),
        root_attributed: true,
        in_requires_whole_op: false,
    }];
    while let Some(visit) = pending.pop() {
        if is_cancelled() {
            return UnanalyzedEmbeddingGaps {
                cancelled: true,
                ..UnanalyzedEmbeddingGaps::default()
            };
        }
        let node = visit.node;
        let root_attributed = visit.root_attributed
            && node.steps.iter().all(|step| {
                execution::step_preserves_except_withheld_rows_path(step)
                    || execution::step_is_value_local(step, || {
                        crate::query::plan_code_languages(node)
                    })
            });
        if let Some((languages, where_globs, _)) = refusal_seed_scope(&node.source) {
            let embedded = super::seeds::reference_only_embeddings(languages);
            if !embedded.is_empty() {
                let leaf_attributed = root_attributed
                    && match &node.source {
                        CodeQueryPlanSource::Seed(seed) => execution::seed_is_value_local(seed),
                        _ => true,
                    };
                template_leaves.push(TemplateLeaf {
                    branch: visit.authored_path,
                    where_globs,
                    embedded,
                    root_attributed: leaf_attributed,
                    in_requires_whole_op: visit.in_requires_whole_op,
                });
            }
            continue;
        }
        let preserves_attribution = matches!(
            node.source,
            CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                ..
            }
        );
        let requires_whole_op = matches!(
            &node.source,
            CodeQueryPlanSource::Set {
                op: SetOperator::Except | SetOperator::Intersect,
                ..
            }
        ) || matches!(
            &node.source,
            CodeQueryPlanSource::Correlate(correlation)
                if matches!(
                    &correlation.relation,
                    crate::query::CrossDomainRelation::ConfigurationCode(relation) if relation.absence
                )
        );
        let children = node.source.child_plans();
        for (index, child) in children.into_iter().enumerate().rev() {
            let mut authored_path = visit.authored_path.clone();
            authored_path.push(index);
            pending.push(Visit {
                node: child,
                authored_path,
                root_attributed: root_attributed && preserves_attribution,
                in_requires_whole_op: visit.in_requires_whole_op || requires_whole_op,
            });
        }
    }
    if template_leaves.is_empty() {
        return UnanalyzedEmbeddingGaps::default();
    }

    let mut templates = Vec::new();
    for file in workspace_files {
        if is_cancelled() {
            return UnanalyzedEmbeddingGaps {
                cancelled: true,
                ..UnanalyzedEmbeddingGaps::default()
            };
        }
        let Some(ext) = file.rel_path().extension().and_then(|ext| ext.to_str()) else {
            continue;
        };
        if !template_leaves.iter().any(|leaf| {
            leaf.embedded
                .iter()
                .any(|(embedding, _)| ext.eq_ignore_ascii_case(embedding))
        }) {
            continue;
        }
        let path = super::rel_path_string(file);
        if include_path(&path) {
            templates.push((
                path,
                ext.to_ascii_lowercase(),
                set_withheld_rows_path
                    .then(|| super::attributed_rows_path(file))
                    .flatten(),
            ));
        }
    }
    templates.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    let mut diagnostics = Vec::new();
    let mut origins = Vec::new();
    let mut gap_receipt = GapReceipt::NoGap;
    let mut requires_whole_execution = false;
    for (path, ext, attributed_path) in templates {
        for leaf in &template_leaves {
            if is_cancelled() {
                return UnanalyzedEmbeddingGaps {
                    cancelled: true,
                    ..UnanalyzedEmbeddingGaps::default()
                };
            }
            if let Some(&(embedding, language)) = leaf
                .embedded
                .iter()
                .find(|(embedding, _)| ext.eq_ignore_ascii_case(embedding))
                && leaf.where_globs.matches(&path)
            {
                if leaf.in_requires_whole_op {
                    requires_whole_execution = true;
                }
                let withheld_rows_path = leaf
                    .root_attributed
                    .then(|| attributed_path.clone())
                    .flatten();
                let evidence = withheld_rows_path
                    .as_deref()
                    .and_then(|path| WorkspaceRelativePath::new(path).ok())
                    .map_or_else(
                        || GapReceipt::Gap(GapAttribution::Unknown),
                        GapReceipt::for_file,
                    );
                gap_receipt = gap_receipt.union(evidence);
                let mut gap = super::seeds::unanalyzed_embedding_diagnostic(
                    &path,
                    embedding,
                    language,
                    withheld_rows_path,
                );
                gap.branch.clone_from(&leaf.branch);
                diagnostics.push(gap);
                origins.push(super::seeds::unanalyzed_embedding_site(
                    &path, embedding, language,
                ));
            }
        }
    }
    UnanalyzedEmbeddingGaps {
        diagnostics,
        origins,
        gap_receipt,
        requires_whole_execution,
        cancelled: is_cancelled(),
    }
}

/// Embedded-template coverage diagnostics for `plan` over `workspace_files`
/// matching `include_path`. Shared by `PolicyScopeDocument` template-exclusion
/// checks and Option III snapshots.
pub fn plan_unanalyzed_embedding_diagnostics(
    plan: &CodeQueryPlan,
    workspace_files: &[ProjectFile],
    include_path: impl Fn(&str) -> bool,
    set_withheld_rows_path: bool,
    cancellation: Option<&CancellationToken>,
) -> Option<Vec<CodeQueryDiagnostic>> {
    let gaps = plan_unanalyzed_embedding_gaps(
        plan,
        workspace_files,
        include_path,
        set_withheld_rows_path,
        cancellation,
    );
    (!gaps.cancelled).then_some(gaps.diagnostics)
}

fn collect_unanalyzed_embedding_diagnostics<'a>(
    plan: &CodeQueryPlan,
    workspace_paths: impl IntoIterator<Item = (&'a str, Option<String>)>,
    selected_families: Option<&BTreeSet<DiagnosticLanguageFamily>>,
    include_path: impl Fn(&str) -> bool,
    cancellation: Option<&CancellationToken>,
) -> Option<Vec<CodeQueryDiagnostic>> {
    let is_cancelled = || cancellation.is_some_and(CancellationToken::is_cancelled);
    let template_leaves = authored_plan_nodes(plan)
        .into_iter()
        .filter_map(|(node, branch)| {
            let (languages, where_globs, _) = refusal_seed_scope(&node.source)?;
            let embedded = super::seeds::reference_only_embeddings(languages);
            let matches_family = selected_families.is_none_or(|families| {
                embedded.iter().any(|&(_, language)| {
                    DiagnosticLanguageFamily::of_language(language)
                        .is_some_and(|family| families.contains(&family))
                })
            });
            (!embedded.is_empty() && matches_family).then_some((branch, where_globs, embedded))
        })
        .collect::<Vec<_>>();
    if template_leaves.is_empty() {
        return (!is_cancelled()).then(Vec::new);
    }
    let mut templates = Vec::new();
    for (path, withheld_rows_path) in workspace_paths {
        if is_cancelled() {
            return None;
        }
        let Some(extension) = Path::new(path).extension().and_then(|ext| ext.to_str()) else {
            continue;
        };
        if template_leaves.iter().any(|(_, _, embedded)| {
            embedded
                .iter()
                .any(|(embedding, _)| extension.eq_ignore_ascii_case(embedding))
        }) && include_path(path)
        {
            templates.push((path, extension, withheld_rows_path));
        }
    }
    templates.sort_unstable_by(|left, right| left.0.cmp(right.0));
    let mut diagnostics = Vec::new();
    for (path, extension, withheld_rows_path) in templates {
        for (branch, where_globs, embedded) in &template_leaves {
            if is_cancelled() {
                return None;
            }
            // A template extension can be shared by multiple languages.
            // Choose the same first language as this leaf's seed census.
            if let Some(&(embedding, language)) = embedded
                .iter()
                .find(|(embedding, _)| extension.eq_ignore_ascii_case(embedding))
                && selected_families.is_none_or(|families| {
                    DiagnosticLanguageFamily::of_language(language)
                        .is_some_and(|family| families.contains(&family))
                })
                && where_globs.matches(path)
            {
                let mut gap = super::seeds::unanalyzed_embedding_diagnostic(
                    path,
                    embedding,
                    language,
                    withheld_rows_path.clone(),
                );
                gap.branch.clone_from(branch);
                diagnostics.push(gap);
            }
        }
    }
    (!is_cancelled()).then_some(diagnostics)
}

/// A refused gap can scope an exclusion by file only when every operator
/// inside that operand preserves the file of every affected row.
fn exclusion_operand_preserves_file(branch: &CodeQueryPlan) -> bool {
    let mut pending = vec![branch];
    while let Some(node) = pending.pop() {
        if !plan_steps_preserve_file(node) {
            return false;
        }
        match &node.source {
            CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches,
            } => pending.extend(branches),
            CodeQueryPlanSource::Set {
                op: SetOperator::Except | SetOperator::Intersect,
                branches,
            } => {
                // A hidden row of file F can only add or remove operand rows
                // keyed in F, so a difference or intersection changes only F's
                // rows when every branch is file-local and its keys name the
                // row's own file. Union does not consume keys, so it needs no
                // key-file check here; a difference does, because a key from
                // another file could join rows across files.
                if !branches.iter().all(|branch| {
                    branch
                        .value_kinds()
                        .into_iter()
                        .all(except_key_names_its_file)
                }) {
                    return false;
                }
                pending.extend(branches);
            }
            CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_)
            | CodeQueryPlanSource::Join(_) => return false,
            CodeQueryPlanSource::Seed(seed) => {
                if !execution::seed_is_value_local(seed) {
                    return false;
                }
            }
            CodeQueryPlanSource::Occurrences(_)
            | CodeQueryPlanSource::Scopes(_)
            | CodeQueryPlanSource::Bindings(_)
            | CodeQueryPlanSource::Paths(_)
            | CodeQueryPlanSource::GenerationSites(_)
            | CodeQueryPlanSource::Exports(_)
            | CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::ConfigurationFacts(_) => {}
        }
    }
    true
}

#[cfg(test)]
#[path = "admission_continuation_acceptance.rs"]
mod admission_continuation_acceptance;

pub use brokk_bifrost_rql_api::structural::search::call_binding_receipts::CallBindingReadReceipts;

pub use brokk_bifrost_rql_api::structural::search::unit_rows::{
    BoundedCallAnswer, BoundedMemberRow, UnitRow, UnitRowConfigurationAnchor, UnitRowEvidence,
    UnitRowField, UnitRowItem, UnitRowItemProvenance, UnitRowItemTerminal, UnitRowKey,
    UnitRowLocation, UnitRowScalar, UnitRowUnknownField, boxed,
};

/// The same persisted surface, projected before optional site presentation.
pub(super) fn project_native_unit_row_item(
    analyzer: &dyn IAnalyzer,
    native: &PipelineRow,
    detail: CodeQueryResultDetail,
    provenance: &[CodeQueryProvenance],
    cache: &mut PipelineRenderCache,
    mut site_value: Option<super::scalar_projection::PreparedSiteValue>,
) -> UnitRowItem {
    assert!(
        matches!(
            &native.value,
            PipelineValue::CallSite(_)
                | PipelineValue::ExpressionSite(_)
                | PipelineValue::CallArgument(_)
                | PipelineValue::CallBinding(_)
        ),
        "only site-bearing rows need native unit projection"
    );
    let row = super::scalar_projection::PipelineScalarRow::new(analyzer, native);
    let domain = row.domain();
    let mut fields = Vec::new();
    let mut unknown_fields = Vec::new();
    let columns = if native.row_projection.is_empty() {
        domain
            .default_row_fields()
            .map(|field| (field.name, field.name))
            .collect::<Vec<_>>()
    } else {
        native
            .row_projection
            .iter()
            .map(|column| (column.source.as_str(), column.name.as_str()))
            .collect()
    };
    let mut site_columns = columns
        .iter()
        .filter(|(source, _)| *source == "site.value")
        .count();
    for (source, name) in columns {
        // Compact wire declarations omit these optional identities. Test
        // source names before aliasing so a renamed identity stays absent.
        // Semantic selectors always request Full and keep every scalar.
        if detail.is_compact()
            && matches!(
                (&native.value, source),
                (PipelineValue::CallSite(_), "caller_id" | "callee_id")
                    | (PipelineValue::CallBinding(_), "target_id")
            )
        {
            continue;
        }
        if source == "site.value" {
            site_columns -= 1;
            let value = if site_columns == 0 {
                site_value.take()
            } else {
                site_value.clone()
            }
            .unwrap_or_else(|| {
                super::scalar_projection::PreparedSiteValue::Unknown(
                    super::scalar_projection::unavailable_site_value(),
                )
            });
            match value {
                super::scalar_projection::PreparedSiteValue::Missing => {}
                super::scalar_projection::PreparedSiteValue::Known(value) => {
                    fields.push(UnitRowField {
                        name: boxed(name),
                        value: UnitRowScalar::SiteValue(value),
                    })
                }
                super::scalar_projection::PreparedSiteValue::Unknown(reason) => unknown_fields
                    .push(UnitRowUnknownField {
                        name: boxed(name),
                        reason,
                    }),
            }
            continue;
        }
        match row.field(source) {
            Ok(Some(value)) => fields.push(UnitRowField {
                name: boxed(name),
                value: UnitRowScalar::project(value),
            }),
            Ok(None) => {}
            Err(error) => unknown_fields.push(UnitRowUnknownField {
                name: boxed(name),
                reason: error
                    .unknown_reason()
                    .expect("registered fields fail only for unavailable evidence"),
            }),
        }
    }
    let terminal = match &native.value {
        PipelineValue::CallSite(site) => UnitRowItemTerminal::CallSite {
            proof: boxed(usage_proof_label(site.0.proof)),
            caller_fq_name: boxed(&site.0.caller.fq_name()),
            callee_fq_name: boxed(&site.callee_display_name()),
        },
        PipelineValue::ExpressionSite(site) => {
            let (kind, index, name) = expression_input_parts(&site.input);
            UnitRowItemTerminal::ExpressionSite {
                input_kind: boxed(kind),
                parameter_index: index,
                parameter_name: name.as_deref().map(boxed),
            }
        }
        PipelineValue::CallArgument(_) | PipelineValue::CallBinding(_) => {
            UnitRowItemTerminal::SourcePosition
        }
        _ => unreachable!("other rows use their registered projection"),
    };
    UnitRowItem {
        domain,
        path: boxed(&rel_path_string(
            terminal_source_file(&native.value).expect("call rows have a source file"),
        )),
        range: row.display_range(cache),
        evidence: match &native.value {
            PipelineValue::CallBinding(value) if value.site.possible_runtime_target => Some(
                brokk_bifrost_rql_api::structural::results::public_semantic_evidence(
                    false,
                    false,
                    Some("declared target is only a possible runtime target".to_owned()),
                    None,
                ),
            ),
            _ => None,
        },
        coverage: None,
        fields,
        projected_field_names: native
            .row_projection
            .iter()
            .map(|column| boxed(&column.name))
            .collect(),
        unknown_fields,
        terminal: Some(terminal),
        provenance: provenance
            .iter()
            .map(UnitRowItemProvenance::project)
            .collect(),
        provenance_truncated: native.provenance_truncated,
    }
}

pub use brokk_bifrost_rql_api::structural::search::unit_limits::{
    plan_seed_files, reached_limit_counters, remaining_seed_union_leaf_limits,
    remaining_unit_limits,
};

pub fn intersect_prefix_reserve_decoded_rows(
    access: BackendAccess,
    product: &mut IntersectPrefixProduct,
    budget: Arc<ExecutionMemoryBudget>,
) -> Result<(), MemoryBudgetExceeded> {
    <IntersectPrefixProduct as PrefixBackendExt>::reserve_decoded_rows(product, access, budget)
}
pub fn intersect_prefix_reached_limit(
    product: &IntersectPrefixProduct,
    query: &CodeQuery,
    limits: &CodeQueryExecutionLimits,
) -> Option<MergedLimit> {
    <IntersectPrefixProduct as PrefixBackendExt>::reached_limit(product, query, limits)
}
pub fn intersect_prefix_encode_product(
    product: &IntersectPrefixProduct,
    plan: &crate::query::CodeQueryPlan,
) -> Result<serde_json::Value, CorruptIntersectProduct> {
    <IntersectPrefixProduct as PrefixBackendExt>::encode_product_json(product, plan)
}
#[allow(clippy::too_many_arguments)]
pub fn intersect_prefix_decode_product(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    limits: CodeQueryExecutionLimits,
    plan: &crate::query::CodeQueryPlan,
    seed: ProjectFile,
    reads: Vec<crate::analyzer::read_ledger::ReadKey>,
    encoded: serde_json::Value,
) -> Result<IntersectPrefixProduct, CorruptIntersectProduct> {
    <IntersectPrefixProduct as PrefixBackendExt>::decode_product_json_with_limits(
        access, analyzer, workspace, limits, plan, seed, reads, encoded,
    )
}
pub fn intersect_prefix_encode_rows(
    product: &IntersectPrefixProduct,
    plan: &crate::query::CodeQueryPlan,
) -> Result<serde_json::Value, CorruptIntersectProduct> {
    <IntersectPrefixProduct as PrefixBackendExt>::encode_rows_json(product, plan)
}
pub fn intersect_prefix_decode_rows(
    access: BackendAccess,
    product: &mut IntersectPrefixProduct,
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    limits: CodeQueryExecutionLimits,
    plan: &crate::query::CodeQueryPlan,
    encoded: serde_json::Value,
) -> Result<(), CorruptIntersectProduct> {
    <IntersectPrefixProduct as PrefixBackendExt>::decode_rows_json_with_limits(
        product, access, analyzer, workspace, limits, plan, encoded,
    )
}

pub fn intersect_prefix_operand_row_counts(product: &IntersectPrefixProduct) -> Vec<usize> {
    product.payload().operands.iter().map(Vec::len).collect()
}

use brokk_bifrost_rql_api::engine::BackendAccess;

#[cfg(test)]
mod owner_merge_retry_tests {
    use super::*;

    #[test]
    fn duplicate_growth_retry_discards_only_owner_proof() {
        let mut receipt: GapReceipt = serde_json::from_value(serde_json::json!({
            "version": 3,
            "receipt": {"gap": {"files_with_causes": {
                "files": ["sample.js"],
                "causes": {"codes": ["unclassified"], "branch_owners": {
                    "limit": 2, "owners": ["1".repeat(64)]
                }}
            }}}
        }))
        .unwrap();
        let owner_bytes = receipt.estimated_branch_owner_bytes();
        assert!(owner_bytes > 0);
        let memory = ExecutionMemoryBudget::new(owner_bytes, None);
        let mut owner = memory.try_reserve(owner_bytes).unwrap();
        let mut row = MemoryReservation::new(memory.clone());
        let mut reuse = ReuseVerdict::Content;
        // This is the exact additional allocation made by the duplicate-row
        // path: the retained rows are already charged, and their merged
        // representation needs more bytes.
        retry_merge_row_without_owners(
            || row.reserve(owner_bytes),
            &mut receipt,
            &mut owner,
            &mut reuse,
        )
        .expect("discarding optional proof admits duplicate growth");
        assert!(receipt.affected_branch_owners().is_none());
        assert!(receipt.file_paths().is_some());
        assert!(matches!(
            reuse,
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
        ));
        assert_eq!(memory.local_live_bytes(), owner_bytes);
        drop(row);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn duplicate_growth_retry_preserves_real_refusal() {
        let mut receipt: GapReceipt = serde_json::from_value(serde_json::json!({
            "version": 3,
            "receipt": {"gap": {"unknown_with_causes": {
                "codes": ["unclassified"], "branch_owners": {
                    "limit": 2, "owners": ["1".repeat(64)]
                }
            }}}
        }))
        .unwrap();
        let owner_bytes = receipt.estimated_branch_owner_bytes();
        let memory = ExecutionMemoryBudget::new(owner_bytes, None);
        let mut owner = memory.try_reserve(owner_bytes).unwrap();
        let mut row = MemoryReservation::new(memory.clone());
        let mut reuse = ReuseVerdict::Content;
        assert!(
            retry_merge_row_without_owners(
                || row.reserve(owner_bytes + 1),
                &mut receipt,
                &mut owner,
                &mut reuse,
            )
            .is_err()
        );
        assert!(receipt.affected_branch_owners().is_none());
        assert_eq!(memory.local_live_bytes(), 0);
    }
}
