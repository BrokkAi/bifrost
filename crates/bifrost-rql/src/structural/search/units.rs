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

use super::*;
use crate::analyzer::semantic::SemanticBudgetDimension;
use crate::query::PlanPartitioning;
use crate::structural::execution::plan::StepOutputCap;
use crate::structural::identifier_dictionary::IdentifierDictionary;
use crate::structural::identifier_typos::IdentifierTypoTable;
use std::path::Path;
pub(super) mod reachability_operands;
pub use reachability_operands::{
    CallReachabilityOperands, CallReachabilitySinkProduct, CallReachabilitySourceProduct,
    execute_call_reachability_sink, execute_call_reachability_source,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BoundedMemberRow {
    pub(crate) identity: UnitRowKey,
    pub(crate) depth: usize,
}

/// The bounded traversal's own member rows, retained before suffix projection.
/// Only stable declaration identities are retained, not duplicate rendered rows,
/// provenance or evidence. Depth-zero seeds are member rows too.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundedCallAnswer {
    pub(crate) traversal: String,
    pub(crate) members: Vec<BoundedMemberRow>,
    pub(crate) bound: usize,
    pub(crate) frontier: Vec<(UnitRowKey, UnitRowKey)>,
    pub(crate) undecided_frontier: Vec<UnitRowKey>,
    pub(crate) membership_unknown: bool,
    #[serde(default)]
    pub(crate) budget_stopped: bool,
}

impl BoundedCallAnswer {
    pub(crate) fn status(&self) -> DepthBoundStatus {
        if self.membership_unknown {
            DepthBoundStatus::Unknown
        } else if !self.frontier.is_empty() {
            DepthBoundStatus::Reached
        } else if !self.undecided_frontier.is_empty() || self.budget_stopped {
            DepthBoundStatus::Unknown
        } else {
            DepthBoundStatus::NotReached
        }
    }
}

pub(super) fn bounded_member_row(unit: &CodeUnit) -> UnitRowKey {
    // Traversal membership is declaration identity, not a rendered source range.
    key("bounded_declaration").declaration(unit).finish()
}

pub(super) fn authored_plan_nodes(plan: &CodeQueryPlan) -> Vec<(&CodeQueryPlan, Vec<usize>)> {
    let mut pending = vec![(plan, Vec::new())];
    let mut nodes = Vec::new();
    while let Some((node, path)) = pending.pop() {
        for (index, child) in node.source.child_plans().into_iter().enumerate() {
            let mut child_path = path.clone();
            child_path.push(index);
            pending.push((child, child_path));
        }
        nodes.push((node, path));
    }
    nodes
}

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

/// Native operand rows from one seed at a root intersect cut. The rows remain
/// typed until the physical set operator and its suffix consume them.
#[derive(Debug)]
pub struct IntersectPrefixProduct {
    seed: ProjectFile,
    pub(super) operands: Vec<Vec<PipelineRow>>,
    // This live charge stays outside the serialized prefix envelope.
    reservation: MemoryReservation,
    allocation_budget: Option<Arc<ExecutionMemoryBudget>>,
    operand_step_outputs: Vec<Vec<u64>>,
    pub work: CodeQueryExecutionWork,
    pub budgeted_work: CodeQueryBudgetedWork,
    pub completion: CodeQueryCompletion,
    pub depth_bound_status: Option<DepthBoundStatus>,
    pub depth_answers: Vec<BoundedCallAnswer>,
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    pub reads: Vec<crate::analyzer::read_ledger::ReadKey>,
    pub reads_closed: bool,
    /// The operand execution's reuse verdict. Not stored: a stored prefix is
    /// complete and `Content`.
    pub reuse: ReuseVerdict,
}

impl IntersectPrefixProduct {
    /// Charge hydrated rows before retaining this decoded product for replay.
    #[doc(hidden)]
    pub fn reserve_decoded_rows(
        &mut self,
        budget: Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded> {
        self.bind_rows_to_budget(&budget)
    }

    /// Decoded identities carry no allocations from a policy. Standalone
    /// callers can also produce a prefix with a separate execution budget.
    /// Rebuild each shared allocation once before bringing such a prefix
    /// into the continuation's policy budget.
    fn bind_rows_to_budget(
        &mut self,
        budget: &Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded> {
        if self
            .allocation_budget
            .as_ref()
            .is_some_and(|owner| Arc::ptr_eq(owner, budget))
        {
            return Ok(());
        }

        let (operands, reservation) = bind_pipeline_rows_to_budget(&self.operands, budget)?;
        self.operands = operands;
        self.reservation = reservation;
        self.allocation_budget = Some(Arc::clone(budget));
        Ok(())
    }

    /// Check the complete stored prefix against this run's residual physical
    /// grant, including summed shared lanes and its whole-plan step slots.
    pub fn reached_limit(
        &self,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
    ) -> Option<MergedLimit> {
        let PlanPartitioning::Prefix { cut } = PlanPartitioning::classify_for_prefix(&query.plan)
        else {
            return Some(MergedLimit::UnitTruncated);
        };
        let whole = select_physical_plan(query, UnionExecutionStrategy::Sequential, 1, 0)
            .expect("eligible intersect has a physical plan");
        let mut cut_node = whole.node(whole.root()).dependencies()[0];
        while matches!(
            whole.node(cut_node).operator(),
            PhysicalQueryOperator::PipelineStep
        ) {
            cut_node = whole.node(cut_node).dependencies()[0];
        }
        let mut steps = vec![0_u64; unit_step_output_caps(query).len()];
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
                    .saturating_add(self.operand_step_outputs[branch][source.index()]);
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
            &unit_step_output_caps(query),
            limits,
            limits.max_pipeline_rows,
            usize::MAX,
        )
    }
    /// Require the exact blob-pinned receipt before hydrating any value named
    /// by a file. A trace may name a caller file other than the seed.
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
        let file = self.seed.with_rel_path(Path::new(rel_path));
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
                    analyzer.active_semantic_model_snapshot(),
                    None,
                    None,
                    super::type_flow::CodeQueryRootAllotment::from_execution_limits(&limits),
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

    /// Number of native rows in each authored operand.
    pub fn operand_row_counts(&self) -> impl Iterator<Item = usize> + '_ {
        self.operands.iter().map(Vec::len)
    }

    /// The persisted product envelope. The read keys live in the unit's
    /// relational read ledger; the digest binds this JSONB value to that
    /// receipt without copying a second serialized key vocabulary into it.
    pub fn encode_product_json(
        &self,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        let crate::query::PlanPartitioning::Prefix { cut } =
            PlanPartitioning::classify_for_prefix(plan)
        else {
            return Err(CorruptIntersectProduct);
        };
        if self.operands.len() != cut.operands(plan).len() {
            return Err(CorruptIntersectProduct);
        }
        let envelope = IntersectPrefixEnvelope {
            admission: self.budgeted_work.admission,
            seed: rel_path_string(&self.seed),
            operator: cut.operator(plan).label().to_string(),
            operands: self.encode_rows_json(plan)?,
            operand_step_outputs: self.operand_step_outputs.clone(),
            work: self.work,
            budgeted_work: self.budgeted_work.clone(),
            completion: self.completion.clone(),
            depth_bound_status: self.depth_bound_status,
            depth_answers: self.depth_answers.clone(),
            diagnostics: self.diagnostics.clone(),
            reads_closed: self.reads_closed,
            read_set_digest: crate::analyzer::read_ledger::read_set_digest(&self.reads).to_string(),
        };
        serde_json::to_value(envelope).map_err(|_| CorruptIntersectProduct)
    }

    /// Load one product after the policy reader has verified its read set.
    /// Any mismatch is a cache miss, including an invalid row identity.
    pub fn decode_product_json(
        analyzer: &dyn IAnalyzer,
        plan: &crate::query::CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<crate::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<Self, CorruptIntersectProduct> {
        Self::decode_product_json_with_workspace(analyzer, None, plan, seed, reads, encoded)
    }

    /// Hydrate semantic trace values using this request's workspace oracle.
    pub fn decode_product_json_with_workspace(
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        plan: &crate::query::CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<crate::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<Self, CorruptIntersectProduct> {
        Self::decode_product_json_with_limits(
            analyzer,
            workspace,
            CodeQueryExecutionLimits::default(),
            plan,
            seed,
            reads,
            encoded,
        )
    }

    /// Decode with the originating policy's limits so a dispatch rederivation
    /// uses the same semantic allowance as the prefix that published it.
    #[allow(clippy::too_many_arguments)]
    pub fn decode_product_json_with_limits(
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
        let mut product = Self {
            seed,
            operands: vec![Vec::new(); rows.len()],
            reservation: MemoryReservation::empty(),
            allocation_budget: None,
            operand_step_outputs: envelope.operand_step_outputs,
            work: envelope.work,
            budgeted_work: envelope.budgeted_work,
            completion: envelope.completion,
            depth_bound_status: envelope.depth_bound_status,
            depth_answers: envelope.depth_answers,
            diagnostics: envelope.diagnostics,
            reads,
            reads_closed: true,
            // Only a complete prefix with closed reads is stored.
            reuse: ReuseVerdict::Content,
        };
        product.decode_rows_json_with_limits(
            analyzer,
            workspace,
            limits,
            plan,
            envelope.operands,
        )?;
        Ok(product)
    }

    /// SQL-readable identities for the admitted intersect operands.
    pub fn encode_rows_json(
        &self,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        if !self.reads_closed || self.completion != CodeQueryCompletion::Complete {
            return Err(CorruptIntersectProduct);
        }
        let mut operands = Vec::with_capacity(self.operands.len());
        for rows in &self.operands {
            let mut encoded = Vec::with_capacity(rows.len());
            for row in rows {
                if row.provenance_truncated
                    || row.traces.is_empty()
                    || !row.row_projection.is_empty()
                    || row.traces.iter().any(|trace| {
                        trace.window_order.is_some()
                            || trace.seed.file != self.seed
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
                        if seed.file != self.seed {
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
                    | PipelineValue::LoopRelation(_)
                    | PipelineValue::CppExpression(_)
                    | PipelineValue::FailureHandlerState(_)
                    | PipelineValue::StatementReachability(_)
                    | PipelineValue::PendingCleanupFlow(_)
                    | PipelineValue::PythonRuleFact(_)
                    | PipelineValue::Guard(_)
                    | PipelineValue::SourceSet(_)
                    | PipelineValue::BuildTarget(_)
                    | PipelineValue::TopologyEdge(_)
                    | PipelineValue::BuildConfiguration(_)
                    | PipelineValue::RewritePath(_)
                    | PipelineValue::QualifiedPath(_)
                    | PipelineValue::PathSegment(_)
                    | PipelineValue::ConfigurationFact(_)
                    | PipelineValue::CrossDomain(_)
                    | PipelineValue::DependencyEvidence(_) => return Err(CorruptIntersectProduct),
                };
                encoded.push(identity);
            }
            operands.push(encoded);
        }
        serde_json::to_value(operands).map_err(|_| CorruptIntersectProduct)
    }

    /// Hydrate a persisted product against the exact seed blob. A malformed
    /// or stale row is a cache miss; callers recompute its prefix.
    pub fn decode_rows_json(
        &mut self,
        analyzer: &dyn IAnalyzer,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct> {
        self.decode_rows_json_with_workspace(analyzer, None, plan, encoded)
    }

    pub fn decode_rows_json_with_workspace(
        &mut self,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct> {
        self.decode_rows_json_with_limits(
            analyzer,
            workspace,
            CodeQueryExecutionLimits::default(),
            plan,
            encoded,
        )
    }

    pub fn decode_rows_json_with_limits(
        &mut self,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct> {
        let operands: Vec<Vec<IntersectRowIdentity>> =
            serde_json::from_value(encoded).map_err(|_| CorruptIntersectProduct)?;
        if operands.len() != self.operands.len() {
            return Err(CorruptIntersectProduct);
        }
        let provider = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| {
                provider.structural_language()
                    == crate::analyzer::languages::analyzed_file_language(&self.seed)
            })
            .ok_or(CorruptIntersectProduct)?;
        self.require_file_receipt(analyzer, &self.seed)?;
        let facts = provider
            .structural_facts(&self.seed)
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
                        if rel_path != rel_path_string(&self.seed)
                            || kind != node.kind
                            || span != node.span()
                        {
                            return Err(CorruptIntersectProduct);
                        }
                        let seed = hydrated_seed(&mut seeds, &self.seed, &facts, node_id);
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
                            || trace.seed_rel_path != rel_path_string(&self.seed)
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
                                    &self.seed,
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
        self.operands = hydrated;
        self.reservation = MemoryReservation::empty();
        self.allocation_budget = None;
        Ok(())
    }
}

fn hydrated_seed(
    seeds: &mut HashMap<(ProjectFile, u32), Arc<SeedMatch>>,
    file: &ProjectFile,
    facts: &Arc<FileFacts>,
    node: u32,
) -> Arc<SeedMatch> {
    Arc::clone(seeds.entry((file.clone(), node)).or_insert_with(|| {
        Arc::new(SeedMatch {
            language: crate::analyzer::languages::analyzed_file_language(file),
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
            CrossDomainValue::Correlated { code, .. }
            | CrossDomainValue::ConfigurationCode { code, .. }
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
            let mut row = row.clone();
            rebinder.bind_pipeline_value(&mut row.value)?;
            for trace in &mut row.traces {
                trace.seed = rebinder.bind_seed(&trace.seed)?;
                let mut pending = Vec::new();
                let mut cursor = trace.steps.as_deref();
                let mut parent = None;
                while let Some(node) = cursor {
                    let key = std::ptr::from_ref(node);
                    if let Some(bound) = rebinder.nodes.get(&key) {
                        parent = Some(bound.clone());
                        break;
                    }
                    pending.push(node);
                    cursor = node.parent.as_deref();
                }
                for node in pending.into_iter().rev() {
                    let step_key = std::ptr::from_ref(node.step.as_ref());
                    let step = if let Some(step) = rebinder.steps.get(&step_key) {
                        step.clone()
                    } else {
                        let mut step = node.step.as_ref().clone();
                        rebinder.bind_trace_value(&mut step.value)?;
                        let heap_bytes = memory_accounting::pipeline_trace_step_bytes(&step);
                        let step =
                            BudgetedArc::try_new_without_seed_cache(budget, step, heap_bytes)?;
                        rebinder.steps.insert(step_key, step.clone());
                        step
                    };
                    let bound = BudgetedArc::try_new_without_seed_cache(
                        budget,
                        PipelineTraceStepNode {
                            parent,
                            step,
                            len: node.len,
                        },
                        0,
                    )?;
                    rebinder
                        .nodes
                        .insert(std::ptr::from_ref(node), bound.clone());
                    parent = Some(bound);
                }
                trace.steps = parent;
            }
            refresh_pipeline_row_bytes(&mut row);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorruptIntersectProduct;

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
        | PipelineTraceValue::LoopRelation(_)
        | PipelineTraceValue::CppExpression(_)
        | PipelineTraceValue::FailureHandlerState(_)
        | PipelineTraceValue::StatementReachability(_)
        | PipelineTraceValue::PendingCleanupFlow(_)
        | PipelineTraceValue::PythonRuleFact(_)
        | PipelineTraceValue::Guard(_)
        | PipelineTraceValue::SourceSet(_)
        | PipelineTraceValue::BuildTarget(_)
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
            if value.1 == CallBindingStatus::Unavailable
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

/// A continuation either yields a complete detailed answer or withholds it.
/// An incomplete prefix never contributes a partial intersect membership.
#[derive(Debug)]
pub struct QueryContinuationResult<T> {
    pub detailed: Option<T>,
    pub completion: CodeQueryCompletion,
    pub depth_bound_status: Option<DepthBoundStatus>,
    pub diagnostics: QueryDiagnostics,
    pub work: CodeQueryExecutionWork,
    pub budgeted_work: CodeQueryBudgetedWork,
    /// The prefixes' and the suffix execution's joined reuse verdict.
    pub reuse: ReuseVerdict,
}

pub type IntersectContinuationResult = QueryContinuationResult<DetailedCodeQueryResult>;
pub type SelectorContinuationResult = QueryContinuationResult<SelectorUnitExecution>;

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

impl SelectorContinuationResult {
    pub fn into_merged_rows(self, query: &CodeQuery) -> MergedUnitRows {
        let reuse = self.reuse;
        match self.detailed {
            Some(executed) => {
                let mut detailed = executed.detailed;
                detailed.result.results.clear();
                detailed.evidence.clear();
                let mut unit = executed.unit;
                unit.release_selector_detail_charge();
                let (items, evidence) = unit
                    .rows
                    .into_iter()
                    .map(|row| (row.item, row.evidence))
                    .unzip();
                MergedUnitRows {
                    items,
                    evidence,
                    work: detailed.work,
                    budgeted_work: detailed.budgeted_work,
                    diagnostics: detailed.result.diagnostics.into_semantic(),
                    truncated: detailed.result.truncated,
                    depth_bound_status: detailed.result.depth_bound_status,
                    fair_share_divisor: 1,
                    step_output_caps: unit_step_output_caps(query),
                    reuse,
                    memory_reservation: unit.memory_reservation,
                }
            }
            None => MergedUnitRows {
                items: Vec::new(),
                evidence: Vec::new(),
                work: self.work,
                budgeted_work: self.budgeted_work,
                diagnostics: self.diagnostics.into_semantic(),
                truncated: true,
                depth_bound_status: self.depth_bound_status,
                fair_share_divisor: 1,
                step_output_caps: unit_step_output_caps(query),
                reuse,
                memory_reservation: None,
            },
        }
    }
}

impl IntersectContinuationResult {
    /// Project the once-executed suffix into the existing policy merge port.
    /// A withheld continuation carries no rows and remains incomplete.
    pub fn into_merged_rows(self, query: &CodeQuery) -> MergedUnitRows {
        let reuse = self.reuse;
        match self.detailed {
            Some(detailed) => MergedUnitRows {
                items: detailed
                    .result
                    .results
                    .iter()
                    .map(UnitRowItem::project)
                    .collect(),
                evidence: detailed
                    .evidence
                    .iter()
                    .map(UnitRowEvidence::project)
                    .collect(),
                work: detailed.work,
                budgeted_work: detailed.budgeted_work,
                diagnostics: detailed.result.diagnostics.into_semantic(),
                truncated: detailed.result.truncated,
                depth_bound_status: detailed.result.depth_bound_status,
                fair_share_divisor: 1,
                step_output_caps: unit_step_output_caps(query),
                reuse,
                memory_reservation: None,
            },
            None => MergedUnitRows {
                items: Vec::new(),
                evidence: Vec::new(),
                work: self.work,
                budgeted_work: self.budgeted_work,
                diagnostics: self.diagnostics.into_semantic(),
                truncated: true,
                depth_bound_status: self.depth_bound_status,
                fair_share_divisor: 1,
                step_output_caps: unit_step_output_caps(query),
                reuse,
                memory_reservation: None,
            },
        }
    }
}

/// A caller-certified complete, empty operand-zero result for every seed.
/// Its rows have no set members; only physical work and diagnostics survive.
#[derive(Debug)]
pub struct CompleteEmptyFromOperandZero {
    pub probes: Vec<(
        UnitExecutionResult,
        Vec<crate::analyzer::read_ledger::ReadKey>,
    )>,
}

#[allow(clippy::too_many_arguments)]
pub fn continue_empty_operand_zero(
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
pub fn continue_selector_empty_operand_zero(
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
            IntersectPrefixProduct {
                seed,
                operands: vec![Vec::new(); operands.len()],
                reservation: MemoryReservation::empty(),
                allocation_budget: None,
                operand_step_outputs: slots,
                work: probe.work,
                budgeted_work: probe.budgeted_work,
                completion: probe.completion,
                depth_bound_status: status,
                depth_answers,
                diagnostics: probe.diagnostics,
                reads,
                reads_closed: true,
                reuse: probe.reuse,
            }
        })
        .collect();
    continue_intersect_prefix_with_finalizer(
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
pub fn continue_intersect_prefix(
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
pub fn continue_selector_intersect_prefix(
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
    for prefix in &prefixes {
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
            prefix.seed == *seed
                && prefix.completion == CodeQueryCompletion::Complete
                && !prefix.reads.is_empty()
        });
    if !complete || cancellation.is_some_and(CancellationToken::is_cancelled) {
        // Withholding the continuation does not create a second cause when a
        // prefix already reported why its rows could not be enumerated. A
        // missing seed or read proof is a separate discovery failure.
        let missing_proof = prefixes.len() != seeds.len()
            || prefixes
                .iter()
                .zip(seeds)
                .any(|(prefix, seed)| prefix.seed != *seed || prefix.reads.is_empty());
        let unreported_prefix = prefixes.iter().any(|prefix| {
            prefix.completion != CodeQueryCompletion::Complete
                && !prefix.diagnostics.iter().any(|diagnostic| {
                    matches!(
                        diagnostic.impact,
                        CodeQueryDiagnosticImpact::Incomplete | CodeQueryDiagnosticImpact::Invalid
                    )
                })
        });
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
                "intersect continuation withheld because a seed prefix or read proof is incomplete"
                    .to_string(),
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
            prefix.bind_rows_to_budget(&budget)?;
        }
        for (branch, plan) in cut.operands(&query.plan).iter().enumerate() {
            let mut rows = Vec::new();
            let mut reservation = MemoryReservation::new(Arc::clone(&budget));
            for prefix in &mut prefixes {
                let operand = &mut prefix.operands[branch];
                for row in &*operand {
                    prefix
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
            let slots = &prefix.operand_step_outputs[branch];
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
    let completion = detailed.result.completion();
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
pub fn execute_intersect_prefix(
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
    let capture = std::sync::Arc::new(std::sync::Mutex::new(None));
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
        scope.with_intersect_prefix_capture(std::sync::Arc::clone(&capture)),
        &mut row_keys,
        None,
        ProjectSelectorRows,
    )
    .detailed;
    ledger.join_verdict(detailed.reuse);
    let captured = capture
        .lock()
        .expect("prefix capture lock is not poisoned")
        .take()
        .unwrap_or_default();
    let mut reservation = MemoryReservation::empty();
    let operands: Vec<_> = captured
        .into_iter()
        .map(|mut branch| {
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
    IntersectPrefixProduct {
        seed: seed_file,
        operands,
        reservation,
        allocation_budget: Some(allocation_budget),
        operand_step_outputs,
        work: detailed.work,
        budgeted_work: detailed.budgeted_work,
        // #12820: the read proof decides storage and publication only
        // (`reads_closed`). A reuse refusal leaves this run's operand rows
        // exact, so completion comes from the query result alone.
        completion: if complete {
            CodeQueryCompletion::Complete
        } else {
            CodeQueryCompletion::Incomplete {
                codes: vec![CodeQueryDiagnosticCode::SemanticResultsOmitted],
            }
        },
        depth_bound_status: detailed.result.depth_bound_status,
        depth_answers: detailed.depth_answers,
        diagnostics: detailed.result.diagnostics.into_semantic(),
        reads: ledger.keys(),
        reads_closed,
        reuse: detailed.reuse,
    }
}

/// Which files a query's seed enumeration runs over.
///
/// The default is the whole analyzed file set, which is byte for byte the
/// behavior every existing entry point has. A narrowed scope replaces the
/// enumeration only: `seed_files` is the exact file set the seed scanners
/// consider (still filtered by language and `where_globs`, still ordered by
/// each family's own comparator), and `workspace_files` is the whole-workspace
/// enumeration those scanners still need for answers a slice must not narrow --
/// the structural seed's diagnostic-only language walk and its per-provider
/// file counts. The caller computes `workspace_files` once and hands the same
/// slice to every unit, which is what keeps unit-wise execution linear in the
/// file count instead of quadratic.
type IntersectPrefixCapture = std::sync::Arc<std::sync::Mutex<Option<Vec<PlanExecution>>>>;

/// Test-only count of call-shape candidates presented to binding prefetch.
/// The owning query scope carries this probe across execution workers.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Default)]
pub struct CallBindingCandidateProbe(Arc<std::sync::atomic::AtomicU64>);

#[cfg(any(test, feature = "test-support"))]
impl CallBindingCandidateProbe {
    pub fn count(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(super) fn record(&self, count: usize) {
        self.0.fetch_add(
            u64::try_from(count).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// Request-local split receipts from the call-bindings step. An absent value
/// means the route could not supply independently captured setup evidence.
type SplitCallBindingReceipt = (
    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
);

#[derive(Clone, Default)]
pub struct CallBindingReadReceipts {
    split: Arc<std::sync::Mutex<Option<SplitCallBindingReceipt>>>,
    isolated: Arc<
        std::sync::Mutex<Option<brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt>>,
    >,
    rejected: Arc<std::sync::Mutex<Vec<(ProjectFile, Range)>>>,
}

impl std::fmt::Debug for CallBindingReadReceipts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallBindingReadReceipts")
            .finish_non_exhaustive()
    }
}

impl CallBindingReadReceipts {
    /// Consume the pair once execution has finished. None is a refusal, not
    /// evidence of complete setup or an empty request union.
    pub fn take(&self) -> Option<SplitCallBindingReceipt> {
        self.split
            .lock()
            .expect("call binding receipt sink poisoned")
            .take()
    }

    /// Full isolated binding-step receipt, captured after call-shape.
    pub fn take_isolated(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt> {
        self.isolated
            .lock()
            .expect("candidate receipt poisoned")
            .take()
    }

    pub fn take_rejected(&self) -> Vec<(ProjectFile, Range)> {
        std::mem::take(&mut *self.rejected.lock().expect("candidate proofs poisoned"))
    }

    pub(super) fn reject(&self, file: ProjectFile, range: Range) {
        self.rejected
            .lock()
            .expect("candidate proofs poisoned")
            .push((file, range));
    }

    pub(super) fn store_isolated(
        &self,
        receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
    ) {
        *self.isolated.lock().expect("candidate receipt poisoned") = Some(receipt);
    }

    pub(super) fn store(&self, receipts: Option<SplitCallBindingReceipt>) {
        *self
            .split
            .lock()
            .expect("call binding receipt sink poisoned") = receipts;
    }
}

#[derive(Debug, Clone)]
pub struct CodeQueryExecutionScope<'a> {
    pub(super) control_reaches_demand: Option<
        Result<
            Arc<super::ControlReachesDemand>,
            brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
        >,
    >,
    pub(super) refusal_subject_limit: Option<usize>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) reachability_probe: Option<super::reached_sinks::CallReachabilityDemandProbe>,
    pub(super) sink_sites: Option<Arc<super::reached_sinks::ReachedSinkSites>>,
    isolated_call_binding_receipts: Option<CallBindingReadReceipts>,
    call_binding_receipts: Option<CallBindingReadReceipts>,
    owned_call_anchors: Option<Arc<OwnedCallAnchors>>,
    #[cfg(any(test, feature = "test-support"))]
    binding_candidate_probe: Option<CallBindingCandidateProbe>,
    seed_files: Option<&'a [ProjectFile]>,
    depth_bound_status: bool,
    workspace_files: Option<&'a [ProjectFile]>,
    /// The refused sources a seed-restricted execution that is not a unit
    /// reports as its own gaps: a policy evaluated under a scope document,
    /// whose seed files are the analyzed files the document admits and whose
    /// refused sources are the ones it admits (#14646).
    scoped_refused_sources: Option<&'a [String]>,
    /// For the same scope-document evaluation, the embedded-template files
    /// (reference-only sibling extensions such as `.erb`) its document
    /// admits, which the seed step reports as unsearched (#11370, #14646).
    scoped_template_files: Option<&'a [ProjectFile]>,
    branch_path: &'a [usize],
    /// Ancestor union suffix steps appended to a flattened leaf. They run on
    /// rows normally but cannot narrow diagnostics across the original set.
    inherited_suffix_steps: usize,
    depth_key_rewrites: Option<Arc<HashMap<String, String>>>,
    /// Optional compilation-local call-target outcomes shared by selector
    /// scans. The analyzer and model authority are rechecked at query entry.
    shared_call_target_outcomes:
        Option<crate::analyzer::usages::call_relations::CallTargetOutcomeCache>,
    intersect_operands: Option<IntersectPrefixCapture>,
    pub(super) reachability_operands: Option<Arc<CallReachabilityOperands>>,
    intersect_prefix_capture: Option<IntersectPrefixCapture>,
    except_left_capture: Option<Arc<std::sync::Mutex<Option<bool>>>>,
    /// Words the host accepts as spelled correctly, for relations that guess
    /// at misspellings. A result that consulted it is valid only for this
    /// dictionary, so a host that caches results keys them by its digest.
    identifier_dictionary: Option<&'a IdentifierDictionary>,
    /// The run's known identifier misspellings, which a rules pack supplies.
    /// Without one, relations that report misspellings report nothing and
    /// say so; a host that caches results keys them by its digest.
    identifier_typos: Option<&'a IdentifierTypoTable>,
    /// The file whose call sites a reverse-in-file plan answers. Seeds then
    /// range over the workspace: the operand denotes the targets everywhere.
    reverse_entered_file: Option<&'a ProjectFile>,
    /// Whether the execution counts the sites its anchor seeds select into
    /// `CodeQueryBudgetedWork::candidate_sites`. An execution that exists only
    /// to answer a non-anchor operand, such as the sinks of a call
    /// reachability relation, turns this off so its seeds are not candidates.
    candidate_census: bool,
    /// Prepared operands replay execution gaps only. The enclosing query
    /// publishes obligations from skipped steps separately for display.
    pub(super) publish_residual_capabilities: bool,
    execution_memory_budget:
        Option<Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>>,
}

impl Default for CodeQueryExecutionScope<'_> {
    fn default() -> Self {
        Self::whole_workspace()
    }
}

impl<'a> CodeQueryExecutionScope<'a> {
    pub fn refusal_subject_limit(&self) -> Option<usize> {
        self.refusal_subject_limit
    }

    /// Mark a policy execution with the host's existing report allowance.
    /// Evidence stays full through query and unit merges; policy rendering
    /// applies the host budget once. None selects ordinary unit/direct mode,
    /// without transient site keys. This adds no query or completion limit.
    pub fn with_refusal_subject_limit(mut self, limit: Option<usize>) -> Self {
        self.refusal_subject_limit = limit;
        self
    }

    /// Attach a policy-proved demand to the terminal reaches operation.
    pub fn with_control_reaches_demand(
        mut self,
        demand: Option<
            Result<
                Arc<super::ControlReachesDemand>,
                brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
            >,
        >,
    ) -> Self {
        self.control_reaches_demand = demand;
        self
    }

    pub fn with_execution_memory_budget(
        mut self,
        budget: Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
    ) -> Self {
        self.execution_memory_budget = Some(budget);
        self
    }

    pub(super) fn execution_memory_budget(
        &self,
    ) -> Option<&Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>> {
        self.execution_memory_budget.as_ref()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_call_reachability_probe(
        mut self,
        probe: super::reached_sinks::CallReachabilityDemandProbe,
    ) -> Self {
        self.reachability_probe = Some(probe);
        self
    }

    /// Opt in only after proving a complete structural call inventory. The
    /// sink belongs to this execution; default queries do not capture it.
    #[doc(hidden)]
    pub fn with_call_binding_receipts(mut self, receipts: CallBindingReadReceipts) -> Self {
        self.call_binding_receipts = Some(receipts);
        self
    }

    /// Run only the binding step inside a candidate boundary. The caller
    /// must restrict this execution to exactly one certified syntax candidate.
    #[doc(hidden)]
    pub fn with_isolated_call_binding_receipts(
        mut self,
        receipts: CallBindingReadReceipts,
    ) -> Self {
        self.isolated_call_binding_receipts = Some(receipts.clone());
        self.call_binding_receipts = Some(receipts);
        self
    }

    pub(super) fn isolated_call_binding_receipts(&self) -> Option<CallBindingReadReceipts> {
        self.isolated_call_binding_receipts.clone()
    }

    pub(super) fn call_binding_receipts(&self) -> Option<CallBindingReadReceipts> {
        self.call_binding_receipts.clone()
    }

    /// Restrict only structurally proven site-local call selectors. Lookup
    /// authority and file-wide uncertainty remain the whole workspace/file.
    #[doc(hidden)]
    pub fn with_owned_call_anchors(mut self, anchors: Arc<OwnedCallAnchors>) -> Self {
        self.owned_call_anchors = Some(anchors);
        self
    }

    pub(super) fn owned_call_anchors(&self) -> Option<&Arc<OwnedCallAnchors>> {
        self.owned_call_anchors.as_ref()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_binding_candidate_probe(mut self, probe: CallBindingCandidateProbe) -> Self {
        self.binding_candidate_probe = Some(probe);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn binding_candidate_probe(&self) -> Option<CallBindingCandidateProbe> {
        self.binding_candidate_probe.clone()
    }

    /// Answer a reverse-in-file plan for the call sites in `file`. Only a
    /// caller that partitions such a plan by caller file creates this scope;
    /// a one-file seed restriction keeps its ordinary meaning.
    pub const fn for_reverse_entered_file(
        file: &'a ProjectFile,
        workspace_files: &'a [ProjectFile],
    ) -> Self {
        let mut scope = Self::whole_workspace();
        scope.workspace_files = Some(workspace_files);
        scope.reverse_entered_file = Some(file);
        scope
    }

    pub(super) const fn reverse_entered_file(&self) -> Option<&'a ProjectFile> {
        self.reverse_entered_file
    }

    /// Do not count this execution's seeds as candidate sites. For an execution
    /// that answers a non-anchor operand (the sinks of a call reachability
    /// relation); its product then contributes a measured zero to a sum.
    #[doc(hidden)]
    pub const fn without_candidate_census(mut self) -> Self {
        self.candidate_census = false;
        self
    }

    pub(super) const fn counts_candidate_sites(&self) -> bool {
        self.candidate_census
    }

    /// Compute traversal completion evidence for a consumer that requests it.
    /// Direct RQL defaults to enabled; policy hosts use their completion declaration.
    #[doc(hidden)]
    pub const fn with_depth_bound_status(mut self, enabled: bool) -> Self {
        self.depth_bound_status = enabled;
        self
    }

    pub(super) const fn computes_depth_bound_status(&self) -> bool {
        self.depth_bound_status
    }

    pub(super) fn depth_bound_key(&self, key: &str) -> String {
        self.depth_key_rewrites
            .as_ref()
            .and_then(|rewrites| rewrites.get(key))
            .cloned()
            .unwrap_or_else(|| key.to_owned())
    }

    /// Enumerate seeds over the analyzer's whole analyzed file set.
    pub const fn whole_workspace() -> Self {
        Self {
            #[cfg(any(test, feature = "test-support"))]
            binding_candidate_probe: None,
            #[cfg(any(test, feature = "test-support"))]
            reachability_probe: None,
            sink_sites: None,
            control_reaches_demand: None,
            refusal_subject_limit: None,
            isolated_call_binding_receipts: None,
            call_binding_receipts: None,
            owned_call_anchors: None,
            seed_files: None,
            depth_bound_status: true,
            workspace_files: None,
            branch_path: &[],
            inherited_suffix_steps: 0,
            depth_key_rewrites: None,
            shared_call_target_outcomes: None,
            intersect_operands: None,
            reachability_operands: None,
            intersect_prefix_capture: None,
            except_left_capture: None,
            identifier_dictionary: None,
            identifier_typos: None,
            reverse_entered_file: None,
            candidate_census: true,
            publish_residual_capabilities: true,
            scoped_refused_sources: None,
            scoped_template_files: None,
            execution_memory_budget: None,
        }
    }

    /// Enumerate seeds over exactly `seed_files`, with `workspace_files` as the
    /// already-computed whole-workspace enumeration.
    pub const fn for_seed_files(
        seed_files: &'a [ProjectFile],
        workspace_files: &'a [ProjectFile],
    ) -> Self {
        Self::for_seed_files_with_branch_path(seed_files, workspace_files, &[])
    }

    /// Narrow starting files while retaining the original workspace view for
    /// diagnostics and dependency resolution, and all other execution options.
    #[doc(hidden)]
    pub fn restrict_seed_files<'b>(
        self,
        seed_files: &'b [ProjectFile],
    ) -> CodeQueryExecutionScope<'b>
    where
        'a: 'b,
    {
        let mut scope: CodeQueryExecutionScope<'b> = self;
        assert!(
            scope
                .seed_files
                .is_none_or(|original| { seed_files.iter().all(|file| original.contains(file)) })
        );
        scope.seed_files = Some(seed_files);
        scope
    }

    /// Enumerate one seed file while retaining the authored union branch path.
    pub(super) const fn for_seed_files_with_branch_path(
        seed_files: &'a [ProjectFile],
        workspace_files: &'a [ProjectFile],
        branch_path: &'a [usize],
    ) -> Self {
        Self {
            #[cfg(any(test, feature = "test-support"))]
            binding_candidate_probe: None,
            #[cfg(any(test, feature = "test-support"))]
            reachability_probe: None,
            sink_sites: None,
            control_reaches_demand: None,
            refusal_subject_limit: None,
            isolated_call_binding_receipts: None,
            call_binding_receipts: None,
            owned_call_anchors: None,
            seed_files: Some(seed_files),
            depth_bound_status: true,
            workspace_files: Some(workspace_files),
            branch_path,
            inherited_suffix_steps: 0,
            depth_key_rewrites: None,
            shared_call_target_outcomes: None,
            intersect_operands: None,
            reachability_operands: None,
            intersect_prefix_capture: None,
            except_left_capture: None,
            identifier_dictionary: None,
            identifier_typos: None,
            reverse_entered_file: None,
            candidate_census: true,
            publish_residual_capabilities: true,
            scoped_refused_sources: None,
            scoped_template_files: None,
            execution_memory_budget: None,
        }
    }

    /// Attach the policy compilation's call-target cache when it has an
    /// attested workspace authority.
    #[doc(hidden)]
    pub fn with_optional_shared_call_target_outcomes(
        mut self,
        outcomes: Option<&crate::analyzer::usages::call_relations::CallTargetOutcomeCache>,
    ) -> Self {
        self.shared_call_target_outcomes = outcomes.cloned();
        self
    }

    pub(super) fn with_shared_call_target_outcomes_from(mut self, source: &Self) -> Self {
        self.shared_call_target_outcomes = source.shared_call_target_outcomes.clone();
        self.owned_call_anchors = source.owned_call_anchors.clone();
        self.call_binding_receipts = source.call_binding_receipts.clone();
        self.isolated_call_binding_receipts = source.isolated_call_binding_receipts.clone();
        self
    }

    /// Accept `dictionary`'s words in relations that guess at misspellings.
    pub const fn with_identifier_dictionary(
        mut self,
        dictionary: &'a IdentifierDictionary,
    ) -> Self {
        self.identifier_dictionary = Some(dictionary);
        self
    }

    /// Report the misspellings `typos` lists in relations that look for them.
    pub const fn with_identifier_typos(mut self, typos: &'a IdentifierTypoTable) -> Self {
        self.identifier_typos = Some(typos);
        self
    }

    /// Carry the host's spelling inputs, the dictionary and the typo table,
    /// into a scope derived from `source`.
    pub(super) fn with_spelling_inputs_from(mut self, source: &Self) -> Self {
        self.identifier_dictionary = source.identifier_dictionary;
        self.identifier_typos = source.identifier_typos;
        self
    }

    /// The known misspellings, absent when the host activated no table.
    pub(super) const fn identifier_typos(&self) -> Option<&'a IdentifierTypoTable> {
        self.identifier_typos
    }

    /// The accepted identifier words, empty when the host supplied none.
    pub(super) fn identifier_dictionary(&self) -> &'a IdentifierDictionary {
        static EMPTY: IdentifierDictionary = IdentifierDictionary::EMPTY;
        self.identifier_dictionary.unwrap_or(&EMPTY)
    }

    /// An independent ordinary plan inside a projecting operator. Preserve
    /// workspace inputs, but not the caller's seed/candidate restrictions or
    /// retained-prefix capture hooks: those belong to the outer plan.
    pub(super) fn nested_workspace_plan(&self) -> Self {
        let mut scope = Self::whole_workspace();
        scope.workspace_files = self.workspace_files;
        scope.depth_bound_status = self.depth_bound_status;
        scope.shared_call_target_outcomes = self.shared_call_target_outcomes().cloned();
        scope.identifier_dictionary = self.identifier_dictionary;
        scope.identifier_typos = self.identifier_typos;
        // A nested plan is a non-anchor operand (the sinks of a reachability
        // relation); its seeds are not the query's candidates.
        scope.candidate_census = false;
        #[cfg(any(test, feature = "test-support"))]
        {
            scope.reachability_probe = self.reachability_probe.clone();
        }
        scope
    }

    /// The exact files seed enumeration is restricted to, if any.
    pub fn seed_files(&self) -> Option<&[ProjectFile]> {
        self.sink_sites
            .as_ref()
            .map(|sites| sites.files())
            .or(self.seed_files)
    }

    /// The whole-workspace enumeration, if the caller already computed it.
    pub(super) const fn workspace_files(&self) -> Option<&'a [ProjectFile]> {
        self.workspace_files
    }

    /// Report `refused_sources`, workspace-relative paths, as this
    /// seed-restricted execution's refused-source gaps. For a policy that a
    /// scope document narrows: its seeds are the admitted analyzed files, and
    /// these are the admitted refused sources, which no seed scan can see.
    #[doc(hidden)]
    pub const fn with_scoped_refused_sources(mut self, refused_sources: &'a [String]) -> Self {
        self.scoped_refused_sources = Some(refused_sources);
        self
    }

    pub(super) const fn scoped_refused_sources(&self) -> Option<&'a [String]> {
        self.scoped_refused_sources
    }

    /// Report `template_files` as the embedded templates this seed-restricted
    /// scope-document evaluation leaves unsearched; the whole-workspace seed
    /// step reports every such file, and a restricted one otherwise reports
    /// none.
    #[doc(hidden)]
    pub const fn with_scoped_template_files(mut self, template_files: &'a [ProjectFile]) -> Self {
        self.scoped_template_files = Some(template_files);
        self
    }

    pub(super) const fn scoped_template_files(&self) -> Option<&'a [ProjectFile]> {
        self.scoped_template_files
    }

    /// The authored branch path for a narrowed union leaf.
    pub(super) const fn branch_path(&self) -> &'a [usize] {
        self.branch_path
    }

    pub(super) const fn inherited_suffix_steps(&self) -> usize {
        self.inherited_suffix_steps
    }

    pub(super) fn shared_call_target_outcomes(
        &self,
    ) -> Option<&crate::analyzer::usages::call_relations::CallTargetOutcomeCache> {
        // This cache replays one accumulated read set for the whole file.
        // A procedure-owned query must neither import foreign call-resolution
        // reads nor make its accounting depend on earlier procedure visits.
        // Keep its call-target cache query-local instead; ordinary file queries
        // retain the existing compilation-wide sharing.
        if self.owned_call_anchors.is_some() {
            None
        } else {
            self.shared_call_target_outcomes.as_ref()
        }
    }

    fn capture_except_left(
        &mut self,
        query: &CodeQuery,
    ) -> Option<Arc<std::sync::Mutex<Option<bool>>>> {
        if !self.computes_depth_bound_status()
            || !matches!(
                query.plan.source,
                CodeQueryPlanSource::Set {
                    op: SetOperator::Except,
                    ..
                }
            )
        {
            return None;
        }
        let capture = Arc::new(std::sync::Mutex::new(None));
        self.except_left_capture = Some(capture.clone());
        Some(capture)
    }

    pub(super) fn record_except_left(&self, complete_empty: bool) {
        if let Some(capture) = &self.except_left_capture {
            *capture.lock().expect("except capture lock is not poisoned") = Some(complete_empty);
        }
    }

    /// Bind validated typed operands without importing their read receipts into
    /// this continuation's traversal ledger.
    pub fn with_call_reachability_operands(
        mut self,
        operands: Arc<CallReachabilityOperands>,
    ) -> Self {
        self.reachability_operands = Some(operands);
        self
    }

    pub(super) fn with_intersect_operands(mut self, rows: Vec<PlanExecution>) -> Self {
        self.intersect_operands = Some(Arc::new(std::sync::Mutex::new(Some(rows))));
        self
    }

    pub(super) fn intersect_operands_retain_artifacts(&self) -> bool {
        self.intersect_operands.as_ref().is_some_and(|operands| {
            operands
                .lock()
                .expect("operand lock is not poisoned")
                .as_ref()
                .expect("operands not yet consumed")
                .iter()
                .flat_map(|operand| &operand.rows)
                .any(pipeline_row_retains_semantic_artifact)
        })
    }

    pub(super) fn take_intersect_operands(&self) -> Option<Vec<PlanExecution>> {
        self.intersect_operands.as_ref().map(|operands| {
            operands
                .lock()
                .expect("operand lock is not poisoned")
                .take()
                .expect("operands consumed once")
        })
    }

    pub(super) fn with_intersect_prefix_capture(mut self, capture: IntersectPrefixCapture) -> Self {
        self.intersect_prefix_capture = Some(capture);
        self
    }

    pub(super) fn intersect_prefix_capture(&self) -> Option<&IntersectPrefixCapture> {
        self.intersect_prefix_capture.as_ref()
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
pub fn execute_code_query_unit(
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
        ProjectQueryUnitRows,
    );
    drop(executed.detailed);
    let mut unit = executed.unit;
    unit.release_selector_detail_charge();
    unit.except_left_complete_empty = except_left
        .and_then(|capture| *capture.lock().expect("except capture lock is not poisoned"));
    unit
}

/// Remaining physical allowance for sequential units or union leaves.
/// Semantic limits pass through: SemanticBudget's contract bounds resident
/// admission; its cumulative work is telemetry, not a cumulative limit.
pub fn remaining_unit_limits(
    limits: CodeQueryExecutionLimits,
    _work: &CodeQueryExecutionWork,
    budgeted: &CodeQueryBudgetedWork,
) -> Option<CodeQueryExecutionLimits> {
    let subtract =
        |cap: usize, used: u64| cap.saturating_sub(usize::try_from(used).unwrap_or(usize::MAX));
    let remaining = CodeQueryExecutionLimits {
        max_scanned_files: subtract(
            limits.max_scanned_files,
            budgeted
                .admission
                .scanned_files
                .max(budgeted.import_files_resolved),
        ),
        max_scanned_source_bytes: subtract(
            limits.max_scanned_source_bytes,
            budgeted.admission.scanned_source_bytes,
        ),
        max_call_answers: subtract(limits.max_call_answers, budgeted.admission.call_answers),
        max_fact_nodes: subtract(limits.max_fact_nodes, budgeted.admission.fact_nodes),
        max_pipeline_rows: subtract(
            limits.max_pipeline_rows,
            budgeted
                .admission
                .pipeline_rows
                .max(budgeted.provenance_steps)
                .max(budgeted.import_edges_resolved),
        ),
        ..limits
    };
    (remaining.max_scanned_files > 0
        && remaining.max_scanned_source_bytes > 0
        && remaining.max_fact_nodes > 0
        && remaining.max_call_answers > 0
        && remaining.max_pipeline_rows > 0)
        .then_some(remaining)
}

/// Name an exhausted unit budget as the cause of a truncated merge whose
/// remaining physical limits left no room for further units.
pub fn push_unit_budget_diagnostic(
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
pub fn push_skipped_unit_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    skipped: usize,
    limits: CodeQueryExecutionLimits,
    work: &CodeQueryExecutionWork,
    budgeted: &CodeQueryBudgetedWork,
) {
    push_unit_budget_diagnostic(diagnostics, limits, work, budgeted);
    let diagnostic = diagnostics
        .iter_mut()
        .find(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted)
        .expect("budget diagnostic was installed");
    diagnostic
        .message
        .push_str(&format!("; skipped {skipped} units"));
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
    let mut truncated = false;
    let mut reuse = ReuseVerdict::Content;
    // Every leaf of a union is an anchor. Their counts cannot be added, because
    // one site two leaves both select counts once in the whole execution.
    let mut candidate_sites: Option<HashSet<SeedSite>> = Some(HashSet::default());

    let mut depth_answers = Vec::new();
    let mut depth_bound_status = None;

    let leaf_count = leaves.len();
    for (index, (leaf, branch_path, inherited_suffix_steps)) in leaves.into_iter().enumerate() {
        let Some(remaining) = remaining_unit_limits(limits, &work, &budgeted_work) else {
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
        .with_shared_call_target_outcomes_from(&scope)
        .with_spelling_inputs_from(&scope);
        leaf_scope.reachability_operands = scope.reachability_operands.clone();
        leaf_scope.inherited_suffix_steps = inherited_suffix_steps;
        leaf_scope.depth_key_rewrites = Some(Arc::new(leaf_traversal_rewrites(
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
            ProjectQueryUnitRows,
        );
        let detailed = executed.detailed;
        let mut leaf_result = executed.unit;
        match (
            candidate_sites.as_mut(),
            leaf_result.budgeted_work.candidate_sites,
        ) {
            (Some(sites), Some(_)) => sites.extend(detailed.candidate_site_set.iter().cloned()),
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
            let retained_bytes = leaf_result.rows.iter().map(estimated_unit_row_bytes).sum();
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

    super::execution::discharge_decided_qualifying_sites(
        unit_qualifying_sites(&rows, &diagnostics),
        &mut diagnostics,
        0,
    );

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
    budgeted_work.peak_tracked_bytes = budgeted_work
        .peak_tracked_bytes
        .max(memory_peak.additional_bytes());
    UnitExecutionResult {
        except_left_complete_empty: None,
        rows,
        work,
        budgeted_work,
        completion: code_query_completion(truncated, &diagnostics),
        depth_bound_status,
        depth_answers,
        diagnostics,
        truncated,
        reuse,
        memory_reservation: Some(Arc::new(reservation)),
    }
}

/// One selector unit's execution, both ways.
///
/// `unit` is the publishable projection of the rows -- what the merge sums,
/// what the caps are checked against, and what is stored under the unit's read
/// set. `detailed` is the same execution's live rows and evidence, which the
/// selector compiler reads instead because a selected site is derived from a
/// row's own typed value rather than from the projection's scalars, and it
/// still carries the one-shot semantic receipt the caller must charge.
#[derive(Debug)]
pub struct SelectorUnitExecution {
    pub unit: UnitExecutionResult,
    pub detailed: DetailedSelectorResult,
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
pub fn execute_code_query_selector_unit(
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
    execute_unit_with_finalizer(
        analyzer,
        flow_state,
        workspace,
        query,
        limits,
        cancellation,
        scope,
        &mut Vec::new(),
        None,
        ProjectSelectorRows,
    )
}

/// Execute one whole policy query directly into `UnitExecutionResult` without
/// allocating `SelectorResultItem` or retaining a parallel
/// `Vec<DetailedCodeQueryEvidence>`.
#[allow(clippy::too_many_arguments)]
pub fn execute_code_query_unit_only_in_scope(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> UnitExecutionResult {
    execute_unit_with_finalizer(
        analyzer,
        flow_state,
        workspace,
        query,
        limits,
        cancellation,
        scope,
        &mut Vec::new(),
        None,
        ProjectUnitOnlyRows,
    )
}

/// The dedup identity of one rendered row, over stable identities only.
///
/// This is the projection of the executor's private `PipelineKey`: every arm
/// is rendered over workspace-relative paths, content-derived declaration
/// identities, mount-free semantic wire ids, and the typed keys' own stable
/// fields. Nothing that carries a workspace root or a process-local handle
/// address enters it, so the same row keyed at two different roots -- a head
/// workspace and a base revision exported to a temporary directory -- projects
/// to the same key.
///
/// The rendering is structured rather than concatenated: `arm` names the row
/// family and `parts` are that family's identity fields in a fixed order, so
/// no separator convention can make two different rows compare equal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UnitRowKey {
    arm: Box<str>,
    parts: Vec<Box<str>>,
}

impl UnitRowKey {
    pub(super) fn heap_bytes(&self) -> usize {
        self.arm.len()
            + self.parts.capacity() * std::mem::size_of::<Box<str>>()
            + self.parts.iter().map(|part| part.len()).sum::<usize>()
    }

    /// The row family this key addresses.
    pub fn arm(&self) -> &str {
        &self.arm
    }

    /// The family's identity fields, in the family's own declared order.
    pub fn parts(&self) -> &[Box<str>] {
        &self.parts
    }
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
        self.parts.push(inner.arm);
        self.parts.push(Box::from(inner.parts.len().to_string()));
        self.parts.extend(inner.parts);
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
        let CallSiteValue(site, _, _, _, _, _, _, _) = value;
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
        UnitRowKey {
            arm: Box::from(self.arm),
            parts: self.parts,
        }
    }
}

/// Project one pipeline dedup key onto stable identities.
///
/// Exhaustive by construction: a new row family cannot reach the merge with a
/// key that silently equals another family's.
pub(super) fn unit_row_key(key_value: &PipelineKey) -> UnitRowKey {
    match key_value {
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
        PipelineKey::LoopRelation(id) => key("loop_relation").text(id).finish(),
        PipelineKey::CppExpression(id) => key("cpp_expression").text(id).finish(),
        PipelineKey::FailureHandlerState(_, id) => key("failure_handler_state").text(id).finish(),
        PipelineKey::StatementReachability(id) => key("statement_reachability").text(id).finish(),
        PipelineKey::PendingCleanupFlow(id) => key("pending_cleanup_flow").text(id).finish(),
        PipelineKey::Guard(guard) => key("guard")
            .text(&guard.procedure)
            .number(guard.guard.index())
            .finish(),
        PipelineKey::SourceSet(entity) => key("source_set").text(&entity.id).finish(),
        PipelineKey::BuildTarget(entity) => key("build_target").text(&entity.id).finish(),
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

/// One rendered row's evidence, projected onto values that survive
/// serialization and a change of workspace root.
///
/// The `ProjectFile` at each level becomes a workspace-relative path so a
/// unit can be reused under a different workspace root. The terminal evidence
/// remembers whether that rendering lost native path identity.
/// `decorated_parameter` is dropped: it is
/// runtime-only semantic identity, documented as outside the serializable row
/// model, which is why a plan carrying it classifies as `Whole`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_path_evidence: Option<CallPathEvidence>,
    pub domain: DetailedCodeQueryDomain,
    pub key: DetailedCodeQueryKey,
    pub rel_path: Box<str>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nonportable_native_path: bool,
    pub byte_span: Option<std::ops::Range<usize>>,
    pub stable_owner_candidate: Option<CodeQueryStableOwnerCandidate>,
    pub identities: UnitRowIdentities,
    pub source_slice_sha256: Option<[u8; 32]>,
    pub provenance: Vec<UnitRowProvenance>,
}

/// One provenance trace of a row, projected like its evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowProvenance {
    pub branch: Vec<usize>,
    pub seed: UnitRowProvenanceRef,
    pub steps: Vec<UnitRowProvenanceStep>,
}

/// One step of a provenance trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowProvenanceStep {
    pub op: String,
    pub result: UnitRowProvenanceRef,
    pub via: Option<UnitRowProvenanceRef>,
}

/// One value a provenance trace passed through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowProvenanceRef {
    pub domain: DetailedCodeQueryDomain,
    pub key: DetailedCodeQueryKey,
    pub rel_path: Box<str>,
    pub byte_span: Option<std::ops::Range<usize>>,
    pub display_range: Option<CodeQueryRange>,
    pub identities: UnitRowIdentities,
    pub source_slice_sha256: Option<[u8; 32]>,
}

/// The provenance identities a row or trace value carries.
// Adjacently tagged rather than internally tagged like its siblings: two of
// these variants are newtypes over an optional, and an internally tagged
// newtype variant containing an optional has no map form to write the tag
// into. The alternative -- giving those two variants a named field -- would
// rename the same value at twenty call sites to change one serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "identities", content = "identity", rename_all = "snake_case")]
pub enum UnitRowIdentities {
    None,
    Primary(Option<UnitRowIdentityCandidate>),
    ReferenceTarget(Option<UnitRowIdentityCandidate>),
    Call {
        caller: Option<UnitRowIdentityCandidate>,
        callee: Option<UnitRowIdentityCandidate>,
    },
}

/// One stable owner candidate and the file it was found in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowIdentityCandidate {
    pub rel_path: Box<str>,
    pub candidate: CodeQueryStableOwnerCandidate,
}

fn project_provenance_ref_fields(
    domain: DetailedCodeQueryDomain,
    key: &DetailedCodeQueryKey,
    file: &ProjectFile,
    byte_span: &Option<std::ops::Range<usize>>,
    display_range: Option<CodeQueryRange>,
    identities: &DetailedCodeQueryProvenanceIdentities,
    source_slice_sha256: Option<[u8; 32]>,
) -> UnitRowProvenanceRef {
    UnitRowProvenanceRef {
        domain,
        key: key.clone(),
        rel_path: Box::from(rel_path_string(file).as_str()),
        byte_span: byte_span.clone(),
        display_range,
        identities: UnitRowIdentities::project(identities),
        source_slice_sha256,
    }
}

#[allow(clippy::too_many_arguments)]
fn detailed_provenance_ref_fields(
    domain: DetailedCodeQueryDomain,
    key: &DetailedCodeQueryKey,
    rel_path: &str,
    byte_span: &Option<std::ops::Range<usize>>,
    display_range: Option<CodeQueryRange>,
    identities: &UnitRowIdentities,
    source_slice_sha256: Option<[u8; 32]>,
    root: &Path,
) -> DetailedCodeQueryProvenanceRefEvidence {
    DetailedCodeQueryProvenanceRefEvidence {
        domain,
        key: key.clone(),
        file: ProjectFile::new(root, Path::new(rel_path)),
        byte_span: byte_span.clone(),
        display_range,
        identities: identities.clone().into_detailed(root),
        source_slice_sha256,
    }
}

impl UnitRowEvidence {
    /// Project one execution's evidence row.
    pub fn project(evidence: &DetailedCodeQueryEvidence) -> Self {
        let reference = project_provenance_ref_fields(
            evidence.domain,
            &evidence.key,
            &evidence.file,
            &evidence.byte_span,
            None,
            &evidence.identities,
            evidence.source_slice_sha256,
        );
        Self {
            domain: reference.domain,
            key: reference.key,
            rel_path: reference.rel_path,
            nonportable_native_path: WorkspaceRelativePath::try_from_path(evidence.file.rel_path())
                .is_err(),
            byte_span: reference.byte_span,
            call_path_evidence: evidence.call_path_evidence.clone(),
            stable_owner_candidate: evidence.stable_owner_candidate.clone(),
            identities: reference.identities,
            source_slice_sha256: reference.source_slice_sha256,
            provenance: evidence
                .provenance
                .iter()
                .map(UnitRowProvenance::project)
                .collect(),
        }
    }

    /// Rebuild the executor's evidence row against a workspace root.
    ///
    /// `decorated_parameter` is always `None`: a plan whose rows need it is
    /// never partitioned, so no unit row ever carried one to lose.
    pub fn to_detailed(&self, root: &Path, result_index: usize) -> DetailedCodeQueryEvidence {
        let reference = detailed_provenance_ref_fields(
            self.domain,
            &self.key,
            &self.rel_path,
            &self.byte_span,
            None,
            &self.identities,
            self.source_slice_sha256,
            root,
        );
        DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: reference.domain,
            key: reference.key,
            file: reference.file,
            byte_span: reference.byte_span,
            stable_owner_candidate: self.stable_owner_candidate.clone(),
            identities: reference.identities,
            source_slice_sha256: reference.source_slice_sha256,
            provenance: self
                .provenance
                .iter()
                .map(|provenance| provenance.to_detailed(root))
                .collect(),
            decorated_parameter: None,
            call_path_evidence: self.call_path_evidence.clone(),
            runtime_keyed_read: None,
        }
    }
}

impl UnitRowProvenance {
    /// Project one execution's provenance trace.
    pub fn project(provenance: &DetailedCodeQueryProvenanceEvidence) -> Self {
        let (branch, seed, steps) = project_provenance_trace(
            &provenance.branch,
            &provenance.seed,
            provenance.steps.iter(),
            UnitRowProvenanceRef::project,
            |step| UnitRowProvenanceStep {
                op: step.op.clone(),
                result: UnitRowProvenanceRef::project(&step.result),
                via: step.via.as_ref().map(UnitRowProvenanceRef::project),
            },
        );
        Self {
            branch,
            seed,
            steps,
        }
    }

    fn to_detailed(&self, root: &Path) -> DetailedCodeQueryProvenanceEvidence {
        DetailedCodeQueryProvenanceEvidence {
            branch: self.branch.clone(),
            seed: self.seed.to_detailed(root),
            steps: self
                .steps
                .iter()
                .map(|step| DetailedCodeQueryProvenanceStepEvidence {
                    op: step.op.clone(),
                    result: step.result.to_detailed(root),
                    via: step.via.as_ref().map(|via| via.to_detailed(root)),
                })
                .collect(),
        }
    }
}

fn project_provenance_trace<Seed, Step, ProjectedSeed, ProjectedStep>(
    branch: &[usize],
    seed: &Seed,
    steps: impl Iterator<Item = Step>,
    project_seed: impl Fn(&Seed) -> ProjectedSeed,
    project_step: impl FnMut(Step) -> ProjectedStep,
) -> (Vec<usize>, ProjectedSeed, Vec<ProjectedStep>) {
    (
        branch.to_vec(),
        project_seed(seed),
        steps.map(project_step).collect(),
    )
}

impl UnitRowProvenanceRef {
    fn project(reference: &DetailedCodeQueryProvenanceRefEvidence) -> Self {
        project_provenance_ref_fields(
            reference.domain,
            &reference.key,
            &reference.file,
            &reference.byte_span,
            reference.display_range,
            &reference.identities,
            reference.source_slice_sha256,
        )
    }

    fn to_detailed(&self, root: &Path) -> DetailedCodeQueryProvenanceRefEvidence {
        detailed_provenance_ref_fields(
            self.domain,
            &self.key,
            &self.rel_path,
            &self.byte_span,
            self.display_range,
            &self.identities,
            self.source_slice_sha256,
            root,
        )
    }
}

impl UnitRowIdentities {
    fn project(identities: &DetailedCodeQueryProvenanceIdentities) -> Self {
        let candidate = |candidate: &Option<DetailedCodeQueryIdentityCandidate>| {
            candidate
                .as_ref()
                .map(|candidate| UnitRowIdentityCandidate {
                    rel_path: Box::from(rel_path_string(&candidate.file).as_str()),
                    candidate: candidate.candidate.clone(),
                })
        };
        match identities {
            DetailedCodeQueryProvenanceIdentities::None => Self::None,
            DetailedCodeQueryProvenanceIdentities::Primary(value) => {
                Self::Primary(candidate(value))
            }
            DetailedCodeQueryProvenanceIdentities::ReferenceTarget(value) => {
                Self::ReferenceTarget(candidate(value))
            }
            DetailedCodeQueryProvenanceIdentities::Call { caller, callee } => Self::Call {
                caller: candidate(caller),
                callee: candidate(callee),
            },
        }
    }

    fn into_detailed(self, root: &Path) -> DetailedCodeQueryProvenanceIdentities {
        let candidate = |candidate: Option<UnitRowIdentityCandidate>| {
            candidate.map(|candidate| DetailedCodeQueryIdentityCandidate {
                file: ProjectFile::new(root, Path::new(candidate.rel_path.as_ref())),
                candidate: candidate.candidate,
            })
        };
        match self {
            Self::None => DetailedCodeQueryProvenanceIdentities::None,
            Self::Primary(value) => {
                DetailedCodeQueryProvenanceIdentities::Primary(candidate(value))
            }
            Self::ReferenceTarget(value) => {
                DetailedCodeQueryProvenanceIdentities::ReferenceTarget(candidate(value))
            }
            Self::Call { caller, callee } => DetailedCodeQueryProvenanceIdentities::Call {
                caller: candidate(caller),
                callee: candidate(callee),
            },
        }
    }
}

/// One rendered row's public value and provenance, projected onto exactly the
/// fields the policy match adapter reads.
///
/// `CodeQueryResultItem` cannot round-trip: its value tree spells 196 static
/// labels across 118 public wire types, so a `Deserialize` implementation
/// would mean re-interning every one of them. The adapter reads a small,
/// closed subset of that tree -- a domain, a path, a display range, and a
/// handful of per-family identity and status fields -- so a unit's product
/// carries that subset and nothing else. The projection is exhaustive by
/// construction: a new row family cannot reach the adapter as a silently
/// unsupported row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowItem {
    pub domain: DetailedCodeQueryDomain,
    pub path: Box<str>,
    pub range: Option<CodeQueryRange>,
    /// The row-level semantic evidence object exactly as live query transports
    /// publish it. Absent for row families whose status fields describe a
    /// different domain fact rather than analysis evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CodeQuerySemanticEvidence>,
    /// What the analysis that produced this row proves about the rows of the
    /// same partition it did not return, and which partition that is (#3205).
    ///
    /// Carried unconditionally rather than derived from `fields`: a query
    /// projection may drop the status column the coverage was derived from, and
    /// a relation whose projection hid its solver outcome must not read as
    /// exhaustive. Absent for a family that runs no solver, whose coverage is
    /// the executed query's own envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CodeQueryRowCoverage>,
    /// Every scalar the row's domain declares and this row carries, in the
    /// domain's own declaration order.
    ///
    /// Together with `unknown_fields`, this is the row's whole addressable
    /// surface -- exactly what [`CodeQueryRowRef::field`] answers. It is carried because a relational
    /// assertion reads its bindings' rows by field name, and it reads them
    /// from the merged product of units rather than from a live execution.
    /// Optional fields the row does not carry are absent rather than null, the
    /// same answer the live row gives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<UnitRowField>,
    /// Projected output names in schema order. Empty means the domain's native
    /// public schema; a non-empty list is the exact query projection schema.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projected_field_names: Vec<Box<str>>,
    /// Registered fields whose evidence is unavailable. Preserve this across
    /// unit reuse so a cached unknown cannot become an ordinary absent value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_fields: Vec<UnitRowUnknownField>,
    /// The per-family fields the policy match adapter reads, or `None` for an
    /// analysis-only row the adapter refuses before reading any field of it.
    pub terminal: Option<UnitRowItemTerminal>,
    pub provenance: Vec<UnitRowItemProvenance>,
    pub provenance_truncated: bool,
}

impl UnitRowItem {
    pub(super) fn cap_complete_flow_endpoint(
        &mut self,
        projection: &[crate::query::QueryRowProjectionColumn],
        status: CodeQueryFlowStatus,
        reason: &'static str,
    ) {
        let mut apply = |names: &mut dyn Iterator<Item = (&str, &str)>| {
            let mut next = 0;
            for (source, name) in names {
                let field = match source {
                    "status" => UnitRowScalar::ConstrainedEnum(status.label().into()),
                    "reason" => UnitRowScalar::String(reason.into()),
                    _ => {
                        next +=
                            usize::from(self.fields.get(next).is_some_and(|f| &*f.name == name));
                        continue;
                    }
                };
                if let Some(existing) = self.fields.get_mut(next).filter(|f| &*f.name == name) {
                    existing.value = field;
                } else {
                    self.fields.insert(
                        next,
                        UnitRowField {
                            name: name.into(),
                            value: field,
                        },
                    );
                }
                next += 1;
            }
        };
        if projection.is_empty() {
            apply(
                &mut self
                    .domain
                    .row_fields()
                    .iter()
                    .map(|field| (field.name, field.name)),
            );
        } else {
            apply(
                &mut projection
                    .iter()
                    .map(|column| (column.source.as_str(), column.name.as_str())),
            );
        }
        self.coverage
            .as_mut()
            .expect("flow endpoints have coverage")
            .extent = results::coverage::flow_status_extent(status);
    }

    /// Project one rendered row.
    pub fn project(item: &CodeQueryResultItem) -> Self {
        let domain = item.value.detailed_domain();
        let row = item.value.row();
        let mut fields = Vec::new();
        let mut unknown_fields = Vec::new();
        let projected_field_names = item
            .row_projection
            .iter()
            .map(|column| boxed(&column.name))
            .collect::<Vec<_>>();
        let columns = if item.row_projection.is_empty() {
            domain
                .row_fields()
                .iter()
                .map(|field| (field.name, field.name))
                .collect::<Vec<_>>()
        } else {
            item.row_projection
                .iter()
                .map(|column| (column.source.as_str(), column.name.as_str()))
                .collect()
        };
        for (source, name) in columns {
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
        Self {
            domain,
            path: boxed(row_path(&item.value)),
            range: item.value.display_range(),
            evidence: row_semantic_evidence(&item.value).cloned(),
            coverage: item.value.row_coverage(),
            fields,
            projected_field_names,
            unknown_fields,
            terminal: UnitRowItemTerminal::project(&item.value),
            provenance: item
                .provenance
                .iter()
                .map(UnitRowItemProvenance::project)
                .collect(),
            provenance_truncated: item.provenance_truncated,
        }
    }

    /// The same persisted surface, projected before optional site presentation.
    pub(super) fn project_native(
        analyzer: &dyn IAnalyzer,
        native: &PipelineRow,
        detail: CodeQueryResultDetail,
        provenance: &[CodeQueryProvenance],
        cache: &mut PipelineRenderCache,
    ) -> Self {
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
                .row_fields()
                .iter()
                .map(|field| (field.name, field.name))
                .collect::<Vec<_>>()
        } else {
            native
                .row_projection
                .iter()
                .map(|column| (column.source.as_str(), column.name.as_str()))
                .collect()
        };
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
        let terminal =
            match &native.value {
                PipelineValue::CallSite(site) => UnitRowItemTerminal::CallSite {
                    proof: boxed(usage_proof_label(site.0.proof)),
                    caller_fq_name: boxed(&site.0.caller.fq_name()),
                    callee_fq_name: boxed(&if site.6.as_ref().is_some_and(|target| {
                        target.boundary_kind.is_some() || target.reason.is_some()
                    }) {
                        site.6
                            .as_ref()
                            .and_then(|target| target.target_fq_name.clone())
                            .unwrap_or_else(|| "<unresolved>".to_string())
                    } else {
                        site.0.callee.fq_name()
                    }),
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
        Self {
            domain,
            path: boxed(&rel_path_string(
                terminal_source_file(&native.value).expect("call rows have a source file"),
            )),
            range: row.display_range(cache),
            evidence: None,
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

    /// One scalar of this row, by the field name its domain declares.
    ///
    /// The same answer [`CodeQueryRowRef::field`] gives for the row this was
    /// projected from: `Err` for an unregistered field or unavailable evidence,
    /// and `Ok(None)` for a genuinely absent optional value. Unknown evidence
    /// carries a typed reason and must not be interpreted as null.
    pub fn field(
        &self,
        name: &str,
    ) -> Result<Option<CodeQueryRowScalarRef<'_>>, CodeQueryRowFieldError> {
        let registered = if self.projected_field_names.is_empty() {
            self.domain
                .row_fields()
                .iter()
                .any(|field| field.name == name)
        } else {
            self.projected_field_names
                .iter()
                .any(|field| field.as_ref() == name)
        };
        if !registered {
            return Err(CodeQueryRowFieldError::unregistered(self.domain, name));
        }
        if let Some(field) = self
            .unknown_fields
            .iter()
            .find(|field| field.name.as_ref() == name)
        {
            return Err(CodeQueryRowFieldError::unknown(
                self.domain,
                name,
                field.reason,
            ));
        }
        Ok(self
            .fields
            .iter()
            .find(|field| field.name.as_ref() == name)
            .map(|field| field.value.borrowed()))
    }
}

fn row_semantic_evidence(value: &CodeQueryResultValue) -> Option<&CodeQuerySemanticEvidence> {
    match value {
        CodeQueryResultValue::Procedure { value } => Some(&value.evidence),
        CodeQueryResultValue::ProgramPoint { value } => Some(&value.evidence),
        CodeQueryResultValue::ControlEdge { value } => Some(&value.evidence),
        CodeQueryResultValue::TypestateWitness { value } => Some(&value.evidence),
        CodeQueryResultValue::FlowWitness { value } => Some(&value.evidence),
        CodeQueryResultValue::AbsentMemberWitness { value } => Some(&value.evidence),
        CodeQueryResultValue::TaintFinding { value } => Some(&value.evidence),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowUnknownField {
    pub name: Box<str>,
    pub reason: CodeQueryRowFieldUnknownReason,
}

/// One scalar of a row's addressable field surface, owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowField {
    pub name: Box<str>,
    pub value: UnitRowScalar,
}

/// The owned form of [`CodeQueryRowScalarRef`].
///
/// The borrowed form is what a live row answers with and what every reader
/// consumes; this is the same value in a shape that survives serialization,
/// and the two convert without loss in either direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scalar", content = "value", rename_all = "snake_case")]
pub enum UnitRowScalar {
    StableId(Box<str>),
    String(Box<str>),
    StringList(Vec<String>),
    IntegerList(Vec<u64>),
    Integer(u64),
    Boolean(bool),
    ConstrainedEnum(Box<str>),
    DeclarationIdentity(Box<str>),
}

impl UnitRowScalar {
    fn project(value: CodeQueryRowScalarRef<'_>) -> Self {
        match value {
            CodeQueryRowScalarRef::StableId(value) => Self::StableId(boxed(value)),
            CodeQueryRowScalarRef::String(value) => Self::String(boxed(value)),
            CodeQueryRowScalarRef::StringList(value) => Self::StringList(value.to_vec()),
            CodeQueryRowScalarRef::IntegerList(value) => Self::IntegerList(value.to_vec()),
            CodeQueryRowScalarRef::Integer(value) => Self::Integer(value),
            CodeQueryRowScalarRef::Boolean(value) => Self::Boolean(value),
            CodeQueryRowScalarRef::ConstrainedEnum(value) => Self::ConstrainedEnum(boxed(value)),
            CodeQueryRowScalarRef::DeclarationIdentity(value) => {
                Self::DeclarationIdentity(boxed(value))
            }
        }
    }

    fn borrowed(&self) -> CodeQueryRowScalarRef<'_> {
        match self {
            Self::StableId(value) => CodeQueryRowScalarRef::StableId(value),
            Self::String(value) => CodeQueryRowScalarRef::String(value),
            Self::StringList(value) => CodeQueryRowScalarRef::StringList(value),
            Self::IntegerList(value) => CodeQueryRowScalarRef::IntegerList(value),
            Self::Integer(value) => CodeQueryRowScalarRef::Integer(*value),
            Self::Boolean(value) => CodeQueryRowScalarRef::Boolean(*value),
            Self::ConstrainedEnum(value) => CodeQueryRowScalarRef::ConstrainedEnum(value),
            Self::DeclarationIdentity(value) => CodeQueryRowScalarRef::DeclarationIdentity(value),
        }
    }
}

/// The per-family fields a presented row carries beyond its domain, path and
/// display range.
///
/// `SourcePosition` is the shared case: a row whose presentation is decided by
/// its domain, path and range alone, and which no terminal result shape names.
/// An analysis-only row gets a source-position terminal only when it has an
/// exact display range; the policy adapter also verifies its paired evidence
/// before using that range as a finding anchor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "terminal_kind", rename_all = "snake_case")]
pub enum UnitRowItemTerminal {
    PythonHierarchyFact {
        id: String,
        root_id: String,
        declaration_id: Option<String>,
        owner_id: Option<String>,
        target_id: Option<String>,
        target_owner_id: Option<String>,
        fact_kind: String,
        outcome: String,
        coverage: String,
        reason: Option<String>,
        ancestry_basis: crate::analyzer::usages::python_class_hierarchy::PythonAncestryBasis,
    },
    SourcePosition,
    RustPointerFinding {
        source_ranges: Vec<CodeQuerySourceSpan>,
        #[serde(default)]
        source_ranges_omitted: brokk_bifrost_core::omission::OmissionCount,
    },
    GenerationSite {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        kind: Box<str>,
    },
    /// A cross-domain row (#3284). The row itself is anchored at its code
    /// row (or at the configuration fact of a configuration witness); the
    /// configuration fact's own exact anchor travels here so a correlated
    /// finding keeps both sides' evidence.
    CrossDomain {
        operator: Box<str>,
        domain: Box<str>,
        configuration: Option<UnitRowConfigurationAnchor>,
        dependency_mitigation: Option<Box<UnitRowDependencyMitigation>>,
    },
    StructuralMatch {
        kind: Box<str>,
        /// The matched node's own range, which is where an assertion subject
        /// row is anchored. Absent when the match carried no node range.
        node_range: Option<CodeQueryRange>,
        /// Every capture the pattern bound, which is the whole of an assertion
        /// subject's join: an assert names a capture, and the capture's AST id
        /// is what the row families are joined on.
        captures: Vec<UnitRowCapture>,
        /// Why the selecting language relation is only a heuristic, when it
        /// is one; the match adapter then reports the finding as possible.
        heuristic: Option<Box<str>>,
    },
    Declaration {
        kind: Box<str>,
        fq_name: Box<str>,
    },
    Binding {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        name: Box<str>,
        kind: Box<str>,
    },
    Occurrence {
        id: Box<str>,
        ast_id: Box<str>,
        class: Box<str>,
        role: Box<str>,
        namespace: Box<str>,
    },
    File,
    ReferenceSite {
        proof: Box<str>,
        target_fq_name: Box<str>,
        usage_kind: Box<str>,
        reference_facets: UnitRowReferenceFacets,
    },
    ReferenceEdge {
        id: Box<str>,
        reference_facets: UnitRowReferenceFacets,
        proof: Box<str>,
        usage_kind: Box<str>,
        site_class: Box<str>,
        owner_relation: Box<str>,
        edge_provenance: Box<str>,
        generation: u64,
    },
    CallSite {
        proof: Box<str>,
        caller_fq_name: Box<str>,
        callee_fq_name: Box<str>,
    },
    ExpressionSite {
        input_kind: Box<str>,
        parameter_index: Option<usize>,
        parameter_name: Option<Box<str>>,
    },
    DecoratedParameter {
        id: Box<str>,
        parameter_id: Box<str>,
        terminal: bool,
        completion: Box<str>,
        coverage: Box<str>,
    },
    JsxAttributeValue {
        id: Box<str>,
        ast_id: Box<str>,
        element_identity: Box<str>,
        coverage: Box<str>,
        reason: Option<Box<str>>,
    },
    FieldWriteValue {
        id: Box<str>,
        assignment_ast_id: Box<str>,
        rhs_ast_id: Box<str>,
        receiver_identity_id: Box<str>,
        member_target_id: Box<str>,
        proof: Box<str>,
        completeness: Box<str>,
        coverage: Box<str>,
    },
    CallResult {
        proof: Box<str>,
    },
    /// A call-effect row selected from a structural seed. It keeps the
    /// effect-domain terminal distinct while exposing the seed captures to
    /// assertion policies that join loop/input evidence after filtering.
    CallEffect {
        captures: Vec<UnitRowCapture>,
    },
    ResultSubjectUse {
        proof: Box<str>,
        completeness: Box<str>,
        outcome: Box<str>,
    },
    AbsentMemberFinding {
        also_fails_at: Vec<UnitRowLocation>,
    },
}

/// Exact source location retained with an absent-member policy row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowLocation {
    pub path: Box<str>,
    pub range: CodeQueryRange,
    pub start_byte: u64,
    pub end_byte: u64,
}

/// One capture of a structural match, projected onto the fields a policy joins
/// on.
///
/// The captured text and its start line are not carried: nothing that consumes
/// a projected row reads them, and a row's own evidence already locates it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowCapture {
    pub name: Box<str>,
    pub ast_id: Option<Box<str>>,
    /// The captured node's normalized kind, which says whether the capture is
    /// an identifier occurrence at all.
    pub kind: Option<Box<str>>,
    /// The captured node's display region, which is what a containment assert
    /// compares a declaring scope against.
    pub range: Option<CodeQueryRange>,
}

impl UnitRowCapture {
    fn project(capture: &CodeQueryCapture) -> Self {
        Self {
            name: boxed(&capture.name),
            ast_id: capture.ast_id.as_deref().map(boxed),
            kind: capture.kind.map(boxed),
            range: capture.range,
        }
    }
}

/// The exact anchor of the configuration fact a cross-domain row carries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowConfigurationAnchor {
    pub path: Box<str>,
    pub start_byte: usize,
    pub end_byte: usize,
    pub range: CodeQueryRange,
}

/// Query-lifetime/persisted unit projection of the dependency relation proof.
/// This carries explicit reviewed mapping and bounded effective-file evidence,
/// never a runtime safety assertion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowDependencyMitigation {
    pub dependency_id: String,
    pub owner: String,
    pub mapping_id: String,
    pub mitigated: bool,
    pub effective: Option<serde_json::Value>,
    pub contributors: Vec<UnitRowConfigurationAnchor>,
}

/// Borrow a public row string as the projection's owned form.
fn boxed(value: &str) -> Box<str> {
    Box::from(value)
}

impl UnitRowItemTerminal {
    fn project(value: &CodeQueryResultValue) -> Option<Self> {
        let terminal = match value {
            CodeQueryResultValue::PythonHierarchyFact { value } => Self::PythonHierarchyFact {
                id: value.id.clone(),
                root_id: value.root_id.clone(),
                declaration_id: value.declaration_id.clone(),
                owner_id: value.owner_id.clone(),
                target_id: value.target_id.clone(),
                target_owner_id: value.target_owner_id.clone(),
                fact_kind: value.fact_kind.to_owned(),
                outcome: value.outcome.to_owned(),
                coverage: value.coverage.to_owned(),
                reason: value.reason.map(str::to_owned),
                ancestry_basis: value.ancestry_basis.clone(),
            },
            CodeQueryResultValue::StructuralMatch { value } => {
                UnitRowItemTerminal::StructuralMatch {
                    kind: boxed(value.kind),
                    node_range: value.node_range,
                    captures: value.captures.iter().map(UnitRowCapture::project).collect(),
                    heuristic: value.heuristic.map(boxed),
                }
            }
            CodeQueryResultValue::Declaration { value } => UnitRowItemTerminal::Declaration {
                kind: boxed(value.kind),
                fq_name: boxed(&value.fq_name),
            },
            CodeQueryResultValue::Binding { value } => UnitRowItemTerminal::Binding {
                id: boxed(&value.id),
                ast_id: value.ast_id.as_deref().map(boxed),
                name: boxed(&value.name),
                kind: boxed(value.kind),
            },
            CodeQueryResultValue::Occurrence { value } => UnitRowItemTerminal::Occurrence {
                id: boxed(&value.id),
                ast_id: boxed(&value.ast_id),
                class: boxed(value.class),
                role: boxed(value.role),
                namespace: boxed(value.namespace),
            },
            CodeQueryResultValue::File { .. } => UnitRowItemTerminal::File,
            CodeQueryResultValue::GenerationSite { value } => UnitRowItemTerminal::GenerationSite {
                id: boxed(&value.id),
                ast_id: value.ast_id.as_deref().map(boxed),
                kind: boxed(value.kind),
            },
            CodeQueryResultValue::ReferenceSite { value } => UnitRowItemTerminal::ReferenceSite {
                proof: boxed(value.proof),
                target_fq_name: boxed(&value.target.fq_name),
                usage_kind: boxed(value.usage_kind),
                reference_facets: (&value.reference_facets).into(),
            },
            CodeQueryResultValue::ReferenceEdge { value } => UnitRowItemTerminal::ReferenceEdge {
                id: boxed(&value.id),
                reference_facets: (&value.reference_facets).into(),
                proof: boxed(value.proof),
                usage_kind: boxed(value.usage_kind),
                site_class: boxed(value.site_class),
                owner_relation: boxed(value.owner_relation),
                edge_provenance: boxed(value.provenance),
                generation: value.generation,
            },
            CodeQueryResultValue::CallSite { value } => UnitRowItemTerminal::CallSite {
                proof: boxed(value.proof),
                caller_fq_name: boxed(&value.caller.fq_name),
                callee_fq_name: boxed(value.callee.as_ref().map_or(
                    value.target_fq_name.as_deref().unwrap_or("<unresolved>"),
                    |callee| callee.fq_name.as_str(),
                )),
            },
            CodeQueryResultValue::ExpressionSite { value } => UnitRowItemTerminal::ExpressionSite {
                input_kind: boxed(value.input_kind),
                parameter_index: value.parameter_index,
                parameter_name: value.parameter_name.as_deref().map(boxed),
            },
            CodeQueryResultValue::DecoratedParameter { value } => {
                UnitRowItemTerminal::DecoratedParameter {
                    id: boxed(&value.id),
                    parameter_id: boxed(&value.parameter_id),
                    terminal: value.terminal,
                    completion: boxed(value.completion),
                    coverage: boxed(value.coverage),
                }
            }
            CodeQueryResultValue::JsxAttributeValue { value } => {
                UnitRowItemTerminal::JsxAttributeValue {
                    id: boxed(&value.id),
                    ast_id: boxed(&value.ast_id),
                    element_identity: boxed(value.element_identity),
                    coverage: boxed(value.coverage),
                    reason: value.reason.map(boxed),
                }
            }
            CodeQueryResultValue::FieldWriteValue { value } => {
                UnitRowItemTerminal::FieldWriteValue {
                    id: boxed(&value.id),
                    assignment_ast_id: boxed(&value.assignment_ast_id),
                    rhs_ast_id: boxed(&value.rhs_ast_id),
                    receiver_identity_id: boxed(&value.receiver_identity_id),
                    member_target_id: boxed(&value.member_target_id),
                    proof: boxed(value.proof),
                    completeness: boxed(value.completeness),
                    coverage: boxed(value.coverage),
                }
            }
            CodeQueryResultValue::RuntimeKeyedReadValue { .. } => {
                UnitRowItemTerminal::SourcePosition
            }
            CodeQueryResultValue::CallResult { value } => UnitRowItemTerminal::CallResult {
                proof: boxed(value.proof),
            },
            CodeQueryResultValue::CallEffect { value } => {
                if value.captures.is_empty() {
                    return None;
                }
                UnitRowItemTerminal::CallEffect {
                    captures: value.captures.iter().map(UnitRowCapture::project).collect(),
                }
            }
            CodeQueryResultValue::ResultSubjectUse { value } => {
                UnitRowItemTerminal::ResultSubjectUse {
                    proof: boxed(value.proof),
                    completeness: boxed(value.completeness),
                    outcome: boxed(value.outcome.label()),
                }
            }
            CodeQueryResultValue::AbsentMemberFinding { value } => {
                UnitRowItemTerminal::AbsentMemberFinding {
                    also_fails_at: value
                        .also_fails_at_locations
                        .iter()
                        .map(|location| UnitRowLocation {
                            path: boxed(&location.path),
                            range: location.range,
                            start_byte: u64::try_from(location.start_byte)
                                .expect("source byte offsets fit in u64"),
                            end_byte: u64::try_from(location.end_byte)
                                .expect("source byte offsets fit in u64"),
                        })
                        .collect(),
                }
            }
            CodeQueryResultValue::LexicalScope { .. }
            | CodeQueryResultValue::ResolutionCandidate { .. }
            | CodeQueryResultValue::StateEvent { .. }
            | CodeQueryResultValue::BindingInitializerCall { .. }
            | CodeQueryResultValue::FieldWrite { .. }
            | CodeQueryResultValue::FieldRead { .. }
            | CodeQueryResultValue::RewritePath { .. }
            | CodeQueryResultValue::FlowRelation { .. }
            | CodeQueryResultValue::ControlRelation { .. }
            | CodeQueryResultValue::BranchRelation { .. }
            | CodeQueryResultValue::CppExpression { .. }
            | CodeQueryResultValue::LoopRelation { .. }
            | CodeQueryResultValue::FailureHandlerState { .. }
            | CodeQueryResultValue::StatementReachability { .. }
            | CodeQueryResultValue::PendingCleanupFlow { .. }
            | CodeQueryResultValue::PythonRuleFact { .. }
            | CodeQueryResultValue::RustMarkerImpl { .. }
            | CodeQueryResultValue::Guard { .. }
            | CodeQueryResultValue::QualifiedPath { .. }
            | CodeQueryResultValue::Export { .. }
            | CodeQueryResultValue::DeclarationState { .. }
            | CodeQueryResultValue::PathSegment { .. }
            | CodeQueryResultValue::SourceSet { .. }
            | CodeQueryResultValue::BuildTarget { .. }
            | CodeQueryResultValue::TopologyEdge { .. }
            | CodeQueryResultValue::BuildConfiguration { .. }
            | CodeQueryResultValue::DependencyEvidence { .. }
            | CodeQueryResultValue::ConfigurationFact { .. } => UnitRowItemTerminal::SourcePosition,
            CodeQueryResultValue::RustPointerFinding { value } => {
                UnitRowItemTerminal::RustPointerFinding {
                    source_ranges: value.source_ranges.clone(),
                    source_ranges_omitted: value.source_ranges_omitted,
                }
            }
            CodeQueryResultValue::CrossDomain { value } => UnitRowItemTerminal::CrossDomain {
                operator: boxed(value.operator),
                domain: boxed(value.domain),
                dependency_mitigation: value.mitigated.map(|mitigated| {
                    Box::new(UnitRowDependencyMitigation {
                        dependency_id: value
                            .dependency_id
                            .clone()
                            .expect("dependency mitigation witnesses carry dependency identity"),
                        owner: value
                            .owner
                            .clone()
                            .expect("dependency mitigation witnesses carry owner mapping"),
                        mapping_id: value
                            .mapping_id
                            .clone()
                            .expect("dependency mitigation witnesses carry mapping identity"),
                        mitigated,
                        effective: value.effective_configuration.as_ref().map(|effective| {
                            serde_json::to_value(effective)
                                .expect("canonical effective configuration serializes")
                        }),
                        contributors: value
                            .configuration_contributors
                            .iter()
                            .map(|fact| UnitRowConfigurationAnchor {
                                path: boxed(&fact.path),
                                start_byte: fact.start_byte,
                                end_byte: fact.end_byte,
                                range: fact.range,
                            })
                            .collect(),
                    })
                }),
                configuration: value.configuration.as_ref().map(|configuration| {
                    UnitRowConfigurationAnchor {
                        path: boxed(&configuration.path),
                        start_byte: configuration.start_byte,
                        end_byte: configuration.end_byte,
                        range: configuration.range,
                    }
                }),
            },
            CodeQueryResultValue::Procedure { .. }
            | CodeQueryResultValue::ProgramPoint { .. }
            | CodeQueryResultValue::ControlEdge { .. }
            | CodeQueryResultValue::TypestateFinding { .. }
            | CodeQueryResultValue::TypestateWitness { .. }
            | CodeQueryResultValue::FlowEndpoint { .. }
            | CodeQueryResultValue::FlowWitness { .. }
            | CodeQueryResultValue::AbsentMemberWitness { .. }
            | CodeQueryResultValue::TaintFinding { .. }
            | CodeQueryResultValue::ClassSetRow { .. }
            | CodeQueryResultValue::ReceiverAnalysis { .. }
            | CodeQueryResultValue::MemberTargetAnalysis { .. }
            | CodeQueryResultValue::ReceiverOutcome { .. }
            | CodeQueryResultValue::ReceiverEvidence { .. }
            | CodeQueryResultValue::PointsToCandidate { .. }
            | CodeQueryResultValue::CallShape { .. }
            | CodeQueryResultValue::CallArgumentGroup { .. }
            | CodeQueryResultValue::CallArgument { .. }
            | CodeQueryResultValue::CallBinding { .. }
            | CodeQueryResultValue::CallResultContract { .. }
            | CodeQueryResultValue::CallResultObligation { .. }
            | CodeQueryResultValue::ResultContractUse { .. }
            | CodeQueryResultValue::ResultContractFailureUse { .. }
            | CodeQueryResultValue::NilnessOperation { .. }
            | CodeQueryResultValue::SwitchCoverage { .. }
            | CodeQueryResultValue::AssignmentRelation { .. }
            | CodeQueryResultValue::DetachedTaskTransfer { .. }
            | CodeQueryResultValue::ProcedureEffect { .. }
            | CodeQueryResultValue::CallableSignature { .. }
            | CodeQueryResultValue::LiteralOccurrence { .. }
            | CodeQueryResultValue::CallableMetrics { .. }
            | CodeQueryResultValue::SignatureParameter { .. }
            | CodeQueryResultValue::CallableApplicability { .. }
            | CodeQueryResultValue::OverloadSelection { .. }
            | CodeQueryResultValue::MemberSelection { .. }
            | CodeQueryResultValue::CandidateHop { .. }
            | CodeQueryResultValue::DispatchOutcome { .. }
            | CodeQueryResultValue::DispatchTarget { .. }
            | CodeQueryResultValue::MemberFamily { .. }
            | CodeQueryResultValue::MemberFamilyEdge { .. } => {
                if value.display_range().is_some() {
                    UnitRowItemTerminal::SourcePosition
                } else {
                    return None;
                }
            }
        };
        Some(terminal)
    }
}

/// The path a presented row's own terminal presentation compares against the
/// evidence file.
///
/// A topology row's claim is about the build file it read, so that is its
/// path; every other family spells its own source file. Exhaustive, so a new
/// row family must state which of the two it is.
fn row_path(value: &CodeQueryResultValue) -> &str {
    match value {
        CodeQueryResultValue::StructuralMatch { value } => &value.path,
        CodeQueryResultValue::Declaration { value } => &value.path,
        CodeQueryResultValue::File { value } => &value.path,
        CodeQueryResultValue::ReferenceSite { value } => &value.path,
        CodeQueryResultValue::CallSite { value } => &value.path,
        CodeQueryResultValue::ExpressionSite { value } => &value.path,
        CodeQueryResultValue::DecoratedParameter { value } => &value.path,
        CodeQueryResultValue::JsxAttributeValue { value } => &value.path,
        CodeQueryResultValue::FieldWriteValue { value } => &value.path,
        CodeQueryResultValue::RuntimeKeyedReadValue { value } => &value.path,
        CodeQueryResultValue::CallResult { value } => &value.path,
        CodeQueryResultValue::Occurrence { value } => &value.path,
        CodeQueryResultValue::LexicalScope { value } => &value.path,
        CodeQueryResultValue::Binding { value } => &value.path,
        CodeQueryResultValue::ResolutionCandidate { value } => &value.path,
        CodeQueryResultValue::GenerationSite { value } => &value.path,
        CodeQueryResultValue::StateEvent { value } => &value.path,
        CodeQueryResultValue::BindingInitializerCall { value } => &value.path,
        CodeQueryResultValue::FieldWrite { value } => &value.path,
        CodeQueryResultValue::FieldRead { value } => &value.path,
        CodeQueryResultValue::RewritePath { value } => &value.path,
        CodeQueryResultValue::FlowRelation { value } => &value.path,
        CodeQueryResultValue::ControlRelation { value } => &value.path,
        CodeQueryResultValue::BranchRelation { value } => &value.path,
        CodeQueryResultValue::CppExpression { value } => &value.path,
        CodeQueryResultValue::LoopRelation { value } => &value.path,
        CodeQueryResultValue::FailureHandlerState { value } => &value.path,
        CodeQueryResultValue::StatementReachability { value } => &value.path,
        CodeQueryResultValue::PendingCleanupFlow { value } => &value.path,
        CodeQueryResultValue::PythonRuleFact { value } => &value.path,
        CodeQueryResultValue::Guard { value } => &value.path,
        CodeQueryResultValue::ReferenceEdge { value } => &value.path,
        CodeQueryResultValue::QualifiedPath { value } => &value.path,
        CodeQueryResultValue::Export { value } => &value.path,
        CodeQueryResultValue::DeclarationState { value } => &value.path,
        CodeQueryResultValue::PathSegment { value } => &value.path,
        CodeQueryResultValue::DependencyEvidence { value } => &value.path,
        CodeQueryResultValue::ConfigurationFact { value } => &value.path,
        CodeQueryResultValue::CrossDomain { value } => &value.path,
        CodeQueryResultValue::SourceSet { value } => &value.build_file,
        CodeQueryResultValue::BuildTarget { value } => &value.build_file,
        CodeQueryResultValue::TopologyEdge { value } => &value.build_file,
        CodeQueryResultValue::BuildConfiguration { value } => &value.path,
        CodeQueryResultValue::Procedure { value } => &value.path,
        CodeQueryResultValue::ProgramPoint { value } => &value.path,
        CodeQueryResultValue::ControlEdge { value } => &value.path,
        CodeQueryResultValue::TypestateFinding { value } => &value.path,
        CodeQueryResultValue::TypestateWitness { value } => &value.path,
        CodeQueryResultValue::FlowEndpoint { value } => &value.path,
        CodeQueryResultValue::FlowWitness { value } => &value.path,
        CodeQueryResultValue::AbsentMemberWitness { value } => &value.path,
        CodeQueryResultValue::TaintFinding { value } => &value.path,
        CodeQueryResultValue::RustMarkerImpl { value } => &value.path,
        CodeQueryResultValue::RustPointerFinding { value } => &value.path,
        CodeQueryResultValue::ClassSetRow { value } => &value.file,
        CodeQueryResultValue::AbsentMemberFinding { value } => &value.file,
        CodeQueryResultValue::ReceiverAnalysis { value } => &value.path,
        CodeQueryResultValue::MemberTargetAnalysis { value } => &value.path,
        CodeQueryResultValue::ReceiverOutcome { value } => &value.path,
        CodeQueryResultValue::ReceiverEvidence { value } => &value.path,
        CodeQueryResultValue::PointsToCandidate { value } => &value.path,
        CodeQueryResultValue::CallShape { value } => &value.path,
        CodeQueryResultValue::CallArgumentGroup { value } => &value.path,
        CodeQueryResultValue::CallArgument { value } => &value.path,
        CodeQueryResultValue::CallBinding { value } => &value.path,
        CodeQueryResultValue::CallEffect { value } => &value.path,
        CodeQueryResultValue::CallResultContract { value } => &value.path,
        CodeQueryResultValue::CallResultObligation { value } => &value.path,
        CodeQueryResultValue::ResultSubjectUse { value } => &value.path,
        CodeQueryResultValue::ResultContractUse { value } => &value.path,
        CodeQueryResultValue::ResultContractFailureUse { value } => &value.path,
        CodeQueryResultValue::NilnessOperation { value } => &value.path,
        CodeQueryResultValue::SwitchCoverage { value } => &value.path,
        CodeQueryResultValue::AssignmentRelation { value } => &value.path,
        CodeQueryResultValue::DetachedTaskTransfer { value } => &value.path,
        CodeQueryResultValue::ProcedureEffect { value } => &value.path,
        CodeQueryResultValue::CallableSignature { value } => &value.path,
        CodeQueryResultValue::LiteralOccurrence { value } => &value.path,
        CodeQueryResultValue::CallableMetrics { value } => &value.path,
        CodeQueryResultValue::SignatureParameter { value } => &value.path,
        CodeQueryResultValue::CallableApplicability { value } => &value.path,
        CodeQueryResultValue::OverloadSelection { value } => &value.path,
        CodeQueryResultValue::MemberSelection { value } => &value.path,
        CodeQueryResultValue::CandidateHop { value } => &value.path,
        CodeQueryResultValue::DispatchOutcome { value } => &value.path,
        CodeQueryResultValue::DispatchTarget { value } => &value.path,
        CodeQueryResultValue::MemberFamily { value } => &value.path,
        CodeQueryResultValue::MemberFamilyEdge { value } => &value.path,
        CodeQueryResultValue::PythonHierarchyFact { value } => &value.path,
    }
}

/// One provenance trace of a rendered row, projected like the row itself.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowItemProvenance {
    pub branch: Vec<usize>,
    pub seed: UnitRowItemRef,
    pub steps: Vec<UnitRowItemProvenanceStep>,
}

/// One step of a projected provenance trace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowItemProvenanceStep {
    pub op: Box<str>,
    pub result: UnitRowItemRef,
    pub via: Option<UnitRowItemRef>,
}

/// One value a projected provenance trace passed through.
///
/// `kind` and `path` are the two fields every reference carries and the
/// adapter reads for every family, including the ones it can only publish as
/// unsupported; `value` is the per-family payload of the arms it adapts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRowItemRef {
    pub kind: Box<str>,
    pub path: Box<str>,
    pub value: UnitRowItemRefValue,
}

/// Owned reference facets retained in unit rows and policy findings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowReferenceFacets {
    pub known: Vec<Box<str>>,
    pub undecided: Vec<Box<str>>,
}

impl From<&CodeQueryReferenceFacets> for UnitRowReferenceFacets {
    fn from(facets: &CodeQueryReferenceFacets) -> Self {
        Self {
            known: facets.known.iter().map(|label| boxed(label)).collect(),
            undecided: facets.undecided.iter().map(|label| boxed(label)).collect(),
        }
    }
}

/// The per-family fields of one projected provenance reference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "ref", rename_all = "snake_case")]
pub enum UnitRowItemRefValue {
    PythonHierarchyFact {
        id: String,
        root_id: String,
        declaration_id: Option<String>,
        owner_id: Option<String>,
        target_id: Option<String>,
        target_owner_id: Option<String>,
        fact_kind: String,
        outcome: String,
        coverage: String,
        reason: Option<String>,
        range: CodeQueryRange,
        ancestry_basis: crate::analyzer::usages::python_class_hierarchy::PythonAncestryBasis,
    },
    Unsupported,
    StructuralMatch {
        kind: Box<str>,
        node_range: Option<CodeQueryRange>,
    },
    Binding {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        name: Box<str>,
        kind: Box<str>,
        range: CodeQueryRange,
    },
    LexicalScope {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        index: u32,
        range: CodeQueryRange,
    },
    Occurrence {
        id: Box<str>,
        ast_id: Box<str>,
        class: Box<str>,
        role: Box<str>,
        namespace: Box<str>,
        range: CodeQueryRange,
    },
    Declaration {
        kind: Box<str>,
        fq_name: Box<str>,
        node_range: Option<CodeQueryRange>,
    },
    File,
    GenerationSite {
        id: Box<str>,
        ast_id: Option<Box<str>>,
        kind: Box<str>,
        range: CodeQueryRange,
    },
    ReferenceSite {
        range: CodeQueryRange,
        target_fq_name: Box<str>,
        usage_kind: Option<Box<str>>,
        proof: Box<str>,
        reference_facets: UnitRowReferenceFacets,
    },
    ReferenceEdge {
        id: Box<str>,
        range: CodeQueryRange,
        proof: Box<str>,
        reference_facets: UnitRowReferenceFacets,
    },
    CallSite {
        range: CodeQueryRange,
        caller_fq_name: Box<str>,
        callee_fq_name: Box<str>,
        proof: Box<str>,
    },
    ExpressionSite {
        range: CodeQueryRange,
        input_kind: Box<str>,
        parameter_index: Option<usize>,
        parameter_name: Option<Box<str>>,
    },
    JsxAttributeValue {
        id: Box<str>,
        ast_id: Box<str>,
        range: CodeQueryRange,
        element_identity: Box<str>,
        coverage: Box<str>,
    },
    MemberTargetAnalysis {
        site_id: Box<str>,
        receiver_range: CodeQueryRange,
        outcome: Box<str>,
        coverage: Box<str>,
        capture: Option<Box<str>>,
    },
    FieldWriteValue {
        id: Box<str>,
        assignment_ast_id: Box<str>,
        rhs_ast_id: Box<str>,
        receiver_identity_id: Box<str>,
        member_target_id: Box<str>,
        range: CodeQueryRange,
        proof: Box<str>,
        completeness: Box<str>,
        coverage: Box<str>,
    },
    ReceiverAnalysis {
        range: CodeQueryRange,
        analysis_kind: Box<str>,
        outcome: Box<str>,
        capture: Option<Box<str>>,
    },
    CallableSignature {
        id: Box<str>,
        declaration_id: Option<Box<str>>,
        site_id: Box<str>,
        role: Box<str>,
        coverage: Box<str>,
        range: CodeQueryRange,
    },
    SignatureParameter {
        id: Box<str>,
        signature_id: Box<str>,
        parameter_index: usize,
        range: CodeQueryRange,
    },
    DecoratedParameter {
        id: Box<str>,
        parameter_id: Box<str>,
        range: CodeQueryRange,
    },
    /// Canonical source owner; never an executable interpretation ID.
    Procedure {
        source_owner: CodeQueryStableOwnerCandidate,
    },
}

impl UnitRowItemProvenance {
    fn project(provenance: &CodeQueryProvenance) -> Self {
        let (branch, seed, steps) = project_provenance_trace(
            &provenance.branch,
            &provenance.seed,
            provenance.steps.iter(),
            UnitRowItemRef::project,
            |step| UnitRowItemProvenanceStep {
                op: boxed(step.op),
                result: UnitRowItemRef::project(&step.result),
                via: step.via.as_ref().map(UnitRowItemRef::project),
            },
        );
        Self {
            branch,
            seed,
            steps,
        }
    }
}

impl UnitRowItemRef {
    fn project(reference: &CodeQueryResultRef) -> Self {
        let value = match reference {
            CodeQueryResultRef::StructuralMatch {
                kind, node_range, ..
            } => UnitRowItemRefValue::StructuralMatch {
                kind: boxed(kind),
                node_range: *node_range,
            },
            CodeQueryResultRef::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                range,
                fact_kind,
                outcome,
                coverage,
                reason,
                ancestry_basis,
                ..
            } => UnitRowItemRefValue::PythonHierarchyFact {
                id: id.clone(),
                root_id: root_id.clone(),
                declaration_id: declaration_id.clone(),
                owner_id: owner_id.clone(),
                target_id: target_id.clone(),
                target_owner_id: target_owner_id.clone(),
                fact_kind: (*fact_kind).to_owned(),
                outcome: (*outcome).to_owned(),
                coverage: (*coverage).to_owned(),
                reason: reason.map(str::to_owned),
                range: *range,
                ancestry_basis: ancestry_basis.clone(),
            },
            CodeQueryResultRef::Binding {
                id,
                ast_id,
                name,
                kind,
                range,
                ..
            } => UnitRowItemRefValue::Binding {
                id: boxed(id),
                ast_id: ast_id.as_deref().map(boxed),
                name: boxed(name),
                kind: boxed(kind),
                range: *range,
            },
            CodeQueryResultRef::LexicalScope {
                id,
                ast_id,
                index,
                range,
                ..
            } => UnitRowItemRefValue::LexicalScope {
                id: boxed(id),
                ast_id: ast_id.as_deref().map(boxed),
                index: *index,
                range: *range,
            },
            CodeQueryResultRef::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
                range,
                ..
            } => UnitRowItemRefValue::Occurrence {
                id: boxed(id),
                ast_id: boxed(ast_id),
                class: boxed(class),
                role: boxed(role),
                namespace: boxed(namespace),
                range: *range,
            },
            CodeQueryResultRef::Declaration {
                kind,
                fq_name,
                node_range,
                ..
            } => UnitRowItemRefValue::Declaration {
                kind: boxed(kind),
                fq_name: boxed(fq_name),
                node_range: *node_range,
            },
            CodeQueryResultRef::File { .. } => UnitRowItemRefValue::File,
            CodeQueryResultRef::GenerationSite {
                id,
                ast_id,
                range,
                kind,
                ..
            } => UnitRowItemRefValue::GenerationSite {
                id: boxed(id),
                ast_id: ast_id.as_deref().map(boxed),
                kind: boxed(kind),
                range: *range,
            },
            CodeQueryResultRef::ReferenceSite {
                range,
                target_fq_name,
                usage_kind,
                proof,
                reference_facets,
                ..
            } => UnitRowItemRefValue::ReferenceSite {
                range: *range,
                target_fq_name: boxed(target_fq_name),
                usage_kind: usage_kind.map(boxed),
                proof: boxed(proof),
                reference_facets: reference_facets.into(),
            },
            CodeQueryResultRef::ReferenceEdge {
                id,
                range,
                proof,
                reference_facets,
                ..
            } => UnitRowItemRefValue::ReferenceEdge {
                id: boxed(id),
                range: *range,
                proof: boxed(proof),
                reference_facets: reference_facets.into(),
            },
            CodeQueryResultRef::CallSite {
                range,
                caller_fq_name,
                callee_fq_name,
                proof,
                ..
            } => UnitRowItemRefValue::CallSite {
                range: *range,
                caller_fq_name: boxed(caller_fq_name),
                callee_fq_name: boxed(callee_fq_name),
                proof: boxed(proof),
            },
            CodeQueryResultRef::ExpressionSite {
                range,
                input_kind,
                parameter_index,
                parameter_name,
                ..
            } => UnitRowItemRefValue::ExpressionSite {
                range: *range,
                input_kind: boxed(input_kind),
                parameter_index: *parameter_index,
                parameter_name: parameter_name.as_deref().map(boxed),
            },
            CodeQueryResultRef::JsxAttributeValue {
                id,
                ast_id,
                range,
                element_identity,
                coverage,
                ..
            } => UnitRowItemRefValue::JsxAttributeValue {
                id: boxed(id),
                ast_id: boxed(ast_id),
                range: *range,
                element_identity: boxed(element_identity),
                coverage: boxed(coverage),
            },
            CodeQueryResultRef::MemberTargetAnalysis {
                site_id,
                receiver_range,
                outcome,
                coverage,
                capture,
                ..
            } => UnitRowItemRefValue::MemberTargetAnalysis {
                site_id: boxed(site_id),
                receiver_range: *receiver_range,
                outcome: boxed(outcome),
                coverage: boxed(coverage),
                capture: capture.as_deref().map(boxed),
            },
            CodeQueryResultRef::FieldWriteValue {
                id,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                range,
                proof,
                completeness,
                coverage,
                ..
            } => UnitRowItemRefValue::FieldWriteValue {
                id: boxed(id),
                assignment_ast_id: boxed(assignment_ast_id),
                rhs_ast_id: boxed(rhs_ast_id),
                receiver_identity_id: boxed(receiver_identity_id),
                member_target_id: boxed(member_target_id),
                range: *range,
                proof: boxed(proof),
                completeness: boxed(completeness),
                coverage: boxed(coverage),
            },
            CodeQueryResultRef::ReceiverAnalysis {
                range,
                analysis_kind,
                outcome,
                capture,
                ..
            } => UnitRowItemRefValue::ReceiverAnalysis {
                range: *range,
                analysis_kind: boxed(analysis_kind),
                outcome: boxed(outcome),
                capture: capture.as_deref().map(boxed),
            },
            CodeQueryResultRef::PythonRuleFact {
                range, relation, ..
            } => UnitRowItemRefValue::StructuralMatch {
                kind: boxed(relation),
                node_range: Some(*range),
            },
            CodeQueryResultRef::RustMarkerImpl {
                range, relation, ..
            } => UnitRowItemRefValue::StructuralMatch {
                kind: boxed(relation),
                node_range: Some(*range),
            },
            CodeQueryResultRef::RustPointerFinding {
                range, relation, ..
            } => UnitRowItemRefValue::StructuralMatch {
                kind: boxed(relation),
                node_range: Some(*range),
            },
            CodeQueryResultRef::CallableSignature {
                id,
                declaration_id,
                site_id,
                role,
                coverage,
                range,
                ..
            } => UnitRowItemRefValue::CallableSignature {
                id: boxed(id),
                declaration_id: declaration_id.as_deref().map(boxed),
                site_id: boxed(site_id),
                role: boxed(role),
                coverage: boxed(coverage),
                range: *range,
            },
            CodeQueryResultRef::SignatureParameter {
                id,
                signature_id,
                parameter_index,
                range,
                ..
            } => UnitRowItemRefValue::SignatureParameter {
                id: boxed(id),
                signature_id: boxed(signature_id),
                parameter_index: *parameter_index,
                range: *range,
            },
            CodeQueryResultRef::DecoratedParameter {
                id,
                parameter_id,
                range,
                ..
            } => UnitRowItemRefValue::DecoratedParameter {
                id: boxed(id),
                parameter_id: boxed(parameter_id),
                range: *range,
            },
            CodeQueryResultRef::CppExpression { kind, range, .. } => {
                UnitRowItemRefValue::StructuralMatch {
                    kind: boxed(kind),
                    node_range: Some(*range),
                }
            }
            CodeQueryResultRef::Procedure {
                source_owner: Some(source_owner),
                ..
            } => UnitRowItemRefValue::Procedure {
                source_owner: source_owner.clone(),
            },
            _ => UnitRowItemRefValue::Unsupported,
        };
        Self {
            kind: boxed(reference.kind_label()),
            path: boxed(reference.path()),
            value,
        }
    }
}

/// One rendered row of a unit execution, with the identity a merge deduplicates
/// it by.
///
/// `item` is the row every existing consumer reads; `evidence` is the same
/// evidence the detailed result carries, projected; `key` is the row's dedup
/// identity over stable identities. The three travel together because the
/// policy adapter zips results with evidence positionally, so nothing may
/// reorder one without the other.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRow {
    pub item: UnitRowItem,
    pub evidence: UnitRowEvidence,
    pub key: UnitRowKey,
}

/// What one evaluation unit produced.
///
/// `work` is the caller-facing measurement and `budgeted_work` the lanes it
/// drops; a merge sums both, because a cap the merge cannot see is a
/// truncation the sliced run cannot detect.
///
/// `Clone` because a published unit is reused by merging its product again on
/// a later run, and the merge consumes what it merges; serde because a
/// published unit outlives its process in the analyzer cache (Milestone 3),
/// where this is the whole of the row's product column.
#[derive(Debug, Serialize, Deserialize)]
pub struct UnitExecutionResult {
    /// Exact operand-zero emptiness, before exclusion and suffix projection.
    /// A merge requires this proof from every seed before skipping the rights.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub except_left_complete_empty: Option<bool>,
    pub rows: Vec<UnitRow>,
    pub work: CodeQueryExecutionWork,
    pub budgeted_work: CodeQueryBudgetedWork,
    pub completion: CodeQueryCompletion,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth_bound_status: Option<DepthBoundStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depth_answers: Vec<BoundedCallAnswer>,
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    pub truncated: bool,
    /// The execution's reuse verdict. Not persisted: only a unit whose
    /// receipt is bounded is published, so a stored unit is `Content`.
    #[serde(skip)]
    pub reuse: ReuseVerdict,
    /// Optional memory reservation holding the tracked bytes of `rows` against
    /// the execution's `ExecutionMemoryBudget` until this result is dropped.
    #[serde(skip)]
    pub memory_reservation:
        Option<Arc<brokk_bifrost_core::execution_memory_budget::MemoryReservation>>,
}

impl Clone for UnitExecutionResult {
    fn clone(&self) -> Self {
        Self {
            except_left_complete_empty: self.except_left_complete_empty,
            rows: self.rows.clone(),
            work: self.work,
            budgeted_work: self.budgeted_work.clone(),
            completion: self.completion.clone(),
            depth_bound_status: self.depth_bound_status,
            depth_answers: self.depth_answers.clone(),
            diagnostics: self.diagnostics.clone(),
            truncated: self.truncated,
            reuse: self.reuse,
            memory_reservation: None,
        }
    }
}

impl CarriesReuseVerdict for UnitExecutionResult {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.reuse
    }
}

impl UnitExecutionResult {
    /// Release the extra projection charge after the paired selector detail
    /// and its evidence have been consumed.
    #[doc(hidden)]
    pub fn release_selector_detail_charge(&mut self) {
        if let Some(reservation) = self.memory_reservation.as_mut().and_then(Arc::get_mut) {
            let bytes = self.rows.iter().map(estimated_unit_row_bytes).sum();
            reservation.release(reservation.bytes().saturating_sub(bytes));
        }
    }

    /// Member identities and frontier endpoints count toward batch retention,
    /// even when the final selector projects an empty answer.
    #[doc(hidden)]
    pub fn depth_answer_row_count(&self) -> usize {
        self.depth_answers.iter().fold(0_usize, |count, answer| {
            count
                .saturating_add(1)
                .saturating_add(answer.members.len())
                .saturating_add(answer.frontier.len().saturating_mul(2))
                .saturating_add(answer.undecided_frontier.len())
        })
    }

    /// Persisted unit products must retain one work slot per physical step.
    pub fn has_valid_step_outputs(&self, query: &CodeQuery) -> bool {
        self.budgeted_work
            .step_outputs
            .as_ref()
            .is_some_and(|counts| counts.len() == unit_step_output_caps(query).len())
    }
}

/// A file unit can only decide the representatives whose keys it saw.
/// A runtime gap below a representative-sensitive union can affect earlier
/// candidates in other files. Its row-only unit product carries no proof that the gap is local.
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

pub(super) fn plan_contains_difference(plan: &CodeQueryPlan) -> bool {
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

/// The rows several units produced, merged into the vector one whole execution
/// would have produced.
#[derive(Debug)]
pub struct MergedUnitRows {
    pub items: Vec<UnitRowItem>,
    pub evidence: Vec<UnitRowEvidence>,
    pub work: CodeQueryExecutionWork,
    pub budgeted_work: CodeQueryBudgetedWork,
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    pub truncated: bool,
    pub depth_bound_status: Option<DepthBoundStatus>,
    fair_share_divisor: usize,
    step_output_caps: Vec<Option<StepOutputCap>>,
    /// The merged units' joined reuse verdict.
    pub reuse: ReuseVerdict,
    /// Keeps the merged payload charged through policy consumption.
    pub memory_reservation: Option<Arc<MemoryReservation>>,
}

pub(super) fn join_depth_bound_status(
    target: &mut Option<DepthBoundStatus>,
    observed: Option<DepthBoundStatus>,
) {
    if let Some(observed) = observed {
        *target = Some(target.map_or(observed, |prior| prior.join(observed)));
    }
}

impl MergedUnitRows {
    /// The completion these merged rows support, derived exactly as
    /// `CodeQueryResult::completion` derives one.
    pub fn completion(&self) -> CodeQueryCompletion {
        code_query_completion(self.truncated, &self.diagnostics)
    }

    /// Withdraw a negative depth certification, for a product whose answer
    /// a coordinator found incomplete after the merge.
    pub fn mark_depth_unknown(&mut self) {
        if self.depth_bound_status == Some(DepthBoundStatus::NotReached) {
            self.depth_bound_status = Some(DepthBoundStatus::Unknown);
        }
    }

    /// Stop a merged product without certifying an absent frontier.
    pub fn mark_truncated(&mut self) {
        self.truncated = true;
        if self.depth_bound_status == Some(DepthBoundStatus::NotReached) {
            self.depth_bound_status = Some(DepthBoundStatus::Unknown);
        }
    }

    /// Apply the root result limit after merging all seed partitions.
    pub fn apply_result_limit(&mut self, limit: usize) {
        let result_limit = self
            .diagnostics
            .iter()
            .position(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached);
        if let Some(first) = result_limit {
            let mut origins = self.diagnostics[first].origin_paths.clone();
            for duplicate in self.diagnostics.extract_if(first + 1.., |diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached
            }) {
                origins.merge(duplicate.origin_paths());
            }
            self.diagnostics[first].origin_paths = origins;
        }
        if self.items.len() > limit {
            self.items.truncate(limit);
            self.evidence.truncate(limit);
            self.mark_truncated();
            if result_limit.is_none() {
                push_truncation_diagnostic(
                    &mut self.diagnostics,
                    &CodeQueryExecutionBudget::default(),
                    limit,
                );
            }
        }
    }

    /// The merged evidence as the executor's own type, against `root`.
    pub fn detailed_evidence(&self, root: &Path) -> Vec<DetailedCodeQueryEvidence> {
        self.evidence
            .iter()
            .enumerate()
            .map(|(result_index, evidence)| evidence.to_detailed(root, result_index))
            .collect()
    }
}

fn unit_step_output_caps(query: &CodeQuery) -> Vec<Option<StepOutputCap>> {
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

/// Expected physical counter slots in a persisted query-unit product.
pub fn unit_plan_node_count(query: &CodeQuery) -> usize {
    unit_step_output_caps(query).len()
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

/// Estimate all retained payloads of a projected unit row.
pub fn estimated_unit_row_bytes(row: &UnitRow) -> usize {
    memory_accounting::unit_row_bytes(row)
}

/// Merge the rows of several unit executions into one deterministic answer.
///
/// `units` must cover the complete `plan_seed_files` inventory. In particular,
/// complete-empty except proofs cannot establish absence for omitted seeds.
/// Callers report any omitted units as incomplete rather than publishing a
/// complete merged answer.
///
/// `units` must arrive in seed order -- the order the family's own comparator
/// puts their seed files in, which [`seed_file_order`] and
/// [`structural_seed_file_order`] expose. A leaf plan's whole row vector is
/// the concatenation of its per-seed-file row vectors in that order. A set
/// minuend in an except preserves authored branch order within each file;
/// its cross-file result order need not equal the whole executor's order.
/// An eligible union unit contains leaf rows in seed-major order,
/// so this function stably sorts those raw rows by their full branch path
/// before applying the same first-writer deduplication as the executor.
///
/// Every counter lane is summed and diagnostics are concatenated in order. The
/// per-key equivalence this reproduces is claimed only while no cumulative
/// cap was reached, which is what the summed lanes let a caller check.
pub fn merge_unit_rows(
    query: &CodeQuery,
    units: impl IntoIterator<Item = UnitExecutionResult>,
) -> MergedUnitRows {
    merge_unit_rows_in_scope(query, units, CodeQueryExecutionScope::whole_workspace())
}

/// Merge with the consumer's depth-completion setting, including when there
/// are no seed products from which that setting could be inferred.
#[doc(hidden)]
pub fn merge_unit_rows_in_scope(
    query: &CodeQuery,
    units: impl IntoIterator<Item = UnitExecutionResult>,
    scope: CodeQueryExecutionScope<'_>,
) -> MergedUnitRows {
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
    let mut byte_refusal = false;
    let mut raw_rows = Vec::new();
    let mut reuse = ReuseVerdict::Content;

    for unit in units {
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
            let mut input = unit
                .memory_reservation
                .and_then(Arc::into_inner)
                .unwrap_or_default();
            for row in unit.rows {
                let bytes = estimated_unit_row_bytes(&row);
                let charged = bytes.min(input.bytes());
                let charge = reservation.reserve(bytes - charged).and_then(|()| {
                    let transfer = input.move_charge_to(charged, &mut reservation);
                    if transfer.is_err() {
                        reservation.release(bytes - charged);
                    }
                    transfer
                });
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
        raw_rows.sort_by(|left, right| {
            left.item.provenance[0]
                .branch
                .cmp(&right.item.provenance[0].branch)
        });
    }
    if union {
        super::execution::discharge_decided_qualifying_sites(
            unit_qualifying_sites(&raw_rows, &diagnostics),
            &mut diagnostics,
            0,
        );
    }
    let mut conflicting_duplicates = false;
    for row in raw_rows {
        match indexes.get_key_value(&row.key) {
            Some((key, &index)) => {
                let before =
                    memory_accounting::unit_row_parts_bytes(&items[index], &evidence[index], key)
                        + estimated_unit_row_bytes(&row);
                if !merge_duplicate_row(&query.plan, &mut items[index], &mut evidence[index], row) {
                    conflicting_duplicates = true;
                }
                let after =
                    memory_accounting::unit_row_parts_bytes(&items[index], &evidence[index], key);
                if after > before {
                    if let Err(exceeded) = reservation.reserve(after - before) {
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
    }

    if byte_refusal {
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
        truncated = true;
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: Incompleteness::Operational(DerivationExecutionCause::Provider),
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: "unit merge found rows of two files under one key with different field \
                      evidence; the merged answer is incomplete"
                .to_string(),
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
    MergedUnitRows {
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
            if row.key.arm.as_ref() != "structural_match"
                || row.key.parts.len() != 3
                || !row.key.parts[2].is_empty()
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
                .row_fields()
                .iter()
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
pub fn seed_file_order(left: &ProjectFile, right: &ProjectFile) -> std::cmp::Ordering {
    left.cmp(right)
}

/// The order the structural seed enumerates files in: the workspace-relative
/// path string, then the language.
///
/// This is deliberately not [`seed_file_order`]: the two comparators can
/// disagree, and a merge must use the family's own.
pub fn structural_seed_file_order(left: &ProjectFile, right: &ProjectFile) -> std::cmp::Ordering {
    rel_path_string(left)
        .cmp(&rel_path_string(right))
        .then_with(|| {
            crate::analyzer::common::language_for_file(left)
                .cmp(&crate::analyzer::common::language_for_file(right))
        })
}

/// The files one plan's seed enumeration walks, in that family's own order.
///
/// A caller that executes one unit per seed file must enumerate exactly the
/// files the whole execution's seed scan would have enumerated, in exactly the
/// order the merge requires. Both answers are properties of the plan's source
/// -- which languages it admits and which comparator its scanner sorts by --
/// so they are stated here rather than restated by every caller.
///
/// `files` is the analyzer's whole analyzed file set. Only the language filter
/// is applied: a seed's `where` globs narrow the enumeration too, but the
/// scanner applies them itself on every unit, and a unit that yields no row
/// still records the reads that prove it yields none.
///
/// An eligible union enumerates the union of its leaf language filters and
/// uses their common comparator. An eligible except enumerates the union of
/// every branch's language filters, because the whole execution evaluates
/// each subtrahend over its own files and a unit must account for that work
/// and its diagnostics, and orders them by its innermost minuend's
/// comparator, which is the order its rows merge in. Other `Set` sources are [`Whole`] by
/// classification and never reach this function.
///
/// [`Whole`]: crate::query::PlanPartitioning::Whole
pub fn plan_seed_files(plan: &CodeQueryPlan, files: &[ProjectFile]) -> Vec<ProjectFile> {
    let mut plan = plan;
    while let CodeQueryPlanSource::CallReachability(relation) = &plan.source {
        plan = &relation.sources;
    }
    let (leaves, structural) = match PlanPartitioning::classify_for_prefix(plan) {
        PlanPartitioning::BySeedUnion => {
            let leaves = PlanPartitioning::union_leaf_plans(plan)
                .expect("seed-union enumeration requires an eligible union plan")
                .into_iter()
                .map(|(leaf, _, _)| leaf)
                .collect::<Vec<_>>();
            let structural = seed_languages(
                leaves
                    .first()
                    .expect("an eligible union has at least one leaf"),
            )
            .1;
            (leaves, structural)
        }
        PlanPartitioning::BySeedExcept | PlanPartitioning::BySeedSetUnion => {
            let mut minuend =
                if PlanPartitioning::classify(plan) == PlanPartitioning::BySeedSetUnion {
                    plan
                } else {
                    PlanPartitioning::except_minuend_leaf(plan)
                        .expect("an eligible except has a minuend")
                };
            // The classifier proved that every leaf uses this comparator.
            // An admitted union minuend has no comparator of its own; select its first
            // authored leaf without changing the tree executed in each unit.
            while let CodeQueryPlanSource::Set { branches, .. } = &minuend.source {
                minuend = branches.first().expect("a set has branches");
            }
            let structural = seed_languages(minuend).1;
            let mut leaves = Vec::new();
            let mut pending = vec![plan];
            while let Some(current) = pending.pop() {
                match &current.source {
                    CodeQueryPlanSource::Set { branches, .. } => pending.extend(branches),
                    _ => leaves.push(current.clone()),
                }
            }
            (leaves, structural)
        }
        PlanPartitioning::Prefix { cut } => {
            let mut leaves = Vec::new();
            let mut pending: Vec<_> = cut.operands(plan).iter().collect();
            while let Some(current) = pending.pop() {
                match &current.source {
                    CodeQueryPlanSource::Set {
                        op: SetOperator::Union,
                        branches,
                    } => pending.extend(branches),
                    _ => leaves.push(current.clone()),
                }
            }
            let structural = seed_languages(
                leaves
                    .first()
                    .expect("an eligible intersect has at least one seed leaf"),
            )
            .1;
            (leaves, structural)
        }
        PlanPartitioning::BySeed | PlanPartitioning::Whole(_) => {
            let structural = seed_languages(plan).1;
            (vec![plan.clone()], structural)
        }
    };
    let mut languages = Vec::new();
    let mut accepts_all_languages = false;
    for leaf in &leaves {
        let leaf_languages = seed_languages(leaf).0;
        if leaf_languages.is_empty() {
            accepts_all_languages = true;
        }
        for language in &leaf_languages {
            if !languages.contains(language) {
                languages.push(*language);
            }
        }
    }
    // The structural seed scans each provider's owned files, including adopted
    // include fragments; the other families select analyzed files by extension
    // (`seed_scan_files`). A unit enumeration must select exactly as the whole
    // execution's seed scan does (#14695).
    let mut selected = files
        .iter()
        .filter(|file| {
            accepts_all_languages
                || languages.contains(&if structural {
                    crate::analyzer::languages::analyzed_file_language(file)
                } else {
                    crate::analyzer::common::language_for_file(file)
                })
        })
        .cloned()
        .collect::<Vec<_>>();
    if structural {
        selected.sort_by(structural_seed_file_order);
    } else {
        selected.sort_by(seed_file_order);
    }
    selected
}

/// How many refused sources the coverage pass matches between cancellation
/// polls.
const REFUSAL_CANCELLATION_STRIDE: usize = 256;

/// The refused-source coverage of one plan; see [`plan_refused_source_gaps`].
#[derive(Debug, Default)]
pub struct RefusedSourceGaps {
    /// One `source_admission_refused` diagnostic per refused file, by path.
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    /// The workspace-relative path of every refused file reported, in the
    /// diagnostics' order, whether or not its row attribution survived.
    pub paths: Vec<String>,
    /// Language domains that reached each refusal, in diagnostic order.
    reached_families: Vec<BTreeSet<Option<DiagnosticLanguageFamily>>>,
    /// An exclusion or absence input has a refused source that can affect
    /// rows anywhere in the result (including union representative choice).
    pub withholds_all_difference_rows: bool,
    /// Files withheld by differences on the root's left minuend spine.
    pub withheld_difference_paths: BTreeSet<String>,
    /// Affected file-scoped differences outside the root's left minuend spine
    /// cannot be filtered after unit assembly, because their rows are mixed
    /// with siblings.
    pub requires_node_scoped_withholding: bool,
    pub(super) difference_nodes: HashMap<Vec<usize>, RefusedDifferenceRows>,
    /// Whether cancellation stopped the pass; the other fields are then
    /// partial, and the caller reports the cancellation.
    pub cancelled: bool,
}

#[derive(Debug, Default)]
pub(super) struct RefusedDifferenceRows {
    pub(super) global: bool,
    pub(super) paths: BTreeSet<String>,
}

fn refusal_seed_scope(
    source: &CodeQueryPlanSource,
) -> Option<(&[Language], &crate::QueryPathScope, bool)> {
    Some(match source {
        CodeQueryPlanSource::Seed(seed) => (&seed.languages, &seed.where_globs, true),
        CodeQueryPlanSource::Occurrences(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::Scopes(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::Bindings(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::Paths(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::GenerationSites(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::Exports(seed) => (&seed.languages, &seed.where_globs, false),
        _ => return None,
    })
}

pub(crate) fn plan_steps_preserve_file(node: &CodeQueryPlan) -> bool {
    node.steps
        .iter()
        .all(execution::step_preserves_except_withheld_rows_path)
        && !(node.steps.contains(&QueryStep::BindingUses)
            && authored_plan_nodes(node).iter().any(|(leaf, _)| {
                refusal_seed_scope(&leaf.source).is_some_and(|(languages, _, _)| {
                    languages.is_empty() || languages.contains(&Language::Rust)
                })
            }))
}

/// The `source_admission_refused` gaps of `plan`: one per source file that
/// admission refused inside the language and path scope of any of the plan's
/// seeds and accepted by `in_scope` (#14646).
///
/// A refused source is never parsed, so it is not in the analyzed set that
/// seed scans enumerate; without these gaps a plan over its language would
/// answer complete without it. The gaps are a property of the plan and the
/// workspace's refusal inventory, not of any seed execution, so they are
/// computed once: a whole-workspace execution appends them at its root, and a
/// coordinator that runs the plan as units appends the same list to its
/// merged product on every run. Units never carry them, because charging a
/// unit with the workspace inventory would invalidate every unit whenever any
/// refusal changed.
///
/// A gap keeps the refused file as its `withheld_rows_path` only while every
/// operator between its seed and the root passes rows through, exactly the
/// attribution an executed seed diagnostic keeps (`passes_input_rows_through`
/// in execution.rs); otherwise rows of any file may be affected. A file that
/// several seeds reach is one gap, attributed only if every reaching seed is.
pub fn plan_refused_source_gaps(
    analyzer: &dyn IAnalyzer,
    plan: &CodeQueryPlan,
    in_scope: impl Fn(&str) -> bool,
    cancellation: Option<&CancellationToken>,
) -> RefusedSourceGaps {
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
    let sources = super::seeds::refused_sources(analyzer);
    if sources.is_empty() {
        return RefusedSourceGaps::default();
    }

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
        left_spine: bool,
        exclusions: Vec<usize>,
        absence: bool,
    }

    let mut reached = HashMap::<usize, (bool, BTreeSet<_>)>::default();
    let mut exclusions = Vec::new();
    let mut withholds_absence_rows = false;
    let mut pending = vec![Visit {
        node: plan,
        authored_path: Vec::new(),
        root_attributed: true,
        local_suffix: true,
        left_spine: true,
        exclusions: Vec::new(),
        absence: false,
    }];
    while let Some(visit) = pending.pop() {
        if cancelled() {
            return RefusedSourceGaps {
                cancelled: true,
                ..RefusedSourceGaps::default()
            };
        }
        let node = visit.node;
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
                let mut active_exclusions = visit.exclusions.clone();
                if index > 0
                    && let Some(except) = except
                {
                    active_exclusions.push(except);
                }
                pending.push(Visit {
                    node: child,
                    authored_path,
                    root_attributed: root_attributed && union,
                    local_suffix,
                    left_spine: visit.left_spine && except.is_some() && index == 0,
                    exclusions: active_exclusions,
                    absence: visit.absence || (absence && index == 0),
                });
            }
            continue;
        };
        let row_local = root_attributed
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
            let selected_as = if structural {
                source.owner
            } else {
                Language::from_path(Path::new(&source.path))
            };
            if !super::seeds::seed_covers_refused_source(
                source,
                selected_as,
                languages,
                where_globs,
            ) || !in_scope(&source.path)
            {
                continue;
            }
            withholds_absence_rows |= visit.absence;
            for &except in &visit.exclusions {
                let exclusion = &mut exclusions[except];
                if let Some(path) = exclusion
                    .per_file
                    .then(|| attributed_rows_path(&source.file))
                    .flatten()
                {
                    exclusion.withheld.paths.insert(path);
                } else {
                    exclusion.withheld.global = true;
                }
            }
            let (attributed, families) = reached
                .entry(index)
                .or_insert_with(|| (true, BTreeSet::new()));
            *attributed &= row_local;
            families.insert(DiagnosticLanguageFamily::of_language(selected_as));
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
    reached.sort_by(|left, right| sources[left.0].path.cmp(&sources[right.0].path));
    let mut paths = Vec::with_capacity(reached.len());
    let mut diagnostics = Vec::with_capacity(reached.len());
    let mut reached_families = Vec::with_capacity(reached.len());
    for (position, (index, (attributed, families))) in reached.into_iter().enumerate() {
        if position % REFUSAL_CANCELLATION_STRIDE == 0 && cancelled() {
            return RefusedSourceGaps {
                cancelled: true,
                ..RefusedSourceGaps::default()
            };
        }
        let source = &sources[index];
        super::seeds::record_refused_source_read(analyzer, source);
        let mut gap = super::seeds::refused_source_gap(source);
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
        paths.push(source.path.clone());
        diagnostics.push(gap);
    }
    RefusedSourceGaps {
        diagnostics,
        paths,
        reached_families,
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
    for (mut gap, families) in gaps.diagnostics.into_iter().zip(gaps.reached_families) {
        if cancellation.is_cancelled() {
            return None;
        }
        gap.withheld_rows_path = None;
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

/// Embedded-template coverage for one plan; mirrors `RefusedSourceGaps`
/// operator-level `withheld_rows_path` withdrawal and `Except` widening.
#[derive(Debug, Default)]
pub struct UnanalyzedEmbeddingGaps {
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    pub requires_whole_execution: bool,
    pub cancelled: bool,
}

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
                let mut gap = super::seeds::unanalyzed_embedding_diagnostic(
                    &path,
                    embedding,
                    language,
                    withheld_rows_path,
                );
                gap.branch.clone_from(&leaf.branch);
                diagnostics.push(gap);
            }
        }
    }
    UnanalyzedEmbeddingGaps {
        diagnostics,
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
            CodeQueryPlanSource::Set { .. }
            | CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_) => return false,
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

/// Return source-seed languages and the comparator family proved by admission.
/// Reachability sources can contain sets even when an outer union treats the
/// reachability plan as a leaf. Sinks do not enumerate this unit's sources.
fn seed_languages(plan: &CodeQueryPlan) -> (Vec<Language>, bool) {
    let mut pending = vec![plan];
    let mut languages = Vec::new();
    let mut accepts_all = false;
    let mut structural = None;
    while let Some(plan) = pending.pop() {
        let (selected, family) = match &plan.source {
            CodeQueryPlanSource::Seed(seed) => (&seed.languages[..], true),
            CodeQueryPlanSource::Occurrences(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::Scopes(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::Bindings(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::Paths(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::GenerationSites(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::Exports(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::ConfigurationFacts(_) => (&[][..], false),
            CodeQueryPlanSource::Set { branches, .. } => {
                pending.extend(branches.iter().rev());
                continue;
            }
            CodeQueryPlanSource::CallReachability(relation) => {
                pending.push(&relation.sources);
                continue;
            }
            CodeQueryPlanSource::Correlate(_) | CodeQueryPlanSource::RequireBoth(_) => {
                unreachable!("cross-domain plans are whole and never union leaves")
            }
        };
        debug_assert!(structural.is_none_or(|known| known == family));
        structural.get_or_insert(family);
        accepts_all |= selected.is_empty();
        for language in selected {
            if !languages.contains(language) {
                languages.push(*language);
            }
        }
    }
    if accepts_all {
        languages.clear();
    }
    (languages, structural.unwrap_or(false))
}

/// The cumulative cap a merged product reached, if it reached one.
///
/// Every arm names one lane the executor enforces globally over a whole
/// execution. A merge of per-seed executions equals the whole execution only
/// while none of them was reached: at the cap the whole run could have
/// truncated somewhere in its own order, and a sum that over-counts what two
/// units both reached cannot say where. A caller requiring the whole answer
/// uses this to reject equivalence. Budget-limited sliced policies retain their
/// correct partial answers and report incompleteness; reaching a cap alone does
/// not require them to repeat the whole query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergedLimit {
    /// At least one unit reported its own truncation.
    UnitTruncated,
    /// The merged rows reached the query's own root limit.
    ResultLimit,
    ScannedFiles,
    ScannedSourceBytes,
    FactNodes,
    CallAnswers,
    PipelineRows,
    StepOutputs,
    SemanticMaterializedFiles,
    SemanticSourceBytes,
    SemanticRetainedBytes,
    SemanticRows(SemanticBudgetDimension),
    SemanticBudgetExhausted,
}

impl MergedLimit {
    /// The stable label of this lane, for diagnostics and persisted rows.
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::UnitTruncated => "unit_truncated",
            Self::ResultLimit => "result_limit",
            Self::ScannedFiles => "scanned_files",
            Self::ScannedSourceBytes => "scanned_source_bytes",
            Self::FactNodes => "fact_nodes",
            Self::CallAnswers => "call_answers",
            Self::PipelineRows => "pipeline_rows",
            Self::StepOutputs => "step_outputs",
            Self::SemanticMaterializedFiles => "semantic_materialized_files",
            Self::SemanticSourceBytes => "semantic_source_bytes",
            Self::SemanticRetainedBytes => "semantic_retained_bytes",
            Self::SemanticRows(_) => "semantic_rows",
            Self::SemanticBudgetExhausted => "semantic_budget_exhausted",
        }
    }
}

impl MergedUnitRows {
    /// Whether any summed lane reached the cap a whole execution enforces.
    ///
    /// `limits` and `result_limit` are the caller's own budget -- the budget
    /// the merged product must be as good as -- not whatever budget each unit
    /// happened to execute under. The comparisons are `>=` rather than `>` at
    /// every lane the executor tests with `>`, because a sum that exactly
    /// reaches a cap is already a sum that cannot prove the whole run had
    /// headroom. An eligible union's leaves bypass fair branch shares, so
    /// physical lanes are compared with the original cap divided by the
    /// maximum nested fair-share divisor. Semantic lanes remain unchanged.
    ///
    /// The lanes are paired the way the executor charges them:
    /// `import_files_resolved` shares `max_scanned_files` with the seed scan,
    /// `provenance_steps` and `import_edges_resolved` share
    /// `max_pipeline_rows` with the pipeline, and `examined_references`
    /// shares `max_fact_nodes` with fact loading.
    pub fn reached_limit(
        &self,
        limits: &CodeQueryExecutionLimits,
        result_limit: usize,
    ) -> Option<MergedLimit> {
        assert_uncounted_steps_are_incomplete(
            &self.budgeted_work,
            self.truncated,
            &self.diagnostics,
        );
        reached_limit_counters(
            &self.work,
            &self.budgeted_work,
            self.truncated,
            self.items.len(),
            self.fair_share_divisor,
            &self.step_output_caps,
            limits,
            limits.max_pipeline_rows,
            result_limit,
        )
    }
}

impl UnitExecutionResult {
    /// Ordinary operand plans execute directly, rather than through flattened
    /// per-seed union leaves. Validate against that physical counter layout.
    pub fn reached_ordinary_plan_limit(
        &self,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
    ) -> Option<MergedLimit> {
        let physical = select_physical_plan(query, UnionExecutionStrategy::Sequential, 1, 0)
            .expect("an executed ordinary operand has a physical plan");
        reached_limit_counters(
            &self.work,
            &self.budgeted_work,
            self.truncated,
            self.rows.len(),
            1,
            &physical.step_output_caps(),
            limits,
            limits.max_pipeline_rows,
            query.limit,
        )
    }

    /// Check a stored unit's own work without copying its rows.
    pub fn reached_limit(
        &self,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
        step_pipeline_rows: usize,
        result_limit: usize,
    ) -> Option<MergedLimit> {
        let partitioning = PlanPartitioning::classify(&query.plan);
        let fair_share_divisor = match partitioning {
            PlanPartitioning::BySeedUnion
            | PlanPartitioning::BySeedSetUnion
            | PlanPartitioning::BySeedExcept => PlanPartitioning::fair_share_divisor(&query.plan)
                .expect("a seed-partitioned set has a checked fair-share divisor"),
            PlanPartitioning::BySeed
            | PlanPartitioning::Prefix { .. }
            | PlanPartitioning::Whole(_) => 1,
        };
        assert_uncounted_steps_are_incomplete(
            &self.budgeted_work,
            self.truncated,
            &self.diagnostics,
        );
        reached_limit_counters(
            &self.work,
            &self.budgeted_work,
            self.truncated,
            self.rows.len(),
            fair_share_divisor,
            &unit_step_output_caps(query),
            limits,
            step_pipeline_rows,
            result_limit,
        )
    }
}

/// Per-step counts are unknown only for an execution that stopped before it
/// counted any step, and that execution always says why. A cap check that sees
/// unknown counts without a stop would be a silent path.
fn assert_uncounted_steps_are_incomplete(
    budgeted_work: &CodeQueryBudgetedWork,
    truncated: bool,
    diagnostics: &[CodeQueryDiagnostic],
) {
    assert!(
        budgeted_work.step_outputs.is_some()
            || !matches!(
                code_query_completion(truncated, diagnostics),
                CodeQueryCompletion::Complete | CodeQueryCompletion::ProvenSubset { .. }
            ),
        "an execution that never counted its steps carries its own incompleteness"
    );
}

#[allow(clippy::too_many_arguments)]
fn reached_limit_counters(
    work: &CodeQueryExecutionWork,
    budgeted_work: &CodeQueryBudgetedWork,
    truncated: bool,
    item_count: usize,
    fair_share_divisor: usize,
    step_output_caps: &[Option<StepOutputCap>],
    limits: &CodeQueryExecutionLimits,
    step_pipeline_rows: usize,
    result_limit: usize,
) -> Option<MergedLimit> {
    let reached = |lane: u64, cap: usize| lane >= cap as u64;
    let physical_cap = |cap: usize| cap / fair_share_divisor;
    if truncated {
        return Some(MergedLimit::UnitTruncated);
    }
    if item_count >= result_limit {
        return Some(MergedLimit::ResultLimit);
    }
    if reached(
        budgeted_work
            .admission
            .scanned_files
            .saturating_add(budgeted_work.import_files_resolved),
        physical_cap(limits.max_scanned_files),
    ) {
        return Some(MergedLimit::ScannedFiles);
    }
    if reached(
        budgeted_work.admission.scanned_source_bytes,
        physical_cap(limits.max_scanned_source_bytes),
    ) {
        return Some(MergedLimit::ScannedSourceBytes);
    }
    if reached(
        budgeted_work.admission.call_answers,
        physical_cap(limits.max_call_answers),
    ) {
        return Some(MergedLimit::CallAnswers);
    }
    if reached(
        budgeted_work.admission.fact_nodes,
        physical_cap(limits.max_fact_nodes),
    ) {
        return Some(MergedLimit::FactNodes);
    }
    if reached(
        budgeted_work
            .admission
            .pipeline_rows
            .saturating_add(budgeted_work.provenance_steps)
            .saturating_add(budgeted_work.import_edges_resolved),
        physical_cap(limits.max_pipeline_rows),
    ) {
        return Some(MergedLimit::PipelineRows);
    }
    // Unknown per-step counts decide no cap. The execution that never counted
    // them carries its own typed incompleteness (a cancellation or an invalid
    // plan), so say so as a truncation instead of claiming no step cap was
    // reached.
    let Some(step_outputs) = &budgeted_work.step_outputs else {
        return Some(MergedLimit::UnitTruncated);
    };
    assert!(
        step_outputs.is_empty() || step_outputs.len() == step_output_caps.len(),
        "step output counters follow the executed physical plan layout"
    );
    // The executor can stop at equality, before examining another input.
    // Set plans retain the existing conservative branch-share allowance.
    if step_outputs
        .iter()
        .zip(step_output_caps)
        .any(|(&outputs, cap)| {
            cap.is_some_and(|cap| reached(outputs, cap.resolve(physical_cap(step_pipeline_rows))))
        })
    {
        return Some(MergedLimit::StepOutputs);
    }
    reached_semantic_limit(&work.semantic, &limits.semantic)
}

/// The semantic half of the merged limit check.
fn reached_semantic_limit(
    semantic: &CodeQuerySemanticWork,
    limits: &CodeQuerySemanticLimits,
) -> Option<MergedLimit> {
    let reached = |lane: u64, cap: usize| lane >= cap as u64;
    if semantic.budget_exhausted {
        return Some(MergedLimit::SemanticBudgetExhausted);
    }
    if reached(
        semantic.unique_materialized_files,
        limits.max_materialized_files,
    ) {
        return Some(MergedLimit::SemanticMaterializedFiles);
    }
    if reached(
        semantic.resident_peaks.source_bytes as u64,
        limits.max_source_bytes,
    ) {
        return Some(MergedLimit::SemanticSourceBytes);
    }
    if reached(
        semantic.resident_retained_bytes_peak,
        limits.max_retained_bytes,
    ) {
        return Some(MergedLimit::SemanticRetainedBytes);
    }

    for dimension in CodeQuerySemanticRowLimits::ROW_DIMENSIONS {
        let cap = limits
            .rows_per_dimension
            .map_or(limits.max_rows_per_dimension, |rows| rows.get(dimension));
        if reached(semantic_row_work(semantic, dimension), cap) {
            return Some(MergedLimit::SemanticRows(dimension));
        }
    }
    None
}

/// One semantic row lane of a merged product, by the dimension it is capped
/// under.
///
/// The two byte dimensions are not row lanes: `SourceBytes` is capped by
/// `max_source_bytes` and `OwnedTextBytes` by `max_retained_bytes`, both
/// checked by name above. Independent units contribute the largest resident
/// or root-work balance, never the sum of visits across unrelated roots.
fn semantic_row_work(work: &CodeQuerySemanticWork, dimension: SemanticBudgetDimension) -> u64 {
    work.resident_peaks.get(dimension) as u64
}

#[cfg(test)]
#[path = "admission_continuation_acceptance.rs"]
mod admission_continuation_acceptance;
