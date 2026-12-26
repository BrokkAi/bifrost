pub use brokk_bifrost_rql_api::structural::host_reports::*;
use std::fmt;

pub use brokk_bifrost_rql_api::structural::search::unit_limits::StepOutputCap;
use serde::Serialize;
use serde_json::Value;

use crate::hash::HashMap;

use crate::structural::derived_cache::DerivedLayerRequest;
use brokk_bifrost_rql::schema::QuerySemanticFacet;
use brokk_bifrost_rql::{
    BindingSeed, CodeQuery, CodeQueryPlan, CodeQueryPlanSource, CodeQuerySeed,
    ConfigurationFactsSeed, CrossDomainRelation, DependencyEvidenceSeed, ExportSeed,
    GenerationSiteSeed, JoinKind, OccurrenceSeed, PathSeed, QueryError, QueryRowLiteral,
    QueryRowPredicate, QueryRowPredicateOp, QueryRowPredicateOperand, QueryRowProjectionColumn,
    QueryStep, QueryValueKind, ScopeSeed, SetOperator,
};

/// A dense, plan-local identifier for one logical operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub(crate) struct LogicalQueryNodeId(u32);

impl LogicalQueryNodeId {
    pub(crate) const fn get(self) -> u32 {
        self.0
    }

    const fn index(self) -> usize {
        self.0 as usize
    }

    fn from_index(index: usize) -> Self {
        Self(u32::try_from(index).expect("validated CodeQuery plans fit in u32 node IDs"))
    }
}

pub(crate) fn depth_bound_traversal_key(
    plan: &CodeQueryPlan,
    position: usize,
    path: &[usize],
) -> String {
    use sha2::Digest as _;
    let mut selector = plan.clone();
    selector.steps.truncate(position + 1);
    let digest = sha2::Sha256::digest(
        serde_json::to_vec(&crate::query::plan_to_json(&selector))
            .expect("query selector serializes"),
    );
    let path = serde_json::to_string(path).expect("authored plan path serializes");
    let digest = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&digest.into());
    format!("depth:{path}:{position}:{digest}")
}

/// One operation in the storage-neutral logical query DAG.
#[derive(Debug, Clone)]
pub(crate) enum LogicalQueryOperator {
    Seed(Box<CodeQuerySeed>),
    OccurrenceSeed(Box<OccurrenceSeed>),
    ScopeSeed(Box<ScopeSeed>),
    BindingSeed(Box<BindingSeed>),
    GenerationSiteSeed(Box<GenerationSiteSeed>),
    ExportSeed(Box<ExportSeed>),
    PathSeed(Box<PathSeed>),
    ConfigurationFactsSeed(Box<ConfigurationFactsSeed>),
    DependencyEvidenceSeed(Box<DependencyEvidenceSeed>),
    Step {
        input: LogicalQueryNodeId,
        step: QueryStep,
        /// Whether this step ended its authored pipeline suffix before lowering.
        /// The sequential executor needs this to preserve partial-row behavior on
        /// cancellation after splitting a suffix into individual DAG nodes.
        final_in_authored_suffix: bool,
        call_binding_filter: Option<Box<brokk_bifrost_rql::ResolvedCallFilter>>,
    },
    Set {
        op: SetOperator,
        inputs: Box<[LogicalQueryNodeId]>,
        authored_path: Box<[usize]>,
        varies_representative: bool,
    },
    CallReachability {
        sources: Box<CodeQueryPlan>,
        input: LogicalQueryNodeId,
        sinks: Box<CodeQueryPlan>,
        depth: Option<std::num::NonZeroUsize>,
        authored_path: Box<[usize]>,
    },
    /// Pair code rows (`inputs[0]`) with configuration facts (`inputs[1]`)
    /// through one registered relation.
    Correlate {
        relation: CrossDomainRelation,
        inputs: [LogicalQueryNodeId; 2],
        /// The configuration input's seeds. A declared document outside
        /// every seed's `where` and format scope can never produce a fact,
        /// so the relation reports it rather than reading its absence as an
        /// unbound key.
        configuration_seeds: Box<[ConfigurationFactsSeed]>,
    },
    /// Require code rows (`inputs[0]`) and configuration facts (`inputs[1]`)
    /// without relating them.
    RequireBoth {
        inputs: [LogicalQueryNodeId; 2],
    },
    Join {
        kind: JoinKind,
        on: [String; 2],
        inputs: [LogicalQueryNodeId; 2],
        left: Box<CodeQueryPlan>,
        right: Box<CodeQueryPlan>,
    },
    Limit {
        input: LogicalQueryNodeId,
        count: usize,
    },
}

impl LogicalQueryOperator {
    pub(crate) fn step_output_cap(&self, terminal_cap: Option<usize>) -> StepOutputCap {
        let Self::Step {
            final_in_authored_suffix,
            ..
        } = self
        else {
            panic!("only pipeline steps have a step output cap");
        };
        match (*final_in_authored_suffix, terminal_cap) {
            (true, Some(cap)) => StepOutputCap::Terminal(cap),
            _ => StepOutputCap::PipelineRows,
        }
    }

    fn dependencies(&self) -> &[LogicalQueryNodeId] {
        match self {
            Self::Seed(_)
            | Self::OccurrenceSeed(_)
            | Self::ScopeSeed(_)
            | Self::BindingSeed(_)
            | Self::GenerationSiteSeed(_)
            | Self::ExportSeed(_) => &[],
            Self::PathSeed(_) => &[],
            Self::DependencyEvidenceSeed(_) | Self::ConfigurationFactsSeed(_) => &[],
            Self::Step { input, .. }
            | Self::Limit { input, .. }
            | Self::CallReachability { input, .. } => std::slice::from_ref(input),
            Self::Set { inputs, .. } => inputs,
            Self::Correlate { inputs, .. }
            | Self::RequireBoth { inputs }
            | Self::Join { inputs, .. } => inputs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(crate) enum PythonReceiverDemand {
    #[default]
    None,
    SyntaxOnly,
    Full,
}

/// An arena entry in a [`LogicalQueryPlan`].
#[derive(Debug, Clone)]
pub(crate) struct LogicalQueryNode {
    operator: LogicalQueryOperator,
    output_kind: QueryValueKind,
    site_filter: bool,
    recursion_demand: bool,
    callable_signature_python_receiver_demand: PythonReceiverDemand,
    depth_bound_key: Option<String>,
    /// Zero-based position of a step node in the `steps` array of the
    /// authored plan that owns it. Kept off the operator so plan JSON is
    /// unchanged.
    authored_step_index: Option<usize>,
    authored_step_branch: Box<[usize]>,
}

impl LogicalQueryNode {
    pub(crate) const fn site_filter(&self) -> bool {
        self.site_filter
    }
    pub(crate) const fn recursion_demand(&self) -> bool {
        self.recursion_demand
    }
    pub(crate) const fn callable_signature_python_receiver_demand(&self) -> PythonReceiverDemand {
        self.callable_signature_python_receiver_demand
    }
    pub(crate) const fn authored_step_index(&self) -> Option<usize> {
        self.authored_step_index
    }

    pub(crate) fn authored_step_branch(&self) -> &[usize] {
        &self.authored_step_branch
    }

    pub(crate) fn depth_bound_key(&self) -> Option<&str> {
        self.depth_bound_key.as_deref()
    }

    pub(crate) fn operator(&self) -> &LogicalQueryOperator {
        &self.operator
    }

    pub(crate) const fn output_kind(&self) -> QueryValueKind {
        self.output_kind
    }
}

/// A logical query DAG stored in dependency-first arena order.
#[derive(Debug, Clone)]
pub(crate) struct LogicalQueryPlan {
    nodes: Vec<LogicalQueryNode>,
    root: LogicalQueryNodeId,
}

impl LogicalQueryPlan {
    /// Validate the authored semantic plan and lower it into a shared logical DAG.
    pub(crate) fn lower(query: &CodeQuery) -> Result<Self, QueryError> {
        let validated_output = query.validate_steps()?;
        let mut builder = LogicalQueryPlanBuilder::default();
        let (input, output_kind) = builder.lower_authored_plan(&query.plan);
        debug_assert_eq!(output_kind, validated_output);

        let root = builder.push_node(
            LogicalQueryOperator::Limit {
                input,
                count: query.limit,
            },
            output_kind,
        );
        let mut plan = Self {
            nodes: builder.nodes,
            root,
        };
        plan.validate_dependency_order()
            .map_err(|error| QueryError {
                path: "plan".to_owned(),
                message: error.to_string(),
            })?;
        plan.compute_callable_signature_receiver_demand();
        Ok(plan)
    }

    pub(crate) fn node(&self, id: LogicalQueryNodeId) -> &LogicalQueryNode {
        &self.nodes[id.index()]
    }

    pub(crate) const fn root(&self) -> LogicalQueryNodeId {
        self.root
    }

    fn compute_callable_signature_receiver_demand(&mut self) {
        if !self.nodes.iter().any(|node| {
            matches!(
                node.operator,
                LogicalQueryOperator::Step {
                    step: QueryStep::CallableSignature,
                    ..
                }
            )
        }) {
            return;
        }
        fn field_demand(field: &str) -> PythonReceiverDemand {
            match field.rsplit('.').next().unwrap_or(field) {
                "python_method_kind"
                | "python_owner_is_metaclass"
                | "python_owner_is_zope_interface"
                | "python_used_in_class_body" => PythonReceiverDemand::Full,
                "python_no_args_with_decorator" => PythonReceiverDemand::SyntaxOnly,
                _ => PythonReceiverDemand::None,
            }
        }
        let mut has_consumer = vec![false; self.nodes.len()];
        for node in &self.nodes {
            for dep in node.operator.dependencies() {
                has_consumer[dep.index()] = true;
            }
        }
        let mut needs: Vec<PythonReceiverDemand> = has_consumer
            .iter()
            .enumerate()
            .map(|(index, has)| {
                if index == self.root.index() || !has {
                    PythonReceiverDemand::Full
                } else {
                    PythonReceiverDemand::None
                }
            })
            .collect();
        for index in (0..self.nodes.len()).rev() {
            let node = &self.nodes[index];
            let demand = match &node.operator {
                LogicalQueryOperator::Step {
                    step: QueryStep::SignatureParameters | QueryStep::FileOf,
                    ..
                } => PythonReceiverDemand::None,
                LogicalQueryOperator::Step {
                    step: QueryStep::Project(columns),
                    ..
                } => columns
                    .iter()
                    .fold(PythonReceiverDemand::None, |acc, column| {
                        acc.max(field_demand(column.source.as_str()))
                    }),
                LogicalQueryOperator::Step {
                    step: QueryStep::Filter(predicates),
                    ..
                } => predicates.iter().fold(needs[index], |acc, predicate| {
                    let operand_demand = match &predicate.operand {
                        QueryRowPredicateOperand::Field(field) => field_demand(field.as_str()),
                        QueryRowPredicateOperand::Literal(_)
                        | QueryRowPredicateOperand::Set(_)
                        | QueryRowPredicateOperand::None => PythonReceiverDemand::None,
                    };
                    acc.max(field_demand(predicate.field.as_str()))
                        .max(operand_demand)
                }),
                LogicalQueryOperator::Set { .. } | LogicalQueryOperator::Limit { .. } => {
                    needs[index]
                }
                _ => PythonReceiverDemand::Full,
            };
            for dep in node.operator.dependencies() {
                needs[dep.index()] = needs[dep.index()].max(demand);
            }
        }
        for (node, need) in self.nodes.iter_mut().zip(needs) {
            node.callable_signature_python_receiver_demand = need;
        }
    }

    /// Locate the source prefix below a validated outer suffix. Lowering adds
    /// one unary step per suffix operation and one root limit.
    fn suffix_input(&self, suffix_steps: usize) -> LogicalQueryNodeId {
        let LogicalQueryOperator::Limit { input, .. } = self.node(self.root).operator() else {
            unreachable!("the logical root is a limit")
        };
        let mut node = *input;
        for _ in 0..suffix_steps {
            let LogicalQueryOperator::Step { input, .. } = self.node(node).operator() else {
                unreachable!("a validated outer suffix consists of unary steps")
            };
            node = *input;
        }
        node
    }

    fn validate_dependency_order(&self) -> Result<(), LogicalPlanValidationError> {
        if self.root.index() >= self.nodes.len() {
            return Err(LogicalPlanValidationError::MissingRoot {
                root: self.root,
                node_count: self.nodes.len(),
            });
        }

        for (consumer_index, node) in self.nodes.iter().enumerate() {
            let consumer = LogicalQueryNodeId::from_index(consumer_index);
            for &dependency in node.operator.dependencies() {
                if dependency.index() >= consumer_index {
                    return Err(LogicalPlanValidationError::DependencyNotBeforeConsumer {
                        consumer,
                        dependency,
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LogicalPlanValidationError {
    MissingRoot {
        root: LogicalQueryNodeId,
        node_count: usize,
    },
    DependencyNotBeforeConsumer {
        consumer: LogicalQueryNodeId,
        dependency: LogicalQueryNodeId,
    },
}

impl fmt::Display for LogicalPlanValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRoot { root, node_count } => write!(
                formatter,
                "logical root {} is outside the {node_count}-node arena",
                root.get()
            ),
            Self::DependencyNotBeforeConsumer {
                consumer,
                dependency,
            } => write!(
                formatter,
                "logical node {} depends on node {}, which does not precede it",
                consumer.get(),
                dependency.get()
            ),
        }
    }
}

#[derive(Default)]
struct LogicalQueryPlanBuilder {
    nodes: Vec<LogicalQueryNode>,
    interned_seeds: HashMap<String, LogicalQueryNodeId>,
    authored_path: Vec<usize>,
}

impl LogicalQueryPlanBuilder {
    fn lower_child_plan(
        &mut self,
        plan: &CodeQueryPlan,
        index: usize,
    ) -> (LogicalQueryNodeId, QueryValueKind) {
        // These are authored AST child indices, never arena IDs or visit counters.
        self.authored_path.push(index);
        let result = self.lower_authored_plan(plan);
        let popped = self.authored_path.pop();
        debug_assert_eq!(popped, Some(index));
        result
    }

    fn lower_authored_plan(
        &mut self,
        plan: &CodeQueryPlan,
    ) -> (LogicalQueryNodeId, QueryValueKind) {
        // Authored plan depth is validated and capped at MAX_QUERY_PLAN_DEPTH before this
        // bounded recursive lowering begins.
        let (mut input, mut output_kind) = match &plan.source {
            CodeQueryPlanSource::Seed(seed) => {
                let key = seed.canonical_cache_key();
                if let Some(&existing) = self.interned_seeds.get(&key) {
                    (existing, QueryValueKind::StructuralMatch)
                } else {
                    let id = self.push_node(
                        LogicalQueryOperator::Seed(seed.clone()),
                        QueryValueKind::StructuralMatch,
                    );
                    self.interned_seeds.insert(key, id);
                    (id, QueryValueKind::StructuralMatch)
                }
            }
            CodeQueryPlanSource::Occurrences(seed) => {
                let key = seed.canonical_cache_key();
                if let Some(&existing) = self.interned_seeds.get(&key) {
                    (existing, QueryValueKind::Occurrence)
                } else {
                    let id = self.push_node(
                        LogicalQueryOperator::OccurrenceSeed(seed.clone()),
                        QueryValueKind::Occurrence,
                    );
                    self.interned_seeds.insert(key, id);
                    (id, QueryValueKind::Occurrence)
                }
            }
            CodeQueryPlanSource::Scopes(seed) => {
                let key = seed.canonical_cache_key();
                if let Some(&existing) = self.interned_seeds.get(&key) {
                    (existing, QueryValueKind::LexicalScope)
                } else {
                    let id = self.push_node(
                        LogicalQueryOperator::ScopeSeed(seed.clone()),
                        QueryValueKind::LexicalScope,
                    );
                    self.interned_seeds.insert(key, id);
                    (id, QueryValueKind::LexicalScope)
                }
            }
            CodeQueryPlanSource::Bindings(seed) => {
                let key = seed.canonical_cache_key();
                if let Some(&existing) = self.interned_seeds.get(&key) {
                    (existing, QueryValueKind::Binding)
                } else {
                    let id = self.push_node(
                        LogicalQueryOperator::BindingSeed(seed.clone()),
                        QueryValueKind::Binding,
                    );
                    self.interned_seeds.insert(key, id);
                    (id, QueryValueKind::Binding)
                }
            }
            CodeQueryPlanSource::GenerationSites(seed) => {
                let key = seed.canonical_cache_key();
                if let Some(&existing) = self.interned_seeds.get(&key) {
                    (existing, QueryValueKind::GenerationSite)
                } else {
                    let id = self.push_node(
                        LogicalQueryOperator::GenerationSiteSeed(seed.clone()),
                        QueryValueKind::GenerationSite,
                    );
                    self.interned_seeds.insert(key, id);
                    (id, QueryValueKind::GenerationSite)
                }
            }
            CodeQueryPlanSource::Exports(seed) => {
                let key = seed.canonical_cache_key();
                if let Some(&existing) = self.interned_seeds.get(&key) {
                    (existing, QueryValueKind::Export)
                } else {
                    let id = self.push_node(
                        LogicalQueryOperator::ExportSeed(seed.clone()),
                        QueryValueKind::Export,
                    );
                    self.interned_seeds.insert(key, id);
                    (id, QueryValueKind::Export)
                }
            }
            CodeQueryPlanSource::Paths(seed) => {
                let key = seed.canonical_cache_key();
                if let Some(&existing) = self.interned_seeds.get(&key) {
                    (existing, QueryValueKind::QualifiedPath)
                } else {
                    let id = self.push_node(
                        LogicalQueryOperator::PathSeed(seed.clone()),
                        QueryValueKind::QualifiedPath,
                    );
                    self.interned_seeds.insert(key, id);
                    (id, QueryValueKind::QualifiedPath)
                }
            }
            CodeQueryPlanSource::DependencyEvidence(seed) => {
                let id = self.push_node(
                    LogicalQueryOperator::DependencyEvidenceSeed(seed.clone()),
                    QueryValueKind::DependencyEvidence,
                );
                (id, QueryValueKind::DependencyEvidence)
            }
            CodeQueryPlanSource::ConfigurationFacts(seed) => {
                let id = self.push_node(
                    LogicalQueryOperator::ConfigurationFactsSeed(seed.clone()),
                    QueryValueKind::ConfigurationFact,
                );
                (id, QueryValueKind::ConfigurationFact)
            }
            CodeQueryPlanSource::Set { op, branches } => {
                let lowered = branches
                    .iter()
                    .enumerate()
                    .map(|(index, branch)| self.lower_child_plan(branch, index))
                    .collect::<Vec<_>>();
                // A union may combine branches of different row kinds
                // (#5352); its rows keep their own kinds, and the node reports
                // the first branch's kind, as the validator does.
                let output_kind = lowered
                    .first()
                    .expect("validated set operations contain at least two branches")
                    .1;
                let inputs = lowered
                    .into_iter()
                    .map(|(input, _)| input)
                    .collect::<Box<[_]>>();
                let id = self.push_node(
                    LogicalQueryOperator::Set {
                        op: *op,
                        inputs,
                        authored_path: self.authored_path.clone().into_boxed_slice(),
                        varies_representative: *op == SetOperator::Union
                            && CodeQueryPlan::union_arms_can_vary_representative(branches),
                    },
                    output_kind,
                );
                (id, output_kind)
            }
            CodeQueryPlanSource::CallReachability(relation) => {
                let (input, _) = self.lower_child_plan(&relation.sources, 0);
                let id = self.push_node(
                    LogicalQueryOperator::CallReachability {
                        sources: Box::new(relation.sources.clone()),
                        input,
                        sinks: Box::new(relation.sinks.clone()),
                        depth: relation.depth,
                        authored_path: self.authored_path.clone().into_boxed_slice(),
                    },
                    QueryValueKind::Declaration,
                );
                (id, QueryValueKind::Declaration)
            }
            CodeQueryPlanSource::Correlate(correlation) => {
                let (code, _) = self.lower_child_plan(&correlation.code, 0);
                let (configuration, _) = self.lower_child_plan(&correlation.configuration, 1);
                let mut configuration_seeds = Vec::new();
                let mut pending = vec![&correlation.configuration];
                while let Some(plan) = pending.pop() {
                    if let CodeQueryPlanSource::ConfigurationFacts(seed) = &plan.source {
                        configuration_seeds.push(seed.as_ref().clone());
                    }
                    pending.extend(plan.source.child_plans());
                }
                let id = self.push_node(
                    LogicalQueryOperator::Correlate {
                        relation: correlation.relation.clone(),
                        inputs: [code, configuration],
                        configuration_seeds: configuration_seeds.into_boxed_slice(),
                    },
                    QueryValueKind::CrossDomain,
                );
                (id, QueryValueKind::CrossDomain)
            }
            CodeQueryPlanSource::RequireBoth(requirement) => {
                let (code, _) = self.lower_child_plan(&requirement.code, 0);
                let (configuration, _) = self.lower_child_plan(&requirement.configuration, 1);
                let id = self.push_node(
                    LogicalQueryOperator::RequireBoth {
                        inputs: [code, configuration],
                    },
                    QueryValueKind::CrossDomain,
                );
                (id, QueryValueKind::CrossDomain)
            }
            CodeQueryPlanSource::Join(join) => {
                let (left, left_kind) = self.lower_child_plan(&join.left, 0);
                let (right, _) = self.lower_child_plan(&join.right, 1);
                let output_kind = if join.kind == JoinKind::Inner {
                    QueryValueKind::Pair
                } else {
                    left_kind
                };
                let id = self.push_node(
                    LogicalQueryOperator::Join {
                        kind: join.kind,
                        on: join.on.clone(),
                        inputs: [left, right],
                        left: Box::new(join.left.clone()),
                        right: Box::new(join.right.clone()),
                    },
                    output_kind,
                );
                (id, output_kind)
            }
        };

        for (step_index, step) in plan.steps.iter().enumerate() {
            let may_have_site = matches!(
                output_kind,
                QueryValueKind::ExpressionSite
                    | QueryValueKind::CallArgument
                    | QueryValueKind::CallBinding
                    | QueryValueKind::Pair
            ) || matches!(
                plan.source,
                CodeQueryPlanSource::Set { .. } | CodeQueryPlanSource::Join(_)
            );
            let site_filter = may_have_site
                && matches!(step, QueryStep::Filter(_))
                && plan.filter_reads_site_value(step_index);
            let step_output = if matches!(step, QueryStep::LeftOf | QueryStep::RightOf) {
                plan.value_kind_through_step(step_index)
            } else {
                step.output_kind(output_kind)
                    .expect("typed query steps were validated before lowering")
            };
            input = self.push_node(
                LogicalQueryOperator::Step {
                    input,
                    step: step.clone(),
                    // Bindings requires its direct ResolvedCall consumer. Shape
                    // also requires the adjacent triple, with no intervening step.
                    // Authored limit is a query-level output cap, not a step.
                    call_binding_filter: match (
                        step,
                        plan.steps.get(step_index + 1),
                        plan.steps.get(step_index + 2),
                    ) {
                        (QueryStep::CallBindings, Some(QueryStep::ResolvedCall(filter)), _)
                        | (
                            QueryStep::CallShape,
                            Some(QueryStep::CallBindings),
                            Some(QueryStep::ResolvedCall(filter)),
                        ) => Some(Box::new(filter.clone())),
                        _ => None,
                    },
                    final_in_authored_suffix: step_index + 1 == plan.steps.len(),
                },
                step_output,
            );
            let node = &mut self.nodes[input.index()];
            node.site_filter = site_filter;
            node.recursion_demand = plan.step_reads_self_recursion_bound(step_index);
            node.authored_step_index = Some(step_index);
            node.authored_step_branch = self.authored_path.clone().into_boxed_slice();
            if matches!(step, QueryStep::Callers(_) | QueryStep::Callees(_)) {
                self.nodes[input.index()].depth_bound_key = Some(depth_bound_traversal_key(
                    plan,
                    step_index,
                    &self.authored_path,
                ));
            }
            output_kind = step_output;
        }
        (input, output_kind)
    }

    fn push_node(
        &mut self,
        operator: LogicalQueryOperator,
        output_kind: QueryValueKind,
    ) -> LogicalQueryNodeId {
        let id = LogicalQueryNodeId::from_index(self.nodes.len());
        debug_assert!(
            operator
                .dependencies()
                .iter()
                .all(|dependency| dependency.index() < id.index()),
            "logical dependencies must precede their consumer"
        );
        self.nodes.push(LogicalQueryNode {
            operator,
            output_kind,
            site_filter: false,
            recursion_demand: false,
            callable_signature_python_receiver_demand: PythonReceiverDemand::None,
            depth_bound_key: None,
            authored_step_index: None,
            authored_step_branch: Box::default(),
        });
        id
    }
}

/// A dense, plan-local identifier for one physical operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub(crate) struct PhysicalQueryNodeId(u32);

impl PhysicalQueryNodeId {
    pub(crate) const fn get(self) -> u32 {
        self.0
    }

    pub(crate) const fn index(self) -> usize {
        self.0 as usize
    }

    const fn from_logical(id: LogicalQueryNodeId) -> Self {
        Self(id.get())
    }
}

/// The concrete Milestone-1 implementation selected for one logical operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PhysicalQueryOperator {
    SeedScan,
    OccurrenceScan,
    ScopeScan,
    BindingScan,
    GenerationSiteScan,
    ExportScan,
    PathScan,
    ConfigurationFactsScan,
    DependencyEvidenceScan,
    PipelineStep,
    SequentialUnion,
    ParallelUnion,
    SequentialIntersection,
    SequentialExcept,
    CrossDomainCorrelate,
    CrossDomainRequireBoth,
    KeyedJoin,
    CallReachability,
    Limit,
}

/// An arena entry in a [`PhysicalQueryPlan`].
#[derive(Debug, Clone)]
pub(crate) struct PhysicalQueryNode {
    logical_node: LogicalQueryNodeId,
    operator: PhysicalQueryOperator,
    dependencies: Box<[PhysicalQueryNodeId]>,
    derived_layer_request: Option<DerivedLayerRequest>,
    semantic_request: Option<CodeQuerySemanticRequest>,
    diagnostic_relevance_predicates: Vec<QueryRowPredicate>,
    python_call_demands: Vec<PythonCallDemand>,
}

impl PhysicalQueryNode {
    pub(crate) fn diagnostic_relevance_predicates(&self) -> &[QueryRowPredicate] {
        &self.diagnostic_relevance_predicates
    }

    /// What later filters require of the written Python calls entering this
    /// `call-shape` step. Every demand must hold for a call to reach the end.
    pub(crate) fn python_call_demands(&self) -> &[PythonCallDemand] {
        &self.python_call_demands
    }

    pub(crate) const fn logical_node(&self) -> LogicalQueryNodeId {
        self.logical_node
    }

    pub(crate) const fn operator(&self) -> PhysicalQueryOperator {
        self.operator
    }

    pub(crate) fn dependencies(&self) -> &[PhysicalQueryNodeId] {
        &self.dependencies
    }

    pub(crate) const fn derived_layer_request(&self) -> Option<DerivedLayerRequest> {
        self.derived_layer_request
    }

    pub(crate) const fn semantic_request(&self) -> Option<CodeQuerySemanticRequest> {
        self.semantic_request
    }
}

/// A property of a written Python call that a later mandatory filter depends
/// on. It reads call syntax only, so a call that fails it cannot match whatever
/// its callee resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PythonCallDemand {
    /// `call-bindings` rows with `reason eq unknown_keyword`.
    WrittenKeyword,
    /// `call-result-obligations` rows with `result_use eq discarded`.
    DiscardedResult,
    /// `call-arguments` rows: one written argument passes every test.
    Argument(Vec<PythonArgumentTest>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PythonArgumentTest {
    Named(String),
    Unnamed,
    Index(u64),
}

/// The steps that alone consume `producer`'s rows, in order. The walk ends at
/// `boundary`, at a shared node, and at any operator that is not a step.
fn sole_consumer_steps<'a>(
    logical: &'a LogicalQueryPlan,
    consumers: &'a [Vec<LogicalQueryNodeId>],
    producer: LogicalQueryNodeId,
    boundary: Option<LogicalQueryNodeId>,
) -> impl Iterator<Item = &'a QueryStep> {
    let mut current = producer;
    std::iter::from_fn(move || {
        let [consumer] = consumers[current.index()].as_slice() else {
            return None;
        };
        if Some(current) == boundary {
            return None;
        }
        current = *consumer;
        match logical.node(current).operator() {
            LogicalQueryOperator::Step { step, .. } => Some(step),
            _ => None,
        }
    })
}

/// Collect what the filters after a `call-shape` step require of call syntax.
/// Each supported step derives its rows from one call, so a filter on them
/// decides that call. Any other step ends the walk.
fn python_call_demands<'a>(steps: impl Iterator<Item = &'a QueryStep>) -> Vec<PythonCallDemand> {
    let mut demands = Vec::new();
    let mut rows = &QueryStep::CallShape;
    for step in steps {
        match (rows, step) {
            (_, QueryStep::Filter(predicates)) => demands.extend(filter_demand(rows, predicates)),
            (QueryStep::CallShape, QueryStep::ExactExternalCallee(_)) => {}
            (
                QueryStep::CallShape,
                QueryStep::CallBindings
                | QueryStep::CallResultObligations
                | QueryStep::CallArgumentGroups,
            )
            | (QueryStep::CallArgumentGroups, QueryStep::CallArguments) => rows = step,
            _ => break,
        }
    }
    demands
}

/// Read a filter's equality tests on written syntax. The authored filter still
/// runs, so predicates that are not understood here need no handling.
fn filter_demand(rows: &QueryStep, predicates: &[QueryRowPredicate]) -> Option<PythonCallDemand> {
    let requires = |field: &str, label: &str| {
        predicates.iter().any(|predicate| {
            predicate.field == field
                && predicate.op == QueryRowPredicateOp::Eq
                && matches!(
                    &predicate.operand,
                    QueryRowPredicateOperand::Literal(QueryRowLiteral::ConstrainedEnum(value))
                        if value == label
                )
        })
    };
    match rows {
        QueryStep::CallBindings => {
            requires("reason", "unknown_keyword").then_some(PythonCallDemand::WrittenKeyword)
        }
        QueryStep::CallResultObligations => {
            requires("result_use", "discarded").then_some(PythonCallDemand::DiscardedResult)
        }
        QueryStep::CallArguments => {
            let tests = predicates
                .iter()
                .filter_map(|predicate| {
                    match (predicate.field.as_str(), predicate.op, &predicate.operand) {
                        (
                            "name",
                            QueryRowPredicateOp::Eq,
                            QueryRowPredicateOperand::Literal(QueryRowLiteral::String(name)),
                        ) => Some(PythonArgumentTest::Named(name.clone())),
                        ("name", QueryRowPredicateOp::IsNull, _) => {
                            Some(PythonArgumentTest::Unnamed)
                        }
                        (
                            "argument_index",
                            QueryRowPredicateOp::Eq,
                            QueryRowPredicateOperand::Literal(QueryRowLiteral::Integer(index)),
                        ) => Some(PythonArgumentTest::Index(*index)),
                        _ => None,
                    }
                })
                .collect::<Vec<_>>();
            (!tests.is_empty()).then_some(PythonCallDemand::Argument(tests))
        }
        _ => None,
    }
}

/// Only a unique row-local suffix can establish relevance for a producer's
/// diagnostics. Never use outcome, proof or completeness to discharge unknowns.
fn diagnostic_relevance_predicates<'a>(
    steps: impl Iterator<Item = &'a QueryStep>,
    field_name: &str,
) -> Vec<QueryRowPredicate> {
    let mut predicates = Vec::new();
    let mut projection: Vec<QueryRowProjectionColumn> = Vec::new();
    for step in steps {
        let source = |field: &str| {
            projection
                .iter()
                .find(|column| column.name == field)
                .map_or_else(|| field.to_string(), |column| column.source.clone())
        };
        match step {
            QueryStep::Filter(filters) => {
                for predicate in filters {
                    if source(&predicate.field) != field_name {
                        continue;
                    }
                    let mut predicate = predicate.clone();
                    predicate.field = field_name.to_string();
                    if let QueryRowPredicateOperand::Field(field) = &mut predicate.operand {
                        if source(field) != field_name {
                            continue;
                        }
                        *field = field_name.to_string();
                    }
                    predicates.push(predicate);
                }
            }
            QueryStep::Project(columns) => {
                projection = columns
                    .iter()
                    .map(|column| QueryRowProjectionColumn {
                        source: source(&column.source),
                        name: column.name.clone(),
                    })
                    .collect();
            }
            _ => break,
        }
    }
    predicates
}

/// A one-to-one physical implementation of a logical query DAG.
#[derive(Debug, Clone)]
pub(crate) struct PhysicalQueryPlan {
    logical: LogicalQueryPlan,
    nodes: Vec<PhysicalQueryNode>,
    root: PhysicalQueryNodeId,
    /// Indexed by node: whether the node is a seed leaf on the side of the
    /// plan that can produce rows. See [`Self::is_anchor_seed`].
    anchor_seeds: Vec<bool>,
}

impl PhysicalQueryPlan {
    #[cfg(test)]
    pub(crate) fn select(logical: LogicalQueryPlan) -> Self {
        Self::select_with_parallel_union(logical, None, 0)
    }

    pub(crate) fn select_with_parallel_union(
        logical: LogicalQueryPlan,
        parallel_union: Option<LogicalQueryNodeId>,
        inherited_suffix_steps: usize,
    ) -> Self {
        logical
            .validate_dependency_order()
            .expect("logical plan lowering establishes dependency order");

        let suffix_boundary =
            (inherited_suffix_steps > 0).then(|| logical.suffix_input(inherited_suffix_steps));
        let mut consumers = vec![Vec::new(); logical.nodes.len()];
        for (index, node) in logical.nodes.iter().enumerate() {
            for dependency in node.operator().dependencies() {
                consumers[dependency.index()].push(LogicalQueryNodeId::from_index(index));
            }
        }
        let nodes: Vec<PhysicalQueryNode> = logical
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let logical_node = LogicalQueryNodeId::from_index(index);
                let operator = match node.operator() {
                    LogicalQueryOperator::Seed(_) => PhysicalQueryOperator::SeedScan,
                    LogicalQueryOperator::OccurrenceSeed(_) => {
                        PhysicalQueryOperator::OccurrenceScan
                    }
                    LogicalQueryOperator::ScopeSeed(_) => PhysicalQueryOperator::ScopeScan,
                    LogicalQueryOperator::BindingSeed(_) => PhysicalQueryOperator::BindingScan,
                    LogicalQueryOperator::GenerationSiteSeed(_) => {
                        PhysicalQueryOperator::GenerationSiteScan
                    }
                    LogicalQueryOperator::ExportSeed(_) => PhysicalQueryOperator::ExportScan,
                    LogicalQueryOperator::PathSeed(_) => PhysicalQueryOperator::PathScan,
                    LogicalQueryOperator::DependencyEvidenceSeed(_) => {
                        PhysicalQueryOperator::DependencyEvidenceScan
                    }
                    LogicalQueryOperator::ConfigurationFactsSeed(_) => {
                        PhysicalQueryOperator::ConfigurationFactsScan
                    }
                    LogicalQueryOperator::Step { .. } => PhysicalQueryOperator::PipelineStep,
                    LogicalQueryOperator::Set { op, .. } => match op {
                        SetOperator::Union if parallel_union == Some(logical_node) => {
                            PhysicalQueryOperator::ParallelUnion
                        }
                        SetOperator::Union => PhysicalQueryOperator::SequentialUnion,
                        SetOperator::Intersect => PhysicalQueryOperator::SequentialIntersection,
                        SetOperator::Except => PhysicalQueryOperator::SequentialExcept,
                    },
                    LogicalQueryOperator::CallReachability { .. } => {
                        PhysicalQueryOperator::CallReachability
                    }
                    LogicalQueryOperator::Correlate { .. } => {
                        PhysicalQueryOperator::CrossDomainCorrelate
                    }
                    LogicalQueryOperator::RequireBoth { .. } => {
                        PhysicalQueryOperator::CrossDomainRequireBoth
                    }
                    LogicalQueryOperator::Join { .. } => PhysicalQueryOperator::KeyedJoin,
                    LogicalQueryOperator::Limit { .. } => PhysicalQueryOperator::Limit,
                };
                let dependencies = node
                    .operator()
                    .dependencies()
                    .iter()
                    .copied()
                    .map(PhysicalQueryNodeId::from_logical)
                    .collect();
                let derived_layer_request = match node.operator() {
                    LogicalQueryOperator::Step {
                        step: QueryStep::ImportersOf,
                        ..
                    } => Some(DerivedLayerRequest::complete_direct_import_topology()),
                    _ => None,
                };
                let semantic_request = match node.operator() {
                    LogicalQueryOperator::CallReachability { .. } => {
                        CodeQuerySemanticRequest::from_facets(&[
                            QuerySemanticFacet::Procedures,
                            QuerySemanticFacet::Dispatch,
                        ])
                    }
                    LogicalQueryOperator::Step { step, .. } => {
                        CodeQuerySemanticRequest::from_facets(step.semantic_facets())
                    }
                    _ => None,
                };
                PhysicalQueryNode {
                    logical_node,
                    operator,
                    dependencies,
                    derived_layer_request,
                    semantic_request,
                    diagnostic_relevance_predicates: match node.operator() {
                        LogicalQueryOperator::Step {
                            step: QueryStep::PythonFormatIssues,
                            ..
                        } => diagnostic_relevance_predicates(
                            sole_consumer_steps(
                                &logical,
                                &consumers,
                                logical_node,
                                suffix_boundary,
                            ),
                            "relation",
                        ),
                        LogicalQueryOperator::Step {
                            step: QueryStep::PythonCallRelations,
                            ..
                        } => diagnostic_relevance_predicates(
                            sole_consumer_steps(
                                &logical,
                                &consumers,
                                logical_node,
                                suffix_boundary,
                            ),
                            "fact_kind",
                        ),
                        _ => Vec::new(),
                    },
                    python_call_demands: match node.operator() {
                        LogicalQueryOperator::Step {
                            step: QueryStep::CallShape,
                            ..
                        } => python_call_demands(sole_consumer_steps(
                            &logical,
                            &consumers,
                            logical_node,
                            suffix_boundary,
                        )),
                        _ => Vec::new(),
                    },
                }
            })
            .collect();
        let root = PhysicalQueryNodeId::from_logical(logical.root);
        let mut anchor_seeds = vec![false; nodes.len()];
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            let dependencies = nodes[node.index()].dependencies();
            match logical.node(nodes[node.index()].logical_node()).operator() {
                LogicalQueryOperator::Seed(_)
                | LogicalQueryOperator::OccurrenceSeed(_)
                | LogicalQueryOperator::ScopeSeed(_)
                | LogicalQueryOperator::BindingSeed(_)
                | LogicalQueryOperator::GenerationSiteSeed(_)
                | LogicalQueryOperator::ExportSeed(_)
                | LogicalQueryOperator::PathSeed(_)
                | LogicalQueryOperator::ConfigurationFactsSeed(_)
                | LogicalQueryOperator::DependencyEvidenceSeed(_) => {
                    anchor_seeds[node.index()] = true;
                }
                // Every branch of a union can contribute a row to the answer.
                LogicalQueryOperator::Set {
                    op: SetOperator::Union,
                    ..
                } => pending.extend(dependencies),
                // The later operands of these operators hold exclusions,
                // sinks or configuration, which are not candidates.
                LogicalQueryOperator::Set { .. }
                | LogicalQueryOperator::Correlate { .. }
                | LogicalQueryOperator::RequireBoth { .. }
                | LogicalQueryOperator::Join { .. }
                | LogicalQueryOperator::Step { .. }
                | LogicalQueryOperator::CallReachability { .. }
                | LogicalQueryOperator::Limit { .. } => pending.push(dependencies[0]),
            }
        }
        Self {
            logical,
            nodes,
            root,
            anchor_seeds,
        }
    }

    /// Whether `node` is a seed leaf whose rows are the plan's candidates.
    ///
    /// The anchor side of a plan is every operand of a union and operand zero
    /// of an intersect, except, correlate or require-both, followed down
    /// through steps and the sources of a call reachability relation. The other
    /// operands hold exclusions, configuration or sinks, so their seeds are
    /// not candidates of any finding the plan can produce.
    pub(crate) fn is_anchor_seed(&self, node: PhysicalQueryNodeId) -> bool {
        self.anchor_seeds[node.index()]
    }

    pub(crate) fn terminal_caps(
        &self,
        root: PhysicalQueryNodeId,
        terminal_cap: Option<usize>,
    ) -> Vec<Option<usize>> {
        let mut caps = vec![None; self.node_count()];
        let mut pending = vec![(root, terminal_cap)];
        while let Some((node, cap)) = pending.pop() {
            caps[node.index()] = cap;
            let dependency_cap = match self.logical_node(node).operator() {
                LogicalQueryOperator::Limit { count, .. } => Some(count.saturating_add(1)),
                _ => None,
            };
            pending.extend(
                self.node(node)
                    .dependencies()
                    .iter()
                    .map(|&id| (id, dependency_cap)),
            );
        }
        caps
    }

    pub(crate) fn step_output_caps(&self) -> Vec<Option<StepOutputCap>> {
        let caps = self.terminal_caps(self.root(), None);
        self.nodes
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let operator = self.logical.node(node.logical_node()).operator();
                matches!(operator, LogicalQueryOperator::Step { .. })
                    .then(|| operator.step_output_cap(caps[index]))
            })
            .collect()
    }

    pub(crate) const fn root(&self) -> PhysicalQueryNodeId {
        self.root
    }

    /// How many operators this plan holds. Node ids are dense over this range,
    /// so a per-node counter is a vector of this length.
    pub(crate) fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Sequential set operators consult the analyzed language inventory to
    /// divide their branch budgets. Other operators never read that inventory.
    pub(crate) fn needs_scanned_languages(&self) -> bool {
        self.nodes.iter().any(|node| {
            matches!(
                node.operator(),
                PhysicalQueryOperator::SequentialUnion
                    | PhysicalQueryOperator::SequentialIntersection
                    | PhysicalQueryOperator::SequentialExcept
            )
        })
    }

    pub(crate) fn node(&self, id: PhysicalQueryNodeId) -> &PhysicalQueryNode {
        &self.nodes[id.index()]
    }

    /// The outer runner can skip seed replay storage only when each operator
    /// consumes one dependency once, and no operator can run another plan.
    pub(in crate::structural) fn invokes_seed_once(&self) -> bool {
        let mut id = self.root();
        for _ in 0..self.nodes.len() {
            let node = self.node(id);
            match (node.operator(), node.dependencies()) {
                (PhysicalQueryOperator::SeedScan, []) => return true,
                (PhysicalQueryOperator::Limit | PhysicalQueryOperator::PipelineStep, [input]) => {
                    id = *input;
                }
                _ => return false,
            }
        }
        false
    }

    pub(crate) fn logical_node(&self, id: PhysicalQueryNodeId) -> &LogicalQueryNode {
        self.logical.node(self.node(id).logical_node())
    }

    pub(crate) fn explain(&self) -> PhysicalQueryPlanExplain {
        PhysicalQueryPlanExplain {
            root: self.root,
            nodes: self
                .nodes
                .iter()
                .enumerate()
                .map(|(index, node)| PhysicalQueryNodeExplain {
                    physical_node: PhysicalQueryNodeId(
                        u32::try_from(index)
                            .expect("physical plan is one-to-one with a u32 logical arena"),
                    ),
                    logical_node: node.logical_node(),
                    operator: node.operator(),
                    logical_operator: LogicalQueryOperatorExplain::from_operator(
                        self.logical.node(node.logical_node()).operator(),
                    ),
                    output_kind: self.logical.node(node.logical_node()).output_kind().label(),
                    dependencies: node.dependencies().to_vec(),
                    derived_layer_request: node.derived_layer_request(),
                    semantic_request: node.semantic_request(),
                })
                .collect(),
        }
    }

    /// Build the stable public explain contract without executing the plan.
    pub(crate) fn public_explain(
        &self,
        query: &CodeQuery,
        scheduler_workers: usize,
    ) -> CodeQueryExplain {
        CodeQueryExplain::from_internal_plan(query, self.explain(), scheduler_workers)
    }
}

/// An owned, deterministic, serializable explanation of a selected physical plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PhysicalQueryPlanExplain {
    root: PhysicalQueryNodeId,
    nodes: Vec<PhysicalQueryNodeExplain>,
}

/// One stable arena entry in a [`PhysicalQueryPlanExplain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PhysicalQueryNodeExplain {
    physical_node: PhysicalQueryNodeId,
    logical_node: LogicalQueryNodeId,
    operator: PhysicalQueryOperator,
    logical_operator: LogicalQueryOperatorExplain,
    output_kind: &'static str,
    dependencies: Vec<PhysicalQueryNodeId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    derived_layer_request: Option<DerivedLayerRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    semantic_request: Option<CodeQuerySemanticRequest>,
}

/// The complete semantic payload of one logical operator in an explain node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LogicalQueryOperatorExplain {
    Seed {
        seed: serde_json::Value,
    },
    OccurrenceSeed {
        seed: serde_json::Value,
    },
    ScopeSeed {
        seed: serde_json::Value,
    },
    BindingSeed {
        seed: serde_json::Value,
    },
    GenerationSiteSeed {
        seed: serde_json::Value,
    },
    ExportSeed {
        seed: serde_json::Value,
    },
    PathSeed {
        seed: serde_json::Value,
    },
    DependencyEvidenceSeed {
        seed: serde_json::Value,
    },
    ConfigurationFactsSeed {
        seed: serde_json::Value,
    },
    Step {
        step: serde_json::Value,
        final_in_authored_suffix: bool,
    },
    Set {
        op: &'static str,
    },
    Correlate {
        relation: serde_json::Value,
    },
    RequireBoth,
    Join {
        join_kind: &'static str,
        on: [String; 2],
    },
    CallReachability {
        sinks: serde_json::Value,
        depth: Option<usize>,
    },
    Limit {
        count: usize,
    },
}

impl LogicalQueryOperatorExplain {
    fn from_operator(operator: &LogicalQueryOperator) -> Self {
        match operator {
            LogicalQueryOperator::Seed(seed) => Self::Seed {
                seed: seed.to_canonical_json(),
            },
            LogicalQueryOperator::OccurrenceSeed(seed) => Self::OccurrenceSeed {
                seed: seed.to_canonical_json(),
            },
            LogicalQueryOperator::ScopeSeed(seed) => Self::ScopeSeed {
                seed: seed.to_canonical_json(),
            },
            LogicalQueryOperator::BindingSeed(seed) => Self::BindingSeed {
                seed: seed.to_canonical_json(),
            },
            LogicalQueryOperator::GenerationSiteSeed(seed) => Self::GenerationSiteSeed {
                seed: seed.to_canonical_json(),
            },
            LogicalQueryOperator::ExportSeed(seed) => Self::ExportSeed {
                seed: seed.to_canonical_json(),
            },
            LogicalQueryOperator::PathSeed(seed) => Self::PathSeed {
                seed: seed.to_canonical_json(),
            },
            LogicalQueryOperator::DependencyEvidenceSeed(seed) => Self::DependencyEvidenceSeed {
                seed: Value::Object(crate::query::dependency_evidence_seed_to_json(seed)),
            },
            LogicalQueryOperator::ConfigurationFactsSeed(seed) => Self::ConfigurationFactsSeed {
                seed: Value::Object(crate::query::configuration_facts_seed_to_json(seed)),
            },
            LogicalQueryOperator::Step {
                step,
                final_in_authored_suffix,
                ..
            } => Self::Step {
                step: step.to_canonical_json(),
                final_in_authored_suffix: *final_in_authored_suffix,
            },
            LogicalQueryOperator::Set { op, .. } => Self::Set { op: op.label() },
            LogicalQueryOperator::Correlate { relation, .. } => Self::Correlate {
                relation: match relation {
                    CrossDomainRelation::ConfigurationKey(relation) => serde_json::json!({
                        "configuration_key": { "documents": relation.documents },
                    }),
                    CrossDomainRelation::ConfigurationCode(relation) => serde_json::json!({
                        "configuration_code": {
                            "match": relation.match_kind.label(),
                            "absence": relation.absence,
                        },
                    }),
                    CrossDomainRelation::DependencyConfiguration(relation) => serde_json::json!({
                        "dependency_configuration": {
                            "owner": relation.owner, "ecosystem": relation.ecosystem,
                            "version_ranges": relation.version_ranges, "documents": relation.documents,
                            "overrides": relation.overrides, "values": relation.values,
                        },
                    }),
                },
            },
            LogicalQueryOperator::CallReachability { sinks, depth, .. } => Self::CallReachability {
                sinks: Value::Object(crate::query::plan_to_json(sinks)),
                depth: depth.map(std::num::NonZeroUsize::get),
            },
            LogicalQueryOperator::RequireBoth { .. } => Self::RequireBoth,
            LogicalQueryOperator::Join { kind, on, .. } => Self::Join {
                join_kind: kind.label(),
                on: on.clone(),
            },
            LogicalQueryOperator::Limit { count, .. } => Self::Limit { count: *count },
        }
    }
}

pub(crate) trait CodeQueryExplainBackend: Sized {
    fn from_internal_plan(
        query: &CodeQuery,
        plan: PhysicalQueryPlanExplain,
        scheduler_workers: usize,
    ) -> Self;
}
impl CodeQueryExplainBackend for CodeQueryExplain {
    /// Consume an internal plan snapshot into the stable public contract.
    /// Keeping this conversion here prevents callers from accidentally
    /// publishing internal-only explain fields or cloning its JSON payloads.
    fn from_internal_plan(
        query: &CodeQuery,
        plan: PhysicalQueryPlanExplain,
        scheduler_workers: usize,
    ) -> Self {
        let selected = if plan
            .nodes
            .iter()
            .any(|node| node.operator == PhysicalQueryOperator::ParallelUnion)
        {
            CodeQuerySelectedScheduling::Parallel
        } else {
            CodeQuerySelectedScheduling::Sequential
        };
        let max_concurrency = match selected {
            CodeQuerySelectedScheduling::Sequential => 1,
            CodeQuerySelectedScheduling::Parallel => plan
                .nodes
                .iter()
                .find(|node| node.operator == PhysicalQueryOperator::ParallelUnion)
                .map_or(1, |node| {
                    scheduler_workers.min(node.dependencies.len()).max(1)
                }),
        };
        let logical_node_ids = plan
            .nodes
            .iter()
            .map(|node| node.logical_node)
            .collect::<Vec<_>>();
        let logical_root = logical_node_ids[plan.root.index()].get();
        let physical_root = plan.root.get();
        let (logical_nodes, physical_nodes) = plan
            .nodes
            .into_iter()
            .map(|node| {
                let logical_dependencies = node
                    .dependencies
                    .iter()
                    .map(|dependency| logical_node_ids[dependency.index()].get())
                    .collect();
                let physical_dependencies = node
                    .dependencies
                    .iter()
                    .map(|dependency| dependency.get())
                    .collect();
                let logical = CodeQueryLogicalNode {
                    id: node.logical_node.get(),
                    operation: CodeQueryLogicalOperation::from_internal(node.logical_operator),
                    output_kind: node.output_kind,
                    dependencies: logical_dependencies,
                };
                let physical = CodeQueryPhysicalNode {
                    id: node.physical_node.get(),
                    logical_node: node.logical_node.get(),
                    operator: CodeQueryPhysicalOperator::from_internal(node.operator),
                    output_kind: node.output_kind,
                    dependencies: physical_dependencies,
                    semantic_request: node.semantic_request,
                };
                (logical, physical)
            })
            .unzip();
        let logical_plan = CodeQueryLogicalPlan {
            root: logical_root,
            nodes: logical_nodes,
        };
        let physical_plan = CodeQueryPhysicalPlan {
            root: physical_root,
            nodes: physical_nodes,
        };
        Self {
            format: Self::FORMAT,
            query_schema_version: query.schema_version,
            parsed_query: query.to_canonical_json(),
            logical_plan,
            physical_plan,
            scheduling: CodeQueryExplainScheduling {
                policy: CodeQuerySchedulingPolicy::Auto,
                selected,
                max_concurrency,
            },
        }
    }
}

trait CodeQueryLogicalOperationBackend: Sized {
    fn from_internal(operation: LogicalQueryOperatorExplain) -> Self;
}
impl CodeQueryLogicalOperationBackend for CodeQueryLogicalOperation {
    fn from_internal(operation: LogicalQueryOperatorExplain) -> Self {
        match operation {
            LogicalQueryOperatorExplain::Seed { seed } => Self::Seed { seed },
            LogicalQueryOperatorExplain::OccurrenceSeed { seed } => Self::OccurrenceSeed { seed },
            LogicalQueryOperatorExplain::ScopeSeed { seed } => Self::ScopeSeed { seed },
            LogicalQueryOperatorExplain::BindingSeed { seed } => Self::BindingSeed { seed },
            LogicalQueryOperatorExplain::GenerationSiteSeed { seed } => {
                Self::GenerationSiteSeed { seed }
            }
            LogicalQueryOperatorExplain::ExportSeed { seed } => Self::ExportSeed { seed },
            LogicalQueryOperatorExplain::PathSeed { seed } => Self::PathSeed { seed },
            LogicalQueryOperatorExplain::DependencyEvidenceSeed { seed } => {
                Self::DependencyEvidenceSeed { seed }
            }
            LogicalQueryOperatorExplain::ConfigurationFactsSeed { seed } => {
                Self::ConfigurationFactsSeed { seed }
            }
            LogicalQueryOperatorExplain::Step { step, .. } => Self::Step { step },
            LogicalQueryOperatorExplain::Set { op } => Self::Set { op },
            LogicalQueryOperatorExplain::Correlate { relation } => Self::Correlate { relation },
            LogicalQueryOperatorExplain::CallReachability { sinks, depth } => {
                Self::CallReachability { sinks, depth }
            }
            LogicalQueryOperatorExplain::RequireBoth => Self::RequireBoth,
            LogicalQueryOperatorExplain::Join { join_kind, on } => Self::Join { join_kind, on },
            LogicalQueryOperatorExplain::Limit { count } => Self::Limit { count },
        }
    }
}

pub(crate) trait CodeQuerySemanticRequestBackend: Sized {
    fn from_facets(facets: &[QuerySemanticFacet]) -> Option<Self>;
}
impl CodeQuerySemanticRequestBackend for CodeQuerySemanticRequest {
    fn from_facets(facets: &[QuerySemanticFacet]) -> Option<Self> {
        if facets.is_empty() {
            return None;
        }
        let mut request = Self::default();
        for facet in facets {
            match facet {
                QuerySemanticFacet::Procedures => request.procedures = true,
                QuerySemanticFacet::Dispatch => request.dispatch = true,
                QuerySemanticFacet::ProgramPoints => request.program_points = true,
                QuerySemanticFacet::ControlEdges => request.control_edges = true,
                QuerySemanticFacet::SwitchFacts => request.switch_facts = true,
                QuerySemanticFacet::Typestate => request.typestate = true,
                QuerySemanticFacet::ValueFlow => request.value_flow = true,
                QuerySemanticFacet::Taint => request.taint = true,
            }
        }
        Some(request)
    }
}

pub(crate) trait CodeQueryPhysicalOperatorBackend: Sized {
    fn from_internal(operator: PhysicalQueryOperator) -> Self;
}
impl CodeQueryPhysicalOperatorBackend for CodeQueryPhysicalOperator {
    fn from_internal(operator: PhysicalQueryOperator) -> Self {
        match operator {
            PhysicalQueryOperator::SeedScan => Self::SeedScan,
            PhysicalQueryOperator::OccurrenceScan => Self::OccurrenceScan,
            PhysicalQueryOperator::ScopeScan => Self::ScopeScan,
            PhysicalQueryOperator::BindingScan => Self::BindingScan,
            PhysicalQueryOperator::GenerationSiteScan => Self::GenerationSiteScan,
            PhysicalQueryOperator::ExportScan => Self::ExportScan,
            PhysicalQueryOperator::PathScan => Self::PathScan,
            PhysicalQueryOperator::DependencyEvidenceScan => Self::DependencyEvidenceScan,
            PhysicalQueryOperator::ConfigurationFactsScan => Self::ConfigurationFactsScan,
            PhysicalQueryOperator::PipelineStep => Self::PipelineStep,
            PhysicalQueryOperator::SequentialUnion => Self::SequentialUnion,
            PhysicalQueryOperator::ParallelUnion => Self::ParallelUnion,
            PhysicalQueryOperator::SequentialIntersection => Self::SequentialIntersection,
            PhysicalQueryOperator::SequentialExcept => Self::SequentialExcept,
            PhysicalQueryOperator::CrossDomainCorrelate => Self::CrossDomainCorrelate,
            PhysicalQueryOperator::CallReachability => Self::CallReachability,
            PhysicalQueryOperator::CrossDomainRequireBoth => Self::CrossDomainRequireBoth,
            PhysicalQueryOperator::KeyedJoin => Self::KeyedJoin,
            PhysicalQueryOperator::Limit => Self::Limit,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use brokk_bifrost_rql::{
        CallTraversalCompleteness, CallTraversalFilter, CodeQueryResultDetail, Pattern,
        SCHEMA_VERSION, StringPredicate,
    };

    fn seed(name: &str) -> CodeQuerySeed {
        CodeQuerySeed {
            where_globs: Default::default(),
            languages: Vec::new(),
            root: Pattern {
                name: Some(StringPredicate::Exact(name.to_owned())),
                ..Pattern::default()
            },
            inside: None,
            inside_decl: None,
            inside_iteration: None,
            not_inside: None,
        }
    }

    fn branch(seed: CodeQuerySeed, steps: Vec<QueryStep>) -> CodeQueryPlan {
        CodeQueryPlan {
            source: CodeQueryPlanSource::Seed(Box::new(seed)),
            steps,
        }
    }

    fn query(plan: CodeQueryPlan) -> CodeQuery {
        CodeQuery {
            schema_version: SCHEMA_VERSION,
            plan,
            limit: 20,
            result_detail: CodeQueryResultDetail::Compact,
            execution_mode: Default::default(),
        }
    }

    fn explain(query: &CodeQuery) -> PhysicalQueryPlanExplain {
        PhysicalQueryPlan::select(LogicalQueryPlan::lower(query).expect("query should lower"))
            .explain()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#17663: language-specific steps scanned unrelated files")]
    fn intrinsic_language_scopes_respect_set_and_pipeline_boundaries() {
        use brokk_bifrost_core::analyzer::Language;
        fn strip_languages(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::Object(map) => {
                    map.remove("languages");
                    for child in map.values_mut() {
                        strip_languages(child);
                    }
                }
                serde_json::Value::Array(items) => {
                    for child in items {
                        strip_languages(child);
                    }
                }
                _ => {}
            }
        }
        let seeds = |source: &str| {
            let query = CodeQuery::from_sexp(source).expect("valid query");
            let authored = query.to_canonical_json();
            let mut effective = query.clone();
            effective.plan = query.plan.with_intrinsic_language_scopes().into_owned();
            assert_eq!(
                effective.to_canonical_json(),
                effective
                    .with_intrinsic_language_scopes()
                    .to_canonical_json(),
                "effective scope must be idempotent"
            );
            assert!(
                matches!(
                    effective.with_intrinsic_language_scopes(),
                    std::borrow::Cow::Borrowed(_)
                ),
                "already-scoped query must not clone"
            );
            let mut authored_shape = authored.clone();
            let mut effective_shape = effective.to_canonical_json();
            strip_languages(&mut authored_shape);
            strip_languages(&mut effective_shape);
            assert_eq!(
                authored_shape, effective_shape,
                "only seed languages may change"
            );
            let logical = LogicalQueryPlan::lower(&effective).expect("query lowers");
            assert_eq!(query.to_canonical_json(), authored);
            logical
                .nodes
                .iter()
                .filter_map(|node| match node.operator() {
                    LogicalQueryOperator::Seed(seed) => Some(seed.languages.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        for (source, expected) in [
            (
                "(python-commented-out-code (function))",
                vec![vec![Language::Python]],
            ),
            (
                "(python-commented-out-code (language rust (function)))",
                vec![vec![Language::Rust]],
            ),
            (
                "(python-commented-out-code (intersect (function :name \"a\") (function :name \"b\")))",
                vec![vec![Language::Python], vec![]],
            ),
            (
                "(python-commented-out-code (except (function :name \"a\") (function :name \"b\")))",
                vec![vec![Language::Python], vec![]],
            ),
            (
                "(python-commented-out-code (union (function :name \"a\") (function :name \"b\")))",
                vec![vec![Language::Python], vec![Language::Python]],
            ),
            (
                "(python-documentation (callers (enclosing-decl (function))))",
                vec![vec![]],
            ),
            ("(identical-operands (comparison))", vec![vec![]]),
            (
                "(jsx-attribute-value :identity intrinsic (jsx_attribute))",
                vec![vec![]],
            ),
            ("(class-hierarchy (enclosing-decl (class)))", vec![vec![]]),
            (
                "(cpp-expressions (python-import-site (function)))",
                vec![vec![Language::Python]],
            ),
            (
                "(python-documentation (join :kind anti :on (id id) :left (enclosing-decl (function :name \"a\")) :right (enclosing-decl (function :name \"b\"))))",
                vec![vec![], vec![]],
            ),
            (
                "(python-documentation (call-reachability :sources (enclosing-decl (function)) :sinks (call)))",
                vec![vec![]],
            ),
        ] {
            assert_eq!(seeds(source), expected, "{source}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17663: inherited language must stop at cross-domain boundaries"
    )]
    fn inherited_language_stops_at_cross_domain_sources() {
        use brokk_bifrost_core::analyzer::Language;
        for source in [
            "(require-both :code (call) :configuration (configuration-facts))",
            "(correlate :relation (configuration-code :match same-project) :code (enclosing-decl (function)) :configuration (configuration-facts :format json :node-kind scalar))",
        ] {
            let query = CodeQuery::from_sexp(source).unwrap();
            let outer = CodeQueryPlan {
                source: CodeQueryPlanSource::Set {
                    op: SetOperator::Union,
                    branches: vec![query.plan.clone(), query.plan],
                },
                steps: vec![QueryStep::PythonCommentedOutCode],
            };
            let plan = outer.with_intrinsic_language_scopes();
            let mut pending = vec![plan.as_ref()];
            while let Some(plan) = pending.pop() {
                if let CodeQueryPlanSource::Seed(seed) = &plan.source {
                    assert_eq!(seed.languages, Vec::<Language>::new(), "{source}");
                }
                pending.extend(plan.source.child_plans());
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17663: narrowing cross-domain operands invalidated an authored correlation"
    )]
    fn intrinsic_steps_inside_configuration_key_remain_authored() {
        let query = CodeQuery::from_sexp(
            r#"(correlate
            :relation (configuration-key :documents ["app.properties"])
            :code (call-input :parameter-index 0 (call-sites-to :proof proven
                (enclosing-decl (python-import-site (union (language java (import)) (language python (import)))))))
            :configuration (configuration-facts :format properties :node-kind member))"#,
        )
        .unwrap();
        let authored = query.to_canonical_json();
        let effective = query.with_intrinsic_language_scopes();
        assert!(matches!(effective, std::borrow::Cow::Borrowed(_)));
        assert_eq!(effective.to_canonical_json(), authored);
        assert!(effective.validate_steps().is_ok());
        LogicalQueryPlan::lower(&effective).expect("valid authored correlation must lower");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#17663: unwrapped Python rule enumerated Rust bindings")]
    fn production_uninitialized_rule_lowers_both_seeds_to_python() {
        use brokk_bifrost_core::analyzer::Language;
        let query = CodeQuery::from_sexp("(filter :where ((relation eq undefined_placeholder_variable) (outcome eq may_be_uninitialized) (proof eq proven) (completeness eq complete)) (python-uninitialized-variable (union (binding-uses (bindings)) (occurrences :class reference :role [value_reference receiver_position]))))").unwrap();
        let plan = LogicalQueryPlan::lower(&query.with_intrinsic_language_scopes()).unwrap();
        let languages = plan
            .nodes
            .iter()
            .filter_map(|node| match node.operator() {
                LogicalQueryOperator::BindingSeed(seed) => Some(&seed.languages),
                LogicalQueryOperator::OccurrenceSeed(seed) => Some(&seed.languages),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            languages,
            vec![&vec![Language::Python], &vec![Language::Python]]
        );
    }

    #[test]
    fn seed_invocation_predicate_follows_only_the_outer_unary_chain() {
        let physical = |rql| {
            let query = CodeQuery::from_sexp(rql).unwrap();
            PhysicalQueryPlan::select(LogicalQueryPlan::lower(&query).unwrap())
        };
        for rql in [
            "(function)",
            "(limit 4 (file-of (enclosing-decl (language rust (function)))))",
        ] {
            assert!(physical(rql).invokes_seed_once(), "{rql}");
        }
        for rql in [
            "(file-of (union (function) (function)))",
            "(intersect (function) (function))",
            "(except (function) (function))",
            "(occurrences :role [callee_position])",
            "(call-reachability :sources (language rust (function))
                               :sinks (language rust (call :callee (name \"sink\"))))",
            "(correlate :relation (configuration-code :match same-project)
                        :code (enclosing-decl (language rust (function)))
                        :configuration (configuration-facts :format json :node-kind scalar))",
        ] {
            assert!(!physical(rql).invokes_seed_once(), "{rql}");
        }

        // A physical node must satisfy its operator's dependency contract.
        let mut plan = physical("(function)");
        let seed_id = plan.node(plan.root()).dependencies()[0];
        plan.nodes[seed_id.index()].dependencies = Box::new([seed_id]);
        assert!(
            !plan.invokes_seed_once(),
            "a SeedScan must have no dependencies"
        );
        plan.nodes[seed_id.index()].dependencies = Box::new([]);
        for operator in [
            PhysicalQueryOperator::Limit,
            PhysicalQueryOperator::PipelineStep,
        ] {
            let root = &mut plan.nodes[plan.root.index()];
            root.operator = operator;
            root.dependencies = Box::new([seed_id, seed_id]);
            assert!(!plan.invokes_seed_once(), "{operator:?} must be unary");
        }
    }

    #[test]
    fn identical_seeds_share_one_logical_dag_node() {
        let shared = seed("Widget");
        let logical = LogicalQueryPlan::lower(&query(CodeQueryPlan {
            source: CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches: vec![
                    branch(shared.clone(), Vec::new()),
                    branch(shared, Vec::new()),
                ],
            },
            steps: Vec::new(),
        }))
        .expect("query should lower");

        assert_eq!(logical.nodes.len(), 3);
        let LogicalQueryOperator::Limit { input, count } = logical.node(logical.root).operator()
        else {
            panic!("root should be an explicit limit");
        };
        assert_eq!(*count, 20);
        let LogicalQueryOperator::Set { inputs, .. } = logical.node(*input).operator() else {
            panic!("limit should depend on the union");
        };
        assert_eq!(inputs.len(), 2);
        assert_eq!(inputs[0], inputs[1]);
        assert!(matches!(
            logical.node(inputs[0]).operator(),
            LogicalQueryOperator::Seed(_)
        ));
    }

    #[test]
    fn public_explain_separates_stable_logical_and_physical_contracts() {
        let shared = seed("Widget");
        let query = query(CodeQueryPlan {
            source: CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches: vec![
                    branch(shared.clone(), Vec::new()),
                    branch(shared, Vec::new()),
                ],
            },
            steps: Vec::new(),
        });
        let physical =
            PhysicalQueryPlan::select(LogicalQueryPlan::lower(&query).expect("query should lower"));
        let public = physical.public_explain(&query, 2);

        assert_eq!(
            serde_json::to_value(&public).expect("public explain should serialize"),
            json!({
                "format": CodeQueryExplain::FORMAT,
                "query_schema_version": SCHEMA_VERSION,
                "parsed_query": {
                    "schema_version": SCHEMA_VERSION.to_string(),
                    "union": [
                        { "match": { "name": "Widget" } },
                        { "match": { "name": "Widget" } }
                    ],
                    "limit": 20,
                    "result_detail": "compact",
                    "execution_mode": "results"
                },
                "logical_plan": {
                    "root": 2,
                    "nodes": [
                        {
                            "id": 0,
                            "operation": {
                                "kind": "seed",
                                "seed": { "match": { "name": "Widget" } }
                            },
                            "output_kind": "structural_match",
                            "dependencies": []
                        },
                        {
                            "id": 1,
                            "operation": { "kind": "set", "op": "union" },
                            "output_kind": "structural_match",
                            "dependencies": [0, 0]
                        },
                        {
                            "id": 2,
                            "operation": { "kind": "limit", "count": 20 },
                            "output_kind": "structural_match",
                            "dependencies": [1]
                        }
                    ]
                },
                "physical_plan": {
                    "root": 2,
                    "nodes": [
                        {
                            "id": 0,
                            "logical_node": 0,
                            "operator": "seed_scan",
                            "output_kind": "structural_match",
                            "dependencies": []
                        },
                        {
                            "id": 1,
                            "logical_node": 1,
                            "operator": "sequential_union",
                            "output_kind": "structural_match",
                            "dependencies": [0, 0]
                        },
                        {
                            "id": 2,
                            "logical_node": 2,
                            "operator": "limit",
                            "output_kind": "structural_match",
                            "dependencies": [1]
                        }
                    ]
                },
                "scheduling": {
                    "policy": "auto",
                    "selected": "sequential",
                    "max_concurrency": 1
                }
            })
        );

        let serialized = serde_json::to_string(&public).expect("public explain should serialize");
        for internal_field in [
            "final_in_authored_suffix",
            "derived_layer_request",
            "projection_filter_fingerprint",
            "representation_version",
        ] {
            assert!(!serialized.contains(internal_field));
        }
    }

    #[test]
    fn binding_filter_comes_only_from_the_next_authored_step() {
        for (source, expected) in [
            (
                "(resolved-call :resolves-to \"target\" :proof exact (call-bindings (call-shape (call))))",
                2,
            ),
            (
                "(resolved-call :resolves-to \"target\" :proof exact (union (call-bindings (call-shape (call))) (call-bindings (call-shape (call)))))",
                0,
            ),
            (
                "(resolved-call :resolves-to \"target\" :proof exact (except (call-bindings (call-shape (call))) (call-bindings (call-shape (call)))))",
                0,
            ),
        ] {
            let query = CodeQuery::from_sexp(source).unwrap();
            let logical = LogicalQueryPlan::lower(&query).unwrap();
            let actual = logical
                .nodes
                .iter()
                .filter(|node| {
                    matches!(
                        node.operator(),
                        LogicalQueryOperator::Step {
                            call_binding_filter: Some(_),
                            ..
                        }
                    )
                })
                .count();
            assert_eq!(actual, expected, "{source}");
        }
    }

    #[test]
    fn logical_arena_is_dependency_postorder() {
        let logical = LogicalQueryPlan::lower(&query(CodeQueryPlan {
            source: CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches: vec![
                    branch(seed("First"), vec![QueryStep::EnclosingDecl]),
                    branch(seed("Second"), vec![QueryStep::EnclosingDecl]),
                ],
            },
            steps: vec![QueryStep::FileOf],
        }))
        .expect("query should lower");

        logical
            .validate_dependency_order()
            .expect("every dependency should precede its consumer");
        for (consumer, node) in logical.nodes.iter().enumerate() {
            assert!(
                node.operator()
                    .dependencies()
                    .iter()
                    .all(|dependency| dependency.index() < consumer),
                "node {consumer} is not in dependency postorder"
            );
        }
        assert_eq!(logical.root.index(), logical.nodes.len() - 1);
    }

    #[test]
    fn physical_selection_can_choose_parallel_union_independently() {
        let logical = LogicalQueryPlan::lower(&query(CodeQueryPlan {
            source: CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches: vec![
                    branch(seed("First"), Vec::new()),
                    branch(seed("Second"), Vec::new()),
                    branch(seed("Third"), Vec::new()),
                ],
            },
            steps: Vec::new(),
        }))
        .expect("query should lower");
        let LogicalQueryOperator::Limit { input: union, .. } =
            logical.node(logical.root()).operator()
        else {
            panic!("root should be a limit");
        };
        let union = *union;
        let physical =
            PhysicalQueryPlan::select_with_parallel_union(logical.clone(), Some(union), 0);

        assert_eq!(
            physical
                .node(PhysicalQueryNodeId::from_logical(union))
                .operator(),
            PhysicalQueryOperator::ParallelUnion
        );
        let public = physical.public_explain(
            &query(CodeQueryPlan {
                source: CodeQueryPlanSource::Set {
                    op: SetOperator::Union,
                    branches: vec![
                        branch(seed("First"), Vec::new()),
                        branch(seed("Second"), Vec::new()),
                        branch(seed("Third"), Vec::new()),
                    ],
                },
                steps: Vec::new(),
            }),
            7,
        );
        assert_eq!(
            public.scheduling,
            CodeQueryExplainScheduling {
                policy: CodeQuerySchedulingPolicy::Auto,
                selected: CodeQuerySelectedScheduling::Parallel,
                max_concurrency: 3,
            }
        );
        let sequential = PhysicalQueryPlan::select(logical);
        assert_eq!(
            sequential
                .node(PhysicalQueryNodeId::from_logical(union))
                .operator(),
            PhysicalQueryOperator::SequentialUnion
        );
    }

    #[test]
    fn only_complete_reverse_import_traversal_requests_a_derived_layer() {
        let logical = LogicalQueryPlan::lower(&query(branch(
            seed("AnyDeclaration"),
            vec![
                QueryStep::FileOf,
                QueryStep::ImportersOf,
                QueryStep::ImportsOf,
            ],
        )))
        .expect("query should lower");
        let physical = PhysicalQueryPlan::select(logical);

        let importer_node = physical
            .nodes
            .iter()
            .find(|node| {
                matches!(
                    physical.logical.node(node.logical_node()).operator(),
                    LogicalQueryOperator::Step {
                        step: QueryStep::ImportersOf,
                        ..
                    }
                )
            })
            .expect("physical plan should contain importers_of");
        let request = importer_node
            .derived_layer_request()
            .expect("reverse imports require the complete direct import topology");
        assert_eq!(
            request,
            DerivedLayerRequest::complete_direct_import_topology()
        );

        let imports_node = physical
            .nodes
            .iter()
            .find(|node| {
                matches!(
                    physical.logical.node(node.logical_node()).operator(),
                    LogicalQueryOperator::Step {
                        step: QueryStep::ImportsOf,
                        ..
                    }
                )
            })
            .expect("physical plan should contain imports_of");
        assert_eq!(imports_node.derived_layer_request(), None);
    }

    #[test]
    fn semantically_distinct_same_topology_queries_have_distinct_explains() {
        let baseline = query(branch(
            seed("Callable"),
            vec![
                QueryStep::EnclosingDecl,
                QueryStep::Callers(CallTraversalFilter::default()),
            ],
        ));
        let different_seed = query(branch(
            seed("OtherCallable"),
            vec![
                QueryStep::EnclosingDecl,
                QueryStep::Callers(CallTraversalFilter::default()),
            ],
        ));
        let different_step = query(branch(
            seed("Callable"),
            vec![
                QueryStep::EnclosingDecl,
                QueryStep::Callers(CallTraversalFilter {
                    depth: std::num::NonZeroUsize::new(2).expect("two is non-zero"),
                    proof: None,
                    completeness: CallTraversalCompleteness::Exhaustive,
                }),
            ],
        ));
        let mut different_limit = baseline.clone();
        different_limit.limit = 21;

        let baseline = explain(&baseline);
        assert_ne!(baseline, explain(&different_seed));
        assert_ne!(baseline, explain(&different_step));
        assert_ne!(baseline, explain(&different_limit));
    }

    #[test]
    fn json_and_rql_frontends_select_the_same_physical_plan() {
        let json_query = CodeQuery::from_json(&json!({
            "union": [
                {
                    "match": { "kind": "class", "name": "Legacy" },
                    "steps": [{ "op": "enclosing_decl" }]
                },
                {
                    "match": { "kind": "class", "name": "Replacement" },
                    "steps": [{ "op": "enclosing_decl" }]
                }
            ],
            "steps": [{ "op": "file_of" }],
            "limit": 20
        }))
        .expect("JSON query should parse");
        let rql_query = CodeQuery::from_sexp(
            r#"(limit 20
              (file-of
                (union
                  (enclosing-decl (class :name "Legacy"))
                  (enclosing-decl (class :name "Replacement")))))"#,
        )
        .expect("RQL query should parse");

        assert_eq!(explain(&json_query), explain(&rql_query));
    }

    #[test]
    fn physical_selection_uses_sequential_union() {
        let logical = LogicalQueryPlan::lower(&query(CodeQueryPlan {
            source: CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches: vec![
                    branch(seed("First"), Vec::new()),
                    branch(seed("Second"), Vec::new()),
                ],
            },
            steps: vec![QueryStep::EnclosingDecl, QueryStep::FileOf],
        }))
        .expect("query should lower");
        let physical = PhysicalQueryPlan::select(logical);

        let root = physical.node(physical.root());
        assert_eq!(root.operator(), PhysicalQueryOperator::Limit);
        let file_step_id = root.dependencies()[0];
        let enclosing_step_id = physical.node(file_step_id).dependencies()[0];
        let union_id = physical.node(enclosing_step_id).dependencies()[0];
        assert_eq!(
            physical.node(union_id).operator(),
            PhysicalQueryOperator::SequentialUnion
        );
        assert_eq!(
            serde_json::to_value(physical.explain()).expect("explain should serialize"),
            json!({
                "root": 5,
                "nodes": [
                    {
                        "physical_node": 0,
                        "logical_node": 0,
                        "operator": "seed_scan",
                        "logical_operator": {
                            "kind": "seed",
                            "seed": { "match": { "name": "First" } }
                        },
                        "output_kind": "structural_match",
                        "dependencies": []
                    },
                    {
                        "physical_node": 1,
                        "logical_node": 1,
                        "operator": "seed_scan",
                        "logical_operator": {
                            "kind": "seed",
                            "seed": { "match": { "name": "Second" } }
                        },
                        "output_kind": "structural_match",
                        "dependencies": []
                    },
                    {
                        "physical_node": 2,
                        "logical_node": 2,
                        "operator": "sequential_union",
                        "logical_operator": { "kind": "set", "op": "union" },
                        "output_kind": "structural_match",
                        "dependencies": [0, 1]
                    },
                    {
                        "physical_node": 3,
                        "logical_node": 3,
                        "operator": "pipeline_step",
                        "logical_operator": {
                            "kind": "step",
                            "step": { "op": "enclosing_decl" },
                            "final_in_authored_suffix": false
                        },
                        "output_kind": "declaration",
                        "dependencies": [2]
                    },
                    {
                        "physical_node": 4,
                        "logical_node": 4,
                        "operator": "pipeline_step",
                        "logical_operator": {
                            "kind": "step",
                            "step": { "op": "file_of" },
                            "final_in_authored_suffix": true
                        },
                        "output_kind": "file",
                        "dependencies": [3]
                    },
                    {
                        "physical_node": 5,
                        "logical_node": 5,
                        "operator": "limit",
                        "logical_operator": { "kind": "limit", "count": 20 },
                        "output_kind": "file",
                        "dependencies": [4]
                    }
                ]
            })
        );
    }

    #[test]
    fn public_explain_reports_each_pipeline_steps_semantic_facets() {
        let query = query(branch(
            seed("run"),
            vec![
                QueryStep::ProcedureOf,
                QueryStep::CfgEntry,
                QueryStep::CfgSuccessorEdges,
            ],
        ));
        let physical =
            PhysicalQueryPlan::select(LogicalQueryPlan::lower(&query).expect("query should lower"));
        let public = physical.public_explain(&query, 1);
        let requests = public
            .physical_plan
            .nodes
            .iter()
            .filter_map(|node| node.semantic_request)
            .collect::<Vec<_>>();

        assert_eq!(
            requests,
            vec![
                CodeQuerySemanticRequest {
                    procedures: true,
                    dispatch: false,
                    program_points: false,
                    control_edges: false,
                    switch_facts: false,
                    typestate: false,
                    value_flow: false,
                    taint: false,
                },
                CodeQuerySemanticRequest {
                    procedures: true,
                    dispatch: false,
                    program_points: true,
                    control_edges: false,
                    switch_facts: false,
                    typestate: false,
                    value_flow: false,
                    taint: false,
                },
                CodeQuerySemanticRequest {
                    procedures: true,
                    dispatch: false,
                    program_points: true,
                    control_edges: true,
                    switch_facts: false,
                    typestate: false,
                    value_flow: false,
                    taint: false,
                },
            ]
        );
    }

    #[test]
    fn public_explain_reports_typestate_without_resolving_a_registration() {
        let query = query(branch(
            seed("lifecycle"),
            vec![
                QueryStep::ProcedureOf,
                QueryStep::Typestate(brokk_bifrost_rql::TypestateTraversal {
                    protocol_ref: "test:lifecycle".parse().unwrap(),
                }),
                QueryStep::Witness(brokk_bifrost_rql::WitnessTraversal::default()),
            ],
        ));
        let physical =
            PhysicalQueryPlan::select(LogicalQueryPlan::lower(&query).expect("query should lower"));
        let public = physical.public_explain(&query, 1);
        let requests = public
            .physical_plan
            .nodes
            .iter()
            .filter_map(|node| node.semantic_request)
            .collect::<Vec<_>>();

        assert_eq!(
            requests,
            vec![
                CodeQuerySemanticRequest {
                    procedures: true,
                    dispatch: false,
                    program_points: false,
                    control_edges: false,
                    switch_facts: false,
                    typestate: false,
                    value_flow: false,
                    taint: false,
                },
                CodeQuerySemanticRequest {
                    procedures: true,
                    dispatch: false,
                    program_points: false,
                    control_edges: false,
                    switch_facts: false,
                    typestate: true,
                    value_flow: false,
                    taint: false,
                },
            ]
        );
    }

    #[test]
    fn public_explain_reports_value_flow_without_resolving_or_rerunning_for_witnesses() {
        let query = query(branch(
            seed("run"),
            vec![
                QueryStep::ProcedureOf,
                QueryStep::ValueFlow(brokk_bifrost_rql::ValueFlowTraversal {
                    plan_ref: "test:request-to-sink".parse().unwrap(),
                }),
                QueryStep::Witness(brokk_bifrost_rql::WitnessTraversal::default()),
            ],
        ));
        let physical =
            PhysicalQueryPlan::select(LogicalQueryPlan::lower(&query).expect("query should lower"));
        let public = physical.public_explain(&query, 1);
        let requests = public
            .physical_plan
            .nodes
            .iter()
            .filter_map(|node| node.semantic_request)
            .collect::<Vec<_>>();

        assert_eq!(
            requests,
            vec![
                CodeQuerySemanticRequest {
                    procedures: true,
                    dispatch: false,
                    program_points: false,
                    control_edges: false,
                    switch_facts: false,
                    typestate: false,
                    value_flow: false,
                    taint: false,
                },
                CodeQuerySemanticRequest {
                    procedures: true,
                    dispatch: false,
                    program_points: false,
                    control_edges: false,
                    switch_facts: false,
                    typestate: false,
                    value_flow: true,
                    taint: false,
                },
            ]
        );
    }
}
