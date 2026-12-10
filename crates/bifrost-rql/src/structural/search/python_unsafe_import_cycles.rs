//! Query-scoped Python unsafe-import-cycle checks over persisted file edges.

use super::super::provider::{StructuralPreparedSyntax, StructuralSyntaxLimitedOutcome};
use super::python_import_cycles::{
    PythonImportCycleCache, PythonImportCycleContext, PythonReverseImportReachability,
};
use super::python_imports::PythonImportSiteCache;
use super::python_rule_facts::{PythonRuleFactValue, SourceLines, make_row};
use super::results::{CodeQueryPythonImportLeaf, CodeQueryPythonImportSite, CodeQueryRange};
use super::*;
use brokk_bifrost_analysis::analyzer::structural::lexical_environment::BindingRow;
use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
use brokk_bifrost_core::analyzer::structural::resolution::EnvironmentAxis;

const RELATION: &str = "unsafe_cyclic_import";
#[derive(Clone, Copy)]
enum UnsafeCycleGap {
    MemberShape,
    ImporterEnvironment,
    ImporterFactsUnavailable,
    ImportSiteUnavailable,
    ImportTargetAbsent,
    ImportTargetAmbiguous,
    ImportTargetUnavailable,
    ImportTargetNotPython,
    ImportSitePartial,
    ConditionalExecution,
    ModuleIdentityLimited,
    ReverseReachability,
    CyclePathAbsent,
    TargetFactsUnavailable,
    TargetEnvironment,
    TargetDynamicAttributes,
    CycleRoute,
    DefinitionOrder,
}

impl UnsafeCycleGap {
    #[cfg(test)]
    const ALL: &'static [Self] = &[
        Self::MemberShape,
        Self::ImporterEnvironment,
        Self::ImporterFactsUnavailable,
        Self::ImportSiteUnavailable,
        Self::ImportTargetAbsent,
        Self::ImportTargetAmbiguous,
        Self::ImportTargetUnavailable,
        Self::ImportTargetNotPython,
        Self::ImportSitePartial,
        Self::ConditionalExecution,
        Self::ModuleIdentityLimited,
        Self::ReverseReachability,
        Self::CyclePathAbsent,
        Self::TargetFactsUnavailable,
        Self::TargetEnvironment,
        Self::TargetDynamicAttributes,
        Self::CycleRoute,
        Self::DefinitionOrder,
    ];

    /// Every label caused by a provider read failure is Operational(Provider).
    fn incompleteness(self) -> Incompleteness {
        match self {
            Self::TargetFactsUnavailable
            | Self::ImporterFactsUnavailable
            | Self::ImportTargetUnavailable => {
                Incompleteness::Operational(DerivationExecutionCause::Provider)
            }
            _ => Incompleteness::Content,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::MemberShape => "python_unsafe_cyclic_import_member_shape_incomplete",
            Self::ImporterEnvironment => {
                "python_unsafe_cyclic_import_importer_environment_incomplete"
            }
            Self::ImporterFactsUnavailable => {
                "python_unsafe_cyclic_import_importer_facts_unavailable_incomplete"
            }
            Self::ImportSiteUnavailable => {
                "python_unsafe_cyclic_import_import_site_unavailable_incomplete"
            }
            Self::ImportTargetAbsent => {
                "python_unsafe_cyclic_import_import_target_absent_incomplete"
            }
            Self::ImportTargetAmbiguous => {
                "python_unsafe_cyclic_import_import_target_ambiguous_incomplete"
            }
            Self::ImportTargetUnavailable => {
                "python_unsafe_cyclic_import_import_target_unavailable_incomplete"
            }
            Self::ImportTargetNotPython => {
                "python_unsafe_cyclic_import_import_target_not_python_incomplete"
            }
            Self::ImportSitePartial => "python_unsafe_cyclic_import_import_site_partial_incomplete",
            Self::ConditionalExecution => {
                "python_unsafe_cyclic_import_conditional_execution_incomplete"
            }
            Self::ModuleIdentityLimited => {
                "python_unsafe_cyclic_import_module_identity_limited_incomplete"
            }
            Self::ReverseReachability => {
                "python_unsafe_cyclic_import_reverse_reachability_incomplete"
            }
            Self::CyclePathAbsent => "python_unsafe_cyclic_import_cycle_path_absent_incomplete",
            Self::TargetFactsUnavailable => {
                "python_unsafe_cyclic_import_target_facts_unavailable_incomplete"
            }
            Self::TargetEnvironment => "python_unsafe_cyclic_import_target_environment_incomplete",
            Self::TargetDynamicAttributes => {
                "python_unsafe_cyclic_import_target_dynamic_attributes_incomplete"
            }
            Self::CycleRoute => "python_unsafe_cyclic_import_cycle_route_incomplete",
            Self::DefinitionOrder => "python_unsafe_cyclic_import_definition_order_incomplete",
        }
    }
}

type PythonImportSites = Vec<(usize, CodeQueryPythonImportSite)>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModuleExecution {
    Module,
    Guarded,
    Deferred,
    ClassBody,
}

struct UseCandidate {
    target: Result<ProjectFile, UnsafeCycleGap>,
    member: String,
    anchor: std::ops::Range<usize>,
    execution: ModuleExecution,
}

#[derive(Clone, Copy)]
enum DefinitionState {
    Static,
    Unknown,
}

struct ModuleDefinition {
    order: usize,
    state: DefinitionState,
    source_order: u32,
}

#[derive(Default)]
struct RouteEdges {
    direct: HashMap<ProjectFile, Vec<(ProjectFile, usize)>>,
    complete: bool,
}

pub(super) fn unsafe_cyclic_import_expansions(
    cycle_context: &mut PythonImportCycleContext<'_>,
    token: QueryToken<'_>,
    environment_cache: &mut EnvironmentTraversalCache,
    import_site_cache: &mut PythonImportSiteCache,
    cycle_cache: &mut PythonImportCycleCache,
    seed: &SeedMatch,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PythonRuleFactValue> {
    if seed.language != Language::Python {
        return Vec::new();
    }

    let execution = execution_index(cycle_context, cycle_cache, &seed.file, &seed.facts);
    let candidates = match seed.facts.node(seed.fact_match.node).kind {
        NormalizedKind::FieldAccess => member_use_candidates(
            cycle_context,
            &execution,
            environment_cache,
            import_site_cache,
            token,
            seed,
            diagnostics,
        ),
        NormalizedKind::Import => from_import_candidates(
            cycle_context.analyzer,
            &execution,
            environment_cache,
            import_site_cache,
            token,
            seed,
            cycle_context.cancellation,
        ),
        _ => return Vec::new(),
    };

    let mut results = Vec::new();
    for candidate in candidates {
        if candidate.execution == ModuleExecution::Deferred {
            continue;
        }
        let target = match &candidate.target {
            Ok(target) => target,
            Err(gap) => {
                results.push(rule_fact(
                    seed,
                    candidate.anchor,
                    "open",
                    "none",
                    false,
                    Some(*gap),
                ));
                continue;
            }
        };
        if candidate.execution != ModuleExecution::Module {
            results.push(rule_fact(
                seed,
                candidate.anchor,
                "open",
                "none",
                false,
                Some(UnsafeCycleGap::ConditionalExecution),
            ));
            continue;
        }
        if python_import_cycles::module_identity_is_limited(target.rel_path()) {
            python_import_cycles::report_incomplete(
                diagnostics,
                Incompleteness::Content,
                "Python package module identity is path-derived and remains incomplete until #3673 supplies snapshot-consistent source roots.",
            );
            results.push(rule_fact(
                seed,
                candidate.anchor,
                "open",
                "none",
                false,
                Some(UnsafeCycleGap::ModuleIdentityLimited),
            ));
            continue;
        }
        let reachability = python_import_cycles::reverse_import_reachability(
            cycle_context,
            &seed.file,
            cycle_cache,
            diagnostics,
        );
        if !reachability.files.contains(target) {
            results.push(rule_fact(
                seed,
                candidate.anchor,
                "open",
                "none",
                false,
                Some(if reachability.complete {
                    UnsafeCycleGap::CyclePathAbsent
                } else {
                    UnsafeCycleGap::ReverseReachability
                }),
            ));
            continue;
        }
        let route_edges = collect_route_edges(
            cycle_context,
            cycle_cache,
            environment_cache,
            token,
            import_site_cache,
            &reachability,
        );
        let (target_facts, target_sites) = match module_facts_and_imports(
            cycle_context.analyzer,
            environment_cache,
            token,
            cycle_context.cancellation,
            import_site_cache,
            target,
        ) {
            Some(value) => value,
            None => {
                let fact = rule_fact(
                    seed,
                    candidate.anchor,
                    "open",
                    "none",
                    false,
                    Some(UnsafeCycleGap::TargetFactsUnavailable),
                );
                results.push(fact);
                continue;
            }
        };
        let target_environment = environment_cache.environment_for(cycle_context.analyzer, target);
        if !target_environment
            .completeness
            .covers(EnvironmentAxis::Scopes)
            || !target_environment
                .completeness
                .covers(EnvironmentAxis::BindingIntervals)
            || !target_environment
                .completeness
                .covers(EnvironmentAxis::ImportBinders)
        {
            results.push(rule_fact(
                seed,
                candidate.anchor,
                "open",
                "none",
                false,
                Some(UnsafeCycleGap::TargetEnvironment),
            ));
            continue;
        }
        let target_execution = execution_index(cycle_context, cycle_cache, target, &target_facts);
        if module_has_dynamic_attributes(
            &target_facts,
            &target_execution,
            &target_environment,
            &target_sites,
        ) {
            results.push(rule_fact(
                seed,
                candidate.anchor,
                "open",
                "none",
                false,
                Some(UnsafeCycleGap::TargetDynamicAttributes),
            ));
            continue;
        }

        let direct_reaches_a = reverse_route_reachable(&route_edges.direct, &seed.file);
        let candidate_first_edges = route_edges
            .direct
            .get(target)
            .into_iter()
            .flatten()
            .filter(|(target, _)| direct_reaches_a.contains(target))
            .map(|(_, order)| *order)
            .collect::<Vec<_>>();
        if candidate_first_edges.is_empty() {
            results.push(rule_fact(
                seed,
                candidate.anchor,
                "open",
                "none",
                false,
                Some(UnsafeCycleGap::CycleRoute),
            ));
            continue;
        }

        let mut saw_unsafe_path = false;
        let mut order_open = false;
        for import_order in candidate_first_edges {
            match definition_timing(
                &candidate.member,
                import_order,
                &target_environment,
                &target_facts,
                &target_execution,
                &target_sites,
            ) {
                DefinitionTiming::DefinedBefore | DefinitionTiming::NoDefinition => {}
                DefinitionTiming::DefinedAfter => saw_unsafe_path = true,
                DefinitionTiming::Unknown => order_open = true,
            }
        }
        if saw_unsafe_path {
            results.push(rule_fact(
                seed,
                candidate.anchor,
                "issue",
                "proven",
                true,
                None,
            ));
        } else if order_open || !route_edges.complete || !reachability.complete {
            results.push(rule_fact(
                seed,
                candidate.anchor,
                "open",
                "none",
                false,
                Some(if !route_edges.complete || !reachability.complete {
                    UnsafeCycleGap::CycleRoute
                } else {
                    UnsafeCycleGap::DefinitionOrder
                }),
            ));
        } else {
            results.push(rule_fact(
                seed,
                candidate.anchor,
                "no_issue",
                "proven",
                true,
                None,
            ));
        }
    }
    results
}

enum DefinitionTiming {
    DefinedBefore,
    DefinedAfter,
    NoDefinition,
    Unknown,
}

fn member_use_candidates(
    context: &PythonImportCycleContext<'_>,
    execution_index: &ExecutionIndex,
    environment_cache: &mut EnvironmentTraversalCache,
    import_site_cache: &mut PythonImportSiteCache,
    token: QueryToken<'_>,
    seed: &SeedMatch,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<UseCandidate> {
    let analyzer = context.analyzer;
    let cancellation = context.cancellation;
    let facts = &seed.facts;
    let access_id = seed.fact_match.node;
    let execution = module_execution(execution_index, access_id);
    if execution == ModuleExecution::Deferred {
        return Vec::new();
    }
    let (Some(receiver_id), Some(member_id)) = (
        exactly_one_role_node(facts, access_id, Role::Object),
        exactly_one_role_node(facts, access_id, Role::Field),
    ) else {
        return vec![unknown_member_candidate(seed)];
    };
    if facts.node(receiver_id).kind != NormalizedKind::Identifier
        || facts.node(member_id).kind != NormalizedKind::Identifier
    {
        return vec![unknown_member_candidate(seed)];
    }
    let receiver_range = facts.node(receiver_id).range;
    let member_range = facts.node(member_id).range;
    let Some(receiver_name) = facts
        .source()
        .get(receiver_range.start_byte..receiver_range.end_byte)
    else {
        return vec![unknown_member_candidate(seed)];
    };
    let Some(member_name) = facts
        .source()
        .get(member_range.start_byte..member_range.end_byte)
    else {
        return vec![unknown_member_candidate(seed)];
    };
    let environment = environment_cache.environment_for(analyzer, &seed.file);
    if !environment.completeness.covers(EnvironmentAxis::Scopes)
        || !environment
            .completeness
            .covers(EnvironmentAxis::BindingIntervals)
        || !environment
            .completeness
            .covers(EnvironmentAxis::ImportBinders)
    {
        diagnostics.push(python_rule_incomplete_diagnostic(
            "Python module receiver binding rows are incomplete.",
        ));
        return vec![UseCandidate {
            target: Err(UnsafeCycleGap::ImporterEnvironment),
            member: member_name.to_owned(),
            anchor: facts.node(access_id).range.start_byte..facts.node(access_id).range.end_byte,
            execution,
        }];
    }
    let binding = environment
        .bindings_named(receiver_name)
        .iter()
        .map(|&index| &environment.bindings[index])
        .filter(|binding| {
            binding.declaring_scope == 0
                && binding.range.start_byte <= facts.node(access_id).range.start_byte
        })
        .max_by_key(|binding| (binding.range.start_byte, binding.source_order));
    let Some(binding) = binding.filter(|binding| binding.import.is_some()) else {
        return Vec::new();
    };
    let Some((site, leaf)) = leaf_for_binding(
        import_site_cache,
        analyzer,
        environment_cache,
        token,
        seed,
        cancellation,
        binding,
    ) else {
        let gap = unavailable_site_gap(
            import_site_cache,
            analyzer,
            environment_cache,
            token,
            seed,
            cancellation,
        );
        return vec![unknown_member_candidate_with_gap(seed, gap)];
    };
    if !site.complete || leaf.module_scope != Some(true) {
        return vec![UseCandidate {
            target: unique_target(&seed.file, &leaf).and_then(|_| {
                Err(if !site.complete || leaf.module_scope.is_none() {
                    UnsafeCycleGap::ImportSitePartial
                } else {
                    UnsafeCycleGap::ConditionalExecution
                })
            }),
            member: member_name.to_owned(),
            anchor: facts.node(access_id).range.start_byte..facts.node(access_id).range.end_byte,
            execution: ModuleExecution::Guarded,
        }];
    }
    let import_node = import_node_at(facts, leaf.source_order as usize);
    if import_node
        .is_none_or(|node| module_execution(execution_index, node) != ModuleExecution::Module)
    {
        return vec![UseCandidate {
            target: unique_target(&seed.file, &leaf).and(Err(UnsafeCycleGap::ConditionalExecution)),
            member: member_name.to_owned(),
            anchor: facts.node(access_id).range.start_byte..facts.node(access_id).range.end_byte,
            execution: ModuleExecution::Guarded,
        }];
    }
    let Ok(target) = unique_target(&seed.file, &leaf) else {
        return vec![UseCandidate {
            target: unique_target(&seed.file, &leaf),
            member: member_name.to_owned(),
            anchor: facts.node(access_id).range.start_byte..facts.node(access_id).range.end_byte,
            execution,
        }];
    };
    if leaf.source_order >= facts.node(access_id).range.start_byte as u64 {
        return Vec::new();
    }
    vec![UseCandidate {
        target: Ok(target),
        member: member_name.to_owned(),
        anchor: facts.node(access_id).range.start_byte..facts.node(access_id).range.end_byte,
        execution,
    }]
}

fn from_import_candidates(
    analyzer: &dyn IAnalyzer,
    execution_index: &ExecutionIndex,
    environment_cache: &mut EnvironmentTraversalCache,
    import_site_cache: &mut PythonImportSiteCache,
    token: QueryToken<'_>,
    seed: &SeedMatch,
    cancellation: Option<&CancellationToken>,
) -> Vec<UseCandidate> {
    let Some(site) =
        import_site_cache.site_for_match(analyzer, environment_cache, token, seed, cancellation)
    else {
        return vec![UseCandidate {
            target: Err(UnsafeCycleGap::ImportSiteUnavailable),
            member: String::new(),
            anchor: seed.facts.node(seed.fact_match.node).range.start_byte
                ..seed.facts.node(seed.fact_match.node).range.end_byte,
            execution: ModuleExecution::Guarded,
        }];
    };
    let execution = module_execution(execution_index, seed.fact_match.node);
    if execution == ModuleExecution::Deferred {
        return Vec::new();
    }
    if !site.complete && site.sites.is_empty() {
        // A placeholder has no leaves to classify; keep the statement open.
        let gap = unavailable_site_gap(
            import_site_cache,
            analyzer,
            environment_cache,
            token,
            seed,
            cancellation,
        );
        return vec![UseCandidate {
            target: Err(gap),
            member: String::new(),
            anchor: seed.facts.node(seed.fact_match.node).range.start_byte
                ..seed.facts.node(seed.fact_match.node).range.end_byte,
            execution: ModuleExecution::Guarded,
        }];
    }
    let environment = environment_cache.environment_for(analyzer, &seed.file);
    let binding_environment_complete = environment.completeness.covers(EnvironmentAxis::Scopes)
        && environment
            .completeness
            .covers(EnvironmentAxis::BindingIntervals)
        && environment
            .completeness
            .covers(EnvironmentAxis::ImportBinders);
    site.sites
        .iter()
        .filter(|leaf| leaf.form == "from" && !leaf.wildcard)
        .map(|leaf| {
            let local_name = leaf
                .alias
                .as_deref()
                .or(leaf.name.as_deref())
                .unwrap_or_default();
            let binder = binding_environment_complete
                .then(|| {
                    environment
                        .bindings_named(local_name)
                        .iter()
                        .map(|&index| &environment.bindings[index])
                        .find(|binding| {
                            binding.declaring_scope == 0
                                && binding.import.as_ref().is_some_and(|detail| {
                                    detail.imported_name.as_deref() == leaf.name.as_deref()
                                        && detail.alias.as_deref() == leaf.alias.as_deref()
                                })
                                && leaf.binder_range.as_ref().is_some_and(|range| {
                                    same_rendered_range(
                                        range,
                                        &SourceLines::of_facts(&seed.facts).row_range(
                                            binding.range.start_byte..binding.range.end_byte,
                                        ),
                                    )
                                })
                        })
                })
                .flatten();
            let statement = seed.facts.node(seed.fact_match.node).range;
            let anchor = binder.map_or(statement.start_byte..statement.end_byte, |binding| {
                binding.range.start_byte..binding.range.end_byte
            });
            UseCandidate {
                target: unique_target(&seed.file, leaf).and_then(|target| {
                    if !binding_environment_complete {
                        Err(UnsafeCycleGap::ImporterEnvironment)
                    } else if leaf.module_scope == Some(false)
                        || execution == ModuleExecution::ClassBody
                    {
                        Err(UnsafeCycleGap::ConditionalExecution)
                    } else if binder.is_none() {
                        Err(UnsafeCycleGap::ImportSiteUnavailable)
                    } else if !site.complete || leaf.module_scope.is_none() {
                        Err(UnsafeCycleGap::ImportSitePartial)
                    } else {
                        Ok(target)
                    }
                }),
                member: leaf.name.clone().unwrap_or_default(),
                anchor,
                execution: if !binding_environment_complete
                    || binder.is_none()
                    || !site.complete
                    || leaf.module_scope != Some(true)
                {
                    ModuleExecution::Guarded
                } else {
                    execution
                },
            }
        })
        .collect()
}

fn leaf_for_binding(
    cache: &mut PythonImportSiteCache,
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    token: QueryToken<'_>,
    seed: &SeedMatch,
    cancellation: Option<&CancellationToken>,
    binding: &BindingRow,
) -> Option<(CodeQueryPythonImportSite, CodeQueryPythonImportLeaf)> {
    let sites = cache.sites_for_file(
        analyzer,
        token,
        &seed.file,
        &seed.facts,
        environment_cache,
        cancellation,
    )?;
    sites.into_iter().find_map(|(_, site)| {
        site.sites
            .iter()
            .find(|leaf| {
                leaf.binder_range.as_ref().is_some_and(|range| {
                    same_rendered_range(
                        range,
                        &SourceLines::of_facts(&seed.facts)
                            .row_range(binding.range.start_byte..binding.range.end_byte),
                    )
                })
            })
            .cloned()
            .map(|leaf| (site, leaf))
    })
}

/// Cause for an import whose site or leaf is missing: a provider failure
/// when the importer's import facts are unavailable, otherwise a site the
/// available facts do not record.
fn unavailable_site_gap(
    cache: &mut PythonImportSiteCache,
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    token: QueryToken<'_>,
    seed: &SeedMatch,
    cancellation: Option<&CancellationToken>,
) -> UnsafeCycleGap {
    if !cache.import_facts_available(
        analyzer,
        token,
        &seed.file,
        &seed.facts,
        environment_cache,
        cancellation,
    ) {
        UnsafeCycleGap::ImporterFactsUnavailable
    } else {
        UnsafeCycleGap::ImportSiteUnavailable
    }
}

fn unknown_member_candidate(seed: &SeedMatch) -> UseCandidate {
    unknown_member_candidate_with_gap(seed, UnsafeCycleGap::MemberShape)
}

fn unknown_member_candidate_with_gap(seed: &SeedMatch, gap: UnsafeCycleGap) -> UseCandidate {
    let node = seed.facts.node(seed.fact_match.node);
    UseCandidate {
        target: Err(gap),
        member: String::new(),
        anchor: node.range.start_byte..node.range.end_byte,
        execution: ModuleExecution::Guarded,
    }
}

fn unique_target(
    importer: &ProjectFile,
    leaf: &CodeQueryPythonImportLeaf,
) -> Result<ProjectFile, UnsafeCycleGap> {
    match leaf.target_status {
        "no_workspace_target" => return Err(UnsafeCycleGap::ImportTargetAbsent),
        "ambiguous" => return Err(UnsafeCycleGap::ImportTargetAmbiguous),
        "unavailable" => return Err(UnsafeCycleGap::ImportTargetUnavailable),
        "resolved_local" => {}
        _ => return Err(UnsafeCycleGap::ImportTargetUnavailable),
    }
    if leaf.target_paths.len() != 1 {
        return Err(UnsafeCycleGap::ImportTargetUnavailable);
    }
    let target = importer.with_rel_path(leaf.target_paths[0].as_str());
    if target.language() == Language::Python {
        Ok(target)
    } else {
        Err(UnsafeCycleGap::ImportTargetNotPython)
    }
}

fn same_rendered_range(left: &CodeQueryRange, right: &CodeQueryRange) -> bool {
    left.start_line == right.start_line
        && left.start_column == right.start_column
        && left.end_line == right.end_line
        && left.end_column == right.end_column
}

fn exactly_one_role_node(facts: &FileFacts, node: u32, role: Role) -> Option<u32> {
    let mut targets = facts.role_targets(node, role);
    let first = targets.next()?.node?;
    targets.next().is_none().then_some(first)
}

fn simple_call_name<'a>(
    facts: &'a FileFacts,
    decorator_names: &HashMap<u32, u32>,
    node: u32,
) -> Option<&'a str> {
    let callee = match facts.node(node).kind {
        NormalizedKind::Call => exactly_one_role_node(facts, node, Role::Callee),
        NormalizedKind::Decorator => decorator_names.get(&node).copied(),
        _ => None,
    }?;
    let fact = facts.node(callee);
    if fact.kind != NormalizedKind::Identifier || fact.parent != Some(node) {
        return None;
    }
    facts
        .source()
        .get(fact.range.start_byte..fact.range.end_byte)
}

fn import_node_at(facts: &FileFacts, source_order: usize) -> Option<u32> {
    facts
        .nodes()
        .iter()
        .enumerate()
        .find(|(_, node)| {
            node.kind == NormalizedKind::Import && node.range.start_byte == source_order
        })
        .map(|(index, _)| u32::try_from(index).expect("normalized node ids fit in u32"))
}

// The normalized Python facts omit annotation/default and parenthesized callee
// identity, so those boundaries use the structured syntax tree.
pub(super) struct ExecutionIndex {
    values: Vec<ModuleExecution>,
    execution_dependent: bool,
}

struct ExecutionBuilder<'a> {
    analyzer: &'a dyn IAnalyzer,
    file: &'a ProjectFile,
    facts: &'a FileFacts,
    cancellation: Option<&'a CancellationToken>,
    syntax: Option<Option<StructuralPreparedSyntax>>,
    future_annotations: Option<bool>,
    execution_dependent: bool,
}

impl ExecutionBuilder<'_> {
    fn syntax(&mut self) -> Option<&StructuralPreparedSyntax> {
        self.syntax
            .get_or_insert_with(|| {
                let result = self
                    .analyzer
                    .structural_fact_providers()
                    .into_iter()
                    .find(|provider| provider.structural_language() == Language::Python)
                    .map_or(StructuralSyntaxLimitedOutcome::Unavailable, |provider| {
                        provider.structural_syntax_limited(
                            self.file,
                            1024 * 1024,
                            self.cancellation,
                        )
                    });
                match result {
                    StructuralSyntaxLimitedOutcome::Available(syntax) => Some(syntax),
                    StructuralSyntaxLimitedOutcome::Exceeded { .. }
                    | StructuralSyntaxLimitedOutcome::Cancelled => {
                        self.execution_dependent = true;
                        None
                    }
                    // A parse deadline now arrives as an operational stop; both
                    // it and unavailable syntax fail closed without a tree.
                    StructuralSyntaxLimitedOutcome::Stopped(_)
                    | StructuralSyntaxLimitedOutcome::Unavailable => {
                        self.execution_dependent = true;
                        None
                    }
                }
            })
            .as_ref()
    }

    fn lambda_execution(&mut self, node: u32, child: u32) -> Option<ModuleExecution> {
        let range = self.facts.node(node).range;
        let child_range = self.facts.node(child).range;
        let tree = self.syntax()?.prepared().tree();
        let mut current = tree
            .root_node()
            .descendant_for_byte_range(range.start_byte, range.end_byte)?;
        if current.kind() != "lambda"
            || current.start_byte() != range.start_byte
            || current.end_byte() != range.end_byte
            || current.has_error()
        {
            return None;
        }
        let body = current.child_by_field_name("body")?;
        if body.has_error() {
            return None;
        }
        if child_range.end_byte <= body.start_byte() {
            // Parameters execute when the lambda is created, but expression
            // evaluation inside defaults is not modeled completely.
            return Some(ModuleExecution::Guarded);
        }
        if child_range.start_byte < body.start_byte() || child_range.end_byte > body.end_byte() {
            return None;
        }
        while let Some(parent) = current.parent() {
            if parent.kind() != "parenthesized_expression" {
                break;
            }
            current = parent;
        }
        let Some(parent) = current.parent() else {
            return Some(ModuleExecution::Deferred);
        };
        Some(
            if parent.kind() == "call" && parent.child_by_field_name("function") == Some(current) {
                ModuleExecution::Module
            } else {
                ModuleExecution::Deferred
            },
        )
    }

    fn definition_position(&mut self, node: u32) -> Option<ModuleExecution> {
        let range = self.facts.node(node).range;
        let cached_future = self.future_annotations;
        let syntax = self.syntax()?.prepared();
        let source = syntax.source();
        let root = syntax.tree().root_node();
        let mut current = root.descendant_for_byte_range(range.start_byte, range.end_byte)?;
        if current.has_error() {
            return None;
        }
        let mut annotation = false;
        let mut recognized = false;
        while let Some(parent) = current.parent() {
            match parent.kind() {
                "typed_parameter" | "typed_default_parameter"
                    if parent.child_by_field_name("type") == Some(current) =>
                {
                    annotation = true;
                    recognized = true;
                }
                "default_parameter" | "typed_default_parameter"
                    if parent.child_by_field_name("value") == Some(current) =>
                {
                    recognized = true;
                }
                "function_definition" => {
                    if parent.child_by_field_name("return_type") == Some(current) {
                        annotation = true;
                        recognized = true;
                    }
                    break;
                }
                _ => {}
            }
            current = parent;
        }
        if !recognized {
            return None;
        }
        if !annotation {
            return Some(ModuleExecution::Module);
        }
        let future = cached_future.unwrap_or_else(|| {
            let mut cursor = root.walk();
            root.named_children(&mut cursor)
                .filter(|n| n.kind() == "future_import_statement")
                .any(|n| {
                    let mut cursor = n.walk();
                    n.named_children(&mut cursor).any(|child| {
                        let name = if child.kind() == "aliased_import" {
                            child.child_by_field_name("name")
                        } else {
                            Some(child)
                        };
                        name.is_some_and(|name| {
                            name.kind() == "dotted_name"
                                && source.get(name.byte_range()) == Some("annotations")
                        })
                    })
                })
        });
        self.future_annotations = Some(future);
        Some(if future {
            ModuleExecution::Deferred
        } else {
            ModuleExecution::Guarded
        })
    }

    fn classify(&mut self, node: u32, called: &HashSet<u32>) -> ModuleExecution {
        let mut child = node;
        let mut current = self.facts.node(node).parent;
        let mut guarded = false;
        let mut class_body = false;
        while let Some(parent) = current {
            match self.facts.node(parent).kind {
                NormalizedKind::Function | NormalizedKind::Method | NormalizedKind::Constructor => {
                    if self.facts.node(child).kind == NormalizedKind::Block {
                        return if called.contains(&parent) {
                            ModuleExecution::Guarded
                        } else {
                            ModuleExecution::Deferred
                        };
                    }
                    match self.definition_position(node) {
                        Some(ModuleExecution::Deferred) => return ModuleExecution::Deferred,
                        _ => guarded = true,
                    }
                }
                NormalizedKind::Lambda => match self.lambda_execution(parent, child) {
                    Some(ModuleExecution::Module) => guarded = true,
                    Some(ModuleExecution::Deferred) => return ModuleExecution::Deferred,
                    Some(_) => guarded = true,
                    None => return ModuleExecution::Guarded,
                },
                NormalizedKind::Class => class_body = true,
                NormalizedKind::If
                | NormalizedKind::Loop
                | NormalizedKind::ForLoop
                | NormalizedKind::WhileLoop
                | NormalizedKind::Catch
                | NormalizedKind::ResourceRelease
                | NormalizedKind::Block => guarded = true,
                _ => {}
            }
            child = parent;
            current = self.facts.node(parent).parent;
        }
        if class_body {
            ModuleExecution::ClassBody
        } else if guarded {
            ModuleExecution::Guarded
        } else {
            let range = self.facts.node(node).range;
            let definitely_evaluated = self
                .syntax()
                .and_then(|syntax| {
                    syntax
                        .prepared()
                        .tree()
                        .root_node()
                        .descendant_for_byte_range(range.start_byte, range.end_byte)
                })
                .is_some_and(brokk_bifrost_python::python_definitely_evaluated);
            if definitely_evaluated {
                ModuleExecution::Module
            } else {
                ModuleExecution::Guarded
            }
        }
    }
}

fn execution_index(
    context: &mut PythonImportCycleContext<'_>,
    cache: &mut PythonImportCycleCache,
    file: &ProjectFile,
    facts: &FileFacts,
) -> Arc<ExecutionIndex> {
    let attribution = memo_attribution(context.analyzer);
    let cached = cache
        .execution
        .read_mut(&attribution, |files| files.get(file).cloned());
    if let Some(index) = cached {
        if index.execution_dependent {
            // dual-write: reuse
            context.analyzer.mark_execution_dependent();
            context.reuse.join_in(EXECUTION_DEPENDENT);
        }
        return index;
    }
    let mut builder = ExecutionBuilder {
        analyzer: context.analyzer,
        file,
        facts,
        cancellation: context.cancellation,
        syntax: None,
        future_annotations: None,
        execution_dependent: false,
    };
    let decorator_names: HashMap<u32, u32> = facts
        .nodes()
        .iter()
        .enumerate()
        .filter_map(|(i, fact)| {
            let parent = fact.parent?;
            (fact.kind == NormalizedKind::Identifier
                && facts.node(parent).kind == NormalizedKind::Decorator)
                .then(|| {
                    (
                        parent,
                        u32::try_from(i).expect("normalized node ids fit in u32"),
                    )
                })
        })
        .collect();
    // Same-file simple-name matching deliberately over-approximates calls:
    // shadowing is not resolved, so it can only add open rows.
    let mut called_names = HashSet::default();
    for (ordinal, fact) in facts.nodes().iter().enumerate() {
        if !matches!(fact.kind, NormalizedKind::Call | NormalizedKind::Decorator) {
            continue;
        }
        let node = u32::try_from(ordinal).expect("normalized node ids fit in u32");
        if builder.classify(node, &HashSet::default()) == ModuleExecution::Deferred {
            continue;
        }
        if let Some(name) = simple_call_name(facts, &decorator_names, node) {
            called_names.insert(name);
        }
    }
    let mut called = HashSet::default();
    let mut functions_by_name: HashMap<&str, Vec<u32>> = HashMap::default();
    for (ordinal, fact) in facts.nodes().iter().enumerate() {
        if !matches!(
            fact.kind,
            NormalizedKind::Function | NormalizedKind::Method | NormalizedKind::Constructor
        ) {
            continue;
        }
        let node = u32::try_from(ordinal).expect("normalized node ids fit in u32");
        let Some(name) = fact
            .name
            .and_then(|span| facts.source().get(span.start_byte..span.end_byte))
        else {
            continue;
        };
        functions_by_name.entry(name).or_default().push(node);
        if called_names.contains(name)
            && builder.classify(node, &HashSet::default()) != ModuleExecution::Deferred
        {
            called.insert(node);
        }
    }

    if !called.is_empty() {
        let mut worklist: Vec<u32> = called.iter().copied().collect();
        while let Some(function) = worklist.pop() {
            let body =
                ((function as usize + 1)..facts.node(function).subtree_end as usize).find(|&id| {
                    let fact = facts.node(id as u32);
                    fact.parent == Some(function) && fact.kind == NormalizedKind::Block
                });
            let Some(body) = body else {
                continue;
            };
            let mut cursor = body + 1;
            while cursor < facts.node(body as u32).subtree_end as usize {
                let node = u32::try_from(cursor).expect("normalized node ids fit in u32");
                let fact = facts.node(node);
                if fact.kind == NormalizedKind::Block
                    && fact.parent.is_some_and(|parent| {
                        parent != function
                            && matches!(
                                facts.node(parent).kind,
                                NormalizedKind::Function
                                    | NormalizedKind::Method
                                    | NormalizedKind::Constructor
                            )
                    })
                {
                    cursor = fact.subtree_end as usize;
                    continue;
                }
                let is_function = matches!(
                    fact.kind,
                    NormalizedKind::Function | NormalizedKind::Method | NormalizedKind::Constructor
                );
                let is_call = matches!(fact.kind, NormalizedKind::Call | NormalizedKind::Decorator);
                let in_lambda = fact
                    .parent
                    .is_some_and(|parent| facts.node(parent).kind == NormalizedKind::Lambda);
                if (is_function || is_call || in_lambda)
                    && builder.classify(node, &called) == ModuleExecution::Deferred
                {
                    cursor = fact.subtree_end as usize;
                    continue;
                }
                if is_function
                    && fact
                        .name
                        .and_then(|span| facts.source().get(span.start_byte..span.end_byte))
                        .is_some_and(|name| called_names.contains(name))
                    && called.insert(node)
                {
                    worklist.push(node);
                }
                if let Some(name) = simple_call_name(facts, &decorator_names, node) {
                    called_names.insert(name);
                    if let Some(candidates) = functions_by_name.get(name) {
                        for &candidate in candidates {
                            if !called.contains(&candidate)
                                && builder.classify(candidate, &called) != ModuleExecution::Deferred
                                && called.insert(candidate)
                            {
                                worklist.push(candidate);
                            }
                        }
                    }
                }
                cursor += 1;
            }
        }
    }
    let values = facts
        .nodes()
        .iter()
        .enumerate()
        .map(|(i, fact)| {
            if matches!(
                fact.kind,
                NormalizedKind::FieldAccess
                    | NormalizedKind::Import
                    | NormalizedKind::Call
                    | NormalizedKind::Function
                    | NormalizedKind::Class
                    | NormalizedKind::Assignment
                    | NormalizedKind::Decorator
            ) {
                builder.classify(
                    u32::try_from(i).expect("normalized node ids fit in u32"),
                    &called,
                )
            } else {
                ModuleExecution::Guarded
            }
        })
        .collect();
    let index = Arc::new(ExecutionIndex {
        values,
        execution_dependent: builder.execution_dependent,
    });
    if index.execution_dependent {
        // dual-write: reuse
        context.analyzer.mark_execution_dependent();
        context.reuse.join_in(EXECUTION_DEPENDENT);
    }
    cache.execution.read_mut(&attribution, |files| {
        files.insert(file.clone(), Arc::clone(&index));
    });
    index
}

fn module_execution(index: &ExecutionIndex, node: u32) -> ModuleExecution {
    index.values[node as usize]
}

fn module_facts_and_imports(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    token: QueryToken<'_>,
    cancellation: Option<&CancellationToken>,
    cache: &mut PythonImportSiteCache,
    file: &ProjectFile,
) -> Option<(Arc<FileFacts>, PythonImportSites)> {
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Python)?
        .structural_facts(file)?;
    let sites = cache.sites_for_file(
        analyzer,
        token,
        file,
        &facts,
        environment_cache,
        cancellation,
    )?;
    Some((facts, sites))
}

fn collect_route_edges(
    context: &mut PythonImportCycleContext<'_>,
    cache: &mut PythonImportCycleCache,
    environment_cache: &mut EnvironmentTraversalCache,
    token: QueryToken<'_>,
    import_site_cache: &mut PythonImportSiteCache,
    reachability: &PythonReverseImportReachability,
) -> RouteEdges {
    let mut result = RouteEdges {
        complete: reachability.complete,
        ..RouteEdges::default()
    };
    for (source, targets) in &reachability.outgoing {
        let Some((facts, sites)) = module_facts_and_imports(
            context.analyzer,
            environment_cache,
            token,
            context.cancellation,
            import_site_cache,
            source,
        ) else {
            result.complete = false;
            continue;
        };
        let execution_index = execution_index(context, cache, source, &facts);
        for target in targets {
            let expected_path = crate::path_utils::rel_path_string(target);
            let matching = sites
                .iter()
                .flat_map(|(start, site)| site.sites.iter().map(move |leaf| (*start, site, leaf)))
                .filter(|(_, _, leaf)| {
                    leaf.target_status == "resolved_local"
                        && leaf.target_paths.len() == 1
                        && leaf.target_paths.first() == Some(&expected_path)
                })
                .collect::<Vec<_>>();
            if matching.is_empty() {
                result.complete = false;
                continue;
            }
            for (site_start, site, leaf) in matching {
                let Some(node) = import_node_at(&facts, site_start) else {
                    result.complete = false;
                    continue;
                };
                let order = leaf.source_order as usize;
                match module_execution(&execution_index, node) {
                    ModuleExecution::Module if site.complete && leaf.module_scope == Some(true) => {
                        result
                            .direct
                            .entry(source.clone())
                            .or_default()
                            .push((target.clone(), order));
                    }
                    ModuleExecution::Deferred => result.complete = false,
                    ModuleExecution::Guarded | ModuleExecution::ClassBody => {
                        result.complete = false;
                    }
                    ModuleExecution::Module => {
                        result.complete = false;
                    }
                }
            }
        }
        if sites.iter().any(|(_, site)| !site.complete) {
            result.complete = false;
        }
    }
    result
}

fn reverse_route_reachable(
    outgoing: &HashMap<ProjectFile, Vec<(ProjectFile, usize)>>,
    target: &ProjectFile,
) -> HashSet<ProjectFile> {
    let mut incoming: HashMap<ProjectFile, Vec<ProjectFile>> = HashMap::default();
    for (source, edges) in outgoing {
        for (edge_target, _) in edges {
            incoming
                .entry(edge_target.clone())
                .or_default()
                .push(source.clone());
        }
    }
    let mut reached = HashSet::default();
    let mut frontier = vec![target.clone()];
    reached.insert(target.clone());
    while let Some(current) = frontier.pop() {
        if let Some(importers) = incoming.get(&current) {
            for importer in importers {
                if reached.insert(importer.clone()) {
                    frontier.push(importer.clone());
                }
            }
        }
    }
    reached
}

fn definition_timing(
    name: &str,
    import_order: usize,
    environment: &brokk_bifrost_analysis::analyzer::structural::lexical_environment::EnvironmentFileResult,
    facts: &FileFacts,
    execution_index: &ExecutionIndex,
    sites: &[(usize, CodeQueryPythonImportSite)],
) -> DefinitionTiming {
    let mut definitions = environment
        .bindings_named(name)
        .iter()
        .map(|&index| &environment.bindings[index])
        .filter(|binding| binding.declaring_scope == 0)
        .map(|binding| classify_definition(binding, facts, execution_index, sites))
        .collect::<Vec<_>>();
    if definitions.is_empty() {
        return DefinitionTiming::NoDefinition;
    }
    definitions.sort_by_key(|definition| (definition.order, definition.source_order));
    let prior = definitions
        .iter()
        .rfind(|definition| definition.order < import_order);
    if let Some(prior) = prior {
        return match prior.state {
            DefinitionState::Static => DefinitionTiming::DefinedBefore,
            DefinitionState::Unknown => DefinitionTiming::Unknown,
        };
    }
    match definitions.first().expect("nonempty definitions").state {
        DefinitionState::Static => DefinitionTiming::DefinedAfter,
        DefinitionState::Unknown => DefinitionTiming::Unknown,
    }
}

fn classify_definition(
    binding: &BindingRow,
    facts: &FileFacts,
    execution_index: &ExecutionIndex,
    sites: &[(usize, CodeQueryPythonImportSite)],
) -> ModuleDefinition {
    if binding.import.is_some() {
        let matched = sites.iter().find_map(|(start, site)| {
            site.sites
                .iter()
                .find(|leaf| {
                    leaf.binder_range.as_ref().is_some_and(|range| {
                        same_rendered_range(
                            range,
                            &SourceLines::of_facts(facts)
                                .row_range(binding.range.start_byte..binding.range.end_byte),
                        )
                    })
                })
                .map(|leaf| (*start, site, leaf))
        });
        let Some((start, site, leaf)) = matched else {
            return unknown_definition(binding);
        };
        let direct = import_node_at(facts, start).is_some_and(|node| {
            module_execution(execution_index, node) == ModuleExecution::Module
                && leaf.module_scope == Some(true)
                && site.complete
                && leaf.target_status == "resolved_local"
        });
        return ModuleDefinition {
            order: start,
            state: if direct {
                DefinitionState::Static
            } else {
                DefinitionState::Unknown
            },
            source_order: binding.source_order,
        };
    }
    let Some(binding_node) = binding.node else {
        return unknown_definition(binding);
    };
    let mut current = Some(binding_node);
    let mut statement = None;
    while let Some(node) = current {
        let fact = facts.node(node);
        if matches!(
            fact.kind,
            NormalizedKind::Assignment | NormalizedKind::Function | NormalizedKind::Class
        ) {
            statement = Some(node);
            break;
        }
        current = fact.parent;
    }
    let Some(statement) = statement else {
        return unknown_definition(binding);
    };
    let fact = facts.node(statement);
    let direct = match fact.kind {
        NormalizedKind::Assignment => {
            let simple_target = facts
                .role_targets(statement, Role::Left)
                .any(|target| target.node == Some(binding_node));
            let value_exists = facts.role_targets(statement, Role::Right).next().is_some();
            simple_target && value_exists
        }
        NormalizedKind::Function | NormalizedKind::Class => fact.name.is_some_and(|span| {
            span.start_byte == binding.range.start_byte && span.end_byte == binding.range.end_byte
        }),
        _ => false,
    } && module_execution(execution_index, statement) == ModuleExecution::Module;
    ModuleDefinition {
        order: fact.range.start_byte,
        state: if direct {
            DefinitionState::Static
        } else {
            DefinitionState::Unknown
        },
        source_order: binding.source_order,
    }
}

fn unknown_definition(binding: &BindingRow) -> ModuleDefinition {
    ModuleDefinition {
        order: binding.range.start_byte,
        state: DefinitionState::Unknown,
        source_order: binding.source_order,
    }
}

fn module_has_dynamic_attributes(
    facts: &FileFacts,
    execution_index: &ExecutionIndex,
    environment: &brokk_bifrost_analysis::analyzer::structural::lexical_environment::EnvironmentFileResult,
    sites: &[(usize, CodeQueryPythonImportSite)],
) -> bool {
    if sites.iter().any(|(start, site)| {
        site.sites.iter().any(|leaf| {
            leaf.wildcard
                && import_node_at(facts, *start).is_some_and(|node| {
                    !matches!(
                        module_execution(execution_index, node),
                        ModuleExecution::Deferred | ModuleExecution::ClassBody
                    )
                })
        })
    }) {
        return true;
    }
    if facts.nodes().iter().enumerate().any(|(index, node)| {
        if node.kind != NormalizedKind::Function {
            return false;
        }
        let function = u32::try_from(index).expect("normalized node ids fit in u32");
        module_execution(execution_index, function) == ModuleExecution::Module
            && node.name.is_some_and(|name| {
                facts
                    .source()
                    .get(name.start_byte..name.end_byte)
                    .is_some_and(|spelling| spelling == "__getattr__")
            })
    }) {
        return true;
    }
    if environment
        .bindings_named("__getattr__")
        .iter()
        .any(|&index| environment.bindings[index].declaring_scope == 0)
    {
        return true;
    }
    facts.nodes().iter().enumerate().any(|(index, node)| {
        if node.kind != NormalizedKind::Call {
            return false;
        }
        let call = u32::try_from(index).expect("normalized node ids fit in u32");
        if module_execution(execution_index, call) == ModuleExecution::Deferred
            || facts.role_targets(call, Role::Receiver).next().is_some()
        {
            return false;
        }
        facts
            .role_targets(call, Role::Callee)
            .filter_map(|target| target.node)
            .any(|callee| {
                if facts.node(callee).kind != NormalizedKind::Identifier {
                    return false;
                }
                facts.node(callee).name.is_some_and(|name| {
                    facts
                        .source()
                        .get(name.start_byte..name.end_byte)
                        .is_some_and(|spelling| {
                            matches!(spelling, "setattr" | "exec" | "globals" | "locals")
                        })
                })
            })
    })
}

fn rule_fact(
    seed: &SeedMatch,
    anchor: std::ops::Range<usize>,
    outcome: &'static str,
    proof: &'static str,
    complete: bool,
    detail: Option<UnsafeCycleGap>,
) -> PythonRuleFactValue {
    let range = SourceLines::of_facts(&seed.facts).row_range(anchor.clone());
    make_row(
        detail.map_or(Incompleteness::Content, UnsafeCycleGap::incompleteness),
        RELATION,
        &seed.file,
        anchor,
        range,
        None,
        outcome,
        proof,
        complete,
        detail.map(|gap| gap.label().to_owned()),
    )
}

fn python_rule_incomplete_diagnostic(message: &str) -> CodeQueryDiagnostic {
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: Language::Python.config_label(),
        message: brokk_bifrost_core::bounded_prose!("{message}"),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

#[cfg(test)]
mod gap_tests {
    use super::UnsafeCycleGap;
    use std::collections::HashSet;

    #[test]
    fn python_unsafe_cyclic_import_gap_labels_are_distinct_and_documented() {
        let docs = include_str!("../../../../../docs/src/content/docs/reference/code-query.md");
        let mut labels = HashSet::new();
        for gap in UnsafeCycleGap::ALL {
            assert!(
                labels.insert(gap.label()),
                "duplicate label: {}",
                gap.label()
            );
            assert!(
                docs.contains(gap.label()),
                "undocumented label: {}",
                gap.label()
            );
        }
    }
}
