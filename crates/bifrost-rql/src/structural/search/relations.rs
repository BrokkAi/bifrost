use super::super::matcher::{
    CallableSignatureFacts, CallableSignatureOracle, DeclarationOwnerOracle,
};
use super::dispatch::DispatchProof;
use super::*;
use crate::analyzer::DeclarationKind;
use crate::analyzer::lexical_definitions::formal_parameter_slots;
use crate::analyzer::semantic::LengthDelimitedDigest;
use crate::analyzer::usages::call_relations::CallRelationDiagnosticPayload;
use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use tree_sitter::Node;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Force the pre-reuse second lookup for every site. Tests use it to show a
    /// fixture answers identically with and without the dispatch carrier, and
    /// that the carrier is what removes the resolver batch.
    static CALLEE_BINDING_REUSE_DISABLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[allow(dead_code)] // Used by crate unit tests; the feature also enables it elsewhere.
pub(crate) fn with_callee_binding_reuse_disabled_for_test<T>(
    disabled: bool,
    run: impl FnOnce() -> T,
) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            CALLEE_BINDING_REUSE_DISABLED.with(|cell| cell.set(self.0));
        }
    }
    let previous = CALLEE_BINDING_REUSE_DISABLED.with(|cell| cell.replace(disabled));
    let _restore = Restore(previous);
    run()
}

#[cfg(any(test, feature = "test-support"))]
fn callee_binding_reuse_disabled_for_test() -> bool {
    CALLEE_BINDING_REUSE_DISABLED.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// One-shot hook run after a source dispatch answer is projected, before
    /// the consumer decides whether to reuse its callee-token answer. Tests use
    /// it to cancel the request in exactly that window.
    static AFTER_SOURCE_DISPATCH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[allow(dead_code)] // Used by crate unit tests; the feature also enables it elsewhere.
pub(crate) fn with_after_source_dispatch_hook_for_test<T>(
    hook: impl FnOnce() + 'static,
    run: impl FnOnce() -> T,
) -> T {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            AFTER_SOURCE_DISPATCH.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
    AFTER_SOURCE_DISPATCH.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
    let _restore = Restore;
    run()
}

#[cfg(any(test, feature = "test-support"))]
fn run_after_source_dispatch_hook_for_test() {
    AFTER_SOURCE_DISPATCH.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(not(any(test, feature = "test-support")))]
fn run_after_source_dispatch_hook_for_test() {}

#[cfg(not(any(test, feature = "test-support")))]
const fn callee_binding_reuse_disabled_for_test() -> bool {
    false
}

pub(super) fn direct_member_expansions(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    mut children: Vec<CodeUnit>,
    indexed: &mut IndexedDeclarations,
    budget: &mut CodeQueryExecutionBudget,
    max_pipeline_rows: usize,
    omissions: &mut BTreeMap<(Language, &'static str), usize>,
) -> (Vec<PipelineExpansion>, bool) {
    children.sort();
    children.dedup();
    let mut expansions = Vec::new();
    let mut exhausted = false;
    for unit in children {
        if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            budget.pipeline_rows,
            max_pipeline_rows,
        )
        .try_allow(1)
        .is_err()
        {
            exhausted = true;
            break;
        }
        budget.pipeline_rows += 1;
        let Some(child) = indexed.get(analyzer, &unit) else {
            record_semantic_omission(
                omissions,
                &unit,
                "a direct member declaration had no exact indexed range",
            );
            exhausted = true;
            continue;
        };
        indexed.record_owner(analyzer, &unit, &declaration.unit);
        expansions.push(budgeted_declaration_expansion(child));
    }
    (expansions, exhausted)
}

/// Legacy call-sites-from retains its existing work and ancestor exclusion.
/// The new operator meters the nearest-callable ownership inventory explicitly.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceCallInventoryMode {
    Legacy,
    Reachability,
}

/// Request-local lexical ownership inventory; the memo captures its fact read receipt.
pub(super) struct SourceCallInventory {
    facts: Arc<FileFacts>,
    owners: HashMap<(usize, usize), Vec<u32>>,
    closures: ClosuresByOwner,
}

/// The closures (lambdas) whose nearest enclosing callable has this range,
/// each with its own range and provenance, in source order.
type ClosuresByOwner = HashMap<(usize, usize), Vec<((usize, usize), super::ClosureProvenance)>>;

/// Roles whose target is a callable passed to the call.
fn is_callback_role(role: Role) -> bool {
    matches!(role, Role::Arg | Role::Kwarg | Role::Block)
}

fn passes_as_argument(facts: &FileFacts, call: u32, closure: u32) -> bool {
    facts
        .roles(call)
        .iter()
        .any(|target| is_callback_role(target.role) && target.node == Some(closure))
}

/// The provenance of a closure fact: its range, and whether it is itself an
/// argument of its nearest enclosing call (that call coming before the nearest
/// enclosing callable). A closure in the call's callee or receiver, such as
/// the immediately invoked `(|| f())()`, or one nested inside an argument
/// expression that evaluates to something else, is not a callback.
pub(super) fn closure_provenance(facts: &FileFacts, closure: u32) -> super::ClosureProvenance {
    let range = facts.node(closure).range;
    let mut callback = false;
    let mut parent = facts.node(closure).parent;
    while let Some(parent_id) = parent {
        let node = facts.node(parent_id);
        if node.kind.satisfies(NormalizedKind::Callable) {
            break;
        }
        if node.kind.satisfies(NormalizedKind::Call) {
            callback = passes_as_argument(facts, parent_id, closure);
            break;
        }
        parent = node.parent;
    }
    super::ClosureProvenance { range, callback }
}

/// The source call refusal for a Rust macro invocation: its token tree can hide
/// further calls that the structural inventory cannot enumerate.
fn push_rust_macro_refusal(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    start_byte: usize,
) {
    // The invocation is a source call, but its token tree can hide
    // further calls that the structural inventory cannot enumerate.
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::CallRelationAnalysisFailed,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: crate::analyzer::common::language_for_file(file).config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "call-sites-from cannot enumerate calls inside Rust macro invocation at byte {start_byte}",
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }));
}

/// Whether a macro invocation is a proven standard-library terminal whose token
/// tree hides no call (#13472, census #22): a proven `std`/`core`/`alloc` macro (never an external-crate or local
/// `macro_rules!` macro) whose single dispatch arm is proven and complete, and
/// whose written operands are all literals, so the token tree cannot hide a
/// call. Anything else keeps the refusal.
fn standard_macro_literal_leaf(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    syntax: &mut Option<
        Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>>,
    >,
    range: crate::analyzer::Range,
    shape: &brokk_bifrost_analysis::analyzer::usages::call_shape::CallShapeReport,
    answer: &super::dispatch::DispatchSiteAnswer,
) -> bool {
    use super::dispatch::DispatchCompleteness;
    if shape.outcome.coverage
        != brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage::ExactMacroDerived
        || !answer.coverage.is_exhaustive()
        || !answer.unnamed_boundaries.is_empty()
    {
        return false;
    }
    let [arm] = answer.arms.as_slice() else {
        return false;
    };
    let Some(identity) = arm.external_callee_identity.as_ref() else {
        return false;
    };
    if arm.proof != DispatchProof::Proven
        || arm.completeness != DispatchCompleteness::Complete
        || arm.target_unit.is_some()
        || identity.language() != Language::Rust
        || !matches!(
            identity.owner_fqn().split('.').next(),
            Some("std" | "core" | "alloc")
        )
    {
        return false;
    }
    // Reuse the analyzer's file/content-keyed prepared syntax. Each callable
    // borrows the same owner-budgeted tree; this path never reparses the file.
    // Only the selected invocation's operand fragments need classification.
    let syntax = syntax.get_or_insert_with(|| {
        let scope = crate::analyzer::AnalyzerQueryScope::for_advisory_read(analyzer);
        crate::analyzer::languages::language_support_for_hook(
            Language::Rust,
            "request_prepared_syntax",
        )?
        .request_prepared_syntax(analyzer, scope.token(), file)
    });
    let Some(syntax) = syntax else {
        return false;
    };
    let source = syntax.source();
    let tree = syntax.tree();
    let mut invocation = tree
        .root_node()
        .descendant_for_byte_range(range.start_byte, range.end_byte);
    while let Some(candidate) = invocation {
        if candidate.kind() == "macro_invocation"
            && candidate.start_byte() == range.start_byte
            && candidate.end_byte() == range.end_byte
        {
            break;
        }
        invocation = candidate.parent();
    }
    let Some(invocation) = invocation.filter(|node| node.kind() == "macro_invocation") else {
        return false;
    };
    // The syntactic layout must name the very standard member dispatch proved.
    let Some(layout) = invocation.child_by_field_name("macro").and_then(|path| {
        brokk_bifrost_rust::format_args::rust_macro_runtime_layout_for_path(path, source)
    }) else {
        return false;
    };
    layout.owner == identity.owner_fqn()
        && layout.member == identity.member()
        && brokk_bifrost_rust::format_args::rust_standard_macro_has_only_literal_operands(
            invocation, source,
        )
}

/// Enumerate exact structured call facts owned by this callable. Target resolution is
/// per site, using the same dispatcher as `dispatch-targets`; a missing
/// indexed callee never removes the source call from the relation.
#[allow(clippy::too_many_arguments)]
pub(super) fn source_call_site_expansions(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    filter: &CallSiteTraversalFilter,
    cache: &mut CallTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_outputs: usize,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    mode: SourceCallInventoryMode,
    mut producer_unknown: Option<&mut bool>,
) -> (
    Vec<PipelineExpansion>,
    Result<(), Vec<DiagnosticExecutionCause>>,
) {
    let file = declaration.unit.source();
    let reuse = &mut cache.reuse;
    let metered = mode == SourceCallInventoryMode::Reachability;
    let read_facts = || {
        analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| {
                provider.structural_language() == crate::analyzer::common::language_for_file(file)
            })
            .and_then(|provider| provider.structural_facts(file))
    };
    let inventory = if metered {
        cache
            .source_call_inventory
            .read_mut(&memo_attribution(analyzer), |inventories| {
                if let Some(inventory) = inventories.get(file) {
                    return Ok(inventory.clone());
                }
                let facts = read_facts().ok_or(DiagnosticExecutionCause::Provider)?;
                let mut owners: HashMap<(usize, usize), Vec<u32>> = HashMap::default();
                let mut closures = ClosuresByOwner::default();
                // Closures passed as an argument, collected from each call's
                // argument roles once. Facts are in preorder, so a call is
                // visited before the closures in its arguments.
                let mut callbacks = HashSet::default();
                for (id, node) in facts.nodes().iter().enumerate() {
                    let stop = if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        Some(DiagnosticExecutionCause::Cancelled)
                    } else if budget.fact_nodes.saturating_add(budget.examined_references)
                        >= limits.max_fact_nodes
                    {
                        Some(DiagnosticExecutionCause::Budget)
                    } else {
                        None
                    };
                    if let Some(cause) = stop {
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                        return Err(cause);
                    }
                    budget.fact_nodes += 1;
                    let is_closure = node.kind == NormalizedKind::Lambda;
                    if node.kind.satisfies(NormalizedKind::Call) {
                        let call = u32::try_from(id).expect("fact ids fit");
                        for target in facts.roles(call) {
                            if is_callback_role(target.role)
                                && let Some(argument) = target.node
                            {
                                // A synthetic macro operand with no written counterpart
                                // (`println!()`, `assert!(true)`) anchors on the
                                // invocation itself, so it can equal `call`.
                                debug_assert!(argument >= call, "facts are in preorder");
                                callbacks.insert(argument);
                            }
                        }
                    } else if !is_closure {
                        continue;
                    }
                    let mut parent = node.parent;
                    while let Some(parent_id) = parent {
                        if budget.fact_nodes.saturating_add(budget.examined_references)
                            >= limits.max_fact_nodes
                        {
                            analyzer.mark_execution_dependent();
                            reuse.join_in(EXECUTION_DEPENDENT);
                            return Err(DiagnosticExecutionCause::Budget);
                        }
                        budget.fact_nodes += 1;
                        let owner = facts.node(parent_id);
                        if owner.kind.satisfies(NormalizedKind::Callable) {
                            let owner_key = (owner.range.start_byte, owner.range.end_byte);
                            let id = u32::try_from(id).expect("fact ids fit");
                            if is_closure {
                                closures.entry(owner_key).or_default().push((
                                    (node.range.start_byte, node.range.end_byte),
                                    super::ClosureProvenance {
                                        range: node.range,
                                        callback: callbacks.contains(&id),
                                    },
                                ));
                            } else {
                                owners.entry(owner_key).or_default().push(id);
                            }
                            break;
                        }
                        parent = owner.parent;
                    }
                }
                for nested in closures.values_mut() {
                    nested.sort_by_key(|(closure, _)| *closure);
                }
                let inventory = Arc::new(SourceCallInventory {
                    facts,
                    owners,
                    closures,
                });
                inventories.insert(file.clone(), inventory.clone());
                Ok(inventory)
            })
    } else {
        // Preserve master's legacy enumeration, including calls in non-callable
        // declarations. It must neither populate nor bypass the metered memo.
        read_facts()
            .map(|facts| {
                Arc::new(SourceCallInventory {
                    facts,
                    owners: HashMap::default(),
                    closures: HashMap::default(),
                })
            })
            .ok_or(DiagnosticExecutionCause::Provider)
    };
    let inventory = match inventory {
        Ok(inventory) => inventory,
        Err(DiagnosticExecutionCause::Budget) => {
            push_spent_budget_diagnostic(diagnostics, budget, limits, 2);
            return (Vec::new(), Err(vec![DiagnosticExecutionCause::Budget]));
        }
        Err(DiagnosticExecutionCause::Cancelled) => {
            push_cancelled_diagnostic(diagnostics);
            return (Vec::new(), Err(vec![DiagnosticExecutionCause::Cancelled]));
        }
        Err(cause) => {
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Operational(cause),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::CallRelationParseFailed,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: crate::analyzer::common::language_for_file(file).config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "call-sites-from could not read call facts for {}",
                    declaration.unit.fq_name()
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }));
            return (Vec::new(), Err(vec![cause]));
        }
    };
    let Some(semantic) = semantic.as_mut() else {
        return (Vec::new(), Err(vec![DiagnosticExecutionCause::Provider]));
    };
    let mut expansions = Vec::new();
    let mut seen = HashSet::default();
    let mut macro_leaf_sites: HashSet<(usize, usize)> = HashSet::default();
    let mut macro_syntax = None;
    let mut causes = Vec::new();
    let facts = &inventory.facts;
    let legacy_ids = 0..if metered { 0 } else { facts.nodes().len() };
    // A call written in a closure nested in the declaration is a call site of
    // the declaration: the closures owned by it, and transitively by those
    // closures, contribute their own calls with closure provenance. A nested
    // named callable is a separate declaration and stays out.
    let declaration_key = (declaration.range.start_byte, declaration.range.end_byte);
    let mut owner_keys = vec![(declaration_key, None)];
    let mut pending = vec![declaration_key];
    while let Some(parent) = pending.pop() {
        for (closure, provenance) in inventory.closures.get(&parent).into_iter().flatten() {
            owner_keys.push((*closure, Some(*provenance)));
            pending.push(*closure);
        }
    }
    let owned_ids = owner_keys.into_iter().flat_map(|(owner, provenance)| {
        inventory
            .owners
            .get(&owner)
            .into_iter()
            .flatten()
            .map(move |id| (*id, provenance))
    });
    let caller_revision = presentation::indexed_caller_revision(analyzer, file);
    for (node_index, owned_provenance) in legacy_ids
        .map(|id| (u32::try_from(id).expect("fact ids fit"), None))
        .chain(owned_ids)
    {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            push_cancelled_diagnostic(diagnostics);
            if !causes.contains(&DiagnosticExecutionCause::Cancelled) {
                causes.push(DiagnosticExecutionCause::Cancelled);
            }
            break;
        }
        let node = facts.node(node_index);
        let mut closure = owned_provenance;
        if !metered {
            if !node.kind.satisfies(NormalizedKind::Call)
                || node.range.start_byte < declaration.range.start_byte
                || node.range.end_byte > declaration.range.end_byte
            {
                continue;
            }
            // Walk up to the declaration through closures only; the innermost
            // closure is the call's provenance.
            let mut parent = node.parent;
            let mut nested_callable = false;
            while let Some(parent_id) = parent {
                let owner = facts.node(parent_id);
                if (owner.range.start_byte, owner.range.end_byte) == declaration_key {
                    break;
                }
                if owner.kind.satisfies(NormalizedKind::Callable) {
                    if owner.kind != NormalizedKind::Lambda {
                        nested_callable = true;
                        break;
                    }
                    if closure.is_none() {
                        closure = Some(closure_provenance(facts, parent_id));
                    }
                }
                parent = owner.parent;
            }
            if nested_callable {
                continue;
            }
        }
        let go_reachability =
            metered && crate::analyzer::common::language_for_file(file) == Language::Go;
        // Go: a `go` statement has a call fact of its own next to the fact of
        // the call it starts. A sink can select either one, so both stay in the
        // inventory, and the started call's shape and dispatch describe both.
        let started_call = go_reachability
            .then(|| super::call_reachability::go_started_call(facts, node_index))
            .flatten();
        let call_index = started_call.unwrap_or(node_index);
        let is_rust_macro_invocation = node.construct.as_deref() == Some("rust_macro_invocation");
        // The refusal for a macro invocation is decided once its dispatch
        // answer is known: only a proven standard macro with literal-only
        // operands skips it. Every other macro
        // keeps the refusal, exactly as before.
        let Some(shape) =
            crate::analyzer::usages::call_shape::call_shape_for_call(facts, file, call_index, None)
        else {
            if is_rust_macro_invocation {
                push_rust_macro_refusal(diagnostics, file, node.range.start_byte);
            }
            if !causes.contains(&DiagnosticExecutionCause::Provider) {
                causes.push(DiagnosticExecutionCause::Provider);
            }
            continue;
        };
        let dispatch_range = shape.outcome.range;
        let range = if started_call.is_some() {
            node.range
        } else {
            dispatch_range
        };
        if !seen.insert((range.start_byte, range.end_byte)) {
            if is_rust_macro_invocation
                && !macro_leaf_sites.contains(&(node.range.start_byte, node.range.end_byte))
            {
                push_rust_macro_refusal(diagnostics, file, node.range.start_byte);
            }
            continue;
        }
        // Go lowering omits predeclared functions and conversions, so
        // dispatch cannot answer for one. Ask the callee-token resolver first.
        // The spelling only selects which calls to ask about.
        let go_predeclared = (go_reachability
            && shape.outcome.coverage.is_exact()
            && shape.outcome.receiver_range.is_none())
        .then_some(shape.outcome.callee_name.as_deref())
        .flatten()
        .and_then(crate::analyzer::semantic::GoPredeclaredBuiltin::from_name)
        .filter(|_| {
            shape.outcome.callee_range.is_some_and(|callee| {
                cache
                    .bindings
                    .read_mut(&memo_attribution(analyzer), |bindings| {
                        bindings.resolved_call_target(analyzer, file, callee, cancellation)
                    })
                    .is_some_and(|lookup| super::call_reachability::go_binds_predeclared(&lookup))
            })
        });
        let (mut answer, cause) = match go_predeclared {
            Some(function) => (
                super::call_reachability::go_predeclared_dispatch(function),
                Incompleteness::Content,
            ),
            None => semantic.dispatch_at_source_with_cause_and_binding(file, dispatch_range),
        };
        if answer.has_unnamed_external_import_boundary {
            semantic.push_unnamed_external_boundary_diagnostic(file);
        }
        if answer.has_consulted_import_gap {
            semantic.push_consulted_import_gap_diagnostic(file);
        }
        run_after_source_dispatch_hook_for_test();
        let execution_cause = cause.execution_cause();
        let macro_leaf = is_rust_macro_invocation
            && execution_cause.is_none()
            && standard_macro_literal_leaf(
                analyzer,
                file,
                &mut macro_syntax,
                node.range,
                &shape,
                &answer,
            );
        if is_rust_macro_invocation && cancellation.is_some_and(CancellationToken::is_cancelled) {
            push_cancelled_diagnostic(diagnostics);
            if !causes.contains(&DiagnosticExecutionCause::Cancelled) {
                causes.push(DiagnosticExecutionCause::Cancelled);
            }
            break;
        }
        if is_rust_macro_invocation && !macro_leaf {
            push_rust_macro_refusal(diagnostics, file, node.range.start_byte);
        }
        if macro_leaf {
            macro_leaf_sites.insert((node.range.start_byte, node.range.end_byte));
        }
        if let Some(cause) = execution_cause
            && !causes.contains(&cause)
        {
            causes.push(cause);
        }
        if execution_cause == Some(DiagnosticExecutionCause::Cancelled) {
            push_cancelled_diagnostic(diagnostics);
            break;
        }
        // The dispatch's own callee-token answer, when the producer could
        // vouch for it. It is taken here so every path disposes of the carrier
        // exactly once; its receipt was published when the lookup ran.
        let callee_binding = answer.callee_binding.take();
        let conversion_candidate = go_reachability
            && shape.outcome.coverage.is_exact()
            && execution_cause.is_none()
            && (answer.arms.is_empty()
                || (shape.outcome.receiver_range.is_some()
                    && matches!(answer.arms.as_slice(), [arm] if arm.target_unit.as_ref().is_some_and(|unit| {
                        unit.is_class()
                            || analyzer
                                .type_alias_provider()
                                .is_some_and(|provider| provider.is_type_alias(unit))
                    }))));
        let conversion = if conversion_candidate
            && !cancellation.is_some_and(CancellationToken::is_cancelled)
            && let Some(callee) = shape.outcome.callee_range
        {
            cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |bindings| {
                    bindings.resolved_call_target(analyzer, file, callee, cancellation)
                })
                .and_then(|lookup| {
                    super::call_reachability::go_conversion_dispatch(
                        analyzer,
                        &lookup,
                        shape.outcome.receiver_range.is_none(),
                        &answer,
                    )
                })
        } else {
            None
        };
        let (semantic_identity, lookup) = if execution_cause
            == Some(DiagnosticExecutionCause::Budget)
        {
            // Retain any partial dispatch arms without starting additional
            // semantic or binding work after dispatch exhausted its budget.
            drop(callee_binding);
            (None, None)
        } else if let Some(conversion) = conversion {
            answer = conversion;
            (
                None,
                Some(super::call_reachability::CalleeEvidence::GoTypeConversion),
            )
        } else if go_predeclared.is_some() {
            (
                None,
                Some(super::call_reachability::CalleeEvidence::GoPredeclared),
            )
        } else {
            let semantic_identity = semantic.call_site_identity_at_source(file, dispatch_range);
            // static_call_proof consumes the callee-token lookup only for a
            // non-macro site with a Proven arm, so no other site pays for it.
            let lookup = if is_rust_macro_invocation
                || !answer
                    .arms
                    .iter()
                    .any(|arm| arm.proof == DispatchProof::Proven)
            {
                drop(callee_binding);
                None
            } else if cancellation.is_some_and(CancellationToken::is_cancelled) {
                // The request can be cancelled after dispatch answered but
                // before this consumer asks. The cold lookup is handed the
                // token and answers Cancelled, which withholds the proof; the
                // completed dispatch answer must not turn that cancellation
                // into a static proof. Report the same cancellation the
                // dispatch-cancelled branch above reports, so a cancellation
                // that arrives at the last site is not lost.
                drop(callee_binding);
                push_cancelled_diagnostic(diagnostics);
                if !causes.contains(&DiagnosticExecutionCause::Cancelled) {
                    causes.push(DiagnosticExecutionCause::Cancelled);
                }
                None
            } else {
                let reuse_disabled = callee_binding_reuse_disabled_for_test();
                // A completed answer already in this capture (or its shared
                // prefetch) is the old cheap hit. Take it before the carrier:
                // the hit path needs no source check, and a successful carrier
                // reuse would not populate the cache anyway.
                let warm = !reuse_disabled
                    && callee_binding.is_some()
                    && shape.outcome.callee_range.is_some_and(|callee| {
                        cache
                            .bindings
                            .read(&memo_attribution(analyzer), |bindings| {
                                bindings.has_completed_call_target(file, callee)
                            })
                    });
                let reuse = if reuse_disabled || warm {
                    drop(callee_binding);
                    None
                } else {
                    shape.outcome.callee_range.and_then(|callee| {
                        callee_binding.and_then(|binding| {
                            binding.consume_for_static_proof(
                                analyzer,
                                file,
                                callee,
                                answer.call_site_count == 1,
                                is_rust_macro_invocation,
                            )
                        })
                    })
                };
                let cancelled_after_consume =
                    cancellation.is_some_and(CancellationToken::is_cancelled);
                if cancelled_after_consume {
                    // Cancellation can also arrive while the carrier reads the
                    // live source. The cold resolver can return Cancelled in
                    // that window, so withhold the proof and report it rather
                    // than starting the fallback lookup after cancellation.
                    drop(reuse);
                    push_cancelled_diagnostic(diagnostics);
                    if !causes.contains(&DiagnosticExecutionCause::Cancelled) {
                        causes.push(DiagnosticExecutionCause::Cancelled);
                    }
                    None
                } else {
                    match reuse {
                        Some(outcome) => Some(outcome),
                        None => cache
                            .bindings
                            .read_mut(&memo_attribution(analyzer), |bindings| {
                                shape.outcome.callee_range.and_then(|callee| {
                                    bindings.resolved_call_target(
                                        analyzer,
                                        file,
                                        callee,
                                        cancellation,
                                    )
                                })
                            }),
                    }
                }
            };
            let callee = if go_reachability
                && shape.outcome.callee_range.is_none()
                && shape.outcome.coverage.is_exact()
                && super::call_reachability::go_invokes_literal(facts, call_index, &answer)
            {
                Some(super::call_reachability::CalleeEvidence::GoInvokedLiteral)
            } else {
                lookup
                    .map(|lookup| super::call_reachability::CalleeEvidence::Token(Box::new(lookup)))
            };
            (semantic_identity, callee)
        };
        // Cancellation can arrive after dispatch or during the conversion
        // lookup, even at the last site where no further poll is guaranteed.
        let lookup = match lookup {
            _ if (conversion_candidate
                || matches!(
                    lookup,
                    Some(
                        super::call_reachability::CalleeEvidence::GoPredeclared
                            | super::call_reachability::CalleeEvidence::GoInvokedLiteral
                    )
                ))
                && cancellation.is_some_and(CancellationToken::is_cancelled) =>
            {
                push_cancelled_diagnostic(diagnostics);
                if !causes.contains(&DiagnosticExecutionCause::Cancelled) {
                    causes.push(DiagnosticExecutionCause::Cancelled);
                }
                None
            }
            lookup => lookup,
        };
        let mut emit =
            |callee: Option<CodeUnit>, target: CallSiteTargetEvidence, proof: UsageProof| {
                if filter.proof.is_some_and(|selected| selected != proof) {
                    if let Some(unknown) = producer_unknown.as_deref_mut()
                        && (proof == UsageProof::Unproven
                            || target.is_unsettled()
                            || target.boundary_kind.is_some()
                            || target.reason.is_some())
                    {
                        *unknown = true;
                    }
                    return;
                }
                if expansions.len() >= max_outputs {
                    if !causes.contains(&DiagnosticExecutionCause::Budget) {
                        causes.push(DiagnosticExecutionCause::Budget);
                    }
                    return;
                }
                let kind = if callee.as_ref().is_some_and(CodeUnit::is_class)
                    || shape.outcome.call_kind
                        == brokk_bifrost_core::analyzer::structural::callable::CallKind::Constructor
                {
                    CallSyntaxKind::Constructor
                } else if shape.outcome.call_kind
                    == brokk_bifrost_core::analyzer::structural::callable::CallKind::Function
                {
                    CallSyntaxKind::Function
                } else {
                    CallSyntaxKind::Method
                };
                let arguments = shape
                    .arguments
                    .iter()
                    .map(
                        |arg| crate::analyzer::usages::call_relations::CallArgument {
                            range: arg.range,
                            name: arg.name.clone(),
                            position: arg.name.is_none().then_some(arg.argument_index),
                            written_position: arg.position,
                            formal_index: None,
                            formal_name: None,
                            variadic: false,
                            spread: arg.spread,
                        },
                    )
                    .collect();
                let site = CallSite {
                    file: file.clone(),
                    range,
                    callee_range: shape.outcome.callee_range.unwrap_or(range),
                    caller: declaration.unit.clone(),
                    callee: callee.unwrap_or_else(|| CodeUnit::file_scope(file.clone())),
                    kind,
                    proof,
                    receiver: (kind != CallSyntaxKind::Function)
                        .then_some(shape.outcome.receiver_range)
                        .flatten(),
                    arguments,
                };
                let mut value = CallSiteValue::new(
                    site,
                    CallBindingStatus::Unavailable,
                    semantic_identity.clone(),
                    CallSiteIdentityFacts::default(),
                );
                value.6 = Some(target);
                value.7 = closure;
                value.8 = caller_revision;
                value.9 = answer.arms.len() == 1;
                expansions.push(pipeline_expansion(PipelineValue::CallSite(Box::new(value))));
            };
        if answer.arms.is_empty() {
            emit(
                None,
                CallSiteTargetEvidence {
                    static_proof: None,
                    target_id: None,
                    target_fq_name: None,
                    boundary_kind: Some("unresolved"),
                    proof: "unproven",
                    completeness: "partial",
                    coverage: answer.coverage.label(),
                    reason: Some(answer.coverage_reasons.join("; ")),
                },
                UsageProof::Unproven,
            );
        }
        for arm in &answer.arms {
            let proof = if arm.proof == DispatchProof::Proven {
                UsageProof::Proven
            } else {
                UsageProof::Unproven
            };
            emit(
                arm.target_unit.clone(),
                CallSiteTargetEvidence {
                    // A qualifying standard macro is a proven external terminal
                    // like any proven std call: its external body (allocator,
                    // panic hook, formatting runtime) stays an
                    // `ExternalBodyUnavailable` Provider gap per the #12410 rule.
                    static_proof: if macro_leaf {
                        Some(StaticCallProof::ExactExternalProcedure)
                    } else {
                        (!is_rust_macro_invocation)
                            .then(|| {
                                super::call_reachability::static_call_proof(
                                    lookup.as_ref(),
                                    arm,
                                    shape.outcome.receiver_range.is_none(),
                                )
                            })
                            .flatten()
                    },
                    target_id: Some(arm.target_id.clone()),
                    target_fq_name: arm
                        .external_callee_identity
                        .as_ref()
                        .map(|identity| format!("{}.{}", identity.owner_fqn(), identity.member())),
                    boundary_kind: if arm.target_unit.is_some() {
                        None
                    } else {
                        Some(
                            arm.boundary_kind
                                .map_or("unmaterialized", |kind| kind.label()),
                        )
                    },
                    proof: arm.proof.label(),
                    completeness: arm.completeness.label(),
                    coverage: answer.coverage.label(),
                    reason: None,
                },
                proof,
            );
        }
    }
    (
        expansions,
        if causes.is_empty() {
            Ok(())
        } else {
            Err(causes)
        },
    )
}

pub(super) fn reference_expansion(
    value: PipelineValue,
    site: ReferenceSiteValue,
) -> PipelineExpansion {
    super::pipeline_expansion_with_via(
        value,
        Some(PipelineVia::ReferenceSite(Box::new(site))),
        "reference steps produce a semantic value",
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn call_site_expansions(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    declaration: &DeclarationValue,
    step: &QueryStep,
    filter: &CallSiteTraversalFilter,
    cache: &mut CallTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_outputs: usize,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    cache_profile: &mut Option<QueryCacheProfile>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    mut producer_unknown: Option<&mut bool>,
) -> (Vec<PipelineExpansion>, bool) {
    let incoming = matches!(step, QueryStep::CallSitesTo(_));
    if !incoming
        && crate::analyzer::common::language_for_file(declaration.unit.source()) == Language::Rust
    {
        let (expansions, completion) = source_call_site_expansions(
            analyzer,
            declaration,
            filter,
            cache,
            budget,
            limits,
            max_outputs,
            cancellation,
            diagnostics,
            semantic,
            SourceCallInventoryMode::Legacy,
            producer_unknown.as_deref_mut(),
        );
        return (expansions, completion.is_err());
    }
    let result = cached_call_relation(
        analyzer,
        token,
        &declaration.unit,
        incoming,
        cache,
        budget,
        limits,
        cancellation,
        diagnostics,
        cache_profile,
    );
    if let Some(unknown) = producer_unknown.as_deref_mut() {
        *unknown |= !call_relation_result_complete(&result, incoming);
    }
    if filter.proof == Some(UsageProof::Proven) {
        mark_proven_call_ambiguity_incomplete(&result, diagnostics);
        if let Some(unknown) = producer_unknown
            && result
                .sites
                .iter()
                .any(|site| site.proof == UsageProof::Unproven)
        {
            *unknown = true;
        }
    }
    let mut sites = result
        .sites
        .into_iter()
        .filter(|site| filter.proof.is_none_or(|proof| proof == site.proof))
        .collect::<Vec<_>>();
    let truncated = result.truncated || result.cancelled || sites.len() > max_outputs;
    sites.truncate(max_outputs);
    let mut current_caller_file: Option<ProjectFile> = None;
    let mut current_caller_revision = CallerRevision::Missing;
    let expansions = sites
        .into_iter()
        .map(|mut site| {
            // A site's semantic identity keeps no artifact handle, so the
            // previous caller file's artifact can go before the next loads.
            if current_caller_file
                .as_ref()
                .is_some_and(|previous| previous != &site.file)
                && let Some(semantic) = semantic.as_mut()
            {
                semantic.release_unreferenced_artifacts();
            }
            if current_caller_file.as_ref() != Some(&site.file) {
                current_caller_revision =
                    presentation::indexed_caller_revision(analyzer, &site.file);
                current_caller_file = Some(site.file.clone());
            }
            let semantic_identity = semantic
                .as_mut()
                .and_then(|semantic| semantic.call_site_identity_at_source(&site.file, site.range));
            let binding = cache
                .bindings
                .read_mut(&memo_attribution(analyzer), |memo| {
                    bind_call_site_arguments(analyzer, &mut site, memo)
                });
            let identity_facts =
                call_site_identity_facts(analyzer, &site, cancellation, &mut cache.reuse);
            if recursive_equals_identity_is_incomplete(&site, &identity_facts)
                && !diagnostics.iter().any(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::SemanticResultsOmitted
                        && diagnostic.message.contains("recursive Equals")
                        && diagnostic
                            .message
                            .contains(&site.caller.fq_name().to_string())
                })
            {
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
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
                    code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "csharp",
                    message: brokk_bifrost_core::bounded_prose!(
                        "recursive Equals argument or receiver identity was incomplete for {}",
                        site.caller.fq_name()
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
            let mut value = CallSiteValue::new(site, binding, semantic_identity, identity_facts);
            value.8 = current_caller_revision;
            pipeline_expansion(PipelineValue::CallSite(Box::new(value)))
        })
        .collect();
    (expansions, truncated)
}

fn recursive_equals_identity_is_incomplete(site: &CallSite, facts: &CallSiteIdentityFacts) -> bool {
    crate::analyzer::common::language_for_file(&site.file) == Language::CSharp
        && site.caller.identifier() == "Equals"
        && site.callee.identifier() == "Equals"
        && !site.arguments.is_empty()
        && (facts.receiver_kind == "unknown"
            || facts
                .argument_identities
                .first()
                .is_none_or(Option::is_none)
            || facts
                .caller_parameter_identities
                .first()
                .is_none_or(Option::is_none))
}

/// Derive the call-site identity facts that relational policies cannot safely
/// reconstruct from rendered source. The resolver supplies lexical binding
/// identity; formal slots supply the enclosing caller's parameter identity.
/// Both are query-local and bounded by this one call site and source file.
fn call_site_identity_facts(
    analyzer: &dyn IAnalyzer,
    site: &CallSite,
    cancellation: Option<&CancellationToken>,
    reuse: &mut ReuseVerdict,
) -> CallSiteIdentityFacts {
    let language = crate::analyzer::common::language_for_file(&site.file);
    let mut facts = CallSiteIdentityFacts {
        receiver_kind: if site.receiver.is_none() {
            "implicit"
        } else if language != Language::CSharp {
            "explicit"
        } else {
            "unknown"
        },
        argument_identities: vec![None; site.arguments.len()],
        caller_parameter_identities: vec![None; site.arguments.len()],
    };
    if language != Language::CSharp {
        return facts;
    }
    let Some(source) = analyzer.indexed_source(&site.file).map(Arc::<str>::from) else {
        return facts;
    };
    let parsed = crate::analyzer::usages::get_definition::parse_tree_for_language_outcome(
        &site.file, language, &source,
    );
    if parsed.is_err() {
        analyzer.mark_execution_dependent();
        reuse.join_in(EXECUTION_DEPENDENT);
    }
    let Ok(Some(tree)) = parsed else {
        return facts;
    };
    if let Some(receiver) = site.receiver
        && exact_node_for_range(tree.root_node(), receiver)
            .is_some_and(|node| matches!(node.kind(), "this" | "this_expression"))
    {
        facts.receiver_kind = "this";
    } else if site.receiver.is_some() {
        facts.receiver_kind = "explicit";
    }

    let ordinary_parameters = analyzer
        .ranges_of(&site.caller)
        .into_iter()
        .min_by_key(|range| (range.start_byte, range.end_byte))
        .and_then(|caller_range| {
            formal_parameter_slots(language, tree.root_node(), &source, &caller_range)
        })
        .map(|layout| {
            layout
                .slots
                .into_iter()
                .filter(|slot| !slot.receiver)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for (index, argument) in site.arguments.iter().enumerate() {
        let parameter = argument
            .position
            .and_then(|position| ordinary_parameters.get(position))
            .or_else(|| {
                argument.name.as_deref().and_then(|name| {
                    ordinary_parameters
                        .iter()
                        .find(|slot| slot.names.iter().any(|candidate| candidate == name))
                })
            });
        facts.caller_parameter_identities[index] =
            parameter.map(|slot| lexical_identity(&site.file, slot.declaration_range));
    }

    let mut requests = Vec::new();
    let mut request_indices = Vec::new();
    for (index, argument) in site.arguments.iter().enumerate() {
        let exact = exact_node_for_range(tree.root_node(), argument.range);
        let stripped = exact.and_then(strip_csharp_argument_wrappers);
        let Some(node) = stripped else {
            continue;
        };
        requests.push(DefinitionLookupRequest {
            file: site.file.clone(),
            line: None,
            column: None,
            start_byte: Some(node.start_byte()),
            end_byte: Some(node.end_byte()),
        });
        request_indices.push(index);
    }
    if requests.is_empty() {
        return facts;
    }
    let outcomes = match cancellation {
        Some(cancellation) => resolve_definition_batch_with_source_and_cancellation(
            analyzer,
            requests,
            site.file.clone(),
            source,
            cancellation,
        ),
        None => resolve_definition_batch_with_source(analyzer, requests, site.file.clone(), source),
    };
    for (index, outcome) in request_indices.into_iter().zip(outcomes) {
        facts.argument_identities[index] = outcome.lexical_definition.map(|definition| {
            // A deconstruction pattern can declare several names in one
            // declaration range. Its individual binders have distinct IDs.
            let range = if definition.kind == DeclarationKind::PatternVariable {
                definition.name_range
            } else {
                definition.declaration_range
            };
            lexical_identity(&site.file, range)
        });
    }
    facts
}

fn lexical_identity(file: &ProjectFile, range: Range) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.call_binding_identity.v1");
    digest.push(rel_path_string(file).as_bytes());
    digest.push(&range.start_byte.to_le_bytes());
    digest.push(&range.end_byte.to_le_bytes());
    digest.finish().to_string()
}

fn exact_node_for_range(root: Node<'_>, range: Range) -> Option<Node<'_>> {
    let mut node = root.named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
    while let Some(parent) = node.parent() {
        if parent.start_byte() == range.start_byte && parent.end_byte() == range.end_byte {
            node = parent;
        } else {
            break;
        }
    }
    (node.start_byte() == range.start_byte && node.end_byte() == range.end_byte).then_some(node)
}

fn strip_csharp_argument_wrappers(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        node = match node.kind() {
            "argument" => node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("expression"))
                .or_else(|| {
                    let mut cursor = node.walk();
                    let mut children = node.named_children(&mut cursor);
                    let child = children.next()?;
                    children.next().is_none().then_some(child)
                })?,
            // Unwrap only for binding identity. The call site's original
            // argument (including its target type) remains the authority for
            // overload selection; a cast is not an untyped call argument.
            "cast_expression" => node.child_by_field_name("value")?,
            "parenthesized_expression" => node.child_by_field_name("expression").or_else(|| {
                let mut cursor = node.walk();
                let mut children = node.named_children(&mut cursor);
                let child = children.next()?;
                children.next().is_none().then_some(child)
            })?,
            _ => return Some(node),
        };
    }
}

// Physical scans are operational work. Include both lanes in the user's query
// limit, without adding call scans to answer-determined content admission.
pub(super) fn remaining_call_scan_limits(
    budget: &CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
) -> CallRelationLimits {
    CallRelationLimits {
        receiver_budget: limits.receiver_budget,
        max_files: limits.max_scanned_files.saturating_sub(
            budget
                .scanned_files
                .saturating_add(budget.call_scanned_files),
        ),
        max_source_bytes: limits.max_scanned_source_bytes.saturating_sub(
            budget
                .scanned_source_bytes
                .saturating_add(budget.call_scanned_source_bytes),
        ),
        max_candidates: limits.max_fact_nodes,
    }
}

pub(super) struct IncomingCallScanGrants {
    pub provider: CallRelationLimits,
    user: CallRelationLimits,
}

impl IncomingCallScanGrants {
    pub fn remaining(budget: &CodeQueryExecutionBudget, limits: CodeQueryExecutionLimits) -> Self {
        let user = remaining_call_scan_limits(budget, limits);
        Self {
            provider: CallRelationLimits {
                receiver_budget: user.receiver_budget,
                max_files: user.max_files.min(
                    limits
                        .max_call_scanned_files
                        .saturating_sub(budget.callers_scanned_files),
                ),
                max_source_bytes: user.max_source_bytes.min(
                    limits
                        .max_call_scanned_source_bytes
                        .saturating_sub(budget.callers_scanned_source_bytes),
                ),
                max_candidates: user.max_candidates,
            },
            user,
        }
    }

    pub fn user_refused(&self, result: &CallRelationResult) -> bool {
        result
            .diagnostics
            .iter()
            .any(|diagnostic| match diagnostic.code {
                CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::Files) => {
                    self.provider.max_files == self.user.max_files
                }
                CallRelationDiagnosticCode::ScanGrantRefused(
                    CallRelationScanLimit::SourceBytes,
                ) => self.provider.max_source_bytes == self.user.max_source_bytes,
                _ => false,
            })
    }
}

pub(super) fn call_scan_budget_exceeded(
    budget: &CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
) -> bool {
    budget
        .scanned_files
        .saturating_add(budget.call_scanned_files)
        > limits.max_scanned_files
        || budget
            .scanned_source_bytes
            .saturating_add(budget.call_scanned_source_bytes)
            > limits.max_scanned_source_bytes
}

pub(super) fn push_call_scan_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
) {
    diagnostics.push(incomplete_diagnostic(
        CodeQueryDiagnosticCode::SemanticBudgetExhausted,
        Incompleteness::Operational(DiagnosticExecutionCause::Budget),
        "callers",
        brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
            brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE,
            format_args!(
                "callers expansion physical-scan allowance exhausted at {}",
                file
            ),
        ),
        Vec::new(),
    ));
}

#[allow(clippy::too_many_arguments)]
pub(super) fn cached_call_relation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    incoming: bool,
    cache: &mut CallTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    cache_profile: &mut Option<QueryCacheProfile>,
) -> CallRelationResult {
    if budget
        .call_declarations
        .saturating_add(budget.call_sites)
        .saturating_add(budget.call_terminals)
        >= limits.max_call_answers
    {
        push_spent_budget_diagnostic(diagnostics, budget, limits, 5);
        return CallRelationResult {
            truncated: true,
            ..CallRelationResult::default()
        };
    }
    let result = unadmitted_call_relation(
        analyzer,
        token,
        unit,
        incoming,
        cache,
        budget,
        limits,
        cancellation,
        diagnostics,
        cache_profile,
    );
    admit_call_relation(result, budget, limits, diagnostics)
}

pub(super) fn admit_call_relation(
    result: CallRelationResult,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> CallRelationResult {
    if budget
        .call_declarations
        .saturating_add(budget.call_sites)
        .saturating_add(budget.call_terminals)
        >= limits.max_call_answers
    {
        push_spent_budget_diagnostic(diagnostics, budget, limits, 5);
        return CallRelationResult {
            truncated: true,
            ..CallRelationResult::default()
        };
    }
    budget.call_declarations = budget.call_declarations.saturating_add(1);
    let mut result = result;
    // Keep the memo answer whole; admit a canonical prefix within the allowance.
    let remaining = limits.max_call_answers.saturating_sub(
        budget
            .call_declarations
            .saturating_add(budget.call_sites)
            .saturating_add(budget.call_terminals),
    );
    let sites = result.sites.len().min(remaining);
    let terminals = result.external_terminal_sites.len().min(remaining - sites);
    if sites < result.sites.len() || terminals < result.external_terminal_sites.len() {
        let used = budget
            .call_declarations
            .saturating_add(budget.call_sites)
            .saturating_add(budget.call_terminals);
        let attempted = used
            .saturating_add(result.sites.len())
            .saturating_add(result.external_terminal_sites.len());
        let mut refused = *budget;
        refused.refused_lane = Some((5, used, attempted, limits.max_call_answers));
        result.sites.truncate(sites);
        result.external_terminal_sites.truncate(terminals);
        result.truncated = true;
        push_budget_diagnostic(diagnostics, &refused, limits, Some(budget), "call_relation");
    }
    budget.call_sites = budget.call_sites.saturating_add(sites);
    budget.call_terminals = budget.call_terminals.saturating_add(terminals);
    result
}

#[allow(clippy::too_many_arguments)]
pub(super) fn unadmitted_call_relation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    incoming: bool,
    cache: &mut CallTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    cache_profile: &mut Option<QueryCacheProfile>,
) -> CallRelationResult {
    let (results, scan_refusals) = if incoming {
        (&mut cache.incoming, &mut cache.incoming_scan_refusals)
    } else {
        (&mut cache.outgoing, &mut cache.outgoing_scan_refusals)
    };
    results.read_mut(&memo_attribution(analyzer), |results| {
        let layer = cache_profile.as_mut().map(|profile| {
            if incoming {
                &mut profile.incoming_call
            } else {
                &mut profile.outgoing_call
            }
        });
        let result = if let Some(result) = results.get(unit) {
            if let Some(layer) = layer {
                layer.record_hit(
                    Some(call_relation_result_complete(result, incoming)),
                    result.sites.len(),
                );
            }
            result.clone()
        } else {
            if let Some(layer) = layer {
                layer.record_miss();
            }
            let relation_start = *budget;
            let relation_limits = remaining_call_scan_limits(budget, limits);
            if relation_limits.max_files == 0 || relation_limits.max_source_bytes == 0 {
                push_spent_budget_diagnostic(
                    diagnostics,
                    budget,
                    limits,
                    if relation_limits.max_files == 0 { 0 } else { 1 },
                );
                return CallRelationResult {
                    truncated: true,
                    ..CallRelationResult::default()
                };
            }
            if incoming
                && (budget.callers_scanned_files >= limits.max_call_scanned_files
                    || budget.callers_scanned_source_bytes >= limits.max_call_scanned_source_bytes)
            {
                push_call_scan_budget_diagnostic(diagnostics, unit.source());
                return CallRelationResult {
                    truncated: true,
                    ..CallRelationResult::default()
                };
            }
            let incoming_grants = IncomingCallScanGrants::remaining(budget, limits);
            let relation_limits = if incoming {
                incoming_grants.provider
            } else {
                relation_limits
            };
            let result = if relation_limits.max_candidates == 0 {
                push_spent_budget_diagnostic(diagnostics, budget, limits, 2);
                CallRelationResult {
                    truncated: true,
                    ..CallRelationResult::default()
                }
            } else if incoming {
                CallRelationService::incoming_bounded(
                    analyzer,
                    token,
                    unit,
                    relation_limits,
                    cancellation,
                )
            } else {
                CallRelationService::outgoing_bounded(
                    analyzer,
                    token,
                    unit,
                    relation_limits,
                    cancellation,
                )
            };
            debug_assert!(
                result.work.scanned_files <= relation_limits.max_files
                    && result.work.scanned_source_bytes <= relation_limits.max_source_bytes,
                "call provider exceeded its physical scan grant: {result:?} {relation_limits:?}"
            );
            if incoming {
                budget.callers_scanned_files = budget
                    .callers_scanned_files
                    .saturating_add(result.work.scanned_files);
                budget.callers_scanned_source_bytes = budget
                    .callers_scanned_source_bytes
                    .saturating_add(result.work.scanned_source_bytes);
            }
            // Match the original work accounting: a memo hit performs no scan.
            budget.call_scanned_files = budget
                .call_scanned_files
                .saturating_add(result.work.scanned_files);
            budget.call_scanned_source_bytes = budget
                .call_scanned_source_bytes
                .saturating_add(result.work.scanned_source_bytes);
            budget.call_examined_references = budget
                .call_examined_references
                .saturating_add(result.work.examined_candidates);
            if let Some(profile) = cache_profile {
                let layer = if incoming {
                    &mut profile.incoming_call
                } else {
                    &mut profile.outgoing_call
                };
                layer.record_build(Some(call_relation_result_complete(&result, incoming)));
            }
            // Cancellation keeps the provider's partial sites and diagnostics.
            // Neither cancellation nor a refused scan grant is memoized.
            if !result.cancelled {
                // A provider can refuse the user's residual scan grant before
                // charging work. Only its typed refusal establishes that cause.
                if call_scan_budget_exceeded(budget, limits) || result.scan_grant_refused() {
                    if call_scan_budget_exceeded(budget, limits)
                        || !incoming
                        || !result.scan_grant_refused()
                        || incoming_grants.user_refused(&result)
                    {
                        push_call_relation_budget_diagnostics(
                            diagnostics,
                            budget,
                            limits,
                            &relation_start,
                            &result.budget_refusals,
                        );
                    } else {
                        push_call_scan_budget_diagnostic(diagnostics, unit.source());
                    }
                    return CallRelationResult {
                        truncated: true,
                        ..CallRelationResult::default()
                    };
                }
                if incoming
                    && (budget.callers_scanned_files > limits.max_call_scanned_files
                        || budget.callers_scanned_source_bytes
                            > limits.max_call_scanned_source_bytes)
                {
                    push_call_scan_budget_diagnostic(diagnostics, unit.source());
                    return CallRelationResult {
                        truncated: true,
                        ..CallRelationResult::default()
                    };
                }
                if !result.budget_refusals.is_empty() {
                    let mut evidence = Vec::new();
                    push_call_relation_budget_diagnostics(
                        &mut evidence,
                        budget,
                        limits,
                        &relation_start,
                        &result.budget_refusals,
                    );
                    scan_refusals.insert(unit.clone(), evidence);
                }
                results.insert(unit.clone(), result.clone());
            }
            result
        };
        let reported = if incoming {
            &mut cache.reporting.reported_incoming
        } else {
            &mut cache.reporting.reported_outgoing
        };
        if reported.insert(unit.clone()) {
            if let Some(evidence) = scan_refusals.get(unit) {
                for diagnostic in evidence.iter().cloned() {
                    render::merge_budget_diagnostic(diagnostics, diagnostic);
                }
            }
            let language = crate::analyzer::common::language_for_file(unit.source()).config_label();
            let only_inactive_cfg_target = !result.diagnostics.is_empty()
                && result
                    .diagnostics
                    .iter()
                    .any(|d| d.code == CallRelationDiagnosticCode::InactiveCfgTarget)
                && result.diagnostics.iter().all(|d| {
                    matches!(
                        d.code,
                        CallRelationDiagnosticCode::SourceAdmissionRefused
                            | CallRelationDiagnosticCode::InactiveCfgTarget
                            | CallRelationDiagnosticCode::InactiveCfgSite
                            | CallRelationDiagnosticCode::TargetsAmbiguous
                            | CallRelationDiagnosticCode::ExternalBoundary
                    )
                });
            if incoming
                && result.proof_authority == UsageProofAuthority::Native
                && result.caller_inventory != CallerInventoryCoverage::Complete
                && !only_inactive_cfg_target
                && !result.inventory_incomplete_only_by_source_refusals
                && !result.truncated
                && !result.cancelled
            {
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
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
                    code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language,
                    message: brokk_bifrost_core::bounded_prose!(
                        "native incoming caller inventory is {:?} for {}",
                        result.caller_inventory,
                        unit.fq_name()
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
            diagnostics.extend(
                result
                    .diagnostics
                    .iter()
                    .filter(|diagnostic| {
                        diagnostic.code != CallRelationDiagnosticCode::SourceAdmissionRefused
                    })
                    .cloned()
                    .map(|diagnostic| map_call_relation_diagnostic(language, diagnostic)),
            );
        }
        result
    })
}

/// A complete candidate relation remains usable by reverse-caller consumers.
/// Selecting only proven targets cannot establish absence from ambiguous edges.
pub(super) fn mark_proven_call_ambiguity_incomplete(
    result: &CallRelationResult,
    diagnostics: &mut [CodeQueryDiagnostic],
) {
    if !result
        .sites
        .iter()
        .any(|site| site.proof == UsageProof::Unproven)
    {
        return;
    }
    for source in result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == CallRelationDiagnosticCode::TargetsAmbiguous)
    {
        for diagnostic in diagnostics.iter_mut().filter(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous
                && diagnostic
                    .call_relation_facts
                    .as_deref()
                    .map(|source| &source.facts)
                    == Some(&source.facts)
        }) {
            if diagnostic.impact != CodeQueryDiagnosticImpact::Incomplete {
                GapCapture::report_unknown();
            }
            diagnostic.impact = CodeQueryDiagnosticImpact::Incomplete;
        }
    }
}

/// Evidence-level completeness: a selected source refusal leaves the relation
/// uncertified here even though the refusal planner, not this wrapper, reports
/// the refusal's query-level gap, because rows and retained evidence carry no
/// planner gap of their own.
pub(super) fn call_relation_result_complete(result: &CallRelationResult, incoming: bool) -> bool {
    (!incoming
        || result.proof_authority != UsageProofAuthority::Native
        || result.caller_inventory == CallerInventoryCoverage::Complete)
        && !result.truncated
        && !result.cancelled
        && result.diagnostics.iter().all(|diagnostic| {
            map_call_relation_diagnostic_code(diagnostic.code).1
                != CodeQueryDiagnosticImpact::Incomplete
        })
}

pub(super) fn map_call_relation_diagnostic_code(
    code: CallRelationDiagnosticCode,
) -> (CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact) {
    match code {
        CallRelationDiagnosticCode::SourceAdmissionRefused => (
            CodeQueryDiagnosticCode::SemanticResultsOmitted,
            CodeQueryDiagnosticImpact::Incomplete,
        ),
        CallRelationDiagnosticCode::BudgetExhausted
        | CallRelationDiagnosticCode::ScanGrantRefused(_) => (
            CodeQueryDiagnosticCode::CallRelationBudgetExhausted,
            CodeQueryDiagnosticImpact::Incomplete,
        ),
        CallRelationDiagnosticCode::ParseFailed => (
            CodeQueryDiagnosticCode::CallRelationParseFailed,
            CodeQueryDiagnosticImpact::Incomplete,
        ),
        CallRelationDiagnosticCode::CandidatesOmitted => (
            CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
            CodeQueryDiagnosticImpact::Incomplete,
        ),
        CallRelationDiagnosticCode::TargetsAmbiguous => (
            CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous,
            CodeQueryDiagnosticImpact::Advisory,
        ),
        CallRelationDiagnosticCode::CandidateLimit => (
            CodeQueryDiagnosticCode::CallRelationCandidateLimit,
            CodeQueryDiagnosticImpact::Incomplete,
        ),
        CallRelationDiagnosticCode::AnalysisFailed => (
            CodeQueryDiagnosticCode::CallRelationAnalysisFailed,
            CodeQueryDiagnosticImpact::Incomplete,
        ),
        CallRelationDiagnosticCode::ExternalBoundary => (
            CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
            CodeQueryDiagnosticImpact::Advisory,
        ),
        CallRelationDiagnosticCode::InactiveCfgTarget => (
            CodeQueryDiagnosticCode::SemanticResultsOmitted,
            CodeQueryDiagnosticImpact::Incomplete,
        ),
        CallRelationDiagnosticCode::InactiveCfgSite => (
            CodeQueryDiagnosticCode::SemanticResultsOmitted,
            CodeQueryDiagnosticImpact::Advisory,
        ),
    }
}

pub(super) fn map_call_relation_diagnostic(
    language: &'static str,
    diagnostic: CallRelationDiagnostic,
) -> CodeQueryDiagnostic {
    debug_assert!(!diagnostic.context.is_empty());
    debug_assert_eq!(
        diagnostic.reason_kind.is_some(),
        diagnostic.code == CallRelationDiagnosticCode::AnalysisFailed
    );
    let (code, impact) = map_call_relation_diagnostic_code(diagnostic.code);
    let default_incompleteness = match diagnostic.code {
        CallRelationDiagnosticCode::InactiveCfgTarget
        | CallRelationDiagnosticCode::InactiveCfgSite => Incompleteness::Content,
        CallRelationDiagnosticCode::AnalysisFailed if matches!(diagnostic.facts.payload,
            CallRelationDiagnosticPayload::RustInventoryIncomplete {
                reason: crate::analyzer::usages::call_relations::CallRelationInventoryReason::RustUnownedReverseCaller, ..
            }) => Incompleteness::Content,
        CallRelationDiagnosticCode::BudgetExhausted
        | CallRelationDiagnosticCode::CandidateLimit
        | CallRelationDiagnosticCode::ScanGrantRefused(_) => {
            Incompleteness::Operational(DiagnosticExecutionCause::Budget)
        }
        _ => Incompleteness::Operational(DiagnosticExecutionCause::Provider),
    };
    // This representative admits the diagnostic here. Final normalization also
    // emits every distinct operational cause retained by its private carrier.
    let incompleteness = if diagnostic.incomplete_reads.is_empty()
        || matches!(
            diagnostic.code,
            CallRelationDiagnosticCode::InactiveCfgTarget
                | CallRelationDiagnosticCode::InactiveCfgSite
                | CallRelationDiagnosticCode::BudgetExhausted
                | CallRelationDiagnosticCode::CandidateLimit
                | CallRelationDiagnosticCode::ScanGrantRefused(_)
        ) {
        default_incompleteness
    } else {
        diagnostic
            .incomplete_reads
            .iter()
            .filter_map(|read| read.execution_cause())
            .min()
            .map_or(Incompleteness::Content, Incompleteness::Operational)
    };
    let message = diagnostic.message();
    let mut ambiguity_sites = Vec::new();
    if code == CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous
        && !diagnostic.location.is_empty()
    {
        let owner_fq_name = matches!(
            diagnostic.facts.payload,
            CallRelationDiagnosticPayload::RustAmbiguous { .. }
                | CallRelationDiagnosticPayload::GoAmbiguous { .. }
                | CallRelationDiagnosticPayload::OutgoingAmbiguous { .. }
        )
        .then(|| diagnostic.context.clone());
        ambiguity_sites.extend(
            diagnostic
                .location
                .iter()
                .map(|loc| CodeQueryAmbiguitySite {
                    path: rel_path_string(&loc.file),
                    start_byte: loc.range.map(|r| r.start_byte),
                    end_byte: loc.range.map(|r| r.end_byte),
                    owner_fq_name: owner_fq_name.clone(),
                }),
        );
        ambiguity_sites.sort();
        ambiguity_sites.dedup();
    }
    let mut related = if matches!(
        diagnostic.facts.payload,
        CallRelationDiagnosticPayload::IncomingOmitted { .. }
    ) {
        diagnostic
            .location
            .iter()
            .filter_map(|location| {
                let range = location.range?;
                Some(CodeQueryRelatedSource {
                    source: CodeQuerySourceSpan {
                        path: rel_path_string(&location.file),
                        range: CodeQueryRange {
                            start_line: range.start_line,
                            start_column: location.start_column?,
                            end_line: range.end_line,
                            end_column: location.end_column?,
                        },
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                    },
                    label: diagnostic.context.clone(),
                })
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    related.sort_by(|left, right| {
        left.source
            .path
            .cmp(&right.source.path)
            .then_with(|| left.source.start_byte.cmp(&right.source.start_byte))
            .then_with(|| left.source.end_byte.cmp(&right.source.end_byte))
            .then_with(|| left.label.cmp(&right.label))
    });
    related.dedup();
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites,
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: Some(Box::new(diagnostic)),
        uses_omissions: Vec::new(),
        incompleteness,
        related,
        source: None,
        code,
        impact,
        branch: Vec::new(),
        language,
        message,
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

pub(super) fn call_input_requires_formal_binding(
    site: &CallSite,
    selector: &CallInputSelector,
) -> bool {
    let language = crate::analyzer::common::language_for_file(&site.file);
    match selector {
        CallInputSelector::Receiver => {
            crate::analyzer::lexical_definitions::receiver_is_declared_parameter(language)
                && language != Language::Python
                && (site.kind == CallSyntaxKind::Function || site.receiver.is_some())
        }
        CallInputSelector::ParameterIndex(_) | CallInputSelector::ParameterName(_) => {
            !site.arguments.is_empty()
        }
    }
}

pub(super) fn call_input_expansions(
    site: &CallSiteValue,
    selector: &CallInputSelector,
) -> (Vec<PipelineExpansion>, bool) {
    let formal_binding_required = call_input_requires_formal_binding(&site.0, selector);
    if formal_binding_required && site.1 == CallBindingStatus::Unavailable {
        return (Vec::new(), true);
    }
    let expressions = match selector {
        CallInputSelector::Receiver => site
            .0
            .receiver
            .map(|range| ExpressionSiteValue {
                call_site: site.clone(),
                range,
                input: ExpressionInput::Receiver,
            })
            .into_iter()
            .collect::<Vec<_>>(),
        CallInputSelector::ParameterIndex(index) => site
            .0
            .arguments
            .iter()
            .filter(|argument| argument.formal_index == Some(*index))
            .map(|argument| ExpressionSiteValue {
                call_site: site.clone(),
                range: argument.range,
                input: ExpressionInput::Parameter {
                    index: *index,
                    name: argument.formal_name.clone(),
                    actual_written_position: argument.written_position,
                    actual_name: argument.name.clone(),
                },
            })
            .collect(),
        CallInputSelector::ParameterName(name) => site
            .0
            .arguments
            .iter()
            .filter(|argument| argument.formal_name.as_deref() == Some(name))
            .filter_map(|argument| {
                Some(ExpressionSiteValue {
                    call_site: site.clone(),
                    range: argument.range,
                    input: ExpressionInput::Parameter {
                        index: argument.formal_index?,
                        name: argument.formal_name.clone(),
                        actual_written_position: argument.written_position,
                        actual_name: argument.name.clone(),
                    },
                })
            })
            .collect(),
    };
    let expansions = expressions
        .into_iter()
        .map(|expression| pipeline_expansion(PipelineValue::ExpressionSite(Box::new(expression))))
        .collect();
    let spread_binding_incomplete =
        formal_binding_required && site.0.arguments.iter().any(|argument| argument.spread);
    (expansions, spread_binding_incomplete)
}

pub(super) fn charge_reference_scan(
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    scanned_files: usize,
    scanned_source_bytes: usize,
    examined_references: usize,
) -> bool {
    let before = *budget;
    budget.scanned_files = budget.scanned_files.saturating_add(scanned_files);
    budget.scanned_source_bytes = budget
        .scanned_source_bytes
        .saturating_add(scanned_source_bytes);
    budget.examined_references = budget
        .examined_references
        .saturating_add(examined_references);
    let refused = [
        (
            0,
            before
                .scanned_files
                .saturating_add(before.call_scanned_files),
            budget
                .scanned_files
                .saturating_add(budget.call_scanned_files),
            limits.max_scanned_files,
        ),
        (
            1,
            before
                .scanned_source_bytes
                .saturating_add(before.call_scanned_source_bytes),
            budget
                .scanned_source_bytes
                .saturating_add(budget.call_scanned_source_bytes),
            limits.max_scanned_source_bytes,
        ),
        (
            2,
            before.fact_nodes.saturating_add(before.examined_references),
            budget.fact_nodes.saturating_add(budget.examined_references),
            limits.max_fact_nodes,
        ),
    ]
    .into_iter()
    .find(|(_, _, attempted, limit)| attempted > limit);
    if let Some(refusal) = refused {
        budget.refused_lane = Some(refusal);
    }
    refused.is_some()
}

pub(super) fn classified_reference_kind_matches(
    kind: brokk_bifrost_core::analyzer::usages::model::ReferenceFacets,
    requested: &[ReferenceKind],
    file: &ProjectFile,
    range: Range,
    unclassified: &mut Vec<String>,
) -> bool {
    if requested.is_empty() {
        return true;
    }
    use brokk_bifrost_core::analyzer::usages::model::{ReferenceKindSet, Truth};
    match kind.matches(ReferenceKindSet::from_kinds(requested.iter().copied())) {
        Truth::True => true,
        Truth::False => false,
        Truth::Unknown => {
            unclassified.push(format!(
                "{}:{}@{}",
                crate::path_utils::workspace_relative_slash_path(file.rel_path()),
                range.start_line,
                range.start_byte
            ));
            false
        }
    }
}

pub(super) fn report_unclassified_reference_kinds(
    requested: &[ReferenceKind],
    mut unclassified: Vec<String>,
    language: Language,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    if unclassified.is_empty() {
        return;
    }
    unclassified.sort();
    unclassified.dedup();
    let mut kinds: Vec<_> = requested
        .iter()
        .map(|kind| reference_kind_label(*kind))
        .collect();
    kinds.sort();
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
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
        code: CodeQueryDiagnosticCode::ReferenceKindUndecided,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: language.config_label(),
        message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
            format_args!(
                "reference sites without a classified kind could not be excluded for requested kinds {kinds:?}: {unclassified:?}"
            ),
            format_args!(
                "reference sites without a classified kind could not be excluded for requested kinds {kinds:?}"
            ),
            unclassified.iter(),
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
    }));
}

fn report_undecided_enclosing_patterns(
    mut sites: Vec<String>,
    language: Language,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    if sites.is_empty() {
        return;
    }
    sites.sort();
    sites.dedup();
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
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
        code: CodeQueryDiagnosticCode::EnclosingPatternUndecided,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: language.config_label(),
        message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
            format_args!("enclosing declaration patterns were undecidable at sites {sites:?}"),
            format_args!("enclosing declaration patterns were undecidable at sites"),
            sites.iter(),
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    }));
}

pub(super) fn reference_hit_matches(
    hit: &ReferenceHit,
    filter: &ReferenceTraversalFilter,
    unclassified: &mut Vec<String>,
    producer_unknown: Option<&mut bool>,
) -> bool {
    if let Some(unknown) = producer_unknown
        && filter.proof == Some(UsageProof::Proven)
        && hit.proof == UsageProof::Unproven
        && hit.usage_kind.included_in(filter.surface)
    {
        *unknown = true;
    }
    hit.usage_kind.included_in(filter.surface)
        && filter.proof.is_none_or(|proof| proof == hit.proof)
        && classified_reference_kind_matches(
            hit.kind,
            &filter.reference_kinds,
            &hit.file,
            hit.range,
            unclassified,
        )
}

/// The exact declaration-to-fact join shared by enclosing filters and the
/// nonlexical owner oracle. Never accept a covering ancestor as the owner.
fn exact_declaration_fact_nodes(facts: &FileFacts, ranges: &[Range]) -> Vec<u32> {
    facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, fact)| {
            fact.satisfies_kind(NormalizedKind::Declaration) && ranges.contains(&fact.range)
        })
        .map(|(node, _)| u32::try_from(node).expect("FileFacts node ids fit in u32"))
        .collect()
}

/// The same exact-range declaration join as [`exact_declaration_fact_nodes`],
/// indexed once per file for callers that join many owners.
fn declaration_facts_by_range(facts: &FileFacts) -> HashMap<Range, Vec<u32>> {
    let mut declarations = HashMap::<Range, Vec<u32>>::default();
    for (node, fact) in facts.nodes().iter().enumerate() {
        if fact.satisfies_kind(NormalizedKind::Declaration) {
            declarations
                .entry(fact.range)
                .or_default()
                .push(u32::try_from(node).expect("FileFacts node ids fit in u32"));
        }
    }
    declarations
}

/// Evaluates one `:enclosing` pattern for the rows of one expansion call.
///
/// A row's owner is joined to the one same-file declaration fact whose range
/// is exactly one of the owner's ranges. A file-scope or synthetic owner
/// proves the pattern false; a missing or ambiguous fact, or a pattern answer
/// the matcher cannot decide, leaves the row undecided: it is withheld and its
/// site is reported. Per file the evaluator keeps the facts, an exact-range
/// index of declaration facts and the oracles the pattern needs; per owner it
/// keeps the outcome, so rows that share an owner are evaluated once. It lives
/// for one call and is dropped with it.
pub(super) struct EnclosingPatternEvaluator<'a> {
    analyzer: &'a dyn IAnalyzer,
    pattern: &'a EnclosingPattern,
    files: HashMap<ProjectFile, Option<EnclosingFile<'a>>>,
    /// `Some(matched)` when decided, `None` when undecided.
    owners: HashMap<CodeUnit, Option<bool>>,
    undecided: Vec<String>,
}

struct EnclosingFile<'a> {
    provider_capabilities: super::super::matcher::MatcherProviderCapabilities,
    facts: Arc<FileFacts>,
    declarations: HashMap<Range, Vec<u32>>,
    signature: Option<FileCallableSignatureOracle<'a>>,
    local_value: Option<Arc<super::local_value::FileLocalValueOracle>>,
    recorded_argument_modes:
        &'static [brokk_bifrost_core::analyzer::structural::facts::ArgumentMode],
}

impl<'a> EnclosingPatternEvaluator<'a> {
    pub(super) fn new(analyzer: &'a dyn IAnalyzer, pattern: &'a EnclosingPattern) -> Self {
        Self {
            analyzer,
            pattern,
            files: HashMap::default(),
            owners: HashMap::default(),
            undecided: Vec::new(),
        }
    }

    /// Whether the row whose enclosing unit is `owner` is kept.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn keeps(
        &mut self,
        environment_cache: &mut super::environment::EnvironmentTraversalCache,
        owner: Option<&CodeUnit>,
        site: String,
        budget: &mut CodeQueryExecutionBudget,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) -> bool {
        let Some(owner) = owner.filter(|unit| !unit.is_synthetic() && !unit.is_file_scope()) else {
            return false;
        };
        let outcome = match self.owners.get(owner) {
            Some(outcome) => *outcome,
            None => {
                let outcome = self.evaluate(
                    environment_cache,
                    owner,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                );
                self.owners.insert(owner.clone(), outcome);
                outcome
            }
        };
        if outcome.is_none() {
            self.undecided.push(site);
        }
        outcome == Some(true)
    }

    /// Withholds a row whose owner cannot be classified at all.
    pub(super) fn withhold(&mut self, site: String) {
        self.undecided.push(site);
    }

    pub(super) fn finish(self, language: Language, diagnostics: &mut Vec<CodeQueryDiagnostic>) {
        report_undecided_enclosing_patterns(self.undecided, language, diagnostics);
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate(
        &mut self,
        environment_cache: &mut super::environment::EnvironmentTraversalCache,
        owner: &CodeUnit,
        budget: &mut CodeQueryExecutionBudget,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) -> Option<bool> {
        let analyzer = self.analyzer;
        let enclosing: &'a EnclosingPattern = self.pattern;
        let pattern = &enclosing.pattern;
        let file = self
            .files
            .entry(owner.source().clone())
            .or_insert_with(|| {
                let language = crate::analyzer::common::language_for_file(owner.source());
                let provider = analyzer
                    .structural_fact_providers()
                    .into_iter()
                    .find(|provider| provider.structural_language() == language)?;
                analyzer.record_read(provider.structural_file_read_key(owner.source())?);
                let facts = provider.structural_facts(owner.source())?;
                let mut oracle_refusal = None;
                let local_value = pattern
                    .constrains_local_value()
                    .then(|| {
                        super::local_value::file_local_value_oracle(
                            analyzer,
                            environment_cache,
                            owner.source(),
                            &facts,
                            language,
                            false,
                            super::local_value::OracleWork {
                                diagnostics,
                                admit: &mut |work, source_bytes| {
                                    // This relation parses the owner's source independently of
                                    // seed extraction, like receiver analysis.
                                    let projected = super::local_value::project_work(
                                        *budget,
                                        work,
                                        source_bytes,
                                    );
                                    if !super::local_value::work_fits(&projected, limits) {
                                        oracle_refusal = Some(projected);
                                        return false;
                                    }
                                    budget.fact_nodes = projected.fact_nodes;
                                    budget.scanned_source_bytes = projected.scanned_source_bytes;
                                    true
                                },
                            },
                        )
                    })
                    .flatten();
                if let Some(refused) = oracle_refusal {
                    push_budget_diagnostic(
                        diagnostics,
                        &refused,
                        limits,
                        Some(budget),
                        "php_local_value",
                    );
                    return None;
                }
                let declarations = declaration_facts_by_range(&facts);
                let signature = pattern
                    .constrains_callable_signature()
                    .then(|| FileCallableSignatureOracle::for_file(analyzer, owner.source()));
                Some(EnclosingFile {
                    provider_capabilities:
                        super::super::matcher::MatcherProviderCapabilities::from_provider(
                            provider,
                            crate::structural::capabilities::pattern_constrains_kwargs(pattern),
                        ),
                    facts,
                    declarations,
                    signature,
                    local_value,
                    recorded_argument_modes: provider.structural_recorded_argument_modes(),
                })
            })
            .as_ref()?;
        let ranges = analyzer.ranges_of(owner);
        let mut nodes = ranges
            .iter()
            .filter_map(|range| file.declarations.get(range))
            .flatten();
        let (Some(node), None) = (nodes.next(), nodes.next()) else {
            return None;
        };
        let incomplete = super::super::matcher::CallableSignatureIncomplete::default();
        incomplete.set_provider_capabilities(file.provider_capabilities);
        let previous_work = budget.fact_nodes.saturating_add(budget.examined_references);
        let mut examined = u64::try_from(previous_work).unwrap_or(u64::MAX);
        let mut budget_stopped = false;
        let owner_name_override = file
            .facts
            .node(*node)
            .has_multiple_names()
            .then(|| owner.identifier());
        let (matched, unknown) = incomplete.isolated(|| {
            let matched = super::super::matcher::match_owner_pattern_with_name(
                pattern,
                &file.facts,
                *node,
                owner_name_override,
                &mut Vec::new(),
                super::super::matcher::PatternEvalInputs {
                    examined_facts: &mut examined,
                    cancellation,
                    max_examined_facts: u64::try_from(limits.max_fact_nodes).unwrap_or(u64::MAX),
                    oracle: file
                        .signature
                        .as_ref()
                        .map(|oracle| oracle as &dyn CallableSignatureOracle),
                    selection_applications: None,
                    local_value_oracle: file
                        .local_value
                        .as_deref()
                        .map(|oracle| oracle as &dyn super::super::matcher::LocalValueOracle),
                    incomplete: &incomplete,
                    recorded_argument_modes: file.recorded_argument_modes,
                },
            );
            budget_stopped = incomplete.fact_budget_exhausted.get();
            matched
        });
        budget.fact_nodes = budget.fact_nodes.saturating_add(
            usize::try_from(examined)
                .unwrap_or(usize::MAX)
                .saturating_sub(previous_work),
        );
        // The matcher reports its own budget stop, which leaves only a
        // non-match undecided; a match it found is proven. Usage equal to the
        // limit is within the budget, so a walk that finished on its last
        // permitted fact keeps its answer.
        if (budget_stopped && !matched)
            || examined > u64::try_from(limits.max_fact_nodes).unwrap_or(u64::MAX)
        {
            if budget_stopped {
                push_matcher_budget_diagnostic(diagnostics, budget, &incomplete);
                return None;
            }
            let mut refused = *budget;
            let used = budget.fact_nodes.saturating_add(budget.examined_references);
            refused.refused_lane = Some((2, used, used, limits.max_fact_nodes));
            push_budget_diagnostic(
                diagnostics,
                &refused,
                limits,
                Some(budget),
                "structural_verification",
            );
            return None;
        }
        if incomplete.cancelled.get() {
            return None;
        }
        (matched || !unknown).then_some(matched)
    }
}

pub(super) fn reference_site_value(
    analyzer: &dyn IAnalyzer,
    hit: &ReferenceHit,
    target: DeclarationValue,
    indexed: &mut IndexedDeclarations,
    known_enclosing: Option<&DeclarationValue>,
) -> (ReferenceSiteValue, bool) {
    let (enclosing, enclosing_projection_omitted) =
        if let Some(known) = known_enclosing.filter(|known| known.unit == hit.enclosing_unit) {
            (Some(known.clone()), false)
        } else if hit.enclosing_unit.is_synthetic() || hit.enclosing_unit.is_file_scope() {
            (None, false)
        } else {
            let enclosing = indexed.get(analyzer, &hit.enclosing_unit);
            let omitted = enclosing.is_none();
            (enclosing, omitted)
        };
    (
        ReferenceSiteValue {
            file: hit.file.clone(),
            range: hit.range,
            target,
            enclosing,
            usage_kind: hit.usage_kind,
            proof: hit.proof,
            reference_facets: hit.kind,
        },
        enclosing_projection_omitted,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn outbound_reference_expansions(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    filter: &ReferenceTraversalFilter,
    indexed: &mut IndexedDeclarations,
    cache: &mut ReferenceTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: usize,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    cache_profile: &mut Option<QueryCacheProfile>,
    mut producer_unknown: Option<&mut bool>,
) -> (Vec<PipelineExpansion>, bool) {
    let outbound = &mut cache.outbound;
    outbound.read_mut(&memo_attribution(analyzer), |outbound| {
    let source_file = declaration.unit.source();
    let scan = if let Some(scan) = outbound.get(source_file) {
        if let Some(profile) = cache_profile {
            profile.outbound_reference.record_hit(Some(scan.complete()), scan.hits.len());
        }
        scan
    } else {
        if let Some(profile) = cache_profile {
            profile.outbound_reference.record_miss();
        }
        let mut scan_diagnostics = Vec::new();
        let capture = GapSiteCapture::enter();
        let (hits, exhausted) = scan_outbound_reference_hits(
            analyzer,
            source_file,
            budget,
            limits,
            max_step_outputs,
            cancellation,
            &mut scan_diagnostics,
        );
        let scan = CachedReferenceScan { hits, diagnostics: scan_diagnostics, gap_sites: Arc::new(capture.finish()), exhausted };
        if let Some(profile) = cache_profile {
            profile.outbound_reference.record_build(Some(scan.complete()));
        }
        outbound.entry(source_file.clone()).or_insert(scan)
    };
    if cache.reporting.outbound.insert(source_file.clone()) {
        scan.replay_diagnostics(GapSiteMemoKey::ReferenceOutbound(source_file.clone()), diagnostics);
    }
    if let Some(unknown) = producer_unknown.as_deref_mut() {
        *unknown |= !scan.complete();
    }
    let mut exhausted = scan.exhausted;
    let mut sites = Vec::new();
    let mut unclassified = Vec::new();
    let mut omitted = 0usize;
    for hit in scan.hits.iter()
        .filter(|hit| hit.enclosing_unit == declaration.unit)
        .filter(|hit| reference_hit_matches(hit, filter, &mut unclassified, producer_unknown.as_deref_mut()))
    {
        let Some(target) = indexed.get(analyzer, &hit.resolved) else {
            omitted = omitted.saturating_add(1);
            continue;
        };
        let (site, enclosing_projection_omitted) =
            reference_site_value(analyzer, hit, target, indexed, Some(declaration));
        debug_assert!(
            !enclosing_projection_omitted,
            "outbound hits are filtered to the already projected input declaration"
        );
        sites.push(site);
    }
    report_unclassified_reference_kinds(
        &filter.reference_kinds,
        unclassified,
        crate::analyzer::common::language_for_file(declaration.unit.source()),
        diagnostics,
    );
    if omitted > 0 {
        exhausted = true;
        diagnostics
            .retain(|diagnostic| diagnostic.code != CodeQueryDiagnosticCode::UsesTargetsAmbiguous);
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
            uses_omissions: vec![UsesOmissionSite { range: None, evidence: UsesOmissionEvidence::TargetRangeUnavailable }],
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::UsesTargetRangeUnavailable,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: crate::analyzer::common::language_for_file(declaration.unit.source())
                .config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "uses omitted {omitted} retained reference candidate{} from {} because the resolved target had no exact indexed range",
                if omitted == 1 { "" } else { "s" },
                declaration.unit.fq_name()
            ),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
    }
    sort_reference_sites(&mut sites);
    sites.dedup();
    let expansions = sites
        .into_iter()
        .map(|site| reference_expansion(PipelineValue::Declaration(site.target.clone()), site))
        .collect();
    (expansions, exhausted)
    })
}

pub(super) fn sort_reference_sites(sites: &mut [ReferenceSiteValue]) {
    sites.sort_by(|left, right| {
        rel_path_string(&left.file)
            .cmp(&rel_path_string(&right.file))
            .then_with(|| primary_range_key(&left.range).cmp(&primary_range_key(&right.range)))
            .then_with(|| left.target.unit.cmp(&right.target.unit))
            .then_with(|| {
                left.enclosing
                    .as_ref()
                    .map(|value| &value.unit)
                    .cmp(&right.enclosing.as_ref().map(|value| &value.unit))
            })
            .then_with(|| {
                left.usage_kind
                    .wire_label()
                    .cmp(right.usage_kind.wire_label())
            })
            .then_with(|| usage_proof_label(left.proof).cmp(usage_proof_label(right.proof)))
            .then_with(|| {
                left.reference_facets
                    .known()
                    .iter()
                    .next()
                    .map(reference_kind_label)
                    .cmp(
                        &right
                            .reference_facets
                            .known()
                            .iter()
                            .next()
                            .map(reference_kind_label),
                    )
            })
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn expand_hierarchy(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    step: &QueryStep,
    traversal: HierarchyTraversal,
    indexed: &mut IndexedDeclarations,
    budget: &mut CodeQueryExecutionBudget,
    max_pipeline_rows: usize,
    omissions: &mut BTreeMap<(Language, &'static str), usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> (Vec<PipelineExpansion>, bool) {
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        record_semantic_omission(
            omissions,
            &declaration.unit,
            "its language does not provide type hierarchy analysis",
        );
        return (Vec::new(), false);
    };
    if !provider.supports_type_hierarchy(&declaration.unit) {
        record_semantic_omission(
            omissions,
            &declaration.unit,
            "input is not a supported type declaration",
        );
        return (Vec::new(), false);
    }

    let mut result = None;
    provider.with_hierarchy_query_for(&declaration.unit, &mut |query| {
        result = Some(expand_hierarchy_in_query(
            analyzer,
            declaration,
            step,
            traversal,
            indexed,
            budget,
            max_pipeline_rows,
            omissions,
            diagnostics,
            query,
        ));
    });
    result.expect("hierarchy query runs once")
}

#[allow(clippy::too_many_arguments)]
fn expand_hierarchy_in_query(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    step: &QueryStep,
    traversal: HierarchyTraversal,
    indexed: &mut IndexedDeclarations,
    budget: &mut CodeQueryExecutionBudget,
    max_pipeline_rows: usize,
    omissions: &mut BTreeMap<(Language, &'static str), usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    query: &mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery,
) -> (Vec<PipelineExpansion>, bool) {
    let max_depth = match traversal {
        HierarchyTraversal::Direct => 1,
        HierarchyTraversal::Depth(depth) => depth.get(),
        HierarchyTraversal::Transitive => usize::MAX,
    };
    let mut queue = VecDeque::from([HierarchyWork {
        unit: declaration.unit.clone(),
        depth: 0,
        path_tail: None,
    }]);
    let mut paths = Vec::new();
    let mut expansions = Vec::new();
    let mut exhausted = false;

    while let Some(work) = queue.pop_front() {
        let answer = match step {
            QueryStep::Supertypes(_) => query.direct_ancestors(&work.unit),
            QueryStep::Subtypes(_) => query.direct_descendants(&work.unit),
            _ => unreachable!("hierarchy expansion requires a hierarchy step"),
        };
        // Each diagnostic sits at the declaration whose supertype clauses
        // left the answer open: the part the reason names, or else the type
        // whose direct relation this step read.
        for reason in &answer.open {
            let mut diagnostic = incomplete_diagnostic(
                CodeQueryDiagnosticCode::HierarchyIncomplete,
                brokk_bifrost_rql::Incompleteness::Content,
                crate::analyzer::common::language_for_file(work.unit.source()).config_label(),
                brokk_bifrost_core::bounded_prose!(
                    "hierarchy of {} is incomplete: {}",
                    work.unit.fq_name(),
                    reason.description()
                ),
                Vec::new(),
            );
            diagnostic.source =
                declaration_source_span(analyzer, reason.declared_by().unwrap_or(&work.unit));
            diagnostic.record_source_gap_site();
            diagnostics.push(diagnostic);
        }
        for group in &answer.ambiguous {
            let mut diagnostic = incomplete_diagnostic(
                CodeQueryDiagnosticCode::HierarchyIncomplete,
                brokk_bifrost_rql::Incompleteness::Content,
                crate::analyzer::common::language_for_file(work.unit.source()).config_label(),
                brokk_bifrost_core::bounded_prose!(
                    "hierarchy of {} has an ambiguous boundary",
                    work.unit.fq_name()
                ),
                Vec::new(),
            );
            diagnostic.source = declaration_source_span(analyzer, &work.unit);
            diagnostic.record_source_gap_site();
            diagnostic.related.extend(group.iter().filter_map(|unit| {
                Some(CodeQueryRelatedSource {
                    source: declaration_source_span(analyzer, unit)?,
                    label: unit.fq_name().to_string(),
                })
            }));
            diagnostics.push(diagnostic);
        }
        let mut related = answer.edges;
        related.sort();
        related.dedup();
        for unit in related {
            if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                budget.pipeline_rows,
                max_pipeline_rows,
            )
            .try_allow(1)
            .is_err()
            {
                return (expansions, true);
            }
            budget.pipeline_rows += 1;
            match hierarchy_path_contains(
                &paths,
                work.path_tail,
                &declaration.unit,
                &unit,
                &mut budget.provenance_steps,
                max_pipeline_rows,
            ) {
                Some(true) => continue,
                Some(false) => {}
                None => return (expansions, true),
            }
            let Some(value) =
                project_hierarchy_declaration(analyzer, &unit, indexed, omissions, &mut exhausted)
            else {
                continue;
            };
            let next_depth = work.depth + 1;
            if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                budget.provenance_steps,
                max_pipeline_rows,
            )
            .try_allow(next_depth)
            .is_err()
            {
                return (expansions, true);
            }
            budget.provenance_steps += next_depth;
            let path_tail = paths.len();
            paths.push(HierarchyPathNode {
                value: value.clone(),
                parent: work.path_tail,
            });
            expansions.push(PipelineExpansion {
                value: PipelineValue::Declaration(value),
                trace: hierarchy_trace_values(&paths, path_tail, next_depth)
                    .into_iter()
                    .map(|value| (value, None))
                    .collect(),
                call_path_evidence: None,
                budgeted: true,
            });

            if next_depth < max_depth {
                queue.push_back(HierarchyWork {
                    unit,
                    depth: next_depth,
                    path_tail: Some(path_tail),
                });
            }
        }
    }
    (expansions, exhausted)
}

/// The first indexed range of `unit`, as a diagnostic source.
fn declaration_source_span(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
) -> Option<CodeQuerySourceSpan> {
    let ranges = analyzer.ranges_of(unit);
    let range = ranges.first()?;
    Some(CodeQuerySourceSpan {
        path: unit
            .source()
            .rel_path()
            .to_string_lossy()
            .replace('\\', "/"),
        range: render::render_source_range(
            analyzer,
            unit.source(),
            range,
            &mut PipelineRenderCache::default(),
        ),
        start_byte: range.start_byte,
        end_byte: range.end_byte,
    })
}

pub(super) fn project_hierarchy_declaration(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    indexed: &mut IndexedDeclarations,
    omissions: &mut BTreeMap<(Language, &'static str), usize>,
    exhausted: &mut bool,
) -> Option<DeclarationValue> {
    let value = indexed.get(analyzer, unit);
    if value.is_none() {
        record_semantic_omission(
            omissions,
            unit,
            "a related hierarchy declaration had no exact indexed range",
        );
        *exhausted = true;
    }
    value
}

pub(super) struct HierarchyWork {
    unit: CodeUnit,
    depth: usize,
    path_tail: Option<usize>,
}

pub(super) struct HierarchyPathNode {
    value: DeclarationValue,
    parent: Option<usize>,
}

pub(super) fn hierarchy_path_contains(
    paths: &[HierarchyPathNode],
    mut tail: Option<usize>,
    root: &CodeUnit,
    candidate: &CodeUnit,
    work: &mut usize,
    max_work: usize,
) -> Option<bool> {
    if *work >= max_work {
        return None;
    }
    *work += 1;
    if candidate == root {
        return Some(true);
    }
    while let Some(index) = tail {
        if *work >= max_work {
            return None;
        }
        *work += 1;
        let node = &paths[index];
        if &node.value.unit == candidate {
            return Some(true);
        }
        tail = node.parent;
    }
    Some(false)
}

pub(super) fn hierarchy_trace_values(
    paths: &[HierarchyPathNode],
    tail: usize,
    depth: usize,
) -> Vec<PipelineTraceValue> {
    super::parent_path_values(tail, depth, |index| {
        let node = &paths[index];
        (
            PipelineTraceValue::Declaration(node.value.clone()),
            node.parent,
        )
    })
}

pub(super) fn semantic_row_seed_generations_current(
    semantic: &mut SemanticQueryContext<'_>,
    row: &PipelineRow,
) -> bool {
    row.traces
        .iter()
        .all(|trace| semantic.seed_generation_is_current(&trace.seed))
}

pub(super) fn is_type_declaration(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> bool {
    unit.is_class()
        || analyzer
            .type_hierarchy_provider()
            .is_some_and(|provider| provider.supports_type_hierarchy(unit))
}

pub(super) fn record_semantic_omission(
    omissions: &mut BTreeMap<(Language, &'static str), usize>,
    unit: &CodeUnit,
    reason: &'static str,
) {
    let language = crate::analyzer::common::language_for_file(unit.source());
    *omissions.entry((language, reason)).or_default() += 1;
}

pub(super) fn append_semantic_omission_diagnostics(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    step: &QueryStep,
    omissions: BTreeMap<(Language, &'static str), usize>,
) {
    for ((language, reason), count) in omissions {
        diagnostics.push(incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticResultsOmitted,
            brokk_bifrost_rql::Incompleteness::Content,
            language.config_label(),
            brokk_bifrost_core::bounded_prose!(
                "{} omitted {count} input{} because {reason}",
                step.label(),
                if count == 1 { "" } else { "s" }
            ),
            Vec::new(),
        ));
    }
}

/// Report an input withheld because `enclosing_declaration_value` gave no
/// owner. `incompleteness` is the cause that lookup returned: Content for
/// a certified tie, Operational(Provider) for a declaration without an
/// indexed range.
pub(super) fn report_unproven_enclosing_owner(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut guarded_paths::DiagnosticSink,
    language: Language,
    step: &str,
    incompleteness: Incompleteness,
) {
    let reason = if incompleteness == Incompleteness::Content {
        "its enclosing declaration is not proven unique"
    } else {
        "a declaration in its file had no exact indexed range"
    };
    guarded_paths::push_once(
        diagnostics,
        sink,
        incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticResultsOmitted,
            incompleteness,
            language.config_label(),
            brokk_bifrost_core::bounded_prose!("{step} omitted input because {reason}"),
            Vec::new(),
        ),
    );
}

#[derive(Default)]
pub(super) struct EnclosingDeclarationIndex {
    pub(super) exact: Vec<DeclarationValue>,
    pub(super) projection_omitted: bool,
    pub(super) placement_stop:
        Option<brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop>,
    completeness_gap: Option<(&'static str, Incompleteness)>,
    omission_reported: bool,
    ambiguities_reported: HashSet<Vec<usize>>,
}

enum EnclosingDeclaration {
    None,
    Unique(usize),
    Tied(Vec<usize>),
}

impl EnclosingDeclarationIndex {
    pub(super) fn for_file(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> Self {
        let scope = crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let mut declarations = Self::default();
        for unit in analyzer.get_declarations(file) {
            declarations.retain(unit.clone(), analyzer.ranges_of(&unit));
        }
        if let Some(stop) = scope.captured_rust_placement_stop() {
            declarations.placement_stop = Some(stop);
            declarations.projection_omitted = true;
        }
        declarations.sort();
        declarations
    }

    pub(super) fn retain(&mut self, unit: CodeUnit, ranges: impl IntoIterator<Item = Range>) {
        if unit.is_synthetic() || unit.is_file_scope() {
            return;
        }
        let mut retained = false;
        for range in ranges {
            retained = true;
            self.exact.push(DeclarationValue::new(unit.clone(), range));
        }
        if !retained {
            self.projection_omitted = true;
        }
    }

    pub(super) fn sort(&mut self) {
        self.exact.sort_by(|left, right| {
            let left_span = left.range.end_byte.saturating_sub(left.range.start_byte);
            let right_span = right.range.end_byte.saturating_sub(right.range.start_byte);
            left_span
                .cmp(&right_span)
                .then_with(|| left.unit.cmp(&right.unit))
                .then_with(|| left.range.start_byte.cmp(&right.range.start_byte))
                .then_with(|| left.range.end_byte.cmp(&right.range.end_byte))
        });
        // Equal values (same unit and range) share every sort key, so they
        // are adjacent here; one pass leaves each declaration once and keeps
        // lookups linear in the equal-width band.
        self.exact.dedup();
    }

    // The index is sorted by span and deduplicated. Scan the whole
    // minimum-width band, including overlapping equal-width ranges.
    fn enclosing_candidates(&self, range: Range, exact: bool) -> Vec<usize> {
        let mut candidates = Vec::new();
        let mut width = None;
        for (position, declaration) in self.exact.iter().enumerate() {
            let span = declaration
                .range
                .end_byte
                .saturating_sub(declaration.range.start_byte);
            if width.is_some_and(|smallest| span > smallest) {
                break;
            }
            let matches = if exact {
                declaration.range.start_byte == range.start_byte
                    && declaration.range.end_byte == range.end_byte
            } else {
                declaration.range.start_byte <= range.start_byte
                    && declaration.range.end_byte >= range.end_byte
            };
            if matches {
                width = Some(span);
                candidates.push(position);
            }
        }
        candidates
    }

    fn resolve_enclosing(&self, seed: Option<&SeedMatch>, range: Range) -> EnclosingDeclaration {
        let decorator_range = seed
            .and_then(decorator_owner_range)
            .filter(|owner| !self.exact_candidates(*owner).is_empty());
        let mut candidates =
            self.enclosing_candidates(decorator_range.unwrap_or(range), decorator_range.is_some());
        if candidates.len() > 1
            && let Some(seed) = seed
            && let Some(name) = projected_binding_name(seed, self)
        {
            let matching: Vec<_> = candidates
                .iter()
                .copied()
                .filter(|position| self.exact[*position].unit.identifier() == name)
                .collect();
            if !matching.is_empty() {
                candidates = matching;
            }
        }
        if candidates.len() > 1 {
            let is_ancestor = |parent: usize, child: usize| {
                let parent = &self.exact[parent];
                let child = &self.exact[child];
                if parent.range != child.range || !parent.unit.at_same_rust_placement(&child.unit) {
                    return false;
                }
                let mut name = child.unit.fq().parent();
                while let Some(current) = name {
                    if current == *parent.unit.fq() {
                        return true;
                    }
                    name = current.parent();
                }
                false
            };
            if let Some(seed) = seed
                && decorator_range.is_none()
            {
                let fact = seed.facts.node(seed.fact_match.node);
                let matching: Vec<_> = candidates
                    .iter()
                    .copied()
                    .filter(|position| {
                        let declaration = &self.exact[*position];
                        fact.range == declaration.range
                            && ((fact.kind == NormalizedKind::Module
                                && declaration.unit.is_module())
                                || (fact.kind == NormalizedKind::Class
                                    && declaration.unit.is_class())
                                || (fact.satisfies_kind(NormalizedKind::Callable)
                                    && declaration.unit.is_callable()))
                    })
                    .collect();
                if let [selected] = matching.as_slice()
                    && candidates
                        .iter()
                        .all(|other| *other == *selected || is_ancestor(*selected, *other))
                {
                    return EnclosingDeclaration::Unique(*selected);
                }
            }
            candidates = candidates
                .iter()
                .copied()
                .filter(|parent| !candidates.iter().any(|child| is_ancestor(*parent, *child)))
                .collect();
        }
        match candidates.as_slice() {
            [] => EnclosingDeclaration::None,
            [position] => EnclosingDeclaration::Unique(*position),
            _ => EnclosingDeclaration::Tied(candidates),
        }
    }

    #[cfg(test)]
    pub(super) fn enclosing(&self, range: Range) -> Option<DeclarationValue> {
        match self.resolve_enclosing(None, range) {
            EnclosingDeclaration::Unique(position) => Some(self.exact[position].clone()),
            _ => None,
        }
    }

    /// Every distinct indexed declaration whose byte range is exactly
    /// `range`. Several declarations can share one range: C++ comma
    /// declarators, Scala `val a, b = ...`, or one Rust file mounted as two
    /// modules, whose placed units share the physical range. The caller
    /// decides what a tie means; none may take an arbitrary one (#17266).
    ///
    /// Equal-range declarations need not be adjacent in the sorted index
    /// (another range of the same width can sort between them), so this
    /// filters the whole equal-width band.
    pub(super) fn exact_candidates(&self, range: Range) -> Vec<&DeclarationValue> {
        let width = range.end_byte.saturating_sub(range.start_byte);
        let span = |declaration: &DeclarationValue| {
            declaration
                .range
                .end_byte
                .saturating_sub(declaration.range.start_byte)
        };
        let mut candidates: Vec<&DeclarationValue> = Vec::new();
        for declaration in self
            .exact
            .iter()
            .skip_while(|declaration| span(declaration) < width)
            .take_while(|declaration| span(declaration) == width)
        {
            if declaration.range.start_byte == range.start_byte
                && declaration.range.end_byte == range.end_byte
            {
                candidates.push(declaration);
            }
        }
        candidates
    }

    /// The one callable declaration at exactly `range`, or `None` when there
    /// is none or several share the range. A same-range non-callable (a
    /// class or module) cannot be a callable fact's declaration.
    fn unique_exact_callable(&self, range: Range) -> Option<&DeclarationValue> {
        let mut callables = self
            .exact_candidates(range)
            .into_iter()
            .filter(|declaration| declaration.unit.is_callable());
        match (callables.next(), callables.next()) {
            (Some(declaration), None) => Some(declaration),
            _ => None,
        }
    }
}

/// Resolution's answer for every selection of `file` whose call-ness depends
/// on the member it resolves to (Scala's `entry.getName`, #9479).
///
/// Each candidate is one `FieldAccess` fact the language hook names. Its
/// member leaf is resolved through the query-local call-target cache: a
/// member proven callable makes the selection a call, a member proven to be
/// a field, value, type or package makes it a field read, and anything the
/// resolver did not decide stays undecided so matching reports it incomplete.
/// Nothing is retained after the query.
pub(super) fn selection_applications_for_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    facts: &FileFacts,
    bindings: &mut CallBindingCache,
    owned_calls: Option<&OwnedCallAnchors>,
    #[cfg(any(test, feature = "test-support"))] candidate_probe: Option<&CallBindingCandidateProbe>,
    cancellation: Option<&CancellationToken>,
) -> super::super::matcher::SelectionApplications {
    use super::super::matcher::SelectionApplication;
    let mut applications = super::super::matcher::SelectionApplications::default();
    let language = crate::analyzer::common::language_for_file(file);
    if !crate::analyzer::languages::language_knowledge(language)
        .is_some_and(|knowledge| knowledge.has_resolution_decided_applications())
    {
        return applications;
    }
    let selections = facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, node)| {
            node.kind == NormalizedKind::FieldAccess
                && owned_calls.is_none_or(|owned| owned.contains(file, node.range))
        })
        .map(|(id, node)| {
            (
                u32::try_from(id).expect("facts arena node IDs fit u32"),
                node.range,
            )
        })
        .collect::<Vec<_>>();
    if selections.is_empty() {
        return applications;
    }
    let Some(tree) = parse_tree_for_language(file, language, facts.source()) else {
        for (id, _) in selections {
            applications.insert(id, SelectionApplication::Undecided);
        }
        return applications;
    };
    let members = selections
        .into_iter()
        .filter_map(|(id, range)| Some((id, selection_member_range(file, &tree, range)?)))
        .collect::<Vec<_>>();
    #[cfg(any(test, feature = "test-support"))]
    if let Some(probe) = candidate_probe {
        probe.record(members.len());
    }
    let mut selected = members
        .iter()
        .map(|(_, member)| *member)
        .collect::<Vec<_>>();
    selected.sort();
    selected.dedup();
    bindings.prefetch_call_targets_in_file(analyzer, file, selected.iter().copied(), cancellation);
    let batch = bindings.selected_call_batch(file, &selected);
    for (id, member) in members {
        applications.insert(
            id,
            bindings
                .resolved_selected_call_target(analyzer, file, member, batch.as_ref(), cancellation)
                .map_or(SelectionApplication::Undecided, |target| {
                    selection_application_of(&target)
                }),
        );
    }
    applications
}

/// Resolution's answer for the one selection fact `node`, or `None` when it
/// is not a resolution-decided selection. Single rows (a `call_shape` input)
/// parse their own tree; whole-file matching uses
/// [`selection_applications_for_file`].
pub(super) fn selection_application_at(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    facts: &FileFacts,
    node: u32,
    bindings: &mut CallBindingCache,
    cancellation: Option<&CancellationToken>,
) -> Option<super::super::matcher::SelectionApplication> {
    let language = crate::analyzer::common::language_for_file(file);
    let fact = facts.node(node);
    if fact.kind != NormalizedKind::FieldAccess
        || !crate::analyzer::languages::language_knowledge(language)
            .is_some_and(|knowledge| knowledge.has_resolution_decided_applications())
    {
        return None;
    }
    let Some(tree) = parse_tree_for_language(file, language, facts.source()) else {
        return Some(super::super::matcher::SelectionApplication::Undecided);
    };
    let member = selection_member_range(file, &tree, fact.range)?;
    Some(resolved_selection_application(
        analyzer,
        file,
        member,
        bindings,
        cancellation,
    ))
}

/// The member leaf of the resolution-decided selection spelled exactly at
/// `range`, or `None` when no such selection is there.
fn selection_member_range(
    file: &ProjectFile,
    tree: &tree_sitter::Tree,
    range: Range,
) -> Option<Range> {
    let language = crate::analyzer::common::language_for_file(file);
    let node =
        brokk_bifrost_core::analyzer::tree_walk::node_for_exact_range(tree.root_node(), &range)?;
    crate::analyzer::usages::get_definition::call_sites::resolution_decided_application(
        node, language,
    )
    .map(brokk_bifrost_core::analyzer::usages::reference_site::node_range)
}

fn resolved_selection_application(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    member: Range,
    bindings: &mut CallBindingCache,
    cancellation: Option<&CancellationToken>,
) -> super::super::matcher::SelectionApplication {
    bindings
        .resolved_call_target(analyzer, file, member, cancellation)
        .map_or(
            super::super::matcher::SelectionApplication::Undecided,
            |target| selection_application_of(&target),
        )
}

fn selection_application_of(
    target: &crate::analyzer::usages::get_definition::CallTargetLookupOutcome,
) -> super::super::matcher::SelectionApplication {
    use super::super::matcher::SelectionApplication;
    let outcome = &target.outcome;
    // An exact external call proof selects one callable member by itself; the
    // navigation status beside it describes the external boundary it crosses.
    if target.exact_external_call.is_some() || target.selection_callable {
        return SelectionApplication::Call;
    }
    if outcome.status != DefinitionLookupStatus::Resolved {
        return SelectionApplication::Undecided;
    }
    // No definition, or a mix of callables and values, decides nothing.
    let definitions = &outcome.definitions;
    let decided = !definitions.is_empty();
    if decided && definitions.iter().all(CodeUnit::is_function) {
        SelectionApplication::Call
    } else if decided && !definitions.iter().any(CodeUnit::is_function) {
        SelectionApplication::NotCall
    } else {
        SelectionApplication::Undecided
    }
}

/// Exact-range lookup from a callable fact onto persisted signature metadata.
fn match_instantiated_type(
    actual: &brokk_bifrost_analysis::analyzer::usages::call_conversion::RustProjectedType,
    expected: &crate::query::InstantiatedType,
    path: Vec<usize>,
) -> (Option<bool>, Vec<Vec<usize>>) {
    use crate::query::{CallIdentity, ResolvedCallIdentityKind};
    use brokk_bifrost_analysis::analyzer::usages::call_conversion::RustProjectedType;
    let mut reads = vec![path.clone()];
    let (kind, identity, arguments) = match actual {
        RustProjectedType::Declaration(declaration) => (
            ResolvedCallIdentityKind::WorkspaceDeclaration,
            declaration.declaration_id().to_string(),
            &[][..],
        ),
        RustProjectedType::AppliedDeclaration {
            declaration,
            arguments,
        } => (
            ResolvedCallIdentityKind::WorkspaceDeclaration,
            declaration.declaration_id().to_string(),
            arguments.as_slice(),
        ),
        // An intrinsic proves std coercion, not a model declaration identity.
        RustProjectedType::StdIntrinsic { .. } => return (None, reads),
        RustProjectedType::Model {
            symbol, arguments, ..
        } => (
            ResolvedCallIdentityKind::ActiveSemanticModel,
            symbol.clone(),
            arguments.as_slice(),
        ),
        _ => return (None, reads),
    };
    let matches = if expected.resolved_identities.is_empty() {
        match &expected.identity {
            CallIdentity::Qualified {
                resolved: Some(resolved),
                ..
            } => resolved.kind == kind && resolved.identity == identity,
            CallIdentity::Stable(stable) => stable == &identity,
            _ => return (None, reads),
        }
    } else {
        expected
            .resolved_identities
            .iter()
            .any(|candidate| candidate.kind == kind && candidate.identity == identity)
    };
    if !matches {
        return (Some(false), reads);
    }
    // Canonical nominal arguments include defaults and Unknown leaves for
    // existing unproved components. An absent declared slot is a proven mismatch;
    // deciding it requires only the nominal head's evidence.
    if expected.arguments.len() > arguments.len() {
        return (Some(false), reads);
    }
    let mut complete = true;
    for (index, expected) in expected.arguments.iter().enumerate() {
        let mut child_path = path.clone();
        child_path.push(index);
        let actual = &arguments[index];
        let (matched, child_reads) = match_instantiated_type(actual, expected, child_path);
        if matched == Some(false) {
            reads.truncate(1);
            reads.extend(child_reads);
            return (Some(false), reads);
        }
        if matched.is_none() {
            complete = false;
        }
        reads.extend(child_reads);
    }
    (complete.then_some(true), reads)
}

pub(super) struct FileCallableSignatureOracle<'a> {
    analyzer: &'a dyn IAnalyzer,
    index: EnclosingDeclarationIndex,
    file: ProjectFile,
    sources: brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionCache,
}

impl<'a> FileCallableSignatureOracle<'a> {
    pub(super) fn for_file(analyzer: &'a dyn IAnalyzer, file: &ProjectFile) -> Self {
        Self {
            analyzer,
            index: EnclosingDeclarationIndex::for_file(analyzer, file),
            file: file.clone(),
            sources: Default::default(),
        }
    }
}

impl CallableSignatureOracle for FileCallableSignatureOracle<'_> {
    fn qualifying_type_matches(
        &self,
        range: Range,
        expected: &crate::query::InstantiatedType,
    ) -> Option<bool> {
        // The final matcher verdict, rather than an optional native probe,
        // publishes incompleteness. All deciding read keys still reach its ledger.
        let _scope = crate::analyzer::AnalyzerQueryScope::for_advisory_read(self.analyzer);
        let parsed = self.sources.source(self.analyzer, &self.file)?;
        let call = parsed
            .tree
            .root_node()
            .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
        if call.byte_range() != (range.start_byte..range.end_byte) {
            return None;
        }
        let language = crate::analyzer::common::language_for_file(&self.file);
        let support = crate::analyzer::languages::language_support(language)?;
        match support.call_qualifying_type(
            self.analyzer,
            &self.sources,
            &self.file,
            &parsed.source,
            call,
        ) {
            Ok(Some(proof)) => {
                let (matched, paths) = match_instantiated_type(&proof.ty, expected, Vec::new());
                proof.replay(self.analyzer, &paths);
                matched
            }
            Ok(None) => Some(false),
            Err(_) => None,
        }
    }

    fn lookup(&self, range: Range) -> Option<CallableSignatureFacts> {
        // The matcher asks only about a Callable fact, so a callable
        // declaration at the range excludes same-range non-callables. When
        // several declarations remain (two Rust mounts, C++ `int f(int),
        // g(char);`), keep each recorded fact only where every one agrees. A
        // disagreement leaves that fact unrecorded, so only a constraint on
        // it is unanswered (#17266).
        let candidates = self.index.exact_candidates(range);
        let callables = candidates
            .iter()
            .copied()
            .filter(|declaration| declaration.unit.is_callable())
            .collect::<Vec<_>>();
        let candidates = if callables.is_empty() {
            candidates
        } else {
            callables
        };
        let mut candidates = candidates.into_iter();
        let mut agreed = self.signature_facts(&candidates.next()?.unit);
        for declaration in candidates {
            let facts = self.signature_facts(&declaration.unit);
            if (facts.modifiers_recorded, facts.visibility)
                != (agreed.modifiers_recorded, agreed.visibility)
            {
                agreed.modifiers_recorded = false;
                agreed.visibility = None;
            }
            if facts.parameter_types != agreed.parameter_types {
                agreed.parameter_types = None;
            }
        }
        Some(agreed)
    }
}

impl FileCallableSignatureOracle<'_> {
    fn signature_facts(&self, unit: &CodeUnit) -> CallableSignatureFacts {
        let entries = self.analyzer.signature_metadata(unit);
        // The metadata lookup keys on the whole CodeUnit, including its
        // signature, so overloads with distinct signatures have separate
        // entries. It still returns a list. Read every callable fact from one
        // entry so visibility and parameter types cannot describe two
        // different declarations.
        let Some(recorded) = entries.iter().find(|entry| {
            entry.callable_modifiers_recorded() || entry.callable_parameter_types().is_some()
        }) else {
            return CallableSignatureFacts {
                modifiers_recorded: false,
                visibility: None,
                parameter_types: None,
            };
        };
        CallableSignatureFacts {
            modifiers_recorded: recorded.callable_modifiers_recorded(),
            visibility: recorded.callable_declared_visibility(),
            parameter_types: recorded.callable_parameter_types().map(<[String]>::to_vec),
        }
    }
}

/// Whether a member declaration in `language` can be owned by a type
/// declaration that is not its lexical structural ancestor, possibly in
/// another file.
///
/// Rust writes an inherent or trait `impl` apart from the type it implements.
/// C++ defines a member out of line (`long PriceCalculator::total() {...}`)
/// apart from the class body that declares it, usually in another file
/// (#3458). Declaration extraction reads the owner from structure in both
/// cases: the impl item's `type` field, and the qualified declarator's scope.
/// An owner name is then not a sound source anchor for the member's file
/// either, because an alias can spell the owner.
pub(super) use brokk_bifrost_rql_api::structural::search::declaration_owner_may_be_non_lexical;

/// The declaration owner of a member whose owner is not always a lexical
/// structural ancestor (see [`declaration_owner_may_be_non_lexical`]).
/// `parent_of` resolves the member's structured owner identity back to the
/// exact workspace declaration. This oracle joins that declaration to its own
/// normalized fact so `inside-decl` can apply the ordinary pattern verifier.
pub(super) struct NonLexicalDeclarationOwnerOracle<'a> {
    analyzer: &'a dyn IAnalyzer,
    declarations: EnclosingDeclarationIndex,
}

impl<'a> NonLexicalDeclarationOwnerOracle<'a> {
    pub(super) fn for_file(analyzer: &'a dyn IAnalyzer, file: &ProjectFile) -> Self {
        Self {
            analyzer,
            declarations: EnclosingDeclarationIndex::for_file(analyzer, file),
        }
    }

    fn non_lexical_owner(&self, member: &CodeUnit) -> Option<CodeUnit> {
        self.analyzer
            .parent_of(member)
            .filter(CodeUnit::is_class)
            .filter(|owner| {
                declaration_owner_may_be_non_lexical(crate::analyzer::common::language_for_file(
                    owner.source(),
                ))
            })
    }

    /// The one non-lexical owner of the declaration at exactly `range`:
    /// `Ok(None)` when no declaration there has one, `Err(())` when several
    /// declarations share the range and their owners are not proven to be
    /// one declaration (#17266).
    fn owner_at(&self, range: Range) -> Result<Option<CodeUnit>, ()> {
        let members = self.declarations.exact_candidates(range);
        let owners = members
            .iter()
            .map(|member| self.non_lexical_owner(&member.unit))
            .collect::<Vec<_>>();
        let Some(first) = owners.first() else {
            return Ok(None);
        };
        if owners.iter().all(Option::is_none) {
            return Ok(None);
        }
        // Two placements of one physical member can have different owners
        // that `parent_of` resolves by rendered name to one first definition,
        // so equal answers do not prove one owner there. A member without an
        // owner is no evidence for another candidate's owner either.
        let placements_tie = members.iter().enumerate().any(|(index, member)| {
            members[index + 1..]
                .iter()
                .any(|other| member.unit.physical_unit() == other.unit.physical_unit())
        });
        if placements_tie || owners.iter().any(|owner| owner != first) {
            return Err(());
        }
        Ok(first.clone())
    }
}

impl DeclarationOwnerOracle for NonLexicalDeclarationOwnerOracle<'_> {
    fn owner_matches(
        &self,
        declaration: Range,
        pattern: &Pattern,
        captures: &mut Vec<super::super::matcher::CaptureBinding>,
        examined_facts: &mut u64,
        incomplete: &super::super::matcher::CallableSignatureIncomplete,
        cancellation: Option<&CancellationToken>,
        max_examined_facts: u64,
    ) -> Option<bool> {
        let Some(owner) = self.owner_at(declaration).ok()? else {
            return Some(false);
        };
        let language = crate::analyzer::common::language_for_file(owner.source());
        let Some((facts, recorded_argument_modes)) = self
            .analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == language)
            .and_then(|provider| {
                let modes = provider.structural_recorded_argument_modes();
                provider
                    .structural_facts(owner.source())
                    .map(|facts| (facts, modes))
            })
        else {
            return Some(false);
        };
        let signature_oracle = pattern
            .constrains_callable_signature()
            .then(|| FileCallableSignatureOracle::for_file(self.analyzer, owner.source()));
        let signature_oracle = signature_oracle
            .as_ref()
            .map(|oracle| oracle as &dyn CallableSignatureOracle);
        let _owner_gap_file = incomplete.gap_site_file(owner.source());
        let owner_ranges = self.analyzer.ranges_of(&owner);
        for node in exact_declaration_fact_nodes(&facts, &owner_ranges) {
            if super::super::matcher::match_owner_pattern(
                pattern,
                &facts,
                node,
                captures,
                super::super::matcher::PatternEvalInputs {
                    examined_facts,
                    cancellation,
                    max_examined_facts,
                    oracle: signature_oracle,
                    selection_applications: None,
                    local_value_oracle: None,
                    incomplete,
                    recorded_argument_modes,
                },
            ) {
                return Some(true);
            }
        }
        Some(false)
    }
}

pub(super) fn seed_range(seed: &SeedMatch) -> Range {
    seed_node_range(seed, seed.fact_match.node)
}

/// The byte and line range of fact node `node` in `seed`'s file.
pub(super) fn seed_node_range(seed: &SeedMatch, node: u32) -> Range {
    let fact = seed.facts.node(node);
    let span = fact.span();
    Range {
        start_byte: span.start_byte,
        end_byte: span.end_byte,
        start_line: fact.range.start_line,
        end_line: fact.range.end_line,
    }
}

fn declaration_index_for_file<'a>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    declarations_by_file: &'a mut HashMap<ProjectFile, EnclosingDeclarationIndex>,
) -> &'a EnclosingDeclarationIndex {
    declarations_by_file
        .entry(file.clone())
        .or_insert_with(|| EnclosingDeclarationIndex::for_file(analyzer, file))
}

pub(super) fn declaration_index_for_seed<'a>(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    declarations_by_file: &'a mut HashMap<ProjectFile, EnclosingDeclarationIndex>,
) -> &'a EnclosingDeclarationIndex {
    declaration_index_for_file(analyzer, &seed.file, declarations_by_file)
}

/// The file and source range of a located row: any row kind in
/// `ENCLOSING_DECL_INPUT_KINDS`. `None` for other row kinds.
///
/// A function, not one match arm per row kind inside the step executor, for
/// the stack-frame reason `file_of_pipeline_value` documents (#11691).
pub(super) fn located_range_of_pipeline_value(
    value: &PipelineValue,
) -> Option<(&ProjectFile, Range)> {
    match value {
        PipelineValue::StructuralMatch(seed) => {
            Some((&seed.file, seed.fact_match.effective_range(&seed.facts)))
        }
        PipelineValue::ReceiverAnalysis(value)
        | PipelineValue::MemberTargetAnalysis(value)
        | PipelineValue::ReceiverOutcome(value) => {
            Some((&value.report.site.file, value.report.site.range))
        }
        PipelineValue::ReceiverEvidence(value) => Some((
            &value.receiver.report.site.file,
            value.receiver.report.site.range,
        )),
        PipelineValue::CallShape(value) => {
            Some((&value.report.outcome.file, value.report.outcome.range))
        }
        PipelineValue::DispatchOutcome(value) => Some((&value.file, value.range)),
        PipelineValue::CallableApplicability(value) => {
            Some((&value.occurrence.file, value.occurrence.range))
        }
        PipelineValue::OverloadSelection(value) => {
            Some((&value.occurrence.file, value.occurrence.range))
        }
        PipelineValue::MemberSelection(value) => {
            Some((&value.occurrence.file, value.occurrence.range))
        }
        PipelineValue::JsxAttributeValue(value) => Some((
            &value.seed.file,
            seed_node_range(&value.seed, value.value_node),
        )),
        PipelineValue::PointsToCandidate(value) => Some((&value.file, value.range)),
        PipelineValue::AssignmentRelation(value) => Some((&value.file, value.range)),
        PipelineValue::CallResultContract(value) => Some((&value.file, value.range)),
        PipelineValue::CallResultObligation(value) => Some((&value.file, value.range)),
        PipelineValue::Binding(value) => Some((&value.file, value.row().range)),
        PipelineValue::QualifiedPath(value) => Some((&value.file, value.row().range)),
        PipelineValue::PathSegment(value) => Some((&value.file, value.row().range)),
        PipelineValue::BranchRelation(value) => Some((&value.file, value.anchor)),
        PipelineValue::Directive(value) => Some((&value.file, value.anchor)),
        PipelineValue::CppExpression(value) => Some((&value.file, value.anchor)),
        PipelineValue::LoopRelation(value) => Some((&value.file, value.anchor)),
        PipelineValue::FailureHandlerState(value) => Some((&value.file, value.anchor)),
        PipelineValue::StatementReachability(value) => Some((&value.file, value.anchor)),
        PipelineValue::PendingCleanupFlow(value) => Some((&value.file, value.anchor)),
        PipelineValue::PythonRuleFact(value) => Some((&value.file, value.anchor)),
        PipelineValue::DispatchTarget(target) => Some((target.file(), target.site.range)),
        PipelineValue::ReferenceSite(site) => Some((&site.file, site.range)),
        PipelineValue::CallSite(site) => Some((&site.0.file, site.0.range)),
        PipelineValue::ExpressionSite(site) => Some((&site.call_site.0.file, site.range)),
        PipelineValue::FieldWriteValue(value) => Some((
            &value.seed.file,
            seed_node_range(&value.seed, value.rhs_node),
        )),
        PipelineValue::FieldWrite(value) => Some((&value.file, value.range)),
        PipelineValue::FieldRead(value) => Some((&value.file, value.range)),
        PipelineValue::RuntimeKeyedReadValue(value) => Some((&value.file, value.range)),
        PipelineValue::Occurrence(value) => Some((value.file(), value.row.range)),
        PipelineValue::LiteralOccurrence(value) => Some((&value.file, value.source_range)),
        PipelineValue::DecoratedParameter(value) => Some((&value.file, value.range)),
        _ => None,
    }
}

/// Why a located row's enclosing declaration is unknown rather than proven,
/// or `None` when the file's declaration facts are complete.
///
/// The typed declaration inventory has already established availability.
/// A found declaration does not certify the smallest one
/// either: a partial parse can drop an inner declaration while an outer one
/// still encloses the row, and an index that dropped a declaration for lack
/// of a range has the same hole. So each condition makes the answer unknown
/// whether or not a declaration was found: the index dropped a declaration or
/// the file's parse ended in an unclosed construct.
pub(super) fn enclosing_declaration_gap(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    index: &EnclosingDeclarationIndex,
) -> Option<(&'static str, Incompleteness)> {
    if index.placement_stop.is_some() {
        return Some((
            "Rust declaration placement is unpublished",
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    }
    if index.projection_omitted {
        return Some((
            "a real declaration in the row's file had no exact indexed range",
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    }
    // Batch membership filters ownership before resolving content identity;
    // MultiAnalyzer::is_analyzed also probes non-owning delegates.
    if !analyzer
        .retain_analyzed(std::slice::from_ref(file))
        .contains(file)
    {
        return Some((
            "the row's file has no indexed declaration facts",
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ));
    }
    // Ordinary parser recovery can still discard declarations while reporting
    // Complete; the missing analyzer signal is tracked in #13949.
    if analyzer.parse_completeness(file)
        == brokk_bifrost_core::analyzer::model::ParseCompleteness::Partial
    {
        return Some((
            "the row's file parsed only partially, so its declarations are incomplete",
            Incompleteness::Content,
        ));
    }
    None
}

// Content omissions have an exhaustive file proof. Operational gaps remain
// globally attributed by the receipt contract even though their row is local.
fn enclosing_owner_gap_diagnostic(
    file: &ProjectFile,
    cause: Incompleteness,
    language: &'static str,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
) -> CodeQueryDiagnostic {
    let path = WorkspaceRelativePath::try_from_path(file.rel_path()).ok();
    if cause == Incompleteness::Content {
        brokk_bifrost_rql_api::structural::results::incomplete_file_gap_diagnostic(
            CodeQueryDiagnosticCode::SemanticResultsOmitted,
            language,
            message,
            path,
        )
    } else {
        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: cause,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language,
            message,
            exhausted_roots: Vec::new(),
            withheld_rows_path: path.map(|path| path.as_str().to_owned()),
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        })
    }
}

/// Return only a proven smallest owner. A file-local gap withholds this row
/// and reports incompleteness without stopping other rows or later steps.
pub(super) fn enclosing_declaration_of_located_row(
    analyzer: &dyn IAnalyzer,
    value: &PipelineValue,
    declarations_by_file: &mut HashMap<ProjectFile, EnclosingDeclarationIndex>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Option<DeclarationValue> {
    let (file, range) = located_range_of_pipeline_value(value)?;
    // This map belongs to one enclosing_decl step. Other steps use the
    // range-only builder and never pay for these completeness reads.
    let index = declarations_by_file.entry(file.clone()).or_insert_with(|| {
        let scope = crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        // Certify this selected reading without workspace inventory,
        // alternate header readings or synthetic macro composition.
        // Package-identity authority and file receipts stay producer-owned.
        let mut declarations = EnclosingDeclarationIndex::default();
        let answer = analyzer.selected_file_real_declarations(file);
        match answer {
            Ok(units) => {
                for (unit, ranges) in units {
                    declarations.retain(unit, ranges);
                }
                declarations.sort();
                declarations.completeness_gap =
                    enclosing_declaration_gap(analyzer, file, &declarations);
            }
            Err(reason) => {
                let unavailable = (
                    "the row's declaration inventory is unavailable",
                    Incompleteness::Operational(
                        reason
                            .execution_cause()
                            .unwrap_or(DiagnosticExecutionCause::Provider),
                    ),
                );
                declarations.completeness_gap = Some(if reason.execution_cause().is_some() {
                    unavailable
                } else {
                    enclosing_declaration_gap(analyzer, file, &declarations).unwrap_or(unavailable)
                });
            }
        }
        let reasons = scope.captured_read_incompleteness();
        let captured = reasons
            .iter()
            .find_map(|reason| reason.execution_cause())
            .map(Incompleteness::Operational)
            .or_else(|| {
                reasons
                    .iter()
                    .any(|reason| reason.invalidates_positive_evidence())
                    .then_some(Incompleteness::Operational(
                        DiagnosticExecutionCause::Provider,
                    ))
            })
            .or_else(|| (!reasons.is_empty()).then_some(Incompleteness::Content));
        if captured.is_some_and(|incompleteness| incompleteness.execution_cause().is_some()) {
            let reuse =
                brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::Other,
                );
            // dual-write: reuse
            analyzer.mark_execution_dependent();
            analyzer.join_reuse_verdict(reuse);
        }
        drop(scope);
        // A selected declaration may remain visible under a content gap, but
        // that does not prove its smallest enclosing owner. Conditional method
        // signatures can disagree above a shared body (#13921).
        if let Some(incompleteness) = captured
            && (incompleteness.execution_cause().is_some()
                || declarations.completeness_gap.is_none())
        {
            declarations.completeness_gap = Some((
                "the row's declaration proof has incomplete reads",
                incompleteness,
            ));
        }
        declarations
    });
    if let Some((reason, incompleteness)) = index.completeness_gap {
        if index.omission_reported {
            return None;
        }
        let path = rel_path_string(file);
        let diagnostic = enclosing_owner_gap_diagnostic(
            file,
            incompleteness,
            crate::analyzer::common::language_for_file(file).config_label(),
            brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!("enclosing_decl omitted input in {path} because {reason}"),
                format_args!("enclosing_decl omitted input because {reason}"),
                std::iter::once(&path),
            ),
        );
        diagnostics.push(diagnostic);
        index.omission_reported = true;
        return None;
    }
    let seed = match value {
        PipelineValue::StructuralMatch(seed) => Some(seed.as_ref()),
        _ => None,
    };
    match index.resolve_enclosing(seed, range) {
        EnclosingDeclaration::None => None,
        EnclosingDeclaration::Unique(position) => {
            let declaration = index.exact[position].clone();
            Some(match seed {
                Some(seed) => attach_exact_structural_kind(seed, declaration),
                None => declaration,
            })
        }
        EnclosingDeclaration::Tied(candidates) => {
            if !index.ambiguities_reported.contains(&candidates) {
                let evidence = candidates
                    .iter()
                    .map(|position| {
                        let declaration = &index.exact[*position];
                        (
                            declaration.unit.fq_name().to_string(),
                            declaration.unit.declaration_id().to_string(),
                            declaration.range,
                        )
                    })
                    .collect::<Vec<_>>();
                let path = rel_path_string(file);
                let diagnostic = enclosing_owner_gap_diagnostic(
                    file,
                    Incompleteness::Content,
                    crate::analyzer::common::language_for_file(file).config_label(),
                    brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                        format_args!(
                            "enclosing_decl omitted ambiguous input in {path}; equally small enclosing declarations (name, id, range): {evidence:?}"
                        ),
                        format_args!(
                            "enclosing_decl omitted ambiguous input; equally small enclosing declarations (name, id, range)"
                        ),
                        &evidence,
                    ),
                );
                diagnostics.push(diagnostic);
                index.ambiguities_reported.insert(candidates);
            }
            None
        }
    }
}

pub(super) fn enclosing_declaration_value(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    declarations_by_file: &mut HashMap<ProjectFile, EnclosingDeclarationIndex>,
) -> (Option<DeclarationValue>, Option<Incompleteness>) {
    let declarations = declaration_index_for_seed(analyzer, seed, declarations_by_file);
    let range = seed.fact_match.effective_range(&seed.facts);
    // A declaration dropped for lack of a range leaves the owner unknown
    // through the provider, not through a certified content gap (#12410).
    let projection_gap = declarations
        .projection_omitted
        .then_some(Incompleteness::Operational(
            DiagnosticExecutionCause::Provider,
        ));
    match declarations.resolve_enclosing(Some(seed), range) {
        EnclosingDeclaration::None => (None, projection_gap),
        EnclosingDeclaration::Unique(position) => (
            Some(attach_exact_structural_kind(
                seed,
                declarations.exact[position].clone(),
            )),
            projection_gap,
        ),
        EnclosingDeclaration::Tied(_) => (
            None,
            Some(projection_gap.unwrap_or(Incompleteness::Content)),
        ),
    }
}

/// Whether `seed` is, or lies in, a type declaration strictly inside `owner`,
/// the smallest indexed declaration around it. Such a type has no indexed
/// declaration, so `owner` cannot answer a question about it (#8315).
pub(super) fn unindexed_type_inside_owner(seed: &SeedMatch, owner: Range) -> bool {
    // An attribute precedes the item it belongs to, so start from that item.
    let attributed = decorator_owner_range(seed).and_then(|range| {
        seed.facts.nodes().iter().position(|fact| {
            fact.range == range && fact.satisfies_kind(NormalizedKind::Declaration)
        })
    });
    let mut current = Some(attributed.map_or(seed.fact_match.node, |index| index as u32));
    while let Some(index) = current {
        let fact = seed.facts.node(index);
        if fact.range.start_byte <= owner.start_byte && fact.range.end_byte >= owner.end_byte {
            return false;
        }
        if fact.satisfies_kind(NormalizedKind::Class) {
            return true;
        }
        current = fact.parent;
    }
    false
}

// Rust outer attributes precede their owner's indexed range. The structural
// decorator role, rather than lexical containment, identifies that range.
fn decorator_owner_range(seed: &SeedMatch) -> Option<Range> {
    if seed.facts.node(seed.fact_match.node).kind != NormalizedKind::Decorator
        || crate::analyzer::common::language_for_file(&seed.file) != Language::Rust
    {
        return None;
    }
    let mut owners = seed
        .facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(index, owner)| {
            owner.satisfies_kind(NormalizedKind::Declaration)
                && seed
                    .facts
                    .role_targets(*index as u32, Role::Decorator)
                    .any(|target| target.node == Some(seed.fact_match.node))
        })
        .map(|(_, owner)| owner.range)
        .collect::<Vec<_>>();
    owners.sort_by_key(|range| (range.start_byte, range.end_byte));
    owners.dedup_by_key(|range| (range.start_byte, range.end_byte));
    match owners.as_slice() {
        [range] => Some(*range),
        _ => None,
    }
}

// A projected multi-binder name is evidence only when no nested binding
// intervenes inside the candidate owner. This is shared by tie resolution and
// the pre-existing structural declaration projection.
fn projected_binding_name<'a>(
    seed: &'a SeedMatch,
    declarations: &EnclosingDeclarationIndex,
) -> Option<&'a str> {
    let fact = seed.facts.node(seed.fact_match.node);
    let name = ((fact.satisfies_kind(NormalizedKind::Declaration)
        || fact.satisfies_kind(NormalizedKind::Assignment))
        && fact.has_multiple_names())
    .then(|| {
        let reported = seed.fact_match.reported_range?;
        let reported_span = Span {
            start_byte: reported.start_byte,
            end_byte: reported.end_byte,
        };
        fact.name_spans()
            .any(|span| span == reported_span)
            .then(|| reported_span.text(seed.facts.source()))
    })
    .flatten()?;
    let owners =
        declarations.enclosing_candidates(seed.fact_match.effective_range(&seed.facts), false);
    (!owners.is_empty()
        && owners.iter().all(|position| {
            !has_binding_ancestor_within(
                &seed.facts,
                seed.fact_match.node,
                declarations.exact[*position].range,
            )
        }))
    .then_some(name)
}

fn has_binding_ancestor_within(facts: &FileFacts, node: u32, range: Range) -> bool {
    let mut parent = facts.node(node).parent;
    while let Some(ancestor_id) = parent {
        let ancestor = facts.node(ancestor_id);
        if ancestor.range.start_byte < range.start_byte || ancestor.range.end_byte > range.end_byte
        {
            break;
        }
        if ancestor.satisfies_kind(NormalizedKind::Declaration)
            || ancestor.satisfies_kind(NormalizedKind::Assignment)
        {
            return true;
        }
        parent = ancestor.parent;
    }
    false
}

/// Resolve a source's actual structured callable owner. Certification cannot
/// borrow an outer indexed declaration when the true owner has no projection.
pub(super) fn certified_source_declaration_value(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    declarations_by_file: &mut HashMap<ProjectFile, EnclosingDeclarationIndex>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    reuse: &mut ReuseVerdict,
) -> Option<DeclarationValue> {
    let mut charge = || {
        if cancellation.is_some_and(CancellationToken::is_cancelled)
            || budget.fact_nodes.saturating_add(budget.examined_references) >= limits.max_fact_nodes
        {
            analyzer.mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
            return false;
        }
        budget.fact_nodes += 1;
        true
    };
    let declarations = declaration_index_for_seed(analyzer, seed, declarations_by_file);
    let fact = seed.facts.node(seed.fact_match.node);
    let owner = if fact.kind == NormalizedKind::Decorator {
        let mut owner: Option<Range> = None;
        for (id, callable) in seed.facts.nodes().iter().enumerate() {
            if !charge() {
                return None;
            }
            if !callable.kind.satisfies(NormalizedKind::Callable) {
                continue;
            }
            for target in seed
                .facts
                .role_targets(u32::try_from(id).expect("fact ids fit"), Role::Decorator)
            {
                if !charge() {
                    return None;
                }
                if target.node == Some(seed.fact_match.node) {
                    if owner.is_some_and(|previous| previous != callable.range) {
                        return None;
                    }
                    owner = Some(callable.range);
                }
            }
        }
        owner?
    } else {
        let mut node = Some(seed.fact_match.node);
        loop {
            if !charge() {
                return None;
            }
            let fact = seed.facts.node(node?);
            if fact.kind.satisfies(NormalizedKind::Callable) {
                break fact.range;
            }
            node = fact.parent;
        }
    };
    // Call roots are grouped by placed declaration identity, so a range
    // shared by several callables (two Rust mounts) withholds the source.
    declarations
        .unique_exact_callable(owner)
        .filter(|declaration| !declaration.unit.is_synthetic())
        .cloned()
}

pub(super) fn exact_callable_declaration_value(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    declarations_by_file: &mut HashMap<ProjectFile, EnclosingDeclarationIndex>,
) -> Option<DeclarationValue> {
    let fact = seed.facts.node(seed.fact_match.node);
    if !matches!(
        fact.kind,
        NormalizedKind::Function | NormalizedKind::Method | NormalizedKind::Constructor
    ) {
        return None;
    }
    // A shared range leaves the caller's range-based procedure lookup in
    // charge rather than naming one of several callables.
    declaration_index_for_seed(analyzer, seed, declarations_by_file)
        .unique_exact_callable(seed_range(seed))
        .map(|declaration| attach_exact_structural_kind(seed, declaration.clone()))
}

fn attach_exact_structural_kind(
    seed: &SeedMatch,
    declaration: DeclarationValue,
) -> DeclarationValue {
    let fact = seed.facts.node(seed.fact_match.node);
    if !refined_declaration_kind(fact.kind) {
        return declaration;
    }

    let mut structural_span = fact.span();
    for decorator in seed
        .facts
        .role_targets(seed.fact_match.node, Role::Decorator)
    {
        structural_span.start_byte = structural_span.start_byte.min(decorator.span.start_byte);
        structural_span.end_byte = structural_span.end_byte.max(decorator.span.end_byte);
    }
    if structural_span.start_byte == declaration.range.start_byte
        && structural_span.end_byte == declaration.range.end_byte
    {
        declaration.with_structural_kind(fact.kind)
    } else {
        declaration
    }
}

/// Exact structural projection may retain a leaf kind that refines the
/// analyzer's coarser `CodeUnitType`, but the generic declaration fact proves
/// no refinement. Keeping it would erase already-specific kinds such as Rust
/// fields or C# properties when their ranges happen to coincide.
pub(super) fn refined_declaration_kind(kind: NormalizedKind) -> bool {
    kind != NormalizedKind::Declaration && kind.satisfies(NormalizedKind::Declaration)
}
