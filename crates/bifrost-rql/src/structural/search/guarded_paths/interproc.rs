//! Interprocedural discovery: which procedures a guarded-paths query visits
//! and how call frames connect them.
//!
//! This phase asks the production authorities and records their answers; it
//! builds no rows. Outgoing call dispatch is the ICFG provider's
//! `call_transfers` (exact transfers, typed boundaries, candidate coverage).
//! Incoming callers are `CallRelationService::incoming_bounded` through the
//! same budgeted wrapper `call-sites-to` uses, then each caller call site is
//! resolved to its exact semantic call site. A callee body is entered only on
//! a proven synchronous transfer: a deferred (async) target is never inlined.

use super::analysis::{mapping_is_synthetic, mapping_span};
use super::traverse::clip;
use super::*;
use crate::analyzer::semantic::{
    ArgumentDomain, CallArgumentExpansion, CallSiteId, CallTransfer, CandidateCoverage,
    DispatchBoundaryKind, DurableProcedureKey, EvidenceCompleteness, FormalMultiplicity,
    IcfgProvider, MatchedReturnProjection, ProcedureHandle, ProofStatus, ReturnTransferKind,
    SemanticCallArgument, SemanticCallSite, SemanticOutcome, SemanticValueKind, ValueId,
    WorkspaceIcfgProvider,
};
use std::collections::VecDeque;

pub(super) const MAX_PROCEDURES: usize = 256;
pub(super) const MAX_CALL_RESOLUTIONS: usize = 4096;
pub(super) const MAX_CALLEE_TARGETS: usize = 16;
pub(super) const MAX_CALLERS_PER_PROCEDURE: usize = 64;
pub(super) const MAX_CHAINS: usize = 1024;

/// Query-level diagnostics of one guarded-paths execution, deduplicated.
pub(super) struct Report<'d> {
    pub(super) language: &'static str,
    pub(super) diagnostics: &'d mut Vec<CodeQueryDiagnostic>,
    pub(super) sink: &'d mut DiagnosticSink,
    pub(super) cancelled: bool,
    /// The cause of the first incompleteness reported since it was last cleared:
    /// what a summary that could not be made reports as its failure.
    pub(super) stop: Option<Incompleteness>,
}

impl<'d> Report<'d> {
    pub(super) fn new(
        language: &'static str,
        diagnostics: &'d mut Vec<CodeQueryDiagnostic>,
        sink: &'d mut DiagnosticSink,
    ) -> Self {
        Self {
            language,
            diagnostics,
            sink,
            cancelled: false,
            stop: None,
        }
    }

    fn note(&mut self, cause: Incompleteness) {
        self.stop = Some(self.stop.map_or(cause, |held| held.combine(cause)));
    }

    pub(super) fn partial(&mut self, message: brokk_bifrost_core::bounded_output::BoundedProse) {
        self.note(Incompleteness::Content);
        push_once(
            self.diagnostics,
            self.sink,
            partial_diagnostic(self.language, message),
        );
    }

    pub(super) fn typed(
        &mut self,
        code: CodeQueryDiagnosticCode,
        incompleteness: Incompleteness,
        message: brokk_bifrost_core::bounded_output::BoundedProse,
    ) {
        self.note(incompleteness);
        push_once(
            self.diagnostics,
            self.sink,
            incomplete_diagnostic(code, incompleteness, self.language, message, Vec::new()),
        );
    }

    /// The caller's own `:depth` stopped the walk; this is not a budget failure.
    pub(super) fn declared_bound(
        &mut self,
        message: brokk_bifrost_core::bounded_output::BoundedProse,
    ) {
        let diagnostic = bounded_diagnostic(
            self.language,
            message,
            CodeQueryDiagnosticImpact::DeclaredNonExhaustive,
        );
        push_once(self.diagnostics, self.sink, diagnostic);
    }

    pub(super) fn budget(
        &mut self,
        code: CodeQueryDiagnosticCode,
        message: brokk_bifrost_core::bounded_output::BoundedProse,
        root: CodeQueryExhaustedRoot,
    ) {
        self.note(Incompleteness::Operational(
            DiagnosticExecutionCause::Budget,
        ));
        push_once(
            self.diagnostics,
            self.sink,
            budget_diagnostic(self.language, code, message, root),
        );
    }

    pub(super) fn cancel(&mut self) {
        self.note(Incompleteness::Operational(
            DiagnosticExecutionCause::Cancelled,
        ));
        if !self.cancelled {
            self.cancelled = true;
            super::super::pipeline::push_cancelled_diagnostic(self.diagnostics);
        }
    }
}

/// A visited procedure named without any handle: the key re-acquires it
/// through the shared artifact cache one file window at a time.
pub(super) struct ProcedureKey {
    pub(super) key: DurableProcedureKey,
    pub(super) file: ProjectFile,
    pub(super) wire_id: String,
    pub(super) name: String,
}

impl ProcedureKey {
    fn of(value: &SemanticProcedureValue) -> Self {
        Self {
            key: value.handle.durable_key(),
            file: value.file().clone(),
            wire_id: value.wire_id(),
            name: procedure_name(&value.handle).to_owned(),
        }
    }
}

pub(super) fn procedure_name(handle: &ProcedureHandle) -> &str {
    handle
        .semantics()
        .locator()
        .declaration()
        .last_segment_name()
        .unwrap_or("<anonymous>")
}

/// The procedures one query visits, indexed in discovery order. Index 0 is the
/// seed. The arena holds no `SemanticProcedureValue` and no artifact handle:
/// a consumer re-acquires a procedure with `live`, uses it inside one file
/// window and drops it.
pub(super) struct Arena {
    pub(super) procedures: Vec<ProcedureKey>,
    index: HashMap<DurableProcedureKey, usize>,
}

impl Arena {
    pub(super) fn new(seed: &SemanticProcedureValue) -> Self {
        let key = ProcedureKey::of(seed);
        let mut arena = Self {
            procedures: Vec::new(),
            index: HashMap::default(),
        };
        arena.index.insert(key.key.clone(), 0);
        arena.procedures.push(key);
        arena
    }

    pub(super) fn index_of(&self, key: &DurableProcedureKey) -> Option<usize> {
        self.index.get(key).copied()
    }

    fn intern(&mut self, value: &SemanticProcedureValue) -> Option<usize> {
        let key = value.handle.durable_key();
        if let Some(index) = self.index.get(&key) {
            return Some(*index);
        }
        if self.procedures.len() >= MAX_PROCEDURES {
            return None;
        }
        let index = self.procedures.len();
        self.index.insert(key, index);
        self.procedures.push(ProcedureKey::of(value));
        Some(index)
    }

    /// The procedure at `index`, re-acquired through the artifact cache. The
    /// seed is the caller's own value.
    pub(super) fn live(
        &self,
        semantic: &mut SemanticQueryContext<'_>,
        seed: &SemanticProcedureValue,
        index: usize,
    ) -> Option<SemanticProcedureValue> {
        if index == 0 {
            return Some(seed.clone());
        }
        let entry = &self.procedures[index];
        semantic.procedure_value_of_key(&entry.file, &entry.key)
    }
}

/// One proven synchronous workspace body a call enters.
pub(super) struct Callee {
    pub(super) key: DurableProcedureKey,
    pub(super) name: String,
    /// The arena index, present when the walk may enter the body.
    pub(super) procedure: Option<usize>,
    pub(super) bindings: Vec<GuardedPathBinding>,
    /// Why the transfer of the actuals into this callee is only partly proven
    /// (an argument conversion that may run user code): its formals are not
    /// the written actuals.
    pub(super) partial: Option<String>,
}

/// One gap in a call's dispatch: the row-level frontier it opens and the
/// typed query-level diagnostic that reports it.
pub(super) struct Finding {
    pub(super) kind: GuardedPathOpenKind,
    pub(super) code: CodeQueryDiagnosticCode,
    pub(super) incompleteness: Incompleteness,
    pub(super) detail: String,
}

/// What the dispatch authority answered for one call site.
#[derive(Default)]
pub(super) struct CallResolution {
    pub(super) callees: Vec<Callee>,
    /// A target whose invocation only constructs a deferred body.
    pub(super) deferred: Option<String>,
    pub(super) findings: Vec<Finding>,
}

impl CallResolution {
    fn find(
        &mut self,
        kind: GuardedPathOpenKind,
        code: CodeQueryDiagnosticCode,
        incompleteness: Incompleteness,
        detail: String,
    ) {
        self.findings.push(Finding {
            kind,
            code,
            incompleteness,
            detail,
        });
    }

    fn incomplete(&mut self, detail: String) {
        self.find(
            GuardedPathOpenKind::IncompleteDispatch,
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Incompleteness::Content,
            detail,
        );
    }
}

pub(super) struct OutgoingPlan {
    pub(super) arena: Arena,
    pub(super) resolutions: HashMap<(usize, CallSiteId), CallResolution>,
}

/// The text of one value, when its source mapping is a real location.
pub(super) fn value_source_text(
    procedure: &SemanticProcedureValue,
    value: ValueId,
) -> Option<String> {
    let sem = procedure.handle.semantics();
    let row = sem.value(value)?;
    if mapping_is_synthetic(sem, row.source) {
        return None;
    }
    procedure
        .source_text()
        .get(mapping_span(sem, row.source))
        .map(clip)
}

/// Actual-to-formal bindings of one call from the call's arguments and the
/// callee's formal inventory.
pub(super) fn call_bindings(
    caller: &SemanticProcedureValue,
    call: &SemanticCallSite,
    callee: &SemanticProcedureValue,
) -> Vec<GuardedPathBinding> {
    let positional: Vec<_> = call
        .arguments
        .iter()
        .filter(|argument| {
            matches!(
                argument.expansion,
                CallArgumentExpansion::Direct(ref domain) if !matches!(domain, ArgumentDomain::LanguageDefined(_))
            ) && argument.keyword.is_none()
        })
        .collect();
    let spread = positional.len()
        != call
            .arguments
            .iter()
            .filter(|a| {
                a.keyword.is_none() && !matches!(a.expansion, CallArgumentExpansion::LastFormal)
            })
            .count()
        || SemanticCallArgument::split_trailing_ruby_block(&call.arguments)
            .1
            .is_some();
    let mut formals: Vec<_> = callee
        .handle
        .semantics()
        .values()
        .iter()
        .filter(|value| {
            matches!(
                value.kind,
                SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
            )
        })
        .collect();
    formals.sort_by_key(|value| match value.kind {
        SemanticValueKind::Receiver { .. } => (0, 0),
        SemanticValueKind::Parameter { ordinal, .. } => (1, ordinal),
        _ => (2, 0),
    });
    let last_ordinal = formals
        .iter()
        .filter_map(|formal| match formal.kind {
            SemanticValueKind::Parameter { ordinal, .. } => Some(ordinal),
            _ => None,
        })
        .max();
    let last_actual = call
        .arguments
        .iter()
        .find(|argument| matches!(argument.expansion, CallArgumentExpansion::LastFormal));
    // A keyword argument that names an ordinary formal binds that formal, not
    // the `**kwargs` group.
    let named_formals: std::collections::HashSet<&str> = formals
        .iter()
        .filter_map(|formal| match &formal.kind {
            SemanticValueKind::Parameter {
                name: Some(name),
                multiplicity: FormalMultiplicity::One,
                ..
            } => Some(name.as_ref()),
            _ => None,
        })
        .collect();
    formals
        .into_iter()
        .map(|formal| {
            let name = value_source_text(callee, formal.id);
            match &formal.kind {
                SemanticValueKind::Receiver { .. } => GuardedPathBinding {
                    formal: name.unwrap_or_else(|| "<receiver>".to_owned()),
                    actual: call
                        .receiver
                        .and_then(|receiver| value_source_text(caller, receiver)),
                    kind: "receiver".to_owned(),
                },
                SemanticValueKind::Parameter {
                    ordinal,
                    name: written,
                    multiplicity,
                    ..
                } => {
                    let formal_name = written
                        .as_deref()
                        .map(str::to_owned)
                        .or(name)
                        .unwrap_or_else(|| format!("#{ordinal}"));
                    if let FormalMultiplicity::Rest(domain) = multiplicity {
                        // A rest formal takes the whole remaining group, not one argument.
                        let keyword_group = matches!(domain, ArgumentDomain::Keyword);
                        let (actual, kind) = if spread {
                            (None, "spread")
                        } else if keyword_group {
                            let named: Vec<String> = call
                                .arguments
                                .iter()
                                .filter_map(|argument| {
                                    let key = argument.keyword.as_deref()?;
                                    if named_formals.contains(key) {
                                        return None;
                                    }
                                    let value = value_source_text(caller, argument.value)?;
                                    Some(format!("{key}={value}"))
                                })
                                .collect();
                            (
                                (!named.is_empty()).then(|| named.join(", ")),
                                "keyword_variadic",
                            )
                        } else {
                            let rest: Vec<String> = positional
                                .iter()
                                .skip(*ordinal as usize)
                                .filter_map(|argument| value_source_text(caller, argument.value))
                                .collect();
                            ((!rest.is_empty()).then(|| rest.join(", ")), "variadic")
                        };
                        return GuardedPathBinding {
                            formal: formal_name,
                            actual,
                            kind: kind.to_owned(),
                        };
                    }
                    let keyword = written.as_deref().and_then(|written| {
                        call.arguments
                            .iter()
                            .find(|argument| argument.keyword.as_deref() == Some(written))
                    });
                    let (actual, kind) = if Some(*ordinal) == last_ordinal
                        && last_actual.is_some()
                        && keyword.is_none()
                        && !spread
                        && positional.len() <= *ordinal as usize
                    {
                        (
                            last_actual
                                .and_then(|argument| value_source_text(caller, argument.value)),
                            "last_formal",
                        )
                    } else if Some(*ordinal) == last_ordinal && last_actual.is_some() {
                        (None, "last_formal_conflict")
                    } else if let Some(argument) = keyword {
                        (value_source_text(caller, argument.value), "keyword")
                    } else if spread {
                        (None, "spread")
                    } else {
                        (
                            positional
                                .get(*ordinal as usize)
                                .and_then(|argument| value_source_text(caller, argument.value)),
                            "positional",
                        )
                    };
                    GuardedPathBinding {
                        formal: formal_name,
                        actual,
                        kind: kind.to_owned(),
                    }
                }
                _ => unreachable!("only formals are selected"),
            }
        })
        .collect()
}

/// The actual of `call` a callee port is bound to: `None` is the receiver, and
/// `Some(index)` the argument at that position. An exact positional binding
/// only: a keyword, spread or last-formal argument, a call that disagrees with
/// the callee about its receiver (an associated-function call of a method) or
/// about its arity, and a rest formal are not one actual and are refused with
/// the reason.
pub(super) fn actual_position(
    call: &SemanticCallSite,
    callee: &SemanticProcedureValue,
    port: &brokk_bifrost_rql_api::structural::results::ContractPort,
) -> Result<Option<u32>, String> {
    use brokk_bifrost_rql_api::structural::results::ContractPort;
    if call.arguments.iter().any(|argument| {
        !matches!(
            argument.expansion,
            CallArgumentExpansion::Direct(ref domain) if !matches!(domain, ArgumentDomain::LanguageDefined(_))
        ) || argument.keyword.is_some()
    }) {
        return Err("the call's arguments are not plain positional actuals".to_owned());
    }
    let mut has_receiver = false;
    let mut positional = 0usize;
    for formal in callee.handle.semantics().values() {
        match &formal.kind {
            SemanticValueKind::Receiver { .. } => has_receiver = true,
            SemanticValueKind::Parameter { multiplicity, .. } => {
                if !matches!(multiplicity, FormalMultiplicity::One) {
                    return Err("the callee has a rest formal".to_owned());
                }
                positional += 1;
            }
            _ => {}
        }
    }
    if has_receiver != call.receiver.is_some() {
        return Err(
            "the call and the callee disagree about the receiver (an associated-function call of a method)"
                .to_owned(),
        );
    }
    if positional != call.arguments.len() {
        return Err(format!(
            "the call passes {} actuals to {positional} formals",
            call.arguments.len()
        ));
    }
    match port {
        ContractPort::Receiver if has_receiver => Ok(None),
        ContractPort::Formal { index } if (*index as usize) < positional => Ok(Some(*index)),
        _ => Err("the callee port is not a formal of the call".to_owned()),
    }
}

/// What the provider proves about one transfer into a callee.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProvenTransfer {
    /// Why the proven transfer is only partly evidenced (an argument conversion
    /// that may run user code, say); `None` when its evidence is complete.
    pub partial: Option<String>,
}

/// The per-target decision both call directions share: a transfer is entered
/// only when its dispatch is proven, and its completeness rides along as data.
fn decide(
    proof: &ProofStatus,
    completeness: &EvidenceCompleteness,
) -> Result<ProvenTransfer, String> {
    match proof {
        ProofStatus::Proven => Ok(ProvenTransfer {
            partial: match completeness {
                EvidenceCompleteness::Partial(reason) => Some(reason.to_string()),
                _ => None,
            },
        }),
        ProofStatus::Unproven(reason) => Err(reason.to_string()),
    }
}

fn proven_transfer_of(transfer: &CallTransfer) -> Result<ProvenTransfer, String> {
    decide(&transfer.proof, &transfer.completeness)
}

/// The proven transfer of `call` in `caller` into `callee`, by the same
/// per-target checks `resolve_call` applies to each outgoing candidate. An
/// unavailable outcome, a call that does not dispatch into `callee` and an
/// unproven dispatch are all `Err` with the reason.
pub(super) fn proven_transfer(
    semantic: &mut SemanticQueryContext<'_>,
    caller: &SemanticProcedureValue,
    call: CallSiteId,
    callee: &SemanticProcedureValue,
) -> Result<ProvenTransfer, String> {
    let provider = semantic.icfg_provider();
    let outcome = semantic
        .with_semantic_request(|request| provider.call_transfers(&caller.handle, call, request))
        .map_err(|error| format!("call dispatch failed: {error}"))?;
    let set = outcome
        .available_value()
        .ok_or_else(|| format!("call dispatch is {}", outcome.label()))?;
    let transfer = set
        .transfers
        .iter()
        .find(|transfer| transfer.callee.durable_key() == callee.handle.durable_key())
        .ok_or_else(|| "the call does not dispatch into the procedure".to_owned())?;
    proven_transfer_of(transfer)
}

/// Resolve one call site through the ICFG provider.
pub(super) fn resolve_call(
    semantic: &mut SemanticQueryContext<'_>,
    provider: &WorkspaceIcfgProvider<'_>,
    arena: &mut Arena,
    caller: &SemanticProcedureValue,
    call: &SemanticCallSite,
    may_enter: bool,
) -> CallResolution {
    let mut resolution = CallResolution::default();
    let outcome = semantic
        .with_semantic_request(|request| provider.call_transfers(&caller.handle, call.id, request));
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            resolution.incomplete(format!("call dispatch failed: {error}"));
            return resolution;
        }
    };
    match &outcome {
        SemanticOutcome::Complete { .. } => {}
        SemanticOutcome::ExceededBudget { .. } => resolution.find(
            GuardedPathOpenKind::IncompleteDispatch,
            CodeQueryDiagnosticCode::CallRelationBudgetExhausted,
            Incompleteness::Operational(DerivationExecutionCause::Budget),
            "call dispatch exceeded its semantic budget".to_owned(),
        ),
        SemanticOutcome::Cancelled { .. } => resolution.find(
            GuardedPathOpenKind::IncompleteDispatch,
            CodeQueryDiagnosticCode::Cancelled,
            Incompleteness::Operational(DerivationExecutionCause::Cancelled),
            "call dispatch was cancelled".to_owned(),
        ),
        other => resolution.incomplete(format!("call dispatch is {}", other.label())),
    }
    let Some(set) = outcome.available_value() else {
        return resolution;
    };
    if set.coverage != CandidateCoverage::Exhaustive {
        resolution.find(
            GuardedPathOpenKind::IncompleteDispatch,
            if set.coverage == CandidateCoverage::Truncated {
                CodeQueryDiagnosticCode::CallRelationCandidatesOmitted
            } else {
                CodeQueryDiagnosticCode::SemanticAnalysisPartial
            },
            Incompleteness::Content,
            format!("call target coverage is {}", set.coverage.label()),
        );
    }
    let mut transfers: Vec<&CallTransfer> = set.transfers.iter().collect();
    transfers.sort_by_key(|transfer| {
        let locator = transfer.callee.semantics().locator();
        (
            locator.path().as_path().to_path_buf(),
            locator.anchor().span().start_byte(),
        )
    });
    let mut unproven = 0usize;
    for transfer in transfers {
        let name = procedure_name(&transfer.callee).to_owned();
        if transfer
            .callee
            .semantics()
            .properties()
            .invocation
            .is_deferred()
        {
            resolution.deferred = Some(format!(
                "{name} is a deferred body; invoking it only constructs a suspended value"
            ));
            continue;
        }
        let Ok(proven) = proven_transfer_of(transfer) else {
            unproven += 1;
            continue;
        };
        if resolution.callees.len() >= MAX_CALLEE_TARGETS {
            resolution.find(
                GuardedPathOpenKind::IncompleteDispatch,
                CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
                Incompleteness::Operational(DerivationExecutionCause::Budget),
                format!("more than {MAX_CALLEE_TARGETS} proven targets; the rest are omitted"),
            );
            break;
        }
        if let Some(reason) = &proven.partial {
            resolution.find(
                GuardedPathOpenKind::SemanticGap,
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                format!("the transfer into {name} is partial: {reason}"),
            );
        }
        let mut callee = Callee {
            key: transfer.callee.durable_key(),
            name: name.clone(),
            procedure: None,
            bindings: Vec::new(),
            partial: proven.partial,
        };
        if may_enter {
            match semantic.procedure_value_of_handle(&transfer.callee) {
                Some(value) => {
                    callee.bindings = call_bindings(caller, call, &value);
                    callee.procedure = arena.intern(&value);
                    if callee.procedure.is_none() {
                        resolution.find(
                            GuardedPathOpenKind::BudgetExceeded,
                            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                            Incompleteness::Operational(DerivationExecutionCause::Budget),
                            format!("more than {MAX_PROCEDURES} procedures are visited"),
                        );
                    }
                }
                None => {
                    resolution.incomplete(format!("the semantic artifact of {name} is unavailable"))
                }
            }
        }
        resolution.callees.push(callee);
    }
    if unproven > 0 {
        resolution.find(
            GuardedPathOpenKind::IncompleteDispatch,
            CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous,
            Incompleteness::Content,
            format!("{unproven} unproven dispatch alternatives are not entered"),
        );
    }
    for boundary in set.boundaries.iter() {
        match &boundary.dispatch.kind {
            DispatchBoundaryKind::Deferred { kind, .. } => {
                resolution.deferred.get_or_insert_with(|| {
                    format!(
                        "the target is a deferred {} body; its activation is not certified",
                        kind.label()
                    )
                });
            }
            // A named external callee has no workspace body to enter.
            DispatchBoundaryKind::External(_) => {}
            other => resolution.incomplete(format!("dispatch boundary {}", other.label())),
        }
    }
    resolution
}

/// Resolve the calls reachable within `depth` frames of the seed.
#[allow(clippy::too_many_arguments)]
pub(super) fn plan_outgoing(
    semantic: &mut SemanticQueryContext<'_>,
    provider: &WorkspaceIcfgProvider<'_>,
    report: &mut Report<'_>,
    cancel: &CancellationToken,
    seed: &SemanticProcedureValue,
    pinned: Option<&[CallSiteId]>,
    depth: u8,
    seed_path: &str,
) -> OutgoingPlan {
    let mut arena = Arena::new(seed);
    let mut resolutions = HashMap::default();
    if depth == 0 {
        return OutgoingPlan { arena, resolutions };
    }
    let mut frame_depth = vec![0u8];
    let mut queue = VecDeque::from([0usize]);
    let mut resolved = 0usize;
    'walk: while let Some(index) = queue.pop_front() {
        let level = frame_depth[index];
        let Some(procedure) = arena.live(semantic, seed, index) else {
            report.partial(brokk_bifrost_core::bounded_prose!(
                "guarded-paths could not re-acquire {} to resolve its calls",
                arena.procedures[index].name
            ));
            continue;
        };
        for call in procedure.handle.semantics().call_sites() {
            if index == 0
                && let Some(pinned) = pinned
                && !pinned.contains(&call.id)
            {
                continue;
            }
            if cancel.is_cancelled() {
                report.cancel();
                break 'walk;
            }
            if resolved >= MAX_CALL_RESOLUTIONS {
                report.budget(
                    CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                    budget_prose!(
                        "guarded-paths resolved {resolved} call sites of its {MAX_CALL_RESOLUTIONS} call budget; the remaining calls are not entered"
                    ),
                    exhausted_root(
                        seed_path.to_owned(),
                        arena.procedures[0].wire_id.clone(),
                        "guarded_paths/call_resolutions",
                        resolved,
                        MAX_CALL_RESOLUTIONS,
                    ),
                );
                break 'walk;
            }
            resolved += 1;
            let resolution = resolve_call(
                semantic,
                provider,
                &mut arena,
                &procedure,
                call,
                level < depth,
            );
            for callee in &resolution.callees {
                if let Some(entered) = callee.procedure
                    && entered >= frame_depth.len()
                {
                    frame_depth.push(level + 1);
                    queue.push_back(entered);
                }
            }
            resolutions.insert((index, call.id), resolution);
        }
    }
    OutgoingPlan { arena, resolutions }
}

/// One caller call site that enters a procedure.
#[derive(Clone)]
pub(super) struct CallerEdge {
    pub(super) caller: usize,
    pub(super) callee: usize,
    pub(super) site: CallSiteId,
    pub(super) bindings: Vec<GuardedPathBinding>,
    /// How each exit of the seed returns through this call. Present only for
    /// the edge that enters the seed.
    pub(super) returns: Option<PivotReturns>,
}

/// One matched-return projection, reduced to what a row reports.
#[derive(Clone)]
pub(super) enum ProjectedReturn {
    /// The exit resumes the caller; `gap` names weakened proof or completeness.
    Edge {
        gap: Option<String>,
    },
    /// The exit never resumes the caller.
    Never,
    Unresolved(String),
}

#[derive(Clone)]
pub(super) struct PivotReturns {
    pub(super) normal: ProjectedReturn,
    pub(super) exceptional: ProjectedReturn,
}

fn proof_gap(proof: &ProofStatus, completeness: &EvidenceCompleteness) -> Option<String> {
    let mut reasons = Vec::new();
    if let ProofStatus::Unproven(reason) = proof {
        reasons.push(reason.to_string());
    }
    if let EvidenceCompleteness::Partial(reason) = completeness {
        reasons.push(reason.to_string());
    }
    (!reasons.is_empty()).then(|| reasons.join("; "))
}

/// Project one seed exit through the exact incoming call transfer.
fn project_return(
    semantic: &mut SemanticQueryContext<'_>,
    provider: &WorkspaceIcfgProvider<'_>,
    seed: &SemanticProcedureValue,
    transfer: Option<&CallTransfer>,
    kind: ReturnTransferKind,
) -> ProjectedReturn {
    let Some(transfer) = transfer else {
        return ProjectedReturn::Unresolved(
            "the provider names no call transfer of the pivot into the seed".to_owned(),
        );
    };
    let sem = seed.handle.semantics();
    let exit_point = match kind {
        ReturnTransferKind::Normal => sem.normal_exit_point(),
        ReturnTransferKind::Exceptional => sem.exceptional_exit_point(),
    };
    let (Some(entry), Some(exit)) = (
        seed.handle.point_handle(sem.entry_point()),
        seed.handle.point_handle(exit_point),
    ) else {
        return ProjectedReturn::Unresolved("the callee's exit point has no handle".to_owned());
    };
    let outcome =
        semantic.with_semantic_request(|request| provider.exit_profile(&entry, &exit, request));
    let profile = match outcome {
        Ok(outcome) => match outcome.available_value() {
            Some(profile) => profile.clone(),
            None => {
                return ProjectedReturn::Unresolved(format!(
                    "the callee exit profile is {}",
                    outcome.label()
                ));
            }
        },
        Err(error) => {
            return ProjectedReturn::Unresolved(format!("the callee exit profile failed: {error}"));
        }
    };
    match profile.project_matched_return(transfer) {
        Ok(MatchedReturnProjection::Edge { edge, .. }) => ProjectedReturn::Edge {
            gap: proof_gap(&edge.proof, &edge.completeness),
        },
        Ok(MatchedReturnProjection::Absent) => ProjectedReturn::Never,
        Ok(MatchedReturnProjection::Boundary(boundary)) => ProjectedReturn::Unresolved(format!(
            "the caller continuation is a boundary: {:?}",
            boundary.kind
        )),
        Err(error) => {
            ProjectedReturn::Unresolved(format!("matched return projection failed: {error}"))
        }
    }
}

/// Resolve pivot projections only after the seed's one local analysis has
/// established whether the provider's unrefined profile can be used.
pub(super) fn project_incoming_returns(
    semantic: &mut SemanticQueryContext<'_>,
    provider: &WorkspaceIcfgProvider<'_>,
    seed: &SemanticProcedureValue,
    arena: &Arena,
    chains: &mut [Chain],
    control_changed: bool,
) {
    let mut projected = HashMap::default();
    for edge in chains
        .iter_mut()
        .flat_map(|chain| &mut chain.edges)
        .filter(|edge| edge.callee == 0)
    {
        let result = projected.entry((edge.caller, edge.site)).or_insert_with(|| {
            if control_changed {
                let reason = "the callee has a local-control-refinement, so the provider exit profile cannot certify this return".to_owned();
                return PivotReturns { normal: ProjectedReturn::Unresolved(reason.clone()), exceptional: ProjectedReturn::Unresolved(reason) };
            }
            let transfer = arena.live(semantic, seed, edge.caller).and_then(|caller| {
                semantic.with_semantic_request(|request| provider.call_transfers(&caller.handle, edge.site, request)).ok()
                    .and_then(|outcome| outcome.available_value().and_then(|set| set.transfers.iter().find(|transfer| transfer.callee.durable_key() == seed.handle.durable_key()).cloned()))
            });
            PivotReturns {
                normal: project_return(semantic, provider, seed, transfer.as_ref(), ReturnTransferKind::Normal),
                exceptional: project_return(semantic, provider, seed, transfer.as_ref(), ReturnTransferKind::Exceptional),
            }
        });
        edge.returns = Some(result.clone());
    }
}

/// A caller chain, root first; the last edge enters the seed.
pub(super) struct Chain {
    pub(super) edges: Vec<CallerEdge>,
    pub(super) opens: Vec<(GuardedPathOpenKind, String)>,
}

pub(super) struct IncomingPlan {
    pub(super) arena: Arena,
    pub(super) chains: Vec<Chain>,
    /// What the discovery of the seed's own callers could not prove, which a
    /// plan with no chain would otherwise not show.
    pub(super) seed_opens: Vec<(GuardedPathOpenKind, String)>,
}

pub(super) struct Callers {
    pub(super) edges: Vec<CallerEdge>,
    pub(super) opens: Vec<(GuardedPathOpenKind, String)>,
}

/// The proven callers of one procedure.
#[allow(clippy::too_many_arguments)]
pub(super) fn callers_of(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    semantic: &mut SemanticQueryContext<'_>,
    traversal: &mut CallTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancel: &CancellationToken,
    report: &mut Report<'_>,
    arena: &mut Arena,
    callee: &SemanticProcedureValue,
    callee_index: usize,
    seed: &SemanticProcedureValue,
    seed_path: &str,
) -> Callers {
    let mut callers = Callers {
        edges: Vec::new(),
        opens: Vec::new(),
    };
    if callee
        .handle
        .semantics()
        .properties()
        .invocation
        .is_deferred()
    {
        let detail = format!(
            "{} is a deferred body; a caller only constructs it, so no executed caller path enters it",
            procedure_name(&callee.handle)
        );
        callers
            .opens
            .push((GuardedPathOpenKind::AsyncActivationUnproven, detail.clone()));
        report.partial(brokk_bifrost_core::bounded_prose!(
            "guarded-paths: AsyncActivationUnproven: {detail}"
        ));
        return callers;
    }
    if callee
        .handle
        .semantics()
        .locator()
        .declaration()
        .segments()
        .last()
        .is_some_and(|segment| {
            segment.kind() == crate::analyzer::semantic::DeclarationSegmentKind::Initializer
                && segment.name() == Some(crate::analyzer::semantic::FILE_INITIALIZER_SEGMENT_NAME)
        })
    {
        // An includer cannot remove guards from this suffix, but it may add a
        // distinct longer route selected by depth, entry, guard, or state filters.
        let detail = "file initializer entry through include/import is not modeled";
        callers
            .opens
            .push((GuardedPathOpenKind::IncompleteCallers, detail.to_owned()));
        report.typed(
            CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
            Incompleteness::Content,
            brokk_bifrost_core::bounded_prose!("guarded-paths: IncompleteCallers: {detail}"),
        );
        return callers;
    }
    let Some(unit) = semantic.procedure_definition(callee) else {
        callers.opens.push((
            GuardedPathOpenKind::IncompleteCallers,
            "no workspace declaration aligns with this procedure, so its callers are unknown"
                .to_owned(),
        ));
        report.partial(brokk_bifrost_core::bounded_prose!(
            "guarded-paths found no workspace declaration for the procedure at {}",
            rel_path_string(callee.file())
        ));
        return callers;
    };
    let before = report.diagnostics.len();
    let result = super::super::relations::unadmitted_call_relation(
        analyzer,
        token,
        &unit,
        true,
        traversal,
        budget,
        limits,
        Some(cancel),
        report.diagnostics,
        &mut None,
    );
    // The relation wrapper's own diagnostics are already typed query facts;
    // a row-level frontier must exist whenever any of them appeared.
    let relation_diagnostics = report.diagnostics.len() > before;
    if result.cancelled {
        report.cancel();
        callers.opens.push((
            GuardedPathOpenKind::IncompleteCallers,
            "caller enumeration was cancelled".to_owned(),
        ));
        return callers;
    }
    if result.truncated {
        callers.opens.push((
            GuardedPathOpenKind::IncompleteCallers,
            "caller enumeration was truncated by its budget".to_owned(),
        ));
        report.budget(
            CodeQueryDiagnosticCode::CallRelationBudgetExhausted,
            brokk_bifrost_core::bounded_prose!(
                "guarded-paths caller enumeration of {} was truncated",
                unit.fq_name()
            ),
            exhausted_root(
                seed_path.to_owned(),
                callee.wire_id(),
                "guarded_paths/callers",
                result.sites.len(),
                limits.max_call_answers,
            ),
        );
    }
    // Raw inventory, not the planner-owned rule the relation wrapper uses:
    // the refusal planner's gap is query-level and adds no frontier to
    // individual rows, so a row must still carry the caller frontier.
    if result.caller_inventory != CallerInventoryCoverage::Complete {
        callers.opens.push((
            GuardedPathOpenKind::IncompleteCallers,
            format!("the caller inventory is {:?}", result.caller_inventory),
        ));
        report.typed(
            CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
            Incompleteness::Content,
            brokk_bifrost_core::bounded_prose!(
                "guarded-paths caller inventory of {} is {:?}; callers outside it are not enumerated",
                unit.fq_name(),
                result.caller_inventory
            ),
        );
    }
    let unproven: Vec<_> = result
        .sites
        .iter()
        .filter(|site| site.proof != UsageProof::Proven)
        .collect();
    if unproven.len() >= FuzzyResult::MAX_UNPROVEN_HITS_PER_SYMBOL {
        callers.opens.push((
            GuardedPathOpenKind::IncompleteCallers,
            format!(
                "{} unproven caller sites reached the {} site limit",
                unproven.len(),
                FuzzyResult::MAX_UNPROVEN_HITS_PER_SYMBOL
            ),
        ));
        report.typed(
            CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
            Incompleteness::Content,
            brokk_bifrost_core::bounded_prose!(
                "guarded-paths caller enumeration of {} hit the unproven site limit",
                unit.fq_name()
            ),
        );
    }
    if !unproven.is_empty() {
        callers.opens.push((
            GuardedPathOpenKind::IncompleteCallers,
            format!("{} unproven caller sites are not admitted", unproven.len()),
        ));
        report.typed(
            CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous,
            Incompleteness::Content,
            brokk_bifrost_core::bounded_prose!(
                "guarded-paths admitted only proven callers of {}; {} unproven sites are omitted",
                unit.fq_name(),
                unproven.len()
            ),
        );
    }
    if relation_diagnostics && callers.opens.is_empty() {
        callers.opens.push((
            GuardedPathOpenKind::IncompleteCallers,
            "the call relation reported incomplete evidence".to_owned(),
        ));
    }
    let mut sites: Vec<_> = result
        .sites
        .iter()
        .filter(|site| site.proof == UsageProof::Proven)
        .collect();
    sites.sort_by_key(|site| (rel_path_string(&site.file), site.range.start_byte));
    sites.dedup_by_key(|site| {
        (
            site.file.clone(),
            site.range.start_byte,
            site.range.end_byte,
        )
    });
    for site in sites {
        if callers.edges.len() >= MAX_CALLERS_PER_PROCEDURE {
            callers.opens.push((
                GuardedPathOpenKind::IncompleteCallers,
                format!("more than {MAX_CALLERS_PER_PROCEDURE} callers; the rest are omitted"),
            ));
            report.typed(
                CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
                Incompleteness::Operational(DerivationExecutionCause::Budget),
                brokk_bifrost_core::bounded_prose!(
                    "guarded-paths admits {MAX_CALLERS_PER_PROCEDURE} callers of one procedure"
                ),
            );
            break;
        }
        let Some(target) = super::call_target(
            semantic,
            &site.file,
            site.range,
            report.language,
            report.diagnostics,
            report.sink,
        ) else {
            callers.opens.push((
                GuardedPathOpenKind::IncompleteCallers,
                format!(
                    "the caller site at {}:{} has no exact semantic call site",
                    rel_path_string(&site.file),
                    site.range.start_byte
                ),
            ));
            continue;
        };
        let sites_here = target.call_sites.unwrap_or_default();
        let Some(caller_index) = arena.intern(&target.procedure) else {
            callers.opens.push((
                GuardedPathOpenKind::BudgetExceeded,
                format!("more than {MAX_PROCEDURES} procedures are visited"),
            ));
            report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!(
                    "guarded-paths visited {MAX_PROCEDURES} procedures; the remaining callers are not entered"
                ),
                exhausted_root(
                    seed_path.to_owned(),
                    seed.wire_id(),
                    "guarded_paths/procedures",
                    arena.procedures.len(),
                    MAX_PROCEDURES,
                ),
            );
            break;
        };
        for call in sites_here {
            let Some(call_row) = target.procedure.handle.semantics().call_site(call) else {
                continue;
            };
            callers.edges.push(CallerEdge {
                caller: caller_index,
                callee: callee_index,
                site: call,
                bindings: call_bindings(&target.procedure, call_row, callee),
                returns: None,
            });
        }
    }
    callers
}

/// Enumerate caller chains of lengths `1..=depth` ending at the seed.
#[allow(clippy::too_many_arguments)]
pub(super) fn plan_incoming(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    semantic: &mut SemanticQueryContext<'_>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancel: &CancellationToken,
    report: &mut Report<'_>,
    seed: &SemanticProcedureValue,
    depth: u8,
    seed_path: &str,
) -> IncomingPlan {
    struct Partial {
        edges: Vec<CallerEdge>,
        opens: Vec<(GuardedPathOpenKind, String)>,
        recursive: bool,
    }
    let mut arena = Arena::new(seed);
    let mut traversal = CallTraversalCache::default();
    let mut memo: HashMap<usize, Callers> = HashMap::default();
    let mut chains: Vec<Chain> = Vec::new();
    let mut stack = vec![Partial {
        edges: Vec::new(),
        opens: Vec::new(),
        recursive: false,
    }];
    while let Some(partial) = stack.pop() {
        if cancel.is_cancelled() {
            report.cancel();
            break;
        }
        let length = partial.edges.len();
        let expand = length < depth as usize && !partial.recursive;
        let mut opens = partial.opens.clone();
        let mut extensions = Vec::new();
        if expand {
            let tail = partial.edges.first().map(|edge| edge.caller).unwrap_or(0);
            if let std::collections::hash_map::Entry::Vacant(slot) = memo.entry(tail) {
                let callers = match arena.live(semantic, seed, tail) {
                    Some(callee) => callers_of(
                        analyzer,
                        token,
                        semantic,
                        &mut traversal,
                        budget,
                        limits,
                        cancel,
                        report,
                        &mut arena,
                        &callee,
                        tail,
                        seed,
                        seed_path,
                    ),
                    None => Callers {
                        edges: Vec::new(),
                        opens: vec![(
                            GuardedPathOpenKind::IncompleteCallers,
                            "a caller procedure could not be re-acquired".to_owned(),
                        )],
                    },
                };
                slot.insert(callers);
            }
            let callers = &memo[&tail];
            opens.extend(callers.opens.iter().cloned());
            for edge in &callers.edges {
                let recursive =
                    edge.caller == 0 || partial.edges.iter().any(|held| held.caller == edge.caller);
                let mut inherited = partial.opens.clone();
                inherited.extend(callers.opens.iter().cloned());
                if recursive {
                    inherited.push((
                        GuardedPathOpenKind::RecursionCycle,
                        "this caller is already on the chain; its callers are not expanded"
                            .to_owned(),
                    ));
                    report.partial(
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed("guarded-paths stopped a recursive caller chain at its first repeated procedure"),
                    );
                }
                let mut edges = vec![edge.clone()];
                edges.extend(partial.edges.iter().cloned());
                extensions.push(Partial {
                    edges,
                    opens: inherited,
                    recursive,
                });
            }
        }
        if length >= 1 {
            if chains.len() >= MAX_CHAINS {
                report.budget(
                    CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                    budget_prose!(
                        "guarded-paths enumerated {MAX_CHAINS} caller chains; the remaining chains are omitted"
                    ),
                    exhausted_root(
                        seed_path.to_owned(),
                        arena.procedures[0].wire_id.clone(),
                        "guarded_paths/chains",
                        chains.len(),
                        MAX_CHAINS,
                    ),
                );
                break;
            }
            chains.push(Chain {
                edges: partial.edges,
                opens,
            });
        }
        stack.extend(extensions.into_iter().rev());
    }
    let seed_opens = memo
        .get(&0)
        .map(|callers| callers.opens.clone())
        .unwrap_or_default();
    IncomingPlan {
        arena,
        chains,
        seed_opens,
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::super::{expand, summary, traverse};
    use super::*;
    use crate::analyzer::AnalyzerConfig;
    use crate::structural::search::tests::inline_project::InlineTestProject;

    #[test]
    fn guarded_paths_fanout_refusal_preserves_admitted_callee() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "fn seed() { a(); } fn a() {} fn b() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut semantic =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let file = project.file("lib.rs");
        let outcome = semantic.materialized_outcome(&file).unwrap();
        let artifact = outcome.available_value().unwrap();
        let mut procedures = Vec::new();
        let mut call = None;
        for name in ["seed", "a", "b"] {
            let procedure = artifact
                .procedures()
                .iter()
                .find(|p| p.locator().declaration().last_segment_name() == Some(name))
                .unwrap();
            if name == "seed" {
                call = Some(procedure.call_sites()[0].id);
            }
            procedures.push(ProcedureKey {
                key: artifact
                    .procedure_handle(procedure.id())
                    .unwrap()
                    .durable_key(),
                file: file.clone(),
                wire_id: name.to_owned(),
                name: name.to_owned(),
            });
        }
        let index = procedures
            .iter()
            .enumerate()
            .map(|(i, p)| (p.key.clone(), i))
            .collect();
        let arena = Arena { procedures, index };
        let parts = || {
            std::rc::Rc::new(traverse::PathParts {
                payload: None,
                effects: None,
                oracle_segment: None,
                collapsed_branches: Vec::new(),
                guards: Vec::new(),
                non_constant_guards: 0,
                anchor: false,
                feasibility: GuardedPathFeasibility::ConstantProven,
                prior: Vec::new(),
                may_prior: Vec::new(),
                loops: Vec::new(),
                held: Vec::new(),
                omitted: Vec::new(),
                omitted_open: None,
                guarded_match: Vec::new(),
                open: Vec::new(),
                alternatives: Vec::new(),
                route_count: 1,
                identity: Vec::new(),
            })
        };
        let summaries = arena
            .procedures
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let kind = if i == 0 {
                    GuardedPathEventKind::Call
                } else {
                    GuardedPathEventKind::Return
                };
                Some(summary::ProcedureSummary {
                    control_changed: false,
                    reference: GuardedPathProcedureRef {
                        file: "lib.rs".to_owned(),
                        name: p.name.clone(),
                        range: None,
                        declaration_id: None,
                        procedure_id: None,
                    },
                    classification: Vec::new(),
                    inputs: Vec::new(),
                    procedure_open: Vec::new(),
                    events: vec![summary::EventFacts {
                        kind,
                        call_site: if i == 0 { call } else { None },
                        async_mode: Some(GuardedPathAsyncMode::Sync),
                        point: 0,
                        index: 0,
                        detail: Some(summary::EventDetail {
                            record: GuardedPathEvent {
                                kind,
                                file: Some("lib.rs".to_owned()),
                                range: None,
                                point_id: None,
                                containing_invocation: None,
                                target_or_place: None,
                                operands: Vec::new(),
                                async_mode: None,
                                raise_certainty: None,
                                cfg_gate: None,
                                exit_or_panic_origin: None,
                            },
                            site: Some(GuardedPathSiteRef {
                                file: "lib.rs".to_owned(),
                                range: None,
                                call_site_id: None,
                                ast_id: None,
                                snippet: None,
                            }),
                            continuation: GuardedPathContinuation {
                                kind: GuardedPathContinuationKind::Fallthrough,
                                file: None,
                                range: None,
                                complete: true,
                                detail: None,
                            },
                            continuation_open: None,
                            exit_after: None,
                            location: None,
                            parts: vec![parts()],
                            anchor: parts(),
                            resumes: None,
                        }),
                    }],
                })
            })
            .collect();
        let callees = (1..=2)
            .map(|i| Callee {
                key: arena.procedures[i].key.clone(),
                name: arena.procedures[i].name.clone(),
                procedure: Some(i),
                partial: None,
                bindings: if i == 1 {
                    Vec::new()
                } else {
                    vec![GuardedPathBinding {
                        formal: "oversized".repeat(100_000),
                        actual: None,
                        kind: "test".to_owned(),
                    }]
                },
            })
            .collect();
        let resolutions = [(
            (0, call.unwrap()),
            CallResolution {
                callees,
                ..Default::default()
            },
        )]
        .into_iter()
        .collect();
        let account =
            super::super::super::semantic::GuardedPathsResidentAccount::new(&mut semantic);
        let mut engine = expand::Engine::new(&account, summaries, 0, traverse::Truncation::None);
        let mut diagnostics = Vec::new();
        let mut sink = DiagnosticSink::default();
        let mut report = Report::new("rust", &mut diagnostics, &mut sink);
        super::super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|limit| limit.set(32_000));
        let rows = expand::outgoing_rows(
            &mut engine,
            &arena,
            &resolutions,
            &mut report,
            &CancellationToken::new(),
            &|kind| kind == GuardedPathEventKind::Return,
            None,
            1,
            100,
        );
        super::super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|limit| limit.set(usize::MAX));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].row.calls[0].callee.name, "a");
        assert!(!engine.skipped.borrow().is_empty());
    }
}

#[cfg(test)]
mod proven_transfer_tests {
    use super::*;
    use crate::analyzer::AnalyzerConfig;
    use crate::structural::search::tests::inline_project::InlineTestProject;

    #[test]
    fn only_a_proven_dispatch_is_a_transfer() {
        let partial = EvidenceCompleteness::Partial("conversion".into());
        assert_eq!(
            decide(&ProofStatus::Proven, &EvidenceCompleteness::Complete),
            Ok(ProvenTransfer { partial: None })
        );
        assert_eq!(
            decide(&ProofStatus::Proven, &partial),
            Ok(ProvenTransfer {
                partial: Some("conversion".to_owned())
            })
        );
        // Partial completeness never stands in for proof.
        assert_eq!(
            decide(&ProofStatus::Unproven("one of two impls".into()), &partial),
            Err("one of two impls".to_owned())
        );
        assert!(
            decide(
                &ProofStatus::Unproven("x".into()),
                &EvidenceCompleteness::Complete
            )
            .is_err()
        );
    }

    /// `proven_transfer(caller, call, callee)` for the first call of `caller`
    /// into `callee`, against the real provider.
    fn lookup(source: &str, caller: &str, callee: &str) -> Result<ProvenTransfer, String> {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"transfer_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let mut semantic =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let file = project.file("src/lib.rs");
        let outcome = semantic.materialized_outcome(&file).unwrap();
        let artifact = outcome.available_value().unwrap();
        let find = |name: &str| {
            artifact
                .procedures()
                .iter()
                .find(|p| p.locator().declaration().last_segment_name() == Some(name))
                .unwrap()
        };
        let caller_row = find(caller);
        let call = caller_row.call_sites()[0].id;
        let caller_handle = artifact.procedure_handle(caller_row.id()).unwrap();
        let callee_handle = artifact.procedure_handle(find(callee).id()).unwrap();
        let caller = semantic.procedure_value_of_handle(&caller_handle).unwrap();
        let callee = semantic.procedure_value_of_handle(&callee_handle).unwrap();
        proven_transfer(&mut semantic, &caller, call, &callee)
    }

    #[test]
    fn a_direct_call_is_proven_and_complete() {
        assert_eq!(
            lookup("fn a() { b(); } fn b() {}", "a", "b"),
            Ok(ProvenTransfer { partial: None })
        );
    }

    #[test]
    fn a_conversion_through_deref_is_proven_but_partial() {
        let source = "struct Wrapper(i32);\nimpl std::ops::Deref for Wrapper { type Target = i32; fn deref(&self) -> &i32 { &self.0 } }\nfn id_ref(x: &i32) -> &i32 { x }\nfn through_deref(w: &Wrapper) -> &i32 { id_ref(w) }";
        let proven = lookup(source, "through_deref", "id_ref").unwrap();
        assert!(proven.partial.is_some(), "{proven:?}");
    }

    #[test]
    fn a_call_that_does_not_dispatch_into_the_procedure_is_not_a_transfer() {
        let error = lookup("fn a() { b(); } fn b() {} fn c() {}", "a", "c").unwrap_err();
        assert!(error.contains("does not dispatch"), "{error}");
    }

    #[test]
    fn a_dyn_dispatch_candidate_is_not_proven() {
        let source = "trait T { fn f(&self); } struct X; struct Y; impl T for X { fn f(&self) {} } impl T for Y { fn f(&self) {} } fn a(t: &dyn T) { t.f(); }";
        assert_eq!(
            lookup(source, "a", "f"),
            Err("dispatch target is a possible implementor".to_owned())
        );
    }
}
