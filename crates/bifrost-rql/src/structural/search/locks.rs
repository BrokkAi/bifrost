//! Lock acquisition and workspace guard-return discovery for `locks_held_at` (#13611).

use crate::analyzer::semantic_model::FamilyOpen;
use crate::analyzer::store::active_models::{FamilyPresence, FamilyRows};
use brokk_bifrost_core::request_memo::RequestMemo;
use brokk_bifrost_core::retention_budget::{RetainedBytes, RetentionBudget};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ProcedureMemoKey(crate::analyzer::semantic::ExactProcedureIdentity);

impl RetainedBytes for ProcedureMemoKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct SyntaxMemoKey {
    path: String,
    content: crate::analyzer::semantic::ContentIdentity,
}

impl RetainedBytes for SyntaxMemoKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.path.capacity()
    }
}

struct SyntaxMemoValue(crate::analyzer::languages::LockSyntaxFacts);

#[derive(Clone, PartialEq, Eq, Hash)]
struct SyntaxFileKey(String);

impl RetainedBytes for SyntaxFileKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.0.capacity()
    }
}

struct SyntaxFileRevision(crate::analyzer::semantic::ContentIdentity);

impl RetainedBytes for SyntaxFileRevision {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ReturnMemoKey {
    locator: crate::analyzer::semantic::SemanticLocator,
    content: crate::analyzer::semantic::ContentIdentity,
}

impl RetainedBytes for ReturnMemoKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.locator.retained_heap_bytes()
    }
}

struct ReturnMemoValue(crate::analyzer::languages::LockGuardReturn);

impl RetainedBytes for ReturnMemoValue {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

impl RetainedBytes for SyntaxMemoValue {
    fn retained_bytes(&self) -> usize {
        let mut heap = crate::analyzer::store::cache_budget::RetainedHeap::allocated();
        heap.vec(&self.0.guard_returns);
        heap.vec(&self.0.error_propagation);
        heap.vec(&self.0.address_mutability);
        heap.vec(&self.0.mutable_raw_casts);
        heap.vec(&self.0.macro_binding_uses);
        heap.vec(&self.0.storage);
        heap.vec(&self.0.storage_declarations);
        heap.vec(&self.0.parameters);
        std::mem::size_of::<Self>() + heap.total()
    }
}

struct ProcedureMemoValue {
    solved: brokk_bifrost_flow_lib::lockset::Lockset,
    identities: std::collections::HashMap<
        brokk_bifrost_flow_lib::lockset::LockAcquisition,
        super::results::CodeQueryLockIdentity,
    >,
    diagnostics: Vec<LockDiagnostic>,
}

impl RetainedBytes for ProcedureMemoValue {
    fn retained_bytes(&self) -> usize {
        let mut heap = crate::analyzer::store::cache_budget::RetainedHeap::allocated();
        heap.add(self.solved.allocated_heap_bytes());
        heap.map(&self.identities);
        for identity in self.identities.values() {
            if let Some(root) = &identity.root {
                heap.add_allocation(root.name.capacity());
            }
            if let Some(class) = &identity.class {
                heap.add_allocation(class.capacity());
            }
            heap.vec(&identity.path);
            for part in &identity.path {
                heap.add_allocation(part.capacity());
            }
        }
        heap.vec(&self.diagnostics);
        for diagnostic in &self.diagnostics {
            heap.add_allocation(diagnostic.message.capacity());
        }
        std::mem::size_of::<Self>() + heap.total()
    }
}

#[derive(Clone)]
pub(super) struct LockDiagnostic {
    pub(super) code: super::CodeQueryDiagnosticCode,
    pub(super) incompleteness: super::Incompleteness,
    pub(super) impact: super::CodeQueryDiagnosticImpact,
    pub(super) file: crate::analyzer::ProjectFile,
    pub(super) message: String,
    pub(super) replayable: bool,
}

pub(super) struct LockMemo {
    owner: RetentionBudget,
    procedures: RequestMemo<ProcedureMemoKey, ProcedureMemoValue>,
    syntax: RequestMemo<SyntaxMemoKey, SyntaxMemoValue>,
    syntax_files: RequestMemo<SyntaxFileKey, SyntaxFileRevision>,
    returns: RequestMemo<ReturnMemoKey, ReturnMemoValue>,
    #[cfg(test)]
    solves: std::cell::Cell<usize>,
    #[cfg(test)]
    syntax_builds: std::cell::Cell<usize>,
    #[cfg(test)]
    propagation_index_builds: std::cell::Cell<usize>,
    #[cfg(test)]
    propagation_lookups: std::cell::Cell<usize>,
    #[cfg(test)]
    call_ordinal_lookups: std::cell::Cell<usize>,
    #[cfg(test)]
    identity_resolutions: std::cell::Cell<usize>,
    #[cfg(test)]
    return_classifications: std::cell::Cell<usize>,
}

impl LockMemo {
    pub(super) fn new(owner: &RetentionBudget) -> Self {
        Self {
            owner: owner.clone(),
            procedures: RequestMemo::new(owner, "rql.lock_procedures"),
            syntax: RequestMemo::new(owner, "rql.lock_syntax"),
            syntax_files: RequestMemo::new(owner, "rql.lock_syntax_files"),
            returns: RequestMemo::new(owner, "rql.lock_returns"),
            #[cfg(test)]
            solves: std::cell::Cell::new(0),
            #[cfg(test)]
            syntax_builds: std::cell::Cell::new(0),
            #[cfg(test)]
            propagation_index_builds: std::cell::Cell::new(0),
            #[cfg(test)]
            propagation_lookups: std::cell::Cell::new(0),
            #[cfg(test)]
            call_ordinal_lookups: std::cell::Cell::new(0),
            #[cfg(test)]
            identity_resolutions: std::cell::Cell::new(0),
            #[cfg(test)]
            return_classifications: std::cell::Cell::new(0),
        }
    }

    #[cfg(test)]
    pub(super) fn note_call_ordinal_lookup(&self) {
        self.call_ordinal_lookups
            .set(self.call_ordinal_lookups.get() + 1);
    }

    pub(super) fn release_file_window(&mut self) {
        self.procedures = RequestMemo::new(&self.owner, "rql.lock_procedures");
        self.syntax_files = RequestMemo::new(&self.owner, "rql.lock_syntax_files");
    }
}

/// A materialized lock row owns its source anchor and public presentation.
#[derive(Debug, Clone)]
pub(super) struct LockHeldValue {
    pub(super) file: crate::analyzer::ProjectFile,
    pub(super) anchor: crate::analyzer::Range,
    pub(super) row: super::results::CodeQueryLockHeld,
}

pub(super) fn detailed_key(value: &LockHeldValue) -> super::results::DetailedCodeQueryKey {
    super::results::DetailedCodeQueryKey::LockHeld {
        id: value.row.id.clone(),
        procedure_id: value.row.procedure_id.clone(),
        hold: value.row.hold.as_str().to_owned(),
    }
}

pub(super) fn result_ref(value: &LockHeldValue) -> super::results::CodeQueryResultRef {
    super::results::CodeQueryResultRef::LockHeld {
        id: value.row.id.clone(),
        path: value.row.path.clone(),
        range: value.row.range,
        procedure_id: value.row.procedure_id.clone(),
        hold: value.row.hold.as_str(),
    }
}

fn checked_discovery<T>(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    file: &crate::analyzer::ProjectFile,
    question: impl FnOnce() -> T,
) -> Option<T> {
    let cancellation = context.lock_cancellation().clone();
    let mut request = crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest::new(
        &mut context.lock_cfg_budget,
        &cancellation,
    );
    if let Err(error) = request.visit_node::<crate::analyzer::semantic::ProgramPointId>() {
        context.lock_work_failure(file, error);
        return None;
    }
    let answer = question();
    if let Err(error) = request.visit_node::<crate::analyzer::semantic::ProgramPointId>() {
        context.lock_work_failure(file, error);
        return None;
    }
    Some(answer)
}

pub(super) fn lock_acquire_families(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    file: &crate::analyzer::ProjectFile,
    language: &str,
    member: &str,
    has_receiver: bool,
) -> Option<FamilyRows<Vec<(String, String, bool)>>> {
    let models = context.lock_active_models();
    if models.is_none() && !context.lock_models_proven_absent() {
        checked_discovery(context, file, || ())?;
        report_missing_snapshot(context, file);
        return None;
    }
    checked_discovery(context, file, || match models {
        Some(models) => models.lock_acquire_families(language, member, has_receiver),
        None => FamilyRows {
            rows: Vec::new(),
            jvm_open: Some(FamilyOpen::content_for_realm(
                "no active model snapshot",
                language,
            )),
        },
    })
}

pub(super) fn lock_held_expansions(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    call: &super::CallSiteValue,
) -> Vec<super::PipelineExpansion> {
    let incomplete_before = context.lock_incomplete_events;
    let Some((procedure, call_id)) = context.selected_source_call(call, "locks_held_at") else {
        return Vec::new();
    };
    let language = crate::analyzer::common::language_for_file(&call.0.file).config_label();
    let models = context.lock_active_models();
    let proven_absent = context.lock_models_proven_absent();
    let Some(presence) = checked_discovery(context, &call.0.file, || {
        models.map(|models| models.lock_acquire_presence(language))
    }) else {
        return Vec::new();
    };
    let presence = presence.or_else(|| proven_absent.then_some(FamilyPresence::Absent));
    match presence {
        Some(FamilyPresence::Open(open)) => report_open(context, &call.0.file, open),
        Some(FamilyPresence::Absent) => {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                super::Incompleteness::Content,
                super::CodeQueryDiagnosticImpact::Incomplete,
                &call.0.file,
                "locks_held_at has no active lock acquisition model",
            );
        }
        Some(FamilyPresence::Present) => {}
        None => report_missing_snapshot(context, &call.0.file),
    }
    let Some(solved) = procedure_locks(context, &procedure) else {
        return Vec::new();
    };
    let cancellation = context.lock_cancellation().clone();
    let mut budget = std::mem::take(&mut context.lock_cfg_budget);
    let result = solve_and_project(
        context,
        &procedure,
        call,
        call_id,
        &solved,
        &mut budget,
        &cancellation,
    );
    context.lock_cfg_budget = budget;
    match result {
        Ok(mut rows) => {
            if context.lock_incomplete_events != incomplete_before {
                for expansion in &mut rows {
                    if let super::PipelineValue::LockHeld(value) = &mut expansion.value {
                        value.row.completeness = "incomplete";
                    }
                }
            }
            rows
        }
        Err(failure) => {
            context.lock_work_failure(&call.0.file, failure);
            Vec::new()
        }
    }
}

fn report_missing_snapshot(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    file: &crate::analyzer::ProjectFile,
) {
    context.join_reuse(super::EXECUTION_DEPENDENT);
    context.push_diagnostic(
        super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        super::Incompleteness::Operational(super::DerivationExecutionCause::Snapshot),
        super::CodeQueryDiagnosticImpact::Incomplete,
        file,
        "locks_held_at active_model_snapshot_unavailable",
    );
}

/// Bind the root receiver or argument. A projected port retains this root
/// only as an anchor; its lock identity and hold remain unknown.
///
/// A Rust path call `Mutex::lock(&mutex)` stores its explicit receiver as the
/// call's first written argument, so written positions are translated through
/// the call-site binding helpers rather than read unshifted. When the target
/// is not an instance method or the call establishes no receiver convention,
/// the port stays unbound and the caller reports Unknown instead of reading a
/// different value as the lock.
pub(super) fn resolve_modeled_summary_input(
    handle: &crate::analyzer::semantic::ProcedureHandle,
    site: &crate::analyzer::semantic::SemanticCallSite,
    summary_has_receiver: bool,
    input: &crate::analyzer::semantic_model::CompiledSummaryInput,
    actual_to_formal: Option<&[u32]>,
) -> Option<(
    crate::analyzer::semantic::ValueId,
    brokk_bifrost_flow_lib::lockset::LockActualPort,
)> {
    use crate::analyzer::semantic_model::CompiledSummaryInput;
    use brokk_bifrost_flow_lib::lockset::LockActualPort;
    let call = handle.call_site_handle(site.id)?;
    match input {
        CompiledSummaryInput::Receiver { .. } => call
            .target_receiver_value(summary_has_receiver)
            .map(|value| (value, LockActualPort::Receiver)),
        CompiledSummaryInput::Parameter { ordinal, .. } => {
            let index = match actual_to_formal {
                Some(mapping) => {
                    let mut positions = mapping
                        .iter()
                        .enumerate()
                        .filter(|(_, formal)| *formal == ordinal);
                    let first = positions.next()?.0;
                    if positions.next().is_some() {
                        return None;
                    }
                    first
                }
                None => {
                    use crate::analyzer::semantic::{ArgumentDomain, CallArgumentExpansion};
                    if site.arguments.iter().any(|argument| {
                        argument.keyword.is_some()
                            || argument.expansion
                                != CallArgumentExpansion::Direct(ArgumentDomain::Positional)
                    }) {
                        return None;
                    }
                    usize::try_from(*ordinal).ok()?
                }
            };
            // A receiver-bearing target whose call proves no receiver route
            // (neither method syntax nor an explicit receiver argument) cannot
            // say which written argument is the ordinary parameter at `index`.
            if summary_has_receiver
                && site.receiver.is_none()
                && call.receiver_argument_index(summary_has_receiver).is_none()
            {
                return None;
            }
            let written = call.target_argument_index(summary_has_receiver, index)?;
            site.arguments
                .get(written)
                .map(|arg| (arg.value, LockActualPort::Argument(written)))
        }
    }
}

/// Stable modeled-port identity, including the formal root and each path step.
fn modeled_port_identity(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    file: &crate::analyzer::ProjectFile,
    input: &crate::analyzer::semantic_model::CompiledSummaryInput,
) -> Option<crate::analyzer::semantic::StableDigest> {
    use crate::analyzer::semantic::PatternProjectionStep;
    use crate::analyzer::semantic_model::CompiledSummaryInput;
    let mut digest =
        crate::analyzer::semantic::LengthDelimitedDigest::new(b"bifrost.lock-modeled-port.v1");
    match input {
        CompiledSummaryInput::Receiver { .. } => digest.push(b"receiver"),
        CompiledSummaryInput::Parameter { ordinal, .. } => {
            digest.push(b"parameter");
            digest.push(&ordinal.to_le_bytes());
        }
    }
    match input.path() {
        None => digest.push(b"no-path"),
        Some(path) => {
            digest.push(b"path");
            for step in path.iter() {
                checked_discovery(context, file, || ())?;
                match step {
                    PatternProjectionStep::Tuple(index) => {
                        digest.push(b"tuple");
                        digest.push(&index.to_le_bytes());
                    }
                    PatternProjectionStep::Named(name) => {
                        digest.push(b"named");
                        digest.push(name.as_bytes());
                    }
                    PatternProjectionStep::Variant { declaration } => {
                        digest.push(b"variant");
                        digest.push(declaration.as_bytes());
                    }
                    PatternProjectionStep::Element => digest.push(b"element"),
                }
            }
        }
    }
    Some(digest.finish())
}

fn report_open(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    file: &crate::analyzer::ProjectFile,
    open: FamilyOpen,
) {
    let (cause, kind) = if open.is_cancellation() {
        (
            super::Incompleteness::Operational(super::DerivationExecutionCause::Cancelled),
            "cancelled",
        )
    } else if open.is_stale_membership() {
        (
            super::Incompleteness::Operational(super::DerivationExecutionCause::Snapshot),
            "stale_membership",
        )
    } else if open.is_read_failure() {
        (
            super::Incompleteness::Operational(super::DerivationExecutionCause::Provider),
            "model_read_failure",
        )
    } else if open
        .is_index_unavailable_for(crate::analyzer::common::language_for_file(file).config_label())
    {
        (
            super::Incompleteness::Operational(super::DerivationExecutionCause::Snapshot),
            "lock_index_unavailable",
        )
    } else if open.is_execution_dependent() {
        (
            super::Incompleteness::Operational(super::DerivationExecutionCause::Provider),
            "model_read_failure",
        )
    } else {
        (super::Incompleteness::Content, "realm_content_open")
    };
    if matches!(cause, super::Incompleteness::Operational(_)) {
        context.join_reuse(super::EXECUTION_DEPENDENT);
    }
    context.push_diagnostic(
        super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        cause,
        super::CodeQueryDiagnosticImpact::Incomplete,
        file,
        &format!(
            "locks_held_at {kind} for {}: {}",
            file.language().config_label(),
            open.reason
        ),
    );
}

fn member_match(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    file: &crate::analyzer::ProjectFile,
    language: &str,
    owner: &str,
    member: &str,
    has_receiver: bool,
    arity: u32,
) -> Option<crate::analyzer::store::active_models::ProcedureSummaryMatch> {
    checked_discovery(context, file, || ())?;
    let answer = context.lock_member_summary(language, owner, member, has_receiver, arity);
    checked_discovery(context, file, || ())?;
    if answer.is_none() {
        context.push_diagnostic(
            super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            super::Incompleteness::Content,
            super::CodeQueryDiagnosticImpact::Incomplete,
            file,
            "locks_held_at has no active model snapshot",
        );
    }
    answer
}

/// Bind one resolved external call through the target-aware matcher. A
/// resolver-proved external target carries more than the `(owner, member,
/// arity)` shape: Rust member applicability, the selected Python distribution
/// artifact, and the call's actual-to-formal slots. The shape-only member
/// lookup used for unresolved candidates skips all three, so only this
/// matcher may support a proven acquisition.
fn external_target_match(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    file: &crate::analyzer::ProjectFile,
    target: &crate::analyzer::semantic::UnmaterializedExternalTarget,
) -> Option<crate::analyzer::store::active_models::ProcedureSummaryMatch> {
    checked_discovery(context, file, || ())?;
    let answer = context.lock_external_target_summary(target);
    checked_discovery(context, file, || ())?;
    if answer.is_none() {
        context.push_diagnostic(
            super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            super::Incompleteness::Content,
            super::CodeQueryDiagnosticImpact::Incomplete,
            file,
            "locks_held_at has no active model snapshot",
        );
    }
    answer
}

fn apply_member_match(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
    site: &crate::analyzer::semantic::SemanticCallSite,
    matched: crate::analyzer::store::active_models::ProcedureSummaryMatch,
    binding: brokk_bifrost_flow_lib::lockset::AcquireBinding,
    guard: (bool, bool),
    acquisitions: &mut Vec<brokk_bifrost_flow_lib::lockset::LockAcquisition>,
) {
    use crate::analyzer::semantic_model::{
        AuthoredLockMode, CompiledConcurrencyEffect, Completeness, SemanticModelMatchDisposition,
    };
    use brokk_bifrost_flow_lib::lockset::{LockAcquisition, LockMode};
    // Applicability belongs to the target, not to the shape. An empty match
    // whose applicability is open or rejected is not an absence: the call may
    // still acquire, so it must report incomplete rather than answer empty.
    let applicability_incomplete = matched.applicability
        != crate::analyzer::semantic_model::ProcedureSummaryApplicability::Complete;
    let mut uncertain = match matched.disposition {
        SemanticModelMatchDisposition::Open(open) => {
            report_open(context, procedure.file(), open);
            true
        }
        SemanticModelMatchDisposition::Conflict => {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                super::Incompleteness::Content,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at lock model match is ambiguous",
            );
            true
        }
        SemanticModelMatchDisposition::Empty => {
            if applicability_incomplete {
                context.push_diagnostic(
                    super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    super::Incompleteness::Content,
                    super::CodeQueryDiagnosticImpact::Incomplete,
                    procedure.file(),
                    "locks_held_at model applicability is incomplete",
                );
            }
            return;
        }
        SemanticModelMatchDisposition::Unique => false,
    };
    if applicability_incomplete {
        context.push_diagnostic(
            super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            super::Incompleteness::Content,
            super::CodeQueryDiagnosticImpact::Incomplete,
            procedure.file(),
            "locks_held_at model applicability is incomplete",
        );
        uncertain = true;
    }
    for selected in matched.records {
        if checked_discovery(context, procedure.file(), || ()).is_none() {
            return;
        }
        let incomplete = uncertain || selected.record.completeness != Completeness::Complete;
        if selected.record.completeness != Completeness::Complete {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                super::Incompleteness::Content,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at selected model is incomplete",
            );
        }
        for effect in &selected.record.concurrency_effects {
            if checked_discovery(context, procedure.file(), || ()).is_none() {
                return;
            }
            let CompiledConcurrencyEffect::LockAcquire {
                lock,
                mode,
                condition,
            } = effect
            else {
                continue;
            };
            let Some((value, lock_port)) = resolve_modeled_summary_input(
                &procedure.handle,
                site,
                selected.record.target.has_receiver,
                lock,
                selected.actual_to_formal.as_deref(),
            )
            .filter(|_| condition.is_none()) else {
                context.push_diagnostic(
                    super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    super::Incompleteness::Content,
                    super::CodeQueryDiagnosticImpact::Incomplete,
                    procedure.file(),
                    if lock.path().is_some() {
                        "locks_held_at projected_heap_port_not_modeled"
                    } else if condition.is_some() {
                        "locks_held_at conditional_acquisition_not_modeled"
                    } else {
                        "locks_held_at lock_port_unresolved"
                    },
                );
                continue;
            };
            let Some(modeled_port) = modeled_port_identity(context, procedure.file(), lock) else {
                return;
            };
            acquisitions.push(LockAcquisition {
                call: site.id,
                lock: value,
                lock_port,
                modeled_port,
                guard_owned: guard.0,
                may_fail: guard.1,
                binding: if lock.path().is_some() {
                    brokk_bifrost_flow_lib::lockset::AcquireBinding::ProjectedHeapPortNotModeled
                } else if incomplete {
                    brokk_bifrost_flow_lib::lockset::AcquireBinding::ModelIncomplete
                } else {
                    binding
                },
                mode: match mode {
                    AuthoredLockMode::Exclusive => LockMode::Exclusive,
                    AuthoredLockMode::Shared => LockMode::Shared,
                },
            });
        }
    }
}

/// Resolve exact external calls through the target-aware active-model matcher,
/// and unresolved call families through Q3 followed by the shape-only member
/// matcher at the actual call arity.
fn modeled_acquisitions(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
) -> (
    Vec<brokk_bifrost_flow_lib::lockset::LockAcquisition>,
    Vec<brokk_bifrost_flow_lib::lockset::GuardReturnBoundary>,
) {
    use super::dispatch::{DispatchBoundaryClass, DispatchCompleteness, DispatchProof};
    use brokk_bifrost_flow_lib::lockset::AcquireBinding;
    let mut acquisitions = Vec::new();
    let mut returned_guards = Vec::new();
    let semantics = procedure.handle.semantics();
    for site in semantics.call_sites() {
        if checked_discovery(context, procedure.file(), || ()).is_none() {
            break;
        }
        let source = procedure.mapping_source(site.source);
        if source.path != procedure.wire_path() {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                super::Incompleteness::Content,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at cannot bind a call from a different source file",
            );
            continue;
        }
        let range = crate::analyzer::Range {
            start_byte: source.start_byte,
            end_byte: source.end_byte,
            start_line: source.range.start_line,
            end_line: source.range.end_line,
        };
        let (dispatch, cause) = context.dispatch_at_source_with_cause(procedure.file(), range);
        if matches!(cause, super::Incompleteness::Operational(_)) {
            context.join_reuse(super::EXECUTION_DEPENDENT);
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                cause,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at call dispatch was incomplete",
            );
        }
        // A single proven external arm with a resolver-owned call shape is an
        // exact target, not a possible candidate. Bind it through the
        // target-aware matcher so the model's applicability checks and the
        // call's actual-to-formal mapping decide the acquisition. The exact
        // artifact target (no owner identity) and every unresolved or
        // uncertified family stay on the candidate path below.
        let exact = match (
            dispatch.coverage.is_exhaustive(),
            dispatch.unnamed_boundaries.is_empty(),
            dispatch.arms.as_slice(),
        ) {
            (true, true, [arm]) if arm.proof == DispatchProof::Proven => {
                arm.external_callee_identity.as_ref().and_then(|identity| {
                    arm.unmaterialized_target
                        .as_ref()
                        .filter(|target| {
                            target.has_resolver_owned_call_shape()
                                && target.owner_fqn() == identity.owner_fqn()
                                && target.member() == identity.member()
                        })
                        .map(|target| (identity, target))
                })
            }
            _ => None,
        };
        if let Some((identity, target)) = exact {
            if let Some(matched) = external_target_match(context, procedure.file(), target) {
                apply_member_match(
                    context,
                    procedure,
                    site,
                    matched,
                    AcquireBinding::Proven,
                    crate::analyzer::languages::language_support(procedure.file().language())
                        .map_or((false, false), |support| {
                            (
                                support.lock_acquire_returns_guard(
                                    identity.owner_fqn(),
                                    identity.member(),
                                ),
                                support
                                    .lock_acquire_may_fail(identity.owner_fqn(), identity.member()),
                            )
                        }),
                    &mut acquisitions,
                );
            }
            continue;
        }
        // Only a single, proven workspace target has a declared return we
        // can classify. Other possible workspace targets stay incomplete.
        if dispatch.coverage.is_exhaustive()
            && dispatch.unnamed_boundaries.is_empty()
            && dispatch.arms.len() == 1
            && dispatch.arms[0].proof == DispatchProof::Proven
            && dispatch.arms[0].completeness == DispatchCompleteness::Complete
            && dispatch.arms[0].target_procedure.is_some()
        {
            if let Some(boundary) =
                workspace_guard_return(context, procedure, site.id, &dispatch.arms[0])
            {
                returned_guards.push(boundary);
            }
            continue;
        }
        // An external-only target set cannot name a workspace return. Proven
        // arms and external unnamed boundaries are not enough on their own:
        // the dispatch oracle can report Open coverage independently of arm
        // proof, and an unnamed external boundary keeps its class even when
        // that boundary is unproven. The visible external targets are the
        // whole set only when coverage is exhaustive, or when every retained
        // boundary is itself a proven external target.
        let external_only = (dispatch.coverage.is_exhaustive()
            || dispatch.residual_proven_external)
            && (!dispatch.arms.is_empty() || !dispatch.unnamed_boundaries.is_empty())
            && !dispatch.has_consulted_import_gap
            && dispatch
                .unnamed_boundaries
                .iter()
                .all(|boundary| *boundary == DispatchBoundaryClass::External)
            && dispatch.arms.iter().all(|arm| {
                arm.proof == DispatchProof::Proven
                    && arm.target_procedure.is_none()
                    && arm.external_callee_identity.is_some()
            });
        if !external_only && !matches!(cause, super::Incompleteness::Operational(_)) {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                cause,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                &format!(
                    "locks_held_at call return targets are unclassified at {}:{}",
                    source.range.start_line, source.range.start_column
                ),
            );
        }
        let Some(callee) = semantics.value(site.callee) else {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                cause,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at call has no structured callee value",
            );
            continue;
        };
        let Some(mapping) = semantics.source_mapping(callee.source) else {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                cause,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at callee mapping is unavailable",
            );
            continue;
        };
        let name = procedure.mapping_source(callee.source);
        if mapping.kind != crate::analyzer::semantic::SourceMappingKind::Exact
            || name.path != procedure.wire_path()
        {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                cause,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at callee mapping is not exact",
            );
            continue;
        }
        let Some(member) = procedure.source_text().get(name.start_byte..name.end_byte) else {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                cause,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at call member source is unavailable",
            );
            continue;
        };
        let language = procedure.file().language().config_label();
        let has_receiver = site.receiver.is_some();
        let Ok(arity) = u32::try_from(site.arguments.len()) else {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                cause,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at call arity is unavailable",
            );
            continue;
        };
        let Some(families) =
            lock_acquire_families(context, procedure.file(), language, member, has_receiver)
        else {
            continue;
        };
        if let Some(open) = families.open_for_language(language) {
            report_open(context, procedure.file(), open);
        }
        for (owner, member, receiver) in families.rows {
            if checked_discovery(context, procedure.file(), || ()).is_none() {
                break;
            }
            if let Some(matched) = member_match(
                context,
                procedure.file(),
                language,
                &owner,
                &member,
                receiver,
                arity,
            ) {
                apply_member_match(
                    context,
                    procedure,
                    site,
                    matched,
                    AcquireBinding::DispatchUnprovenCandidate,
                    (false, false),
                    &mut acquisitions,
                );
            }
        }
    }
    (acquisitions, returned_guards)
}

fn workspace_guard_return(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
    call: crate::analyzer::semantic::CallSiteId,
    arm: &super::dispatch::DispatchArm,
) -> Option<brokk_bifrost_flow_lib::lockset::GuardReturnBoundary> {
    use brokk_bifrost_analysis::analyzer::languages::LockGuardReturn;
    use brokk_bifrost_flow_lib::lockset::{GuardReturnBoundary, GuardReturnCause, GuardReturnMode};
    let unproven = || GuardReturnBoundary {
        call,
        cause: GuardReturnCause::ReturnTypeUnproven,
        mode: GuardReturnMode::Unknown,
    };
    // The return-fact index records function items only. A closure, lambda,
    // constructor, initializer, accessor or operator has no fact of its own,
    // and its anchor can fall inside the fact of the function that contains
    // it. Only a callable kind the index records may be classified.
    if !matches!(
        arm.target_kind,
        Some(
            crate::analyzer::semantic::ProcedureKind::Function
                | crate::analyzer::semantic::ProcedureKind::Method
                | crate::analyzer::semantic::ProcedureKind::LocalFunction
        )
    ) {
        return Some(unproven());
    }
    let Some(locator) = arm.target_locator.as_ref() else {
        return Some(unproven());
    };
    let analyzer = context.analyzer();
    if locator.mount()
        != crate::analyzer::semantic::WorkspaceMountId::from_root(analyzer.project().root())
    {
        return Some(unproven());
    }
    let Some(file) = analyzer
        .project()
        .file_by_rel_path(locator.path().as_path())
    else {
        return Some(unproven());
    };
    if checked_discovery(context, &file, || ()).is_none() {
        return Some(unproven());
    }
    // Every file used by the lock step is pinned to its first admitted source
    // revision for this file window. A changed generation is incomplete, even if a
    // syntax memo for either revision still exists.
    let Some((source, content)) = context.lock_admitted_source(&file) else {
        return Some(unproven());
    };
    // Dispatch resolved this callee before the lock step admitted the file. If
    // the admitted revision is not the one the arm's procedure key resolved,
    // the locator span belongs to a different source: reading it against the
    // admitted text could classify a guard-returning callee as NoGuard, so
    // report the changed generation instead. The caller already requires a
    // durable key; a missing one is still never a proof.
    let Some(key) = arm.target_procedure.as_ref() else {
        return Some(unproven());
    };
    if key.0.revision().content() != content {
        context.push_source_generation_changed(&file);
        return Some(unproven());
    }
    let file_key = SyntaxFileKey(file.rel_path().to_string_lossy().into_owned());
    if let Some(revision) = context.lock_memo.syntax_files.get(&file_key)
        && revision.0 != content
    {
        context.push_source_generation_changed(&file);
        return Some(unproven());
    }
    let cached = context.lock_memo.syntax.get(&SyntaxMemoKey {
        path: file_key.0,
        content,
    });
    let facts = if let Some(facts) = cached {
        facts
    } else {
        let cancellation = context.lock_cancellation().clone();
        let mut budget = std::mem::take(&mut context.lock_cfg_budget);
        let result = syntax_facts(
            context,
            &file,
            &source,
            content,
            &mut crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest::new(
                &mut budget,
                &cancellation,
            ),
        );
        context.lock_cfg_budget = budget;
        match result {
            Ok(facts) if !facts.0.index_unavailable => facts,
            Ok(_) => return Some(unproven()),
            Err(error) => {
                context.lock_work_failure(procedure.file(), error);
                return Some(unproven());
            }
        }
    };
    let span = locator.anchor().span();
    let start = span.start_byte() as usize;
    let end = span.end_byte() as usize;
    let key = ReturnMemoKey {
        locator: locator.clone(),
        content,
    };
    let result = if let Some(value) = context.lock_memo.returns.get(&key) {
        value.0
    } else {
        let cancellation = context.lock_cancellation().clone();
        let mut budget = std::mem::take(&mut context.lock_cfg_budget);
        let charge = crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest::new(
            &mut budget,
            &cancellation,
        )
        .visit_pairs(facts.0.guard_returns.len());
        context.lock_cfg_budget = budget;
        if let Err(error) = charge {
            context.lock_work_failure(procedure.file(), error);
            return Some(unproven());
        }
        #[cfg(test)]
        context
            .lock_memo
            .return_classifications
            .set(context.lock_memo.return_classifications.get() + 1);
        // The index stores each function item's full span, and a selected
        // function item's locator anchor is its own span. Require the fact for
        // exactly this item: containment would let an enclosing function
        // answer for a callable nested inside it.
        let result = facts
            .0
            .guard_returns
            .iter()
            .find(|((lo, hi), _)| *lo == start && *hi == end)
            .map(|(_, result)| *result)
            .unwrap_or(LockGuardReturn::Unproven);
        context
            .lock_memo
            .returns
            .insert(key, ReturnMemoValue(result));
        result
    };
    match result {
        LockGuardReturn::NoGuard => None,
        LockGuardReturn::Unproven => Some(unproven()),
        LockGuardReturn::Exclusive => Some(GuardReturnBoundary {
            call,
            cause: GuardReturnCause::ReturnsLockGuard,
            mode: GuardReturnMode::Exclusive,
        }),
        LockGuardReturn::Shared => Some(GuardReturnBoundary {
            call,
            cause: GuardReturnCause::ReturnsLockGuard,
            mode: GuardReturnMode::Shared,
        }),
        LockGuardReturn::GuardModeUnknown => Some(GuardReturnBoundary {
            call,
            cause: GuardReturnCause::ReturnsLockGuard,
            mode: GuardReturnMode::Unknown,
        }),
    }
}

struct HopOracle<'a, 'w> {
    context: &'a mut super::semantic::SemanticQueryContext<'w>,
    procedure: &'a super::semantic::SemanticProcedureValue,
    syntax: &'a crate::analyzer::languages::LockSyntaxFacts,
}

impl brokk_bifrost_flow_lib::lockset::ReceiverPayloadHops for HopOracle<'_, '_> {
    fn receiver_payload_hop(
        &mut self,
        call: &crate::analyzer::semantic::SemanticCallSite,
        request: &mut crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest<'_>,
    ) -> Result<
        brokk_bifrost_flow_lib::lockset::GuardPayloadHop,
        crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError<
            crate::analyzer::semantic::ProgramPointId,
        >,
    > {
        use super::dispatch::DispatchProof;
        use brokk_bifrost_flow_lib::lockset::GuardPayloadHop;
        let location = self.procedure.mapping_source(call.source);
        if location.path != self.procedure.wire_path() {
            return Ok(GuardPayloadHop::Other);
        }
        let range = crate::analyzer::Range {
            start_byte: location.start_byte,
            end_byte: location.end_byte,
            start_line: location.range.start_line,
            end_line: location.range.end_line,
        };
        request.visit_node()?;
        let (answer, cause) = self
            .context
            .dispatch_at_source_with_cause(self.procedure.file(), range);
        request.visit_node()?;
        let identity = match (
            answer.coverage.is_exhaustive(),
            answer.unnamed_boundaries.is_empty(),
            answer.arms.as_slice(),
        ) {
            (true, true, [arm]) if arm.proof == DispatchProof::Proven => {
                arm.external_callee_identity.as_ref()
            }
            _ => None,
        };
        let Some(identity) = identity else {
            if matches!(cause, super::Incompleteness::Operational(_)) {
                self.context.join_reuse(super::EXECUTION_DEPENDENT);
                self.context.push_diagnostic(
                    super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    cause,
                    super::CodeQueryDiagnosticImpact::Incomplete,
                    self.procedure.file(),
                    "locks_held_at guard hop dispatch was incomplete",
                );
            }
            return Ok(GuardPayloadHop::Other);
        };
        let Some(support) =
            crate::analyzer::languages::language_support(self.procedure.file().language())
        else {
            return Ok(GuardPayloadHop::Other);
        };
        let is_hop = |poison| {
            support.call_result_is_receiver_payload(identity.owner_fqn(), identity.member(), poison)
                == crate::analyzer::languages::ReceiverPayloadHop::Identity
        };
        if is_hop(false) {
            return Ok(GuardPayloadHop::Identity);
        }
        if !is_hop(true) {
            return Ok(GuardPayloadHop::Other);
        }

        // The selected-definition outcome has no standard-root certificate
        // (#14436), so no callback can yet prove an identity-preserving hop.
        Ok(GuardPayloadHop::PoisonCallbackUnproven)
    }

    fn opaque_macro_bindings(
        &self,
        source: crate::analyzer::semantic::SourceMappingId,
    ) -> &[crate::analyzer::languages::MacroBindingUse] {
        let source = self.procedure.mapping_source(source);
        if source.path != self.procedure.wire_path() {
            return &[];
        }
        let key = (source.start_byte, source.end_byte);
        let spans = &self.syntax.macro_binding_uses;
        let start = spans.partition_point(|(span, _)| *span < key);
        let end = spans.partition_point(|(span, _)| *span <= key);
        &spans[start..end]
    }

    fn mutable_address_kind(&mut self, id: crate::analyzer::semantic::ValueId) -> Option<bool> {
        let value = self.procedure.handle.semantics().value(id)?;
        let source = self.procedure.mapping_source(value.source);
        if source.path != self.procedure.wire_path() {
            return None;
        }
        let key = (source.start_byte, source.end_byte);
        self.syntax
            .address_mutability
            .binary_search_by_key(&key, |(span, _)| *span)
            .ok()
            .map(|index| self.syntax.address_mutability[index].1)
    }

    fn is_mutable_raw_cast(&self, id: crate::analyzer::semantic::SourceMappingId) -> bool {
        let source = self.procedure.mapping_source(id);
        source.path == self.procedure.wire_path()
            && self
                .syntax
                .mutable_raw_casts
                .binary_search(&(source.start_byte, source.end_byte))
                .is_ok()
    }

    fn is_error_propagation_payload(&mut self, id: crate::analyzer::semantic::ValueId) -> bool {
        #[cfg(test)]
        self.context
            .lock_memo
            .propagation_lookups
            .set(self.context.lock_memo.propagation_lookups.get() + 1);
        self.procedure
            .handle
            .semantics()
            .value(id)
            .is_some_and(|value| {
                let source = self.procedure.mapping_source(value.source);
                source.path == self.procedure.wire_path()
                    && self
                        .syntax
                        .error_propagation
                        .binary_search(&(source.start_byte, source.end_byte))
                        .is_ok()
            })
    }
}

fn admitted_site(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
    source_id: crate::analyzer::semantic::SourceMappingId,
    role: brokk_bifrost_analysis::site_context::SiteRole,
) -> Option<brokk_bifrost_analysis::site_context::SiteContextView> {
    use brokk_bifrost_analysis::site_context::{
        SiteAdmissionRefusal, SiteContext, SiteLocation, SiteValue, UnknownValueCause, view,
    };
    let Some(mapping) = procedure.handle.semantics().source_mapping(source_id) else {
        context.push_diagnostic(
            super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            super::Incompleteness::Content,
            super::CodeQueryDiagnosticImpact::Incomplete,
            procedure.file(),
            "locks_held_at site mapping is unavailable",
        );
        return None;
    };
    if mapping.kind != crate::analyzer::semantic::SourceMappingKind::Exact {
        context.push_diagnostic(
            super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            super::Incompleteness::Content,
            super::CodeQueryDiagnosticImpact::Incomplete,
            procedure.file(),
            "locks_held_at site mapping is not exact",
        );
        return None;
    }
    let source = procedure.mapping_source(source_id);
    let Some(text) = (source.path == procedure.wire_path())
        .then(|| {
            procedure
                .source_text()
                .get(source.start_byte..source.end_byte)
        })
        .flatten()
    else {
        context.push_diagnostic(
            super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            super::Incompleteness::Content,
            super::CodeQueryDiagnosticImpact::Incomplete,
            procedure.file(),
            "locks_held_at site source is unavailable",
        );
        return None;
    };
    let site = SiteContext {
        site: SiteLocation::Source {
            path: procedure.file().clone(),
            byte_range: source.start_byte..source.end_byte,
            start_line: source.range.start_line,
            start_column: source.range.start_column,
            end_line: source.range.end_line,
            end_column: source.range.end_column,
            text: text.to_owned(),
        },
        role,
        value: SiteValue::Unknown(UnknownValueCause::NotConstant),
    };
    let result = view(&site, &context.site_admission());
    match result {
        Ok(view) => {
            if matches!(
                view.site,
                brokk_bifrost_analysis::site_context::SiteLocationView::Unrendered {
                    reason: brokk_bifrost_analysis::site_context::UnrenderedReason::RenderBudget,
                    ..
                }
            ) {
                context.join_reuse(super::EXECUTION_DEPENDENT);
                context.push_diagnostic(
                    super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    super::Incompleteness::Operational(super::DerivationExecutionCause::Budget),
                    super::CodeQueryDiagnosticImpact::Incomplete,
                    procedure.file(),
                    "locks_held_at site text admission exceeded its retained budget",
                );
            }
            Some(view)
        }
        Err(refusal) => {
            context.join_reuse(super::EXECUTION_DEPENDENT);
            let cause = match refusal {
                SiteAdmissionRefusal::OwnerUnavailable => super::DerivationExecutionCause::Provider,
                SiteAdmissionRefusal::RetainedBytes => super::DerivationExecutionCause::Budget,
            };
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                super::Incompleteness::Operational(cause),
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                &format!("locks_held_at site admission refused: {refusal:?}"),
            );
            None
        }
    }
}

fn hold_unknown(
    reason: brokk_bifrost_flow_lib::lockset::HoldUnknown,
) -> super::results::CodeQueryLockHoldUnknown {
    use super::results::CodeQueryLockHoldUnknown as Wire;
    use brokk_bifrost_flow_lib::lockset::{EscapeKind, HoldUnknown};
    match reason {
        HoldUnknown::PoisonCallbackUnproven { .. } => Wire::PoisonCallbackUnproven,
        HoldUnknown::Escape { kind, .. } => match kind {
            EscapeKind::Returned => Wire::GuardReturned,
            EscapeKind::StoredInField => Wire::GuardStoredInField,
            EscapeKind::StoredInCollection => Wire::GuardStoredInCollection,
            EscapeKind::MovedIntoCall => Wire::GuardMovedIntoCall,
            EscapeKind::MovedToAnotherLocal => Wire::GuardMovedToAnotherLocal,
            EscapeKind::CapturedByClosure => Wire::GuardCapturedByClosure,
        },
        HoldUnknown::ReleaseMechanismUnsupported => Wire::ReleaseMechanismUnsupported,
        HoldUnknown::TemporaryGuardReleaseNotModeled => Wire::TemporaryGuardReleaseNotModeled,
        HoldUnknown::ReleaseOnEdgeNotModeled { .. } => Wire::ReleaseOnEdgeNotModeled,
        HoldUnknown::AmbiguousGuardRelease { .. } => Wire::AmbiguousGuardRelease,
        HoldUnknown::OwnerReassigned { .. } => Wire::GuardOwnerReassigned,
        HoldUnknown::OwnerBorrowed { .. } => Wire::GuardOwnerBorrowed,
        HoldUnknown::CarrierUsedOtherwise { .. } => Wire::GuardCarrierUsedOtherwise,
        HoldUnknown::ControlGap { .. } => Wire::ControlGap,
        HoldUnknown::DispatchUnprovenLockCandidate => Wire::DispatchUnprovenLockCandidate,
        HoldUnknown::LockModelIncomplete => Wire::LockModelIncomplete,
        HoldUnknown::ProjectedHeapPortNotModeled => Wire::ProjectedHeapPortNotModeled,
    }
}

fn unknown_identity(
    cause: super::results::CodeQueryLockIdentityUnknown,
) -> super::results::CodeQueryLockIdentity {
    super::results::CodeQueryLockIdentity {
        root: None,
        path: Vec::new(),
        class: None,
        inline: false,
        unknown_cause: Some(cause),
    }
}

fn identity_of(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
    paths: &brokk_bifrost_flow_lib::lockset::LockPathIndex,
    acquisition: &brokk_bifrost_flow_lib::lockset::LockAcquisition,
    lockset: &brokk_bifrost_flow_lib::lockset::Lockset,
    local_syntax: &crate::analyzer::languages::LockSyntaxFacts,
    request: &mut crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest<'_>,
) -> Result<
    super::results::CodeQueryLockIdentity,
    crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError<
        crate::analyzer::semantic::ProgramPointId,
    >,
> {
    use crate::analyzer::languages::LockStorage;
    use brokk_bifrost_flow_lib::lockset::{LockIdentityUnknown, LockRoot};
    let semantics = procedure.handle.semantics();
    let path = match paths.path(
        semantics,
        acquisition.lock,
        acquisition.call,
        lockset,
        request,
    )? {
        Ok(path) => path,
        Err(reason) => {
            return Ok(unknown_identity(match reason {
                LockIdentityUnknown::CallResult(_) => {
                    super::results::CodeQueryLockIdentityUnknown::LockIsACallResult
                }
                LockIdentityUnknown::NotSingleDefinition => {
                    super::results::CodeQueryLockIdentityUnknown::LockValueHasNoSingleDefinition
                }
                LockIdentityUnknown::UnsupportedProjection => {
                    super::results::CodeQueryLockIdentityUnknown::LockPathUsesUnsupportedProjection
                }
                LockIdentityUnknown::ParameterReassigned => {
                    super::results::CodeQueryLockIdentityUnknown::ParameterReassigned
                }
                LockIdentityUnknown::LocalReassigned => {
                    super::results::CodeQueryLockIdentityUnknown::LocalReassigned
                }
                LockIdentityUnknown::StaticReassigned => {
                    super::results::CodeQueryLockIdentityUnknown::StaticReassigned
                }
            }));
        }
    };
    let root_storage = |id| {
        semantics
            .value(id)
            .map(|value| procedure.mapping_source(value.source))
            .and_then(|source| {
                (source.path == procedure.wire_path())
                    .then_some((source.start_byte, source.end_byte))
            })
            .and_then(|span| {
                local_syntax
                    .parameters
                    .iter()
                    .find(|(candidate, _)| *candidate == span)
                    .map(|(_, storage)| *storage)
            })
    };
    let mut links = Vec::new();
    let (root, _owned_root) = match path.root {
        LockRoot::Receiver(id) => (
            super::results::CodeQueryLockRoot {
                kind: super::results::CodeQueryLockRootKind::SelfValue,
                name: "self".into(),
                binding_start_byte: None,
                binding_end_byte: None,
            },
            root_storage(id) == Some(LockStorage::Owned),
        ),
        LockRoot::Parameter {
            value,
            ordinal,
            name,
        } => (
            super::results::CodeQueryLockRoot {
                kind: super::results::CodeQueryLockRootKind::Parameter,
                name: name
                    .as_deref()
                    .filter(|name| !name.is_empty())
                    .map_or_else(|| format!("#{ordinal}"), str::to_owned),
                binding_start_byte: None,
                binding_end_byte: None,
            },
            root_storage(value) == Some(LockStorage::Owned),
        ),
        LockRoot::Local(id) => {
            let Some(value) = semantics.value(id) else {
                return Ok(unknown_identity(
                    super::results::CodeQueryLockIdentityUnknown::LockBindingUnresolved,
                ));
            };
            let source = procedure.mapping_source(value.source);
            let name = (source.path == procedure.wire_path())
                .then(|| {
                    procedure
                        .source_text()
                        .get(source.start_byte..source.end_byte)
                })
                .flatten();
            let Some(name) = name.filter(|name| !name.is_empty()) else {
                return Ok(unknown_identity(
                    super::results::CodeQueryLockIdentityUnknown::LockBindingUnresolved,
                ));
            };
            (
                super::results::CodeQueryLockRoot {
                    kind: super::results::CodeQueryLockRootKind::LocalBinding,
                    name: name.into(),
                    binding_start_byte: Some(source.start_byte),
                    binding_end_byte: Some(source.end_byte),
                },
                false,
            )
        }
        LockRoot::Static(locator) => {
            let Some((name, class, storage)) =
                lock_declaration(context, procedure, &locator, local_syntax, request)?
            else {
                return Ok(unknown_identity(
                    super::results::CodeQueryLockIdentityUnknown::LockStaticDeclarationUnresolved,
                ));
            };
            links.push((class, storage));
            (
                super::results::CodeQueryLockRoot {
                    kind: super::results::CodeQueryLockRootKind::Static,
                    name,
                    binding_start_byte: None,
                    binding_end_byte: None,
                },
                true,
            )
        }
    };
    let mut selectors = Vec::new();
    for field in &path.fields {
        let Some((name, class, storage)) =
            lock_declaration(context, procedure, field, local_syntax, request)?
        else {
            return Ok(unknown_identity(
                super::results::CodeQueryLockIdentityUnknown::LockFieldDeclarationUnresolved,
            ));
        };
        selectors.push(name);
        links.push((class, storage));
    }
    let class = links.last().map(|(name, _)| name.clone());
    // The syntax index's standard paths do not certify the selected Cargo
    // root. Until selected-type authority is available (#14436), they cannot
    // establish the positive alias/re-entry proof represented by `inline`.
    let inline = false;
    Ok(super::results::CodeQueryLockIdentity {
        root: Some(root),
        path: selectors,
        class,
        inline,
        unknown_cause: None,
    })
}

fn acquisition_identities(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
    paths: &brokk_bifrost_flow_lib::lockset::LockPathIndex,
    solved: &brokk_bifrost_flow_lib::lockset::Lockset,
    syntax: &crate::analyzer::languages::LockSyntaxFacts,
    acquisitions: &[brokk_bifrost_flow_lib::lockset::LockAcquisition],
    request: &mut crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest<'_>,
) -> Result<
    std::collections::HashMap<
        brokk_bifrost_flow_lib::lockset::LockAcquisition,
        super::results::CodeQueryLockIdentity,
    >,
    LockWorkError,
> {
    use brokk_bifrost_flow_lib::lockset::AcquireBinding;
    let mut result = std::collections::HashMap::new();
    for acquisition in acquisitions {
        request.visit_node()?;
        let std::collections::hash_map::Entry::Vacant(entry) = result.entry(*acquisition) else {
            continue;
        };
        #[cfg(test)]
        context
            .lock_memo
            .identity_resolutions
            .set(context.lock_memo.identity_resolutions.get() + 1);
        let identity = if matches!(
            acquisition.binding,
            AcquireBinding::ProjectedHeapPortNotModeled
        ) {
            unknown_identity(
                super::results::CodeQueryLockIdentityUnknown::ProjectedHeapPortNotModeled,
            )
        } else {
            identity_of(
                context,
                procedure,
                paths,
                acquisition,
                solved,
                syntax,
                request,
            )?
        };
        entry.insert(identity);
    }
    Ok(result)
}

type LockDeclaration = (
    String,
    String,
    Option<crate::analyzer::languages::LockStorage>,
);
type LockWorkError = crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError<
    crate::analyzer::semantic::ProgramPointId,
>;

fn lock_declaration(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
    locator: &crate::analyzer::semantic::SemanticLocator,
    local_syntax: &crate::analyzer::languages::LockSyntaxFacts,
    request: &mut crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest<'_>,
) -> Result<Option<LockDeclaration>, LockWorkError> {
    let analyzer = context.analyzer();
    request.visit_node()?;
    if locator.mount()
        != crate::analyzer::semantic::WorkspaceMountId::from_root(analyzer.project().root())
    {
        return Ok(None);
    }
    let Some(file) = analyzer
        .project()
        .file_by_rel_path(locator.path().as_path())
    else {
        return Ok(None);
    };
    // Only the procedure's file is pinned to the revision that produced the
    // member. A foreign locator carries no revision, so admitting its file
    // now could silently select a replacement field at the same span.
    if &file != procedure.file() {
        return Ok(None);
    }
    let (selected, reads) = crate::analyzer::i_analyzer::capture_query_reads(analyzer, || {
        super::dispatch::declaration_at_locator_charged(
            analyzer,
            locator,
            &file,
            &local_syntax.storage_declarations,
            |work| request.visit_pairs(work),
        )
    });
    let verdict = reads.explicit_verdict().join(reads.ambient_verdict());
    // A request-pinned maximum cannot hide an earlier budget or cap cause.
    if verdict.holds_for_request() && reads.channels().bound_to_execution() {
        context.join_reuse(super::EXECUTION_DEPENDENT);
    } else {
        context.join_reuse(verdict);
    }
    let selected = selected?;
    if reads.reuse_refused() {
        context.join_reuse(
            brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::ReuseRefused,
            ),
        );
    }
    let Some(unit) = selected.filter(|unit| unit.is_field() && !unit.identifier().is_empty())
    else {
        return Ok(None);
    };
    let span = locator.anchor().span();
    let target = (span.start_byte() as usize, span.end_byte() as usize);
    let storage = local_syntax
        .storage
        .iter()
        .find(|(range, _)| *range == target)
        .map(|(_, storage)| *storage);
    Ok(Some((
        unit.identifier().to_owned(),
        unit.fq_name(),
        storage,
    )))
}

fn syntax_facts(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    file: &crate::analyzer::ProjectFile,
    source: &str,
    content: crate::analyzer::semantic::ContentIdentity,
    request: &mut crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest<'_>,
) -> Result<brokk_bifrost_core::retention_budget::BudgetedValue<SyntaxMemoValue>, LockWorkError> {
    request.visit_node()?;
    let key = SyntaxMemoKey {
        path: file.rel_path().to_string_lossy().into_owned(),
        content,
    };
    if let Some(facts) = context.lock_memo.syntax.get(&key) {
        context.lock_memo.syntax_files.insert(
            SyntaxFileKey(key.path.clone()),
            SyntaxFileRevision(key.content),
        );
        return Ok(facts);
    }
    #[cfg(test)]
    context
        .lock_memo
        .syntax_builds
        .set(context.lock_memo.syntax_builds.get() + 1);
    let mut refusal = None;
    let mut facts = crate::analyzer::languages::language_support(file.language())
        .map(|support| {
            support.lock_syntax_facts(source, &mut |work| match request.visit_pairs(work) {
                Ok(()) => true,
                Err(error) => {
                    refusal = Some(error);
                    false
                }
            })
        })
        .unwrap_or_default();
    if let Some(error) = refusal {
        return Err(error);
    }
    if facts.index_unavailable {
        return Ok(
            brokk_bifrost_core::retention_budget::BudgetedValue::request_only(SyntaxMemoValue(
                facts,
            )),
        );
    }
    // Build a sorted exact-span index once per admitted file revision. The
    // retained vector is owned by the existing syntax memo; all sort work is
    // charged before it starts, and later lookups are logarithmic.
    let span_count = facts.error_propagation.len();
    request.visit_pairs(span_count.saturating_mul(span_count.max(1).ilog2() as usize + 1))?;
    facts.error_propagation.sort_unstable();
    facts.error_propagation.dedup();
    let address_count = facts.address_mutability.len();
    request.visit_pairs(address_count.saturating_mul(address_count.max(1).ilog2() as usize + 1))?;
    facts
        .address_mutability
        .sort_unstable_by_key(|(span, _)| *span);
    facts.address_mutability.dedup_by(|next, previous| {
        if next.0 == previous.0 {
            previous.1 |= next.1;
            true
        } else {
            false
        }
    });
    let casts = facts.mutable_raw_casts.len();
    request.visit_pairs(casts.saturating_mul(casts.max(1).ilog2() as usize + 1))?;
    facts.mutable_raw_casts.sort_unstable();
    facts.mutable_raw_casts.dedup();
    let macro_count = facts.macro_binding_uses.len();
    request.visit_pairs(macro_count.saturating_mul(macro_count.max(1).ilog2() as usize + 1))?;
    facts.macro_binding_uses.sort_unstable();
    facts.macro_binding_uses.dedup();
    #[cfg(test)]
    context
        .lock_memo
        .propagation_index_builds
        .set(context.lock_memo.propagation_index_builds.get() + 1);
    let file_key = SyntaxFileKey(key.path.clone());
    let revision = key.content;
    let value = context.lock_memo.syntax.insert(key, SyntaxMemoValue(facts));
    context
        .lock_memo
        .syntax_files
        .insert(file_key, SyntaxFileRevision(revision));
    Ok(value)
}

fn procedure_locks(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
) -> Option<brokk_bifrost_core::retention_budget::BudgetedValue<ProcedureMemoValue>> {
    use crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest;
    use brokk_bifrost_flow_lib::lockset::{LockPathIndex, Lockset, LocksetSolveError};
    let key = ProcedureMemoKey(procedure.handle.exact_identity());
    checked_discovery(context, procedure.file(), || ())?;
    if !context.lock_admitted_generation(
        procedure.file(),
        procedure.handle.artifact().key().revision().content(),
    ) {
        return None;
    }

    if let Some(value) = context.lock_memo.procedures.get(&key) {
        for diagnostic in &value.diagnostics {
            context.push_diagnostic(
                diagnostic.code,
                diagnostic.incompleteness,
                diagnostic.impact,
                &diagnostic.file,
                &diagnostic.message,
            );
        }
        return Some(value);
    }
    let cancellation = context.lock_cancellation().clone();
    let mut budget = std::mem::take(&mut context.lock_cfg_budget);
    let facts = syntax_facts(
        context,
        procedure.file(),
        procedure.source_text(),
        procedure.handle.artifact().key().revision().content(),
        &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
    );
    context.lock_cfg_budget = budget;
    let facts = match facts {
        Ok(facts) => facts,
        Err(error) => {
            context.lock_work_failure(procedure.file(), error);
            return None;
        }
    };
    if facts.0.index_unavailable {
        context.push_diagnostic(
            super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            super::Incompleteness::Content,
            super::CodeQueryDiagnosticImpact::Incomplete,
            procedure.file(),
            "locks_held_at syntax ownership facts are unavailable",
        );
        return None;
    }
    debug_assert!(context.lock_diagnostic_capture.is_none());
    context.lock_diagnostic_capture = Some(Vec::new());
    let (acquisitions, returned_guards) = modeled_acquisitions(context, procedure);
    let mut budget = std::mem::take(&mut context.lock_cfg_budget);
    let mut request = CfgAlgorithmRequest::new(&mut budget, &cancellation);
    let owner = context.lock_memo.owner.clone();
    let result = {
        let mut hops = HopOracle {
            context,
            procedure,
            syntax: &facts.0,
        };
        #[cfg(test)]
        hops.context
            .lock_memo
            .solves
            .set(hops.context.lock_memo.solves.get() + 1);
        Lockset::solve(
            &procedure.handle,
            &acquisitions,
            &returned_guards,
            &mut hops,
            &mut request,
            &owner,
        )
    }
    .and_then(|solved| {
        LockPathIndex::new(procedure.handle.semantics(), &mut request)
            .map(|paths| (solved, paths))
            .map_err(LocksetSolveError::from)
    })
    .and_then(|(solved, paths)| {
        acquisition_identities(
            context,
            procedure,
            &paths,
            &solved,
            &facts.0,
            &acquisitions,
            &mut request,
        )
        .map(|identities| (solved, identities))
        .map_err(LocksetSolveError::from)
    });
    context.lock_cfg_budget = budget;
    let diagnostics = context
        .lock_diagnostic_capture
        .take()
        .expect("lock diagnostic capture active");
    let (solved, identities) = match result {
        Ok(value) => value,
        Err(LocksetSolveError::Cfg(error)) => {
            context.lock_work_failure(procedure.file(), error);
            return None;
        }
        Err(LocksetSolveError::MemoryBudget) => {
            context.join_reuse(super::EXECUTION_DEPENDENT);
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                super::Incompleteness::Operational(super::DerivationExecutionCause::Budget),
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                "locks_held_at dense lockset memory budget refused",
            );
            return None;
        }
    };
    let value = ProcedureMemoValue {
        solved,
        identities,
        diagnostics,
    };
    if context.reuse_holds_for_request()
        && value
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.replayable)
    {
        Some(context.lock_memo.procedures.insert(key, value))
    } else {
        Some(brokk_bifrost_core::retention_budget::BudgetedValue::request_only(value))
    }
}

fn report_hold_unknown(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
    reason: &brokk_bifrost_flow_lib::lockset::HoldUnknown,
    request: &mut crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest<'_>,
) -> Result<
    (),
    crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError<
        crate::analyzer::semantic::ProgramPointId,
    >,
> {
    use brokk_bifrost_flow_lib::lockset::HoldUnknown;
    let semantics = procedure.handle.semantics();
    request.visit_node()?;
    let point = match reason {
        HoldUnknown::Escape { point, .. }
        | HoldUnknown::ReleaseOnEdgeNotModeled { point }
        | HoldUnknown::AmbiguousGuardRelease { point }
        | HoldUnknown::OwnerReassigned { point }
        | HoldUnknown::OwnerBorrowed { point }
        | HoldUnknown::CarrierUsedOtherwise { point, .. }
        | HoldUnknown::ControlGap { point, .. }
        | HoldUnknown::PoisonCallbackUnproven { point } => Some(*point),
        _ => None,
    };
    let location = point
        .and_then(|id| semantics.point(id))
        .map(|point| procedure.mapping_source(point.source).range)
        .map(|range| format!(" at {}:{}", range.start_line, range.start_column))
        .unwrap_or_default();
    let detail = match reason {
        HoldUnknown::ControlGap { gap, .. } => semantics.gap(*gap).map(|gap| {
            format!(
                ": {} / {}: {}",
                gap.capability.label(),
                gap.kind.label(),
                gap.detail
            )
        }),
        _ => reason.detail().map(|detail| format!(": {detail}")),
    }
    .unwrap_or_default();
    context.push_diagnostic(
        super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        super::Incompleteness::Content,
        super::CodeQueryDiagnosticImpact::Incomplete,
        procedure.file(),
        &format!(
            "locks_held_at hold unknown: {}{location}{detail}",
            reason.label()
        ),
    );
    Ok(())
}

/// Start a lock-row identity from the procedure's structured locator rather
/// than its semantic artifact key. Moving an adapter or resolution lever
/// changes that key without changing the answer, so rows whose inputs are
/// unchanged must keep their ids. Both lock-row kinds start here.
fn lock_row_digest(
    procedure: &super::semantic::SemanticProcedureValue,
    domain: &[u8],
) -> crate::analyzer::semantic::LengthDelimitedDigest {
    let mut digest = crate::analyzer::semantic::LengthDelimitedDigest::new(domain);
    procedure
        .handle
        .semantics()
        .locator()
        .push_stable_identity(&mut digest);
    digest
}

fn solve_and_project(
    context: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &super::semantic::SemanticProcedureValue,
    selected: &super::CallSiteValue,
    call_id: crate::analyzer::semantic::CallSiteId,
    memo: &ProcedureMemoValue,
    budget: &mut crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmBudget,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<
    Vec<super::PipelineExpansion>,
    crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError<
        crate::analyzer::semantic::ProgramPointId,
    >,
> {
    use crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest;
    use brokk_bifrost_analysis::site_context::SiteRole;
    use brokk_bifrost_flow_lib::lockset::{Hold, HoldUnknown};
    let mut request = CfgAlgorithmRequest::new(budget, cancellation);
    let semantics = procedure.handle.semantics();
    let solved = &memo.solved;
    let gaps = solved.unlowered_regions_before(&procedure.handle, call_id, &mut request)?;
    for reason in gaps {
        request.visit_node()?;
        let HoldUnknown::ControlGap { gap: gap_id, .. } = reason else {
            unreachable!("procedure gaps contain only control gaps");
        };
        let gap = semantics.gap(*gap_id).expect("gap belongs to procedure");
        context.push_diagnostic(
            super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            super::Incompleteness::Content,
            super::CodeQueryDiagnosticImpact::Incomplete,
            procedure.file(),
            &format!(
                "locks_held_at control gap {} / {}: {}",
                gap.capability.label(),
                gap.kind.label(),
                gap.detail
            ),
        );
    }
    let Some(call) = semantics.call_site(call_id) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    let mut gap_diagnostics_emitted = false;
    for hold in solved.held_at(&procedure.handle, call_id, &mut request)? {
        let Some(acquire) = semantics.call_site(hold.acquisition.call) else {
            continue;
        };
        let Some(lock_value) = semantics.value(hold.acquisition.lock) else {
            continue;
        };
        let identity = if hold
            .causes
            .iter()
            .any(|cause| matches!(cause, HoldUnknown::PoisonCallbackUnproven { .. }))
        {
            unknown_identity(super::results::CodeQueryLockIdentityUnknown::PoisonCallbackUnproven)
        } else {
            memo.identities
                .get(&hold.acquisition)
                .expect("every acquisition has a resolved or unknown identity")
                .clone()
        };
        if let Some(cause) = identity.unknown_cause {
            context.push_diagnostic(
                super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                super::Incompleteness::Content,
                super::CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                &format!("locks_held_at identity unknown: {cause}"),
            );
        }
        // Procedure gaps are shared by all rows; report each once for this
        // selected call while retaining acquisition-specific diagnostics.
        if !gap_diagnostics_emitted {
            for reason in gaps {
                report_hold_unknown(context, procedure, reason, &mut request)?;
            }
            gap_diagnostics_emitted = true;
        }
        for reason in &hold.causes {
            report_hold_unknown(context, procedure, reason, &mut request)?;
        }
        let cause = match hold.hold {
            Hold::Unknown(reason) => {
                let point = match reason {
                    HoldUnknown::Escape { point, .. }
                    | HoldUnknown::ReleaseOnEdgeNotModeled { point }
                    | HoldUnknown::AmbiguousGuardRelease { point }
                    | HoldUnknown::OwnerReassigned { point }
                    | HoldUnknown::OwnerBorrowed { point }
                    | HoldUnknown::CarrierUsedOtherwise { point, .. }
                    | HoldUnknown::ControlGap { point, .. }
                    | HoldUnknown::PoisonCallbackUnproven { point } => Some(point),
                    _ => None,
                };
                let site = point.and_then(|id| semantics.point(id)).and_then(|point| {
                    admitted_site(context, procedure, point.source, SiteRole::Value)
                });
                let detail = if let HoldUnknown::ControlGap { gap, .. } = reason {
                    semantics.gap(gap).map(|gap| {
                        format!(
                            "{} / {}: {}",
                            gap.capability.label(),
                            gap.kind.label(),
                            gap.detail
                        )
                    })
                } else {
                    reason.detail().map(str::to_owned)
                };
                let control_gap = if let HoldUnknown::ControlGap { gap, .. } = reason {
                    semantics
                        .gap(gap)
                        .map(|gap| super::results::CodeQueryLockControlGap {
                            kind: gap.kind.label(),
                            capability: gap.capability.label(),
                            detail: gap.detail.to_string(),
                        })
                } else {
                    None
                };
                Some(super::results::CodeQueryLockHeldCause {
                    kind: hold_unknown(reason),
                    control_gap,
                    detail,
                    site,
                })
            }
            _ => None,
        };
        let Some(site) = admitted_site(context, procedure, call.source, SiteRole::Call) else {
            continue;
        };
        let Some(acquire_site) = admitted_site(context, procedure, acquire.source, SiteRole::Call)
        else {
            continue;
        };
        let role = match hold.acquisition.lock_port {
            brokk_bifrost_flow_lib::lockset::LockActualPort::Receiver => SiteRole::Receiver,
            brokk_bifrost_flow_lib::lockset::LockActualPort::Argument(index) => {
                SiteRole::Argument { index, name: None }
            }
        };
        let Some(lock_site) = admitted_site(context, procedure, lock_value.source, role) else {
            continue;
        };
        let public = procedure.public();
        let range = procedure.mapping_source(call.source).range;
        let mut digest = lock_row_digest(procedure, b"bifrost.code_query.lock_held.v1");
        digest.push(&call_id.index().to_le_bytes());
        digest.push(&acquire.id.index().to_le_bytes());
        digest.push(&hold.acquisition.lock.index().to_le_bytes());
        digest.push(hold.acquisition.modeled_port.as_bytes());
        digest.push(hold.acquisition.mode.label().as_bytes());
        let row = super::results::CodeQueryLockHeld {
            id: digest.finish().to_string(),
            procedure_id: public.id,
            path: public.path,
            language: public.language,
            range,
            site,
            acquire_site,
            lock: super::results::CodeQueryLock {
                site: lock_site,
                identity,
            },
            mode: match hold.acquisition.mode {
                brokk_bifrost_flow_lib::lockset::LockMode::Exclusive => {
                    super::results::CodeQueryLockMode::Exclusive
                }
                brokk_bifrost_flow_lib::lockset::LockMode::Shared => {
                    super::results::CodeQueryLockMode::Shared
                }
            },
            hold: match hold.hold {
                Hold::Must => super::results::CodeQueryLockHold::Must,
                Hold::May => super::results::CodeQueryLockHold::May,
                Hold::Unknown(_) => super::results::CodeQueryLockHold::Unknown,
            },
            completeness: "complete",
            cause,
        };
        rows.push(super::pipeline_expansion(super::PipelineValue::LockHeld(
            Box::new(LockHeldValue {
                file: procedure.file().clone(),
                anchor: selected.0.range,
                row,
            }),
        )));
    }
    for boundary in solved.returned_guards_before(&procedure.handle, call_id, &mut request)? {
        let Some(returning_call) = semantics.call_site(boundary.call) else {
            continue;
        };
        let Some(site) = admitted_site(context, procedure, call.source, SiteRole::Call) else {
            continue;
        };
        let Some(acquire_site) =
            admitted_site(context, procedure, returning_call.source, SiteRole::Call)
        else {
            continue;
        };
        let cause = boundary.cause.label();
        context.push_diagnostic(
            super::CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            super::Incompleteness::Content,
            super::CodeQueryDiagnosticImpact::Incomplete,
            procedure.file(),
            &format!("locks_held_at hold unknown: {cause}"),
        );
        let public = procedure.public();
        let mut digest =
            lock_row_digest(procedure, b"bifrost.code_query.lock_held.guard_return.v1");
        digest.push(&call_id.index().to_le_bytes());
        digest.push(&boundary.call.index().to_le_bytes());
        let row = super::results::CodeQueryLockHeld {
            id: digest.finish().to_string(),
            procedure_id: public.id,
            path: public.path,
            language: public.language,
            range: procedure.mapping_source(call.source).range,
            site,
            acquire_site: acquire_site.clone(),
            lock: super::results::CodeQueryLock {
                site: acquire_site,
                identity: unknown_identity(match boundary.cause {
                    brokk_bifrost_flow_lib::lockset::GuardReturnCause::ReturnsLockGuard => {
                        super::results::CodeQueryLockIdentityUnknown::CalleeReturnsLockGuard
                    }
                    brokk_bifrost_flow_lib::lockset::GuardReturnCause::ReturnTypeUnproven => {
                        super::results::CodeQueryLockIdentityUnknown::CalleeReturnTypeUnproven
                    }
                }),
            },
            mode: match boundary.mode {
                brokk_bifrost_flow_lib::lockset::GuardReturnMode::Exclusive => {
                    super::results::CodeQueryLockMode::Exclusive
                }
                brokk_bifrost_flow_lib::lockset::GuardReturnMode::Shared => {
                    super::results::CodeQueryLockMode::Shared
                }
                brokk_bifrost_flow_lib::lockset::GuardReturnMode::Unknown => {
                    super::results::CodeQueryLockMode::Unknown
                }
            },
            hold: super::results::CodeQueryLockHold::Unknown,
            completeness: "incomplete",
            cause: Some(super::results::CodeQueryLockHeldCause {
                kind: match boundary.cause {
                    brokk_bifrost_flow_lib::lockset::GuardReturnCause::ReturnsLockGuard => {
                        super::results::CodeQueryLockHoldUnknown::CalleeReturnsLockGuard
                    }
                    brokk_bifrost_flow_lib::lockset::GuardReturnCause::ReturnTypeUnproven => {
                        super::results::CodeQueryLockHoldUnknown::CalleeReturnTypeUnproven
                    }
                },
                control_gap: None,
                detail: None,
                site: None,
            }),
        };
        rows.push(super::pipeline_expansion(super::PipelineValue::LockHeld(
            Box::new(LockHeldValue {
                file: procedure.file().clone(),
                anchor: selected.0.range,
                row,
            }),
        )));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::super::tests::inline_project::InlineTestProject;
    use super::*;
    use crate::analyzer::semantic::{SemanticBudget, SemanticRequest};
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::cancellation::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    use crate::analyzer::{
        CodeUnit, CodeUnitIndex, IAnalyzer, ProjectFile, Range, WorkspaceAnalyzer,
    };
    use std::collections::BTreeSet;

    struct RefusingAnalyzer(WorkspaceAnalyzer);
    impl CodeUnitIndex for RefusingAnalyzer {
        fn project(&self) -> &dyn crate::analyzer::Project {
            self.0.analyzer().project()
        }
        fn languages(&self) -> BTreeSet<Language> {
            self.0.analyzer().languages()
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            self.0.analyzer().all_declarations()
        }
        fn get_declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
            assert!(brokk_bifrost_core::analyzer::carried_context::refuse_read_reuse());
            self.0.analyzer().get_declarations(file)
        }
        fn ranges_of(&self, unit: &CodeUnit) -> Vec<Range> {
            self.0.analyzer().ranges_of(unit)
        }
        fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
            self.0.analyzer().search_definitions(pattern, auto_quote)
        }
        fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
            self.0.analyzer().enclosing_code_unit(file, range)
        }
        fn enclosing_code_unit_for_lines(
            &self,
            file: &ProjectFile,
            start: usize,
            end: usize,
        ) -> Option<CodeUnit> {
            self.0
                .analyzer()
                .enclosing_code_unit_for_lines(file, start, end)
        }
        fn get_skeleton(&self, unit: &CodeUnit) -> Option<String> {
            self.0.analyzer().get_skeleton(unit)
        }
        fn get_skeleton_header(&self, unit: &CodeUnit) -> Option<String> {
            self.0.analyzer().get_skeleton_header(unit)
        }
        fn get_source(&self, unit: &CodeUnit, comments: bool) -> Option<String> {
            self.0.analyzer().get_source(unit, comments)
        }
        fn get_sources(&self, unit: &CodeUnit, comments: bool) -> BTreeSet<String> {
            self.0.analyzer().get_sources(unit, comments)
        }
    }
    impl IAnalyzer for RefusingAnalyzer {
        fn is_access_expression(&self, file: &ProjectFile, start: usize, end: usize) -> bool {
            self.0.analyzer().is_access_expression(file, start, end)
        }
        fn find_nearest_declaration(
            &self,
            file: &ProjectFile,
            start: usize,
            end: usize,
            ident: &str,
        ) -> Option<crate::analyzer::DeclarationInfo> {
            self.0
                .analyzer()
                .find_nearest_declaration(file, start, end, ident)
        }
        fn update_with_listing(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unreachable!()
        }
        fn update_all(&self) -> Self {
            unreachable!()
        }
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#18518: refused declaration reuse discarded a valid lock field"
    )]
    #[test]
    fn refused_lock_declaration_keeps_field() {
        use crate::analyzer::semantic::{SourceAnchor, SourcePosition, SourceSpan};
        let source = "struct State { lock: i32 } fn target() {}";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("locks.rs", source)
            .build();
        let file = project.file("locks.rs");
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let handle = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("target")
            })
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let start = source.find("lock:").unwrap();
        let anchor = SourceAnchor::new(
            SourceSpan::new(
                SourcePosition::new(start as u32, 0, start as u32),
                SourcePosition::new((start + 4) as u32, 0, (start + 4) as u32),
            )
            .unwrap(),
            0,
        );
        let locator = handle.semantics().locator().memory_location_at(anchor);
        let procedure =
            super::super::semantic::SemanticProcedureValue::fixture(handle, file.clone(), source);
        let wrapper = RefusingAnalyzer(workspace.clone());
        let unit = workspace
            .analyzer()
            .get_declarations(&file)
            .into_iter()
            .find(|unit| unit.is_field() && unit.identifier() == "lock")
            .expect("field indexed");
        let range = workspace
            .analyzer()
            .ranges_of(&unit)
            .into_iter()
            .next()
            .expect("field range");
        let syntax = crate::analyzer::languages::LockSyntaxFacts {
            storage_declarations: vec![((start, start + 4), (range.start_byte, range.end_byte))],
            ..Default::default()
        };
        let mut context = super::super::semantic::SemanticQueryContext::new(
            &workspace,
            None,
            crate::structural::CodeQueryExecutionLimits::default().semantic,
        );
        context.analyzer_override = Some(&wrapper);
        let mut work = crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmBudget::default();
        let mut request = crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest::new(
            &mut work,
            &cancellation,
        );
        let (selected, reads) = crate::analyzer::i_analyzer::capture_query_reads(&wrapper, || {
            lock_declaration(&mut context, &procedure, &locator, &syntax, &mut request)
        });
        let diagnostics = context.take_diagnostics();
        assert!(reads.reuse_refused());
        assert!(
            selected.as_ref().unwrap().is_some(),
            "selection={selected:?}; diagnostics={diagnostics:?}; causes={:?}",
            diagnostics
                .iter()
                .map(|d| d.incompleteness)
                .collect::<Vec<_>>()
        );
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(
            context.reuse(),
            brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::ReuseRefused
            )
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#17369: stale foreign lock member selected the replacement field at the same span"
    )]
    #[test]
    fn stale_foreign_lock_member_rejects_same_span_rename() {
        use crate::analyzer::semantic::MemoryLocationKind;
        const STATE: &str =
            "pub struct State { pub lock: i32 } fn read(s: &State) -> i32 { s.lock }";
        const CALLER: &str = "use crate::state::State; fn caller(s: &State) -> i32 { s.lock }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "mod state; mod caller;")
            .file("state.rs", STATE)
            .file("caller.rs", CALLER)
            .build();
        let state = project.file("state.rs");
        let caller = project.file("caller.rs");
        let cancellation = CancellationToken::default();
        let build = || {
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            super::super::tests::ensure_test_semantic_ir(&workspace);
            workspace
        };
        let materialize = |workspace: &WorkspaceAnalyzer, file: &ProjectFile, source: &str| {
            let artifact = workspace
                .materialize_program_semantics(
                    file,
                    &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let proc = artifact.procedures().first().unwrap();
            let member = proc
                .memory_locations()
                .iter()
                .find_map(|location| match &location.kind {
                    MemoryLocationKind::Field { member, .. } => Some(member.clone()),
                    _ => None,
                })
                .expect("Rust field member");
            let handle = artifact.procedure_handle(proc.id()).unwrap();
            (
                super::super::semantic::SemanticProcedureValue::fixture(
                    handle,
                    file.clone(),
                    source,
                ),
                member,
            )
        };
        let original = build();
        let (read, member) = materialize(&original, &state, STATE);
        let (_, actual) = materialize(&original, &caller, CALLER);
        assert!(actual.is_artifact_independent_field());
        let resolve =
            |workspace: &WorkspaceAnalyzer,
             procedure: &super::super::semantic::SemanticProcedureValue| {
                let syntax = crate::analyzer::languages::language_support(Language::Rust)
                    .unwrap()
                    .lock_syntax_facts(procedure.source_text(), &mut |_| true);
                let mut context = super::super::semantic::SemanticQueryContext::new(
                    workspace,
                    None,
                    crate::structural::CodeQueryExecutionLimits::default().semantic,
                );
                let mut work =
                    crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmBudget::default();
                let mut request =
                    crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest::new(
                        &mut work,
                        &cancellation,
                    );
                let selected =
                    lock_declaration(&mut context, procedure, &member, &syntax, &mut request)
                        .unwrap();
                let diagnostics = context.take_diagnostics();
                assert!(diagnostics.is_empty(), "{diagnostics:?}");
                selected.map(|field| field.0)
            };
        assert_eq!(resolve(&original, &read).as_deref(), Some("lock"));
        drop(original);
        state
            .write("pub struct State { pub gate: i32 } fn read(s: &State) -> i32 { s.gate }")
            .unwrap();
        let updated = build();
        let (procedure, _) = materialize(&updated, &caller, CALLER);
        // Simulate a foreign locator by pairing the old state.rs member with
        // caller.rs instead of using its artifact-independent member.
        assert_eq!(resolve(&updated, &procedure), None);
    }

    #[test]
    fn selected_calls_share_one_procedure_solve_and_replay_gaps() {
        let source = "fn callee() -> impl std::fmt::Debug { 1 } fn target(mut value: i32) -> Option<()> { value = 1; missing()?; missing()?; missing()?; callee(); callee(); callee(); Some(()) }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("locks.rs", source)
            .build();
        let file = project.file("locks.rs");
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .expect("materialize")
            .available_value()
            .cloned()
            .expect("artifact");
        let handle = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("target")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("target");
        let procedure =
            super::super::semantic::SemanticProcedureValue::fixture(handle, file, source);
        let mut context = super::super::semantic::SemanticQueryContext::new(
            &workspace,
            None,
            crate::structural::CodeQueryExecutionLimits::default().semantic,
        );
        let owner = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        context.lock_memo = LockMemo::new(&owner);
        context.start_artifact_window(procedure.file().clone());
        let first = procedure_locks(&mut context, &procedure).expect("first solve");
        let events_after_first = context.lock_incomplete_events;
        assert!(events_after_first > 0, "open discovery is recorded");
        let second = procedure_locks(&mut context, &procedure).expect("second projection");
        let third = procedure_locks(&mut context, &procedure).expect("third projection");
        let mut projection_budget =
            crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmBudget::default();
        let mut request = crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest::new(
            &mut projection_budget,
            &cancellation,
        );
        assert_eq!(procedure.handle.semantics().call_sites().len(), 7);
        let mut exact_calls = 0;
        for call in procedure.handle.semantics().call_sites() {
            let Some(mapping) = procedure.handle.semantics().source_mapping(call.source) else {
                continue;
            };
            if mapping.kind != crate::analyzer::semantic::SourceMappingKind::Exact {
                continue;
            }
            let source = procedure.mapping_source(call.source);
            let range = crate::analyzer::Range {
                start_byte: source.start_byte,
                end_byte: source.end_byte,
                start_line: source.range.start_line,
                end_line: source.range.end_line,
            };
            let indexed = procedure.handle.call_site_handle(call.id).unwrap();
            assert_eq!(
                context.lock_call_ordinal(&procedure.handle, &indexed, range),
                Some(call.id)
            );
            exact_calls += 1;
        }
        assert!(exact_calls >= 3);
        assert_eq!(context.lock_memo.call_ordinal_lookups.get(), exact_calls);
        for call in procedure.handle.semantics().call_sites() {
            first
                .solved
                .held_at(&procedure.handle, call.id, &mut request)
                .expect("selected call projection");
        }
        let last = procedure.handle.semantics().call_sites().last().unwrap().id;
        assert!(
            first
                .solved
                .returned_guards_before(&procedure.handle, last, &mut request)
                .unwrap()
                .len()
                >= 2,
            "repeated workspace callee calls are classified"
        );
        assert!(std::ptr::eq(&*first, &*second));
        assert!(std::ptr::eq(&*second, &*third));
        assert_eq!(context.lock_memo.solves.get(), 1);
        assert_eq!(
            context.lock_memo.syntax_builds.get(),
            1,
            "three calls to one callee share the single file parse and ownership index"
        );
        assert_eq!(
            context.lock_memo.return_classifications.get(),
            1,
            "the same callee declaration is classified only once"
        );
        assert!(
            context.lock_incomplete_events > events_after_first,
            "memo hits replay incomplete evidence"
        );

        // Model one acquisition in the same solved procedure, then project
        // it at several later calls. The declaration/identity question runs
        // once when constructing the procedure entry, not for each projection.
        struct NoHops;
        impl brokk_bifrost_flow_lib::lockset::ReceiverPayloadHops for NoHops {
            fn receiver_payload_hop(
                &mut self,
                _: &crate::analyzer::semantic::SemanticCallSite,
                _: &mut crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest<'_>,
            ) -> Result<brokk_bifrost_flow_lib::lockset::GuardPayloadHop, LockWorkError>
            {
                Ok(brokk_bifrost_flow_lib::lockset::GuardPayloadHop::Other)
            }
        }
        let semantics = procedure.handle.semantics();
        let lock = semantics
            .values()
            .iter()
            .find(|value| {
                matches!(
                    value.kind,
                    crate::analyzer::semantic::SemanticValueKind::Parameter { .. }
                )
            })
            .unwrap()
            .id;
        let acquisition = brokk_bifrost_flow_lib::lockset::LockAcquisition {
            call: semantics.call_sites()[0].id,
            lock,
            lock_port: brokk_bifrost_flow_lib::lockset::LockActualPort::Receiver,
            modeled_port: crate::analyzer::semantic::StableDigest::from_array([0; 32]),
            mode: brokk_bifrost_flow_lib::lockset::LockMode::Exclusive,
            binding: brokk_bifrost_flow_lib::lockset::AcquireBinding::Proven,
            guard_owned: false,
            may_fail: false,
        };
        let solved = brokk_bifrost_flow_lib::lockset::Lockset::solve(
            &procedure.handle,
            &[acquisition],
            &[],
            &mut NoHops,
            &mut request,
            &owner,
        )
        .unwrap();
        let paths =
            brokk_bifrost_flow_lib::lockset::LockPathIndex::new(semantics, &mut request).unwrap();
        let syntax = syntax_facts(
            &mut context,
            procedure.file(),
            source,
            procedure.handle.artifact().key().revision().content(),
            &mut request,
        )
        .unwrap();
        // Several acquisitions in this procedure cross separate `?` spans.
        // Their lookups use the one file index, even across solver iterations.
        assert!(syntax.0.error_propagation.len() >= 3);
        let traced: Vec<_> = semantics.call_sites()[..3]
            .iter()
            .map(|call| brokk_bifrost_flow_lib::lockset::LockAcquisition {
                call: call.id,
                lock,
                lock_port: brokk_bifrost_flow_lib::lockset::LockActualPort::Receiver,
                modeled_port: crate::analyzer::semantic::StableDigest::from_array([0; 32]),
                mode: brokk_bifrost_flow_lib::lockset::LockMode::Exclusive,
                binding: brokk_bifrost_flow_lib::lockset::AcquireBinding::Proven,
                guard_owned: true,
                may_fail: false,
            })
            .collect();
        let mut hops = HopOracle {
            context: &mut context,
            procedure: &procedure,
            syntax: &syntax.0,
        };
        let _traced = brokk_bifrost_flow_lib::lockset::Lockset::solve(
            &procedure.handle,
            &traced,
            &[],
            &mut hops,
            &mut request,
            &owner,
        )
        .unwrap();
        assert!(context.lock_memo.propagation_lookups.get() >= 3);
        assert_eq!(context.lock_memo.propagation_index_builds.get(), 1);
        let identities = acquisition_identities(
            &mut context,
            &procedure,
            &paths,
            &solved,
            &syntax.0,
            &[acquisition],
            &mut request,
        )
        .unwrap();
        let memo = ProcedureMemoValue {
            solved,
            identities,
            diagnostics: Vec::new(),
        };
        let mut projected = 0;
        for call in semantics.call_sites() {
            for hold in memo
                .solved
                .held_at(&procedure.handle, call.id, &mut request)
                .unwrap()
            {
                assert!(memo.identities.contains_key(&hold.acquisition));
                projected += 1;
            }
        }
        assert!(projected >= 3);
        assert_eq!(context.lock_memo.identity_resolutions.get(), 1);

        // The procedure memo owns artifact handles only for this file window.
        drop(first);
        drop(second);
        drop(third);
        drop(memo);
        drop(syntax);
        let key = ProcedureMemoKey(procedure.handle.exact_identity());
        let file_key = SyntaxFileKey(procedure.file().rel_path().to_string_lossy().into_owned());
        assert!(context.lock_memo.procedures.get(&key).is_some());
        assert!(context.lock_memo.syntax_files.get(&file_key).is_some());
        let before_release = owner.accounted_bytes();
        context.release_artifact_window();
        assert!(context.lock_memo.procedures.get(&key).is_none());
        assert!(context.lock_memo.syntax_files.get(&file_key).is_none());
        assert!(
            owner.accounted_bytes() < before_release,
            "window release refunds the lockset charge"
        );

        // Refusal must be reported even when no lock family matches the call.
        let mut limits = crate::structural::CodeQueryExecutionLimits::default().semantic;
        limits.max_retained_bytes = 1;
        let mut refused =
            super::super::semantic::SemanticQueryContext::new(&workspace, None, limits);
        let _ = modeled_acquisitions(&mut refused, &procedure);
        assert!(refused.take_diagnostics().iter().any(|diagnostic| {
            diagnostic.incompleteness
                == super::super::Incompleteness::Operational(
                    super::super::DerivationExecutionCause::Budget,
                )
                && diagnostic.message.contains("call dispatch was incomplete")
        }));

        // A request cancelled before lock solving must retain its typed cause.
        let cancelled = CancellationToken::default();
        let mut cancelled_context = super::super::semantic::SemanticQueryContext::new(
            &workspace,
            Some(&cancelled),
            crate::structural::CodeQueryExecutionLimits::default().semantic,
        );
        cancelled.cancel();
        assert!(procedure_locks(&mut cancelled_context, &procedure).is_none());
        assert!(
            cancelled_context
                .take_diagnostics()
                .iter()
                .any(|diagnostic| {
                    diagnostic.incompleteness
                        == super::super::Incompleteness::Operational(
                            super::super::DerivationExecutionCause::Cancelled,
                        )
                })
        );

        // A tiny owner rejects the dense reaching tables before allocation.
        let tiny_owner = RetentionBudget::for_test_capacity(0);
        context.lock_memo = LockMemo::new(&tiny_owner);
        assert!(procedure_locks(&mut context, &procedure).is_none());
        assert!(context.take_diagnostics().iter().any(|diagnostic| {
            diagnostic.incompleteness
                == super::super::Incompleteness::Operational(
                    super::super::DerivationExecutionCause::Budget,
                )
                && diagnostic
                    .message
                    .contains("dense lockset memory budget refused")
        }));
        let changed = crate::analyzer::semantic::ContentIdentity::hash_bytes(b"changed revision");
        assert!(!context.lock_admitted_generation(procedure.file(), changed));
        assert!(context.take_diagnostics().iter().any(|diagnostic| {
            diagnostic.incompleteness
                == super::super::Incompleteness::Operational(
                    super::super::DerivationExecutionCause::Snapshot,
                )
        }));
    }
}
