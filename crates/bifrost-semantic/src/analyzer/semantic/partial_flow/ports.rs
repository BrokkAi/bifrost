//! Ports of one procedure: the positions where a value enters or leaves the
//! procedure, or one of its call sites. The variants follow the port kinds of
//! the stored row vocabulary (kinds 0 to 11).

use std::collections::HashMap;

use crate::analyzer::semantic::AccessPathRoot;

use crate::analyzer::semantic::AccessSelector;

use crate::analyzer::semantic::IndexSelector;

use crate::analyzer::semantic::ProcedurePortHandle;

use crate::analyzer::semantic::ProcedurePortKind;

use crate::analyzer::semantic::SemanticCallSite;

use crate::analyzer::semantic::SemanticLocator;

use crate::analyzer::semantic::SemanticValueKind;

use crate::analyzer::semantic::{
    CandidateCoverage, SemanticOutcome, ValueFlowEndpoint, ValueFlowRelationKind, ValueFlowSnapshot,
};

use crate::analyzer::semantic::ValueId;

pub use brokk_bifrost_semantic_api::analyzer::semantic::partial_flow::ports::{
    CallSlotPhase, HeapSelector, PartialFlowPort, PortId,
};

/// Real member-store outputs of a callee. An unavailable or incomplete
/// inventory cannot exclude any writeback.
pub fn written_heap_ports(
    outcome: &SemanticOutcome<ValueFlowSnapshot>,
) -> Option<Box<[PartialFlowPort]>> {
    let snapshot = outcome.available_value()?;
    if !outcome.is_complete() || snapshot.coverage() != CandidateCoverage::Exhaustive {
        return None;
    }
    let mut ports = Vec::new();
    for relation in snapshot.relations() {
        if relation.kind == ValueFlowRelationKind::MemoryStore
            && let Some(port @ PartialFlowPort::Heap { .. }) = port_of_endpoint(&relation.target)
            && !ports.contains(&port)
        {
            ports.push(port);
        }
    }
    Some(ports.into_boxed_slice())
}

/// Whether a caller read can observe a callee member write. A read of an
/// aggregate covers descendants even with an Exact tail; a Summary tail can
/// also cover descendants. Indexed selectors cannot prove paths disjoint.
/// Roots must already be in the same callee frame.
pub fn heap_ports_overlap(read: &PartialFlowPort, written: &PartialFlowPort) -> bool {
    let (
        PartialFlowPort::Heap {
            root: read_root,
            selectors: read_selectors,
            ..
        },
        PartialFlowPort::Heap {
            root: written_root,
            selectors: written_selectors,
            ..
        },
    ) = (read, written)
    else {
        return false;
    };
    read_root == written_root
        && read_selectors
            .iter()
            .zip(written_selectors.iter())
            .all(|(read, written)| {
                bound_return_selector_matches(read, written, |_| None)
                    || bound_return_selector_matches(written, read, |_| None)
                    || matches!(
                        read,
                        HeapSelector::AnyIndex
                            | HeapSelector::ExactIndex(_)
                            | HeapSelector::ConstantIndex(_)
                    )
                    || matches!(
                        written,
                        HeapSelector::AnyIndex
                            | HeapSelector::ExactIndex(_)
                            | HeapSelector::ConstantIndex(_)
                    )
            })
}

/// A field locator may carry the declaration chain of the procedure that
/// uses it. The declaration anchor identifies the member across those chains.
/// Uncertain selectors overlap; their producer must report a field-identity
/// gap before a complete answer can rely on them.
fn selectors_name_same_member(read: &HeapSelector, written: &HeapSelector) -> bool {
    match (read, written) {
        (HeapSelector::Field(read), HeapSelector::Field(written)) => {
            canonical_field_member_matches(read, written)
        }
        _ => read == written,
    }
}

/// A declaration-backed field can be used from different procedure scopes.
pub fn canonical_field_member_matches(read: &SemanticLocator, written: &SemanticLocator) -> bool {
    // Canonical fields carry their complete identity in the declaration key,
    // not the zero anchor shared by artifact-independent member locators.
    if read.is_artifact_independent_field() || written.is_artifact_independent_field() {
        return read == written;
    }
    read.mount() == written.mount()
        && read.path() == written.path()
        && read.language() == written.language()
        && read.role() == written.role()
        && read.anchor() == written.anchor()
}

/// Match selectors after a binding proves that both roots name one object.
/// A language hook can also map a declared field to its canonical member.
pub fn bound_return_selector_matches(
    actual: &HeapSelector,
    formal: &HeapSelector,
    canonical_field: impl FnOnce(&SemanticLocator) -> Option<SemanticLocator>,
) -> bool {
    selectors_name_same_member(actual, formal)
        || matches!(
            (actual, formal),
            (HeapSelector::ExactIndex(_), HeapSelector::AnyIndex)
        )
        || match (actual, formal) {
            (HeapSelector::Field(actual), HeapSelector::Field(formal)) => {
                canonical_field(formal).as_ref() == Some(actual)
            }
            _ => false,
        }
}

fn port_of_handle(port: &ProcedurePortHandle) -> PartialFlowPort {
    match port.kind() {
        ProcedurePortKind::Receiver => PartialFlowPort::Receiver,
        ProcedurePortKind::Parameter { ordinal } => PartialFlowPort::Parameter { ordinal },
        ProcedurePortKind::NormalReturn => PartialFlowPort::NormalReturn,
        ProcedurePortKind::IndexedNormalReturn { ordinal } => {
            PartialFlowPort::IndexedNormalReturn { ordinal }
        }
        ProcedurePortKind::ExceptionalReturn => PartialFlowPort::ExceptionalReturn,
        ProcedurePortKind::Capture { slot } => PartialFlowPort::Capture { slot },
    }
}

/// The heap selectors of an access path's selectors.
pub fn heap_selectors(selectors: &[AccessSelector]) -> Box<[HeapSelector]> {
    selectors
        .iter()
        .map(|selector| match selector {
            AccessSelector::Field(field) => HeapSelector::Field(field.locator().clone()),
            AccessSelector::Property(name) => HeapSelector::Property(name.as_str().into()),
            AccessSelector::Index(IndexSelector::Exact(value)) => {
                HeapSelector::ExactIndex(value.id())
            }
            AccessSelector::Index(IndexSelector::Constant(index)) => {
                HeapSelector::ConstantIndex(index.to_string().into_boxed_str())
            }
            AccessSelector::Index(IndexSelector::Any) => HeapSelector::AnyIndex,
        })
        .collect()
}

/// The port of one carrier of the procedure that owns it, or `None` when the
/// carrier is not a port: a local value, a call's callee, a return of a
/// location, or a location whose root is not an input port.
pub fn port_of_endpoint(endpoint: &ValueFlowEndpoint) -> Option<PartialFlowPort> {
    match endpoint {
        ValueFlowEndpoint::Value(value) => {
            match value.procedure().semantics().value(value.id())?.kind {
                SemanticValueKind::Parameter { ordinal, .. } => {
                    Some(PartialFlowPort::Parameter { ordinal })
                }
                SemanticValueKind::Receiver { .. } => Some(PartialFlowPort::Receiver),
                _ => None,
            }
        }
        ValueFlowEndpoint::Port(port) => Some(port_of_handle(port)),
        ValueFlowEndpoint::Location(location) => {
            let root = match location.path().root() {
                AccessPathRoot::ProcedurePort(port) | AccessPathRoot::CaptureSlot(port) => {
                    port_of_handle(port)
                }
                AccessPathRoot::Value(value) => {
                    port_of_endpoint(&ValueFlowEndpoint::Value(value.clone())).or_else(|| {
                        value
                            .procedure()
                            .semantics()
                            .call_sites()
                            .iter()
                            .find_map(|call| {
                                if call.result == Some(value.id()) {
                                    Some(PartialFlowPort::CallResult {
                                        call: call.id,
                                        ordinal: None,
                                    })
                                } else {
                                    call.normal_results
                                        .iter()
                                        .position(|result| *result == value.id())
                                        .map(|ordinal| PartialFlowPort::CallResult {
                                            call: call.id,
                                            ordinal: Some(
                                                u32::try_from(ordinal)
                                                    .expect("a call's result count fits u32"),
                                            ),
                                        })
                                }
                            })
                    })?
                }
                AccessPathRoot::CallResult(result) => {
                    let call = result
                        .call()
                        .procedure()
                        .semantics()
                        .call_site(result.call().id())?;
                    if call.result == Some(result.result().id()) {
                        PartialFlowPort::CallResult {
                            call: call.id,
                            ordinal: None,
                        }
                    } else {
                        let ordinal = call
                            .normal_results
                            .iter()
                            .position(|value| *value == result.result().id())?;
                        PartialFlowPort::CallResult {
                            call: call.id,
                            ordinal: Some(
                                u32::try_from(ordinal).expect("a call's result count fits u32"),
                            ),
                        }
                    }
                }
                _ => return None,
            };
            root.is_heap_root().then(|| PartialFlowPort::Heap {
                root: Box::new(root),
                selectors: heap_selectors(location.path().selectors()),
                tail: location.path().tail(),
            })
        }
    }
}

/// The values a call site binds to ports: receiver, arguments, results and
/// thrown value. The callee is not a port. Results and the thrown value are
/// defined by the call; the others are read by it.
pub fn call_port_values(call: &SemanticCallSite) -> Vec<(PartialFlowPort, ValueId)> {
    let mut ports = Vec::new();
    if let Some(receiver) = call.receiver {
        ports.push((PartialFlowPort::CallReceiver { call: call.id }, receiver));
    }
    for (ordinal, argument) in call.arguments.iter().enumerate() {
        ports.push((
            PartialFlowPort::CallArgument {
                call: call.id,
                ordinal: u32::try_from(ordinal).expect("a call's argument count fits u32"),
            },
            argument.value,
        ));
    }
    if let Some(result) = call.result {
        ports.push((
            PartialFlowPort::CallResult {
                call: call.id,
                ordinal: None,
            },
            result,
        ));
    }
    for (ordinal, &value) in call.normal_results.iter().enumerate() {
        ports.push((
            PartialFlowPort::CallResult {
                call: call.id,
                ordinal: Some(u32::try_from(ordinal).expect("a call's result count fits u32")),
            },
            value,
        ));
    }
    if let Some(thrown) = call.thrown {
        ports.push((PartialFlowPort::CallThrown { call: call.id }, thrown));
    }
    ports
}

/// Language rule (#18156): whether invoking an async callable only constructs
/// a suspended object whose body first runs when that object is awaited, so a
/// direct await's output is delivered at the resume. Rust futures and Python
/// coroutines are lazy. JavaScript/TypeScript promises and C# tasks start
/// their bodies eagerly and keep delivering their result through the awaited
/// object.
pub fn lazy_async_invocation(language: crate::analyzer::semantic::SemanticLanguage) -> bool {
    matches!(
        language,
        crate::analyzer::semantic::SemanticLanguage::Standard(
            brokk_bifrost_core::analyzer::Language::Rust
                | brokk_bifrost_core::analyzer::Language::Python
        )
    )
}

/// Language rule (#18156): whether a direct await of a call to `callee` runs
/// the body that call constructed. A Rust `async fn` lowers as
/// `DeferredBody`. A Python `async def` is `Deferred` and async; an async
/// generator is not awaitable, and a plain generator's body runs on
/// iteration, not on an await.
pub fn activated_by_direct_await(callee: &crate::analyzer::semantic::ProcedureHandle) -> bool {
    use crate::analyzer::semantic::ProcedureInvocationKind;
    let properties = callee.semantics().properties();
    lazy_async_invocation(callee.artifact().key().language())
        && match properties.invocation {
            ProcedureInvocationKind::DeferredBody => true,
            ProcedureInvocationKind::Deferred => properties.is_async && !properties.is_generator,
            ProcedureInvocationKind::Immediate => false,
        }
}

/// The await that consumes a call's singular result and nothing else, in a
/// language whose async invocations are lazy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectAwait {
    pub suspend: crate::analyzer::semantic::ProgramPointId,
    pub normal_resume: crate::analyzer::semantic::ProgramPointId,
    /// The value the normal resume produces.
    pub result: ValueId,
}

/// The directly awaited calls of one procedure (#18156).
///
/// When a lazy callee's constructed object is awaited at once and has no
/// other reader, its body runs from the suspend to the normal resume, and its
/// normal return is the resume's value. The call's `CallResult` port is then
/// delivered at that resume rather than as the constructed object, which no
/// query can observe carrying the body's output. Any other shape keeps the
/// call result as the object: an indirect or shared await is not certified.
#[derive(Debug, Default)]
pub struct DirectAwaits(HashMap<crate::analyzer::semantic::CallSiteId, DirectAwait>);

impl DirectAwaits {
    pub fn of(procedure: &crate::analyzer::semantic::ProcedureHandle) -> Self {
        if !lazy_async_invocation(procedure.artifact().key().language()) {
            return Self::default();
        }
        let semantics = procedure.semantics();
        Self(
            semantics
                .call_sites()
                .iter()
                .filter_map(|call| Some((call.id, direct_await_of(semantics, call)?)))
                .collect(),
        )
    }

    /// The direct await of one call. Constant work per call: the sole reader
    /// of the call's result comes from the procedure's memoized read index.
    pub fn for_call(
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        call: crate::analyzer::semantic::CallSiteId,
    ) -> Option<DirectAwait> {
        if !lazy_async_invocation(procedure.artifact().key().language()) {
            return None;
        }
        let semantics = procedure.semantics();
        direct_await_of(semantics, semantics.call_site(call)?)
    }

    pub fn get(&self, call: crate::analyzer::semantic::CallSiteId) -> Option<&DirectAwait> {
        self.0.get(&call)
    }

    /// Whether `value` is the resume result of one of these awaits.
    pub fn delivers(&self, value: ValueId) -> bool {
        self.0.values().any(|direct| direct.result == value)
    }

    /// Where a `CallResult` port of `call` enters its procedure: the value
    /// and the point after whose effects it is live.
    pub fn call_result_delivery(
        &self,
        call: &SemanticCallSite,
        ordinal: Option<u32>,
    ) -> Option<(ValueId, crate::analyzer::semantic::ControlContinuation)> {
        call_result_delivery(self.0.get(&call.id).copied(), call, ordinal)
    }

    /// `call_result_delivery` for one call, without indexing the procedure.
    pub fn call_result_delivery_for(
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        call: &SemanticCallSite,
        ordinal: Option<u32>,
    ) -> Option<(ValueId, crate::analyzer::semantic::ControlContinuation)> {
        let direct = ordinal
            .is_none()
            .then(|| Self::for_call(procedure, call.id))
            .flatten();
        call_result_delivery(direct, call, ordinal)
    }
}

fn call_result_delivery(
    direct: Option<DirectAwait>,
    call: &SemanticCallSite,
    ordinal: Option<u32>,
) -> Option<(ValueId, crate::analyzer::semantic::ControlContinuation)> {
    match (ordinal, direct) {
        (None, Some(direct)) => Some((
            direct.result,
            crate::analyzer::semantic::ControlContinuation::Target(direct.normal_resume),
        )),
        (None, None) => Some((call.result?, call.normal_continuation)),
        (Some(ordinal), _) => Some((
            call.normal_result(ordinal as usize)?,
            call.normal_continuation,
        )),
    }
}

/// A call whose singular result is read only by an await that suspends on
/// it, with that await's normal resume and its value.
fn direct_await_of(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    call: &SemanticCallSite,
) -> Option<DirectAwait> {
    use crate::analyzer::semantic::{AsyncResumeKind, ControlContinuation, SemanticEffect};
    let awaited = call.result?;
    if !call.normal_results.is_empty()
        || !matches!(call.normal_continuation, ControlContinuation::Target(_))
    {
        return None;
    }
    let suspend = semantics.point(semantics.sole_structural_reader(awaited)?)?;
    let normal_resume = suspend.events.iter().find_map(|event| match event.effect {
        SemanticEffect::AsyncSuspend {
            awaited: Some(operand),
            normal_resume: ControlContinuation::Target(resume),
            ..
        } if operand == awaited => Some(resume),
        _ => None,
    })?;
    let result = semantics
        .point(normal_resume)?
        .events
        .iter()
        .find_map(|event| match event.effect {
            SemanticEffect::AsyncResume {
                suspend: resumed,
                kind: AsyncResumeKind::Normal,
                result: Some(result),
            } if resumed == suspend.id => Some(result),
            _ => None,
        })?;
    Some(DirectAwait {
        suspend: suspend.id,
        normal_resume,
        result,
    })
}

/// The value a call input port (`CallReceiver` or `CallArgument`) of `call`
/// reads, or `None` when the call has no such receiver or argument.
pub fn call_input_value(call: &SemanticCallSite, port: &PartialFlowPort) -> Option<ValueId> {
    match port {
        PartialFlowPort::CallReceiver { call: id } if *id == call.id => call.receiver,
        PartialFlowPort::CallArgument { call: id, ordinal } if *id == call.id => call
            .arguments
            .get(*ordinal as usize)
            .map(|argument| argument.value),
        _ => None,
    }
}

/// Interned ports of one procedure. A port's id is its first-use index.
#[derive(Debug, Default)]
pub(crate) struct PortTable {
    ports: Vec<PartialFlowPort>,
    ids: HashMap<PartialFlowPort, PortId>,
}

impl PortTable {
    pub(crate) fn contains(&self, port: &PartialFlowPort) -> bool {
        self.ids.contains_key(port)
    }

    #[cfg(debug_assertions)]
    pub(crate) fn as_slice(&self) -> &[PartialFlowPort] {
        &self.ports
    }

    /// Intern a port. A heap port's root is interned first, so every row's
    /// root id is smaller than the row's own id.
    pub(crate) fn intern(&mut self, port: PartialFlowPort) -> PortId {
        if let Some(&id) = self.ids.get(&port) {
            return id;
        }
        if let PartialFlowPort::Heap { root, .. } = &port {
            self.intern((**root).clone());
        }
        let id =
            PortId::try_from_index(self.ports.len()).expect("a procedure's port count fits u32");
        self.ports.push(port.clone());
        self.ids.insert(port, id);
        id
    }

    pub(crate) fn into_ports(self) -> Vec<PartialFlowPort> {
        self.ports
    }
}
