//! Stable protocol-summary identities, limits, and errors. Summary
//! projection, repositories, and the reusable-summary solve stay in
//! `brokk-bifrost-flow`.

use std::fmt;
use std::mem::size_of;

use super::binding::{
    TypestateBindingPlan, TypestateContextKey, TypestateEventBindingId, TypestateObjectKey,
    TypestateObjectRole, TypestateSubjectKey, TypestateTerminalBindingId,
};
use super::fact::{
    TypestateFact, TypestateSolveError, TypestateUncertainty, TypestateUncertaintySet,
};
use super::protocol::{
    CompiledProtocol, ProtocolEventKey, ProtocolExpectationKey, ProtocolStateId, ProtocolStateKey,
};
use brokk_bifrost_analysis::analyzer::semantic::{DurableValueIdentity, SemanticLocator};

pub const PROTOCOL_SUMMARY_SCHEMA_VERSION: u32 = 1;

pub const MAX_PROTOCOL_SUMMARY_ROWS: usize = 65_536;

pub const MAX_PROTOCOL_SUMMARY_EFFECTS: usize = 65_536;

pub const DEFAULT_PROTOCOL_SUMMARY_REPOSITORY_ENTRIES: usize = 4_096;

pub const DEFAULT_PROTOCOL_SUMMARY_REPOSITORY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolEventBindingKey {
    event: ProtocolEventKey,
    subject: TypestateSubjectKey,
    site: SemanticLocator,
    context: TypestateContextKey,
    order: u32,
    role: TypestateObjectRole,
}

impl ProtocolEventBindingKey {
    pub const fn event(&self) -> &ProtocolEventKey {
        &self.event
    }

    pub const fn subject(&self) -> &TypestateSubjectKey {
        &self.subject
    }

    pub const fn site(&self) -> &SemanticLocator {
        &self.site
    }

    pub const fn context(&self) -> &TypestateContextKey {
        &self.context
    }

    pub const fn order(&self) -> u32 {
        self.order
    }

    pub const fn role(&self) -> TypestateObjectRole {
        self.role
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolTerminalBindingKey {
    expectation: ProtocolExpectationKey,
    subject: TypestateSubjectKey,
    site: SemanticLocator,
    context: TypestateContextKey,
    role: TypestateObjectRole,
}

impl ProtocolTerminalBindingKey {
    pub const fn expectation(&self) -> &ProtocolExpectationKey {
        &self.expectation
    }

    pub const fn subject(&self) -> &TypestateSubjectKey {
        &self.subject
    }

    pub const fn site(&self) -> &SemanticLocator {
        &self.site
    }

    pub const fn context(&self) -> &TypestateContextKey {
        &self.context
    }

    pub const fn role(&self) -> TypestateObjectRole {
        self.role
    }
}

/// Canonical uncertainty identity independent of the live compact bit layout.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolUncertaintyKey(Box<[TypestateUncertainty]>);

impl ProtocolUncertaintyKey {
    pub fn values(&self) -> &[TypestateUncertainty] {
        &self.0
    }

    fn from_live(live: TypestateUncertaintySet) -> Self {
        const ALL: [TypestateUncertainty; 7] = [
            TypestateUncertainty::AmbiguousDispatch,
            TypestateUncertainty::UnknownCall,
            TypestateUncertainty::ExternalCall,
            TypestateUncertainty::Escape,
            TypestateUncertainty::IncompleteAnalysis,
            TypestateUncertainty::UnmatchedEvent,
            TypestateUncertainty::ConditionalAlias,
        ];
        Self(
            ALL.into_iter()
                .filter(|uncertainty| live.contains(*uncertainty))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        )
    }

    #[doc(hidden)]
    pub fn to_live(&self) -> TypestateUncertaintySet {
        self.0
            .iter()
            .copied()
            .fold(TypestateUncertaintySet::default(), |set, uncertainty| {
                set.with(uncertainty)
            })
    }
}

/// Stable counterpart of every live typestate fact kind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolFactKey {
    Zero,
    State {
        subject: TypestateSubjectKey,
        state: ProtocolStateKey,
        uncertainty: ProtocolUncertaintyKey,
        abstained: bool,
    },
    Violation {
        event: ProtocolEventBindingKey,
        from: ProtocolStateKey,
        to: ProtocolStateKey,
        uncertainty: ProtocolUncertaintyKey,
        abstained: bool,
    },
    NonViolation {
        event: ProtocolEventBindingKey,
        uncertainty: ProtocolUncertaintyKey,
        abstained: bool,
    },
    Terminal {
        expectation: ProtocolTerminalBindingKey,
        state: ProtocolStateKey,
        uncertainty: ProtocolUncertaintyKey,
        abstained: bool,
    },
}

impl ProtocolFactKey {
    pub fn from_live(
        fact: TypestateFact,
        protocol: &CompiledProtocol,
        bindings: &TypestateBindingPlan,
    ) -> Result<Self, ProtocolSummaryError> {
        if let Some(plan) = fact.binding_plan_hash()
            && plan != bindings.hash()
        {
            return Err(ProtocolSummaryError::FactBindingPlanMismatch);
        }
        let uncertainty = ProtocolUncertaintyKey::from_live(fact.uncertainty());
        let abstained = fact.abstained();
        if fact == TypestateFact::zero() {
            return Ok(Self::Zero);
        }
        let subject_id = fact.subject().ok_or(ProtocolSummaryError::InvalidFact)?;
        let subject = bindings
            .subject(subject_id)
            .ok_or(ProtocolSummaryError::UnknownSubject)?
            .key()
            .clone();
        if let Some((_, state, _, _)) = fact.state_observation() {
            return Ok(Self::State {
                subject,
                state: state_key(protocol, state)?,
                uncertainty,
                abstained,
            });
        }
        if let Some(violation) = fact.violation() {
            return Ok(Self::Violation {
                event: event_binding_key(protocol, bindings, violation.event_binding())?,
                from: state_key(protocol, violation.from())?,
                to: state_key(protocol, violation.to())?,
                uncertainty,
                abstained,
            });
        }
        if let Some(event_binding) = fact.non_violation_binding() {
            return Ok(Self::NonViolation {
                event: event_binding_key(protocol, bindings, event_binding)?,
                uncertainty,
                abstained,
            });
        }
        if let Some((terminal_binding, state)) = fact.terminal_observation() {
            return Ok(Self::Terminal {
                expectation: terminal_binding_key(protocol, bindings, terminal_binding)?,
                state: state_key(protocol, state)?,
                uncertainty,
                abstained,
            });
        }
        Err(ProtocolSummaryError::InvalidFact)
    }
}

impl ProtocolFactKey {
    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        size_of::<Self>().saturating_add(protocol_fact_heap_bytes(self))
    }

    #[doc(hidden)]
    pub fn is_observed_effect(&self) -> bool {
        match self {
            Self::Zero => false,
            Self::State {
                uncertainty,
                abstained,
                ..
            } => !uncertainty.values().is_empty() || *abstained,
            Self::Violation { .. } | Self::NonViolation { .. } | Self::Terminal { .. } => true,
        }
    }
}

fn state_key(
    protocol: &CompiledProtocol,
    state: ProtocolStateId,
) -> Result<ProtocolStateKey, ProtocolSummaryError> {
    protocol
        .state_key(state)
        .cloned()
        .ok_or(ProtocolSummaryError::UnknownState)
}

#[doc(hidden)]
pub fn event_binding_key(
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    id: TypestateEventBindingId,
) -> Result<ProtocolEventBindingKey, ProtocolSummaryError> {
    let binding = bindings
        .event_binding(id)
        .ok_or(ProtocolSummaryError::UnknownEventBinding)?;
    let event = protocol
        .event(binding.event())
        .ok_or(ProtocolSummaryError::UnknownEventBinding)?;
    let subject = bindings
        .subject(binding.subject())
        .ok_or(ProtocolSummaryError::UnknownSubject)?;
    Ok(ProtocolEventBindingKey {
        event: event.key().clone(),
        subject: subject.key().clone(),
        site: binding.site().identity().clone(),
        context: binding.site().context().key().clone(),
        order: binding.order(),
        role: binding.role(),
    })
}

#[doc(hidden)]
pub fn terminal_binding_key(
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    id: TypestateTerminalBindingId,
) -> Result<ProtocolTerminalBindingKey, ProtocolSummaryError> {
    let binding = bindings
        .terminal_binding(id)
        .ok_or(ProtocolSummaryError::UnknownTerminalBinding)?;
    let expectation = protocol
        .terminal_expectation(binding.expectation())
        .ok_or(ProtocolSummaryError::UnknownTerminalBinding)?;
    let subject = bindings
        .subject(binding.subject())
        .ok_or(ProtocolSummaryError::UnknownSubject)?;
    Ok(ProtocolTerminalBindingKey {
        expectation: expectation.key().clone(),
        subject: subject.key().clone(),
        site: binding.site().identity().clone(),
        context: binding.site().context().key().clone(),
        role: binding.role(),
    })
}

#[doc(hidden)]
pub fn protocol_fact_heap_bytes(fact: &ProtocolFactKey) -> usize {
    match fact {
        ProtocolFactKey::Zero => 0,
        ProtocolFactKey::State {
            subject,
            state,
            uncertainty,
            ..
        } => subject_key_heap_bytes(subject)
            .saturating_add(state.as_str().len())
            .saturating_add(size_of_val(uncertainty.values())),
        ProtocolFactKey::Violation {
            event,
            from,
            to,
            uncertainty,
            ..
        } => event_key_heap_bytes(event)
            .saturating_add(from.as_str().len())
            .saturating_add(to.as_str().len())
            .saturating_add(size_of_val(uncertainty.values())),
        ProtocolFactKey::NonViolation {
            event, uncertainty, ..
        } => event_key_heap_bytes(event).saturating_add(size_of_val(uncertainty.values())),
        ProtocolFactKey::Terminal {
            expectation,
            state,
            uncertainty,
            ..
        } => terminal_key_heap_bytes(expectation)
            .saturating_add(state.as_str().len())
            .saturating_add(size_of_val(uncertainty.values())),
    }
}

fn event_key_heap_bytes(key: &ProtocolEventBindingKey) -> usize {
    observation_key_heap_bytes(key.event.as_str(), &key.subject, &key.site, &key.context)
}

fn terminal_key_heap_bytes(key: &ProtocolTerminalBindingKey) -> usize {
    observation_key_heap_bytes(
        key.expectation.as_str(),
        &key.subject,
        &key.site,
        &key.context,
    )
}

fn observation_key_heap_bytes(
    name: &str,
    subject: &TypestateSubjectKey,
    site: &SemanticLocator,
    context: &TypestateContextKey,
) -> usize {
    name.len()
        .saturating_add(subject_key_heap_bytes(subject))
        .saturating_add(crate::dataflow::semantic_locator_heap_bytes(site))
        .saturating_add(context_key_heap_bytes(context))
}

fn subject_key_heap_bytes(key: &TypestateSubjectKey) -> usize {
    key.class()
        .as_str()
        .len()
        .saturating_add(object_key_heap_bytes(key.object()))
}

fn object_key_heap_bytes(key: &TypestateObjectKey) -> usize {
    match key {
        TypestateObjectKey::FieldPath { base, member } => object_key_heap_bytes(base)
            .saturating_add(size_of::<TypestateObjectKey>())
            .saturating_add(crate::dataflow::semantic_locator_heap_bytes(member)),
        TypestateObjectKey::CallSubstitution { context, base } => context_key_heap_bytes(context)
            .saturating_add(size_of::<TypestateObjectKey>())
            .saturating_add(object_key_heap_bytes(base)),
        TypestateObjectKey::Value(locator)
        | TypestateObjectKey::Allocation(locator)
        | TypestateObjectKey::Static(locator)
        | TypestateObjectKey::TypeSummary(locator)
        | TypestateObjectKey::ModuleObject(locator)
        | TypestateObjectKey::External(locator) => {
            crate::dataflow::semantic_locator_heap_bytes(locator)
        }
        TypestateObjectKey::LexicalCell { locator, binding } => {
            crate::dataflow::semantic_locator_heap_bytes(locator)
                .saturating_add(durable_value_identity_heap_bytes(binding))
        }
        TypestateObjectKey::CallResult {
            call,
            result,
            callee,
            caller_context,
            callee_context,
        } => crate::dataflow::semantic_locator_heap_bytes(call)
            .saturating_add(crate::dataflow::semantic_locator_heap_bytes(result))
            .saturating_add(crate::dataflow::semantic_locator_heap_bytes(callee))
            .saturating_add(context_key_heap_bytes(caller_context))
            .saturating_add(context_key_heap_bytes(callee_context)),
        TypestateObjectKey::ProcedurePort { procedure, .. }
        | TypestateObjectKey::CaptureSlot { procedure, .. } => {
            crate::dataflow::semantic_locator_heap_bytes(procedure)
        }
        TypestateObjectKey::RuntimeObject {
            runtime_profile_digest,
            realm,
            exposure_id,
            container_member,
            state_boundary,
            active_model_set_hash,
            manifest_digest,
            shard_id,
            behavior_id,
            activation_source,
            ..
        } => runtime_profile_digest
            .len()
            .saturating_add(realm.len())
            .saturating_add(exposure_id.len())
            .saturating_add(container_member.len())
            .saturating_add(state_boundary.len())
            .saturating_add(active_model_set_hash.len())
            .saturating_add(manifest_digest.len())
            .saturating_add(shard_id.len())
            .saturating_add(behavior_id.len())
            .saturating_add(activation_source.len())
            .saturating_add(std::mem::size_of::<
                brokk_bifrost_analysis::analyzer::semantic::StableDigest,
            >()),
    }
}

fn durable_value_identity_heap_bytes(value: &DurableValueIdentity) -> usize {
    crate::dataflow::semantic_locator_heap_bytes(&value.locator).saturating_add(value.role.len())
}

fn context_key_heap_bytes(key: &TypestateContextKey) -> usize {
    size_of_val(key.calls()).saturating_add(
        key.calls()
            .iter()
            .map(crate::dataflow::semantic_locator_heap_bytes)
            .fold(0_usize, usize::saturating_add),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolSummaryPublicationOutcome {
    Inserted,
    AlreadyPresent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolSummaryRepositoryLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
}

impl Default for ProtocolSummaryRepositoryLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_PROTOCOL_SUMMARY_REPOSITORY_ENTRIES,
            max_bytes: DEFAULT_PROTOCOL_SUMMARY_REPOSITORY_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolReceiptVerdict {
    Current,
    Stale,
    Unverifiable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolSummaryPublicationError {
    RecursiveSummaryRequiresBatch,
    EmptyRecursiveBatch,
    NonRecursiveSummaryInBatch,
    IncompleteRecursiveBatch,
    MismatchedRecursiveGroup,
    DuplicateKey,
    DuplicateProcedure,
    MismatchedProtocolContract,
    InvalidRecursiveManifest,
    MismatchedRecursiveManifest,
    ConflictingEntry,
    OverlappingEntryManifest,
    EntryLimitExceeded,
    ByteLimitExceeded,
}

impl fmt::Display for ProtocolSummaryPublicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::RecursiveSummaryRequiresBatch => {
                "recursive protocol summaries require atomic SCC publication"
            }
            Self::EmptyRecursiveBatch => "recursive protocol summary batch is empty",
            Self::NonRecursiveSummaryInBatch => {
                "recursive protocol summary batch contains a non-recursive member"
            }
            Self::IncompleteRecursiveBatch => {
                "recursive protocol summary batch does not contain every member"
            }
            Self::MismatchedRecursiveGroup => {
                "recursive protocol summary batch mixes SCC identities"
            }
            Self::DuplicateKey => "protocol summary batch contains a duplicate key",
            Self::DuplicateProcedure => {
                "protocol summary batch contains more than one entry for a procedure"
            }
            Self::MismatchedProtocolContract => {
                "recursive protocol summary batch mixes protocol or binding contracts"
            }
            Self::InvalidRecursiveManifest => "recursive protocol summary manifest is invalid",
            Self::MismatchedRecursiveManifest => {
                "recursive protocol summary batch does not match its exact semantic SCC manifest"
            }
            Self::ConflictingEntry => {
                "protocol summary repository already contains a different value for this key"
            }
            Self::OverlappingEntryManifest => {
                "protocol summary entry manifests overlap for one exact reusable contract"
            }
            Self::EntryLimitExceeded => "protocol summary repository entry limit exceeded",
            Self::ByteLimitExceeded => "protocol summary repository byte limit exceeded",
        })
    }
}

impl std::error::Error for ProtocolSummaryPublicationError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolSummaryError {
    IncompleteSemanticSummary,
    AmbiguousSemanticSummary,
    KeyProtocolMismatch,
    KeyBindingPlanMismatch,
    ResultProtocolMismatch,
    ResultBindingPlanMismatch,
    IncompleteResult,
    EntryFactCoverageMismatch,
    ProcedureMismatch,
    FactBindingPlanMismatch,
    InvalidFact,
    UnknownSubject,
    UnknownState,
    UnknownEventBinding,
    UnknownTerminalBinding,
    TooManyRows,
    TooManyEffects,
}

impl fmt::Display for ProtocolSummaryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::IncompleteSemanticSummary => {
                "protocol summaries require a complete validated semantic summary"
            }
            Self::AmbiguousSemanticSummary => {
                "protocol reuse requires one exact semantic context per procedure"
            }
            Self::KeyProtocolMismatch => "protocol summary key was built for a different protocol",
            Self::KeyBindingPlanMismatch => {
                "protocol summary key was built for a different binding plan"
            }
            Self::ResultProtocolMismatch => "typestate result was produced by a different protocol",
            Self::ResultBindingPlanMismatch => {
                "typestate result was produced by a different binding plan"
            }
            Self::IncompleteResult => {
                "incomplete typestate results cannot become reusable protocol summaries"
            }
            Self::EntryFactCoverageMismatch => {
                "protocol summary does not cover this exact canonical entry-fact set"
            }
            Self::ProcedureMismatch => "protocol summary key does not identify the live procedure",
            Self::FactBindingPlanMismatch => "typestate fact belongs to a different binding plan",
            Self::InvalidFact => "typestate result contains an invalid fact reference",
            Self::UnknownSubject => "protocol summary references an unknown subject",
            Self::UnknownState => "protocol summary references an unknown state",
            Self::UnknownEventBinding => "protocol summary references an unknown event binding",
            Self::UnknownTerminalBinding => {
                "protocol summary references an unknown terminal binding"
            }
            Self::TooManyRows => "protocol summary row limit exceeded",
            Self::TooManyEffects => "protocol summary effect limit exceeded",
        })
    }
}

impl std::error::Error for ProtocolSummaryError {}

#[derive(Debug)]
pub enum ProtocolSummarySolveError {
    Solve(TypestateSolveError),
    Summary(ProtocolSummaryError),
    Publication(ProtocolSummaryPublicationError),
}

impl fmt::Display for ProtocolSummarySolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Solve(error) => error.fmt(formatter),
            Self::Summary(error) => error.fmt(formatter),
            Self::Publication(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ProtocolSummarySolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Solve(error) => Some(error),
            Self::Summary(error) => Some(error),
            Self::Publication(error) => Some(error),
        }
    }
}

impl From<TypestateSolveError> for ProtocolSummarySolveError {
    fn from(error: TypestateSolveError) -> Self {
        Self::Solve(error)
    }
}

impl From<ProtocolSummaryError> for ProtocolSummarySolveError {
    fn from(error: ProtocolSummaryError) -> Self {
        Self::Summary(error)
    }
}

impl From<ProtocolSummaryPublicationError> for ProtocolSummarySolveError {
    fn from(error: ProtocolSummaryPublicationError) -> Self {
        Self::Publication(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolSummaryCacheStatus {
    Published,
    AlreadyPresent,
    Incomplete,
    RecursiveBatchRequired,
    CapacityExceeded,
    Conflict,
    ProjectionSkipped,
    FragmentUnavailable,
    ReceiptUnavailable,
}
