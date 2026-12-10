use brokk_bifrost_core::analyzer::reuse_verdict::{
    CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::analyzer::semantic::ids::MemoryLocationId;

use crate::analyzer::semantic::ids::SemanticLocator;

use crate::analyzer::semantic::ids::SemanticRole;

use crate::analyzer::semantic::ids::SourceMappingId;

use crate::analyzer::semantic::ids::StableDigest;

use crate::analyzer::semantic::ids::ValueId;

use crate::analyzer::semantic::ir::AllocationHandle;

use crate::analyzer::semantic::ir::CallSiteHandle;

use crate::analyzer::semantic::ir::EvidenceCompleteness;

use crate::analyzer::semantic::ir::ExecutionTiming;

use crate::analyzer::semantic::ir::FormalMultiplicity;

use crate::analyzer::semantic::ir::MemoryLocationHandle;

use crate::analyzer::semantic::ir::MemoryLocationKind;

use crate::analyzer::semantic::ir::ProcedureHandle;

use crate::analyzer::semantic::ir::ProgramPointHandle;

use crate::analyzer::semantic::ir::ProofStatus;

use crate::analyzer::semantic::ir::SemanticArtifact;

use crate::analyzer::semantic::ir::SemanticEffect;

use crate::analyzer::semantic::ir::SemanticValueKind;

use crate::analyzer::semantic::ir::ValueFlowKind;

use crate::analyzer::semantic::ir::ValueHandle;

use crate::analyzer::semantic::oracle::call::CallBinding;

use crate::analyzer::semantic::oracle::call::CallBindings;

use crate::analyzer::semantic::oracle::error::OracleContractError;

use crate::analyzer::semantic::oracle::error::require_same_procedure;

use crate::analyzer::semantic::oracle::limits::OracleLimits;

use crate::analyzer::semantic::oracle::relation::OracleRelationHandle;

use crate::analyzer::semantic::oracle::relation::validate_retained_relation_arenas;

use crate::analyzer::semantic::oracle::value_flow::ValueFlowEndpoint;

use crate::analyzer::semantic::oracle::value_flow::ValueFlowRelation;

use crate::analyzer::semantic::oracle::value_flow::ValueFlowRelationKind;

use crate::analyzer::semantic::oracle::value_flow::ValueFlowSnapshot;

/// How many concrete runtime objects one abstract object may denote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectCardinality {
    /// The abstraction is proven to denote exactly one runtime object in this
    /// query context.
    Singleton,
    /// The abstraction intentionally summarizes multiple runtime objects.
    Summary,
    /// The provider cannot establish either property.
    Unknown,
}

/// The activation evidence captured when a runtime object root is minted.
/// Runtime objects are valid only when the model selection that owns them is
/// retained with the root; a profile or exposure name by itself is not proof.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct RuntimeObjectActivation {
    active_model_set_hash: String,
    runtime_profile_digest: String,
    manifest_digest: String,
    shard_id: String,
    exposure_id: String,
    behavior_id: String,
    activation_source: String,
}

impl RuntimeObjectActivation {
    #[doc(hidden)]
    pub fn captured(
        active_model_set_hash: String,
        runtime_profile_digest: String,
        manifest_digest: String,
        shard_id: String,
        exposure_id: String,
        behavior_id: String,
        activation_source: String,
    ) -> Result<Self, OracleContractError> {
        let fields = [
            ("active model set hash", active_model_set_hash.as_str()),
            ("runtime profile digest", runtime_profile_digest.as_str()),
            ("manifest digest", manifest_digest.as_str()),
            ("shard id", shard_id.as_str()),
            ("exposure id", exposure_id.as_str()),
            ("behavior id", behavior_id.as_str()),
            ("activation source", activation_source.as_str()),
        ];
        if let Some((field, _)) = fields.into_iter().find(|(_, value)| value.is_empty()) {
            return Err(OracleContractError::InvalidAccessRoot(match field {
                "active model set hash" => "runtime activation has an empty active-model hash",
                "runtime profile digest" => "runtime activation has an empty profile digest",
                "manifest digest" => "runtime activation has an empty manifest digest",
                "shard id" => "runtime activation has an empty shard id",
                "exposure id" => "runtime activation has an empty exposure id",
                "behavior id" => "runtime activation has an empty behavior id",
                "activation source" => "runtime activation has an empty source",
                _ => unreachable!("all runtime activation fields are listed"),
            }));
        }
        Ok(Self {
            active_model_set_hash,
            runtime_profile_digest,
            manifest_digest,
            shard_id,
            exposure_id,
            behavior_id,
            activation_source,
        })
    }

    pub(crate) fn runtime_profile_digest(&self) -> &str {
        &self.runtime_profile_digest
    }

    pub(crate) fn exposure_id(&self) -> &str {
        &self.exposure_id
    }
}

/// A typed abstract root for one activated runtime container. It deliberately
/// carries activation ownership and state identity instead of impersonating a
/// source allocation or a declaration-backed field.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuntimeObjectRoot {
    runtime_profile_digest: String,
    realm: String,
    exposure_id: String,
    container_member: String,
    state_boundary: String,
    refinement_identity: StableDigest,
    activation: RuntimeObjectActivation,
    singleton_proven: bool,
}

struct RuntimeObjectCapturedParts {
    runtime_profile_digest: String,
    realm: String,
    exposure_id: String,
    container_member: String,
    state_boundary: String,
    refinement_identity: StableDigest,
    activation: RuntimeObjectActivation,
}

impl RuntimeObjectRoot {
    /// Heap allocation charge for a P runtime-read cache; the shared raw
    /// visitor remains unchanged for semantic/refusing admission paths.
    pub fn allocated_heap_bytes(&self) -> usize {
        [
            &self.runtime_profile_digest,
            &self.realm,
            &self.exposure_id,
            &self.container_member,
            &self.state_boundary,
            &self.activation.active_model_set_hash,
            &self.activation.runtime_profile_digest,
            &self.activation.manifest_digest,
            &self.activation.shard_id,
            &self.activation.exposure_id,
            &self.activation.behavior_id,
            &self.activation.activation_source,
        ]
        .into_iter()
        .map(|text| brokk_bifrost_core::allocation_size::allocation_size(text.capacity()))
        .sum()
    }

    #[doc(hidden)]
    pub fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        for text in [
            &self.runtime_profile_digest,
            &self.realm,
            &self.exposure_id,
            &self.container_member,
            &self.state_boundary,
            &self.activation.active_model_set_hash,
            &self.activation.runtime_profile_digest,
            &self.activation.manifest_digest,
            &self.activation.shard_id,
            &self.activation.exposure_id,
            &self.activation.behavior_id,
            &self.activation.activation_source,
        ] {
            census.owned_string(text);
        }
    }

    #[cfg(test)]
    pub(crate) fn captured(
        runtime_profile_digest: String,
        realm: String,
        exposure_id: String,
        container_member: String,
        state_boundary: String,
        refinement_identity: StableDigest,
        activation: RuntimeObjectActivation,
    ) -> Result<Self, OracleContractError> {
        Self::from_captured_parts(
            RuntimeObjectCapturedParts {
                runtime_profile_digest,
                realm,
                exposure_id,
                container_member,
                state_boundary,
                refinement_identity,
                activation,
            },
            false,
        )
    }

    #[doc(hidden)]
    pub fn captured_single_realm(
        runtime_profile_digest: String,
        realm: String,
        exposure_id: String,
        container_member: String,
        state_boundary: String,
        refinement_identity: StableDigest,
        activation: RuntimeObjectActivation,
    ) -> Result<Self, OracleContractError> {
        Self::from_captured_parts(
            RuntimeObjectCapturedParts {
                runtime_profile_digest,
                realm,
                exposure_id,
                container_member,
                state_boundary,
                refinement_identity,
                activation,
            },
            true,
        )
    }

    fn from_captured_parts(
        parts: RuntimeObjectCapturedParts,
        singleton_proven: bool,
    ) -> Result<Self, OracleContractError> {
        let RuntimeObjectCapturedParts {
            runtime_profile_digest,
            realm,
            exposure_id,
            container_member,
            state_boundary,
            refinement_identity,
            activation,
        } = parts;
        if runtime_profile_digest.is_empty()
            || realm.is_empty()
            || exposure_id.is_empty()
            || container_member.is_empty()
            || state_boundary.is_empty()
        {
            return Err(OracleContractError::InvalidAccessRoot(
                "runtime object root has an empty identity field",
            ));
        }
        if activation.exposure_id() != exposure_id
            || activation.runtime_profile_digest() != runtime_profile_digest
        {
            return Err(OracleContractError::InvalidAccessRoot(
                "runtime object root and activation identify different exposure/profile",
            ));
        }
        Ok(Self {
            runtime_profile_digest,
            realm,
            exposure_id,
            container_member,
            state_boundary,
            refinement_identity,
            activation,
            singleton_proven,
        })
    }

    pub fn runtime_profile_digest(&self) -> &str {
        &self.runtime_profile_digest
    }

    pub fn realm(&self) -> &str {
        &self.realm
    }

    pub fn exposure_id(&self) -> &str {
        &self.exposure_id
    }

    pub fn container_member(&self) -> &str {
        &self.container_member
    }

    pub fn state_boundary(&self) -> &str {
        &self.state_boundary
    }

    pub const fn refinement_identity(&self) -> StableDigest {
        self.refinement_identity
    }

    pub const fn singleton_proven(&self) -> bool {
        self.singleton_proven
    }
}

#[cfg(test)]
mod runtime_object_tests {

    use crate::analyzer::semantic::oracle::model::*;

    fn activation() -> RuntimeObjectActivation {
        RuntimeObjectActivation::captured(
            "models".into(),
            "node".into(),
            "manifest".into(),
            "shard".into(),
            "process".into(),
            "env".into(),
            "fixture".into(),
        )
        .expect("complete activation evidence")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: endpoint selector/property allocations were omitted from retained snapshot weights"
    )]
    fn retained_endpoint_census_counts_owned_payloads_once() {
        use crate::analyzer::semantic::service::{
            ArtifactRetentionCensus, ArtifactRetentionVisitor,
        };
        let root = RuntimeObjectRoot::captured(
            "node".into(),
            "main".into(),
            "process".into(),
            "env".into(),
            "entry".into(),
            StableDigest::sha256("read"),
            activation(),
        )
        .unwrap();
        let mut property = String::with_capacity(8192);
        property.push_str("selected_property");
        let endpoint = ValueFlowEndpoint::for_path(
            AccessPath::bounded(
                AccessPathRoot::RuntimeObject(root),
                vec![AccessSelector::Property(property)],
                AccessPathTail::Exact,
                OracleLimits::default(),
            )
            .unwrap(),
        )
        .unwrap();
        let ValueFlowEndpoint::Location(location) = &endpoint else {
            unreachable!()
        };
        let selectors = location.path().selectors();
        let AccessSelector::Property(property) = &selectors[0] else {
            unreachable!()
        };
        let mut census = ArtifactRetentionCensus::default();
        census.owned_slice::<u64>(&[]);
        census.owned_string(&String::new());
        assert_eq!(census.shared_allocation_records().count(), 0);
        endpoint.retained_artifacts(&mut census);
        let once = census.retained_bytes();
        let records: Vec<_> = census.shared_allocation_records().collect();
        assert!(records.contains(&(
            std::ptr::from_ref(location.as_ref()) as usize,
            std::mem::size_of_val(location.as_ref())
        )));
        assert!(records.contains(&(
            selectors.as_ptr() as usize,
            std::mem::size_of_val(selectors)
        )));
        assert!(records.contains(&(property.as_ptr() as usize, property.capacity())));
        endpoint.retained_artifacts(&mut census);
        assert_eq!(census.retained_bytes(), once);
        assert_eq!(census.shared_allocation_records().count(), records.len());
        // A structural clone owns distinct boxes and string buffers; equal
        // semantic identity must not make those allocations disappear.
        let distinct_owner = endpoint.clone();
        distinct_owner.retained_artifacts(&mut census);
        assert!(census.retained_bytes() > once);
    }

    #[test]
    fn runtime_root_requires_matching_activation_and_preserves_unknown_cardinality() {
        let root = RuntimeObjectRoot::captured(
            "node".into(),
            "main".into(),
            "process".into(),
            "env".into(),
            "entry".into(),
            StableDigest::sha256("read"),
            activation(),
        )
        .expect("runtime object root");
        assert!(!root.singleton_proven());
        assert!(
            AbstractObject::new(
                AccessPathRoot::RuntimeObject(root.clone()),
                ObjectCardinality::Singleton,
            )
            .is_err()
        );
        assert!(
            AbstractObject::new(
                AccessPathRoot::RuntimeObject(root),
                ObjectCardinality::Unknown,
            )
            .is_ok()
        );
    }

    #[test]
    fn runtime_root_single_realm_constructor_allows_singleton() {
        let root = RuntimeObjectRoot::captured_single_realm(
            "node".into(),
            "main".into(),
            "process".into(),
            "env".into(),
            "entry".into(),
            StableDigest::sha256("read"),
            activation(),
        )
        .expect("single-realm runtime object root");
        assert!(
            AbstractObject::new(
                AccessPathRoot::RuntimeObject(root),
                ObjectCardinality::Singleton,
            )
            .is_ok()
        );
    }

    #[test]
    fn runtime_root_rejects_profile_or_exposure_mismatch() {
        let result = RuntimeObjectRoot::captured(
            "other-profile".into(),
            "main".into(),
            "process".into(),
            "env".into(),
            "entry".into(),
            StableDigest::sha256("read"),
            activation(),
        );
        assert!(matches!(
            result,
            Err(OracleContractError::InvalidAccessRoot(_))
        ));
    }
}
/// What one entering call proves about the actual it binds to one formal
/// parameter of its callee.
///
/// `Class` names the class the caller's language proves the actual is an
/// instance of, in that language's own class vocabulary, so a hypothesis
/// built from it reaches the same language rules that produced it.
/// `CallerParameter` is the unchanged value of the caller's own formal
/// parameter, whose class only the caller's context can supply.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ArgumentClass {
    Class(Box<str>),
    CallerParameter(u32),
}

/// The argument classes one entering call proves for the formal parameters
/// of its unique, proven, complete callee. A parameter without a proven
/// class is absent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ArgumentClasses {
    pub callee: ProcedureHandle,
    pub classes: Vec<(u32, ArgumentClass)>,
}

/// A recent-call suffix retained by a bounded oracle query.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OracleCallContext {
    calls: Box<[CallSiteHandle]>,
    truncated: bool,
}

impl OracleCallContext {
    pub fn bounded(mut calls: Vec<CallSiteHandle>, limits: OracleLimits) -> Self {
        let retained = limits.call_context_depth();
        // The refusal's verdict is the context's own: `reuse_verdict` reports
        // it from `truncated`, and every reader that observes it joins it.
        let truncated = brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            calls.len(),
            retained,
        )
        .try_allow(0)
        .is_err();
        if truncated {
            calls.drain(..calls.len() - retained);
        }
        Self {
            calls: calls.into_boxed_slice(),
            truncated,
        }
    }

    pub fn empty() -> Self {
        Self {
            calls: Box::new([]),
            truncated: false,
        }
    }

    pub fn calls(&self) -> &[CallSiteHandle] {
        &self.calls
    }

    /// Extend this context with one call while retaining only the configured
    /// recent-call suffix. Prior truncation remains observable even when the
    /// already-retained suffix is shorter than the current limit.
    pub fn extended(&self, call: CallSiteHandle, limits: OracleLimits) -> Self {
        let mut calls = self.calls.to_vec();
        calls.push(call);
        let retained = limits.call_context_depth();
        // As in `bounded`, the refusal's verdict is carried by `truncated`.
        // Both checks still run as before, so the ambient marks they make are
        // unchanged until the ambient channel is retired.
        let over_limit = || {
            brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                calls.len(),
                retained,
            )
            .try_allow(0)
            .is_err()
        };
        let truncated = self.truncated || over_limit();
        if over_limit() {
            calls.drain(..calls.len() - retained);
        }
        Self {
            calls: calls.into_boxed_slice(),
            truncated,
        }
    }

    pub fn was_truncated(&self) -> bool {
        if self.truncated {
            brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
        }
        self.truncated
    }
}

/// The explicit counterpart of [`OracleCallContext::was_truncated`]'s mark: a
/// consumer whose answer observed the truncation joins this verdict.
impl CarriesReuseVerdict for OracleCallContext {
    fn reuse_verdict(&self) -> ReuseVerdict {
        if self.truncated {
            ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
        } else {
            ReuseVerdict::Content
        }
    }
}

impl Default for OracleCallContext {
    fn default() -> Self {
        Self::empty()
    }
}

pub use brokk_bifrost_semantic_api::analyzer::semantic::observation::ObservationPhase;

/// Stable symbolic procedure-boundary slots used by summaries and call
/// bindings.  They are deliberately separate from a procedure's temporary
/// value IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcedurePortKind {
    Receiver,
    Parameter { ordinal: u32 },
    NormalReturn,
    IndexedNormalReturn { ordinal: u32 },
    ExceptionalReturn,
    Capture { slot: MemoryLocationId },
}

/// A procedure-scoped boundary slot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcedurePortHandle {
    procedure: ProcedureHandle,
    kind: ProcedurePortKind,
}

impl ProcedurePortHandle {
    /// Enumerate input ports directly from their validating semantic values.
    pub fn inputs(procedure: &ProcedureHandle) -> impl Iterator<Item = Self> + '_ {
        let mut seen = std::collections::HashSet::new();
        procedure
            .semantics()
            .values()
            .iter()
            .filter_map(move |value| {
                let kind = match value.kind {
                    SemanticValueKind::Receiver { .. } => ProcedurePortKind::Receiver,
                    SemanticValueKind::Parameter { ordinal, .. } => {
                        ProcedurePortKind::Parameter { ordinal }
                    }
                    _ => return None,
                };
                seen.insert(kind).then(|| Self {
                    procedure: procedure.clone(),
                    kind,
                })
            })
    }

    pub fn new(
        procedure: ProcedureHandle,
        kind: ProcedurePortKind,
    ) -> Result<Self, OracleContractError> {
        match kind {
            ProcedurePortKind::Receiver
                if !procedure
                    .semantics()
                    .values()
                    .iter()
                    .any(|value| matches!(value.kind, SemanticValueKind::Receiver { .. })) =>
            {
                return Err(OracleContractError::InvalidReceiverPort);
            }
            ProcedurePortKind::Parameter { ordinal }
                if !procedure.semantics().values().iter().any(|value| {
                    matches!(
                        value.kind,
                        SemanticValueKind::Parameter {
                            ordinal: actual,
                            ..
                        } if actual == ordinal
                    )
                }) =>
            {
                return Err(OracleContractError::InvalidParameterOrdinal { ordinal });
            }
            ProcedurePortKind::IndexedNormalReturn { ordinal }
                if !procedure.semantics().points().iter().any(|point| {
                    point.events.iter().any(|event| {
                        matches!(
                            event.effect,
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::IndexedReturn { ordinal: actual },
                                ..
                            } if actual == ordinal
                        )
                    })
                }) =>
            {
                return Err(OracleContractError::InvalidReturnOrdinal { ordinal });
            }
            ProcedurePortKind::Capture { slot } => {
                let Some(location) = procedure.semantics().memory_location(slot) else {
                    return Err(OracleContractError::InvalidCaptureSlot { slot });
                };
                if !matches!(location.kind, MemoryLocationKind::Capture { .. }) {
                    return Err(OracleContractError::InvalidCaptureSlot { slot });
                }
            }
            ProcedurePortKind::Receiver
            | ProcedurePortKind::Parameter { .. }
            | ProcedurePortKind::NormalReturn
            | ProcedurePortKind::IndexedNormalReturn { .. }
            | ProcedurePortKind::ExceptionalReturn => {}
        }
        Ok(Self { procedure, kind })
    }

    pub fn receiver(procedure: ProcedureHandle) -> Result<Self, OracleContractError> {
        Self::new(procedure, ProcedurePortKind::Receiver)
    }

    pub fn parameter(
        procedure: ProcedureHandle,
        ordinal: u32,
    ) -> Result<Self, OracleContractError> {
        Self::new(procedure, ProcedurePortKind::Parameter { ordinal })
    }

    pub fn normal_return(procedure: ProcedureHandle) -> Self {
        Self {
            procedure,
            kind: ProcedurePortKind::NormalReturn,
        }
    }

    pub fn indexed_normal_return(
        procedure: ProcedureHandle,
        ordinal: u32,
    ) -> Result<Self, OracleContractError> {
        Self::new(
            procedure,
            ProcedurePortKind::IndexedNormalReturn { ordinal },
        )
    }

    pub fn exceptional_return(procedure: ProcedureHandle) -> Self {
        Self {
            procedure,
            kind: ProcedurePortKind::ExceptionalReturn,
        }
    }

    pub fn capture(
        procedure: ProcedureHandle,
        slot: MemoryLocationId,
    ) -> Result<Self, OracleContractError> {
        Self::new(procedure, ProcedurePortKind::Capture { slot })
    }

    pub fn procedure(&self) -> &ProcedureHandle {
        &self.procedure
    }

    pub const fn kind(&self) -> ProcedurePortKind {
        self.kind
    }

    pub fn formal_multiplicity(&self) -> Option<&FormalMultiplicity> {
        let ProcedurePortKind::Parameter { ordinal } = self.kind else {
            return None;
        };
        self.procedure
            .semantics()
            .values()
            .iter()
            .find_map(|value| match &value.kind {
                SemanticValueKind::Parameter {
                    ordinal: actual,
                    multiplicity,
                    ..
                } if *actual == ordinal => Some(multiplicity),
                _ => None,
            })
    }
}

/// A source-facing locator scoped to one exact live semantic artifact.
///
/// The locator remains useful for remapping and display, while `scope`
/// prevents a stale or foreign generation from entering point-sensitive
/// oracle answers as if the locator alone were a live identity.
#[derive(Clone)]
pub struct ScopedSemanticLocator {
    scope: Arc<SemanticArtifact>,
    locator: SemanticLocator,
}

impl ScopedSemanticLocator {
    pub fn new(
        scope: Arc<SemanticArtifact>,
        locator: SemanticLocator,
    ) -> Result<Self, OracleContractError> {
        if scope.key().mount() != locator.mount() {
            return Err(OracleContractError::InvalidSemanticScope);
        }
        Ok(Self { scope, locator })
    }

    pub fn scope(&self) -> &Arc<SemanticArtifact> {
        &self.scope
    }

    pub fn locator(&self) -> &SemanticLocator {
        &self.locator
    }

    fn validate_at(&self, procedure: &ProcedureHandle) -> Result<(), OracleContractError> {
        if Arc::ptr_eq(&self.scope, procedure.artifact()) {
            Ok(())
        } else {
            Err(OracleContractError::InvalidSemanticScope)
        }
    }
}

impl fmt::Debug for ScopedSemanticLocator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScopedSemanticLocator")
            .field("artifact", self.scope.key())
            .field("locator", &self.locator)
            .finish()
    }
}

impl PartialEq for ScopedSemanticLocator {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.scope, &other.scope) && self.locator == other.locator
    }
}

impl Eq for ScopedSemanticLocator {}

impl Hash for ScopedSemanticLocator {
    fn hash<H: Hasher>(&self, state: &mut H) {
        crate::analyzer::semantic::hash_arc_key(&self.scope, &self.locator, state);
    }
}

/// Caller-local identity for the value produced by one resolved call arm.
///
/// Callee allocations and temporary values remain procedure-local. This
/// handle instead retains the validated dispatch, call-binding, and
/// normal-return-flow facts that justify projecting the result into the
/// caller. Relation handles are audit material rather than identity: repeated
/// materializations of the same call arm compare equal even though each query
/// owns fresh relation arenas.
#[derive(Debug, Clone)]
pub struct CallResultHandle {
    call: CallSiteHandle,
    result: ValueHandle,
    callee: ProcedureHandle,
    caller_context: OracleCallContext,
    callee_context: OracleCallContext,
    dispatch_provenance: Box<[OracleRelationHandle]>,
    binding_relation: OracleRelationHandle,
    return_relations: Box<[ValueFlowRelation]>,
}

impl CallResultHandle {
    #[doc(hidden)]
    pub fn new(
        bindings: &CallBindings,
        flow: &ValueFlowSnapshot,
        expected_result: &ValueHandle,
        limits: OracleLimits,
    ) -> Result<Self, OracleContractError> {
        bindings.candidate().validate_for_call(bindings.call())?;
        let (binding_relation, formal, result) = bindings
            .bindings()
            .iter()
            .find_map(|binding| match binding {
                CallBinding::NormalReturn {
                    relation,
                    formal,
                    result,
                } if result == expected_result => Some((relation.clone(), formal, result.clone())),
                CallBinding::NormalReturn { .. } => None,
                CallBinding::Receiver { .. }
                | CallBinding::ArgumentGroup(_)
                | CallBinding::ImplicitArgument { .. }
                | CallBinding::ExceptionalReturn { .. } => None,
            })
            .ok_or(OracleContractError::InvalidAccessRoot(
                "call-result roots require a validated normal-return binding",
            ))?;

        let call = bindings.call().clone();
        let callee = bindings.callee().clone();
        let callee_context = bindings.context().extended(call.clone(), limits);
        if flow.procedure() != &callee || flow.context() != &callee_context {
            return Err(OracleContractError::InvalidAccessRoot(
                "call-result return flow must belong to the bound callee and context",
            ));
        }
        let return_relations = flow
            .relations()
            .iter()
            .filter(|relation| {
                relation.kind == ValueFlowRelationKind::NormalReturn
                    && matches!(&relation.source, ValueFlowEndpoint::Value(_))
                    && matches!(&relation.target, ValueFlowEndpoint::Port(port) if port == formal)
            })
            .cloned()
            .collect::<Vec<_>>();
        if return_relations.is_empty() {
            return Err(OracleContractError::InvalidAccessRoot(
                "call-result roots require a validated callee normal-return flow",
            ));
        }

        validate_retained_relation_arenas(
            bindings
                .candidate()
                .provenance()
                .iter()
                .chain(std::iter::once(&binding_relation))
                .chain(return_relations.iter().map(|relation| &relation.id)),
            limits,
        )?;
        Ok(Self {
            call,
            result,
            callee,
            caller_context: bindings.context().clone(),
            callee_context,
            dispatch_provenance: bindings.candidate().provenance().into(),
            binding_relation,
            return_relations: return_relations.into_boxed_slice(),
        })
    }

    pub fn call(&self) -> &CallSiteHandle {
        &self.call
    }

    pub fn result(&self) -> &ValueHandle {
        &self.result
    }

    pub fn callee(&self) -> &ProcedureHandle {
        &self.callee
    }

    pub fn caller_context(&self) -> &OracleCallContext {
        &self.caller_context
    }

    pub fn callee_context(&self) -> &OracleCallContext {
        &self.callee_context
    }

    pub fn dispatch_provenance(&self) -> &[OracleRelationHandle] {
        &self.dispatch_provenance
    }

    pub fn binding_relation(&self) -> &OracleRelationHandle {
        &self.binding_relation
    }

    pub fn return_relations(&self) -> &[ValueFlowRelation] {
        &self.return_relations
    }

    fn validate_shape(&self) -> Result<(), OracleContractError> {
        require_same_procedure(self.call.procedure(), self.result.procedure())?;
        let call = self
            .call
            .procedure()
            .semantics()
            .call_site(self.call.id())
            .expect("call-site handles are validated at construction");
        if !call
            .normal_result_values()
            .any(|result| result == self.result.id())
        {
            return Err(OracleContractError::InvalidAccessRoot(
                "call-result root does not name the call's normal result",
            ));
        }
        Ok(())
    }
}

impl PartialEq for CallResultHandle {
    fn eq(&self, other: &Self) -> bool {
        self.call == other.call
            && self.result == other.result
            && self.callee == other.callee
            && self.caller_context == other.caller_context
            && self.callee_context == other.callee_context
    }
}

impl Eq for CallResultHandle {}

impl Hash for CallResultHandle {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.call.hash(state);
        self.result.hash(state);
        self.callee.hash(state);
        self.caller_context.hash(state);
        self.callee_context.hash(state);
    }
}

/// A value observed at one precise point and bounded call context.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValueAtPoint {
    value: ValueHandle,
    point: ProgramPointHandle,
    phase: ObservationPhase,
    context: OracleCallContext,
}

impl ValueAtPoint {
    pub fn new(
        value: ValueHandle,
        point: ProgramPointHandle,
        phase: ObservationPhase,
        context: OracleCallContext,
    ) -> Result<Self, OracleContractError> {
        require_same_procedure(value.procedure(), point.procedure())?;
        Ok(Self {
            value,
            point,
            phase,
            context,
        })
    }

    pub fn value(&self) -> &ValueHandle {
        &self.value
    }

    pub fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn phase(&self) -> ObservationPhase {
        self.phase
    }

    pub fn context(&self) -> &OracleCallContext {
        &self.context
    }
}

/// A symbolic access-path root.  Procedure-owned variants remain scoped by
/// handles; locators are durable declaration identities, not source text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AccessPathRoot {
    Value(ValueHandle),
    CallResult(CallResultHandle),
    ProcedurePort(ProcedurePortHandle),
    Allocation(AllocationHandle),
    Static(ScopedSemanticLocator),
    LexicalCell(MemoryLocationHandle),
    CaptureSlot(ProcedurePortHandle),
    TypeSummary(ScopedSemanticLocator),
    ModuleObject(ScopedSemanticLocator),
    External(ScopedSemanticLocator),
    RuntimeObject(RuntimeObjectRoot),
    /// One field selected from an exact base-object identity. The member
    /// locator is either the declaration locator or a canonical structured
    /// selector identity supplied by the language adapter.
    FieldPath {
        base: Box<AccessPathRoot>,
        member: SemanticLocator,
    },
    /// An object passed through an exact incoming call binding. Its base is
    /// durable so the candidate can be retained in the callee's procedure
    /// domain without keeping caller-scoped handles alive.
    CallSubstitution {
        procedure: ProcedureHandle,
        context: OracleCallContext,
        base: Box<DurableObjectIdentity>,
        base_cardinality: ObjectCardinality,
    },
}

// One stack owns the existing model/provenance walk, including return-flow
// endpoints nested in call-result roots. No recursion through retained models.
pub(super) enum RetainedModelPart<'a> {
    Root(&'a AccessPathRoot),
    Path(&'a AccessPath),
    Selectors(&'a [AccessSelector]),
    Endpoint(&'a ValueFlowEndpoint),
    Location(&'a AbstractLocation),
    Relation(&'a ValueFlowRelation),
    Durable(&'a DurableObjectIdentity),
}

pub(super) fn collect_retained_model(
    first: RetainedModelPart<'_>,
    census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
) {
    use RetainedModelPart as Part;
    let mut pending = crate::analyzer::semantic::service::RetentionScratch::default();
    pending.push(first, census);
    while !census.is_refused() {
        let Some(part) = pending.pop() else {
            break;
        };
        match part {
            Part::Root(root) => {
                if let Some(procedure) = root.scoped_procedure() {
                    census.procedure(procedure);
                }
                match root {
                    AccessPathRoot::FieldPath { base, member } => {
                        census.locator(member);
                        if census.owned_box(base.as_ref()) {
                            pending.push(Part::Root(base), census);
                        }
                    }
                    AccessPathRoot::CallResult(result) => {
                        census.call_result(result);
                        census.procedure(result.callee());
                        census.context(result.caller_context());
                        census.context(result.callee_context());
                        census.owned_slice(result.dispatch_provenance());
                        for relation in result.dispatch_provenance() {
                            relation.retained_artifacts(census);
                        }
                        result.binding_relation().retained_artifacts(census);
                        let returns = result.return_relations();
                        if !returns.is_empty()
                            && census.shared_allocation(returns.as_ptr() as usize, || {
                                returns.iter().fold(
                                    std::mem::size_of_val(returns),
                                    |bytes, relation| {
                                        bytes
                                            .saturating_add(relation.proof.retained_heap_bytes())
                                            .saturating_add(
                                                relation.completeness.retained_heap_bytes(),
                                            )
                                    },
                                )
                            })
                        {
                            pending.extend(returns.iter().map(Part::Relation), census);
                        }
                    }
                    AccessPathRoot::CallSubstitution { context, base, .. } => {
                        census.context(context);
                        if census.owned_box(base.as_ref()) {
                            pending.push(Part::Durable(base), census);
                        }
                    }
                    AccessPathRoot::Static(locator)
                    | AccessPathRoot::TypeSummary(locator)
                    | AccessPathRoot::ModuleObject(locator)
                    | AccessPathRoot::External(locator) => {
                        census.artifact(locator.scope());
                        census.locator(locator.locator());
                    }
                    AccessPathRoot::RuntimeObject(root) => root.retained_allocations(census),
                    _ => {}
                }
            }
            Part::Path(path) => {
                pending.push(Part::Root(path.root()), census);
                pending.push(Part::Selectors(path.selectors()), census);
            }
            Part::Selectors(selectors) => {
                if census.owned_slice(selectors) {
                    for selector in selectors {
                        match selector {
                            AccessSelector::Property(property) => census.owned_string(property),
                            AccessSelector::Field(field) => {
                                census.artifact(field.scope());
                                census.locator(field.locator());
                            }
                            AccessSelector::Index(IndexSelector::Exact(value)) => {
                                census.procedure(value.procedure())
                            }
                            _ => {}
                        }
                    }
                }
            }
            Part::Endpoint(endpoint) => match endpoint {
                ValueFlowEndpoint::Value(value) => census.procedure(value.procedure()),
                ValueFlowEndpoint::Port(port) => census.procedure(port.procedure()),
                ValueFlowEndpoint::Location(location) => {
                    if census.owned_box(location.as_ref()) {
                        pending.push(Part::Location(location), census);
                    }
                }
            },
            Part::Location(location) => {
                pending.push(Part::Root(location.object().identity()), census);
                pending.push(Part::Path(location.path()), census);
            }
            Part::Relation(relation) => {
                census.procedure(relation.point.procedure());
                relation.id.retained_artifacts(census);
                pending.push(Part::Endpoint(&relation.source), census);
                pending.push(Part::Endpoint(&relation.target), census);
                if let Some(original) = &relation.original_cell {
                    pending.push(Part::Location(original), census);
                }
                if let Some(super::value_flow::CollapseRead::Load(selectors)) =
                    &relation.collapse_read
                {
                    pending.push(Part::Selectors(selectors), census);
                }
            }
            Part::Durable(root) => match root {
                DurableObjectIdentity::FieldPath { base, member } => {
                    census.locator(member);
                    if census.owned_box(base.as_ref()) {
                        pending.push(Part::Durable(base), census);
                    }
                }
                DurableObjectIdentity::CallSubstitution { context, base } => {
                    retained_durable_context(context, census);
                    if census.owned_box(base.as_ref()) {
                        pending.push(Part::Durable(base), census);
                    }
                }
                DurableObjectIdentity::Value(value) => retained_durable_value(value, census),
                DurableObjectIdentity::CallResult {
                    call,
                    result,
                    callee,
                    caller_context,
                    callee_context,
                } => {
                    census.locator(call);
                    census.locator(callee);
                    retained_durable_value(result, census);
                    retained_durable_context(caller_context, census);
                    retained_durable_context(callee_context, census);
                }
                DurableObjectIdentity::ProcedurePort { procedure, port }
                | DurableObjectIdentity::CaptureSlot { procedure, port } => {
                    census.locator(procedure);
                    if let DurablePortIdentity::Capture { locator, .. } = port {
                        census.locator(locator);
                    }
                }
                DurableObjectIdentity::Allocation { locator }
                | DurableObjectIdentity::Static { locator }
                | DurableObjectIdentity::TypeSummary { locator }
                | DurableObjectIdentity::ModuleObject { locator }
                | DurableObjectIdentity::External { locator } => census.locator(locator),
                DurableObjectIdentity::LexicalCell { locator, binding } => {
                    census.locator(locator);
                    retained_durable_value(binding, census);
                }
                DurableObjectIdentity::RuntimeObject {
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
                } => {
                    for text in [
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
                    ] {
                        census.owned_string(text);
                    }
                }
            },
        }
    }
    pending.release(census);
}

fn retained_durable_context(
    context: &DurableCallContext,
    census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
) {
    if census.owned_slice(&context.calls) {
        for call in &context.calls {
            census.locator(call);
        }
    }
}

fn retained_durable_value(
    value: &DurableValueIdentity,
    census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
) {
    census.locator(&value.locator);
    census.owned_slice(value.role.as_bytes());
}

impl AccessPathRoot {
    pub(super) fn retained_artifacts(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        collect_retained_model(RetainedModelPart::Root(self), census);
    }

    /// The procedure whose local handle domain scopes this root, if any.
    pub fn scoped_procedure(&self) -> Option<&ProcedureHandle> {
        match self {
            Self::Value(value) => Some(value.procedure()),
            Self::CallResult(result) => Some(result.result().procedure()),
            Self::ProcedurePort(port) | Self::CaptureSlot(port) => Some(port.procedure()),
            Self::Allocation(allocation) => Some(allocation.procedure()),
            Self::LexicalCell(location) => Some(location.procedure()),
            Self::Static(_)
            | Self::TypeSummary(_)
            | Self::ModuleObject(_)
            | Self::External(_)
            | Self::RuntimeObject(_) => None,
            // A field path can be rooted in an object resolved through an
            // incoming call in another procedure. It is a query-local
            // composite identity, not a handle scoped to the current procedure.
            Self::FieldPath { .. } => None,
            Self::CallSubstitution { procedure, .. } => Some(procedure),
        }
    }

    fn validate_shape(&self) -> Result<(), OracleContractError> {
        match self {
            Self::CallResult(result) => result.validate_shape()?,
            Self::ProcedurePort(port)
                if matches!(port.kind(), ProcedurePortKind::Capture { .. }) =>
            {
                return Err(OracleContractError::InvalidAccessRoot(
                    "capture ports must use the canonical capture-slot root",
                ));
            }
            Self::LexicalCell(location) => {
                let row = location
                    .procedure()
                    .semantics()
                    .memory_location(location.id())
                    .expect("memory-location handles are validated at construction");
                if !matches!(row.kind, MemoryLocationKind::LexicalCell { .. }) {
                    return Err(OracleContractError::InvalidAccessRoot(
                        "lexical-cell root does not name a lexical-cell location",
                    ));
                }
            }
            Self::FieldPath { base, member } => {
                base.validate_shape()?;
                if member.role() != SemanticRole::MemoryLocation {
                    return Err(OracleContractError::InvalidAccessRoot(
                        "field-path members must name a memory-location locator",
                    ));
                }
            }
            Self::CallSubstitution { .. } => {}
            Self::CaptureSlot(port)
                if !matches!(port.kind(), ProcedurePortKind::Capture { .. }) =>
            {
                return Err(OracleContractError::InvalidAccessRoot(
                    "capture-slot root does not name a capture port",
                ));
            }
            Self::Static(locator) if locator.locator().role() != SemanticRole::MemoryLocation => {
                return Err(OracleContractError::InvalidAccessRoot(
                    "static roots must name a memory-location locator",
                ));
            }
            Self::Value(_)
            | Self::ProcedurePort(_)
            | Self::Allocation(_)
            | Self::Static(_)
            | Self::CaptureSlot(_)
            | Self::TypeSummary(_)
            | Self::ModuleObject(_)
            | Self::External(_)
            | Self::RuntimeObject(_) => {}
        }
        Ok(())
    }

    fn validate_at(&self, procedure: &ProcedureHandle) -> Result<(), OracleContractError> {
        match self {
            Self::Value(value) => require_same_procedure(value.procedure(), procedure),
            Self::CallResult(result) => {
                result.validate_shape()?;
                require_same_procedure(result.result().procedure(), procedure)
            }
            Self::Allocation(allocation) => {
                require_same_procedure(allocation.procedure(), procedure)
            }
            Self::ProcedurePort(port) | Self::CaptureSlot(port) => {
                require_same_procedure(port.procedure(), procedure)
            }
            Self::LexicalCell(location) => require_same_procedure(location.procedure(), procedure),
            Self::Static(locator)
            | Self::TypeSummary(locator)
            | Self::ModuleObject(locator)
            | Self::External(locator) => locator.validate_at(procedure),
            Self::RuntimeObject(_) => Ok(()),
            Self::FieldPath { .. } => Ok(()),
            Self::CallSubstitution {
                procedure: owner, ..
            } => require_same_procedure(owner, procedure),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IndexSelector {
    /// An exact index value scoped to the procedure that computes it.
    Exact(ValueHandle),
    /// An exact non-negative integer index independent of one value handle.
    ///
    /// Constant selectors can be shifted while resolving a backing-store
    /// view, which is impossible when only the source occurrence survives.
    Constant(u128),
    /// A structured wildcard used when a precise index cannot be established.
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AccessSelector {
    Field(ScopedSemanticLocator),
    Property(String),
    Index(IndexSelector),
}

pub use brokk_bifrost_semantic_api::analyzer::semantic::access_path::AccessPathTail;

/// A bounded root-plus-selector access path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccessPath {
    root: AccessPathRoot,
    selectors: Box<[AccessSelector]>,
    tail: AccessPathTail,
}

impl AccessPath {
    pub(super) fn retained_artifacts(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        collect_retained_model(RetainedModelPart::Path(self), census);
    }

    /// Retain at most the configured number of selectors.  Truncation always
    /// changes the tail to `Summary`; it never turns a longer path into a
    /// shorter exact path.
    pub fn bounded(
        root: AccessPathRoot,
        mut selectors: Vec<AccessSelector>,
        mut tail: AccessPathTail,
        limits: OracleLimits,
    ) -> Result<Self, OracleContractError> {
        root.validate_shape()?;
        let root_procedure = root.scoped_procedure();
        for selector in &selectors {
            if let AccessSelector::Index(IndexSelector::Exact(index)) = selector
                && let Some(procedure) = root_procedure
            {
                require_same_procedure(index.procedure(), procedure)?;
            }
        }
        if selectors
            .iter()
            .any(|selector| matches!(selector, AccessSelector::Index(IndexSelector::Any)))
        {
            tail = AccessPathTail::Summary;
        }
        if selectors.iter().any(|selector| {
            matches!(
                selector,
                AccessSelector::Field(field)
                    if field.locator().role() != SemanticRole::MemoryLocation
            )
        }) {
            return Err(OracleContractError::InvalidAccessSelector(
                "field selectors must name a memory-location locator",
            ));
        }
        if selectors.len() > limits.access_path_length() {
            selectors.truncate(limits.access_path_length());
            tail = AccessPathTail::Summary;
        }
        Ok(Self {
            root,
            selectors: selectors.into_boxed_slice(),
            tail,
        })
    }

    pub fn exact(
        root: AccessPathRoot,
        selectors: Vec<AccessSelector>,
        limits: OracleLimits,
    ) -> Result<Self, OracleContractError> {
        Self::bounded(root, selectors, AccessPathTail::Exact, limits)
    }

    pub fn root(&self) -> &AccessPathRoot {
        &self.root
    }

    pub fn selectors(&self) -> &[AccessSelector] {
        &self.selectors
    }

    pub const fn tail(&self) -> AccessPathTail {
        self.tail
    }

    pub fn is_exact(&self) -> bool {
        matches!(self.tail, AccessPathTail::Exact)
            && !self
                .selectors
                .iter()
                .any(|selector| matches!(selector, AccessSelector::Index(IndexSelector::Any)))
    }

    pub(super) fn validate_at(
        &self,
        procedure: &ProcedureHandle,
    ) -> Result<(), OracleContractError> {
        if let Some(root_procedure) = self.root.scoped_procedure() {
            require_same_procedure(root_procedure, procedure)?;
        }
        for selector in &self.selectors {
            match selector {
                AccessSelector::Field(field) => field.validate_at(procedure)?,
                AccessSelector::Property(_) => {}
                AccessSelector::Index(IndexSelector::Exact(index)) => {
                    require_same_procedure(index.procedure(), procedure)?;
                }
                AccessSelector::Index(IndexSelector::Constant(_))
                | AccessSelector::Index(IndexSelector::Any) => {}
            }
        }
        match &self.root {
            AccessPathRoot::Static(locator)
            | AccessPathRoot::TypeSummary(locator)
            | AccessPathRoot::ModuleObject(locator)
            | AccessPathRoot::External(locator) => locator.validate_at(procedure)?,
            AccessPathRoot::Value(_)
            | AccessPathRoot::CallResult(_)
            | AccessPathRoot::ProcedurePort(_)
            | AccessPathRoot::Allocation(_)
            | AccessPathRoot::LexicalCell(_)
            | AccessPathRoot::CaptureSlot(_)
            | AccessPathRoot::RuntimeObject(_)
            | AccessPathRoot::FieldPath { .. }
            | AccessPathRoot::CallSubstitution { .. } => {}
        }
        Ok(())
    }
}

/// An access path interpreted at one precise point and call context.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccessPathAtPoint {
    path: AccessPath,
    point: ProgramPointHandle,
    phase: ObservationPhase,
    context: OracleCallContext,
}

impl AccessPathAtPoint {
    pub fn new(
        path: AccessPath,
        point: ProgramPointHandle,
        phase: ObservationPhase,
        context: OracleCallContext,
    ) -> Result<Self, OracleContractError> {
        path.validate_at(point.procedure())?;
        Ok(Self {
            path,
            point,
            phase,
            context,
        })
    }

    pub fn path(&self) -> &AccessPath {
        &self.path
    }

    pub fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn phase(&self) -> ObservationPhase {
        self.phase
    }

    pub fn context(&self) -> &OracleCallContext {
        &self.context
    }
}

/// The identity component of one abstract object. Object identities and
/// access-path roots deliberately share one canonical symbolic domain so
/// conversion cannot drift as new root kinds are added.
pub type AbstractObjectIdentity = AccessPathRoot;

/// Why a durable identity could not be projected from a live handle.
///
/// Both variants mean the same thing operationally -- the artifact the handle
/// was minted against no longer holds the row the projection needs -- but they
/// are kept apart because the value-flow model already reports them apart and
/// re-expressing its key must not change what a caller observes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableIdentityError {
    /// A handle names a value, allocation, call site, or memory location the
    /// live artifact no longer has.
    StaleRow,
    /// A retained row names a source mapping the live artifact no longer has.
    StaleSourceMapping,
}

impl fmt::Display for DurableIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleRow => formatter.write_str("oracle handle names a stale semantic row"),
            Self::StaleSourceMapping => {
                formatter.write_str("semantic row names a stale source mapping")
            }
        }
    }
}

impl std::error::Error for DurableIdentityError {}

/// Durable identity of one value slot.
///
/// A source locator alone does not separate two values a lowerer minted at one
/// anchor, so the role and the artifact's stable identity ordinal travel with
/// it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurableValueIdentity {
    pub locator: SemanticLocator,
    pub role: Box<str>,
    pub ordinal: Option<u32>,
}

impl DurableValueIdentity {
    pub fn of(value: &ValueHandle) -> Result<Self, DurableIdentityError> {
        let procedure = value.procedure();
        let row = procedure
            .semantics()
            .value(value.id())
            .ok_or(DurableIdentityError::StaleRow)?;
        Ok(Self {
            locator: durable_source_locator(procedure, row.source)?,
            role: row.kind.label().into(),
            ordinal: procedure.semantics().stable_value_ordinal(value.id()),
        })
    }
}

/// Durable identity of one procedure-boundary slot.
///
/// A capture slot carries both spellings its consumers need: the artifact-dense
/// slot ordinal, which is deterministic for one artifact, and the captured
/// location's source locator, which survives a re-lowering.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DurablePortIdentity {
    Receiver,
    Parameter { ordinal: u32 },
    NormalReturn,
    IndexedNormalReturn { ordinal: u32 },
    ExceptionalReturn,
    Capture { slot: u32, locator: SemanticLocator },
}

impl DurablePortIdentity {
    #[doc(hidden)]
    pub fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        if let Self::Capture { locator, .. } = self {
            census.locator(locator);
        }
    }

    pub fn of(port: &ProcedurePortHandle) -> Result<Self, DurableIdentityError> {
        Ok(match port.kind() {
            ProcedurePortKind::Receiver => Self::Receiver,
            ProcedurePortKind::Parameter { ordinal } => Self::Parameter { ordinal },
            ProcedurePortKind::NormalReturn => Self::NormalReturn,
            ProcedurePortKind::IndexedNormalReturn { ordinal } => {
                Self::IndexedNormalReturn { ordinal }
            }
            ProcedurePortKind::ExceptionalReturn => Self::ExceptionalReturn,
            ProcedurePortKind::Capture { slot } => {
                let row = port
                    .procedure()
                    .semantics()
                    .memory_location(slot)
                    .ok_or(DurableIdentityError::StaleRow)?;
                Self::Capture {
                    slot: slot.get(),
                    locator: durable_source_locator(port.procedure(), row.source)?,
                }
            }
        })
    }
}

/// Durable form of one bounded call context.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurableCallContext {
    pub calls: Box<[SemanticLocator]>,
    pub truncated: bool,
}

impl DurableCallContext {
    pub fn of(context: &OracleCallContext) -> Result<Self, DurableIdentityError> {
        Ok(Self {
            calls: context
                .calls()
                .iter()
                .map(durable_call_locator)
                .collect::<Result<Vec<_>, _>>()?
                .into_boxed_slice(),
            truncated: context.was_truncated(),
        })
    }
}

/// Durable identity of one abstract object.
///
/// [`AbstractObjectIdentity`] is scoped to the exact materialization that
/// produced its handles: `ProcedureHandle` and `ScopedSemanticLocator` compare
/// their owning `Arc<SemanticArtifact>` by pointer, so two handles minted from
/// two materializations of the same immutable artifact are unequal even though
/// they name one object. The artifact cache is byte-bounded and does evict, so
/// a caller that holds facts discovered across several oracle calls can
/// legitimately hold both.
///
/// This is the identity that survives that. It names only source-derived
/// locators and artifact-deterministic ordinals, so it is comparable across
/// materializations and is what every durable projection of an abstract object
/// is derived from. It is deliberately one type: the value-flow carrier key and
/// the typestate subject key are lossy views of it, and a third consumer takes
/// a third view rather than writing a fourth traversal of `AccessPathRoot`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DurableObjectIdentity {
    Value(DurableValueIdentity),
    FieldPath {
        base: Box<DurableObjectIdentity>,
        member: SemanticLocator,
    },
    CallSubstitution {
        context: DurableCallContext,
        base: Box<DurableObjectIdentity>,
    },
    CallResult {
        call: SemanticLocator,
        result: DurableValueIdentity,
        callee: SemanticLocator,
        caller_context: DurableCallContext,
        callee_context: DurableCallContext,
    },
    ProcedurePort {
        procedure: SemanticLocator,
        port: DurablePortIdentity,
    },
    Allocation {
        locator: SemanticLocator,
    },
    Static {
        locator: SemanticLocator,
    },
    LexicalCell {
        locator: SemanticLocator,
        /// The binding value is part of the cell identity. A lowerer may
        /// create several lexical cells at one synthetic entry mapping, so
        /// the cell's source locator alone is not injective.
        binding: DurableValueIdentity,
    },
    CaptureSlot {
        procedure: SemanticLocator,
        port: DurablePortIdentity,
    },
    TypeSummary {
        locator: SemanticLocator,
    },
    ModuleObject {
        locator: SemanticLocator,
    },
    External {
        locator: SemanticLocator,
    },
    RuntimeObject {
        runtime_profile_digest: String,
        realm: String,
        exposure_id: String,
        container_member: String,
        state_boundary: String,
        refinement_identity: StableDigest,
        active_model_set_hash: String,
        manifest_digest: String,
        shard_id: String,
        behavior_id: String,
        activation_source: String,
    },
}

impl AccessPathRoot {
    /// Project this materialization-scoped root onto its durable identity.
    pub fn durable_identity(&self) -> Result<DurableObjectIdentity, DurableIdentityError> {
        Ok(match self {
            Self::Value(value) => DurableObjectIdentity::Value(DurableValueIdentity::of(value)?),
            Self::FieldPath { base, member } => DurableObjectIdentity::FieldPath {
                base: Box::new(base.durable_identity()?),
                member: member.clone(),
            },
            Self::CallSubstitution { context, base, .. } => {
                DurableObjectIdentity::CallSubstitution {
                    context: DurableCallContext::of(context)?,
                    base: base.clone(),
                }
            }
            Self::CallResult(result) => DurableObjectIdentity::CallResult {
                call: durable_call_locator(result.call())?,
                result: DurableValueIdentity::of(result.result())?,
                callee: result.callee().semantics().locator().clone(),
                caller_context: DurableCallContext::of(result.caller_context())?,
                callee_context: DurableCallContext::of(result.callee_context())?,
            },
            Self::ProcedurePort(port) => DurableObjectIdentity::ProcedurePort {
                procedure: port.procedure().semantics().locator().clone(),
                port: DurablePortIdentity::of(port)?,
            },
            Self::CaptureSlot(port) => DurableObjectIdentity::CaptureSlot {
                procedure: port.procedure().semantics().locator().clone(),
                port: DurablePortIdentity::of(port)?,
            },
            Self::Allocation(allocation) => {
                let row = allocation
                    .procedure()
                    .semantics()
                    .allocation(allocation.id())
                    .ok_or(DurableIdentityError::StaleRow)?;
                DurableObjectIdentity::Allocation {
                    locator: durable_source_locator(allocation.procedure(), row.source)?,
                }
            }
            Self::LexicalCell(location) => {
                let row = location
                    .procedure()
                    .semantics()
                    .memory_location(location.id())
                    .ok_or(DurableIdentityError::StaleRow)?;
                let binding = match &row.kind {
                    MemoryLocationKind::LexicalCell { binding } => location
                        .procedure()
                        .value_handle(*binding)
                        .expect("validated lexical-cell rows name an existing binding value"),
                    _ => unreachable!("validated lexical-cell roots name lexical-cell rows"),
                };
                DurableObjectIdentity::LexicalCell {
                    locator: durable_source_locator(location.procedure(), row.source)?,
                    binding: DurableValueIdentity::of(&binding)?,
                }
            }
            Self::Static(locator) => DurableObjectIdentity::Static {
                locator: locator.locator().clone(),
            },
            Self::TypeSummary(locator) => DurableObjectIdentity::TypeSummary {
                locator: locator.locator().clone(),
            },
            Self::ModuleObject(locator) => DurableObjectIdentity::ModuleObject {
                locator: locator.locator().clone(),
            },
            Self::External(locator) => DurableObjectIdentity::External {
                locator: locator.locator().clone(),
            },
            Self::RuntimeObject(root) => DurableObjectIdentity::RuntimeObject {
                runtime_profile_digest: root.runtime_profile_digest.clone(),
                realm: root.realm.clone(),
                exposure_id: root.exposure_id.clone(),
                container_member: root.container_member.clone(),
                state_boundary: root.state_boundary.clone(),
                refinement_identity: root.refinement_identity,
                active_model_set_hash: root.activation.active_model_set_hash.clone(),
                manifest_digest: root.activation.manifest_digest.clone(),
                shard_id: root.activation.shard_id.clone(),
                behavior_id: root.activation.behavior_id.clone(),
                activation_source: root.activation.activation_source.clone(),
            },
        })
    }
}

fn durable_source_locator(
    procedure: &ProcedureHandle,
    source: SourceMappingId,
) -> Result<SemanticLocator, DurableIdentityError> {
    procedure
        .source_locator(source)
        .cloned()
        .ok_or(DurableIdentityError::StaleSourceMapping)
}

fn durable_call_locator(call: &CallSiteHandle) -> Result<SemanticLocator, DurableIdentityError> {
    let _row = call
        .procedure()
        .semantics()
        .call_site(call.id())
        .ok_or(DurableIdentityError::StaleRow)?;
    call.locator()
        .cloned()
        .ok_or(DurableIdentityError::StaleSourceMapping)
}

/// An abstract object candidate.  Cardinality is explicit and never inferred
/// merely from an allocation-site identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AbstractObject {
    identity: AbstractObjectIdentity,
    cardinality: ObjectCardinality,
}

impl AbstractObject {
    pub fn new(
        identity: AbstractObjectIdentity,
        cardinality: ObjectCardinality,
    ) -> Result<Self, OracleContractError> {
        identity.validate_shape()?;
        if matches!(identity, AbstractObjectIdentity::TypeSummary(_))
            && cardinality != ObjectCardinality::Summary
        {
            return Err(OracleContractError::InvalidObjectCardinality(
                "type-summary objects must have summary cardinality",
            ));
        }
        if matches!(identity, AbstractObjectIdentity::External(_))
            && cardinality == ObjectCardinality::Singleton
        {
            return Err(OracleContractError::InvalidObjectCardinality(
                "external objects cannot claim singleton cardinality",
            ));
        }
        if let AbstractObjectIdentity::RuntimeObject(root) = &identity
            && cardinality == ObjectCardinality::Singleton
            && !root.singleton_proven()
        {
            return Err(OracleContractError::InvalidObjectCardinality(
                "runtime objects require a proven single runtime realm for singleton cardinality",
            ));
        }
        Ok(Self {
            identity,
            cardinality,
        })
    }

    pub fn identity(&self) -> &AbstractObjectIdentity {
        &self.identity
    }

    pub const fn cardinality(&self) -> ObjectCardinality {
        self.cardinality
    }

    pub(in crate::analyzer::semantic::oracle) fn validate_at(
        &self,
        procedure: &ProcedureHandle,
    ) -> Result<(), OracleContractError> {
        self.identity.validate_at(procedure)
    }
}

/// One abstract location of a logical referent. Its identity does not assert
/// a unique numeric address; distinct zero-sized referents may share one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AbstractLocation {
    object: AbstractObject,
    path: AccessPath,
}

impl AbstractLocation {
    /// Visit existing allocation owners using the caller's funded census.
    #[doc(hidden)]
    pub fn visit_retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        collect_retained_model(RetainedModelPart::Location(self), census);
    }

    pub fn new(object: AbstractObject, path: AccessPath) -> Result<Self, OracleContractError> {
        if &object.identity != path.root() {
            return Err(OracleContractError::ObjectPathMismatch);
        }
        Ok(Self { object, path })
    }

    pub fn object(&self) -> &AbstractObject {
        &self.object
    }

    pub fn path(&self) -> &AccessPath {
        &self.path
    }
}
/// Two access paths compared at one exact observation. Cross-time or
/// cross-context questions require a separate relation rather than silently
/// weakening this point-sensitive alias contract. Disjoint answers concern
/// logical referents, not pointer equality or distinct numeric addresses.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AliasQuery {
    left: AccessPathAtPoint,
    right: AccessPathAtPoint,
}

/// The publication sites reachable between ownership establishment and one
/// exact observation of a fresh object.
///
/// This query is deliberately about publication, not whole-program escape.
/// Its caller supplies the point at which fresh ownership was established;
/// the heap oracle then reports every structured operation on a path to the
/// observation that can make the object reachable through another effect
/// boundary.  Consumers may interpret a reviewed, complete call summary more
/// precisely than an unmodeled publication, while a memory store, capture, or
/// return remains an explicit publication rather than being flattened into a
/// Boolean.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FreshObjectPublicationQuery {
    object: AbstractObject,
    ownership_start: ProgramPointHandle,
    observation: ProgramPointHandle,
    context: OracleCallContext,
}

impl FreshObjectPublicationQuery {
    pub fn new(
        object: AbstractObject,
        ownership_start: ProgramPointHandle,
        observation: ProgramPointHandle,
        context: OracleCallContext,
    ) -> Result<Self, OracleContractError> {
        require_same_procedure(ownership_start.procedure(), observation.procedure())?;
        object.validate_at(observation.procedure())?;
        Ok(Self {
            object,
            ownership_start,
            observation,
            context,
        })
    }

    pub fn object(&self) -> &AbstractObject {
        &self.object
    }

    pub fn ownership_start(&self) -> &ProgramPointHandle {
        &self.ownership_start
    }

    pub fn observation(&self) -> &ProgramPointHandle {
        &self.observation
    }

    pub fn context(&self) -> &OracleCallContext {
        &self.context
    }
}

/// The structured operation that published a fresh object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FreshObjectPublicationKind {
    Call,
    MemoryStore,
    Return,
    Throw,
    AsyncSuspend,
    Capture,
}

/// One possible publication on a path covered by a
/// [`FreshObjectPublicationQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FreshObjectPublication {
    point: ProgramPointHandle,
    event_index: u32,
    kind: FreshObjectPublicationKind,
    call: Option<CallSiteHandle>,
}

impl FreshObjectPublication {
    pub fn call(call: CallSiteHandle) -> Result<Self, OracleContractError> {
        let row = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .ok_or(OracleContractError::InvalidSemanticScope)?;
        let point = call
            .procedure()
            .point_handle(row.point)
            .ok_or(OracleContractError::InvalidSemanticScope)?;
        let mut events = point
            .procedure()
            .semantics()
            .point(point.id())
            .expect("program-point handles are validated at construction")
            .events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| {
                matches!(event.effect, SemanticEffect::Invoke { call_site } if call_site == call.id())
                    .then_some(index)
            });
        let event_index = events
            .next()
            .filter(|_| events.next().is_none())
            .ok_or(OracleContractError::InvalidPublicationEvent)?;
        Ok(Self {
            point,
            event_index: u32::try_from(event_index)
                .map_err(|_| OracleContractError::InvalidPublicationEvent)?,
            kind: FreshObjectPublicationKind::Call,
            call: Some(call),
        })
    }

    pub fn at_event(
        point: ProgramPointHandle,
        event_index: usize,
        kind: FreshObjectPublicationKind,
    ) -> Result<Self, OracleContractError> {
        if kind == FreshObjectPublicationKind::Call {
            return Err(OracleContractError::InvalidPublicationEvent);
        }
        let event = point
            .procedure()
            .semantics()
            .point(point.id())
            .expect("program-point handles are validated at construction")
            .events
            .get(event_index)
            .ok_or(OracleContractError::InvalidPublicationEvent)?;
        let compatible = matches!(
            (kind, &event.effect),
            (
                FreshObjectPublicationKind::MemoryStore,
                SemanticEffect::MemoryStore { .. }
            ) | (
                FreshObjectPublicationKind::Return,
                SemanticEffect::ProcedureReturn { .. }
                    | SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. },
                        ..
                    }
            ) | (
                FreshObjectPublicationKind::Throw,
                SemanticEffect::Throw { .. }
            ) | (
                FreshObjectPublicationKind::AsyncSuspend,
                SemanticEffect::AsyncSuspend { .. }
            ) | (
                FreshObjectPublicationKind::Capture,
                SemanticEffect::CallableCreation { .. }
                    | SemanticEffect::CallableReference { .. }
                    | SemanticEffect::CaptureBind { .. }
            )
        );
        if !compatible {
            return Err(OracleContractError::InvalidPublicationEvent);
        }
        Ok(Self {
            point,
            event_index: u32::try_from(event_index)
                .map_err(|_| OracleContractError::InvalidPublicationEvent)?,
            kind,
            call: None,
        })
    }

    pub fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn event_index(&self) -> u32 {
        self.event_index
    }

    pub const fn kind(&self) -> FreshObjectPublicationKind {
        self.kind
    }

    pub fn call_site(&self) -> Option<&CallSiteHandle> {
        self.call.as_ref()
    }
}

impl AliasQuery {
    pub fn new(
        left: AccessPathAtPoint,
        right: AccessPathAtPoint,
    ) -> Result<Self, OracleContractError> {
        require_same_procedure(left.point().procedure(), right.point().procedure())?;
        if left.point() != right.point()
            || left.phase() != right.phase()
            || left.context() != right.context()
        {
            return Err(OracleContractError::MismatchedObservation);
        }
        Ok(Self { left, right })
    }

    pub fn left(&self) -> &AccessPathAtPoint {
        &self.left
    }

    pub fn right(&self) -> &AccessPathAtPoint {
        &self.right
    }
}
/// One exact `MemoryStore` event scoped to its immutable procedure artifact.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MemoryStoreHandle {
    point: ProgramPointHandle,
    event_index: u32,
    location: MemoryLocationHandle,
    value: ValueHandle,
}

impl MemoryStoreHandle {
    pub fn new(point: ProgramPointHandle, event_index: usize) -> Result<Self, OracleContractError> {
        let event = point
            .procedure()
            .semantics()
            .point(point.id())
            .expect("program-point handles are validated at construction")
            .events
            .get(event_index)
            .ok_or(OracleContractError::InvalidStoreEvent)?;
        let SemanticEffect::MemoryStore {
            location, value, ..
        } = &event.effect
        else {
            return Err(OracleContractError::InvalidStoreEvent);
        };
        let location = point
            .procedure()
            .memory_location_handle(*location)
            .expect("validated memory-store events name an existing location");
        let value = point
            .procedure()
            .value_handle(*value)
            .expect("validated memory-store events name an existing value");
        Ok(Self {
            point,
            event_index: u32::try_from(event_index)
                .map_err(|_| OracleContractError::InvalidStoreEvent)?,
            location,
            value,
        })
    }

    pub fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn event_index(&self) -> u32 {
        self.event_index
    }

    pub fn location(&self) -> &MemoryLocationHandle {
        &self.location
    }

    pub fn value(&self) -> &ValueHandle {
        &self.value
    }
}

/// One real semantic store with its address and stored value interpreted at
/// the same pre-effect point, phase, and bounded context.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoreAtPoint {
    store: MemoryStoreHandle,
    target: AccessPathAtPoint,
    value: ValueAtPoint,
    base: Option<ValueAtPoint>,
}

impl StoreAtPoint {
    pub fn new(
        store: MemoryStoreHandle,
        target: AccessPathAtPoint,
        value: ValueAtPoint,
        base: Option<ValueAtPoint>,
    ) -> Result<Self, OracleContractError> {
        require_same_procedure(target.point.procedure(), value.point.procedure())?;
        require_same_procedure(store.point.procedure(), target.point.procedure())?;
        if target.point != value.point
            || target.point != store.point
            || target.phase != value.phase
            || target.context != value.context
        {
            return Err(OracleContractError::MismatchedObservation);
        }
        if target.phase != ObservationPhase::BeforeEffects || value.value != store.value {
            return Err(OracleContractError::InvalidStoreObservation);
        }
        if let Some(base) = &base {
            require_same_procedure(base.point().procedure(), store.point().procedure())?;
            if base.point() != store.point()
                || base.phase() != ObservationPhase::BeforeEffects
                || base.context() != target.context()
            {
                return Err(OracleContractError::MismatchedObservation);
            }
        }
        if !access_path_matches_memory_location(&target.path, &store.location, base.as_ref()) {
            return Err(OracleContractError::StoreLocationMismatch);
        }
        Ok(Self {
            store,
            target,
            value,
            base,
        })
    }

    pub fn store(&self) -> &MemoryStoreHandle {
        &self.store
    }

    pub fn target(&self) -> &AccessPathAtPoint {
        &self.target
    }

    pub fn value(&self) -> &ValueAtPoint {
        &self.value
    }

    pub fn base(&self) -> Option<&ValueAtPoint> {
        self.base.as_ref()
    }
}

fn access_path_matches_memory_location(
    path: &AccessPath,
    location: &MemoryLocationHandle,
    base: Option<&ValueAtPoint>,
) -> bool {
    let row = location
        .procedure()
        .semantics()
        .memory_location(location.id())
        .expect("memory-location handles are validated at construction");
    match &row.kind {
        MemoryLocationKind::Field {
            base: expected_base,
            member,
        } => base.is_some_and(|base| {
            base.value().id() == *expected_base
                && path.selectors().len() == 1
                && access_root_matches_value(path.root(), base.value())
                && matches!(
                    path.selectors().first(),
                    Some(AccessSelector::Field(field)) if field.locator() == member
                )
        }),
        MemoryLocationKind::Property {
            base: expected_base,
            key: expected_key,
        } => base.is_some_and(|base| {
            base.value().id() == *expected_base
                && path.selectors().len() == 1
                && access_root_matches_value(path.root(), base.value())
                && matches!(
                    path.selectors().first(),
                    Some(AccessSelector::Property(actual)) if actual == expected_key
                )
        }),
        MemoryLocationKind::Static { member } => {
            base.is_none()
                && path.selectors().is_empty()
                && matches!(
                    path.root(),
                    AccessPathRoot::Static(field) if field.locator() == member
                )
        }
        MemoryLocationKind::Index {
            base: expected_base,
            index,
            constant_index,
            identity,
        } => base.is_some_and(|base| {
            let selector_matches = match identity {
                crate::analyzer::semantic::IndexedLocationIdentity::Aggregate => {
                    matches!(path.selectors().first(), Some(AccessSelector::Index(_)))
                }
                crate::analyzer::semantic::IndexedLocationIdentity::Element => matches!(
                    (index, path.selectors().first()),
                    (Some(expected), Some(AccessSelector::Index(IndexSelector::Exact(actual))))
                        if actual.procedure() == location.procedure() && actual.id() == *expected
                ) || matches!(
                    (constant_index, path.selectors().first()),
                    (Some(expected), Some(AccessSelector::Index(IndexSelector::Constant(actual))))
                        if actual == expected
                ) || matches!(
                    (index, path.selectors().first()),
                    (None, Some(AccessSelector::Index(IndexSelector::Any)))
                ),
            };
            base.value().id() == *expected_base
                && path.selectors().len() == 1
                && access_root_matches_value(path.root(), base.value())
                && selector_matches
        }),
        MemoryLocationKind::Dereference { address } => base.is_some_and(|base| {
            base.value().id() == *address
                && path.selectors().is_empty()
                && access_root_matches_value(path.root(), base.value())
        }),
        MemoryLocationKind::LexicalCell { .. } => {
            base.is_none()
                && path.selectors().is_empty()
                && matches!(
                    path.root(),
                    AccessPathRoot::LexicalCell(actual) if actual == location
                )
        }
        MemoryLocationKind::Capture { .. } => {
            base.is_none()
                && path.selectors().is_empty()
                && matches!(
                    path.root(),
                    AccessPathRoot::CaptureSlot(port)
                        if port.procedure() == location.procedure()
                            && matches!(port.kind(), ProcedurePortKind::Capture { slot } if slot == location.id())
                )
        }
    }
}

pub(in crate::analyzer::semantic::oracle) fn access_root_identity_matches_value(
    root: &AccessPathRoot,
    procedure: &ProcedureHandle,
    value: ValueId,
) -> bool {
    match root {
        AccessPathRoot::Value(actual) => actual.id() == value,
        AccessPathRoot::ProcedurePort(port) => procedure
            .semantics()
            .value(value)
            .is_some_and(|row| match port.kind() {
                ProcedurePortKind::Receiver => {
                    matches!(row.kind, SemanticValueKind::Receiver { .. })
                }
                ProcedurePortKind::Parameter { ordinal } => {
                    matches!(row.kind, SemanticValueKind::Parameter { ordinal: actual, .. } if actual == ordinal)
                }
                ProcedurePortKind::NormalReturn
                | ProcedurePortKind::IndexedNormalReturn { .. }
                | ProcedurePortKind::ExceptionalReturn
                | ProcedurePortKind::Capture { .. } => false,
            }),
        AccessPathRoot::Allocation(allocation) => procedure
            .semantics()
            .allocation(allocation.id())
            .is_some_and(|row| row.result == value),
        AccessPathRoot::Static(_)
        | AccessPathRoot::CallResult(_)
        | AccessPathRoot::LexicalCell(_)
        | AccessPathRoot::CaptureSlot(_)
        | AccessPathRoot::TypeSummary(_)
        | AccessPathRoot::ModuleObject(_)
        | AccessPathRoot::External(_)
        | AccessPathRoot::RuntimeObject(_)
        | AccessPathRoot::FieldPath { .. }
        | AccessPathRoot::CallSubstitution { .. } => false,
    }
}

fn access_root_matches_value(root: &AccessPathRoot, value: &ValueHandle) -> bool {
    match root {
        AccessPathRoot::Value(actual) => {
            actual.procedure() == value.procedure()
                && access_root_identity_matches_value(root, value.procedure(), value.id())
        }
        AccessPathRoot::CallResult(result) => result.result() == value,
        AccessPathRoot::ProcedurePort(port) => {
            require_same_procedure(port.procedure(), value.procedure()).is_ok()
                && access_root_identity_matches_value(root, value.procedure(), value.id())
        }
        AccessPathRoot::Allocation(allocation) => {
            allocation.procedure() == value.procedure()
                && access_root_identity_matches_value(root, value.procedure(), value.id())
        }
        AccessPathRoot::LexicalCell(location) => location
            .procedure()
            .semantics()
            .memory_location(location.id())
            .is_some_and(|row| {
                location.procedure() == value.procedure()
                    && matches!(row.kind, MemoryLocationKind::LexicalCell { binding } if binding == value.id())
            }),
        AccessPathRoot::Static(_)
        | AccessPathRoot::CaptureSlot(_)
        | AccessPathRoot::TypeSummary(_)
        | AccessPathRoot::ModuleObject(_)
        | AccessPathRoot::External(_)
        | AccessPathRoot::RuntimeObject(_)
        | AccessPathRoot::FieldPath { .. }
        | AccessPathRoot::CallSubstitution { .. } => false,
    }
}
/// A dispatch arm that cannot enter a materialized workspace procedure.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DispatchBoundaryKind {
    External(Option<SemanticLocator>),
    Unmaterialized(SemanticLocator),
    Deferred {
        target: SemanticLocator,
        kind: DeferredInvocationKind,
    },
    Unresolved,
    /// Workspace implementors of an external member were not fully enumerated.
    HierarchyUnenumerated,
    Truncated,
}

impl DispatchBoundaryKind {
    #[doc(hidden)]
    pub fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        if let Some(target) = self.target_locator() {
            census.locator(target);
        }
    }

    /// The value domain the `dispatch_target.boundary_kind` row field
    /// publishes (issue #2515).
    pub const LABELS: &'static [&'static str] = &[
        "external",
        "unmaterialized",
        "deferred",
        "unresolved",
        "hierarchy_unenumerated",
        "truncated",
    ];

    /// The stable public spelling of this boundary kind.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::External(_) => "external",
            Self::Unmaterialized(_) => "unmaterialized",
            Self::Deferred { .. } => "deferred",
            Self::Unresolved => "unresolved",
            Self::HierarchyUnenumerated => "hierarchy_unenumerated",
            Self::Truncated => "truncated",
        }
    }

    /// Exact structured target retained for a non-materialized dispatch arm.
    /// Unresolved and truncated residual arms do not name one target.
    pub fn target_locator(&self) -> Option<&SemanticLocator> {
        match self {
            Self::External(Some(target))
            | Self::Unmaterialized(target)
            | Self::Deferred { target, .. } => Some(target),
            Self::External(None)
            | Self::Unresolved
            | Self::HierarchyUnenumerated
            | Self::Truncated => None,
        }
    }
}

/// One timing answer plus the quality of the evidence behind it.
///
/// The carriers are the same two the rest of the oracle model uses, so a
/// consumer applies one rule everywhere: act on the timing only when the claim
/// is proven and complete, and treat anything weaker as a candidate that needs
/// its own justification.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExecutionTimingClaim {
    timing: ExecutionTiming,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
}

impl ExecutionTimingClaim {
    pub const fn new(
        timing: ExecutionTiming,
        proof: ProofStatus,
        completeness: EvidenceCompleteness,
    ) -> Self {
        Self {
            timing,
            proof,
            completeness,
        }
    }

    /// An [`ExecutionTiming::Unknown`] claim naming why the timing could not be
    /// established. Both carriers are weakened, because an unknown timing is
    /// neither a proven answer nor a complete one.
    pub fn unknown(reason: impl Into<Box<str>>) -> Self {
        let reason = reason.into();
        Self {
            timing: ExecutionTiming::Unknown,
            proof: ProofStatus::Unproven(reason.clone()),
            completeness: EvidenceCompleteness::Partial(reason),
        }
    }

    pub const fn timing(&self) -> ExecutionTiming {
        self.timing
    }

    pub const fn proof(&self) -> &ProofStatus {
        &self.proof
    }

    pub const fn completeness(&self) -> &EvidenceCompleteness {
        &self.completeness
    }

    /// Whether a consumer may act on this timing without adding its own
    /// justification.
    pub const fn is_proven_complete(&self) -> bool {
        self.proof.establishes_complete_evidence(&self.completeness)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeferredInvocationKind {
    Async,
    Generator,
    AsyncGenerator,
    LanguageDefined,
}

impl DeferredInvocationKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Async => "async",
            Self::Generator => "generator",
            Self::AsyncGenerator => "async_generator",
            Self::LanguageDefined => "language_defined",
        }
    }
}
