//! SQL-readable identities for composed output products.

use serde::{Deserialize, Serialize};

use crate::dataflow::quality::PathQuality;
use crate::value_flow::model::{
    ValueFlowAuxiliarySourceRole, ValueFlowCarrierKey, ValueFlowEventKey, ValueFlowEventKind,
    ValueFlowPortKey, ValueFlowScopedRootKind, ValueFlowSelectorKey,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    AdapterSemanticsVersion, CallSiteId, ConfigurationFingerprint, ContentIdentity,
    DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, DependencyFingerprint,
    OverlaySnapshotId, ProcedureId, SemanticArtifactKey, SemanticIrVersion, SemanticLanguage,
    SemanticLocator, SemanticRole, SourceAnchor, SourcePosition, SourceRevision, SourceSpan,
    StableDigest, ValueTypeBarrierDecision, ValueTypeBarrierReason, ValueTypePredicate,
    WorkspaceMountId, WorkspaceRelativePath,
};

/// A bound event's stable site and per-site ordinal. A run-local sink ID is
/// reconstructed from the current plan rather than stored.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutputEventRow {
    pub site: OutputLocatorRow,
    pub ordinal: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auxiliary_source_role: Option<String>,
}

impl OutputEventRow {
    pub fn remount_workspace(
        &mut self,
        from: StableDigest,
        to: StableDigest,
    ) -> Result<(), OutputProductError> {
        self.validate()?;
        if self.site.mount != from {
            return Err(OutputProductError::Corrupt);
        }
        let mut value = serde_json::to_value(&*self).map_err(|_| OutputProductError::Corrupt)?;
        remount_workspace_json(&mut value, from, to)?;
        *self = serde_json::from_value(value).map_err(|_| OutputProductError::Corrupt)?;
        self.validate()
    }
    pub fn decode_key(&self) -> Result<ValueFlowEventKey, OutputProductError> {
        let kind = match self.kind.as_str() {
            "source" => ValueFlowEventKind::Source,
            "sink" => ValueFlowEventKind::Sink,
            "sanitizer" => ValueFlowEventKind::Sanitizer,
            "transform" => ValueFlowEventKind::Transform,
            _ => return Err(OutputProductError::Corrupt),
        };
        let role = self.decoded_auxiliary_role()?;
        let site = self.site.clone().decode()?;
        Ok(match role {
            Some(role) => ValueFlowEventKey::auxiliary_source(site, self.ordinal, role),
            None => ValueFlowEventKey::from_stable_site(site, self.ordinal, kind),
        })
    }

    fn decoded_auxiliary_role(
        &self,
    ) -> Result<Option<ValueFlowAuxiliarySourceRole>, OutputProductError> {
        match self.auxiliary_source_role.as_deref() {
            None => Ok(None),
            Some(label) if self.kind == "source" => {
                ValueFlowAuxiliarySourceRole::from_stable_label(label)
                    .map(Some)
                    .ok_or(OutputProductError::Corrupt)
            }
            Some(_) => Err(OutputProductError::Corrupt),
        }
    }

    pub fn encode(key: &ValueFlowEventKey) -> Self {
        Self {
            site: OutputLocatorRow::encode(key.site()),
            ordinal: key.ordinal(),
            auxiliary_source_role: key
                .auxiliary_source_role()
                .map(|role| role.stable_label().to_owned()),
            kind: match key.kind() {
                ValueFlowEventKind::Source => "source",
                ValueFlowEventKind::Sink => "sink",
                ValueFlowEventKind::Sanitizer => "sanitizer",
                ValueFlowEventKind::Transform => "transform",
            }
            .to_owned(),
        }
    }

    pub fn validate(&self) -> Result<(), OutputProductError> {
        self.decoded_auxiliary_role()?;
        self.site.clone().decode()?;
        if !matches!(
            self.kind.as_str(),
            "source" | "sink" | "sanitizer" | "transform"
        ) {
            return Err(OutputProductError::Corrupt);
        }
        Ok(())
    }

    pub fn matches(&self, key: &ValueFlowEventKey) -> bool {
        self.auxiliary_source_role.as_deref()
            == key.auxiliary_source_role().map(|role| role.stable_label())
            && self.ordinal == key.ordinal()
            && self.kind
                == match key.kind() {
                    ValueFlowEventKind::Source => "source",
                    ValueFlowEventKind::Sink => "sink",
                    ValueFlowEventKind::Sanitizer => "sanitizer",
                    ValueFlowEventKind::Transform => "transform",
                }
            && self.site == OutputLocatorRow::encode(key.site())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct PositionRow {
    byte_offset: u32,
    line: u32,
    byte_column: u32,
}

impl From<SourcePosition> for PositionRow {
    fn from(value: SourcePosition) -> Self {
        Self {
            byte_offset: value.byte_offset(),
            line: value.line(),
            byte_column: value.byte_column(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct AnchorRow {
    start: PositionRow,
    end: PositionRow,
    occurrence: u32,
}

impl From<SourceAnchor> for AnchorRow {
    fn from(value: SourceAnchor) -> Self {
        Self {
            start: value.span().start().into(),
            end: value.span().end().into(),
            occurrence: value.occurrence(),
        }
    }
}

impl AnchorRow {
    fn decode(self) -> Result<SourceAnchor, OutputProductError> {
        let point =
            |row: PositionRow| SourcePosition::new(row.byte_offset, row.line, row.byte_column);
        let span = SourceSpan::new(point(self.start), point(self.end))
            .map_err(|_| OutputProductError::Corrupt)?;
        Ok(SourceAnchor::new(span, self.occurrence))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct SegmentRow {
    kind: String,
    name: Option<String>,
    anchor: AnchorRow,
    sibling_ordinal: u32,
}

/// A stable semantic site, independent of artifact-local indices and handles.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutputLocatorRow {
    mount: StableDigest,
    path: String,
    language: String,
    declaration: Vec<SegmentRow>,
    role: String,
    anchor: AnchorRow,
}

impl OutputLocatorRow {
    /// This locator with its workspace mount replaced.
    #[doc(hidden)]
    pub fn with_mount_digest(mut self, mount: StableDigest) -> Self {
        self.mount = mount;
        self
    }

    /// Whether this locator names a non-empty source span of the same file
    /// that lies inside the span of `call`.
    #[doc(hidden)]
    pub fn is_nonempty_span_within(&self, call: &Self) -> bool {
        self.mount == call.mount
            && self.path == call.path
            && self.language == call.language
            && self.anchor.start.byte_offset >= call.anchor.start.byte_offset
            && self.anchor.end.byte_offset <= call.anchor.end.byte_offset
            && self.anchor.start.byte_offset < self.anchor.end.byte_offset
    }

    pub const fn mount_digest(&self) -> StableDigest {
        self.mount
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputWitnessStepRow {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_fingerprint: Option<String>,
    pub typed: OutputWitnessStepState,
    pub source: OutputLocatorRow,
    pub source_procedure: OutputLocatorRow,
    pub source_point: usize,
    pub target: Option<OutputLocatorRow>,
    pub target_point: Option<usize>,
    pub origin: Option<OutputLocatorRow>,
    pub boundary: Option<String>,
    pub proof: OutputProofRow,
    pub completeness: OutputCompletenessRow,
    pub input_fact: usize,
    pub output_fact: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputWitnessStepState {
    None,
    ModeledReceiver { operand: OutputLocatorRow },
}

impl OutputWitnessStepRow {
    pub fn modeled_receiver_operand(&self) -> Option<&OutputLocatorRow> {
        match &self.typed {
            OutputWitnessStepState::ModeledReceiver { operand } => Some(operand),
            OutputWitnessStepState::None => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputProofRow {
    Proven,
    Unproven(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputCompletenessRow {
    Complete,
    Partial(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputWitnessRow {
    pub proven: bool,
    pub complete: bool,
    pub steps: Vec<OutputWitnessStepRow>,
    pub truncation_cause: Option<String>,
    pub omitted_steps_lower_bound: usize,
    pub alternatives_truncated: bool,
    pub retained_bytes: usize,
    pub evidence_expansions: usize,
}

impl OutputWitnessRow {
    pub fn quality(&self) -> PathQuality {
        match (self.proven, self.complete) {
            (true, true) => PathQuality::PROVEN_COMPLETE,
            (true, false) => PathQuality::PROVEN_PARTIAL,
            (false, true) => PathQuality::UNPROVEN_COMPLETE,
            (false, false) => PathQuality::UNPROVEN_PARTIAL,
        }
    }

    pub fn retention_truncated(&self) -> bool {
        self.truncation_cause.as_deref() == Some("retention_exhausted")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputOriginRow {
    pub event: OutputEventRow,
    pub classes: Vec<String>,
    pub reached_classes: Vec<String>,
    pub witness_paths: Vec<usize>,
    pub certain_path: bool,
    pub authored_arm_closures: Vec<OutputAuthoredClosureRow>,
    pub frontier_source: Option<OutputFrontierSourceRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputFrontierSourceRow {
    pub phase: String,
    pub carrier: OutputCarrierRow,
}

impl OutputFrontierSourceRow {
    pub fn observation_phase(
        &self,
    ) -> Result<crate::value_flow::model::ValueFlowObservationPhase, OutputProductError> {
        match self.phase.as_str() {
            "before_effects" => {
                Ok(crate::value_flow::model::ValueFlowObservationPhase::BeforeEffects)
            }
            "after_effects" => {
                Ok(crate::value_flow::model::ValueFlowObservationPhase::AfterEffects)
            }
            _ => Err(OutputProductError::Corrupt),
        }
    }

    #[doc(hidden)]
    pub fn encode(
        phase: crate::value_flow::model::ValueFlowObservationPhase,
        carrier: &crate::value_flow::model::ValueFlowCarrier,
    ) -> Result<Self, OutputProductError> {
        Ok(Self {
            phase: match phase {
                crate::value_flow::model::ValueFlowObservationPhase::BeforeEffects => {
                    "before_effects"
                }
                crate::value_flow::model::ValueFlowObservationPhase::AfterEffects => {
                    "after_effects"
                }
            }
            .to_owned(),
            carrier: OutputCarrierRow::encode(
                &carrier
                    .stable_key()
                    .map_err(|_| OutputProductError::Corrupt)?,
            ),
        })
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), OutputProductError> {
        if !matches!(self.phase.as_str(), "before_effects" | "after_effects") {
            return Err(OutputProductError::Corrupt);
        }
        self.carrier.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutputCarrierRow {
    Value {
        locator: OutputLocatorRow,
        role: String,
        ordinal: Option<u32>,
    },
    Port {
        procedure: OutputLocatorRow,
        port: OutputPortRow,
    },
    Allocation {
        locator: OutputLocatorRow,
    },
    CallResult {
        call: OutputLocatorRow,
        result: Box<Self>,
        callee: OutputLocatorRow,
    },
    ScopedRoot {
        scope: String,
        locator: OutputLocatorRow,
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
    LexicalCell {
        locator: OutputLocatorRow,
        binding: OutputValueIdentityRow,
    },
    Location {
        root: Box<Self>,
        selectors: Vec<OutputSelectorRow>,
        exact: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputValueIdentityRow {
    pub locator: OutputLocatorRow,
    pub role: String,
    pub ordinal: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutputPortRow {
    Receiver,
    Parameter { ordinal: u32 },
    NormalReturn,
    IndexedNormalReturn { ordinal: u32 },
    ExceptionalReturn,
    Capture { slot: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutputSelectorRow {
    Field { locator: OutputLocatorRow },
    Property { name: String },
    ExactIndex { carrier: Box<OutputCarrierRow> },
    ConstantIndex { index: u128 },
    AnyIndex,
}

impl OutputCarrierRow {
    pub fn encode(key: &ValueFlowCarrierKey) -> Self {
        enum Task<'a> {
            Visit(&'a ValueFlowCarrierKey),
            CallResult(&'a SemanticLocator, &'a SemanticLocator),
            Location(&'a [ValueFlowSelectorKey], bool),
        }
        let mut pending = vec![Task::Visit(key)];
        let mut built = Vec::<Self>::new();
        while let Some(task) = pending.pop() {
            match task {
                Task::Visit(ValueFlowCarrierKey::CallResult {
                    call,
                    result,
                    callee,
                }) => {
                    pending.push(Task::CallResult(call, callee));
                    pending.push(Task::Visit(result));
                }
                Task::Visit(ValueFlowCarrierKey::Location {
                    root,
                    selectors,
                    exact,
                }) => {
                    pending.push(Task::Location(selectors, *exact));
                    for selector in selectors.iter().rev() {
                        if let ValueFlowSelectorKey::ExactIndex(carrier) = selector {
                            pending.push(Task::Visit(carrier));
                        }
                    }
                    pending.push(Task::Visit(root));
                }
                Task::Visit(key) => built.push(Self::encode_leaf(key)),
                Task::CallResult(call, callee) => {
                    let result = built.pop().expect("call result has one carrier");
                    built.push(Self::CallResult {
                        call: OutputLocatorRow::encode(call),
                        result: Box::new(result),
                        callee: OutputLocatorRow::encode(callee),
                    });
                }
                Task::Location(selectors, exact) => {
                    let count = selectors
                        .iter()
                        .filter(|selector| matches!(selector, ValueFlowSelectorKey::ExactIndex(_)))
                        .count();
                    let mut indexes = (0..count)
                        .map(|_| built.pop().expect("exact index has one carrier"))
                        .collect::<Vec<_>>();
                    indexes.reverse();
                    let mut indexes = indexes.into_iter();
                    let root = built.pop().expect("location has one root");
                    let selectors = selectors
                        .iter()
                        .map(|selector| match selector {
                            ValueFlowSelectorKey::Field(locator) => OutputSelectorRow::Field {
                                locator: OutputLocatorRow::encode(locator),
                            },
                            ValueFlowSelectorKey::Property(name) => {
                                OutputSelectorRow::Property { name: name.clone() }
                            }
                            ValueFlowSelectorKey::ExactIndex(_) => OutputSelectorRow::ExactIndex {
                                carrier: Box::new(
                                    indexes.next().expect("exact index carrier built"),
                                ),
                            },
                            ValueFlowSelectorKey::ConstantIndex(index) => {
                                OutputSelectorRow::ConstantIndex { index: *index }
                            }
                            ValueFlowSelectorKey::AnyIndex => OutputSelectorRow::AnyIndex,
                        })
                        .collect();
                    built.push(Self::Location {
                        root: Box::new(root),
                        selectors,
                        exact,
                    });
                }
            }
        }
        assert_eq!(built.len(), 1, "one carrier key encodes one row");
        built.pop().expect("one carrier row remains")
    }

    fn encode_leaf(key: &ValueFlowCarrierKey) -> Self {
        match key {
            ValueFlowCarrierKey::Value {
                locator,
                role,
                ordinal,
            } => Self::Value {
                locator: OutputLocatorRow::encode(locator),
                role: role.to_string(),
                ordinal: *ordinal,
            },
            ValueFlowCarrierKey::Port { procedure, kind } => Self::Port {
                procedure: OutputLocatorRow::encode(procedure),
                port: match kind {
                    ValueFlowPortKey::Receiver => OutputPortRow::Receiver,
                    ValueFlowPortKey::Parameter { ordinal } => {
                        OutputPortRow::Parameter { ordinal: *ordinal }
                    }
                    ValueFlowPortKey::NormalReturn => OutputPortRow::NormalReturn,
                    ValueFlowPortKey::IndexedNormalReturn { ordinal } => {
                        OutputPortRow::IndexedNormalReturn { ordinal: *ordinal }
                    }
                    ValueFlowPortKey::ExceptionalReturn => OutputPortRow::ExceptionalReturn,
                    ValueFlowPortKey::Capture { slot } => OutputPortRow::Capture { slot: *slot },
                },
            },
            ValueFlowCarrierKey::Allocation { locator } => Self::Allocation {
                locator: OutputLocatorRow::encode(locator),
            },
            ValueFlowCarrierKey::CallResult { .. } | ValueFlowCarrierKey::Location { .. } => {
                unreachable!("nested carrier keys are built by the iterative driver")
            }
            ValueFlowCarrierKey::ScopedRoot { kind, locator } => Self::ScopedRoot {
                scope: match kind {
                    ValueFlowScopedRootKind::Static => "static",
                    ValueFlowScopedRootKind::TypeSummary => "type_summary",
                    ValueFlowScopedRootKind::ModuleObject => "module_object",
                    ValueFlowScopedRootKind::External => "external",
                }
                .to_owned(),
                locator: OutputLocatorRow::encode(locator),
            },
            ValueFlowCarrierKey::RuntimeObject {
                runtime_profile_digest,
                realm,
                exposure_id,
                container_member,
                state_boundary,
                refinement_identity,
                active_model_set_hash,
                manifest_digest,
                shard_id,
                behavior_id,
                activation_source,
            } => Self::RuntimeObject {
                runtime_profile_digest: runtime_profile_digest.clone(),
                realm: realm.clone(),
                exposure_id: exposure_id.clone(),
                container_member: container_member.clone(),
                state_boundary: state_boundary.clone(),
                refinement_identity: *refinement_identity,
                active_model_set_hash: active_model_set_hash.clone(),
                manifest_digest: manifest_digest.clone(),
                shard_id: shard_id.clone(),
                behavior_id: behavior_id.clone(),
                activation_source: activation_source.clone(),
            },
            ValueFlowCarrierKey::LexicalCell { locator, binding } => Self::LexicalCell {
                locator: OutputLocatorRow::encode(locator),
                binding: OutputValueIdentityRow {
                    locator: OutputLocatorRow::encode(&binding.locator),
                    role: binding.role.to_string(),
                    ordinal: binding.ordinal,
                },
            },
        }
    }

    /// Recover the stable key used by the public projector without loading an
    /// artifact or constructing a live carrier.
    pub fn decode_key(&self) -> Result<ValueFlowCarrierKey, OutputProductError> {
        enum Task<'a> {
            Visit(&'a OutputCarrierRow),
            CallResult(&'a OutputLocatorRow, &'a OutputLocatorRow),
            Location(&'a [OutputSelectorRow], bool),
        }
        let mut pending = vec![Task::Visit(self)];
        let mut built = Vec::<ValueFlowCarrierKey>::new();
        while let Some(task) = pending.pop() {
            match task {
                Task::Visit(Self::CallResult {
                    call,
                    result,
                    callee,
                }) => {
                    pending.push(Task::CallResult(call, callee));
                    pending.push(Task::Visit(result));
                }
                Task::Visit(Self::Location {
                    root,
                    selectors,
                    exact,
                }) => {
                    pending.push(Task::Location(selectors, *exact));
                    for selector in selectors.iter().rev() {
                        if let OutputSelectorRow::ExactIndex { carrier } = selector {
                            pending.push(Task::Visit(carrier));
                        }
                    }
                    pending.push(Task::Visit(root));
                }
                Task::Visit(row) => built.push(row.decode_leaf()?),
                Task::CallResult(call, callee) => {
                    let result = built.pop().ok_or(OutputProductError::Corrupt)?;
                    built.push(ValueFlowCarrierKey::CallResult {
                        call: call.clone().decode()?,
                        result: Box::new(result),
                        callee: callee.clone().decode()?,
                    });
                }
                Task::Location(selectors, exact) => {
                    let count = selectors
                        .iter()
                        .filter(|selector| matches!(selector, OutputSelectorRow::ExactIndex { .. }))
                        .count();
                    let mut indexes = (0..count)
                        .map(|_| built.pop().ok_or(OutputProductError::Corrupt))
                        .collect::<Result<Vec<_>, _>>()?;
                    indexes.reverse();
                    let mut indexes = indexes.into_iter();
                    let root = built.pop().ok_or(OutputProductError::Corrupt)?;
                    let selectors = selectors
                        .iter()
                        .map(|selector| {
                            Ok(match selector {
                                OutputSelectorRow::Field { locator } => {
                                    ValueFlowSelectorKey::Field(locator.clone().decode()?)
                                }
                                OutputSelectorRow::Property { name } => {
                                    ValueFlowSelectorKey::Property(name.clone())
                                }
                                OutputSelectorRow::ExactIndex { .. } => {
                                    ValueFlowSelectorKey::ExactIndex(Box::new(
                                        indexes.next().ok_or(OutputProductError::Corrupt)?,
                                    ))
                                }
                                OutputSelectorRow::ConstantIndex { index } => {
                                    ValueFlowSelectorKey::ConstantIndex(*index)
                                }
                                OutputSelectorRow::AnyIndex => ValueFlowSelectorKey::AnyIndex,
                            })
                        })
                        .collect::<Result<Vec<_>, OutputProductError>>()?;
                    built.push(ValueFlowCarrierKey::Location {
                        root: Box::new(root),
                        selectors: selectors.into_boxed_slice(),
                        exact,
                    });
                }
            }
        }
        if built.len() != 1 {
            return Err(OutputProductError::Corrupt);
        }
        built.pop().ok_or(OutputProductError::Corrupt)
    }

    fn decode_leaf(&self) -> Result<ValueFlowCarrierKey, OutputProductError> {
        Ok(match self {
            Self::Value {
                locator,
                role,
                ordinal,
            } => ValueFlowCarrierKey::Value {
                locator: locator.clone().decode()?,
                role: role.clone().into(),
                ordinal: *ordinal,
            },
            Self::Port { procedure, port } => ValueFlowCarrierKey::Port {
                procedure: procedure.clone().decode()?,
                kind: match port {
                    OutputPortRow::Receiver => ValueFlowPortKey::Receiver,
                    OutputPortRow::Parameter { ordinal } => {
                        ValueFlowPortKey::Parameter { ordinal: *ordinal }
                    }
                    OutputPortRow::NormalReturn => ValueFlowPortKey::NormalReturn,
                    OutputPortRow::IndexedNormalReturn { ordinal } => {
                        ValueFlowPortKey::IndexedNormalReturn { ordinal: *ordinal }
                    }
                    OutputPortRow::ExceptionalReturn => ValueFlowPortKey::ExceptionalReturn,
                    OutputPortRow::Capture { slot } => ValueFlowPortKey::Capture { slot: *slot },
                },
            },
            Self::Allocation { locator } => ValueFlowCarrierKey::Allocation {
                locator: locator.clone().decode()?,
            },
            Self::ScopedRoot { scope, locator } => ValueFlowCarrierKey::ScopedRoot {
                kind: match scope.as_str() {
                    "static" => ValueFlowScopedRootKind::Static,
                    "type_summary" => ValueFlowScopedRootKind::TypeSummary,
                    "module_object" => ValueFlowScopedRootKind::ModuleObject,
                    "external" => ValueFlowScopedRootKind::External,
                    _ => return Err(OutputProductError::Corrupt),
                },
                locator: locator.clone().decode()?,
            },
            Self::RuntimeObject {
                runtime_profile_digest,
                realm,
                exposure_id,
                container_member,
                state_boundary,
                refinement_identity,
                active_model_set_hash,
                manifest_digest,
                shard_id,
                behavior_id,
                activation_source,
            } => ValueFlowCarrierKey::RuntimeObject {
                runtime_profile_digest: runtime_profile_digest.clone(),
                realm: realm.clone(),
                exposure_id: exposure_id.clone(),
                container_member: container_member.clone(),
                state_boundary: state_boundary.clone(),
                refinement_identity: *refinement_identity,
                active_model_set_hash: active_model_set_hash.clone(),
                manifest_digest: manifest_digest.clone(),
                shard_id: shard_id.clone(),
                behavior_id: behavior_id.clone(),
                activation_source: activation_source.clone(),
            },
            Self::LexicalCell { locator, binding } => ValueFlowCarrierKey::LexicalCell {
                locator: locator.clone().decode()?,
                binding: brokk_bifrost_analysis::analyzer::semantic::DurableValueIdentity {
                    locator: binding.locator.clone().decode()?,
                    role: binding.role.clone().into(),
                    ordinal: binding.ordinal,
                },
            },
            Self::CallResult { .. } | Self::Location { .. } => {
                return Err(OutputProductError::Corrupt);
            }
        })
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), OutputProductError> {
        let mut pending = vec![self];
        while let Some(row) = pending.pop() {
            match row {
                Self::Value { locator, role, .. } => {
                    locator.clone().decode()?;
                    if role.is_empty() {
                        return Err(OutputProductError::Corrupt);
                    }
                }
                Self::Port { procedure, .. } | Self::Allocation { locator: procedure } => {
                    procedure.clone().decode()?;
                }
                Self::CallResult {
                    call,
                    result,
                    callee,
                } => {
                    call.clone().decode()?;
                    callee.clone().decode()?;
                    pending.push(result);
                }
                Self::ScopedRoot { scope, locator } => {
                    locator.clone().decode()?;
                    if !matches!(
                        scope.as_str(),
                        "static" | "type_summary" | "module_object" | "external"
                    ) {
                        return Err(OutputProductError::Corrupt);
                    }
                }
                Self::RuntimeObject {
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
                    if [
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
                    ]
                    .iter()
                    .any(|field| field.is_empty())
                    {
                        return Err(OutputProductError::Corrupt);
                    }
                }
                Self::LexicalCell { locator, binding } => {
                    locator.clone().decode()?;
                    binding.locator.clone().decode()?;
                    if binding.role.is_empty() {
                        return Err(OutputProductError::Corrupt);
                    }
                }
                Self::Location {
                    root, selectors, ..
                } => {
                    pending.push(root);
                    for selector in selectors {
                        match selector {
                            OutputSelectorRow::Field { locator } => {
                                locator.clone().decode()?;
                            }
                            OutputSelectorRow::Property { name } if name.is_empty() => {
                                return Err(OutputProductError::Corrupt);
                            }
                            OutputSelectorRow::ExactIndex { carrier } => pending.push(carrier),
                            OutputSelectorRow::Property { .. }
                            | OutputSelectorRow::ConstantIndex { .. }
                            | OutputSelectorRow::AnyIndex => {}
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// An authored external claim that discharged a call arm. The call context
/// and target are locators, so the row does not retain materialization IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputAuthoredClosureRow {
    pub call: OutputLocatorRow,
    pub context: Vec<OutputLocatorRow>,
    pub context_truncated: bool,
    pub target: OutputLocatorRow,
    pub model: String,
    pub content: StableDigest,
    pub contract_version: u32,
    pub covers_overrides: bool,
}

impl OutputAuthoredClosureRow {
    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), OutputProductError> {
        self.call.clone().decode()?;
        self.target.clone().decode()?;
        for call in &self.context {
            call.clone().decode()?;
        }
        crate::dataflow::summary_key::ExternalSummaryModelId::new(self.model.clone())
            .map_err(|_| OutputProductError::Corrupt)?;
        if self.contract_version == 0 {
            return Err(OutputProductError::Corrupt);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputFindingRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_receipt: Option<crate::model_attribution::ModelReceipt>,
    pub sink: OutputEventRow,
    pub entry: OutputLocatorRow,
    pub classes: Vec<String>,
    pub origins: Vec<OutputOriginRow>,
    pub path_qualities: Vec<OutputPathQualityRow>,
    pub proven: bool,
    pub complete: bool,
    pub origin_truncated: bool,
    pub witness_truncated: bool,
    pub witness_truncation_cause: Option<String>,
    pub witness_unavailable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputPathQualityRow {
    proven: bool,
    complete: bool,
}

/// The exact immutable artifact whose procedure-local IDs a store boundary
/// names. Every constituent is a SQL-readable scalar, not an encoded key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputArtifactKeyRow {
    mount: StableDigest,
    path: String,
    language: String,
    content: StableDigest,
    overlay_snapshot: Option<StableDigest>,
    adapter_name: String,
    adapter_fingerprint: StableDigest,
    ir_version: StableDigest,
    configuration: StableDigest,
    dependencies: StableDigest,
}

impl OutputArtifactKeyRow {
    fn encode(key: &SemanticArtifactKey) -> Self {
        Self {
            mount: key.mount().digest(),
            path: key.path().as_str().to_owned(),
            language: key.language().stable_label().to_owned(),
            content: key.revision().content().digest(),
            overlay_snapshot: key
                .revision()
                .overlay_snapshot()
                .map(OverlaySnapshotId::digest),
            adapter_name: key.adapter().name().to_owned(),
            adapter_fingerprint: key.adapter().fingerprint(),
            ir_version: key.ir_version().digest(),
            configuration: key.configuration().digest(),
            dependencies: key.dependencies().digest(),
        }
    }

    fn decode(&self) -> Result<SemanticArtifactKey, OutputProductError> {
        let path =
            WorkspaceRelativePath::new(&self.path).map_err(|_| OutputProductError::Corrupt)?;
        let language = SemanticLanguage::ALL
            .into_iter()
            .find(|language| language.stable_label() == self.language)
            .ok_or(OutputProductError::Corrupt)?;
        let content = ContentIdentity::from_digest(self.content);
        let revision = match self.overlay_snapshot {
            Some(snapshot) => SourceRevision::Overlay {
                content,
                snapshot: OverlaySnapshotId::from_digest(snapshot),
            },
            None => SourceRevision::Disk { content },
        };
        let adapter =
            AdapterSemanticsVersion::new(self.adapter_name.clone(), self.adapter_fingerprint)
                .map_err(|_| OutputProductError::Corrupt)?;
        Ok(SemanticArtifactKey::new(
            WorkspaceMountId::from_digest(self.mount),
            path,
            language,
            revision,
            adapter,
            SemanticIrVersion::from_digest(self.ir_version),
            ConfigurationFingerprint::from_digest(self.configuration),
            DependencyFingerprint::from_digest(self.dependencies),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputCallRow {
    pub artifact: OutputArtifactKeyRow,
    pub procedure: u32,
    pub interpretation: brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation,
    pub call: u32,
}

impl OutputCallRow {
    pub fn encode(key: &crate::value_flow::model::DurableCallSiteKey) -> Self {
        Self {
            artifact: OutputArtifactKeyRow::encode(&key.0.0),
            procedure: key.0.1.get(),
            interpretation: key.0.2,
            call: key.1.get(),
        }
    }

    pub fn decode(
        &self,
    ) -> Result<crate::value_flow::model::DurableCallSiteKey, OutputProductError> {
        Ok((
            (
                self.artifact.decode()?,
                ProcedureId::new(self.procedure),
                self.interpretation,
            ),
            CallSiteId::new(self.call),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputStoreCrossingRow {
    pub source: OutputEventRow,
    pub original_source: OutputEventRow,
    pub sink: OutputEventRow,
    pub witness_path: usize,
    pub write_call: OutputCallRow,
    pub read_call: OutputCallRow,
    pub write_site: OutputLocatorRow,
    pub read_site: OutputLocatorRow,
    pub policy: Vec<OutputStorePolicyRow>,
    pub prefix_steps: usize,
}

/// Policy-owned endpoint identities and resolved channel dimensions for the
/// declared-store witness steps. Endpoint values retain their authored JSON
/// form so SQL can inspect them without loading a policy artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputStorePolicyRow {
    pub policy_id: String,
    pub source_endpoint: serde_json::Value,
    pub write_endpoint: serde_json::Value,
    pub read_endpoint: serde_json::Value,
    pub write_channel: OutputStoreChannelRow,
    pub read_channel: OutputStoreChannelRow,
    pub source_to_write: Option<OutputWitnessRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputStoreChannelRow {
    pub store: String,
    pub instance: OutputStoreDimensionRow,
    pub key: OutputStoreDimensionRow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "identities", rename_all = "snake_case")]
pub enum OutputStoreDimensionRow {
    Undeclared,
    Unproven,
    Proven(Vec<StableDigest>),
}

/// Source locations retained for a seeded store read after the writer inventory
/// has been evaluated. They are projected without opening the writer artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputStoreSeedEvidenceRow {
    pub read: OutputEventRow,
    pub write_sites: Vec<OutputLocatorRow>,
    pub origin_sites: Vec<OutputLocatorRow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputSanitizerDeclineKind {
    ProvenFalse,
    Unproven,
}

/// An Unproven guard proof scoped to its producing policy and procedure.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutputUnprovenGuardDeclineRow {
    pub policy: String,
    pub procedure: OutputLocatorRow,
    pub removes: Vec<String>,
}

/// A selected sanitizer decision that a retained path traverses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutputSanitizerDeclineRow {
    pub policies: Vec<String>,
    pub removes: Vec<String>,
    pub kind: OutputSanitizerDeclineKind,
    pub point: OutputLocatorRow,
    pub point_id: usize,
    pub target_id: Option<usize>,
    pub location: OutputLocatorRow,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "reason", rename_all = "snake_case")]
pub enum OutputBarrierDecisionRow {
    ProvenMatch,
    ProvenNonMatch,
    Undecided(ValueTypeBarrierReason),
}

impl From<ValueTypeBarrierDecision> for OutputBarrierDecisionRow {
    fn from(value: ValueTypeBarrierDecision) -> Self {
        match value {
            ValueTypeBarrierDecision::ProvenMatch => Self::ProvenMatch,
            ValueTypeBarrierDecision::ProvenNonMatch => Self::ProvenNonMatch,
            ValueTypeBarrierDecision::Undecided(reason) => Self::Undecided(reason),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputBarrierCheckRow {
    pub id: String,
    pub point: OutputLocatorRow,
    pub value: OutputValueIdentityRow,
    pub value_location: OutputLocatorRow,
    pub mapping_kind: String,
    pub procedure: String,
    pub value_id: u32,
    pub name: Option<String>,
    pub phase: String,
    pub predicate: ValueTypePredicate,
    pub decision: OutputBarrierDecisionRow,
}

impl OutputBarrierCheckRow {
    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), OutputProductError> {
        self.point.clone().decode()?;
        self.value.locator.clone().decode()?;
        self.value_location.clone().decode()?;
        if self.id.is_empty()
            || self.value.role.is_empty()
            || !matches!(
                self.mapping_kind.as_str(),
                "exact" | "enclosing" | "synthetic"
            )
            || self.procedure.is_empty()
            || self.procedure.len() > 256
            || self.name.as_ref().is_some_and(|name| name.len() > 256)
            || !matches!(self.phase.as_str(), "before_effects" | "after_effects")
        {
            return Err(OutputProductError::Corrupt);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputBarrierNoteRow {
    pub source: OutputEventRow,
    pub sink: OutputEventRow,
    pub checks: Vec<OutputBarrierCheckRow>,
    pub omitted_lower_bound: u64,
}

impl OutputPathQualityRow {
    pub fn from_quality(quality: PathQuality) -> Self {
        Self {
            proven: quality.is_proven(),
            complete: quality.is_complete(),
        }
    }

    #[doc(hidden)]
    pub fn quality(self) -> PathQuality {
        match (self.proven, self.complete) {
            (true, true) => PathQuality::PROVEN_COMPLETE,
            (true, false) => PathQuality::PROVEN_PARTIAL,
            (false, true) => PathQuality::UNPROVEN_COMPLETE,
            (false, false) => PathQuality::UNPROVEN_PARTIAL,
        }
    }
}

#[doc(hidden)]
pub fn remount_workspace_json(
    value: &mut serde_json::Value,
    from: StableDigest,
    to: StableDigest,
) -> Result<(), OutputProductError> {
    let stored = serde_json::to_value(from).map_err(|_| OutputProductError::Corrupt)?;
    let current = serde_json::to_value(to).map_err(|_| OutputProductError::Corrupt)?;
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            serde_json::Value::Object(fields) => {
                if let Some(mount) = fields.get_mut("mount")
                    && *mount == stored
                {
                    *mount = current.clone();
                }
                pending.extend(fields.values_mut());
            }
            serde_json::Value::Array(values) => pending.extend(values.iter_mut()),
            _ => {}
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputProductError {
    Corrupt,
}

impl OutputLocatorRow {
    pub fn encode(locator: &SemanticLocator) -> Self {
        Self {
            mount: locator.mount().digest(),
            path: locator.path().as_str().to_owned(),
            language: locator.language().stable_label().to_owned(),
            declaration: locator
                .declaration()
                .segments()
                .iter()
                .map(|segment| SegmentRow {
                    kind: segment.kind().stable_label().to_owned(),
                    name: segment.name().map(str::to_owned),
                    anchor: segment.anchor().into(),
                    sibling_ordinal: segment.sibling_ordinal(),
                })
                .collect(),
            role: locator.role().stable_label().to_owned(),
            anchor: locator.anchor().into(),
        }
    }

    pub fn decode(self) -> Result<SemanticLocator, OutputProductError> {
        let path =
            WorkspaceRelativePath::new(&self.path).map_err(|_| OutputProductError::Corrupt)?;
        let language = SemanticLanguage::ALL
            .into_iter()
            .find(|language| language.stable_label() == self.language)
            .ok_or(OutputProductError::Corrupt)?;
        let kinds = [
            DeclarationSegmentKind::File,
            DeclarationSegmentKind::Namespace,
            DeclarationSegmentKind::Type,
            DeclarationSegmentKind::Function,
            DeclarationSegmentKind::Method,
            DeclarationSegmentKind::Constructor,
            DeclarationSegmentKind::Initializer,
            DeclarationSegmentKind::LocalFunction,
            DeclarationSegmentKind::Lambda,
            DeclarationSegmentKind::Closure,
            DeclarationSegmentKind::AnonymousCallable,
        ];
        let mut segments = Vec::with_capacity(self.declaration.len());
        for row in self.declaration {
            let kind = kinds
                .into_iter()
                .find(|kind| kind.stable_label() == row.kind)
                .ok_or(OutputProductError::Corrupt)?;
            let anchor = row.anchor.decode()?;
            segments.push(match row.name {
                Some(name) => DeclarationSegment::named(kind, name, anchor, row.sibling_ordinal)
                    .map_err(|_| OutputProductError::Corrupt)?,
                None => DeclarationSegment::anonymous(kind, anchor, row.sibling_ordinal),
            });
        }
        let declaration =
            DeclarationLocator::new(segments).map_err(|_| OutputProductError::Corrupt)?;
        let roles = [
            SemanticRole::Artifact,
            SemanticRole::Procedure,
            SemanticRole::Block,
            SemanticRole::ProgramPoint,
            SemanticRole::Value,
            SemanticRole::Allocation,
            SemanticRole::CallSite,
            SemanticRole::MemoryLocation,
            SemanticRole::Capture,
            SemanticRole::SourceMapping,
            SemanticRole::Evidence,
            SemanticRole::Gap,
        ];
        let role = roles
            .into_iter()
            .find(|role| role.stable_label() == self.role)
            .ok_or(OutputProductError::Corrupt)?;
        Ok(SemanticLocator::new(
            WorkspaceMountId::from_digest(self.mount),
            path,
            language,
            declaration,
            role,
            self.anchor.decode()?,
        ))
    }
}

#[cfg(test)]
mod auxiliary_source_identity_tests {
    use super::*;
    use crate::value_flow::model::ValueFlowAuxiliarySourceRole;
    use brokk_bifrost_analysis::analyzer::semantic::LengthDelimitedDigest;

    fn site() -> SemanticLocator {
        let anchor = SourceAnchor::new(
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap(),
            0,
        );
        SemanticLocator::new(
            WorkspaceMountId::from_digest(StableDigest::from_array([1; 32])),
            WorkspaceRelativePath::new("file.rs").unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_analysis::analyzer::Language::Rust),
            DeclarationLocator::new(vec![
                DeclarationSegment::named(DeclarationSegmentKind::File, "file.rs", anchor, 0)
                    .unwrap(),
            ])
            .unwrap(),
            SemanticRole::SourceMapping,
            anchor,
        )
    }

    #[test]
    fn auxiliary_roles_preserve_normal_identity_and_round_trip_without_collisions() {
        use std::hash::{Hash, Hasher};
        #[derive(Default)]
        struct Bytes(Vec<u8>);
        impl Hasher for Bytes {
            fn finish(&self) -> u64 {
                0
            }
            fn write(&mut self, value: &[u8]) {
                self.0.extend_from_slice(value);
            }
        }
        let site = site();
        let normal =
            ValueFlowEventKey::from_stable_site(site.clone(), 7, ValueFlowEventKind::Source);
        let mut legacy = Bytes::default();
        site.hash(&mut legacy);
        7u32.hash(&mut legacy);
        ValueFlowEventKind::Source.hash(&mut legacy);
        let mut actual = Bytes::default();
        normal.hash(&mut actual);
        assert_eq!(legacy.0, actual.0);
        let mut legacy = LengthDelimitedDigest::new(b"test");
        legacy.push(b"value_flow_event");
        site.push_stable_identity(&mut legacy);
        legacy.push(&7u32.to_le_bytes());
        legacy.push(b"source");
        let mut actual = LengthDelimitedDigest::new(b"test");
        normal.push_stable_identity(&mut actual);
        assert_eq!(legacy.finish(), actual.finish());
        let owner = SemanticLocator::new(
            site.mount(),
            site.path().clone(),
            site.language(),
            site.declaration().clone(),
            SemanticRole::Procedure,
            site.anchor(),
        );
        let mut legacy = LengthDelimitedDigest::new(b"test-local");
        legacy.push(b"value_flow_event");
        if site.belongs_to_procedure(&owner) {
            site.push_procedure_local_identity(&mut legacy, &owner);
        } else {
            legacy.push(b"cross-procedure-event");
            site.push_enclosing_declaration_local_identity(&mut legacy);
        }
        legacy.push(&7u32.to_le_bytes());
        legacy.push(b"source");
        let mut actual = LengthDelimitedDigest::new(b"test-local");
        normal.push_procedure_local_identity(&mut actual, &owner);
        assert_eq!(legacy.finish(), actual.finish());
        #[derive(Serialize)]
        struct Legacy<'a> {
            site: &'a OutputLocatorRow,
            ordinal: u32,
            kind: &'static str,
        }
        let row = OutputEventRow::encode(&normal);
        assert_eq!(
            serde_json::to_vec(&row).unwrap(),
            serde_json::to_vec(&Legacy {
                site: &row.site,
                ordinal: 7,
                kind: "source"
            })
            .unwrap()
        );
        assert!(row.matches(&normal));
        assert_eq!(row.decode_key().unwrap(), normal);
        let mut keys = std::collections::BTreeSet::from([normal.clone()]);
        for role in [
            ValueFlowAuxiliarySourceRole::StoreRead,
            ValueFlowAuxiliarySourceRole::SanitizerInput,
            ValueFlowAuxiliarySourceRole::SanitizerOutput,
        ] {
            let key = ValueFlowEventKey::auxiliary_source(site.clone(), 7, role);
            assert_eq!(key.kind(), ValueFlowEventKind::Source);
            keys.insert(key.clone());
            let mut row = OutputEventRow::encode(&key);
            row.validate().unwrap();
            assert_eq!(row.decode_key().unwrap(), key);
            assert!(row.matches(&key));
            assert!(!row.matches(&normal));
            let encoded = serde_json::to_vec(&row).unwrap();
            let decoded: OutputEventRow = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(decoded.decode_key().unwrap(), key);
            let mut invalid = row.clone();
            invalid.kind = "sink".to_owned();
            assert!(matches!(
                invalid.validate(),
                Err(OutputProductError::Corrupt)
            ));
            assert!(matches!(
                invalid.decode_key(),
                Err(OutputProductError::Corrupt)
            ));
            let mut invalid = row.clone();
            invalid.auxiliary_source_role = Some("unknown".to_owned());
            assert!(matches!(
                invalid.validate(),
                Err(OutputProductError::Corrupt)
            ));
            assert!(matches!(
                invalid.decode_key(),
                Err(OutputProductError::Corrupt)
            ));
            row.remount_workspace(
                StableDigest::from_array([1; 32]),
                StableDigest::from_array([2; 32]),
            )
            .unwrap();
            let remounted = row.decode_key().unwrap();
            assert_eq!(remounted.auxiliary_source_role(), Some(role));
            assert_eq!(remounted.ordinal(), key.ordinal());
            assert_eq!(
                remounted.site().mount().digest(),
                StableDigest::from_array([2; 32])
            );
        }
        assert_eq!(keys.len(), 4);
    }
}
