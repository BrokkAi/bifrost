//! The status of one semantic-model activation, and the one reducer that
//! derives it (#13182).
//!
//! Hosts that answer questions over a workspace (the policy explanation tools,
//! the MCP session, `get_active_workspace`) must say whether the semantic models
//! the workspace selected were active when the answer was computed. A missing
//! snapshot alone proves nothing: it is legitimate only when activation ran and
//! selected nothing. [`SemanticModelActivationRead::reduce`] is the only place
//! that decides which inputs mean "no models" and which mean "models are not
//! usable", so an unusable activation can never be presented as an absent one.

use std::sync::Arc;

use serde::Serialize;

use crate::analyzer::IAnalyzer;
use crate::analyzer::packs_document::{WorkspaceActivationError, WorkspacePacksLoadError};
use crate::analyzer::semantic_model::SemanticModelActivationStatus;
use crate::analyzer::semantic_model::SemanticModelOverlayBudgetExceeded;
use crate::analyzer::semantic_model::dependency::PendingDependencyPackAcquisition;
use crate::analyzer::semantic_model::runtime::{
    ActiveSemanticModelSnapshot, SemanticModelOverlayRead, SemanticModelRuntimeOutcome,
};
use crate::analyzer::workspace::DependencyPackEcosystemOutcome;

/// Runtime state of the semantic-model declaration overlay, separate from warm-up completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SemanticModelOverlayStatus {
    Ready,
    NoModels,
    Pending {
        stage: SemanticModelWarmStage,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pending_acquisitions: Vec<PendingSemanticPackAcquisition>,
        /// The host's shipped-pack acquisition the warm still waits for.
        #[serde(skip_serializing_if = "Option::is_none")]
        shipped_pack_acquisition: Option<String>,
    },
    Partial {
        reasons: Vec<String>,
    },
    Unavailable {
        reason: String,
        #[serde(flatten, skip_serializing_if = "Option::is_none")]
        budget: Option<SemanticModelOverlayBudgetExceeded>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SemanticModelWarmStage {
    ActivatingInstalledPacks,
    ActivatingConfiguredPacks,
    AcquisitionPending,
    /// The analyzer selected semantic models and has not published them. A
    /// reader that only sees the analyzer cannot tell which warm stage is
    /// running.
    SelectedNotPublished,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct PendingSemanticPackAcquisition {
    pub ecosystem: String,
    pub dependency_id: String,
}

impl SemanticModelOverlayStatus {
    /// Whether the answer computed under this status used every model the
    /// workspace selected. Only `Ready` and `NoModels` are complete.
    pub const fn is_model_complete(&self) -> bool {
        matches!(self, Self::Ready | Self::NoModels)
    }

    /// An actionable sentence for a status that is not model-complete, naming
    /// every pending acquisition and every reported reason. `None` when the
    /// status is complete.
    pub fn cause(&self) -> Option<String> {
        match self {
            Self::Ready | Self::NoModels => None,
            Self::Pending {
                stage,
                pending_acquisitions,
                shipped_pack_acquisition,
            } => {
                let mut text = match stage {
                    SemanticModelWarmStage::AcquisitionPending => {
                        let waiting = pending_acquisitions
                            .iter()
                            .map(|pending| {
                                format!("{}:{}", pending.ecosystem, pending.dependency_id)
                            })
                            .collect::<Vec<_>>();
                        format!(
                            "Waiting to acquire {}; wait for acquisition to finish and retry.",
                            if waiting.is_empty() {
                                "semantic packs".to_owned()
                            } else {
                                waiting.join(", ")
                            }
                        )
                    }
                    SemanticModelWarmStage::ActivatingInstalledPacks
                    | SemanticModelWarmStage::ActivatingConfiguredPacks => format!(
                        "Semantic-model activation is still running ({}); wait for activation \
                         to finish and retry. MCP clients can check \
                         get_active_workspace.semantic_packs_ready.",
                        match stage {
                            SemanticModelWarmStage::ActivatingInstalledPacks => {
                                "activating_installed_packs"
                            }
                            _ => "activating_configured_packs",
                        }
                    ),
                    SemanticModelWarmStage::SelectedNotPublished => {
                        "Semantic models are selected for this workspace but not published; wait \
                         for activation to finish and retry."
                            .to_owned()
                    }
                };
                if let Some(shipped) = shipped_pack_acquisition {
                    text.push_str(&format!(" Shipped pack acquisition pending: {shipped}."));
                }
                Some(text)
            }
            Self::Partial { reasons } => Some(format!(
                "Activation is incomplete; resolve the listed activation errors and retry: {}.",
                reasons.join("; ")
            )),
            Self::Unavailable { reason, budget } => Some(match budget {
                Some(budget) => format!(
                    "Activation exceeded the semantic-model budget ({budget:?}); reduce the \
                     selected models or increase that configured budget, then retry. {reason}"
                ),
                None => reason.clone(),
            }),
        }
    }
}

/// A graph's deliberate model input, distinct from activation status.
/// Model-free computation never manufactures an activation result.
#[derive(Debug, Clone)]
pub enum SemanticModelInput {
    Activation(SemanticModelActivationRead),
    ModelFree,
}

impl SemanticModelInput {
    pub fn capture(analyzer: &dyn IAnalyzer) -> Self {
        let input = Self::capture_for_scope(analyzer);
        if crate::analyzer::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
            analyzer.record_read(crate::analyzer::ReadKey::Models(
                analyzer.model_snapshot_digest(input.snapshot().map(Arc::as_ref)),
            ));
        }
        input
    }

    pub(crate) fn capture_for_scope(analyzer: &dyn IAnalyzer) -> Self {
        analyzer
            .active_query_semantic_model_input()
            .unwrap_or_else(|| {
                Self::Activation(SemanticModelActivationRead::capture_owner(analyzer))
            })
    }

    pub const fn activation_read(&self) -> Option<&SemanticModelActivationRead> {
        match self {
            Self::Activation(read) => Some(read),
            Self::ModelFree => None,
        }
    }

    pub fn snapshot(&self) -> Option<&Arc<ActiveSemanticModelSnapshot>> {
        self.activation_read()
            .and_then(SemanticModelActivationRead::snapshot)
    }

    pub fn active_models(&self) -> Option<&super::ResolvedActiveSemanticModels> {
        self.activation_read()
            .and_then(SemanticModelActivationRead::active_models)
    }

    pub fn overlay_read(&self) -> SemanticModelOverlayRead {
        match self {
            Self::Activation(read) => read.overlay_read(),
            Self::ModelFree => SemanticModelOverlayRead::NotSelected,
        }
    }

    pub fn same_input(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Activation(left), Self::Activation(right)) => left.same_activation(right),
            (Self::ModelFree, Self::ModelFree) => true,
            _ => false,
        }
    }
}

/// Why activation failed before any runtime outcome existed.
#[derive(Debug, Clone, Copy)]
pub enum SemanticModelSetupFailure<'a> {
    /// `.bifrost/packs.json` could not be read or validated.
    PacksDocument(&'a WorkspacePacksLoadError),
    /// The catalog, a shipped bundle or a reviewed workspace model refused to
    /// contribute.
    Activation(&'a WorkspaceActivationError),
}

/// Everything [`SemanticModelActivationRead::reduce`] accepts. Hosts adapt
/// their private session types into these neutral inputs.
pub enum SemanticModelActivationInput<'a> {
    /// An activation transaction finished. `ecosystems` is its per-ecosystem
    /// discovery record and `runtime` its published runtime outcome. A `None`
    /// runtime means "nothing to publish" only when discovery and preparation
    /// finished without cancellation.
    Runtime {
        ecosystems: &'a [DependencyPackEcosystemOutcome],
        runtime: Option<&'a SemanticModelRuntimeOutcome>,
    },
    /// Activation failed before a runtime outcome existed.
    SetupFailed(SemanticModelSetupFailure<'a>),
    /// A warm that has not settled. Never NoModels.
    Pending {
        analyzer: &'a dyn IAnalyzer,
        stage: SemanticModelWarmStage,
        pending_acquisitions: &'a [PendingDependencyPackAcquisition],
        shipped_pack_acquisition: Option<&'a str>,
    },
    /// A warm that stopped with a failure, for example a panic in its
    /// worker. `cause` is the host's description of that failure.
    WarmFailed {
        analyzer: &'a dyn IAnalyzer,
        cause: &'a str,
    },
}

/// One captured snapshot paired with the status that describes it. Fields are
/// private and [`Self::reduce`] is the only constructor, so a snapshot never
/// travels without its status and a bare absent snapshot never becomes
/// `NoModels`.
#[derive(Debug, Clone)]
pub struct SemanticModelActivationRead {
    data: Arc<SemanticModelActivationData>,
    origin: ActivationReadOrigin,
    // A captured old read keeps its required metadata charge until its last
    // request releases it, even after the publication owner advances.
    charge: Option<Arc<brokk_bifrost_core::retention_budget::AllocationCharge>>,
}

#[derive(Debug, Clone)]
enum ActivationReadOrigin {
    Decision(Arc<()>),
    Unpublished {
        budget_owner_id: u64,
        region_namespace: u64,
        revision: u64,
    },
}

#[derive(Debug, Clone)]
struct SemanticModelActivationData {
    publication: SemanticModelActivationPublication,
    status: SemanticModelOverlayStatus,
    source: SemanticModelActivationReadSource,
}

#[derive(Debug, Clone)]
enum SemanticModelActivationPublication {
    Ready(Arc<ActiveSemanticModelSnapshot>),
    Other(Option<Arc<ActiveSemanticModelSnapshot>>),
}

// Ready is constructed only by `ready(Arc<Snapshot>)`. The other constructor
// cannot accept it, and updating a served snapshot cannot erase a Ready value.
enum NonReadyActivationStatus {
    NoModels,
    Pending {
        stage: SemanticModelWarmStage,
        pending_acquisitions: Vec<PendingSemanticPackAcquisition>,
        shipped_pack_acquisition: Option<String>,
    },
    Partial {
        reasons: Vec<String>,
    },
    Unavailable {
        reason: String,
        budget: Option<SemanticModelOverlayBudgetExceeded>,
    },
}

impl From<NonReadyActivationStatus> for SemanticModelOverlayStatus {
    fn from(status: NonReadyActivationStatus) -> Self {
        match status {
            NonReadyActivationStatus::NoModels => Self::NoModels,
            NonReadyActivationStatus::Pending {
                stage,
                pending_acquisitions,
                shipped_pack_acquisition,
            } => Self::Pending {
                stage,
                pending_acquisitions,
                shipped_pack_acquisition,
            },
            NonReadyActivationStatus::Partial { reasons } => Self::Partial { reasons },
            NonReadyActivationStatus::Unavailable { reason, budget } => {
                Self::Unavailable { reason, budget }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticModelActivationReadSource {
    NotSelected,
    Activation,
}

impl SemanticModelActivationRead {
    /// Explicit test fixture state; production reads only come from the owner.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(
        snapshot: Option<Arc<ActiveSemanticModelSnapshot>>,
        status: SemanticModelOverlayStatus,
    ) -> Self {
        match status {
            SemanticModelOverlayStatus::Ready => {
                Self::ready(snapshot.expect("a Ready test fixture supplies its snapshot"))
            }
            SemanticModelOverlayStatus::NoModels => {
                Self::new(snapshot, NonReadyActivationStatus::NoModels)
            }
            SemanticModelOverlayStatus::Pending {
                stage,
                pending_acquisitions,
                shipped_pack_acquisition,
            } => Self::new(
                snapshot,
                NonReadyActivationStatus::Pending {
                    stage,
                    pending_acquisitions,
                    shipped_pack_acquisition,
                },
            ),
            SemanticModelOverlayStatus::Partial { reasons } => {
                Self::new(snapshot, NonReadyActivationStatus::Partial { reasons })
            }
            SemanticModelOverlayStatus::Unavailable { reason, budget } => Self::new(
                snapshot,
                NonReadyActivationStatus::Unavailable { reason, budget },
            ),
        }
    }

    fn capture_owner(analyzer: &dyn IAnalyzer) -> Self {
        analyzer.snapshot_caches().map_or_else(
            || Self::pending(None),
            |caches| caches.semantic_models().capture_activation_read(),
        )
    }

    pub(crate) fn pending(snapshot: Option<Arc<ActiveSemanticModelSnapshot>>) -> Self {
        Self::new(
            snapshot,
            NonReadyActivationStatus::Pending {
                stage: SemanticModelWarmStage::SelectedNotPublished,
                pending_acquisitions: Vec::new(),
                shipped_pack_acquisition: None,
            },
        )
    }
    pub(crate) fn pending_in_owner(
        snapshot: Option<Arc<ActiveSemanticModelSnapshot>>,
        budget_owner_id: u64,
        region_namespace: u64,
        revision: u64,
    ) -> Self {
        Self::new_with_origin(
            snapshot,
            NonReadyActivationStatus::Pending {
                stage: SemanticModelWarmStage::SelectedNotPublished,
                pending_acquisitions: Vec::new(),
                shipped_pack_acquisition: None,
            },
            ActivationReadOrigin::Unpublished {
                budget_owner_id,
                region_namespace,
                revision,
            },
        )
    }
    pub(crate) fn not_selected() -> Self {
        Self {
            data: Arc::new(SemanticModelActivationData {
                publication: SemanticModelActivationPublication::Other(None),
                status: SemanticModelOverlayStatus::NoModels,
                source: SemanticModelActivationReadSource::NotSelected,
            }),
            origin: ActivationReadOrigin::Decision(Arc::new(())),
            charge: None,
        }
    }

    /// Identity of one producer decision or unpublished owner revision.
    /// Clones and captures of the same unpublished owner revision retain it.
    pub fn same_activation(&self, other: &Self) -> bool {
        match (&self.origin, &other.origin) {
            (ActivationReadOrigin::Decision(left), ActivationReadOrigin::Decision(right)) => {
                Arc::ptr_eq(left, right)
            }
            (
                ActivationReadOrigin::Unpublished {
                    budget_owner_id: left_owner,
                    region_namespace: left_region,
                    revision: left_revision,
                },
                ActivationReadOrigin::Unpublished {
                    budget_owner_id: right_owner,
                    region_namespace: right_region,
                    revision: right_revision,
                },
            ) => {
                (left_owner, left_region, left_revision)
                    == (right_owner, right_region, right_revision)
            }
            _ => false,
        }
    }

    pub fn active_models(&self) -> Option<&super::ResolvedActiveSemanticModels> {
        self.snapshot()
            .map(|snapshot| snapshot.active_models().as_ref())
    }

    pub fn source(&self) -> SemanticModelActivationReadSource {
        self.data.source
    }
    pub(crate) fn retained_status_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        let strings = |values: &Vec<String>| {
            allocation_size(values.capacity() * std::mem::size_of::<String>())
                + values
                    .iter()
                    .map(|value| allocation_size(value.capacity()))
                    .sum::<usize>()
        };
        std::mem::size_of::<Self>()
            + allocation_size(2 * std::mem::size_of::<usize>())
            + allocation_size(
                std::mem::size_of::<SemanticModelActivationData>()
                    + 2 * std::mem::size_of::<usize>(),
            )
            + allocation_size(
                std::mem::size_of::<brokk_bifrost_core::retention_budget::AllocationCharge>()
                    + 2 * std::mem::size_of::<usize>(),
            )
            + match &self.data.status {
                SemanticModelOverlayStatus::Ready | SemanticModelOverlayStatus::NoModels => 0,
                SemanticModelOverlayStatus::Unavailable { reason, .. } => {
                    allocation_size(reason.capacity())
                }
                SemanticModelOverlayStatus::Partial { reasons } => strings(reasons),
                SemanticModelOverlayStatus::Pending {
                    pending_acquisitions,
                    shipped_pack_acquisition,
                    ..
                } => {
                    allocation_size(
                        pending_acquisitions.capacity()
                            * std::mem::size_of::<PendingSemanticPackAcquisition>(),
                    ) + pending_acquisitions
                        .iter()
                        .map(|entry| {
                            allocation_size(entry.ecosystem.capacity())
                                + allocation_size(entry.dependency_id.capacity())
                        })
                        .sum::<usize>()
                        + shipped_pack_acquisition
                            .as_ref()
                            .map_or(0, |value| allocation_size(value.capacity()))
                }
            }
    }

    pub(crate) fn with_retention_charge(
        mut self,
        charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    ) -> Self {
        self.charge = Some(Arc::new(charge));
        self
    }

    pub(crate) fn with_served_snapshot(
        mut self,
        snapshot: Option<Arc<ActiveSemanticModelSnapshot>>,
    ) -> Self {
        // A failed transaction can keep an earlier publication. Its typed
        // failure remains authoritative while the read names what is served.
        if let SemanticModelActivationPublication::Other(served) =
            &mut Arc::make_mut(&mut self.data).publication
        {
            *served = snapshot;
        }
        self
    }

    /// Attach the snapshot completed at the irreversible provider commit.
    pub(crate) fn with_committed_snapshot(
        mut self,
        snapshot: Arc<ActiveSemanticModelSnapshot>,
    ) -> Self {
        match &mut Arc::make_mut(&mut self.data).publication {
            SemanticModelActivationPublication::Ready(current) => *current = snapshot,
            SemanticModelActivationPublication::Other(served) => *served = Some(snapshot),
        }
        self
    }

    fn ready(snapshot: Arc<ActiveSemanticModelSnapshot>) -> Self {
        Self {
            data: Arc::new(SemanticModelActivationData {
                publication: SemanticModelActivationPublication::Ready(snapshot),
                status: SemanticModelOverlayStatus::Ready,
                source: SemanticModelActivationReadSource::Activation,
            }),
            origin: ActivationReadOrigin::Decision(Arc::new(())),
            charge: None,
        }
    }

    fn new(
        snapshot: Option<Arc<ActiveSemanticModelSnapshot>>,
        status: NonReadyActivationStatus,
    ) -> Self {
        Self::new_with_origin(
            snapshot,
            status,
            ActivationReadOrigin::Decision(Arc::new(())),
        )
    }

    fn new_with_origin(
        snapshot: Option<Arc<ActiveSemanticModelSnapshot>>,
        status: NonReadyActivationStatus,
        origin: ActivationReadOrigin,
    ) -> Self {
        Self {
            data: Arc::new(SemanticModelActivationData {
                publication: SemanticModelActivationPublication::Other(snapshot),
                status: status.into(),
                source: SemanticModelActivationReadSource::Activation,
            }),
            origin,
            charge: None,
        }
    }

    fn status_only(status: NonReadyActivationStatus) -> Self {
        Self::new(None, status)
    }

    pub(crate) fn unavailable(reason: String) -> Self {
        Self::status_only(NonReadyActivationStatus::Unavailable {
            reason,
            budget: None,
        })
    }

    pub fn snapshot(&self) -> Option<&Arc<ActiveSemanticModelSnapshot>> {
        match &self.data.publication {
            SemanticModelActivationPublication::Ready(snapshot) => Some(snapshot),
            SemanticModelActivationPublication::Other(snapshot) => snapshot.as_ref(),
        }
    }

    pub fn status(&self) -> &SemanticModelOverlayStatus {
        &self.data.status
    }

    pub(crate) fn has_same_status_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.data, &other.data) || self.status() == other.status()
    }

    pub fn is_model_complete(&self) -> bool {
        self.data.status.is_model_complete()
    }

    /// Typed terminal read gap when activation settled in an unavailable state.
    pub fn activation_failure_gap(&self) -> Option<crate::analyzer::QueryReadIncomplete> {
        match self.status() {
            SemanticModelOverlayStatus::Unavailable { .. } => Some(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    crate::analyzer::SemanticEvidenceUnavailableCause::PackActivationFailed(
                        self.status().cause().unwrap_or_default().into_boxed_str(),
                    ),
                ),
            ),
            _ => None,
        }
    }

    /// The one mapping from a captured activation read to its query overlay read.
    /// Only genuinely in-progress states map to `Pending`; terminal failures carry
    /// their typed refusal, and only `NoModels` proves legitimate absence.
    pub fn overlay_read(&self) -> SemanticModelOverlayRead {
        match self
            .snapshot()
            .and_then(|snapshot| snapshot.semantic_model_overlay())
        {
            Some(overlay) => SemanticModelOverlayRead::Published(Arc::clone(overlay)),
            None => self.overlay_read_without_published_overlay(),
        }
    }

    pub(crate) fn overlay_read_without_published_overlay(&self) -> SemanticModelOverlayRead {
        match self.status() {
            SemanticModelOverlayStatus::NoModels => SemanticModelOverlayRead::NotSelected,
            SemanticModelOverlayStatus::Pending { .. } => SemanticModelOverlayRead::Pending(
                crate::analyzer::QueryReadIncomplete::SemanticModelsPending,
            ),
            SemanticModelOverlayStatus::Unavailable { .. } => {
                SemanticModelOverlayRead::Unavailable(
                    self.activation_failure_gap()
                        .expect("unavailable activation status produces a typed failure gap"),
                )
            }
            SemanticModelOverlayStatus::Partial { .. } => SemanticModelOverlayRead::Unavailable(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    self.status().cause().unwrap_or_default().into(),
                ),
            ),
            SemanticModelOverlayStatus::Ready => SemanticModelOverlayRead::Unavailable(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "semantic-model declaration overlay was not published".into(),
                ),
            ),
        }
    }

    pub fn into_parts(
        self,
    ) -> (
        Option<Arc<ActiveSemanticModelSnapshot>>,
        SemanticModelOverlayStatus,
    ) {
        match Arc::try_unwrap(self.data) {
            Ok(data) => (
                match data.publication {
                    SemanticModelActivationPublication::Ready(snapshot) => Some(snapshot),
                    SemanticModelActivationPublication::Other(snapshot) => snapshot,
                },
                data.status,
            ),
            Err(data) => (
                match &data.publication {
                    SemanticModelActivationPublication::Ready(snapshot) => {
                        Some(Arc::clone(snapshot))
                    }
                    SemanticModelActivationPublication::Other(snapshot) => snapshot.clone(),
                },
                data.status.clone(),
            ),
        }
    }

    /// The one mapping from activation evidence to status.
    pub fn reduce(input: SemanticModelActivationInput<'_>) -> Self {
        match input {
            SemanticModelActivationInput::Runtime {
                ecosystems,
                runtime,
            } => reduce_runtime(ecosystems, runtime),
            SemanticModelActivationInput::SetupFailed(failure) => {
                Self::unavailable(setup_failure_reason(failure))
            }
            SemanticModelActivationInput::Pending {
                analyzer,
                stage,
                pending_acquisitions,
                shipped_pack_acquisition,
            } => {
                // An earlier stage may already have published usable models;
                // the answer uses them, and the status still states the wait.
                let status = NonReadyActivationStatus::Pending {
                    stage,
                    pending_acquisitions: pending_acquisitions
                        .iter()
                        .map(|pending| PendingSemanticPackAcquisition {
                            ecosystem: pending.ecosystem.label().to_owned(),
                            dependency_id: pending.dependency_id.clone(),
                        })
                        .collect(),
                    shipped_pack_acquisition: shipped_pack_acquisition.map(str::to_owned),
                };
                Self::new(analyzer.active_semantic_model_snapshot(), status)
            }
            SemanticModelActivationInput::WarmFailed { analyzer, cause } => {
                // Earlier stages may have published models; the answer uses
                // them, and the status states the failure.
                let status = NonReadyActivationStatus::Unavailable {
                    reason: cause.to_owned(),
                    budget: None,
                };
                Self::new(analyzer.active_semantic_model_snapshot(), status)
            }
        }
    }
}

/// The reasons of the explanations that kept an activation from finishing.
pub fn failed_reasons(
    report: &crate::analyzer::semantic_model::SemanticModelActivationReport,
) -> Vec<&str> {
    report
        .explanations
        .iter()
        .filter(|explanation| {
            matches!(
                explanation.status,
                SemanticModelActivationStatus::Unavailable
                    | SemanticModelActivationStatus::Conflict
                    | SemanticModelActivationStatus::ApproximateDistributedBlocked
            )
        })
        .map(|explanation| explanation.reason.as_str())
        .collect()
}

fn reduce_runtime(
    ecosystems: &[DependencyPackEcosystemOutcome],
    runtime: Option<&SemanticModelRuntimeOutcome>,
) -> SemanticModelActivationRead {
    use NonReadyActivationStatus as Status;
    match runtime {
        Some(SemanticModelRuntimeOutcome::Ready {
            active, snapshot, ..
        }) => {
            if active.shards().is_empty() {
                SemanticModelActivationRead::new(Some(Arc::clone(snapshot)), Status::NoModels)
            } else {
                SemanticModelActivationRead::ready(Arc::clone(snapshot))
            }
        }
        Some(SemanticModelRuntimeOutcome::Incomplete {
            usable: Some(_),
            report,
        }) => {
            let mut reasons = failed_reasons(report)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if reasons.is_empty() {
                // The report's explanation list is bounded and may have
                // dropped the entry; the status must still name a cause.
                reasons.push(
                    "semantic-model activation did not activate every selected pack".to_owned(),
                );
            }
            SemanticModelActivationRead::status_only(Status::Partial { reasons })
        }
        Some(SemanticModelRuntimeOutcome::Unavailable(report))
        | Some(SemanticModelRuntimeOutcome::Cancelled(report))
        | Some(SemanticModelRuntimeOutcome::Incomplete {
            usable: None,
            report,
        }) => {
            let reasons = failed_reasons(report);
            let reason = if reasons.is_empty() {
                if matches!(runtime, Some(SemanticModelRuntimeOutcome::Cancelled(_))) {
                    "Semantic-model activation was cancelled; retry activation before relying on \
                     model-dependent answers."
                        .to_owned()
                } else {
                    "semantic-model activation did not publish a complete overlay".to_owned()
                }
            } else {
                reasons.join("; ")
            };
            SemanticModelActivationRead::new(
                None,
                Status::Unavailable {
                    reason,
                    budget: report.overlay_budget_exceeded,
                },
            )
        }
        None => {
            // No runtime outcome means nothing was published. That is "no
            // models" only when discovery finished: an incomplete or cancelled
            // discovery also yields an empty dependency set.
            let gaps = ecosystem_gaps(ecosystems);
            if gaps.is_empty() {
                SemanticModelActivationRead::status_only(Status::NoModels)
            } else {
                SemanticModelActivationRead::unavailable(format!(
                    "Dependency discovery or preparation did not finish, so this activation \
                     published nothing and any earlier publication was kept ({}); fix the \
                     reported activation problem, refresh activation and retry.",
                    gaps.join("; ")
                ))
            }
        }
    }
}

fn ecosystem_gaps(ecosystems: &[DependencyPackEcosystemOutcome]) -> Vec<String> {
    let mut gaps = ecosystems
        .iter()
        .filter(|outcome| {
            let discovery = &outcome.discovery;
            !discovery.complete || discovery.cancelled || discovery.incomplete_reason.is_some()
        })
        .map(|outcome| {
            let discovery = &outcome.discovery;
            let mut detail = match discovery.incomplete_reason {
                Some(reason) => format!("incomplete: {reason:?}"),
                None => "incomplete".to_owned(),
            };
            if discovery.cancelled {
                detail.push_str(", cancelled");
            }
            // The discovery diagnostics carry the actionable part, for
            // example the missing JDK home and how to set it.
            for diagnostic in &discovery.diagnostics {
                detail.push_str(&format!("; {}: {}", diagnostic.code, diagnostic.message));
            }
            format!("{} discovery {detail}", outcome.ecosystem.label())
        })
        .collect::<Vec<_>>();
    for outcome in ecosystems {
        if let Some(preparation) = &outcome.preparation
            && (!preparation.complete || preparation.cancelled)
        {
            let mut detail = format!(
                "{} preparation incomplete; cancelled: {}; failures: {:?}",
                outcome.ecosystem.label(),
                preparation.cancelled,
                preparation.failures
            );
            for diagnostic in &preparation.diagnostics {
                detail.push_str(&format!("; {}: {}", diagnostic.code, diagnostic.message));
            }
            gaps.push(detail);
        }
    }
    gaps
}

fn setup_failure_reason(failure: SemanticModelSetupFailure<'_>) -> String {
    match failure {
        SemanticModelSetupFailure::PacksDocument(error) => format!(
            "Cannot read .bifrost/packs.json: {error}. Fix or remove the failing packs \
             configuration, then refresh or restart and retry."
        ),
        SemanticModelSetupFailure::Activation(WorkspaceActivationError::Catalog(error)) => format!(
            "Cannot open the semantic-pack catalog: {error}. Fix the catalog path or its \
             permissions (.bifrost/packs.json can select one), then refresh and retry."
        ),
        SemanticModelSetupFailure::Activation(WorkspaceActivationError::ShippedModels(error)) => {
            format!(
                "Cannot load the configured semantic bundle: {error}. Repair or install the \
                 bundle, or remove the bundle configuration, then refresh and retry."
            )
        }
        SemanticModelSetupFailure::Activation(WorkspaceActivationError::WorkspaceModels(error)) => {
            format!(
                "Cannot activate the reviewed workspace semantic models: {error}. Fix or remove \
                 the failing model under .bifrost/semantic-models/, then refresh and retry."
            )
        }
        SemanticModelSetupFailure::Activation(
            error @ (WorkspaceActivationError::Reentry { .. }
            | WorkspaceActivationError::CurrentnessUnknown(_)),
        ) => {
            format!(
                "Semantic-pack activation was refused: {error}. This is an engine defect; \
                 retry the request and report it if it repeats."
            )
        }
    }
}
