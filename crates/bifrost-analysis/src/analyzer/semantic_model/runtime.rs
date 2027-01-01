use crate::CancellationToken;
use brokk_bifrost_resolution_api::model_catalog::CatalogRowReaderStoreExt;

use crate::analyzer::semantic_model::catalog::ActivationPublicationReceipt;
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, BudgetRegion, RetentionBudget, SharedAllocation,
};

use crate::analyzer::IAnalyzer;
use crate::analyzer::Language;
use crate::analyzer::semantic_model::PayloadKind;
use crate::analyzer::semantic_model::SemanticModelOverlay;
use crate::analyzer::semantic_model::SemanticModelOverlayBuildError;
use crate::analyzer::semantic_model::SemanticPackCatalog;
use crate::analyzer::semantic_model::SemanticPackSelectorQuery;
use crate::analyzer::semantic_model::{
    ApproximateSemanticModelExpectation, ApproximationReason, ApproximationReasons,
};
use crate::analyzer::semantic_model::{CatalogCoordinate, CatalogMiss, CatalogPackSourceKind};
pub use crate::analyzer::store::active_models::{
    ActivatedProcedureSummary, ActivatedSemanticModelRecord, ActiveSemanticModelShard,
    EffectiveProcedureClaims, MatcherIndexes, ProcedureSummaryMatch, ResolvedActiveSemanticModels,
    ReviewedObligationTarget, SemanticModelActivationExplanation, SemanticModelActivationReport,
    SemanticModelMatch, absorb_procedure_posting, activated_procedure_summary_flow_claims_agree,
    build_normal_continuation_absence_candidates, empty_procedure_match, indexed_procedure_summary,
    insert_rule_trigger, procedure_match_proves_normal_continuation_absent,
    procedure_summary_actual_to_formal, python_artifact_applies_to_target,
    python_shard_requires_distribution_artifact, resolve_applicable_procedure_postings,
    resolve_applicable_procedure_postings_where,
    resolve_applicable_procedure_postings_where_for_counts, resolve_exact_procedure_postings,
    resolve_posting, resolve_procedure_postings, resolve_procedure_postings_where,
};
use crate::analyzer::store::active_models::{ActivationExclusions, PublicationDiagnostics};
use crate::analyzer::store::{
    AnalyzerStore, SemanticPackActivationSourceKind, SemanticPackActiveReference,
};
use crate::hash::{HashMap, HashSet, map_with_capacity};
use brokk_bifrost_core::util::elapsed_ns;

pub use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::*;

use semver::Version;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Select the activated summary for one canonical identity and project its
/// declarations.
///
/// The disposition is the runtime's own: `Conflict` means several activated
/// packs disagree, which fails closed rather than picking one. A Ruby legacy
/// dot summary needs the workspace's declared member domains to choose its
/// domain; evidence that is incomplete or cancelled leaves the evidence-free
/// match, which is open.
pub fn procedure_summaries_with_workspace_domain(
    analyzer: &dyn IAnalyzer,
    models: &ResolvedActiveSemanticModels,
    cancellation: Option<&CancellationToken>,
    key: ProcedureSummaryMemberKey<'_>,
) -> ProcedureSummaryMatch {
    let matched = models.procedure_summaries_for_member(key);
    // Without evidence, a summary whose domain needs it is rejected as
    // unknown. That makes the match `Open`, or `Conflict` when an explicit
    // spelling is also present. An `Empty` or `Unique` match consulted no
    // evidence, so the workspace query cannot change it.
    if key.language != "ruby"
        || key.ruby_is_static.is_none()
        || matches!(
            matched.disposition,
            SemanticModelMatchDisposition::Empty | SemanticModelMatchDisposition::Unique
        )
    {
        return matched;
    }
    let domain = crate::analyzer::languages::language_support(Language::Ruby).and_then(|support| {
        support.workspace_member_domains(analyzer, key.owner, key.member, cancellation)
    });
    match domain {
        Some(domains) => {
            models.procedure_summaries_for_member(key.with_ruby_workspace_domains(domains))
        }
        None => matched,
    }
}

/// #10189 lifts this hold after Match and Assertion have per-lookup OPEN.
/// Installed includes a user-supplied local bundle; it is visibly refused
/// under the interim rule rather than treated as an unmarked exact model.
const APPROXIMATE_DISTRIBUTED_SHARDS_ALLOWED: bool = false;

fn is_distributed_pack_source(kind: CatalogPackSourceKind) -> bool {
    matches!(
        kind,
        CatalogPackSourceKind::Installed
            | CatalogPackSourceKind::PreShipped
            | CatalogPackSourceKind::Embedded
    )
}

/// Effective query overlay, after applying the query's frozen override.
#[derive(Debug, Clone)]
pub enum SemanticModelOverlayRead {
    Published(Arc<SemanticModelOverlay>),
    Pending(crate::analyzer::QueryReadIncomplete),
    Unavailable(crate::analyzer::QueryReadIncomplete),
    NotSelected,
}

impl SemanticModelOverlayRead {
    /// Read model facts while preserving missing-publication evidence in all
    /// carried query contexts. Only NotSelected proves legitimate absence.
    pub fn published(self) -> Option<Arc<SemanticModelOverlay>> {
        match self {
            Self::Published(overlay) => Some(overlay),
            Self::Pending(reason) | Self::Unavailable(reason) => {
                crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(reason);
                None
            }
            Self::NotSelected => None,
        }
    }
}

/// One immutable semantic-model publication captured under the runtime's
/// publication lock.
///
/// The declaration overlay is derived from `active_models`. Keeping the pair
/// in one owned value prevents a request from combining one activation's
/// procedure summaries with a later activation's declaration resolver.
#[derive(Debug, Clone)]
pub struct ActiveSemanticModelSnapshot {
    active_models: Arc<ResolvedActiveSemanticModels>,
    summary_endpoint_admission: Option<Arc<super::endpoint_projections::SummaryEndpointAdmission>>,
    rust_cargo_graph: Option<Arc<super::RustSelectedCargoGraph>>,
    semantic_model_overlay: Option<Arc<SemanticModelOverlay>>,
    overlay_measurement: Option<SemanticModelOverlayMeasurement>,
    jdk_artifacts_by_configured_home: Arc<HashMap<PathBuf, SemanticModelActivationEvidence>>,
    /// Private, like every input of `input_identity`: a clone carries the
    /// computed identity, so no caller may edit what it names.
    python_runtime:
        Option<brokk_bifrost_store_api::python_runtime::PythonRuntimeProviderPublication>,
    /// Computed once at construction from the private fields it names.
    input_identity: crate::analyzer::semantic::StableDigest,
    /// Whether a pack provides the Python standard-library surface, derived
    /// once from the immutable `active_models`. Clones share it. Only the
    /// verdict is retained; the pack ids and reasons behind a refusal are
    /// computed when a diagnostic is rendered.
    pub(super) python_stdlib_qualified: Arc<std::sync::OnceLock<bool>>,
}

struct OverlayActivation<'a> {
    request: &'a SemanticModelActivationRequest,
    rust_cargo_graph: Option<&'a super::RustSelectedCargoGraph>,
}

/// The digest behind [`ActiveSemanticModelSnapshot::input_identity`].
fn model_input_identity(
    active_models: &ResolvedActiveSemanticModels,
    semantic_model_overlay: Option<&Arc<SemanticModelOverlay>>,
    python_runtime: &Option<
        brokk_bifrost_store_api::python_runtime::PythonRuntimeProviderPublication,
    >,
    rust_cargo_graph: Option<&super::RustSelectedCargoGraph>,
) -> crate::analyzer::semantic::StableDigest {
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost.analyzer-model-inputs.v1\0");
    hasher.update(active_models.active_model_set_hash().as_bytes());
    hasher.update([0, u8::from(semantic_model_overlay.is_some())]);
    match python_runtime {
        Some(runtime) => {
            hasher.update([1]);
            hasher.update(runtime.evidence_digest);
            // The provider rejects a publication whose snapshot is not
            // the selected one, so equal evidence published for two
            // revisions (A, B, A again) are different inputs.
            hash_debug(&mut hasher, &runtime.snapshot);
        }
        None => hasher.update([0]),
    }
    match rust_cargo_graph {
        Some(graph) => {
            hasher.update([1]);
            hash_debug(&mut hasher, graph);
        }
        None => hasher.update([0]),
    }
    crate::analyzer::semantic::StableDigest::from_array(hasher.finalize().into())
}

/// Stream a value's derived `Debug` rendering into `hasher` without building
/// the text: an in-memory identity of a large value (a Rust cargo graph)
/// should not allocate a full copy of it.
fn hash_debug(hasher: &mut Sha256, value: &impl std::fmt::Debug) {
    struct Hashing<'a>(&'a mut Sha256);
    impl std::fmt::Write for Hashing<'_> {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.0.update(text.as_bytes());
            Ok(())
        }
    }
    std::fmt::write(&mut Hashing(hasher), format_args!("{value:?}"))
        .expect("hashing a Debug rendering cannot fail");
}

impl ActiveSemanticModelSnapshot {
    /// What an analyzer reads from these models: the active model set, the
    /// presence of the declaration overlay, the Python runtime providers with
    /// the workspace snapshot they were published for, and the selected Rust
    /// cargo graph. Two snapshots with the same identity
    /// answer every analyzer read the same way, so in-memory memos may key on
    /// it (#14951). The cargo graph enters whole: the model-set hash folds only
    /// the packages its re-exports need. The identity is process-local and
    /// never persisted, so the graph's derived `Debug` rendering is an exact
    /// encoding of its value.
    pub fn input_identity(&self) -> crate::analyzer::semantic::StableDigest {
        self.input_identity
    }

    /// Whether publishing `next` over `previous` changes what an analyzer
    /// reads from its models. A republication of the same models changes
    /// nothing, so it does not retire memos (#14817).
    ///
    /// No previous snapshot is no change: a fresh or successor analyzer's
    /// slot starts empty (an update carries content-keyed caches such as
    /// usage graphs forward, and the same models must keep them), a cleared
    /// slot already advanced the epoch when it was cleared, and before a
    /// first publication model reads report pending rather than an answer.
    fn changes_analyzer_inputs(previous: Option<&Self>, next: &Self) -> bool {
        previous.is_some_and(|previous| previous.input_identity() != next.input_identity())
    }

    fn new(
        active_models: Arc<ResolvedActiveSemanticModels>,
        rust_cargo_graph: Option<Arc<super::RustSelectedCargoGraph>>,
        semantic_model_overlay: Option<Arc<SemanticModelOverlay>>,
        overlay_measurement: Option<SemanticModelOverlayMeasurement>,
        jdk_artifacts_by_configured_home: Arc<HashMap<PathBuf, SemanticModelActivationEvidence>>,
        python_runtime: Option<
            brokk_bifrost_store_api::python_runtime::PythonRuntimeProviderPublication,
        >,
    ) -> Self {
        debug_assert_eq!(
            semantic_model_overlay.is_some(),
            overlay_measurement.is_some(),
            "a semantic-model overlay and its measurement are published atomically"
        );
        let input_identity = model_input_identity(
            &active_models,
            semantic_model_overlay.as_ref(),
            &python_runtime,
            rust_cargo_graph.as_deref(),
        );
        Self {
            summary_endpoint_admission: Default::default(),
            active_models,
            rust_cargo_graph,
            semantic_model_overlay,
            overlay_measurement,
            jdk_artifacts_by_configured_home,
            python_runtime,
            input_identity,
            python_stdlib_qualified: Default::default(),
        }
    }

    /// This snapshot with another Python runtime provider. The identity is
    /// derived by the same function `new` uses, so it names the provider the
    /// result holds.
    fn with_python_runtime(
        &self,
        python_runtime: Option<
            brokk_bifrost_store_api::python_runtime::PythonRuntimeProviderPublication,
        >,
    ) -> Self {
        let input_identity = model_input_identity(
            &self.active_models,
            self.semantic_model_overlay.as_ref(),
            &python_runtime,
            self.rust_cargo_graph.as_deref(),
        );
        Self {
            summary_endpoint_admission: self.summary_endpoint_admission.clone(),
            active_models: Arc::clone(&self.active_models),
            rust_cargo_graph: self.rust_cargo_graph.clone(),
            semantic_model_overlay: self.semantic_model_overlay.clone(),
            overlay_measurement: self.overlay_measurement,
            jdk_artifacts_by_configured_home: Arc::clone(&self.jdk_artifacts_by_configured_home),
            python_runtime,
            input_identity,
            // This assessment depends only on the unchanged active-model set.
            python_stdlib_qualified: Arc::clone(&self.python_stdlib_qualified),
        }
    }

    pub fn jvm_dependency_gaps(
        &self,
    ) -> Result<
        Vec<brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::JvmDependencyGap>,
        super::FamilyOpen,
    > {
        super::overlay::active_jvm_dependency_gaps(&self.active_models)
    }

    /// Whether this immutable publication admitted any transfer component
    /// paths. Computed once during admission; this getter performs no lookup.
    pub fn summary_endpoint_projections_enabled(&self) -> bool {
        self.summary_endpoint_admission
            .as_ref()
            .is_some_and(|admission| admission.endpoint_projections_enabled())
    }

    pub fn summary_endpoint_projection_diagnostics(
        &self,
    ) -> &[super::endpoint_projections::SummaryEndpointProjectionDiagnostic] {
        self.summary_endpoint_admission
            .as_ref()
            .map_or(&[], |admission| admission.diagnostics())
    }

    pub fn admit_procedure_summary(
        &self,
        shard: &ActiveSemanticModelShard,
        record: &Arc<crate::analyzer::semantic_model::CompiledProcedureSummary>,
    ) -> Arc<crate::analyzer::semantic_model::CompiledProcedureSummary> {
        match self.summary_endpoint_admission.as_ref() {
            Some(admission) => admission.apply_record(shard, record),
            None => super::endpoint_projections::refuse_unvalidated_summary_record(shard, record),
        }
    }

    pub fn admit_procedure_summary_match(
        &self,
        matched: ProcedureSummaryMatch,
    ) -> ProcedureSummaryMatch {
        match self.summary_endpoint_admission.as_ref() {
            Some(admission) => admission.apply_match(matched),
            None => super::endpoint_projections::refuse_unvalidated_summary_match(matched),
        }
    }

    pub fn procedure_summaries_for_external_target(
        &self,
        target: &crate::analyzer::semantic::UnmaterializedExternalTarget,
    ) -> ProcedureSummaryMatch {
        self.admit_procedure_summary_match(
            self.active_models
                .procedure_summaries_for_external_target(target),
        )
    }

    pub fn procedure_summaries_for(
        &self,
        target: crate::analyzer::semantic_model::ProcedureSummaryTargetKey<'_>,
    ) -> ProcedureSummaryMatch {
        self.admit_procedure_summary_match(self.active_models.procedure_summaries_for(target))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test_with_active_models(
        active_models: Arc<ResolvedActiveSemanticModels>,
        overlay: Arc<SemanticModelOverlay>,
    ) -> Arc<Self> {
        Arc::new(Self::new(
            active_models,
            None,
            Some(overlay),
            Some(SemanticModelOverlayMeasurement::default()),
            Arc::new(HashMap::default()),
            None,
        ))
    }

    /// An active model publication with no declaration overlay, the shape a
    /// runtime can publish when it has active models but no overlay facts.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test_with_active_models_only(
        active_models: Arc<ResolvedActiveSemanticModels>,
    ) -> Arc<Self> {
        Arc::new(Self::new(
            active_models,
            None,
            None,
            None,
            Arc::new(HashMap::default()),
            None,
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test_with_overlay(overlay: Arc<SemanticModelOverlay>) -> Arc<Self> {
        Arc::new(Self::new(
            Arc::new(ResolvedActiveSemanticModels::default()),
            None,
            Some(overlay),
            Some(SemanticModelOverlayMeasurement::default()),
            Arc::new(HashMap::default()),
            None,
        ))
    }

    /// Test-only late catalog read failures keep the same selected declaration
    /// overlay and model identity. The extra owner supplies no healthy rows;
    /// it does not replace the real reader or publish a different selection.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_with_question_reader(
        &self,
        reader: Arc<dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader + Send + Sync>,
    ) -> Arc<Self> {
        let mut snapshot = self.clone();
        snapshot.active_models = Arc::new(self.active_models.test_with_question_reader(reader));
        snapshot.python_stdlib_qualified = Default::default();
        Arc::new(snapshot)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_with_overlay(&self, overlay: Arc<SemanticModelOverlay>) -> Arc<Self> {
        Arc::new(Self::new(
            Arc::clone(&self.active_models),
            self.rust_cargo_graph.clone(),
            Some(overlay),
            Some(self.overlay_measurement.unwrap_or_default()),
            Arc::clone(&self.jdk_artifacts_by_configured_home),
            self.python_runtime.clone(),
        ))
    }

    pub fn active_models(&self) -> &Arc<ResolvedActiveSemanticModels> {
        &self.active_models
    }

    pub fn rust_cargo_graph(&self) -> Option<&super::RustSelectedCargoGraph> {
        self.rust_cargo_graph.as_deref()
    }

    pub fn semantic_model_overlay(&self) -> Option<&Arc<SemanticModelOverlay>> {
        self.semantic_model_overlay.as_ref()
    }

    /// Carry only when model inputs, generator emissions and every affected
    /// source-locator binding still match.
    pub(crate) fn publication_files_unchanged(
        &self,
        paths: &brokk_bifrost_core::analyzer::changed_paths::ChangedPaths,
        changed: &std::collections::BTreeSet<crate::analyzer::ProjectFile>,
        uncertain_languages: &BTreeMap<
            Language,
            crate::analyzer::read_verification::UpdateUncertainty,
        >,
        previous_analyzer: &dyn crate::analyzer::IAnalyzer,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        cancellation: &crate::CancellationToken,
    ) -> bool {
        !cancellation.is_cancelled()
            && !paths.touches(Path::new(super::WORKSPACE_SEMANTIC_MODEL_DIRECTORY))
            && self.semantic_model_overlay().is_none_or(|overlay| {
                overlay.generated_facts_unchanged(
                    previous_analyzer,
                    analyzer,
                    changed,
                    uncertain_languages,
                    cancellation,
                ) && overlay.source_bindings_unchanged(analyzer, paths)
            })
    }

    pub(crate) fn overlay(&self) -> Option<Arc<SemanticModelOverlay>> {
        self.semantic_model_overlay.as_ref().map(Arc::clone)
    }

    pub fn overlay_measurement(&self) -> Option<SemanticModelOverlayMeasurement> {
        self.overlay_measurement
    }

    #[doc(hidden)]
    pub fn python_runtime(
        &self,
    ) -> Option<&brokk_bifrost_store_api::python_runtime::PythonRuntimeProviderPublication> {
        self.python_runtime.as_ref()
    }

    #[doc(hidden)]
    /// Exact prepared JDK artifact selected by a configured source binding in
    /// this same model publication. A missing home supplies no applicability
    /// proof, even if a model for its release version is globally active.
    pub fn jdk_artifact_for_home(
        &self,
        configured_home: &Path,
    ) -> Option<&SemanticModelActivationEvidence> {
        self.jdk_artifacts_by_configured_home.get(configured_home)
    }
}

#[derive(Debug)]
pub enum SemanticModelResolutionOutcome {
    Ready(ResolvedActiveSemanticModels),
    Incomplete {
        usable: Option<ResolvedActiveSemanticModels>,
        report: SemanticModelActivationReport,
    },
    Cancelled(SemanticModelActivationReport),
    Unavailable(SemanticModelActivationReport),
}

#[derive(Debug, Clone)]
pub enum SemanticModelRuntimeOutcome {
    Ready {
        active: Arc<ResolvedActiveSemanticModels>,
        snapshot: Arc<ActiveSemanticModelSnapshot>,
        lifecycle: SemanticModelRuntimeLifecycle,
    },
    Incomplete {
        usable: Option<Arc<ResolvedActiveSemanticModels>>,
        report: SemanticModelActivationReport,
    },
    Cancelled(SemanticModelActivationReport),
    Unavailable(SemanticModelActivationReport),
}

impl SemanticModelRuntimeOutcome {
    /// Convert an existing activation result into diagnostic suppression
    /// reasons. This method performs no activation, discovery, or package I/O.
    pub fn semantic_diagnostic_incomplete_reasons(
        &self,
    ) -> Vec<crate::analyzer::SemanticDiagnosticIncompleteReason> {
        use crate::analyzer::SemanticDiagnosticIncompleteReason;

        match self {
            Self::Ready { .. } => Vec::new(),
            Self::Incomplete { report, .. } => {
                vec![SemanticDiagnosticIncompleteReason::RuntimeUnavailable {
                    detail: format!("incomplete activation: {report:?}"),
                }]
            }
            Self::Cancelled(_) => vec![SemanticDiagnosticIncompleteReason::Cancelled],
            Self::Unavailable(report) => {
                vec![SemanticDiagnosticIncompleteReason::RuntimeUnavailable {
                    detail: format!("unavailable activation: {report:?}"),
                }]
            }
        }
    }
}

#[doc(hidden)]
pub fn degrade_pack_gap_absences(
    analyzer: &dyn IAnalyzer,
    mut report: crate::analyzer::SemanticDiagnosticReport,
) -> crate::analyzer::SemanticDiagnosticReport {
    use crate::analyzer::{SemanticDiagnosticDomain, SemanticDiagnosticIncompleteReason};

    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return report;
    };
    report.degrade_absences(|domain| {
        let gap = match domain {
            SemanticDiagnosticDomain::Type { name }
            | SemanticDiagnosticDomain::Module { name }
            | SemanticDiagnosticDomain::Package { name } => overlay.gapped(name),
            SemanticDiagnosticDomain::MemberSurface { owner, member } => {
                overlay.gapped_member_surface(owner, member)
            }
            SemanticDiagnosticDomain::LexicalScope { .. } => None,
        }?;
        Some(SemanticDiagnosticIncompleteReason::PackExtractionGap {
            pack_id: gap.pack_id.clone(),
            declaration: gap.declaration.clone(),
        })
    });
    report
}

/// The existing producer guard's lifetime and terminal admission gate.
/// Notification callbacks take only this mutex; no callback runs under it.
#[derive(Default)]
struct ActivationGate {
    state: Mutex<ActivationGateState>,
    changed: std::sync::Condvar,
}
#[derive(Default)]
struct ActivationGateState {
    held: bool,
    closed: bool,
    slot: ActivationWorkerSlot,
}
#[derive(Default)]
enum ActivationWorkerSlot {
    #[default]
    Empty,
    Starting,
    Running(
        std::thread::JoinHandle<()>,
        Arc<std::sync::atomic::AtomicBool>,
    ),
}

/// Operational access to the owner's existing gate. It contains no second
/// admission state and cannot acquire an activation producer.
#[derive(Clone)]
#[doc(hidden)]
pub struct SemanticModelWorkerSlot(Arc<ActivationGate>);
#[doc(hidden)]
pub struct SemanticModelWorkerStart {
    gate: Arc<ActivationGate>,
    admitted: bool,
}
impl Drop for SemanticModelWorkerStart {
    fn drop(&mut self) {
        if self.admitted {
            let mut state = self.gate.state.lock().expect("activation gate poisoned");
            state.slot = ActivationWorkerSlot::Empty;
            self.gate.changed.notify_all();
        }
    }
}
impl SemanticModelWorkerStart {
    /// A refused registration joins the handle outside the gate, keeping
    /// Starting visible until all worker-owned handles have been released.
    pub fn register(
        mut self,
        worker: std::thread::JoinHandle<()>,
        exited: Arc<std::sync::atomic::AtomicBool>,
    ) -> std::thread::Result<bool> {
        let mut state = self.gate.state.lock().expect("activation gate poisoned");
        if state.closed {
            drop(state);
            let result = worker.join();
            state = self.gate.state.lock().expect("activation gate poisoned");
            state.slot = ActivationWorkerSlot::Empty;
            self.admitted = false;
            self.gate.changed.notify_all();
            result.map(|()| false)
        } else {
            state.slot = ActivationWorkerSlot::Running(worker, exited);
            self.admitted = false;
            self.gate.changed.notify_all();
            Ok(true)
        }
    }
}
impl SemanticModelWorkerSlot {
    pub fn claim(&self) -> Option<SemanticModelWorkerStart> {
        let mut state = self.0.state.lock().expect("activation gate poisoned");
        if state.closed || !matches!(state.slot, ActivationWorkerSlot::Empty) {
            return None;
        }
        state.slot = ActivationWorkerSlot::Starting;
        Some(SemanticModelWorkerStart {
            gate: Arc::clone(&self.0),
            admitted: true,
        })
    }
    pub fn close_admission(&self) {
        let mut state = self.0.state.lock().expect("activation gate poisoned");
        state.closed = true;
        self.0.changed.notify_all();
    }
    pub fn is_closed(&self) -> bool {
        self.0
            .state
            .lock()
            .expect("activation gate poisoned")
            .closed
    }
    pub fn reap_finished(&self) -> std::thread::Result<bool> {
        let mut state = self.0.state.lock().expect("activation gate poisoned");
        match &state.slot {
            ActivationWorkerSlot::Empty => return Ok(true),
            ActivationWorkerSlot::Starting => return Ok(false),
            ActivationWorkerSlot::Running(worker, exited)
                if !exited.load(std::sync::atomic::Ordering::Acquire) && !worker.is_finished() =>
            {
                return Ok(false);
            }
            ActivationWorkerSlot::Running(..) => {}
        }
        let ActivationWorkerSlot::Running(worker, _) =
            std::mem::replace(&mut state.slot, ActivationWorkerSlot::Starting)
        else {
            unreachable!()
        };
        drop(state);
        let result = worker.join();
        state = self.0.state.lock().expect("activation gate poisoned");
        state.slot = ActivationWorkerSlot::Empty;
        self.0.changed.notify_all();
        result.map(|()| true)
    }
    pub fn close_and_join(&self) -> std::thread::Result<()> {
        self.close_admission();
        self.drain()
    }
    /// Drain only admitted Starting/Running work. This never closes admission
    /// and never starts a lazy worker. Invocation-scoped retention census uses
    /// it to join existing work without changing the live owner's state.
    #[cfg(any(test, feature = "test-support"))]
    pub fn drain_for_test(&self) -> std::thread::Result<()> {
        self.drain()
    }

    fn drain(&self) -> std::thread::Result<()> {
        let mut state = self.0.state.lock().expect("activation gate poisoned");
        loop {
            match &state.slot {
                ActivationWorkerSlot::Empty => return Ok(()),
                ActivationWorkerSlot::Starting => {
                    state = self
                        .0
                        .changed
                        .wait(state)
                        .expect("activation gate poisoned");
                }
                ActivationWorkerSlot::Running(..) => {
                    let ActivationWorkerSlot::Running(worker, _) =
                        std::mem::replace(&mut state.slot, ActivationWorkerSlot::Starting)
                    else {
                        unreachable!()
                    };
                    drop(state);
                    let result = worker.join();
                    state = self.0.state.lock().expect("activation gate poisoned");
                    state.slot = ActivationWorkerSlot::Empty;
                    self.0.changed.notify_all();
                    result?;
                }
            }
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn starting_for_test(&self) -> bool {
        matches!(
            self.0.state.lock().unwrap().slot,
            ActivationWorkerSlot::Starting
        )
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn take_worker_for_test(&self) -> Option<std::thread::JoinHandle<()>> {
        let mut state = self.0.state.lock().unwrap();
        if matches!(state.slot, ActivationWorkerSlot::Running(..)) {
            let ActivationWorkerSlot::Running(worker, _) = std::mem::take(&mut state.slot) else {
                unreachable!()
            };
            Some(worker)
        } else {
            None
        }
    }
}

struct ActivationGateLease<'a> {
    gate: &'a ActivationGate,
    // Producers remain call-bounded and cannot move to another thread.
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl Drop for ActivationGateLease<'_> {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock().expect("activation gate poisoned");
        state.held = false;
        self.gate.changed.notify_all();
    }
}
impl ActivationGate {
    fn wait<'a>(
        self: &'a Arc<Self>,
        cancellation: Option<&CancellationToken>,
        blocked: impl Fn(&ActivationGateState) -> bool,
        registered: impl FnOnce(),
    ) -> Result<std::sync::MutexGuard<'a, ActivationGateState>, super::CatalogError> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(super::CatalogError::Cancelled);
        }
        let mut state = self.state.lock().expect("activation gate poisoned");
        let _wake = cancellation.map(|token| {
            let gate = Arc::downgrade(self);
            token.register_cancel_wake(move || {
                if let Some(gate) = gate.upgrade() {
                    let _state = gate.state.lock().expect("activation gate poisoned");
                    gate.changed.notify_all();
                }
            })
        });
        registered();
        loop {
            if cancellation.is_some_and(CancellationToken::cancellation_observed) {
                drop(state);
                if let Some(token) = cancellation {
                    token.is_cancelled();
                }
                return Err(super::CatalogError::Cancelled);
            }
            if !blocked(&state) {
                return Ok(state);
            }
            state = match cancellation.and_then(CancellationToken::remaining_time) {
                Some(remaining) => {
                    self.changed
                        .wait_timeout(state, remaining)
                        .expect("activation gate poisoned")
                        .0
                }
                None => self.changed.wait(state).expect("activation gate poisoned"),
            };
        }
    }
    fn acquire(
        self: &Arc<Self>,
        cancellation: Option<&CancellationToken>,
        registered: impl FnOnce(),
    ) -> Result<Option<ActivationGateLease<'_>>, super::CatalogError> {
        let mut state = self.wait(
            cancellation,
            |state| state.held && !state.closed,
            registered,
        )?;
        if state.closed {
            return Ok(None);
        }
        state.held = true;
        Ok(Some(ActivationGateLease {
            gate: self,
            _not_send: std::marker::PhantomData,
        }))
    }
    fn wait_idle(
        self: &Arc<Self>,
        cancellation: &CancellationToken,
    ) -> Result<(), super::CatalogError> {
        drop(self.wait(Some(cancellation), |state| state.held, || {})?);
        Ok(())
    }
    fn held(&self) -> bool {
        self.state.lock().expect("activation gate poisoned").held
    }
}

#[cfg(any(test, feature = "test-support"))]
type AcquisitionObserver = (&'static str, Arc<dyn Fn() + Send + Sync>);

pub(crate) struct SemanticModelRuntimeCache {
    host_activation: std::sync::OnceLock<Arc<super::HostActivationContext>>,
    values: BudgetedValueCache<String, SharedAllocation<ResolvedActiveSemanticModels>>,
    presence_memo: BudgetRegion<brokk_bifrost_resolution_api::active_models::PresenceMemoKey, bool>,
    constructor_index: BudgetRegion<
        brokk_bifrost_resolution_api::active_models::ConstructorIndexKey,
        brokk_bifrost_resolution_api::active_models::ConstructorIndex,
    >,
    budget: RetentionBudget,
    published: Arc<Mutex<PublishedSemanticModelState>>,
    publication_changed: Arc<std::sync::Condvar>,
    activation: Arc<ActivationGate>,
    #[cfg(test)]
    persistence_wait_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(test)]
    python_commit_admitted: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    #[cfg(test)]
    admission_observer: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(any(test, feature = "test-support"))]
    acquisition_observer: Mutex<Option<AcquisitionObserver>>,
    explicit_selection_generation: std::sync::atomic::AtomicU64,
    #[cfg(any(test, feature = "test-support"))]
    activation_selections: std::sync::atomic::AtomicU64,
    inventory_store: std::sync::OnceLock<std::sync::Weak<AnalyzerStore>>,
    graph_identities: Mutex<VecDeque<Arc<GraphIdentityMemo>>>,
}

impl Drop for SemanticModelRuntimeCache {
    fn drop(&mut self) {
        // The shared budget retains cached activations independently of this
        // snapshot. Their request sources can own the store and budget, so
        // release this cache's entries before dropping its budget reference.
        // Live callers keep their own activation references until they finish.
        self.values.invalidate_all();
        self.presence_memo.invalidate_all();
        self.constructor_index.invalidate_all();
        self.values.region().run_pending_tasks();
    }
}

/// How many Cargo-graph identities one analyzer snapshot remembers. Each entry
/// is two short strings; the bound keeps a long-lived process from collecting
/// one per request it ever served.
const GRAPH_IDENTITY_MEMO_ENTRIES: usize = 8;

/// The computed facade identity of one Cargo activation, keyed by the inputs
/// that determine it, so a repeat activation can look up its snapshot-cache
/// key without resolving the catalog again. It holds a budget charge; an
/// entry the budget refuses is not kept.
struct GraphIdentityMemo {
    key: String,
    identity: String,
    _charge: AllocationCharge,
}

struct PreparedDependencyEvidence {
    evidence: Vec<SemanticModelActivationEvidence>,
    _charge: AllocationCharge,
}

#[derive(Clone)]
struct StaleCarriedActivation {
    finalized_key: Arc<RetainedActivationKey>,
    same_generation_key: Option<Arc<RetainedActivationKey>>,
    settled_read: super::SemanticModelActivationRead,
    snapshot: Arc<ActiveSemanticModelSnapshot>,
    models_selected: bool,
    retained: Arc<RetainedActivation>,
}

/// Activation keys can be replaced independently of the retained outcome.
/// Each key's charge follows its allocation through carries and snapshots.
struct RetainedActivationKey {
    key: DependencyActivationKey,
    _charge: AllocationCharge,
}

impl RetainedActivationKey {
    fn admit(key: DependencyActivationKey, budget: &RetentionBudget) -> Option<Arc<Self>> {
        let bytes = dependency_activation_key_retained_bytes(&key)
            + std::mem::size_of::<AllocationCharge>()
            + 2 * std::mem::size_of::<usize>();
        let charge = AllocationCharge::acquire(budget, bytes);
        if !charge.is_charged() {
            crate::profiling::note_with(|| {
                format!("semantic_pack.retention_refused reason=key_budget requested={bytes}")
            });
            return None;
        }
        Some(Arc::new(Self {
            key,
            _charge: charge,
        }))
    }
}

type CompletedDependencyActivation = (
    Arc<RetainedActivationKey>,
    Option<Arc<RetainedActivationKey>>,
    Arc<RetainedActivation>,
);

#[derive(Clone, Default)]
pub(crate) struct SemanticModelPublicationData {
    // Committed atomically with data and its reuse key; observable progress is a view.
    settled_read: Option<super::SemanticModelActivationRead>,
    /// The finalized key for cross-generation carry, the optional pre-discovery
    /// key for same-generation reuse, and the retained activation. A carry to
    /// the next generation shares the same `Arc`, so a binding holds one charge
    /// and one set of leases however many generations are alive (#14705).
    completed_dependency_activation: Option<CompletedDependencyActivation>,
    /// The previous generation's retained activation, carried when stale
    /// ecosystems refused carrying the activation itself (#14705 5d). `snapshot`
    /// remains `None` (`Pending`) while stale ecosystems are unverified, so
    /// queries never see unverified models. Non-stale ecosystems can replay at
    /// Tier 1 against `same_generation_key`, and a Full or Subset activation
    /// whose composed finalized key matches `finalized_key` promotes it via
    /// Tier 2.
    stale_carried_activation: Option<StaleCarriedActivation>,
    snapshot: Option<Arc<ActiveSemanticModelSnapshot>>,
    dependency_evidence:
        HashMap<Language, Arc<crate::analyzer::semantic_model::DependencyDiscoveryEvidence>>,
    stale_dependency_ecosystems: Vec<crate::analyzer::DependencyPackEcosystem>,
    activated_dependency_ecosystems: Option<Vec<crate::analyzer::DependencyPackEcosystem>>,
    requires_whole_dependency_refresh: bool,
    activation_request: Option<ActivationInputs>,
    dependency_request_evidence:
        HashMap<crate::analyzer::DependencyPackEcosystem, DependencyRequestEvidence>,
    _metadata_charge: Option<Arc<AllocationCharge>>,
}

impl SemanticModelPublicationData {
    fn charge_metadata(&mut self, budget: &RetentionBudget) {
        // Snapshot/overlay backings have their own shared charges. This copy
        // owns the request and proof containers until the staged commit ends.
        let bytes = std::mem::size_of::<Self>()
            + self.dependency_evidence.capacity()
                * std::mem::size_of::<(Language, Arc<super::DependencyDiscoveryEvidence>)>()
                * 2
            + self.stale_dependency_ecosystems.capacity()
                * std::mem::size_of::<crate::analyzer::DependencyPackEcosystem>()
            + self
                .activated_dependency_ecosystems
                .as_ref()
                .map_or(0, |v| {
                    v.capacity() * std::mem::size_of::<crate::analyzer::DependencyPackEcosystem>()
                })
            + format!("{:?}", self.activation_request)
                .len()
                .saturating_mul(8)
            + format!("{:?}", self.dependency_request_evidence)
                .len()
                .saturating_mul(8);
        self._metadata_charge = Some(Arc::new(AllocationCharge::acquire_required_with_control(
            budget, bytes,
        )));
    }
}

enum ActivationSuccessorHandoff {
    Update,
    Recovery(Option<crate::analyzer::workspace::VerifiedPythonRuntimeRecovery>),
}

type PythonRuntimePublication =
    crate::analyzer::store::python_runtime::PythonRuntimeProviderPublication;

#[derive(Clone, Default, PartialEq, Eq)]
enum ActivationOwnerLifecycle {
    // Initial owners need no predecessor delivery. Speculative successors are
    // Unarmed until the successful update transfers write responsibility.
    #[default]
    Armed,
    Unarmed,
    Retiring(Option<PythonRuntimePublication>),
    RetiredAfterRuntimeCommit(Option<PythonRuntimePublication>),
    Retired,
}

impl ActivationOwnerLifecycle {
    fn admission_closed(&self) -> bool {
        matches!(
            self,
            Self::Retiring(_) | Self::RetiredAfterRuntimeCommit(_) | Self::Retired
        )
    }
}

#[derive(Default)]
pub(crate) struct PublishedSemanticModelState {
    data: SemanticModelPublicationData,
    staged: Option<SemanticModelPublicationData>,
    selected_catalog_source: Option<Arc<crate::analyzer::packs_document::SelectedCatalogSource>>,
    staged_catalog_source: Option<Arc<crate::analyzer::packs_document::SelectedCatalogSource>>,
    selected_catalog_capability:
        Option<Arc<crate::analyzer::packs_document::WorkspaceActivationUpdateSource>>,
    staged_catalog_capability:
        Option<Arc<crate::analyzer::packs_document::WorkspaceActivationUpdateSource>>,
    // Read and actual model data move together at the revision-guarded commit.
    activation_read: Option<super::SemanticModelActivationRead>,
    models_selected: bool,
    /// Per-analyzer publication sequence incremented under `published.lock()`
    /// on every live snapshot or selection-flag transition (#15503).
    publication_seq: u64,
    python_runtime_completion_seq: u64,
    pending_python_runtime_completion: Option<(u64, PythonRuntimePublication)>,
    revision: u64,
    candidate_stage: u64,
    lifecycle: ActivationOwnerLifecycle,
    producer_revision: Option<u64>,
    producer_cancellation: Option<CancellationToken>,
    // Existing predecessor producer locks, oldest first. This is transport of
    // write ordering, not another publication state or a new synchronization lock.
    persistence_predecessors: Vec<Arc<ActivationGate>>,
    persistence_predecessors_charge: Option<AllocationCharge>,
    captured_dependency_discoveries: HashMap<
        crate::analyzer::DependencyPackEcosystem,
        crate::analyzer::semantic_model::CapturedDependencyDiscovery,
    >,
    prepared_dependency_evidence: Option<Arc<PreparedDependencyEvidence>>,
}

/// How long a retained activation's catalog leases protect its active packs
/// from GC. Reuse renews them once less than half remains.
///
/// A request reading the activation's snapshot does not depend on this term:
/// loading a durable pack stamps `catalog_packs.last_used_at`
/// (`SemanticPackCatalog::load_row_metadata` and `load_verified_durable`), and
/// GC spares every pack used within `CatalogGcOptions::minimum_age`, 7 days by
/// default. The lease covers what that stamp does not: a run of reuses that
/// never reloads the packs. Expiry is also how a crashed holder's leases end,
/// so the term bounds only how long a dead holder's packs outlive it. No
/// shared catalog lease constant exists (other leases last 60 or 300 s for
/// one request); 30 minutes keeps renewal to at most two UPDATEs per active
/// manifest per hour per binding.
const RETAINED_ACTIVATION_LEASE: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Retained activations the retention budget refused to admit, for tests and
/// statistics. Each refusal also writes a profiling note: a refusal costs every
/// later request a full activation, so it must never be silent (#14705).
static RETAINED_ACTIVATION_REFUSALS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Test-only reuse counts keyed by workspace, isolated across parallel tests.
#[cfg(any(test, feature = "test-support"))]
type ActivationReuseCounts = HashMap<PathBuf, (u64, u64, u64)>;
#[cfg(any(test, feature = "test-support"))]
static ACTIVATION_REUSE_COUNTS: std::sync::OnceLock<Mutex<ActivationReuseCounts>> =
    std::sync::OnceLock::new();

#[cfg(any(test, feature = "test-support"))]
fn record_activation_reuse(root: &Path, tier: usize) {
    let mut counts = ACTIVATION_REUSE_COUNTS
        .get_or_init(|| Mutex::new(HashMap::default()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let counts = counts.entry(root.to_owned()).or_default();
    match tier {
        0 => counts.0 += 1,
        1 => counts.1 += 1,
        2 => counts.2 += 1,
        _ => unreachable!(),
    }
}

/// This workspace's (Tier 1, Tier 2, ecosystem) reuse counts.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn activation_reuse_counts(root: &Path) -> (u64, u64, u64) {
    ACTIVATION_REUSE_COUNTS
        .get_or_init(|| Mutex::new(HashMap::default()))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(root)
        .copied()
        .unwrap_or_default()
}

/// One ecosystem's retained outcome and what publication needs from it, for a
/// replay without discovery or preparation.
pub(crate) struct ReplayedEcosystem {
    pub(crate) outcome: crate::analyzer::DependencyPackEcosystemOutcome,
    pub(crate) evidence: crate::analyzer::semantic_model::DependencyDiscoveryEvidence,
    pub(crate) rust_cargo_graph: Option<super::RustSelectedCargoGraph>,
}

impl SemanticModelRuntimeCache {
    /// The retained activation, for tests that check one is shared across
    /// generations.
    #[cfg(test)]
    pub(crate) fn retained_activation(&self) -> Option<Arc<RetainedActivation>> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .completed_dependency_activation
            .as_ref()
            .map(|(_, _, retained)| Arc::clone(retained))
    }
}

#[cfg(test)]
pub(crate) fn retained_activation_refusals() -> u64 {
    RETAINED_ACTIVATION_REFUSALS.load(std::sync::atomic::Ordering::Relaxed)
}

/// One retained Full activation: its outcome, its required charge, and the
/// catalog leases that keep its active packs. The retained snapshot reads
/// catalog rows lazily, so those packs must not be collected while the
/// activation may be reused.
pub(crate) struct RetainedActivation {
    pub(crate) outcome: crate::analyzer::DependencyPackActivationOutcome,
    _charge: AllocationCharge,
    leases: Vec<super::CatalogLeaseToken>,
    leased_until: std::sync::Mutex<std::time::Instant>,
}

impl RetainedActivation {
    /// Make the next reuse renew the leases, as if half their term had passed.
    #[cfg(test)]
    pub(crate) fn make_renewal_due(&self) {
        *self
            .leased_until
            .lock()
            .expect("retained activation lease mutex poisoned") = std::time::Instant::now();
    }

    /// Renew the leases when less than half of their term remains. False when
    /// a lease is gone, so the packs may have been collected and reuse must
    /// miss.
    fn renew_if_due(&self, catalog: &SemanticPackCatalog) -> bool {
        let mut leased_until = self
            .leased_until
            .lock()
            .expect("retained activation lease mutex poisoned");
        let now = std::time::Instant::now();
        if leased_until.saturating_duration_since(now) > RETAINED_ACTIVATION_LEASE / 2 {
            return true;
        }
        match catalog.renew_leases(&self.leases, RETAINED_ACTIVATION_LEASE) {
            Ok(true) => {
                *leased_until = now + RETAINED_ACTIVATION_LEASE;
                true
            }
            Ok(false) | Err(_) => false,
        }
    }
}

impl PublishedSemanticModelState {
    fn bump_publication_seq(&mut self) {
        self.publication_seq = self.publication_seq.wrapping_add(1);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn install_snapshot(
        &mut self,
        snapshot: &Arc<ActiveSemanticModelSnapshot>,
    ) -> (
        Option<SemanticModelPublicationData>,
        Option<super::SemanticModelActivationRead>,
        Option<Arc<crate::analyzer::packs_document::WorkspaceActivationUpdateSource>>,
    ) {
        let read = super::SemanticModelActivationRead::for_test(
            Some(Arc::clone(snapshot)),
            super::SemanticModelOverlayStatus::Ready,
        );
        self.commit_staged_read(&read)
    }

    fn commit_staged_read(
        &mut self,
        read: &super::SemanticModelActivationRead,
    ) -> (
        Option<SemanticModelPublicationData>,
        Option<super::SemanticModelActivationRead>,
        Option<Arc<crate::analyzer::packs_document::WorkspaceActivationUpdateSource>>,
    ) {
        let previous_python = self
            .data
            .snapshot
            .as_deref()
            .and_then(|s| s.python_runtime())
            .cloned();
        if read.snapshot().is_none()
            || previous_python.as_ref() != read.snapshot().and_then(|s| s.python_runtime())
        {
            self.pending_python_runtime_completion = None;
        }
        let previous_status = self
            .data
            .settled_read
            .as_ref()
            .map(super::SemanticModelActivationRead::status);
        let status_changed = match (previous_status, read.status()) {
            // Initial activation that settles with no models (NotSelected ->
            // Pending -> NoModels) leaves model-free analyzer inputs unchanged (#14587).
            (None, super::SemanticModelOverlayStatus::NoModels) => false,
            (None, _) => true,
            (Some(previous), next) => previous != next,
        };
        let changes_inputs = match read.snapshot() {
            Some(snapshot) => ActiveSemanticModelSnapshot::changes_analyzer_inputs(
                self.data.snapshot.as_deref(),
                snapshot,
            ),
            None => self.data.snapshot.is_some(),
        } || status_changed;
        let previous_data = self
            .staged
            .take()
            .map(|data| std::mem::replace(&mut self.data, data));
        let previous_capability = if let Some(source) = self.staged_catalog_source.take() {
            self.selected_catalog_source = Some(source);
            let capability = self.staged_catalog_capability.take();
            std::mem::replace(&mut self.selected_catalog_capability, capability)
        } else {
            None
        };
        self.data.snapshot = read.snapshot().cloned();
        self.data.settled_read = Some(read.clone());
        self.models_selected =
            read.source() != super::SemanticModelActivationReadSource::NotSelected;
        self.bump_publication_seq();
        let previous_read = self.activation_read.replace(read.clone());
        if changes_inputs {
            // Readers that observe the new epoch also observe the committed models (#14817).
            brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
        }
        (previous_data, previous_read, previous_capability)
    }

    fn current_producer(&self) -> bool {
        !self.lifecycle.admission_closed() && self.producer_revision == Some(self.revision)
    }

    fn producer_refused(&self) -> bool {
        self.lifecycle.admission_closed()
            || self
                .producer_revision
                .is_some_and(|revision| revision != self.revision)
    }
}

impl std::ops::Deref for PublishedSemanticModelState {
    type Target = SemanticModelPublicationData;
    fn deref(&self) -> &Self::Target {
        &self.data
    }
}
impl std::ops::DerefMut for PublishedSemanticModelState {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

/// The producer lock never protects a query or invalidation. The publication
/// owner's revision decides whether this producer may commit its staged data.
pub(crate) struct SemanticModelActivationGuard<'a> {
    cache: &'a SemanticModelRuntimeCache,
    _guard: Option<ActivationGateLease<'a>>,
}
impl Drop for SemanticModelActivationGuard<'_> {
    fn drop(&mut self) {
        if self._guard.is_none() {
            return;
        }
        let staged = {
            let mut published = self
                .cache
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            published.producer_revision = None;
            published.producer_cancellation = None;
            (
                published.staged.take(),
                published.staged_catalog_source.take(),
                published.staged_catalog_capability.take(),
            )
        };
        drop(staged);
        self.cache.publication_changed.notify_all();
    }
}

/// One atomic predecessor for an installed-stage pending substitution.
pub(crate) struct PendingDependencyPublication {
    pub(crate) snapshot: Option<Arc<ActiveSemanticModelSnapshot>>,
    pub(crate) inputs: Option<ActivationInputs>,
    evidence: HashMap<Language, Arc<crate::analyzer::semantic_model::DependencyDiscoveryEvidence>>,
    pub(crate) contributions:
        HashMap<crate::analyzer::DependencyPackEcosystem, DependencyRequestEvidence>,
}

impl PendingDependencyPublication {
    pub(crate) fn can_substitute(&self, language: Language) -> bool {
        self.snapshot.is_some()
            && self.evidence.contains_key(&language)
            && self.contributions.iter().any(|(ecosystem, record)| {
                ecosystem.languages().contains(&language)
                    && self.inputs.as_ref().is_some_and(|inputs| {
                        record
                            .evidence
                            .iter()
                            .all(|entry| inputs.request.evidence.contains(entry))
                    })
            })
    }
}

/// In-process contribution and from-scratch publication eligibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DependencyRequestEvidence {
    pub evidence: Vec<SemanticModelActivationEvidence>,
    pub publication_eligible: bool,
}

/// Pinned input intent for one ecosystem. Settlement outcomes are kept outside
/// this recipe; a subset replaces only the slices it actually selects.
#[derive(Clone, Debug)]
pub(crate) struct SelectedDependencyActivationInputs {
    pub(crate) ecosystem: crate::analyzer::DependencyPackEcosystem,
    pub(crate) config: Arc<crate::analyzer::AnalyzerConfig>,
    pub(crate) limits: super::DependencyPackLimits,
    pub(crate) inputs: Arc<ActivationInputs>,
}

/// Resident-only slice identity, derived from exactly the pinned inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SelectedDependencyActivationSliceKey {
    ecosystem: crate::analyzer::DependencyPackEcosystem,
    config: Arc<crate::analyzer::AnalyzerConfig>,
    limits: super::DependencyPackLimits,
    request: String,
    graph: Option<String>,
    reexport_graph: String,
}

impl SelectedDependencyActivationInputs {
    pub(crate) fn replace_subset(
        existing: &[Self],
        refreshed: impl IntoIterator<Item = Self>,
    ) -> Vec<Self> {
        let mut slices = existing
            .iter()
            .cloned()
            .map(|slice| (slice.ecosystem, slice))
            .collect::<BTreeMap<_, _>>();
        for slice in refreshed {
            slices.insert(slice.ecosystem, slice);
        }
        slices.into_values().collect()
    }

    pub(crate) fn slice_key(
        &self,
        catalog: &super::SemanticPackCatalogContentIdentity,
        cache: &SemanticModelRuntimeCache,
    ) -> Option<SelectedDependencyActivationSliceKey> {
        if self.ecosystem == crate::analyzer::DependencyPackEcosystem::Python
            && !self.config.python.runtime_environments.is_empty()
        {
            return None;
        }
        let request = runtime_request_key(&self.inputs.request).ok()?;
        let graph = self
            .inputs
            .rust_cargo_graph
            .as_ref()
            .map(|graph| cargo_graph_digest(graph, &self.inputs.request));
        let reexport_graph = match &graph {
            Some(graph) => cache.remembered_graph_identity(&graph_identity_memo_key(
                &request, "", catalog, graph,
            ))?,
            None => String::new(),
        };
        Some(SelectedDependencyActivationSliceKey {
            ecosystem: self.ecosystem,
            config: Arc::clone(&self.config),
            limits: self.limits,
            request,
            graph,
            reexport_graph,
        })
    }
}

/// Shared resident binding. Its catalog content identity matches across handles
/// with equal state (#14705), and its store pointer is process-local.
/// `runtime_request_key` binds host acquisition authority and global controls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SelectedDependencyActivationBindingKey {
    pub(crate) request: String,
    /// What the catalog contains: equal for every handle on one catalog with
    /// equal in-memory state, so the key matches across handles (#14705).
    pub(crate) catalog: super::SemanticPackCatalogContentIdentity,
    /// The host's source-image witness the activation entered with (#10979
    /// B6). An activation is reused only under an equal witness.
    pub(crate) currentness: Option<crate::analyzer::packs_document::CurrentnessWitness>,
    pub(crate) persistence: Option<(String, usize)>,
}

/// One aggregate question: shared binding, canonical slice set and the complete
/// runtime request. Runtime/publication settlement belongs to this whole key.
#[derive(Clone)]
pub(crate) struct DependencyActivationKey {
    pub(crate) binding: SelectedDependencyActivationBindingKey,
    pub(crate) slices: Vec<SelectedDependencyActivationSliceKey>,
    discovery_ecosystems: Vec<crate::analyzer::DependencyPackEcosystem>,
    request: String,
    /// Acquisition copies the preparation failures into the published
    /// active models, and `request` does not cover them.
    preparation_failures: String,
    /// A digest of what discovery and preparation reported (diagnostics,
    /// typed reasons, standard-library expectations), without work counters.
    /// Only a finalized key has it: the request does not cover these, and a
    /// republished activation reports them.
    outcomes: Option<String>,
    graph: Option<String>,
    reexport_graph: String,
    /// The handle-local identity seen when the key was computed. It is not
    /// part of equality; retention uses it to prove that only this
    /// activation's own writes happened between the key and publication.
    observed: super::SemanticPackCatalogCacheIdentity,
}

#[derive(Clone, Copy)]
struct ActivationMiss {
    phase: &'static str,
    ecosystem: Option<crate::analyzer::DependencyPackEcosystem>,
    reason: &'static str,
    changed_mask: u16,
}

#[derive(Default)]
struct ActivationMissGuard {
    pending: Option<ActivationMiss>,
}

impl ActivationMissGuard {
    fn record(
        &mut self,
        phase: &'static str,
        ecosystem: Option<crate::analyzer::DependencyPackEcosystem>,
        reason: &'static str,
        keys: Option<(&DependencyActivationKey, &DependencyActivationKey)>,
    ) {
        if self.pending.is_none() && crate::profiling::enabled() {
            let mut changed_mask = 0;
            if let Some((a, b)) = keys {
                changed_mask |= u16::from(a.binding.request != b.binding.request);
                changed_mask |= u16::from(a.binding.catalog != b.binding.catalog) << 1;
                changed_mask |= u16::from(a.binding.currentness != b.binding.currentness) << 2;
                changed_mask |= u16::from(a.binding.persistence != b.binding.persistence) << 3;
                changed_mask |= u16::from(a.slices != b.slices) << 4;
                changed_mask |= u16::from(a.discovery_ecosystems != b.discovery_ecosystems) << 5;
                changed_mask |= u16::from(a.request != b.request) << 6;
                changed_mask |= u16::from(a.preparation_failures != b.preparation_failures) << 7;
                changed_mask |= u16::from(a.outcomes != b.outcomes) << 8;
                changed_mask |= u16::from(a.graph != b.graph) << 9;
                changed_mask |= u16::from(a.reexport_graph != b.reexport_graph) << 10;
            }
            self.pending = Some(ActivationMiss {
                phase,
                ecosystem,
                reason,
                changed_mask,
            });
        }
    }
    fn option<T>(
        &mut self,
        value: Option<T>,
        phase: &'static str,
        ecosystem: Option<crate::analyzer::DependencyPackEcosystem>,
        reason: &'static str,
    ) -> Option<T> {
        if value.is_none() {
            self.record(phase, ecosystem, reason, None);
        }
        value
    }
    fn flag(
        &mut self,
        failed: bool,
        phase: &'static str,
        ecosystem: Option<crate::analyzer::DependencyPackEcosystem>,
        reason: &'static str,
        keys: Option<(&DependencyActivationKey, &DependencyActivationKey)>,
    ) -> bool {
        if failed {
            self.record(phase, ecosystem, reason, keys);
        }
        failed
    }
}

impl Drop for ActivationMissGuard {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(miss) = self.pending.take()
        {
            crate::profiling::note_with(|| {
                let names = [
                    "binding.request",
                    "binding.catalog",
                    "binding.currentness",
                    "binding.persistence",
                    "slices",
                    "discovery_ecosystems",
                    "request",
                    "preparation_failures",
                    "outcomes",
                    "graph",
                    "reexport_graph",
                ];
                let changed = names
                    .iter()
                    .enumerate()
                    .filter_map(|(i, name)| (miss.changed_mask & (1 << i) != 0).then_some(*name))
                    .collect::<Vec<_>>()
                    .join(",");
                format!(
                    "semantic_pack.activation_miss phase={} ecosystem={} reason={} changed={}",
                    miss.phase,
                    miss.ecosystem.map_or("all", |e| e.label()),
                    miss.reason,
                    changed
                )
            });
        }
    }
}

impl PartialEq for DependencyActivationKey {
    fn eq(&self, other: &Self) -> bool {
        self.binding == other.binding
            && self.slices == other.slices
            && self.discovery_ecosystems == other.discovery_ecosystems
            && self.request == other.request
            && self.preparation_failures == other.preparation_failures
            && self.outcomes == other.outcomes
            && self.graph == other.graph
            && self.reexport_graph == other.reexport_graph
    }
}

impl Eq for DependencyActivationKey {}

impl DependencyActivationKey {
    /// Bind a dependency activation's current inputs, using any staged
    /// selected-catalog slices owned by `cache`.
    pub(crate) fn new(
        config: &crate::analyzer::AnalyzerConfig,
        ecosystems: &[crate::analyzer::DependencyPackEcosystem],
        context: &crate::analyzer::DependencyPackWorkspaceContext<'_>,
        inputs: &ActivationInputs,
        cache: &SemanticModelRuntimeCache,
    ) -> Option<Self> {
        Self::current_operation(config, ecosystems, context, inputs, cache)
    }

    /// Bind fresh update configuration, ecosystem slices, limits, request,
    /// catalog/persistence identity and recorded discovery/graph inputs. Never
    /// substitute an outgoing selection's configuration for prospective inputs.
    pub(crate) fn prospective_update(
        config: &crate::analyzer::AnalyzerConfig,
        slices: &[SelectedDependencyActivationInputs],
        discovery_ecosystems: &[crate::analyzer::DependencyPackEcosystem],
        context: &crate::analyzer::DependencyPackWorkspaceContext<'_>,
        inputs: &ActivationInputs,
        cache: &SemanticModelRuntimeCache,
    ) -> Option<Self> {
        Self::from_slices(config, slices, discovery_ecosystems, context, inputs, cache)
    }

    /// Bind the current operation's selected slices, including retained sibling
    /// configuration/evidence, plus limits, aggregate request, catalog/store
    /// identity and recorded discovery/graph inputs. The selected recipe owns
    /// sibling inputs; the current caller supplies only unselected fallbacks.
    pub(crate) fn current_operation(
        config: &crate::analyzer::AnalyzerConfig,
        ecosystems: &[crate::analyzer::DependencyPackEcosystem],
        context: &crate::analyzer::DependencyPackWorkspaceContext<'_>,
        inputs: &ActivationInputs,
        cache: &SemanticModelRuntimeCache,
    ) -> Option<Self> {
        let source = cache.operation_catalog_source();
        let config = source
            .as_ref()
            .and_then(|source| source.dependency_default_config())
            .unwrap_or(config);
        let pinned = source
            .as_ref()
            .and_then(|source| source.dependency_slices());
        let slices = pinned
            .map(<[SelectedDependencyActivationInputs]>::to_vec)
            .unwrap_or_else(|| {
                ecosystems
                    .iter()
                    .map(|ecosystem| {
                        pinned
                            .and_then(|slices| {
                                slices.iter().find(|slice| slice.ecosystem == *ecosystem)
                            })
                            .cloned()
                            .unwrap_or_else(|| SelectedDependencyActivationInputs {
                                ecosystem: *ecosystem,
                                config: Arc::new(config.clone()),
                                limits: context.limits,
                                inputs: Arc::new(inputs.clone()),
                            })
                    })
                    .collect::<Vec<_>>()
            });
        Self::from_slices(config, &slices, ecosystems, context, inputs, cache)
    }

    fn from_slices(
        config: &crate::analyzer::AnalyzerConfig,
        selected_inputs: &[SelectedDependencyActivationInputs],
        discovery_ecosystems: &[crate::analyzer::DependencyPackEcosystem],
        context: &crate::analyzer::DependencyPackWorkspaceContext<'_>,
        inputs: &ActivationInputs,
        cache: &SemanticModelRuntimeCache,
    ) -> Option<Self> {
        let observed = context.catalog.cache_identity().ok()?;
        let catalog = context.catalog.content_identity().ok()?;
        // Provider verification is not a discovery receipt: every configured
        // runtime request must verify afresh, including a prospective update.
        if !config.python.runtime_environments.is_empty()
            || selected_inputs
                .iter()
                .any(|slice| !slice.config.python.runtime_environments.is_empty())
        {
            return None;
        }
        let mut selected = selected_inputs.iter().collect::<Vec<_>>();
        selected.sort_by_key(|slice| slice.ecosystem);
        selected.dedup_by_key(|slice| slice.ecosystem);
        let slices = selected
            .into_iter()
            .map(|slice| slice.slice_key(&catalog, cache))
            .collect::<Option<Vec<_>>>()?;
        let request = runtime_request_key(&inputs.request).ok()?;
        let graph = inputs
            .rust_cargo_graph
            .as_ref()
            .map(|graph| cargo_graph_digest(graph, &inputs.request));
        let reexport_graph = match &graph {
            Some(graph) => cache.remembered_graph_identity(&graph_identity_memo_key(
                &request, "", &catalog, graph,
            ))?,
            None => String::new(),
        };
        let mut global = inputs.request.clone();
        let scoped = |language: &str, label: &str| {
            crate::analyzer::DependencyPackEcosystem::from_activation_evidence(language, label)
                .is_some_and(|ecosystem| {
                    selected_inputs
                        .iter()
                        .any(|slice| slice.ecosystem == ecosystem)
                })
        };
        global
            .evidence
            .retain(|entry| !scoped(&entry.language, &entry.ecosystem));
        global
            .approximate_standard_libraries
            .retain(|entry| !scoped(&entry.language, &entry.ecosystem));
        let mut discovery_ecosystems = discovery_ecosystems.to_vec();
        discovery_ecosystems.sort();
        discovery_ecosystems.dedup();
        Some(Self {
            binding: SelectedDependencyActivationBindingKey {
                request: runtime_request_key(&global).ok()?,
                catalog,
                currentness: crate::analyzer::packs_document::activation_currentness_witness(),
                persistence: context.persistence.map(|persistence| {
                    (
                        persistence.scope_id.to_owned(),
                        Arc::as_ptr(persistence.store).cast::<()>() as usize,
                    )
                }),
            },
            slices,
            discovery_ecosystems,
            request,
            preparation_failures: preparation_failures_digest(&inputs.preparation_failures),
            outcomes: None,
            graph,
            reexport_graph,
            observed,
        })
    }
}

impl DependencyActivationKey {
    /// The finalized key: this key plus what the activation's ecosystems
    /// reported. The key never leaves its process, so the Debug rendering of
    /// the outcomes is stable for it.
    pub(crate) fn with_outcomes(
        self,
        outcomes: &[crate::analyzer::DependencyPackEcosystemOutcome],
    ) -> Self {
        let mut rendered = String::new();
        for outcome in outcomes {
            let mut outcome = outcome.clone();
            outcome.clear_work_counters();
            use std::fmt::Write as _;
            write!(rendered, "{outcome:?}").expect("writing to a String");
        }
        Self {
            outcomes: Some(crate::analyzer::semantic_model::csmi::sha256_hex(
                rendered.as_bytes(),
            )),
            ..self
        }
    }
}

/// Release leases taken for an activation that was not retained. A failure is
/// reported; the leases then expire on their own.
fn release_retention_leases(catalog: &SemanticPackCatalog, leases: &[super::CatalogLeaseToken]) {
    if let Err(error) = catalog.release_leases(leases) {
        eprintln!(
            "semantic_pack.retention: releasing unretained activation leases failed: {error}"
        );
    }
}

/// Whether the retained activation's snapshot is the one published on this
/// generation, with no publication diagnostic that a republication would
/// have to report again.
fn retained_snapshot_is_published(
    published: &PublishedSemanticModelState,
    retained: &RetainedActivation,
) -> bool {
    matches!(&retained.outcome.runtime, Some(SemanticModelRuntimeOutcome::Ready { snapshot, .. })
        if published.snapshot.as_ref().is_some_and(|current| Arc::ptr_eq(current, snapshot)))
        && published.snapshot.as_ref().is_some_and(|snapshot| {
            snapshot
                .active_models()
                .activation_report()
                .publication_diagnostics
                .lock()
                .expect("publication diagnostics lock")
                .is_empty()
        })
}

/// Verify every unique `DependencyDiscoveryEvidence` outside the publication
/// mutex, deduplicating by `Arc::as_ptr` so multi-language ecosystems (such as
/// JS/TS) are only checked once.
fn verify_external_reads_unlocked(
    checked_evidence: &[(
        Language,
        Arc<crate::analyzer::semantic_model::DependencyDiscoveryEvidence>,
    )],
) -> bool {
    let mut seen = Vec::with_capacity(checked_evidence.len());
    for (_, evidence) in checked_evidence {
        let ptr = Arc::as_ptr(evidence);
        if seen.contains(&ptr) {
            continue;
        }
        seen.push(ptr);
        if !crate::analyzer::workspace::dependency_external_reads_unchanged(evidence) {
            return false;
        }
    }
    true
}

/// Confirm under the publication mutex that every evidence `Arc` checked
/// outside the lock is still the exact published entry for its language.
fn evidence_still_published(
    published: &PublishedSemanticModelState,
    checked_evidence: &[(
        Language,
        Arc<crate::analyzer::semantic_model::DependencyDiscoveryEvidence>,
    )],
) -> bool {
    checked_evidence.iter().all(|(language, evidence)| {
        published
            .dependency_evidence
            .get(language)
            .is_some_and(|current| Arc::ptr_eq(evidence, current))
    })
}

/// The shared tail of both reuse decisions. Catalog methods used by `finish`
/// take their own writer locks, so callers release the publication mutex
/// before invoking this and validate on both sides.
fn republish_retained(
    receipt: &ActivationPublicationReceipt<'_>,
    retained: &RetainedActivation,
    key: &DependencyActivationKey,
    catalog: &SemanticPackCatalog,
    phase: &'static str,
    miss: &mut ActivationMissGuard,
    finish: impl FnOnce(
        crate::analyzer::DependencyPackActivationOutcome,
        &mut ActivationMissGuard,
    ) -> Option<
        Result<
            crate::analyzer::DependencyPackActivationOutcome,
            crate::analyzer::workspace::DependencyActivationRefusal,
        >,
    >,
) -> Option<
    Result<
        crate::analyzer::DependencyPackActivationOutcome,
        crate::analyzer::workspace::DependencyActivationRefusal,
    >,
> {
    // The key holds the host's source-image witness from entry. Observe it
    // again before republishing, as acquisition does before it publishes, so
    // an image that moved after entry republishes nothing (#10979 B6).
    if miss.option(
        catalog.content_identity().ok(),
        phase,
        None,
        "republish_catalog_error",
    )? != key.binding.catalog
    {
        miss.record(phase, None, "republish_catalog_mismatch", None);
        return None;
    }
    if !crate::analyzer::packs_document::activation_currentness_unchanged() {
        miss.record(phase, None, "republish_currentness_changed", None);
        return None;
    }
    if !retained.renew_if_due(catalog) {
        miss.record(phase, None, "republish_renew_failed", None);
        return None;
    }
    let finished = finish(retained.outcome.clone(), miss);
    let outcome = match miss.option(finished, phase, None, "republish_finish_none")? {
        Ok(outcome) => outcome,
        Err(refusal) => return Some(Err(refusal)),
    };
    let verified = receipt.expected().and_then(|_| {
        catalog.with_verified_receipt_identity_at_fence(
            super::catalog::CatalogReadFence::Observe,
            |_| (),
        )
    });
    match verified {
        Ok(()) => Some(Ok(outcome)),
        Err(
            super::CatalogError::ConcurrentCatalogChange
            | super::CatalogError::CatalogChangeAfterPublication,
        ) => {
            // The callback already published. A JVM provider may be sealed
            // under the same semantic digest with a different source identity,
            // so a fresh attempt cannot always overwrite the Store rows.
            Some(Err(
                crate::analyzer::workspace::DependencyActivationRefusal {
                    ecosystems: outcome.ecosystems,
                    error: super::CatalogError::CatalogChangeAfterPublication,
                },
            ))
        }
        Err(_) => {
            miss.record(phase, None, "republish_receipt_verify_failed", None);
            None
        }
    }
}

fn dependency_activation_key_retained_bytes(key: &DependencyActivationKey) -> usize {
    std::mem::size_of::<DependencyActivationKey>()
        + brokk_bifrost_core::hash::allocated_vec_slot_bytes(&key.discovery_ecosystems)
        + format!("{:?}", key.slices).len().saturating_mul(8)
        + brokk_bifrost_core::allocation_size::allocation_size(key.binding.request.capacity())
        + brokk_bifrost_core::allocation_size::allocation_size(key.request.capacity())
        + brokk_bifrost_core::allocation_size::allocation_size(key.preparation_failures.capacity())
        + key.outcomes.as_ref().map_or(0, |outcomes| {
            brokk_bifrost_core::allocation_size::allocation_size(outcomes.capacity())
        })
        + brokk_bifrost_core::allocation_size::allocation_size(key.reexport_graph.capacity())
        + key.graph.as_ref().map_or(0, |graph| {
            brokk_bifrost_core::allocation_size::allocation_size(graph.capacity())
        })
        + key.binding.persistence.as_ref().map_or(0, |(scope, _)| {
            brokk_bifrost_core::allocation_size::allocation_size(scope.capacity())
        })
}

/// Inputs retained together across partial refresh and publication.
#[derive(Clone, Debug)]
pub struct ActivationInputs {
    pub preparation_failures: Vec<
        brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::RecordedPreparationFailure,
    >,
    pub request: SemanticModelActivationRequest,
    pub rust_cargo_graph: Option<super::RustSelectedCargoGraph>,
}

fn three_copy_graph_retained_bytes(overlay_bytes: u64, graph_copy_bytes: usize) -> u64 {
    overlay_bytes.saturating_add(
        u64::try_from(graph_copy_bytes)
            .unwrap_or(u64::MAX)
            .saturating_mul(2),
    )
}

impl ActivationInputs {
    pub(crate) fn finalize_request(&mut self) {
        self.request.evidence.sort();
        self.request.evidence.dedup();
        self.request.approximate_standard_libraries.sort();
        self.request.approximate_standard_libraries.dedup();
        if let Some(graph) = &mut self.rust_cargo_graph {
            graph.retain_evidence(&self.request.evidence);
        }
        debug_assert!(
            self.rust_cargo_graph
                .as_ref()
                .is_none_or(|graph| graph.validate_evidence(&self.request.evidence).is_ok())
        );
    }
}

impl From<SemanticModelActivationRequest> for ActivationInputs {
    fn from(request: SemanticModelActivationRequest) -> Self {
        Self {
            request,
            rust_cargo_graph: None,
            preparation_failures: Vec::new(),
        }
    }
}

#[cfg(test)]
mod carry_request_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12435: invalidating the only selected ecosystem reported no models selected"
    )]
    fn stale_ecosystem_is_removed_from_carried_request() {
        let evidence =
            |ecosystem: crate::analyzer::DependencyPackEcosystem| SemanticModelActivationEvidence {
                authored_block: None,
                language: ecosystem.languages()[0].config_label().to_owned(),
                ecosystem: ecosystem.label().to_owned(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            };
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: Version::new(0, 15, 1),
            approximate_standard_libraries: [
                crate::analyzer::DependencyPackEcosystem::Cargo,
                crate::analyzer::DependencyPackEcosystem::Npm,
            ]
            .into_iter()
            .map(|ecosystem| ApproximateSemanticModelExpectation {
                pinned_release: None,
                reasons: brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReasons::only(brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReason::TargetUnknown),
                toolchain: None,
                language: ecosystem.languages()[0].config_label().to_owned(),
                ecosystem: ecosystem.label().to_owned(),
                selection: ApproximateStandardLibrarySelection::Pack(format!(
                    "{}-stdlib",
                    ecosystem.label()
                )),
            })
            .collect(),
            evidence: [
                crate::analyzer::DependencyPackEcosystem::Cargo,
                crate::analyzer::DependencyPackEcosystem::Npm,
            ]
            .into_iter()
            .map(evidence)
            .collect(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cache = SemanticModelRuntimeCache::default();
        cache.install_carried_dependency_evidence(
            false,
            Vec::new(),
            vec![crate::analyzer::DependencyPackEcosystem::Cargo],
            Some(request.into()),
            Some(vec![
                crate::analyzer::DependencyPackEcosystem::Cargo,
                crate::analyzer::DependencyPackEcosystem::Npm,
            ]),
            Default::default(),
        );
        let carried = cache.carried_activation_request().unwrap();
        assert_eq!(carried.evidence.len(), 1);
        assert_eq!(
            carried.evidence[0].ecosystem,
            crate::analyzer::DependencyPackEcosystem::Npm.label()
        );
        assert_eq!(carried.approximate_standard_libraries.len(), 1);
        assert_eq!(
            carried.approximate_standard_libraries[0].ecosystem,
            crate::analyzer::DependencyPackEcosystem::Npm.label()
        );
        let emptied = SemanticModelRuntimeCache::default();
        emptied.install_carried_dependency_evidence(
            false,
            Vec::new(),
            vec![crate::analyzer::DependencyPackEcosystem::Npm],
            Some(carried.into()),
            Some(vec![crate::analyzer::DependencyPackEcosystem::Npm]),
            Default::default(),
        );
        assert!(
            emptied
                .carried_activation_request()
                .unwrap()
                .evidence
                .is_empty()
        );
        assert!(matches!(
            emptied.overlay_read(None),
            SemanticModelOverlayRead::Pending(_)
        ));
        let next = SemanticModelRuntimeCache::default();
        next.install_carried_dependency_evidence(
            emptied.models_selected(),
            Vec::new(),
            Vec::new(),
            emptied.carried_activation_inputs(),
            Some(Vec::new()),
            emptied.dependency_request_evidence(),
        );
        assert!(matches!(
            next.overlay_read(None),
            SemanticModelOverlayRead::Pending(_)
        ));
    }

    #[test]
    fn verified_partial_refresh_carries_cargo_graph() {
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: Version::new(0, 15, 1),
            approximate_standard_libraries: Vec::new(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let graph = super::super::RustSelectedCargoGraph::from_cargo_resolve(
            super::super::CargoResolveView::from_rows(Vec::new(), Vec::new()),
        )
        .unwrap();
        let cache = SemanticModelRuntimeCache::default();
        cache.install_carried_dependency_evidence(
            false,
            Vec::new(),
            Vec::new(),
            Some(ActivationInputs {
                request,
                rust_cargo_graph: Some(graph.clone()),
                preparation_failures: Vec::new(),
            }),
            Some(Vec::new()),
            Default::default(),
        );
        assert_eq!(
            cache.carried_activation_inputs().unwrap().rust_cargo_graph,
            Some(graph)
        );
    }
}

/// Persistence for a model activation scope. A selection that publishes
/// declared Python runtime providers must name the workspace analyzer's Store
/// so the desired active set and Python revision can commit together.
#[derive(Clone, Copy)]
pub struct SemanticModelActivationPersistence<'a> {
    pub scope_id: &'a str,
    pub store: &'a Arc<AnalyzerStore>,
}

#[cfg(any(test, feature = "test-support"))]
impl Default for SemanticModelRuntimeCache {
    fn default() -> Self {
        Self::new(&RetentionBudget::for_tests())
    }
}

/// One owner observation; producer liveness is derived from its existing
/// revision, not another warm/in-flight flag.
#[derive(Clone)]
pub struct SemanticModelActivationObservation {
    pub read: Option<super::SemanticModelActivationRead>,
    pub producer_live: bool,
    pub admission_closed: bool,
    revision: u64,
    candidate_stage: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticModelActivationWake {
    Changed,
    Retired,
    Cancelled,
}

impl SemanticModelRuntimeCache {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn activation_selections_for_test(&self) -> u64 {
        self.activation_selections
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn worker_slot(&self) -> SemanticModelWorkerSlot {
        SemanticModelWorkerSlot(Arc::clone(&self.activation))
    }

    pub(crate) fn begin_activation(&self) -> SemanticModelActivationGuard<'_> {
        self.begin_activation_with_previous(true).0
    }

    pub(crate) fn begin_activation_with_previous(
        &self,
        publish_pending: bool,
    ) -> (
        SemanticModelActivationGuard<'_>,
        Option<super::SemanticModelActivationRead>,
    ) {
        self.begin_activation_at_revision(publish_pending, None)
    }

    pub(crate) fn activation_observation(&self) -> SemanticModelActivationObservation {
        let state = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        SemanticModelActivationObservation {
            read: state.activation_read.clone(),
            producer_live: state.current_producer(),
            admission_closed: state.lifecycle.admission_closed(),
            revision: state.revision,
            candidate_stage: state.candidate_stage,
        }
    }

    pub(crate) fn notify_candidate_stage(&self) {
        let mut state = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        state.candidate_stage = state.candidate_stage.wrapping_add(1);
        self.publication_changed.notify_all();
    }

    pub(crate) fn explicit_selection_generation(&self) -> u64 {
        self.explicit_selection_generation
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn mark_explicit_selection(&self) {
        self.explicit_selection_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn wait_for_activation_change(
        &self,
        observed: &SemanticModelActivationObservation,
        cancellation: Option<&CancellationToken>,
    ) -> SemanticModelActivationWake {
        self.wait_for_activation_change_registered(observed, cancellation, || {})
    }

    fn wait_for_activation_change_registered(
        &self,
        observed: &SemanticModelActivationObservation,
        cancellation: Option<&CancellationToken>,
        registered: impl FnOnce(),
    ) -> SemanticModelActivationWake {
        // Polling may synchronously invoke cancellation callbacks. It must run
        // before taking the same condition mutex those callbacks acquire.
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return SemanticModelActivationWake::Cancelled;
        }
        let mut state = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        // Register FIRST while holding the predicate mutex, then check cancel,
        // predicate and wait. A racing cancel cannot notify before we sleep.
        let _registration = cancellation.map(|token| {
            let state = Arc::downgrade(&self.published);
            let changed = Arc::downgrade(&self.publication_changed);
            token.register_cancel_wake(move || {
                if let (Some(state), Some(changed)) = (state.upgrade(), changed.upgrade()) {
                    let _guard = state
                        .lock()
                        .expect("semantic-model publication mutex poisoned");
                    changed.notify_all();
                }
            })
        });
        registered();
        loop {
            if cancellation.is_some_and(CancellationToken::cancellation_observed) {
                // Record deadline classification only after releasing the owner.
                drop(state);
                if let Some(token) = cancellation {
                    token.is_cancelled();
                }
                return SemanticModelActivationWake::Cancelled;
            }
            if state.lifecycle.admission_closed() || state.revision != observed.revision {
                return SemanticModelActivationWake::Retired;
            }
            let same_read = match (&state.activation_read, &observed.read) {
                (None, None) => true,
                (Some(left), Some(right)) => left.same_activation(right),
                _ => false,
            };
            if (state.current_producer()) != observed.producer_live
                || !same_read
                || state.candidate_stage != observed.candidate_stage
            {
                return SemanticModelActivationWake::Changed;
            }
            state = match cancellation.and_then(CancellationToken::remaining_time) {
                Some(remaining) => {
                    self.publication_changed
                        .wait_timeout(state, remaining)
                        .expect("semantic-model publication mutex poisoned")
                        .0
                }
                None => self
                    .publication_changed
                    .wait(state)
                    .expect("semantic-model publication mutex poisoned"),
            };
        }
    }

    pub(crate) fn activation_revision(&self) -> u64 {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .revision
    }

    pub(crate) fn mark_successor_unarmed(&self) {
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if published.lifecycle == ActivationOwnerLifecycle::Armed {
            published.lifecycle = ActivationOwnerLifecycle::Unarmed;
        }
    }

    pub(crate) fn activation_retired(&self) -> bool {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .lifecycle
            .admission_closed()
    }

    pub(crate) fn retire_activation_producer(&self) {
        self.retire_and_arm_successor(None, false);
    }

    fn finish_failed_runtime_retirement(&self) {
        self.retire_and_arm_successor(None, true);
    }

    #[cfg(test)]
    pub(crate) fn arm_deferred_python_runtime(&self, publication: PythonRuntimePublication) {
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        published.python_runtime_completion_seq =
            published.python_runtime_completion_seq.wrapping_add(1);
        published.pending_python_runtime_completion = if published.lifecycle.admission_closed() {
            None
        } else {
            Some((published.python_runtime_completion_seq, publication))
        };
    }

    pub(crate) fn pending_python_runtime_token(
        &self,
        snapshot: &crate::analyzer::store::WorkspaceSnapshotId,
    ) -> Option<u64> {
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if published.lifecycle.admission_closed() {
            return None;
        }
        published
            .pending_python_runtime_completion
            .as_ref()
            .filter(|(seq, publication)| {
                *seq == published.python_runtime_completion_seq && publication.snapshot == *snapshot
            })
            .map(|(seq, _)| *seq)
    }

    pub(crate) fn complete_deferred_python_runtime(
        &self,
        snapshot: &crate::analyzer::store::WorkspaceSnapshotId,
        token: u64,
    ) -> bool {
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if !published.lifecycle.admission_closed()
            && published
                .pending_python_runtime_completion
                .as_ref()
                .is_some_and(|(seq, publication)| {
                    *seq == token
                        && *seq == published.python_runtime_completion_seq
                        && publication.snapshot == *snapshot
                })
        {
            published.pending_python_runtime_completion = None;
            true
        } else {
            false
        }
    }

    pub(crate) fn retire_deferred_python_runtime(
        &self,
        snapshot: &crate::analyzer::store::WorkspaceSnapshotId,
        token: u64,
    ) -> bool {
        let failed = self.charge_activation_read(super::SemanticModelActivationRead::unavailable(
            "Python runtime provider reconciliation failed after admission".into(),
        ));
        let displaced = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if published.lifecycle.admission_closed()
                || !published
                    .pending_python_runtime_completion
                    .as_ref()
                    .is_some_and(|(seq, publication)| {
                        *seq == token
                            && *seq == published.python_runtime_completion_seq
                            && publication.snapshot == *snapshot
                    })
            {
                return false;
            }
            let (_, publication) = published
                .pending_python_runtime_completion
                .take()
                .expect("matched pending publication");
            published.lifecycle = ActivationOwnerLifecycle::Retiring(Some(publication));
            published.commit_staged_read(&failed)
        };
        drop(displaced);
        self.publication_changed.notify_all();
        self.finish_failed_runtime_retirement();
        true
    }

    pub(crate) fn pending_runtime_recovery(&self) -> Option<Option<PythonRuntimePublication>> {
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        match &published.lifecycle {
            ActivationOwnerLifecycle::Retiring(publication)
            | ActivationOwnerLifecycle::RetiredAfterRuntimeCommit(publication) => {
                Some(publication.clone())
            }
            _ => None,
        }
    }

    // Capture and retirement are one decision. All guard operations and
    // required-memory admission happen after releasing the publication lock.
    fn retire_and_arm_successor(
        &self,
        next: Option<(&Self, ActivationSuccessorHandoff)>,
        settled_runtime_failure: bool,
    ) -> bool {
        let (source, capability, mut predecessors, producer_live, staged, cancellation) = {
            let mut gate = self
                .activation
                .state
                .lock()
                .expect("activation gate poisoned");
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            let runtime_recovery = match (&published.lifecycle, next.as_ref()) {
                (ActivationOwnerLifecycle::Retired, _) => return false,
                (
                    ActivationOwnerLifecycle::Retiring(publication)
                    | ActivationOwnerLifecycle::RetiredAfterRuntimeCommit(publication),
                    Some((_, ActivationSuccessorHandoff::Recovery(verified))),
                ) => Some(verified.as_ref().filter(|verified| {
                    publication.as_ref() == Some(&verified.publication)
                        && match (
                            &published.selected_catalog_source,
                            &verified.expected_source,
                        ) {
                            (Some(current), Some(expected)) => Arc::ptr_eq(current, expected),
                            (None, None) => true,
                            _ => false,
                        }
                })),
                (
                    ActivationOwnerLifecycle::Retiring(_)
                    | ActivationOwnerLifecycle::RetiredAfterRuntimeCommit(_),
                    Some(_),
                ) => return false,
                (_, _) => None,
            };
            let retain_recipe = runtime_recovery.is_none_or(|verified| verified.is_some());
            let source = match runtime_recovery {
                Some(verified) => verified.and_then(|verified| verified.rebound_source.clone()),
                None => published.selected_catalog_source.clone(),
            };
            let lifecycle = match &published.lifecycle {
                ActivationOwnerLifecycle::Retiring(publication) if settled_runtime_failure => {
                    ActivationOwnerLifecycle::RetiredAfterRuntimeCommit(publication.clone())
                }
                _ if settled_runtime_failure => return false,
                _ => ActivationOwnerLifecycle::Retired,
            };
            if !gate.closed {
                published.revision = published
                    .revision
                    .checked_add(1)
                    .expect("semantic-model binding revision space exhausted");
                gate.closed = true;
                self.activation.changed.notify_all();
            }
            published.lifecycle = lifecycle;
            (
                source,
                published
                    .selected_catalog_capability
                    .clone()
                    .filter(|_| retain_recipe),
                std::mem::take(&mut published.persistence_predecessors),
                gate.held,
                (
                    published.staged.take(),
                    published.staged_catalog_source.take(),
                    published.staged_catalog_capability.take(),
                    published.persistence_predecessors_charge.take(),
                ),
                published.producer_cancellation.clone(),
            )
        };
        self.publication_changed.notify_all();
        drop(staged);
        if let Some((next, mode)) = next {
            predecessors.retain(|predecessor| predecessor.held());
            if producer_live {
                predecessors.push(Arc::clone(&self.activation));
            }
            let charge = AllocationCharge::acquire_required_with_control(
                &next.budget,
                predecessors.capacity() * std::mem::size_of::<Arc<ActivationGate>>(),
            );
            let (retired, next_cancellation) = {
                let _gate = next
                    .activation
                    .state
                    .lock()
                    .expect("activation gate poisoned");
                let mut published = next
                    .published
                    .lock()
                    .expect("semantic-model publication mutex poisoned");
                let same_source = match (&source, &published.selected_catalog_source) {
                    (Some(source), Some(carried)) => Arc::ptr_eq(source, carried),
                    (None, None) => true,
                    _ => false,
                };
                let clearing =
                    !same_source || matches!(mode, ActivationSuccessorHandoff::Recovery(_));
                let old_selection = if clearing {
                    published.pending_python_runtime_completion = None;
                    // A producer prepared against a speculative selection must
                    // not persist it after the committed selection changed.
                    published.revision = published
                        .revision
                        .checked_add(1)
                        .expect("semantic-model binding revision space exhausted");
                    Some((
                        std::mem::take(&mut published.data),
                        published.activation_read.take(),
                        published.selected_catalog_source.take(),
                        published.selected_catalog_capability.take(),
                        published.staged.take(),
                        published.staged_catalog_source.take(),
                        published.staged_catalog_capability.take(),
                    ))
                } else {
                    None
                };
                let next_cancellation = clearing
                    .then(|| published.producer_cancellation.clone())
                    .flatten();
                published.selected_catalog_source = source;
                published.selected_catalog_capability = capability;
                if !clearing {
                    published.activation_read = published.settled_read.clone();
                }
                if clearing {
                    published.models_selected = published.selected_catalog_source.is_some();
                }
                published.bump_publication_seq();
                if !published.lifecycle.admission_closed() {
                    published.lifecycle = ActivationOwnerLifecycle::Armed;
                }
                (
                    (
                        old_selection,
                        std::mem::replace(&mut published.persistence_predecessors, predecessors),
                        published.persistence_predecessors_charge.replace(charge),
                    ),
                    next_cancellation,
                )
            };
            drop(retired);
            next.publication_changed.notify_all();
            next.activation.changed.notify_all();
            if let Some(cancellation) = next_cancellation {
                cancellation.cancel();
            }
        }
        if let Some(cancellation) = cancellation {
            cancellation.cancel();
        }
        true
    }

    /// Successful public updates retain their certified carried data. Only
    /// write responsibility and the predecessor barrier cross this boundary.
    pub(crate) fn retire_for_updated_successor(&self, next: &Self) -> bool {
        self.retire_and_arm_successor(Some((next, ActivationSuccessorHandoff::Update)), false)
    }

    /// Recovery uses the same retire-and-arm fence, but never carries old
    /// publication data or an old Read into a freshly rebuilt store owner.
    pub(crate) fn retire_and_handoff_catalog_selection_to(&self, next: &Self) {
        self.retire_and_handoff_catalog_selection_with_runtime_verification(next, None);
    }

    pub(crate) fn retire_and_handoff_catalog_selection_with_runtime_verification(
        &self,
        next: &Self,
        verified: Option<crate::analyzer::workspace::VerifiedPythonRuntimeRecovery>,
    ) {
        self.retire_and_arm_successor(
            Some((next, ActivationSuccessorHandoff::Recovery(verified))),
            false,
        );
    }

    /// Called while this owner's existing producer guard is held. Retirement
    /// never waits. A successor instead joins every older producer before its
    /// irreversible write, then checks its own captured revision. Thus an old
    /// write cannot run after a successor's write, even through an idle successor.
    pub(crate) fn with_current_persistence<T>(
        &self,
        cancellation: &CancellationToken,
        write: impl FnOnce() -> Result<T, super::CatalogError>,
    ) -> Result<T, super::CatalogError> {
        self.with_current_persistence_registered(cancellation, || {}, write)
    }

    fn with_current_persistence_registered<T>(
        &self,
        cancellation: &CancellationToken,
        before_wait: impl FnOnce(),
        write: impl FnOnce() -> Result<T, super::CatalogError>,
    ) -> Result<T, super::CatalogError> {
        before_wait();
        #[cfg(test)]
        {
            let observer = self.persistence_wait_observer.lock().unwrap().clone();
            if let Some(observer) = observer {
                observer();
            }
        }
        // Arming is observed under gate -> publication. Delivery and retirement
        // notify this same gate; cancellation never takes publication's mutex.
        let gate = self.activation.wait(
            Some(cancellation),
            |_| {
                let published = self
                    .published
                    .lock()
                    .expect("semantic-model publication mutex poisoned");
                published.current_producer()
                    && published.lifecycle == ActivationOwnerLifecycle::Unarmed
            },
            || {},
        )?;
        if gate.closed {
            return Err(super::CatalogError::Cancelled);
        }
        let predecessors = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if !published.current_producer() {
                return Err(super::CatalogError::Cancelled);
            }
            published.persistence_predecessors.clone()
        };
        drop(gate);
        // Keep ancestry installed until the complete barrier succeeds. A cancelled
        // attempt must leave the ordering obligation for its next producer.
        for predecessor in &predecessors {
            predecessor.wait_idle(cancellation)?;
        }
        if cancellation.is_cancelled() {
            return Err(super::CatalogError::Cancelled);
        }
        let retired = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if !published.current_producer() {
                return Err(super::CatalogError::Cancelled);
            }
            (
                std::mem::take(&mut published.persistence_predecessors),
                published.persistence_predecessors_charge.take(),
            )
        };
        drop(retired);
        write()
    }

    pub(crate) fn begin_activation_at_revision(
        &self,
        publish_pending: bool,
        expected_revision: Option<u64>,
    ) -> (
        SemanticModelActivationGuard<'_>,
        Option<super::SemanticModelActivationRead>,
    ) {
        self.begin_activation_at_revision_registered(publish_pending, expected_revision, || {})
    }

    pub(crate) fn begin_activation_at_revision_registered(
        &self,
        publish_pending: bool,
        expected_revision: Option<u64>,
        registered: impl FnOnce(),
    ) -> (
        SemanticModelActivationGuard<'_>,
        Option<super::SemanticModelActivationRead>,
    ) {
        self.begin_activation_cancellable(publish_pending, expected_revision, None, registered)
            .expect("unbounded activation admission cannot be cancelled")
    }

    pub(crate) fn begin_activation_cancellable(
        &self,
        publish_pending: bool,
        expected_revision: Option<u64>,
        cancellation: Option<&CancellationToken>,
        registered: impl FnOnce(),
    ) -> Result<
        (
            SemanticModelActivationGuard<'_>,
            Option<super::SemanticModelActivationRead>,
        ),
        super::CatalogError,
    > {
        self.begin_activation_inner(
            publish_pending,
            expected_revision,
            cancellation,
            None,
            registered,
        )
    }

    pub(crate) fn begin_activation_with_parent_cancellation(
        &self,
        publish_pending: bool,
        expected_revision: Option<u64>,
        parent_cancellation: &CancellationToken,
    ) -> (
        SemanticModelActivationGuard<'_>,
        Option<super::SemanticModelActivationRead>,
    ) {
        self.begin_activation_inner(
            publish_pending,
            expected_revision,
            None,
            Some(parent_cancellation),
            || {},
        )
        .expect("unbounded activation admission cannot be cancelled")
    }

    fn begin_activation_inner(
        &self,
        publish_pending: bool,
        expected_revision: Option<u64>,
        wait_cancellation: Option<&CancellationToken>,
        parent_cancellation: Option<&CancellationToken>,
        registered: impl FnOnce(),
    ) -> Result<
        (
            SemanticModelActivationGuard<'_>,
            Option<super::SemanticModelActivationRead>,
        ),
        super::CatalogError,
    > {
        let Some(guard) = self.activation.acquire(wait_cancellation, || {
            registered();
            #[cfg(test)]
            if let Some(observer) = self.admission_observer.lock().unwrap().clone() {
                observer();
            }
        })?
        else {
            return Ok((
                SemanticModelActivationGuard {
                    cache: self,
                    _guard: None,
                },
                self.published
                    .lock()
                    .expect("semantic-model publication mutex poisoned")
                    .settled_read
                    .clone(),
            ));
        };
        #[cfg(any(test, feature = "test-support"))]
        self.activation_selections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (previous, pending, snapshot, refused, cancellation) = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            published.producer_revision = Some(expected_revision.unwrap_or(published.revision));
            let cancellation = match parent_cancellation {
                Some(parent) => parent.child(),
                None => CancellationToken::new(),
            };
            let refused = !published.current_producer() || cancellation.cancellation_observed();
            published.producer_cancellation = Some(cancellation.clone());
            (
                published.activation_read.clone(),
                published.activation_read.as_ref().is_some_and(|read| {
                    matches!(
                        read.status(),
                        super::SemanticModelOverlayStatus::Pending { .. }
                    )
                }),
                published.snapshot.clone(),
                refused,
                cancellation,
            )
        };
        if refused {
            cancellation.cancel();
        }
        self.publication_changed.notify_all();
        if publish_pending && !pending && !refused {
            self.publish_activation_progress(super::SemanticModelActivationRead::pending(snapshot));
        }
        Ok((
            SemanticModelActivationGuard {
                cache: self,
                _guard: Some(guard),
            },
            previous,
        ))
    }

    pub(crate) fn operation_catalog_source(
        &self,
    ) -> Option<Arc<crate::analyzer::packs_document::SelectedCatalogSource>> {
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        published
            .staged_catalog_source
            .as_ref()
            .or(published.selected_catalog_source.as_ref())
            .cloned()
    }

    pub(crate) fn selected_catalog_source(
        &self,
    ) -> Option<Arc<crate::analyzer::packs_document::SelectedCatalogSource>> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .selected_catalog_source
            .clone()
    }

    pub(crate) fn stage_catalog_source(
        &self,
        source: Arc<crate::analyzer::packs_document::SelectedCatalogSource>,
    ) -> Result<(), super::CatalogError> {
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if !published.current_producer() {
            return Err(super::CatalogError::Cancelled);
        }
        if published.staged_catalog_capability.is_none() {
            published.staged_catalog_capability = published
                .selected_catalog_capability
                .as_ref()
                .filter(|capability| source.matches_capability(capability))
                .cloned();
        }
        published.staged_catalog_source = Some(source);
        Ok(())
    }

    pub(crate) fn selected_catalog_capability(
        &self,
    ) -> Option<Arc<crate::analyzer::packs_document::WorkspaceActivationUpdateSource>> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .selected_catalog_capability
            .clone()
    }

    /// The exact capability staged by this producer, even before its source is bound.
    pub(crate) fn staged_catalog_capability(
        &self,
    ) -> Option<Arc<crate::analyzer::packs_document::WorkspaceActivationUpdateSource>> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .staged_catalog_capability
            .clone()
    }

    pub(crate) fn selected_operation_capability(
        &self,
    ) -> Option<Arc<crate::analyzer::packs_document::WorkspaceActivationUpdateSource>> {
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let capability = published
            .staged_catalog_capability
            .as_ref()
            .or(published.selected_catalog_capability.as_ref());
        capability
            .filter(|capability| {
                published
                    .staged_catalog_source
                    .as_ref()
                    .or(published.selected_catalog_source.as_ref())
                    .is_some_and(|source| source.matches_capability(capability))
            })
            .cloned()
    }

    pub(crate) fn stage_catalog_capability(
        &self,
        capability: Arc<crate::analyzer::packs_document::WorkspaceActivationUpdateSource>,
    ) -> Result<(), super::CatalogError> {
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if !published.current_producer() {
            return Err(super::CatalogError::Cancelled);
        }
        let previous = published.staged_catalog_capability.replace(capability);
        drop(published);
        drop(previous);
        Ok(())
    }

    pub(crate) fn activation_cancellation(&self) -> CancellationToken {
        let (cancellation, retired) = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            (
                published.producer_cancellation.clone().unwrap_or_default(),
                published.lifecycle.admission_closed(),
            )
        };
        if retired {
            cancellation.cancel();
        }
        cancellation
    }

    pub(crate) fn mark_activation_pending(&self) {
        let _activation = self.begin_activation();
        let previous = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if published.lifecycle.admission_closed() {
                return;
            }
            // Withdrawal is invalidation: advance the same publication revision
            // from which unpublished capture identity is derived.
            published.revision = published
                .revision
                .checked_add(1)
                .expect("semantic-model binding revision space exhausted");
            published.models_selected = true;
            published.bump_publication_seq();
            published.activation_read.take()
        };
        drop(previous);
    }

    pub(crate) fn select_no_models_in_activation(
        &self,
        cancellation: Option<&CancellationToken>,
    ) -> Result<super::SemanticModelActivationRead, super::SemanticModelActivationRead> {
        let previous = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if published.producer_refused() {
                None
            } else {
                published
                    .staged
                    .replace(SemanticModelPublicationData::default())
            }
        };
        drop(previous);
        self.complete_activation_result_with_cancellation(
            super::SemanticModelActivationRead::not_selected(),
            cancellation,
        )
    }

    pub(crate) fn complete_activation(
        &self,
        read: super::SemanticModelActivationRead,
    ) -> super::SemanticModelActivationRead {
        self.complete_activation_result(read)
            .unwrap_or_else(|stale| stale)
    }

    pub(crate) fn charge_activation_read(
        &self,
        read: super::SemanticModelActivationRead,
    ) -> super::SemanticModelActivationRead {
        let charge = AllocationCharge::acquire_required_with_control(
            &self.budget,
            read.retained_status_bytes(),
        );
        read.with_retention_charge(charge)
    }

    /// Progress changes only the observable Read. Data and selection intent
    /// remain staged until the first non-cancelled result commits them together.
    pub(crate) fn publish_activation_progress(
        &self,
        read: super::SemanticModelActivationRead,
    ) -> bool {
        let snapshot = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .data
            .snapshot
            .clone();
        let read = read.with_served_snapshot(snapshot);
        let read = self.charge_activation_read(read);
        let previous = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if !published.current_producer() {
                return false;
            }
            published.bump_publication_seq();
            published.activation_read.replace(read)
        };
        drop(previous);
        self.publication_changed.notify_all();
        true
    }

    /// Cancellation is local to the producer. Restore the last admitted Read
    /// exactly; its data, quality and selection intent were never replaced.
    pub(crate) fn restore_cancelled_activation(
        &self,
        previous: Option<super::SemanticModelActivationRead>,
    ) -> bool {
        let (staged, read, current) = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            let staged = (
                published.staged.take(),
                published.staged_catalog_source.take(),
                published.staged_catalog_capability.take(),
            );
            let current = published.current_producer();
            let read = if current {
                published.bump_publication_seq();
                std::mem::replace(&mut published.activation_read, previous)
            } else {
                None
            };
            (staged, read, current)
        };
        drop((staged, read));
        self.publication_changed.notify_all();
        current
    }

    pub(crate) fn complete_activation_result(
        &self,
        read: super::SemanticModelActivationRead,
    ) -> Result<super::SemanticModelActivationRead, super::SemanticModelActivationRead> {
        self.complete_activation_result_with_cancellation(read, None)
    }

    // Only empty publication uses a caller token here: it has made no
    // irreversible writes. Ready publication already fenced those writes.
    fn complete_activation_result_with_cancellation(
        &self,
        read: super::SemanticModelActivationRead,
        cancellation: Option<&CancellationToken>,
    ) -> Result<super::SemanticModelActivationRead, super::SemanticModelActivationRead> {
        let (revision, snapshot) = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            (
                published.producer_revision.unwrap_or(published.revision),
                published
                    .staged
                    .as_ref()
                    .unwrap_or(&published.data)
                    .snapshot
                    .clone(),
            )
        };
        let read = read.with_served_snapshot(snapshot);
        // Required-memory acquisition may evict values. Do it outside the
        // owner lock, then make one revision decision for data and its Read.
        let read = self.charge_activation_read(read);
        let (previous_data, previous_read, previous_capability) = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if cancellation.is_some_and(CancellationToken::cancellation_observed) {
                // The caller restores its last committed publication. Do not
                // consume or commit staged intent on this cancelled attempt.
                drop(published);
                return Err(self.charge_activation_read(
                    super::SemanticModelActivationRead::reduce(
                        super::SemanticModelActivationInput::Runtime {
                            ecosystems: &[],
                            runtime: Some(&SemanticModelRuntimeOutcome::Cancelled(
                                Default::default(),
                            )),
                        },
                    ),
                ));
            }
            if published.producer_refused()
                || revision != published.revision
                || published
                    .producer_cancellation
                    .as_ref()
                    .is_some_and(CancellationToken::cancellation_observed)
            {
                let rejected = (
                    published.staged.take(),
                    published.staged_catalog_source.take(),
                    published.staged_catalog_capability.take(),
                );
                drop(published);
                drop(rejected);
                let stale = super::SemanticModelActivationRead::unavailable(
                    "analyzer binding changed during semantic-model activation".into(),
                );
                let charge = AllocationCharge::acquire_required_with_control(
                    &self.budget,
                    stale.retained_status_bytes(),
                );
                return Err(stale.with_retention_charge(charge));
            }
            published.commit_staged_read(&read)
        };
        drop((previous_data, previous_read, previous_capability));
        self.publication_changed.notify_all();
        Ok(read)
    }

    /// The prepared overlay and its Read are still private to this producer.
    /// Under publication, admit the final catalog read, the leaf Store write
    /// and callback-free live CAS, then make the paired state visible.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_prepared_python_runtime(
        &self,
        receipt: &ActivationPublicationReceipt<'_>,
        catalog: &SemanticPackCatalog,
        prepared: crate::analyzer::workspace::PreparedDependencyRuntime<'_>,
        snapshot: &Arc<ActiveSemanticModelSnapshot>,
        read: super::SemanticModelActivationRead,
        cancellation: &CancellationToken,
        desired: Option<crate::analyzer::store::SemanticPackActiveSet>,
        not_after: Option<i64>,
        post_commit: impl FnOnce(
            &CancellationToken,
            Option<crate::analyzer::store::PublishedSemanticPackActiveSet>,
        ) -> Result<(), super::CatalogError>,
    ) -> Result<
        (
            super::SemanticModelActivationRead,
            Arc<ActiveSemanticModelSnapshot>,
        ),
        PreparedPythonRuntimeFailure,
    > {
        let read = self.charge_activation_read(read);
        let pending =
            self.charge_activation_read(super::SemanticModelActivationRead::pending(None));
        let failed = self.charge_activation_read(super::SemanticModelActivationRead::unavailable(
            "Python runtime provider publication failed after admission".into(),
        ));
        let selection_published = !prepared.is_withdrawal();
        let (commit, reconcile) = prepared.split();
        #[cfg(test)]
        let admitted_for_test = self.python_commit_admitted.lock().unwrap().take();
        if cancellation.is_cancelled() {
            return Err(PreparedPythonRuntimeFailure::PreCommitRefused(
                super::CatalogError::Cancelled,
            ));
        }
        // Re-observe the host source image before publication (#10979 B6).
        if !crate::analyzer::packs_document::activation_currentness_unchanged() {
            return Err(PreparedPythonRuntimeFailure::StaleSource);
        }
        let (committed, displaced) = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if !published.current_producer() || cancellation.cancellation_observed() {
                return Err(PreparedPythonRuntimeFailure::PreCommitRefused(
                    super::CatalogError::Cancelled,
                ));
            }
            let committed = with_verified_selected_catalog_at_receipt(
                receipt,
                published
                    .staged_catalog_source
                    .as_deref()
                    .or(published.selected_catalog_source.as_deref()),
                catalog,
                super::catalog::CatalogReadFence::PythonPublication,
                |_| {
                    if cancellation.cancellation_observed() {
                        return Err(PreparedPythonRuntimeFailure::PreCommitRefused(
                            super::CatalogError::Cancelled,
                        ));
                    }
                    #[cfg(test)]
                    if let Some(admitted) = admitted_for_test {
                        admitted.send(()).unwrap();
                    }
                    Ok(commit.commit(desired, not_after))
                },
            )
            .map_err(PreparedPythonRuntimeFailure::PreCommitRefused)??;
            match committed {
                Ok((publication, token)) => {
                    let displaced = published.commit_staged_read(&pending);
                    (Ok((publication, token)), displaced)
                }
                Err(failure) => {
                    if let Some(publication) = failure.publication {
                        published.lifecycle = ActivationOwnerLifecycle::Retiring(Some(publication));
                        (Err(failure.error), published.commit_staged_read(&failed))
                    } else {
                        if failure.error.kind() == brokk_bifrost_store_api::error::StoreErrorKind::ActivationWriteDeadline && not_after.is_some() {
                            return Err(PreparedPythonRuntimeFailure::PreCommitRefused(super::CatalogError::ConcurrentCatalogChange));
                        }
                        // The SQLite transaction rolled back before committing any
                        // durable state (e.g. workspace head moved). Leave the
                        // owner armed so the caller records an ordinary
                        // non-retiring Unavailable outcome with the exact error.
                        return Err(PreparedPythonRuntimeFailure::Refused(
                            super::CatalogError::Integrity(failure.error.to_string()),
                        ));
                    }
                }
            }
        };
        drop(displaced);
        self.publication_changed.notify_all();
        let (publication, token) = match committed {
            Ok(publication) => publication,
            Err(error) => {
                self.finish_failed_runtime_retirement();
                return Err(PreparedPythonRuntimeFailure::Settled {
                    read: failed,
                    error,
                });
            }
        };
        let admitted = CancellationToken::default();
        let post_commit = post_commit(&admitted, token)
            .map_err(|error| crate::analyzer::store::StoreError::new(error.to_string()))
            .and_then(|()| reconcile(&publication));
        if let Err(error) = post_commit {
            let displaced = {
                let mut published = self
                    .published
                    .lock()
                    .expect("semantic-model publication mutex poisoned");
                if published.lifecycle == ActivationOwnerLifecycle::Retired {
                    None
                } else {
                    published.lifecycle = ActivationOwnerLifecycle::Retiring(Some(publication));
                    Some(published.commit_staged_read(&failed))
                }
            };
            drop(displaced);
            self.finish_failed_runtime_retirement();
            return Err(PreparedPythonRuntimeFailure::Settled {
                read: failed,
                error,
            });
        }
        // The committed snapshot names the provider just published: derive its
        // identity from that provider, outside both locks.
        let snapshot = Arc::new(
            snapshot.with_python_runtime(selection_published.then(|| publication.clone())),
        );
        let read = read.with_committed_snapshot(Arc::clone(&snapshot));
        let installed = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            (published
                .activation_read
                .as_ref()
                .is_some_and(|current| current.same_activation(&pending))
                && !published.lifecycle.admission_closed())
            .then(|| {
                let displaced = published.commit_staged_read(&read);
                published.python_runtime_completion_seq =
                    published.python_runtime_completion_seq.wrapping_add(1);
                published.pending_python_runtime_completion =
                    Some((published.python_runtime_completion_seq, publication));
                displaced
            })
        };
        // The owner retired while post-commit work ran: the Read was not
        // installed, so the publication was refused, never Ready.
        let Some(displaced) = installed else {
            return Err(PreparedPythonRuntimeFailure::Refused(
                super::CatalogError::Cancelled,
            ));
        };
        drop(displaced);
        self.publication_changed.notify_all();
        Ok((read, snapshot))
    }

    pub(crate) fn capture_activation_read(&self) -> super::SemanticModelActivationRead {
        let (snapshot, revision) = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if let Some(read) = &published.activation_read {
                return read.clone();
            }
            (published.snapshot.clone(), published.revision)
        };
        // An unstarted generation is still a typed pending owner read. Charge
        // its request capture outside the publication lock, just like a result.
        // Each runtime cache creates a fresh semantic_models region. The budget
        // owner ID and region namespace use checked, never-recycled counters;
        // their pair names one owner, and its current revision names this state.
        let read = super::SemanticModelActivationRead::pending_in_owner(
            snapshot,
            self.budget.owner_id(),
            self.values.region().namespace(),
            revision,
        );
        let charge = AllocationCharge::acquire_required_with_control(
            &self.budget,
            read.retained_status_bytes(),
        );
        read.with_retention_charge(charge)
    }

    pub(crate) fn current_activation_read(&self) -> Option<super::SemanticModelActivationRead> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .activation_read
            .clone()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn observe_acquisition(&self, phase: &str) {
        let callback = {
            let mut observer = self.acquisition_observer.lock().unwrap();
            if observer
                .as_ref()
                .is_some_and(|(expected, _)| *expected == phase)
            {
                observer.take().map(|(_, callback)| callback)
            } else {
                None
            }
        };
        if let Some(callback) = callback {
            callback();
        }
    }

    pub(crate) fn host_activation(&self) -> Option<Arc<super::HostActivationContext>> {
        self.host_activation.get().cloned()
    }
    // The public cache facade is an explicit host initializer. Root-aware
    // analyzer entry points prevalidate before they reach this same slot.
    pub(crate) fn bind_host_activation(
        &self,
        host: Arc<super::HostActivationContext>,
    ) -> Result<(), String> {
        let revision = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .revision;
        self.commit_host_activation(ValidatedHostActivation {
            host,
            revision,
            producer_revision: None,
        })
        .map_err(|error| error.to_string())
    }

    fn commit_host_activation(
        &self,
        validated: ValidatedHostActivation,
    ) -> Result<(), super::CatalogError> {
        let ValidatedHostActivation {
            host,
            revision,
            producer_revision,
        } = validated;
        let wanted = host.identity();
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if published.lifecycle.admission_closed()
            || published.revision != revision
            || producer_revision.is_some_and(|expected| {
                !published.current_producer() || published.producer_revision != Some(expected)
            })
        {
            let current = published.revision;
            drop(published);
            return Err(super::CatalogError::ActivationBindingConflict {
                field: "producer revision",
                committed: format!(
                    "analyzer generation changed (captured {revision}, current {current})"
                ),
            });
        }
        // Identity comparison and OnceLock::set are the complete commit. No
        // project validation, IO, callbacks or rejected-owner drops under L2.
        let rejected = self.host_activation.set(host).err();
        let accepted = rejected.is_none()
            || self
                .host_activation
                .get()
                .is_some_and(|pinned| pinned.identity() == wanted);
        drop(published);
        drop(rejected);
        if accepted {
            Ok(())
        } else {
            Err(super::CatalogError::ActivationBindingConflict {
                field: "host",
                committed: "analyzer activation context is immutable; construct a new analyzer for another approval authority".into(),
            })
        }
    }

    pub(crate) fn clear_dependency_activation(&self) {
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        published.data.completed_dependency_activation = None;
        if let Some(staged) = published.staged.as_mut() {
            staged.completed_dependency_activation = None;
        }
    }

    /// Reuse the activation retained on this analyzer generation, when it is
    /// complete or its incompleteness follows from recorded reads, and when
    /// the pre-discovery inputs, every recorded external read and the published
    /// snapshot still agree. Discovery may then return exactly the retained
    /// result, so it does not need to run again.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reuse_dependency_activation(
        &self,
        #[cfg(any(test, feature = "test-support"))] workspace_root: &Path,
        receipt: &ActivationPublicationReceipt<'_>,
        key: Option<&DependencyActivationKey>,
        cancellation: &CancellationToken,
        analyzer: &dyn IAnalyzer,
        catalog: &SemanticPackCatalog,
        ecosystems: &[crate::analyzer::DependencyPackEcosystem],
        finish: impl FnOnce(
            crate::analyzer::DependencyPackActivationOutcome,
        ) -> Option<
            Result<
                crate::analyzer::DependencyPackActivationOutcome,
                crate::analyzer::workspace::DependencyActivationRefusal,
            >,
        >,
    ) -> Option<
        Result<
            crate::analyzer::DependencyPackActivationOutcome,
            crate::analyzer::workspace::DependencyActivationRefusal,
        >,
    > {
        // Declared first so reverse drop order releases mutex guards before emitting.
        let mut miss = ActivationMissGuard::default();
        if cancellation.is_cancelled() {
            miss.record("tier1", None, "cancelled", None);
            return None;
        }
        let (retained, checked_evidence) = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            let (_, previous, retained) = miss.option(
                published.completed_dependency_activation.as_ref(),
                "tier1",
                None,
                "retained_absent",
            )?;
            let previous = &miss
                .option(previous.as_ref(), "tier1", None, "generation_key_absent")?
                .key;
            let outcome = &retained.outcome;
            // Project membership and project reads belong to this immutable analyzer
            // generation. Same-generation reuse therefore revalidates only the
            // external reads and the inputs keyed above.
            if miss.flag(
                cancellation.cancellation_observed(),
                "tier1",
                None,
                "cancelled",
                None,
            ) || miss.flag(
                published.producer_refused(),
                "tier1",
                None,
                "producer_refused",
                None,
            ) || miss.flag(
                key != Some(previous),
                "tier1",
                None,
                if crate::profiling::enabled() && key.is_none() {
                    "key_absent"
                } else {
                    "key_mismatch"
                },
                key.map(|candidate| (candidate, previous)),
            ) || miss.flag(
                !outcome
                    .ecosystems
                    .iter()
                    .map(|outcome| outcome.ecosystem)
                    .eq(ecosystems.iter().copied()),
                "tier1",
                None,
                "ecosystem_mismatch",
                None,
            ) || miss.flag(
                !published.captured_dependency_discoveries.is_empty(),
                "tier1",
                None,
                "discovery_changed",
                None,
            ) || miss.flag(
                !outcome.reusable_for_unchanged_inputs(),
                "tier1",
                None,
                "ecosystem_not_reusable",
                None,
            ) || miss.flag(
                !retained_snapshot_is_published(&published, retained),
                "tier1",
                None,
                "snapshot_not_published",
                None,
            ) {
                return None;
            }
            let mut checked_evidence = Vec::new();
            for ecosystem in &outcome.ecosystems {
                for language in ecosystem.ecosystem.languages() {
                    let evidence = miss.option(
                        published.dependency_evidence.get(language),
                        "tier1",
                        Some(ecosystem.ecosystem),
                        "language_evidence_absent",
                    )?;
                    checked_evidence.push((*language, Arc::clone(evidence)));
                }
            }
            (Arc::clone(retained), checked_evidence)
        };

        if miss.flag(
            cancellation.is_cancelled(),
            "tier1",
            None,
            "cancelled",
            None,
        ) || miss.flag(
            !verify_external_reads_unlocked(&checked_evidence),
            "tier1",
            None,
            "external_reads",
            None,
        ) {
            return None;
        }

        let (current_retained, previous, record_evidence) = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            let (_, previous, current_retained) = miss.option(
                published.completed_dependency_activation.as_ref(),
                "tier1_recheck",
                None,
                "retained_absent",
            )?;
            let previous = &miss
                .option(
                    previous.as_ref(),
                    "tier1_recheck",
                    None,
                    "generation_key_absent",
                )?
                .key;
            let outcome = &current_retained.outcome;
            if miss.flag(
                !Arc::ptr_eq(&retained, current_retained),
                "tier1_recheck",
                None,
                "retained_changed",
                None,
            ) || miss.flag(
                cancellation.cancellation_observed(),
                "tier1_recheck",
                None,
                "cancelled",
                None,
            ) || miss.flag(
                published.producer_refused(),
                "tier1_recheck",
                None,
                "producer_refused",
                None,
            ) || miss.flag(
                key != Some(previous),
                "tier1_recheck",
                None,
                if crate::profiling::enabled() && key.is_none() {
                    "key_absent"
                } else {
                    "key_mismatch"
                },
                key.map(|candidate| (candidate, previous)),
            ) || miss.flag(
                !outcome
                    .ecosystems
                    .iter()
                    .map(|outcome| outcome.ecosystem)
                    .eq(ecosystems.iter().copied()),
                "tier1_recheck",
                None,
                "ecosystem_mismatch",
                None,
            ) || miss.flag(
                !published.captured_dependency_discoveries.is_empty(),
                "tier1_recheck",
                None,
                "discovery_changed",
                None,
            ) || miss.flag(
                !outcome.reusable_for_unchanged_inputs(),
                "tier1_recheck",
                None,
                "ecosystem_not_reusable",
                None,
            ) || miss.flag(
                !retained_snapshot_is_published(&published, current_retained),
                "tier1_recheck",
                None,
                "snapshot_not_published",
                None,
            ) || miss.flag(
                !evidence_still_published(&published, &checked_evidence),
                "tier1_recheck",
                None,
                "evidence_changed",
                None,
            ) {
                return None;
            }
            (
                Arc::clone(current_retained),
                previous.clone(),
                published
                    .dependency_evidence
                    .values()
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        };
        for evidence in &record_evidence {
            analyzer.record_read_receipt(&evidence.project_read_keys);
        }
        // Catalog I/O and republication do not hold the publication owner.
        // The producer's revision still guards its final data-and-Read commit.
        republish_retained(
            receipt,
            &current_retained,
            &previous,
            catalog,
            "tier1",
            &mut miss,
            |outcome, _miss| finish(outcome),
        )
        .inspect(|outcome| {
            if outcome.is_ok() {
                #[cfg(any(test, feature = "test-support"))]
                record_activation_reuse(workspace_root, 0);
                crate::profiling::note("semantic_pack.reuse tier=1");
            }
        })
    }

    /// Short-circuit a queued Subset activation when a Full activation is
    /// already published on this generation and every ecosystem in the Subset
    /// still passes the Tier 1 reuse check at current receipts (#14705).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reuse_subset_dependency_activation(
        &self,
        #[cfg(any(test, feature = "test-support"))] workspace_root: &Path,
        receipt: &ActivationPublicationReceipt<'_>,
        full_same_generation_key: Option<&DependencyActivationKey>,
        cancellation: &CancellationToken,
        analyzer: &dyn IAnalyzer,
        catalog: &SemanticPackCatalog,
        ecosystems: &[crate::analyzer::DependencyPackEcosystem],
        finish: impl FnOnce(
            crate::analyzer::DependencyPackActivationOutcome,
        ) -> Option<
            Result<
                crate::analyzer::DependencyPackActivationOutcome,
                crate::analyzer::workspace::DependencyActivationRefusal,
            >,
        >,
    ) -> Option<
        Result<
            crate::analyzer::DependencyPackActivationOutcome,
            crate::analyzer::workspace::DependencyActivationRefusal,
        >,
    > {
        // Declared first so reverse drop order releases mutex guards before emitting.
        let mut miss = ActivationMissGuard::default();
        if cancellation.is_cancelled() {
            miss.record("subset", None, "cancelled", None);
            return None;
        }
        let (retained, checked_evidence) = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            let (_, previous, retained) = miss.option(
                published.completed_dependency_activation.as_ref(),
                "subset",
                None,
                "retained_absent",
            )?;
            let previous = &miss
                .option(previous.as_ref(), "subset", None, "generation_key_absent")?
                .key;
            if miss.flag(
                cancellation.cancellation_observed(),
                "subset",
                None,
                "cancelled",
                None,
            ) || miss.flag(
                published.producer_refused(),
                "subset",
                None,
                "producer_refused",
                None,
            ) || miss.flag(
                full_same_generation_key != Some(previous),
                "subset",
                None,
                if crate::profiling::enabled() && full_same_generation_key.is_none() {
                    "key_absent"
                } else {
                    "key_mismatch"
                },
                full_same_generation_key.map(|candidate| (candidate, previous)),
            ) || miss.flag(
                !retained_snapshot_is_published(&published, retained),
                "subset",
                None,
                "snapshot_not_published",
                None,
            ) || miss.flag(
                ecosystems.iter().any(|ecosystem| {
                    published
                        .captured_dependency_discoveries
                        .contains_key(ecosystem)
                }),
                "subset",
                None,
                "discovery_changed",
                None,
            ) {
                return None;
            }
            let mut checked_evidence = Vec::new();
            for ecosystem in ecosystems {
                miss.option(
                    retained
                        .outcome
                        .ecosystems
                        .iter()
                        .find(|entry| entry.ecosystem == *ecosystem)
                        .filter(|entry| entry.reusable_for_unchanged_inputs()),
                    "subset",
                    Some(*ecosystem),
                    "ecosystem_not_reusable",
                )?;
                for language in ecosystem.languages() {
                    let evidence = miss.option(
                        published.dependency_evidence.get(language),
                        "subset",
                        Some(*ecosystem),
                        "language_evidence_absent",
                    )?;
                    checked_evidence.push((*language, Arc::clone(evidence)));
                }
            }
            (Arc::clone(retained), checked_evidence)
        };

        if miss.flag(
            cancellation.is_cancelled(),
            "subset",
            None,
            "cancelled",
            None,
        ) || miss.flag(
            !verify_external_reads_unlocked(&checked_evidence),
            "subset",
            None,
            "external_reads",
            None,
        ) {
            return None;
        }

        let (current_retained, previous, subset_outcomes, record_evidence) = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            let (_, previous, current_retained) = miss.option(
                published.completed_dependency_activation.as_ref(),
                "subset_recheck",
                None,
                "retained_absent",
            )?;
            let previous = &miss
                .option(
                    previous.as_ref(),
                    "subset_recheck",
                    None,
                    "generation_key_absent",
                )?
                .key;
            if miss.flag(
                !Arc::ptr_eq(&retained, current_retained),
                "subset_recheck",
                None,
                "retained_changed",
                None,
            ) || miss.flag(
                cancellation.cancellation_observed(),
                "subset_recheck",
                None,
                "cancelled",
                None,
            ) || miss.flag(
                published.producer_refused(),
                "subset_recheck",
                None,
                "producer_refused",
                None,
            ) || miss.flag(
                full_same_generation_key != Some(previous),
                "subset_recheck",
                None,
                if crate::profiling::enabled() && full_same_generation_key.is_none() {
                    "key_absent"
                } else {
                    "key_mismatch"
                },
                full_same_generation_key.map(|candidate| (candidate, previous)),
            ) || miss.flag(
                !retained_snapshot_is_published(&published, current_retained),
                "subset_recheck",
                None,
                "snapshot_not_published",
                None,
            ) || miss.flag(
                ecosystems.iter().any(|ecosystem| {
                    published
                        .captured_dependency_discoveries
                        .contains_key(ecosystem)
                }),
                "subset_recheck",
                None,
                "discovery_changed",
                None,
            ) || miss.flag(
                !evidence_still_published(&published, &checked_evidence),
                "subset_recheck",
                None,
                "evidence_changed",
                None,
            ) {
                return None;
            }
            let mut subset_outcomes = Vec::with_capacity(ecosystems.len());
            for ecosystem in ecosystems {
                let outcome = miss.option(
                    current_retained
                        .outcome
                        .ecosystems
                        .iter()
                        .find(|entry| entry.ecosystem == *ecosystem)
                        .filter(|entry| entry.reusable_for_unchanged_inputs()),
                    "subset_recheck",
                    Some(*ecosystem),
                    "ecosystem_not_reusable",
                )?;
                subset_outcomes.push(outcome.clone());
            }
            let mut record_evidence = Vec::new();
            for ecosystem in ecosystems {
                for language in ecosystem.languages() {
                    if let Some(evidence) = published.dependency_evidence.get(language) {
                        record_evidence.push(Arc::clone(evidence));
                    }
                }
            }
            (
                Arc::clone(current_retained),
                previous.clone(),
                subset_outcomes,
                record_evidence,
            )
        };
        for evidence in &record_evidence {
            analyzer.record_read_receipt(&evidence.project_read_keys);
        }
        republish_retained(
            receipt,
            &current_retained,
            &previous,
            catalog,
            "subset",
            &mut miss,
            |outcome, _miss| {
                finish(crate::analyzer::DependencyPackActivationOutcome {
                    ecosystems: subset_outcomes,
                    ..outcome
                })
            },
        )
        .inspect(|outcome| {
            if outcome.is_ok() {
                #[cfg(any(test, feature = "test-support"))]
                record_activation_reuse(workspace_root, 0);
                crate::profiling::note("semantic_pack.reuse tier=1 subset=short_circuit");
            }
        })
    }

    /// Tier 1 for one ecosystem (#14705). When the activation's pre-discovery
    /// key equals the retained activation's, and that activation is the one
    /// published (or carried across a stale update), an ecosystem whose
    /// retained outcome is reusable for unchanged inputs, and whose published
    /// evidence's external reads still match, is replayed instead of discovered
    /// and prepared again. The other ecosystems run again, and Tier 2 then
    /// compares the finalized key.
    pub(crate) fn replay_ecosystem(
        &self,
        #[cfg(any(test, feature = "test-support"))] workspace_root: &Path,
        key: Option<&DependencyActivationKey>,
        ecosystem: crate::analyzer::DependencyPackEcosystem,
        analyzer: &dyn IAnalyzer,
    ) -> Option<ReplayedEcosystem> {
        // Declared first so reverse drop order releases mutex guards before emitting.
        let mut miss = ActivationMissGuard::default();
        #[derive(Clone, Copy)]
        enum ReplaySource {
            Completed,
            StaleCarried,
        }

        let (source, retained, checked_evidence) = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            let (source, previous, retained) = match &published.completed_dependency_activation {
                Some((_, previous, retained))
                    if retained_snapshot_is_published(&published, retained) =>
                {
                    (
                        ReplaySource::Completed,
                        &miss
                            .option(
                                previous.as_ref(),
                                "ecosystem",
                                Some(ecosystem),
                                "generation_key_absent",
                            )?
                            .key,
                        retained,
                    )
                }
                None => {
                    let carried = miss.option(
                        published.stale_carried_activation.as_ref(),
                        "ecosystem",
                        Some(ecosystem),
                        "carried_absent",
                    )?;
                    if miss.flag(
                        !carried
                            .snapshot
                            .active_models()
                            .activation_report()
                            .publication_diagnostics
                            .lock()
                            .expect("publication diagnostics lock")
                            .is_empty(),
                        "ecosystem",
                        Some(ecosystem),
                        "publication_diagnostics",
                        None,
                    ) {
                        return None;
                    }
                    (
                        ReplaySource::StaleCarried,
                        &miss
                            .option(
                                carried.same_generation_key.as_ref(),
                                "ecosystem",
                                Some(ecosystem),
                                "generation_key_absent",
                            )?
                            .key,
                        &carried.retained,
                    )
                }
                _ => {
                    miss.record("ecosystem", Some(ecosystem), "snapshot_not_published", None);
                    return None;
                }
            };
            if {
                let key_diff =
                    miss.option(key, "ecosystem", Some(ecosystem), "key_absent")? != previous;
                miss.flag(
                    key_diff,
                    "ecosystem",
                    Some(ecosystem),
                    if crate::profiling::enabled() && key.is_none() {
                        "key_absent"
                    } else {
                        "key_mismatch"
                    },
                    key.map(|candidate| (candidate, previous)),
                )
            } || miss.flag(
                published
                    .captured_dependency_discoveries
                    .contains_key(&ecosystem),
                "ecosystem",
                Some(ecosystem),
                "discovery_changed",
                None,
            ) {
                return None;
            }
            miss.option(
                retained
                    .outcome
                    .ecosystems
                    .iter()
                    .find(|outcome| outcome.ecosystem == ecosystem)
                    .filter(|outcome| outcome.reusable_for_unchanged_inputs()),
                "ecosystem",
                Some(ecosystem),
                "ecosystem_not_reusable",
            )?;
            let languages = ecosystem.languages();
            let mut checked_evidence = Vec::with_capacity(languages.len());
            for language in languages {
                let evidence = miss.option(
                    published.dependency_evidence.get(language),
                    "ecosystem",
                    Some(ecosystem),
                    "language_evidence_absent",
                )?;
                checked_evidence.push((*language, Arc::clone(evidence)));
            }
            (source, Arc::clone(retained), checked_evidence)
        };

        if !verify_external_reads_unlocked(&checked_evidence) {
            miss.record("ecosystem", Some(ecosystem), "external_reads", None);
            return None;
        }

        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let (previous, current_retained) =
            match (source, &published.completed_dependency_activation) {
                (ReplaySource::Completed, Some((_, previous, current_retained)))
                    if retained_snapshot_is_published(&published, current_retained) =>
                {
                    (
                        &miss
                            .option(
                                previous.as_ref(),
                                "ecosystem_recheck",
                                Some(ecosystem),
                                "generation_key_absent",
                            )?
                            .key,
                        current_retained,
                    )
                }
                (ReplaySource::Completed, Some(_)) => {
                    miss.record(
                        "ecosystem_recheck",
                        Some(ecosystem),
                        "snapshot_not_published",
                        None,
                    );
                    return None;
                }
                (ReplaySource::StaleCarried, None) => {
                    let carried = miss.option(
                        published.stale_carried_activation.as_ref(),
                        "ecosystem_recheck",
                        Some(ecosystem),
                        "carried_absent",
                    )?;
                    if miss.flag(
                        !carried
                            .snapshot
                            .active_models()
                            .activation_report()
                            .publication_diagnostics
                            .lock()
                            .expect("publication diagnostics lock")
                            .is_empty(),
                        "ecosystem_recheck",
                        Some(ecosystem),
                        "publication_diagnostics",
                        None,
                    ) {
                        return None;
                    }
                    (
                        &miss
                            .option(
                                carried.same_generation_key.as_ref(),
                                "ecosystem_recheck",
                                Some(ecosystem),
                                "generation_key_absent",
                            )?
                            .key,
                        &carried.retained,
                    )
                }
                (ReplaySource::Completed, None) | (ReplaySource::StaleCarried, Some(_)) => {
                    miss.record("ecosystem_recheck", Some(ecosystem), "source_changed", None);
                    return None;
                }
            };
        if miss.flag(
            !Arc::ptr_eq(&retained, current_retained),
            "ecosystem_recheck",
            Some(ecosystem),
            "retained_changed",
            None,
        ) || {
            let key_diff =
                miss.option(key, "ecosystem_recheck", Some(ecosystem), "key_absent")? != previous;
            miss.flag(
                key_diff,
                "ecosystem_recheck",
                Some(ecosystem),
                if crate::profiling::enabled() && key.is_none() {
                    "key_absent"
                } else {
                    "key_mismatch"
                },
                key.map(|candidate| (candidate, previous)),
            )
        } || miss.flag(
            published
                .captured_dependency_discoveries
                .contains_key(&ecosystem),
            "ecosystem_recheck",
            Some(ecosystem),
            "discovery_changed",
            None,
        ) || miss.flag(
            !evidence_still_published(&published, &checked_evidence),
            "ecosystem_recheck",
            Some(ecosystem),
            "evidence_changed",
            None,
        ) {
            return None;
        }
        let outcome = miss.option(
            current_retained
                .outcome
                .ecosystems
                .iter()
                .find(|outcome| outcome.ecosystem == ecosystem)
                .filter(|outcome| outcome.reusable_for_unchanged_inputs()),
            "ecosystem_recheck",
            Some(ecosystem),
            "ecosystem_not_reusable",
        )?;
        let languages = ecosystem.languages();
        let evidence = miss.option(
            published.dependency_evidence.get(&languages[0]),
            "ecosystem_recheck",
            Some(ecosystem),
            "language_evidence_absent",
        )?;
        analyzer.record_read_receipt(&evidence.project_read_keys);
        #[cfg(any(test, feature = "test-support"))]
        record_activation_reuse(workspace_root, 2);
        let replay = ReplayedEcosystem {
            outcome: outcome.clone(),
            evidence: (**evidence).clone(),
            rust_cargo_graph: (ecosystem == crate::analyzer::DependencyPackEcosystem::Cargo)
                .then(|| {
                    published
                        .activation_request
                        .as_ref()
                        .and_then(|inputs| inputs.rust_cargo_graph.clone())
                })
                .flatten(),
        };
        drop(published);
        if crate::profiling::enabled() {
            crate::profiling::note(format!(
                "semantic_pack.reuse tier=1 ecosystem={}",
                ecosystem.label()
            ));
        }
        Some(replay)
    }

    /// Tier 2 of #14705: republish the retained activation when a fresh
    /// discovery and preparation produced its finalized key. Unlike
    /// [`Self::reuse_dependency_activation`], the outcome need not be
    /// reusable for unchanged inputs, because nothing of it is replayed but
    /// the snapshot, and the key covers every input of the snapshot and
    /// what the ecosystems reported. The fresh discovery evidence replaces
    /// the published evidence, so later decisions verify the reads this
    /// discovery made.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn republish_equal_activation(
        &self,
        #[cfg(any(test, feature = "test-support"))] workspace_root: &Path,
        receipt: &ActivationPublicationReceipt<'_>,
        finalized_key: Option<&DependencyActivationKey>,
        same_generation_key: &mut Option<DependencyActivationKey>,
        is_full: bool,
        refreshed_ecosystems: &[crate::analyzer::DependencyPackEcosystem],
        activation_inputs: &ActivationInputs,
        dependency_request_evidence: &HashMap<
            crate::analyzer::DependencyPackEcosystem,
            super::DependencyRequestEvidence,
        >,
        dependency_evidence: &[DependencyEvidencePublication],
        cancellation: &CancellationToken,
        catalog: &SemanticPackCatalog,
        finish: impl FnOnce(
            crate::analyzer::DependencyPackActivationOutcome,
        ) -> Option<
            Result<
                crate::analyzer::DependencyPackActivationOutcome,
                crate::analyzer::workspace::DependencyActivationRefusal,
            >,
        >,
    ) -> Option<
        Result<
            crate::analyzer::DependencyPackActivationOutcome,
            crate::analyzer::workspace::DependencyActivationRefusal,
        >,
    > {
        // Declared first so reverse drop order releases mutex guards before emitting.
        let mut miss = ActivationMissGuard::default();
        let finalized_key = miss.option(finalized_key, "tier2", None, "key_absent")?;
        if cancellation.cancellation_observed() {
            miss.record("tier2", None, "cancelled", None);
            return None;
        }
        enum Tier2Candidate {
            Completed {
                retained: Arc<RetainedActivation>,
                retained_key: Arc<RetainedActivationKey>,
            },
            StaleCarried {
                carried: Box<StaleCarriedActivation>,
            },
        }
        let candidate = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if published.producer_refused() {
                miss.record("tier2", None, "producer_refused", None);
                return None;
            }
            if let Some((retained_key, _, retained)) =
                published.completed_dependency_activation.as_ref()
            {
                if miss.flag(
                    &retained_key.key != finalized_key,
                    "tier2",
                    None,
                    "key_mismatch",
                    Some((&retained_key.key, finalized_key)),
                ) || miss.flag(
                    !retained_snapshot_is_published(&published, retained),
                    "tier2",
                    None,
                    "snapshot_not_published",
                    None,
                ) {
                    return None;
                }
                Tier2Candidate::Completed {
                    retained: Arc::clone(retained),
                    retained_key: Arc::clone(retained_key),
                }
            } else {
                let carried = miss.option(
                    published.stale_carried_activation.as_ref(),
                    "tier2",
                    None,
                    "carried_absent",
                )?;
                if miss.flag(
                    !published
                        .stale_dependency_ecosystems
                        .iter()
                        .all(|stale| refreshed_ecosystems.contains(stale)),
                    "tier2",
                    None,
                    "stale_ecosystem",
                    None,
                ) || miss.flag(
                    &carried.finalized_key.key != finalized_key,
                    "tier2",
                    None,
                    "key_mismatch",
                    Some((&carried.finalized_key.key, finalized_key)),
                ) || miss.flag(
                    !carried
                        .snapshot
                        .active_models()
                        .activation_report()
                        .publication_diagnostics
                        .lock()
                        .expect("publication diagnostics lock")
                        .is_empty(),
                    "tier2",
                    None,
                    "publication_diagnostics",
                    None,
                ) {
                    return None;
                }
                Tier2Candidate::StaleCarried {
                    carried: Box::new(carried.clone()),
                }
            }
        };

        let (retained_ref, check_key) = match &candidate {
            Tier2Candidate::Completed {
                retained,
                retained_key,
            } => (retained, &retained_key.key),
            Tier2Candidate::StaleCarried { carried } => (&carried.retained, finalized_key),
        };
        let outcome = match republish_retained(
            receipt,
            retained_ref,
            check_key,
            catalog,
            "tier2",
            &mut miss,
            |outcome, _miss| finish(outcome),
        )? {
            Ok(outcome) => outcome,
            Err(refusal) => return Some(Err(refusal)),
        };
        if !matches!(
            outcome.runtime,
            Some(SemanticModelRuntimeOutcome::Ready { .. })
        ) {
            return Some(Ok(outcome));
        }
        let initial = receipt.identities().map(|(initial, _)| initial);
        let mut promoted_stale_carry = false;
        let displaced = {
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if published.producer_refused() {
                miss.record("tier2_recheck", None, "producer_refused", None);
                return None;
            }
            let displaced = match candidate {
                Tier2Candidate::Completed { retained, .. } => {
                    let (retained_key, _, current_retained) = miss.option(
                        published.completed_dependency_activation.as_ref(),
                        "tier2_recheck",
                        None,
                        "retained_absent",
                    )?;
                    if miss.flag(
                        !Arc::ptr_eq(&retained, current_retained),
                        "tier2_recheck",
                        None,
                        "retained_changed",
                        None,
                    ) || miss.flag(
                        &retained_key.key != finalized_key,
                        "tier2_recheck",
                        None,
                        "key_mismatch",
                        Some((&retained_key.key, finalized_key)),
                    ) || miss.flag(
                        !retained_snapshot_is_published(&published, current_retained),
                        "tier2_recheck",
                        None,
                        "snapshot_not_published",
                        None,
                    ) {
                        return None;
                    }
                    // Only a Full activation may adopt a new pre-discovery key here:
                    // a Subset can reinsert withdrawn host evidence via
                    // `merge_carried_activation_request`, so letting it overwrite the
                    // Full slot would hide that withdrawal (#15282).
                    if is_full
                        && let Some(key) = same_generation_key
                            .take()
                            .filter(|key| Some(key.observed) == initial)
                        && let Some((retained_key, slot, _)) =
                            published.completed_dependency_activation.as_mut()
                    {
                        let key = DependencyActivationKey {
                            binding: SelectedDependencyActivationBindingKey {
                                catalog: retained_key.key.binding.catalog.clone(),
                                ..key.binding
                            },
                            ..key
                        };
                        if slot.as_ref().is_none_or(|old| old.key != key) {
                            *slot = RetainedActivationKey::admit(key, &self.budget);
                        }
                    }
                    None
                }
                Tier2Candidate::StaleCarried { carried } => {
                    let current_carried = miss.option(
                        published.stale_carried_activation.as_ref(),
                        "tier2_recheck",
                        None,
                        "carried_absent",
                    )?;
                    if miss.flag(
                        !Arc::ptr_eq(&carried.retained, &current_carried.retained),
                        "tier2_recheck",
                        None,
                        "retained_changed",
                        None,
                    ) || miss.flag(
                        !published
                            .stale_dependency_ecosystems
                            .iter()
                            .all(|stale| refreshed_ecosystems.contains(stale)),
                        "tier2_recheck",
                        None,
                        "stale_ecosystem",
                        None,
                    ) || miss.flag(
                        &current_carried.finalized_key.key != finalized_key,
                        "tier2_recheck",
                        None,
                        "key_mismatch",
                        Some((&current_carried.finalized_key.key, finalized_key)),
                    ) {
                        return None;
                    }
                    // A Subset promotion may keep the carried Full pre-discovery key
                    // only when its own unmerged Full pre-discovery key still equals
                    // the carried one (#15282).
                    let adopted_same_gen_key = same_generation_key
                        .take()
                        .filter(|key| Some(key.observed) == initial)
                        .map(|key| DependencyActivationKey {
                            binding: SelectedDependencyActivationBindingKey {
                                catalog: finalized_key.binding.catalog.clone(),
                                ..key.binding
                            },
                            ..key
                        })
                        .filter(|key| {
                            is_full
                                || carried
                                    .same_generation_key
                                    .as_ref()
                                    .is_some_and(|carried_key| {
                                        DependencyActivationKey {
                                            binding: SelectedDependencyActivationBindingKey {
                                                catalog: finalized_key.binding.catalog.clone(),
                                                ..carried_key.key.binding.clone()
                                            },
                                            ..carried_key.key.clone()
                                        } == *key
                                    })
                        })
                        .and_then(|key| {
                            carried
                                .same_generation_key
                                .as_ref()
                                .filter(|old| old.key == key)
                                .cloned()
                                .or_else(|| RetainedActivationKey::admit(key, &self.budget))
                        });
                    let mut data = published
                        .staged
                        .take()
                        .unwrap_or_else(|| published.data.clone());
                    data.snapshot = Some(Arc::clone(&carried.snapshot));
                    data.activation_request = Some(activation_inputs.clone());
                    data.dependency_request_evidence = dependency_request_evidence.clone();
                    data.completed_dependency_activation = Some((
                        Arc::clone(&carried.finalized_key),
                        adopted_same_gen_key,
                        Arc::clone(&carried.retained),
                    ));
                    data.stale_carried_activation = None;
                    data.stale_dependency_ecosystems.clear();
                    for (languages, value) in dependency_evidence {
                        let value = Arc::new(value.clone());
                        for language in languages {
                            data.dependency_evidence
                                .insert(*language, Arc::clone(&value));
                        }
                    }
                    published.staged = Some(data);
                    let displaced = published.commit_staged_read(&carried.settled_read);
                    published.models_selected = carried.models_selected;
                    promoted_stale_carry = true;
                    Some(displaced)
                }
            };
            if !promoted_stale_carry {
                for (languages, value) in dependency_evidence {
                    let value = Arc::new(value.clone());
                    for language in languages {
                        published
                            .dependency_evidence
                            .insert(*language, Arc::clone(&value));
                    }
                }
            }
            displaced
        };
        drop(displaced);
        if promoted_stale_carry {
            self.publication_changed.notify_all();
            if let Some(graph) = &finalized_key.graph {
                self.remember_graph_identity(
                    graph_identity_memo_key(
                        &finalized_key.request,
                        "",
                        &finalized_key.binding.catalog,
                        graph,
                    ),
                    finalized_key.reexport_graph.clone(),
                );
            }
            let prepared = dependency_request_evidence
                .values()
                .flat_map(|entry| entry.evidence.iter().cloned())
                .collect::<Vec<_>>();
            self.record_prepared_dependency_evidence(prepared);
        }
        #[cfg(any(test, feature = "test-support"))]
        record_activation_reuse(workspace_root, 1);
        crate::profiling::note("semantic_pack.reuse tier=2");
        Some(Ok(outcome))
    }

    pub(crate) fn prepared_dependency_evidence(
        &self,
    ) -> Option<Vec<SemanticModelActivationEvidence>> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .prepared_dependency_evidence
            .as_ref()
            .map(|prepared| prepared.evidence.clone())
    }

    pub(crate) fn record_prepared_dependency_evidence(
        &self,
        mut evidence: Vec<SemanticModelActivationEvidence>,
    ) {
        evidence.sort();
        evidence.dedup();
        let charge = AllocationCharge::acquire(
            &self.budget,
            std::mem::size_of::<PreparedDependencyEvidence>()
                + 2 * std::mem::size_of::<usize>()
                + format!("{evidence:?}").len().saturating_mul(8),
        );
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if published.producer_refused() {
            return;
        }
        published.prepared_dependency_evidence = charge.is_charged().then(|| {
            Arc::new(PreparedDependencyEvidence {
                evidence,
                _charge: charge,
            })
        });
    }

    pub(crate) fn carry_selection_and_prepared_evidence_to(&self, next: &Self) {
        // Selection intent is not reusable evidence. Fresh caches created for
        // empty/nonempty transitions must retain it even when no reads carry.
        self.carry_catalog_selection_to(next);
        if let Some(mut evidence) = self.prepared_dependency_evidence() {
            let stale = next.stale_dependency_ecosystems();
            evidence.retain(|entry| {
                !stale
                    .iter()
                    .any(|ecosystem| entry.ecosystem == ecosystem.label())
            });
            next.record_prepared_dependency_evidence(evidence);
        }
    }

    fn carry_catalog_selection_to(&self, next: &Self) {
        if std::ptr::eq(self, next) {
            return;
        }
        let (source, capability) = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            (
                published.selected_catalog_source.clone(),
                published.selected_catalog_capability.clone(),
            )
        };
        let retired = {
            let mut published = next
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            // This construction-time carry precedes publication of the new
            // analyzer. A fresh model-free default is not a decision about the
            // carried source; real activation decisions remain generation-local.
            let retired = if source.is_some()
                && published.activation_read.as_ref().is_some_and(|read| {
                    read.source() == super::SemanticModelActivationReadSource::NotSelected
                }) {
                published.data.settled_read = None;
                published.bump_publication_seq();
                published.activation_read.take()
            } else {
                None
            };
            published.selected_catalog_source = source;
            published.selected_catalog_capability = capability;
            retired
        };
        drop(retired);
    }

    /// Carry the retained activation to `next` when stale ecosystems refuse
    /// carrying it whole, as the base a Subset refresh composes with (#14705
    /// 5d) and as a Tier 1/Tier 2 candidate once stale ecosystems are
    /// rediscovered. `next` keeps `snapshot = None` (`Pending`) until verified.
    pub(crate) fn carry_activation_for_subset_to(
        &self,
        next: &Self,
        checked: &Arc<ActiveSemanticModelSnapshot>,
        same_generation_key: Option<DependencyActivationKey>,
    ) {
        let previous = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let Some((finalized_key, old_same_generation_key, retained)) =
            &previous.completed_dependency_activation
        else {
            return;
        };
        if !retained_snapshot_is_published(&previous, retained) {
            return;
        }
        let Some(read) = &previous.settled_read else {
            return;
        };
        let Some(snapshot) = &previous.snapshot else {
            return;
        };
        if !Arc::ptr_eq(checked, snapshot) {
            return;
        }
        let same_generation_key = old_same_generation_key
            .as_ref()
            .filter(|key| same_generation_key.as_ref() == Some(&key.key))
            .cloned();
        let carried = StaleCarriedActivation {
            finalized_key: finalized_key.clone(),
            same_generation_key,
            settled_read: read.clone(),
            snapshot: Arc::clone(snapshot),
            models_selected: previous.models_selected,
            retained: Arc::clone(retained),
        };
        drop(previous);
        if let Some(graph) = &carried.finalized_key.key.graph {
            next.remember_graph_identity(
                graph_identity_memo_key(
                    &carried.finalized_key.key.request,
                    "",
                    &carried.finalized_key.key.binding.catalog,
                    graph,
                ),
                carried.finalized_key.key.reexport_graph.clone(),
            );
        }
        let mut published = next
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        debug_assert!(
            published.snapshot.is_none() && published.completed_dependency_activation.is_none()
        );
        published.stale_carried_activation = Some(carried);
    }

    pub(crate) fn has_carried_stale_activation_covering(
        &self,
        ecosystems: &[crate::analyzer::DependencyPackEcosystem],
    ) -> bool {
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let Some(carried) = published.stale_carried_activation.as_ref() else {
            return false;
        };
        ecosystems.iter().all(|ecosystem| {
            carried
                .retained
                .outcome
                .ecosystems
                .iter()
                .any(|entry| entry.ecosystem == *ecosystem)
        })
    }

    /// Peek at the activation a Subset refresh composes with without consuming
    /// `stale_carried_activation`, so Tier 2 can match against it before
    /// falling through to `acquire_active`.
    pub(crate) fn peek_subset_base(&self) -> Option<Arc<RetainedActivation>> {
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        match &published.completed_dependency_activation {
            Some((_, _, retained)) if retained_snapshot_is_published(&published, retained) => {
                Some(Arc::clone(retained))
            }
            _ => published
                .stale_carried_activation
                .as_ref()
                .map(|carried| Arc::clone(&carried.retained)),
        }
    }

    /// The activation a Subset refresh composes with: the retained activation
    /// when it is the one published on this generation, or else the one a
    /// stale update carried. Either one's outcomes for the ecosystems the
    /// Subset does not refresh are current. The carried one is taken.
    pub(crate) fn take_subset_base(&self) -> Option<Arc<RetainedActivation>> {
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let carried = published.stale_carried_activation.take();
        match &published.completed_dependency_activation {
            Some((_, _, retained)) if retained_snapshot_is_published(&published, retained) => {
                Some(Arc::clone(retained))
            }
            _ => carried.map(|carried| carried.retained),
        }
    }

    /// Carry the retained activation to `next` when its finalized key is
    /// equal. The same-generation key is carried too when `next`'s
    /// pre-discovery key equals it, so `next`'s first Full activation reuses.
    pub(crate) fn republish_matching_activation(
        &self,
        next: &Self,
        checked: &Arc<ActiveSemanticModelSnapshot>,
        key: Option<DependencyActivationKey>,
        same_generation_key: Option<DependencyActivationKey>,
        inputs: ActivationInputs,
    ) {
        // Declared first so reverse drop order releases mutex guards before emitting.
        let mut miss = ActivationMissGuard::default();
        let Some(key) = key else {
            miss.record("republish", None, "key_absent", None);
            return;
        };
        let previous = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let Some((old_key, old_same_generation_key, retained)) =
            &previous.completed_dependency_activation
        else {
            miss.record("republish", None, "retained_absent", None);
            return;
        };
        let same_generation_key = old_same_generation_key
            .as_ref()
            .filter(|key| same_generation_key.as_ref() == Some(&key.key))
            .cloned();
        let outcome = &retained.outcome;
        // Nothing stale was rediscovered, so the carried ecosystems report
        // exactly the retained outcomes.
        let key = key.with_outcomes(&outcome.ecosystems);
        if old_key.key != key {
            miss.record(
                "republish",
                None,
                "key_mismatch",
                Some((&old_key.key, &key)),
            );
            return;
        }
        let Some(read) = &previous.settled_read else {
            miss.record("republish", None, "read_absent", None);
            return;
        };
        let read = read.clone();
        let Some(snapshot) = &previous.snapshot else {
            miss.record("republish", None, "snapshot_absent", None);
            return;
        };
        if !Arc::ptr_eq(checked, snapshot) {
            miss.record("republish", None, "snapshot_mismatch", None);
            return;
        }
        if !matches!(&outcome.runtime, Some(SemanticModelRuntimeOutcome::Ready { snapshot: active, .. }) if Arc::ptr_eq(snapshot, active))
        {
            miss.record("republish", None, "runtime_snapshot_mismatch", None);
            return;
        }
        if let Some(graph) = &key.graph {
            next.remember_graph_identity(
                graph_identity_memo_key(&key.request, "", &key.binding.catalog, graph),
                key.reexport_graph.clone(),
            );
        }
        let mut published = next
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let mut data = published.data.clone();
        data.snapshot = Some(Arc::clone(snapshot));
        data.activation_request = Some(inputs);
        data.completed_dependency_activation = Some((
            Arc::clone(old_key),
            same_generation_key,
            Arc::clone(retained),
        ));
        published.models_selected = previous.models_selected;
        published.staged = Some(data);
        drop(published);
        drop(previous);
        next.complete_activation(read);
    }

    /// Keep the reuse proof and its publication under the same mutex.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn retain_dependency_activation(
        &self,
        receipt: &ActivationPublicationReceipt<'_>,
        same_generation_key: Option<DependencyActivationKey>,
        finalized_key: Option<DependencyActivationKey>,
        outcome: &crate::analyzer::DependencyPackActivationOutcome,
        catalog: &SemanticPackCatalog,
        publication_catalog: Option<&super::SemanticPackCatalogCacheIdentity>,
    ) {
        if !matches!(
            &outcome.runtime,
            Some(SemanticModelRuntimeOutcome::Ready { .. })
        ) || outcome.ecosystems.iter().any(|ecosystem| {
            ecosystem.discovery.cancelled
                || ecosystem
                    .preparation
                    .as_ref()
                    .is_some_and(|preparation| preparation.cancelled)
        }) {
            return;
        }
        let Some(finalized_key) = finalized_key else {
            return;
        };
        let (initial, expected) = match receipt.identities() {
            Some(receipt) => receipt,
            None => {
                let Some(identity) = publication_catalog else {
                    return;
                };
                (*identity, Some(*identity))
            }
        };
        let Some(identity) = expected else {
            return;
        };
        if finalized_key.observed != identity {
            return;
        }
        // Kept for every outcome: whole reuse also requires the outcome to be
        // reusable, and a single reusable ecosystem replays under it.
        let same_generation_key = same_generation_key.filter(|key| key.observed == initial);
        // Both keys name the catalog content as it is after this activation's
        // own writes. Read it before the publication lock, because it takes the
        // catalog locks itself; the final check below rejects any write that
        // came between this read and the insert.
        let Ok(content) = catalog.content_identity() else {
            return;
        };
        let finalized_key = DependencyActivationKey {
            binding: SelectedDependencyActivationBindingKey {
                catalog: content.clone(),
                ..finalized_key.binding
            },
            observed: identity,
            ..finalized_key
        };
        let same_generation_key = same_generation_key.map(|key| DependencyActivationKey {
            binding: SelectedDependencyActivationBindingKey {
                catalog: content,
                ..key.binding
            },
            observed: identity,
            ..key
        });
        // Estimate the owned metadata as the existing model/receipt caches do:
        // Debug expands strings and nested collections. Allow eight bytes per
        // rendered byte for inline elements of short-string/path collections.
        // Runtime Ready's Arc backings are already charged by the publication
        // and are not copied.
        let retained_bytes = std::mem::size_of_val(outcome)
            + brokk_bifrost_core::allocation_size::allocation_size(std::mem::size_of_val(
                outcome.ecosystems.as_slice(),
            ))
            + format!("{:?}", outcome.ecosystems).len().saturating_mul(8);
        // The budget's own admission decides: it reclaims evictable entries
        // and refuses when the charge still does not fit. An admitted charge is
        // held until the retained activation drops.
        let charge = AllocationCharge::acquire(&self.budget, retained_bytes);
        let Some(finalized_key) = charge
            .is_charged()
            .then(|| RetainedActivationKey::admit(finalized_key, &self.budget))
            .flatten()
        else {
            RETAINED_ACTIVATION_REFUSALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::profiling::note_with(|| {
                format!(
                    "semantic_pack.retention_refused reason=budget charged={retained_bytes} capacity={} accounted={} required={}",
                    self.budget.capacity_bytes(),
                    self.budget.accounted_bytes(),
                    self.budget.process_required_bytes()
                )
            });
            return;
        };
        let same_generation_key =
            same_generation_key.and_then(|key| RetainedActivationKey::admit(key, &self.budget));
        let Some(SemanticModelRuntimeOutcome::Ready { snapshot, .. }) = &outcome.runtime else {
            return;
        };
        // Only durable packs can be collected. Session packs (embedded and
        // ephemeral workspace models) live in the catalog handle's memory and
        // are not catalog_packs rows, so they have nothing to lease.
        let mut digests = snapshot
            .active_models()
            .shards
            .iter()
            .filter(|shard| {
                shard.metadata.source_kind.shard_database()
                    == crate::analyzer::store::active_models::CatalogShardDatabase::Durable
            })
            .map(|shard| shard.manifest.content_sha256.clone())
            .collect::<Vec<_>>();
        digests.sort_unstable();
        digests.dedup();
        let mut leases = Vec::with_capacity(digests.len());
        for digest in digests {
            match catalog.lease(&digest, "retained-activation", RETAINED_ACTIVATION_LEASE) {
                Ok(lease) => leases.push(lease.into_token(digest)),
                // A pack that cannot be leased may be collected under the
                // retained snapshot, so the activation is not retained.
                Err(_) => {
                    release_retention_leases(catalog, &leases);
                    return;
                }
            }
        }
        let retained = Arc::new(RetainedActivation {
            outcome: outcome.clone(),
            _charge: charge,
            leases,
            leased_until: std::sync::Mutex::new(
                std::time::Instant::now() + RETAINED_ACTIVATION_LEASE,
            ),
        });
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let unstored = Arc::clone(&retained);
        let stored = if published.producer_refused() {
            false
        } else {
            catalog
                .with_cache_identity(|current| {
                    let store = finalized_key.key.observed == current;
                    if store {
                        let mut data = published
                            .staged
                            .take()
                            .unwrap_or_else(|| published.data.clone());
                        data.completed_dependency_activation =
                            Some((finalized_key, same_generation_key, retained));
                        published.staged = Some(data);
                    }
                    store
                })
                .unwrap_or(false)
        };
        drop(published);
        if !stored {
            release_retention_leases(catalog, &unstored.leases);
        }
    }

    /// Preserve selection intent when the candidate could not verify its
    /// predecessor's model publication.
    pub(crate) fn mark_models_selected(&self) {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .models_selected = true;
    }

    pub(crate) fn models_selected(&self) -> bool {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .models_selected
    }

    pub(crate) fn install_carried_dependency_evidence(
        &self,
        models_selected: bool,
        evidence: Vec<(
            Language,
            Arc<crate::analyzer::semantic_model::DependencyDiscoveryEvidence>,
        )>,
        mut stale: Vec<crate::analyzer::DependencyPackEcosystem>,
        old_request: Option<ActivationInputs>,
        activated: Option<Vec<crate::analyzer::DependencyPackEcosystem>>,
        request_evidence: HashMap<
            crate::analyzer::DependencyPackEcosystem,
            DependencyRequestEvidence,
        >,
    ) {
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        for (language, value) in evidence {
            published
                .dependency_evidence
                .entry(language)
                .or_insert(value);
        }
        stale.retain(|ecosystem| {
            !ecosystem
                .languages()
                .iter()
                .all(|language| published.dependency_evidence.contains_key(language))
        });
        for (ecosystem, evidence) in request_evidence {
            if !stale.contains(&ecosystem)
                && ecosystem
                    .languages()
                    .iter()
                    .all(|language| published.dependency_evidence.contains_key(language))
            {
                published
                    .dependency_request_evidence
                    .entry(ecosystem)
                    .or_insert(evidence);
            }
        }
        // Selection survives invalidation; only reusable evidence is filtered.
        let models_selected = models_selected
            || old_request
                .as_ref()
                .is_some_and(|inputs| request_selects_semantic_models(&inputs.request));
        let carried_request = old_request.map(|mut inputs| {
            inputs.preparation_failures.retain(|failure| {
                !stale.iter().any(|ecosystem| {
                    ecosystem.languages().iter().any(|language| {
                        language.config_label() == failure.dependency.evidence.language
                    })
                })
            });
            inputs.request.evidence.retain(|entry| {
                !stale
                    .iter()
                    .any(|ecosystem| ecosystem.label() == entry.ecosystem)
            });
            inputs
                .request
                .approximate_standard_libraries
                .retain(|entry| {
                    !stale
                        .iter()
                        .any(|ecosystem| ecosystem.label() == entry.ecosystem)
                });
            if stale.contains(&crate::analyzer::DependencyPackEcosystem::Cargo) {
                inputs.rust_cargo_graph = None;
            }
            inputs
        });
        if published.activation_request.is_none() {
            if published.models_selected != models_selected {
                published.models_selected = models_selected;
                published.bump_publication_seq();
            }
            published.activation_request = carried_request;
            if models_selected
                && published.snapshot.is_none()
                && published.activation_read.as_ref().is_some_and(|read| {
                    matches!(read.status(), super::SemanticModelOverlayStatus::NoModels)
                })
            {
                published.activation_read = None;
                published.data.settled_read = None;
                published.bump_publication_seq();
            }
        }
        published.stale_dependency_ecosystems = stale;
        published.requires_whole_dependency_refresh = activated.is_none();
        published.activated_dependency_ecosystems = activated;
    }

    pub(crate) fn carried_activation_request(&self) -> Option<SemanticModelActivationRequest> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .activation_request
            .clone()
            .map(|inputs| inputs.request)
    }

    pub(crate) fn capture_pending_publication(&self) -> PendingDependencyPublication {
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        PendingDependencyPublication {
            snapshot: published.snapshot.clone(),
            inputs: published.activation_request.clone(),
            evidence: published.dependency_evidence.clone(),
            contributions: published.dependency_request_evidence.clone(),
        }
    }

    pub(crate) fn dependency_request_evidence(
        &self,
    ) -> HashMap<crate::analyzer::DependencyPackEcosystem, DependencyRequestEvidence> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .dependency_request_evidence
            .clone()
    }

    pub(crate) fn carried_activation_inputs(&self) -> Option<ActivationInputs> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .activation_request
            .clone()
    }

    pub(crate) fn store_captured_dependency_discovery(
        &self,
        ecosystem: crate::analyzer::DependencyPackEcosystem,
        discovery: crate::analyzer::semantic_model::CapturedDependencyDiscovery,
    ) {
        assert!(!discovery.outcome.cancelled);
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if published.producer_refused() {
            return;
        }
        published
            .captured_dependency_discoveries
            .insert(ecosystem, discovery);
    }

    /// Whether a finished, uncancelled discovery of this ecosystem is waiting
    /// for the activation stage to take it.
    pub(crate) fn captured_dependency_discovery_is_complete(
        &self,
        ecosystem: crate::analyzer::DependencyPackEcosystem,
    ) -> bool {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .captured_dependency_discoveries
            .get(&ecosystem)
            .is_some_and(|captured| captured.outcome.complete && !captured.outcome.cancelled)
    }

    pub(crate) fn take_captured_dependency_discovery(
        &self,
        ecosystem: crate::analyzer::DependencyPackEcosystem,
    ) -> Option<crate::analyzer::semantic_model::CapturedDependencyDiscovery> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .captured_dependency_discoveries
            .remove(&ecosystem)
    }

    pub(crate) fn activated_dependency_ecosystems(
        &self,
    ) -> Option<Vec<crate::analyzer::DependencyPackEcosystem>> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .activated_dependency_ecosystems
            .clone()
    }

    pub(crate) fn requires_whole_dependency_refresh(&self) -> bool {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .requires_whole_dependency_refresh
    }

    pub(crate) fn stale_dependency_ecosystems(
        &self,
    ) -> Vec<crate::analyzer::DependencyPackEcosystem> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .stale_dependency_ecosystems
            .clone()
    }

    pub(crate) fn new(budget: &RetentionBudget) -> Self {
        Self::new_with_host_binding(
            budget,
            std::sync::OnceLock::new(),
            Some(super::SemanticModelActivationRead::not_selected()),
        )
    }

    fn new_with_host_binding(
        budget: &RetentionBudget,
        host_activation: std::sync::OnceLock<Arc<super::HostActivationContext>>,
        initial: Option<super::SemanticModelActivationRead>,
    ) -> Self {
        let activation_read = initial.map(|read| {
            let charge = AllocationCharge::acquire_required_with_control(
                budget,
                read.retained_status_bytes(),
            );
            read.with_retention_charge(charge)
        });
        Self {
            host_activation,
            values: BudgetedValueCache::new(budget.region("semantic_models", None)),
            presence_memo: budget.region("semantic_models.presence_memo", None),
            constructor_index: budget
                .region_with_byte_cap("semantic_models.constructor_index", 32 * 1024 * 1024),
            budget: budget.clone(),
            published: Arc::new(Mutex::new(PublishedSemanticModelState {
                data: SemanticModelPublicationData {
                    settled_read: activation_read.clone(),
                    ..Default::default()
                },
                activation_read,
                ..Default::default()
            })),
            publication_changed: Arc::new(std::sync::Condvar::new()),
            activation: Arc::new(ActivationGate::default()),
            #[cfg(test)]
            persistence_wait_observer: Mutex::new(None),
            #[cfg(test)]
            python_commit_admitted: Mutex::new(None),
            #[cfg(test)]
            admission_observer: Mutex::new(None),
            #[cfg(any(test, feature = "test-support"))]
            acquisition_observer: Mutex::new(None),
            explicit_selection_generation: std::sync::atomic::AtomicU64::new(0),
            #[cfg(any(test, feature = "test-support"))]
            activation_selections: std::sync::atomic::AtomicU64::new(0),
            inventory_store: std::sync::OnceLock::new(),
            graph_identities: Mutex::new(VecDeque::new()),
        }
    }

    pub(crate) fn clone_for_pack_activation(&self) -> Self {
        let mut next =
            Self::new_with_host_binding(&self.budget, self.host_activation.clone(), None);
        self.carry_catalog_selection_to(&next);
        if let Some(store) = self.native_inventory_store() {
            next.bind_inventory_store(&store);
        }
        // Finalized Cargo keys need the verified graph identity. Each runtime
        // gets its own memo queue, sharing only its charged immutable entries.
        next.graph_identities = Mutex::new(
            self.graph_identities
                .lock()
                .expect("graph identity memo mutex poisoned")
                .clone(),
        );
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        next.published = Arc::new(Mutex::new(PublishedSemanticModelState {
            // Pending substitution and verified reuse can read the previous
            // selection. Republication collects diagnostics separately, and
            // this candidate owns an independent activation lifecycle so
            // speculative updates never retire the source owner (#13570, #14377).
            data: published.data.clone(),
            staged: None,
            selected_catalog_source: published.selected_catalog_source.clone(),
            staged_catalog_source: None,
            selected_catalog_capability: published.selected_catalog_capability.clone(),
            staged_catalog_capability: None,
            activation_read: published.activation_read.clone(),
            models_selected: published.models_selected,
            publication_seq: published.publication_seq,
            python_runtime_completion_seq: published.python_runtime_completion_seq,
            pending_python_runtime_completion: published.pending_python_runtime_completion.clone(),
            revision: 0,
            candidate_stage: 0,
            lifecycle: ActivationOwnerLifecycle::Armed,
            producer_revision: None,
            producer_cancellation: None,
            persistence_predecessors: Vec::new(),
            persistence_predecessors_charge: None,
            captured_dependency_discoveries: published.captured_dependency_discoveries.clone(),
            // Share the immutable evidence and its one allocation charge. A
            // replacement owns a separate allocation and charge.
            prepared_dependency_evidence: published.prepared_dependency_evidence.clone(),
        }));
        next
    }

    /// Publications are generation-local; immutable host authority belongs
    /// to the entire analyzer lifetime, including a generation with no models.
    pub(crate) fn new_for_updated_snapshot(&self, budget: &RetentionBudget) -> Self {
        let initial = self
            .current_activation_read()
            .filter(|read| read.source() == super::SemanticModelActivationReadSource::NotSelected);
        let next = Self::new_with_host_binding(budget, self.host_activation.clone(), initial);
        self.carry_catalog_selection_to(&next);
        next
    }

    fn remembered_graph_identity(&self, key: &str) -> Option<String> {
        self.graph_identities
            .lock()
            .expect("graph identity memo mutex poisoned")
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| entry.identity.clone())
    }

    fn remember_graph_identity(&self, key: String, identity: String) {
        let charge = AllocationCharge::acquire(
            &self.budget,
            std::mem::size_of::<GraphIdentityMemo>()
                + 2 * std::mem::size_of::<usize>()
                + brokk_bifrost_core::allocation_size::allocation_size(key.capacity())
                + brokk_bifrost_core::allocation_size::allocation_size(identity.capacity()),
        );
        if !charge.is_charged() {
            return;
        }
        let mut memo = self
            .graph_identities
            .lock()
            .expect("graph identity memo mutex poisoned");
        if memo.iter().any(|entry| entry.key == key) {
            return;
        }
        if memo.len() == GRAPH_IDENTITY_MEMO_ENTRIES {
            memo.pop_front();
        }
        memo.push_back(Arc::new(GraphIdentityMemo {
            key,
            identity,
            _charge: charge,
        }));
    }

    pub(crate) fn bind_inventory_store(&self, store: &Arc<AnalyzerStore>) {
        let bound = self.inventory_store.get_or_init(|| Arc::downgrade(store));
        assert!(
            std::sync::Weak::ptr_eq(bound, &Arc::downgrade(store)),
            "one analyzer snapshot cache belongs to one native store"
        );
    }

    pub(crate) fn native_inventory_store(&self) -> Option<Arc<AnalyzerStore>> {
        self.inventory_store
            .get()
            .and_then(std::sync::Weak::upgrade)
    }

    /// Retain discovery evidence for trace tests without invoking discovery
    /// from the query path.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn retain_dependency_discovery_evidence(
        &self,
        languages: &[Language],
        evidence: crate::analyzer::semantic_model::DependencyDiscoveryEvidence,
    ) {
        let evidence = Arc::new(evidence);
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        for language in languages {
            published
                .dependency_evidence
                .insert(*language, Arc::clone(&evidence));
        }
    }
    pub(crate) fn dependency_discovery_evidence(
        &self,
        language: Language,
    ) -> Option<Arc<crate::analyzer::semantic_model::DependencyDiscoveryEvidence>> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .dependency_evidence
            .get(&language)
            .cloned()
    }

    /// The retained status of every ecosystem whose published discovery
    /// evidence carries one.
    pub(crate) fn retained_ecosystem_statuses(
        &self,
    ) -> Vec<(
        crate::analyzer::DependencyPackEcosystem,
        Arc<crate::analyzer::semantic_model::RetainedEcosystemStatus>,
    )> {
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        crate::analyzer::DependencyPackEcosystem::ALL
            .iter()
            .filter_map(|ecosystem| {
                let evidence = published
                    .dependency_evidence
                    .get(ecosystem.languages().first()?)?;
                Some((*ecosystem, evidence.retained_status.clone()?))
            })
            .collect()
    }

    /// A producer's own failed runtime preparation withdraws proof as part of
    /// its paired commit; it does not supersede itself with a new revision.
    pub(crate) fn withdraw_dependency_pack_state_in_activation(&self, languages: &[Language]) {
        let mut next = {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if !published.current_producer() {
                return;
            }
            published.data.clone()
        };
        next.snapshot = None;
        next.settled_read = None;
        next.completed_dependency_activation = None;
        for language in languages {
            next.dependency_evidence.remove(language);
        }
        next.dependency_request_evidence.retain(|ecosystem, _| {
            !ecosystem
                .languages()
                .iter()
                .any(|language| languages.contains(language))
        });
        if let Some(inputs) = &mut next.activation_request {
            inputs.preparation_failures.retain(|failure| {
                !languages
                    .iter()
                    .any(|language| language.config_label() == failure.dependency.evidence.language)
            });
        }
        next.charge_metadata(&self.budget);
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if published.current_producer() {
            published.staged = Some(next);
        }
    }

    pub(crate) fn invalidate_dependency_pack_state(&self, languages: &[Language]) -> bool {
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if published.lifecycle.admission_closed() {
            return false;
        }
        published.revision = published
            .revision
            .checked_add(1)
            .expect("semantic-model binding revision space exhausted");
        let cancellation = published.producer_cancellation.clone();
        let staged = (
            published.staged.take(),
            published.staged_catalog_source.take(),
            published.staged_catalog_capability.take(),
        );
        published.completed_dependency_activation = None;
        published.prepared_dependency_evidence = None;
        let activation_read_changed = published.activation_read.take().is_some();
        published.data.settled_read = None;
        let mut evidence_changed = false;
        for language in languages {
            evidence_changed |= published.dependency_evidence.remove(language).is_some();
        }
        published
            .dependency_request_evidence
            .retain(|ecosystem, _| {
                !ecosystem
                    .languages()
                    .iter()
                    .any(|language| languages.contains(language))
            });
        if let Some(inputs) = &mut published.activation_request {
            inputs.preparation_failures.retain(|failure| {
                !languages
                    .iter()
                    .any(|language| language.config_label() == failure.dependency.evidence.language)
            });
        }
        let snapshot_changed = published.snapshot.take().is_some();
        if snapshot_changed || languages.contains(&Language::Python) {
            published.pending_python_runtime_completion = None;
        }
        if snapshot_changed || activation_read_changed {
            published.bump_publication_seq();
        }
        if snapshot_changed {
            // The live models are withdrawn until a replacement publishes, and
            // the replacement may be deferred or fail: retire memos now
            // (#14817).
            brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
        }
        drop(published);
        drop(staged);
        self.publication_changed.notify_all();
        if let Some(cancellation) = cancellation {
            cancellation.cancel();
        }
        evidence_changed || snapshot_changed
    }

    /// Publish `snapshot` as a model activation would, for tests that must
    /// place a publication at an exact point of a request.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn publish_snapshot_for_test(&self, snapshot: &Arc<ActiveSemanticModelSnapshot>) {
        let displaced = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .install_snapshot(snapshot);
        drop(displaced);
        self.publication_changed.notify_all();
    }

    pub(crate) fn snapshot(&self) -> Option<Arc<ActiveSemanticModelSnapshot>> {
        self.published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .snapshot
            .as_ref()
            .map(Arc::clone)
    }

    pub(crate) fn overlay_read(
        &self,
        query_override: Option<Option<Arc<SemanticModelOverlay>>>,
    ) -> SemanticModelOverlayRead {
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let overlay = query_override.unwrap_or_else(|| {
            published
                .snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.overlay())
        });
        if let Some(overlay) = overlay {
            SemanticModelOverlayRead::Published(overlay)
        } else {
            // Missing proof is unknown even when the previous selection was
            // empty. Delegate both absent-owner Pending and settled owner Read
            // states through the one Read-owned mapping.
            match &published.activation_read {
                Some(read) => read.overlay_read_without_published_overlay(),
                None => super::SemanticModelActivationRead::pending(None).overlay_read(),
            }
        }
    }

    /// Sample the effective overlay, snapshot, activation read, and per-analyzer
    /// live publication sequence atomically under one mutex acquisition (#15503).
    /// Returns `unpinned_pub_seq == Some(seq)` only when the caller reads live
    /// unpinned state from this analyzer's cache (never when pinned by an
    /// active query snapshot/overlay override).
    pub(crate) fn memo_view_state(
        &self,
        query_overlay_read: Option<SemanticModelOverlayRead>,
        query_overlay: Option<Option<Arc<SemanticModelOverlay>>>,
        query_snapshot: Option<Option<Arc<ActiveSemanticModelSnapshot>>>,
        query_input: Option<super::SemanticModelInput>,
    ) -> (
        SemanticModelOverlayRead,
        Option<Arc<ActiveSemanticModelSnapshot>>,
        Option<u64>,
        Option<super::SemanticModelActivationRead>,
    ) {
        // A frozen read, snapshot and activation input are a complete view.
        // A frozen absent overlay without a frozen read still needs live status.
        if let (Some(snapshot), Some(input)) = (&query_snapshot, &query_input) {
            let overlay = query_overlay_read.clone().or_else(|| {
                query_overlay
                    .as_ref()
                    .and_then(|overlay| overlay.clone())
                    .map(SemanticModelOverlayRead::Published)
            });
            if let Some(overlay) = overlay {
                return (
                    overlay,
                    snapshot.clone(),
                    None,
                    input.activation_read().cloned(),
                );
            }
        }
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let reads_live_snapshot = query_snapshot.is_none();
        let reads_live_overlay = query_overlay_read.is_none() && query_overlay.is_none();
        let overlay = query_overlay_read.unwrap_or_else(|| {
            let overlay = query_overlay.unwrap_or_else(|| {
                published
                    .snapshot
                    .as_ref()
                    .and_then(|snapshot| snapshot.overlay())
            });
            if let Some(overlay) = overlay {
                SemanticModelOverlayRead::Published(overlay)
            } else {
                match &published.activation_read {
                    Some(read) => read.overlay_read_without_published_overlay(),
                    None => super::SemanticModelActivationRead::pending(None).overlay_read(),
                }
            }
        });
        let snapshot = match query_snapshot {
            Some(pinned) => pinned,
            None => published.snapshot.clone(),
        };
        let unpinned_pub_seq =
            (reads_live_snapshot || reads_live_overlay).then_some(published.publication_seq);
        let input_read = query_input
            .as_ref()
            .and_then(|input| input.activation_read());
        let read = if query_input.is_some() {
            input_read
        } else {
            published.activation_read.as_ref()
        };
        // Retain the exact Read under the publication lock. Its immutable
        // snapshot and status travel together when the caller computes the
        // recorded model digest after releasing the lock.
        let read = match read {
            Some(read) => Some(read.clone()),
            None if query_input.is_none() => Some(super::SemanticModelActivationRead::pending(
                snapshot.clone(),
            )),
            None => None,
        };
        (overlay, snapshot, unpinned_pub_seq, read)
    }

    fn publish_overlay(
        &self,
        analyzer: &dyn IAnalyzer,
        activation: OverlayActivation<'_>,
        active: &Arc<ResolvedActiveSemanticModels>,
        dependency_evidence: Option<&[DependencyEvidencePublication]>,
        runtime_artifacts: RuntimeArtifactPublication<'_>,
        cancellation: &CancellationToken,
    ) -> Result<Arc<ActiveSemanticModelSnapshot>, SemanticModelOverlayBuildError> {
        let OverlayActivation {
            request,
            rust_cargo_graph,
        } = activation;
        let RuntimeArtifactPublication {
            dependency_publication,
            pending_languages,
            pending_previous,
            jdk_artifacts_by_configured_home,
            python_runtime,
            prepared_python,
            withdrawn_dependency_languages,
        } = runtime_artifacts;
        let has_python = python_runtime.is_some() || prepared_python.is_some();
        let publication_kind = dependency_publication.map(|selection| selection.kind);
        let _scope = crate::profiling::scope("semantic_pack.publish_overlay");
        {
            let published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if published.producer_refused() {
                return Err(SemanticModelOverlayBuildError::Cancelled);
            }
            // A replacement invalidates its staged Full proof. The committed
            // triple remains intact until the Data+Read revision commit.
            if dependency_publication.is_none()
                && withdrawn_dependency_languages.is_empty()
                && dependency_evidence.is_none()
                && jdk_artifacts_by_configured_home.is_none()
                && !has_python
                && let Some(snapshot) = published.snapshot.as_ref()
                && Arc::ptr_eq(snapshot.active_models(), active)
                && snapshot.rust_cargo_graph() == rust_cargo_graph
            {
                let snapshot = Arc::clone(snapshot);
                let mut next = dependency_publication.map_or_else(
                    || published.data.clone(),
                    |selection| selection.data.clone(),
                );
                next.completed_dependency_activation = None;
                next.activation_request = Some(ActivationInputs {
                    request: request.clone(),
                    rust_cargo_graph: rust_cargo_graph.cloned(),
                    preparation_failures: active.preparation_failures().to_vec(),
                });
                drop(published);
                next.charge_metadata(&self.budget);
                let mut published = self
                    .published
                    .lock()
                    .expect("semantic-model publication mutex poisoned");
                if published.producer_refused() {
                    return Err(SemanticModelOverlayBuildError::Cancelled);
                }
                published.staged = Some(next);
                return Ok(snapshot);
            }
        }
        let overlay_started = Instant::now();
        let mut overlay = SemanticModelOverlay::build_with_rust_graph(
            analyzer,
            active,
            rust_cargo_graph,
            cancellation,
            request.limits.max_retained_bytes,
            &self.budget,
        )?;
        // Library callers have no executor: their first request fills search
        // inputs. The service warms the final snapshot after publishing Ready.
        let summary_endpoint_admission =
            super::endpoint_projections::SummaryEndpointAdmission::build(
                &overlay,
                active,
                cancellation,
            )?;
        let summary_endpoint_admission =
            (!summary_endpoint_admission.is_empty()).then(|| Arc::new(summary_endpoint_admission));
        // The overlay owns one graph copy; publication retains two more in
        // the snapshot and carried activation inputs.
        let graph_copy_bytes =
            rust_cargo_graph.map_or(0, super::RustSelectedCargoGraph::retained_bytes_lower_bound);
        let retained_bytes =
            three_copy_graph_retained_bytes(overlay.retained_bytes_lower_bound(), graph_copy_bytes)
                .saturating_add(summary_endpoint_admission.as_ref().map_or(0, |admission| {
                    admission
                        .retained_bytes()
                        .saturating_add(2 * std::mem::size_of::<usize>() as u64)
                }));
        if active.retained_bytes().saturating_add(retained_bytes)
            > request.limits.max_retained_bytes
        {
            return Err(SemanticModelOverlayBuildError::RetainedBytesExceeded(
                crate::analyzer::semantic_model::SemanticModelOverlayBudgetExceeded {
                    loaded_records: active.activation_report().loaded_records,
                    models_retained_bytes: active.retained_bytes(),
                    overlay_working_bytes: retained_bytes,
                    combined_budget_bytes: request.limits.max_retained_bytes,
                },
            ));
        }
        // The published snapshot keeps the overlay across requests as part of
        // the analyzer's selected state, so it owns a required charge too.
        overlay.charge = AllocationCharge::acquire_required(
            &self.budget,
            retained_bytes.try_into().unwrap_or(usize::MAX),
        );
        let overlay = Arc::new(overlay);
        let published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if published.producer_refused() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        let mut next = dependency_publication.map_or_else(
            || published.data.clone(),
            |selection| selection.data.clone(),
        );
        next.completed_dependency_activation = None;
        if dependency_publication.is_none()
            && withdrawn_dependency_languages.is_empty()
            && dependency_evidence.is_none()
            && jdk_artifacts_by_configured_home.is_none()
            && !has_python
            && let Some(current) = next.snapshot.as_ref()
            && Arc::ptr_eq(current.active_models(), active)
            && current.rust_cargo_graph() == rust_cargo_graph
        {
            let current = Arc::clone(current);
            next.activation_request = Some(ActivationInputs {
                request: request.clone(),
                rust_cargo_graph: rust_cargo_graph.cloned(),
                preparation_failures: active.preparation_failures().to_vec(),
            });
            drop(published);
            next.charge_metadata(&self.budget);
            let mut published = self
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            if published.producer_refused() {
                return Err(SemanticModelOverlayBuildError::Cancelled);
            }
            published.staged = Some(next);
            return Ok(current);
        }
        if let Some(previous) = pending_previous
            && !pending_languages.is_empty()
            && !next
                .snapshot
                .as_ref()
                .zip(previous.snapshot.as_ref())
                .is_some_and(|(current, prior)| Arc::ptr_eq(current, prior))
        {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        if publication_kind == Some(crate::analyzer::workspace::DependencyPackPublicationKind::Full)
        {
            next.dependency_evidence
                .retain(|language, _| pending_languages.contains(language));
        }
        for language in withdrawn_dependency_languages {
            next.dependency_evidence.remove(language);
        }
        if let Some(evidence) = dependency_evidence {
            for (languages, value) in evidence {
                let value = Arc::new(value.clone());
                for language in languages {
                    next.dependency_evidence
                        .insert(*language, Arc::clone(&value));
                }
            }
        }
        let overlay_measurement = SemanticModelOverlayMeasurement {
            publication_nanos: overlay_started
                .elapsed()
                .as_nanos()
                .try_into()
                .unwrap_or(u64::MAX),
            retained_bytes,
        };
        // Carry only an untouched or still-pending provider. Withdrawal is
        // authoritative for both runtime families, even in a subset operation.
        let carry_runtime_provider = |language| {
            !withdrawn_dependency_languages.contains(&language)
                && (publication_kind
                    != Some(crate::analyzer::workspace::DependencyPackPublicationKind::Full)
                    || pending_languages.contains(&language))
        };
        let jdk_artifacts_by_configured_home = jdk_artifacts_by_configured_home
            .map(|artifacts| Arc::new(artifacts.clone()))
            .or_else(|| {
                if !carry_runtime_provider(Language::Java) {
                    return None;
                }
                next.snapshot
                    .as_ref()
                    .map(|snapshot| Arc::clone(&snapshot.jdk_artifacts_by_configured_home))
            })
            .unwrap_or_default();
        let omit_overlay = dependency_publication.is_some()
            && !next
                .dependency_request_evidence
                .values()
                .any(|record| record.publication_eligible)
            && request.evidence.is_empty()
            && request.approximate_standard_libraries.is_empty();
        let mut snapshot = ActiveSemanticModelSnapshot::new(
            Arc::clone(active),
            rust_cargo_graph.cloned().map(Arc::new),
            (!omit_overlay).then_some(overlay),
            (!omit_overlay).then_some(overlay_measurement),
            jdk_artifacts_by_configured_home,
            python_runtime.cloned().or_else(|| {
                if matches!(
                    prepared_python,
                    Some(PreparedPythonRuntimePublication::Withdraw)
                ) || !carry_runtime_provider(Language::Python)
                {
                    return None;
                }
                next.snapshot
                    .as_ref()
                    .and_then(|snapshot| snapshot.python_runtime.clone())
            }),
        );
        snapshot.summary_endpoint_admission = summary_endpoint_admission;
        let snapshot = Arc::new(snapshot);
        next.snapshot = Some(Arc::clone(&snapshot));
        next.activation_request = Some(ActivationInputs {
            request: request.clone(),
            rust_cargo_graph: rust_cargo_graph.cloned(),
            preparation_failures: active.preparation_failures().to_vec(),
        });
        drop(published);
        next.charge_metadata(&self.budget);
        let mut published = self
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        if published.producer_refused() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        published.staged = Some(next);
        Ok(snapshot)
    }
}

#[derive(Debug)]
pub(crate) struct CandidateSelection {
    active: ActiveSemanticModelShard,
    semantic_sha256: String,
    payload_kind: PayloadKind,
    evidence_rank: EvidenceRank,
    /// The version requirements this candidate satisfied, so the activation
    /// explanation can name them (#3465).
    matched_requirements: Vec<MatchedVersionRequirement>,
    source_rank: u8,
    /// The exact artifact extraction this candidate's extraction defers to
    /// (#9474), so the activation explanation can name it.
    extraction_deferred_to: Option<(CatalogPackSourceKind, String)>,
}

pub fn resolve_active_semantic_models(
    catalog: &SemanticPackCatalog,
    request: &SemanticModelActivationRequest,
    cancellation: &CancellationToken,
) -> SemanticModelResolutionOutcome {
    let context = super::catalog::CatalogActivationLoadContext::default();
    resolve_active_semantic_models_with_loader(catalog, request, None, cancellation, |candidate| {
        catalog.load_for_activation(candidate, &context)
    })
}

/// Test-only per-language backing choice. Every selected shard of a language
/// uses the same backing; product activation uses each language's catalog-row capability.
#[cfg(any(test, feature = "test-support"))]
pub fn resolve_row_backed_semantic_models_for_test(
    catalog: &SemanticPackCatalog,
    request: &SemanticModelActivationRequest,
    cancellation: &CancellationToken,
    languages: &[&str],
) -> SemanticModelResolutionOutcome {
    for language in languages {
        assert!(
            row_backing_language_supported_in_m2(language),
            "M3 owns the remaining eager derivations for {language}; M2 tests cannot row-back that language"
        );
    }
    resolve_active_semantic_models_with_loader(catalog, request, None, cancellation, |candidate| {
        let loaded = catalog.load_metadata_only_for_test(candidate)?;
        if languages.contains(&loaded.manifest.language.as_str()) {
            Ok(loaded)
        } else {
            catalog.load_decoded_for_test(candidate)
        }
    })
}

/// M3 owns the language-wide derived surfaces that cannot yet come from rows.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn row_backing_language_supported_in_m2(language: &str) -> bool {
    !matches!(language, "go" | "python" | "c" | "c++" | "cpp")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CloseMatchVersionAdmission {
    Covered,
    MissingEvidence,
}

fn close_match_version_admission(
    claim: &crate::analyzer::semantic_model::RustArtifactApproximation,
    evidence: &[SemanticModelActivationEvidence],
    language: &str,
    ecosystem: &str,
    package_name: &str,
    origin: crate::analyzer::semantic_model::SemanticPackOrigin,
) -> CloseMatchVersionAdmission {
    if evidence.iter().any(|row| {
        row.language == language
            && row.ecosystem == ecosystem
            && row.package.as_ref().is_some_and(|package| {
                package.name == package_name
                    && (package.version.as_ref().is_none_or(|version| claim.activation_reason(version).is_err())
                        || row.authored_block.as_ref().is_some_and(|block| {
                            use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::AuthoredActivationBlock;
                            let AuthoredActivationBlock::AmbiguousLockedVersions { versions } = block;
                            origin != crate::analyzer::semantic_model::SemanticPackOrigin::Generated
                                || versions.iter().any(|version| version.parse::<semver::Version>().map_or(true, |v| claim.activation_reason(&v).is_err()))
                        }))
            })
    }) {
        CloseMatchVersionAdmission::MissingEvidence
    } else {
        CloseMatchVersionAdmission::Covered
    }
}

fn close_match_ambiguity_reason(
    evidence: &[SemanticModelActivationEvidence],
    language: &str,
    ecosystem: &str,
    package: &str,
    claim: &crate::analyzer::semantic_model::RustArtifactApproximation,
    origin: crate::analyzer::semantic_model::SemanticPackOrigin,
) -> Option<String> {
    use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::AuthoredActivationBlock;
    evidence.iter().find_map(|row| {
        if row.language != language || row.ecosystem != ecosystem || !row.package.as_ref().is_some_and(|p| p.name == package) { return None; }
        let AuthoredActivationBlock::AmbiguousLockedVersions { versions } = row.authored_block.as_ref()?;
        let prefix = brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::lockfile_diagnostic_prefix(language, ecosystem);
        let refusal = if origin == crate::analyzer::semantic_model::SemanticPackOrigin::Generated {
            if versions.iter().all(|version| version.parse::<semver::Version>().is_ok_and(|v| claim.activation_reason(&v).is_ok())) { return None; }
            "generated close-match claim does not cover every locked version"
        } else { "authored package models do not activate" };
        Some(format!("package {package} is locked at versions {:?} ({prefix}.lockfile.ambiguous_activation); {refusal}", versions.iter().map(ToString::to_string).collect::<Vec<_>>()))
    })
}

fn retain_pack_winners(
    selected: &mut Vec<CandidateSelection>,
    report: &mut SemanticModelActivationReport,
    limits: SemanticModelRuntimeLimits,
    excluded_shards: &mut std::collections::BTreeSet<(String, String)>,
) {
    // One active version per authored pack_id (#8405): two versions of one
    // pack are one provider, not two, so model lookups must not see both. The
    // higher-precedence source wins, then the newer version. Manifests that
    // tie on both but differ in content are a genuine conflict, not versions
    // of each other, so all of them stay active and composition reports the
    // conflict; the manifest digest only picks which winner a Shadowed reason
    // names. The same manifest from several sources survives here and meets
    // the equivalent-shard rule below.
    // Generated and workspace-produced packs are exact output for one
    // dependency or source set: their pack_id names the producer family (for
    // example bifrost.external.go) and their version is the engine's, so they
    // are not versions of one pack and strict activation already selects them.
    // Bounded by max_catalog_candidates and retained only for this activation.
    let authored = |selection: &CandidateSelection| {
        !matches!(
            selection.active.source_kind,
            CatalogPackSourceKind::Generated | CatalogPackSourceKind::WorkspaceProduced
        )
    };
    let pack_keys = selected
        .iter()
        .map(|selection| {
            (
                !selection.active.approximate(),
                selection.source_rank,
                Version::parse(&selection.active.manifest.version)
                    .expect("validated manifest version is semver"),
                selection.active.manifest.content_sha256.as_str(),
            )
        })
        .collect::<Vec<_>>();
    let mut pack_winners = HashMap::<&str, usize>::default();
    for (index, selection) in selected.iter().enumerate() {
        if !authored(selection) {
            continue;
        }
        let winner = pack_winners
            .entry(selection.active.manifest.pack_id.as_str())
            .or_insert(index);
        if pack_keys[index] > pack_keys[*winner] {
            *winner = index;
        }
    }
    let pack_winners = pack_winners
        .into_iter()
        .map(|(pack_id, index)| {
            let winner = &selected[index].active;
            (
                pack_id.to_owned(),
                (
                    (
                        (pack_keys[index].0, pack_keys[index].1),
                        pack_keys[index].2.clone(),
                    ),
                    winner.manifest.content_sha256.clone(),
                    winner.source_kind,
                    winner.source_id.clone(),
                ),
            )
        })
        .collect::<HashMap<_, _>>();
    let pack_ranks = pack_keys
        .into_iter()
        .map(|(exact, rank, version, _)| ((exact, rank), version))
        .collect::<Vec<_>>();
    let mut position = 0;
    selected.retain(|selection| {
        let rank = &pack_ranks[position];
        position += 1;
        if !authored(selection) {
            return true;
        }
        let manifest = &selection.active.manifest;
        let (winner_rank, digest, source_kind, source_id) = &pack_winners[&manifest.pack_id];
        if rank == winner_rank || *digest == manifest.content_sha256 {
            return true;
        }
        excluded_shards.insert(ActivationExclusions::key(manifest, &selection.active.descriptor));
        push_explanation(
            report,
            limits,
            SemanticModelActivationExplanation {
                manifest_digest: manifest.content_sha256.clone(),
                pack_id: Some(manifest.pack_id.clone()),
                shard_id: selection.active.descriptor.shard_id.as_str().to_owned(),
                source_kind: selection.active.source_kind,
                source_id: selection.active.source_id.clone(),
                status: SemanticModelActivationStatus::Shadowed,
                reason: format!(
                    "pack {} keeps one active version: version {} from {} source {source_id} takes precedence over version {}",
                    manifest.pack_id,
                    winner_rank.1,
                    source_kind.as_str(),
                    manifest.version
                ),
            },
        );
        false
    });
    debug_assert_eq!(
        position,
        pack_ranks.len(),
        "retain visits every selection once, in order"
    );
}

/// Exclude every generated production that shares a matched evidence row and
/// producer with a different generated manifest, and report whether any was.
///
/// A generated production's selector pins the input digest of one generation
/// identity, and the catalog keeps one manifest per production key, so one
/// evidence row and producer select at most one manifest in a consistent
/// catalog. `retain_pack_winners` keeps one version per pack ID only for
/// authored sources, because a generated pack ID names a producer family
/// shared by every dependency. Two manifests here mean a corrupt catalog. Activation never merges
/// or picks between them: both are refused as a Conflict and the activation is
/// incomplete (#14780).
fn exclude_conflicting_generated_productions(
    selected: &mut Vec<CandidateSelection>,
    generated_manifests: &std::collections::BTreeSet<String>,
    report: &mut SemanticModelActivationReport,
    limits: SemanticModelRuntimeLimits,
    excluded_shards: &mut std::collections::BTreeSet<(String, String)>,
) -> bool {
    let mut manifests_by_row = HashMap::<
        (&SemanticModelActivationEvidence, &str),
        std::collections::BTreeSet<&str>,
    >::default();
    for selection in selected.iter() {
        let manifest = &selection.active.manifest;
        if !generated_manifests.contains(&manifest.content_sha256) {
            continue;
        }
        for row in &selection.active.matching_evidence {
            manifests_by_row
                .entry((row, manifest.producer.name.as_str()))
                .or_default()
                .insert(manifest.content_sha256.as_str());
        }
    }
    // Each conflicting group is kept once; a manifest names the groups it is
    // in, and rival lists are formatted only for explanations that are kept.
    let groups = manifests_by_row
        .into_values()
        .filter(|manifests| manifests.len() > 1)
        .map(|manifests| {
            manifests
                .into_iter()
                .map(str::to_owned)
                .collect::<std::collections::BTreeSet<_>>()
        })
        .collect::<Vec<_>>();
    if groups.is_empty() {
        return false;
    }
    let mut groups_of = HashMap::<&str, Vec<usize>>::default();
    for (index, group) in groups.iter().enumerate() {
        for manifest in group {
            groups_of.entry(manifest.as_str()).or_default().push(index);
        }
    }
    selected.retain(|selection| {
        let manifest = &selection.active.manifest;
        let Some(indices) = groups_of.get(manifest.content_sha256.as_str()) else {
            return true;
        };
        excluded_shards.insert(ActivationExclusions::key(manifest, &selection.active.descriptor));
        if report.explanations.len() >= limits.max_explanations {
            report.suppressed_explanations = report.suppressed_explanations.saturating_add(1);
            return false;
        }
        let others = indices
            .iter()
            .flat_map(|&index| &groups[index])
            .filter(|other| **other != manifest.content_sha256)
            .collect::<std::collections::BTreeSet<_>>();
        push_explanation(
            report,
            limits,
            SemanticModelActivationExplanation {
                manifest_digest: manifest.content_sha256.clone(),
                pack_id: Some(manifest.pack_id.clone()),
                shard_id: selection.active.descriptor.shard_id.as_str().to_owned(),
                source_kind: selection.active.source_kind,
                source_id: selection.active.source_id.clone(),
                status: SemanticModelActivationStatus::Conflict,
                reason: format!(
                    "generated production of {} matches the same evidence row as generated manifests {others:?}; generated productions of one generation identity are never merged or chosen between",
                    manifest.producer.name
                ),
            },
        );
        false
    });
    true
}

fn supplies_rust_assumption(
    request: &SemanticModelActivationRequest,
    manifest: &crate::analyzer::semantic_model::CompiledPackManifest,
) -> bool {
    request
        .approximate_standard_libraries
        .iter()
        .any(|expectation| {
            requests_rust_assumption(expectation)
                && manifest.language == "rust"
                && expectation.ecosystem == manifest.ecosystem
                && expectation.selection
                    == ApproximateStandardLibrarySelection::Pack(manifest.pack_id.clone())
        })
}

/// Whether other Rust packs take their toolchain version from the standard
/// library this expectation selects.
fn requests_rust_assumption(expectation: &ApproximateSemanticModelExpectation) -> bool {
    expectation.toolchain.as_deref() == Some("rust") && expectation.language == "rust"
}

/// Why a pack was selected without exact toolchain evidence. A workspace that
/// pins another release says so, because "unpinned" would be false for it
/// (#13869). A pack that assumed its Rust toolchain was never requested by
/// name, so its pin is the one on the standard library it assumed from
/// (#20651).
fn approximate_activation_reason(
    request: &SemanticModelActivationRequest,
    shard: &ActiveSemanticModelShard,
) -> String {
    let manifest = &shard.manifest;
    let pinned_release = request
        .approximate_standard_libraries
        .iter()
        .filter(|expectation| {
            if shard.assumed_rust_toolchain {
                requests_rust_assumption(expectation)
            } else {
                expectation.selection
                    == ApproximateStandardLibrarySelection::Pack(manifest.pack_id.clone())
                    && semantic_pack_language(&expectation.language) == manifest.language
                    && expectation.ecosystem == manifest.ecosystem
            }
        })
        .find_map(|expectation| expectation.pinned_release.as_deref());
    let Some(pinned_release) = pinned_release else {
        return "approximate activation: the project's toolchain is unpinned; std facts are approximate"
            .to_owned();
    };
    if shard.assumed_rust_toolchain {
        return format!(
            "approximate activation: the workspace pins release {pinned_release}; the Rust toolchain was assumed from the selected standard library; std facts are approximate"
        );
    }
    match manifest.rust_toolchain_release() {
        Some(pack_release) => format!(
            "approximate activation: the workspace pins release {pinned_release}; the selected pack was extracted from release {pack_release}; std facts are approximate"
        ),
        None => format!(
            "approximate activation: the workspace pins release {pinned_release}; the selected pack does not identify one extraction release; std facts are approximate"
        ),
    }
}

fn assumed_rust_toolchain<'a>(
    request: &SemanticModelActivationRequest,
    shards: impl IntoIterator<Item = &'a ActiveSemanticModelShard>,
) -> Result<Version, String> {
    let stdlib = shards
        .into_iter()
        .filter(|shard| shard.approximate() && supplies_rust_assumption(request, &shard.manifest))
        .collect::<Vec<_>>();
    let mut versions = std::collections::BTreeSet::new();
    let mut non_exact = false;
    let mut missing_version = false;
    for shard in &stdlib {
        for selector in shard.selectors.iter() {
            if let Some(toolchain) = &selector.toolchain
                && toolchain.name == "rust"
            {
                match toolchain.version.as_deref() {
                    Some(requirement) => {
                        // A semver equality requires all three components. A
                        // bare version means caret compatibility, not equality.
                        let exact = requirement
                            .strip_prefix('=')
                            .and_then(|version| Version::parse(version.trim()).ok());
                        match exact {
                            Some(version) => {
                                versions.insert(version);
                            }
                            None => non_exact = true,
                        }
                    }
                    None => missing_version = true,
                }
            } else {
                // Selectors are alternatives; an unconstrained alternative
                // cannot justify assuming one exact Rust version.
                missing_version = true;
            }
        }
    }
    let source = stdlib
        .iter()
        .map(|shard| format!("{}@{}", shard.manifest.pack_id, shard.manifest.version))
        .collect::<std::collections::BTreeSet<_>>();
    if stdlib.is_empty() {
        Err("no approximately selected Rust standard-library pack".to_owned())
    } else if non_exact {
        Err(format!(
            "winning stdlib {source:?} has a non-exact Rust selector range"
        ))
    } else if missing_version || versions.is_empty() {
        Err(format!(
            "winning stdlib {source:?} names no exact Rust toolchain version"
        ))
    } else if versions.len() != 1 {
        Err(format!(
            "winning stdlib {source:?} names several Rust toolchain versions: {versions:?}"
        ))
    } else {
        Ok(versions.into_iter().next().expect("one version"))
    }
}

fn resolve_active_semantic_models_with_loader(
    catalog: &SemanticPackCatalog,
    request: &SemanticModelActivationRequest,
    rust_cargo_graph: Option<&super::RustSelectedCargoGraph>,
    cancellation: &CancellationToken,
    load: impl Fn(
        &crate::analyzer::semantic_model::catalog::CatalogCandidate,
    )
        -> Result<crate::analyzer::semantic_model::catalog::LoadedCatalogShard, CatalogMiss>,
) -> SemanticModelResolutionOutcome {
    let _scope = crate::profiling::scope("semantic_pack.resolve_active");
    let mut report = SemanticModelActivationReport {
        host_activation: request.host_activation.metadata().map(Box::new),
        ..Default::default()
    };
    let mut excluded_shards = std::collections::BTreeSet::new();
    let activation_sql_start = catalog.sql_statement_count();
    let selection_started = Instant::now();
    let CanonicalActivationEvidence {
        evidence,
        approximate_standard_libraries,
    } = match validate_and_canonicalize_request(request) {
        Ok(canonical) => canonical,
        Err(reason) => {
            push_request_explanation(&mut report, request.limits, reason);
            return SemanticModelResolutionOutcome::Unavailable(report);
        }
    };
    if cancellation.is_cancelled() {
        return SemanticModelResolutionOutcome::Cancelled(report);
    }
    if let Err(error) =
        catalog.verify_selected_release_entries_available(&request.release_selection)
    {
        push_request_explanation(
            &mut report,
            request.limits,
            format!("selected release validation failed: {error}"),
        );
        return SemanticModelResolutionOutcome::Unavailable(report);
    }

    let mut incomplete = false;
    // A retained obsolete production is a gap until a selected exact current
    // generation covers the same evidence and producer family. Report indices
    // remain stable until the final explanation sort.
    let mut stale_dependencies = BTreeMap::<(usize, String), Vec<usize>>::new();
    // Rows whose evidence-targeted lookup reported an obsolete production,
    // and rows a current generated production strictly matched (#14780).
    let mut stale_rows = std::collections::BTreeSet::<usize>::new();
    let mut generated_matched_rows =
        std::collections::BTreeSet::<&SemanticModelActivationEvidence>::new();
    let mut candidates = BTreeMap::new();
    for (row_index, row) in evidence.iter().enumerate() {
        if cancellation.is_cancelled() {
            return SemanticModelResolutionOutcome::Cancelled(report);
        }
        let query = evidence_query(row, request.bifrost_version.clone());
        let (discovered, stale_refused) = match catalog.activation_candidates_bounded_for_release(
            &query,
            usize::MAX,
            &request.release_selection,
        ) {
            Ok((discovered, refusals)) => {
                let stale_refused = !refusals.is_empty();
                for (digest, reason) in refusals {
                    let super::catalog::CatalogError::StaleGeneratedSelector { producer } = &reason
                    else {
                        unreachable!("activation discovery returns only stale refusals");
                    };
                    let indices = stale_dependencies
                        .entry((row_index, producer.name.clone()))
                        .or_default();
                    let index = report.explanations.len();
                    push_explanation(
                        &mut report,
                        request.limits,
                        SemanticModelActivationExplanation {
                            manifest_digest: digest.clone(),
                            pack_id: None,
                            shard_id: String::new(),
                            source_kind: CatalogPackSourceKind::Generated,
                            source_id: String::new(),
                            status: SemanticModelActivationStatus::Unavailable,
                            reason: format!("catalog refused manifest {digest}: {reason}"),
                        },
                    );
                    if report.explanations.len() > index {
                        indices.push(index);
                    }
                }
                (discovered, stale_refused)
            }
            Err(error) => {
                push_request_explanation(
                    &mut report,
                    request.limits,
                    format!("catalog candidate discovery failed: {error}"),
                );
                return SemanticModelResolutionOutcome::Unavailable(report);
            }
        };
        if stale_refused {
            stale_rows.insert(row_index);
        }
        for candidate in discovered {
            let key = (
                candidate.manifest_digest().to_owned(),
                candidate.shard_id().to_owned(),
                candidate.source_kind(),
                candidate.source_id().to_owned(),
            );
            candidates.entry(key).or_insert(candidate);
            if candidates.len() > request.limits.max_catalog_candidates {
                push_request_explanation(
                    &mut report,
                    request.limits,
                    "semantic-model catalog candidate budget exceeded".to_owned(),
                );
                return SemanticModelResolutionOutcome::Unavailable(report);
            }
        }
    }
    let mut language_ecosystems = evidence
        .iter()
        .map(|row| {
            (
                semantic_pack_language(&row.language).to_owned(),
                row.ecosystem.clone(),
            )
        })
        .collect::<Vec<_>>();
    language_ecosystems.extend(approximate_standard_libraries.iter().map(|expectation| {
        (
            semantic_pack_language(&expectation.language).to_owned(),
            expectation.pack_ecosystem().to_owned(),
        )
    }));
    language_ecosystems.sort();
    language_ecosystems.dedup();
    for (language, ecosystem) in language_ecosystems {
        if cancellation.is_cancelled() {
            return SemanticModelResolutionOutcome::Cancelled(report);
        }
        let query = SemanticPackSelectorQuery {
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
            language,
            ecosystem,
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            artifact_sha256: None,
            bifrost_version: request.bifrost_version.clone(),
        };
        // Evidence-targeted lookups above report applicable stale producers.
        // This broad pass also discovers version near misses and unrelated
        // dependencies; their obsolete metadata cannot make this request open.
        let discovered = match catalog.candidates_bounded_for_release(
            &query,
            request.limits.max_catalog_candidates.saturating_add(1),
            &request.release_selection,
        ) {
            Ok(discovered) => discovered,
            Err(error) => {
                push_request_explanation(
                    &mut report,
                    request.limits,
                    format!("catalog candidate evaluation failed: {error}"),
                );
                return SemanticModelResolutionOutcome::Unavailable(report);
            }
        };
        for candidate in discovered {
            let key = (
                candidate.manifest_digest().to_owned(),
                candidate.shard_id().to_owned(),
                candidate.source_kind(),
                candidate.source_id().to_owned(),
            );
            candidates.entry(key).or_insert(candidate);
            if candidates.len() > request.limits.max_catalog_candidates {
                push_request_explanation(
                    &mut report,
                    request.limits,
                    "semantic-model catalog candidate budget exceeded".to_owned(),
                );
                return SemanticModelResolutionOutcome::Unavailable(report);
            }
        }
    }
    report.catalog_candidates = candidates.len();
    report.phase_measurements.selection_nanos = elapsed_ns(selection_started);

    let mut selected = Vec::<CandidateSelection>::new();
    let mut generated_manifests = std::collections::BTreeSet::new();
    let mut decode_hydration_nanos = 0u64;
    let sharing_rust = request
        .approximate_standard_libraries
        .iter()
        .any(|expectation| {
            expectation.language == "rust" && expectation.toolchain.as_deref() == Some("rust")
        })
        && !evidence.iter().any(|row| {
            row.language == "rust"
                && row.toolchain.as_ref().is_some_and(|coordinate| {
                    coordinate.name == "rust" && coordinate.version.is_some()
                })
        });
    let mut pending = VecDeque::new();
    let mut catalog_candidates = candidates.into_values();
    let mut catalog_done = false;
    let mut assumed_toolchain = None;
    loop {
        if cancellation.is_cancelled() {
            return SemanticModelResolutionOutcome::Cancelled(report);
        }
        let (candidate, loaded, from_pending) = if let Some(candidate) = catalog_candidates.next() {
            let load_started = Instant::now();
            let loaded = match load(&candidate) {
                Ok(loaded) => loaded,
                Err(miss) => {
                    let reconciliation_required =
                        matches!(miss, CatalogMiss::IndexReconciliationRequired { .. });
                    incomplete = true;
                    push_explanation(
                        &mut report,
                        request.limits,
                        SemanticModelActivationExplanation {
                            manifest_digest: candidate.manifest_digest().to_owned(),
                            pack_id: None,
                            shard_id: candidate.shard_id().to_owned(),
                            source_kind: candidate.source_kind(),
                            source_id: candidate.source_id().to_owned(),
                            status: SemanticModelActivationStatus::Unavailable,
                            reason: catalog_miss_reason(&miss),
                        },
                    );
                    if reconciliation_required {
                        return SemanticModelResolutionOutcome::Unavailable(report);
                    }
                    continue;
                }
            };
            if loaded.origin == crate::analyzer::semantic_model::SemanticPackOrigin::Generated {
                generated_manifests.insert(loaded.manifest.content_sha256.clone());
            }
            decode_hydration_nanos =
                decode_hydration_nanos.saturating_add(elapsed_ns(load_started));
            report.loaded_shards = report.loaded_shards.saturating_add(1);
            report.loaded_records = report.loaded_records.saturating_add(
                usize::try_from(loaded.descriptor.record_count)
                    .expect("validated record count fits usize"),
            );
            if report.loaded_shards > request.limits.max_loaded_shards
                || report.loaded_records > request.limits.max_records
            {
                push_request_explanation(
                    &mut report,
                    request.limits,
                    "semantic-model decoded shard budget exceeded".to_owned(),
                );
                return SemanticModelResolutionOutcome::Unavailable(report);
            }

            (candidate, loaded, false)
        } else {
            if !catalog_done {
                catalog_done = true;
                if !pending.is_empty() {
                    // Keep the stdlib's ordinary authored-pack precedence, but
                    // do not build indexes or source readers to learn its version.
                    let (mut stdlib, others): (Vec<_>, Vec<_>) =
                        selected.drain(..).partition(|selection| {
                            selection.active.approximate()
                                && supplies_rust_assumption(request, &selection.active.manifest)
                        });
                    retain_pack_winners(
                        &mut stdlib,
                        &mut report,
                        request.limits,
                        &mut excluded_shards,
                    );
                    assumed_toolchain = Some(if incomplete {
                        Err("the stdlib selection is incomplete".to_owned())
                    } else {
                        assumed_rust_toolchain(
                            request,
                            stdlib.iter().map(|selection| &selection.active),
                        )
                    });
                    selected = others;
                    selected.extend(stdlib);
                }
            }
            let Some((candidate, loaded)) = pending.pop_front() else {
                break;
            };
            (candidate, loaded, true)
        };
        let assumption = assumed_toolchain.as_ref();
        // The reasons discovery gave for requesting this pack approximately.
        // A pack-ID request bypasses strict evidence matching, so it can name
        // only an authored pack: a generated production is exact output for
        // one generation identity and activates only through its evidence row
        // (#14780).
        let requested_stdlib = approximate_standard_libraries
            .iter()
            .filter(|expectation| {
                loaded.origin == crate::analyzer::semantic_model::SemanticPackOrigin::Authored
                    && expectation.selection
                        == ApproximateStandardLibrarySelection::Pack(
                            loaded.manifest.pack_id.clone(),
                        )
                    && semantic_pack_language(&expectation.language) == loaded.manifest.language
                    && expectation.ecosystem == loaded.manifest.ecosystem
            })
            .map(|expectation| (expectation.selection.clone(), expectation.reasons))
            .reduce(|(selection, reasons), (_, other)| (selection, reasons.union(other)));
        let requested_reasons = requested_stdlib.as_ref().map(|(_, reasons)| *reasons);
        let approximate_stdlib_requested = requested_reasons.is_some();
        let pinned_stdlib_rows = evidence
            .iter()
            .filter(|row| {
                row.language == "rust"
                    && row.ecosystem == loaded.manifest.ecosystem
                    && row.package.is_none()
                    && row.module.is_none()
                    && row.toolchain.as_ref().is_some_and(|coordinate| {
                        coordinate.name == "rust" && coordinate.version.is_some()
                    })
            })
            .cloned()
            .collect::<Vec<_>>();
        let exact_match = ((!approximate_stdlib_requested || !pinned_stdlib_rows.is_empty())
            && !from_pending)
            .then(|| {
                strict_activation_match(
                    &loaded.manifest,
                    &loaded.selectors,
                    &evidence,
                    &request.bifrost_version,
                    loaded.origin,
                )
            })
            .flatten();
        // A known plain pin preserves strict target-free activation. Approximate
        // fallback is allowed only if removing a missing target constraint makes
        // the exact same version row match; mismatches never become assumptions.
        let approximate_stdlib = approximate_stdlib_requested
            && exact_match.is_none()
            && (pinned_stdlib_rows.is_empty() || {
                let missing_target_rows = pinned_stdlib_rows
                    .iter()
                    .filter(|row| row.target.is_none())
                    .cloned()
                    .collect::<Vec<_>>();
                let mut selectors = loaded
                    .selectors
                    .iter()
                    .filter(|selector| !selector.targets.is_empty())
                    .cloned()
                    .collect::<Vec<_>>();
                for selector in &mut selectors {
                    selector.targets.clear();
                }
                !missing_target_rows.is_empty()
                    && strict_activation_match(
                        &loaded.manifest,
                        &selectors,
                        &missing_target_rows,
                        &request.bifrost_version,
                        loaded.origin,
                    )
                    .is_some()
            });
        // An observed toolchain outranks a declared floor, so the floor only
        // selects a pack that no evidence row selects. A toolchain-floor
        // expectation is never a pack-ID request, so `!approximate_stdlib`
        // holds for every shard it can select.
        let floor_match = (!approximate_stdlib && !from_pending && exact_match.is_none())
            .then(|| {
                approximate_standard_libraries
                    .iter()
                    .find_map(|expectation| match &expectation.selection {
                        ApproximateStandardLibrarySelection::ToolchainFloor {
                            pack_ecosystem,
                            toolchain,
                            floor,
                            ceiling,
                        } if semantic_pack_language(&expectation.language)
                            == loaded.manifest.language
                            && *pack_ecosystem == loaded.manifest.ecosystem =>
                        {
                            toolchain_floor_activation_match(
                                &loaded.manifest,
                                &loaded.selectors,
                                toolchain,
                                floor,
                                ceiling,
                                &request.bifrost_version,
                            )
                        }
                        _ => None,
                    })
            })
            .flatten();
        let floor_selected = floor_match.is_some();
        let exact_match = exact_match.or(floor_match);
        let uses_assumption = !approximate_stdlib
            && exact_match.is_none()
            && loaded.manifest.language == "rust"
            && (loaded
                .manifest
                .compatibility
                .toolchains
                .iter()
                .any(|constraint| constraint.name == "rust")
                || loaded.selectors.iter().any(|selector| {
                    selector
                        .toolchain
                        .as_ref()
                        .is_some_and(|coordinate| coordinate.name == "rust")
                }));
        if uses_assumption && sharing_rust && !catalog_done {
            pending.push_back((candidate, loaded));
            continue;
        }
        let mut assumed_evidence = Vec::new();
        if uses_assumption && let Some(Ok(version)) = assumption {
            assumed_evidence = evidence
                .iter()
                .filter(|row| row.language == "rust" && row.ecosystem == loaded.manifest.ecosystem)
                .cloned()
                .collect();
            assumed_evidence.push(SemanticModelActivationEvidence {
                authored_block: None,
                language: "rust".into(),
                ecosystem: loaded.manifest.ecosystem.clone(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            });
            for row in &mut assumed_evidence {
                row.toolchain = Some(CatalogCoordinate {
                    name: "rust".into(),
                    version: Some(version.clone()),
                });
            }
        }
        let activation_match = if approximate_stdlib {
            // An expectation requests a pack; it does not prove any of that
            // pack's toolchain coordinates or artifact digests exist locally.
            // Catalog discovery already checked engine compatibility.
            let row = SemanticModelActivationEvidence {
                authored_block: None,
                language: loaded.manifest.language.clone(),
                ecosystem: loaded.manifest.ecosystem.clone(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            };
            Some(StrictActivationMatch {
                evidence_rank: EvidenceRank::Language,
                matched_evidence: row,
                matching_evidence: Vec::new(),
                matched_requirements: Vec::new(),
            })
        } else {
            exact_match.or_else(|| {
                if assumed_evidence.is_empty() {
                    return None;
                }
                strict_activation_match(
                    &loaded.manifest,
                    &loaded.selectors,
                    &assumed_evidence,
                    &request.bifrost_version,
                    loaded.origin,
                )
            })
        };
        let Some(StrictActivationMatch {
            evidence_rank,
            matched_evidence,
            matching_evidence,
            matched_requirements,
        }) = activation_match
        else {
            excluded_shards.insert(ActivationExclusions::key(
                &loaded.manifest,
                &loaded.descriptor,
            ));
            // Classification still excludes the shard, but a suppressed
            // explanation must not scan or format activation evidence.
            if report.explanations.len() >= request.limits.max_explanations {
                report.suppressed_explanations = report.suppressed_explanations.saturating_add(1);
                continue;
            }
            let excluded = loaded
                .manifest
                .provenance
                .rust_artifact_approximation
                .as_ref()
                .is_some_and(|record| {
                    loaded.selectors.iter().any(|selector| {
                        selector.package.as_ref().is_some_and(|package| {
                            close_match_version_admission(
                                record,
                                &evidence,
                                &loaded.manifest.language,
                                &loaded.manifest.ecosystem,
                                &package.name,
                                loaded.origin,
                            ) == CloseMatchVersionAdmission::MissingEvidence
                        })
                    })
                });
            let mut reason = if excluded {
                loaded
                    .selectors
                    .iter()
                    .filter_map(|selector| selector.package.as_ref())
                    .find_map(|package| {
                        close_match_ambiguity_reason(
                            &evidence,
                            &loaded.manifest.language,
                            &loaded.manifest.ecosystem,
                            &package.name,
                            loaded
                                .manifest
                                .provenance
                                .rust_artifact_approximation
                                .as_ref()
                                .expect("excluded close match has a claim"),
                            loaded.origin,
                        )
                    })
                    .unwrap_or_else(|| {
                        "close-match claim excludes this resolved version".to_owned()
                    })
            } else {
                strict_activation_mismatch_reason(
                    &loaded.manifest,
                    &loaded.selectors,
                    &evidence,
                    loaded.origin,
                )
            };
            if uses_assumption && let Some(assumption) = assumption {
                match assumption {
                    Ok(version) => reason.push_str(&format!(
                        "; selector rejects assumed Rust toolchain {version}"
                    )),
                    Err(reason_missing) => {
                        reason.push_str(&format!("; no assumed Rust toolchain: {reason_missing}"))
                    }
                }
            }
            for expectation in &approximate_standard_libraries {
                if let ApproximateStandardLibrarySelection::ToolchainFloor {
                    pack_ecosystem,
                    toolchain,
                    floor,
                    ceiling,
                } = &expectation.selection
                    && semantic_pack_language(&expectation.language) == loaded.manifest.language
                    && *pack_ecosystem == loaded.manifest.ecosystem
                {
                    reason.push_str(&format!(
                        "; the requirement does not admit every {toolchain} release from the declared floor {floor} below {ceiling}"
                    ));
                }
            }
            push_loaded_explanation(
                &mut report,
                request.limits,
                &loaded,
                SemanticModelActivationStatus::Incompatible,
                &reason,
            );
            continue;
        };
        if loaded.origin == crate::analyzer::semantic_model::SemanticPackOrigin::Generated {
            generated_matched_rows.extend(
                evidence
                    .iter()
                    .filter(|row| matching_evidence.contains(row)),
            );
        }
        let approximate_record = loaded
            .manifest
            .provenance
            .rust_artifact_approximation
            .as_ref();
        if let Some(record) = approximate_record {
            // Rust overlay lookups are keyed by crate spelling, not Cargo package
            // ID (rust/crate_identity.rs). A second resolved version of the same
            // crate cannot safely be separated from the selected shard here.
            let excluded_version = matched_evidence.package.as_ref().is_some_and(|package| {
                close_match_version_admission(
                    record,
                    &evidence,
                    &matched_evidence.language,
                    &matched_evidence.ecosystem,
                    &package.name,
                    loaded.origin,
                ) == CloseMatchVersionAdmission::MissingEvidence
            });
            if excluded_version {
                excluded_shards.insert(ActivationExclusions::key(
                    &loaded.manifest,
                    &loaded.descriptor,
                ));
                push_loaded_explanation(
                    &mut report,
                    request.limits,
                    &loaded,
                    SemanticModelActivationStatus::Incompatible,
                    &matched_evidence
                        .package
                        .as_ref()
                        .and_then(|package| {
                            close_match_ambiguity_reason(
                                &evidence,
                                &matched_evidence.language,
                                &matched_evidence.ecosystem,
                                &package.name,
                                record,
                                loaded.origin,
                            )
                        })
                        .unwrap_or_else(|| {
                            "close-match claim excludes this resolved version".to_owned()
                        }),
                );
                continue;
            }
            let reason = matched_evidence
                .package
                .as_ref()
                .and_then(|package| package.version.as_ref())
                .ok_or_else(|| {
                    "approximate Rust dependency pack requires a matched Cargo package version"
                        .to_owned()
                })
                .and_then(|version| record.activation_reason(version))
                .and_then(|_| {
                    (matched_evidence.target.as_deref() == Some(record.target.as_str()))
                        .then_some(())
                        .ok_or_else(|| {
                            "approximate Rust artifact target differs from matched Cargo target"
                                .to_owned()
                        })
                });
            if let Err(reason) = reason {
                excluded_shards.insert(ActivationExclusions::key(
                    &loaded.manifest,
                    &loaded.descriptor,
                ));
                push_loaded_explanation(
                    &mut report,
                    request.limits,
                    &loaded,
                    SemanticModelActivationStatus::Incompatible,
                    &reason,
                );
                continue;
            }
        }
        let approximate_dependency = approximate_record.is_some();
        // The union of the typed reasons of every route that made this
        // activation approximate; `None` is an exact activation.
        let approximation = [
            requested_reasons.filter(|_| approximate_stdlib),
            approximate_dependency.then_some(ApproximationReasons::only(
                ApproximationReason::DependencyVersionApproximate,
            )),
            (floor_selected || !assumed_evidence.is_empty()).then_some(ApproximationReasons::only(
                ApproximationReason::ToolchainVersionUnknown,
            )),
        ]
        .into_iter()
        .flatten()
        .reduce(ApproximationReasons::union);
        let control = match effective_control(&loaded.manifest, &request.controls) {
            Ok(control) => control,
            Err(reason) => {
                push_loaded_explanation(
                    &mut report,
                    request.limits,
                    &loaded,
                    SemanticModelActivationStatus::Conflict,
                    &reason,
                );
                incomplete = true;
                continue;
            }
        };
        if control == Some(SemanticModelControlAction::Disable) {
            excluded_shards.insert(ActivationExclusions::key(
                &loaded.manifest,
                &loaded.descriptor,
            ));
            push_loaded_explanation(
                &mut report,
                request.limits,
                &loaded,
                SemanticModelActivationStatus::Disabled,
                "a compatible activation control disables this pack",
            );
            continue;
        }
        if loaded.manifest.safety.review_required
            && !request
                .host_activation
                .approves_validated_manifest(&loaded.manifest)
            && control != Some(SemanticModelControlAction::Enable)
        {
            // A shipped language-wide pack is an optional capability, not a
            // rejected dependency decision for every workspace in that
            // language. Keep it dormant and silent until a workspace names
            // it. A named stdlib expectation is already such a request, so its
            // installed-but-unenabled state must not become a missing pack.
            // Coordinate-specific review gates remain visible because
            // their matching evidence proves that the pack is relevant to a
            // discovered dependency or toolchain.
            if !approximate_stdlib_requested
                && evidence_rank == EvidenceRank::Language
                && matches!(
                    loaded.source_kind,
                    CatalogPackSourceKind::PreShipped | CatalogPackSourceKind::Embedded
                )
            {
                excluded_shards.insert(ActivationExclusions::key(
                    &loaded.manifest,
                    &loaded.descriptor,
                ));
                continue;
            }
            excluded_shards.insert(ActivationExclusions::key(
                &loaded.manifest,
                &loaded.descriptor,
            ));
            push_loaded_explanation(
                &mut report,
                request.limits,
                &loaded,
                SemanticModelActivationStatus::ReviewRequired,
                if approximate_stdlib_requested {
                    "the installed standard-library pack requires an explicit compatible enable control"
                } else {
                    "the pack requires an explicit compatible enable control"
                },
            );
            continue;
        }

        let descriptor = candidate.descriptor();
        selected.push(CandidateSelection {
            semantic_sha256: descriptor.semantic_sha256.clone(),
            payload_kind: descriptor.payload_kind,
            evidence_rank,
            matched_requirements,
            source_rank: loaded.source_kind.precedence(),
            extraction_deferred_to: None,
            active: {
                let has_callable_values = loaded.has_callable_values;
                ActiveSemanticModelShard {
                    metadata: std::sync::Arc::new(
                        crate::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                            standard_library_selection: if approximate_stdlib {
                                requested_stdlib.map(|(selection, _)| selection)
                            } else {
                                None
                            },
                            assumed_rust_toolchain: !assumed_evidence.is_empty(),
                            approximation,
                            manifest: loaded.manifest,
                            hidden_ids: loaded.hidden_ids,
                            descriptor: loaded.descriptor,
                            selectors: loaded.selectors,
                            row_store: None,
                            has_callable_values,
                            source_kind: loaded.source_kind,
                            source_id: loaded.source_id,
                            matched_evidence,
                            matching_evidence,
                            evidence_rank,
                            source_rank: loaded.source_kind.precedence(),
                            extraction_deferred: false,
                        },
                    ),
                    decoded: loaded.shard,
                }
            },
        });
    }

    // A row carrying a production input digest names one exact generated
    // production that preparation made or reused. If no catalog production
    // strictly matches it (gone, or recorded for other raw inputs), the
    // requested model is missing: report it and leave the activation
    // incomplete rather than Ready without it (#14780). An obsolete
    // production for the row is already reported as stale.
    for (row_index, row) in evidence.iter().enumerate() {
        if let Some(digest) = &row.production_input_digest
            && !stale_rows.contains(&row_index)
            && !generated_matched_rows.contains(row)
        {
            incomplete = true;
            push_request_explanation(
                &mut report,
                request.limits,
                format!(
                    "no generated production in the catalog matches production input digest {digest} and the verified inputs of {} {}",
                    row.language, row.ecosystem
                ),
            );
        }
    }
    retain_pack_winners(
        &mut selected,
        &mut report,
        request.limits,
        &mut excluded_shards,
    );
    incomplete |= exclude_conflicting_generated_productions(
        &mut selected,
        &generated_manifests,
        &mut report,
        request.limits,
        &mut excluded_shards,
    );
    // An extraction selected by coordinates defers to an extraction of the
    // exact artifact behind the same coordinates (#9474). A released JDK pack
    // extracted from src.zip matches any JDK 21 toolchain, while the
    // production generated from the workspace's jmods matches that JDK's
    // digest. Both claim extraction authority over every JDK owner, and two
    // producers' facts never agree structurally, so two authorities left every
    // owner ambiguous. The exact artifact is what the workspace compiles
    // against, so it keeps the authority and the coordinate pack stays active
    // as a curated contributor. A coordinate pack keeps its authority while
    // any row it matched has no exact extraction.
    let extracted_declarations = |selection: &CandidateSelection| {
        selection.active.manifest.extraction.is_some()
            && selection.payload_kind == PayloadKind::DeclarationFacts
    };
    let coordinates = |row: &SemanticModelActivationEvidence| SemanticModelActivationEvidence {
        authored_block: None,
        production_input_digest: None,
        verified_raw_artifacts: Vec::new(),
        ..row.clone()
    };
    let mut exact_extractions =
        HashMap::<SemanticModelActivationEvidence, (CatalogPackSourceKind, String)>::default();
    for selection in selected.iter().filter(|selection| {
        extracted_declarations(selection) && selection.evidence_rank == EvidenceRank::ExactArtifact
    }) {
        let source = (
            selection.active.source_kind,
            selection.active.source_id.clone(),
        );
        for row in &selection.active.matching_evidence {
            let named = exact_extractions
                .entry(coordinates(row))
                .or_insert_with(|| source.clone());
            if source < *named {
                named.clone_from(&source);
            }
        }
    }
    for selection in &mut selected {
        if !extracted_declarations(selection)
            || selection.evidence_rank == EvidenceRank::ExactArtifact
            || selection.active.matching_evidence.is_empty()
        {
            continue;
        }
        let Some(exact) = selection
            .active
            .matching_evidence
            .iter()
            .map(|row| exact_extractions.get(&coordinates(row)))
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        selection.extraction_deferred_to = exact.into_iter().min().cloned();
        Arc::get_mut(&mut selection.active.metadata)
            .expect("a candidate owns its shard metadata until activation publishes it")
            .extraction_deferred = true;
    }
    selected.sort_by(compare_selection);
    let mut active = Vec::new();
    let mut by_semantic_shard = BTreeMap::<(String, PayloadKind), usize>::new();
    for selection in selected.into_iter().rev() {
        let key = (selection.semantic_sha256.clone(), selection.payload_kind);
        if let Some(&winner) = by_semantic_shard.get(&key) {
            excluded_shards.insert(ActivationExclusions::key(
                &selection.active.manifest,
                &selection.active.descriptor,
            ));
            let active_winner: &CandidateSelection = &active[winner];
            push_explanation(
                &mut report,
                request.limits,
                SemanticModelActivationExplanation {
                    manifest_digest: selection.active.manifest.content_sha256.clone(),
                    pack_id: Some(selection.active.manifest.pack_id.clone()),
                    shard_id: selection.active.descriptor.shard_id.as_str().to_owned(),
                    source_kind: selection.active.source_kind,
                    source_id: selection.active.source_id.clone(),
                    status: SemanticModelActivationStatus::Shadowed,
                    reason: format!(
                        "equivalent semantic shard is supplied by higher-precedence source {}",
                        active_winner.active.source_id
                    ),
                },
            );
            continue;
        }
        by_semantic_shard.insert(key, active.len());
        active.push(selection);
    }
    active.sort_by(|left, right| {
        left.active
            .manifest
            .pack_id
            .cmp(&right.active.manifest.pack_id)
            .then_with(|| {
                left.active
                    .descriptor
                    .shard_id
                    .as_str()
                    .cmp(right.active.descriptor.shard_id.as_str())
            })
            .then_with(|| left.semantic_sha256.cmp(&right.semantic_sha256))
    });

    // Only a shard that survived controls and both precedence passes can
    // affect this request. Dormant distributed candidates stay Disabled or
    // Shadowed in the activation report without opening a false gap.
    active.retain(|selection| {
        if !selection.active.manifest.provenance.is_close_match_approximation()
            || !is_distributed_pack_source(selection.active.source_kind)
            || APPROXIMATE_DISTRIBUTED_SHARDS_ALLOWED
        {
            return true;
        }
        incomplete = true;
        push_explanation(
            &mut report,
            request.limits,
            SemanticModelActivationExplanation {
                manifest_digest: selection.active.manifest.content_sha256.clone(),
                pack_id: Some(selection.active.manifest.pack_id.clone()),
                shard_id: selection.active.descriptor.shard_id.as_str().to_owned(),
                source_kind: selection.active.source_kind,
                source_id: selection.active.source_id.clone(),
                status: SemanticModelActivationStatus::ApproximateDistributedBlocked,
                reason: "approximate Rust dependency artifact from a distributed source is held until causal attribution is available for every consuming family (#10189, #10198, #10212); Installed includes user-supplied local bundles".to_owned(),
            },
        );
        false
    });

    // The current production's own extraction gaps remain authoritative;
    // historical generator metadata adds no gap once its exact replacement
    // survives controls and precedence for this evidence.
    for ((row_index, producer), indices) in stale_dependencies {
        let replacement = active.iter().find(|selection| {
            let shard = &selection.active;
            generated_manifests.contains(&shard.manifest.content_sha256)
                && shard.manifest.producer.name == producer
                && shard.manifest.producer.has_current_dependency_revision()
                && !shard.approximate()
                && selection.evidence_rank == EvidenceRank::ExactArtifact
                && shard.matching_evidence.contains(&evidence[row_index])
        });
        if let Some(replacement) = replacement {
            for index in indices {
                let explanation = &mut report.explanations[index];
                explanation.status = SemanticModelActivationStatus::Shadowed;
                explanation.reason.push_str(&format!(
                    "; superseded by exact current generated manifest {}",
                    replacement.active.manifest.content_sha256
                ));
            }
        } else {
            incomplete = true;
        }
    }

    if let Some(Ok(expected_version)) = assumed_toolchain.as_ref() {
        let final_assumption = if incomplete {
            Err("the final stdlib selection is incomplete".to_owned())
        } else {
            assumed_rust_toolchain(request, active.iter().map(|selection| &selection.active))
        };
        if final_assumption.as_ref().ok() != Some(expected_version) {
            let reason = format!(
                "no stable assumed Rust toolchain: expected {expected_version}, final selection: {final_assumption:?}"
            );
            active.retain(|selection| {
                let shard = &selection.active;
                let assumed_companion = selection.active.assumed_rust_toolchain;
                if assumed_companion {
                    excluded_shards.insert(ActivationExclusions::key(
                        &shard.manifest,
                        &shard.descriptor,
                    ));
                    push_explanation(
                        &mut report,
                        request.limits,
                        SemanticModelActivationExplanation {
                            manifest_digest: shard.manifest.content_sha256.clone(),
                            pack_id: Some(shard.manifest.pack_id.clone()),
                            shard_id: shard.descriptor.shard_id.as_str().to_owned(),
                            source_kind: shard.source_kind,
                            source_id: shard.source_id.clone(),
                            status: SemanticModelActivationStatus::Incompatible,
                            reason: reason.clone(),
                        },
                    );
                }
                !assumed_companion
            });
        }
    }

    for selection in &active {
        // A review-gated pack reaches this push through host approval or an
        // explicit compatible enable. Preserve which authority admitted it.
        let mut reason = if selection.active.approximate() {
            approximate_activation_reason(request, &selection.active)
        } else if selection.active.manifest.safety.review_required
            && request
                .host_activation
                .approves_validated_manifest(&selection.active.manifest)
        {
            "strict activation evidence and verified host inventory approval selected this shard"
                .to_owned()
        } else if selection.active.manifest.safety.review_required {
            "strict activation evidence and an explicit enable control selected this shard"
                .to_owned()
        } else {
            "strict activation evidence and controls selected this shard".to_owned()
        };
        // A pack whose requirement is a compatible range rather than an exact
        // build has to say which range admitted this workspace, and which
        // build the surface it serves was extracted from, so an
        // `external_indexed` answer stays attributable to a stated
        // requirement instead of to an unnamed match (#3465). The pack
        // version is that extraction identity; it is the provenance the
        // requirement no longer carries.
        if selection.active.approximate() || !selection.matched_requirements.is_empty() {
            reason.push_str("; pack version ");
            reason.push_str(&selection.active.manifest.version);
            for matched in &selection.matched_requirements {
                reason.push_str("; ");
                reason.push_str(&matched.describe());
            }
        }
        if selection.active.assumed_rust_toolchain
            && let Some(toolchain) = &selection.active.matched_evidence.toolchain
            && let Some(version) = &toolchain.version
        {
            reason.push_str(&format!("; assumed {} toolchain {version}", toolchain.name));
        }
        // Only a toolchain floor gives an approximate stdlib shard a toolchain
        // version of its own; a pack-ID expectation matches without one.
        if selection.active.approximate()
            && !selection.active.assumed_rust_toolchain
            && selection
                .active
                .manifest
                .provenance
                .rust_artifact_approximation
                .is_none()
            && let Some(toolchain) = &selection.active.matched_evidence.toolchain
            && let Some(version) = &toolchain.version
        {
            reason.push_str(&format!(
                "; no {} toolchain was observed; the pack admits every release from the declared floor {version}",
                toolchain.name
            ));
        }
        if let Some((source_kind, source_id)) = &selection.extraction_deferred_to {
            reason.push_str(&format!(
                "; extraction authority defers to the exact artifact extraction from {} source {source_id}",
                source_kind.as_str()
            ));
        }
        if let Some(record) = &selection
            .active
            .manifest
            .provenance
            .rust_artifact_approximation
            && let Some(resolved) = selection
                .active
                .matched_evidence
                .package
                .as_ref()
                .and_then(|package| package.version.as_ref())
            && let Ok(approximation_reason) = record.activation_reason(resolved)
        {
            reason.push_str("; ");
            reason.push_str(&approximation_reason);
        }
        push_explanation(
            &mut report,
            request.limits,
            SemanticModelActivationExplanation {
                manifest_digest: selection.active.manifest.content_sha256.clone(),
                pack_id: Some(selection.active.manifest.pack_id.clone()),
                shard_id: selection.active.descriptor.shard_id.as_str().to_owned(),
                source_kind: selection.active.source_kind,
                source_id: selection.active.source_id.clone(),
                status: SemanticModelActivationStatus::Active,
                reason,
            },
        );
    }
    report.explanations.sort_by(|left, right| {
        left.manifest_digest
            .cmp(&right.manifest_digest)
            .then_with(|| left.shard_id.cmp(&right.shard_id))
            .then_with(|| left.source_kind.cmp(&right.source_kind))
            .then_with(|| left.source_id.cmp(&right.source_id))
            .then_with(|| left.status.cmp(&right.status))
    });

    let active_packs = active
        .iter()
        .map(|selection| {
            let manifest = &selection.active.manifest;
            (
                manifest.content_sha256.clone(),
                (
                    manifest.pack_id.clone(),
                    manifest.semantic_sha256.clone(),
                    manifest.completeness,
                    crate::analyzer::semantic_model::producer::generated_requires_loss_receipt(
                        &manifest.language,
                        manifest.schema_version,
                    ),
                    // A deferred extraction's authority is withdrawn in favour
                    // of the exact one it defers to (#9474).
                    manifest.extraction.is_some() && !selection.active.extraction_deferred,
                ),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut extraction_gaps = Vec::new();
    let mut extraction_gap_counts = BTreeMap::new();
    let mut packs_naming_every_loss = HashSet::default();
    let mut packs_requiring_loss_receipt = HashSet::default();
    for (
        manifest_digest,
        (pack_id, semantic_digest, completeness, jvm_receipt_schema, extracted),
    ) in active_packs
    {
        let extraction = match catalog.extraction_activation(&manifest_digest) {
            Ok(extraction) => extraction,
            Err(error) => {
                push_request_explanation(
                    &mut report,
                    request.limits,
                    format!("read extraction gaps for active pack {pack_id}: {error}"),
                );
                return SemanticModelResolutionOutcome::Unavailable(report);
            }
        };
        // Accounting covers only what an extractor rejected. A pack it names every
        // loss of must be an artifact extraction (an authored pack may omit
        // declarations on purpose and report no reject), and every reject must
        // name a declaration: a rejected source entry is a whole file no
        // declaration-scoped gap covers (#14133).
        // The extraction itself is the authority boundary. Curated release
        // packs may carry the same extracted manifest without generated rows.
        let requires_receipt = jvm_receipt_schema && extracted;
        if requires_receipt {
            packs_requiring_loss_receipt.insert(semantic_digest.clone());
        }
        let names_every_loss =
            extraction_names_every_loss(completeness, extraction.as_ref(), requires_receipt);
        if extracted && names_every_loss {
            packs_naming_every_loss.insert(semantic_digest);
        }
        if let Some(crate::analyzer::semantic_model::PackExtractionActivation {
            accounting, ..
        }) = extraction
        {
            extraction_gap_counts.insert(manifest_digest, accounting.gaps.len());
            extraction_gaps.extend(accounting.gaps.into_iter().map(|gap| {
                ActivePackExtractionGap {
                    pack_id: pack_id.clone(),
                    declaration: gap.declaration,
                    reason: gap.reason,
                }
            }));
        } else {
            extraction_gap_counts.insert(manifest_digest, 0);
        }
    }
    for explanation in &mut report.explanations {
        if explanation.status == SemanticModelActivationStatus::Active
            && let Some(gaps) = extraction_gap_counts.get(&explanation.manifest_digest)
        {
            explanation.reason = format!("{}; gaps: {gaps}", explanation.reason);
        }
    }
    extraction_gaps.sort_by(|left, right| {
        left.declaration
            .cmp(&right.declaration)
            .then_with(|| left.pack_id.cmp(&right.pack_id))
            .then_with(|| left.reason.cmp(&right.reason))
    });
    let extraction_gaps = extraction_gaps
        .into_iter()
        .map(Arc::new)
        .collect::<Vec<_>>();
    let mut extraction_gaps_by_declaration = map_with_capacity(extraction_gaps.len());
    for (index, gap) in extraction_gaps.iter().enumerate() {
        extraction_gaps_by_declaration
            .entry(gap.declaration.clone())
            .or_insert_with(Vec::new)
            .push(index);
    }
    report.extraction_gaps = extraction_gaps.len();

    let active_model_set_hash = hash_active_models_in_host_context(
        &active,
        &extraction_gaps,
        &packs_naming_every_loss,
        &packs_requiring_loss_receipt,
        rust_cargo_graph,
        request.host_activation.identity(),
    );
    let mut shards = active
        .into_iter()
        .map(|selection| std::sync::Arc::new(selection.active))
        .collect::<Vec<_>>();
    report.phase_measurements.decode_hydration_nanos = decode_hydration_nanos;
    let matcher_started = Instant::now();
    let indexes = match MatcherIndexes::build(&shards, request.limits, cancellation, &mut report) {
        Ok(indexes) => indexes,
        Err(reason) => {
            push_request_explanation(&mut report, request.limits, reason);
            return if cancellation.is_cancelled() {
                SemanticModelResolutionOutcome::Cancelled(report)
            } else {
                SemanticModelResolutionOutcome::Unavailable(report)
            };
        }
    };
    report.phase_measurements.matcher_construction_nanos = elapsed_ns(matcher_started);
    report.retained_bytes =
        report
            .retained_bytes
            .saturating_add(report.host_activation.as_ref().map_or(0, |host| {
                (std::mem::size_of_val(host.as_ref())
                    + host.inventory_sha256.capacity()
                    + host.approval_identity.capacity()) as u64
            }));
    let excluded_shards = ActivationExclusions::new(excluded_shards);
    report.phase_measurements.catalog_sql_statements = catalog
        .sql_statement_count()
        .saturating_sub(activation_sql_start);
    crate::profiling::note_with(|| {
        format!(
            "semantic_pack.activation_phases {:?}",
            report.phase_measurements
        )
    });
    // Refuse before opening a catalog reader when the accounting inputs already
    // exceed the budget; `report.retained_bytes` stays the base subtotal that
    // `ResolvedActiveSemanticModels::new` normalizes, unless a refusal reports
    // the full attempted total.
    let projected_retained_bytes = ResolvedActiveSemanticModels::projected_retained_bytes(
        report.retained_bytes,
        &shards,
        &excluded_shards,
    );
    if projected_retained_bytes > request.limits.max_retained_bytes {
        report.retained_bytes = projected_retained_bytes;
        push_request_explanation(
            &mut report,
            request.limits,
            "semantic-model retained-byte budget exceeded".to_owned(),
        );
        return SemanticModelResolutionOutcome::Unavailable(report);
    }
    let (source_reader, row_identities) =
        match catalog.runtime_source_reader_with_shard_keys(shards.iter().map(|shard| {
            (
                shard.manifest.content_sha256.as_str(),
                shard.descriptor.shard_id.as_str(),
                shard.source_kind,
            )
        })) {
            Ok(reader) => reader,
            Err(error) => {
                report.retained_bytes = projected_retained_bytes;
                push_request_explanation(&mut report, request.limits, error.to_string());
                return SemanticModelResolutionOutcome::Unavailable(report);
            }
        };
    for (shard, identity) in shards.iter_mut().zip(row_identities) {
        debug_assert_eq!(
            (&source_reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
                .callable_values_presence(identity)
                .expect("selected shard marker exists"),
            shard.has_callable_values,
        );
        let shard = Arc::get_mut(shard).expect("active shard has not been published");
        Arc::get_mut(&mut shard.metadata)
            .expect("shard metadata has not been published")
            .row_store = Some(identity);
    }
    let source_reader = Arc::new(source_reader);
    let request_source = Arc::new(
        crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
            source_reader.clone(),
            &active_model_set_hash,
        ),
    );
    let mut resolved = ResolvedActiveSemanticModels::new(
        active_model_set_hash,
        Some(source_reader),
        shards,
        indexes,
        extraction_gaps,
        extraction_gaps_by_declaration,
        excluded_shards,
        report.clone(),
    )
    .with_host_activation(Arc::clone(&request.host_activation));
    resolved.packs_naming_every_loss = packs_naming_every_loss;
    resolved.packs_requiring_loss_receipt = packs_requiring_loss_receipt;
    resolved
        .install_request_source(Some(request_source))
        .expect("activation source retains its reader");
    // Every outcome below states the activation's full retained total, the
    // attempted one when it trips the budget.
    report.retained_bytes = resolved.retained_bytes();
    // Enforce the retained-byte limit against `resolved.retained_bytes()` as
    // the single owner of activation retention accounting (shards, indexes,
    // host activation, excluded shards, inventory provider ids, etc.).
    if resolved.retained_bytes() > request.limits.max_retained_bytes {
        push_request_explanation(
            &mut report,
            request.limits,
            "semantic-model retained-byte budget exceeded".to_owned(),
        );
        return SemanticModelResolutionOutcome::Unavailable(report);
    }
    if incomplete {
        SemanticModelResolutionOutcome::Incomplete {
            usable: (!resolved.shards.is_empty()).then_some(resolved),
            report,
        }
    } else {
        SemanticModelResolutionOutcome::Ready(resolved)
    }
}

pub fn acquire_active_semantic_models(
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    request: &SemanticModelActivationRequest,
    cancellation: &CancellationToken,
) -> SemanticModelRuntimeOutcome {
    acquire_active_semantic_models_with_evidence(
        analyzer,
        catalog,
        persistence,
        request,
        None,
        cancellation,
    )
}

/// Acquire one selection and return its exact read before releasing the
/// producer lock, even when the caller runs inside an older query scope.
pub fn acquire_active_semantic_models_with_read(
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    request: &SemanticModelActivationRequest,
    cancellation: &CancellationToken,
) -> (
    SemanticModelRuntimeOutcome,
    super::SemanticModelActivationRead,
) {
    acquire_active_semantic_models_with_evidence_and_read(
        analyzer,
        catalog,
        persistence,
        request,
        None,
        cancellation,
    )
}

fn resolve_against_snapshot<T: Eq, R>(
    snapshot: &T,
    current: impl FnOnce() -> T,
    resolve: impl FnOnce() -> R,
) -> Result<R, R> {
    let outcome = resolve();
    if &current() == snapshot {
        Ok(outcome)
    } else {
        Err(outcome)
    }
}

/// Acquire and atomically publish one generation's overlay and discovery evidence.
/// A failed acquisition leaves the previously complete publication unchanged.
pub fn acquire_active_semantic_models_with_evidence(
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    request: &SemanticModelActivationRequest,
    dependency_evidence: Option<&[DependencyEvidencePublication]>,
    cancellation: &CancellationToken,
) -> SemanticModelRuntimeOutcome {
    acquire_active_semantic_models_with_evidence_and_read(
        analyzer,
        catalog,
        persistence,
        request,
        dependency_evidence,
        cancellation,
    )
    .0
}

pub(crate) fn validate_host_binding(
    analyzer: &dyn IAnalyzer,
    request: &SemanticModelActivationRequest,
) -> Result<(), super::CatalogError> {
    if let Some(committed) = analyzer
        .snapshot_caches()
        .and_then(|caches| caches.semantic_models().host_activation())
        && committed.identity() != request.host_activation.identity()
    {
        return Err(super::CatalogError::ActivationBindingConflict {
            field: "host",
            committed: format!("{:?}", committed.identity()),
        });
    }
    Ok(())
}

/// Private receipt for root validation against one captured owner revision.
/// Internal activation never calls the overridable public trait setter.
struct ValidatedHostActivation {
    host: Arc<super::HostActivationContext>,
    revision: u64,
    producer_revision: Option<u64>,
}

fn validate_host_root<A: IAnalyzer + ?Sized>(
    analyzer: &A,
    host: &super::HostActivationContext,
) -> Result<(), String> {
    if host.requires_analyzed_root_validation() {
        host.validate_analyzed_root(analyzer.project().root())?;
    }
    Ok(())
}

/// Implementation of the existing provided trait method. Validation runs
/// before the publication lock, and the sole immutable slot commits under it.
/// Re-binding the authority already committed on the analyzer's (possibly
/// shared) cache is a no-op.
pub(crate) fn bind_analyzer_host_activation<A: IAnalyzer + ?Sized>(
    analyzer: &A,
    host: Arc<super::HostActivationContext>,
) -> Result<(), String> {
    let cache = analyzer
        .snapshot_caches()
        .map(|caches| caches.semantic_models());
    let revision = cache.map(|cache| {
        cache
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned")
            .revision
    });
    validate_host_root(analyzer, &host)?;
    // A derived view (a pinned generation, for example) shares its owner's
    // activation cache, so this authority may already be committed there.
    // Binding it again is not a conflict even when the shared generation has
    // retired and closed admission; a different authority still is.
    if cache.is_some_and(|cache| {
        cache
            .host_activation()
            .is_some_and(|bound| bound.identity() == host.identity())
    }) {
        return Ok(());
    }
    match (cache, revision) {
        (Some(cache), Some(revision)) => cache
            .commit_host_activation(ValidatedHostActivation {
                host,
                revision,
                producer_revision: None,
            })
            .map_err(|error| error.to_string()),
        _ if host.identity() == super::LIBRARY_NONE_APPROVAL_IDENTITY => Ok(()),
        _ => Err("host activation requires an analyzer activation-context owner".into()),
    }
}

/// Root validation is outside L2; its captured producer revision and authority
/// commit are one decision under L2, before any source can be staged.
pub(crate) fn bind_host_authority(
    analyzer: &dyn IAnalyzer,
    request: &SemanticModelActivationRequest,
) -> Result<(), super::CatalogError> {
    let bind = || -> Result<(), super::CatalogError> {
        let cache = analyzer
            .snapshot_caches()
            .map(|caches| caches.semantic_models());
        let revision = cache.map(|cache| {
            let published = cache
                .published
                .lock()
                .expect("semantic-model publication mutex poisoned");
            (
                published.revision,
                published.producer_revision.unwrap_or(published.revision),
            )
        });
        validate_host_root(analyzer, &request.host_activation).map_err(|reason| {
            super::CatalogError::ActivationBindingConflict {
                field: "host",
                committed: reason,
            }
        })?;
        #[cfg(test)]
        if let Some(cache) = cache {
            cache.observe_acquisition("host validated");
        }
        match (cache, revision) {
            (Some(cache), Some((revision, producer_revision))) => {
                cache.commit_host_activation(ValidatedHostActivation {
                    host: Arc::clone(&request.host_activation),
                    revision,
                    producer_revision: Some(producer_revision),
                })
            }
            _ if request.host_activation.identity() == super::LIBRARY_NONE_APPROVAL_IDENTITY => {
                Ok(())
            }
            _ => Err(super::CatalogError::ActivationBindingConflict {
                field: "host",
                committed: "host activation requires an analyzer activation-context owner".into(),
            }),
        }
    };
    bind()
}

pub fn acquire_active_semantic_models_with_evidence_and_read(
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    request: &SemanticModelActivationRequest,
    dependency_evidence: Option<&[DependencyEvidencePublication]>,
    cancellation: &CancellationToken,
) -> (
    SemanticModelRuntimeOutcome,
    super::SemanticModelActivationRead,
) {
    let cache = analyzer
        .snapshot_caches()
        .map(|caches| caches.semantic_models());
    let refusal = |operation, error| {
        let outcome = catalog_lifecycle_error(request.limits, operation, error);
        let read = super::SemanticModelActivationRead::reduce(
            super::SemanticModelActivationInput::Runtime {
                ecosystems: &[],
                runtime: Some(&outcome),
            },
        );
        let read = match cache {
            Some(cache) => cache.charge_activation_read(read),
            None => read,
        };
        (outcome, read)
    };
    if cancellation.is_cancelled() {
        return refusal(
            "activation cancelled before selection",
            super::CatalogError::Cancelled,
        );
    }
    // A same-thread nested call can already hold this owner's lease.
    if let Err(error) = catalog.refuse_nested_activation_publication() {
        return refusal("catalog acquisition scope", error);
    }
    if let Err(error) = validate_host_binding(analyzer, request) {
        return refusal("select host authority", error);
    }
    let activation = match cache
        .map(|cache| cache.begin_activation_cancellable(true, None, Some(cancellation), || {}))
        .transpose()
    {
        Ok(activation) => activation,
        Err(error) => return refusal("activation admission", error),
    };
    let restore = || {
        if let Some(cache) = cache {
            cache.restore_cancelled_activation(
                activation
                    .as_ref()
                    .and_then(|(_, previous)| previous.clone()),
            );
        }
    };
    if activation
        .as_ref()
        .is_some_and(|(guard, _)| guard._guard.is_none())
    {
        return refusal(
            "activation admission",
            super::CatalogError::ActivationBindingConflict {
                field: "producer revision",
                committed: "activation owner is retired".into(),
            },
        );
    }
    if cancellation.is_cancelled() {
        restore();
        return refusal("activation admission", super::CatalogError::Cancelled);
    }
    match catalog.with_activation_publication(|receipt| {
        // This public raw API stages directly on the runtime cache, bypassing the
        // transaction's remember_catalog_source boundary. It therefore binds here;
        // transaction factories bind only at their shared staging boundary.
        // Another first producer may have bound host authority while we waited.
        // Refuse before staging a recipe, and restore the publication withdrawn by
        // admission; the refusal belongs only to this call.
        if let Err(error) = bind_host_authority(analyzer, request) {
            let outcome = catalog_lifecycle_error(request.limits, "select host authority", error);
            let read = super::SemanticModelActivationRead::reduce(
                super::SemanticModelActivationInput::Runtime {
                    ecosystems: &[],
                    runtime: Some(&outcome),
                },
            );
            let read = match cache {
                Some(cache) => {
                    cache.restore_cancelled_activation(
                        activation
                            .as_ref()
                            .and_then(|(_, previous)| previous.clone()),
                    );
                    cache.charge_activation_read(read)
                }
                None => read,
            };
            return (outcome, read);
        }
        #[cfg(test)]
        if let Some(cache) = cache {
            cache.observe_acquisition("raw source");
        }
        let selection = cache.map_or(Ok(()), |cache| {
            let source = crate::analyzer::packs_document::SelectedCatalogSource::runtime(
                catalog,
                request,
                dependency_evidence,
                persistence,
                &cache.budget,
            );
            let valid = source.validation();
            cache.stage_catalog_source(source)?;
            valid
        });
        let acquired = match selection {
            Err(error) => Err(error),
            Ok(()) => acquire_active_semantic_models_with_runtime_artifacts(
                receipt,
                analyzer,
                catalog,
                persistence,
                request,
                dependency_evidence,
                RuntimeArtifactPublication::default(),
                cancellation,
            ),
        };
        let mut outcome = match acquired {
            Ok(outcome) => outcome,
            Err(error) => {
                let refused = matches!(
                    error,
                    super::CatalogError::ActivationBindingConflict { .. }
                        | super::CatalogError::ConcurrentCatalogChange
                );
                if refused {
                    if let Some(cache) = cache {
                        cache.restore_cancelled_activation(
                            activation
                                .as_ref()
                                .and_then(|(_, previous)| previous.clone()),
                        );
                    }
                    // Conversion is call-local and follows restoration. No staged
                    // source, snapshot or failed status is committed by this arm.
                    let outcome = catalog_lifecycle_error(request.limits, "select catalog", error);
                    let read = super::SemanticModelActivationRead::reduce(
                        super::SemanticModelActivationInput::Runtime {
                            ecosystems: &[],
                            runtime: Some(&outcome),
                        },
                    );
                    let read = cache.map_or_else(
                        || read.clone(),
                        |cache| cache.charge_activation_read(read.clone()),
                    );
                    return (outcome, read);
                }
                catalog_lifecycle_error(request.limits, "select catalog", error)
            }
        };
        let read = super::SemanticModelActivationRead::reduce(
            super::SemanticModelActivationInput::Runtime {
                ecosystems: &[],
                runtime: Some(&outcome),
            },
        );
        let read = match cache {
            Some(cache) if matches!(outcome, SemanticModelRuntimeOutcome::Cancelled(_)) => {
                let read = if !cache.restore_cancelled_activation(
                    activation
                        .as_ref()
                        .and_then(|(_, previous)| previous.clone()),
                ) {
                    outcome = stale_generation_outcome(request.limits);
                    super::SemanticModelActivationRead::reduce(
                        super::SemanticModelActivationInput::Runtime {
                            ecosystems: &[],
                            runtime: Some(&outcome),
                        },
                    )
                } else {
                    read
                };
                cache.charge_activation_read(read)
            }
            Some(cache) => match cache.complete_activation_result(read) {
                Ok(read) => read,
                Err(stale) => {
                    outcome = stale_generation_outcome(request.limits);
                    stale
                }
            },
            None => read,
        };
        (outcome, read)
    }) {
        Ok(result) => result,
        Err(error) => {
            restore();
            refusal("catalog acquisition scope", error)
        }
    }
}

/// Dependency selection and its already chosen question reader are operands
/// of the same publication. This is transaction-local data, not another owner.
/// The Read commits `data` with the snapshot produced using `row_reader_source`.
pub(crate) struct SelectedDependencyPublication {
    kind: crate::analyzer::workspace::DependencyPackPublicationKind,
    data: SemanticModelPublicationData,
    jvm_dependency_selected: bool,
    row_reader_source:
        Option<Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>>,
}

impl SelectedDependencyPublication {
    pub(crate) fn new(
        analyzer: &dyn IAnalyzer,
        catalog: &SemanticPackCatalog,
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
        kind: crate::analyzer::workspace::DependencyPackPublicationKind,
        refreshed: &[crate::analyzer::DependencyPackEcosystem],
        request_evidence: &HashMap<
            crate::analyzer::DependencyPackEcosystem,
            DependencyRequestEvidence,
        >,
    ) -> Self {
        use crate::analyzer::workspace::DependencyPackPublicationKind;
        let mut data = analyzer
            .snapshot_caches()
            .map(|caches| {
                let published = caches
                    .semantic_models()
                    .published
                    .lock()
                    .expect("semantic-model publication mutex poisoned");
                published.staged.as_ref().unwrap_or(&published.data).clone()
            })
            .unwrap_or_default();
        data.dependency_request_evidence = request_evidence.clone();
        if let Some(source) = analyzer
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().operation_catalog_source())
            && let Some(activated) = &mut data.activated_dependency_ecosystems
        {
            activated.retain(|ecosystem| source.retains_dependency_ecosystem(*ecosystem));
        }
        if let Some(source) = analyzer
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().operation_catalog_source())
        {
            data.dependency_evidence.retain(|language, _| {
                crate::analyzer::DependencyPackEcosystem::ALL
                    .iter()
                    .filter(|ecosystem| ecosystem.languages().contains(language))
                    .all(|ecosystem| source.retains_dependency_ecosystem(*ecosystem))
            });
            data.stale_dependency_ecosystems
                .retain(|ecosystem| source.retains_dependency_ecosystem(*ecosystem));
        }
        match kind {
            DependencyPackPublicationKind::Full => {
                data.activated_dependency_ecosystems = Some(refreshed.to_vec());
                data.stale_dependency_ecosystems.clear();
                data.requires_whole_dependency_refresh = false;
            }
            DependencyPackPublicationKind::Subset => {
                // None means a Full has not established the whole inventory;
                // request evidence still names known subset contributions.
                if let Some(activated) = &mut data.activated_dependency_ecosystems {
                    for ecosystem in refreshed {
                        if !activated.contains(ecosystem) {
                            activated.push(*ecosystem);
                        }
                    }
                }
                data.stale_dependency_ecosystems
                    .retain(|ecosystem| !refreshed.contains(ecosystem));
            }
        }
        // Explicit activation evidence can select JVM shards even when JVM
        // dependency discovery is disabled. Keep the reader available whenever
        // JVM discovery was selected OR the resolved active set carries a
        // request-owned JVM shard, without binding a JVM request owner onto an
        // empty/non-JVM activation whose packs.json disabled JVM discovery.
        let jvm_dependency_selected = refreshed
            .contains(&crate::analyzer::DependencyPackEcosystem::Jvm)
            || data
                .activated_dependency_ecosystems
                .as_ref()
                .is_some_and(|selected| {
                    selected.contains(&crate::analyzer::DependencyPackEcosystem::Jvm)
                })
            || data
                .dependency_request_evidence
                .contains_key(&crate::analyzer::DependencyPackEcosystem::Jvm);
        let row_reader_source = request_row_reader_source(analyzer, catalog, release_selection);
        Self {
            kind,
            data,
            jvm_dependency_selected,
            row_reader_source,
        }
    }
}

/// Borrowed runtime-artifact evidence committed with one model publication.
/// Neither ecosystem can be updated independently of that publication boundary.
#[derive(Clone, Copy, Default)]
pub(crate) struct RuntimeArtifactPublication<'a> {
    pub(crate) dependency_publication: Option<&'a SelectedDependencyPublication>,
    pub(crate) pending_languages: &'a [Language],
    pub(crate) pending_previous: Option<&'a PendingDependencyPublication>,
    pub(crate) withdrawn_dependency_languages: &'a [Language],
    pub(crate) jdk_artifacts_by_configured_home:
        Option<&'a HashMap<PathBuf, SemanticModelActivationEvidence>>,
    pub(crate) python_runtime:
        Option<&'a brokk_bifrost_store_api::python_runtime::PythonRuntimeProviderPublication>,
    pub(crate) prepared_python: Option<PreparedPythonRuntimePublication>,
}

#[derive(Clone, Copy)]
pub(crate) enum PreparedPythonRuntimePublication {
    Select([u8; 32]),
    Withdraw,
}

/// Publish runtime source-binding evidence with the activated models. Ordinary
/// acquisition preserves existing evidence when publishing another ecosystem.
#[allow(clippy::too_many_arguments)]
pub(crate) fn acquire_active_semantic_models_with_runtime_artifacts(
    receipt: &ActivationPublicationReceipt<'_>,
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    request: &SemanticModelActivationRequest,
    dependency_evidence: Option<&[DependencyEvidencePublication]>,
    runtime_artifacts: RuntimeArtifactPublication<'_>,
    cancellation: &CancellationToken,
) -> Result<SemanticModelRuntimeOutcome, super::CatalogError> {
    acquire_active_semantic_models_with_inputs(
        receipt,
        analyzer,
        catalog,
        persistence,
        &ActivationInputs::from(request.clone()),
        dependency_evidence,
        runtime_artifacts,
        cancellation,
    )
}

pub(crate) fn request_row_reader_source(
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
) -> Option<Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>> {
    analyzer
        .snapshot_caches()
        .and_then(|caches| caches.semantic_models().native_inventory_store())
        .and_then(|store| {
            analyzer.request_row_reader_source(
                &catalog
                    .pinned_catalog_source(store.preparation_cache().composition_cache())
                    .with_release_selection(release_selection.clone()),
            )
        })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn acquire_active_semantic_models_with_inputs(
    receipt: &ActivationPublicationReceipt<'_>,
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    inputs: &ActivationInputs,
    dependency_evidence: Option<&[DependencyEvidencePublication]>,
    runtime_artifacts: RuntimeArtifactPublication<'_>,
    cancellation: &CancellationToken,
) -> Result<SemanticModelRuntimeOutcome, super::CatalogError> {
    let owner_cancellation = analyzer
        .snapshot_caches()
        .map(|caches| caches.semantic_models().activation_cancellation())
        .unwrap_or_default();
    let cancellation = cancellation.combined_with(&owner_cancellation);
    let cancellation = &cancellation;
    let request = &inputs.request;
    let row_reader_source = match runtime_artifacts.dependency_publication {
        Some(selection) => selection.row_reader_source.clone(),
        None => request_row_reader_source(analyzer, catalog, &request.release_selection),
    };
    acquire_with_resolution(
        receipt,
        analyzer,
        catalog,
        persistence,
        request,
        inputs.rust_cargo_graph.as_ref(),
        dependency_evidence,
        runtime_artifacts,
        &inputs.preparation_failures,
        cancellation,
        row_reader_source,
        || {
            let context = super::catalog::CatalogActivationLoadContext::default();
            resolve_active_semantic_models_with_loader(
                catalog,
                request,
                inputs.rust_cargo_graph.as_ref(),
                cancellation,
                |candidate| catalog.load_for_activation(candidate, &context),
            )
        },
    )
}

/// Exercise the pre-row activation path through the same publication and limits.
#[cfg(any(test, feature = "test-support"))]
pub fn acquire_eager_semantic_models_for_test(
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    request: &SemanticModelActivationRequest,
    cancellation: &CancellationToken,
) -> SemanticModelRuntimeOutcome {
    catalog
        .with_activation_publication(|receipt| {
            let cache = analyzer
                .snapshot_caches()
                .map(|caches| caches.semantic_models());
            let activation = cache.map(|cache| cache.begin_activation_with_previous(true));
            let owner_cancellation = cache
                .map(|cache| cache.activation_cancellation())
                .unwrap_or_default();
            let cancellation = cancellation.combined_with(&owner_cancellation);
            let cancellation = &cancellation;
            let outcome = acquire_with_resolution(
                receipt,
                analyzer,
                catalog,
                None,
                request,
                None,
                None,
                RuntimeArtifactPublication::default(),
                &[],
                cancellation,
                None,
                || {
                    resolve_active_semantic_models_with_loader(
                        catalog,
                        request,
                        None,
                        cancellation,
                        |candidate| catalog.load_decoded_for_test(candidate),
                    )
                },
            );
            let mut outcome = match outcome {
                Ok(outcome) => outcome,
                Err(error) => {
                    if let Some(cache) = cache {
                        cache.restore_cancelled_activation(
                            activation
                                .as_ref()
                                .and_then(|(_, previous)| previous.clone()),
                        );
                    }
                    return catalog_lifecycle_error(request.limits, "acquire eager", error);
                }
            };
            if let Some(cache) = cache
                && cache
                    .complete_activation_result(super::SemanticModelActivationRead::reduce(
                        super::SemanticModelActivationInput::Runtime {
                            ecosystems: &[],
                            runtime: Some(&outcome),
                        },
                    ))
                    .is_err()
            {
                outcome = stale_generation_outcome(request.limits);
            }
            outcome
        })
        .unwrap_or_else(|error| {
            catalog_lifecycle_error(request.limits, "eager catalog acquisition scope", error)
        })
}

fn request_selects_semantic_models(request: &SemanticModelActivationRequest) -> bool {
    !request.evidence.is_empty()
        || !request.approximate_standard_libraries.is_empty()
        || request
            .controls
            .iter()
            .any(|control| control.action == super::SemanticModelControlAction::Enable)
}

#[allow(clippy::too_many_arguments)]
fn acquire_with_resolution(
    receipt: &ActivationPublicationReceipt<'_>,
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    request: &SemanticModelActivationRequest,
    rust_cargo_graph: Option<&super::RustSelectedCargoGraph>,
    dependency_evidence: Option<&[DependencyEvidencePublication]>,
    runtime_artifacts: RuntimeArtifactPublication<'_>,
    preparation_failures: &[brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::RecordedPreparationFailure],
    cancellation: &CancellationToken,
    request_source: Option<Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>>,
    resolve: impl Fn() -> SemanticModelResolutionOutcome,
) -> Result<SemanticModelRuntimeOutcome, super::CatalogError> {
    debug_assert!(
        !crate::analyzer::workspace_authority::memo_attribution(analyzer).is_capturing(),
        "model acquisition precedes captured reads of the published Models key"
    );

    bind_host_authority(analyzer, request)?;
    let resolve = || {
        let mut outcome = resolve();
        let (active, sibling_report) = match &mut outcome {
            SemanticModelResolutionOutcome::Ready(active) => (active, None),
            SemanticModelResolutionOutcome::Incomplete {
                usable: Some(active),
                report,
            } => (active, Some(report)),
            _ => return outcome,
        };
        active.set_preparation_failures(preparation_failures.to_vec());
        // The sibling report of an incomplete activation states the same total.
        if let Some(report) = sibling_report {
            report.retained_bytes = active.retained_bytes();
        }
        if active.retained_bytes() > request.limits.max_retained_bytes {
            let mut report = active.activation_report().clone();
            push_request_explanation(
                &mut report,
                request.limits,
                "semantic-model retained-byte budget exceeded by preparation failures".to_owned(),
            );
            return SemanticModelResolutionOutcome::Unavailable(report);
        }
        outcome
    };
    // Record selection before a failed or cancelled first activation. Keep
    // only a scalar here: retaining the Cargo graph before admission would
    // escape the publication's memory budget.
    if let Some(caches) = analyzer.snapshot_caches() {
        let mut published = caches
            .semantic_models()
            .published
            .lock()
            .expect("semantic-model publication mutex poisoned");
        let selected = request_selects_semantic_models(request);
        if published.models_selected != selected {
            published.models_selected = selected;
            published.bump_publication_seq();
        }
    }
    let RuntimeArtifactPublication {
        jdk_artifacts_by_configured_home,
        python_runtime,
        prepared_python,
        ..
    } = runtime_artifacts;
    let python_digest = match prepared_python {
        Some(PreparedPythonRuntimePublication::Select(digest)) => Some(digest),
        Some(PreparedPythonRuntimePublication::Withdraw) => None,
        None => python_runtime.map(|runtime| runtime.evidence_digest),
    };
    let request_key = match runtime_request_key(request) {
        Ok(key) => key,
        Err(reason) => {
            let mut report = SemanticModelActivationReport::default();
            push_request_explanation(&mut report, request.limits, reason);
            return Ok(SemanticModelRuntimeOutcome::Unavailable(report));
        }
    };
    let request_key = format!(
        "{request_key}:{}",
        preparation_failures_digest(preparation_failures)
    );
    if let Some(persistence) = persistence
        && let Err(error) =
            reconcile_active_models(receipt, analyzer, catalog, persistence, cancellation)
    {
        return acquisition_catalog_error(request.limits, "reconcile", error);
    }
    let catalog_identity = match selected_catalog_read(receipt, analyzer, catalog) {
        Ok(identity) => identity,
        Err(error) => return acquisition_catalog_error(request.limits, "identify", error),
    };
    #[cfg(test)]
    if let Some(caches) = analyzer.snapshot_caches() {
        caches
            .semantic_models()
            .observe_acquisition("catalog sampled");
    }
    let resolve_selected = || -> Result<SemanticModelResolutionOutcome, super::CatalogError> {
        let outcome = resolve();
        let outcome = if prepared_python.is_none()
            || matches!(outcome, SemanticModelResolutionOutcome::Ready(_))
        {
            with_python_provider_identity(outcome, python_digest)
        } else {
            outcome
        };
        if !matches!(outcome, SemanticModelResolutionOutcome::Cancelled(_)) {
            selected_catalog_read(receipt, analyzer, catalog)?;
        }
        Ok(outcome)
    };
    // The graph-identity memo is shared with DependencyActivationKey, so it is
    // keyed on content. A catalog without a content identity skips the memo.
    let content_identity = catalog.content_identity().ok();
    let provider_identity = python_digest
        .as_ref()
        .map(crate::analyzer::canonical_hash::lower_hex_string)
        .unwrap_or_default();
    let caches = analyzer.snapshot_caches();
    // Selection decides whether reexports are active, and only a reexport-bearing
    // Rust shard puts the Cargo graph into the cache key. The first activation
    // for a graph therefore resolves before the lookup and reuses that result on
    // a miss. The identity it computes is remembered under the inputs that
    // determine it, so a repeat activation looks up the snapshot without
    // resolving: the catalog identity covers the packs, the request key the
    // evidence and limits, the provider identity the Python publication, and the
    // graph digest the graph.
    let snapshot_content = analyzer.workspace_content_identity();
    // Both publication points below check this. The host's currentness probe
    // is observed again here: a source image that moved during resolution
    // publishes nothing, and the previous publication stays (#10979 B6).
    let content_is_current = || {
        analyzer.workspace_content_identity() == snapshot_content
            && crate::analyzer::packs_document::activation_currentness_unchanged()
    };
    let request_source_only_for_request_owned_shards = runtime_artifacts
        .dependency_publication
        .is_some_and(|selection| !selection.jvm_dependency_selected);
    let install_request_source = |outcome: &mut SemanticModelResolutionOutcome| {
        let Some(source) = &request_source else {
            return Ok(());
        };
        match outcome {
            SemanticModelResolutionOutcome::Ready(active)
            | SemanticModelResolutionOutcome::Incomplete {
                usable: Some(active),
                ..
            } => {
                if request_source_only_for_request_owned_shards
                    && !active.shards.iter().any(|shard| shard.request_owned())
                {
                    return Ok(());
                }
                active.install_request_source(Some(Arc::clone(source)))
            }
            _ => Ok(()),
        }
    };
    let mut graph_resolved = None;
    let graph_identity = match (caches, rust_cargo_graph) {
        (Some(caches), Some(graph)) => {
            let memo_key = content_identity.as_ref().map(|content| {
                graph_identity_memo_key(
                    &request_key,
                    &provider_identity,
                    content,
                    &cargo_graph_digest(graph, request),
                )
            });
            match memo_key
                .as_ref()
                .and_then(|memo_key| caches.semantic_models().remembered_graph_identity(memo_key))
            {
                Some(identity) => identity,
                None => {
                    let mut outcome = match resolve_against_snapshot(
                        &snapshot_content,
                        || analyzer.workspace_content_identity(),
                        resolve_selected,
                    ) {
                        Ok(outcome) => outcome?,
                        Err(outcome) => {
                            outcome?;
                            return Ok(stale_generation_outcome(request.limits));
                        }
                    };
                    if let Err(error) = install_request_source(&mut outcome) {
                        return acquisition_catalog_error(
                            request.limits,
                            "install request source",
                            error,
                        );
                    }
                    let identity = reexport_graph_identity(&outcome);
                    // A cancelled or unavailable resolution says nothing about
                    // what the inputs select.
                    if matches!(outcome, SemanticModelResolutionOutcome::Ready(_))
                        && let Some(memo_key) = memo_key
                    {
                        caches
                            .semantic_models()
                            .remember_graph_identity(memo_key, identity.clone());
                    }
                    graph_resolved = Some(outcome);
                    identity
                }
            }
        }
        _ => String::new(),
    };
    let source_identity = request_source.as_ref().and_then(|source| source.identity());
    let source_suffix = source_identity
        .map(|identity| {
            let mode = if request_source_only_for_request_owned_shards {
                ":request-owned-only"
            } else {
                ""
            };
            format!(
                ":{}{mode}",
                crate::analyzer::canonical_hash::lower_hex_string(&identity)
            )
        })
        .unwrap_or_default();
    let key = format!(
        "{request_key}:{provider_identity}:{graph_identity}:{}:{}:{}{source_suffix}",
        catalog_identity.instance_identity,
        catalog_identity.mutation_generation,
        catalog_identity.sqlite_data_version
    );
    // The activation guard asks whether the analyzer snapshot moved underneath
    // this resolution. Comparing the whole optional identity keeps an analyzer
    // that states none (an empty workspace) on its previous behavior instead of
    // reporting a permanent mismatch.
    let Some(caches) = caches else {
        let mut outcome = graph_resolved.take().map_or_else(resolve_selected, Ok)?;
        if let Err(error) = install_request_source(&mut outcome) {
            return acquisition_catalog_error(request.limits, "install request source", error);
        }
        if !content_is_current() {
            return Ok(stale_generation_outcome(request.limits));
        }
        if prepared_python.is_none()
            && let SemanticModelResolutionOutcome::Ready(active) = &outcome
            && let Err(error) = publish_active_models_at_catalog_read(
                receipt,
                analyzer,
                catalog,
                persistence,
                active,
                &active.activation_report().publication_diagnostics,
                cancellation,
            )
        {
            return acquisition_catalog_error(request.limits, "publish", error);
        }
        return Ok(runtime_outcome(
            outcome,
            SemanticModelRuntimeLifecycle::Uncached,
            jdk_artifacts_by_configured_home,
            python_runtime,
        ));
    };
    let (acquisition, _) = caches.semantic_models().values.acquire(&key, cancellation);
    Ok(match acquisition {
        BudgetedValueAcquisition::Cached { value } => {
            if let Err(error) =
                catalog.verify_selected_release_entries_available(&request.release_selection)
            {
                return Ok(catalog_lifecycle_error(
                    request.limits,
                    "verify selected release",
                    error,
                ));
            }
            let value = Arc::clone(value.arc());
            if !content_is_current() {
                return Ok(stale_generation_outcome(request.limits));
            }
            if prepared_python.is_none()
                && let Err(error) = publish_active_models_at_catalog_read(
                    receipt,
                    analyzer,
                    catalog,
                    persistence,
                    &value,
                    &value.activation_report().publication_diagnostics,
                    cancellation,
                )
            {
                return acquisition_catalog_error(request.limits, "publish", error);
            }
            let snapshot = match caches.semantic_models().publish_overlay(
                analyzer,
                OverlayActivation {
                    request,
                    rust_cargo_graph,
                },
                &value,
                dependency_evidence,
                runtime_artifacts,
                cancellation,
            ) {
                Ok(snapshot) => snapshot,
                Err(error) => return Ok(overlay_build_outcome(&value, error, request.limits)),
            };
            SemanticModelRuntimeOutcome::Ready {
                active: value,
                snapshot,
                lifecycle: SemanticModelRuntimeLifecycle::Cached,
            }
        }
        BudgetedValueAcquisition::Leader { permit } => {
            let mut outcome = graph_resolved.take().map_or_else(resolve_selected, Ok)?;
            if let Err(error) = install_request_source(&mut outcome) {
                return acquisition_catalog_error(request.limits, "install request source", error);
            }
            if let SemanticModelResolutionOutcome::Incomplete {
                usable: Some(active),
                report,
            } = &mut outcome
            {
                active.attach_constructor_index(&caches.semantic_models().constructor_index);
                report.retained_bytes = active.retained_bytes();
            }
            debug_assert!(
                rust_cargo_graph.is_none()
                    || !matches!(outcome, SemanticModelResolutionOutcome::Ready(_))
                    || reexport_graph_identity(&outcome) == graph_identity,
                "the remembered graph identity must equal the resolved one"
            );
            let SemanticModelResolutionOutcome::Ready(active) = outcome else {
                return Ok(runtime_outcome(
                    outcome,
                    SemanticModelRuntimeLifecycle::Built,
                    jdk_artifacts_by_configured_home,
                    python_runtime,
                ));
            };
            if !content_is_current() {
                return Ok(stale_generation_outcome(request.limits));
            }
            let mut active = active;
            active.attach_presence_memo(&caches.semantic_models().presence_memo);
            active.attach_constructor_index(&caches.semantic_models().constructor_index);
            // The active models are the analyzer's selected state, published
            // in its snapshot, not an optional cache: their charge cannot be
            // refused (the construction limit already bounds them).
            active.charge = AllocationCharge::acquire_required(
                &caches.semantic_models().budget,
                active.retained_bytes().try_into().unwrap_or(usize::MAX),
            );
            let active = Arc::new(active);
            if prepared_python.is_none()
                && let Err(error) = publish_active_models_at_catalog_read(
                    receipt,
                    analyzer,
                    catalog,
                    persistence,
                    &active,
                    &active.activation_report().publication_diagnostics,
                    cancellation,
                )
            {
                return acquisition_catalog_error(request.limits, "publish", error);
            }
            let snapshot = match caches.semantic_models().publish_overlay(
                analyzer,
                OverlayActivation {
                    request,
                    rust_cargo_graph,
                },
                &active,
                dependency_evidence,
                runtime_artifacts,
                cancellation,
            ) {
                Ok(snapshot) => snapshot,
                Err(error) => return Ok(overlay_build_outcome(&active, error, request.limits)),
            };
            if prepared_python.is_none() {
                permit.publish_complete(SharedAllocation::new(Arc::clone(&active)));
            }
            SemanticModelRuntimeOutcome::Ready {
                active,
                snapshot,
                lifecycle: SemanticModelRuntimeLifecycle::Built,
            }
        }
        BudgetedValueAcquisition::Cancelled => {
            SemanticModelRuntimeOutcome::Cancelled(SemanticModelActivationReport::default())
        }
        BudgetedValueAcquisition::Rejected => {
            unreachable!("semantic-model runtime cache never publishes deterministic rejections")
        }
    })
}

pub(crate) fn overlay_build_outcome(
    active: &ResolvedActiveSemanticModels,
    error: SemanticModelOverlayBuildError,
    limits: SemanticModelRuntimeLimits,
) -> SemanticModelRuntimeOutcome {
    let mut report = active.activation_report().clone();
    let reason = match error {
        SemanticModelOverlayBuildError::Cancelled => {
            return SemanticModelRuntimeOutcome::Cancelled(report);
        }
        // `From<FamilyOpen>` maps a cancelled read to `Cancelled`, so an open
        // family here is a read that failed or was refused.
        SemanticModelOverlayBuildError::Open(open) => format!(
            "semantic-model overlay build stopped on an incomplete read: {}",
            open.reason
        ),
        SemanticModelOverlayBuildError::RetainedBytesExceeded(measurements) => {
            report.overlay_budget_exceeded = Some(measurements);
            "semantic-model overlay exceeds the combined retained-byte budget".to_owned()
        }
        SemanticModelOverlayBuildError::ReadIncomplete(label) => {
            format!("semantic-model generated declarations were not read completely: {label}")
        }
        SemanticModelOverlayBuildError::GoSurfaceTraversalExceeded => {
            "semantic-model Go promotion or interface traversal exceeds its bounded work limit"
                .to_owned()
        }
    };
    // The failure must not be the entry a full list drops. Selection keeps
    // indices into its explanations, but it has finished with this report.
    if report.explanations.len() >= limits.max_explanations && report.explanations.pop().is_some() {
        report.suppressed_explanations = report.suppressed_explanations.saturating_add(1);
    }
    push_request_explanation(&mut report, limits, reason);
    SemanticModelRuntimeOutcome::Unavailable(report)
}

pub(crate) fn selected_catalog_read(
    receipt: &ActivationPublicationReceipt<'_>,
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
) -> Result<super::SemanticPackCatalogCacheIdentity, super::CatalogError> {
    #[cfg(test)]
    if let Some(caches) = analyzer.snapshot_caches() {
        caches.semantic_models().observe_acquisition("catalog read");
    }
    let source = analyzer
        .snapshot_caches()
        .and_then(|caches| caches.semantic_models().operation_catalog_source());
    with_verified_selected_catalog_at_receipt(
        receipt,
        source.as_deref(),
        catalog,
        super::catalog::CatalogReadFence::Observe,
        |identity| identity,
    )
}

fn with_verified_selected_catalog_at_receipt<T>(
    receipt: &ActivationPublicationReceipt<'_>,
    source: Option<&crate::analyzer::packs_document::SelectedCatalogSource>,
    catalog: &SemanticPackCatalog,
    fence: super::catalog::CatalogReadFence,
    apply: impl FnOnce(super::SemanticPackCatalogCacheIdentity) -> T,
) -> Result<T, super::CatalogError> {
    receipt.expected()?;
    match source {
        Some(source) => source.with_verified_catalog_read(catalog, fence, apply),
        None => catalog.with_verified_receipt_identity_at_fence(fence, apply),
    }
}

pub(crate) enum PreparedPythonRuntimeFailure {
    /// The host source image or the analyzer's workspace content moved after
    /// activation entry; nothing was committed.
    StaleSource,
    PreCommitRefused(super::CatalogError),
    Refused(super::CatalogError),
    Settled {
        read: super::SemanticModelActivationRead,
        error: crate::analyzer::store::StoreError,
    },
}

pub(crate) fn reconcile_active_models(
    receipt: &ActivationPublicationReceipt<'_>,
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: SemanticModelActivationPersistence<'_>,
    cancellation: &CancellationToken,
) -> Result<(), super::CatalogError> {
    let reconcile = || {
        // Reconciliation writes catalog activation rows. Refuse a registration
        // gap before its first store read/write, after any predecessor wait.
        selected_catalog_read(receipt, analyzer, catalog)?;
        if persistence.store.is_ephemeral() {
            return catalog
                .reconcile_workspace_active_set(persistence.scope_id, persistence.store.as_ref())
                .map(|_| ());
        }
        catalog
            .verified_workspace_activation_generation(
                persistence.scope_id,
                persistence.store.as_ref(),
            )
            .map(|_| ())
    };
    match analyzer.snapshot_caches() {
        Some(caches) => caches
            .semantic_models()
            .with_current_persistence(cancellation, reconcile),
        None => reconcile(),
    }
}

/// Observe the existing final catalog fence from a cross-crate fixture.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn before_catalog_publication_for_test(
    analyzer: &dyn IAnalyzer,
    before: impl Fn() + Send + Sync + 'static,
) {
    let cache = analyzer.snapshot_caches().unwrap().semantic_models();
    *cache.acquisition_observer.lock().unwrap() = Some(("publication", Arc::new(before)));
}

pub(crate) fn publish_active_models(
    receipt: &ActivationPublicationReceipt<'_>,
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    active: &ResolvedActiveSemanticModels,
    diagnostics: &PublicationDiagnostics,
    cancellation: &CancellationToken,
) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
    selected_catalog_read(receipt, analyzer, catalog)?;
    publish_active_models_at_catalog_read(
        receipt,
        analyzer,
        catalog,
        persistence,
        active,
        diagnostics,
        cancellation,
    )
}

pub(crate) fn admit_model_publication(
    analyzer: &dyn IAnalyzer,
    cancellation: &CancellationToken,
) -> Result<(), super::CatalogError> {
    if let Some(caches) = analyzer.snapshot_caches() {
        caches
            .semantic_models()
            .with_current_persistence(cancellation, || Ok(()))?;
    }
    #[cfg(any(test, feature = "test-support"))]
    if let Some(caches) = analyzer.snapshot_caches() {
        caches.semantic_models().observe_acquisition("publication");
    }
    Ok(())
}

pub(crate) fn publish_model_outputs(
    analyzer: &dyn IAnalyzer,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    active: &ResolvedActiveSemanticModels,
    diagnostics: &PublicationDiagnostics,
    cancellation: &CancellationToken,
) -> Result<(), super::CatalogError> {
    if let Some(source) = active.request_source() {
        source.publish_activation_with_diagnostics(active, diagnostics, cancellation)?;
    }

    let native_store = analyzer
        .snapshot_caches()
        .and_then(|caches| caches.semantic_models().inventory_store.get())
        .and_then(std::sync::Weak::upgrade);
    if let Some(store) = native_store.as_ref() {
        publish_jvm_inventory_rows(store.as_ref(), active, cancellation)?;
    }
    let Some(persistence) = persistence else {
        return Ok(());
    };
    if native_store
        .as_ref()
        .is_none_or(|store| !Arc::ptr_eq(store, persistence.store))
    {
        publish_jvm_inventory_rows(persistence.store.as_ref(), active, cancellation)?;
    }
    Ok(())
}

pub(crate) fn active_model_members(
    active: &ResolvedActiveSemanticModels,
) -> Vec<SemanticPackActiveReference> {
    let mut members = active
        .shards
        .iter()
        .map(|shard| SemanticPackActiveReference {
            manifest_digest: shard.manifest.content_sha256.clone(),
            source_kind: activation_source_kind(shard.source_kind),
            source_id: shard.source_id.clone(),
            workspace_produced: shard.source_kind == CatalogPackSourceKind::WorkspaceProduced,
        })
        .collect::<Vec<_>>();
    members.sort();
    members.dedup();
    members
}

fn publish_active_models_at_catalog_read(
    receipt: &ActivationPublicationReceipt<'_>,
    analyzer: &dyn IAnalyzer,
    catalog: &SemanticPackCatalog,
    persistence: Option<SemanticModelActivationPersistence<'_>>,
    active: &ResolvedActiveSemanticModels,
    diagnostics: &PublicationDiagnostics,
    cancellation: &CancellationToken,
) -> Result<(), super::CatalogError> {
    let _scope = crate::profiling::scope("semantic_pack.publish_active_set");
    admit_model_publication(analyzer, cancellation)?;
    selected_catalog_read(receipt, analyzer, catalog)?;
    publish_model_outputs(analyzer, persistence, active, diagnostics, cancellation)?;
    let Some(persistence) = persistence else {
        return Ok(());
    };
    let members = active_model_members(active);
    let write = || {
        catalog
            .replace_workspace_active_set(
                persistence.scope_id,
                persistence.store.as_ref(),
                &members,
            )
            .map(|_| ())
    };
    match analyzer.snapshot_caches() {
        Some(caches) => caches
            .semantic_models()
            .with_current_persistence(cancellation, write),
        None => write(),
    }
}

pub(crate) fn publish_jvm_inventory_rows(
    store: &AnalyzerStore,
    active: &ResolvedActiveSemanticModels,
    cancellation: &CancellationToken,
) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
    store
        .publish_jvm_external_owner_inventories_from_activation_with_cancellation(
            active,
            cancellation,
        )
        .map_err(|error| {
            if error.is_cancelled() {
                crate::analyzer::semantic_model::CatalogError::Cancelled
            } else {
                crate::analyzer::semantic_model::CatalogError::Integrity(format!(
                    "JVM external owner publication failed: {error}"
                ))
            }
        })
}

pub(crate) fn activation_source_kind(
    kind: CatalogPackSourceKind,
) -> SemanticPackActivationSourceKind {
    match kind {
        CatalogPackSourceKind::Installed => SemanticPackActivationSourceKind::Installed,
        CatalogPackSourceKind::Generated => SemanticPackActivationSourceKind::Generated,
        CatalogPackSourceKind::PreShipped => SemanticPackActivationSourceKind::PreShipped,
        CatalogPackSourceKind::WorkspaceProduced => {
            SemanticPackActivationSourceKind::WorkspaceProduced
        }
        CatalogPackSourceKind::Embedded => SemanticPackActivationSourceKind::Embedded,
        CatalogPackSourceKind::EphemeralWorkspace => {
            SemanticPackActivationSourceKind::EphemeralWorkspace
        }
    }
}

pub(crate) fn acquisition_catalog_error(
    limits: SemanticModelRuntimeLimits,
    operation: &str,
    error: super::CatalogError,
) -> Result<SemanticModelRuntimeOutcome, super::CatalogError> {
    if matches!(
        error,
        super::CatalogError::ActivationBindingConflict { .. }
            | super::CatalogError::ConcurrentCatalogChange
            | super::CatalogError::CatalogChangeAfterPublication
    ) {
        Err(error)
    } else {
        Ok(catalog_lifecycle_error(limits, operation, error))
    }
}

pub(crate) fn catalog_lifecycle_error(
    limits: SemanticModelRuntimeLimits,
    operation: &str,
    error: crate::analyzer::semantic_model::CatalogError,
) -> SemanticModelRuntimeOutcome {
    if matches!(
        error,
        crate::analyzer::semantic_model::CatalogError::Cancelled
    ) {
        return SemanticModelRuntimeOutcome::Cancelled(SemanticModelActivationReport::default());
    }
    let mut report = SemanticModelActivationReport::default();
    push_request_explanation(
        &mut report,
        limits,
        format!("semantic-model active-set {operation} failed: {error}"),
    );
    SemanticModelRuntimeOutcome::Unavailable(report)
}

pub(crate) fn with_python_provider_identity(
    mut outcome: SemanticModelResolutionOutcome,
    evidence_digest: Option<[u8; 32]>,
) -> SemanticModelResolutionOutcome {
    if let Some(evidence_digest) = evidence_digest {
        let active = match &mut outcome {
            SemanticModelResolutionOutcome::Ready(active) => Some(active),
            SemanticModelResolutionOutcome::Incomplete { usable, .. } => usable.as_mut(),
            _ => None,
        };
        if let Some(active) = active {
            let mut hasher = Sha256::new();
            hasher.update(b"bifrost.python-runtime-active-set.v1\0");
            hasher.update(active.active_model_set_hash.as_bytes());
            hasher.update(evidence_digest);
            active.active_model_set_hash =
                crate::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into());
        }
    }
    outcome
}

pub(crate) fn runtime_outcome(
    outcome: SemanticModelResolutionOutcome,
    lifecycle: SemanticModelRuntimeLifecycle,
    jdk_artifacts_by_configured_home: Option<&HashMap<PathBuf, SemanticModelActivationEvidence>>,
    python_runtime: Option<
        &brokk_bifrost_store_api::python_runtime::PythonRuntimeProviderPublication,
    >,
) -> SemanticModelRuntimeOutcome {
    match outcome {
        SemanticModelResolutionOutcome::Ready(active) => {
            let active = Arc::new(active);
            let snapshot = Arc::new(ActiveSemanticModelSnapshot::new(
                Arc::clone(&active),
                None,
                None,
                None,
                Arc::new(
                    jdk_artifacts_by_configured_home
                        .cloned()
                        .unwrap_or_default(),
                ),
                python_runtime.cloned(),
            ));
            SemanticModelRuntimeOutcome::Ready {
                active,
                snapshot,
                lifecycle,
            }
        }
        SemanticModelResolutionOutcome::Incomplete { usable, report } => {
            SemanticModelRuntimeOutcome::Incomplete {
                usable: usable.map(Arc::new),
                report,
            }
        }
        SemanticModelResolutionOutcome::Cancelled(report) => {
            SemanticModelRuntimeOutcome::Cancelled(report)
        }
        SemanticModelResolutionOutcome::Unavailable(report) => {
            SemanticModelRuntimeOutcome::Unavailable(report)
        }
    }
}

pub(crate) fn stale_generation_outcome(
    limits: SemanticModelRuntimeLimits,
) -> SemanticModelRuntimeOutcome {
    let mut report = SemanticModelActivationReport::default();
    push_request_explanation(
        &mut report,
        limits,
        "analyzer generation changed during semantic-model activation".to_owned(),
    );
    SemanticModelRuntimeOutcome::Unavailable(report)
}

pub(crate) fn compare_selection(left: &CandidateSelection, right: &CandidateSelection) -> Ordering {
    right
        .active
        .approximate()
        .cmp(&left.active.approximate())
        .then_with(|| left.evidence_rank.cmp(&right.evidence_rank))
        .then_with(|| left.source_rank.cmp(&right.source_rank))
        .then_with(|| left.semantic_sha256.cmp(&right.semantic_sha256))
        .then_with(|| {
            left.active
                .manifest
                .content_sha256
                .cmp(&right.active.manifest.content_sha256)
        })
        .then_with(|| left.active.source_id.cmp(&right.active.source_id))
}

fn extraction_names_every_loss(
    completeness: crate::analyzer::semantic_model::Completeness,
    extraction: Option<&crate::analyzer::semantic_model::PackExtractionActivation>,
    requires_receipt: bool,
) -> bool {
    if requires_receipt {
        extraction.is_some_and(|extraction| {
            extraction.source_entry_count == 0
                && extraction
                    .accounting
                    .warning_only_and_fully_accounted_with(0)
        })
    } else {
        crate::analyzer::semantic_model::pack_is_activation_ready_counting(completeness, extraction)
            && extraction.is_none_or(|extraction| extraction.source_entry_count == 0)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn active_model_set_hash(
    active: &[CandidateSelection],
    extraction_gaps: &[Arc<ActivePackExtractionGap>],
    packs_naming_every_loss: &HashSet<String>,
) -> String {
    active_model_set_hash_with_cargo_graph(active, extraction_gaps, packs_naming_every_loss, None)
}

#[cfg(any(test, feature = "test-support"))]
fn active_model_set_hash_with_cargo_graph(
    active: &[CandidateSelection],
    extraction_gaps: &[Arc<ActivePackExtractionGap>],
    packs_naming_every_loss: &HashSet<String>,
    rust_cargo_graph: Option<&super::RustSelectedCargoGraph>,
) -> String {
    hash_active_models_in_host_context(
        active,
        extraction_gaps,
        packs_naming_every_loss,
        &HashSet::default(),
        rust_cargo_graph,
        super::LIBRARY_NONE_APPROVAL_IDENTITY,
    )
}

fn hash_active_models_in_host_context(
    active: &[CandidateSelection],
    extraction_gaps: &[Arc<ActivePackExtractionGap>],
    packs_naming_every_loss: &HashSet<String>,
    packs_requiring_loss_receipt: &HashSet<String>,
    rust_cargo_graph: Option<&super::RustSelectedCargoGraph>,
    approval: crate::analyzer::semantic::StableDigest,
) -> String {
    // Rows key on the shard identity (content digest plus audit revision), so
    // packs that differ only in revision do not share model-set identity.
    let mut rows = active
        .iter()
        .map(|selection| (selection.active.identity(), selection))
        .collect::<Vec<_>>();
    rows.sort_unstable_by(|(left_identity, left), (right_identity, right)| {
        left_identity
            .cmp(right_identity)
            .then_with(|| left.payload_kind.cmp(&right.payload_kind))
            .then_with(|| left.evidence_rank.cmp(&right.evidence_rank))
            .then_with(|| left.source_rank.cmp(&right.source_rank))
            .then_with(|| {
                left.active
                    .matched_evidence
                    .cmp(&right.active.matched_evidence)
            })
            .then_with(|| {
                left.active
                    .matching_evidence
                    .cmp(&right.active.matching_evidence)
            })
    });
    let mut gaps = extraction_gaps.iter().collect::<Vec<_>>();
    gaps.sort_unstable_by(|left, right| {
        left.declaration
            .cmp(&right.declaration)
            .then_with(|| left.pack_id.cmp(&right.pack_id))
            .then_with(|| left.reason.cmp(&right.reason))
    });
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost.semantic-model.active-set.v5\0");
    hasher.update(approval.as_bytes());
    hasher.update(SEMANTIC_MODEL_RUNTIME_REPRESENTATION_VERSION.to_be_bytes());
    hasher.update((rows.len() as u64).to_be_bytes());
    for (identity, selection) in rows {
        if let Some(stdlib) = &selection.active.standard_library_selection {
            hasher.update(b"standard-library-selection\0");
            match stdlib {
                ApproximateStandardLibrarySelection::Pack(id) => {
                    hasher.update([0]);
                    hash_key_part(&mut hasher, id);
                }
                ApproximateStandardLibrarySelection::ToolchainFloor {
                    pack_ecosystem,
                    toolchain,
                    floor,
                    ceiling,
                } => {
                    hasher.update([1]);
                    hash_key_part(&mut hasher, pack_ecosystem);
                    hash_key_part(&mut hasher, toolchain);
                    hash_key_part(&mut hasher, &floor.to_string());
                    hash_key_part(&mut hasher, &ceiling.to_string());
                }
            }
        }
        if let Some(reasons) = selection.active.approximation {
            hasher.update(b"approximate\0");
            // Distinct reason sets select different composition answers.
            hasher.update([reasons.bits()]);
        }
        if selection.active.assumed_rust_toolchain {
            // Keep both approximation causes in identity even when artifact
            // provenance already set the general approximate bit.
            hasher.update(b"assumed-rust-toolchain\0");
        }
        if let Some(claim) = &selection
            .active
            .manifest
            .provenance
            .rust_artifact_approximation
        {
            // The pack digest covers facts. Activation attribution also depends
            // on the selected X/selection rule, so keep it in this active-set
            // component. Exact-pack hash bytes stay unchanged.
            hash_key_part(
                &mut hasher,
                &serde_json::to_string(claim).expect("validated claim serializes"),
            );
        }
        if selection.active.extraction_deferred {
            hasher.update(b"extraction_deferred\0");
        }
        if packs_requiring_loss_receipt.contains(&selection.active.manifest.semantic_sha256) {
            hasher.update(b"requires-loss-receipt\0");
            if packs_naming_every_loss.contains(&selection.active.manifest.semantic_sha256) {
                hasher.update(b"receipt-names-every-loss\0");
            }
        }
        // A partial pack whose accounting names every loss proves absence for
        // the declarations no gap names (#14133), so its accounting is part of
        // the answer. Complete packs keep their identity bytes.
        if selection.active.manifest.completeness
            != crate::analyzer::semantic_model::Completeness::Complete
            && packs_naming_every_loss.contains(&selection.active.manifest.semantic_sha256)
        {
            hasher.update(b"names-every-loss\0");
        }
        hash_key_part(&mut hasher, &identity);
        if !selection.active.manifest.rust_external_reexports.is_empty()
            || selection.active.manifest.rust_external_reexports_truncated
            || selection
                .active
                .manifest
                .rust_external_reexports_glob_incomplete
        {
            // The shard digest covers declarations, while these routes live
            // in the manifest and change caller-visible binding answers.
            let routes = serde_json::to_vec(&selection.active.manifest.rust_external_reexports)
                .expect("validated reexport carrier serializes");
            hasher.update((routes.len() as u64).to_be_bytes());
            hasher.update(&routes);
            hasher.update([u8::from(
                selection.active.manifest.rust_external_reexports_truncated,
            )]);
            hasher.update([u8::from(
                selection
                    .active
                    .manifest
                    .rust_external_reexports_glob_incomplete,
            )]);
        }
        hasher.update([match selection.payload_kind {
            PayloadKind::DeclarationFacts => 0,
            PayloadKind::GeneratorRules => 1,
            PayloadKind::ProcedureSummaries => 2,
        }]);
        hasher.update([match selection.evidence_rank {
            EvidenceRank::Language => 0,
            EvidenceRank::NamedCoordinate => 1,
            EvidenceRank::VersionedCoordinate => 2,
            EvidenceRank::ExactArtifact => 3,
        }]);
        hasher.update([selection.source_rank]);
        hash_activation_evidence(&mut hasher, &selection.active.matched_evidence);
        hasher.update((selection.active.matching_evidence.len() as u64).to_be_bytes());
        for evidence in &selection.active.matching_evidence {
            hash_activation_evidence(&mut hasher, evidence);
        }
    }
    hasher.update((gaps.len() as u64).to_be_bytes());
    for gap in gaps {
        hash_key_part(&mut hasher, &gap.declaration);
        hash_key_part(&mut hasher, &gap.pack_id);
        hash_key_part(&mut hasher, &gap.reason);
    }
    if active.iter().any(|selection| {
        selection.active.manifest.language == "rust"
            && (!selection.active.manifest.rust_external_reexports.is_empty()
                || selection.active.manifest.rust_external_reexports_truncated
                || selection
                    .active
                    .manifest
                    .rust_external_reexports_glob_incomplete)
    }) {
        hasher.update(b"bifrost.rust-cargo-reexports.v1\0");
        match rust_cargo_graph {
            Some(graph) => hash_cargo_graph_packages(
                &mut hasher,
                graph,
                active
                    .iter()
                    .filter(|selection| selection.active.manifest.language == "rust")
                    .flat_map(|selection| {
                        std::iter::once(&selection.active.matched_evidence)
                            .chain(&selection.active.matching_evidence)
                    }),
            ),
            None => hasher.update(b"missing-cargo-graph"),
        }
    }
    crate::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into())
}

/// Hash the selected packages that `evidence` maps to in `graph`: identity,
/// scope, admission tuple and scoped edges. The active-set identity and the
/// graph digest below share this encoding, so a graph field the identity
/// reads cannot be missing from the digest that stands in for it.
fn hash_cargo_graph_packages<'a>(
    hasher: &mut Sha256,
    graph: &super::RustSelectedCargoGraph,
    evidence: impl Iterator<Item = &'a SemanticModelActivationEvidence>,
) {
    let mut packages = evidence
        .filter_map(|evidence| graph.package_for_evidence(evidence).cloned())
        .collect::<Vec<_>>();
    packages.sort();
    packages.dedup();
    hasher.update((packages.len() as u64).to_be_bytes());
    let mut edges = graph.scoped_edge_names().peekable();
    for package in packages {
        hash_key_part(hasher, package.as_str());
        for scope in [&package.configuration, &package.target] {
            match scope {
                Some(value) => {
                    hasher.update([1]);
                    hash_key_part(hasher, value);
                }
                None => hasher.update([0]),
            }
        }
        // Serialize the admission tuple itself. A field added to
        // the tuple cannot silently be omitted from identity.
        if let Some(tuple) = graph.artifact_tuple(&package) {
            let tuple_bytes =
                serde_json::to_vec(tuple).expect("typed Cargo artifact tuple serializes");
            hasher.update((tuple_bytes.len() as u64).to_be_bytes());
            hasher.update(tuple_bytes);
        }
        let mut package_edges = Vec::new();
        while let Some((source, _, _, _)) = edges.peek() {
            match source.cmp(&&package) {
                Ordering::Less => {
                    edges.next();
                }
                Ordering::Greater => break,
                Ordering::Equal => package_edges.push(edges.next().expect("peeked edge")),
            }
        }
        hasher.update((package_edges.len() as u64).to_be_bytes());
        for (source, dependency_name, target, crate_name) in package_edges {
            hash_key_part(hasher, source.as_str());
            hash_key_part(hasher, dependency_name);
            hash_key_part(hasher, target);
            match crate_name {
                Some(name) => {
                    hasher.update([1]);
                    hash_key_part(hasher, name);
                }
                None => hasher.update([0]),
            }
        }
    }
}

/// Digest of everything in `graph` that the facade identity can read for an
/// activation with this `request`: the graph's data for every package the
/// request's evidence selects. Selection only ever maps evidence rows of the
/// request (the workspace retains the graph to exactly that evidence), so a
/// graph change that could move the identity moves this digest.
fn cargo_graph_digest(
    graph: &super::RustSelectedCargoGraph,
    request: &SemanticModelActivationRequest,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost.rust-cargo-graph-digest.v1\0");
    hash_cargo_graph_packages(&mut hasher, graph, request.evidence.iter());
    crate::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into())
}

fn graph_identity_memo_key(
    request: &str,
    provider: &str,
    catalog: &super::SemanticPackCatalogContentIdentity,
    graph: &str,
) -> String {
    format!(
        "{request}:{provider}:{}:{}:{}:{graph}",
        catalog.catalog_id, catalog.mutation_epoch, catalog.handle_state
    )
}

/// The active-set identity of `outcome` when it depends on the Cargo graph,
/// else empty: graph data enters the identity only for a reexport-bearing
/// Rust shard.
fn reexport_graph_identity(outcome: &SemanticModelResolutionOutcome) -> String {
    let active = match outcome {
        SemanticModelResolutionOutcome::Ready(active) => Some(active),
        SemanticModelResolutionOutcome::Incomplete { usable, .. } => usable.as_ref(),
        _ => None,
    };
    active
        .filter(|active| {
            active.shards().iter().any(|shard| {
                shard.manifest.language == "rust"
                    && (!shard.manifest.rust_external_reexports.is_empty()
                        || shard.manifest.rust_external_reexports_truncated
                        || shard.manifest.rust_external_reexports_glob_incomplete)
            })
        })
        .map(|active| active.active_model_set_hash().to_owned())
        .unwrap_or_default()
}

pub(crate) fn push_request_explanation(
    report: &mut SemanticModelActivationReport,
    limits: SemanticModelRuntimeLimits,
    reason: String,
) {
    push_explanation(
        report,
        limits,
        SemanticModelActivationExplanation {
            manifest_digest: String::new(),
            pack_id: None,
            shard_id: String::new(),
            source_kind: CatalogPackSourceKind::Embedded,
            source_id: String::new(),
            status: SemanticModelActivationStatus::Unavailable,
            reason,
        },
    );
}

pub(crate) fn push_loaded_explanation(
    report: &mut SemanticModelActivationReport,
    limits: SemanticModelRuntimeLimits,
    loaded: &crate::analyzer::semantic_model::LoadedCatalogShard,
    status: SemanticModelActivationStatus,
    reason: &str,
) {
    push_explanation(
        report,
        limits,
        SemanticModelActivationExplanation {
            manifest_digest: loaded.manifest.content_sha256.clone(),
            pack_id: Some(loaded.manifest.pack_id.clone()),
            shard_id: loaded.descriptor.shard_id.as_str().to_owned(),
            source_kind: loaded.source_kind,
            source_id: loaded.source_id.clone(),
            status,
            reason: reason.to_owned(),
        },
    );
}

pub(crate) fn push_explanation(
    report: &mut SemanticModelActivationReport,
    limits: SemanticModelRuntimeLimits,
    explanation: SemanticModelActivationExplanation,
) {
    if report.explanations.len() < limits.max_explanations {
        report.explanations.push(explanation);
    } else {
        report.suppressed_explanations = report.suppressed_explanations.saturating_add(1);
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn snapshot_from_overlay_fixture(
    active: Arc<ResolvedActiveSemanticModels>,
    overlay: Arc<SemanticModelOverlay>,
) -> Arc<ActiveSemanticModelSnapshot> {
    Arc::new(ActiveSemanticModelSnapshot::new(
        active,
        None,
        Some(overlay),
        Some(Default::default()),
        Arc::new(HashMap::default()),
        None,
    ))
}

/// An active model set published without a declaration overlay, as the
/// uncached activation path can publish it.
#[cfg(test)]
pub(crate) fn snapshot_without_overlay_fixture(name: &str) -> Arc<ActiveSemanticModelSnapshot> {
    Arc::new(ActiveSemanticModelSnapshot::new(
        Arc::new(resolved_active_models_fixture(name, vec![])),
        None,
        None,
        None,
        Arc::new(HashMap::default()),
        None,
    ))
}

#[cfg(test)]
pub(crate) fn publish_nonempty_snapshot_fixture(analyzer: &dyn IAnalyzer) {
    let selection = active_model_set_identity_tests::procedure_selection(
        "test.nonempty-publication",
        false,
        EvidenceRank::VersionedCoordinate,
    );
    let active = Arc::new(resolved_active_models_fixture(
        "test:nonempty-publication",
        vec![Arc::new(selection.active)],
    ));
    let snapshot = Arc::new(ActiveSemanticModelSnapshot::new(
        Arc::clone(&active),
        None,
        None,
        None,
        Arc::new(HashMap::default()),
        None,
    ));
    let cache = analyzer.snapshot_caches().unwrap().semantic_models();
    let _producer = cache.begin_activation();
    let mut staged = cache.published.lock().unwrap().data.clone();
    staged.snapshot = Some(Arc::clone(&snapshot));
    cache.published.lock().unwrap().staged = Some(staged);
    let outcome = SemanticModelRuntimeOutcome::Ready {
        active,
        snapshot,
        lifecycle: SemanticModelRuntimeLifecycle::Built,
    };
    cache
        .complete_activation_result(super::SemanticModelActivationRead::reduce(
            super::SemanticModelActivationInput::Runtime {
                ecosystems: &[],
                runtime: Some(&outcome),
            },
        ))
        .unwrap();
}

#[cfg(any(test, feature = "test-support"))]
#[track_caller]
pub(crate) fn resolved_active_models_fixture(
    active_model_set_hash: impl Into<String>,
    shards: Vec<Arc<ActiveSemanticModelShard>>,
) -> ResolvedActiveSemanticModels {
    let mut report = SemanticModelActivationReport::default();
    let indexes = MatcherIndexes::build(
        &shards,
        SemanticModelRuntimeLimits::default(),
        &CancellationToken::default(),
        &mut report,
    )
    .expect("active-model fixture matcher builds");
    ResolvedActiveSemanticModels::new(
        active_model_set_hash.into(),
        None,
        shards,
        indexes,
        Vec::new(),
        HashMap::default(),
        Default::default(),
        report,
    )
}

/// Minimal source-absent publication for policy tests of an already selected
/// shard. It deliberately bypasses activation; activation tests cover their
/// own admission rules before publishing a snapshot.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_snapshot_from_compiled_pack(
    compiled: crate::analyzer::semantic_model::CompiledSemanticModelPack,
    matched_evidence: SemanticModelActivationEvidence,
    source_kind: CatalogPackSourceKind,
) -> Arc<ActiveSemanticModelSnapshot> {
    test_snapshot_from_compiled_pack_with_evidences(compiled, vec![matched_evidence], source_kind)
}

/// Publish the same compiled shard with all matching resolved package tuples.
/// This matches normal activation's one-shard/many-evidence shape and proves
/// attribution retains every matched Y for one selected record.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_snapshot_from_compiled_pack_with_evidences(
    compiled: crate::analyzer::semantic_model::CompiledSemanticModelPack,
    matched_evidences: Vec<SemanticModelActivationEvidence>,
    source_kind: CatalogPackSourceKind,
) -> Arc<ActiveSemanticModelSnapshot> {
    test_snapshot_from_compiled_packs(vec![(compiled, matched_evidences, source_kind)])
}

/// Publish multiple selected compiled packs in one source-absent test snapshot.
/// Each pack keeps its own manifest digest while each evidence tuple keeps its
/// own resolved Cargo version.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_snapshot_from_compiled_packs(
    packs: Vec<(
        crate::analyzer::semantic_model::CompiledSemanticModelPack,
        Vec<SemanticModelActivationEvidence>,
        CatalogPackSourceKind,
    )>,
) -> Arc<ActiveSemanticModelSnapshot> {
    assert!(!packs.is_empty(), "test snapshot needs a compiled pack");
    let mut shards = Vec::new();
    let mut selections = Vec::new();
    for (pack_index, (compiled, matched_evidences, source_kind)) in packs.into_iter().enumerate() {
        assert!(
            !matched_evidences.is_empty(),
            "test snapshot needs evidence"
        );
        let manifest = Arc::new(compiled.manifest);
        for (artifact_index, artifact) in compiled.shards.into_iter().enumerate() {
            let matched_evidence = &matched_evidences[0];
            let decoded = crate::analyzer::semantic_model::decode_shard(
                &artifact.descriptor,
                &artifact.bytes,
                &crate::analyzer::semantic_model::DecodeLimits::default(),
            )
            .expect("test pack shard decodes");
            let metadata = Arc::new(
                brokk_bifrost_store::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                    hidden_ids: None,
                            standard_library_selection: None,
                    assumed_rust_toolchain: false,
                    approximation: manifest
                        .provenance
                        .is_close_match_approximation()
                        .then_some(ApproximationReasons::only(
                            ApproximationReason::DependencyVersionApproximate,
                        )),
                    descriptor: artifact.descriptor.clone(),
                    selectors: decoded.activation().to_vec(),
                    row_store: None,
                    has_callable_values: decoded.callable_values().is_some(),
                    manifest: Arc::clone(&manifest),
                    source_kind,
                    source_id: format!(
                        "test:close-match-active-shard:{pack_index}:{artifact_index}"
                    ),
                    matched_evidence: matched_evidence.clone(),
                    matching_evidence: matched_evidences.clone(),
                    evidence_rank: EvidenceRank::VersionedCoordinate,
                    source_rank: 0,
                    extraction_deferred: false,
                },
            );
            selections.push(CandidateSelection {
                active: ActiveSemanticModelShard {
                    metadata: Arc::clone(&metadata),
                    decoded: None,
                },
                semantic_sha256: artifact.descriptor.semantic_sha256.clone(),
                payload_kind: artifact.descriptor.payload_kind,
                evidence_rank: EvidenceRank::VersionedCoordinate,
                matched_requirements: Vec::new(),
                source_rank: 0,
                extraction_deferred_to: None,
            });
            shards.push(Arc::new(ActiveSemanticModelShard {
                metadata,
                decoded: Some(decoded),
            }));
        }
    }
    // The production hash is the single owner of active-set identity; a
    // test-only digest here could mask a defect in it (#14077).
    let active = Arc::new(resolved_active_models_fixture(
        active_model_set_hash(&selections, &[], &HashSet::default()),
        shards,
    ));
    Arc::new(ActiveSemanticModelSnapshot::new(
        active,
        None,
        None,
        None,
        Arc::new(HashMap::default()),
        None,
    ))
}

#[cfg(test)]
pub(crate) mod unmaterialized_call_shape_binding_tests {

    use super::resolved_active_models_fixture;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ActivatedProcedureSummary;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ActiveSemanticModelShard;

    use std::sync::Arc;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCoordinate;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogPackSourceKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::EvidenceRank;

    use brokk_bifrost_core::hash::HashMap;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::MatcherIndexes;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ProcedureSummaryApplicability;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ProcedureSummaryMemberKey;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ResolvedActiveSemanticModels;

    use brokk_bifrost_analysis::analyzer::semantic::ids::SemanticLocator;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelActivationEvidence;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelActivationReport;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelMatchDisposition;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelRuntimeLimits;

    use brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::UnmaterializedExternalTarget;

    use semver::Version;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::procedure_summary_actual_to_formal;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::strict_activation_match;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::strict_activation_mismatch_reason;

    use brokk_bifrost_analysis::analyzer::semantic::ids::DeclarationLocator;

    use brokk_bifrost_analysis::analyzer::semantic::ids::DeclarationSegment;

    use brokk_bifrost_analysis::analyzer::semantic::ids::DeclarationSegmentKind;

    use brokk_bifrost_core::analyzer::model::LanguageDialect as SemanticLanguage;

    use brokk_bifrost_analysis::analyzer::semantic::ids::SemanticRole;

    use brokk_bifrost_analysis::analyzer::semantic::ids::SourceAnchor;

    use brokk_bifrost_analysis::analyzer::semantic::ids::SourcePosition;

    use brokk_bifrost_analysis::analyzer::semantic::ids::SourceSpan;

    use brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::unmaterialized_external_mount;

    use brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::unmaterialized_external_path;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::artifact::DecodeLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::source::SourceFormat;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::compile_source;

    use brokk_bifrost_analysis::analyzer::semantic_model::artifact::decode_shard;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#10258: three retained Cargo graph copies must fit the publication budget")]
    fn carried_graph_copies_are_in_the_publication_limit() {
        let active_bytes = 10;
        let overlay_with_one_graph = 50;
        let graph_copy = 40;
        let limit = 100;
        assert!(active_bytes + overlay_with_one_graph <= limit);
        let publication =
            super::three_copy_graph_retained_bytes(overlay_with_one_graph, graph_copy);
        assert!(active_bytes + publication > limit);
    }

    #[test]
    #[hardwon("#10258: graph resolution changing workspace generation cannot publish its outcome")]
    fn graph_resolution_rejects_generation_bump() {
        let generation = std::cell::Cell::new(7u64);
        let captured = generation.get();
        let result = super::resolve_against_snapshot(
            &captured,
            || generation.get(),
            || {
                generation.set(8);
                "selected graph"
            },
        );
        assert_eq!(result, Err("selected graph"));
    }

    const PACK: &[u8] = br#"{
      "schema_version": 2,
      "pack_id": "test.call-shape",
      "version": "1.0.0",
      "producer": {"name": "test", "version": "1.0.0"},
      "language": "java",
      "ecosystem": "maven",
      "compatibility": {"bifrost": ">=0.8.0, <1.0.0"},
      "provenance": {"source": "https://example.invalid/call-shape"},
      "license": "Apache-2.0",
      "completeness": "complete",
      "safety": {"generated_code_only": false, "review_required": false},
      "shards": [{
        "id": "summaries",
        "activation": [{}],
        "payload": {
          "kind": "procedure_summaries",
          "summaries": [{
            "id": "summary.fixed",
            "target": {
              "path": "com/acme/Fixed.class",
              "symbol": "com.acme.Api.fixed(first, second, third)",
              "has_receiver": false,
              "parameter_count": 3
            },
            "completeness": "complete",
            "transfers": [{
              "input": {"kind": "parameter", "ordinal": 0},
              "exit_kind": "normal",
              "output": {"kind": "normal_return"}
            }]
          }, {
            "id": "summary.variadic",
            "target": {
              "path": "com/acme/Variadic.class",
              "symbol": "com.acme.Api.variadic(first, second, rest)",
              "has_receiver": false,
              "variadic": true,
              "parameter_count": 3
            },
            "completeness": "complete",
            "transfers": [{
              "input": {"kind": "parameter", "ordinal": 0},
              "exit_kind": "normal",
              "output": {"kind": "normal_return"}
            }]
          }]
        }
      }]
    }"#;

    fn target(member: &str, arity: u32) -> UnmaterializedExternalTarget {
        target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
            "com.acme.Api",
            member,
            arity,
        )
    }

    fn target_for_language(
        language: brokk_bifrost_core::analyzer::model::Language,
        owner: &str,
        member: &str,
        arity: u32,
    ) -> UnmaterializedExternalTarget {
        let position = SourcePosition::new(0, 0, 0);
        let anchor = SourceAnchor::new(
            SourceSpan::new(position, position).expect("fixture span is ordered"),
            0,
        );
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, member, anchor, arity)
                .expect("fixture member is named"),
        ])
        .expect("fixture declaration is non-empty");
        let locator = SemanticLocator::new(
            unmaterialized_external_mount(),
            unmaterialized_external_path(),
            SemanticLanguage::Standard(language),
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        UnmaterializedExternalTarget::new(owner, member, arity, false, locator)
    }

    fn python_evidence(digest_byte: char) -> SemanticModelActivationEvidence {
        SemanticModelActivationEvidence {
            authored_block: None,
            language: "python".to_owned(),
            ecosystem: "python".to_owned(),
            package: Some(CatalogCoordinate {
                name: "pkg:pypi/example@1.2.3".to_owned(),
                version: None,
            }),
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
verified_raw_artifacts: (Some(std::iter::repeat_n(digest_byte, 64).collect())).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::PythonSource, &sha256)).collect(),
        }
    }

    fn compile_python_fixture_shard(
        source: serde_json::Value,
        evidence: SemanticModelActivationEvidence,
        source_id: String,
        evidence_rank: EvidenceRank,
        source_rank: u8,
    ) -> ActiveSemanticModelShard {
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .expect("Python fixture compiles");
        let decoded = decode_shard(
            &compiled.shards[0].descriptor,
            &compiled.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .expect("Python fixture decodes");
        let manifest = Arc::new(compiled.manifest);
        let has_callable_values = decoded.callable_values().is_some();
        let descriptor = manifest
            .shards
            .iter()
            .find(|descriptor| descriptor.shard_id == decoded.shard_id())
            .expect("fixture descriptor exists")
            .clone();
        ActiveSemanticModelShard {
            metadata: std::sync::Arc::new(
                crate::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                    hidden_ids: None,
                    standard_library_selection: None,
                    assumed_rust_toolchain: false,
                    descriptor,
                    selectors: decoded.activation().to_vec(),
                    row_store: None,
                    has_callable_values,
                    manifest,
                    approximation: None,
                    source_kind: CatalogPackSourceKind::Embedded,
                    source_id,
                    matched_evidence: evidence.clone(),
                    matching_evidence: vec![evidence],
                    evidence_rank,
                    source_rank,
                    extraction_deferred: false,
                },
            ),
            decoded: Some(decoded),
        }
    }

    fn python_artifact_shard(
        evidence: &SemanticModelActivationEvidence,
        source_rank: u8,
    ) -> ActiveSemanticModelShard {
        let mut source: serde_json::Value = serde_json::from_slice(PACK).unwrap();
        source["language"] = "python".into();
        source["ecosystem"] = "python".into();
        source["shards"][0]["activation"] = serde_json::json!([{
            "package": {"name": evidence.package.as_ref().unwrap().name.clone()},
            "artifact_sha256": evidence.single_raw_sha256().as_ref().unwrap().clone(),
        }]);
        compile_python_fixture_shard(
            source,
            evidence.clone(),
            format!(
                "test:pypi:{}",
                evidence.single_raw_sha256().as_deref().unwrap()
            ),
            EvidenceRank::ExactArtifact,
            source_rank,
        )
    }

    fn python_pypi_wildcard_shard(
        evidence: &SemanticModelActivationEvidence,
        source_rank: u8,
    ) -> ActiveSemanticModelShard {
        let mut source: serde_json::Value = serde_json::from_slice(PACK).unwrap();
        source["language"] = "python".into();
        source["ecosystem"] = "python".into();
        source["shards"][0]["activation"] = serde_json::json!([{
            "package": {"name": evidence.package.as_ref().unwrap().name.clone()},
        }]);
        compile_python_fixture_shard(
            source,
            evidence.clone(),
            "test:pypi-wildcard".to_owned(),
            EvidenceRank::NamedCoordinate,
            source_rank,
        )
    }

    fn python_generic_shard() -> ActiveSemanticModelShard {
        let mut source: serde_json::Value = serde_json::from_slice(PACK).unwrap();
        source["language"] = "python".into();
        source["ecosystem"] = "python".into();
        source["shards"][0]["activation"] = serde_json::json!([{}]);
        let evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "python".to_owned(),
            ecosystem: "python".to_owned(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        };
        compile_python_fixture_shard(
            source,
            evidence,
            "test:generic-python".to_owned(),
            EvidenceRank::Language,
            0,
        )
    }

    #[test]
    fn structured_variadic_summary_binds_both_rest_domains_and_uses_required_arity() {
        let source = serde_json::json!({
            "schema_version": 14,
            "pack_id": "test.variadic-formals",
            "version": "1.0.0",
            "producer": {"name": "test", "version": "1.0.0"},
            "language": "java",
            "ecosystem": "maven",
            "compatibility": {"toolchains": []},
            "provenance": {"source": "test:variadic-formals"},
            "license": "Apache-2.0",
            "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{
                "id": "summaries",
                "activation": [{}],
                "payload": {"kind": "procedure_summaries", "summaries": [{
                    "id": "summary.variadic",
                    "target": {
                        "path": "com/acme/Variadic.class",
                        "symbol": "com.acme.Api.variadic(first, args, flag, kwargs)",
                        "has_receiver": false,
                        "variadic": true,
                        "parameter_count": 4,
                        "formals": [
                            {"name": "first"},
                            {
                                "name": "args",
                                "passing_mode": "positional_only",
                                "variadic_kind": "positional"
                            },
                            {
                                "name": "flag",
                                "optional": true,
                                "passing_mode": "named_only"
                            },
                            {
                                "name": "kwargs",
                                "passing_mode": "named_only",
                                "variadic_kind": "keyword"
                            }
                        ]
                    },
                    "completeness": "complete",
                    "transfers": [{
                        "input": {"kind": "parameter", "ordinal": 0},
                        "exit_kind": "normal",
                        "output": {"kind": "normal_return"}
                    }]
                }]}
            }]
        });
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .expect("schema-14 variadic summary compiles");
        let shard = decode_shard(
            &compiled.shards[0].descriptor,
            &compiled.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .expect("schema-14 summary decodes");
        let evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".to_owned(),
            ecosystem: "maven".to_owned(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        };
        let active_shard = {
            let decoded = shard;
            let manifest = Arc::new(compiled.manifest);
            let has_callable_values = decoded.callable_values().is_some();
            ActiveSemanticModelShard {
                metadata: std::sync::Arc::new(
                    crate::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                        hidden_ids: None,
                        standard_library_selection: None,
                        assumed_rust_toolchain: false,
                        descriptor: manifest
                            .shards
                            .iter()
                            .find(|descriptor| descriptor.shard_id == decoded.shard_id())
                            .expect("fixture descriptor exists")
                            .clone(),
                        selectors: decoded.activation().to_vec(),
                        row_store: None,
                        has_callable_values,
                        manifest,
                        approximation: None,
                        source_kind: CatalogPackSourceKind::Embedded,
                        source_id: "test:variadic-formals".to_owned(),
                        matched_evidence: evidence.clone(),
                        matching_evidence: vec![evidence],
                        evidence_rank: EvidenceRank::Language,
                        source_rank: 0,
                        extraction_deferred: false,
                    },
                ),
                decoded: Some(decoded),
            }
        };
        let mut report = SemanticModelActivationReport::default();
        let active_shard = Arc::new(active_shard);
        let indexes = MatcherIndexes::build(
            std::slice::from_ref(&active_shard),
            SemanticModelRuntimeLimits::default(),
            &CancellationToken::default(),
            &mut report,
        )
        .expect("variadic summary indexes");
        let active = ResolvedActiveSemanticModels::new(
            "test:variadic-formals".to_owned(),
            None,
            vec![active_shard],
            indexes,
            Vec::new(),
            HashMap::default(),
            Default::default(),
            report,
        );
        let direct = |id| {
            brokk_bifrost_analysis::analyzer::semantic::SemanticCallArgument::direct(
                brokk_bifrost_analysis::analyzer::semantic::ValueId::new(id),
                brokk_bifrost_analysis::analyzer::semantic::ArgumentDomain::Positional,
            )
        };
        let keyword = |id, name| {
            brokk_bifrost_analysis::analyzer::semantic::SemanticCallArgument::keyword(
                brokk_bifrost_analysis::analyzer::semantic::ValueId::new(id),
                name,
            )
        };
        let arguments = [
            direct(0),
            direct(1),
            direct(2),
            keyword(3, "flag"),
            keyword(4, "trace"),
            keyword(5, "context"),
        ];
        let target = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
            "com.acme.Api",
            "variadic",
            arguments.len() as u32,
        )
        .with_call_arguments(&arguments);
        let matched = active.procedure_summaries_for_external_target(&target);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
        let binding = matched.records[0]
            .bind_unmaterialized_call_shape(&target)
            .expect("both direct rest domains bind exactly");
        assert_eq!(
            binding.actual_to_formal(),
            Some([0, 1, 1, 2, 3, 3].as_slice())
        );

        let only_required = [direct(6)];
        let target = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
            "com.acme.Api",
            "variadic",
            only_required.len() as u32,
        )
        .with_call_arguments(&only_required);
        let matched = active.procedure_summaries_for_external_target(&target);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
        let binding = matched.records[0]
            .bind_unmaterialized_call_shape(&target)
            .expect("empty rest collections and defaulted fixed formals are exact");
        assert_eq!(binding.actual_to_formal(), Some([0].as_slice()));

        // A fallback target counts all semantic actuals, including a literal
        // block. It must not bind a mapping that omits that block.
        let block = brokk_bifrost_analysis::analyzer::semantic::SemanticCallArgument::direct(
            brokk_bifrost_analysis::analyzer::semantic::ValueId::new(7),
            brokk_bifrost_analysis::analyzer::semantic::ArgumentDomain::LanguageDefined(
                "ruby.block".into(),
            ),
        );
        let fallback_arguments = [direct(6), block];
        let fallback = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Ruby,
            "com.acme.Api",
            "variadic",
            fallback_arguments.len() as u32,
        )
        .with_call_arguments(&fallback_arguments);
        let summary = &active.shards[0]
            .decoded()
            .payload()
            .procedure_summaries()
            .unwrap()[0];
        assert!(
            procedure_summary_actual_to_formal(&active.shards[0], summary, &fallback).is_none()
        );

        let no_required = [];
        let target = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
            "com.acme.Api",
            "variadic",
            0,
        )
        .with_call_arguments(&no_required);
        assert_eq!(
            active
                .procedure_summaries_for_external_target(&target)
                .disposition,
            SemanticModelMatchDisposition::Empty,
            "the summary is not a candidate below its fixed-formal minimum"
        );
    }

    #[test]
    fn equal_version_jdk_artifacts_remain_distinct_after_activation() {
        let source = std::str::from_utf8(PACK)
            .expect("fixture is UTF-8")
            .replace("\"ecosystem\": \"maven\"", "\"ecosystem\": \"jdk\"");
        let compiled = compile_source(
            SourceFormat::Json,
            source.as_bytes(),
            &CompilerOptions::default(),
        )
        .expect("JDK fixture compiles");
        let shard = decode_shard(
            &compiled.shards[0].descriptor,
            &compiled.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .expect("JDK fixture decodes");
        let evidence = |digest: &str| {
            SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".to_owned(),
            ecosystem: "jdk".to_owned(),
            package: None,
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "jdk".to_owned(),
                version: Some(Version::parse("21.0.8").expect("valid JDK version")),
            }),
            target: Some("jvm".to_owned()),
            configuration: None,
            production_input_digest: None,
verified_raw_artifacts: (Some(digest.repeat(64))).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
        }
        };
        let first = evidence("1");
        let second = evidence("2");
        let matched = strict_activation_match(
            &compiled.manifest,
            shard.activation(),
            &[first.clone(), second.clone()],
            &Version::parse("0.9.0").expect("valid runtime version"),
            brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
        )
        .expect("both JDK artifacts activate this shard");
        assert_eq!(matched.matching_evidence, vec![first, second]);
        assert_eq!(matched.matched_evidence, matched.matching_evidence[1]);
    }

    #[test]
    #[hardwon("#3464: activation omitted JDK artifacts that matched the declared toolchain range")]
    fn jdk_compatibility_is_checked_against_each_matching_artifact() {
        let source = std::str::from_utf8(PACK)
            .expect("fixture is UTF-8")
            .replace("\"ecosystem\": \"maven\"", "\"ecosystem\": \"jdk\"")
            .replace(
                "\"compatibility\": {\"bifrost\": \">=0.8.0, <1.0.0\"}",
                "\"compatibility\": {\"bifrost\": \">=0.8.0, <1.0.0\", \"toolchains\": [{\"name\": \"jdk\", \"requirement\": \">=21.0.0, <22.0.0\"}]}",
            );
        let compiled = compile_source(
            SourceFormat::Json,
            source.as_bytes(),
            &CompilerOptions::default(),
        )
        .expect("version-constrained JDK fixture compiles");
        let shard = decode_shard(
            &compiled.shards[0].descriptor,
            &compiled.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .expect("JDK fixture decodes");
        let row = |version: &str, digest: &str| {
            SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".to_owned(),
            ecosystem: "jdk".to_owned(),
            package: None,
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "jdk".to_owned(),
                version: Some(Version::parse(version).expect("valid JDK version")),
            }),
            target: Some("jvm".to_owned()),
            configuration: None,
            production_input_digest: None,
verified_raw_artifacts: (Some(digest.repeat(64))).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
        }
        };
        let java21 = row("21.0.8", "1");
        let java22 = row("22.0.1", "2");
        let matched = strict_activation_match(
            &compiled.manifest,
            shard.activation(),
            &[java21.clone(), java22],
            &Version::parse("0.9.0").expect("valid runtime version"),
            brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
        )
        .expect("the JDK 21 artifact activates the shard");
        assert_eq!(matched.matching_evidence, vec![java21]);
    }

    /// A declared toolchain names the coordinate of a pack whose selector also
    /// binds the exact artifact it was produced from. The rejection names that
    /// unmet digest rather than the generic statement (#3464).
    #[test]
    #[hardwon(
        "#3464: artifact-bound selection reported a toolchain name instead of the missing digest"
    )]
    fn a_named_coordinate_without_the_bound_artifact_names_the_missing_digest() {
        let digest = "a".repeat(64);
        let source = std::str::from_utf8(PACK)
            .expect("fixture is UTF-8")
            .replace("\"ecosystem\": \"maven\"", "\"ecosystem\": \"jdk\"")
            .replace(
                "\"compatibility\": {\"bifrost\": \">=0.8.0, <1.0.0\"}",
                "\"compatibility\": {\"bifrost\": \">=0.8.0, <1.0.0\", \"toolchains\": [{\"name\": \"jdk\", \"requirement\": \">=21.0.0, <22.0.0\"}]}",
            )
            .replace(
                "\"activation\": [{}]",
                &format!(
                    "\"activation\": [{{\"toolchain\": {{\"name\": \"jdk\"}}, \
                     \"artifact_sha256\": \"{digest}\"}}]"
                ),
            );
        let compiled = compile_source(
            SourceFormat::Json,
            source.as_bytes(),
            &CompilerOptions::default(),
        )
        .expect("artifact-bound fixture compiles");
        let shard = decode_shard(
            &compiled.shards[0].descriptor,
            &compiled.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .expect("artifact-bound fixture decodes");
        let declared = SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".to_owned(),
            ecosystem: "jdk".to_owned(),
            package: None,
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "jdk".to_owned(),
                version: Some(Version::parse("21.0.8").expect("valid JDK version")),
            }),
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        };
        assert_eq!(
            strict_activation_mismatch_reason(
                &compiled.manifest,
                shard.activation(),
                std::slice::from_ref(&declared)
            ,brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,),
            format!(
                "activation evidence names toolchain jdk, but the shard selector also requires \
                 artifact sha256 {digest}"
            )
        );
    }

    #[test]
    #[hardwon("#3815: schema-8 activation applied the legacy engine-version gate")]
    fn schema8_activation_is_engine_independent_but_keeps_toolchain_and_artifact_checks() {
        let artifact_sha256 = "a".repeat(64);
        let mut source: serde_json::Value = serde_json::from_slice(PACK).unwrap();
        source["schema_version"] = 8.into();
        source["ecosystem"] = "jdk".into();
        source["compatibility"] = serde_json::json!({
            "toolchains": [{
                "name": "jdk",
                "requirement": ">=21.0.0, <22.0.0"
            }]
        });
        source["completeness"] = "partial".into();
        for summary in source["shards"][0]["payload"]["summaries"]
            .as_array_mut()
            .expect("fixture summaries are an array")
        {
            summary["completeness"] = "partial".into();
        }
        source["shards"][0]["activation"] = serde_json::json!([{
            "toolchain": {"name": "jdk", "version": "=21.0.8"},
            "artifact_sha256": artifact_sha256
        }]);

        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .expect("schema 8 fixture compiles");
        assert_eq!(compiled.manifest.schema_version, 8);
        assert_eq!(
            compiled.manifest.completeness,
            brokk_bifrost_analysis::analyzer::semantic_model::Completeness::Partial
        );
        assert!(compiled.manifest.compatibility.bifrost.is_none());
        let shard = decode_shard(
            &compiled.shards[0].descriptor,
            &compiled.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .expect("schema 8 fixture decodes");
        let brokk_bifrost_analysis::analyzer::semantic_model::artifact::CompiledPayload::ProcedureSummaries { summaries } =
            shard.payload()
        else {
            panic!("schema 8 fixture carries procedure summaries");
        };
        assert!(summaries.iter().all(|summary| {
            summary.completeness
                != brokk_bifrost_analysis::analyzer::semantic_model::Completeness::Complete
        }));
        let evidence = |jdk_version: &str, digest: &str| {
            SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".to_owned(),
            ecosystem: "jdk".to_owned(),
            package: None,
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "jdk".to_owned(),
                version: Some(Version::parse(jdk_version).expect("valid JDK version")),
            }),
            target: Some("jvm".to_owned()),
            configuration: None,
            production_input_digest: None,
verified_raw_artifacts: (Some(digest.to_owned())).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
        }
        };

        let matching = evidence("21.0.8", &artifact_sha256);
        assert!(
            strict_activation_match(
                &compiled.manifest,
                shard.activation(),
                std::slice::from_ref(&matching),
                &Version::parse("99.0.0").expect("valid cross-engine version"),
            brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,)
            .is_some()
        );
        assert!(
            strict_activation_match(
                &compiled.manifest,
                shard.activation(),
                &[evidence("22.0.1", &artifact_sha256)],
                &Version::parse("99.0.0").expect("valid cross-engine version"),
            brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,)
            .is_none()
        );
        assert!(
            strict_activation_match(
                &compiled.manifest,
                shard.activation(),
                &[evidence("21.0.8", &"b".repeat(64))],
                &Version::parse("99.0.0").expect("valid cross-engine version"),
            brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,)
            .is_none()
        );

        let mut unknown_schema = compiled.manifest.clone();
        unknown_schema.schema_version =
            brokk_bifrost_analysis::analyzer::semantic_model::model::SEMANTIC_MODEL_SCHEMA_VERSION
                + 1;
        assert!(
            strict_activation_match(
                &unknown_schema,
                shard.activation(),
                std::slice::from_ref(&matching),
                &Version::parse("99.0.0").expect("valid cross-engine version"),
            brokk_bifrost_analysis::analyzer::semantic_model::model::SemanticPackOrigin::Authored,)
            .is_none()
        );
    }

    #[test]
    #[hardwon("74238a905cc7: reviewed JDK fixture omitted the matched call locator")]
    fn reviewed_jdk_result_obligation_requires_the_exact_selected_artifact_and_call_shape() {
        let mut source: serde_json::Value = serde_json::from_slice(PACK).unwrap();
        source["schema_version"] = 5.into();
        source["ecosystem"] = "jdk".into();
        let fixed = &mut source["shards"][0]["payload"]["summaries"][0];
        fixed["ordinary_heap_unchanged"] = true.into();
        fixed["normal_result_count"] = 1.into();
        fixed["result_use_obligations"] = serde_json::json!([{
            "result_ordinal": 0,
            "kind": "pure_transformation_value"
        }]);
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .expect("reviewed JDK obligation compiles");
        let shard = decode_shard(
            &compiled.shards[0].descriptor,
            &compiled.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .expect("reviewed JDK obligation decodes");
        let evidence = |version: &str, digest: &str| {
            SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".to_owned(),
            ecosystem: "jdk".to_owned(),
            package: None,
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "jdk".to_owned(),
                version: Some(Version::parse(version).unwrap()),
            }),
            target: Some("jvm".to_owned()),
            configuration: None,
            production_input_digest: None,
verified_raw_artifacts: (Some(digest.repeat(64))).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
        }
        };
        let first = evidence("21.0.8", "1");
        let second = evidence("21.0.8", "2");
        let active = {
            let decoded = shard;
            let manifest = Arc::new(compiled.manifest);
            let has_callable_values = decoded.callable_values().is_some();
            ActiveSemanticModelShard {
                metadata: std::sync::Arc::new(
                    crate::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                        hidden_ids: None,
                        standard_library_selection: None,
                        assumed_rust_toolchain: false,
                        descriptor: manifest
                            .shards
                            .iter()
                            .find(|descriptor| descriptor.shard_id == decoded.shard_id())
                            .expect("fixture descriptor exists")
                            .clone(),
                        selectors: decoded.activation().to_vec(),
                        row_store: None,
                        has_callable_values,
                        manifest,
                        approximation: None,
                        source_kind: CatalogPackSourceKind::Embedded,
                        source_id: "test:reviewed-jdk-obligation".to_owned(),
                        matched_evidence: second.clone(),
                        matching_evidence: vec![first.clone(), second.clone()],
                        evidence_rank: EvidenceRank::Language,
                        source_rank: 0,
                        extraction_deferred: false,
                    },
                ),
                decoded: Some(decoded),
            }
        };
        let active = Arc::new(active);
        let payload = active.decoded().payload().procedure_summaries().unwrap();
        let reviewed = ActivatedProcedureSummary {
            record: Arc::clone(&payload[0]),
            shard: Arc::clone(&active),
            actual_to_formal: None,
            matched_owner_identity: None,
            matched_target_locator: Some(target("fixed", 3).locator().clone()),
            matched_call_arguments: None,
        };
        assert_eq!(
            reviewed
                .bind_reviewed_jdk_result_use_obligations(
                    &target("fixed", 3).with_selected_jdk_for_test(first.clone())
                )
                .map(|obligations| obligations.len()),
            Some(1),
            "the non-representative matching artifact is still applicable"
        );
        assert!(
            reviewed
                .bind_reviewed_jdk_result_use_obligations(
                    &target("fixed", 3).with_selected_jdk_for_test(second.clone())
                )
                .is_some()
        );
        for mismatched in [evidence("21.0.8", "3"), evidence("22.0.1", "1")] {
            assert!(
                reviewed
                    .bind_reviewed_jdk_result_use_obligations(
                        &target("fixed", 3).with_selected_jdk_for_test(mismatched)
                    )
                    .is_none(),
                "an unselected digest or a different version has no obligation"
            );
        }
        assert!(
            reviewed
                .bind_reviewed_jdk_result_use_obligations(&target("fixed", 3))
                .is_none(),
            "a name-only target has no resolver-owned JDK artifact"
        );
        assert!(
            reviewed
                .bind_reviewed_jdk_result_use_obligations(
                    &target("fixed", 4).with_selected_jdk_for_test(first.clone())
                )
                .is_none(),
            "artifact equality cannot rescue an inapplicable arity"
        );

        let mut separate = [first.clone(), second.clone()]
            .into_iter()
            .map(|evidence| {
                let decoded = active.decoded().clone();
                let manifest = Arc::clone(&active.manifest);
                let has_callable_values = decoded.callable_values().is_some();
                ActiveSemanticModelShard {
                    metadata: std::sync::Arc::new(
                        crate::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                            hidden_ids: None,
                            standard_library_selection: None,
                            assumed_rust_toolchain: false,
                            descriptor: manifest
                                .shards
                                .iter()
                                .find(|descriptor| descriptor.shard_id == decoded.shard_id())
                                .expect("fixture descriptor exists")
                                .clone(),
                            selectors: decoded.activation().to_vec(),
                            row_store: None,
                            has_callable_values,
                            manifest,
                            approximation: None,
                            source_kind: CatalogPackSourceKind::Embedded,
                            source_id: format!(
                                "test:artifact-{}",
                                evidence.single_raw_sha256().as_deref().unwrap()
                            ),
                            matched_evidence: evidence.clone(),
                            matching_evidence: vec![evidence],
                            evidence_rank: EvidenceRank::Language,
                            source_rank: 0,
                            extraction_deferred: false,
                        },
                    ),
                    decoded: Some(decoded),
                }
            })
            .collect::<Vec<_>>();
        let mut bare_source = source.clone();
        bare_source["shards"][0]["payload"]["summaries"][0]["result_use_obligations"] =
            serde_json::json!([]);
        let bare_compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&bare_source).unwrap(),
            &CompilerOptions::default(),
        )
        .expect("ordinary model without an obligation compiles");
        separate.push({
            let decoded = decode_shard(
                &bare_compiled.shards[0].descriptor,
                &bare_compiled.shards[0].bytes,
                &DecodeLimits::default(),
            )
            .unwrap();
            let manifest = Arc::new(bare_compiled.manifest);
            let has_callable_values = decoded.callable_values().is_some();
            ActiveSemanticModelShard {
                metadata: std::sync::Arc::new(
                    crate::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                        hidden_ids: None,
                        standard_library_selection: None,
                        assumed_rust_toolchain: false,
                        descriptor: manifest
                            .shards
                            .iter()
                            .find(|descriptor| descriptor.shard_id == decoded.shard_id())
                            .expect("fixture descriptor exists")
                            .clone(),
                        selectors: decoded.activation().to_vec(),
                        row_store: None,
                        has_callable_values,
                        manifest,
                        approximation: None,
                        source_kind: CatalogPackSourceKind::Embedded,
                        source_id: "test:higher-rank-unannotated-jdk-summary".to_owned(),
                        matched_evidence: second.clone(),
                        matching_evidence: vec![second.clone()],
                        evidence_rank: EvidenceRank::Language,
                        source_rank: 1,
                        extraction_deferred: false,
                    },
                ),
                decoded: Some(decoded),
            }
        });
        let mut report = SemanticModelActivationReport::default();
        let separate = separate.into_iter().map(Arc::new).collect::<Vec<_>>();
        let indexes = MatcherIndexes::build(
            &separate,
            SemanticModelRuntimeLimits::default(),
            &CancellationToken::default(),
            &mut report,
        )
        .expect("two equal-summary JDK shards index");
        let active_set = ResolvedActiveSemanticModels::new(
            "test:two-jdk-artifacts".to_owned(),
            None,
            separate,
            indexes,
            Vec::new(),
            HashMap::default(),
            Default::default(),
            report,
        );
        let selected = target("fixed", 3).with_selected_jdk_for_test(second.clone());
        let matched = active_set.procedure_summaries_for_selected_jdk_artifact(&selected);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
        assert_eq!(matched.records.len(), 1);
        assert_eq!(matched.records[0].shard.matched_evidence, second);
        assert_eq!(matched.records[0].shard.source_rank, 0);
        assert!(
            matched.records[0]
                .bind_reviewed_jdk_result_use_obligations(&selected)
                .is_some()
        );
        assert_eq!(
            active_set
                .procedure_summaries_for_selected_jdk_artifact(
                    &target("fixed", 3).with_selected_jdk_for_test(evidence("21.0.8", "3"))
                )
                .disposition,
            SemanticModelMatchDisposition::Empty
        );
    }

    #[test]
    fn python_exact_pypi_binding_requires_the_selected_artifact_before_ranking() {
        let selected_evidence = python_evidence('a');
        let other_evidence = python_evidence('b');
        let higher_rank_other_artifact = python_artifact_shard(&other_evidence, 1);
        let lower_rank_selected_artifact = python_artifact_shard(&selected_evidence, 0);
        let shards = vec![higher_rank_other_artifact, lower_rank_selected_artifact];
        let shards = shards.into_iter().map(Arc::new).collect::<Vec<_>>();
        let active = resolved_active_models_fixture("test:two-python-artifacts", shards);
        let selected_target = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Python,
            "com.acme.Api",
            "fixed",
            3,
        )
        .with_selected_python_for_test(selected_evidence.clone())
        .with_python_model_manifest_for_test(&active.shards[1].manifest.content_sha256);

        let different_model = selected_target
            .clone()
            .with_python_model_manifest_for_test(&"f".repeat(64));
        let rejected = active.procedure_summaries_for_external_target(&different_model);
        assert_eq!(rejected.disposition, SemanticModelMatchDisposition::Empty);
        assert_eq!(
            rejected.applicability,
            ProcedureSummaryApplicability::Incomplete
        );
        let matched = active.procedure_summaries_for_external_target(&selected_target);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
        assert_eq!(matched.records.len(), 1);
        assert_eq!(matched.records[0].shard.matched_evidence, selected_evidence);
        assert_eq!(
            matched.records[0].shard.source_rank, 0,
            "a higher-ranked same-spelling summary for another digest is filtered first"
        );
        assert!(
            matched.records[0]
                .bind_unmaterialized_call_shape(&selected_target)
                .is_some()
        );

        let selected_shard = active
            .shards
            .iter()
            .find(|shard| shard.matched_evidence == selected_evidence)
            .unwrap();
        let payload = selected_shard
            .decoded()
            .payload()
            .procedure_summaries()
            .unwrap();
        let selected_summary = ActivatedProcedureSummary {
            record: Arc::clone(&payload[0]),
            shard: Arc::clone(selected_shard),
            actual_to_formal: None,
            matched_owner_identity: None,
            matched_target_locator: None,
            matched_call_arguments: None,
        };
        let missing_target = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Python,
            "com.acme.Api",
            "fixed",
            3,
        );
        assert_eq!(
            active
                .procedure_summaries_for_external_target(&missing_target)
                .disposition,
            SemanticModelMatchDisposition::Empty,
            "an exact PyPI shard is not applicable without selected provider evidence"
        );
        assert_ne!(
            active
                .procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
                    "python",
                    "com.acme.Api",
                    "fixed",
                    false,
                    3,
                ))
                .disposition,
            SemanticModelMatchDisposition::Empty,
            "shape-only discovery still sees the active model"
        );
        assert!(
            selected_summary
                .bind_unmaterialized_call_shape(&missing_target)
                .is_none()
        );

        let different_digest_target = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Python,
            "com.acme.Api",
            "fixed",
            3,
        )
        .with_selected_python_for_test(python_evidence('c'));
        assert_eq!(
            active
                .procedure_summaries_for_external_target(&different_digest_target)
                .disposition,
            SemanticModelMatchDisposition::Empty,
            "same distribution name and version with a different digest is not applicable"
        );
        assert_ne!(
            active
                .procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
                    "python",
                    "com.acme.Api",
                    "fixed",
                    false,
                    3,
                ))
                .disposition,
            SemanticModelMatchDisposition::Empty,
            "a wrong artifact remains distinct from model absence"
        );
        assert!(
            selected_summary
                .bind_unmaterialized_call_shape(&different_digest_target)
                .is_none()
        );
        let other_shard = active
            .shards
            .iter()
            .find(|shard| shard.matched_evidence == other_evidence)
            .unwrap();
        let other_payload = other_shard
            .decoded()
            .payload()
            .procedure_summaries()
            .unwrap();
        let other_summary = ActivatedProcedureSummary {
            record: Arc::clone(&other_payload[0]),
            shard: Arc::clone(other_shard),
            actual_to_formal: None,
            matched_owner_identity: None,
            matched_target_locator: None,
            matched_call_arguments: None,
        };
        assert!(
            other_summary
                .bind_unmaterialized_call_shape(&selected_target)
                .is_none()
        );

        let generic_shard = python_generic_shard();
        let generic_shard = Arc::new(generic_shard);
        let generic_active =
            resolved_active_models_fixture("test:generic-python", vec![generic_shard]);
        let generic_target = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Python,
            "com.acme.Api",
            "fixed",
            3,
        );
        let generic_match = generic_active.procedure_summaries_for_external_target(&generic_target);
        assert_eq!(
            generic_match.disposition,
            SemanticModelMatchDisposition::Unique
        );
        assert!(
            generic_match.records[0]
                .bind_unmaterialized_call_shape(&generic_target)
                .is_some()
        );
        let generic_target_with_selected_distribution = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Python,
            "com.acme.Api",
            "fixed",
            3,
        )
        .with_selected_python_for_test(python_evidence('d'));
        let generic_match = generic_active
            .procedure_summaries_for_external_target(&generic_target_with_selected_distribution);
        assert_eq!(
            generic_match.disposition,
            SemanticModelMatchDisposition::Unique
        );
        assert!(
            generic_match.records[0]
                .bind_unmaterialized_call_shape(&generic_target_with_selected_distribution)
                .is_some()
        );
    }

    #[test]
    fn python_same_artifact_requires_the_selected_model_applicability() {
        let evidence = python_evidence('a');
        let compatible = python_artifact_shard(&evidence, 0);

        let mut source: serde_json::Value = serde_json::from_slice(PACK).unwrap();
        source["language"] = "python".into();
        source["ecosystem"] = "python".into();
        source["shards"][0]["activation"] = serde_json::json!([{
            "package": {"name": evidence.package.as_ref().unwrap().name.clone()},
            "artifact_sha256": evidence.single_raw_sha256().as_ref().unwrap().clone(),
        }]);
        source["shards"][0]["payload"]["summaries"][0]["target"]["variadic"] = true.into();
        let incompatible_compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .expect("same-artifact variadic model compiles");
        let incompatible = {
            let decoded = decode_shard(
                &incompatible_compiled.shards[0].descriptor,
                &incompatible_compiled.shards[0].bytes,
                &DecodeLimits::default(),
            )
            .expect("same-artifact variadic model decodes");
            let manifest = Arc::new(incompatible_compiled.manifest);
            let has_callable_values = decoded.callable_values().is_some();
            ActiveSemanticModelShard {
                metadata: std::sync::Arc::new(
                    crate::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                        hidden_ids: None,
                        standard_library_selection: None,
                        assumed_rust_toolchain: false,
                        descriptor: manifest
                            .shards
                            .iter()
                            .find(|descriptor| descriptor.shard_id == decoded.shard_id())
                            .expect("fixture descriptor exists")
                            .clone(),
                        selectors: decoded.activation().to_vec(),
                        row_store: None,
                        has_callable_values,
                        manifest,
                        approximation: None,
                        source_kind: CatalogPackSourceKind::Embedded,
                        source_id: "test:pypi:variadic-model".to_owned(),
                        matched_evidence: evidence.clone(),
                        matching_evidence: vec![evidence.clone()],
                        evidence_rank: EvidenceRank::ExactArtifact,
                        source_rank: 1,
                        extraction_deferred: false,
                    },
                ),
                decoded: Some(decoded),
            }
        };
        assert_eq!(compatible.matching_evidence, incompatible.matching_evidence);
        assert_ne!(
            compatible.manifest.content_sha256, incompatible.manifest.content_sha256,
            "independently compiled payload applicability must identify distinct models"
        );

        let shards = vec![compatible, incompatible];
        let mut report = SemanticModelActivationReport::default();
        let shards = shards.into_iter().map(Arc::new).collect::<Vec<_>>();
        let indexes = MatcherIndexes::build(
            &shards,
            SemanticModelRuntimeLimits::default(),
            &CancellationToken::default(),
            &mut report,
        )
        .expect("same-artifact Python models index");
        let active = ResolvedActiveSemanticModels::new(
            "test:same-python-artifact-two-models".to_owned(),
            None,
            shards,
            indexes,
            Vec::new(),
            HashMap::default(),
            Default::default(),
            report,
        );
        let target_for_model = |manifest: &str| {
            target_for_language(
                brokk_bifrost_core::analyzer::model::Language::Python,
                "com.acme.Api",
                "fixed",
                3,
            )
            .with_selected_python_for_test(evidence.clone())
            .with_python_model_manifest_for_test(manifest)
        };

        let compatible_target = target_for_model(&active.shards[0].manifest.content_sha256);
        let compatible_match = active.procedure_summaries_for_external_target(&compatible_target);
        assert_eq!(
            compatible_match.applicability,
            ProcedureSummaryApplicability::Complete
        );
        assert_eq!(
            compatible_match.disposition,
            SemanticModelMatchDisposition::Unique
        );
        assert_eq!(compatible_match.records.len(), 1);
        assert_eq!(
            compatible_match.records[0].shard.manifest.content_sha256,
            active.shards[0].manifest.content_sha256
        );
        assert!(
            compatible_match.records[0]
                .bind_unmaterialized_call_shape(&compatible_target)
                .is_some()
        );

        let incompatible_target = target_for_model(&active.shards[1].manifest.content_sha256);
        let incompatible_match =
            active.procedure_summaries_for_external_target(&incompatible_target);
        assert_eq!(
            incompatible_match.applicability,
            ProcedureSummaryApplicability::Incomplete
        );
        assert_eq!(
            incompatible_match.disposition,
            SemanticModelMatchDisposition::Empty,
            "the compatible model cannot authorize the same artifact's incompatible model"
        );
        assert!(incompatible_match.records.is_empty());
    }

    #[test]
    fn python_pypi_wildcard_selector_requires_selected_artifact_evidence() {
        let evidence = python_evidence('a');
        let shard = python_pypi_wildcard_shard(&evidence, 0);
        let shard = Arc::new(shard);
        let active = resolved_active_models_fixture("test:pypi-wildcard", vec![shard]);
        let target = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Python,
            "com.acme.Api",
            "fixed",
            3,
        );

        assert_eq!(
            active
                .procedure_summaries_for_external_target(&target)
                .disposition,
            SemanticModelMatchDisposition::Empty,
            "a package-only PyPI selector cannot bind without selected artifact proof"
        );
        assert_ne!(
            active
                .procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
                    "python",
                    "com.acme.Api",
                    "fixed",
                    false,
                    3,
                ))
                .disposition,
            SemanticModelMatchDisposition::Empty,
            "the active model remains discoverable; only this boundary lacks proof"
        );

        let selected_target = target
            .with_selected_python_for_test(evidence)
            .with_python_model_manifest_for_test(&active.shards[0].manifest.content_sha256);
        assert_eq!(
            active
                .procedure_summaries_for_external_target(&selected_target)
                .disposition,
            SemanticModelMatchDisposition::Unique,
            "the same selector applies once an exact artifact is selected"
        );
    }

    #[test]
    #[hardwon(
        "1a59441d70d0: identity Python argument mappings were rejected when fixed-arity summaries omitted formal rows"
    )]
    fn python_argument_permutations_have_distinct_aliases_and_checked_formals() {
        let evidence = python_evidence('a');
        let shard = python_artifact_shard(&evidence, 0);
        let manifest_sha256 = shard.manifest.content_sha256.clone();
        let mut report = SemanticModelActivationReport::default();
        let shard = Arc::new(shard);
        let indexes = MatcherIndexes::build(
            std::slice::from_ref(&shard),
            SemanticModelRuntimeLimits::default(),
            &CancellationToken::default(),
            &mut report,
        )
        .expect("exact Python summary indexes");
        let active = ResolvedActiveSemanticModels::new(
            "test:python-argument-permutations".to_owned(),
            None,
            vec![shard],
            indexes,
            Vec::new(),
            HashMap::default(),
            Default::default(),
            report,
        );
        let target = || {
            target_for_language(
                brokk_bifrost_core::analyzer::model::Language::Python,
                "com.acme.Api",
                "fixed",
                3,
            )
            .with_selected_python_for_test(evidence.clone())
            .with_python_model_manifest_for_test(&manifest_sha256)
        };
        let positional = target().with_python_mapping_for_test(Some(vec![0, 1, 2]));
        let reordered = target().with_python_mapping_for_test(Some(vec![2, 0, 1]));
        assert_ne!(positional.locator(), reordered.locator());
        let positional_match = active.procedure_summaries_for_external_target(&positional);
        let reordered_match = active.procedure_summaries_for_external_target(&reordered);
        assert_eq!(
            positional_match.disposition,
            SemanticModelMatchDisposition::Unique
        );
        assert_eq!(
            reordered_match.disposition,
            SemanticModelMatchDisposition::Unique
        );
        let positional_binding = positional_match.records[0]
            .bind_unmaterialized_call_shape(&positional)
            .unwrap();
        let reordered_binding = reordered_match.records[0]
            .bind_unmaterialized_call_shape(&reordered)
            .unwrap();
        assert_eq!(
            positional_binding.formal_locator(),
            reordered_binding.formal_locator()
        );
        assert_eq!(
            reordered_binding.actual_to_formal(),
            Some([2, 0, 1].as_slice())
        );
        for mapping in [
            None,
            Some(vec![0, 0, 2]),
            Some(vec![0, 1]),
            Some(vec![0, 1, 3]),
        ] {
            let invalid = target().with_python_mapping_for_test(mapping);
            assert_eq!(
                active
                    .procedure_summaries_for_external_target(&invalid)
                    .disposition,
                SemanticModelMatchDisposition::Empty
            );
        }
        let payload = active.shards[0]
            .decoded()
            .payload()
            .procedure_summaries()
            .unwrap();
        let mut unsupported = payload[0].as_ref().clone();
        unsupported.ordinary_heap_unchanged = true;
        unsupported.preconditions = Some(vec![brokk_bifrost_analysis::analyzer::semantic_model::artifact::CompiledOperationPrecondition {
            input: brokk_bifrost_analysis::analyzer::semantic_model::artifact::CompiledSummaryInput::Parameter { ordinal: 0, path: None },
            predicate: brokk_bifrost_analysis::analyzer::semantic_model::artifact::CompiledResultPredicate::NonNull,
        }]);
        assert!(
            procedure_summary_actual_to_formal(&active.shards[0], &unsupported, &reordered)
                .is_none()
        );
        assert!(
            procedure_summary_actual_to_formal(&active.shards[0], &unsupported, &positional)
                .is_some()
        );
    }

    #[test]
    #[hardwon(
        "d6d760cab6de: Python omitted-default calls must not bind legacy exact-arity summaries"
    )]
    fn python_omitted_default_boundary_is_incomplete_but_full_positional_call_binds() {
        let evidence = python_evidence('a');
        let shard = python_artifact_shard(&evidence, 0);
        let mut report = SemanticModelActivationReport::default();
        let shard = Arc::new(shard);
        let indexes = MatcherIndexes::build(
            std::slice::from_ref(&shard),
            SemanticModelRuntimeLimits::default(),
            &CancellationToken::default(),
            &mut report,
        )
        .expect("exact Python summary indexes");
        let active = ResolvedActiveSemanticModels::new(
            "test:python-formal-shape".to_owned(),
            None,
            vec![shard],
            indexes,
            Vec::new(),
            HashMap::default(),
            Default::default(),
            report,
        );

        let omitted_default = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Python,
            "com.acme.Api",
            "fixed",
            2,
        )
        .with_python_formal_shape_for_test(evidence.clone(), 3, 2)
        .with_python_model_manifest_for_test(&active.shards[0].manifest.content_sha256);
        assert_eq!(
            active
                .procedure_summaries_for_external_target(&omitted_default)
                .applicability,
            ProcedureSummaryApplicability::Incomplete,
        );
        assert_eq!(
            active
                .procedure_summaries_for_external_target(&omitted_default)
                .disposition,
            SemanticModelMatchDisposition::Empty,
            "the default-omitting call stays an incomplete boundary while the kernel is positional"
        );
        assert_ne!(
            active
                .procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
                    "python",
                    "com.acme.Api",
                    "fixed",
                    false,
                    3,
                ))
                .disposition,
            SemanticModelMatchDisposition::Empty,
            "the activated summary is present and must not be diagnosed as unused"
        );

        let full_positional = target_for_language(
            brokk_bifrost_core::analyzer::model::Language::Python,
            "com.acme.Api",
            "fixed",
            3,
        )
        .with_python_formal_shape_for_test(evidence, 3, 2)
        .with_python_model_manifest_for_test(&active.shards[0].manifest.content_sha256);
        let matched = active.procedure_summaries_for_external_target(&full_positional);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
        assert!(
            matched.records[0]
                .bind_unmaterialized_call_shape(&full_positional)
                .is_some()
        );
    }

    #[test]
    fn call_shape_binding_proves_fixed_and_variadic_applicability() {
        let compiled = compile_source(SourceFormat::Json, PACK, &CompilerOptions::default())
            .expect("the call-shape fixture compiles");
        let artifact = &compiled.shards[0];
        let shard = decode_shard(
            &artifact.descriptor,
            &artifact.bytes,
            &DecodeLimits::default(),
        )
        .expect("the compiled call-shape shard decodes");
        let matched_evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".to_owned(),
            ecosystem: "maven".to_owned(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        };
        let active_shard = {
            let decoded = shard;
            let manifest = std::sync::Arc::new(compiled.manifest);
            let has_callable_values = decoded.callable_values().is_some();
            ActiveSemanticModelShard {
                metadata: std::sync::Arc::new(
                    crate::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                        hidden_ids: None,
                        standard_library_selection: None,
                        assumed_rust_toolchain: false,
                        descriptor: manifest
                            .shards
                            .iter()
                            .find(|descriptor| descriptor.shard_id == decoded.shard_id())
                            .expect("fixture descriptor exists")
                            .clone(),
                        selectors: decoded.activation().to_vec(),
                        row_store: None,
                        has_callable_values,
                        manifest,
                        approximation: None,
                        source_kind: CatalogPackSourceKind::Embedded,
                        source_id: "test:call-shape".to_owned(),
                        matching_evidence: vec![matched_evidence.clone()],
                        matched_evidence,
                        evidence_rank: EvidenceRank::Language,
                        source_rank: 0,
                        extraction_deferred: false,
                    },
                ),
                decoded: Some(decoded),
            }
        };
        let mut report = SemanticModelActivationReport::default();
        let active_shard = Arc::new(active_shard);
        let indexes = MatcherIndexes::build(
            std::slice::from_ref(&active_shard),
            SemanticModelRuntimeLimits::default(),
            &CancellationToken::default(),
            &mut report,
        )
        .expect("call-shape summary indexes");
        let active = ResolvedActiveSemanticModels::new(
            "test:call-shape".to_owned(),
            None,
            vec![active_shard],
            indexes,
            Vec::new(),
            HashMap::default(),
            Default::default(),
            report,
        );
        let fixed_target = target("fixed", 3);
        let fixed_match = active.procedure_summaries_for_external_target(&fixed_target);
        assert_eq!(
            fixed_match.disposition,
            SemanticModelMatchDisposition::Unique
        );
        let fixed = &fixed_match.records[0];
        assert!(
            fixed
                .bind_unmaterialized_call_shape(&fixed_target)
                .is_some(),
            "a fixed summary proves only its exact actual arity"
        );
        let too_many_fixed_actuals = target("fixed", 4);
        let too_many_match =
            active.procedure_summaries_for_external_target(&too_many_fixed_actuals);
        assert_eq!(
            too_many_match.disposition,
            SemanticModelMatchDisposition::Empty
        );
        assert!(
            fixed
                .bind_unmaterialized_call_shape(&too_many_fixed_actuals)
                .is_none(),
            "an opaque proof cannot be minted to relabel a fixed summary"
        );

        let below_minimum = target("variadic", 1);
        let variadic_low_match = active.procedure_summaries_for_external_target(&below_minimum);
        assert_eq!(
            variadic_low_match.disposition,
            SemanticModelMatchDisposition::Empty
        );
        assert!(
            variadic_low_match.records.is_empty(),
            "an actual arity below the variadic minimum has no proof"
        );
        for arity in [2, 3, 4] {
            let actual = target("variadic", arity);
            let matched = active.procedure_summaries_for_external_target(&actual);
            assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
            let variadic = &matched.records[0];
            let binding = variadic
                .bind_unmaterialized_call_shape(&actual)
                .unwrap_or_else(|| panic!("variadic actual arity {arity} is applicable"));
            assert_eq!(binding.actual_locator(), actual.locator());
            assert_eq!(binding.formal_locator(), &actual.locator_for_arity(3));
            assert_eq!(binding.model_id(), "test.call-shape#summary.variadic");
            assert_eq!(
                binding.content().to_string(),
                variadic.record.content_sha256,
                "the proof binds the exact activated authored body"
            );
            assert_eq!(binding.contract_version(), 1);
            assert!(!binding.covers_overrides());
        }
    }
}

/// The active-set identity is a behavior key, not just a set of semantic
/// payload digests. Two activation contexts can retain the same payloads while
/// assigning their conflicting records opposite matcher precedence.
#[cfg(test)]
pub(crate) mod active_model_set_identity_tests {
    use super::{
        APPROXIMATE_DISTRIBUTED_SHARDS_ALLOWED, CloseMatchVersionAdmission,
        close_match_version_admission, is_distributed_pack_source,
    };

    use brokk_bifrost_store::analyzer::store::active_models::matcher_posting_admission;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ActiveSemanticModelShard;
    use sha2::Digest;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::CandidateSelection;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogPackSourceKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::EvidenceRank;

    use brokk_bifrost_analysis::analyzer::semantic_model::artifact::PayloadKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ProcedureSummaryMemberKey;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ResolvedActiveSemanticModels;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SEMANTIC_MODEL_RUNTIME_REPRESENTATION_VERSION;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelActivationEvidence;

    use sha2::Sha256;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::active_model_set_hash;
    use brokk_bifrost_semantic_model::analyzer::semantic_model::{
        CatalogCoordinate, RustArtifactApproximation, RustArtifactMismatchKind,
    };

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::artifact::DecodeLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::source::SourceFormat;

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler::compile_source;

    use brokk_bifrost_analysis::analyzer::semantic_model::artifact::decode_shard;

    pub(super) fn procedure_selection(
        pack_id: &str,
        normal_continuation_absent: bool,
        evidence_rank: EvidenceRank,
    ) -> CandidateSelection {
        procedure_selection_at_revision(
            pack_id,
            normal_continuation_absent,
            evidence_rank,
            "reviewed",
        )
    }

    fn procedure_selection_at_revision(
        pack_id: &str,
        normal_continuation_absent: bool,
        evidence_rank: EvidenceRank,
        revision: &str,
    ) -> CandidateSelection {
        let source = serde_json::to_vec(&serde_json::json!({
            "schema_version": 2,
            "pack_id": pack_id,
            "version": "1.0.0",
            "producer": {"name": "active-set-identity-test", "version": "1.0.0"},
            "language": "go",
            "ecosystem": "go",
            "compatibility": {"bifrost": ">=0.10.5, <1.0.0", "toolchains": []},
            "provenance": {"source": "test:active-set-identity", "revision": revision},
            "license": "Apache-2.0",
            "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{
                "id": "summaries",
                "activation": [{}],
                "payload": {
                    "kind": "procedure_summaries",
                    "summaries": [{
                        "id": format!("{pack_id}.exit"),
                        "target": {
                            "path": "src/os/proc.go",
                            "symbol": "os.Exit(code int)",
                            "has_receiver": false,
                            "parameter_count": 1
                        },
                        "completeness": "complete",
                        "normal_continuation_absent": normal_continuation_absent,
                        "transfers": [],
                        "effects": [{
                            "kind": "unknown_call_boundary",
                            "event": "test.identity.exit-boundary"
                        }]
                    }]
                }
            }]
        }))
        .expect("identity fixture serializes");
        let compiled = compile_source(SourceFormat::Json, &source, &CompilerOptions::default())
            .unwrap_or_else(|diagnostics| panic!("identity fixture failed: {diagnostics:#?}"));
        let descriptor = compiled.shards[0].descriptor.clone();
        let shard = decode_shard(
            &descriptor,
            &compiled.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .expect("identity fixture decodes");
        let matched_evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "go".to_owned(),
            ecosystem: "go".to_owned(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
verified_raw_artifacts: ((evidence_rank == EvidenceRank::ExactArtifact)
                .then(|| "11".repeat(32))).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::GoSourceSet, &sha256)).collect(),
        };
        CandidateSelection {
            semantic_sha256: descriptor.semantic_sha256,
            payload_kind: descriptor.payload_kind,
            evidence_rank,
            matched_requirements: Vec::new(),
            source_rank: 0,
            extraction_deferred_to: None,
            active: {
                let decoded = shard;
                let manifest = std::sync::Arc::new(compiled.manifest);
                let has_callable_values = decoded.callable_values().is_some();
                ActiveSemanticModelShard {
                    metadata: std::sync::Arc::new(
                        brokk_bifrost_store::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                    hidden_ids: None,
                            standard_library_selection: None,
                            assumed_rust_toolchain: false,
                            descriptor: manifest
                                .shards
                                .iter()
                                .find(|descriptor| descriptor.shard_id == decoded.shard_id())
                                .expect("fixture descriptor exists")
                                .clone(),
                            selectors: decoded.activation().to_vec(),
                            row_store: None,
                            has_callable_values,
                            manifest,
                            approximation: None,
                            source_kind: CatalogPackSourceKind::Embedded,
                            source_id: format!("test:{pack_id}"),
                            matching_evidence: vec![matched_evidence.clone()],
                            matched_evidence,
                            evidence_rank,
                            source_rank: 0,
                            extraction_deferred: false,
                        },
                    ),
                    decoded: Some(decoded),
                }
            },
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14077: audit revision rotates the active-set hash and identity keys; the content digest is unchanged"
    )]
    fn audit_revision_rotates_identity_not_content_digest() {
        let at = |revision: &str| {
            procedure_selection_at_revision(
                "test.audit-revision",
                false,
                EvidenceRank::VersionedCoordinate,
                revision,
            )
        };
        let (first, second) = (at("audit-1"), at("audit-2"));
        // Descriptors pin and loading verifies the content digest.
        assert_eq!(first.semantic_sha256, second.semantic_sha256);
        assert_ne!(first.active.identity(), second.active.identity());
        let none = crate::hash::HashSet::default();
        // The policy unit key, class-set keys, ICFG provider identity and
        // Models receipts all derive from this value.
        assert_ne!(
            active_model_set_hash(&[first], &[], &none),
            active_model_set_hash(&[second], &[], &none)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19791: generated close-match must refuse unparseable locked versions"
    )]
    fn close_match_rejects_any_blocked_row_for_package() {
        use crate::analyzer::semantic_model::SemanticPackOrigin;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::{
            RustArtifactApproximation, RustArtifactMismatchKind,
        };
        let claim = RustArtifactApproximation {
            built_from_version: "1.0.0".into(),
            built_from_features: Vec::new(),
            built_from_cfgs: Vec::new(),
            target: "target".into(),
            format_version: 61,
            toolchain: "nightly".into(),
            docsrs_build: true,
            original_sha256: "11".repeat(32),
            produced_sha256: "11".repeat(32),
            activation_version_requirement: ">=1.0.0, <2.0.0".into(),
            mismatch_kinds: vec![RustArtifactMismatchKind::VersionNearby],
            selection_rule_id: "cargo-compatible-nearest".into(),
            selection_rule_version: 1,
        };
        let mut row = procedure_selection("test.approx", false, EvidenceRank::VersionedCoordinate)
            .active
            .metadata
            .matched_evidence
            .clone();
        row.language = "rust".into();
        row.ecosystem = "cargo".into();
        row.package = Some(crate::analyzer::semantic_model::CatalogCoordinate {
            name: "zip".into(),
            version: Some(semver::Version::new(1, 1, 0)),
        });
        assert!(
            close_match_version_admission(
                &claim,
                &[row.clone()],
                "rust",
                "cargo",
                "zip",
                SemanticPackOrigin::Authored
            ) == CloseMatchVersionAdmission::Covered
        );
        let mut blocked = row.clone();
        blocked.authored_block = Some(brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::AuthoredActivationBlock::ambiguous_locked_versions(vec!["1.0.0".to_owned(), "2.0.0".to_owned()]));
        assert!(
            close_match_version_admission(
                &claim,
                &[row.clone(), blocked.clone()],
                "rust",
                "cargo",
                "zip",
                SemanticPackOrigin::Authored
            ) == CloseMatchVersionAdmission::MissingEvidence
        );
        assert!(
            close_match_version_admission(
                &claim,
                &[row.clone(), blocked.clone()],
                "rust",
                "cargo",
                "zip",
                SemanticPackOrigin::Generated
            ) == CloseMatchVersionAdmission::MissingEvidence
        );
        let mut covered = blocked;
        covered.authored_block = Some(brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::AuthoredActivationBlock::ambiguous_locked_versions(vec!["1.0.0".to_owned(), "1.2.0".to_owned()]));
        assert!(
            close_match_version_admission(
                &claim,
                &[row.clone(), covered.clone()],
                "rust",
                "cargo",
                "zip",
                SemanticPackOrigin::Generated
            ) == CloseMatchVersionAdmission::Covered
        );
        let mut unparseable = covered.clone();
        unparseable.authored_block = Some(brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::AuthoredActivationBlock::ambiguous_locked_versions(vec!["1.0.0".into(), "not-semver".into()]));
        assert!(
            close_match_version_admission(
                &claim,
                &[unparseable],
                "rust",
                "cargo",
                "zip",
                SemanticPackOrigin::Generated
            ) == CloseMatchVersionAdmission::MissingEvidence
        );
        covered.package.as_mut().unwrap().version = Some(semver::Version::new(2, 0, 0));
        assert!(
            close_match_version_admission(
                &claim,
                &[row, covered],
                "rust",
                "cargo",
                "zip",
                SemanticPackOrigin::Generated
            ) == CloseMatchVersionAdmission::MissingEvidence
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13674: approximate activations with different typed reasons compose different answers and need different identities"
    )]
    fn active_set_hash_binds_approximation_reasons() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::{
            ApproximationReason::{StdlibReleaseDiffers, TargetUnknown, ToolchainVersionUnknown},
            ApproximationReasons,
        };
        let hash = |reasons: Option<ApproximationReasons>| {
            let mut selection = procedure_selection(
                "test.approximate-stdlib",
                false,
                EvidenceRank::VersionedCoordinate,
            );
            std::sync::Arc::make_mut(&mut selection.active.metadata).approximation = reasons;
            active_model_set_hash(&[selection], &[], &crate::hash::HashSet::default())
        };
        let exact = hash(None);
        // #13869: a different known release is distinct from an unobserved
        // version, and both remain distinct from exact activation.
        let differs = hash(Some(ApproximationReasons::only(StdlibReleaseDiffers)));
        let unknown = hash(Some(ApproximationReasons::only(ToolchainVersionUnknown)));
        assert_ne!(differs, unknown);
        assert_ne!(differs, exact);
        assert_ne!(unknown, exact);
        let target = hash(Some(ApproximationReasons::only(TargetUnknown)));
        let both = hash(Some(
            ApproximationReasons::only(TargetUnknown).with(ToolchainVersionUnknown),
        ));
        assert_ne!(exact, target);
        assert_ne!(target, both);
        assert_ne!(exact, both);
        assert_eq!(
            target,
            hash(Some(ApproximationReasons::only(TargetUnknown)))
        );
    }

    #[test]
    fn verified_slots_and_production_digest_change_active_identity() {
        let make_selection = |sha: &str, production: Option<&str>| {
            let mut selection =
                procedure_selection("test.raw-inputs", false, EvidenceRank::ExactArtifact);
            let metadata = std::sync::Arc::make_mut(&mut selection.active.metadata);
            metadata.matched_evidence.verified_raw_artifacts =
                vec![brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(
                    crate::analyzer::semantic_model::dependency::DependencyArtifactRole::Sources,
                    crate::analyzer::semantic_model::ExternalArtifactKind::GoSourceSet,
                    sha,
                )];
            metadata.matched_evidence.production_input_digest = production.map(str::to_owned);
            metadata.matching_evidence = vec![metadata.matched_evidence.clone()];
            selection
        };
        let hash = |sha: &str, production| {
            active_model_set_hash(
                &[make_selection(sha, production)],
                &[],
                &crate::hash::HashSet::default(),
            )
        };
        assert_ne!(hash(&"a".repeat(64), None), hash(&"b".repeat(64), None));
        assert_ne!(
            hash(&"a".repeat(64), None),
            hash(&"a".repeat(64), Some(&"c".repeat(64)))
        );
    }

    #[test]
    fn required_receipt_blocks_complete_missing_or_unscoped_while_legacy_stays_complete() {
        use crate::analyzer::semantic_model::{
            Completeness, PackExtractionAccounting, PackExtractionActivation,
        };
        assert!(!super::extraction_names_every_loss(
            Completeness::Complete,
            None,
            true
        ));
        assert!(super::extraction_names_every_loss(
            Completeness::Complete,
            None,
            false
        ));
        let unscoped = PackExtractionActivation {
            accounting: PackExtractionAccounting {
                reject_count: 1,
                suppressed_reject_count: 0,
                error_reject_count: 0,
                gaps: Vec::new(),
                source_entries: Vec::new(),
            },
            source_entry_count: 0,
        };
        assert!(!super::extraction_names_every_loss(
            Completeness::Complete,
            Some(&unscoped),
            true
        ));
        assert!(super::extraction_names_every_loss(
            Completeness::Complete,
            Some(&unscoped),
            false
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14133: certified accounting was keyed by the shard digest, so it never reached the active identity"
    )]
    fn partial_pack_accounting_that_names_every_loss_changes_active_identity() {
        let mut partial =
            procedure_selection("test.partial-jdk", false, EvidenceRank::VersionedCoordinate);
        std::sync::Arc::make_mut(
            &mut std::sync::Arc::make_mut(&mut partial.active.metadata).manifest,
        )
        .completeness = crate::analyzer::semantic_model::Completeness::Partial;
        let certified = std::iter::once(partial.active.manifest.semantic_sha256.clone())
            .collect::<crate::hash::HashSet<_>>();
        assert_ne!(
            active_model_set_hash(std::slice::from_ref(&partial), &[], &Default::default()),
            active_model_set_hash(std::slice::from_ref(&partial), &[], &certified),
        );
        let complete = procedure_selection(
            "test.complete-jdk",
            false,
            EvidenceRank::VersionedCoordinate,
        );
        let certified = std::iter::once(complete.active.manifest.semantic_sha256.clone())
            .collect::<crate::hash::HashSet<_>>();
        assert_eq!(
            active_model_set_hash(std::slice::from_ref(&complete), &[], &Default::default()),
            active_model_set_hash(std::slice::from_ref(&complete), &[], &certified),
            "a complete pack keeps its identity bytes",
        );
    }

    #[test]
    fn approximate_artifact_resolved_version_changes_active_identity() {
        assert_eq!(
            active_model_set_hash(
                &[procedure_selection(
                    "test.exact-rust-artifact",
                    false,
                    EvidenceRank::VersionedCoordinate,
                )],
                &[],
                &crate::hash::HashSet::default(),
            ),
            "05e3536ab38146866103f9000c5083a2b9d4e9a791a36eecb8cbae6b32403f89",
            "the exact active set binds the explicit library-none authority",
        );
        let make_selection = |version: &str| {
            let mut selection = procedure_selection(
                "test.approximate-rust-artifact",
                false,
                EvidenceRank::VersionedCoordinate,
            );
            let metadata = std::sync::Arc::make_mut(&mut selection.active.metadata);
            metadata.approximation = Some(brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReasons::only(
                brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReason::DependencyVersionApproximate,
            ));
            std::sync::Arc::make_mut(&mut metadata.manifest)
                .provenance
                .rust_artifact_approximation = Some(RustArtifactApproximation {
                built_from_version: "0.4.23".to_owned(),
                built_from_features: vec!["std".to_owned()],
                built_from_cfgs: vec!["docsrs".to_owned()],
                target: "x86_64-unknown-linux-gnu".to_owned(),
                format_version: 61,
                toolchain: "nightly-2026-08-24".to_owned(),
                docsrs_build: true,
                original_sha256: "11".repeat(32),
                produced_sha256: "11".repeat(32),
                activation_version_requirement: ">=0.4.0, <0.5.0".to_owned(),
                mismatch_kinds: vec![RustArtifactMismatchKind::VersionNearby],
                selection_rule_id: "cargo-compatible-nearest".to_owned(),
                selection_rule_version: 1,
            });
            metadata.matched_evidence.package = Some(CatalogCoordinate {
                name: "widget".to_owned(),
                version: Some(semver::Version::parse(version).unwrap()),
            });
            metadata.matching_evidence = vec![metadata.matched_evidence.clone()];
            selection
        };
        let warm = make_selection("0.4.25");
        let cold = make_selection("0.4.25");
        let changed = make_selection("0.4.26");
        assert_eq!(
            active_model_set_hash(&[warm], &[], &crate::hash::HashSet::default()),
            active_model_set_hash(&[cold], &[], &crate::hash::HashSet::default())
        );
        assert_ne!(
            active_model_set_hash(
                &[make_selection("0.4.25")],
                &[],
                &crate::hash::HashSet::default()
            ),
            active_model_set_hash(&[changed], &[], &crate::hash::HashSet::default()),
        );
        let with_toolchain_claim = |assumed| {
            let mut selection = make_selection("0.4.25");
            let metadata = std::sync::Arc::make_mut(&mut selection.active.metadata);
            metadata.assumed_rust_toolchain = assumed;
            metadata.matched_evidence.toolchain = Some(CatalogCoordinate {
                name: "rust".into(),
                version: Some(semver::Version::parse("1.100.0-nightly").unwrap()),
            });
            metadata.matching_evidence = vec![metadata.matched_evidence.clone()];
            selection
        };
        assert_ne!(
            active_model_set_hash(
                &[with_toolchain_claim(false)],
                &[],
                &crate::hash::HashSet::default()
            ),
            active_model_set_hash(
                &[with_toolchain_claim(true)],
                &[],
                &crate::hash::HashSet::default()
            ),
            "the assumed-toolchain claim is distinct even when artifact approximation already set approximate"
        );
        let baseline = active_model_set_hash(
            &[make_selection("0.4.25")],
            &[],
            &crate::hash::HashSet::default(),
        );
        for edit in 0..4 {
            let mut changed_claim = make_selection("0.4.25");
            let claim = std::sync::Arc::make_mut(
                &mut std::sync::Arc::make_mut(&mut changed_claim.active.metadata).manifest,
            )
            .provenance
            .rust_artifact_approximation
            .as_mut()
            .unwrap();
            match edit {
                0 => claim.built_from_version = "0.4.24".into(),
                1 => claim
                    .mismatch_kinds
                    .push(RustArtifactMismatchKind::FormatConverted),
                2 => claim.selection_rule_id = "another-rule".into(),
                3 => claim.selection_rule_version = 2,
                _ => unreachable!(),
            }
            assert_ne!(
                baseline,
                active_model_set_hash(&[changed_claim], &[], &crate::hash::HashSet::default())
            );
        }
    }

    #[test]
    fn approximate_distributed_source_hold_classifies_every_catalog_source() {
        use CatalogPackSourceKind as Kind;
        const { assert!(!APPROXIMATE_DISTRIBUTED_SHARDS_ALLOWED) };
        for kind in [Kind::Installed, Kind::PreShipped, Kind::Embedded] {
            assert!(is_distributed_pack_source(kind), "{}", kind.as_str());
        }
        for kind in [
            Kind::Generated,
            Kind::WorkspaceProduced,
            Kind::EphemeralWorkspace,
        ] {
            assert!(!is_distributed_pack_source(kind), "{}", kind.as_str());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: conditional facade hash tracks the selected scoped graph"
    )]
    fn cargo_graph_changes_hash_only_for_reexport_schema() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CargoPackageId, CargoResolveEdge, CargoResolveView, CargoSelectedPackage,
            RustCargoArtifactTuple, RustSelectedCargoGraph,
        };
        let graph = |target: &str, unrelated: bool| {
            let mut evidence =
                procedure_selection("test.cargo-hash", false, EvidenceRank::VersionedCoordinate)
                    .active
                    .matched_evidence
                    .clone();
            evidence.language = "rust".into();
            RustSelectedCargoGraph::from_cargo_resolve(CargoResolveView::from_rows(
                vec![CargoSelectedPackage {
                    evidence,
                    package_id: CargoPackageId("facade".into()),
                    artifact: RustCargoArtifactTuple {
                        version: "1.0.0".into(),
                        resolved_features: Vec::new(),
                        artifact_features: Vec::new(),
                        target: "test-target".into(),
                        toolchain: "test-toolchain".into(),
                        format_version: 61,
                        sha256: "11".repeat(32),
                        exact: true,
                    },
                }],
                [CargoResolveEdge {
                    source: CargoPackageId("facade".into()),
                    dependency_name: "sqlx".into(),
                    target: CargoPackageId(target.into()),
                }]
                .into_iter()
                .chain(unrelated.then(|| CargoResolveEdge {
                    source: CargoPackageId("facade".into()),
                    dependency_name: "other".into(),
                    target: CargoPackageId("unrelated".into()),
                }))
                .collect(),
            ))
            .unwrap()
        };
        let first = graph("sqlx-core@1", false);
        let second = graph("sqlx-core@2", false);
        let unrelated = graph("sqlx-core@1", true);
        let ordinary =
            || procedure_selection("test.cargo-hash", false, EvidenceRank::VersionedCoordinate);
        assert_eq!(
            super::active_model_set_hash_with_cargo_graph(
                &[ordinary()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            super::active_model_set_hash_with_cargo_graph(
                &[ordinary()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&second)
            )
        );
        assert_eq!(
            active_model_set_hash(&[ordinary()], &[], &crate::hash::HashSet::default()),
            super::active_model_set_hash_with_cargo_graph(
                &[ordinary()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
        );
        let no_reexports = || {
            let mut selected = ordinary();
            let metadata = std::sync::Arc::make_mut(&mut selected.active.metadata);
            let manifest = std::sync::Arc::make_mut(&mut metadata.manifest);
            manifest.schema_version = 29;
            manifest.language = "rust".into();
            selected
        };
        let feature_changed =
            RustSelectedCargoGraph::from_cargo_resolve(CargoResolveView::from_rows(
                vec![CargoSelectedPackage {
                    evidence: {
                        let mut evidence = no_reexports().active.matched_evidence.clone();
                        evidence.language = "rust".into();
                        evidence
                    },
                    package_id: CargoPackageId("facade".into()),
                    artifact: RustCargoArtifactTuple {
                        version: "1.0.0".into(),
                        resolved_features: vec!["extra".into()],
                        artifact_features: Vec::new(),
                        target: "test-target".into(),
                        toolchain: "test-toolchain".into(),
                        format_version: 61,
                        sha256: "11".repeat(32),
                        exact: true,
                    },
                }],
                vec![CargoResolveEdge {
                    source: CargoPackageId("facade".into()),
                    dependency_name: "sqlx".into(),
                    target: CargoPackageId("sqlx-core@1".into()),
                }],
            ))
            .unwrap();
        assert_eq!(
            super::active_model_set_hash_with_cargo_graph(
                &[no_reexports()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            super::active_model_set_hash_with_cargo_graph(
                &[no_reexports()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&second)
            ),
        );
        assert_eq!(
            active_model_set_hash(&[no_reexports()], &[], &crate::hash::HashSet::default()),
            super::active_model_set_hash_with_cargo_graph(
                &[no_reexports()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            "no-reexport active identity keeps the pre-graph bytes",
        );
        assert_eq!(
            super::active_model_set_hash_with_cargo_graph(
                &[no_reexports()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            super::active_model_set_hash_with_cargo_graph(
                &[no_reexports()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&unrelated)
            ),
        );
        assert_eq!(
            super::active_model_set_hash_with_cargo_graph(
                &[no_reexports()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            super::active_model_set_hash_with_cargo_graph(
                &[no_reexports()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&feature_changed)
            ),
            "no-reexport hash must remain byte-identical when Cargo features change",
        );
        let reexport = || {
            let mut selected = no_reexports();
            let metadata = std::sync::Arc::make_mut(&mut selected.active.metadata);
            let manifest = std::sync::Arc::make_mut(&mut metadata.manifest);
            manifest.rust_external_reexports.push(
                brokk_bifrost_semantic_model::analyzer::semantic_model::RustExternalReexport::ExplicitUse {
                    facade_path: "sqlx::query".into(),
                    use_item_id: 1,
                    target: brokk_bifrost_semantic_model::analyzer::semantic_model::RustExternalReexportTarget {
                        namespace: None,
                        external_crate_id: 1,
                        external_crate_name: "sqlx_core".into(),
                        item_id: 2,
                        path: vec!["sqlx_core".into(), "query".into()],
                    },
                },
            );
            metadata.matched_evidence.language = "rust".into();
            selected
        };
        assert_ne!(
            super::active_model_set_hash_with_cargo_graph(
                &[reexport()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            super::active_model_set_hash_with_cargo_graph(
                &[reexport()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&second)
            )
        );
        assert_ne!(
            super::active_model_set_hash_with_cargo_graph(
                &[reexport()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            super::active_model_set_hash_with_cargo_graph(
                &[reexport()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&unrelated)
            ),
            "the conditional hash reads unrelated edges from the same scoped graph",
        );
        let mut truncated = reexport();
        std::sync::Arc::make_mut(
            &mut std::sync::Arc::make_mut(&mut truncated.active.metadata).manifest,
        )
        .rust_external_reexports_truncated = true;
        assert_ne!(
            super::active_model_set_hash_with_cargo_graph(
                &[reexport()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            super::active_model_set_hash_with_cargo_graph(
                &[truncated],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            "the marker changes the active identity even when retained routes stay the same",
        );
        let mut changed_route = reexport();
        let metadata = std::sync::Arc::make_mut(&mut changed_route.active.metadata);
        let manifest = std::sync::Arc::make_mut(&mut metadata.manifest);
        if let brokk_bifrost_semantic_model::analyzer::semantic_model::RustExternalReexport::ExplicitUse {
            facade_path,
            ..
        } = &mut manifest.rust_external_reexports[0]
        {
            *facade_path = "sqlx::raw_sql".into();
        }
        assert_ne!(
            super::active_model_set_hash_with_cargo_graph(
                &[reexport()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            super::active_model_set_hash_with_cargo_graph(
                &[changed_route],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            "manifest-only route changes must change the active identity"
        );
        let cache = super::SemanticModelRuntimeCache::default();
        cache.install_carried_dependency_evidence(
            false,
            Vec::new(),
            Vec::new(),
            Some(super::ActivationInputs {
                request: super::SemanticModelActivationRequest {
                    release_selection: Default::default(),
                    host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                    bifrost_version: semver::Version::new(0, 15, 1),
                    approximate_standard_libraries: Vec::new(),
                    evidence: Vec::new(),
                    controls: Vec::new(),
                    limits: super::SemanticModelRuntimeLimits::default(),
                },
                rust_cargo_graph: Some(first.clone()),
                preparation_failures: Vec::new(),
            }),
            Some(Vec::new()),
            Default::default(),
        );
        let carried = cache
            .carried_activation_inputs()
            .unwrap()
            .rust_cargo_graph
            .unwrap();
        assert_eq!(carried, first);
        assert_eq!(carried.canonical_edges(), first.canonical_edges());
        assert_eq!(
            super::active_model_set_hash_with_cargo_graph(
                &[reexport()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&first)
            ),
            super::active_model_set_hash_with_cargo_graph(
                &[reexport()],
                &[],
                &crate::hash::HashSet::default(),
                Some(&carried)
            ),
        );
    }

    #[test]
    fn exact_model_selection_precedes_approximate_with_equal_evidence_rank() {
        let exact =
            procedure_selection("test.exact-wins", false, EvidenceRank::VersionedCoordinate);
        let mut approximate =
            procedure_selection("test.exact-wins", false, EvidenceRank::VersionedCoordinate);
        std::sync::Arc::make_mut(&mut approximate.active.metadata).approximation = Some(brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReasons::only(
            brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReason::DependencyVersionApproximate,
        ));
        assert_eq!(
            super::compare_selection(&exact, &approximate),
            std::cmp::Ordering::Greater,
        );
    }

    fn legacy_payload_only_hash(active: &[CandidateSelection]) -> String {
        let mut rows = active
            .iter()
            .map(|selection| {
                (
                    selection.semantic_sha256.as_str(),
                    match selection.payload_kind {
                        PayloadKind::DeclarationFacts => 0u8,
                        PayloadKind::GeneratorRules => 1u8,
                        PayloadKind::ProcedureSummaries => 2u8,
                    },
                )
            })
            .collect::<Vec<_>>();
        rows.sort_unstable();
        let mut hasher = Sha256::new();
        hasher.update(b"bifrost.semantic-model.active-set.v1\0");
        hasher.update(SEMANTIC_MODEL_RUNTIME_REPRESENTATION_VERSION.to_be_bytes());
        hasher.update((rows.len() as u64).to_be_bytes());
        for (digest, kind) in rows {
            hasher.update((digest.len() as u64).to_be_bytes());
            hasher.update(digest.as_bytes());
            hasher.update([kind]);
        }
        crate::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into())
    }

    #[track_caller]
    fn resolved(active: Vec<CandidateSelection>) -> ResolvedActiveSemanticModels {
        let active_model_set_hash =
            active_model_set_hash(&active, &[], &crate::hash::HashSet::default());
        let shards = active
            .into_iter()
            .map(|selection| std::sync::Arc::new(selection.active))
            .collect::<Vec<_>>();
        super::resolved_active_models_fixture(active_model_set_hash, shards)
    }

    #[test]
    fn matcher_posting_admission_tracks_guard_evidence_and_shard_order() {
        fn shards() -> Vec<std::sync::Arc<ActiveSemanticModelShard>> {
            ["test.admission_a", "test.admission_b"]
                .into_iter()
                .map(|id| {
                    std::sync::Arc::new(
                        procedure_selection(id, true, EvidenceRank::Language).active,
                    )
                })
                .collect()
        }

        let original = shards();
        let baseline = matcher_posting_admission(&original);
        let rebuilt = shards();
        let again = matcher_posting_admission(&rebuilt);
        assert_eq!(baseline, again);
        assert!(baseline.agrees_with(again));

        let mut changed_version = shards();
        let metadata = std::sync::Arc::make_mut(
            &mut std::sync::Arc::get_mut(&mut changed_version[0])
                .unwrap()
                .metadata,
        );
        metadata.matched_evidence.toolchain = Some(
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogCoordinate {
                name: "jdk".to_owned(),
                version: Some("21.0.1".parse().unwrap()),
            },
        );
        let version = matcher_posting_admission(&changed_version);
        assert_ne!(baseline.all, version.all);
        assert!(!baseline.agrees_with(version));

        let mut changed_target = shards();
        let metadata = std::sync::Arc::make_mut(
            &mut std::sync::Arc::get_mut(&mut changed_target[0])
                .unwrap()
                .metadata,
        );
        metadata.matched_evidence.target = Some("linux-x86_64".to_owned());
        let target = matcher_posting_admission(&changed_target);
        assert_ne!(baseline.all, target.all);
        assert!(!baseline.agrees_with(target));

        let mut reordered = shards();
        reordered.swap(0, 1);
        assert_ne!(baseline.all, matcher_posting_admission(&reordered).all);
    }

    #[test]
    fn matcher_posting_admission_curated_part_ignores_generated_shards() {
        fn shards() -> Vec<std::sync::Arc<ActiveSemanticModelShard>> {
            let curated = procedure_selection("test.curated", true, EvidenceRank::Language).active;
            let mut generated =
                procedure_selection("test.generated", true, EvidenceRank::Language).active;
            std::sync::Arc::make_mut(&mut generated.metadata).source_kind =
                CatalogPackSourceKind::Generated;
            vec![std::sync::Arc::new(curated), std::sync::Arc::new(generated)]
        }

        let baseline = matcher_posting_admission(&shards());
        assert_eq!(
            baseline.curated,
            matcher_posting_admission(&shards()).curated
        );

        let mut changed_curated = shards();
        std::sync::Arc::make_mut(
            &mut std::sync::Arc::get_mut(&mut changed_curated[0])
                .unwrap()
                .metadata,
        )
        .matched_evidence
        .target = Some("linux-x86_64".to_owned());
        assert_ne!(
            baseline.curated,
            matcher_posting_admission(&changed_curated).curated
        );

        let mut changed_generated = shards();
        std::sync::Arc::make_mut(
            &mut std::sync::Arc::get_mut(&mut changed_generated[1])
                .unwrap()
                .metadata,
        )
        .matched_evidence
        .target = Some("linux-x86_64".to_owned());
        let changed = matcher_posting_admission(&changed_generated);
        assert_eq!(baseline.curated, changed.curated);
        assert_ne!(baseline.all, changed.all);
    }

    #[test]
    fn value_semantics_schema_rotates_active_set_identity() {
        assert_eq!(SEMANTIC_MODEL_RUNTIME_REPRESENTATION_VERSION, 11);
        let mut previous = Sha256::new();
        previous.update(b"bifrost.semantic-model.active-set.v2\0");
        previous.update(2u32.to_be_bytes());
        previous.update(0u64.to_be_bytes());
        previous.update(0u64.to_be_bytes());
        let previous =
            crate::analyzer::canonical_hash::lower_hex_string(&previous.finalize().into());

        assert_ne!(
            active_model_set_hash(&[], &[], &crate::hash::HashSet::default()),
            previous,
            "schema-v2 value semantics must not reuse the prior runtime identity"
        );
    }

    #[test]
    fn receipt_free_runtime_does_not_reuse_review_receipt_identity() {
        // The previous runtime encoded a receipt byte on each selected shard.
        // Even an empty set, with no such bytes, must miss the old identity.
        let mut previous = Sha256::new();
        previous.update(b"bifrost.semantic-model.active-set.v3\0");
        previous.update(10u32.to_be_bytes());
        previous.update(0u64.to_be_bytes());
        previous.update(0u64.to_be_bytes());
        assert_ne!(
            active_model_set_hash(&[], &[], &crate::hash::HashSet::default()),
            crate::analyzer::canonical_hash::lower_hex_string(&previous.finalize().into())
        );
    }

    #[test]
    fn matcher_precedence_that_reverses_a_proof_changes_active_set_identity() {
        let returning_low = procedure_selection("test.returning", false, EvidenceRank::Language);
        let nonreturn_high =
            procedure_selection("test.nonreturn", true, EvidenceRank::ExactArtifact);
        let returning_high =
            procedure_selection("test.returning", false, EvidenceRank::ExactArtifact);
        let nonreturn_low = procedure_selection("test.nonreturn", true, EvidenceRank::Language);
        let first = vec![returning_low, nonreturn_high];
        let second = vec![returning_high, nonreturn_low];

        assert_eq!(
            legacy_payload_only_hash(&first),
            legacy_payload_only_hash(&second),
            "the v1 payload-only identity misses matcher precedence"
        );
        assert_ne!(
            active_model_set_hash(&first, &[], &crate::hash::HashSet::default()),
            active_model_set_hash(&second, &[], &crate::hash::HashSet::default()),
            "effective activation inputs must distinguish opposite winners"
        );

        let target = ProcedureSummaryMemberKey::new("go", "os", "Exit", false, 1);
        assert!(
            resolved(first).proves_normal_continuation_absent(target),
            "the exact-artifact non-return record wins in the first context"
        );
        assert!(
            !resolved(second).proves_normal_continuation_absent(target),
            "the exact-artifact returning record wins in the second context"
        );
    }
}

#[cfg(test)]
mod model_read_attribution_tests {
    use super::*;
    use crate::analyzer::semantic::StableDigest;
    use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer, ReadKey, capture_query_reads};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#13570: a discarded pack candidate shared publication state with its source")]
    fn pack_activation_clone_preserves_evidence_without_charging_shared_bytes_twice() {
        use crate::analyzer::DependencyPackEcosystem::{Cargo, Python};

        let analyzer = MultiAnalyzer::default();
        let source = analyzer.snapshot_caches().unwrap().semantic_models();
        let evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "rust".into(),
            ecosystem: "cargo".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
        };
        source.install_carried_dependency_evidence(
            true,
            Vec::new(),
            vec![Python],
            None,
            Some(vec![Cargo, Python]),
            HashMap::default(),
        );
        let baseline = source.budget.accounted_bytes();
        source.record_prepared_dependency_evidence(vec![evidence.clone()]);
        let retained = source.budget.accounted_bytes();
        assert!(retained > baseline);

        let candidate = analyzer.clone_for_pack_activation();
        let next = candidate.snapshot_caches().unwrap().semantic_models();
        assert_eq!(
            next.prepared_dependency_evidence(),
            Some(vec![evidence.clone()])
        );
        assert_eq!(next.stale_dependency_ecosystems(), vec![Python]);
        assert!(next.models_selected());
        assert_eq!(source.budget.accounted_bytes(), retained);
        next.install_carried_dependency_evidence(
            false,
            Vec::new(),
            vec![Cargo],
            None,
            Some(vec![Cargo, Python]),
            HashMap::default(),
        );
        assert_eq!(source.stale_dependency_ecosystems(), vec![Python]);
        next.record_prepared_dependency_evidence(vec![evidence.clone()]);
        assert!(source.budget.accounted_bytes() > retained);
        drop(candidate);
        assert_eq!(source.budget.accounted_bytes(), retained);
        assert_eq!(source.prepared_dependency_evidence(), Some(vec![evidence]));
        let budget = source.budget.clone();
        drop(analyzer);
        assert_eq!(budget.accounted_bytes(), baseline);
    }

    #[test]
    #[hardwon("#13570: an isolated pack candidate lost completed and stale activation reuse")]
    fn pack_activation_clone_reuses_proofs_without_writing_predecessor_diagnostics() {
        use crate::analyzer::semantic_model::catalog::CatalogOptions;
        use crate::analyzer::store::model_catalog::{RequestRowReader, RequestRowReaderSource};
        use crate::analyzer::{
            AnalyzerConfig, DependencyPackActivationOutcome, DependencyPackEcosystem,
            DependencyPackWorkspaceContext, WorkspaceAnalyzer,
        };
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Debug, Default)]
        struct Provider(AtomicBool);

        impl RequestRowReaderSource for Provider {
            fn publish_activation_with_diagnostics(
                &self,
                _activation: &ResolvedActiveSemanticModels,
                diagnostics: &PublicationDiagnostics,
                _cancellation: &CancellationToken,
            ) -> Result<(), crate::analyzer::semantic_model::CatalogError> {
                if self.0.load(Ordering::Relaxed) {
                    diagnostics
                        .lock()
                        .unwrap()
                        .push("provider unavailable".into());
                }
                Ok(())
            }

            fn jvm_reader(
                &self,
                _activation: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                unreachable!("this test only republishes the provider")
            }
        }

        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(BTreeMap::from([(
            Language::Java,
            crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
        )]))));
        let source = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let budget = source.budget.clone();
        source.remember_graph_identity("graph".into(), "identity".into());
        let source_bytes = budget.accounted_bytes();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let config = AnalyzerConfig::default();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: super::super::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            approximate_standard_libraries: Vec::new(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::default();
        let context = || DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        let provider = Arc::new(Provider::default());
        let mut active = ResolvedActiveSemanticModels::default();
        active
            .install_request_source(Some(provider.clone()))
            .unwrap();
        let active = Arc::new(active);
        let snapshot = Arc::new(ActiveSemanticModelSnapshot::new(
            Arc::clone(&active),
            None,
            None,
            None,
            Arc::new(HashMap::default()),
            None,
        ));
        source.published.lock().unwrap().snapshot = Some(Arc::clone(&snapshot));
        let inputs = ActivationInputs::from(request.clone());
        let key = DependencyActivationKey::new(&config, &[], &context(), &inputs, source).unwrap();
        let finalized = key.clone().with_outcomes(&[]);
        catalog
            .with_activation_publication(|receipt| {
                source.retain_dependency_activation(
                    receipt,
                    Some(key.clone()),
                    Some(finalized.clone()),
                    &DependencyPackActivationOutcome {
                        ecosystems: Vec::new(),
                        runtime: Some(SemanticModelRuntimeOutcome::Ready {
                            active: Arc::clone(&active),
                            snapshot: Arc::clone(&snapshot),
                            lifecycle: SemanticModelRuntimeLifecycle::Uncached,
                        }),
                        diagnostic_refresh_required: false,
                    },
                    &catalog,
                    catalog.cache_identity().ok().as_ref(),
                );
            })
            .unwrap();
        let _ = source.complete_activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(Arc::clone(&snapshot)),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        );
        let retained_bytes = budget.accounted_bytes();
        assert!(retained_bytes > source_bytes);

        let candidate = workspace.clone_for_pack_activation();
        assert_eq!(budget.accounted_bytes(), retained_bytes);
        let next = candidate
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        assert_eq!(
            next.remembered_graph_identity("graph").as_deref(),
            Some("identity")
        );
        next.remember_graph_identity("candidate graph".into(), "candidate identity".into());
        assert!(
            source
                .remembered_graph_identity("candidate graph")
                .is_none()
        );
        let activate = || candidate.activate_dependency_packs(&config, &[], context());
        assert!(matches!(
            activate().runtime,
            Some(SemanticModelRuntimeOutcome::Ready { snapshot: reused, .. })
                if Arc::ptr_eq(&snapshot, &reused)
        ));
        provider.0.store(true, Ordering::Relaxed);
        assert!(matches!(
            activate().runtime,
            Some(SemanticModelRuntimeOutcome::Ready { snapshot: rebuilt, .. })
                if !Arc::ptr_eq(&snapshot, &rebuilt)
        ));
        assert!(
            active
                .activation_report()
                .publication_diagnostics
                .lock()
                .unwrap()
                .is_empty()
        );
        assert!(Arc::ptr_eq(&snapshot, &source.snapshot().unwrap()));
        drop(candidate);
        assert_eq!(budget.accounted_bytes(), retained_bytes);

        let stale = SemanticModelRuntimeCache::new(&budget);
        let stale_bytes = budget.accounted_bytes();
        stale
            .published
            .lock()
            .unwrap()
            .stale_dependency_ecosystems
            .push(DependencyPackEcosystem::Go);
        source.carry_activation_for_subset_to(&stale, &snapshot, Some(key.clone()));
        let candidate = stale.clone_for_pack_activation();
        assert_eq!(budget.accounted_bytes(), stale_bytes);
        assert!(candidate.snapshot().is_none());
        catalog
            .with_activation_publication(|receipt| {
                candidate
                    .republish_equal_activation(
                        catalog.root(),
                        receipt,
                        Some(&finalized),
                        &mut Some(key),
                        false,
                        &[DependencyPackEcosystem::Go],
                        &inputs,
                        &HashMap::default(),
                        &[],
                        &cancellation,
                        &catalog,
                        |outcome| Some(Ok(outcome)),
                    )
                    .expect("equal rediscovery promotes the cloned stale proof")
                    .unwrap();
            })
            .unwrap();
        assert!(Arc::ptr_eq(&snapshot, &candidate.snapshot().unwrap()));
        assert!(stale.snapshot().is_none());

        drop(stale);
        drop(candidate);
        assert_eq!(budget.accounted_bytes(), retained_bytes);
        drop(workspace);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[hardwon("#16852: fully pinned model reads must not wait for the live publication lock")]
    fn pinned_model_reads_do_not_lock_live_publication() {
        use crate::analyzer::AnalyzerQueryScope;
        use crate::analyzer::i_analyzer::{ReadAttribution, current_model_set_read_digest};
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelOverlayStatus,
        };

        let analyzer = MultiAnalyzer::default();
        let snapshot = snapshot_without_overlay_fixture("pinned-no-lock");
        let digest = analyzer.model_snapshot_digest(Some(&snapshot));
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            &analyzer,
            SemanticModelActivationRead::for_test(
                Some(snapshot),
                SemanticModelOverlayStatus::NoModels,
            ),
        );
        let cache = analyzer.snapshot_caches().unwrap().semantic_models();
        let _poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = cache.published.lock().unwrap();
            panic!("poison live publication lock");
        }));
        {
            let _verification = ReadAttribution::for_receipt_verification().install();
            assert!(matches!(
                analyzer.semantic_model_overlay_read(),
                SemanticModelOverlayRead::NotSelected
            ));
            assert_eq!(current_model_set_read_digest(&analyzer), Some(digest));
            assert!(analyzer.active_semantic_model_snapshot().is_some());
        }
        let (read, ledger) =
            capture_query_reads(&analyzer, || analyzer.semantic_model_overlay_read());
        assert!(matches!(read, SemanticModelOverlayRead::NotSelected));
        assert_eq!(ledger.keys(), vec![ReadKey::Models(digest)]);
    }

    #[test]
    #[hardwon(
        "#16852: a live model read must not combine an absent overlay with another publication's snapshot"
    )]
    fn live_overlay_and_snapshot_reads_sample_one_publication() {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelOverlayStatus,
        };
        let analyzer = MultiAnalyzer::default();
        let cache = analyzer.snapshot_caches().unwrap().semantic_models();
        let settled = snapshot_without_overlay_fixture("test:settled-models");
        let pending = snapshot_without_overlay_fixture("test:pending-models");
        let settled_digest = analyzer.model_snapshot_digest(Some(&settled));
        let no_models = analyzer.model_set_digest(None);
        {
            let mut published = cache.published.lock().unwrap();
            published.snapshot = Some(Arc::clone(&settled));
            published.activation_read = Some(SemanticModelActivationRead::for_test(
                Some(Arc::clone(&settled)),
                SemanticModelOverlayStatus::NoModels,
            ));
        }
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..100_000 {
                    let mut published = cache.published.lock().unwrap();
                    published.snapshot = Some(Arc::clone(&pending));
                    published.activation_read = Some(SemanticModelActivationRead::pending(Some(
                        Arc::clone(&pending),
                    )));
                    published.bump_publication_seq();
                    drop(published);
                    let mut published = cache.published.lock().unwrap();
                    published.snapshot = Some(Arc::clone(&settled));
                    published.activation_read = Some(SemanticModelActivationRead::for_test(
                        Some(Arc::clone(&settled)),
                        SemanticModelOverlayStatus::NoModels,
                    ));
                    published.bump_publication_seq();
                }
            });
            for _ in 0..10_000 {
                let (read, ledger) =
                    capture_query_reads(&analyzer, || analyzer.semantic_model_overlay_read());
                let expected = match read {
                    SemanticModelOverlayRead::NotSelected => settled_digest,
                    SemanticModelOverlayRead::Pending(_) => no_models,
                    other => panic!("unexpected model view: {other:?}"),
                };
                assert_eq!(ledger.keys(), vec![ReadKey::Models(expected)]);
                if let Some(digest) =
                    crate::analyzer::i_analyzer::current_model_set_read_digest(&analyzer)
                {
                    assert_eq!(digest, settled_digest);
                }
            }
        });
    }

    #[test]
    fn published_models_record_the_model_key_on_every_snapshot_hit() {
        let analyzer = MultiAnalyzer::default();
        let caches = analyzer.snapshot_caches().unwrap();
        let mut report = SemanticModelActivationReport::default();
        let indexes = MatcherIndexes::build(
            &[],
            SemanticModelRuntimeLimits::default(),
            &CancellationToken::default(),
            &mut report,
        )
        .unwrap();
        let active = Arc::new(ResolvedActiveSemanticModels::new(
            "test:published-model-key".to_owned(),
            None,
            Vec::new(),
            indexes,
            Vec::new(),
            HashMap::default(),
            Default::default(),
            report,
        ));
        let snapshot = Arc::new(ActiveSemanticModelSnapshot::new(
            active.clone(),
            None,
            None,
            None,
            Arc::new(HashMap::default()),
            None,
        ));
        caches.semantic_models().published.lock().unwrap().snapshot = Some(snapshot.clone());
        caches.semantic_models().complete_activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(snapshot.clone()),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        );
        for _ in 0..2 {
            let (selected, reads) =
                capture_query_reads(&analyzer, || analyzer.active_semantic_model_snapshot());
            assert!(Arc::ptr_eq(&selected.unwrap(), &snapshot));
            assert_eq!(
                reads.keys(),
                vec![ReadKey::Models(
                    analyzer.model_snapshot_digest(Some(&snapshot))
                )]
            );
            assert_eq!(reads.unattributed_reads(), 0);
        }
    }

    #[test]
    #[hardwon("#9163: a selected operation mixed a republished model set with its captured set")]
    fn selected_model_scope_keeps_one_publication_and_respects_outer_overrides() {
        let analyzer = MultiAnalyzer::default();
        let caches = analyzer.snapshot_caches().unwrap();
        let make_snapshot = |hash: &str| {
            let mut report = SemanticModelActivationReport::default();
            let indexes = MatcherIndexes::build(
                &[],
                SemanticModelRuntimeLimits::default(),
                &CancellationToken::default(),
                &mut report,
            )
            .unwrap();
            let active = Arc::new(ResolvedActiveSemanticModels::new(
                hash.to_owned(),
                None,
                Vec::new(),
                indexes,
                Vec::new(),
                HashMap::default(),
                Default::default(),
                report,
            ));
            let overlay = Arc::new(
                SemanticModelOverlay::build(
                    &analyzer,
                    &active,
                    &CancellationToken::default(),
                    u64::MAX,
                    &RetentionBudget::for_tests(),
                )
                .unwrap(),
            );
            Arc::new(ActiveSemanticModelSnapshot::new(
                active,
                None,
                Some(overlay),
                Some(SemanticModelOverlayMeasurement::default()),
                Arc::new(HashMap::default()),
                None,
            ))
        };
        let first = make_snapshot("test:one-model-set");
        let second = make_snapshot("test:one-model-set");
        let third = make_snapshot("test:next-model-set");
        let first_overlay = first.semantic_model_overlay().unwrap().clone();
        assert_eq!(
            first.active_models().active_model_set_hash(),
            second.active_models().active_model_set_hash()
        );

        let (_, reads) = capture_query_reads(&analyzer, || {
            let _outer = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    None,
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::NoModels,
                ),
            );
            let _pin = AnalyzerQueryScope::pin_selected_model_snapshot(&analyzer).unwrap();
        });
        assert!(
            reads.keys().is_empty(),
            "capture and an early exit read no models"
        );

        caches.semantic_models().published.lock().unwrap().snapshot = Some(first.clone());
        caches.semantic_models().complete_activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(first.clone()),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        );
        let (selected, reads) = capture_query_reads(&analyzer, || {
            let _pin = AnalyzerQueryScope::pin_selected_model_snapshot(&analyzer).unwrap();
            caches.semantic_models().published.lock().unwrap().snapshot = Some(second.clone());
            caches.semantic_models().complete_activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(second.clone()),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            );
            analyzer.semantic_model_overlay_read().published().unwrap()
        });
        assert!(Arc::ptr_eq(&selected, &first_overlay));
        assert_eq!(
            reads.keys(),
            vec![ReadKey::Models(StableDigest::sha256(
                first.active_models().active_model_set_hash()
            ))]
        );

        caches.semantic_models().published.lock().unwrap().snapshot = Some(first.clone());
        caches.semantic_models().complete_activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(first.clone()),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        );
        let _outer = AnalyzerQueryScope::with_semantic_model_activation_read(
            &analyzer,
            caches.semantic_models().capture_activation_read(),
        );
        let _matching = AnalyzerQueryScope::pin_selected_model_snapshot(&analyzer).unwrap();
        assert!(Arc::ptr_eq(
            &analyzer.semantic_model_overlay_read().published().unwrap(),
            &first_overlay
        ));
        drop(_matching);
        caches.semantic_models().published.lock().unwrap().snapshot = Some(second.clone());
        caches.semantic_models().complete_activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(second.clone()),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        );
        assert!(
            AnalyzerQueryScope::pin_selected_model_snapshot(&analyzer)
                .unwrap()
                .is_none()
        );
        assert!(
            AnalyzerQueryScope::with_compatible_semantic_model_input(
                &analyzer,
                crate::analyzer::semantic_model::SemanticModelInput::Activation(
                    caches.semantic_models().capture_activation_read()
                ),
            )
            .is_err()
        );
        drop(_outer);

        let _outer_none = AnalyzerQueryScope::with_semantic_model_activation_read(
            &analyzer,
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                None,
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::NoModels,
            ),
        );
        assert!(
            AnalyzerQueryScope::pin_selected_model_snapshot(&analyzer)
                .unwrap()
                .is_none()
        );
        assert!(
            AnalyzerQueryScope::with_compatible_semantic_model_input(
                &analyzer,
                crate::analyzer::semantic_model::SemanticModelInput::Activation(
                    caches.semantic_models().capture_activation_read()
                ),
            )
            .is_err()
        );
        drop(_outer_none);

        let _outer_snapshot = AnalyzerQueryScope::with_semantic_model_activation_read(
            &analyzer,
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                None,
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::NoModels,
            ),
        );
        assert!(
            AnalyzerQueryScope::pin_selected_model_snapshot(&analyzer)
                .unwrap()
                .is_none()
        );
        let (selected, reads) =
            capture_query_reads(&analyzer, || analyzer.active_semantic_model_snapshot());
        assert!(selected.is_none());
        assert_eq!(
            reads.keys(),
            vec![ReadKey::Models(
                crate::analyzer::i_analyzer::current_model_set_digest(None)
            )]
        );
        drop(_outer_snapshot);

        caches.semantic_models().published.lock().unwrap().snapshot = Some(third.clone());
        caches.semantic_models().complete_activation(
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(third.clone()),
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            ),
        );
        let (selected, reads) = capture_query_reads(&analyzer, || {
            let _pin = AnalyzerQueryScope::pin_selected_model_snapshot(&analyzer).unwrap();
            analyzer.semantic_model_overlay_read().published().unwrap()
        });
        assert!(Arc::ptr_eq(
            &selected,
            third.semantic_model_overlay().unwrap()
        ));
        assert_eq!(
            reads.keys(),
            vec![ReadKey::Models(StableDigest::sha256(
                third.active_models().active_model_set_hash()
            ))],
            "a later operation reads the newly published set"
        );
    }

    #[test]
    fn native_inventory_store_cell_returns_the_bound_capability_on_hits() {
        let analyzer = MultiAnalyzer::default();
        let cache = SemanticModelRuntimeCache::default();
        let store: Arc<crate::analyzer::store::AnalyzerStore> = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
        );
        cache.bind_inventory_store(&store);
        for _ in 0..2 {
            let (selected, reads) =
                capture_query_reads(&analyzer, || cache.native_inventory_store());
            assert!(Arc::ptr_eq(&selected.unwrap(), &store));
            assert!(
                reads.keys().is_empty(),
                "a store capability has no derived answer"
            );
        }
    }
}

#[cfg(test)]
mod graph_identity_memo_tests {
    use super::active_model_set_identity_tests::procedure_selection;
    use super::*;
    use crate::analyzer::MultiAnalyzer;
    use crate::analyzer::semantic_model::{
        CargoPackageId, CargoResolveEdge, CargoResolveView, CargoSelectedPackage, CatalogOptions,
        RustCargoArtifactTuple, RustExternalReexport, RustExternalReexportTarget,
        RustSelectedCargoGraph,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    fn evidence() -> SemanticModelActivationEvidence {
        let mut evidence =
            procedure_selection("test.graph-memo", false, EvidenceRank::VersionedCoordinate)
                .active
                .matched_evidence
                .clone();
        evidence.language = "rust".into();
        evidence
    }

    fn request(evidence: Vec<SemanticModelActivationEvidence>) -> SemanticModelActivationRequest {
        SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: Version::new(0, 15, 1),
            approximate_standard_libraries: Vec::new(),
            evidence,
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        }
    }

    #[test]
    fn selected_jvm_loss_receipt_requirement_is_bound_to_active_identity() {
        use super::super::catalog::generated_sharing_tests::{
            generated_fixture_for_language, input_slots,
        };
        use crate::analyzer::semantic_model::producer::{ProductionLoss, ProductionLossReport};

        let _language =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Java]);
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let (pack, key) = generated_fixture_for_language(
            "2.1.0", "2.1.0", "1.0.0", "complete", None, "java", "maven", 48,
        );
        assert!(pack.manifest.schema_version >= 48);
        assert!(pack.manifest.extraction.is_some());
        catalog
            .install_generated_accounted_typed(
                &key,
                &pack,
                &input_slots(),
                &ProductionLossReport {
                    exhaustive: true,
                    losses: vec![ProductionLoss::Unscoped],
                },
                0,
                0,
                None,
            )
            .unwrap();
        let request = request(vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".into(),
            ecosystem: "maven".into(),
            package: Some(super::super::catalog::CatalogCoordinate {
                name: "cache:fixture".into(),
                version: None,
            }),
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            verified_raw_artifacts: input_slots(),
            production_input_digest: Some(key.input_digest().into()),
        }]);
        let active =
            match resolve_active_semantic_models(&catalog, &request, &CancellationToken::default())
            {
                SemanticModelResolutionOutcome::Ready(active) => active,
                other => panic!("expected selected activation: {other:?}"),
            };
        let shards = active.shards();
        assert_eq!(shards.len(), 1);
        let shard = &shards[0];
        assert_eq!(shard.manifest.content_sha256, pack.manifest.content_sha256);
        let digest = &shard.manifest.semantic_sha256;
        assert!(active.packs_requiring_loss_receipt.contains(digest));
        assert!(!active.packs_naming_every_loss.contains(digest));
        assert!(active.extraction_gaps().is_empty());

        // Reconstruct the selected hash inputs from the real activation. Change
        // only the required set, leaving the unscoped receipt and every other
        // input fixed. This detects loss of the requirement's own hash marker.
        let selections = vec![CandidateSelection {
            active: ActiveSemanticModelShard {
                metadata: Arc::clone(&shard.metadata),
                decoded: shard.decoded.clone(),
            },
            semantic_sha256: shard.descriptor.semantic_sha256.clone(),
            payload_kind: shard.descriptor.payload_kind,
            evidence_rank: shard.evidence_rank,
            matched_requirements: Vec::new(),
            source_rank: shard.source_rank,
            extraction_deferred_to: None,
        }];
        let hash = |required: &crate::hash::HashSet<String>| {
            hash_active_models_in_host_context(
                &selections,
                &active.extraction_gaps(),
                &active.packs_naming_every_loss,
                required,
                None,
                super::super::LIBRARY_NONE_APPROVAL_IDENTITY,
            )
        };
        assert_eq!(
            hash(&active.packs_requiring_loss_receipt),
            active.active_model_set_hash()
        );
        assert_ne!(
            hash(&active.packs_requiring_loss_receipt),
            hash(&Default::default())
        );
    }

    #[test]
    #[hardwon(
        "#14415: an observed generated object failure left a cached Ready activation reusable"
    )]
    fn observed_generated_failure_invalidates_cached_ready_activation() {
        use super::super::catalog::generated_sharing_tests::{generated_fixture, input_slots};
        for damage in ["missing", "oversized"] {
            let _language = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
                Language::Java,
            ]);
            let analyzer = MultiAnalyzer::default();
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let (pack, key) = generated_fixture("2.1.0");
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            let request = request(vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "java".into(),
                ecosystem: "maven".into(),
                package: Some(super::super::catalog::CatalogCoordinate {
                    name: "cache:fixture".into(),
                    version: None,
                }),
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                verified_raw_artifacts: input_slots(),
                production_input_digest: Some(key.input_digest().into()),
            }]);
            let cancellation = CancellationToken::default();
            let resolves = AtomicUsize::new(0);
            let acquire = || {
                let _producer = analyzer
                    .snapshot_caches()
                    .unwrap()
                    .semantic_models()
                    .begin_activation();
                catalog
                    .with_activation_publication(|receipt| {
                        acquire_with_resolution(
                            receipt,
                            &analyzer,
                            &catalog,
                            None,
                            &request,
                            None,
                            None,
                            RuntimeArtifactPublication::default(),
                            &[],
                            &cancellation,
                            None,
                            || {
                                resolves.fetch_add(1, AtomicOrdering::SeqCst);
                                resolve_active_semantic_models(&catalog, &request, &cancellation)
                            },
                        )
                    })
                    .unwrap()
                    .unwrap()
            };
            assert!(matches!(
                acquire(),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
            assert!(matches!(
                acquire(),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
            assert_eq!(
                resolves.load(AtomicOrdering::SeqCst),
                1,
                "repeat uses cached Ready"
            );
            let query = evidence_query(&request.evidence[0], request.bifrost_version.clone());
            let candidate = catalog.candidates(&query).unwrap().remove(0);
            let path = catalog
                .root()
                .join(super::super::catalog::storage::relative_object_path(
                    &pack.shards[0].descriptor.stored_sha256,
                ));
            let before = catalog.cache_identity().unwrap();
            if damage == "missing" {
                std::fs::remove_file(&path).unwrap();
            } else {
                let mut bytes = pack.shards[0].bytes.clone();
                bytes.push(0);
                std::fs::write(&path, bytes).unwrap();
            }
            assert!(matches!(
                catalog.load_decoded_for_test(&candidate),
                Err(CatalogMiss::RetryableLoad { .. })
            ));
            let pending = catalog.cache_identity().unwrap();
            assert_eq!(pending.sqlite_data_version, before.sqlite_data_version);
            assert!(pending.mutation_generation > before.mutation_generation);
            assert!(
                !matches!(acquire(), SemanticModelRuntimeOutcome::Ready { .. }),
                "observed failure invalidates warm Ready"
            );
            assert_eq!(
                resolves.load(AtomicOrdering::SeqCst),
                2,
                "old warm key must miss"
            );
            assert!(!matches!(
                resolve_active_semantic_models(&catalog, &request, &cancellation),
                SemanticModelResolutionOutcome::Ready(_)
            ));
            let required = catalog.cache_identity().unwrap();
            assert!(required.mutation_generation > pending.mutation_generation);
            assert!(catalog.load_decoded_for_test(&candidate).is_err());
            assert!(catalog.generated_production(&key).unwrap().is_none());
            assert_eq!(
                catalog.cache_identity().unwrap(),
                required,
                "unchanged recovery state does not churn identity"
            );
            catalog
                .install_generated(&key, &pack, &input_slots())
                .unwrap();
            let repaired = catalog.cache_identity().unwrap();
            assert!(repaired.mutation_generation > required.mutation_generation);
            assert!(matches!(
                acquire(),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
            assert_eq!(resolves.load(AtomicOrdering::SeqCst), 3);
            assert!(matches!(
                acquire(),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
            assert_eq!(
                resolves.load(AtomicOrdering::SeqCst),
                3,
                "healthy reuse remains warm"
            );

            // A successful full check can clear Pending without a SQL write or
            // installation; that availability change also invalidates identity.
            std::fs::remove_file(&path).unwrap();
            assert!(catalog.load_decoded_for_test(&candidate).is_err());
            let pending = catalog.cache_identity().unwrap();
            std::fs::write(&path, &pack.shards[0].bytes).unwrap();
            assert!(catalog.generated_production(&key).unwrap().is_some());
            let cleared = catalog.cache_identity().unwrap();
            assert_eq!(cleared.sqlite_data_version, pending.sqlite_data_version);
            assert!(cleared.mutation_generation > pending.mutation_generation);
            assert!(matches!(
                acquire(),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
            assert_eq!(resolves.load(AtomicOrdering::SeqCst), 4);
        }
    }

    #[test]
    #[hardwon(
        "#12435: a later unrelated update must not revive a publication invalidated by a model edit"
    )]
    fn semantic_model_overlay_pending_does_not_revive_after_later_edit() {
        use crate::analyzer::packs_document::{
            WorkspaceActivationSources, WorkspaceActivationUpdateSource,
        };
        use crate::analyzer::{AnalyzerConfig, DependencyPackWorkspaceContext, ProjectFile};
        use std::collections::BTreeSet;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("unrelated.txt"), "before").unwrap();
        let _language =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Java]);
        std::fs::write(root.join("Main.java"), "class Main {}\n").unwrap();
        let config = AnalyzerConfig::default();
        let packs_config = crate::analyzer::packs_document::parse_workspace_packs_config(
            r#"{"schema_version":1,"ecosystems":[]}"#,
        )
        .unwrap();
        let workspace = crate::analyzer::packs_document::tests::workspace_at(&root, config.clone());
        let catalog =
            Arc::new(SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap());
        let cancellation = CancellationToken::default();
        let mut request = request(vec![evidence()]);
        request.bifrost_version = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        let outcome = workspace.activate_dependency_packs(
            &config,
            &[],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &request,
                limits: Default::default(),
                cancellation: &cancellation,
            },
        );
        assert!(outcome.complete(), "{outcome:?}");
        // Explicit selection may publish an empty declaration surface.
        assert!(matches!(
            workspace.analyzer().semantic_model_overlay_read(),
            SemanticModelOverlayRead::Published(_)
        ));
        let original = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .unwrap();
        let source = WorkspaceActivationUpdateSource::new(
            catalog,
            Vec::new(),
            Some(&packs_config),
            workspace.retention_budget(),
        )
        .unwrap();
        let context = || {
            source.context(
                &config,
                WorkspaceActivationSources {
                    catalog_root: &root,
                    workspace_model_root: None,
                    config: Some(&packs_config),
                    intrinsic_shipped_models: false,
                },
                &request.evidence,
                &cancellation,
            )
        };
        std::fs::write(root.join("unrelated.txt"), "after").unwrap();
        let unchanged = workspace.update_with_activation_context(
            &BTreeSet::from([ProjectFile::new(root.clone(), "unrelated.txt")]),
            context(),
        );
        assert!(Arc::ptr_eq(
            &original,
            &unchanged
                .analyzer()
                .active_semantic_model_snapshot()
                .unwrap()
        ));
        std::fs::create_dir_all(root.join(".bifrost/semantic-models")).unwrap();
        std::fs::write(root.join(".bifrost/semantic-models/model.json"), "changed").unwrap();
        let pending = unchanged.update_with_activation_context(
            &BTreeSet::from([ProjectFile::new(
                root.clone(),
                ".bifrost/semantic-models/model.json",
            )]),
            context(),
        );
        assert!(matches!(
            pending.analyzer().semantic_model_overlay_read(),
            SemanticModelOverlayRead::Pending(_)
        ));
        std::fs::write(root.join("unrelated.txt"), "later").unwrap();
        let still_pending = pending.update_with_activation_context(
            &BTreeSet::from([ProjectFile::new(root.clone(), "unrelated.txt")]),
            context(),
        );
        assert!(matches!(
            still_pending.analyzer().semantic_model_overlay_read(),
            SemanticModelOverlayRead::Pending(_)
        ));
    }

    #[test]
    #[hardwon(
        "#14377: an already cancelled first activation published shared failure instead of leaving the owner untouched"
    )]
    fn semantic_model_overlay_precancelled_first_activation_leaves_owner_untouched() {
        let analyzer = MultiAnalyzer::default();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let owner = analyzer.snapshot_caches().unwrap().semantic_models();
        let before = owner.capture_activation_read();
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let outcome = acquire_active_semantic_models(
            &analyzer,
            &catalog,
            None,
            &request(vec![evidence()]),
            &cancellation,
        );
        assert!(matches!(outcome, SemanticModelRuntimeOutcome::Cancelled(_)));
        assert!(before.same_activation(&owner.capture_activation_read()));
        assert_eq!(owner.activation_selections_for_test(), 0);
    }

    #[test]
    #[hardwon(
        "#22943: a failed JVM row read during the overlay build was reported as a cancellation and its reason was dropped"
    )]
    fn overlay_build_reports_a_failed_read_with_its_reason_and_only_cancellation_as_cancelled() {
        let mut active = ResolvedActiveSemanticModels::default();
        let limits = SemanticModelRuntimeLimits {
            max_explanations: 1,
            ..SemanticModelRuntimeLimits::default()
        };
        // The explanation list is already full, and still keeps the failure.
        let mut full = SemanticModelActivationReport::default();
        push_request_explanation(&mut full, limits, "earlier entry".to_owned());
        active.set_report_for_test(full);

        let SemanticModelRuntimeOutcome::Unavailable(report) =
            overlay_build_outcome(&active, FamilyOpen::jvm("JVM catalog stale").into(), limits)
        else {
            panic!("a failed read is not a cancellation");
        };
        assert_eq!(
            crate::analyzer::semantic_model::failed_reasons(&report),
            ["semantic-model overlay build stopped on an incomplete read: JVM catalog stale"]
        );
        assert_eq!(report.suppressed_explanations, 1);
        assert!(matches!(
            overlay_build_outcome(&active, FamilyOpen::jvm_cancelled().into(), limits),
            SemanticModelRuntimeOutcome::Cancelled(_)
        ));
    }

    #[test]
    #[hardwon("#12435: selected models with no publication silently read as absent")]
    fn semantic_model_overlay_pending_records_carried_contexts_and_frozen_absence() {
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        let analyzer = MultiAnalyzer::default();
        assert!(matches!(
            analyzer.semantic_model_overlay_read(),
            SemanticModelOverlayRead::NotSelected
        ));
        let caches = analyzer.snapshot_caches().unwrap();
        let frozen_empty = AnalyzerQueryScope::with_semantic_model_activation_read(
            &analyzer,
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                None,
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::NoModels,
            ),
        );

        let _producer = caches.semantic_models().begin_activation();
        caches
            .semantic_models()
            .published
            .lock()
            .unwrap()
            .activation_request = Some(request(vec![evidence()]).into());
        caches
            .semantic_models()
            .published
            .lock()
            .unwrap()
            .models_selected = true;
        assert!(matches!(
            analyzer.semantic_model_overlay_read(),
            SemanticModelOverlayRead::NotSelected
        ));
        drop(frozen_empty);
        let outer = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let inner = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let _frozen = AnalyzerQueryScope::with_semantic_model_activation_read(
            &analyzer,
            crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                None,
                crate::analyzer::semantic_model::SemanticModelOverlayStatus::Pending {
                    stage: crate::analyzer::semantic_model::SemanticModelWarmStage::SelectedNotPublished,
                    pending_acquisitions: Vec::new(),
                    shipped_pack_acquisition: None,
                },
            ),
        );
        caches
            .semantic_models()
            .published
            .lock()
            .unwrap()
            .activation_request = None;

        assert!(analyzer.semantic_model_overlay_read().published().is_none());
        assert_eq!(
            inner.read_completion(),
            Err(QueryReadIncomplete::SemanticModelsPending)
        );
        assert_eq!(
            outer.read_completion(),
            Err(QueryReadIncomplete::SemanticModelsPending)
        );
        assert_eq!(
            QueryReadIncomplete::SemanticModelsPending.label(),
            "semantic_models_pending"
        );
        assert!(
            QueryReadIncomplete::SemanticModelsPending
                .stable_replay_reason()
                .is_none()
        );
    }

    #[test]
    #[hardwon(
        "#17513: retained publication converted a catalog conflict into a terminal failed read"
    )]
    fn retained_publication_catalog_conflict_preserves_committed_read() {
        use crate::analyzer::{AnalyzerConfig, DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
            std::collections::BTreeMap::from([(
                Language::Java,
                crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
            )]),
        )));
        let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
        let config = AnalyzerConfig::default();
        let request = request(Vec::new());
        let cancellation = CancellationToken::default();
        let context = || DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context())
                .complete()
        );
        let warm = workspace.activate_dependency_packs(&config, &[], context());
        assert!(
            matches!(
                warm.runtime,
                Some(SemanticModelRuntimeOutcome::Ready {
                    lifecycle: SemanticModelRuntimeLifecycle::Cached,
                    ..
                })
            ),
            "the unchanged activation must reach retained reuse"
        );
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        assert!(
            cache
                .published
                .lock()
                .unwrap()
                .completed_dependency_activation
                .is_some()
        );
        let previous = cache.capture_activation_read();
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&called);
        let path = catalog.root().join("catalog.db");
        *cache.acquisition_observer.lock().unwrap() = Some((
            "catalog read",
            Arc::new(move || {
                let writer = rusqlite::Connection::open(&path).unwrap();
                assert!(
                    writer
                        .execute(
                            "UPDATE catalog_sources SET source_id = source_id || '-foreign'",
                            []
                        )
                        .unwrap()
                        > 0
                );
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
            }),
        ));
        let outcome = workspace.activate_dependency_packs(&config, &[], context());
        assert!(
            called.load(std::sync::atomic::Ordering::SeqCst),
            "the catalog fence must run"
        );
        assert!(
            !outcome.complete(),
            "the one-shot entry must refuse the changed catalog"
        );
        assert!(
            previous.same_activation(&cache.capture_activation_read()),
            "the refusal must preserve the committed read"
        );
    }

    #[test]
    #[hardwon(
        "#17513: retained activation republication discarded a result after foreign bookkeeping"
    )]
    fn retained_republication_tolerates_bookkeeping_but_refuses_content_changes() {
        use crate::analyzer::{AnalyzerConfig, DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
            std::collections::BTreeMap::from([(
                Language::Java,
                crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
            )]),
        )));
        let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
        let config = AnalyzerConfig::default();
        let request = request(Vec::new());
        let cancellation = CancellationToken::default();
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context)
                .complete()
        );
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let (key, retained) = {
            let published = cache.published.lock().unwrap();
            let (key, _, retained) = published
                .completed_dependency_activation
                .as_ref()
                .expect("completed activation retained");
            (key.key.clone(), Arc::clone(retained))
        };
        let writer = rusqlite::Connection::open(catalog.root().join("catalog.db")).unwrap();
        catalog.with_activation_publication(|receipt| {
            let mut finished = false;
            let mut miss = ActivationMissGuard::default();
            let result = republish_retained(receipt, &retained, &key, &catalog, "test", &mut miss, |outcome, _miss| {
                finished = true;
                assert!(writer.execute("UPDATE catalog_packs SET last_used_at = COALESCE(last_used_at, 0) + 1", []).unwrap() > 0);
                Some(Ok(outcome))
            });
            assert!(finished, "retained publication must run");
            assert!(matches!(result, Some(Ok(_))));
        }).unwrap();
        catalog
            .with_activation_publication(|receipt| {
                let mut finished = false;
                let mut miss = ActivationMissGuard::default();
                let result = republish_retained(
                    receipt,
                    &retained,
                    &key,
                    &catalog,
                    "test",
                    &mut miss,
                    |outcome, _miss| {
                        finished = true;
                        // Model a completed retained publication followed by a
                        // foreign commit before the fallback's next fence.
                        receipt.mark_retained_republished();
                        assert!(
                        writer
                            .execute(
                                "UPDATE catalog_sources SET source_id = source_id || '-foreign'",
                                []
                            )
                            .unwrap()
                            > 0
                    );
                        assert!(matches!(
                            catalog.with_verified_receipt_identity_at_fence(
                                super::super::catalog::CatalogReadFence::Observe,
                                |_| ()
                            ),
                            Err(super::super::CatalogError::CatalogChangeAfterPublication)
                        ));
                        Some(Ok(outcome))
                    },
                );
                assert!(finished, "retained publication must run");
                assert!(matches!(
                    result,
                    Some(Err(
                        crate::analyzer::workspace::DependencyActivationRefusal {
                            error: super::super::CatalogError::CatalogChangeAfterPublication,
                            ..
                        }
                    ))
                ));
            })
            .unwrap();
    }

    #[test]
    #[hardwon(
        "#16852: receipt verification of unsettled models must not make the serving query incomplete"
    )]
    fn unsettled_model_verification_does_not_mark_serving_query_incomplete() {
        use crate::analyzer::AnalyzerQueryScope;
        use crate::analyzer::i_analyzer::{ReadAttribution, current_model_set_read_digest};
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelOverlayStatus, SemanticModelWarmStage,
        };

        for status in [
            SemanticModelOverlayStatus::Pending {
                stage: SemanticModelWarmStage::SelectedNotPublished,
                pending_acquisitions: Vec::new(),
                shipped_pack_acquisition: None,
            },
            SemanticModelOverlayStatus::Unavailable {
                reason: "unavailable fixture".into(),
                budget: None,
            },
        ] {
            let analyzer = MultiAnalyzer::default();
            let serving = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let _models = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(None, status),
            );
            {
                let _verification = ReadAttribution::for_receipt_verification().install();
                assert!(current_model_set_read_digest(&analyzer).is_none());
            }
            assert_eq!(serving.read_completion(), Ok(()));
            assert!(analyzer.semantic_model_overlay().is_none());
            assert!(serving.read_completion().is_err());
        }
    }

    #[test]
    #[hardwon(
        "#12825: a local catalog writer between key capture and retention could certify stale Full models"
    )]
    fn local_catalog_write_refuses_retention_and_recomputes_full_activation() {
        use super::super::catalog::{DurablePackSource, DurablePackSourceKind};
        use crate::analyzer::{AnalyzerConfig, DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
            std::collections::BTreeMap::from([(
                Language::Java,
                crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
            )]),
        )));
        let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
        let config = AnalyzerConfig::default();
        let request = request(Vec::new());
        let cancellation = CancellationToken::default();
        let context = || DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        let first = workspace.activate_dependency_packs(&config, &[], context());
        assert!(first.complete());
        let original = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .unwrap();
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let inputs = ActivationInputs::from(request.clone());
        let key =
            DependencyActivationKey::current_operation(&config, &[], &context(), &inputs, cache)
                .unwrap();
        assert!(
            catalog
                .with_activation_publication(|receipt| cache.reuse_dependency_activation(
                    catalog.root(),
                    receipt,
                    Some(&key),
                    &cancellation,
                    workspace.analyzer(),
                    &catalog,
                    &[crate::analyzer::DependencyPackEcosystem::Jvm],
                    |_| panic!(
                        "matching normalized keys cannot authorize different discovery work"
                    ),
                ))
                .unwrap()
                .is_none()
        );
        let before = catalog.cache_identity().unwrap();
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    assert!(
                        catalog
                            .remove_source(&DurablePackSource {
                                kind: DurablePackSourceKind::Installed,
                                source_id: "callable-values-fixture-second".to_owned(),
                            })
                            .unwrap()
                    );
                })
                .join()
                .unwrap();
        });
        let after = catalog.cache_identity().unwrap();
        assert_eq!(before.sqlite_data_version, after.sqlite_data_version);
        assert!(before.mutation_generation < after.mutation_generation);
        assert!(
            catalog
                .with_activation_publication(|receipt| cache.reuse_dependency_activation(
                    catalog.root(),
                    receipt,
                    Some(&key),
                    &cancellation,
                    workspace.analyzer(),
                    &catalog,
                    &[],
                    |_| panic!("a stale key must not reach republication"),
                ))
                .unwrap()
                .is_none()
        );
        cache
            .published
            .lock()
            .unwrap()
            .completed_dependency_activation = None;
        catalog
            .with_activation_publication(|receipt| {
                cache.retain_dependency_activation(
                    receipt,
                    None,
                    Some(key),
                    &first,
                    &catalog,
                    Some(&before),
                )
            })
            .unwrap();
        assert!(
            cache
                .published
                .lock()
                .unwrap()
                .completed_dependency_activation
                .is_none()
        );
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context())
                .complete()
        );
        let recomputed = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .unwrap();
        assert!(!Arc::ptr_eq(&original, &recomputed));
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context())
                .complete()
        );
        assert!(Arc::ptr_eq(
            &recomputed,
            &workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .unwrap()
        ));
        let warm = workspace.activate_dependency_packs(&config, &[], context());
        assert!(matches!(
            warm.runtime,
            Some(SemanticModelRuntimeOutcome::Ready {
                lifecycle: SemanticModelRuntimeLifecycle::Cached,
                ..
            })
        ));
    }

    #[test]
    #[hardwon(
        "#12825: a local catalog writer between key capture and retention could certify stale Full models"
    )]
    fn own_publication_then_local_writer_refuses_retention_and_recomputes_full_activation() {
        use super::super::catalog::{DurablePackSource, DurablePackSourceKind};
        use crate::analyzer::{AnalyzerConfig, DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
            std::collections::BTreeMap::from([(
                Language::Java,
                crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
            )]),
        )));
        let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
        let config = AnalyzerConfig::default();
        let request = request(Vec::new());
        let cancellation = CancellationToken::default();
        let context = || DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        let first = workspace.activate_dependency_packs(&config, &[], context());
        assert!(first.complete());
        let original = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .unwrap();
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let inputs = ActivationInputs::from(request.clone());
        catalog
            .with_activation_publication(|receipt| {
                assert!(
                    catalog
                        .remove_source(&DurablePackSource {
                            kind: DurablePackSourceKind::Installed,
                            source_id: "callable-values-fixture".to_owned(),
                        })
                        .unwrap()
                );
                let (_, expected) = catalog.activation_publication_identity().unwrap();
                assert_eq!(expected, Some(catalog.cache_identity().unwrap()));
                let key = DependencyActivationKey::current_operation(
                    &config,
                    &[],
                    &context(),
                    &inputs,
                    cache,
                )
                .unwrap();
                let before = catalog.cache_identity().unwrap();
                cache
                    .published
                    .lock()
                    .unwrap()
                    .completed_dependency_activation = None;
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            assert!(
                                catalog
                                    .remove_source(&DurablePackSource {
                                        kind: DurablePackSourceKind::Installed,
                                        source_id: "callable-values-fixture-second".to_owned(),
                                    })
                                    .unwrap()
                            );
                        })
                        .join()
                        .unwrap();
                });
                let after = catalog.cache_identity().unwrap();
                assert_eq!(before.sqlite_data_version, after.sqlite_data_version);
                assert!(before.mutation_generation < after.mutation_generation);
                cache.retain_dependency_activation(
                    receipt,
                    None,
                    Some(key),
                    &first,
                    &catalog,
                    Some(&before),
                );
                assert!(
                    cache
                        .published
                        .lock()
                        .unwrap()
                        .completed_dependency_activation
                        .is_none()
                );
            })
            .unwrap();
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context())
                .complete()
        );
        let recomputed = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .unwrap();
        assert!(!Arc::ptr_eq(&original, &recomputed));
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context())
                .complete()
        );
        assert!(Arc::ptr_eq(
            &recomputed,
            &workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .unwrap()
        ));
    }

    #[test]
    #[hardwon("#11890: retained complete activation results bypassed the memory budget")]
    fn dependency_activation_outcome_obeys_budget_and_releases_its_charge() {
        use crate::analyzer::{
            AnalyzerConfig, DependencyPackActivationOutcome, DependencyPackWorkspaceContext,
        };
        let analyzer = MultiAnalyzer::default();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let request = request(Vec::new());
        let cancellation = CancellationToken::default();
        let outcome = DependencyPackActivationOutcome {
            ecosystems: Vec::new(),
            runtime: Some(acquire_active_semantic_models(
                &analyzer,
                &catalog,
                None,
                &request,
                &cancellation,
            )),
            diagnostic_refresh_required: true,
        };
        assert!(outcome.complete());
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: super::super::DependencyPackLimits::default(),
            cancellation: &cancellation,
        };
        let inputs = ActivationInputs::from(request.clone());
        for capacity in [0, 1024 * 1024] {
            let refusals = retained_activation_refusals();
            let budget = RetentionBudget::for_test_capacity(capacity);
            let cache = SemanticModelRuntimeCache::new(&budget);
            // The current typed activation is required owner state. Only the
            // optional completed-outcome memo is subject to cache admission.
            let owner_bytes = budget.occupied_bytes();
            let key = || {
                DependencyActivationKey::current_operation(
                    &AnalyzerConfig::default(),
                    &[],
                    &context,
                    &inputs,
                    &cache,
                )
            };
            catalog
                .with_activation_publication(|receipt| {
                    cache.retain_dependency_activation(
                        receipt,
                        key(),
                        key(),
                        &outcome,
                        &catalog,
                        catalog.cache_identity().ok().as_ref(),
                    )
                })
                .unwrap();
            // Retention prepares the memo inside staged Data. Only the
            // producer's Data+Read commit may make it publication authority.
            let (retained, full) = {
                let published = cache.published.lock().unwrap();
                let entry = published
                    .staged
                    .as_ref()
                    .and_then(|data| data.completed_dependency_activation.as_ref());
                (
                    entry.is_some(),
                    entry.is_some_and(|(_, same_generation, _)| same_generation.is_some()),
                )
            };
            assert_eq!(retained, capacity > 0);
            assert_eq!(full, capacity > 0);
            assert_eq!(budget.occupied_bytes() > owner_bytes, capacity > 0);
            // A refusal by the full budget is counted, never silent (#14705).
            assert_eq!(
                retained_activation_refusals() - refusals,
                u64::from(capacity == 0)
            );
            cache.clear_dependency_activation();
            assert_eq!(budget.occupied_bytes(), owner_bytes);
        }
    }

    fn graph(core: &str) -> RustSelectedCargoGraph {
        RustSelectedCargoGraph::from_cargo_resolve(CargoResolveView::from_rows(
            vec![CargoSelectedPackage {
                evidence: evidence(),
                package_id: CargoPackageId("facade".into()),
                artifact: RustCargoArtifactTuple {
                    version: "1.0.0".into(),
                    resolved_features: Vec::new(),
                    artifact_features: Vec::new(),
                    target: "test-target".into(),
                    toolchain: "test-toolchain".into(),
                    format_version: 61,
                    sha256: "11".repeat(32),
                    exact: true,
                },
            }],
            vec![CargoResolveEdge {
                source: CargoPackageId("facade".into()),
                dependency_name: "sqlx".into(),
                target: CargoPackageId(core.into()),
            }],
        ))
        .unwrap()
    }

    fn reexport_selection() -> CandidateSelection {
        let mut selected =
            procedure_selection("test.graph-memo", false, EvidenceRank::VersionedCoordinate);
        let metadata = Arc::make_mut(&mut selected.active.metadata);
        let manifest = Arc::make_mut(&mut metadata.manifest);
        manifest.schema_version = 29;
        manifest.language = "rust".into();
        manifest
            .rust_external_reexports
            .push(RustExternalReexport::ExplicitUse {
                facade_path: "sqlx::query".into(),
                use_item_id: 1,
                target: RustExternalReexportTarget {
                    namespace: None,
                    external_crate_id: 1,
                    external_crate_name: "sqlx_core".into(),
                    item_id: 2,
                    path: vec!["sqlx_core".into(), "query".into()],
                },
            });
        metadata.matched_evidence.language = "rust".into();
        selected
    }

    /// A resolution that selects one reexport-bearing Rust shard, so the
    /// active-set identity reads `graph`, and counts how often it runs.
    fn acquire(
        analyzer: &MultiAnalyzer,
        catalog: &SemanticPackCatalog,
        request: &SemanticModelActivationRequest,
        graph: &RustSelectedCargoGraph,
        resolves: &AtomicUsize,
    ) -> String {
        let _producer = analyzer
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .begin_activation();
        let outcome = catalog
            .with_activation_publication(|receipt| {
                acquire_with_resolution(
                    receipt,
                    analyzer,
                    catalog,
                    None,
                    request,
                    Some(graph),
                    None,
                    RuntimeArtifactPublication::default(),
                    &[],
                    &CancellationToken::default(),
                    None,
                    || {
                        resolves.fetch_add(1, AtomicOrdering::SeqCst);
                        let selection = reexport_selection();
                        let hash = active_model_set_hash_with_cargo_graph(
                            std::slice::from_ref(&selection),
                            &[],
                            &crate::hash::HashSet::default(),
                            Some(graph),
                        );
                        SemanticModelResolutionOutcome::Ready(resolved_active_models_fixture(
                            hash,
                            vec![Arc::new(selection.active)],
                        ))
                    },
                )
            })
            .unwrap()
            .unwrap();
        let SemanticModelRuntimeOutcome::Ready { active, .. } = outcome else {
            panic!("activation must be ready: {outcome:?}");
        };
        active.active_model_set_hash().to_owned()
    }

    #[test]
    #[hardwon(
        "#10258: a Cargo activation resolved before every snapshot-cache lookup, even on a hit"
    )]
    fn repeat_cargo_activation_does_not_resolve_and_input_changes_do() {
        let analyzer = MultiAnalyzer::default();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let resolves = AtomicUsize::new(0);
        let first = graph("sqlx-core@1");
        let second = graph("sqlx-core@2");
        let request = request(vec![evidence()]);

        let first_hash = acquire(&analyzer, &catalog, &request, &first, &resolves);
        assert_eq!(resolves.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(
            acquire(&analyzer, &catalog, &request, &first, &resolves),
            first_hash
        );
        assert_eq!(
            resolves.load(AtomicOrdering::SeqCst),
            1,
            "identical inputs must not resolve again"
        );

        // A different graph is a different identity and must resolve.
        let second_hash = acquire(&analyzer, &catalog, &request, &second, &resolves);
        assert_eq!(resolves.load(AtomicOrdering::SeqCst), 2);
        assert_ne!(second_hash, first_hash);
        assert_eq!(
            acquire(&analyzer, &catalog, &request, &first, &resolves),
            first_hash,
            "the first graph's identity is still remembered"
        );
        assert_eq!(resolves.load(AtomicOrdering::SeqCst), 2);

        // Different evidence is a different request.
        let mut other = evidence();
        other.target = Some("other-target".into());
        let other_request = request_with_extra(&request, other);
        acquire(&analyzer, &catalog, &other_request, &first, &resolves);
        assert_eq!(resolves.load(AtomicOrdering::SeqCst), 3);
    }

    fn request_with_extra(
        base: &SemanticModelActivationRequest,
        extra: SemanticModelActivationEvidence,
    ) -> SemanticModelActivationRequest {
        let mut evidence = base.evidence.clone();
        evidence.push(extra);
        request(evidence)
    }

    #[test]
    fn unfinished_resolution_is_not_remembered() {
        let analyzer = MultiAnalyzer::default();
        let _producer = analyzer
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .begin_activation();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let resolves = AtomicUsize::new(0);
        let graph = graph("sqlx-core@1");
        let request = request(vec![evidence()]);
        for expected in 1..=2 {
            let outcome = catalog
                .with_activation_publication(|receipt| {
                    acquire_with_resolution(
                        receipt,
                        &analyzer,
                        &catalog,
                        None,
                        &request,
                        Some(&graph),
                        None,
                        RuntimeArtifactPublication::default(),
                        &[],
                        &CancellationToken::default(),
                        None,
                        || {
                            resolves.fetch_add(1, AtomicOrdering::SeqCst);
                            SemanticModelResolutionOutcome::Cancelled(
                                SemanticModelActivationReport::default(),
                            )
                        },
                    )
                })
                .unwrap()
                .unwrap();
            assert!(matches!(outcome, SemanticModelRuntimeOutcome::Cancelled(_)));
            assert_eq!(resolves.load(AtomicOrdering::SeqCst), expected);
        }
    }

    #[test]
    #[hardwon(
        "#9559: preparation failure records and carried copies exceeded activation memory limits"
    )]
    fn preparation_failures_respect_activation_memory_limit() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::{
            DependencyPreparationFailureCause, RecordedPreparationFailure, ResolvedDependency,
        };
        let analyzer = MultiAnalyzer::default();
        let _producer = analyzer
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .begin_activation();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let mut request = request(vec![]);
        request.limits.max_retained_bytes = 1024;
        let failure = RecordedPreparationFailure {
            dependency: ResolvedDependency::undeclared_scope(
                "dependency".repeat(1024),
                evidence(),
                vec![],
                vec![],
            ),
            cause: DependencyPreparationFailureCause::ProducerFailed,
            inputs: brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::PreparationFailureInputs::Bound(vec![]),
        };
        let failure_for_attempt = failure.clone();
        let outcome = catalog
            .with_activation_publication(|receipt| {
                acquire_with_resolution(
                    receipt,
                    &analyzer,
                    &catalog,
                    None,
                    &request,
                    None,
                    None,
                    RuntimeArtifactPublication::default(),
                    &[failure],
                    &CancellationToken::default(),
                    None,
                    || {
                        SemanticModelResolutionOutcome::Ready(resolved_active_models_fixture(
                            "same-active-set",
                            vec![],
                        ))
                    },
                )
            })
            .unwrap()
            .unwrap();
        let SemanticModelRuntimeOutcome::Unavailable(report) = outcome else {
            panic!("preparation failures must exceed the retained budget: {outcome:?}");
        };
        let mut attempted = resolved_active_models_fixture("same-active-set", vec![]);
        attempted.set_preparation_failures(vec![failure_for_attempt]);
        assert_eq!(
            report.retained_bytes,
            attempted.retained_bytes(),
            "the refusal reports the exact attempted total: {report:#?}"
        );
    }

    #[test]
    #[hardwon(
        "#15478: an incomplete activation's report omitted the retained bytes it added after construction"
    )]
    fn incomplete_report_states_the_activation_retained_total() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::{
            DependencyPreparationFailureCause, RecordedPreparationFailure, ResolvedDependency,
        };
        let analyzer = MultiAnalyzer::default();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let request = request(vec![]);
        let failure = RecordedPreparationFailure {
            dependency: ResolvedDependency::undeclared_scope(
                "dependency".into(),
                evidence(),
                vec![],
                vec![],
            ),
            cause: DependencyPreparationFailureCause::ProducerFailed,
            inputs: brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::PreparationFailureInputs::Bound(vec![]),
        };
        let fixture = resolved_active_models_fixture("same-active-set", vec![]);
        let base = fixture.retained_bytes();
        let _producer = analyzer
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .begin_activation();
        let outcome = catalog
            .with_activation_publication(|receipt| {
                acquire_with_resolution(
                    receipt,
                    &analyzer,
                    &catalog,
                    None,
                    &request,
                    None,
                    None,
                    RuntimeArtifactPublication::default(),
                    std::slice::from_ref(&failure),
                    &CancellationToken::default(),
                    None,
                    || SemanticModelResolutionOutcome::Incomplete {
                        usable: Some(fixture.clone()),
                        report: fixture.activation_report().clone(),
                    },
                )
            })
            .unwrap()
            .unwrap();
        let SemanticModelRuntimeOutcome::Incomplete {
            usable: Some(active),
            report,
        } = outcome
        else {
            panic!("expected a usable incomplete activation: {outcome:?}");
        };
        assert!(active.retained_bytes() > base);
        assert_eq!(report.retained_bytes, active.retained_bytes());
        assert_eq!(
            active.activation_report().retained_bytes,
            active.retained_bytes()
        );
    }

    #[test]
    #[hardwon("#9559: repaired preparation must miss the activation cache and clear old failures")]
    fn repaired_preparation_misses_activation_cache() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::{
            DependencyPreparationFailureCause, RecordedPreparationFailure, ResolvedDependency,
        };
        let analyzer = MultiAnalyzer::default();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let request = request(vec![]);
        let failure = RecordedPreparationFailure {
            dependency: ResolvedDependency::undeclared_scope(
                "dependency".into(),
                evidence(),
                vec![],
                vec![],
            ),
            cause: DependencyPreparationFailureCause::ProducerFailed,
            inputs: brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::PreparationFailureInputs::Bound(vec![]),
        };
        let resolves = AtomicUsize::new(0);
        for (failures, expected_resolves) in [(vec![failure], 1), (vec![], 2), (vec![], 2)] {
            let _producer = analyzer
                .snapshot_caches()
                .unwrap()
                .semantic_models()
                .begin_activation();
            let outcome = catalog
                .with_activation_publication(|receipt| {
                    acquire_with_resolution(
                        receipt,
                        &analyzer,
                        &catalog,
                        None,
                        &request,
                        None,
                        None,
                        RuntimeArtifactPublication::default(),
                        &failures,
                        &CancellationToken::default(),
                        None,
                        || {
                            resolves.fetch_add(1, AtomicOrdering::SeqCst);
                            SemanticModelResolutionOutcome::Ready(resolved_active_models_fixture(
                                "same-active-set",
                                vec![],
                            ))
                        },
                    )
                })
                .unwrap()
                .unwrap();
            let SemanticModelRuntimeOutcome::Ready { active, .. } = outcome else {
                panic!("activation must be ready: {outcome:?}");
            };
            assert_eq!(active.preparation_failures(), failures);
            assert_eq!(active.active_model_set_hash(), "same-active-set");
            assert_eq!(resolves.load(AtomicOrdering::SeqCst), expected_resolves);
        }
    }

    #[test]
    fn graph_digest_follows_the_graph_data_the_identity_reads() {
        let request = request(vec![evidence()]);
        let digest = |graph: &RustSelectedCargoGraph| cargo_graph_digest(graph, &request);
        assert_eq!(digest(&graph("sqlx-core@1")), digest(&graph("sqlx-core@1")));
        assert_ne!(digest(&graph("sqlx-core@1")), digest(&graph("sqlx-core@2")));
    }

    #[test]
    #[hardwon("#13182: a stored no_models status hid active models from an earlier publication")]
    fn unchanged_subset_keeps_complete_status_with_the_served_models() {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead, SemanticModelOverlayStatus,
        };
        use crate::analyzer::{AnalyzerConfig, DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: vec![],
            complete_symbol_index: false,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(BTreeMap::from([(
            Language::Java,
            crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
        )]))));
        let selection = procedure_selection(
            "test.stored-status",
            false,
            EvidenceRank::VersionedCoordinate,
        );
        let active = Arc::new(resolved_active_models_fixture(
            "test:stored-status",
            vec![Arc::new(selection.active)],
        ));
        let served = Arc::new(ActiveSemanticModelSnapshot::new(
            Arc::clone(&active),
            None,
            None,
            None,
            Arc::new(HashMap::default()),
            None,
        ));
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        {
            let _producer = cache.begin_activation();
            let mut staged = cache.published.lock().unwrap().data.clone();
            staged.snapshot = Some(Arc::clone(&served));
            cache.published.lock().unwrap().staged = Some(staged);
            let outcome = SemanticModelRuntimeOutcome::Ready {
                active,
                snapshot: Arc::clone(&served),
                lifecycle: SemanticModelRuntimeLifecycle::Built,
            };
            cache
                .complete_activation_result(SemanticModelActivationRead::reduce(
                    SemanticModelActivationInput::Runtime {
                        ecosystems: &[],
                        runtime: Some(&outcome),
                    },
                ))
                .unwrap();
        }
        let before = workspace.current_semantic_model_activation_read().unwrap();
        assert_eq!(before.status(), &SemanticModelOverlayStatus::Ready);
        assert!(!before.active_models().unwrap().shards().is_empty());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = request(vec![]);
        let cancellation = CancellationToken::default();
        let outcome = workspace.refresh_selected_dependency_packs(
            &AnalyzerConfig::default(),
            &[crate::analyzer::DependencyPackEcosystem::Jvm],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &request,
                limits: Default::default(),
                cancellation: &cancellation,
            },
        );
        assert!(outcome.runtime.is_none());
        let after = workspace.current_semantic_model_activation_read().unwrap();
        assert!(before.same_activation(&after));
        assert_eq!(after.status(), &SemanticModelOverlayStatus::Ready);
        assert!(Arc::ptr_eq(after.snapshot().unwrap(), &served));
        assert!(Arc::ptr_eq(
            &workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .unwrap(),
            &served
        ));
    }
}

#[cfg(test)]
mod assumed_toolchain_tests {
    use super::*;
    use crate::analyzer::semantic_model::*;
    use brokk_bifrost_test_macros::hardwon;
    use serde_json::json;
    use std::cell::{Cell, RefCell};

    pub(super) fn pack(
        id: &str,
        version: &str,
        activation: serde_json::Value,
    ) -> serde_json::Value {
        json!({
            "schema_version": 2, "pack_id": id, "version": version,
            "producer": {"name": "test-only", "version": "1.0.0"},
            "language": "rust", "ecosystem": "cargo", "compatibility": {"bifrost":"*", "toolchains":[{"name":"rust", "requirement":"=1.100.0-nightly"}]},
            "provenance": {"source": "test-only shared toolchain review regression"},
            "license": "NOASSERTION", "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{"id": "main", "activation": activation, "payload": {
                "kind": "declaration_facts", "types": [{
                    "id": format!("{id}.marker"), "name": format!("{id}.Marker"),
                    "type_kind": "struct", "visibility": "public",
                    "locator": {"kind":"artifact", "path":"fixture.json", "symbol":id}
                }], "members": [], "relations": []
            }}]
        })
    }

    #[test]
    #[hardwon("#14377: a real uncached nonempty activation keeps missing declarations unavailable")]
    fn uncached_nonempty_activation_returns_ready_without_an_overlay() {
        use crate::analyzer::IAnalyzer;
        use crate::analyzer::packs_document::tests::CatalogWorkspace;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("lib.rs"), "pub fn subject() {}\n").unwrap();
        let analyzer = CatalogWorkspace {
            project: Arc::new(
                crate::TestProject::from_root_with_inferred_languages(root.path()).unwrap(),
            ),
            language: Language::Rust,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        assert!(analyzer.snapshot_caches().is_none());
        let source = pack(
            "test.uncached",
            "1.0.0",
            json!([{"package":{"name":"app"}}]),
        );
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        catalog
            .register_session_pack(
                &compiled,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test-only uncached activation".into(),
                },
            )
            .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            approximate_standard_libraries: vec![],
            evidence: vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "rust".into(),
                ecosystem: "cargo".into(),
                package: Some(CatalogCoordinate {
                    name: "app".into(),
                    version: Some(Version::new(0, 1, 0)),
                }),
                toolchain: Some(CatalogCoordinate {
                    name: "rust".into(),
                    version: Some(Version::parse("1.100.0-nightly").unwrap()),
                }),
                module: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: vec![],
            }],
            controls: vec![],
            limits: Default::default(),
        };
        let (outcome, read) = acquire_active_semantic_models_with_read(
            &analyzer,
            &catalog,
            None,
            &request,
            &CancellationToken::default(),
        );
        let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = outcome else {
            panic!("nonempty acquisition must succeed")
        };
        assert!(!snapshot.active_models().shards().is_empty());
        assert!(snapshot.semantic_model_overlay().is_none());
        assert_eq!(read.status(), &SemanticModelOverlayStatus::Ready);
        assert!(matches!(
            read.overlay_read(),
            SemanticModelOverlayRead::Unavailable(_)
        ));
    }

    /// This inventory is deliberately test-only: a host pin, not a pack label,
    /// supplies its authority. No fixture is added to a product catalog.
    fn approval_for(
        pack: &artifact::CompiledSemanticModelPack,
    ) -> (tempfile::TempDir, Arc<HostActivationContext>) {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let inventory = FirstPartyReleaseInventoryDocument::new(vec![FirstPartyApprovedRelease {
            channel: FirstPartyReleaseChannel::PublicSemanticPacks,
            repository: FirstPartyReleaseChannel::PublicSemanticPacks
                .repository()
                .into(),
            tag: "test-only/14134".into(),
            archive_sha256: "a".repeat(64),
            manifests: vec![FirstPartyApprovedManifest {
                object_sha256: artifact::content_digest(&pack.manifest_bytes),
                content_sha256: pack.manifest.content_sha256.clone(),
                semantic_sha256: pack.manifest.semantic_sha256.clone(),
                shards: pack
                    .manifest
                    .shards
                    .iter()
                    .map(|shard| FirstPartyApprovedShard {
                        shard_id: shard.shard_id.clone(),
                        stored_sha256: shard.stored_sha256.clone(),
                        content_sha256: shard.content_sha256.clone(),
                        semantic_sha256: shard.semantic_sha256.clone(),
                    })
                    .collect(),
            }],
        }])
        .unwrap();
        let bytes = serde_json::to_vec(&inventory).unwrap();
        let path = root.join("inventory.json");
        std::fs::write(&path, &bytes).unwrap();
        let verified = VerifiedFirstPartyReleaseInventory::load_host_pinned_unbound(
            &path,
            &artifact::content_digest(&bytes),
        )
        .unwrap();
        let host = HostActivationContext::from_inventory(
            verified,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        (scratch, host)
    }

    #[test]
    fn first_party_approval_requires_exact_content_and_preserves_disable_and_applicability() {
        let mut source = pack(
            "test.first-party",
            "1.0.0",
            json!([{"toolchain":{"name":"rust","version":"=1.100.0-nightly"}}]),
        );
        source["safety"]["review_required"] = true.into();
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (_authority, approved) = approval_for(&compiled);
        assert!(approved.approves_validated_manifest(&compiled.manifest));
        let copy = compiled.clone();
        assert!(
            approved.approves_validated_manifest(&copy.manifest),
            "byte-identical copies have the same publication content"
        );
        source["shards"][0]["payload"]["types"][0]["name"] = "test.first-party.Changed".into();
        let changed = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        assert!(
            !approved.approves_validated_manifest(&changed.manifest),
            "a first-party-looking name or source cannot approve changed payload"
        );
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        catalog
            .register_session_pack(
                &compiled,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test-only-untrusted-label".into(),
                },
            )
            .unwrap();
        let control = |action| SemanticModelActivationControl {
            scope: SemanticModelControlScope::Workspace,
            action,
            selector: SemanticModelPackSelector {
                pack_id: "test.first-party".into(),
                version: None,
                manifest_digest: None,
            },
        };
        let mut request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "rust".into(),
                ecosystem: "cargo".into(),
                toolchain: Some(CatalogCoordinate {
                    name: "rust".into(),
                    version: Some(Version::parse("1.100.0-nightly").unwrap()),
                }),
                package: None,
                module: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            approximate_standard_libraries: Vec::new(),
            controls: Vec::new(),
            limits: Default::default(),
        };
        let resolve =
            |request: &SemanticModelActivationRequest| match resolve_active_semantic_models(
                &catalog,
                request,
                &CancellationToken::default(),
            ) {
                SemanticModelResolutionOutcome::Ready(active) => active,
                other => panic!("expected complete resolution: {other:?}"),
            };
        let dormant = resolve(&request);
        assert!(dormant.shards().is_empty());
        assert!(
            dormant
                .activation_report()
                .explanations
                .iter()
                .any(|row| row.status == SemanticModelActivationStatus::ReviewRequired)
        );
        request
            .controls
            .push(control(SemanticModelControlAction::Enable));
        let explicit = resolve(&request);
        assert_eq!(explicit.shards().len(), 1);
        request.host_activation = Arc::clone(&approved);
        request.controls.clear();
        let active = resolve(&request);
        assert_eq!(active.shards().len(), 1);
        assert_ne!(
            explicit.active_model_set_hash(),
            active.active_model_set_hash(),
            "same selected models still bind distinct host authority"
        );
        assert_eq!(
            active.activation_report().host_activation.as_deref(),
            approved.metadata().as_ref()
        );
        assert!(
            active
                .activation_report()
                .explanations
                .iter()
                .any(|row| row.reason.contains("verified host inventory approval"))
        );
        let default_limits = request.limits;
        request.limits.max_retained_bytes = explicit.retained_bytes();
        assert!(
            matches!(
                resolve_active_semantic_models(&catalog, &request, &CancellationToken::default()),
                SemanticModelResolutionOutcome::Unavailable(_)
            ),
            "the authority diagnostic's retained bytes must fit before Ready is returned"
        );
        request.limits = default_limits;
        request
            .controls
            .push(control(SemanticModelControlAction::Disable));
        let disabled = resolve(&request);
        assert!(
            disabled.shards().is_empty(),
            "host authority cannot override explicit disable"
        );
        assert_ne!(
            dormant.active_model_set_hash(),
            disabled.active_model_set_hash(),
            "even the empty active set binds A"
        );
        request.controls.clear();
        request.evidence[0].toolchain.as_mut().unwrap().version =
            Some(Version::parse("1.99.1").unwrap());
        assert!(
            resolve(&request).shards().is_empty(),
            "approval cannot bypass exact toolchain compatibility"
        );
        // Shared #13869(d) guard: a specifically requested but uncovered std
        // capability reports installed/review-required under an unpinned
        // toolchain; an unrequested optional pack remains dormant and silent.
        let mut optional = pack("test.optional", "1.0.0", json!([{}]));
        optional["compatibility"] = json!({"bifrost":"*"});
        optional["safety"]["review_required"] = true.into();
        let optional = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&optional).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        catalog
            .register_session_pack(
                &optional,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test-only optional".into(),
                },
            )
            .unwrap();
        request.host_activation = HostActivationContext::library_none();
        request.evidence[0].toolchain = None;
        request
            .approximate_standard_libraries
            .push(ApproximateSemanticModelExpectation {
                pinned_release: None,
                reasons: ApproximationReasons::only(ApproximationReason::ToolchainVersionUnknown),
                language: "rust".into(),
                ecosystem: "cargo".into(),
                selection: ApproximateStandardLibrarySelection::Pack("test.first-party".into()),
                toolchain: Some("rust".into()),
            });
        let uncovered = resolve(&request);
        assert!(uncovered.shards().is_empty());
        let report = uncovered.activation_report();
        assert!(
            report
                .explanations
                .iter()
                .any(|row| row.pack_id.as_deref() == Some("test.first-party")
                    && row.status == SemanticModelActivationStatus::ReviewRequired)
        );
        assert!(
            report
                .explanations
                .iter()
                .all(|row| row.pack_id.as_deref() != Some("test.optional"))
        );

        // #14237 + #13869: a verified first-party review-required stdlib pack
        // activates without an explicit enable control under an other-release
        // pin, binds approximately with StdlibReleaseDiffers naming both
        // releases, and leaves unrequested optional packs silent.
        request.host_activation = Arc::clone(&approved);
        request.approximate_standard_libraries = vec![ApproximateSemanticModelExpectation {
            pinned_release: Some("1.94.1".into()),
            reasons: ApproximationReasons::only(ApproximationReason::StdlibReleaseDiffers),
            language: "rust".into(),
            ecosystem: "cargo".into(),
            selection: ApproximateStandardLibrarySelection::Pack("test.first-party".into()),
            toolchain: Some("rust".into()),
        }];
        let approx_approved = resolve(&request);
        assert_eq!(approx_approved.shards().len(), 1);
        let shard = &approx_approved.shards()[0];
        assert_eq!(shard.manifest.pack_id, "test.first-party");
        assert!(shard.approximate());
        assert_eq!(
            shard.approximation,
            Some(ApproximationReasons::only(
                ApproximationReason::StdlibReleaseDiffers
            ))
        );
        let approx_report = approx_approved.activation_report();
        assert!(approx_report.explanations.iter().any(|row| {
            row.pack_id.as_deref() == Some("test.first-party")
                && row.status == SemanticModelActivationStatus::Active
                && row.reason.contains("1.94.1")
                && row.reason.contains("1.100.0-nightly")
        }));
        assert!(
            approx_report
                .explanations
                .iter()
                .all(|row| row.pack_id.as_deref() != Some("test.optional"))
        );
    }

    #[test]
    #[hardwon(
        "#12360: plain pins need strict target-free activation and only missing-target approximation"
    )]
    fn plain_pin_preserves_strict_activation_and_bounds_approximation() {
        for (bound, version, target, expected) in [
            (false, "1.100.0-nightly", None, Some(false)),
            (true, "1.100.0-nightly", None, Some(true)),
            (true, "1.99.0", None, None),
            (
                true,
                "1.100.0-nightly",
                Some("aarch64-unknown-linux-gnu"),
                None,
            ),
            (
                true,
                "1.100.0-nightly",
                Some("x86_64-unknown-linux-gnu"),
                Some(false),
            ),
        ] {
            let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
            let mut selector = json!({"toolchain":{"name":"rust", "version":"=1.100.0-nightly"}});
            if bound {
                selector["targets"] = json!(["x86_64-unknown-linux-gnu"]);
            }
            let source = pack("test.stdlib", "1.0.0", json!([selector]));
            let compiled = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            catalog
                .register_session_pack(
                    &compiled,
                    &SessionPackSource {
                        kind: SessionPackSourceKind::Embedded,
                        source_id: "test-only-stdlib".into(),
                    },
                )
                .unwrap();
            let mut request = SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "rust".into(),
                    ecosystem: "cargo".into(),
                    package: None,
                    module: None,
                    toolchain: Some(CatalogCoordinate {
                        name: "rust".into(),
                        version: Some(Version::parse(version).unwrap()),
                    }),
                    target: target.map(str::to_owned),
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                approximate_standard_libraries: vec![ApproximateSemanticModelExpectation {
                    pinned_release: None,
                reasons: brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReasons::only(brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReason::TargetUnknown),
                    language: "rust".into(),
                    ecosystem: "cargo".into(),
                    selection: ApproximateStandardLibrarySelection::Pack("test.stdlib".into()),
                    toolchain: Some("rust".into()),
                }],
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            };
            let outcome =
                resolve_active_semantic_models(&catalog, &request, &CancellationToken::new());
            let active = match &outcome {
                SemanticModelResolutionOutcome::Ready(active) => Some(active),
                SemanticModelResolutionOutcome::Incomplete { usable, .. } => usable.as_ref(),
                _ => None,
            };
            let selected =
                active.and_then(|active| active.shards().first().map(|shard| shard.approximate()));
            assert_eq!(
                selected, expected,
                "bound={bound}, version={version}, target={target:?}: {outcome:#?}"
            );
            if expected == Some(true) {
                // The typed reasons are exactly the expectation's: the
                // runtime carries discovery's decision and adds none.
                assert_eq!(
                    active.and_then(|active| active.shards().first().map(|shard| shard.approximation)),
                    Some(Some(
                        brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReasons::only(
                            brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReason::TargetUnknown,
                        )
                    )),
                    "bound={bound}, version={version}, target={target:?}"
                );
            }
            if !bound {
                request.approximate_standard_libraries.clear();
                let SemanticModelResolutionOutcome::Ready(baseline) =
                    resolve_active_semantic_models(&catalog, &request, &CancellationToken::new())
                else {
                    panic!("target-free baseline must be ready")
                };
                assert_eq!(
                    active.unwrap().active_model_set_hash(),
                    baseline.active_model_set_hash()
                );
            }
        }
    }

    fn artifact_model(id: &str, toolchain_keyed: bool) -> serde_json::Value {
        let mut artifact = pack(id, "9.8.7", json!([{"package":{"name":"widget"}}]));
        artifact["schema_version"] = 28.into();
        artifact["compatibility"] = json!({"toolchains":[]});
        artifact["provenance"]["rust_artifact_approximation"] =
            serde_json::to_value(RustArtifactApproximation {
                built_from_version: "1.0.1".into(),
                built_from_features: vec!["std".into()],
                built_from_cfgs: vec!["docsrs".into()],
                target: "x86_64-unknown-linux-gnu".into(),
                format_version: 61,
                toolchain: "nightly-2026-08-24".into(),
                docsrs_build: true,
                original_sha256: "11".repeat(32),
                produced_sha256: "11".repeat(32),
                activation_version_requirement: ">=1.0.0, <2.0.0".into(),
                mismatch_kinds: vec![RustArtifactMismatchKind::VersionNearby],
                selection_rule_id: "cargo-compatible-nearest".into(),
                selection_rule_version: 1,
            })
            .unwrap();
        if toolchain_keyed {
            artifact["compatibility"]["toolchains"] =
                json!([{"name":"rust","requirement":"=1.100.0-nightly"}]);
            artifact["shards"][0]["activation"][0]["toolchain"] =
                json!({"name":"rust","version":"=1.100.0-nightly"});
        }
        artifact
    }

    #[test]
    #[hardwon(
        "#11114: partial stdlib selection admitted a toolchain assumption; manifest constraints and exact alternatives were mishandled"
    )]
    fn shared_toolchain_requires_complete_selection_and_preserves_exact_alternatives() {
        for case in [
            "transient-load",
            "single-load",
            "manifest",
            "versionless",
            "independent-artifact",
            "independent-artifact-pinned",
            "dual-artifact",
            "no-stdlib",
            "no-companion",
            "exact-pinned-alternative",
        ] {
            let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
            let mut stdlib = pack(
                "test.stdlib",
                "9.8.7",
                json!([{"toolchain":{"name":"rust","version":"=1.100.0-nightly"}}]),
            );
            if matches!(case, "transient-load" | "single-load") {
                let mut other = stdlib["shards"][0].clone();
                other["id"] = "other".into();
                other["activation"][0]["toolchain"]["version"] = if case == "transient-load" {
                    "=1.99.0"
                } else {
                    "=1.100.0-nightly"
                }
                .into();
                other["payload"]["types"][0]["id"] = "other.marker".into();
                other["payload"]["types"][0]["name"] = "other.Marker".into();
                stdlib["shards"].as_array_mut().unwrap().push(other);
            }
            let mut companion = pack(
                "test.companion",
                "9.8.7",
                json!([{"toolchain":{"name":"rust","version":"=1.100.0-nightly"}}]),
            );
            if case == "manifest" {
                companion["compatibility"]["toolchains"] =
                    json!([{"name":"rust","requirement":"=1.100.0-nightly"}]);
                companion["shards"][0]["activation"] = json!([{}]);
            } else if case == "exact-pinned-alternative" {
                companion["shards"][0]["activation"] = json!([
                    {"package":{"name":"widget","version":"=1.0.0"}},
                    {"toolchain":{"name":"rust","version":"=1.99.0"}}
                ]);
            }
            let mut models = Vec::new();
            if case != "no-stdlib" {
                models.push(stdlib);
            }
            if case != "no-companion" {
                models.push(companion);
            }
            if case == "exact-pinned-alternative" {
                models.push(pack("test.companion", "8.0.0", json!([{}])));
            }
            if case.starts_with("independent-artifact") {
                for id in ["test.independent-artifact", "test.blocked-artifact"] {
                    let artifact = artifact_model(id, false);
                    models.push(artifact);
                }
            }
            if case == "dual-artifact" {
                models.push(artifact_model("test.dual-artifact", true));
            }
            for model in models {
                let compiled = compile_source(
                    SourceFormat::Json,
                    &serde_json::to_vec(&model).unwrap(),
                    &CompilerOptions::default(),
                )
                .unwrap();
                catalog
                    .register_session_pack(
                        &compiled,
                        &SessionPackSource {
                            kind: if matches!(
                                compiled.manifest.pack_id.as_str(),
                                "test.independent-artifact" | "test.dual-artifact"
                            ) {
                                SessionPackSourceKind::EphemeralWorkspace
                            } else {
                                SessionPackSourceKind::Embedded
                            },
                            source_id: format!(
                                "{}@{}",
                                compiled.manifest.pack_id, compiled.manifest.version
                            ),
                        },
                    )
                    .unwrap();
            }
            let request = SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
                approximate_standard_libraries: vec![ApproximateSemanticModelExpectation {
                    pinned_release: None,
                reasons: brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReasons::only(brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReason::TargetUnknown),
                    language: "rust".into(),
                    ecosystem: "cargo".into(),
                    selection: ApproximateStandardLibrarySelection::Pack("test.stdlib".into()),
                    toolchain: Some("rust".into()),
                }],
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "rust".into(),
                    ecosystem: "cargo".into(),
                    package: Some(CatalogCoordinate {
                        name: "widget".into(),
                        version: Some(Version::new(1, 0, 0)),
                    }),
                    module: None,
                    toolchain: matches!(
                        case,
                        "exact-pinned-alternative"
                            | "versionless"
                            | "independent-artifact"
                            | "independent-artifact-pinned"
                            | "dual-artifact"
                    )
                    .then(|| CatalogCoordinate {
                        name: "rust".into(),
                        version: matches!(
                            case,
                            "exact-pinned-alternative" | "independent-artifact-pinned"
                        )
                        .then(|| Version::parse("1.100.0-nightly").unwrap()),
                    }),
                    target: (case.starts_with("independent-artifact") || case == "dual-artifact")
                        .then(|| "x86_64-unknown-linux-gnu".into()),
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: ["test.stdlib", "test.companion"]
                    .into_iter()
                    .map(|pack_id| SemanticModelActivationControl {
                        scope: SemanticModelControlScope::Workspace,
                        action: SemanticModelControlAction::Enable,
                        selector: SemanticModelPackSelector {
                            pack_id: pack_id.into(),
                            version: None,
                            manifest_digest: None,
                        },
                    })
                    .collect(),
                limits: SemanticModelRuntimeLimits::default(),
            };
            let missing_loads = Cell::new(0);
            let load_counts = RefCell::new(BTreeMap::new());
            let sql_start = catalog.sql_statement_count();
            let result = resolve_active_semantic_models_with_loader(
                &catalog,
                &request,
                None,
                &CancellationToken::default(),
                |candidate| {
                    let key = (
                        candidate.manifest_digest().to_owned(),
                        candidate.shard_id().to_owned(),
                        candidate.source_kind(),
                        candidate.source_id().to_owned(),
                    );
                    let mut counts = load_counts.borrow_mut();
                    let count = counts.entry(key).or_insert(0usize);
                    *count += 1;
                    assert_eq!(
                        *count, 1,
                        "each candidate is hydrated once, including stdlib and missing/unused companions"
                    );
                    drop(counts);
                    if candidate.shard_id() == "other" {
                        missing_loads.set(missing_loads.get() + 1);
                        if case == "transient-load" && missing_loads.get() == 1 {
                            return Err(CatalogMiss::NotFound);
                        }
                    }
                    catalog.load_decoded_for_test(candidate)
                },
            );
            let active = match &result {
                SemanticModelResolutionOutcome::Ready(active) => active,
                SemanticModelResolutionOutcome::Incomplete {
                    usable: Some(active),
                    ..
                } => active,
                _ => panic!("{case}: {result:#?}"),
            };
            assert_eq!(
                active
                    .activation_report()
                    .phase_measurements
                    .catalog_sql_statements,
                catalog.sql_statement_count().saturating_sub(sql_start),
                "all catalog work must be reported, including choosing the stdlib assumption"
            );
            let shards = active.shards();
            let companion = shards
                .iter()
                .find(|shard| shard.manifest.pack_id == "test.companion");
            assert_eq!(
                active.activation_report().loaded_shards,
                load_counts.borrow().values().sum::<usize>()
                    - usize::from(case == "transient-load"),
                "the report accounts for every successful hydration"
            );
            if let Some(companion) = companion {
                assert_eq!(
                    companion.assumed_rust_toolchain,
                    case != "exact-pinned-alternative" && case != "independent-artifact-pinned"
                );
            }
            if case == "dual-artifact" {
                let dual = shards
                    .iter()
                    .find(|shard| shard.manifest.pack_id == "test.dual-artifact")
                    .unwrap();
                assert!(dual.assumed_rust_toolchain && dual.approximate());
                assert!(
                    dual.manifest
                        .provenance
                        .rust_artifact_approximation
                        .is_some()
                );
                assert_eq!(
                    dual.matched_evidence
                        .toolchain
                        .as_ref()
                        .unwrap()
                        .version
                        .as_ref()
                        .unwrap()
                        .to_string(),
                    "1.100.0-nightly"
                );
            }
            if case == "transient-load" {
                assert!(
                    matches!(result, SemanticModelResolutionOutcome::Incomplete { .. }),
                    "{result:#?}"
                );
                assert_eq!(
                    missing_loads.get(),
                    1,
                    "an incomplete preselection must not be retried using a partial assumption"
                );
                assert!(companion.is_none(), "{result:#?}");
            } else if case.starts_with("independent-artifact") {
                assert!(
                    matches!(result, SemanticModelResolutionOutcome::Incomplete { .. }),
                    "{result:#?}"
                );
                assert_eq!(
                    companion.is_some(),
                    case == "independent-artifact-pinned",
                    "only the shared assumption was withdrawn"
                );
                let independent = shards
                    .iter()
                    .find(|shard| shard.manifest.pack_id == "test.independent-artifact")
                    .unwrap_or_else(|| {
                        panic!("independent package match was removed: {result:#?}")
                    });
                assert!(independent.approximate());
                assert!(!independent.assumed_rust_toolchain);
                assert_eq!(
                    independent
                        .matched_evidence
                        .toolchain
                        .as_ref()
                        .unwrap()
                        .version
                        .is_some(),
                    case == "independent-artifact-pinned"
                );
                assert!(
                    active
                        .activation_report()
                        .explanations
                        .iter()
                        .filter(|explanation| explanation.pack_id.as_deref()
                            == Some("test.independent-artifact")
                            && explanation.status == SemanticModelActivationStatus::Active)
                        .all(|explanation| !explanation.reason.contains("assumed rust toolchain")),
                    "independent attribution must not claim a shared assumption"
                );
                assert!(
                    independent
                        .manifest
                        .provenance
                        .rust_artifact_approximation
                        .is_some()
                );
                assert!(
                    active
                        .activation_report()
                        .explanations
                        .iter()
                        .any(|explanation| {
                            explanation.pack_id.as_deref() == Some("test.blocked-artifact")
                                && explanation.status
                                    == SemanticModelActivationStatus::ApproximateDistributedBlocked
                        })
                );
            } else if matches!(case, "no-stdlib" | "no-companion") {
                assert!(companion.is_none(), "{case}: {result:#?}");
            } else {
                let companion = companion.unwrap_or_else(|| panic!("{case}: {result:#?}"));
                assert_eq!(companion.manifest.version, "9.8.7", "{case}");
                assert_eq!(
                    companion.approximate(),
                    case != "exact-pinned-alternative",
                    "{case}"
                );
            }
        }
    }
}

fn preparation_failures_digest(
    failures: &[brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::RecordedPreparationFailure],
) -> String {
    crate::analyzer::canonical_hash::lower_hex_string(
        &brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::preparation_failures_digest(
            failures,
        ),
    )
}

#[cfg(test)]
mod selection_reference_model;

#[cfg(test)]
mod activation_read_tests {
    use super::*;
    use crate::analyzer::semantic_model::{
        DependencyDiscoveryOutcome, SemanticModelActivationInput, SemanticModelActivationRead,
        SemanticModelOverlayStatus, SemanticModelWarmStage,
    };
    use crate::analyzer::{
        AnalyzerConfig, DependencyPackEcosystem, DependencyPackEcosystemOutcome,
    };

    #[test]
    fn deferred_python_runtime_token_rejects_superseded_same_snapshot() {
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        use brokk_bifrost_store_api::python_runtime::PythonRuntimeAcquisitionId;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let cache = SemanticModelRuntimeCache::new(&budget);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "python".into(),
            generation: GenerationId::from_persisted(0),
            revision: 1,
        };
        let publication = |id| PythonRuntimePublication {
            acquisition_id: PythonRuntimeAcquisitionId::from_raw(id),
            snapshot: snapshot.clone(),
            evidence_digest: [id as u8; 32],
        };
        cache.arm_deferred_python_runtime(publication(1));
        let old = cache.pending_python_runtime_token(&snapshot).unwrap();
        cache.published.lock().unwrap().bump_publication_seq();
        cache.arm_deferred_python_runtime(publication(2));
        let current = cache.pending_python_runtime_token(&snapshot).unwrap();
        assert_ne!(old, current);
        assert!(!cache.complete_deferred_python_runtime(&snapshot, old));
        assert!(!cache.retire_deferred_python_runtime(&snapshot, old));
        assert_eq!(cache.pending_python_runtime_token(&snapshot), Some(current));
        assert!(cache.retire_deferred_python_runtime(&snapshot, current));
        let retired = cache
            .pending_runtime_recovery()
            .flatten()
            .expect("failed publication is retained for recovery");
        assert_eq!(
            retired.acquisition_id,
            PythonRuntimeAcquisitionId::from_raw(2)
        );
    }

    #[test]
    fn deferred_python_runtime_survives_cancelled_activation_progress() {
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        use brokk_bifrost_store_api::python_runtime::PythonRuntimeAcquisitionId;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let cache = SemanticModelRuntimeCache::new(&budget);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("b".repeat(64)),
            lang: "python".into(),
            generation: GenerationId::from_persisted(0),
            revision: 1,
        };
        let publication = PythonRuntimePublication {
            acquisition_id: PythonRuntimeAcquisitionId::from_raw(7),
            snapshot: snapshot.clone(),
            evidence_digest: [7; 32],
        };
        cache.arm_deferred_python_runtime(publication);
        let token = cache.pending_python_runtime_token(&snapshot).unwrap();
        let (_guard, previous) = cache.begin_activation_with_previous(false);
        assert!(cache.publish_activation_progress(SemanticModelActivationRead::pending(None)));
        assert!(cache.restore_cancelled_activation(previous));
        assert_eq!(cache.pending_python_runtime_token(&snapshot), Some(token));
        assert!(cache.retire_deferred_python_runtime(&snapshot, token));
        assert_eq!(
            cache
                .pending_runtime_recovery()
                .flatten()
                .unwrap()
                .acquisition_id,
            PythonRuntimeAcquisitionId::from_raw(7)
        );
    }

    pub(super) fn guard_fixture_pack(
        id: &str,
    ) -> crate::analyzer::semantic_model::CompiledSemanticModelPack {
        let mut source = super::assumed_toolchain_tests::pack(id, "1.0.0", serde_json::json!([{}]));
        source["compatibility"]["toolchains"] = serde_json::json!([]);
        crate::test_support::compile_semantic_pack_fixture(serde_json::to_vec(&source).unwrap())
    }

    pub(super) fn guard_fixture_request() -> SemanticModelActivationRequest {
        let mut request = empty_selection_request();
        request.evidence.push(SemanticModelActivationEvidence {
            authored_block: None,
            language: "rust".into(),
            ecosystem: "cargo".into(),
            package: None,
            module: None,
            toolchain: None,
            target: Some("rust".into()),
            configuration: None,
            verified_raw_artifacts: vec![],
            production_input_digest: None,
        });
        request
    }

    pub(super) fn guard_fixture_catalog(id: &str) -> SemanticPackCatalog {
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        catalog
            .register_session_pack(
                &guard_fixture_pack(id),
                &super::super::SessionPackSource {
                    kind: super::super::SessionPackSourceKind::Embedded,
                    source_id: id.into(),
                },
            )
            .unwrap();
        catalog
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18625: prepared Python runtime publication committed after the host source image moved during preparation"
    )]
    fn python_commit_rechecks_host_source_witness() {
        use crate::analyzer::packs_document::{
            ActivationCurrentness, CurrentnessUnknown, CurrentnessWitness,
            with_workspace_activation_lock,
        };
        use crate::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;
        use crate::analyzer::store::{WorkspaceId, WorkspaceSnapshots};
        use crate::analyzer::workspace::{
            DependencyPackActivationOutcome, DependencyPackWorkspaceContext,
            PreparedDependencyRuntime, PythonRuntimeSelectionChange, WorkspaceAnalyzer,
        };
        use brokk_bifrost_store::analyzer::store::python_runtime::test_support::empty_python_snapshot;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct Probe {
            moved: AtomicBool,
            observations: AtomicUsize,
        }
        impl ActivationCurrentness for Probe {
            fn observe(&self) -> Result<Option<CurrentnessWitness>, CurrentnessUnknown> {
                self.observations.fetch_add(1, Ordering::SeqCst);
                Ok(Some(CurrentnessWitness(
                    if self.moved.load(Ordering::SeqCst) {
                        "b"
                    } else {
                        "a"
                    }
                    .into(),
                )))
            }
        }
        for moved in [true, false] {
            let workspace = WorkspaceAnalyzer::Multi(Box::default());
            let catalog = guard_fixture_catalog("test.python-witness");
            let probe = Arc::new(Probe {
                moved: AtomicBool::new(false),
                observations: AtomicUsize::new(0),
            });
            with_workspace_activation_lock(&workspace, probe.clone(), || {
                let request = guard_fixture_request();
                let cancellation = CancellationToken::default();
                let (ready, read) = acquire_active_semantic_models_with_read(
                    workspace.analyzer(),
                    &catalog,
                    None,
                    &request,
                    &cancellation,
                );
                assert!(matches!(ready, SemanticModelRuntimeOutcome::Ready { .. }));
                let cache = workspace
                    .analyzer()
                    .snapshot_caches()
                    .unwrap()
                    .semantic_models();
                let prior_cache = cache.snapshot();
                let store = Arc::new(
                    brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
                );
                let base = empty_python_snapshot(&store, &WorkspaceId("1".repeat(64)), "test");
                let snapshots = Arc::new(arc_swap::ArcSwap::from_pointee(
                    [("python".into(), base.clone())]
                        .into_iter()
                        .collect::<WorkspaceSnapshots>(),
                ));
                let before_snapshots = snapshots.load_full();
                let before_active = store.semantic_pack_active_set().unwrap();
                let prepared = PreparedDependencyRuntime {
                    store: store.clone(),
                    snapshots: snapshots.clone(),
                    incarnation: store
                        .capture_workspace_projection_incarnation(&base)
                        .unwrap(),
                    base_snapshot: base,
                    selection: PythonRuntimeSelectionChange::Select {
                        evidence_digest: [9; 32],
                        configuration: WorkspaceConfigurationInput::new(
                            ".bifrost/runtime-test".into(),
                            b"runtime".to_vec().into_boxed_slice(),
                        ),
                        environments: vec![],
                    },
                    reconcile: Box::new(|_| Ok(())),
                };
                let mut outcome = DependencyPackActivationOutcome {
                    ecosystems: vec![],
                    runtime: Some(ready),
                    diagnostic_refresh_required: true,
                };
                let context = DependencyPackWorkspaceContext {
                    catalog: &catalog,
                    persistence: None,
                    activation: &request,
                    limits: Default::default(),
                    cancellation: &cancellation,
                };
                let transaction = workspace.begin_semantic_model_activation();
                let prior_source = cache.selected_catalog_source();
                let prior_capability = cache.selected_catalog_capability();
                let prior_read = cache.current_activation_read().unwrap();
                let prior_data_charge = cache
                    .published
                    .lock()
                    .unwrap()
                    .data
                    ._metadata_charge
                    .clone()
                    .unwrap();
                let prior_settled = cache
                    .published
                    .lock()
                    .unwrap()
                    .data
                    .settled_read
                    .clone()
                    .unwrap();
                let staged_source = crate::analyzer::packs_document::SelectedCatalogSource::runtime(
                    &catalog,
                    &request,
                    None,
                    None,
                    workspace.retention_budget(),
                );
                cache.stage_catalog_source(staged_source.clone()).unwrap();
                let SemanticModelRuntimeOutcome::Ready { active, .. } =
                    outcome.runtime.as_ref().unwrap()
                else {
                    unreachable!()
                };
                cache
                    .publish_overlay(
                        workspace.analyzer(),
                        OverlayActivation {
                            request: &request,
                            rust_cargo_graph: None,
                        },
                        active,
                        None,
                        RuntimeArtifactPublication::default(),
                        &cancellation,
                    )
                    .unwrap();
                {
                    let published = cache.published.lock().unwrap();
                    assert!(!Arc::ptr_eq(
                        published
                            .staged
                            .as_ref()
                            .unwrap()
                            ._metadata_charge
                            .as_ref()
                            .unwrap(),
                        &prior_data_charge,
                    ));
                    assert!(Arc::ptr_eq(
                        published.staged_catalog_source.as_ref().unwrap(),
                        &staged_source
                    ));
                    assert!(!Arc::ptr_eq(prior_source.as_ref().unwrap(), &staged_source));
                }
                let (tx, rx) = std::sync::mpsc::channel();
                *cache.python_commit_admitted.lock().unwrap() = Some(tx);
                let count = probe.observations.load(Ordering::SeqCst);
                probe.moved.store(moved, Ordering::SeqCst);
                let committed = catalog
                    .with_activation_publication(|receipt| {
                        transaction.commit_dependency_python_runtime(
                            receipt,
                            &context,
                            prepared,
                            read,
                            workspace.analyzer().workspace_content_identity(),
                            &mut outcome,
                        )
                    })
                    .unwrap()
                    .unwrap();
                assert!(probe.observations.load(Ordering::SeqCst) > count);
                assert_eq!(committed, !moved);
                if moved {
                    let Some(SemanticModelRuntimeOutcome::Unavailable(report)) = &outcome.runtime
                    else {
                        panic!("expected stale unavailable: {:?}", outcome.runtime)
                    };
                    assert!(
                        format!("{report:?}").contains(
                            "analyzer generation changed during semantic-model activation"
                        )
                    );
                    assert!(!outcome.diagnostic_refresh_required);
                    assert!(rx.try_recv().is_err());
                    assert!(Arc::ptr_eq(&before_snapshots, &snapshots.load_full()));
                    assert_eq!(store.semantic_pack_active_set().unwrap(), before_active);
                    let same_arc = |a: Option<&Arc<_>>, b: Option<&Arc<_>>| match (a, b) {
                        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                        (None, None) => true,
                        _ => false,
                    };
                    assert!(same_arc(
                        prior_source.as_ref(),
                        cache.selected_catalog_source().as_ref()
                    ));
                    assert!(
                        match (&prior_capability, cache.selected_catalog_capability()) {
                            (Some(a), Some(b)) => Arc::ptr_eq(a, &b),
                            (None, None) => true,
                            _ => false,
                        }
                    );
                    assert!(prior_read.same_activation(&cache.current_activation_read().unwrap()));
                    let published = cache.published.lock().unwrap();
                    assert!(
                        prior_settled
                            .same_activation(published.data.settled_read.as_ref().unwrap())
                    );
                    assert!(Arc::ptr_eq(
                        published.data._metadata_charge.as_ref().unwrap(),
                        &prior_data_charge
                    ));
                    assert!(published.staged.is_none());
                    assert!(published.staged_catalog_source.is_none());
                    assert!(published.staged_catalog_capability.is_none());
                    drop(published);
                    assert!(match (prior_cache, cache.snapshot()) {
                        (Some(a), Some(b)) => Arc::ptr_eq(&a, &b),
                        (None, None) => true,
                        _ => false,
                    });
                } else {
                    assert!(rx.try_recv().is_ok());
                    assert!(!Arc::ptr_eq(&before_snapshots, &snapshots.load_full()));
                }
                Ok(())
            })
            .unwrap();
        }
    }

    /// Make the next `remaining` catalog publications see a foreign content
    /// write from a second connection, as another process sharing the catalog.
    fn arm_foreign_catalog_writes(
        workspace: &Arc<crate::analyzer::workspace::WorkspaceAnalyzer>,
        path: std::path::PathBuf,
        remaining: Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::Ordering;
        let weak = Arc::downgrade(workspace);
        before_catalog_publication_for_test(workspace.analyzer(), move || {
            let writer = rusqlite::Connection::open(&path).unwrap();
            assert!(
                writer
                    .execute(
                        "UPDATE catalog_sources SET source_id = source_id || '-foreign'",
                        []
                    )
                    .unwrap()
                    > 0
            );
            if remaining.fetch_sub(1, Ordering::Relaxed) > 1 {
                arm_foreign_catalog_writes(
                    &weak.upgrade().unwrap(),
                    path.clone(),
                    Arc::clone(&remaining),
                );
            }
        });
    }

    /// The bootstrap hook is a process-wide `OnceLock`; sibling fixture tests
    /// may already have installed the same fixture in this process.
    fn install_intrinsic_bootstrap_fixture() {
        use crate::analyzer::packs_document::{
            install_semantic_model_catalog_bootstrap, tests::bootstrap_intrinsic_fixtures,
        };
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17300: installed catalog contention left a settled owner without a read"
    )]
    fn installed_catalog_contention_retries_and_preserves_committed_reads() {
        use super::super::{
            SemanticModelOverlayStatus, catalog::publication_scopes_opened_for_test,
        };
        use crate::analyzer::packs_document::{
            WorkspaceActivationError, WorkspaceActivationSources, parse_workspace_packs_config,
            tests::workspace_at,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        install_intrinsic_bootstrap_fixture();
        let packs =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        for attempts in [&[1, 3][..], &[3][..]] {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("main.rs"), "pub struct Test;\n").unwrap();
            let config = AnalyzerConfig::default();
            let workspace = Arc::new(workspace_at(root.path(), config.clone()));
            workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models()
                .mark_activation_pending();
            let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
            let catalog = Arc::new(catalog);
            for &writes in attempts {
                let previous = workspace
                    .semantic_model_activation_observation()
                    .unwrap()
                    .read;
                let transaction = workspace.begin_semantic_model_activation();
                let prepared = transaction
                    .prepare_initial_catalog_source(
                        Arc::clone(&catalog),
                        &config,
                        WorkspaceActivationSources {
                            catalog_root: catalog.root(),
                            workspace_model_root: None,
                            config: Some(&packs),
                            intrinsic_shipped_models: true,
                        },
                        None,
                    )
                    .unwrap();
                let remaining = Arc::new(AtomicUsize::new(writes));
                arm_foreign_catalog_writes(
                    &workspace,
                    catalog.root().join("catalog.db"),
                    Arc::clone(&remaining),
                );
                let before = publication_scopes_opened_for_test();
                let result = prepared
                    .install()
                    .and_then(|installed| installed.complete());
                assert_eq!(remaining.load(Ordering::Relaxed), 0);
                assert_eq!(
                    publication_scopes_opened_for_test() - before,
                    if writes == 1 { 2 } else { 3 }
                );
                if writes == 1 {
                    result.unwrap();
                } else {
                    assert!(matches!(
                        result,
                        Err(WorkspaceActivationError::Catalog(
                            super::super::CatalogError::ConcurrentCatalogChange
                        ))
                    ));
                }
                drop(transaction);
                let observation = workspace.semantic_model_activation_observation().unwrap();
                assert!(!observation.producer_live);
                let read = observation.read.unwrap();
                if let Some(previous) = previous {
                    assert!(
                        previous.same_activation(&read),
                        "previous={:?} next={:?} writes={writes}",
                        previous.status(),
                        read.status()
                    );
                } else if writes == 1 {
                    assert_eq!(read.status(), &SemanticModelOverlayStatus::Ready);
                    assert!(workspace.selected_catalog_capability().is_some());
                } else {
                    assert!(matches!(
                        read.status(),
                        SemanticModelOverlayStatus::Unavailable { .. }
                    ));
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17300: the public installed-stage entry published Unavailable after one transient catalog write"
    )]
    fn public_installed_entry_retries_transient_catalog_contention() {
        use super::super::{
            SemanticModelOverlayStatus, catalog::publication_scopes_opened_for_test,
        };
        use crate::analyzer::DependencyPackEcosystem;
        use crate::analyzer::packs_document::{
            WorkspaceActivationSources,
            activate_selected_installed_workspace_semantic_sources_in_catalog,
            parse_workspace_packs_config, tests::workspace_at,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        install_intrinsic_bootstrap_fixture();
        let packs =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.rs"), "pub struct Test;\n").unwrap();
        let config = AnalyzerConfig::default();
        let workspace = Arc::new(workspace_at(root.path(), config.clone()));
        workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .mark_activation_pending();
        let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
        let remaining = Arc::new(AtomicUsize::new(1));
        arm_foreign_catalog_writes(
            &workspace,
            catalog.root().join("catalog.db"),
            Arc::clone(&remaining),
        );
        let transaction = workspace.begin_semantic_model_activation();
        let before = publication_scopes_opened_for_test();
        let installed = activate_selected_installed_workspace_semantic_sources_in_catalog(
            &transaction,
            &config,
            &catalog,
            WorkspaceActivationSources {
                catalog_root: catalog.root(),
                workspace_model_root: None,
                config: Some(&packs),
                intrinsic_shipped_models: true,
            },
            &[],
            &CancellationToken::default(),
            &DependencyPackEcosystem::ALL,
        )
        .unwrap();
        assert!(installed.is_some());
        assert_eq!(remaining.load(Ordering::Relaxed), 0);
        assert_eq!(publication_scopes_opened_for_test() - before, 2);
        drop(transaction);
        let observation = workspace.semantic_model_activation_observation().unwrap();
        assert!(!observation.producer_live);
        assert_eq!(
            observation.read.unwrap().status(),
            &SemanticModelOverlayStatus::Ready
        );
    }

    struct FixtureResolver(fn() -> Vec<super::super::dependency::ResolvedDependency>);

    impl crate::analyzer::semantic_model::DependencyResolver for FixtureResolver {
        fn adapter(&self) -> &'static dyn crate::analyzer::semantic_model::DependencyPackAdapter {
            &NeverProducingAdapter
        }

        fn dependency_inputs(&self) -> &'static [&'static str] {
            &[]
        }

        fn bounds(
            &self,
            _config: &AnalyzerConfig,
        ) -> crate::analyzer::semantic_model::DependencyResolverBounds {
            crate::analyzer::workspace::READS_FILES_ONLY
        }

        fn resolve(
            &self,
            _config: &AnalyzerConfig,
            _project: &dyn crate::analyzer::Project,
            _digests: &brokk_bifrost_core::content_digest::ContentDigestCache,
            _verifications: &brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications,
            _limits: &DependencyPackLimits,
            _cancellation: Option<&CancellationToken>,
        ) -> crate::analyzer::semantic_model::DependencyDiscoveryOutcome {
            crate::analyzer::semantic_model::DependencyDiscoveryOutcome::complete((self.0)())
        }
    }

    struct NeverProducingAdapter;

    impl crate::analyzer::semantic_model::DependencyPackAdapter for NeverProducingAdapter {
        fn adapter_name(&self) -> &str {
            "fixture-empty"
        }

        fn producer(&self) -> crate::analyzer::semantic_model::Producer {
            crate::analyzer::semantic_model::Producer {
                name: "fixture-empty".to_owned(),
                version: "1".to_owned(),
            }
        }

        fn produce(
            &self,
            _dependency: &crate::analyzer::semantic_model::dependency::ResolvedDependency,
            _artifacts: &[crate::analyzer::semantic_model::dependency::ExactDependencyArtifact],
            _limits: &crate::analyzer::semantic_model::ArtifactProducerLimits,
            _cancellation: Option<&CancellationToken>,
        ) -> crate::analyzer::semantic_model::dependency::DependencyPackProduction {
            unimplemented!("an empty discovery produces no dependency")
        }
    }

    /// The pinned-view fixture's Ruby support with a dependency resolver.
    struct ResolverSupport(&'static FixtureResolver);

    impl crate::analyzer::store::StoreLanguageSupport for ResolverSupport {}

    impl crate::analyzer::languages::LanguageSupport for ResolverSupport {
        fn build_analyzer(
            &self,
            project: Arc<dyn crate::analyzer::Project>,
            config: AnalyzerConfig,
            store_context: crate::analyzer::AnalyzerStoreContext,
            progress: Option<crate::analyzer::BuildProgress>,
        ) -> Result<
            crate::analyzer::multi_analyzer::AnalyzerDelegate,
            crate::analyzer::store::StoreError,
        > {
            FIXTURE.build_analyzer(project, config, store_context, progress)
        }

        fn forward_query_provider<'a>(
            &self,
            analyzer: &'a dyn crate::analyzer::IAnalyzer,
        ) -> Option<&'a dyn crate::analyzer::ForwardQueryProvider> {
            FIXTURE.forward_query_provider(analyzer)
        }

        fn declaration_ranges_limited(
            &self,
            analyzer: &dyn crate::analyzer::IAnalyzer,
            unit: &crate::analyzer::CodeUnit,
            limit: usize,
        ) -> Option<crate::analyzer::store::LimitedQueryRows<crate::analyzer::Range>> {
            FIXTURE.declaration_ranges_limited(analyzer, unit, limit)
        }

        fn knowledge(
            &self,
        ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge
        {
            FIXTURE.knowledge()
        }

        fn ecosystem(&self) -> crate::analyzer::usages::workspace_graph::UsageEcosystem {
            FIXTURE.ecosystem()
        }

        fn reference_usage_strategy(
            &self,
        ) -> &'static dyn crate::analyzer::usages::GraphUsageAnalyzer {
            FIXTURE.reference_usage_strategy()
        }

        fn reference_graph_backend(&self) -> crate::analyzer::languages::LanguageGraphBackend {
            FIXTURE.reference_graph_backend()
        }

        fn dependency_pack_resolver(
            &self,
        ) -> Option<&'static dyn crate::analyzer::semantic_model::DependencyResolver> {
            Some(self.0)
        }
    }

    static RESOLVER_SUPPORT: ResolverSupport = ResolverSupport(&FixtureResolver(Vec::new));
    use crate::analyzer::test_support::pinned_view_fixture::FIXTURE_SUPPORT as FIXTURE;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23343: transient catalog contention after staged discovery left completion unavailable"
    )]
    fn completion_retries_after_consuming_discovery_handoff() {
        use super::super::{
            SemanticModelOverlayStatus,
            catalog::publication_scopes_opened_for_test,
            dependency::{
                ASSUMED_DEPENDENCY_PROVENANCE_KEY, DependencyProvenance, ResolvedDependency,
            },
        };
        use crate::analyzer::packs_document::{
            WorkspaceActivationError, WorkspaceActivationSources, parse_workspace_packs_config,
            tests::workspace_at,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        // An assumed dependency with no installed pack waits for acquisition,
        // but full preparation may legitimately finish without it.
        static DISCOVERIES: AtomicUsize = AtomicUsize::new(0);
        static SUPPORT: ResolverSupport = ResolverSupport(&FixtureResolver(|| {
            let index = DISCOVERIES.fetch_add(1, Ordering::Relaxed);
            vec![ResolvedDependency {
                id: "ruby:fixture".into(),
                evidence: SemanticModelActivationEvidence {
                    language: "ruby".into(),
                    ecosystem: "rubygems".into(),
                    package: Some(super::super::CatalogCoordinate {
                        name: format!("fixture-{index}"),
                        version: None,
                    }),
                    module: None,
                    toolchain: None,
                    target: None,
                    authored_block: None,
                    configuration: None,
                    verified_raw_artifacts: vec![],
                    production_input_digest: None,
                },
                provenance: vec![DependencyProvenance {
                    key: ASSUMED_DEPENDENCY_PROVENANCE_KEY.into(),
                    value: "fixture".into(),
                }],
                artifacts: vec![],
                scope: crate::analyzer::semantic::topology::DependencyScope::Unknown,
                declared_by: None,
            }]
        }));
        let _rules = crate::analyzer::languages::neutral_fixture::language_rules_fixture(&SUPPORT);
        install_intrinsic_bootstrap_fixture();
        for writes in [1, 3] {
            let start = DISCOVERIES.load(Ordering::Relaxed);
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("app.rb"), "VALUE = 1\n").unwrap();
            // Select the intrinsic Rust fixture alongside the pending Ruby dependency.
            std::fs::write(root.path().join("main.rs"), "pub struct Test;\n").unwrap();
            let config = AnalyzerConfig::default();
            let workspace = workspace_at(root.path(), config.clone());
            let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
            let catalog = Arc::new(catalog);
            let packs =
                parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":["ruby"]}"#)
                    .unwrap();
            let initial = workspace.begin_semantic_model_activation();
            let installed = initial
                .prepare_initial_catalog_source(
                    Arc::clone(&catalog),
                    &config,
                    WorkspaceActivationSources {
                        catalog_root: catalog.root(),
                        workspace_model_root: None,
                        config: Some(&packs),
                        intrinsic_shipped_models: true,
                    },
                    None,
                )
                .unwrap()
                .install()
                .unwrap();
            let pending = installed.metadata().pending_acquisitions;
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].dependency_id, "ruby:fixture");

            assert_eq!(DISCOVERIES.load(Ordering::Relaxed) - start, 1);
            let candidate = Arc::new(workspace_at(root.path(), config));
            let cache = candidate
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models();
            cache.mark_activation_pending();
            let transaction = candidate.begin_semantic_model_activation();
            let remaining = Arc::new(AtomicUsize::new(writes));
            arm_foreign_catalog_writes(
                &candidate,
                catalog.root().join("catalog.db"),
                Arc::clone(&remaining),
            );
            let before = publication_scopes_opened_for_test();
            let result = installed.complete_on(&transaction);
            drop(transaction);
            assert_eq!(remaining.load(Ordering::Relaxed), 0);
            let observation = candidate.semantic_model_activation_observation().unwrap();
            assert!(!observation.producer_live);
            let read = observation.read.unwrap();
            let attempts = publication_scopes_opened_for_test() - before;
            // A receipt may fail verification even on the first attempt.
            // A retry must rediscover and only the winner may publish.
            let discoveries = DISCOVERIES.load(Ordering::Relaxed);
            assert!(discoveries - start >= attempts);
            if writes == 3 {
                assert_eq!(attempts, 3);
                assert!(matches!(
                    result,
                    Err(WorkspaceActivationError::Catalog(
                        super::super::CatalogError::ConcurrentCatalogChange
                    ))
                ));
                assert!(matches!(
                    read.status(),
                    SemanticModelOverlayStatus::Unavailable { .. }
                ));
                assert!(
                    cache
                        .dependency_discovery_evidence(Language::Ruby)
                        .is_none()
                );
                continue;
            }
            assert_eq!(
                read.status(),
                &SemanticModelOverlayStatus::Ready,
                "error={:?}, attempts={attempts}",
                result.as_ref().err()
            );
            let completed = result.unwrap();
            assert_eq!(attempts, 2);
            assert!(read.same_activation(&completed.metadata.activation_read));
            assert!(completed.metadata.pending_acquisitions.is_empty());
            assert!(candidate.selected_catalog_capability().is_some());
            let outcomes = completed.activation.unwrap().outcome.ecosystems;
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0].discovery.dependencies[0].id, "ruby:fixture");
            assert!(outcomes[0].preparation.as_ref().unwrap().complete);
            assert!(
                cache
                    .dependency_discovery_evidence(Language::Ruby)
                    .unwrap()
                    .declares_ruby_require_path(&format!("fixture-{}", discoveries - 1))
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17300: one-shot installed contention replaced discovered ecosystem outcomes with not-attempted"
    )]
    fn one_shot_installed_contention_keeps_discovered_ecosystem_outcomes() {
        use crate::analyzer::DependencyPackWorkspaceContext;
        use crate::analyzer::packs_document::tests::workspace_at;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("app.rb"), "VALUE = 1\n").unwrap();
        let workspace = Arc::new(workspace_at(root.path(), AnalyzerConfig::default()));
        let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
        let request = guard_fixture_request();
        let cancellation = CancellationToken::default();
        assert!(matches!(
            acquire_active_semantic_models(
                workspace.analyzer(),
                &catalog,
                None,
                &request,
                &cancellation
            ),
            SemanticModelRuntimeOutcome::Ready { .. }
        ));
        let before = workspace.current_semantic_model_activation_read().unwrap();
        let remaining = Arc::new(AtomicUsize::new(1));
        arm_foreign_catalog_writes(
            &workspace,
            catalog.root().join("catalog.db"),
            Arc::clone(&remaining),
        );
        // The unit-test language table links no dependency resolver, so
        // supply one for the fixture's Ruby slot on this thread. Its
        // discovery is complete and empty, unlike a not-attempted outcome.
        let _rules =
            crate::analyzer::languages::neutral_fixture::language_rules_fixture(&RESOLVER_SUPPORT);
        let installed = workspace.activate_installed_dependency_packs(
            &AnalyzerConfig::default(),
            &[DependencyPackEcosystem::Ruby],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &request,
                limits: DependencyPackLimits::default(),
                cancellation: &cancellation,
            },
        );
        assert_eq!(
            remaining.load(Ordering::Relaxed),
            0,
            "the foreign write ran"
        );
        assert_eq!(installed.outcome.ecosystems.len(), 1);
        assert!(
            installed.outcome.ecosystems[0].discovery.complete
                && installed.outcome.ecosystems[0].preparation.is_some(),
            "discovery and preparation ran, so their outcome is not synthesized as not attempted: {:?}",
            installed.outcome.ecosystems
        );
        assert!(
            matches!(
                &installed.outcome.runtime,
                Some(SemanticModelRuntimeOutcome::Unavailable(report))
                    if report.explanations.iter().any(|explanation| explanation
                        .reason
                        .contains("select catalog"))
            ),
            "{:?}",
            installed.outcome.runtime
        );
        assert!(installed.pending.is_empty());
        assert!(installed.discovery_handoff.is_none());
        assert!(
            before.same_activation(&workspace.current_semantic_model_activation_read().unwrap())
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17513: retry discarded the owned catalog capability and left a Ready selection unreplayable"
    )]
    fn retry_restages_owned_catalog_capability_for_direct_and_release_selection() {
        use super::super::catalog::publication_scopes_opened_for_test;
        use crate::analyzer::{
            packs_document::{
                WorkspaceActivationSources, WorkspaceActivationUpdateSource,
                activate_selected_workspace_semantic_sources_in_catalog_for_release,
            },
            workspace::{DependencyPackPublicationKind, WorkspaceAnalyzer},
        };
        for direct in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
                project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
                language: Language::Java,
                index: None,
                definitions: Vec::new(),
                complete_symbol_index: false,
            };
            let workspace = WorkspaceAnalyzer::Multi(Box::new(
                crate::analyzer::MultiAnalyzer::new(std::collections::BTreeMap::from([(
                    Language::Java,
                    crate::analyzer::multi_analyzer::AnalyzerDelegate::new(delegate),
                )])),
            ));
            let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
            let catalog = Arc::new(catalog);
            let request = guard_fixture_request();
            let config = AnalyzerConfig::default();
            let token = CancellationToken::default();
            let transaction = workspace.begin_semantic_model_activation();
            let sources = WorkspaceActivationSources {
                catalog_root: catalog.root(),
                workspace_model_root: None,
                config: None,
                intrinsic_shipped_models: false,
            };
            if !direct {
                transaction
                    .ensure_workspace_source(
                        &catalog,
                        &config,
                        sources,
                        &request.evidence,
                        &request.release_selection,
                        &DependencyPackEcosystem::ALL,
                        DependencyPackPublicationKind::Full,
                    )
                    .unwrap();
                transaction
                    .retain_catalog_capability(Arc::new(
                        WorkspaceActivationUpdateSource::new(
                            Arc::clone(&catalog),
                            vec![],
                            None,
                            workspace.retention_budget(),
                        )
                        .unwrap(),
                    ))
                    .unwrap();
            }
            let changed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let observed = Arc::clone(&changed);
            let path = catalog.root().join("catalog.db");
            before_catalog_publication_for_test(workspace.analyzer(), move || {
                let writer = rusqlite::Connection::open(&path).unwrap();
                assert!(
                    writer
                        .execute(
                            "UPDATE catalog_sources SET source_id = source_id || '-foreign'",
                            []
                        )
                        .unwrap()
                        > 0
                );
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            let before = publication_scopes_opened_for_test();
            if direct {
                assert!(matches!(
                    transaction
                        .selection_token()
                        .acquire_active_semantic_models(
                            Arc::clone(&catalog),
                            None,
                            &request,
                            &token
                        ),
                    SemanticModelRuntimeOutcome::Ready { .. }
                ));
            } else {
                let result = activate_selected_workspace_semantic_sources_in_catalog_for_release(
                    &transaction,
                    &config,
                    &catalog,
                    sources,
                    &request.evidence,
                    &request.release_selection,
                    &token,
                    &DependencyPackEcosystem::ALL,
                    None,
                )
                .unwrap()
                .expect("nonempty evidence activates");
                assert!(
                    matches!(
                        result.outcome.runtime,
                        Some(SemanticModelRuntimeOutcome::Ready { .. })
                    ),
                    "release outcome: {:?}",
                    result.outcome
                );
            }
            assert!(changed.load(std::sync::atomic::Ordering::SeqCst));
            assert!(
                publication_scopes_opened_for_test() >= before + 2,
                "a fresh receipt must be opened"
            );
            assert!(
                workspace.selected_catalog_capability().is_some(),
                "direct={direct}: Ready must retain its catalog capability"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17513: a pre-commit Python catalog conflict was converted to a terminal activation outcome"
    )]
    fn python_precommit_catalog_conflict_is_returned_for_retry() {
        use crate::analyzer::store::{WorkspaceId, WorkspaceSnapshots};
        use crate::analyzer::workspace::{
            DependencyPackWorkspaceContext, PreparedDependencyRuntime,
            PythonRuntimeSelectionChange, WorkspaceAnalyzer,
        };
        use brokk_bifrost_store::analyzer::store::python_runtime::test_support::empty_python_snapshot;
        let (catalog, _) = super::super::catalog::go_extraction_support_22::install_fixture();
        let writer = rusqlite::Connection::open(catalog.root().join("catalog.db")).unwrap();
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let request = guard_fixture_request();
        let cancellation = CancellationToken::default();
        let (ready, read) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &cancellation,
        );
        assert!(matches!(ready, SemanticModelRuntimeOutcome::Ready { .. }));
        let store = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
        );
        let base = empty_python_snapshot(&store, &WorkspaceId("1".repeat(64)), "test");
        let snapshots = Arc::new(arc_swap::ArcSwap::from_pointee(
            [("python".into(), base.clone())]
                .into_iter()
                .collect::<WorkspaceSnapshots>(),
        ));
        let prepared = PreparedDependencyRuntime {
            store: store.clone(),
            snapshots,
            incarnation: store
                .capture_workspace_projection_incarnation(&base)
                .unwrap(),
            base_snapshot: base,
            selection: PythonRuntimeSelectionChange::Withdraw,
            reconcile: Box::new(|_| Ok(())),
        };
        let mut outcome = crate::analyzer::DependencyPackActivationOutcome {
            ecosystems: vec![],
            runtime: Some(ready),
            diagnostic_refresh_required: true,
        };
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        let transaction = workspace.begin_semantic_model_activation();
        catalog
            .with_activation_publication(|receipt| {
                assert!(
                    writer
                        .execute(
                            "UPDATE catalog_packs SET last_used_at = COALESCE(last_used_at, 0) + 1",
                            []
                        )
                        .unwrap()
                        > 0
                );
                assert!(matches!(
                    transaction.commit_dependency_python_runtime(
                        receipt,
                        &context,
                        prepared,
                        read,
                        workspace.analyzer().workspace_content_identity(),
                        &mut outcome
                    ),
                    Err(super::super::CatalogError::ConcurrentCatalogChange)
                ));
            })
            .unwrap();
    }

    #[test]
    fn queued_raw_acquisition_samples_catalog_after_previous_producer() {
        use crate::analyzer::WorkspaceAnalyzer;

        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let catalog = guard_fixture_catalog("test.queued-raw-catalog");
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let producer = cache.begin_activation();
        let (queued, registered) = std::sync::mpsc::channel();
        *cache.admission_observer.lock().unwrap() =
            Some(Arc::new(move || queued.send(()).unwrap()));
        std::thread::scope(|scope| {
            let attempt = scope.spawn(|| {
                acquire_active_semantic_models(
                    workspace.analyzer(),
                    &catalog,
                    None,
                    &guard_fixture_request(),
                    &CancellationToken::default(),
                )
            });
            registered.recv().unwrap();
            catalog
                .register_session_pack(
                    &guard_fixture_pack("test.previous-producer-model"),
                    &super::super::SessionPackSource {
                        kind: super::super::SessionPackSourceKind::Embedded,
                        source_id: "test.previous-producer-model".into(),
                    },
                )
                .unwrap();
            drop(producer);
            assert!(matches!(
                attempt.join().unwrap(),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15021: Python store publication needs retained preparation until its exact generation is mirrored"
    )]
    fn python_commit_retains_preparation_then_mirrors_returned_generation() {
        use crate::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;
        use crate::analyzer::store::{WorkspaceId, WorkspaceSnapshots};
        use crate::analyzer::workspace::{PreparedDependencyRuntime, WorkspaceAnalyzer};
        use brokk_bifrost_store::analyzer::store::python_runtime::test_support::empty_python_snapshot;
        let root = tempfile::tempdir().unwrap();
        let catalog = SemanticPackCatalog::open(
            &root.path().join("catalog"),
            super::super::CatalogOpenMode::ReadWrite,
            Default::default(),
        )
        .unwrap();
        catalog
            .install(
                &guard_fixture_pack("test.python-publication-generation"),
                &super::super::DurablePackSource {
                    kind: super::super::DurablePackSourceKind::PreShipped,
                    source_id: "test.python-publication-generation".into(),
                },
            )
            .unwrap();
        let store = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(
                &root.path().join("store.sqlite"),
            )
            .unwrap(),
        );
        store.replace_semantic_pack_active_set(&[]).unwrap();
        catalog
            .publish_mirror("scope", store.as_ref(), None)
            .unwrap();
        let base = empty_python_snapshot(&store, &WorkspaceId("1".repeat(64)), "test");
        let snapshots = Arc::new(arc_swap::ArcSwap::from_pointee(
            [("python".into(), base.clone())]
                .into_iter()
                .collect::<WorkspaceSnapshots>(),
        ));
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let token = CancellationToken::default();
        let (ready, read) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &guard_fixture_request(),
            &token,
        );
        let SemanticModelRuntimeOutcome::Ready {
            active, snapshot, ..
        } = ready
        else {
            panic!("expected fixture selection")
        };
        let desired = catalog
            .prepare_workspace_active_set("scope", store.as_ref(), &active_model_members(&active))
            .unwrap();
        let attempt = catalog
            .prepare_activation_publication("scope", &desired)
            .unwrap();
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let _producer = cache.begin_activation();
        let prepared = PreparedDependencyRuntime {
            store: store.clone(),
            snapshots,
            incarnation: store
                .capture_workspace_projection_incarnation(&base)
                .unwrap(),
            base_snapshot: base,
            selection: crate::analyzer::workspace::PythonRuntimeSelectionChange::Select {
                evidence_digest: [8; 32],
                configuration: WorkspaceConfigurationInput::new(
                    ".bifrost/runtime-test".into(),
                    b"runtime".to_vec().into_boxed_slice(),
                ),
                environments: vec![],
            },
            reconcile: Box::new(|_| Ok(())),
        };
        let result = catalog.with_activation_publication(|receipt| {
            cache.complete_prepared_python_runtime(receipt, &catalog, prepared, &snapshot, read, &token, Some(desired), Some(attempt.not_after), |_, committed| {
                let committed = committed.expect("Python Store committed a model generation");
                let count: i64 = catalog.connection.lock().unwrap().query_row("SELECT count(*) FROM catalog_activation_prepared WHERE scope_id='scope'", [], |r| r.get(0)).unwrap();
                assert_eq!(count, committed.active_set.members.len() as i64);
                assert!(matches!(catalog.workspace_activation_generation("scope", store.as_ref()), Err(super::super::CatalogError::ActivationGenerationPending)));
                catalog.publish_mirror("scope", store.as_ref(), Some(attempt))?;
                assert_eq!(catalog.workspace_activation_generation("scope", store.as_ref()).unwrap(), Some(committed));
                Ok(())
            })
        }).unwrap();
        assert!(result.is_ok());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15021: refused Python publication left its preparation as a permanent GC root"
    )]
    fn refused_python_publication_releases_preparation_before_store_commit() {
        use crate::analyzer::semantic_model::SemanticModelActivationPersistence;
        use crate::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;
        use crate::analyzer::store::{WorkspaceId, WorkspaceSnapshots};
        use crate::analyzer::workspace::{
            DependencyPackActivationOutcome, DependencyPackWorkspaceContext,
            PreparedDependencyRuntime, PythonRuntimeSelectionChange, WorkspaceAnalyzer,
        };
        use brokk_bifrost_store::analyzer::store::python_runtime::test_support::empty_python_snapshot;

        let root = tempfile::tempdir().unwrap();
        let catalog = SemanticPackCatalog::open(
            &root.path().join("catalog"),
            super::super::CatalogOpenMode::ReadWrite,
            Default::default(),
        )
        .unwrap();
        catalog
            .install(
                &guard_fixture_pack("test.python-refused-preparation"),
                &super::super::DurablePackSource {
                    kind: super::super::DurablePackSourceKind::PreShipped,
                    source_id: "test.python-refused-preparation".into(),
                },
            )
            .unwrap();
        let store = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(
                &root.path().join("store.sqlite"),
            )
            .unwrap(),
        );
        let store_api: Arc<crate::analyzer::store::AnalyzerStore> = store.clone();
        let initial = store.replace_semantic_pack_active_set(&[]).unwrap();
        catalog
            .publish_mirror("scope", store.as_ref(), None)
            .unwrap();
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let request = guard_fixture_request();
        let cancellation = CancellationToken::default();
        let (ready, read) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &cancellation,
        );
        let SemanticModelRuntimeOutcome::Ready { active, .. } = &ready else {
            panic!("expected fixture selection")
        };
        assert!(!active_model_members(active).is_empty());
        let base = empty_python_snapshot(&store, &WorkspaceId("1".repeat(64)), "test");
        let snapshots = Arc::new(arc_swap::ArcSwap::from_pointee(
            [("python".into(), base.clone())]
                .into_iter()
                .collect::<WorkspaceSnapshots>(),
        ));
        let prepared = PreparedDependencyRuntime {
            store: store_api.clone(),
            snapshots,
            incarnation: store
                .capture_workspace_projection_incarnation(&base)
                .unwrap(),
            base_snapshot: base,
            selection: PythonRuntimeSelectionChange::Select {
                evidence_digest: [9; 32],
                configuration: WorkspaceConfigurationInput::new(
                    ".bifrost/runtime-test".into(),
                    b"runtime".to_vec().into_boxed_slice(),
                ),
                environments: vec![],
            },
            reconcile: Box::new(|_| Ok(())),
        };
        let mut outcome = DependencyPackActivationOutcome {
            ecosystems: vec![],
            runtime: Some(ready),
            diagnostic_refresh_required: true,
        };
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: Some(SemanticModelActivationPersistence {
                scope_id: "scope",
                store: &store_api,
            }),
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        let transaction = workspace.begin_semantic_model_activation();
        cancellation.cancel();
        let result = catalog
            .with_activation_publication(|receipt| {
                transaction.commit_dependency_python_runtime(
                    receipt,
                    &context,
                    prepared,
                    read,
                    workspace.analyzer().workspace_content_identity(),
                    &mut outcome,
                )
            })
            .unwrap();
        assert!(matches!(result, Ok(false)));
        assert_eq!(store.semantic_pack_active_set().unwrap(), Some(initial));
        let prepared_rows: i64 = catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM catalog_activation_prepared WHERE scope_id='scope'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(prepared_rows, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a crash after Python publication must leave one authoritative model set"
    )]
    fn python_commit_reopens_with_one_store_selection_before_catalog_mirror() {
        use crate::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;
        use crate::analyzer::store::{WorkspaceId, WorkspaceSnapshots};
        use crate::analyzer::workspace::{PreparedDependencyRuntime, WorkspaceAnalyzer};
        use brokk_bifrost_store::analyzer::store::python_runtime::test_support::empty_python_snapshot;

        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("store.sqlite");
        let catalog_path = root.path().join("catalog");
        let catalog = SemanticPackCatalog::open(
            &catalog_path,
            super::super::CatalogOpenMode::ReadWrite,
            Default::default(),
        )
        .unwrap();
        catalog
            .install(
                &guard_fixture_pack("test.python-durable-selection"),
                &super::super::DurablePackSource {
                    kind: super::super::DurablePackSourceKind::PreShipped,
                    source_id: "test.python-durable-selection".into(),
                },
            )
            .unwrap();
        let store = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(&db).unwrap(),
        );
        let old = store.replace_semantic_pack_active_set(&[]).unwrap();
        let base = empty_python_snapshot(&store, &WorkspaceId("1".repeat(64)), "test");
        let snapshots = Arc::new(arc_swap::ArcSwap::from_pointee(
            [("python".into(), base.clone())]
                .into_iter()
                .collect::<WorkspaceSnapshots>(),
        ));
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let request = guard_fixture_request();
        let token = CancellationToken::default();
        let (ready, read) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &token,
        );
        let SemanticModelRuntimeOutcome::Ready {
            active, snapshot, ..
        } = ready
        else {
            panic!("resolved durable model fixture");
        };
        let scope = "test-python-durable";
        let desired = catalog
            .prepare_workspace_active_set(scope, store.as_ref(), &active_model_members(&active))
            .unwrap();
        assert_ne!(old.active_set, desired);
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let producer = cache.begin_activation();
        let prepare = || PreparedDependencyRuntime {
            store: store.clone(),
            snapshots: Arc::clone(&snapshots),
            incarnation: store
                .capture_workspace_projection_incarnation(&base)
                .unwrap(),
            base_snapshot: base.clone(),
            selection: crate::analyzer::workspace::PythonRuntimeSelectionChange::Select {
                evidence_digest: [9; 32],
                configuration: WorkspaceConfigurationInput::new(
                    ".bifrost/runtime-test".into(),
                    b"runtime-b".to_vec().into_boxed_slice(),
                ),
                environments: vec![],
            },
            reconcile: Box::new(|_| Ok(())),
        };
        let refused = catalog
            .with_activation_publication(|receipt| {
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            catalog
                                .install(
                                    &guard_fixture_pack("test.concurrent-durable-model"),
                                    &super::super::DurablePackSource {
                                        kind: super::super::DurablePackSourceKind::PreShipped,
                                        source_id: "test.concurrent-durable-model".into(),
                                    },
                                )
                                .unwrap();
                        })
                        .join()
                        .unwrap()
                });
                cache.complete_prepared_python_runtime(
                    receipt,
                    &catalog,
                    prepare(),
                    &snapshot,
                    read.clone(),
                    &token,
                    Some(desired.clone()),
                    None,
                    |_, _| panic!("a refused commit cannot run effects"),
                )
            })
            .unwrap();
        assert!(matches!(
            refused,
            Err(PreparedPythonRuntimeFailure::PreCommitRefused(
                super::super::CatalogError::ActivationBindingConflict { .. },
            ))
        ));
        assert_eq!(
            store.semantic_pack_active_set().unwrap().as_ref(),
            Some(&old)
        );
        assert_eq!(snapshots.load().get("python"), Some(&base));
        let attempt = catalog
            .prepare_activation_publication(scope, &desired)
            .unwrap();
        let prepared_before: i64 = catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM catalog_activation_prepared WHERE scope_id=?1",
                [scope],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(prepared_before, desired.members.len() as i64);
        let result = catalog
            .with_activation_publication(|receipt| {
                cache.complete_prepared_python_runtime(
                    receipt,
                    &catalog,
                    prepare(),
                    &snapshot,
                    read,
                    &token,
                    Some(desired.clone()),
                    Some(attempt.not_after),
                    |_, committed| {
                        assert!(committed.is_some());
                        let pending = cache.capture_activation_read();
                        assert!(matches!(
                            pending.status(),
                            SemanticModelOverlayStatus::Pending { .. }
                        ));
                        assert!(pending.snapshot().is_none());
                        Err(super::super::CatalogError::Integrity(
                            "test stop before catalog mirror".into(),
                        ))
                    },
                )
            })
            .unwrap();
        assert!(matches!(
            result,
            Err(PreparedPythonRuntimeFailure::Settled { .. })
        ));
        let proof = cache.pending_runtime_recovery().unwrap().unwrap();
        drop(producer);
        drop(workspace);
        drop(catalog);
        drop(store);

        let store =
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(&db).unwrap();
        let catalog = SemanticPackCatalog::open(
            &catalog_path,
            super::super::CatalogOpenMode::ReadWrite,
            Default::default(),
        )
        .unwrap();
        assert_eq!(proof.snapshot.revision, base.revision + 1);
        assert!(store.matches_python_runtime_recovery(&proof).unwrap());
        assert_eq!(
            store
                .semantic_pack_active_set()
                .unwrap()
                .map(|p| p.active_set)
                .as_ref(),
            Some(&desired)
        );
        assert_eq!(
            catalog
                .reconcile_workspace_active_set(scope, &store)
                .unwrap()
                .map(|p| p.active_set),
            Some(desired)
        );
    }

    #[test]
    fn recipe_reader_waits_for_leaf_python_commit() {
        use crate::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;
        use crate::analyzer::store::{WorkspaceId, WorkspaceSnapshots};
        use crate::analyzer::workspace::{PreparedDependencyRuntime, WorkspaceAnalyzer};
        use brokk_bifrost_store::analyzer::store::python_runtime::test_support::empty_python_snapshot;

        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let catalog = guard_fixture_catalog("test.python-commit-reader");
        let live = CancellationToken::default();
        let (initial, read) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &guard_fixture_request(),
            &live,
        );
        let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = initial else {
            panic!("the prior selection must be available");
        };
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let source = cache.selected_catalog_source().unwrap();
        let store = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
        );
        let base = empty_python_snapshot(&store, &WorkspaceId("2".repeat(64)), "test");
        let snapshots = Arc::new(arc_swap::ArcSwap::from_pointee(
            [("python".into(), base.clone())]
                .into_iter()
                .collect::<WorkspaceSnapshots>(),
        ));
        let _producer = cache.begin_activation();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (admitted_tx, admitted_rx) = std::sync::mpsc::channel();
        *cache.python_commit_admitted.lock().unwrap() = Some(admitted_tx);
        let reconciles = std::cell::Cell::new(0);
        std::thread::scope(|scope| {
            let writer = Arc::clone(&store);
            scope.spawn(move || {
                writer.conn.execute(move |_| {
                    held_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                });
            });
            held_rx.recv().unwrap();
            let catalog_connection = &catalog.connection;
            let reader = scope.spawn(move || {
                let admission = admitted_rx.recv();
                let held = matches!(
                    cache.published.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                );
                let catalog_held = matches!(
                    catalog_connection.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                );
                release_tx.send(()).unwrap();
                admission.unwrap();
                assert!(held);
                assert!(
                    catalog_held,
                    "a same-handle writer must wait for the Store commit"
                );
                cache.operation_catalog_source().unwrap()
            });
            let result = catalog
                .with_activation_publication(|receipt| {
                    cache.complete_prepared_python_runtime(
                        receipt,
                        &catalog,
                        PreparedDependencyRuntime {
                            store: store.clone(),
                            snapshots: Arc::clone(&snapshots),
                            incarnation: store
                                .capture_workspace_projection_incarnation(&base)
                                .unwrap(),
                            base_snapshot: base.clone(),
                            selection:
                                crate::analyzer::workspace::PythonRuntimeSelectionChange::Select {
                                    evidence_digest: [7; 32],
                                    configuration: WorkspaceConfigurationInput::new(
                                        ".bifrost/runtime-test".into(),
                                        b"reader".to_vec().into_boxed_slice(),
                                    ),
                                    environments: vec![],
                                },
                            reconcile: Box::new(|_| {
                                reconciles.set(reconciles.get() + 1);
                                Ok(())
                            }),
                        },
                        &snapshot,
                        read,
                        &live,
                        None,
                        None,
                        |_, _| Ok(()),
                    )
                })
                .unwrap();
            let Ok((read, snapshot)) = result else {
                panic!("provider commit must succeed");
            };
            let publication = snapshot.python_runtime().unwrap();
            assert_eq!(publication.snapshot.revision, base.revision + 1);
            assert_eq!(read.snapshot().unwrap().python_runtime(), Some(publication));
            assert!(
                cache
                    .pending_python_runtime_token(&publication.snapshot)
                    .is_some()
            );
            assert_eq!(reconciles.get(), 1);
            assert!(Arc::ptr_eq(&reader.join().unwrap(), &source));
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: partial Python runtime commit must retire the owner and hand off only matching durable evidence"
    )]
    fn partial_python_runtime_failure_retires_and_guards_one_recovery() {
        use crate::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;
        use crate::analyzer::store::{WorkspaceId, WorkspaceSnapshots};
        use crate::analyzer::workspace::{PreparedDependencyRuntime, WorkspaceAnalyzer};
        use brokk_bifrost_store::analyzer::store::python_runtime::test_support::empty_python_snapshot;

        for (fail_cas, verify_recipe) in [(true, true), (false, false)] {
            let workspace = WorkspaceAnalyzer::Multi(Box::default());
            let catalog = guard_fixture_catalog("test.python-recovery");
            let live = CancellationToken::default();
            let (initial, initial_read) = acquire_active_semantic_models_with_read(
                workspace.analyzer(),
                &catalog,
                None,
                &guard_fixture_request(),
                &live,
            );
            let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = initial else {
                panic!("the prior selection must be available");
            };
            let cache = workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models();
            let selected_source = cache.selected_catalog_source().unwrap();
            let store = Arc::new(
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            );
            let base = empty_python_snapshot(&store, &WorkspaceId("3".repeat(64)), "test");
            let mut selected = base.clone();
            if fail_cas {
                selected.revision += 10;
            }
            let snapshots = Arc::new(arc_swap::ArcSwap::from_pointee(
                [("python".into(), selected)]
                    .into_iter()
                    .collect::<WorkspaceSnapshots>(),
            ));
            let _producer = cache.begin_activation();
            let result = catalog
                .with_activation_publication(|receipt| {
                    cache.complete_prepared_python_runtime(
                        receipt,
                        &catalog,
                        PreparedDependencyRuntime {
                            store: store.clone(),
                            snapshots: Arc::clone(&snapshots),
                            incarnation: store
                                .capture_workspace_projection_incarnation(&base)
                                .unwrap(),
                            base_snapshot: base.clone(),
                            selection:
                                crate::analyzer::workspace::PythonRuntimeSelectionChange::Select {
                                    evidence_digest: [42; 32],
                                    configuration: WorkspaceConfigurationInput::new(
                                        ".bifrost/runtime-test".into(),
                                        b"provider".to_vec().into_boxed_slice(),
                                    ),
                                    environments: vec![],
                                },
                            reconcile: Box::new(|_| {
                                Err(crate::analyzer::store::StoreError::new(
                                    "test reconciliation I/O",
                                ))
                            }),
                        },
                        &snapshot,
                        initial_read.clone(),
                        &live,
                        None,
                        None,
                        |_, _| Ok(()),
                    )
                })
                .unwrap();
            let Err(PreparedPythonRuntimeFailure::Settled { read, error }) = result else {
                panic!("an admitted partial commit must return settled failure");
            };
            assert_eq!(error.to_string().contains("snapshot moved"), fail_cas);
            assert!(read.snapshot().is_none());
            let observed = cache.activation_observation();
            assert!(observed.admission_closed);
            assert!(observed.read.unwrap().same_activation(&read));

            let publication = cache.pending_runtime_recovery().unwrap().unwrap();
            assert_eq!(publication.snapshot.revision, base.revision + 1);
            assert!(store.matches_python_runtime_recovery(&publication).unwrap());
            let mut mismatch = publication.clone();
            mismatch.evidence_digest[0] ^= 1;
            assert!(!store.matches_python_runtime_recovery(&mismatch).unwrap());

            let next = SemanticModelRuntimeCache::default();
            next.mark_successor_unarmed();
            let verified =
                verify_recipe.then(
                    || crate::analyzer::workspace::VerifiedPythonRuntimeRecovery {
                        publication,
                        expected_source: Some(Arc::clone(&selected_source)),
                        rebound_source: Some(Arc::clone(&selected_source)),
                        rebuilt_store: store.clone(),
                    },
                );
            cache.retire_and_handoff_catalog_selection_with_runtime_verification(&next, verified);
            assert!(cache.pending_runtime_recovery().is_none());
            assert_eq!(
                next.selected_catalog_source()
                    .is_some_and(|source| Arc::ptr_eq(&source, &selected_source)),
                verify_recipe,
            );
            let duplicate = SemanticModelRuntimeCache::default();
            cache.retire_and_handoff_catalog_selection_to(&duplicate);
            assert!(duplicate.selected_catalog_source().is_none());
        }
    }

    /// One owner and Store for a sequence of Python provider commits.
    struct PythonCommitFixture {
        workspace: crate::analyzer::workspace::WorkspaceAnalyzer,
        catalog: SemanticPackCatalog,
        live: CancellationToken,
        store: Arc<AnalyzerStore>,
        snapshots: Arc<arc_swap::ArcSwap<crate::analyzer::store::WorkspaceSnapshots>>,
    }

    struct PythonCommit {
        prepared_identity: crate::analyzer::semantic::StableDigest,
        result: Result<
            (
                super::super::SemanticModelActivationRead,
                Arc<ActiveSemanticModelSnapshot>,
            ),
            PreparedPythonRuntimeFailure,
        >,
    }

    impl PythonCommitFixture {
        fn new(pack_id: &str) -> Self {
            use crate::analyzer::store::{WorkspaceId, WorkspaceSnapshots};
            use brokk_bifrost_store::analyzer::store::python_runtime::test_support::empty_python_snapshot;

            let store = Arc::new(
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            );
            let base = empty_python_snapshot(&store, &WorkspaceId("5".repeat(64)), "test");
            Self {
                workspace: crate::analyzer::workspace::WorkspaceAnalyzer::Multi(Box::default()),
                catalog: guard_fixture_catalog(pack_id),
                live: CancellationToken::default(),
                store,
                snapshots: Arc::new(arc_swap::ArcSwap::from_pointee(
                    [("python".into(), base)]
                        .into_iter()
                        .collect::<WorkspaceSnapshots>(),
                )),
            }
        }

        fn cache(&self) -> &SemanticModelRuntimeCache {
            self.workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models()
        }

        /// Select the provider with this evidence on the Store's current head,
        /// as `commit_dependency_python_runtime` does for one activation.
        fn commit(
            &self,
            evidence: u8,
            reconcile: crate::analyzer::workspace::PythonRuntimeReconciliation<'_>,
            post_commit: impl FnOnce(&CancellationToken) -> Result<(), super::super::CatalogError>,
        ) -> PythonCommit {
            use crate::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;
            use crate::analyzer::workspace::PreparedDependencyRuntime;

            let (initial, read) = acquire_active_semantic_models_with_read(
                self.workspace.analyzer(),
                &self.catalog,
                None,
                &guard_fixture_request(),
                &self.live,
            );
            let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = initial else {
                panic!("the fixture selection must be available");
            };
            let base = self.snapshots.load().get("python").unwrap().clone();
            let cache = self.cache();
            let _producer = cache.begin_activation();
            let result = self
                .catalog
                .with_activation_publication(|receipt| {
                    cache.complete_prepared_python_runtime(
                        receipt,
                        &self.catalog,
                        PreparedDependencyRuntime {
                            store: Arc::clone(&self.store),
                            snapshots: Arc::clone(&self.snapshots),
                            incarnation: self
                                .store
                                .capture_workspace_projection_incarnation(&base)
                                .unwrap(),
                            base_snapshot: base.clone(),
                            selection:
                                crate::analyzer::workspace::PythonRuntimeSelectionChange::Select {
                                    evidence_digest: [evidence; 32],
                                    configuration: WorkspaceConfigurationInput::new(
                                        ".bifrost/runtime-test".into(),
                                        vec![evidence].into_boxed_slice(),
                                    ),
                                    environments: vec![],
                                },
                            reconcile,
                        },
                        &snapshot,
                        read,
                        &self.live,
                        None,
                        None,
                        |cancellation, _| post_commit(cancellation),
                    )
                })
                .unwrap();
            PythonCommit {
                prepared_identity: snapshot.input_identity(),
                result,
            }
        }
    }

    // Each provider commit raises the Store revision, and the identity hashes
    // that revision. So equal evidence published at two revisions (A1, A2) is
    // two inputs: A2 != A1 is the contract, not content-derived caching.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15303: the 7cea9e408c5 review found a committed snapshot kept the input identity of the provider it replaced"
    )]
    fn python_commit_identity_names_the_published_provider_and_revision() {
        let fixture = PythonCommitFixture::new("test.python-identity");
        let mut committed = Vec::new();
        for evidence in [1, 2, 1] {
            let commit = fixture.commit(evidence, Box::new(|_| Ok(())), |_| Ok(()));
            let Ok((_, snapshot)) = commit.result else {
                panic!("the provider commit must succeed");
            };
            let rebuilt = ActiveSemanticModelSnapshot::new(
                Arc::clone(&snapshot.active_models),
                snapshot.rust_cargo_graph.clone(),
                snapshot.semantic_model_overlay.clone(),
                snapshot.overlay_measurement,
                Arc::clone(&snapshot.jdk_artifacts_by_configured_home),
                snapshot.python_runtime.clone(),
            );
            assert_eq!(
                snapshot.input_identity(),
                rebuilt.input_identity(),
                "the identity must name the provider the snapshot holds"
            );
            assert_ne!(
                snapshot.input_identity(),
                commit.prepared_identity,
                "the commit replaced the prepared snapshot's provider"
            );
            committed.push(snapshot.input_identity());
        }
        let [a1, b, a2] = committed[..] else {
            unreachable!()
        };
        assert_ne!(a1, b);
        assert_ne!(b, a2);
        assert_ne!(
            a1, a2,
            "equal evidence at another revision is another input"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15303: the 7cea9e408c5 review found a Python publication refused by owner retirement during post-commit work was reported Ready"
    )]
    fn python_publication_refused_by_retirement_after_commit_is_not_ready() {
        for retire_in_reconcile in [false, true] {
            let fixture = PythonCommitFixture::new("test.python-refused");
            let cache = fixture.cache();
            let commit = if retire_in_reconcile {
                fixture.commit(
                    7,
                    Box::new(|_| {
                        cache.retire_activation_producer();
                        Ok(())
                    }),
                    |_| Ok(()),
                )
            } else {
                fixture.commit(7, Box::new(|_| Ok(())), |_| {
                    cache.retire_activation_producer();
                    Ok(())
                })
            };
            assert!(
                matches!(
                    commit.result,
                    Err(PreparedPythonRuntimeFailure::Refused(
                        super::super::CatalogError::Cancelled
                    ))
                ),
                "retire_in_reconcile={retire_in_reconcile}"
            );
            assert!(cache.activation_retired());
            let read = cache.capture_activation_read();
            assert!(
                !matches!(read.status(), SemanticModelOverlayStatus::Ready),
                "retire_in_reconcile={retire_in_reconcile}: {:?}",
                read.status()
            );
            assert!(read.snapshot().and_then(|s| s.python_runtime()).is_none());
        }
    }

    // The provider commit reached the Store, then the owner retired, so the
    // Store is ahead of every Read. A successor must not serve that commit
    // without re-deriving it: the retired owner leaves no recovery receipt,
    // refuses the handoff, and a successor's Read has no provider.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15303: the 7cea9e408c5 review asked whether a successor could serve a Python provider commit whose publication the retired owner refused"
    )]
    fn successor_never_serves_a_provider_commit_its_owner_refused() {
        let fixture = PythonCommitFixture::new("test.python-refused-successor");
        let cache = fixture.cache();
        let base_revision = fixture.snapshots.load().get("python").unwrap().revision;
        let commit = fixture.commit(9, Box::new(|_| Ok(())), |_| {
            cache.retire_activation_producer();
            Ok(())
        });
        assert!(matches!(
            commit.result,
            Err(PreparedPythonRuntimeFailure::Refused(
                super::super::CatalogError::Cancelled
            ))
        ));
        assert_eq!(
            fixture.snapshots.load().get("python").unwrap().revision,
            base_revision + 1,
            "the Store holds the refused provider commit"
        );
        assert!(
            cache.pending_runtime_recovery().is_none(),
            "a refused publication leaves no recovery receipt to rebind from"
        );

        let next = SemanticModelRuntimeCache::default();
        next.mark_successor_unarmed();
        assert!(
            !cache.retire_for_updated_successor(&next),
            "a retired owner hands nothing to an updated successor"
        );
        cache.retire_and_handoff_catalog_selection_with_runtime_verification(&next, None);
        assert!(next.snapshot().is_none());
        assert!(
            next.capture_activation_read()
                .snapshot()
                .and_then(|snapshot| snapshot.python_runtime())
                .is_none()
        );

        // A rebuilt owner over the same Store derives its Read from its own
        // activation, which carries no provider.
        let rebuilt = crate::analyzer::workspace::WorkspaceAnalyzer::Multi(Box::default());
        let (outcome, read) = acquire_active_semantic_models_with_read(
            rebuilt.analyzer(),
            &fixture.catalog,
            None,
            &guard_fixture_request(),
            &fixture.live,
        );
        let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = outcome else {
            panic!("the rebuilt owner's selection must be available");
        };
        assert!(snapshot.python_runtime().is_none());
        assert!(read.snapshot().unwrap().python_runtime().is_none());
    }

    #[test]
    fn deliberate_close_wins_a_pending_runtime_retirement() {
        let cache = SemanticModelRuntimeCache::default();
        {
            let mut published = cache.published.lock().unwrap();
            published.lifecycle = ActivationOwnerLifecycle::Retiring(None);
        }
        assert!(cache.activation_observation().admission_closed);
        assert_eq!(cache.pending_runtime_recovery(), Some(None));
        cache.retire_activation_producer();
        cache.finish_failed_runtime_retirement();
        assert!(cache.worker_slot().is_closed());
        assert!(cache.pending_runtime_recovery().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a pre-cancelled raw operation opened a catalog receipt before producer admission"
    )]
    fn raw_precancellation_opens_no_catalog_receipt() {
        use super::super::catalog::publication_scopes_opened_for_test;

        let workspace = crate::analyzer::WorkspaceAnalyzer::Multi(Box::default());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let scopes = publication_scopes_opened_for_test();
        let (outcome, _) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &guard_fixture_request(),
            &cancelled,
        );
        assert!(matches!(outcome, SemanticModelRuntimeOutcome::Cancelled(_)));
        assert_eq!(publication_scopes_opened_for_test(), scopes);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: empty full or installed activation accepted a catalog registration outside its recipe"
    )]
    fn empty_prelude_catalog_movement_preserves_the_selected_read() {
        use crate::analyzer::{WorkspaceAnalyzer, packs_document::*};

        let mut failures = Vec::new();
        for installed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let config = AnalyzerConfig::default();
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
                config.clone(),
            )
            .unwrap();
            let a = guard_fixture_catalog("test.empty-read-a");
            let b = Arc::new(SemanticPackCatalog::open_ephemeral(Default::default()).unwrap());
            let live = CancellationToken::default();
            let (ready, prior) = acquire_active_semantic_models_with_read(
                workspace.analyzer(),
                &a,
                None,
                &guard_fixture_request(),
                &live,
            );
            assert!(matches!(ready, SemanticModelRuntimeOutcome::Ready { .. }));
            let cache = workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models();
            let writer = Arc::clone(&b);
            *cache.acquisition_observer.lock().unwrap() = Some((
                "empty prelude",
                Arc::new(move || {
                    std::thread::scope(|scope| {
                        scope
                            .spawn(|| {
                                writer
                                    .register_session_pack(
                                        &guard_fixture_pack("test.empty-read-b"),
                                        &super::super::SessionPackSource {
                                            kind: super::super::SessionPackSourceKind::Embedded,
                                            source_id: "test.empty-read-b".into(),
                                        },
                                    )
                                    .unwrap();
                            })
                            .join()
                            .unwrap();
                    });
                }),
            ));
            let sources = WorkspaceActivationSources {
                catalog_root: b.root(),
                workspace_model_root: None,
                config: None,
                intrinsic_shipped_models: false,
            };
            let refused = if installed {
                activate_installed_workspace_semantic_sources_in_catalog(
                    &workspace,
                    &config,
                    &b,
                    sources,
                    &[],
                    &live,
                )
                .map(|_| ())
            } else {
                activate_workspace_semantic_sources_in_catalog(
                    &workspace,
                    &config,
                    &b,
                    sources,
                    &[],
                    &live,
                )
                .map(|_| ())
            };
            let same_read = prior.same_activation(&cache.capture_activation_read());
            if !matches!(
                refused,
                Err(WorkspaceActivationError::Catalog(
                    super::super::CatalogError::ActivationBindingConflict { .. },
                ))
            ) || !same_read
            {
                failures.push(format!(
                    "installed={installed}: {refused:?}, same Read={same_read}"
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: refused stale producers irreversibly bound authority before revision admission"
    )]
    fn stale_producer_cannot_bind_host_authority() {
        use crate::analyzer::WorkspaceAnalyzer;
        let mut wrong = vec![];
        for during_validation in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
                AnalyzerConfig::default(),
            )
            .unwrap();
            let cache = workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models();
            let revision = workspace.semantic_model_activation_revision();
            let catalog =
                Arc::new(SemanticPackCatalog::open_ephemeral(Default::default()).unwrap());
            let mut refused_request = empty_selection_request();
            refused_request.host_activation = super::super::HostActivationContext::from_inventory(
                super::super::VerifiedFirstPartyReleaseInventory::compiled_default().unwrap(),
                workspace.retention_budget(),
            )
            .unwrap();
            if !during_validation {
                workspace.request_semantic_model_activation();
            }
            let outcome = if during_validation {
                let (at_tx, at_rx) = std::sync::mpsc::channel();
                let (go_tx, go_rx) = std::sync::mpsc::channel();
                let go_rx = std::sync::Mutex::new(go_rx);
                let publication = Arc::clone(&cache.published);
                *cache.acquisition_observer.lock().unwrap() = Some((
                    "host validated",
                    Arc::new(move || {
                        assert!(
                            publication.try_lock().is_ok(),
                            "host validation callback must be outside L2"
                        );
                        at_tx.send(()).unwrap();
                        go_rx.lock().unwrap().recv().unwrap();
                    }),
                ));
                std::thread::scope(|threads| {
                    let attempt = threads.spawn(|| {
                        let transaction =
                            workspace.begin_semantic_model_activation_at_revision(revision);
                        transaction
                            .selection_token()
                            .acquire_active_semantic_models(
                                Arc::clone(&catalog),
                                None,
                                &refused_request,
                                &CancellationToken::default(),
                            )
                    });
                    at_rx.recv().unwrap();
                    cache.invalidate_dependency_pack_state(&[Language::Java]);
                    go_tx.send(()).unwrap();
                    attempt.join().unwrap()
                })
            } else {
                let transaction = workspace.begin_semantic_model_activation_at_revision(revision);
                transaction
                    .selection_token()
                    .acquire_active_semantic_models(
                        Arc::clone(&catalog),
                        None,
                        &refused_request,
                        &CancellationToken::default(),
                    )
            };
            assert!(!matches!(
                outcome,
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
            let SemanticModelRuntimeOutcome::Unavailable(report) = &outcome else {
                panic!("stale host binding must return its typed refusal: {outcome:?}");
            };
            assert!(
                report
                    .explanations
                    .iter()
                    .any(|entry| entry.reason.contains("start a new activation transaction"))
            );
            let unset = workspace.analyzer().host_activation_context().is_none();
            let intended = empty_selection_request();
            let transaction = workspace.begin_semantic_model_activation_at_revision(
                workspace.semantic_model_activation_revision(),
            );
            let live = transaction
                .selection_token()
                .acquire_active_semantic_models(
                    Arc::clone(&catalog),
                    None,
                    &intended,
                    &CancellationToken::default(),
                );
            if !unset || !matches!(live, SemanticModelRuntimeOutcome::Ready { .. }) {
                wrong.push(format!(
                    "during_validation={during_validation}: slot_unset={unset}, live_ready={}",
                    matches!(live, SemanticModelRuntimeOutcome::Ready { .. })
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "refused authority poisoned the live owner: {wrong:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a failed candidate-limit resolution skipped the selected-catalog fence and committed another question"
    )]
    fn failed_resolution_preserves_the_catalog_read_fence() {
        use crate::analyzer::WorkspaceAnalyzer;
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let a = guard_fixture_catalog("test.failed-read-a");
        let b = guard_fixture_catalog("test.failed-read-b1");
        let live = CancellationToken::default();
        let request = guard_fixture_request();
        let (initial, before) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &a,
            None,
            &request,
            &live,
        );
        assert!(matches!(initial, SemanticModelRuntimeOutcome::Ready { .. }));
        assert_eq!(
            before.status(),
            &SemanticModelOverlayStatus::Ready,
            "fixture must publish an actual model"
        );
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let source = cache.selected_catalog_source().unwrap();
        let snapshot = cache.snapshot().unwrap();
        let mut limited = request.clone();
        limited.limits.max_catalog_candidates = 1;
        let control = resolve_active_semantic_models(&b, &limited, &live);
        assert!(
            matches!(control, SemanticModelResolutionOutcome::Ready(_)),
            "one candidate fits: {control:?}"
        );
        let (at_tx, at_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let go_rx = std::sync::Mutex::new(go_rx);
        *cache.acquisition_observer.lock().unwrap() = Some((
            "catalog sampled",
            Arc::new(move || {
                at_tx.send(()).unwrap();
                go_rx.lock().unwrap().recv().unwrap();
            }),
        ));
        std::thread::scope(|threads| {
            let attempt = threads.spawn(|| {
                acquire_active_semantic_models_with_read(
                    workspace.analyzer(),
                    &b,
                    None,
                    &limited,
                    &live,
                )
            });
            at_rx.recv().unwrap();
            b.register_session_pack(
                &guard_fixture_pack("test.failed-read-b2"),
                &super::super::SessionPackSource {
                    kind: super::super::SessionPackSourceKind::Embedded,
                    source_id: "test.failed-read-b2".into(),
                },
            )
            .unwrap();
            go_tx.send(()).unwrap();
            assert!(matches!(
                attempt.join().unwrap().0,
                SemanticModelRuntimeOutcome::Unavailable(_)
            ));
        });
        assert!(
            matches!(
                resolve_active_semantic_models(&b, &limited, &live),
                SemanticModelResolutionOutcome::Unavailable(_)
            ),
            "two candidates really exceed this request's limit"
        );
        assert!(
            before.same_activation(&cache.capture_activation_read()),
            "failed resolution must preserve A's Read"
        );
        assert!(Arc::ptr_eq(
            &source,
            &cache.selected_catalog_source().unwrap()
        ));
        assert!(Arc::ptr_eq(&snapshot, &cache.snapshot().unwrap()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: #14817's input epoch must follow the accepted paired publication"
    )]
    fn paired_activation_epoch_changes_only_on_accepted_withdrawal() {
        use brokk_bifrost_core::analyzer::project::analyzer_input_epoch;

        use crate::analyzer::{WorkspaceAnalyzer, packs_document::*};

        // The epoch is process-wide. Isolate this test even when the harness
        // runs several unit tests inside one process rather than using nextest.
        const ISOLATED: &str = "BIFROST_PAIRED_ACTIVATION_EPOCH_TEST";
        if std::env::var_os(ISOLATED).is_none() {
            let (_, module) = module_path!().split_once("::").unwrap();
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!(
                        "{module}::paired_activation_epoch_changes_only_on_accepted_withdrawal"
                    ),
                ])
                .env(ISOLATED, "1")
                .output()
                .unwrap();
            assert!(
                child.status.success()
                    && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
                "{}\n{}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr),
            );
            return;
        }

        let root = tempfile::tempdir().unwrap();
        let config = AnalyzerConfig::default();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
            config.clone(),
        )
        .unwrap();
        let a = guard_fixture_catalog("test.input-epoch-a");
        let b = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        assert!(matches!(
            acquire_active_semantic_models(
                workspace.analyzer(),
                &a,
                None,
                &guard_fixture_request(),
                &CancellationToken::default(),
            ),
            SemanticModelRuntimeOutcome::Ready { .. },
        ));
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let selected = cache.capture_activation_read();
        assert!(selected.snapshot().is_some());
        let epoch = analyzer_input_epoch();
        let token = CancellationToken::default();
        let stopping = token.clone();
        *cache.acquisition_observer.lock().unwrap() =
            Some(("empty prelude", Arc::new(move || stopping.cancel())));
        let activate_b = |token: &CancellationToken| {
            activate_workspace_semantic_sources_in_catalog(
                &workspace,
                &config,
                &b,
                WorkspaceActivationSources {
                    catalog_root: root.path(),
                    workspace_model_root: None,
                    config: None,
                    intrinsic_shipped_models: false,
                },
                &[],
                token,
            )
        };
        assert!(matches!(
            activate_b(&token),
            Err(WorkspaceActivationError::Catalog(
                super::super::CatalogError::Cancelled
            )),
        ));
        assert!(selected.same_activation(&cache.capture_activation_read()));
        assert_eq!(analyzer_input_epoch(), epoch);

        cache.acquisition_observer.lock().unwrap().take();
        assert!(activate_b(&CancellationToken::default()).unwrap().is_none());
        assert!(cache.capture_activation_read().snapshot().is_none());
        assert_eq!(analyzer_input_epoch(), epoch + 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: cancellation during an empty prelude published NoModels over the previous selection"
    )]
    fn empty_prelude_cancellation_preserves_the_previous_selection() {
        use crate::analyzer::{WorkspaceAnalyzer, packs_document::*};
        let mut wrong = vec![];
        for installed in [false, true] {
            for deadline in [false, true] {
                for model_free in [false, true] {
                    let root = tempfile::tempdir().unwrap();
                    let config = AnalyzerConfig::default();
                    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                        Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
                        config.clone(),
                    )
                    .unwrap();
                    let a = guard_fixture_catalog("test.empty-cancel-a");
                    let b = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
                    if !model_free {
                        let initial = acquire_active_semantic_models(
                            workspace.analyzer(),
                            &a,
                            None,
                            &guard_fixture_request(),
                            &CancellationToken::default(),
                        );
                        assert!(matches!(initial, SemanticModelRuntimeOutcome::Ready { .. }));
                    }
                    let cache = workspace
                        .analyzer()
                        .snapshot_caches()
                        .unwrap()
                        .semantic_models();
                    let before = cache.capture_activation_read();
                    let snapshot = cache.snapshot();
                    let token = if deadline {
                        CancellationToken::default().with_timeout(std::time::Duration::from_secs(5))
                    } else {
                        CancellationToken::default()
                    };
                    let stopping = token.clone();
                    *cache.acquisition_observer.lock().unwrap() = Some((
                        "empty prelude",
                        Arc::new(move || {
                            if deadline {
                                let lock = std::sync::Mutex::new(());
                                let changed = std::sync::Condvar::new();
                                let mut guard = lock.lock().unwrap();
                                // A timed wait can return before its timeout
                                // (Windows timer granularity), so wait until the
                                // deadline has actually passed.
                                while !stopping.is_cancelled() {
                                    guard = changed
                                        .wait_timeout(guard, stopping.remaining_time().unwrap())
                                        .unwrap()
                                        .0;
                                }
                            } else {
                                stopping.cancel();
                            }
                        }),
                    ));
                    let sources = WorkspaceActivationSources {
                        catalog_root: root.path(),
                        workspace_model_root: None,
                        config: None,
                        intrinsic_shipped_models: false,
                    };
                    let result = if installed {
                        activate_installed_workspace_semantic_sources_in_catalog(
                            &workspace,
                            &config,
                            &b,
                            sources,
                            &[],
                            &token,
                        )
                        .map(|_| ())
                    } else {
                        activate_workspace_semantic_sources_in_catalog(
                            &workspace,
                            &config,
                            &b,
                            sources,
                            &[],
                            &token,
                        )
                        .map(|_| ())
                    };
                    let cancelled = matches!(
                        result,
                        Err(WorkspaceActivationError::Catalog(
                            super::super::CatalogError::Cancelled
                        ))
                    );
                    let same_read = before.same_activation(&cache.capture_activation_read());
                    let same_snapshot = match (&snapshot, cache.snapshot()) {
                        (None, None) => true,
                        (Some(before), Some(after)) => Arc::ptr_eq(before, &after),
                        _ => false,
                    };
                    if !cancelled || !same_read || !same_snapshot {
                        wrong.push(format!("installed={installed}, deadline={deadline}, model_free={model_free}: cancelled={cancelled} Read={same_read} snapshot={same_snapshot}"));
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "cancelled empty selection changed publication: {wrong:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: transaction factories staged a recipe before the public immutable host setter was fenced"
    )]
    fn transaction_recipe_staging_already_owns_host_authority() {
        use crate::analyzer::{
            WorkspaceAnalyzer,
            packs_document::{WorkspaceActivationError, WorkspaceActivationSources},
            workspace::DependencyPackPublicationKind,
        };
        let mut wrong = vec![];
        for kind in ["workspace", "legacy"] {
            let root = tempfile::tempdir().unwrap();
            let config = AnalyzerConfig::default();
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
                config.clone(),
            )
            .unwrap();
            let cache = workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models();
            let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
            let approved = super::super::HostActivationContext::from_inventory(
                super::super::VerifiedFirstPartyReleaseInventory::compiled_default().unwrap(),
                workspace.retention_budget(),
            )
            .unwrap();
            let transaction = workspace.begin_semantic_model_activation();
            let sources = WorkspaceActivationSources {
                catalog_root: root.path(),
                workspace_model_root: None,
                config: None,
                intrinsic_shipped_models: false,
            };
            let mut request = empty_selection_request();
            let setter_host = if kind == "workspace" {
                transaction
                    .ensure_workspace_source(
                        &catalog,
                        &config,
                        sources,
                        &[],
                        &super::SemanticModelReleaseSelection::Unscoped,
                        &[],
                        DependencyPackPublicationKind::Full,
                    )
                    .unwrap();
                approved
            } else {
                request.host_activation = approved;
                transaction
                    .record_explicit_workspace_selection(&catalog, sources, &[], &request)
                    .unwrap();
                super::super::HostActivationContext::library_none()
            };
            let setter = workspace.bind_host_activation_context(setter_host);
            transaction.setup_failed(&WorkspaceActivationError::ShippedModels(
                "bootstrap failed after source selection".into(),
            ));
            let selected = cache.selected_catalog_source().unwrap();
            let selected_host = selected.global_request().host_activation.identity();
            let actual_host = workspace
                .analyzer()
                .host_activation_context()
                .unwrap()
                .identity();
            if setter.is_ok() || selected_host != actual_host {
                wrong.push(format!(
                    "{kind}: setter_won={}, committed_host_matches={}",
                    setter.is_ok(),
                    selected_host == actual_host
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "bootstrap failure committed a recipe naming another host: {wrong:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a late catalog refusal committed B's recipe and failed status over A's valid snapshot"
    )]
    fn late_catalog_refusal_preserves_the_committed_selection() {
        use crate::analyzer::semantic_model::{SessionPackSource, SessionPackSourceKind};
        use crate::analyzer::{DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let mut wrong = vec![];
        for route in ["raw", "full", "installed"] {
            for phase in ["catalog read", "publication"] {
                let root = tempfile::tempdir().unwrap();
                let config = AnalyzerConfig::default();
                let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                    Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
                    config.clone(),
                )
                .unwrap();
                let a = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
                let b = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
                let request = empty_selection_request();
                let live = CancellationToken::default();
                let (initial, before) = acquire_active_semantic_models_with_read(
                    workspace.analyzer(),
                    &a,
                    None,
                    &request,
                    &live,
                );
                assert!(matches!(initial, SemanticModelRuntimeOutcome::Ready { .. }));
                let cache = workspace
                    .analyzer()
                    .snapshot_caches()
                    .unwrap()
                    .semantic_models();
                let source_a = cache.selected_catalog_source().unwrap();
                let snapshot_a = cache.snapshot().unwrap();
                let pack = crate::test_support::compile_semantic_pack_fixture(
                    serde_json::to_vec(&super::assumed_toolchain_tests::pack(
                        "test.late-refusal",
                        "1.0.0",
                        serde_json::json!([{}]),
                    ))
                    .unwrap(),
                );
                let (at_tx, at_rx) = std::sync::mpsc::channel();
                let (go_tx, go_rx) = std::sync::mpsc::channel();
                let go_rx = std::sync::Mutex::new(go_rx);
                *cache.acquisition_observer.lock().unwrap() = Some((
                    phase,
                    Arc::new(move || {
                        at_tx.send(()).unwrap();
                        go_rx.lock().unwrap().recv().unwrap();
                    }),
                ));
                std::thread::scope(|threads| {
                    let waiter = threads.spawn(|| {
                        let context = DependencyPackWorkspaceContext {
                            catalog: &b,
                            persistence: None,
                            activation: &request,
                            limits: Default::default(),
                            cancellation: &live,
                        };
                        match route {
                            "raw" => {
                                acquire_active_semantic_models_with_read(
                                    workspace.analyzer(),
                                    &b,
                                    None,
                                    &request,
                                    &live,
                                )
                                .0
                            }
                            "full" => workspace
                                .activate_dependency_packs(&config, &[], context)
                                .runtime
                                .unwrap(),
                            _ => workspace
                                .activate_installed_dependency_packs(&config, &[], context)
                                .outcome
                                .runtime
                                .unwrap(),
                        }
                    });
                    at_rx.recv().unwrap();
                    if phase == "catalog read" {
                        b.register_session_pack(
                            &pack,
                            &SessionPackSource {
                                kind: SessionPackSourceKind::EphemeralWorkspace,
                                source_id: "test:late-refusal".into(),
                            },
                        )
                        .unwrap();
                    } else {
                        b.install(
                            &pack,
                            &super::super::DurablePackSource {
                                kind: super::super::DurablePackSourceKind::PreShipped,
                                source_id: "test:late-refusal".into(),
                            },
                        )
                        .unwrap();
                    }
                    go_tx.send(()).unwrap();
                    assert!(matches!(
                        waiter.join().unwrap(),
                        SemanticModelRuntimeOutcome::Unavailable(_)
                    ));
                });
                let same_read = before.same_activation(&cache.capture_activation_read());
                let same_source = Arc::ptr_eq(&source_a, &cache.selected_catalog_source().unwrap());
                let same_snapshot = Arc::ptr_eq(&snapshot_a, &cache.snapshot().unwrap());
                if !same_read || !same_source || !same_snapshot {
                    wrong.push(format!("{route}/{phase}: Read={same_read} source={same_source} snapshot={same_snapshot}"));
                } else {
                    let replay = workspace
                        .refresh_selected_catalog_source(None, None)
                        .unwrap();
                    assert_eq!(
                        replay.catalog.root(),
                        a.root(),
                        "ordinary refresh must remain on A"
                    );
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "late refusals committed a wrong selection: {wrong:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a public host setter won after admission validation and poisoned the raw recipe"
    )]
    fn raw_source_staging_already_owns_host_authority() {
        use crate::analyzer::WorkspaceAnalyzer;
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let mut wanted = empty_selection_request();
        wanted.host_activation = super::super::HostActivationContext::from_inventory(
            super::super::VerifiedFirstPartyReleaseInventory::compiled_default().unwrap(),
            workspace.retention_budget(),
        )
        .unwrap();
        let (at_tx, at_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let go_rx = std::sync::Mutex::new(go_rx);
        *cache.acquisition_observer.lock().unwrap() = Some((
            "raw source",
            Arc::new(move || {
                at_tx.send(()).unwrap();
                go_rx.lock().unwrap().recv().unwrap();
            }),
        ));
        std::thread::scope(|threads| {
            let waiter = threads.spawn(|| {
                acquire_active_semantic_models_with_read(
                    workspace.analyzer(),
                    &catalog,
                    None,
                    &wanted,
                    &CancellationToken::default(),
                )
            });
            at_rx.recv().unwrap();
            let setter = workspace
                .bind_host_activation_context(super::super::HostActivationContext::library_none());
            go_tx.send(()).unwrap();
            let (outcome, read) = waiter.join().unwrap();
            assert!(
                setter.is_err(),
                "raw source staging must already own immutable host authority"
            );
            assert!(matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }));
            assert!(read.same_activation(&cache.capture_activation_read()));
            assert_eq!(
                workspace
                    .analyzer()
                    .host_activation_context()
                    .unwrap()
                    .identity(),
                wanted.host_activation.identity()
            );
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: host authority changed while a first raw selection waited for admission"
    )]
    fn raw_admission_rechecks_host_before_staging() {
        use crate::analyzer::WorkspaceAnalyzer;
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let a = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let b = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = empty_selection_request();
        let mut other = request.clone();
        other.host_activation = super::super::HostActivationContext::from_inventory(
            super::super::VerifiedFirstPartyReleaseInventory::compiled_default().unwrap(),
            workspace.retention_budget(),
        )
        .unwrap();
        let (producer, _) = cache.begin_activation_with_previous(true);
        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        *cache.admission_observer.lock().unwrap() =
            Some(Arc::new(move || waiting_tx.send(()).unwrap()));
        std::thread::scope(|threads| {
            let waiter = threads.spawn(|| {
                acquire_active_semantic_models_with_read(
                    workspace.analyzer(),
                    &b,
                    None,
                    &other,
                    &CancellationToken::default(),
                )
            });
            waiting_rx.recv().unwrap();
            workspace
                .analyzer()
                .bind_host_activation_context(Arc::clone(&request.host_activation))
                .unwrap();
            let source = crate::analyzer::packs_document::SelectedCatalogSource::runtime(
                &a,
                &request,
                None,
                None,
                workspace.retention_budget(),
            );
            cache.stage_catalog_source(Arc::clone(&source)).unwrap();
            let committed = cache
                .complete_activation(super::super::SemanticModelActivationRead::not_selected());
            drop(producer);
            let (outcome, local) = waiter.join().unwrap();
            assert!(matches!(
                outcome,
                SemanticModelRuntimeOutcome::Unavailable(_)
            ));
            assert!(!local.same_activation(&committed));
            assert!(committed.same_activation(&cache.capture_activation_read()));
            assert!(Arc::ptr_eq(
                &source,
                &cache.selected_catalog_source().unwrap()
            ));
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: workspace-source wrappers ignored cancellation while waiting for the outer producer gate"
    )]
    fn workspace_source_admission_honors_caller_cancellation() {
        use crate::analyzer::{WorkspaceAnalyzer, packs_document::*};
        for installed in [false, true] {
            for deadline in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let workspace = WorkspaceAnalyzer::Multi(Box::default());
                let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
                let cache = workspace
                    .analyzer()
                    .snapshot_caches()
                    .unwrap()
                    .semantic_models();
                let producer = cache.begin_activation();
                let token = if deadline {
                    CancellationToken::default().with_timeout(std::time::Duration::from_secs(1))
                } else {
                    CancellationToken::default()
                };
                let (tx, rx) = std::sync::mpsc::channel();
                *cache.admission_observer.lock().unwrap() =
                    Some(Arc::new(move || tx.send(()).unwrap()));
                std::thread::scope(|threads| {
                    let token_ref = &token;
                    let workspace_ref = &workspace;
                    let catalog_ref = &catalog;
                    let root_ref = root.path();
                    let waiter = threads.spawn(move || {
                        let sources = WorkspaceActivationSources {
                            catalog_root: root_ref,
                            workspace_model_root: None,
                            config: None,
                            intrinsic_shipped_models: false,
                        };
                        if installed {
                            activate_installed_workspace_semantic_sources_in_catalog(
                                workspace_ref,
                                &AnalyzerConfig::default(),
                                catalog_ref,
                                sources,
                                &[],
                                token_ref,
                            )
                            .map(|_| ())
                        } else {
                            activate_workspace_semantic_sources_in_catalog(
                                workspace_ref,
                                &AnalyzerConfig::default(),
                                catalog_ref,
                                sources,
                                &[],
                                token_ref,
                            )
                            .map(|_| ())
                        }
                    });
                    rx.recv().unwrap();
                    if !deadline {
                        token.cancel();
                    }
                    assert!(matches!(
                        waiter.join().unwrap(),
                        Err(WorkspaceActivationError::Catalog(
                            super::super::CatalogError::Cancelled
                        ))
                    ));
                    assert!(
                        cache.activation.held(),
                        "caller must return while old producer is still held"
                    );
                    assert!(cache.operation_catalog_source().is_none());
                });
                drop(producer);
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a registration between recipe capture and catalog acquisition was served but omitted from replay"
    )]
    fn registration_gap_is_refused_before_publication() {
        use crate::analyzer::{
            WorkspaceAnalyzer,
            semantic_model::{SessionPackSource, SessionPackSourceKind},
        };
        for derived in [false, true] {
            let workspace = WorkspaceAnalyzer::Multi(Box::default());
            let root = tempfile::tempdir().unwrap();
            let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
            let request = empty_selection_request();
            let cache = workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models();
            let _producer = cache.begin_activation();
            let source = crate::analyzer::packs_document::SelectedCatalogSource::runtime(
                &catalog,
                &request,
                None,
                None,
                workspace.retention_budget(),
            );
            cache.stage_catalog_source(source).unwrap();
            let pack = crate::test_support::compile_semantic_pack_fixture(
                serde_json::to_vec(&super::assumed_toolchain_tests::pack(
                    "test.gap",
                    "1.0.0",
                    serde_json::json!([{}]),
                ))
                .unwrap(),
            );
            let source = SessionPackSource {
                kind: SessionPackSourceKind::EphemeralWorkspace,
                source_id: "test:gap".into(),
            };
            // Registration happens on a different thread, strictly after capture
            // and before acquisition. A raw recipe recomputes no workspace inputs.
            std::thread::scope(|threads| {
                threads
                    .spawn(|| {
                        if derived {
                            catalog.register_workspace_session_pack(&pack, &source, root.path())
                        } else {
                            catalog.register_session_pack(&pack, &source)
                        }
                    })
                    .join()
                    .unwrap()
                    .unwrap()
            });
            let outcome = catalog
                .with_activation_publication(|receipt| {
                    acquire_active_semantic_models_with_runtime_artifacts(
                        receipt,
                        workspace.analyzer(),
                        &catalog,
                        None,
                        &request,
                        None,
                        RuntimeArtifactPublication::default(),
                        &CancellationToken::default(),
                    )
                })
                .unwrap();
            let error = outcome.unwrap_err();
            assert!(matches!(
                error,
                super::super::CatalogError::ActivationBindingConflict { .. }
            ));
            assert!(error.to_string().contains("start a new transaction"));
            assert!(cache.snapshot().is_none());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: catalog movement after resolution must refuse before inventory or active-set writes"
    )]
    fn changed_catalog_read_refuses_the_first_write() {
        use crate::analyzer::WorkspaceAnalyzer;
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = empty_selection_request();
        let live = CancellationToken::default();
        let outcome =
            acquire_active_semantic_models(workspace.analyzer(), &catalog, None, &request, &live);
        let SemanticModelRuntimeOutcome::Ready { active, .. } = outcome else {
            panic!("control");
        };
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let _producer = cache.begin_activation();
        catalog
            .with_activation_publication(|receipt| {
                selected_catalog_read(receipt, workspace.analyzer(), &catalog).unwrap();
                let pack = crate::test_support::compile_semantic_pack_fixture(
                    serde_json::to_vec(&super::assumed_toolchain_tests::pack(
                        "test.late-durable",
                        "1.0.0",
                        serde_json::json!([{}]),
                    ))
                    .unwrap(),
                );
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            catalog
                                .install(
                                    &pack,
                                    &super::super::DurablePackSource {
                                        kind: super::super::DurablePackSourceKind::PreShipped,
                                        source_id: "test:late-durable".into(),
                                    },
                                )
                                .unwrap()
                        })
                        .join()
                        .unwrap()
                });
                let error = publish_active_models_at_catalog_read(
                    receipt,
                    workspace.analyzer(),
                    &catalog,
                    None,
                    &active,
                    &active.activation_report().publication_diagnostics,
                    &live,
                )
                .unwrap_err();
                assert!(matches!(
                    error,
                    super::super::CatalogError::ActivationBindingConflict { .. }
                ));
            })
            .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: Python subset binding refusals returned no ecosystem and panicked"
    )]
    fn python_binding_refusals_keep_the_requested_ecosystem() {
        use crate::analyzer::{DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let root = tempfile::tempdir().unwrap();
        let config = AnalyzerConfig::default();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
            config.clone(),
        )
        .unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let other = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = empty_selection_request();
        let live = CancellationToken::default();
        let context = |catalog, activation| DependencyPackWorkspaceContext {
            catalog,
            persistence: None,
            activation,
            limits: Default::default(),
            cancellation: &live,
        };
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context(&catalog, &request))
                .complete()
        );
        let before = workspace.current_semantic_model_activation_read().unwrap();
        let mut changed = request.clone();
        changed.limits.max_explanations += 1;
        for (selected, request) in [(&other, &request), (&catalog, &changed)] {
            let refused =
                workspace.activate_python_environment_packs(&config, context(selected, request));
            assert!(matches!(
                refused.runtime,
                Some(SemanticModelRuntimeOutcome::Unavailable(_))
            ));
            assert!(!refused.discovery.complete);
            assert!(refused.discovery.dependencies.is_empty());
            assert!(refused.preparation.is_none());
            assert!(
                before
                    .same_activation(&workspace.current_semantic_model_activation_read().unwrap())
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: outgoing selected slices hid fresh Python runtime configuration from the update key"
    )]
    fn prospective_runtime_configuration_ignores_outgoing_slices() {
        use crate::analyzer::{DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let root = tempfile::tempdir().unwrap();
        let config = AnalyzerConfig::default();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
            config.clone(),
        )
        .unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = empty_selection_request();
        let live = CancellationToken::default();
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &live,
        };
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context)
                .complete()
        );
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let inputs = request.clone().into();
        assert!(
            DependencyActivationKey::prospective_update(
                &config,
                &[],
                &[],
                &context,
                &inputs,
                cache
            )
            .is_some()
        );
        let mut changed = config.clone();
        changed.python.runtime_environments.push(
            brokk_bifrost_core::analyzer::config::PythonRuntimeEnvironmentConfig {
                source_root: "missing-runtime-source".into(),
                artifacts: vec![],
                declared_environment: None,
            },
        );
        assert!(
            DependencyActivationKey::prospective_update(
                &changed,
                &[],
                &[],
                &context,
                &inputs,
                cache
            )
            .is_none()
        );
        // This control proves why the prospective factory cannot consult the
        // outgoing recipe: that recipe deliberately retains the old config.
        assert!(
            DependencyActivationKey::current_operation(&changed, &[], &context, &inputs, cache)
                .is_some()
        );
        // Runtime verification itself belongs to the facade integration test,
        // whose linked language table includes the Python runtime provider.
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: repeated same-file catalog handles could substitute session inputs or generated attachments"
    )]
    fn repeated_transaction_binds_catalog_session_inputs() {
        use crate::analyzer::WorkspaceAnalyzer;
        use crate::analyzer::semantic_model::{
            CatalogOpenMode, SessionPackSource, SessionPackSourceKind,
        };
        for differing_input in [
            "registration",
            "generated root",
            "open mode",
            "decode limits",
        ] {
            let root = tempfile::tempdir().unwrap();
            let workspace = WorkspaceAnalyzer::Multi(Box::default());
            let a = SemanticPackCatalog::open(
                root.path(),
                CatalogOpenMode::ReadWrite,
                Default::default(),
            )
            .unwrap();
            let mut options = crate::analyzer::semantic_model::CatalogOptions::default();
            if differing_input == "decode limits" {
                options.decode_limits.max_manifest_bytes = 1;
            }
            let mut b = SemanticPackCatalog::open(
                root.path(),
                if differing_input == "open mode" {
                    CatalogOpenMode::ReadOnly
                } else {
                    CatalogOpenMode::ReadWrite
                },
                options,
            )
            .unwrap();
            if differing_input == "registration" {
                let pack = crate::test_support::compile_semantic_pack_fixture(
                    serde_json::to_vec(&super::assumed_toolchain_tests::pack(
                        "test.pinned-session",
                        "1.0.0",
                        serde_json::json!([{}]),
                    ))
                    .unwrap(),
                );
                a.register_session_pack(
                    &pack,
                    &SessionPackSource {
                        kind: SessionPackSourceKind::EphemeralWorkspace,
                        source_id: "test:caller-session".into(),
                    },
                )
                .unwrap();
            } else if differing_input == "generated root" {
                b.restore_generated_root(Some(root.path().join("other-generated")));
            }
            let request = empty_selection_request();
            let live = CancellationToken::default();
            let transaction = workspace.begin_semantic_model_activation();
            assert!(matches!(
                transaction.acquire_active_semantic_models(&a, None, &request, &live),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
            let before = transaction.read();
            assert!(matches!(
                transaction.acquire_active_semantic_models(&b, None, &request, &live),
                SemanticModelRuntimeOutcome::Unavailable(_)
            ));
            assert!(
                before
                    .same_activation(&workspace.current_semantic_model_activation_read().unwrap())
            );
            assert!(matches!(
                transaction.acquire_active_semantic_models(&a, None, &request, &live),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
            drop(transaction);
            let refreshed = workspace
                .refresh_selected_catalog_source(None, None)
                .unwrap();
            assert_eq!(refreshed.catalog.root(), a.root());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: repeated raw acquisitions changed request or persistence while replay retained the first inputs"
    )]
    fn repeated_raw_acquisition_binds_the_full_intent() {
        use crate::analyzer::{
            WorkspaceAnalyzer, semantic_model::SemanticModelActivationPersistence,
        };
        for changed in ["request", "store", "scope"] {
            let workspace = WorkspaceAnalyzer::Multi(Box::default());
            let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
            let first_store: Arc<crate::analyzer::store::AnalyzerStore> = Arc::new(
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            );
            let other_store: Arc<crate::analyzer::store::AnalyzerStore> = Arc::new(
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            );
            let request = empty_selection_request();
            let mut other_request = request.clone();
            other_request.limits.max_explanations += 1;
            let live = CancellationToken::default();
            let transaction = workspace.begin_semantic_model_activation();
            let persistence = SemanticModelActivationPersistence {
                store: &first_store,
                scope_id: "first",
            };
            assert!(matches!(
                transaction.acquire_active_semantic_models(
                    &catalog,
                    Some(persistence),
                    &request,
                    &live
                ),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
            let before = transaction.read();
            let proposed = SemanticModelActivationPersistence {
                store: if changed == "store" {
                    &other_store
                } else {
                    &first_store
                },
                scope_id: if changed == "scope" { "other" } else { "first" },
            };
            let outcome = transaction.acquire_active_semantic_models(
                &catalog,
                Some(proposed),
                if changed == "request" {
                    &other_request
                } else {
                    &request
                },
                &live,
            );
            let SemanticModelRuntimeOutcome::Unavailable(report) = outcome else {
                panic!("repeat must be refused");
            };
            let reason = format!("{report:?}");
            assert!(
                reason.contains("raw Runtime")
                    && reason.contains("start a new transaction to select a raw catalog"),
                "{reason}"
            );
            assert!(
                before
                    .same_activation(&workspace.current_semantic_model_activation_read().unwrap())
            );
            assert!(matches!(
                transaction.acquire_active_semantic_models(
                    &catalog,
                    Some(persistence),
                    &request,
                    &live
                ),
                SemanticModelRuntimeOutcome::Ready { .. }
            ));
        }
    }

    // Exercise the actual catalog/store replacement through the same guarded
    // admission as publish_active_models. The two park points distinguish an
    // already admitted old write from a retired producer that must write nothing.
    fn persisted_successor_fence(ephemeral: bool, before_check: bool, transition: &str) {
        use crate::analyzer::semantic_model::{
            DurablePackSource, DurablePackSourceKind, SessionPackSource, SessionPackSourceKind,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;
        let root = tempfile::tempdir().unwrap();
        let store = if ephemeral {
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap()
        } else {
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(
                &root.path().join("store.db"),
            )
            .unwrap()
        };
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let mut members = Vec::new();
        for name in ["old", "fresh"] {
            let pack = crate::test_support::compile_semantic_pack_fixture(
                serde_json::to_vec(&super::assumed_toolchain_tests::pack(
                    &format!("test.persistence-{name}"),
                    "1.0.0",
                    serde_json::json!([{}]),
                ))
                .unwrap(),
            );
            let source_id = format!("test:persistence-{name}");
            if ephemeral {
                catalog
                    .register_session_pack(
                        &pack,
                        &SessionPackSource {
                            kind: SessionPackSourceKind::Embedded,
                            source_id: source_id.clone(),
                        },
                    )
                    .unwrap();
            } else {
                catalog
                    .install(
                        &pack,
                        &DurablePackSource {
                            kind: DurablePackSourceKind::PreShipped,
                            source_id: source_id.clone(),
                        },
                    )
                    .unwrap();
            }
            members.push(SemanticPackActiveReference {
                manifest_digest: pack.manifest.content_sha256.clone(),
                source_kind: if ephemeral {
                    SemanticPackActivationSourceKind::Embedded
                } else {
                    SemanticPackActivationSourceKind::PreShipped
                },
                source_id,
                workspace_produced: false,
            });
        }
        let old = Arc::new(SemanticModelRuntimeCache::default());
        let early_successor = (transition == "late-producer").then(|| {
            let next = old.new_for_updated_snapshot(&old.budget);
            next.mark_successor_unarmed();
            Arc::new(next)
        });
        let old_writes = AtomicUsize::new(0);
        let (parked_tx, parked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (written_tx, written_rx) = mpsc::channel();
        std::thread::scope(|threads| {
            let outgoing = Arc::clone(&old);
            let old_member = &members[0];
            let catalog = &catalog;
            let store = &store;
            let writes = &old_writes;
            let stale = threads.spawn(move || {
                let _guard = outgoing.begin_activation();
                if before_check {
                    parked_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    outgoing.with_current_persistence(&CancellationToken::default(), || {
                        writes.fetch_add(1, Ordering::SeqCst);
                        catalog.replace_workspace_active_set(
                            "fence-scope",
                            store,
                            std::slice::from_ref(old_member),
                        )
                    })
                } else {
                    outgoing.with_current_persistence(&CancellationToken::default(), || {
                        parked_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        writes.fetch_add(1, Ordering::SeqCst);
                        catalog.replace_workspace_active_set(
                            "fence-scope",
                            store,
                            std::slice::from_ref(old_member),
                        )
                    })
                }
            });
            parked_rx.recv().unwrap();
            let fresh = if let Some(early) = &early_successor {
                assert!(old.retire_for_updated_successor(early));
                Arc::clone(early)
            } else {
                Arc::new(match transition {
                    "handoff" => {
                        let fresh = SemanticModelRuntimeCache::default();
                        old.retire_and_handoff_catalog_selection_to(&fresh);
                        fresh
                    }
                    "idle-chain" => {
                        let middle = SemanticModelRuntimeCache::default();
                        old.retire_and_handoff_catalog_selection_to(&middle);
                        let fresh = SemanticModelRuntimeCache::default();
                        middle.retire_and_handoff_catalog_selection_to(&fresh);
                        fresh
                    }
                    "construction" => {
                        let fresh = old.new_for_updated_snapshot(&old.budget);
                        old.retire_for_updated_successor(&fresh);
                        fresh
                    }
                    "unarmed" => {
                        let fresh = old.new_for_updated_snapshot(&old.budget);
                        fresh.mark_successor_unarmed();
                        fresh
                    }
                    "late-producer" => unreachable!("handled by the early successor"),
                    _ => unreachable!(),
                })
            };
            let fresh_member = &members[1];
            let running_fresh = Arc::clone(&fresh);
            let successor = threads.spawn(move || {
                let _guard = running_fresh.begin_activation();
                running_fresh.with_current_persistence_registered(
                    &CancellationToken::default(),
                    || waiting_tx.send(()).unwrap(),
                    || {
                        let result = catalog.replace_workspace_active_set(
                            "fence-scope",
                            store,
                            std::slice::from_ref(fresh_member),
                        );
                        written_tx.send(()).unwrap();
                        result
                    },
                )
            });
            waiting_rx.recv().unwrap();
            assert!(
                matches!(written_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
                "successor cannot write while an older producer is parked"
            );
            if transition == "unarmed" {
                assert!(old.retire_for_updated_successor(&fresh));
                assert!(matches!(
                    written_rx.try_recv(),
                    Err(mpsc::TryRecvError::Empty)
                ));
            }
            release_tx.send(()).unwrap();
            let old_result = stale.join().unwrap();
            if before_check {
                assert!(matches!(
                    old_result,
                    Err(crate::analyzer::semantic_model::CatalogError::Cancelled)
                ));
            } else {
                old_result.unwrap();
            }
            successor.join().unwrap().unwrap();
        });
        assert_eq!(
            old_writes.load(Ordering::SeqCst),
            usize::from(!before_check)
        );
        assert_eq!(
            store
                .semantic_pack_active_set()
                .unwrap()
                .unwrap()
                .active_set
                .members,
            vec![members[1].clone()]
        );
        let connection = catalog.connection.lock().unwrap();
        if !ephemeral {
            let mut statement = connection.prepare("SELECT manifest_digest FROM catalog_activations WHERE scope_id = 'fence-scope'").unwrap();
            let rows = statement
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(rows, vec![members[1].manifest_digest.clone()]);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a retired producer could overwrite its successor's persisted active set"
    )]
    fn persistence_handoff_orders_admitted_writes_and_refuses_retired_writes() {
        for ephemeral in [false, true] {
            for before_check in [false, true] {
                persisted_successor_fence(ephemeral, before_check, "handoff");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: an idle intermediate owner must not drop an older in-flight persistence barrier"
    )]
    fn persistence_handoff_keeps_unconsumed_ancestor_guards() {
        for ephemeral in [false, true] {
            persisted_successor_fence(ephemeral, false, "idle-chain");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: construction-time selection carry shares the predecessor persistence ordering"
    )]
    fn persistence_construction_carry_keeps_the_predecessor_guard() {
        for ephemeral in [false, true] {
            persisted_successor_fence(ephemeral, false, "construction");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a producer on a speculative successor must wait for arming and its predecessor"
    )]
    fn persistence_unarmed_successor_waits_for_responsibility_delivery() {
        for ephemeral in [false, true] {
            persisted_successor_fence(ephemeral, false, "unarmed");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a producer starting after speculative carry must be captured at final retirement"
    )]
    fn persistence_success_boundary_captures_a_late_predecessor_producer() {
        for ephemeral in [false, true] {
            persisted_successor_fence(ephemeral, false, "late-producer");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a bumped retired owner must not begin another writer"
    )]
    fn persistence_retirement_is_terminal_even_at_the_bumped_revision() {
        let cache = SemanticModelRuntimeCache::default();
        let before = cache.capture_activation_read();
        cache.retire_activation_producer();
        let revision = cache.activation_revision();
        for captured in [None, Some(revision)] {
            let (_guard, _) = cache.begin_activation_at_revision(true, captured);
            assert!(cache.activation_cancellation().is_cancelled());
            let wrote = std::cell::Cell::new(false);
            let result = cache.with_current_persistence(&CancellationToken::default(), || {
                wrote.set(true);
                Ok(())
            });
            assert!(matches!(
                result,
                Err(crate::analyzer::semantic_model::CatalogError::Cancelled)
            ));
            assert!(!wrote.get());
            assert!(before.same_activation(&cache.capture_activation_read()));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: quiescent generations accumulated unconsumed predecessor handles"
    )]
    fn persistence_quiescent_successors_do_not_accumulate_history() {
        let mut owner = SemanticModelRuntimeCache::default();
        for _ in 0..128 {
            let next = owner.new_for_updated_snapshot(&owner.budget);
            next.mark_successor_unarmed();
            assert!(owner.retire_for_updated_successor(&next));
            assert!(
                next.published
                    .lock()
                    .unwrap()
                    .persistence_predecessors
                    .is_empty()
            );
            owner = next;
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: the selection committed during a build must replace the speculative selection, while unchanged Ready remains carried"
    )]
    fn persistence_final_selection_decides_carried_ready_and_speculative_producers() {
        use crate::analyzer::packs_document::SelectedCatalogSource;
        let request = empty_selection_request();
        for changed in [false, true] {
            let old = SemanticModelRuntimeCache::default();
            let a = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
            let b = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
            let source_a = SelectedCatalogSource::runtime(&a, &request, None, None, &old.budget);
            let compiled = crate::test_support::compile_semantic_pack_fixture(
                serde_json::to_vec(&super::assumed_toolchain_tests::pack(
                    "test.carried-ready",
                    "1.0.0",
                    serde_json::json!([{}]),
                ))
                .unwrap(),
            );
            let snapshot = test_snapshot_from_compiled_pack(
                compiled,
                SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "rust".into(),
                    ecosystem: "cargo".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: vec![],
                },
                CatalogPackSourceKind::Embedded,
            );
            let read = SemanticModelActivationRead::for_test(
                Some(snapshot),
                SemanticModelOverlayStatus::Ready,
            );
            {
                let _guard = old.begin_activation();
                old.stage_catalog_source(Arc::clone(&source_a)).unwrap();
                old.complete_activation_result(read.clone()).unwrap();
            }
            let next = Arc::new(old.new_for_updated_snapshot(&old.budget));
            next.complete_activation(read.clone());
            next.mark_successor_unarmed();
            let source_b = if changed {
                let source = SelectedCatalogSource::runtime(&b, &request, None, None, &old.budget);
                let _guard = old.begin_activation();
                old.stage_catalog_source(Arc::clone(&source)).unwrap();
                old.complete_activation_result(read.clone()).unwrap();
                source
            } else {
                Arc::clone(&source_a)
            };
            let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
            let (wrote_tx, wrote_rx) = std::sync::mpsc::channel();
            std::thread::scope(|threads| {
                let running = Arc::clone(&next);
                let worker = threads.spawn(move || {
                    let (_guard, _) = running.begin_activation_with_previous(false);
                    running.with_current_persistence_registered(
                        &CancellationToken::default(),
                        || waiting_tx.send(()).unwrap(),
                        || {
                            wrote_tx.send(()).unwrap();
                            Ok(())
                        },
                    )
                });
                waiting_rx.recv().unwrap();
                assert!(matches!(
                    wrote_rx.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                ));
                assert!(old.retire_for_updated_successor(&next));
                let result = worker.join().unwrap();
                assert_eq!(result.is_ok(), !changed);
            });
            assert!(Arc::ptr_eq(
                &next.selected_catalog_source().unwrap(),
                &source_b
            ));
            if changed {
                assert!(next.current_activation_read().is_none());
            } else {
                assert!(read.same_activation(&next.capture_activation_read()));
            }
            assert!(read.same_activation(&old.capture_activation_read()));
            let recovered = SemanticModelRuntimeCache::default();
            // Recovery always clears a fresh target even when its source matches.
            {
                let mut published = recovered.published.lock().unwrap();
                published.selected_catalog_source = Some(Arc::clone(&source_b));
                published.activation_read = Some(read.clone());
            }
            next.retire_and_handoff_catalog_selection_to(&recovered);
            assert!(recovered.current_activation_read().is_none());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: queued producers could not refuse close and predecessor waits ignored cancellation"
    )]
    fn activation_gate_lifecycle_waits_are_interruptible() {
        for stop in ["drop", "close", "cancel", "parent", "deadline"] {
            let gate = Arc::new(ActivationGate::default());
            let held = gate.acquire(None, || {}).unwrap().unwrap();
            let cancel = CancellationToken::default();
            let token = match stop {
                "parent" => cancel.child(),
                "deadline" => CancellationToken::default()
                    .with_deadline(std::time::Instant::now() + std::time::Duration::from_secs(5)),
                _ => cancel.clone(),
            };
            let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
            std::thread::scope(|threads| {
                let blocked = Arc::clone(&gate);
                let waiter = threads.spawn(move || {
                    let acquire = stop == "close" || stop == "drop";
                    let result = blocked.wait(
                        Some(&token),
                        |state| state.held && (!acquire || !state.closed),
                        || {
                            waiting_tx.send(()).unwrap();
                        },
                    );
                    match result {
                        Ok(state) => {
                            assert_eq!(state.closed, stop == "close");
                            assert!(!state.held || state.closed);
                            true
                        }
                        Err(super::super::CatalogError::Cancelled) => {
                            assert!(token.is_cancelled());
                            if stop == "deadline" {
                                assert!(token.is_timed_out());
                            }
                            false
                        }
                        Err(error) => panic!("{error:?}"),
                    }
                });
                waiting_rx.recv().unwrap();
                match stop {
                    "drop" => drop(held),
                    "close" => {
                        let mut state = gate.state.lock().unwrap();
                        state.closed = true;
                        gate.changed.notify_all();
                    }
                    "cancel" | "parent" => cancel.cancel(),
                    "deadline" => {}
                    _ => unreachable!(),
                }
                assert_eq!(waiter.join().unwrap(), stop == "drop" || stop == "close");
                // In every other case the original producer is still held when
                // the wait returns; neither close nor cancellation requires it.
            });
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: unrelated updates carried observable Pending instead of committed Ready"
    )]
    fn pending_update_carries_the_settled_activation_triple() {
        use crate::analyzer::{DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = empty_selection_request();
        let config = AnalyzerConfig::default();
        let cancellation = CancellationToken::default();
        let context = || DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &cancellation,
        };
        assert!(
            workspace
                .activate_dependency_packs(&config, &[], context())
                .complete()
        );
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let settled = cache.capture_activation_read();
        assert!(matches!(
            settled.status(),
            SemanticModelOverlayStatus::Ready | SemanticModelOverlayStatus::NoModels
        ));
        let inputs: ActivationInputs = request.clone().into();
        let key =
            DependencyActivationKey::current_operation(&config, &[], &context(), &inputs, cache);
        assert!(key.is_some());
        let held = cache.begin_activation();
        assert!(matches!(
            cache.capture_activation_read().status(),
            SemanticModelOverlayStatus::Pending { .. }
        ));
        // Even staging a new overlay must retain the committed triple until
        // its own result commits; progress and staged proof are not authority.
        cache
            .publish_overlay(
                workspace.analyzer(),
                OverlayActivation {
                    request: &request,
                    rust_cargo_graph: None,
                },
                settled.snapshot().unwrap().active_models(),
                None,
                RuntimeArtifactPublication::default(),
                &cancellation,
            )
            .unwrap();
        let next = cache.new_for_updated_snapshot(&cache.budget);
        next.mark_successor_unarmed();
        cache.republish_matching_activation(
            &next,
            settled.snapshot().unwrap(),
            key.clone(),
            key,
            inputs,
        );
        assert!(settled.same_activation(&next.capture_activation_read()));
        assert!(cache.retire_for_updated_successor(&next));
        assert!(settled.same_activation(&next.capture_activation_read()));
        drop(held);
        next.invalidate_dependency_pack_state(&[]);
        let withdrawn = next.published.lock().unwrap();
        assert!(withdrawn.snapshot.is_none());
        assert!(withdrawn.settled_read.is_none());
        assert!(withdrawn.completed_dependency_activation.is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: repeated selection tokens accepted a second catalog while retaining the first recipe"
    )]
    fn repeated_transaction_selection_refuses_a_different_catalog() {
        use crate::analyzer::WorkspaceAnalyzer;
        for token_route in [false, true] {
            let workspace = WorkspaceAnalyzer::Multi(Box::default());
            let a = Arc::new(SemanticPackCatalog::open_ephemeral(Default::default()).unwrap());
            let b = Arc::new(SemanticPackCatalog::open_ephemeral(Default::default()).unwrap());
            let request = empty_selection_request();
            let cancellation = CancellationToken::default();
            let transaction = workspace.begin_semantic_model_activation_at_revision(
                workspace.semantic_model_activation_revision(),
            );
            let first = if token_route {
                transaction
                    .selection_token()
                    .acquire_active_semantic_models(Arc::clone(&a), None, &request, &cancellation)
            } else {
                transaction.acquire_active_semantic_models(&a, None, &request, &cancellation)
            };
            assert!(matches!(first, SemanticModelRuntimeOutcome::Ready { .. }));
            let cache = workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models();
            let selected = cache.selected_catalog_source().unwrap();
            let settled = cache.capture_activation_read();
            for _ in 0..2 {
                let second = if token_route {
                    transaction
                        .selection_token()
                        .acquire_active_semantic_models(
                            Arc::clone(&b),
                            None,
                            &request,
                            &cancellation,
                        )
                } else {
                    transaction.acquire_active_semantic_models(&b, None, &request, &cancellation)
                };
                assert!(
                    matches!(second, SemanticModelRuntimeOutcome::Unavailable(_)),
                    "{second:?}"
                );
                assert!(Arc::ptr_eq(
                    &selected,
                    &cache.selected_catalog_source().unwrap()
                ));
                assert!(selected.verify_selected_catalog(&a).is_ok());
                assert!(selected.verify_selected_catalog(&b).is_err());
                assert!(settled.same_activation(&cache.capture_activation_read()));
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: startup claims and worker registration could outlive close"
    )]
    fn activation_worker_slot_drains_claims_and_handles_without_waiting_for_callers() {
        for phase in ["before", "starting", "running"] {
            let gate = Arc::new(ActivationGate::default());
            let slot = SemanticModelWorkerSlot(Arc::clone(&gate));
            let caller = gate.acquire(None, || {}).unwrap().unwrap();
            if phase == "before" {
                slot.close_and_join().unwrap();
                assert!(slot.claim().is_none());
                assert!(gate.acquire(None, || {}).unwrap().is_none());
                drop(caller);
                continue;
            }
            let claim = slot.claim().unwrap();
            let store = Arc::new(
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            );
            let weak_store = Arc::downgrade(&store);
            let (park_tx, park_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mark_exited = Arc::clone(&exited);
            let worker = std::thread::spawn(move || {
                assert!(store.semantic_pack_active_set().unwrap().is_none());
                park_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                drop(store);
                mark_exited.store(true, std::sync::atomic::Ordering::Release);
            });
            park_rx.recv().unwrap();
            std::thread::scope(|threads| {
                let (register_tx, register_rx) = std::sync::mpsc::channel();
                let registering = if phase == "starting" {
                    Some(threads.spawn(move || {
                        register_rx.recv().unwrap();
                        claim.register(worker, exited).unwrap()
                    }))
                } else {
                    assert!(claim.register(worker, exited).unwrap());
                    None
                };
                let (closed_tx, closed_rx) = std::sync::mpsc::channel();
                let closing_slot = slot.clone();
                let closing = threads.spawn(move || {
                    closing_slot.close_and_join().unwrap();
                    closed_tx.send(()).unwrap();
                });
                drop(gate.wait(None, |state| !state.closed, || {}).unwrap());
                assert!(matches!(
                    closed_rx.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                ));
                assert!(weak_store.upgrade().is_some());
                if phase == "starting" {
                    register_tx.send(()).unwrap();
                }
                release_tx.send(()).unwrap();
                if let Some(registering) = registering {
                    assert!(!registering.join().unwrap());
                }
                closing.join().unwrap();
                closed_rx.recv().unwrap();
            });
            assert!(weak_store.upgrade().is_none());
            assert!(slot.claim().is_none());
            assert!(slot.reap_finished().unwrap());
            // A caller's own producer lease survives close; it was never a slot worker.
            assert!(gate.held());
            drop(caller);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: normal and cached reconciliation read and wrote active-set rows before the predecessor fence"
    )]
    fn reconciliation_routes_wait_before_their_first_store_read() {
        use crate::analyzer::semantic_model::{DurablePackSource, DurablePackSourceKind};
        use crate::analyzer::{DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        for cached in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let store: Arc<crate::analyzer::store::AnalyzerStore> = Arc::new(
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(
                    &root.path().join("active.db"),
                )
                .unwrap(),
            );
            let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
            let pack = crate::test_support::compile_semantic_pack_fixture(
                serde_json::to_vec(&super::assumed_toolchain_tests::pack(
                    "test.admitted-predecessor",
                    "1.0.0",
                    serde_json::json!([{}]),
                ))
                .unwrap(),
            );
            catalog
                .install(
                    &pack,
                    &DurablePackSource {
                        kind: DurablePackSourceKind::PreShipped,
                        source_id: "test:predecessor".into(),
                    },
                )
                .unwrap();
            let member = SemanticPackActiveReference {
                manifest_digest: pack.manifest.content_sha256.clone(),
                source_kind: SemanticPackActivationSourceKind::PreShipped,
                source_id: "test:predecessor".into(),
                workspace_produced: false,
            };
            let project_root = tempfile::tempdir().unwrap();
            let project =
                Arc::new(crate::FilesystemProject::new(project_root.path().to_owned()).unwrap());
            let old_workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                project.clone(),
                AnalyzerConfig::default(),
            )
            .unwrap();
            let fresh_workspace = WorkspaceAnalyzer::build_ephemeral_footgun_with_budget(
                project,
                AnalyzerConfig::default(),
                old_workspace.retention_budget(),
            )
            .unwrap();
            let config = AnalyzerConfig::default();
            let request = empty_selection_request();
            let live = CancellationToken::default();
            let persistence = SemanticModelActivationPersistence {
                scope_id: "reconcile-fence",
                store: &store,
            };
            let context = || DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: Some(persistence),
                activation: &request,
                limits: Default::default(),
                cancellation: &live,
            };
            assert!(
                old_workspace
                    .activate_dependency_packs(&config, &[], context())
                    .complete()
            );
            let old = old_workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models();
            let fresh = fresh_workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models();
            old.carry_catalog_selection_to(fresh);
            // Prepare a real same-generation entry on the successor, pinned
            // to the inherited descriptor. Cross-generation carry deliberately
            // has no pre-discovery key, so it would not exercise cached replay.
            {
                let transaction = fresh_workspace.begin_semantic_model_activation_at_revision(
                    fresh_workspace.semantic_model_activation_revision(),
                );
                transaction
                    .remember_catalog_source(old.selected_catalog_source().unwrap())
                    .unwrap();
                assert!(
                    transaction
                        .activate_dependency_packs_with_inputs(
                            &config,
                            &[],
                            context(),
                            None,
                            crate::analyzer::workspace::DependencyPackPublicationKind::Full,
                            None,
                            None,
                        )
                        .complete()
                );
            }
            if cached {
                let inputs: ActivationInputs = request.clone().into();
                let key = DependencyActivationKey::current_operation(
                    &config,
                    &[],
                    &context(),
                    &inputs,
                    fresh,
                );
                let published = fresh.published.lock().unwrap();
                let entry = published.completed_dependency_activation.as_ref().unwrap();
                assert!(key.is_some());
                assert!(
                    entry.1.as_ref().map(|entry| &entry.key) == key.as_ref(),
                    "cached route must be eligible before the interleaving"
                );
            }
            fresh.mark_successor_unarmed();
            let producer = old.begin_activation();
            old.with_current_persistence(&live, || {
                assert!(old.retire_for_updated_successor(fresh));
                let cancelled = CancellationToken::default();
                let worker_cancel = cancelled.clone();
                let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
                *fresh.persistence_wait_observer.lock().unwrap() = Some(Arc::new(move || {
                    waiting_tx.send(()).unwrap();
                }));
                std::thread::scope(|threads| {
                    let worker = threads.spawn(|| {
                        let outcome = if cached {
                            fresh_workspace
                                .activate_dependency_packs(
                                    &config,
                                    &[],
                                    DependencyPackWorkspaceContext {
                                        cancellation: &worker_cancel,
                                        ..context()
                                    },
                                )
                                .runtime
                                .unwrap()
                        } else {
                            acquire_active_semantic_models(
                                fresh_workspace.analyzer(),
                                &catalog,
                                Some(persistence),
                                &request,
                                &worker_cancel,
                            )
                        };
                        (
                            outcome,
                            SemanticPackCatalog::reconcile_read_attempts_for_test(),
                        )
                    });
                    waiting_rx.recv().unwrap();
                    cancelled.cancel();
                    let (outcome, reads) = worker.join().unwrap();
                    assert!(
                        matches!(outcome, SemanticModelRuntimeOutcome::Cancelled(_)),
                        "{outcome:?}"
                    );
                    assert_eq!(
                        reads, 0,
                        "the first reconciliation read must be behind the barrier: cached={cached}"
                    );
                });
                assert_eq!(
                    fresh
                        .published
                        .lock()
                        .unwrap()
                        .persistence_predecessors
                        .len(),
                    1
                );
                catalog
                    .replace_workspace_active_set(
                        "reconcile-fence",
                        store.as_ref(),
                        std::slice::from_ref(&member),
                    )
                    .map(|_| ())
            })
            .unwrap();
            drop(producer);
            assert_eq!(
                store
                    .semantic_pack_active_set()
                    .unwrap()
                    .unwrap()
                    .active_set
                    .members,
                vec![member.clone()]
            );
            let rows: Vec<String> = catalog.connection.lock().unwrap().prepare("SELECT manifest_digest FROM catalog_activations WHERE scope_id = 'reconcile-fence'").unwrap().query_map([], |row| row.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
            assert_eq!(rows, vec![member.manifest_digest]);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: cancellation must release an unarmed successor without admitting a write"
    )]
    fn unarmed_successor_cancellation_refuses_writes() {
        let fresh = SemanticModelRuntimeCache::default();
        fresh.mark_successor_unarmed();
        let cancel = CancellationToken::default();
        let worker_cancel = cancel.clone();
        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        std::thread::scope(|threads| {
            let worker = threads.spawn(|| {
                let _producer = fresh.begin_activation();
                fresh.with_current_persistence_registered::<()>(
                    &worker_cancel,
                    || waiting_tx.send(()).unwrap(),
                    || panic!("unarmed cancelled successor must never write"),
                )
            });
            waiting_rx.recv().unwrap();
            cancel.cancel();
            assert!(matches!(
                worker.join().unwrap(),
                Err(super::super::CatalogError::Cancelled)
            ));
        });
        assert!(!fresh.activation.held());
    }

    fn empty_selection_request() -> SemanticModelActivationRequest {
        SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 3),
            approximate_standard_libraries: vec![],
            evidence: vec![],
            controls: vec![],
            limits: Default::default(),
        }
    }

    use crate::analyzer::semantic_model::DependencyPackLimits;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: legacy validation observed an already admitted success before rejecting a workspace model"
    )]
    fn legacy_validation_runs_before_success_is_published() {
        use crate::analyzer::WorkspaceAnalyzer;
        use crate::analyzer::packs_document::WorkspaceActivationError;
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let a = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let b = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = empty_selection_request();
        acquire_active_semantic_models(
            workspace.analyzer(),
            &a,
            None,
            &request,
            &CancellationToken::default(),
        );
        let admitted = workspace.analyzer().active_semantic_model_snapshot();
        let transaction = workspace.begin_semantic_model_activation();
        let result = transaction.acquire_active_semantic_models_validated(
            &b,
            &request,
            &CancellationToken::default(),
            |outcome| {
                assert!(matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }));
                assert!(matches!(
                    workspace
                        .current_semantic_model_activation_read()
                        .unwrap()
                        .status(),
                    SemanticModelOverlayStatus::Pending { .. }
                ));
                assert_eq!(
                    workspace
                        .analyzer()
                        .active_semantic_model_snapshot()
                        .as_ref()
                        .map(Arc::as_ptr),
                    admitted.as_ref().map(Arc::as_ptr)
                );
                Err(WorkspaceActivationError::ShippedModels(
                    "required workspace model refused".into(),
                ))
            },
        );
        transaction.setup_failed(result.as_ref().err().unwrap());
        assert!(matches!(
            transaction.read().status(),
            SemanticModelOverlayStatus::Unavailable { .. }
        ));
        assert!(matches!(
            workspace
                .current_semantic_model_activation_read()
                .unwrap()
                .status(),
            SemanticModelOverlayStatus::Unavailable { .. }
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a subset silently replaced shared runtime inputs instead of requiring a full activation"
    )]
    fn conflicting_subset_globals_refuse_without_replacing_the_owner() {
        use crate::analyzer::DependencyPackWorkspaceContext;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("Test.java"), "class Test {}\n").unwrap();
        let config = AnalyzerConfig::default();
        let workspace =
            crate::analyzer::packs_document::tests::workspace_at(root.path(), config.clone());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let live = CancellationToken::default();
        let full = |request: &SemanticModelActivationRequest| {
            workspace.activate_dependency_packs(
                &config,
                &[],
                DependencyPackWorkspaceContext {
                    catalog: &catalog,
                    persistence: None,
                    activation: request,
                    limits: Default::default(),
                    cancellation: &live,
                },
            )
        };
        let subset = |request: &SemanticModelActivationRequest| {
            workspace.refresh_selected_dependency_packs(
                &config,
                &[],
                DependencyPackWorkspaceContext {
                    catalog: &catalog,
                    persistence: None,
                    activation: request,
                    limits: Default::default(),
                    cancellation: &live,
                },
            )
        };
        for field in ["runtime limits", "version", "controls"] {
            let request = empty_selection_request();
            let initial = full(&request);
            assert!(!matches!(
                initial.runtime,
                Some(
                    SemanticModelRuntimeOutcome::Unavailable(_)
                        | SemanticModelRuntimeOutcome::Cancelled(_)
                )
            ));
            let before = workspace.current_semantic_model_activation_read().unwrap();
            let mut changed = request.clone();
            match field {
                "runtime limits" => changed.limits.max_explanations += 1,
                "version" => changed.bifrost_version.patch += 1,
                "controls" => changed.controls.push(SemanticModelActivationControl {
                    scope: SemanticModelControlScope::Workspace,
                    action: SemanticModelControlAction::Disable,
                    selector: SemanticModelPackSelector {
                        pack_id: "test.unselected".into(),
                        version: None,
                        manifest_digest: None,
                    },
                }),
                _ => unreachable!(),
            }
            let refused = subset(&changed);
            let Some(SemanticModelRuntimeOutcome::Unavailable(report)) = refused.runtime else {
                panic!("conflicting {field} must be refused");
            };
            let reason = report
                .explanations
                .iter()
                .map(|entry| entry.reason.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                reason.contains(field) && reason.contains("FULL"),
                "{reason}"
            );
            assert!(
                before
                    .same_activation(&workspace.current_semantic_model_activation_read().unwrap())
            );
            let replaced = full(&changed);
            assert!(!matches!(
                replaced.runtime,
                Some(
                    SemanticModelRuntimeOutcome::Unavailable(_)
                        | SemanticModelRuntimeOutcome::Cancelled(_)
                )
            ));
            assert!(!matches!(
                workspace
                    .current_semantic_model_activation_read()
                    .unwrap()
                    .status(),
                SemanticModelOverlayStatus::Unavailable { .. }
                    | SemanticModelOverlayStatus::Pending { .. }
            ));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: subset persistence changed the committed store/scope or a full activation bypassed immutable host authority"
    )]
    fn binding_refusals_keep_persistence_and_host_authority_explicit() {
        use crate::analyzer::DependencyPackWorkspaceContext;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("Test.java"), "class Test {}\n").unwrap();
        let config = AnalyzerConfig::default();
        let workspace =
            crate::analyzer::packs_document::tests::workspace_at(root.path(), config.clone());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let store_a: Arc<crate::analyzer::store::AnalyzerStore> = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
        );
        let store_b: Arc<crate::analyzer::store::AnalyzerStore> = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
        );
        let request = empty_selection_request();
        let live = CancellationToken::default();
        let full = |store, scope| {
            workspace.activate_dependency_packs(
                &config,
                &[],
                DependencyPackWorkspaceContext {
                    catalog: &catalog,
                    persistence: Some(SemanticModelActivationPersistence {
                        store,
                        scope_id: scope,
                    }),
                    activation: &request,
                    limits: Default::default(),
                    cancellation: &live,
                },
            )
        };
        for (store, scope) in [(&store_a, "different-scope"), (&store_b, "committed-scope")] {
            full(&store_a, "committed-scope");
            let before = workspace.current_semantic_model_activation_read().unwrap();
            let refused = workspace.refresh_selected_dependency_packs(
                &config,
                &[],
                DependencyPackWorkspaceContext {
                    catalog: &catalog,
                    persistence: Some(SemanticModelActivationPersistence {
                        store,
                        scope_id: scope,
                    }),
                    activation: &request,
                    limits: Default::default(),
                    cancellation: &live,
                },
            );
            let Some(SemanticModelRuntimeOutcome::Unavailable(report)) = refused.runtime else {
                panic!("persistence mismatch must be refused");
            };
            let reason = report
                .explanations
                .iter()
                .map(|entry| entry.reason.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                reason.contains("store/scope")
                    && reason.contains("committed-scope")
                    && reason.contains("FULL"),
                "{reason}"
            );
            assert!(
                before
                    .same_activation(&workspace.current_semantic_model_activation_read().unwrap())
            );
            let changed = full(store, scope);
            assert!(!matches!(
                changed.runtime,
                Some(
                    SemanticModelRuntimeOutcome::Unavailable(_)
                        | SemanticModelRuntimeOutcome::Cancelled(_)
                )
            ));
        }
        let before = workspace.current_semantic_model_activation_read().unwrap();
        let mut other = request.clone();
        other.host_activation = crate::analyzer::semantic_model::HostActivationContext::from_inventory(
            crate::analyzer::semantic_model::VerifiedFirstPartyReleaseInventory::compiled_default().unwrap(), workspace.retention_budget()).unwrap();
        for subset in [true, false] {
            let context = DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &other,
                limits: Default::default(),
                cancellation: &live,
            };
            let refused = if subset {
                workspace.refresh_selected_dependency_packs(&config, &[], context)
            } else {
                workspace.activate_dependency_packs(&config, &[], context)
            };
            let Some(SemanticModelRuntimeOutcome::Unavailable(report)) = refused.runtime else {
                panic!("bound host authority must not change");
            };
            let reason = report
                .explanations
                .iter()
                .map(|entry| entry.reason.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                reason.contains("host")
                    && reason.contains("new_manual_persisted_with_host_activation_context"),
                "{reason}"
            );
            assert!(
                before
                    .same_activation(&workspace.current_semantic_model_activation_read().unwrap())
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: activation reuse polled cancellation while holding its subscriber's publication mutex"
    )]
    fn reuse_polls_cancellation_without_holding_the_publication_mutex() {
        use crate::analyzer::DependencyPackWorkspaceContext;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("Test.java"), "class Test {}\n").unwrap();
        let workspace = crate::analyzer::packs_document::tests::workspace_at(
            root.path(),
            AnalyzerConfig::default(),
        );
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = empty_selection_request();
        let config = AnalyzerConfig::default();
        let live = CancellationToken::default();
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: Default::default(),
            cancellation: &live,
        };
        let first = workspace.activate_dependency_packs(&config, &[], context);
        assert!(first.complete());
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let key = DependencyActivationKey::current_operation(
            &config,
            &[],
            &context,
            &request.clone().into(),
            cache,
        )
        .unwrap();
        for timeout in [false, true] {
            let token = if timeout {
                CancellationToken::timeout_after_checks_for_test(1)
            } else {
                CancellationToken::cancel_after_checks_for_test(1)
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let published = Arc::clone(&cache.published);
            let _registration = token.register_cancel_wake(move || {
                tx.send(published.try_lock().is_ok()).unwrap();
            });
            assert!(
                catalog
                    .with_activation_publication(|receipt| cache.reuse_dependency_activation(
                        catalog.root(),
                        receipt,
                        Some(&key),
                        &token,
                        workspace.analyzer(),
                        &catalog,
                        &[],
                        |_| panic!("cancelled reuse must not republish")
                    ))
                    .unwrap()
                    .is_none()
            );
            assert!(
                rx.recv().unwrap(),
                "cancel notification must run outside publication mutex"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a deadline on another clone stranded an unbounded owner waiter"
    )]
    fn owner_wait_wakes_for_a_shared_clones_deadline() {
        let cache = SemanticModelRuntimeCache::default();
        let _producer = cache.begin_activation();
        let observed = cache.activation_observation();
        let unbounded = CancellationToken::default();
        let expired = unbounded.clone().with_timeout(std::time::Duration::ZERO);
        let (registered_tx, registered_rx) = std::sync::mpsc::channel();
        let (returned_tx, returned_rx) = std::sync::mpsc::channel();
        std::thread::scope(|threads| {
            let waiter = threads.spawn(|| {
                let result = cache.wait_for_activation_change_registered(
                    &observed,
                    Some(&unbounded),
                    || {
                        registered_tx.send(()).unwrap();
                    },
                );
                returned_tx.send(result).unwrap();
            });
            registered_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            drop(cache.published.lock().unwrap());
            assert!(expired.is_cancelled());
            let returned = returned_rx.recv_timeout(std::time::Duration::from_secs(5));
            if returned.is_err() {
                cache.retire_activation_producer();
            }
            waiter.join().unwrap();
            assert_eq!(returned.unwrap(), SemanticModelActivationWake::Cancelled);
        });
        assert!(unbounded.is_timed_out());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: pre-cancelled public dependency and Python entry points changed the owner or panicked"
    )]
    fn cancelled_public_activation_preserves_read_and_python_ecosystem() {
        use crate::analyzer::{DependencyPackWorkspaceContext, WorkspaceAnalyzer};
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = empty_selection_request();
        assert!(matches!(
            acquire_active_semantic_models(
                workspace.analyzer(),
                &catalog,
                None,
                &request,
                &CancellationToken::default()
            ),
            SemanticModelRuntimeOutcome::Ready { .. }
        ));
        let before = workspace.current_semantic_model_activation_read().unwrap();
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let context = || DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: DependencyPackLimits::default(),
            cancellation: &cancelled,
        };
        let config = AnalyzerConfig::default();
        let full = workspace.activate_dependency_packs(
            &config,
            &[DependencyPackEcosystem::Python],
            context(),
        );
        assert!(matches!(
            full.runtime,
            Some(SemanticModelRuntimeOutcome::Cancelled(_))
        ));
        assert_eq!(full.ecosystems.len(), 1);
        assert!(full.ecosystems[0].discovery.cancelled);
        assert!(
            before.same_activation(&workspace.current_semantic_model_activation_read().unwrap())
        );
        let installed = workspace.activate_installed_dependency_packs(
            &config,
            &[DependencyPackEcosystem::Python],
            context(),
        );
        assert!(matches!(
            installed.outcome.runtime,
            Some(SemanticModelRuntimeOutcome::Cancelled(_))
        ));
        assert!(
            before.same_activation(&workspace.current_semantic_model_activation_read().unwrap())
        );
        let python = workspace.activate_python_environment_packs(&config, context());
        assert!(python.discovery.cancelled);
        assert!(matches!(
            python.runtime,
            Some(SemanticModelRuntimeOutcome::Cancelled(_))
        ));
        let raw = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &cancelled,
        );
        assert!(matches!(raw, SemanticModelRuntimeOutcome::Cancelled(_)));
        assert!(
            before.same_activation(&workspace.current_semantic_model_activation_read().unwrap())
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: cancelling a staged catalog switch committed its recipe beside the previous catalog's models"
    )]
    fn cancelled_catalog_switch_restores_exact_committed_read_and_recipe() {
        use crate::analyzer::WorkspaceAnalyzer;
        use crate::analyzer::packs_document::{
            WorkspaceActivationSources, WorkspaceActivationUpdateSource,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let a = Arc::new(SemanticPackCatalog::open_ephemeral(Default::default()).unwrap());
        let b = Arc::new(SemanticPackCatalog::open_ephemeral(Default::default()).unwrap());
        let request = empty_selection_request();
        acquire_active_semantic_models(
            workspace.analyzer(),
            &a,
            None,
            &request,
            &CancellationToken::default(),
        );
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let original_read = workspace.current_semantic_model_activation_read().unwrap();
        let original_source = cache.selected_catalog_source().unwrap();
        let transaction = workspace.begin_semantic_model_activation();
        transaction
            .record_explicit_workspace_selection(
                &b,
                WorkspaceActivationSources {
                    catalog_root: b.root(),
                    workspace_model_root: None,
                    config: None,
                    intrinsic_shipped_models: false,
                },
                &[],
                &request,
            )
            .unwrap();
        transaction
            .retain_catalog_capability(Arc::new(
                WorkspaceActivationUpdateSource::new(
                    Arc::clone(&b),
                    vec![],
                    None,
                    workspace.retention_budget(),
                )
                .unwrap(),
            ))
            .unwrap();
        transaction.begin_selection();
        transaction.record_semantic_model_activation_progress(
            SemanticModelWarmStage::ActivatingConfiguredPacks,
            &[],
            None,
        );
        assert!(matches!(
            workspace
                .current_semantic_model_activation_read()
                .unwrap()
                .status(),
            SemanticModelOverlayStatus::Pending { .. }
        ));
        assert!(Arc::ptr_eq(
            &cache.selected_catalog_source().unwrap(),
            &original_source
        ));
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        assert!(matches!(
            transaction.acquire_active_semantic_models(&b, None, &request, &cancelled),
            SemanticModelRuntimeOutcome::Cancelled(_)
        ));
        assert!(
            original_read
                .same_activation(&workspace.current_semantic_model_activation_read().unwrap())
        );
        assert!(
            matches!(
                transaction.read().status(),
                SemanticModelOverlayStatus::Unavailable { .. }
            ),
            "the caller receives its own cancellation refusal"
        );
        assert!(Arc::ptr_eq(
            &cache.selected_catalog_source().unwrap(),
            &original_source
        ));
        let published = cache.published.lock().unwrap();
        assert!(published.staged.is_none());
        assert!(published.staged_catalog_source.is_none());
        assert!(published.staged_catalog_capability.is_none());
        drop(published);
        assert!(matches!(
            transaction.acquire_active_semantic_models(
                &b,
                None,
                &request,
                &CancellationToken::default()
            ),
            SemanticModelRuntimeOutcome::Ready { .. }
        ));
        assert!(
            !Arc::ptr_eq(&cache.selected_catalog_source().unwrap(), &original_source),
            "a live retry must stage its own recipe after cancellation discarded the previous staging"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: failed installation and unwinding retained an uncommitted catalog capability"
    )]
    fn failed_install_and_unwind_clear_staged_capability() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("main.rs"), "pub struct Test;\n").unwrap();
        let models = root
            .path()
            .join(crate::analyzer::semantic_model::WORKSPACE_SEMANTIC_MODEL_DIRECTORY);
        std::fs::create_dir_all(&models).unwrap();
        std::fs::write(models.join("broken.json"), "not valid json").unwrap();
        let workspace = crate::analyzer::packs_document::tests::workspace_at(
            root.path(),
            AnalyzerConfig::default(),
        );
        let catalog = Arc::new(SemanticPackCatalog::open_ephemeral(Default::default()).unwrap());
        let transaction = workspace.begin_semantic_model_activation();
        let prepared = transaction
            .prepare_initial_catalog_source(
                Arc::clone(&catalog),
                &AnalyzerConfig::default(),
                crate::analyzer::packs_document::WorkspaceActivationSources {
                    catalog_root: root.path(),
                    workspace_model_root: Some(root.path()),
                    config: None,
                    intrinsic_shipped_models: false,
                },
                None,
            )
            .unwrap();
        assert!(matches!(
            prepared.install(),
            Err(crate::analyzer::packs_document::WorkspaceActivationError::WorkspaceModels(_))
        ));
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        {
            let published = cache.published.lock().unwrap();
            assert!(published.staged_catalog_source.is_none());
            assert!(published.staged_catalog_capability.is_none());
            assert!(
                published.selected_catalog_capability.is_some(),
                "a committed failure remains repairable"
            );
        }
        drop(transaction);
        let current = workspace.selected_catalog_capability().unwrap();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let transaction = workspace.begin_semantic_model_activation();
                transaction
                    .retain_catalog_capability(Arc::clone(&current))
                    .unwrap();
                panic!("injected uncommitted preparation unwind");
            }))
            .is_err()
        );
        let published = cache.published.lock().unwrap();
        assert!(published.staged_catalog_capability.is_none());
        assert!(Arc::ptr_eq(
            published.selected_catalog_capability.as_ref().unwrap(),
            &current
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a live explicit producer must not strand cancellation behind its mutex"
    )]
    fn owner_wait_wakes_for_explicit_and_parent_cancellation_without_deadline() {
        for parent_cancel in [false, true] {
            let cache = SemanticModelRuntimeCache::default();
            let _producer = cache.begin_activation();
            let observed = cache.activation_observation();
            let parent = CancellationToken::default();
            let request = if parent_cancel {
                parent.child()
            } else {
                parent.clone()
            };
            let (registered_tx, registered_rx) = std::sync::mpsc::channel();
            std::thread::scope(|threads| {
                let waiter = threads.spawn(|| {
                    cache.wait_for_activation_change_registered(&observed, Some(&request), || {
                        registered_tx.send(()).unwrap()
                    })
                });
                registered_rx.recv().unwrap();
                parent.cancel();
                assert_eq!(
                    waiter.join().unwrap(),
                    SemanticModelActivationWake::Cancelled
                );
            });
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: polling a failpoint under the publication mutex reentered its cancellation waker"
    )]
    fn owner_wait_observes_polled_failpoints_without_reentrant_wake() {
        for timeout in [false, true] {
            for parent_chain in 0..3 {
                let cache = SemanticModelRuntimeCache::default();
                let _producer = cache.begin_activation();
                let observed = cache.activation_observation();
                let failpoint = if timeout {
                    CancellationToken::timeout_after_checks_for_test(1)
                } else {
                    CancellationToken::cancel_after_checks_for_test(1)
                };
                let request = match parent_chain {
                    0 => failpoint.clone(),
                    1 => failpoint.child(),
                    2 => CancellationToken::default().combined_with(&failpoint),
                    _ => unreachable!(),
                };
                assert_eq!(
                    cache.wait_for_activation_change(&observed, Some(&request)),
                    SemanticModelActivationWake::Cancelled
                );
                assert_eq!(request.is_timed_out(), timeout);
                assert!(cache.activation_observation().producer_live);
                assert!(!cache.activation_cancellation().is_cancelled());
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a failpoint tripped by another thread left an owner waiter asleep"
    )]
    fn owner_wait_wakes_when_another_thread_trips_a_shared_failpoint() {
        for timeout in [false, true] {
            for parent_chain in 0..3 {
                let cache = SemanticModelRuntimeCache::default();
                let _producer = cache.begin_activation();
                let observed = cache.activation_observation();
                let failpoint = if timeout {
                    CancellationToken::timeout_after_checks_for_test(2)
                } else {
                    CancellationToken::cancel_after_checks_for_test(2)
                };
                let request = match parent_chain {
                    0 => failpoint.clone(),
                    1 => failpoint.child(),
                    2 => CancellationToken::default().combined_with(&failpoint),
                    _ => unreachable!(),
                };
                let (registered_tx, registered_rx) = std::sync::mpsc::channel();
                let (returned_tx, returned_rx) = std::sync::mpsc::channel();
                std::thread::scope(|threads| {
                    let waiter = threads.spawn(|| {
                        let result = cache.wait_for_activation_change_registered(
                            &observed,
                            Some(&request),
                            || {
                                registered_tx.send(()).unwrap();
                            },
                        );
                        returned_tx.send(result).unwrap();
                    });
                    registered_rx
                        .recv_timeout(std::time::Duration::from_secs(10))
                        .unwrap();
                    // Taking the predicate lock proves the waiter has released it
                    // to wait; there is no timeout or producer publication to wake it.
                    drop(cache.published.lock().unwrap());
                    assert!(failpoint.is_cancelled());
                    let returned = returned_rx.recv_timeout(std::time::Duration::from_secs(5));
                    if returned.is_err() {
                        cache.retire_activation_producer();
                    }
                    waiter.join().unwrap();
                    assert_eq!(returned.unwrap(), SemanticModelActivationWake::Cancelled);
                });
                assert_eq!(request.is_timed_out(), timeout);
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: cancellation between registration and predicate checking must not lose its wake"
    )]
    fn owner_cancel_racing_registration_loses_no_wake() {
        let cache = SemanticModelRuntimeCache::default();
        let _producer = cache.begin_activation();
        let observed = cache.activation_observation();
        let token = CancellationToken::default();
        let (registered_tx, registered_rx) = std::sync::mpsc::channel();
        let (cancelled_tx, cancelled_rx) = std::sync::mpsc::channel();
        // This callback runs first, after cancel set its flag but before the
        // owner waker can acquire the still-held publication mutex.
        let _first = token.register_cancel_wake(move || cancelled_tx.send(()).unwrap());
        let cancelling = token.clone();
        std::thread::scope(|threads| {
            let cache_ref = &cache;
            let waiter = threads.spawn(move || {
                cache_ref.wait_for_activation_change_registered(&observed, Some(&token), || {
                    registered_tx.send(()).unwrap();
                    cancelled_rx.recv().unwrap();
                })
            });
            registered_rx.recv().unwrap();
            let cancel = threads.spawn(move || cancelling.cancel());
            // Cancellation's callback will block until predicate checking lets
            // go of the publication mutex. It holds no registry lock meanwhile.
            assert_eq!(
                waiter.join().unwrap(),
                SemanticModelActivationWake::Cancelled
            );
            cancel.join().unwrap();
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: retirement must release registered owner waiters while the producer mutex stays held"
    )]
    fn owner_retirement_wakes_without_waiting_for_producer() {
        let cache = SemanticModelRuntimeCache::default();
        let _producer = cache.begin_activation();
        let observed = cache.activation_observation();
        let token = cache.activation_cancellation();
        let (registered_tx, registered_rx) = std::sync::mpsc::channel();
        std::thread::scope(|threads| {
            let waiter = threads.spawn(|| {
                cache.wait_for_activation_change_registered(&observed, Some(&token), || {
                    registered_tx.send(()).unwrap()
                })
            });
            registered_rx.recv().unwrap();
            cache.retire_activation_producer();
            assert!(matches!(
                waiter.join().unwrap(),
                SemanticModelActivationWake::Retired | SemanticModelActivationWake::Cancelled
            ));
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a carried catalog recipe was hidden by a fresh model-free default Read"
    )]
    fn construction_carry_retires_only_unselected_default_read() {
        use crate::analyzer::WorkspaceAnalyzer;
        use crate::analyzer::semantic_model::{
            HostActivationContext, SemanticModelActivationReadSource,
        };
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 3),
            approximate_standard_libraries: vec![],
            evidence: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        let outcome = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &CancellationToken::default(),
        );
        assert!(matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }));
        let caches = workspace.analyzer().snapshot_caches().unwrap();
        let old = caches.semantic_models();
        let budget = workspace.retention_budget();
        let next = SemanticModelRuntimeCache::new(budget);
        let original_default = next.current_activation_read().unwrap();
        old.carry_catalog_selection_to(&next);
        assert!(next.selected_catalog_source().is_some());
        assert!(next.current_activation_read().is_none());
        assert_eq!(
            original_default.source(),
            SemanticModelActivationReadSource::NotSelected
        );
        assert_eq!(
            original_default.status(),
            &SemanticModelOverlayStatus::NoModels
        );
        // Real decisions on the new owner are never overwritten by carry,
        // including Activation-source NoModels with exactly the same status.
        let no_models =
            SemanticModelActivationRead::reduce(SemanticModelActivationInput::Runtime {
                ecosystems: &[],
                runtime: None,
            });
        assert_eq!(
            no_models.source(),
            SemanticModelActivationReadSource::Activation
        );
        let ready = old.current_activation_read().unwrap();
        for read in [no_models, ready] {
            next.complete_activation(read.clone());
            old.carry_catalog_selection_to(&next);
            assert!(
                next.current_activation_read()
                    .unwrap()
                    .same_activation(&read)
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a query recaptured current activation status beside its older frozen snapshot"
    )]
    fn activation_and_snapshot_stay_together_when_the_owner_advances_mid_query() {
        use crate::analyzer::semantic_model::{
            CatalogOptions, HostActivationContext, SemanticModelActivationReadSource,
        };
        use crate::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let analyzer = workspace.analyzer();
        let old_read = captured_activation(analyzer);
        let old_scope = AnalyzerQueryScope::with_semantic_model_activation_read(analyzer, old_read);
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 3),
            approximate_standard_libraries: Vec::new(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    acquire_active_semantic_models(
                        analyzer,
                        &catalog,
                        None,
                        &request,
                        &CancellationToken::default(),
                    );
                    workspace.record_semantic_model_activation_failure(
                        "the next activation failed".into(),
                    );
                })
                .join()
                .unwrap();
        });
        let inside = captured_activation(analyzer);
        assert_eq!(
            inside.source(),
            SemanticModelActivationReadSource::NotSelected
        );
        assert_eq!(inside.status(), &SemanticModelOverlayStatus::NoModels);
        assert!(inside.snapshot().is_none());
        assert!(analyzer.active_semantic_model_snapshot().is_none());
        let current = workspace.current_semantic_model_activation_read().unwrap();
        assert!(matches!(
            current.status(),
            SemanticModelOverlayStatus::Unavailable { .. }
        ));
        assert!(current.snapshot().is_some());
        drop(old_scope);
        let new_scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            analyzer,
            captured_activation(analyzer),
        );
        let next = captured_activation(analyzer);
        assert!(matches!(
            next.status(),
            SemanticModelOverlayStatus::Unavailable { .. }
        ));
        assert!(Arc::ptr_eq(
            next.snapshot().unwrap(),
            current.snapshot().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &analyzer.active_semantic_model_snapshot().unwrap(),
            current.snapshot().unwrap()
        ));
        drop(new_scope);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: eager test acquisition published a snapshot without settling its paired owner Read"
    )]
    fn eager_acquisition_settles_the_read_outside_an_older_query_scope() {
        use crate::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let analyzer = workspace.analyzer();
        let scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            analyzer,
            captured_activation(analyzer),
        );
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 3),
            approximate_standard_libraries: vec![],
            evidence: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        let outcome = acquire_eager_semantic_models_for_test(
            analyzer,
            &catalog,
            &request,
            &CancellationToken::default(),
        );
        assert!(matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }));
        assert!(captured_activation(analyzer).snapshot().is_none());
        let settled = workspace.current_semantic_model_activation_read().unwrap();
        assert!(settled.snapshot().is_some());
        assert_eq!(
            settled.source(),
            crate::analyzer::semantic_model::SemanticModelActivationReadSource::Activation
        );
        assert!(!matches!(
            settled.status(),
            SemanticModelOverlayStatus::Pending { .. }
        ));
        drop(scope);
        assert!(captured_activation(analyzer).same_activation(&settled));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: repeated captures of one unpublished owner minted incompatible Pending identities"
    )]
    fn unpublished_captures_share_only_the_same_owner_and_revision() {
        let budget = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        let owner =
            SemanticModelRuntimeCache::new_with_host_binding(&budget, Default::default(), None);
        let other =
            SemanticModelRuntimeCache::new_with_host_binding(&budget, Default::default(), None);
        let first = owner.capture_activation_read();
        assert!(first.same_activation(&owner.capture_activation_read()));
        assert!(
            !first.same_activation(&other.capture_activation_read()),
            "independent regions in one budget are distinct owners"
        );
        assert!(
            owner.current_activation_read().is_none(),
            "capture does not publish a false Pending selection"
        );
        assert!(matches!(
            first.status(),
            SemanticModelOverlayStatus::Pending { .. }
        ));
        owner.invalidate_dependency_pack_state(&[Language::Java]);
        let next = owner.capture_activation_read();
        assert!(!first.same_activation(&next));
        assert!(next.same_activation(&owner.capture_activation_read()));
        owner.mark_activation_pending();
        assert!(
            !next.same_activation(&owner.capture_activation_read()),
            "withdrawal advances the same publication revision"
        );
        assert!(owner.current_activation_read().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: runtime selected-source replay discarded pinned caller dependency discovery evidence"
    )]
    fn runtime_selected_replay_preserves_caller_dependency_evidence() {
        use crate::analyzer::semantic_model::{
            DependencyDiscoveryEvidence, DependencyDiscoveryOutcome,
        };
        use crate::analyzer::{DependencyPackEcosystem, WorkspaceAnalyzer};
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 3),
            approximate_standard_libraries: vec![],
            evidence: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        let cancellation = CancellationToken::default();
        let discovery = DependencyDiscoveryOutcome::generation_listing_unavailable(&cancellation);
        let evidence = DependencyDiscoveryEvidence::from_outcome(&discovery);
        assert!(evidence.truncated());
        let publications = [(vec![Language::Go].into_boxed_slice(), evidence.clone())];
        let outcome = acquire_active_semantic_models_with_evidence(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            Some(&publications),
            &cancellation,
        );
        assert!(matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }));
        assert_eq!(
            workspace
                .analyzer()
                .peek_dependency_discovery_evidence(Language::Go)
                .as_deref(),
            Some(&evidence)
        );
        workspace.invalidate_dependency_pack_state(&[DependencyPackEcosystem::Go]);
        assert!(
            workspace
                .analyzer()
                .peek_dependency_discovery_evidence(Language::Go)
                .is_none()
        );
        workspace
            .refresh_selected_catalog_source(None, None)
            .unwrap();
        assert_eq!(
            workspace
                .analyzer()
                .peek_dependency_discovery_evidence(Language::Go)
                .as_deref(),
            Some(&evidence)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: invalidation waited on a live producer and allowed its old publication to reappear"
    )]
    fn invalidation_refuses_a_running_producer_without_waiting_for_it() {
        use crate::analyzer::{DependencyPackEcosystem, WorkspaceAnalyzer};
        use std::sync::mpsc;
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 3),
            approximate_standard_libraries: vec![],
            evidence: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &CancellationToken::default(),
        );
        let staged = cache.published.lock().unwrap().data.clone();
        assert!(staged.snapshot.is_some());
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (invalidated_tx, invalidated_rx) = mpsc::channel();
        let workspace = &workspace;
        std::thread::scope(|threads| {
            let producer = threads.spawn(move || {
                let _guard = cache.begin_activation();
                let cancellation = cache.activation_cancellation();
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                assert!(cancellation.is_cancelled());
                cache.published.lock().unwrap().staged = Some(staged);
                cache.complete_activation_result(SemanticModelActivationRead::not_selected())
            });
            started_rx.recv().unwrap();
            let invalidator = threads.spawn(move || {
                workspace.invalidate_dependency_pack_state(&[DependencyPackEcosystem::Jvm]);
                invalidated_tx.send(()).unwrap();
            });
            let returned = invalidated_rx.recv_timeout(std::time::Duration::from_secs(180));
            // Release on failure too, so a regression never leaves a scoped
            // producer parked while the test reports its ordering failure.
            release_tx.send(()).unwrap();
            invalidator.join().unwrap();
            let stale = producer.join().unwrap();
            assert!(
                returned.is_ok(),
                "invalidation waited for the held producer"
            );
            assert!(stale.is_err(), "the superseded producer must not commit");
        });
        assert!(workspace.current_semantic_model_activation_read().is_none());
        assert!(
            cache.snapshot().is_none(),
            "the stale prospective snapshot must stay private"
        );
        let (outcome, read) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &request,
            &CancellationToken::default(),
        );
        assert!(matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }));
        assert!(read.snapshot().is_some());
        assert!(read.same_activation(&workspace.current_semantic_model_activation_read().unwrap()));
    }

    #[test]
    fn invalidating_known_absence_does_not_certify_unknown_as_empty() {
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let cache = SemanticModelRuntimeCache::new(&budget);
        assert!(matches!(
            cache.overlay_read(None),
            SemanticModelOverlayRead::NotSelected
        ));
        cache.invalidate_dependency_pack_state(&[Language::Java]);
        assert!(matches!(
            cache.overlay_read(None),
            SemanticModelOverlayRead::Pending(_)
        ));
        let _producer = cache.begin_activation();
        cache.select_no_models_in_activation(None).unwrap();
        assert!(matches!(
            cache.overlay_read(None),
            SemanticModelOverlayRead::NotSelected
        ));
    }

    #[test]
    fn an_empty_workspace_has_the_same_activation_owner() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let project: Arc<dyn crate::analyzer::Project> =
            Arc::new(crate::analyzer::FilesystemProject::new(root).unwrap());
        let workspace = crate::analyzer::WorkspaceAnalyzer::Empty(
            crate::analyzer::workspace::EmptyAnalyzer::new(project),
        );
        assert_eq!(
            captured_activation(workspace.analyzer()).status(),
            &SemanticModelOverlayStatus::NoModels
        );
        workspace.request_semantic_model_activation();
        assert!(matches!(
            captured_activation(workspace.analyzer()).status(),
            SemanticModelOverlayStatus::Pending { .. }
        ));
        workspace.select_no_semantic_models();
        assert_eq!(
            captured_activation(workspace.analyzer()).status(),
            &SemanticModelOverlayStatus::NoModels
        );
    }

    #[test]
    fn captured_activation_metadata_stays_charged_until_the_last_reader_drops() {
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let cache = SemanticModelRuntimeCache::new(&budget);
        let baseline = budget.accounted_bytes();
        let reason = "old activation failure ".repeat(1024);
        let reason_bytes = reason.len() as u64;
        let old = cache.complete_activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::Unavailable {
                reason,
                budget: None,
            },
        ));
        let reader = old.clone();
        drop(old);
        cache.complete_activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        ));
        assert!(budget.accounted_bytes() >= baseline + reason_bytes);
        drop(reader);
        assert_eq!(budget.accounted_bytes(), baseline);
    }

    fn captured_activation(analyzer: &dyn IAnalyzer) -> SemanticModelActivationRead {
        match super::super::SemanticModelInput::capture(analyzer) {
            super::super::SemanticModelInput::Activation(read) => read,
            super::super::SemanticModelInput::ModelFree => {
                panic!("this fixture asks about activation")
            }
        }
    }

    fn ecosystem_outcome(discovery: DependencyDiscoveryOutcome) -> DependencyPackEcosystemOutcome {
        DependencyPackEcosystemOutcome {
            ecosystem: DependencyPackEcosystem::Npm,
            discovery,
            preparation: None,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13182: failed preparation with no runtime was reported as no models"
    )]
    fn a_missing_runtime_with_failed_preparation_is_unavailable() {
        use crate::analyzer::semantic_model::dependency::{
            DependencyPackPreparationOutcome, DependencyPreparationFailure,
            DependencyPreparationFailureCause,
        };
        let mut outcome = ecosystem_outcome(DependencyDiscoveryOutcome::complete(Vec::new()));
        outcome.preparation = Some(DependencyPackPreparationOutcome {
            jdk_alias_outcomes: Default::default(),
            failures: vec![DependencyPreparationFailure {
                dependency_id: "declared".to_owned(),
                cause: DependencyPreparationFailureCause::ProducerFailed,
            }],
            packs: Vec::new(),
            installed_packs: Vec::new(),
            evidence: Vec::new(),
            diagnostics: Vec::new(),
            suppressed_diagnostics: Default::default(),
            complete: false,
            cancelled: false,
            profile: Default::default(),
        });
        let read = SemanticModelActivationRead::reduce(SemanticModelActivationInput::Runtime {
            ecosystems: &[outcome],
            runtime: None,
        });
        assert!(
            matches!(read.status(), SemanticModelOverlayStatus::Unavailable { reason, .. } if reason.contains("npm preparation") && reason.contains("ProducerFailed"))
        );
    }

    /// `publish_dependency_pack_activation` returns no runtime both when
    /// discovery finished with nothing to publish and when discovery was cut
    /// short, because both leave the dependency set empty. Only the first is
    /// "no models".
    #[test]
    fn a_missing_runtime_is_no_models_only_when_discovery_finished() {
        let status = |outcome: DependencyDiscoveryOutcome| {
            SemanticModelActivationRead::reduce(SemanticModelActivationInput::Runtime {
                ecosystems: &[ecosystem_outcome(outcome)],
                runtime: None,
            })
            .into_parts()
            .1
        };
        assert_eq!(
            status(DependencyDiscoveryOutcome::complete(Vec::new())),
            SemanticModelOverlayStatus::NoModels
        );
        let incomplete = status(DependencyDiscoveryOutcome::generation_listing_unavailable(
            &CancellationToken::default(),
        ));
        let SemanticModelOverlayStatus::Unavailable { reason, .. } = incomplete else {
            panic!("incomplete discovery is not NoModels: {incomplete:?}");
        };
        assert!(
            reason.contains("npm") && reason.contains("GenerationListingUnavailable"),
            "{reason}"
        );
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let cancelled_status = status(DependencyDiscoveryOutcome::generation_listing_unavailable(
            &cancelled,
        ));
        assert!(
            matches!(&cancelled_status, SemanticModelOverlayStatus::Unavailable { reason, .. } if reason.contains("cancelled")),
            "{cancelled_status:?}"
        );
    }

    /// An absent publication is `NoModels` only when the analyzer proves no
    /// models were selected; selected-but-unpublished stays pending.
    #[test]
    fn a_detached_capture_never_turns_pending_into_no_models() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let _language = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Java,
        ]);
        std::fs::write(root.join("Main.java"), "class Main {}\n").unwrap();
        let workspace =
            crate::analyzer::packs_document::tests::workspace_at(&root, AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let control = captured_activation(analyzer);
        assert_eq!(control.status(), &SemanticModelOverlayStatus::NoModels);
        assert!(control.snapshot().is_none());

        assert_eq!(
            control.source(),
            super::super::SemanticModelActivationReadSource::NotSelected
        );
        workspace.request_semantic_model_activation();
        let pending = captured_activation(analyzer);
        assert!(
            matches!(
                pending.status(),
                SemanticModelOverlayStatus::Pending {
                    stage: SemanticModelWarmStage::SelectedNotPublished,
                    ..
                }
            ),
            "{:?}",
            pending.status()
        );
        assert!(!pending.is_model_complete());
        assert!(pending.snapshot().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: terminal unavailable activation mapped to SemanticModelsPending instead of a typed failure gap"
    )]
    fn terminal_unavailable_maps_to_typed_failure_gap_while_only_in_progress_is_pending() {
        use crate::analyzer::packs_document::{
            WorkspaceActivationError, load_workspace_packs_config_at,
        };
        use crate::analyzer::semantic_model::{
            PendingSemanticPackAcquisition, SemanticModelSetupFailure,
        };
        use crate::analyzer::{
            AnalyzerQueryScope, MultiAnalyzer, QueryReadIncomplete,
            SemanticEvidenceUnavailableCause,
        };

        let packs_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(packs_dir.path().join(".bifrost")).unwrap();
        std::fs::write(packs_dir.path().join(".bifrost/packs.json"), "{ not json").unwrap();
        let packs_err = load_workspace_packs_config_at(packs_dir.path()).unwrap_err();
        let setup_failed =
            SemanticModelActivationRead::reduce(SemanticModelActivationInput::SetupFailed(
                SemanticModelSetupFailure::PacksDocument(&packs_err),
            ));
        let expected_cause = setup_failed.status().cause().expect("setup failure cause");
        let expected_gap = QueryReadIncomplete::SemanticEvidenceUnavailable(
            SemanticEvidenceUnavailableCause::PackActivationFailed(
                expected_cause.clone().into_boxed_str(),
            ),
        );
        match setup_failed.overlay_read() {
            SemanticModelOverlayRead::Unavailable(ref gap) => assert_eq!(gap, &expected_gap),
            other => panic!("setup failure must map to terminal Unavailable gap, got {other:?}"),
        }

        let catalog_err =
            WorkspaceActivationError::Catalog(crate::analyzer::semantic_model::CatalogError::io(
                "open catalog",
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "permission denied"),
            ));
        let catalog_failed =
            SemanticModelActivationRead::reduce(SemanticModelActivationInput::SetupFailed(
                SemanticModelSetupFailure::Activation(&catalog_err),
            ));
        assert!(matches!(
            catalog_failed.overlay_read(),
            SemanticModelOverlayRead::Unavailable(
                QueryReadIncomplete::SemanticEvidenceUnavailable(
                    SemanticEvidenceUnavailableCause::PackActivationFailed(_)
                )
            )
        ));

        let analyzer = MultiAnalyzer::default();
        {
            let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                setup_failed.clone(),
            );
            assert!(analyzer.semantic_model_overlay_read().published().is_none());
            assert_eq!(capture.read_completion(), Err(expected_gap.clone()));
        }

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let _language = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Java,
        ]);
        std::fs::write(root.join("Main.java"), "class Main {}\n").unwrap();
        let workspace =
            crate::analyzer::packs_document::tests::workspace_at(&root, AnalyzerConfig::default());
        assert!(matches!(
            workspace.analyzer().semantic_model_overlay_read(),
            SemanticModelOverlayRead::NotSelected
        ));
        workspace.request_semantic_model_activation();
        assert!(matches!(
            workspace.analyzer().semantic_model_overlay_read(),
            SemanticModelOverlayRead::Pending(QueryReadIncomplete::SemanticModelsPending)
        ));
        workspace.record_semantic_model_activation_failure("rejected model field".to_owned());
        {
            let capture = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let runtime_read = workspace.analyzer().semantic_model_overlay_read();
            let expected_runtime_gap = QueryReadIncomplete::SemanticEvidenceUnavailable(
                SemanticEvidenceUnavailableCause::PackActivationFailed(
                    "rejected model field".into(),
                ),
            );
            match &runtime_read {
                SemanticModelOverlayRead::Unavailable(gap) => {
                    assert_eq!(gap, &expected_runtime_gap);
                }
                other => {
                    panic!("runtime overlay_read must return terminal Unavailable, got {other:?}")
                }
            }
            assert!(runtime_read.published().is_none());
            assert_eq!(capture.read_completion(), Err(expected_runtime_gap));
        }

        for stage in [
            SemanticModelWarmStage::ActivatingInstalledPacks,
            SemanticModelWarmStage::ActivatingConfiguredPacks,
            SemanticModelWarmStage::AcquisitionPending,
            SemanticModelWarmStage::SelectedNotPublished,
        ] {
            let in_progress = SemanticModelActivationRead::for_test(
                None,
                SemanticModelOverlayStatus::Pending {
                    stage,
                    pending_acquisitions: vec![PendingSemanticPackAcquisition {
                        ecosystem: "jvm".to_owned(),
                        dependency_id: "jdk:21".to_owned(),
                    }],
                    shipped_pack_acquisition: None,
                },
            );
            assert!(
                matches!(
                    in_progress.overlay_read(),
                    SemanticModelOverlayRead::Pending(QueryReadIncomplete::SemanticModelsPending)
                ),
                "in-progress stage {stage:?} must remain Pending"
            );
        }

        let no_models =
            SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels);
        assert!(matches!(
            no_models.overlay_read(),
            SemanticModelOverlayRead::NotSelected
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14705: a full RetentionBudget evicting semantic_models values must not evict the live generation's retained activation"
    )]
    fn retention_budget_eviction_does_not_evict_live_retained_activation() {
        use crate::analyzer::{
            AnalyzerConfig, DependencyPackActivationOutcome, DependencyPackWorkspaceContext,
            MultiAnalyzer,
        };
        let analyzer = MultiAnalyzer::default();
        let catalog =
            SemanticPackCatalog::open_ephemeral(super::super::CatalogOptions::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: super::super::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            approximate_standard_libraries: Vec::new(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::default();
        let runtime =
            acquire_active_semantic_models(&analyzer, &catalog, None, &request, &cancellation);
        let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = &runtime else {
            panic!("empty activation must be ready");
        };
        let snapshot = Arc::clone(snapshot);
        let outcome = DependencyPackActivationOutcome {
            ecosystems: Vec::new(),
            runtime: Some(runtime),
            diagnostic_refresh_required: true,
        };
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: super::super::DependencyPackLimits::default(),
            cancellation: &cancellation,
        };
        let inputs = ActivationInputs::from(request.clone());
        let budget = RetentionBudget::for_test_capacity(256 * 1024);
        let cache = SemanticModelRuntimeCache::new(&budget);
        let key = || {
            DependencyActivationKey::new(&AnalyzerConfig::default(), &[], &context, &inputs, &cache)
        };
        catalog
            .with_activation_publication(|receipt| {
                cache.retain_dependency_activation(
                    receipt,
                    key(),
                    key(),
                    &outcome,
                    &catalog,
                    catalog.cache_identity().ok().as_ref(),
                );
            })
            .unwrap();
        let _ = cache.complete_activation(SemanticModelActivationRead::for_test(
            Some(snapshot),
            SemanticModelOverlayStatus::Ready,
        ));
        assert!(
            cache
                .published
                .lock()
                .unwrap()
                .completed_dependency_activation
                .is_some(),
            "retained activation must be stored"
        );
        // Saturate the RetentionBudget with large charges to force eviction of
        // evictable cache regions (including semantic_models values).
        let _pressure = AllocationCharge::acquire(&budget, 512 * 1024);
        assert!(
            cache
                .published
                .lock()
                .unwrap()
                .completed_dependency_activation
                .is_some(),
            "evicting cache regions must not evict the live generation's retained activation"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14705: republish_equal_activation promoted a stale carried snapshot even when republication returned Unavailable"
    )]
    fn republish_equal_activation_does_not_promote_carried_snapshot_on_failure() {
        use crate::analyzer::{
            AnalyzerConfig, DependencyPackActivationOutcome, DependencyPackEcosystem,
            DependencyPackWorkspaceContext, MultiAnalyzer,
        };
        let analyzer = MultiAnalyzer::default();
        let catalog =
            SemanticPackCatalog::open_ephemeral(super::super::CatalogOptions::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: super::super::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            approximate_standard_libraries: Vec::new(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::default();
        let runtime =
            acquire_active_semantic_models(&analyzer, &catalog, None, &request, &cancellation);
        let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = &runtime else {
            panic!("expected Ready snapshot");
        };
        let snapshot = Arc::clone(snapshot);
        let outcome = DependencyPackActivationOutcome {
            ecosystems: Vec::new(),
            runtime: Some(runtime),
            diagnostic_refresh_required: false,
        };
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: super::super::DependencyPackLimits::default(),
            cancellation: &cancellation,
        };
        let inputs = ActivationInputs::from(request.clone());
        let budget = RetentionBudget::for_tests();
        let old = SemanticModelRuntimeCache::new(&budget);
        let key =
            DependencyActivationKey::new(&AnalyzerConfig::default(), &[], &context, &inputs, &old)
                .unwrap();
        old.published.lock().unwrap().snapshot = Some(Arc::clone(&snapshot));
        catalog
            .with_activation_publication(|receipt| {
                old.retain_dependency_activation(
                    receipt,
                    Some(key.clone()),
                    Some(key.clone()),
                    &outcome,
                    &catalog,
                    catalog.cache_identity().ok().as_ref(),
                );
            })
            .unwrap();
        let _ = old.complete_activation(SemanticModelActivationRead::for_test(
            Some(Arc::clone(&snapshot)),
            SemanticModelOverlayStatus::Ready,
        ));

        let next = SemanticModelRuntimeCache::new(&budget);
        next.published
            .lock()
            .unwrap()
            .stale_dependency_ecosystems
            .push(DependencyPackEcosystem::Go);
        old.carry_activation_for_subset_to(&next, &snapshot, Some(key.clone()));
        assert!(next.snapshot().is_none());

        let mut same_gen_key = Some(key.clone());
        let failed = catalog
            .with_activation_publication(|receipt| {
                next.republish_equal_activation(
                    catalog.root(),
                    receipt,
                    Some(&key),
                    &mut same_gen_key,
                    false,
                    &[DependencyPackEcosystem::Go],
                    &inputs,
                    &crate::hash::HashMap::default(),
                    &[],
                    &cancellation,
                    &catalog,
                    |retained| {
                        Some(Ok(DependencyPackActivationOutcome {
                            ecosystems: retained.ecosystems,
                            runtime: Some(SemanticModelRuntimeOutcome::Unavailable(
                                Default::default(),
                            )),
                            diagnostic_refresh_required: false,
                        }))
                    },
                )
            })
            .unwrap()
            .expect("failed finish still returns the Unavailable outcome")
            .unwrap();
        assert!(matches!(
            failed.runtime,
            Some(SemanticModelRuntimeOutcome::Unavailable(_))
        ));
        let published = next.published.lock().unwrap();
        assert!(
            published.snapshot.is_none(),
            "failed republication must not publish the carried snapshot"
        );
        assert!(
            published.completed_dependency_activation.is_none(),
            "failed republication must not install a completed activation"
        );
        assert!(
            published.stale_carried_activation.is_some(),
            "failed republication must preserve the stale carried candidate"
        );
        assert_eq!(
            published.stale_dependency_ecosystems,
            vec![DependencyPackEcosystem::Go],
            "failed republication must not clear stale ecosystems"
        );
        drop(published);

        // Subset Tier 2 promotion with a changed pre-discovery key (e.g., host
        // withdrew an `additional_evidence` entry while `merge_carried_activation_request`
        // kept the finalized key equal) must NOT adopt the changed key into
        // `completed_dependency_activation`'s `same_generation_key` slot, so a
        // subsequent Full activation with the reduced evidence still misses Tier 1.
        let mut withdrawn_key = key.clone();
        withdrawn_key.request = "withdrawn-host-evidence-request".into();
        let mut subset_same_gen_key = Some(withdrawn_key.clone());
        let promoted = catalog
            .with_activation_publication(|receipt| {
                next.republish_equal_activation(
                    catalog.root(),
                    receipt,
                    Some(&key),
                    &mut subset_same_gen_key,
                    false,
                    &[DependencyPackEcosystem::Go],
                    &inputs,
                    &crate::hash::HashMap::default(),
                    &[],
                    &cancellation,
                    &catalog,
                    |outcome| Some(Ok(outcome)),
                )
            })
            .unwrap()
            .expect("matching finalized key promotes stale carry")
            .unwrap();
        assert!(matches!(
            promoted.runtime,
            Some(SemanticModelRuntimeOutcome::Ready { .. })
        ));
        {
            let published = next.published.lock().unwrap();
            let (_, adopted_slot, _) = published
                .completed_dependency_activation
                .as_ref()
                .expect("promoted completed activation");
            assert!(
                adopted_slot.is_none(),
                "Subset promotion with changed pre-discovery request must not adopt the changed key"
            );
        }

        // Likewise, a Subset Tier 2 hit on an already-published completed
        // activation must not overwrite its Full `same_generation_key` slot.
        let mut subset_overwrite_key = Some(withdrawn_key);
        let _ = catalog
            .with_activation_publication(|receipt| {
                next.republish_equal_activation(
                    catalog.root(),
                    receipt,
                    Some(&key),
                    &mut subset_overwrite_key,
                    false,
                    &[DependencyPackEcosystem::Go],
                    &inputs,
                    &crate::hash::HashMap::default(),
                    &[],
                    &cancellation,
                    &catalog,
                    |outcome| Some(Ok(outcome)),
                )
            })
            .unwrap()
            .expect("matching finalized key republishes completed activation")
            .unwrap();
        {
            let published = next.published.lock().unwrap();
            let (_, adopted_slot, _) = published
                .completed_dependency_activation
                .as_ref()
                .expect("completed activation remains present");
            assert!(
                adopted_slot.is_none(),
                "Subset Tier 2 hit must not overwrite completed activation's pre-discovery key slot"
            );
        }
    }

    #[test]
    fn tier1_reuse_and_replay_drop_lock_during_external_verification_and_void_on_swap() {
        use crate::analyzer::semantic_model::{
            DependencyDiscoveryEvidence, DependencyDiscoveryOutcome, ExternalDiscoveryRead,
            ExternalObservation, ExternalVerifier,
        };
        use crate::analyzer::{
            AnalyzerConfig, DependencyPackActivationOutcome, DependencyPackEcosystem,
            DependencyPackEcosystemOutcome, DependencyPackWorkspaceContext, MultiAnalyzer,
        };
        use std::sync::atomic::{AtomicBool, Ordering};

        struct HookObservation {
            hook: Box<dyn Fn() + Send + Sync>,
        }

        impl ExternalObservation for HookObservation {
            fn still_matches(&self) -> bool {
                (self.hook)();
                true
            }
        }

        let analyzer = MultiAnalyzer::default();
        let catalog =
            SemanticPackCatalog::open_ephemeral(super::super::CatalogOptions::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: super::super::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            approximate_standard_libraries: Vec::new(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::default();
        let runtime =
            acquire_active_semantic_models(&analyzer, &catalog, None, &request, &cancellation);
        let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = &runtime else {
            panic!("expected Ready snapshot");
        };
        let snapshot = Arc::clone(snapshot);
        let go_outcome = DependencyPackEcosystemOutcome {
            ecosystem: DependencyPackEcosystem::Go,
            discovery: DependencyDiscoveryOutcome::complete(Vec::new()),
            preparation: Some(
                crate::analyzer::semantic_model::DependencyPackPreparationOutcome {
                    jdk_alias_outcomes: Default::default(),
                    failures: Vec::new(),
                    packs: Vec::new(),
                    installed_packs: Vec::new(),
                    evidence: Vec::new(),
                    diagnostics: Vec::new(),
                    suppressed_diagnostics: Default::default(),
                    complete: true,
                    cancelled: false,
                    profile: Default::default(),
                },
            ),
        };
        let outcome = DependencyPackActivationOutcome {
            ecosystems: vec![go_outcome],
            runtime: Some(runtime),
            diagnostic_refresh_required: false,
        };
        let context = DependencyPackWorkspaceContext {
            catalog: &catalog,
            persistence: None,
            activation: &request,
            limits: super::super::DependencyPackLimits::default(),
            cancellation: &cancellation,
        };
        let inputs = ActivationInputs::from(request.clone());
        let budget = RetentionBudget::for_tests();

        let make_evidence = |hook: Box<dyn Fn() + Send + Sync>| {
            let discovery = DependencyDiscoveryOutcome::complete(Vec::new());
            Arc::new(
                DependencyDiscoveryEvidence::from_outcome(&discovery).with_external_reads(
                    vec![ExternalDiscoveryRead::Observed {
                        identity: crate::analyzer::semantic::ids::StableDigest::from_array([7; 32]),
                        verifier: ExternalVerifier(Arc::new(HookObservation { hook })),
                    }],
                    true,
                ),
            )
        };

        type CacheSwapHook = Box<dyn Fn(&Arc<SemanticModelRuntimeCache>) + Send + Sync>;

        let setup_cache = |hook: CacheSwapHook| {
            let cache = Arc::new(SemanticModelRuntimeCache::new(&budget));
            let key = DependencyActivationKey::new(
                &AnalyzerConfig::default(),
                &[],
                &context,
                &inputs,
                &cache,
            )
            .unwrap();
            cache.published.lock().unwrap().snapshot = Some(Arc::clone(&snapshot));
            catalog
                .with_activation_publication(|receipt| {
                    cache.retain_dependency_activation(
                        receipt,
                        Some(key.clone()),
                        Some(key.clone()),
                        &outcome,
                        &catalog,
                        catalog.cache_identity().ok().as_ref(),
                    );
                })
                .unwrap();
            let _ = cache.complete_activation(SemanticModelActivationRead::for_test(
                Some(Arc::clone(&snapshot)),
                SemanticModelOverlayStatus::Ready,
            ));
            let cache_for_hook = Arc::clone(&cache);
            let evidence = make_evidence(Box::new(move || hook(&cache_for_hook)));
            cache
                .published
                .lock()
                .unwrap()
                .dependency_evidence
                .insert(Language::Go, evidence);
            (cache, key)
        };

        let swap_completed = |cache: &Arc<SemanticModelRuntimeCache>| {
            let mut published = cache.published.lock().unwrap();
            let (finalized, same_gen, retained) = published
                .completed_dependency_activation
                .take()
                .expect("completed activation present");
            let replacement = Arc::new(RetainedActivation {
                outcome: retained.outcome.clone(),
                _charge: AllocationCharge::acquire(&RetentionBudget::for_tests(), 0),
                leases: Vec::new(),
                leased_until: std::sync::Mutex::new(
                    std::time::Instant::now() + RETAINED_ACTIVATION_LEASE,
                ),
            });
            published.completed_dependency_activation = Some((finalized, same_gen, replacement));
        };

        // 1. reuse_dependency_activation: positive (lock dropped, not swapped)
        {
            let lock_acquired_in_hook = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&lock_acquired_in_hook);
            let (cache, key) = setup_cache(Box::new(move |c| {
                let _guard = c.published.lock().unwrap();
                flag.store(true, Ordering::SeqCst);
            }));
            let before = activation_reuse_counts(catalog.root()).0;
            let finish_called = AtomicBool::new(false);
            let reused = catalog
                .with_activation_publication(|receipt| {
                    cache.reuse_dependency_activation(
                        catalog.root(),
                        receipt,
                        Some(&key),
                        &cancellation,
                        &analyzer,
                        &catalog,
                        &[DependencyPackEcosystem::Go],
                        |o| {
                            finish_called.store(true, Ordering::SeqCst);
                            Some(Ok(o))
                        },
                    )
                })
                .unwrap();
            assert!(reused.is_some());
            assert!(lock_acquired_in_hook.load(Ordering::SeqCst));
            assert!(finish_called.load(Ordering::SeqCst));
            assert_eq!(activation_reuse_counts(catalog.root()).0, before + 1);
        }

        // 2. reuse_dependency_activation: swapped while lock dropped -> void
        {
            let (cache, key) = setup_cache(Box::new(swap_completed));
            let before = activation_reuse_counts(catalog.root()).0;
            let finish_called = AtomicBool::new(false);
            let reused = catalog
                .with_activation_publication(|receipt| {
                    cache.reuse_dependency_activation(
                        catalog.root(),
                        receipt,
                        Some(&key),
                        &cancellation,
                        &analyzer,
                        &catalog,
                        &[DependencyPackEcosystem::Go],
                        |o| {
                            finish_called.store(true, Ordering::SeqCst);
                            Some(Ok(o))
                        },
                    )
                })
                .unwrap();
            assert!(reused.is_none());
            assert!(!finish_called.load(Ordering::SeqCst));
            assert_eq!(activation_reuse_counts(catalog.root()).0, before);
        }

        // 3. reuse_subset_dependency_activation: positive
        {
            let lock_acquired_in_hook = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&lock_acquired_in_hook);
            let (cache, key) = setup_cache(Box::new(move |c| {
                let _guard = c.published.lock().unwrap();
                flag.store(true, Ordering::SeqCst);
            }));
            let before = activation_reuse_counts(catalog.root()).0;
            let finish_called = AtomicBool::new(false);
            let reused = catalog
                .with_activation_publication(|receipt| {
                    cache.reuse_subset_dependency_activation(
                        catalog.root(),
                        receipt,
                        Some(&key),
                        &cancellation,
                        &analyzer,
                        &catalog,
                        &[DependencyPackEcosystem::Go],
                        |o| {
                            finish_called.store(true, Ordering::SeqCst);
                            Some(Ok(o))
                        },
                    )
                })
                .unwrap();
            assert!(reused.is_some());
            assert!(lock_acquired_in_hook.load(Ordering::SeqCst));
            assert!(finish_called.load(Ordering::SeqCst));
            assert_eq!(activation_reuse_counts(catalog.root()).0, before + 1);
        }

        // 4. reuse_subset_dependency_activation: swapped while lock dropped -> void
        {
            let (cache, key) = setup_cache(Box::new(swap_completed));
            let before = activation_reuse_counts(catalog.root()).0;
            let finish_called = AtomicBool::new(false);
            let reused = catalog
                .with_activation_publication(|receipt| {
                    cache.reuse_subset_dependency_activation(
                        catalog.root(),
                        receipt,
                        Some(&key),
                        &cancellation,
                        &analyzer,
                        &catalog,
                        &[DependencyPackEcosystem::Go],
                        |o| {
                            finish_called.store(true, Ordering::SeqCst);
                            Some(Ok(o))
                        },
                    )
                })
                .unwrap();
            assert!(reused.is_none());
            assert!(!finish_called.load(Ordering::SeqCst));
            assert_eq!(activation_reuse_counts(catalog.root()).0, before);
        }

        // 5. replay_ecosystem (published completed_dependency_activation): positive
        {
            let lock_acquired_in_hook = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&lock_acquired_in_hook);
            let (cache, key) = setup_cache(Box::new(move |c| {
                let _guard = c.published.lock().unwrap();
                flag.store(true, Ordering::SeqCst);
            }));
            let before = activation_reuse_counts(catalog.root()).2;
            let replayed = cache.replay_ecosystem(
                catalog.root(),
                Some(&key),
                DependencyPackEcosystem::Go,
                &analyzer,
            );
            assert!(replayed.is_some());
            assert!(lock_acquired_in_hook.load(Ordering::SeqCst));
            assert_eq!(activation_reuse_counts(catalog.root()).2, before + 1);
        }

        // 6. replay_ecosystem (published completed_dependency_activation): swapped -> void
        {
            let (cache, key) = setup_cache(Box::new(swap_completed));
            let before = activation_reuse_counts(catalog.root()).2;
            let replayed = cache.replay_ecosystem(
                catalog.root(),
                Some(&key),
                DependencyPackEcosystem::Go,
                &analyzer,
            );
            assert!(replayed.is_none());
            assert_eq!(activation_reuse_counts(catalog.root()).2, before);
        }

        // 7 & 8. replay_ecosystem (stale_carried_activation): positive and swapped -> void
        let setup_stale_carried = |hook: CacheSwapHook| {
            let old = SemanticModelRuntimeCache::new(&budget);
            let key = DependencyActivationKey::new(
                &AnalyzerConfig::default(),
                &[],
                &context,
                &inputs,
                &old,
            )
            .unwrap();
            old.published.lock().unwrap().snapshot = Some(Arc::clone(&snapshot));
            catalog
                .with_activation_publication(|receipt| {
                    old.retain_dependency_activation(
                        receipt,
                        Some(key.clone()),
                        Some(key.clone()),
                        &outcome,
                        &catalog,
                        catalog.cache_identity().ok().as_ref(),
                    );
                })
                .unwrap();
            let _ = old.complete_activation(SemanticModelActivationRead::for_test(
                Some(Arc::clone(&snapshot)),
                SemanticModelOverlayStatus::Ready,
            ));
            let next = Arc::new(SemanticModelRuntimeCache::new(&budget));
            old.carry_activation_for_subset_to(&next, &snapshot, Some(key.clone()));
            let next_for_hook = Arc::clone(&next);
            let evidence = make_evidence(Box::new(move || hook(&next_for_hook)));
            next.published
                .lock()
                .unwrap()
                .dependency_evidence
                .insert(Language::Go, evidence);
            (next, key)
        };

        {
            let lock_acquired_in_hook = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&lock_acquired_in_hook);
            let (next, key) = setup_stale_carried(Box::new(move |c| {
                let _guard = c.published.lock().unwrap();
                flag.store(true, Ordering::SeqCst);
            }));
            let before = activation_reuse_counts(catalog.root()).2;
            let replayed = next.replay_ecosystem(
                catalog.root(),
                Some(&key),
                DependencyPackEcosystem::Go,
                &analyzer,
            );
            assert!(replayed.is_some());
            assert!(lock_acquired_in_hook.load(Ordering::SeqCst));
            assert_eq!(activation_reuse_counts(catalog.root()).2, before + 1);
        }

        {
            let (next, key) = setup_stale_carried(Box::new(|c| {
                let mut published = c.published.lock().unwrap();
                let carried = published
                    .stale_carried_activation
                    .take()
                    .expect("stale carried activation present");
                let replacement = Arc::new(RetainedActivation {
                    outcome: carried.retained.outcome.clone(),
                    _charge: AllocationCharge::acquire(&RetentionBudget::for_tests(), 0),
                    leases: Vec::new(),
                    leased_until: std::sync::Mutex::new(
                        std::time::Instant::now() + RETAINED_ACTIVATION_LEASE,
                    ),
                });
                published.stale_carried_activation = Some(StaleCarriedActivation {
                    retained: replacement,
                    ..carried
                });
            }));
            let before = activation_reuse_counts(catalog.root()).2;
            let replayed = next.replay_ecosystem(
                catalog.root(),
                Some(&key),
                DependencyPackEcosystem::Go,
                &analyzer,
            );
            assert!(replayed.is_none());
            assert_eq!(activation_reuse_counts(catalog.root()).2, before);
        }
    }
}
