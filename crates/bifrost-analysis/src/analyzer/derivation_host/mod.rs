pub mod authority;
mod base_inputs;
mod capture;
pub mod read_frame;
mod unit_kinds;
pub use base_inputs::{VerifyHeadIdentityBaseInputs, untagged_metadata_receipt_is_ambiguous};
pub use capture::AnalyzerCapture;
#[cfg(any(test, feature = "test-support"))]
pub use capture::measure_base_verification_unattributed;
pub use unit_kinds::UnitSummaryKind;

use crate::analyzer::inventory::SelectedMountInventory;
use brokk_bifrost_core::retention_budget::RetentionBudget;
use brokk_bifrost_resolution_api::operation::SelectedOperation;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    CaptureHook, Demanded, DerivationAuthority, DerivationEngine, DerivationKind, DerivationKindId,
    DerivationQuestion, DerivationRevision, Handle, IncompleteReason, OutputIdentity,
    ReplayedDemand, ReuseValidity, UnavailableCause,
};
use brokk_bifrost_store_api::reader_binding::ReaderBinding;
use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use crate::analyzer::IAnalyzer;
use crate::analyzer::i_analyzer::{AnalyzerQueryScope, capture_query_reads_deferred};
use authority::AnalyzerAuthority;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::attribution::{self, CoverageClass};
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId;
use brokk_bifrost_store_api::unit_summaries::UnitSummaryReconciliation;
use brokk_bifrost_store_api::unit_summary::UnitLive;

#[derive(Clone, Copy)]
struct HostPointers {
    analyzer: *const dyn IAnalyzer,
    inventory: Option<*const (dyn SelectedMountInventory + 'static)>,
    binding: Option<*const ReaderBinding>,
    operation: Option<*const (dyn SelectedOperation<'static> + 'static)>,
}
#[cfg(test)]
type ModelVerificationHook = fn(&dyn IAnalyzer);

thread_local! {
    static HOST: RefCell<Vec<HostPointers>> = const { RefCell::new(Vec::new()) };
    #[cfg(test)]
    static MODEL_VERIFICATION_HOOK: RefCell<Option<ModelVerificationHook>> = const { RefCell::new(None) };
}

struct HostGuard {
    _frame: Option<read_frame::DemandFrame>,
}
impl HostGuard {
    fn enter(
        analyzer: &dyn IAnalyzer,
        inventory: &dyn SelectedMountInventory,
        binding: &ReaderBinding,
    ) -> Self {
        // The guard is dropped before either borrowed value can be dropped.
        let analyzer =
            unsafe { std::mem::transmute::<&dyn IAnalyzer, &'static dyn IAnalyzer>(analyzer) };
        let inventory = unsafe {
            std::mem::transmute::<
                &dyn SelectedMountInventory,
                &'static (dyn SelectedMountInventory + 'static),
            >(inventory)
        };
        HOST.with(|host| {
            host.borrow_mut().push(HostPointers {
                analyzer,
                inventory: Some(inventory),
                binding: Some(binding),
                operation: None,
            })
        });
        let identity = read_frame::ReadFrameIdentity {
            analyzer: analyzer as *const dyn IAnalyzer as *const () as usize,
            store: inventory.store_identity(),
            selection: Some(inventory.fingerprint()),
            query_domain: crate::analyzer::i_analyzer::current_request_cache_domain().unwrap_or(0),
            operation: None,
            snapshot: selected_rust_snapshot(inventory).ok(),
        };
        Self {
            _frame: Some(read_frame::DemandFrame::enter(identity, inventory)),
        }
    }
    fn enter_operation(
        analyzer: &dyn IAnalyzer,
        operation: &dyn SelectedOperation<'_>,
        binding: &ReaderBinding,
    ) -> Self {
        let mut guard = Self::enter(analyzer, operation.inventory(), binding);
        // The demand's operation identity is only required by questions that
        // explicitly name an operation.
        let identity = read_frame::ReadFrameIdentity {
            analyzer: analyzer as *const dyn IAnalyzer as *const () as usize,
            store: operation.inventory().store_identity(),
            selection: Some(operation.inventory().fingerprint()),
            query_domain: crate::analyzer::i_analyzer::current_request_cache_domain().unwrap_or(0),
            operation: Some(operation as *const dyn SelectedOperation<'_> as *const () as usize),
            snapshot: selected_rust_snapshot(operation.inventory()).ok(),
        };
        guard._frame.take();
        guard._frame = Some(read_frame::DemandFrame::enter(
            identity,
            operation.inventory(),
        ));
        let operation = unsafe {
            std::mem::transmute::<
                &dyn SelectedOperation<'_>,
                &'static (dyn SelectedOperation<'static> + 'static),
            >(operation)
        };
        HOST.with(|host| {
            host.borrow_mut()
                .last_mut()
                .expect("host just entered")
                .operation = Some(operation);
        });
        guard
    }
    fn enter_analyzer_only(analyzer: &dyn IAnalyzer) -> Self {
        let analyzer =
            unsafe { std::mem::transmute::<&dyn IAnalyzer, &'static dyn IAnalyzer>(analyzer) };
        HOST.with(|host| {
            host.borrow_mut().push(HostPointers {
                analyzer,
                inventory: None,
                binding: None,
                operation: None,
            })
        });
        Self { _frame: None }
    }
    #[cfg(any(test, feature = "test-support"))]
    fn enter_test(analyzer: &dyn IAnalyzer) -> Self {
        Self::enter_analyzer_only(analyzer)
    }
}
impl Drop for HostGuard {
    fn drop(&mut self) {
        HOST.with(|host| {
            host.borrow_mut().pop().expect("derivation host underflow");
        });
    }
}

fn current_host() -> HostPointers {
    // Copy the pointers out so the borrow ends before `f` runs: a nested
    // demand inside `f` pushes onto the same stack.
    HOST.with(|host| *host.borrow().last().expect("outside derivation demand"))
}

/// Run `f` with the analyzer of the current demand. The reference cannot
/// escape `f`, so it never outlives the demand that holds the borrow.
pub fn with_current_analyzer<T>(f: impl FnOnce(&dyn IAnalyzer) -> T) -> T {
    let analyzer = current_host().analyzer;
    // SAFETY: HostGuard pops the pointer before the borrowed analyzer can drop.
    f(unsafe { &*analyzer })
}

pub(super) fn try_with_current_analyzer<T>(f: impl FnOnce(&dyn IAnalyzer) -> T) -> Option<T> {
    let host = HOST.with(|host| host.borrow().last().copied())?;
    // SAFETY: HostGuard pops the pointer before the borrowed analyzer can drop.
    Some(f(unsafe { &*host.analyzer }))
}

/// Run `f` with the current demand's bound inventory, or return `None` when
/// the demand has none.
pub(super) fn try_with_bound_inventory<T>(
    f: impl FnOnce(&dyn SelectedMountInventory) -> T,
) -> Option<T> {
    let inventory = current_host().inventory?;
    // SAFETY: HostGuard pops the pointer before the borrowed inventory can drop.
    Some(f(unsafe { &*inventory }))
}

/// Run `f` with the selected inventory the current demand reads through.
pub fn with_bound_inventory<T>(f: impl FnOnce(&dyn SelectedMountInventory) -> T) -> T {
    let inventory = current_host()
        .inventory
        .expect("demand has no bound inventory");
    // SAFETY: HostGuard pops the pointer before the borrowed inventory can drop.
    f(unsafe { &*inventory })
}

/// Whether the head verifier accepts `read` against `analyzer`, through
/// `unchanged` and `unchanged_without_stage`, outside any demand.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn head_read_verifies_for_test(
    analyzer: &dyn IAnalyzer,
    read: &brokk_bifrost_semantic::analyzer::semantic::read_ledger::ReadKey,
) -> (bool, bool) {
    use brokk_bifrost_semantic::analyzer::semantic::derivation::BaseInputs;
    let _scope = AnalyzerQueryScope::new(analyzer);
    let _host = HostGuard::enter_test(analyzer);
    let binding = ReaderBinding::unestablished();
    let base = VerifyHeadIdentityBaseInputs;
    (
        base.unchanged(read, &binding, &binding, &AnalyzerAuthority::Main),
        base.unchanged_without_stage(read, &binding, &binding, &AnalyzerAuthority::Main),
    )
}

/// Install the analyzer owner for a test of the ordinary derivation engine.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_derivation_host_for_test<T>(analyzer: &dyn IAnalyzer, run: impl FnOnce() -> T) -> T {
    let _host = HostGuard::enter_test(analyzer);
    run()
}

/// Run `f` with the reader binding the current demand was bound under. The
/// engine checks at capture end that the binding is still current, so a
/// compute reads the binding without running SQL.
pub fn with_bound_binding<T>(f: impl FnOnce(&ReaderBinding) -> T) -> T {
    let binding = current_host().binding.expect("demand has no bound binding");
    // SAFETY: HostGuard pops the pointer before the borrowed binding can drop.
    f(unsafe { &*binding })
}

/// Run `f` with the operation the current demand reads through. Access is
/// shared only: the demand holds a lease on the operation's inventory, so
/// nothing reached from a demand may replace or move it.
pub fn with_bound_operation<T>(f: impl FnOnce(&dyn SelectedOperation<'_>) -> T) -> T {
    let operation = current_host()
        .operation
        .expect("demand has no bound operation");
    // SAFETY: HostGuard pops the pointer before the borrowed operation can drop.
    f(unsafe { &*operation })
}

fn binding_remains_current() -> bool {
    let host = current_host();
    match (host.inventory, host.binding) {
        (Some(inventory), Some(binding)) => {
            unsafe { &*inventory }.derivation_read_still_bound(unsafe { &*binding })
        }
        _ => true,
    }
}

fn binding_unavailable_for_analyzer(
    analyzer: &dyn IAnalyzer,
    error: brokk_bifrost_store_api::error::StoreError,
) -> UnavailableCause {
    if error.is_sqlite_interrupted()
        && analyzer
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
    {
        UnavailableCause::Cancelled
    } else {
        read_frame::binding_unavailable(error)
    }
}

fn binding_for_kind(
    analyzer: &dyn IAnalyzer,
    inventory: &dyn SelectedMountInventory,
    kind: DerivationKindId,
) -> Result<ReaderBinding, UnavailableCause> {
    if AnalyzerAuthority::is_rust_topology_coverage(kind) {
        let binding = inventory
            .rust_topology_coverage_binding()
            .map_err(|error| binding_unavailable_for_analyzer(analyzer, error))?;
        if !binding.is_established() {
            return Err(UnavailableCause::Incomplete(
                IncompleteReason::InventoryStale,
            ));
        }
        Ok(binding)
    } else {
        inventory
            .derivation_reader_binding()
            .map_err(|error| binding_unavailable_for_analyzer(analyzer, error))
    }
}

fn channels_admissible_for_request_local(
    channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
) -> bool {
    channels.unattributed_reads == 0
        && !channels.store_failed
        && channels.budget_dependences == 0
        && channels.unpinned_execution_dependences() == 0
        && !channels.has_unexplained_reuse_refusal()
        && !channels.bound_to_execution()
}

#[cfg(any(test, feature = "test-support"))]
static ACTIVE_FRAME_VERIFICATION_REFUSALS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Number of times `verify_query_receipt` failed closed because an active read
/// frame or Rust selected operation prevented opening a verification inventory.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn active_frame_verification_refusals_for_test() -> usize {
    ACTIVE_FRAME_VERIFICATION_REFUSALS.load(std::sync::atomic::Ordering::Relaxed)
}

pub struct AnalyzerDerivations {
    engine: DerivationEngine<ReaderBinding, AnalyzerAuthority>,
    declared_route_recipes: Mutex<Vec<(Language, Option<RouteRecipeOpener>)>>,
}

pub type RouteRecipeOpener = fn(
    &dyn IAnalyzer,
    &brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
    &mut dyn FnMut(&dyn SelectedMountInventory),
) -> Result<(), UnavailableCause>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayMissing {
    ActiveSelection,
    NoRecipe,
    RecipeUnavailable,
    InvalidQuestion,
    /// The kind is computed only on a lent in-memory operation, which replay
    /// does not have.
    MemoryOnly,
    Refused,
    ChangedHead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayResult {
    Identity(OutputIdentity),
    Missing(ReplayMissing),
}

/// Admission is separate from a safe missing answer: quiet operational failure
/// must remain unavailable even when a later recipe check also fails.
pub(crate) enum VerifiedReplay {
    Answer(ReplayResult),
    Inadmissible,
}

impl AnalyzerDerivations {
    pub fn new(budget: &RetentionBudget) -> Self {
        let engine = DerivationEngine::new(
            budget,
            Arc::new(AnalyzerCapture::<ReaderBinding, AnalyzerAuthority>::new()),
            Arc::new(VerifyHeadIdentityBaseInputs),
        );
        register_rust_unit_kinds(
            &engine,
            UnitSummaryKind {
                read: Arc::new(read_unit_summary),
            },
        );
        let derivations = Self {
            engine,
            declared_route_recipes: Mutex::new(Vec::new()),
        };
        for support in crate::analyzer::languages::registered_language_supports() {
            support.register_derivation_kinds(&derivations);
        }
        derivations
    }

    /// Test-only host with all engine and language kinds, but no declared recipes.
    /// Tests use it to retain a demand whose read cannot be persisted.
    /// Production code must not call this constructor.
    #[cfg(any(test, feature = "test-support"))]
    pub fn without_declared_recipes(budget: &RetentionBudget) -> Self {
        let derivations = Self::new(budget);
        derivations
            .declared_route_recipes
            .lock()
            .expect("recipe registry poisoned")
            .clear();
        derivations
    }

    pub fn register_declared_route_recipe(&self, language: Language) {
        self.declared_route_recipes
            .lock()
            .expect("recipe registry poisoned")
            .push((language, None));
    }

    pub fn register_declared_route_recipe_opener(
        &self,
        language: Language,
        open: RouteRecipeOpener,
    ) {
        self.declared_route_recipes
            .lock()
            .expect("recipe registry poisoned")
            .push((language, Some(open)));
    }

    pub fn registered_question_shapes(
        &self,
    ) -> Vec<brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily>
    {
        self.engine.registered_question_shapes()
    }
    pub fn register<D: DerivationKind>(&self, kind: D) {
        self.engine.register(kind);
    }

    pub fn replay(
        &self,
        analyzer: &dyn IAnalyzer,
        kind: DerivationKindId,
        question: &DerivationQuestion,
    ) -> ReplayResult {
        match self.with_replay_inventory(
            analyzer,
            kind,
            question,
            |inventory, binding, authority| {
                let answer = match self.replay_bound(inventory, binding, authority, kind, question)
                {
                    VerifiedReplay::Answer(answer) => answer,
                    VerifiedReplay::Inadmissible => ReplayResult::Missing(ReplayMissing::Refused),
                };
                VerifiedReplay::Answer(answer)
            },
        ) {
            VerifiedReplay::Answer(answer) => answer,
            VerifiedReplay::Inadmissible => unreachable!("ordinary replay has no quiet admission"),
        }
    }

    pub(crate) fn replay_for_verification(
        &self,
        analyzer: &dyn IAnalyzer,
        kind: DerivationKindId,
        question: &DerivationQuestion,
    ) -> VerifiedReplay {
        self.with_replay_inventory(analyzer, kind, question, |inventory, binding, authority| {
            let mut answer = None;
            // Acquisition and recipe teardown stay outside this completed-output
            // owner, under the policy memo's strict verification scope.
            let admissible = AnalyzerCapture::<ReaderBinding, AnalyzerAuthority>::new().verify(
                binding,
                &authority,
                &mut || {
                    answer = Some(self.replay_bound(
                        inventory,
                        binding,
                        authority.clone(),
                        kind,
                        question,
                    ));
                    true
                },
            );
            if admissible {
                answer.expect("verification capture runs replay")
            } else {
                VerifiedReplay::Inadmissible
            }
        })
    }

    fn with_replay_inventory(
        &self,
        analyzer: &dyn IAnalyzer,
        kind: DerivationKindId,
        question: &DerivationQuestion,
        mut replay: impl FnMut(
            &dyn SelectedMountInventory,
            &ReaderBinding,
            AnalyzerAuthority,
        ) -> VerifiedReplay,
    ) -> VerifiedReplay {
        use ReplayMissing as Missing;
        // Decided before any compute can run: a memory-only kind has no bound
        // operation here, and its compute would panic without one.
        if brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily::of(
            kind.0,
        )
        .is_some_and(|family| family.memory_only)
        {
            return VerifiedReplay::Answer(ReplayResult::Missing(Missing::MemoryOnly));
        }
        if read_frame::active()
            || brokk_bifrost_resolution_api::backend::store_backend()
                .rust_selected_operation_active()
        {
            return VerifiedReplay::Answer(ReplayResult::Missing(Missing::ActiveSelection));
        }
        let Some(language) = question.language.as_ref() else {
            return VerifiedReplay::Answer(ReplayResult::Missing(Missing::NoRecipe));
        };
        let opener = self
            .declared_route_recipes
            .lock()
            .expect("recipe registry poisoned")
            .iter()
            .find(|(registered, open)| registered == language && open.is_some())
            .and_then(|(_, open)| *open);
        let Some(opener) = opener else {
            return VerifiedReplay::Answer(ReplayResult::Missing(Missing::NoRecipe));
        };
        let Some(before) = analyzer.request_workspace_snapshots_for_reads() else {
            return VerifiedReplay::Answer(ReplayResult::Missing(Missing::ChangedHead));
        };
        let mut result = VerifiedReplay::Answer(ReplayResult::Missing(Missing::RecipeUnavailable));
        let opened = opener(analyzer, &before, &mut |inventory| {
            // Once a callback rejects evidence, no later callback or teardown
            // outcome can turn that rejection into a clean missing answer.
            if matches!(result, VerifiedReplay::Inadmissible) {
                return;
            }

            let matches_head = inventory.languages().is_ok_and(|languages| {
                languages.iter().all(|selected| {
                    before
                        .values()
                        .any(|snapshot| snapshot == &selected.snapshot_id())
                })
            });
            if !matches_head {
                result = VerifiedReplay::Answer(ReplayResult::Missing(Missing::ChangedHead));
                return;
            }
            let _lease = match inventory.derivation_read_boxed() {
                Ok(lease) => lease,
                Err(_) => return,
            };
            let Ok(binding) = binding_for_kind(analyzer, inventory, kind) else {
                return;
            };
            let authority = AnalyzerAuthority::for_kind(&binding, kind);
            let proved = match authority {
                AnalyzerAuthority::ConfigurationOnly => {
                    inventory.proves_configuration_route_recipe(&binding)
                }
                AnalyzerAuthority::Main => inventory.proves_declared_rust_route_recipe(&binding),
                AnalyzerAuthority::PublishedRustTopology => true,
                _ => false,
            };
            if !proved {
                return;
            }
            let _host = HostGuard::enter(analyzer, inventory, &binding);
            result = replay(inventory, &binding, authority);
        });
        if matches!(result, VerifiedReplay::Inadmissible) {
            return result;
        }
        if opened.is_err() {
            return VerifiedReplay::Answer(ReplayResult::Missing(Missing::RecipeUnavailable));
        }
        result
    }

    fn replay_bound(
        &self,
        inventory: &dyn SelectedMountInventory,
        binding: &ReaderBinding,
        authority: AnalyzerAuthority,
        kind: DerivationKindId,
        question: &DerivationQuestion,
    ) -> VerifiedReplay {
        let ((answer, reasons), receipt) = with_current_analyzer(|analyzer| {
            capture_query_reads_deferred(analyzer, || {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
                let answer = self
                    .engine
                    .replay(kind, question, binding.clone(), authority);
                (answer, scope.captured_read_incompleteness())
            })
        });
        let unstable_reason = reasons
            .iter()
            .any(|reason| capture::stable_reason(reason).is_none());
        if receipt.reuse_refused()
            || receipt.persistence_refusals() != 0
            || receipt.unattributed_reads() != 0
            || receipt.execution_dependences() != 0
            || unstable_reason
            || !inventory.derivation_read_still_bound(binding)
        {
            return VerifiedReplay::Inadmissible;
        }
        VerifiedReplay::Answer(match answer {
            ReplayedDemand::Available {
                identity,
                retained: true,
                validity: ReuseValidity::Reusable,
                ..
            } => ReplayResult::Identity(identity),
            ReplayedDemand::Unavailable(UnavailableCause::ValidationFailed) => {
                ReplayResult::Missing(ReplayMissing::InvalidQuestion)
            }
            _ => ReplayResult::Missing(ReplayMissing::Refused),
        })
    }

    /// Replace one real opener so integration tests exercise acquisition and
    /// teardown failures through the ordinary workspace replay dispatcher.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn replace_declared_route_recipe_opener_for_test(
        &self,
        language: Language,
        opener: RouteRecipeOpener,
    ) {
        let mut recipes = self
            .declared_route_recipes
            .lock()
            .expect("recipe registry poisoned");
        let (_, registered) = recipes
            .iter_mut()
            .find(|(registered, open)| *registered == language && open.is_some())
            .expect("test replaces an existing language recipe");
        *registered = Some(opener);
    }

    pub fn demand<D: DerivationKind>(
        &self,
        analyzer: &dyn IAnalyzer,
        inventory: &dyn SelectedMountInventory,
        key: &D::Key,
    ) -> Demanded<D::Output> {
        if !read_frame::named_main_bridge_allows(D::ID) {
            return Demanded::Unavailable(UnavailableCause::ValidationFailed);
        }
        // The lease holds this demand's read snapshot; a store error opening
        // it, or reading the binding, makes the demand unavailable.
        let _lease = match inventory.derivation_read_boxed() {
            Ok(lease) => lease,
            Err(error) => {
                return Demanded::Unavailable(binding_unavailable_for_analyzer(analyzer, error));
            }
        };
        let binding = match binding_for_kind(analyzer, inventory, D::ID) {
            Ok(binding) => binding,
            Err(cause) => return Demanded::Unavailable(cause),
        };
        let authority = AnalyzerAuthority::for_kind(&binding, D::ID);
        let _host = HostGuard::enter(analyzer, inventory, &binding);
        let admitted = matches!(
            authority,
            AnalyzerAuthority::Main
                | AnalyzerAuthority::ConfigurationOnly
                | AnalyzerAuthority::PublishedRustTopology
        ) && D::question(key).language.as_ref().is_some_and(|language| {
            self.declared_route_recipes
                .lock()
                .expect("recipe registry poisoned")
                .iter()
                .any(|(registered, _)| registered == language)
        }) && match authority {
            AnalyzerAuthority::ConfigurationOnly => {
                inventory.proves_configuration_route_recipe(&binding)
            }
            AnalyzerAuthority::PublishedRustTopology => true,
            _ => inventory.proves_declared_rust_route_recipe(&binding),
        };
        let answer = self.engine.demand::<D>(key, binding, authority);
        if matches!(&answer, Demanded::Available { value, .. } if !admitted || !matches!(value, Handle::Retained(_)))
        {
            crate::analyzer::i_analyzer::record_persistence_refusals(analyzer, 1);
        }
        answer
    }

    /// Demand a registered question against the caller's bound selection and
    /// record its canonical identity in the current capture. Selected typed
    /// sources use this route through SelectedAnalyzerServices; standalone
    /// replay opens a different selection and cannot certify their SQL reads.
    /// Kinds requiring the full operation cannot run on this inventory bridge.
    pub fn demand_selected_question(
        &self,
        analyzer: &dyn IAnalyzer,
        inventory: &dyn SelectedMountInventory,
        kind: DerivationKindId,
        question: &DerivationQuestion,
    ) -> ReplayedDemand {
        if brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily::of(
            kind.0,
        )
        .is_some_and(|family| family.memory_only)
        {
            return ReplayedDemand::Unavailable(UnavailableCause::ValidationFailed);
        }
        let _lease = match inventory.derivation_read_boxed() {
            Ok(lease) => lease,
            Err(error) => {
                return ReplayedDemand::Unavailable(binding_unavailable_for_analyzer(
                    analyzer, error,
                ));
            }
        };
        let binding = match binding_for_kind(analyzer, inventory, kind) {
            Ok(binding) => binding,
            Err(cause) => return ReplayedDemand::Unavailable(cause),
        };
        let authority = AnalyzerAuthority::for_selected_question(&binding, kind);
        let _host = HostGuard::enter(analyzer, inventory, &binding);
        self.engine.replay(kind, question, binding, authority)
    }

    pub fn demand_in_operation<D: DerivationKind>(
        &self,
        analyzer: &dyn IAnalyzer,
        operation: &dyn SelectedOperation<'_>,
        key: &D::Key,
    ) -> Demanded<D::Output> {
        let inventory = operation.inventory();
        let _lease = match inventory.derivation_read_boxed() {
            Ok(lease) => lease,
            Err(error) => {
                return Demanded::Unavailable(binding_unavailable_for_analyzer(analyzer, error));
            }
        };
        let binding = match binding_for_kind(analyzer, inventory, D::ID) {
            Ok(binding) => binding,
            Err(cause) => return Demanded::Unavailable(cause),
        };
        let authority = AnalyzerAuthority::for_kind(&binding, D::ID);
        let _host = HostGuard::enter_operation(analyzer, operation, &binding);
        self.engine.demand::<D>(key, binding, authority)
    }

    pub fn try_reuse_in_operation<D: DerivationKind>(
        &self,
        analyzer: &dyn IAnalyzer,
        operation: &dyn SelectedOperation<'_>,
        authority: AnalyzerAuthority,
        key: &D::Key,
    ) -> Option<Demanded<D::Output>> {
        let inventory = operation.inventory();
        let _lease = inventory.derivation_read_boxed().ok()?;
        let binding = inventory.reader_binding().ok()?;
        let _host = HostGuard::enter_operation(analyzer, operation, &binding);
        self.engine.try_reuse::<D>(key, binding, authority)
    }

    /// Check consumed inputs against the acquiring operation, without computing
    /// a missing derivation or publishing the probe's reads and completion.
    /// Success grants input currentness only; the consumer still owns receipt
    /// replay and admission of its cached result.
    pub fn verify_receipt_in_operation(
        &self,
        analyzer: &dyn IAnalyzer,
        operation: &dyn SelectedOperation<'_>,
        receipt: &crate::analyzer::i_analyzer::QueryReadReceipt,
    ) -> bool {
        use crate::analyzer::i_analyzer::{QueryReadReceipt, with_quiet_read_verification};
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{
            BaseInputs, RecordedReadError, verify_recorded_read,
        };

        let ((current, probe), admissible) = with_quiet_read_verification(analyzer, || {
            QueryReadReceipt::capture_deferred(analyzer, || {
                let inventory = operation.inventory();
                let Some(_lease) = inventory.derivation_read_boxed().ok() else {
                    return false;
                };
                let Ok(binding) = inventory.derivation_reader_binding() else {
                    return false;
                };
                let _host = HostGuard::enter_operation(analyzer, operation, &binding);
                let cancelled = || {
                    analyzer
                        .active_query_cancellation()
                        .is_some_and(|token| token.is_cancelled())
                };
                if cancelled() {
                    return false;
                }
                let authority = AnalyzerAuthority::for_binding(&binding);
                let current = receipt.keys_satisfy(|read| {
                    !cancelled()
                        && verify_recorded_read(
                            read,
                            |kind, question| {
                                self.engine
                                    .verify_erased(
                                        kind,
                                        question,
                                        binding.clone(),
                                        AnalyzerAuthority::for_kind(&binding, kind),
                                    )
                                    // A receipt needs only the verified output identity;
                                    // it does not retain a revision-closure stamp.
                                    .map(|identity| (identity, false))
                                    .ok_or(RecordedReadError::Changed)
                            },
                            |read| {
                                VerifyHeadIdentityBaseInputs
                                    .unchanged(read, &binding, &binding, &authority)
                            },
                        )
                        .is_ok()
                });
                current && binding_remains_current() && !cancelled()
            })
        });
        current && probe.reusable() && admissible
    }
}

/// Verify a request-local executable memo receipt against the live analyzer
/// head and bound derivations (#13102).
///
/// - Installs lease, reader binding, and `HostGuard` once per verification call
///   before checking any key.
/// - Fails closed when an active read frame or Rust selected operation blocks
///   opening a verification inventory; ordinary hits churn and acquired replay
///   returns `Unknown`.
/// - Allows non-memory-only `Verification::Recompute` children/kinds and
///   registered `DerivationKind::VERIFIABLE_NOT_RETAINED` kinds inside a scoped
///   per-thread verifying mode with no flight joins or waits.
/// - Fails closed when a receipt spans derivation keys from more than one
///   language.
/// - Uses an exhaustive `ReadKey` and `LookupKind` match with zero wildcards.
pub(crate) fn verify_query_receipt(
    workspace: Option<&crate::analyzer::workspace::WorkspaceAnalyzer>,
    analyzer: &dyn IAnalyzer,
    receipt: &crate::analyzer::i_analyzer::QueryReadReceipt,
    expected_model_view: Option<crate::analyzer::semantic::service::OwnershipModelViewKey>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> bool {
    verify_query_receipt_with_optional_host(
        analyzer.derivations(),
        workspace,
        analyzer,
        receipt,
        expected_model_view,
        None,
        cancellation,
    )
}

pub(crate) fn verify_query_receipt_with_artifact_key(
    workspace: Option<&crate::analyzer::workspace::WorkspaceAnalyzer>,
    analyzer: &dyn IAnalyzer,
    receipt: &crate::analyzer::i_analyzer::QueryReadReceipt,
    expected_model_view: Option<crate::analyzer::semantic::service::OwnershipModelViewKey>,
    current_artifact_key: Option<&crate::analyzer::semantic::SemanticArtifactKey>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> bool {
    verify_query_receipt_with_optional_host(
        analyzer.derivations(),
        workspace,
        analyzer,
        receipt,
        expected_model_view,
        current_artifact_key,
        cancellation,
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn verify_query_receipt_for_test(
    workspace: Option<&crate::analyzer::workspace::WorkspaceAnalyzer>,
    analyzer: &dyn IAnalyzer,
    receipt: &crate::analyzer::i_analyzer::QueryReadReceipt,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> bool {
    let expected_model_view =
        crate::analyzer::semantic::service::current_ownership_model_view_sample(analyzer).key;
    verify_query_receipt(
        workspace,
        analyzer,
        receipt,
        expected_model_view,
        cancellation,
    )
}

fn verify_query_receipt_with_optional_host(
    derivations: Option<&AnalyzerDerivations>,
    workspace: Option<&crate::analyzer::workspace::WorkspaceAnalyzer>,
    analyzer: &dyn IAnalyzer,
    receipt: &crate::analyzer::i_analyzer::QueryReadReceipt,
    expected_model_view: Option<crate::analyzer::semantic::service::OwnershipModelViewKey>,
    current_artifact_key: Option<&crate::analyzer::semantic::SemanticArtifactKey>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> bool {
    use crate::analyzer::i_analyzer::{QueryReadReceipt, with_quiet_read_verification};
    use crate::analyzer::invalidation::DerivedArtifactKind;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::{BaseInputs, OutputIdentity};
    use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
        FactSubject, LookupKind, LookupQuestion, PersistedDerivationFamily, ReadKey,
        WorkspaceFactFamily,
    };

    let cancelled = || {
        cancellation.is_cancelled()
            || analyzer
                .active_query_cancellation()
                .is_some_and(|token| token.is_cancelled())
    };
    if cancelled() {
        return false;
    }
    if !channels_admissible_for_request_local(receipt.channels())
        || receipt
            .incomplete_reasons()
            .iter()
            .any(|reason| reason.is_execution_dependent())
    {
        return false;
    }

    // Pre-scan derivation keys to determine whether we need a route-recipe
    // inventory (and for which single language) before opening any SQL lease.
    let mut derivation_language: Option<Language> = None;
    let mut has_invalid_derivation_key = false;
    let keys_ok = receipt.visit_keys_while(|read| {
        if let ReadKey::Lookup {
            kind: LookupKind::Derivation(derivation_kind),
            question,
            ..
        } = read
        {
            if PersistedDerivationFamily::of(derivation_kind.0)
                .is_some_and(|family| family.memory_only)
            {
                has_invalid_derivation_key = true;
                return false;
            }
            let LookupQuestion::Derivation(q) = question else {
                has_invalid_derivation_key = true;
                return false;
            };
            let Some(language) = q.language else {
                has_invalid_derivation_key = true;
                return false;
            };
            if let Some(existing) = derivation_language {
                if existing != language {
                    has_invalid_derivation_key = true;
                    return false;
                }
            } else {
                derivation_language = Some(language);
            }
        }
        true
    });
    if !keys_ok || has_invalid_derivation_key {
        return false;
    }

    let verify_all_keys = |active_derivations: Option<&AnalyzerDerivations>,
                           inventory: Option<&dyn SelectedMountInventory>,
                           snapshots: Option<&crate::analyzer::store::WorkspaceSnapshots>,
                           pinned_binding: Option<&ReaderBinding>|
     -> bool {
        let fallback_binding = ReaderBinding::unestablished();
        let base_binding = pinned_binding.unwrap_or(&fallback_binding);
        let base_authority = AnalyzerAuthority::for_binding(base_binding);
        receipt.visit_keys_while(|read| {
            if cancelled() {
                return false;
            }
            match read {
                ReadKey::Models(recorded) => {
                    use crate::analyzer::semantic::service::current_ownership_model_view_sample;
                    use crate::analyzer::semantic_model::SemanticModelOverlayStatus;
                    let sample = current_ownership_model_view_sample(analyzer);
                    let status_ok = match sample.activation_status() {
                        Some(SemanticModelOverlayStatus::Ready) => sample.activation_snapshot_matches,
                        Some(SemanticModelOverlayStatus::NoModels) => {
                            sample.no_models_activation_valid && sample.activation_snapshot_matches
                        }
                        None => {
                            sample.model_free_overlay && !sample.snapshot_present
                                && sample.activation_snapshot_matches
                        }
                        _ => false,
                    };
                    if !status_ok {
                        return false;
                    }
                    let matches = if let Some(expected) = expected_model_view {
                        sample.key == Some(expected)
                            && sample.activation_snapshot_matches
                            && (sample.snapshot_models == Some(*recorded)
                                || sample.published_overlay_models == Some(*recorded))
                    } else {
                        crate::analyzer::i_analyzer::current_model_set_read_digest(analyzer)
                            == Some(*recorded)
                    };
                    #[cfg(test)]
                    MODEL_VERIFICATION_HOOK.with(|hook| {
                        if let Some(hook) = hook.borrow_mut().take() {
                            hook(analyzer);
                        }
                    });
                    matches && current_ownership_model_view_sample(analyzer) == sample
                }
                ReadKey::File { .. } | ReadKey::PathAbsent { .. } => VerifyHeadIdentityBaseInputs
                    .unchanged(read, base_binding, base_binding, &base_authority),
                ReadKey::Artifact { id, rel_path } => {
                    if id.kind() != DerivedArtifactKind::SemanticArtifact {
                        return false;
                    }
                    let Some(rel_path) = rel_path.as_deref() else {
                        return false;
                    };
                    // `current_program_semantics_artifact_source` can hit the
                    // query-scoped `prepared_sources` cache, and
                    // `ProjectFileSnapshot` only carries git SHA-1 `oid()` plus
                    // raw bytes (not SHA-256 `ContentIdentity`). Hash the live
                    // snapshot bytes directly to prove the project view (disk or
                    // pinned overlay) matches `revision().content()`.
                    let project = workspace
                        .map(|ws| ws.analyzer().project())
                        .unwrap_or_else(|| analyzer.project());
                    let live_sha256 =
                        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                            let file = project.file_by_rel_path(std::path::Path::new(rel_path))?;
                            let snap = project.read_file_snapshot(&file).ok()?;
                            Some(
                                brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest::sha256(
                                    snap.bytes(),
                                ),
                            )
                        });
                    let Some(live_sha256) = live_sha256 else {
                        return false;
                    };
                    if let Some(ws) = workspace {
                        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
                            ws.analyzer().project().root().to_path_buf(),
                            std::path::Path::new(rel_path),
                        );
                        match ws.current_program_semantics_artifact_source(
                            &file,
                            crate::analyzer::read_verification::ARTIFACT_CURRENCY_SOURCE_BYTES,
                        ) {
                            Ok(
                                crate::analyzer::workspace::SemanticArtifactSourceOutcome::Held(
                                    current,
                                ),
                            ) => {
                                current.key().public_fingerprint() == id.fingerprint()
                                    && current.key().revision().content().as_bytes()
                                        == live_sha256.as_bytes()
                            }
                            _ => false,
                        }
                    } else if let Some(current_key) = current_artifact_key {
                        // Without a workspace head, only the caller's own
                        // artifact key can be checked; any other path fails closed.
                        current_key.path().as_str() == rel_path
                            && current_key.public_fingerprint() == id.fingerprint()
                            && current_key.revision().content().as_bytes() == live_sha256.as_bytes()
                    } else {
                        false
                    }
                }
                ReadKey::Scope {
                    languages,
                    identity,
                } => {
                    analyzer
                        .workspace_content_identities()
                        .and_then(|identities| {
                            identities.scope(|language| languages.contains(&language))
                        })
                        == Some(*identity)
                }
                ReadKey::Index { .. }
                | ReadKey::Policy { .. }
                | ReadKey::Configuration(..)
                | ReadKey::Epoch(..) => false,
                ReadKey::Lookup {
                    kind,
                    question,
                    digest,
                } => match kind {
                    LookupKind::Derivation(derivation_kind) => {
                        let (Some(derivations), Some(inventory), Some(pinned)) =
                            (active_derivations, inventory, pinned_binding)
                        else {
                            return false;
                        };
                        let LookupQuestion::Derivation(q) = question else {
                            return false;
                        };
                        let Ok(kind_binding) =
                            (if AnalyzerAuthority::is_rust_topology_coverage(*derivation_kind) {
                                binding_for_kind(analyzer, inventory, *derivation_kind)
                            } else {
                                Ok(pinned.clone())
                            })
                        else {
                            return false;
                        };
                        let authority = AnalyzerAuthority::for_kind(&kind_binding, *derivation_kind);
                        let proved = match authority {
                            AnalyzerAuthority::ConfigurationOnly => {
                                inventory.proves_configuration_route_recipe(&kind_binding)
                            }
                            AnalyzerAuthority::Main => {
                                inventory.proves_declared_rust_route_recipe(&kind_binding)
                            }
                            AnalyzerAuthority::PublishedRustTopology => true,
                            _ => false,
                        };
                        if !proved {
                            return false;
                        }
                        derivations.engine.verify_erased_with_recompute(
                            *derivation_kind,
                            q,
                            kind_binding,
                            authority,
                        ) == Some(OutputIdentity(*digest))
                    }
                    LookupKind::StoredSemanticIrPublication => {
                        let LookupQuestion::StoredSemanticIrPublication(q) = question else {
                            return false;
                        };
                        let Some(ws) = workspace else {
                            return false;
                        };
                        crate::analyzer::read_verification::stored_semantic_ir_publication_digest(
                            ws,
                            q,
                            crate::analyzer::read_verification::ARTIFACT_CURRENCY_SOURCE_BYTES,
                            cancellation,
                        ) == Some(*digest)
                    }
                    LookupKind::WorkspaceFact => match question {
                        LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::SelectedSourceMembership,
                            ..
                        } => VerifyHeadIdentityBaseInputs.unchanged(
                            read,
                            base_binding,
                            base_binding,
                            &base_authority,
                        ),
                        LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::WorkspaceMetadata,
                            ..
                        } => VerifyHeadIdentityBaseInputs.unchanged(
                            read,
                            base_binding,
                            base_binding,
                            &base_authority,
                        ),
                        // A legacy decode-only family: unsaved-buffer overlays no
                        // longer exist, so no recorded answer verifies.
                        LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::WorkspaceOverlayMembership,
                            ..
                        } => false,
                        LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::SelectedDependencyEvidence,
                            language,
                            subject,
                        } => {
                            let Some(store) = workspace
                                .and_then(|ws| ws.store())
                                .or_else(|| analyzer.analyzer_store_for_reads())
                            else { return false; };
                            let owned_snapshots;
                            let snaps = match snapshots {
                                Some(snaps) => snaps,
                                None => {
                                    let Some(fetched) = analyzer.request_workspace_snapshots_for_reads() else { return false; };
                                    owned_snapshots = fetched;
                                    &owned_snapshots
                                }
                            };
                            crate::analyzer::read_verification::selected_dependency_evidence_digest(
                                store.as_ref(), snaps, *language, subject,
                            ) == Some(*digest)
                        }
                        LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::SelectedLanguageFileInventory,
                            language,
                            subject: FactSubject::Whole,
                        } => crate::analyzer::workspace_authority::selected_language_file_inventory_answer(
                            analyzer, *language,
                        ) == Some(*digest),
                        LookupQuestion::WorkspaceFact {
                            family:
                                family @ (WorkspaceFactFamily::WorkspaceFileListing
                                | WorkspaceFactFamily::WorkspaceFileInventory),
                            language: Language::None,
                            subject: FactSubject::Whole,
                        } => crate::analyzer::workspace_authority::workspace_file_set_answers(
                            analyzer.project(),
                        )
                        .ok()
                        .is_some_and(|answers| {
                            let actual =
                                if *family == WorkspaceFactFamily::WorkspaceFileListing {
                                    answers.listing
                                } else {
                                    answers.inventory
                                };
                            actual == *digest
                        }),
                        _ => false,
                    },
                    LookupKind::ExternalSelection => {
                        let mut memo = crate::analyzer::read_verification::LookupMemo::default();
                        matches!(
                            memo.external_selection_answer(
                                analyzer,
                                || analyzer.external_selection_authorities(),
                                question,
                                cancellation,
                            ),
                            crate::analyzer::read_verification::LookupReplayAnswer::Answer(
                                Some(replayed)
                            ) if replayed == *digest
                        )
                    }
                    LookupKind::RustDeclarationPlacements => {
                        crate::analyzer::read_verification::rust_declaration_placement_digest(
                            analyzer, question,
                        ) == Some(*digest)
                    }
                    LookupKind::Definitions
                    | LookupKind::IdentifierCandidates
                    | LookupKind::ShortNameCandidates => {
                        crate::analyzer::read_verification::name_candidate_lookup_digest(
                            analyzer, *kind, question,
                        ) == Some(*digest)
                    }
                    LookupKind::CertifiedDefinitionAnswer
                    | LookupKind::SelectedReceiverProof
                    | LookupKind::ResolvedName
                    | LookupKind::RustTraitsImplementedByInventory
                    | LookupKind::RustAliasBlobInventory
                    | LookupKind::RustBoundTraitImplInventory
                    | LookupKind::RustUnresolvedTraitImplInventory
                    | LookupKind::RustModuleImportCandidateInventory
                    | LookupKind::RustIdentifierOccurrenceInventory
                    | LookupKind::DeclarationFacts
                    | LookupKind::DeclarationCandidates
                    | LookupKind::SignatureMetadata
                    | LookupKind::Callers
                    | LookupKind::Callees
                    | LookupKind::Usages
                    | LookupKind::Importers
                    | LookupKind::ExtraPossibleImporters
                    | LookupKind::ReferenceCandidates
                    | LookupKind::Descendants
                    | LookupKind::Dispatch
                    | LookupKind::ProcedureDispatch
                    | LookupKind::ArgumentClasses
                    | LookupKind::ConditionalDispatch
                    | LookupKind::ProcedureSummary
                    | LookupKind::StructuralNameInventory
                    | LookupKind::StructuralRoleNameInventory
                    | LookupKind::StructuralRecoveredInventory
                    | LookupKind::StructuralUnreadItemInventory
                    | LookupKind::RustCopyAbsence
                    | LookupKind::RustDropSubject
                    | LookupKind::RustDropInventory
                    | LookupKind::RustMacroInvocations => false,
                },
            }
        })
    };

    let ((current, probe), admissible) = with_quiet_read_verification(analyzer, || {
        QueryReadReceipt::capture_deferred(analyzer, || {
            if cancelled() {
                return false;
            }
            let Some(language) = derivation_language else {
                let _host = HostGuard::enter_analyzer_only(analyzer);
                return verify_all_keys(None, None, None, None) && !cancelled();
            };
            if read_frame::active()
                || brokk_bifrost_resolution_api::backend::store_backend()
                    .rust_selected_operation_active()
            {
                #[cfg(any(test, feature = "test-support"))]
                ACTIVE_FRAME_VERIFICATION_REFUSALS
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return false;
            }
            let delegate_analyzer: &dyn IAnalyzer = match workspace {
                Some(crate::analyzer::workspace::WorkspaceAnalyzer::Multi(multi)) => multi
                    .delegates()
                    .get(&language)
                    .map_or(analyzer, |delegate| delegate.analyzer()),
                _ => (analyzer as &dyn std::any::Any)
                    .downcast_ref::<crate::analyzer::multi_analyzer::MultiAnalyzer>()
                    .and_then(|multi| {
                        multi
                            .delegates()
                            .get(&language)
                            .map(|delegate| delegate.analyzer())
                    })
                    .unwrap_or(analyzer),
            };
            let Some(derivations) = delegate_analyzer.derivations().or(derivations) else {
                return false;
            };
            let opener = derivations
                .declared_route_recipes
                .lock()
                .expect("recipe registry poisoned")
                .iter()
                .find(|(registered, open)| *registered == language && open.is_some())
                .and_then(|(_, open)| *open);
            let Some(opener) = opener else {
                return false;
            };
            let Some(before) = delegate_analyzer.request_workspace_snapshots_for_reads() else {
                return false;
            };
            let mut verified = false;
            let opened = opener(delegate_analyzer, &before, &mut |inventory| {
                let matches_head = inventory.languages().is_ok_and(|languages| {
                    languages.iter().all(|selected| {
                        before
                            .values()
                            .any(|snapshot| snapshot == &selected.snapshot_id())
                    })
                });
                if !matches_head {
                    return;
                }
                let Ok(_lease) = inventory.derivation_read_boxed() else {
                    return;
                };
                let Ok(binding) = inventory.derivation_reader_binding() else {
                    return;
                };
                if !binding.is_established() {
                    return;
                }
                let _host = HostGuard::enter(delegate_analyzer, inventory, &binding);
                verified = verify_all_keys(
                    Some(derivations),
                    Some(inventory),
                    Some(&before),
                    Some(&binding),
                ) && binding_remains_current()
                    && !cancelled();
            });
            opened.is_ok() && verified
        })
    });
    current && admissible && channels_admissible_for_request_local(probe.channels()) && !cancelled()
}

impl AnalyzerDerivations {
    /// Forget Rust unit summaries a reconcile pass changed or closed.
    /// Correctness does not depend on it (summaries recompute on every new
    /// binding); it frees their entries early.
    pub fn forget_rust_units(&self, report: &UnitSummaryReconciliation) {
        let rust = |keys: &[(String, [u8; 32])]| {
            keys.iter()
                .filter(|(lang, _)| lang == "rust")
                .map(|(_, key)| *key)
                .collect::<Vec<_>>()
        };
        let added = rust(&report.added);
        let closed = rust(&report.closed);
        for key in rust(&report.output_changed)
            .iter()
            .chain(&added)
            .chain(&closed)
        {
            self.engine.forget::<UnitSummaryKind>(key);
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn verify_erased_for_test(
        &self,
        analyzer: &dyn IAnalyzer,
        inventory: &dyn SelectedMountInventory,
        kind: DerivationKindId,
        question: &DerivationQuestion,
    ) -> Option<brokk_bifrost_semantic::analyzer::semantic::derivation::OutputIdentity> {
        let _lease = inventory.derivation_read_boxed().ok()?;
        let binding = binding_for_kind(analyzer, inventory, kind).ok()?;
        let _host = HostGuard::enter(analyzer, inventory, &binding);
        let authority = AnalyzerAuthority::for_kind(&binding, kind);
        self.engine
            .verify_erased(kind, question, binding.clone(), authority)
    }

    pub fn counters(
        &self,
        kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
    ) -> brokk_bifrost_semantic::analyzer::semantic::derivation::KindCounters {
        self.engine.counters(kind)
    }
}

pub fn rust_route_question_identity(
    analyzer: &dyn IAnalyzer,
    store: &crate::analyzer::store::AnalyzerStore,
    snapshot: WorkspaceSnapshotId,
) -> read_frame::ReadFrameIdentity {
    read_frame::ReadFrameIdentity {
        analyzer: analyzer as *const dyn IAnalyzer as *const () as usize,
        store: store as *const crate::analyzer::store::AnalyzerStore as *const () as usize,
        selection: None,
        query_domain: crate::analyzer::i_analyzer::current_request_cache_domain().unwrap_or(0),
        operation: None,
        snapshot: Some(snapshot),
    }
}

pub fn selected_rust_snapshot(
    inventory: &dyn SelectedMountInventory,
) -> Result<WorkspaceSnapshotId, String> {
    inventory
        .languages()
        .map_err(|error| error.to_string())?
        .iter()
        .find(|language| language.semantic_language() == Language::Rust)
        .map(|language| language.snapshot_id())
        .ok_or_else(|| "no selected Rust snapshot".to_string())
}

/// Read the selected Rust snapshot while preserving typed store failures.
pub fn selected_rust_snapshot_store(
    inventory: &dyn SelectedMountInventory,
) -> brokk_bifrost_store_api::error::Result<WorkspaceSnapshotId> {
    inventory
        .languages()?
        .iter()
        .find(|language| language.semantic_language() == Language::Rust)
        .map(|language| language.snapshot_id())
        .ok_or_else(|| brokk_bifrost_store_api::error::StoreError::new("no selected Rust snapshot"))
}

fn read_unit_summary(key: &[u8; 32]) -> Result<UnitLive, String> {
    let _scope = attribution::enter_scope("unit_summary", CoverageClass::RecomputeOnCurrency);
    with_bound_inventory(|inventory| {
        inventory
            .live_unit_summary(
                &selected_rust_snapshot(inventory)?,
                key,
                brokk_bifrost_resolution_api::backend::store_backend()
                    .identities()
                    .resolution_bundle_epoch(Language::Rust),
                brokk_bifrost_resolution_api::backend::store_backend()
                    .identities()
                    .rust_unit_summary_derivation_identity(),
            )
            .map_err(|error| error.to_string())
    })
}

/// Register Rust's live unit-summary predicate. Other languages wait until
/// their question fields determine the exact live-summary predicate.
pub fn register_rust_unit_kinds<R: DerivationRevision, A: DerivationAuthority>(
    engine: &DerivationEngine<R, A>,
    unit_summary: UnitSummaryKind,
) {
    engine.register(unit_summary);
}

#[cfg(test)]
mod integration_tests {
    use super::*;

    fn no_models_input() -> crate::analyzer::semantic_model::SemanticModelInput {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelInput, SemanticModelOverlayStatus,
        };
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::NoModels,
        ))
    }

    fn overlay_input(
        overlay: Arc<crate::analyzer::semantic_model::SemanticModelOverlay>,
    ) -> crate::analyzer::semantic_model::SemanticModelInput {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelInput, SemanticModelOverlayStatus, runtime,
        };
        let active = Arc::new(runtime::resolved_active_models_fixture(
            overlay.active_model_set_hash(),
            vec![],
        ));
        let snapshot = crate::test_support::test_snapshot_from_overlay(active, overlay);
        SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            Some(snapshot),
            SemanticModelOverlayStatus::Ready,
        ))
    }

    #[test]
    fn selected_query_derivation_owners_are_registered_for_recompute() {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Verification;
        use brokk_bifrost_store::analyzer::store::selected_read::registry::{QueryClass, queries};

        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        for query in queries().filter(|query| query.class == QueryClass::DerivationInput) {
            let owner = query.owner.expect("derivation-input query declares OWNER");
            assert_eq!(
                host.engine.registered_verification_for_test(owner),
                Some(Verification::Recompute),
                "{} requires a registered recompute OWNER: {owner:?}",
                query.name,
            );
        }
    }

    struct ModelsRead;

    impl DerivationKind for ModelsRead {
        type Key = u8;
        type Output = String;
        const ID: DerivationKindId = DerivationKindId("test:models_read:v1");
        const STRATUM: u16 = 0;
        const VERIFY: Verification = Verification::BaseInputs;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[];

        fn question(_: &u8) -> DerivationQuestion {
            UnitSummaryKind::question(&[7; 32])
        }
        fn key_from_question(q: &DerivationQuestion) -> Option<u8> {
            UnitSummaryKind::key_from_question(q).map(|_| 0)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            _: &mut DerivationFrame<'_, R, A>,
            _: &u8,
        ) -> Computed<String> {
            let value = with_current_analyzer(|analyzer| {
                analyzer
                    .semantic_model_overlay_read()
                    .published()
                    .map(|overlay| overlay.active_model_set_hash().to_owned())
                    .unwrap_or_else(|| "no-models".to_owned())
            });
            Computed::Available {
                value,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(value: &String, hash: &mut CanonicalHasher) {
            hash.value(value.as_bytes());
        }
    }

    struct ModelsParent;
    impl DerivationKind for ModelsParent {
        type Key = u8;
        type Output = String;
        const ID: DerivationKindId = DerivationKindId("test:receipt_models_parent:v1");
        const STRATUM: u16 = 1;
        const VERIFY: Verification = Verification::BaseInputs;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[(ModelsRead::ID, 0)];
        fn question(key: &u8) -> DerivationQuestion {
            ModelsRead::question(key)
        }
        fn key_from_question(question: &DerivationQuestion) -> Option<u8> {
            ModelsRead::key_from_question(question)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            frame: &mut DerivationFrame<'_, R, A>,
            key: &u8,
        ) -> Computed<String> {
            match frame.demand::<ModelsRead>(key) {
                Demanded::Available { value, .. } => Computed::Available {
                    value: value.to_string(),
                    complete: true,
                    validity: ReuseValidity::Reusable,
                    reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                },
                Demanded::Unavailable(cause) => Computed::Unavailable(cause),
            }
        }
        fn output_projection(value: &String, hash: &mut CanonicalHasher) {
            ModelsRead::output_projection(value, hash);
        }
    }

    #[test]
    fn receipt_verification_checks_transitive_inputs_without_computing_or_replaying() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
        use crate::analyzer::semantic::ids::StableDigest;
        use crate::analyzer::semantic_model::{SemanticModelOverlay, runtime};

        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let project = crate::inline_project::InlineTestProject::new()
            .file("main.rs", "fn main() {}\n")
            .build();
        let languages = [fixture.language()];
        let operation = crate::analyzer::store_support::test_support::operation_fixture_support::open_ready_operation(
            &fixture.store,
            SelectedResolutionOperationInput::new(project.project(), &fixture.workspace_id, &fixture.snapshots, &languages, &[]),
            &crate::CancellationToken::default(),
        );
        let _lease = operation.ready.inventory.derivation_read_boxed().unwrap();
        assert!(_lease.is_some());
        let binding = operation
            .ready
            .inventory
            .derivation_reader_binding()
            .unwrap();
        let analyzer = MultiAnalyzer::default();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let host = AnalyzerDerivations::new(&budget);
        host.register(ModelsRead);
        host.register(ModelsParent);
        let (answer, captured) = QueryReadReceipt::capture_deferred(&analyzer, || {
            host.demand_in_operation::<ModelsParent>(&analyzer, &operation, &0)
        });
        assert!(matches!(
            answer,
            Demanded::Available {
                value: Handle::Retained(_),
                ..
            }
        ));
        let mut retained = captured.clone();
        assert!(retained.retain_root().nested_entries > 0);
        let calls = (
            host.counters(ModelsRead::ID).recomputed,
            host.counters(ModelsParent::ID).recomputed,
        );
        for receipt in [&captured, &retained] {
            let (current, probe) = QueryReadReceipt::capture_deferred(&analyzer, || {
                host.verify_receipt_in_operation(&analyzer, &operation, receipt)
            });
            assert!(current);
            assert!(probe.keys_satisfy(|_| false));
            assert!(probe.reusable());
        }
        let overlay = Arc::new(
            SemanticModelOverlay::build(
                &analyzer,
                &Arc::new(runtime::resolved_active_models_fixture(
                    "test:receipt-model-change",
                    vec![],
                )),
                &crate::CancellationToken::default(),
                u64::MAX,
                &budget,
            )
            .unwrap(),
        );
        {
            let _models =
                AnalyzerQueryScope::with_semantic_model_input(&analyzer, overlay_input(overlay));
            for receipt in [&captured, &retained] {
                assert!(!host.verify_receipt_in_operation(&analyzer, &operation, receipt));
            }
            assert_eq!(
                (
                    host.counters(ModelsRead::ID).recomputed,
                    host.counters(ModelsParent::ID).recomputed
                ),
                calls
            );
        }
        assert!(host.verify_receipt_in_operation(&analyzer, &operation, &captured));
        // Neither an unsupported base key nor a malformed child question is
        // evidence for a current receipt, and neither triggers a demand.
        for key in [
            ReadKey::Configuration(StableDigest::sha256(b"unsupported")),
            ReadKey::Lookup {
                kind: LookupKind::Derivation(ModelsParent::ID),
                question: LookupQuestion::RustPlacedDeclaration {
                    blob: [0; 20],
                    declaration: 0,
                    rel_path: "main.rs".into(),
                },
                digest: StableDigest::sha256(b"malformed"),
            },
        ] {
            let (_, receipt) =
                QueryReadReceipt::capture_deferred(&analyzer, || analyzer.record_read(key));
            assert!(!host.verify_receipt_in_operation(&analyzer, &operation, &receipt));
        }
        let cancellation = crate::CancellationToken::default();
        cancellation.cancel();
        {
            let _scope = AnalyzerQueryScope::with_cancellation(&analyzer, &cancellation);
            assert!(!host.verify_receipt_in_operation(&analyzer, &operation, &captured));
        }
        assert_eq!(
            operation
                .ready
                .inventory
                .derivation_reader_binding()
                .unwrap(),
            binding
        );
        assert_eq!(
            (
                host.counters(ModelsRead::ID).recomputed,
                host.counters(ModelsParent::ID).recomputed
            ),
            calls
        );
    }

    #[test]
    fn receipt_probe_contains_pending_models_variant_errors_and_file_changes() {
        use crate::analyzer::i_analyzer::{QueryReadReceipt, current_model_set_read_digest};
        use crate::analyzer::read_ledger::{
            FactSubject, LookupKind, LookupQuestion, ReadKey, WorkspaceFactFamily,
        };
        use crate::analyzer::semantic::{SemanticBudget, SemanticWork};
        use crate::analyzer::semantic_model::runtime::SemanticModelOverlayRead;
        use crate::analyzer::workspace::EmptyAnalyzer;
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        use brokk_bifrost_core::analyzer::project::Project;
        use brokk_bifrost_core::gitblob::ParseVariant;

        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = crate::inline_project::InlineTestProject::new()
            .file("main.cs", "class C {}\n")
            .file("main.rb", "class C\nend\n")
            .build();
        let analyzer = EmptyAnalyzer::new(project.project_dyn());
        let inventory_workspace =
            crate::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
                project.certified_project_dyn(),
                Default::default(),
                &std::collections::BTreeSet::from([Language::Ruby]),
            )
            .unwrap();
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let languages = [fixture.language()];
        let operation = crate::analyzer::store_support::test_support::operation_fixture_support::open_ready_operation(
            &fixture.store,
            SelectedResolutionOperationInput::new(project.project(), &fixture.workspace_id, &fixture.snapshots, &languages, &[]),
            &crate::CancellationToken::default(),
        );
        let _lease = operation.ready.inventory.derivation_read_boxed().unwrap();
        assert!(_lease.is_some());
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        let file = project.file("main.cs");
        let snapshot = project.project().read_file_snapshot(&file).unwrap();
        let inventory =
            crate::analyzer::workspace_authority::selected_language_file_inventory_answer(
                inventory_workspace.analyzer(),
                Language::Ruby,
            )
            .unwrap();
        let (_, inventory_receipt) =
            QueryReadReceipt::capture_deferred(inventory_workspace.analyzer(), || {
                inventory_workspace.analyzer().record_read(ReadKey::lookup(
                    LookupKind::WorkspaceFact,
                    LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::SelectedLanguageFileInventory,
                        language: Language::Ruby,
                        subject: FactSubject::Whole,
                    },
                    inventory,
                ));
            });
        assert!(verify_query_receipt_for_test(
            None,
            inventory_workspace.analyzer(),
            &inventory_receipt,
            &crate::CancellationToken::default()
        ));
        let (_, file_receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
            analyzer.record_read(ReadKey::File {
                language: Language::CSharp,
                rel_path: "main.cs".into(),
                blob: snapshot.oid(),
                parse_variant: ParseVariant::Empty,
            });
        });
        let model_analyzer = MultiAnalyzer::default();
        let (_, models) = QueryReadReceipt::capture_deferred(&model_analyzer, || {
            model_analyzer.record_read(ReadKey::Models(
                current_model_set_read_digest(&model_analyzer).unwrap(),
            ));
        });
        assert!(host.verify_receipt_in_operation(&analyzer, &operation, &file_receipt));
        std::fs::write(project.root().join("main.cs"), "class Changed {}\n").unwrap();
        assert!(!host.verify_receipt_in_operation(&analyzer, &operation, &file_receipt));
        assert!(verify_query_receipt_for_test(
            None,
            inventory_workspace.analyzer(),
            &inventory_receipt,
            &crate::CancellationToken::default()
        ));
        let added = project.file("added.rb");
        added.write("class Added\nend\n").unwrap();
        assert!(verify_query_receipt_for_test(
            None,
            inventory_workspace.analyzer(),
            &inventory_receipt,
            &crate::CancellationToken::default()
        ));
        let updated_inventory =
            inventory_workspace.update(&std::collections::BTreeSet::from([added]));
        assert!(!verify_query_receipt_for_test(
            None,
            updated_inventory.analyzer(),
            &inventory_receipt,
            &crate::CancellationToken::default()
        ));
        std::fs::write(project.root().join("main.cs"), "class C {}\n").unwrap();
        assert!(host.verify_receipt_in_operation(&analyzer, &operation, &file_receipt));

        let failed_analyzer = analyzer
            .clone()
            .with_csharp_parse_variant_error_for_test("receipt variant read failed");
        {
            let scope = AnalyzerQueryScope::for_advisory_read(&failed_analyzer);
            assert!(failed_analyzer.selected_parse_variant(&file).is_none());
            assert!(
                scope.store_error().is_some(),
                "the fixture really fails its variant read"
            );
        }

        let mut semantic_budget = SemanticBudget::default();
        semantic_budget.charge_work(SemanticWork {
            nested_entries: 7,
            ..Default::default()
        });
        let state = |budget: &SemanticBudget| {
            (
                budget.performed(),
                budget.resident(),
                budget.resident_peak(),
                budget.refusal_count(),
            )
        };
        let before = state(&semantic_budget);
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let (_, outer) = {
            let _pending = AnalyzerQueryScope::with_semantic_model_activation_read(
                &model_analyzer,
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    None,
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Pending {
                        stage: crate::analyzer::semantic_model::SemanticModelWarmStage::SelectedNotPublished,
                        pending_acquisitions: Vec::new(), shipped_pack_acquisition: None,
                    },
                ),
            );
            // Confirm the real model owner before opening the evidence whose
            // purity we check; the control getter is itself an ordinary read.
            assert!(matches!(
                model_analyzer.semantic_model_overlay_read(),
                SemanticModelOverlayRead::Pending(_)
            ));
            QueryReadReceipt::capture_deferred(&model_analyzer, || {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&model_analyzer);
                assert!(!host.verify_receipt_in_operation(&model_analyzer, &operation, &models));
                assert!(scope.captured_read_incompleteness().is_empty());
                assert!(scope.store_error().is_none());
            })
        };
        assert!(outer.keys_satisfy(|_| false));
        assert!(outer.reusable());
        let (_, errors) = QueryReadReceipt::capture_deferred(&failed_analyzer, || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&failed_analyzer);
            assert!(!host.verify_receipt_in_operation(&failed_analyzer, &operation, &file_receipt));
            assert!(scope.captured_read_incompleteness().is_empty());
            assert!(scope.store_error().is_none());
        });
        assert!(errors.keys_satisfy(|_| false));
        assert!(errors.reusable());
        assert!(evaluation.verdict().is_content());
        assert_eq!(state(&semantic_budget), before);
        assert!(host.verify_receipt_in_operation(&analyzer, &operation, &file_receipt));
        assert!(host.verify_receipt_in_operation(&model_analyzer, &operation, &models));
    }

    #[test]
    #[hardwon(
        "#12932: a derivation reader-binding SQLite failure was reported as provider incompleteness"
    )]
    fn reader_binding_failure_is_a_recorded_store_failure() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let project = crate::inline_project::InlineTestProject::new()
            .file("main.rs", "fn main() {}\n")
            .build();
        let languages = [fixture.language()];
        let operation = crate::analyzer::store_support::test_support::operation_fixture_support::open_ready_operation(
            &fixture.store,
            SelectedResolutionOperationInput::new(project.project(), &fixture.workspace_id, &fixture.snapshots, &languages, &[]),
            &crate::CancellationToken::default(),
        );
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        host.register(ModelsRead);
        let scope = AnalyzerQueryScope::new(&analyzer);
        brokk_bifrost_store::analyzer::store::resolution_selection::inject_derivation_binding_failure_for_test();
        let answer = host.demand_in_operation::<ModelsRead>(&analyzer, &operation, &0);
        assert!(
            matches!(
                answer,
                Demanded::Unavailable(UnavailableCause::StoreFailure)
            ),
            "a binding SQLite failure is a store failure, not provider incompleteness"
        );
        let error = scope
            .store_error()
            .expect("the binding failure is recorded on the query scope");
        assert!(
            error
                .to_string()
                .contains("injected reader binding failure"),
            "{error}"
        );
    }

    #[test]
    #[hardwon(
        "#13102: an equal reader binding replayed a derivation from an earlier nested model scope"
    )]
    fn same_reader_binding_does_not_hide_nested_model_changes() {
        use crate::analyzer::semantic_model::SemanticModelOverlay;
        use crate::analyzer::semantic_model::runtime::resolved_active_models_fixture;
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let analyzer = MultiAnalyzer::default();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let host = AnalyzerDerivations::new(&budget);
        host.engine.register(ModelsRead);
        let overlay = Arc::new(
            SemanticModelOverlay::build(
                &analyzer,
                &Arc::new(resolved_active_models_fixture(
                    "test:same-binding-models",
                    vec![],
                )),
                &crate::CancellationToken::default(),
                u64::MAX,
                &budget,
            )
            .unwrap(),
        );
        let expected = overlay.active_model_set_hash().to_owned();
        // Keep exactly one inventory/binding across these nested scopes. The
        // older #9755 regression opened a fresh inventory for every demand.
        let inventory = fixture.open_ready(&[]);
        let _lease = inventory.derivation_read_boxed().unwrap();
        assert!(
            _lease.is_some(),
            "this test owns one continuously live read lease"
        );
        let demand = |selected| {
            let _scope = AnalyzerQueryScope::with_semantic_model_input(&analyzer, selected);
            match host.demand::<ModelsRead>(&analyzer, &*inventory, &0) {
                Demanded::Available { value, .. } => value.to_string(),
                Demanded::Unavailable(cause) => panic!("models read unavailable: {cause:?}"),
            }
        };
        assert_eq!(demand(no_models_input()), "no-models");
        assert_eq!(demand(no_models_input()), "no-models");
        assert_eq!(
            host.counters(ModelsRead::ID).current_hits,
            1,
            "the control actually reuses one reader binding"
        );
        assert_eq!(
            demand(overlay_input(overlay)),
            expected,
            "a different effective model input cannot use the old current hit"
        );
        assert_eq!(
            demand(no_models_input()),
            "no-models",
            "removing the effective model input also changes the answer"
        );
    }

    #[test]
    #[hardwon("#14377: a proven model-free receipt stops verifying when a snapshot appears")]
    fn ownership_model_free_receipt_requires_proven_absence() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::semantic::service::current_ownership_model_view_sample;
        use crate::analyzer::semantic_model::runtime::snapshot_without_overlay_fixture;
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelOverlayStatus,
        };

        let analyzer = MultiAnalyzer::default();
        let cancellation = crate::CancellationToken::default();
        let (receipt, expected) = {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.semantic_model_overlay_read();
            });
            let expected = current_ownership_model_view_sample(&analyzer).key;
            assert!(verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
            assert!(verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                None,
                &cancellation
            ));
            (receipt, expected)
        };
        {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels),
            );
            let expected = current_ownership_model_view_sample(&analyzer).key;
            assert!(verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
        }
        {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(
                    Some(snapshot_without_overlay_fixture(
                        "test:model-free-then-active",
                    )),
                    SemanticModelOverlayStatus::Ready,
                ),
            );
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
            let current = current_ownership_model_view_sample(&analyzer).key;
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                current,
                &cancellation
            ));
        }
    }

    #[test]
    #[hardwon("#14377: a settled empty snapshot verifies both its model and absent overlay reads")]
    fn ownership_settled_empty_snapshot_verifies_both_model_channels() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::semantic::service::current_ownership_model_view_sample;
        use crate::analyzer::semantic_model::runtime::{
            SemanticModelRuntimeLifecycle, SemanticModelRuntimeOutcome,
            publish_nonempty_snapshot_fixture, snapshot_without_overlay_fixture,
        };
        use crate::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead, SemanticModelOverlayStatus,
        };
        let analyzer = MultiAnalyzer::default();
        let cancellation = crate::CancellationToken::default();
        let snapshot = snapshot_without_overlay_fixture("test:settled-empty");
        let runtime = SemanticModelRuntimeOutcome::Ready {
            active: Arc::clone(snapshot.active_models()),
            snapshot,
            lifecycle: SemanticModelRuntimeLifecycle::Built,
        };
        let activation =
            SemanticModelActivationRead::reduce(SemanticModelActivationInput::Runtime {
                ecosystems: &[],
                runtime: Some(&runtime),
            });
        assert_eq!(activation.status(), &SemanticModelOverlayStatus::NoModels);
        assert!(
            activation
                .snapshot()
                .unwrap()
                .active_models()
                .shards()
                .is_empty()
        );
        let (receipts, expected) = {
            let _scope =
                AnalyzerQueryScope::with_semantic_model_activation_read(&analyzer, activation);
            let (_, snapshot_read) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.active_semantic_model_snapshot();
            });
            let (_, overlay_read) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.semantic_model_overlay_read();
            });
            let (_, both) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.active_semantic_model_snapshot();
                let _ = analyzer.semantic_model_overlay_read();
            });
            let expected = current_ownership_model_view_sample(&analyzer).key;
            for receipt in [&snapshot_read, &overlay_read, &both] {
                assert!(verify_query_receipt(
                    None,
                    &analyzer,
                    receipt,
                    expected,
                    &cancellation
                ));
            }
            ([snapshot_read, overlay_read, both], expected)
        };
        publish_nonempty_snapshot_fixture(&analyzer);
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let current = current_ownership_model_view_sample(&analyzer).key;
        for receipt in &receipts {
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                receipt,
                expected,
                &cancellation
            ));
        }
        assert!(!verify_query_receipt(
            None,
            &analyzer,
            &receipts[1],
            current,
            &cancellation
        ));
        let nonempty = analyzer.active_semantic_model_snapshot().unwrap();
        assert!(!nonempty.active_models().shards().is_empty());
        let _inconsistent = AnalyzerQueryScope::with_semantic_model_activation_read(
            &analyzer,
            SemanticModelActivationRead::for_test(
                Some(nonempty),
                SemanticModelOverlayStatus::NoModels,
            ),
        );
        let inconsistent_view = current_ownership_model_view_sample(&analyzer).key;
        assert!(!verify_query_receipt(
            None,
            &analyzer,
            &receipts[1],
            inconsistent_view,
            &cancellation
        ));
    }

    #[test]
    #[hardwon("#14377: an overlay-free activation verifies only snapshot model reads")]
    fn ownership_overlay_free_receipts_verify_only_snapshot_models() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::semantic::service::current_ownership_model_view_sample;
        use crate::analyzer::semantic_model::runtime::snapshot_without_overlay_fixture;
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelOverlayStatus,
        };

        let analyzer = MultiAnalyzer::default();
        let a = snapshot_without_overlay_fixture("test:ownership-models-a");
        let b = snapshot_without_overlay_fixture("test:ownership-models-b");
        let cancellation = crate::CancellationToken::default();
        let (receipt, expected) = {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(
                    Some(a.clone()),
                    SemanticModelOverlayStatus::Ready,
                ),
            );
            let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
                assert!(analyzer.active_semantic_model_snapshot().is_some());
            });
            let expected = current_ownership_model_view_sample(&analyzer).key;
            assert!(verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
            let (_, both) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.active_semantic_model_snapshot();
                let _ = analyzer.semantic_model_overlay_read();
            });
            assert_ne!(
                analyzer.model_set_digest(None),
                analyzer.model_snapshot_digest(Some(&a))
            );
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &both,
                expected,
                &cancellation
            ));
            let (_, consumed) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.active_semantic_model_snapshot();
                let _ = analyzer.semantic_model_overlay_read().published();
            });
            assert!(!consumed.incomplete_reasons().is_empty());
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &consumed,
                expected,
                &cancellation
            ));
            (receipt, expected)
        };
        {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(Some(b), SemanticModelOverlayStatus::Ready),
            );
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
        }
        for status in [
            SemanticModelOverlayStatus::Pending {
                stage:
                    crate::analyzer::semantic_model::SemanticModelWarmStage::SelectedNotPublished,
                pending_acquisitions: vec![],
                shipped_pack_acquisition: None,
            },
            SemanticModelOverlayStatus::Partial {
                reasons: vec!["partial".into()],
            },
            SemanticModelOverlayStatus::Unavailable {
                reason: "failed".into(),
                budget: None,
            },
        ] {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(Some(a.clone()), status),
            );
            let expected = current_ownership_model_view_sample(&analyzer).key;
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
        }
    }

    #[test]
    #[hardwon("#14377: a retained published overlay cannot validate an older activation")]
    fn ownership_models_reject_overlay_publication_and_nonready_retained_snapshot() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::semantic::service::current_ownership_model_view_sample;
        use crate::analyzer::semantic_model::runtime::{
            snapshot_from_overlay_fixture, snapshot_without_overlay_fixture,
        };
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelOverlay, SemanticModelOverlayStatus,
            SemanticModelWarmStage,
        };
        let analyzer = MultiAnalyzer::default();
        let a = snapshot_without_overlay_fixture("test:overlay-publication");
        let cancellation = crate::CancellationToken::default();
        let (receipt, expected) = {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(
                    Some(a.clone()),
                    SemanticModelOverlayStatus::Ready,
                ),
            );
            let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.active_semantic_model_snapshot();
            });
            (receipt, current_ownership_model_view_sample(&analyzer).key)
        };
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let overlay = Arc::new(
            SemanticModelOverlay::build(
                &analyzer,
                a.active_models(),
                &cancellation,
                u64::MAX,
                &budget,
            )
            .unwrap(),
        );
        let published = snapshot_from_overlay_fixture(Arc::clone(a.active_models()), overlay);
        {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(
                    Some(published.clone()),
                    SemanticModelOverlayStatus::Ready,
                ),
            );
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
            let expected = current_ownership_model_view_sample(&analyzer).key;
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
            let (_, current_receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.active_semantic_model_snapshot();
            });
            assert!(verify_query_receipt(
                None,
                &analyzer,
                &current_receipt,
                expected,
                &cancellation
            ));
        }
        for status in [
            SemanticModelOverlayStatus::Pending {
                stage: SemanticModelWarmStage::SelectedNotPublished,
                pending_acquisitions: vec![],
                shipped_pack_acquisition: None,
            },
            SemanticModelOverlayStatus::Partial {
                reasons: vec!["partial".into()],
            },
            SemanticModelOverlayStatus::Unavailable {
                reason: "failed".into(),
                budget: None,
            },
        ] {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                SemanticModelActivationRead::for_test(Some(published.clone()), status),
            );
            let expected = current_ownership_model_view_sample(&analyzer).key;
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
        }
    }

    #[test]
    #[hardwon("#14377: split model channels must verify only in their original view")]
    fn split_model_channels_verify_and_replay_only_in_their_view() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::read_ledger::ReadKey;
        use crate::analyzer::semantic::service::current_ownership_model_view_sample;
        use crate::analyzer::semantic_model::runtime::{
            resolved_active_models_fixture, snapshot_from_overlay_fixture,
        };
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelOverlay, SemanticModelOverlayStatus,
        };

        let analyzer = MultiAnalyzer::default();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let cancellation = crate::CancellationToken::default();
        let active_a = Arc::new(resolved_active_models_fixture("test:split-a", vec![]));
        let active_b = Arc::new(resolved_active_models_fixture("test:split-b", vec![]));
        let overlay = |active: &Arc<_>| {
            Arc::new(
                SemanticModelOverlay::build(&analyzer, active, &cancellation, u64::MAX, &budget)
                    .unwrap(),
            )
        };
        let overlay_a = overlay(&active_a);
        let overlay_b = overlay(&active_b);
        let split = snapshot_from_overlay_fixture(active_a.clone(), overlay_b.clone());
        let input = |snapshot| {
            SemanticModelActivationRead::for_test(Some(snapshot), SemanticModelOverlayStatus::Ready)
        };
        let (receipts, expected) = {
            let _scope =
                AnalyzerQueryScope::with_semantic_model_activation_read(&analyzer, input(split));
            let snapshot_digest = analyzer.model_set_digest(Some(active_a.active_model_set_hash()));
            let overlay_digest = analyzer.model_set_digest(Some(overlay_b.active_model_set_hash()));
            assert_ne!(snapshot_digest, overlay_digest);
            let (_, snapshot_read) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.active_semantic_model_snapshot();
            });
            let (_, overlay_read) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.semantic_model_overlay_read().published();
            });
            let (_, both) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.active_semantic_model_snapshot();
                let _ = analyzer.semantic_model_overlay_read().published();
            });
            let expected = current_ownership_model_view_sample(&analyzer).key;
            for receipt in [&snapshot_read, &overlay_read, &both] {
                assert!(verify_query_receipt(
                    None,
                    &analyzer,
                    receipt,
                    expected,
                    &cancellation
                ));
                let (answer, replayed) = QueryReadReceipt::capture_deferred(&analyzer, || {
                    receipt.replay(&analyzer);
                    42
                });
                assert_eq!(answer, 42);
                assert_eq!(replayed.digest(), receipt.digest());
            }
            let (_, no_models) = QueryReadReceipt::capture_deferred(&analyzer, || {
                analyzer.record_read(ReadKey::Models(analyzer.model_set_digest(None)))
            });
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &no_models,
                expected,
                &cancellation
            ));
            ([snapshot_read, overlay_read, both], expected)
        };
        for changed in [
            snapshot_from_overlay_fixture(active_b.clone(), overlay_b.clone()),
            snapshot_from_overlay_fixture(active_a.clone(), overlay_a.clone()),
        ] {
            let _scope =
                AnalyzerQueryScope::with_semantic_model_activation_read(&analyzer, input(changed));
            for receipt in &receipts {
                assert!(!verify_query_receipt(
                    None,
                    &analyzer,
                    receipt,
                    expected,
                    &cancellation
                ));
            }
        }
        // The old overlay digest equals the new snapshot digest. Membership
        // alone would accept it after the overlay is replaced.
        let (old_overlay_receipt, old_view) = {
            let old = snapshot_from_overlay_fixture(active_a.clone(), overlay_a);
            let _scope =
                AnalyzerQueryScope::with_semantic_model_activation_read(&analyzer, input(old));
            let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _ = analyzer.semantic_model_overlay_read().published();
            });
            (receipt, current_ownership_model_view_sample(&analyzer).key)
        };
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            &analyzer,
            input(snapshot_from_overlay_fixture(active_a, overlay_b)),
        );
        assert!(!verify_query_receipt(
            None,
            &analyzer,
            &old_overlay_receipt,
            old_view,
            &cancellation
        ));
    }

    #[test]
    #[hardwon(
        "#14377: a pending or ABA publication between model samples invalidates verification"
    )]
    fn model_verification_rejects_pending_and_aba_between_samples() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::semantic::service::current_ownership_model_view_sample;
        use crate::analyzer::semantic_model::ActiveSemanticModelSnapshot;
        let analyzer = MultiAnalyzer::default();
        let overlay = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(overlay);
        let caches = analyzer.snapshot_caches().unwrap();
        caches.publish_semantic_model_snapshot_for_test(&snapshot);
        let _scope = AnalyzerQueryScope::new_unpinned_for_test(&analyzer);
        let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
            let _ = analyzer.active_semantic_model_snapshot();
        });
        let cancellation = crate::CancellationToken::default();
        for expected_view in [true, false] {
            caches.publish_semantic_model_snapshot_for_test(&snapshot);
            let expected = expected_view
                .then(|| current_ownership_model_view_sample(&analyzer).key)
                .flatten();
            MODEL_VERIFICATION_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(|analyzer| {
                    analyzer
                        .snapshot_caches()
                        .unwrap()
                        .semantic_models()
                        .mark_activation_pending();
                })
            });
            assert!(!verify_query_receipt(
                None,
                &analyzer,
                &receipt,
                expected,
                &cancellation
            ));
        }
        caches.publish_semantic_model_snapshot_for_test(&snapshot);
        let before = current_ownership_model_view_sample(&analyzer);
        assert!(before.unpinned_pub_seq.is_some());
        MODEL_VERIFICATION_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(|analyzer| {
                let cache = analyzer.snapshot_caches().unwrap().semantic_models();
                let prior = cache.snapshot().unwrap();
                cache.mark_activation_pending();
                cache.publish_snapshot_for_test(&prior);
            })
        });
        assert!(!verify_query_receipt(
            None,
            &analyzer,
            &receipt,
            before.key,
            &cancellation
        ));
        let after = current_ownership_model_view_sample(&analyzer);
        assert_eq!(before.key, after.key);
        assert_ne!(before.unpinned_pub_seq, after.unpinned_pub_seq);
    }

    #[test]
    #[hardwon(
        "#9755: a derivation computed before models were acquired verified after acquisition"
    )]
    fn models_read_base_input_invalidates_when_models_are_acquired_and_removed() {
        use crate::analyzer::semantic_model::SemanticModelOverlay;
        use crate::analyzer::semantic_model::runtime::resolved_active_models_fixture;
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let analyzer = MultiAnalyzer::default();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let host = AnalyzerDerivations::new(&budget);
        host.engine.register(ModelsRead);
        let overlay = Arc::new(
            SemanticModelOverlay::build(
                &analyzer,
                &Arc::new(resolved_active_models_fixture("test:models-read", vec![])),
                &crate::CancellationToken::default(),
                u64::MAX,
                &budget,
            )
            .unwrap(),
        );
        let demand = |selected| {
            let inventory = fixture.open_ready(&[]);
            let _scope = AnalyzerQueryScope::with_semantic_model_input(&analyzer, selected);
            match host.demand::<ModelsRead>(&analyzer, &*inventory, &0) {
                Demanded::Available { value, .. } => value.to_string(),
                Demanded::Unavailable(cause) => panic!("models read unavailable: {cause:?}"),
            }
        };
        // The entry keeps its reads in its own capture frame, so the absence
        // marker is shown by behavior: phase (c) recomputes only if it was
        // recorded.
        let cold_none = demand(no_models_input());
        assert_eq!(cold_none, "no-models");
        let after_first = host.counters(ModelsRead::ID);
        assert_eq!(demand(no_models_input()), cold_none);
        let unchanged = host.counters(ModelsRead::ID);
        assert_eq!(unchanged.recomputed, after_first.recomputed);
        assert_eq!(
            unchanged.verified_unchanged,
            after_first.verified_unchanged + 1
        );
        let warm_models = demand(overlay_input(overlay.clone()));
        let acquired = host.counters(ModelsRead::ID);
        assert_eq!(acquired.recomputed, unchanged.recomputed + 1);
        let cold_models = {
            let cold_host = AnalyzerDerivations::new(&budget);
            cold_host.engine.register(ModelsRead);
            let cold_inventory = fixture.open_ready(&[]);
            let _scope =
                AnalyzerQueryScope::with_semantic_model_input(&analyzer, overlay_input(overlay));
            match cold_host.demand::<ModelsRead>(&analyzer, &*cold_inventory, &0) {
                Demanded::Available { value, .. } => value.to_string(),
                Demanded::Unavailable(cause) => panic!("cold models read unavailable: {cause:?}"),
            }
        };
        assert_eq!(warm_models, cold_models);
        assert_ne!(warm_models, cold_none);
        assert_eq!(demand(no_models_input()), cold_none);
        let removed = host.counters(ModelsRead::ID);
        assert_eq!(removed.recomputed, acquired.recomputed + 1);
        // A model set pinned without an overlay: the overlay still reads as
        // absent, but the absence the entry recorded no longer holds, so it
        // must not verify.
        let snapshot = crate::analyzer::semantic_model::runtime::snapshot_without_overlay_fixture(
            "test:models-read-snapshot",
        );
        {
            let inventory = fixture.open_ready(&[]);
            let _snapshot = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(snapshot),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            );
            assert!(matches!(
                host.demand::<ModelsRead>(&analyzer, &*inventory, &0),
                Demanded::Available { .. }
            ));
        }
        assert_eq!(
            host.counters(ModelsRead::ID).recomputed,
            removed.recomputed + 1
        );
    }

    use crate::analyzer::MultiAnalyzer;
    use crate::analyzer::store_support::selection_test_support::SelectionFixture;
    use crate::analyzer::{AnalyzerQueryScope, ReadLedger};
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::{
        Computed, DerivationFrame, DerivationKindId, DerivationQuestion, NotReusableCause,
        ReuseValidity, Verification,
    };

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationInput;
    use brokk_bifrost_store_api::selection::SelectedResolutionOverlayMask;
    use brokk_bifrost_test_macros::hardwon;

    struct BaseInputProbe;

    impl DerivationKind for BaseInputProbe {
        type Key = u8;
        type Output = u8;
        const ID: DerivationKindId = DerivationKindId("test:head_identity_base_input:v1");
        const STRATUM: u16 = 0;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[];

        fn question(key: &u8) -> DerivationQuestion {
            DerivationQuestion {
                language: None,
                subject: None,
                rel_path: None,
                name: Some(key.to_string().into()),
            }
        }
        fn key_from_question(question: &DerivationQuestion) -> Option<u8> {
            question.name.as_deref()?.parse().ok()
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            _: &mut DerivationFrame<'_, R, A>,
            key: &u8,
        ) -> Computed<u8> {
            super::with_current_analyzer(|analyzer| {
                if *key == 0 {
                    assert!(analyzer.semantic_model_overlay_read().published().is_some());
                } else {
                    analyzer.record_read(crate::analyzer::read_ledger::ReadKey::Configuration(
                        crate::analyzer::semantic::ids::StableDigest::sha256("test:config"),
                    ));
                }
            });
            Computed::Available {
                value: *key,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(value: &u8, hash: &mut CanonicalHasher) {
            hash.value(&[*value]);
        }
    }

    #[test]
    fn head_identity_base_reads_verify_and_other_reads_recompute() {
        use crate::analyzer::semantic_model::SemanticModelOverlay;
        use crate::analyzer::semantic_model::runtime::resolved_active_models_fixture;
        let analyzer = MultiAnalyzer::default();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let host = AnalyzerDerivations::new(&budget);
        host.register(BaseInputProbe);
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let overlay = |hash: &str| {
            let active = Arc::new(resolved_active_models_fixture(hash, vec![]));
            Arc::new(
                SemanticModelOverlay::build(
                    &analyzer,
                    &active,
                    &crate::CancellationToken::default(),
                    u64::MAX,
                    &budget,
                )
                .unwrap(),
            )
        };
        let first = overlay("test:first");
        let second = overlay("test:second");
        // A request pins its snapshot and overlay together; the Models read
        // verifies only while both name the recorded set.
        let demand = |key, selected: Arc<SemanticModelOverlay>| {
            let _models =
                AnalyzerQueryScope::with_semantic_model_input(&analyzer, overlay_input(selected));
            let inventory = fixture.open_ready(&[]);
            assert!(matches!(
                host.demand::<BaseInputProbe>(&analyzer, &*inventory, &key),
                Demanded::Available { .. }
            ));
        };
        demand(0, first.clone());
        demand(0, first);
        assert_eq!(host.counters(BaseInputProbe::ID).verified_unchanged, 1);
        assert_eq!(host.counters(BaseInputProbe::ID).recomputed, 1);
        demand(0, second);
        assert_eq!(host.counters(BaseInputProbe::ID).recomputed, 2);
        demand(1, overlay("test:second"));
        demand(1, overlay("test:second"));
        assert_eq!(host.counters(BaseInputProbe::ID).recomputed, 4);
    }

    #[test]
    fn main_only_verification_agrees_with_head_identity() {
        use crate::analyzer::semantic_model::SemanticModelOverlay;
        use crate::analyzer::semantic_model::runtime::resolved_active_models_fixture;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::BaseInputs;
        let analyzer = MultiAnalyzer::default();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let binding = fixture.open_ready(&[]).reader_binding().unwrap();
        let overlay = |hash: &str| {
            let active = Arc::new(resolved_active_models_fixture(hash, vec![]));
            Arc::new(
                SemanticModelOverlay::build(
                    &analyzer,
                    &active,
                    &crate::CancellationToken::default(),
                    u64::MAX,
                    &budget,
                )
                .unwrap(),
            )
        };
        let first = overlay("test:first");
        let models = crate::analyzer::read_ledger::ReadKey::Models(
            crate::analyzer::i_analyzer::active_model_digest(first.active_model_set_hash()),
        );
        let configuration = crate::analyzer::read_ledger::ReadKey::Configuration(
            crate::analyzer::semantic::ids::StableDigest::sha256("test:config"),
        );
        for (selected, models_unchanged) in [(first.clone(), true), (overlay("test:second"), false)]
        {
            let _models =
                AnalyzerQueryScope::with_semantic_model_input(&analyzer, overlay_input(selected));
            let _host = HostGuard::enter_test(&analyzer);
            for (read, unchanged) in [(&models, models_unchanged), (&configuration, false)] {
                let authority = AnalyzerAuthority::Main;
                let base = VerifyHeadIdentityBaseInputs;
                assert_eq!(
                    base.unchanged(read, &binding, &binding, &authority),
                    unchanged,
                    "{read:?}"
                );
                assert_eq!(
                    base.unchanged_without_stage(read, &binding, &binding, &authority),
                    unchanged,
                    "{read:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#9737: a derivation demanded on a helper thread under a carried frame dropped its lookup"
    )]
    fn helper_thread_derivation_lookup_reaches_carried_ledger_only() {
        use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{LookupKind, ReadKey};

        let analyzer = Arc::new(MultiAnalyzer::default());
        let ledger = Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer.as_ref(), ledger.clone());
        let carried = CarriedContext::current();
        let demand = |analyzer: Arc<MultiAnalyzer>| {
            let fixture = SelectionFixture::with_blob_writer(
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
                0,
                "rust",
                Language::Rust,
                false,
                false,
                |_, _, _, _, _| {},
            );
            let inventory = fixture.open_ready(&[]);
            inventory.stamp_declared_rust_route_recipe();
            let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
            host.register_declared_route_recipe(Language::Rust);
            assert!(matches!(
                host.demand::<UnitSummaryKind>(analyzer.as_ref(), &*inventory, &[7; 32]),
                Demanded::Available { .. }
            ));
        };
        let unframed_analyzer = analyzer.clone();
        std::thread::spawn(move || demand(unframed_analyzer))
            .join()
            .unwrap();
        assert!(
            ledger.keys().is_empty(),
            "unframed demand reached another reader"
        );

        let framed_analyzer = analyzer.clone();
        std::thread::spawn(move || carried.run(|| demand(framed_analyzer)))
            .join()
            .unwrap();
        assert!(ledger.keys().iter().any(|key| matches!(
            key,
            ReadKey::Lookup {
                kind: LookupKind::Derivation(UnitSummaryKind::ID),
                ..
            }
        )));
    }

    #[test]
    fn unproved_rust_route_recipe_refuses_read_on_fill_and_hit() {
        use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{LookupKind, ReadKey};

        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let inventory = fixture.open_ready(&[]);
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        host.register_declared_route_recipe(Language::Rust);
        for _ in 0..2 {
            let ledger = Arc::new(ReadLedger::new());
            let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
            assert!(matches!(
                host.demand::<UnitSummaryKind>(&analyzer, &*inventory, &[7; 32]),
                Demanded::Available { .. }
            ));
            assert!(!ledger.reuse_refused());
            assert_eq!(ledger.persistence_refusals(), 1);
            assert!(ledger.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Derivation(UnitSummaryKind::ID),
                    ..
                }
            )));
        }
        inventory.stamp_declared_rust_route_recipe();
        let ledger = Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
        assert!(matches!(
            host.demand::<UnitSummaryKind>(&analyzer, &*inventory, &[7; 32]),
            Demanded::Available { .. }
        ));
        assert!(!ledger.reuse_refused());
        assert_eq!(ledger.persistence_refusals(), 0);
        assert!(ledger.keys().iter().any(|key| matches!(
            key,
            ReadKey::Lookup {
                kind: LookupKind::Derivation(UnitSummaryKind::ID),
                ..
            }
        )));
    }

    #[test]
    #[hardwon(
        "#9737: a nested ledger hid a derivation persistence refusal from its outer consumer"
    )]
    fn derivation_refusal_reaches_nested_and_outer_ledgers() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let inventory = fixture.open_ready(&[]);
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        host.register_declared_route_recipe(Language::Rust);
        for _ in 0..2 {
            let outer = Arc::new(ReadLedger::new());
            let inner = Arc::new(ReadLedger::new());
            let _outer = AnalyzerQueryScope::with_read_ledger(&analyzer, outer.clone());
            {
                let _inner = AnalyzerQueryScope::with_read_ledger(&analyzer, inner.clone());
                assert!(matches!(
                    host.demand::<UnitSummaryKind>(&analyzer, &*inventory, &[7; 32]),
                    Demanded::Available { .. }
                ));
            }
            assert_eq!(inner.persistence_refusals(), 1);
            assert_eq!(outer.persistence_refusals(), 1);
            assert_eq!(inner.keys(), outer.keys());
        }
    }

    #[test]
    fn stamped_rust_route_recipe_records_read_on_fill_and_hit() {
        use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{LookupKind, ReadKey};

        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let inventory = fixture.open_ready(&[]);
        inventory.stamp_declared_rust_route_recipe();
        let _lease = inventory.derivation_read_boxed().unwrap().unwrap();
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        host.register_declared_route_recipe(Language::Rust);
        for _ in 0..2 {
            let ledger = Arc::new(ReadLedger::new());
            let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
            assert!(matches!(
                host.demand::<UnitSummaryKind>(&analyzer, &*inventory, &[7; 32]),
                Demanded::Available {
                    value: Handle::Retained(_),
                    ..
                }
            ));
            assert_eq!(ledger.persistence_refusals(), 0);
            assert!(!ledger.reuse_refused());
            assert!(ledger.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Derivation(UnitSummaryKind::ID),
                    ..
                }
            )));
        }
        let counters = host.counters(UnitSummaryKind::ID);
        assert_eq!((counters.recomputed, counters.current_hits), (1, 1));
    }

    #[test]
    fn stamped_rust_route_recipe_refuses_unproved_stage_on_fill_and_hit() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let inventory = fixture.open_ready(&[]);
        inventory.stamp_declared_rust_route_recipe();
        let lease = inventory.derivation_read_boxed().unwrap().unwrap();
        inventory
            .with_owned_temp_write(|conn| {
                Ok(conn.execute_batch("CREATE TEMP TABLE derivation_recipe_stage(value INTEGER)")?)
            })
            .unwrap();
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        host.register_declared_route_recipe(Language::Rust);
        for _ in 0..2 {
            let ledger = Arc::new(ReadLedger::new());
            let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
            assert!(matches!(
                host.demand::<UnitSummaryKind>(&analyzer, &*inventory, &[7; 32]),
                Demanded::Available { .. }
            ));
            assert_eq!(ledger.persistence_refusals(), 1);
            assert!(!ledger.keys().is_empty());
        }
        host.engine.register(LeafRouteRead);
        host.engine.register(NestedRouteRead);
        let ledger = Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
        assert!(matches!(
            host.demand::<NestedRouteRead>(&analyzer, &*inventory, &0),
            Demanded::Available { .. }
        ));
        // One refusal from the host (the test kind is not an admitted recipe)
        // and one from the engine (the parent read a lookup of a kind outside
        // the persisted codec).
        assert_eq!(ledger.persistence_refusals(), 2);
        assert!(!ledger.keys().is_empty());
        drop(lease);
    }

    struct LeafRouteRead;
    struct OuterHostRead {
        inner: Arc<AnalyzerDerivations>,
    }
    impl DerivationKind for OuterHostRead {
        type Key = u8;
        type Output = u8;
        const ID: DerivationKindId = DerivationKindId("test:outer_host_read:v1");
        const STRATUM: u16 = 1;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[(LeafRouteRead::ID, 0)];
        fn question(_: &u8) -> DerivationQuestion {
            UnitSummaryKind::question(&[7; 32])
        }
        fn key_from_question(q: &DerivationQuestion) -> Option<u8> {
            UnitSummaryKind::key_from_question(q).map(|_| 0)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            _: &mut DerivationFrame<'_, R, A>,
            _: &u8,
        ) -> Computed<u8> {
            let value = with_current_analyzer(|analyzer| {
                with_bound_inventory(|inventory| {
                    match self.inner.demand::<LeafRouteRead>(analyzer, inventory, &0) {
                        Demanded::Available { value, .. } => *value,
                        Demanded::Unavailable(cause) => panic!("inner demand failed: {cause:?}"),
                    }
                })
            });
            Computed::Available {
                value,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(value: &u8, hash: &mut CanonicalHasher) {
            hash.value(&[*value]);
        }
    }

    #[test]
    fn nested_host_refusal_replays_on_retained_outer_hit() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let inventory = fixture.open_ready(&[]);
        inventory.stamp_declared_rust_route_recipe();
        let analyzer = MultiAnalyzer::default();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let inner = Arc::new(AnalyzerDerivations::new(&budget));
        inner.engine.register(LeafRouteRead);
        let outer = AnalyzerDerivations::new(&budget);
        outer.register_declared_route_recipe(Language::Rust);
        outer.engine.register(LeafRouteRead);
        outer.engine.register(OuterHostRead { inner });
        for _ in 0..2 {
            let ledger = Arc::new(ReadLedger::new());
            let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
            assert!(matches!(
                outer.demand::<OuterHostRead>(&analyzer, &*inventory, &0),
                Demanded::Available {
                    value: Handle::Retained(_),
                    validity: ReuseValidity::Reusable,
                    ..
                }
            ));
            assert_eq!(ledger.persistence_refusals(), 1);
            assert!(!ledger.reuse_refused());
        }
        let counters = outer.counters(OuterHostRead::ID);
        assert_eq!(counters.recomputed, 1);
        assert_eq!(counters.current_hits + counters.verified_unchanged, 1);
    }

    #[test]
    fn request_owned_child_refuses_persistence_without_invalidating_parent() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let inventory = fixture.open_ready(&[]);
        inventory.stamp_declared_rust_route_recipe();
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1));
        host.register_declared_route_recipe(Language::Rust);
        host.engine.register(LeafRouteRead);
        host.engine.register(NestedRouteRead);
        let ledger = Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
        assert!(matches!(
            host.demand::<NestedRouteRead>(&analyzer, &*inventory, &0),
            Demanded::Available {
                value: Handle::RequestOwned(_),
                validity: ReuseValidity::Reusable,
                ..
            }
        ));
        // The host refuses the request-owned answer; the engine also refuses
        // the parent, which read a lookup of a kind outside the persisted codec.
        assert_eq!(ledger.persistence_refusals(), 2);
    }

    impl DerivationKind for LeafRouteRead {
        type Key = u8;
        type Output = u8;
        const ID: DerivationKindId = DerivationKindId("test:leaf_route_read:v1");
        const STRATUM: u16 = 0;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[];
        fn question(_: &u8) -> DerivationQuestion {
            UnitSummaryKind::question(&[7; 32])
        }
        fn key_from_question(q: &DerivationQuestion) -> Option<u8> {
            UnitSummaryKind::key_from_question(q).map(|_| 0)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            _: &mut DerivationFrame<'_, R, A>,
            _: &u8,
        ) -> Computed<u8> {
            Computed::Available {
                value: 1,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(value: &u8, hash: &mut CanonicalHasher) {
            hash.value(&[*value]);
        }
    }

    struct NestedRouteRead;
    impl DerivationKind for NestedRouteRead {
        type Key = u8;
        type Output = u8;
        const ID: DerivationKindId = DerivationKindId("test:nested_route_read:v1");
        const STRATUM: u16 = 1;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[(LeafRouteRead::ID, 0)];
        fn question(_: &u8) -> DerivationQuestion {
            UnitSummaryKind::question(&[7; 32])
        }
        fn key_from_question(q: &DerivationQuestion) -> Option<u8> {
            UnitSummaryKind::key_from_question(q).map(|_| 0)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            frame: &mut DerivationFrame<'_, R, A>,
            _: &u8,
        ) -> Computed<u8> {
            let value = match frame.demand::<LeafRouteRead>(&0) {
                Demanded::Available { value, .. } => *value,
                Demanded::Unavailable(_) => {
                    return Computed::Unavailable(UnavailableCause::ChildUnavailable);
                }
            };
            Computed::Available {
                value,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(value: &u8, hash: &mut CanonicalHasher) {
            hash.value(&[*value]);
        }
    }

    struct OperationRead;
    impl DerivationKind for OperationRead {
        type Key = u8;
        type Output = u8;
        const ID: DerivationKindId = DerivationKindId("test:bound_operation_read:v1");
        const STRATUM: u16 = 0;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[];
        fn question(_: &u8) -> DerivationQuestion {
            UnitSummaryKind::question(&[7; 32])
        }
        fn key_from_question(q: &DerivationQuestion) -> Option<u8> {
            UnitSummaryKind::key_from_question(q).map(|_| 0)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            _: &mut DerivationFrame<'_, R, A>,
            _: &u8,
        ) -> Computed<u8> {
            let count = with_bound_operation(|outer| {
                let count = outer.inventory().languages().unwrap().len() as u8;
                with_bound_operation(|inner| {
                    assert!(std::ptr::addr_eq(outer, inner));
                });
                count
            });
            Computed::Available {
                value: count,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(value: &u8, hash: &mut CanonicalHasher) {
            hash.value(&[*value]);
        }
    }

    struct StageRead;
    impl DerivationKind for StageRead {
        type Key = u8;
        type Output = u8;
        const ID: DerivationKindId = DerivationKindId("test:crate_stage_read:v1");
        const STRATUM: u16 = 0;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[];
        fn question(_: &u8) -> DerivationQuestion {
            UnitSummaryKind::question(&[7; 32])
        }
        fn key_from_question(q: &DerivationQuestion) -> Option<u8> {
            UnitSummaryKind::key_from_question(q).map(|_| 0)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            _: &mut DerivationFrame<'_, R, A>,
            _: &u8,
        ) -> Computed<u8> {
            with_bound_operation(|operation| {
                let inventory = operation.inventory();
                let analyzer = with_current_analyzer(|analyzer| {
                    analyzer as *const dyn IAnalyzer as *const () as usize
                });
                let question = read_frame::ReadFrameIdentity {
                    analyzer,
                    store: inventory.store_identity(),
                    selection: Some(inventory.fingerprint()),
                    query_domain: crate::analyzer::i_analyzer::current_request_cache_domain()
                        .unwrap_or(0),
                    operation: None,
                    snapshot: selected_rust_snapshot(inventory).ok(),
                };
                let before = read_frame::unframed_route_questions_for_test();
                assert_eq!(
                    read_frame::with_read_frame(
                        &question,
                        || panic!("demand frame opened another selection"),
                        |selected| selected.fingerprint(),
                    )
                    .unwrap(),
                    question.selection.unwrap(),
                );
                assert_eq!(read_frame::unframed_route_questions_for_test(), before);
                let binding = inventory.reader_binding().unwrap();
                {
                    let _stage = operation.begin_graph_stage().unwrap();
                    assert!(!inventory.reader_is_autocommit());
                }
                assert!(!inventory.reader_is_autocommit());
                assert_eq!(inventory.reader_binding().unwrap(), binding);
            });
            Computed::Available {
                value: 1,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(value: &u8, hash: &mut CanonicalHasher) {
            hash.value(&[*value]);
        }
    }

    #[test]
    fn operation_demand_reads_its_inventory() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let root = tempfile::tempdir().unwrap();
        let project = TestProject::new(root.path(), Language::Rust);
        let languages = [fixture.language()];
        let input = SelectedResolutionOperationInput::new(
            &project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &languages,
            &[],
        );
        let operation = crate::analyzer::store_support::test_support::operation_fixture_support::open_ready_operation(
            &fixture.store,
            input,
            &crate::CancellationToken::default(),
        );
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        host.engine.register(OperationRead);
        assert!(
            matches!(host.demand_in_operation::<OperationRead>(&analyzer, &operation, &0), Demanded::Available { value, .. } if *value == 1)
        );
    }

    // The check is a debug assertion in ReadySelectedResolution's Drop, so
    // the measure profile (release with debug assertions off) cannot run it.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "operation read frame outlived its operation")]
    fn operation_read_frame_must_end_before_operation() {
        use super::read_frame::{OperationReadFrame, ReadFrameIdentity};
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let root = tempfile::tempdir().unwrap();
        let project = TestProject::new(root.path(), Language::Rust);
        let languages = [fixture.language()];
        let input = SelectedResolutionOperationInput::new(
            &project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &languages,
            &[],
        );
        let operation = crate::analyzer::store_support::test_support::operation_fixture_support::open_ready_operation(
            &fixture.store, input, &crate::CancellationToken::default(),
        );
        let analyzer = MultiAnalyzer::default();
        let identity = ReadFrameIdentity {
            analyzer: &analyzer as *const _ as usize,
            store: &fixture.store as *const crate::analyzer::store::AnalyzerStore as *const ()
                as usize,
            selection: Some(operation.ready.inventory.fingerprint()),
            query_domain: 1,
            operation: Some(&operation as *const _ as usize),
            snapshot: None,
        };
        let _frame = OperationReadFrame::enter(identity, &operation).unwrap();
        drop(operation);
    }

    #[test]
    #[should_panic(expected = "no read frame may span a writer loan")]
    fn operation_read_frame_must_end_before_writer_loan() {
        use super::read_frame::{OperationReadFrame, ReadFrameIdentity};
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let root = tempfile::tempdir().unwrap();
        let project = TestProject::new(root.path(), Language::Rust);
        let languages = [fixture.language()];
        let input = SelectedResolutionOperationInput::new(
            &project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &languages,
            &[],
        );
        let mut operation = crate::analyzer::store_support::test_support::operation_fixture_support::open_ready_operation(
            &fixture.store, input, &crate::CancellationToken::default(),
        );
        let analyzer = MultiAnalyzer::default();
        let identity = ReadFrameIdentity {
            analyzer: &analyzer as *const _ as usize,
            store: &fixture.store as *const crate::analyzer::store::AnalyzerStore as *const ()
                as usize,
            selection: Some(operation.ready.inventory.fingerprint()),
            query_domain: 1,
            operation: Some(&operation as *const _ as usize),
            snapshot: None,
        };
        let _frame = OperationReadFrame::enter(identity, &operation).unwrap();
        let _inventory = std::rc::Rc::get_mut(&mut operation.ready.inventory)
            .expect("no read frame may span a writer loan");
    }

    #[test]
    fn operation_read_frame_reuses_only_matching_identity_and_unwinds() {
        use super::read_frame::{ReadFrameIdentity, with_operation_read_frame, with_read_frame};
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let root = tempfile::tempdir().unwrap();
        let project = TestProject::new(root.path(), Language::Rust);
        let languages = [fixture.language()];
        let input = SelectedResolutionOperationInput::new(
            &project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &languages,
            &[],
        );
        let mut operation = crate::analyzer::store_support::test_support::operation_fixture_support::open_ready_operation(
            &fixture.store, input, &crate::CancellationToken::default(),
        );
        let analyzer = MultiAnalyzer::default();
        let identity = ReadFrameIdentity {
            analyzer: &analyzer as *const _ as usize,
            store: &fixture.store as *const crate::analyzer::store::AnalyzerStore as *const ()
                as usize,
            selection: Some(operation.ready.inventory.fingerprint()),
            query_domain: 1,
            operation: Some(&operation as *const _ as usize),
            snapshot: None,
        };
        let before = super::read_frame::unframed_route_questions_for_test();
        {
            let _frame =
                super::read_frame::OperationReadFrame::enter(identity.clone(), &operation).unwrap();
            let _mutable_operation = &mut operation;
            let mut question = identity.clone();
            question.operation = None;
            assert_eq!(
                with_read_frame(
                    &question,
                    || panic!("guard opened another inventory"),
                    |inventory| inventory.fingerprint()
                )
                .unwrap(),
                identity.selection.unwrap(),
            );
            assert_eq!(
                super::read_frame::unframed_route_questions_for_test(),
                before
            );
        }
        assert_eq!(super::read_frame::read_frame_depth_for_test(), 0);
        with_operation_read_frame(identity.clone(), &operation, || {
            let mut question = identity.clone();
            question.operation = None;
            assert_eq!(
                with_read_frame(
                    &question,
                    || panic!("operation frame opened selection for question"),
                    |inventory| inventory.fingerprint()
                )
                .unwrap(),
                identity.selection.unwrap(),
            );
            assert_eq!(
                with_read_frame(
                    &identity,
                    || panic!("matching frame opened selection"),
                    |inventory| inventory.fingerprint()
                )
                .unwrap(),
                identity.selection.unwrap(),
            );
            let other_store =
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
            let mut foreign = question.clone();
            foreign.store =
                &other_store as *const crate::analyzer::store::AnalyzerStore as *const () as usize;
            assert!(
                with_read_frame(
                    &foreign,
                    || panic!("foreign store opened selection"),
                    |_| ()
                )
                .is_err()
            );
            let mut other = identity.clone();
            other.query_domain += 1;
            assert!(with_read_frame(&other, || panic!("nested selected open"), |_| ()).is_err());
        })
        .unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_operation_read_frame(identity.clone(), &operation, || panic!("unwind guard"))
                .unwrap();
        }));
        assert!(result.is_err());
        assert!(with_read_frame(&identity, || panic!("unframed selected open"), |_| ()).is_err());
        drop(operation);
        let mut unframed = identity.clone();
        unframed.operation = None;
        let before = super::read_frame::unframed_route_questions_for_test();
        let answer = with_read_frame(
            &unframed,
            || {
                use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionMountInventoryOutcome;
                match fixture.store.open_selected_resolution_mount_inventory(
                    &fixture.workspace_id,
                    &fixture.snapshots,
                    &languages,
                    &[],
                    &crate::CancellationToken::default(),
                ).unwrap() {
                    SelectedResolutionMountInventoryOutcome::Ready(inventory) => Ok(inventory),
                    _ => panic!("fixture selection unavailable"),
                }
            },
            |inventory| inventory.fingerprint(),
        ).unwrap();
        assert_eq!(answer, unframed.selection.unwrap());
        assert_eq!(
            super::read_frame::unframed_route_questions_for_test(),
            before + 1
        );
    }

    #[test]
    fn question_without_selection_matches_only_its_snapshot_and_domain() {
        use super::read_frame::ReadFrameIdentity;
        let frame = ReadFrameIdentity {
            analyzer: 1,
            store: 2,
            selection: Some([3; 32]),
            query_domain: 4,
            operation: None,
            snapshot: Some(brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId {
                workspace_id: brokk_bifrost_store_api::snapshot::WorkspaceId(
                    "question-control".to_string(),
                ),
                lang: "rust".to_string(),
                generation: brokk_bifrost_store_api::snapshot::GenerationId(1),
                revision: 1,
            }),
        };
        let mut question = frame.clone();
        question.selection = None;
        assert!(frame.matches_question(&question));
        question.query_domain = 5;
        assert!(!frame.matches_question(&question));
        question.query_domain = 4;
        question.snapshot.as_mut().unwrap().revision = 2;
        assert!(!frame.matches_question(&question));
        question.snapshot = frame.snapshot.clone();
        question.analyzer = 9;
        assert!(!frame.matches_question(&question));
        question.analyzer = 1;
        question.store = 9;
        assert!(!frame.matches_question(&question));
    }

    #[test]
    fn rayon_read_frame_is_removed_after_callback_and_unwind() {
        use super::read_frame::{
            ReadFrameIdentity, read_frame_depth_for_test, with_query_read_frame, with_read_frame,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        let identity = ReadFrameIdentity {
            analyzer: 1,
            store: 2,
            selection: Some([3; 32]),
            query_domain: 4,
            operation: None,
            snapshot: None,
        };
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        pool.install(|| {
            with_query_read_frame(
                identity.clone(),
                || Err::<Box<dyn SelectedMountInventory>, _>(UnavailableCause::Cancelled),
                || {
                    assert!(matches!(
                        with_read_frame(&identity, || panic!("frame opened twice"), |_| ()),
                        Err(UnavailableCause::Cancelled)
                    ))
                },
            );
            assert_eq!(read_frame_depth_for_test(), 0);
            let first = std::panic::catch_unwind(|| {
                with_query_read_frame(
                    identity.clone(),
                    || Err::<Box<dyn SelectedMountInventory>, _>(UnavailableCause::Cancelled),
                    || panic!("worker unwind"),
                );
            });
            assert!(first.is_err());
            assert_eq!(read_frame_depth_for_test(), 0);
            assert!(matches!(
                with_read_frame(
                    &identity,
                    || Err::<Box<dyn SelectedMountInventory>, _>(
                        UnavailableCause::ValidationFailed
                    ),
                    |_| ()
                ),
                Err(UnavailableCause::ValidationFailed)
            ));
        });
    }

    #[test]
    fn query_frame_reuses_selected_operation_frame() {
        use super::read_frame::{
            ReadFrameIdentity, read_frame_depth_for_test, with_query_read_frame,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        let operation = ReadFrameIdentity {
            analyzer: 1,
            store: 2,
            selection: Some([3; 32]),
            query_domain: 4,
            operation: Some(5),
            snapshot: None,
        };
        let mut query = operation.clone();
        query.selection = None;
        query.operation = None;
        with_query_read_frame(
            operation,
            || Err::<Box<dyn SelectedMountInventory>, _>(UnavailableCause::Cancelled),
            || {
                with_query_read_frame(
                    query,
                    || panic!("nested query opened another selection"),
                    || assert_eq!(read_frame_depth_for_test(), 1),
                );
            },
        );
        assert_eq!(read_frame_depth_for_test(), 0);
    }

    #[test]
    fn crate_stage_borrows_lease_read_and_ends_once() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let root = tempfile::tempdir().unwrap();
        let project = TestProject::new(root.path(), Language::Rust);
        let languages = [fixture.language()];
        let input = SelectedResolutionOperationInput::new(
            &project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &languages,
            &[],
        );
        let operation = crate::analyzer::store_support::test_support::operation_fixture_support::open_ready_operation(
            &fixture.store,
            input,
            &crate::CancellationToken::default(),
        );
        let inventory: &brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_> =
            unsafe { &*(&*operation.ready.inventory as *const _) };
        let lease = inventory.derivation_read_boxed().unwrap().unwrap();
        let binding = inventory.reader_binding().unwrap();
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        host.engine.register(StageRead);
        assert!(
            matches!(host.demand_in_operation::<StageRead>(&analyzer, &operation, &0), Demanded::Available { value, .. } if *value == 1)
        );
        assert_eq!(inventory.reader_binding().unwrap(), binding);
        assert!(!inventory.reader_is_autocommit());
        drop(lease);
        assert!(inventory.reader_is_autocommit());
        assert_ne!(inventory.reader_binding().unwrap(), binding);
    }

    #[test]
    fn demand_after_temp_write_in_crate_stage_is_unproved() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let root = tempfile::tempdir().unwrap();
        let project = TestProject::new(root.path(), Language::Rust);
        let languages = [fixture.language()];
        let input = SelectedResolutionOperationInput::new(
            &project,
            &fixture.workspace_id,
            &fixture.snapshots,
            &languages,
            &[],
        );
        let operation = crate::analyzer::store_support::test_support::operation_fixture_support::open_ready_operation(
            &fixture.store,
            input,
            &crate::CancellationToken::default(),
        );
        let inventory = &*operation.ready.inventory;
        let _stage = operation.crate_stage_memos().unwrap();
        inventory
            .with_owned_temp_write(|conn| {
                Ok(conn.execute_batch("CREATE TEMP TABLE derivation_stage_probe(value INTEGER)")?)
            })
            .unwrap();
        assert_eq!(
            AnalyzerAuthority::for_binding(&inventory.reader_binding().unwrap()),
            AnalyzerAuthority::UnprovedStage
        );
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        let outcome = host.demand::<UnitSummaryKind>(&analyzer, inventory, &[7; 32]);
        let validity = match outcome {
            Demanded::Available { validity, .. } => validity,
            Demanded::Unavailable(_) => panic!("unavailable"),
        };
        assert_eq!(
            validity,
            ReuseValidity::NotReusable(NotReusableCause::UnprovedStage)
        );
    }

    #[test]
    fn selected_question_certifies_published_rust_summary_across_capsule_stage_but_refuses_arbitrary_temp_write()
     {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::ReplayedDemand;

        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let inventory = fixture.open_ready(&[]);
        inventory.note_stage_content_commit();
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        let question = UnitSummaryKind::question(&[7; 32]);
        assert!(matches!(
            host.demand_selected_question(&analyzer, &*inventory, UnitSummaryKind::ID, &question),
            ReplayedDemand::Available { retained: true, .. }
        ));
        inventory
            .with_owned_temp_write(|conn| {
                Ok(conn
                    .execute_batch("CREATE TEMP TABLE published_summary_tamper(value INTEGER)")?)
            })
            .unwrap();
        assert!(matches!(
            host.demand_selected_question(&analyzer, &*inventory, UnitSummaryKind::ID, &question),
            ReplayedDemand::Available {
                retained: false,
                validity: ReuseValidity::NotReusable(NotReusableCause::UnprovedStage),
                ..
            }
        ));
    }

    #[test]
    fn selected_read_derivation_receipts_track_wal_withdraw_republish_and_deliberate_pause() {
        use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{LookupKind, ReadKey};
        use brokk_bifrost_store::analyzer::store::selected_read::SelectedRead;
        use brokk_bifrost_store::analyzer::store::selected_read::queries::rust::{
            RustSummaryDependencyBoundary, RustSummaryDependencyKey,
        };
        use rusqlite::params;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wal-receipt-audit.db");
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_persistent(&db_path).unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let unit_key = [7_u8; 32];
        let digest_v1 = [1_u8; 32];
        let digest_v2 = [2_u8; 32];
        let generation = fixture.snapshots["rust"].generation.get();
        let epoch = brokk_bifrost_resolution_api::backend::store_backend()
            .identities()
            .resolution_bundle_epoch(Language::Rust)
            .to_owned();
        fixture.store.conn.execute(move |conn| {
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute(
                "INSERT INTO resolution_unit_summaries(
                    summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch,
                    derivation_identity, complete, output_digest, publication_state
                 ) VALUES (1001, 'rust', 'rust_crate', ?1, ?2, ?3, ?4, 1, ?2, 'complete')",
                params![
                    unit_key,
                    digest_v1,
                    epoch,
                    brokk_bifrost_resolution_api::backend::store_backend()
                        .identities()
                        .rust_unit_summary_derivation_identity()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_versions(
                    workspace_id, lang, generation, unit_key, valid_from, summary_id, profile_digest
                 ) VALUES (?1, 'rust', ?2, ?3, 1, 1001, zeroblob(32))",
                params![
                    crate::analyzer::store_support::selection_test_support::WORKSPACE_ID,
                    generation,
                    unit_key
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_versions(
                    workspace_id, lang, generation, unit_key, valid_from, summary_id,
                    manifest_file_version_id
                 ) VALUES (?1, 'rust', ?2, ?3, 1, 1001, NULL)",
                params![
                    crate::analyzer::store_support::selection_test_support::WORKSPACE_ID,
                    generation,
                    unit_key
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_state(
                    summary_id, forced, walk_unbounded, depth_capped
                 ) VALUES (1001, 0, 0, 0)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_dependencies(
                    summary_id, dependency_ordinal, dependency_unit_key,
                    consumed_interface_digest, boundary
                 ) VALUES (1001, 0, zeroblob(32), zeroblob(32), 'external')",
                [],
            )
            .unwrap();
            for dep_name in ["dep_a", "dep_b", "dep_c"] {
                conn.execute(
                    "INSERT INTO resolution_unit_summary_dependency_names(
                        summary_id, role, name, dependency_ordinal
                     ) VALUES (1001, 'normal', ?1, 0)",
                    [dep_name],
                )
                .unwrap();
            }
        });

        let inventory = fixture.open_ready(&[]);
        inventory.stamp_declared_rust_route_recipe();
        let stage_lease = inventory
            .derivation_read()
            .unwrap()
            .expect("stage read lease");
        let analyzer = MultiAnalyzer::default();
        let services = crate::analyzer::selected_services::AnalyzerSelectedServices(&analyzer);
        let warm_read = SelectedRead::from_inventory(&*inventory, &services).unwrap();
        let fresh_read = || SelectedRead::from_inventory(&*inventory, &services).unwrap();
        let query_boundary = |read: &SelectedRead<'_>, name: &str| {
            let ledger = Arc::new(ReadLedger::new());
            let answer = {
                let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
                read.selection::<RustSummaryDependencyBoundary>(&RustSummaryDependencyKey {
                    summary_id: 1001,
                    owner_unit_key: unit_key,
                    name: name.into(),
                })
                .unwrap()
            };
            (answer, ledger)
        };
        let unit_summary_keys = |ledger: &ReadLedger| -> Vec<ReadKey> {
            ledger
                .keys()
                .iter()
                .filter(|key| {
                    matches!(
                        key,
                        ReadKey::Lookup {
                            kind: LookupKind::Derivation(UnitSummaryKind::ID),
                            ..
                        }
                    )
                })
                .cloned()
                .collect()
        };

        // 1. Prime retained UnitSummary receipt under the active stage.
        let (warm_a, warm_a_ledger) = query_boundary(&warm_read, "dep_a");
        let (fresh_a, fresh_a_ledger) = query_boundary(&fresh_read(), "dep_a");
        assert_eq!(warm_a.as_deref(), Some("external"));
        assert_eq!(warm_a, fresh_a);
        assert!(!warm_a_ledger.reuse_refused());
        assert!(!fresh_a_ledger.reuse_refused());
        let v1_keys = unit_summary_keys(&warm_a_ledger);
        assert_eq!(v1_keys.len(), 1);
        assert_eq!(v1_keys, unit_summary_keys(&fresh_a_ledger));

        // 2. Deliberate stage pause with no commit/DML: a fresh demand sees no
        //    lease and refuses reuse; warm_read must NOT replay the prior
        //    retained derivation_receipts proof.
        inventory.pause_stage_read().unwrap();
        let (warm_paused, warm_paused_ledger) = query_boundary(&warm_read, "dep_b");
        let (fresh_paused, fresh_paused_ledger) = query_boundary(&fresh_read(), "dep_b");
        assert_eq!(warm_paused, fresh_paused);
        assert!(
            fresh_paused_ledger.reuse_refused(),
            "fresh demand under deliberate pause cannot certify retained evidence"
        );
        assert_eq!(
            warm_paused_ledger.reuse_refused(),
            fresh_paused_ledger.reuse_refused(),
            "warm cache must not replay retained receipt across deliberate stage pause"
        );
        inventory.resume_stage_read().unwrap();

        // 3. Re-warm under active stage, then withdraw the published summary on
        //    a separate writer connection. While the stage snapshot is pinned,
        //    both warm and fresh still observe v1.
        let (warm_pinned_before, warm_pinned_before_ledger) = query_boundary(&warm_read, "dep_a");
        assert_eq!(warm_pinned_before.as_deref(), Some("external"));
        assert!(!warm_pinned_before_ledger.reuse_refused());
        assert_eq!(unit_summary_keys(&warm_pinned_before_ledger), v1_keys);

        fixture.store.conn.execute(|conn| {
            let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute(
                "UPDATE resolution_unit_summaries
                 SET publication_state = 'building', output_digest = NULL
                 WHERE summary_id = 1001",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE resolution_unit_summary_dependencies SET boundary = 'workspace' WHERE summary_id = 1001",
                [],
            )
            .unwrap();
        });
        let (warm_still_pinned, warm_still_pinned_ledger) = query_boundary(&warm_read, "dep_a");
        let (fresh_still_pinned, fresh_still_pinned_ledger) =
            query_boundary(&fresh_read(), "dep_a");
        assert_eq!(warm_still_pinned.as_deref(), Some("external"));
        assert_eq!(warm_still_pinned, fresh_still_pinned);
        assert_eq!(unit_summary_keys(&warm_still_pinned_ledger), v1_keys);
        assert_eq!(unit_summary_keys(&fresh_still_pinned_ledger), v1_keys);

        // 4. Pause/resume advances the WAL snapshot: query a different
        //    dependency name preserving the same UnitSummaryKind question and
        //    confirm both SQL answer and recorded derivation identity match
        //    a fresh demand for the withdrawn summary.
        inventory.pause_stage_read().unwrap();
        inventory.resume_stage_read().unwrap();
        let (warm_withdrawn, warm_withdrawn_ledger) = query_boundary(&warm_read, "dep_b");
        let (fresh_withdrawn, fresh_withdrawn_ledger) = query_boundary(&fresh_read(), "dep_b");
        assert_eq!(warm_withdrawn.as_deref(), Some("workspace"));
        assert_eq!(warm_withdrawn, fresh_withdrawn);
        assert_eq!(
            warm_withdrawn_ledger.reuse_refused(),
            fresh_withdrawn_ledger.reuse_refused()
        );
        let withdrawn_keys = unit_summary_keys(&warm_withdrawn_ledger);
        assert_eq!(withdrawn_keys.len(), 1);
        assert_eq!(withdrawn_keys, unit_summary_keys(&fresh_withdrawn_ledger));
        assert_ne!(
            withdrawn_keys, v1_keys,
            "withdrawn summary must record a new absent derivation identity, not replay v1"
        );

        // 5. Republish with a distinct output_digest (v2) on the separate
        //    writer, advance snapshot, and verify warm and fresh match v2.
        fixture.store.conn.execute(move |conn| {
            let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute(
                "UPDATE resolution_unit_summaries
                 SET publication_state = 'complete', output_digest = ?1
                 WHERE summary_id = 1001",
                [digest_v2],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_state(
                    summary_id, forced, walk_unbounded, depth_capped
                 ) VALUES (1001, 0, 0, 0)",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE resolution_unit_summary_dependencies SET boundary = 'external' WHERE summary_id = 1001",
                [],
            )
            .unwrap();
        });
        inventory.pause_stage_read().unwrap();
        inventory.resume_stage_read().unwrap();
        let (warm_v2, warm_v2_ledger) = query_boundary(&warm_read, "dep_c");
        let (fresh_v2, fresh_v2_ledger) = query_boundary(&fresh_read(), "dep_c");
        assert_eq!(warm_v2.as_deref(), Some("external"));
        assert_eq!(warm_v2, fresh_v2);
        assert!(!warm_v2_ledger.reuse_refused());
        assert!(!fresh_v2_ledger.reuse_refused());
        let v2_keys = unit_summary_keys(&warm_v2_ledger);
        assert_eq!(v2_keys.len(), 1);
        assert_eq!(v2_keys, unit_summary_keys(&fresh_v2_ledger));
        assert_ne!(v2_keys, v1_keys);
        assert_ne!(v2_keys, withdrawn_keys);
        drop(stage_lease);
    }

    struct PauseRead;
    impl DerivationKind for PauseRead {
        type Key = u8;
        type Output = u8;
        const ID: DerivationKindId = DerivationKindId("test:pause_read:v1");
        const STRATUM: u16 = 0;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[];
        fn question(_: &u8) -> DerivationQuestion {
            UnitSummaryKind::question(&[7; 32])
        }
        fn key_from_question(q: &DerivationQuestion) -> Option<u8> {
            UnitSummaryKind::key_from_question(q).map(|_| 0)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            _: &mut DerivationFrame<'_, R, A>,
            _: &u8,
        ) -> Computed<u8> {
            // Attribute the SQL so only the binding check can refuse reuse.
            let _scope =
                attribution::enter_scope("pause_probe", CoverageClass::RecomputeOnCurrency);
            with_bound_inventory(|inventory| {
                inventory.pause_stage_read().unwrap();
                inventory.resume_stage_read().unwrap();
            });
            Computed::Available {
                value: 1,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(value: &u8, hash: &mut CanonicalHasher) {
            hash.value(&[*value]);
        }
    }

    #[test]
    fn pause_during_demand_refuses_retention() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        host.engine.register(PauseRead);
        let read = fixture.open_ready(&[]);
        match host.demand::<PauseRead>(&analyzer, &*read, &0) {
            Demanded::Available {
                value:
                    brokk_bifrost_semantic::analyzer::semantic::derivation::Handle::RequestOwned(_),
                validity: ReuseValidity::NotReusable(_),
                ..
            } => {}
            _ => panic!("paused demand must be request owned"),
        }
    }

    struct DirectStageWriteRead(usize);
    impl DerivationKind for DirectStageWriteRead {
        type Key = u8;
        type Output = u8;
        const ID: DerivationKindId = DerivationKindId("test:direct_stage_write_read:v1");
        const STRATUM: u16 = 0;
        const CHILDREN: &'static [(DerivationKindId, u16)] = &[];
        fn question(_: &u8) -> DerivationQuestion {
            UnitSummaryKind::question(&[7; 32])
        }
        fn key_from_question(q: &DerivationQuestion) -> Option<u8> {
            UnitSummaryKind::key_from_question(q).map(|_| 0)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            _: &mut DerivationFrame<'_, R, A>,
            _: &u8,
        ) -> Computed<u8> {
            // A direct temp write keeps the read transaction open, so only the
            // stage epoch records that later reads saw different content. The
            // SQL is attributed so only the binding check can refuse reuse.
            let _scope = attribution::enter_scope(
                "direct_stage_write_probe",
                CoverageClass::RecomputeOnCurrency,
            );
            {
                // The trait object has no raw-connection access, so the probe
                // holds the concrete inventory of this single-threaded test.
                let inventory = unsafe {
                    &*(self.0
                        as *const brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'static>)
                };
                inventory
                    .with_owned_temp_write(|conn| {
                        Ok(conn.execute_batch(
                            "CREATE TEMP TABLE derivation_demand_probe(value INTEGER)",
                        )?)
                    })
                    .unwrap();
            }
            Computed::Available {
                value: 1,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(value: &u8, hash: &mut CanonicalHasher) {
            hash.value(&[*value]);
        }
    }

    #[test]
    #[hardwon("#9737: a direct stage write inside a demand left its binding current")]
    fn direct_stage_write_during_demand_refuses_retention() {
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let analyzer = MultiAnalyzer::default();
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        let read = fixture.open_ready(&[]);
        host.engine
            .register(DirectStageWriteRead(&*read as *const _ as usize));
        match host.demand::<DirectStageWriteRead>(&analyzer, &*read, &0) {
            Demanded::Available {
                value:
                    brokk_bifrost_semantic::analyzer::semantic::derivation::Handle::RequestOwned(_),
                validity: ReuseValidity::NotReusable(_),
                ..
            } => {}
            _ => panic!("a demand that wrote its stage must be request owned"),
        }
    }

    struct UnitSummaryParent {
        gate: Option<Arc<Gate>>,
    }
    struct Gate {
        first: std::sync::atomic::AtomicBool,
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl DerivationKind for UnitSummaryParent {
        type Key = u8;
        type Output = [u8; 32];
        const ID: DerivationKindId = DerivationKindId("test:unit_summary_parent:v1");
        const STRATUM: u16 = 1;
        const CHILDREN: &'static [(DerivationKindId, u16)] =
            &[(UnitSummaryKind::ID, UnitSummaryKind::STRATUM)];
        fn question(_: &u8) -> DerivationQuestion {
            UnitSummaryKind::question(&[7; 32])
        }
        fn key_from_question(question: &DerivationQuestion) -> Option<u8> {
            UnitSummaryKind::key_from_question(question).map(|_| 0)
        }
        fn compute<R: DerivationRevision, A: DerivationAuthority>(
            &self,
            frame: &mut DerivationFrame<'_, R, A>,
            _: &u8,
        ) -> Computed<[u8; 32]> {
            if let Some(gate) = &self.gate
                && gate.first.swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                gate.entered.send(()).unwrap();
                gate.release.lock().unwrap().recv().unwrap();
            }
            match frame.demand::<UnitSummaryKind>(&[7; 32]) {
                Demanded::Available { value, .. } => Computed::Available {
                    value: *value,
                    complete: true,
                    validity: ReuseValidity::Reusable,
                    reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
                },
                Demanded::Unavailable(cause) => Computed::Unavailable(cause),
            }
        }
        fn output_projection(value: &[u8; 32], hash: &mut CanonicalHasher) {
            hash.value(value);
        }
    }

    #[test]
    fn real_selected_reader_demands_are_root_local() {
        let fixture = || {
            SelectionFixture::with_blob_writer(
                brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
                0,
                "rust",
                Language::Rust,
                false,
                false,
                |_, _, _, _, _| {},
            )
        };
        let mut first = fixture();
        let second = fixture();
        let analyzer = MultiAnalyzer::default();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let first_host = AnalyzerDerivations::new(&budget);
        let second_host = AnalyzerDerivations::new(&budget);
        first_host.engine.register(UnitSummaryParent { gate: None });
        first_host.register_declared_route_recipe(Language::Rust);
        second_host
            .engine
            .register(UnitSummaryParent { gate: None });
        second_host.register_declared_route_recipe(Language::Rust);
        let read = first.open_ready(&[]);
        read.stamp_declared_rust_route_recipe();
        let initial = match first_host.demand::<UnitSummaryParent>(&analyzer, &*read, &0) {
            Demanded::Available { value, .. } => *value,
            Demanded::Unavailable(cause) => panic!("initial unit summary unavailable: {cause:?}"),
        };
        drop(read);
        // A main-database edit outside the selected Rust inputs moves currency.
        first.store.conn.execute(|conn| {
            conn.execute_batch("CREATE TABLE derivation_unrelated_edit(value INTEGER)")
                .unwrap();
        });
        let read = first.open_ready(&[]);
        read.stamp_declared_rust_route_recipe();
        let unchanged = match first_host.demand::<UnitSummaryParent>(&analyzer, &*read, &0) {
            Demanded::Available { value, .. } => *value,
            Demanded::Unavailable(cause) => panic!("unchanged unit summary unavailable: {cause:?}"),
        };
        assert_eq!(initial, unchanged);
        let counters = first_host.counters(UnitSummaryKind::ID);
        assert_eq!(counters.current_hits, 0);
        assert_eq!(counters.recomputed, 2);
        assert_eq!(
            first_host
                .counters(UnitSummaryParent::ID)
                .verified_unchanged,
            1
        );
        assert_eq!(first_host.counters(UnitSummaryParent::ID).recomputed, 1);
        drop(read);
        let generation = first.snapshots["rust"].generation.get();
        let epoch = brokk_bifrost_resolution_api::backend::store_backend()
            .identities()
            .resolution_bundle_epoch(Language::Rust)
            .to_owned();
        first.store.conn.execute(move |conn| {
            use rusqlite::params;
            let unit_key = [7_u8; 32];
            conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) SELECT workspace_id,lang,generation,2 FROM workspace_revisions WHERE lang='rust' AND revision=1", []).unwrap();
            conn.execute("UPDATE workspace_heads SET revision=2 WHERE lang='rust'", []).unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
                 VALUES(1001,'rust','rust_crate',?1,?1,?2,?3,1,?1,'complete')",
                params![unit_key, epoch, brokk_bifrost_resolution_api::backend::store_backend().identities().rust_unit_summary_derivation_identity()],
            ).unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,profile_digest)
                 VALUES(?1,'rust',?2,?3,2,1001,zeroblob(32))",
                params![crate::analyzer::store_support::selection_test_support::WORKSPACE_ID, generation, unit_key],
            ).unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,manifest_file_version_id)
                 VALUES(?1,'rust',?2,?3,2,1001,NULL)",
                params![crate::analyzer::store_support::selection_test_support::WORKSPACE_ID, generation, unit_key],
            ).unwrap();
            let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_state(summary_id,forced,walk_unbounded,depth_capped)
                 VALUES(1001,0,0,0)",
                [],
            ).unwrap();
        });
        first.snapshots.get_mut("rust").unwrap().revision = 2;
        let changed = first.open_ready(&[]);
        changed.stamp_declared_rust_route_recipe();
        let changed_digest = match first_host.demand::<UnitSummaryParent>(&analyzer, &*changed, &0)
        {
            Demanded::Available { value, .. } => *value,
            Demanded::Unavailable(cause) => panic!("changed unit summary unavailable: {cause:?}"),
        };
        assert_ne!(initial, changed_digest);
        assert_eq!(first_host.counters(UnitSummaryKind::ID).recomputed, 3);
        assert_eq!(first_host.counters(UnitSummaryParent::ID).recomputed, 2);
        drop(changed);
        let changed = first.open_ready(&[]);
        changed.stamp_declared_rust_route_recipe();
        let lease = changed.derivation_read().unwrap();
        let binding = changed.reader_binding().unwrap();
        let authority = AnalyzerAuthority::for_binding(&binding);
        let host = HostGuard::enter(&analyzer, &*changed, &binding);
        for key in [[7; 32], [8; 32]] {
            assert!(matches!(
                first_host.engine.demand::<UnitSummaryKind>(
                    &key,
                    binding.clone(),
                    authority.clone()
                ),
                Demanded::Available { .. }
            ));
        }
        first_host
            .engine
            .demand::<UnitSummaryKind>(&[7; 32], binding.clone(), authority.clone());
        let before_changed = first_host.counters(UnitSummaryKind::ID);
        let report = UnitSummaryReconciliation {
            output_changed: vec![("rust".to_string(), [7; 32])],
            closed: vec![("rust".to_string(), [9; 32])],
            ..Default::default()
        };
        first_host.forget_rust_units(&report);
        for key in [[7; 32], [8; 32]] {
            assert!(matches!(
                first_host.engine.demand::<UnitSummaryKind>(
                    &key,
                    binding.clone(),
                    authority.clone()
                ),
                Demanded::Available { .. }
            ));
        }
        let after_changed = first_host.counters(UnitSummaryKind::ID);
        assert_eq!(after_changed.recomputed, before_changed.recomputed + 1);
        assert_eq!(after_changed.current_hits, before_changed.current_hits + 1);
        drop(host);
        drop(lease);
        drop(changed);
        let other = second.open_ready(&[]);
        other.stamp_declared_rust_route_recipe();
        assert!(matches!(
            second_host.demand::<UnitSummaryParent>(&analyzer, &*other, &0),
            Demanded::Available { .. }
        ));
        assert_eq!(second_host.counters(UnitSummaryKind::ID).current_hits, 0);
        assert_eq!(second_host.counters(UnitSummaryParent::ID).recomputed, 1);
        assert_eq!(
            second_host
                .counters(UnitSummaryParent::ID)
                .verified_unchanged,
            0
        );

        let overlay = first.open_ready(&[SelectedResolutionOverlayMask::removal(
            "rust",
            "src/0000.rs",
        )]);
        for _ in 0..2 {
            let ledger = Arc::new(ReadLedger::new());
            let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
            assert!(matches!(
                first_host.demand::<UnitSummaryKind>(&analyzer, &*overlay, &[7; 32]),
                Demanded::Available {
                    value: Handle::RequestOwned(_),
                    ..
                }
            ));
            assert_eq!(ledger.persistence_refusals(), 1);
        }
        drop(overlay);
    }

    #[test]
    fn interleaved_selected_readers_keep_their_own_answers() {
        use crate::CancellationToken;
        use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionMountInventoryOutcome;
        use std::sync::{Mutex, atomic::AtomicBool, mpsc};

        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let a = fixture.snapshots.clone();
        let mut b = a.clone();
        b.get_mut("rust").unwrap().revision = 2;
        let generation = a["rust"].generation.get();
        let epoch = brokk_bifrost_resolution_api::backend::store_backend()
            .identities()
            .resolution_bundle_epoch(Language::Rust)
            .to_owned();
        fixture.store.conn.execute(move |conn| {
            use rusqlite::params;
            let unit_key = [7_u8; 32];
            conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) SELECT workspace_id,lang,generation,2 FROM workspace_revisions WHERE lang='rust' AND revision=1", []).unwrap();
            conn.execute("UPDATE workspace_heads SET revision=2 WHERE lang='rust'", []).unwrap();
            conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1001,'rust','rust_crate',?1,?1,?2,?3,1,?1,'complete')", params![unit_key, epoch, brokk_bifrost_resolution_api::backend::store_backend().identities().rust_unit_summary_derivation_identity()]).unwrap();
            conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,profile_digest) VALUES(?1,'rust',?2,?3,2,1001,zeroblob(32))", params![crate::analyzer::store_support::selection_test_support::WORKSPACE_ID, generation, unit_key]).unwrap();
            conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,manifest_file_version_id) VALUES(?1,'rust',?2,?3,2,1001,NULL)", params![crate::analyzer::store_support::selection_test_support::WORKSPACE_ID, generation, unit_key]).unwrap();
            let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute("INSERT INTO rust_resolution_unit_summary_walk_state(summary_id,forced,walk_unbounded,depth_capped) VALUES(1001,0,0,0)", []).unwrap();
        });
        let analyzer = MultiAnalyzer::default();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let host = AnalyzerDerivations::new(&budget);
        host.engine.register(UnitSummaryParent { gate: None });
        host.register_declared_route_recipe(Language::Rust);
        let open = |snapshots| match fixture
            .store
            .open_selected_resolution_mount_inventory(
                &fixture.workspace_id,
                snapshots,
                &[fixture.language()],
                &[],
                &CancellationToken::default(),
            )
            .unwrap()
        {
            SelectedResolutionMountInventoryOutcome::Ready(ready) => {
                ready.stamp_declared_rust_route_recipe();
                ready
            }
            _ => panic!("selection unavailable"),
        };
        let answer = |host: &AnalyzerDerivations, snapshots| {
            let reader = open(snapshots);
            match host.demand::<UnitSummaryParent>(&analyzer, &*reader, &0) {
                Demanded::Available {
                    value, identity, ..
                } => (*value, identity),
                Demanded::Unavailable(cause) => panic!("parent unavailable: {cause:?}"),
            }
        };
        let fresh_a = AnalyzerDerivations::new(&budget);
        fresh_a.engine.register(UnitSummaryParent { gate: None });
        fresh_a.register_declared_route_recipe(Language::Rust);
        let fresh_b = AnalyzerDerivations::new(&budget);
        fresh_b.engine.register(UnitSummaryParent { gate: None });
        fresh_b.register_declared_route_recipe(Language::Rust);
        let expected_a = answer(&fresh_a, &a);
        let expected_b = answer(&fresh_b, &b);
        assert_ne!(expected_a, expected_b);
        assert_eq!(answer(&host, &a), expected_a);
        assert_eq!(answer(&host, &b), expected_b);
        assert_eq!(answer(&host, &a), expected_a);
        let parent = host.counters(UnitSummaryParent::ID);
        assert_eq!(parent.recomputed, 3);
        assert_eq!(parent.current_hits, 0);
        assert_eq!(parent.verified_unchanged, 0);
        let reader = open(&a);
        let lease = reader.derivation_read().unwrap().unwrap();
        let first = host.demand::<UnitSummaryParent>(&analyzer, &*reader, &0);
        let second = host.demand::<UnitSummaryParent>(&analyzer, &*reader, &0);
        for result in [first, second] {
            match result {
                Demanded::Available {
                    value, identity, ..
                } => assert_eq!((*value, identity), expected_a),
                Demanded::Unavailable(cause) => panic!("pinned A unavailable: {cause:?}"),
            }
        }
        assert_eq!(host.counters(UnitSummaryParent::ID).current_hits, 1);
        drop(lease);
        drop(reader);

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let concurrent = AnalyzerDerivations::new(&budget);
        concurrent.register_declared_route_recipe(Language::Rust);
        concurrent.engine.register(UnitSummaryParent {
            gate: Some(Arc::new(Gate {
                first: AtomicBool::new(true),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            })),
        });
        std::thread::scope(|scope| {
            let a_thread = scope.spawn(|| answer(&concurrent, &a));
            entered_rx.recv().unwrap();
            let b_answer = answer(&concurrent, &b);
            assert_eq!(b_answer, expected_b);
            release_tx.send(()).unwrap();
            assert_eq!(a_thread.join().unwrap(), expected_a);
        });
        let counters = concurrent.counters(UnitSummaryParent::ID);
        assert_eq!(counters.recomputed, 2);
        // A's late completion is retained at A. B's next demand sees A's
        // different child identity and recomputes at B.
        assert_eq!(counters.not_retainable, 0);
        assert_eq!(answer(&concurrent, &b), expected_b);
        assert_eq!(concurrent.counters(UnitSummaryParent::ID).recomputed, 3);
    }

    #[test]
    fn verify_query_receipt_fails_closed_for_multi_language_derivations_and_non_head_artifact_path()
    {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::invalidation::DerivedArtifactId;
        use crate::analyzer::semantic::*;
        use brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest;
        use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
            LookupKind, LookupQuestion, ReadKey,
        };

        let fixture = crate::inline_project::InlineTestProject::new()
            .file("src/head.rs", "fn head() {}\n")
            .file("src/other.rs", "fn other() {}\n")
            .build();
        let workspace = crate::analyzer::WorkspaceAnalyzer::Multi(Box::new(
            crate::analyzer::MultiAnalyzer::new(std::collections::BTreeMap::from([(
                Language::Rust,
                crate::analyzer::multi_analyzer::AnalyzerDelegate::new(
                    crate::analyzer::packs_document::tests::CatalogWorkspace {
                        project: fixture.project_dyn(),
                        language: Language::Rust,
                        index: None,
                        definitions: Vec::new(),
                        complete_symbol_index: true,
                    },
                ),
            )])),
        ));
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();

        // Z9: a receipt carrying derivation keys from two distinct languages fails closed.
        let (_, multi_lang_receipt) =
            QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                workspace.analyzer().record_read(ReadKey::Lookup {
                    kind: LookupKind::Derivation(DerivationKindId("derivation:rust_file_units:v1")),
                    question: LookupQuestion::Derivation(DerivationQuestion {
                        language: Some(Language::Rust),
                        subject: None,
                        rel_path: None,
                        name: Some("a".into()),
                    }),
                    digest: StableDigest::sha256(b"out-a"),
                });
                workspace.analyzer().record_read(ReadKey::Lookup {
                    kind: LookupKind::Derivation(DerivationKindId("derivation:go_file_units:v1")),
                    question: LookupQuestion::Derivation(DerivationQuestion {
                        language: Some(Language::Go),
                        subject: None,
                        rel_path: None,
                        name: Some("b".into()),
                    }),
                    digest: StableDigest::sha256(b"out-b"),
                });
            });
        assert!(
            !verify_query_receipt(
                Some(&workspace),
                workspace.analyzer(),
                &multi_lang_receipt,
                None,
                &cancellation,
            ),
            "Z9: derivation keys spanning two languages must verify false"
        );

        // Z7: without a workspace head, an Artifact key for a path other than
        // current_artifact_key.path() fails closed even if both files exist on disk.
        let head_key = SemanticArtifactKey::new(
            WorkspaceMountId::from_root(fixture.root()),
            WorkspaceRelativePath::new("src/head.rs").unwrap(),
            SemanticLanguage::Standard(Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"fn head() {}\n"),
            },
            AdapterSemanticsVersion::new("rust", StableDigest::sha256(b"v")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"ir")),
            ConfigurationFingerprint::from_digest(StableDigest::sha256(b"cfg")),
            DependencyFingerprint::from_digest(StableDigest::sha256(b"dep")),
        );
        let (_, head_artifact_receipt) =
            QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                workspace.analyzer().record_read(ReadKey::Artifact {
                    id: DerivedArtifactId::semantic_artifact(head_key.public_fingerprint()),
                    rel_path: Some("src/head.rs".into()),
                });
            });
        let (_, other_path_receipt) =
            QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                workspace.analyzer().record_read(ReadKey::Artifact {
                    id: DerivedArtifactId::semantic_artifact(head_key.public_fingerprint()),
                    rel_path: Some("src/other.rs".into()),
                });
            });
        assert!(
            verify_query_receipt_with_artifact_key(
                None,
                workspace.analyzer(),
                &head_artifact_receipt,
                None,
                Some(&head_key),
                &cancellation,
            ),
            "matching head artifact key verifies true without workspace"
        );
        assert!(
            !verify_query_receipt_with_artifact_key(
                None,
                workspace.analyzer(),
                &other_path_receipt,
                None,
                Some(&head_key),
                &cancellation,
            ),
            "Z7: artifact key for a non-head path must verify false when workspace is None"
        );
    }

    #[test]
    #[hardwon(
        "#19426: the derivation host trusted a scoped view's selected absence for an unselected path"
    )]
    fn scoped_base_inputs_refuse_a_present_unselected_path() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, FilesystemProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::path_normalization::NormalizePath;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::BaseInputs;
        use std::path::PathBuf;

        let temp = tempfile::tempdir().unwrap();
        // `FileSetProject` and `FilesystemProject` store the canonical root.
        // On macOS the temp root spells `/var/...` while `canonicalize` yields
        // `/private/var/...`, so spell every fixture path through the
        // canonical, normalized root.
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rb"), "pub fn target() {}\n").unwrap();
        std::fs::write(root.join("src/other.rb"), "pub fn other() {}\n").unwrap();
        let scoped = FileSetProject::from_listing(
            root.clone(),
            [PathBuf::from("src/lib.rb")],
            vec![WorkspaceFileOmission {
                directory_entries: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::NotSelected,
                link_target: None,
                bounded: None,
            }],
        )
        .with_project_build(Arc::new(FilesystemProject::new(&root).unwrap()))
        .with_live_sources_subset();
        let analyzer = crate::analyzer::workspace::EmptyAnalyzer::new(Arc::new(scoped));
        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "ruby",
            Language::Ruby,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let binding = fixture.open_ready(&[]).reader_binding().unwrap();
        let _host = HostGuard::enter_test(&analyzer);
        let base = VerifyHeadIdentityBaseInputs;
        let authority = AnalyzerAuthority::Main;
        assert!(
            !base.unchanged(
                &crate::analyzer::read_ledger::ReadKey::path_absent(Language::Ruby, "src/other.rb"),
                &binding,
                &binding,
                &authority,
            ),
            "a path the wider authority still holds must not verify as absent"
        );
        assert!(
            base.unchanged(
                &crate::analyzer::read_ledger::ReadKey::path_absent(
                    Language::Ruby,
                    "src/missing.rb"
                ),
                &binding,
                &binding,
                &authority,
            ),
            "a path absent everywhere still verifies"
        );
    }
}
