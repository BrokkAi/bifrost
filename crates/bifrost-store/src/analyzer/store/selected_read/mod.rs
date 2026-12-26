//! Recorded SQL capabilities for one immutable selected inventory.
use super::StoreError;
use super::resolution_operation::{ReadySelectedResolution, SelectedAnalyzerServices};
use super::resolution_selection::SelectedResolutionMountInventory;
use super::selected_read_memo::{ExactReadByteBudget, ExactReadMemo};
use crate::analyzer::Language;
use brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal;
use brokk_bifrost_core::gitblob::ParseVariant;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    DerivationAuthority, DerivationFrame, DerivationKindId, DerivationQuestion, DerivationRevision,
};
use std::any::{Any, TypeId};
use std::cell::{Cell, RefCell};
use std::hash::Hash;
use std::rc::Rc;
use std::sync::Arc;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod registry;
pub mod relations;
pub use brokk_bifrost_resolution::operation::selected_read::{
    SelectedDependency, SelectedReadRecorder, SelectedReadRecording,
};
pub type SelectedReadError = StoreError;

type CapturedReceipt = Arc<dyn Any + Send + Sync>;
#[derive(Clone)]
enum Receipt {
    Captured(CapturedReceipt),
    Refused,
}

type ReadEpoch = (u64, u64, [u8; 32], (u64, u64));
use super::resolution_selection::SelectionStableReadEpoch;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum MemoEpoch {
    Full(ReadEpoch),
    SelectionStable(SelectionStableReadEpoch),
}

impl MemoEpoch {
    const fn is_selection_stable(self) -> bool {
        matches!(self, Self::SelectionStable(_))
    }
}

/// One first dependency makes an empty selection declaration unrepresentable.
pub struct NonEmpty<T> {
    pub first: T,
    pub rest: Vec<T>,
}
impl<T> NonEmpty<T> {
    pub fn one(first: T) -> Self {
        Self {
            first,
            rest: Vec::new(),
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        std::iter::once(&self.first).chain(&self.rest)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct InventoryIdentity {
    store: usize,
    request: u64,
}

/// A selected content identity and the receipt that selected it. No public mint.
#[derive(Clone)]
pub struct RecordedContent {
    identity: InventoryIdentity,
    mount: MountContent,
    receipt: Receipt,
    receipt_bytes: usize,
}
impl std::fmt::Debug for RecordedContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordedContent")
            .field("identity", &self.identity)
            .field("mount", &self.mount)
            .finish_non_exhaustive()
    }
}
impl PartialEq for RecordedContent {
    fn eq(&self, rhs: &Self) -> bool {
        self.identity == rhs.identity && self.mount == rhs.mount
    }
}
impl Eq for RecordedContent {}
impl Hash for RecordedContent {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.identity.hash(h);
        self.mount.hash(h);
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MountContent {
    blob_id: i64,
    language: Language,
    path: Box<str>,
    oid: git2::Oid,
    variant: ParseVariant,
}
pub trait HasRecordedContent {
    fn recorded_content(&self) -> &RecordedContent;
}
impl HasRecordedContent for RecordedContent {
    fn recorded_content(&self) -> &RecordedContent {
        self
    }
}

mod sealed {
    use super::*;
    pub struct ExecutionAccess(());
    pub(super) fn execution_access() -> ExecutionAccess {
        ExecutionAccess(())
    }
    pub trait Query: 'static {
        type Params: Clone + Eq + Hash + 'static;
        type Answer: Clone + 'static;
        const SQL: &'static str;
        const COVERAGE: brokk_bifrost_core::attribution::CoverageClass;
        /// Per-reference one-shot queries disable memo insertion so they do not
        /// fill the operation-local read cache across epoch changes while still
        /// recording their exact dependency receipts.
        const CACHE_IN_MEMO: bool = true;
        /// Scope-independent queries whose SQL never consults
        /// `temp.selected_resolution_scope_mounts`,
        /// `temp.selected_rust_reverse_gap_sites`,
        /// `temp.selected_resolution_contexts`, or
        /// `temp.selected_resolution_context_paths` may reuse their
        /// operation-local memo across scope narrows and read-only
        /// stage-transaction boundaries, keyed on the selection-stable epoch.
        const SELECTION_STABLE: bool = false;
        fn ordinals(_params: &Self::Params) -> &[RecordedMountOrdinal] {
            &[]
        }
        fn read(
            _access: &ExecutionAccess,
            statement: &mut rusqlite::Statement<'_>,
            params: &Self::Params,
        ) -> Result<Self::Answer, SelectedReadError>;
        fn answer_bytes(answer: &Self::Answer) -> usize;
        fn params_bytes(params: &Self::Params) -> usize;
    }
}
pub trait ContentQuery: sealed::Query
where
    Self::Params: HasRecordedContent,
{
}
pub trait SelectionQuery: sealed::Query {
    fn run(
        read: &SelectedRead<'_>,
        params: &Self::Params,
    ) -> Result<Self::Answer, SelectedReadError>
    where
        Self: Sized,
    {
        read.recorded_selection::<Self>(params)
    }
    fn dependencies(params: &Self::Params, answer: &Self::Answer) -> NonEmpty<SelectedDependency>;
}
pub trait DerivationInputQuery: sealed::Query {
    const OWNER: DerivationKindId;
}

macro_rules! selected_queries {
    ($( $(#[$meta:meta])* $role:ident $name:ident { params: $params:ty, answer: $answer:ty, sql: $sql:expr, read: $read:expr, bytes: $bytes:expr, params_bytes: $params_bytes:expr, contract: $contract:expr $(, route: $route:expr)? $(, ordinals: $ordinals:expr)? $(, cache_in_memo: $cache_in_memo:expr)? $(, selection_stable: $selection_stable:expr)? } )*) => {
        $( $(#[$meta])* pub struct $name;
        $(#[$meta])* impl $crate::analyzer::store::selected_read::sealed::Query for $name {
            type Params=$params; type Answer=$answer; const SQL:&'static str=$sql;
            const COVERAGE:brokk_bifrost_core::attribution::CoverageClass=selected_queries!(@coverage $role);
            $(const CACHE_IN_MEMO:bool=$cache_in_memo;)?
            $(const SELECTION_STABLE:bool=$selection_stable;)?
            $(fn ordinals(params:&Self::Params)->&[super::super::RecordedMountOrdinal] { ($ordinals)(params) })?
            fn read(_access:&super::super::sealed::ExecutionAccess,statement:&mut rusqlite::Statement<'_>,params:&Self::Params)->Result<Self::Answer,super::super::SelectedReadError> { ($read)(statement,params) }
            fn answer_bytes(answer:&Self::Answer)->usize { ($bytes)(answer) }
            fn params_bytes(params:&Self::Params)->usize { ($params_bytes)(params) }
        }
        $(#[$meta])* selected_queries!(@role $role $name, $contract $(, $route)?);)*
        #[cfg(any(test, feature = "test-support"))]
        pub(in crate::analyzer::store::selected_read) const QUERIES:&[super::super::registry::QueryRegistration]=&[$( $(#[$meta])* super::super::registry::QueryRegistration { name:stringify!($name), sql:$sql, class:selected_queries!(@class $role), owner:selected_queries!(@owner $role $contract), selection_stable:selected_queries!(@selection_stable $($selection_stable)?) },)*];
    };
    (@role selection $name:ident, $contract:expr $(, $route:expr)?) => { impl super::super::SelectionQuery for $name {
        $(fn run(read:&super::super::SelectedRead<'_>,params:&Self::Params)->Result<Self::Answer,super::super::SelectedReadError> { ($route)(read,params) })?
        fn dependencies(params:&Self::Params,answer:&Self::Answer)->super::super::NonEmpty<super::super::SelectedDependency> { ($contract)(params,answer) } } };
    (@role content $name:ident, $contract:expr) => { impl super::super::ContentQuery for $name {} };
    (@role derivation $name:ident, $contract:expr) => { impl super::super::DerivationInputQuery for $name { const OWNER:brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId=$contract; } };
    (@coverage derivation) => { brokk_bifrost_core::attribution::CoverageClass::RecomputeOnCurrency };
    (@coverage $other:ident) => { brokk_bifrost_core::attribution::CoverageClass::ExactKeys };
    (@class selection) => { super::super::registry::QueryClass::Selection };
    (@class content) => { super::super::registry::QueryClass::Content };
    (@class derivation) => { super::super::registry::QueryClass::DerivationInput };
    (@owner derivation $contract:expr) => { Some($contract) };
    (@owner $other:ident $contract:expr) => { None };
    (@selection_stable $flag:expr) => { $flag };
    (@selection_stable) => { false };
}

pub mod queries;

/// What a `SelectedRead` reads through: one immutable selected inventory.
pub trait SelectedInventory {
    fn selected_inventory(&self) -> &SelectedResolutionMountInventory<'_>;
}
impl SelectedInventory for SelectedResolutionMountInventory<'_> {
    fn selected_inventory(&self) -> &SelectedResolutionMountInventory<'_> {
        self
    }
}
impl SelectedInventory for ReadySelectedResolution<'_, '_> {
    fn selected_inventory(&self) -> &SelectedResolutionMountInventory<'_> {
        &self.inventory
    }
}

/// An ordinal minted by a recorded mount lookup or enumeration in one inventory.
#[derive(Clone)]
pub struct RecordedMountOrdinal {
    identity: InventoryIdentity,
    ordinal: crate::analyzer::resolution::SelectedResolutionMountOrdinal,
    dependency: SelectedDependency,
    receipt: Receipt,
    receipt_bytes: usize,
}
impl PartialEq for RecordedMountOrdinal {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity
            && self.ordinal == other.ordinal
            && self.dependency == other.dependency
    }
}
impl Eq for RecordedMountOrdinal {}
impl Hash for RecordedMountOrdinal {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.identity.hash(state);
        self.ordinal.hash(state);
    }
}
#[derive(Clone)]
pub struct RecordedMount {
    record: Arc<super::resolution_selection::SelectedResolutionMountRecord>,
    ordinal: RecordedMountOrdinal,
}
impl RecordedMount {
    pub fn recorded_ordinal(&self) -> &RecordedMountOrdinal {
        &self.ordinal
    }
}
impl std::ops::Deref for RecordedMount {
    type Target = super::resolution_selection::SelectedResolutionMountRecord;
    fn deref(&self) -> &Self::Target {
        &self.record
    }
}

/// Run one registered question against a leased selection. This is shared by
/// captured reads and quiet evidence verification; neither path reads disk.
fn read_query<Q: sealed::Query>(
    inventory: &SelectedResolutionMountInventory<'_>,
    params: &Q::Params,
) -> Result<Q::Answer, SelectedReadError> {
    read_query_with_cancellation::<Q>(inventory, None, params)
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: SelectedRead owns selected SQL execution"
)]
fn read_query_with_cancellation<Q: sealed::Query>(
    inventory: &SelectedResolutionMountInventory<'_>,
    local_cancellation: Option<&crate::CancellationToken>,
    params: &Q::Params,
) -> Result<Q::Answer, SelectedReadError> {
    let operation_cancellation = inventory.selected_read_cancellation();
    let cancelled = || {
        operation_cancellation.is_cancelled()
            || local_cancellation.is_some_and(crate::CancellationToken::is_cancelled)
    };
    if cancelled() {
        return Err(StoreError::cancelled("selected read cancelled"));
    }
    let _coverage = brokk_bifrost_core::attribution::enter_scope("selected_read", Q::COVERAGE);
    let result = super::resolution::with_resolution_read_progress_handler(
        inventory.connection(),
        &operation_cancellation,
        |connection| {
            let run = |connection: &rusqlite::Connection| {
                let mut statement = connection.prepare_cached(Q::SQL)?;
                assert!(
                    statement.readonly(),
                    "registered selected query is read-only"
                );
                Q::read(&sealed::execution_access(), &mut statement, params)
            };
            if let Some(local) = local_cancellation {
                super::resolution::with_resolution_read_progress_handler(connection, local, run)
            } else {
                run(connection)
            }
        },
    );
    let answer = match result {
        Err(error) if error.is_sqlite_interrupted() && cancelled() => {
            return Err(StoreError::cancelled("selected read cancelled"));
        }
        other => other?,
    };
    if cancelled() {
        return Err(StoreError::cancelled("selected read cancelled"));
    }
    Ok(answer)
}

/// Replay only membership in this exact pinned selection. Unavailable
/// selection/binding evidence never certifies either polarity.
pub fn selected_source_membership(
    inventory: &SelectedResolutionMountInventory<'_>,
    language: Language,
    path: &str,
) -> Result<bool, SelectedReadError> {
    let _lease = inventory.derivation_read()?;
    let binding = inventory.derivation_reader_binding()?;
    let answer = read_query::<queries::common::PathPresence>(
        inventory,
        &queries::common::MountPath {
            language,
            path: path.into(),
        },
    )?;
    if !inventory.derivation_read_still_bound(&binding) {
        return Err(StoreError::new("selected membership binding changed"));
    }
    Ok(answer)
}

/// Verify evidence using the same pinned connection and registered query path.
pub(super) fn selected_dependency_evidence_digest(
    inventory: &SelectedResolutionMountInventory<'_>,
    language: Language,
) -> Result<Option<crate::analyzer::semantic::ids::StableDigest>, SelectedReadError> {
    if inventory.selected_read_cancellation().is_cancelled() {
        return Err(StoreError::cancelled("selected evidence read cancelled"));
    }
    // The selected configuration content proof below covers Rust inputs only.
    if language != Language::Rust {
        return Ok(None);
    }
    let _lease = inventory.derivation_read()?;
    let binding = inventory.derivation_reader_binding()?;
    if !inventory.proves_configuration_only_selection()? {
        return Ok(None);
    }
    let Some(selected) = inventory
        .languages()?
        .iter()
        .find(|selected| selected.semantic_language() == language)
    else {
        return Ok(None);
    };
    let selection = queries::evidence::EvidenceSelection {
        language,
        snapshot: selected.snapshot_id(),
    };
    let answer =
        read_query::<queries::evidence::SelectedDependencyEvidence>(inventory, &selection)?;
    let Some(digest) = answer else {
        return Ok(None);
    };
    let Some(paths) = read_query::<queries::evidence::SelectedEvidenceLocalPaths>(
        inventory,
        &queries::evidence::EvidencePaths { selection, digest },
    )?
    else {
        return Ok(None);
    };
    let paths: std::collections::BTreeSet<_> = paths
        .into_iter()
        .map(|path| {
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(std::path::Path::new(
                &path,
            ))
        })
        .collect();
    if !inventory
        .selected_content_comparisons(&[], |path| {
            paths.contains(&brokk_bifrost_core::path_utils::workspace_relative_slash_path(path))
        })?
        .iter()
        .all(|comparison| comparison.unchanged())
    {
        return Ok(None);
    }
    if !inventory.derivation_read_still_bound(&binding) {
        return Err(StoreError::new("selected evidence binding changed"));
    }
    Ok(answer)
}

#[cfg_attr(any(test, feature = "test-support"), derive(Clone))]
pub struct SelectedRead<'a> {
    inventory: &'a SelectedResolutionMountInventory<'a>,
    services: Option<&'a dyn SelectedAnalyzerServices>,
    refusal: Option<&'a dyn ReadReuseRefusal>,
    recorder: Option<SelectedReadRecorder<'a>>,
    cancellation: crate::CancellationToken,
    local_cancellation: Option<crate::CancellationToken>,
    cache: Rc<SelectedReadCache>,
    identity: InventoryIdentity,
    /// The model view the operation's model authority or outer request captured:
    /// `None` means uncaptured (read live from `services`), `Some(Absent(_))`
    /// means explicitly captured absence (never fall back to `services`), and
    /// `Some(Active(models))` means explicitly captured active models.
    authority_models: Option<super::resolution_operation::SelectedClassificationModels>,
}
trait AnyEpochReadMemo: Any {
    fn clear_if_kind_and_stale(
        &mut self,
        selection_stable: bool,
        current: Option<MemoEpoch>,
        budget: &mut ExactReadByteBudget,
    );
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

#[derive(Default)]
pub(crate) struct SelectedReadCache {
    memos: RefCell<crate::hash::HashMap<TypeId, Box<dyn AnyEpochReadMemo>>>,
    derivation_receipts: RefCell<EpochReadMemo<(DerivationKindId, DerivationQuestion), ()>>,
    budget: RefCell<ExactReadByteBudget>,
    last_full_epoch: Cell<Option<ReadEpoch>>,
    last_selection_stable_epoch: Cell<Option<SelectionStableReadEpoch>>,
}

impl SelectedReadCache {
    /// Eagerly evict all stale cold maps of the matching epoch class whenever
    /// that class's epoch advances (or becomes uncacheable), refunding their
    /// accounted bytes immediately so stale cold types can never crowd out hot
    /// query types within the shared 16 MiB budget.
    fn sync_epoch(&self, selection_stable: bool, current: Option<MemoEpoch>) {
        let changed = if selection_stable {
            let next = match current {
                Some(MemoEpoch::SelectionStable(epoch)) => Some(epoch),
                None => None,
                Some(MemoEpoch::Full(_)) => unreachable!("mismatched selection-stable epoch"),
            };
            if self.last_selection_stable_epoch.get() == next {
                false
            } else {
                self.last_selection_stable_epoch.set(next);
                true
            }
        } else {
            let next = match current {
                Some(MemoEpoch::Full(epoch)) => Some(epoch),
                None => None,
                Some(MemoEpoch::SelectionStable(_)) => unreachable!("mismatched full epoch"),
            };
            if self.last_full_epoch.get() == next {
                false
            } else {
                self.last_full_epoch.set(next);
                true
            }
        };
        if !changed {
            return;
        }
        let mut memos = self.memos.borrow_mut();
        let mut budget = self.budget.borrow_mut();
        for memo in memos.values_mut() {
            memo.clear_if_kind_and_stale(selection_stable, current, &mut budget);
        }
        if selection_stable {
            self.derivation_receipts
                .borrow_mut()
                .clear_if_stale_opt(current, &mut budget);
        }
    }
}

struct EpochReadMemo<P: Eq + Hash, A> {
    epoch: Option<MemoEpoch>,
    memo: ExactReadMemo<P, MemoValue<A>>,
    admitted_bytes: usize,
}
impl<P: Eq + Hash, A> Default for EpochReadMemo<P, A> {
    fn default() -> Self {
        Self {
            epoch: None,
            memo: ExactReadMemo::default(),
            admitted_bytes: 0,
        }
    }
}
impl<P: Eq + Hash, A> EpochReadMemo<P, A> {
    fn reset_if_stale(&mut self, epoch: MemoEpoch, budget: &mut ExactReadByteBudget) {
        if self.epoch != Some(epoch) {
            if self.admitted_bytes > 0 {
                budget.release(self.admitted_bytes);
                self.admitted_bytes = 0;
            }
            self.memo = ExactReadMemo::default();
            self.epoch = Some(epoch);
        }
    }

    fn clear_if_stale_opt(&mut self, current: Option<MemoEpoch>, budget: &mut ExactReadByteBudget) {
        if self.epoch != current {
            if self.admitted_bytes > 0 {
                budget.release(self.admitted_bytes);
                self.admitted_bytes = 0;
            }
            self.memo = ExactReadMemo::default();
            self.epoch = current;
        }
    }
}

impl<P: Eq + Hash + 'static, A: 'static> AnyEpochReadMemo for EpochReadMemo<P, A> {
    fn clear_if_kind_and_stale(
        &mut self,
        selection_stable: bool,
        current: Option<MemoEpoch>,
        budget: &mut ExactReadByteBudget,
    ) {
        if let Some(existing) = self.epoch
            && existing.is_selection_stable() == selection_stable
            && self.epoch != current
        {
            if self.admitted_bytes > 0 {
                budget.release(self.admitted_bytes);
                self.admitted_bytes = 0;
            }
            self.memo = ExactReadMemo::default();
            self.epoch = None;
        }
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

impl SelectedReadCache {
    /// Drop accumulated per-operation read memos once a long-lived retained
    /// operation exceeds `max_bytes`, keeping transient heap bounded across
    /// interprocedural solves.
    pub(crate) fn prune_if_over(&self, max_bytes: usize) {
        if self.budget.borrow().used_bytes() > max_bytes {
            self.memos.borrow_mut().clear();
            *self.derivation_receipts.borrow_mut() = Default::default();
            self.budget.borrow_mut().clear();
        }
    }
}
struct MemoValue<A> {
    answer: A,
    receipt: Receipt,
}
impl<A: Clone> Clone for MemoValue<A> {
    fn clone(&self) -> Self {
        Self {
            answer: self.answer.clone(),
            receipt: self.receipt.clone(),
        }
    }
}
/// The classification a persisted `resolution_unit_summary_dependencies.boundary`
/// tag gives an unseeded Rust reference, plus the synthesized
/// `dropped_dev_cycle` tag. Any other tag is a corrupt row.
pub(in crate::analyzer::store) fn rust_unseeded_classification_for_boundary(
    boundary: &str,
) -> Result<crate::analyzer::resolution::model::RustUnseededReferenceClassification, StoreError> {
    use crate::analyzer::resolution::model::RustUnseededReferenceClassification as Class;
    match boundary {
        "external" | "standard" => Ok(Class::ExternDependencyOrSysroot),
        "workspace" => Ok(Class::LocalItem),
        "dropped_dev_cycle" => Ok(Class::Unclassified),
        other => Err(StoreError::corrupt(format!(
            "invalid persisted rust summary dependency boundary {other:?}"
        ))),
    }
}

impl<'a> SelectedRead<'a> {
    pub fn new(
        selection: &'a impl SelectedInventory,
        services: &'a dyn SelectedAnalyzerServices,
    ) -> Self {
        Self::with_inventory(
            selection.selected_inventory(),
            Some(services),
            Some(services),
            Rc::default(),
        )
    }
    pub fn from_inventory(
        inventory: &'a dyn brokk_bifrost_resolution::inventory::SelectedMountInventory,
        services: &'a dyn SelectedAnalyzerServices,
    ) -> super::Result<Self> {
        let concrete =
            super::resolution_api_impl::concrete_inventory(inventory).ok_or_else(|| {
                StoreError::new("SelectedRead requires a store-backed SelectedMountInventory")
            })?;
        Ok(Self::with_inventory(
            concrete,
            Some(services),
            Some(services),
            Rc::default(),
        ))
    }
    pub(crate) fn with_inventory(
        inventory: &'a SelectedResolutionMountInventory<'a>,
        services: Option<&'a dyn SelectedAnalyzerServices>,
        refusal: Option<&'a dyn ReadReuseRefusal>,
        cache: Rc<SelectedReadCache>,
    ) -> Self {
        Self {
            inventory,
            services,
            refusal,
            recorder: services.and_then(SelectedAnalyzerServices::selected_read_recorder),
            cancellation: inventory.selected_read_cancellation(),
            local_cancellation: None,
            cache,
            identity: InventoryIdentity {
                store: inventory.store_identity(),
                request: inventory.selected_read_request_identity(),
            },
            authority_models: None,
        }
    }
    pub fn with_cancellation(mut self, cancellation: crate::CancellationToken) -> Self {
        self.local_cancellation = Some(cancellation);
        self
    }
    /// The operation's captured model view (including an explicit `Absent`
    /// variant) is read before the analyzer's live published snapshot; pass
    /// `None` when the operation captured no model view.
    pub fn with_authority_models(
        mut self,
        models: Option<super::resolution_operation::SelectedClassificationModels>,
    ) -> Self {
        self.authority_models = models;
        self
    }
    fn refuse(&self) {
        if let Some(services) = self.services {
            services.refuse_read_reuse();
        } else if let Some(refusal) = self.refusal {
            refusal.refuse_read_reuse();
        }
    }
    fn record_dependency(
        &self,
        dependency: &SelectedDependency,
        record_derivations: bool,
    ) -> Result<(), SelectedReadError> {
        if let SelectedDependency::Membership {
            language,
            rel_path,
            selected,
        } = dependency
        {
            return self
                .membership_recording(*language)?
                .record(rel_path, *selected);
        }
        let Some(services) = self.services else {
            self.refuse();
            return Ok(());
        };
        match dependency {
            SelectedDependency::Derivation { kind, question } => {
                if record_derivations {
                    if matches!(
                        kind.0,
                        "derivation:rust_file_units:v1" | "derivation:unit_summary:v1"
                    ) && let Some(recorder) = self.recorder
                    {
                        let stable_epoch = self
                            .inventory
                            .selection_stable_read_epoch()?
                            .map(MemoEpoch::SelectionStable);
                        self.cache.sync_epoch(true, stable_epoch);
                        if let Some(epoch) = stable_epoch {
                            let key = (*kind, question.as_ref().clone());
                            let cached = {
                                let mut memos = self.cache.derivation_receipts.borrow_mut();
                                memos.reset_if_stale(epoch, &mut self.cache.budget.borrow_mut());
                                memos.memo.get(&key).cloned()
                            };
                            if let Some(value) = cached {
                                self.replay(&value.receipt);
                                return Ok(());
                            }
                            let mut work = || -> Result<(), SelectedReadError> {
                                services.record_selected_derivation(
                                    self.inventory,
                                    *kind,
                                    question,
                                );
                                Ok(())
                            };
                            let (_, captured) = recorder.recording.capture(&mut work);
                            if recorder.recording.reusable(captured.as_ref())
                                && self
                                    .inventory
                                    .selection_stable_read_epoch()?
                                    .map(MemoEpoch::SelectionStable)
                                    == Some(epoch)
                            {
                                let bytes =
                                    std::mem::size_of::<(DerivationKindId, DerivationQuestion)>()
                                        + question.rel_path.as_ref().map_or(0, |s| s.len())
                                        + question.name.as_ref().map_or(0, |s| s.len())
                                        + recorder.recording.receipt_bytes(captured.as_ref());
                                let mut memos = self.cache.derivation_receipts.borrow_mut();
                                let mut budget = self.cache.budget.borrow_mut();
                                memos.reset_if_stale(epoch, &mut budget);
                                if memos.memo.get(&key).is_none() && budget.admit(bytes) {
                                    if memos.memo.insert_bounded_weighed(
                                        key,
                                        MemoValue {
                                            answer: (),
                                            receipt: Receipt::Captured(captured),
                                        },
                                        bytes,
                                    ) {
                                        memos.admitted_bytes =
                                            memos.admitted_bytes.saturating_add(bytes);
                                    } else {
                                        budget.release(bytes);
                                    }
                                }
                            }
                        } else {
                            services.record_selected_derivation(self.inventory, *kind, question);
                        }
                    } else {
                        services.record_selected_derivation(self.inventory, *kind, question);
                    }
                } else {
                    self.refuse();
                }
                Ok(())
            }
            _ => services.record_selected_dependency(dependency),
        }
    }
    fn replay(&self, receipt: &Receipt) {
        match (receipt, self.recorder) {
            (Receipt::Captured(captured), Some(recorder)) => {
                recorder.recording.replay(captured.as_ref())
            }
            _ => self.refuse(),
        }
    }
    fn receipt_bytes(&self, receipt: &Receipt) -> usize {
        match (receipt, self.recorder) {
            (Receipt::Captured(captured), Some(recorder)) => {
                recorder.recording.receipt_bytes(captured.as_ref())
            }
            _ => 0,
        }
    }
    fn failed<T>(&self, error: SelectedReadError) -> Result<T, SelectedReadError> {
        self.refuse();
        self.report_failure(error)
    }
    fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
            || self
                .local_cancellation
                .as_ref()
                .is_some_and(crate::CancellationToken::is_cancelled)
    }
    fn report_failure<T>(&self, error: SelectedReadError) -> Result<T, SelectedReadError> {
        if let Some(services) = self.services {
            services.selected_read_failed(&error, self.is_cancelled());
        }
        Err(error)
    }
    fn check(&self) -> Result<(), SelectedReadError> {
        if self.recorder.is_none() {
            self.refuse();
        }
        if self.is_cancelled() {
            return self.failed(StoreError::cancelled("selected read cancelled"));
        }
        Ok(())
    }
    fn memo_epoch<Q: sealed::Query>(&self) -> Result<Option<MemoEpoch>, SelectedReadError> {
        if Q::SELECTION_STABLE {
            Ok(self
                .inventory
                .selection_stable_read_epoch()?
                .map(MemoEpoch::SelectionStable))
        } else {
            Ok(Some(MemoEpoch::Full(self.inventory.selected_read_epoch())))
        }
    }
    fn execute<Q: sealed::Query>(
        &self,
        params: &Q::Params,
        record: impl FnOnce(&Q::Answer, bool) -> Result<(), SelectedReadError>,
    ) -> Result<(Q::Answer, Receipt), SelectedReadError> {
        self.check()?;
        for ordinal in Q::ordinals(params) {
            if ordinal.identity != self.identity {
                return self.failed(StoreError::new(
                    "recorded ordinal belongs to another selected inventory",
                ));
            }
            self.replay(&ordinal.receipt);
        }
        let epoch = if Q::CACHE_IN_MEMO {
            let current = self.memo_epoch::<Q>()?;
            self.cache.sync_epoch(Q::SELECTION_STABLE, current);
            current
        } else {
            None
        };
        if let Some(epoch) = epoch {
            let cached = {
                let mut memos = self.cache.memos.borrow_mut();
                memos
                    .get_mut(&TypeId::of::<Q>())
                    .and_then(|memo| {
                        memo.as_any_mut()
                            .downcast_mut::<EpochReadMemo<Q::Params, Q::Answer>>()
                    })
                    .and_then(|entry| {
                        entry.reset_if_stale(epoch, &mut self.cache.budget.borrow_mut());
                        entry.memo.get(params).cloned()
                    })
            };
            if let Some(value) = cached {
                self.replay(&value.receipt);
                return Ok((value.answer, value.receipt));
            }
        }
        let outer_recording_active = self
            .recorder
            .is_some_and(|recorder| recorder.recording.recording_active());
        let mut answer = None;
        let mut record = Some(record);
        let mut work = || {
            let _coverage =
                brokk_bifrost_core::attribution::enter_scope("selected_read", Q::COVERAGE);
            for ordinal in Q::ordinals(params) {
                self.replay(&ordinal.receipt);
            }
            let value = read_query_with_cancellation::<Q>(
                self.inventory,
                self.local_cancellation.as_ref(),
                params,
            )?;
            if self.is_cancelled() {
                return Err(StoreError::cancelled("selected read cancelled"));
            }
            record.take().expect("query recording runs once")(&value, outer_recording_active)?;
            answer = Some(value);
            Ok(())
        };
        let (result, receipt) = if let Some(recorder) = self.recorder {
            let (result, receipt) = recorder.recording.capture(&mut work);
            (result, Receipt::Captured(receipt))
        } else {
            (work(), Receipt::Refused)
        };
        if let Err(error) = result {
            return self.failed(error);
        }
        let answer = answer.expect("successful selected query decoded its answer");
        if let (Some(epoch), Some(recorder), Receipt::Captured(captured)) =
            (epoch, self.recorder, &receipt)
            && recorder.recording.reusable(captured.as_ref())
            && self.memo_epoch::<Q>()? == Some(epoch)
        {
            let bytes = Q::params_bytes(params)
                .saturating_add(Q::answer_bytes(&answer))
                .saturating_add(recorder.recording.receipt_bytes(captured.as_ref()));
            let mut memos = self.cache.memos.borrow_mut();
            let mut budget = self.cache.budget.borrow_mut();
            let existing = memos.get_mut(&TypeId::of::<Q>()).and_then(|memo| {
                memo.as_any_mut()
                    .downcast_mut::<EpochReadMemo<Q::Params, Q::Answer>>()
            });
            let already_cached = if let Some(entry) = existing {
                entry.reset_if_stale(epoch, &mut budget);
                entry.memo.get(params).is_some()
            } else {
                false
            };
            if !already_cached && budget.admit(bytes) {
                let entry = memos
                    .entry(TypeId::of::<Q>())
                    .or_insert_with(|| Box::new(EpochReadMemo::<Q::Params, Q::Answer>::default()))
                    .as_any_mut()
                    .downcast_mut::<EpochReadMemo<Q::Params, Q::Answer>>()
                    .expect("query TypeId owns its typed memo");
                entry.reset_if_stale(epoch, &mut budget);
                if entry.memo.insert_bounded_weighed(
                    params.clone(),
                    MemoValue {
                        answer: answer.clone(),
                        receipt: receipt.clone(),
                    },
                    bytes,
                ) {
                    entry.admitted_bytes = entry.admitted_bytes.saturating_add(bytes);
                } else {
                    budget.release(bytes);
                }
            }
        }
        Ok((answer, receipt))
    }
    pub fn selection<Q: SelectionQuery>(
        &self,
        params: &Q::Params,
    ) -> Result<Q::Answer, SelectedReadError> {
        Q::run(self, params)
    }
    fn recorded_selection<Q: SelectionQuery>(
        &self,
        params: &Q::Params,
    ) -> Result<Q::Answer, SelectedReadError> {
        self.execute::<Q>(params, |answer, record_derivations| {
            for dependency in Q::dependencies(params, answer).iter() {
                self.record_dependency(dependency, record_derivations)?;
            }
            Ok(())
        })
        .map(|(answer, _)| answer)
    }
    pub fn content<Q: ContentQuery>(
        &self,
        params: &Q::Params,
    ) -> Result<Q::Answer, SelectedReadError>
    where
        Q::Params: HasRecordedContent,
    {
        self.check()?;
        let content = params.recorded_content();
        if content.identity != self.identity {
            return self.failed(StoreError::new(
                "content belongs to another selected inventory",
            ));
        }
        self.replay(&content.receipt);
        self.execute::<Q>(params, |_, _| {
            self.replay(&content.receipt);
            Ok(())
        })
        .map(|(answer, _)| answer)
    }
    pub fn derivation_input<
        Q: DerivationInputQuery,
        R: DerivationRevision,
        A: DerivationAuthority,
    >(
        &self,
        frame: &mut DerivationFrame<'_, R, A>,
        params: &Q::Params,
    ) -> Result<Q::Answer, SelectedReadError> {
        let allowed = frame.authorizes_selected_input(Q::OWNER, |revision, authority| {
            self.recorder.is_some_and(|recorder| {
                recorder
                    .recording
                    .matches_frame(Q::OWNER, revision, authority, self.inventory)
            })
        });
        if !allowed {
            return self.failed(StoreError::new(
                "derivation input does not belong to this compute frame and inventory",
            ));
        }
        let result = self
            .execute::<Q>(params, |_, _| Ok(()))
            .map(|(answer, _)| answer);
        if result.is_err() {
            frame.selected_input_unavailable();
        }
        result
    }
    pub fn rust_unit_closure(
        &self,
        path: &str,
        roots: &[[u8; 32]],
    ) -> Result<Vec<[u8; 32]>, SelectedReadError> {
        let roots = serde_json::to_string(
            &roots
                .iter()
                .map(|key| super::resolution_lexical::hex_digest(*key))
                .collect::<Vec<_>>(),
        )
        .expect("unit keys are JSON strings");
        self.selection::<queries::rust::RustUnitClosure>(&queries::rust::UnitClosure {
            path: path.into(),
            roots: roots.into_boxed_str(),
        })
    }
    fn recorded_mount(
        &self,
        record: Arc<super::resolution_selection::SelectedResolutionMountRecord>,
        dependency: SelectedDependency,
        receipt: Receipt,
    ) -> RecordedMount {
        RecordedMount {
            ordinal: RecordedMountOrdinal {
                identity: self.identity,
                ordinal: record.ordinal(),
                dependency,
                receipt_bytes: self.receipt_bytes(&receipt),
                receipt,
            },
            record,
        }
    }
    /// Whether this validated selection mounts source at the path. Requires
    /// the language's membership recording/replay capability; neither outcome
    /// reads content or falls back to a raw path-absence claim.
    pub fn path_present(&self, language: Language, path: &str) -> Result<bool, SelectedReadError> {
        let recording = match self.membership_recording(language) {
            Ok(recording) => recording,
            Err(error) => return self.failed(error),
        };
        self.recorded_path_present(path, recording)
    }
    fn membership_recording(
        &self,
        language: Language,
    ) -> Result<super::resolution_operation::SelectedSourceMembershipRecording<'a>, SelectedReadError>
    {
        let recording = self
            .services
            .and_then(|services| services.selected_source_membership_recording(language))
            .ok_or_else(|| {
                StoreError::new(
                    "selected source membership requires a language-owned admitted recorder",
                )
            })?;
        self.validate_membership_recording(language, recording)?;
        Ok(recording)
    }
    fn validate_membership_recording(
        &self,
        language: Language,
        recording: super::resolution_operation::SelectedSourceMembershipRecording<'a>,
    ) -> Result<(), SelectedReadError> {
        recording.validate(language, self.recorder)
    }

    fn recorded_path_present(
        &self,
        path: &str,
        recording: super::resolution_operation::SelectedSourceMembershipRecording<'a>,
    ) -> Result<bool, SelectedReadError> {
        self.execute::<queries::common::PathPresence>(
            &queries::common::MountPath {
                language: recording.language(),
                path: path.into(),
            },
            |present, _| recording.record(path, *present),
        )
        .map(|(answer, _)| answer)
    }
    /// Ordinary Rust control flow uses the same selected bool query. Without
    /// membership recording it runs unretained, with no content/absence claim.
    pub(crate) fn ordinary_rust_path_present(&self, path: &str) -> Result<bool, SelectedReadError> {
        if let Some(recording) = self
            .services
            .and_then(|services| services.selected_source_membership_recording(Language::Rust))
        {
            if let Err(error) = self.validate_membership_recording(Language::Rust, recording) {
                return self.failed(error);
            }
            return self.recorded_path_present(path, recording);
        }
        self.unretained_rust_path_present(path)
    }
    fn unretained_rust_path_present(&self, path: &str) -> Result<bool, SelectedReadError> {
        self.refuse_ordinary_presence();
        match read_query::<queries::common::PathPresence>(
            self.inventory,
            &queries::common::MountPath {
                language: Language::Rust,
                path: path.into(),
            },
        ) {
            Ok(answer) => Ok(answer),
            Err(error) => self.report_failure(error),
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn without_services_for_test(
        &self,
        refusal: Option<&'a dyn ReadReuseRefusal>,
    ) -> Self {
        Self {
            services: None,
            recorder: None,
            refusal,
            ..self.clone()
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn memo_query_count_for_test(&self) -> usize {
        self.cache.memos.borrow().len()
    }
    fn refuse_ordinary_presence(&self) {
        if !brokk_bifrost_core::analyzer::carried_context::refuse_read_reuse() {
            self.refuse();
        }
    }

    /// A mount record carries the language's selected-path dependency contract.
    /// Languages with membership replay bind both membership and the consumed
    /// file; other languages retain the legacy File/PathAbsent evidence.
    /// Neither read needs the whole-language scope: a scope key
    /// changes on any edit of that language, which would lose every reuse that
    /// probed one path. A consumer that needs only presence uses `path_present`.
    pub fn mount_record_by_storage_path(
        &self,
        language: Language,
        path: &str,
    ) -> Result<Option<RecordedMount>, SelectedReadError> {
        self.consumed_mount_by_storage_path(language, path)
    }
    pub fn consumed_mount_by_storage_path(
        &self,
        language: Language,
        path: &str,
    ) -> Result<Option<RecordedMount>, SelectedReadError> {
        let params = queries::common::MountPath {
            language,
            path: path.into(),
        };
        let (answer, receipt) = self.execute::<queries::common::ConsumedMountByStoragePath>(
            &params,
            |answer, record_derivations| {
                for dependency in
                    queries::common::ConsumedMountByStoragePath::dependencies(&params, answer)
                        .iter()
                {
                    self.record_dependency(dependency, record_derivations)?;
                }
                Ok(())
            },
        )?;
        Ok(answer.map(|mount| {
            let dependency = queries::common::ConsumedMountByStoragePath::dependencies(
                &params,
                &Some(mount.clone()),
            )
            .first;
            self.recorded_mount(mount.record, dependency, receipt)
        }))
    }
    pub fn mounts_for_language(
        &self,
        language: Language,
    ) -> Result<Vec<RecordedMount>, SelectedReadError> {
        let (answer, receipt) = self.execute::<queries::common::MountRecordsForLanguage>(
            &language,
            |answer, record_derivations| {
                for dependency in
                    queries::common::MountRecordsForLanguage::dependencies(&language, answer).iter()
                {
                    self.record_dependency(dependency, record_derivations)?;
                }
                Ok(())
            },
        )?;
        Ok(answer
            .into_iter()
            .map(|record| {
                self.recorded_mount(
                    record,
                    SelectedDependency::Scope {
                        languages: vec![language].into_boxed_slice(),
                    },
                    receipt.clone(),
                )
            })
            .collect())
    }
    pub fn mount_record_by_ordinal(
        &self,
        ordinal: &RecordedMountOrdinal,
    ) -> Result<RecordedMount, SelectedReadError> {
        self.check()?;
        if ordinal.identity != self.identity {
            return self.failed(StoreError::new(
                "recorded ordinal belongs to another selected inventory",
            ));
        }
        self.replay(&ordinal.receipt);
        let (answer, receipt) =
            self.execute::<queries::common::MountRecordByRecordedOrdinal>(ordinal, |_, _| {
                self.replay(&ordinal.receipt);
                Ok(())
            })?;
        Ok(self.recorded_mount(answer, ordinal.dependency.clone(), receipt))
    }
    pub fn mount_by_path(
        &self,
        language: Language,
        path: &str,
    ) -> Result<Option<RecordedContent>, SelectedReadError> {
        let params = queries::common::MountPath {
            language,
            path: path.into(),
        };
        let (answer, receipt) =
            self.execute::<queries::common::MountByPath>(&params, |answer, record_derivations| {
                for dependency in queries::common::MountByPath::dependencies(&params, answer).iter()
                {
                    self.record_dependency(dependency, record_derivations)?;
                }
                Ok(())
            })?;
        Ok(answer.map(|mount| RecordedContent {
            identity: self.identity,
            mount,
            receipt_bytes: self.receipt_bytes(&receipt),
            receipt,
        }))
    }

    /// The placement inputs used by ordinary Rust prelude and root lookup.
    /// Every ancestor path is recorded so selected overlays can replay it.
    pub(crate) fn rust_implicit_prelude(
        &self,
        content: RecordedContent,
        summary_id: i64,
        module_path: &str,
        rel_path: &str,
    ) -> Result<brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude, SelectedReadError>
    {
        Ok(self
            .rust_implicit_prelude_with_admission(
                content,
                summary_id,
                module_path,
                rel_path,
                false,
                &mut |_| true,
            )?
            .expect("unlimited admission"))
    }

    pub(crate) fn rust_implicit_prelude_with_admission(
        &self,
        content: RecordedContent,
        summary_id: i64,
        module_path: &str,
        rel_path: &str,
        exact_root: bool,
        admitted: &mut dyn FnMut(usize) -> bool,
    ) -> Result<
        Option<brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude>,
        SelectedReadError,
    > {
        use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude;
        // Charge even on memo hits, conservatively bounding all SQL reads.
        if !admitted(1) {
            return Ok(None);
        }
        let inputs = self.selection::<queries::rust::RustImplicitPreludeInputs>(
            &queries::rust::RustImplicitPreludeKey {
                content,
                summary_id,
                module_path: module_path.into(),
                rel_path: rel_path.into(),
            },
        )?;
        if inputs.is_empty() {
            return Ok(Some(RustImplicitPrelude::Unknown));
        }
        // Inline placements reuse the root file: its inner attributes are
        // already covered by exact root evidence, but declaration states and
        // out-of-line file attributes still belong to this ancestry proof.
        let root_paths: std::collections::HashMap<_, _> = inputs
            .iter()
            .filter(|i| i.is_root)
            .filter_map(|i| i.path.as_ref().map(|p| (i.route, p.clone())))
            .collect();
        let mut groups = std::collections::BTreeMap::<(i64, i64), (bool, bool, bool)>::new();
        for input in inputs {
            let group = groups.entry((input.route, input.ordinal)).or_default();
            let Some(path) = input.path else {
                group.2 = true;
                continue;
            };
            if !admitted(1) {
                return Ok(None);
            }
            if self.mount_by_path(Language::Rust, &path)?.is_none() {
                group.2 = true;
                continue;
            }
            match input.activation {
                0 => continue,
                1 => group.0 = true,
                -1 => {
                    group.2 = true;
                    continue;
                }
                other => {
                    return Err(StoreError::corrupt(format!(
                        "invalid Rust module activation {other}"
                    )));
                }
            }
            let root_state = if exact_root && root_paths.get(&input.route) == Some(&path) {
                Some(0)
            } else {
                Some(input.root_state)
            };
            for value in [input.state, root_state] {
                match value {
                    Some(0) => {}
                    Some(1) => group.1 = true,
                    Some(2) | None => group.2 = true,
                    Some(other) => {
                        return Err(StoreError::corrupt(format!(
                            "invalid Rust implicit-prelude state {other}"
                        )));
                    }
                }
            }
        }
        Ok(Some(combine_implicit_prelude_routes(groups)))
    }

    /// Record content for the mount already selected by a native semantic ID.
    pub(crate) fn mount_content_by_ordinal(
        &self,
        ordinal: u32,
    ) -> Result<RecordedContent, SelectedReadError> {
        let (mount, receipt) = self.execute::<queries::common::MountContentByOrdinal>(
            &ordinal,
            |answer, record_derivations| {
                for dependency in
                    queries::common::MountContentByOrdinal::dependencies(&ordinal, answer).iter()
                {
                    self.record_dependency(dependency, record_derivations)?;
                }
                Ok(())
            },
        )?;
        Ok(RecordedContent {
            identity: self.identity,
            mount,
            receipt_bytes: self.receipt_bytes(&receipt),
            receipt,
        })
    }

    pub fn classify_rust_unseeded_reference(
        &self,
        reference: crate::analyzer::resolution::SemanticId,
        derivation_identity: [u8; 32],
    ) -> Result<
        crate::analyzer::resolution::model::RustUnseededReferenceClassification,
        SelectedReadError,
    > {
        use crate::analyzer::resolution::SelectedResolutionMountOrdinal;
        use crate::analyzer::resolution::model::RustUnseededReferenceClassification;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;

        let (Some(mount_ordinal), Some(semantic_key)) =
            (reference.ordinal(), reference.local_key())
        else {
            return Ok(RustUnseededReferenceClassification::Unclassified);
        };
        let Ok(mount) = self
            .inventory
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(mount_ordinal))
        else {
            return Ok(RustUnseededReferenceClassification::Unclassified);
        };
        if mount.semantic_language() != Language::Rust {
            return Ok(RustUnseededReferenceClassification::LocalItem);
        }
        let Some(content) = self.mount_by_path(Language::Rust, mount.persisted_relative_path())?
        else {
            return Ok(RustUnseededReferenceClassification::Unclassified);
        };
        let Some(shape) = self.selection::<queries::rust::RustReferenceSiteShape>(
            &queries::rust::RustReferenceKey {
                content: content.clone(),
                mount_ordinal,
                semantic_key,
            },
        )?
        else {
            return Ok(RustUnseededReferenceClassification::Unclassified);
        };
        let import_kind = super::resolution_prepare::resolution_rows::site_kind_code(
            ResolutionSiteKind::ImportDeclaration,
        );
        let type_ref_kind = super::resolution_prepare::resolution_rows::site_kind_code(
            ResolutionSiteKind::TypeReference,
        );
        let is_import_site = shape.site_kind == Some(import_kind);
        // A non-import site with a nonzero-position root route is a later
        // segment (such as `fs` or `read` in `std::fs::read`), never a path
        // root head; the crate route answers later segments from their prefix.
        if !is_import_site && shape.has_nonzero_root_route {
            return Ok(RustUnseededReferenceClassification::LocalItem);
        }
        let is_route_candidate = is_import_site
            || (shape.site_kind == Some(type_ref_kind)
                && (shape.has_zero_root_route || shape.has_root_segment_match));
        if !is_route_candidate {
            return Ok(RustUnseededReferenceClassification::LocalItem);
        }
        let Some(root_name) = shape
            .root_segment
            .as_deref()
            .or(shape.site_spelling.as_deref())
        else {
            return Ok(RustUnseededReferenceClassification::Unclassified);
        };
        if matches!(root_name, "crate" | "self" | "super" | "Self") {
            return Ok(RustUnseededReferenceClassification::LocalItem);
        }
        // Unconditional file-local imports need no crate-membership derivation.
        if shape.has_matching_import_target
            && let queries::rust::RustImportRoot::Active {
                root,
                unconditional: true,
                ..
            } = self.selection::<queries::rust::RustReferenceImportRoot>(
                &queries::rust::RustReferenceImportRootKey {
                    summary: None,
                    content: content.clone(),
                    mount_ordinal,
                    semantic_key,
                    name: root_name.into(),
                },
            )?
            && matches!(root.as_ref(), "crate" | "self" | "super" | "Self")
        {
            return Ok(RustUnseededReferenceClassification::LocalItem);
        }
        let placements = self.selection::<queries::rust::RustReferencePlacementContext>(
            &queries::rust::RustReferencePlacementKey {
                content: content.clone(),
                mount_ordinal,
                module_declaration: shape.module_declaration,
            },
        )?;
        let merge_classification = |current: Option<RustUnseededReferenceClassification>,
                                    next: RustUnseededReferenceClassification|
         -> RustUnseededReferenceClassification {
            let rank = |class: &RustUnseededReferenceClassification| match class {
                RustUnseededReferenceClassification::LocalItem => 0u8,
                RustUnseededReferenceClassification::OtherTargetDependency => 1,
                RustUnseededReferenceClassification::WorkspaceCrate { .. } => 2,
                RustUnseededReferenceClassification::PackDeclaredExtern { .. } => 3,
                RustUnseededReferenceClassification::MacroDeclaredModule => 4,
                RustUnseededReferenceClassification::ExternDependencyOrSysroot => 5,
                RustUnseededReferenceClassification::ExternUnknown => 6,
                RustUnseededReferenceClassification::Unclassified => 7,
            };
            match current {
                None => next,
                Some(existing) => match (&existing, &next) {
                    (
                        RustUnseededReferenceClassification::PackDeclaredExtern { root: current },
                        RustUnseededReferenceClassification::PackDeclaredExtern { root: next },
                    ) if current == next => existing,
                    // Complete pack coverage needs the same root in every placement.
                    (RustUnseededReferenceClassification::PackDeclaredExtern { .. }, _)
                    | (_, RustUnseededReferenceClassification::PackDeclaredExtern { .. }) => {
                        RustUnseededReferenceClassification::Unclassified
                    }
                    _ if rank(&next) > rank(&existing) => next,
                    _ => existing,
                },
            }
        };
        // A path head names a type-namespace item (a module, crate or type).
        // A site whose root is the name it demands (`use m;`) is that name in
        // its own namespace, so a local macro or value answers it.
        let local_namespace: Box<str> = if shape.root_is_terminal {
            shape.namespace.clone()
        } else {
            "type".into()
        };
        let mut combined: Option<RustUnseededReferenceClassification> = None;
        let mut unresolved_placements = Vec::new();
        for placement in placements
            .iter()
            .map(Some)
            .chain(placements.is_empty().then_some(None))
        {
            let import_root = if shape.has_matching_import_target {
                self.selection::<queries::rust::RustReferenceImportRoot>(
                    &queries::rust::RustReferenceImportRootKey {
                        summary: placement.map(|row| (row.summary_id, row.unit_key)),
                        content: content.clone(),
                        mount_ordinal,
                        semantic_key,
                        name: root_name.into(),
                    },
                )?
            } else {
                queries::rust::RustImportRoot::Absent
            };
            let (import_root, module_relative, block_scope) = match import_root {
                queries::rust::RustImportRoot::Unknown => {
                    combined = Some(merge_classification(
                        combined,
                        RustUnseededReferenceClassification::Unclassified,
                    ));
                    continue;
                }
                queries::rust::RustImportRoot::Active { root, .. }
                    if matches!(root.as_ref(), "crate" | "self" | "super" | "Self") =>
                {
                    combined = Some(merge_classification(
                        combined,
                        RustUnseededReferenceClassification::LocalItem,
                    ));
                    continue;
                }
                queries::rust::RustImportRoot::Active {
                    root,
                    module_relative,
                    block_scope,
                    ..
                } => (Some(root), module_relative, block_scope),
                queries::rust::RustImportRoot::Absent => (None, false, None),
            };

            let Some(placement) = placement else {
                unresolved_placements.push((
                    None,
                    import_root,
                    false,
                    brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::Enabled,
                ));
                continue;
            };
            use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude;
            let path = if placement.container_path.is_empty() {
                "crate"
            } else {
                &placement.container_path
            };
            let state = self.rust_implicit_prelude(
                content.clone(),
                placement.summary_id,
                path,
                mount.persisted_relative_path(),
            )?;
            let absolute = shape.absolute_import
                || (is_import_site && placement.edition.as_deref() == Some("2015"));
            let explicit_root = import_root.is_some() && !module_relative;
            let injected_2015 = placement.edition.as_deref() == Some("2015")
                && path == "crate"
                && placement.prelude.as_deref() == Some(root_name);
            let availability =
                crate::analyzer::store::rust_crates::derivation::extern_prelude_availability(
                    state,
                    absolute || explicit_root || injected_2015,
                );
            // An alias can hide a module declared in this placement. Only a
            // root that resolves in this module's scope is probed: a leading
            // `::` or `extern crate` names the extern prelude, and Rust 2015
            // starts `use` paths at the crate root, so those keep the
            // head-name checks.
            if let Some(effective_root) = import_root.as_deref()
                && effective_root != root_name
                && module_relative
                && self.selection::<queries::rust::RustReferenceDeclaresLocalName>(
                    &queries::rust::RustLocalNameKey {
                        summary_id: placement.summary_id,
                        owner_unit_key: placement.unit_key,
                        container_path: placement.container_path.clone(),
                        name: effective_root.into(),
                        namespace: "type".into(),
                        visible_block: None,
                    },
                )?
            {
                combined = Some(merge_classification(
                    combined,
                    RustUnseededReferenceClassification::LocalItem,
                ));
                continue;
            }
            // The module's own names come first; the names an ancestor glob
            // import brings in (`use super::*;`) are in scope behind them.
            // Any other glob may bind the root too, so it leaves the head
            // undecidable from the inventory alone. Only the reference's own
            // module can show a block-scoped import or glob: a module reached
            // through a glob is read at module level.
            let own_block =
                block_scope.map(|scope| (scope, Box::<str>::from(mount.persisted_relative_path())));
            let mut containers = vec![placement.container_path.clone()];
            let mut next = 0;
            let mut class = None;
            let mut unfollowed_glob = false;
            // An explicit import that binds the head shadows every glob, so
            // the globs do not widen the search: the head is decided by the
            // reference's own module and the effective root.
            let follow_globs = import_root.is_none();
            while class.is_none()
                && let Some(container_path) = containers.get(next).cloned()
            {
                let own_module = next == 0;
                class = self.classify_rust_root_in_module(
                    placement,
                    &container_path,
                    root_name,
                    &local_namespace,
                    if own_module { own_block.clone() } else { None },
                    derivation_identity,
                    availability == RustImplicitPrelude::Enabled,
                )?;
                next += 1;
                if class.is_none() && follow_globs {
                    for (source, followed) in self
                        .selection::<queries::rust::RustReferenceGlobSources>(
                            &queries::rust::RustGlobSourceKey {
                                summary_id: placement.summary_id,
                                owner_unit_key: placement.unit_key,
                                container_path: container_path.clone(),
                                reference: own_module.then(|| queries::rust::RustGlobReference {
                                    content: content.clone(),
                                    mount_ordinal,
                                    semantic_key,
                                    rel_path: mount.persisted_relative_path().into(),
                                }),
                            },
                        )?
                    {
                        if !followed {
                            unfollowed_glob = true;
                        } else if !containers.contains(&source) {
                            containers.push(source);
                        }
                    }
                }
            }
            match class {
                Some(class) => combined = Some(merge_classification(combined, class)),
                None => unresolved_placements.push((
                    Some(placement),
                    import_root,
                    unfollowed_glob,
                    availability,
                )),
            }
        }
        if unresolved_placements.is_empty() {
            return Ok(combined.unwrap_or(RustUnseededReferenceClassification::LocalItem));
        }
        // A root an active semantic-model pack declares answers through the
        // pack, whatever the inventory says. The active set (or its absence) is
        // a recorded read, keyed by its host-bound digest.
        let models = match &self.authority_models {
            Some(captured) => captured.clone(),
            None => match self.services.and_then(|services| services.active_models()) {
                Some(models) => {
                    super::resolution_operation::SelectedClassificationModels::Active(models, None)
                }
                None => super::resolution_operation::SelectedClassificationModels::Absent(None),
            },
        };
        let mut pack_roots = Vec::new();
        match (models, self.services) {
            (
                super::resolution_operation::SelectedClassificationModels::Active(
                    models,
                    has_overlay,
                ),
                services,
            ) => {
                if let Some(services) = services {
                    if let Some(has_overlay) = has_overlay {
                        services.record_model_authority_read(
                            models.active_model_set_hash(),
                            has_overlay,
                        );
                    } else {
                        services.refuse_read_reuse();
                    }
                } else {
                    self.refuse();
                }
                // Each placement answers through its own effective root: the
                // active import root when one binds the head, else the head.
                for (_, import_root, _, availability) in &unresolved_placements {
                    if *availability
                        != brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::Enabled
                    {
                        continue;
                    }
                    let root = import_root.as_deref().unwrap_or(root_name);
                    if models.declares_type_root(root) {
                        pack_roots.push(root.to_owned());
                    }
                }
            }
            (
                super::resolution_operation::SelectedClassificationModels::Absent(digest),
                Some(services),
            ) => {
                services.record_absent_model_authority_read(digest);
            }
            (super::resolution_operation::SelectedClassificationModels::Absent(_), None) => {
                self.refuse();
            }
        }
        // The sysroot crates are named without any crate summary. A summary is a
        // derived product that an operation may not have selected, so classifying
        // them from it would make one source answer differently between a full
        // and an incremental evaluation (#13601). A `no_std` crate's `std` head is
        // unresolved either way, and both outcomes are incomplete.
        for (placement, import_root, unfollowed_glob, availability) in unresolved_placements {
            use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude;
            if availability != RustImplicitPrelude::Enabled {
                combined = Some(merge_classification(
                    combined,
                    match availability {
                        RustImplicitPrelude::Disabled => {
                            RustUnseededReferenceClassification::ExternUnknown
                        }
                        RustImplicitPrelude::Unknown => {
                            RustUnseededReferenceClassification::Unclassified
                        }
                        RustImplicitPrelude::Enabled => unreachable!(),
                    },
                ));
                continue;
            }
            let effective_root = import_root.as_deref().unwrap_or(root_name);
            if pack_roots.iter().any(|declared| declared == effective_root) {
                combined = Some(merge_classification(
                    combined,
                    RustUnseededReferenceClassification::PackDeclaredExtern {
                        root: effective_root.into(),
                    },
                ));
                continue;
            }
            if matches!(
                effective_root,
                "std" | "core" | "alloc" | "proc_macro" | "test"
            ) {
                combined = Some(merge_classification(
                    combined,
                    RustUnseededReferenceClassification::ExternDependencyOrSysroot,
                ));
                continue;
            }
            let Some(placement) = placement else {
                // Detached source without a placement has no workspace inventory.
                combined = Some(merge_classification(
                    combined,
                    RustUnseededReferenceClassification::ExternDependencyOrSysroot,
                ));
                continue;
            };
            let boundary = self.selection::<queries::rust::RustSummaryDependencyBoundary>(
                &queries::rust::RustSummaryDependencyKey {
                    summary_id: placement.summary_id,
                    owner_unit_key: placement.unit_key,
                    name: root_name.into(),
                },
            )?;
            let boundary = match boundary {
                Some(boundary) => Some(boundary),
                None => match import_root.as_deref() {
                    Some(import_root_name) if import_root_name != root_name => {
                        self.selection::<queries::rust::RustSummaryDependencyBoundary>(
                            &queries::rust::RustSummaryDependencyKey {
                                summary_id: placement.summary_id,
                                owner_unit_key: placement.unit_key,
                                name: import_root_name.into(),
                            },
                        )?
                    }
                    _ => None,
                },
            };
            let inventory_complete = placement.inventory_complete == Some(true)
                || placement.local_inventory_complete == Some(true);
            let class = if let Some(boundary) = boundary.as_deref() {
                rust_unseeded_classification_for_boundary(boundary)?
            } else if placement.target_kind.as_deref() == Some("detached") {
                RustUnseededReferenceClassification::ExternDependencyOrSysroot
            } else if inventory_complete
                && !unfollowed_glob
                && self
                    .selection::<queries::rust::RustPackageSiblingDependency>(
                        &queries::rust::RustSummaryDependencyKey {
                            summary_id: placement.summary_id,
                            owner_unit_key: placement.unit_key,
                            name: effective_root.into(),
                        },
                    )?
                    .iter()
                    .any(|(_, declares)| *declares)
            {
                RustUnseededReferenceClassification::OtherTargetDependency
            } else if inventory_complete {
                RustUnseededReferenceClassification::ExternUnknown
            } else {
                RustUnseededReferenceClassification::Unclassified
            };
            combined = Some(merge_classification(combined, class));
        }
        Ok(combined.unwrap_or(RustUnseededReferenceClassification::Unclassified))
    }

    /// What `root_name` names in one module of one placement, from that
    /// module's own crate aliases, item-macro modules and local names; `None`
    /// when the module binds nothing under it.
    #[expect(clippy::too_many_arguments, reason = "the lookup inputs are distinct")]
    fn classify_rust_root_in_module(
        &self,
        placement: &queries::rust::RustReferencePlacementRow,
        container_path: &str,
        root_name: &str,
        local_namespace: &str,
        visible_block: Option<(i64, Box<str>)>,
        derivation_identity: [u8; 32],
        implicit_extern_available: bool,
    ) -> Result<
        Option<crate::analyzer::resolution::model::RustUnseededReferenceClassification>,
        SelectedReadError,
    > {
        use crate::analyzer::resolution::model::RustUnseededReferenceClassification;
        if let Some((crate_name, _)) = self
            .selection::<queries::rust::RustReferenceWorkspaceCrate>(
                &queries::rust::RustWorkspaceCrateKey {
                    summary_id: placement.summary_id,
                    owner_unit_key: placement.unit_key,
                    container_path: container_path.into(),
                    name: root_name.into(),
                    derivation_identity,
                    implicit_extern_available,
                },
            )?
        {
            return Ok(Some(RustUnseededReferenceClassification::WorkspaceCrate {
                crate_name: crate_name.into_string(),
            }));
        }
        if self.selection::<queries::rust::RustReferenceIsMacroModule>(
            &queries::rust::RustModuleNameKey {
                summary_id: placement.summary_id,
                owner_unit_key: placement.unit_key,
                container_path: container_path.into(),
                name: root_name.into(),
            },
        )? {
            return Ok(Some(
                RustUnseededReferenceClassification::MacroDeclaredModule,
            ));
        }
        if self.selection::<queries::rust::RustReferenceDeclaresLocalName>(
            &queries::rust::RustLocalNameKey {
                summary_id: placement.summary_id,
                owner_unit_key: placement.unit_key,
                container_path: container_path.into(),
                name: root_name.into(),
                namespace: local_namespace.into(),
                visible_block,
            },
        )? {
            return Ok(Some(RustUnseededReferenceClassification::LocalItem));
        }
        Ok(None)
    }
}

/// Fold ancestors within each route, then require agreement between routes.
pub(super) fn combine_implicit_prelude_routes(
    groups: std::collections::BTreeMap<(i64, i64), (bool, bool, bool)>,
) -> brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude {
    use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::{
        Disabled, Enabled, Unknown,
    };
    let mut routes = std::collections::BTreeMap::new();
    for ((route, _), (active, disabled, unknown)) in groups {
        let state = if disabled {
            Disabled
        } else if !active || unknown {
            Unknown
        } else {
            Enabled
        };
        routes
            .entry(route)
            .and_modify(|current| {
                *current = match (*current, state) {
                    (Disabled, _) | (_, Disabled) => Disabled,
                    (Unknown, _) | (_, Unknown) => Unknown,
                    _ => Enabled,
                };
            })
            .or_insert(state);
    }
    let mut states = routes.into_values();
    match states.next() {
        Some(state @ (Enabled | Disabled)) if states.all(|other| other == state) => state,
        _ => Unknown,
    }
}

#[cfg(test)]
mod prelude_differential_tests;

#[cfg(test)]
mod tests {
    use super::super::Result;
    use super::*;
    use rusqlite::hooks::{AuthAction, Authorization};
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    #[derive(Default)]
    struct CountingSelectionServices {
        captures: std::sync::atomic::AtomicUsize,
        replays: std::sync::atomic::AtomicUsize,
        derivation_demands: std::sync::atomic::AtomicUsize,
        failures: std::sync::atomic::AtomicUsize,
        derivations: Mutex<Vec<(DerivationKindId, DerivationQuestion)>>,
    }

    impl brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal
        for CountingSelectionServices
    {
        fn refuse_read_reuse(&self) {}
    }

    impl super::super::selected_read::SelectedReadRecording for CountingSelectionServices {
        fn capture(
            &self,
            work: &mut dyn FnMut() -> Result<()>,
        ) -> (Result<()>, Arc<dyn std::any::Any + Send + Sync>) {
            self.captures
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (work(), Arc::new(()))
        }
        fn replay(&self, _receipt: &(dyn std::any::Any + Send + Sync)) {
            self.replays
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn reusable(&self, _receipt: &(dyn std::any::Any + Send + Sync)) -> bool {
            true
        }
        fn receipt_bytes(&self, _receipt: &(dyn std::any::Any + Send + Sync)) -> usize {
            64
        }
        fn failed(&self, _error: &StoreError, _cancelled: bool) {
            self.failures
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn matches_frame(
            &self,
            _owner: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
            _revision: &dyn std::any::Any,
            _authority: &dyn std::any::Any,
            _inventory: &dyn brokk_bifrost_resolution::inventory::SelectedMountInventory,
        ) -> bool {
            true
        }
    }

    impl super::super::resolution_operation::SelectedAnalyzerServices for CountingSelectionServices {
        fn selected_read_failed(&self, _error: &StoreError, _cancelled: bool) {
            self.failures
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn selected_read_recorder(
            &self,
        ) -> Option<super::super::selected_read::SelectedReadRecorder<'_>> {
            Some(super::super::selected_read::SelectedReadRecorder::new(self))
        }
        fn record_selected_dependency(
            &self,
            _dependency: &super::super::selected_read::SelectedDependency,
        ) -> Result<()> {
            Ok(())
        }
        fn record_selected_derivation(
            &self,
            _inventory: &dyn brokk_bifrost_resolution::inventory::SelectedMountInventory,
            kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
            question: &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
        ) {
            self.derivations
                .lock()
                .unwrap()
                .push((kind, question.clone()));
            self.derivation_demands
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn declarations_named(
            &self,
            _file: &crate::analyzer::ProjectFile,
            _name: &str,
        ) -> Vec<crate::analyzer::CodeUnit> {
            Vec::new()
        }
        fn verified_declaration(
            &self,
            _expected: &crate::analyzer::CodeUnit,
        ) -> Option<crate::analyzer::CodeUnit> {
            None
        }
        fn external_inventory_providers(
            &self,
            _models: &super::super::active_models::ResolvedActiveSemanticModels,
        ) -> std::result::Result<
            Vec<String>,
            brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
        > {
            Ok(Vec::new())
        }
        fn active_models(
            &self,
        ) -> Option<Arc<super::super::active_models::ResolvedActiveSemanticModels>> {
            None
        }
        fn model_authority(
            &self,
        ) -> Option<Arc<dyn super::super::resolution_operation::SelectedModelAuthority + Send + Sync>>
        {
            None
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test inspects the selected fixture"
    )]
    fn boundary_import_reads_replay_across_scope_flips() {
        use super::super::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
            tests::qualifier_completion_gap_fixture,
        };
        use super::queries::rust::{BoundaryImportKey, BoundaryImportNames, BoundaryImportUnits};
        use std::sync::atomic::Ordering::SeqCst;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let cancellation = crate::CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(inventory) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("selected inventory")
        };
        inventory.begin_stage_read().unwrap();
        let ordinal: u32 = inventory
            .connection()
            .query_row(
                "SELECT mount_ordinal FROM temp.selected_resolution_mounts LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let services = CountingSelectionServices::default();
        let read = SelectedRead::with_inventory(
            &inventory,
            Some(&services),
            Some(&services),
            Rc::default(),
        );
        let content = read.mount_content_by_ordinal(ordinal).unwrap();
        let units = read.selection::<BoundaryImportUnits>(&content).unwrap();
        let key = BoundaryImportKey {
            content,
            mount_ordinal: ordinal,
            semantic_key: 999,
            units,
        };
        assert!(
            read.selection::<BoundaryImportNames>(&key)
                .unwrap()
                .is_empty()
        );
        let captured = services.captures.load(SeqCst);
        let replayed = services.replays.load(SeqCst);
        inventory.narrow_scope_mounts(&[[1; 32]]).unwrap();
        read.mount_content_by_ordinal(ordinal).unwrap();
        assert_eq!(
            read.selection::<BoundaryImportUnits>(&key.content).unwrap(),
            key.units
        );
        assert!(
            read.selection::<BoundaryImportNames>(&key)
                .unwrap()
                .is_empty()
        );
        inventory.reset_scope_mounts().unwrap();
        read.mount_content_by_ordinal(ordinal).unwrap();
        assert_eq!(
            read.selection::<BoundaryImportUnits>(&key.content).unwrap(),
            key.units
        );
        assert!(
            read.selection::<BoundaryImportNames>(&key)
                .unwrap()
                .is_empty()
        );
        assert_eq!(services.captures.load(SeqCst), captured);
        assert!(services.replays.load(SeqCst) >= replayed + 2);
        inventory.end_stage_read().unwrap();
    }

    fn rust_boundary_fixture(
        seal: bool,
    ) -> (
        super::super::AnalyzerStore,
        super::super::WorkspaceId,
        super::super::WorkspaceSnapshots,
    ) {
        use super::super::{AnalyzerStore, WorkspaceId, WorkspaceSnapshots};
        use crate::CancellationToken;
        use git2::Oid;
        use rusqlite::params;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let language = Language::Rust;
        let python_source = false;
        let rust_identity = Some(
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(language),
        );
        assert!(rust_identity.is_none() || language == Language::Rust);
        let source_identity = rust_identity;
        let metadata_identity = source_identity.or(rust_identity);
        use super::super::resolution::{
            PreparedResolutionBundle, PreparedResolutionBundleRows, PreparedResolutionRow,
            PreparedResolutionValue, insert_prepared_bundle_tx,
        };
        let storage_language = language.config_label();
        let fixture_path = "src/lib.rs";
        let generation = store
            .ensure_language_epoch_value(storage_language, "6597-test")
            .unwrap();
        store
            .ensure_resolution_producer_epoch(storage_language, language)
            .unwrap();
        let oid = Oid::from_str("0000000000000000000000000000000000000001").unwrap();
        store
            .register_blobs(
                &[
                    brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, storage_language),
                    brokk_bifrost_core::gitblob::BlobKey::unvaried(
                        Oid::from_str("0000000000000000000000000000000000000002").unwrap(),
                        storage_language,
                    ),
                ],
                generation,
            )
            .unwrap();
        let mut rows = PreparedResolutionBundleRows::default();
        rows.semantic_catalog.push(PreparedResolutionRow::new(vec![
            0_i64.into(),
            [1_u8; 32].into(),
            PreparedResolutionValue::Null,
            PreparedResolutionValue::Null,
            PreparedResolutionValue::Null,
            PreparedResolutionValue::Null,
            PreparedResolutionValue::Null,
        ]));
        let mut gap_rows =
            super::super::resolution_prepare::resolution_rows::PreparedGapRows::default();
        gap_rows.reasons.push(
            super::super::resolution_prepare::resolution_rows::PreparedGapReasonRow {
                reason: 2,
                site: 0,
                origin: 0,
            },
        );
        let bundle = PreparedResolutionBundle::new(
            language,
            rows,
            Default::default(),
            Vec::new(),
            Default::default(),
            Vec::new(),
            gap_rows,
            Vec::new(),
            &CancellationToken::new(),
        )
        .unwrap();
        let workspace_id = WorkspaceId("a".repeat(64));
        let writer_workspace = workspace_id.0.clone();
        let derivation = super::super::rust_unit_summaries::rust_unit_summary_derivation_identity();
        let list = super::super::surface_relations::surface_list_digest("rust");
        store.conn.execute(move |conn| {
            let tx = conn.transaction().unwrap();
            let _fixture = super::super::sealed_families::Fixture::new(&tx);
            let blob_id = tx.query_row("SELECT id FROM blobs WHERE blob_oid=?1 AND lang=?2 AND parse_variant=x''", params![oid.to_string(), storage_language], |row| row.get::<_, i64>(0)).unwrap();
            tx.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version,python_source_version) VALUES(?1,?2,0,'',0,0,0,0,0,0,0,0,1,?3,?4)", params![blob_id,storage_language,metadata_identity.map(|identity| identity.facts_version),python_source.then_some(1)]).unwrap();
            if let Some(identity) = source_identity {
                let _owner = super::super::sealed_families::Scope::new(
                    &tx, super::super::sealed_families::Owner::SourceFacts,
                );
                tx.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,?2,?3,0,0,0,0,0,0,0,1,0,'building')", params![blob_id,identity.facts_version,identity.witness.as_ref().map(|w| w.as_slice())]).unwrap();
                tx.execute("INSERT INTO source_structural_facts(blob_id,nodes,roles,occurrence_roles,role_coverage) VALUES(?1,jsonb('[]'),jsonb('[]'),jsonb('[]'),jsonb('[]'))", [blob_id]).unwrap();
                tx.execute("INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(?1,1,0,0,0,0,2,4,0,1,1,1,1,0,0,1)", [blob_id]).unwrap();
                tx.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob_id]).unwrap();
            }
            assert!(insert_prepared_bundle_tx(&tx, blob_id, storage_language, &bundle, &mut Default::default(), &CancellationToken::new()).unwrap());
            tx.execute("UPDATE resolution_semantic_catalog SET import_source_site=0,import_start_byte=0,import_end_byte=0,import_route_kind='named' WHERE blob_id=?1 AND local_key=0", [blob_id]).unwrap();
            tx.execute("INSERT INTO resolution_identities(identity_digest,semantic_language,namespace,spelling) VALUES(zeroblob(32),0,0,'Thing')", []).unwrap();
            let identity = tx.last_insert_rowid();
            tx.execute("INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope) VALUES(?1,0,zeroblob(32),0)", [blob_id]).unwrap();
            tx.execute("INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,root_terminal,body,end_fixed_key,end_open_tail) VALUES(?1,0,0,0,-1,0,?2,jsonb('[null,null,null,null,[[0],[0]],1]'),'[[0],[0]]',1)", params![blob_id,identity]).unwrap();
            tx.execute("INSERT INTO source_imports(blob_id,import_id,statement,is_wildcard,is_global,path_kind,declaration_occurrence_id,declaration_start_byte,declaration_end_byte,identifier) VALUES(?1,0,'',0,0,'namespace',0,0,0,'Thing')", [blob_id]).unwrap();
            tx.execute("INSERT INTO source_rust_import_contexts(blob_id,declaration_occurrence_id,declaration_start_byte,declaration_end_byte,owner_module,visibility,cfg_condition,native_scope) VALUES(?1,0,0,0,'','private','always',0)", [blob_id]).unwrap();
            tx.execute("INSERT INTO rust_import_targets(blob_id,lang,ordinal,source_import_id,source_context_occurrence_id,module_path,bound_name,is_glob,cfg_condition,is_extern_crate,is_macro_use,leading_absolute) VALUES(?1,'rust',0,0,0,'external','Thing',NULL,NULL,NULL,NULL,NULL)", [blob_id]).unwrap();
            tx.execute("INSERT INTO source_import_segments VALUES(?1,0,0,'external'),(?1,0,1,'Thing')", [blob_id]).unwrap();
            tx.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) SELECT 1,'rust','rust_crate',zeroblob(32),zeroblob(32),producer_epoch,?1,1,zeroblob(32),'complete' FROM resolution_producer_epochs WHERE lang='rust'", [derivation.as_slice()]).unwrap();
            tx.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,?1,'src/lib.rs','declared')", [blob_id]).unwrap();
            tx.execute_batch("INSERT INTO resolution_unit_summary_containers VALUES(1,'',NULL); INSERT INTO resolution_unit_summary_placements VALUES(1,'',0,NULL); INSERT INTO rust_resolution_unit_summary_placement_attributes_surface(summary_id,container_path,member_ordinal,placement,source_kind) VALUES(1,'',0,'root','declared'); INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable) VALUES(1,'lib','fixture','2021','std',jsonb('[]'),1,0); INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'external_dependency','crate::Thing',jsonb('{\"evidence\":[{\"import_ordinal\":0}]}'));").unwrap();
            tx.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',?2,zeroblob(32),1,1)", params![writer_workspace,generation.0]).unwrap();
            tx.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',?2,zeroblob(32),1,1)", params![writer_workspace,generation.0]).unwrap();
            if seal { tx.execute("INSERT INTO rust_summary_coordinate_families(summary_id,family,list_digest) VALUES(1,'placement_impl',?1)", [list.as_slice()]).unwrap(); }
            let overlay_id: i64 = tx.query_row("SELECT id FROM blobs WHERE blob_oid='0000000000000000000000000000000000000002' AND lang='rust'", [], |row| row.get(0)).unwrap();
            for table in ["blob_meta", "source_fact_manifests", "source_structural_facts", "source_rust_manifests", "source_imports", "source_import_segments", "source_rust_import_contexts", "rust_import_targets", "resolution_fragment_interiors", "resolution_semantic_catalog", "resolution_node_catalog", "resolution_paths"] {
                let names = tx.prepare(&format!("PRAGMA table_info({table})")).unwrap().query_map([], |row| row.get::<_, String>(1)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
                let columns = names.join(",");
                let values = names.iter().map(|name| if name == "blob_id" { "?1" } else if name == "publication_state" { "'building'" } else { name.as_str() }).collect::<Vec<_>>().join(",");
                tx.execute(&format!("INSERT INTO {table}({columns}) SELECT {values} FROM {table} WHERE blob_id=?2"), params![overlay_id, blob_id]).unwrap();
            }
            tx.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [overlay_id]).unwrap();
            tx.execute("UPDATE resolution_fragment_interiors SET publication_state='complete' WHERE blob_id=?1", [overlay_id]).unwrap();
            tx.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,1)", params![writer_workspace, storage_language, generation.0]).unwrap();
            tx.execute("INSERT INTO workspace_heads(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,1)", params![writer_workspace, storage_language, generation.0]).unwrap();
            tx.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,?2,?3,?4,?5,?6,1)", params![writer_workspace, storage_language, generation.0, fixture_path, oid.to_string(), "b".repeat(64)]).unwrap();
            drop(_fixture);
            tx.commit().unwrap();
        });
        let snapshots = WorkspaceSnapshots::from_iter([(
            storage_language.to_owned(),
            super::super::WorkspaceSnapshotId {
                workspace_id: workspace_id.clone(),
                lang: storage_language.to_owned(),
                generation,
                revision: 1,
            },
        )]);
        (store, workspace_id, snapshots)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21206: boundary import lookup must record rust_selected_file_unit_set"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "test compares exact store derivation reads"
    )]
    fn boundary_import_records_selected_unit_set() {
        use super::super::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
        };
        use super::queries::rust::{BoundaryImportKey, BoundaryImportNames, BoundaryImportUnits};
        let (store, workspace, snapshots) = rust_boundary_fixture(false);
        let cancellation = crate::CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let inventory = match store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        {
            SelectedResolutionMountInventoryOutcome::Ready(inventory) => inventory,
            SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                panic!("unavailable: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Stale(reason) => panic!("stale: {reason:?}"),
            SelectedResolutionMountInventoryOutcome::Cancelled => panic!("cancelled"),
        };
        inventory.begin_stage_read().unwrap();
        let snapshot = &snapshots["rust"];
        let before_file_units = super::super::rust_unit_summaries::rust_file_units(
            inventory.connection(),
            snapshot,
            "src/lib.rs",
        )
        .unwrap();
        let before_selected_units =
            super::super::rust_unit_summaries::rust_selected_file_unit_keys(
                inventory.connection(),
                snapshot,
                "src/lib.rs",
            )
            .unwrap();
        assert_eq!(before_file_units, vec![[0; 32]]);
        assert!(before_selected_units.is_empty());
        let ordinal = inventory
            .connection()
            .query_row(
                "SELECT mount_ordinal FROM temp.selected_resolution_mounts LIMIT 1",
                [],
                |row| row.get::<_, u32>(0),
            )
            .unwrap();
        let services = CountingSelectionServices::default();
        let read = SelectedRead::with_inventory(
            &inventory,
            Some(&services),
            Some(&services),
            Rc::default(),
        );
        let content = read.mount_content_by_ordinal(ordinal).unwrap();
        let units = read.selection::<BoundaryImportUnits>(&content).unwrap();
        assert!(units.is_empty());
        let key = BoundaryImportKey {
            content,
            mount_ordinal: ordinal,
            semantic_key: 0,
            units,
        };
        assert!(
            read.selection::<BoundaryImportNames>(&key)
                .unwrap()
                .is_empty()
        );
        let before_recorded = services.derivations.lock().unwrap().clone();
        drop(read);
        inventory.end_stage_read().unwrap();
        drop(inventory);
        let (store, workspace, snapshots) = rust_boundary_fixture(true);
        let snapshot = &snapshots["rust"];
        let SelectedResolutionMountInventoryOutcome::Ready(inventory) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("sealed Rust inventory")
        };
        inventory.begin_stage_read().unwrap();
        let after_file_units = super::super::rust_unit_summaries::rust_file_units(
            inventory.connection(),
            snapshot,
            "src/lib.rs",
        )
        .unwrap();
        let after_selected_units = super::super::rust_unit_summaries::rust_selected_file_unit_keys(
            inventory.connection(),
            snapshot,
            "src/lib.rs",
        )
        .unwrap();
        assert_eq!(before_file_units, after_file_units);
        assert_ne!(before_selected_units, after_selected_units);
        assert!(
            before_recorded
                .iter()
                .filter(
                    |(kind, question)| kind.0 == "derivation:rust_selected_file_unit_set:v1"
                        && question.rel_path.as_deref() == Some("src/lib.rs")
                )
                .count()
                >= 2,
            "both boundary queries must record selected unit membership: {before_recorded:?}"
        );
        let read = SelectedRead::with_inventory(
            &inventory,
            Some(&services),
            Some(&services),
            Rc::default(),
        );
        let content = read.mount_content_by_ordinal(ordinal).unwrap();
        let units = read.selection::<BoundaryImportUnits>(&content).unwrap();
        let key = BoundaryImportKey {
            content,
            mount_ordinal: ordinal,
            semantic_key: 0,
            units,
        };
        assert!(
            !read
                .selection::<BoundaryImportNames>(&key)
                .unwrap()
                .is_empty()
        );
        let recorded = services.derivations.lock().unwrap();
        assert!(
            recorded.iter().any(|(kind, question)| kind.0
                == "derivation:rust_selected_file_unit_set:v1"
                && question.rel_path.as_deref() == Some("src/lib.rs")),
            "selected file unit set is required, recorded: {recorded:?}"
        );
        drop(recorded);
        inventory.end_stage_read().unwrap();
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test inspects the real selected overlay"
    )]
    fn overlay_mount_does_not_attach_the_persisted_workspace_member() {
        use super::super::resolution_publication::{
            ResolutionContentInput, ResolutionContentPublicationOutcome,
        };
        use super::super::resolution_selection::{
            SelectedResolutionContentMountRequest, SelectedResolutionLanguage,
            SelectedResolutionMountInventoryOutcome, SelectedResolutionOverlayMask,
        };
        use brokk_bifrost_core::gitblob::BlobKey;
        use brokk_bifrost_store_api::workspace_inputs::WorkspaceFileRow;
        use git2::Oid;
        let (store, workspace, snapshots) = rust_boundary_fixture(true);
        let cancellation = crate::CancellationToken::new();
        let overlay_oid = Oid::from_str("0000000000000000000000000000000000000002").unwrap();
        let key = BlobKey::unvaried(overlay_oid, "rust");
        let input = ResolutionContentInput::Parsed {
            key: key.clone(),
            semantic_language: Language::Rust,
        };
        let ResolutionContentPublicationOutcome::Ready(receipt) = store
            .admit_cached_selected_content(
                &snapshots["rust"],
                "src/lib.rs",
                &key,
                &input,
                &cancellation,
            )
            .unwrap()
        else {
            panic!("overlay content must be admitted")
        };
        let content = SelectedResolutionContentMountRequest::new(
            receipt.witness().clone(),
            WorkspaceFileRow {
                rel_path: "src/lib.rs".into(),
                blob_oid: overlay_oid,
                decision: None,
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let mask = SelectedResolutionOverlayMask::replacement("rust", "src/lib.rs");
        let SelectedResolutionMountInventoryOutcome::Ready(inventory) = store
            .open_selected_resolution_mount_inventory_with_content_mounts(
                &workspace,
                &snapshots,
                &languages,
                &[mask],
                &[content],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("overlay inventory")
        };
        inventory.begin_stage_read().unwrap();
        let (mounted, attached): (i64, i64) = inventory.connection().query_row(
            "SELECT mount.blob_id, attachment.blob_id FROM temp.selected_resolution_mounts mount JOIN temp.selected_unit_member_blobs attachment ON attachment.summary_id=1 AND attachment.member_ordinal=0 WHERE mount.persisted_relative_path='src/lib.rs'", [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_ne!(mounted, attached);
        let count: i64 = inventory.connection().query_row(
            "SELECT count(*) FROM temp.selected_resolution_mounts mount JOIN temp.selected_unit_member_blobs attachment ON attachment.summary_id=1 AND attachment.member_ordinal=0 AND attachment.blob_id=mount.blob_id WHERE mount.persisted_relative_path='src/lib.rs'", [], |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 0);
        let binding = inventory.reader_binding().unwrap();
        assert!(!binding.proves_published_rust_summary());
        let ordinal: u32 = inventory.connection().query_row("SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path='src/lib.rs'", [], |row| row.get(0)).unwrap();
        let services = CountingSelectionServices::default();
        let read = SelectedRead::with_inventory(
            &inventory,
            Some(&services),
            Some(&services),
            Rc::default(),
        );
        let content = read.mount_content_by_ordinal(ordinal).unwrap();
        let units = read
            .selection::<super::queries::rust::BoundaryImportUnits>(&content)
            .unwrap();
        let key = super::queries::rust::BoundaryImportKey {
            content,
            mount_ordinal: ordinal,
            semantic_key: 0,
            units,
        };
        assert!(
            read.selection::<super::queries::rust::BoundaryImportNames>(&key)
                .unwrap()
                .is_empty()
        );
        inventory.end_stage_read().unwrap();
    }

    #[test]
    fn implicit_prelude_plan_seeks_parent_in_all_statistics_states() {
        use super::super::planner_statistics::pinned_plans::{
            explain_pin, pinned, prepare_pin_context,
        };
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        prepare_pin_context(&conn);
        let query = pinned("rust_implicit_prelude_inputs");
        for state in ["none", "representative", "history"] {
            match state {
                "none" => PlannerStatisticsState::BOTH[0].install(&conn),
                "representative" => PlannerStatisticsState::BOTH[1].install(&conn),
                "history" => {
                    PlannerStatisticsState::BOTH[1].install(&conn);
                    conn.execute_batch(include_str!("tests/prelude_history_stats.sql"))
                        .unwrap();
                }
                _ => unreachable!(),
            }
            let plan = explain_pin(&conn, &query);
            assert!(
                plan.iter().all(
                    |p| !p.contains("MATERIALIZE selected_rust_container_placements")
                        && !p.contains("AUTOMATIC")
                ),
                "{state}: {plan:#?}"
            );
            let recursive = plan
                .iter()
                .position(|p| p == "RECURSIVE STEP")
                .unwrap_or_else(|| panic!("{state}: {plan:#?}"));
            let parent_probe = plan[recursive + 1..]
                .iter()
                .take_while(|p| !p.starts_with("MATERIALIZE placements"))
                .find(|p| p.starts_with("SEARCH parent "));
            assert!(
                parent_probe.is_some_and(|p| p.contains(
                    "SEARCH parent USING PRIMARY KEY (summary_id=? AND placement_ordinal=?)"
                )),
                "{state}: {plan:#?}"
            );
        }
    }

    #[test]
    fn implicit_prelude_requires_route_agreement() {
        use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::{
            Disabled, Enabled, Unknown,
        };
        let enabled = (true, false, false);
        let disabled = (true, true, false);
        let unknown = (true, false, true);
        let fold = |rows| combine_implicit_prelude_routes(std::collections::BTreeMap::from(rows));
        assert_eq!(fold([((1, 1), disabled), ((2, 2), enabled)]), Unknown);
        assert_eq!(fold([((1, 1), disabled), ((2, 2), unknown)]), Unknown);
        assert_eq!(fold([((1, 1), disabled), ((1, 2), unknown)]), Disabled);
        assert_eq!(fold([((1, 1), disabled), ((2, 2), disabled)]), Disabled);
        assert_eq!(fold([((1, 1), enabled), ((2, 2), enabled)]), Enabled);
    }

    #[test]
    fn selected_dependency_evidence_rejects_go_overlay_before_reading() {
        use super::super::dependency_file_evidence::NonQueryEvidenceReadRecorder;
        use super::super::language_support::neutral_fixture::neutral_rules_fixture;
        use super::super::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
            tests::qualifier_completion_gap_fixture,
        };

        let _support = neutral_rules_fixture(&[Language::Rust, Language::Go]);
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let snapshot = snapshots["go"].clone();
        store.conn.execute(move |conn| -> super::super::Result<()> {
            let tx = conn.transaction()?;
            tx.execute("INSERT INTO dependency_evidence_sets(workspace_id,lang,generation,input_digest,ownership_kind) VALUES(?1,?2,?3,?4,'selection_owned')", rusqlite::params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.get(), "a".repeat(64)])?;
            let set = tx.last_insert_rowid();
            tx.execute("INSERT INTO dependency_evidence_selections(workspace_id,lang,generation,revision,set_id) VALUES(?1,?2,?3,?4,?5)", rusqlite::params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.get(), snapshot.revision, set])?;
            tx.commit()?;
            Ok(())
        }).unwrap();
        assert!(
            store
                .selected_dependency_evidence_digest(
                    &snapshots,
                    Language::Go,
                    &NonQueryEvidenceReadRecorder
                )
                .unwrap()
                .is_some(),
            "Go evidence must be present for this test"
        );
        let cancellation = crate::CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(inventory) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("Go inventory unavailable")
        };
        inventory.with_owned_temp_write(|conn| {
            conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('go','go.mod','removal')", [])?;
            Ok(())
        }).unwrap();
        assert!(
            inventory.proves_configuration_only_selection().unwrap(),
            "Rust-only proof does not cover the Go overlay"
        );
        assert_eq!(
            selected_dependency_evidence_digest(&inventory, Language::Go).unwrap(),
            None
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_queries_read_only_relations_their_class_allows() {
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let connection = store.read_conn().unwrap();
        super::super::ensure_revisioned_workspace_views(&connection).unwrap();
        connection
            .execute_batch(
                super::super::resolution_selection::selected_resolution_temp_schema_sql(),
            )
            .unwrap();
        connection
            .execute_batch(super::super::csharp_compilation::extent::OVERLAY_SCHEMA)
            .unwrap();
        connection
            .execute_batch(
                super::super::resolution_operation::rust_reverse_rows::GAP_CANDIDATE_SITES_SCHEMA_SQL,
            )
            .unwrap();
        connection.execute_batch("CREATE TEMP VIEW selected_read_authorizer_view AS SELECT blob_id FROM temp.selected_resolution_mounts").unwrap();
        // Verify that SQLite's authorizer expands two-level views down to the
        // real underlying scope and reverse-gap scratch tables, while keeping
        // the real temp.selected_rust_reverse_gap_sites table present in the
        // catalog for every registered query check below.
        connection.execute_batch("CREATE TEMP VIEW selected_read_scope_canary_l1 AS SELECT mount_ordinal FROM temp.selected_resolution_scope_mounts").unwrap();
        connection.execute_batch("CREATE TEMP VIEW selected_read_scope_canary_l2 AS SELECT mount_ordinal FROM temp.selected_read_scope_canary_l1").unwrap();
        connection.execute_batch("CREATE TEMP VIEW selected_read_gap_canary_l1 AS SELECT host FROM temp.selected_rust_reverse_gap_sites").unwrap();
        connection.execute_batch("CREATE TEMP VIEW selected_read_gap_canary_l2 AS SELECT host FROM temp.selected_read_gap_canary_l1").unwrap();
        for (canary_sql, expected_underlying) in [
            (
                "SELECT * FROM temp.selected_read_scope_canary_l2",
                "selected_resolution_scope_mounts",
            ),
            (
                "SELECT * FROM temp.selected_read_gap_canary_l2",
                "selected_rust_reverse_gap_sites",
            ),
        ] {
            let canary_reads = Arc::new(Mutex::new(BTreeSet::new()));
            let capture = canary_reads.clone();
            connection
                .authorizer(Some(move |context: rusqlite::hooks::AuthContext<'_>| {
                    if let AuthAction::Read { table_name, .. } = context.action {
                        capture.lock().unwrap().insert((
                            context.database_name.unwrap_or("main").to_owned(),
                            table_name.to_owned(),
                        ));
                    }
                    Authorization::Allow
                }))
                .unwrap();
            let stmt = connection.prepare(canary_sql).unwrap();
            drop(stmt);
            connection
                .authorizer(None::<fn(rusqlite::hooks::AuthContext<'_>) -> Authorization>)
                .unwrap();
            assert!(
                canary_reads
                    .lock()
                    .unwrap()
                    .contains(&("temp".to_owned(), expected_underlying.to_owned())),
                "authorizer must expand multi-level views to report {expected_underlying}"
            );
        }
        connection
            .execute_batch(
                "DROP VIEW temp.selected_read_scope_canary_l2; \
                 DROP VIEW temp.selected_read_scope_canary_l1; \
                 DROP VIEW temp.selected_read_gap_canary_l2; \
                 DROP VIEW temp.selected_read_gap_canary_l1;",
            )
            .unwrap();
        let mut catalog = BTreeSet::new();
        for database in ["main", "temp"] {
            let names = connection
                .prepare(&format!(
                    "SELECT name FROM {database}.sqlite_schema WHERE type IN ('view','table')"
                ))
                .unwrap()
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            for name in names {
                catalog.insert((database.to_owned(), name.clone()));
                assert!(
                    relations::class(database, &name).is_some(),
                    "unclassified schema relation {database}.{name}"
                );
            }
        }
        for view in [
            "selected_rust_container_placements",
            "selected_unit_member_blobs",
            "surface_dense",
        ] {
            let kind: String = connection
                .query_row(
                    "SELECT type FROM temp.sqlite_schema WHERE name=?1",
                    [view],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(kind, "view", "{view} must use the production view");
        }
        let mut boundary_seen = BTreeSet::new();
        let mut ordinal_seen = false;
        let mut prelude_seen = false;
        let mut observed = BTreeSet::new();
        for query in registry::queries() {
            connection.flush_prepared_statement_cache();
            let reads = Arc::new(Mutex::new(BTreeSet::new()));
            let capture = reads.clone();
            connection
                .authorizer(Some(move |context: rusqlite::hooks::AuthContext<'_>| {
                    if let AuthAction::Read { table_name, .. } = context.action {
                        capture.lock().unwrap().insert((
                            context.database_name.unwrap_or("main").to_owned(),
                            table_name.to_owned(),
                        ));
                    }
                    Authorization::Allow
                }))
                .unwrap();
            let statement = connection
                .prepare(query.sql)
                .unwrap_or_else(|error| panic!("{} must prepare: {error}", query.name));
            assert!(statement.readonly(), "{} must be read-only", query.name);
            drop(statement);
            connection
                .authorizer(None::<fn(rusqlite::hooks::AuthContext<'_>) -> Authorization>)
                .unwrap();
            if query.name == "MountContentByOrdinal" {
                ordinal_seen = true;
                assert!(query.selection_stable);
            }
            if matches!(query.name, "BoundaryImportUnits" | "BoundaryImportNames") {
                assert!(query.selection_stable);
                boundary_seen.insert(query.name);
            }
            if query.name == "RustImplicitPreludeInputs" {
                prelude_seen = true;
                assert!(query.selection_stable);
                let reads = reads.lock().unwrap();
                eprintln!("RustImplicitPreludeInputs authorizer reads: {reads:?}");
                for (database, relation) in [
                    ("temp", "selected_rust_container_placements"),
                    ("temp", "selected_unit_member_blobs"),
                    ("temp", "surface_dense"),
                    ("temp", "selected_resolution_mounts"),
                    ("temp", "selected_resolution_transient_placements"),
                    ("temp", "selected_rust_unplaced_placements"),
                    ("main", "resolution_unit_summary_placements"),
                    ("main", "source_rust_module_scopes"),
                    ("main", "surface_sets"),
                    ("main", "surface_ids"),
                ] {
                    assert!(
                        reads.contains(&(database.to_owned(), relation.to_owned())),
                        "prelude authorizer did not traverse {database}.{relation}: {reads:?}"
                    );
                }
            }
            for (database, relation) in reads.lock().unwrap().iter() {
                if !catalog.contains(&(database.clone(), relation.clone())) {
                    eprintln!(
                        "{}: skipped noncatalog CTE/subquery relation {database}.{relation}",
                        query.name
                    );
                    continue;
                }
                let class = relations::class(database, relation).unwrap_or_else(|| {
                    panic!("{} reads unclassified {database}.{relation}", query.name)
                });
                assert!(
                    query.class != registry::QueryClass::Content
                        || class == relations::RelationClass::Content,
                    "{} content query reads selection {database}.{relation}",
                    query.name
                );
                assert!(
                    !query.selection_stable
                        || !matches!(
                            (database.as_str(), relation.as_str()),
                            (
                                "temp",
                                "selected_resolution_scope_mounts"
                                    | "selected_rust_reverse_gap_sites"
                                    | "selected_resolution_contexts"
                                    | "selected_resolution_context_paths"
                            )
                        ),
                    "{} selection-stable query reads scope/gap/context scratch relation {database}.{relation}",
                    query.name
                );
                observed.insert((database.clone(), relation.clone()));
            }
            if query.class == registry::QueryClass::DerivationInput {
                assert!(
                    query.owner.is_some(),
                    "{} requires its registered recompute owner",
                    query.name
                );
                // Runtime frame admission also checks the engine's registered
                // verification mode, rather than trusting a query's label.
            }
        }
        assert!(prelude_seen, "prelude query must be registered");
        assert!(ordinal_seen, "ordinal query must be registered");
        assert_eq!(
            boundary_seen,
            BTreeSet::from(["BoundaryImportNames", "BoundaryImportUnits"])
        );
        assert!(observed.contains(&("main".to_owned(), "live_code_units".to_owned())));
        assert!(observed.contains(&(
            "temp".to_owned(),
            "selected_read_authorizer_view".to_owned()
        )));
        assert!(observed.contains(&("main".to_owned(), "blobs".to_owned())));
        assert!(observed.contains(&("temp".to_owned(), "selected_resolution_mounts".to_owned())));
    }

    #[test]
    fn epoch_read_memo_releases_admitted_bytes_on_epoch_advance() {
        let mut budget = ExactReadByteBudget::default();
        let mut memo = EpochReadMemo::<u32, u32>::default();
        let epoch_a = MemoEpoch::Full((1, 0, [0; 32], (0, 0)));
        let epoch_b = MemoEpoch::Full((2, 0, [0; 32], (0, 0)));
        memo.reset_if_stale(epoch_a, &mut budget);
        assert!(budget.admit(1024));
        assert!(memo.memo.insert_bounded_weighed(
            7,
            MemoValue {
                answer: 42,
                receipt: Receipt::Refused,
            },
            1024,
        ));
        memo.admitted_bytes += 1024;
        assert_eq!(memo.memo.get(&7).map(|v| v.answer), Some(42));
        memo.reset_if_stale(epoch_b, &mut budget);
        assert!(memo.memo.get(&7).is_none());
        assert_eq!(memo.admitted_bytes, 0);
        // Budget was released back to full capacity (16 MiB).
        assert!(budget.admit(16 * 1024 * 1024));
    }

    #[test]
    fn cold_stale_memo_map_is_evicted_on_epoch_advance_so_hot_type_can_admit() {
        struct ColdQuery;
        struct HotQuery;
        let cache = SelectedReadCache::default();
        let epoch_a = MemoEpoch::Full((1, 0, [0; 32], (0, 0)));
        let epoch_b = MemoEpoch::Full((2, 0, [0; 32], (0, 0)));

        cache.sync_epoch(false, Some(epoch_a));
        {
            let mut memos = cache.memos.borrow_mut();
            let mut budget = cache.budget.borrow_mut();
            let mut cold = EpochReadMemo::<u32, u32>::default();
            cold.reset_if_stale(epoch_a, &mut budget);
            let fill_bytes = 16 * 1024 * 1024;
            assert!(budget.admit(fill_bytes));
            assert!(cold.memo.insert_bounded_weighed(
                1,
                MemoValue {
                    answer: 10,
                    receipt: Receipt::Refused,
                },
                fill_bytes,
            ));
            cold.admitted_bytes = fill_bytes;
            memos.insert(TypeId::of::<ColdQuery>(), Box::new(cold));
            assert!(!budget.admit(1), "budget is full before epoch advance");
        }

        // Advance the epoch via a different query type (HotQuery) without ever
        // revisiting ColdQuery: sync_epoch must evict and refund ColdQuery.
        cache.sync_epoch(false, Some(epoch_b));
        {
            let mut memos = cache.memos.borrow_mut();
            let mut budget = cache.budget.borrow_mut();
            assert!(
                budget.admit(1024),
                "stale cold map bytes must be refunded immediately on epoch advance"
            );
            let mut hot = EpochReadMemo::<u32, u32>::default();
            hot.reset_if_stale(epoch_b, &mut budget);
            assert!(hot.memo.insert_bounded_weighed(
                2,
                MemoValue {
                    answer: 20,
                    receipt: Receipt::Refused,
                },
                1024,
            ));
            hot.admitted_bytes = 1024;
            memos.insert(TypeId::of::<HotQuery>(), Box::new(hot));
            let cold = memos
                .get_mut(&TypeId::of::<ColdQuery>())
                .unwrap()
                .as_any_mut()
                .downcast_mut::<EpochReadMemo<u32, u32>>()
                .unwrap();
            assert!(cold.memo.get(&1).is_none());
            assert_eq!(cold.admitted_bytes, 0);
        }
    }
}
