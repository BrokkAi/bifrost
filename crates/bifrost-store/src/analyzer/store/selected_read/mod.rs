//! Recorded SQL capabilities for one immutable selected inventory.
use super::resolution_operation::{ReadySelectedResolution, SelectedAnalyzerServices};
use super::resolution_selection::SelectedResolutionMountInventory;
use super::selected_read_memo::{ExactReadByteBudget, ExactReadMemo};
use super::{StoreError, WorkspaceSnapshotId};
use crate::analyzer::Language;
use brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal;
use brokk_bifrost_core::gitblob::ParseVariant;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    DerivationAuthority, DerivationFrame, DerivationKindId, DerivationQuestion, DerivationRevision,
};
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
    LookupQuestion, WorkspaceFactFamily,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedDependency {
    Derivation {
        kind: DerivationKindId,
        question: Box<DerivationQuestion>,
    },
    /// An observation of the selected inventory, never arbitrary raw bytes.
    /// The language's membership capability determines its recorded proof;
    /// without one, retain the legacy File/PathAbsent contract.
    Path {
        language: Language,
        rel_path: Box<str>,
        selected: Option<(git2::Oid, ParseVariant)>,
    },
    /// Whether the path is selected for `language`, independently of content.
    Membership {
        language: Language,
        rel_path: Box<str>,
        selected: bool,
    },
    Scope {
        languages: Box<[Language]>,
    },
    WorkspaceFact {
        family: WorkspaceFactFamily,
        question: Box<LookupQuestion>,
        snapshot: WorkspaceSnapshotId,
        base_profile: [u8; 32],
    },
    /// A workspace fact whose digest the store already computed over the exact
    /// rows the query read. The recorded key is `Lookup WorkspaceFact` with
    /// that digest; verification asks the owning analyzer for the head digest,
    /// computed by the same store function (#13276).
    WorkspaceFactDigest {
        question: Box<LookupQuestion>,
        digest: brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    },
}

/// The analysis layer retains the complete ledger, including refusal channels.
pub trait SelectedReadRecording {
    /// Whether an outer read consumer is currently collecting a receipt.
    fn recording_active(&self) -> bool {
        true
    }
    fn capture(
        &self,
        work: &mut dyn FnMut() -> Result<(), SelectedReadError>,
    ) -> (Result<(), SelectedReadError>, CapturedReceipt);
    fn replay(&self, receipt: &(dyn Any + Send + Sync));
    fn reusable(&self, receipt: &(dyn Any + Send + Sync)) -> bool;
    fn receipt_bytes(&self, receipt: &(dyn Any + Send + Sync)) -> usize;
    fn failed(&self, error: &SelectedReadError, cancelled: bool);
    fn matches_frame(
        &self,
        owner: DerivationKindId,
        revision: &dyn Any,
        authority: &dyn Any,
        inventory: &SelectedResolutionMountInventory<'_>,
    ) -> bool;
}
#[derive(Clone, Copy)]
pub struct SelectedReadRecorder<'a> {
    recording: &'a dyn SelectedReadRecording,
}
impl<'a> SelectedReadRecorder<'a> {
    pub fn new(recording: &'a dyn SelectedReadRecording) -> Self {
        Self { recording }
    }
    pub(crate) fn same_owner(self, other: SelectedReadRecorder<'_>) -> bool {
        // Opaque receipts also depend on how the recorder dispatches.
        std::ptr::eq(self.recording, other.recording)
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
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: SelectedRead owns selected SQL execution"
)]
fn read_query<Q: sealed::Query>(
    inventory: &SelectedResolutionMountInventory<'_>,
    params: &Q::Params,
) -> Result<Q::Answer, SelectedReadError> {
    let cancellation = inventory.selected_read_cancellation();
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("selected read cancelled"));
    }
    let _coverage = brokk_bifrost_core::attribution::enter_scope("selected_read", Q::COVERAGE);
    let answer = super::resolution::with_resolution_read_progress_handler(
        inventory.connection(),
        &cancellation,
        |connection| {
            let mut statement = connection.prepare_cached(Q::SQL)?;
            assert!(
                statement.readonly(),
                "registered selected query is read-only"
            );
            Q::read(&sealed::execution_access(), &mut statement, params)
        },
    )?;
    if cancellation.is_cancelled() {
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

#[cfg_attr(any(test, feature = "test-support"), derive(Clone))]
pub struct SelectedRead<'a> {
    inventory: &'a SelectedResolutionMountInventory<'a>,
    services: Option<&'a dyn SelectedAnalyzerServices>,
    refusal: Option<&'a dyn ReadReuseRefusal>,
    recorder: Option<SelectedReadRecorder<'a>>,
    cancellation: crate::CancellationToken,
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
        inventory: &'a SelectedResolutionMountInventory<'a>,
        services: &'a dyn SelectedAnalyzerServices,
    ) -> Self {
        Self::with_inventory(inventory, Some(services), Some(services), Rc::default())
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
            cache,
            identity: InventoryIdentity {
                store: inventory.store_identity(),
                request: inventory.selected_read_request_identity(),
            },
            authority_models: None,
        }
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
    fn report_failure<T>(&self, error: SelectedReadError) -> Result<T, SelectedReadError> {
        if let Some(services) = self.services {
            services.selected_read_failed(&error, self.cancellation.is_cancelled());
        }
        Err(error)
    }
    fn check(&self) -> Result<(), SelectedReadError> {
        if self.recorder.is_none() {
            self.refuse();
        }
        if self.cancellation.is_cancelled() {
            return self.failed(StoreError::new("selected read cancelled"));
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
            let value = read_query::<Q>(self.inventory, params)?;
            if self.cancellation.is_cancelled() {
                return Err(StoreError::new("selected read cancelled"));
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
        let is_import_site = shape.site_kind == import_kind;
        // A non-import site with a nonzero-position root route is a later
        // segment (such as `fs` or `read` in `std::fs::read`), never a path
        // root head; the crate route answers later segments from their prefix.
        if !is_import_site && shape.has_nonzero_root_route {
            return Ok(RustUnseededReferenceClassification::LocalItem);
        }
        let is_route_candidate = is_import_site
            || (shape.site_kind == type_ref_kind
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
        // When the path head is itself bound by an in-scope non-glob import
        // (for example `use crate::Lease; Lease::open_probe(22)`,
        // `use hickory_resolver::config::ResolverOpts; ResolverOpts::default()`,
        // or `use serde::{self as sd}; use sd::Serializer;`), follow its
        // import root first so a crate-local import resolves from the file
        // itself without demanding crate-membership derivations.
        let import_root = if shape.has_matching_import_target {
            self.selection::<queries::rust::RustReferenceImportRoot>(
                &queries::rust::RustReferenceImportRootKey {
                    content: content.clone(),
                    mount_ordinal,
                    semantic_key,
                    name: root_name.into(),
                },
            )?
        } else {
            None
        };
        if let Some(import_root_name) = import_root.as_deref()
            && matches!(import_root_name, "crate" | "self" | "super" | "Self")
        {
            return Ok(RustUnseededReferenceClassification::LocalItem);
        }
        let placements = self.selection::<queries::rust::RustReferencePlacementContext>(
            &queries::rust::RustReferencePlacementKey {
                content,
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
                Some(existing) if rank(&next) > rank(&existing) => next,
                Some(existing) => existing,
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
        for placement in &placements {
            // The module's own names come first; the names an ancestor glob
            // import brings in (`use super::*;`) are in scope behind them.
            // Any other glob may bind the root too, so it leaves the head
            // undecidable from the inventory alone.
            let mut containers = vec![placement.container_path.clone()];
            let mut next = 0;
            let mut class = None;
            let mut unfollowed_glob = false;
            while class.is_none()
                && let Some(container_path) = containers.get(next).cloned()
            {
                next += 1;
                class = self.classify_rust_root_in_module(
                    placement,
                    &container_path,
                    root_name,
                    &local_namespace,
                    derivation_identity,
                )?;
                if class.is_none() {
                    for (source, followed) in self
                        .selection::<queries::rust::RustReferenceGlobSources>(
                            &queries::rust::RustGlobSourceKey {
                                summary_id: placement.summary_id,
                                owner_unit_key: placement.unit_key,
                                container_path: container_path.clone(),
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
                None => unresolved_placements.push((placement, unfollowed_glob)),
            }
        }
        if !placements.is_empty() && unresolved_placements.is_empty() {
            return Ok(combined.unwrap_or(RustUnseededReferenceClassification::LocalItem));
        }
        // A root an active semantic-model pack declares answers through the
        // pack, whatever the inventory says. The active set (or its absence) is
        // a recorded read, keyed by its host-bound digest.
        let models = match &self.authority_models {
            Some(captured) => captured.clone(),
            None => match self.services.and_then(|services| services.active_models()) {
                Some(models) => {
                    super::resolution_operation::SelectedClassificationModels::Active(models)
                }
                None => super::resolution_operation::SelectedClassificationModels::Absent(None),
            },
        };
        match (models, self.services) {
            (
                super::resolution_operation::SelectedClassificationModels::Active(models),
                services,
            ) => {
                if let Some(services) = services {
                    services.record_model_authority_read(models.active_model_set_hash());
                } else {
                    self.refuse();
                }
                if models.declares_type_root(root_name) {
                    return Ok(merge_classification(
                        combined,
                        RustUnseededReferenceClassification::PackDeclaredExtern {
                            root: root_name.into(),
                        },
                    ));
                }
                if let Some(import_root_name) = import_root.as_deref()
                    && models.declares_type_root(import_root_name)
                {
                    return Ok(merge_classification(
                        combined,
                        RustUnseededReferenceClassification::PackDeclaredExtern {
                            root: import_root_name.into(),
                        },
                    ));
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
        let effective_root = import_root.as_deref().unwrap_or(root_name);
        if matches!(
            effective_root,
            "std" | "core" | "alloc" | "proc_macro" | "test"
        ) {
            return Ok(merge_classification(
                combined,
                RustUnseededReferenceClassification::ExternDependencyOrSysroot,
            ));
        }
        if placements.is_empty() {
            // Detached / unplaced source: no workspace crate inventory exists,
            // so an unbound path head has left the workspace (2026-09-17 owner
            // decision).
            return Ok(RustUnseededReferenceClassification::ExternDependencyOrSysroot);
        }
        for (placement, unfollowed_glob) in unresolved_placements {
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
    fn classify_rust_root_in_module(
        &self,
        placement: &queries::rust::RustReferencePlacementRow,
        container_path: &str,
        root_name: &str,
        local_namespace: &str,
        derivation_identity: [u8; 32],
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
            },
        )? {
            return Ok(Some(RustUnseededReferenceClassification::LocalItem));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::hooks::{AuthAction, Authorization};
    use std::collections::BTreeSet;
    use std::sync::Mutex;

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
