//! Scoped selected reads for route questions on the current thread.
use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;

use crate::analyzer::inventory::{DerivationRead, SelectedMountInventory};
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_resolution_api::operation::{OperationScope, SelectedOperation};
use brokk_bifrost_resolution_api::store_api::FullSelectedOperation;
use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadFrameIdentity {
    pub analyzer: usize,
    pub store: usize,
    pub selection: Option<[u8; 32]>,
    pub query_domain: u64,
    pub operation: Option<usize>,
    pub snapshot: Option<WorkspaceSnapshotId>,
}

impl ReadFrameIdentity {
    pub(crate) fn matches_question(&self, question: &Self) -> bool {
        self.analyzer == question.analyzer
            && self.store == question.store
            && question
                .selection
                .is_none_or(|selection| self.selection == Some(selection))
            && self.query_domain == question.query_domain
            && self.snapshot == question.snapshot
            && question
                .operation
                .is_none_or(|operation| self.operation == Some(operation))
    }
}

/// Lifetime-erased pointer to the selected inventory a frame reads through.
/// The frame guard keeps the inventory alive until the frame is popped.
type InventoryPtr = *const (dyn SelectedMountInventory + 'static);

/// A derivation read lease whose borrow of its inventory is held by the frame.
type StaticDerivationRead = Box<dyn DerivationRead + 'static>;

/// Erase the borrow lifetime of an inventory reference.
///
/// # Safety
/// The caller keeps the inventory alive for as long as the pointer is used.
unsafe fn erase_inventory(inventory: &dyn SelectedMountInventory) -> InventoryPtr {
    unsafe {
        std::mem::transmute::<
            &dyn SelectedMountInventory,
            &'static (dyn SelectedMountInventory + 'static),
        >(inventory)
    }
}

/// Erase the borrow lifetime of a read lease.
///
/// # Safety
/// The caller releases the lease before the inventory it borrows is dropped.
unsafe fn erase_read(read: Box<dyn DerivationRead + '_>) -> StaticDerivationRead {
    unsafe { std::mem::transmute::<Box<dyn DerivationRead + '_>, StaticDerivationRead>(read) }
}

trait FrameSource {
    fn bound_identity(&self) -> Option<&ReadFrameIdentity> {
        None
    }

    fn inventory(&self) -> Result<InventoryPtr, UnavailableCause>;

    fn published_inventory(&self) -> Result<InventoryPtr, UnavailableCause> {
        self.inventory()
    }
}

struct FrameEntry {
    identity: ReadFrameIdentity,
    source: *const dyn FrameSource,
}
impl FrameEntry {
    fn matches_question(&self, identity: &ReadFrameIdentity) -> bool {
        // The guard keeps the source alive until this entry is removed.
        unsafe { &*self.source }
            .bound_identity()
            .unwrap_or(&self.identity)
            .matches_question(identity)
    }
}
thread_local! {
    static FRAMES: RefCell<Vec<FrameEntry>> = const { RefCell::new(Vec::new()) };
}
// Test-support only: how many route questions this thread has opened without
// a read frame. It is per thread because the tests that read it assert that a
// question *they* ask does or does not open one, and a process-wide count let a
// test running beside them move it when the suite ran threaded. Production
// never reads it, so production does not keep it either.
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static UNFRAMED_ROUTE_QUESTIONS: Cell<usize> = const { Cell::new(0) };
}

pub fn active() -> bool {
    FRAMES.with(|frames| !frames.borrow().is_empty())
}

#[cfg(any(test, feature = "test-support"))]
pub fn unframed_route_questions_for_test() -> usize {
    UNFRAMED_ROUTE_QUESTIONS.with(Cell::get)
}

#[cfg(any(test, feature = "test-support"))]
pub fn read_frame_depth_for_test() -> usize {
    FRAMES.with(|frames| frames.borrow().len())
}

pub(super) struct FrameGuard;
impl FrameGuard {
    fn enter(identity: ReadFrameIdentity, source: &dyn FrameSource) -> Self {
        // The guard pops this pointer before the source's scope ends.
        let source =
            unsafe { std::mem::transmute::<&dyn FrameSource, &'static dyn FrameSource>(source) };
        FRAMES.with(|frames| frames.borrow_mut().push(FrameEntry { identity, source }));
        Self
    }
}

pub(super) struct DemandFrame {
    // Drop the frame before its borrowed source.
    _guard: FrameGuard,
    _source: Box<BorrowedSource>,
}

impl DemandFrame {
    pub(super) fn enter(
        identity: ReadFrameIdentity,
        inventory: &dyn SelectedMountInventory,
    ) -> Self {
        let source = Box::new(BorrowedSource(unsafe { erase_inventory(inventory) }));
        let guard = FrameGuard::enter(identity, source.as_ref());
        Self {
            _guard: guard,
            _source: source,
        }
    }
}
impl Drop for FrameGuard {
    fn drop(&mut self) {
        FRAMES.with(|frames| {
            frames.borrow_mut().pop().expect("read frame underflow");
        });
    }
}

struct BorrowedSource(InventoryPtr);
impl FrameSource for BorrowedSource {
    fn inventory(&self) -> Result<InventoryPtr, UnavailableCause> {
        Ok(self.0)
    }
}

struct LazySource<'store, F> {
    open: RefCell<Option<F>>,
    inventory: RefCell<Option<Box<dyn SelectedMountInventory + 'store>>>,
    lease: RefCell<Option<StaticDerivationRead>>,
    failed: RefCell<Option<UnavailableCause>>,
    opening: Cell<bool>,
    selection: Option<[u8; 32]>,
}
impl<'store, F> FrameSource for LazySource<'store, F>
where
    F: FnOnce() -> Result<Box<dyn SelectedMountInventory + 'store>, UnavailableCause>,
{
    fn inventory(&self) -> Result<InventoryPtr, UnavailableCause> {
        if let Some(cause) = self.failed.borrow().as_ref() {
            return Err(cause.clone());
        }
        if let Some(inventory) = self.inventory.borrow().as_ref() {
            return Ok(unsafe { erase_inventory(inventory.as_ref()) });
        }
        if self.opening.replace(true) {
            return Err(UnavailableCause::ValidationFailed);
        }
        let result = self
            .open
            .borrow_mut()
            .take()
            .expect("query opener consumed")();
        self.opening.set(false);
        match result {
            Ok(inventory)
                if self
                    .selection
                    .is_none_or(|selection| inventory.fingerprint() == selection) =>
            {
                let ptr = unsafe { erase_inventory(inventory.as_ref()) };
                *self.inventory.borrow_mut() = Some(inventory);
                // The box is stable and Drop releases this lease before the box.
                let lease = match unsafe { &*ptr }.derivation_read_boxed() {
                    Ok(lease) => lease,
                    Err(error) => {
                        let cause = binding_unavailable(error);
                        *self.failed.borrow_mut() = Some(cause.clone());
                        return Err(cause);
                    }
                };
                *self.lease.borrow_mut() = lease.map(|lease| unsafe { erase_read(lease) });
                Ok(ptr)
            }
            Ok(_) => {
                *self.failed.borrow_mut() = Some(UnavailableCause::ValidationFailed);
                Err(UnavailableCause::ValidationFailed)
            }
            Err(cause) => {
                *self.failed.borrow_mut() = Some(cause.clone());
                Err(cause)
            }
        }
    }
}
impl<F> Drop for LazySource<'_, F> {
    fn drop(&mut self) {
        self.lease.get_mut().take();
        self.inventory.get_mut().take();
    }
}

pub struct OperationReadFrame<'store> {
    // Drop order is explicit: pop before releasing the source and its lease.
    _guard: FrameGuard,
    _source: Box<BorrowedSource>,
    _lease: Option<StaticDerivationRead>,
    _inventory: Rc<dyn SelectedMountInventory + 'store>,
    _operation_frame: Option<Box<dyn OperationScope>>,
}

struct DeferredOperationSource<'store, F, G> {
    expected: ReadFrameIdentity,
    acquire: RefCell<Option<F>>,
    bound: OnceCell<Result<DeferredOperationInventory<'store>, UnavailableCause>>,
    published: Option<LazySource<'store, G>>,
}

struct DeferredOperationInventory<'store> {
    identity: ReadFrameIdentity,
    // Release the read lease before its retained inventory.
    _lease: Option<StaticDerivationRead>,
    inventory: Rc<dyn SelectedMountInventory + 'store>,
}

impl<'store, F, G> FrameSource for DeferredOperationSource<'store, F, G>
where
    F: FnOnce() -> Result<
        (ReadFrameIdentity, Rc<dyn SelectedMountInventory + 'store>),
        UnavailableCause,
    >,
    G: FnOnce() -> Result<Box<dyn SelectedMountInventory + 'store>, UnavailableCause>,
{
    fn bound_identity(&self) -> Option<&ReadFrameIdentity> {
        self.bound.get()?.as_ref().ok().map(|bound| &bound.identity)
    }

    fn inventory(&self) -> Result<InventoryPtr, UnavailableCause> {
        if self.bound.get().is_none() {
            let acquire = self
                .acquire
                .borrow_mut()
                .take()
                .ok_or(UnavailableCause::ValidationFailed)?;
            let bound = acquire().and_then(|(identity, inventory)| {
                if !identity.matches_question(&self.expected)
                    || identity.selection != Some(inventory.fingerprint())
                    || identity.store != inventory.store_identity()
                    || identity.operation.is_none()
                {
                    return Err(UnavailableCause::ValidationFailed);
                }
                // The Rc allocation stays live until after the lease drops.
                let lease = inventory
                    .derivation_read_boxed()
                    .map_err(binding_unavailable)?;
                let lease = lease.map(|lease| unsafe { erase_read(lease) });
                Ok(DeferredOperationInventory {
                    identity,
                    _lease: lease,
                    inventory,
                })
            });
            assert!(self.bound.set(bound).is_ok(), "operation frame bound once");
        }
        match self.bound.get().expect("operation binding initialized") {
            Ok(bound) => Ok(unsafe { erase_inventory(&*bound.inventory) }),
            Err(cause) => Err(cause.clone()),
        }
    }

    fn published_inventory(&self) -> Result<InventoryPtr, UnavailableCause> {
        if self.bound.get().is_none()
            && let Some(published) = &self.published
        {
            return published.inventory();
        }
        self.inventory()
    }
}

/// Run a callback that may demand the enclosing proof's operation. Until the
/// first matching read, this registers only the question's routing identity.
pub fn with_deferred_operation_read_frame<'store, T>(
    identity: ReadFrameIdentity,
    acquire: impl FnOnce() -> Result<
        (ReadFrameIdentity, Rc<dyn SelectedMountInventory + 'store>),
        UnavailableCause,
    >,
    open_published: Option<
        impl FnOnce() -> Result<Box<dyn SelectedMountInventory + 'store>, UnavailableCause>,
    >,
    run: impl FnOnce() -> T,
) -> T {
    let source = DeferredOperationSource {
        expected: identity.clone(),
        acquire: RefCell::new(Some(acquire)),
        bound: OnceCell::new(),
        published: open_published.map(|open| LazySource {
            open: RefCell::new(Some(open)),
            inventory: RefCell::new(None),
            lease: RefCell::new(None),
            failed: RefCell::new(None),
            opening: Cell::new(false),
            selection: identity.selection,
        }),
    };
    let _guard = FrameGuard::enter(identity, &source);
    run()
}

impl OperationScope for OperationReadFrame<'_> {}

impl<'store> OperationReadFrame<'store> {
    pub fn enter(
        identity: ReadFrameIdentity,
        operation: &dyn FullSelectedOperation<'store>,
    ) -> Result<Self, UnavailableCause> {
        let operation_frame = operation.enter_retained_rust_operation_frame_if_released();
        let inventory = operation.inventory_handle();
        let inventory: Rc<dyn SelectedMountInventory + 'store> = inventory;
        Self::enter_inventory(
            identity,
            inventory,
            operation as *const _ as *const () as usize,
            operation_frame,
        )
    }

    /// Enter the frame of an operation known only through its core facade. The
    /// identity names the operation by the address of its data, as
    /// [`OperationReadFrame::enter`] does.
    pub fn enter_selected(
        identity: ReadFrameIdentity,
        operation: &dyn SelectedOperation<'store>,
    ) -> Result<Self, UnavailableCause> {
        Self::enter_inventory(
            identity,
            operation.inventory_handle(),
            operation as *const dyn SelectedOperation<'store> as *const () as usize,
            None,
        )
    }

    fn enter_inventory(
        identity: ReadFrameIdentity,
        inventory: Rc<dyn SelectedMountInventory + 'store>,
        operation: usize,
        operation_frame: Option<Box<dyn OperationScope>>,
    ) -> Result<Self, UnavailableCause> {
        assert_eq!(identity.selection, Some(inventory.fingerprint()));
        assert_eq!(identity.store, inventory.store_identity());
        assert_eq!(identity.operation, Some(operation));
        let ptr = unsafe { erase_inventory(&*inventory) };
        let lease = unsafe { &*ptr }
            .derivation_read_boxed()
            .map_err(binding_unavailable)?
            .map(|lease| unsafe { erase_read(lease) });
        let source = Box::new(BorrowedSource(ptr));
        let guard = FrameGuard::enter(identity, source.as_ref());
        Ok(Self {
            _guard: guard,
            _source: source,
            _lease: lease,
            _inventory: inventory,
            _operation_frame: operation_frame,
        })
    }
}

pub fn with_operation_read_frame<T>(
    identity: ReadFrameIdentity,
    operation: &dyn FullSelectedOperation<'_>,
    f: impl FnOnce() -> T,
) -> Result<T, UnavailableCause> {
    let _frame = OperationReadFrame::enter(identity, operation)?;
    Ok(f())
}

/// Lend an explicitly opened Main inventory while an owner prefills needed files.
/// This must run before entering the unit's selected operation.
pub fn with_main_route_read_frame<T>(
    identity: ReadFrameIdentity,
    inventory: &dyn SelectedMountInventory,
    run: impl FnOnce() -> T,
) -> Result<T, UnavailableCause> {
    if brokk_bifrost_resolution_api::backend::store_backend().rust_selected_operation_active() {
        return Err(UnavailableCause::MissingOperationReadFrame);
    }
    let _lease = inventory
        .derivation_read_boxed()
        .map_err(binding_unavailable)?;
    if !inventory
        .derivation_reader_binding()
        .map_err(binding_unavailable)?
        .proves_main_selection()
    {
        return Err(UnavailableCause::ValidationFailed);
    }
    let _frame = DemandFrame::enter(identity, inventory);
    Ok(run())
}

/// Preserve typed request cancellation at selected-reader and binding boundaries.
#[doc(hidden)]
pub fn binding_unavailable(error: brokk_bifrost_store_api::error::StoreError) -> UnavailableCause {
    if error.is_cancelled()
        || (error.is_sqlite_interrupted()
            && (crate::analyzer::i_analyzer::current_query_cancellation()
                .is_some_and(|token| token.is_cancelled())
                || super::try_with_current_analyzer(|analyzer| {
                    analyzer
                        .active_query_cancellation()
                        .is_some_and(|token| token.is_cancelled())
                })
                .unwrap_or(false)))
    {
        UnavailableCause::Cancelled
    } else {
        crate::analyzer::i_analyzer::record_store_error_on_current_contexts(error);
        UnavailableCause::StoreFailure
    }
}

// Only this private constructor grants the three named Main bridges:
// file_routes, certified package_question, and local-glob name absence.
// A distinct pooled Main reader uses the operation's identical pinned snapshots
// and empty masks/content mounts. Its stacked frame is popped before returning;
// the operation's TEMP scope is never changed. Main reads are captured separately
// by the caller and only their certified receipt is replayed into the operation.
struct MainRouteBridgeFrame {
    _frame: DemandFrame,
}
thread_local! {
    static MAIN_ROUTE_BRIDGE_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static PACKAGE_TOPOLOGY_BRIDGE_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static LOCAL_GLOB_NAME_ABSENCE_BRIDGE_ACTIVE: Cell<bool> = const { Cell::new(false) };
}
impl MainRouteBridgeFrame {
    fn enter(
        identity: ReadFrameIdentity,
        inventory: &dyn SelectedMountInventory,
    ) -> Result<Self, UnavailableCause> {
        MAIN_ROUTE_BRIDGE_ACTIVE.with(|active| assert!(!active.get(), "nested Main route bridge"));
        assert_eq!(
            inventory.store_identity(),
            identity.store,
            "Main bridge store identity"
        );
        assert_eq!(
            inventory
                .languages()
                .map_err(binding_unavailable)?
                .iter()
                .find(|language| language.semantic_language() == Language::Rust)
                .map(|language| language.snapshot_id()),
            identity.snapshot,
            "Main bridge pinned revision"
        );
        let binding = inventory
            .derivation_reader_binding()
            .map_err(binding_unavailable)?;
        if !binding.proves_main_selection() {
            return Err(UnavailableCause::Failed(
                format!("Main route reader binding rejected: {binding:?}; identity={identity:?}")
                    .into(),
            ));
        }
        let frame = DemandFrame::enter(identity, inventory);
        MAIN_ROUTE_BRIDGE_ACTIVE.with(|active| active.set(true));
        Ok(Self { _frame: frame })
    }
}
impl Drop for MainRouteBridgeFrame {
    fn drop(&mut self) {
        MAIN_ROUTE_BRIDGE_ACTIVE.with(|active| active.set(false));
    }
}

/// The file_routes entry point of the shared private bridge. The other named
/// entry points are package_question and local-glob name absence. All three
/// require their selected-content gate before Main and defer receipt replay.
pub fn with_file_routes_main_bridge<T>(
    identity: ReadFrameIdentity,
    inventory: &dyn SelectedMountInventory,
    compute: impl FnOnce() -> T,
) -> Result<T, UnavailableCause> {
    let _lease = inventory
        .derivation_read_boxed()
        .map_err(binding_unavailable)?;
    let _bridge = MainRouteBridgeFrame::enter(identity, inventory)?;
    Ok(compute())
}

/// The package_question entry point, limited to its three topology demands.
/// File/source macro identity reads stay outside this bridge. Incomplete or
/// uncovered questions must refuse; callers replay only the certified receipt.
pub fn with_package_topology_main_bridge<T>(
    identity: ReadFrameIdentity,
    inventory: &dyn SelectedMountInventory,
    compute: impl FnOnce() -> T,
) -> Result<T, UnavailableCause> {
    let _lease = inventory
        .derivation_read_boxed()
        .map_err(binding_unavailable)?;
    let _bridge = MainRouteBridgeFrame::enter(identity, inventory)?;
    struct PackageTopologyGuard;
    impl Drop for PackageTopologyGuard {
        fn drop(&mut self) {
            PACKAGE_TOPOLOGY_BRIDGE_ACTIVE.with(|active| active.set(false));
        }
    }
    PACKAGE_TOPOLOGY_BRIDGE_ACTIVE.with(|active| {
        assert!(!active.replace(true), "nested package topology bridge");
    });
    let _package = PackageTopologyGuard;
    Ok(compute())
}

/// The local-glob name-absence entry point. The caller requires exact selected
/// content for every input before opening Main, and replays only the receipt
/// of this named question after the operation's frame has been restored.
pub fn with_local_glob_name_absence_main_bridge<T>(
    identity: ReadFrameIdentity,
    inventory: &dyn SelectedMountInventory,
    compute: impl FnOnce() -> T,
) -> Result<T, UnavailableCause> {
    if MAIN_ROUTE_BRIDGE_ACTIVE.with(Cell::get) {
        return Err(UnavailableCause::ValidationFailed);
    }
    let _lease = inventory
        .derivation_read_boxed()
        .map_err(binding_unavailable)?;
    let _bridge = MainRouteBridgeFrame::enter(identity, inventory)?;
    struct LocalGlobGuard;
    impl Drop for LocalGlobGuard {
        fn drop(&mut self) {
            LOCAL_GLOB_NAME_ABSENCE_BRIDGE_ACTIVE.with(|active| active.set(false));
        }
    }
    LOCAL_GLOB_NAME_ABSENCE_BRIDGE_ACTIVE
        .with(|active| assert!(!active.replace(true), "nested local-glob bridge"));
    let _local_glob = LocalGlobGuard;
    Ok(compute())
}

pub(super) fn named_main_bridge_allows(
    kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
) -> bool {
    let package_allowed = PACKAGE_TOPOLOGY_BRIDGE_ACTIVE.with(|active| {
        !active.get()
            || matches!(
                kind.0,
                "derivation:rust_name_availability:v1"
                    | "derivation:rust_file_availability:v1"
                    | "derivation:rust_package_units:v1"
                    | "derivation:rust_file_units:v1"
                    | "derivation:rust_unit_package_rows:v1"
            )
    });
    package_allowed
        && LOCAL_GLOB_NAME_ABSENCE_BRIDGE_ACTIVE
            .with(|active| !active.get() || kind.0 == "derivation:rust_local_glob_name_absence:v3")
}

pub fn with_query_read_frame<'store, T, F>(
    identity: ReadFrameIdentity,
    open: F,
    f: impl FnOnce() -> T,
) -> T
where
    F: FnOnce() -> Result<Box<dyn SelectedMountInventory + 'store>, UnavailableCause>,
{
    let reuse = FRAMES.with(|frames| {
        frames
            .borrow()
            .last()
            .map(|top| top.matches_question(&identity))
            .unwrap_or(false)
    });
    // A lazy query frame must not hide a retained operation's frame and let
    // an incompatible question open another inventory.
    if reuse
        || brokk_bifrost_resolution_api::backend::store_backend()
            .retained_rust_operation_frame_active()
    {
        return f();
    }
    let source = LazySource {
        open: RefCell::new(Some(open)),
        inventory: RefCell::new(None),
        lease: RefCell::new(None),
        failed: RefCell::new(None),
        opening: Cell::new(false),
        selection: identity.selection,
    };
    let _guard = FrameGuard::enter(identity, &source);
    f()
}

pub fn with_read_frame<'store, T>(
    identity: &ReadFrameIdentity,
    open: impl FnOnce() -> Result<Box<dyn SelectedMountInventory + 'store>, UnavailableCause>,
    f: impl FnOnce(&dyn SelectedMountInventory) -> T,
) -> Result<T, UnavailableCause> {
    with_read_frame_using(identity, open, f, |source| source.inventory())
}

/// Read published inputs without forcing a deferred definition operation.
#[doc(hidden)]
pub fn with_published_read_frame<'store, T>(
    identity: &ReadFrameIdentity,
    open: impl FnOnce() -> Result<Box<dyn SelectedMountInventory + 'store>, UnavailableCause>,
    f: impl FnOnce(&dyn SelectedMountInventory) -> T,
) -> Result<T, UnavailableCause> {
    with_read_frame_using(identity, open, f, |source| source.published_inventory())
}

enum FrameRoute {
    Borrowed(*const dyn FrameSource),
    OpenMain,
    OpenNested,
    MissingOperationFrame,
}

// This is the single routing decision for both selected membership replay and
// snapshot-only evidence replay. The latter cannot use a borrowed frame.
fn frame_route(identity: Option<&ReadFrameIdentity>) -> FrameRoute {
    let (source, has_frame) = FRAMES.with(|frames| {
        let frames = frames.borrow();
        let top = frames.last();
        (
            top.and_then(|top| {
                identity
                    .is_some_and(|identity| top.matches_question(identity))
                    .then_some(top.source)
            }),
            top.is_some(),
        )
    });
    if let Some(source) = source {
        FrameRoute::Borrowed(source)
    } else if brokk_bifrost_resolution_api::backend::store_backend()
        .rust_selected_operation_active()
    {
        FrameRoute::MissingOperationFrame
    } else if has_frame {
        FrameRoute::OpenNested
    } else {
        FrameRoute::OpenMain
    }
}

pub(crate) fn permits_snapshot_only_replay() -> bool {
    matches!(frame_route(None), FrameRoute::OpenMain)
}

fn with_read_frame_using<'store, T>(
    identity: &ReadFrameIdentity,
    open: impl FnOnce() -> Result<Box<dyn SelectedMountInventory + 'store>, UnavailableCause>,
    f: impl FnOnce(&dyn SelectedMountInventory) -> T,
    read: impl FnOnce(&dyn FrameSource) -> Result<InventoryPtr, UnavailableCause>,
) -> Result<T, UnavailableCause> {
    match frame_route(Some(identity)) {
        FrameRoute::Borrowed(source) => {
            // The frame guard owns the source through this call. The TLS borrow ended.
            let inventory = read(unsafe { &*source })?;
            return Ok(f(unsafe { &*inventory }));
        }
        FrameRoute::MissingOperationFrame => {
            return Err(UnavailableCause::MissingOperationReadFrame);
        }
        FrameRoute::OpenMain | FrameRoute::OpenNested => {}
    }
    #[cfg(any(test, feature = "test-support"))]
    UNFRAMED_ROUTE_QUESTIONS.with(|count| count.set(count.get() + 1));
    let inventory = open()?;
    if identity
        .selection
        .is_some_and(|selection| inventory.fingerprint() != selection)
        || inventory.store_identity() != identity.store
    {
        return Err(UnavailableCause::ValidationFailed);
    }
    let _lease = inventory
        .derivation_read_boxed()
        .map_err(binding_unavailable)?;
    Ok(f(&*inventory))
}
