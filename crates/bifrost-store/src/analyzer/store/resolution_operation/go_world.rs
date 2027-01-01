//! Request-local Go package-instance worlds.
//!
//! Package names from the Go tool are opaque. A test world's anchor is the
//! exact ordinary import path recorded in the ForTest field, and imports are
//! followed through the selected package-instance edges.

use super::*;
use crate::analyzer::store::selected_read::queries::go::{
    GoWorldAnchorPoint, GoWorldImports, GoWorldMembers, GoWorldPackageDetails, GoWorldPackagePoint,
    GoWorldProductionMount, GoWorldProductionVersion, GoWorldTestRoots, GoWorldUnplaced,
};
use brokk_bifrost_resolution::resolution::go_external_authority::{
    GoBuildWorld, GoDeclaringPackage, GoWorldPlacement,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

#[cfg(test)]
thread_local! {
    pub(super) static CANCEL_AFTER_ALIAS_SCAN: std::cell::RefCell<Option<CancellationToken>> = const { std::cell::RefCell::new(None) };
    static CANCEL_AFTER_PACKAGE_POINT: std::cell::RefCell<Option<CancellationToken>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static CANCEL_POINT: std::cell::RefCell<Option<(&'static str, CancellationToken)>> = const { std::cell::RefCell::new(None) };
}

/// Cancel the token armed for `point` once, after a read and before it is classified.
#[cfg(test)]
pub(super) fn cancel_at(point: &str) {
    CANCEL_POINT.with_borrow_mut(|slot| {
        if slot.as_ref().is_some_and(|(name, _)| *name == point) {
            slot.take().unwrap().1.cancel();
        }
    });
}
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static GO_METHOD_FAMILY_CANCEL_BOUNDARY: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    static GO_METHOD_FAMILY_CANCEL_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
thread_local! { static WORLD_TRAVERSAL_READS: std::cell::Cell<[usize; 3]> = const { std::cell::Cell::new([0; 3]) }; }

#[cfg(any(test, feature = "test-support"))]
fn record_world_traversal(index: usize) {
    WORLD_TRAVERSAL_READS.with(|reads| {
        let mut counts = reads.get();
        counts[index] += 1;
        reads.set(counts);
    });
}

#[derive(Debug)]
pub(in crate::analyzer::store) enum GoReadError {
    Cancelled,
    Store(StoreError),
}

impl From<StoreError> for GoReadError {
    fn from(error: StoreError) -> Self {
        if error.is_cancelled() {
            Self::Cancelled
        } else {
            Self::Store(error)
        }
    }
}

type GoReadResult<T> = std::result::Result<T, GoReadError>;

const MAX_WORLD_ROWS: usize = 65_536;
const MAX_MEMOIZED_WORLDS: usize = 8;

pub(super) type GoWorldMemoKey = (i64, GoBuildWorld, [u8; 32], (u64, u64));
pub(super) type GoPartialInventoryKey = (i64, i64, u32, [u8; 32], (u64, u64));

/// One immutable request-local view of the selected package graph.
#[derive(Debug)]
pub(super) struct GoBuildWorldSelection {
    pub(super) world: GoBuildWorld,
    pub(super) context_id: i64,
    placements: BTreeMap<u32, GoWorldPlacement>,
    versions: BTreeMap<i64, u32>,
    pub(super) package_members: BTreeMap<i64, Option<Vec<u32>>>,
    complete_packages: BTreeSet<i64>,
    pub(super) complete: bool,
}

impl GoBuildWorldSelection {
    pub(super) fn package_complete(&self, package_id: i64) -> bool {
        self.complete_packages.contains(&package_id)
    }

    pub(super) fn complete_package_members(&self, package_id: i64) -> Option<&[u32]> {
        self.package_members
            .get(&package_id)
            .and_then(Option::as_deref)
            .filter(|members| !members.is_empty())
    }

    fn classify_placement(&self, placement: &GoWorldPlacement) -> GoDeclaringPackage {
        if self.package_complete(placement.package_id) {
            GoDeclaringPackage::Selected(placement.package_id)
        } else {
            GoDeclaringPackage::UnattestedTestWorld
        }
    }

    pub(super) fn placement(&self, mount: u32) -> Option<&GoWorldPlacement> {
        self.placements.get(&mount)
    }

    pub(super) fn placement_for_version(&self, version: i64) -> Option<&GoWorldPlacement> {
        self.versions
            .get(&version)
            .and_then(|mount| self.placements.get(mount))
    }
}

/// Restores the enclosing world even when a nested operation exits early.
pub(super) struct GoWorldGuard<'a> {
    memo: &'a std::cell::RefCell<super::go_context::GoDefinitionContextMemo>,
    previous: Option<Arc<GoBuildWorldSelection>>,
    keep_production_inventory: bool,
    inventory_complete: &'a std::cell::RefCell<Option<bool>>,
    inventory_fragments: &'a std::cell::RefCell<HashMap<BindingFragmentId, bool>>,
    previous_complete: Option<bool>,
    previous_fragments: HashMap<BindingFragmentId, bool>,
    key: GoWorldMemoKey,
}

pub(super) struct GoPartialInventoryGuard<'a> {
    memo: &'a std::cell::RefCell<super::go_context::GoDefinitionContextMemo>,
    complete: &'a std::cell::RefCell<Option<bool>>,
    fragments: &'a std::cell::RefCell<HashMap<BindingFragmentId, bool>>,
    old_complete: Option<bool>,
    old_fragments: HashMap<BindingFragmentId, bool>,
    key: GoPartialInventoryKey,
    swapped: bool,
}
impl Drop for GoPartialInventoryGuard<'_> {
    fn drop(&mut self) {
        let mut memo = self.memo.borrow_mut();
        assert_eq!(memo.active_partial_keys.pop(), Some(self.key));
        memo.partial_inventory_depth -= 1;
        if self.swapped {
            let complete = self.complete.replace(self.old_complete);
            let fragments = self
                .fragments
                .replace(std::mem::take(&mut self.old_fragments));
            memo.put_partial_inventory(self.key, (complete, fragments));
        }
    }
}

impl Drop for GoWorldGuard<'_> {
    fn drop(&mut self) {
        let mut memo = self.memo.borrow_mut();
        assert_eq!(memo.active_world_keys.pop(), Some(self.key));
        if self.keep_production_inventory {
            memo.active_world = self.previous.take();
            return;
        }
        let complete = self.inventory_complete.replace(self.previous_complete);
        let fragments = self
            .inventory_fragments
            .replace(std::mem::take(&mut self.previous_fragments));
        memo.put_world_inventory(self.key, (complete, fragments));
        memo.active_world = self.previous.take();
    }
}

impl super::go_context::GoDefinitionContextMemo {
    fn put_partial_inventory(
        &mut self,
        key: GoPartialInventoryKey,
        value: (Option<bool>, HashMap<BindingFragmentId, bool>),
    ) {
        self.partial_inventory_order.retain(|entry| *entry != key);
        self.partial_inventory.remove(&key);
        while self.partial_inventory_order.len() >= MAX_MEMOIZED_WORLDS {
            let Some(index) = self
                .partial_inventory_order
                .iter()
                .position(|entry| !self.active_partial_keys.contains(entry))
            else {
                return;
            };
            let oldest = self
                .partial_inventory_order
                .remove(index)
                .expect("located inventory exists");
            self.partial_inventory.remove(&oldest);
        }
        self.partial_inventory.insert(key, value);
        self.partial_inventory_order.push_back(key);
    }
    fn take_partial_inventory(
        &mut self,
        key: &GoPartialInventoryKey,
    ) -> (Option<bool>, HashMap<BindingFragmentId, bool>) {
        self.partial_inventory_order.retain(|entry| entry != key);
        self.partial_inventory.remove(key).unwrap_or_default()
    }
    fn put_world_inventory(
        &mut self,
        key: GoWorldMemoKey,
        value: (Option<bool>, HashMap<BindingFragmentId, bool>),
    ) {
        self.world_inventory_order.retain(|entry| *entry != key);
        self.world_inventory.remove(&key);
        while self.world_inventory_order.len() >= MAX_MEMOIZED_WORLDS {
            let Some(index) = self.world_inventory_order.iter().position(|entry| {
                Some(*entry) != self.default_world_key && !self.active_world_keys.contains(entry)
            }) else {
                return;
            };
            let oldest = self
                .world_inventory_order
                .remove(index)
                .expect("located inventory exists");
            self.world_inventory.remove(&oldest);
        }
        self.world_inventory.insert(key, value);
        self.world_inventory_order.push_back(key);
    }
    fn take_world_inventory(
        &mut self,
        key: &GoWorldMemoKey,
    ) -> (Option<bool>, HashMap<BindingFragmentId, bool>) {
        self.world_inventory_order.retain(|entry| entry != key);
        self.world_inventory.remove(key).unwrap_or_default()
    }
}

fn classify_production_placements(
    context_id: i64,
    mount: u32,
    rows: Vec<(i64, String, i64, String, bool)>,
) -> (GoDeclaringPackage, Option<GoWorldPlacement>) {
    if rows.is_empty() {
        return (GoDeclaringPackage::Indeterminate, None);
    }
    let mut found = None;
    let mut only_nonproduction = true;
    let mut uncertain = rows.len() > 256;
    let mut incomplete = false;
    for (version, role, package, for_test, complete) in rows {
        only_nonproduction &= matches!(role.as_str(), "test" | "xtest" | "ignored");
        if !matches!(role.as_str(), "go" | "cgo" | "test" | "xtest" | "ignored") {
            uncertain = true;
        }
        if for_test.is_empty() && matches!(role.as_str(), "go" | "cgo") {
            let placement = GoWorldPlacement {
                world: GoBuildWorld::Production,
                context_id,
                package_id: package,
                mount: SelectedResolutionMountOrdinal::new(mount),
                file_version_id: Some(version),
                source_role: role,
            };
            if found.as_ref().is_some_and(|prior| prior != &placement) {
                uncertain = true;
            }
            incomplete |= !complete;
            found = Some(placement);
        }
    }
    if uncertain {
        (GoDeclaringPackage::Indeterminate, None)
    } else if let Some(placement) = found {
        let declaring = if incomplete {
            GoDeclaringPackage::Indeterminate
        } else {
            GoDeclaringPackage::Selected(placement.package_id)
        };
        (declaring, Some(placement))
    } else if only_nonproduction {
        (GoDeclaringPackage::Excluded, None)
    } else {
        (GoDeclaringPackage::Indeterminate, None)
    }
}

fn classify_missing_test_world(
    world: &GoBuildWorldSelection,
    rows: &[(i64, String, i64, String, bool)],
) -> GoDeclaringPackage {
    let open = if world.complete {
        GoDeclaringPackage::Indeterminate
    } else {
        GoDeclaringPackage::UnattestedTestWorld
    };
    if rows.is_empty()
        || rows.len() > 256
        || rows.iter().any(|(_, role, _, _, _)| {
            !matches!(role.as_str(), "go" | "cgo" | "test" | "xtest" | "ignored")
        })
    {
        return open;
    }
    let mut roles = BTreeMap::new();
    for (_, role, package, _, _) in rows {
        if roles
            .insert(*package, role)
            .is_some_and(|prior| prior != role)
        {
            return open;
        }
    }
    if rows.iter().all(|(_, role, _, _, _)| role == "ignored")
        || (world.complete
            && rows.iter().all(|(_, role, package, _, _)| {
                role == "ignored" || !world.package_members.contains_key(package)
            }))
    {
        GoDeclaringPackage::Excluded
    } else {
        open
    }
}

impl ReadySelectedResolution<'_, '_> {
    pub(super) fn go_selection<Q: crate::analyzer::store::selected_read::SelectionQuery>(
        &self,
        params: &Q::Params,
        cancellation: &CancellationToken,
    ) -> GoReadResult<Q::Answer> {
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let answer = self
            .recorded_read()
            .with_cancellation(cancellation.clone())
            .selection::<Q>(params)?;
        #[cfg(test)]
        if std::any::TypeId::of::<Q>() == std::any::TypeId::of::<GoWorldPackagePoint>() {
            CANCEL_AFTER_PACKAGE_POINT.with(|slot| {
                if let Some(token) = slot.borrow_mut().take() {
                    token.cancel();
                }
            });
        }
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        Ok(answer)
    }

    pub(super) fn go_placement_version(
        &self,
        record: &crate::analyzer::store::resolution_selection::SelectedResolutionMountRecord,
        cancellation: &CancellationToken,
    ) -> GoReadResult<Option<i64>> {
        if let Some(version) = record.file_version_id() {
            if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
                return Err(GoReadError::Cancelled);
            }
            return Ok(Some(version));
        }
        // The selected-read dispatcher cancels younger registrations when an
        // older one stops; a combined token keeps that from reaching the caller.
        let cancellation = self
            .inventory
            .selected_read_cancellation()
            .combined_with(cancellation);
        self.go_selection::<crate::analyzer::store::selected_read::queries::go::GoTransientPlacement>(&record.ordinal().get(), &cancellation)
    }
}

impl SelectedResolutionOperation<'_, '_> {
    pub(super) fn go_mount_for_path(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> GoReadResult<Option<SelectedResolutionOperationMount>> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let mount = self.mount_table().mount_for_path("go", path)?;
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        Ok(mount)
    }
}

impl ReadySelectedResolution<'_, '_> {
    pub(super) fn record_go_world_scope(&self) {
        if let Some(services) = self.read_services() {
            services.record_language_scope_read(Language::Go);
        } else if let Some(refusal) = self.read_reuse {
            refusal.record_language_scope_read(Language::Go);
        }
    }
    pub(super) fn go_production_version(
        &self,
        context_id: i64,
        version: i64,
        cancellation: &CancellationToken,
    ) -> GoReadResult<Option<GoWorldPlacement>> {
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let key = (
            (
                context_id,
                GoBuildWorld::Production,
                self.inventory.scope_identity(),
                self.inventory.staged_read_epoch(),
            ),
            version,
        );
        if let Some(cached) = self
            .go_definition_contexts
            .borrow()
            .production_versions
            .get(&key)
        {
            if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
                return Err(GoReadError::Cancelled);
            }
            return Ok(cached.clone());
        }
        let mounts = self.go_selection::<GoWorldProductionVersion>(&version, cancellation)?;
        if mounts.len() > 256 {
            return Ok(None);
        }
        let mut result: Option<GoWorldPlacement> = None;
        for mount in mounts {
            let (declaring, placement) =
                self.go_production_mount(context_id, mount, cancellation)?;
            if matches!(declaring, GoDeclaringPackage::Indeterminate) && placement.is_none() {
                return Ok(None);
            }
            if let Some(placement) = placement {
                if result.as_ref().is_some_and(|previous| {
                    previous.package_id != placement.package_id
                        || previous.source_role != placement.source_role
                }) {
                    return Ok(None);
                }
                result = Some(placement);
            }
        }
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let mut memo = self.go_definition_contexts.borrow_mut();
        if memo.production_versions.len() >= 4096 {
            memo.production_versions.clear();
        }
        memo.production_versions.insert(key, result.clone());
        Ok(result)
    }

    pub(super) fn go_world_mount(
        &self,
        world: &GoBuildWorldSelection,
        mount: u32,
        cancellation: &CancellationToken,
    ) -> GoReadResult<(GoDeclaringPackage, Option<GoWorldPlacement>)> {
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        if matches!(world.world, GoBuildWorld::Production) {
            self.go_production_mount(world.context_id, mount, cancellation)
        } else if let Some(placement) = world.placement(mount) {
            let cause = world.classify_placement(placement);
            if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
                return Err(GoReadError::Cancelled);
            }
            Ok((cause, Some(placement.clone())))
        } else {
            let rows = self
                .go_selection::<GoWorldProductionMount>(&(mount, world.context_id), cancellation)?;
            Ok((classify_missing_test_world(world, &rows), None))
        }
    }

    pub(super) fn go_production_mount(
        &self,
        context_id: i64,
        mount: u32,
        cancellation: &CancellationToken,
    ) -> GoReadResult<(GoDeclaringPackage, Option<GoWorldPlacement>)> {
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let key = (
            (
                context_id,
                GoBuildWorld::Production,
                self.inventory.scope_identity(),
                self.inventory.staged_read_epoch(),
            ),
            mount,
        );
        if let Some(cached) = self
            .go_definition_contexts
            .borrow()
            .production_placements
            .get(&key)
            .cloned()
        {
            if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
                return Err(GoReadError::Cancelled);
            }
            return Ok(cached);
        }
        let rows =
            self.go_selection::<GoWorldProductionMount>(&(mount, context_id), cancellation)?;
        let answer = classify_production_placements(context_id, mount, rows);
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let mut memo = self.go_definition_contexts.borrow_mut();
        if memo.production_placements.len() >= 4096 {
            memo.production_placements.clear();
        }
        memo.production_placements.insert(key, answer.clone());
        Ok(answer)
    }
}

impl<'a, 'b> SelectedResolutionOperation<'a, 'b> {
    pub(super) fn go_effective_cancellation(
        &self,
        cancellation: &CancellationToken,
    ) -> CancellationToken {
        self.ready
            .inventory
            .selected_read_cancellation()
            .combined_with(cancellation)
    }

    pub(super) fn enter_go_partial_inventory_scope(
        &self,
        context_id: i64,
        package_id: i64,
        mount: SelectedResolutionMountOrdinal,
    ) -> GoPartialInventoryGuard<'_> {
        let key = (
            context_id,
            package_id,
            mount.get(),
            self.ready.inventory.scope_identity(),
            self.ready.inventory.staged_read_epoch(),
        );
        let mut memo = self.ready.go_definition_contexts.borrow_mut();
        memo.partial_inventory_depth += 1;
        let reentrant = memo.active_partial_keys.contains(&key);
        memo.active_partial_keys.push(key);
        let (old_complete, old_fragments) = if reentrant {
            (None, HashMap::default())
        } else {
            let (complete, fragments) = memo.take_partial_inventory(&key);
            (
                self.ready.go_package_inventory_complete.replace(complete),
                self.ready.go_package_inventory_fragments.replace(fragments),
            )
        };
        GoPartialInventoryGuard {
            memo: &self.ready.go_definition_contexts,
            complete: &self.ready.go_package_inventory_complete,
            fragments: &self.ready.go_package_inventory_fragments,
            old_complete,
            old_fragments,
            key,
            swapped: !reentrant,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn arm_go_method_family_cancel_for_test(&self, boundary: u8) {
        assert!(matches!(boundary, 1 | 2));
        GO_METHOD_FAMILY_CANCEL_HITS.with(|hits| hits.set(0));
        GO_METHOD_FAMILY_CANCEL_BOUNDARY.with(|armed| armed.set(boundary));
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_method_family_cancel_hits_for_test(&self) -> usize {
        GO_METHOD_FAMILY_CANCEL_HITS.with(|hits| hits.get())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn go_method_family_cancel_boundary_for_test(&self, boundary: u8) {
        GO_METHOD_FAMILY_CANCEL_BOUNDARY.with(|armed| {
            if armed.get() == boundary {
                armed.set(0);
                GO_METHOD_FAMILY_CANCEL_HITS.with(|hits| hits.set(hits.get() + 1));
                self.ready.inventory.selected_read_cancellation().cancel();
            }
        });
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_selected_read_cancellation_for_test(&self) -> CancellationToken {
        self.ready.inventory.selected_read_cancellation()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reset_go_world_traversal_reads_for_test(&self) {
        WORLD_TRAVERSAL_READS.with(|reads| reads.set([0; 3]));
        crate::analyzer::store::selected_read::queries::go::reset_go_world_statement_reads_for_test(
        );
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_world_traversal_reads_for_test(&self) -> [usize; 3] {
        WORLD_TRAVERSAL_READS.with(|reads| reads.get())
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_world_unplaced_reads_for_test(&self) -> usize {
        crate::analyzer::store::selected_read::queries::go::go_world_statement_reads_for_test().0
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_world_member_reads_for_test(&self) -> usize {
        crate::analyzer::store::selected_read::queries::go::go_world_statement_reads_for_test().1
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_world_declaration_for_test(
        &self,
        context_id: i64,
        world: GoBuildWorld,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<(GoDeclaringPackage, bool)>> {
        let Some(mount) = self.mount_table().mount_for_path("go", path)? else {
            return Ok(None);
        };
        let Some(selection) =
            go_read_or!(self.select_go_world(context_id, world, cancellation), None)
        else {
            return Ok(None);
        };
        let (declaring, _) = go_read_or!(
            self.ready
                .go_world_mount(&selection, mount.ordinal().get(), cancellation),
            None
        );
        Ok(Some((declaring, selection.complete)))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_world_candidate_proof_for_test(
        &self,
        context_id: i64,
        world: GoBuildWorld,
        path: &str,
        candidate: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<(bool, bool)>> {
        use crate::analyzer::resolution::fact_source::SelectedTypedFactSource;
        let Some(mount) = self.mount_table().mount_for_path("go", path)? else {
            return Ok(None);
        };
        let Some(selection) =
            go_read_or!(self.select_go_world(context_id, world, cancellation), None)
        else {
            return Ok(None);
        };
        let _guard = self.enter_go_world(selection);
        let typed = self.ready.typed_source();
        assert_eq!(candidate.ordinal(), Some(mount.ordinal().get()));
        let sources = [candidate];
        let Some(candidates) = typed.deferred_member_participation(&sources, None, cancellation)?
        else {
            return Ok(None);
        };
        let Some(proofs) = typed.go_source_placement_proofs(&sources, cancellation)? else {
            return Ok(None);
        };
        Ok(Some((candidates[0], proofs[0])))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_world_package_sources_for_test(
        &self,
        context_id: i64,
        world: GoBuildWorld,
        path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<bool>> {
        use crate::analyzer::resolution::fact_source::SelectedTypedFactSource;
        let Some(mount) = self.mount_table().mount_for_path("go", path)? else {
            return Ok(None);
        };
        let Some(selection) =
            go_read_or!(self.select_go_world(context_id, world, cancellation), None)
        else {
            return Ok(None);
        };
        let _guard = self.enter_go_world(selection);
        let typed = self.ready.typed_source();
        let sources = [SemanticId::local(mount.ordinal().get(), 0)];
        let Some(packages) = typed.go_package_member_sources(&sources, cancellation)? else {
            return Ok(None);
        };
        Ok(Some(packages[0].is_some()))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_world_candidate_sources_for_test(
        &self,
        context_id: i64,
        world: GoBuildWorld,
        candidates: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<bool>>> {
        use crate::analyzer::resolution::fact_source::SelectedTypedFactSource;
        let Some(selection) =
            go_read_or!(self.select_go_world(context_id, world, cancellation), None)
        else {
            return Ok(None);
        };
        let _guard = self.enter_go_world(selection);
        Ok(self
            .ready
            .typed_source()
            .go_package_member_sources(candidates, cancellation)?
            .map(|packages| {
                packages
                    .into_iter()
                    .map(|members| members.is_some())
                    .collect()
            }))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_production_and_default_declaration_for_test(
        &self,
        context_id: i64,
        package_id: i64,
        path: &str,
        candidate: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<(GoDeclaringPackage, GoDeclaringPackage)>> {
        use crate::analyzer::resolution::fact_source::SelectedTypedFactSource;
        let Some(mount) = self.mount_table().mount_for_path("go", path)? else {
            return Ok(None);
        };
        if go_read_or!(
            self.go_context_selection(context_id, "go", cancellation),
            None
        )
        .is_none()
        {
            return Ok(None);
        }
        struct ActivePackageGuard<'a> {
            slot: &'a std::cell::Cell<Option<(i64, i64, Option<&'static str>)>>,
            previous: Option<(i64, i64, Option<&'static str>)>,
        }
        impl Drop for ActivePackageGuard<'_> {
            fn drop(&mut self) {
                self.slot.set(self.previous);
            }
        }
        let _active_package = ActivePackageGuard {
            slot: &self.ready.go_active_package,
            previous: self.ready.go_active_package.replace(Some((
                context_id,
                package_id,
                Some("go"),
            ))),
        };
        assert_eq!(candidate.ordinal(), Some(mount.ordinal().get()));
        let sources = [candidate];
        let typed = self.ready.typed_source();
        let Some(default) = typed.go_declaring_packages(&sources, cancellation)? else {
            return Ok(None);
        };
        let Some(selection) = go_read_or!(
            self.select_go_world(context_id, GoBuildWorld::Production, cancellation),
            None
        ) else {
            return Ok(None);
        };
        let _guard = self.enter_go_world(selection);
        let Some(production) = typed.go_declaring_packages(&sources, cancellation)? else {
            return Ok(None);
        };
        Ok(Some((production[0], default[0])))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_production_type_satisfaction_for_test(
        &self,
        context_id: i64,
        caller_path: &str,
        receiver: SemanticId,
        interface: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<crate::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction>,
    > {
        use super::go_named::GoPreparedImportContextOutcome;
        use crate::analyzer::resolution::ResolutionTypeRef;
        let GoPreparedImportContextOutcome::Ready(prepared) =
            self.go_file_import_context_with_role(context_id, caller_path, "go", cancellation)?
        else {
            return Ok(None);
        };
        let SelectedResolutionContextValidationOutcome::Ready(context) = self.prepare_context(
            prepared.context,
            cancellation,
            &SelectedResolutionContextMetrics,
        )?
        else {
            return Ok(None);
        };
        let ConcreteFactOperationBlueprintConstruction::Ready(blueprint) =
            self.ready.collect_blueprint(context, cancellation)?
        else {
            return Ok(None);
        };
        let lexical = self.ready.lexical_source();
        let typed = self.ready.typed_source();
        let session = ResolutionSession::unbounded();
        self.with_go_forward_operation(
            GoForwardOperationContext {
                blueprint: &blueprint,
                demand: prepared.demand,
                caller_path,
                lexical: &lexical,
                typed: &typed,
                cancellation,
                session: &session,
            },
            None,
            |forward| {
                Ok(Some(
                    forward
                        .go_type_satisfaction(
                            ResolutionTypeRef::new(receiver, 0),
                            interface,
                            |_| Ok(None),
                        )?
                        .outcome,
                ))
            },
        )
        .map(|flow| flow.continue_value().flatten())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_production_package_member_sources_for_test(
        &self,
        context_id: i64,
        candidate: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<SemanticId>>> {
        use crate::analyzer::resolution::fact_source::SelectedTypedFactSource;
        let Some(selection) = go_read_or!(
            self.select_go_world(context_id, GoBuildWorld::Production, cancellation),
            None
        ) else {
            return Ok(None);
        };
        let _guard = self.enter_go_world(selection);
        let typed = self.ready.typed_source();
        let Some(mut sources) = typed.go_package_member_sources(&[candidate], cancellation)? else {
            return Ok(None);
        };
        Ok(sources.pop().flatten())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_exclude_scope_mount_for_test(&self, path: &str) -> Result<()> {
        let mount = self
            .mount_table()
            .mount_for_path("go", path)?
            .expect("test mount exists");
        let ordinal = mount.ordinal().get();
        self.ready.inventory.with_owned_scope_write(|conn| {
            assert_eq!(
                conn.execute(
                    "DELETE FROM temp.selected_resolution_scope_mounts WHERE mount_ordinal=?1",
                    [ordinal]
                )?,
                1
            );
            Ok(())
        })?;
        let mut key = [0_u8; 32];
        key[..4].copy_from_slice(&ordinal.to_be_bytes());
        self.ready.inventory.note_scope_narrowed(&[key]);
        Ok(())
    }

    pub(super) fn go_world_witness(
        &self,
        context_id: i64,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> GoReadResult<(Option<GoBuildWorld>, Option<i64>)> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let world = self
            .ready
            .go_definition_contexts
            .borrow()
            .active_world
            .clone();
        let Some(world) = world.filter(|world| world.context_id == context_id) else {
            return Ok((None, None));
        };
        let (_, placement) = self
            .ready
            .go_world_mount(&world, mount.get(), cancellation)?;
        Ok((
            Some(world.world),
            placement.map(|placement| placement.package_id),
        ))
    }
}

impl GoBuildWorldSelection {
    /// Conservative retained graph weight across all internal maps and sets.
    pub(super) fn retained_weight(&self) -> usize {
        let nested_members: usize = self
            .package_members
            .values()
            .filter_map(Option::as_ref)
            .map(Vec::len)
            .sum();
        1usize
            .saturating_add(self.placements.len())
            .saturating_add(self.versions.len())
            .saturating_add(self.package_members.len())
            .saturating_add(nested_members)
            .saturating_add(self.complete_packages.len())
    }

    pub(super) fn placements(&self) -> impl Iterator<Item = (u32, &GoWorldPlacement)> {
        self.placements
            .iter()
            .map(|(&mount, placement)| (mount, placement))
    }
}

impl<'a, 'b> SelectedResolutionOperation<'a, 'b> {
    /// A world may have complete own-source publication while some selected
    /// workspace members are unmounted. That is enough for local positives but
    /// never for a complete reverse inventory.
    pub(super) fn go_world_workspace_members_complete(
        &self,
        world: &GoBuildWorldSelection,
        cancellation: &CancellationToken,
    ) -> GoReadResult<bool> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        for (&package_id, members) in &world.package_members {
            if members.is_some() {
                continue;
            }
            let rows = self.ready.go_selection::<GoWorldPackageDetails>(
                &(world.context_id, package_id),
                cancellation,
            )?;
            let [package] = rows.as_slice() else {
                return Ok(false);
            };
            if package.4 == "workspace" {
                return Ok(false);
            }
        }
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        Ok(true)
    }

    pub(super) fn enter_go_world(&self, world: Arc<GoBuildWorldSelection>) -> GoWorldGuard<'_> {
        let key = (
            world.context_id,
            world.world,
            self.ready.inventory.scope_identity(),
            self.ready.inventory.staged_read_epoch(),
        );
        let mut memo = self.ready.go_definition_contexts.borrow_mut();
        let previous = memo.active_world.replace(world);
        memo.active_world_keys.push(key);
        let keep_production_inventory = previous.is_none()
            && memo.partial_inventory_depth == 0
            && matches!(key.1, GoBuildWorld::Production);
        let (previous_complete, previous_fragments) = if keep_production_inventory {
            if memo.default_world_key != Some(key) {
                let complete = self.ready.go_package_inventory_complete.replace(None);
                let fragments = self
                    .ready
                    .go_package_inventory_fragments
                    .replace(HashMap::default());
                if let Some(old_key) = memo.default_world_key {
                    memo.put_world_inventory(old_key, (complete, fragments));
                }
                let (complete, fragments) = memo.take_world_inventory(&key);
                self.ready.go_package_inventory_complete.replace(complete);
                self.ready.go_package_inventory_fragments.replace(fragments);
                memo.default_world_key = Some(key);
            }
            (None, HashMap::default())
        } else {
            let (complete, fragments) = memo.take_world_inventory(&key);
            (
                self.ready.go_package_inventory_complete.replace(complete),
                self.ready.go_package_inventory_fragments.replace(fragments),
            )
        };
        GoWorldGuard {
            memo: &self.ready.go_definition_contexts,
            previous,
            keep_production_inventory,
            inventory_complete: &self.ready.go_package_inventory_complete,
            inventory_fragments: &self.ready.go_package_inventory_fragments,
            previous_complete,
            previous_fragments,
            key,
        }
    }

    /// Return no selection when an anchor, selected placement, import edge,
    /// or world-size bound cannot be established. A missing assignment never
    /// falls back to production.
    pub(super) fn select_go_world(
        &self,
        context_id: i64,
        world: GoBuildWorld,
        cancellation: &CancellationToken,
    ) -> GoReadResult<Option<Arc<GoBuildWorldSelection>>> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let key = (
            context_id,
            world,
            self.ready.inventory.scope_identity(),
            self.ready.inventory.staged_read_epoch(),
        );
        if matches!(world, GoBuildWorld::Production) {
            return Ok(Some(Arc::new(GoBuildWorldSelection {
                world,
                context_id,
                placements: BTreeMap::new(),
                versions: BTreeMap::new(),
                package_members: BTreeMap::new(),
                complete_packages: BTreeSet::new(),
                complete: true,
            })));
        }
        {
            let mut memo = self.ready.go_definition_contexts.borrow_mut();
            if let Some(index) = memo.worlds.iter().position(|(entry, _)| *entry == key) {
                let entry = memo.worlds.remove(index).expect("located world exists");
                let cached = Arc::clone(&entry.1);
                memo.worlds.push_back(entry);
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Err(GoReadError::Cancelled);
                }
                return Ok(Some(cached));
            }
        }
        let GoBuildWorld::Test {
            tested_ordinary_package_id,
        } = world
        else {
            unreachable!()
        };
        let anchor_rows = self.ready.go_selection::<GoWorldPackagePoint>(
            &(context_id, tested_ordinary_package_id),
            cancellation,
        )?;
        let [(anchor_path, anchor_for_test, anchor_kind)] = anchor_rows.as_slice() else {
            return Ok(None);
        };
        if !anchor_for_test.is_empty() || anchor_kind != "workspace" {
            return Ok(None);
        }
        let anchors = self
            .ready
            .go_selection::<GoWorldAnchorPoint>(&(context_id, anchor_path.clone()), cancellation)?;
        if !matches!(anchors.as_slice(), [(id, kind)] if *id == tested_ordinary_package_id && kind == "workspace")
        {
            return Ok(None);
        }
        #[cfg(any(test, feature = "test-support"))]
        record_world_traversal(0);
        let roots = self
            .ready
            .go_selection::<GoWorldTestRoots>(&(context_id, anchor_path.clone()), cancellation)?;
        if roots.is_empty() || roots.len() > MAX_WORLD_ROWS {
            return Ok(None);
        }
        let unplaced = self
            .ready
            .go_selection::<GoWorldUnplaced>(&(), cancellation)?;
        if unplaced.len() > MAX_WORLD_ROWS {
            return Ok(None);
        }
        let mut unplaced_dirs = BTreeSet::new();
        let mut unplaced_versions = BTreeSet::new();
        let Some(snapshot) = self.ready.snapshot("go") else {
            return Ok(None);
        };
        for (workspace, generation, path, version) in unplaced {
            if workspace != snapshot.workspace_id.as_str()
                || generation != snapshot.generation.get()
            {
                continue;
            }
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Err(GoReadError::Cancelled);
            }
            if let Some(parent) = std::path::Path::new(&path).parent() {
                unplaced_dirs.insert(parent.to_path_buf());
            }
            if let Some(version) = version {
                unplaced_versions.insert(version);
            }
        }
        let mut queue = VecDeque::from(roots);
        let mut visited = BTreeSet::new();
        let mut package_members = BTreeMap::new();
        let mut complete_packages = BTreeSet::new();
        let mut placements = BTreeMap::new();
        let mut versions = BTreeMap::new();
        let mut complete = true;
        let mut total = queue.len();
        while let Some(package_id) = queue.pop_front() {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Err(GoReadError::Cancelled);
            }
            if !visited.insert(package_id) {
                continue;
            }
            let rows = self
                .ready
                .go_selection::<GoWorldPackageDetails>(&(context_id, package_id), cancellation)?;
            let [package] = rows.as_slice() else {
                return Ok(None);
            };
            if !package.2.is_empty() && package.2 != *anchor_path {
                return Ok(None);
            }
            let mut package_own_complete = package.6
                && (matches!(world, GoBuildWorld::Production) || package.5 != "source_inventory");
            complete &= package_own_complete;
            #[cfg(any(test, feature = "test-support"))]
            record_world_traversal(1);
            let members = self
                .ready
                .go_selection::<GoWorldMembers>(&(context_id, package_id), cancellation)?;
            total = total.saturating_add(members.len());
            if total > MAX_WORLD_ROWS {
                return Ok(None);
            }
            let mut import_roles = BTreeSet::new();
            let mut scoped_members = (!members.is_empty() && package_own_complete).then(Vec::new);
            for (mount, version, role, path) in members {
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Err(GoReadError::Cancelled);
                }
                if std::path::Path::new(&path)
                    .parent()
                    .is_some_and(|parent| unplaced_dirs.contains(parent))
                    || unplaced_versions.contains(&version)
                {
                    package_own_complete = false;
                    complete = false;
                    scoped_members = None;
                }
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Err(GoReadError::Cancelled);
                }
                if matches!(world, GoBuildWorld::Production)
                    && matches!(role.as_str(), "test" | "xtest")
                {
                    continue;
                }
                match role.as_str() {
                    "go" | "cgo" => {
                        import_roles.insert("go");
                    }
                    "test" => {
                        import_roles.insert("test");
                    }
                    "xtest" => {
                        import_roles.insert("xtest");
                    }
                    _ => {
                        package_own_complete = false;
                        complete = false;
                        scoped_members = None;
                        continue;
                    }
                }
                let Some(mount) = mount else {
                    scoped_members = None;
                    continue;
                };
                if let Some(members) = &mut scoped_members {
                    members.push(mount);
                }
                let placement = GoWorldPlacement {
                    world,
                    context_id,
                    package_id,
                    mount: SelectedResolutionMountOrdinal::new(mount),
                    file_version_id: Some(version),
                    source_role: role,
                };
                if placements
                    .insert(mount, placement.clone())
                    .is_some_and(|old| old != placement)
                    || versions
                        .insert(version, mount)
                        .is_some_and(|old| old != mount)
                {
                    return Ok(None);
                }
            }
            if package.4 != "standard" && (package.4 != "workspace" || import_roles.is_empty()) {
                complete = false;
            }
            if package_own_complete {
                complete_packages.insert(package_id);
            }
            package_members.insert(
                package_id,
                scoped_members.filter(|members| !members.is_empty()),
            );
            #[cfg(any(test, feature = "test-support"))]
            record_world_traversal(2);
            let imports = self
                .ready
                .go_selection::<GoWorldImports>(&(context_id, package_id), cancellation)?;
            total = total.saturating_add(imports.len());
            if total > MAX_WORLD_ROWS {
                return Ok(None);
            }
            for (_, role, target, edge_complete) in imports {
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Err(GoReadError::Cancelled);
                }
                if !import_roles.contains(role.as_str()) {
                    continue;
                }
                complete &= edge_complete;
                if let Some(target) = target {
                    queue.push_back(target);
                } else {
                    complete = false;
                }
            }
        }
        let selection = Arc::new(GoBuildWorldSelection {
            world,
            context_id,
            placements,
            versions,
            package_members,
            complete_packages,
            complete,
        });
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(GoReadError::Cancelled);
        }
        let mut memo = self.ready.go_definition_contexts.borrow_mut();
        if memo.worlds.len() == MAX_MEMOIZED_WORLDS {
            memo.worlds.pop_front();
        }
        memo.worlds.push_back((key, Arc::clone(&selection)));
        Ok(Some(selection))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: production version lookup cancellation must return Cancelled rather than Unavailable"
    )]
    fn go_production_version_cancelled_is_not_memoized() {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture opens");
        };
        let selection = operation
            .select_go_world(1, GoBuildWorld::Production, &cancellation)
            .unwrap()
            .unwrap();
        let _guard = operation.enter_go_world(selection);
        assert_eq!(
            operation
                .go_selected_package_id(1, 42, "go", &cancellation)
                .unwrap(),
            None
        );
        assert_eq!(
            operation
                .ready
                .go_definition_contexts
                .borrow()
                .production_versions
                .len(),
            1
        );
        operation
            .ready
            .inventory
            .selected_read_cancellation()
            .cancel();
        assert!(matches!(
            operation.select_go_world(1, GoBuildWorld::Production, &CancellationToken::new()),
            Err(GoReadError::Cancelled)
        ));
        assert!(matches!(
            operation.go_selected_package_id(1, 42, "go", &CancellationToken::new()),
            Err(GoReadError::Cancelled)
        ));
        assert!(
            operation
                .ready
                .go_definition_contexts
                .borrow()
                .production_versions
                .len()
                == 1
        );
        drop(_guard);
        drop(operation);
        let fresh = CancellationToken::new();
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &fresh,
            )
            .unwrap()
        else {
            panic!("fresh fixture opens");
        };
        let selection = operation
            .select_go_world(1, GoBuildWorld::Production, &fresh)
            .unwrap()
            .unwrap();
        let _guard = operation.enter_go_world(selection);
        assert_eq!(
            operation
                .go_selected_package_id(1, 42, "go", &fresh)
                .unwrap(),
            None
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: a test-world package read cancelled by the selection token cannot poison admission memos"
    )]
    fn go_test_world_package_read_cancelled_does_not_poison_memos() {
        use super::super::go_named::GoCallerAdmission;
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        store.conn.execute(|conn| -> rusqlite::Result<()> {
            conn.pragma_update(None, "foreign_keys", false)?;
            conn.execute("INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(42,1,'example.test/p','p','','.',?1,1,jsonb('[]'),?1)", [[1_u8; 32]])?;
            conn.pragma_update(None, "foreign_keys", true)?;
            Ok(())
        }).unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let opening = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let open = || match store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &opening,
            )
            .unwrap()
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
            _ => panic!("fixture opens"),
        };
        let operation = open();
        let caller = CancellationToken::new();
        let rows = operation
            .ready
            .go_selection::<GoWorldPackagePoint>(&(1, 42), &caller)
            .unwrap();
        assert_eq!(rows.len(), 1, "the test-world package row must exist");
        let selected = operation.ready.inventory.selected_read_cancellation();
        CANCEL_AFTER_PACKAGE_POINT.with(|slot| *slot.borrow_mut() = Some(selected.clone()));
        assert!(matches!(
            operation.select_go_world(
                1,
                GoBuildWorld::Test {
                    tested_ordinary_package_id: 42
                },
                &caller
            ),
            Err(GoReadError::Cancelled)
        ));
        CANCEL_AFTER_PACKAGE_POINT
            .with(|slot| assert!(slot.borrow().is_none(), "package query ran"));
        assert!(matches!(
            operation
                .go_caller_admission(
                    1,
                    SelectedResolutionMountOrdinal::new(0),
                    42,
                    "test",
                    &caller
                )
                .unwrap(),
            GoCallerAdmission::Cancelled
        ));
        assert!(!caller.is_cancelled());
        assert!(operation.go_prepared_contexts.is_empty());
        assert!(operation.go_source_roles.borrow().is_empty());
        {
            let memo = operation.ready.go_definition_contexts.borrow();
            assert!(memo.worlds.is_empty());
            assert!(memo.top_level_worlds.is_empty());
        }
        drop(operation);
        let fresh_opening = CancellationToken::new();
        let SelectedResolutionOperationOpenOutcome::Ready(fresh) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &fresh_opening,
            )
            .unwrap()
        else {
            panic!("fresh fixture opens");
        };
        assert!(
            fresh
                .select_go_world(1, GoBuildWorld::Production, &caller)
                .unwrap()
                .is_some()
        );
        assert!(fresh.go_prepared_contexts.is_empty());
        assert!(fresh.go_source_roles.borrow().is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: a cancelled Go forward admission never runs its callback"
    )]
    fn go_forward_separate_tokens_stop_before_callback() {
        use super::super::go_demand::GoForwardStop;
        use super::super::go_named::GoDemandContext;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let selection_token = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &selection_token,
            )
            .unwrap()
        else {
            panic!("fixture opens");
        };
        let lexical = operation.ready.lexical_source();
        let typed = operation.ready.typed_source();
        let blueprint = super::super::blueprint_api_boundary_tests::ForeignBlueprint;
        let counter = AtomicUsize::new(0);
        let demand = || GoDemandContext {
            context_id: 1,
            world: None,
            caller_package_id: None,
            import_packages: HashMap::default(),
            context_completions: HashMap::default(),
            import_name_completions: HashMap::default(),
            modeled_imports: HashMap::default(),
        };
        let bounded = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let unbounded = ResolutionSession::unbounded();
        let call = |session: &ResolutionSession, token: &CancellationToken, path: &str| {
            operation.with_go_forward_operation(
                GoForwardOperationContext {
                    blueprint: &blueprint,
                    demand: demand(),
                    caller_path: path,
                    lexical: &lexical,
                    typed: &typed,
                    cancellation: token,
                    session,
                },
                None,
                |_| {
                    counter.fetch_add(1, Ordering::Relaxed);
                    Ok(42)
                },
            )
        };
        let caller_cancelled = CancellationToken::new();
        caller_cancelled.cancel();
        for session in [&bounded, &unbounded] {
            assert!(matches!(
                call(session, &caller_cancelled, "fixture.go").unwrap(),
                std::ops::ControlFlow::Break(GoForwardStop::Cancelled(_))
            ));
            let live = CancellationToken::new();
            assert!(matches!(
                call(session, &live, "not-mounted.go").unwrap(),
                std::ops::ControlFlow::Break(GoForwardStop::Unavailable)
            ));
            let error = call(session, &live, "fixture.go").unwrap_err();
            assert!(error.to_string().contains("different solver"), "{error}");
            assert!(!live.is_cancelled());
        }
        operation
            .ready
            .inventory
            .selected_read_cancellation()
            .cancel();
        let live = CancellationToken::new();
        for session in [&bounded, &unbounded] {
            assert!(matches!(
                call(session, &live, "fixture.go").unwrap(),
                std::ops::ControlFlow::Break(GoForwardStop::Cancelled(_))
            ));
        }
        assert!(!live.is_cancelled());
        assert_eq!(counter.load(Ordering::Relaxed), 0);
        assert!(
            operation
                .ready
                .go_definition_contexts
                .borrow()
                .active_world
                .is_none()
        );
        assert!(
            operation
                .ready
                .go_definition_contexts
                .borrow()
                .production_versions
                .is_empty()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: unavailable subjects do not satisfy an empty interface"
    )]
    fn empty_interface_rejects_unknown_and_excluded_world_subjects() {
        use crate::analyzer::resolution::ResolutionTypeRef;
        use crate::analyzer::resolution::fact_resolution::{
            FactResolutionOperation, go_methods::GoMethodSatisfaction,
        };
        use crate::analyzer::resolution::fact_source::SelectedTypedFactSource;
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture opens");
        };
        operation.initialize_go_base_profile(&[0; 32]);
        let subject = SemanticId::local(0, 0);
        let interface = SemanticId::local(0, 1);
        for (world, expected) in [
            (GoBuildWorld::Production, GoDeclaringPackage::Indeterminate),
            (
                GoBuildWorld::Test {
                    tested_ordinary_package_id: 7,
                },
                GoDeclaringPackage::Indeterminate,
            ),
        ] {
            let selection = Arc::new(GoBuildWorldSelection {
                world,
                context_id: 1,
                placements: BTreeMap::new(),
                versions: BTreeMap::new(),
                package_members: BTreeMap::new(),
                complete_packages: BTreeSet::new(),
                complete: true,
            });
            let _guard = operation.enter_go_world(selection);
            let lexical = operation.ready.lexical_source();
            let typed = operation.ready.typed_source();
            assert_eq!(
                typed
                    .go_declaring_packages(&[subject], &cancellation)
                    .unwrap(),
                Some(vec![expected])
            );
            let mut evaluator = FactResolutionOperation::new(&lexical, &typed, &cancellation);
            let answer = evaluator
                .go_type_satisfaction(ResolutionTypeRef::new(subject, 0), interface, |_| Ok(None))
                .unwrap();
            assert_eq!(
                answer.outcome,
                GoMethodSatisfaction::Inconclusive("Go build world is unavailable")
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: production placement completeness is scoped to the requested file"
    )]
    fn production_placement_only_uses_its_own_rows() {
        assert_eq!(
            classify_production_placements(1, 3, vec![]).0,
            GoDeclaringPackage::Indeterminate
        );
        let ordinary = (10, "go".to_owned(), 7, String::new(), true);
        let duplicate_test = (10, "go".to_owned(), 8, "p".to_owned(), false);
        assert_eq!(
            classify_production_placements(1, 3, vec![duplicate_test.clone()]).0,
            GoDeclaringPackage::Indeterminate
        );
        let (declaring, placement) =
            classify_production_placements(1, 3, vec![ordinary.clone(), duplicate_test]);
        assert_eq!(declaring, GoDeclaringPackage::Selected(7));
        assert_eq!(placement.unwrap().package_id, 7);
        assert_eq!(
            classify_production_placements(1, 4, vec![(11, "test".into(), 8, "p".into(), true)]).0,
            GoDeclaringPackage::Excluded
        );
        assert_eq!(
            classify_production_placements(1, 3, vec![(10, "go".into(), 7, String::new(), false)])
                .0,
            GoDeclaringPackage::Indeterminate
        );
        assert_eq!(
            classify_production_placements(
                1,
                3,
                vec![ordinary, (10, "unknown".into(), 8, String::new(), true)]
            )
            .0,
            GoDeclaringPackage::Indeterminate
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21396: an incomplete Go world cannot certify package inclusion or exclusion"
    )]
    fn incomplete_world_keeps_existing_and_missing_placements_open() {
        let world = GoBuildWorld::Test {
            tested_ordinary_package_id: 7,
        };
        let placement = GoWorldPlacement {
            world,
            context_id: 1,
            package_id: 8,
            mount: SelectedResolutionMountOrdinal::new(4),
            file_version_id: Some(9),
            source_role: "go".into(),
        };
        let mut selection = GoBuildWorldSelection {
            world,
            context_id: 1,
            placements: BTreeMap::from([(4, placement)]),
            versions: BTreeMap::from([(9, 4)]),
            package_members: BTreeMap::from([(8, None)]),
            complete_packages: BTreeSet::new(),
            complete: false,
        };
        assert_eq!(
            classify_missing_test_world(&selection, &[]),
            GoDeclaringPackage::UnattestedTestWorld
        );
        assert_eq!(
            selection.classify_placement(selection.placement(4).unwrap()),
            GoDeclaringPackage::UnattestedTestWorld
        );
        selection.complete_packages.insert(8);
        selection.package_members.insert(8, Some(vec![4]));
        assert_eq!(
            selection.classify_placement(selection.placement(4).unwrap()),
            GoDeclaringPackage::Selected(8)
        );
        assert_eq!(selection.complete_package_members(8), Some(&[4][..]));
        selection.complete = true;
        assert_eq!(
            classify_missing_test_world(&selection, &[]),
            GoDeclaringPackage::Indeterminate
        );
        assert_eq!(
            classify_missing_test_world(
                &selection,
                &[(9, "ignored".into(), 8, String::new(), true)]
            ),
            GoDeclaringPackage::Excluded
        );
        assert_eq!(
            classify_missing_test_world(&selection, &[(9, "go".into(), 10, String::new(), true)]),
            GoDeclaringPackage::Excluded
        );
    }

    pub(in super::super) fn with_go_read_fixture(
        run: impl FnOnce(&SelectedResolutionOperation<'_, '_>),
    ) {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture opens");
        };

        run(&operation);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: a zero-row alias scan could finish successfully after cancellation"
    )]
    fn go_cancel_after_empty_alias_scan() {
        with_go_read_fixture(|operation| {
            let caller = CancellationToken::new();
            CANCEL_AFTER_ALIAS_SCAN.with(|slot| *slot.borrow_mut() = Some(caller.clone()));
            let scan = operation
                .go_forward_empty_interface_scan(1, "go", &caller, &ResolutionSession::unbounded())
                .unwrap();
            assert!(caller.is_cancelled(), "alias scan reached its end");
            assert!(!scan.complete);
            assert!(
                scan.open_reasons
                    .contains(&"forward inline interface alias scan was stopped")
            );
            assert!(scan.open_reasons.contains(&"hierarchy request cancelled"));
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: a stopped provider read silently truncated the discovery scope"
    )]
    fn go_cancel_provider_scope() {
        use super::super::demand_closure::SourceScope;
        let caller = SelectedResolutionMountOrdinal::new(0);
        let provider = SelectedResolutionMountOrdinal::new(1);
        let mut reads = [Ok(Some(vec![provider])), Ok(None), Ok(Some(vec![]))].into_iter();
        let scope =
            super::super::go_demand::provider_scope([caller].into_iter().collect(), &mut reads)
                .unwrap();
        assert_eq!(reads.len(), 1);
        assert!(matches!(scope, SourceScope::Cancelled(_)));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: selected mount misses and persisted placements ignored cancellation"
    )]
    fn go_cancel_mount_and_placement() {
        with_go_read_fixture(|operation| {
            let caller = CancellationToken::new();
            let mount = operation
                .go_mount_for_path("fixture.go", &caller)
                .unwrap()
                .unwrap();
            let record = operation
                .ready
                .inventory
                .mount_record_by_ordinal(mount.ordinal())
                .unwrap();
            assert!(
                operation
                    .ready
                    .go_placement_version(&record, &caller)
                    .unwrap()
                    .is_some()
            );
            assert!(
                operation
                    .go_mount_for_path("missing.go", &caller)
                    .unwrap()
                    .is_none()
            );
            let check = |token: &CancellationToken| {
                assert!(matches!(
                    operation.go_mount_for_path("missing.go", token),
                    Err(GoReadError::Cancelled)
                ));
                assert!(matches!(
                    operation.ready.go_placement_version(&record, token),
                    Err(GoReadError::Cancelled)
                ));
            };
            let stopped = CancellationToken::new();
            stopped.cancel();
            check(&stopped);
            operation
                .ready
                .inventory
                .selected_read_cancellation()
                .cancel();
            check(&caller);
            assert!(!caller.is_cancelled());
        });
    }
    struct CancelGuard;
    impl Drop for CancelGuard {
        fn drop(&mut self) {
            CANCEL_POINT.set(None);
        }
    }
    fn arm(point: &'static str, token: &CancellationToken) -> CancelGuard {
        CANCEL_POINT.set(Some((point, token.clone())));
        CancelGuard
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: graph exclusion reported an absent revision as unplaced after cancellation"
    )]
    fn go_late_stop_graph() {
        with_go_read_fixture(|op| {
            let token = CancellationToken::new();
            let read = || {
                op.go_graph_file_exclusion_for_domain(
                    &[0; 32],
                    "missing.go",
                    Some(1),
                    None,
                    None,
                    &token,
                )
            };
            assert!(matches!(
                read().unwrap(),
                super::super::graph_stage::GraphFileSkipReason::Unplaced
            ));
            let _guard = arm("graph", &token);
            let answer = read();
            assert!(token.is_cancelled());
            assert!(answer.unwrap_err().is_cancelled());
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: import batch continued to selected rows after an interrupted empty binding scan"
    )]
    fn go_late_stop_imports() {
        with_go_read_fixture(|op| {
            let token = CancellationToken::new();
            let ordinal = op
                .go_mount_for_path("fixture.go", &token)
                .unwrap()
                .unwrap()
                .ordinal();
            let authority =
                super::super::go_named::GoImportAuthority::new(ordinal, 1, 1, "go", (None, None));
            let files = [(ordinal, 1, "go", authority)];
            let read = |token| op.load_go_import_inputs(1, &files, token).unwrap();
            let before = op.go_import_batch_reads_for_test();
            let _guard = arm("imports", &token);
            let answer = read(&token);
            assert!(token.is_cancelled());
            assert!(!answer);
            assert!(op.go_import_inputs.borrow().is_empty());
            assert_eq!(before, op.go_import_batch_reads_for_test());
            assert!(read(&CancellationToken::new()));
            assert!(!op.go_import_inputs.borrow().is_empty());
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: subtype answers omitted a terminal stop after the last read"
    )]
    fn go_late_stop_hierarchy() {
        with_go_read_fixture(|op| {
            let token = CancellationToken::new();
            let read = || {
                op.go_direct_subtypes(
                    1,
                    "go",
                    SemanticId::local(0, 0),
                    &token,
                    &ResolutionSession::unbounded(),
                )
                .unwrap()
            };
            let control = read();
            let terminal = super::super::go_hierarchy::GO_HIERARCHY_TERMINAL_STOP_REASON;
            assert!(!control.open_reasons.contains(&terminal));
            let _guard = arm("hierarchy", &token);
            let answer = read();
            assert!(token.is_cancelled());
            assert!(answer.open_reasons.contains(&terminal));
            assert!(answer.open_reasons.contains(&"hierarchy request cancelled"));
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: target keys reported an empty result after cancellation during hydration"
    )]
    fn go_late_stop_keys() {
        use super::super::native_units::GoTargetKeys;
        use brokk_bifrost_core::analyzer::model::{CodeUnitType, ProjectFile};
        with_go_read_fixture(|op| {
            let token = CancellationToken::new();
            let ordinal = op
                .go_mount_for_path("fixture.go", &token)
                .unwrap()
                .unwrap()
                .ordinal();
            let target = CodeUnit::new(
                ProjectFile::new(op.ready.project.root(), "fixture.go"),
                CodeUnitType::Function,
                "p",
                "missing",
            );
            let read = || {
                op.ready
                    .go_target_keys_for_test(
                        ordinal,
                        &target,
                        &token,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap()
            };
            assert!(matches!(read(),GoTargetKeys::Keys(keys) if keys.is_empty()));
            let _guard = arm("keys", &token);
            let answer = read();
            assert!(token.is_cancelled());
            assert!(matches!(answer, GoTargetKeys::Stopped));
        });
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: reverse placement publication miss hid a cancellation"
    )]
    fn go_late_stop_reverse() {
        use crate::analyzer::store::{
            WorkspaceFileRow,
            resolution_publication::{ResolutionContentInput, ResolutionContentPublicationOutcome},
            resolution_selection::{
                SelectedResolutionContentMountRequest, SelectedResolutionLanguage,
                SelectedResolutionOverlayMask, tests::qualifier_completion_gap_fixture,
            },
        };
        use brokk_bifrost_core::analyzer::model::{CodeUnitType, ProjectFile};
        use brokk_bifrost_resolution::operation::go::GoReverseCandidateOutcome;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let setup = CancellationToken::new();
        let path = "new.go";
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(
            git2::Oid::from_str("0000000000000000000000000000000000000001").unwrap(),
            "go",
        );
        let input = ResolutionContentInput::Parsed {
            key: key.clone(),
            semantic_language: Language::Go,
        };
        let ResolutionContentPublicationOutcome::Ready(receipt) = store
            .admit_cached_selected_content(&snapshots["go"], path, &key, &input, &setup)
            .unwrap()
        else {
            panic!("fixture content admits")
        };
        let content = SelectedResolutionContentMountRequest::new(
            receipt.witness().clone(),
            WorkspaceFileRow {
                rel_path: path.to_owned(),
                blob_oid: key.oid,
                decision: None,
            },
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .with_counterfactual_base_content_digest([1; 32]);
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let masks = [SelectedResolutionOverlayMask::replacement("go", path)];
        let outcome = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project, &workspace, &snapshots, &languages, &masks,
                )
                .with_content_mounts(vec![content])
                .with_go_summaries_ready(),
                &setup,
            )
            .unwrap();
        let SelectedResolutionOperationOpenOutcome::Ready(op) = outcome else {
            panic!("overlay opens {outcome:?}")
        };
        let target = CodeUnit::new(
            ProjectFile::new(root.path(), path),
            CodeUnitType::Function,
            "p",
            "missing",
        );
        let token = CancellationToken::new();
        let read = || {
            op.go_reverse_candidate_sites(&target, 1, false, &[0; 32], &token)
                .unwrap()
        };
        assert!(matches!(read(), GoReverseCandidateOutcome::Unavailable(_)));
        let _guard = arm("reverse", &token);
        let answer = read();
        assert!(token.is_cancelled());
        assert!(matches!(answer, GoReverseCandidateOutcome::Cancelled));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: Go selection memoized absence after cancellation"
    )]
    fn go_late_stop_selection() {
        with_go_read_fixture(|op| {
            let token = CancellationToken::new();
            assert!(op.go_context_selection(1, "go", &token).unwrap().is_none());
            let _guard = arm("selection", &token);
            assert!(matches!(
                op.go_context_selection(2, "go", &token),
                Err(GoReadError::Cancelled)
            ));
            assert!(
                !op.go_context_selections
                    .borrow()
                    .contains_key(&(2, "go".into()))
            );
            assert!(
                op.go_hierarchy_selection_coverage(1, "go", &token)
                    .is_err_and(|error| error.is_cancelled())
            );
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: Go definition binding memoized absence after cancellation"
    )]
    fn go_late_stop_bind_context() {
        use crate::analyzer::store::resolution_typed::GoDefinitionContextBinder;
        with_go_read_fixture(|op| {
            op.initialize_go_base_profile(&[0; 32]);
            let token = CancellationToken::new();
            let ordinal = op
                .go_mount_for_path("fixture.go", &token)
                .unwrap()
                .unwrap()
                .ordinal();
            let read = |token: &CancellationToken| {
                op.ready.bind_context(ordinal, "fixture.go", &[], token)
            };
            // A cancelled lookup must leave the slot empty so a retry reaches SQL again.
            for _ in 0..2 {
                let stop = CancellationToken::new();
                let _guard = arm("bind", &stop);
                assert!(matches!(read(&stop), Err(GoReadError::Cancelled)));
            }
            assert!(read(&token).unwrap().is_none());
            let _guard = arm("bind", &token);
            assert!(read(&token).unwrap().is_none());
            assert!(!token.is_cancelled());
        });
    }

    fn with_go_publication(run: impl FnOnce(&SelectedResolutionOperation<'_, '_>)) {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        store.conn.execute(|conn| {
            conn.execute(
                "INSERT INTO go_context_selections
                 SELECT 1, workspace_id, lang, generation, zeroblob(32), '', '', zeroblob(32), ?1
                 FROM workspace_heads",
                [crate::analyzer::store::go_package_context::derivation_identity()],
            )
            .unwrap();
            conn.execute_batch(
                "INSERT INTO go_context_publications
                 SELECT 1, 1, workspace_id, lang, generation, revision, NULL,
                        zeroblob(32), zeroblob(32), 1, jsonb('[]')
                 FROM workspace_heads;
                 INSERT INTO go_package_instances(
                     package_id, context_id, tool_import_path, package_name, for_test,
                     provider_directory, provider_digest, complete, gaps, unit_key
                 ) VALUES
                     (1, 1, 'example.test/pkg', 'pkg', '', '', zeroblob(32), 1, jsonb('[]'),
                      CAST(zeroblob(31)||x'01' AS BLOB)),
                     (2, 1, 'example.test/empty', 'empty', '', '', zeroblob(32), 1, jsonb('[]'),
                      CAST(zeroblob(31)||x'02' AS BLOB));
                 INSERT INTO go_package_files VALUES(1, 'go', 'fixture.go');",
            )
            .unwrap();
        });
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [
            crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
                "go",
                Language::Go,
            ),
        ];
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture opens");
        };

        run(&operation);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22521: package inventory returned after a late stop")]
    fn go_late_stop_inventory() {
        with_go_publication(|op| {
            let token = CancellationToken::new();
            let ordinal = op
                .go_mount_for_path("fixture.go", &token)
                .unwrap()
                .unwrap()
                .ordinal();
            let record = op.ready.inventory.mount_record_by_ordinal(ordinal).unwrap();
            let read = || {
                op.go_package_inventory_for_selected_package(1, 2, &record, &token)
                    .unwrap()
            };
            assert!(read().is_some());
            let _guard = arm("inventory", &token);
            assert!(read().is_none());
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22521: Go coverage and dot import reads reported finished answers after cancellation"
    )]
    fn go_late_stop_coverage_and_dot_targets() {
        use super::super::go_context::{GoDotImportContext, GoHierarchySelectionCoverage};
        with_go_publication(|op| {
            op.initialize_go_base_profile(&[0; 32]);
            let token = CancellationToken::new();
            let coverage = || op.go_hierarchy_selection_coverage(1, "go", &token);
            assert!(matches!(
                coverage().unwrap(),
                GoHierarchySelectionCoverage::Workspace
            ));
            let _guard = arm("coverage", &token);
            assert!(coverage().is_err_and(|error| error.is_cancelled()));
            let token = CancellationToken::new();
            let dot = || {
                op.go_dot_import_context(1, "fixture.go", "go", &token)
                    .unwrap()
            };
            assert!(matches!(dot(), GoDotImportContext::Ready { .. }));
            let _guard = arm("dot-targets", &token);
            assert!(matches!(dot(), GoDotImportContext::Cancelled));
        });
    }
}
