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
    static CANCEL_AFTER_PACKAGE_POINT: std::cell::RefCell<Option<CancellationToken>> = const { std::cell::RefCell::new(None) };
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
        if self.go_context_selection(context_id, "go")?.is_none() {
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
mod tests {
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
}
