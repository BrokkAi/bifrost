//! Bounded strong leases for exact semantic allocations.
//!
//! A lease is deliberately not an artifact cache. It preserves the exact
//! allocation that produced pointer-scoped semantic handles while ordinary
//! provider lookup continues to derive and validate the current artifact key.

use brokk_bifrost_core::execution_memory_budget::{
    ExecutionMemoryBudget, MemoryBudgetExceeded, MemoryReservation,
};
use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::mem::size_of;
#[cfg(any(test, feature = "test-support"))]
use std::sync::MutexGuard;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use brokk_bifrost_core::analyzer::model::ProjectFile;

use crate::analyzer::semantic::ids::StableDigest;

use crate::analyzer::semantic::ir::SemanticArtifact;

use crate::analyzer::semantic::service::{
    artifact_base_retained_bytes, artifact_exclusive_retained_bytes,
};

const ARC_HEADER_BYTES: usize = 2 * size_of::<usize>();
const ALLOCATION_HEADER_BYTES: usize = 2 * size_of::<usize>();
// One vector slot plus a conservatively sparse hash-map bucket and its index
// vector. Hashbrown's exact control layout is private, so reserve four extra
// machine words for control bytes and allocator slack.
const LEASE_INDEX_BYTES: usize = size_of::<SemanticArtifactLease>()
    + size_of::<StableDigest>()
    + size_of::<Vec<usize>>()
    + size_of::<usize>()
    + ALLOCATION_HEADER_BYTES
    + 4 * size_of::<usize>();
// Allow the sparsest allocated hash table (four buckets for its first owner),
// including controls and alignment. Owner payloads are counted separately.
const OWNER_INDEX_BYTES: usize = 4 * (size_of::<(usize, RetainedOwner)>() + 1) + 16;
#[doc(hidden)]
pub const LEASE_STORAGE_BASE_BYTES: usize = ARC_HEADER_BYTES
    + size_of::<LeaseState>()
    + size_of::<Vec<SemanticArtifactLease>>()
    + size_of::<HashMap<StableDigest, Vec<usize>>>()
    + 2 * ALLOCATION_HEADER_BYTES;

/// One exact artifact allocation and its project-file identity.
///
/// Distinct allocations with equal semantic keys remain distinct leases:
/// semantic handles are allocation-scoped, so key equality cannot substitute
/// for pointer identity.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct SemanticArtifactLease {
    #[doc(hidden)]
    pub file: ProjectFile,
    #[doc(hidden)]
    pub artifact: Arc<SemanticArtifact>,
}

impl SemanticArtifactLease {
    #[doc(hidden)]
    pub fn new(file: ProjectFile, artifact: Arc<SemanticArtifact>) -> Self {
        Self { file, artifact }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn file(&self) -> &ProjectFile {
        &self.file
    }

    #[doc(hidden)]
    pub const fn artifact(&self) -> &Arc<SemanticArtifact> {
        &self.artifact
    }

    /// Bytes of this one lease entry: the artifact's own allocation (never the
    /// shared base or a retained arena child, which are separate allocations
    /// charged once by identity) plus its file and index bookkeeping.
    fn retained_bytes(&self) -> Result<usize, SemanticArtifactLeaseError> {
        entry_retained_bytes(&self.file, &self.artifact)
    }
}

/// Everything one artifact keeps alive, as separately accounted allocations.
///
/// An allocation is identified by its address: an artifact by its `Arc`
/// pointer and a shared base container by its own. An identity is meaningful
/// only while some lease storage layer holds the allocation; every entry holds
/// a strong `Arc` of what it names, so no address can be reused while an entry
/// with that address exists.
struct ArtifactPieces {
    /// The artifact itself and every retained candidate arena child, each at
    /// its exclusive bytes.
    artifacts: Vec<Arc<SemanticArtifact>>,
    /// Shared base containers, once each however many artifacts reach them.
    owners: Vec<RetainedOwner>,
}

/// The distinct allocations `artifact` keeps alive. The walk is iterative and
/// bounded by the candidate arena chain and the projection's native artifact,
/// never by the number of leases.
/// One iterative allocation walk shared by admission and ownership telemetry.
fn retained_artifacts<'a>(
    artifacts: impl IntoIterator<Item = &'a Arc<SemanticArtifact>>,
) -> Vec<Arc<SemanticArtifact>> {
    let mut seen = std::collections::HashSet::new();
    let mut pending: Vec<_> = artifacts.into_iter().cloned().collect();
    let mut retained = Vec::new();
    while let Some(artifact) = pending.pop() {
        if !seen.insert(Arc::as_ptr(&artifact) as usize) {
            continue;
        }
        artifact.for_each_retained_candidate_arena(|arena| pending.push(Arc::clone(arena)));
        // Projections keep their native artifact, which owns the shared base.
        if let Some(native) = artifact.shared_ownership_base() {
            pending.push(Arc::clone(native));
        }
        retained.push(artifact);
    }
    retained
}

fn artifact_pieces(
    artifact: &Arc<SemanticArtifact>,
) -> Result<ArtifactPieces, SemanticArtifactLeaseError> {
    let mut pieces = ArtifactPieces {
        artifacts: Vec::new(),
        owners: Vec::new(),
    };
    for next in retained_artifacts([artifact]) {
        if let Some(base) = next.base_allocation()
            && !pieces
                .owners
                .iter()
                .any(|owner| owner.identity() == Arc::as_ptr(base).cast::<()>() as usize)
        {
            pieces.owners.push(RetainedOwner {
                allocation: Arc::clone(base) as Arc<dyn Any + Send + Sync>,
                bytes: usize::try_from(if base.pin().is_some() {
                    0
                } else {
                    artifact_base_retained_bytes(base)
                })
                .map_err(|_| SemanticArtifactLeaseError::RetainedBytesOverflow)?,
                kind: OwnerKind::Base,
            });
        }
        pieces.artifacts.push(next);
    }
    Ok(pieces)
}

fn entry_retained_bytes(
    file: &ProjectFile,
    artifact: &SemanticArtifact,
) -> Result<usize, SemanticArtifactLeaseError> {
    let mut native = artifact;
    while let Some(base) = native.shared_ownership_base() {
        native = base;
    }
    // A guarded arena over an unpinned base may charge its whole standalone
    // weight. Keep today's conservative lane overcount until that ownership
    // is split; only a separately pinned base proves the exclusive split.
    let resident_exclusive = artifact.charge.is_charged()
        && native
            .base_allocation()
            .is_some_and(|base| base.pin().is_some());
    let retained = usize::try_from(if resident_exclusive {
        0
    } else {
        artifact_exclusive_retained_bytes(artifact)
    })
    .map_err(|_| SemanticArtifactLeaseError::RetainedBytesOverflow)?;
    [
        file.retained_bytes(),
        2 * ALLOCATION_HEADER_BYTES,
        artifact.key().path().as_str().len(),
        artifact.key().adapter().name().len(),
        ARC_HEADER_BYTES,
        LEASE_INDEX_BYTES,
    ]
    .into_iter()
    .try_fold(retained, |total, bytes| {
        total
            .checked_add(bytes)
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)
    })
}

/// A refused resident admission is not a deterministic property of the source.
#[doc(hidden)]
pub fn artifact_resident_refused(artifact: &Arc<SemanticArtifact>) -> bool {
    retained_artifacts([artifact])
        .iter()
        .any(|artifact| artifact.charge.resident_refused())
}

/// Query-lane bytes for one lease: bookkeeping and reachable payload without
/// a proven resident owner. Candidate arenas and shared base containers count
/// once each by allocation identity.
#[doc(hidden)]
pub fn retained_artifact_bytes(
    file: &ProjectFile,
    artifact: &Arc<SemanticArtifact>,
) -> Result<usize, SemanticArtifactLeaseError> {
    let pieces = artifact_pieces(artifact)?;
    let mut total = 0usize;
    for piece in &pieces.artifacts {
        total = total
            .checked_add(entry_retained_bytes(file, piece)?)
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)?;
    }
    for owner in &pieces.owners {
        total = total
            .checked_add(owner.retained_bytes()?)
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)?;
    }
    Ok(total)
}

#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct LeaseStorage {
    memory: Vec<Arc<AllocationMemory>>,
    memory_header: Option<Arc<MemoryReservation>>,
    leases: Vec<SemanticArtifactLease>,
    indices_by_key: HashMap<StableDigest, Vec<usize>>,
    entry_retained_bytes: usize,
    // Strong allocation pins for retained-memory accounting, not answer lookup.
    owners: HashMap<usize, RetainedOwner>,
}

/// Why an owner is retained. A `Base` owner is a shared artifact base container
/// reachable from a retained artifact, so it is derived from the retained
/// artifacts and recomputed whenever they change; an `Explicit` owner was
/// retained by a caller for a proven row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerKind {
    Explicit,
    Base,
}

/// Accounting-only strong owner. This never serves a semantic answer.
#[derive(Clone)]
struct RetainedOwner {
    allocation: Arc<dyn Any + Send + Sync>,
    bytes: usize,
    kind: OwnerKind,
}
impl fmt::Debug for RetainedOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedOwner")
            .field("bytes", &self.bytes)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl RetainedOwner {
    fn identity(&self) -> usize {
        Arc::as_ptr(&self.allocation).cast::<()>() as usize
    }
    fn retained_bytes(&self) -> Result<usize, SemanticArtifactLeaseError> {
        self.bytes
            .checked_add(OWNER_INDEX_BYTES)
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)
    }
}

impl LeaseStorage {
    fn len(&self) -> usize {
        self.leases.len()
    }

    fn is_empty(&self) -> bool {
        self.leases.is_empty() && self.owners.is_empty()
    }

    /// Whether this layer holds the owner at `identity`. The identity belongs to
    /// an allocation the caller holds, and each entry here holds its own `Arc`,
    /// so a hit can only be that same allocation.
    fn holds_owner(&self, identity: usize) -> bool {
        self.owners.get(&identity).is_some_and(|held| {
            debug_assert_eq!(
                held.identity(),
                identity,
                "an owner entry is keyed by the address of the allocation it holds"
            );
            true
        })
    }

    fn insert_owner(&mut self, owner: RetainedOwner) -> Result<bool, SemanticArtifactLeaseError> {
        let identity = owner.identity();
        if self.holds_owner(identity) {
            return Ok(false);
        }
        let bytes = owner.retained_bytes()?;
        let total = self
            .entry_retained_bytes
            .checked_add(bytes)
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)?;
        self.owners.insert(identity, owner);
        self.entry_retained_bytes = total;
        Ok(true)
    }

    fn contains_artifact(&self, artifact: &Arc<SemanticArtifact>) -> bool {
        self.indices_by_key
            .get(&artifact.key().fingerprint())
            .is_some_and(|indices| {
                indices.iter().any(|index| {
                    Arc::ptr_eq(
                        self.leases
                            .get(*index)
                            .expect("semantic lease key index is in bounds")
                            .artifact(),
                        artifact,
                    )
                })
            })
    }

    fn retained_bytes(&self) -> usize {
        reported_retained_bytes([self])
    }

    /// Retain `lease` and, in this layer only, every allocation it keeps alive:
    /// retained arena children as entries of the same file and the shared base
    /// as an owner, each charged once however many leases reach it.
    ///
    /// What the artifact reaches is walked on every call and each allocation is
    /// looked up by its own identity, never skipped because the artifact itself
    /// is held: a candidate arena can attach to an artifact after it was first
    /// retained, and a later call must charge it. Returns whether anything new
    /// was retained.
    #[doc(hidden)]
    pub fn try_insert(
        &mut self,
        lease: SemanticArtifactLease,
    ) -> Result<bool, SemanticArtifactLeaseError> {
        let pieces = artifact_pieces(lease.artifact())?;
        let mut inserted = false;
        for piece in pieces.artifacts {
            inserted |= self.insert_entry(SemanticArtifactLease::new(lease.file.clone(), piece))?;
        }
        for owner in pieces.owners {
            inserted |= self.insert_owner(owner)?;
        }
        Ok(inserted)
    }

    /// Insert exactly this entry at its exclusive bytes. Shared allocations it
    /// reaches are charged by their own owners.
    fn insert_entry(
        &mut self,
        lease: SemanticArtifactLease,
    ) -> Result<bool, SemanticArtifactLeaseError> {
        if self.contains_artifact(lease.artifact()) {
            return Ok(false);
        }
        let entry_retained_bytes = lease.retained_bytes()?;
        let next_retained_bytes = self
            .entry_retained_bytes
            .checked_add(entry_retained_bytes)
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)?;
        let key = lease.artifact().key().fingerprint();
        let index = self.leases.len();
        self.entry_retained_bytes = next_retained_bytes;
        self.leases.push(lease);
        self.indices_by_key.entry(key).or_default().push(index);
        Ok(true)
    }

    /// Remove the leases of `file` and recompute what the remaining leases reach.
    ///
    /// Base owners are derived from the retained artifacts, so they are dropped
    /// and rebuilt: a base stays charged while any retained artifact still holds
    /// it, and is released with the last one. An identity is never compared
    /// after the allocation it names left every layer.
    #[cfg(any(test, feature = "test-support"))]
    fn take_file(&mut self, file: &ProjectFile) -> Vec<SemanticArtifactLease> {
        if self.is_empty() {
            return Vec::new();
        }
        let mut retained = Vec::with_capacity(self.leases.len());
        let mut taken = Vec::new();
        for lease in std::mem::take(&mut self.leases) {
            if lease.file() == file {
                taken.push(lease);
            } else {
                retained.push(lease);
            }
        }
        self.indices_by_key.clear();
        self.owners
            .retain(|_, owner| owner.kind == OwnerKind::Explicit);
        self.entry_retained_bytes = self
            .owners
            .values()
            .map(|owner| owner.retained_bytes().expect("retained owner charge fits"))
            .sum();
        for lease in retained {
            self.insert_entry(lease)
                .expect("a retained lease entry fits again");
        }
        let reached: Vec<_> = self
            .leases
            .iter()
            .flat_map(|lease| {
                artifact_pieces(lease.artifact())
                    .expect("a retained lease's allocations fit")
                    .owners
            })
            .collect();
        for owner in reached {
            self.insert_owner(owner)
                .expect("a retained base owner fits again");
        }
        debug_assert!(
            self.owners
                .values()
                .filter(|owner| owner.kind == OwnerKind::Base)
                .all(|owner| self.leases.iter().any(|lease| {
                    lease.artifact().base_allocation().is_some_and(|base| {
                        Arc::as_ptr(base).cast::<()>() as usize == owner.identity()
                    })
                })),
            "a base owner survives only while a retained lease reaches it"
        );
        debug_assert_eq!(
            self.entry_retained_bytes,
            self.leases
                .iter()
                .map(|lease| lease.retained_bytes().expect("entry fits"))
                .chain(
                    self.owners
                        .values()
                        .map(|owner| owner.retained_bytes().expect("owner fits"))
                )
                .sum::<usize>(),
            "lease storage bytes are exactly the sum of its distinct allocations"
        );
        self.memory.retain(|held| {
            self.leases
                .iter()
                .any(|lease| Arc::as_ptr(&lease.artifact).cast::<()>() as usize == held.identity())
                || self.owners.contains_key(&held.identity())
        });
        taken
    }

    #[cfg(any(test, feature = "test-support"))]
    fn take_all(&mut self) -> Vec<SemanticArtifactLease> {
        self.indices_by_key.clear();
        self.owners.clear();
        self.memory.clear();
        self.memory_header = None;
        self.entry_retained_bytes = 0;
        std::mem::take(&mut self.leases)
    }
}

fn checked_retained_bytes<'a>(
    storages: impl IntoIterator<Item = &'a LeaseStorage>,
) -> Result<usize, SemanticArtifactLeaseError> {
    let mut retained = 0usize;
    for storage in storages {
        if storage.is_empty() {
            continue;
        }
        retained = retained
            .checked_add(LEASE_STORAGE_BASE_BYTES)
            .and_then(|retained| retained.checked_add(storage.entry_retained_bytes))
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)?;
    }
    Ok(retained)
}

fn reported_retained_bytes<'a>(storages: impl IntoIterator<Item = &'a LeaseStorage>) -> usize {
    let mut retained = 0usize;
    for storage in storages {
        if storage.is_empty() {
            continue;
        }
        retained = retained
            .saturating_add(LEASE_STORAGE_BASE_BYTES)
            .saturating_add(storage.entry_retained_bytes);
    }
    retained
}

fn checked_attempted_retained_bytes<'a>(
    storages: impl IntoIterator<Item = &'a LeaseStorage>,
    other_live_bytes: usize,
) -> Result<usize, SemanticArtifactLeaseError> {
    checked_retained_bytes(storages)?
        .checked_add(other_live_bytes)
        .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)
}

fn check_retained_capacity<'a>(
    storages: impl IntoIterator<Item = &'a LeaseStorage>,
    other_live_bytes: usize,
    limit: usize,
) -> Result<(), SemanticArtifactLeaseError> {
    let attempted = checked_attempted_retained_bytes(storages, other_live_bytes)?;
    if attempted > limit {
        return Err(SemanticArtifactLeaseError::Capacity(
            SemanticArtifactLeaseCapacityExceeded { limit, attempted },
        ));
    }
    Ok(())
}

fn contains_exact_artifact<'a>(
    storages: impl IntoIterator<Item = &'a LeaseStorage>,
    artifact: &Arc<SemanticArtifact>,
) -> bool {
    storages
        .into_iter()
        .any(|storage| storage.contains_artifact(artifact))
}

#[derive(Debug)]
#[doc(hidden)]
pub struct SemanticArtifactLeaseScope {
    memory_budget: Arc<ExecutionMemoryBudget>,
    allocations: Mutex<HashMap<usize, Weak<AllocationMemory>>>,
}

// Each entry pins the allocation whose address it names. Storage clones and
// active-to-lease transfers share the reservation, including through receipts.
struct AllocationMemory {
    owner: Arc<dyn Any + Send + Sync>,
    reservation: MemoryReservation,
    scope: Weak<SemanticArtifactLeaseScope>,
}
impl Drop for AllocationMemory {
    fn drop(&mut self) {
        if let Some(scope) = self.scope.upgrade() {
            let mut allocations = scope
                .allocations
                .lock()
                .expect("semantic allocation census poisoned");
            if allocations
                .get(&self.identity())
                .is_some_and(|held| held.strong_count() == 0)
            {
                allocations.remove(&self.identity());
            }
        }
    }
}
impl fmt::Debug for AllocationMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AllocationMemory")
            .field("bytes", &self.reservation.bytes())
            .finish()
    }
}
impl AllocationMemory {
    fn identity(&self) -> usize {
        Arc::as_ptr(&self.owner).cast::<()>() as usize
    }
}

#[derive(Debug)]
pub struct SemanticArtifactActiveMemory {
    memory: Vec<Arc<AllocationMemory>>,
}

impl SemanticArtifactActiveMemory {
    /// Exact artifacts currently held by active query reservations.
    pub fn held_artifacts(&self) -> Vec<Arc<SemanticArtifact>> {
        self.memory
            .iter()
            .filter_map(|held| Arc::clone(&held.owner).downcast::<SemanticArtifact>().ok())
            .collect()
    }
}

impl SemanticArtifactLeaseScope {
    fn reserve(
        self: &Arc<Self>,
        owner: Arc<dyn Any + Send + Sync>,
        bytes: usize,
    ) -> Result<Arc<AllocationMemory>, SemanticArtifactLeaseError> {
        let identity = Arc::as_ptr(&owner).cast::<()>() as usize;
        {
            let allocations = self
                .allocations
                .lock()
                .expect("semantic allocation census poisoned");
            if let Some(held) = allocations.get(&identity).and_then(Weak::upgrade) {
                return Ok(held);
            }
        }
        // Reservation can evict optional memory; never invoke it under the census lock.
        let mut reservation = MemoryReservation::new(self.memory_budget.clone());
        reservation
            .reserve(bytes)
            .map_err(SemanticArtifactLeaseError::Memory)?;
        let held = Arc::new(AllocationMemory {
            owner,
            reservation,
            scope: Arc::downgrade(self),
        });
        let mut allocations = self
            .allocations
            .lock()
            .expect("semantic allocation census poisoned");
        if let Some(existing) = allocations.get(&identity).and_then(Weak::upgrade) {
            drop(allocations);
            return Ok(existing);
        }
        allocations.insert(identity, Arc::downgrade(&held));
        Ok(held)
    }
    fn reserve_artifact(
        self: &Arc<Self>,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
    ) -> Result<SemanticArtifactActiveMemory, SemanticArtifactLeaseError> {
        let pieces = artifact_pieces(artifact)?;
        let mut targets: Vec<(Arc<dyn Any + Send + Sync>, usize)> = Vec::new();
        for piece in pieces.artifacts {
            let bytes = entry_retained_bytes(file, &piece)?;
            targets.push((piece, bytes));
        }
        for owner in pieces.owners {
            let bytes = owner.retained_bytes()?;
            targets.push((owner.allocation, bytes));
        }

        // The producing request may already own the artifact's execution
        // charge. Serialize its adoption so another lease cannot charge the
        // same bytes between taking that guard and registering the allocations.
        let mut precharged = artifact
            .construction_reservation
            .lock()
            .expect("construction reservation poisoned");
        let Some(source) = precharged
            .as_mut()
            .filter(|source| source.belongs_to(&self.memory_budget))
        else {
            drop(precharged);
            let memory = targets
                .into_iter()
                .map(|(owner, bytes)| self.reserve(owner, bytes))
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(SemanticArtifactActiveMemory { memory });
        };
        let original = source.bytes();
        let mut pool = MemoryReservation::empty();
        source.take_into(&mut pool);
        let existing = {
            let allocations = self
                .allocations
                .lock()
                .expect("semantic allocation census poisoned");
            targets
                .iter()
                .map(|(owner, _)| {
                    allocations
                        .get(&(Arc::as_ptr(owner).cast::<()>() as usize))
                        .and_then(Weak::upgrade)
                })
                .collect::<Vec<_>>()
        };
        let mut staged: Vec<Option<MemoryReservation>> = Vec::with_capacity(targets.len());
        for ((_, bytes), existing) in targets.iter().zip(&existing) {
            if existing.is_some() {
                staged.push(None);
                continue;
            }
            let mut reservation = MemoryReservation::new(self.memory_budget.clone());
            let moved = (*bytes).min(pool.bytes());
            pool.transfer_to(moved, &mut reservation);
            if let Err(error) = reservation.reserve(*bytes - moved) {
                reservation.take_into(&mut pool);
                for mut prior in staged.into_iter().flatten() {
                    prior.take_into(&mut pool);
                }
                pool.release(pool.bytes().saturating_sub(original));
                pool.take_into(source);
                return Err(SemanticArtifactLeaseError::Memory(error));
            }
            staged.push(Some(reservation));
        }
        let mut memory = Vec::with_capacity(targets.len());
        let mut allocations = self
            .allocations
            .lock()
            .expect("semantic allocation census poisoned");
        for (((owner, _), existing), reservation) in targets.into_iter().zip(existing).zip(staged) {
            if let Some(existing) = existing {
                memory.push(existing);
                continue;
            }
            let identity = Arc::as_ptr(&owner).cast::<()>() as usize;
            if let Some(existing) = allocations.get(&identity).and_then(Weak::upgrade) {
                memory.push(existing);
                continue;
            }
            let held = Arc::new(AllocationMemory {
                owner,
                reservation: reservation.expect("missing allocation has staged reservation"),
                scope: Arc::downgrade(self),
            });
            allocations.insert(identity, Arc::downgrade(&held));
            memory.push(held);
        }
        drop(allocations);
        // Unneeded construction bytes are released only after every live
        // allocation has a scope guard. `pool` owns the surplus until here.
        drop(pool);
        *precharged = None;
        Ok(SemanticArtifactActiveMemory { memory })
    }
}

#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct LeaseState {
    #[doc(hidden)]
    pub generation: u64,
    storage: LeaseStorage,
}

impl LeaseState {
    fn retained_bytes(&self) -> usize {
        self.storage.retained_bytes()
    }
}

/// A committed, bounded set of exact semantic artifact allocations.
///
/// The set is intentionally non-`Clone`: mutations advance one logical
/// generation. Cloneable snapshots are the only way to fork additions, and a
/// one-shot charge must reconcile against that exact generation.
#[derive(Debug)]
pub struct SemanticArtifactLeaseSet {
    max_retained_bytes: usize,
    #[doc(hidden)]
    pub scope: Arc<SemanticArtifactLeaseScope>,
    #[doc(hidden)]
    pub state: Arc<LeaseState>,
}

impl SemanticArtifactLeaseSet {
    pub fn new(max_retained_bytes: usize) -> Self {
        Self::new_with_memory_budget(max_retained_bytes, ExecutionMemoryBudget::unlimited())
    }

    pub fn new_with_memory_budget(
        max_retained_bytes: usize,
        memory_budget: Arc<ExecutionMemoryBudget>,
    ) -> Self {
        Self {
            max_retained_bytes,
            scope: Arc::new(SemanticArtifactLeaseScope {
                memory_budget,
                allocations: Mutex::new(HashMap::new()),
            }),
            state: Arc::new(LeaseState::default()),
        }
    }

    pub const fn max_retained_bytes(&self) -> usize {
        self.max_retained_bytes
    }

    pub fn retained_bytes(&self) -> usize {
        self.state.retained_bytes()
    }

    pub fn len(&self) -> usize {
        self.state.storage.len()
    }

    pub fn is_empty(&self) -> bool {
        self.state.storage.is_empty()
    }

    /// Borrow an already retained file identity without materializing source or
    /// artifacts. Callers admit the linear scan of `len()` leases separately.
    pub fn retained_file(
        &self,
        root: &std::path::Path,
        path: &std::path::Path,
    ) -> Option<&ProjectFile> {
        self.state
            .storage
            .leases
            .iter()
            .map(|lease| &lease.file)
            .find(|file| file.root() == root && file.rel_path() == path)
    }

    /// Capture this exact committed generation in O(1) time.
    pub fn snapshot(&self) -> SemanticArtifactLeaseSnapshot {
        SemanticArtifactLeaseSnapshot {
            max_retained_bytes: self.max_retained_bytes,
            scope: Arc::clone(&self.scope),
            state: Arc::clone(&self.state),
        }
    }

    /// Atomically apply one additions-only child charge.
    ///
    /// `other_live_bytes` is caller-owned memory, such as the exact source
    /// snapshot that must coexist with the committed leases. It consumes the
    /// same physical authority without becoming part of the committed set.
    /// Every snapshot and sibling child from the expected generation must be
    /// consumed or dropped before apply; otherwise cloning their shared state
    /// would allocate lease metadata outside the fixed physical authority.
    pub fn try_apply_charge(
        &mut self,
        charge: SemanticArtifactLeaseCharge,
        other_live_bytes: usize,
    ) -> Result<(), SemanticArtifactLeaseError> {
        if !Arc::ptr_eq(&self.scope, &charge.scope) {
            return Err(SemanticArtifactLeaseError::WrongScope);
        }
        if self.state.generation != charge.expected_generation {
            return Err(SemanticArtifactLeaseError::StaleGeneration {
                expected: charge.expected_generation,
                actual: self.state.generation,
            });
        }
        if charge
            .additions
            .leases
            .iter()
            .any(|lease| self.state.storage.contains_artifact(lease.artifact()))
            || charge
                .additions
                .owners
                .keys()
                .any(|identity| self.state.storage.holds_owner(*identity))
        {
            return Err(SemanticArtifactLeaseError::Overlap);
        }
        let attempted = checked_attempted_retained_bytes(
            [&self.state.storage, &charge.additions],
            other_live_bytes,
        )?;
        if attempted > self.max_retained_bytes {
            return Err(SemanticArtifactLeaseError::Capacity(
                SemanticArtifactLeaseCapacityExceeded {
                    limit: self.max_retained_bytes,
                    attempted,
                },
            ));
        }
        let Some(next_generation) = self.state.generation.checked_add(1) else {
            return Err(SemanticArtifactLeaseError::GenerationOverflow);
        };

        let state = Arc::get_mut(&mut self.state)
            .ok_or(SemanticArtifactLeaseError::OutstandingGeneration)?;
        state.generation = next_generation;
        if state.storage.memory_header.is_none() {
            state.storage.memory_header = charge.additions.memory_header;
        }
        state.storage.memory.extend(charge.additions.memory);
        for lease in charge.additions.leases {
            assert_eq!(
                state.storage.insert_entry(lease),
                Ok(true),
                "prechecked semantic lease charge became overlapping"
            );
        }
        for (_, owner) in charge.additions.owners {
            assert_eq!(
                state.storage.insert_owner(owner),
                Ok(true),
                "prechecked owner charge became overlapping"
            );
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn state_identity(&self) -> usize {
        Arc::as_ptr(&self.state) as usize
    }
}

/// O(1) immutable view of one committed lease generation.
#[derive(Debug, Clone)]
pub struct SemanticArtifactLeaseSnapshot {
    max_retained_bytes: usize,
    scope: Arc<SemanticArtifactLeaseScope>,
    state: Arc<LeaseState>,
}

impl SemanticArtifactLeaseSnapshot {
    /// Visit pinned accounting owners to seed one child allocation census.
    /// These are not a semantic lookup or a reusable answer cache.
    pub fn census_owners(&self, mut visit: impl FnMut(&Arc<dyn Any + Send + Sync>)) {
        for owner in self.state.storage.owners.values() {
            visit(&owner.allocation);
        }
    }
    pub fn retained_bytes(&self) -> usize {
        self.state.retained_bytes()
    }

    /// Narrow this snapshot's physical authority for a bounded child query.
    ///
    /// The lease scope, generation, and exact retained allocations stay
    /// unchanged. If the existing allocation union already exceeds the
    /// narrower cap, the child's first window refuses before observing a new
    /// provider result.
    pub fn restrict_to(mut self, max_retained_bytes: usize) -> Self {
        self.max_retained_bytes = self.max_retained_bytes.min(max_retained_bytes);
        self
    }

    /// Whether this snapshot already retains this exact allocation.
    ///
    /// This is accounting-only membership: it performs a semantic-key bucket
    /// lookup and then pointer comparison, and never returns or serves an Arc.
    pub fn contains_exact(&self, artifact: &Arc<SemanticArtifact>) -> bool {
        self.state.storage.contains_artifact(artifact)
    }

    /// Consume this snapshot and stage additions in its logical scope.
    pub fn into_child(self) -> SemanticArtifactLeaseChild {
        SemanticArtifactLeaseChild {
            max_retained_bytes: self.max_retained_bytes,
            scope: self.scope,
            base: self.state,
            additions: Arc::new(LeaseStorage::default()),
            active_window: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// Additions staged from one exact committed lease generation.
#[derive(Debug)]
pub struct SemanticArtifactLeaseChild {
    max_retained_bytes: usize,
    scope: Arc<SemanticArtifactLeaseScope>,
    base: Arc<LeaseState>,
    #[doc(hidden)]
    pub additions: Arc<LeaseStorage>,
    active_window: Arc<AtomicBool>,
}

impl SemanticArtifactLeaseChild {
    /// Snapshot exact artifact holders for request-only residency telemetry.
    pub fn held_artifacts(&self) -> Vec<Arc<SemanticArtifact>> {
        self.base
            .storage
            .leases
            .iter()
            .chain(&self.additions.leases)
            .map(|lease| Arc::clone(&lease.artifact))
            .collect()
    }

    pub fn retain_active_memory(
        &self,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
    ) -> Result<SemanticArtifactActiveMemory, SemanticArtifactLeaseError> {
        self.scope.reserve_artifact(file, artifact)
    }

    pub fn active_memory_bytes<'a>(
        &self,
        active: impl Iterator<Item = &'a SemanticArtifactActiveMemory>,
        window: Option<&SemanticArtifactLeaseWindow>,
    ) -> usize {
        let mut identities = std::collections::HashSet::new();
        for held in self
            .base
            .storage
            .memory
            .iter()
            .chain(self.additions.memory.iter())
        {
            identities.insert(held.identity());
        }
        if let Some(window) = window {
            let mut guard = window
                .state
                .lock()
                .expect("semantic window census poisoned");
            for held in &guard.open_for_handle().staged.memory {
                identities.insert(held.identity());
            }
        }
        active
            .flat_map(|held| &held.memory)
            .filter(|held| identities.insert(held.identity()))
            .map(|held| held.reservation.bytes())
            .sum()
    }
    /// Check the same retained capacity as a new window without opening one.
    pub fn window_fits(&self, other_live_bytes: usize) -> bool {
        check_retained_capacity(
            [&self.base.storage, self.additions.as_ref()],
            other_live_bytes,
            self.max_retained_bytes,
        )
        .is_ok()
    }

    /// Start one discardable request/result window.
    pub fn begin_window(&mut self, other_live_bytes: usize) -> SemanticArtifactLeaseWindow {
        let window = self.begin_precharged_window(other_live_bytes);
        let mut memory = MemoryReservation::new(self.scope.memory_budget.clone());
        let reserved = memory.reserve(other_live_bytes);
        let mut state = window
            .state
            .lock()
            .expect("semantic window memory poisoned");
        match reserved {
            Ok(()) => state.other_memory = memory,
            Err(error) => {
                state.open_for_handle().overflow = Some(SemanticArtifactLeaseError::Memory(error))
            }
        }
        drop(state);
        window
    }

    /// Open a window over caller-owned bytes already reserved against this
    /// execution budget. The caller keeps that reservation until release.
    pub fn begin_precharged_window(
        &mut self,
        other_live_bytes: usize,
    ) -> SemanticArtifactLeaseWindow {
        assert!(
            self.active_window
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "semantic artifact lease child already has a live window"
        );
        let overflow = check_retained_capacity(
            [&self.base.storage, self.additions.as_ref()],
            other_live_bytes,
            self.max_retained_bytes,
        )
        .err();
        SemanticArtifactLeaseWindow {
            state: Arc::new(Mutex::new(LeaseWindowState {
                phase: LeaseWindowPhase::Open(OpenWindow {
                    max_retained_bytes: self.max_retained_bytes,
                    scope: Arc::clone(&self.scope),
                    base: Arc::clone(&self.base),
                    promoted: Arc::clone(&self.additions),
                    staged: LeaseStorage::default(),
                    overflow,
                }),
                other_live_bytes,
                other_memory: MemoryReservation::empty(),
                active_live_reservations: 0,
                active_window: Arc::clone(&self.active_window),
            })),
        }
    }

    pub fn retained_bytes(&self) -> usize {
        reported_retained_bytes([&self.base.storage, self.additions.as_ref()])
    }

    /// Exact allocations retained by the inherited base and this child's
    /// committed additions.
    pub fn len(&self) -> usize {
        self.base.storage.len().saturating_add(self.additions.len())
    }

    /// Whether neither the inherited base nor this child's additions retain
    /// an artifact allocation.
    pub fn is_empty(&self) -> bool {
        self.base.storage.is_empty() && self.additions.is_empty()
    }

    /// Exact allocations first committed by this child.
    pub fn additions_len(&self) -> usize {
        self.additions.len()
    }

    /// Whether the base or additions already retain this exact allocation.
    pub fn contains_exact(&self, artifact: &Arc<SemanticArtifact>) -> bool {
        contains_exact_artifact([&self.base.storage, self.additions.as_ref()], artifact)
    }

    /// Finish this child as a one-shot, additions-only charge.
    pub fn into_charge(self) -> SemanticArtifactLeaseCharge {
        assert!(
            !self.active_window.load(Ordering::Acquire),
            "cannot finish a semantic artifact lease child with a live window"
        );
        let additions = Arc::try_unwrap(self.additions)
            .expect("a closed semantic lease window released its additions snapshot");
        SemanticArtifactLeaseCharge {
            scope: self.scope,
            expected_generation: self.base.generation,
            additions,
        }
    }
}

#[cfg(test)]
mod replay_fit_tests {
    use super::*;

    #[test]
    fn allocation_reservations_share_identity_and_release_the_last_pin() {
        let budget = ExecutionMemoryBudget::new(1024, None);
        let scope = Arc::new(SemanticArtifactLeaseScope {
            memory_budget: budget.clone(),
            allocations: Mutex::new(HashMap::new()),
        });
        let owner = Arc::new(vec![0u8; 256]);
        let first = scope.reserve(owner.clone(), 300).expect("first pin");
        let second = scope.reserve(owner.clone(), 300).expect("shared pin");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(budget.local_live_bytes(), 300);
        drop(first);
        assert_eq!(budget.local_live_bytes(), 300);
        drop(second);
        assert_eq!(budget.local_live_bytes(), 0);
        assert!(scope.allocations.lock().unwrap().is_empty());
        assert!(scope.reserve(owner, 1025).is_err());
        assert_eq!(budget.local_live_bytes(), 0);
    }

    /// One minimal procedure (entry, normal exit, exceptional exit) so a base
    /// artifact and an ownership projection over it both validate.
    fn minimal_procedure_parts() -> crate::analyzer::semantic::ProcedureSemanticsParts {
        use crate::analyzer::semantic::cfg::ProcedureCfgBuilder;
        use crate::analyzer::semantic::*;
        use brokk_bifrost_core::analyzer::model::LanguageDialect as SemanticLanguage;
        let anchor = SourceAnchor::new(
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap(),
            0,
        );
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "fixture", anchor, 0)
                .unwrap(),
        ])
        .unwrap();
        let locator = SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"lease-projection"),
            WorkspaceRelativePath::new("fixture.rs").unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        let (source, evidence) = (SourceMappingId::new(0), EvidenceId::new(0));
        let mut parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator.clone(),
            ProcedureKind::Function,
            source,
            evidence,
            ProcedureSemanticsParts::may_replace_properties(),
        );
        parts.source_mappings.push(SourceMapping {
            id: source,
            locator,
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        parts.evidence_rows.push(Evidence {
            id: evidence,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: Box::new([source]),
        });
        let mut builder = ProcedureCfgBuilder::new(parts, &SemanticBudget::default()).unwrap();
        let mut point = |effect| {
            builder
                .add_point(
                    vec![SemanticEvent::new(effect, source, evidence)],
                    source,
                    evidence,
                )
                .unwrap()
        };
        let entry = point(SemanticEffect::Entry);
        let normal = point(SemanticEffect::NormalExit);
        let exceptional = point(SemanticEffect::ExceptionalExit);
        for (from, to, kind) in [
            (entry, normal, ControlEdgeKind::Normal),
            (entry, exceptional, ControlEdgeKind::Exceptional),
        ] {
            builder
                .add_edge(ControlEdge {
                    source_point: from,
                    target_point: to,
                    kind,
                    source,
                    evidence,
                })
                .unwrap();
        }
        builder
            .finish_with_work(&brokk_bifrost_core::cancellation::CancellationToken::default())
            .unwrap()
            .0
    }

    #[test]
    fn precharged_artifact_moves_into_lease_or_rolls_back_on_refusal() {
        use crate::analyzer::semantic::*;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"lease-projection"),
            WorkspaceRelativePath::new("fixture.rs").unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"lease-transfer"),
            },
            AdapterSemanticsVersion::new("lease", StableDigest::sha256(b"lease")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"lease-schema")),
            ConfigurationFingerprint::hash_bytes(b"lease"),
            DependencyFingerprint::hash_bytes(b"lease"),
        );
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.rs");
        let artifact = Arc::new(
            SemanticArtifact::try_new(
                key,
                tree_sitter_adapter_capabilities().build(),
                vec![minimal_procedure_parts()],
            )
            .unwrap(),
        );
        let artifact_bytes = usize::try_from(semantic_artifact_retained_bytes(&artifact)).unwrap();
        let lease_bytes = retained_artifact_bytes(&file, &artifact).unwrap();
        assert!(lease_bytes > artifact_bytes);

        let budget = ExecutionMemoryBudget::new(artifact_bytes, None);
        let mut reservation = MemoryReservation::new(budget.clone());
        reservation.reserve(artifact_bytes).unwrap();
        *artifact.construction_reservation.lock().unwrap() = Some(reservation);
        let scope = Arc::new(SemanticArtifactLeaseScope {
            memory_budget: budget.clone(),
            allocations: Mutex::new(HashMap::new()),
        });
        assert!(matches!(
            scope.reserve_artifact(&file, &artifact),
            Err(SemanticArtifactLeaseError::Memory(_))
        ));
        assert_eq!(budget.local_live_bytes(), artifact_bytes);
        assert_eq!(
            artifact
                .construction_reservation
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .bytes(),
            artifact_bytes
        );
        artifact.construction_reservation.lock().unwrap().take();
        assert_eq!(budget.local_live_bytes(), 0);

        let budget = ExecutionMemoryBudget::new(lease_bytes, None);
        let mut reservation = MemoryReservation::new(budget.clone());
        reservation.reserve(artifact_bytes).unwrap();
        *artifact.construction_reservation.lock().unwrap() = Some(reservation);
        let scope = Arc::new(SemanticArtifactLeaseScope {
            memory_budget: budget.clone(),
            allocations: Mutex::new(HashMap::new()),
        });
        let held = scope
            .reserve_artifact(&file, &artifact)
            .expect("transfer fits without double charge");
        assert_eq!(budget.local_live_bytes(), lease_bytes);
        assert!(artifact.construction_reservation.lock().unwrap().is_none());
        drop(held);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn window_adopts_request_owned_artifact_without_double_charging() {
        use crate::analyzer::semantic::*;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"lease-projection"),
            WorkspaceRelativePath::new("fixture.rs").unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"window-transfer"),
            },
            AdapterSemanticsVersion::new("lease", StableDigest::sha256(b"lease")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"lease-schema")),
            ConfigurationFingerprint::hash_bytes(b"lease"),
            DependencyFingerprint::hash_bytes(b"lease"),
        );
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.rs");
        let artifact = Arc::new(
            SemanticArtifact::try_new(
                key,
                tree_sitter_adapter_capabilities().build(),
                vec![minimal_procedure_parts()],
            )
            .unwrap(),
        );
        let artifact_bytes = usize::try_from(semantic_artifact_retained_bytes(&artifact)).unwrap();
        let lease_bytes = retained_artifact_bytes(&file, &artifact).unwrap();
        let memory = ExecutionMemoryBudget::new(lease_bytes + LEASE_STORAGE_BASE_BYTES, None);
        let mut precharged = MemoryReservation::new(memory.clone());
        precharged.reserve(artifact_bytes).unwrap();
        *artifact.construction_reservation.lock().unwrap() = Some(precharged);
        let leases = SemanticArtifactLeaseSet::new_with_memory_budget(usize::MAX, memory.clone());
        let mut child = leases.snapshot().into_child();
        let window = child.begin_precharged_window(0);
        window.collector().observe_complete(&file, &artifact);
        assert!(
            window.overflow().is_none(),
            "window must admit without a second payload charge"
        );
        assert!(artifact.construction_reservation.lock().unwrap().is_none());
        assert_eq!(
            memory.local_live_bytes(),
            lease_bytes + LEASE_STORAGE_BASE_BYTES
        );
        window.discard();
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn resident_payload_split_preserves_bookkeeping_and_unpinned_guarded_charges() {
        use crate::analyzer::semantic::*;
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"lease-projection"),
            WorkspaceRelativePath::new("fixture.rs").unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"resident-split"),
            },
            AdapterSemanticsVersion::new("lease", StableDigest::sha256(b"lease")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"lease-schema")),
            ConfigurationFingerprint::hash_bytes(b"lease"),
            DependencyFingerprint::hash_bytes(b"lease"),
        );
        let make = || {
            SemanticArtifact::try_new(
                key.clone(),
                tree_sitter_adapter_capabilities().build(),
                vec![minimal_procedure_parts()],
            )
            .unwrap()
        };
        let file = ProjectFile::new(
            std::env::temp_dir().join("semantic-retention-fixture"),
            "fixture.rs",
        );
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let uncharged = Arc::new(make());
        let before = retained_artifact_bytes(&file, &uncharged).unwrap();
        let mut root = make();
        root.charge_published_root(&owner);
        let payload = root.charge.bytes() + root.base_charged_bytes();
        let root = Arc::new(root);
        let after = retained_artifact_bytes(&file, &root).unwrap();
        assert!(after > 0, "query bookkeeping stays charged");
        assert_eq!((before - after) as u64, payload);
        let mut guarded = make();
        guarded.charge_guarded_arena(&owner);
        assert!(guarded.charge.is_charged());
        assert_eq!(guarded.base_charged_bytes(), 0);
        assert_eq!(
            retained_artifact_bytes(&file, &Arc::new(guarded)).unwrap(),
            before,
            "an unpinned guarded base keeps today's conservative lane charge"
        );
    }

    #[test]
    fn separately_charged_artifacts_each_charge_a_shared_locator() {
        use crate::analyzer::semantic::*;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"lease-projection"),
            WorkspaceRelativePath::new("fixture.rs").unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"lease-projection"),
            },
            AdapterSemanticsVersion::new("lease", StableDigest::sha256(b"lease")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"lease-schema")),
            ConfigurationFingerprint::hash_bytes(b"lease"),
            DependencyFingerprint::hash_bytes(b"lease"),
        );
        let capabilities = tree_sitter_adapter_capabilities().build();
        // Two artifacts built from one parts tree share that tree's path and
        // declaration allocations. Each can keep them alive alone, so each
        // charges them; a third artifact allocated its own.
        let shared = minimal_procedure_parts();
        let first = SemanticArtifact::try_new(
            key.clone(),
            capabilities.clone(),
            vec![minimal_procedure_parts()],
        )
        .unwrap();
        let second =
            SemanticArtifact::try_new(key.clone(), capabilities.clone(), vec![shared.clone()])
                .unwrap();
        let third = SemanticArtifact::try_new(key, capabilities, vec![shared]).unwrap();
        let path_identity = |artifact: &SemanticArtifact| {
            artifact
                .procedures()
                .first()
                .expect("one procedure")
                .locator()
                .retained_path_allocation()
                .0
        };
        assert_eq!(
            path_identity(&second),
            path_identity(&third),
            "the two artifacts share one path allocation"
        );
        assert_ne!(
            path_identity(&first),
            path_identity(&second),
            "the reference artifact allocated its own path"
        );
        let first_bytes = semantic_artifact_retained_bytes(&first);
        assert_eq!(
            semantic_artifact_retained_bytes(&second),
            first_bytes,
            "sharing with another artifact must not drop a charge"
        );
        assert_eq!(
            semantic_artifact_retained_bytes(&third),
            first_bytes,
            "every artifact that can keep the path alive charges it"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15819: an ownership projection's native artifact and base were missing from the lease charge"
    )]
    fn ownership_projection_charges_the_native_artifact_it_alone_holds() {
        use crate::analyzer::semantic::*;
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"lease-projection"),
            WorkspaceRelativePath::new("fixture.rs").unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"lease-projection"),
            },
            AdapterSemanticsVersion::new("lease", StableDigest::sha256(b"lease")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"lease-schema")),
            ConfigurationFingerprint::hash_bytes(b"lease"),
            DependencyFingerprint::hash_bytes(b"lease"),
        );
        let native = Arc::new(
            SemanticArtifact::try_new(
                key,
                tree_sitter_adapter_capabilities().build(),
                vec![minimal_procedure_parts()],
            )
            .unwrap(),
        );
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let mut weighing_view = SemanticArtifact::try_new(
            native.key().clone(),
            tree_sitter_adapter_capabilities().build(),
            vec![minimal_procedure_parts()],
        )
        .unwrap();
        let weighing_bytes = usize::try_from(
            super::super::service::artifact_weighing_scratch_bytes(&weighing_view),
        )
        .unwrap();
        assert!(weighing_bytes > 0);
        let memory = ExecutionMemoryBudget::new(weighing_bytes - 1, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let scope = budget.construction_scope();
        let owner = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        assert!(matches!(
            scope.charge_guarded_and_hand_over(&mut weighing_view, &owner),
            Err(SemanticProviderError::Memory(_))
        ));
        assert!(!weighing_view.charge.is_charged());
        assert_eq!(owner.accounted_bytes(), 0);
        drop(scope);
        assert_eq!(memory.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(1, None);
        let mut limited = SemanticBudget::producer().with_execution_memory(memory.clone());
        let scope = limited.construction_scope();
        assert!(matches!(
            SemanticArtifact::try_lexical_ownership_projection(
                Arc::clone(&native),
                minimal_procedure_parts(),
                &mut limited,
                &cancellation,
            ),
            Err(SemanticArtifactBuildError::Memory(_))
        ));
        drop(scope);
        assert_eq!(memory.local_live_bytes(), 0);

        for resident in [true, false] {
            let memory = ExecutionMemoryBudget::new(8 * 1024 * 1024, None);
            let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
            let scope = budget.construction_scope();
            let mut view = SemanticArtifact::try_lexical_ownership_projection(
                Arc::clone(&native),
                minimal_procedure_parts(),
                &mut budget,
                &cancellation,
            )
            .unwrap();
            let owner =
                RetentionBudget::for_test_capacity(if resident { 8 * 1024 * 1024 } else { 0 });
            scope
                .charge_guarded_and_hand_over(&mut view, &owner)
                .unwrap();
            if resident {
                assert_eq!(memory.local_live_bytes(), 0);
            } else {
                assert!(memory.local_live_bytes() > 0);
            }
            drop(scope);
            drop(view);
            assert_eq!(memory.local_live_bytes(), 0);
        }
        let projection = Arc::new(
            SemanticArtifact::try_lexical_ownership_projection(
                Arc::clone(&native),
                minimal_procedure_parts(),
                &mut SemanticBudget::producer(),
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .unwrap(),
        );
        assert!(projection.base_allocation().is_none());
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.rs");
        let native_bytes = retained_artifact_bytes(&file, &native).unwrap();
        // Hold the native artifact only through the projection.
        drop(native);
        let projected_bytes = retained_artifact_bytes(&file, &projection).unwrap();
        assert!(
            projected_bytes >= native_bytes,
            "projection {projected_bytes} must include the native artifact's {native_bytes}"
        );

        let budget = ExecutionMemoryBudget::new(1 << 30, None);
        let scope = Arc::new(SemanticArtifactLeaseScope {
            memory_budget: budget.clone(),
            allocations: Mutex::new(HashMap::new()),
        });
        let memory = scope.reserve_artifact(&file, &projection).unwrap();
        assert_eq!(budget.local_live_bytes(), projected_bytes);
        let mut storage = LeaseStorage::default();
        assert!(
            storage
                .try_insert(SemanticArtifactLease::new(file, Arc::clone(&projection)))
                .unwrap()
        );
        assert_eq!(
            storage.retained_bytes(),
            projected_bytes + LEASE_STORAGE_BASE_BYTES
        );
        drop(memory);
        assert_eq!(budget.local_live_bytes(), 0);
        assert!(scope.allocations.lock().unwrap().is_empty());
    }

    #[test]
    fn window_live_bytes_use_execution_memory_and_refund_on_discard() {
        let budget = ExecutionMemoryBudget::new(100, None);
        let mut child = SemanticArtifactLeaseSet::new_with_memory_budget(1000, budget.clone())
            .snapshot()
            .into_child();
        let window = child.begin_window(40);
        assert_eq!(budget.local_live_bytes(), 40);
        assert!(window.try_reserve_other_live_bytes(61).is_err());
        assert!(window.overflow().is_none());
        let guard = window
            .try_reserve_other_live_bytes(60)
            .expect("remaining execution memory");
        assert_eq!(budget.local_live_bytes(), 100);
        guard.retain_exact(50);
        assert_eq!(budget.local_live_bytes(), 90);
        window.discard();
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    fn retained_live_bytes_can_be_released_before_or_after_window_close() {
        let mut child = SemanticArtifactLeaseSet::new(100).snapshot().into_child();
        let window = child.begin_window(7);
        window
            .reserve_other_live_bytes(80)
            .unwrap()
            .retain_exact(80);
        assert_eq!(window.state.lock().unwrap().other_live_bytes, 87);
        window.release_other_live_bytes(80);
        assert_eq!(window.state.lock().unwrap().other_live_bytes, 7);
        drop(
            window
                .reserve_other_live_bytes(93)
                .expect("exact headroom restored"),
        );
        window.state.lock().unwrap().close();
        window.release_other_live_bytes(80);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14365: optional index capacity misses poisoned semantic lease windows"
    )]
    fn optional_reservations_leave_capacity_misses_recoverable() {
        let mut child = SemanticArtifactLeaseSet::new(100).snapshot().into_child();
        let window = child.begin_window(0);
        assert!(window.try_reserve_other_live_bytes(101).is_err());
        assert!(window.overflow().is_none());
        let reservation = window.try_reserve_other_live_bytes(100).expect("exact fit");
        assert!(window.try_reserve_other_live_bytes(1).is_err());
        assert!(window.overflow().is_none());
        drop(reservation);
        drop(
            window
                .try_reserve_other_live_bytes(100)
                .expect("headroom refunded"),
        );
        assert!(window.reserve_other_live_bytes(101).is_err());
        assert!(
            window.overflow().is_some(),
            "mandatory admission still latches failure"
        );
        drop(window);
        drop(child.into_charge());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8389: cached root bytes exceeded the retained cap without another solve"
    )]
    fn replay_bytes_fit_matches_window_admission() {
        let mut child = SemanticArtifactLeaseSet::new(100).snapshot().into_child();
        assert!(child.window_fits(60));
        assert!(!child.window_fits(120));
        let window = child.begin_window(120);
        assert!(matches!(
            window.overflow(),
            Some(SemanticArtifactLeaseError::Capacity(_))
        ));
    }
}

/// One discardable window whose collector can be cloned into staged requests.
#[derive(Debug)]
pub struct SemanticArtifactLeaseWindow {
    state: Arc<Mutex<LeaseWindowState>>,
}

impl SemanticArtifactLeaseWindow {
    /// Retain the exact artifact and a proven row's owner under one capacity
    /// preflight. Partial artifacts are allowed ONLY as retained allocations:
    /// this method neither observes Complete nor changes provider quality.
    /// `owned_bytes` includes the owner's Arc payload/header and nested heaps,
    /// deduplicated by the caller against every inherited accounting owner.
    pub fn retain_exact_owner<T: Any + Send + Sync>(
        &self,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
        owner: &Arc<T>,
        owned_bytes: usize,
    ) -> Result<(), SemanticArtifactLeaseError> {
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        state.open_for_handle();
        state.retain_exact(
            file,
            artifact,
            Some(RetainedOwner {
                allocation: owner.clone(),
                bytes: owned_bytes,
                kind: OwnerKind::Explicit,
            }),
        );
        state.overflow().map_or(Ok(()), Err)
    }
    pub fn collector(&self) -> SemanticArtifactCollector {
        SemanticArtifactCollector {
            state: SemanticArtifactCollectorState::Bounded(Arc::clone(&self.state)),
        }
    }

    /// Snapshot exact artifact holders for request-only residency telemetry.
    pub fn held_artifacts(&self) -> Vec<Arc<SemanticArtifact>> {
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        let open = state.open_for_handle();
        [&open.base.storage, open.promoted.as_ref(), &open.staged]
            .into_iter()
            .flat_map(|storage| &storage.leases)
            .map(|lease| Arc::clone(&lease.artifact))
            .collect()
    }

    pub fn overflow(&self) -> Option<SemanticArtifactLeaseError> {
        self.state
            .lock()
            .expect("semantic artifact lease window mutex poisoned")
            .overflow()
    }

    pub fn retained_bytes(&self) -> usize {
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        let open = state.open_for_handle();
        reported_retained_bytes([&open.base.storage, open.promoted.as_ref(), &open.staged])
    }

    /// Reserve headroom for caller-owned memory before the caller allocates it.
    ///
    /// The returned guard rolls the reservation back unless the caller converts
    /// it to an exact retained charge. Collector observations and window commit
    /// include the reservation in the same physical authority, while
    /// [`Self::retained_bytes`] continues to report lease bytes only.
    pub fn reserve_other_live_bytes(
        &self,
        additional_bytes: usize,
    ) -> Result<SemanticArtifactLeaseLiveReservation, SemanticArtifactLeaseError> {
        let result = self.try_reserve_other_live_bytes(additional_bytes);
        if let Err(error) = result.as_ref() {
            self.state
                .lock()
                .expect("semantic window memory poisoned")
                .open_for_handle()
                .overflow = Some(*error);
        }
        result
    }

    /// Admit bytes whose execution-memory reservation the caller already owns.
    /// The caller keeps the reservation through this guard and retained data.
    pub fn reserve_precharged_other_live_bytes(
        &self,
        additional_bytes: usize,
    ) -> Result<SemanticArtifactLeaseLiveReservation, SemanticArtifactLeaseError> {
        let mut guard = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        if let Err(error) = guard.try_reserve_other_live_bytes(additional_bytes) {
            guard.open_for_handle().overflow = Some(error);
            return Err(error);
        }
        drop(guard);
        Ok(SemanticArtifactLeaseLiveReservation {
            state: Arc::clone(&self.state),
            reserved_bytes: additional_bytes,
            release_on_drop: true,
            execution_memory: MemoryReservation::empty(),
        })
    }

    /// Reserve optional acceleration metadata without latching a capacity
    /// miss as a window failure. An earlier mandatory failure is preserved.
    /// Callers can recompute without the allocation when this returns an error.
    pub fn try_reserve_other_live_bytes(
        &self,
        additional_bytes: usize,
    ) -> Result<SemanticArtifactLeaseLiveReservation, SemanticArtifactLeaseError> {
        let budget = self
            .state
            .lock()
            .expect("semantic window memory poisoned")
            .open_for_handle()
            .scope
            .memory_budget
            .clone();
        let mut memory = MemoryReservation::new(budget);
        memory
            .reserve(additional_bytes)
            .map_err(SemanticArtifactLeaseError::Memory)?;
        let mut guard = self.try_reserve_precharged_other_live_bytes(additional_bytes)?;
        guard.execution_memory = memory;
        Ok(guard)
    }

    /// Optional admission for bytes already reserved by the caller.
    pub fn try_reserve_precharged_other_live_bytes(
        &self,
        additional_bytes: usize,
    ) -> Result<SemanticArtifactLeaseLiveReservation, SemanticArtifactLeaseError> {
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        state.try_reserve_other_live_bytes(additional_bytes)?;
        drop(state);
        Ok(SemanticArtifactLeaseLiveReservation {
            state: Arc::clone(&self.state),
            reserved_bytes: additional_bytes,
            release_on_drop: true,
            execution_memory: MemoryReservation::empty(),
        })
    }

    /// Whether the inherited base, earlier child additions, or this staged
    /// window already retain this exact allocation. This is accounting-only:
    /// it never returns or serves the retained Arc.
    pub fn contains_exact(&self, artifact: &Arc<SemanticArtifact>) -> bool {
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        let open = state.open_for_handle();
        contains_exact_artifact(
            [&open.base.storage, open.promoted.as_ref(), &open.staged],
            artifact,
        )
    }

    /// Promote this fully admitted window into its originating child atomically.
    pub fn commit(
        self,
        child: &mut SemanticArtifactLeaseChild,
    ) -> Result<(), SemanticArtifactLeaseError> {
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        if state.active_live_reservations != 0 {
            drop(state);
            panic!("cannot commit a semantic lease window with unresolved live-byte reservations");
        }
        let other_live_bytes = state.other_live_bytes;
        let same_child = Arc::ptr_eq(&state.active_window, &child.active_window);
        let open = state.open_for_handle();
        if let Some(error) = open.overflow {
            state.close();
            return Err(error);
        }
        let same_scope = Arc::ptr_eq(&open.scope, &child.scope);
        let same_base = Arc::ptr_eq(&open.base, &child.base);
        if !same_scope || !same_base || !same_child {
            state.close();
            return Err(SemanticArtifactLeaseError::WrongScope);
        }

        let attempted = match checked_attempted_retained_bytes(
            [&child.base.storage, child.additions.as_ref(), &open.staged],
            other_live_bytes,
        ) {
            Ok(attempted) => attempted,
            Err(error) => {
                state.close();
                return Err(error);
            }
        };
        if attempted > child.max_retained_bytes {
            let exceeded = SemanticArtifactLeaseCapacityExceeded {
                limit: child.max_retained_bytes,
                attempted,
            };
            state.close();
            return Err(SemanticArtifactLeaseError::Capacity(exceeded));
        }

        let staged = std::mem::take(&mut open.staged);
        state.close();
        drop(state);
        let additions = Arc::get_mut(&mut child.additions)
            .expect("closed semantic lease window released its additions snapshot");
        if additions.memory_header.is_none() {
            additions.memory_header = staged.memory_header;
        }
        additions.memory.extend(staged.memory);
        for lease in staged.leases {
            if child.base.storage.contains_artifact(lease.artifact()) {
                continue;
            }
            assert_eq!(
                additions.insert_entry(lease),
                Ok(true),
                "prechecked semantic lease window became overlapping"
            );
        }
        for (identity, owner) in staged.owners {
            if child.base.storage.holds_owner(identity) {
                continue;
            }
            assert_eq!(
                additions.insert_owner(owner),
                Ok(true),
                "prechecked owner window became overlapping"
            );
        }
        Ok(())
    }

    /// Refund caller-owned residency. Closed windows have already released it.
    pub fn release_other_live_bytes(&self, bytes: usize) {
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        if matches!(state.phase, LeaseWindowPhase::Closed { .. }) {
            return;
        }
        state.other_live_bytes = state
            .other_live_bytes
            .checked_sub(bytes)
            .expect("released caller residency was admitted in this window");
    }

    /// Drop all allocations staged by this window.
    pub fn discard(self) {
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        state.open_for_handle();
        state.close();
    }
}

/// Rollback-safe headroom for caller-owned memory in one lease window.
#[must_use = "dropping the reservation rolls its retained-byte headroom back"]
#[derive(Debug)]
pub struct SemanticArtifactLeaseLiveReservation {
    state: Arc<Mutex<LeaseWindowState>>,
    reserved_bytes: usize,
    release_on_drop: bool,
    execution_memory: MemoryReservation,
}

impl SemanticArtifactLeaseLiveReservation {
    /// Replace the conservative pre-allocation reservation with the caller's
    /// exact retained charge. The caller must have bounded the construction by
    /// the original reservation.
    pub fn retain_exact(mut self, retained_bytes: usize) {
        assert!(
            retained_bytes <= self.reserved_bytes,
            "retained caller-owned bytes exceed their semantic lease reservation"
        );
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned");
        if matches!(state.phase, LeaseWindowPhase::Closed { .. }) {
            drop(state);
            panic!("cannot retain caller-owned bytes after closing their semantic lease window");
        }
        state.other_live_bytes = state
            .other_live_bytes
            .checked_sub(self.reserved_bytes)
            .and_then(|bytes| bytes.checked_add(retained_bytes))
            .expect("live semantic lease reservation is represented in window headroom");
        self.execution_memory
            .release(self.reserved_bytes - retained_bytes);
        self.execution_memory.take_into(&mut state.other_memory);
        state.release_live_reservation();
        self.release_on_drop = false;
    }
}

impl Drop for SemanticArtifactLeaseLiveReservation {
    fn drop(&mut self) {
        if !self.release_on_drop {
            return;
        }
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned while releasing reservation");
        state.other_live_bytes = state
            .other_live_bytes
            .checked_sub(self.reserved_bytes)
            .expect("live semantic lease reservation is represented in window headroom");
        state.release_live_reservation();
    }
}

impl Drop for SemanticArtifactLeaseWindow {
    fn drop(&mut self) {
        let mut state = self
            .state
            .lock()
            .expect("semantic artifact lease window mutex poisoned while dropping");
        state.close();
    }
}

#[derive(Debug)]
struct LeaseWindowState {
    phase: LeaseWindowPhase,
    /// Caller-owned bytes reserved or retained in this window. Live
    /// reservations can outlive the window's close, so the count and their
    /// bytes stay outside the phase.
    other_live_bytes: usize,
    other_memory: MemoryReservation,
    active_live_reservations: usize,
    active_window: Arc<AtomicBool>,
}

/// The lifecycle of one lease window. A refusal does not close the window:
/// an open window with `overflow` set still accepts `close`, and keeps
/// refusing new observations and reservations.
#[derive(Debug)]
enum LeaseWindowPhase {
    Open(OpenWindow),
    /// The window committed or was discarded. Its snapshots are released; the
    /// first refusal, if any, stays readable by collectors that outlive it.
    Closed {
        overflow: Option<SemanticArtifactLeaseError>,
    },
}

#[derive(Debug)]
struct OpenWindow {
    max_retained_bytes: usize,
    scope: Arc<SemanticArtifactLeaseScope>,
    base: Arc<LeaseState>,
    promoted: Arc<LeaseStorage>,
    staged: LeaseStorage,
    overflow: Option<SemanticArtifactLeaseError>,
}

impl LeaseWindowState {
    fn try_reserve_other_live_bytes(
        &mut self,
        additional_bytes: usize,
    ) -> Result<(), SemanticArtifactLeaseError> {
        let other_live_bytes = self.other_live_bytes;
        let open = self.open_for_handle();
        if let Some(error) = open.overflow {
            return Err(error);
        }
        let next_other_live_bytes = other_live_bytes
            .checked_add(additional_bytes)
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)?;
        check_retained_capacity(
            [&open.base.storage, open.promoted.as_ref(), &open.staged],
            next_other_live_bytes,
            open.max_retained_bytes,
        )?;
        let next_active_live_reservations = self
            .active_live_reservations
            .checked_add(1)
            .expect("semantic lease live-reservation count fits usize");
        self.other_live_bytes = next_other_live_bytes;
        self.active_live_reservations = next_active_live_reservations;
        Ok(())
    }

    /// The open window behind a live `SemanticArtifactLeaseWindow`. Only
    /// `commit`, `discard` and the handle's `Drop` close the window, and each
    /// consumes the handle, so a handle method always finds it open.
    fn open_for_handle(&mut self) -> &mut OpenWindow {
        match &mut self.phase {
            LeaseWindowPhase::Open(open) => open,
            LeaseWindowPhase::Closed { .. } => {
                unreachable!("a live semantic lease window handle keeps its window open")
            }
        }
    }

    fn overflow(&self) -> Option<SemanticArtifactLeaseError> {
        match &self.phase {
            LeaseWindowPhase::Open(open) => open.overflow,
            LeaseWindowPhase::Closed { overflow } => *overflow,
        }
    }

    fn release_live_reservation(&mut self) {
        self.active_live_reservations = self
            .active_live_reservations
            .checked_sub(1)
            .expect("live semantic lease reservation is registered with its window");
        if matches!(self.phase, LeaseWindowPhase::Closed { .. })
            && self.active_live_reservations == 0
        {
            self.active_window.store(false, Ordering::Release);
        }
    }

    fn close(&mut self) {
        let LeaseWindowPhase::Open(open) = &self.phase else {
            return;
        };
        // Dropping the open window releases every window-owned snapshot.
        self.other_memory.release_all();
        self.phase = LeaseWindowPhase::Closed {
            overflow: open.overflow,
        };
        // Publish the reusable child only after every window-owned snapshot and
        // live-byte reservation is gone. A concurrent `into_charge` pairs its
        // Acquire load with this Release and may therefore rely on unique
        // ownership of `additions`.
        if self.active_live_reservations == 0 {
            self.active_window.store(false, Ordering::Release);
        }
    }

    fn observe_complete(&mut self, file: &ProjectFile, artifact: &Arc<SemanticArtifact>) {
        self.retain_exact(file, artifact, None);
    }

    fn retain_exact(
        &mut self,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
        owner: Option<RetainedOwner>,
    ) {
        let other_live_bytes = self.other_live_bytes;
        let LeaseWindowPhase::Open(open) = &mut self.phase else {
            return;
        };
        if open.overflow.is_some() {
            return;
        }
        let OpenWindow {
            max_retained_bytes,
            scope,
            base,
            promoted,
            staged,
            overflow,
        } = open;
        // Charge only the allocations no layer holds yet: the artifact, each
        // retained arena child and each shared base are looked up by identity
        // in the three layers, so the cost is linear in what this one artifact
        // reaches and never scans the entries already retained.
        let pieces = match artifact_pieces(artifact) {
            Ok(pieces) => pieces,
            Err(error) => {
                *overflow = Some(error);
                return;
            }
        };
        let held_artifact = |piece: &Arc<SemanticArtifact>| {
            base.storage.contains_artifact(piece)
                || promoted.contains_artifact(piece)
                || staged.contains_artifact(piece)
        };
        let held_owner = |identity: usize| {
            base.storage.holds_owner(identity)
                || promoted.holds_owner(identity)
                || staged.holds_owner(identity)
        };
        let new_artifacts: Vec<_> = pieces
            .artifacts
            .into_iter()
            .filter(|piece| !held_artifact(piece))
            .collect();
        let mut new_owners: Vec<_> = pieces
            .owners
            .into_iter()
            .filter(|owner| !held_owner(owner.identity()))
            .collect();
        let extra_owner = owner.filter(|owner| !held_owner(owner.identity()));
        if let Some(owner) = &extra_owner {
            new_owners.push(owner.clone());
        }
        if new_artifacts.is_empty() && new_owners.is_empty() {
            return;
        }

        let candidate_bytes = match new_artifacts
            .iter()
            .map(|piece| entry_retained_bytes(file, piece))
            .chain(new_owners.iter().map(RetainedOwner::retained_bytes))
            .try_fold(0usize, |total, bytes| {
                total
                    .checked_add(bytes?)
                    .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)
            }) {
            Ok(bytes) => bytes,
            Err(error) => {
                *overflow = Some(error);
                return;
            }
        };
        let retained = match checked_retained_bytes([&base.storage, promoted.as_ref(), &*staged])
            .and_then(|retained| {
                retained
                    .checked_add(if staged.is_empty() {
                        LEASE_STORAGE_BASE_BYTES
                    } else {
                        0
                    })
                    .and_then(|retained| retained.checked_add(candidate_bytes))
                    .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)
            }) {
            Ok(retained) => retained,
            Err(error) => {
                *overflow = Some(error);
                return;
            }
        };
        let attempted = match retained.checked_add(other_live_bytes) {
            Some(attempted) => attempted,
            None => {
                *overflow = Some(SemanticArtifactLeaseError::RetainedBytesOverflow);
                return;
            }
        };
        if attempted > *max_retained_bytes {
            *overflow = Some(SemanticArtifactLeaseError::Capacity(
                SemanticArtifactLeaseCapacityExceeded {
                    limit: *max_retained_bytes,
                    attempted,
                },
            ));
            return;
        }
        let mut memory = Vec::new();
        let mut header = MemoryReservation::new(scope.memory_budget.clone());
        let reserved = (|| {
            if staged.is_empty() {
                header
                    .reserve(LEASE_STORAGE_BASE_BYTES)
                    .map_err(SemanticArtifactLeaseError::Memory)?;
            }
            // Reserve unrelated explicit owners first. Adopting the artifact's
            // existing construction guard is the last fallible step, so an
            // earlier refusal leaves that guard on the artifact.
            if let Some(owner) = &extra_owner {
                memory.push(scope.reserve(Arc::clone(&owner.allocation), owner.retained_bytes()?)?);
            }
            memory.extend(scope.reserve_artifact(file, artifact)?.memory);
            Ok::<_, SemanticArtifactLeaseError>(())
        })();
        if let Err(error) = reserved {
            *overflow = Some(error);
            return;
        }
        if staged.memory_header.is_none() {
            staged.memory_header = Some(Arc::new(header));
        }
        staged.memory.extend(memory);
        for piece in new_artifacts {
            assert_eq!(
                staged.insert_entry(SemanticArtifactLease::new(file.clone(), piece)),
                Ok(true),
                "prechecked semantic lease candidate must fit"
            );
        }
        for owner in new_owners {
            assert_eq!(
                staged.insert_owner(owner),
                Ok(true),
                "prechecked retained owner must fit"
            );
        }
    }
}

/// One-shot additions produced by a child lease scope.
#[derive(Debug)]
pub struct SemanticArtifactLeaseCharge {
    #[doc(hidden)]
    pub scope: Arc<SemanticArtifactLeaseScope>,
    #[doc(hidden)]
    pub expected_generation: u64,
    #[doc(hidden)]
    pub additions: LeaseStorage,
}

impl SemanticArtifactLeaseCharge {
    pub fn len(&self) -> usize {
        self.additions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.additions.is_empty()
    }

    pub fn retained_bytes(&self) -> usize {
        self.additions.retained_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemanticArtifactLeaseCapacityExceeded {
    #[doc(hidden)]
    pub limit: usize,
    #[doc(hidden)]
    pub attempted: usize,
}

impl SemanticArtifactLeaseCapacityExceeded {
    pub const fn limit(self) -> usize {
        self.limit
    }

    pub const fn attempted(self) -> usize {
        self.attempted
    }
}

impl fmt::Display for SemanticArtifactLeaseCapacityExceeded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "semantic artifact leases attempted {} retained bytes against limit {}",
            self.attempted, self.limit
        )
    }
}

impl std::error::Error for SemanticArtifactLeaseCapacityExceeded {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticArtifactLeaseError {
    Memory(MemoryBudgetExceeded),
    Capacity(SemanticArtifactLeaseCapacityExceeded),
    WrongScope,
    StaleGeneration { expected: u64, actual: u64 },
    Overlap,
    OutstandingGeneration,
    RetainedBytesOverflow,
    GenerationOverflow,
}

impl fmt::Display for SemanticArtifactLeaseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity(exceeded) => exceeded.fmt(formatter),
            Self::Memory(exceeded) => exceeded.fmt(formatter),
            Self::WrongScope => formatter.write_str("semantic artifact lease scope mismatch"),
            Self::StaleGeneration { expected, actual } => write!(
                formatter,
                "semantic artifact lease generation changed from {expected} to {actual}"
            ),
            Self::Overlap => formatter.write_str("semantic artifact lease charge overlaps parent"),
            Self::OutstandingGeneration => formatter.write_str(
                "semantic artifact lease generation still has outstanding snapshots or children",
            ),
            Self::RetainedBytesOverflow => {
                formatter.write_str("semantic artifact lease retained-byte arithmetic overflowed")
            }
            Self::GenerationOverflow => {
                formatter.write_str("semantic artifact lease generation overflowed")
            }
        }
    }
}

impl std::error::Error for SemanticArtifactLeaseError {}

/// Cloneable observer attached to semantic requests.
///
/// Production callers obtain this opaque handle only from
/// [`SemanticArtifactLeaseWindow::collector`]. The provider can observe
/// complete artifacts and callers can inspect overflow, but no public method
/// drains or serves the cap-accounted Arcs.
#[derive(Debug, Clone)]
pub struct SemanticArtifactCollector {
    state: SemanticArtifactCollectorState,
}

#[derive(Debug, Clone)]
enum SemanticArtifactCollectorState {
    #[cfg(any(test, feature = "test-support"))]
    Unbounded(Arc<Mutex<UnboundedCollectorState>>),
    Bounded(Arc<Mutex<LeaseWindowState>>),
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
struct UnboundedCollectorState {
    storage: LeaseStorage,
    overflow: Option<SemanticArtifactLeaseError>,
}

impl SemanticArtifactCollector {
    /// Construct a caller-managed unbounded collector for internal adapters.
    ///
    /// Production continuations must obtain their collector from a bounded
    /// [`SemanticArtifactLeaseWindow`].
    // This internal test-support helper is public only across the crate boundary.
    #[allow(clippy::new_without_default)]
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new() -> Self {
        Self {
            state: SemanticArtifactCollectorState::Unbounded(Arc::new(Mutex::new(
                UnboundedCollectorState::default(),
            ))),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn shares_state(&self, other: &Self) -> bool {
        match (&self.state, &other.state) {
            (
                SemanticArtifactCollectorState::Unbounded(left),
                SemanticArtifactCollectorState::Unbounded(right),
            ) => Arc::ptr_eq(left, right),
            (
                SemanticArtifactCollectorState::Bounded(left),
                SemanticArtifactCollectorState::Bounded(right),
            ) => Arc::ptr_eq(left, right),
            _ => false,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn unbounded_state(&self) -> MutexGuard<'_, UnboundedCollectorState> {
        let SemanticArtifactCollectorState::Unbounded(state) = &self.state else {
            panic!("bounded semantic artifact collectors cannot drain leases");
        };
        state
            .lock()
            .expect("semantic artifact collector mutex poisoned")
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn take_complete(&self, file: &ProjectFile) -> Vec<SemanticArtifactLease> {
        self.unbounded_state().storage.take_file(file)
    }

    /// Bytes this unbounded collector currently charges, by the same union of
    /// distinct allocations a bounded window enforces.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn unbounded_retained_bytes(&self) -> usize {
        reported_retained_bytes([&self.unbounded_state().storage])
    }

    /// Atomically drain every complete artifact in this collector window.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn take_all_complete(&self) -> Vec<SemanticArtifactLease> {
        let mut complete = self.unbounded_state().storage.take_all();
        complete.sort_by(|left, right| left.file.cmp(&right.file));
        complete
    }

    /// Return the first bounded-window refusal, if any.
    pub fn overflow(&self) -> Option<SemanticArtifactLeaseError> {
        match &self.state {
            #[cfg(any(test, feature = "test-support"))]
            SemanticArtifactCollectorState::Unbounded(state) => {
                state
                    .lock()
                    .expect("semantic artifact collector mutex poisoned")
                    .overflow
            }
            SemanticArtifactCollectorState::Bounded(state) => state
                .lock()
                .expect("semantic artifact lease window mutex poisoned")
                .overflow(),
        }
    }

    #[doc(hidden)]
    pub fn observe_complete(&self, file: &ProjectFile, artifact: &Arc<SemanticArtifact>) {
        match &self.state {
            #[cfg(any(test, feature = "test-support"))]
            SemanticArtifactCollectorState::Unbounded(state) => {
                let mut state = state
                    .lock()
                    .expect("semantic artifact collector mutex poisoned");
                if state.overflow.is_some() {
                    return;
                }
                // A repeated observation retains only what is new, such as an
                // arena attached since the first one.
                if let Err(error) = state.storage.try_insert(SemanticArtifactLease::new(
                    file.clone(),
                    Arc::clone(artifact),
                )) {
                    state.overflow = Some(error);
                }
            }
            SemanticArtifactCollectorState::Bounded(state) => state
                .lock()
                .expect("semantic artifact lease window mutex poisoned")
                .observe_complete(file, artifact),
        }
    }

    // This internal test-support helper is public only across the crate boundary.
    #[allow(clippy::len_without_is_empty)]
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn len(&self) -> usize {
        match &self.state {
            SemanticArtifactCollectorState::Unbounded(state) => state
                .lock()
                .expect("semantic artifact collector mutex poisoned")
                .storage
                .len(),
            SemanticArtifactCollectorState::Bounded(state) => match &state
                .lock()
                .expect("semantic artifact lease window mutex poisoned")
                .phase
            {
                LeaseWindowPhase::Open(open) => open.staged.len(),
                LeaseWindowPhase::Closed { .. } => 0,
            },
        }
    }
}
