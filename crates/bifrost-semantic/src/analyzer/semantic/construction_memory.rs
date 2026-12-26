//! Byte sizing for lowering construction reservations (#9440, Milestone 1).
//!
//! While a `ProcedureCfgBuilder` builds one procedure's parts, the bytes it
//! holds are reserved in the request's `ExecutionMemoryBudget`: a scratch
//! reservation for what dies at `finish_with_work`, and a parts reservation
//! for what moves into the published artifact. The reservations grow at each
//! census call (`ProcedureCfgBuilder::reserve`), never once up front, and a
//! refusal is always a typed memory stop, never a fallback.
//!
//! Sizes are computed from the row types that `retained_weight.rs` weighs,
//! never read from the allocator and never from a hand-picked constant, so the
//! running maximum of live reserved bytes (the artifact's construction peak)
//! is deterministic for a given artifact.
//!
//! Parts sizes use the census call's `SemanticWork` delta: each lane's row
//! count times that lane's retained row type, with the `nested_entries` lane
//! charged at the largest nested element type. Vector backing stores grow
//! geometrically, so lane bytes include the four-slot initial backing and
//! later doubling: a nonempty push-grown `Vec` holds at most four times its
//! length in capacity. The parts reservation
//! is resized to the exact retained weight when the artifact is published, so
//! this estimate only needs to never under-reserve during construction.
//!
//! Scratch sizes use each scratch collection's actual capacity where the
//! builder can read it in O(1) (every top-level `Vec` and `HashMap`), and the
//! same lane weights for the nested event vectors it cannot.

use std::mem::size_of;

use crate::analyzer::semantic::ir::model::*;
use crate::analyzer::semantic::ir::{
    CleanupActionCursor, CleanupActionEntry, CleanupAnchor, CleanupChainNode, CleanupOwnerEntry,
};
use crate::analyzer::semantic::retained_weight::heap;
use crate::analyzer::semantic::{DeclarationSegment, ProcedureSemantics, SemanticWork, SourceSpan};

pub(crate) fn construction_overflow(
    live: usize,
    delta: usize,
) -> brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded {
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded {
        scope: brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::Request,
        attempted_bytes: delta,
        live_bytes: live,
        capacity_bytes: usize::MAX,
    }
}

/// Computed construction bytes, optionally admitted to a request budget.
/// The same growth operations count bytes in both bounded and parse-time builds.
#[derive(Debug, Default)]
pub(crate) struct ConstructionReservation {
    admitted: brokk_bifrost_core::execution_memory_budget::MemoryReservation,
    bytes: usize,
    tracker: Option<std::sync::Arc<std::sync::Mutex<crate::analyzer::semantic::LoweringMemory>>>,
}

impl ConstructionReservation {
    pub(crate) fn new(
        budget: Option<
            &std::sync::Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
        >,
        shared_artifact_construction: bool,
    ) -> Self {
        let admitted = budget.map_or_else(
            brokk_bifrost_core::execution_memory_budget::MemoryReservation::empty,
            |budget| {
                if shared_artifact_construction {
                    brokk_bifrost_core::execution_memory_budget::MemoryReservation::new_shared_artifact_transient(std::sync::Arc::clone(budget))
                } else {
                    brokk_bifrost_core::execution_memory_budget::MemoryReservation::new(std::sync::Arc::clone(budget))
                }
            },
        );
        Self {
            admitted,
            bytes: 0,
            tracker: None,
        }
    }

    pub(crate) fn tracked(
        budget: Option<
            &std::sync::Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
        >,
        tracker: Option<
            std::sync::Arc<std::sync::Mutex<crate::analyzer::semantic::LoweringMemory>>,
        >,
    ) -> Self {
        let shared = tracker.as_ref().is_some_and(|state| {
            state
                .lock()
                .expect("lowering memory poisoned")
                .shared_artifact_construction
        });
        let mut reservation = Self::new(budget, shared);
        reservation.tracker = tracker;
        reservation
    }

    pub(crate) fn reserve(
        &mut self,
        delta: usize,
    ) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        let total = self
            .bytes
            .checked_add(delta)
            .ok_or_else(|| construction_overflow(self.bytes, delta))?;
        self.admitted.reserve(delta)?;
        if let Some(tracker) = &self.tracker {
            let result = tracker
                .lock()
                .expect("lowering memory poisoned")
                .add_live(delta);
            if let Err(error) = result {
                self.admitted.release(delta);
                return Err(error);
            }
        }
        self.bytes = total;
        Ok(())
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn release(&mut self, delta: usize) {
        let released = delta.min(self.bytes);
        self.admitted.release(released);
        self.bytes -= released;
        if let Some(tracker) = &self.tracker {
            tracker
                .lock()
                .expect("lowering memory poisoned")
                .remove_live(released);
        }
    }

    pub(crate) fn release_all(&mut self) {
        self.release(self.bytes);
    }

    pub(crate) fn from_admitted(
        admitted: brokk_bifrost_core::execution_memory_budget::MemoryReservation,
    ) -> Self {
        let bytes = admitted.bytes();
        Self {
            admitted,
            bytes,
            tracker: None,
        }
    }

    /// Transfer a suffix of an aggregate parts charge without disturbing
    /// construction that was already live when a nested producer began.
    pub(crate) fn take_admitted_bytes(
        &mut self,
        bytes: usize,
    ) -> brokk_bifrost_core::execution_memory_budget::MemoryReservation {
        assert!(bytes <= self.bytes);
        let mut result = brokk_bifrost_core::execution_memory_budget::MemoryReservation::empty();
        let admitted = bytes.min(self.admitted.bytes());
        self.admitted.transfer_to(admitted, &mut result);
        self.bytes -= bytes;
        result
    }

    pub(crate) fn take_into(&mut self, target: &mut Self) {
        assert!(
            target.tracker.is_none(),
            "tracked reservations transfer into the lowering accumulator"
        );
        target.bytes = target
            .bytes
            .checked_add(self.bytes)
            .expect("construction reservation size overflow");
        self.admitted.take_into(&mut target.admitted);
        self.bytes = 0;
        // The accumulator now owns these already-counted live bytes.
        self.tracker = None;
    }
}

impl Drop for ConstructionReservation {
    fn drop(&mut self) {
        if let Some(tracker) = &self.tracker {
            tracker
                .lock()
                .expect("lowering memory poisoned")
                .remove_live(self.bytes);
        }
    }
}

/// A push-grown vector starts with at most four slots and then doubles. Four
/// times the live element count therefore covers both the initial allocation
/// and later growth. The retained weight rounds each allocation conservatively.
const GROWTH_FACTOR: u64 = 4;

/// The largest nested element a census `nested_entries` count can stand for.
/// Every row type that measure_base_procedure_work charges as nested entries
/// is listed; a new nested row type must join this list.
const fn nested_row_max() -> usize {
    let mut max = size_of::<u32>();
    let candidates = [
        size_of::<SemanticCallArgument>(),
        size_of::<CallableTarget>(),
        size_of::<DeclarationSegment>(),
        size_of::<CleanupChainNode>(),
        size_of::<CleanupAnchor>(),
        size_of::<CleanupActionEntry>(),
        size_of::<CleanupOwnerEntry>(),
        size_of::<CleanupActionCursor>(),
        size_of::<SwitchCaseFactParts>(),
        size_of::<GuardFactParts>(),
        size_of::<LoopSite>(),
        size_of::<StatementEntrySite>(),
        size_of::<ProgramPointSourceSite>(),
        size_of::<DropFact>(),
        size_of::<MoveOutFact>(),
        size_of::<ScopeEndFact>(),
        size_of::<PointerOrigin>(),
        size_of::<PointerAlias>(),
        size_of::<PointerAccess>(),
        size_of::<PointerInvalidation>(),
        size_of::<SemanticIncompleteFact>(),
        size_of::<GuardedPatternProjection>(),
        size_of::<PatternProjectionStep>(),
        size_of::<SourceSpan>(),
        size_of::<GoPredeclaredBuiltin>(),
        size_of::<CallReceiverTypeFact>(),
    ];
    let mut index = 0;
    while index < candidates.len() {
        if candidates[index] > max {
            max = candidates[index];
        }
        index += 1;
    }
    max
}

/// Retained bytes one census row of each lane covers during construction.
/// The counts come from the census call's delta, so this is a pure function
/// of the census, computed from the row types alone.
pub(crate) fn parts_census_bytes(work: SemanticWork) -> u64 {
    let rows = [
        (work.procedures, size_of::<ProcedureSemantics>()),
        (work.blocks, size_of::<BasicBlock>()),
        (work.program_points, size_of::<ProgramPoint>()),
        (work.values, size_of::<SemanticValue>()),
        (work.allocations, size_of::<AllocationSite>()),
        (work.call_sites, size_of::<SemanticCallSite>()),
        (work.memory_locations, size_of::<MemoryLocation>()),
        (work.captures, size_of::<CaptureBinding>()),
        (work.source_mappings, size_of::<SourceMapping>()),
        (work.evidence, size_of::<Evidence>()),
        (work.gaps, size_of::<SemanticGap>()),
        (work.events, size_of::<SemanticEvent>()),
        (work.control_edges, size_of::<ControlEdge>()),
        (work.nested_entries, nested_row_max()),
    ];
    let mut bytes = 0u64;
    for (count, row) in rows {
        bytes = bytes
            .saturating_add(GROWTH_FACTOR.saturating_mul((count as u64).saturating_mul(heap(row))));
    }
    bytes
        .saturating_add((work.source_bytes as u64).saturating_mul(GROWTH_FACTOR))
        .saturating_add((work.owned_text_bytes as u64).saturating_mul(GROWTH_FACTOR))
}

/// Conservative backing bytes of a hash table at its reported capacity.
pub(crate) fn hash_capacity_bytes(entry: usize, capacity: usize) -> u64 {
    brokk_bifrost_core::allocation_size::hash_table_heap_bytes(capacity, entry) as u64
}

/// The whole new hash-table backing, while the old backing may still be live.
pub(crate) fn hash_growth_bytes(entry: usize, len: usize, capacity: usize, added: usize) -> u64 {
    let needed = len.saturating_add(added);
    if needed <= capacity {
        0
    } else {
        hash_capacity_bytes(entry, needed.saturating_mul(2).max(3))
    }
}

/// Whole prospective Vec backing while its previous backing is still live.
pub(crate) fn vector_growth_bytes(element: usize, len: usize, capacity: usize) -> u64 {
    if len < capacity {
        0
    } else {
        capacity_bytes(element, capacity.saturating_mul(2).max(4))
    }
}

/// Scratch bytes of `count` nested event-vector elements (`PendingPoint`
/// events and the point event lists `derive_blocks` clones): the lanes a
/// top-level scratch recompute cannot read in O(1).
pub(crate) fn event_element_bytes(count: usize) -> u64 {
    GROWTH_FACTOR.saturating_mul((count as u64).saturating_mul(heap(size_of::<SemanticEvent>())))
}

/// Bytes of `capacity` entries of a scratch map or vector: the actual
/// allocation the collection holds, rounded to the allocator's size.
pub(crate) fn capacity_bytes(entry: usize, capacity: usize) -> u64 {
    heap(entry.saturating_mul(capacity))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn construction_overflow_refuses_and_keeps_guards_consistent() {
        let budget = crate::analyzer::semantic::SemanticBudget::producer();
        let mut first = budget.construction_reservation();
        let mut second = budget.construction_reservation();
        first.reserve(usize::MAX).unwrap();
        let local = first.reserve(1).unwrap_err();
        assert_eq!(local.live_bytes, usize::MAX);
        let shared = second.reserve(1).unwrap_err();
        assert_eq!(shared.live_bytes, usize::MAX);
        assert_eq!(second.bytes(), 0);
        drop(second);
        drop(first);
        assert_eq!(
            budget.lowering_memory().unwrap().lock().unwrap().peak(),
            usize::MAX
        );
        budget.construction_reservation().reserve(1).unwrap();
    }

    #[test]
    fn computed_reservations_match_with_and_without_admission() {
        let budget =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::new(100, None);
        let mut unbounded = ConstructionReservation::new(None, false);
        let mut bounded = ConstructionReservation::new(Some(&budget), false);
        for bytes in [12, 17, 9] {
            unbounded.reserve(bytes).unwrap();
            bounded.reserve(bytes).unwrap();
            assert_eq!(unbounded.bytes(), bounded.bytes());
        }
        let mut unbounded_parts = ConstructionReservation::default();
        let mut bounded_parts = ConstructionReservation::default();
        unbounded.take_into(&mut unbounded_parts);
        bounded.take_into(&mut bounded_parts);
        assert_eq!(unbounded_parts.bytes(), bounded_parts.bytes());
        assert!(bounded_parts.reserve(63).is_err());
        assert_eq!(bounded_parts.bytes(), 38);
        bounded_parts.release_all();
        unbounded_parts.release_all();
    }

    /// The nested-element weight must cover every nested row type, or a
    /// procedure dense in that row under-reserves its parts.
    #[test]
    fn nested_row_max_covers_the_largest_nested_rows() {
        assert!(nested_row_max() >= size_of::<CallableTarget>());
        assert!(nested_row_max() >= size_of::<CleanupChainNode>());
        assert!(nested_row_max() >= size_of::<GuardedPatternProjection>());
        assert!(nested_row_max() >= size_of::<DeclarationSegment>());
        assert!(nested_row_max() >= size_of::<SemanticCallArgument>());
    }

    #[test]
    fn parts_bytes_grow_with_the_census() {
        let one = parts_census_bytes(SemanticWork {
            program_points: 1,
            events: 2,
            nested_entries: 3,
            ..SemanticWork::default()
        });
        let two = parts_census_bytes(SemanticWork {
            program_points: 2,
            events: 4,
            nested_entries: 6,
            ..SemanticWork::default()
        });
        assert!(one > 0);
        assert_eq!(two, 2 * one);
    }
}
