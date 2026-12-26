//! The intra-procedural fixpoint behind partial flows. A fact is a seed port,
//! a carrier, an uncertainty bit and the calls its
//! paths crossed. Every call site is a boundary: facts flow through the
//! procedure's own relations and control edges only.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant};

use crate::analyzer::semantic::partial_flow::FileLocalProjectionHost;

use crate::analyzer::semantic::partial_flow::ports::CallSlotPhase;
use crate::analyzer::semantic::partial_flow::ports::HeapSelector;

use crate::analyzer::semantic::partial_flow::ports::PartialFlowPort;

use crate::analyzer::semantic::partial_flow::ports::PortId;

use crate::analyzer::semantic::partial_flow::ports::PortTable;

use crate::analyzer::semantic::FieldMatch;
use crate::analyzer::semantic::partial_flow::ports::DirectAwaits;
use crate::analyzer::semantic::partial_flow::ports::call_port_values;
use crate::analyzer::semantic::partial_flow::ports::field_path_match;

#[cfg(test)]
use crate::analyzer::semantic::partial_flow::ports::heap_ports_overlap;
use crate::analyzer::semantic::partial_flow::ports::heap_selectors;

use crate::analyzer::semantic::partial_flow::file_local_procedure_relations;
use crate::analyzer::semantic::partial_flow::ports::port_of_endpoint;
use crate::analyzer::semantic::partial_flow::ports::written_heap_ports;

use crate::analyzer::semantic::partial_flow::rules::{GuardEdgeKill, guard_edge_kills};

use crate::analyzer::semantic::partial_flow::rules::invalidates_source;

use crate::analyzer::semantic::partial_flow::rules::{
    is_same_event_supplement, joins_same_event_alternatives, kills_target, same_event_rule,
};

use crate::analyzer::semantic::ir::{CallableTarget, CallableTargetResolution};
use crate::analyzer::semantic::oracle::call::{
    CallArgumentEndpoint, CallPassingMode, CallStorageRelationIndex, CallStorageSharing,
    CallWrittenMember, argument_shares_storage_with_formal, direct_formal_store_fields,
};
use crate::analyzer::semantic::{SemanticProviderError, SourceAnchor};

use crate::analyzer::semantic::ids::{SemanticDigestHasher, StableDigest};
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::profiling;
use brokk_bifrost_core::retention_budget::{ENTRY_OVERHEAD_BYTES, RetainedBytes, RetentionBudget};

use crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmBudget;

use crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest;

use crate::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmError, FeasibleSuccessors, ProcedureFeasibility, depth_first_order,
    strongly_connected_components_with_order,
};

use crate::analyzer::semantic::icfg::is_call_scaffolding;

use crate::analyzer::semantic::workspace_oracle::gap_impacts_value_flow;

use crate::analyzer::semantic::workspace_oracle::project_procedure_relations;

use crate::analyzer::semantic::AbstractLocation;

use crate::analyzer::semantic::BindingOriginIndex;

use crate::analyzer::semantic::AccessPath;

use crate::analyzer::semantic::AccessPathRoot;

use crate::analyzer::semantic::AccessPathTail;

use crate::analyzer::semantic::AccessSelector;

use crate::analyzer::semantic::CallSiteId;

use crate::analyzer::semantic::CandidateCoverage;

use crate::analyzer::semantic::CaptureId;

use crate::analyzer::semantic::ControlContinuation;
use crate::analyzer::semantic::ControlEdgeId;

use crate::analyzer::semantic::ControlEdgeKind;

use crate::analyzer::semantic::IndexSelector;

use crate::analyzer::semantic::MemoryLocationKind;

use crate::analyzer::semantic::ObservationPhase;

use crate::analyzer::semantic::OracleCallContext;

use crate::analyzer::semantic::OracleLimits;

use crate::analyzer::semantic::ProcedureHandle;

use crate::analyzer::semantic::ProcedurePortHandle;

use crate::analyzer::semantic::ProcedurePortKind;

use crate::analyzer::semantic::ProcedureSemantics;

use crate::analyzer::semantic::ProgramPointId;

use crate::analyzer::semantic::ScopedSemanticLocator;

use crate::analyzer::semantic::SemanticArtifact;

use crate::analyzer::semantic::SemanticBudget;

use crate::analyzer::semantic::SemanticExecutionBudget;
use crate::analyzer::semantic::provider::BudgetRefusal;

use crate::analyzer::semantic::SemanticCallSite;

use crate::analyzer::semantic::SemanticEffect;

use crate::analyzer::semantic::SemanticOutcome;

use crate::analyzer::semantic::SemanticRequest;

use crate::analyzer::semantic::SemanticValueKind;

use crate::analyzer::semantic::ValueFlowEndpoint;

use crate::analyzer::semantic::ValueFlowKind;

use crate::analyzer::semantic::ValueFlowRelationKind;

use crate::analyzer::semantic::ValueFlowSnapshot;

use crate::analyzer::semantic::ValueId;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use std::sync::Arc;

pub use brokk_bifrost_semantic_api::analyzer::semantic::partial_flow::fixpoint::{
    CrossedCalls, PartialFlow, PartialFlowOutcome, ProcedurePartialFlows,
};

/// The most path classes one fact keeps. When a fact's distinct path classes
/// exceed it, the fact keeps one class from then on, the union of every
/// class's calls. That class is no better than any real path, so a quality
/// computed from it can only be lower than the ICFG engine's, never higher.
/// Without a bound, a procedure with several branches in sequence, each arm
/// holding its own call, would keep exponentially many classes.
pub const MAX_CROSSED_CLASSES: usize = 16;

// A per-procedure solver limit, calibrated against the #6392 corpora. Changing
// it changes the stored derivation and requires a semantic IR rows-version bump.
// Maximum measured: 300,017,377 in drive_scheduler_inner,
// crates/bifrost-store/src/analyzer/resolution/fact_resolution/demand_scheduler.rs.
// Its 13% rise from 264,531,860 is the expected cost of taken chains rerunning
// on every predecessor visit. Wasmtime's cranelift/codegen/src/isa/s390x/inst/
// emit_tests.rs::test_s390x_binemit visits 219,120,293 facts. The cap exceeds
// ten times the corpus maximum (3,000,173,770), rounded up with headroom.
const MAX_PARTIAL_FLOW_FACT_VISITS: usize = 3_500_000_000;

// Frozen per-procedure deterministic state-byte limits (#21453). Changing
// either cap changes stored or queried stops and requires a
// `semantic-ir-rows.tokens` entry. Both limits are independent frozen named
// constants (never derived from each other at runtime).
//
// Three-mode calibration (2026-12-14, CI no-JDK, --profile measure,
// BIFROST_PARALLELISM=1, creation-site witness accounting + checked linear/
// nested/(5M+2)-bitmap preflight reserve + variable heap-port pricing;
// Wasmtime `test_s390x_binemit` was not checked out locally during calibration):
// - Mode 1 (producer, RETIRE_LOCAL_CARRIERS = true):
//   * `demand_scheduler.rs::drive_scheduler_inner`: 76.59 MB (73.0 MiB)
//   * 15 largest production `.rs` files in `crates/` (31,968 procedures):
//     max 133.24 MB (127.1 MiB) in `fact_resolution.rs::evaluate_states_with_constructed`,
//     0 ExceededBudget
//   * 198 non-`vm.go` files of `lestrrat-go/jwx@v1.2.29` (2,122 procedures):
//     max 1.54 MB in `encoder/opcode.go::Dump`, 0 ExceededBudget
//   * 4 `goccy/go-json/internal/encoder/*/vm.go::Run` procedures: all 4 hit
//     512 MiB deterministically at 129.89M visits (40.81 MB setup, 484.15 MB
//     in_states, 8.99 MB worklist)
//   * 512 MiB gives 4.03x headroom over the Mode 1 max and 7.01x over
//     `drive_scheduler_inner`.
//   * Concurrency bound: parse-time semantic IR backfill runs on a dedicated
//     Rayon pool of width `default_parallelism()` (`core/analyzer/config.rs`),
//     with in-flight lowerings capped at pool width (`backfill_flight.rs`),
//     giving worst-case `default_parallelism() x 512 MiB` logical solver state.
const MAX_PRODUCER_PARTIAL_FLOW_STATE_BYTES: usize = 512 * 1024 * 1024;

// - Mode 2 / Mode 3 (query, RETIRE_LOCAL_CARRIERS = false, creation-site
//   witnesses):
//   * `demand_scheduler.rs::drive_scheduler_inner`: Mode 2 336.84 MB (321.2 MiB),
//     Mode 3 creation-site 380.34 MB (362.7 MiB)
//   * 15 largest `.rs` files top-7 union: max Mode 2 587.10 MB (559.9 MiB),
//     Mode 3 creation-site 589.33 MB (562.0 MiB) in `evaluate_states_with_constructed`
//   * 198 non-`vm.go` jwx files: max Mode 2 3.10 MB, Mode 3 creation-site 4.21 MB
//   * 2 GiB gives 3.64x headroom over Mode 3 max and 5.65x over
//     `drive_scheduler_inner`.
//   * Concurrency bound: policy batches default to `min(parallelism, 8)`
//     (`policy/parallel.rs`, overridable via `BIFROST_POLICY_PARALLELISM`) and
//     MCP `flow_query` runs synchronously per request (`x 2 GiB` logical),
//     workspace overrides, call masks, active barrier filters, edge kills,
//     killed conditional partitions and foreign mounts bypass the stored stop
//     and remain bounded by the 2 GiB query cap. Unfiltered file-local Base
//     paths use the 512 MiB producer stop as a terminal admission rule through
//     the stored exceeded_partial_flow_procedures summary.
const MAX_QUERY_PARTIAL_FLOW_STATE_BYTES: usize = 2 * 1024 * 1024 * 1024;

// Frozen canonical logical-byte weights for deterministic fixpoint memory
// accounting (#21453). Never use runtime `size_of`, `.capacity()`, `Arc`
// refcounts, RSS, or file/mount path lengths in stop decisions. Each constant
// is guarded below against native struct growth so layout changes cannot
// silently move persisted stops without a lever token.
const FACT_KEY_AND_NODE_LOGICAL_BYTES: usize = 104;
const CROSSED_HEADER_LOGICAL_BYTES: usize = 16;
const CROSSED_SET_HEADER_LOGICAL_BYTES: usize = 16;
const CROSSED_WORD_LOGICAL_BYTES: usize = 8;
const WITNESS_HEADER_LOGICAL_BYTES: usize = 16;
const WITNESS_STEP_LOGICAL_BYTES: usize = 32;
const DIRTY_SEED_LOGICAL_BYTES: usize = 4;
const WORKLIST_HEAP_ENTRY_LOGICAL_BYTES: usize = 16;
const WORKLIST_STACK_ENTRY_LOGICAL_BYTES: usize = 8;
const SEED_ENTRY_LOGICAL_BYTES: usize = 16;
const SETUP_PORT_LOGICAL_BYTES: usize = 64;
const SETUP_SELECTOR_LOGICAL_BYTES: usize = 64;
const IMPLICIT_TARGET_LOGICAL_BYTES: usize = 4;
const OUTPUT_FLOW_RECORD_LOGICAL_BYTES: usize = 64;
const OUTPUT_DISCHARGED_GAP_LOGICAL_BYTES: usize = 32;
const OUTPUT_CALL_ID_LOGICAL_BYTES: usize = 4;
const FINALIZATION_PORT_INDEX_LOGICAL_BYTES: usize = 64;

const _: () = {
    assert!(
        FACT_KEY_AND_NODE_LOGICAL_BYTES
            >= 32 + std::mem::size_of::<(u32, u32)>() + std::mem::size_of::<Fact>()
    );
    assert!(
        FACT_KEY_AND_NODE_LOGICAL_BYTES
            >= 32 + std::mem::size_of::<(u32, ExtraTarget)>() + std::mem::size_of::<Fact>()
    );
    assert!(CROSSED_HEADER_LOGICAL_BYTES >= 2 * std::mem::size_of::<usize>());
    assert!(CROSSED_SET_HEADER_LOGICAL_BYTES >= std::mem::size_of::<Box<[u64]>>());
    assert!(CROSSED_WORD_LOGICAL_BYTES >= std::mem::size_of::<u64>());
    assert!(WITNESS_HEADER_LOGICAL_BYTES >= 2 * std::mem::size_of::<usize>());
    assert!(WITNESS_STEP_LOGICAL_BYTES >= std::mem::size_of::<WitnessStep>());
    assert!(DIRTY_SEED_LOGICAL_BYTES >= std::mem::size_of::<u32>());
    assert!(WORKLIST_HEAP_ENTRY_LOGICAL_BYTES >= std::mem::size_of::<Reverse<(usize, usize)>>());
    assert!(WORKLIST_STACK_ENTRY_LOGICAL_BYTES >= std::mem::size_of::<usize>());
    assert!(SEED_ENTRY_LOGICAL_BYTES >= std::mem::size_of::<(u32, u32, bool)>());
    assert!(IMPLICIT_TARGET_LOGICAL_BYTES >= std::mem::size_of::<u32>());
    assert!(OUTPUT_FLOW_RECORD_LOGICAL_BYTES >= std::mem::size_of::<PartialFlow>());
    assert!(OUTPUT_FLOW_RECORD_LOGICAL_BYTES >= std::mem::size_of::<ExtraFlow>());
    assert!(OUTPUT_CALL_ID_LOGICAL_BYTES >= std::mem::size_of::<CallSiteId>());
};

fn crossed_logical_bytes(crossed: &Crossed) -> Option<usize> {
    let words = crossed.sets.first().map_or(0, |set| set.len());
    let per_set = words
        .checked_mul(CROSSED_WORD_LOGICAL_BYTES)?
        .checked_add(CROSSED_SET_HEADER_LOGICAL_BYTES)?;
    crossed
        .sets
        .len()
        .checked_mul(per_set)?
        .checked_add(CROSSED_HEADER_LOGICAL_BYTES)
}

fn crossed_materialized_bytes(crossed: &Crossed) -> Option<usize> {
    let popcount = crossed.sets.iter().try_fold(0usize, |acc, set| {
        let bits = set
            .iter()
            .fold(0usize, |sum, word| sum + word.count_ones() as usize);
        acc.checked_add(bits)
    })?;
    crossed
        .sets
        .len()
        .checked_mul(CROSSED_SET_HEADER_LOGICAL_BYTES)?
        .checked_add(popcount.checked_mul(OUTPUT_CALL_ID_LOGICAL_BYTES)?)
}

fn witness_logical_bytes(witness: &Witness) -> Option<usize> {
    let Some(steps) = witness.as_deref() else {
        return Some(0);
    };
    steps
        .len()
        .checked_mul(WITNESS_STEP_LOGICAL_BYTES)?
        .checked_add(WITNESS_HEADER_LOGICAL_BYTES)
}

fn fact_entry_logical_bytes(fact: &Fact) -> Option<usize> {
    FACT_KEY_AND_NODE_LOGICAL_BYTES.checked_add(crossed_logical_bytes(&fact.crossed)?)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct StateBytesBreakdown {
    setup: usize,
    in_states: usize,
    active_live: usize,
    flows: usize,
    worklist: usize,
    witness_created: usize,
}

impl StateBytesBreakdown {
    fn total(self) -> Option<usize> {
        self.setup
            .checked_add(self.in_states)?
            .checked_add(self.active_live)?
            .checked_add(self.flows)?
            .checked_add(self.worklist)?
            .checked_add(self.witness_created)
    }
}

// Deterministic logical solver-state bound, independent of native layout,
// allocator behavior, and paths; this is not a physical RSS ceiling.
// Persistent multiplicative state is charged exactly: in_states, active_live,
// flows, dynamic worklist queues, seeds, implicit targets, edge kills,
// unique ports including selector text, created witnesses, final output,
// its boundary port-census index, and discharged-gap output keys.
// A checked one-time reserve covers procedure-local linear and nested setup
// and worst-case crossed-call bitmap scratch through the final proof census.
// Borrowed lowered semantics and value flow, allocator and B-tree slack,
// callee-sized direct_formal_store_fields/file_local_procedure_relations/
// written_heap_ports projections
// under SemanticBudget, and downstream SQLite encoding are outside this bound.
// SemanticBudget::producer() (#12363) separately budgets lowering.
#[derive(Debug, Clone)]
struct FixpointStateBudget {
    limit_bytes: usize,
    current: StateBytesBreakdown,
    peak_bytes: usize,
    peak_breakdown: StateBytesBreakdown,
    finalization_output_bytes: usize,
}

#[must_use = "setup byte charge must be released to FixpointStateBudget"]
struct SetupCharge {
    bytes: usize,
}

impl SetupCharge {
    fn zero() -> Self {
        Self { bytes: 0 }
    }
    fn bytes(&self) -> usize {
        self.bytes
    }
    fn admit(
        &mut self,
        amount: usize,
        budget: &mut FixpointStateBudget,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        budget.add_setup_bytes(amount, traversal)?;
        self.bytes = self.bytes.checked_add(amount).expect("admitted setup fits");
        Ok(())
    }
    fn absorb(&mut self, mut other: Self) {
        let transferred = std::mem::take(&mut other.bytes);
        self.bytes = self
            .bytes
            .checked_add(transferred)
            .expect("admitted setup fits");
    }
    fn split(&mut self, amount: usize) -> Self {
        self.bytes = self
            .bytes
            .checked_sub(amount)
            .expect("charged setup exists");
        Self { bytes: amount }
    }
    fn refund_partial(&mut self, amount: usize, budget: &mut FixpointStateBudget) {
        self.split(amount).release(budget);
    }
    fn release(mut self, budget: &mut FixpointStateBudget) {
        budget.sub_setup(self.bytes);
        self.bytes = 0;
    }
    fn disarm_for_abort(mut self) {
        self.bytes = 0;
    }
}
#[cfg(debug_assertions)]
impl Drop for SetupCharge {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            debug_assert_eq!(self.bytes, 0, "setup charge leaked");
        }
    }
}

#[derive(Clone, Copy)]
struct StateBudgetStopSnapshot {
    current_total: usize,
    peak_bytes: usize,
    peak_breakdown: StateBytesBreakdown,
    finalization_output_bytes: usize,
    limit_bytes: usize,
}

enum SolveAbort<E> {
    QueryBudget,
    TraversalLimit,
    StateBudget {
        snapshot: StateBudgetStopSnapshot,
        site: &'static str,
        zero_fact_visits: bool,
    },
    Filter(E),
}

impl FixpointStateBudget {
    fn new(limit_bytes: usize) -> Self {
        Self {
            limit_bytes,
            current: StateBytesBreakdown::default(),
            peak_bytes: 0,
            peak_breakdown: StateBytesBreakdown::default(),
            finalization_output_bytes: 0,
        }
    }

    fn stop_snapshot(&self) -> StateBudgetStopSnapshot {
        StateBudgetStopSnapshot {
            current_total: self.current_total(),
            peak_bytes: self.peak_bytes,
            peak_breakdown: self.peak_breakdown,
            finalization_output_bytes: self.finalization_output_bytes,
            limit_bytes: self.limit_bytes,
        }
    }
    fn abort<E>(&self, site: &'static str) -> SolveAbort<E> {
        SolveAbort::StateBudget {
            snapshot: self.stop_snapshot(),
            site,
            zero_fact_visits: false,
        }
    }
    fn abort_overflow<E>(
        &self,
        traversal: &SemanticExecutionBudget,
        site: &'static str,
    ) -> SolveAbort<E> {
        let _refusal = traversal.refuse_local_limit();
        self.abort(site)
    }
    fn admit<E>(
        &mut self,
        bytes: usize,
        traversal: &SemanticExecutionBudget,
        site: &'static str,
    ) -> Result<(), SolveAbort<E>> {
        self.add_setup_bytes(bytes, traversal)
            .map_err(|_| self.abort(site))
    }
    fn admit_count<E>(
        &mut self,
        count: usize,
        unit_bytes: usize,
        traversal: &SemanticExecutionBudget,
        site: &'static str,
    ) -> Result<(), SolveAbort<E>> {
        self.add_setup_count(count, unit_bytes, traversal)
            .map_err(|_| self.abort(site))
    }

    fn current_total(&self) -> usize {
        self.current.total().unwrap_or(usize::MAX)
    }

    fn apply_pool_delta(
        &mut self,
        pool: impl FnOnce(&mut StateBytesBreakdown) -> &mut usize,
        added: usize,
        removed: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        self.apply_pool_and_witness_delta(pool, added, removed, 0, traversal)
    }

    fn apply_pool_and_witness_delta(
        &mut self,
        pool: impl FnOnce(&mut StateBytesBreakdown) -> &mut usize,
        added: usize,
        removed: usize,
        witness_created: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        let mut next = self.current;
        let field = pool(&mut next);
        debug_assert!(
            *field >= removed,
            "fixpoint state budget underflow: current={} removed={}",
            *field,
            removed
        );
        *field -= removed;
        let Some(updated) = field.checked_add(added) else {
            return Err(traversal.refuse_local_limit());
        };
        *field = updated;
        if witness_created > 0 {
            let Some(updated_witness) = next.witness_created.checked_add(witness_created) else {
                return Err(traversal.refuse_local_limit());
            };
            next.witness_created = updated_witness;
        }
        let Some(total) = next.total() else {
            return Err(traversal.refuse_local_limit());
        };
        if total > self.limit_bytes {
            if total > self.peak_bytes {
                self.peak_bytes = total;
                self.peak_breakdown = next;
            }
            return Err(traversal.refuse_local_limit());
        }
        self.current = next;
        if total > self.peak_bytes {
            self.peak_bytes = total;
            self.peak_breakdown = self.current;
        }
        Ok(())
    }

    fn add_setup_count(
        &mut self,
        count: usize,
        unit_bytes: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        let Some(bytes) = count.checked_mul(unit_bytes) else {
            return Err(traversal.refuse_local_limit());
        };
        if bytes == 0 {
            return Ok(());
        }
        self.apply_pool_delta(|pools| &mut pools.setup, bytes, 0, traversal)
    }

    fn add_setup_bytes(
        &mut self,
        bytes: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        self.apply_pool_delta(|pools| &mut pools.setup, bytes, 0, traversal)
    }

    fn sub_setup(&mut self, bytes: usize) {
        debug_assert!(
            self.current.setup >= bytes,
            "fixpoint setup budget underflow: current={} removed={}",
            self.current.setup,
            bytes
        );
        self.current.setup -= bytes;
    }

    fn add_worklist_count(
        &mut self,
        count: usize,
        unit_bytes: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        let Some(bytes) = count.checked_mul(unit_bytes) else {
            return Err(traversal.refuse_local_limit());
        };
        if bytes == 0 {
            return Ok(());
        }
        self.apply_pool_delta(|pools| &mut pools.worklist, bytes, 0, traversal)
    }

    fn sub_worklist(&mut self, bytes: usize) {
        debug_assert!(
            self.current.worklist >= bytes,
            "fixpoint worklist budget underflow: current={} removed={}",
            self.current.worklist,
            bytes
        );
        self.current.worklist -= bytes;
    }

    fn transfer_in_states_to_active_live(&mut self, bytes: usize) {
        debug_assert!(
            self.current.in_states >= bytes,
            "fixpoint in_states transfer underflow: current={} moved={}",
            self.current.in_states,
            bytes
        );
        self.current.in_states -= bytes;
        self.current.active_live += bytes;
    }

    fn add_active_live(
        &mut self,
        bytes: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        if bytes == 0 {
            return Ok(());
        }
        self.apply_pool_delta(|pools| &mut pools.active_live, bytes, 0, traversal)
    }

    fn sub_active_live(&mut self, bytes: usize) {
        debug_assert!(
            self.current.active_live >= bytes,
            "fixpoint active_live underflow: current={} removed={}",
            self.current.active_live,
            bytes
        );
        self.current.active_live -= bytes;
    }

    fn apply_in_states_delta(
        &mut self,
        added: usize,
        removed: usize,
        witness_created: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        self.apply_pool_and_witness_delta(
            |pools| &mut pools.in_states,
            added,
            removed,
            witness_created,
            traversal,
        )
    }

    fn apply_active_live_delta(
        &mut self,
        added: usize,
        removed: usize,
        witness_created: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        self.apply_pool_and_witness_delta(
            |pools| &mut pools.active_live,
            added,
            removed,
            witness_created,
            traversal,
        )
    }

    fn apply_flows_delta(
        &mut self,
        added: usize,
        removed: usize,
        witness_created: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        self.apply_pool_and_witness_delta(
            |pools| &mut pools.flows,
            added,
            removed,
            witness_created,
            traversal,
        )
    }

    fn check_finalization_output(
        &mut self,
        output_bytes: usize,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        self.finalization_output_bytes = output_bytes;
        let Some(total) = self
            .current
            .total()
            .and_then(|cur| cur.checked_add(output_bytes))
        else {
            return Err(traversal.refuse_local_limit());
        };
        if total > self.peak_bytes {
            self.peak_bytes = total;
            self.peak_breakdown = self.current;
        }
        if total > self.limit_bytes {
            return Err(traversal.refuse_local_limit());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
struct FactMap<K> {
    map: BTreeMap<K, Fact>,
    bytes: usize,
}

impl<K: Ord> FactMap<K> {
    fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            bytes: 0,
        }
    }

    #[cfg(feature = "test-support")]
    fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(feature = "test-support")]
    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn bytes(&self) -> usize {
        self.bytes
    }

    #[cfg(debug_assertions)]
    fn recompute_bytes(&self) -> usize {
        self.map
            .values()
            .map(|fact| fact_entry_logical_bytes(fact).expect("admitted fact fits usize"))
            .sum()
    }
}

fn record_state_budget_stop_metrics(
    traversal: &SemanticExecutionBudget,
    budget: StateBudgetStopSnapshot,
    site: &'static str,
    procedure: &ProcedureHandle,
) {
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = (budget.peak_breakdown, budget.finalization_output_bytes);
    #[cfg(any(test, feature = "test-support"))]
    record_fixpoint_test_metrics(|metrics| {
        metrics.fact_visits = traversal.work().traversal_steps;
        metrics.peak_state_bytes = budget.peak_bytes;
        metrics.peak_setup_bytes = budget.peak_breakdown.setup;
        metrics.peak_in_states_bytes = budget.peak_breakdown.in_states;
        metrics.peak_active_live_bytes = budget.peak_breakdown.active_live;
        metrics.peak_flows_bytes = budget.peak_breakdown.flows;
        metrics.peak_worklist_bytes = budget.peak_breakdown.worklist;
        metrics.finalization_output_bytes = budget.finalization_output_bytes;
        #[cfg(test)]
        {
            metrics.stop_current_bytes = budget.current_total;
            metrics.stop_site = site;
        }
        metrics.witness_created_bytes = budget.peak_breakdown.witness_created;
    });
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "partial_flows.fixpoint outcome=ExceededBudget reason=state_bytes site={site} state_bytes={} peak_state_bytes={} limit_bytes={} facts_visited={} flows=0 procedure={:?}",
            budget.current_total,
            budget.peak_bytes,
            budget.limit_bytes,
            traversal.work().traversal_steps,
            procedure.semantics().locator(),
        )
    });
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FIXPOINT_LIMIT_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_PARTIAL_FLOW_FACT_VISITS) };
    static PRODUCER_STATE_LIMIT_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_PRODUCER_PARTIAL_FLOW_STATE_BYTES) };
}

#[cfg(any(test, feature = "test-support"))]
fn producer_state_limit() -> usize {
    PRODUCER_STATE_LIMIT_FOR_TEST.with(std::cell::Cell::get)
}

#[cfg(not(any(test, feature = "test-support")))]
fn producer_state_limit() -> usize {
    MAX_PRODUCER_PARTIAL_FLOW_STATE_BYTES
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn with_producer_state_budget_for_test<T>(limit: usize, run: impl FnOnce() -> T) -> T {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            PRODUCER_STATE_LIMIT_FOR_TEST.with(|current| current.set(self.0));
        }
    }
    let old = PRODUCER_STATE_LIMIT_FOR_TEST.with(|current| current.replace(limit));
    let _restore = Restore(old);
    run()
}

/// Temporarily lower the fixed traversal limit for a producer regression.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn with_fixed_limit_for_test<T>(limit: usize, run: impl FnOnce() -> T) -> T {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            FIXPOINT_LIMIT_FOR_TEST.with(|current| current.set(self.0));
        }
    }
    let old = FIXPOINT_LIMIT_FOR_TEST.with(|current| current.replace(limit));
    let _restore = Restore(old);
    run()
}

/// The union of two flows' crossed-call sets, reduced to the sets that no
/// other set is a subset of, for one flow that two derivations reach. More
/// than [`MAX_CROSSED_CLASSES`] sets become their union.
pub fn join_crossed(left: &[Box<[CallSiteId]>], right: &[Box<[CallSiteId]>]) -> CrossedCalls {
    let mut sets = left.iter().chain(right).cloned().collect::<Vec<_>>();
    sets.sort();
    sets.dedup();
    let subset = |small: &[CallSiteId], large: &[CallSiteId]| {
        small.iter().all(|call| large.binary_search(call).is_ok())
    };
    let minimal = sets
        .iter()
        .filter(|set| {
            !sets
                .iter()
                .any(|other| other.len() < set.len() && subset(other, set))
        })
        .cloned()
        .collect::<Vec<_>>();
    if minimal.len() <= MAX_CROSSED_CLASSES {
        return minimal.into_boxed_slice();
    }
    let mut union = minimal.into_iter().flatten().collect::<Vec<_>>();
    union.sort();
    union.dedup();
    vec![union.into_boxed_slice()].into_boxed_slice()
}

/// Live facts at one program point, keyed by `(carrier, seed)`. The map is
/// ordered by carrier so that the facts on one carrier form a range.
type Facts = FactMap<(u32, u32)>;

/// The derivation of one fact: the seed's marker and each relation application
/// that produced it, in order. Empty-by-`None` unless witnesses are recorded.
type Witness = Option<Arc<[WitnessStep]>>;

/// One fact's uncertainty, crossed calls and, when witnesses are recorded,
/// one derivation. When two derivations of one fact differ in uncertainty,
/// the uncertain one is kept, because it is the one the result must report.
/// The crossed calls of both are kept.
#[derive(Debug, Clone)]
struct Fact {
    uncertain: bool,
    crossed: Crossed,
    witness: Witness,
}

/// The crossed calls of one fact: for each distinct class of its paths, the
/// call sites the fact went past (from the call's point to its own
/// continuation), as a bit set over the procedure's call-site indexes. No
/// set is a superset of another, because a path class that crossed more
/// calls is never better than one that crossed fewer, and the sets are
/// sorted, so equal antichains compare equal.
///
/// `widened` marks the single union class a fact keeps once its classes
/// exceeded [`MAX_CROSSED_CLASSES`]. A widened fact stays widened and its one
/// set only grows, so the fixpoint still terminates.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Crossed {
    sets: Arc<[Box<[u64]>]>,
    widened: bool,
}

fn is_subset(small: &[u64], large: &[u64]) -> bool {
    small
        .iter()
        .zip(large)
        .all(|(small, large)| small & !large == 0)
}

fn union_of<'a>(sets: impl Iterator<Item = &'a Box<[u64]>>, words: usize) -> Box<[u64]> {
    let mut union = vec![0u64; words].into_boxed_slice();
    for set in sets {
        for (word, bits) in union.iter_mut().zip(set.iter()) {
            *word |= bits;
        }
    }
    union
}

impl Crossed {
    /// The crossed calls of a seed: one path class that crossed nothing.
    fn start(words: usize) -> Self {
        Self {
            sets: Arc::from(vec![vec![0u64; words].into_boxed_slice()]),
            widened: false,
        }
    }

    // Widening is order-dependent: processing order changes which classes merge.
    // Both results are sound; eager scheduling changes groupings and widens less often.
    fn widen(sets: &[Box<[u64]>], words: usize) -> Self {
        Self {
            sets: Arc::from(vec![union_of(sets.iter(), words)]),
            widened: true,
        }
    }

    /// The minimal sets of `sets`, sorted, widened past the bound.
    fn reduce(mut sets: Vec<Box<[u64]>>, words: usize) -> Self {
        sets.sort();
        sets.dedup();
        let minimal = sets
            .iter()
            .filter(|set| {
                !sets
                    .iter()
                    .any(|other| other != *set && is_subset(other, set))
            })
            .cloned()
            .collect::<Vec<_>>();
        if minimal.len() > MAX_CROSSED_CLASSES {
            return Self::widen(&minimal, words);
        }
        Self {
            sets: Arc::from(minimal),
            widened: false,
        }
    }

    fn words(&self) -> usize {
        self.sets[0].len()
    }

    /// The crossed calls of a fact that both `self` and `other` derive, or
    /// `None` when that is `self`.
    fn join(&self, other: &Self) -> Option<Self> {
        if self == other {
            return None;
        }
        let words = self.words();
        if self.widened || other.widened {
            let joined = Self {
                sets: Arc::from(vec![union_of(
                    self.sets.iter().chain(other.sets.iter()),
                    words,
                )]),
                widened: true,
            };
            return (joined != *self).then_some(joined);
        }
        // Every class of `other` is already no better than one of `self`.
        if other
            .sets
            .iter()
            .all(|set| self.sets.iter().any(|kept| is_subset(kept, set)))
        {
            return None;
        }
        let joined = Self::reduce(
            self.sets.iter().chain(other.sets.iter()).cloned().collect(),
            words,
        );
        (joined != *self).then_some(joined)
    }

    /// The crossed calls after every path class crossed the call with index
    /// `call`.
    fn cross(&self, call: usize) -> Self {
        let (word, bit) = (call / 64, 1u64 << (call % 64));
        let mut any_present = false;
        let mut all_present = true;
        for set in self.sets.iter() {
            let present = set[word] & bit != 0;
            any_present |= present;
            all_present &= present;
        }
        if all_present {
            return self.clone();
        }
        let crossed = self
            .sets
            .iter()
            .map(|set| {
                let mut set = set.clone();
                set[word] |= bit;
                set
            })
            .collect::<Vec<_>>();
        if !any_present {
            // Adding the same absent bit to every set preserves equality,
            // lexicographic order, and subset relations, so reduction is
            // unnecessary in this case.
            return Self {
                sets: Arc::from(crossed),
                widened: self.widened,
            };
        }
        // A widened fact has one set, so it took one of the uniform paths.
        debug_assert!(!self.widened);
        Self::reduce(crossed, self.words())
    }

    /// The sets as sorted call sites, in sorted order.
    fn calls(&self) -> CrossedCalls {
        let mut sets = self
            .sets
            .iter()
            .map(|set| {
                let mut calls = Vec::new();
                for (word, bits) in set.iter().enumerate() {
                    let mut bits = *bits;
                    while bits != 0 {
                        let index = word * 64 + bits.trailing_zeros() as usize;
                        calls.push(
                            CallSiteId::try_from_index(index).expect("a call-site index fits u32"),
                        );
                        bits &= bits - 1;
                    }
                }
                calls.into_boxed_slice()
            })
            .collect::<Vec<_>>();
        sets.sort();
        sets.into_boxed_slice()
    }
}

/// Event ordinal of a witness step that marks a seed: the seed moved no event.
pub const SEED_EVENT: u32 = u32::MAX;

/// One step of a witness: a program point and the ordinal of the event at that
/// point that moved the value, or [`SEED_EVENT`] for the seed itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WitnessStep {
    pub point: ProgramPointId,
    pub event: u32,
    /// Exact carrier values of this selected relation, not every operand of
    /// the event. Query-only evidence; no note enters the fact lattice.
    pub source: Option<ValueId>,
    pub target: Option<ValueId>,
    pub phase: ObservationPhase,
}

/// When an extra seed or observation applies, relative to the events of its
/// point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtraPhase {
    /// Before the point's relations: the in-state of the point.
    BeforeEffects,
    /// After the point's relations and continuation seeds: its out-state.
    AfterEffects,
}

/// A carrier that a value is in at one point and phase. An extended run
/// observes it as live from that point on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtraSeed {
    pub point: ProgramPointId,
    pub phase: ExtraPhase,
    pub carrier: ValueFlowEndpoint,
}

/// A carrier whose facts an extended run records as reaching the observation
/// at one point and phase.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtraObservation {
    pub point: ProgramPointId,
    pub phase: ExtraPhase,
    pub carrier: ValueFlowEndpoint,
}

/// A query-local exact heap read and the value carriers whose source seeds
/// taint its containing value. Location writes are expanded structurally by
/// the fixpoint; value carriers apply only at source introduction, so loading
/// an old parent after a child overwrite cannot resurrect the child's taint.
#[derive(Debug, Clone)]
pub struct ImplicitHeapRead {
    pub location: AbstractLocation,
    /// Covering source carriers and whether their storage provenance is uncertain.
    pub seed_carriers: Vec<(ValueFlowEndpoint, bool)>,
    /// Extra seeds, by index, that do not expand onto this read even when
    /// their carrier covers it: another seed carries the read itself (#12777).
    pub withheld_seeds: Vec<usize>,
}

/// Exact prefix coverage for a taint read. Sibling paths and inexact paths
/// never imply coverage, and the implication only runs toward descendants.
pub fn exact_location_covers_read(parent: &AbstractLocation, child: &AbstractLocation) -> bool {
    parent.path().is_exact()
        && child.path().is_exact()
        && parent.path().root() == child.path().root()
        && heap_selectors(child.path().selectors())
            .starts_with(&heap_selectors(parent.path().selectors()))
}

/// Where a fact of an extended run arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtraTarget {
    /// The observation with this index in the run's observations.
    Observation(usize),
    /// An output port of the procedure, by its id in
    /// [`ProcedurePartialFlows::ports`].
    Port(PortId),
}

/// One fact of an extended run that started at an extra seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraFlow {
    /// Index into the run's extra seeds.
    pub seed: usize,
    pub target: ExtraTarget,
    pub uncertain: bool,
    /// The calls the fact's paths crossed, as [`PartialFlow::crossed`].
    pub crossed: CrossedCalls,
    /// The derivation of the fact, present exactly when witnesses were
    /// recorded.
    pub witness: Option<Box<[WitnessStep]>>,
}

/// The result of one extended run. `partial` holds the built-in seed flows
/// when the solve completes. `flows` holds the facts
/// that started at the extra seeds, in seed order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedPartialFlows {
    pub partial: ProcedurePartialFlows,
    pub flows: Vec<ExtraFlow>,
}

// Operational evidence remains outside the public answer and legacy codec.
struct SolvedPartialFlows {
    result: ExtendedPartialFlows,
    reusable: bool,
    fixed_limit_stop: bool,
}

impl SolvedPartialFlows {
    fn stopped_by_query_budget() -> Self {
        Self {
            result: ExtendedPartialFlows {
                partial: ProcedurePartialFlows::without_flows(PartialFlowOutcome::ExceededBudget),
                flows: Vec::new(),
            },
            reusable: false,
            fixed_limit_stop: false,
        }
    }
    fn stopped_by_fixed_limit() -> Self {
        Self {
            fixed_limit_stop: true,
            ..Self::stopped_by_query_budget()
        }
    }
    fn stopped_after_traversal(
        traversal: &SemanticExecutionBudget,
        callee_stopped: bool,
        cancellation: &CancellationToken,
    ) -> Self {
        let exhausted = traversal.work().exhausted;
        #[cfg(any(test, feature = "test-support"))]
        if exhausted && callee_stopped {
            record_fixpoint_test_metrics(|metrics| metrics.fixed_limit_after_callee_stop += 1);
        }
        if exhausted && !callee_stopped && !cancellation.is_cancelled() {
            Self::stopped_by_fixed_limit()
        } else {
            Self::stopped_by_query_budget()
        }
    }
}

/// The exact value of a carrier, if it denotes one. A storage location's
/// root is not the value stored in it and is deliberately not substituted.
pub fn observation_value(endpoint: &ValueFlowEndpoint) -> Option<ValueId> {
    match endpoint {
        ValueFlowEndpoint::Value(value) => Some(value.id()),
        ValueFlowEndpoint::Port(port) => {
            port.procedure()
                .semantics()
                .values()
                .iter()
                .find_map(|value| {
                    let matches = match (port.kind(), &value.kind) {
                        (ProcedurePortKind::Receiver, SemanticValueKind::Receiver { .. }) => true,
                        (
                            ProcedurePortKind::Parameter { ordinal },
                            SemanticValueKind::Parameter {
                                ordinal: candidate, ..
                            },
                        ) => ordinal == *candidate,
                        _ => false,
                    };
                    matches.then_some(value.id)
                })
        }
        ValueFlowEndpoint::Location(_) => None,
    }
}

/// Dense carrier index with one endpoint copy per unique carrier.
#[derive(Default)]
struct Carriers {
    buckets: HashMap<u64, CarrierBucket>,
    endpoints: Vec<ValueFlowEndpoint>,
}
enum CarrierBucket {
    One(u32),
    Many(Vec<u32>),
}
impl Carriers {
    fn hash(endpoint: &ValueFlowEndpoint) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        endpoint.hash(&mut hasher);
        hasher.finish()
    }
    fn lookup(&self, hash: u64, endpoint: &ValueFlowEndpoint) -> Option<u32> {
        match self.buckets.get(&hash)? {
            CarrierBucket::One(id) => (self.endpoints[*id as usize] == *endpoint).then_some(*id),
            CarrierBucket::Many(ids) => ids
                .iter()
                .copied()
                .find(|id| self.endpoints[*id as usize] == *endpoint),
        }
    }
    fn intern_with_hash(&mut self, endpoint: ValueFlowEndpoint, hash: u64) -> u32 {
        if let Some(id) = self.lookup(hash, &endpoint) {
            return id;
        }
        let id = u32::try_from(self.endpoints.len()).expect("a procedure's carrier count fits u32");
        self.endpoints.push(endpoint);
        match self.buckets.entry(hash) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(CarrierBucket::One(id));
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => match entry.get_mut() {
                CarrierBucket::One(first) => {
                    *entry.get_mut() = CarrierBucket::Many(vec![*first, id])
                }
                CarrierBucket::Many(ids) => ids.push(id),
            },
        }
        id
    }
    fn intern(&mut self, endpoint: &ValueFlowEndpoint) -> u32 {
        if let ValueFlowEndpoint::Value(value) = endpoint {
            return self.intern_owned(ValueFlowEndpoint::for_value(value.clone()));
        }
        let hash = Self::hash(endpoint);
        self.lookup(hash, endpoint)
            .unwrap_or_else(|| self.intern_with_hash(endpoint.clone(), hash))
    }
    fn intern_owned(&mut self, endpoint: ValueFlowEndpoint) -> u32 {
        let canonical = match endpoint {
            ValueFlowEndpoint::Value(value) => ValueFlowEndpoint::for_value(value),
            other => other,
        };
        let hash = Self::hash(&canonical);
        self.intern_with_hash(canonical, hash)
    }
}

/// One procedure's producer-only retirement proof. A rank advances only on
/// edges leaving a strongly connected component, so a use on a backedge
/// keeps its carrier live throughout the loop.
struct LocalCarrierLifetime {
    point_ranks: Vec<usize>,
    last_use_ranks: Vec<usize>,
}

impl LocalCarrierLifetime {
    fn from_producer_plan(
        semantics: &ProcedureSemantics,
        carriers: &Carriers,
        steps: &[Vec<RelationStep>],
        calls: &HashMap<CallSiteId, CallPlan>,
        observations: [&[Vec<(usize, u32)>]; 2],
        feasibility: &ProcedureFeasibility,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        let excluded = semantics
            .control_edges()
            .iter()
            .enumerate()
            .filter_map(|(index, edge)| {
                let id = ControlEdgeId::try_from_index(index).expect("validated edge index");
                (feasibility.excludes_edge(id)
                    || feasibility.is_dead(edge.source_point)
                    || feasibility.is_dead(edge.target_point))
                .then_some(id)
            });
        let graph = FeasibleSuccessors::new(semantics, excluded);
        let mut budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut budget, cancellation);
        let (components, dfs) = match strongly_connected_components_with_order(&graph, &mut request)
        {
            Ok(result) => result,
            Err(CfgAlgorithmError::Cancelled { .. }) => return None,
            Err(error) => panic!("validated control graph with unlimited visits: {error:?}"),
        };
        let mut component_ranks = vec![usize::MAX; components.components.len()];
        let mut next_rank = 0;
        let mut point_ranks = vec![0; semantics.points().len()];
        // Public SCC IDs follow dense node order. First appearances in this
        // graph's DFS reverse postorder yield the forward condensation order.
        for point in dfs.reverse_postorder {
            let component = components
                .component_of(&graph, point)
                .expect("DFS point has an SCC");
            let rank = &mut component_ranks[component];
            if *rank == usize::MAX {
                *rank = next_rank;
                next_rank += 1;
            }
            point_ranks[point.index()] = *rank;
        }
        let mut last_use_ranks = carriers
            .endpoints
            .iter()
            .map(|endpoint| match endpoint {
                ValueFlowEndpoint::Value(_) => 0,
                ValueFlowEndpoint::Port(_) | ValueFlowEndpoint::Location(_) => usize::MAX,
            })
            .collect::<Vec<_>>();
        for point in semantics.points() {
            if cancellation.is_cancelled() {
                return None;
            }
            let index = point.id.index();
            let rank = point_ranks[index];
            let mut use_carrier = |carrier: u32| {
                let last = &mut last_use_ranks[carrier as usize];
                *last = (*last).max(rank);
            };
            for step in &steps[index] {
                use_carrier(step.source);
            }
            for event in &point.events {
                if let SemanticEffect::Invoke { call_site } = event.effect {
                    for &(_, carrier) in &calls[&call_site].observed {
                        use_carrier(carrier);
                    }
                }
            }
            for observations in observations {
                for &(_, carrier) in &observations[index] {
                    use_carrier(carrier);
                }
            }
        }
        Some(Self {
            point_ranks,
            last_use_ranks,
        })
    }

    fn is_dead_before(&self, carrier: u32, rank: usize) -> bool {
        self.last_use_ranks[carrier as usize] < rank
    }
}

/// One relation of a point, reduced to what the transfer applies.
#[derive(Debug, Clone, Copy)]
struct RelationStep {
    event_index: u32,
    kind: ValueFlowRelationKind,
    source: u32,
    target: u32,
    strong_update: bool,
    direct_cell_overwrite: bool,
    kill_target: bool,
    /// The relation adds to its target instead of being a way the event
    /// writes it (see `is_same_event_supplement`).
    supplement: bool,
    invalidate_source: bool,
    uncertain: bool,
    /// The relation carries a captured source into a child's capture slot.
    captures: bool,
    before_call: bool,
}

/// The boundary facts of one call site.
#[derive(Default)]
struct CallPlan {
    /// Receiver and argument carriers, observed at the invocation.
    observed: Vec<(PortId, u32)>,
    /// Result and thrown carriers, which the call redefines.
    defined: Vec<u32>,
}

/// A query's observation policy. Implementations may only remove live facts;
/// the policy-independent producer uses the pass-through implementation.
/// An abstract carrier need not identify a value: the filter decides from the
/// structured endpoint rather than guessing a value from source text.
pub trait ObservationFilter {
    type Error;

    fn permits(
        &mut self,
        point: ProgramPointId,
        phase: ObservationPhase,
        endpoint: &ValueFlowEndpoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error>;
}

struct PassThrough;

impl ObservationFilter for PassThrough {
    type Error = std::convert::Infallible;

    fn permits(
        &mut self,
        _point: ProgramPointId,
        _phase: ObservationPhase,
        _endpoint: &ValueFlowEndpoint,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Query-scoped worklist observations for the pending-frontier regressions.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub struct FixpointTestMetrics {
    pub peak_pending_taken_maps: usize,
    pub pending_taken_maps: usize,
    /// Point, number of entry facts, and whether the visit came from the stack.
    pub transfers: Vec<(ProgramPointId, usize, bool)>,
    pub stale_heap_entries: usize,
    pub fact_visits: usize,
    pub peak_state_bytes: usize,
    pub peak_setup_bytes: usize,
    pub peak_in_states_bytes: usize,
    pub peak_active_live_bytes: usize,
    pub peak_flows_bytes: usize,
    pub peak_worklist_bytes: usize,
    pub finalization_output_bytes: usize,
    #[cfg(test)]
    finalization_port_count: usize,
    #[cfg(test)]
    finalization_flow_bytes: usize,
    #[cfg(test)]
    stop_current_bytes: usize,
    #[cfg(test)]
    stop_site: &'static str,
    pub witness_created_bytes: usize,
    pub callee_budget_stops: usize,
    pub fixed_limit_after_callee_stop: usize,
    /// Call-table rows examined while classifying extra seed placement.
    pub extra_seed_call_rows: usize,
    /// After-effects seeds processed during setup.
    pub extra_seed_after_effects: usize,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FIXPOINT_TEST_METRICS: std::cell::RefCell<Option<FixpointTestMetrics>> = const {
        std::cell::RefCell::new(None)
    };
}

/// Measure a solve on this thread without sharing counters between tests.
#[cfg(any(test, feature = "test-support"))]
pub fn with_fixpoint_test_metrics<T>(solve: impl FnOnce() -> T) -> (T, FixpointTestMetrics) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FIXPOINT_TEST_METRICS.with(|metrics| *metrics.borrow_mut() = None);
        }
    }
    FIXPOINT_TEST_METRICS.with(|metrics| {
        assert!(
            metrics.borrow().is_none(),
            "fixpoint measurements cannot nest"
        );
        *metrics.borrow_mut() = Some(FixpointTestMetrics::default());
    });
    let _reset = Reset;
    let result = solve();
    let metrics = FIXPOINT_TEST_METRICS.with(|metrics| metrics.borrow_mut().take().unwrap());
    (result, metrics)
}

#[cfg(any(test, feature = "test-support"))]
fn record_fixpoint_test_metrics(record: impl FnOnce(&mut FixpointTestMetrics)) {
    FIXPOINT_TEST_METRICS.with(|metrics| {
        if let Some(metrics) = metrics.borrow_mut().as_mut() {
            record(metrics);
        }
    });
}

/// A differential's accepted widening changes and separately observed witnesses.
#[cfg(feature = "test-support")]
#[derive(Debug, Default)]
pub struct PartialFlowReferenceComparison {
    pub crossed_differences: usize,
    pub witness_differences: usize,
    pub witness_example: Option<String>,
}

#[cfg(feature = "test-support")]
thread_local! {
    static REFERENCE_WIDENED: std::cell::RefCell<Option<std::collections::BTreeSet<(bool, u32, ExtraTarget)>>> = const {
        std::cell::RefCell::new(None)
    };
}

/// Solve identical relation snapshots with the producer and unpruned eager
/// schedules. Keep the exact ports, flows, crossed classes and outcomes so
/// tests can detect even a difference in the order of late output ports.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn compare_producer_partial_flows(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    max_fact_visits: usize,
) -> [(ProcedurePartialFlows, usize); 2] {
    fn solve<const PRUNE: bool>(
        procedure: &ProcedureHandle,
        snapshot: &ValueFlowSnapshot,
        max_fact_visits: usize,
    ) -> (ProcedurePartialFlows, usize) {
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::default();
        let execution = SemanticExecutionBudget::for_fixpoint(max_fact_visits);
        let mut request =
            SemanticRequest::with_execution_budget(&mut budget, &cancellation, &execution);
        let (result, metrics) = with_fixpoint_test_metrics(|| {
            compute_partial_flows_filtered_impl::<PassThrough, false, PRUNE>(
                procedure,
                snapshot,
                &[],
                &[],
                false,
                &[],
                &[],
                GuardProjectionMode::LegacyAutomatic,
                CallProjectionMasks::default(),
                if PRUNE {
                    MAX_PRODUCER_PARTIAL_FLOW_STATE_BYTES
                } else {
                    MAX_QUERY_PARTIAL_FLOW_STATE_BYTES
                },
                &mut PassThrough,
                &mut request,
            )
            .unwrap()
        });
        (result.result.partial, metrics.fact_visits)
    }
    [
        solve::<false>(procedure, snapshot, max_fact_visits),
        solve::<true>(procedure, snapshot, max_fact_visits),
    ]
}

/// Solve one procedure under an explicit state-byte limit, carrier-retirement
/// toggle, and witness setting for calibration and boundary tests.
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_with_state_budget(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    retire_local_carriers: bool,
    max_state_bytes: usize,
    request: &mut SemanticRequest<'_>,
) -> ExtendedPartialFlows {
    let solved = if retire_local_carriers {
        compute_partial_flows_filtered_impl::<PassThrough, false, true>(
            procedure,
            snapshot,
            extra_seeds,
            observations,
            record_witnesses,
            &[],
            &[],
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            max_state_bytes,
            &mut PassThrough,
            request,
        )
    } else {
        compute_partial_flows_filtered_impl::<PassThrough, false, false>(
            procedure,
            snapshot,
            extra_seeds,
            observations,
            record_witnesses,
            &[],
            &[],
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            max_state_bytes,
            &mut PassThrough,
            request,
        )
    };
    match solved {
        Ok(solved) => solved.result,
        Err(never) => match never {},
    }
}

/// Compare the eager solver with the original retaining, rank-heap solver.
/// Accept only crossed changes on facts widened in at least one run. Witness
/// choices are counted separately. Filters must be repeatable across the runs.
#[cfg(feature = "test-support")]
#[allow(clippy::too_many_arguments)]
pub fn compare_partial_flows_with_reference<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<(ExtendedPartialFlows, PartialFlowReferenceComparison), F::Error> {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            REFERENCE_WIDENED.with(|snapshot| *snapshot.borrow_mut() = None);
        }
    }
    REFERENCE_WIDENED.with(|snapshot| {
        assert!(
            snapshot.borrow().is_none(),
            "reference comparisons cannot nest"
        );
        *snapshot.borrow_mut() = Some(Default::default());
    });
    let _reset = Reset;
    let execution = request
        .execution_budget()
        .map(|budget| budget.fork().1)
        .unwrap_or_else(|| SemanticExecutionBudget::new(usize::MAX));
    let mut reference_request = request.staged_with_execution_budget(&execution);
    let reference = compute_partial_flows_filtered_impl::<F, true, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &[],
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        filter,
        &mut reference_request,
    )?
    .result;
    let reference_widened =
        REFERENCE_WIDENED.with(|snapshot| std::mem::take(snapshot.borrow_mut().as_mut().unwrap()));
    let eager = compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &[],
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        filter,
        request,
    )?
    .result;
    let eager_widened =
        REFERENCE_WIDENED.with(|snapshot| std::mem::take(snapshot.borrow_mut().as_mut().unwrap()));
    assert!(
        reference.partial.outcome == PartialFlowOutcome::Complete
            && eager.partial.outcome == PartialFlowOutcome::Complete,
        "reference equality requires complete answers: reference={:?}, eager={:?}",
        reference.partial.outcome,
        eager.partial.outcome,
    );
    let mut comparison = PartialFlowReferenceComparison::default();
    let mut expected = reference.clone();
    let accept = |key: (bool, u32, ExtraTarget)| {
        assert!(
            reference_widened.contains(&key) || eager_widened.contains(&key),
            "unwidened crossed difference in {:?}: {key:?}",
            procedure.semantics().locator()
        );
    };
    for (old, new) in expected.flows.iter_mut().zip(&eager.flows) {
        if old.seed == new.seed && old.target == new.target {
            if old.crossed != new.crossed {
                accept((false, u32::try_from(old.seed).unwrap(), old.target));
                comparison.crossed_differences += 1;
                old.crossed.clone_from(&new.crossed);
            }
            if old.witness != new.witness {
                comparison.witness_differences += 1;
                comparison.witness_example.get_or_insert_with(|| {
                    format!(
                        "{:?}: seed={} target={:?} reference={:?} eager={:?}",
                        procedure.semantics().locator(),
                        old.seed,
                        old.target,
                        old.witness,
                        new.witness
                    )
                });
                old.witness.clone_from(&new.witness);
            }
        }
    }
    for (old, new) in expected.partial.flows.iter_mut().zip(&eager.partial.flows) {
        if old.from == new.from && old.to == new.to && old.crossed != new.crossed {
            accept((
                true,
                u32::try_from(old.from.index()).unwrap(),
                ExtraTarget::Port(old.to),
            ));
            comparison.crossed_differences += 1;
            old.crossed.clone_from(&new.crossed);
        }
    }
    assert_eq!(
        expected,
        eager,
        "non-crossed reference difference in {:?}",
        procedure.semantics().locator()
    );
    Ok((eager, comparison))
}

struct Fixpoint<'a, 'r, F> {
    request: &'a mut SemanticRequest<'r>,
    traversal: SemanticExecutionBudget,
    filter: &'a mut F,
    semantics: &'a ProcedureSemantics,
    interference_ownership:
        crate::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership<'a>,
    /// The crossed calls of a seed: one path class that crossed nothing.
    start: Crossed,
    carriers: Carriers,
    ports: PortTable,
    interned_ports_count: usize,
    interned_port_bytes: usize,
    preflight_reserve_bytes: usize,
    witnesses: bool,
    /// The port of each seed key below `builtin_seeds.len()`: the procedure's
    /// own input seeds. Seed keys from `builtin_seeds.len()` on are extra
    /// seeds, numbered from zero.
    builtin_seeds: Vec<PortId>,
    /// Facts reaching each target, by seed key.
    flows: FactMap<(u32, ExtraTarget)>,
    steps: Vec<Vec<RelationStep>>,
    /// The output port of each capture binding of the procedure.
    capture_outs: HashMap<CaptureId, PortId>,
    calls: HashMap<CallSiteId, CallPlan>,
    /// Seeds joined after a point's own events: `(seed key, carrier, uncertain)`. A call
    /// result or thrown port seeds at its continuation, and an extra seed with
    /// the after-effects phase seeds at its point.
    continuation_seeds: Vec<Vec<(u32, u32, bool)>>,
    /// Seeds reapplied before observations: `(seed key, carrier, uncertain)`.
    before_seeds: Vec<Vec<(u32, u32, bool)>>,
    /// Merges, retreating-edge targets and before-seeded points retain history.
    retain_entry: Vec<bool>,
    /// Observations taken before a point's events: `(observation, carrier)`.
    before_observations: Vec<Vec<(usize, u32)>>,
    /// Observations taken after a point's events and continuation seeds.
    after_observations: Vec<Vec<(usize, u32)>>,
    implicit_targets: HashMap<u32, Vec<u32>>,
    /// Synthetic read carriers observe existing callee inputs; they do not
    /// introduce output ports the caller's projection never published.
    observation_only: HashSet<u32>,
    edge_kills: HashMap<(ProgramPointId, ProgramPointId, ControlEdgeKind), Vec<u32>>,
    feasibility: ProcedureFeasibility,
    local_carrier_lifetime: Option<LocalCarrierLifetime>,
    in_states: Vec<Facts>,
    worklist: Worklist,
    taken_subtree_sizes: Vec<usize>,
    state_budget: FixpointStateBudget,
    #[cfg(debug_assertions)]
    debug_witness_created: std::cell::Cell<usize>,
}

struct FinalizationParts {
    traversal: SemanticExecutionBudget,
    ports: PortTable,
    interned_ports_count: usize,
    interned_port_bytes: usize,
    builtin_seeds: Vec<PortId>,
    solved_flows: FactMap<(u32, ExtraTarget)>,
    state_budget: FixpointStateBudget,
}

impl<F> Fixpoint<'_, '_, F> {
    /// Consumes the solver and drops all propagation maps, worklists, and
    /// non-port setup collections BEFORE resetting their accounted charges so
    /// dense `Crossed::calls()` output admission never overlaps with retained
    /// solver memory.
    fn into_finalization_parts(self) -> FinalizationParts {
        let Self {
            traversal,
            ports,
            interned_ports_count,
            interned_port_bytes,
            preflight_reserve_bytes,
            builtin_seeds,
            flows: solved_flows,
            mut state_budget,
            in_states,
            worklist,
            before_seeds,
            continuation_seeds,
            implicit_targets,
            edge_kills,
            carriers,
            steps,
            capture_outs,
            calls,
            retain_entry,
            before_observations,
            after_observations,
            observation_only,
            feasibility,
            local_carrier_lifetime,
            taken_subtree_sizes,
            start,
            request: _,
            filter: _,
            semantics: _,
            interference_ownership: _,
            witnesses: _,
            #[cfg(debug_assertions)]
                debug_witness_created: _,
        } = self;
        drop(in_states);
        drop(worklist);
        drop(before_seeds);
        drop(continuation_seeds);
        drop(implicit_targets);
        drop(edge_kills);
        drop(carriers);
        drop(steps);
        drop(capture_outs);
        drop(calls);
        drop(retain_entry);
        drop(before_observations);
        drop(after_observations);
        drop(observation_only);
        drop(feasibility);
        drop(local_carrier_lifetime);
        drop(taken_subtree_sizes);
        drop(start);
        state_budget.current.in_states = 0;
        state_budget.current.active_live = 0;
        state_budget.current.worklist = 0;
        state_budget.current.setup = preflight_reserve_bytes + interned_port_bytes;
        FinalizationParts {
            traversal,
            ports,
            interned_ports_count,
            interned_port_bytes,
            builtin_seeds,
            solved_flows,
            state_budget,
        }
    }
}

/// The points of one fixpoint that still owe a transfer, and the seeds each
/// must transfer.
///
/// Retained joins keep their reverse-postorder waves in a rank heap; taken
/// trees drain eagerly from a stack, so the stack is empty whenever the heap
/// pops. A point's dirty seeds accumulate until it is taken, whichever way
/// it was reached.
struct Worklist {
    /// Dense reverse-postorder rank for each program point.
    ranks: Vec<usize>,
    /// The seed keys whose facts changed in each point's entry state, or
    /// whose seeds the point has not applied yet, since it last transferred.
    dirty: Vec<Vec<u32>>,
    /// Total raw pre-dedup entries across all `dirty` vectors.
    dirty_len: usize,
    /// Whether the point has a pending heap entry. Taking the point clears
    /// it, so an entry the stack overtook is skipped when it pops.
    queued: Vec<bool>,
    heap: BinaryHeap<Reverse<(usize, usize)>>,
    stack: Vec<usize>,
}

impl Worklist {
    fn new(ranks: Vec<usize>) -> Self {
        let point_count = ranks.len();
        Self {
            ranks,
            dirty: vec![Vec::new(); point_count],
            dirty_len: 0,
            queued: vec![false; point_count],
            heap: BinaryHeap::new(),
            stack: Vec::new(),
        }
    }

    fn mark_dirty(
        &mut self,
        index: usize,
        seeds: impl IntoIterator<Item = u32>,
        budget: &mut FixpointStateBudget,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        for seed in seeds {
            budget.add_worklist_count(1, DIRTY_SEED_LOGICAL_BYTES, traversal)?;
            self.dirty[index].push(seed);
            self.dirty_len += 1;
        }
        Ok(())
    }

    /// Queue a retained point in the rank heap, once while it is pending.
    fn schedule(
        &mut self,
        index: usize,
        budget: &mut FixpointStateBudget,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        if !self.queued[index] {
            budget.add_worklist_count(1, WORKLIST_HEAP_ENTRY_LOGICAL_BYTES, traversal)?;
            self.queued[index] = true;
            self.heap.push(Reverse((self.ranks[index], index)));
        }
        Ok(())
    }

    /// Queue taken points to drain before the heap pops again; the last one
    /// pushed is taken first.
    fn push_taken(
        &mut self,
        indices: Vec<usize>,
        budget: &mut FixpointStateBudget,
        traversal: &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal> {
        if !indices.is_empty() {
            budget.add_worklist_count(
                indices.len(),
                WORKLIST_STACK_ENTRY_LOGICAL_BYTES,
                traversal,
            )?;
            self.stack.extend(indices);
        }
        Ok(())
    }

    /// The next point to transfer, and whether it came from the taken stack.
    fn next(&mut self, budget: &mut FixpointStateBudget) -> Option<(usize, bool)> {
        if let Some(index) = self.stack.pop() {
            budget.sub_worklist(WORKLIST_STACK_ENTRY_LOGICAL_BYTES);
            return Some((index, true));
        }
        while let Some(Reverse((_, index))) = self.heap.pop() {
            budget.sub_worklist(WORKLIST_HEAP_ENTRY_LOGICAL_BYTES);
            if self.queued[index] {
                return Some((index, false));
            }
            #[cfg(feature = "test-support")]
            record_fixpoint_test_metrics(|metrics| metrics.stale_heap_entries += 1);
        }
        None
    }

    /// Take a point for transfer: it is no longer pending, and its dirty
    /// seeds, sorted and deduplicated, are returned. The active deduplicated
    /// seed buffer remains charged in `budget.worklist` until `transfer`
    /// releases it.
    fn take(&mut self, index: usize, budget: &mut FixpointStateBudget) -> (Vec<u32>, usize) {
        self.queued[index] = false;
        let mut seeds = std::mem::take(&mut self.dirty[index]);
        let raw_len = seeds.len();
        self.dirty_len -= raw_len;
        seeds.sort_unstable();
        seeds.dedup();
        let active_len = seeds.len();
        budget.sub_worklist((raw_len - active_len) * DIRTY_SEED_LOGICAL_BYTES);
        (seeds, active_len)
    }

    #[cfg(debug_assertions)]
    fn recompute_bytes(&self) -> usize {
        let dirty_entries: usize = self.dirty.iter().map(Vec::len).sum();
        debug_assert_eq!(self.dirty_len, dirty_entries);
        dirty_entries * DIRTY_SEED_LOGICAL_BYTES
            + self.heap.len() * WORKLIST_HEAP_ENTRY_LOGICAL_BYTES
            + self.stack.len() * WORKLIST_STACK_ENTRY_LOGICAL_BYTES
    }
}

/// Join one fact into a tracked map, enforcing the deterministic state-byte
/// budget before committing growth. A fact already present keeps its derivation
/// unless the incoming fact is uncertain and the present one is not, so the
/// derivation of an uncertain fact is always an uncertain path. The crossed
/// calls of both are joined. `witness` is called only when the derivation
/// changes and returns `Some((freshly_created_bytes, witness_builder))` (or `None` on
/// logical-byte overflow).
#[allow(clippy::too_many_arguments)]
fn join_tracked<K: Ord, W: FnOnce() -> Witness>(
    facts: &mut FactMap<K>,
    key: K,
    uncertain: bool,
    crossed: &Crossed,
    witness: impl FnOnce() -> Option<(usize, W)>,
    traversal: &SemanticExecutionBudget,
    budget: &mut FixpointStateBudget,
    apply_delta: fn(
        &mut FixpointStateBudget,
        usize,
        usize,
        usize,
        &SemanticExecutionBudget,
    ) -> Result<(), BudgetRefusal>,
) -> Result<bool, BudgetRefusal> {
    match facts.map.entry(key) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            let Some((created_bytes, make_witness)) = witness() else {
                return Err(traversal.refuse_local_limit());
            };
            let added = FACT_KEY_AND_NODE_LOGICAL_BYTES
                .checked_add(
                    crossed_logical_bytes(crossed).ok_or_else(|| traversal.refuse_local_limit())?,
                )
                .ok_or_else(|| traversal.refuse_local_limit())?;
            apply_delta(budget, added, 0, created_bytes, traversal)?;
            let fact = Fact {
                uncertain,
                crossed: crossed.clone(),
                witness: make_witness(),
            };
            facts.bytes += added;
            entry.insert(fact);
            Ok(true)
        }
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            let fact = entry.get_mut();
            let joined_crossed = fact.crossed.join(crossed);
            let promote_uncertain = uncertain && !fact.uncertain;
            if joined_crossed.is_none() && !promote_uncertain {
                return Ok(false);
            }
            let Some(old_bytes) = fact_entry_logical_bytes(fact) else {
                return Err(traversal.refuse_local_limit());
            };
            let (next_witness, created_bytes) = if promote_uncertain {
                let Some((created, w)) = witness() else {
                    return Err(traversal.refuse_local_limit());
                };
                (Some(w), created)
            } else {
                (None, 0)
            };
            let next_crossed_ref = joined_crossed.as_ref().unwrap_or(&fact.crossed);
            let Some(new_bytes) = FACT_KEY_AND_NODE_LOGICAL_BYTES.checked_add(
                crossed_logical_bytes(next_crossed_ref)
                    .ok_or_else(|| traversal.refuse_local_limit())?,
            ) else {
                return Err(traversal.refuse_local_limit());
            };
            apply_delta(budget, new_bytes, old_bytes, created_bytes, traversal)?;
            debug_assert!(facts.bytes >= old_bytes);
            facts.bytes = facts.bytes - old_bytes + new_bytes;
            if let Some(joined) = joined_crossed {
                fact.crossed = joined;
            }
            if let Some(w) = next_witness {
                fact.uncertain = true;
                fact.witness = w();
            }
            Ok(true)
        }
    }
}

fn carrier_range(carrier: u32) -> std::ops::Range<(u32, u32)> {
    (carrier, 0)..(carrier + 1, 0)
}

fn remove_carrier(facts: &mut Facts, carrier: u32) -> usize {
    let keys = facts
        .map
        .range(carrier_range(carrier))
        .map(|(&key, _)| key)
        .collect::<Vec<_>>();
    let mut removed_bytes = 0usize;
    for key in keys {
        if let Some(fact) = facts.map.remove(&key) {
            removed_bytes += fact_entry_logical_bytes(&fact).expect("admitted fact fits usize");
        }
    }
    debug_assert!(facts.bytes >= removed_bytes);
    facts.bytes -= removed_bytes;
    removed_bytes
}

fn take_carrier(facts: &mut Facts, carrier: u32) -> (Vec<(u32, Fact, usize)>, usize) {
    let keys = facts
        .map
        .range(carrier_range(carrier))
        .map(|(&key, _)| key)
        .collect::<Vec<_>>();
    let mut entries = Vec::with_capacity(keys.len());
    let mut removed_bytes = 0usize;
    for key in keys {
        if let Some(fact) = facts.map.remove(&key) {
            let bytes = fact_entry_logical_bytes(&fact).expect("admitted fact fits usize");
            removed_bytes += bytes;
            entries.push((key.1, fact, bytes));
        }
    }
    debug_assert!(facts.bytes >= removed_bytes);
    facts.bytes -= removed_bytes;
    (entries, removed_bytes)
}

/// The witness of a fact that `base` derived and that a relation at
/// `point` carried one step further. Invoked lazily inside `join_tracked`
/// so witness allocations and creation-site bytes are charged only when
/// an entry is inserted or promoted.
fn extend_witness<'a>(
    witnesses: bool,
    endpoints: &'a [ValueFlowEndpoint],
    base: &'a Witness,
    point: ProgramPointId,
    step: RelationStep,
    #[cfg(debug_assertions)] debug_witness_created: &'a std::cell::Cell<usize>,
) -> Option<(usize, impl FnOnce() -> Witness + 'a)> {
    let created = if witnesses {
        base.as_deref()
            .map_or(0, <[WitnessStep]>::len)
            .checked_add(1)?
            .checked_mul(WITNESS_STEP_LOGICAL_BYTES)?
            .checked_add(WITNESS_HEADER_LOGICAL_BYTES)?
    } else {
        0
    };
    Some((created, move || {
        if !witnesses {
            return None;
        }
        let mut steps = base
            .as_deref()
            .map_or_else(Vec::new, <[WitnessStep]>::to_vec);
        steps.push(WitnessStep {
            point,
            event: step.event_index,
            source: observation_value(&endpoints[step.source as usize]),
            target: observation_value(&endpoints[step.target as usize]),
            phase: ObservationPhase::AfterEffects,
        });
        #[cfg(debug_assertions)]
        debug_witness_created.set(debug_witness_created.get() + created);
        Some(Arc::from(steps))
    }))
}

fn seed_witness<'a>(
    witnesses: bool,
    endpoints: &'a [ValueFlowEndpoint],
    point: ProgramPointId,
    carrier: u32,
    phase: ObservationPhase,
    #[cfg(debug_assertions)] debug_witness_created: &'a std::cell::Cell<usize>,
) -> Option<(usize, impl FnOnce() -> Witness + 'a)> {
    let created = if witnesses {
        WITNESS_HEADER_LOGICAL_BYTES.checked_add(WITNESS_STEP_LOGICAL_BYTES)?
    } else {
        0
    };
    Some((created, move || {
        if !witnesses {
            return None;
        }
        #[cfg(debug_assertions)]
        debug_witness_created.set(debug_witness_created.get() + created);
        Some(Arc::from(vec![WitnessStep {
            point,
            event: SEED_EVENT,
            source: None,
            target: observation_value(&endpoints[carrier as usize]),
            phase,
        }]))
    }))
}

impl<F: ObservationFilter> Fixpoint<'_, '_, F> {
    #[cfg(debug_assertions)]
    fn assert_zero_drift(&self) {
        let expected_in_states: usize = self
            .in_states
            .iter()
            .map(|facts| {
                let recomputed = facts.recompute_bytes();
                debug_assert_eq!(facts.bytes(), recomputed, "in_states FactMap byte drift");
                recomputed
            })
            .sum();
        let expected_flows = self.flows.recompute_bytes();
        debug_assert_eq!(
            self.flows.bytes(),
            expected_flows,
            "flows FactMap byte drift"
        );
        let expected_worklist = self.worklist.recompute_bytes();
        let recomputed_ports: usize = self
            .ports
            .as_slice()
            .iter()
            .map(|port| partial_flow_port_logical_bytes(port).expect("admitted port fits usize"))
            .sum();
        debug_assert_eq!(
            self.interned_port_bytes, recomputed_ports,
            "port byte drift"
        );
        debug_assert_eq!(self.interned_ports_count, self.ports.as_slice().len());
        let expected_setup = self.preflight_reserve_bytes
            + self.interned_port_bytes
            + (self.before_seeds.iter().map(Vec::len).sum::<usize>()
                + self.continuation_seeds.iter().map(Vec::len).sum::<usize>())
                * SEED_ENTRY_LOGICAL_BYTES
            + (self.implicit_targets.values().map(Vec::len).sum::<usize>()
                + self.edge_kills.values().map(Vec::len).sum::<usize>())
                * IMPLICIT_TARGET_LOGICAL_BYTES;
        let expected_witness_created = self.debug_witness_created.get();
        let mut distinct_live_witnesses = HashSet::new();
        let mut distinct_live_witness_bytes = 0usize;
        for fact in self
            .in_states
            .iter()
            .flat_map(|facts| facts.map.values())
            .chain(self.flows.map.values())
        {
            if let Some(steps) = &fact.witness {
                let ptr = Arc::as_ptr(steps) as *const () as usize;
                if distinct_live_witnesses.insert(ptr) {
                    distinct_live_witness_bytes +=
                        witness_logical_bytes(&fact.witness).expect("admitted witness fits usize");
                }
            }
        }
        debug_assert_eq!(self.state_budget.current.in_states, expected_in_states);
        debug_assert_eq!(self.state_budget.current.active_live, 0);
        debug_assert_eq!(self.state_budget.current.flows, expected_flows);
        debug_assert_eq!(self.state_budget.current.worklist, expected_worklist);
        debug_assert_eq!(self.state_budget.current.setup, expected_setup);
        debug_assert_eq!(
            self.state_budget.current.witness_created, expected_witness_created,
            "witness_created pool drift"
        );
        if !self.witnesses {
            debug_assert_eq!(self.state_budget.current.witness_created, 0);
            debug_assert_eq!(distinct_live_witness_bytes, 0);
        } else {
            debug_assert!(
                self.state_budget.current.witness_created >= distinct_live_witness_bytes,
                "creation-site witness accounting ({}) fell below distinct live witnesses ({})",
                self.state_budget.current.witness_created,
                distinct_live_witness_bytes
            );
        }
        debug_assert_eq!(
            self.state_budget.current.total(),
            Some(
                expected_in_states
                    + expected_flows
                    + expected_worklist
                    + expected_setup
                    + expected_witness_created
            )
        );
    }

    fn permits(
        &mut self,
        point: ProgramPointId,
        phase: ObservationPhase,
        carrier: u32,
    ) -> Result<bool, F::Error> {
        self.filter.permits(
            point,
            phase,
            &self.carriers.endpoints[carrier as usize],
            self.request,
        )
    }

    fn record(&mut self, seed: u32, target: ExtraTarget, fact: &Fact) -> Result<(), BudgetRefusal> {
        join_tracked(
            &mut self.flows,
            (seed, target),
            fact.uncertain,
            &fact.crossed,
            || Some((0, || fact.witness.clone())),
            &self.traversal,
            &mut self.state_budget,
            FixpointStateBudget::apply_flows_delta,
        )?;
        Ok(())
    }

    /// Record every fact on `carrier` as reaching `target`.
    fn observe(
        &mut self,
        live: &mut Facts,
        point: ProgramPointId,
        phase: ObservationPhase,
        carrier: u32,
        target: ExtraTarget,
    ) -> Result<Result<(), BudgetRefusal>, F::Error> {
        if live.map.range(carrier_range(carrier)).next().is_none() {
            return Ok(Ok(()));
        }
        if !self.permits(point, phase, carrier)? {
            let removed = remove_carrier(live, carrier);
            self.state_budget.sub_active_live(removed);
            return Ok(Ok(()));
        }
        for (&(_, seed), fact) in live.map.range(carrier_range(carrier)) {
            if let Err(refusal) = self.record(seed, target, fact) {
                return Ok(Err(refusal));
            }
        }
        Ok(Ok(()))
    }

    /// Record facts that reach an output port at an exit point. Return ports
    /// are outputs at both exits; a heap location is an output at the normal
    /// exit only.
    fn observe_exit(
        &mut self,
        live: &mut Facts,
        point: ProgramPointId,
        normal_exit: bool,
    ) -> Result<Result<(), BudgetRefusal>, F::Error> {
        let mut current = None;
        let mut output = None;
        let mut disallowed_carriers = Vec::new();
        for (&(carrier, seed), fact) in &live.map {
            if current != Some(carrier) {
                current = Some(carrier);
                output = match self.exit_output(carrier, normal_exit) {
                    Ok(output) => output,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if output.is_some()
                    && !self.permits(point, ObservationPhase::BeforeEffects, carrier)?
                {
                    disallowed_carriers.push(carrier);
                    output = None;
                }
            }
            if let Some(to) = output
                && let Err(refusal) = self.record(seed, ExtraTarget::Port(to), fact)
            {
                return Ok(Err(refusal));
            }
        }
        for carrier in disallowed_carriers {
            let removed = remove_carrier(live, carrier);
            self.state_budget.sub_active_live(removed);
        }
        Ok(Ok(()))
    }

    fn exit_output(
        &mut self,
        carrier: u32,
        normal_exit: bool,
    ) -> Result<Option<PortId>, BudgetRefusal> {
        if self.observation_only.contains(&carrier) {
            return Ok(None);
        }
        let Some(port) = port_of_endpoint(&self.carriers.endpoints[carrier as usize]) else {
            return Ok(None);
        };
        let is_output = match port {
            PartialFlowPort::NormalReturn
            | PartialFlowPort::IndexedNormalReturn { .. }
            | PartialFlowPort::ExceptionalReturn => true,
            PartialFlowPort::Heap { ref root, .. } => {
                normal_exit
                    && matches!(
                        root.as_ref(),
                        PartialFlowPort::NormalReturn
                            | PartialFlowPort::IndexedNormalReturn { .. }
                            | PartialFlowPort::Receiver
                            | PartialFlowPort::Parameter { .. }
                            | PartialFlowPort::Capture { .. }
                    )
            }
            _ => false,
        };
        if !is_output {
            return Ok(None);
        }
        intern_tracked_port(
            &mut self.ports,
            &mut self.interned_ports_count,
            &mut self.interned_port_bytes,
            port,
            &mut self.state_budget,
            &self.traversal,
        )
        .map(Some)
    }

    fn apply_relation(
        &mut self,
        live: &mut Facts,
        point: ProgramPointId,
        step: RelationStep,
    ) -> Result<Result<(), BudgetRefusal>, F::Error> {
        let implicit_targets = self
            .implicit_targets
            .get(&step.target)
            .cloned()
            .unwrap_or_default();
        let targets = std::iter::once(step.target).chain(implicit_targets.iter().copied());
        if step.kill_target {
            for target in targets.clone() {
                let removed = remove_carrier(live, target);
                self.state_budget.sub_active_live(removed);
            }
        }
        if live.map.range(carrier_range(step.source)).next().is_some()
            && !self.permits(point, ObservationPhase::BeforeEffects, step.source)?
        {
            let removed = remove_carrier(live, step.source);
            self.state_budget.sub_active_live(removed);
        }
        let generated = if step.invalidate_source {
            // Move source facts out of `live` without cloning, and keep their
            // bytes charged in `active_live` until each moved fact is dropped.
            let (moved, removed_bytes) = take_carrier(live, step.source);
            for target in self
                .implicit_targets
                .get(&step.source)
                .into_iter()
                .flatten()
            {
                let removed = remove_carrier(live, *target);
                self.state_budget.sub_active_live(removed);
            }
            if moved.is_empty() {
                debug_assert_eq!(removed_bytes, 0);
                return Ok(Ok(()));
            }
            match self.permits(point, ObservationPhase::AfterEffects, step.target) {
                Ok(true) => moved,
                Ok(false) => {
                    drop(moved);
                    self.state_budget.sub_active_live(removed_bytes);
                    return Ok(Ok(()));
                }
                Err(error) => {
                    drop(moved);
                    self.state_budget.sub_active_live(removed_bytes);
                    return Err(error);
                }
            }
        } else {
            if live.map.range(carrier_range(step.source)).next().is_none()
                || !self.permits(point, ObservationPhase::AfterEffects, step.target)?
            {
                return Ok(Ok(()));
            }
            // Admit the temporary snapshot's logical bytes before cloning so
            // wide non-invalidating transfers stay inside the active-state cap.
            let mut snapshot_bytes = 0usize;
            for (_, fact) in live.map.range(carrier_range(step.source)) {
                let Some(next_bytes) = fact_entry_logical_bytes(fact)
                    .and_then(|bytes| snapshot_bytes.checked_add(bytes))
                else {
                    return Ok(Err(self.traversal.refuse_local_limit()));
                };
                snapshot_bytes = next_bytes;
            }
            if let Err(refusal) = self
                .state_budget
                .add_active_live(snapshot_bytes, &self.traversal)
            {
                return Ok(Err(refusal));
            }
            live.map
                .range(carrier_range(step.source))
                .map(|(&(_, seed), fact)| {
                    let bytes = fact_entry_logical_bytes(fact).expect("admitted fact fits usize");
                    (seed, fact.clone(), bytes)
                })
                .collect::<Vec<_>>()
        };
        for (seed, fact, fact_bytes) in generated {
            for target in targets.clone() {
                if let Err(refusal) = join_tracked(
                    live,
                    (target, seed),
                    fact.uncertain || step.uncertain,
                    &fact.crossed,
                    || {
                        extend_witness(
                            self.witnesses,
                            &self.carriers.endpoints,
                            &fact.witness,
                            point,
                            step,
                            #[cfg(debug_assertions)]
                            &self.debug_witness_created,
                        )
                    },
                    &self.traversal,
                    &mut self.state_budget,
                    FixpointStateBudget::apply_active_live_delta,
                ) {
                    return Ok(Err(refusal));
                }
            }
            drop(fact);
            self.state_budget.sub_active_live(fact_bytes);
        }
        Ok(Ok(()))
    }

    /// Apply one point: its events in order, each event's relations in relation
    /// order, then the continuation seeds. Prepared call inputs are observed
    /// after those seeds; extra observations use the phase they name.
    fn transfer(
        &mut self,
        point: ProgramPointId,
        mut live: Facts,
        seeds: &[u32],
    ) -> Result<Result<Facts, BudgetRefusal>, F::Error> {
        let semantics = self.semantics;
        let index = point.index();
        for i in 0..self.before_seeds[index].len() {
            let (seed, carrier, uncertain) = self.before_seeds[index][i];
            if seeds.binary_search(&seed).is_err() {
                continue;
            }
            if self.permits(point, ObservationPhase::BeforeEffects, carrier)?
                && let Err(refusal) = join_tracked(
                    &mut live,
                    (carrier, seed),
                    uncertain,
                    &self.start,
                    || {
                        seed_witness(
                            self.witnesses,
                            &self.carriers.endpoints,
                            point,
                            carrier,
                            ObservationPhase::BeforeEffects,
                            #[cfg(debug_assertions)]
                            &self.debug_witness_created,
                        )
                    },
                    &self.traversal,
                    &mut self.state_budget,
                    FixpointStateBudget::apply_active_live_delta,
                )
            {
                return Ok(Err(refusal));
            }
        }
        for i in 0..self.before_observations[index].len() {
            let (observation, carrier) = self.before_observations[index][i];
            if let Err(refusal) = self.observe(
                &mut live,
                point,
                ObservationPhase::BeforeEffects,
                carrier,
                ExtraTarget::Observation(observation),
            )? {
                return Ok(Err(refusal));
            }
        }
        let mut cursor = 0;
        for (event_index, event) in semantics.points()[index].events.iter().enumerate() {
            let event_index = u32::try_from(event_index).expect("an event index fits u32");
            if event.effect == SemanticEffect::MemoryInterference {
                for (&(carrier, _), fact) in live.map.iter_mut() {
                    if let ValueFlowEndpoint::Location(location) =
                        &self.carriers.endpoints[carrier as usize]
                        && self.interference_ownership.may_modify(location)
                    {
                        fact.uncertain = true;
                    }
                }
            }
            if let SemanticEffect::CaptureBind { capture } = &event.effect {
                // The captured source is the source of this event's capture
                // relation, observed before the relation applies.
                let port = self.capture_outs[capture];
                let sources = self.steps[index][cursor..]
                    .iter()
                    .take_while(|step| step.event_index == event_index)
                    .filter(|step| step.captures)
                    .map(|step| step.source)
                    .collect::<Vec<_>>();
                for source in sources {
                    if let Err(refusal) = self.observe(
                        &mut live,
                        point,
                        ObservationPhase::BeforeEffects,
                        source,
                        ExtraTarget::Port(port),
                    )? {
                        return Ok(Err(refusal));
                    }
                }
            }
            // A call is a boundary that keeps every fact live, including facts
            // on its result and thrown carriers, as the solver's boundary edge
            // does. Rust's vec! and dbg! lowerings write element flows into the
            // call's result before its Invoke, and removing them here erased
            // those flows. The continuation seeds the result after the call.
            while cursor < self.steps[index].len()
                && self.steps[index][cursor].event_index == event_index
            {
                if let Err(refusal) =
                    self.apply_relation(&mut live, point, self.steps[index][cursor])?
                {
                    return Ok(Err(refusal));
                }
                cursor += 1;
            }
        }
        assert_eq!(
            cursor,
            self.steps[index].len(),
            "every relation at a point names one of its events"
        );
        if point == semantics.normal_exit_point() {
            if let Err(refusal) = self.observe_exit(&mut live, point, true)? {
                return Ok(Err(refusal));
            }
        } else if point == semantics.exceptional_exit_point()
            && let Err(refusal) = self.observe_exit(&mut live, point, false)?
        {
            return Ok(Err(refusal));
        }
        for i in 0..self.continuation_seeds[index].len() {
            let (seed, carrier, uncertain) = self.continuation_seeds[index][i];
            if seeds.binary_search(&seed).is_err() {
                continue;
            }
            if !self.permits(point, ObservationPhase::AfterEffects, carrier)? {
                continue;
            }
            if let Err(refusal) = join_tracked(
                &mut live,
                (carrier, seed),
                uncertain,
                &self.start,
                || {
                    seed_witness(
                        self.witnesses,
                        &self.carriers.endpoints,
                        point,
                        carrier,
                        ObservationPhase::AfterEffects,
                        #[cfg(debug_assertions)]
                        &self.debug_witness_created,
                    )
                },
                &self.traversal,
                &mut self.state_budget,
                FixpointStateBudget::apply_active_live_delta,
            ) {
                return Ok(Err(refusal));
            }
        }
        // Invoke itself preserves facts; call-port composition handles the
        // call edge. Observe prepared inputs after all point-local relations
        // and seeds, at the same boundary as ValueFlowProblem::call_transfer.
        for call in semantics.points()[index]
            .events
            .iter()
            .filter_map(|event| match event.effect {
                SemanticEffect::Invoke { call_site } => Some(
                    semantics
                        .call_site(call_site)
                        .expect("a validated Invoke names a call of its procedure"),
                ),
                _ => None,
            })
        {
            let observation = call.input_observation();
            for i in 0..self.calls[&call.id].observed.len() {
                let (port, carrier) = self.calls[&call.id].observed[i];
                if let Err(refusal) = self.observe(
                    &mut live,
                    observation.point(),
                    observation.phase(),
                    carrier,
                    ExtraTarget::Port(port),
                )? {
                    return Ok(Err(refusal));
                }
            }
        }
        for i in 0..self.after_observations[index].len() {
            let (observation, carrier) = self.after_observations[index][i];
            if let Err(refusal) = self.observe(
                &mut live,
                point,
                ObservationPhase::AfterEffects,
                carrier,
                ExtraTarget::Observation(observation),
            )? {
                return Ok(Err(refusal));
            }
        }
        Ok(Ok(live))
    }

    /// Push the point's output along each feasible successor edge, minus the
    /// guard kills of that edge, and re-queue every successor whose entry
    /// state grew. Refuse before a fact visit would exceed a traversal ledger
    /// or before solver state would exceed the deterministic byte budget.
    fn propagate<const RETIRE_LOCAL_CARRIERS: bool>(
        &mut self,
        point: ProgramPointId,
        mut out: Facts,
    ) -> Result<(), BudgetRefusal> {
        let semantics = self.semantics;
        let call = invoked_call(semantics, point);
        let successors = semantics
            .successor_edges(point)
            .filter(|(edge, _)| !self.feasibility.excludes_edge(*edge))
            .map(|(_, edge)| {
                // The call's scaffolding edges are the ones the ICFG engine
                // replaces by its continuation edges; any other edge of the
                // call's point stays an ordinary local edge there.
                let crossed = call.filter(|call| is_call_scaffolding(edge, call));
                let uncertain =
                    !crate::analyzer::semantic::statement_entries::control_edge_proves_route(
                        semantics,
                        edge.evidence,
                    );
                (
                    edge.target_point,
                    edge.kind,
                    crossed.map(|call| call.id),
                    uncertain,
                )
            })
            .collect::<Vec<_>>();
        let lifetime = RETIRE_LOCAL_CARRIERS.then(|| {
            self.local_carrier_lifetime
                .as_ref()
                .expect("producer plan has lifetimes")
        });
        if let Some(lifetime) = lifetime
            && let Some(first_rank) = successors
                .iter()
                .filter(|(target, ..)| !self.feasibility.is_dead(*target))
                .map(|(target, ..)| lifetime.point_ranks[target.index()])
                .min()
        {
            // Charge a fact that is dead on every outgoing edge once. Do
            // not scan it again at every arm of a wide branch.
            for (_, fact) in out.map.extract_if(.., |&(carrier, _), _| {
                lifetime.is_dead_before(carrier, first_rank)
            }) {
                let removed = fact_entry_logical_bytes(&fact).expect("admitted fact fits usize");
                debug_assert!(out.bytes >= removed);
                out.bytes -= removed;
                self.state_budget.sub_active_live(removed);
                self.request.try_charge_execution_traversal(1)?;
                self.traversal.try_charge_traversal(1)?;
            }
        }
        let mut changed_taken = Vec::new();
        for (target, kind, crossed_call, edge_uncertain) in successors {
            if self.feasibility.is_dead(target) {
                continue;
            }
            let edge_lifetime =
                lifetime.map(|lifetime| (lifetime, lifetime.point_ranks[target.index()]));
            let killed = self.edge_kills.get(&(point, target, kind));
            let mut changed = false;
            #[cfg(feature = "test-support")]
            let was_empty = self.in_states[target.index()].is_empty();
            // Filtering the borrowed map matches removing killed carriers
            // from an edge-local clone while preserving its BTree order.
            // Keep replaying every edge visit: widening can discard an
            // incoming class at the cap, so a later visit must join it again.
            for (&key, fact) in &out.map {
                self.request.try_charge_execution_traversal(1)?;
                self.traversal.try_charge_traversal(1)?;
                // A fact that is dead on this edge alone still took a
                // comparison. The common retirement pass handled the rest.
                if edge_lifetime
                    .is_some_and(|(lifetime, rank)| lifetime.is_dead_before(key.0, rank))
                    || killed.is_some_and(|carriers| carriers.contains(&key.0))
                {
                    continue;
                }
                // Every fact on the call's continuation edges crossed the
                // call. Those edges carry dispatch quality, so each live fact
                // takes it whether or not it enters the callee.
                let incoming_crossed = crossed_call.map(|call| fact.crossed.cross(call.index()));
                let crossed = incoming_crossed.as_ref().unwrap_or(&fact.crossed);
                if join_tracked(
                    &mut self.in_states[target.index()],
                    key,
                    fact.uncertain || edge_uncertain,
                    crossed,
                    || Some((0, || fact.witness.clone())),
                    &self.traversal,
                    &mut self.state_budget,
                    FixpointStateBudget::apply_in_states_delta,
                )? {
                    changed = true;
                    self.worklist.mark_dirty(
                        target.index(),
                        [key.1],
                        &mut self.state_budget,
                        &self.traversal,
                    )?;
                }
            }
            #[cfg(feature = "test-support")]
            if was_empty
                && !self.in_states[target.index()].is_empty()
                && !self.retain_entry[target.index()]
            {
                record_fixpoint_test_metrics(|metrics| {
                    metrics.pending_taken_maps += 1;
                    metrics.peak_pending_taken_maps = metrics
                        .peak_pending_taken_maps
                        .max(metrics.pending_taken_maps);
                });
            }
            if changed {
                if self.retain_entry[target.index()] {
                    self.worklist.schedule(
                        target.index(),
                        &mut self.state_budget,
                        &self.traversal,
                    )?;
                } else {
                    // A taken point has one predecessor, but several edges
                    // from it can contribute facts with different edge kills.
                    changed_taken.push(target.index());
                }
            }
        }
        changed_taken.sort_unstable();
        changed_taken.dedup();
        // Dense point IDs break size ties; neither hashes nor addresses choose order.
        changed_taken
            .sort_unstable_by_key(|&index| Reverse((self.taken_subtree_sizes[index], index)));
        self.worklist
            .push_taken(changed_taken, &mut self.state_budget, &self.traversal)?;
        let released = out.bytes();
        drop(out);
        self.state_budget.sub_active_live(released);
        Ok(())
    }
}

/// The call invoked at `point`, if its events invoke one, as the ICFG engine
/// finds it (`invoked_call_at`).
fn invoked_call(
    semantics: &ProcedureSemantics,
    point: ProgramPointId,
) -> Option<&SemanticCallSite> {
    let call = semantics.points()[point.index()]
        .events
        .iter()
        .find_map(|event| match event.effect {
            SemanticEffect::Invoke { call_site } => Some(call_site),
            _ => None,
        })?;
    Some(
        semantics
            .call_site(call)
            .expect("an Invoke event names a call of its procedure"),
    )
}

/// The port of each builtin seed key, and the first key that holds each port.
#[derive(Default)]
struct BuiltinSeeds {
    ports: Vec<PortId>,
    first: HashMap<PortId, u32>,
}

impl BuiltinSeeds {
    /// A new seed key for `port`, even when an earlier key holds it.
    fn push(&mut self, port: PortId) -> u32 {
        let key = u32::try_from(self.ports.len()).expect("a seed count fits u32");
        self.ports.push(port);
        self.first.entry(port).or_insert(key);
        key
    }

    /// The first seed key of `port`, adding one when no seed holds it yet.
    /// Several relations or calls can name one port; a flow row is keyed by
    /// its (from, to) ports, so they must share one seed key to keep that row
    /// unique.
    fn shared(&mut self, port: PortId) -> u32 {
        match self.first.get(&port) {
            Some(&key) => key,
            None => self.push(port),
        }
    }
}

/// Query-local projection contract. Published parse-time partial flows use
/// LegacyAutomatic exclusively; PolicyProvedOnly is never a stored product.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuardProjectionMode {
    #[default]
    LegacyAutomatic,
    PolicyProvedOnly,
}

/// Query-local call handling for one procedure. Ordinary sites suppress
/// call-owned ports and kills. The caller owns and budgets the set for the
/// whole head/interior replay.
#[derive(Clone, Copy, Default)]
pub struct CallProjectionMasks<'a> {
    pub ordinary: Option<&'a HashSet<CallSiteId>>,
}

impl CallProjectionMasks<'_> {
    fn is_ordinary(self, call: CallSiteId) -> bool {
        self.ordinary.is_some_and(|calls| calls.contains(&call))
    }
}

/// Partial flows of one procedure, from its relation snapshot and its IR.
///
/// The snapshot must belong to `procedure`. The result is computed without
/// any call resolution: every call is a boundary.
pub fn compute_partial_flows(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    request: &mut SemanticRequest<'_>,
) -> ProcedurePartialFlows {
    compute_partial_flows_with(procedure, snapshot, &[], &[], false, request).partial
}

/// The partial flows of one procedure, extended by extra seeds and extra
/// observations. The procedure's own input and call-result seeds
/// are always present. `partial` contains their boundary flows when the solve
/// completes. `flows` holds the facts of the extra seeds, with the derivation of each
/// when `record_witnesses` is set.
pub fn compute_partial_flows_with(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    request: &mut SemanticRequest<'_>,
) -> ExtendedPartialFlows {
    match compute_partial_flows_filtered(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        &[],
        &mut PassThrough,
        request,
    ) {
        Ok(flows) => flows,
        Err(never) => match never {},
    }
}

/// Extend a query with ephemeral exact descendant heap reads.
pub fn compute_partial_flows_with_implicit_reads(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    request: &mut SemanticRequest<'_>,
) -> ExtendedPartialFlows {
    match compute_partial_flows_filtered(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &mut PassThrough,
        request,
    ) {
        Ok(flows) => flows,
        Err(never) => match never {},
    }
}

/// Query-local implicit-read solve; its call-mask-specific result is never stored.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_with_implicit_reads_and_call_masks(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    call_masks: CallProjectionMasks<'_>,
    request: &mut SemanticRequest<'_>,
) -> ExtendedPartialFlows {
    match compute_partial_flows_in_mode_with_call_masks(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &[],
        GuardProjectionMode::LegacyAutomatic,
        call_masks,
        &mut PassThrough,
        request,
    ) {
        Ok(flows) => flows,
        Err(never) => match never {},
    }
}

/// Run the same worklist with a query-local observation filter. No filtered
/// result is published as a policy-independent stored summary. Each invocation
/// has a fresh per-procedure traversal allowance and records fact visits in the
/// caller's request. A refusal returns an ExceededBudget head and no flows.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_filtered<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<ExtendedPartialFlows, F::Error> {
    compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &[],
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        filter,
        request,
    )
    .map(|solved| solved.result)
}

/// Reproject one procedure with policy-proved CFG edge kills. The extra kills
/// live only for this invocation; stored partial-flow rows remain policy-free.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_with_edge_kills<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    extra_edge_kills: &[GuardEdgeKill],
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<ExtendedPartialFlows, F::Error> {
    compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        extra_edge_kills,
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        filter,
        request,
    )
    .map(|solved| solved.result)
}

/// The existing projection with an explicit query-local guard contract.
/// Unlike parse-time wrappers, this entry point may omit legacy automatic
/// kills. Its output must stay in mode-keyed query-local memos.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_in_mode<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    extra_edge_kills: &[GuardEdgeKill],
    guard_mode: GuardProjectionMode,
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<ExtendedPartialFlows, F::Error> {
    compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        extra_edge_kills,
        guard_mode,
        CallProjectionMasks::default(),
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        filter,
        request,
    )
    .map(|solved| solved.result)
}

/// Query-local version of the mode-aware solve. Never persist its output.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_in_mode_with_call_masks<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    extra_edge_kills: &[GuardEdgeKill],
    guard_mode: GuardProjectionMode,
    call_masks: CallProjectionMasks<'_>,
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<ExtendedPartialFlows, F::Error> {
    compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        extra_edge_kills,
        guard_mode,
        call_masks,
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        filter,
        request,
    )
    .map(|solved| solved.result)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SelectorKey<'a> {
    Field(&'a crate::analyzer::semantic::SemanticLocator),
    Property(&'a str),
    ConstantIndex(&'a str),
    ExactIndex(ValueId),
    AnyIndex,
}
impl<'a> SelectorKey<'a> {
    fn from_heap_selector(selector: &'a HeapSelector) -> Self {
        match selector {
            HeapSelector::Field(field) => Self::Field(field),
            HeapSelector::Property(name) => Self::Property(name),
            HeapSelector::ConstantIndex(text) => Self::ConstantIndex(text),
            HeapSelector::ExactIndex(value) => Self::ExactIndex(*value),
            HeapSelector::AnyIndex => Self::AnyIndex,
        }
    }
}
fn format_u128_stack(mut value: u128, buf: &mut [u8; 40]) -> &str {
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    std::str::from_utf8(&buf[pos..]).expect("decimal digits are UTF-8")
}
fn contains_location_member(
    published: &HashSet<(&PartialFlowPort, SelectorKey<'_>)>,
    root: &PartialFlowPort,
    location: &MemoryLocationKind,
) -> Option<bool> {
    let mut digits = [0; 40];
    let key = match location {
        MemoryLocationKind::Field { member, .. } => SelectorKey::Field(member),
        MemoryLocationKind::Property { key, .. } => SelectorKey::Property(key.as_str()),
        MemoryLocationKind::Index {
            constant_index: Some(index),
            ..
        } => SelectorKey::ConstantIndex(format_u128_stack(*index, &mut digits)),
        MemoryLocationKind::Index {
            constant_index: None,
            ..
        } => SelectorKey::AnyIndex,
        _ => return None,
    };
    Some(published.contains(&(root, key)))
}
fn access_port_overlaps_heap_port(
    root: &PartialFlowPort,
    selectors: &[AccessSelector],
    _tail: AccessPathTail,
    written: &PartialFlowPort,
) -> bool {
    let PartialFlowPort::Heap {
        root: written_root,
        selectors: written_selectors,
        ..
    } = written
    else {
        return false;
    };
    root == written_root.as_ref()
        && selectors
            .iter()
            .zip(written_selectors.iter())
            .all(|(read, written)| {
                if matches!(read, AccessSelector::Index(_))
                    || matches!(
                        written,
                        HeapSelector::AnyIndex
                            | HeapSelector::ExactIndex(_)
                            | HeapSelector::ConstantIndex(_)
                    )
                {
                    return true;
                }
                match (read, SelectorKey::from_heap_selector(written)) {
                    (AccessSelector::Field(field), SelectorKey::Field(written)) => {
                        field.locator().field_match(written) != FieldMatch::Different
                    }
                    (AccessSelector::Property(name), SelectorKey::Property(written)) => {
                        name == written
                    }
                    _ => false,
                }
            })
}

fn heap_selectors_logical_bytes(selectors: &[HeapSelector]) -> Option<usize> {
    selectors.iter().try_fold(0usize, |bytes, selector| {
        let text = match selector {
            HeapSelector::Property(text) | HeapSelector::ConstantIndex(text) => text.len(),
            _ => 0,
        };
        bytes
            .checked_add(SETUP_SELECTOR_LOGICAL_BYTES)?
            .checked_add(text)
    })
}

fn access_selectors_logical_bytes(selectors: &[AccessSelector]) -> Option<usize> {
    selectors.iter().try_fold(0usize, |bytes, selector| {
        let text = match selector {
            AccessSelector::Property(name) => name.len(),
            AccessSelector::Index(IndexSelector::Constant(index)) => {
                if *index == 0 {
                    1
                } else {
                    index.ilog10() as usize + 1
                }
            }
            _ => 0,
        };
        bytes
            .checked_add(SETUP_SELECTOR_LOGICAL_BYTES)?
            .checked_add(text)
    })
}

fn partial_flow_port_logical_bytes(port: &PartialFlowPort) -> Option<usize> {
    let mut bytes = 0usize;
    let mut current = port;
    loop {
        bytes = bytes.checked_add(SETUP_PORT_LOGICAL_BYTES)?;
        match current {
            PartialFlowPort::Heap {
                root, selectors, ..
            } => {
                bytes = bytes.checked_add(heap_selectors_logical_bytes(selectors)?)?;
                current = root;
            }
            _ => break,
        }
    }
    bytes.checked_mul(2)
}

// Frozen logical weights; they cover multiple concurrent linear setup views.
const SETUP_POINT_BYTES: usize = 256;
const SETUP_EDGE_BYTES: usize = 64;
const SETUP_ITEM_BYTES: usize = 64;
const SETUP_NESTED_BYTES: usize = 64;
const SETUP_BITMAP_DESCRIPTOR_BYTES: usize = 32;

fn bitmap_scratch_bytes(call_count: usize) -> Option<usize> {
    let words = call_count.div_ceil(64);
    let per_bitmap = words
        .checked_mul(CROSSED_WORD_LOGICAL_BYTES)?
        .checked_add(CROSSED_SET_HEADER_LOGICAL_BYTES)?
        .checked_add(SETUP_BITMAP_DESCRIPTOR_BYTES)?;
    (5 * MAX_CROSSED_CLASSES + 2usize).checked_mul(per_bitmap)
}

fn endpoint_setup_bytes(endpoint: &ValueFlowEndpoint) -> Option<usize> {
    let ValueFlowEndpoint::Location(location) = endpoint else {
        return Some(0);
    };
    access_selectors_logical_bytes(location.path().selectors())
}

fn preflight_setup_bytes(
    semantics: &ProcedureSemantics,
    snapshot: &ValueFlowSnapshot,
    seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    reads: &[ImplicitHeapRead],
    kills: &[GuardEdgeKill],
) -> Option<usize> {
    let mut bytes = bitmap_scratch_bytes(semantics.call_sites().len())?;
    let mut add = |count: usize, weight: usize| -> Option<()> {
        bytes = bytes.checked_add(count.checked_mul(weight)?)?;
        Some(())
    };
    add(semantics.points().len(), SETUP_POINT_BYTES)?;
    add(semantics.control_edges().len(), SETUP_EDGE_BYTES)?;
    for count in [
        semantics.values().len(),
        semantics.allocations().len(),
        semantics.memory_locations().len(),
        semantics.guard_facts().len(),
        semantics.captures().len(),
        snapshot.relations().len(),
        semantics.call_sites().len(),
        seeds.len(),
        observations.len(),
        reads.len(),
        kills.len(),
        semantics.certified_calls().len(),
    ] {
        add(count, SETUP_ITEM_BYTES)?;
    }
    for point in semantics.points() {
        add(point.events.len(), SETUP_ITEM_BYTES)?;
    }
    for call in semantics.call_sites() {
        add(call.arguments.len(), SETUP_NESTED_BYTES)?;
        add(call.normal_results.len(), SETUP_NESTED_BYTES)?;
    }
    for certificate in semantics.certified_calls() {
        use crate::analyzer::semantic::ir::ClosedCallTransferForm;
        let slots = match certificate.transfer().form() {
            ClosedCallTransferForm::StoreArgument { .. } => 1usize,
            ClosedCallTransferForm::RemoveSlot { slot, len } => usize::try_from(len - slot).ok()?,
        };
        // Edges and overwritten slots, each copied into before/after setup.
        add(slots.checked_mul(4)?, SETUP_NESTED_BYTES)?;
    }
    for receiver in snapshot.member_receivers() {
        add(receiver.retained_entries(), SETUP_NESTED_BYTES)?;
        for endpoint in receiver.storage() {
            add(endpoint_setup_bytes(endpoint)?, 1)?;
        }
    }
    for relation in snapshot.relations() {
        add(endpoint_setup_bytes(&relation.source)?, 1)?;
        add(endpoint_setup_bytes(&relation.target)?, 1)?;
    }
    for row in snapshot.payload_projection().replacements.iter() {
        add(1, SETUP_NESTED_BYTES)?;
        add(row.relations.len(), SETUP_NESTED_BYTES)?;
        add(row.absent_variant_outputs.len(), SETUP_NESTED_BYTES)?;
        for relation in row.relations.iter() {
            add(endpoint_setup_bytes(&relation.source)?, 1)?;
            add(endpoint_setup_bytes(&relation.target)?, 1)?;
        }
        for endpoint in row.absent_variant_outputs.iter() {
            add(endpoint_setup_bytes(endpoint)?, 1)?;
        }
    }
    for read in reads {
        add(read.seed_carriers.len(), SETUP_NESTED_BYTES)?;
    }
    for endpoint in seeds
        .iter()
        .map(|x| &x.carrier)
        .chain(observations.iter().map(|x| &x.carrier))
        .chain(kills.iter().map(|x| &x.carrier))
        .chain(
            reads
                .iter()
                .flat_map(|x| x.seed_carriers.iter().map(|(carrier, _)| carrier)),
        )
    {
        add(endpoint_setup_bytes(endpoint)?, 1)?;
    }
    for read in reads {
        add(
            access_selectors_logical_bytes(read.location.path().selectors())?,
            1,
        )?;
    }
    Some(bytes)
}

fn access_path_root_port(root: &AccessPathRoot) -> Option<PartialFlowPort> {
    let result = match root {
        AccessPathRoot::ProcedurePort(port) | AccessPathRoot::CaptureSlot(port) => {
            match port.kind() {
                ProcedurePortKind::Receiver => PartialFlowPort::Receiver,
                ProcedurePortKind::Parameter { ordinal } => PartialFlowPort::Parameter { ordinal },
                ProcedurePortKind::NormalReturn => PartialFlowPort::NormalReturn,
                ProcedurePortKind::IndexedNormalReturn { ordinal } => {
                    PartialFlowPort::IndexedNormalReturn { ordinal }
                }
                ProcedurePortKind::ExceptionalReturn => PartialFlowPort::ExceptionalReturn,
                ProcedurePortKind::Capture { slot } => PartialFlowPort::Capture { slot },
            }
        }
        AccessPathRoot::Value(value) => {
            let semantics = value.procedure().semantics();
            match semantics.value(value.id())?.kind {
                SemanticValueKind::Parameter { ordinal, .. } => {
                    PartialFlowPort::Parameter { ordinal }
                }
                SemanticValueKind::Receiver { .. } => PartialFlowPort::Receiver,
                _ => semantics.call_sites().iter().find_map(|call| {
                    if call.result == Some(value.id()) {
                        Some(PartialFlowPort::CallResult {
                            call: call.id,
                            ordinal: None,
                        })
                    } else {
                        call.normal_results
                            .iter()
                            .position(|id| *id == value.id())
                            .map(|ordinal| PartialFlowPort::CallResult {
                                call: call.id,
                                ordinal: Some(u32::try_from(ordinal).expect("result count fits")),
                            })
                    }
                })?,
            }
        }
        AccessPathRoot::CallResult(result) => {
            let call = result
                .call()
                .procedure()
                .semantics()
                .call_site(result.call().id())?;
            let ordinal = if call.result == Some(result.result().id()) {
                None
            } else {
                Some(
                    u32::try_from(
                        call.normal_results
                            .iter()
                            .position(|id| *id == result.result().id())?,
                    )
                    .expect("result count fits"),
                )
            };
            PartialFlowPort::CallResult {
                call: call.id,
                ordinal,
            }
        }
        _ => return None,
    };
    result.is_heap_root().then_some(result)
}
#[allow(clippy::too_many_arguments)]
fn intern_access_heap<E>(
    ports: &mut PortTable,
    count: &mut usize,
    bytes: &mut usize,
    root: &PartialFlowPort,
    selectors: &[AccessSelector],
    tail: AccessPathTail,
    budget: &mut FixpointStateBudget,
    traversal: &SemanticExecutionBudget,
) -> Result<PortId, SolveAbort<E>> {
    let amount = access_selectors_logical_bytes(selectors)
        .ok_or_else(|| budget.abort_overflow(traversal, "access_heap_overflow"))?;
    let mut charge = SetupCharge::zero();
    if charge.admit(amount, budget, traversal).is_err() {
        charge.disarm_for_abort();
        return Err(budget.abort("access_heap_setup"));
    }
    let heap = PartialFlowPort::Heap {
        root: Box::new(root.clone()),
        selectors: heap_selectors(selectors),
        tail,
    };
    match intern_tracked_port(ports, count, bytes, heap, budget, traversal) {
        Ok(id) => {
            charge.release(budget);
            Ok(id)
        }
        Err(_) => {
            charge.disarm_for_abort();
            Err(budget.abort("intern_access_heap"))
        }
    }
}

fn intern_tracked_port(
    ports: &mut PortTable,
    interned_ports_count: &mut usize,
    interned_port_bytes: &mut usize,
    port: PartialFlowPort,
    budget: &mut FixpointStateBudget,
    traversal: &SemanticExecutionBudget,
) -> Result<PortId, BudgetRefusal> {
    let mut current = &port;
    let mut added = 0usize;
    let mut added_count = 0usize;
    while !ports.contains(current) {
        added = added
            .checked_add(
                partial_flow_port_logical_bytes(current)
                    .ok_or_else(|| traversal.refuse_local_limit())?,
            )
            .ok_or_else(|| traversal.refuse_local_limit())?;
        added_count += 1;
        match current {
            PartialFlowPort::Heap { root, .. } => current = root,
            _ => break,
        }
    }
    budget.add_setup_bytes(added, traversal)?;
    let id = ports.intern(port);
    *interned_ports_count += added_count;
    *interned_port_bytes += added;
    Ok(id)
}

fn push_before_seed(
    before_seeds: &mut Vec<(ProgramPointId, u32, u32, bool)>,
    entry: (ProgramPointId, u32, u32, bool),
    budget: &mut FixpointStateBudget,
    traversal: &SemanticExecutionBudget,
) -> Result<(), BudgetRefusal> {
    budget.add_setup_count(1, SEED_ENTRY_LOGICAL_BYTES, traversal)?;
    before_seeds.push(entry);
    Ok(())
}

fn push_continuation_seed(
    seeds: &mut Vec<(u32, u32, bool)>,
    entry: (u32, u32, bool),
    budget: &mut FixpointStateBudget,
    traversal: &SemanticExecutionBudget,
) -> Result<(), BudgetRefusal> {
    budget.add_setup_count(1, SEED_ENTRY_LOGICAL_BYTES, traversal)?;
    seeds.push(entry);
    Ok(())
}

fn charge_traversal_step<E>(
    request: &SemanticRequest<'_>,
    traversal: &SemanticExecutionBudget,
    steps: usize,
) -> Result<(), SolveAbort<E>> {
    if request.cancellation.is_cancelled() || !request.charge_execution_traversal(steps) {
        return Err(SolveAbort::QueryBudget);
    }
    if !traversal.charge_traversal(steps) {
        return Err(SolveAbort::TraversalLimit);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_partial_flows_filtered_impl<
    F: ObservationFilter,
    const RETAIN_ALL: bool,
    const RETIRE_LOCAL_CARRIERS: bool,
>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    extra_edge_kills: &[GuardEdgeKill],
    guard_mode: GuardProjectionMode,
    call_masks: CallProjectionMasks<'_>,
    max_state_bytes: usize,
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<SolvedPartialFlows, F::Error> {
    assert!(
        snapshot.procedure() == procedure,
        "a value-flow snapshot is computed for the procedure it describes"
    );
    #[cfg(any(test, feature = "test-support"))]
    let fixed_limit = FIXPOINT_LIMIT_FOR_TEST.with(|limit| limit.get());
    #[cfg(not(any(test, feature = "test-support")))]
    let fixed_limit = MAX_PARTIAL_FLOW_FACT_VISITS;
    let traversal = SemanticExecutionBudget::for_fixpoint(fixed_limit);
    let state_budget = FixpointStateBudget::new(max_state_bytes);
    let stop_traversal = traversal.clone();
    let stop_cancellation = request.cancellation.clone();
    let mut callee_budget_or_cancelled = false;
    let result = compute_partial_flows_filtered_body::<F, RETAIN_ALL, RETIRE_LOCAL_CARRIERS>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        extra_edge_kills,
        guard_mode,
        call_masks,
        filter,
        request,
        traversal,
        state_budget,
        &mut callee_budget_or_cancelled,
    );
    match result {
        Ok(solved) => Ok(solved),
        Err(SolveAbort::Filter(error)) => Err(error),
        Err(SolveAbort::QueryBudget) => Ok(SolvedPartialFlows::stopped_by_query_budget()),
        Err(SolveAbort::TraversalLimit) => Ok(SolvedPartialFlows::stopped_after_traversal(
            &stop_traversal,
            callee_budget_or_cancelled,
            &stop_cancellation,
        )),
        Err(SolveAbort::StateBudget {
            snapshot,
            site,
            zero_fact_visits,
        }) => {
            record_state_budget_stop_metrics(&stop_traversal, snapshot, site, procedure);
            #[cfg(any(test, feature = "test-support"))]
            if zero_fact_visits {
                record_fixpoint_test_metrics(|metrics| metrics.fact_visits = 0);
            }
            #[cfg(not(any(test, feature = "test-support")))]
            let _ = zero_fact_visits;
            Ok(SolvedPartialFlows::stopped_after_traversal(
                &stop_traversal,
                callee_budget_or_cancelled,
                &stop_cancellation,
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_partial_flows_filtered_body<
    F: ObservationFilter,
    const RETAIN_ALL: bool,
    const RETIRE_LOCAL_CARRIERS: bool,
>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    extra_edge_kills: &[GuardEdgeKill],
    guard_mode: GuardProjectionMode,
    call_masks: CallProjectionMasks<'_>,
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
    traversal: SemanticExecutionBudget,
    mut state_budget: FixpointStateBudget,
    callee_budget_or_cancelled: &mut bool,
) -> Result<SolvedPartialFlows, SolveAbort<F::Error>> {
    let semantics = procedure.semantics();
    // A use-site field spelling is a canonical member only when its field
    // identity gap has been discharged. Otherwise even different anchors
    // cannot certify that two member paths are disjoint.
    let caller_field_identity_open = semantics.logical_gaps().any(|gap| {
        gap.base.capability == crate::analyzer::semantic::SemanticCapability::FieldMemory
            && !snapshot.gap_is_discharged(gap.key())
    });
    let point_count = semantics.points().len();
    // Refuse before the uninterruptible CFG ordering and relation indexing.
    let ownership_work = if semantics.points().iter().any(|point| {
        point
            .events
            .iter()
            .any(|event| event.effect == SemanticEffect::MemoryInterference)
    }) {
        crate::analyzer::semantic::SemanticWork {
            values: semantics.values().len(),
            events: semantics
                .points()
                .iter()
                .map(|point| point.events.len())
                .sum(),
            nested_entries: semantics.values().len().saturating_mul(10),
            ..Default::default()
        }
    } else {
        Default::default()
    };
    let ownership_admitted = request.budget.admit(ownership_work).is_ok();
    let preflight = point_count
        .saturating_add(semantics.control_edges().len())
        .saturating_add(ownership_work.values)
        .saturating_add(ownership_work.events);
    if !ownership_admitted {
        return Err(SolveAbort::QueryBudget);
    }
    charge_traversal_step(request, &traversal, preflight)?;
    let Some(preflight_reserve_bytes) = preflight_setup_bytes(
        semantics,
        snapshot,
        extra_seeds,
        observations,
        implicit_reads,
        extra_edge_kills,
    ) else {
        return Err(state_budget.abort_overflow(&traversal, "state_overflow"));
    };
    state_budget
        .admit::<F::Error>(preflight_reserve_bytes, &traversal, "preflight_setup")
        .map_err(|error| match error {
            SolveAbort::StateBudget { snapshot, site, .. } => SolveAbort::StateBudget {
                snapshot,
                site,
                zero_fact_visits: true,
            },
            _ => unreachable!("setup admission returns a state stop"),
        })?;
    let feasibility = ProcedureFeasibility::new(semantics);
    if request.cancellation.is_cancelled() {
        return Err(SolveAbort::QueryBudget);
    }
    // Discovery precedes the fixpoint, but shares its traversal allowance.
    // Index the member reads of a local object by the object's unique binding
    // origin, in snapshot order: a call that receives that object can change
    // what a later read observes.
    let binding_origins = BindingOriginIndex::new(procedure);
    let mut origin_reads: HashMap<ValueId, Vec<(ProgramPointId, usize)>> = HashMap::new();
    for (relation_index, relation) in snapshot.relations().iter().enumerate() {
        charge_traversal_step(request, &traversal, 1)?;
        let ValueFlowEndpoint::Location(_) = &relation.source else {
            continue;
        };
        let Some(SemanticEffect::MemoryLoad {
            location: memory, ..
        }) = semantics
            .point(relation.point.id())
            .and_then(|row| row.events.get(relation.event_index as usize))
            .map(|event| &event.effect)
        else {
            continue;
        };
        let Some(memory) = semantics.memory_location(*memory) else {
            continue;
        };
        let base = match memory.kind {
            MemoryLocationKind::Field { base, .. }
            | MemoryLocationKind::Property { base, .. }
            | MemoryLocationKind::Index { base, .. } => base,
            _ => continue,
        };
        if let Some(origin) = binding_origins.unique_binding_origin(base) {
            origin_reads
                .entry(origin)
                .or_default()
                .push((relation.point.id(), relation_index));
        }
    }
    let mut cfg_budget = CfgAlgorithmBudget::default();
    let cancellation = CancellationToken::new();
    let reverse_postorder = depth_first_order(
        semantics,
        &mut CfgAlgorithmRequest::new(&mut cfg_budget, &cancellation),
    )
    .expect("validated procedure semantics has an unlimited, uncancelled DFS order")
    .reverse_postorder;
    let mut point_ranks = vec![usize::MAX; point_count];
    for (rank, point) in reverse_postorder.iter().enumerate() {
        point_ranks[point.index()] = rank;
    }
    assert!(
        point_ranks.iter().all(|rank| *rank != usize::MAX),
        "DFS reverse postorder includes every procedure point, including isolated points"
    );
    let mut carriers = Carriers::default();
    let mut ports = PortTable::default();
    let mut interned_ports_count = 0usize;
    let mut interned_port_bytes = 0usize;
    // Publish return-backed member content even when no built-in seed reaches
    // it. The caller can then demand the boundary path; return roots are not
    // input seeds.
    for relation in snapshot.relations() {
        if let ValueFlowEndpoint::Location(location) = &relation.target
            && let AccessPathRoot::ProcedurePort(root) = location.path().root()
            && matches!(
                root.kind(),
                ProcedurePortKind::NormalReturn | ProcedurePortKind::IndexedNormalReturn { .. }
            )
            && !location.path().selectors().is_empty()
            && let Some(port) = port_of_endpoint(&relation.target)
        {
            intern_tracked_port(
                &mut ports,
                &mut interned_ports_count,
                &mut interned_port_bytes,
                port,
                &mut state_budget,
                &traversal,
            )
            .map_err(|_| state_budget.abort("return_member_port"))?;
        }
    }

    let member_reads = snapshot
        .member_receivers()
        .iter()
        .flat_map(|receiver| receiver.transfers())
        .filter(|transfer| transfer.before_call)
        .map(|transfer| {
            (
                transfer.point.id(),
                transfer.event_index,
                transfer.source,
                transfer.target,
            )
        })
        .collect::<HashSet<_>>();
    let mut steps = vec![Vec::new(); point_count];
    for relation in snapshot.relations() {
        let source = carriers.intern(&relation.source);
        let target = carriers.intern(&relation.target);
        steps[relation.point.id().index()].push(RelationStep {
            event_index: relation.event_index,
            kind: relation.kind,
            source,
            target,
            strong_update: relation.strong_update,
            direct_cell_overwrite: relation.direct_cell_overwrite,
            kill_target: kills_target(
                relation.kind,
                relation.source != relation.target,
                relation.strong_update,
                relation.direct_cell_overwrite,
            ),
            supplement: is_same_event_supplement(relation.kind),
            invalidate_source: invalidates_source(relation.transfer),
            uncertain: !relation.is_proven_complete(),
            captures: relation.kind == ValueFlowRelationKind::Capture,
            before_call: relation.kind == ValueFlowRelationKind::LanguageDefined
                && !member_reads.is_empty()
                && member_reads.contains(&(
                    relation.point.id(),
                    relation.event_index,
                    relation.source.clone(),
                    relation.target.clone(),
                )),
        });
    }
    for point_steps in &mut steps {
        point_steps.sort_by_key(|step| (step.event_index, step.supplement, !step.before_call));
        // The relations of one event that write one target are alternatives of
        // one transfer: the group kills once or not at all.
        for event in point_steps.chunk_by_mut(|left, right| left.event_index == right.event_index) {
            debug_assert!(
                event.is_sorted_by_key(|step| step.supplement),
                "an event's supplements follow its alternatives"
            );
            let event_targets = event
                .iter()
                .map(|step| {
                    same_event_rule(
                        step.kind,
                        step.source,
                        step.target,
                        step.strong_update,
                        step.direct_cell_overwrite,
                    )
                })
                .collect::<Vec<_>>();
            for (step, joins) in event
                .iter_mut()
                .zip(joins_same_event_alternatives(&event_targets))
            {
                step.kill_target &= !joins;
            }
        }
    }

    // Seeds live before a point's events: `(point, seed, carrier, uncertain)`.
    let mut before_seeds = Vec::new();
    let mut builtin_seeds = BuiltinSeeds::default();
    let mut continuation_seeds = vec![Vec::new(); point_count];
    let entry = semantics.entry_point();
    for value in semantics.values() {
        if !matches!(
            value.kind,
            SemanticValueKind::Receiver { .. } | SemanticValueKind::Parameter { .. }
        ) {
            continue;
        }
        let handle = procedure
            .value_handle(value.id)
            .expect("a live semantic value has a handle");
        let endpoint = ValueFlowEndpoint::for_value(handle);
        let port = port_of_endpoint(&endpoint).expect("an input value is a procedure port");
        let port_id = intern_tracked_port(
            &mut ports,
            &mut interned_ports_count,
            &mut interned_port_bytes,
            port,
            &mut state_budget,
            &traversal,
        )
        .map_err(|_| state_budget.abort(concat!("intern_port:", line!())))?;
        let seed = builtin_seeds.push(port_id);
        push_before_seed(
            &mut before_seeds,
            (entry, seed, carriers.intern(&endpoint), false),
            &mut state_budget,
            &traversal,
        )
        .map_err(|_| state_budget.abort(concat!("state_admission:", line!())))?;
    }
    for location in semantics.memory_locations() {
        if !matches!(location.kind, MemoryLocationKind::Capture { .. }) {
            continue;
        }
        let port = ProcedurePortHandle::new(
            procedure.clone(),
            ProcedurePortKind::Capture { slot: location.id },
        )
        .expect("a capture memory location is a capture port");
        let endpoint = ValueFlowEndpoint::Port(port);
        let port_id = intern_tracked_port(
            &mut ports,
            &mut interned_ports_count,
            &mut interned_port_bytes,
            PartialFlowPort::Capture { slot: location.id },
            &mut state_budget,
            &traversal,
        )
        .map_err(|_| state_budget.abort(concat!("intern_port:", line!())))?;
        let seed = builtin_seeds.push(port_id);
        push_before_seed(
            &mut before_seeds,
            (entry, seed, carriers.intern(&endpoint), false),
            &mut state_budget,
            &traversal,
        )
        .map_err(|_| state_budget.abort(concat!("state_admission:", line!())))?;
    }

    // A relation that reads or copies out of a heap location rooted at a
    // receiver or parameter starts a fact on that location at entry: the value
    // the caller left in the field. Its port is the heap port of the location,
    // which is also the port a store into the location reaches.
    let mut heap_carriers = HashSet::new();
    for relation in snapshot.relations() {
        if !matches!(relation.source, ValueFlowEndpoint::Location(_)) {
            continue;
        }
        let Some(port) = port_of_endpoint(&relation.source) else {
            continue;
        };
        let PartialFlowPort::Heap { root, .. } = &port else {
            continue;
        };
        if !matches!(
            **root,
            PartialFlowPort::Receiver | PartialFlowPort::Parameter { .. }
        ) {
            continue;
        }
        let carrier = carriers.intern(&relation.source);
        if heap_carriers.insert(carrier) {
            let port_id = intern_tracked_port(
                &mut ports,
                &mut interned_ports_count,
                &mut interned_port_bytes,
                port,
                &mut state_budget,
                &traversal,
            )
            .map_err(|_| state_budget.abort(concat!("intern_port:", line!())))?;
            let seed = builtin_seeds.shared(port_id);
            push_before_seed(
                &mut before_seeds,
                (entry, seed, carrier, false),
                &mut state_budget,
                &traversal,
            )
            .map_err(|_| state_budget.abort(concat!("state_admission:", line!())))?;
        }
    }

    let mut calls = HashMap::new();
    let mut call_slot_kills = Vec::new();
    let storage_index = CallStorageRelationIndex::new(snapshot);
    // Heap reads rooted at each formal, in snapshot order. A call actual bound
    // to that formal seeds them at the call's continuation.
    let mut formal_heap_reads: HashMap<PartialFlowPort, Vec<_>> = HashMap::new();
    for relation in snapshot.relations() {
        let ValueFlowEndpoint::Location(location) = &relation.source else {
            continue;
        };
        if let Some(root) = access_path_root_port(location.path().root()) {
            formal_heap_reads.entry(root).or_default().push((
                &relation.source,
                location.path().selectors(),
                location.path().tail(),
            ));
        }
    }
    let mut post_call_storage_unknown = false;
    let mut reusable = true;
    // An open snapshot has open gaps, which the head reports in `open`; only a
    // truncated snapshot is missing relations.
    // A call continuation the IR does not resolve leaves the procedure open.
    let mut continuation_open = false;
    // Both lists are in validated call-ID order. Merge them while visiting the
    // ordinary call plans, without scanning or searching the sparse rows for
    // each ordinary call.
    let mut certified_calls = semantics.certified_calls().iter();
    let mut next_certified_call = certified_calls.next();
    let direct_awaits = DirectAwaits::of(procedure);
    for call in semantics.call_sites() {
        let certificate = if next_certified_call.is_some_and(|row| row.call() == call.id) {
            let current = next_certified_call;
            next_certified_call = certified_calls.next();
            current
        } else {
            None
        };
        let continuation_feasible = |continuation, kind| match continuation {
            ControlContinuation::Target(point) => {
                !feasibility.is_dead(call.point)
                    && !feasibility.is_dead(point)
                    && feasibility.allows_continuation(semantics, call.point, point, kind, &[])
            }
            _ => !feasibility.is_dead(call.point),
        };
        let normal_seed_feasible =
            continuation_feasible(call.normal_continuation, ControlEdgeKind::Normal);
        let exceptional_seed_feasible =
            continuation_feasible(call.exceptional_continuation, ControlEdgeKind::Exceptional);
        let storage_callee = local_storage_callee(call);
        let mut plan = CallPlan::default();
        // The points reachable from the call's normal continuation, shared by
        // its arguments.
        let mut live_after_call: Option<HashSet<ProgramPointId>> = None;
        for (port, value) in call_port_values(call) {
            let handle = procedure
                .value_handle(value)
                .expect("a call's value is a live semantic value");
            let carrier = carriers.intern(&ValueFlowEndpoint::for_value(handle.clone()));
            match port {
                PartialFlowPort::CallReceiver { .. } | PartialFlowPort::CallArgument { .. } => {
                    let port_id = intern_tracked_port(
                        &mut ports,
                        &mut interned_ports_count,
                        &mut interned_port_bytes,
                        port.clone(),
                        &mut state_budget,
                        &traversal,
                    )
                    .map_err(|_| state_budget.abort(concat!("intern_port:", line!())))?;
                    plan.observed.push((port_id, carrier));
                    if let ControlContinuation::Target(point) = call.normal_continuation {
                        let actual = CallArgumentEndpoint::Value(handle.clone());
                        let formal = binding_origins
                            .unique_binding_origin(value)
                            .or_else(|| {
                                binding_origins
                                    .addressed_binding_origins(value)
                                    .unique_binding()
                            })
                            .and_then(|origin| procedure.value_handle(origin))
                            .and_then(|origin| {
                                port_of_endpoint(&ValueFlowEndpoint::for_value(origin))
                            });
                        let callee_formal = storage_callee
                            .and_then(|id| procedure.local_procedure_handle(id))
                            .map(|callee| {
                                let formal = match port {
                                    PartialFlowPort::CallArgument { ordinal, .. } => {
                                        PartialFlowPort::Parameter { ordinal }
                                    }
                                    PartialFlowPort::CallReceiver { .. } => {
                                        PartialFlowPort::Receiver
                                    }
                                    _ => unreachable!("the observed port names an actual argument"),
                                };
                                (callee, formal)
                            });
                        let direct_fields = callee_formal
                            .as_ref()
                            .map(|(callee, formal)| direct_formal_store_fields(callee, formal));
                        let written_ports = callee_formal.as_ref().and_then(|(callee, _)| {
                            let outcome = file_local_procedure_relations(
                                callee,
                                &OracleCallContext::empty(),
                                request,
                            );
                            let callee_stopped = matches!(
                                &outcome,
                                Ok(SemanticOutcome::ExceededBudget { .. }
                                    | SemanticOutcome::Cancelled { .. })
                            );
                            *callee_budget_or_cancelled |= callee_stopped;
                            #[cfg(feature = "test-support")]
                            if callee_stopped {
                                record_fixpoint_test_metrics(|metrics| {
                                    metrics.callee_budget_stops += 1
                                });
                            }
                            reusable &= flow_projection_reusable(&outcome);
                            // This producer has no error channel. A failed projection
                            // cannot certify absence of writes, so retain the open path.
                            outcome
                                .ok()
                                .and_then(|outcome| written_heap_ports(&outcome))
                        });
                        // A member the callee provably never writes keeps its
                        // pre-call value, so it gets no post-call seed.
                        let unwritten = |selectors: &[AccessSelector], tail| {
                            callee_formal
                                .as_ref()
                                .zip(written_ports.as_ref())
                                .is_some_and(|((_, callee_port), written)| {
                                    !caller_field_identity_open
                                        && !written.iter().any(|port| {
                                            access_port_overlaps_heap_port(
                                                callee_port,
                                                selectors,
                                                tail,
                                                port,
                                            )
                                        })
                                })
                        };
                        let written_member = |selectors: &[AccessSelector], tail| {
                            if tail == AccessPathTail::Exact
                                && matches!(selectors, [AccessSelector::Field(field)] if !caller_field_identity_open && direct_fields.as_ref().is_some_and(|fields| fields.iter().any(|written| field.locator().field_match(written) == FieldMatch::Same)))
                            {
                                CallWrittenMember::DirectField
                            } else {
                                CallWrittenMember::MayTraverseReferent
                            }
                        };
                        // The sharing of the actual depends only on the written
                        // member's class, never on the read that names it.
                        let mut sharing_by_member = [None; 2];
                        let mut sharing_of = |member| {
                            *sharing_by_member
                                [usize::from(member == CallWrittenMember::DirectField)]
                            .get_or_insert_with(|| {
                                argument_shares_storage_with_formal(
                                    &actual,
                                    CallPassingMode::Value,
                                    member,
                                    snapshot,
                                    &storage_index,
                                )
                            })
                        };
                        for (source, selectors, tail) in formal
                            .as_ref()
                            .and_then(|formal| formal_heap_reads.get(formal))
                            .into_iter()
                            .flatten()
                        {
                            if unwritten(selectors, *tail) {
                                continue;
                            }
                            let sharing = sharing_of(written_member(selectors, *tail));
                            if sharing == CallStorageSharing::Isolated {
                                continue;
                            }
                            let port_id = intern_access_heap(
                                &mut ports,
                                &mut interned_ports_count,
                                &mut interned_port_bytes,
                                &port,
                                selectors,
                                *tail,
                                &mut state_budget,
                                &traversal,
                            )?;
                            let seed = builtin_seeds.shared(port_id);
                            if normal_seed_feasible {
                                push_continuation_seed(
                                    &mut continuation_seeds[point.index()],
                                    (
                                        seed,
                                        carriers.intern(source),
                                        sharing == CallStorageSharing::Unknown,
                                    ),
                                    &mut state_budget,
                                    &traversal,
                                )
                                .map_err(|_| {
                                    state_budget.abort(concat!("state_admission:", line!()))
                                })?;
                            }
                            post_call_storage_unknown |= sharing == CallStorageSharing::Unknown;
                        }
                        // A local object's field read has a local-rooted source,
                        // so the formal-rooted transit loop above cannot seed it.
                        // Bind its exact read carrier to the call continuation.
                        let actual_origin = binding_origins.unique_binding_origin(value);
                        let addressed_origins = binding_origins.addressed_binding_origins(value);
                        let mut reads = actual_origin
                            .into_iter()
                            .chain(
                                addressed_origins
                                    .bindings()
                                    .iter()
                                    .copied()
                                    .filter(|origin| Some(*origin) != actual_origin),
                            )
                            .flat_map(|origin| {
                                origin_reads.get(&origin).into_iter().flatten().map(
                                    move |&(read_point, relation)| (read_point, relation, origin),
                                )
                            })
                            .collect::<Vec<_>>();
                        if reads.is_empty() {
                            continue;
                        }
                        if live_after_call.is_none() {
                            let mut live = HashSet::new();
                            let mut pending = vec![point];
                            while let Some(next) = pending.pop() {
                                charge_traversal_step(request, &traversal, 1)?;
                                if live.insert(next) {
                                    for (_, edge) in semantics.successor_edges(next) {
                                        charge_traversal_step(request, &traversal, 1)?;
                                        pending.push(edge.target_point);
                                    }
                                }
                            }
                            live_after_call = Some(live);
                        }
                        let live = live_after_call.as_ref().expect("computed above");
                        reads.retain(|(read_point, ..)| live.contains(read_point));
                        // Points in id order, then relations in snapshot order.
                        reads.sort_unstable();
                        for (_, relation_index, read_origin) in reads {
                            charge_traversal_step(request, &traversal, 1)?;
                            let relation = &snapshot.relations()[relation_index];
                            let ValueFlowEndpoint::Location(location) = &relation.source else {
                                unreachable!("an origin read has a location source")
                            };
                            let origin_uncertain = Some(read_origin) != actual_origin
                                && (!addressed_origins.is_complete()
                                    || addressed_origins.bindings().len() != 1);
                            let selectors = location.path().selectors();
                            if selectors.is_empty() {
                                continue;
                            }
                            let tail = location.path().tail();
                            if unwritten(selectors, tail) {
                                continue;
                            }
                            let sharing = sharing_of(written_member(selectors, tail));
                            if sharing == CallStorageSharing::Isolated {
                                continue;
                            }
                            let port_id = intern_access_heap(
                                &mut ports,
                                &mut interned_ports_count,
                                &mut interned_port_bytes,
                                &port,
                                selectors,
                                tail,
                                &mut state_budget,
                                &traversal,
                            )?;
                            let seed = builtin_seeds.shared(port_id);
                            if normal_seed_feasible {
                                push_continuation_seed(
                                    &mut continuation_seeds[point.index()],
                                    (
                                        seed,
                                        carriers.intern(&relation.source),
                                        sharing == CallStorageSharing::Unknown || origin_uncertain,
                                    ),
                                    &mut state_budget,
                                    &traversal,
                                )
                                .map_err(|_| {
                                    state_budget.abort(concat!("state_admission:", line!()))
                                })?;
                            }
                            post_call_storage_unknown |=
                                sharing == CallStorageSharing::Unknown || origin_uncertain;
                        }
                    }
                }
                PartialFlowPort::CallResult { ordinal, .. } => {
                    plan.defined.push(carrier);
                    // A directly awaited lazy call delivers its result at the
                    // await's normal resume, not as the constructed object.
                    let (delivered, continuation) = direct_awaits
                        .call_result_delivery(call, ordinal)
                        .expect("call_port_values yields only present call results");
                    let delivered_carrier = if delivered == value {
                        carrier
                    } else {
                        carriers.intern(&ValueFlowEndpoint::for_value(
                            procedure
                                .value_handle(delivered)
                                .expect("an await result is a live semantic value"),
                        ))
                    };
                    match continuation {
                        ControlContinuation::Target(point) => {
                            let port_id = intern_tracked_port(
                                &mut ports,
                                &mut interned_ports_count,
                                &mut interned_port_bytes,
                                port,
                                &mut state_budget,
                                &traversal,
                            )
                            .map_err(|_| state_budget.abort(concat!("intern_port:", line!())))?;
                            let seed = builtin_seeds.push(port_id);
                            if normal_seed_feasible && !feasibility.is_dead(point) {
                                push_continuation_seed(
                                    &mut continuation_seeds[point.index()],
                                    (seed, delivered_carrier, false),
                                    &mut state_budget,
                                    &traversal,
                                )
                                .map_err(|_| {
                                    state_budget.abort(concat!("state_admission:", line!()))
                                })?;
                            }
                        }
                        ControlContinuation::Absent => {}
                        _ => continuation_open = true,
                    }
                }
                PartialFlowPort::CallThrown { .. } => {
                    plan.defined.push(carrier);
                    match call.exceptional_continuation {
                        ControlContinuation::Target(point) => {
                            let port_id = intern_tracked_port(
                                &mut ports,
                                &mut interned_ports_count,
                                &mut interned_port_bytes,
                                port,
                                &mut state_budget,
                                &traversal,
                            )
                            .map_err(|_| state_budget.abort(concat!("intern_port:", line!())))?;
                            let seed = builtin_seeds.push(port_id);
                            if exceptional_seed_feasible {
                                push_continuation_seed(
                                    &mut continuation_seeds[point.index()],
                                    (seed, carrier, false),
                                    &mut state_budget,
                                    &traversal,
                                )
                                .map_err(|_| {
                                    state_budget.abort(concat!("state_admission:", line!()))
                                })?;
                            }
                        }
                        ControlContinuation::Absent => {}
                        _ => continuation_open = true,
                    }
                }
                _ => unreachable!("call_port_values yields only call ports"),
            }
        }
        // Keep exact call effects as boundaries. Their edges are derived from
        // the certificate by the query, where each edge is subject to policy.
        // In particular no before-slot fact may bypass an overwritten slot on
        // the normal continuation. Exceptional continuation preserves it.
        if let Some(transfer) = certificate.and_then(|certificate| {
            crate::analyzer::semantic::ir::closed_call_transfer(
                Some(certificate.transfer()),
                crate::analyzer::semantic::CallContinuationKind::Normal,
            )
        }) {
            use crate::analyzer::semantic::ir::{ClosedCallInput, ClosedCallOutput};
            let mut before = BTreeSet::new();
            let mut after = BTreeSet::new();
            for edge in &transfer.edges {
                if let ClosedCallInput::ReceiverSlot(slot) = edge.from {
                    before.insert(slot);
                }
                if let ClosedCallOutput::ReceiverSlot(slot) = edge.to {
                    after.insert(slot);
                }
            }
            before.extend(transfer.overwritten_slots.iter().copied());
            after.extend(transfer.overwritten_slots.iter().copied());
            let slots = before.union(&after).copied().collect::<Vec<_>>();
            let binding = snapshot.closed_call_slots(call.id);
            let policy_suppressed = matches!(
            binding,
            Some(crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots::PolicySuppressed {
                binding_unavailable: false,
            })
        ) || (call_masks.is_ordinary(call.id)
                && matches!(
                    binding,
                    Some(
                        crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots::Available(
                            _
                        )
                    )
                ));
            let locations = match binding.filter(|_| !call_masks.is_ordinary(call.id)) {
                Some(
                    crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots::Available(
                        bound,
                    ),
                ) => slots
                    .iter()
                    .map(|slot| {
                        bound
                            .iter()
                            .find(|(bound, _)| bound == slot)
                            .map(|(_, location)| {
                                (
                                    *slot,
                                    ValueFlowEndpoint::Location(Box::new(location.clone())),
                                )
                            })
                    })
                    .collect::<Option<Vec<_>>>(),
                _ => None,
            };
            if let (Some(locations), ControlContinuation::Target(point)) =
                (locations, call.normal_continuation)
            {
                for (slot, endpoint) in locations {
                    let carrier = carriers.intern(&endpoint);
                    if before.contains(&slot) {
                        let port = intern_tracked_port(
                            &mut ports,
                            &mut interned_ports_count,
                            &mut interned_port_bytes,
                            PartialFlowPort::CallReceiverSlot {
                                call: call.id,
                                slot,
                                phase: CallSlotPhase::Before,
                            },
                            &mut state_budget,
                            &traversal,
                        )
                        .map_err(|_| state_budget.abort(concat!("intern_port:", line!())))?;
                        plan.observed.push((port, carrier));
                    }
                    if after.contains(&slot) {
                        let port = intern_tracked_port(
                            &mut ports,
                            &mut interned_ports_count,
                            &mut interned_port_bytes,
                            PartialFlowPort::CallReceiverSlot {
                                call: call.id,
                                slot,
                                phase: CallSlotPhase::After,
                            },
                            &mut state_budget,
                            &traversal,
                        )
                        .map_err(|_| state_budget.abort(concat!("intern_port:", line!())))?;
                        let seed = builtin_seeds.push(port);
                        if normal_seed_feasible {
                            push_continuation_seed(
                                &mut continuation_seeds[point.index()],
                                (seed, carrier, false),
                                &mut state_budget,
                                &traversal,
                            )
                            .map_err(|_| {
                                state_budget.abort(concat!("state_admission:", line!()))
                            })?;
                        }
                    }
                    if transfer.overwritten_slots.contains(&slot) {
                        call_slot_kills.push((call.point, point, carrier));
                    }
                }
            } else {
                // An unbindable slot is not evidence of an empty cell. Keep
                // ordinary facts and mark this partial relation incomplete.
                continuation_open |= !policy_suppressed;
            }
        }
        calls.insert(call.id, plan);
    }

    drop(formal_heap_reads);

    // A member of a call result becomes live at that call's normal
    // continuation. It is never an entry seed or an exit output.
    let mut unbound_result_member = false;
    let call_results = CallResultIndex::new(procedure, snapshot);
    for relation in snapshot.relations() {
        let ValueFlowEndpoint::Location(_) = &relation.source else {
            continue;
        };
        let port = call_result_member_port_tracked(
            procedure,
            snapshot,
            &call_results,
            relation.point.id(),
            relation.event_index,
            &relation.source,
            &mut state_budget,
            &traversal,
        )
        .map_err(|_| state_budget.abort("call_result_member"))?;
        let Some((port, port_charge)) = port else {
            unbound_result_member = unbound_result_member
                || possible_call_result_member(
                    procedure,
                    &call_results,
                    relation.point.id(),
                    relation.event_index,
                );
            continue;
        };
        let prepared = (|| -> Result<Option<_>, SolveAbort<F::Error>> {
            let PartialFlowPort::Heap { root, .. } = &port else {
                unbound_result_member = unbound_result_member
                    || possible_call_result_member(
                        procedure,
                        &call_results,
                        relation.point.id(),
                        relation.event_index,
                    );
                return Ok(None);
            };
            let PartialFlowPort::CallResult { call, ordinal } = root.as_ref() else {
                return Ok(None);
            };
            let row = semantics
                .call_site(*call)
                .expect("a call-result member names a live call");
            if feasibility.is_dead(row.point) {
                return Ok(None);
            }
            let ControlContinuation::Target(continuation) = row.normal_continuation else {
                continuation_open = true;
                return Ok(None);
            };
            if feasibility.is_dead(continuation)
                || !feasibility.allows_continuation(
                    semantics,
                    row.point,
                    continuation,
                    ControlEdgeKind::Normal,
                    &[],
                )
            {
                #[cfg(test)]
                note_call_port_branch(8);
                return Ok(None);
            }
            let Some((_, ControlContinuation::Target(point))) =
                direct_awaits.call_result_delivery(row, *ordinal)
            else {
                continuation_open = true;
                return Ok(None);
            };
            if feasibility.is_dead(point) {
                return Ok(None);
            }
            let carrier = carriers.intern(&relation.source);
            if !heap_carriers.insert(carrier) {
                #[cfg(test)]
                note_call_port_branch(2);
                return Ok(None);
            }
            let port_id = intern_tracked_port(
                &mut ports,
                &mut interned_ports_count,
                &mut interned_port_bytes,
                port,
                &mut state_budget,
                &traversal,
            )
            .map_err(|_| {
                #[cfg(test)]
                note_call_port_branch(4);
                state_budget.abort("intern_call_result_port")
            })?;
            #[cfg(test)]
            note_call_port_branch(1);
            Ok(Some((point, builtin_seeds.shared(port_id), carrier)))
        })();
        let prepared = match prepared {
            Ok(prepared) => {
                port_charge.release(&mut state_budget);
                prepared
            }
            Err(error) => {
                port_charge.disarm_for_abort();
                return Err(error);
            }
        };
        if let Some((point, seed, carrier)) = prepared {
            push_continuation_seed(
                &mut continuation_seeds[point.index()],
                (seed, carrier, false),
                &mut state_budget,
                &traversal,
            )
            .map_err(|_| state_budget.abort(concat!("state_admission:", line!())))?;
        }
    }

    let mut capture_outs = HashMap::new();
    for capture in semantics.captures() {
        let port = intern_tracked_port(
            &mut ports,
            &mut interned_ports_count,
            &mut interned_port_bytes,
            PartialFlowPort::CaptureOut {
                target: capture.target,
                destination: capture.destination,
            },
            &mut state_budget,
            &traversal,
        )
        .map_err(|_| state_budget.abort(concat!("intern_port:", line!())))?;
        capture_outs.insert(capture.id, port);
    }

    let projected_carriers = carriers.endpoints.len();
    let builtin_count = builtin_seeds.ports.len();
    for (extra_index, seed) in extra_seeds.iter().enumerate() {
        let key = u32::try_from(builtin_count + extra_index).expect("a seed count fits u32");
        let carrier = carriers.intern(&seed.carrier);
        // A value a call defines exists only after that call, so a seed before
        // the call on it is live from the call's effects on.
        #[cfg(feature = "test-support")]
        if seed.phase == ExtraPhase::AfterEffects {
            record_fixpoint_test_metrics(|metrics| metrics.extra_seed_after_effects += 1);
        }
        let defined_by_call_here = seed.phase == ExtraPhase::BeforeEffects
            && semantics.call_sites().iter().any(|call| {
                #[cfg(feature = "test-support")]
                record_fixpoint_test_metrics(|metrics| metrics.extra_seed_call_rows += 1);
                call.point == seed.point
                    && calls
                        .get(&call.id)
                        .is_some_and(|plan: &CallPlan| plan.defined.contains(&carrier))
            });
        match seed.phase {
            ExtraPhase::BeforeEffects if !defined_by_call_here => {
                push_before_seed(
                    &mut before_seeds,
                    (seed.point, key, carrier, false),
                    &mut state_budget,
                    &traversal,
                )
                .map_err(|_| state_budget.abort(concat!("state_admission:", line!())))?;
            }
            ExtraPhase::BeforeEffects | ExtraPhase::AfterEffects => {
                push_continuation_seed(
                    &mut continuation_seeds[seed.point.index()],
                    (key, carrier, false),
                    &mut state_budget,
                    &traversal,
                )
                .map_err(|_| state_budget.abort(concat!("state_admission:", line!())))?;
            }
        }
    }
    let mut before_observations = vec![Vec::new(); point_count];
    let mut after_observations = vec![Vec::new(); point_count];
    for (index, observation) in observations.iter().enumerate() {
        let carrier = carriers.intern(&observation.carrier);
        match observation.phase {
            ExtraPhase::BeforeEffects => {
                before_observations[observation.point.index()].push((index, carrier));
            }
            ExtraPhase::AfterEffects => {
                after_observations[observation.point.index()].push((index, carrier));
            }
        }
    }

    let mut implicit_targets: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut observation_only = HashSet::new();
    // Only original seeds may produce implicit-read seeds. Otherwise a later
    // read can consume copies created by an earlier read.
    let original_before_seed_count = before_seeds.len();
    let original_continuation_seed_counts: Vec<_> =
        continuation_seeds.iter().map(Vec::len).collect();
    for read in implicit_reads {
        assert!(read.location.path().is_exact());
        let target =
            carriers.intern_owned(ValueFlowEndpoint::Location(Box::new(read.location.clone())));
        if target as usize >= projected_carriers {
            observation_only.insert(target);
        }
        for (index, endpoint) in carriers.endpoints.iter().enumerate() {
            if index as u32 != target
                && let ValueFlowEndpoint::Location(location) = endpoint
                && exact_location_covers_read(location, &read.location)
            {
                state_budget.admit_count(
                    1,
                    IMPLICIT_TARGET_LOGICAL_BYTES,
                    &traversal,
                    "setup_count",
                )?;
                implicit_targets
                    .entry(index as u32)
                    .or_default()
                    .push(target);
            }
        }
        // Expand at the source's phase, before subsequent strong updates.
        for (extra_index, seed) in extra_seeds.iter().enumerate() {
            if read.withheld_seeds.contains(&extra_index) {
                continue;
            }
            let quality = read
                .seed_carriers
                .iter()
                .find(|(carrier, _)| carrier == &seed.carrier)
                .map(|(_, uncertain)| *uncertain)
                .or_else(|| {
                    matches!(&seed.carrier, ValueFlowEndpoint::Location(location)
                if exact_location_covers_read(location, &read.location))
                    .then_some(false)
                });
            if let Some(uncertain) = quality {
                let key =
                    u32::try_from(builtin_count + extra_index).expect("a seed count fits u32");
                let original = carriers.intern(&seed.carrier);
                for index in 0..original_before_seed_count {
                    let (point, seed, carrier, _) = before_seeds[index];
                    if seed == key && carrier == original {
                        push_before_seed(
                            &mut before_seeds,
                            (point, key, target, uncertain),
                            &mut state_budget,
                            &traversal,
                        )
                        .map_err(|_| state_budget.abort(concat!("state_admission:", line!())))?;
                    }
                }
                for (seeds, &original_count) in continuation_seeds
                    .iter_mut()
                    .zip(&original_continuation_seed_counts)
                {
                    if seeds[..original_count]
                        .iter()
                        .any(|(seed, carrier, _)| *seed == key && *carrier == original)
                    {
                        push_continuation_seed(
                            seeds,
                            (key, target, uncertain),
                            &mut state_budget,
                            &traversal,
                        )
                        .map_err(|_| state_budget.abort(concat!("state_admission:", line!())))?;
                    }
                }
            }
        }
    }
    let mut edge_kills: HashMap<(ProgramPointId, ProgramPointId, ControlEdgeKind), Vec<u32>> =
        HashMap::new();
    for (point, target, carrier) in call_slot_kills {
        state_budget.admit_count(1, IMPLICIT_TARGET_LOGICAL_BYTES, &traversal, "setup_count")?;
        edge_kills
            .entry((point, target, ControlEdgeKind::Normal))
            .or_default()
            .push(carrier);
    }
    let automatic = match guard_mode {
        GuardProjectionMode::LegacyAutomatic => guard_edge_kills(procedure),
        GuardProjectionMode::PolicyProvedOnly => Vec::new(),
    };
    for kill in automatic.iter().chain(extra_edge_kills) {
        let carrier = carriers.intern(&kill.carrier);
        state_budget.admit_count(1, IMPLICIT_TARGET_LOGICAL_BYTES, &traversal, "setup_count")?;
        edge_kills
            .entry((kill.point, kill.target_point, kill.kind))
            .or_default()
            .push(carrier);
    }

    // Preflight total descendant edge-kill entries in an order-independent pass
    // before mutating the hash map, so HashMap iteration order cannot move a
    // stop decision.
    let extra_edge_kill_entries = edge_kills
        .values()
        .flat_map(|kills| kills.iter())
        .try_fold(0usize, |acc, carrier| {
            acc.checked_add(implicit_targets.get(carrier).map_or(0, Vec::len))
        });
    let Some(extra_edge_kill_entries) = extra_edge_kill_entries else {
        return Err(state_budget.abort_overflow(&traversal, "state_overflow"));
    };
    state_budget.admit_count(
        extra_edge_kill_entries,
        IMPLICIT_TARGET_LOGICAL_BYTES,
        &traversal,
        "setup_count",
    )?;
    for kills in edge_kills.values_mut() {
        let original_len = kills.len();
        for index in 0..original_len {
            let carrier = kills[index];
            if let Some(descendants) = implicit_targets.get(&carrier) {
                kills.extend(descendants.iter().copied());
            }
        }
    }
    let local_carrier_lifetime = if RETIRE_LOCAL_CARRIERS {
        let Some(lifetime) = LocalCarrierLifetime::from_producer_plan(
            semantics,
            &carriers,
            &steps,
            &calls,
            [&before_observations, &after_observations],
            &feasibility,
            request.cancellation,
        ) else {
            return Err(SolveAbort::QueryBudget);
        };
        Some(lifetime)
    } else {
        None
    };

    let mut predecessors = vec![HashSet::new(); point_count];
    for index in 0..point_count {
        let point = ProgramPointId::try_from_index(index).expect("a point index fits u32");
        for (_, edge) in semantics.successor_edges(point) {
            predecessors[edge.target_point.index()].insert(point);
        }
    }
    let mut retain_entry: Vec<bool> = predecessors
        .iter()
        .enumerate()
        .map(|(index, points)| {
            RETAIN_ALL
                || points.len() != 1
                || points
                    .iter()
                    .any(|point| point_ranks[point.index()] >= point_ranks[index])
        })
        .collect();
    for (point, ..) in &before_seeds {
        retain_entry[point.index()] = true;
    }
    // Taken successors have strictly greater ranks and one distinct
    // predecessor, so this descending-rank pass counts their disjoint trees.
    // Retained points terminate the trees. Infeasible edges may over-count.
    let mut taken_subtree_sizes = vec![1usize; point_count];
    for point in reverse_postorder.iter().rev() {
        let mut successors: Vec<_> = semantics
            .successor_edges(*point)
            .map(|(_, edge)| edge.target_point.index())
            .filter(|&index| !retain_entry[index])
            .collect();
        successors.sort_unstable();
        successors.dedup();
        for successor in successors {
            taken_subtree_sizes[point.index()] += taken_subtree_sizes[successor];
        }
    }
    drop(reverse_postorder);
    drop(predecessors);
    drop(origin_reads);
    drop(call_results);
    drop(binding_origins);
    drop(member_reads);
    drop(original_continuation_seed_counts);
    // Every cycle has a non-increasing rank edge, hence a retained join.
    // Taken chains strictly increase rank and rerun once per predecessor visit.
    // Taking uses the predecessor's latest out, which equals its historical
    // join only while transfer is monotone. Static kills and pointwise copies
    // preserve that property; Crossed::widen at the class cap can discard path
    // classes. Earlier observations and retained successors already joined the
    // earlier wave, so taking cannot erase those observations. Removing stale
    // dominated classes can make a later widened union smaller than the old
    // historical union; this is the intentional rows-versioned improvement.
    let mut fixpoint = Fixpoint {
        interference_ownership:
            crate::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership::new(procedure),
        request,
        traversal,
        filter,
        semantics,
        start: Crossed::start(semantics.call_sites().len().div_ceil(64)),
        carriers,
        ports,
        interned_ports_count,
        interned_port_bytes,
        preflight_reserve_bytes,
        witnesses: record_witnesses,
        builtin_seeds: builtin_seeds.ports,
        flows: FactMap::new(),
        steps,
        capture_outs,
        calls,
        continuation_seeds,
        before_seeds: vec![Vec::new(); point_count],
        retain_entry,
        before_observations,
        after_observations,
        edge_kills,
        implicit_targets,
        observation_only,
        feasibility,
        local_carrier_lifetime,
        in_states: vec![Facts::new(); point_count],
        worklist: Worklist::new(point_ranks),
        taken_subtree_sizes,
        state_budget,
        #[cfg(debug_assertions)]
        debug_witness_created: std::cell::Cell::new(0),
    };
    // The flat vector remains allocated while its entries are redistributed.
    // Reserve the destination entries until that vector has been consumed.
    let redistributed_seed_count = before_seeds.len();
    fixpoint
        .state_budget
        .add_setup_count(
            redistributed_seed_count,
            SEED_ENTRY_LOGICAL_BYTES,
            &fixpoint.traversal,
        )
        .map_err(|_| {
            fixpoint
                .state_budget
                .abort(concat!("state_admission:", line!()))
        })?;
    for (point, seed, carrier, uncertain) in before_seeds {
        if fixpoint.feasibility.is_dead(point) {
            fixpoint.state_budget.sub_setup(SEED_ENTRY_LOGICAL_BYTES);
            continue;
        }
        fixpoint.before_seeds[point.index()].push((seed, carrier, uncertain));
        fixpoint
            .worklist
            .mark_dirty(
                point.index(),
                [seed],
                &mut fixpoint.state_budget,
                &fixpoint.traversal,
            )
            .map_err(|_| fixpoint.state_budget.abort("worklist_dirty"))?;
        fixpoint
            .worklist
            .schedule(
                point.index(),
                &mut fixpoint.state_budget,
                &fixpoint.traversal,
            )
            .map_err(|_| {
                fixpoint
                    .state_budget
                    .abort(concat!("state_admission:", line!()))
            })?;
    }
    fixpoint
        .state_budget
        .sub_setup(redistributed_seed_count * SEED_ENTRY_LOGICAL_BYTES);
    // Continuation seeds join when their point is processed, and a point is
    // processed only when its entry state changes. A point that no fact
    // reaches would drop its seeds, so every feasible point with one is queued.
    for index in 0..point_count {
        if fixpoint.continuation_seeds[index].is_empty()
            || fixpoint
                .feasibility
                .is_dead(ProgramPointId::try_from_index(index).expect("validated point index"))
        {
            continue;
        }
        let seeds = fixpoint.continuation_seeds[index]
            .iter()
            .map(|(seed, ..)| *seed);
        fixpoint
            .worklist
            .mark_dirty(
                index,
                seeds,
                &mut fixpoint.state_budget,
                &fixpoint.traversal,
            )
            .map_err(|_| fixpoint.state_budget.abort("worklist_dirty"))?;
        fixpoint
            .worklist
            .schedule(index, &mut fixpoint.state_budget, &fixpoint.traversal)
            .map_err(|_| {
                fixpoint
                    .state_budget
                    .abort(concat!("state_admission:", line!()))
            })?;
    }
    // Retained joins keep their RPO waves; taken trees drain eagerly with
    // the smallest child first. A pending frontier holds at most
    // (fan-out - 1) * floor(log2(taken subtree size)) + 1 taken maps.
    // Propagation finishes every edge of a point, including parallel Normal
    // and Exceptional edges, before a successor consumes its input.
    while let Some((index, _from_stack)) = fixpoint.worklist.next(&mut fixpoint.state_budget) {
        // Facts of different seeds never meet, so only the seeds whose
        // entry facts changed since the last transfer can change the
        // output; the other seeds' facts were already propagated. A
        // taken entry holds only facts its predecessor just propagated.
        // Transferring every seed on every visit made a loop with many
        // post-call heap seeds quadratic (#9246). Re-joining an unchanged
        // fact could only add classes that reduction had dropped as
        // dominated to a widened union, so widened crossed sets may be
        // smaller than with full replay; schedule and other facts agree.
        let (seeds, active_seeds_len) = fixpoint.worklist.take(index, &mut fixpoint.state_budget);
        let point = ProgramPointId::try_from_index(index).expect("a point index fits u32");
        #[cfg(feature = "test-support")]
        record_fixpoint_test_metrics(|metrics| {
            metrics
                .transfers
                .push((point, fixpoint.in_states[index].len(), _from_stack));
            if !fixpoint.retain_entry[index] && !fixpoint.in_states[index].is_empty() {
                metrics.pending_taken_maps -= 1;
            }
        });
        let live = if fixpoint.retain_entry[index] {
            // Compute and admit the retained-entry clone's logical-byte size
            // before allocating the cloned map so a dirty wave near the limit
            // refuses without materializing another full budget of facts.
            let mut live_bytes = 0usize;
            for (_, fact) in fixpoint.in_states[index]
                .map
                .iter()
                .filter(|((_, seed), _)| seeds.binary_search(seed).is_ok())
            {
                let Some(next_bytes) =
                    fact_entry_logical_bytes(fact).and_then(|bytes| live_bytes.checked_add(bytes))
                else {
                    return Err(fixpoint
                        .state_budget
                        .abort_overflow(&fixpoint.traversal, "state_overflow"));
                };
                live_bytes = next_bytes;
            }
            fixpoint
                .state_budget
                .add_active_live(live_bytes, &fixpoint.traversal)
                .map_err(|_| {
                    fixpoint
                        .state_budget
                        .abort(concat!("state_admission:", line!()))
                })?;
            let live_map: BTreeMap<(u32, u32), Fact> = fixpoint.in_states[index]
                .map
                .iter()
                .filter(|((_, seed), _)| seeds.binary_search(seed).is_ok())
                .map(|(&key, fact)| (key, fact.clone()))
                .collect();
            FactMap {
                map: live_map,
                bytes: live_bytes,
            }
        } else {
            let taken = std::mem::take(&mut fixpoint.in_states[index]);
            fixpoint
                .state_budget
                .transfer_in_states_to_active_live(taken.bytes());
            taken
        };
        debug_assert!(
            live.map
                .keys()
                .all(|(_, seed)| seeds.binary_search(seed).is_ok())
        );
        let out = fixpoint
            .transfer(point, live, &seeds)
            .map_err(SolveAbort::Filter)?
            .map_err(|_| fixpoint.state_budget.abort("transfer"))?;
        fixpoint
            .state_budget
            .sub_worklist(active_seeds_len * DIRTY_SEED_LOGICAL_BYTES);
        drop(seeds);
        fixpoint
            .propagate::<RETIRE_LOCAL_CARRIERS>(point, out)
            .map_err(|_| fixpoint.state_budget.abort("propagate"))?;
    }

    #[cfg(debug_assertions)]
    fixpoint.assert_zero_drift();

    #[cfg(feature = "test-support")]
    REFERENCE_WIDENED.with(|snapshot| {
        if let Some(snapshot) = snapshot.borrow_mut().as_mut() {
            *snapshot = fixpoint
                .flows
                .map
                .iter()
                .filter(|(_, fact)| fact.crossed.widened)
                .map(|(&(seed, target), _)| {
                    if (seed as usize) < builtin_count {
                        (
                            true,
                            u32::try_from(fixpoint.builtin_seeds[seed as usize].index()).unwrap(),
                            target,
                        )
                    } else {
                        (false, seed - u32::try_from(builtin_count).unwrap(), target)
                    }
                })
                .collect();
        }
    });
    // Drop solver maps, worklists, and non-port setup collections before
    // refunding their bytes and pre-pricing dense Crossed::calls() expansion.
    let FinalizationParts {
        traversal,
        ports,
        interned_ports_count,
        interned_port_bytes,
        builtin_seeds,
        solved_flows,
        mut state_budget,
    } = fixpoint.into_finalization_parts();
    let builtin_count = u32::try_from(builtin_count).expect("a seed count fits u32");
    let mut output_bytes = 0usize;
    let mut output_overflowed = false;
    for (&(seed, target), fact) in &solved_flows.map {
        let record_bytes = if seed < builtin_count {
            if matches!(target, ExtraTarget::Port(_)) {
                crossed_materialized_bytes(&fact.crossed)
                    .and_then(|crossed| OUTPUT_FLOW_RECORD_LOGICAL_BYTES.checked_add(crossed))
            } else {
                Some(0)
            }
        } else {
            crossed_materialized_bytes(&fact.crossed)
                .and_then(|crossed| OUTPUT_FLOW_RECORD_LOGICAL_BYTES.checked_add(crossed))
                .and_then(|bytes| bytes.checked_add(witness_logical_bytes(&fact.witness)?))
        };
        let Some(next_bytes) = record_bytes.and_then(|bytes| output_bytes.checked_add(bytes))
        else {
            output_overflowed = true;
            break;
        };
        output_bytes = next_bytes;
    }
    #[cfg(test)]
    let finalization_flow_bytes = output_bytes;
    if let Some(total) = interned_ports_count
        .checked_mul(FINALIZATION_PORT_INDEX_LOGICAL_BYTES)
        .and_then(|bytes| output_bytes.checked_add(bytes))
    {
        output_bytes = total;
    } else {
        output_overflowed = true;
    }
    if output_overflowed {
        return Err(state_budget.abort_overflow(&traversal, "state_overflow"));
    }
    state_budget
        .check_finalization_output(output_bytes, &traversal)
        .map_err(|_| state_budget.abort(concat!("state_admission:", line!())))?;
    let mut flows = Vec::new();
    let mut extra_flows = Vec::new();
    for ((seed, target), fact) in solved_flows.map {
        if seed < builtin_count {
            if let ExtraTarget::Port(to) = target {
                // A widened union is a valid legacy approximation, but the
                // producer retains only uncut published path classes.
                reusable &= !fact.crossed.widened;
                flows.push(PartialFlow {
                    from: builtin_seeds[seed as usize],
                    to,
                    uncertain: fact.uncertain,
                    crossed: fact.crossed.calls(),
                });
            }
        } else {
            extra_flows.push(ExtraFlow {
                seed: usize::try_from(seed - builtin_count).expect("a seed index fits usize"),
                target,
                uncertain: fact.uncertain,
                crossed: fact.crossed.calls(),
                witness: fact
                    .witness
                    .map(|witness| witness.to_vec().into_boxed_slice()),
            });
        }
    }
    flows.sort_unstable_by_key(|flow| (flow.from, flow.to));
    debug_assert!(
        flows
            .windows(2)
            .all(|pair| (pair[0].from, pair[0].to) != (pair[1].from, pair[1].to)),
        "one partial flow per (from, to) port pair: {flows:?}"
    );

    let mut open = continuation_open;
    let mut discharged_gaps = Vec::new();
    for gap in semantics.gaps() {
        if !gap_impacts_value_flow(gap) {
            continue;
        }
        let stored_key = crate::analyzer::semantic::GapKey::Gap(gap.id);
        if snapshot.gap_is_discharged(stored_key) {
            output_bytes = output_bytes
                .checked_add(OUTPUT_DISCHARGED_GAP_LOGICAL_BYTES)
                .ok_or_else(|| state_budget.abort_overflow(&traversal, "state_overflow"))?;
            state_budget
                .check_finalization_output(output_bytes, &traversal)
                .map_err(|_| state_budget.abort("finalization_discharged_gaps"))?;
            discharged_gaps.push(stored_key);
            continue;
        }
        for logical in semantics.logical_gaps_of(gap) {
            if snapshot.gap_is_discharged(logical.key()) {
                // Preserve query-time owner keys; the encoder rejects them.
                // Never silently convert an owner proof to a stored base ID.
                output_bytes = output_bytes
                    .checked_add(OUTPUT_DISCHARGED_GAP_LOGICAL_BYTES)
                    .ok_or_else(|| state_budget.abort_overflow(&traversal, "state_overflow"))?;
                state_budget
                    .check_finalization_output(output_bytes, &traversal)
                    .map_err(|_| state_budget.abort("finalization_discharged_gaps"))?;
                discharged_gaps.push(logical.key());
            } else {
                open = true;
            }
        }
    }

    // A store through a dereference of a formal's field can mutate storage
    // shared with the caller even when the formal itself was copied by value.
    // Until that indirect address has a formal-rooted heap output, the
    // relation projection cannot certify the procedure as complete.
    let mut formal_field_addresses = snapshot
        .relations()
        .iter()
        .filter_map(|relation| {
            let ValueFlowEndpoint::Location(_) = &relation.source else {
                return None;
            };
            let PartialFlowPort::Heap {
                root, selectors, ..
            } = port_of_endpoint(&relation.source)?
            else {
                return None;
            };
            if selectors.is_empty()
                || !matches!(
                    *root,
                    PartialFlowPort::Parameter { .. } | PartialFlowPort::Receiver
                )
            {
                return None;
            }
            observation_value(&relation.target)
        })
        .collect::<HashSet<_>>();
    for point in semantics.points() {
        for event in &point.events {
            let SemanticEffect::MemoryLoad {
                location, result, ..
            } = &event.effect
            else {
                continue;
            };
            let Some(row) = semantics.memory_location(*location) else {
                continue;
            };
            let base = match row.kind {
                MemoryLocationKind::Field { base, .. }
                | MemoryLocationKind::Property { base, .. }
                | MemoryLocationKind::Index { base, .. } => base,
                _ => continue,
            };
            if semantics.value(base).is_some_and(|value| {
                matches!(
                    value.kind,
                    SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
                )
            }) {
                formal_field_addresses.insert(*result);
            }
        }
    }
    let indirect_formal_store = semantics.points().iter().any(|point| {
        point.events.iter().any(|event| {
            let SemanticEffect::MemoryStore { location, .. } = &event.effect else {
                return false;
            };
            semantics.memory_location(*location).is_some_and(|row| {
                let base = match row.kind {
                    MemoryLocationKind::Dereference { address } => Some(address),
                    MemoryLocationKind::Field { base, .. }
                    | MemoryLocationKind::Property { base, .. }
                    | MemoryLocationKind::Index { base, .. } => Some(base),
                    _ => None,
                };
                base.is_some_and(|base| formal_field_addresses.contains(&base))
            })
        })
    });
    let published_ports = ports.into_ports();
    debug_assert_eq!(published_ports.len(), interned_ports_count);
    debug_assert_eq!(
        published_ports
            .iter()
            .map(|p| partial_flow_port_logical_bytes(p).expect("admitted port"))
            .sum::<usize>(),
        interned_port_bytes
    );
    // A positive member relation can come from one return arm and must not
    // certify a different arm. Count the return events themselves: an arm
    // returning a fresh or constant value need not have a value-flow row.
    let return_alternatives = semantics
        .points()
        .iter()
        .flat_map(|point| &point.events)
        .filter(|event| {
            matches!(
                event.effect,
                SemanticEffect::ProcedureReturn { value: Some(_) }
            )
        })
        .count()
        + semantics
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .filter(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::IndexedReturn { .. },
                        ..
                    }
                )
            })
            .count();
    let has_returned_member_relation = snapshot.relations().iter().any(|relation| {
    matches!(&relation.target,
        ValueFlowEndpoint::Location(location)
        if !location.path().selectors().is_empty()
            && matches!(location.path().root(), AccessPathRoot::ProcedurePort(root)
                if matches!(root.kind(), ProcedurePortKind::NormalReturn | ProcedurePortKind::IndexedNormalReturn { .. })))
});
    let mut boundary_census_complete = !unbound_result_member;
    if boundary_census_complete {
        // The heap ports of the head, by root and first selector: a member of
        // that root is published.
        let published_members = published_ports
            .iter()
            .filter_map(|port| match port {
                PartialFlowPort::Heap {
                    root, selectors, ..
                } => selectors
                    .first()
                    .map(|selector| (root.as_ref(), SelectorKey::from_heap_selector(selector))),
                _ => None,
            })
            .collect::<HashSet<_>>();
        {
            // An address value passed to a call can expose its originating object to
            // callee writes. A later read of that object's member needs a caller
            // continuation port; until one is published, the boundary stays open.
            let mut address_origins: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
            // The values each value's identity flows into: the inverse of the
            // identity sources a member read's base follows back to its origins.
            let mut identity_targets: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
            for point in semantics.points() {
                for event in &point.events {
                    match event.effect {
                        SemanticEffect::Assignment { target, value } => {
                            identity_targets.entry(value).or_default().push(target);
                            if semantics
                                .value(target)
                                .is_some_and(|row| matches!(row.kind, SemanticValueKind::Address))
                            {
                                address_origins.entry(target).or_default().push(value);
                            }
                        }
                        SemanticEffect::ValueFlow {
                            kind:
                                ValueFlowKind::Local
                                | ValueFlowKind::AddressOf
                                | ValueFlowKind::MemoryLoad { .. }
                                | ValueFlowKind::LanguageDefined
                                | ValueFlowKind::ByValueCapture,
                            source,
                            target,
                        } => {
                            identity_targets.entry(source).or_default().push(target);
                            if semantics
                                .value(target)
                                .is_some_and(|row| matches!(row.kind, SemanticValueKind::Address))
                            {
                                address_origins.entry(target).or_default().push(source);
                            }
                        }
                        _ => {}
                    }
                }
            }
            let member_loads = if address_origins.is_empty() {
                Vec::new()
            } else {
                semantics
                    .points()
                    .iter()
                    .flat_map(|point| point.events.iter().map(move |event| (point.id, event)))
                    .filter_map(|(point, event)| {
                        let SemanticEffect::MemoryLoad { location, .. } = event.effect else {
                            return None;
                        };
                        let base = match &semantics.memory_location(location)?.kind {
                            MemoryLocationKind::Field { base, .. }
                            | MemoryLocationKind::Property { base, .. }
                            | MemoryLocationKind::Index { base, .. } => *base,
                            _ => return None,
                        };
                        Some((point, base, location))
                    })
                    .collect::<Vec<_>>()
            };
            #[cfg(test)]
            TEST_CENSUS_LOADS.with(|count| count.set(member_loads.len()));
            'calls: for call in semantics.call_sites() {
                if !boundary_census_complete {
                    break;
                }
                let ControlContinuation::Target(continuation) = call.normal_continuation else {
                    continue;
                };
                let mut live_points: Option<HashSet<ProgramPointId>> = None;
                for (ordinal, argument) in call.arguments.iter().enumerate() {
                    let Some(origins) = address_origins.get(&argument.value) else {
                        continue;
                    };
                    let live_points = live_points.get_or_insert_with(|| {
                        let mut live = HashSet::new();
                        let mut pending = vec![continuation];
                        while let Some(point) = pending.pop() {
                            if live.insert(point) {
                                pending.extend(
                                    semantics
                                        .successor_edges(point)
                                        .map(|(_, edge)| edge.target_point),
                                );
                            }
                        }
                        live
                    });
                    // The values whose identity derives from an origin: a member
                    // read's base reaches that origin through identity sources
                    // exactly when it is one of them.
                    let mut derived = HashSet::new();
                    let mut values = origins.clone();
                    while let Some(value) = values.pop() {
                        if derived.insert(value)
                            && let Some(targets) = identity_targets.get(&value)
                        {
                            values.extend(targets.iter().copied());
                        }
                    }
                    let continuation_port = PartialFlowPort::CallArgument {
                        call: call.id,
                        ordinal: u32::try_from(ordinal).expect("call argument count fits u32"),
                    };
                    if member_loads.iter().any(|(point, base, location)| {
                        live_points.contains(point)
                            && derived.contains(base)
                            && contains_location_member(
                                &published_members,
                                &continuation_port,
                                &semantics
                                    .memory_location(*location)
                                    .expect("member load location exists")
                                    .kind,
                            ) == Some(false)
                    }) {
                        boundary_census_complete = false;
                        break 'calls;
                    }
                }
            }
        }
        if boundary_census_complete {
            // A return-backed relation is a positive publication, not a census.
            // Walk each return's own value producers so a member that has no projected
            // relation still prevents the head from certifying a closed boundary.
            let mut value_sources: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
            let mut return_values = Vec::new();
            for point in semantics.points() {
                for event in &point.events {
                    match event.effect {
                        SemanticEffect::Assignment { target, value } => {
                            value_sources.entry(target).or_default().push(value);
                        }
                        SemanticEffect::ValueFlow {
                            kind,
                            source,
                            target,
                        } => match kind {
                            ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. } => {
                                return_values.push((source, kind));
                            }
                            ValueFlowKind::Transfer(transfer)
                                if !transfer.preserves_member_contents() => {}
                            // The field value flows, but its storage and member contents
                            // are not known to survive this binding.
                            ValueFlowKind::OwnershipUnknown => {}
                            ValueFlowKind::IntegerOffset { .. } => {}
                            ValueFlowKind::Local
                            | ValueFlowKind::AddressOf
                            | ValueFlowKind::Transfer(_)
                            | ValueFlowKind::BackingStore { .. }
                            | ValueFlowKind::BackingStoreAlternative { .. }
                            | ValueFlowKind::Parameter
                            | ValueFlowKind::Receiver
                            | ValueFlowKind::ReferenceBoxing
                            | ValueFlowKind::ReferenceUnboxing
                            | ValueFlowKind::MemoryLoad { .. }
                            | ValueFlowKind::LanguageDefined
                            | ValueFlowKind::ByValueCapture => {
                                value_sources.entry(target).or_default().push(source)
                            }
                        },
                        _ => {}
                    }
                }
            }
            for (returned, kind) in return_values {
                if !boundary_census_complete {
                    break;
                }
                let root = match kind {
                    ValueFlowKind::Return => PartialFlowPort::NormalReturn,
                    ValueFlowKind::IndexedReturn { ordinal } => {
                        PartialFlowPort::IndexedNormalReturn { ordinal }
                    }
                    _ => unreachable!("return census records only normal returns"),
                };
                let mut reached = HashSet::new();
                let mut pending = vec![returned];
                while let Some(value) = pending.pop() {
                    if reached.insert(value)
                        && let Some(sources) = value_sources.get(&value)
                    {
                        pending.extend(sources.iter().copied());
                    }
                }
                for location in semantics.memory_locations() {
                    match &location.kind {
                        MemoryLocationKind::Dereference { address }
                            if reached.contains(address) =>
                        {
                            boundary_census_complete = false
                        }
                        MemoryLocationKind::Field { base, .. }
                        | MemoryLocationKind::Property { base, .. }
                        | MemoryLocationKind::Index { base, .. }
                            if reached.contains(base)
                                && contains_location_member(
                                    &published_members,
                                    &root,
                                    &location.kind,
                                ) == Some(false) =>
                        {
                            boundary_census_complete = false;
                        }
                        _ => {}
                    }
                }
            }
        }
        drop(published_members);
    }
    let boundary_ports_complete = boundary_census_complete && {
        let published = published_ports.iter().collect::<HashSet<_>>();
        (!(return_alternatives >= 2 && has_returned_member_relation)
            || selected_return_boundaries_are_certified(
                semantics.points(),
                snapshot.payload_projection(),
                &published,
            ))
            && snapshot.relations().iter().all(|relation| {
                let ValueFlowEndpoint::Location(location) = &relation.target else {
                    return true;
                };
                let AccessPathRoot::ProcedurePort(root) = location.path().root() else {
                    return true;
                };
                if location.path().selectors().is_empty() {
                    return true;
                }
                match root.kind() {
                    ProcedurePortKind::NormalReturn
                    | ProcedurePortKind::IndexedNormalReturn { .. } => {
                        port_of_endpoint(&relation.target)
                            .is_some_and(|port| published.contains(&port))
                    }
                    ProcedurePortKind::ExceptionalReturn => false,
                    _ => true,
                }
            })
    };
    let partial = ProcedurePartialFlows::new(
        if snapshot.coverage() == CandidateCoverage::Truncated {
            PartialFlowOutcome::Truncated
        } else {
            PartialFlowOutcome::Complete
        },
        None,
        published_ports,
        flows,
        open,
        !indirect_formal_store
            && !post_call_storage_unknown
            && !snapshot.relations_may_be_missing()
            && snapshot
                .relations()
                .iter()
                .all(|relation| relation.is_proven_complete())
            && boundary_ports_complete,
        discharged_gaps,
    );
    #[cfg(any(test, feature = "test-support"))]
    record_fixpoint_test_metrics(|metrics| {
        metrics.fact_visits = traversal.work().traversal_steps;
        metrics.peak_state_bytes = state_budget.peak_bytes;
        metrics.peak_setup_bytes = state_budget.peak_breakdown.setup;
        metrics.peak_in_states_bytes = state_budget.peak_breakdown.in_states;
        metrics.peak_active_live_bytes = state_budget.peak_breakdown.active_live;
        metrics.peak_flows_bytes = state_budget.peak_breakdown.flows;
        metrics.peak_worklist_bytes = state_budget.peak_breakdown.worklist;
        metrics.finalization_output_bytes = state_budget.finalization_output_bytes;
        #[cfg(test)]
        {
            metrics.finalization_port_count = interned_ports_count;
            metrics.finalization_flow_bytes = finalization_flow_bytes;
        }
        metrics.witness_created_bytes = state_budget.peak_breakdown.witness_created;
    });
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "partial_flows.fixpoint outcome={:?} facts_visited={} peak_state_bytes={} flows={} procedure={:?}",
            partial.outcome,
            traversal.work().traversal_steps,
            state_budget.peak_bytes,
            partial.flows.len(),
            procedure.semantics().locator(),
        )
    });
    Ok(SolvedPartialFlows {
        result: ExtendedPartialFlows {
            partial,
            flows: extra_flows,
        },
        reusable,
        fixed_limit_stop: false,
    })
}

/// A positive member relation from one arm cannot certify another (#9010).
/// Selected replacements certify all relations of their exact producing event,
/// including a proven empty result. Require one for every return alternative;
/// a selected constructor elsewhere in the procedure proves nothing here.
fn selected_return_boundaries_are_certified(
    points: &[crate::analyzer::semantic::ProgramPoint],
    projection: &crate::analyzer::semantic::SelectedPayloadProjection,
    published: &HashSet<&PartialFlowPort>,
) -> bool {
    if !projection.limitations.is_empty() {
        return false;
    }
    let event_is_certified = |point, index, expected: PartialFlowPort| {
        let Some(replacement) = projection.replacement_at(point, index) else {
            return false;
        };
        replacement.relations.iter().all(|relation| {
            if relation.kind != ValueFlowRelationKind::NormalReturn {
                return false;
            }
            let Some(port) = port_of_endpoint(&relation.target) else {
                return false;
            };
            let root = match &port {
                PartialFlowPort::Heap { root, .. } => root.as_ref(),
                port => port,
            };
            root == &expected && published.contains(&port)
        })
    };
    points.iter().all(|point| {
        point.events.iter().enumerate().all(|(index, event)| {
            match event.effect {
                SemanticEffect::ProcedureReturn {
                    value: Some(returned),
                } => {
                    // The completion and its value-producing event describe
                    // one return, not two arms. Do not borrow a later writer.
                    let mut found = false;
                    let certified =
                        point.events[..index]
                            .iter()
                            .enumerate()
                            .all(|(index, event)| {
                                if !matches!(event.effect,
                            SemanticEffect::ValueFlow { kind: ValueFlowKind::Return, target, .. }
                            if target == returned)
                                {
                                    return true;
                                }
                                found = true;
                                event_is_certified(
                                    point.id,
                                    u32::try_from(index).expect("event count fits u32"),
                                    PartialFlowPort::NormalReturn,
                                )
                            });
                    found && certified
                }
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::IndexedReturn { ordinal },
                    ..
                } => event_is_certified(
                    point.id,
                    u32::try_from(index).expect("event count fits u32"),
                    PartialFlowPort::IndexedNormalReturn { ordinal },
                ),
                _ => true,
            }
        })
    })
}

#[cfg(test)]
#[cfg(test)]
thread_local! { static TEST_CENSUS_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
thread_local! { static TEST_CALL_PORT_BRANCHES: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
fn note_call_port_branch(flag: u8) {
    TEST_CALL_PORT_BRANCHES.with(|bits| bits.set(bits.get() | flag));
}

/// The extra seed at which a run takes one input port of `procedure`: an
/// input port is live at its procedure's entry (receiver, parameter, capture
/// slot, or a heap location rooted at one of them) or at the continuation of
/// the call that defines it (call result and thrown value). `None` for a port
/// that is not an input, and for a heap port no relation of the snapshot
/// reads or writes: that location carries no value the run can follow.
fn call_result_member_port(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    call_results: &CallResultIndex,
    point: ProgramPointId,
    event_index: u32,
    source: &ValueFlowEndpoint,
) -> Option<PartialFlowPort> {
    let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
    let mut budget = FixpointStateBudget::new(usize::MAX);
    let result = call_result_member_port_tracked(
        procedure,
        snapshot,
        call_results,
        point,
        event_index,
        source,
        &mut budget,
        &traversal,
    )
    .expect("unlimited call-result scratch");
    result.map(|(port, charge)| {
        charge.release(&mut budget);
        debug_assert_eq!(budget.current_total(), 0);
        port
    })
}

#[allow(clippy::too_many_arguments)]
fn call_result_member_port_tracked(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    call_results: &CallResultIndex,
    point: ProgramPointId,
    event_index: u32,
    source: &ValueFlowEndpoint,
    budget: &mut FixpointStateBudget,
    traversal: &SemanticExecutionBudget,
) -> Result<Option<(PartialFlowPort, SetupCharge)>, BudgetRefusal> {
    let mut live = SetupCharge::zero();
    let mut refusal = None;
    macro_rules! reserve {
        ($amount:expr) => {{
            let Some(amount) = $amount else {
                refusal = Some(traversal.refuse_local_limit());
                return None;
            };
            if let Err(error) = live.admit(amount, budget, traversal) {
                refusal = Some(error);
                return None;
            }
        }};
    }
    macro_rules! reach {
        ($base:expr) => {{
            match reaching_call_result(
                procedure,
                snapshot,
                call_results,
                point,
                event_index,
                $base,
                budget,
                traversal,
            ) {
                Ok(Some((root, prefix, charge))) => {
                    live.absorb(charge);
                    Some((root, prefix))
                }
                Ok(None) => None,
                Err(error) => {
                    refusal = Some(error);
                    return None;
                }
            }
        }};
    }
    macro_rules! extend {
        ($root:expr, $prefix:expr, $selectors:expr, $tail:expr) => {{
            let mut prefix = $prefix;
            let prefix_bytes = live.bytes();
            let extension = access_selectors_logical_bytes($selectors);
            reserve!(extension.and_then(|bytes| bytes.checked_add(prefix_bytes)));
            prefix.reserve_exact($selectors.len());
            prefix.extend($selectors.iter().map(|selector| match selector {
                AccessSelector::Field(field) => HeapSelector::Field(field.locator().clone()),
                AccessSelector::Property(name) => HeapSelector::Property(name.as_str().into()),
                AccessSelector::Index(IndexSelector::Exact(value)) => {
                    HeapSelector::ExactIndex(value.id())
                }
                AccessSelector::Index(IndexSelector::Constant(index)) => {
                    HeapSelector::ConstantIndex(index.to_string().into_boxed_str())
                }
                AccessSelector::Index(IndexSelector::Any) => HeapSelector::AnyIndex,
            }));
            let selectors = prefix.into_boxed_slice();
            live.refund_partial(prefix_bytes, budget);
            debug_assert_eq!(
                live.bytes(),
                heap_selectors_logical_bytes(&selectors).unwrap()
            );
            Some(PartialFlowPort::Heap {
                root: Box::new($root),
                selectors,
                tail: $tail,
            })
        }};
    }
    let result = (|| -> Option<PartialFlowPort> {
        let ValueFlowEndpoint::Location(location) = source else {
            return None;
        };
        let direct_root = (|| match location.path().root() {
            AccessPathRoot::CallResult(result) => {
                let call = result
                    .call()
                    .procedure()
                    .semantics()
                    .call_site(result.call().id())?;
                let ordinal = if call.result == Some(result.result().id()) {
                    None
                } else {
                    Some(
                        u32::try_from(
                            call.normal_results
                                .iter()
                                .position(|value| *value == result.result().id())?,
                        )
                        .expect("result count fits"),
                    )
                };
                Some(PartialFlowPort::CallResult {
                    call: call.id,
                    ordinal,
                })
            }
            AccessPathRoot::Value(value) => {
                let semantics = value.procedure().semantics();
                if matches!(
                    semantics.value(value.id())?.kind,
                    SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
                ) {
                    None
                } else {
                    semantics.call_sites().iter().find_map(|call| {
                        if call.result == Some(value.id()) {
                            Some(PartialFlowPort::CallResult {
                                call: call.id,
                                ordinal: None,
                            })
                        } else {
                            call.normal_results
                                .iter()
                                .position(|id| *id == value.id())
                                .map(|ordinal| PartialFlowPort::CallResult {
                                    call: call.id,
                                    ordinal: Some(
                                        u32::try_from(ordinal).expect("result count fits"),
                                    ),
                                })
                        }
                    })
                }
            }
            _ => None,
        })();
        let semantics = procedure.semantics();
        let event = semantics
            .point(point)?
            .events
            .get(usize::try_from(event_index).ok()?)?;
        let SemanticEffect::MemoryLoad {
            location: memory, ..
        } = event.effect
        else {
            let selected = snapshot
                .payload_projection()
                .replacement_at(point, event_index)?;
            if !selected.relations.iter().any(|row| &row.source == source) {
                return None;
            }
            let AccessPathRoot::Value(value) = location.path().root() else {
                direct_root?;
                reserve!(access_selectors_logical_bytes(location.path().selectors()));
                return port_of_endpoint(source);
            };
            let (root, prefix) = reach!(value.id())?;
            return extend!(
                root,
                prefix,
                location.path().selectors(),
                location.path().tail()
            );
        };
        if let AccessPathRoot::Value(value) = location.path().root()
            && let Some((root, prefix)) = reach!(value.id())
        {
            return extend!(
                root,
                prefix,
                location.path().selectors(),
                location.path().tail()
            );
        }
        let row = semantics.memory_location(memory)?;
        let base = match &row.kind {
            MemoryLocationKind::Field { base, .. }
            | MemoryLocationKind::Property { base, .. }
            | MemoryLocationKind::Index { base, .. } => *base,
            _ => return None,
        };
        let (root, mut prefix) = reach!(base)?;
        if let Some(direct_root) = direct_root {
            if !prefix.is_empty() || direct_root != root {
                return None;
            }
            reserve!(access_selectors_logical_bytes(location.path().selectors()));
            return port_of_endpoint(source);
        }
        let prefix_bytes = live.bytes();
        let text = match &row.kind {
            MemoryLocationKind::Property { key, .. } => key.as_str().len(),
            MemoryLocationKind::Index {
                constant_index: Some(index),
                ..
            } => {
                if *index == 0 {
                    1
                } else {
                    index.ilog10() as usize + 1
                }
            }
            _ => 0,
        };
        reserve!(
            SETUP_SELECTOR_LOGICAL_BYTES
                .checked_add(text)
                .and_then(|bytes| bytes.checked_add(prefix_bytes))
        );
        let selector = match &row.kind {
            MemoryLocationKind::Field { member, .. } => HeapSelector::Field(member.clone()),
            MemoryLocationKind::Property { key, .. } => HeapSelector::Property(key.as_str().into()),
            MemoryLocationKind::Index {
                index,
                constant_index,
                ..
            } => match constant_index {
                Some(index) => HeapSelector::ConstantIndex(index.to_string().into_boxed_str()),
                None => match index {
                    Some(index) => HeapSelector::ExactIndex(*index),
                    None => HeapSelector::AnyIndex,
                },
            },
            _ => unreachable!(),
        };
        prefix.reserve_exact(1);
        prefix.push(selector);
        let selectors = prefix.into_boxed_slice();
        live.refund_partial(prefix_bytes, budget);
        debug_assert_eq!(
            live.bytes(),
            heap_selectors_logical_bytes(&selectors).unwrap()
        );
        Some(PartialFlowPort::Heap {
            root: Box::new(root),
            selectors,
            tail: AccessPathTail::Exact,
        })
    })();
    match (refusal, result) {
        (Some(error), _) => {
            live.release(budget);
            Err(error)
        }
        (None, None) => {
            live.release(budget);
            Ok(None)
        }
        (None, Some(port)) => Ok(Some((port, live))),
    }
}

/// The unique call result whose contents reach one member read. Follow
/// definitions in execution order, so a later binding write replaces the
/// earlier call result. Every predecessor path must reach the same normal
/// continuation; a merge, unknown producer or unsupported transfer declines.
#[allow(clippy::too_many_arguments)]
fn reaching_call_result(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    call_results: &CallResultIndex,
    point: ProgramPointId,
    event_index: u32,
    base: ValueId,
    budget: &mut FixpointStateBudget,
    traversal: &SemanticExecutionBudget,
) -> Result<Option<(PartialFlowPort, Vec<HeapSelector>, SetupCharge)>, BudgetRefusal> {
    let mut retained_bytes = SetupCharge::zero();
    let mut pending_bytes = SetupCharge::zero();
    let mut refusal = None;
    macro_rules! reserve_retained {
        ($amount:expr) => {{
            let amount: Option<usize> = $amount;
            let Some(amount) = amount else {
                refusal = Some(traversal.refuse_local_limit());
                return None;
            };
            if let Err(error) = retained_bytes.admit(amount, budget, traversal) {
                refusal = Some(error);
                return None;
            }
        }};
    }
    macro_rules! reserve_pending {
        ($amount:expr) => {{
            let amount: Option<usize> = $amount;
            let Some(amount) = amount else {
                refusal = Some(traversal.refuse_local_limit());
                return None;
            };
            if let Err(error) = pending_bytes.admit(amount, budget, traversal) {
                refusal = Some(error);
                return None;
            }
        }};
    }
    macro_rules! refund_pending {
        ($amount:expr) => {{
            let amount = $amount;
            pending_bytes.refund_partial(amount, budget);
        }};
    }
    let result = (|| -> Option<(PartialFlowPort, Vec<HeapSelector>)> {
        reserve_retained!(Some(128));
        reserve_pending!(Some(64));
        let semantics = procedure.semantics();
        let mut pending = vec![(point, event_index as usize, base, Vec::new(), 0usize)];
        let mut seen = HashSet::new();
        let mut result = None;
        #[allow(
            clippy::while_let_loop,
            reason = "the census must inspect the pending queue before its pop"
        )]
        loop {
            #[cfg(debug_assertions)]
            {
                debug_assert_eq!(
                    pending_bytes.bytes(),
                    pending
                        .iter()
                        .map(|(_, _, _, _, bytes)| 64 + *bytes)
                        .sum::<usize>()
                );
                debug_assert_eq!(
                    retained_bytes.bytes(),
                    128 + seen.len() * 64
                        + result.as_ref().map_or(
                            0,
                            |(_, prefix): &(PartialFlowPort, Vec<HeapSelector>)| {
                                heap_selectors_logical_bytes(prefix).unwrap()
                            }
                        )
                );
            }
            let Some((point, before, value, mut prefix, mut prefix_bytes)) = pending.pop() else {
                break;
            };
            refund_pending!(64);
            if seen.contains(&(point, before, value)) {
                return None;
            }
            reserve_retained!(Some(64));
            seen.insert((point, before, value));
            let events = &semantics.point(point)?.events;
            let mut source = None;
            for (index, event) in events[..before].iter().enumerate().rev() {
                if call_results.projected.contains(&(point, index))
                    && matches!(event.effect, SemanticEffect::Assignment { target, .. }
                    | SemanticEffect::ValueFlow { target, .. } if target == value)
                {
                    // A selected load extracts an aggregate without losing its
                    // member prefix. Residual writes and ambiguous replacements
                    // are not aliases of a whole call result.
                    let selected = snapshot
                        .payload_projection()
                        .replacement_at(point, index as u32)?;
                    let [row] = selected.relations.as_ref() else {
                        return None;
                    };
                    let (ValueFlowEndpoint::Location(location), ValueFlowEndpoint::Value(target)) =
                        (&row.source, &row.target)
                    else {
                        return None;
                    };
                    if row.kind != ValueFlowRelationKind::MemoryLoad
                        || target.id() != value
                        || !location.path().is_exact()
                    {
                        return None;
                    }
                    let AccessPathRoot::Value(root) = location.path().root() else {
                        return None;
                    };
                    let added_bytes = access_selectors_logical_bytes(location.path().selectors());
                    reserve_pending!(added_bytes.and_then(|added| added.checked_add(prefix_bytes)));
                    let added_bytes = added_bytes.expect("admitted selector bytes fit");
                    let mut selected_prefix =
                        heap_selectors(location.path().selectors()).into_vec();
                    selected_prefix.append(&mut prefix);
                    prefix = selected_prefix;
                    refund_pending!(prefix_bytes);
                    prefix_bytes += added_bytes;
                    debug_assert_eq!(prefix_bytes, heap_selectors_logical_bytes(&prefix).unwrap());
                    source = Some((index, root.id()));
                    break;
                }
                match event.effect {
                    SemanticEffect::Assignment {
                        target,
                        value: input,
                    } if target == value => {
                        source = Some((index, input));
                        break;
                    }
                    SemanticEffect::ValueFlow {
                        kind,
                        source: input,
                        target,
                    } if target == value => {
                        if !matches!(
                            kind,
                            ValueFlowKind::Local
                                | ValueFlowKind::AddressOf
                                | ValueFlowKind::Parameter
                                | ValueFlowKind::Receiver
                        ) && !matches!(kind, ValueFlowKind::Transfer(transfer) if transfer.preserves_member_contents())
                        {
                            return None;
                        }
                        source = Some((index, input));
                        break;
                    }
                    _ => {}
                }
            }
            if let Some((index, input)) = source {
                reserve_pending!(Some(64));
                pending.push((point, index, input, prefix, prefix_bytes));
                continue;
            }
            if let Some((_, port)) = call_results
                .live_at
                .get(&point)
                .into_iter()
                .flatten()
                .find(|(result, _)| *result == value)
            {
                if let Some((old_port, old_prefix)) = &result {
                    if old_port != port || old_prefix != &prefix {
                        return None;
                    }
                    drop(prefix);
                    refund_pending!(prefix_bytes);
                    continue;
                }
                retained_bytes.absorb(pending_bytes.split(prefix_bytes));
                result = Some((port.clone(), prefix));
                continue;
            }
            let mut preds = semantics.predecessor_edges(point).peekable();
            if preds.peek().is_none() {
                drop(prefix);
                refund_pending!(prefix_bytes);
                return None;
            }
            while let Some((_, edge)) = preds.next() {
                let pred_events_len = semantics
                    .point(edge.source_point)
                    .expect("a control predecessor exists")
                    .events
                    .len();
                if preds.peek().is_some() {
                    reserve_pending!(prefix_bytes.checked_add(64));
                    pending.push((
                        edge.source_point,
                        pred_events_len,
                        value,
                        prefix.clone(),
                        prefix_bytes,
                    ));
                } else {
                    reserve_pending!(Some(64));
                    pending.push((
                        edge.source_point,
                        pred_events_len,
                        value,
                        prefix,
                        prefix_bytes,
                    ));
                    break;
                }
            }
        }
        result
    })();
    match (refusal, result) {
        (Some(error), _) => {
            retained_bytes.release(budget);
            pending_bytes.release(budget);
            Err(error)
        }
        (None, None) => {
            retained_bytes.release(budget);
            pending_bytes.release(budget);
            Ok(None)
        }
        (None, Some((root, prefix))) => {
            let bytes = heap_selectors_logical_bytes(&prefix).expect("admitted prefix fits");
            let returned = retained_bytes.split(bytes);
            retained_bytes.release(budget);
            pending_bytes.release(budget);
            debug_assert_eq!(returned.bytes(), bytes);
            Ok(Some((root, prefix, returned)))
        }
    }
}

/// A may-origin only. It cannot bind a port, but a failed exact proof for a
/// possibly returned member must leave boundary coverage open.
fn possible_call_result_member(
    procedure: &ProcedureHandle,
    call_results: &CallResultIndex,
    point: ProgramPointId,
    event_index: u32,
) -> bool {
    let semantics = procedure.semantics();
    let Some(SemanticEffect::MemoryLoad { location, .. }) = semantics
        .point(point)
        .and_then(|row| row.events.get(event_index as usize))
        .map(|event| &event.effect)
    else {
        return false;
    };
    let Some(base) = semantics
        .memory_location(*location)
        .and_then(|row| match row.kind {
            MemoryLocationKind::Field { base, .. }
            | MemoryLocationKind::Property { base, .. }
            | MemoryLocationKind::Index { base, .. } => Some(base),
            _ => None,
        })
    else {
        return false;
    };
    let mut pending = vec![base];
    let mut seen = HashSet::new();
    while let Some(value) = pending.pop() {
        if !seen.insert(value) {
            continue;
        }
        if call_results.results.contains(&value) {
            return true;
        }
        pending.extend(call_results.sources.get(&value).into_iter().flatten());
    }
    false
}

/// The call results and value producers of one procedure, built once for the
/// per-read searches of `reaching_call_result` and
/// `possible_call_result_member`.
struct CallResultIndex {
    /// Call results by the normal continuation where they become live, in
    /// call and port order.
    live_at: HashMap<ProgramPointId, Vec<(ValueId, PartialFlowPort)>>,
    results: HashSet<ValueId>,
    /// The assignment and value-flow sources of each value.
    sources: HashMap<ValueId, Vec<ValueId>>,
    projected: HashSet<(ProgramPointId, usize)>,
}

impl CallResultIndex {
    fn new(procedure: &ProcedureHandle, snapshot: &ValueFlowSnapshot) -> Self {
        let semantics = procedure.semantics();
        let direct_awaits = DirectAwaits::of(procedure);
        let projected = snapshot
            .payload_projection()
            .replacements
            .iter()
            .map(|row| (row.point, row.event as usize))
            .collect::<HashSet<_>>();
        let mut live_at = HashMap::<_, Vec<_>>::new();
        let mut results = HashSet::new();
        for call in semantics.call_sites() {
            for (port, _) in call_port_values(call) {
                let PartialFlowPort::CallResult { ordinal, .. } = port else {
                    continue;
                };
                let (value, continuation) = direct_awaits
                    .call_result_delivery(call, ordinal)
                    .expect("call_port_values yields only present call results");
                results.insert(value);
                if let ControlContinuation::Target(point) = continuation {
                    live_at.entry(point).or_default().push((value, port));
                }
            }
        }
        let mut sources = HashMap::<_, Vec<_>>::new();
        for (point, index, event) in semantics.points().iter().flat_map(|point| {
            point
                .events
                .iter()
                .enumerate()
                .map(move |(index, event)| (point.id, index, event))
        }) {
            if projected.contains(&(point, index)) {
                continue;
            }
            match event.effect {
                SemanticEffect::Assignment {
                    target,
                    value: source,
                }
                | SemanticEffect::ValueFlow { target, source, .. } => {
                    sources.entry(target).or_default().push(source);
                }
                _ => {}
            }
        }
        Self {
            live_at,
            results,
            sources,
            projected,
        }
    }
}

pub fn input_port_seed(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    port: &PartialFlowPort,
) -> Option<ExtraSeed> {
    let semantics = procedure.semantics();
    let entry = semantics.entry_point();
    let port_endpoint = |kind| {
        ValueFlowEndpoint::Port(
            ProcedurePortHandle::new(procedure.clone(), kind)
                .expect("an input port of the procedure is a valid port handle"),
        )
    };
    let seed = match port {
        PartialFlowPort::Receiver => ExtraSeed {
            point: entry,
            phase: ExtraPhase::BeforeEffects,
            carrier: port_endpoint(ProcedurePortKind::Receiver),
        },
        PartialFlowPort::Parameter { ordinal } => ExtraSeed {
            point: entry,
            phase: ExtraPhase::BeforeEffects,
            carrier: port_endpoint(ProcedurePortKind::Parameter { ordinal: *ordinal }),
        },
        PartialFlowPort::Capture { slot } => ExtraSeed {
            point: entry,
            phase: ExtraPhase::BeforeEffects,
            carrier: port_endpoint(ProcedurePortKind::Capture { slot: *slot }),
        },
        PartialFlowPort::Heap {
            root,
            selectors,
            tail,
        } if !matches!(root.as_ref(), PartialFlowPort::CallResult { .. }) => {
            let (point, phase, formal) = match &**root {
                PartialFlowPort::CallReceiver { call }
                | PartialFlowPort::CallArgument { call, .. } => {
                    let row = semantics.call_site(*call)?;
                    let value = crate::analyzer::semantic::partial_flow::ports::call_input_value(
                        row, root,
                    )?;
                    let value = procedure.value_handle(value)?;
                    let formal = port_of_endpoint(&ValueFlowEndpoint::for_value(value))?;
                    let ControlContinuation::Target(point) = row.normal_continuation else {
                        return None;
                    };
                    (point, ExtraPhase::AfterEffects, formal)
                }
                _ => (entry, ExtraPhase::BeforeEffects, (**root).clone()),
            };
            let carrier = snapshot
                .relations()
                .iter()
                .flat_map(|relation| [&relation.source, &relation.target])
                .find(|endpoint| {
                    matches!(endpoint, ValueFlowEndpoint::Location(_))
                        && matches!(port_of_endpoint(endpoint), Some(PartialFlowPort::Heap {
                            root, selectors: member, tail: member_tail
                        }) if *root == formal && member == *selectors && member_tail == *tail)
                })?
                .clone();
            ExtraSeed {
                point,
                phase,
                carrier,
            }
        }
        PartialFlowPort::Heap { root, .. }
            if matches!(root.as_ref(), PartialFlowPort::CallResult { .. }) =>
        {
            let call_results = CallResultIndex::new(procedure, snapshot);
            let carrier = snapshot.relations().iter().find_map(|relation| {
                (call_result_member_port(
                    procedure,
                    snapshot,
                    &call_results,
                    relation.point.id(),
                    relation.event_index,
                    &relation.source,
                )
                .as_ref()
                    == Some(port))
                .then(|| relation.source.clone())
            })?;
            let PartialFlowPort::CallResult { call, ordinal } = root.as_ref() else {
                unreachable!()
            };
            let row = semantics
                .call_site(*call)
                .expect("a call-result member names a live call");
            let ControlContinuation::Target(point) =
                DirectAwaits::call_result_delivery_for(procedure, row, *ordinal)
                    .map_or(row.normal_continuation, |(_, continuation)| continuation)
            else {
                return None;
            };
            ExtraSeed {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier,
            }
        }
        PartialFlowPort::CallResult { call, ordinal } => {
            let row = semantics
                .call_site(*call)
                .expect("a call-result port names a call of its procedure");
            let (value, ControlContinuation::Target(point)) =
                DirectAwaits::call_result_delivery_for(procedure, row, *ordinal)?
            else {
                return None;
            };
            ExtraSeed {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier: ValueFlowEndpoint::for_value(
                    procedure
                        .value_handle(value)
                        .expect("a call's result is a live value"),
                ),
            }
        }
        PartialFlowPort::CallReceiverSlot {
            call,
            slot,
            phase: CallSlotPhase::After,
        } => {
            let row = semantics.call_site(*call)?;
            let ControlContinuation::Target(point) = row.normal_continuation else {
                return None;
            };
            let Some(crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots::Available(
                bound,
            )) = snapshot.closed_call_slots(*call)
            else {
                return None;
            };
            let location = bound.iter().find(|(bound, _)| bound == slot)?.1.clone();
            ExtraSeed {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier: ValueFlowEndpoint::Location(Box::new(location)),
            }
        }
        PartialFlowPort::CallThrown { call } => {
            let row = semantics
                .call_site(*call)
                .expect("a call-thrown port names a call of its procedure");
            let ControlContinuation::Target(point) = row.exceptional_continuation else {
                return None;
            };
            ExtraSeed {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier: ValueFlowEndpoint::for_value(
                    procedure
                        .value_handle(row.thrown?)
                        .expect("a call's thrown value is a live value"),
                ),
            }
        }
        _ => return None,
    };
    Some(seed)
}

/// The carriers of a caller's `snapshot` that name the location a callee's
/// heap input port reads at one call: the callee's access path `selectors`
/// with `tail`, appended to `origin`, one caller location that backs the
/// bound actual. The result is what an extended run observes before the
/// call's effects. It is empty when no relation of the caller
/// names that location: the caller never wrote or read it, so it holds no
/// value the caller put there.
///
/// The appended selectors follow the plan's call-location substitution. An
/// exact index names a value of the callee, so it matches any index of the
/// caller; an index wildcard, an inexact origin or a summary tail makes the
/// caller path a summary. Field selectors use the caller's spelling of the
/// member, since use-site locators can carry different declaration chains.
pub fn caller_location_carriers(
    snapshot: &ValueFlowSnapshot,
    origin: &AbstractLocation,
    selectors: &[HeapSelector],
    tail: AccessPathTail,
) -> Vec<(ValueFlowEndpoint, FieldMatch)> {
    let mut wanted = heap_selectors(origin.path().selectors()).into_vec();
    let mut lossy = !origin.path().is_exact() || tail == AccessPathTail::Summary;
    for selector in selectors {
        wanted.push(match selector {
            HeapSelector::ExactIndex(_) | HeapSelector::AnyIndex => {
                lossy = true;
                HeapSelector::AnyIndex
            }
            HeapSelector::Field(field) => {
                HeapSelector::Field(caller_member_locator(field, snapshot.procedure()))
            }
            other => other.clone(),
        });
    }
    let wanted_tail = if lossy {
        AccessPathTail::Summary
    } else {
        AccessPathTail::Exact
    };
    let mut carriers = Vec::new();
    let mut seen = HashSet::new();
    for endpoint in snapshot
        .relations()
        .iter()
        .flat_map(|relation| [&relation.source, &relation.target])
    {
        let ValueFlowEndpoint::Location(location) = endpoint else {
            continue;
        };
        let path = location.path();
        if path.root() == origin.path().root()
            && path.tail() == wanted_tail
            && path.selectors().len() == wanted.len()
        {
            let found = field_path_match(&heap_selectors(path.selectors()), &wanted);
            if found != FieldMatch::Different && seen.insert(endpoint) {
                carriers.push((endpoint.clone(), found));
            }
        }
    }
    carriers
}

/// The locations of one caller whose path has a Rust field, grouped by root
/// and by the key of the path's last Rust field. The first Rust member builds
/// the groups, so a lookup without one never scans the caller's relations.
pub struct CallerMemberIndex<'snapshot> {
    snapshot: &'snapshot ValueFlowSnapshot,
    members: std::cell::OnceCell<CallerMembers<'snapshot>>,
}

type CallerMembers<'snapshot> =
    HashMap<(&'snapshot AccessPathRoot, &'snapshot str), Vec<&'snapshot AbstractLocation>>;

impl<'snapshot> CallerMemberIndex<'snapshot> {
    pub fn new(snapshot: &'snapshot ValueFlowSnapshot) -> Self {
        Self {
            snapshot,
            members: std::cell::OnceCell::new(),
        }
    }

    fn build(snapshot: &'snapshot ValueFlowSnapshot) -> CallerMembers<'snapshot> {
        let mut members = CallerMembers::new();
        let mut seen = HashSet::new();
        for endpoint in snapshot
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
        {
            if let ValueFlowEndpoint::Location(location) = endpoint
                && let Some(key) = last_rust_field_key(location)
                && seen.insert(location)
            {
                members
                    .entry((location.path().root(), key))
                    .or_default()
                    .push(location.as_ref());
            }
        }
        members
    }

    /// The caller's own spellings of a location that a call substituted into
    /// it. A read or a write placed on them meets the caller's stores, loads
    /// and overwrites of the member. Only a Rust field has two spellings: with
    /// its declaration, or with its key alone. The location itself stays unless
    /// a spelling is proven to name the same member, because an unproven one
    /// can name another struct's field.
    pub fn spellings(&self, location: AbstractLocation) -> Vec<(AbstractLocation, FieldMatch)> {
        let path = location.path();
        let Some(named) = last_rust_field_key(&location).and_then(|key| {
            let members: &CallerMembers<'_> =
                self.members.get_or_init(|| Self::build(self.snapshot));
            members.get(&(path.root(), key))
        }) else {
            return vec![(location, FieldMatch::Same)];
        };
        let wanted = heap_selectors(path.selectors());
        let mut spellings = named
            .iter()
            .filter(|found| found.path().tail() == path.tail())
            .filter_map(|found| {
                match field_path_match(&heap_selectors(found.path().selectors()), &wanted) {
                    FieldMatch::Different => None,
                    matched => Some(((*found).clone(), matched)),
                }
            })
            .collect::<Vec<_>>();
        if !spellings
            .iter()
            .any(|(_, found)| *found == FieldMatch::Same)
        {
            spellings.push((location, FieldMatch::Same));
        }
        spellings
    }
}

fn last_rust_field_key(location: &AbstractLocation) -> Option<&str> {
    location
        .path()
        .selectors()
        .iter()
        .rev()
        .find_map(|selector| match selector {
            AccessSelector::Field(field) => field.locator().rust_field_key(),
            _ => None,
        })
}

/// Spell a member from a callee location with the caller's use-site scope.
/// The source anchor identifies the member; the enclosing declaration can
/// differ between procedures that access it.
fn caller_member_locator(
    locator: &crate::analyzer::semantic::SemanticLocator,
    caller: &ProcedureHandle,
) -> crate::analyzer::semantic::SemanticLocator {
    let caller_locator = caller.semantics().locator();
    let use_site_scope = locator
        .declaration()
        .segments()
        .last()
        .is_some_and(|segment| {
            matches!(
                segment.kind(),
                crate::analyzer::semantic::DeclarationSegmentKind::Function
                    | crate::analyzer::semantic::DeclarationSegmentKind::Method
                    | crate::analyzer::semantic::DeclarationSegmentKind::Constructor
                    | crate::analyzer::semantic::DeclarationSegmentKind::Initializer
                    | crate::analyzer::semantic::DeclarationSegmentKind::LocalFunction
                    | crate::analyzer::semantic::DeclarationSegmentKind::Lambda
                    | crate::analyzer::semantic::DeclarationSegmentKind::Closure
                    | crate::analyzer::semantic::DeclarationSegmentKind::AnonymousCallable
            )
        });
    if !use_site_scope
        || locator.mount() != caller_locator.mount()
        || locator.path() != caller_locator.path()
    {
        return locator.clone();
    }
    crate::analyzer::semantic::SemanticLocator::new(
        locator.mount(),
        locator.path().clone(),
        locator.language(),
        caller_locator.declaration().clone(),
        locator.role(),
        locator.anchor(),
    )
}

/// Substitute a callee read into a caller origin without strengthening its
/// selector evidence. A foreign or unknown index denotes a summarized cell.
#[doc(hidden)]
pub fn caller_read_location(
    procedure: &ProcedureHandle,
    origin: &AbstractLocation,
    selectors: &[HeapSelector],
    tail: AccessPathTail,
) -> AbstractLocation {
    let mut summarized = !origin.path().is_exact() || tail == AccessPathTail::Summary;
    let mut path = origin.path().selectors().to_vec();
    for selector in selectors {
        path.push(match selector {
            HeapSelector::Field(field) => AccessSelector::Field(
                ScopedSemanticLocator::new(
                    procedure.artifact().clone(),
                    caller_member_locator(field, procedure),
                )
                .expect("a substituted field belongs to the caller's mount"),
            ),
            HeapSelector::Property(name) => AccessSelector::Property(name.to_string()),
            HeapSelector::ConstantIndex(index) => AccessSelector::Index(IndexSelector::Constant(
                index.parse().expect("a constant heap index is an integer"),
            )),
            HeapSelector::ExactIndex(_) | HeapSelector::AnyIndex => {
                summarized = true;
                AccessSelector::Index(IndexSelector::Any)
            }
        });
    }
    // Both input paths are already bounded. Retain their full substitution:
    // applying the default limit again could silently drop a read.
    let mut limits = OracleLimits::default().values();
    limits.access_path_length = path.len().max(1);
    let limits = OracleLimits::new(limits).expect("the substituted path bound is positive");
    let tail = if summarized {
        AccessPathTail::Summary
    } else {
        AccessPathTail::Exact
    };
    let path = AccessPath::bounded(origin.path().root().clone(), path, tail, limits)
        .expect("a caller read extends a validated path");
    AbstractLocation::new(origin.object().clone(), path)
        .expect("a substituted read preserves its origin object")
}

/// Substitute an exact callee read into a caller origin. Inexact selectors
/// retain the ordinary carrier matching rather than acquiring prefix taint.
pub fn caller_exact_read_location(
    procedure: &ProcedureHandle,
    origin: &AbstractLocation,
    selectors: &[HeapSelector],
    tail: AccessPathTail,
) -> Option<AbstractLocation> {
    if !origin.path().is_exact()
        || tail != AccessPathTail::Exact
        || selectors.iter().any(|selector| {
            matches!(
                selector,
                HeapSelector::ExactIndex(_) | HeapSelector::AnyIndex
            )
        })
    {
        return None;
    }
    let location = caller_read_location(procedure, origin, selectors, tail);
    debug_assert!(location.path().is_exact());
    Some(location)
}

/// The partial flows of every procedure of one validated artifact, projected
/// from the file alone. Index `i` is procedure `i`. A projection
/// that fails, or either stage exhausting its budget, records that procedure's
/// head; the others are still computed. `None` means the request was cancelled.
#[doc(hidden)]
pub fn parse_time_partial_flows(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
) -> Option<Vec<ProcedurePartialFlows>> {
    parse_time_partial_flows_with_limits(artifact, syntax, cancellation, OracleLimits::default())
}

/// [`parse_time_partial_flows`] under explicit oracle limits. Production uses
/// the defaults; tests pass small limits to reach a real capacity truncation
/// without a procedure of thousands of relations.
#[doc(hidden)]
pub fn parse_time_partial_flows_with_limits(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limits: OracleLimits,
) -> Option<Vec<ProcedurePartialFlows>> {
    parse_time_partial_flows_impl::<false>(
        artifact,
        syntax,
        cancellation,
        limits,
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        None,
    )
    .map(|result| result.flows)
}

/// [`parse_time_partial_flows`] under explicit oracle limits, carrier
/// retirement mode, and deterministic state-byte limit for calibration and
/// multi-worker boundary tests.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn parse_time_partial_flows_with_limits_and_state_budget(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limits: OracleLimits,
    retire_local_carriers: bool,
    max_state_bytes: usize,
) -> Option<Vec<ProcedurePartialFlows>> {
    if retire_local_carriers {
        parse_time_partial_flows_impl::<true>(
            artifact,
            syntax,
            cancellation,
            limits,
            max_state_bytes,
            None,
        )
    } else {
        parse_time_partial_flows_impl::<false>(
            artifact,
            syntax,
            cancellation,
            limits,
            max_state_bytes,
            None,
        )
    }
    .map(|result| result.flows)
}

/// Parse-time rows and indices whose own fixed traversal limit was exhausted.
#[doc(hidden)]
pub struct ParseTimePartialFlows {
    pub flows: Vec<ProcedurePartialFlows>,
    pub fixed_limit_exceeded: Box<[u32]>,
}

/// Produce the partial-flow rows for an ordinary parse-time publication.
#[doc(hidden)]
pub fn produce_parse_time_partial_flows(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
) -> Option<ParseTimePartialFlows> {
    parse_time_partial_flows_impl::<true>(
        artifact,
        syntax,
        cancellation,
        OracleLimits::default(),
        producer_state_limit(),
        None,
    )
}

/// Produces the same rows, retaining complete flow computations
/// only for the audited Rust file-local inputs.
#[doc(hidden)]
pub fn parse_time_partial_flows_cached(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    producer_epoch: &str,
    ir_digests: &[Option<StableDigest>],
    file_anchor: SourceAnchor,
    cache: &ParseTimePartialFlowCache,
) -> Option<ParseTimePartialFlows> {
    debug_assert_eq!(
        artifact.key().language().language(),
        brokk_bifrost_core::analyzer::model::Language::Rust,
    );
    parse_time_partial_flows_impl::<true>(
        artifact,
        syntax,
        cancellation,
        OracleLimits::default(),
        producer_state_limit(),
        Some((
            cache,
            ParseTimeFlowInputs::new(artifact, syntax, producer_epoch, ir_digests, file_anchor),
        )),
    )
}

fn parse_time_partial_flows_impl<const RETIRE_LOCAL_CARRIERS: bool>(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limits: OracleLimits,
    max_state_bytes: usize,
    cache: Option<(&ParseTimePartialFlowCache, ParseTimeFlowInputs)>,
) -> Option<ParseTimePartialFlows> {
    let handles = artifact.procedures().iter().map(|procedure| {
        artifact
            .procedure_handle(procedure.id())
            .expect("validated procedure")
    });
    let (flows, fixed_limit_exceeded) = solve_parse_time_handles::<RETIRE_LOCAL_CARRIERS>(
        handles,
        syntax,
        cancellation,
        limits,
        max_state_bytes,
        cache,
    )?;
    brokk_bifrost_core::profiling::note_with(|| {
        let exceeded = artifact
            .procedures()
            .iter()
            .zip(&flows)
            .filter(|(_, partial)| partial.outcome == PartialFlowOutcome::ExceededBudget)
            .map(|(procedure, _)| procedure.locator())
            .collect::<Vec<_>>();
        let truncated = artifact
            .procedures()
            .iter()
            .zip(&flows)
            .filter(|(_, partial)| partial.outcome == PartialFlowOutcome::Truncated)
            .map(|(procedure, _)| procedure.locator())
            .collect::<Vec<_>>();
        format!("partial_flows.heads exceeded_budget={exceeded:?} truncated={truncated:?}")
    });
    Some(ParseTimePartialFlows {
        flows,
        fixed_limit_exceeded,
    })
}

/// Isolated, unadmitted alternate results. The procedure handle and flows must
/// travel together; ordinary artifact handles continue to expose the base IR.
#[doc(hidden)]
pub struct CandidateMacroPartialFlows {
    pub procedure: crate::analyzer::semantic::ir::ProcedureHandle,
    pub partial: ProcedurePartialFlows,
}

impl CandidateMacroPartialFlows {
    /// Final IR-and-flow identity, including the status of the flow solve.
    pub fn materialization_id(&self) -> crate::analyzer::semantic::ids::StableDigest {
        Self::materialization_id_for(
            self.procedure.semantics().parts_materialization_id(),
            self.procedure.id(),
            &self.partial,
        )
    }

    /// Compute the same paired identity for row-decoded alternate parts.
    #[doc(hidden)]
    pub fn materialization_id_for(
        parts: crate::analyzer::semantic::ids::StableDigest,
        procedure: crate::analyzer::semantic::ProcedureId,
        partial: &ProcedurePartialFlows,
    ) -> crate::analyzer::semantic::ids::StableDigest {
        use std::hash::Hash;
        let mut digest = crate::analyzer::semantic::ids::SemanticDigestHasher::new(
            b"candidate-macro-ir-and-flows-v1",
        );
        parts.hash(&mut digest);
        procedure.hash(&mut digest);
        partial.hash(&mut digest);
        digest.finish_digest()
    }

    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() - std::mem::size_of::<ProcedurePartialFlows>()
            + self.partial.retained_bytes()
    }
}

#[doc(hidden)]
pub fn candidate_macro_partial_flows_with_limits(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limits: OracleLimits,
) -> Option<Vec<CandidateMacroPartialFlows>> {
    let handles = artifact
        .procedures()
        .iter()
        .filter(|procedure| procedure.candidate_macro_alternate().is_some())
        .map(|procedure| {
            artifact
                .candidate_alternate_handle(procedure.id())
                .expect("validated alternate")
        })
        .collect::<Vec<_>>();
    let (flows, _) = solve_parse_time_handles::<false>(
        handles.iter().cloned(),
        syntax,
        cancellation,
        limits,
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        None,
    )?;
    Some(
        handles
            .into_iter()
            .zip(flows)
            .map(|(procedure, partial)| CandidateMacroPartialFlows { procedure, partial })
            .collect(),
    )
}

/// The partial flows of one guarded candidate-macro alternate. They are not
/// stored with the publication: a query that selects the alternate solves
/// them on first use, with the same file-local host, limits and budgets as the
/// parse-time producer's base flows, so they equal what an eager solve
/// returns (#10379). `None` means the request was cancelled.
pub fn candidate_alternate_partial_flows(
    alternate: &crate::analyzer::semantic::ir::ProcedureHandle,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
) -> Option<ProcedurePartialFlows> {
    assert!(alternate.is_candidate_alternate());
    let (mut flows, _) = solve_parse_time_handles::<false>(
        std::iter::once(alternate.clone()),
        syntax,
        cancellation,
        OracleLimits::default(),
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        None,
    )?;
    assert_eq!(flows.len(), 1);
    flows.pop()
}

/// Parse-time flow results own no artifact. The region charges the retained
/// facts under the same budget as all other analyzer caches.
#[doc(hidden)]
#[derive(Clone)]
pub struct ParseTimePartialFlowCache(Arc<ParseTimePartialFlowCacheInner>);

struct ParseTimePartialFlowCacheInner {
    entries: BudgetedValueCache<StableDigest, CachedPartialFlows>,
    owner: RetentionBudget,
    hits: std::sync::atomic::AtomicUsize,
}

impl Drop for ParseTimePartialFlowCacheInner {
    fn drop(&mut self) {
        if self.entries.region().accounted_bytes() != 0 {
            self.entries.invalidate_all();
            self.entries.region().run_pending_tasks();
        }
    }
}

impl ParseTimePartialFlowCache {
    #[doc(hidden)]
    pub fn new(owner: &RetentionBudget) -> Self {
        Self(Arc::new(ParseTimePartialFlowCacheInner {
            entries: BudgetedValueCache::new(owner.region("store.parse-time-partial-flows", None)),
            owner: owner.clone(),
            hits: std::sync::atomic::AtomicUsize::new(0),
        }))
    }

    #[doc(hidden)]
    pub fn can_retain(&self) -> bool {
        let possible = self.optional_capacity() >= Self::minimum_entry_charge() as u64;
        if !possible && self.0.owner.accounted_bytes() > 0 {
            self.0.owner.run_pending_tasks();
        }
        possible
    }

    fn minimum_entry_charge() -> usize {
        ENTRY_OVERHEAD_BYTES
            + std::mem::size_of::<StableDigest>()
            + std::mem::size_of::<SourceAnchor>()
            + std::mem::size_of::<ProcedurePartialFlows>()
    }

    fn optional_capacity(&self) -> u64 {
        self.0
            .owner
            .capacity_bytes()
            .saturating_sub(self.0.owner.process_required_bytes())
    }

    fn can_fit(&self, key: &StableDigest, flows: &ProcedurePartialFlows) -> bool {
        let charge = CachedPartialFlows::retained_bytes_for(flows)
            .saturating_add(key.retained_bytes())
            .saturating_add(ENTRY_OVERHEAD_BYTES) as u64;
        let fits = charge <= self.optional_capacity().min(u64::from(u32::MAX));
        if !fits {
            // The early refusal skips region insertion, which would settle
            // the owner against any growth in process-required memory.
            self.0.owner.run_pending_tasks();
        }
        fits
    }

    /// Complete flow computations reused by this producer since it opened.
    #[doc(hidden)]
    pub fn hits(&self) -> usize {
        self.0.hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn stats(
        &self,
    ) -> (
        &'static str,
        brokk_bifrost_core::retention_budget::RegionStats,
    ) {
        (
            self.0.entries.region().name(),
            self.0.entries.region().stats(),
        )
    }
}

struct CachedPartialFlows {
    file_anchor: SourceAnchor,
    flows: ProcedurePartialFlows,
}

impl RetainedBytes for CachedPartialFlows {
    fn retained_bytes(&self) -> usize {
        Self::retained_bytes_for(&self.flows)
    }
}

impl CachedPartialFlows {
    fn retained_bytes_for(flows: &ProcedurePartialFlows) -> usize {
        std::mem::size_of::<SourceAnchor>().saturating_add(RetainedBytes::retained_bytes(flows))
    }

    fn for_file(
        &self,
        path: &crate::analyzer::semantic::WorkspaceRelativePath,
        anchor: SourceAnchor,
    ) -> ProcedurePartialFlows {
        let mut flows = self.flows.clone();
        if self.file_anchor != anchor {
            for port in &mut flows.ports {
                let mut current = port;
                while let PartialFlowPort::Heap {
                    root, selectors, ..
                } = current
                {
                    for selector in selectors {
                        if let HeapSelector::Field(locator) = selector
                            && locator.path() == path
                        {
                            locator.remount_file_declaration(self.file_anchor, anchor);
                        }
                    }
                    current = root;
                }
            }
        }
        flows
    }
}

// The call plan only queries formal stores for inputs that have a normal
// continuation. A proven target on a call with no inputs reads no callee IR.
fn local_storage_callee(call: &SemanticCallSite) -> Option<crate::analyzer::semantic::ProcedureId> {
    if let (
        ControlContinuation::Target(_),
        CallableTargetResolution::Proven(CallableTarget::Local(callee)),
    ) = (call.normal_continuation, &call.declared_targets)
        && (call.receiver.is_some() || !call.arguments.is_empty())
    {
        Some(*callee)
    } else {
        None
    }
}

struct ParseTimeFlowInputs {
    context: StableDigest,
    with_captures: Vec<Option<StableDigest>>,
    file_anchor: SourceAnchor,
}

impl ParseTimeFlowInputs {
    fn new(
        artifact: &SemanticArtifact,
        syntax: &PreparedSyntaxTree,
        epoch: &str,
        bodies: &[Option<StableDigest>],
        file_anchor: SourceAnchor,
    ) -> Self {
        assert_eq!(artifact.procedures().len(), bodies.len());
        let mut context = SemanticDigestHasher::new(b"parse-time-flow-context-v1");
        epoch.hash(&mut context);
        syntax.parse_variant().hash(&mut context);
        artifact.key().language().hash(&mut context);
        artifact.key().mount().hash(&mut context);
        artifact.key().path().hash(&mut context);
        for (capability, support) in artifact.capabilities().iter() {
            capability.hash(&mut context);
            support.hash(&mut context);
        }
        let with_captures = artifact
            .procedures()
            .iter()
            .map(|procedure| {
                let mut digest = SemanticDigestHasher::new(b"parse-time-flow-projection-v1");
                bodies[procedure.id().index()]?.hash(&mut digest);
                procedure
                    .go_predeclared_builtin_assumptions()
                    .hash(&mut digest);
                // CaptureBind projection reads the child's destination location.
                // An unverified target prevents reuse of the enclosing projection.
                for capture in procedure.captures() {
                    bodies[capture.target.index()]?.hash(&mut digest);
                    artifact
                        .procedure(capture.target)?
                        .go_predeclared_builtin_assumptions()
                        .hash(&mut digest);
                }
                Some(digest.finish_digest())
            })
            .collect();
        Self {
            context: context.finish_digest(),
            with_captures,
            file_anchor,
        }
    }

    fn key(
        &self,
        procedure: &crate::analyzer::semantic::ir::ProcedureSemantics,
    ) -> Option<StableDigest> {
        let mut digest = SemanticDigestHasher::new(b"parse-time-flow-solve-v1");
        self.context.hash(&mut digest);
        self.with_captures[procedure.id().index()]?.hash(&mut digest);
        // The fixpoint reads direct formal stores and a file-local projection
        // of a proven local callee. This is an IR read, not recursive flow
        // computation. Candidate sets and unknown targets are in the own IR.
        for call in procedure.call_sites() {
            if let Some(callee) = local_storage_callee(call) {
                self.with_captures[callee.index()]?.hash(&mut digest);
            }
        }
        Some(digest.finish_digest())
    }
}

fn solve_parse_time_handles<const RETIRE_LOCAL_CARRIERS: bool>(
    handles: impl Iterator<Item = crate::analyzer::semantic::ir::ProcedureHandle>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limits: OracleLimits,
    max_state_bytes: usize,
    cached: Option<(&ParseTimePartialFlowCache, ParseTimeFlowInputs)>,
) -> Option<(Vec<ProcedurePartialFlows>, Box<[u32]>)> {
    let profile = profiling::enabled();
    let mut verify_elapsed = Duration::ZERO;
    let mut solve_elapsed = Duration::ZERO;
    let mut hits = 0usize;
    let bytes_before = cached
        .as_ref()
        .filter(|_| profile)
        .map_or(0, |(cache, _)| cache.0.entries.region().accounted_bytes());

    let host = FileLocalProjectionHost {
        syntax: Some(syntax),
    };
    let context = OracleCallContext::empty();
    let mut flows = Vec::new();
    let mut fixed_limit_exceeded = Vec::new();
    for handle in handles {
        if cancellation.is_cancelled() {
            return None;
        }
        let started = profile.then(Instant::now);
        let acquisition = cached.as_ref().and_then(|(cache, inputs)| {
            let key = inputs.key(handle.semantics())?;
            let (acquisition, _) = cache.0.entries.acquire(&key, cancellation);
            Some((cache, inputs.file_anchor, acquisition))
        });
        let leader = match acquisition {
            Some((_, anchor, BudgetedValueAcquisition::Cached { value })) => {
                if cancellation.is_cancelled() {
                    return None;
                }
                hits += 1;
                flows.push(value.for_file(handle.semantics().locator().path(), anchor));
                if let Some(started) = started {
                    verify_elapsed += started.elapsed();
                }
                continue;
            }
            Some((cache, anchor, BudgetedValueAcquisition::Leader { permit })) => {
                Some((cache, anchor, permit))
            }
            Some((_, _, BudgetedValueAcquisition::Cancelled)) => return None,
            Some((_, _, BudgetedValueAcquisition::Rejected)) | None => None,
        };
        if let Some(started) = started {
            verify_elapsed += started.elapsed();
        }

        let started = profile.then(Instant::now);
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, cancellation);
        let solve = |request: &mut SemanticRequest<'_>| {
            let projected = project_procedure_relations(&host, &handle, &context, limits, request);
            project_partial_flows::<RETIRE_LOCAL_CARRIERS>(
                &handle,
                projected,
                GuardProjectionMode::LegacyAutomatic,
                CallProjectionMasks::default(),
                max_state_bytes,
                request,
            )
        };
        let solved = if leader.is_some() {
            let judged = request.judged(solve);
            judged.value.map(|(result, reusable, fixed)| {
                (result, reusable && judged.reuse.is_content(), fixed)
            })
        } else {
            solve(&mut request)
        };
        let Some((mut result, reusable, fixed_limit_stop)) = solved else {
            if let Some((_, _, permit)) = leader {
                permit.publish_rejected();
            }
            return None;
        };
        if fixed_limit_stop
            && result.outcome == PartialFlowOutcome::ExceededBudget
            && request.budget.refusal_count() == 0
            && !cancellation.is_cancelled()
        {
            fixed_limit_exceeded
                .push(u32::try_from(flows.len()).expect("a procedure index fits u32"));
        }
        if let Some(started) = started {
            solve_elapsed += started.elapsed();
        }
        if let Some((cache, file_anchor, permit)) = leader {
            if reusable
                && !cancellation.soft_deadline_passed_unrecorded()
                && !cancellation.is_cancelled()
                && cache.can_fit(permit.key(), &result)
            {
                result = match permit.publish_retained(CachedPartialFlows {
                    file_anchor,
                    flows: result,
                }) {
                    Ok(retained) => retained.flows.clone(),
                    Err(unretained) => unretained.flows,
                };
            } else {
                // A follower falls back to its own solve immediately rather
                // than waiting for another potentially uncacheable leader.
                permit.publish_rejected();
            }
        }
        flows.push(result);
    }
    // compute_partial_flows reports a cancellation as an ExceededBudget head,
    // which is a different cause. A cancelled preparation holds no heads.
    if cancellation.is_cancelled() {
        return None;
    }
    if let Some((cache, _)) = cached {
        cache
            .0
            .hits
            .fetch_add(hits, std::sync::atomic::Ordering::Relaxed);
        profiling::note_with(|| {
            let resident = cache.0.entries.region().accounted_bytes();
            format!(
                "semantic_ir.partial_flows.reuse hits={hits} misses={} verify_ms={:.3} solve_ms={:.3} bytes_before={bytes_before} bytes_after={resident} region_lifetime_peak_bytes={} retention_capacity_bytes={}",
                flows.len() - hits,
                verify_elapsed.as_secs_f64() * 1000.0,
                solve_elapsed.as_secs_f64() * 1000.0,
                cache.0.entries.region().peak_accounted_bytes(),
                cache.0.owner.capacity_bytes(),
            )
        });
    }
    Some((flows, fixed_limit_exceeded.into_boxed_slice()))
}

/// Common status-preserving flow solve for both stored publication and query fallback.
pub fn partial_flows_from_projection(
    handle: &crate::analyzer::semantic::ProcedureHandle,
    projected: Result<
        SemanticOutcome<crate::analyzer::semantic::ValueFlowSnapshot>,
        crate::analyzer::semantic::SemanticProviderError,
    >,
    request: &mut SemanticRequest<'_>,
) -> Option<ProcedurePartialFlows> {
    partial_flows_from_projection_in_mode(
        handle,
        projected,
        GuardProjectionMode::LegacyAutomatic,
        request,
    )
}

/// Same status-preserving projection for query-local, mode-keyed products.
pub fn partial_flows_from_projection_in_mode(
    handle: &crate::analyzer::semantic::ProcedureHandle,
    projected: Result<
        SemanticOutcome<crate::analyzer::semantic::ValueFlowSnapshot>,
        crate::analyzer::semantic::SemanticProviderError,
    >,
    guard_mode: GuardProjectionMode,
    request: &mut SemanticRequest<'_>,
) -> Option<ProcedurePartialFlows> {
    partial_flows_from_projection_in_mode_with_call_masks(
        handle,
        projected,
        guard_mode,
        CallProjectionMasks::default(),
        request,
    )
}

/// Query-local head projection. Never publish or persist this masked result.
pub fn partial_flows_from_projection_in_mode_with_call_masks(
    handle: &ProcedureHandle,
    projected: Result<SemanticOutcome<ValueFlowSnapshot>, SemanticProviderError>,
    guard_mode: GuardProjectionMode,
    call_masks: CallProjectionMasks<'_>,
    request: &mut SemanticRequest<'_>,
) -> Option<ProcedurePartialFlows> {
    project_partial_flows::<false>(
        handle,
        projected,
        guard_mode,
        call_masks,
        MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
        request,
    )
    .map(|(flows, _, _)| flows)
}

fn project_partial_flows<const RETIRE_LOCAL_CARRIERS: bool>(
    handle: &ProcedureHandle,
    projected: Result<SemanticOutcome<ValueFlowSnapshot>, SemanticProviderError>,
    guard_mode: GuardProjectionMode,
    call_masks: CallProjectionMasks<'_>,
    max_state_bytes: usize,
    request: &mut SemanticRequest<'_>,
) -> Option<(ProcedurePartialFlows, bool, bool)> {
    let mut reusable = flow_projection_reusable(&projected);
    let mut fixed_limit_stop = false;
    let mut project = |snapshot: &ValueFlowSnapshot, request: &mut SemanticRequest<'_>| {
        match compute_partial_flows_filtered_impl::<PassThrough, false, RETIRE_LOCAL_CARRIERS>(
            handle,
            snapshot,
            &[],
            &[],
            false,
            &[],
            &[],
            guard_mode,
            call_masks,
            max_state_bytes,
            &mut PassThrough,
            request,
        ) {
            Ok(flows) => {
                reusable &= flows.reusable;
                fixed_limit_stop = flows.fixed_limit_stop;
                flows.result.partial
            }
            Err(never) => match never {},
        }
    };
    let flows = match projected {
        Ok(SemanticOutcome::Complete { value, .. }) => project(&value, request),
        Ok(SemanticOutcome::Cancelled { .. }) => return None,
        Ok(SemanticOutcome::ExceededBudget { .. }) => {
            ProcedurePartialFlows::without_flows(PartialFlowOutcome::ExceededBudget)
        }
        // An unresolved dispatch gap makes the projection incomplete while
        // its snapshot is still the answer for every relation it names. The
        // procedure is open, and its flows are the ones the snapshot proves.
        Ok(outcome) => match outcome.available_value() {
            Some(snapshot) => {
                let mut result = project(snapshot, request);
                match result.outcome {
                    // A budget stop records no flows and no label.
                    PartialFlowOutcome::ExceededBudget => {}
                    // The snapshot's candidate set was cut by a constant
                    // limit, so the relations are not all present. The head
                    // stays Truncated, which readers re-project. A Truncated
                    // head carries no text (the stored-head decoder rejects
                    // it); the outcome names the cause.
                    PartialFlowOutcome::Truncated => result.mark_open(),
                    PartialFlowOutcome::Complete => {
                        result.mark_open();
                        result.detail = Some(outcome.label().to_owned());
                    }
                    PartialFlowOutcome::Error => {
                        unreachable!("a solved snapshot never yields an error head")
                    }
                }
                result
            }
            None => ProcedurePartialFlows::failed(outcome.label().to_owned()),
        },
        Err(error) => ProcedurePartialFlows::failed(error.to_string()),
    };
    reusable &= flows.outcome == PartialFlowOutcome::Complete && !request.stop_observed();
    Some((flows, reusable, fixed_limit_stop))
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn project_partial_flows_with_stop_cause_for_test(
    handle: &ProcedureHandle,
    projected: Result<SemanticOutcome<ValueFlowSnapshot>, SemanticProviderError>,
    request: &mut SemanticRequest<'_>,
) -> Option<(ProcedurePartialFlows, bool)> {
    project_partial_flows::<true>(
        handle,
        projected,
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        producer_state_limit(),
        request,
    )
    .map(|(flows, _, fixed)| (flows, fixed))
}

fn flow_projection_reusable(
    projected: &Result<SemanticOutcome<ValueFlowSnapshot>, SemanticProviderError>,
) -> bool {
    projected.as_ref().is_ok_and(|outcome| {
        !matches!(
            outcome,
            SemanticOutcome::ExceededBudget { .. } | SemanticOutcome::Cancelled { .. }
        ) && outcome.available_value().is_some_and(|snapshot| {
            !snapshot.is_execution_dependent()
                && snapshot.coverage() != CandidateCoverage::Truncated
        })
    })
}

#[cfg(test)]
mod return_boundary_tests {
    use super::*;
    use crate::analyzer::semantic::{
        BlockId, EvidenceId, ProgramPoint, SelectedPayloadEvent, SelectedPayloadProjection,
        SemanticEvent, SourceMappingId, StableDigest,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn fixed_limit_attribution_excludes_projection_and_request_refusals() {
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
        let mount = WorkspaceMountId::hash_bytes(b"fixed-limit-test");
        let path = WorkspaceRelativePath::new("fixture.rs").unwrap();
        let language =
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust);
        let locator = SemanticLocator::new(
            mount,
            path.clone(),
            language,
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
        let interference = point(SemanticEffect::MemoryInterference);
        let normal = point(SemanticEffect::NormalExit);
        let exceptional = point(SemanticEffect::ExceptionalExit);
        for (from, to, kind) in [
            (entry, interference, ControlEdgeKind::Normal),
            (interference, normal, ControlEdgeKind::Normal),
            (interference, exceptional, ControlEdgeKind::Exceptional),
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
        let parts = builder
            .finish_with_work(&CancellationToken::new())
            .unwrap()
            .0;
        let key = SemanticArtifactKey::new(
            mount,
            path,
            language,
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"fixed-limit"),
            },
            AdapterSemanticsVersion::new("test", StableDigest::sha256(b"test")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"test")),
            ConfigurationFingerprint::hash_bytes(b"test"),
            DependencyFingerprint::hash_bytes(b"test"),
        );
        let artifact = Arc::new(
            SemanticArtifact::try_new(key, tree_sitter_adapter_capabilities().build(), vec![parts])
                .unwrap(),
        );
        let handle = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let snapshot = ValueFlowSnapshot::new(
            handle.clone(),
            OracleCallContext::empty(),
            vec![],
            CandidateCoverage::Exhaustive,
            OracleLimits::default(),
        )
        .unwrap();
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::producer();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let refusal = SemanticBudgetExceeded::new(SemanticBudgetDimension::Values, 1, 2);
        let (flows, _, fixed) = project_partial_flows::<false>(
            &handle,
            Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded: refusal,
                work: SemanticWork::default(),
            }),
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            MAX_PRODUCER_PARTIAL_FLOW_STATE_BYTES,
            &mut request,
        )
        .unwrap();
        assert_eq!(flows.outcome, PartialFlowOutcome::ExceededBudget);
        assert!(!fixed);
        let execution = SemanticExecutionBudget::for_fixpoint(1);
        let mut budget = SemanticBudget::producer();
        let mut request =
            SemanticRequest::with_execution_budget(&mut budget, &cancellation, &execution);
        let solve = |request: &mut SemanticRequest<'_>, max_state_bytes| {
            compute_partial_flows_filtered_impl::<PassThrough, false, false>(
                &handle,
                &snapshot,
                &[],
                &[],
                false,
                &[],
                &[],
                GuardProjectionMode::LegacyAutomatic,
                CallProjectionMasks::default(),
                max_state_bytes,
                &mut PassThrough,
                request,
            )
            .unwrap()
        };
        let mut small_budget = SemanticBudget::new(SemanticWork::uniform(1)).unwrap();
        let mut small_request = SemanticRequest::new(&mut small_budget, &cancellation);
        let ownership_stop = solve(&mut small_request, MAX_PRODUCER_PARTIAL_FLOW_STATE_BYTES);
        assert_eq!(
            ownership_stop.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(!ownership_stop.fixed_limit_stop);
        assert!(small_budget.refusal_count() > 0);
        let query_stop = solve(&mut request, MAX_PRODUCER_PARTIAL_FLOW_STATE_BYTES);
        assert_eq!(
            query_stop.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(!query_stop.fixed_limit_stop);
        FIXPOINT_LIMIT_FOR_TEST.with(|limit| limit.set(1));
        let mut budget = SemanticBudget::producer();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let fixed_stop = solve(&mut request, MAX_PRODUCER_PARTIAL_FLOW_STATE_BYTES);
        FIXPOINT_LIMIT_FOR_TEST.with(|limit| limit.set(MAX_PARTIAL_FLOW_FACT_VISITS));
        assert_eq!(
            fixed_stop.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(fixed_stop.fixed_limit_stop);
        let mut budget = SemanticBudget::producer();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let state_stop = solve(&mut request, 1);
        assert_eq!(
            state_stop.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(state_stop.fixed_limit_stop);
    }

    #[test]
    #[hardwon("#12250: one selected return arm must not certify another arm without a replacement")]
    fn partial_flow_selected_return_certificates_cover_every_arm() {
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let points = [0, 1].map(|id| ProgramPoint {
            id: ProgramPointId::new(id),
            block: BlockId::new(id),
            events: vec![
                SemanticEvent::new(
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return,
                        source: ValueId::new(0),
                        target: ValueId::new(1),
                    },
                    source,
                    evidence,
                ),
                SemanticEvent::new(
                    SemanticEffect::ProcedureReturn {
                        value: Some(ValueId::new(1)),
                    },
                    source,
                    evidence,
                ),
            ]
            .into_boxed_slice(),
            source,
            evidence,
        });
        let replacement = |point| SelectedPayloadEvent {
            point,
            event: 0,
            relations: Box::default(),
            constructor_path: None,
            exclusive_variant_output: None,
            absent_variant_outputs: Box::default(),
        };
        let mut projection = SelectedPayloadProjection {
            identity: Some(StableDigest::sha256(b"test-only-12250")),
            replacements: vec![replacement(points[0].id)].into_boxed_slice(),
            limitations: Box::default(),
        };
        let published = HashSet::new();
        assert!(!selected_return_boundaries_are_certified(
            &points,
            &projection,
            &published
        ));
        projection.replacements = points.iter().map(|point| replacement(point.id)).collect();
        assert!(
            selected_return_boundaries_are_certified(&points, &projection, &published),
            "both proven empty returns certify their own events"
        );
        projection.replacements[1].event = 1;
        assert!(
            !selected_return_boundaries_are_certified(&points, &projection, &published),
            "a completion replacement cannot stand in for its producing event"
        );

        let mut indexed = points[1].clone();
        indexed.events = vec![SemanticEvent::new(
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::IndexedReturn { ordinal: 0 },
                source: ValueId::new(0),
                target: ValueId::new(1),
            },
            source,
            evidence,
        )]
        .into_boxed_slice();
        projection.replacements[1].event = 0;
        assert!(selected_return_boundaries_are_certified(
            &[points[0].clone(), indexed.clone()],
            &projection,
            &published
        ));
        projection.replacements = vec![replacement(points[0].id)].into_boxed_slice();
        assert!(
            !selected_return_boundaries_are_certified(
                &[points[0].clone(), indexed],
                &projection,
                &published
            ),
            "an indexed return needs its own producing-event proof too"
        );
    }
}

#[cfg(test)]
mod state_budget_tests {
    use super::*;
    use crate::analyzer::semantic::{
        AdapterSemanticsVersion, BasicBlock, BlockId, ConfigurationFingerprint, ContentIdentity,
        ControlEdge, ControlEdgeKind, DeclarationLocator, DeclarationSegment,
        DeclarationSegmentKind, DependencyFingerprint, Evidence, EvidenceCompleteness, EvidenceId,
        FormalMultiplicity, FormalParameterPassingMode, ProcedureId, ProcedureKind,
        ProcedureSemanticsParts, ProgramPoint, ProofStatus, SemanticArtifact, SemanticArtifactKey,
        SemanticCapabilities, SemanticCapability, SemanticEvent, SemanticIrVersion,
        SemanticLanguage, SemanticLocator, SemanticRole, SemanticValue, SemanticValueKind,
        SourceAnchor, SourceMapping, SourceMappingId, SourceMappingKind, SourcePosition,
        SourceRevision, SourceSpan, WorkspaceMountId, WorkspaceRelativePath,
    };
    use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
    use brokk_bifrost_core::analyzer::model::Language;

    fn anchor(byte: u32) -> SourceAnchor {
        let pos = SourcePosition::new(byte, 0, byte);
        SourceAnchor::new(SourceSpan::new(pos, pos).unwrap(), 0)
    }

    fn build_two_procedure_artifact() -> Arc<SemanticArtifact> {
        build_predecessor_artifact(12, false, false, false, false)
    }

    fn build_predecessor_artifact(
        hops: usize,
        diamond: bool,
        with_call: bool,
        cleanup: bool,
        loads: bool,
    ) -> Arc<SemanticArtifact> {
        let mount = WorkspaceMountId::hash_bytes(b"state-budget-unit-mount");
        let path = WorkspaceRelativePath::new("src/lib.rs").unwrap();
        let language = SemanticLanguage::Standard(Language::Rust);
        let key = SemanticArtifactKey::new(
            mount,
            path.clone(),
            language,
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"state-budget-unit"),
            },
            AdapterSemanticsVersion::new("test", StableDigest::sha256(b"test")).unwrap(),
            SemanticIrVersion::hash_bytes(b"v1"),
            ConfigurationFingerprint::hash_bytes(b"cfg"),
            DependencyFingerprint::hash_bytes(b"dep"),
        );
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let block = BlockId::new(0);
        let make_proc = |id: u32, name: &str, hops: usize| {
            let locator = SemanticLocator::new(
                mount,
                path.clone(),
                language,
                DeclarationLocator::new(vec![
                    DeclarationSegment::named(
                        DeclarationSegmentKind::Function,
                        name,
                        anchor(id),
                        0,
                    )
                    .unwrap(),
                ])
                .unwrap(),
                SemanticRole::Procedure,
                anchor(id),
            );
            let mut parts = ProcedureSemanticsParts::new(
                ProcedureId::new(id),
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
            parts.values.push(SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(0),
                kind: SemanticValueKind::Parameter {
                    ordinal: 0,
                    multiplicity: FormalMultiplicity::One,
                    name: Some("input".into()),
                    passing_mode: FormalParameterPassingMode::PositionalOrNamed,
                },
                source,
                evidence,
            });
            for step in 1..=hops {
                parts.values.push(SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: ValueId::new(step as u32),
                    kind: SemanticValueKind::Local,
                    source,
                    evidence,
                });
            }
            let entry = ProgramPointId::new(0);
            let mut point_ids = vec![entry];
            parts.points.push(ProgramPoint {
                id: entry,
                block,
                events: Box::new([SemanticEvent::new(SemanticEffect::Entry, source, evidence)]),
                source,
                evidence,
            });
            let mut prev = entry;
            for step in 1..=hops {
                let point = ProgramPointId::new(step as u32);
                point_ids.push(point);
                parts.points.push(ProgramPoint {
                    id: point,
                    block,
                    events: Box::new([SemanticEvent::new(
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Local,
                            source: ValueId::new((step - 1) as u32),
                            target: ValueId::new(step as u32),
                        },
                        source,
                        evidence,
                    )]),
                    source,
                    evidence,
                });
                parts.control_edges.push(ControlEdge {
                    source_point: prev,
                    target_point: point,
                    kind: ControlEdgeKind::Normal,
                    source,
                    evidence,
                });
                prev = point;
            }
            let ret_val = ValueId::new((hops + 1) as u32);
            parts.values.push(SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ret_val,
                kind: SemanticValueKind::Return,
                source,
                evidence,
            });
            let ret_point = ProgramPointId::new((hops + 1) as u32);
            let normal_exit = ProgramPointId::new((hops + 2) as u32);
            let exc_exit = ProgramPointId::new((hops + 3) as u32);
            point_ids.extend([ret_point, normal_exit, exc_exit]);
            parts.points.push(ProgramPoint {
                id: ret_point,
                block,
                events: Box::new([
                    SemanticEvent::new(
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Return,
                            source: ValueId::new(hops as u32),
                            target: ret_val,
                        },
                        source,
                        evidence,
                    ),
                    SemanticEvent::new(
                        SemanticEffect::ProcedureReturn {
                            value: Some(ret_val),
                        },
                        source,
                        evidence,
                    ),
                ]),
                source,
                evidence,
            });
            parts.points.push(ProgramPoint {
                id: normal_exit,
                block,
                events: Box::new([SemanticEvent::new(
                    SemanticEffect::NormalExit,
                    source,
                    evidence,
                )]),
                source,
                evidence,
            });
            parts.points.push(ProgramPoint {
                id: exc_exit,
                block,
                events: Box::new([SemanticEvent::new(
                    SemanticEffect::ExceptionalExit,
                    source,
                    evidence,
                )]),
                source,
                evidence,
            });
            parts.control_edges.push(ControlEdge {
                source_point: prev,
                target_point: ret_point,
                kind: ControlEdgeKind::Normal,
                source,
                evidence,
            });
            parts.control_edges.push(ControlEdge {
                source_point: ret_point,
                target_point: normal_exit,
                kind: ControlEdgeKind::Normal,
                source,
                evidence,
            });
            if diamond && !with_call && id == 0 {
                parts.control_edges.push(ControlEdge {
                    source_point: ProgramPointId::new((hops - 2) as u32),
                    target_point: ProgramPointId::new(hops as u32),
                    kind: ControlEdgeKind::Normal,
                    source,
                    evidence,
                });
            }
            if with_call && id == 0 {
                use crate::analyzer::semantic::{
                    CallContinuationKind, CallInvocationMode, CallableTarget,
                    CallableTargetResolution, ExecutionTiming, SemanticCallSite,
                };
                parts.values[0].kind = SemanticValueKind::Temporary;
                let callable = ValueId::new((hops + 2) as u32);
                parts.values.push(SemanticValue {
                    actual_borrow: Default::default(),
                    static_type_origin: None,
                    static_type_class: Default::default(),
                    id: callable,
                    kind: SemanticValueKind::Callable,
                    source,
                    evidence,
                });
                parts.call_sites.push(SemanticCallSite {
                    id: CallSiteId::new(0),
                    point: entry,
                    invocation_mode: CallInvocationMode::Ordinary,
                    execution_timing: ExecutionTiming::SameEvaluation,
                    callee: callable,
                    receiver: None,
                    member_selection: None,
                    arguments: Box::default(),
                    normal_results: Box::default(),
                    result: Some(ValueId::new(0)),
                    thrown: None,
                    declared_targets: CallableTargetResolution::Proven(CallableTarget::Local(
                        ProcedureId::new(1),
                    )),
                    target_evidence: evidence,
                    normal_continuation: ControlContinuation::Target(ProgramPointId::new(1)),
                    exceptional_continuation: ControlContinuation::Absent,
                    source,
                    evidence,
                });
                parts.points[0].events = vec![
                    SemanticEvent::new(SemanticEffect::Entry, source, evidence),
                    SemanticEvent::new(
                        SemanticEffect::Invoke {
                            call_site: CallSiteId::new(0),
                        },
                        source,
                        evidence,
                    ),
                ]
                .into_boxed_slice();
                let mut continuation = vec![SemanticEvent::new(
                    SemanticEffect::CallContinuation {
                        call_site: CallSiteId::new(0),
                        kind: CallContinuationKind::Normal,
                    },
                    source,
                    evidence,
                )];
                continuation.extend(parts.points[1].events.iter().cloned());
                parts.points[1].events = continuation.into_boxed_slice();
            }
            if diamond && with_call && id == 0 {
                use crate::analyzer::semantic::{
                    GuardArm, GuardFactParts, GuardId, GuardPredicate,
                };
                parts.guard_facts.push(GuardFactParts {
                    id: GuardId::new(0),
                    point: entry,
                    subject: None,
                    predicate: GuardPredicate::ConstantBoolean { value: false },
                    true_arm: Some(GuardArm {
                        target_point: ProgramPointId::new(1),
                        kind: ControlEdgeKind::Normal,
                    }),
                    false_arm: None,
                    source,
                    evidence,
                });
            }
            if loads && with_call && id == 0 {
                use crate::analyzer::semantic::{
                    ArgumentDomain, CallArgumentExpansion, MemoryAccessKind, MemoryLocation,
                    MemoryLocationId, MemoryValueCopy, SemanticCallArgument,
                };
                let address = ValueId::new((hops + 3) as u32);
                let result = ValueId::new((hops + 4) as u32);
                for (value, kind) in [
                    (address, SemanticValueKind::Address),
                    (result, SemanticValueKind::Local),
                ] {
                    parts.values.push(SemanticValue {
                        actual_borrow: Default::default(),
                        static_type_origin: None,
                        static_type_class: Default::default(),
                        id: value,
                        kind,
                        source,
                        evidence,
                    });
                }
                parts.call_sites[0].arguments = Box::new([SemanticCallArgument {
                    value: address,
                    expansion: CallArgumentExpansion::Direct(ArgumentDomain::Positional),
                    keyword: None,
                }]);
                let mut events = parts.points[0].events.to_vec();
                events.insert(
                    1,
                    SemanticEvent::new(
                        SemanticEffect::Assignment {
                            target: address,
                            value: ValueId::new(0),
                        },
                        source,
                        evidence,
                    ),
                );
                parts.points[0].events = events.into_boxed_slice();
                let mut events = parts.points[1].events.to_vec();
                for index in 0..16 {
                    let location = MemoryLocationId::new(index);
                    parts.memory_locations.push(MemoryLocation {
                        id: location,
                        kind: MemoryLocationKind::Property {
                            base: ValueId::new(0),
                            key: "p".repeat(100_000),
                        },
                        value_copy: MemoryValueCopy::Unknown,
                        source,
                        evidence,
                    });
                    events.push(SemanticEvent::new(
                        SemanticEffect::MemoryLoad {
                            kind: MemoryAccessKind::Property,
                            location,
                            result,
                        },
                        source,
                        evidence,
                    ));
                }
                parts.points[1].events = events.into_boxed_slice();
            }
            if loads && !with_call && id == 0 {
                use crate::analyzer::semantic::{
                    MemoryAccessKind, MemoryLocation, MemoryLocationId, MemoryValueCopy,
                };
                let location = MemoryLocationId::new(0);
                parts.memory_locations.push(MemoryLocation {
                    id: location,
                    kind: MemoryLocationKind::Dereference {
                        address: ValueId::new(hops as u32),
                    },
                    value_copy: MemoryValueCopy::Unknown,
                    source,
                    evidence,
                });
                let mut events = parts.points[1].events.to_vec();
                events.push(SemanticEvent::new(
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Dereference,
                        location,
                        result: ValueId::new(1),
                    },
                    source,
                    evidence,
                ));
                parts.points[1].events = events.into_boxed_slice();
            }
            if cleanup && id == 0 {
                use crate::analyzer::semantic::{
                    CallTargetDispatch, CleanupChainBuilder, CleanupChainNode, CleanupOwnerEntry,
                    CleanupOwnerLifecycle, CleanupSegment, SemanticGap, SemanticGapDischarge,
                    SemanticGapId, SemanticGapImpacts, SemanticGapKind, SemanticGapSubject,
                    SemanticPlace,
                };
                let place = SemanticPlace::LocalBinding(SemanticLocator::new(
                    mount,
                    path.clone(),
                    language,
                    parts.locator.declaration().clone(),
                    SemanticRole::Value,
                    anchor(id),
                ));
                let mut chains = CleanupChainBuilder::default();
                let node = chains
                    .intern(CleanupChainNode {
                        parent: None,
                        region: None,
                        actions: Box::default(),
                        owners: (1..=hops)
                            .map(|index| CleanupOwnerEntry {
                                value: ValueId::new(index as u32),
                                place: place.clone(),
                                lifecycle: CleanupOwnerLifecycle::None,
                                invalidation: None,
                                source,
                                evidence,
                            })
                            .collect(),
                    })
                    .unwrap();
                parts.cleanup_chains = chains.finish(&CancellationToken::new()).unwrap();
                let subject = SemanticGapSubject::CleanupOwners(CleanupSegment {
                    head: Some(node),
                    stop: None,
                });
                parts.gaps.push(SemanticGap {
                    id: SemanticGapId::new(0),
                    point: entry,
                    subject,
                    capability: SemanticCapability::Calls,
                    impacts: SemanticGapImpacts::for_gap(SemanticCapability::Calls, subject),
                    kind: SemanticGapKind::Unknown,
                    budget: None,
                    discharge: SemanticGapDischarge::InertDropGlue,
                    dispatch: CallTargetDispatch::Unspecified,
                    detail: "cleanup owners".into(),
                    source,
                    evidence,
                });
                let mut events = parts.points[0].events.to_vec();
                events.push(SemanticEvent::new(
                    SemanticEffect::Gap {
                        gap: SemanticGapId::new(0),
                    },
                    source,
                    evidence,
                ));
                parts.points[0].events = events.into_boxed_slice();
            }
            parts.blocks.push(BasicBlock {
                id: block,
                points: point_ids.into_boxed_slice(),
                source,
                evidence,
            });
            parts
        };
        let capability_builder = SemanticCapabilities::builder()
            .complete(SemanticCapability::Procedures)
            .complete(SemanticCapability::EntryBoundary)
            .complete(SemanticCapability::NormalExitBoundary)
            .complete(SemanticCapability::ExceptionalExitBoundary)
            .complete(SemanticCapability::BasicBlocks)
            .complete(SemanticCapability::ProgramPoints)
            .complete(SemanticCapability::NormalControlFlow)
            .complete(SemanticCapability::Assignments)
            .complete(SemanticCapability::Values)
            .complete(SemanticCapability::ReturnFlow)
            .complete(SemanticCapability::LocalFlow)
            .partial(SemanticCapability::GuardFacts)
            .partial(SemanticCapability::FieldMemory)
            .complete(SemanticCapability::NormalCallContinuation)
            .complete(SemanticCapability::ExceptionalCallContinuation);
        let capabilities = if cleanup {
            capability_builder.partial(SemanticCapability::Calls)
        } else {
            capability_builder.complete(SemanticCapability::Calls)
        }
        .build();
        Arc::new(
            SemanticArtifact::try_new(
                key,
                capabilities,
                vec![make_proc(0, "chain", hops), make_proc(1, "sibling", 1)],
            )
            .expect("valid synthetic artifact"),
        )
    }

    #[test]
    fn carrier_hash_collisions_preserve_order_and_identity() {
        let artifact = build_predecessor_artifact(3, false, false, false, false);
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let first = ValueFlowEndpoint::Value(procedure.value_handle(ValueId::new(1)).unwrap());
        let second = ValueFlowEndpoint::Value(procedure.value_handle(ValueId::new(2)).unwrap());
        let mut carriers = Carriers::default();
        assert_eq!(carriers.intern_with_hash(first.clone(), 17), 0);
        assert!(matches!(
            carriers.buckets.get(&17),
            Some(CarrierBucket::One(0))
        ));
        assert_eq!(carriers.intern_with_hash(second.clone(), 17), 1);
        assert!(
            matches!(carriers.buckets.get(&17), Some(CarrierBucket::Many(ids)) if ids == &[0, 1])
        );
        assert_eq!(carriers.intern_with_hash(second, 17), 1);
        assert_eq!(carriers.intern_with_hash(first, 17), 0);
        assert_eq!(carriers.endpoints.len(), 2);
    }

    #[test]
    fn selector_keys_and_borrowed_overlap_preserve_heap_semantics() {
        use crate::analyzer::semantic::IndexedLocationIdentity;
        for value in [0, 1, 9, 10, 999_999, u128::MAX] {
            let mut buffer = [0; 40];
            assert_eq!(format_u128_stack(value, &mut buffer), value.to_string());
        }
        let artifact = build_predecessor_artifact(3, false, false, false, false);
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let value = procedure.value_handle(ValueId::new(1)).unwrap();
        let field = ScopedSemanticLocator::new(
            procedure.artifact().clone(),
            procedure.semantics().locator().clone(),
        )
        .unwrap();
        let selectors = vec![
            AccessSelector::Field(field),
            AccessSelector::Property("name".into()),
            AccessSelector::Index(IndexSelector::Any),
            AccessSelector::Index(IndexSelector::Exact(value)),
            AccessSelector::Index(IndexSelector::Constant(u128::MAX)),
        ];
        let root = PartialFlowPort::Parameter { ordinal: 0 };
        for read in &selectors {
            for written in &selectors {
                for tail in [AccessPathTail::Exact, AccessPathTail::Summary] {
                    let read_port = PartialFlowPort::Heap {
                        root: Box::new(root.clone()),
                        selectors: heap_selectors(std::slice::from_ref(read)),
                        tail,
                    };
                    let written_port = PartialFlowPort::Heap {
                        root: Box::new(root.clone()),
                        selectors: heap_selectors(std::slice::from_ref(written)),
                        tail,
                    };
                    assert_eq!(
                        access_port_overlaps_heap_port(
                            &root,
                            std::slice::from_ref(read),
                            tail,
                            &written_port
                        ),
                        heap_ports_overlap(&read_port, &written_port) != FieldMatch::Different
                    );
                }
            }
        }
        let mut set = HashSet::new();
        set.insert((&root, SelectorKey::AnyIndex));
        for index in [None, Some(ValueId::new(1))] {
            let location = MemoryLocationKind::Index {
                base: ValueId::new(0),
                index,
                constant_index: None,
                identity: IndexedLocationIdentity::Element,
            };
            assert_eq!(contains_location_member(&set, &root, &location), Some(true));
            let exact = HashSet::from([(&root, SelectorKey::ExactIndex(ValueId::new(1)))]);
            assert_eq!(
                contains_location_member(&exact, &root, &location),
                Some(false)
            );
        }
        let dereference = MemoryLocationKind::Dereference {
            address: ValueId::new(0),
        };
        assert_eq!(contains_location_member(&set, &root, &dereference), None);
        for number in [0, u128::MAX] {
            let text = number.to_string();
            let set = HashSet::from([(&root, SelectorKey::ConstantIndex(text.as_str()))]);
            let location = MemoryLocationKind::Index {
                base: ValueId::new(0),
                index: None,
                constant_index: Some(number),
                identity: IndexedLocationIdentity::Element,
            };
            assert_eq!(contains_location_member(&set, &root, &location), Some(true));
        }
    }

    #[test]
    fn long_local_observation_is_charged_once_with_constant_index() {
        use crate::analyzer::semantic::{
            AbstractLocation, AbstractObject, AccessPath, ObjectCardinality,
        };
        let artifact = build_predecessor_artifact(3, false, false, false, false);
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let snapshot = ValueFlowSnapshot::new(
            procedure.clone(),
            OracleCallContext::empty(),
            vec![],
            CandidateCoverage::Exhaustive,
            OracleLimits::default(),
        )
        .unwrap();
        let root = AccessPathRoot::Value(procedure.value_handle(ValueId::new(1)).unwrap());
        let key = "p".repeat(500_000);
        let selectors = vec![
            AccessSelector::Property(key.clone()),
            AccessSelector::Index(IndexSelector::Constant(u128::MAX)),
        ];
        let path =
            AccessPath::exact(root.clone(), selectors.clone(), OracleLimits::default()).unwrap();
        let location = AbstractLocation::new(
            AbstractObject::new(root, ObjectCardinality::Unknown).unwrap(),
            path,
        )
        .unwrap();
        let endpoint = ValueFlowEndpoint::Location(Box::new(location));
        assert_eq!(
            endpoint_setup_bytes(&endpoint),
            access_selectors_logical_bytes(&selectors)
        );
        assert_eq!(
            endpoint_setup_bytes(&endpoint).unwrap(),
            key.len() + 2 * SETUP_SELECTOR_LOGICAL_BYTES + u128::MAX.to_string().len()
        );
        let observation = ExtraObservation {
            point: ProgramPointId::new(1),
            phase: ExtraPhase::AfterEffects,
            carrier: endpoint,
        };
        let cancellation = CancellationToken::new();
        let solve = |limit| {
            let mut budget = SemanticBudget::producer();
            with_fixpoint_test_metrics(|| {
                compute_partial_flows_filtered_impl::<PassThrough, false, true>(
                    &procedure,
                    &snapshot,
                    &[],
                    std::slice::from_ref(&observation),
                    false,
                    &[],
                    &[],
                    GuardProjectionMode::LegacyAutomatic,
                    CallProjectionMasks::default(),
                    limit,
                    &mut PassThrough,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
            })
        };
        let (completed, metrics) = solve(key.len() * 3 / 2);
        assert_eq!(
            completed.result.partial.outcome,
            PartialFlowOutcome::Complete
        );
        assert!(metrics.fact_visits > 0);
        let (refused, _) = solve(key.len() * 9 / 10);
        assert_eq!(
            refused.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(refused.fixed_limit_stop);
    }

    #[test]
    fn discharged_cleanup_owner_gaps_are_admitted_at_finalization() {
        use crate::analyzer::semantic::{GapKey, GapMemberRef, SemanticGapId};
        let hops = 24usize;
        let artifact = build_predecessor_artifact(hops, false, false, true, false);
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let discharged = (1..=hops)
            .map(|index| {
                GapKey::Member(GapMemberRef {
                    base_gap_id: SemanticGapId::new(0),
                    owner: ValueId::new(index as u32),
                })
            })
            .collect();
        let snapshot = ValueFlowSnapshot::with_discharged_gaps(
            procedure.clone(),
            OracleCallContext::empty(),
            vec![],
            CandidateCoverage::Exhaustive,
            OracleLimits::default(),
            discharged,
        )
        .unwrap();
        let point = ProgramPointId::new(1);
        let carrier = ValueFlowEndpoint::Value(procedure.value_handle(ValueId::new(1)).unwrap());
        let seeds = vec![
            ExtraSeed {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier: carrier.clone()
            };
            32
        ];
        let observations = vec![
            ExtraObservation {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier
            };
            32
        ];
        let cancellation = CancellationToken::new();
        let solve = |limit| {
            let mut budget = SemanticBudget::producer();
            with_fixpoint_test_metrics(|| {
                compute_partial_flows_filtered_impl::<PassThrough, false, true>(
                    &procedure,
                    &snapshot,
                    &seeds,
                    &observations,
                    false,
                    &[],
                    &[],
                    GuardProjectionMode::LegacyAutomatic,
                    CallProjectionMasks::default(),
                    limit,
                    &mut PassThrough,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
            })
        };
        let (full, metrics) = solve(10_000_000);
        assert_eq!(full.result.partial.outcome, PartialFlowOutcome::Complete);
        assert_eq!(full.result.partial.discharged_gaps.len(), hops);
        let (at_peak, _) = solve(metrics.peak_state_bytes);
        assert_eq!(at_peak.result.partial.outcome, PartialFlowOutcome::Complete);
        let (below, stopped) = solve(metrics.peak_state_bytes - 1);
        assert_eq!(
            below.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(below.fixed_limit_stop);
        assert_eq!(stopped.stop_site, "finalization_discharged_gaps");
    }

    #[test]
    fn repeated_unprojected_member_load_census_does_not_copy_keys() {
        let artifact = build_predecessor_artifact(3, false, true, false, true);
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let snapshot = ValueFlowSnapshot::new(
            procedure.clone(),
            OracleCallContext::empty(),
            vec![],
            CandidateCoverage::Exhaustive,
            OracleLimits::default(),
        )
        .unwrap();
        assert_eq!(procedure.semantics().memory_locations().len(), 16);
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::producer();
        TEST_CENSUS_LOADS.with(|count| count.set(0));
        let (solved, metrics) = with_fixpoint_test_metrics(|| {
            compute_partial_flows_filtered_impl::<PassThrough, false, true>(
                &procedure,
                &snapshot,
                &[],
                &[],
                false,
                &[],
                &[],
                GuardProjectionMode::LegacyAutomatic,
                CallProjectionMasks::default(),
                500_000,
                &mut PassThrough,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
        });
        assert_eq!(solved.result.partial.outcome, PartialFlowOutcome::Complete);
        assert!(metrics.fact_visits > 0);
        assert!(metrics.peak_state_bytes < 16 * 100_000);
        TEST_CENSUS_LOADS.with(|count| assert_eq!(count.get(), 16));
        assert!(!solved.result.partial.relations_proven());
    }

    #[test]
    fn returned_dereference_cannot_close_boundary() {
        let solve = |with_dereference| {
            let artifact = build_predecessor_artifact(3, false, false, false, with_dereference);
            let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
            let snapshot = ValueFlowSnapshot::new(
                procedure.clone(),
                OracleCallContext::empty(),
                vec![],
                CandidateCoverage::Exhaustive,
                OracleLimits::default(),
            )
            .unwrap();
            let cancellation = CancellationToken::new();
            let mut budget = SemanticBudget::producer();
            let (solved, metrics) = with_fixpoint_test_metrics(|| {
                compute_partial_flows_filtered_impl::<PassThrough, false, true>(
                    &procedure,
                    &snapshot,
                    &[],
                    &[],
                    false,
                    &[],
                    &[],
                    GuardProjectionMode::LegacyAutomatic,
                    CallProjectionMasks::default(),
                    1_000_000,
                    &mut PassThrough,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
            });
            assert_eq!(solved.result.partial.outcome, PartialFlowOutcome::Complete);
            assert!(metrics.fact_visits > 0);
            solved.result.partial.relations_proven()
        };
        assert!(solve(false));
        assert!(!solve(true));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21453: predecessor traversal overcharged member prefixes"
    )]
    fn reaching_call_result_refunds_linear_and_diamond_prefixes() {
        use crate::analyzer::semantic::{
            AbstractLocation, AbstractObject, AccessPath, ObjectCardinality, SelectedPayloadEvent,
            SelectedPayloadProjection, SelectedPayloadRelation,
        };
        let hops = 12usize;
        let selectors = vec![
            AccessSelector::Property("nested".repeat(4000)),
            AccessSelector::Index(IndexSelector::Constant(u128::MAX)),
        ];
        let prefix_bytes = access_selectors_logical_bytes(&selectors).unwrap();
        assert_eq!(
            prefix_bytes,
            heap_selectors_logical_bytes(&heap_selectors(&selectors)).unwrap()
        );
        let run = |diamond: bool, limit: usize| {
            let artifact = build_predecessor_artifact(hops, diamond, false, false, false);
            let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
            let root = AccessPathRoot::Value(
                procedure
                    .value_handle(ValueId::new((hops - 1) as u32))
                    .unwrap(),
            );
            let path = AccessPath::exact(root.clone(), selectors.clone(), OracleLimits::default())
                .unwrap();
            let object = AbstractObject::new(root, ObjectCardinality::Unknown).unwrap();
            let location = AbstractLocation::new(object, path).unwrap();
            let selected = SelectedPayloadProjection {
                identity: Some(StableDigest::sha256(b"nested-prefix-test")),
                replacements: vec![SelectedPayloadEvent {
                    point: ProgramPointId::new(hops as u32),
                    event: 0,
                    relations: vec![SelectedPayloadRelation {
                        kind: ValueFlowRelationKind::MemoryLoad,
                        source: ValueFlowEndpoint::Location(Box::new(location)),
                        target: ValueFlowEndpoint::Value(
                            procedure.value_handle(ValueId::new(hops as u32)).unwrap(),
                        ),
                    }]
                    .into_boxed_slice(),
                    exclusive_variant_output: None,
                    absent_variant_outputs: Box::default(),
                    constructor_path: None,
                }]
                .into_boxed_slice(),
                limitations: Box::default(),
            };
            let snapshot = ValueFlowSnapshot::with_selected_payload_projection(
                procedure.clone(),
                OracleCallContext::empty(),
                vec![],
                CandidateCoverage::Exhaustive,
                OracleLimits::default(),
                vec![],
                vec![],
                vec![],
                false,
                selected,
            )
            .unwrap();
            let origin = PartialFlowPort::NormalReturn;
            let mut live_at = HashMap::new();
            if diamond {
                live_at.insert(
                    ProgramPointId::new((hops - 1) as u32),
                    vec![(ValueId::new((hops - 2) as u32), origin.clone())],
                );
                live_at.insert(
                    ProgramPointId::new((hops - 2) as u32),
                    vec![(ValueId::new((hops - 1) as u32), origin)],
                );
            } else {
                live_at.insert(ProgramPointId::new(0), vec![(ValueId::new(0), origin)]);
            }
            let index = CallResultIndex {
                live_at,
                results: HashSet::new(),
                sources: HashMap::new(),
                projected: HashSet::from([(ProgramPointId::new(hops as u32), 0)]),
            };
            let mut budget = FixpointStateBudget::new(limit);
            let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
            let result = reaching_call_result(
                &procedure,
                &snapshot,
                &index,
                ProgramPointId::new(hops as u32),
                1,
                ValueId::new(hops as u32),
                &mut budget,
                &traversal,
            );
            let result = result.map(|result| {
                result.map(|(root, prefix, charge)| {
                    assert_eq!(budget.current_total(), charge.bytes());
                    charge.release(&mut budget);
                    (root, prefix)
                })
            });
            assert_eq!(budget.current_total(), 0);
            (result, budget.peak_bytes, procedure, snapshot)
        };
        // No reaching origin must refund both retained and pending charges.
        {
            let artifact = build_predecessor_artifact(hops, false, false, false, false);
            let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
            let snapshot = ValueFlowSnapshot::new(
                procedure.clone(),
                OracleCallContext::empty(),
                vec![],
                CandidateCoverage::Exhaustive,
                OracleLimits::default(),
            )
            .unwrap();
            let index = CallResultIndex {
                live_at: HashMap::new(),
                results: HashSet::new(),
                sources: HashMap::new(),
                projected: HashSet::new(),
            };
            let mut budget = FixpointStateBudget::new(usize::MAX);
            let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
            assert!(
                reaching_call_result(
                    &procedure,
                    &snapshot,
                    &index,
                    ProgramPointId::new(hops as u32),
                    1,
                    ValueId::new(hops as u32),
                    &mut budget,
                    &traversal
                )
                .unwrap()
                .is_none()
            );
            assert_eq!(budget.current_total(), 0);
        }
        let limit = prefix_bytes * 3 + 64 * (hops + 4) + 128;
        assert!(hops * prefix_bytes > limit);
        let (linear, _, procedure, snapshot) = run(false, limit);
        assert_eq!(linear.unwrap().unwrap().1.len(), selectors.len());
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::producer();
        let solved = compute_partial_flows_filtered_impl::<PassThrough, false, true>(
            &procedure,
            &snapshot,
            &[],
            &[],
            false,
            &[],
            &[],
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            limit,
            &mut PassThrough,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
        assert_eq!(solved.result.partial.outcome, PartialFlowOutcome::Complete);
        assert!(!solved.result.partial.ports.is_empty());
        let (diamond, peak, _, _) = run(true, usize::MAX);
        assert_eq!(diamond.unwrap().unwrap().1.len(), selectors.len());
        let tight = prefix_bytes + prefix_bytes / 2 + 1024;
        assert!(tight < 2 * prefix_bytes);
        assert!(peak > tight);
        let (refused, _, _, _) = run(true, tight);
        assert!(refused.is_err());

        // Build a real call-result relation for the complete solver. The
        // selected replacement in the chain adds the large member prefix;
        // a later selected read must recover it through all predecessors.
        use crate::analyzer::semantic::{
            OracleRelationArena, OracleRelationId, OracleRelationKind, OracleRelationOwner,
            OracleRelationRecord, ValueFlowRelation, ValueFlowRelationPayload,
        };
        let full_hops = 32usize;
        let make_full_fixture = |disconnected| {
            let artifact = build_predecessor_artifact(full_hops, disconnected, true, false, false);
            let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
            let make_location = |value: usize, selectors: Vec<AccessSelector>| {
                let root = AccessPathRoot::Value(
                    procedure.value_handle(ValueId::new(value as u32)).unwrap(),
                );
                let path =
                    AccessPath::exact(root.clone(), selectors, OracleLimits::default()).unwrap();
                AbstractLocation::new(
                    AbstractObject::new(root, ObjectCardinality::Unknown).unwrap(),
                    path,
                )
                .unwrap()
            };
            let prefix_source = ValueFlowEndpoint::Location(Box::new(make_location(
                full_hops - 1,
                selectors.clone(),
            )));
            let read_source = ValueFlowEndpoint::Location(Box::new(make_location(
                full_hops,
                vec![AccessSelector::Property("leaf".into())],
            )));
            let prefix_target = ValueFlowEndpoint::Value(
                procedure
                    .value_handle(ValueId::new(full_hops as u32))
                    .unwrap(),
            );
            let return_target = ValueFlowEndpoint::Value(
                procedure
                    .value_handle(ValueId::new((full_hops + 1) as u32))
                    .unwrap(),
            );
            let replacement = |point, source, target| SelectedPayloadEvent {
                point: ProgramPointId::new(point),
                event: 0,
                relations: vec![SelectedPayloadRelation {
                    kind: ValueFlowRelationKind::MemoryLoad,
                    source,
                    target,
                }]
                .into_boxed_slice(),
                exclusive_variant_output: None,
                absent_variant_outputs: Box::default(),
                constructor_path: None,
            };
            let selected = SelectedPayloadProjection {
                identity: Some(StableDigest::sha256(b"nested-prefix-full-solver")),
                replacements: vec![
                    replacement(full_hops as u32, prefix_source, prefix_target),
                    replacement(
                        (full_hops + 1) as u32,
                        read_source.clone(),
                        return_target.clone(),
                    ),
                ]
                .into_boxed_slice(),
                limitations: Box::default(),
            };
            let arena = OracleRelationArena::new(
                OracleRelationOwner::ProcedureValueFlow {
                    procedure: procedure.clone(),
                    context: OracleCallContext::empty(),
                },
                vec![
                    OracleRelationRecord::new(
                        OracleRelationKind::ValueFlow,
                        [procedure.evidence_handle(EvidenceId::new(0)).unwrap()],
                        OracleLimits::default(),
                    )
                    .unwrap(),
                    OracleRelationRecord::new(
                        OracleRelationKind::ValueFlow,
                        [procedure.evidence_handle(EvidenceId::new(0)).unwrap()],
                        OracleLimits::default(),
                    )
                    .unwrap(),
                ],
                OracleLimits::default(),
            )
            .unwrap();
            let relation = ValueFlowRelation::unsealed(
                arena.handle(OracleRelationId::new(0)).unwrap(),
                ValueFlowRelationPayload {
                    point: procedure
                        .point_handle(ProgramPointId::new((full_hops + 1) as u32))
                        .unwrap(),
                    event_index: 0,
                    kind: ValueFlowRelationKind::MemoryLoad,
                    transfer: None,
                    source: read_source,
                    target: return_target,
                    collapse_read: None,
                    proof: ProofStatus::Proven,
                    completeness: EvidenceCompleteness::Complete,
                    strong_update: false,
                    direct_cell_overwrite: false,
                },
            );
            let mut duplicate = relation.clone();
            duplicate.id = arena.handle(OracleRelationId::new(1)).unwrap();
            let snapshot = ValueFlowSnapshot::with_selected_payload_projection(
                procedure.clone(),
                OracleCallContext::empty(),
                vec![relation, duplicate],
                CandidateCoverage::Exhaustive,
                OracleLimits::default(),
                vec![],
                vec![],
                vec![],
                false,
                selected,
            )
            .unwrap();
            (procedure, snapshot)
        };
        let (procedure, snapshot) = make_full_fixture(false);
        // The recovered prefix remains charged through selector growth and
        // then through the handoff to the caller.
        let call_results = CallResultIndex::new(&procedure, &snapshot);
        let point = ProgramPointId::new((full_hops + 1) as u32);
        let mut tracked = FixpointStateBudget::new(usize::MAX);
        let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        let (_, _, charge) = reaching_call_result(
            &procedure,
            &snapshot,
            &call_results,
            point,
            0,
            ValueId::new(full_hops as u32),
            &mut tracked,
            &traversal,
        )
        .unwrap()
        .unwrap();
        assert_eq!(tracked.current_total(), charge.bytes());
        charge.release(&mut tracked);
        let reaching_peak = tracked.peak_bytes;
        assert_eq!(tracked.current_total(), 0);
        let source = &snapshot.relations()[0].source;
        let mut tight_budget = FixpointStateBudget::new(reaching_peak);
        let tight_traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        assert!(
            call_result_member_port_tracked(
                &procedure,
                &snapshot,
                &call_results,
                point,
                0,
                source,
                &mut tight_budget,
                &tight_traversal,
            )
            .is_err()
        );
        assert_eq!(tight_budget.current_total(), 0);
        let mut sufficient = FixpointStateBudget::new(usize::MAX);
        let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        let (port, charge) = call_result_member_port_tracked(
            &procedure,
            &snapshot,
            &call_results,
            point,
            0,
            source,
            &mut sufficient,
            &traversal,
        )
        .unwrap()
        .unwrap();
        let PartialFlowPort::Heap { selectors, .. } = port else {
            panic!("expected heap port");
        };
        assert_eq!(
            charge.bytes(),
            heap_selectors_logical_bytes(&selectors).unwrap()
        );
        assert_eq!(sufficient.current_total(), charge.bytes());
        charge.release(&mut sufficient);
        assert_eq!(sufficient.current_total(), 0);
        let full_limit = prefix_bytes * 10 + 32768;
        assert!(full_hops * prefix_bytes > full_limit);
        let solve = |limit| {
            let mut budget = SemanticBudget::producer();
            with_fixpoint_test_metrics(|| {
                compute_partial_flows_filtered_impl::<PassThrough, false, true>(
                    &procedure,
                    &snapshot,
                    &[],
                    &[],
                    false,
                    &[],
                    &[],
                    GuardProjectionMode::LegacyAutomatic,
                    CallProjectionMasks::default(),
                    limit,
                    &mut PassThrough,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
            })
        };
        TEST_CALL_PORT_BRANCHES.with(|bits| bits.set(0));
        let (solved, metrics) = solve(full_limit);
        TEST_CALL_PORT_BRANCHES
            .with(|bits| assert_eq!(bits.get() & 3, 3, "intern and duplicate must run"));
        assert!(
            metrics.finalization_output_bytes
                >= solved.result.partial.ports.len() * FINALIZATION_PORT_INDEX_LOGICAL_BYTES
        );
        // Find the first cap at which interning is attempted: the returned
        // prefix remains charged while the port-table copy is admitted.
        let (mut low, mut high) = (0usize, full_limit);
        while low < high {
            let mid = low + (high - low) / 2;
            TEST_CALL_PORT_BRANCHES.with(|bits| bits.set(0));
            let _ = solve(mid);
            if TEST_CALL_PORT_BRANCHES.with(|bits| bits.get()) & 5 != 0 {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        TEST_CALL_PORT_BRANCHES.with(|bits| bits.set(0));
        let (intern_refusal, _) = solve(low);
        TEST_CALL_PORT_BRANCHES
            .with(|bits| assert_ne!(bits.get() & 4, 0, "must refuse while interning"));
        assert_eq!(
            intern_refusal.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(intern_refusal.fixed_limit_stop);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let mut budget = SemanticBudget::producer();
        let stopped = compute_partial_flows_filtered_impl::<PassThrough, false, true>(
            &procedure,
            &snapshot,
            &[],
            &[],
            false,
            &[],
            &[],
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            full_limit,
            &mut PassThrough,
            &mut SemanticRequest::new(&mut budget, &cancelled),
        )
        .unwrap();
        assert_eq!(
            stopped.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(!stopped.fixed_limit_stop);
        // Many independently observed flows force final output expansion to
        // be the peak rather than the earlier nested-prefix scratch.
        let carrier = snapshot.relations()[0].target.clone();
        let extra_seed = ExtraSeed {
            point,
            phase: ExtraPhase::AfterEffects,
            carrier: carrier.clone(),
        };
        let extra_observation = ExtraObservation {
            point,
            phase: ExtraPhase::AfterEffects,
            carrier,
        };
        let extra_seeds = vec![extra_seed; 32];
        let extra_observations = vec![extra_observation; 32];
        let solve_finalization = |limit| {
            let mut budget = SemanticBudget::producer();
            with_fixpoint_test_metrics(|| {
                compute_partial_flows_filtered_impl::<PassThrough, false, true>(
                    &procedure,
                    &snapshot,
                    &extra_seeds,
                    &extra_observations,
                    false,
                    &[],
                    &[],
                    GuardProjectionMode::LegacyAutomatic,
                    CallProjectionMasks::default(),
                    limit,
                    &mut PassThrough,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
            })
        };
        let (full, final_metrics) = solve_finalization(10_000_000);
        assert_eq!(full.result.partial.outcome, PartialFlowOutcome::Complete);
        assert!(!full.result.flows.is_empty());
        assert!(final_metrics.finalization_port_count > 1);
        assert!(full.result.partial.ports.len() > 1);
        assert_eq!(
            final_metrics.finalization_output_bytes,
            final_metrics.finalization_flow_bytes
                + final_metrics.finalization_port_count * FINALIZATION_PORT_INDEX_LOGICAL_BYTES
        );
        assert!(
            final_metrics.finalization_output_bytes
                >= full.result.partial.ports.len() * FINALIZATION_PORT_INDEX_LOGICAL_BYTES
        );
        let (at_final_peak, _) = solve_finalization(final_metrics.peak_state_bytes);
        assert_eq!(
            at_final_peak.result.partial.outcome,
            PartialFlowOutcome::Complete
        );
        let (at_final_below, below_metrics) =
            solve_finalization(final_metrics.peak_state_bytes - 1);
        assert!(
            below_metrics.finalization_output_bytes > 0,
            "must refuse during finalization"
        );
        assert!(
            below_metrics.stop_current_bytes + final_metrics.finalization_flow_bytes
                < final_metrics.peak_state_bytes
        );
        assert_eq!(
            at_final_below.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(at_final_below.fixed_limit_stop);
        let (dead_procedure, dead_snapshot) = make_full_fixture(true);
        TEST_CALL_PORT_BRANCHES.with(|bits| bits.set(0));
        let mut dead_budget = SemanticBudget::producer();
        let _dead = compute_partial_flows_filtered_impl::<PassThrough, false, true>(
            &dead_procedure,
            &dead_snapshot,
            &[],
            &[],
            false,
            &[],
            &[],
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            10_000_000,
            &mut PassThrough,
            &mut SemanticRequest::new(&mut dead_budget, &cancellation),
        )
        .unwrap();
        TEST_CALL_PORT_BRANCHES
            .with(|bits| assert_ne!(bits.get() & 8, 0, "must skip dead continuation"));
        let (at_peak, _) = solve(metrics.peak_state_bytes);
        assert_eq!(at_peak.result.partial.outcome, PartialFlowOutcome::Complete);
        let (below_peak, _) = solve(metrics.peak_state_bytes - 1);
        assert_eq!(
            below_peak.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(below_peak.fixed_limit_stop);
        assert_eq!(solved.result.partial.outcome, PartialFlowOutcome::Complete);
        assert!(
            solved.result.partial.ports.iter().any(|port| matches!(port,
                PartialFlowPort::Heap { root, selectors, .. }
                    if matches!(root.as_ref(), PartialFlowPort::CallResult { .. })
                        && selectors.len() == 3
            )),
            "the full solver must publish the recovered call-result member"
        );
    }

    #[test]
    fn state_budget_accounting_refusal_and_witness_creation_site_invariants() {
        let eval = Arc::new(EvaluationExecution::default());
        let _guard = eval.install();
        assert!(eval.verdict().is_content());

        // Finalization reserves one port-census hash index in addition to the
        // output records, and rejects a cap that covers only the latter.
        let port_bytes = 3 * FINALIZATION_PORT_INDEX_LOGICAL_BYTES;
        let output_records = 128;
        let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        let mut tight = FixpointStateBudget::new(output_records + port_bytes - 1);
        assert!(
            tight
                .check_finalization_output(output_records + port_bytes, &traversal)
                .is_err()
        );
        assert_eq!(tight.finalization_output_bytes, output_records + port_bytes);
        let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        let mut exact = FixpointStateBudget::new(output_records + port_bytes);
        assert!(
            exact
                .check_finalization_output(output_records + port_bytes, &traversal)
                .is_ok()
        );

        // Checked arithmetic overflow refuses via traversal.refuse_local_limit()
        // and reports execution dependence to the ambient evaluation channel.
        let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        let mut budget = FixpointStateBudget::new(1024);
        assert!(
            budget
                .add_setup_count(usize::MAX, SETUP_PORT_LOGICAL_BYTES, &traversal)
                .is_err()
        );
        assert!(traversal.work().exhausted);
        assert!(!eval.verdict().is_content());

        // FactMap + creation-site witness charging: sharing an existing witness
        // (`created_bytes == 0`) must not grow witness_created, while creating
        // a new witness charges once and stays exact across joins and removals.
        let fresh_traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        let start = Crossed::start(1);
        let witness_bytes = WITNESS_HEADER_LOGICAL_BYTES + WITNESS_STEP_LOGICAL_BYTES;
        let single_fact_bytes =
            FACT_KEY_AND_NODE_LOGICAL_BYTES + crossed_logical_bytes(&start).unwrap();
        let exact_limit = 2 * single_fact_bytes + witness_bytes;
        let mut state_budget = FixpointStateBudget::new(exact_limit);
        let mut map = FactMap::<(u32, u32)>::new();
        let shared: Witness = Some(Arc::from(vec![WitnessStep {
            point: ProgramPointId::new(0),
            event: SEED_EVENT,
            source: None,
            target: None,
            phase: ObservationPhase::BeforeEffects,
        }]));
        assert!(
            join_tracked(
                &mut map,
                (0, 0),
                false,
                &start,
                || Some((witness_bytes, || shared.clone())),
                &fresh_traversal,
                &mut state_budget,
                FixpointStateBudget::apply_in_states_delta,
            )
            .unwrap()
        );
        assert_eq!(state_budget.current.in_states, single_fact_bytes);
        assert_eq!(state_budget.current.witness_created, witness_bytes);
        // Sharing the exact same Arc into a second fact charges 0 witness bytes.
        assert!(
            join_tracked(
                &mut map,
                (1, 0),
                false,
                &start,
                || Some((0, || shared.clone())),
                &fresh_traversal,
                &mut state_budget,
                FixpointStateBudget::apply_in_states_delta,
            )
            .unwrap()
        );
        assert_eq!(state_budget.current.in_states, 2 * single_fact_bytes);
        assert_eq!(state_budget.current.witness_created, witness_bytes);
        assert_eq!(state_budget.current_total(), exact_limit);
        #[cfg(debug_assertions)]
        assert_eq!(map.bytes(), map.recompute_bytes());

        // One byte over the limit refuses without mutating `current` or `map`.
        assert!(
            join_tracked(
                &mut map,
                (2, 0),
                false,
                &start,
                || Some((0, || shared.clone())),
                &fresh_traversal,
                &mut state_budget,
                FixpointStateBudget::apply_in_states_delta,
            )
            .is_err()
        );
        assert_eq!(map.map.len(), 2);
        assert_eq!(state_budget.current_total(), exact_limit);

        // Removing a carrier refunds exact map bytes while witness_created stays monotonic.
        let removed = remove_carrier(&mut map, 1);
        assert_eq!(removed, single_fact_bytes);
        state_budget
            .apply_in_states_delta(0, removed, 0, &fresh_traversal)
            .unwrap();
        assert_eq!(state_budget.current.in_states, single_fact_bytes);
        assert_eq!(state_budget.current.witness_created, witness_bytes);
        #[cfg(debug_assertions)]
        assert_eq!(map.bytes(), map.recompute_bytes());

        // Finalization output check honors exact `current + output <= limit`.
        let remaining = exact_limit - state_budget.current_total();
        assert!(
            state_budget
                .check_finalization_output(remaining, &fresh_traversal)
                .is_ok()
        );
        assert!(
            state_budget
                .check_finalization_output(remaining + 1, &fresh_traversal)
                .is_err()
        );
    }

    #[test]
    fn state_budget_exact_boundaries_witness_finalization_and_sibling_isolation() {
        let artifact = build_two_procedure_artifact();
        let chain = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let sibling = artifact.procedure_handle(ProcedureId::new(1)).unwrap();
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::default();
        let mut req = SemanticRequest::new(&mut budget, &cancellation);
        let chain_snapshot =
            file_local_procedure_relations(&chain, &OracleCallContext::empty(), &mut req)
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
        let sibling_snapshot =
            file_local_procedure_relations(&sibling, &OracleCallContext::empty(), &mut req)
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();

        let find_exact_limit = |retire: bool, witnesses: bool| -> usize {
            let run = |limit: usize| {
                let mut b = SemanticBudget::default();
                let mut r = SemanticRequest::new(&mut b, &cancellation);
                if retire {
                    compute_partial_flows_filtered_impl::<PassThrough, false, true>(
                        &chain,
                        &chain_snapshot,
                        &[],
                        &[],
                        witnesses,
                        &[],
                        &[],
                        GuardProjectionMode::LegacyAutomatic,
                        CallProjectionMasks::default(),
                        limit,
                        &mut PassThrough,
                        &mut r,
                    )
                    .unwrap()
                } else {
                    compute_partial_flows_filtered_impl::<PassThrough, false, false>(
                        &chain,
                        &chain_snapshot,
                        &[],
                        &[],
                        witnesses,
                        &[],
                        &[],
                        GuardProjectionMode::LegacyAutomatic,
                        CallProjectionMasks::default(),
                        limit,
                        &mut PassThrough,
                        &mut r,
                    )
                    .unwrap()
                }
            };
            assert_eq!(
                run(1).result.partial.outcome,
                PartialFlowOutcome::ExceededBudget
            );
            let mut lo = 1usize;
            let mut hi = 65_536usize;
            assert_eq!(run(hi).result.partial.outcome, PartialFlowOutcome::Complete);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if run(mid).result.partial.outcome == PartialFlowOutcome::Complete {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            let at_limit = run(lo);
            assert_eq!(
                at_limit.result.partial.outcome,
                PartialFlowOutcome::Complete
            );
            assert!(at_limit.reusable);
            assert!(!at_limit.result.partial.flows.is_empty());
            let below_limit = run(lo - 1);
            assert_eq!(
                below_limit.result.partial.outcome,
                PartialFlowOutcome::ExceededBudget
            );
            assert!(!below_limit.reusable);
            assert!(below_limit.result.partial.flows.is_empty());
            assert!(!below_limit.result.partial.relations_proven());
            lo
        };

        let retire_limit = find_exact_limit(true, false);
        let query_limit = find_exact_limit(false, false);
        let witness_limit = find_exact_limit(false, true);
        assert!(
            query_limit > retire_limit,
            "query mode retains dead local carriers ({query_limit} <= {retire_limit})"
        );
        assert!(
            witness_limit > query_limit,
            "creation-site witness accounting increases peak ({witness_limit} <= {query_limit})"
        );

        // Stopping `chain` on its local state-byte cap must NOT exhaust the
        // outer request's SemanticExecutionBudget, so `sibling` still completes.
        let outer_exec = SemanticExecutionBudget::new(100_000);
        let mut outer_budget = SemanticBudget::default();
        let mut outer_req =
            SemanticRequest::with_execution_budget(&mut outer_budget, &cancellation, &outer_exec);
        let stopped = compute_partial_flows_filtered_impl::<PassThrough, false, false>(
            &chain,
            &chain_snapshot,
            &[],
            &[],
            false,
            &[],
            &[],
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            query_limit - 1,
            &mut PassThrough,
            &mut outer_req,
        )
        .unwrap();
        assert_eq!(
            stopped.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(
            !outer_exec.work().exhausted,
            "local state-byte stop must not exhaust outer execution budget"
        );
        let sibling_res = compute_partial_flows_filtered_impl::<PassThrough, false, false>(
            &sibling,
            &sibling_snapshot,
            &[],
            &[],
            false,
            &[],
            &[],
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
            &mut PassThrough,
            &mut outer_req,
        )
        .unwrap();
        assert_eq!(
            sibling_res.result.partial.outcome,
            PartialFlowOutcome::Complete
        );
        assert!(!sibling_res.result.partial.flows.is_empty());

        // Fallible ObservationFilter errors propagate rather than turning into ExceededBudget.
        struct FailingFilter;
        impl ObservationFilter for FailingFilter {
            type Error = &'static str;
            fn permits(
                &mut self,
                _point: ProgramPointId,
                _phase: ObservationPhase,
                _carrier: &ValueFlowEndpoint,
                _request: &mut SemanticRequest<'_>,
            ) -> Result<bool, Self::Error> {
                Err("filter-boom")
            }
        }
        let mut filter_budget = SemanticBudget::default();
        let mut filter_req = SemanticRequest::new(&mut filter_budget, &cancellation);
        let err = compute_partial_flows_filtered_impl::<FailingFilter, false, false>(
            &chain,
            &chain_snapshot,
            &[],
            &[],
            false,
            &[],
            &[],
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            MAX_QUERY_PARTIAL_FLOW_STATE_BYTES,
            &mut FailingFilter,
            &mut filter_req,
        )
        .err()
        .expect("filter error must propagate");
        assert_eq!(err, "filter-boom");
    }

    #[test]
    fn preflight_only_refusal_is_deterministic_before_propagation() {
        let artifact = build_two_procedure_artifact();
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let snapshot =
            file_local_procedure_relations(&procedure, &OracleCallContext::empty(), &mut request)
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
        let reserve =
            preflight_setup_bytes(procedure.semantics(), &snapshot, &[], &[], &[], &[]).unwrap();
        let run = || {
            let mut budget = SemanticBudget::default();
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            with_fixpoint_test_metrics(|| {
                compute_partial_flows_filtered_impl::<PassThrough, false, false>(
                    &procedure,
                    &snapshot,
                    &[],
                    &[],
                    false,
                    &[],
                    &[],
                    GuardProjectionMode::LegacyAutomatic,
                    CallProjectionMasks::default(),
                    reserve - 1,
                    &mut PassThrough,
                    &mut request,
                )
                .unwrap()
            })
        };
        for _ in 0..2 {
            let (solved, metrics) = run();
            assert_eq!(metrics.fact_visits, 0);
            assert_eq!(
                solved.result.partial.outcome,
                PartialFlowOutcome::ExceededBudget
            );
            assert!(!solved.reusable);
            assert!(solved.result.partial.flows.is_empty());
        }
    }

    #[test]
    fn repeated_observations_and_long_ports_are_priced_before_interning() {
        let artifact = build_two_procedure_artifact();
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let snapshot =
            file_local_procedure_relations(&procedure, &OracleCallContext::empty(), &mut request)
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
        let endpoint = snapshot.relations()[0].source.clone();
        let observation = ExtraObservation {
            point: procedure.semantics().entry_point(),
            phase: ExtraPhase::BeforeEffects,
            carrier: endpoint,
        };
        let single = preflight_setup_bytes(
            procedure.semantics(),
            &snapshot,
            &[],
            std::slice::from_ref(&observation),
            &[],
            &[],
        )
        .unwrap();
        let repeated = preflight_setup_bytes(
            procedure.semantics(),
            &snapshot,
            &[],
            &vec![observation; 32],
            &[],
            &[],
        )
        .unwrap();
        assert!(repeated > single);
        let port = |call, text: &str| PartialFlowPort::Heap {
            root: Box::new(PartialFlowPort::CallArgument {
                call: CallSiteId::new(call),
                ordinal: 0,
            }),
            selectors: vec![HeapSelector::Property(text.into())].into_boxed_slice(),
            tail: AccessPathTail::Exact,
        };
        let long = "x".repeat(8192);
        assert!(
            partial_flow_port_logical_bytes(&port(0, &long)).unwrap()
                > partial_flow_port_logical_bytes(&port(0, "x")).unwrap()
        );
        let first = port(0, &long);
        let second = port(1, &long);
        let price = |p: &PartialFlowPort| {
            let PartialFlowPort::Heap { root, .. } = p else {
                unreachable!()
            };
            partial_flow_port_logical_bytes(p).unwrap()
                + partial_flow_port_logical_bytes(root).unwrap()
        };
        let total = price(&first) + price(&second);
        for limit in [total - 1, total] {
            let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
            let mut budget = FixpointStateBudget::new(limit);
            let mut ports = PortTable::default();
            let (mut count, mut bytes) = (0, 0);
            intern_tracked_port(
                &mut ports,
                &mut count,
                &mut bytes,
                first.clone(),
                &mut budget,
                &traversal,
            )
            .unwrap();
            let result = intern_tracked_port(
                &mut ports,
                &mut count,
                &mut bytes,
                second.clone(),
                &mut budget,
                &traversal,
            );
            assert_eq!(result.is_ok(), limit == total);
            assert_eq!(budget.current.setup, bytes);
            if result.is_ok() {
                assert_eq!(bytes, total);
                assert_eq!(
                    ports
                        .into_ports()
                        .iter()
                        .map(|p| partial_flow_port_logical_bytes(p).unwrap())
                        .sum::<usize>(),
                    bytes
                );
            }
        }
    }

    #[test]
    fn existing_port_is_free_at_cap_and_new_port_refuses_before_interning() {
        let existing = PartialFlowPort::Heap {
            root: Box::new(PartialFlowPort::CallArgument {
                call: CallSiteId::new(0),
                ordinal: 0,
            }),
            selectors: vec![HeapSelector::Property("long-property".into())].into_boxed_slice(),
            tail: AccessPathTail::Exact,
        };
        let PartialFlowPort::Heap { root, .. } = &existing else {
            unreachable!()
        };
        let limit = partial_flow_port_logical_bytes(&existing).unwrap()
            + partial_flow_port_logical_bytes(root).unwrap();
        let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        let mut budget = FixpointStateBudget::new(limit);
        let mut ports = PortTable::default();
        let (mut count, mut bytes) = (0, 0);
        let id = intern_tracked_port(
            &mut ports,
            &mut count,
            &mut bytes,
            existing.clone(),
            &mut budget,
            &traversal,
        )
        .unwrap();
        assert_eq!(budget.current_total(), limit);
        let repeated = intern_tracked_port(
            &mut ports,
            &mut count,
            &mut bytes,
            existing,
            &mut budget,
            &traversal,
        )
        .unwrap();
        assert_eq!(id, repeated);
        assert_eq!(budget.current_total(), limit);
        assert_eq!(bytes, limit);
        assert_eq!(count, 2);
        let new_port = PartialFlowPort::Parameter { ordinal: 7 };
        assert!(
            intern_tracked_port(
                &mut ports,
                &mut count,
                &mut bytes,
                new_port.clone(),
                &mut budget,
                &traversal
            )
            .is_err()
        );
        assert!(traversal.work().exhausted);
        assert!(!ports.contains(&new_port));
        assert_eq!(count, 2);
        assert_eq!(bytes, limit);
        assert_eq!(budget.current_total(), limit);
    }

    #[test]
    fn crossed_bitmap_reserve_covers_join_and_widen_at_boundary() {
        let calls = 64;
        let reserve = bitmap_scratch_bytes(calls).unwrap();
        let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        let mut budget = FixpointStateBudget::new(reserve - 1);
        assert!(budget.add_setup_bytes(reserve, &traversal).is_err());
        let traversal = SemanticExecutionBudget::for_fixpoint(MAX_PARTIAL_FLOW_FACT_VISITS);
        let mut budget = FixpointStateBudget::new(reserve);
        budget.add_setup_bytes(reserve, &traversal).unwrap();
        let left = Crossed {
            sets: Arc::from(
                (0..MAX_CROSSED_CLASSES)
                    .map(|i| {
                        vec![(1u64 << i) | if i % 2 == 0 { 1u64 << 63 } else { 0 }]
                            .into_boxed_slice()
                    })
                    .collect::<Vec<_>>(),
            ),
            widened: false,
        };
        let right = Crossed {
            sets: Arc::from(
                (MAX_CROSSED_CLASSES..2 * MAX_CROSSED_CLASSES)
                    .map(|i| vec![1u64 << i].into_boxed_slice())
                    .collect::<Vec<_>>(),
            ),
            widened: false,
        };
        let cross = left.cross(63);
        let joined = cross.join(&right).unwrap();
        assert!(joined.widened);
        assert_eq!(budget.current_total(), reserve);
        budget.sub_setup(reserve);
        assert_eq!(budget.current_total(), 0);
    }
}
