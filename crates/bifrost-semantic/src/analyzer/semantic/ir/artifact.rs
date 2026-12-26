use std::fmt;
use std::hash::{Hash, Hasher};
use std::mem::size_of;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_core::compact_graph::CompactRows;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use crate::analyzer::semantic::capabilities::SemanticCapabilities;

use crate::analyzer::semantic::ids::AllocationId;

use crate::analyzer::semantic::ids::BlockId;

use crate::analyzer::semantic::ids::CallSiteId;
use crate::analyzer::semantic::ids::SourceAnchor;

use crate::analyzer::semantic::ids::CaptureId;

use crate::analyzer::semantic::ids::ControlEdgeId;

use crate::analyzer::semantic::ids::EvidenceId;

use crate::analyzer::semantic::ids::GuardId;

use crate::analyzer::semantic::ids::MemoryLocationId;

use crate::analyzer::semantic::ids::ProcedureId;

use crate::analyzer::semantic::ids::ProgramPointId;

use crate::analyzer::semantic::ids::SemanticArtifactKey;

use crate::analyzer::semantic::ids::SemanticDigestHasher as MaterializationFingerprintHasher;

use crate::analyzer::semantic::ids::SemanticGapId;

use crate::analyzer::semantic::ids::SemanticLocator;

use crate::analyzer::semantic::ids::SourceMappingId;

use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::semantic::ids::StructuralNodeIdentity;

use crate::analyzer::semantic::ids::SwitchFactId;

use crate::analyzer::semantic::ids::ValueId;

use crate::analyzer::semantic::provider::SemanticBudget;

use crate::analyzer::semantic::provider::SemanticBudgetExceeded;

use crate::analyzer::semantic::provider::LiveInvocationCoverage;
use crate::analyzer::semantic::provider::SemanticWork;

use crate::analyzer::semantic::ir::model::*;

use crate::analyzer::semantic::ir::validation::find_boundaries;

use crate::analyzer::semantic::ir::validation::measure_artifact_work;

use crate::analyzer::semantic::ir::validation::validate_artifact;

/// Workspace-relative paths whose artifacts the validator rejects, for tests
/// that need a file-level rejection without relying on a lowering defect that
/// will later be fixed (#12571).
#[cfg(any(test, feature = "test-support"))]
static REJECTED_ARTIFACT_PATHS_FOR_TEST: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
thread_local! {
    static FAIL_CONTROL_FLOW_FREEZE_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Keeps one path's artifacts rejected until it is dropped.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct ArtifactRejectionForTest(String);

#[cfg(any(test, feature = "test-support"))]
impl Drop for ArtifactRejectionForTest {
    fn drop(&mut self) {
        let mut paths = REJECTED_ARTIFACT_PATHS_FOR_TEST
            .lock()
            .expect("rejected artifact paths mutex poisoned");
        let index = paths
            .iter()
            .position(|path| path == &self.0)
            .expect("a registered rejection stays registered until dropped");
        paths.remove(index);
    }
}

/// Reject every artifact built for the workspace-relative `path` with a
/// `GapContract` error, as the validator rejects an artifact whose gap
/// records break the contract. Use a path no other test uses: the registry is
/// process-wide.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reject_artifacts_at_path_for_test(path: &str) -> ArtifactRejectionForTest {
    REJECTED_ARTIFACT_PATHS_FOR_TEST
        .lock()
        .expect("rejected artifact paths mutex poisoned")
        .push(path.to_owned());
    ArtifactRejectionForTest(path.to_owned())
}

#[cfg(any(test, feature = "test-support"))]
fn reject_registered_artifact(key: &SemanticArtifactKey) -> Result<(), SemanticArtifactBuildError> {
    if REJECTED_ARTIFACT_PATHS_FOR_TEST
        .lock()
        .expect("rejected artifact paths mutex poisoned")
        .iter()
        .any(|path| path == key.path().as_str())
    {
        return Err(SemanticArtifactBuildError::Invalid(
            SemanticIrError::artifact(
                SemanticIrErrorKind::GapContract,
                "artifact rejected by the test registry",
            ),
        ));
    }
    Ok(())
}

/// Failure to validate or fit a semantic artifact into its retained-work
/// budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticArtifactBuildError {
    Cancelled,
    Invalid(SemanticIrError),
    ExceededBudget(SemanticBudgetExceeded),
    IndexOverflow(SemanticIrError),
    Memory(brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded),
}

impl SemanticArtifactBuildError {
    pub const fn invalid_ir(&self) -> Option<&SemanticIrError> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::Cancelled
            | Self::ExceededBudget(_)
            | Self::IndexOverflow(_)
            | Self::Memory(_) => None,
        }
    }

    pub const fn budget_exceeded(&self) -> Option<SemanticBudgetExceeded> {
        match self {
            Self::Invalid(_) | Self::IndexOverflow(_) | Self::Cancelled | Self::Memory(_) => None,
            Self::ExceededBudget(error) => Some(*error),
        }
    }
}

impl From<SemanticIrError> for SemanticArtifactBuildError {
    fn from(error: SemanticIrError) -> Self {
        if error.kind() == SemanticIrErrorKind::Cancelled {
            Self::Cancelled
        } else if error.kind() == SemanticIrErrorKind::ResourceLimit {
            Self::IndexOverflow(error)
        } else {
            Self::Invalid(error)
        }
    }
}

impl From<SemanticBudgetExceeded> for SemanticArtifactBuildError {
    fn from(error: SemanticBudgetExceeded) -> Self {
        Self::ExceededBudget(error)
    }
}

impl From<brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    for SemanticArtifactBuildError
{
    fn from(error: brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded) -> Self {
        Self::Memory(error)
    }
}

impl fmt::Display for SemanticArtifactBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("semantic publication cancelled"),
            Self::Invalid(error) | Self::IndexOverflow(error) => error.fmt(formatter),
            Self::ExceededBudget(error) => error.fmt(formatter),
            Self::Memory(error) => {
                write!(formatter, "semantic execution memory exceeded: {error:?}")
            }
        }
    }
}

impl std::error::Error for SemanticArtifactBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Cancelled => None,
            Self::Invalid(error) | Self::IndexOverflow(error) => Some(error),
            Self::ExceededBudget(error) => Some(error),
            Self::Memory(_) => None,
        }
    }
}
/// Immutable intraprocedural control-flow topology.
///
/// Edge IDs are procedure-local indices into one canonical rich-edge table.
/// Outgoing rows are contiguous ranges in that source-sorted table, while
/// incoming rows retain edge IDs so both directions share the same payload.
#[derive(Debug, Clone)]
pub struct ControlFlowGraph {
    edges: Box<[ControlEdge]>,
    outgoing_row_offsets: Box<[u32]>,
    incoming: CompactRows<ControlEdgeId>,
}

impl ControlFlowGraph {
    fn try_from_edges(
        procedure: ProcedureId,
        point_count: usize,
        mut edges: Vec<ControlEdge>,
    ) -> Result<Self, SemanticIrError> {
        #[cfg(test)]
        if FAIL_CONTROL_FLOW_FREEZE_FOR_TEST.with(|fail| fail.replace(false)) {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::ResourceLimit,
                "injected control-flow freeze failure",
            ));
        }
        let edge_count = u32::try_from(edges.len()).map_err(|_| {
            SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::ResourceLimit,
                format!(
                    "control-edge count {} cannot be represented by compact u32 row offsets",
                    edges.len()
                ),
            )
        })?;
        for edge in &edges {
            if edge.source_point.index() >= point_count || edge.target_point.index() >= point_count
            {
                return Err(SemanticIrError::procedure(
                    procedure,
                    SemanticIrErrorKind::ControlFlowContract,
                    format!(
                        "{} edge {} -> {} cannot be frozen for {point_count} program points",
                        edge.kind.label(),
                        edge.source_point,
                        edge.target_point
                    ),
                ));
            }
        }

        edges.sort_unstable_by_key(control_edge_sort_key);

        let row_capacity = point_count.checked_add(1).ok_or_else(|| {
            SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::ResourceLimit,
                "control-flow row count overflows usize",
            )
        })?;
        let mut outgoing_row_offsets = Vec::with_capacity(row_capacity);
        outgoing_row_offsets.push(0);
        let mut cursor = 0usize;
        for source in 0..point_count {
            while cursor < edges.len() && edges[cursor].source_point.index() == source {
                cursor += 1;
            }
            outgoing_row_offsets.push(u32::try_from(cursor).map_err(|_| {
                SemanticIrError::procedure(
                    procedure,
                    SemanticIrErrorKind::ResourceLimit,
                    "control-flow outgoing offset does not fit in u32",
                )
            })?);
        }
        if cursor != edges.len() {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::ControlFlowContract,
                "canonical control-edge table contains an out-of-range source row",
            ));
        }

        let mut incoming_counts = vec![0_u32; point_count];
        for edge in &edges {
            let count = &mut incoming_counts[edge.target_point.index()];
            *count = count.checked_add(1).ok_or_else(|| {
                SemanticIrError::procedure(
                    procedure,
                    SemanticIrErrorKind::ResourceLimit,
                    format!(
                        "incoming edge count for program point {} does not fit in u32",
                        edge.target_point
                    ),
                )
            })?;
        }
        let mut incoming_offsets = Vec::with_capacity(row_capacity);
        incoming_offsets.push(0);
        let mut incoming_total = 0_u32;
        for count in incoming_counts {
            incoming_total = incoming_total.checked_add(count).ok_or_else(|| {
                SemanticIrError::procedure(
                    procedure,
                    SemanticIrErrorKind::ResourceLimit,
                    "control-flow incoming offsets do not fit in u32",
                )
            })?;
            incoming_offsets.push(incoming_total);
        }
        debug_assert_eq!(incoming_total, edge_count);

        let mut incoming_cursors = incoming_offsets[..point_count].to_vec();
        let mut incoming_edge_ids = vec![ControlEdgeId::default(); edges.len()];
        for (index, edge) in edges.iter().enumerate() {
            let target = edge.target_point.index();
            let destination = incoming_cursors[target] as usize;
            incoming_edge_ids[destination] =
                ControlEdgeId::try_from_index(index).map_err(|error| {
                    SemanticIrError::procedure(
                        procedure,
                        SemanticIrErrorKind::ResourceLimit,
                        error.to_string(),
                    )
                })?;
            incoming_cursors[target] = incoming_cursors[target]
                .checked_add(1)
                .expect("validated incoming edge count cannot overflow");
        }

        Self::try_from_parts(
            procedure,
            point_count,
            edges,
            outgoing_row_offsets,
            incoming_offsets,
            incoming_edge_ids,
        )
    }

    #[doc(hidden)]
    pub fn try_from_parts(
        procedure: ProcedureId,
        point_count: usize,
        edges: Vec<ControlEdge>,
        outgoing_row_offsets: Vec<u32>,
        incoming_offsets: Vec<u32>,
        incoming_edge_ids: Vec<ControlEdgeId>,
    ) -> Result<Self, SemanticIrError> {
        let incoming =
            CompactRows::try_from_parts(incoming_offsets, incoming_edge_ids).map_err(|detail| {
                SemanticIrError::procedure(
                    procedure,
                    SemanticIrErrorKind::ControlFlowContract,
                    format!("invalid incoming control-flow rows: {detail}"),
                )
            })?;
        let graph = Self {
            edges: edges.into_boxed_slice(),
            outgoing_row_offsets: outgoing_row_offsets.into_boxed_slice(),
            incoming,
        };
        graph.validate(procedure, point_count)?;
        Ok(graph)
    }

    fn validate(&self, procedure: ProcedureId, point_count: usize) -> Result<(), SemanticIrError> {
        let expected_offset_count = point_count.checked_add(1).ok_or_else(|| {
            SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::ResourceLimit,
                "control-flow row count overflows usize",
            )
        })?;
        if self.outgoing_row_offsets.len() != expected_offset_count
            || self.outgoing_row_offsets.first().copied() != Some(0)
            || self
                .outgoing_row_offsets
                .last()
                .copied()
                .map(|offset| offset as usize)
                != Some(self.edges.len())
            || !self
                .outgoing_row_offsets
                .windows(2)
                .all(|pair| pair[0] <= pair[1])
        {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::ControlFlowContract,
                "outgoing control-flow row offsets are not a complete monotonic edge partition",
            ));
        }
        if self.incoming.rows() != point_count {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::ControlFlowContract,
                format!(
                    "incoming control-flow row count {} does not match {point_count} program points",
                    self.incoming.rows()
                ),
            ));
        }
        if self
            .edges
            .windows(2)
            .any(|pair| control_edge_sort_key(&pair[0]) > control_edge_sort_key(&pair[1]))
        {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::ControlFlowContract,
                "control-edge table is not in canonical order",
            ));
        }
        if self.edges.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::DuplicateEdge,
                "control-edge table contains an exact duplicate rich edge",
            ));
        }

        for point in 0..point_count {
            let start = self.outgoing_row_offsets[point] as usize;
            let end = self.outgoing_row_offsets[point + 1] as usize;
            for edge in &self.edges[start..end] {
                if edge.source_point.index() != point {
                    return Err(SemanticIrError::procedure(
                        procedure,
                        SemanticIrErrorKind::ControlFlowContract,
                        format!(
                            "outgoing row {point} contains edge {} -> {} owned by source row {}",
                            edge.source_point, edge.target_point, edge.source_point
                        ),
                    ));
                }
                if edge.target_point.index() >= point_count {
                    return Err(SemanticIrError::procedure(
                        procedure,
                        SemanticIrErrorKind::ControlFlowContract,
                        format!(
                            "edge {} -> {} has an out-of-range target",
                            edge.source_point, edge.target_point
                        ),
                    ));
                }
            }
        }

        let mut incoming_seen = vec![false; self.edges.len()];
        for point in 0..point_count {
            let incoming_row = self.incoming.row(point);
            if incoming_row.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(SemanticIrError::procedure(
                    procedure,
                    SemanticIrErrorKind::ControlFlowContract,
                    format!(
                        "incoming row {point} is not in canonical increasing control-edge order"
                    ),
                ));
            }
            for edge_id in incoming_row {
                let Some(edge) = self.edges.get(edge_id.index()) else {
                    return Err(SemanticIrError::procedure(
                        procedure,
                        SemanticIrErrorKind::ControlFlowContract,
                        format!("incoming row {point} references out-of-range edge {edge_id}"),
                    ));
                };
                if incoming_seen[edge_id.index()] {
                    return Err(SemanticIrError::procedure(
                        procedure,
                        SemanticIrErrorKind::ControlFlowContract,
                        format!("incoming rows reference edge {edge_id} more than once"),
                    ));
                }
                incoming_seen[edge_id.index()] = true;
                if edge.target_point.index() != point {
                    return Err(SemanticIrError::procedure(
                        procedure,
                        SemanticIrErrorKind::ControlFlowContract,
                        format!(
                            "incoming row {point} references edge {edge_id} targeting {}",
                            edge.target_point
                        ),
                    ));
                }
            }
        }
        if let Some(missing) = incoming_seen.iter().position(|seen| !seen) {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::ControlFlowContract,
                format!("incoming rows do not reference edge {missing}"),
            ));
        }
        Ok(())
    }

    pub fn edges(&self) -> &[ControlEdge] {
        &self.edges
    }

    pub fn edge(&self, id: ControlEdgeId) -> Option<&ControlEdge> {
        self.edges.get(id.index())
    }

    pub fn successor_edges(
        &self,
        point: ProgramPointId,
    ) -> impl ExactSizeIterator<Item = (ControlEdgeId, &ControlEdge)> + '_ {
        self.successor_edges_bidirectional(point)
    }

    pub(crate) fn successor_edges_bidirectional(
        &self,
        point: ProgramPointId,
    ) -> impl DoubleEndedIterator<Item = (ControlEdgeId, &ControlEdge)> + ExactSizeIterator + '_
    {
        let point = point.index();
        assert!(
            point < self.incoming.rows(),
            "program point {point} is outside this control-flow graph"
        );
        let start = self.outgoing_row_offsets[point] as usize;
        let end = self.outgoing_row_offsets[point + 1] as usize;
        self.edges[start..end]
            .iter()
            .enumerate()
            .map(move |(offset, edge)| {
                let id = ControlEdgeId::try_from_index(start + offset)
                    .expect("validated control-edge index fits in u32");
                (id, edge)
            })
    }

    pub fn predecessor_edges(
        &self,
        point: ProgramPointId,
    ) -> impl ExactSizeIterator<Item = (ControlEdgeId, &ControlEdge)> + '_ {
        self.predecessor_edges_bidirectional(point)
    }

    pub(crate) fn predecessor_edges_bidirectional(
        &self,
        point: ProgramPointId,
    ) -> impl DoubleEndedIterator<Item = (ControlEdgeId, &ControlEdge)> + ExactSizeIterator + '_
    {
        let point = point.index();
        assert!(
            point < self.incoming.rows(),
            "program point {point} is outside this control-flow graph"
        );
        let edge_ids = self.incoming.row(point);
        edge_ids.iter().copied().map(|id| {
            let edge = &self.edges[id.index()];
            (id, edge)
        })
    }
}

fn control_edge_sort_key(
    edge: &ControlEdge,
) -> (
    ProgramPointId,
    &'static str,
    ProgramPointId,
    SourceMappingId,
    EvidenceId,
) {
    (
        edge.source_point,
        edge.kind.label(),
        edge.target_point,
        edge.source,
        edge.evidence,
    )
}
/// One normalized decision-point condition, frozen against its own procedure.
///
/// This is [`GuardFactParts`] after the canonical control-edge table exists:
/// each declared arm is resolved to the [`ControlEdgeId`] a `control_edge` row
/// publishes, so a consumer joins a guard to its successors by id equality. An
/// arm stays `None` when the lowerer emitted no edge for it, which is the
/// ordinary shape of a folded constant condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuardFact {
    pub id: GuardId,
    pub point: ProgramPointId,
    pub subject: Option<ValueId>,
    pub predicate: GuardPredicate,
    pub true_edge: Option<ControlEdgeId>,
    pub false_edge: Option<ControlEdgeId>,
    pub source: SourceMappingId,
    pub evidence: EvidenceId,
}

impl GuardFact {
    /// The arm the predicate proves cannot execute, when it proves one.
    ///
    /// A constant-true condition never takes its false arm and a constant-false
    /// one never takes its true arm. The answer is `None` both when the
    /// predicate proves no constant and when the infeasible arm carries no edge
    /// because lowering already folded it away -- in the second case there is
    /// nothing left to exclude.
    pub const fn infeasible_edge(&self) -> Option<ControlEdgeId> {
        match self.predicate.constant_value() {
            Some(true) => self.false_edge,
            Some(false) => self.true_edge,
            None => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SwitchCaseFact {
    pub value: ValueId,
    pub edge: ControlEdgeId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SwitchFact {
    pub id: SwitchFactId,
    pub kind: SwitchFactKind,
    pub point: ProgramPointId,
    pub selector: Option<ValueId>,
    pub selector_domain: SwitchSelectorDomain,
    pub cases: Box<[SwitchCaseFact]>,
    pub default_edge: Option<ControlEdgeId>,
    pub default_present: bool,
    pub source: SourceMappingId,
    pub evidence: EvidenceId,
}

const PROCEDURE_MATERIALIZATION_ID_DOMAIN: &[u8] = b"bifrost-semantic-procedure-materialization-v1";
const ARTIFACT_MATERIALIZATION_ID_DOMAIN: &[u8] = b"bifrost-semantic-artifact-materialization-v1";

/// Process-stable identity for one exact frozen procedure row set.
///
/// This includes the owning procedure's artifact-local ID and all frozen row
/// fields, including cross-procedure references. It deliberately fails closed
/// when a partial artifact shifts dense IDs instead of claiming that those
/// references have been canonicalized. Derived indexes are excluded because
/// their complete inputs are included and their construction is deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ProcedureMaterializationId(StableDigest);

/// Identity for the complete proof-relevant contents of one semantic artifact.
///
/// [`SemanticArtifactKey`] identifies the source and lowering inputs, but one
/// key can still have multiple partial materializations. This digest adds the
/// exact capability table and ordered frozen procedure identities, so a dense
/// procedure-local row ID is used only after the complete materialization that
/// assigned it has been reconstructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemanticArtifactMaterializationId(StableDigest);

impl SemanticArtifactMaterializationId {
    /// The exact frozen artifact-content identity.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Display for SemanticArtifactMaterializationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

// A clone receives fresh derived state, even if a future owner changes its IR.
#[derive(Debug, Default)]
struct CallableSelectionDominance(
    std::sync::OnceLock<Option<crate::analyzer::semantic::cfg_algorithms::CompactDominators>>,
);

impl Clone for CallableSelectionDominance {
    fn clone(&self) -> Self {
        Self::default()
    }
}

// These cells live only as long as this immutable ProcedureSemantics value.
// There is no cross-request registry; clones start with empty derived state.
#[derive(Debug, Default)]
struct CallGapDerived {
    scopes: std::sync::OnceLock<CallGapScopes>,
    abort_user_code: std::sync::OnceLock<bool>,
}

impl Clone for CallGapDerived {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Row sizes of the five slices of [`CallGapScopes`], in the order of
/// [`call_gap_slice`].
const CALL_GAP_SLICE_ROW_BYTES: [usize; 5] = [
    size_of::<usize>(),
    size_of::<(ProgramPointId, usize)>(),
    size_of::<(ValueId, usize)>(),
    size_of::<(CallSiteId, usize)>(),
    size_of::<usize>(),
];

/// The slice of the call-gap index that holds a gap of this subject, matching
/// the index builder in `call_gap_candidates`.
fn call_gap_slice(subject: &SemanticGapSubject) -> Option<usize> {
    match subject {
        SemanticGapSubject::Procedure
        | SemanticGapSubject::FutureConstruction
        | SemanticGapSubject::FutureActivation => Some(0),
        SemanticGapSubject::Point => Some(1),
        SemanticGapSubject::Value(_) => Some(2),
        SemanticGapSubject::CallSite(_) | SemanticGapSubject::CallContinuation { .. } => Some(3),
        SemanticGapSubject::CleanupOwners(_) => Some(4),
        SemanticGapSubject::MemoryLocation(_)
        | SemanticGapSubject::Capture(_)
        | SemanticGapSubject::AsyncContinuation { .. } => None,
    }
}

#[derive(Debug)]
struct CallGapScopes {
    procedure: Box<[usize]>,
    points: Box<[(ProgramPointId, usize)]>,
    values: Box<[(ValueId, usize)]>,
    calls: Box<[(CallSiteId, usize)]>,
    /// Gaps whose subject is a cleanup-owner segment. Their members need a
    /// membership test, so they cannot sit in the value index.
    cleanup_owners: Box<[usize]>,
}

/// One isolated body and the authority its query owner must admit.
/// Executable evidence lives in the query receipt, never in the artifact.
#[derive(Debug)]
struct GuardedProcedureBody {
    semantics: ProcedureSemantics,
    authority: GuardedProcedureAuthority,
}

#[derive(Debug, Clone)]
enum GuardedProcedureAuthority {
    Macro(Box<[CandidateRecord]>),
    /// Lexical absence obligations and their proofs belong to the acquiring entry.
    LexicalOwnership,
    Executable,
}

const MANY_STRUCTURAL_READERS: u32 = u32::MAX;

/// One validated executable body's rows and derived-index cells.
///
/// Immutable and shared: an artifact's base procedure and a guarded candidate
/// child's copy of the same procedure hold the same `Arc<ProcedureBody>`, so
/// attaching an alternate never copies base rows. A body is reachable only
/// through the `ArtifactBase` container (or a clone of a `ProcedureSemantics`
/// taken from one) and every artifact that hands out such a clone also holds
/// that container, so the container's charge outlives every reachable body.
#[doc(hidden)]
#[derive(Debug)]
pub struct ProcedureBody {
    callable_selection_dominance: CallableSelectionDominance,
    call_gap_derived: CallGapDerived,
    /// Retained-byte weights of the rows and of the derived indexes. The body
    /// is immutable and shared, so each is computed once, however many
    /// artifacts or ownership projections weigh the same body.
    rows_weight: std::sync::OnceLock<u64>,
    index_weight: std::sync::OnceLock<u64>,
    /// Per value: 0 when no structural row reads it, the reading point's
    /// index plus one when exactly one point reads it once, and
    /// `MANY_STRUCTURAL_READERS` otherwise.
    used_values: std::sync::OnceLock<Box<[u32]>>,
    has_indexed_return: bool,
    declared_result_classes: Option<Box<[StaticTypeClass]>>,
    go_predeclared_builtin_assumptions: Box<[GoPredeclaredBuiltin]>,
    id: ProcedureId,
    materialization_id: ProcedureMaterializationId,
    locator: SemanticLocator,
    source_range_holes: Box<[crate::analyzer::semantic::SourceSpan]>,
    lexical_parent: Option<ProcedureId>,
    kind: ProcedureKind,
    properties: ProcedureProperties,
    source: SourceMappingId,
    evidence: EvidenceId,
    values: Box<[SemanticValue]>,
    /// Structural ordinals for non-parameter values that share one source
    /// locator and semantic role. Most syntax sites mint one value per role,
    /// so the sparse payload is empty in the common case.
    value_identity_ordinals: Box<[(ValueId, u32)]>,
    allocations: Box<[AllocationSite]>,
    memory_locations: Box<[MemoryLocation]>,
    /// Sparse, non-row metadata. Keeping this behind the existing optional
    /// allocation avoids growing every procedure body for the live proof.
    metadata: Option<Box<ProcedureBodyMetadata>>,
    captures: Box<[CaptureBinding]>,
    call_sites: Box<[SemanticCallSite]>,
    call_phase_points: CallPhasePointIndex,
    call_result_sites: CallResultSiteIndex,
    source_mappings: Box<[SourceMapping]>,
    statement_entries: Box<[StatementEntrySite]>,
    program_point_sources: Box<[ProgramPointSourceSite]>,
    loop_sites: Box<[LoopSite]>,
    cleanup_chains: super::CleanupChains,
    drops: Box<[DropFact]>,
    move_outs: Box<[MoveOutFact]>,
    scope_ends: Box<[ScopeEndFact]>,
    pointer_origins: Box<[PointerOrigin]>,
    pointer_aliases: Box<[PointerAlias]>,
    pointer_accesses: Box<[PointerAccess]>,
    pointer_invalidations: Box<[PointerInvalidation]>,
    incomplete_facts: Box<[SemanticIncompleteFact]>,
    receiver_type_facts: Box<[CallReceiverTypeFact]>,
    guarded_pattern_projections: Box<[GuardedPatternProjection]>,
    evidence_rows: Box<[Evidence]>,
    gaps: Box<[SemanticGap]>,
    blocks: Box<[BasicBlock]>,
    points: Box<[ProgramPoint]>,
    guard_facts: Box<[GuardFact]>,
    switch_facts: Box<[SwitchFact]>,
    cfg: ControlFlowGraph,
    entry_point: ProgramPointId,
    normal_exit_point: ProgramPointId,
    exceptional_exit_point: ProgramPointId,
}

/// Metadata allocated only for procedures that carry occurrence certificates
/// or a validated live-source coverage proof.
#[derive(Debug)]
struct ProcedureBodyMetadata {
    occurrence: Option<ProcedureOccurrenceMetadata>,
    live_invocation_coverage: Option<Box<LiveInvocationCoverage>>,
}

impl ProcedureBodyMetadata {
    fn new(
        occurrence: Option<ProcedureOccurrenceMetadata>,
        live_invocation_coverage: Option<Box<LiveInvocationCoverage>>,
    ) -> Option<Box<Self>> {
        (occurrence.is_some() || live_invocation_coverage.is_some()).then(|| {
            Box::new(Self {
                occurrence,
                live_invocation_coverage,
            })
        })
    }

    fn occurrence(&self) -> Option<&ProcedureOccurrenceMetadata> {
        self.occurrence.as_ref()
    }

    fn live_invocation_coverage(&self) -> Option<&LiveInvocationCoverage> {
        self.live_invocation_coverage.as_deref()
    }
}

/// Identity retained when a procedure body cannot be frozen.
#[derive(Debug, Clone)]
pub struct ProcedureHeader {
    pub id: ProcedureId,
    pub locator: SemanticLocator,
    pub lexical_parent: Option<ProcedureId>,
    pub kind: ProcedureKind,
    pub properties: ProcedureProperties,
    /// Independently certified upper bound for every call in this slot.
    pub call_coverage_bound: Option<crate::analyzer::semantic::SourceSpan>,
    /// Producer holes independently checked against every base and alternate call.
    pub call_coverage_holes: Box<[crate::analyzer::semantic::SourceSpan]>,
}

/// The first failure of a procedure or of its capture dependency.
#[derive(Debug, Clone)]
pub struct ProcedureUnavailable {
    pub failure: Arc<SemanticIrError>,
    pub via: Option<ProcedureId>,
}

impl ProcedureUnavailable {
    /// Stable, bounded content reason for an unavailable source-call owner.
    pub fn source_call_evidence_gap(&self, header: &ProcedureHeader) -> String {
        use brokk_bifrost_core::bounded_output::BoundedProse;
        let locator = BoundedProse::format_reserving(3072, format_args!("{:?}", header.locator));
        let origin = BoundedProse::format_reserving(
            3072,
            format_args!("{:?}", self.failure.source_locator()),
        );
        let detail =
            BoundedProse::format_reserving(3072, format_args!("{}", self.failure.detail()));
        format!(
            "unavailable procedure {}; origin {}; kind {}; via {:?}; detail {}",
            locator,
            origin,
            self.failure.kind().label(),
            self.via,
            detail,
        )
    }
}

/// Dense artifact slot; its position is the procedure ID even if unavailable.
#[derive(Debug)]
pub enum ProcedureSlot {
    Available(ProcedureSemantics),
    Unavailable(Box<UnavailableProcedure>),
}

#[derive(Debug)]
pub struct UnavailableProcedure {
    pub header: ProcedureHeader,
    pub cause: ProcedureUnavailable,
}

const _: () = assert!(size_of::<ProcedureSlot>() <= size_of::<ProcedureSemantics>());

/// Lookup distinguishes an absent ID from an unavailable body.
pub enum ProcedureLookup<'a> {
    Available(ProcedureHandle),
    Unavailable(&'a ProcedureHeader, &'a ProcedureUnavailable),
    Missing,
}

/// An artifact that may have unavailable slots and cannot be published.
/// Convert it to a `SemanticArtifact` only after checking every slot.
#[derive(Debug)]
pub struct ContainedSemanticArtifact(SemanticArtifact);

/// Parts admitted from fresh lowering, never from stored rows. Production has
/// no minting path until the publication gate is lifted in #13314 PR 3.
pub struct FreshProcedureParts(Vec<ProcedureSemanticsParts>);

/// One indexed source-call candidate set, including unavailable owners.
pub struct SourceCallCandidates<'a> {
    artifact: &'a SemanticArtifact,
    procedures: Vec<ProcedureId>,
    unavailable_work: SemanticWork,
}

impl SourceCallCandidates<'_> {
    pub fn procedures(&self) -> &[ProcedureId] {
        &self.procedures
    }

    pub fn unavailable(&self) -> impl Iterator<Item = (&ProcedureHeader, &ProcedureUnavailable)> {
        self.artifact
            .unavailable_source_call_candidates(&self.procedures)
    }

    pub fn unavailable_work(&self) -> SemanticWork {
        self.unavailable_work
    }
}

#[cfg(test)]
impl FreshProcedureParts {
    fn fixture(parts: Vec<ProcedureSemanticsParts>) -> Self {
        Self(parts)
    }
}

/// Borrowed lookup cannot expose a publishable artifact through a handle.
pub enum ContainedProcedureLookup<'a> {
    Available(&'a ProcedureSemantics),
    Unavailable(&'a ProcedureHeader, &'a ProcedureUnavailable),
    Missing,
}

impl ContainedSemanticArtifact {
    pub fn lookup(&self, id: ProcedureId) -> ContainedProcedureLookup<'_> {
        match self.0.slot_base().procedures.get(id.index()) {
            Some(ProcedureSlot::Available(body)) => ContainedProcedureLookup::Available(body),
            Some(ProcedureSlot::Unavailable(unavailable)) => {
                ContainedProcedureLookup::Unavailable(&unavailable.header, &unavailable.cause)
            }
            None => ContainedProcedureLookup::Missing,
        }
    }

    pub fn unavailable_slots(
        &self,
    ) -> impl Iterator<Item = (&ProcedureHeader, &ProcedureUnavailable)> {
        self.0.unavailable_slots()
    }

    pub fn slot_count(&self) -> usize {
        self.0.slot_count()
    }

    pub fn require_fully_available(self) -> Result<SemanticArtifact, SemanticIrError> {
        self.0.require_fully_available()
    }
}

/// One validated executable body: shared rows plus the guarded alternate this
/// particular artifact attaches to them, if any.
///
/// Deliberately not `Clone`: the rows are an `Arc<ProcedureBody>` whose bytes
/// are charged with the `ArtifactBase` that holds them, so a copy that kept the
/// rows alive after that container dropped would hold uncharged memory. Only
/// this module copies the handle (`with_guarded_alternate`), inside an artifact
/// that holds the container; a caller that needs an owned copy of the rows
/// builds one from parts.
#[derive(Debug)]
pub struct ProcedureSemantics {
    body: Arc<ProcedureBody>,
    guarded_alternate: Option<Box<GuardedProcedureBody>>,
}

impl std::ops::Deref for ProcedureSemantics {
    type Target = ProcedureBody;
    fn deref(&self) -> &ProcedureBody {
        &self.body
    }
}

/// One `Arc<ProcedureBody>` allocation: the body and the Arc's two counters.
pub(crate) const PROCEDURE_BODY_ALLOCATION_BYTES: usize =
    size_of::<ProcedureBody>() + 2 * size_of::<usize>();

impl ProcedureSemantics {
    /// Isolated candidate lowering; callers must never substitute it without admission.
    /// Dedicated alternate projection keeps this interpretation separate from base handles.
    pub fn candidate_macro_alternate(&self) -> Option<(&ProcedureSemantics, &[CandidateRecord])> {
        let alternate = self.guarded_alternate.as_deref()?;
        match &alternate.authority {
            GuardedProcedureAuthority::Macro(sites) => Some((&alternate.semantics, sites)),
            GuardedProcedureAuthority::LexicalOwnership | GuardedProcedureAuthority::Executable => {
                None
            }
        }
    }

    /// Identity of the isolated alternate parts; base-only changes do not affect it.
    #[doc(hidden)]
    pub fn candidate_macro_alternate_materialization_id(&self) -> Option<StableDigest> {
        self.candidate_macro_alternate()
            .map(|(alternate, _)| alternate.parts_materialization_id())
    }

    /// A non-macro ownership view. Admission and optional observations live in
    /// the same acquiring entry as the selected handle, never in native rows.
    #[doc(hidden)]
    pub fn lexical_ownership_alternate(&self) -> Option<&ProcedureSemantics> {
        let alternate = self.guarded_alternate.as_deref()?;
        match alternate.authority {
            GuardedProcedureAuthority::LexicalOwnership => Some(&alternate.semantics),
            GuardedProcedureAuthority::Macro(_) | GuardedProcedureAuthority::Executable => None,
        }
    }

    /// Frozen guarded contents, for representation accounting only. This is
    /// not an executable selection and supplies no admission authority.
    #[doc(hidden)]
    pub fn guarded_alternate(&self) -> Option<&ProcedureSemantics> {
        self.guarded_alternate
            .as_deref()
            .map(|body| &body.semantics)
    }

    /// Whether both handles name the same body allocation, which is then
    /// charged once however many procedure wrappers share it.
    #[doc(hidden)]
    pub fn shares_body_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.body, &other.body)
    }

    #[doc(hidden)]
    pub fn guarded_alternate_wrapper_bytes(&self) -> u64 {
        // The alternate's rows sit in their own `Arc<ProcedureBody>` allocation,
        // separate from the boxed wrapper that names them.
        self.guarded_alternate.as_ref().map_or(0, |_| {
            let heap = brokk_bifrost_core::allocation_size::conservative_heap_bytes;
            (heap(size_of::<GuardedProcedureBody>()) + heap(PROCEDURE_BODY_ALLOCATION_BYTES)) as u64
        })
    }

    /// An isolated body refined by executable refinement, requiring the owning
    /// query's recorded declaration proofs before it may execute.
    #[doc(hidden)]
    pub fn executable_alternate(&self) -> Option<&ProcedureSemantics> {
        let alternate = self.guarded_alternate.as_deref()?;
        match alternate.authority {
            GuardedProcedureAuthority::Executable => Some(&alternate.semantics),
            GuardedProcedureAuthority::Macro(_) | GuardedProcedureAuthority::LexicalOwnership => {
                None
            }
        }
    }

    /// The source anchor that locates a candidate's invocation in this
    /// alternate, for refusal evidence: the realizing call when there is one,
    /// otherwise the alternate source mapping at the record's anchor.
    pub fn candidate_source_anchor(&self, record: &CandidateRecord) -> SourceAnchor {
        if let CandidateRealization::RuntimeCall(call) = record.realization {
            let call = self.call_site(call).expect("validated candidate call");
            return self
                .source_mapping(call.source)
                .expect("validated call mapping")
                .locator
                .anchor();
        }
        self.source_mappings
            .iter()
            .map(|mapping| mapping.locator.anchor())
            .find(|anchor| CandidateAnchor::of(anchor.span()) == record.anchor)
            .expect("validated candidate anchor has an alternate source mapping")
    }

    fn try_from_parts(
        mut parts: ProcedureSemanticsParts,
        entry_point: ProgramPointId,
        normal_exit_point: ProgramPointId,
        exceptional_exit_point: ProgramPointId,
        live_source_coverage: bool,
    ) -> Result<Self, SemanticIrError> {
        let live_invocation_coverage = (live_source_coverage
            && LiveInvocationCoverage::candidate(&parts))
        .then(|| LiveInvocationCoverage::from_source_parts(&mut parts))
        .flatten();
        let guarded_alternate = parts
            .take_candidate_macro_alternate_parts()
            .map(|(parts, candidates)| {
                let boundaries = find_boundaries(&parts)?;
                Self::try_from_parts(
                    parts,
                    boundaries.entry,
                    boundaries.normal_exit,
                    boundaries.exceptional_exit,
                    false,
                )
                .map(|semantics| {
                    Box::new(GuardedProcedureBody {
                        semantics,
                        authority: GuardedProcedureAuthority::Macro(candidates),
                    })
                })
            })
            .transpose()?;
        let mut occurrence_metadata = parts.take_occurrence_metadata();
        if let Some(metadata) = &mut occurrence_metadata {
            metadata.shrink_to_fit();
        }
        let occurrence_metadata = occurrence_metadata.map(|metadata| *metadata);
        let metadata = ProcedureBodyMetadata::new(occurrence_metadata, live_invocation_coverage);
        let cfg =
            ControlFlowGraph::try_from_edges(parts.id, parts.points.len(), parts.control_edges)?;
        let guard_facts = freeze_guard_facts(&cfg, &parts.guard_facts);
        let switch_facts = freeze_switch_facts(&cfg, &parts.switch_facts);
        let (call_phase_points, call_result_sites) = index_call_phases(&parts.call_sites);
        let value_identity_ordinals =
            duplicate_value_ordinals(&parts.values, &parts.source_mappings)?;
        parts
            .go_predeclared_builtin_assumptions
            .sort_unstable_by_key(|builtin| builtin.name());
        parts.go_predeclared_builtin_assumptions.dedup();
        let mut semantics = ProcedureBody {
            callable_selection_dominance: CallableSelectionDominance::default(),
            call_gap_derived: CallGapDerived::default(),
            rows_weight: Default::default(),
            index_weight: Default::default(),
            used_values: Default::default(),
            has_indexed_return: parts
                .declared_result_classes
                .as_ref()
                .is_some_and(|classes| classes.len() >= 2)
                || parts.points.iter().any(|point| {
                    point.events.iter().any(|event| {
                        matches!(
                            event.effect,
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::IndexedReturn { .. },
                                ..
                            }
                        )
                    })
                }),
            id: parts.id,
            materialization_id: ProcedureMaterializationId(StableDigest::from_array([0; 32])),
            locator: parts.locator,
            declared_result_classes: parts.declared_result_classes,
            go_predeclared_builtin_assumptions: parts
                .go_predeclared_builtin_assumptions
                .into_boxed_slice(),
            source_range_holes: parts.source_range_holes.into_boxed_slice(),
            metadata,
            lexical_parent: parts.lexical_parent,
            kind: parts.kind,
            properties: parts.properties,
            source: parts.source,
            evidence: parts.evidence,
            values: parts.values.into_boxed_slice(),
            value_identity_ordinals,
            allocations: parts.allocations.into_boxed_slice(),
            memory_locations: parts.memory_locations.into_boxed_slice(),
            captures: parts.captures.into_boxed_slice(),
            call_sites: parts.call_sites.into_boxed_slice(),
            call_phase_points,
            call_result_sites,
            source_mappings: parts.source_mappings.into_boxed_slice(),
            statement_entries: parts.statement_entries.into_boxed_slice(),
            program_point_sources: parts.program_point_sources.into_boxed_slice(),
            loop_sites: parts.loop_sites.into_boxed_slice(),
            cleanup_chains: parts.cleanup_chains,
            drops: parts.drops.into_boxed_slice(),
            move_outs: parts.move_outs.into_boxed_slice(),
            scope_ends: parts.scope_ends.into_boxed_slice(),
            pointer_origins: parts.pointer_origins.into_boxed_slice(),
            pointer_aliases: parts.pointer_aliases.into_boxed_slice(),
            pointer_accesses: parts.pointer_accesses.into_boxed_slice(),
            pointer_invalidations: parts.pointer_invalidations.into_boxed_slice(),
            incomplete_facts: parts.incomplete_facts.into_boxed_slice(),
            receiver_type_facts: parts.receiver_type_facts.into_boxed_slice(),
            guarded_pattern_projections: parts.guarded_pattern_projections.into_boxed_slice(),
            evidence_rows: parts.evidence_rows.into_boxed_slice(),
            gaps: parts.gaps.into_boxed_slice(),
            blocks: parts.blocks.into_boxed_slice(),
            points: parts.points.into_boxed_slice(),
            guard_facts,
            switch_facts,
            cfg,
            entry_point,
            normal_exit_point,
            exceptional_exit_point,
        };
        semantics.materialization_id = semantics.compute_materialization_id();
        Ok(Self {
            body: Arc::new(semantics),
            guarded_alternate,
        })
    }

    /// The same shared rows with a guarded alternate attached, without copying them.
    fn with_guarded_alternate(&self, body: GuardedProcedureBody) -> Self {
        Self {
            body: Arc::clone(&self.body),
            guarded_alternate: Some(Box::new(body)),
        }
    }
}

impl StaticReferenceControlUses for ProcedureBody {
    fn work(&self, poll: &mut dyn FnMut() -> bool) -> Option<usize> {
        let mut work = self.guard_facts.len();
        for row in self.switch_facts.iter() {
            if !poll() {
                return None;
            }
            work = work.saturating_add(1).saturating_add(row.cases.len());
        }
        Some(work)
    }
    fn guards(
        &self,
        visit: &mut dyn FnMut(Option<ValueId>, &GuardPredicate),
        poll: &mut dyn FnMut() -> bool,
    ) -> bool {
        for GuardFact {
            id: _,
            point: _,
            subject,
            predicate,
            true_edge: _,
            false_edge: _,
            source: _,
            evidence: _,
        } in self.guard_facts.iter()
        {
            if !poll() {
                return false;
            }
            visit(*subject, predicate);
        }
        true
    }
    fn switch_values(
        &self,
        visit: &mut dyn FnMut(ValueId),
        poll: &mut dyn FnMut() -> bool,
    ) -> bool {
        for SwitchFact {
            id: _,
            kind: _,
            point: _,
            selector,
            selector_domain: _,
            cases,
            default_edge: _,
            default_present: _,
            source: _,
            evidence: _,
        } in self.switch_facts.iter()
        {
            if !poll() {
                return false;
            }
            if let Some(value) = selector {
                visit(*value);
            }
            for SwitchCaseFact { value, edge: _ } in cases.iter() {
                if !poll() {
                    return false;
                }
                visit(*value);
            }
        }
        true
    }
}

impl ProcedureBody {
    /// Borrow the immutable executable rows for the shared static census.
    /// The exhaustive destructure forces new body tables to be classified.
    pub fn static_reference_view(&self) -> StaticReferenceView<'_> {
        let Self {
            callable_selection_dominance: _,
            call_gap_derived: _,
            rows_weight: _,
            index_weight: _,
            used_values: _,
            has_indexed_return: _,
            declared_result_classes: _,
            go_predeclared_builtin_assumptions: _,
            id: _,
            materialization_id: _,
            locator: _,
            source_range_holes: _,
            lexical_parent: _,
            kind: _,
            properties: _,
            source: _,
            evidence: _,
            values,
            value_identity_ordinals: _,
            allocations: _,
            memory_locations,
            metadata,
            captures,
            call_sites,
            call_phase_points: _,
            call_result_sites: _,
            source_mappings: _,
            statement_entries: _,
            program_point_sources: _,
            loop_sites: _,
            cleanup_chains,
            drops,
            move_outs,
            scope_ends,
            pointer_origins,
            pointer_aliases,
            pointer_accesses,
            pointer_invalidations,
            incomplete_facts,
            receiver_type_facts: _,
            guarded_pattern_projections,
            evidence_rows: _,
            gaps,
            blocks: _,
            points,
            guard_facts: _,
            switch_facts: _,
            cfg: _,
            entry_point: _,
            normal_exit_point: _,
            exceptional_exit_point: _,
        } = self;
        StaticReferenceView {
            locations: memory_locations,
            values,
            points,
            calls: call_sites,
            captures,
            gaps,
            drops,
            moves: move_outs,
            scope_ends,
            origins: pointer_origins,
            incomplete: incomplete_facts,
            cleanup: cleanup_chains,
            certified_writes: metadata
                .as_deref()
                .and_then(ProcedureBodyMetadata::occurrence)
                .map_or(&[], ProcedureOccurrenceMetadata::certified_indexed_writes),
            aliases: pointer_aliases,
            accesses: pointer_accesses,
            invalidations: pointer_invalidations,
            projections: guarded_pattern_projections,
            control_uses: self,
        }
    }

    pub(crate) fn rows_weight_with(&self, compute: impl FnOnce() -> u64) -> u64 {
        *self.rows_weight.get_or_init(compute)
    }

    pub(crate) fn index_weight_with(&self, compute: impl FnOnce() -> u64) -> u64 {
        *self.index_weight.get_or_init(compute)
    }

    fn compute_materialization_id(&self) -> ProcedureMaterializationId {
        let mut digest = MaterializationFingerprintHasher::new(PROCEDURE_MATERIALIZATION_ID_DOMAIN);
        self.id.hash(&mut digest);
        self.locator.hash(&mut digest);
        // Empty holes preserve existing materialization identities for all
        // adapters that do not supply query-time ownership exclusions.
        if !self.source_range_holes.is_empty() {
            b"source-range-holes-v1".hash(&mut digest);
            self.source_range_holes.hash(&mut digest);
        }
        self.lexical_parent.hash(&mut digest);
        self.kind.hash(&mut digest);
        self.properties.hash(&mut digest);
        self.source.hash(&mut digest);
        self.evidence.hash(&mut digest);
        self.values.hash(&mut digest);
        self.value_identity_ordinals.hash(&mut digest);
        self.allocations.hash(&mut digest);
        self.memory_locations.hash(&mut digest);
        if let Some(metadata) = self.occurrence_metadata() {
            metadata.hash(&mut digest);
        }
        if let Some(coverage) = self.live_invocation_coverage() {
            b"live-invocation-coverage-v1".hash(&mut digest);
            coverage.hash_into(&mut digest);
        }
        self.captures.hash(&mut digest);
        self.call_sites.hash(&mut digest);
        self.source_mappings.hash(&mut digest);
        self.statement_entries.hash(&mut digest);
        self.program_point_sources.hash(&mut digest);
        self.loop_sites.hash(&mut digest);
        self.cleanup_chains.nodes().hash(&mut digest);
        self.cleanup_chains.anchors().hash(&mut digest);
        self.cleanup_chains.projections().hash(&mut digest);
        self.drops.hash(&mut digest);
        self.move_outs.hash(&mut digest);
        self.scope_ends.hash(&mut digest);
        self.pointer_origins.hash(&mut digest);
        self.pointer_aliases.hash(&mut digest);
        self.pointer_accesses.hash(&mut digest);
        self.pointer_invalidations.hash(&mut digest);
        self.incomplete_facts.hash(&mut digest);
        self.declared_result_classes.hash(&mut digest);
        if !self.go_predeclared_builtin_assumptions.is_empty() {
            b"go-procedure-builtins-v1".hash(&mut digest);
            self.go_predeclared_builtin_assumptions.hash(&mut digest);
        }
        self.receiver_type_facts.hash(&mut digest);
        if !self.guarded_pattern_projections.is_empty() {
            b"guarded-pattern-projections-v1".hash(&mut digest);
            self.guarded_pattern_projections.hash(&mut digest);
        }
        self.evidence_rows.hash(&mut digest);
        self.gaps.hash(&mut digest);
        self.blocks.hash(&mut digest);
        self.points.hash(&mut digest);
        self.guard_facts.hash(&mut digest);
        self.switch_facts.hash(&mut digest);
        self.cfg.edges.hash(&mut digest);
        self.entry_point.hash(&mut digest);
        self.normal_exit_point.hash(&mut digest);
        self.exceptional_exit_point.hash(&mut digest);
        ProcedureMaterializationId(digest.finish_digest())
    }

    pub const fn id(&self) -> ProcedureId {
        self.id
    }

    pub fn go_predeclared_builtin_assumptions(&self) -> &[GoPredeclaredBuiltin] {
        &self.go_predeclared_builtin_assumptions
    }

    /// Content identity of this procedure's parts, independent of its guarded alternative.
    #[doc(hidden)]
    pub const fn parts_materialization_id(&self) -> StableDigest {
        self.materialization_id.0
    }

    const fn materialization_id(&self) -> ProcedureMaterializationId {
        self.materialization_id
    }

    /// The program points whose source anchors this procedure records.
    #[doc(hidden)]
    pub fn program_point_sources(&self) -> &[ProgramPointSourceSite] {
        &self.program_point_sources
    }

    pub fn locator(&self) -> &SemanticLocator {
        &self.locator
    }

    pub fn source_range_holes(&self) -> &[crate::analyzer::semantic::SourceSpan] {
        &self.source_range_holes
    }

    pub const fn lexical_parent(&self) -> Option<ProcedureId> {
        self.lexical_parent
    }

    pub const fn kind(&self) -> ProcedureKind {
        self.kind
    }

    pub const fn properties(&self) -> ProcedureProperties {
        self.properties
    }

    pub const fn source(&self) -> SourceMappingId {
        self.source
    }

    pub const fn evidence(&self) -> EvidenceId {
        self.evidence
    }

    pub fn values(&self) -> &[SemanticValue] {
        &self.values
    }

    /// The structural disambiguator for a value-flow carrier at one source
    /// locator and semantic role.
    ///
    /// Parameter ordinals are authored semantics. Other values need an
    /// ordinal only when lowering legitimately specializes one syntax site
    /// into multiple values, as cleanup/finally CFG expansion does. The
    /// ordinal follows deterministic semantic row order and is stable across
    /// immutable artifact re-materializations.
    pub(crate) fn stable_value_ordinal(&self, id: ValueId) -> Option<u32> {
        let value = self.value(id)?;
        if let SemanticValueKind::Parameter { ordinal, .. } = value.kind {
            return Some(ordinal);
        }
        self.value_identity_ordinals
            .binary_search_by_key(&id, |(value, _)| *value)
            .ok()
            .map(|index| self.value_identity_ordinals[index].1)
    }

    /// Exact heap payload retained by the sparse value-identity index.
    #[doc(hidden)]
    pub fn value_identity_index_retained_bytes(&self) -> u64 {
        brokk_bifrost_core::allocation_size::conservative_heap_bytes(std::mem::size_of_val(
            &*self.value_identity_ordinals,
        )) as u64
    }

    pub fn allocations(&self) -> &[AllocationSite] {
        &self.allocations
    }

    pub fn certified_calls(&self) -> &[CertifiedCall] {
        self.occurrence_metadata()
            .map_or(&[], |m| m.certified_calls())
    }
    pub fn certified_call(&self, id: CallSiteId) -> Option<&ClosedCallTransfer> {
        self.occurrence_metadata()?.certified_call(id)
    }
    pub fn certified_indexed_writes(&self) -> &[CertifiedIndexedWrite] {
        self.occurrence_metadata()
            .map_or(&[], |m| m.certified_indexed_writes())
    }
    pub(crate) fn occurrence_metadata(&self) -> Option<&ProcedureOccurrenceMetadata> {
        self.metadata
            .as_deref()
            .and_then(ProcedureBodyMetadata::occurrence)
    }

    /// Validated live-source invocation coverage attached to this exact body.
    #[doc(hidden)]
    pub fn live_invocation_coverage(&self) -> Option<&LiveInvocationCoverage> {
        self.metadata
            .as_deref()
            .and_then(ProcedureBodyMetadata::live_invocation_coverage)
    }

    pub(crate) fn metadata_retained_bytes(&self) -> u64 {
        self.metadata.as_deref().map_or(0, |metadata| {
            crate::analyzer::semantic::retained_weight::heap(size_of::<ProcedureBodyMetadata>())
                .saturating_add(
                    metadata
                        .live_invocation_coverage()
                        .map_or(0, |coverage| coverage.heap_bytes() as u64),
                )
        })
    }

    /// Find one occurrence without rescanning the procedure's events.
    pub fn certified_indexed_write(
        &self,
        location: MemoryLocationId,
    ) -> Option<&CertifiedIndexedWrite> {
        let rows = self.certified_indexed_writes();
        rows.binary_search_by_key(&location, |row| row.location())
            .ok()
            .map(|index| &rows[index])
    }

    pub fn memory_locations(&self) -> &[MemoryLocation] {
        &self.memory_locations
    }

    pub fn captures(&self) -> &[CaptureBinding] {
        &self.captures
    }

    pub fn call_sites(&self) -> &[SemanticCallSite] {
        &self.call_sites
    }

    /// Sorted call-phase points for logarithmic exact-membership checks.
    pub(crate) fn call_phase_points(&self, value: ValueId) -> Option<&[ProgramPointId]> {
        self.call_phase_points.get(&value).map(Box::as_ref)
    }

    #[doc(hidden)]
    pub fn call_result_site_ids(
        &self,
        value: ValueId,
        normal_point: ProgramPointId,
    ) -> Option<&[CallSiteId]> {
        self.call_result_sites
            .get(&(value, normal_point))
            .map(Box::as_ref)
    }

    /// Conservatively estimate heap storage retained by the derived call-phase
    /// indexes. The `HashMap` headers are inline in `ProcedureSemantics` and
    /// therefore covered by its row size; this accounts for retained bucket
    /// capacity, boxed-slice payloads, and allocator/control metadata.
    #[doc(hidden)]
    pub fn call_indexes_retained_bytes(&self) -> u64 {
        boxed_slice_index_retained_bytes(&self.call_phase_points)
            .saturating_add(boxed_slice_index_retained_bytes(&self.call_result_sites))
    }

    pub fn source_mappings(&self) -> &[SourceMapping] {
        &self.source_mappings
    }

    /// All producer-attested source statement entries, including distinct
    /// cleanup routes for one source statement.
    pub fn statement_entries(&self) -> &[StatementEntrySite] {
        &self.statement_entries
    }

    /// All physical points explicitly attested for this content-scoped AST
    /// site. Source anchors and nearby points do not establish an association.
    pub fn structural_site_points(
        &self,
        identity: StructuralNodeIdentity,
        charge: &mut dyn FnMut(&'static str) -> bool,
    ) -> Option<Vec<ProgramPointId>> {
        let mut points = Vec::new();
        for point in self.points() {
            if !charge("program-point selection") {
                return None;
            }
            if self.source_mapping(point.source).is_some_and(|mapping| {
                mapping.kind == SourceMappingKind::Exact && mapping.ast_identity == Some(identity)
            }) {
                points.push(point.id);
            }
        }
        for site in &self.program_point_sources {
            if !charge("program-point source association") {
                return None;
            }
            if self.source_mapping(site.source).is_some_and(|mapping| {
                mapping.kind == SourceMappingKind::Exact && mapping.ast_identity == Some(identity)
            }) {
                points.push(site.point);
            }
        }
        points.sort_unstable();
        points.dedup();
        Some(points)
    }

    /// All producer-attested source loops with their iteration header and
    /// body entry.
    pub fn loop_sites(&self) -> &[LoopSite] {
        &self.loop_sites
    }

    /// Every explicit or implicit place destruction represented in this
    /// procedure artifact.
    pub fn cleanup_chains(&self) -> &super::CleanupChains {
        &self.cleanup_chains
    }

    /// Logical facts preserve direct/anchor publication order using direct-row offsets.
    /// No expanded cleanup rows are retained by the artifact.
    pub fn logical_drops(&self) -> impl Iterator<Item = super::LogicalDropFact<'_>> {
        logical_drops(&self.drops, &self.cleanup_chains)
    }

    pub fn logical_scope_ends(&self) -> impl Iterator<Item = super::LogicalScopeEndFact<'_>> {
        use crate::analyzer::semantic::cfg::ScopeCleanupAction;
        let direct = self
            .scope_ends
            .iter()
            .map(|fact| super::LogicalScopeEndFact {
                place: &fact.place,
                at: fact.at,
                source: fact.source,
                evidence: fact.evidence,
            });
        let anchored = self.cleanup_chains.anchors().iter().flat_map(|anchor| {
            let actions = self
                .cleanup_chains
                .anchor_actions(anchor)
                .filter_map(move |entry| {
                    if anchor.purpose != super::CleanupAnchorPurpose::Completion {
                        return None;
                    }
                    match &entry.action {
                        ScopeCleanupAction::ScopeEnd {
                            place,
                            source,
                            evidence,
                        } => Some(super::LogicalScopeEndFact {
                            place,
                            at: super::ScopeEndAt::Point(anchor.point),
                            source: *source,
                            evidence: *evidence,
                        }),
                        _ => None,
                    }
                });
            let owners = self
                .cleanup_chains
                .owners(anchor.segment)
                .filter_map(move |owner| {
                    (anchor.purpose == super::CleanupAnchorPurpose::LifetimeEnd
                        && owner.lifecycle == super::CleanupOwnerLifecycle::ScopeEnd)
                        .then_some(super::LogicalScopeEndFact {
                            place: &owner.place,
                            at: super::ScopeEndAt::Point(anchor.point),
                            source: owner.source,
                            evidence: owner.evidence,
                        })
                });
            actions
                .chain(owners)
                .map(move |fact| (anchor.scope_end_offset, fact))
        });
        merge_cleanup_facts(direct, anchored)
    }

    pub fn logical_incomplete_facts(
        &self,
    ) -> impl Iterator<Item = super::LogicalIncompleteFact<'_>> {
        use super::{LogicalIncompleteSubject as Subject, SemanticIncompleteSubject};
        use crate::analyzer::semantic::cfg::ScopeCleanupAction;
        let direct = self
            .incomplete_facts
            .iter()
            .map(|fact| super::LogicalIncompleteFact {
                point: fact.point,
                subject: match &fact.subject {
                    SemanticIncompleteSubject::Procedure => Subject::Procedure,
                    SemanticIncompleteSubject::Place(place) => Subject::Place(place),
                    SemanticIncompleteSubject::Value(value) => Subject::Value(*value),
                    SemanticIncompleteSubject::PointerOrigin(origin) => {
                        Subject::PointerOrigin(*origin)
                    }
                },
                reason: fact.reason,
                source: fact.source,
                evidence: fact.evidence,
            });
        let anchored = self
            .cleanup_chains
            .anchors()
            .iter()
            .filter(|a| a.purpose == super::CleanupAnchorPurpose::Completion)
            .flat_map(|anchor| {
                self.cleanup_chains
                    .anchor_actions(anchor)
                    .filter_map(move |entry| {
                        let incomplete = entry.incomplete.as_ref()?;
                        let (place, source) = match &entry.action {
                            ScopeCleanupAction::Drop { place, source, .. }
                            | ScopeCleanupAction::ScopeEnd { place, source, .. } => (place, source),
                        };
                        Some(super::LogicalIncompleteFact {
                            point: anchor.point,
                            subject: Subject::Place(place),
                            reason: super::SemanticIncompleteReason::Lifecycle(incomplete.reason),
                            source: *source,
                            evidence: incomplete.evidence,
                        })
                    })
                    .map(move |fact| (anchor.incomplete_offset, fact))
            });
        merge_cleanup_facts(direct, anchored)
    }

    pub fn logical_pointer_invalidations(&self) -> impl Iterator<Item = PointerInvalidation> + '_ {
        let direct = self.pointer_invalidations.iter().cloned();
        let anchored = self
            .cleanup_chains
            .anchors()
            .iter()
            .filter(|a| a.purpose == super::CleanupAnchorPurpose::LifetimeEnd)
            .flat_map(|anchor| {
                self.cleanup_chains
                    .owners(anchor.segment)
                    .filter_map(move |owner| {
                        let invalidation = owner.invalidation?;
                        Some(PointerInvalidation {
                            point: anchor.point,
                            target: invalidation.target,
                            cause: invalidation.cause,
                            strength: invalidation.strength,
                            source: owner.source,
                            evidence: owner.evidence,
                        })
                    })
                    .map(move |fact| (anchor.pointer_invalidation_offset, fact))
            });
        merge_cleanup_facts(direct, anchored)
    }

    /// Owners are queried from compact segments without a route-times-owner index.
    pub fn cleanup_anchors_for_owner(
        &self,
        value: ValueId,
    ) -> impl Iterator<Item = &super::CleanupAnchor> {
        self.cleanup_chains.anchors().iter().filter(move |anchor| {
            self.cleanup_chains
                .owners(anchor.segment)
                .any(|owner| owner.value == value)
        })
    }

    pub fn drops(&self) -> &[DropFact] {
        &self.drops
    }

    /// Place-level initialization transitions tied to move transfer events.
    pub fn move_outs(&self) -> &[MoveOutFact] {
        &self.move_outs
    }

    /// Exact local storage-lifetime end points or CFG edges.
    pub fn scope_ends(&self) -> &[ScopeEndFact] {
        &self.scope_ends
    }

    /// Procedure-local stack and allocation origins.
    pub fn pointer_origins(&self) -> &[PointerOrigin] {
        &self.pointer_origins
    }

    /// Pointer values and the origins they may designate.
    pub fn pointer_aliases(&self) -> &[PointerAlias] {
        &self.pointer_aliases
    }

    /// Source-mapped indirect operations through pointer values.
    pub fn pointer_accesses(&self) -> &[PointerAccess] {
        &self.pointer_accesses
    }

    /// Events that deallocate, transfer, drop, or may reallocate an origin.
    pub fn pointer_invalidations(&self) -> &[PointerInvalidation] {
        &self.pointer_invalidations
    }

    /// Machine-readable reasons that lifecycle or pointer support is partial.
    pub fn incomplete_facts(&self) -> &[SemanticIncompleteFact] {
        &self.incomplete_facts
    }

    /// Written receiver types of this procedure's method calls, in increasing
    /// call-site order, one fact per call site at most.
    pub fn declared_result_classes(&self) -> Option<&[StaticTypeClass]> {
        self.declared_result_classes.as_deref()
    }

    pub fn receiver_type_facts(&self) -> &[CallReceiverTypeFact] {
        &self.receiver_type_facts
    }

    pub fn guarded_pattern_projections(&self) -> &[GuardedPatternProjection] {
        &self.guarded_pattern_projections
    }

    /// The written receiver type fact for one call site, if the file proved one.
    pub fn receiver_type_fact(&self, call_site: CallSiteId) -> Option<&CallReceiverTypeFact> {
        self.receiver_type_facts
            .binary_search_by_key(&call_site, |fact| fact.call_site)
            .ok()
            .map(|index| &self.receiver_type_facts[index])
    }

    pub fn evidence_rows(&self) -> &[Evidence] {
        &self.evidence_rows
    }

    /// Expand only the requested logical view; compact storage stays unchanged.
    pub fn logical_gaps(&self) -> impl Iterator<Item = super::LogicalGapRef<'_>> {
        self.gaps
            .iter()
            .flat_map(move |gap| self.logical_gaps_of(gap))
    }

    /// The logical obligations of one gap of this procedure: the gap itself,
    /// or one member per owner of its cleanup-owner segment. A caller that
    /// holds one gap asks this instead of filtering [`Self::logical_gaps`],
    /// which would visit every gap of the procedure.
    pub fn logical_gaps_of<'a>(
        &'a self,
        gap: &'a SemanticGap,
    ) -> impl Iterator<Item = super::LogicalGapRef<'a>> + 'a {
        let segment = match gap.subject {
            SemanticGapSubject::CleanupOwners(segment) => Some(segment),
            _ => None,
        };
        segment
            .is_none()
            .then_some(super::LogicalGapRef {
                base: gap,
                member: None,
            })
            .into_iter()
            .chain(segment.into_iter().flat_map(move |segment| {
                self.cleanup_chains
                    .member_owners(segment)
                    .map(move |owner| super::LogicalGapRef {
                        base: gap,
                        member: Some(super::GapMemberRef {
                            base_gap_id: gap.id,
                            owner,
                        }),
                    })
            }))
    }

    /// Resolve a key only in its owning procedure, validating exact membership.
    pub fn logical_gap(&self, key: super::GapKey) -> Option<super::LogicalGapRef<'_>> {
        match key {
            super::GapKey::Gap(id) => {
                let base = self.gap(id)?;
                if matches!(base.subject, SemanticGapSubject::CleanupOwners(_)) {
                    return None;
                }
                Some(super::LogicalGapRef { base, member: None })
            }
            super::GapKey::Member(member) => {
                let base = self.gap(member.base_gap_id)?;
                let SemanticGapSubject::CleanupOwners(segment) = base.subject else {
                    return None;
                };
                self.value(member.owner)?;
                self.cleanup_chains
                    .contains_owner(segment, member.owner)
                    .then_some(super::LogicalGapRef {
                        base,
                        member: Some(member),
                    })
            }
        }
    }

    pub fn gaps(&self) -> &[SemanticGap] {
        &self.gaps
    }

    pub fn blocks(&self) -> &[BasicBlock] {
        &self.blocks
    }

    pub fn points(&self) -> &[ProgramPoint] {
        &self.points
    }

    /// Every normalized decision-point condition this procedure's lowerer could
    /// state, in dense id order (issue #2443).
    ///
    /// An empty table means one of two different things, and the adapter's
    /// [`crate::analyzer::semantic::capabilities::SemanticCapability::GuardFacts`]
    /// entry is what distinguishes them: `Unsupported` means the language
    /// publishes no guard facts at all, while an available capability means
    /// this procedure genuinely has no normalizable decision.
    pub fn guard_facts(&self) -> &[GuardFact] {
        &self.guard_facts
    }

    pub fn guard_fact(&self, id: GuardId) -> Option<&GuardFact> {
        self.guard_facts.get(id.index())
    }

    pub fn switch_facts(&self) -> &[SwitchFact] {
        &self.switch_facts
    }

    pub fn switch_fact(&self, id: SwitchFactId) -> Option<&SwitchFact> {
        self.switch_facts.get(id.index())
    }

    pub fn cfg(&self) -> &ControlFlowGraph {
        &self.cfg
    }

    /// Compatibility view over the canonical control-flow edge table.
    pub fn control_edges(&self) -> &[ControlEdge] {
        self.cfg.edges()
    }

    pub fn control_edge(&self, id: ControlEdgeId) -> Option<&ControlEdge> {
        self.cfg.edge(id)
    }

    pub fn successor_edges(
        &self,
        point: ProgramPointId,
    ) -> impl ExactSizeIterator<Item = (ControlEdgeId, &ControlEdge)> + '_ {
        self.cfg.successor_edges(point)
    }

    pub(crate) fn successor_edges_bidirectional(
        &self,
        point: ProgramPointId,
    ) -> impl DoubleEndedIterator<Item = (ControlEdgeId, &ControlEdge)> + ExactSizeIterator + '_
    {
        self.cfg.successor_edges_bidirectional(point)
    }

    pub fn predecessor_edges(
        &self,
        point: ProgramPointId,
    ) -> impl ExactSizeIterator<Item = (ControlEdgeId, &ControlEdge)> + '_ {
        self.cfg.predecessor_edges(point)
    }

    pub(crate) fn predecessor_edges_bidirectional(
        &self,
        point: ProgramPointId,
    ) -> impl DoubleEndedIterator<Item = (ControlEdgeId, &ControlEdge)> + ExactSizeIterator + '_
    {
        self.cfg.predecessor_edges_bidirectional(point)
    }

    pub const fn entry_point(&self) -> ProgramPointId {
        self.entry_point
    }

    pub const fn normal_exit_point(&self) -> ProgramPointId {
        self.normal_exit_point
    }

    pub const fn exceptional_exit_point(&self) -> ProgramPointId {
        self.exceptional_exit_point
    }

    pub fn value(&self, id: ValueId) -> Option<&SemanticValue> {
        self.values.get(id.index())
    }

    pub fn allocation(&self, id: AllocationId) -> Option<&AllocationSite> {
        self.allocations.get(id.index())
    }

    pub fn memory_location(&self, id: MemoryLocationId) -> Option<&MemoryLocation> {
        self.memory_locations.get(id.index())
    }

    /// An entry copy into a formal's own cell establishes private storage.
    /// It preserves the incoming value without writing the referenced object.
    /// Later stores and stores into capture or selected locations are accesses.
    pub fn is_formal_cell_initialization(
        &self,
        point: ProgramPointId,
        effect: &SemanticEffect,
    ) -> bool {
        let SemanticEffect::MemoryStore {
            location, value, ..
        } = *effect
        else {
            return false;
        };
        point == self.entry_point()
            && self.memory_location(location).is_some_and(|location| {
                matches!(location.kind, MemoryLocationKind::LexicalCell { binding } if binding == value)
            })
            && self.value(value).is_some_and(|value| {
                matches!(value.kind, SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. })
            })
    }

    /// Return the unique local storage owned by one lexical binding.
    pub fn binding_memory_location(&self, binding: ValueId) -> Option<MemoryLocationId> {
        self.binding_memory_location_bounded(binding, &mut || Ok::<_, std::convert::Infallible>(()))
            .expect("an unbounded scan cannot stop")
    }

    /// Return the same unique storage while accounting for each inspected row.
    pub fn binding_memory_location_bounded<E>(
        &self,
        binding: ValueId,
        step: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Option<MemoryLocationId>, E> {
        let mut matching = None;
        for location in &self.memory_locations {
            step()?;
            if matches!(
                location.kind,
                MemoryLocationKind::LexicalCell { binding: candidate }
                    | MemoryLocationKind::Capture {
                        binding: Some(candidate),
                        ..
                    } if candidate == binding
            ) {
                assert!(
                    matching.replace(location.id).is_none(),
                    "one semantic binding cannot own multiple local memory cells"
                );
            }
        }
        Ok(matching)
    }

    pub fn capture(&self, id: CaptureId) -> Option<&CaptureBinding> {
        self.captures.get(id.index())
    }

    pub fn call_site(&self, id: CallSiteId) -> Option<&SemanticCallSite> {
        self.call_sites.get(id.index())
    }

    /// The value an async suspend point awaits, when it names one.
    pub fn awaited_value(&self, suspend: ProgramPointId) -> Option<ValueId> {
        self.point(suspend)?
            .events
            .iter()
            .find_map(|event| match event.effect {
                SemanticEffect::AsyncSuspend { awaited, .. } => awaited,
                _ => None,
            })
    }

    fn same_source_occurrence(&self, left: SourceMappingId, right: SourceMappingId) -> bool {
        self.source_mapping(left)
            .zip(self.source_mapping(right))
            .is_some_and(|(left, right)| {
                left.kind == SourceMappingKind::Exact
                    && right.kind == SourceMappingKind::Exact
                    && left.locator == right.locator
                    && left.ast_identity == right.ast_identity
            })
    }

    /// Callable evaluations for this exact source occurrence that precede its
    /// invocation. A selector may be evaluated before arguments or retained
    /// until cleanup; its references need not live on the Invoke point.
    /// Keep all alternatives and their evidence for the consumer's proof.
    pub fn callable_selection_events(
        &self,
        id: CallSiteId,
    ) -> Vec<(ProgramPointId, usize, &SemanticEvent)> {
        let Some(call) = self.call_site(id) else {
            return Vec::new();
        };
        let Some(callee) = self.value(call.callee) else {
            return Vec::new();
        };
        let Some(callee_source) = self.source_mapping(callee.source) else {
            return Vec::new();
        };
        let Some(call_source) = self.source_mapping(call.source) else {
            return Vec::new();
        };
        let callee_span = callee_source.locator.anchor().span();
        let call_span = call_source.locator.anchor().span();
        let Some(dominance) = self.callable_selection_dominance() else {
            return Vec::new();
        };
        let invoke_index = self.point(call.point).and_then(|point| {
            point.events.iter().position(|event|
            matches!(event.effect, SemanticEffect::Invoke { call_site } if call_site == id))
        });
        self.points()
            .iter()
            .flat_map(|point| {
                point
                    .events
                    .iter()
                    .enumerate()
                    .map(move |(index, event)| (point.id, index, event))
            })
            .filter(|(point, index, event)| {
                if *point == call.point && invoke_index.is_none_or(|invoke| *index >= invoke) {
                    return false;
                }
                let result = match event.effect {
                    SemanticEffect::CallableReference { result, .. }
                    | SemanticEffect::CallableCreation { result, .. } => result,
                    _ => return false,
                };
                if result != call.callee || !dominance.dominates(self, *point, call.point) {
                    return false;
                }
                let Some(source) = self.source_mapping(event.source) else {
                    return false;
                };
                let span = source.locator.anchor().span();
                call_span.start_byte() <= span.start_byte()
                    && span.end_byte() <= call_span.end_byte()
                    && span.start_byte() <= callee_span.start_byte()
                    && callee_span.end_byte() <= span.end_byte()
            })
            .collect()
    }

    /// Match a selected receiver to the invocation's receiver, including an
    /// exact registration-time capture. Source identity and the ordered flow
    /// edge distinguish a capture from a later assignment or another selector.
    pub fn selected_receiver_matches(&self, id: CallSiteId, selected: ValueId) -> bool {
        let Some(call) = self.call_site(id) else {
            return false;
        };
        let Some(receiver) = call.receiver else {
            return false;
        };
        if receiver == selected {
            return true;
        }
        let (Some(source), Some(target)) = (self.value(selected), self.value(receiver)) else {
            return false;
        };
        if !self.same_source_occurrence(source.source, target.source) {
            return false;
        }
        let mut definitions = self.points().iter().flat_map(|point| {
            point
                .events
                .iter()
                .filter_map(move |event| match event.effect {
                    SemanticEffect::ValueFlow { source, target, .. } if target == receiver => {
                        Some((point.id, event, source))
                    }
                    _ => None,
                })
        });
        let Some((capture_point, event, source)) = definitions.next() else {
            return false;
        };
        if definitions.next().is_some() || source != selected {
            return false;
        }
        let Some(evidence) = self.evidence_row(event.evidence) else {
            return false;
        };
        if evidence.proof != ProofStatus::Proven
            || evidence.completeness != EvidenceCompleteness::Complete
        {
            return false;
        }
        let Some(dominance) = self.callable_selection_dominance() else {
            return false;
        };
        if !dominance.dominates(self, capture_point, call.point) {
            return false;
        }
        self.callable_selection_events(id)
            .iter()
            .any(|(point, index, _)| {
                dominance.dominates(self, *point, capture_point)
                    && (*point != capture_point
                        || self.point(capture_point).is_some_and(|point| {
                            point
                                .events
                                .iter()
                                .position(|candidate| std::ptr::eq(candidate, event))
                                .is_some_and(|capture| *index < capture)
                        }))
            })
    }

    fn callable_selection_dominance(
        &self,
    ) -> Option<&crate::analyzer::semantic::cfg_algorithms::CompactDominators> {
        self.callable_selection_dominance
            .0
            .get_or_init(|| {
                // The private unlimited solve stores only the immutable
                // immediate parents. Caller-budgeted CFG queries keep their
                // canonical visit order and work accounting.
                crate::analyzer::semantic::cfg_algorithms::unbounded_dominators(
                    self,
                    self.entry_point(),
                )
                .ok()
                .map(|dominance| dominance.into_compact())
            })
            .as_ref()
    }

    /// Gaps whose subjects can affect this call, in original gap-id order.
    pub fn call_gap_candidates(&self, call: &SemanticCallSite) -> Vec<super::LogicalGapRef<'_>> {
        // A derived index of immutable IR is not charged: a fill charge lands on
        // whichever request fills it first, making persisted and rendered work
        // counters depend on request order.
        let scopes = self.call_gap_derived.scopes.get_or_init(|| {
            let mut procedure = Vec::new();
            let mut points = Vec::new();
            let mut values = Vec::new();
            let mut calls = Vec::new();
            let mut cleanup_owners = Vec::new();
            for (index, gap) in self.gaps.iter().enumerate() {
                match gap.subject {
                    SemanticGapSubject::Procedure
                    | SemanticGapSubject::FutureConstruction
                    | SemanticGapSubject::FutureActivation => procedure.push(index),
                    SemanticGapSubject::Point => points.push((gap.point, index)),
                    SemanticGapSubject::Value(value) => values.push((value, index)),
                    SemanticGapSubject::CallSite(call)
                    | SemanticGapSubject::CallContinuation {
                        call_site: call, ..
                    } => calls.push((call, index)),
                    SemanticGapSubject::CleanupOwners(_) => cleanup_owners.push(index),
                    SemanticGapSubject::MemoryLocation(_)
                    | SemanticGapSubject::Capture(_)
                    | SemanticGapSubject::AsyncContinuation { .. } => {}
                }
            }
            points.sort_unstable();
            values.sort_unstable();
            calls.sort_unstable();
            CallGapScopes {
                procedure: procedure.into_boxed_slice(),
                points: points.into_boxed_slice(),
                values: values.into_boxed_slice(),
                calls: calls.into_boxed_slice(),
                cleanup_owners: cleanup_owners.into_boxed_slice(),
            }
        });
        fn append<K: Ord>(rows: &[(K, usize)], key: K, candidates: &mut Vec<usize>) {
            let start = rows.partition_point(|(row, _)| row < &key);
            candidates.extend(
                rows[start..]
                    .iter()
                    .take_while(|(row, _)| row == &key)
                    .map(|(_, index)| *index),
            );
        }
        let mut candidates = scopes.procedure.to_vec();
        append(&scopes.points, call.point, &mut candidates);
        append(&scopes.calls, call.id, &mut candidates);
        let mut values = vec![call.callee];
        values.extend(call.receiver);
        values.extend(call.arguments.iter().map(|argument| argument.value));
        values.extend(call.normal_result_values());
        values.extend(call.thrown);
        values.sort_unstable();
        values.dedup();
        for &value in &values {
            append(&scopes.values, value, &mut candidates);
        }
        candidates.sort_unstable_by_key(|index| self.gaps[*index].id);
        let mut logical = candidates
            .into_iter()
            .map(|index| super::LogicalGapRef {
                base: &self.gaps[index],
                member: None,
            })
            .collect::<Vec<_>>();
        // Ordinary Value gaps came from the value index above. Only cleanup-owner
        // gaps need a membership test, so a procedure without them pays nothing.
        for &index in scopes.cleanup_owners.iter() {
            let gap = &self.gaps[index];
            let SemanticGapSubject::CleanupOwners(segment) = gap.subject else {
                unreachable!("the cleanup-owner index holds only cleanup-owner gaps");
            };
            for &owner in &values {
                if self.cleanup_chains.contains_owner(segment, owner) {
                    logical.push(super::LogicalGapRef {
                        base: gap,
                        member: Some(super::GapMemberRef {
                            base_gap_id: gap.id,
                            owner,
                        }),
                    });
                }
            }
        }
        logical.sort_unstable_by_key(|gap| {
            (
                gap.base.point,
                gap.base.capability,
                gap.member.map(|member| member.owner),
                gap.base.id,
            )
        });
        logical.dedup_by_key(|gap| gap.key());
        logical
    }

    /// Complete abort-path answer, derived without request reads or limits.
    pub(crate) fn memoized_abort_paths_run_user_code(
        &self,
        compute: impl FnOnce() -> bool,
    ) -> bool {
        *self.call_gap_derived.abort_user_code.get_or_init(compute)
    }

    /// Whether this procedure exposes at least one indexed normal return.
    pub fn has_indexed_normal_return(&self) -> bool {
        self.has_indexed_return
    }

    fn structural_readers(&self) -> &[u32] {
        self.used_values.get_or_init(|| {
            let mut readers = vec![0u32; self.values.len()];
            for read in self.structural_value_reads() {
                let reader = &mut readers[read.value.index()];
                *reader = match (*reader, read.site) {
                    (0, ValueReadSite::Point(point)) => u32::try_from(point.index())
                        .ok()
                        .and_then(|index| index.checked_add(1))
                        .filter(|reader| *reader != MANY_STRUCTURAL_READERS)
                        .unwrap_or(MANY_STRUCTURAL_READERS),
                    _ => MANY_STRUCTURAL_READERS,
                };
            }
            readers.into_boxed_slice()
        })
    }

    /// Whether the value occurs as an operand in any structural row.
    pub fn value_is_structurally_used(&self, value: ValueId) -> bool {
        self.structural_readers()[value.index()] != 0
    }

    /// The point whose single structural read is the value's only one.
    pub fn sole_structural_reader(&self, value: ValueId) -> Option<ProgramPointId> {
        match self.structural_readers()[value.index()] {
            0 | MANY_STRUCTURAL_READERS => None,
            reader => Some(ProgramPointId::new(reader - 1)),
        }
    }

    /// Every operand read by a structural row, one entry per read.
    fn structural_value_reads(&self) -> Vec<SemanticValueRead> {
        let guards: Vec<_> = self
            .guard_facts
            .iter()
            .map(|g| (g.point, g.subject, g.predicate))
            .collect();
        let switch_values: Vec<_> = self
            .switch_facts
            .iter()
            .flat_map(|s| {
                s.selector
                    .into_iter()
                    .map(|v| (s.point, v, "switch_selector"))
                    .chain(s.cases.iter().map(|c| (s.point, c.value, "switch_case")))
            })
            .collect();
        read_value_rows(&ValueReadRows {
            points: &self.points,
            memory_locations: &self.memory_locations,
            captures: &self.captures,
            call_sites: &self.call_sites,
            drops: &self.drops,
            move_outs: &self.move_outs,
            scope_ends: &self.scope_ends,
            pointer_origins: &self.pointer_origins,
            pointer_aliases: &self.pointer_aliases,
            pointer_accesses: &self.pointer_accesses,
            pointer_invalidations: &self.pointer_invalidations,
            guarded_pattern_projections: &self.guarded_pattern_projections,
            cleanup_chains: &self.cleanup_chains,
            guards: &guards,
            switch_values: &switch_values,
        })
    }

    /// Reserve the lazy used-value index before artifact admission.
    pub fn used_values_index_reserved_bytes(&self) -> u64 {
        brokk_bifrost_core::allocation_size::conservative_heap_bytes(
            self.values.len() * size_of::<u32>(),
        ) as u64
    }

    /// Reserve the lazy gap index before artifact admission. The index keeps
    /// each gap in at most one of five boxed slices, chosen by its subject, so
    /// each slice is weighed as its own allocation.
    pub fn call_gap_index_reserved_bytes(&self) -> u64 {
        let mut counts = [0usize; CALL_GAP_SLICE_ROW_BYTES.len()];
        for gap in self.gaps.iter() {
            if let Some(slice) = call_gap_slice(&gap.subject) {
                counts[slice] += 1;
            }
        }
        counts
            .iter()
            .zip(CALL_GAP_SLICE_ROW_BYTES)
            .map(|(count, row)| {
                brokk_bifrost_core::allocation_size::conservative_heap_bytes(
                    count.saturating_mul(row),
                ) as u64
            })
            .fold(0u64, u64::saturating_add)
    }

    /// Bytes of the gap index if it has been built, for tests that compare it
    /// with the reservation.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn call_gap_index_built_bytes(&self) -> Option<u64> {
        let scopes = self.call_gap_derived.scopes.get()?;
        let heap = brokk_bifrost_core::allocation_size::conservative_heap_bytes;
        Some(
            [
                size_of_val(&*scopes.procedure),
                size_of_val(&*scopes.points),
                size_of_val(&*scopes.values),
                size_of_val(&*scopes.calls),
                size_of_val(&*scopes.cleanup_owners),
            ]
            .into_iter()
            .map(|bytes| heap(bytes) as u64)
            .fold(0, u64::saturating_add),
        )
    }

    /// Reserve the largest lazy dominance payload before artifact admission.
    /// The inline cell is already included in size_of::<ProcedureSemantics>.
    pub fn callable_selection_dominance_reserved_bytes(&self) -> u64 {
        (brokk_bifrost_core::allocation_size::conservative_heap_bytes(
            self.points.len().saturating_mul(size_of::<u32>()),
        ) as u64)
            .saturating_add((size_of::<usize>() * 2) as u64)
    }

    /// Values introduced at a callable-selection boundary to prepare its
    /// receiver are not additional evaluations of the written operand. Follow
    /// their defining effects at that boundary, not their value kind or type.
    pub fn implicit_receiver_preparation_values(&self) -> HashSet<ValueId> {
        let mut prepared = self.receiver_preparation_values();
        for (point, index) in self.receiver_preparation_memory_events(&prepared) {
            match self.points()[point.index()].events[index].effect {
                SemanticEffect::MemoryLoad { result, .. } => {
                    prepared.insert(result);
                }
                SemanticEffect::MemoryStore { value, .. } => {
                    prepared.insert(value);
                }
                _ => unreachable!("preparation memory events are loads or stores"),
            }
        }
        prepared
    }

    /// Internal field snapshots of an implicit receiver copy, keyed by exact
    /// event occurrence. These remain heap/flow operations, but do not denote
    /// field accesses written in the source.
    pub fn implicit_receiver_preparation_memory_events(&self) -> HashSet<(ProgramPointId, usize)> {
        self.receiver_preparation_memory_events(&self.receiver_preparation_values())
    }

    fn receiver_preparation_memory_events(
        &self,
        prepared: &HashSet<ValueId>,
    ) -> HashSet<(ProgramPointId, usize)> {
        let mut snapshots = HashSet::default();
        for point in self.points() {
            for transfer in &point.events {
                let SemanticEffect::ValueFlow {
                    kind:
                        ValueFlowKind::Transfer(ValueTransfer {
                            kind: TransferKind::AggregateCopy,
                            ..
                        }),
                    source,
                    target,
                } = transfer.effect
                else {
                    continue;
                };
                if !prepared.contains(&target) {
                    continue;
                }
                for (store_index, store) in point.events.iter().enumerate() {
                    if store.source != transfer.source {
                        continue;
                    }
                    let SemanticEffect::MemoryStore {
                        location,
                        value: stored,
                        ..
                    } = store.effect
                    else {
                        continue;
                    };
                    let Some(MemoryLocationKind::Field { base, member }) =
                        self.memory_location(location).map(|row| &row.kind)
                    else {
                        continue;
                    };
                    if *base != target {
                        continue;
                    }
                    // The destination and source field must be the same exact
                    // declaration, and the stored value must come from that
                    // snapshot load through boundary-local copy effects.
                    let mut origins = HashSet::default();
                    let mut pending = vec![stored];
                    while let Some(value) = pending.pop() {
                        if !origins.insert(value) {
                            continue;
                        }
                        for definition in &point.events[..store_index] {
                            if definition.source != transfer.source {
                                continue;
                            }
                            match definition.effect {
                                SemanticEffect::Assignment {
                                    target,
                                    value: input,
                                } if target == value => pending.push(input),
                                SemanticEffect::ValueFlow {
                                    kind:
                                        ValueFlowKind::Transfer(ValueTransfer {
                                            kind: TransferKind::Copy | TransferKind::AggregateCopy,
                                            ..
                                        }),
                                    source: input,
                                    target,
                                } if target == value => pending.push(input),
                                _ => {}
                            }
                        }
                    }
                    for (load_index, load) in point.events[..store_index].iter().enumerate() {
                        if load.source != transfer.source {
                            continue;
                        }
                        let SemanticEffect::MemoryLoad {
                            location, result, ..
                        } = load.effect
                        else {
                            continue;
                        };
                        if origins.contains(&result) && self.memory_location(location).is_some_and(|row|
                            matches!(&row.kind, MemoryLocationKind::Field { base, member: selected } if *base == source && selected == member)) {
                            snapshots.insert((point.id, load_index));
                            snapshots.insert((point.id, store_index));
                        }
                    }
                }
            }
        }
        snapshots
    }

    fn receiver_preparation_values(&self) -> HashSet<ValueId> {
        let mut prepared = HashSet::default();
        for point in self.points() {
            for event in &point.events {
                let SemanticEffect::CallableReference { result, callable } = &event.effect else {
                    continue;
                };
                // The boundary must be the selected callable expression,
                // rather than a whole invocation that also evaluates operands.
                if self.value(*result).is_none_or(|callee| {
                    self.source_mapping(callee.source)
                        .zip(self.source_mapping(event.source))
                        .is_none_or(|(value, boundary)| {
                            value.kind != SourceMappingKind::Exact
                                || boundary.kind != SourceMappingKind::Exact
                                || value.locator.path() != boundary.locator.path()
                                || value.locator.declaration() != boundary.locator.declaration()
                                || value.locator.anchor().span() != boundary.locator.anchor().span()
                        })
                }) {
                    continue;
                }
                let Some(receiver) = callable.bound_receiver else {
                    continue;
                };
                let Some(receiver_value) = self.value(receiver) else {
                    continue;
                };
                let Some(operand) = self.source_mapping(receiver_value.source) else {
                    continue;
                };
                let Some(boundary) = self.source_mapping(event.source) else {
                    continue;
                };
                let operand_span = operand.locator.anchor().span();
                let boundary_span = boundary.locator.anchor().span();
                if !(boundary_span.start_byte() <= operand_span.start_byte()
                    && operand_span.end_byte() < boundary_span.end_byte())
                {
                    continue;
                }
                let mut pending = vec![receiver];
                while let Some(value) = pending.pop() {
                    if self
                        .pointer_aliases()
                        .iter()
                        .any(|alias| alias.point == point.id && alias.pointer == value)
                        && self.value(value).is_some_and(|value| {
                            self.same_source_occurrence(value.source, receiver_value.source)
                        })
                    {
                        prepared.insert(value);
                    }
                    if prepared.contains(&value)
                        || self.value(value).is_none_or(|value| {
                            !self.same_source_occurrence(value.source, receiver_value.source)
                        })
                    {
                        continue;
                    }
                    for definition in &point.events {
                        if definition.source != event.source {
                            continue;
                        }
                        let input = match definition.effect {
                            SemanticEffect::ValueFlow {
                                kind:
                                    ValueFlowKind::Transfer(ValueTransfer {
                                        kind: TransferKind::Copy | TransferKind::AggregateCopy,
                                        ..
                                    }),
                                source,
                                target,
                            } if target == value => Some(source),
                            SemanticEffect::MemoryLoad {
                                result, location, ..
                            } if result == value && value != receiver => {
                                match self
                                    .memory_location(location)
                                    .map(|location| &location.kind)
                                {
                                    Some(MemoryLocationKind::Dereference { address }) => {
                                        Some(*address)
                                    }
                                    _ => None,
                                }
                            }
                            _ => None,
                        };
                        if let Some(input) = input {
                            prepared.insert(value);
                            pending.push(input);
                        }
                    }
                }
            }
        }
        prepared
    }

    /// Return a receiver fact proved by the callable evaluation at this call.
    ///
    /// Target resolution is deliberately irrelevant: a language adapter can
    /// prove from local syntax that `package.Function(...)` evaluates a free
    /// function even when the external target remains open. Missing,
    /// incomplete, duplicate, or contradictory callable-reference evidence
    /// returns `None` instead of turning absent semantic support into a fact.
    pub fn proven_caller_receiver_binding(&self, id: CallSiteId) -> Option<CallerReceiverBinding> {
        let callable = self.proven_callee_reference(id)?;
        self.caller_receiver_binding_for(id, callable)
    }

    /// The one callable reference that a proven, complete call evaluates as
    /// its callee, when that reference is itself proven and complete.
    /// Missing, incomplete, duplicate, or contradictory evidence returns
    /// `None`. This scans the procedure's selection events, so a caller that
    /// needs several facts about one call should read it once.
    pub fn proven_callee_reference(&self, id: CallSiteId) -> Option<&CallableValue> {
        let call = self.call_site(id)?;
        let call_evidence = self.evidence_row(call.evidence)?;
        if !matches!(call_evidence.proof, ProofStatus::Proven)
            || !matches!(call_evidence.completeness, EvidenceCompleteness::Complete)
        {
            return None;
        }

        let selections = self.callable_selection_events(id);
        let mut references = selections.iter().filter_map(|(_, _, event)| {
            let SemanticEffect::CallableReference { result, callable } = &event.effect else {
                return None;
            };
            (*result == call.callee).then_some((*event, callable))
        });
        let (event, callable) = references.next()?;
        if references.next().is_some() {
            return None;
        }
        let event_evidence = self.evidence_row(event.evidence)?;
        if !matches!(event_evidence.proof, ProofStatus::Proven)
            || !matches!(event_evidence.completeness, EvidenceCompleteness::Complete)
        {
            return None;
        }
        Some(callable)
    }

    /// How a call's receiver relates to a callable reference already proven
    /// by [`Self::proven_callee_reference`].
    pub fn caller_receiver_binding_for(
        &self,
        id: CallSiteId,
        callable: &CallableValue,
    ) -> Option<CallerReceiverBinding> {
        let call = self.call_site(id)?;
        match (call.receiver, callable.kind, callable.bound_receiver) {
            (Some(receiver), CallableReferenceKind::BoundMethod, Some(bound_receiver))
                if self.selected_receiver_matches(id, bound_receiver) =>
            {
                Some(CallerReceiverBinding::Bound(receiver))
            }
            (Some(receiver), CallableReferenceKind::ModuleQualified { qualifier }, None)
                if receiver == qualifier =>
            {
                Some(CallerReceiverBinding::ModuleQualified(qualifier))
            }
            (None, CallableReferenceKind::TypeQualifiedMethod { qualifier }, None) => {
                Some(CallerReceiverBinding::TypeQualified(qualifier))
            }
            (None, CallableReferenceKind::Function | CallableReferenceKind::StaticMethod, None) => {
                Some(CallerReceiverBinding::Absent)
            }
            _ => None,
        }
    }

    pub fn source_mapping(&self, id: SourceMappingId) -> Option<&SourceMapping> {
        self.source_mappings.get(id.index())
    }

    fn source_locator(&self, id: SourceMappingId) -> Option<&SemanticLocator> {
        self.source_mapping(id).map(|mapping| &mapping.locator)
    }

    pub fn evidence_row(&self, id: EvidenceId) -> Option<&Evidence> {
        self.evidence_rows.get(id.index())
    }

    pub fn gap(&self, id: SemanticGapId) -> Option<&SemanticGap> {
        self.gaps.get(id.index())
    }

    pub fn block(&self, id: BlockId) -> Option<&BasicBlock> {
        self.blocks.get(id.index())
    }

    pub fn point(&self, id: ProgramPointId) -> Option<&ProgramPoint> {
        self.points.get(id.index())
    }
}

/// Resolve every declared guard arm against the canonical control-edge table.
///
/// The lowerer names an arm by destination and edge kind because edge IDs only
/// exist once the table is sorted. Validation has already proved that a
/// declared arm names an edge leaving the guard's own point, so the lookup is a
/// scan of that point's outgoing row -- at most a handful of edges -- and never
/// fails for a declared arm.
fn freeze_guard_facts(cfg: &ControlFlowGraph, parts: &[GuardFactParts]) -> Box<[GuardFact]> {
    let resolve = |point: ProgramPointId, arm: Option<GuardArm>| {
        let arm = arm?;
        cfg.successor_edges(point)
            .find(|(_, edge)| edge.target_point == arm.target_point && edge.kind == arm.kind)
            .map(|(id, _)| id)
    };
    parts
        .iter()
        .map(|guard| GuardFact {
            id: guard.id,
            point: guard.point,
            subject: guard.subject,
            predicate: guard.predicate,
            true_edge: resolve(guard.point, guard.true_arm),
            false_edge: resolve(guard.point, guard.false_arm),
            source: guard.source,
            evidence: guard.evidence,
        })
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

fn freeze_switch_facts(cfg: &ControlFlowGraph, parts: &[SwitchFactParts]) -> Box<[SwitchFact]> {
    let resolve = |edge: SwitchEdgeParts| {
        cfg.successor_edges(edge.source_point)
            .find(|(_, candidate)| {
                candidate.target_point == edge.arm.target_point && candidate.kind == edge.arm.kind
            })
            .map(|(id, _)| id)
            .expect("validated switch edge resolves in the frozen CFG")
    };
    parts
        .iter()
        .map(|fact| SwitchFact {
            id: fact.id,
            kind: fact.kind,
            point: fact.point,
            selector: fact.selector,
            selector_domain: fact.selector_domain,
            cases: fact
                .cases
                .iter()
                .map(|case| SwitchCaseFact {
                    value: case.value,
                    edge: resolve(case.edge),
                })
                .collect(),
            default_edge: fact.default_edge.map(resolve),
            default_present: fact.default_present,
            source: fact.source,
            evidence: fact.evidence,
        })
        .collect()
}

fn duplicate_value_ordinals(
    values: &[SemanticValue],
    source_mappings: &[SourceMapping],
) -> Result<Box<[(ValueId, u32)]>, SemanticIrError> {
    duplicate_value_ordinals_by(values, |source| {
        &source_mappings
            .get(source.index())
            .expect("validated semantic value source")
            .locator
    })
}

fn duplicate_value_ordinals_by<K>(
    values: &[SemanticValue],
    source_group: impl Fn(SourceMappingId) -> K,
) -> Result<Box<[(ValueId, u32)]>, SemanticIrError>
where
    K: Copy + Eq + Hash,
{
    let mut totals = HashMap::<(K, &'static str), usize>::default();
    for value in values {
        if matches!(value.kind, SemanticValueKind::Parameter { .. }) {
            continue;
        }
        *totals
            .entry((source_group(value.source), value.kind.label()))
            .or_default() += 1;
    }

    let mut seen = HashMap::<(K, &'static str), usize>::default();
    let mut result = Vec::new();
    for value in values {
        if matches!(value.kind, SemanticValueKind::Parameter { .. }) {
            continue;
        }
        let key = (source_group(value.source), value.kind.label());
        if totals.get(&key).copied().unwrap_or_default() < 2 {
            continue;
        }
        let ordinal = seen.entry(key).or_default();
        let current = checked_value_ordinal(*ordinal)?;
        *ordinal = ordinal.saturating_add(1);
        result.push((value.id, current));
    }
    Ok(result.into_boxed_slice())
}

fn checked_value_ordinal(ordinal: usize) -> Result<u32, SemanticIrError> {
    u32::try_from(ordinal).map_err(|_| {
        SemanticIrError::artifact(
            SemanticIrErrorKind::ResourceLimit,
            "semantic value identity ordinal does not fit in u32",
        )
    })
}

#[cfg(test)]
mod value_identity_tests {

    use crate::analyzer::semantic::ir::artifact::*;

    fn value(id: u32, source: u32, kind: SemanticValueKind) -> SemanticValue {
        SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(id),
            kind,
            source: SourceMappingId::new(source),
            evidence: EvidenceId::new(0),
        }
    }

    #[test]
    fn duplicate_non_parameter_values_receive_sparse_structural_ordinals() {
        let values = [
            value(0, 0, SemanticValueKind::Exception),
            value(1, 1, SemanticValueKind::Local),
            value(2, 0, SemanticValueKind::Exception),
            value(
                3,
                0,
                SemanticValueKind::Parameter {
                    ordinal: 7,
                    multiplicity: FormalMultiplicity::One,
                    name: None,
                    passing_mode: FormalParameterPassingMode::PositionalOrNamed,
                },
            ),
        ];

        assert_eq!(
            duplicate_value_ordinals_by(&values, |_| 0_u32)
                .unwrap()
                .as_ref(),
            [(ValueId::new(0), 0), (ValueId::new(2), 1)]
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn value_identity_ordinal_overflow_is_a_typed_stop() {
        assert_eq!(checked_value_ordinal(u32::MAX as usize).unwrap(), u32::MAX);
        let error = checked_value_ordinal(u32::MAX as usize + 1).unwrap_err();
        assert!(matches!(
            SemanticArtifactBuildError::from(error),
            SemanticArtifactBuildError::IndexOverflow(_)
        ));
    }
}

type CallPhasePointIndex = HashMap<ValueId, Box<[ProgramPointId]>>;
type CallResultSiteIndex = HashMap<(ValueId, ProgramPointId), Box<[CallSiteId]>>;

fn index_call_phases(
    call_sites: &[SemanticCallSite],
) -> (CallPhasePointIndex, CallResultSiteIndex) {
    let mut indexed = HashMap::<ValueId, Vec<ProgramPointId>>::default();
    let mut indexed_pairs = HashSet::default();
    let mut result_sites = HashMap::<(ValueId, ProgramPointId), Vec<CallSiteId>>::default();
    let mut push = |value, point| {
        if indexed_pairs.insert((value, point)) {
            indexed.entry(value).or_default().push(point);
        }
    };
    for call in call_sites {
        push(call.callee, call.point);
        if let Some(point) = call.result_observation().map(|site| site.point()) {
            for result in call.normal_result_values() {
                push(result, point);
                result_sites
                    .entry((result, point))
                    .or_default()
                    .push(call.id);
            }
        }
        if let (Some(thrown), Some(point)) = (call.thrown, call.exceptional_continuation.target()) {
            push(thrown, point);
        }
    }
    let phase_points = indexed
        .into_iter()
        .map(|(value, mut points)| {
            points.sort_unstable();
            (value, points.into_boxed_slice())
        })
        .collect();
    let result_sites = result_sites
        .into_iter()
        .map(|(site, calls)| (site, calls.into_boxed_slice()))
        .collect();
    (phase_points, result_sites)
}

/// A hash index of boxed slices: the table's bucket allocation (by its
/// capacity, which counts buckets rather than entries) and each payload's own
/// allocation, all rounded to what the allocator occupies.
fn boxed_slice_index_retained_bytes<K, V>(index: &HashMap<K, Box<[V]>>) -> u64 {
    use brokk_bifrost_core::allocation_size::{conservative_heap_bytes, hash_table_heap_bytes};
    index.values().fold(
        hash_table_heap_bytes(index.capacity(), size_of::<(K, Box<[V]>)>()) as u64,
        |retained, payload| {
            retained
                .saturating_add(conservative_heap_bytes(std::mem::size_of_val(&**payload)) as u64)
        },
    )
}

struct CandidateEvidence {
    value: Arc<dyn std::any::Any + Send + Sync>,
    bytes: usize,
}

impl std::fmt::Debug for CandidateEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CandidateEvidence")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// One immutable interpretation of one mounted source snapshot.
#[derive(Debug)]
pub struct SemanticArtifact {
    /// Guarded IR shares the lifetime and allocation identity of this base.
    /// Flows and admission decisions remain per acquisition.
    candidate_arena: std::sync::OnceLock<std::sync::Mutex<CandidateArena>>,
    /// The weight of this artifact's guarded alternates, computed on first use.
    /// Alternates are fixed at construction, so it never changes; lease
    /// registration weighs a reused artifact on every request.
    alternates_weight: std::sync::OnceLock<u64>,
    candidate_evidence: Option<CandidateEvidence>,
    pub(crate) charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    pub(crate) exclusive_credit: u64,
    construction_peak: u64,
    pub(crate) construction_reservation:
        std::sync::Mutex<Option<brokk_bifrost_core::execution_memory_budget::MemoryReservation>>,
    pub(crate) cache_pins: Arc<ArtifactCachePins>,
    #[doc(hidden)]
    pub query_source: Option<Arc<str>>,
    key: SemanticArtifactKey,
    materialization_id: SemanticArtifactMaterializationId,
    capabilities: SemanticCapabilities,
    work: SemanticWork,
    /// The immutable base container, shared with every artifact over the same
    /// stored publication. `None` only for an ownership projection, which
    /// routes every base accessor to its own base artifact.
    base: Option<Arc<ArtifactBase>>,
    /// A guarded candidate child's own copies of the procedures that carry an
    /// alternate, sorted by id. Each shares its rows with the base procedure.
    /// Empty for every other artifact.
    guarded: Box<[ProcedureSemantics]>,
    /// Call-source extents of this child's alternates (flag set), with their own
    /// running maximum. The base extents never contain alternates when a
    /// child shares them.
    alternate_extents: Box<[CallSourceExtent]>,
    ownership_projection: Option<Box<OwnershipProjection>>,
}

/// The base rows and base-derived indexes of one artifact: the part a root
/// and a guarded candidate child over the same stored publication share.
///
/// This container is the unit of sharing and of accounting. Root and child
/// each hold their own strong `Arc<ArtifactBase>`, and the container holds no
/// artifact, so there is no ownership cycle. Every procedure body is reachable
/// only through a container someone holds: a child's guarded wrappers clone
/// bodies out of the container it also holds, never the reverse, so the pin
/// that keeps the container's charge outlives every reachable body.
#[doc(hidden)]
#[derive(Debug)]
pub struct ArtifactBase {
    base_work: SemanticWork,
    go_predeclared_builtin_assumptions: Box<[GoPredeclaredBuiltin]>,
    procedures: Box<[ProcedureSlot]>,
    procedures_by_locator: HashMap<SemanticLocator, ProcedureId>,
    /// Procedures lexically enclosed by each procedure, built once from the
    /// validated parent links so a closure walk never rescans the procedure
    /// table per visited procedure (#2640, #2951).
    lexical_children: HashMap<ProcedureId, Box<[ProcedureId]>>,
    /// Source hull of each procedure's call-site mappings, sorted by start.
    /// Built once so a range lookup examines only procedures that can own a
    /// call site containing the range.
    call_source_extents: Box<[CallSourceExtent]>,
    /// Unavailable slots without a certified bound, kept outside the prefix index.
    filewide_call_owners: Box<[ProcedureId]>,
    /// The sealed `row_digest` of the stored publication these rows were
    /// decoded from in one snapshot. `None` when the rows were lowered from
    /// source or built by a test: such a base is never reused for a child.
    publication: Option<StableDigest>,
    exceeded_partial_flow_procedures: Box<[u32]>,
    /// Keeps this container's own budget charge, its weight under
    /// `artifact_base_retained_bytes` and nothing else, until the last holder of
    /// the container drops. A holder's own charge covers only what it holds
    /// alone, so dropping the root never releases the rows a child still holds.
    pin: std::sync::OnceLock<brokk_bifrost_core::retention_budget::AllocationPin>,
    /// The container's census weight. Its rows and indexes are immutable, so the
    /// walk over the procedure table runs once, not on every lease observation.
    weight: std::sync::OnceLock<u64>,
}

impl ArtifactBase {
    /// The stored publication these rows are bound to, if any.
    pub fn publication(&self) -> Option<StableDigest> {
        self.publication
    }

    /// Sorted base procedure indices stopped by the stored producer.
    pub fn exceeded_partial_flow_procedures(&self) -> &[u32] {
        &self.exceeded_partial_flow_procedures
    }

    /// The container's weight, computed by `compute` on first use.
    pub(crate) fn weight_with(&self, compute: impl FnOnce() -> u64) -> u64 {
        *self.weight.get_or_init(compute)
    }

    /// The container's own charge, when it holds one.
    pub(crate) fn pin(&self) -> Option<&brokk_bifrost_core::retention_budget::AllocationPin> {
        self.pin.get()
    }

    /// Retained row census of the base procedures, excluding any guarded rows.
    pub const fn base_work(&self) -> SemanticWork {
        self.base_work
    }

    pub(crate) fn procedure_table(&self) -> &[ProcedureSlot] {
        &self.procedures
    }

    /// The Go builtin assumptions this container holds for its artifacts.
    pub(crate) fn go_predeclared_builtin_assumptions(&self) -> &[GoPredeclaredBuiltin] {
        &self.go_predeclared_builtin_assumptions
    }

    /// The locator index: its bucket allocation and the heap each key owns.
    /// Each key is a shallow clone of its procedure's locator that shares the
    /// path and declaration allocations, so the base's weight charges the
    /// shared pieces once through the walk's ledger.
    pub(crate) fn procedures_by_locator_retained_bytes(
        &self,
        shared: &mut crate::analyzer::semantic::retained_weight::SharedAllocations,
    ) -> u64 {
        self.procedures_by_locator.keys().fold(
            brokk_bifrost_core::allocation_size::hash_table_heap_bytes(
                self.procedures_by_locator.capacity(),
                size_of::<(SemanticLocator, ProcedureId)>(),
            ) as u64,
            |bytes, key| {
                bytes.saturating_add(
                    crate::analyzer::semantic::retained_weight::locator(key, shared).shared(),
                )
            },
        )
    }

    pub(crate) fn lexical_children_index_retained_bytes(&self) -> u64 {
        boxed_slice_index_retained_bytes(&self.lexical_children)
    }

    pub(crate) fn call_source_extents_retained_bytes(&self) -> u64 {
        let extents = brokk_bifrost_core::allocation_size::conservative_heap_bytes(
            self.call_source_extents
                .len()
                .saturating_mul(size_of::<CallSourceExtent>()),
        ) as u64;
        extents.saturating_add(if self.filewide_call_owners.is_empty() {
            0
        } else {
            brokk_bifrost_core::allocation_size::conservative_heap_bytes(
                self.filewide_call_owners
                    .len()
                    .saturating_mul(size_of::<ProcedureId>()),
            ) as u64
        })
    }
}

struct FullyValidatedArtifact {
    key: SemanticArtifactKey,
    capabilities: SemanticCapabilities,
    procedure_parts: Vec<ProcedureSemanticsParts>,
    assumptions: Vec<GoPredeclaredBuiltin>,
    base_work: SemanticWork,
    work: SemanticWork,
}

/// A demand view owns one target and shares every unrelated body and index.
#[derive(Debug)]
struct OwnershipProjection {
    base: Arc<SemanticArtifact>,
    target: ProcedureSemantics,
    owned_bytes: u64,
    /// The native base container that charges the original body this
    /// projection shares, and the weight of that body in it (its rows and
    /// derived indexes). Present only when the container's own charge provably
    /// covers the body: see `charged_original_container`.
    shared_original: Option<SharedOriginal>,
}

#[derive(Debug)]
struct SharedOriginal {
    container: Arc<ArtifactBase>,
    bytes: u64,
}

/// Dense logical procedure table backed by either an ordinary artifact or a
/// shared base plus one demand-local substitution. No table is copied.
#[derive(Clone, Copy)]
pub struct SemanticProcedures<'a>(&'a SemanticArtifact);

impl<'a> SemanticProcedures<'a> {
    pub fn len(self) -> usize {
        self.0.slot_base().base_work.procedures
    }
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }
    pub fn get(self, index: usize) -> Option<&'a ProcedureSemantics> {
        self.0
            .procedure(ProcedureId::new(u32::try_from(index).ok()?))
    }
    pub fn first(self) -> Option<&'a ProcedureSemantics> {
        self.iter().next()
    }
    pub fn iter(self) -> SemanticProcedureIter<'a> {
        SemanticProcedureIter {
            table: self,
            indices: 0..self.0.slot_count(),
        }
    }
}
#[derive(Clone)]
pub struct SemanticProcedureIter<'a> {
    table: SemanticProcedures<'a>,
    indices: std::ops::Range<usize>,
}
impl<'a> Iterator for SemanticProcedureIter<'a> {
    type Item = &'a ProcedureSemantics;
    fn next(&mut self) -> Option<Self::Item> {
        self.indices
            .by_ref()
            .find_map(|index| self.table.get(index))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.indices.len()))
    }
}
impl DoubleEndedIterator for SemanticProcedureIter<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.indices
            .by_ref()
            .rev()
            .find_map(|index| self.table.get(index))
    }
}
impl<'a> IntoIterator for SemanticProcedures<'a> {
    type Item = &'a ProcedureSemantics;
    type IntoIter = SemanticProcedureIter<'a>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
impl std::fmt::Debug for SemanticProcedures<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}
impl std::ops::Index<usize> for SemanticProcedures<'_> {
    type Output = ProcedureSemantics;
    fn index(&self, index: usize) -> &Self::Output {
        self.get(index).expect("procedure index")
    }
}

/// The hull of one procedure's call-site source mappings. `max_end_byte` is
/// the largest `end_byte` of this entry and of every earlier entry in start
/// order, so a backward scan can stop once no earlier entry reaches a range.
#[derive(Debug, Clone, Copy)]
struct CallSourceExtent {
    procedure: ProcedureId,
    start_byte: usize,
    end_byte: usize,
    max_end_byte: usize,
    candidate_macro_alternate: bool,
}

#[derive(Debug, Default)]
struct CandidateArena {
    live: std::sync::Weak<SemanticArtifact>,
    retained: Option<Arc<SemanticArtifact>>,
}

impl SemanticArtifact {
    /// Computed execution bytes needed to construct this artifact.
    #[doc(hidden)]
    pub fn construction_peak(&self) -> u64 {
        self.construction_peak
    }

    /// Set before the artifact is published to any cache or reader.
    #[doc(hidden)]
    pub fn set_construction_peak(&mut self, peak: u64) {
        self.construction_peak = peak;
    }

    #[doc(hidden)]
    pub fn candidate_evidence(&self) -> Option<&Arc<dyn std::any::Any + Send + Sync>> {
        self.candidate_evidence
            .as_ref()
            .map(|evidence| &evidence.value)
    }

    /// Attach the evidence receipt. `payload_bytes` is the exact payload the
    /// resident census counts in `owned_text_bytes` (request admission);
    /// `retained_bytes` is what the retention budget charges for it, rounded
    /// to the allocator's usable sizes. The two are never interchangeable: a
    /// rounded value in the census would change which requests are admitted.
    #[doc(hidden)]
    pub fn attach_candidate_evidence(
        &mut self,
        evidence: Arc<dyn std::any::Any + Send + Sync>,
        payload_bytes: usize,
        retained_bytes: usize,
    ) {
        assert!(self.candidate_evidence.is_none());
        self.work.owned_text_bytes = self.work.owned_text_bytes.saturating_add(payload_bytes);
        self.candidate_evidence = Some(CandidateEvidence {
            value: evidence,
            bytes: retained_bytes,
        });
    }

    /// Include retained projection rows in the complete-artifact census.
    #[doc(hidden)]
    pub fn include_candidate_census(&mut self, census: SemanticWork) {
        self.work = self.work.saturating_add(census);
    }

    #[doc(hidden)]
    pub fn candidate_evidence_retained_bytes(&self) -> usize {
        self.candidate_evidence
            .as_ref()
            .map_or(0, |evidence| evidence.bytes)
    }

    #[doc(hidden)]
    pub fn try_candidate_arena<E>(
        &self,
        build: impl FnOnce() -> Result<Option<Arc<Self>>, E>,
    ) -> Result<Option<Arc<Self>>, E> {
        assert!(
            !self.has_executable_projection(),
            "an executable body cannot acquire a macro arena"
        );
        let mut slot = self
            .candidate_arena
            .get_or_init(Default::default)
            .lock()
            .expect("candidate arena mutex poisoned");
        if let Some(live) = slot.live.upgrade() {
            return Ok(Some(live));
        }
        let Some(artifact) = build()? else {
            return Ok(None);
        };
        assert!(
            !artifact.has_executable_projection(),
            "a macro arena cannot retain an executable body"
        );
        slot.live = Arc::downgrade(&artifact);
        slot.retained = artifact.charge.is_charged().then(|| Arc::clone(&artifact));
        Ok(Some(artifact))
    }

    #[doc(hidden)]
    pub fn canonical_candidate_arena(&self, artifact: Arc<Self>) -> Arc<Self> {
        assert!(
            !self.has_executable_projection(),
            "an executable body cannot acquire a macro arena"
        );
        debug_assert_eq!(self.key(), artifact.key());
        debug_assert_eq!(self.capabilities(), artifact.capabilities());
        assert!(
            !artifact.has_executable_projection(),
            "a macro arena cannot canonicalize an executable body"
        );
        let mut slot = self
            .candidate_arena
            .get_or_init(Default::default)
            .lock()
            .expect("candidate arena mutex poisoned");
        if let Some(live) = slot.live.upgrade() {
            return live;
        }
        slot.live = Arc::downgrade(&artifact);
        slot.retained = artifact.charge.is_charged().then(|| Arc::clone(&artifact));
        artifact
    }

    #[doc(hidden)]
    pub fn candidate_arena_retained_bytes(&self) -> u64 {
        self.candidate_arena.get().map_or(0, |slot| {
            let slot = slot.lock().expect("candidate arena mutex poisoned");
            slot.retained.as_ref().map_or(0, |arena| {
                let bytes =
                    crate::analyzer::semantic::service::semantic_artifact_retained_bytes(arena);
                // A child over this artifact's own base container does not add it again.
                match (self.base.as_ref(), arena.base.as_ref()) {
                    (Some(own), Some(shared)) if Arc::ptr_eq(own, shared) => bytes.saturating_sub(
                        crate::analyzer::semantic::service::artifact_base_retained_bytes(own),
                    ),
                    _ => bytes,
                }
            })
        })
    }

    /// Borrow the actual retained arena owner without building a census or
    /// copying its graph. The callback must not reenter this artifact's slot.
    #[doc(hidden)]
    pub fn for_each_retained_candidate_arena(&self, mut visit: impl FnMut(&Arc<Self>)) {
        if let Some(slot) = self.candidate_arena.get() {
            let slot = slot.lock().expect("candidate arena mutex poisoned");
            if let Some(arena) = &slot.retained {
                visit(arena);
            }
        }
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub(crate) fn retained_candidate_arena_for_test(&self) -> Option<Arc<Self>> {
        let slot = self.candidate_arena.get()?;
        {
            let slot = slot.lock().expect("candidate arena mutex poisoned");
            slot.retained.as_ref().map(Arc::clone)
        }
    }

    /// Attach decoded guarded parts before the ordinary full artifact validation.
    /// M4 uses this entry point to freeze alternatives in their base context.
    pub fn try_new_with_candidate_alternates(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        base_parts: Vec<ProcedureSemanticsParts>,
        alternates: impl IntoIterator<Item = (ProcedureSemanticsParts, Box<[CandidateRecord]>)>,
    ) -> Result<Self, SemanticIrError> {
        let mut budget = SemanticBudget::producer();
        Self::try_new_with_candidate_alternates_and_budget(
            key,
            capabilities,
            base_parts,
            alternates,
            &mut budget,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .map_err(|error| match error {
            SemanticArtifactBuildError::Invalid(error)
            | SemanticArtifactBuildError::IndexOverflow(error) => error,
            SemanticArtifactBuildError::Cancelled => SemanticIrError::artifact(
                SemanticIrErrorKind::Cancelled,
                "semantic validation cancelled",
            ),
            SemanticArtifactBuildError::ExceededBudget(error) => {
                SemanticIrError::artifact(SemanticIrErrorKind::ResourceLimit, error.to_string())
            }
            SemanticArtifactBuildError::Memory(error) => {
                SemanticIrError::artifact(SemanticIrErrorKind::ResourceLimit, format!("{error:?}"))
            }
        })
    }

    /// Attach guarded parts and charge their complete census to the caller.
    pub fn try_new_with_candidate_alternates_and_budget(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        mut base_parts: Vec<ProcedureSemanticsParts>,
        alternates: impl IntoIterator<Item = (ProcedureSemanticsParts, Box<[CandidateRecord]>)>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticArtifactBuildError> {
        for (alternate, candidates) in alternates {
            let id = alternate.id;
            // Candidate-record validation builds temporary anchor and call
            // sets before attaching the alternate. Admit them before that
            // validation, and release them before the next candidate.
            let candidate_work = super::validation::measure_procedure_work(&alternate);
            let candidate_bytes = super::validation::validation_scratch_bytes(candidate_work);
            let mut scratch = budget.construction_reservation();
            scratch.reserve(usize::try_from(candidate_bytes).unwrap_or(usize::MAX))?;
            let base = base_parts
                .get_mut(id.index())
                .filter(|base| base.id == id)
                .ok_or_else(|| {
                    SemanticIrError::procedure(
                        id,
                        SemanticIrErrorKind::OutOfBounds,
                        "unknown guarded procedure",
                    )
                })?;
            base.try_attach_candidate_macro_alternate(alternate, candidates)
                .map_err(|detail| {
                    SemanticIrError::procedure(id, SemanticIrErrorKind::CallContract, detail)
                })?;
        }
        // The selective candidate parts hand-over belongs to M2. Validation
        // scratch is still admitted here and released before returning.
        let (scratch_bytes, _) = Self::validation_memory_bounds(&key, &base_parts);
        let mut scratch = budget.construction_reservation();
        scratch.reserve(scratch_bytes)?;
        Self::try_new_after_validation_admission(
            key,
            capabilities,
            base_parts,
            budget,
            cancellation,
            false,
        )
    }

    /// Attach decoded guarded alternates to `root`'s already validated base
    /// rows without decoding, validating, indexing or copying them again.
    ///
    /// The result holds its own strong `Arc<ArtifactBase>` (never a reference
    /// to `root`) plus owned copies of the guarded procedures, which share
    /// their rows with the base procedures. Every alternate gets the checks of
    /// `try_new_with_candidate_alternates_and_budget`, against the frozen base.
    /// The census and materialization id equal those of the artifact that
    /// decoding the base again would have built. The caller admits the returned
    /// allocation when it becomes a tracked holder.
    ///
    /// The caller proves that `root`'s base rows are the base of the
    /// publication the alternates were decoded from (see
    /// [`Self::base_publication`]).
    pub fn try_new_over_shared_base(
        root: &Self,
        alternates: impl IntoIterator<Item = (ProcedureSemanticsParts, Box<[CandidateRecord]>)>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticArtifactBuildError> {
        if let Some((_, cause)) = root.unavailable_slots().next() {
            return Err(cause.failure.as_ref().clone().into());
        }
        assert!(
            root.ownership_projection.is_none() && root.guarded.is_empty(),
            "a guarded child shares the base of an ordinary artifact"
        );
        let base = Arc::clone(
            root.base
                .as_ref()
                .expect("an ordinary artifact has a base container"),
        );
        assert!(
            base.procedures.iter().all(|slot| match slot {
                ProcedureSlot::Available(procedure) => procedure.guarded_alternate().is_none(),
                ProcedureSlot::Unavailable(_) => false,
            }),
            "a shared base carries no guarded alternates"
        );
        // Check the resident row limit before validating or freezing anything,
        // as the fresh-base constructor does: only light contract checks and the
        // census of the decoded parts run first.
        let mut pending: Vec<(ProcedureSemanticsParts, Box<[CandidateRecord]>)> = Vec::new();
        let mut seen: HashSet<ProcedureId> = HashSet::default();
        let mut metadata = budget.construction_reservation();
        let mut extra = SemanticWork::default();
        for (alternate, candidates) in alternates {
            let candidate_work = super::validation::measure_procedure_work(&alternate);
            let mut scratch = budget.construction_reservation();
            scratch.reserve(
                usize::try_from(super::validation::validation_scratch_bytes(candidate_work))
                    .unwrap_or(usize::MAX),
            )?;
            let vector = crate::analyzer::semantic::construction_memory::vector_growth_bytes(
                size_of::<(ProcedureSemanticsParts, Box<[CandidateRecord]>)>(),
                pending.len(),
                pending.capacity(),
            );
            let set = crate::analyzer::semantic::construction_memory::hash_growth_bytes(
                size_of::<ProcedureId>(),
                seen.len(),
                seen.capacity(),
                1,
            );
            metadata.reserve(usize::try_from(vector.saturating_add(set)).unwrap_or(usize::MAX))?;
            let id = alternate.id;
            let Some(original) = root.procedure(id).filter(|original| original.id() == id) else {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::OutOfBounds,
                    "unknown guarded procedure",
                )
                .into());
            };
            if alternate.candidate_macro_alternate_parts().is_some() || !seen.insert(id) {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CallContract,
                    "duplicate or nested guarded alternative",
                )
                .into());
            }
            if original.locator() != &alternate.locator {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CallContract,
                    "invalid guarded locator",
                )
                .into());
            }
            if let Err(violation) = super::model::validate_candidate_records_with_anchor(
                |call| {
                    original
                        .call_site(call)
                        .and_then(|call| original.source_mapping(call.source))
                        .map(|mapping| CandidateAnchor::of(mapping.locator.anchor().span()))
                },
                &alternate,
                &candidates,
            ) {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CallContract,
                    format!("invalid guarded candidate records: {violation}"),
                )
                .into());
            }
            extra = extra.conservative_add(super::validation::measure_guarded_alternate_work(
                &alternate,
                candidates.len(),
            ));
            pending.push((alternate, candidates));
        }
        let work = root.base_work().conservative_add(extra);
        let mut charged_budget = budget.clone();
        charged_budget.admit_guarded_base(&base, extra)?;
        // Like the fresh-base constructor, stop before building anything once
        // cancelled: with no alternates `frozen.validate` never runs, so nothing
        // else would, and the caller would drop a result whose rows are charged.
        if cancellation.is_cancelled() {
            return Err(SemanticArtifactBuildError::Cancelled);
        }
        let mut global_scratch = budget.construction_reservation();
        global_scratch.reserve(
            usize::try_from(super::validation::artifact_validation_scratch_bytes(
                root.work(),
            ))
            .unwrap_or(usize::MAX),
        )?;
        let frozen = super::validation::FrozenBaseContext::new(root);
        let mut guarded = Vec::with_capacity(pending.len());
        for (alternate, candidates) in pending {
            let mut scratch = budget.construction_reservation();
            scratch.reserve(
                usize::try_from(super::validation::validation_scratch_bytes(
                    super::validation::measure_procedure_work(&alternate),
                ))
                .unwrap_or(usize::MAX),
            )?;
            let original = root
                .procedure(alternate.id)
                .expect("checked while collecting the alternates");
            frozen.validate(&alternate, cancellation)?;
            let boundaries =
                find_boundaries(&alternate).map_err(|error| error.at_source(&alternate.locator))?;
            let locator = alternate.locator.clone();
            let semantics = ProcedureSemantics::try_from_parts(
                alternate,
                boundaries.entry,
                boundaries.normal_exit,
                boundaries.exceptional_exit,
                false,
            )
            .map_err(|error| error.at_source(&locator))?;
            guarded.push(original.with_guarded_alternate(GuardedProcedureBody {
                semantics,
                authority: GuardedProcedureAuthority::Macro(candidates),
            }));
        }
        guarded.sort_unstable_by_key(|procedure| procedure.id());
        let alternate_extents = alternate_extent_index(&guarded);
        let mut child = Self {
            candidate_arena: Default::default(),
            alternates_weight: Default::default(),
            candidate_evidence: None,
            construction_peak: root.construction_peak,
            construction_reservation: Default::default(),
            charge: Default::default(),
            exclusive_credit: 0,
            cache_pins: Arc::new(ArtifactCachePins::default()),
            query_source: None,
            key: root.key.clone(),
            materialization_id: root.materialization_id,
            capabilities: root.capabilities.clone(),
            work,
            base: Some(base),
            guarded: guarded.into_boxed_slice(),
            alternate_extents,
            ownership_projection: None,
        };
        child.materialization_id = compute_artifact_materialization_id(
            &child.key,
            &child.capabilities,
            child.procedures().iter(),
            child.go_predeclared_builtin_assumptions(),
        );
        // Only a result the caller will use proceeds to central admission.
        if cancellation.is_cancelled() {
            return Err(SemanticArtifactBuildError::Cancelled);
        }
        Ok(child)
    }

    /// Validate all artifact, procedure, side-table, event, and topology
    /// invariants before exposing immutable semantics.
    pub fn try_new(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        procedure_parts: Vec<ProcedureSemanticsParts>,
    ) -> Result<Self, SemanticIrError> {
        let mut budget = SemanticBudget::producer();
        Self::try_new_with_budget(
            key,
            capabilities,
            procedure_parts,
            &mut budget,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .map_err(|error| match error {
            SemanticArtifactBuildError::Invalid(error)
            | SemanticArtifactBuildError::IndexOverflow(error) => error,
            SemanticArtifactBuildError::Cancelled => SemanticIrError::artifact(
                SemanticIrErrorKind::Cancelled,
                "semantic validation cancelled",
            ),
            SemanticArtifactBuildError::ExceededBudget(error) => {
                SemanticIrError::artifact(SemanticIrErrorKind::ResourceLimit, error.to_string())
            }
            SemanticArtifactBuildError::Memory(error) => {
                SemanticIrError::artifact(SemanticIrErrorKind::ResourceLimit, format!("{error:?}"))
            }
        })
    }

    /// Validate and publish an artifact while atomically charging every
    /// retained row, event, edge, nested entry, and owned string byte.
    /// Failed validation or charging leaves `budget` unchanged.
    pub fn try_new_with_budget(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        procedure_parts: Vec<ProcedureSemanticsParts>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticArtifactBuildError> {
        Self::try_new_with_budget_and_source_provenance(
            key,
            capabilities,
            procedure_parts,
            budget,
            cancellation,
            false,
        )
    }

    /// Build a complete artifact from live source and retain validated
    /// invocation coverage on eligible procedure bodies.
    pub(crate) fn try_new_with_live_source_coverage_and_budget(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        procedure_parts: Vec<ProcedureSemanticsParts>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticArtifactBuildError> {
        Self::try_new_with_budget_and_source_provenance(
            key,
            capabilities,
            procedure_parts,
            budget,
            cancellation,
            true,
        )
    }

    fn try_new_with_budget_and_source_provenance(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        procedure_parts: Vec<ProcedureSemanticsParts>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        live_source_coverage: bool,
    ) -> Result<Self, SemanticArtifactBuildError> {
        let live_source_coverage = live_source_coverage
            && matches!(
                key.language().language(),
                Language::JavaScript | Language::TypeScript | Language::Python
            );
        let (scratch_bytes, index_bytes) = Self::validation_memory_bounds_with_live_coverage(
            &key,
            &procedure_parts,
            live_source_coverage,
        );
        let mut scratch = budget.construction_reservation();
        let mut indexes = budget.construction_reservation();
        scratch.reserve(scratch_bytes)?;
        indexes.reserve(index_bytes)?;
        let artifact = Self::try_new_after_validation_admission(
            key,
            capabilities,
            procedure_parts,
            budget,
            cancellation,
            live_source_coverage,
        )?;
        indexes.hand_over(budget);
        Ok(artifact)
    }

    /// Whole-artifact SQLite decode already admitted a bound containing the
    /// persisted construction peak. Reuse that reservation during validation.
    pub(crate) fn try_new_with_prepaid_validation(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        procedure_parts: Vec<ProcedureSemanticsParts>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticArtifactBuildError> {
        let (scratch_bytes, index_bytes) = Self::validation_memory_bounds(&key, &procedure_parts);
        budget.ensure_decode_reservation(scratch_bytes.saturating_add(index_bytes))?;
        Self::try_new_after_validation_admission(
            key,
            capabilities,
            procedure_parts,
            budget,
            cancellation,
            false,
        )
    }

    fn validation_memory_bounds(
        key: &SemanticArtifactKey,
        procedure_parts: &[ProcedureSemanticsParts],
    ) -> (usize, usize) {
        Self::validation_memory_bounds_with_live_coverage(key, procedure_parts, false)
    }

    fn validation_memory_bounds_with_live_coverage(
        key: &SemanticArtifactKey,
        procedure_parts: &[ProcedureSemanticsParts],
        live_source_coverage: bool,
    ) -> (usize, usize) {
        let (_, mut memory_work) = measure_artifact_work(key, procedure_parts, &[]);
        memory_work.nested_entries = procedure_parts
            .iter()
            .fold(memory_work.nested_entries, |count, part| {
                count.saturating_add(part.go_predeclared_builtin_assumptions.len())
            });
        let procedure_scratch = procedure_parts
            .iter()
            .map(super::validation::measure_procedure_work)
            .map(super::validation::validation_scratch_bytes)
            .max()
            .unwrap_or(0);
        let live_coverage_scratch = if live_source_coverage {
            procedure_parts
                .iter()
                .filter(|parts| LiveInvocationCoverage::candidate(parts))
                .map(LiveInvocationCoverage::scratch_bytes)
                .max()
                .unwrap_or(0)
        } else {
            0
        };
        let validation_scratch = super::validation::artifact_validation_scratch_bytes(memory_work)
            .saturating_add(procedure_scratch);
        let scratch_bytes = validation_scratch.max(live_coverage_scratch);
        let index_bytes = Self::freeze_index_bytes(procedure_parts, live_source_coverage);
        (
            usize::try_from(scratch_bytes).unwrap_or(usize::MAX),
            usize::try_from(index_bytes).unwrap_or(usize::MAX),
        )
    }

    /// New allocations made while freezing the supplied rows. Existing row
    /// payloads stay under the builders' parts guards and are not counted a
    /// second time here.
    fn freeze_index_bytes(
        procedures: &[ProcedureSemanticsParts],
        live_source_coverage: bool,
    ) -> u64 {
        use crate::analyzer::semantic::construction_memory::{capacity_bytes, hash_growth_bytes};
        use crate::analyzer::semantic::retained_weight::{ProcedureRows, heap};

        fn procedure_indexes(parts: &ProcedureSemanticsParts) -> u64 {
            let points = parts.points.len();
            let edges = parts.control_edges.len();
            let values = parts.values.len();
            let results = parts.call_sites.iter().fold(0_usize, |count, call| {
                count.saturating_add(call.normal_result_values().count())
            });
            let phases = parts
                .call_sites
                .len()
                .saturating_mul(2)
                .saturating_add(results);
            let switches = parts.switch_facts.iter().fold(0_u64, |bytes, fact| {
                bytes.saturating_add(capacity_bytes(
                    size_of::<SwitchCaseFact>(),
                    fact.cases.len(),
                ))
            });
            heap(PROCEDURE_BODY_ALLOCATION_BYTES)
                .saturating_add(ProcedureRows::frozen_cfg_index_bytes(points, edges))
                .saturating_add(capacity_bytes(
                    size_of::<(ValueId, u32)>(),
                    values.saturating_mul(4),
                ))
                .saturating_add(capacity_bytes(
                    size_of::<GuardFact>(),
                    parts.guard_facts.len(),
                ))
                .saturating_add(capacity_bytes(
                    size_of::<SwitchFact>(),
                    parts.switch_facts.len(),
                ))
                .saturating_add(switches)
                .saturating_add(hash_growth_bytes(
                    size_of::<(ValueId, Box<[ProgramPointId]>)>(),
                    0,
                    0,
                    phases,
                ))
                .saturating_add(hash_growth_bytes(
                    size_of::<((ValueId, ProgramPointId), Box<[CallSiteId]>)>(),
                    0,
                    0,
                    results,
                ))
                .saturating_add(capacity_bytes(
                    size_of::<ProgramPointId>(),
                    phases.saturating_mul(4),
                ))
                .saturating_add(capacity_bytes(
                    size_of::<CallSiteId>(),
                    results.saturating_mul(4),
                ))
                .saturating_add((phases.saturating_add(results) as u64).saturating_mul(heap(1)))
        }

        let count = procedures.len();
        let mut bytes = heap(size_of::<ArtifactBase>() + 2 * size_of::<usize>())
            .saturating_add(heap(size_of::<SemanticArtifact>() + 2 * size_of::<usize>()))
            .saturating_add(heap(
                size_of::<ArtifactCachePins>() + 2 * size_of::<usize>(),
            ))
            .saturating_add(capacity_bytes(size_of::<ProcedureSemantics>(), count))
            .saturating_add(capacity_bytes(
                size_of::<CallSourceExtent>(),
                count.saturating_mul(2),
            ))
            .saturating_add(hash_growth_bytes(
                size_of::<(SemanticLocator, ProcedureId)>(),
                0,
                0,
                count,
            ))
            .saturating_add(hash_growth_bytes(
                size_of::<(ProcedureId, Box<[ProcedureId]>)>(),
                0,
                0,
                count,
            ))
            .saturating_add(capacity_bytes(
                size_of::<ProcedureId>(),
                count.saturating_mul(4),
            ))
            .saturating_add((count as u64).saturating_mul(heap(1)));
        for parts in procedures {
            bytes = bytes.saturating_add(procedure_indexes(parts));
            let retain_live_coverage =
                live_source_coverage && LiveInvocationCoverage::candidate(parts);
            if parts.occurrence_metadata().is_some() || retain_live_coverage {
                bytes = bytes.saturating_add(heap(size_of::<ProcedureBodyMetadata>()));
            }
            if retain_live_coverage {
                bytes = bytes.saturating_add(heap(size_of::<LiveInvocationCoverage>()));
            }
            bytes = bytes.saturating_add(capacity_bytes(
                size_of::<GoPredeclaredBuiltin>(),
                parts
                    .go_predeclared_builtin_assumptions
                    .len()
                    .saturating_mul(4),
            ));
            if let Some((alternate, _)) = parts.candidate_macro_alternate_parts() {
                bytes = bytes.saturating_add(procedure_indexes(alternate));
                bytes = bytes.saturating_add(heap(size_of::<GuardedProcedureBody>()));
                if alternate.occurrence_metadata().is_some() {
                    bytes = bytes.saturating_add(heap(size_of::<ProcedureBodyMetadata>()));
                }
            }
        }
        bytes
    }

    fn try_new_after_validation_admission(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        procedure_parts: Vec<ProcedureSemanticsParts>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        live_source_coverage: bool,
    ) -> Result<Self, SemanticArtifactBuildError> {
        match Self::prepare_full_validation(
            &key,
            &capabilities,
            &procedure_parts,
            budget,
            cancellation,
        ) {
            Ok((assumptions, base_work, work, charged)) => {
                let input = FullyValidatedArtifact {
                    key,
                    capabilities,
                    procedure_parts,
                    assumptions,
                    base_work,
                    work,
                };
                Self::finish_fully_validated(
                    input,
                    budget,
                    charged,
                    cancellation,
                    live_source_coverage,
                    |_| (),
                )
                .map(|(artifact, ())| artifact)
            }
            Err(error) => Err(error),
        }
    }

    /// Observe validated parts before freezing them. Go builtin assumptions have
    /// already been extracted and are available on the finished artifact. The
    /// observed value is returned only if freezing succeeds; on any error it is
    /// dropped and the budget admission is not committed.
    pub fn try_new_with_budget_observing<T>(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        procedure_parts: Vec<ProcedureSemanticsParts>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        observe: impl FnOnce(&[ProcedureSemanticsParts]) -> T,
    ) -> Result<(Self, T), SemanticArtifactBuildError> {
        let (scratch_bytes, index_bytes) = Self::validation_memory_bounds(&key, &procedure_parts);
        let mut scratch = budget.construction_reservation();
        let mut indexes = budget.construction_reservation();
        scratch.reserve(scratch_bytes)?;
        indexes.reserve(index_bytes)?;
        let result = Self::try_new_observing_after_admission(
            key,
            capabilities,
            procedure_parts,
            budget,
            cancellation,
            observe,
        )?;
        indexes.hand_over(budget);
        Ok(result)
    }

    fn prepare_full_validation(
        key: &SemanticArtifactKey,
        capabilities: &SemanticCapabilities,
        procedure_parts: &[ProcedureSemanticsParts],
        budget: &SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        (
            Vec<GoPredeclaredBuiltin>,
            SemanticWork,
            SemanticWork,
            SemanticBudget,
        ),
        SemanticArtifactBuildError,
    > {
        let mut assumptions: Vec<_> = procedure_parts
            .iter()
            .flat_map(|part| part.go_predeclared_builtin_assumptions.iter().copied())
            .collect();
        assumptions.sort_unstable_by_key(|builtin| builtin.name());
        assumptions.dedup();
        let (base_work, work) = measure_artifact_work(key, procedure_parts, &assumptions);
        let mut charged = budget.clone();
        charged.admit_artifact_rows(work)?;
        #[cfg(any(test, feature = "test-support"))]
        reject_registered_artifact(key)?;
        super::validation::validate_artifact_fully(
            key,
            capabilities,
            procedure_parts,
            cancellation,
        )?;
        Ok((assumptions, base_work, work, charged))
    }

    fn try_new_observing_after_admission<T>(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        procedure_parts: Vec<ProcedureSemanticsParts>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        observe: impl FnOnce(&[ProcedureSemanticsParts]) -> T,
    ) -> Result<(Self, T), SemanticArtifactBuildError> {
        let (assumptions, base_work, work, charged) = Self::prepare_full_validation(
            &key,
            &capabilities,
            &procedure_parts,
            budget,
            cancellation,
        )?;
        let input = FullyValidatedArtifact {
            key,
            capabilities,
            procedure_parts,
            assumptions,
            base_work,
            work,
        };
        Self::finish_fully_validated(input, budget, charged, cancellation, false, observe)
    }

    fn finish_fully_validated<T>(
        input: FullyValidatedArtifact,
        budget: &mut SemanticBudget,
        charged_budget: SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
        live_source_coverage: bool,
        observe: impl FnOnce(&[ProcedureSemanticsParts]) -> T,
    ) -> Result<(Self, T), SemanticArtifactBuildError> {
        let FullyValidatedArtifact {
            key,
            capabilities,
            procedure_parts,
            assumptions,
            base_work,
            work,
        } = input;
        let observed = observe(&procedure_parts);
        if cancellation.is_cancelled() {
            return Err(SemanticArtifactBuildError::Cancelled);
        }
        let mut procedures_by_locator = HashMap::default();
        let mut lexical_children: HashMap<ProcedureId, Vec<ProcedureId>> = HashMap::default();
        let mut procedures = Vec::with_capacity(procedure_parts.len());
        for parts in procedure_parts {
            let id = parts.id;
            let locator = parts.locator.clone();
            if let Some(parent) = parts.lexical_parent {
                lexical_children.entry(parent).or_default().push(id);
            }
            let boundaries = find_boundaries(&parts).map_err(|error| error.at_source(&locator))?;
            let retain_live_coverage =
                live_source_coverage && LiveInvocationCoverage::candidate(&parts);
            let body = ProcedureSemantics::try_from_parts(
                parts,
                boundaries.entry,
                boundaries.normal_exit,
                boundaries.exceptional_exit,
                retain_live_coverage,
            )
            .map_err(|error| error.at_source(&locator))?;
            procedures.push(ProcedureSlot::Available(body));
            procedures_by_locator.insert(locator, id);
        }
        let procedures = procedures.into_boxed_slice();
        let lexical_children = lexical_children
            .into_iter()
            .map(|(parent, children)| (parent, children.into_boxed_slice()))
            .collect();
        let call_source_extents = index_call_source_extents(
            procedures
                .iter()
                .filter_map(|slot| match slot {
                    ProcedureSlot::Available(body) => Some(body),
                    ProcedureSlot::Unavailable(_) => None,
                })
                .flat_map(|body| {
                    std::iter::once((body, false)).chain(
                        body.candidate_macro_alternate()
                            .map(|(alternate, _)| (alternate, true)),
                    )
                }),
        );
        let materialization_id =
            compute_slot_materialization_id(&key, &capabilities, &procedures, &assumptions);
        let artifact = Self {
            construction_peak: 0,
            construction_reservation: Default::default(),
            candidate_arena: Default::default(),
            alternates_weight: Default::default(),
            candidate_evidence: None,
            charge: Default::default(),
            exclusive_credit: 0,
            cache_pins: Arc::new(ArtifactCachePins::default()),
            query_source: None,
            key,
            materialization_id,
            capabilities,
            work,
            base: Some(Arc::new(ArtifactBase {
                base_work,
                go_predeclared_builtin_assumptions: assumptions.into(),
                procedures,
                procedures_by_locator,
                lexical_children,
                call_source_extents,
                filewide_call_owners: Box::default(),
                publication: None,
                exceeded_partial_flow_procedures: Box::default(),
                pin: std::sync::OnceLock::new(),
                weight: std::sync::OnceLock::new(),
            })),
            guarded: Box::default(),
            alternate_extents: Box::default(),
            ownership_projection: None,
        };
        let artifact = artifact.require_fully_available()?;
        *budget = charged_budget;
        Ok((artifact, observed))
    }

    /// Construct a contained artifact for tests and future slot-aware consumers.
    /// Production publication continues through the fully-available wrappers.
    #[doc(hidden)]
    pub fn try_new_contained_with_budget(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        procedure_parts: FreshProcedureParts,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<ContainedSemanticArtifact, SemanticArtifactBuildError> {
        let FreshProcedureParts(procedure_parts) = procedure_parts;
        let (scratch_bytes, index_bytes) = Self::validation_memory_bounds(&key, &procedure_parts);
        let lowering = budget
            .lowering_memory()
            .expect("semantic budget has lowering memory")
            .clone();
        let baseline = lowering
            .lock()
            .expect("lowering memory poisoned")
            .held_parts_bytes();
        let mut scratch = budget.construction_reservation();
        let mut indexes = budget.construction_reservation();
        scratch.reserve(scratch_bytes)?;
        let (_, work) = measure_artifact_work(&key, &procedure_parts, &[]);
        let mut containment_scratch = budget.construction_reservation();
        containment_scratch.reserve(
            usize::try_from(super::validation::containment_scratch_bytes(work))
                .unwrap_or(usize::MAX),
        )?;
        let retained_holes = procedure_parts.iter().fold(0_u64, |total, part| {
            if part.source_range_holes.is_empty() {
                total
            } else {
                total.saturating_add(crate::analyzer::semantic::retained_weight::heap(
                    part.source_range_holes
                        .len()
                        .saturating_mul(size_of::<crate::analyzer::semantic::SourceSpan>()),
                ))
            }
        });
        let filewide_owners = crate::analyzer::semantic::construction_memory::capacity_bytes(
            size_of::<ProcedureId>(),
            procedure_parts.len(),
        );
        indexes.reserve(index_bytes.saturating_add(
            usize::try_from(retained_holes.saturating_add(filewide_owners)).unwrap_or(usize::MAX),
        ))?;
        let artifact =
            Self::freeze_contained(key, capabilities, procedure_parts, budget, cancellation)?;
        indexes.hand_over(budget);
        let owned = lowering
            .lock()
            .expect("lowering memory poisoned")
            .take_parts_since(baseline);
        *artifact
            .construction_reservation
            .lock()
            .expect("construction reservation poisoned") = Some(owned);
        Ok(ContainedSemanticArtifact(artifact))
    }

    fn freeze_contained(
        key: SemanticArtifactKey,
        capabilities: SemanticCapabilities,
        parts: Vec<ProcedureSemanticsParts>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticArtifactBuildError> {
        let mut assumptions: Vec<_> = parts
            .iter()
            .flat_map(|part| part.go_predeclared_builtin_assumptions.iter().copied())
            .collect();
        assumptions.sort_unstable_by_key(|builtin| builtin.name());
        assumptions.dedup();
        let (mut base_work, mut work) = measure_artifact_work(&key, &parts, &assumptions);
        let mut charged = budget.clone();
        charged.admit_artifact_rows(work)?;
        #[cfg(any(test, feature = "test-support"))]
        reject_registered_artifact(&key)?;
        let row_work: Vec<_> = parts
            .iter()
            .map(|part| {
                (
                    super::validation::measure_base_procedure_work(part),
                    super::validation::measure_procedure_work(part),
                )
            })
            .collect();
        let validation = validate_artifact(&key, &capabilities, &parts, cancellation)?;
        let mut headers: Vec<_> = parts
            .iter()
            .map(|part| {
                let (call_coverage_bound, call_coverage_holes) =
                    certified_call_coverage(&key, part, &mut charged, cancellation)?;
                Ok(Some(ProcedureHeader {
                    id: part.id,
                    locator: part.locator.clone(),
                    lexical_parent: part.lexical_parent,
                    kind: part.kind,
                    properties: part.properties,
                    call_coverage_bound,
                    call_coverage_holes,
                }))
            })
            .collect::<Result<_, SemanticArtifactBuildError>>()?;
        let mut by_locator = HashMap::default();
        let mut lexical_children: HashMap<ProcedureId, Vec<ProcedureId>> = HashMap::default();
        for header in headers.iter().flatten() {
            by_locator.insert(header.locator.clone(), header.id);
            if let Some(parent) = header.lexical_parent {
                lexical_children.entry(parent).or_default().push(header.id);
            }
        }
        let lexical_children = lexical_children
            .into_iter()
            .map(|(id, children)| (id, children.into_boxed_slice()))
            .collect();
        let mut slots = Vec::with_capacity(parts.len());
        for (index, (part, local_error)) in parts.into_iter().zip(validation.errors).enumerate() {
            if cancellation.is_cancelled() {
                return Err(SemanticArtifactBuildError::Cancelled);
            }
            let header = headers[index].as_ref().expect("header for each dense slot");
            let frozen = match local_error {
                Some(error) => Err(error),
                None => find_boundaries(&part)
                    .and_then(|boundaries| {
                        ProcedureSemantics::try_from_parts(
                            part,
                            boundaries.entry,
                            boundaries.normal_exit,
                            boundaries.exceptional_exit,
                            false,
                        )
                    })
                    .map_err(|error| error.at_source(&header.locator)),
            };
            match frozen {
                Ok(body) => slots.push(ProcedureSlot::Available(body)),
                Err(error)
                    if matches!(
                        error.kind(),
                        SemanticIrErrorKind::Cancelled | SemanticIrErrorKind::ResourceLimit
                    ) =>
                {
                    return Err(error.into());
                }
                Err(failure) => {
                    slots.push(ProcedureSlot::Unavailable(Box::new(UnavailableProcedure {
                        header: headers[index].take().expect("header for failed slot"),
                        cause: ProcedureUnavailable {
                            failure: Arc::new(failure),
                            via: None,
                        },
                    })))
                }
            }
        }
        // Each edge points from a failed dependency to the procedure which
        // needs it. A min-heap makes the first propagated cause deterministic.
        let mut dependents = vec![Vec::new(); slots.len()];
        for fact in &validation.interfaces {
            let (neighbor, dependent) = fact.edge();
            dependents[neighbor.index()].push(dependent);
        }
        for entries in &mut dependents {
            entries.sort_unstable();
            entries.dedup();
        }
        let mut pending = std::collections::BinaryHeap::new();
        for (index, slot) in slots.iter().enumerate() {
            if matches!(slot, ProcedureSlot::Unavailable(_)) {
                pending.push(std::cmp::Reverse(index));
            }
        }
        while let Some(std::cmp::Reverse(index)) = pending.pop() {
            if cancellation.is_cancelled() {
                return Err(SemanticArtifactBuildError::Cancelled);
            }
            let failure = match &slots[index] {
                ProcedureSlot::Unavailable(unavailable) => Arc::clone(&unavailable.cause.failure),
                ProcedureSlot::Available(_) => unreachable!("only failed slots enter the worklist"),
            };
            for dependent in &dependents[index] {
                let child = dependent.index();
                if matches!(slots[child], ProcedureSlot::Available(_)) {
                    slots[child] = ProcedureSlot::Unavailable(Box::new(UnavailableProcedure {
                        header: headers[child].take().expect("header for available slot"),
                        cause: ProcedureUnavailable {
                            failure: Arc::clone(&failure),
                            via: Some(ProcedureId::new(
                                u32::try_from(index).expect("dense ID fits u32"),
                            )),
                        },
                    }));
                    pending.push(std::cmp::Reverse(child));
                }
            }
        }
        let failed: Vec<_> = slots
            .iter()
            .map(|slot| matches!(slot, ProcedureSlot::Unavailable(_)))
            .collect();
        for fact in &validation.interfaces {
            let (_, owner) = fact.edge();
            fact.validate(|id| failed[id.index()]).map_err(|error| {
                let locator = match &slots[owner.index()] {
                    ProcedureSlot::Available(body) => body.locator(),
                    ProcedureSlot::Unavailable(unavailable) => &unavailable.header.locator,
                };
                error.at_source(locator)
            })?;
        }
        let mut removed = SemanticWork::default();
        let mut removed_base = SemanticWork::default();
        for (index, slot) in slots.iter().enumerate() {
            if matches!(slot, ProcedureSlot::Unavailable(_)) {
                removed_base = removed_base.conservative_add(row_work[index].0);
                removed = removed.conservative_add(row_work[index].1);
            }
        }
        base_work = base_work.saturating_sub(removed_base);
        work = work.saturating_sub(removed);
        // Keep the full raw-row admission. It conservatively covers failed
        // bodies without splitting their residency and artifact-window grant.
        let mut extents = index_call_source_extents(
            slots
                .iter()
                .filter_map(|slot| match slot {
                    ProcedureSlot::Available(body) => Some(body),
                    ProcedureSlot::Unavailable(_) => None,
                })
                .flat_map(|body| {
                    std::iter::once((body, false)).chain(
                        body.candidate_macro_alternate()
                            .map(|(alternate, _)| (alternate, true)),
                    )
                }),
        )
        .into_vec();
        let mut filewide_call_owners = Vec::new();
        for slot in &slots {
            if let ProcedureSlot::Unavailable(unavailable) = slot {
                let Some(span) = unavailable.header.call_coverage_bound else {
                    filewide_call_owners.push(unavailable.header.id);
                    continue;
                };
                let (start_byte, end_byte) = (span.start_byte() as usize, span.end_byte() as usize);
                extents.push(CallSourceExtent {
                    procedure: unavailable.header.id,
                    start_byte,
                    end_byte,
                    max_end_byte: end_byte,
                    candidate_macro_alternate: false,
                });
            }
        }
        sort_call_source_extents(&mut extents);
        let extents = extents.into_boxed_slice();
        let materialization_id =
            compute_slot_materialization_id(&key, &capabilities, &slots, &assumptions);
        let artifact = Self {
            construction_peak: 0,
            construction_reservation: Default::default(),
            candidate_arena: Default::default(),
            alternates_weight: Default::default(),
            candidate_evidence: None,
            charge: Default::default(),
            exclusive_credit: 0,
            cache_pins: Arc::new(ArtifactCachePins::default()),
            query_source: None,
            key,
            materialization_id,
            capabilities,
            work,
            base: Some(Arc::new(ArtifactBase {
                base_work,
                go_predeclared_builtin_assumptions: assumptions.into(),
                procedures: slots.into_boxed_slice(),
                procedures_by_locator: by_locator,
                lexical_children,
                call_source_extents: extents,
                filewide_call_owners: filewide_call_owners.into_boxed_slice(),
                publication: None,
                exceeded_partial_flow_procedures: Box::default(),
                pin: std::sync::OnceLock::new(),
                weight: std::sync::OnceLock::new(),
            })),
            guarded: Box::default(),
            alternate_extents: Box::default(),
            ownership_projection: None,
        };
        if cancellation.is_cancelled() {
            return Err(SemanticArtifactBuildError::Cancelled);
        }
        *budget = charged;
        Ok(artifact)
    }

    /// Freeze one demand-local target in an already validated base context.
    /// The logical census and fingerprint equal a complete target-only rebuild.
    #[doc(hidden)]
    pub fn try_ownership_projection(
        base: Arc<Self>,
        alternate: ProcedureSemanticsParts,
        candidates: Box<[CandidateRecord]>,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticArtifactBuildError> {
        let _scratch = Self::reserve_projection_scratch(&base, &alternate, budget)?;
        let original = Self::validate_ownership_target(&base, &alternate, cancellation)?;
        let id = alternate.id;
        if let Err(detail) = super::model::validate_candidate_records_with_anchor(
            |call| {
                original
                    .call_site(call)
                    .and_then(|call| original.source_mapping(call.source))
                    .map(|mapping| CandidateAnchor::of(mapping.locator.anchor().span()))
            },
            &alternate,
            &candidates,
        ) {
            return Err(
                SemanticIrError::procedure(id, SemanticIrErrorKind::CallContract, detail).into(),
            );
        }
        Self::freeze_ownership_projection(
            base,
            alternate,
            GuardedProcedureAuthority::Macro(candidates),
            budget,
        )
    }

    /// Freeze a demand-only body whose executable refinement evidence is owned
    /// by the acquiring query's receipt. This does not admit the body or put
    /// it in the native artifact cache. Legacy macro authority cannot share this executable slot.
    #[doc(hidden)]
    pub fn try_executable_projection(
        base: Arc<Self>,
        alternate: ProcedureSemanticsParts,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticArtifactBuildError> {
        let _scratch = Self::reserve_projection_scratch(&base, &alternate, budget)?;
        Self::validate_ownership_target(&base, &alternate, cancellation)?;
        Self::freeze_ownership_projection(
            base,
            alternate,
            GuardedProcedureAuthority::Executable,
            budget,
        )
    }

    /// Freeze a demand-only ownership body with no macro records. Its acquiring
    /// entry must own the lexical absence proofs; this mints no executable rule.
    #[doc(hidden)]
    pub fn try_lexical_ownership_projection(
        base: Arc<Self>,
        alternate: ProcedureSemanticsParts,
        budget: &mut SemanticBudget,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticArtifactBuildError> {
        let _scratch = Self::reserve_projection_scratch(&base, &alternate, budget)?;
        Self::validate_ownership_target(&base, &alternate, cancellation)?;
        Self::freeze_ownership_projection(
            base,
            alternate,
            GuardedProcedureAuthority::LexicalOwnership,
            budget,
        )
    }

    fn reserve_projection_scratch(
        base: &Self,
        alternate: &ProcedureSemanticsParts,
        budget: &SemanticBudget,
    ) -> Result<
        crate::analyzer::semantic::ArtifactConstructionReservation,
        SemanticArtifactBuildError,
    > {
        let alternate_work = super::validation::measure_procedure_work(alternate);
        let bytes = super::validation::artifact_validation_scratch_bytes(base.work())
            .saturating_add(super::validation::validation_scratch_bytes(alternate_work))
            .saturating_add(
                crate::analyzer::semantic::service::artifact_weighing_scratch_bytes(base).max(
                    crate::analyzer::semantic::service::procedure_parts_weighing_scratch_bytes(
                        alternate,
                    ),
                ),
            );
        let mut scratch = budget.construction_reservation();
        scratch.reserve(usize::try_from(bytes).unwrap_or(usize::MAX))?;
        Ok(scratch)
    }

    fn validate_ownership_target<'a>(
        base: &'a Self,
        alternate: &ProcedureSemanticsParts,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<&'a ProcedureSemantics, SemanticArtifactBuildError> {
        super::validation::validate_ownership_projection(base, alternate, cancellation)?;
        let original = base
            .procedure(alternate.id)
            .expect("validated ownership target");
        if original.guarded_alternate().is_some()
            || alternate.candidate_macro_alternate_parts().is_some()
        {
            return Err(SemanticIrError::procedure(
                alternate.id,
                SemanticIrErrorKind::CallContract,
                "duplicate or mixed ownership alternative",
            )
            .into());
        }
        Ok(original)
    }

    fn freeze_ownership_projection(
        base: Arc<Self>,
        alternate: ProcedureSemanticsParts,
        authority: GuardedProcedureAuthority,
        budget: &mut SemanticBudget,
    ) -> Result<Self, SemanticArtifactBuildError> {
        let original = base
            .procedure(alternate.id)
            .expect("validated ownership target");
        let candidate_count = match &authority {
            GuardedProcedureAuthority::Macro(candidates) => candidates.len(),
            GuardedProcedureAuthority::LexicalOwnership | GuardedProcedureAuthority::Executable => {
                0
            }
        };
        let mut extra = super::validation::measure_procedure_work(&alternate);
        extra.procedures = 0;
        extra.nested_entries = extra.nested_entries.saturating_add(candidate_count);
        let work = base.work.conservative_add(extra);
        let mut staged = budget.clone();
        staged.admit_projection_base(&base, extra)?;
        let index_bytes = Self::freeze_index_bytes(std::slice::from_ref(&alternate), false);
        let mut indexes = budget.construction_reservation();
        indexes.reserve(usize::try_from(index_bytes).unwrap_or(usize::MAX))?;
        let original_rows =
            crate::analyzer::semantic::service::frozen_procedure_row_bytes(original);
        let owned_bytes =
            crate::analyzer::semantic::service::procedure_parts_retained_bytes(&alternate) as u64
                + original_rows
                + brokk_bifrost_core::allocation_size::conservative_heap_bytes(
                    candidate_count.saturating_mul(size_of::<CandidateRecord>()),
                ) as u64;
        // The original body's rows and derived indexes are charged in full, except
        // where the native base container provably charges them (see
        // `charged_original_container`).
        let shared_original =
            Self::charged_original_container(&base, original).map(|container| SharedOriginal {
                bytes: original_rows.saturating_add(
                    crate::analyzer::semantic::service::procedure_index_bytes(original),
                ),
                container,
            });
        debug_assert!(
            shared_original.as_ref().is_none_or(|shared| shared.bytes
                <= crate::analyzer::semantic::service::artifact_base_retained_bytes(
                    &shared.container
                )),
            "one body cannot weigh more than the container that holds it"
        );
        let boundaries = find_boundaries(&alternate)?;
        let alternate = ProcedureSemantics::try_from_parts(
            alternate,
            boundaries.entry,
            boundaries.normal_exit,
            boundaries.exceptional_exit,
            false,
        )?;
        let target = original.with_guarded_alternate(GuardedProcedureBody {
            semantics: alternate,
            authority,
        });
        let mut view = Self {
            construction_peak: base.construction_peak,
            construction_reservation: Default::default(),
            candidate_arena: Default::default(),
            alternates_weight: Default::default(),
            candidate_evidence: None,
            charge: Default::default(),
            exclusive_credit: 0,
            cache_pins: Arc::new(ArtifactCachePins::default()),
            query_source: base.query_source.clone(),
            key: base.key.clone(),
            materialization_id: base.materialization_id,
            capabilities: base.capabilities.clone(),
            work,
            base: None,
            guarded: Box::default(),
            alternate_extents: Box::default(),
            ownership_projection: Some(Box::new(OwnershipProjection {
                base,
                target,
                owned_bytes,
                shared_original,
            })),
        };
        view.materialization_id = compute_artifact_materialization_id(
            &view.key,
            &view.capabilities,
            view.procedures().iter(),
            view.go_predeclared_builtin_assumptions(),
        );
        indexes.hand_over(budget);
        Ok(view)
    }

    /// The container that charges `original`'s rows and indexes for as long as
    /// the projection over `base` lives, if that is proven.
    ///
    /// The projection's target shares `original`'s `Arc<ProcedureBody>` and holds
    /// `base`, so the proof is allocation identity: the native artifact at the
    /// end of the projection chain holds a container whose table contains that
    /// same body allocation, and the container's own charge is held (it covers
    /// every table body, this one included) until the container's last holder
    /// drops, which cannot happen while the projection holds `base`.
    fn charged_original_container(
        base: &Arc<Self>,
        original: &ProcedureSemantics,
    ) -> Option<Arc<ArtifactBase>> {
        let mut native = base;
        while let Some(next) = native.shared_ownership_base() {
            native = next;
        }
        let container = native.base.as_ref()?;
        let ProcedureSlot::Available(row) = container.procedures.get(original.id().index())? else {
            return None;
        };
        (container.pin().is_some() && Arc::ptr_eq(&row.body, &original.body))
            .then(|| Arc::clone(container))
    }

    /// The bytes of the shared original body that `budget` already charges
    /// through the native base container's own charge, so an ownership
    /// projection's charge in `budget` omits them. Zero for any other artifact,
    /// for a projection whose original body is not proven shared, and for one
    /// whose container is charged to another budget.
    #[doc(hidden)]
    pub fn original_body_bytes_charged_by_base(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> u64 {
        self.ownership_projection
            .as_ref()
            .and_then(|view| view.shared_original.as_ref())
            .filter(|shared| {
                shared
                    .container
                    .pin()
                    .is_some_and(|pin| pin.is_charged_to(budget))
            })
            .map_or(0, |shared| shared.bytes)
    }

    pub fn construction_peak_key(&self) -> StableDigest {
        let mut layer = self;
        while let Some(base) = layer.shared_ownership_base() {
            layer = base;
        }
        layer.key().public_fingerprint()
    }

    pub fn shared_ownership_base(&self) -> Option<&Arc<Self>> {
        self.ownership_projection.as_ref().map(|view| &view.base)
    }

    fn has_executable_projection(&self) -> bool {
        self.ownership_projection
            .as_ref()
            .is_some_and(|view| view.target.executable_alternate().is_some())
    }

    #[doc(hidden)]
    pub fn ownership_projection_retained_bytes(&self) -> Option<u64> {
        self.ownership_projection.as_ref().map(|view| {
            // Shared base/index/source storage has its own allocation charge.
            let heap = brokk_bifrost_core::allocation_size::conservative_heap_bytes;
            view.owned_bytes
                .saturating_add(heap(size_of::<Self>() + 2 * size_of::<usize>()) as u64)
                .saturating_add(heap(size_of::<OwnershipProjection>()) as u64)
                // The projection's own clone of the artifact key's strings.
                .saturating_add(crate::analyzer::semantic::service::artifact_key_heap_bytes(
                    &self.key,
                ))
                // The projection's own `Arc<ArtifactCachePins>`.
                .saturating_add(heap(
                    std::mem::size_of_val(self.cache_pins.as_ref()) + 2 * size_of::<usize>(),
                ) as u64)
                // The memoized index weights: every lease registration and
                // projection reuses them instead of rescanning the bodies.
                .saturating_add(crate::analyzer::semantic::service::procedure_index_bytes(
                    &view.target,
                ))
                .saturating_add(view.target.guarded_alternate().map_or(0, |alternate| {
                    // The alternate's rows are their own allocation.
                    (heap(PROCEDURE_BODY_ALLOCATION_BYTES) as u64).saturating_add(
                        crate::analyzer::semantic::service::procedure_index_bytes(alternate),
                    )
                }))
        })
    }

    /// Retain one selected source file only for this demand materialization.
    /// Its bytes must be the exact revision already validated by the lowerer.
    #[doc(hidden)]
    pub fn with_query_source(mut self, source: Arc<str>) -> Self {
        assert_eq!(
            self.key.revision().content(),
            super::super::ids::ContentIdentity::hash_bytes(source.as_bytes()),
            "query source must match its semantic artifact revision"
        );
        assert!(self.query_source.is_none(), "query source is attached once");
        self.work.source_bytes = source.len();
        self.query_source = Some(source);
        self
    }

    #[doc(hidden)]
    pub fn query_source(&self) -> Option<&Arc<str>> {
        self.query_source.as_ref()
    }

    pub fn key(&self) -> &SemanticArtifactKey {
        &self.key
    }

    pub const fn materialization_id(&self) -> SemanticArtifactMaterializationId {
        self.materialization_id
    }

    pub fn capabilities(&self) -> &SemanticCapabilities {
        &self.capabilities
    }

    /// Retained row census of the ordinary IR, excluding isolated guarded rows.
    #[doc(hidden)]
    pub fn base_work(&self) -> SemanticWork {
        self.ownership_projection
            .as_ref()
            .map_or_else(|| self.base().base_work, |view| view.base.base_work())
    }

    pub const fn work(&self) -> SemanticWork {
        self.work
    }

    pub fn go_predeclared_builtin_assumptions(&self) -> &[GoPredeclaredBuiltin] {
        self.ownership_projection.as_ref().map_or_else(
            || self.base().go_predeclared_builtin_assumptions.as_ref(),
            |view| view.base.go_predeclared_builtin_assumptions(),
        )
    }

    /// The shared base container of an ordinary artifact or guarded child.
    fn base(&self) -> &ArtifactBase {
        self.base
            .as_deref()
            .expect("only an ownership projection lacks a base container")
    }

    /// Bytes of this child's own slice of per-alternate procedure wrappers,
    /// which sit beside the shared base rows.
    #[doc(hidden)]
    pub fn guarded_slice_retained_bytes(&self) -> u64 {
        (self.guarded.len() as u64).saturating_mul(size_of::<ProcedureSemantics>() as u64)
    }

    /// The shared base container, for accounting. `None` for an ownership
    /// projection, whose base is a separate artifact with its own charge.
    #[doc(hidden)]
    pub fn base_allocation(&self) -> Option<&Arc<ArtifactBase>> {
        self.base.as_ref()
    }

    /// Address of the shared base container, as an accounting identity. Charge
    /// the container (`base_retained_bytes`) once per distinct identity and the
    /// artifact itself at `exclusive_retained_bytes`.
    ///
    /// The identity is meaningful only while some holder keeps the container
    /// alive (this artifact, or the lease or reservation entry that holds its
    /// `Arc`): once every holder drops, the address may be reused by another
    /// allocation. Compare identities only among allocations that are held.
    #[doc(hidden)]
    pub fn base_allocation_identity(&self) -> Option<usize> {
        self.base.as_ref().map(|base| Arc::as_ptr(base) as usize)
    }

    /// Bytes this artifact weighs beyond its shared base container, excluding
    /// a retained arena child; see [`Self::base_retained_bytes`] for the rest.
    #[doc(hidden)]
    pub fn exclusive_retained_bytes(&self) -> u64 {
        crate::analyzer::semantic::service::artifact_exclusive_retained_bytes(self)
    }

    /// Whether this guarded child shares its base rows with `other`.
    #[doc(hidden)]
    pub fn shares_base_with(&self, other: &Self) -> bool {
        matches!((&self.base, &other.base), (Some(left), Some(right)) if Arc::ptr_eq(left, right))
    }

    /// Record the stored publication this artifact's base rows were decoded
    /// from, in the same snapshot. Call before the artifact is shared.
    #[doc(hidden)]
    pub fn bind_base_publication(
        &mut self,
        row_digest: StableDigest,
        exceeded_partial_flow_procedures: Box<[u32]>,
    ) {
        let base = self
            .base
            .as_mut()
            .and_then(Arc::get_mut)
            .expect("a base binds its publication before it is shared");
        assert!(base.publication.is_none(), "a base binds one publication");
        base.publication = Some(row_digest);
        base.exceeded_partial_flow_procedures = exceeded_partial_flow_procedures;
    }

    /// Hand the base container the pin of its own charge, so the container
    /// keeps its bytes charged until its last holder drops, whichever artifact
    /// that is. Call once per container, with the pin of the charge for exactly
    /// the container's weight, before the artifact is shared; a second call or
    /// a call on an ownership projection (which has no container) is a bug and
    /// panics.
    #[doc(hidden)]
    pub fn pin_base(&self, pin: brokk_bifrost_core::retention_budget::AllocationPin) {
        let base = self
            .base
            .as_ref()
            .expect("an ownership projection has no base container to pin");
        assert!(
            base.pin.set(pin).is_ok(),
            "a base container is pinned by one charge"
        );
    }

    /// Whether the guarded rows of `publication` can be attached to this
    /// artifact's base without decoding the base again.
    #[doc(hidden)]
    pub fn base_publication(&self) -> Option<StableDigest> {
        // Only an ordinary artifact over decoded rows can seed a child: a child
        // already carries alternates, and an inline-alternate base is not shareable.
        if !self.guarded.is_empty() {
            return None;
        }
        self.base.as_ref().and_then(|base| base.publication)
    }

    /// Whether the stored base publication stopped this procedure.
    #[doc(hidden)]
    pub fn base_exceeded_partial_flow_procedure(&self, index: u32) -> bool {
        let mut artifact = self;
        while let Some(base) = artifact.shared_ownership_base() {
            artifact = base;
        }
        artifact.base.as_ref().is_some_and(|base| {
            base.exceeded_partial_flow_procedures
                .binary_search(&index)
                .is_ok()
        })
    }

    /// Whether the producer's fixed traversal limit stopped this base procedure.
    pub fn stored_producer_exceeded_partial_flow(&self, procedure: ProcedureId) -> bool {
        self.base_exceeded_partial_flow_procedure(procedure.get())
    }

    /// Bytes of the shared base container under the census weights; 0 for a projection.
    #[doc(hidden)]
    pub fn base_retained_bytes(&self) -> u64 {
        self.base.as_ref().map_or(0, |base| {
            crate::analyzer::semantic::service::artifact_base_retained_bytes(base)
        })
    }

    /// Bytes of the base container's own charge; 0 when it holds none.
    #[doc(hidden)]
    pub fn base_charged_bytes(&self) -> u64 {
        self.base
            .as_ref()
            .and_then(|base| base.pin())
            .map_or(0, |pin| pin.bytes())
    }

    /// Whether the base container's own charge is held in `budget`.
    #[doc(hidden)]
    pub fn base_is_pinned_to(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> bool {
        self.base
            .as_ref()
            .and_then(|base| base.pin())
            .is_some_and(|pin| pin.is_charged_to(budget))
    }

    /// Whether this artifact is the sole strong owner of its base container, so
    /// dropping it releases the base container's [`AllocationPin`].
    pub(crate) fn base_is_exclusively_owned(&self) -> bool {
        self.base
            .as_ref()
            .is_some_and(|base| Arc::strong_count(base) == 1)
    }

    #[cfg(test)]
    pub(crate) fn clone_base_for_test(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        self.base
            .as_ref()
            .map(|base| Arc::clone(base) as Arc<dyn std::any::Any + Send + Sync>)
    }

    pub fn procedures(&self) -> SemanticProcedures<'_> {
        SemanticProcedures(self)
    }

    /// Number of dense procedure IDs, including unavailable slots.
    pub fn slot_count(&self) -> usize {
        self.slot_base().procedures.len()
    }

    /// The gated partial-inventory path must budget every index probe.
    pub fn has_unavailable_slots(&self) -> bool {
        self.slot_base().base_work.procedures < self.slot_base().procedures.len()
    }

    fn slot_base(&self) -> &ArtifactBase {
        let mut artifact = self;
        while let Some(view) = &artifact.ownership_projection {
            artifact = view.base.as_ref();
        }
        artifact.base()
    }

    /// Distinguish an unavailable body from an absent procedure ID.
    pub fn lookup(self: &Arc<Self>, id: ProcedureId) -> ProcedureLookup<'_> {
        if let Some(handle) = self.procedure_handle(id) {
            return ProcedureLookup::Available(handle);
        }
        match self.slot_base().procedures.get(id.index()) {
            Some(ProcedureSlot::Unavailable(unavailable)) => {
                ProcedureLookup::Unavailable(&unavailable.header, &unavailable.cause)
            }
            Some(ProcedureSlot::Available(_)) | None => ProcedureLookup::Missing,
        }
    }

    pub fn unavailable_slots(
        &self,
    ) -> impl Iterator<Item = (&ProcedureHeader, &ProcedureUnavailable)> {
        self.slot_base()
            .procedures
            .iter()
            .filter_map(|slot| match slot {
                ProcedureSlot::Unavailable(unavailable) => {
                    Some((&unavailable.header, &unavailable.cause))
                }
                ProcedureSlot::Available(_) => None,
            })
    }

    /// Unavailable owners among the indexed candidates for one source range.
    /// Callers must inspect these before selecting or reusing body indexes.
    #[doc(hidden)]
    pub fn unavailable_source_call_candidates<'a>(
        &'a self,
        candidates: &'a [ProcedureId],
    ) -> impl Iterator<Item = (&'a ProcedureHeader, &'a ProcedureUnavailable)> + 'a {
        candidates
            .iter()
            .filter_map(|id| match self.slot_base().procedures.get(id.index()) {
                Some(ProcedureSlot::Unavailable(slot)) => Some((&slot.header, &slot.cause)),
                _ => None,
            })
    }

    pub fn require_fully_available(self) -> Result<Self, SemanticIrError> {
        if let Some((_, cause)) = self.unavailable_slots().next() {
            return Err(cause.failure.as_ref().clone());
        }
        Ok(self)
    }

    // Body-only until #13314 migrates consumers to lookup. Production
    // constructors gate unavailable slots in PR 1a.
    pub fn procedure(&self, id: ProcedureId) -> Option<&ProcedureSemantics> {
        match &self.ownership_projection {
            Some(view) if view.target.id == id => Some(&view.target),
            Some(view) => view.base.procedure(id),
            None => match self.guarded.binary_search_by_key(&id, |body| body.id()) {
                Ok(index) => Some(&self.guarded[index]),
                Err(_) => match self.base().procedures.get(id.index()) {
                    Some(ProcedureSlot::Available(body)) => Some(body),
                    Some(ProcedureSlot::Unavailable(_)) | None => None,
                },
            },
        }
    }

    pub fn procedure_id(&self, locator: &SemanticLocator) -> Option<ProcedureId> {
        self.ownership_projection.as_ref().map_or_else(
            || self.base().procedures_by_locator.get(locator).copied(),
            |view| view.base.procedure_id(locator),
        )
    }

    /// Procedures lexically enclosed by `procedure`, in procedure-table
    /// order. The index is built once at construction from the validated
    /// parent links; a childless procedure returns an empty slice.
    pub fn lexical_children(&self, procedure: ProcedureId) -> &[ProcedureId] {
        if let Some(view) = &self.ownership_projection {
            return view.base.lexical_children(procedure);
        }
        self.base()
            .lexical_children
            .get(&procedure)
            .map_or(&[][..], Box::as_ref)
    }

    /// Conservative heap storage retained by the derived lexical-child
    /// index. The complete-artifact cache includes this alongside the
    /// procedure-local derived indexes.
    #[doc(hidden)]
    pub fn lexical_children_index_retained_bytes(&self) -> u64 {
        self.base().lexical_children_index_retained_bytes()
    }

    /// Procedures in table order that can own a call covering this range in
    /// either the base or, when requested, a candidate macro interpretation.
    /// Persisted base IR can omit guarded bodies. Rust's opaque base calls
    /// cover the entire invocation, including the operands that only a
    /// guarded interpretation lowers.
    #[doc(hidden)]
    pub fn source_call_candidate_procedures(
        &self,
        range: Range,
        include_candidate_macro_owners: bool,
    ) -> Vec<ProcedureId> {
        self.source_call_candidate_procedures_with_work(range, include_candidate_macro_owners)
            .0
    }

    fn source_call_candidate_procedures_with_work(
        &self,
        range: Range,
        include_candidate_macro_owners: bool,
    ) -> (Vec<ProcedureId>, SemanticWork) {
        self.scan_source_call_candidates(range, include_candidate_macro_owners, &mut || {
            Ok::<(), std::convert::Infallible>(())
        })
        .expect("an unbounded source-call scan cannot stop")
    }

    fn scan_source_call_candidates<E>(
        &self,
        range: Range,
        include_candidate_macro_owners: bool,
        visit: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<(Vec<ProcedureId>, SemanticWork), E> {
        if let Some(view) = &self.ownership_projection {
            return view.base.scan_source_call_candidates(
                range,
                include_candidate_macro_owners,
                visit,
            );
        }
        let mut found = Vec::new();
        let mut unavailable_work = SemanticWork::default();
        for id in &self.base().filewide_call_owners {
            visit()?;
            unavailable_work.procedures = unavailable_work.procedures.saturating_add(1);
            found.push(*id);
        }
        let mut scan = |extents: &[CallSourceExtent]| -> Result<(), E> {
            let mut left = 0;
            let mut right = extents.len();
            while left < right {
                visit()?;
                let middle = left + (right - left) / 2;
                if extents[middle].start_byte <= range.start_byte {
                    left = middle + 1;
                } else {
                    right = middle;
                }
            }
            let candidates = left;
            for extent in extents[..candidates].iter().rev() {
                visit()?;
                if extent.max_end_byte < range.end_byte {
                    break;
                }
                if extent.end_byte >= range.end_byte
                    && (include_candidate_macro_owners || !extent.candidate_macro_alternate)
                {
                    if let Some(ProcedureSlot::Unavailable(unavailable)) =
                        self.slot_base().procedures.get(extent.procedure.index())
                    {
                        unavailable_work.procedures = unavailable_work.procedures.saturating_add(1);
                        let mut excluded = false;
                        for hole in &unavailable.header.call_coverage_holes {
                            visit()?;
                            unavailable_work.nested_entries =
                                unavailable_work.nested_entries.saturating_add(1);
                            if hole.start_byte() as usize <= range.start_byte
                                && range.end_byte <= hole.end_byte() as usize
                            {
                                excluded = true;
                                break;
                            }
                        }
                        if excluded {
                            continue;
                        }
                    }
                    found.push(extent.procedure);
                }
            }
            Ok(())
        };
        scan(&self.base().call_source_extents)?;
        if include_candidate_macro_owners {
            scan(&self.alternate_extents)?;
        }
        found.sort_unstable();
        found.dedup();
        Ok((found, unavailable_work))
    }

    /// Shared indexed selection before consumers acquire or reuse body indexes.
    #[doc(hidden)]
    pub fn source_call_candidates(
        &self,
        range: Range,
        include_candidate_macro_owners: bool,
    ) -> SourceCallCandidates<'_> {
        let (procedures, unavailable_work) =
            self.source_call_candidate_procedures_with_work(range, include_candidate_macro_owners);
        SourceCallCandidates {
            artifact: self,
            procedures,
            unavailable_work,
        }
    }

    /// Visit and charge every index probe, extent, file-wide owner and hole
    /// before inspecting it. A stopped scan never returns partial candidates.
    #[doc(hidden)]
    pub fn source_call_candidates_bounded<E>(
        &self,
        range: Range,
        include_candidate_macro_owners: bool,
        mut visit: impl FnMut() -> Result<(), E>,
    ) -> Result<SourceCallCandidates<'_>, E> {
        let (procedures, unavailable_work) =
            self.scan_source_call_candidates(range, include_candidate_macro_owners, &mut visit)?;
        Ok(SourceCallCandidates {
            artifact: self,
            procedures,
            unavailable_work,
        })
    }

    /// Conservative heap storage retained by the call-source extent index.
    #[doc(hidden)]
    pub fn call_source_extents_retained_bytes(&self) -> u64 {
        self.base()
            .call_source_extents_retained_bytes()
            .saturating_add(self.alternate_extents_retained_bytes())
    }

    /// The weight of the guarded alternates, from `compute` on first use.
    pub(crate) fn guarded_alternates_weight_with(&self, compute: impl FnOnce() -> u64) -> u64 {
        *self.alternates_weight.get_or_init(compute)
    }

    /// Bytes of the call-source extents this guarded child holds beside the
    /// shared base extents.
    #[doc(hidden)]
    pub fn alternate_extents_retained_bytes(&self) -> u64 {
        (self.alternate_extents.len() as u64).saturating_mul(size_of::<CallSourceExtent>() as u64)
    }

    pub fn procedure_by_locator(&self, locator: &SemanticLocator) -> Option<&ProcedureSemantics> {
        self.procedure(self.procedure_id(locator)?)
    }

    pub fn procedure_handle(self: &Arc<Self>, id: ProcedureId) -> Option<ProcedureHandle> {
        self.procedure(id)?;
        Some(ProcedureHandle {
            artifact: Arc::clone(self),
            id,
            interpretation: ProcedureInterpretation::Base,
        })
    }

    #[doc(hidden)]
    pub fn candidate_alternate_handle(
        self: &Arc<Self>,
        id: ProcedureId,
    ) -> Option<ProcedureHandle> {
        if self.procedure(id)?.executable_alternate().is_some() {
            return None;
        }
        Some(ProcedureHandle {
            artifact: Arc::clone(self),
            id,
            interpretation: ProcedureInterpretation::CandidateAlternate,
        })
    }

    /// Mint only an actually present executable body. Admission belongs to its
    /// owning query and must be replayed before this handle executes.
    #[doc(hidden)]
    pub fn executable_alternate_handle(
        self: &Arc<Self>,
        id: ProcedureId,
    ) -> Option<ProcedureHandle> {
        self.procedure(id)?.executable_alternate()?;
        Some(ProcedureHandle {
            artifact: Arc::clone(self),
            id,
            interpretation: ProcedureInterpretation::ExecutableAlternate,
        })
    }
}

/// Build the call-source extent index. A procedure contributes the hull of
/// every call-site mapping it owns, so the hull contains each of its call
/// sites regardless of what the procedure's own anchor covers.
/// Extents of only the macro alternates carried by a guarded child's own copies.
fn alternate_extent_index(guarded: &[ProcedureSemantics]) -> Box<[CallSourceExtent]> {
    index_call_source_extents(guarded.iter().filter_map(|procedure| {
        procedure
            .candidate_macro_alternate()
            .map(|(alternate, _)| (alternate, true))
    }))
}

// Independently inspect raw call mappings: a failed body cannot vouch for its
// own indexes. An absent or invalid producer attestation stays file-wide.
fn certified_call_coverage(
    key: &SemanticArtifactKey,
    part: &ProcedureSemanticsParts,
    budget: &mut SemanticBudget,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<
    (
        Option<crate::analyzer::semantic::SourceSpan>,
        Box<[crate::analyzer::semantic::SourceSpan]>,
    ),
    SemanticArtifactBuildError,
> {
    if cancellation.is_cancelled() {
        return Err(SemanticArtifactBuildError::Cancelled);
    }
    let Some(id) = part.full_execution_region else {
        return Ok((None, Box::new([])));
    };
    let Some(mapping) = part.source_mappings.get(id.index()) else {
        return Ok((None, Box::new([])));
    };
    let valid_mapping = |mapping: &SourceMapping, index: SourceMappingId| {
        mapping.id == index
            && mapping.locator.mount() == key.mount()
            && mapping.locator.path() == key.path()
            && mapping.locator.language() == key.language()
            && mapping.locator.declaration() == part.locator.declaration()
            && mapping
                .ast_identity
                .is_none_or(|identity| identity.content() == key.revision().content())
    };
    if !valid_mapping(mapping, id)
        || mapping.kind != SourceMappingKind::Exact
        || mapping.locator.role() != crate::analyzer::semantic::SemanticRole::SourceMapping
    {
        return Ok((None, Box::new([])));
    }
    let bound = mapping.locator.anchor().span();
    let alternate = part.candidate_macro_alternate_parts().map(|(body, _)| body);
    let mut spans = if part.source_range_holes.is_empty() {
        Vec::new()
    } else {
        Vec::with_capacity(
            part.call_sites
                .len()
                .saturating_add(alternate.map_or(0, |body| body.call_sites.len())),
        )
    };
    for body in std::iter::once(part).chain(alternate) {
        for call in &body.call_sites {
            if cancellation.is_cancelled() {
                return Err(SemanticArtifactBuildError::Cancelled);
            }
            budget.charge_work(SemanticWork {
                call_sites: 1,
                source_mappings: 1,
                ..SemanticWork::default()
            });
            let Some(mapping) = body.source_mappings.get(call.source.index()) else {
                return Ok((None, Box::new([])));
            };
            let span = mapping.locator.anchor().span();
            if !valid_mapping(mapping, call.source)
                || mapping.kind != SourceMappingKind::Exact
                || span.start_byte() < bound.start_byte()
                || span.end_byte() > bound.end_byte()
            {
                return Ok((None, Box::new([])));
            }
            if !part.source_range_holes.is_empty() {
                spans.push((span.start_byte(), span.end_byte()));
            }
        }
    }
    spans.sort_unstable_by_key(|span| span.0);
    let mut max_end = 0;
    for span in &mut spans {
        max_end = max_end.max(span.1);
        span.1 = max_end;
    }
    let mut holes = Vec::with_capacity(part.source_range_holes.len());
    let owner_span = part.locator.anchor().span();
    for hole in &part.source_range_holes {
        if cancellation.is_cancelled() {
            return Err(SemanticArtifactBuildError::Cancelled);
        }
        budget.charge_work(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
        if hole.start_byte() < bound.start_byte()
            || hole.end_byte() > bound.end_byte()
            || hole.start_byte() < owner_span.start_byte()
            || hole.end_byte() > owner_span.end_byte()
        {
            continue;
        }
        let end = spans.partition_point(|span| span.0 <= hole.end_byte());
        let clear = end == 0 || spans[end - 1].1 < hole.start_byte();
        if clear {
            holes.push(*hole);
        }
    }
    Ok((Some(bound), holes.into_boxed_slice()))
}

fn index_call_source_extents<'a>(
    bodies: impl Iterator<Item = (&'a ProcedureSemantics, bool)>,
) -> Box<[CallSourceExtent]> {
    let mut extents = Vec::new();
    for (procedure, candidate_macro_alternate) in bodies {
        let mut hull: Option<(usize, usize)> = None;
        for call in procedure.call_sites() {
            let Some(mapping) = procedure.source_mapping(call.source) else {
                continue;
            };
            let span = mapping.locator.anchor().span();
            let start = span.start_byte() as usize;
            let end = span.end_byte() as usize;
            hull = Some(match hull {
                None => (start, end),
                Some((hull_start, hull_end)) => (hull_start.min(start), hull_end.max(end)),
            });
        }
        if let Some((start_byte, end_byte)) = hull {
            extents.push(CallSourceExtent {
                procedure: procedure.id(),
                start_byte,
                end_byte,
                max_end_byte: end_byte,
                candidate_macro_alternate,
            });
        }
    }
    sort_call_source_extents(&mut extents);
    extents.into_boxed_slice()
}

fn sort_call_source_extents(extents: &mut [CallSourceExtent]) {
    extents.sort_unstable_by_key(|extent| extent.start_byte);
    let mut running_max = 0;
    for extent in extents {
        running_max = running_max.max(extent.end_byte);
        extent.max_end_byte = running_max;
    }
}

fn compute_slot_materialization_id(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    slots: &[ProcedureSlot],
    go_predeclared_builtin_assumptions: &[GoPredeclaredBuiltin],
) -> SemanticArtifactMaterializationId {
    let available = slots.iter().filter_map(|slot| match slot {
        ProcedureSlot::Available(body) => Some(body),
        ProcedureSlot::Unavailable(_) => None,
    });
    if slots
        .iter()
        .all(|slot| matches!(slot, ProcedureSlot::Available(_)))
    {
        return compute_artifact_materialization_id(
            key,
            capabilities,
            available,
            go_predeclared_builtin_assumptions,
        );
    }
    let mut digest =
        MaterializationFingerprintHasher::new(b"bifrost-semantic-artifact-contained-v1");
    key.fingerprint().hash(&mut digest);
    capabilities.iter().for_each(|(capability, support)| {
        capability.hash(&mut digest);
        support.hash(&mut digest);
    });
    go_predeclared_builtin_assumptions.hash(&mut digest);
    compute_artifact_materialization_id(
        key,
        capabilities,
        available,
        go_predeclared_builtin_assumptions,
    )
    .hash(&mut digest);
    slots.len().hash(&mut digest);
    for slot in slots {
        match slot {
            ProcedureSlot::Available(body) => {
                0_u8.hash(&mut digest);
                body.id().hash(&mut digest);
                body.materialization_id().hash(&mut digest);
            }
            ProcedureSlot::Unavailable(unavailable) => {
                let UnavailableProcedure { header, cause } = unavailable.as_ref();
                1_u8.hash(&mut digest);
                header.id.hash(&mut digest);
                header.locator.hash(&mut digest);
                header.lexical_parent.hash(&mut digest);
                header.kind.hash(&mut digest);
                header.properties.hash(&mut digest);
                header.call_coverage_bound.hash(&mut digest);
                header.call_coverage_holes.hash(&mut digest);
                cause.failure.kind().hash(&mut digest);
                cause.failure.procedure_id().hash(&mut digest);
                cause.failure.source_locator().hash(&mut digest);
                cause.failure.detail().hash(&mut digest);
                cause.via.hash(&mut digest);
            }
        }
    }
    SemanticArtifactMaterializationId(digest.finish_digest())
}

fn compute_artifact_materialization_id<'a>(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    procedures: impl IntoIterator<Item = &'a ProcedureSemantics, IntoIter: Clone>,
    go_predeclared_builtin_assumptions: &[GoPredeclaredBuiltin],
) -> SemanticArtifactMaterializationId {
    let procedures = procedures.into_iter();
    let mut digest = MaterializationFingerprintHasher::new(ARTIFACT_MATERIALIZATION_ID_DOMAIN);
    key.fingerprint().hash(&mut digest);
    capabilities.iter().for_each(|(capability, support)| {
        capability.hash(&mut digest);
        support.hash(&mut digest);
    });
    procedures.clone().count().hash(&mut digest);
    go_predeclared_builtin_assumptions.hash(&mut digest);
    for procedure in procedures.clone() {
        procedure.id().hash(&mut digest);
        procedure.materialization_id().hash(&mut digest);
    }
    // Preserve base-only identities. Once an artifact has an alternate, bind
    // every procedure's presence tag, alternate rows and candidate metadata.
    // The base row digest deliberately excludes these guarded contents.
    if procedures
        .clone()
        .any(|procedure| procedure.candidate_macro_alternate().is_some())
    {
        b"candidate-alternate-materializations-v1".hash(&mut digest);
        procedures.clone().count().hash(&mut digest);
        for procedure in procedures.clone() {
            procedure.id().hash(&mut digest);
            match procedure.candidate_macro_alternate() {
                None => 0_u8.hash(&mut digest),
                Some((alternate, candidates)) => {
                    1_u8.hash(&mut digest);
                    alternate.materialization_id().hash(&mut digest);
                    candidates.hash(&mut digest);
                }
            }
        }
    }
    // This query-only proof kind contributes no bytes to any existing artifact's
    // encoding. Its parts become identity only when such a body is present.
    if procedures
        .clone()
        .any(|procedure| procedure.lexical_ownership_alternate().is_some())
    {
        b"lexical-ownership-materializations-v1".hash(&mut digest);
        procedures.clone().count().hash(&mut digest);
        for procedure in procedures.clone() {
            procedure.id().hash(&mut digest);
            match procedure.lexical_ownership_alternate() {
                None => 0_u8.hash(&mut digest),
                Some(alternate) => {
                    1_u8.hash(&mut digest);
                    alternate.materialization_id().hash(&mut digest);
                }
            }
        }
    }
    // An executable alternative has no legacy macro records. Preserve the existing base
    // and macro encodings and bind its presence and rows in its own section.
    if procedures
        .clone()
        .any(|procedure| procedure.executable_alternate().is_some())
    {
        b"executable-alternate-materializations-v1".hash(&mut digest);
        procedures.clone().count().hash(&mut digest);
        for procedure in procedures {
            procedure.id().hash(&mut digest);
            match procedure.executable_alternate() {
                None => 0_u8.hash(&mut digest),
                Some(alternate) => {
                    1_u8.hash(&mut digest);
                    alternate.materialization_id().hash(&mut digest);
                }
            }
        }
    }
    SemanticArtifactMaterializationId(digest.finish_digest())
}

/// An artifact-instance-scoped procedure identity safe for provider/oracle
/// boundaries.  Two materializations may share a durable artifact key while
/// retaining different partial rows, so equality includes `Arc` identity.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProcedureInterpretation {
    Base,
    CandidateAlternate,
    ExecutableAlternate,
}

/// Artifact, procedure and executable body interpretation.
pub type DurableProcedureKey = (SemanticArtifactKey, ProcedureId, ProcedureInterpretation);

/// Exact frozen contents and executable interpretation of one procedure.
/// A value identity; unlike handle equality it does not retain an allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExactProcedureIdentity {
    materialization: SemanticArtifactMaterializationId,
    procedure: ProcedureId,
    interpretation: ProcedureInterpretation,
}

/// A call's dense ID is scoped to the exact selected procedure contents.
pub type ExactCallSiteKey = (ExactProcedureIdentity, CallSiteId);

/// A dense locator cannot cross executable interpretations until translated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateLocatorRefusal {
    CandidateAlternateLocatorUntranslated {
        procedure: ProcedureId,
        minted: ProcedureInterpretation,
        selected: ProcedureInterpretation,
    },
}

impl CandidateLocatorRefusal {
    pub const fn label(&self) -> &'static str {
        "candidate_alternate_locator_untranslated"
    }
}

impl std::fmt::Display for CandidateLocatorRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {:?}", self.label(), self)
    }
}

impl std::error::Error for CandidateLocatorRefusal {}

#[derive(Clone)]
pub struct ProcedureHandle {
    artifact: Arc<SemanticArtifact>,
    id: ProcedureId,
    interpretation: ProcedureInterpretation,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for ProcedureHandle {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

impl ProcedureHandle {
    pub fn exact_identity(&self) -> ExactProcedureIdentity {
        ExactProcedureIdentity {
            materialization: self.artifact.materialization_id(),
            procedure: self.id,
            interpretation: self.interpretation,
        }
    }

    pub fn artifact(&self) -> &Arc<SemanticArtifact> {
        &self.artifact
    }

    pub const fn id(&self) -> ProcedureId {
        self.id
    }

    /// The procedure's durable identity: the owning artifact's validity key and
    /// this procedure's dense ID and executable interpretation.
    ///
    /// Handle equality is materialization-scoped, so a handle minted from a
    /// second materialization of one immutable artifact is unequal to the
    /// first even when both contain the same procedure rows. This compact key
    /// is suitable for deduplication within a materialization shape already
    /// established by the caller. It is not sufficient to reconstruct a row
    /// across arbitrary same-key partial artifacts; use
    /// [`ProcedureLocalLocator`] for that boundary.
    ///
    /// This is the owned, hashable form of the comparison
    /// `value_flow::model` uses for carriers.
    pub fn durable_key(&self) -> DurableProcedureKey {
        (self.artifact.key().clone(), self.id, self.interpretation)
    }

    pub fn interpretation(&self) -> ProcedureInterpretation {
        self.interpretation
    }

    /// Recover the opaque interpretation from this handle's owning allocation.
    pub fn base_interpretation(&self) -> Self {
        let base = self
            .artifact
            .procedure_handle(self.id)
            .expect("owned procedure");
        debug_assert_eq!(base.interpretation(), ProcedureInterpretation::Base);
        base
    }

    /// Whether this handle names the guarded executable interpretation.
    pub fn is_candidate_alternate(&self) -> bool {
        self.interpretation == ProcedureInterpretation::CandidateAlternate
    }

    /// Whether this handle requires an owning query's guarded-body receipt.
    pub fn is_guarded_alternate(&self) -> bool {
        match self.interpretation {
            ProcedureInterpretation::Base => false,
            ProcedureInterpretation::CandidateAlternate
            | ProcedureInterpretation::ExecutableAlternate => true,
        }
    }

    /// Check interpretation before inspecting any procedure-local dense ID.
    pub fn validate_durable_locator(
        &self,
        key: &DurableProcedureKey,
    ) -> Result<(), CandidateLocatorRefusal> {
        debug_assert_eq!(&key.0, self.artifact.key());
        debug_assert_eq!(key.1, self.id);
        if key.2 != self.interpretation {
            return Err(
                CandidateLocatorRefusal::CandidateAlternateLocatorUntranslated {
                    procedure: self.id,
                    minted: key.2,
                    selected: self.interpretation,
                },
            );
        }
        Ok(())
    }

    pub fn resolve_durable_call(
        &self,
        key: &(DurableProcedureKey, CallSiteId),
    ) -> Result<Option<CallSiteHandle>, CandidateLocatorRefusal> {
        self.validate_durable_locator(&key.0)?;
        Ok(self.call_site_handle(key.1))
    }

    pub fn resolve_durable_value(
        &self,
        key: &(DurableProcedureKey, ValueId),
    ) -> Result<Option<ValueHandle>, CandidateLocatorRefusal> {
        self.validate_durable_locator(&key.0)?;
        Ok(self.value_handle(key.1))
    }

    pub fn resolve_durable_point(
        &self,
        key: &(DurableProcedureKey, ProgramPointId),
    ) -> Result<Option<ProgramPointHandle>, CandidateLocatorRefusal> {
        self.validate_durable_locator(&key.0)?;
        Ok(self.point_handle(key.1))
    }

    pub fn semantics(&self) -> &ProcedureSemantics {
        let base = self
            .artifact
            .procedure(self.id)
            .expect("validated procedure");
        match self.interpretation {
            ProcedureInterpretation::Base => base,
            ProcedureInterpretation::CandidateAlternate => base
                .candidate_macro_alternate()
                .map(|(alternate, _)| alternate)
                .or_else(|| base.lexical_ownership_alternate())
                .unwrap_or(base),
            ProcedureInterpretation::ExecutableAlternate => base
                .executable_alternate()
                .expect("an executable interpretation is minted only for its present body"),
        }
    }

    // Admission belongs to the query owner, independently for each procedure.
    // File-local projections have no proof for the target, so use its opaque base.
    pub(crate) fn local_procedure_handle(&self, id: ProcedureId) -> Option<Self> {
        self.artifact.procedure_handle(id)
    }

    fn scoped<I>(&self, id: I) -> ProcedureLocalHandle<I> {
        ProcedureLocalHandle {
            procedure: self.clone(),
            id,
        }
    }

    pub fn value_handle(&self, id: ValueId) -> Option<ValueHandle> {
        self.semantics().value(id)?;
        Some(self.scoped(id))
    }

    pub fn block_handle(&self, id: BlockId) -> Option<BlockHandle> {
        self.semantics().block(id)?;
        Some(self.scoped(id))
    }

    pub fn allocation_handle(&self, id: AllocationId) -> Option<AllocationHandle> {
        self.semantics().allocation(id)?;
        Some(self.scoped(id))
    }

    pub fn point_handle(&self, id: ProgramPointId) -> Option<ProgramPointHandle> {
        self.semantics().point(id)?;
        Some(self.scoped(id))
    }

    pub fn control_edge_handle(&self, id: ControlEdgeId) -> Option<ControlEdgeHandle> {
        self.semantics().control_edge(id)?;
        Some(self.scoped(id))
    }

    pub fn call_site_handle(&self, id: CallSiteId) -> Option<CallSiteHandle> {
        self.semantics().call_site(id)?;
        Some(self.scoped(id))
    }

    pub fn memory_location_handle(&self, id: MemoryLocationId) -> Option<MemoryLocationHandle> {
        self.semantics().memory_location(id)?;
        Some(self.scoped(id))
    }

    pub fn capture_handle(&self, id: CaptureId) -> Option<CaptureHandle> {
        self.semantics().capture(id)?;
        Some(self.scoped(id))
    }

    pub fn source_mapping_handle(&self, id: SourceMappingId) -> Option<SourceMappingHandle> {
        self.semantics().source_mapping(id)?;
        Some(self.scoped(id))
    }

    pub fn source_locator(&self, id: SourceMappingId) -> Option<&SemanticLocator> {
        self.semantics().source_locator(id)
    }

    pub fn evidence_handle(&self, id: EvidenceId) -> Option<EvidenceHandle> {
        self.semantics().evidence_row(id)?;
        Some(self.scoped(id))
    }

    pub fn logical_gap_handle(&self, key: super::GapKey) -> Option<LogicalGapHandle> {
        self.semantics().logical_gap(key)?;
        Some(self.scoped(key))
    }

    pub fn gap_handle(&self, id: SemanticGapId) -> Option<SemanticGapHandle> {
        self.semantics().gap(id)?;
        Some(self.scoped(id))
    }
}

impl fmt::Debug for ProcedureHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProcedureHandle")
            .field("artifact_key", self.artifact.key())
            .field("id", &self.id)
            .finish()
    }
}

impl PartialEq for ProcedureHandle {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.interpretation == other.interpretation
            && Arc::ptr_eq(&self.artifact, &other.artifact)
    }
}

impl Eq for ProcedureHandle {}

impl Hash for ProcedureHandle {
    fn hash<H: Hasher>(&self, state: &mut H) {
        crate::analyzer::semantic::hash_arc_key(&self.artifact, &self.id, state);
        self.interpretation.hash(state);
    }
}

/// A durable procedure-local row identity that does not retain a semantic
/// artifact materialization.
///
/// The artifact validity key, exact artifact materialization identity, and
/// stable procedure locator make the dense row ID meaningful after the
/// materialization that produced it has been released. A consumer must resolve
/// the locator against the same exact frozen artifact contents before using the
/// dense ID. An independently allocated artifact with identical capabilities
/// and rows is compatible; a same-key artifact whose contents differ fails
/// closed even when its dense IDs collide.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProcedureLocalLocator<I> {
    artifact_key: SemanticArtifactKey,
    artifact_materialization_id: SemanticArtifactMaterializationId,
    procedure_locator: SemanticLocator,
    interpretation: ProcedureInterpretation,
    id: I,
}

impl<I: Copy> ProcedureLocalLocator<I> {
    pub fn artifact_key(&self) -> &SemanticArtifactKey {
        &self.artifact_key
    }

    pub fn procedure_locator(&self) -> &SemanticLocator {
        &self.procedure_locator
    }

    pub const fn artifact_materialization_id(&self) -> SemanticArtifactMaterializationId {
        self.artifact_materialization_id
    }

    pub const fn id(&self) -> I {
        self.id
    }

    pub fn validate_owner(
        &self,
        procedure: &ProcedureHandle,
    ) -> Result<(), ProcedureLocalLocatorError> {
        if &self.artifact_key != procedure.artifact().key() {
            return Err(ProcedureLocalLocatorError::ArtifactKeyMismatch);
        }
        if self.interpretation != procedure.interpretation {
            return Err(
                ProcedureLocalLocatorError::CandidateAlternateLocatorUntranslated {
                    procedure: procedure.id(),
                    minted: self.interpretation,
                    selected: procedure.interpretation,
                },
            );
        }
        if self.artifact_materialization_id != procedure.artifact().materialization_id() {
            return Err(ProcedureLocalLocatorError::ArtifactMaterializationMismatch);
        }
        if &self.procedure_locator != procedure.semantics().locator() {
            return Err(ProcedureLocalLocatorError::ProcedureLocatorMismatch);
        }
        Ok(())
    }
}

/// Why a durable procedure-local row could not be reconstructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcedureLocalLocatorError {
    CandidateAlternateLocatorUntranslated {
        procedure: ProcedureId,
        minted: ProcedureInterpretation,
        selected: ProcedureInterpretation,
    },
    ArtifactKeyMismatch,
    ArtifactMaterializationMismatch,
    ProcedureLocatorMismatch,
    RowMissing,
}

impl fmt::Display for ProcedureLocalLocatorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::CandidateAlternateLocatorUntranslated {
            procedure,
            minted,
            selected,
        } = self
        {
            return write!(
                formatter,
                "candidate_alternate_locator_untranslated: procedure {procedure:?}, minted {minted:?}, selected {selected:?}"
            );
        }
        formatter.write_str(match self {
            Self::CandidateAlternateLocatorUntranslated { .. } => unreachable!("handled above"),
            Self::ArtifactKeyMismatch => "semantic artifact validity key changed",
            Self::ArtifactMaterializationMismatch => {
                "semantic artifact capabilities or frozen rows changed beneath their validity key"
            }
            Self::ProcedureLocatorMismatch => "stable semantic procedure identity changed",
            Self::RowMissing => "semantic procedure no longer contains the located row",
        })
    }
}

impl std::error::Error for ProcedureLocalLocatorError {}

/// A local ID paired with its owning artifact and procedure.  Type aliases
/// below keep APIs readable without duplicating wrapper implementations.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProcedureLocalHandle<I> {
    procedure: ProcedureHandle,
    id: I,
}

impl<I: Copy> ProcedureLocalHandle<I> {
    pub fn procedure(&self) -> &ProcedureHandle {
        &self.procedure
    }

    pub const fn id(&self) -> I {
        self.id
    }

    /// The scoped row's durable identity: the owning procedure's durable key
    /// and this row's dense ID.
    ///
    /// Every dense ID in this family is procedure-local -- a `CallSiteId`
    /// indexes `ProcedureSemantics::call_sites`, a `ValueId` indexes
    /// `ProcedureSemantics::values`, and so on -- so the owning procedure's
    /// durable key is the scope that makes the pair unique.
    ///
    /// This mirrors [`ProcedureHandle::durable_key`] and shares its
    /// materialization-shape precondition. Use [`Self::durable_locator`] when a
    /// row must survive release and exact re-materialization of its artifact.
    pub fn durable_key(&self) -> (DurableProcedureKey, I) {
        (self.procedure.durable_key(), self.id)
    }

    pub fn exact_key(&self) -> (ExactProcedureIdentity, I) {
        (self.procedure.exact_identity(), self.id)
    }

    /// Convert this artifact-retaining handle into a durable locator.
    pub fn durable_locator(&self) -> ProcedureLocalLocator<I> {
        ProcedureLocalLocator {
            interpretation: self.procedure.interpretation,
            artifact_key: self.procedure.artifact().key().clone(),
            artifact_materialization_id: self.procedure.artifact().materialization_id(),
            procedure_locator: self.procedure.semantics().locator().clone(),
            id: self.id,
        }
    }
}

impl ProcedureLocalHandle<ProgramPointId> {
    /// Resolve this program point's source mapping to its semantic locator.
    pub fn locator(&self) -> Option<&SemanticLocator> {
        let semantics = self.procedure.semantics();
        let point = semantics.point(self.id)?;
        semantics.source_locator(point.source)
    }
}

impl ProcedureLocalHandle<CallSiteId> {
    /// Bind the first ordinary actual to an instance receiver only after the
    /// selected target establishes that receiver contract. Rust path calls
    /// and type-selected instance calls share this rule; method syntax already
    /// carries its bound receiver and leaves the ordinary actuals untouched.
    pub fn receiver_argument_index(&self, target_has_receiver: bool) -> Option<usize> {
        let semantics = self.procedure().semantics();
        let call = semantics.call_site(self.id())?;
        if !target_has_receiver || call.receiver.is_some() {
            return None;
        }
        match semantics.proven_caller_receiver_binding(self.id()) {
            Some(crate::analyzer::semantic::ir::CallerReceiverBinding::TypeQualified(_)) => Some(0),
            Some(crate::analyzer::semantic::ir::CallerReceiverBinding::Absent) => {
                crate::analyzer::semantic::languages::language_knowledge(
                    self.procedure().artifact().key().language().language(),
                )
                .filter(|support| support.unbound_call_passes_receiver_as_argument())
                .map(|_| 0)
            }
            _ => None,
        }
    }

    /// Receiver-argument binding for a source target with an instance receiver.
    pub fn source_receiver_argument_index(
        &self,
        callee: &crate::analyzer::semantic::ir::ProcedureSemantics,
    ) -> Option<usize> {
        self.receiver_argument_index(
            callee.properties().receiver_binding
                == crate::analyzer::semantic::ir::ProcedureReceiverBinding::Instance
                && matches!(
                    callee.kind(),
                    crate::analyzer::semantic::ir::ProcedureKind::Method
                        | crate::analyzer::semantic::ir::ProcedureKind::Constructor
                )
                && callee.values().iter().any(|value| {
                    matches!(
                        value.kind,
                        crate::analyzer::semantic::ir::SemanticValueKind::Receiver { .. }
                    )
                }),
        )
    }

    /// The caller value bound to a selected instance receiver.
    pub fn target_receiver_value(&self, target_has_receiver: bool) -> Option<ValueId> {
        if !target_has_receiver {
            return None;
        }
        let row = self.procedure().semantics().call_site(self.id())?;
        row.receiver.or_else(|| {
            self.receiver_argument_index(target_has_receiver)
                .and_then(|index| row.arguments.get(index))
                .map(|argument| argument.value)
        })
    }

    /// Translate an ordinary actual position after any explicit self actual.
    pub fn target_argument_index(
        &self,
        target_has_receiver: bool,
        ordinary: usize,
    ) -> Option<usize> {
        ordinary.checked_add(usize::from(
            self.receiver_argument_index(target_has_receiver).is_some(),
        ))
    }

    /// Resolve this call site's source mapping to its semantic locator.
    pub fn locator(&self) -> Option<&SemanticLocator> {
        let semantics = self.procedure.semantics();
        let call = semantics.call_site(self.id)?;
        semantics.source_locator(call.source)
    }
}

pub type BlockHandle = ProcedureLocalHandle<BlockId>;
pub type ProgramPointHandle = ProcedureLocalHandle<ProgramPointId>;
pub type ControlEdgeHandle = ProcedureLocalHandle<ControlEdgeId>;
pub type ControlEdgeLocator = ProcedureLocalLocator<ControlEdgeId>;
pub type ValueHandle = ProcedureLocalHandle<ValueId>;
pub type AllocationHandle = ProcedureLocalHandle<AllocationId>;
pub type CallSiteHandle = ProcedureLocalHandle<CallSiteId>;
pub type MemoryLocationHandle = ProcedureLocalHandle<MemoryLocationId>;
pub type CaptureHandle = ProcedureLocalHandle<CaptureId>;
pub type SourceMappingHandle = ProcedureLocalHandle<SourceMappingId>;
pub type EvidenceHandle = ProcedureLocalHandle<EvidenceId>;
pub type SemanticGapHandle = ProcedureLocalHandle<SemanticGapId>;
pub type LogicalGapHandle = ProcedureLocalHandle<super::GapKey>;

impl ProcedureLocalLocator<ControlEdgeId> {
    /// Resolve this durable edge identity within a matching materialized
    /// procedure. A different artifact key, exact materialization contents, or
    /// stable procedure is not a compatible owner, even if it contains the same
    /// dense edge ID.
    pub fn resolve(
        &self,
        procedure: &ProcedureHandle,
    ) -> Result<ControlEdgeHandle, ProcedureLocalLocatorError> {
        self.validate_owner(procedure)?;
        procedure
            .control_edge_handle(self.id)
            .ok_or(ProcedureLocalLocatorError::RowMissing)
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::semantic::ir::artifact::*;

    fn live_invocation_fixture(
        language: brokk_bifrost_core::analyzer::model::Language,
    ) -> (SemanticArtifactKey, ProcedureSemanticsParts) {
        use crate::analyzer::semantic::*;

        let (old_key, mut parts) = observing_fixture();
        let path = WorkspaceRelativePath::new(match language {
            brokk_bifrost_core::analyzer::model::Language::JavaScript => "observing.js",
            brokk_bifrost_core::analyzer::model::Language::TypeScript => "observing.ts",
            brokk_bifrost_core::analyzer::model::Language::Python => "observing.py",
            _ => "observing.rs",
        })
        .unwrap();
        let semantic_language = SemanticLanguage::Standard(language);
        let key = SemanticArtifactKey::new(
            old_key.mount(),
            path.clone(),
            semantic_language,
            old_key.revision(),
            old_key.adapter().clone(),
            old_key.ir_version(),
            old_key.configuration(),
            old_key.dependencies(),
        );
        let anchor = parts.locator.anchor();
        let declaration = parts.locator.declaration().clone();
        let locator = SemanticLocator::new(
            key.mount(),
            path.clone(),
            semantic_language,
            declaration.clone(),
            SemanticRole::Procedure,
            anchor,
        );
        parts.locator = locator.clone();
        parts.source_mappings[0].locator = locator;
        let full_execution_region = SourceMappingId::new(1);
        parts.full_execution_region = Some(full_execution_region);
        parts.source_mappings.push(SourceMapping {
            id: full_execution_region,
            locator: SemanticLocator::new(
                key.mount(),
                path,
                semantic_language,
                declaration,
                SemanticRole::SourceMapping,
                anchor,
            ),
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        parts.evidence_rows.push(Evidence {
            id: EvidenceId::new(1),
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: Box::new([full_execution_region]),
        });
        let excluded = FootprintDisposition::Excluded(FootprintExclusion::NoInstance);
        parts.footprint_coverage = ProcedureFootprintCoverage {
            contract_version: FOOTPRINT_COVERAGE_CONTRACT_VERSION,
            boundary: Ok(()),
            classes: [excluded; 15],
            call_target_obligations: Vec::new(),
            residual_conversions: Vec::new(),
        };
        parts.go_predeclared_builtin_assumptions.clear();
        for class in [FootprintClass::NormalExit, FootprintClass::ExceptionalExit] {
            parts.footprint_coverage.classes[(class.code() - 1) as usize] =
                FootprintDisposition::Represented;
        }
        parts.call_control_coverage = ProcedureCallControlCoverage {
            source_boundary: Ok(()),
            branches: vec![CallControlBranch {
                start: 0,
                end: 1,
                kind: CallControlKind::Control,
                disposition: CallControlDisposition::Represented,
            }],
            call_target_obligations: Vec::new(),
            admission: Ok(()),
            residual_conversions: Vec::new(),
        };
        (key, parts)
    }

    fn observing_fixture() -> (SemanticArtifactKey, ProcedureSemanticsParts) {
        use crate::analyzer::semantic::cfg::ProcedureCfgBuilder;
        use crate::analyzer::semantic::*;
        let mount = WorkspaceMountId::hash_bytes(b"observing-artifact");
        let path = WorkspaceRelativePath::new("observing.rs").unwrap();
        let language =
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust);
        let key = SemanticArtifactKey::new(
            mount,
            path.clone(),
            language,
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"observing"),
            },
            AdapterSemanticsVersion::new("observing", StableDigest::sha256(b"observing")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"observing")),
            ConfigurationFingerprint::hash_bytes(b"observing"),
            DependencyFingerprint::hash_bytes(b"observing"),
        );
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
            mount,
            path,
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
        let mut parts = builder
            .finish_with_work(&brokk_bifrost_core::cancellation::CancellationToken::default())
            .unwrap()
            .0;
        parts.go_predeclared_builtin_assumptions = vec![
            GoPredeclaredBuiltin::Len,
            GoPredeclaredBuiltin::Append,
            GoPredeclaredBuiltin::Len,
        ];
        (key, parts)
    }

    #[test]
    fn live_invocation_coverage_rejects_an_excluded_executable_exit() {
        use crate::analyzer::semantic::*;
        use brokk_bifrost_core::analyzer::model::Language;

        let (_, mut parts) = live_invocation_fixture(Language::JavaScript);
        parts.footprint_coverage.classes[(FootprintClass::ExceptionalExit.code() - 1) as usize] =
            FootprintDisposition::Excluded(FootprintExclusion::NoInstance);
        let coverage = LiveInvocationCoverage::from_source_parts(&mut parts).unwrap();
        let mut budget = SemanticBudget::default();
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        assert_eq!(
            coverage.admission(true, &mut request).unwrap(),
            FootprintAdmission::Refused(FootprintAdmissionRefusal::RefusedCoverage)
        );
        assert!(
            coverage
                .admission(false, &mut request)
                .unwrap()
                .admitted(false)
        );
    }

    #[test]
    fn live_invocation_coverage_is_attached_fingerprinted_and_retained_on_the_exact_body() {
        use crate::analyzer::semantic::{FootprintAdmission, SemanticBudget, SemanticRequest};
        use brokk_bifrost_core::analyzer::model::Language;

        let (key, parts) = live_invocation_fixture(Language::JavaScript);
        let capabilities = crate::analyzer::semantic::tree_sitter_adapter_capabilities().build();
        let baseline =
            SemanticArtifact::try_new(key.clone(), capabilities.clone(), vec![parts.clone()])
                .expect("ordinary artifact validates");
        let mut budget = SemanticBudget::producer();
        let live = SemanticArtifact::try_new_with_live_source_coverage_and_budget(
            key,
            capabilities,
            vec![parts],
            &mut budget,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .expect("live source artifact validates");

        let baseline_body = baseline.procedure(ProcedureId::new(0)).unwrap();
        let live_body = live.procedure(ProcedureId::new(0)).unwrap();
        let coverage = live_body
            .live_invocation_coverage()
            .expect("eligible live source body carries its proof");
        assert!(baseline_body.live_invocation_coverage().is_none());
        assert_ne!(
            baseline_body.parts_materialization_id(),
            live_body.parts_materialization_id(),
            "live coverage participates in the exact procedure identity"
        );
        let mut admission_budget = SemanticBudget::producer();
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let mut request = SemanticRequest::new(&mut admission_budget, &cancellation);
        assert!(matches!(
            coverage.admission(true, &mut request).unwrap(),
            FootprintAdmission::Admitted { .. }
        ));
        assert!(matches!(
            coverage.admission(false, &mut request).unwrap(),
            FootprintAdmission::Admitted { .. }
        ));
        let baseline_rows =
            crate::analyzer::semantic::service::frozen_procedure_row_bytes(baseline_body);
        let live_rows = crate::analyzer::semantic::service::frozen_procedure_row_bytes(live_body);
        assert_eq!(
            live_rows.saturating_sub(baseline_rows),
            live_body.metadata_retained_bytes(),
            "the sparse wrapper and carrier allocations are retained exactly once"
        );
        assert!(coverage.heap_bytes() > 0);
    }

    #[test]
    fn selected_executable_alternate_does_not_inherit_live_invocation_coverage() {
        use crate::analyzer::semantic::{FootprintAdmission, SemanticBudget, SemanticRequest};
        use brokk_bifrost_core::analyzer::model::Language;

        let (key, parts) = live_invocation_fixture(Language::JavaScript);
        assert!(LiveInvocationCoverage::candidate(&parts));
        let capabilities = crate::analyzer::semantic::tree_sitter_adapter_capabilities().build();
        let mut base_budget = SemanticBudget::producer();
        let base = std::sync::Arc::new(
            SemanticArtifact::try_new_with_live_source_coverage_and_budget(
                key,
                capabilities,
                vec![parts.clone()],
                &mut base_budget,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .expect("eligible live source artifact validates"),
        );
        let base_body = base.procedure(ProcedureId::new(0)).unwrap();
        let coverage = base_body
            .live_invocation_coverage()
            .expect("eligible base body carries its live proof");
        let mut admission_budget = SemanticBudget::producer();
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let mut request = SemanticRequest::new(&mut admission_budget, &cancellation);
        assert!(matches!(
            coverage.admission(true, &mut request).unwrap(),
            FootprintAdmission::Admitted { .. }
        ));

        let mut projection_budget = SemanticBudget::producer();
        let alternate = std::sync::Arc::new(
            SemanticArtifact::try_executable_projection(
                std::sync::Arc::clone(&base),
                parts,
                &mut projection_budget,
                &cancellation,
            )
            .expect("eligible alternate body validates as an executable projection"),
        );
        let selected = alternate
            .executable_alternate_handle(ProcedureId::new(0))
            .expect("projection exposes its executable alternate");
        assert!(selected.is_guarded_alternate());
        assert_ne!(
            selected.semantics().parts_materialization_id(),
            base_body.parts_materialization_id(),
            "the selected body has its own materialization identity"
        );
        assert!(
            selected.semantics().live_invocation_coverage().is_none(),
            "a selected alternate cannot reuse coverage attached to its base body"
        );
    }

    #[test]
    fn live_invocation_coverage_does_not_change_other_language_identity() {
        use crate::analyzer::semantic::SemanticBudget;

        let (key, parts) = observing_fixture();
        let capabilities = crate::analyzer::semantic::tree_sitter_adapter_capabilities().build();
        let baseline =
            SemanticArtifact::try_new(key.clone(), capabilities.clone(), vec![parts.clone()])
                .expect("ordinary artifact validates");
        let mut budget = SemanticBudget::producer();
        let live_constructor = SemanticArtifact::try_new_with_live_source_coverage_and_budget(
            key,
            capabilities,
            vec![parts],
            &mut budget,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .expect("unsupported source language still validates");
        let baseline_body = baseline.procedure(ProcedureId::new(0)).unwrap();
        let live_body = live_constructor.procedure(ProcedureId::new(0)).unwrap();
        assert!(live_body.live_invocation_coverage().is_none());
        assert_eq!(
            baseline_body.parts_materialization_id(),
            live_body.parts_materialization_id()
        );
        assert_eq!(
            baseline.materialization_id(),
            live_constructor.materialization_id(),
            "unsupported languages keep their existing artifact identity"
        );
    }

    #[test]
    fn live_invocation_coverage_skips_wholly_unclassified_supported_parts() {
        use crate::analyzer::semantic::SemanticBudget;
        use brokk_bifrost_core::analyzer::model::Language;

        let (key, mut parts) = live_invocation_fixture(Language::JavaScript);
        parts.footprint_coverage = ProcedureFootprintCoverage::unclassified();
        parts.call_control_coverage = ProcedureCallControlCoverage::default();
        let capabilities = crate::analyzer::semantic::tree_sitter_adapter_capabilities().build();
        let baseline =
            SemanticArtifact::try_new(key.clone(), capabilities.clone(), vec![parts.clone()])
                .expect("ordinary artifact validates");
        let mut budget = SemanticBudget::producer();
        let live_constructor = SemanticArtifact::try_new_with_live_source_coverage_and_budget(
            key,
            capabilities,
            vec![parts],
            &mut budget,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .expect("unclassified live source still validates");
        let baseline_body = baseline.procedure(ProcedureId::new(0)).unwrap();
        let live_body = live_constructor.procedure(ProcedureId::new(0)).unwrap();
        assert!(live_body.live_invocation_coverage().is_none());
        assert_eq!(
            baseline_body.parts_materialization_id(),
            live_body.parts_materialization_id()
        );
        assert_eq!(
            crate::analyzer::semantic::service::frozen_procedure_row_bytes(baseline_body),
            crate::analyzer::semantic::service::frozen_procedure_row_bytes(live_body)
        );
    }

    fn containment_fixture(
        language: brokk_bifrost_core::analyzer::model::Language,
    ) -> (SemanticArtifactKey, Vec<ProcedureSemanticsParts>) {
        use crate::analyzer::semantic::*;
        let (old_key, template) = observing_fixture();
        let language = SemanticLanguage::Standard(language);
        let key = SemanticArtifactKey::new(
            old_key.mount(),
            old_key.path().clone(),
            language,
            old_key.revision(),
            old_key.adapter().clone(),
            old_key.ir_version(),
            old_key.configuration(),
            old_key.dependencies(),
        );
        let mut parts = Vec::new();
        for (index, name) in ["healthy", "failed", "child", "caller"]
            .into_iter()
            .enumerate()
        {
            let mut part = template.clone();
            part.id = ProcedureId::new(index as u32);
            let anchor = part.locator.anchor();
            let declaration = DeclarationLocator::new(vec![
                DeclarationSegment::named(DeclarationSegmentKind::Function, name, anchor, 0)
                    .unwrap(),
            ])
            .unwrap();
            let locator = SemanticLocator::new(
                key.mount(),
                key.path().clone(),
                language,
                declaration,
                SemanticRole::Procedure,
                anchor,
            );
            part.locator = locator.clone();
            part.source_mappings[0].locator = locator;
            parts.push(part);
        }
        let gap = SemanticGap {
            id: SemanticGapId::new(0),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::Procedure,
            capability: SemanticCapability::Captures,
            impacts: SemanticGapImpacts::for_gap_with_discharge(
                SemanticCapability::Captures,
                SemanticGapSubject::Procedure,
                SemanticGapDischarge::None,
            ),
            kind: SemanticGapKind::Unknown,
            budget: None,
            discharge: SemanticGapDischarge::None,
            dispatch: CallTargetDispatch::Unspecified,
            detail: Arc::from("unresolved capture"),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        };
        let mut duplicate = gap.clone();
        duplicate.id = SemanticGapId::new(1);
        parts[1].gaps.extend([gap, duplicate]);
        parts[2].lexical_parent = Some(ProcedureId::new(1));
        parts[2].memory_locations.push(MemoryLocation {
            id: MemoryLocationId::new(0),
            kind: MemoryLocationKind::Capture {
                lexical_parent: ProcedureId::new(1),
                binding: None,
            },
            value_copy: MemoryValueCopy::Unknown,
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        });
        let caller = &mut parts[3];
        caller.values.push(SemanticValue {
            actual_borrow: ActualBorrowKind::Unknown,
            id: ValueId::new(0),
            kind: SemanticValueKind::Callable,
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
            static_type_class: StaticTypeClass::Unknown,
            static_type_origin: None,
        });
        let mut call = call_with_shared_result(0);
        call.result = None;
        call.declared_targets =
            CallableTargetResolution::Proven(CallableTarget::Local(ProcedureId::new(1)));
        call.normal_continuation = ControlContinuation::Target(ProgramPointId::new(1));
        call.exceptional_continuation = ControlContinuation::Target(ProgramPointId::new(2));
        caller.call_sites.push(call);
        for (index, effect) in [
            SemanticEffect::Invoke {
                call_site: CallSiteId::new(0),
            },
            SemanticEffect::CallContinuation {
                call_site: CallSiteId::new(0),
                kind: CallContinuationKind::Normal,
            },
            SemanticEffect::CallContinuation {
                call_site: CallSiteId::new(0),
                kind: CallContinuationKind::Exceptional,
            },
        ]
        .into_iter()
        .enumerate()
        {
            let mut events = caller.points[index].events.to_vec();
            events.push(SemanticEvent::new(
                effect,
                SourceMappingId::new(0),
                EvidenceId::new(0),
            ));
            caller.points[index].events = events.into_boxed_slice();
        }
        (key, parts)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13314: a file-wide unavailable owner must not unbound source-call index scans"
    )]
    fn filewide_owner_keeps_source_call_scans_bounded_and_stoppable() {
        use crate::analyzer::semantic::workspace_oracle::dispatch::{
            ProcedureLookupProgress, ProcedureRangeLookupStatus,
        };
        let (key, mut parts) =
            containment_fixture(brokk_bifrost_core::analyzer::model::Language::Rust);
        parts[2].lexical_parent = None;
        parts[2].memory_locations.clear();
        let mut budget = SemanticBudget::producer();
        let mut contained = SemanticArtifact::try_new_contained_with_budget(
            key,
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            FreshProcedureParts::fixture(parts),
            &mut budget,
            &Default::default(),
        )
        .unwrap();
        let base = Arc::get_mut(contained.0.base.as_mut().unwrap()).unwrap();
        assert_eq!(base.filewide_call_owners.len(), 1);
        let mut extents = (0..10_000)
            .map(|index| CallSourceExtent {
                procedure: ProcedureId::new(0),
                start_byte: index * 4,
                end_byte: index * 4 + 1,
                max_end_byte: 0,
                candidate_macro_alternate: false,
            })
            .collect::<Vec<_>>();
        sort_call_source_extents(&mut extents);
        base.call_source_extents = extents.into_boxed_slice();
        let range = Range {
            start_byte: 39_996,
            end_byte: 39_997,
            start_line: 0,
            end_line: 0,
        };
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let mut progress = ProcedureLookupProgress::new(100, &cancellation);
        let candidates = contained
            .0
            .source_call_candidates_bounded(range, false, || progress.examine())
            .unwrap();
        assert_eq!(candidates.unavailable().count(), 1);
        assert!(
            progress.examined < 32,
            "visited {} entries",
            progress.examined
        );
        let mut none = ProcedureLookupProgress::new(0, &cancellation);
        assert!(matches!(
            contained
                .0
                .source_call_candidates_bounded(range, false, || none.examine()),
            Err(ProcedureRangeLookupStatus::BudgetExhausted)
        ));
        assert_eq!(none.examined, 0);
        let mut one = ProcedureLookupProgress::new(1, &cancellation);
        assert!(matches!(
            contained
                .0
                .source_call_candidates_bounded(range, false, || one.examine()),
            Err(ProcedureRangeLookupStatus::BudgetExhausted)
        ));
        assert_eq!(one.examined, 1);
        // A bounded unavailable slot with many nonmatching holes must stop
        // while inspecting the holes, not after scanning the whole list.
        let base = Arc::get_mut(contained.0.base.as_mut().unwrap()).unwrap();
        base.filewide_call_owners = Box::default();
        let ProcedureSlot::Unavailable(unavailable) = &mut base.procedures[1] else {
            panic!("fixture must be unavailable")
        };
        let empty = crate::analyzer::semantic::SourceSpan::new(
            crate::analyzer::semantic::SourcePosition::new(0, 0, 0),
            crate::analyzer::semantic::SourcePosition::new(0, 0, 0),
        )
        .unwrap();
        unavailable.header.call_coverage_holes = vec![empty; 100].into_boxed_slice();
        base.call_source_extents = Box::new([CallSourceExtent {
            procedure: ProcedureId::new(1),
            start_byte: 0,
            end_byte: 10,
            max_end_byte: 10,
            candidate_macro_alternate: false,
        }]);
        let hole_range = Range {
            start_byte: 1,
            end_byte: 2,
            start_line: 0,
            end_line: 0,
        };
        let mut hole_limit = ProcedureLookupProgress::new(4, &cancellation);
        assert!(matches!(
            contained
                .0
                .source_call_candidates_bounded(hole_range, false, || hole_limit.examine()),
            Err(ProcedureRangeLookupStatus::BudgetExhausted)
        ));
        assert_eq!(hole_limit.examined, 4);
        cancellation.cancel();
        let mut cancelled = ProcedureLookupProgress::new(100, &cancellation);
        assert!(matches!(
            contained
                .0
                .source_call_candidates_bounded(range, false, || cancelled.examine()),
            Err(ProcedureRangeLookupStatus::Cancelled)
        ));
        assert_eq!(cancelled.examined, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13314: a contained header must retain the execution reservation for its holes"
    )]
    fn contained_hole_reservation_lives_with_artifact() {
        use crate::analyzer::semantic::*;
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let (key, mut parts) =
            containment_fixture(brokk_bifrost_core::analyzer::model::Language::Ruby);
        let failed = &mut parts[1];
        let locator = &failed.locator;
        failed.source_mappings.push(SourceMapping {
            id: SourceMappingId::new(1),
            locator: SemanticLocator::new(
                locator.mount(),
                locator.path().clone(),
                locator.language(),
                locator.declaration().clone(),
                SemanticRole::SourceMapping,
                locator.anchor(),
            ),
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        failed.full_execution_region = Some(SourceMappingId::new(1));
        failed.source_range_holes.push(locator.anchor().span());
        let mut without_holes = parts.clone();
        without_holes[1].source_range_holes.clear();
        let reference_memory = ExecutionMemoryBudget::new(usize::MAX, None);
        let mut reference_budget =
            SemanticBudget::producer().with_execution_memory(reference_memory.clone());
        let reference = SemanticArtifact::try_new_contained_with_budget(
            key.clone(),
            tree_sitter_adapter_capabilities().build(),
            FreshProcedureParts::fixture(without_holes),
            &mut reference_budget,
            &Default::default(),
        )
        .unwrap();
        let reference_held = reference
            .0
            .construction_reservation
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .bytes();
        drop(reference);
        assert_eq!(reference_memory.local_live_bytes(), 0);
        let memory = ExecutionMemoryBudget::new(usize::MAX, None);
        let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let artifact = SemanticArtifact::try_new_contained_with_budget(
            key,
            tree_sitter_adapter_capabilities().build(),
            FreshProcedureParts::fixture(parts),
            &mut budget,
            &Default::default(),
        )
        .unwrap();
        let ContainedProcedureLookup::Unavailable(header, _) = artifact.lookup(ProcedureId::new(1))
        else {
            panic!("fixture must retain an unavailable header")
        };
        assert_eq!(header.call_coverage_holes.len(), 1);
        let reservation = artifact.0.construction_reservation.lock().unwrap();
        let held = reservation.as_ref().unwrap().bytes();
        assert!(held >= reference_held + size_of_val(header.call_coverage_holes.as_ref()));
        assert!(memory.local_live_bytes() >= held);
        drop(reservation);
        drop(artifact);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13303: a duplicate gap must not give unrelated calls a false owner"
    )]
    fn failed_slot_bounds_require_explicit_call_coverage() {
        use crate::analyzer::semantic::*;
        use brokk_bifrost_core::analyzer::model::Language;
        let (key, mut parts) = containment_fixture(Language::Ruby);
        let failed = &mut parts[1];
        let locator = &failed.locator;
        let full = SemanticLocator::new(
            locator.mount(),
            locator.path().clone(),
            locator.language(),
            locator.declaration().clone(),
            SemanticRole::SourceMapping,
            locator.anchor(),
        );
        failed.source_mappings.push(SourceMapping {
            id: SourceMappingId::new(1),
            locator: full,
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        failed.full_execution_region = Some(SourceMappingId::new(1));
        let mut budget = SemanticBudget::producer();
        let contained = SemanticArtifact::try_new_contained_with_budget(
            key,
            tree_sitter_adapter_capabilities().build(),
            FreshProcedureParts::fixture(parts),
            &mut budget,
            &Default::default(),
        )
        .unwrap();
        let inside = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 0,
            end_line: 0,
        };
        let outside = Range {
            start_byte: 2,
            end_byte: 3,
            start_line: 0,
            end_line: 0,
        };
        let candidates = |range| contained.0.source_call_candidate_procedures(range, false);
        assert!(candidates(inside).contains(&ProcedureId::new(1)));
        assert!(!candidates(outside).contains(&ProcedureId::new(1)));
        // The failed capture child has no attestation and remains file-wide.
        assert!(candidates(outside).contains(&ProcedureId::new(2)));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13303: a failed procedure must not make overlapping source calls look complete"
    )]
    fn measured_source_call_owner_candidates() {
        use crate::analyzer::semantic::*;
        use brokk_bifrost_core::analyzer::model::Language;

        fn span(start: u32, end: u32) -> SourceSpan {
            SourceSpan::new(
                SourcePosition::new(start, 0, start),
                SourcePosition::new(end, 0, end),
            )
            .unwrap()
        }
        fn locator_at(
            original: &SemanticLocator,
            role: SemanticRole,
            start: u32,
            end: u32,
        ) -> SemanticLocator {
            SemanticLocator::new(
                original.mount(),
                original.path().clone(),
                original.language(),
                original.declaration().clone(),
                role,
                SourceAnchor::new(span(start, end), 0),
            )
        }
        fn query(start: usize, end: usize) -> Range {
            Range {
                start_byte: start,
                end_byte: end,
                start_line: 0,
                end_line: 0,
            }
        }
        let queries = [query(0, 1), query(3, 4), query(20, 21)];
        for (
            language,
            attested,
            hole,
            contradictory,
            alternate_outside,
            bridge,
            malformed_hole,
            expected_unknown,
        ) in [
            (Language::Ruby, true, false, false, false, false, false, 2),
            (Language::Ruby, true, true, false, false, false, false, 1),
            (Language::Rust, false, false, false, false, false, false, 3),
            (Language::Ruby, true, false, true, false, false, false, 2),
            (Language::Ruby, true, false, true, true, false, false, 3),
            (Language::Ruby, true, true, true, false, true, false, 2),
            (Language::Ruby, true, true, false, false, false, true, 2),
        ] {
            let (key, mut parts) = containment_fixture(language);
            // Two healthy closures own equal-span calls, without capturing
            // their failed lexical parent. The sibling call is disjoint.
            let child_locator = parts[2].locator.clone();
            let mut child = parts[3].clone();
            child.id = ProcedureId::new(2);
            child.locator = child_locator.clone();
            child.lexical_parent = Some(ProcedureId::new(1));
            child.source_mappings[0].locator =
                locator_at(&child_locator, SemanticRole::Procedure, 3, 4);
            parts[2] = child.clone();
            let declaration = DeclarationLocator::new(vec![
                DeclarationSegment::named(
                    DeclarationSegmentKind::Function,
                    "second_child",
                    child_locator.anchor(),
                    0,
                )
                .unwrap(),
            ])
            .unwrap();
            child.id = ProcedureId::new(4);
            child.locator = SemanticLocator::new(
                key.mount(),
                key.path().clone(),
                key.language(),
                declaration,
                SemanticRole::Procedure,
                child_locator.anchor(),
            );
            child.source_mappings[0].locator =
                locator_at(&child.locator, SemanticRole::Procedure, 3, 4);
            parts.push(child);
            parts[3].source_mappings[0].locator =
                locator_at(&parts[3].locator, SemanticRole::Procedure, 20, 21);
            if contradictory {
                let mut outer = parts[3].clone();
                outer.id = ProcedureId::new(1);
                outer.locator = parts[1].locator.clone();
                outer.source_mappings[0].locator = outer.locator.clone();
                let mut gap = parts[1].gaps[0].clone();
                gap.subject = SemanticGapSubject::CallSite(CallSiteId::new(0));
                gap.capability = SemanticCapability::Calls;
                gap.impacts = SemanticGapImpacts::for_gap_with_discharge(
                    gap.capability,
                    gap.subject,
                    gap.discharge,
                );
                outer.gaps = vec![gap];
                parts[1] = outer;
            }
            let failed = &mut parts[1];
            if attested {
                if hole && !malformed_hole {
                    failed.locator = locator_at(&failed.locator, SemanticRole::Procedure, 0, 10);
                    failed.source_mappings[0].locator = failed.locator.clone();
                }
                failed.source_mappings.push(SourceMapping {
                    id: SourceMappingId::new(1),
                    locator: locator_at(&failed.locator, SemanticRole::SourceMapping, 0, 10),
                    kind: SourceMappingKind::Exact,
                    ast_identity: None,
                });
                failed.full_execution_region = Some(SourceMappingId::new(1));
                if hole {
                    failed
                        .source_range_holes
                        .push(if bridge { span(0, 1) } else { span(3, 4) });
                }
                if alternate_outside {
                    let mut alternate = failed.clone();
                    alternate.gaps.clear();
                    alternate.source_mappings.push(SourceMapping {
                        id: SourceMappingId::new(2),
                        locator: locator_at(&alternate.locator, SemanticRole::ProgramPoint, 20, 21),
                        kind: SourceMappingKind::Exact,
                        ast_identity: None,
                    });
                    let mut extra = alternate.call_sites[0].clone();
                    extra.id = CallSiteId::new(1);
                    extra.source = SourceMappingId::new(2);
                    alternate.call_sites.push(extra);
                    let candidate = CandidateRecord::same_call(failed, CallSiteId::new(0));
                    failed
                        .try_attach_candidate_macro_alternate(alternate, Box::new([candidate]))
                        .unwrap();
                }
            }
            let mut budget = SemanticBudget::producer();
            let artifact = SemanticArtifact::try_new_contained_with_budget(
                key,
                tree_sitter_adapter_capabilities().build(),
                FreshProcedureParts::fixture(parts),
                &mut budget,
                &Default::default(),
            )
            .unwrap();
            let ContainedProcedureLookup::Unavailable(header, cause) =
                artifact.lookup(ProcedureId::new(1))
            else {
                panic!("the injected defect must make the outer procedure unavailable");
            };
            assert_eq!(
                cause.failure.kind(),
                if malformed_hole {
                    SemanticIrErrorKind::SourceScope
                } else {
                    SemanticIrErrorKind::GapContract
                }
            );
            assert!(
                cause.failure.detail().contains(if malformed_hole {
                    "extend outside"
                } else if contradictory {
                    "contradicts"
                } else {
                    "duplicates"
                }),
                "{}",
                cause.failure.detail()
            );
            let reason = brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceGap(
                cause.source_call_evidence_gap(header).into(),
            );
            let replay = reason
                .stable_replay_reason()
                .expect("content cause must replay");
            assert!(
                replay.starts_with("gap\0")
                    && replay.contains(if malformed_hole {
                        "source_scope"
                    } else {
                        "gap_contract"
                    })
                    && replay.contains("origin")
                    && replay.contains("via")
            );
            for id in [2, 3, 4] {
                assert!(matches!(
                    artifact.lookup(ProcedureId::new(id)),
                    ContainedProcedureLookup::Available(_)
                ));
            }
            let tied = artifact.0.source_call_candidates(query(3, 4), false);
            assert!(
                tied.procedures().contains(&ProcedureId::new(2))
                    && tied.procedures().contains(&ProcedureId::new(4))
            );
            assert!(tied.unavailable_work().procedures > 0);
            if hole && !malformed_hole {
                assert!(tied.unavailable_work().nested_entries > 0 || bridge);
            }
            assert!(
                artifact
                    .0
                    .source_call_candidates(query(20, 21), false)
                    .procedures()
                    .contains(&ProcedureId::new(3))
            );
            let unknown = queries
                .iter()
                .filter(|&&range| {
                    artifact
                        .0
                        .source_call_candidates(range, false)
                        .unavailable()
                        .next()
                        .is_some()
                })
                .count();
            assert_eq!(
                unknown, expected_unknown,
                "language={language:?} hole={hole} contradictory={contradictory} alternate={alternate_outside} bridge={bridge} malformed_hole={malformed_hole}"
            );
            let raw = Arc::new(artifact.0);
            let procedures = [
                raw.procedure_handle(ProcedureId::new(2)).unwrap(),
                raw.procedure_handle(ProcedureId::new(4)).unwrap(),
            ];
            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
            let mut query_budget = SemanticBudget::producer();
            let request = SemanticRequest::new(&mut query_budget, &cancellation);
            let mut staged =
                crate::analyzer::semantic::workspace_oracle::common::WorkStager::new(&request);
            let indexed = raw.source_call_candidates(query(3, 4), false);
            let (tied_calls, truncated) =
                crate::analyzer::semantic::workspace_oracle::source::source_call_sites(
                    &indexed,
                    &procedures,
                    query(3, 4),
                    10,
                    &mut staged,
                    &cancellation,
                )
                .unwrap();
            assert_eq!(tied_calls.len(), 2);
            assert!(!truncated);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13303: one procedure's duplicate capture gap invalidated every procedure in the file"
    )]
    fn contained_capture_failure_keeps_unrelated_bodies() {
        use brokk_bifrost_core::analyzer::model::Language;
        for language in [Language::Rust, Language::JavaScript] {
            let (key, parts) = containment_fixture(language);
            let capabilities =
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build();
            let healthy = SemanticArtifact::try_new(
                key.clone(),
                capabilities.clone(),
                vec![parts[0].clone()],
            )
            .unwrap();
            let mut clean_budget = SemanticBudget::producer();
            let clean = SemanticArtifact::try_new_contained_with_budget(
                key.clone(),
                capabilities.clone(),
                FreshProcedureParts::fixture(vec![parts[0].clone()]),
                &mut clean_budget,
                &Default::default(),
            )
            .unwrap();
            assert!(matches!(
                clean.lookup(ProcedureId::new(0)),
                ContainedProcedureLookup::Available(_)
            ));
            assert_eq!(clean.unavailable_slots().count(), 0);
            let promoted = clean.require_fully_available().unwrap();
            assert_eq!(promoted.materialization_id(), healthy.materialization_id());
            let production_error =
                SemanticArtifact::try_new(key.clone(), capabilities.clone(), parts.clone())
                    .unwrap_err();
            let mut budget = SemanticBudget::producer();
            let artifact = SemanticArtifact::try_new_contained_with_budget(
                key,
                capabilities,
                FreshProcedureParts::fixture(parts),
                &mut budget,
                &Default::default(),
            )
            .unwrap();
            let ContainedProcedureLookup::Available(body) = artifact.lookup(ProcedureId::new(0))
            else {
                panic!("healthy procedure must remain available");
            };
            assert_eq!(
                body.materialization_id(),
                healthy
                    .procedure(ProcedureId::new(0))
                    .unwrap()
                    .materialization_id()
            );
            let (origin, failure) = match artifact.lookup(ProcedureId::new(1)) {
                ContainedProcedureLookup::Unavailable(header, cause) => (header, cause),
                _ => panic!("failed procedure must be unavailable"),
            };
            assert_eq!(origin.id, ProcedureId::new(1));
            assert_eq!(failure.failure.kind(), SemanticIrErrorKind::GapContract);
            assert!(
                failure.failure.detail().contains("duplicates gap"),
                "{:?}",
                failure.failure
            );
            assert_eq!(failure.via, None);
            let expected = failure.failure.as_ref().clone();
            assert_eq!(production_error, expected);
            match artifact.lookup(ProcedureId::new(2)) {
                ContainedProcedureLookup::Unavailable(_, cause) => {
                    assert_eq!(cause.via, Some(ProcedureId::new(1)));
                    assert_eq!(cause.failure.as_ref(), &expected);
                }
                _ => panic!("capture child must be unavailable"),
            }
            assert!(matches!(
                artifact.lookup(ProcedureId::new(3)),
                ContainedProcedureLookup::Available(_)
            ));
            assert!(
                matches!(artifact.0.procedure(ProcedureId::new(3)).unwrap().call_sites()[0].declared_targets, CallableTargetResolution::Proven(CallableTarget::Local(target)) if target == ProcedureId::new(1))
            );
            assert_eq!(artifact.0.procedures().iter().count(), 2);
            assert_eq!(artifact.0.procedures().len(), 2);
            assert!(!artifact.0.procedures().is_empty());
            assert_eq!(artifact.slot_count(), 4);
            assert_eq!(artifact.unavailable_slots().count(), 2);
            assert!(matches!(
                artifact.lookup(ProcedureId::new(99)),
                ContainedProcedureLookup::Missing
            ));
            assert_eq!(artifact.0.work().procedures, 2);
            assert_eq!(artifact.require_fully_available().unwrap_err(), expected);
        }
    }

    #[test]
    fn contained_freeze_resource_limit_is_a_stop() {
        let (key, parts) = observing_fixture();
        let mut budget = SemanticBudget::producer();
        FAIL_CONTROL_FLOW_FREEZE_FOR_TEST.with(|fail| fail.set(true));
        let result = SemanticArtifact::try_new_contained_with_budget(
            key,
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            FreshProcedureParts::fixture(vec![parts]),
            &mut budget,
            &Default::default(),
        );
        assert!(
            matches!(result, Err(SemanticArtifactBuildError::IndexOverflow(ref error)) if error.kind() == SemanticIrErrorKind::ResourceLimit)
        );
        let (key, mut parts) =
            containment_fixture(brokk_bifrost_core::analyzer::model::Language::Rust);
        let mut failed = parts.remove(1);
        failed.id = ProcedureId::new(0);
        let mut budget = SemanticBudget::producer();
        let unavailable = SemanticArtifact::try_new_contained_with_budget(
            key,
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            FreshProcedureParts::fixture(vec![failed]),
            &mut budget,
            &Default::default(),
        )
        .unwrap();
        assert_eq!(unavailable.slot_count(), 1);
        assert!(unavailable.0.procedures().is_empty());
        assert_eq!(unavailable.0.procedures().iter().count(), 0);
    }

    #[test]
    fn strict_invalid_does_not_reserve_containment_scratch() {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let (key, parts) = containment_fixture(Language::Rust);
        let (scratch, indexes) = SemanticArtifact::validation_memory_bounds(&key, &parts);
        let memory = ExecutionMemoryBudget::new(scratch + indexes, None);
        let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let result = SemanticArtifact::try_new_with_budget(
            key.clone(),
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            parts.clone(),
            &mut budget,
            &Default::default(),
        );
        assert!(
            matches!(result, Err(SemanticArtifactBuildError::Invalid(ref error)) if error.kind() == SemanticIrErrorKind::GapContract && error.detail().contains("duplicates gap"))
        );
        assert_eq!(memory.local_live_bytes(), 0);
        let other = ExecutionMemoryBudget::new(scratch + indexes, None);
        let mut contained_budget = SemanticBudget::producer().with_execution_memory(other);
        let contained = SemanticArtifact::try_new_contained_with_budget(
            key,
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            FreshProcedureParts::fixture(parts),
            &mut contained_budget,
            &Default::default(),
        );
        assert!(matches!(
            contained,
            Err(SemanticArtifactBuildError::Memory(_))
        ));
    }

    #[test]
    fn unavailable_identity_binds_every_header_field() {
        use brokk_bifrost_core::analyzer::model::Language;
        let (key, parts) = containment_fixture(Language::Rust);
        let materialize = |parts| {
            let mut budget = SemanticBudget::producer();
            SemanticArtifact::try_new_contained_with_budget(
                key.clone(),
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                FreshProcedureParts::fixture(parts),
                &mut budget,
                &Default::default(),
            )
            .unwrap()
            .0
            .materialization_id()
        };
        let original = materialize(parts.clone());
        let mut changed = parts.clone();
        changed[1].lexical_parent = Some(ProcedureId::new(0));
        assert_ne!(materialize(changed), original, "lexical parent");
        let mut changed = parts.clone();
        changed[1].kind = ProcedureKind::Method;
        assert_ne!(materialize(changed), original, "procedure kind");
        let mut changed = parts.clone();
        changed[1].properties.is_async = true;
        assert_ne!(materialize(changed), original, "properties");
    }

    #[test]
    fn later_foreign_corruption_rejects_contained_artifact() {
        use brokk_bifrost_core::analyzer::model::Language;
        let (key, mut parts) = containment_fixture(Language::Rust);
        parts[3].call_sites[0].declared_targets =
            CallableTargetResolution::Proven(CallableTarget::Local(ProcedureId::new(99)));
        let mut budget = SemanticBudget::producer();
        let error = SemanticArtifact::try_new_contained_with_budget(
            key,
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            FreshProcedureParts::fixture(parts),
            &mut budget,
            &Default::default(),
        )
        .unwrap_err();
        assert!(
            matches!(error, SemanticArtifactBuildError::Invalid(ref error) if error.procedure_id() == Some(ProcedureId::new(3)) && error.kind() == SemanticIrErrorKind::OutOfBounds)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: repeated artifact leases inflated the replay peak"
    )]
    fn artifact_peak_is_counted_once_per_scope_and_through_memo() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let (key, parts) = observing_fixture();
        let mut artifact = SemanticArtifact::try_new(
            key.clone(),
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            vec![parts.clone()],
        )
        .unwrap();
        artifact.set_construction_peak(1_000_000);
        let artifact = Arc::new(artifact);
        let memory = ExecutionMemoryBudget::unlimited();
        let peak = memory.begin_scope_peak();
        let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        budget.charge_complete_artifact(&artifact).unwrap();
        let lease_set =
            crate::analyzer::semantic::leases::SemanticArtifactLeaseSet::new_with_memory_budget(
                usize::MAX,
                memory.clone(),
            );
        let mut lease_child = lease_set.snapshot().into_child();
        let lease_window = lease_child.begin_window(0);
        let collector = lease_window.collector();
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            std::env::temp_dir(),
            "fixture.rs",
        );
        collector.observe_complete(&file, &artifact);
        assert!(lease_window.overflow().is_none());
        let leased_bytes = memory.unit_owned_live_bytes();
        assert!(leased_bytes > 0);
        let snapshot = budget.replay_snapshot();
        budget.charge_complete_artifact(&artifact).unwrap();
        budget.admit_held_artifact(&artifact).unwrap();
        let admission = budget.memo_admission_since(&snapshot, &Arc::new(()));
        budget.admit_memo_hit(&admission).unwrap();
        assert_eq!(peak.additional_bytes(), 1_000_000);
        let nested = memory.begin_scope_peak();
        budget.admit_held_artifact(&artifact).unwrap();
        assert_eq!(nested.additional_bytes(), 1_000_000);
        drop(nested);
        let other_key = SemanticArtifactKey::new(
            key.mount(),
            crate::analyzer::semantic::WorkspaceRelativePath::new("other.rs").unwrap(),
            key.language(),
            key.revision(),
            key.adapter().clone(),
            key.ir_version(),
            key.configuration(),
            key.dependencies(),
        );
        let mut other = SemanticArtifact::try_new(
            other_key,
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            vec![],
        )
        .unwrap();
        other.set_construction_peak(2_000_000);
        let other = Arc::new(other);
        budget.charge_complete_artifact(&other).unwrap();
        assert_eq!(peak.additional_bytes(), 2_000_000 + leased_bytes);
        drop(collector);
        drop(lease_window);
        assert_eq!(memory.unit_owned_live_bytes(), 0);
        let later = memory.begin_scope_peak();
        budget.charge_complete_artifact(&artifact).unwrap();
        assert_eq!(later.additional_bytes(), 1_000_000);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: an expired memo artifact must replay its construction identity after reacquisition"
    )]
    fn expired_memo_artifact_reacquisition_preserves_overlap_peak() {
        use crate::analyzer::semantic::provider::{
            MemoDependencyGuard, MemoDependencyReacquirer, MemoDependencyRefusal,
            MemoSourceDependency,
        };
        use brokk_bifrost_core::execution_memory_budget::{
            ArtifactConstructionReceiptBuilder, ArtifactReceiptEntry, ExecutionMemoryBudget,
        };

        struct Reacquire(Arc<SemanticArtifact>);
        impl MemoDependencyReacquirer for Reacquire {
            fn hold_source(
                &self,
                _: &MemoSourceDependency,
                _: usize,
            ) -> Result<MemoDependencyGuard, MemoDependencyRefusal> {
                Err(MemoDependencyRefusal::MissingDependency)
            }
            fn artifact(
                &self,
                _: &SemanticArtifactKey,
                _: &crate::analyzer::semantic::SemanticCapabilities,
            ) -> Result<Arc<SemanticArtifact>, MemoDependencyRefusal> {
                Ok(Arc::clone(&self.0))
            }
        }
        let (key, _) = observing_fixture();
        let make_artifact = || {
            let mut artifact = SemanticArtifact::try_new(
                key.clone(),
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                vec![],
            )
            .unwrap();
            artifact.set_construction_peak(90);
            Arc::new(artifact)
        };
        let original = make_artifact();
        let expired = Arc::downgrade(&original);
        let mut fill = SemanticBudget::producer();
        let before = fill.replay_snapshot();
        let mut first = ArtifactConstructionReceiptBuilder::default();
        first.record(ArtifactReceiptEntry {
            key_fingerprint: [1; 32],
            construction_peak: 100,
            live_offset_bytes: 0,
        });
        fill.record_construction_receipt(&first.finish());
        fill.charge_complete_artifact(&original).unwrap();
        let admission = fill.memo_admission_since(&before, &Arc::new(()));
        drop(before);
        drop(fill);
        drop(original);
        assert!(expired.upgrade().is_none());
        let replacement = Reacquire(make_artifact());
        let memory = ExecutionMemoryBudget::unlimited();
        let peak = memory.begin_scope_peak();
        memory.record_scoped_artifact_peak([1; 32], 100);
        let _live = memory.try_reserve(20).unwrap();
        let mut warm = SemanticBudget::producer().with_execution_memory(memory);
        warm.admit_memo_hit_with(&admission, Some(&replacement))
            .unwrap();
        assert_eq!(peak.additional_bytes(), 110);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21670: first guarded admission missed resident refusal")]
    fn first_guarded_admission_marks_refusal_without_recounting_base_peak() {
        use brokk_bifrost_core::{
            execution_memory_budget::ExecutionMemoryBudget, retention_budget::RetentionBudget,
        };
        let (key, parts) = observing_fixture();
        let mut base = SemanticArtifact::try_new(
            key,
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            vec![parts],
        )
        .unwrap();
        base.set_construction_peak(1_000_000);
        base.charge_published_root(&RetentionBudget::for_test_capacity(1 << 30));
        let base = Arc::new(base);
        assert!(!crate::analyzer::semantic::leases::artifact_resident_refused(&base));
        let memory = ExecutionMemoryBudget::unlimited();
        let peak = memory.begin_scope_peak();
        let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        budget.charge_complete_artifact(&base).unwrap();
        let lease_set =
            crate::analyzer::semantic::leases::SemanticArtifactLeaseSet::new_with_memory_budget(
                usize::MAX,
                memory.clone(),
            );
        let mut lease_child = lease_set.snapshot().into_child();
        let lease_window = lease_child.begin_window(0);
        let collector = lease_window.collector();
        let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
            std::env::temp_dir(),
            "fixture.rs",
        );
        collector.observe_complete(&file, &base);
        assert!(lease_window.overflow().is_none());
        assert!(memory.unit_owned_live_bytes() > 0);
        let construction = budget.construction_scope();
        let mut guarded = SemanticArtifact::try_new_over_shared_base(
            &base,
            std::iter::empty(),
            &mut budget,
            &Default::default(),
        )
        .unwrap();
        construction
            .charge_guarded_and_hand_over(&mut guarded, &RetentionBudget::for_test_capacity(1))
            .unwrap();
        let guarded = Arc::new(guarded);
        assert!(crate::analyzer::semantic::leases::artifact_resident_refused(&guarded));
        assert_eq!(
            base.construction_peak_key(),
            guarded.construction_peak_key()
        );
        budget.charge_complete_artifact(&guarded).unwrap();
        assert!(peak.replay_unproven());
        assert_eq!(peak.additional_bytes(), 1_000_000);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#16193: a guarded child re-admitted its resident base")]
    fn guarded_child_shares_resident_base_until_last_holder() {
        let (key, parts) = observing_fixture();
        let root = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                vec![parts],
            )
            .unwrap(),
        );
        let base = root.work();
        assert!(base.nested_entries > 0);
        for root_first in [true, false] {
            let mut limits = SemanticWork::uniform(usize::MAX);
            limits.nested_entries = base.nested_entries + 1;
            let mut budget = SemanticBudget::new(limits).unwrap();
            budget.charge_complete_artifact(&root).unwrap();
            let replay_start = budget.replay_snapshot();
            let mut child = SemanticArtifact::try_new_over_shared_base(
                &root,
                std::iter::empty(),
                &mut budget,
                &Default::default(),
            )
            .unwrap();
            child.include_candidate_census(SemanticWork {
                nested_entries: 1,
                ..SemanticWork::default()
            });
            let child = Arc::new(child);
            budget.charge_complete_artifact(&child).unwrap();
            assert_eq!(budget.resident().nested_entries, base.nested_entries + 1);
            assert_eq!(
                budget.resident_peak().nested_entries,
                base.nested_entries + 1
            );
            let replay = budget.replay_since(&replay_start);
            assert_eq!(replay.retained.nested_entries, 1);
            assert_eq!(replay.resident_peak.nested_entries, 1);
            let mut warm = SemanticBudget::new(limits).unwrap();
            warm.charge_complete_artifact(&root).unwrap();
            warm.replay_product(replay).unwrap();
            assert_eq!(
                warm.resident().nested_entries,
                budget.resident().nested_entries
            );
            let memo_owner = Arc::new(());
            let admission = budget.memo_admission_since(&replay_start, &memo_owner);
            let mut memo = SemanticBudget::new(limits).unwrap();
            memo.charge_complete_artifact(&root).unwrap();
            memo.admit_memo_hit(&admission).unwrap();
            assert_eq!(
                memo.resident().nested_entries,
                budget.resident().nested_entries
            );
            if root_first {
                budget.release_artifact_allocation(&root);
                assert_eq!(budget.resident().nested_entries, base.nested_entries + 1);
                budget.release_artifact_allocation(&child);
            } else {
                budget.release_artifact_allocation(&child);
                assert_eq!(budget.resident().nested_entries, base.nested_entries);
                budget.release_artifact_allocation(&root);
            }
            assert_eq!(budget.resident(), SemanticWork::default());
        }
        let mut parent = SemanticBudget::producer();
        parent.charge_complete_artifact(&root).unwrap();
        let mut independent = SemanticBudget::new_child(parent.limits(), &parent.scope_snapshot());
        independent.admit_held_artifact(&root).unwrap();
        assert_eq!(independent.resident(), SemanticWork::default());
        let mut child_ledger = SemanticBudget::new_root_child(&parent);
        let mut artifact = SemanticArtifact::try_new_over_shared_base(
            &root,
            std::iter::empty(),
            &mut child_ledger,
            &Default::default(),
        )
        .unwrap();
        artifact.include_candidate_census(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
        let artifact = Arc::new(artifact);
        child_ledger.charge_complete_artifact(&artifact).unwrap();
        parent
            .apply_child_charge(SemanticWork::default(), child_ledger.into_child_charge())
            .unwrap();
        assert_eq!(parent.resident().nested_entries, base.nested_entries + 1);
        parent.release_artifact_allocation(&root);
        parent.release_artifact_allocation(&artifact);
        assert_eq!(parent.resident(), SemanticWork::default());
        let mut limits = SemanticWork::uniform(usize::MAX);
        limits.nested_entries = base.nested_entries + 1;
        let mut parent = SemanticBudget::new(limits).unwrap();
        parent.charge_complete_artifact(&root).unwrap();
        let mut carved =
            SemanticBudget::new_carved_child(parent.remaining(), &parent.scope_snapshot());
        let before = carved.replay_snapshot();
        let mut artifact = SemanticArtifact::try_new_over_shared_base(
            &root,
            std::iter::empty(),
            &mut carved,
            &Default::default(),
        )
        .unwrap();
        artifact.include_candidate_census(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
        let artifact = Arc::new(artifact);
        carved.charge_complete_artifact(&artifact).unwrap();
        let replay = carved.replay_since(&before);
        assert_eq!(
            replay.retained,
            SemanticWork {
                nested_entries: 1,
                ..SemanticWork::default()
            }
        );
        let mut replay_parent = parent.clone();
        replay_parent.replay_product(replay).unwrap();
        assert_eq!(
            replay_parent.resident().nested_entries,
            base.nested_entries + 1
        );
        parent
            .apply_child_charge(SemanticWork::default(), carved.into_child_charge())
            .unwrap();
        assert_eq!(parent.resident().nested_entries, base.nested_entries + 1);
        {
            let mut parent = SemanticBudget::new(limits).unwrap();
            parent.charge_complete_artifact(&root).unwrap();
            let mut child =
                SemanticBudget::new_carved_child(parent.remaining(), &parent.scope_snapshot());
            let mut grandchild =
                SemanticBudget::new_carved_child(child.remaining(), &child.scope_snapshot());
            let mut guarded = SemanticArtifact::try_new_over_shared_base(
                &root,
                std::iter::empty(),
                &mut grandchild,
                &Default::default(),
            )
            .unwrap();
            guarded.include_candidate_census(SemanticWork {
                nested_entries: 1,
                ..SemanticWork::default()
            });
            let guarded = Arc::new(guarded);
            grandchild.charge_complete_artifact(&guarded).unwrap();
            child
                .apply_child_charge(SemanticWork::default(), grandchild.into_child_charge())
                .unwrap();
            assert_eq!(child.resident().nested_entries, 1);
            parent.release_artifact_allocation(&root);
            parent
                .apply_child_charge(SemanticWork::default(), child.into_child_charge())
                .unwrap();
            assert_eq!(parent.resident(), guarded.work());
        }
        {
            let (key, parts) = observing_fixture();
            let root = Arc::new(
                SemanticArtifact::try_new(
                    key,
                    crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                    vec![parts],
                )
                .unwrap(),
            );
            let mut parent = SemanticBudget::new(limits).unwrap();
            parent.charge_complete_artifact(&root).unwrap();
            let mut carved =
                SemanticBudget::new_carved_child(parent.remaining(), &parent.scope_snapshot());
            let artifact = Arc::new(
                SemanticArtifact::try_new_over_shared_base(
                    &root,
                    std::iter::empty(),
                    &mut carved,
                    &Default::default(),
                )
                .unwrap(),
            );
            carved.charge_complete_artifact(&artifact).unwrap();
            drop(root);
            parent
                .apply_child_charge(SemanticWork::default(), carved.into_child_charge())
                .unwrap();
            assert_eq!(parent.resident(), artifact.work());
        }
        let mut budget = SemanticBudget::producer();
        budget.charge_complete_artifact(&root).unwrap();
        let child = Arc::new(
            SemanticArtifact::try_new_over_shared_base(
                &root,
                std::iter::empty(),
                &mut budget,
                &Default::default(),
            )
            .unwrap(),
        );
        budget.charge_complete_artifact(&child).unwrap();
        drop(root);
        assert_eq!(budget.resident(), child.work());
        drop(child);
        assert_eq!(budget.resident(), SemanticWork::default());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16193: an ownership projection re-admitted its resident base"
    )]
    fn projection_and_independent_bases_charge_distinct_components() {
        let (key, parts) = observing_fixture();
        let root = Arc::new(
            SemanticArtifact::try_new(
                key.clone(),
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                vec![parts.clone()],
            )
            .unwrap(),
        );
        let independent = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                vec![parts.clone()],
            )
            .unwrap(),
        );
        let mut budget = SemanticBudget::producer();
        budget.charge_complete_artifact(&root).unwrap();
        let view = Arc::new(
            SemanticArtifact::try_lexical_ownership_projection(
                root.clone(),
                parts,
                &mut budget,
                &Default::default(),
            )
            .unwrap(),
        );
        budget.charge_complete_artifact(&view).unwrap();
        assert_eq!(budget.resident(), view.work());
        budget.charge_complete_artifact(&independent).unwrap();
        assert_eq!(
            budget.resident(),
            view.work().conservative_add(independent.work())
        );
        budget.release_artifact_allocation(&root);
        budget.release_artifact_allocation(&view);
        assert_eq!(budget.resident(), independent.work());
        budget.release_artifact_allocation(&independent);
        assert_eq!(budget.resident(), SemanticWork::default());
    }

    #[test]
    fn carved_child_shared_cap_excludes_its_inherited_census() {
        let (key, parts) = observing_fixture();
        let mut root = SemanticArtifact::try_new(
            key,
            crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
            vec![parts],
        )
        .unwrap();
        root.include_candidate_census(SemanticWork {
            captures: 5,
            ..SemanticWork::default()
        });
        let root = Arc::new(root);
        let mut parent = SemanticBudget::producer().with_shared_summary_expansion_limit(6);
        parent.charge_complete_artifact(&root).unwrap();
        let mut child =
            SemanticBudget::new_carved_child(parent.remaining(), &parent.scope_snapshot());
        child
            .admit(SemanticWork {
                captures: 1,
                ..SemanticWork::default()
            })
            .unwrap();
    }

    #[test]
    fn carved_child_limit_saturates_each_lane_independently() {
        let (key, parts) = observing_fixture();
        let root = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                vec![parts],
            )
            .unwrap(),
        );
        assert!(root.work().events > 0 && root.work().nested_entries > 0);
        let mut limits = SemanticWork::uniform(usize::MAX);
        limits.nested_entries = root.work().nested_entries + 1;
        let mut parent = SemanticBudget::new(limits).unwrap();
        parent.charge_complete_artifact(&root).unwrap();
        let mut remaining = parent.remaining();
        remaining.events = usize::MAX;
        let child = SemanticBudget::new_carved_child(remaining, &parent.scope_snapshot());
        assert_eq!(child.limits().events, usize::MAX);
        assert_eq!(child.limits().nested_entries, remaining.nested_entries);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16193: a readmitted base was counted twice by memo replay"
    )]
    fn memo_replay_checks_inherited_base_with_scratch() {
        let (key, parts) = observing_fixture();
        let root = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                vec![parts],
            )
            .unwrap(),
        );
        let mut fill = SemanticBudget::producer();
        fill.charge_complete_artifact(&root).unwrap();
        let before = fill.replay_snapshot();
        let scratch = SemanticWork {
            nested_entries: 2,
            ..SemanticWork::default()
        };
        fill.admit(scratch).unwrap();
        let mut child = SemanticArtifact::try_new_over_shared_base(
            &root,
            std::iter::empty(),
            &mut fill,
            &Default::default(),
        )
        .unwrap();
        child.include_candidate_census(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
        let child = Arc::new(child);
        fill.charge_complete_artifact(&child).unwrap();
        fill.release_admission(scratch);
        let admission = fill.memo_admission_since(&before, &Arc::new(()));

        let mut limits = SemanticWork::uniform(usize::MAX);
        limits.nested_entries = root.work().nested_entries + 1;
        let mut replay = SemanticBudget::new(limits).unwrap();
        assert!(replay.admit_memo_hit(&admission).is_err());
        assert_eq!(replay.refusal_count(), 0);
        assert_eq!(replay.resident(), SemanticWork::default());
        let mut warm_limits = limits;
        warm_limits.nested_entries += 2;
        let mut warm = SemanticBudget::new(warm_limits).unwrap();
        warm.charge_complete_artifact(&root).unwrap();
        warm.admit_memo_hit(&admission).unwrap();
        assert_eq!(warm.resident(), child.work());
        let mut cold = SemanticBudget::new(limits).unwrap();
        cold.charge_complete_artifact(&root).unwrap();
        assert!(cold.admit(scratch).is_err());
        assert_eq!(cold.refusal_count(), 1);

        // A carved child borrows the parent's base without charging it, but
        // its memo must still check that base when replayed in a fresh ledger.
        let mut parent = SemanticBudget::producer();
        parent.charge_complete_artifact(&root).unwrap();
        let mut carved =
            SemanticBudget::new_carved_child(parent.remaining(), &parent.scope_snapshot());
        let before_touch = carved.replay_snapshot();
        carved.admit_held_artifact(&root).unwrap();
        carved.admit(scratch).unwrap();
        carved.release_admission(scratch);
        let touch_receipt = carved.memo_admission_since(&before_touch, &Arc::new(()));
        let mut replay = SemanticBudget::new(limits).unwrap();
        assert!(replay.admit_memo_hit(&touch_receipt).is_err());
        assert_eq!(replay.refusal_count(), 0);
        let before = carved.replay_snapshot();
        carved.admit(scratch).unwrap();
        let mut guarded = SemanticArtifact::try_new_over_shared_base(
            &root,
            std::iter::empty(),
            &mut carved,
            &Default::default(),
        )
        .unwrap();
        guarded.include_candidate_census(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
        let guarded = Arc::new(guarded);
        carved.charge_complete_artifact(&guarded).unwrap();
        carved.release_admission(scratch);
        let receipt = carved.memo_admission_since(&before, &Arc::new(()));
        let mut replay = SemanticBudget::new(limits).unwrap();
        assert!(replay.admit_memo_hit(&receipt).is_err());
        assert_eq!(replay.refusal_count(), 0);

        // A child that dies before capture still contributed the inherited
        // base to the fill's peak; the receipt must remember that dependency.
        let mut fill = SemanticBudget::producer();
        fill.charge_complete_artifact(&root).unwrap();
        let before = fill.replay_snapshot();
        fill.admit(scratch).unwrap();
        let mut transient = SemanticArtifact::try_new_over_shared_base(
            &root,
            std::iter::empty(),
            &mut fill,
            &Default::default(),
        )
        .unwrap();
        transient.include_candidate_census(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
        let transient = Arc::new(transient);
        fill.charge_complete_artifact(&transient).unwrap();
        drop(transient);
        fill.release_admission(scratch);
        let admission = fill.memo_admission_since(&before, &Arc::new(()));
        let mut replay = SemanticBudget::new(limits).unwrap();
        assert!(replay.admit_memo_hit(&admission).is_err());
        assert_eq!(replay.refusal_count(), 0);
        assert_eq!(replay.resident(), SemanticWork::default());
        let mut warm = SemanticBudget::new(warm_limits).unwrap();
        warm.charge_complete_artifact(&root).unwrap();
        warm.admit_memo_hit(&admission).unwrap();
        assert_eq!(warm.resident(), root.work());

        // A memo replay inside another fill must relay the transient base
        // dependency even though it retains no child artifact.
        let mut enclosing = SemanticBudget::producer();
        enclosing.charge_complete_artifact(&root).unwrap();
        let outer = enclosing.replay_snapshot();
        enclosing.admit_memo_hit(&admission).unwrap();
        let outer_admission = enclosing.memo_admission_since(&outer, &Arc::new(()));
        let mut replay = SemanticBudget::new(limits).unwrap();
        assert!(replay.admit_memo_hit(&outer_admission).is_err());
        assert_eq!(replay.refusal_count(), 0);

        // A child ledger can release the temporary artifact before either
        // kind of handoff to the enclosing fill.
        for absorb in [false, true] {
            let mut enclosing = SemanticBudget::producer();
            enclosing.charge_complete_artifact(&root).unwrap();
            let outer = enclosing.replay_snapshot();
            let mut child_ledger = if absorb {
                SemanticBudget::new_root_child(&enclosing)
            } else {
                SemanticBudget::new_carved_child(enclosing.remaining(), &enclosing.scope_snapshot())
            };
            child_ledger.admit(scratch).unwrap();
            let mut temporary = SemanticArtifact::try_new_over_shared_base(
                &root,
                std::iter::empty(),
                &mut child_ledger,
                &Default::default(),
            )
            .unwrap();
            temporary.include_candidate_census(SemanticWork {
                nested_entries: 1,
                ..SemanticWork::default()
            });
            let temporary = Arc::new(temporary);
            child_ledger.charge_complete_artifact(&temporary).unwrap();
            drop(temporary);
            child_ledger.release_admission(scratch);
            if absorb {
                enclosing.absorb_root_work(child_ledger);
            } else {
                enclosing
                    .apply_child_charge(SemanticWork::default(), child_ledger.into_child_charge())
                    .unwrap();
            }
            let receipt = enclosing.memo_admission_since(&outer, &Arc::new(()));
            let mut replay = SemanticBudget::new(limits).unwrap();
            assert!(replay.admit_memo_hit(&receipt).is_err(), "absorb={absorb}");
            assert_eq!(replay.refusal_count(), 0);
        }

        // A touched root and its child may both expire before capture. Their
        // common base must be counted once, even though both paths saw it.
        let (key, parts) = observing_fixture();
        let root = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                vec![parts],
            )
            .unwrap(),
        );
        let mut fill = SemanticBudget::producer();
        fill.charge_complete_artifact(&root).unwrap();
        let before = fill.replay_snapshot();
        fill.admit_held_artifact(&root).unwrap();
        fill.admit(scratch).unwrap();
        let mut child = SemanticArtifact::try_new_over_shared_base(
            &root,
            std::iter::empty(),
            &mut fill,
            &Default::default(),
        )
        .unwrap();
        child.include_candidate_census(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
        let child = Arc::new(child);
        fill.charge_complete_artifact(&child).unwrap();
        let required = root.work().nested_entries + 3;
        drop(child);
        drop(root);
        fill.release_admission(scratch);
        let admission = fill.memo_admission_since(&before, &Arc::new(()));
        let mut limits = SemanticWork::uniform(usize::MAX);
        limits.nested_entries = required;
        let mut replay = SemanticBudget::new(limits).unwrap();
        replay.admit_memo_hit(&admission).unwrap();
        assert_eq!(replay.resident(), SemanticWork::default());
        assert_eq!(replay.refusal_count(), 0);

        // An initially inherited base that is released and admitted again is
        // already included in the transient peak, including when a later child
        // shares it. Replaying must not charge the base twice.
        let (key, parts) = observing_fixture();
        let root = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::analyzer::semantic::tree_sitter_adapter_capabilities().build(),
                vec![parts],
            )
            .unwrap(),
        );
        let mut fill = SemanticBudget::producer();
        fill.charge_complete_artifact(&root).unwrap();
        let before = fill.replay_snapshot();
        fill.release_artifact_allocation(&root);
        fill.charge_complete_artifact(&root).unwrap();
        fill.admit(scratch).unwrap();
        let mut child = SemanticArtifact::try_new_over_shared_base(
            &root,
            std::iter::empty(),
            &mut fill,
            &Default::default(),
        )
        .unwrap();
        child.include_candidate_census(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
        let child = Arc::new(child);
        fill.charge_complete_artifact(&child).unwrap();
        let required = root.work().nested_entries + 3;
        fill.release_artifact_allocation(&child);
        fill.release_artifact_allocation(&root);
        fill.release_admission(scratch);
        let admission = fill.memo_admission_since(&before, &Arc::new(()));
        let mut limits = SemanticWork::uniform(usize::MAX);
        limits.nested_entries = required;
        let mut replay = SemanticBudget::new(limits).unwrap();
        replay.admit_memo_hit(&admission).unwrap();
        assert_eq!(replay.refusal_count(), 0);
    }

    #[test]
    fn observer_sees_validated_parts_and_normalized_builtins() {
        let (key, parts) = observing_fixture();
        // Reservation for this 3-point, 2-edge fixture on 64-bit hosts, using
        // `retained_weight::frozen_cfg_index_bytes` to charge the two separate
        // `Box<[u32]>` CFG offset arrays individually (+24 B over the earlier
        // combined-length estimate: 2 * heap(16) = 80 vs heap(32) = 56).
        // std's Mutex and Once are futex words where std has futexes, but a
        // lazily boxed pthread mutex and a queue pointer elsewhere, including
        // macOS. SemanticArtifact is then 16 bytes larger, and its conservative
        // allocation size rounds up 8 bytes further.
        #[cfg(target_pointer_width = "64")]
        {
            let futex_sync = cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "dragonfly",
                windows
            ));
            let index_bytes = if futex_sync { 3_448 } else { 3_456 };
            assert_eq!(
                SemanticArtifact::validation_memory_bounds(&key, std::slice::from_ref(&parts)),
                (10_748, index_bytes)
            );
        }
        let capabilities = crate::analyzer::semantic::tree_sitter_adapter_capabilities().build();
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let mut budget = SemanticBudget::producer();
        let (artifact, observed) = SemanticArtifact::try_new_with_budget_observing(
            key.clone(),
            capabilities.clone(),
            vec![parts.clone()],
            &mut budget,
            &cancellation,
            |parts| {
                assert_eq!(parts.len(), 1);
                assert_eq!(parts[0].id, ProcedureId::new(0));
                assert!(!parts[0].go_predeclared_builtin_assumptions.is_empty());
                parts[0].id
            },
        )
        .unwrap();
        assert_eq!(observed, ProcedureId::new(0));
        assert_eq!(
            artifact.go_predeclared_builtin_assumptions(),
            &[GoPredeclaredBuiltin::Append, GoPredeclaredBuiltin::Len]
        );
        // Freeze reservation must cover both separate CFG offset allocations
        // and the frozen ProcedureBody header for both this 3-point fixture
        // and a minimal 1-point, 0-edge procedure.
        let one_proc = SemanticArtifact::freeze_index_bytes(std::slice::from_ref(&parts), false)
            - SemanticArtifact::freeze_index_bytes(&[], false);
        let cfg_bytes =
            crate::analyzer::semantic::retained_weight::ProcedureRows::frozen_cfg_index_bytes(
                parts.points.len(),
                parts.control_edges.len(),
            );
        assert!(
            one_proc
                >= crate::analyzer::semantic::retained_weight::heap(
                    PROCEDURE_BODY_ALLOCATION_BYTES
                ) + cfg_bytes,
            "freeze reservation {one_proc} must cover body header + CFG arrays {cfg_bytes}"
        );
        let mut minimal = parts.clone();
        minimal.points.truncate(1);
        minimal.control_edges.clear();
        minimal.values.clear();
        minimal.call_sites.clear();
        minimal.guard_facts.clear();
        minimal.switch_facts.clear();
        minimal.go_predeclared_builtin_assumptions.clear();
        let min_proc = SemanticArtifact::freeze_index_bytes(std::slice::from_ref(&minimal), false)
            - SemanticArtifact::freeze_index_bytes(&[], false);
        let min_cfg =
            crate::analyzer::semantic::retained_weight::ProcedureRows::frozen_cfg_index_bytes(1, 0);
        assert!(
            min_proc
                >= crate::analyzer::semantic::retained_weight::heap(
                    PROCEDURE_BODY_ALLOCATION_BYTES
                ) + min_cfg,
            "1-point freeze reservation {min_proc} must cover body header + CFG arrays {min_cfg}"
        );
        let mut old_budget = SemanticBudget::producer();
        let old = SemanticArtifact::try_new_with_budget(
            key,
            capabilities,
            vec![parts],
            &mut old_budget,
            &cancellation,
        )
        .unwrap();
        assert_eq!(artifact.materialization_id(), old.materialization_id());
        assert_eq!(budget.used(), old_budget.used());
        assert_eq!(budget.performed(), old_budget.performed());
        assert_eq!(budget.resident_peak(), old_budget.resident_peak());
        assert_eq!(budget.root_work_peak(), old_budget.root_work_peak());
    }

    #[test]
    fn observer_is_not_called_when_admission_or_validation_fails() {
        let (key, parts) = observing_fixture();
        let capabilities = crate::analyzer::semantic::tree_sitter_adapter_capabilities().build();
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let mut budget = SemanticBudget::uniform(1).unwrap();
        let before = budget.used();
        let result = SemanticArtifact::try_new_with_budget_observing(
            key.clone(),
            capabilities.clone(),
            vec![parts.clone()],
            &mut budget,
            &cancellation,
            |_| panic!("observer ran after failed admission"),
        );
        assert!(matches!(
            result,
            Err(SemanticArtifactBuildError::ExceededBudget(_))
        ));
        assert_eq!(budget.used(), before);

        let mut invalid_parts = parts.clone();
        invalid_parts.id = ProcedureId::new(99);
        let mut tiny = SemanticBudget::uniform(1).unwrap();
        let ordinary = SemanticArtifact::try_new_with_budget(
            key.clone(),
            capabilities.clone(),
            vec![invalid_parts],
            &mut tiny,
            &cancellation,
        );
        assert!(matches!(
            ordinary,
            Err(SemanticArtifactBuildError::ExceededBudget(_))
        ));

        let mut budget = SemanticBudget::producer();
        let before = budget.used();
        let result = SemanticArtifact::try_new_with_budget_observing(
            key.clone(),
            Default::default(),
            vec![parts.clone()],
            &mut budget,
            &cancellation,
            |_| panic!("observer ran after failed validation"),
        );
        assert!(matches!(
            result,
            Err(SemanticArtifactBuildError::Invalid(_))
        ));
        assert_eq!(budget.used(), before);

        cancellation.cancel();
        let result = SemanticArtifact::try_new_with_budget_observing(
            key,
            capabilities,
            vec![parts],
            &mut budget,
            &cancellation,
            |_| panic!("observer ran after cancellation"),
        );
        assert!(matches!(result, Err(SemanticArtifactBuildError::Cancelled)));
        assert_eq!(budget.used(), before);
    }

    #[test]
    fn staged_observation_is_dropped_on_cancellation_and_freeze_error() {
        struct DropFlag<'a>(&'a std::cell::Cell<bool>);
        impl Drop for DropFlag<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let (key, parts) = observing_fixture();
        let capabilities = crate::analyzer::semantic::tree_sitter_adapter_capabilities().build();
        let dropped = std::cell::Cell::new(false);
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let mut budget = SemanticBudget::producer();
        let before = budget.used();
        let result = SemanticArtifact::try_new_with_budget_observing(
            key.clone(),
            capabilities.clone(),
            vec![parts.clone()],
            &mut budget,
            &cancellation,
            |_| {
                cancellation.cancel();
                DropFlag(&dropped)
            },
        );
        assert!(matches!(result, Err(SemanticArtifactBuildError::Cancelled)));
        assert!(dropped.get());
        assert_eq!(budget.used(), before);

        dropped.set(false);
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let result = SemanticArtifact::try_new_with_budget_observing(
            key,
            capabilities,
            vec![parts],
            &mut budget,
            &cancellation,
            |_| {
                FAIL_CONTROL_FLOW_FREEZE_FOR_TEST.with(|fail| fail.set(true));
                DropFlag(&dropped)
            },
        );
        assert!(matches!(
            result,
            Err(SemanticArtifactBuildError::IndexOverflow(_))
        ));
        assert!(dropped.get());
        assert_eq!(budget.used(), before);
    }

    #[test]
    fn base_only_materialization_identity_pin() {
        use crate::analyzer::semantic::*;
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"materialization-pin"),
            WorkspaceRelativePath::try_from_path(std::path::Path::new("pin.rs")).unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"pin"),
            },
            AdapterSemanticsVersion::new("pin", StableDigest::sha256(b"pin")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"fixed-pin-schema")),
            ConfigurationFingerprint::hash_bytes(b"pin"),
            DependencyFingerprint::hash_bytes(b"pin"),
        );
        let artifact = SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap();
        assert_eq!(
            artifact.materialization_id().to_string(),
            "5677f2e1c18b1da5bdd93a3c9413e7276eb8c1849aa594583cdc65448c931b83"
        );
    }

    #[test]
    fn cloned_procedure_dominance_starts_uninitialized() {
        let cell = CallableSelectionDominance::default();
        cell.0
            .set(None)
            .expect("fresh cell accepts the deterministic outcome");
        assert!(cell.0.get().is_some());
        assert!(cell.clone().0.get().is_none());
    }

    fn call_with_shared_result(id: u32) -> SemanticCallSite {
        SemanticCallSite {
            id: CallSiteId::new(id),
            point: ProgramPointId::new(id),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameEvaluation,
            callee: ValueId::new(id),
            receiver: None,
            member_selection: None,
            arguments: Box::new([]),
            normal_results: Box::new([]),
            result: Some(ValueId::new(7)),
            thrown: None,
            declared_targets: CallableTargetResolution::Unknown,
            target_evidence: EvidenceId::new(0),
            normal_continuation: ControlContinuation::Target(ProgramPointId::new(11)),
            exceptional_continuation: ControlContinuation::Absent,
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        }
    }

    #[test]
    fn call_result_index_retains_every_call_at_a_shared_value_and_point() {
        let calls = [call_with_shared_result(0), call_with_shared_result(1)];

        let (_, result_sites) = index_call_phases(&calls);

        assert_eq!(
            result_sites
                .get(&(ValueId::new(7), ProgramPointId::new(11)))
                .map(Box::as_ref),
            Some([CallSiteId::new(0), CallSiteId::new(1)].as_slice())
        );
    }
}

/// Cache ownership telemetry, excluded from semantic-handle equality and hash.
/// Keep this separate so Clippy's exemption covers only this counter.
#[derive(Debug, Default)]
pub(crate) struct ArtifactCachePins(std::sync::Mutex<usize>);

impl ArtifactCachePins {
    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, usize> {
        self.0.lock().expect("artifact cache pins")
    }
}

/// A stable procedure address that does not keep its artifact resident.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SemanticProcedureReference {
    pub key: SemanticArtifactKey,
    pub locator: SemanticLocator,
}

impl SemanticProcedureReference {
    pub fn of(handle: &ProcedureHandle) -> Self {
        Self {
            key: handle.artifact().key().clone(),
            locator: handle.semantics().locator().clone(),
        }
    }

    pub fn public_digest(&self) -> crate::analyzer::semantic::StableDigest {
        Self::public_digest_for(&self.key, &self.locator)
    }

    pub fn public_digest_for(
        key: &SemanticArtifactKey,
        locator: &SemanticLocator,
    ) -> crate::analyzer::semantic::StableDigest {
        let mut digest = crate::analyzer::semantic::LengthDelimitedDigest::new(
            b"bifrost-code-query-semantic-wire-id-v2",
        );
        digest.push(key.public_fingerprint().as_bytes());
        digest.push(b"procedure");
        locator.push_stable_identity(&mut digest);
        digest.finish()
    }
}

/// Merge one domain's direct facts with its lazy anchored stream. Anchor offsets
/// count only direct rows; facts from equal-offset anchors keep anchor order.
fn merge_cleanup_facts<T>(
    direct: impl Iterator<Item = T>,
    anchored: impl Iterator<Item = (u32, T)>,
) -> impl Iterator<Item = T> {
    let mut direct = direct.peekable();
    let mut anchored = anchored.peekable();
    let mut direct_index = 0usize;
    std::iter::from_fn(move || {
        if anchored
            .peek()
            .is_some_and(|(offset, _)| *offset as usize <= direct_index)
        {
            return anchored.next().map(|(_, fact)| fact);
        }
        if let Some(fact) = direct.next() {
            direct_index += 1;
            return Some(fact);
        }
        assert!(
            anchored.peek().is_none(),
            "anchor offset exceeds direct fact count"
        );
        None
    })
}

/// Shared logical drop projection for frozen artifacts and decoded parts.
pub(super) fn logical_drops<'a>(
    drops: &'a [DropFact],
    cleanup_chains: &'a super::CleanupChains,
) -> impl Iterator<Item = super::LogicalDropFact<'a>> {
    use crate::analyzer::semantic::cfg::ScopeCleanupAction;
    let direct = drops.iter().map(|fact| super::LogicalDropFact {
        place: &fact.place,
        point: fact.point,
        behavior: &fact.behavior,
        source: fact.source,
        evidence: fact.evidence,
    });
    let anchored = cleanup_chains
        .anchors()
        .iter()
        .filter(|a| a.purpose == super::CleanupAnchorPurpose::Completion)
        .flat_map(|anchor| {
            cleanup_chains
                .anchor_actions(anchor)
                .filter_map(move |entry| match &entry.action {
                    ScopeCleanupAction::Drop {
                        place,
                        behavior,
                        source,
                        evidence,
                    } => Some(super::LogicalDropFact {
                        place,
                        behavior,
                        point: anchor.point,
                        source: *source,
                        evidence: *evidence,
                    }),
                    _ => None,
                })
                .map(move |fact| (anchor.drop_offset, fact))
        });
    merge_cleanup_facts(direct, anchored)
}
