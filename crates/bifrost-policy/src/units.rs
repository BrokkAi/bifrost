//! Evaluation units: the smallest piece of policy work a run reuses.
//!
//! A unit is one policy evaluated over one partition of the workspace -- for
//! the match family, one seed file -- together with the exact set of inputs
//! that execution read. Runs over two workspaces may share a unit's product when
//! every one of those reads still denotes the same content, which is what
//! [`verify_read_set`] decides.
//!
//! Nothing here is per policy or per family beyond the key's own fields. The
//! same key, the same verification and the same store serve every policy: a
//! family differs only in how its execution is partitioned, which is a
//! property of the plan's structure that the RQL crate computes.
//!
//! [`verify_read_set`]: brokk_bifrost_analysis::analyzer::verify_read_set

use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;
use brokk_bifrost_analysis::gitblob::ParseVariant;
use brokk_bifrost_core::execution_memory_budget::{
    ExecutionMemoryBudget, MemoryPressureEvictor, MemoryReservation, RequestMemoryBudget,
};
use brokk_bifrost_core::lever_tokens::{LeverIdentity, LeverTokens};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::Duration;

use brokk_bifrost_analysis::analyzer::invalidation::{ArtifactVerdictLog, BudgetMode};
use brokk_bifrost_analysis::analyzer::read_ledger::read_set_digest;
use brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetReplay;
use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
use brokk_bifrost_analysis::analyzer::store::AnalyzerStore;
use brokk_bifrost_analysis::analyzer::store::policy_units::{
    PolicyUnitAttestation, PolicyUnitPartitionRow, PolicyUnitRow, PolicyUnitRowKey,
};
use brokk_bifrost_analysis::analyzer::{
    ChangedFacts, HeadInputs, Language, Oid, ReadKey, ReadSetDigest, WorkspaceAnalyzer,
    analysis_epoch_digest,
};
use brokk_bifrost_flow_api::dataflow::budget::SolverWork;
use brokk_bifrost_rql_api::structural::identifier_typos::IdentifierTypoTable;
use brokk_bifrost_rql_api::structural::results::{
    CodeQueryCompletion, CodeQueryDiagnostic, CodeQueryExecutionWork,
};
use brokk_bifrost_rql_api::structural::search::unit_results::UnitExecutionResult;
use std::sync::Arc;

pub use brokk_bifrost_policy_api::{
    CompositionSearchMetrics, IncrementalBaseState, IncrementalMode, OutputRefusalCause,
    PolicyIncrementalReview, PolicyIncrementalRun, WidenReason,
};

use super::budget::PolicyBudget;
use super::definition::{PolicyAnalysisType, PolicyId};
use super::finding::{PolicyFinding, PolicyFindingSeed, PolicyIncompleteReason};
use super::identity::PolicySemanticHash;
use super::projection::{TypestateProjectedFinding, TypestateProjectedFindingSeed};
use super::resolved::LoadedPolicy;
use super::typestate_policy::TypestateGap;

/// This crate's own revision, folded into the engine epoch beside the
/// analyzer's parser epochs: the policy substrate lever (#11570), one change
/// name per line in `levers/policy-substrate.tokens`.
///
/// The analyzer epoch says which parsers derived the facts a unit read. It
/// says nothing about how this crate shapes a published product or composes a
/// finding identity, and a run must read back neither from an older engine.
/// Add a line whenever a change makes either something this engine would no
/// longer mint; see `.agents/docs/cache-identity-levers.md`.
static POLICY_SUBSTRATE_LEVER: LazyLock<LeverTokens<'static>> = LazyLock::new(|| {
    LeverTokens::parse(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/levers/policy-substrate.tokens"
    )))
    .expect("the policy substrate lever file is well formed")
});
const POLICY_SUBSTRATE_LEVER_NAME: &str = "policy-substrate";

fn substrate_identity(identity: LeverIdentity) -> String {
    format!("bifrost-policy-unit:substrate:{identity}")
}
/// The epoch every unit key and the evaluation row key carry.
fn policy_substrate_epoch(lowering: StableDigest) -> StableDigest {
    static SUBSTRATE: LazyLock<String> = LazyLock::new(|| {
        substrate_identity(POLICY_SUBSTRATE_LEVER.identity(POLICY_SUBSTRATE_LEVER_NAME))
    });
    StableDigest::sha256(format!(
        "{}\u{1}{}\u{1}{lowering}",
        *SUBSTRATE,
        analysis_epoch_digest(),
    ))
}

/// The epoch a head one substrate change older keyed its units by.
#[cfg(test)]
pub(crate) fn substrate_epoch_before_last_token(lowering: StableDigest) -> StableDigest {
    let previous = substrate_identity(
        POLICY_SUBSTRATE_LEVER.identity_before_last_token(POLICY_SUBSTRATE_LEVER_NAME),
    );
    StableDigest::sha256(format!(
        "{previous}\u{1}{}\u{1}{lowering}",
        analysis_epoch_digest()
    ))
}

/// Which partition of the workspace one unit covers.
///
/// A `Seed` unit is keyed by the file its seed enumeration walked and the blob
/// that path resolved to, because the same path holding different bytes is a
/// different unit even when nothing else moved. `Whole` is retained for
/// loading legacy persisted products, but new widened evaluations do not mint
/// it: a widened run evaluates directly and publishes no unit.
///
/// A `Binding` unit is one seed file of one row binding of a relational
/// assertion policy. It names the binding beside the file, because one
/// relational policy runs one query per declared binding over the same seed
/// files: two bindings keyed by the file alone would be one key, and the
/// second binding's rows would be served from the first binding's unit.
///
/// An `AssertFile` unit is one subject file of an assertion policy. It carries
/// the digest of that file's subject rows beside the blob, because a subject
/// selector that bound different rows in the same bytes asked a different
/// question of the same file and must not be answered with the first
/// question's findings.
///
/// A `Selector` unit is one seed file of one selector of a policy that
/// compiles selectors: the file, the blob that path resolved to, and the
/// selector's own document path. The path is part of the key because one
/// policy compiles many selectors over the same seed files -- a typestate
/// policy's subjects, events, terminals and dependencies -- and two of them
/// keyed by the file alone would be one key, and the second selector's sites
/// would be served from the first selector's unit.
///
/// A `Root` unit is one solver root of a typestate policy: the file the root
/// procedure is declared in, the blob that path resolved to, and the root's
/// own checkout-independent semantic locator. The locator is part of the key
/// because one file declares many procedures and a typestate policy solves
/// each of them separately: two roots keyed by the file alone would be one
/// key, and the second root's findings would be served from the first root's
/// unit. It carries the compile that produced it beside the locator -- the
/// compiled protocol hash and binding-plan hash together -- because every
/// projection a root solve produces is sealed to those two hashes and the
/// projection authority drops a projection that names any other compile. A
/// root served across a compile boundary therefore reports nothing rather
/// than reporting something wrong, which is the one failure a store must not
/// have.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UnitPartition {
    Seed {
        language: Language,
        rel_path: Box<str>,
        blob: Oid,
    },
    Binding {
        binding: Box<str>,
        language: Language,
        rel_path: Box<str>,
        blob: Oid,
    },
    AssertFile {
        language: Language,
        rel_path: Box<str>,
        blob: Oid,
        subjects: StableDigest,
    },
    Root {
        language: Language,
        rel_path: Box<str>,
        blob: Oid,
        locator: StableDigest,
        compilation: StableDigest,
    },
    Selector {
        language: Language,
        rel_path: Box<str>,
        blob: Oid,
        selector: StableDigest,
    },
    Prefix {
        language: Language,
        rel_path: Box<str>,
        blob: Oid,
        cut: StableDigest,
        input: StableDigest,
    },
    Output {
        language: Language,
        rel_path: Box<str>,
        blob: Oid,
        anchor: StableDigest,
        compilation: StableDigest,
    },
    Whole,
    /// A reusable ordinary-plan operand, independent of a source file. The
    /// question binds its role, canonical plan and originating query grant.
    Operand {
        question: StableDigest,
    },
}

impl UnitPartition {
    /// The stable label of this partition kind.
    pub const fn stable_label(&self) -> &'static str {
        match self {
            Self::Seed { .. } => "seed",
            Self::Binding { .. } => "binding",
            Self::AssertFile { .. } => "assert_file",
            Self::Root { .. } => "root",
            Self::Selector { .. } => "selector",
            Self::Prefix { .. } => "prefix",
            Self::Output { .. } => "output",
            Self::Whole => "whole",
            Self::Operand { .. } => "operand",
        }
    }
}

/// Everything that decides whether two evaluations are the same question.
///
/// The policy's semantic hash and the family fix what is being asked, the
/// partition fixes over which content, and the three digests fix the engine
/// that would answer: the analyzer configuration folded into every content
/// identity, the active semantic-model set, and the analysis epoch every
/// persisted fact was derived under. A run that differs in any of them is
/// asking a different question and gets a different key rather than a wrong
/// answer.
///
/// Ordinary operand questions bind their originating query budget. Other units
/// share keys across budgets subject to their replay grants. A unit produced under a budget cut holds a
/// correct, reported-incomplete subset, and which subset a cut returns is not a
/// contract, so a shared unit is never read as exact for any one budget.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PolicyUnitKey {
    pub policy: PolicySemanticHash,
    pub family: PolicyAnalysisType,
    pub partition: UnitPartition,
    pub configuration: StableDigest,
    pub models: StableDigest,
    pub epoch: StableDigest,
}

use brokk_bifrost_analysis::analyzer::store::policy_units::{
    CompactJsonShape, normalize_exact_product_string, policy_unit_product_read_bytes,
};

struct CountingCompactFormatter<'a> {
    containers: &'a std::cell::Cell<usize>,
}
impl serde_json::ser::Formatter for CountingCompactFormatter<'_> {
    fn begin_array<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        self.containers.set(
            self.containers
                .get()
                .checked_add(1)
                .ok_or_else(|| std::io::Error::other("JSON container count overflow"))?,
        );
        serde_json::ser::Formatter::begin_array(&mut serde_json::ser::CompactFormatter, writer)
    }
    fn begin_object<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        self.containers.set(
            self.containers
                .get()
                .checked_add(1)
                .ok_or_else(|| std::io::Error::other("JSON container count overflow"))?,
        );
        serde_json::ser::Formatter::begin_object(&mut serde_json::ser::CompactFormatter, writer)
    }
}
#[derive(Default)]
struct CountingWriter {
    bytes: usize,
}
impl std::io::Write for CountingWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(data.len())
            .ok_or_else(|| std::io::Error::other("JSON size overflow"))?;
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
pub(crate) fn compact_json_shape<T: Serialize + ?Sized>(
    value: &T,
) -> serde_json::Result<CompactJsonShape> {
    let count = std::cell::Cell::new(0);
    let mut writer = CountingWriter::default();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut writer,
        CountingCompactFormatter { containers: &count },
    ))?;
    Ok(CompactJsonShape {
        utf8_bytes: writer.bytes,
        containers: count.get(),
    })
}
pub(crate) fn serialize_compact_with_shape<T: Serialize + ?Sized>(
    value: &T,
) -> serde_json::Result<(String, CompactJsonShape)> {
    let count = std::cell::Cell::new(0);
    let mut data = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut data,
        CountingCompactFormatter { containers: &count },
    ))?;
    let json = normalize_exact_product_string(
        String::from_utf8(data).expect("JSON serializer produces UTF-8"),
    );
    let shape = CompactJsonShape {
        utf8_bytes: json.len(),
        containers: count.get(),
    };
    Ok((json, shape))
}

fn max_semantic_work_value() -> brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
    brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
        source_bytes: usize::MAX,
        procedures: usize::MAX,
        blocks: usize::MAX,
        program_points: usize::MAX,
        values: usize::MAX,
        allocations: usize::MAX,
        call_sites: usize::MAX,
        memory_locations: usize::MAX,
        captures: usize::MAX,
        source_mappings: usize::MAX,
        evidence: usize::MAX,
        gaps: usize::MAX,
        events: usize::MAX,
        control_edges: usize::MAX,
        nested_entries: usize::MAX,
        owned_text_bytes: usize::MAX,
    }
}
pub(crate) fn max_solver_work_value() -> SolverWork {
    SolverWork {
        interned_facts: usize::MAX,
        reached_states: usize::MAX,
        flow_evaluations: usize::MAX,
        callback_rows: usize::MAX,
        propagated_outputs: usize::MAX,
        end_summaries: usize::MAX,
        incoming_calls: usize::MAX,
        provider_materializations: usize::MAX,
        summary_applications: usize::MAX,
        coverage_rows: usize::MAX,
        witness_relations: usize::MAX,
        ide_relations: usize::MAX,
        edge_functions: usize::MAX,
        edge_function_operations: usize::MAX,
        ide_values: usize::MAX,
        value_operations: usize::MAX,
        ide_propagations: usize::MAX,
    }
}
fn max_code_query_effect_work_value()
-> brokk_bifrost_rql_api::structural::results::CodeQueryEffectWork {
    brokk_bifrost_rql_api::structural::results::CodeQueryEffectWork {
        acquisitions: u64::MAX,
        source_acquisitions: u64::MAX,
        source_bytes: u64::MAX,
        request_hits: u64::MAX,
        acquired_procedures: u64::MAX,
        acquired_edges: u64::MAX,
        scc_node_visits: u64::MAX,
        scc_edge_visits: u64::MAX,
        scc_components: u64::MAX,
        propagation_rounds: u64::MAX,
        propagation_node_visits: u64::MAX,
        propagation_edge_visits: u64::MAX,
        inherited_effect_candidates: u64::MAX,
        coverage_rounds: u64::MAX,
        coverage_edge_visits: u64::MAX,
        projected_rows: u64::MAX,
    }
}
fn max_code_query_typestate_work_value()
-> brokk_bifrost_rql_api::structural::results::CodeQueryTypestateWork {
    brokk_bifrost_rql_api::structural::results::CodeQueryTypestateWork {
        solves: u64::MAX,
        cache_hits: u64::MAX,
        summary_hits: u64::MAX,
        summary_misses: u64::MAX,
        summary_rejections: u64::MAX,
        summary_evictions: u64::MAX,
        summary_recomputations: u64::MAX,
        reached_rows: u64::MAX,
        findings: u64::MAX,
        omitted_findings: u64::MAX,
        witnesses: u64::MAX,
        omitted_witnesses: u64::MAX,
        witness_steps: u64::MAX,
        witness_bytes: u64::MAX,
        fixed_point_solves: u64::MAX,
        cancelled_solves: u64::MAX,
        budget_exhausted_solves: u64::MAX,
        failed_solves: u64::MAX,
        finding_budget_exhausted: false,
    }
}
fn max_code_query_value_flow_work_value()
-> brokk_bifrost_rql_api::structural::results::CodeQueryValueFlowWork {
    brokk_bifrost_rql_api::structural::results::CodeQueryValueFlowWork {
        solves: u64::MAX,
        cache_hits: u64::MAX,
        reached_rows: u64::MAX,
        meetings: u64::MAX,
        sink_outcomes: u64::MAX,
        omitted_endpoints: u64::MAX,
        witnesses: u64::MAX,
        omitted_witnesses: u64::MAX,
        witness_expansions: u64::MAX,
        witness_steps: u64::MAX,
        witness_bytes: u64::MAX,
        fixed_point_solves: u64::MAX,
        cancelled_solves: u64::MAX,
        budget_exhausted_solves: u64::MAX,
        failed_solves: u64::MAX,
        endpoint_truncated: false,
        witness_truncated: false,
    }
}
fn max_code_query_type_flow_work_value()
-> brokk_bifrost_rql_api::structural::results::CodeQueryTypeFlowWork {
    brokk_bifrost_rql_api::structural::results::CodeQueryTypeFlowWork {
        root_memo_hits: u64::MAX,
        root_memo_solver_work: max_solver_work_value(),
        root_memo_semantic_work: brokk_bifrost_analysis::analyzer::semantic::SemanticWork::uniform(
            usize::MAX,
        ),
        field_slot_builds: u64::MAX,
        field_slot_memory_hits: u64::MAX,
        field_slot_persistence_hits: u64::MAX,
        field_slot_persistence_misses: u64::MAX,
        field_slot_persistence_rejections: u64::MAX,
        field_slot_publications: u64::MAX,
        root_result_persistence_hits: u64::MAX,
        root_result_persistence_misses: u64::MAX,
        root_result_persistence_rejections: u64::MAX,
        root_result_store_failures: u64::MAX,
        root_result_publications: u64::MAX,
        solves: u64::MAX,
        cache_hits: u64::MAX,
        snapshot_cache_hits: u64::MAX,
        snapshot_cache_misses: u64::MAX,
        dispatch_cache_hits: u64::MAX,
        dispatch_cache_misses: u64::MAX,
        binding_cache_hits: u64::MAX,
        binding_cache_misses: u64::MAX,
        summary_cache_hits: u64::MAX,
        summary_cache_misses: u64::MAX,
        root_summary_cache_hits: u64::MAX,
        root_summary_observation_rejections: u64::MAX,
        published_summaries: u64::MAX,
        solver_attempts: u64::MAX,
        summary_profile: max_type_flow_summary_profile_value(),
        class_set_rows: u64::MAX,
        finding_rows: u64::MAX,
        witnesses: u64::MAX,
        omitted_witnesses: u64::MAX,
        witness_expansions: u64::MAX,
        witness_steps: u64::MAX,
        witness_bytes: u64::MAX,
        witness_truncated: false,
        incomplete_roots: u64::MAX,
        failed_solves: u64::MAX,
    }
}
fn max_code_query_semantic_work_value()
-> brokk_bifrost_rql_api::structural::results::CodeQuerySemanticWork {
    brokk_bifrost_rql_api::structural::results::CodeQuerySemanticWork {
        materialization_attempts: u64::MAX,
        unique_materialized_files: u64::MAX,
        request_cache_hits: u64::MAX,
        source_bytes: u64::MAX,
        procedures: u64::MAX,
        blocks: u64::MAX,
        program_points: u64::MAX,
        values: u64::MAX,
        allocations: u64::MAX,
        call_sites: u64::MAX,
        memory_locations: u64::MAX,
        captures: u64::MAX,
        source_mappings: u64::MAX,
        evidence: u64::MAX,
        gaps: u64::MAX,
        events: u64::MAX,
        control_edges: u64::MAX,
        nested_entries: u64::MAX,
        retained_bytes: u64::MAX,
        cumulative: max_semantic_work_value(),
        resident_peaks: brokk_bifrost_analysis::analyzer::semantic::SemanticWork::uniform(
            usize::MAX,
        ),
        root_work_peaks: brokk_bifrost_analysis::analyzer::semantic::SemanticWork::uniform(
            usize::MAX,
        ),
        resident_nested_entries_peak: u64::MAX,
        resident_retained_bytes_peak: u64::MAX,
        traversal_steps: u64::MAX,
        budget_exhausted: false,
        typestate: max_code_query_typestate_work_value(),
        value_flow: max_code_query_value_flow_work_value(),
        type_flow: max_code_query_type_flow_work_value(),
        effects: max_code_query_effect_work_value(),
    }
}
fn max_code_query_execution_work_value()
-> brokk_bifrost_rql_api::structural::results::CodeQueryExecutionWork {
    brokk_bifrost_rql_api::structural::results::CodeQueryExecutionWork {
        scanned_files: u64::MAX,
        scanned_source_bytes: u64::MAX,
        fact_nodes: u64::MAX,
        pipeline_rows: u64::MAX,
        examined_references: u64::MAX,
        semantic: max_code_query_semantic_work_value(),
    }
}
fn max_type_flow_summary_profile_value()
-> brokk_bifrost_flow_api::type_flow::summary_profile::TypeFlowSummaryProfile {
    brokk_bifrost_flow_api::type_flow::summary_profile::TypeFlowSummaryProfile {
        preparation_call_contract: u64::MAX,
        preparation_dependency: u64::MAX,
        preparation_source_limit: u64::MAX,
        preparation_recursive_dependency: u64::MAX,
        preparation_repository_failure: u64::MAX,
        preparation_surface: u64::MAX,
        lookup_procedure: u64::MAX,
        lookup_source_behavior: u64::MAX,
        lookup_source_partition: u64::MAX,
        lookup_entry: u64::MAX,
        lookup_relation: u64::MAX,
        lookup_validation: u64::MAX,
        lookup_live_remap: u64::MAX,
        publication_incomplete_result: u64::MAX,
        publication_projection: u64::MAX,
        publication_entry: u64::MAX,
        publication_relation_shape: u64::MAX,
        publication_dispatch_reads: u64::MAX,
        publication_reused_conflict: u64::MAX,
        publication_transfer: u64::MAX,
        publication_dependency: u64::MAX,
    }
}
pub(crate) fn max_semantic_budget_replay_value() -> SemanticBudgetReplay {
    SemanticBudgetReplay {
        cumulative: max_semantic_work_value(),
        performed: max_semantic_work_value(),
        root_work_peak: brokk_bifrost_analysis::analyzer::semantic::SemanticWork::uniform(
            usize::MAX,
        ),
        retained: max_semantic_work_value(),
        resident_peak: brokk_bifrost_analysis::analyzer::semantic::SemanticWork::uniform(
            usize::MAX,
        ),
    }
}
fn max_root_work_value() -> RootWork {
    RootWork {
        reached_rows: u64::MAX,
        subject_rows: u64::MAX,
        terminal_rows: u64::MAX,
        retained_analysis_findings: u64::MAX,
        omitted_analysis_findings: u64::MAX,
        finding_reached_rows: u64::MAX,
        finding_candidates: u64::MAX,
        finding_witness_expansions: u64::MAX,
        finding_witness_bytes: u64::MAX,
        solver: max_solver_work_value(),
        semantic: max_semantic_budget_replay_value(),
        materialized_files: u64::MAX,
        traversal_steps: u64::MAX,
        artifact_leases: u64::MAX,
        artifact_lease_bytes: u64::MAX,
    }
}
pub(crate) fn max_code_query_execution_work_shape() -> CompactJsonShape {
    static SHAPE: OnceLock<CompactJsonShape> = OnceLock::new();
    *SHAPE.get_or_init(|| {
        compact_json_shape(&max_code_query_execution_work_value())
            .expect("maximum work shape serializes")
    })
}
pub(crate) fn max_semantic_budget_replay_shape() -> CompactJsonShape {
    static SHAPE: OnceLock<CompactJsonShape> = OnceLock::new();
    *SHAPE.get_or_init(|| {
        compact_json_shape(&max_semantic_budget_replay_value())
            .expect("maximum work shape serializes")
    })
}
pub(crate) fn max_solver_work_shape() -> CompactJsonShape {
    static SHAPE: OnceLock<CompactJsonShape> = OnceLock::new();
    *SHAPE.get_or_init(|| {
        compact_json_shape(&max_solver_work_value()).expect("maximum work shape serializes")
    })
}
pub(crate) fn max_root_work_shape() -> CompactJsonShape {
    static SHAPE: OnceLock<CompactJsonShape> = OnceLock::new();
    *SHAPE.get_or_init(|| {
        compact_json_shape(&max_root_work_value()).expect("maximum work shape serializes")
    })
}
pub(crate) fn max_u64_shape() -> CompactJsonShape {
    static SHAPE: OnceLock<CompactJsonShape> = OnceLock::new();
    *SHAPE.get_or_init(|| compact_json_shape(&u64::MAX).expect("maximum work shape serializes"))
}

#[derive(Debug, Clone)]
pub(crate) struct EncodedUnitProduct {
    pub(crate) json: String,
    pub(crate) product_read_bytes: usize,
}
impl EncodedUnitProduct {
    pub(crate) fn from_parts(
        json: String,
        shape: CompactJsonShape,
        actual: &[CompactJsonShape],
        maximum: &[CompactJsonShape],
    ) -> serde_json::Result<Self> {
        let product_read_bytes = policy_unit_product_read_bytes(shape, actual, maximum)
            .ok_or_else(|| {
                <serde_json::Error as serde::ser::Error>::custom("invalid policy product shape")
            })?;
        Ok(Self {
            json: normalize_exact_product_string(json),
            product_read_bytes,
        })
    }
    #[cfg(test)]
    pub(crate) fn raw_for_test(json: String) -> Self {
        let json = normalize_exact_product_string(json);
        let value: serde_json::Value = serde_json::from_str(&json).expect("test product is JSON");
        let shape = compact_json_shape(&value).expect("test JSON shape");
        let shape = CompactJsonShape {
            utf8_bytes: json.len(),
            ..shape
        };
        Self {
            product_read_bytes: policy_unit_product_read_bytes(shape, &[], &[])
                .expect("test shape bound"),
            json,
        }
    }
}
impl std::ops::Deref for EncodedUnitProduct {
    type Target = str;
    fn deref(&self) -> &str {
        &self.json
    }
}
pub(crate) fn encode_with_shapes<T: Serialize + ?Sized>(
    product: &T,
    actual: &[CompactJsonShape],
    maximum: &[CompactJsonShape],
) -> serde_json::Result<EncodedUnitProduct> {
    let (json, shape) = serialize_compact_with_shape(product)?;
    EncodedUnitProduct::from_parts(json, shape, actual, maximum)
}

/// What one unit produced.
///
/// A query unit's product is the projection of its rendered rows, their
/// evidence and the execution's counters, which is exactly what the merge and
/// the policy adapter consume. An assert unit's product is not rows at all: it
/// is what one iteration of the assertion per-file loop produced.
#[derive(Debug, Clone)]
pub(crate) enum PolicyUnitProduct {
    Rows(UnitExecutionResult),
    AssertFile(AssertFileProduct),
    Root(RootProduct),
    Selector(Box<SelectorProduct>),
    Prefix(EncodedUnitProduct, usize),
    Output(EncodedUnitProduct),
}

impl PolicyUnitProduct {
    pub(crate) fn peak_tracked_bytes(&self) -> Option<usize> {
        match self {
            Self::Rows(rows) => Some(rows.budgeted_work.peak_tracked_bytes),
            Self::Selector(selector) => Some(selector.rows.budgeted_work.peak_tracked_bytes),
            Self::Prefix(_, peak) => Some(*peak),
            Self::AssertFile(_) | Self::Root(_) | Self::Output(_) => None,
        }
    }

    /// The rendered rows this product carries, or `None` when it carries a
    /// product of another shape.
    ///
    /// A caller that asked a rows-shaped question and got something else is
    /// holding a store that answered a different question, which is a load
    /// failure rather than an empty answer.
    pub(crate) fn into_rows(self) -> Option<UnitExecutionResult> {
        match self {
            Self::Rows(rows) => Some(rows),
            Self::AssertFile(_)
            | Self::Root(_)
            | Self::Selector(_)
            | Self::Prefix(..)
            | Self::Output(_) => None,
        }
    }

    /// The per-file assertion product this carries, or `None` when it carries a
    /// product of another shape.
    pub(crate) fn into_assert_file(self) -> Option<AssertFileProduct> {
        match self {
            Self::AssertFile(product) => Some(product),
            Self::Rows(_)
            | Self::Root(_)
            | Self::Selector(_)
            | Self::Prefix(..)
            | Self::Output(_) => None,
        }
    }

    /// The per-root typestate product this carries, or `None` when it carries
    /// a product of another shape.
    pub(crate) fn into_root(self) -> Option<RootProduct> {
        match self {
            Self::Root(product) => Some(product),
            Self::Rows(_)
            | Self::AssertFile(_)
            | Self::Selector(_)
            | Self::Prefix(..)
            | Self::Output(_) => None,
        }
    }

    /// The per-seed selector product this carries, or `None` when it carries a
    /// product of another shape.
    pub(crate) fn into_selector(self) -> Option<SelectorProduct> {
        match self {
            Self::Selector(product) => Some(*product),
            Self::Rows(_)
            | Self::AssertFile(_)
            | Self::Root(_)
            | Self::Prefix(..)
            | Self::Output(_) => None,
        }
    }

    /// The stable label of this product kind.
    pub(crate) const fn stable_label(&self) -> &'static str {
        match self {
            Self::Rows(_) => "rows",
            Self::AssertFile(_) => "assert_file",
            Self::Root(_) => "root",
            Self::Selector(_) => "selector",
            Self::Prefix(..) => "prefix",
            Self::Output(_) => "output",
        }
    }
}

/// The report-retention producer's result, retained through assertion unit replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AssertFileRetention {
    None,
    DetailRetention,
    FindingRetention {
        omitted_lower_bound: std::num::NonZeroU64,
    },
}

impl AssertFileRetention {
    pub(crate) fn combined(self, other: Self) -> Self {
        match (self, other) {
            (Self::None, value) | (value, Self::None) => value,
            (
                Self::FindingRetention {
                    omitted_lower_bound: left,
                },
                Self::FindingRetention {
                    omitted_lower_bound: right,
                },
            ) => Self::FindingRetention {
                omitted_lower_bound: std::num::NonZeroU64::new(
                    left.get().saturating_add(right.get()),
                )
                .expect("positive omission sum"),
            },
            (value @ Self::FindingRetention { .. }, _)
            | (_, value @ Self::FindingRetention { .. }) => value,
            _ => Self::DetailRetention,
        }
    }
}

/// What one iteration of the assertion per-file loop produced.
///
/// Exactly the file's contribution to the run's accumulators, and nothing
/// else: the findings its asserts violated, the typed reasons it could not be
/// concluded (empty when it was), the completion of every row query it ran, the
/// query diagnostics it raised, and what it scanned. The merge appends each of
/// these to the run-wide accumulator in path order, and the run then finishes
/// exactly as a whole evaluation finishes.
///
/// A file's iteration never returns both findings and reasons: a verdict over
/// an incomplete row set is never a pass and never a finding, so an unconcluded
/// file contributes no findings at all.
#[derive(Debug, Clone, Serialize)]
pub struct AssertFileProduct {
    #[serde(
        default,
        skip_serializing_if = "brokk_bifrost_rql_api::structural::results::GapSiteAccumulator::is_empty"
    )]
    pub gap_sites: brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<
        brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode,
    >,
    /// Exhaustive withheld-row attribution for this file product.
    pub gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt,
    #[serde(skip)]
    pub memory_budget_refused: bool,
    pub retention: AssertFileRetention,
    pub findings: Vec<PolicyFinding>,
    pub unconcluded: Vec<PolicyIncompleteReason>,
    pub row_completions: Vec<CodeQueryCompletion>,
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    pub work: CodeQueryExecutionWork,
}

impl AssertFileProduct {
    pub(crate) fn checked_gap_receipt(self) -> Self {
        assert!(
            self.gap_receipt_is_consistent(),
            "an incomplete assertion unit must carry a gap receipt"
        );
        self
    }

    pub(crate) fn gap_receipt_is_consistent(&self) -> bool {
        use brokk_bifrost_rql_api::structural::results::{CodeQueryDiagnosticImpact, GapReceipt};
        !matches!(self.gap_receipt, GapReceipt::NoGap)
            || (self.unconcluded.is_empty()
                && self.row_completions.iter().all(|completion| {
                    !matches!(
                        completion,
                        CodeQueryCompletion::Incomplete { .. } | CodeQueryCompletion::Cancelled
                    )
                })
                && self
                    .diagnostics
                    .iter()
                    .all(|diagnostic| diagnostic.impact != CodeQueryDiagnosticImpact::Incomplete))
    }
}

/// What one iteration of the typestate per-root loop appended.
///
/// Exactly the root's contribution to the run's accumulators and nothing else:
/// the violations it projected, in the order the loop appended them; the typed
/// gaps its own analysis left, which become the run's incomplete reasons and
/// diagnostics; and what it added to the run's
/// counters, including the four request-wide finding lanes it consumed. The
/// merge appends each of these in root order into the same accumulators a
/// whole evaluation fills, and the run then finishes exactly as a whole
/// evaluation finishes.
///
/// The projections rather than the findings they become: one iteration of the
/// loop appends projections, and the batch that turns them into findings runs
/// once over every root's, under the seal minted for this evaluation.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RootProduct {
    pub gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt,
    pub findings: Vec<TypestateProjectedFinding>,
    pub gaps: Vec<TypestateGap>,
    pub work: RootWork,
}

/// What one root's iteration added to the run's counters, and what it took out
/// of the lanes every root of the evaluation shares.
///
/// The first five fields are the run's reporting counters. Everything after
/// them is a shared allowance this root consumed: the four `finding_*` lanes
/// of the request-wide finding budget, the solver and semantic ledgers the
/// solve charged, the execution budget's materialized files and traversal
/// steps, and the artifact leases the root's window committed. They are part
/// of the product because those allowances are shared: a run that reused this
/// root still has to charge what the root's own solve cost, or a later root
/// would see an allowance no whole evaluation would have given it and the
/// sliced run would reach a lane later than the whole run does.
#[derive(Debug, Clone, Copy, Default, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RootWork {
    pub reached_rows: u64,
    pub subject_rows: u64,
    pub terminal_rows: u64,
    pub retained_analysis_findings: u64,
    pub omitted_analysis_findings: u64,
    pub finding_reached_rows: u64,
    pub finding_candidates: u64,
    pub finding_witness_expansions: u64,
    pub finding_witness_bytes: u64,
    pub solver: SolverWork,
    pub semantic: SemanticBudgetReplay,
    pub materialized_files: u64,
    pub traversal_steps: u64,
    pub artifact_leases: u64,
    pub artifact_lease_bytes: u64,
}

/// What one seed file's execution of one selector contributed to a compile.
///
/// Two halves, because a selector unit answers two questions. `rows` is the
/// query's own product, exactly as a match unit publishes it: the merge sums
/// its counters and checks them against the cumulative caps the whole
/// execution enforces, which is what licenses claiming the merged product is
/// the whole product. `sites` is what the compile actually consumes -- the
/// sites this seed file selected, projected onto content-addressed identities
/// -- because a selected site is derived from a row's own typed value and that
/// value is not reconstructible from the row projection.
///
/// The three charges are what this unit took out of the session's shared
/// semantic ledgers, so a run that reuses the unit leaves those ledgers where
/// the execution left them and the compile's remaining budget after the last
/// unit is the budget a whole-workspace selector execution would have left.
/// There is no artifact charge: a unit whose execution retained artifact
/// allocations is never published, because those allocations are process-local
/// and a reused unit could not hand them to the compile.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelectorProduct {
    pub rows: UnitExecutionResult,
    pub sites: Vec<SelectorProductSite>,
    pub semantic: SemanticBudgetReplay,
    pub materialized_files: u64,
    pub traversal_steps: u64,
}

/// One selected site, over identities a second checkout resolves the same way.
///
/// The workspace-relative path rather than the `ProjectFile` the compile holds
/// (that one carries a checkout root), and the two quality verdicts spelled as
/// their reasons: absent means the verdict was `Proven` or `Complete`, present
/// means it was not and carries why.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelectorProductSite {
    pub rel_path: Box<str>,
    pub start: usize,
    pub end: usize,
    pub unproven: Option<Box<str>>,
    pub partial: Option<Box<str>>,
}

/// Read one root unit's product back under the budget its projections' caps
/// are stated in.
///
/// A seed for the reason [`AssertFileProductSeed`] is one: a projection is
/// normalized against a budget, and the budget that matters is the reading
/// run's.
pub(crate) struct RootProductSeed<'a> {
    budget: &'a PolicyBudget,
}

impl<'a> RootProductSeed<'a> {
    pub(crate) const fn new(budget: &'a PolicyBudget) -> Self {
        Self { budget }
    }
}

/// The field names a root unit product carries, named once so the visitor and
/// the error it raises for an unknown field cannot disagree.
const ROOT_FIELDS: &[&str] = &["gap_receipt", "findings", "gaps", "work"];

impl<'de> DeserializeSeed<'de> for RootProductSeed<'_> {
    type Value = RootProduct;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_struct(
            "RootProduct",
            ROOT_FIELDS,
            RootProductVisitor {
                budget: self.budget,
            },
        )
    }
}

/// Reads a root unit product's fields, handing the budget to the projections.
///
/// Hand-written rather than derived for the same reason the assert unit's
/// visitor is: a derived struct cannot carry a seed into one of its fields.
struct RootProductVisitor<'a> {
    budget: &'a PolicyBudget,
}

impl<'de> Visitor<'de> for RootProductVisitor<'_> {
    type Value = RootProduct;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("one typestate root's evaluation product")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut gap_receipt = None;
        let mut findings: Option<Vec<TypestateProjectedFinding>> = None;
        let mut gaps: Option<Vec<TypestateGap>> = None;
        let mut work: Option<RootWork> = None;
        while let Some(field) = map.next_key::<String>()? {
            let duplicate = match field.as_str() {
                "gap_receipt" => gap_receipt.replace(map.next_value()?).is_some(),
                "findings" => findings
                    .replace(map.next_value_seed(ProjectionListSeed {
                        budget: self.budget,
                    })?)
                    .is_some(),
                "gaps" => gaps.replace(map.next_value()?).is_some(),
                "work" => work.replace(map.next_value()?).is_some(),
                other => return Err(de::Error::unknown_field(other, ROOT_FIELDS)),
            };
            if duplicate {
                return Err(de::Error::duplicate_field("a root unit product field"));
            }
        }
        let product = RootProduct {
            gap_receipt: gap_receipt.ok_or_else(|| de::Error::missing_field("gap_receipt"))?,
            findings: findings.ok_or_else(|| de::Error::missing_field("findings"))?,
            gaps: gaps.ok_or_else(|| de::Error::missing_field("gaps"))?,
            work: work.ok_or_else(|| de::Error::missing_field("work"))?,
        };
        if !product.gaps.is_empty()
            && matches!(
                product.gap_receipt,
                brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap
            )
        {
            return Err(de::Error::custom(
                "a root with gaps cannot have a no-gap receipt",
            ));
        }
        // One retained analysis finding projects to at least one violation and
        // may project to several -- a terminal expectation with two states
        // outside it is two -- so the counter is bounded by the list rather
        // than equal to it, and neither can be nonzero without the other. A
        // stored product outside those bounds would merge a work report no
        // evaluation produced.
        let projected = u64::try_from(product.findings.len()).unwrap_or(u64::MAX);
        if product.work.retained_analysis_findings > projected
            || (product.work.retained_analysis_findings == 0) != (projected == 0)
        {
            return Err(de::Error::custom(
                "a stored root unit counts retained findings its own projections cannot account \
                 for",
            ));
        }
        Ok(product)
    }
}

/// One root's projections, each read under the reading run's budget.
struct ProjectionListSeed<'a> {
    budget: &'a PolicyBudget,
}

fn collect_seeded_sequence<'de, A, S>(
    mut sequence: A,
    mut seed: impl FnMut() -> S,
) -> Result<Vec<S::Value>, A::Error>
where
    A: SeqAccess<'de>,
    S: DeserializeSeed<'de>,
{
    let mut values = Vec::with_capacity(sequence.size_hint().unwrap_or_default());
    while let Some(value) = sequence.next_element_seed(seed())? {
        values.push(value);
    }
    Ok(values)
}

impl<'de> DeserializeSeed<'de> for ProjectionListSeed<'_> {
    type Value = Vec<TypestateProjectedFinding>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ProjectionListSeed<'_> {
    type Value = Vec<TypestateProjectedFinding>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a list of projected typestate violations")
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        collect_seeded_sequence(seq, || TypestateProjectedFindingSeed::new(self.budget))
    }
}

/// Read one assert unit's product back under the budget its findings' caps are
/// stated in.
///
/// A seed rather than a plain `Deserialize` for the reason
/// [`PolicyFindingSeed`] is one: a finding is validated against a budget, and
/// the budget that matters is the reading run's.
pub(crate) struct AssertFileProductSeed<'a> {
    budget: &'a PolicyBudget,
}

impl<'a> AssertFileProductSeed<'a> {
    pub(crate) const fn new(budget: &'a PolicyBudget) -> Self {
        Self { budget }
    }
}

impl<'de> DeserializeSeed<'de> for AssertFileProductSeed<'_> {
    type Value = AssertFileProduct;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_struct(
            "AssertFileProduct",
            FIELDS,
            AssertFileProductVisitor {
                budget: self.budget,
            },
        )
    }
}

/// Reads the product's fields, handing the budget to the findings.
///
/// Hand-written rather than derived because a derived struct cannot carry a
/// seed into one of its fields, and the findings are exactly the field that
/// needs one.
struct AssertFileProductVisitor<'a> {
    budget: &'a PolicyBudget,
}

impl<'de> Visitor<'de> for AssertFileProductVisitor<'_> {
    type Value = AssertFileProduct;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("one assertion file's evaluation product")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut gap_receipt = None;
        let mut gap_sites = None;
        let mut retention: Option<AssertFileRetention> = None;
        let mut findings: Option<Vec<PolicyFinding>> = None;
        let mut unconcluded: Option<Vec<PolicyIncompleteReason>> = None;
        let mut row_completions: Option<Vec<CodeQueryCompletion>> = None;
        let mut diagnostics: Option<Vec<CodeQueryDiagnostic>> = None;
        let mut work: Option<CodeQueryExecutionWork> = None;
        while let Some(field) = map.next_key::<String>()? {
            let duplicate = match field.as_str() {
                "gap_receipt" => gap_receipt.replace(map.next_value()?).is_some(),
                "gap_sites" => gap_sites.replace(map.next_value()?).is_some(),
                "retention" => retention.replace(map.next_value()?).is_some(),
                "findings" => findings
                    .replace(map.next_value_seed(FindingListSeed {
                        budget: self.budget,
                    })?)
                    .is_some(),
                "unconcluded" => unconcluded.replace(map.next_value()?).is_some(),
                "row_completions" => row_completions.replace(map.next_value()?).is_some(),
                "diagnostics" => diagnostics.replace(map.next_value()?).is_some(),
                "work" => work.replace(map.next_value()?).is_some(),
                other => return Err(de::Error::unknown_field(other, FIELDS)),
            };
            if duplicate {
                return Err(de::Error::duplicate_field("an assert unit product field"));
            }
        }
        let product = AssertFileProduct {
            gap_sites: gap_sites.unwrap_or_default(),
            gap_receipt: gap_receipt.ok_or_else(|| de::Error::missing_field("gap_receipt"))?,
            memory_budget_refused: false,
            retention: retention.ok_or_else(|| de::Error::missing_field("retention"))?,
            findings: findings.ok_or_else(|| de::Error::missing_field("findings"))?,
            unconcluded: unconcluded.ok_or_else(|| de::Error::missing_field("unconcluded"))?,
            row_completions: row_completions
                .ok_or_else(|| de::Error::missing_field("row_completions"))?,
            diagnostics: diagnostics.ok_or_else(|| de::Error::missing_field("diagnostics"))?,
            work: work.ok_or_else(|| de::Error::missing_field("work"))?,
        };
        if !product.gap_receipt_is_consistent() {
            return Err(de::Error::custom(
                "an incomplete assertion unit cannot have a no-gap receipt",
            ));
        }
        // A verdict over an incomplete row set is never a pass and never a
        // finding, so a file that could not be concluded contributes none. A
        // stored product that reports both would merge findings the run that
        // produced them had already discarded.
        if !product.findings.is_empty() && !product.unconcluded.is_empty() {
            return Err(de::Error::custom(
                "a stored assert unit reports findings for a file it could not conclude",
            ));
        }
        Ok(product)
    }
}

/// The field names an assert unit product carries, named once so the visitor
/// and the error it raises for an unknown field cannot disagree.
const FIELDS: &[&str] = &[
    "gap_receipt",
    "gap_sites",
    "retention",
    "findings",
    "unconcluded",
    "row_completions",
    "diagnostics",
    "work",
];

/// One file's findings, each read under the reading run's budget.
struct FindingListSeed<'a> {
    budget: &'a PolicyBudget,
}

impl<'de> DeserializeSeed<'de> for FindingListSeed<'_> {
    type Value = Vec<PolicyFinding>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for FindingListSeed<'_> {
    type Value = Vec<PolicyFinding>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a list of policy findings")
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        collect_seeded_sequence(seq, || PolicyFindingSeed::new(self.budget))
    }
}

/// One published unit: what it answered, and every input that answer depends
/// on.
///
/// `reads` is the ledger's own key set and `read_digest` is derived from it at
/// construction, so the two can never disagree about which reads a unit's
/// verification must cover.
///
/// `snapshots` are the content identities of the workspaces the unit's
/// name-index answers are known to hold on. A name-index read is proved by the
/// names that moved between two workspaces, which holds only for a read set
/// whose index answers are the first workspace's, so a reader verifies a
/// unit's index reads only against what moved since one of these snapshots.
/// The snapshot that computed the unit is one; every later verification adds
/// the snapshots it proved the answers on (see
/// [`PolicyIncrementalContext::publication_snapshots`]).
#[derive(Debug, Clone)]
pub struct PolicyUnit {
    // Buffered publication input, absent on units loaded for reuse/attestation.
    seed_parse_variant: Option<ParseVariant>,
    key: PolicyUnitKey,
    product: PolicyUnitProduct,
    reads: Vec<ReadKey>,
    read_digest: ReadSetDigest,
    budget_mode: BudgetMode,
    snapshots: Vec<StableDigest>,
}

impl PolicyUnit {
    /// Publish one unit's product under the reads that produced it, whose
    /// name-index answers are those of each workspace in `snapshots`.
    pub(crate) fn new(
        key: PolicyUnitKey,
        seed_parse_variant: Option<ParseVariant>,
        product: PolicyUnitProduct,
        reads: Vec<ReadKey>,
        budget_mode: BudgetMode,
        snapshots: Vec<StableDigest>,
    ) -> Self {
        assert!(
            !snapshots.is_empty(),
            "a unit's index answers hold on the snapshot that computed it"
        );
        let read_digest = read_set_digest(&reads);
        Self {
            key,
            seed_parse_variant,
            product,
            reads,
            read_digest,
            budget_mode,
            snapshots,
        }
    }

    pub const fn key(&self) -> &PolicyUnitKey {
        &self.key
    }

    #[cfg(test)]
    pub(crate) const fn product(&self) -> &PolicyUnitProduct {
        &self.product
    }

    pub(crate) fn into_product_and_reads(self) -> (PolicyUnitProduct, Vec<ReadKey>) {
        (self.product, self.reads)
    }

    pub fn reads(&self) -> &[ReadKey] {
        &self.reads
    }

    pub const fn read_digest(&self) -> ReadSetDigest {
        self.read_digest
    }

    pub const fn budget_mode(&self) -> BudgetMode {
        self.budget_mode
    }

    /// The content identities of the workspaces this unit's name-index
    /// answers hold on.
    pub fn snapshots(&self) -> &[StableDigest] {
        &self.snapshots
    }

    /// Record that this unit's name-index answers hold on `snapshots` too.
    fn attest(&mut self, snapshots: &[StableDigest]) {
        for snapshot in snapshots {
            if !self.snapshots.contains(snapshot) {
                self.snapshots.push(*snapshot);
            }
        }
    }

    /// Whether any read of this unit is a name-index probe, the one kind of
    /// read whose proof depends on the snapshot that recorded it.
    pub fn reads_name_index(&self) -> bool {
        self.reads
            .iter()
            .any(|read| matches!(read, ReadKey::Index { .. }))
    }
}

/// Where published units are looked up and published.
///
/// One evaluation batch owns one store. Milestone 3 adds the persisted
/// implementation behind the same two operations; nothing above this trait
/// knows which one it is holding.
pub trait PolicyUnitStore: Send {
    /// Load every unit `keys` names, before the lookups start.
    ///
    /// One policy asks about every seed file of the workspace, so a store that
    /// answers each lookup on its own would pay a round trip per file before
    /// reading a single fact. An in-memory store already holds everything and
    /// does nothing here.
    ///
    /// `Err` is a store that could not answer -- a row that would not load,
    /// a database that would not read -- which is not the same as "nothing was
    /// published under this key". A policy whose store failed widens rather
    /// than treating a failure as an absence, because an absence is a claim
    /// about what was published and a failure is a claim about nothing.
    fn prefetch(
        &mut self,
        _keys: &[PolicyUnitKey],
        _budget: &PolicyBudget,
        _row_node_count: Option<usize>,
    ) -> Result<(), PolicyUnitStoreError> {
        Ok(())
    }

    fn prefetch_with_peak_limit(
        &mut self,
        keys: &[PolicyUnitKey],
        budget: &PolicyBudget,
        row_node_count: Option<usize>,
        _max_peak: usize,
    ) -> Result<(), PolicyUnitStoreError> {
        self.prefetch(keys, budget, row_node_count)
    }

    /// Read a unit for a consumer. An optional cache miss may read through
    /// to the durable store and return an owned product without retaining it.
    fn load(
        &mut self,
        key: &PolicyUnitKey,
        budget: &PolicyBudget,
        memory: &ExecutionMemoryBudget,
        row_node_count: Option<usize>,
    ) -> Result<Option<PolicyUnit>, PolicyUnitStoreError>;

    fn publish(&mut self, unit: PolicyUnit);

    fn request_memory_budget(&self) -> Option<Arc<RequestMemoryBudget>> {
        None
    }

    /// Record that the unit under `key`, verified from `verified_on`, holds on
    /// `snapshots` too.
    ///
    /// The buffered unit may have changed while its reads were verified.
    /// Bind the proof to the exact read digest and starting snapshot.
    fn attest(
        &mut self,
        key: &PolicyUnitKey,
        verified_read_digest: ReadSetDigest,
        verified_on: StableDigest,
        snapshots: &[StableDigest],
    );
}

/// A store that could not answer.
///
/// Carried as prose because every one of these is reported and none is
/// recovered from: the policy widens, evaluates in full, and says the product
/// could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyUnitStoreError(String);

impl PolicyUnitStoreError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl std::fmt::Display for PolicyUnitStoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The units one batch published, for the lifetime of that batch.
#[derive(Debug, Default)]
pub struct InMemoryPolicyUnitStore {
    units: HashMap<PolicyUnitKey, PolicyUnit>,
}

impl InMemoryPolicyUnitStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl PolicyUnitStore for InMemoryPolicyUnitStore {
    fn load(
        &mut self,
        key: &PolicyUnitKey,
        _budget: &PolicyBudget,
        _memory: &ExecutionMemoryBudget,
        _row_node_count: Option<usize>,
    ) -> Result<Option<PolicyUnit>, PolicyUnitStoreError> {
        Ok(self.units.get(key).cloned())
    }

    fn publish(&mut self, unit: PolicyUnit) {
        self.units.insert(unit.key.clone(), unit);
    }

    fn attest(
        &mut self,
        key: &PolicyUnitKey,
        verified_read_digest: ReadSetDigest,
        verified_on: StableDigest,
        snapshots: &[StableDigest],
    ) {
        if let Some(unit) = self.units.get_mut(key)
            && unit.read_digest == verified_read_digest
            && unit.snapshots.contains(&verified_on)
        {
            unit.attest(snapshots);
        }
    }
}

/// The units of one batch, backed by the repository's analyzer cache.
///
/// Everything a run derives from content lives in that cache, and a unit is
/// derived from content: the file it covers, the files and lookups it read,
/// the policy text, the configuration, the models, the epoch. Publishing units
/// there is what makes the second run of `--diff-base` on the same branch do
/// almost no work, and it is why this exists at all -- an in-memory store
/// serves one process and forgets.
///
/// Reads are prefetched per policy in one query and publications are buffered
/// until the caller flushes them. The incremental context commits a complete
/// policy attempt to this store before buffering, so a widened attempt never
/// leaves a half-published unit set behind; the buffered rows are then written
/// in one database transaction.
pub struct PersistedPolicyUnitStore {
    store: Arc<AnalyzerStore>,
    buffers: Arc<UnitBuffers>,
    memory: Option<Arc<ExecutionMemoryBudget>>,
    attestations: Vec<PolicyUnitAttestation>,
    published: usize,
}

#[derive(Default)]
struct UnitBuffers(Mutex<BufferedUnits>);

impl std::fmt::Debug for UnitBuffers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("policy unit buffers")
    }
}

#[derive(Default)]
struct BufferedUnits {
    loaded: HashMap<PolicyUnitKey, Arc<BufferedUnit>>,
    // Store a monotonic sequence number so `flush` writes units in exact
    // publication order (e.g. diff base before head), not random HashMap order.
    pending: HashMap<PolicyUnitKey, (u64, Arc<BufferedUnit>)>,
    next_pending_order: u64,
    // A prefetch may have been evicted or larger than the optional cache.
    read_through: bool,
}

struct BufferedUnit {
    row: PolicyUnitRow,
    _reservation: Option<MemoryReservation>,
}

impl MemoryPressureEvictor for UnitBuffers {
    fn evict(&self) {
        let mut buffers = self.0.lock().expect("policy unit buffers poisoned");
        buffers.loaded = HashMap::new();
        buffers.read_through = true;
    }

    fn evict_more(&self) {
        let mut buffers = self.0.lock().expect("policy unit buffers poisoned");
        buffers.pending = HashMap::new();
    }
}

impl PersistedPolicyUnitStore {
    pub fn new(store: Arc<AnalyzerStore>) -> Self {
        Self::with_request_budget(store, None)
    }

    pub fn with_request_budget(
        store: Arc<AnalyzerStore>,
        request: Option<Arc<RequestMemoryBudget>>,
    ) -> Self {
        let buffers = Arc::new(UnitBuffers::default());
        let memory = request.map(|request| {
            let evictor: Arc<dyn MemoryPressureEvictor> = buffers.clone();
            request.set_evictor(Arc::downgrade(&evictor));
            ExecutionMemoryBudget::new(request.capacity_bytes(), Some(request))
        });
        Self {
            store,
            buffers,
            memory,
            attestations: Vec::new(),
            published: 0,
        }
    }

    fn buffer(&self, key: &PolicyUnitKey, mut row: PolicyUnitRow) -> Option<Arc<BufferedUnit>> {
        // Allow the base and head to extend the same read proof while it is
        // buffered, charging that allocation before it becomes resident.
        row.snapshots.reserve_exact(2);
        let reservation = match &self.memory {
            Some(memory) => Some(
                memory
                    .try_reserve_optional(policy_unit_memory_bytes(key, &row))
                    .ok()?,
            ),
            None => None,
        };
        Some(Arc::new(BufferedUnit {
            row,
            _reservation: reservation,
        }))
    }

    /// Write every buffered publication in one transaction, then attest.
    pub fn flush(&mut self) -> Result<usize, PolicyUnitStoreError> {
        let pending = {
            let mut buffers = self.buffers.0.lock().expect("policy unit buffers poisoned");
            buffers.loaded = HashMap::new();
            buffers.read_through = true;
            std::mem::take(&mut buffers.pending)
        };
        let mut pending = pending.into_values().collect::<Vec<_>>();
        pending.sort_unstable_by_key(|(order, _)| *order);
        let rows = pending
            .into_iter()
            .map(|(_, unit)| {
                // Load and publication only borrow these handles within the batch
                // store lock, so the drained entry is the sole owner here.
                let BufferedUnit { row, _reservation } =
                    Arc::into_inner(unit).expect("no outstanding policy unit loaders at flush");
                row
            })
            .collect::<Vec<_>>();
        let written = if rows.is_empty() {
            0
        } else {
            self.store
                .publish_policy_units(rows)
                .map_err(|error| PolicyUnitStoreError::new(format!("{error}")))?
        };
        self.published += written;
        self.store
            .attest_policy_units(std::mem::take(&mut self.attestations))
            .map_err(|error| PolicyUnitStoreError::new(format!("{error}")))?;
        Ok(written)
    }

    pub const fn published(&self) -> usize {
        self.published
    }

    pub const fn store(&self) -> &Arc<AnalyzerStore> {
        &self.store
    }

    fn read_rows_bounded(
        &self,
        keys: &[PolicyUnitRowKey],
        max_peak: usize,
        max_batch_bytes: Option<usize>,
    ) -> Result<(Vec<Option<PolicyUnitRow>>, bool), PolicyUnitStoreError> {
        self.store
            .policy_units_for_keys_with_limits(keys, Some(max_peak), max_batch_bytes)
            .map_err(|error| PolicyUnitStoreError::new(format!("{error}")))
    }
}

fn policy_unit_row_bytes(row: &PolicyUnitRow) -> usize {
    brokk_bifrost_analysis::analyzer::store::policy_units::policy_unit_row_allocated_bytes(row, 0)
}

fn policy_unit_memory_bytes(key: &PolicyUnitKey, row: &PolicyUnitRow) -> usize {
    let mut heap = RetainedHeap::allocated();
    heap.add(
        size_of::<BufferedUnit>().saturating_sub(size_of::<PolicyUnitRow>())
            + 2 * size_of::<usize>(),
    );
    // Cover either map's hash bucket, including capacity and control slack.
    heap.add(2 * (size_of::<PolicyUnitKey>() + size_of::<(u64, Arc<BufferedUnit>)>() + 1));
    let path_bytes = match &key.partition {
        UnitPartition::Whole | UnitPartition::Operand { .. } => 0,
        UnitPartition::Binding {
            rel_path, binding, ..
        } => rel_path.len().saturating_add(binding.len()),
        UnitPartition::Seed { rel_path, .. }
        | UnitPartition::AssertFile { rel_path, .. }
        | UnitPartition::Root { rel_path, .. }
        | UnitPartition::Selector { rel_path, .. }
        | UnitPartition::Prefix { rel_path, .. }
        | UnitPartition::Output { rel_path, .. } => rel_path.len(),
    };
    // Both keys own the seed path. The stored key projects the digests and
    // family into strings, and a binding key additionally owns its name.
    heap.add_allocation(path_bytes);
    heap.total().saturating_add(policy_unit_row_bytes(row))
}

impl PolicyUnitStore for PersistedPolicyUnitStore {
    fn request_memory_budget(&self) -> Option<Arc<RequestMemoryBudget>> {
        self.memory
            .as_ref()
            .and_then(|budget| budget.shared())
            .cloned()
    }

    fn prefetch(
        &mut self,
        keys: &[PolicyUnitKey],
        budget: &PolicyBudget,
        row_node_count: Option<usize>,
    ) -> Result<(), PolicyUnitStoreError> {
        self.prefetch_with_peak_limit(keys, budget, row_node_count, budget.max_pipeline_bytes())
    }

    fn prefetch_with_peak_limit(
        &mut self,
        keys: &[PolicyUnitKey],
        _budget: &PolicyBudget,
        _row_node_count: Option<usize>,
        max_peak: usize,
    ) -> Result<(), PolicyUnitStoreError> {
        let wanted = {
            let buffers = self.buffers.0.lock().expect("policy unit buffers poisoned");
            let mut seen = HashSet::new();
            keys.iter()
                .filter(|key| seen.insert(*key))
                .filter(|key| {
                    !buffers.loaded.contains_key(*key) && !buffers.pending.contains_key(*key)
                })
                .collect::<Vec<_>>()
        };
        if wanted.is_empty() {
            return Ok(());
        }
        let max_peak = max_peak.min(
            self.memory
                .as_ref()
                .and_then(|memory| memory.shared())
                .map_or(usize::MAX, |shared| shared.capacity_bytes()),
        );
        let max_batch_bytes = self
            .memory
            .as_ref()
            .map(|memory| memory.available_optional_bytes());
        if max_batch_bytes == Some(0) {
            self.buffers
                .0
                .lock()
                .expect("policy unit buffers poisoned")
                .read_through = true;
            return Ok(());
        }
        let rows = wanted.iter().map(|key| row_key(key)).collect::<Vec<_>>();
        let (answers, truncated) = self.read_rows_bounded(&rows, max_peak, max_batch_bytes)?;
        if truncated {
            self.buffers
                .0
                .lock()
                .expect("policy unit buffers poisoned")
                .read_through = true;
        }
        for (key, answer) in wanted.into_iter().zip(answers) {
            let Some(row) = answer else { continue };
            let unit = self.buffer(key, row);
            let mut buffers = self.buffers.0.lock().expect("policy unit buffers poisoned");
            if let Some(unit) = unit {
                buffers.loaded.insert(key.clone(), unit);
            } else {
                buffers.read_through = true;
            }
        }
        Ok(())
    }

    fn load(
        &mut self,
        key: &PolicyUnitKey,
        budget: &PolicyBudget,
        memory: &ExecutionMemoryBudget,
        row_node_count: Option<usize>,
    ) -> Result<Option<PolicyUnit>, PolicyUnitStoreError> {
        let (cached, read_through) = {
            let buffers = self.buffers.0.lock().expect("policy unit buffers poisoned");
            (
                buffers
                    .pending
                    .get(key)
                    .map(|(_, unit)| unit)
                    .or_else(|| buffers.loaded.get(key))
                    .cloned(),
                buffers.read_through,
            )
        };
        if let Some(cached) = cached {
            return decode_retained_unit(key, &cached.row, budget, memory, row_node_count);
        }
        if !read_through {
            return Ok(None);
        }
        let max_peak = budget
            .max_pipeline_bytes()
            .min(memory.local_capacity_bytes())
            .min(
                memory
                    .shared()
                    .map_or(usize::MAX, |shared| shared.capacity_bytes()),
            )
            .min(
                self.memory
                    .as_ref()
                    .and_then(|store_memory| store_memory.shared())
                    .map_or(usize::MAX, |shared| shared.capacity_bytes()),
            );
        let max_row_bytes = match &self.memory {
            Some(store_memory) => memory
                .available_optional_bytes()
                .min(store_memory.available_optional_bytes()),
            None => memory.available_optional_bytes(),
        };
        if max_row_bytes == 0 {
            return Ok(None);
        }
        let (mut rows, _) =
            self.read_rows_bounded(&[row_key(key)], max_peak, Some(max_row_bytes))?;
        let Some(row) = rows.pop().flatten() else {
            return Ok(None);
        };
        let _reservation = if let Some(store_memory) = &self.memory {
            match store_memory.try_reserve_optional(policy_unit_row_bytes(&row)) {
                Ok(reservation) => Some(reservation),
                Err(_) => return Ok(None),
            }
        } else {
            None
        };
        decode_retained_unit(key, &row, budget, memory, row_node_count)
    }

    fn publish(&mut self, unit: PolicyUnit) {
        let row = match unit_row(&unit) {
            Ok(row) => row,
            Err(error) => {
                brokk_bifrost_analysis::profiling::note_with(|| {
                    format!("policy.units publish_failed={error}")
                });
                return;
            }
        };
        if let Some(buffered) = self.buffer(&unit.key, row) {
            let mut buffers = self.buffers.0.lock().expect("policy unit buffers poisoned");
            let order = buffers.next_pending_order;
            buffers.next_pending_order = buffers.next_pending_order.wrapping_add(1);
            buffers.pending.insert(unit.key, (order, buffered));
        }
    }

    fn attest(
        &mut self,
        key: &PolicyUnitKey,
        verified_read_digest: ReadSetDigest,
        verified_on: StableDigest,
        snapshots: &[StableDigest],
    ) {
        let mut buffers = self.buffers.0.lock().expect("policy unit buffers poisoned");
        let BufferedUnits {
            loaded, pending, ..
        } = &mut *buffers;
        let Some(unit) = pending
            .get_mut(key)
            .map(|(_, unit)| unit)
            .or_else(|| loaded.get_mut(key))
        else {
            return;
        };
        let unit = Arc::get_mut(unit).expect("exclusive policy unit store access");
        if &unit.row.read_set_digest != verified_read_digest.digest().as_bytes()
            || !unit.row.snapshots.contains(verified_on.as_bytes())
        {
            return;
        }
        for snapshot in snapshots {
            if unit.row.snapshots.len() < unit.row.snapshots.capacity()
                && !unit.row.snapshots.contains(snapshot.as_bytes())
            {
                unit.row.snapshots.push(*snapshot.as_bytes());
            }
        }
        self.attestations.push(PolicyUnitAttestation {
            key: row_key(key),
            read_set_digest: unit.row.read_set_digest,
            verified_on: *verified_on.as_bytes(),
            snapshots: snapshots
                .iter()
                .map(|snapshot| *snapshot.as_bytes())
                .collect(),
        });
    }
}

fn decode_retained_unit(
    key: &PolicyUnitKey,
    row: &PolicyUnitRow,
    budget: &PolicyBudget,
    memory: &ExecutionMemoryBudget,
    row_node_count: Option<usize>,
) -> Result<Option<PolicyUnit>, PolicyUnitStoreError> {
    if let Some(peak) = row.peak_tracked_bytes {
        if !usize::try_from(peak).is_ok_and(|peak| {
            crate::unit_execution::unit_byte_grant_fits(memory, budget.max_pipeline_bytes(), peak)
        }) {
            return Ok(None);
        }
    } else if matches!(row.product_kind.as_str(), "rows" | "selector" | "prefix") {
        return Ok(None);
    }
    let product = match product_of_row(row, budget) {
        Ok(product) => product,
        // Older selector and diagnostic shapes can be recomputed in place.
        Err(_)
            if row.product_kind == "selector"
                || missing_legacy_diagnostic_cause(row)
                || missing_legacy_gap_receipt(row)
                || inconsistent_gap_receipt(row) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    if product.peak_tracked_bytes().map(|peak| peak as u64) != row.peak_tracked_bytes {
        return Ok(None);
    }
    unit_of_row_with_product(key.clone(), row, product, row_node_count).map(Some)
}

// An internally inconsistent receipt is corrupt evidence, not a reason to
// fail the request. Recompute this unit without replaying the false NoGap.
fn inconsistent_gap_receipt(row: &PolicyUnitRow) -> bool {
    use brokk_bifrost_rql_api::structural::results::{CodeQueryDiagnosticImpact, GapReceipt};

    #[derive(Deserialize)]
    struct RootProbe {
        gap_receipt: GapReceipt,
        gaps: Vec<TypestateGap>,
        #[serde(rename = "findings")]
        _findings: serde::de::IgnoredAny,
        #[serde(rename = "work")]
        _work: serde::de::IgnoredAny,
    }
    #[derive(Deserialize)]
    struct AssertProbe {
        gap_receipt: GapReceipt,
        unconcluded: Vec<PolicyIncompleteReason>,
        row_completions: Vec<CodeQueryCompletion>,
        diagnostics: Vec<CodeQueryDiagnostic>,
        #[serde(rename = "findings")]
        _findings: serde::de::IgnoredAny,
        #[serde(rename = "retention")]
        _retention: serde::de::IgnoredAny,
        #[serde(rename = "work")]
        _work: serde::de::IgnoredAny,
    }
    match row.product_kind.as_str() {
        "rows" => serde_json::from_str::<UnitExecutionResult>(&row.product)
            .is_ok_and(|rows| !rows.gap_receipt_is_consistent()),
        "root" => serde_json::from_str::<RootProbe>(&row.product).is_ok_and(|root| {
            matches!(root.gap_receipt, GapReceipt::NoGap) && !root.gaps.is_empty()
        }),
        "assert_file" => serde_json::from_str::<AssertProbe>(&row.product).is_ok_and(|product| {
            matches!(product.gap_receipt, GapReceipt::NoGap)
                && (!product.unconcluded.is_empty()
                    || product.row_completions.iter().any(|completion| {
                        matches!(
                            completion,
                            CodeQueryCompletion::Incomplete { .. } | CodeQueryCompletion::Cancelled
                        )
                    })
                    || product.diagnostics.iter().any(|diagnostic| {
                        diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                    }))
        }),
        _ => false,
    }
}

/// The store's spelling of one unit key.
///
/// Digests become lowercase hex and the family becomes its stable label,
/// because a persisted key is compared by SQL and must be one shape per value.
pub fn row_key(key: &PolicyUnitKey) -> PolicyUnitRowKey {
    PolicyUnitRowKey {
        policy_semantic_hash: StableDigest::from_array(*key.policy.as_bytes()).to_string(),
        family: key.family.label().to_string(),
        partition: match &key.partition {
            UnitPartition::Seed {
                language,
                rel_path,
                blob,
            } => PolicyUnitPartitionRow::Seed {
                rel_path: rel_path.to_string(),
                blob: *blob,
                language: *language,
            },
            UnitPartition::Binding {
                binding,
                language,
                rel_path,
                blob,
            } => PolicyUnitPartitionRow::Binding {
                rel_path: rel_path.to_string(),
                blob: *blob,
                language: *language,
                // The name is digested rather than stored: the persisted
                // column is one shape for every partition that carries one,
                // and nothing reads a binding's name back out of the store --
                // the key a lookup asks with carries it.
                binding: StableDigest::sha256(binding.as_ref()).to_string(),
            },
            UnitPartition::AssertFile {
                language,
                rel_path,
                blob,
                subjects,
            } => PolicyUnitPartitionRow::AssertFile {
                rel_path: rel_path.to_string(),
                blob: *blob,
                language: *language,
                subjects: subjects.to_string(),
            },
            UnitPartition::Root {
                language,
                rel_path,
                blob,
                locator,
                compilation,
            } => PolicyUnitPartitionRow::Root {
                rel_path: rel_path.to_string(),
                blob: *blob,
                language: *language,
                locator: locator.to_string(),
                compilation: compilation.to_string(),
            },
            UnitPartition::Selector {
                language,
                rel_path,
                blob,
                selector,
            } => PolicyUnitPartitionRow::Selector {
                rel_path: rel_path.to_string(),
                blob: *blob,
                language: *language,
                selector: selector.to_string(),
            },
            UnitPartition::Prefix {
                language,
                rel_path,
                blob,
                cut,
                input,
            } => PolicyUnitPartitionRow::Prefix {
                language: *language,
                rel_path: rel_path.to_string(),
                blob: *blob,
                cut: cut.to_string(),
                input: input.to_string(),
            },
            UnitPartition::Output {
                language,
                rel_path,
                blob,
                anchor,
                compilation,
            } => PolicyUnitPartitionRow::Output {
                language: *language,
                rel_path: rel_path.to_string(),
                blob: *blob,
                anchor: anchor.to_string(),
                compilation: compilation.to_string(),
            },
            UnitPartition::Whole => PolicyUnitPartitionRow::Whole,
            UnitPartition::Operand { question } => PolicyUnitPartitionRow::Operand {
                question: question.to_string(),
            },
        },
        configuration_fingerprint: key.configuration.to_string(),
        active_model_set_hash: key.models.to_string(),
        engine_epoch: key.epoch.to_string(),
    }
}

// RQL deliberately omits internal origin provenance from its wire diagnostics.
// Carry it alongside the row product at the policy store boundary.
pub(crate) fn serialize_policy_unit_rows(
    rows: &UnitExecutionResult,
) -> serde_json::Result<EncodedUnitProduct> {
    assert!(
        rows.gap_receipt_is_consistent(),
        "an incomplete unit must carry a gap receipt"
    );
    use brokk_bifrost_rql_api::structural::DiagnosticOriginPaths;
    #[derive(Serialize)]
    struct Product<'a> {
        #[serde(flatten)]
        rows: &'a UnitExecutionResult,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        diagnostic_origins: Vec<(usize, &'a DiagnosticOriginPaths)>,
    }
    let diagnostic_origins = rows
        .diagnostics
        .iter()
        .enumerate()
        .filter_map(|(index, diagnostic)| {
            let origin = diagnostic.origin_paths();
            (*origin != DiagnosticOriginPaths::Global).then_some((index, origin))
        })
        .collect();
    encode_with_shapes(
        &Product {
            rows,
            diagnostic_origins,
        },
        &[compact_json_shape(&rows.work)?],
        &[max_code_query_execution_work_shape()],
    )
}

pub(crate) fn deserialize_policy_unit_rows(json: &str) -> serde_json::Result<UnitExecutionResult> {
    use brokk_bifrost_rql_api::structural::DiagnosticOriginPaths;
    #[derive(Deserialize)]
    struct Product {
        #[serde(flatten)]
        rows: UnitExecutionResult,
        #[serde(default)]
        diagnostic_origins: Vec<(usize, DiagnosticOriginPaths)>,
    }
    let Product {
        mut rows,
        diagnostic_origins,
    } = serde_json::from_str(json)?;
    if !rows.gap_receipt_is_consistent() {
        return Err(de::Error::custom(
            "an incomplete unit cannot have a no-gap receipt",
        ));
    }
    let mut previous = None;
    for (index, origin) in diagnostic_origins {
        if previous.is_some_and(|previous| index <= previous) {
            return Err(de::Error::custom(
                "policy unit diagnostic origins are not in index order",
            ));
        }
        let diagnostic = rows.diagnostics.get_mut(index).ok_or_else(|| {
            <serde_json::Error as de::Error>::custom(
                "policy unit diagnostic origin has no diagnostic",
            )
        })?;
        diagnostic.set_origin_paths(origin);
        previous = Some(index);
    }
    Ok(rows)
}

/// One unit as the row the store writes.
fn unit_row(unit: &PolicyUnit) -> Result<PolicyUnitRow, PolicyUnitStoreError> {
    assert_eq!(
        unit.budget_mode,
        BudgetMode::Exhaustive,
        "only an exhaustive unit is publishable, and the schema says so too"
    );
    let product = (|| -> serde_json::Result<EncodedUnitProduct> {
        match &unit.product {
            PolicyUnitProduct::Rows(rows) => serialize_policy_unit_rows(rows),
            PolicyUnitProduct::AssertFile(product) => {
                assert!(
                    product.gap_receipt_is_consistent(),
                    "an incomplete assertion unit must carry a gap receipt"
                );
                encode_with_shapes(
                    product,
                    &[compact_json_shape(&product.work)?],
                    &[max_code_query_execution_work_shape()],
                )
            }
            PolicyUnitProduct::Root(product) => encode_with_shapes(
                product,
                &[compact_json_shape(&product.work)?],
                &[max_root_work_shape()],
            ),
            PolicyUnitProduct::Selector(product) => encode_with_shapes(
                product,
                &[
                    compact_json_shape(&product.rows.work)?,
                    compact_json_shape(&product.semantic)?,
                    compact_json_shape(&product.materialized_files)?,
                    compact_json_shape(&product.traversal_steps)?,
                ],
                &[
                    max_code_query_execution_work_shape(),
                    max_semantic_budget_replay_shape(),
                    max_u64_shape(),
                    max_u64_shape(),
                ],
            ),
            PolicyUnitProduct::Prefix(product, _) | PolicyUnitProduct::Output(product) => {
                Ok(product.clone())
            }
        }
    })()
    .map_err(|error| {
        PolicyUnitStoreError::new(format!("a unit product could not be serialized: {error}"))
    })?;
    Ok(PolicyUnitRow {
        seed_parse_variant: unit.seed_parse_variant,
        key: row_key(&unit.key),
        product_kind: unit.product.stable_label().to_string(),
        peak_tracked_bytes: unit
            .product
            .peak_tracked_bytes()
            .map(|peak| u64::try_from(peak).expect("usize fits u64")),
        product_read_bytes: product.product_read_bytes,
        product: product.json,
        read_set_digest: *unit.read_digest.digest().as_bytes(),
        reads: unit.reads.clone(),
        snapshots: unit
            .snapshots
            .iter()
            .map(|snapshot| *snapshot.as_bytes())
            .collect(),
    })
}

/// The product one stored row carries.
///
/// Reusing a unit against a workspace also needs its read set, which is what
/// [`unit_of_row_with_product`] adds around this. `budget` is the reading run's, because an
/// assert unit's product carries findings and a finding's caps are stated in a
/// budget: a product stored under a wider budget than this run allows is a load
/// error rather than a finding this run would never have retained.
/// Recognizable legacy diagnostic and receipt formats are upgrade misses.
/// Other malformed products retain the store's ProductLoadFailed behavior.
/// Stream through ignored fields instead of allocating a second product tree.
// Recognizable products with missing or unsupported receipt versions must be
// recomputed. A null or malformed receipt remains a product-load failure.
fn missing_legacy_gap_receipt(row: &PolicyUnitRow) -> bool {
    #[derive(Default)]
    enum ReceiptVersion {
        #[default]
        Missing,
        Present(u64),
        Null,
    }
    #[derive(serde::Deserialize)]
    struct Envelope {
        version: u64,
        receipt: Option<serde::de::IgnoredAny>,
    }
    #[derive(serde::Deserialize)]
    struct Probe {
        #[serde(default, deserialize_with = "receipt_version")]
        gap_receipt: ReceiptVersion,
        #[serde(default, deserialize_with = "present")]
        rows: bool,
        #[serde(default, deserialize_with = "present")]
        completion: bool,
        #[serde(default, deserialize_with = "present")]
        work: bool,
        #[serde(default, deserialize_with = "present")]
        budgeted_work: bool,
        #[serde(default, deserialize_with = "present")]
        truncated: bool,
        #[serde(default, deserialize_with = "present")]
        gaps: bool,
        #[serde(default, deserialize_with = "present")]
        retention: bool,
        #[serde(default, deserialize_with = "present")]
        findings: bool,
        #[serde(default, deserialize_with = "present")]
        unconcluded: bool,
        #[serde(default, deserialize_with = "present")]
        row_completions: bool,
        #[serde(default, deserialize_with = "present")]
        diagnostics: bool,
    }
    fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
        serde::de::IgnoredAny::deserialize(deserializer).map(|_| true)
    }
    fn receipt_version<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ReceiptVersion, D::Error> {
        Option::<Envelope>::deserialize(deserializer).map(|envelope| match envelope {
            Some(envelope) if envelope.receipt.is_some() => {
                ReceiptVersion::Present(envelope.version)
            }
            Some(_) => ReceiptVersion::Null,
            None => ReceiptVersion::Null,
        })
    }
    serde_json::from_str::<Probe>(&row.product).is_ok_and(|probe| {
        let unsupported = match probe.gap_receipt {
            ReceiptVersion::Missing => true,
            ReceiptVersion::Present(version) => {
                version
                    != u64::from(brokk_bifrost_rql_api::structural::results::GAP_RECEIPT_VERSION)
            }
            ReceiptVersion::Null => false,
        };
        unsupported
            && probe.work
            && match row.product_kind.as_str() {
                "rows" => {
                    probe.diagnostics
                        && probe.rows
                        && probe.completion
                        && probe.budgeted_work
                        && probe.truncated
                }
                "root" => probe.findings && probe.gaps,
                "assert_file" => {
                    probe.diagnostics
                        && probe.retention
                        && probe.findings
                        && probe.unconcluded
                        && probe.row_completions
                }
                _ => false,
            }
    })
}

fn missing_legacy_diagnostic_cause(row: &PolicyUnitRow) -> bool {
    if !matches!(row.product_kind.as_str(), "rows" | "assert_file") {
        return false;
    }
    #[derive(serde::Deserialize)]
    struct ProductProbe {
        #[serde(default, deserialize_with = "missing_cause")]
        diagnostics: bool,
    }
    #[derive(serde::Deserialize)]
    struct DiagnosticProbe {
        #[serde(default, deserialize_with = "present")]
        incompleteness: bool,
    }
    fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
        <brokk_bifrost_rql_api::structural::results::Incompleteness as serde::Deserialize>::deserialize(deserializer)
            .map(|_| true)
    }
    fn missing_cause<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
        struct Probe;
        impl<'de> Visitor<'de> for Probe {
            type Value = bool;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a diagnostic array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<bool, A::Error> {
                let mut missing = false;
                while let Some(diagnostic) = sequence.next_element::<DiagnosticProbe>()? {
                    missing |= !diagnostic.incompleteness;
                }
                Ok(missing)
            }
        }
        deserializer.deserialize_seq(Probe)
    }
    serde_json::from_str::<ProductProbe>(&row.product).is_ok_and(|probe| probe.diagnostics)
}

fn product_of_row(
    row: &PolicyUnitRow,
    budget: &PolicyBudget,
) -> Result<PolicyUnitProduct, PolicyUnitStoreError> {
    let product = match row.product_kind.as_str() {
        "rows" => deserialize_policy_unit_rows(&row.product).map(PolicyUnitProduct::Rows),
        "assert_file" => {
            let mut deserializer = serde_json::Deserializer::from_str(&row.product);
            AssertFileProductSeed::new(budget)
                .deserialize(&mut deserializer)
                .map(PolicyUnitProduct::AssertFile)
        }
        "root" => {
            let mut deserializer = serde_json::Deserializer::from_str(&row.product);
            RootProductSeed::new(budget)
                .deserialize(&mut deserializer)
                .map(PolicyUnitProduct::Root)
        }
        "selector" => serde_json::from_str(&row.product).map(PolicyUnitProduct::Selector),
        "prefix" => {
            let peak = row
                .peak_tracked_bytes
                .and_then(|peak| usize::try_from(peak).ok())
                .ok_or_else(|| {
                    PolicyUnitStoreError::new("prefix has no valid replay peak".to_owned())
                })?;
            return Ok(PolicyUnitProduct::Prefix(
                EncodedUnitProduct {
                    json: row.product.clone(),
                    product_read_bytes: row.product_read_bytes,
                },
                peak,
            ));
        }
        "output" => {
            return Ok(PolicyUnitProduct::Output(EncodedUnitProduct {
                json: row.product.clone(),
                product_read_bytes: row.product_read_bytes,
            }));
        }
        other => {
            return Err(PolicyUnitStoreError::new(format!(
                "a published unit carries an unknown product kind `{other}`"
            )));
        }
    };
    product.map_err(|error| {
        PolicyUnitStoreError::new(format!(
            "a published unit product could not be read: {error}"
        ))
    })
}

/// One stored row as the unit an evaluation may reuse.
///
/// Every failure here is a load error rather than a malformed unit: a product
/// that will not parse, a read set whose digest does not match the reads that
/// came back with it. The caller widens and says so; nothing partially loaded
/// ever reaches a merge.
pub fn unit_of_row(
    key: PolicyUnitKey,
    row: PolicyUnitRow,
    budget: &PolicyBudget,
    row_node_count: Option<usize>,
) -> Result<PolicyUnit, PolicyUnitStoreError> {
    decode_retained_unit(
        &key,
        &row,
        budget,
        &ExecutionMemoryBudget::unlimited(),
        row_node_count,
    )?
    .ok_or_else(|| PolicyUnitStoreError::new("policy unit cannot be replayed".to_string()))
}

fn unit_of_row_with_product(
    key: PolicyUnitKey,
    row: &PolicyUnitRow,
    product: PolicyUnitProduct,
    row_node_count: Option<usize>,
) -> Result<PolicyUnit, PolicyUnitStoreError> {
    if let PolicyUnitProduct::Rows(rows) = &product
        && let Some(counts) = &rows.budgeted_work.step_outputs
        && !counts.is_empty()
        && Some(counts.len()) != row_node_count
    {
        return Err(PolicyUnitStoreError::new(
            "a published unit's step output counters do not match its physical plan".to_string(),
        ));
    }

    let unit = PolicyUnit::new(
        key,
        None,
        product,
        row.reads.clone(),
        BudgetMode::Exhaustive,
        row.snapshots
            .iter()
            .copied()
            .map(StableDigest::from_array)
            .collect(),
    );
    if unit.read_digest.digest().as_bytes() != &row.read_set_digest {
        return Err(PolicyUnitStoreError::new(
            "a published unit's read set does not digest to the identity it was published under"
                .to_string(),
        ));
    }
    Ok(unit)
}

/// The three non-source inputs every unit key and every verification carries.
///
/// Read once per evaluated workspace, because all three are properties of the
/// engine, the analyzer and the run's model activation rather than of any one
/// policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceUnitInputs {
    model_read_digest: StableDigest,
    configuration: StableDigest,
    models: StableDigest,
    epoch: StableDigest,
}

impl WorkspaceUnitInputs {
    #[cfg(test)]
    pub(crate) fn with_lowering_identity(mut self, lowering: StableDigest) -> Self {
        self.epoch = policy_substrate_epoch(lowering);
        self
    }
    #[cfg(test)]
    pub(crate) fn with_previous_epoch(
        mut self,
        workspace: &WorkspaceAnalyzer,
        models: Option<&ActiveSemanticModelSnapshot>,
    ) -> Self {
        self.epoch = substrate_epoch_before_last_token(workspace.policy_lowering_identity(models));
        self
    }

    #[cfg(test)]
    pub(crate) fn without_substrate_token(
        mut self,
        workspace: &WorkspaceAnalyzer,
        token: &str,
    ) -> Self {
        let text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/levers/policy-substrate.tokens"
        ));
        assert_eq!(text.lines().filter(|line| line.trim() == token).count(), 1);
        let previous = text
            .lines()
            .filter(|line| line.trim() != token)
            .collect::<Vec<_>>()
            .join("\n");
        let identity = LeverTokens::parse(&previous)
            .expect("remaining tokens are valid")
            .identity(POLICY_SUBSTRATE_LEVER_NAME);
        self.epoch = StableDigest::sha256(format!(
            "{}\u{1}{}\u{1}{}",
            substrate_identity(identity),
            analysis_epoch_digest(),
            workspace.policy_lowering_identity(None),
        ));
        self
    }

    /// The inputs `workspace` evaluates under, with `models` as the activation
    /// the run pinned.
    ///
    /// The configuration fingerprint is the one the analyzer folds into every
    /// content identity, spelled the same way (#2529): the `Debug` rendering
    /// of the configuration, with a workspace that carries none behaving as
    /// the defaults describe.
    ///
    /// `typos` is the run's identifier typo table. It is pack data activated
    /// for the run, like the models, so its digest joins the `models` digest
    /// and a different table re-runs every unit (#10386). A table changes only
    /// with a rules pack release, which changes other pack content too.
    pub fn of(
        workspace: &WorkspaceAnalyzer,
        models: Option<&ActiveSemanticModelSnapshot>,
        typos: Option<&IdentifierTypoTable>,
    ) -> Self {
        let configuration = workspace.config().cloned().unwrap_or_default();
        let model_set = workspace.analyzer().model_snapshot_digest(models);
        Self {
            model_read_digest: model_set,
            configuration: StableDigest::sha256(format!("{configuration:?}")),
            models: match typos {
                None => model_set,
                Some(typos) => {
                    let mut bytes = model_set.as_bytes().to_vec();
                    bytes.extend_from_slice(b"\x01identifier-typos\x01");
                    bytes.extend_from_slice(&typos.content_digest());
                    StableDigest::sha256(bytes)
                }
            },
            epoch: policy_substrate_epoch(workspace.policy_lowering_identity(models)),
        }
    }

    pub const fn configuration(&self) -> StableDigest {
        self.configuration
    }

    pub const fn models(&self) -> StableDigest {
        self.models
    }

    pub const fn epoch(&self) -> StableDigest {
        self.epoch
    }

    /// The unit key one policy's `partition` is published under.
    pub fn unit_key(&self, policy: &LoadedPolicy, partition: UnitPartition) -> PolicyUnitKey {
        PolicyUnitKey {
            policy: policy.semantic_hash(),
            family: policy.definition().analysis.analysis_type(),
            partition,
            configuration: self.configuration,
            models: self.models,
            epoch: self.epoch,
        }
    }

    /// What verification compares one policy's recorded reads against.
    pub fn head_inputs(&self, policy: &LoadedPolicy) -> HeadInputs {
        HeadInputs {
            models: self.model_read_digest,
            policy_semantic_hash: StableDigest::from_array(*policy.semantic_hash().as_bytes()),
            policy_source: StableDigest::from_array(*policy.source_hash().as_bytes()),
            configuration: self.configuration,
            epoch: self.epoch,
        }
    }
}

/// The content identity of one analyzed workspace snapshot, as a unit records
/// the workspace that computed it.
///
/// The whole-workspace content identity folds every analyzed path with the
/// blob it resolves to, every overlay, the per-language analysis epochs and
/// the analyzer configuration, and carries no absolute path. Two snapshots
/// with one identity therefore publish the same facts to every name index,
/// which is the property a unit's index reads depend on. `None` when the
/// analyzer states no identity, and such a workspace cannot publish or reuse a
/// unit at all.
pub fn workspace_snapshot(workspace: &WorkspaceAnalyzer) -> Option<StableDigest> {
    workspace
        .analyzer()
        .workspace_content_identities()?
        .whole_workspace()
        .map(|identity| StableDigest::from_array(*identity.as_bytes()))
}

/// The two snapshots a comparison is between.
///
/// A unit computed on either one can be verified here: one computed on `base`
/// against what moved between the base and the head, and one computed on
/// `head` against the head itself. A unit computed on any other snapshot has
/// read index answers this comparison says nothing about, and is recomputed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitSnapshots {
    /// The workspace the head is compared against.
    pub base: StableDigest,
    /// The workspace this evaluation runs on. Every unit it publishes carries
    /// this identity.
    pub head: StableDigest,
}

impl UnitSnapshots {
    /// A comparison of one snapshot with itself: a full scan, or the base
    /// half of a diff run. It verifies units computed on that snapshot.
    pub const fn of(snapshot: StableDigest) -> Self {
        Self {
            base: snapshot,
            head: snapshot,
        }
    }
}

/// The units one policy's attempt recomputed, provisional until the attempt
/// ends.
///
/// A sliced attempt can widen after recomputing one or more units; those
/// products must not become visible to later runs. The attempt owns this
/// value, and it leaves only by value: `commit_units` publishes all of it with
/// the policy's unit list, `commit_publishable_units` publishes it without
/// one, and dropping it discards it. A widened or failed attempt therefore
/// cannot leak a provisional product into a later attempt.
#[derive(Debug, Default)]
pub(crate) struct StagedUnits {
    buffer: Arc<StagedUnitBuffer>,
}

#[derive(Debug, Default)]
struct StagedUnitBuffer(Mutex<StagedUnitMap>);

#[derive(Debug, Default)]
struct StagedUnitMap {
    units: HashMap<PolicyUnitKey, StagedUnit>,
    evicted: bool,
}

#[derive(Debug)]
struct StagedUnit {
    unit: PolicyUnit,
    _reservation: Option<Arc<MemoryReservation>>,
}

#[derive(Default)]
struct PendingPolicyPublications(Arc<PendingPublicationBuffer>);

type PolicyUnitLists = Vec<(PolicyId, Vec<PolicyUnitKey>)>;

#[derive(Debug, Default)]
struct PendingPublicationBuffer(Mutex<PendingPublications>);

#[derive(Debug, Default)]
struct PendingPublications {
    units: Vec<StagedUnit>,
    lists: PolicyUnitLists,
}

impl MemoryPressureEvictor for StagedUnitBuffer {
    fn evict(&self) {
        let mut staged = self.0.lock().expect("staged policy units poisoned");
        if !staged.units.is_empty() {
            staged.evicted = true;
            staged.units = HashMap::new();
        }
    }
}

impl MemoryPressureEvictor for PendingPublicationBuffer {
    fn evict(&self) {
        *self.0.lock().expect("pending publications poisoned") = PendingPublications::default();
    }
}

impl StagedUnits {
    pub(crate) fn register_eviction(&self, budget: &ExecutionMemoryBudget) {
        let evictor: Arc<dyn MemoryPressureEvictor> = self.buffer.clone();
        budget.register_evictor(Arc::downgrade(&evictor));
    }

    pub(crate) fn stage(&mut self, unit: PolicyUnit, reservation: Option<Arc<MemoryReservation>>) {
        let key = unit.key.clone();
        let staged = StagedUnit {
            unit,
            _reservation: reservation,
        };
        assert!(
            self.buffer
                .0
                .lock()
                .expect("staged policy units poisoned")
                .units
                .insert(key, staged)
                .is_none(),
            "one policy attempt cannot recompute the same unit key twice"
        );
    }

    pub(crate) fn get(&self, key: &PolicyUnitKey) -> Option<PolicyUnit> {
        self.buffer
            .0
            .lock()
            .expect("staged policy units poisoned")
            .units
            .get(key)
            .map(|staged| staged.unit.clone())
    }

    pub(crate) fn was_evicted(&self) -> bool {
        self.buffer
            .0
            .lock()
            .expect("staged policy units poisoned")
            .evicted
    }

    fn drain(self) -> StagedUnitMap {
        std::mem::take(&mut *self.buffer.0.lock().expect("staged policy units poisoned"))
    }
}

/// The relational fold can release provisional products retained by earlier
/// bindings if it needs their headroom.
pub(crate) fn allow_pending_publication_eviction(budget: &ExecutionMemoryBudget) {
    if let Some(owner) =
        brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner::current()
    {
        let evictor: Arc<dyn MemoryPressureEvictor> =
            owner.with_pending::<PendingPolicyPublications, _>(|pending| pending.0.clone());
        budget.register_evictor(Arc::downgrade(&evictor));
    }
}

/// Everything one evaluation needs to reuse units instead of recomputing them.
///
/// Its presence is the whole condition: an evaluation that holds one has a
/// store to look units up in and a workspace to verify them against, and one
/// that does not executes exactly as it always has. There is no mode to set.
///
/// A full scan and the base half of a `--diff-base` run hold one too. Their
/// changed facts are the workspace against itself, which states that nothing
/// moved, so a unit computed on this same snapshot -- by an earlier scan of
/// this tree, or an earlier evaluation of this base -- has its name-index
/// reads proved by that empty set and every other read checked against the
/// workspace itself. A unit without name-index reads is verified wherever it
/// came from, and one with them from another snapshot is recomputed.
pub struct PolicyIncrementalContext<'a> {
    store: &'a Mutex<dyn PolicyUnitStore>,
    workspace: &'a WorkspaceAnalyzer,
    changed: &'a ChangedFacts,
    /// What moved between the head and itself, built from `changed` the first
    /// time a unit computed on the head asks. Unused when the two snapshots
    /// are one, because `changed` already says exactly that.
    head_unchanged: OnceLock<ChangedFacts>,
    /// Embedded-template files in the current workspace snapshot, computed at
    /// most once per request when a sliced query covers a template language.
    embedded_template_files: OnceLock<Option<Vec<brokk_bifrost_core::analyzer::ProjectFile>>>,
    snapshots: UnitSnapshots,
    inputs: WorkspaceUnitInputs,
    base: IncrementalBaseState,
    verdicts: ArtifactVerdictLog,
    runs: Mutex<Vec<PolicyIncrementalRun>>,
    unit_metrics: Mutex<HashMap<PolicyId, UnitPhaseMetrics>>,
    composition_searches: Mutex<HashMap<PolicyId, CompositionSearchMetrics>>,
    discarded_source_inventories:
        Mutex<HashMap<PolicyId, crate::finding::DiscardedSourceInventory>>,
    units: Mutex<Vec<(PolicyId, Vec<PolicyUnitKey>)>>,
    /// Workspace-total base widening can predict that slicing the head will
    /// widen too, so those policies can use their reference whole execution.
    base_workspace_widens: HashMap<PolicyId, WidenReason>,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct UnitPhaseMetrics {
    pub(crate) prefetch: Duration,
    pub(crate) verify: Duration,
    pub(crate) lookup_replay: Duration,
    pub(crate) recompute: Duration,
    pub(crate) lookups_replayed: u64,
}

impl<'a> PolicyIncrementalContext<'a> {
    pub fn new(
        store: &'a Mutex<dyn PolicyUnitStore>,
        workspace: &'a WorkspaceAnalyzer,
        changed: &'a ChangedFacts,
        inputs: WorkspaceUnitInputs,
        base: IncrementalBaseState,
        snapshots: UnitSnapshots,
    ) -> Self {
        debug_assert_eq!(
            workspace_snapshot(workspace),
            Some(snapshots.head),
            "a context publishes under the identity of the workspace it evaluates"
        );
        Self {
            store,
            workspace,
            changed,
            head_unchanged: OnceLock::new(),
            embedded_template_files: OnceLock::new(),
            snapshots,
            inputs,
            base,
            verdicts: ArtifactVerdictLog::default(),
            runs: Mutex::new(Vec::new()),
            unit_metrics: Mutex::new(HashMap::new()),
            composition_searches: Mutex::new(HashMap::new()),
            discarded_source_inventories: Mutex::new(HashMap::new()),
            units: Mutex::new(Vec::new()),
            base_workspace_widens: HashMap::new(),
        }
    }

    /// Carry only workspace-total widening from a base evaluated in this run.
    /// These two reasons depend on workspace totals, which base and head share
    /// up to the change; plan-only reasons fire before enumeration, while
    /// unit-content reasons can differ between base and head.
    ///
    /// This is a prediction, not an observation: a head that would have
    /// sliced (the change took it under the cap) is evaluated whole anyway.
    /// Whole evaluation is the reference answer, so a wrong prediction loses
    /// reuse, never correctness.
    pub(crate) fn embedded_template_files(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::IAnalyzer,
    ) -> Option<&[brokk_bifrost_core::analyzer::ProjectFile]> {
        self.embedded_template_files
            .get_or_init(|| {
                let files = brokk_bifrost_rql_api::structural::search::workspace_template_listing(
                    Some(self.workspace),
                    analyzer,
                )
                .ok()?;
                Some(
                    files
                        .iter()
                        .filter(|file| {
                            file.rel_path()
                                .extension()
                                .and_then(|ext| ext.to_str())
                                .is_some_and(|ext| {
                                    brokk_bifrost_core::analyzer::Language::ANALYZABLE
                                        .iter()
                                        .any(|language| {
                                            language.reference_only_sibling_extensions().iter().any(
                                                |embedding| ext.eq_ignore_ascii_case(embedding),
                                            )
                                        })
                                })
                        })
                        .cloned()
                        .collect(),
                )
            })
            .as_deref()
    }

    pub fn with_base_review(mut self, review: Option<&PolicyIncrementalReview>) -> Self {
        if let Some(review) =
            review.filter(|review| review.base() == IncrementalBaseState::Evaluated)
        {
            self.base_workspace_widens = review
                .policies()
                .iter()
                .filter_map(|run| match run.widen_reason {
                    Some(
                        reason @ (WidenReason::MergedLimitReached
                        | WidenReason::VerificationBudgetExceeded),
                    ) => Some((run.policy_id.clone(), reason)),
                    _ => None,
                })
                .collect();
        }
        self
    }

    pub fn base_workspace_widen(&self, policy_id: &PolicyId) -> Option<WidenReason> {
        self.base_workspace_widens.get(policy_id).copied()
    }

    /// The content identity of the workspace this context evaluates.
    pub const fn snapshot(&self) -> StableDigest {
        self.snapshots.head
    }

    /// The snapshots whose name-index answers a unit with `reads` holds, once
    /// this context computed it or verified it.
    ///
    /// The head always: it computed the unit, or verification proved the
    /// unit's answers equal the head's. The base too when none of its index
    /// probes names a name that moved between the base and the head, because
    /// then the head answered every one of them exactly as the base would:
    /// that is what the changed-name set states. Holding both is what serves
    /// both common flows. Several heads checked against one base verify the
    /// unit against their own difference from that base, and a chain of checks,
    /// each based on the previous head, verifies it against the difference
    /// from that head. A unit that probed a moved name holds only on this
    /// head. An incomplete changed-name set proves nothing about the base.
    pub fn publication_snapshots(&self, reads: &[ReadKey]) -> Vec<StableDigest> {
        let base_answers = self.snapshots.base != self.snapshots.head
            && self.changed.is_complete()
            && reads.iter().all(|read| match read {
                ReadKey::Index { family, key } => !self.changed.contains(*family, key),
                _ => true,
            });
        if base_answers {
            vec![self.snapshots.head, self.snapshots.base]
        } else {
            vec![self.snapshots.head]
        }
    }

    /// One snapshot of `unit_snapshots` this comparison is between, with what
    /// moved between it and this context's head, or `None` when the unit holds
    /// on neither.
    ///
    /// Only a name-index read depends on the answer: every other read is
    /// checked against the head itself. A name-index read is proved by the
    /// names that moved since a snapshot it holds on, so a unit that holds on
    /// the head is checked against nothing, one that holds on the base against
    /// what moved between the base and the head, and a unit from anywhere else
    /// cannot be checked at all. The head is preferred because it proves every
    /// index read without looking at any name.
    pub fn changed_since(
        &self,
        unit_snapshots: &[StableDigest],
    ) -> Option<(StableDigest, &ChangedFacts)> {
        if unit_snapshots.contains(&self.snapshots.head) {
            let changed = if self.snapshots.base == self.snapshots.head {
                self.changed
            } else {
                self.head_unchanged.get_or_init(|| self.changed.head_only())
            };
            Some((self.snapshots.head, changed))
        } else if unit_snapshots.contains(&self.snapshots.base) {
            Some((self.snapshots.base, self.changed))
        } else {
            None
        }
    }

    pub const fn store(&self) -> &'a Mutex<dyn PolicyUnitStore> {
        self.store
    }

    pub const fn workspace(&self) -> &'a WorkspaceAnalyzer {
        self.workspace
    }

    pub const fn changed(&self) -> &'a ChangedFacts {
        self.changed
    }

    pub const fn inputs(&self) -> WorkspaceUnitInputs {
        self.inputs
    }

    /// The reuse decisions this evaluation reached, in the typed vocabulary
    /// #2449 established.
    pub const fn verdicts(&self) -> &ArtifactVerdictLog {
        &self.verdicts
    }

    /// Record what one policy's evaluation did with its units.
    pub fn record_run(&self, run: PolicyIncrementalRun) {
        self.runs
            .lock()
            .expect("policy incremental runs mutex poisoned")
            .push(run);
    }

    pub(crate) fn record_composition_search(
        &self,
        policy_id: &PolicyId,
        compiled_sources: usize,
        frontier_sources: usize,
        findings: bool,
        incomplete: bool,
        errored: bool,
    ) {
        let mut searches = self
            .composition_searches
            .lock()
            .expect("composition search metrics mutex poisoned");
        let metrics = searches.entry(policy_id.clone()).or_default();
        metrics.searches_total += 1;
        metrics.searches_errored += u64::from(errored);
        metrics.frontier_bound_sources += frontier_sources as u64;
        if compiled_sources == 0 {
            metrics.zero_compiled_sources += 1;
            metrics.zero_compiled_errored += u64::from(errored);
            metrics.zero_compiled_with_frontier_sources += u64::from(frontier_sources != 0);
            metrics.zero_compiled_with_findings += u64::from(findings);
            metrics.zero_compiled_incomplete += u64::from(incomplete);
        }
    }

    pub(crate) fn record_discarded_source_inventory(
        &self,
        policy_id: &PolicyId,
        inventory: crate::finding::DiscardedSourceInventory,
    ) {
        self.discarded_source_inventories
            .lock()
            .expect("discarded inventory mutex poisoned")
            .insert(policy_id.clone(), inventory);
    }

    pub(crate) fn note_discarded_source_frontier(
        &self,
        policy_id: &PolicyId,
        selector: &str,
        file: &str,
        gaps: &[String],
    ) {
        let mut inventories = self
            .discarded_source_inventories
            .lock()
            .expect("discarded inventory mutex poisoned");
        if let Some(inventory) = inventories.get_mut(policy_id) {
            for entry in &mut inventory.lost_attributed {
                if entry.selector == selector && entry.attributed_file.as_deref() == Some(file) {
                    entry.frontier_entered_file = true;
                    entry.file_slice_reported_again |= gaps.contains(&entry.message);
                    brokk_bifrost_analysis::profiling::note_with(|| {
                        format!("taint.inventory.frontier_observation={entry:?}")
                    });
                }
            }
        }
    }

    pub(crate) fn has_run(&self, policy_id: &PolicyId) -> bool {
        self.runs
            .lock()
            .expect("policy incremental runs mutex poisoned")
            .iter()
            .any(|run| &run.policy_id == policy_id)
    }

    /// Add one sliced attempt's phase times and replay count to its policy.
    ///
    /// A policy can run more than one attempt (typestate keeps selector and
    /// root units apart), so the record is a sum.
    pub(crate) fn add_unit_metrics(&self, policy_id: &PolicyId, attempt: UnitPhaseMetrics) {
        let mut metrics = self
            .unit_metrics
            .lock()
            .expect("policy unit metrics mutex poisoned");
        let metrics = metrics.entry(policy_id.clone()).or_default();
        metrics.prefetch += attempt.prefetch;
        metrics.verify += attempt.verify;
        metrics.lookup_replay += attempt.lookup_replay;
        metrics.recompute += attempt.recompute;
        metrics.lookups_replayed += attempt.lookups_replayed;
    }

    pub(crate) fn unit_phase_metrics(&self, policy_id: &PolicyId) -> Option<UnitPhaseMetrics> {
        self.unit_metrics
            .lock()
            .expect("policy unit metrics mutex poisoned")
            .get(policy_id)
            .copied()
    }

    /// Publish every unit one policy's attempt staged, and record the unit
    /// list its product was merged from.
    ///
    /// Recorded only when every one of them is published, because a persisted
    /// evaluation names these as the work behind its findings and a partial
    /// list would name work that no policy did.
    pub(crate) fn commit_units(
        &self,
        policy_id: PolicyId,
        staged: StagedUnits,
        keys: Vec<PolicyUnitKey>,
    ) {
        let mut staged = staged.drain();
        let mut seen = HashSet::with_capacity(keys.len());
        let mut committed = Vec::with_capacity(staged.units.len());
        for key in &keys {
            assert!(
                seen.insert(key),
                "a complete unit-key set cannot contain duplicate keys"
            );
            if let Some(unit) = staged.units.remove(key) {
                committed.push(unit);
            }
        }
        assert!(
            staged.units.is_empty(),
            "every recomputed unit must be included in the complete unit-key set"
        );
        if let Some(owner) =
            brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner::current()
        {
            owner.with_pending::<PendingPolicyPublications, _>(|pending| {
                let mut pending = pending.0.0.lock().expect("pending publications poisoned");
                pending.units.extend(committed);
                if !staged.evicted {
                    pending.lists.push((policy_id, keys));
                }
            });
        } else {
            let lists = if staged.evicted {
                Vec::new()
            } else {
                vec![(policy_id, keys)]
            };
            self.publish_completed_units(committed, lists);
        }
    }

    pub(crate) fn commit_publishable_units(
        &self,
        staged: StagedUnits,
        seed_order: &[PolicyUnitKey],
    ) {
        let mut staged = staged.drain();
        let mut committed = Vec::new();
        for key in seed_order {
            if let Some(unit) = staged.units.remove(key) {
                committed.push(unit);
            }
        }
        assert!(
            staged.units.is_empty(),
            "every staged unit belongs to the attempt's seed order"
        );
        if let Some(owner) =
            brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner::current()
        {
            owner.with_pending::<PendingPolicyPublications, _>(|pending| {
                pending
                    .0
                    .0
                    .lock()
                    .expect("pending publications poisoned")
                    .units
                    .extend(committed)
            });
        } else {
            self.publish_completed_units(committed, Vec::new());
        }
    }

    pub(crate) fn complete_policy_publications(
        &self,
        owner: &brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner,
    ) {
        let pending = owner.with_pending::<PendingPolicyPublications, _>(|pending| {
            std::mem::take(&mut *pending.0.0.lock().expect("pending publications poisoned"))
        });
        if owner.errors().is_empty() {
            self.publish_completed_units(pending.units, pending.lists);
        }
    }

    fn publish_completed_units(
        &self,
        units: Vec<StagedUnit>,
        lists: Vec<(PolicyId, Vec<PolicyUnitKey>)>,
    ) {
        let mut store = self.store.lock().expect("policy-unit store mutex poisoned");
        for StagedUnit { unit, _reservation } in units {
            drop(_reservation);
            store.publish(unit);
        }
        self.units
            .lock()
            .expect("policy incremental units mutex poisoned")
            .extend(lists);
    }

    /// The units each policy's product was merged from, in policy order.
    pub fn published_units(&self) -> Vec<(PolicyId, Vec<PolicyUnitKey>)> {
        self.units
            .lock()
            .expect("policy incremental units mutex poisoned")
            .clone()
    }

    /// The review of everything this evaluation reused, in policy order.
    pub fn review(&self) -> PolicyIncrementalReview {
        // The replay count is joined here rather than when a run is recorded:
        // a sliced attempt reports its metrics when its reuse state drops,
        // which can be after the policy recorded its run.
        let metrics = self
            .unit_metrics
            .lock()
            .expect("policy unit metrics mutex poisoned");
        let searches = self
            .composition_searches
            .lock()
            .expect("composition search metrics mutex poisoned");
        let inventories = self
            .discarded_source_inventories
            .lock()
            .expect("discarded inventory mutex poisoned");
        let policies = self
            .runs
            .lock()
            .expect("policy incremental runs mutex poisoned")
            .iter()
            .map(|run| PolicyIncrementalRun {
                lookups_replayed: metrics
                    .get(&run.policy_id)
                    .map_or(0, |metrics| metrics.lookups_replayed),
                composition_searches: searches.get(&run.policy_id).copied().unwrap_or_default(),
                discarded_source_inventory: inventories.get(&run.policy_id).cloned().map(Box::new),
                ..run.clone()
            })
            .collect();
        PolicyIncrementalReview::new(self.base, policies)
    }
}

/// Exercise the production capture/publication boundary with a supplied read.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn capture_and_store_policy_unit_for_test<T>(
    store: Arc<AnalyzerStore>,
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    label: &str,
    read: impl FnOnce() -> T,
) -> (T, usize) {
    let (answer, reads, _, _) = crate::unit_execution::recompute_unit_judged(
        analyzer,
        None,
        || label.to_owned(),
        || {
            (
                read(),
                brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            )
        },
    );
    let mut storage = PersistedPolicyUnitStore::new(store);
    if let Some(reads) = reads {
        let digest = StableDigest::sha256(label);
        let key = PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&digest.to_string())
                .expect("digest is canonical"),
            family: PolicyAnalysisType::Match,
            partition: UnitPartition::Operand { question: digest },
            configuration: digest,
            models: digest,
            epoch: digest,
        };
        storage.publish(PolicyUnit::new(
            key,
            None,
            PolicyUnitProduct::Prefix(
                encode_with_shapes(&label, &[], &[]).expect("JSON policy product"),
                0,
            ),
            reads,
            BudgetMode::Exhaustive,
            vec![digest],
        ));
    }
    (answer, storage.flush().expect("policy unit storage"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[hardwon(
        "#21670: real intersect and reachability prefixes must have stable telemetry envelopes"
    )]
    fn real_prefix_codecs_preserve_product_read_bounds() {
        use brokk_bifrost_rql_api::query::CodeQuery;
        use brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits;
        use brokk_bifrost_rql_api::structural::search::scope::CodeQueryExecutionScope;
        use brokk_bifrost_rql_api::structural::search::{
            execute_call_reachability_source, execute_intersect_prefix,
        };
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "app.rs",
                "fn entry() {}
",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let files = workspace.analyzer().analyzed_files();
        assert_eq!(files.len(), 1);
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::default();
        let query = CodeQuery::from_json(&serde_json::json!({"schema_version": 1, "intersect": [{"match": {"kind": "function"}}, {"match": {"kind": "function"}}], "limit": 500, "result_detail": "full"})).unwrap();
        let mut prefix = execute_intersect_prefix(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        );
        let encode_intersect =
            |prefix: &brokk_bifrost_rql_api::structural::search::IntersectPrefixProduct| {
                encode_with_shapes(
                    &prefix.encode_product_json(&query.plan).unwrap(),
                    &[compact_json_shape(&prefix.work).unwrap()],
                    &[max_code_query_execution_work_shape()],
                )
                .unwrap()
            };
        prefix.work = Default::default();
        let a = encode_intersect(&prefix);
        prefix.work = max_code_query_execution_work_value();
        let b = encode_intersect(&prefix);
        assert_eq!(a.product_read_bytes, b.product_read_bytes);
        for item in [a, b] {
            assert_eq!(item.json.capacity(), item.json.len());
            assert!(item.json.len() <= item.product_read_bytes);
        }
        let query = CodeQuery::from_sexp("(enclosing-decl (language rust (function)))").unwrap();
        let mut source = execute_call_reachability_source(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        );
        let encode_source =
            |source: &brokk_bifrost_rql_api::structural::search::CallReachabilitySourceProduct| {
                encode_with_shapes(
                    &source.encode(&query.plan).unwrap(),
                    &[compact_json_shape(&source.result.work).unwrap()],
                    &[max_code_query_execution_work_shape()],
                )
                .unwrap()
            };
        source.result.work = Default::default();
        let a = encode_source(&source);
        source.result.work = max_code_query_execution_work_value();
        let b = encode_source(&source);
        assert_eq!(a.product_read_bytes, b.product_read_bytes);
        for item in [a, b] {
            assert_eq!(item.json.capacity(), item.json.len());
            assert!(item.json.len() <= item.product_read_bytes);
        }
    }

    #[test]
    #[hardwon("#21670: physical work width changed read-through under shared request pressure")]
    fn telemetry_width_preserves_read_through_under_shared_pressure() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("lib.py", "pass")
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let sqlite = Arc::clone(workspace.store().unwrap());
        let digest = StableDigest::sha256("pressure-parity");
        let blob = ChangedFacts::between(&workspace, &workspace)
            .head_blob(Language::Python, "lib.py")
            .unwrap();
        let key = |name: &str| PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&format!("{:064x}", 1)).unwrap(),
            family: PolicyAnalysisType::Match,
            partition: UnitPartition::Seed {
                language: Language::Python,
                rel_path: format!("{name}.py").into(),
                blob,
            },
            configuration: digest,
            models: digest,
            epoch: digest,
        };
        let keys = [key("cold"), key("warm")];
        let mut populated = max_code_query_execution_work_value();
        populated.semantic.source_bytes = 1_842_999;
        let work = [CodeQueryExecutionWork::default(), populated];
        let rows = work.map(|work| UnitExecutionResult {
            gap_sites: Default::default(),
            except_left_complete_empty: None,
            rows: Vec::new(),
            work,
            budgeted_work: Default::default(),
            completion: CodeQueryCompletion::Complete,
            gap_receipt: brokk_bifrost_rql_api::GapReceipt::NoGap,
            depth_bound_status: None,
            depth_answers: Vec::new(),
            diagnostics: Vec::new(),
            truncated: false,
            reuse: Default::default(),
            memory_reservation: None,
        });
        let stored = std::array::from_fn::<_, 2, _>(|index| {
            unit_row(&PolicyUnit::new(
                keys[index].clone(),
                Some(ParseVariant::Empty),
                PolicyUnitProduct::Rows(rows[index].clone()),
                Vec::new(),
                BudgetMode::Exhaustive,
                vec![digest],
            ))
            .unwrap()
        });
        assert_eq!(stored[0].product_read_bytes, stored[1].product_read_bytes);
        sqlite.publish_policy_units(stored.to_vec()).unwrap();
        let lengths =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(sqlite.as_ref())
                .conn
                .execute_fixture(
                    |conn| -> brokk_bifrost_analysis::analyzer::store::Result<Vec<i64>> {
                        let mut query = conn.prepare(
                            "SELECT length(product) FROM policy_units ORDER BY length(product)",
                        )?;
                        Ok(query
                            .query_map([], |row| row.get(0))?
                            .collect::<Result<Vec<_>, _>>()?)
                    },
                )
                .unwrap();
        assert_eq!(lengths.len(), 2);
        assert_ne!(lengths[0], lengths[1]);
        let row_keys = keys.each_ref().map(row_key);
        let min = |key: &PolicyUnitRowKey| {
            let fits = |n| {
                sqlite
                    .policy_units_for_keys_with_limits(std::slice::from_ref(key), None, Some(n))
                    .unwrap()
                    .0[0]
                    .is_some()
            };
            let (mut low, mut high) = (0, 1usize);
            while !fits(high) {
                high *= 2;
            }
            while low + 1 < high {
                let mid = low + (high - low) / 2;
                if fits(mid) {
                    high = mid;
                } else {
                    low = mid;
                }
            }
            high
        };
        let minimum = min(&row_keys[0]);
        assert_eq!(minimum, min(&row_keys[1]));
        let midpoint = usize::try_from((lengths[0] + lengths[1]) / 2).unwrap();
        for headroom in [minimum - 1, minimum, midpoint] {
            let decide = |index: usize| {
                let capacity = minimum * 4;
                let request = RequestMemoryBudget::new(capacity);
                let live = ExecutionMemoryBudget::new(capacity, Some(request.clone()));
                let pressure = live.try_reserve(capacity - headroom).unwrap();
                let mut reader = PersistedPolicyUnitStore::with_request_budget(
                    Arc::clone(&sqlite),
                    Some(request),
                );
                reader
                    .prefetch(
                        std::slice::from_ref(&keys[index]),
                        &PolicyBudget::default(),
                        None,
                    )
                    .unwrap();
                let read_through = reader.buffers.0.lock().unwrap().read_through;
                let during = reader
                    .load(&keys[index], &PolicyBudget::default(), &live, None)
                    .unwrap()
                    .is_some();
                let optional = live
                    .try_reserve_optional(policy_unit_row_bytes(&stored[index]))
                    .is_ok();
                drop(pressure);
                let after = reader
                    .load(&keys[index], &PolicyBudget::default(), &live, None)
                    .unwrap()
                    .is_some();
                reader
                    .prefetch(
                        std::slice::from_ref(&keys[index]),
                        &PolicyBudget::default(),
                        None,
                    )
                    .unwrap();
                assert!(
                    reader
                        .buffers
                        .0
                        .lock()
                        .unwrap()
                        .loaded
                        .contains_key(&keys[index])
                );
                let full_pressure = live.try_reserve(capacity).unwrap();
                assert!(
                    reader.buffers.0.lock().unwrap().loaded.is_empty(),
                    "pressure must evict the buffered unit"
                );
                let evicted = reader
                    .load(&keys[index], &PolicyBudget::default(), &live, None)
                    .unwrap()
                    .is_none();
                drop(full_pressure);
                let restored = reader
                    .load(&keys[index], &PolicyBudget::default(), &live, None)
                    .unwrap()
                    .is_some();
                (read_through, during, optional, after, evicted, restored)
            };
            let first = decide(0);
            assert_eq!(first, decide(1), "headroom={headroom}");
            assert!(
                first.3,
                "read-through must succeed after pressure is released"
            );
            assert!(
                first.4 && first.5,
                "evicted product must refuse under pressure and reload after release"
            );
            if headroom < minimum {
                assert!(
                    first.0 && !first.1,
                    "prefetch must truncate and read-through must refuse: {first:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#21670: unit byte admission must not depend on physical telemetry")]
    fn product_read_envelopes_are_invariant_across_work_shapes() {
        let rows = |work| UnitExecutionResult {
            gap_sites: Default::default(),
            except_left_complete_empty: None,
            rows: Vec::new(),
            work,
            budgeted_work: Default::default(),
            completion: CodeQueryCompletion::Complete,
            gap_receipt: brokk_bifrost_rql_api::GapReceipt::NoGap,
            depth_bound_status: None,
            depth_answers: Vec::new(),
            diagnostics: Vec::new(),
            truncated: false,
            reuse: Default::default(),
            memory_reservation: None,
        };
        let digest = StableDigest::sha256(b"product-envelope");
        let key = PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&format!("{:064x}", 1)).unwrap(),
            family: PolicyAnalysisType::Match,
            partition: UnitPartition::Whole,
            configuration: digest,
            models: digest,
            epoch: digest,
        };
        let make = |product| {
            unit_row(&PolicyUnit::new(
                key.clone(),
                None,
                product,
                Vec::new(),
                BudgetMode::Exhaustive,
                vec![digest],
            ))
            .unwrap()
        };
        let work = max_code_query_execution_work_value();
        let pairs = [
            (
                PolicyUnitProduct::Rows(rows(Default::default())),
                PolicyUnitProduct::Rows(rows(work)),
            ),
            (
                PolicyUnitProduct::AssertFile(AssertFileProduct {
                    gap_sites: Default::default(),
                    gap_receipt: brokk_bifrost_rql_api::GapReceipt::NoGap,
                    memory_budget_refused: false,
                    retention: AssertFileRetention::None,
                    findings: Vec::new(),
                    unconcluded: Vec::new(),
                    row_completions: Vec::new(),
                    diagnostics: Vec::new(),
                    work: Default::default(),
                }),
                PolicyUnitProduct::AssertFile(AssertFileProduct {
                    gap_sites: Default::default(),
                    gap_receipt: brokk_bifrost_rql_api::GapReceipt::NoGap,
                    memory_budget_refused: false,
                    retention: AssertFileRetention::None,
                    findings: Vec::new(),
                    unconcluded: Vec::new(),
                    row_completions: Vec::new(),
                    diagnostics: Vec::new(),
                    work,
                }),
            ),
            (
                PolicyUnitProduct::Root(RootProduct {
                    gap_receipt: brokk_bifrost_rql_api::GapReceipt::NoGap,
                    findings: Vec::new(),
                    gaps: Vec::new(),
                    work: Default::default(),
                }),
                PolicyUnitProduct::Root(RootProduct {
                    gap_receipt: brokk_bifrost_rql_api::GapReceipt::NoGap,
                    findings: Vec::new(),
                    gaps: Vec::new(),
                    work: max_root_work_value(),
                }),
            ),
            (
                PolicyUnitProduct::Selector(Box::new(SelectorProduct {
                    rows: rows(Default::default()),
                    sites: Vec::new(),
                    semantic: Default::default(),
                    materialized_files: 0,
                    traversal_steps: 0,
                })),
                PolicyUnitProduct::Selector(Box::new(SelectorProduct {
                    rows: rows(work),
                    sites: Vec::new(),
                    semantic: max_semantic_budget_replay_value(),
                    materialized_files: u64::MAX,
                    traversal_steps: u64::MAX,
                })),
            ),
        ];
        for (a, b) in pairs {
            let a = make(a);
            let b = make(b);
            assert_eq!(a.product_read_bytes, b.product_read_bytes);
            for row in [a, b] {
                assert_eq!(row.product.capacity(), row.product.len());
                assert!(row.product.len() <= row.product_read_bytes);
            }
        }
        for work in [
            CodeQueryExecutionWork::default(),
            max_code_query_execution_work_value(),
        ] {
            let encoded = serialize_policy_unit_rows(&rows(work)).unwrap();
            assert_eq!(
                encoded.product_read_bytes,
                serialize_policy_unit_rows(&rows(Default::default()))
                    .unwrap()
                    .product_read_bytes
            );
            assert_eq!(encoded.json.capacity(), encoded.json.len());
        }
        let mut oversized = String::with_capacity(4096);
        oversized.push_str("{}");
        let encoded = EncodedUnitProduct::raw_for_test(oversized);
        assert_eq!(encoded.json.capacity(), encoded.json.len());
        assert!(encoded.json.len() <= encoded.product_read_bytes);
    }

    #[test]
    fn assertion_file_product_round_trips_gap_observations() {
        use brokk_bifrost_rql_api::structural::results::{
            CodeQueryDiagnosticCode, GapSite, GapSiteAccumulator,
        };
        let mut sites = GapSiteAccumulator::default();
        sites.record(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Some(GapSite::run("provider stopped")),
        );
        let product = AssertFileProduct {
            gap_sites: sites.clone(),
            gap_receipt: brokk_bifrost_rql_api::GapReceipt::Gap(
                brokk_bifrost_rql_api::GapAttribution::Unknown,
            ),
            memory_budget_refused: false,
            retention: AssertFileRetention::None,
            findings: Vec::new(),
            unconcluded: vec![PolicyIncompleteReason::PartialDiscovery],
            row_completions: Vec::new(),
            diagnostics: Vec::new(),
            work: Default::default(),
        };
        let json = serde_json::to_string(&product).unwrap();
        let mut deserializer = serde_json::Deserializer::from_str(&json);
        let restored = AssertFileProductSeed::new(&PolicyBudget::default())
            .deserialize(&mut deserializer)
            .unwrap();
        assert_eq!(restored.gap_sites, sites);
    }

    fn load_unit(
        store: &mut PersistedPolicyUnitStore,
        key: &PolicyUnitKey,
    ) -> Result<Option<PolicyUnit>, PolicyUnitStoreError> {
        store.load(
            key,
            &PolicyBudget::default(),
            &ExecutionMemoryBudget::unlimited(),
            None,
        )
    }

    use crate::retained::RetainedSize;
    use brokk_bifrost_analysis::analyzer::IndexFamily;
    use brokk_bifrost_analysis::{AnalyzerConfig, FilesystemProject};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn value_key_substrate_change_misses_pre_token_persisted_unit() {
        let tokens = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/levers/policy-substrate.tokens"
        ));
        const VALUE_JOIN_TOKEN: &str = "13942-pr2-value-join-keys";
        assert_eq!(
            tokens
                .lines()
                .filter(|line| line.trim() == VALUE_JOIN_TOKEN)
                .count(),
            1
        );
        let without_token = tokens
            .lines()
            .filter(|line| line.trim() != VALUE_JOIN_TOKEN)
            .collect::<Vec<_>>()
            .join("\n");
        let previous_substrate = substrate_identity(
            LeverTokens::parse(&without_token)
                .unwrap()
                .identity(POLICY_SUBSTRATE_LEVER_NAME),
        );
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("app.py", "pass\n")
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let sqlite = Arc::clone(workspace.store().unwrap());
        let digest = StableDigest::sha256("value-join-pre-token");
        let previous = PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&format!("{:064x}", 2)).unwrap(),
            family: PolicyAnalysisType::Match,
            partition: UnitPartition::Operand { question: digest },
            configuration: digest,
            models: digest,
            epoch: StableDigest::sha256(format!(
                "{previous_substrate}\u{1}{}\u{1}{digest}",
                analysis_epoch_digest()
            )),
        };
        let current = PolicyUnitKey {
            epoch: policy_substrate_epoch(digest),
            ..previous.clone()
        };
        let mut writer = PersistedPolicyUnitStore::new(Arc::clone(&sqlite));
        writer.publish(PolicyUnit::new(
            previous.clone(),
            None,
            PolicyUnitProduct::Prefix(EncodedUnitProduct::raw_for_test("null".into()), 0),
            Vec::new(),
            BudgetMode::Exhaustive,
            vec![digest],
        ));
        assert_eq!(writer.flush().unwrap(), 1);
        let mut old_reader = PersistedPolicyUnitStore::new(Arc::clone(&sqlite));
        old_reader
            .prefetch(
                std::slice::from_ref(&previous),
                &PolicyBudget::default(),
                None,
            )
            .unwrap();
        assert!(load_unit(&mut old_reader, &previous).unwrap().is_some());
        let mut new_reader = PersistedPolicyUnitStore::new(sqlite);
        new_reader
            .prefetch(
                std::slice::from_ref(&current),
                &PolicyBudget::default(),
                None,
            )
            .unwrap();
        assert!(load_unit(&mut new_reader, &current).unwrap().is_none());
    }

    #[test]
    #[hardwon("#16204: an older cached gap receipt must be recomputed, not fail the run")]
    fn retained_query_unit_with_legacy_receipt_is_a_miss() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("app.py", "pass\n")
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let sqlite = Arc::clone(workspace.store().unwrap());
        let blob = ChangedFacts::between(&workspace, &workspace)
            .head_blob(Language::Python, "app.py")
            .unwrap();
        let seed_parse_variant = workspace
            .analyzer()
            .selected_parse_variant(&fixture.file("app.py"))
            .expect("the fixture's seed has a selected parse variant");
        let digest = StableDigest::sha256("legacy receipt");
        let key = |index| PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&format!("{index:064x}")).unwrap(),
            family: PolicyAnalysisType::Assertion,
            partition: UnitPartition::Seed {
                language: Language::Python,
                rel_path: "app.py".into(),
                blob,
            },
            configuration: digest,
            models: digest,
            epoch: digest,
        };
        let keys = [key(1), key(2), key(3), key(4)];
        let make = |key: &PolicyUnitKey| {
            PolicyUnit::new(
                key.clone(),
                Some(seed_parse_variant),
                PolicyUnitProduct::Rows(UnitExecutionResult {
                    gap_sites: Default::default(),
                    except_left_complete_empty: None,
                    rows: Vec::new(),
                    work: Default::default(),
                    budgeted_work: Default::default(),
                    completion: CodeQueryCompletion::Complete,
                    gap_receipt: brokk_bifrost_rql_api::GapReceipt::NoGap,
                    depth_bound_status: None,
                    depth_answers: Vec::new(),
                    diagnostics: Vec::new(),
                    truncated: false,
                    reuse: Default::default(),
                    memory_reservation: None,
                }),
                Vec::new(),
                BudgetMode::Exhaustive,
                vec![digest],
            )
        };
        let mut products = keys
            .iter()
            .map(|key| unit_row(&make(key)).unwrap())
            .collect::<Vec<_>>();
        for (index, version) in [(0, 2), (2, 99)] {
            let mut json: serde_json::Value =
                serde_json::from_str(&products[index].product).unwrap();
            json["gap_receipt"]["version"] = version.into();
            products[index].product = serde_json::to_string(&json).unwrap();
        }
        let mut malformed: serde_json::Value = serde_json::from_str(&products[3].product).unwrap();
        malformed["gap_receipt"] = serde_json::Value::Null;
        products[3].product = serde_json::to_string(&malformed).unwrap();
        // Each key names a different policy. Publish and look up each in its
        // own policy scope, as a normal evaluation does.
        for product in products {
            assert_eq!(sqlite.publish_policy_units(vec![product]).unwrap(), 1);
        }
        for (index, key) in keys.iter().enumerate() {
            let mut retained = PersistedPolicyUnitStore::new(Arc::clone(&sqlite));
            retained
                .prefetch(std::slice::from_ref(key), &PolicyBudget::default(), None)
                .unwrap();
            match index {
                0 | 2 => assert!(load_unit(&mut retained, key).unwrap().is_none()),
                1 => assert!(load_unit(&mut retained, key).unwrap().is_some()),
                3 => assert!(load_unit(&mut retained, key).is_err()),
                _ => unreachable!("the fixture has four policies"),
            }
            if index == 0 {
                retained.publish(make(key));
                assert_eq!(retained.flush().unwrap(), 1);
                let mut reopened = PersistedPolicyUnitStore::new(Arc::clone(&sqlite));
                reopened
                    .prefetch(std::slice::from_ref(key), &PolicyBudget::default(), None)
                    .unwrap();
                assert!(load_unit(&mut reopened, key).unwrap().is_some());
            }
        }
    }

    #[test]
    #[hardwon("#15246: a warm relational binding must preserve file and family capability origins")]
    fn persisted_row_unit_replays_diagnostic_origins() {
        use brokk_bifrost_rql::structural::{DiagnosticLanguageFamily, DiagnosticOriginPaths};

        let digest = StableDigest::sha256("relational origins");
        let key = PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&digest.to_string()).unwrap(),
            family: PolicyAnalysisType::Assertion,
            partition: UnitPartition::Whole,
            configuration: digest,
            models: digest,
            epoch: digest,
        };
        let diagnostic: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
            "incompleteness": "content",
            "code": "recovered_syntax_incomplete",
            "impact": "incomplete",
            "language": "go",
            "message": "test origin"
        }))
        .unwrap();
        let origins = [
            DiagnosticOriginPaths::single_portable_path("foreign.py"),
            DiagnosticOriginPaths::LanguageFamily(DiagnosticLanguageFamily::Go),
            DiagnosticOriginPaths::Global,
        ];
        let diagnostics = origins
            .iter()
            .map(|origin| {
                let mut diagnostic = diagnostic.clone();
                diagnostic.set_origin_paths(origin.clone());
                diagnostic
            })
            .collect();
        let rows = UnitExecutionResult {
            gap_sites: Default::default(),
            except_left_complete_empty: None,
            rows: Vec::new(),
            diagnostics,
            work: Default::default(),
            budgeted_work: Default::default(),
            gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::Gap(
                brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
            ),
            completion: CodeQueryCompletion::Incomplete {
                codes: vec![brokk_bifrost_rql::CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
            },
            depth_bound_status: None,
            depth_answers: Vec::new(),
            reuse: Default::default(),
            truncated: false,
            memory_reservation: None,
        };
        let mut stored = unit_row(&PolicyUnit::new(
            key,
            None,
            PolicyUnitProduct::Rows(rows.clone()),
            Vec::new(),
            BudgetMode::Exhaustive,
            vec![digest],
        ))
        .unwrap();
        let replayed = product_of_row(&stored, &PolicyBudget::default())
            .unwrap()
            .into_rows()
            .unwrap();
        assert_eq!(
            replayed
                .diagnostics
                .iter()
                .map(CodeQueryDiagnostic::origin_paths)
                .collect::<Vec<_>>(),
            origins.iter().collect::<Vec<_>>(),
        );
        // The RQL wire format is unchanged, and old policy products read as
        // Global until the current policy epoch publishes new products.
        stored.product = serde_json::to_string(&rows).unwrap();
        let legacy = product_of_row(&stored, &PolicyBudget::default())
            .unwrap()
            .into_rows()
            .unwrap();
        assert!(
            legacy
                .diagnostics
                .iter()
                .all(|diagnostic| { diagnostic.origin_paths() == &DiagnosticOriginPaths::Global })
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12272: selected proofs kept declaration sources outside the request's resident-source budget"
    )]
    fn selected_proof_source_residency() {
        use brokk_bifrost_analysis::analyzer::languages::{
            SelectedCallResultOwnership as Ownership, language_support,
        };
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, ProcedureKind, SemanticBudget, SemanticBudgetDimension,
            SemanticRequest,
        };
        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
        use brokk_bifrost_core::analyzer::model::Language;
        use std::sync::Arc;

        let source =
            "struct Resource { payload: &'static mut u8 } fn selected() -> Resource { panic!() }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"source_residency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        let support = language_support(Language::Rust).unwrap();
        let cancellation = CancellationToken::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("src/lib.rs"),
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.kind() == ProcedureKind::Function)
            .unwrap();
        let procedure = artifact.procedure_handle(procedure.id()).unwrap();
        {
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            for (source_bytes, expected) in [
                (source.len(), Ownership::Unknown),
                (source.len() * 3, Ownership::Move),
            ] {
                let mut limits = SemanticBudget::default().limits();
                limits.source_bytes = source_bytes;
                let mut budget = SemanticBudget::new(limits).unwrap();
                // An already retained containing source leaves less room than the
                // selected declaration needs, despite the per-file cap allowing it.
                let containing_source = Arc::new(());
                budget.hold_source(&containing_source, 1).unwrap();
                let starting_residency = budget.resident();
                let mut request = SemanticRequest::new(&mut budget, &cancellation);
                assert_eq!(
                    support
                        .ownership_class_of_call_result(&workspace, &procedure, &mut request)
                        .unwrap(),
                    expected
                );
                if expected == Ownership::Unknown {
                    assert!(
                        request.stop_observed(),
                        "refusal must leave the proof incomplete"
                    );
                    assert_eq!(
                        request.budget.first_refusal().unwrap().exceeded.dimension(),
                        SemanticBudgetDimension::SourceBytes
                    );
                } else {
                    assert!(!request.stop_observed());
                    assert!(request.budget.first_refusal().is_none());
                }
                assert_eq!(request.budget.resident(), starting_residency);
            }
        }

        // This old complete row records only the containing source's byte,
        // omitting the selected declaration hold that now exceeds this cap.
        let registry = crate::test_support::registry_with_policy(
            "test:source-residency",
            r#"(policy :id "test.source-residency" :name "Residency" :message "Matched"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language rust (function)))))"#,
            "selected-proof source residency",
        );
        let policy = registry.policies().next().unwrap();
        let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
        let old_key = inputs
            .with_previous_epoch(&workspace, None)
            .unit_key(policy, UnitPartition::Whole);
        let current_key = inputs.unit_key(policy, UnitPartition::Whole);
        let mut old_work = CodeQueryExecutionWork::default();
        old_work.semantic.resident_peaks.source_bytes = 1;
        let old = PolicyUnit::new(
            old_key.clone(),
            None,
            PolicyUnitProduct::Rows(UnitExecutionResult {
                gap_sites: Default::default(),
                memory_reservation: None,
                except_left_complete_empty: None,
                rows: Vec::new(),
                work: old_work,
                budgeted_work: Default::default(),
                gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                completion: CodeQueryCompletion::Complete,
                depth_bound_status: None,
                depth_answers: Vec::new(),
                diagnostics: Vec::new(),
                truncated: false,
                reuse: Default::default(),
            }),
            Vec::new(),
            BudgetMode::Exhaustive,
            vec![workspace_snapshot(&workspace).unwrap()],
        );
        let store = Arc::clone(workspace.store().unwrap());
        assert_eq!(
            store
                .publish_policy_units(vec![unit_row(&old).unwrap()])
                .unwrap(),
            1
        );
        let mut retained = PersistedPolicyUnitStore::new(store);
        retained
            .prefetch(
                std::slice::from_ref(&old_key),
                &PolicyBudget::default(),
                None,
            )
            .unwrap();
        retained
            .prefetch(
                std::slice::from_ref(&current_key),
                &PolicyBudget::default(),
                None,
            )
            .unwrap();
        assert!(
            load_unit(&mut retained, &old_key).unwrap().is_some(),
            "the old complete receipt must actually be stored"
        );
        assert!(
            load_unit(&mut retained, &current_key).unwrap().is_none(),
            "old source census must not serve the new epoch as complete"
        );

        let prove = |workspace: &WorkspaceAnalyzer| {
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            let mut limits = SemanticBudget::default().limits();
            limits.source_bytes = source.len();
            let mut budget = SemanticBudget::new(limits).unwrap();
            let containing_source = Arc::new(());
            budget.hold_source(&containing_source, 1).unwrap();
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            let answer = support
                .ownership_class_of_call_result(workspace, &procedure, &mut request)
                .unwrap();
            (
                answer,
                request
                    .budget
                    .first_refusal()
                    .map(|refusal| refusal.exceeded.dimension()),
            )
        };
        let warm = prove(&workspace);
        let fresh = project.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            warm,
            (
                Ownership::Unknown,
                Some(SemanticBudgetDimension::SourceBytes)
            )
        );
        assert_eq!(
            warm,
            prove(&fresh),
            "stored old census must agree with a fresh bounded proof"
        );
    }

    #[test]
    #[hardwon("#11321: missing cached diagnostic provenance manufactured a Provider cause")]
    fn missing_cached_diagnostic_provenance_is_a_miss() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::TypeScript)
            .file("lib.ts", "function target() {}\n")
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).expect("project")),
            AnalyzerConfig::default(),
        )
        .expect("persisted workspace");
        let store = Arc::clone(workspace.store().expect("SQLite store"));
        let blob = ChangedFacts::between(&workspace, &workspace)
            .head_blob(Language::TypeScript, "lib.ts")
            .expect("parsed fixture blob");
        let digest = StableDigest::sha256(b"diagnostic provenance");
        let key = |index: u8| PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&format!("{:064x}", 1))
                .expect("stored policy hash"),
            family: PolicyAnalysisType::Assertion,
            partition: UnitPartition::AssertFile {
                language: Language::TypeScript,
                rel_path: "lib.ts".into(),
                blob,
                subjects: StableDigest::sha256([index]),
            },
            configuration: digest,
            models: digest,
            epoch: policy_substrate_epoch(digest),
        };
        let keys = [key(1), key(2), key(3)];
        let diagnostic: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
            "incompleteness": "configured_cap",
            "code": "semantic_analysis_partial",
            "impact": "incomplete",
            "language": "typescript",
            "message": "deterministic gap"
        }))
        .expect("producer diagnostic");
        assert!(!diagnostic.has_non_utf8_refusal);
        let mut rows = keys
            .iter()
            .map(|key| {
                unit_row(&PolicyUnit::new(
                    key.clone(),
                    Some(ParseVariant::Empty),
                    PolicyUnitProduct::AssertFile(AssertFileProduct {
                        gap_sites: Default::default(),
                        gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::Gap(
                            brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
                        ),
                        memory_budget_refused: false,
                        retention: AssertFileRetention::None,
                        findings: Vec::new(),
                        unconcluded: Vec::new(),
                        row_completions: Vec::new(),
                        diagnostics: vec![diagnostic.clone()],
                        work: Default::default(),
                    }),
                    Vec::new(),
                    BudgetMode::Exhaustive,
                    vec![digest],
                ))
                .expect("unit row")
            })
            .collect::<Vec<_>>();
        let mut old: serde_json::Value = serde_json::from_str(&rows[0].product).unwrap();
        old["diagnostics"][0]
            .as_object_mut()
            .unwrap()
            .remove("incompleteness");
        rows[0].product = serde_json::to_string(&old).unwrap();
        let mut invalid: serde_json::Value = serde_json::from_str(&rows[2].product).unwrap();
        invalid["diagnostics"][0]["incompleteness"] = serde_json::json!("invalid cause");
        invalid["diagnostics"]
            .as_array_mut()
            .unwrap()
            .push(old["diagnostics"][0].clone());
        rows[2].product = serde_json::to_string(&invalid).unwrap();
        store.publish_policy_units(rows).expect("persist test rows");
        let mut retained = PersistedPolicyUnitStore::new(store);
        retained
            .prefetch(&keys[..2], &PolicyBudget::default(), None)
            .expect("incompatible row is a miss");
        assert!(load_unit(&mut retained, &keys[0]).unwrap().is_none());
        retained
            .prefetch(&keys[2..], &PolicyBudget::default(), None)
            .unwrap();
        assert!(
            load_unit(&mut retained, &keys[2]).is_err(),
            "a present but invalid cause is corruption, never an upgrade miss"
        );
        let PolicyUnitProduct::AssertFile(product) = &load_unit(&mut retained, &keys[1])
            .unwrap()
            .expect("current row")
            .product
        else {
            panic!("assert product");
        };
        assert_eq!(
            product.diagnostics[0].incompleteness,
            brokk_bifrost_rql_api::structural::results::Incompleteness::ConfiguredCap
        );
    }

    #[test]
    #[hardwon("#15280: batch unit buffers could consume all live policy headroom")]
    fn live_policy_pressure_evicts_loaded_before_pending_units() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("lib.py", "pass")
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let sqlite = Arc::clone(workspace.store().unwrap());
        let digest = StableDigest::sha256("pressure");
        let key = |contents| PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&format!("{:064x}", 1)).unwrap(),
            family: PolicyAnalysisType::Match,
            partition: UnitPartition::Operand {
                question: StableDigest::sha256(contents),
            },
            configuration: digest,
            models: digest,
            epoch: digest,
        };
        let existing = key("existing");
        let pending = key("pending");
        let product = |key| {
            PolicyUnit::new(
                key,
                None,
                PolicyUnitProduct::Prefix(EncodedUnitProduct::raw_for_test("{}".to_owned()), 0),
                Vec::new(),
                BudgetMode::Exhaustive,
                vec![digest],
            )
        };
        let request = RequestMemoryBudget::new(16 * 1024);
        let mut store =
            PersistedPolicyUnitStore::with_request_budget(sqlite, Some(request.clone()));
        store.publish(product(existing.clone()));
        assert_eq!(store.flush().unwrap(), 1);
        store
            .prefetch(
                std::slice::from_ref(&existing),
                &PolicyBudget::default(),
                None,
            )
            .unwrap();
        store.publish(product(pending.clone()));
        let pending_bytes = {
            let buffers = store.buffers.0.lock().unwrap();
            assert_eq!(buffers.loaded.len(), 1);
            buffers.pending[&pending]
                .1
                ._reservation
                .as_ref()
                .unwrap()
                .bytes()
        };
        let live = ExecutionMemoryBudget::new(request.capacity_bytes(), Some(request.clone()));
        let charge = live
            .try_reserve(request.capacity_bytes() - pending_bytes)
            .unwrap();
        {
            let buffers = store.buffers.0.lock().unwrap();
            assert!(buffers.loaded.is_empty());
            assert!(buffers.pending.contains_key(&pending));
        }
        assert!(
            load_unit(&mut store, &existing).unwrap().is_none(),
            "read through refuses to allocate while the request budget is full"
        );
        assert!(
            load_unit(&mut store, &pending).unwrap().is_some(),
            "pending is visible within the batch"
        );
        drop(charge);
        let charge = live.try_reserve(request.capacity_bytes() / 2).unwrap();
        assert!(
            load_unit(&mut store, &existing).unwrap().is_some(),
            "read through succeeds once request headroom returns"
        );
        drop(charge);
        let charge = live.try_reserve(request.capacity_bytes()).unwrap();
        assert!(load_unit(&mut store, &existing).unwrap().is_none());
        assert!(load_unit(&mut store, &pending).unwrap().is_none());
        drop(charge);
        assert!(load_unit(&mut store, &existing).unwrap().is_some());
        assert!(load_unit(&mut store, &pending).unwrap().is_none());
        assert_eq!(
            store.flush().unwrap(),
            0,
            "evicted optional publications stay unflushed"
        );
    }

    #[test]
    #[hardwon(
        "#15280: read-through fallback must bound payload size and apply shared request peak limits"
    )]
    fn persisted_unit_store_read_through_bounds_payload_and_shared_peak() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("lib.py", "pass")
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let sqlite = Arc::clone(workspace.store().unwrap());
        let digest = StableDigest::sha256("read-through-bounds");
        let make_key = |contents| PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&format!("{:064x}", 2)).unwrap(),
            family: PolicyAnalysisType::Match,
            partition: UnitPartition::Operand {
                question: StableDigest::sha256(contents),
            },
            configuration: digest,
            models: digest,
            epoch: digest,
        };
        let large_payload_key = make_key("large-payload");
        let large_peak_key = PolicyUnitKey {
            policy: PolicySemanticHash::from_lower_hex(&format!("{:064x}", 2)).unwrap(),
            family: PolicyAnalysisType::Match,
            partition: UnitPartition::Whole,
            configuration: digest,
            models: digest,
            epoch: digest,
        };
        let large_json = format!("{{\"pad\":\"{}\"}}", "x".repeat(10 * 1024));
        let mut writer = PersistedPolicyUnitStore::new(Arc::clone(&sqlite));
        writer.publish(PolicyUnit::new(
            large_payload_key.clone(),
            None,
            PolicyUnitProduct::Prefix(EncodedUnitProduct::raw_for_test(large_json), 0),
            Vec::new(),
            BudgetMode::Exhaustive,
            vec![digest],
        ));
        let large_peak_row = {
            let mut row = unit_row(&PolicyUnit::new(
                large_peak_key.clone(),
                None,
                PolicyUnitProduct::Rows(UnitExecutionResult {
                    gap_sites: Default::default(),
                    memory_reservation: None,
                    except_left_complete_empty: None,
                    rows: Vec::new(),
                    work: Default::default(),
                    budgeted_work:
                        brokk_bifrost_rql_api::structural::results::CodeQueryBudgetedWork {
                            peak_tracked_bytes: 8 * 1024,
                            ..Default::default()
                        },
                    gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                    completion: CodeQueryCompletion::Complete,
                    depth_bound_status: None,
                    depth_answers: Vec::new(),
                    diagnostics: Vec::new(),
                    truncated: false,
                    reuse: Default::default(),
                }),
                Vec::new(),
                BudgetMode::Exhaustive,
                vec![digest],
            ))
            .unwrap();
            // Keep valid JSONB with an invalid Rows schema so decoding would
            // return Err if SQLite materialized it.
            row.product = "{\"invalid\":true}".to_owned();
            row
        };
        assert_eq!(writer.flush().unwrap(), 1);
        assert_eq!(
            sqlite.publish_policy_units(vec![large_peak_row]).unwrap(),
            1
        );

        // 1. Read-through refuses payloads larger than remaining request headroom.
        let request = RequestMemoryBudget::new(16 * 1024);
        let mut store = PersistedPolicyUnitStore::with_request_budget(
            Arc::clone(&sqlite),
            Some(request.clone()),
        );
        store.flush().unwrap(); // sets read_through = true with empty buffers
        let live = ExecutionMemoryBudget::new(request.capacity_bytes(), Some(request.clone()));
        let charge = live.try_reserve(12 * 1024).unwrap();
        assert!(
            store
                .load(&large_payload_key, &PolicyBudget::default(), &live, None)
                .unwrap()
                .is_none(),
            "10 KiB payload must not be materialized with only 4 KiB request headroom"
        );
        drop(charge);
        assert!(
            store
                .load(&large_payload_key, &PolicyBudget::default(), &live, None)
                .unwrap()
                .is_some(),
            "10 KiB payload loads once headroom is available"
        );

        // 2. Read-through applies shared request capacity to max_peak before SQLite materializes.
        let small_request = RequestMemoryBudget::new(4 * 1024);
        let small_live = ExecutionMemoryBudget::new(usize::MAX, Some(small_request));
        let mut unbounded_store = PersistedPolicyUnitStore::new(sqlite);
        unbounded_store.flush().unwrap(); // sets read_through = true
        assert!(
            unbounded_store
                .load(&large_peak_key, &PolicyBudget::default(), &small_live, None)
                .expect("oversized peak must be skipped in SQL before decoding")
                .is_none()
        );
    }

    #[test]
    #[hardwon(
        "#11534: units committed before a policy store failure leaked into loaded and persisted state"
    )]
    fn policy_completion_holds_publication_until_success() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner;
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .with_git()
            .file("a.py", "def target():\n    return 1\n")
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let snapshot = workspace_snapshot(&workspace).unwrap();
        let changed = ChangedFacts::between(&workspace, &workspace);
        let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
        let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
            workspace.store().unwrap(),
        )));
        let context = PolicyIncrementalContext::new(
            &store,
            &workspace,
            &changed,
            inputs,
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: snapshot,
                head: snapshot,
            },
        );
        let mut keys = Vec::new();
        for (id, fail) in [
            ("test.failed", true),
            ("test.inherited", true),
            ("test.healthy", false),
        ] {
            let preparation =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            if id == "test.inherited" {
                preparation.record_store_error_for_test(
                    brokk_bifrost_analysis::analyzer::store::StoreError::new("before policy entry"),
                );
            }
            let registry = crate::test_support::registry_with_policy(
                id,
                &format!(
                    r#"(policy :id "{id}" :name "Target" :message "Target" :severity warning
                :analysis (analysis :type match :selector (rql (language python (function)))))"#
                ),
                "policy",
            );
            let policy = registry.policies().next().unwrap();
            let key = inputs.unit_key(policy, UnitPartition::Whole);
            let owner = Arc::new(PolicyCompletionOwner::default());
            let _owner = owner.install();
            let _scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_policy_evaluation(
                    workspace.analyzer(),
                );
            let mut staged = StagedUnits::default();
            staged.stage(
                PolicyUnit::new(
                    key.clone(),
                    None,
                    PolicyUnitProduct::Rows(brokk_bifrost_rql_api::structural::search::unit_results::UnitExecutionResult {
                        gap_sites: Default::default(),
                        memory_reservation: None,
                        except_left_complete_empty: None,
                        rows: Vec::new(),
                        work: Default::default(),
                        budgeted_work: Default::default(),
                        depth_bound_status: None,
                        depth_answers: Vec::new(),
                        gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                        completion: brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete,
                        diagnostics: Vec::new(),
                        truncated: false,
                        reuse: Default::default(),
                    }),
                    Vec::new(),
                    BudgetMode::Exhaustive,
                    vec![snapshot],
                ),
                None,
            );
            context.commit_units(PolicyId::new(id).unwrap(), staged, vec![key.clone()]);
            assert!(
                load_unit(&mut store.lock().unwrap(), &key)
                    .unwrap()
                    .is_none(),
                "provisional units are invisible"
            );
            assert!(
                context.published_units().is_empty(),
                "provisional lists are invisible"
            );
            if fail && id != "test.inherited" {
                workspace.analyzer().record_query_failure(
                    brokk_bifrost_analysis::analyzer::store::StoreError::new("after unit commit"),
                );
                assert!(!owner.errors().is_empty());
            }
            if fail {
                assert!(
                    !owner.errors().is_empty(),
                    "own and inherited failures reach the owner"
                );
            }
            context.complete_policy_publications(&owner);
            assert_eq!(
                load_unit(&mut store.lock().unwrap(), &key)
                    .unwrap()
                    .is_some(),
                !fail
            );
            owner.acknowledge();
            keys.push(key);
        }
        assert_eq!(
            store.lock().unwrap().flush().unwrap(),
            1,
            "only healthy units reach SQLite"
        );
        assert!(
            load_unit(&mut store.lock().unwrap(), &keys[0])
                .unwrap()
                .is_none()
        );
        assert!(
            load_unit(&mut store.lock().unwrap(), &keys[1])
                .unwrap()
                .is_none()
        );
        assert!(
            load_unit(&mut store.lock().unwrap(), &keys[2])
                .unwrap()
                .is_some()
        );
        assert_eq!(context.published_units().len(), 1);
    }

    #[test]
    fn incompatible_retained_selector_json_is_a_miss() {
        // An older shape may have fields the current decoder no longer knows,
        // or lack mandatory fields. Neither is an evaluation failure.
        for json in [r#"{"sites":[],"legacy_rows":[]}"#, r#"{"sites":[]}"#] {
            assert!(serde_json::from_str::<SelectorProduct>(json).is_err());
        }
    }

    #[test]
    #[hardwon("#9017: retained policy evaluations replayed across a lowering-only adapter bump")]
    fn lowering_identity_rotates_unit_and_head_keys() {
        let registry = crate::test_support::registry_with_policy(
            "test:lowering-epoch",
            r#"(policy :id "test.lowering-epoch" :name "Epoch" :message "Epoch"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language python (class)))))"#,
            "valid key-boundary policy",
        );
        let policy = registry.policies().next().unwrap();
        let lowering = |version: &[u8]| {
            let identity = brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity::for_adapter(
                "python", version, b"python-intrafile-execution-defaults-v1",
                brokk_bifrost_analysis::analyzer::semantic::DependencyFingerprint::hash_bytes(
                    b"no-intrafile-dependencies"),
            );
            brokk_bifrost_analysis::analyzer::workspace::policy_lowering_identity_from_adapters([(
                Language::Python,
                identity,
                None,
            )])
        };
        let fixed = WorkspaceUnitInputs {
            model_read_digest:
                brokk_bifrost_analysis::analyzer::i_analyzer::current_model_set_digest(None),
            configuration: StableDigest::sha256("configuration"),
            models: StableDigest::sha256("models"),
            epoch: policy_substrate_epoch(lowering(b"python-value-semantics-v57")),
        };
        let changed = fixed.with_lowering_identity(lowering(b"python-value-semantics-v58"));
        assert_ne!(
            row_key(&fixed.unit_key(policy, UnitPartition::Whole)),
            row_key(&changed.unit_key(policy, UnitPartition::Whole))
        );
        assert_ne!(
            fixed.head_inputs(policy).epoch,
            changed.head_inputs(policy).epoch
        );
        let options = crate::test_support::evaluation_options("2026-07-27");
        let scope = crate::scope::parse_policy_scope_document(
            r#"{"schema_version":1,"scopes":[{"path":"tests","reason":"Acquisitions outside production.","exclude_roots":true}]}"#,
        ).unwrap();
        assert_ne!(
            crate::coordinator::base_evaluation_key(&options, None, fixed).options_digest,
            crate::coordinator::base_evaluation_key(&options, Some(&scope), fixed).options_digest,
            "scoped evaluation rows cannot satisfy unscoped requests",
        );

        assert_ne!(
            crate::coordinator::base_evaluation_key(&options, None, fixed),
            crate::coordinator::base_evaluation_key(&options, None, changed),
        );
        let head_key = |inputs| {
            brokk_bifrost_analysis::analyzer::store::policy_units::PolicyEvaluationRowKey {
                base_tree_oid: "head-tree".to_owned(),
                ..crate::coordinator::base_evaluation_key(&options, None, inputs)
            }
        };
        assert_ne!(head_key(fixed), head_key(changed));
        assert_eq!(
            fixed,
            fixed.with_lowering_identity(lowering(b"python-value-semantics-v57"))
        );
    }

    #[test]
    #[hardwon("#9017: adding the first Python file rotated unchanged policy keys")]
    fn lowering_identity_ignores_workspace_language_presence() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::TypeScript)
            .with_git()
            .file("a.ts", "export function target() {}\n")
            .build();
        let build = || {
            WorkspaceAnalyzer::build_persisted(
                Arc::new(FilesystemProject::new(fixture.root()).expect("project")),
                AnalyzerConfig::default(),
            )
            .expect("workspace")
        };
        let before = build();
        let WorkspaceAnalyzer::Multi(before_multi) = &before else {
            panic!("TypeScript workspace must have delegates");
        };
        assert!(!before_multi.delegates().contains_key(&Language::Python));
        let first = WorkspaceUnitInputs::of(&before, None, None);
        std::fs::write(fixture.root().join("new.py"), "class Added:\n    pass\n")
            .expect("add Python file");
        let after = build();
        let WorkspaceAnalyzer::Multi(after_multi) = &after else {
            panic!("Python workspace must have delegates");
        };
        assert!(after_multi.delegates().contains_key(&Language::Python));
        let second = WorkspaceUnitInputs::of(&after, None, None);
        assert_eq!(
            before.policy_lowering_identity(None),
            after.policy_lowering_identity(None)
        );
        assert_eq!(first, second);
        let registry = crate::test_support::registry_with_policy(
            "test:presence-epoch",
            r#"(policy :id "test.presence-epoch" :name "Epoch" :message "Epoch"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language typescript (class)))))"#,
            "valid key-boundary policy",
        );
        let policy = registry.policies().next().expect("policy");
        assert_eq!(
            row_key(&first.unit_key(policy, UnitPartition::Whole)),
            row_key(&second.unit_key(policy, UnitPartition::Whole))
        );
        let options = crate::test_support::evaluation_options("2026-07-27");
        assert_eq!(
            crate::coordinator::base_evaluation_key(&options, None, first),
            crate::coordinator::base_evaluation_key(&options, None, second)
        );
    }

    #[test]
    fn edited_workspace_keeps_index_proofs_on_the_snapshot_that_answered_them() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::TypeScript)
            .with_git()
            .file("a.ts", "export function target() {}\n")
            .build();
        let build = || {
            WorkspaceAnalyzer::build_persisted(
                Arc::new(FilesystemProject::new(fixture.root()).expect("project")),
                AnalyzerConfig::default(),
            )
            .expect("workspace")
        };
        let base = build();
        let base_snapshot = workspace_snapshot(&base).expect("base identity");
        std::fs::write(fixture.root().join("a.ts"), "export function safe() {}\n")
            .expect("rename declaration");
        let head = build();
        let head_snapshot = workspace_snapshot(&head).expect("head identity");
        assert_ne!(
            base_snapshot, head_snapshot,
            "the edit changes the workspace identity"
        );

        let changed = ChangedFacts::between(&base, &head);
        assert!(
            changed.is_complete(),
            "the fixture needs a complete index difference"
        );
        let family = IndexFamily::DefinitionIdentifier;
        assert!(
            changed.contains(family, b"target"),
            "the renamed name must move"
        );
        assert!(!changed.contains(family, b"other"));
        let store = Mutex::new(InMemoryPolicyUnitStore::new());
        let context = PolicyIncrementalContext::new(
            &store,
            &head,
            &changed,
            WorkspaceUnitInputs::of(&head, None, None),
            IncrementalBaseState::Evaluated,
            UnitSnapshots {
                base: base_snapshot,
                head: head_snapshot,
            },
        );
        assert_eq!(context.snapshot(), head_snapshot);
        assert_eq!(
            context.publication_snapshots(&[ReadKey::index(family, b"target")]),
            vec![head_snapshot],
            "a moved name cannot attest the base answer",
        );
        assert_eq!(
            context.publication_snapshots(&[ReadKey::index(family, b"other")]),
            vec![head_snapshot, base_snapshot],
            "an unchanged name can attest both answers",
        );
        let (verified_on, base_changes) = context
            .changed_since(&[base_snapshot])
            .expect("base-attested unit");
        assert_eq!(verified_on, base_snapshot);
        assert!(base_changes.contains(family, b"target"));
        let (verified_on, head_changes) = context
            .changed_since(&[base_snapshot, head_snapshot])
            .expect("head-attested unit");
        assert_eq!(verified_on, head_snapshot);
        assert!(!head_changes.contains(family, b"target"));

        let registry = crate::test_support::registry_with_policy(
            "test:mixed-reads",
            r#"(policy :id "test.mixed-reads" :name "Mixed reads" :message "Matched"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language typescript (function)))))"#,
            "mixed index and path reads",
        );
        let policy = registry.policies().next().expect("policy");
        let unit = PolicyUnit::new(
            WorkspaceUnitInputs::of(&head, None, None).unit_key(policy, UnitPartition::Whole),
            None,
            PolicyUnitProduct::AssertFile(AssertFileProduct {
                gap_sites: Default::default(),
                gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                memory_budget_refused: false,
                retention: AssertFileRetention::None,
                findings: Vec::new(),
                unconcluded: Vec::new(),
                row_completions: Vec::new(),
                diagnostics: Vec::new(),
                work: Default::default(),
            }),
            vec![
                ReadKey::index(family, b"target"),
                ReadKey::path_absent(Language::TypeScript, "missing.ts"),
            ],
            BudgetMode::Exhaustive,
            vec![base_snapshot],
        );
        assert!(
            unit.reads_name_index(),
            "a mixed read set still depends on a name index"
        );
    }

    #[test]
    fn modeled_python_hierarchy_invalidates_units_and_heads_with_unchanged_models() {
        let registry = crate::test_support::registry_with_policy(
            "test:hierarchy-epoch",
            r#"(policy :id "test.hierarchy-epoch" :name "Epoch" :message "Epoch"
                :severity warning :analysis (analysis :type match
                  :selector (rql (language python (class)))))"#,
            "valid key-boundary policy",
        );
        let caller_registry = crate::test_support::registry_with_policy(
            "test:file-initializer-epoch",
            r#"(policy :schema-version 1 :id "test.file-initializer-epoch" :name "Epoch" :message "Epoch"
                :severity warning :analysis (analysis :type match :selector (rql :schema-version 1
                  (language php (call-sites-to :proof proven (enclosing-decl (function :name "sink")))))))"#,
            "file initializer caller key boundary",
        );
        // A head one substrate change older keyed its units by the epoch
        // before the lever file's last token.
        {
            let old_epoch =
                substrate_epoch_before_last_token(StableDigest::sha256("test-lowering"));
            for policy in registry.policies().chain(caller_registry.policies()) {
                for models in [
                    brokk_bifrost_analysis::analyzer::i_analyzer::current_model_set_digest(None),
                    StableDigest::sha256("same active model set"),
                ] {
                    let current = WorkspaceUnitInputs {
                        model_read_digest:
                            brokk_bifrost_analysis::analyzer::i_analyzer::current_model_set_digest(
                                None,
                            ),
                        configuration: StableDigest::sha256("same configuration"),
                        models,
                        epoch: policy_substrate_epoch(StableDigest::sha256("test-lowering")),
                    };
                    let old = WorkspaceUnitInputs {
                        model_read_digest:
                            brokk_bifrost_analysis::analyzer::i_analyzer::current_model_set_digest(
                                None,
                            ),
                        epoch: old_epoch,
                        ..current
                    };
                    let current_key = current.unit_key(policy, UnitPartition::Whole);
                    let old_key = old.unit_key(policy, UnitPartition::Whole);
                    assert_eq!(current_key.models, old_key.models);
                    assert_ne!(
                        row_key(&current_key),
                        row_key(&old_key),
                        "persisted unit lookup must miss an old substrate product"
                    );
                    assert_ne!(
                        current.head_inputs(policy).epoch,
                        old.head_inputs(policy).epoch,
                        "aggregate evaluation/read verification must not reuse old substrate semantics"
                    );
                }
            }
        }
    }

    /// The reuse review is charged to the report's retention budget, so its
    /// retained size must not say how the run executed. Two reviews of one
    /// policy set -- the one a reusing run records and the one a forced-full
    /// run records -- therefore cost the same bytes, and every later retention
    /// decision sees the same remaining budget in both modes.
    #[test]
    fn a_reusing_and_a_forced_full_review_retain_the_same_bytes() {
        let sliced = PolicyId::new("test.dynamic-eval").expect("policy id");
        let whole = PolicyId::new("test.taint-flow").expect("policy id");
        let reusing = PolicyIncrementalReview::new(
            IncrementalBaseState::Reused,
            vec![
                PolicyIncrementalRun {
                    policy_id: sliced.clone(),
                    mode: IncrementalMode::Sliced,
                    units_total: 40,
                    units_reused: 39,
                    units_recomputed: 1,
                    units_unbounded: 0,
                    lookups_replayed: 0,
                    output_refusals: Default::default(),
                    composition_searches: Default::default(),
                    discarded_source_inventory: None,
                    widen_reason: None,
                    widen_detail: None,
                    base_units_reused: 38,
                    base_units_recomputed: 2,
                    base_lookups_replayed: 0,
                    base_widen_reason: Some(WidenReason::MergedLimitReached),
                    base_widen_detail: None,
                },
                PolicyIncrementalRun::whole_family(whole.clone()),
            ],
        );
        let forced_full = PolicyIncrementalReview::evaluated_in_full(
            [sliced, whole],
            WidenReason::IncrementalDisabled,
        );

        assert_eq!(
            reusing.policies().len(),
            forced_full.policies().len(),
            "both modes report every policy that ran"
        );
        assert_eq!(reusing.retained_size(), forced_full.retained_size());
    }
}

#[cfg(test)]
#[path = "units/policy_source_identity_tests.rs"]
mod policy_source_identity_tests;
