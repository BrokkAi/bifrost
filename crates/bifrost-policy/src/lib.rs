//! Versioned static-analysis policy authoring, loading, evaluation, and reporting.
//!
//! Internal implementation detail of `brokk-bifrost`; no stability guarantees --
//! depend on `brokk-bifrost` instead.

// Policy keys hash immutable semantic identity; lazy dominance is derived
// state and is excluded from equality and hashing.
#![allow(clippy::mutable_key_type)]

// Policy unit tests link the flow backend that provides
// `__brokk_bifrost_flow_backend_v1`.
#[cfg(test)]
use brokk_bifrost_flow as _;

// Policy unit tests link the RQL executor that provides
// `__brokk_bifrost_rql_backend_v1`.
#[cfg(test)]
use brokk_bifrost_rql as _;

pub(crate) use brokk_bifrost_policy_api::fmt_policy_json_decode_error;

#[cfg(test)]
pub(crate) fn is_over_byte_limit(value: &str, max_bytes: usize) -> bool {
    value.len() > max_bytes
}

pub(crate) fn is_over_u64_byte_limit(value: &str, max_bytes: u64) -> bool {
    u64::try_from(value.len()).unwrap_or(u64::MAX) > max_bytes
}

macro_rules! impl_policy_analysis_type {
    ($analysis:ident) => {
        impl $analysis {
            pub const fn analysis_type(&self) -> PolicyAnalysisType {
                match self {
                    Self::Match { .. } => PolicyAnalysisType::Match,
                    Self::Taint { .. } => PolicyAnalysisType::Taint,
                    Self::Typestate { .. } => PolicyAnalysisType::Typestate,
                    Self::Assertion { .. } => PolicyAnalysisType::Assertion,
                    Self::Flow { .. } => PolicyAnalysisType::Flow,
                }
            }
        }
    };
}

pub(crate) use impl_policy_analysis_type;

mod acceptance;
mod anchor_domain;
mod anchor_verifier;
pub use acceptance::AcceptanceHint;

mod assertion_policy;
mod baseline;
mod budget;
mod builtin;
mod canonical;
mod canonical_loaded;
mod catalog;
mod classification;
mod composition;
mod coordinator;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use coordinator::{PolicyEvaluationProbeGuard, install_policy_evaluation_probe};
mod cvss;
mod definition;
mod display_path;
mod engine_impl;
mod evaluator;
mod explain;
mod finding;
#[cfg(test)]
mod finding_analysis_labels_tests;
#[cfg(test)]
mod taint_kill_selector_test_fixtures;
mod value_type_barrier_notes;
pub use value_type_barrier_notes::{ValueTypeBarrierNote, ValueTypeBarrierNotes};
mod finding_identity;
mod format;
mod future_evidence;
mod identity;
mod inline_suppression;
mod loading;
mod locator;
mod parallel;
mod phase_cpu;
mod projection;
mod registry;
#[cfg(test)]
mod registry_admission_tests;
mod relational;
mod render;
mod report;
mod resolved;
mod retained;
mod runtime_operand;
pub mod schema;
mod scope;
mod selector_compiler;
mod semantic_identity;
#[cfg(test)]
mod serde_utils;
mod source;
mod suppression;
mod taint_barriers;
mod taint_compose_provider;
mod taint_policy;
mod typestate_policy;
mod unit_execution;
mod units;
mod witness_projection;

pub use render::{escape_single_line, is_bidi_control, push_terminal_safe_char};

/// Whether a serialized boolean is at its default, for the `skip_serializing_if`
/// of every optional flag in this crate's report model.
pub(crate) use brokk_bifrost_policy_api::is_false;

const fn is_zero(value: &u64) -> bool {
    *value == 0
}

pub(crate) use brokk_bifrost_policy_api::serialize_display_value;

pub(crate) fn fmt_limit_error<F, H, V>(
    formatter: &mut std::fmt::Formatter<'_>,
    field: &F,
    hard_maximum: &H,
    value: &V,
) -> std::fmt::Result
where
    F: std::fmt::Display,
    H: std::fmt::Display,
    V: std::fmt::Display,
{
    write!(
        formatter,
        "{} must be from 1 through {}, found {}",
        field, hard_maximum, value
    )
}

pub(crate) const fn within_policy_limit(value: usize, hard_maximum: usize) -> bool {
    value != 0 && value <= hard_maximum
}

#[cfg(test)]
mod adapter_seam_tests;
#[cfg(test)]
mod byte_budget_exact_limit_tests;
#[cfg(test)]
mod canonical_authoring_tests;
#[cfg(test)]
mod evidence_wire_boundary_tests;
#[cfg(test)]
mod flow_policy_tests;
#[cfg(test)]
#[path = "../../../test-support/inline_project.rs"]
mod inline_project;
#[cfg(test)]
#[path = "../../../test-support/policy_suppressions.rs"]
mod policy_suppressions;
#[cfg(test)]
mod store_policy_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod typestate_ruby_dot_summary_tests;

pub use assertion_policy::*;
pub use baseline::*;
pub use brokk_bifrost_analysis::schema_version::{SchemaVersionOrigin, SchemaVersionResolution};
pub use brokk_bifrost_analysis::workspace_document::{WorkspaceDocumentError, WorkspacePathError};
pub use budget::*;
pub use builtin::*;
pub use canonical::InlineLocalSemanticProjectionError;
pub use catalog::*;
pub use classification::*;
pub use coordinator::*;
pub use cvss::*;
pub use definition::*;
pub use evaluator::*;
pub use explain::*;
pub use finding::*;
pub use finding_identity::*;
pub use format::*;
pub use future_evidence::*;
pub use identity::*;
pub use inline_suppression::*;
pub use parallel::*;
pub use registry::*;
pub use relational::*;
pub use render::*;
pub use report::*;
pub use resolved::*;
pub use scope::*;
pub use source::rqlp_source_completion_at;
pub use source::*;
pub use suppression::*;
pub use units::*;
// The retained plan/report pair and its phase metrics are produced by the taint
// engine, not by policy. They are re-exported here because they are part of this
// crate's public authoring and reporting surface.
pub use brokk_bifrost_flow_lib::taint::{
    ProductionTaintAnalysisResult, ProductionTaintPhaseMetrics,
};

#[cfg(any(test, feature = "test-support"))]
pub use taint_policy::with_composition_taint_engine_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use taint_policy::with_icfg_taint_engine_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use taint_policy::{FreshCompositionFlowsGuard, force_fresh_composition_flows_for_test};
#[cfg(any(test, feature = "test-support"))]
pub use taint_policy::{OutputAnchorOrder, OutputOrderProbe, OutputRefusalProbe, OutputRetryProbe};

#[cfg(any(test, feature = "test-support"))]
pub use typestate_policy::{
    TypestateEngineOverride, with_typestate_attribution_allowance_for_test,
    with_typestate_engine_for_test, with_unowned_typestate_finish_gap_for_test,
};

/// Thread-scoped test overrides that policy evaluation helpers must carry
/// when they move work to the product's larger evaluation thread.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct PolicyTestOverrides {
    taint_engines: (bool, bool),
    #[cfg(feature = "test-support")]
    omit_write_gaps: bool,
    typestate: (Option<TypestateEngineOverride>, bool, Option<usize>),
}

#[cfg(any(test, feature = "test-support"))]
pub fn capture_policy_test_overrides() -> PolicyTestOverrides {
    PolicyTestOverrides {
        taint_engines: taint_policy::capture_test_engine_overrides(),
        #[cfg(feature = "test-support")]
        omit_write_gaps: brokk_bifrost_flow_lib::taint::plan::write_gap_test_override(),
        typestate: typestate_policy::capture_test_overrides(),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn install_policy_test_overrides(overrides: PolicyTestOverrides) {
    taint_policy::install_test_engine_overrides(overrides.taint_engines);
    #[cfg(feature = "test-support")]
    brokk_bifrost_flow_lib::taint::plan::install_write_gap_test_override(overrides.omit_write_gaps);
    typestate_policy::install_test_overrides(overrides.typestate);
}

/// Run a test body that drives policy evaluation on the product's stack.
///
/// Every host runs the policy pipeline on a `POLICY_HOST_STACK_BYTES` thread
/// because lowering and evaluation walk a bounded but deep chain of large
/// frames (#4573). libtest gives each test a 2 MiB thread, which the debug
/// build's chain can exceed even though it is finite: `0xc00000fd` on Windows
/// (#17255, #17611) and "has overflowed its stack" on aarch64 Linux (#23622).
/// The body runs on a scoped thread of the product size and a panic in it
/// resumes in the caller with its original payload.
#[cfg(any(test, feature = "test-support"))]
pub fn run_with_product_evaluation_stack<F, R>(body: F) -> R
where
    F: FnOnce() -> R + Send,
    R: Send,
{
    // The product thread does not inherit libtest's thread-locals. Carry the
    // policy engine and attribution overrides a test installed around this
    // evaluation (#17611, #17628).
    let overrides = capture_policy_test_overrides();
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("policy-evaluation".into())
            .stack_size(brokk_bifrost_core::POLICY_HOST_STACK_BYTES)
            .spawn_scoped(scope, move || {
                install_policy_test_overrides(overrides);
                body()
            })
            .expect("spawn the policy evaluation test body")
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

#[cfg(any(test, feature = "test-support"))]
pub use taint_barriers::count_value_type_barrier_calls_for_test;

#[cfg(test)]
mod authored_projection_tests;
#[cfg(test)]
mod authoring_contract_tests;
#[cfg(test)]
mod barrier_note_wire_tests;
#[cfg(test)]
mod canonical_identity_tests;
#[cfg(test)]
mod catalog_authoring_tests;
#[cfg(test)]
mod catalog_dependency_contracts;
#[cfg(test)]
mod catalog_scope_contract_tests;
#[cfg(test)]
mod classification_contract_tests;
#[cfg(test)]
mod loaded_identity_contract_tests;
#[cfg(test)]
mod policy_authoring_boundaries_tests;

#[cfg(test)]
use brokk_bifrost_language_registry as _;
