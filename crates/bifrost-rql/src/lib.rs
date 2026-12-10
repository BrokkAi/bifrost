//! RQL syntax, typed IR, planning, execution, and result contracts.

extern crate self as brokk_bifrost_rql;

// Standalone analyzer tests link the host language registry from tools.
#[cfg(test)]
use brokk_bifrost_language_registry as _;

#[cfg(test)]
use brokk_bifrost_flow as _;

#[cfg(test)]
use brokk_bifrost_tools as _;

mod engine_impl;
pub mod query;
pub use brokk_bifrost_rql_api::{refs, sexp};
pub mod structural;

pub use brokk_bifrost_analysis::{path_utils, profiling};
pub(crate) mod analyzer {
    pub use brokk_bifrost_analysis::analyzer::i_analyzer::{
        JavaAnnotationArtifact, JavaAnnotationTypeResolution, JavaAnnotationTypeRoute,
        JavaAnnotationTypeStatus,
    };
    pub use brokk_bifrost_analysis::analyzer::usages::call_conversion::JavaLocalAssignmentEvidence;
    pub use brokk_bifrost_jvm::java::structural::{
        JavaCallResultUse, JavaCallResultUseOpen, JavaCallResultUseRelationIndex,
        java_plain_string_literal,
    };

    pub use brokk_bifrost_analysis::analyzer::i_analyzer::RustNativeObligationProof;
    pub use brokk_bifrost_analysis::analyzer::semantic;
    pub use brokk_bifrost_analysis::analyzer::*;
    #[cfg(test)]
    pub use brokk_bifrost_rust_analysis::RustAnalyzer;

    // Query execution reads JS/TS and the JVM languages through knowledge
    // crates and shared hooks; only tests build these concrete analyzers.
    #[cfg(test)]
    pub use brokk_bifrost_js_ts_analysis::{JavascriptAnalyzer, TypescriptAnalyzer};
    #[cfg(test)]
    pub use brokk_bifrost_jvm_analysis::analyzer::{JavaAnalyzer, KotlinAnalyzer, ScalaAnalyzer};
}
pub use brokk_bifrost_core::{cancellation, hash, text_utils};

pub use refs::{
    MAX_PROTOCOL_NAME_BYTES, MAX_PROTOCOL_NAMESPACE_BYTES, MAX_PROTOCOL_REF_BYTES,
    MAX_TAINT_RESULT_NAME_BYTES, MAX_TAINT_RESULT_NAMESPACE_BYTES, MAX_TAINT_RESULT_REF_BYTES,
    MAX_VALUE_FLOW_PLAN_NAME_BYTES, MAX_VALUE_FLOW_PLAN_NAMESPACE_BYTES,
    MAX_VALUE_FLOW_PLAN_REF_BYTES, ProtocolNameError, ProtocolNamespaceError, ProtocolRef,
    ProtocolRefError, TaintResultNameError, TaintResultNamespaceError, TaintResultRef,
    TaintResultRefError, ValueFlowPlanNameError, ValueFlowPlanNamespaceError, ValueFlowPlanRef,
    ValueFlowPlanRefError,
};
pub use structural::*;
