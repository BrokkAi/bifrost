//! RQL syntax and query contract types, independent of execution.

#[doc(hidden)]
pub mod engine;
pub mod query;
pub mod refs;
pub mod sexp;

pub use refs::{
    MAX_PROTOCOL_NAME_BYTES, MAX_PROTOCOL_NAMESPACE_BYTES, MAX_PROTOCOL_REF_BYTES,
    MAX_TAINT_RESULT_NAME_BYTES, MAX_TAINT_RESULT_NAMESPACE_BYTES, MAX_TAINT_RESULT_REF_BYTES,
    MAX_VALUE_FLOW_PLAN_NAME_BYTES, MAX_VALUE_FLOW_PLAN_NAMESPACE_BYTES,
    MAX_VALUE_FLOW_PLAN_REF_BYTES, ProtocolNameError, ProtocolNamespaceError, ProtocolRef,
    ProtocolRefError, TaintResultNameError, TaintResultNamespaceError, TaintResultRef,
    TaintResultRefError, ValueFlowPlanNameError, ValueFlowPlanNamespaceError, ValueFlowPlanRef,
    ValueFlowPlanRefError,
};

pub use query::*;
pub mod structural;

pub use engine::wrappers::*;
pub use structural::*;

// The unit-test executable links brokk-bifrost-flow-lib, whose objects
// reference the flow-backend seam, and no flow engine. MSVC fails the link on
// that reference even though no test reaches it (LNK2019).
#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_flow_backend_v1() -> &'static dyn brokk_bifrost_flow_lib::engine::FlowEngine {
    unreachable!("brokk-bifrost-rql-api unit tests link no flow engine")
}

#[cfg(test)]
mod link_anchor {
    /// Force the first-party language registry into the unit-test link. The
    /// semantic engine obtains language knowledge through the
    /// `__brokk_bifrost_language_knowledge_v1` seam, and only the registry
    /// defines it for a full build; this crate has no production dependency on
    /// it, so the test binary would otherwise fail to link.
    #[test]
    fn language_knowledge_registry_is_linked() {
        assert!(
            brokk_bifrost_language_registry::__brokk_bifrost_language_knowledge_v1(
                brokk_bifrost_core::analyzer::Language::None,
            )
            .is_none(),
            "the first-party registry answers the language-knowledge seam"
        );
    }
}
