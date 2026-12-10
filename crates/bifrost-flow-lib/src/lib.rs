//! Reusable flow-analysis library layer for Bifrost.
//!
//! This crate depends on the flow contract types in `brokk-bifrost-flow-api`
//! and is consumed by `brokk-bifrost-flow`, `brokk-bifrost-rql` and
//! `brokk-bifrost-policy`. The engines stay in `brokk-bifrost-flow`.

// ProcedureHandle keys hash immutable identity; lazy callable-selection
// dominance is derived state and is excluded from equality and hashing.
#![allow(clippy::mutable_key_type)]

pub mod composition;
pub mod engine;
pub mod flow_state;
pub mod lockset;
pub mod scalar_state;
pub mod semantic_summary;
pub mod type_flow;
pub mod value_flow;

#[cfg(test)]
use brokk_bifrost_language_registry as _;

#[cfg(test)]
use brokk_bifrost_tools as _;

#[cfg(test)]
#[path = "../../../test-support/inline_project.rs"]
mod inline_project;

pub mod taint;

// Shared contract facade for relocated implementations.
pub mod dataflow {
    pub use brokk_bifrost_flow_api::dataflow::{
        budget::*, call_model::*, ide_result::*, input::*, problem::FactId, quality::*,
        reusable_summary::*, summary_key::*, summary_result::*, witness::*,
    };
}

#[cfg(test)]
mod test_support;

pub use engine::FlowWorkspaceState;
pub mod typestate {
    pub use brokk_bifrost_flow_api::typestate::binding::*;
    pub use brokk_bifrost_flow_api::typestate::fact::*;
    pub use brokk_bifrost_flow_api::typestate::finding::*;
    pub use brokk_bifrost_flow_api::typestate::hash::*;
    pub use brokk_bifrost_flow_api::typestate::planned::*;
    pub use brokk_bifrost_flow_api::typestate::production::*;
    pub use brokk_bifrost_flow_api::typestate::protocol::*;
    pub use brokk_bifrost_flow_api::typestate::summary::*;
}
