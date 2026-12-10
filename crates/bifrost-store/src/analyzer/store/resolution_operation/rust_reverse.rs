//! Demand-driven reverse queries sharing one selected inventory and fact session.
//!
//! The query contract and its answers live in `brokk-bifrost-resolution`;
//! this module keeps their old store paths.

pub use brokk_bifrost_resolution::operation::rust::{
    ReferenceOmission, ReferenceResolution, RustReverseRequest, SelectedRustCallAnswer,
    SelectedRustReverseBatchOutcome, SelectedRustReverseQueries, SelectedRustTargetReferences,
};
