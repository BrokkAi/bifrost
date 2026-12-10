//! Flow-analysis contract types for Bifrost.
//!
//! This crate holds the data-only values that the flow engines and their
//! consumers exchange. The engines that produce them stay in
//! `brokk-bifrost-flow`.

// ProcedureHandle keys hash immutable identity; lazy callable-selection
// dominance is derived state and is excluded from equality and hashing.
#![allow(clippy::mutable_key_type)]

// The unit-test executable links analysis, semantic and resolution objects that
// reference the language-registry seams. MSVC fails the link on those
// references even when no test reaches them (LNK2019), so link the registry
// that defines them.
#[cfg(test)]
use brokk_bifrost_language_registry as _;

pub mod dataflow;
pub mod detached_task;
pub mod flow_state;
pub mod model_attribution;
pub mod ordering;
pub mod scalar_state;
pub mod semantic_summary;
pub mod taint;
pub mod type_flow;
pub mod typestate;
pub mod value_flow;
