//! Value-flow contract types: carriers, sources, sinks, durable keys,
//! retention scopes, selected-entry views, facts, results, and pointer
//! provenance outcomes. The planning and solving engines stay in
//! `brokk-bifrost-flow`.

pub mod discovery;
pub mod fact;
pub mod model;
pub mod plan;
pub mod pointer;
pub mod result;
pub mod retention;
pub mod selected_entry;
pub mod solve_error;
