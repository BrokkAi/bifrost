//! Query-time composition over the persisted per-file Rust usage facts.
//!
//! The decoders and the query view now live in [`crate::declaration_rows`] so
//! the legacy walk module can retire; this module keeps the historical import
//! path for native consumers and the remaining walk slices.

pub use crate::declaration_rows::RustUsageQueries;
pub use crate::declaration_rows::rust_declaration_facts;
pub use crate::rust_paths::compose_module;
