//! Rust language knowledge for Bifrost.
//!
//! Internal implementation detail of `brokk-bifrost`; no stability guarantees --
//! depend on `brokk-bifrost` instead.
//!
//! This crate sits between [`brokk_bifrost_core`] and `brokk-bifrost-analysis`.
//! It holds Rust *language knowledge* -- cargo target routing, the declaration
//! walk, use-tree and visibility arithmetic, the structural spec, test
//! detection, the lexical scope and parse memo, the type hierarchy, and the
//! usage-graph resolution index -- as plain functions and data. It depends on
//! no other Bifrost crate than core, so nothing here may name `IAnalyzer`,
//! `TreeSitterAnalyzer`, or `RustAnalyzer`.
//!
//! Where analysis code would reach for an analyzer handle, the functions here
//! take `graph_support::RustSource` (or `RustFactSource` once the usage
//! index exists) -- a core [`brokk_bifrost_core::analyzer::CodeUnitIndex`] plus
//! the retained bounded indexes Rust resolves through. `analyzer/rust/` in
//! `brokk-bifrost-analysis` keeps the shim: the `RustAnalyzer` newtype and its
//! bounded indexes, the accessors that implement those two traits, the
//! `RustAdapter` forwarding shell, the SPI block, and the downcasts that produce
//! the arguments.

pub mod adapter;
pub mod binding_identity;
pub mod cache;
pub mod cargo_config;
pub mod cargo_lock_identity;
pub mod cargo_manifest;
pub mod cargo_routes;
pub mod crate_naming;
mod declaration_properties;
pub mod declaration_rows;
pub mod declaration_types;
pub mod declarations;
pub mod diagnostics;
#[cfg(any(test, feature = "test-support"))]
pub mod external_macro_identity;
pub mod facts;
pub mod field_roles;
pub mod format_args;
pub mod graph_support;
pub mod header_evidence;
pub mod hierarchy;
pub mod hierarchy_source_context;
pub mod imports;
pub mod item_free;
mod item_sources;
pub mod lexical_scope;
pub mod macro_matcher;
mod macro_source_capture;
pub mod ownership;
pub mod prelude;
pub mod proof;
pub mod queries;
mod resolution;
pub mod root_binding;
pub mod route_cache;
pub mod rust_paths;
pub mod unit_externs;
pub use resolution::{
    RustEffectiveItemAttribute, RustItemDeriveFacts, rust_attribute_item_can_expand,
    rust_attributes_have_cfg, rust_cfg_attr_inner_attributes, rust_effective_attribute_is_inert,
    rust_effective_attributes, rust_item_derive_facts, rust_trait_or_impl_member_owner,
    rust_unwrap_operand,
};
#[cfg(any(test, feature = "test-support"))]
pub mod resolution_spike_fixture;
pub mod selected_context;
pub mod std_path_frontier;
pub mod structural;
pub mod syntax;
pub mod test_detection;
mod type_syntax;
pub mod usage;
pub mod usage_includes;
pub mod usage_queries;
pub mod usage_walks;

/// Selected-source owner evidence with replaying read capture.
pub mod owner_proof;

pub mod cfg;
mod cfg_if;
pub mod ecosystem;

#[cfg(test)]
mod producer_smoke_tests;

#[cfg(any(test, feature = "test-support"))]
pub mod test_helpers;

mod knowledge;
pub use knowledge::RustKnowledge;
