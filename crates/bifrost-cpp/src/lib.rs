//! C++ language knowledge for Bifrost.
//!
//! Internal implementation detail of `brokk-bifrost`; no stability guarantees --
//! depend on `brokk-bifrost` instead.
//!
//! This crate sits between [`brokk_bifrost_core`] and `brokk-bifrost-analysis`.
//! It holds C++ *language knowledge* -- the declaration walk with its
//! macro-sentinel error recovery, `#include` parsing and include-target
//! resolution, out-of-line member identity reconciliation, the structural spec,
//! test detection, clone normalization, compile-database ingestion and the
//! usage-graph scans -- as plain functions and data. It depends on no other
//! Bifrost crate than core, so nothing here may name `IAnalyzer`,
//! `TreeSitterAnalyzer`, or `CppAnalyzer`.
//!
//! Where analysis code would reach for an analyzer handle, the functions here
//! take a C++ source trait -- a core
//! [`brokk_bifrost_core::analyzer::CodeUnitIndex`] plus the memoized C++
//! products the language logic resolves through. `analyzer/cpp/` in
//! `brokk-bifrost-analysis` keeps the shim: the `CppAnalyzer` struct with its
//! budgeted caches and cells, plus six
//! `test-support` counters, the `CodeUnitIndex` impl carrying the #1134
//! reconciliation overlay, the `IAnalyzer` impl, the `CppAdapter` forwarding
//! shell, the SPI block, and the downcasts that produce the arguments.

pub mod adapter;
pub mod call_match;
pub mod clones;
pub mod compile_context;
pub mod declarations;
pub mod diagnostics;
pub mod external_declarations;
pub mod graph;
pub mod graph_support;
pub mod hierarchy;
pub mod identity;
pub mod imports;
pub mod queries;
pub mod raii;
pub mod reconcile;
pub mod structural;
pub mod template_heads;
pub mod test_detection;

#[cfg(test)]
mod source_fact_tests;

pub mod source_facts;

pub(crate) mod source_context;

mod source_dependencies;
mod source_projection;

mod knowledge;
pub use knowledge::CppKnowledge;

/// Allocation allowance for one C++ cache hash table: C++'s existing
/// `2 * size_of::<T>() + 1` bytes per slot. This keeps the C++ eviction
/// accounting unchanged; the shared `allocated_table_slot_bytes` estimate
/// would give different byte counts.
#[doc(hidden)]
pub fn allocated_cpp_table_bytes<T>(capacity: usize) -> usize {
    brokk_bifrost_core::allocation_size::allocation_size(
        capacity.saturating_mul(2 * std::mem::size_of::<T>() + 1),
    )
}

#[cfg(test)]
mod grammar_test_support;

#[cfg(test)]
mod paren_recovery_tests {
    #[test]
    fn comment_only_parentheses_unwrap_missing_operand() {
        use brokk_bifrost_core::analyzer::tree_walk::{
            expression_target_node, named_children_iter, unwrap_parenthesized_expression,
        };
        let source = "int x = (/* only */);";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut stack = vec![tree.root_node()];
        let wrapper = loop {
            let node = stack.pop().expect("parenthesized expression");
            if node.kind() == "parenthesized_expression" {
                break node;
            }
            stack.extend(named_children_iter(node));
        };
        assert!(expression_target_node(wrapper).is_missing());
        assert!(unwrap_parenthesized_expression(wrapper).is_missing());
    }
}
