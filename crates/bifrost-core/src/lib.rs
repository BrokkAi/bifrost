//! Foundation types and utilities shared by every Bifrost crate.
//!
//! Internal implementation detail of `brokk-bifrost`; no stability guarantees --
//! depend on `brokk-bifrost` instead.
//!
//! This is the bottom of the workspace dependency graph: nothing here depends
//! on another Bifrost crate. It holds the analyzer's data model (`CodeUnit`,
//! `Language`, `ProjectFile`, `FqName`, the structural kind/role vocabulary and
//! the language-spec trait), the project/workspace file abstraction, and the
//! process-wide utilities every layer above needs (hashing, path
//! normalization, cancellation, the unified cache DB and its GC, git blob
//! identity, schema versioning).
//!
//! What is deliberately *not* here: anything that needs a grammar, an analyzer
//! handle, or a store. `IAnalyzer` and everything reachable from it stay in
//! `brokk-bifrost-analysis`, which re-exports every item below at its historical
//! path.

pub mod admitted_text;
pub mod analyzer;
pub mod analyzer_owned_paths;
pub mod attribution;
#[doc(hidden)]
pub mod benchmark_provenance;
pub mod bounded_output;
pub mod budgeted_value_cache;
#[doc(hidden)]
pub mod cache_blob_cost;
pub mod cache_db;
pub mod cache_gc;
pub mod cache_leases;
pub mod cancellation;
pub mod clones;
pub mod compact_graph;
pub mod complete_value_cache;
pub mod contained_read;
pub mod content_digest;
pub mod definition_inventory;
pub mod domain_memo;
pub mod execution_memory_budget;
pub mod git_file;
pub mod gitblob;
pub mod hash;
pub mod heap_release;
#[doc(hidden)]
pub mod host_input;
pub mod hosted_resident;
pub mod lever_tokens;
pub mod link_resolution;
pub mod omission;
pub mod panic_report;
pub mod path_normalization;
pub mod path_utils;
pub mod process;
pub mod profiling;
pub mod request_memo;
pub mod retention_budget;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod retention_census;
pub mod schema_version;
pub mod sorted_json;
pub mod sqlite_template;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;
pub mod text_utils;
pub mod util;

#[cfg(any(test, feature = "test-support"))]
#[path = "../../../test-support/git.rs"]
pub(crate) mod test_git_support;

pub use cancellation::CancellationToken;

/// The stack size a Bifrost host gives the thread that runs the policy
/// pipeline.
///
/// Policy lowering and evaluation walk a bounded but deep chain of large
/// frames (#4573), so the CLI gives its whole command this stack instead of a
/// platform main-thread default. Every host that runs the pipeline directly
/// uses the same size. The MCP server sizes its tokio worker and blocking-pool
/// threads to it because tokio's 2 MiB default overflowed on the Go
/// cross-package `run_policy` fixture (#17725). The policy and RQL worker
/// pools use it as well. This lives in core so those lower-level crates can
/// share it without depending on the higher-level runtime crate.
pub const POLICY_HOST_STACK_BYTES: usize = 8 * 1024 * 1024;

pub mod allocation_size;
