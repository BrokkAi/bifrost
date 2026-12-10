//! Protocol-neutral code-intelligence runtime for Bifrost hosts.
//!
//! [`extension`] is the supported application boundary. Other exports are host
//! implementation interfaces and carry no compatibility guarantee.

pub mod code_intelligence;
pub mod extension;

/// The stack size a Bifrost host gives the thread that runs the policy
/// pipeline.
///
/// Policy lowering and evaluation walk a bounded but deep chain of large
/// frames (#4573), so the CLI gives its whole command this stack instead of a
/// platform main-thread default. Every host that runs the pipeline directly
/// uses the same size. The MCP server sizes its tokio worker and blocking-pool
/// threads to it because tokio's 2 MiB default overflowed on the Go
/// cross-package `run_policy` fixture (#17725).
pub const POLICY_HOST_STACK_BYTES: usize = 8 * 1024 * 1024;

#[cfg(test)]
#[path = "../../../test-support/git.rs"]
pub(crate) mod test_git_support;

pub use brokk_bifrost_analysis::{CancellationToken, analyzer};
pub use brokk_bifrost_flow_lib as flow;
pub use brokk_bifrost_policy_api as policy;
pub use brokk_bifrost_rql_api as rql;
// Ensure standalone runtime consumers link the complete language-support tables
// (`__brokk_bifrost_language_supports_v1` and
// `__brokk_bifrost_store_language_supports_v1`) even when they do not depend on
// the language assembly crate directly.
use brokk_bifrost_language_registry as _;
// Ensure runtime hosts link the store provider that defines the
// `__brokk_bifrost_store_*_v1` seams brokk-bifrost-resolution-api references
// (#17738). It is the only provider, so this holds with or without
// standalone-backends; the facade anchors the same crate.
extern crate brokk_bifrost_store as _;
pub use code_intelligence::CodeIntelligenceRuntime;

// Standalone consumers link the RQL executor; the facade supplies its own.
#[cfg(feature = "standalone-backends")]
use brokk_bifrost_rql as _;

#[cfg(feature = "standalone-backends")]
use brokk_bifrost_flow as _;

#[cfg(all(test, not(feature = "standalone-backends")))]
use brokk_bifrost_flow as _;
// Unit tests also link the executor when standalone defaults are disabled.
#[cfg(all(test, not(feature = "standalone-backends")))]
use brokk_bifrost_rql as _;

// Standalone hosts and no-default unit tests provide the policy backend.
#[cfg(feature = "standalone-backends")]
use brokk_bifrost_policy as _;
#[cfg(all(test, not(feature = "standalone-backends")))]
use brokk_bifrost_policy as _;
