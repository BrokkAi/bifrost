//! Protocol-neutral code-intelligence runtime for Bifrost hosts.
//!
//! [`extension`] is the supported application boundary. Other exports are host
//! implementation interfaces and carry no compatibility guarantee.

pub mod code_intelligence;
pub mod extension;

#[cfg(test)]
#[path = "../../../test-support/git.rs"]
pub(crate) mod test_git_support;

pub use brokk_bifrost_analysis::{CancellationToken, analyzer};
pub use brokk_bifrost_flow as flow;
pub use brokk_bifrost_policy as policy;
pub use brokk_bifrost_rql as rql;
// Ensure standalone runtime consumers link the complete language-support tables
// (`__brokk_bifrost_language_supports_v1` and
// `__brokk_bifrost_store_language_supports_v1`) even when they do not depend on
// `brokk-bifrost-tools` directly.
use brokk_bifrost_tools as _;
pub use code_intelligence::CodeIntelligenceRuntime;
