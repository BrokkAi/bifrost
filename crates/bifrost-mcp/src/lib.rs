//! MCP host implementation for the `brokk-bifrost` facade.

//!
//! Internal implementation detail of `brokk-bifrost`; no stability guarantees --
//! depend on `brokk-bifrost` instead.

pub use brokk_bifrost_analysis::{
    AnalyzerConfig, BIFROST_IGNORE_FILE_NAME, CancellationToken, FilesystemProject, Project,
    ProjectFile, SubsetCoverage, WorkspaceAnalyzer, WorkspaceFileListingCache, analyzer, cache_db,
    cache_gc, cancellation, collect_workspace_files, git_file, gitblob, hash, panic_report,
    path_normalization, path_utils, profiling, workspace_document,
};
pub use brokk_bifrost_flow_lib as flow;
use brokk_bifrost_language_registry as _;
pub use brokk_bifrost_policy_api as policy;
pub use brokk_bifrost_rql_api::{self as rql, sexp};
pub use brokk_bifrost_runtime::{CodeIntelligenceRuntime, code_intelligence};
pub use brokk_bifrost_tools::{
    blast_radius, code_quality, cyclomatic_complexity_diff, diff_analysis, diff_scoring,
    file_tools, function_sources, searchtools, searchtools_render, symbol_rename,
};

pub mod analyzer_pool;
mod call_path_query;
mod diagnostic_paging;
pub mod flow_query;
pub mod mcp_cli;
pub mod mcp_common;
pub mod mcp_core;
pub mod mcp_diff;
pub mod mcp_extended;
mod mcp_lsp;
pub mod mcp_registry;
pub mod mcp_slopcop;
pub mod mcp_text;
pub mod ordered_transport;
mod output_schemas;
mod panic_retirement;
mod project_watcher;
mod revision_record;
pub mod rmcp_host;
pub mod scoped_project;
pub mod searchtools_service;
pub mod tool_arguments;

#[cfg(test)]
#[path = "../../../test-support/git.rs"]
pub(crate) mod test_git_support;

#[cfg(test)]
#[path = "../../../test-support/ignore_home.rs"]
pub(crate) mod test_ignore_home;

pub use project_watcher::{ChangeDelta, ProjectChangeWatcher};
pub use searchtools_service::{
    SearchToolsService, SearchToolsServiceError, SearchToolsServiceErrorCode, ToolOutput,
};

/// Process-boundary constants used by the repository benchmark application.
#[doc(hidden)]
pub mod benchmark_api {
    pub use crate::mcp_common::{
        BENCHMARK_MCP_REQUEST_BUDGET_SECS, BENCHMARK_PROFILE_BOUNDARY_MARKER,
        BENCHMARK_PROFILE_BOUNDARY_METHOD, MCP_ANALYZER_REQUEST_BUDGET_SECS_ENV,
        MCP_FILE_WATCHER_ENV,
    };
    pub use crate::searchtools_service::WORKSPACE_SNAPSHOT_NOT_READY_MESSAGE;
}

mod workspace_progress;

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
