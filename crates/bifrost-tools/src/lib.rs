//! Product-facing code intelligence, quality reports, and workspace tools.

// Anchor __brokk_bifrost_store_backend_v1 for hosts linking this crate.
extern crate brokk_bifrost_store as _;

pub mod blast_radius;
pub mod code_quality;
pub mod cyclomatic_complexity_diff;
pub mod diff_analysis;
pub mod diff_scoring;
pub mod file_graph;
pub mod file_tools;
pub mod function_sources;
pub mod model_context;
pub use brokk_bifrost_analysis::program_point_selection;
pub mod relevance;
pub mod result_incomplete;
pub mod searchtools;
pub mod searchtools_render;
pub use brokk_bifrost_analysis::site_context;
pub mod symbol_rename;

#[cfg(any(test, feature = "test-support"))]
pub mod native_resolution_test_support {
    pub use crate::blast_radius::{
        SelectedMissingTestsTelemetry, missing_tests_at_root_with_selected_inverse_index,
    };
    pub use crate::relevance::{SelectedExactRelevanceTelemetry, SelectedExactUsageGraphLifecycle};
    pub use crate::searchtools::{
        MostRelevantFile, MostRelevantFilesIncompleteReason, MostRelevantFilesParams,
        MostRelevantFilesRankingMode, MostRelevantFilesResult,
        most_relevant_files_with_selected_exact_graph_builder,
    };
    pub use crate::searchtools::{
        SelectedUsageGraphBuildOutcome, SelectedUsageGraphTelemetry,
        build_selected_unscoped_usage_graph,
    };
    pub use brokk_bifrost_analysis::native_resolution_test_support::*;
    #[cfg(test)]
    pub use brokk_bifrost_jvm_analysis::native_resolution_test_support::*;
}

#[cfg(test)]
#[doc(hidden)]
pub mod engine_tests;

// Engine fixture paths used by relocated unit-test modules.
#[cfg(test)]
use brokk_bifrost_analysis::*;

#[cfg(test)]
#[path = "../../../test-support/scratch_cache.rs"]
mod scratch_cache;

#[cfg(test)]
use brokk_bifrost_language_registry as _;

#[cfg(test)]
use brokk_bifrost_rust_analysis::analyzer;

#[cfg(test)]
#[doc(hidden)]
pub mod language_test_support;

#[cfg(test)]
#[doc(hidden)]
pub mod selection_fixture_support;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod store_test_support;
