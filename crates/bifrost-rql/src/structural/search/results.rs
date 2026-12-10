//! Backend-side result envelope. The result, evidence, provenance, coverage,
//! diagnostic and selector-row contract types live in
//! `brokk-bifrost-rql-api`; this module re-exports them under their historical
//! paths and keeps the pieces that carry executor-internal state.

use super::*;
use brokk_bifrost_rql_api::engine::handle::BackendBox;

pub use brokk_bifrost_rql_api::structural::results::*;
pub use brokk_bifrost_rql_api::structural::rows::*;
pub use brokk_bifrost_rql_api::structural::search::detailed_result::{
    DetailedCodeQueryResult, DetailedQueryResult,
};

#[cfg(feature = "query-result-fixtures")]
mod fixtures;
#[cfg(feature = "query-result-fixtures")]
pub use fixtures::code_query_result_fixtures_json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnionExecutionStrategy {
    Auto,
    Sequential,
    Parallel,
}

pub use brokk_bifrost_rql_api::structural::host_reports::CodeQueryResponse;

/// Backend-side view of the opaque census handle a detailed result carries
/// for the contract crate.
pub(super) trait DetailedBackendExt {
    /// The sites behind `budgeted_work.candidate_sites`; `None` is empty.
    fn candidate_sites(&self) -> Option<&brokk_bifrost_core::hash::HashSet<SeedSite>>;
}

impl<I> DetailedBackendExt for DetailedQueryResult<I> {
    fn candidate_sites(&self) -> Option<&brokk_bifrost_core::hash::HashSet<SeedSite>> {
        self.candidate_site_set.as_ref().map(|sites| {
            sites
                .downcast_ref()
                .expect("candidate sites are created by this executor")
        })
    }
}

/// The execution profile of a profiled result, for tests.
#[cfg(test)]
pub(crate) trait DetailedProfileExt {
    fn execution_profile(&self) -> Option<&QueryExecutionProfile>;
}

#[cfg(test)]
impl<I> DetailedProfileExt for DetailedQueryResult<I> {
    fn execution_profile(&self) -> Option<&QueryExecutionProfile> {
        self.profile.as_ref().map(|profile| {
            profile
                .downcast_ref()
                .expect("execution profiles are created by this executor")
        })
    }
}

pub(crate) fn candidate_site_handle(
    sites: brokk_bifrost_core::hash::HashSet<SeedSite>,
) -> Option<BackendBox> {
    (!sites.is_empty()).then(|| BackendBox::new(sites))
}
