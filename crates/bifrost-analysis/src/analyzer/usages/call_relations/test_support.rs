use super::*;

#[doc(hidden)]
pub fn call_span(source: &str, call: &str) -> Range {
    crate::analyzer::usages::test_support::byte_range(source, call)
}

#[doc(hidden)]
pub fn generous_limits() -> CallRelationLimits {
    CallRelationLimits {
        receiver_budget: Default::default(),
        max_files: 1,
        max_source_bytes: usize::MAX,
        max_candidates: 100,
    }
}

#[doc(hidden)]
pub fn dispatch_batch(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    spans: &[Range],
    source: Arc<str>,
) -> Vec<CallDispatchLookup> {
    CallRelationService::dispatch_many_at_bounded(
        analyzer,
        token,
        file,
        spans,
        source,
        generous_limits(),
        None,
    )
}
