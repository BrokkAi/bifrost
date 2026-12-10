use brokk_bifrost_analysis::analyzer::CodeUnit;

/// The declarations whose call-site suffix may contribute a row or an
/// incomplete diagnostic, or why the probe could not decide.
#[derive(Debug, Clone)]
pub enum BoundedReachabilityProbeOutcome {
    Complete(Vec<CodeUnit>),
    Incomplete(String),
}
