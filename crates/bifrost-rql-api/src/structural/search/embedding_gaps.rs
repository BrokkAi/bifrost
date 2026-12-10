//! Embedded-template coverage returned by the executor seam.

use crate::structural::results::{CodeQueryDiagnostic, GapReceipt, GapSite};

/// Embedded-template coverage for one plan; mirrors `RefusedSourceGaps`
/// operator-level `withheld_rows_path` withdrawal and `Except` widening.
#[derive(Debug)]
pub struct UnanalyzedEmbeddingGaps {
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    /// Producer origins, in the same order as `diagnostics`; None is an
    /// unretainable placed path, not an unplaced run-wide observation.
    pub origins: Vec<Option<GapSite>>,
    /// Exhaustive row attribution established by the plan's leaf walk.
    pub gap_receipt: GapReceipt,
    pub requires_whole_execution: bool,
    pub cancelled: bool,
}

impl Default for UnanalyzedEmbeddingGaps {
    fn default() -> Self {
        Self {
            diagnostics: Vec::new(),
            origins: Vec::new(),
            gap_receipt: GapReceipt::NoGap,
            requires_whole_execution: false,
            cancelled: false,
        }
    }
}
