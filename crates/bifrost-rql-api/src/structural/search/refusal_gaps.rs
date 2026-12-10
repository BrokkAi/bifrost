//! The refused-source coverage of one plan, computed outside unit execution.

use crate::structural::DiagnosticLanguageFamily;
use crate::structural::results::{CodeQueryDiagnostic, GapReceipt};
use brokk_bifrost_core::hash::HashMap;
use std::collections::BTreeSet;

/// The refused-source coverage of one plan; see
/// [`plan_refused_source_gaps`](crate::engine::wrappers::plan_refused_source_gaps).
#[derive(Debug)]
pub struct RefusedSourceGaps {
    /// One `source_admission_refused` diagnostic per refused file, by path.
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    /// Exhaustive row attribution established by the plan's refusal walk.
    pub gap_receipt: GapReceipt,
    /// The workspace-relative path of every refused file reported, in the
    /// diagnostics' order, whether or not its row attribution survived.
    pub paths: Vec<String>,
    /// Language families each refused file reached, parallel to `diagnostics`.
    #[doc(hidden)]
    pub reached_families: Vec<BTreeSet<Option<DiagnosticLanguageFamily>>>,
    /// Whether each refused file is a workspace-wide listing omission, parallel
    /// to `diagnostics`. Such a gap covers every language and path.
    #[doc(hidden)]
    pub reached_global: Vec<bool>,
    /// An exclusion or absence input has a refused source that can affect
    /// rows anywhere in the result (including union representative choice).
    pub withholds_all_difference_rows: bool,
    /// Files withheld by differences on the root's left minuend spine.
    pub withheld_difference_paths: BTreeSet<String>,
    /// Affected file-scoped differences outside the root's left minuend spine
    /// cannot be filtered after unit assembly, because their rows are mixed
    /// with siblings.
    pub requires_node_scoped_withholding: bool,
    #[doc(hidden)]
    pub difference_nodes: HashMap<Vec<usize>, RefusedDifferenceRows>,
    /// Whether cancellation stopped the pass; the other fields are then
    /// partial, and the caller reports the cancellation.
    pub cancelled: bool,
}

impl Default for RefusedSourceGaps {
    fn default() -> Self {
        Self {
            diagnostics: Vec::new(),
            gap_receipt: GapReceipt::NoGap,
            paths: Vec::new(),
            reached_families: Vec::new(),
            reached_global: Vec::new(),
            withholds_all_difference_rows: false,
            withheld_difference_paths: BTreeSet::new(),
            requires_node_scoped_withholding: false,
            difference_nodes: HashMap::default(),
            cancelled: false,
        }
    }
}

#[doc(hidden)]
#[derive(Debug, Default)]
pub struct RefusedDifferenceRows {
    pub global: bool,
    pub paths: BTreeSet<String>,
}
