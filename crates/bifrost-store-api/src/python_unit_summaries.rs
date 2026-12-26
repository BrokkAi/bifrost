//! Request-local Python summary evidence without language or database dependencies.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PythonEnvironmentReadyWitness {
    pub incarnation: crate::snapshot::WorkspaceProjectionIncarnation,
    pub summary_id: Option<i64>,
}

/// Authority for placement, separate from execution or installed-provider proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PythonSummaryAuthority {
    /// Selected Project packaging and package-marker evidence; order is unknown.
    Workspace,
    /// Explicit roots supplied by the native validation caller, not sys.path proof.
    SuppliedAnalysis,
    /// Retained identity of an already checked declared runtime environment.
    /// This digest is NOT the request-lived provider proof.
    CheckedRuntime { project_config_digest: [u8; 32] },
}
impl PythonSummaryAuthority {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::SuppliedAnalysis => "supplied_analysis",
            Self::CheckedRuntime { .. } => "checked_runtime",
        }
    }
}

/// Runtime and typing inventories never stand in for one another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PythonSummaryObservation {
    Runtime,
    Typing,
}
impl PythonSummaryObservation {
    pub fn label(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Typing => "typing",
        }
    }
}

/// Why the persisted summary does not describe one overlay member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PythonUncoveredCause {
    /// The overlay adds a path the persisted selection lacks.
    Added,
    /// The overlay removes a persisted path.
    Removed,
    /// The replacement's member input differs from the persisted blob's.
    InputChanged,
    /// A member input is unreadable: an admitted blob lacks the current surface list.
    InputUnproved,
}

impl PythonUncoveredCause {
    pub fn label(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::InputChanged => "input_changed",
            Self::InputUnproved => "input_unproved",
        }
    }
}

/// Request-local proof of which overlay members the selected persisted summary
/// still describes. The selected mount inventory owns membership; this value
/// holds only the overlay delta (sorted by path), never a workspace copy.
/// A replacement keeps coverage when its `MemberInput` equals the recorded
/// member input and the selected path set is unchanged; `retained` lists those
/// covered replacements and `uncovered` the rest, each with its cause. The
/// predicate is the shared `selected_unit_member_mounts` witness. Roots and spellings derive
/// from selected paths, package markers (surface inputs) and configuration;
/// configuration changes re-project the analyzer and select another summary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PythonSummaryCoverage {
    retained: Vec<String>,
    uncovered: Vec<(String, PythonUncoveredCause)>,
}

impl PythonSummaryCoverage {
    pub fn new(retained: Vec<String>, uncovered: Vec<(String, PythonUncoveredCause)>) -> Self {
        debug_assert!(retained.windows(2).all(|pair| pair[0] < pair[1]));
        debug_assert!(uncovered.windows(2).all(|pair| pair[0].0 < pair[1].0));
        Self {
            retained,
            uncovered,
        }
    }
    /// Replacements with an equal member input, in path order.
    pub fn retained(&self) -> &[String] {
        &self.retained
    }
    /// Members the summary does not describe, in path order.
    pub fn uncovered(&self) -> &[(String, PythonUncoveredCause)] {
        &self.uncovered
    }
    /// Members whose summary rows cannot be used, with typed cause labels.
    /// Covered replacements read current mount facts through the shared view.
    pub fn unusable(&self) -> Vec<(&str, &'static str)> {
        self.uncovered
            .iter()
            .map(|(path, cause)| (path.as_str(), cause.label()))
            .collect()
    }
}

/// Receipt counts summary reconciliation separately from parse/lowering input work.
#[derive(Debug)]
pub struct PythonSummaryReceipt {
    pub elapsed_micros: u128,
    pub statements: usize,
    pub rows_written: usize,
    pub derived: usize,
    pub unchanged: usize,
    pub cancelled: bool,
    pub failed: Vec<(String, String)>,
}

/// Selected dynamic member read with decoded name evidence.
#[derive(Clone, Debug)]
pub struct PythonUnknownNameRead {
    pub persisted_relative_path: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub name_kind: u8,
    pub names: Vec<String>,
}

/// One file's canonical placement and the manifest authority that selected it.
#[derive(Debug)]
pub enum PythonWorkspaceRoot {
    Selected {
        canonical: PathBuf,
        declared: Option<PathBuf>,
    },
    Unknown {
        manifest: PathBuf,
        cause: PythonWorkspaceRootUnknownCause,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PythonWorkspaceRootUnknownCause {
    Unavailable,
    InvalidToml,
    InvalidTomlShape,
    InvalidSetupSyntax,
    DynamicSetupArguments,
    UnsupportedPackagingShape,
}

use std::path::PathBuf;
