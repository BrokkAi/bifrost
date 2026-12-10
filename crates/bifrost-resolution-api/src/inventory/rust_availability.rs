//! Selected Rust unit availability and activity outcomes that the inventory
//! reads return. Plain data: the store computes them, the Rust route layer
//! interprets them.

use brokk_bifrost_rust::selected_context::RustTargetRootUnavailableReason;
use brokk_bifrost_store_api::error::{Result, StoreError};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct RustUnavailableUnitCause {
    pub manifest: PathBuf,
    pub target_name: String,
    pub declared_root: PathBuf,
    pub reason: RustTargetRootUnavailableReason,
}

#[derive(Debug, Clone)]
pub enum RustUnitAvailability {
    Published {
        input: [u8; 32],
        complete: bool,
    },
    IntentionallyUnavailable {
        cause: RustUnavailableUnitCause,
        evidence: [u8; 32],
    },
    Unpublished,
    /// An incomplete, settled roster cannot establish this unit.
    Unknown,
    Stale,
}

impl RustUnitAvailability {
    /// A withdrawn selected publication must be retried against a fresh selection.
    pub fn require_published_or_stale(&self, unit: &[u8; 32]) -> Result<()> {
        match self {
            Self::Unpublished => Err(StoreError::stale_resolution(format!(
                "unpublished selected Rust unit {unit:02x?}"
            ))),
            Self::Published { .. }
            | Self::IntentionallyUnavailable { .. }
            | Self::Unknown
            | Self::Stale => Ok(()),
        }
    }
}

/// Selected Rust crate membership. A published summary with incomplete
/// topology gives a partial answer; missing publication leaves it unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustSelectedUnitsPublication {
    Published {
        partial: Vec<[u8; 32]>,
        discovery_complete: bool,
    },
    Unpublished(Vec<[u8; 32]>),
}

/// Configuration activity of a caller blob across its selected Cargo routes.
/// Only `Inactive` is sufficient evidence to exclude a caller from analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum RustBlobActivity {
    Active,
    Inactive,
    Unknown,
}

impl RustBlobActivity {
    /// The verdict a stored activation stands for: 1 active, 0 inactive, -1
    /// unknown. `rust_file_activity.sql` defines the activation.
    pub fn from_activation(activation: i64) -> Self {
        debug_assert!((-1..=1).contains(&activation));
        match activation {
            1 => Self::Active,
            0 => Self::Inactive,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone)]
pub enum RustFileUnitAvailabilityEntry {
    Available(RustUnitAvailability),
    MissingClaim,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustLocalGlobNameAbsenceEvidence {
    pub answer: brokk_bifrost_rust::graph_support::RustGlobNameAbsence,
    /// Every unit key consulted directly, transitively, or negatively, in
    /// ascending byte order. When there are no routes, this is empty.
    pub consulted_unit_keys: std::collections::BTreeSet<[u8; 32]>,
    pub stale_foreign_blockers: bool,
    pub stale_mismatches: Vec<String>,
    pub unrecordable_dependency: bool,
}

/// Conditional evidence for a named explicit import through selected local glob routes.
/// The target's namespace remains a caller obligation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustGlobExternalImportLeaf {
    pub module: String,
    pub file: String,
    pub visible_name: String,
    pub written_path: Vec<String>,
    pub declaration_start: usize,
    pub declaration_end: usize,
    pub target_start: Option<usize>,
    pub target_end: Option<usize>,
}

/// A routed parent whose published macro inventory contains no contradiction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustGlobUndeterminedParent {
    pub module: String,
    pub file: String,
    pub published_paths: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustGlobRootEvidence {
    pub module: String,
    pub file: String,
    pub has_endpoints: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustGlobExternalImportEvidence {
    pub stopped: bool,
    pub sql_statements: u64,
    pub consulted_files: std::collections::BTreeSet<String>,
    pub leaf: Option<RustGlobExternalImportLeaf>,
    pub undetermined: Option<RustGlobUndeterminedParent>,
    pub root: Option<RustGlobRootEvidence>,
    pub consulted_unit_keys: std::collections::BTreeSet<[u8; 32]>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16776: a legitimately withdrawn Rust summary was reported as corrupt"
    )]
    fn withdrawn_selection_is_retryable_while_other_states_are_unchanged() {
        let key = [1; 32];
        let error = RustUnitAvailability::Unpublished
            .require_published_or_stale(&key)
            .unwrap_err();
        assert!(error.is_stale_resolution() && !error.is_corrupt());
        for state in [
            RustUnitAvailability::Published {
                input: key,
                complete: true,
            },
            RustUnitAvailability::Stale,
            RustUnitAvailability::Unknown,
        ] {
            assert!(state.require_published_or_stale(&key).is_ok());
        }
    }
}
