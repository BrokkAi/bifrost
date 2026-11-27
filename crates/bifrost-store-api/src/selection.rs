//! Typed availability and freshness outcomes for a selected resolution read.

use git2::Oid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissingDefinitionReason {
    UnprojectedDefinition {
        target_files: Vec<(String, Oid)>,
    },
    UncertifiedDefinition,
    RustPlacementUnpublished,
    /// Only fixed language-universe targets, pending the consumer shadow proof.
    UniverseDefinition,
    UnplacedDefinition,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedResolutionUnavailable {
    NestedRustOperation,
    CatalogInputUnavailable {
        reason: &'static str,
    },
    NativeDemandUnavailable {
        storage_language: String,
        persisted_relative_path: String,
    },
    JvmContextUnavailable {
        storage_language: String,
        persisted_relative_path: String,
    },
    GoContextUnavailable {
        persisted_relative_path: String,
    },
    MissingWorkspaceSnapshot {
        storage_language: String,
    },
    MissingProducerEpoch {
        storage_language: String,
    },
    MissingBlob {
        storage_language: String,
        persisted_relative_path: String,
    },
    BlobGenerationMismatch {
        storage_language: String,
        persisted_relative_path: String,
    },
    IncompleteParsedBlob {
        storage_language: String,
        persisted_relative_path: String,
    },
    MissingInterior {
        storage_language: String,
        persisted_relative_path: String,
    },
    IncompleteInterior {
        storage_language: String,
        persisted_relative_path: String,
    },
    InteriorOwnershipMismatch {
        storage_language: String,
        persisted_relative_path: String,
    },
    MissingTransientReplacement {
        storage_language: String,
        persisted_relative_path: String,
    },
    MissingTransientOverlayInput {
        storage_language: String,
        persisted_relative_path: String,
    },
    MissingDefinitionUnit {
        reason: MissingDefinitionReason,
        storage_language: String,
        persisted_relative_path: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedResolutionStale {
    NativeContextPublication {
        storage_language: String,
    },
    WorkspaceRevision {
        storage_language: String,
    },
    AnalysisGeneration {
        storage_language: String,
    },
    ProducerEpoch {
        storage_language: String,
    },
    MountInventoryChanged,
    /// While this operation had lent the in-memory fallback's writer
    /// connection, another user wrote rows or schema there that an ordinary
    /// selection read never writes, so its temp selection is no longer known
    /// to be the one it installed.
    TransientAnalysisGeneration {
        expected: u64,
        actual: u64,
    },
    TransientOverlayChanged {
        storage_language: String,
        persisted_relative_path: String,
        expected_content_digest: [u8; 32],
        actual_content_digest: Option<[u8; 32]>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedResolutionRevalidationOutcome {
    Current,
    Cancelled,
    Stale(SelectedResolutionStale),
}

/// Why a selected operation ran the legacy path instead of the native one.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedResolutionFallbackReason {
    Unavailable(SelectedResolutionUnavailable),
    Stale(SelectedResolutionStale),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedResolutionOverlayIntent {
    Replacement,
    Removal,
}

impl SelectedResolutionOverlayIntent {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replacement => "replacement",
            Self::Removal => "removal",
        }
    }

    pub fn from_label(value: &str) -> Option<Self> {
        match value {
            "replacement" => Some(Self::Replacement),
            "removal" => Some(Self::Removal),
            _ => None,
        }
    }

    pub const fn expected_transient_replacement_count(self) -> u32 {
        match self {
            Self::Replacement => 1,
            Self::Removal => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionOverlayMask {
    storage_language: String,
    persisted_relative_path: String,
    intent: SelectedResolutionOverlayIntent,
}

impl SelectedResolutionOverlayMask {
    #[doc(hidden)]
    pub fn replacement(
        storage_language: impl Into<String>,
        persisted_relative_path: impl Into<String>,
    ) -> Self {
        Self::new(
            storage_language,
            persisted_relative_path,
            SelectedResolutionOverlayIntent::Replacement,
        )
    }

    #[doc(hidden)]
    pub fn removal(
        storage_language: impl Into<String>,
        persisted_relative_path: impl Into<String>,
    ) -> Self {
        Self::new(
            storage_language,
            persisted_relative_path,
            SelectedResolutionOverlayIntent::Removal,
        )
    }

    fn new(
        storage_language: impl Into<String>,
        persisted_relative_path: impl Into<String>,
        intent: SelectedResolutionOverlayIntent,
    ) -> Self {
        let storage_language = storage_language.into();
        let persisted_relative_path = persisted_relative_path.into();
        assert!(
            !storage_language.is_empty(),
            "selected resolution mask needs a storage language"
        );
        assert!(
            !persisted_relative_path.is_empty(),
            "selected resolution mask needs a persisted relative path"
        );
        Self {
            storage_language,
            persisted_relative_path,
            intent,
        }
    }

    #[doc(hidden)]
    pub fn storage_language(&self) -> &str {
        &self.storage_language
    }

    #[doc(hidden)]
    pub fn persisted_relative_path(&self) -> &str {
        &self.persisted_relative_path
    }

    #[doc(hidden)]
    pub const fn intent(&self) -> SelectedResolutionOverlayIntent {
        self.intent
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedResolutionOverlayAuthority {
    LiveOverlay { content_digest: [u8; 32] },
    Counterfactual { base_content_digest: [u8; 32] },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_intent_labels_round_trip_and_fix_the_replacement_count() {
        for (intent, label, count) in [
            (
                SelectedResolutionOverlayIntent::Replacement,
                "replacement",
                1,
            ),
            (SelectedResolutionOverlayIntent::Removal, "removal", 0),
        ] {
            assert_eq!(intent.as_str(), label);
            assert_eq!(
                SelectedResolutionOverlayIntent::from_label(label),
                Some(intent)
            );
            assert_eq!(intent.expected_transient_replacement_count(), count);
        }
        assert_eq!(
            SelectedResolutionOverlayIntent::from_label("Replacement"),
            None
        );
    }

    #[test]
    fn overlay_masks_record_their_intent() {
        let replacement = SelectedResolutionOverlayMask::replacement("rust", "src/lib.rs");
        let removal = SelectedResolutionOverlayMask::removal("rust", "src/lib.rs");
        assert_eq!(
            replacement.intent(),
            SelectedResolutionOverlayIntent::Replacement
        );
        assert_eq!(removal.intent(), SelectedResolutionOverlayIntent::Removal);
        assert_eq!(replacement.storage_language(), "rust");
        assert_eq!(removal.persisted_relative_path(), "src/lib.rs");
        assert_ne!(replacement, removal);
    }

    #[test]
    #[should_panic(expected = "needs a persisted relative path")]
    fn overlay_mask_rejects_an_empty_path() {
        SelectedResolutionOverlayMask::removal("rust", "");
    }
}

use crate::error::Result;
use crate::resolution::ResolutionCompletion;
use brokk_bifrost_core::CancellationToken;
#[doc(hidden)]
#[derive(Debug)]
pub enum SelectedResolutionOperationOutcome<T> {
    Native(T),
    Unavailable(SelectedResolutionUnavailable),
    Stale(SelectedResolutionStale),
    Cancelled(ResolutionCompletion),
}

#[doc(hidden)]
pub enum SelectedResolutionOperationResult<T> {
    Native(T),
    Legacy {
        value: T,
        reason: SelectedResolutionFallbackReason,
    },
    Cancelled(ResolutionCompletion),
}

#[doc(hidden)]
pub fn run_selected_resolution_legacy<T, R>(
    cancellation: &CancellationToken,
    reason: R,
    legacy: impl FnOnce() -> Result<T>,
) -> Result<Option<(T, R)>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let result = legacy();
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some((result?, reason)))
}

impl<T> SelectedResolutionOperationOutcome<T> {
    /// Run legacy only after the complete native attempt has been discarded.
    /// Store errors never construct this enum and are therefore structurally
    /// ineligible for fallback.
    #[doc(hidden)]
    pub fn with_legacy(
        self,
        cancellation: &CancellationToken,
        legacy: impl FnOnce() -> Result<T>,
    ) -> Result<SelectedResolutionOperationResult<T>> {
        Ok(match self {
            Self::Native(value) => SelectedResolutionOperationResult::Native(value),
            Self::Unavailable(reason) => {
                let Some((value, reason)) = run_selected_resolution_legacy(
                    cancellation,
                    SelectedResolutionFallbackReason::Unavailable(reason),
                    legacy,
                )?
                else {
                    return Ok(SelectedResolutionOperationResult::Cancelled(
                        ResolutionCompletion::incomplete([
                            crate::resolution::ResolutionIncompleteReason::Cancelled,
                        ]),
                    ));
                };
                SelectedResolutionOperationResult::Legacy { value, reason }
            }
            Self::Stale(reason) => {
                let Some((value, reason)) = run_selected_resolution_legacy(
                    cancellation,
                    SelectedResolutionFallbackReason::Stale(reason),
                    legacy,
                )?
                else {
                    return Ok(SelectedResolutionOperationResult::Cancelled(
                        ResolutionCompletion::incomplete([
                            crate::resolution::ResolutionIncompleteReason::Cancelled,
                        ]),
                    ));
                };
                SelectedResolutionOperationResult::Legacy { value, reason }
            }
            Self::Cancelled(completion) => SelectedResolutionOperationResult::Cancelled(completion),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedResolutionLocated<T> {
    Found(T),
    Missing(ReferenceInventoryCompleteness),
}

/// Evidence for absence from the selected producer reference inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum ReferenceInventoryCompleteness {
    Certified,
    Incomplete(ResolutionCompletion),
    Unavailable,
}

/// Exact head identity selected by the native operation. Generic applications
/// are deliberately excluded until their selected structure is available.
#[derive(Clone)]
pub enum SelectedTypeOwner {
    Source(brokk_bifrost_core::analyzer::model::CodeUnit),
    Model(brokk_bifrost_semantic::analyzer::semantic_model::ModelSymbolRef),
    Intrinsic(crate::resolution::universe::UniverseEntry),
    ExternalPath(Vec<String>),
}

pub struct BinaryOperationTypeProof {
    pub value: Option<crate::resolution::ResolutionSlotValue>,
    pub completion: crate::resolution::ResolutionCompletion,
}
