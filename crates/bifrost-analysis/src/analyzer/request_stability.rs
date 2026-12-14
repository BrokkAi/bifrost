//! Request stability: which incomplete reasons and read receipts a request may
//! replay, and the fence that makes that sound (#13024, #15461).
//!
//! A request-local memo may replay an answer that carries operational reasons
//! (a provider stop, an unexpanded macro) only if every input those reasons
//! were derived from is pinned by the memo key. [`RequestFence`] is the one
//! definition of those inputs; [`request_stable_incomplete`] classifies a
//! reason under that premise; [`request_stable`] classifies a whole receipt.

use crate::analyzer::QueryReadIncomplete;
use crate::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_core::analyzer::memo_attribution::{ExecutionDependenceProvenance, ReadChannels};
use brokk_bifrost_core::retention_budget::RetainedBytes as _;

/// The overlay state of a [`RequestFence`]. A pending overlay forms no fence.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ModelOverlayKey {
    NotSelected,
    Published(String),
}

/// Every input, other than the question itself, that a request-local memo key
/// must pin so that a replayed answer equals a fresh computation (rule C1).
///
/// A memo key embeds a `RequestFence` whole: a field cannot be dropped from
/// one memo without dropping it from all. It is captured before a lookup,
/// captured again before a hit or an insert, and the entry is used only when
/// the two are equal.
///
/// The store comes from the workspace itself, so the publication stamp always
/// describes the store the workspace analyzer reads and writes. There is no
/// store parameter to get wrong.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RequestFence {
    project_generation: u64,
    project_view_stamp: Option<brokk_bifrost_core::analyzer::project::ProjectViewStamp>,
    input_epoch: u64,
    model_snapshot: Option<String>,
    model_overlay: ModelOverlayKey,
    rust_snapshot: Option<brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId>,
    store_publication: Option<(u64, i64)>,
    stdlib_revision: Option<String>,
}

impl RequestFence {
    /// The fence of `workspace` now, or `None` when no sound fence exists: a
    /// local writer holds the store lock, the model overlay is pending, a
    /// store-backed workspace has no published snapshots, or the stdlib
    /// revision is ambiguous.
    #[doc(hidden)]
    pub fn capture(workspace: &WorkspaceAnalyzer) -> Option<Self> {
        use crate::analyzer::i_analyzer::unattributed_semantic_model_state_for_memo;
        use crate::analyzer::semantic_model::runtime::SemanticModelOverlayRead;

        let analyzer = workspace.analyzer();
        // Read the epoch before sampling the model publication (#14951).
        let input_epoch = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
        let (overlay, snapshot) = unattributed_semantic_model_state_for_memo(analyzer);
        let model_overlay = match overlay {
            SemanticModelOverlayRead::NotSelected => ModelOverlayKey::NotSelected,
            SemanticModelOverlayRead::Published(overlay) => {
                ModelOverlayKey::Published(overlay.active_model_set_hash().to_owned())
            }
            SemanticModelOverlayRead::Pending(_) | SemanticModelOverlayRead::Unavailable(_) => {
                return None;
            }
        };
        let project_generation = analyzer.project().analysis_generation();
        let project_view_stamp = analyzer.project().view_stamp();
        let models = snapshot.as_ref().map(|snapshot| snapshot.active_models());
        let model_snapshot = models.map(|models| models.active_model_set_hash().to_owned());
        let stdlib_revision = models.and_then(|models| {
            let mut revision = None;
            for shard in &models.shards {
                if shard.metadata.manifest.pack_id != "bifrost.rust-stdlib" {
                    continue;
                }
                let this = shard.metadata.manifest.provenance.revision.as_deref()?;
                if revision.is_some_and(|seen| seen != this) {
                    return None;
                }
                revision = Some(this);
            }
            revision.map(str::to_owned)
        });
        let snapshots = analyzer.request_workspace_snapshots_for_reads();
        let rust_snapshot = snapshots
            .as_ref()
            .and_then(|snapshots| snapshots.get("rust").cloned());
        let store_publication = match workspace.store() {
            Some(store) => {
                snapshots.as_ref()?;
                Some(store.rust_drop_proof_publication_stamp()?)
            }
            None => None,
        };
        Some(Self {
            project_generation,
            project_view_stamp,
            input_epoch,
            model_snapshot,
            model_overlay,
            rust_snapshot,
            store_publication,
            stdlib_revision,
        })
    }

    /// The store publication stamp this fence pins.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn store_publication_for_test(&self) -> Option<(u64, i64)> {
        self.store_publication
    }

    /// The analyzer input epoch this fence pins.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn input_epoch_for_test(&self) -> u64 {
        self.input_epoch
    }

    /// Heap bytes this fence owns beyond its inline size, for the retained
    /// size of a key that embeds it.
    #[doc(hidden)]
    pub fn retained_heap_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        let strings = [
            self.model_snapshot.as_ref(),
            self.stdlib_revision.as_ref(),
            match &self.model_overlay {
                ModelOverlayKey::Published(hash) => Some(hash),
                ModelOverlayKey::NotSelected => None,
            },
            self.rust_snapshot
                .as_ref()
                .map(|snapshot| &snapshot.workspace_id.0),
            self.rust_snapshot.as_ref().map(|snapshot| &snapshot.lang),
        ];
        strings
            .into_iter()
            .flatten()
            .map(|text| allocation_size(text.capacity()))
            .sum::<usize>()
            + self.project_view_stamp.as_ref().map_or(0, |stamp| {
                stamp.retained_bytes() - std::mem::size_of_val(stamp)
            })
    }
}

/// Whether a read receipt with these channels and reasons may be replayed
/// anywhere in its request, under a memo key that embeds a [`RequestFence`].
///
/// All of these must hold:
///
/// - the channel clause: no unattributed reads, no budget dependences, no
///   reuse refusal, no store failure, no persistence refusals, and a verdict
///   cause that is not `ConfiguredCap` or `BudgetRefusal`;
/// - every reason is [`request_stable_incomplete`];
/// - no execution dependence lacks a typed reason
///   ([`ReadChannels::has_unexplained_execution_dependence`]);
/// - when the provenance is `Explained` and execution dependences exist, some
///   reason in `incomplete` is execution dependent
///   ([`QueryReadIncomplete::is_execution_dependent`]). The ledger writes
///   `Explained` only from a reason for which that method is true
///   (`AnalyzerQueryContext::record_incomplete_ledger_effects`), so a receipt whose
///   provenance says "a typed reason explains this dependence" while no
///   reason of that kind is on the receipt has lost the reason (a reason and
///   its mark that travelled apart). It is refused rather than trusted (#15461).
/// - an explicit `ExecutionDependent(Other)` verdict is backed by some
///   execution-dependent reason in `incomplete`. `Other` covers failures,
///   cancellation, deadlines and generation changes, which the fence does not
///   pin, and a reuse verdict can be joined into the ledger without counting
///   an execution dependence, so neither provenance check sees it. Only a typed
///   reason establishes that such a dependence is request-stable (#15461).
///
/// A receipt with no reasons and a clean channel set is request-stable.
#[doc(hidden)]
pub fn request_stable(channels: ReadChannels, incomplete: &[QueryReadIncomplete]) -> bool {
    use brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause;
    let has_execution_reason = incomplete
        .iter()
        .any(QueryReadIncomplete::is_execution_dependent);
    let explained_dependence_has_reason = channels.execution_provenance
        != ExecutionDependenceProvenance::Explained
        || channels.execution_dependences == 0
        || has_execution_reason;
    let other_verdict_has_reason =
        !channels.has_verdict_cause(ExecutionCause::Other) || has_execution_reason;
    channels.unattributed_reads == 0
        && channels.budget_dependences == 0
        && !channels.has_unexplained_execution_dependence()
        && !channels.reuse_refused
        && !channels.store_failed
        && channels.persistence_refusals == 0
        && !channels.has_verdict_cause(ExecutionCause::ConfiguredCap)
        && !channels.has_verdict_cause(ExecutionCause::BudgetRefusal)
        && explained_dependence_has_reason
        && other_verdict_has_reason
        && incomplete.iter().all(request_stable_incomplete)
}

/// Whether a stopped inert-Drop proof with these read channels and reasons may
/// be memoized for the rest of its request.
///
/// The receipt must be [`request_stable`], and at least one reason must be
/// operational (carry an execution cause). A receipt with only content reasons
/// is the retained path's decision, not this one's. This is the one admission
/// function for request-local reuse of a stopped proof.
#[doc(hidden)]
pub fn stopped_drop_proof_admitted(
    channels: ReadChannels,
    incomplete: &[QueryReadIncomplete],
) -> bool {
    request_stable(channels, incomplete)
        && incomplete
            .iter()
            .any(QueryReadIncomplete::is_execution_dependent)
}

/// Whether an incomplete reason is a function of the inputs a request fence
/// pins, so a request may replay it instead of recomputing.
///
/// This is not `has_stable_replay_reason`, which asks whether a reason may be
/// persisted as content. The premise (rule C1) is narrower: a reason is
/// request-stable only under a memo key that embeds [`RequestFence`]. The
/// fence pins store writes (the publication stamp), the project view, the
/// analyzer input epoch, the semantic-model overlay and snapshot, the Rust
/// workspace snapshot and the stdlib revision, and the memo's code recaptures
/// it before every insert and hit. Anything the computation read under that
/// key is then unchanged for the life of the entry. A reason that is not
/// provably so (a cancellation, a failure, a pending overlay, a snapshot
/// cause) is transient and returns false, so the answer is recomputed. The
/// matches are exhaustive on purpose: a new variant, kind or cause fails to
/// compile until it is classified here.
///
/// Users of the premise: `InertDropQueryKey` (the request-local inert-Drop
/// proof memo, `workspace_oracle/dispatch.rs`) today, and the planned Rust
/// proof memo key (#15461) next. A key that does not embed a [`RequestFence`]
/// must not call this function.
pub fn request_stable_incomplete(reason: &QueryReadIncomplete) -> bool {
    use brokk_bifrost_core::analyzer::query_read_incomplete::{
        DETERMINISTIC_PROOF_STOP_LABELS, ProofStop,
    };
    match reason {
        QueryReadIncomplete::Attributed(data) => request_stable_incomplete(data.cause()),
        // Belongs to the leader request.
        QueryReadIncomplete::Cancelled
        | QueryReadIncomplete::ProviderNotPrepared
        | QueryReadIncomplete::BudgetRefusal => false,
        // Never content or reusable.
        QueryReadIncomplete::InternalInvariant(_) => false,
        QueryReadIncomplete::ProofStopped { stop, .. } => match stop {
            ProofStop::Content(reason) => DETERMINISTIC_PROOF_STOP_LABELS.contains(reason),
            ProofStop::Provider(reason) => reason.request_reusable(),
            ProofStop::Cancelled(_) | ProofStop::Budget(_) | ProofStop::Snapshot(_) => false,
        },
        // A source read failure: stability is not established.
        QueryReadIncomplete::StructureUnavailable(_) => false,
        // Unclassified semantic failure.
        QueryReadIncomplete::SemanticEvidenceUnavailable(_) => false,
        // The memo key refuses to form while the overlay is pending.
        QueryReadIncomplete::SemanticModelsPending => false,
        // A dependency artifact: decided by the retained path only.
        QueryReadIncomplete::ArtifactUnavailable(_) => false,
        // Snapshot-deterministic by contract, including incomplete inventories.
        QueryReadIncomplete::SemanticEvidenceGap(_) | QueryReadIncomplete::RouteEvidenceGap(_) => {
            true
        }
        QueryReadIncomplete::StoreFailure(_) => false,
        QueryReadIncomplete::GapOrigin(origin) => request_stable_gap_origin(origin),
    }
}

/// A `GapOrigin` reason is built only from a persisted resolution-gap row
/// (see the variant's documentation), so under the memo key every origin is a
/// function of the pinned inputs. Each is listed so that a new one is decided.
fn request_stable_gap_origin(
    origin: &brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin,
) -> bool {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
    use brokk_bifrost_core::analyzer::structural::resolution::{
        HoistingClass, ResolutionGapOrigin,
    };
    match origin {
        ResolutionGapOrigin::Extracted(kind) => match kind {
            ResolutionGapKind::UnsupportedTypeSyntax
            | ResolutionGapKind::UnsupportedExpression
            | ResolutionGapKind::UnsupportedRoute
            | ResolutionGapKind::UnsupportedScopeOrBinder
            | ResolutionGapKind::AmbiguousQualifiedType
            | ResolutionGapKind::InferredType
            | ResolutionGapKind::PostfixArrayDimensions
            | ResolutionGapKind::AmbiguousNumericLiteral
            | ResolutionGapKind::ImplicitConstructor
            | ResolutionGapKind::UnsupportedHierarchyTraversal
            | ResolutionGapKind::UnsupportedVisibility
            | ResolutionGapKind::UnsupportedImplicitReceiver
            | ResolutionGapKind::UnsupportedCallApplicability
            | ResolutionGapKind::UnsupportedPlacementBoundary
            | ResolutionGapKind::MalformedSyntax
            | ResolutionGapKind::UnsupportedMemberScope
            | ResolutionGapKind::UnprovenActivation
            | ResolutionGapKind::GeneratedItemSurface
            | ResolutionGapKind::MacroArgument
            | ResolutionGapKind::UnexpandedItemMacro
            | ResolutionGapKind::UnexpandedImplMacro
            | ResolutionGapKind::UnsupportedExpressionType
            | ResolutionGapKind::FileProgramEvidence
            | ResolutionGapKind::CompilationImportsUnenumerated
            | ResolutionGapKind::UnsupportedLiteralReceiver
            | ResolutionGapKind::UnknownMacroMeaning
            | ResolutionGapKind::ConventionBoundary
            | ResolutionGapKind::UnsuffixedIntegerLiteral
            | ResolutionGapKind::UnsuffixedFloatLiteral => true,
        },
        ResolutionGapOrigin::QualifiedReference => true,
        ResolutionGapOrigin::UnsupportedActivation(
            HoistingClass::SourceOrder | HoistingClass::ScopeWide | HoistingClass::DeclaredHead,
        ) => true,
        ResolutionGapOrigin::MissingBinder => true,
        // A workspace property fixed by the workspace snapshot the key pins.
        ResolutionGapOrigin::ExternalPreludeBoundary => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use brokk_bifrost_core::analyzer::query_read_incomplete::{ProofStop, ProviderProofStop};

    // The former admission set, retained as an independent pre-change oracle.
    const OLD_REUSABLE: &[ProviderProofStop] = &[
        ProviderProofStop::ResolutionUnsupportedSemantic,
        ProviderProofStop::ResolutionReceiverSubclassObligation,
        ProviderProofStop::ResolutionCyclicPrefixDependency,
        ProviderProofStop::ResolutionOpenBoundary,
        ProviderProofStop::ResolutionCyclicExpansion,
        ProviderProofStop::ResolutionInconsistentPrecedence,
        ProviderProofStop::ResolutionOverlayFrontierUnknown,
        ProviderProofStop::ResolutionUnmountedFile,
        ProviderProofStop::ResolutionMacroExpansionContextRequired,
        ProviderProofStop::ResolutionUnknownActivation,
        ProviderProofStop::ResolutionMacroFragmentNoNamespace,
        ProviderProofStop::ResolutionMacroModuleHeadUnbound,
        ProviderProofStop::ResolutionUnprojectedTypeFrontier,
        ProviderProofStop::ResolutionUnprovedClosedWorld,
        ProviderProofStop::ResolutionLexicalBindingUnproven,
    ];

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16912: a later Other verdict must not hide an unbound configured cap"
    )]
    fn request_stable_refuses_cap_hidden_by_other() {
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let cap = ReuseVerdict::ExecutionDependent(ExecutionCause::ConfiguredCap);
        let other = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
        let channels = ReadChannels {
            explicit_verdict: other,
            verdict_causes: cap.cause_bit() | other.cause_bit(),
            ..Default::default()
        };
        let reason = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                ProviderProofStop::CertifiedRustLocalGlobNameAbsenceBridgeUnavailable,
            ),
            scope: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStopScope::GlobalRequestStableGlobAbsence,
        };
        assert!(request_stable(
            ReadChannels {
                verdict_causes: other.cause_bit(),
                ..channels
            },
            std::slice::from_ref(&reason)
        ));
        assert!(!request_stable(channels, &[reason]));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7110: stable glob absence stops were repeatedly proved within a request"
    )]
    fn glob_absence_marker_is_request_only_and_provider_only() {
        use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
        use brokk_bifrost_core::analyzer::query_read_incomplete::ProofStopScope;
        for cause in [
            Cause::Provider,
            Cause::Cancelled,
            Cause::Snapshot,
            Cause::Budget,
        ] {
            for marked in [false, true] {
                let reason = QueryReadIncomplete::ProofStopped {
                    stop: ProofStop::with_cause(
                        if marked {
                            ProviderProofStop::CertifiedRustLocalGlobNameAbsenceBridgeUnavailable
                        } else {
                            ProviderProofStop::RustLocalGlobNameAbsenceBridgeUnavailable
                        },
                        cause,
                    ),
                    scope: if marked {
                        ProofStopScope::GlobalRequestStableGlobAbsence
                    } else {
                        ProofStopScope::Global
                    },
                };
                assert_eq!(
                    request_stable_incomplete(&reason),
                    marked && cause == Cause::Provider
                );
                assert!(!reason.has_stable_replay_reason());
                assert!(reason.canonical_replay_key().is_none());
                let unmarked = QueryReadIncomplete::ProofStopped {
                    stop: ProofStop::with_cause(
                        ProviderProofStop::RustLocalGlobNameAbsenceBridgeUnavailable,
                        cause,
                    ),
                    scope: ProofStopScope::Global,
                };
                assert_eq!(format!("{reason:?}"), format!("{unmarked:?}"));
                assert_eq!(reason.answer_order_key(), unmarked.answer_order_key());
                assert_eq!(reason.execution_cause(), unmarked.execution_cause());
                // The stopped-proof receipt owns replay of the exact channels
                // and causes; the marker must survive that in-memory replay.
                use crate::analyzer::i_analyzer::{IAnalyzer, QueryReadReceipt};
                let analyzer = crate::analyzer::MultiAnalyzer::default();
                let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
                    analyzer.record_read(crate::analyzer::ReadKey::Configuration(
                        crate::analyzer::semantic::ids::StableDigest::sha256(b"glob selection"),
                    ));
                    analyzer.record_query_incomplete(reason.clone());
                });
                assert_eq!(
                    receipt.reusable_for_stopped_drop_proof(),
                    marked && cause == Cause::Provider
                );
                let (_, replay) =
                    QueryReadReceipt::capture_deferred(&analyzer, || receipt.replay(&analyzer));
                assert_eq!(receipt.incomplete_reasons(), replay.incomplete_reasons());
                assert_eq!(receipt.channels(), replay.channels());
                assert_eq!(receipt.digest(), replay.digest());
            }
        }
        let unrelated = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustMembershipOverlaid),
            scope: ProofStopScope::GlobalRequestStableGlobAbsence,
        };
        assert!(!request_stable_incomplete(&unrelated));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16331: stable Provider stops caused the same request proof to be recomputed"
    )]
    fn provider_stop_receipt_admission_preserves_sibling_failures() {
        use crate::analyzer::i_analyzer::{IAnalyzer, QueryReadReceipt};
        use crate::analyzer::semantic::ids::StableDigest;
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        for (provider, expected) in [
            (ProviderProofStop::ResolutionOpenBoundary, true),
            (
                ProviderProofStop::CertifiedRustLocalGlobNameAbsenceBridgeUnavailable,
                true,
            ),
            (ProviderProofStop::ResolutionInactiveCfgTarget, true),
            (ProviderProofStop::ResolutionConsultedImportGap, true),
            (ProviderProofStop::SelectedGlobRouteMissing, true),
            (ProviderProofStop::Incomplete, false),
        ] {
            for companion in [false, true] {
                let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
                    analyzer.record_read(crate::analyzer::ReadKey::Configuration(
                        StableDigest::sha256(b"selected resolution"),
                    ));
                    analyzer.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                        stop: ProofStop::Provider(provider),
                        scope: if provider == ProviderProofStop::CertifiedRustLocalGlobNameAbsenceBridgeUnavailable {
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStopScope::GlobalRequestStableGlobAbsence
                        } else {
                            QueryReadIncomplete::GLOBAL_STOP
                        },
                    });
                    if companion {
                        analyzer.record_query_incomplete(
                            QueryReadIncomplete::SemanticEvidenceUnavailable(
                                "unavailable companion".into(),
                            ),
                        );
                    }
                });
                assert!(
                    !receipt.incomplete_reasons().is_empty(),
                    "the production receipt captured the stop"
                );
                assert_eq!(
                    receipt.reusable_for_stopped_drop_proof(),
                    expected && !companion,
                    "{provider:?}, companion={companion}"
                );
            }
        }
    }

    /// The pre-#13024 predicate, kept as an oracle: every shape it decided must
    /// still be decided the same way, except for the newly admitted origins.
    fn old_stopped_drop_proof_admitted(
        channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
        incomplete: &[QueryReadIncomplete],
    ) -> bool {
        use QueryReadIncomplete;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
        use brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause;
        use brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin;
        let unsupported_provider_stop = |reason: &QueryReadIncomplete| {
            matches!(
                reason.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: ProofStop::Provider(reason),
                    ..
                } if OLD_REUSABLE.contains(reason)
            ) || matches!(
                reason.base_cause(),
                QueryReadIncomplete::GapOrigin(ResolutionGapOrigin::Extracted(
                    ResolutionGapKind::UnsupportedExpression
                ))
            )
        };
        channels.unattributed_reads == 0
            && channels.budget_dependences == 0
            && !channels.reuse_refused
            && !channels.store_failed
            && channels.persistence_refusals == 0
            && !matches!(
                channels.explicit_verdict.cause(),
                Some(ExecutionCause::ConfiguredCap | ExecutionCause::BudgetRefusal)
            )
            && incomplete.iter().any(unsupported_provider_stop)
            && incomplete.iter().all(|reason| {
                unsupported_provider_stop(reason)
                    || (!matches!(
                        reason.base_cause(),
                        QueryReadIncomplete::ArtifactUnavailable(_)
                    ) && reason.has_stable_replay_reason())
            })
    }

    fn drop_proof_reason_pool() -> Vec<QueryReadIncomplete> {
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        use crate::analyzer::{ProjectFile, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::query_read_incomplete::DETERMINISTIC_PROOF_STOP_LABELS;
        use brokk_bifrost_core::analyzer::query_read_incomplete::QueryLookupProvenance;
        use brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_GAP_KINDS;
        use brokk_bifrost_core::analyzer::structural::resolution::{
            ALL_HOISTING_CLASSES, ResolutionGapOrigin,
        };
        let file = ProjectFile::new(std::env::current_dir().unwrap(), "pool.rs");
        let mut pool = vec![
            QueryReadIncomplete::Cancelled,
            QueryReadIncomplete::InternalInvariant("invariant"),
            QueryReadIncomplete::StructureUnavailable(file.clone()),
            QueryReadIncomplete::SemanticEvidenceUnavailable("unavailable".into()),
            QueryReadIncomplete::SemanticModelsPending,
            QueryReadIncomplete::ArtifactUnavailable("artifact".into()),
            QueryReadIncomplete::SemanticEvidenceGap(
                "Rust inventory RustUnresolvedTraitImplInventory is incomplete".into(),
            ),
            QueryReadIncomplete::StoreFailure(brokk_bifrost_store_api::error::StoreError::new(
                "pool",
            )),
        ];
        let mut origins = ALL_RESOLUTION_GAP_KINDS
            .iter()
            .map(|kind| ResolutionGapOrigin::Extracted(*kind))
            .collect::<Vec<_>>();
        origins.extend(
            ALL_HOISTING_CLASSES
                .iter()
                .map(|class| ResolutionGapOrigin::UnsupportedActivation(*class)),
        );
        origins.extend([
            ResolutionGapOrigin::QualifiedReference,
            ResolutionGapOrigin::MissingBinder,
            ResolutionGapOrigin::ExternalPreludeBoundary,
        ]);
        pool.extend(origins.into_iter().map(QueryReadIncomplete::GapOrigin));
        for &label in DETERMINISTIC_PROOF_STOP_LABELS {
            pool.push(QueryReadIncomplete::ProofStopped {
                stop: ProofStop::Content(label),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            });
        }
        for &label in OLD_REUSABLE.iter().chain(
            [
                ProviderProofStop::Incomplete,
                ProviderProofStop::DropInventoryUnavailable,
                ProviderProofStop::ResolutionUnclassified,
            ]
            .iter(),
        ) {
            for cause in [
                DerivationExecutionCause::Provider,
                DerivationExecutionCause::Cancelled,
                DerivationExecutionCause::Budget,
                DerivationExecutionCause::Snapshot,
            ] {
                pool.push(QueryReadIncomplete::ProofStopped {
                    stop: ProofStop::with_cause(label, cause),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                });
            }
        }
        let attributed = pool
            .iter()
            .cloned()
            .map(|reason| {
                reason.attributed(QueryLookupProvenance {
                    file: file.clone(),
                    byte_span: 0..1,
                    name: "pool".into(),
                    tier: "test",
                })
            })
            .collect::<Vec<_>>();
        pool.extend(attributed);
        pool
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13024: a stopped Drop proof with a generated-item gap origin was re-proved on every ask"
    )]
    fn stopped_drop_proof_admits_request_stable_gap_origins_and_agrees_with_old_predicate() {
        use crate::analyzer::MultiAnalyzer;
        use crate::analyzer::i_analyzer::{IAnalyzer, QueryReadIncomplete, QueryReadReceipt};
        use brokk_bifrost_core::analyzer::memo_attribution::{
            ExecutionDependenceProvenance, ReadChannels,
        };
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        use brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin;

        let generated = QueryReadIncomplete::GapOrigin(ResolutionGapOrigin::Extracted(
            ResolutionGapKind::GeneratedItemSurface,
        ));
        let open_boundary = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolutionOpenBoundary),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        let inventory_gap = QueryReadIncomplete::SemanticEvidenceGap(
            "Rust inventory RustUnresolvedTraitImplInventory is incomplete: \
             SummaryInventoryIncomplete"
                .into(),
        );
        let admitted = [generated, open_boundary, inventory_gap];

        // The real receipt of the cleartext-storage-database workload.
        let analyzer = MultiAnalyzer::default();
        let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
            for reason in &admitted {
                analyzer.record_query_incomplete(reason.clone());
            }
        });
        assert!(receipt.reusable_for_stopped_drop_proof());
        // The typed reasons marked the capture, and every mark was explained.
        let explained = receipt.channels();
        assert!(explained.execution_dependences > 0, "{explained:?}");
        assert_eq!(
            explained.execution_provenance,
            ExecutionDependenceProvenance::Explained
        );
        // A bare mark beside the same reasons leaves one dependence nothing
        // explains: the reasons alone do not admit the receipt (#13024).
        let (_, unexplained) = QueryReadReceipt::capture_deferred(&analyzer, || {
            for reason in &admitted {
                analyzer.record_query_incomplete(reason.clone());
            }
            analyzer.mark_execution_dependent();
        });
        assert_eq!(
            unexplained.channels().execution_provenance,
            ExecutionDependenceProvenance::Unexplained
        );
        assert!(!unexplained.reusable_for_stopped_drop_proof());
        // Only a receipt replay, which delivers the reasons with the channels,
        // keeps the provenance: an explained receipt replayed into a capture
        // stays explained; one that was bare stays bare. A live capture that
        // closes under the same completion contexts keeps it too.
        for (receipt, expected) in [
            (&receipt, ExecutionDependenceProvenance::Explained),
            (&unexplained, ExecutionDependenceProvenance::Unexplained),
        ] {
            let (_, enclosing) = QueryReadReceipt::capture_deferred(&analyzer, || {
                receipt.replay(&analyzer);
            });
            assert_eq!(enclosing.channels().execution_provenance, expected);
            let (_, nested) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let (_, reads) =
                    crate::analyzer::i_analyzer::capture_query_reads(&analyzer, || {
                        receipt.replay(&analyzer)
                    });
                assert_eq!(reads.channels().execution_provenance, expected);
            });
            assert_eq!(nested.channels().execution_provenance, expected);
        }
        // A channels-only replay never carries Explained, even when the
        // receipt that owned the channels held a reason the classifier refuses
        // and the outer capture holds only stable operational reasons.
        let (_, transient) = QueryReadReceipt::capture_deferred(&analyzer, || {
            analyzer.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                    "resolution_open_boundary",
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            });
        });
        assert_eq!(
            transient.channels().execution_provenance,
            ExecutionDependenceProvenance::Explained
        );
        let (_, outer) = QueryReadReceipt::capture_deferred(&analyzer, || {
            for reason in &admitted {
                analyzer.record_query_incomplete(reason.clone());
            }
            crate::analyzer::i_analyzer::replay_query_read_receipt(
                &analyzer,
                [],
                transient.channels(),
            );
        });
        assert_eq!(
            outer.channels().execution_provenance,
            ExecutionDependenceProvenance::Unexplained
        );
        assert!(!outer.reusable_for_stopped_drop_proof());
        let channels = ReadChannels::default();
        assert!(!old_stopped_drop_proof_admitted(channels, &admitted));
        assert!(super::stopped_drop_proof_admitted(channels, &admitted));
        assert!(super::stopped_drop_proof_admitted(explained, &admitted));
        // Explained marks with no reason on the receipt explain nothing.
        assert!(!super::stopped_drop_proof_admitted(explained, &[]));

        // Each transient class alone, and mixed into the admitted receipt, is
        // rejected; a transient reason is never hidden by an admitted one.
        let pool = drop_proof_reason_pool();
        let transient = pool
            .iter()
            .filter(|reason| !super::request_stable_incomplete(reason))
            .collect::<Vec<_>>();
        assert!(transient.len() > 100, "{}", transient.len());
        for reason in &transient {
            assert!(!super::stopped_drop_proof_admitted(
                channels,
                std::slice::from_ref(*reason)
            ));
            let mixed = admitted
                .iter()
                .cloned()
                .chain([(*reason).clone()])
                .collect::<Vec<_>>();
            assert!(
                !super::stopped_drop_proof_admitted(channels, &mixed),
                "{reason:?}"
            );
        }
        for transient in [
            QueryReadIncomplete::Cancelled,
            QueryReadIncomplete::InternalInvariant("invariant"),
            QueryReadIncomplete::SemanticEvidenceUnavailable("unavailable".into()),
            QueryReadIncomplete::SemanticModelsPending,
            QueryReadIncomplete::ArtifactUnavailable("artifact".into()),
            QueryReadIncomplete::StoreFailure(brokk_bifrost_store_api::error::StoreError::new(
                "pool",
            )),
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::Incomplete),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::DropInventoryUnavailable),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolutionUnclassified),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget("resolution_open_boundary"),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Snapshot("resolution_open_boundary"),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            },
        ] {
            assert!(pool.contains(&transient));
            assert!(
                !super::request_stable_incomplete(&transient),
                "{transient:?}"
            );
        }

        // Each channel condition rejects the admitted receipt.
        let rejecting = [
            ReadChannels {
                unattributed_reads: 1,
                ..channels
            },
            ReadChannels {
                budget_dependences: 1,
                ..channels
            },
            ReadChannels {
                reuse_refused: true,
                ..channels
            },
            ReadChannels {
                store_failed: true,
                ..channels
            },
            ReadChannels {
                persistence_refusals: 1,
                ..channels
            },
            ReadChannels {
                explicit_verdict: ReuseVerdict::ExecutionDependent(ExecutionCause::ConfiguredCap),
                ..channels
            },
            ReadChannels {
                explicit_verdict: ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
                ..channels
            },
        ];
        for channels in rejecting {
            assert!(!super::stopped_drop_proof_admitted(channels, &admitted));
            assert!(!old_stopped_drop_proof_admitted(channels, &admitted));
        }
        // The provenance state only narrows: the old predicate never looked at
        // it. A bare mark, a count whose origin was not carried, and a merge
        // that dropped the state all refuse.
        let narrowing = [
            ReadChannels {
                execution_dependences: 1,
                execution_provenance: ExecutionDependenceProvenance::Unexplained,
                ..explained
            },
            ReadChannels {
                execution_dependences: 1,
                execution_provenance: ExecutionDependenceProvenance::None,
                ..explained
            },
        ];
        for channels in narrowing {
            assert!(channels.has_unexplained_execution_dependence());
            assert!(!super::stopped_drop_proof_admitted(channels, &admitted));
        }
        // Request-pinned inputs have their own channel and stay explained.
        assert!(super::stopped_drop_proof_admitted(
            ReadChannels {
                execution_dependences: explained.execution_dependences + 1,
                request_pinned_dependences: 1,
                ..explained
            },
            &admitted
        ));

        // Agreement with the old predicate on every singleton and pair of the
        // pool and on every channel shape, except where a reason is a newly
        // admitted GapOrigin: there the new predicate may only admit more.
        let newly_admitted = |reason: &QueryReadIncomplete| {
            matches!(
                reason.base_cause(),
                QueryReadIncomplete::GapOrigin(origin)
                    if !brokk_bifrost_core::analyzer::structural::resolution::gap_origin_is_deterministic(origin)
                        && *origin != ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsupportedExpression)
            )
        };
        let mut shapes = pool
            .iter()
            .map(|reason| vec![reason.clone()])
            .collect::<Vec<_>>();
        for (index, first) in pool.iter().enumerate() {
            for second in &pool[index + 1..] {
                shapes.push(vec![first.clone(), second.clone()]);
            }
        }
        for channels in narrowing {
            for shape in &shapes {
                assert!(!super::stopped_drop_proof_admitted(channels, shape));
            }
        }
        let channel_shapes = [channels, explained].into_iter().chain(rejecting);
        let mut newly = 0usize;
        for channels in channel_shapes {
            for shape in &shapes {
                let old = old_stopped_drop_proof_admitted(channels, shape);
                let new = super::stopped_drop_proof_admitted(channels, shape);
                if shape.iter().any(newly_admitted) {
                    assert!(!old || new, "{shape:?}");
                    newly += usize::from(new && !old);
                } else {
                    assert_eq!(old, new, "{channels:?} {shape:?}");
                }
            }
        }
        assert!(newly > 0);
    }
    /// Step 4's `stopped_drop_proof_admitted` (#15784 at b1569130a86), frozen
    /// as an oracle for the refactor into [`request_stable`]. With
    /// `require_operational` false it is step 4 without its last clause.
    fn step4_admitted(
        channels: ReadChannels,
        incomplete: &[QueryReadIncomplete],
        require_operational: bool,
    ) -> bool {
        use brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause;
        channels.unattributed_reads == 0
            && channels.budget_dependences == 0
            && !channels.has_unexplained_execution_dependence()
            && !channels.reuse_refused
            && !channels.store_failed
            && channels.persistence_refusals == 0
            && !matches!(
                channels.explicit_verdict.cause(),
                Some(ExecutionCause::ConfiguredCap | ExecutionCause::BudgetRefusal)
            )
            && (!require_operational
                || incomplete.iter().any(|reason| {
                    request_stable_incomplete(reason) && reason.execution_cause().is_some()
                }))
            && incomplete.iter().all(request_stable_incomplete)
    }

    fn drop_proof_channel_shapes() -> Vec<ReadChannels> {
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let clean = ReadChannels::default();
        let explained = ReadChannels {
            execution_dependences: 3,
            execution_provenance: ExecutionDependenceProvenance::Explained,
            ..clean
        };
        vec![
            clean,
            explained,
            // Explained provenance with no dependence count to explain.
            ReadChannels {
                execution_dependences: 0,
                ..explained
            },
            ReadChannels {
                execution_dependences: 3,
                request_pinned_dependences: 1,
                ..explained
            },
            ReadChannels {
                execution_dependences: 1,
                execution_provenance: ExecutionDependenceProvenance::Unexplained,
                ..clean
            },
            ReadChannels {
                execution_dependences: 1,
                execution_provenance: ExecutionDependenceProvenance::None,
                ..clean
            },
            ReadChannels {
                execution_dependences: 1,
                request_pinned_dependences: 1,
                ..clean
            },
            ReadChannels {
                unattributed_reads: 1,
                ..explained
            },
            ReadChannels {
                budget_dependences: 1,
                ..explained
            },
            ReadChannels {
                reuse_refused: true,
                ..explained
            },
            ReadChannels {
                store_failed: true,
                ..explained
            },
            ReadChannels {
                persistence_refusals: 1,
                ..explained
            },
            ReadChannels {
                explicit_verdict: ReuseVerdict::ExecutionDependent(ExecutionCause::ConfiguredCap),
                ..explained
            },
            ReadChannels {
                explicit_verdict: ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
                ..explained
            },
        ]
    }

    /// Every singleton, and every pair, of the reason pool, and the empty set.
    fn drop_proof_reason_shapes() -> Vec<Vec<QueryReadIncomplete>> {
        let pool = drop_proof_reason_pool();
        let mut shapes = vec![Vec::new()];
        shapes.extend(pool.iter().map(|reason| vec![reason.clone()]));
        for (index, first) in pool.iter().enumerate() {
            for second in &pool[index + 1..] {
                shapes.push(vec![first.clone(), second.clone()]);
            }
        }
        shapes
    }

    /// The refactor into `request_stable` changes no decision of step 4's
    /// stopped-proof admission. `request_stable` alone differs from step 4
    /// without its operational clause in exactly one set: Explained provenance
    /// and execution dependences, with no execution-dependent reason (G2). That
    /// set lies wholly inside what the operational clause already refused, so
    /// `stopped_drop_proof_admitted` is unchanged.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15461: Explained provenance with execution dependences was trusted although no reason on the receipt explains one"
    )]
    fn request_stable_refuses_an_explained_dependence_with_no_explaining_reason() {
        let mut g2_only = 0usize;
        let mut admitted = 0usize;
        for channels in drop_proof_channel_shapes() {
            for shape in drop_proof_reason_shapes() {
                let old = step4_admitted(channels, &shape, true);
                assert_eq!(
                    stopped_drop_proof_admitted(channels, &shape),
                    old,
                    "{channels:?} {shape:?}"
                );
                admitted += usize::from(old);

                let old_stable = step4_admitted(channels, &shape, false);
                let new_stable = request_stable(channels, &shape);
                let g2 = channels.execution_provenance == ExecutionDependenceProvenance::Explained
                    && channels.execution_dependences > 0
                    && !shape
                        .iter()
                        .any(QueryReadIncomplete::is_execution_dependent);
                let unexplained_other = channels.explicit_verdict.cause()
                    == Some(brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::Other)
                    && !shape
                        .iter()
                        .any(QueryReadIncomplete::is_execution_dependent);
                assert_eq!(
                    new_stable,
                    old_stable && !g2 && !unexplained_other,
                    "{channels:?} {shape:?}"
                );
                g2_only += usize::from(old_stable && g2);
            }
        }
        assert!(admitted > 0);
        assert!(g2_only > 0, "the G2 set must be exercised");

        // The named cases: an Explained dependence with no reason, or only
        // content reasons, is refused; an explaining reason admits it.
        let explained = ReadChannels {
            execution_dependences: 2,
            execution_provenance: ExecutionDependenceProvenance::Explained,
            ..ReadChannels::default()
        };
        let content = QueryReadIncomplete::SemanticEvidenceGap("gap".into());
        let explaining = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolutionOpenBoundary),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        assert!(!content.is_execution_dependent() && explaining.is_execution_dependent());
        assert!(!request_stable(explained, &[]));
        assert!(!request_stable(explained, std::slice::from_ref(&content)));
        assert!(request_stable(explained, std::slice::from_ref(&explaining)));
        assert!(request_stable(explained, &[content, explaining]));
        // A clean receipt needs no explanation.
        assert!(request_stable(ReadChannels::default(), &[]));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15461: an explicit ExecutionDependent(Other) verdict with no typed reason was request-stable"
    )]
    fn request_stable_refuses_an_other_verdict_with_no_explaining_reason() {
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let other = ReadChannels {
            explicit_verdict: ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
            ..ReadChannels::default()
        };
        assert_eq!(other.execution_dependences, 0);
        assert!(!other.has_unexplained_execution_dependence());
        let content = QueryReadIncomplete::SemanticEvidenceGap("gap".into());
        let explaining = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolutionOpenBoundary),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        assert!(!request_stable(other, &[]));
        assert!(!request_stable(other, std::slice::from_ref(&content)));
        assert!(request_stable(other, std::slice::from_ref(&explaining)));
        // A request-pinned verdict holds for the rest of its request.
        let pinned = ReadChannels {
            explicit_verdict: ReuseVerdict::ExecutionDependent(ExecutionCause::RequestPinned),
            ..ReadChannels::default()
        };
        assert!(request_stable(pinned, &[]));
        // The stopped-proof admission already required such a reason.
        assert!(!stopped_drop_proof_admitted(
            other,
            std::slice::from_ref(&content)
        ));
    }
}
