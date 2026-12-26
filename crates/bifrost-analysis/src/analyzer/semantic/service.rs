//! Shared snapshot, publication, and complete-cache mechanics for language lowerers.

use crate::analyzer::{IAnalyzer, QueryScope};
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValuePermit};
use brokk_bifrost_core::gitblob::BlobKey;

use crate::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
use crate::analyzer::semantic::partial_flow::ProcedurePartialFlows;
use crate::analyzer::semantic::read_ledger::{
    REFUSED_PROVENANCE, StoredSemanticIrPublicationAnswer, StoredSemanticIrPublicationQuestion,
};
use crate::analyzer::semantic::{
    ContentIdentity, ProcedureHandle, ProcedureId, ProcedureSemanticsParts, SemanticArtifact,
    SemanticArtifactKey, SemanticOutcome, SemanticProviderError, SemanticRequest, SemanticWork,
    StableDigest, WorkspaceMountId, WorkspaceRelativePath,
};
use crate::analyzer::semantic::{
    StoredSemanticIrObservation, StoredSemanticIrPublicationHead, StoredSemanticIrRead,
    StoredSemanticIrSelection, classify,
};
use crate::analyzer::store::semantic_ir::{GuardedBaseRead, SemanticIrHeadObservation};
use crate::analyzer::store::semantic_ir::{
    SemanticIrMountFields, SemanticIrMountScope, StoredFootprintCoverage, StoredFootprintRefusal,
};
use crate::analyzer::tree_sitter_analyzer::{PreparedSourceFailure, PreparedSyntaxLimitedOutcome};
use crate::analyzer::{LanguageDialect, ProjectFile, TreeSitterAnalyzerCore};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::path_utils::rel_path_string;
pub use brokk_bifrost_semantic::analyzer::semantic::service::*;
use std::sync::Arc;

pub use brokk_bifrost_semantic::analyzer::semantic::{
    FootprintAdmission, FootprintAdmissionRefusal,
};

fn join_semantic_error<T>(
    analyzer: &dyn IAnalyzer,
    result: Result<T, SemanticProviderError>,
) -> Result<T, SemanticProviderError> {
    if let Err(error) = &result {
        analyzer.join_reuse_verdict(
            crate::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(error),
        );
    }
    result
}

impl TreeSitterAnalyzerCore {
    pub fn stored_footprint_coverage(
        &self,
        procedure: &ProcedureHandle,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<FootprintAdmission, SemanticProviderError> {
        let key = procedure.artifact().key();
        let file = ProjectFile::new(self.project().root().to_path_buf(), key.path().as_path());
        let Some(result) = admitted_stored_child(
            self,
            &file,
            *key.revision().content().as_bytes(),
            |store, blob| {
                store.read_footprint_coverage_with_observation(
                    blob,
                    key.revision().content(),
                    procedure.id(),
                )
            },
        )?
        else {
            return Ok(FootprintAdmission::Refused(
                FootprintAdmissionRefusal::CoverageUnavailable,
            ));
        };
        Ok(match result {
            StoredFootprintCoverage::Admitted {
                call_target_obligations,
            } => FootprintAdmission::Admitted {
                call_target_obligations,
            },
            StoredFootprintCoverage::DeferredCallResultConversion {
                call_target_obligations,
                residual_conversions,
            } => FootprintAdmission::DeferredCallResultConversion {
                call_target_obligations,
                residual_conversions,
            },
            StoredFootprintCoverage::Refused(reason) => FootprintAdmission::Refused(match reason {
                StoredFootprintRefusal::CoverageUnavailable => {
                    FootprintAdmissionRefusal::CoverageUnavailable
                }
                StoredFootprintRefusal::OldContract => FootprintAdmissionRefusal::OldContract,
                StoredFootprintRefusal::UnknownCode => FootprintAdmissionRefusal::UnknownCode,
                StoredFootprintRefusal::DuplicateClass => FootprintAdmissionRefusal::DuplicateClass,
                StoredFootprintRefusal::MissingClass => FootprintAdmissionRefusal::MissingClass,
                StoredFootprintRefusal::RefusedCoverage => {
                    FootprintAdmissionRefusal::RefusedCoverage
                }
            }),
        })
    }
    pub fn stored_call_control_coverage(
        &self,
        procedure: &ProcedureHandle,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<FootprintAdmission, SemanticProviderError> {
        let key = procedure.artifact().key();
        let file = ProjectFile::new(self.project().root().to_path_buf(), key.path().as_path());
        let Some(oid) = self.reusable_live_oid(&file) else {
            return Ok(FootprintAdmission::Refused(
                FootprintAdmissionRefusal::CoverageUnavailable,
            ));
        };
        let variant = self.selected_parse_variant(&file).ok_or_else(|| {
            SemanticProviderError::internal(format!(
                "selected parse variant unreadable for {file:?}"
            ))
        })?;
        let blob = BlobKey {
            oid,
            lang: self.adapter().storage_language_key_for_file(&file).into(),
            variant,
        };
        let result = self
            .analyzer_store()
            .read_call_control_coverage(&blob, key.revision().content(), procedure.id())
            .map_err(|error| SemanticProviderError::internal(error.to_string()))?;
        Ok(match result {
            StoredFootprintCoverage::Admitted {
                call_target_obligations,
            } => FootprintAdmission::Admitted {
                call_target_obligations,
            },
            StoredFootprintCoverage::DeferredCallResultConversion {
                call_target_obligations,
                residual_conversions,
            } => FootprintAdmission::DeferredCallResultConversion {
                call_target_obligations,
                residual_conversions,
            },
            StoredFootprintCoverage::Refused(reason) => FootprintAdmission::Refused(match reason {
                StoredFootprintRefusal::CoverageUnavailable => {
                    FootprintAdmissionRefusal::CoverageUnavailable
                }
                StoredFootprintRefusal::OldContract => FootprintAdmissionRefusal::OldContract,
                StoredFootprintRefusal::UnknownCode => FootprintAdmissionRefusal::UnknownCode,
                StoredFootprintRefusal::DuplicateClass => FootprintAdmissionRefusal::DuplicateClass,
                StoredFootprintRefusal::MissingClass => FootprintAdmissionRefusal::MissingClass,
                StoredFootprintRefusal::RefusedCoverage => {
                    FootprintAdmissionRefusal::RefusedCoverage
                }
            }),
        })
    }
}

#[doc(hidden)]
pub use primary_declarations::lower_with_primary_declarations;
pub(crate) fn validate_semantic_file(
    analyzer: &TreeSitterAnalyzerCore,
    file: &ProjectFile,
) -> Result<(), SemanticProviderError> {
    if file.root() != analyzer.project().root() {
        return Err(SemanticProviderError::invalid_identity(format!(
            "semantic file root `{}` does not match analyzer root `{}`",
            file.root().display(),
            analyzer.project().root().display()
        )));
    }
    let file_language = crate::analyzer::common::language_for_file(file);
    if file_language != analyzer.adapter().language() {
        return Err(SemanticProviderError::invalid_identity(format!(
            "semantic file language {} does not match {} adapter",
            file_language.config_label(),
            analyzer.adapter().language().config_label()
        )));
    }
    Ok(())
}

/// Capture current source and derive its complete artifact identity from the
/// same atomic project snapshot. This deliberately does not parse, consult the
/// artifact cache, lower procedures, or mutate a semantic budget.
#[doc(hidden)]
pub fn current_artifact_source_with_lowerer(
    analyzer: &TreeSitterAnalyzerCore,
    lowerer: &dyn ProgramSemanticsLowerer,
    file: &ProjectFile,
    max_source_bytes: usize,
) -> Result<
    crate::analyzer::semantic::SemanticArtifactSourceOutcome<
        crate::analyzer::semantic::SemanticArtifactSourceSnapshot,
    >,
    SemanticProviderError,
> {
    validate_semantic_file(analyzer, file)?;
    let (source_identity, snapshot) = match analyzer.source_snapshot_limited(file, max_source_bytes)
    {
        Ok(Some(resolved)) => resolved,
        Ok(None) => {
            return Err(SemanticProviderError::source_access(format!(
                "could not capture the current source snapshot for `{file}`"
            )));
        }
        Err(failure @ PreparedSourceFailure::Exceeded(exceeded)) => {
            // Preserve both the operational capture and the bounded reader's
            // proven minimum. A request records this admission on its ledger;
            // uncharged validation probes still retain the typed refusal.
            analyzer.join_reuse_verdict(
                crate::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(&failure),
            );
            return Ok(
                crate::analyzer::semantic::SemanticArtifactSourceOutcome::Refused(
                    crate::analyzer::semantic::SemanticBudgetExceeded::new(
                        crate::analyzer::semantic::SemanticBudgetDimension::SourceBytes,
                        max_source_bytes,
                        exceeded.minimum_source_bytes(),
                    ),
                ),
            );
        }
        Err(PreparedSourceFailure::Refused(reason)) => {
            return Err(SemanticProviderError::source_admission_refused(
                file.clone(),
                reason,
            ));
        }
    };
    let source = snapshot.into_source();
    // Identity of exactly these bytes, hashed once per distinct content rather
    // than once per freshness check: this path runs for every call site the
    // dispatch oracle resolves, and re-hashing a file it has already hashed is
    // the residual #2295 named.
    let digests = analyzer.semantic_source_digests();
    let blob_key = BlobKey {
        oid: source_identity,
        lang: analyzer
            .adapter()
            .storage_language_key_for_file(file)
            .into(),
        variant: analyzer.selected_parse_variant(file).ok_or_else(|| {
            SemanticProviderError::internal(format!(
                "selected parse variant unreadable for {file:?}"
            ))
        })?,
    };
    let content = match digests.get(blob_key.clone()) {
        Some(content) => content,
        None => {
            let content = ContentIdentity::from_source_bytes(
                source.as_bytes(),
                analyzer.adapter().language(),
                blob_key.variant,
            );
            digests.record(blob_key, content);
            content
        }
    };
    let key = semantic_artifact_key_from_content(
        file,
        LanguageDialect::for_path(analyzer.adapter().language(), file.rel_path()),
        content,
        None,
        lowerer.identity(),
    )?;
    Ok(
        crate::analyzer::semantic::SemanticArtifactSourceOutcome::Held(
            crate::analyzer::semantic::SemanticArtifactSourceSnapshot::new(key, source),
        ),
    )
}

/// Materialize against exactly one prepared syntax snapshot.
///
/// The content digest, source origin, dialect, tree, and source mappings all
/// come from `prepared_syntax`; no second source read can race key derivation.
#[doc(hidden)]
pub fn materialize_with_lowerer(
    analyzer: &TreeSitterAnalyzerCore,
    cache: &CompleteSemanticArtifactCache,
    lowerer: &dyn ProgramSemanticsLowerer,
    file: &ProjectFile,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError> {
    let outcome = materialize_with_lowerer_inner(analyzer, cache, lowerer, file, request);
    if let Ok(outcome) = &outcome
        && let Some(artifact) = outcome.available_value()
    {
        request.budget.observe_consumed_artifact(artifact);
    }
    observe_complete_artifact(file, &outcome, request);
    let outcome = outcome?;
    // The artifact is the unit of consumption, and its public fingerprint is
    // the one identity that names it without the workspace mount. Recorded on
    // the cache-hit path as well as the fresh path: a hit in a later request is
    // still a read of that artifact.
    if let Some(artifact) = outcome.available_value() {
        analyzer.record_reads(|sink| {
            sink.push(crate::analyzer::read_ledger::ReadKey::artifact(
                crate::analyzer::invalidation::DerivedArtifactId::semantic_artifact(
                    artifact.key().public_fingerprint(),
                ),
                Some(artifact.key().path().as_str()),
            ));
        });
    }
    Ok(outcome)
}

pub(crate) fn materialize_with_lowerer_inner(
    analyzer: &TreeSitterAnalyzerCore,
    cache: &CompleteSemanticArtifactCache,
    lowerer: &dyn ProgramSemanticsLowerer,
    file: &ProjectFile,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError> {
    let started_work = request.budget.used();
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: SemanticWork::default(),
        });
    }

    // Admit the file and its top-level traversal before preparing source or
    // consulting the artifact cache. A cache hit is still a materialized file
    // in this request, and a rejected file must perform no hidden work.
    if !request.charge_execution_traversal(1) || !request.admit_materialization(file) {
        return Ok(SemanticOutcome::Unknown {
            partial: None,
            work: SemanticWork::default(),
        });
    }

    validate_semantic_file(analyzer, file)?;

    // A repeat touch of an unchanged file must not read and hash it again.
    // This is the only path that can answer before the source is read, so it
    // is also the only one that can charge a lookup rather than a file.
    if let Some(artifact) = served_from_unchanged_source(analyzer, cache, lowerer, file, request)? {
        let staged_budget = request.budget.clone();
        let outcome = publish_cached(
            cache,
            artifact,
            SemanticWork::default(),
            staged_budget,
            request,
        );
        return outcome;
    }

    // A blob whose complete semantic IR rows the store holds is served from
    // those rows: its source is neither read nor parsed.
    if let Some(oid) = analyzer.reusable_live_oid(file) {
        let fields = SemanticIrMountFields {
            mount: WorkspaceMountId::from_root(file.root()),
            path: WorkspaceRelativePath::try_from_path(file.rel_path())
                .expect("validated semantic path"),
            language: LanguageDialect::for_path(analyzer.adapter().language(), file.rel_path()),
        };
        let (read, _) = stored_semantic_ir_publication_read(
            analyzer,
            file,
            |store, blob| {
                store
                    .semantic_ir_head_observation(blob)
                    .map(|head| (head, None::<()>))
            },
            None,
            request.cancellation,
        )?;
        let (content, source_bytes, row_digest, built_from, selected) = match read {
            StoredSemanticIrRead::Observed(observation) => match &observation.head {
                StoredSemanticIrPublicationHead::Present {
                    content,
                    source_bytes,
                    row_digest,
                    ..
                } => {
                    let built_from = publication_built_from(&observation, *content);
                    (
                        ContentIdentity::from_digest(StableDigest::from_array(*content)),
                        *source_bytes,
                        StableDigest::from_array(*row_digest),
                        built_from,
                        observation,
                    )
                }
                _ => {
                    note_serve(
                        &SERVE_COUNTS.rows_misses,
                        "rows_miss",
                        file.rel_path().display(),
                    );
                    return materialize_with_lowerer_after_miss(
                        analyzer,
                        cache,
                        lowerer,
                        file,
                        request,
                        started_work,
                    );
                }
            },
            StoredSemanticIrRead::Refused => {
                analyzer.refuse_read_reuse();
                note_serve(
                    &SERVE_COUNTS.rows_misses,
                    "rows_miss",
                    file.rel_path().display(),
                );
                return materialize_with_lowerer_after_miss(
                    analyzer,
                    cache,
                    lowerer,
                    file,
                    request,
                    started_work,
                );
            }
        };
        note_serve(
            &SERVE_COUNTS.rows_hits,
            "rows_hit",
            file.rel_path().display(),
        );
        analyzer.semantic_source_digests().record(
            BlobKey {
                oid,
                lang: analyzer
                    .adapter()
                    .storage_language_key_for_file(file)
                    .into(),
                variant: analyzer.selected_parse_variant(file).ok_or_else(|| {
                    SemanticProviderError::internal(format!(
                        "selected parse variant unreadable for {file:?}"
                    ))
                })?,
            },
            content,
        );
        let key = semantic_artifact_key_from_content(
            file,
            LanguageDialect::for_path(analyzer.adapter().language(), file.rel_path()),
            content,
            None,
            lowerer.identity(),
        )?;
        let (acquisition, _cache_wait) = cache.acquire(
            &ProvenancedArtifactKey {
                artifact: key.clone(),
                built_from,
            },
            request.cancellation,
        );
        let staged_budget = request.budget.clone();
        let outcome = match acquisition {
            BudgetedValueAcquisition::Cached { value: artifact } => {
                record_stored_publication(analyzer, &selected, *content.as_bytes());
                publish_cached(
                    cache,
                    Arc::clone(artifact.arc()),
                    SemanticWork::default(),
                    staged_budget,
                    request,
                )
            }
            BudgetedValueAcquisition::Leader { permit } => {
                #[cfg(any(test, feature = "test-support"))]
                before_stored_semantic_hydration();
                let mut decode_guard = request.budget.execution_memory().map_or_else(
                    brokk_bifrost_core::execution_memory_budget::MemoryReservation::empty,
                    |memory| {
                        brokk_bifrost_core::execution_memory_budget::MemoryReservation::new_shared_artifact_transient(
                            Arc::clone(memory),
                        )
                    },
                );
                let (decoded, parts) = stored_semantic_ir_publication_read(
                    analyzer,
                    file,
                    |store, blob| {
                        store.read_semantic_ir_with_peak_admitted(blob, &fields, &mut |bytes| {
                            decode_guard.reserve(bytes)
                        })
                    },
                    None,
                    request.cancellation,
                )?;
                let same = matches!(&decoded, StoredSemanticIrRead::Observed(observed)
                    if observed.selection == selected.selection && observed.head == selected.head);
                if !same {
                    drop(parts);
                    drop(decode_guard);
                    drop(permit);
                    if request.cancellation.is_cancelled() {
                        return Ok(SemanticOutcome::Cancelled {
                            partial: None,
                            work: SemanticWork::default(),
                        });
                    }
                    analyzer.refuse_read_reuse();
                    return materialize_with_lowerer_after_miss(
                        analyzer,
                        cache,
                        lowerer,
                        file,
                        request,
                        started_work,
                    );
                }
                let parts = parts
                    .expect("complete publication has rows")
                    .map_err(|error| {
                        let failure = SemanticProviderError::Memory(error);
                        // dual-write: failure
                        brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
                        analyzer.join_reuse_verdict(
                            crate::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
                                &failure,
                            ),
                        );
                        failure
                    })?;
                record_stored_publication(analyzer, &selected, *content.as_bytes());
                request
                    .budget
                    .adopt_decode_reservation(decode_guard)
                    .map_err(SemanticProviderError::Memory)?;
                publish_from_semantic_ir_rows(
                    analyzer,
                    cache,
                    lowerer,
                    key,
                    source_bytes,
                    row_digest,
                    parts.2,
                    parts.0,
                    parts.1,
                    Some(permit),
                    SemanticWork::default(),
                    staged_budget,
                    started_work,
                    request,
                )
            }
            BudgetedValueAcquisition::Rejected => {
                unreachable!("semantic artifact cache never publishes rejected flights")
            }
            BudgetedValueAcquisition::Cancelled => Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            }),
        };
        return outcome;
    }

    materialize_with_lowerer_after_miss(analyzer, cache, lowerer, file, request, started_work)
}

/// Lowers a file that no semantic IR rows or unchanged-source artifact served.
pub(crate) fn materialize_with_lowerer_after_miss(
    analyzer: &TreeSitterAnalyzerCore,
    cache: &CompleteSemanticArtifactCache,
    lowerer: &dyn ProgramSemanticsLowerer,
    file: &ProjectFile,
    request: &mut SemanticRequest<'_>,
    started_work: SemanticWork,
) -> Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError> {
    let mut producer_budget = crate::analyzer::semantic::SemanticBudget::producer();
    if let Some(memory) = request.budget.execution_memory() {
        producer_budget = producer_budget.with_shared_artifact_execution_memory(Arc::clone(memory));
    }
    let _construction = producer_budget.construction_scope();
    let max_source_bytes = producer_budget.remaining().source_bytes;
    let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
    let (source_identity, prepared) = match analyzer.prepared_syntax_limited_cancellable(
        scope.token(),
        file,
        max_source_bytes,
        Some(request.cancellation),
    ) {
        PreparedSyntaxLimitedOutcome::Available(oid, prepared) => (oid, prepared),
        PreparedSyntaxLimitedOutcome::Refused(reason) => {
            return Err(SemanticProviderError::source_admission_refused(
                file.clone(),
                reason,
            ));
        }
        PreparedSyntaxLimitedOutcome::Cancelled => {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: started_work,
            });
        }
        PreparedSyntaxLimitedOutcome::Unavailable => {
            return Err(SemanticProviderError::source_access(format!(
                "could not prepare the current source snapshot for `{file}`"
            )));
        }
        PreparedSyntaxLimitedOutcome::Stopped(cause) => {
            return Err(SemanticProviderError::operational(
                cause.cause(),
                format!(
                    "syntax preparation stopped for `{file}`: {}",
                    cause.reason()
                ),
            ));
        }
        PreparedSyntaxLimitedOutcome::Exceeded(limit) => {
            let work = SemanticWork {
                source_bytes: limit.minimum_source_bytes(),
                ..SemanticWork::default()
            };
            let exceeded = producer_budget.check_admission(work).map_or_else(
                |exceeded| exceeded,
                |_| {
                    unreachable!(
                        "a source snapshot larger than the producer source budget must exceed it"
                    )
                },
            );
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work,
            });
        }
    };
    let source_work = SemanticWork {
        source_bytes: prepared.source().len(),
        ..SemanticWork::default()
    };

    if request.cancellation.is_cancelled() {
        request.budget.record_performed_work(source_work);
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: source_work,
        });
    }
    let staged_budget = request.budget.clone();

    let identity = lowerer.identity();
    // Reuse the prepared snapshot's digest. Recording it against the blob
    // identity also lets the next touch skip source preparation entirely.
    let content = ContentIdentity::from_source_digest(
        StableDigest::from_array(prepared.source_sha256()),
        prepared.dialect().language(),
        prepared.parse_variant(),
    );
    debug_assert_eq!(
        analyzer
            .selected_parse_variant(file)
            .ok_or_else(|| SemanticProviderError::internal(format!(
                "selected parse variant unreadable for {file:?}"
            )))?,
        prepared.parse_variant(),
        "prepared source and served source must select the same parse variant"
    );
    analyzer.semantic_source_digests().record(
        BlobKey {
            oid: source_identity,
            lang: analyzer
                .adapter()
                .storage_language_key_for_file(file)
                .into(),
            variant: prepared.parse_variant(),
        },
        content,
    );
    let key = semantic_artifact_key_for_prepared(file, &prepared, content, identity)?;
    // The selected live OID can be reread under the same authority as other
    // stored readers. A byte OID alone supplies no reusable selection.
    let fields = SemanticIrMountFields {
        mount: key.mount(),
        path: key.path().clone(),
        language: key.language(),
    };
    let live_selection = analyzer.reusable_live_oid(file).is_some();
    let read = if live_selection {
        stored_semantic_ir_publication_read(
            analyzer,
            file,
            |store, blob| {
                store
                    .semantic_ir_head_observation(blob)
                    .map(|head| (head, None::<()>))
            },
            None,
            request.cancellation,
        )?
        .0
    } else {
        analyzer.refuse_read_reuse();
        // Content-addressed rows remain usable, but this read is unrecorded
        // because a byte OID is not an authoritative live selection.
        let blob = BlobKey {
            oid: source_identity,
            lang: analyzer
                .adapter()
                .storage_language_key_for_file(file)
                .into(),
            variant: prepared.parse_variant(),
        };
        let head = if matches!(
            prepared.origin(),
            brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin::Disk
        ) {
            analyzer
                .analyzer_store()
                .semantic_ir_head_observation(&blob)
                .map_err(|error| SemanticProviderError::internal(error.to_string()))?
        } else {
            SemanticIrHeadObservation::Missing
        };
        match head {
            SemanticIrHeadObservation::Present {
                active_epoch,
                row_digest,
                content: observed,
                source_bytes,
                ..
            } => StoredSemanticIrRead::Observed(Box::new(StoredSemanticIrObservation {
                selection: StoredSemanticIrSelection {
                    rel_path: rel_path_string(file).into_boxed_str(),
                    oid: source_identity,
                    storage_language: blob.lang.into(),
                    variant: prepared.parse_variant(),
                },
                head: StoredSemanticIrPublicationHead::Present {
                    active_epoch: active_epoch.into_boxed_str(),
                    row_digest: *row_digest.as_bytes(),
                    content: *observed.as_bytes(),
                    source_bytes,
                },
                source_content: None,
                rows: None,
            })),
            _ => StoredSemanticIrRead::Refused,
        }
    };
    let built_from = read_built_from(&read, *content.as_bytes());
    let permit = {
        let (acquisition, cache_wait) = cache.acquire(
            &ProvenancedArtifactKey {
                artifact: key.clone(),
                built_from,
            },
            request.cancellation,
        );
        if cache_wait.wait_ns > 0 {
            crate::profiling::note_with(|| {
                format!(
                    "semantic.complete_cache_wait waits={} wait_ns={}",
                    cache_wait.waits, cache_wait.wait_ns
                )
            });
        }
        match acquisition {
            BudgetedValueAcquisition::Cached { value: artifact } => {
                if artifact.is_failure() {
                    // A cached failure is an answer like a cached artifact: a
                    // request cancelled after acquisition reports cancellation,
                    // keeping the source work it already performed.
                    if request.cancellation.is_cancelled() {
                        request.budget.record_performed_work(source_work);
                        return Ok(SemanticOutcome::Cancelled {
                            partial: None,
                            work: source_work,
                        });
                    }
                    match &read {
                        StoredSemanticIrRead::Observed(observation) => {
                            if analyzer.reusable_live_oid(file).is_some() {
                                record_stored_publication(
                                    analyzer,
                                    observation,
                                    *content.as_bytes(),
                                );
                            }
                        }
                        StoredSemanticIrRead::Refused => analyzer.refuse_read_reuse(),
                    }
                    let (error, work) = artifact.failure().expect("failure cache entry");
                    let produced_source = SemanticWork {
                        source_bytes: work.source_bytes,
                        ..SemanticWork::default()
                    };
                    request.budget.record_performed_work(produced_source);
                    request
                        .budget
                        .charge_work(work.saturating_sub(produced_source));
                    return Err(error);
                }
                if let StoredSemanticIrRead::Observed(observation) = &read
                    && analyzer.reusable_live_oid(file).is_some()
                {
                    record_stored_publication(analyzer, observation, *content.as_bytes());
                }
                drop(prepared);
                let outcome = publish_cached(
                    cache,
                    Arc::clone(artifact.arc()),
                    source_work,
                    staged_budget,
                    request,
                );
                request.budget.record_performed_work(source_work);
                return outcome;
            }
            BudgetedValueAcquisition::Leader { permit: leader } => Some(leader),
            BudgetedValueAcquisition::Rejected => {
                unreachable!("semantic artifact cache never publishes rejected flights")
            }
            BudgetedValueAcquisition::Cancelled => {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: source_work,
                });
            }
        }
    };
    if let StoredSemanticIrRead::Observed(observation) = read {
        let answer = classify(&observation, *content.as_bytes());
        if analyzer.reusable_live_oid(file).is_some() {
            record_stored_publication(analyzer, &observation, *content.as_bytes());
        }
        if matches!(answer, StoredSemanticIrPublicationAnswer::Present { .. }) {
            #[cfg(any(test, feature = "test-support"))]
            before_stored_semantic_hydration();
            let StoredSemanticIrPublicationHead::Present {
                source_bytes,
                row_digest,
                ..
            } = &observation.head
            else {
                unreachable!()
            };
            note_serve(
                &SERVE_COUNTS.rows_hits,
                "rows_hit",
                file.rel_path().display(),
            );
            let mut decode_guard = request.budget.execution_memory().map_or_else(
                brokk_bifrost_core::execution_memory_budget::MemoryReservation::empty,
                |memory| {
                    brokk_bifrost_core::execution_memory_budget::MemoryReservation::new_shared_artifact_transient(Arc::clone(
                        memory,
                    ))
                },
            );
            let (same, parts) = if live_selection {
                let (decoded, parts) = stored_semantic_ir_publication_read(
                    analyzer,
                    file,
                    |store, blob| {
                        store.read_semantic_ir_with_peak_admitted(blob, &fields, &mut |bytes| {
                            decode_guard.reserve(bytes)
                        })
                    },
                    None,
                    request.cancellation,
                )?;
                (
                    matches!(&decoded, StoredSemanticIrRead::Observed(value) if value.selection == observation.selection && value.head == observation.head),
                    parts,
                )
            } else {
                let blob = BlobKey {
                    oid: source_identity,
                    lang: analyzer
                        .adapter()
                        .storage_language_key_for_file(file)
                        .into(),
                    variant: prepared.parse_variant(),
                };
                let (head, parts) = analyzer
                    .analyzer_store()
                    .read_semantic_ir_with_peak_admitted(&blob, &fields, &mut |bytes| {
                        decode_guard.reserve(bytes)
                    })
                    .map_err(|error| SemanticProviderError::internal(error.to_string()))?;
                let same = matches!(head, SemanticIrHeadObservation::Present { active_epoch, row_digest: digest, content: observed, source_bytes: size, .. }
                    if active_epoch.as_str() == match &observation.head { StoredSemanticIrPublicationHead::Present { active_epoch, .. } => active_epoch.as_ref(), _ => unreachable!() }
                    && digest.as_bytes() == row_digest && observed.as_bytes() == content.as_bytes() && size == *source_bytes);
                (same, parts)
            };
            if !same {
                drop(parts);
                drop(decode_guard);
                drop(permit);
                if request.cancellation.is_cancelled() {
                    return Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work: source_work,
                    });
                }
                analyzer.refuse_read_reuse();
                // The stored publication changed under the read, so the missing
                // value says nothing about the source.
                analyzer.join_reuse_verdict(
                    crate::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                        crate::analyzer::reuse_verdict::ExecutionCause::Other,
                    ),
                );
                return Ok(SemanticOutcome::Unknown {
                    partial: None,
                    work: source_work,
                });
            }
            let (parts, construction_peak, exceeded_partial_flow_procedures) = parts
                .expect("complete publication has rows")
                .map_err(|error| {
                    let failure = SemanticProviderError::Memory(error);
                    // dual-write: failure
                    brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
                    analyzer.join_reuse_verdict(
                        crate::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
                            &failure,
                        ),
                    );
                    failure
                })?;
            let source_bytes = *source_bytes;
            let row_digest = *row_digest;
            drop(prepared);
            let mut staged_budget = staged_budget;
            staged_budget.record_performed_work(source_work);
            request
                .budget
                .adopt_decode_reservation(decode_guard)
                .map_err(SemanticProviderError::Memory)?;
            let outcome = publish_from_semantic_ir_rows(
                analyzer,
                cache,
                lowerer,
                key,
                source_bytes,
                StableDigest::from_array(row_digest),
                exceeded_partial_flow_procedures,
                parts,
                construction_peak,
                permit,
                source_work,
                staged_budget,
                started_work,
                request,
            );
            return outcome;
        }
    } else {
        analyzer.refuse_read_reuse();
    }

    producer_budget
        .admit(source_work)
        .expect("prepared source fits the producer source limit");
    note_serve(&SERVE_COUNTS.lowerings, "lowering", key.path().as_str());
    #[cfg(any(test, feature = "test-support"))]
    cache.record_lowering(key.path());
    let repeat = crate::profiling::enabled() && producer_budget.record_lowering(key.fingerprint());
    let lowerer_started = std::time::Instant::now();
    producer_budget.start_lowering_work();
    let lowered = if let Some(primary_lowerer) = lowerer.primary_declaration_lowerer() {
        lower_with_primary_declarations(
            primary_lowerer,
            file,
            &prepared,
            &producer_budget,
            request.cancellation,
            || {
                analyzer
                    .adapter()
                    .parse_file_preprocessed(
                        file,
                        prepared.source(),
                        prepared.tree(),
                        prepared.preprocessor().map(|p| p.as_ref()),
                    )
                    .0
            },
        )
        .map_err(LoweringFailure::from)
    } else {
        lowerer.lower_classified(
            file,
            &prepared,
            &producer_budget,
            request.cancellation,
            analyzer.analyzer_store().retention_budget(),
        )
    };
    let lowerer_ns = u64::try_from(lowerer_started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    SERVE_COUNTS
        .lowerer_ns
        .fetch_add(lowerer_ns, Ordering::Relaxed);
    if repeat {
        SERVE_COUNTS
            .repeat_lowerer_ns
            .fetch_add(lowerer_ns, Ordering::Relaxed);
    }
    crate::profiling::note_with(|| {
        format!(
            "semantic.lowerer_duration {} lowerer_seconds={:.9} repeat_lowerer_seconds={:.9}",
            file.rel_path().display(),
            SERVE_COUNTS.lowerer_ns.load(Ordering::Relaxed) as f64 / 1e9,
            SERVE_COUNTS.repeat_lowerer_ns.load(Ordering::Relaxed) as f64 / 1e9,
        )
    });
    drop(prepared);
    // Source and builder allocations close on every exit, while accepted
    // binding traversal survives cancellation, a partial result, and errors.
    producer_budget.finish_lowering_work();
    let producer_work = producer_budget.performed();
    let produced_source = SemanticWork {
        source_bytes: producer_work.source_bytes,
        ..SemanticWork::default()
    };
    request.budget.record_performed_work(produced_source);
    request
        .budget
        .charge_work(producer_work.saturating_sub(produced_source));
    let lowered = match lowered {
        Ok(lowered) => lowered,
        Err(failure) => {
            if failure.deterministic && !request.cancellation.is_cancelled() {
                cache.publish_deterministic_failure(
                    permit.expect("artifact flight"),
                    &failure.error,
                    producer_work,
                );
            }
            return Err(failure.error);
        }
    };
    if request.cancellation.is_cancelled() {
        if let SemanticOutcome::Cancelled {
            partial: Some(_), ..
        } = &lowered
        {
            // A lowerer-supplied partial still has to pass ordinary publication
            // below before it can be retained by a cancelled outcome.
        } else {
            let work = source_work.component_max(lowered.work());
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work,
            });
        }
    }

    let produced = {
        let mut producer_request = SemanticRequest::new(&mut producer_budget, request.cancellation);
        publish_lowered(
            cache.retention_budget(),
            key,
            lowerer.capabilities(),
            None,
            None,
            lowered,
            source_work,
            SemanticWork::default(),
            crate::analyzer::semantic::SemanticBudget::producer(),
            &mut producer_request,
        )
    };
    let produced = match produced {
        Ok(produced) => produced,
        Err(error) => {
            // The validator refuses the same source every time, so repeated
            // calls into the file must not lower it again.
            if matches!(error, SemanticProviderError::InvalidArtifact(_))
                && !request.cancellation.is_cancelled()
            {
                cache.publish_deterministic_failure(
                    permit.expect("artifact flight"),
                    &error,
                    producer_work,
                );
            }
            return Err(error);
        }
    };
    match produced {
        SemanticOutcome::Complete { value, work } => {
            if let Some(permit) = permit {
                cache.publish(permit, &value);
            }
            let census = value.work();
            request
                .budget
                .charge_work(work.saturating_sub(census).saturating_sub(producer_work));
            match publish_cached(cache, value, source_work, request.budget.clone(), request) {
                Ok(SemanticOutcome::Complete { value, .. }) => {
                    Ok(SemanticOutcome::Complete { value, work })
                }
                other => other,
            }
        }
        other => {
            request
                .budget
                .charge_work(other.work().saturating_sub(producer_work));
            Ok(other)
        }
    }
}

/// Serve one already-lowered artifact for a file whose content the workspace
/// can identify without reading it.
///
/// Three facts have to line up, and any one of them missing falls through to
/// the ordinary read-and-lower path rather than guessing:
///
/// 1. the workspace has a reusable blob identity for the file, either paired
///    with an unchanged stat or owned by the current explicit-update
///    generation (`reusable_live_oid` refuses overlays);
/// 2. the content digest for that blob identity has already been derived, so
///    the artifact key can be rebuilt without hashing the file;
/// 3. the complete-artifact cache already holds that exact key.
///
/// Everything in the key other than the content digest is derived the same way
/// `current_artifact_source_with_lowerer` derives it, from the path and the
/// lowerer's identity, so a stale adapter, configuration, dependency, or IR
/// version cannot be served: it produces a different key, which misses.
pub(crate) fn served_from_unchanged_source(
    analyzer: &TreeSitterAnalyzerCore,
    cache: &CompleteSemanticArtifactCache,
    lowerer: &dyn ProgramSemanticsLowerer,
    file: &ProjectFile,
    request: &SemanticRequest<'_>,
) -> Result<Option<Arc<SemanticArtifact>>, SemanticProviderError> {
    let Some(source_identity) = analyzer.reusable_live_oid(file) else {
        return Ok(None);
    };
    let Some(content) = analyzer.semantic_source_digests().get(BlobKey {
        oid: source_identity,
        lang: analyzer
            .adapter()
            .storage_language_key_for_file(file)
            .into(),
        variant: analyzer.selected_parse_variant(file).ok_or_else(|| {
            SemanticProviderError::internal(format!(
                "selected parse variant unreadable for {file:?}"
            ))
        })?,
    }) else {
        return Ok(None);
    };
    let key = semantic_artifact_key_from_content(
        file,
        LanguageDialect::for_path(analyzer.adapter().language(), file.rel_path()),
        content,
        None,
        lowerer.identity(),
    )?;
    let (read, _) = stored_semantic_ir_publication_read(
        analyzer,
        file,
        |store, blob| {
            store
                .semantic_ir_head_observation(blob)
                .map(|head| (head, None::<()>))
        },
        None,
        request.cancellation,
    )?;
    if matches!(read, StoredSemanticIrRead::Refused) {
        analyzer.refuse_read_reuse();
    }
    let built_from = read_built_from(&read, *content.as_bytes());
    let hit = cache.get_ready(
        &ProvenancedArtifactKey {
            artifact: key,
            built_from,
        },
        request.cancellation,
    );
    if hit.is_some()
        && let StoredSemanticIrRead::Observed(observation) = &read
    {
        record_stored_publication(analyzer, observation, *content.as_bytes());
    }
    Ok(hit)
}

/// The blob's complete semantic IR rows under the active producer epoch. Any
/// other publication outcome is not served: the caller lowers the file.
/// Bind selection, one SQLite observation, and the post-observation selection.
pub fn stored_semantic_ir_publication_read<T>(
    analyzer: &TreeSitterAnalyzerCore,
    file: &ProjectFile,
    child_read: impl FnOnce(
        &crate::analyzer::store::AnalyzerStore,
        &BlobKey,
    ) -> brokk_bifrost_store_api::error::Result<(
        SemanticIrHeadObservation,
        Option<T>,
    )>,
    source_byte_cap: Option<usize>,
    cancellation: &CancellationToken,
) -> Result<(StoredSemanticIrRead, Option<T>), SemanticProviderError> {
    if validate_semantic_file(analyzer, file).is_err() {
        return Ok((StoredSemanticIrRead::Refused, None));
    }
    let sample = || {
        Some(StoredSemanticIrSelection {
            rel_path: rel_path_string(file).into_boxed_str(),
            oid: analyzer.reusable_live_oid(file)?,
            storage_language: analyzer
                .adapter()
                .storage_language_key_for_file(file)
                .into(),
            variant: {
                let selected = analyzer.selected_parse_variant(file)?;
                #[cfg(any(test, feature = "test-support"))]
                let selected =
                    STORED_READ_VARIANT_OVERRIDE.with(|slot| slot.get().unwrap_or(selected));
                selected
            },
        })
    };
    if cancellation.is_cancelled() {
        return Ok((StoredSemanticIrRead::Refused, None));
    }
    let Some(selection) = sample() else {
        return Ok((StoredSemanticIrRead::Refused, None));
    };
    let key = BlobKey {
        oid: selection.oid,
        lang: selection.storage_language.as_ref().into(),
        variant: selection.variant,
    };
    let store = analyzer.analyzer_store();
    let (observation, child) = child_read(store.as_ref(), &key)
        .map_err(|error| SemanticProviderError::internal(error.to_string()))?;
    #[cfg(any(test, feature = "test-support"))]
    STORED_READ_AFTER_OBSERVATION.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    if cancellation.is_cancelled() || sample().as_ref() != Some(&selection) {
        return Ok((StoredSemanticIrRead::Refused, None));
    }
    let mut source_content = None;
    let head = match observation {
        SemanticIrHeadObservation::Missing => StoredSemanticIrPublicationHead::NoHead,
        SemanticIrHeadObservation::StaleEpoch => StoredSemanticIrPublicationHead::StaleEpoch,
        SemanticIrHeadObservation::NotComplete | SemanticIrHeadObservation::LegacyNoDigest => {
            return Ok((StoredSemanticIrRead::Refused, None));
        }
        SemanticIrHeadObservation::Present {
            active_epoch,
            row_digest,
            content,
            source_bytes,
            ..
        } => StoredSemanticIrPublicationHead::Present {
            active_epoch: active_epoch.into_boxed_str(),
            row_digest: *row_digest.as_bytes(),
            content: *content.as_bytes(),
            source_bytes,
        },
    };
    if matches!(
        head,
        StoredSemanticIrPublicationHead::NoHead | StoredSemanticIrPublicationHead::StaleEpoch
    ) && let Some(cap) = source_byte_cap
    {
        if cancellation.is_cancelled() {
            return Ok((StoredSemanticIrRead::Refused, None));
        }
        let Ok(Some((oid, snapshot))) = analyzer.source_snapshot_limited(file, cap) else {
            return Ok((StoredSemanticIrRead::Refused, None));
        };
        if oid != selection.oid
            || cancellation.is_cancelled()
            || sample().as_ref() != Some(&selection)
        {
            return Ok((StoredSemanticIrRead::Refused, None));
        }
        source_content = Some(
            *ContentIdentity::from_source_bytes(
                snapshot.into_source().as_bytes(),
                analyzer.adapter().language(),
                selection.variant,
            )
            .as_bytes(),
        );
    }
    Ok((
        StoredSemanticIrRead::Observed(Box::new(StoredSemanticIrObservation {
            selection,
            head,
            source_content,
            rows: None,
        })),
        child,
    ))
}

fn publication_built_from(
    observation: &StoredSemanticIrObservation,
    subject: [u8; 32],
) -> StableDigest {
    StoredSemanticIrPublicationQuestion::new(
        observation.selection.rel_path.clone(),
        observation.selection.storage_language.clone(),
        subject,
        observation.selection.variant,
    )
    .built_from_digest(&classify(observation, subject))
}

fn read_built_from(read: &StoredSemanticIrRead, subject: [u8; 32]) -> StableDigest {
    match read {
        StoredSemanticIrRead::Observed(observation) => publication_built_from(observation, subject),
        StoredSemanticIrRead::Refused => *REFUSED_PROVENANCE,
    }
}

#[cfg(test)]
mod provenance_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9784: review found a row-built artifact sharing REFUSED cache provenance"
    )]
    fn observed_rows_use_publication_provenance_without_live_authority() {
        let observation = |row_digest| {
            StoredSemanticIrRead::Observed(Box::new(StoredSemanticIrObservation {
                selection: StoredSemanticIrSelection {
                    rel_path: "Sample.java".into(),
                    oid: git2::Oid::zero(),
                    storage_language: "java".into(),
                    variant: brokk_bifrost_core::gitblob::ParseVariant::Empty,
                },
                head: StoredSemanticIrPublicationHead::Present {
                    active_epoch: "test".into(),
                    row_digest,
                    content: [1; 32],
                    source_bytes: 10,
                },
                source_content: None,
                rows: None,
            }))
        };
        let first = read_built_from(&observation([2; 32]), [1; 32]);
        let second = read_built_from(&observation([3; 32]), [1; 32]);
        assert_ne!(first, second);
        assert_ne!(first, *REFUSED_PROVENANCE);
        assert_ne!(second, *REFUSED_PROVENANCE);
        assert_eq!(
            read_built_from(&StoredSemanticIrRead::Refused, [1; 32]),
            *REFUSED_PROVENANCE
        );
    }
}

pub(crate) fn record_stored_publication(
    analyzer: &TreeSitterAnalyzerCore,
    observation: &StoredSemanticIrObservation,
    subject: [u8; 32],
) {
    let question = StoredSemanticIrPublicationQuestion::new(
        observation.selection.rel_path.clone(),
        observation.selection.storage_language.clone(),
        subject,
        observation.selection.variant,
    );
    analyzer.record_read(ReadKey::lookup(
        LookupKind::StoredSemanticIrPublication,
        LookupQuestion::StoredSemanticIrPublication(question),
        classify(observation, subject).canonical_digest(),
    ));
}

fn admitted_stored_child<T>(
    analyzer: &TreeSitterAnalyzerCore,
    file: &ProjectFile,
    subject: [u8; 32],
    child_read: impl FnOnce(
        &crate::analyzer::store::AnalyzerStore,
        &BlobKey,
    ) -> brokk_bifrost_store_api::error::Result<(
        SemanticIrHeadObservation,
        Option<T>,
    )>,
) -> Result<Option<T>, SemanticProviderError> {
    let (read, child) = stored_semantic_ir_publication_read(
        analyzer,
        file,
        child_read,
        None,
        &CancellationToken::default(),
    )?;
    let StoredSemanticIrRead::Observed(observation) = read else {
        analyzer.refuse_read_reuse();
        return Ok(None);
    };
    let present = matches!(
        classify(&observation, subject),
        StoredSemanticIrPublicationAnswer::Present { .. }
    );
    record_stored_publication(analyzer, &observation, subject);
    if present { Ok(child) } else { Ok(None) }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static CANDIDATE_SELECTION_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CANDIDATE_ADMISSION_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static BEFORE_OWNERSHIP_ARBITRATION_LOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static STORED_READ_AFTER_OBSERVATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static BEFORE_STORED_SEMANTIC_HYDRATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static STORED_READ_VARIANT_OVERRIDE: std::cell::Cell<Option<brokk_bifrost_core::gitblob::ParseVariant>> =
        const { std::cell::Cell::new(None) };
}

thread_local! {
    static VERIFY_SELECTED_PROCEDURE_RECEIPTS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

fn with_verify_selected_procedure_receipts<T>(enabled: bool, f: impl FnOnce() -> T) -> T {
    if !enabled {
        return f();
    }
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            VERIFY_SELECTED_PROCEDURE_RECEIPTS.with(|depth| depth.set(depth.get() - 1));
        }
    }
    VERIFY_SELECTED_PROCEDURE_RECEIPTS.with(|depth| depth.set(depth.get() + 1));
    let _guard = Guard;
    f()
}

fn verify_selected_procedure_receipts_active() -> bool {
    VERIFY_SELECTED_PROCEDURE_RECEIPTS.with(std::cell::Cell::get) > 0
}

fn verification_cancelled(analyzer: &dyn IAnalyzer, cancellation: &CancellationToken) -> bool {
    cancellation.is_cancelled()
        || analyzer
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
}

/// Count actual admission-owner invocations, including memo hits, on this
/// thread. Operator controls use one composition request, not worker totals.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn measure_candidate_selections<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let before = CANDIDATE_SELECTION_CALLS.with(std::cell::Cell::get);
    let result = run();
    let after = CANDIDATE_SELECTION_CALLS.with(std::cell::Cell::get);
    (result, after - before)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn measure_candidate_admissions<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let before = CANDIDATE_ADMISSION_CALLS.with(std::cell::Cell::get);
    let result = run();
    let after = CANDIDATE_ADMISSION_CALLS.with(std::cell::Cell::get);
    (result, after - before)
}

#[cfg(test)]
fn on_before_ownership_arbitration_lock(hook: impl FnOnce() + 'static) {
    BEFORE_OWNERSHIP_ARBITRATION_LOCK.with(|slot| {
        assert!(slot.borrow_mut().replace(Box::new(hook)).is_none());
    });
}

#[cfg(any(test, feature = "test-support"))]
pub fn on_stored_read_after_observation(hook: impl FnOnce() + 'static) {
    STORED_READ_AFTER_OBSERVATION.with(|slot| {
        assert!(slot.borrow_mut().replace(Box::new(hook)).is_none());
    });
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn on_before_stored_semantic_hydration(hook: impl FnOnce() + 'static) {
    BEFORE_STORED_SEMANTIC_HYDRATION.with(|slot| {
        assert!(slot.borrow_mut().replace(Box::new(hook)).is_none());
    });
}

#[cfg(any(test, feature = "test-support"))]
fn before_stored_semantic_hydration() {
    BEFORE_STORED_SEMANTIC_HYDRATION.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(any(test, feature = "test-support"))]
pub fn override_stored_read_variant(variant: Option<brokk_bifrost_core::gitblob::ParseVariant>) {
    STORED_READ_VARIANT_OVERRIDE.with(|slot| slot.set(variant));
}

/// One procedure's stored partial flows, when the file's complete publication
/// carries the artifact `key`. `None` when there is no complete
/// publication, or its content is another revision's; the caller then computes
/// the flows at query time.
pub(crate) fn stored_partial_flows(
    analyzer: &TreeSitterAnalyzerCore,
    file: &ProjectFile,
    key: &SemanticArtifactKey,
    procedure: ProcedureId,
) -> Result<Option<ProcedurePartialFlows>, SemanticProviderError> {
    let scope = SemanticIrMountScope {
        mount: key.mount(),
        path: key.path().clone(),
        language: key.language(),
        content: key.revision().content(),
    };
    admitted_stored_child(
        analyzer,
        file,
        *key.revision().content().as_bytes(),
        |store, blob| store.read_partial_flows_with_observation(blob, &scope, procedure),
    )
}

/// Reconstruct guarded parts in their complete base context. The publication
/// authority check records the head; the guarded decoder verifies the seal.
/// Nothing here selects an alternate for execution or retains it across queries.
pub(crate) fn stored_candidate_macro_artifact(
    analyzer: &TreeSitterAnalyzerCore,
    file: &ProjectFile,
    base: &SemanticArtifact,
    request: &mut SemanticRequest<'_>,
) -> Result<
    SemanticOutcome<Option<crate::analyzer::semantic::StoredCandidateMacroArtifact>>,
    SemanticProviderError,
> {
    stored_candidate_macro_with_projection(
        analyzer,
        file,
        base,
        |guarded, source_bytes| {
            let work = SemanticWork {
                source_bytes,
                ..Default::default()
            };
            let alternates = guarded
                .into_iter()
                .map(|guarded| (guarded.parts, guarded.candidates.into_boxed_slice()))
                .collect();
            (alternates, work)
        },
        request,
    )
}

fn stored_candidate_macro_with_projection(
    analyzer: &TreeSitterAnalyzerCore,
    file: &ProjectFile,
    base: &SemanticArtifact,
    project: impl FnOnce(
        Vec<crate::analyzer::store::semantic_ir::GuardedProcedure>,
        usize,
    ) -> (
        Vec<(
            ProcedureSemanticsParts,
            Box<[crate::analyzer::semantic::CandidateRecord]>,
        )>,
        SemanticWork,
    ),
    request: &mut crate::analyzer::semantic::SemanticRequest<'_>,
) -> Result<
    SemanticOutcome<Option<crate::analyzer::semantic::StoredCandidateMacroArtifact>>,
    SemanticProviderError,
> {
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: SemanticWork::default(),
        });
    }
    let key = base.key();
    let scope = SemanticIrMountScope {
        mount: key.mount(),
        path: key.path().clone(),
        language: key.language(),
        content: key.revision().content(),
    };
    // The store reuses the resident base only when its sealed row digest is the
    // one this publication carries; otherwise it decodes the base afresh.
    let (read, rows) = stored_semantic_ir_publication_read(
        analyzer,
        file,
        |store, blob| {
            store.semantic_ir_candidate_macro_alternate(blob, &scope, base.base_publication())
        },
        Some(request.budget.limits().source_bytes),
        request.cancellation,
    )?;
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: SemanticWork::default(),
        });
    }
    let StoredSemanticIrRead::Observed(observation) = read else {
        analyzer.refuse_read_reuse();
        return Ok(SemanticOutcome::Complete {
            value: None,
            work: SemanticWork::default(),
        });
    };
    let subject = *key.revision().content().as_bytes();
    record_stored_publication(analyzer, &observation, subject);
    if !matches!(
        classify(&observation, subject),
        StoredSemanticIrPublicationAnswer::Present { .. }
    ) {
        return Ok(SemanticOutcome::Complete {
            value: None,
            work: SemanticWork::default(),
        });
    }
    let Some(rows) = rows else {
        return Ok(SemanticOutcome::Complete {
            value: None,
            work: SemanticWork::default(),
        });
    };
    let (fresh_base, guarded) = match rows {
        GuardedBaseRead::Reused(guarded) => (None, guarded),
        GuardedBaseRead::Fresh((base, guarded)) => (Some(base), guarded),
    };
    let shared_base = fresh_base.is_none();
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: SemanticWork::default(),
        });
    }
    let StoredSemanticIrPublicationHead::Present { source_bytes, .. } = observation.head else {
        unreachable!()
    };
    let (alternates, read_work) = project(guarded, source_bytes);
    if let Err(exceeded) = request.budget.admit_artifact_rows(read_work) {
        return Ok(SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work: SemanticWork::default(),
        });
    }
    let artifact = match fresh_base {
        None => SemanticArtifact::try_new_over_shared_base(
            base,
            alternates,
            request.budget,
            request.cancellation,
        ),
        Some(fresh_base) => SemanticArtifact::try_new_with_candidate_alternates_and_budget(
            key.clone(),
            base.capabilities().clone(),
            fresh_base,
            alternates,
            request.budget,
            request.cancellation,
        ),
    };
    let mut artifact = match artifact {
        Ok(artifact) => artifact,
        Err(crate::analyzer::semantic::SemanticArtifactBuildError::Cancelled) => {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: read_work,
            });
        }
        Err(crate::analyzer::semantic::SemanticArtifactBuildError::Invalid(error)) => {
            return Err(error.into());
        }
        Err(crate::analyzer::semantic::SemanticArtifactBuildError::IndexOverflow(error)) => {
            let failure = SemanticProviderError::IndexOverflow(error.to_string().into());
            // dual-write: failure
            brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
            analyzer.join_reuse_verdict(
                crate::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(&failure),
            );
            return Err(failure);
        }
        Err(crate::analyzer::semantic::SemanticArtifactBuildError::Memory(error)) => {
            return Err(SemanticProviderError::Memory(error));
        }
        Err(crate::analyzer::semantic::SemanticArtifactBuildError::ExceededBudget(exceeded)) => {
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work: read_work,
            });
        }
    };
    let work = read_work.saturating_add(artifact.work());
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work,
        });
    }
    if shared_base
        && request
            .budget
            .has_charged_artifact(artifact.key().fingerprint())
    {
        request
            .budget
            .charge_work(artifact.work().saturating_sub(base.base_work()));
    }
    artifact.include_candidate_census(read_work);
    // This artifact is query-local and uncharged. A caller that retains it
    // attaches its evidence and then charges it once, because the evidence is
    // part of the weight that the charge covers (#16225).
    let artifact = Arc::new(artifact);
    if shared_base
        && let Err(exceeded) = request
            .budget
            .charge_artifact_with_pre_admission(&artifact, read_work)
    {
        return Ok(SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work,
        });
    }
    request
        .budget
        .record_charged_artifact(artifact.key().fingerprint());
    request.budget.track_resident_artifact(&artifact);
    Ok(SemanticOutcome::Complete {
        work,
        value: Some(crate::analyzer::semantic::StoredCandidateMacroArtifact { artifact }),
    })
}

/// Decode the selected procedure without reconstructing every procedure of
/// the blob. Publication and content checks match the whole-blob reader.
pub(crate) fn stored_semantic_ir_procedure(
    analyzer: &TreeSitterAnalyzerCore,
    file: &ProjectFile,
    key: &SemanticArtifactKey,
    procedure: ProcedureId,
) -> Result<Option<ProcedureSemanticsParts>, SemanticProviderError> {
    let scope = SemanticIrMountScope {
        mount: key.mount(),
        path: key.path().clone(),
        language: key.language(),
        content: key.revision().content(),
    };
    admitted_stored_child(
        analyzer,
        file,
        *key.revision().content().as_bytes(),
        |store, blob| store.read_semantic_ir_procedure_with_observation(blob, &scope, procedure),
    )
}

/// Whether the file's complete semantic IR publication carries the content of
/// the artifact `key`.
pub(crate) fn has_complete_semantic_ir_rows(
    analyzer: &TreeSitterAnalyzerCore,
    file: &ProjectFile,
    key: &SemanticArtifactKey,
) -> Result<bool, SemanticProviderError> {
    #[cfg(any(debug_assertions, feature = "test-support"))]
    assert!(
        crate::analyzer::semantic_ir_backfill::semantic_ir_language_ensured(
            analyzer.analyzer_store(),
            key.language().language(),
        ),
        "semantic IR for {:?} was read without ensure/verify",
        key.language().language()
    );
    Ok(admitted_stored_child(
        analyzer,
        file,
        *key.revision().content().as_bytes(),
        |store, blob| {
            store
                .semantic_ir_head_observation(blob)
                .map(|head| (head, Some(())))
        },
    )?
    .is_some())
}

/// Releases an adopted decode reservation even if publication unwinds.
struct DecodeReservationGuard(crate::analyzer::semantic::SemanticBudget);

impl Drop for DecodeReservationGuard {
    fn drop(&mut self) {
        self.0.release_decode_reservation();
    }
}

/// Decodes one blob's rows and publishes them as the artifact that lowering
/// the same source produces. The caller holds the flight `permit` for `key`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_from_semantic_ir_rows(
    analyzer: &TreeSitterAnalyzerCore,
    cache: &CompleteSemanticArtifactCache,
    lowerer: &dyn ProgramSemanticsLowerer,
    key: SemanticArtifactKey,
    source_bytes: usize,
    row_digest: StableDigest,
    exceeded_partial_flow_procedures: Box<[u32]>,
    parts: Vec<ProcedureSemanticsParts>,
    construction_peak: u64,
    permit: Option<
        BudgetedValuePermit<
            ProvenancedArtifactKey,
            brokk_bifrost_resolution_api::store_api::CachedSemanticArtifact,
        >,
    >,
    source_work: SemanticWork,
    staged_budget: crate::analyzer::semantic::SemanticBudget,
    started_work: SemanticWork,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<Arc<SemanticArtifact>>, SemanticProviderError> {
    let decode_guard = DecodeReservationGuard(request.budget.clone());
    let work = SemanticWork {
        source_bytes,
        ..SemanticWork::default()
    };
    let outcome = publish_lowered(
        analyzer.analyzer_store().retention_budget(),
        key,
        lowerer.capabilities(),
        // The parts were decoded in the same snapshot that observed this digest.
        Some((row_digest, exceeded_partial_flow_procedures)),
        Some(construction_peak),
        SemanticOutcome::Complete { value: parts, work },
        source_work,
        started_work,
        staged_budget,
        request,
    )
    // Rows that decode but do not validate are a store fault, not a property
    // of the source, so no consumer may treat them as a file it can skip.
    .map_err(|error| match error {
        SemanticProviderError::InvalidArtifact(error) => {
            SemanticProviderError::internal(format!("stored semantic rows are invalid: {error}"))
        }
        error => error,
    });
    drop(decode_guard);
    if let Ok(SemanticOutcome::Complete { value, .. }) = &outcome
        && let Some(permit) = permit
    {
        cache.publish(permit, value);
    }
    outcome
}

use std::sync::atomic::Ordering;

/// Completed native reconstruction shared only inside one request. Native
/// body receipts replay in batch order around each demanded target's guard.
#[derive(Debug)]
pub struct OwnershipFileBase {
    pub artifact: Arc<SemanticArtifact>,
    pub native_work: Box<[SemanticWork]>,
    pub native_rows: Box<[SemanticWork]>,
    pub prepass_work: SemanticWork,
    pub native_peaks: Box<[crate::analyzer::semantic::SemanticAdmissionPeak]>,
    /// Optional request-local language-owned prepared inputs retained all-or-nothing
    /// under the existing `RetentionBudget`. Dropped when this file base leaves
    /// the request slot; `None` means subsequent targets recompute cold.
    pub prepared_inputs: Option<Box<dyn std::any::Any + Send + Sync>>,
    pub metadata_charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

/// A cold reconstruction interleaves a lexical macro target in uncached batch
/// order. Other targets are built afterward in their own capture. Only the
/// native base enters the file memo.
#[derive(Debug)]
pub struct OwnershipFileBuild {
    pub base: Arc<OwnershipFileBase>,
    /// Only a lexical macro target is built inside the pure file capture.
    /// Executable certificates belong to the subsequent per-procedure capture.
    pub target: Option<OwnershipProcedureBuild>,
}
#[derive(Debug)]
pub struct OwnershipProcedureBuild {
    pub artifact: Arc<SemanticArtifact>,
    pub work: SemanticWork,
}

/// Factual disposition of one requested executable rule. Pending carries no
/// settled answer or digest; its unavailable inputs remain in the receipt.
#[derive(Debug)]
pub enum ExecutableRuleOutcome<T> {
    Realized(T),
    Opaque,
    Pending,
}

/// Body parts produced by language rules. Only the acquisition owner freezes
/// these parts into an executable interpretation and mints its handle.
#[derive(Debug)]
pub struct ExecutableProcedureBuild {
    pub parts: crate::analyzer::semantic::ProcedureSemanticsParts,
}

/// Transient read owner shared by optional rules in one procedure acquisition.
/// Required inputs replay immediately; unanswered optional needs are joined
/// only after strict admission. Every other exit publishes them on drop.
pub struct ExecutableRuleContext<'a> {
    analyzer: &'a dyn IAnalyzer,
    unserved_observations: Option<crate::analyzer::i_analyzer::QueryReadReceipt>,
    realizations: usize,
}

impl<'a> ExecutableRuleContext<'a> {
    pub fn new(analyzer: &'a dyn IAnalyzer) -> Self {
        Self {
            analyzer,
            unserved_observations: None,
            realizations: 0,
        }
    }

    pub fn analyzer(&self) -> &'a dyn IAnalyzer {
        self.analyzer
    }

    pub fn has_realizations(&self) -> bool {
        self.realizations != 0
    }

    /// Transfer optional observations to the existing ownership admission
    /// boundary. Other exits leave Drop responsible for their replay.
    pub fn ownership_selection(
        mut self,
        selected: SelectedProcedureHandle,
    ) -> OwnershipProcedureSelection {
        OwnershipProcedureSelection::new(selected, self.unserved_observations.take())
    }

    pub fn capture<T>(
        &mut self,
        request: &mut SemanticRequest<'_>,
        rule: impl FnOnce(
            &dyn IAnalyzer,
            &mut SemanticRequest<'_>,
        )
            -> Result<SemanticOutcome<ExecutableRuleOutcome<T>>, SemanticProviderError>,
    ) -> Result<SemanticOutcome<Option<T>>, SemanticProviderError> {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let ((judged, refusal), reads) = QueryReadReceipt::capture_deferred(self.analyzer, || {
            let judged = request.judged_with_refusal(|request| rule(self.analyzer, request));
            if let Err(error) = &judged.0.value {
                self.analyzer.join_reuse_verdict(
                    crate::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(error),
                );
            }
            judged
        });
        let outcome = judged.value;
        let work = outcome
            .as_ref()
            .map_or(SemanticWork::default(), SemanticOutcome::work);
        if let Some(refusal) = refusal {
            reads.replay(self.analyzer);
            return Ok(if request.cancellation.is_cancelled() {
                SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                }
            } else {
                SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded: refusal.exceeded,
                    work,
                }
            });
        }
        match judged.reuse {
            // A request-pinned input stops nothing: the rule saw this request's
            // snapshot, and its replayed reads carry the pinned dependence.
            ReuseVerdict::Content
            | ReuseVerdict::ExecutionDependent(ExecutionCause::RequestPinned)
            | ReuseVerdict::ExecutionDependent(ExecutionCause::ReuseRefused) => {}
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal) => {
                unreachable!("a scoped refusal was handled with its recorded cause")
            }
            ReuseVerdict::ExecutionDependent(ExecutionCause::Other) => {
                reads.replay(self.analyzer);
                if request.cancellation.is_cancelled() {
                    return Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work,
                    });
                }
                // An execution-ledger stop has no semantic resident dimension.
                self.analyzer.record_query_incomplete(
                    crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
                        stop:
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                                "executable rule acquisition stopped",
                            ),
                        scope: crate::analyzer::i_analyzer::QueryReadIncomplete::GLOBAL_STOP,
                    },
                );
                return Ok(SemanticOutcome::Unknown {
                    partial: None,
                    work,
                });
            }
            ReuseVerdict::ExecutionDependent(ExecutionCause::ConfiguredCap) => {
                unreachable!("request judging observes refusals and cancellation, not result caps")
            }
        }
        match outcome {
            Ok(SemanticOutcome::Complete { value, work }) => {
                let value = match value {
                    ExecutableRuleOutcome::Realized(value) => {
                        reads.replay(self.analyzer);
                        self.realizations = self.realizations.saturating_add(1);
                        Some(value)
                    }
                    ExecutableRuleOutcome::Opaque => {
                        assert!(
                            reads
                                .incomplete_reasons()
                                .iter()
                                .all(|reason| !reason.is_execution_dependent()),
                            "a settled opaque rule cannot conceal an unanswered or stopped input"
                        );
                        reads.replay(self.analyzer);
                        None
                    }
                    ExecutableRuleOutcome::Pending => {
                        assert!(
                            reads.incomplete_reasons().iter().any(|reason| {
                                reason.execution_cause() == Some(DerivationExecutionCause::Provider)
                            }),
                            "a pending rule must retain its unavailable input"
                        );
                        assert!(
                            reads.incomplete_reasons().iter().all(|reason| !matches!(
                                reason.execution_cause(),
                                Some(
                                    DerivationExecutionCause::Budget
                                        | DerivationExecutionCause::Cancelled
                                )
                            )),
                            "operational stops cannot be packaged as pending"
                        );
                        if let Some(unserved) = self.unserved_observations.as_mut() {
                            unserved.extend(&reads);
                        } else {
                            self.unserved_observations = Some(reads);
                        }
                        None
                    }
                };
                Ok(SemanticOutcome::Complete { value, work })
            }
            other => {
                reads.replay(self.analyzer);
                other.map(|outcome| {
                    outcome.map(|_| unreachable!("a stopped rule produces no realization"))
                })
            }
        }
    }
}

impl Drop for ExecutableRuleContext<'_> {
    fn drop(&mut self) {
        if let Some(unserved) = self.unserved_observations.take() {
            unserved.replay(self.analyzer);
        }
    }
}

/// A completed ownership proof and observations of optional needs it could not
/// serve. Required evidence stays in the enclosing strict acquisition capture.
/// The service checks that capture before publishing these observations, then
/// retains one merged receipt in the existing request-local procedure memo.
#[derive(Debug)]
pub struct OwnershipProcedureSelection {
    pub selected: SelectedProcedureHandle,
    unserved_observations: Option<crate::analyzer::i_analyzer::QueryReadReceipt>,
}

impl OwnershipProcedureSelection {
    pub fn new(
        selected: SelectedProcedureHandle,
        unserved_observations: Option<crate::analyzer::i_analyzer::QueryReadReceipt>,
    ) -> Self {
        assert!(
            unserved_observations
                .as_ref()
                .is_none_or(|reads| !reads.incomplete_reasons().is_empty()),
            "unserved ownership observations must name their incomplete needs"
        );
        Self {
            selected,
            unserved_observations,
        }
    }
}

/// Effective semantic-model snapshot identity for request-local ownership memos.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OwnershipSnapshotViewKey {
    Active {
        input_identity: crate::analyzer::semantic::StableDigest,
        models: crate::analyzer::semantic::StableDigest,
    },
    Absent(crate::analyzer::semantic::StableDigest),
}

/// Effective semantic-model overlay identity for request-local ownership memos.
/// Pending overlays intentionally have no cacheable view (`None` from
/// `current_ownership_model_view_key`) so both memos are bypassed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum OwnershipOverlayViewKey {
    NotSelected,
    Published(crate::analyzer::semantic_model::OverlayIdentity),
    Unavailable(crate::analyzer::semantic::StableDigest),
}

// Ready, NoModels, and NoActivation carry no additional status payload.
// The other variants distinguish states that must fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum OwnershipActivationStatusKey {
    NoActivation,
    Ready,
    NoModels,
    Pending,
    Partial,
    Unavailable,
}

/// Read-only effective semantic-model view that scopes both request-local
/// ownership memos (`ownership_files` and `ownership_procedures`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct OwnershipModelViewKey {
    snapshot: OwnershipSnapshotViewKey,
    overlay: OwnershipOverlayViewKey,
    status: OwnershipActivationStatusKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct OwnershipFileMemoKey {
    pub(crate) file: crate::analyzer::semantic::SemanticArtifactMaterializationId,
    pub(crate) model_view: OwnershipModelViewKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct OwnershipProcedureMemoKey {
    pub(crate) procedure: crate::analyzer::semantic::DurableProcedureKey,
    pub(crate) model_view: OwnershipModelViewKey,
}

/// Retain the immutable activation read rather than copying its diagnostics.
#[derive(Debug, Clone)]
struct SampledActivationStatus(
    Option<crate::analyzer::semantic_model::SemanticModelActivationRead>,
);

impl SampledActivationStatus {
    fn status(&self) -> Option<&crate::analyzer::semantic_model::SemanticModelOverlayStatus> {
        self.0.as_ref().map(|read| read.status())
    }
}

impl PartialEq for SampledActivationStatus {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(left), Some(right)) => left.has_same_status_as(right),
            (None, None) => true,
            _ => false,
        }
    }
}

impl Eq for SampledActivationStatus {}

/// Atomic sample of the caller's effective model view and activation, plus
/// the per-analyzer publication sequence when the request is unpinned (#15503).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnershipModelViewSample {
    pub(crate) key: Option<OwnershipModelViewKey>,
    pub(crate) unpinned_pub_seq: Option<u64>,
    activation_status: SampledActivationStatus,
    pub(crate) snapshot_models: Option<crate::analyzer::semantic::StableDigest>,
    pub(crate) published_overlay_models: Option<crate::analyzer::semantic::StableDigest>,
    pub(crate) activation_snapshot_matches: bool,
    pub(crate) model_free_overlay: bool,
    pub(crate) no_models_activation_valid: bool,
    pub(crate) snapshot_present: bool,
}

impl OwnershipModelViewSample {
    pub(crate) fn activation_status(
        &self,
    ) -> Option<&crate::analyzer::semantic_model::SemanticModelOverlayStatus> {
        self.activation_status.status()
    }

    /// Returns `true` when pinned (`unpinned_pub_seq == None`) or when this
    /// analyzer's live publication sequence and effective view still match.
    pub(crate) fn is_still_stable(&self, analyzer: &dyn IAnalyzer) -> bool {
        match self.unpinned_pub_seq {
            None => true,
            Some(_) => current_ownership_model_view_sample(analyzer) == *self,
        }
    }
}

/// Sample the caller's effective semantic-model view and per-analyzer live
/// publication sequence strictly read-only, without opening an
/// `AnalyzerQueryScope` or recording a model read. Returns `key: None` when
/// models are pending so callers bypass both memos.
pub(crate) fn current_ownership_model_view_sample(
    analyzer: &dyn IAnalyzer,
) -> OwnershipModelViewSample {
    use crate::analyzer::semantic_model::runtime::SemanticModelOverlayRead;
    // Sampling the model view is a model dependency: an epoch-only fill
    // reaching a model-keyed memo must trip the #14951 guard warm or cold.
    brokk_bifrost_core::analyzer::carried_context::debug_assert_model_reads_allowed();
    let (overlay, snapshot, unpinned_pub_seq, activation_read) =
        crate::analyzer::i_analyzer::unattributed_semantic_model_state_for_memo_with_seq(analyzer);
    let activation_status = activation_read.as_ref().map(|read| read.status());
    let activation_snapshot_matches = activation_read.as_ref().map_or(snapshot.is_none(), |read| {
        match (read.snapshot(), snapshot.as_ref()) {
            (Some(left), Some(right)) => Arc::ptr_eq(left, right),
            (None, None) => true,
            _ => false,
        }
    });
    let snapshot_models = activation_read
        .as_ref()
        .and_then(|read| read.snapshot())
        .map(|snapshot| analyzer.model_snapshot_digest(Some(snapshot)));
    // Only an empty activation can establish a model-free overlay view.
    // Its snapshot may still identify an active publication without an overlay.
    let snapshot_present = snapshot.is_some();
    let snapshot_empty = snapshot
        .as_ref()
        .is_none_or(|snapshot| snapshot.active_models().shards().is_empty());
    let model_free_overlay =
        snapshot_empty && matches!(overlay, SemanticModelOverlayRead::NotSelected);
    let no_models_activation_valid = snapshot_empty
        && (model_free_overlay
            || (snapshot_present && matches!(overlay, SemanticModelOverlayRead::Published(_))));
    let published_overlay_models = match &overlay {
        SemanticModelOverlayRead::Published(overlay) => {
            Some(analyzer.model_set_digest(Some(overlay.active_model_set_hash())))
        }
        SemanticModelOverlayRead::NotSelected
            if model_free_overlay
                && matches!(
                    activation_status,
                    None | Some(
                        crate::analyzer::semantic_model::SemanticModelOverlayStatus::NoModels
                            | crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready
                    )
                ) =>
        {
            Some(
                analyzer.model_publication_digest(
                    snapshot
                        .as_ref()
                        .map(|snapshot| snapshot.active_models().active_model_set_hash()),
                    false,
                ),
            )
        }
        _ => None,
    };
    let status = match activation_status {
        None => OwnershipActivationStatusKey::NoActivation,
        Some(crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready) => {
            OwnershipActivationStatusKey::Ready
        }
        Some(crate::analyzer::semantic_model::SemanticModelOverlayStatus::NoModels) => {
            OwnershipActivationStatusKey::NoModels
        }
        Some(crate::analyzer::semantic_model::SemanticModelOverlayStatus::Pending { .. }) => {
            OwnershipActivationStatusKey::Pending
        }
        Some(crate::analyzer::semantic_model::SemanticModelOverlayStatus::Partial { .. }) => {
            OwnershipActivationStatusKey::Partial
        }
        Some(crate::analyzer::semantic_model::SemanticModelOverlayStatus::Unavailable {
            ..
        }) => OwnershipActivationStatusKey::Unavailable,
    };
    let key = match overlay {
        SemanticModelOverlayRead::NotSelected => Some(OwnershipOverlayViewKey::NotSelected),
        SemanticModelOverlayRead::Published(overlay) => Some(OwnershipOverlayViewKey::Published(
            overlay.overlay_identity(),
        )),
        SemanticModelOverlayRead::Unavailable(reason) => {
            Some(OwnershipOverlayViewKey::Unavailable(
                crate::analyzer::semantic::StableDigest::sha256(reason.answer_order_key()),
            ))
        }
        SemanticModelOverlayRead::Pending(_) => None,
    }
    .map(|overlay| {
        let snapshot = match snapshot {
            Some(snapshot) => OwnershipSnapshotViewKey::Active {
                input_identity: snapshot.input_identity(),
                models: analyzer.model_snapshot_digest(Some(&snapshot)),
            },
            None => OwnershipSnapshotViewKey::Absent(analyzer.model_set_digest(None)),
        };
        OwnershipModelViewKey {
            snapshot,
            overlay,
            status,
        }
    });
    OwnershipModelViewSample {
        key,
        unpinned_pub_seq,
        activation_status: SampledActivationStatus(activation_read),
        snapshot_models,
        published_overlay_models,
        activation_snapshot_matches,
        model_free_overlay,
        no_models_activation_valid,
        snapshot_present,
    }
}

/// Sample the caller's effective semantic-model view strictly read-only,
/// without opening an `AnalyzerQueryScope` or recording a model read.
/// Returns `None` when models are pending so callers bypass both memos.
#[cfg(test)]
pub(crate) fn current_ownership_model_view_key(
    analyzer: &dyn IAnalyzer,
) -> Option<OwnershipModelViewKey> {
    current_ownership_model_view_sample(analyzer).key
}

#[derive(Debug, Clone)]
pub(crate) struct QueryOwnershipFile {
    file: Arc<OwnershipFileBase>,
    receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
    _charge: Arc<brokk_bifrost_core::retention_budget::AllocationCharge>,
}

#[derive(Debug)]
pub(crate) struct OwnershipFileSlot {
    value: std::sync::Mutex<Option<Arc<QueryOwnershipFile>>>,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}
impl OwnershipFileSlot {
    fn new(workspace: &crate::analyzer::workspace::WorkspaceAnalyzer) -> Self {
        Self {
            value: Default::default(),
            _charge: brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                workspace.retention_budget(),
                std::mem::size_of::<Self>()
                    .saturating_add(std::mem::size_of::<OwnershipFileMemoKey>())
                    .saturating_add(128),
            ),
        }
    }
}

/// An admitted ownership interpretation lives only in its outer request.
/// Executable selections have a separate memo and cannot consume this view.
#[derive(Debug, Clone)]
pub(crate) struct QueryOwnershipProcedure {
    selected: SelectedProcedureHandle,
    /// Strict authorizing receipt verified on executable reuse (#13102).
    receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
    /// Non-authorizing observations (declined optional `selection_reads` and
    /// `unserved_observations`) kept outside the verified receipt and replayed
    /// on hits and exact replay so execution-dependent optional observations
    /// never invalidate a valid proof while still propagating Partial coverage.
    non_authorizing_observations: Vec<crate::analyzer::i_analyzer::QueryReadReceipt>,
    _charge: Arc<brokk_bifrost_core::retention_budget::AllocationCharge>,
}

fn observe_ownership_artifact(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    selected: &SelectedProcedureHandle,
    request: &SemanticRequest<'_>,
) {
    if let Some(collector) = request.artifact_collector() {
        let file = ProjectFile::new(
            workspace.analyzer().project().root().to_path_buf(),
            selected.handle.artifact().key().path().as_path(),
        );
        collector.observe_complete(&file, selected.handle.artifact());
    }
}

fn record_ownership_acquisition_stopped(
    analyzer: &dyn IAnalyzer,
    cause: crate::analyzer::read_ledger::DerivationExecutionCause,
) {
    analyzer.record_query_incomplete(
        crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::OwnershipLexicalGuardAcquisitionStopped, cause),
            scope: crate::analyzer::i_analyzer::QueryReadIncomplete::GLOBAL_STOP,
        },
    );
}

fn ownership_acquisition_stopped<T>(
    analyzer: &dyn IAnalyzer,
    cause: crate::analyzer::read_ledger::DerivationExecutionCause,
    work: SemanticWork,
) -> SemanticOutcome<T> {
    record_ownership_acquisition_stopped(analyzer, cause);
    SemanticOutcome::Unknown {
        partial: None,
        work,
    }
}

/// Replay only an exact handle already admitted into this request's ownership
/// memo. In particular, a base handle and an independently minted alternate
/// cannot acquire an ownership interpretation through this transport path.
pub(crate) fn replay_ownership_procedure_handle(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<Option<ProcedureHandle>>, SemanticProviderError> {
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    let outcome = replay_acquired_procedure(workspace, procedure, request)?;
    Ok(match outcome {
        SemanticOutcome::Cancelled { work, .. } => ownership_acquisition_stopped(
            workspace.analyzer(),
            DerivationExecutionCause::Cancelled,
            work,
        ),
        SemanticOutcome::ExceededBudget { work, .. } => ownership_acquisition_stopped(
            workspace.analyzer(),
            DerivationExecutionCause::Budget,
            work,
        ),
        SemanticOutcome::Complete {
            value: Some(selected),
            work,
        } => with_ownership_refusals(selected, work).map(|selected| Some(selected.handle)),
        outcome => outcome.map(|selected| selected.map(|selected| selected.handle)),
    })
}

/// Both authorities transport the exact acquiring receipt. The legacy
/// ownership entry alone translates operational stops to its old protocol.
fn replay_acquired_procedure(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<Option<SelectedProcedureHandle>>, SemanticProviderError> {
    let unchanged = || SemanticOutcome::Complete {
        value: None,
        work: SemanticWork::default(),
    };
    if !procedure.is_guarded_alternate() {
        return Ok(unchanged());
    }
    let without_receipt = || match procedure.interpretation() {
        crate::analyzer::semantic::ProcedureInterpretation::Base
        | crate::analyzer::semantic::ProcedureInterpretation::CandidateAlternate => unchanged(),
        crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate => {
            workspace.analyzer().record_query_incomplete(
                crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ExecutableBodyHasNoAcquiringRequestReceipt),
                    scope: crate::analyzer::i_analyzer::QueryReadIncomplete::GLOBAL_STOP,
                },
            );
            SemanticOutcome::Unknown {
                partial: None,
                work: SemanticWork::default(),
            }
        }
    };
    let Some(query) = crate::analyzer::i_analyzer::candidate_overlay_query_context() else {
        return Ok(without_receipt());
    };
    let sample = current_ownership_model_view_sample(workspace.analyzer());
    let Some(model_view) = sample.key else {
        return Ok(without_receipt());
    };
    let key = OwnershipProcedureMemoKey {
        procedure: procedure.durable_key(),
        model_view,
    };
    let hit = query
        .ownership_procedures
        .lock()
        .expect("ownership selection lock")
        .get(&key)
        .filter(|entry| entry.selected.handle == *procedure)
        .cloned();
    let Some(hit) = hit else {
        return Ok(without_receipt());
    };
    let verify_receipt = procedure.interpretation()
        == crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate;
    if verify_receipt {
        if verification_cancelled(workspace.analyzer(), request.cancellation) {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        if !sample.is_still_stable(workspace.analyzer())
            || !crate::analyzer::derivation_host::verify_query_receipt(
                Some(workspace),
                workspace.analyzer(),
                &hit.receipt,
                Some(model_view),
                request.cancellation,
            )
        {
            if verification_cancelled(workspace.analyzer(), request.cancellation) {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: SemanticWork::default(),
                });
            }
            let mut map = query
                .ownership_procedures
                .lock()
                .expect("ownership selection lock");
            if map.get(&key).is_some_and(|entry| Arc::ptr_eq(entry, &hit)) {
                map.remove(&key);
            }
            drop(map);
            return Ok(without_receipt());
        }
    } else if !sample.is_still_stable(workspace.analyzer()) {
        return Ok(without_receipt());
    }
    hit.receipt.replay(workspace.analyzer());
    for observation in &hit.non_authorizing_observations {
        observation.replay(workspace.analyzer());
    }
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: SemanticWork::default(),
        });
    }
    if let Err(exceeded) = request
        .budget
        .charge_complete_artifact(procedure.artifact())
    {
        return Ok(SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work: SemanticWork::default(),
        });
    }
    observe_ownership_artifact(workspace, &hit.selected, request);
    Ok(SemanticOutcome::Complete {
        value: Some(hit.selected.clone()),
        work: SemanticWork::default(),
    })
}

/// Unwind any ownership/executable projection chain to the shared native
/// `Base` handle for the same procedure.
pub fn unwrap_native_procedure_base(procedure: &ProcedureHandle) -> ProcedureHandle {
    if procedure.artifact().shared_ownership_base().is_none()
        && procedure.interpretation() == crate::analyzer::semantic::ProcedureInterpretation::Base
    {
        return procedure.clone();
    }
    let mut native = procedure.artifact();
    while let Some(shared) = native.shared_ownership_base() {
        native = shared;
    }
    native
        .procedure_handle(procedure.id())
        .expect("the shared native root owns this procedure")
}

/// Pure value-only lookup key `(DurableProcedureKey, native_materialization_id)`
/// normalized to `ProcedureInterpretation::Base`. Never allocates handles,
/// never admits artifacts, and never compares `Arc` pointers.
pub fn native_procedure_lookup_key(
    procedure: &ProcedureHandle,
) -> (
    crate::analyzer::semantic::DurableProcedureKey,
    crate::analyzer::semantic::SemanticArtifactMaterializationId,
) {
    let mut native = procedure.artifact();
    while let Some(shared) = native.shared_ownership_base() {
        native = shared;
    }
    let key = (
        native.key().clone(),
        procedure.id(),
        crate::analyzer::semantic::ProcedureInterpretation::Base,
    );
    (key, native.materialization_id())
}

/// Compare two procedure handles by exact selected-body value identity
/// `(artifact key, procedure id, interpretation, materialization id)` without
/// comparing `Arc` allocation pointers.
pub fn same_selected_body(left: &ProcedureHandle, right: &ProcedureHandle) -> bool {
    left.artifact().key() == right.artifact().key()
        && left.exact_identity() == right.exact_identity()
}

/// Demand-only ownership acquisition. Never publishes native IR or retains a
/// stopped result, and never changes ordinary executable-selection memos.
pub(crate) fn ownership_procedure_handle(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    base: &ProcedureHandle,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<SelectedProcedureHandle>, SemanticProviderError> {
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    let outcome = acquire_ownership_view(workspace, base, request)?;
    Ok(match outcome {
        SemanticOutcome::Cancelled { work, .. } => ownership_acquisition_stopped(
            workspace.analyzer(),
            DerivationExecutionCause::Cancelled,
            work,
        ),
        SemanticOutcome::ExceededBudget { work, .. } => ownership_acquisition_stopped(
            workspace.analyzer(),
            DerivationExecutionCause::Budget,
            work,
        ),
        outcome => outcome,
    })
}

/// The outcome of a memoized ownership selection. A proved layout or pointer
/// path survives a refused macro guard, but the answer is then partial. Only
/// that ownership view is an alternate with refusals: candidate admission
/// falls back to the base body, and an executable body records no refusals.
fn with_ownership_refusals(
    selected: SelectedProcedureHandle,
    work: SemanticWork,
) -> SemanticOutcome<SelectedProcedureHandle> {
    if selected.side == CandidateProcedureSide::Alternate && !selected.refusals.is_empty() {
        SemanticOutcome::Unknown {
            partial: Some(selected),
            work,
        }
    } else {
        SemanticOutcome::Complete {
            value: selected,
            work,
        }
    }
}

fn acquire_ownership_view(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    base: &ProcedureHandle,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<SelectedProcedureHandle>, SemanticProviderError> {
    let outcome = acquire_owned_procedure(workspace, base, request, &OwnershipViewFactory)?;
    Ok(match outcome {
        SemanticOutcome::Complete { value, work } => with_ownership_refusals(value, work),
        other => other,
    })
}

/// Pointer-safety Phase-1 ownership selection.
///
/// Unwinds to the shared native `Base` handle and performs mandatory native
/// admission first (returning typed `ExceededBudget` if the native artifact
/// cannot fit), then attempts optional ownership refinement. Optional
/// refinement budget refusal degrades to `Unknown { partial: Some(native_base) }`
/// with a recorded `ProofStopped(Budget)` omission, while cancellation stays
/// typed `Cancelled`.
pub fn select_pointer_closure_ownership(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<ProcedureHandle>, SemanticProviderError> {
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: SemanticWork::default(),
        });
    }
    let native_base = unwrap_native_procedure_base(procedure);
    if let Err(exceeded) = request.budget.admit_held_artifact(native_base.artifact()) {
        return Ok(SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work: SemanticWork::default(),
        });
    }
    let observe_fallback = |handle: &ProcedureHandle, request: &SemanticRequest<'_>| {
        if let Some(collector) = request.artifact_collector() {
            let file = ProjectFile::new(
                workspace.analyzer().project().root().to_path_buf(),
                handle.artifact().key().path().as_path(),
            );
            collector.observe_complete(&file, handle.artifact());
        }
    };
    let outcome = acquire_ownership_view(workspace, &native_base, request)?;
    Ok(match outcome {
        SemanticOutcome::Complete { value, work } => SemanticOutcome::Complete {
            value: value.handle,
            work,
        },
        SemanticOutcome::Cancelled { work, .. } => {
            record_ownership_acquisition_stopped(
                workspace.analyzer(),
                DerivationExecutionCause::Cancelled,
            );
            SemanticOutcome::Cancelled {
                partial: None,
                work,
            }
        }
        SemanticOutcome::ExceededBudget { work, .. } => {
            record_ownership_acquisition_stopped(
                workspace.analyzer(),
                DerivationExecutionCause::Budget,
            );
            observe_fallback(&native_base, request);
            SemanticOutcome::Unknown {
                partial: Some(native_base),
                work,
            }
        }
        SemanticOutcome::Unknown { partial, work } => {
            let fallback = partial.map_or(native_base, |selected| selected.handle);
            observe_fallback(&fallback, request);
            SemanticOutcome::Unknown {
                partial: Some(fallback),
                work,
            }
        }
        other => other.map(|selected| selected.handle),
    })
}

pub(crate) fn executable_procedure_handle(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    base: &ProcedureHandle,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<SelectedProcedureHandle>, SemanticProviderError> {
    use crate::analyzer::read_ledger::DerivationExecutionCause;
    let outcome = if base.interpretation()
        == crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate
    {
        replay_acquired_procedure(workspace, base, request)?.map(|selected| {
            selected.expect("an executable body without its acquiring receipt is refused")
        })
    } else {
        acquire_owned_procedure(workspace, base, request, &ExecutableFactory)?
    };
    let cause = match &outcome {
        SemanticOutcome::Cancelled { .. } => Some(DerivationExecutionCause::Cancelled),
        SemanticOutcome::ExceededBudget { .. } => Some(DerivationExecutionCause::Budget),
        _ => None,
    };
    if let Some(cause) = cause {
        record_ownership_acquisition_stopped(workspace.analyzer(), cause);
    }
    Ok(outcome)
}

type OwnershipFileResult =
    Result<SemanticOutcome<Option<OwnershipFileBuild>>, SemanticProviderError>;
type OwnershipTargetResult =
    Result<SemanticOutcome<Option<OwnershipProcedureSelection>>, SemanticProviderError>;

/// Admission rules select the language factory, not a second acquisition
/// algorithm. Both consumers share the file slot, unit ledger and one receipt.
trait OwnershipAcquisitionFactory {
    /// Cache identity of the requested authority, not a mode of acquisition.
    /// A proved Base result still belongs to the authority that acquired it.
    fn interpretation(&self) -> crate::analyzer::semantic::ProcedureInterpretation;

    /// Whether this factory verifies consumed memo receipts live (#13102).
    /// Only executable acquisitions (`ExecutableAlternate`) verify receipts;
    /// shipping lexical ownership (`CandidateAlternate`) retains its existing
    /// request-local memo behavior.
    fn verifies_memo_receipts(&self) -> bool {
        self.interpretation()
            == crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate
    }

    fn memo_key(&self, base: &ProcedureHandle) -> crate::analyzer::semantic::DurableProcedureKey {
        let mut key = base.base_interpretation().durable_key();
        key.2 = self.interpretation();
        key
    }

    fn can_refine(
        &self,
        _support: Option<&dyn crate::analyzer::languages::LanguageSupport>,
        _base: &ProcedureHandle,
    ) -> bool {
        true
    }
    fn accepts_selection(&self, selected: &SelectedProcedureHandle) -> bool;
    fn file_base(
        &self,
        support: &dyn crate::analyzer::languages::LanguageSupport,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &ProcedureHandle,
        admitted: &SelectedProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> OwnershipFileResult;
    fn target(
        &self,
        support: &dyn crate::analyzer::languages::LanguageSupport,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &ProcedureHandle,
        admitted: &SelectedProcedureHandle,
        shared: &OwnershipFileBase,
        request: &mut SemanticRequest<'_>,
    ) -> OwnershipTargetResult;
    fn admit_first(
        &self,
        support: &dyn crate::analyzer::languages::LanguageSupport,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &ProcedureHandle,
        admitted: &SelectedProcedureHandle,
        built: &OwnershipProcedureBuild,
        request: &mut SemanticRequest<'_>,
    ) -> OwnershipTargetResult {
        support.admit_ownership_procedure(workspace, base, admitted, built, request)
    }
}

struct OwnershipViewFactory;
impl OwnershipAcquisitionFactory for OwnershipViewFactory {
    fn interpretation(&self) -> crate::analyzer::semantic::ProcedureInterpretation {
        crate::analyzer::semantic::ProcedureInterpretation::CandidateAlternate
    }
    fn accepts_selection(&self, selected: &SelectedProcedureHandle) -> bool {
        selected.handle.interpretation()
            != crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate
    }
    fn file_base(
        &self,
        support: &dyn crate::analyzer::languages::LanguageSupport,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &ProcedureHandle,
        admitted: &SelectedProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> OwnershipFileResult {
        support.ownership_file_base(workspace, base, admitted, request)
    }
    fn target(
        &self,
        support: &dyn crate::analyzer::languages::LanguageSupport,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &ProcedureHandle,
        admitted: &SelectedProcedureHandle,
        shared: &OwnershipFileBase,
        request: &mut SemanticRequest<'_>,
    ) -> OwnershipTargetResult {
        support.ownership_procedure_interpretation(workspace, base, admitted, shared, request)
    }
}

struct ExecutableFactory;
impl OwnershipAcquisitionFactory for ExecutableFactory {
    fn interpretation(&self) -> crate::analyzer::semantic::ProcedureInterpretation {
        crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate
    }
    fn can_refine(
        &self,
        support: Option<&dyn crate::analyzer::languages::LanguageSupport>,
        base: &ProcedureHandle,
    ) -> bool {
        support.is_some_and(|support| support.executable_procedure_may_refine(base))
    }
    fn accepts_selection(&self, selected: &SelectedProcedureHandle) -> bool {
        selected.handle.interpretation()
            == crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate
    }
    fn file_base(
        &self,
        support: &dyn crate::analyzer::languages::LanguageSupport,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &ProcedureHandle,
        _admitted: &SelectedProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> OwnershipFileResult {
        support.executable_file_base(workspace, base, request)
    }
    fn target(
        &self,
        support: &dyn crate::analyzer::languages::LanguageSupport,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        base: &ProcedureHandle,
        _admitted: &SelectedProcedureHandle,
        shared: &OwnershipFileBase,
        request: &mut SemanticRequest<'_>,
    ) -> OwnershipTargetResult {
        use crate::analyzer::semantic::SemanticArtifactBuildError;
        let construction = request.budget.construction_scope();
        let mut rules = ExecutableRuleContext::new(workspace.analyzer());
        let outcome = support
            .executable_procedure_interpretation(workspace, base, shared, &mut rules, request)?;
        let work = outcome.work();
        let parts = match outcome {
            SemanticOutcome::Complete {
                value: Some(build), ..
            } => {
                assert!(
                    rules.has_realizations(),
                    "an executable body needs an actual realized rule"
                );
                build.parts
            }
            SemanticOutcome::Complete { value: None, .. } => {
                return Ok(SemanticOutcome::Complete { value: None, work });
            }
            other => return Ok(other.map(|_| unreachable!("a stopped factory has no body"))),
        };
        let artifact = match SemanticArtifact::try_executable_projection(
            shared.artifact.clone(),
            parts,
            &mut request.budget.clone(),
            request.cancellation,
        ) {
            Ok(mut artifact) => {
                construction
                    .charge_guarded_and_hand_over(&mut artifact, workspace.retention_budget())?;
                Arc::new(artifact)
            }
            Err(SemanticArtifactBuildError::ExceededBudget(exceeded)) => {
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                });
            }
            Err(SemanticArtifactBuildError::Cancelled) => {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                });
            }
            Err(SemanticArtifactBuildError::Invalid(error)) => {
                return Err(SemanticProviderError::internal(error.to_string()));
            }
            Err(SemanticArtifactBuildError::IndexOverflow(error)) => {
                let failure = SemanticProviderError::IndexOverflow(error.to_string().into());
                // dual-write: failure
                brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
                workspace.analyzer().join_reuse_verdict(
                    crate::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(&failure),
                );
                return Err(failure);
            }
            Err(SemanticArtifactBuildError::Memory(error)) => {
                return Err(SemanticProviderError::Memory(error));
            }
        };
        if let Err(exceeded) = request.budget.charge_complete_artifact(&artifact) {
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work,
            });
        }
        let handle = artifact
            .executable_alternate_handle(base.id())
            .expect("the executable factory froze its requested body");
        Ok(SemanticOutcome::Complete {
            value: Some(OwnershipProcedureSelection::new(
                SelectedProcedureHandle {
                    handle,
                    side: CandidateProcedureSide::Alternate,
                    refusals: Vec::new(),
                },
                rules.unserved_observations.take(),
            )),
            work,
        })
    }
    fn admit_first(
        &self,
        _support: &dyn crate::analyzer::languages::LanguageSupport,
        _workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        _base: &ProcedureHandle,
        _admitted: &SelectedProcedureHandle,
        _built: &OwnershipProcedureBuild,
        _request: &mut SemanticRequest<'_>,
    ) -> OwnershipTargetResult {
        unreachable!("an executable file factory never builds a lexical target")
    }
}

fn acquire_owned_procedure(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    base: &ProcedureHandle,
    request: &mut SemanticRequest<'_>,
    factory: &dyn OwnershipAcquisitionFactory,
) -> Result<SemanticOutcome<SelectedProcedureHandle>, SemanticProviderError> {
    let analyzer = workspace.analyzer();
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work: SemanticWork::default(),
        });
    }
    // A Base view can still own a guarded projection. Reacquire from its
    // shared native allocation so admission, file-slot identity and native
    // reconstruction all name the same root in this query.
    let mut native = base.artifact();
    while let Some(shared) = native.shared_ownership_base() {
        native = shared;
    }
    let base = native
        .procedure_handle(base.id())
        .expect("the shared native root owns this procedure");
    // The caller holds the base handle, so this function performs no lookup.
    // A base already resident in this request costs nothing more; a handle
    // acquired under another request is admitted here and can stop on the
    // budget. Preserve the acquisition factory's typed operational stop.
    if let Err(exceeded) = request.budget.admit_held_artifact(base.artifact()) {
        return Ok(SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work: SemanticWork::default(),
        });
    }
    let support =
        crate::analyzer::languages::language_support(base.artifact().key().language().language());
    if !factory.can_refine(support, &base) {
        return workspace.selected_procedure_handle(&base, request);
    }
    let verify_receipts = factory.verifies_memo_receipts();
    let query = crate::analyzer::i_analyzer::candidate_overlay_query_context();
    let procedure_key = factory.memo_key(&base);
    // An unpinned request can race with a live semantic-model publication on
    // this analyzer between memo lookup, file-base reuse, and target lowering.
    // Because cold work runs inside `capture_deferred`, detecting a shift on
    // THIS analyzer lets us discard the mixed-view result without leaking any
    // reads and retry under the new view. Pinned requests have
    // `unpinned_pub_seq == None`, so unrelated workspaces or live publications
    // never interfere with them (#15503).
    let stop_on_view_churn = |work| {
        analyzer.record_query_incomplete(
            crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::SemanticModelViewShiftedDuringUnpinnedOwnershipAcquisition),
                scope: crate::analyzer::i_analyzer::QueryReadIncomplete::GLOBAL_STOP,
            },
        );
        SemanticOutcome::Unknown {
            partial: None,
            work,
        }
    };
    let stop_on_unverified_receipt = |work| {
        analyzer.record_query_incomplete(
            crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ExecutableAcquisitionInputsChangedDuringReceiptVerification),
                scope: crate::analyzer::i_analyzer::QueryReadIncomplete::GLOBAL_STOP,
            },
        );
        SemanticOutcome::Unknown {
            partial: None,
            work,
        }
    };
    const MAX_UNPINNED_VIEW_ATTEMPTS: usize = 3;
    for attempt in 0..MAX_UNPINNED_VIEW_ATTEMPTS {
        let sample = if query.is_some() {
            current_ownership_model_view_sample(analyzer)
        } else {
            OwnershipModelViewSample {
                key: None,
                unpinned_pub_seq: None,
                activation_status: SampledActivationStatus(None),
                snapshot_models: None,
                published_overlay_models: None,
                activation_snapshot_matches: false,
                model_free_overlay: false,
                no_models_activation_valid: false,
                snapshot_present: false,
            }
        };
        let model_view = sample.key;

        // Preserve the executable candidate contract for mixed bodies.
        let (original, selection_reads) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(analyzer, || {
                join_semantic_error(
                    analyzer,
                    with_verify_selected_procedure_receipts(verify_receipts, || {
                        crate::analyzer::i_analyzer::join_semantic_refusals(analyzer, || {
                            workspace.selected_procedure_handle(&base, request)
                        })
                    }),
                )
            });
        // Preserve provider errors and operational stops (cancellation / budget
        // refusal) even if a live model publication occurred concurrently.
        let original = match original {
            Ok(outcome) => outcome,
            Err(error) => {
                selection_reads.replay(analyzer);
                return Err(error);
            }
        };
        if matches!(
            original,
            SemanticOutcome::Cancelled { .. } | SemanticOutcome::ExceededBudget { .. }
        ) {
            selection_reads.replay(analyzer);
            return Ok(original);
        }
        if !sample.is_still_stable(analyzer) {
            if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                continue;
            }
            return Ok(stop_on_view_churn(SemanticWork::default()));
        }
        let original = match original {
            complete @ SemanticOutcome::Complete { .. } => complete,
            outcome => {
                selection_reads.replay(analyzer);
                return Ok(outcome);
            }
        };
        if base.semantics().candidate_macro_alternate().is_some() {
            selection_reads.replay(analyzer);
            return Ok(original);
        }
        let admitted = original
            .available_value()
            .expect("the original selection completed");
        // A declined optional candidate must not erase a useful ownership proof.
        // Its execution-dependent observations join after strict admission; other
        // selection premises belong to this target, never the shared file slot.
        let selection_is_required = !selection_reads
            .incomplete_reasons()
            .iter()
            .any(|reason| reason.is_execution_dependent());
        let hit = query
            .as_ref()
            .zip(model_view)
            .and_then(|(query, model_view)| {
                let proc_key = OwnershipProcedureMemoKey {
                    procedure: procedure_key.clone(),
                    model_view,
                };
                query
                    .ownership_procedures
                    .lock()
                    .expect("ownership selection lock")
                    .get(&proc_key)
                    .filter(|entry| factory.accepts_selection(&entry.selected))
                    .cloned()
            });
        if let Some(hit) = hit {
            if !sample.is_still_stable(analyzer) {
                if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                    continue;
                }
                return Ok(stop_on_view_churn(SemanticWork::default()));
            }
            if !verify_receipts {
                selection_reads.replay(analyzer);
                return adopt_winning_ownership_procedure(
                    workspace,
                    analyzer,
                    hit,
                    request,
                    SemanticWork::default(),
                );
            }
            if verification_cancelled(analyzer, request.cancellation) {
                selection_reads.replay(analyzer);
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: SemanticWork::default(),
                });
            }
            if crate::analyzer::derivation_host::verify_query_receipt(
                Some(workspace),
                analyzer,
                &hit.receipt,
                model_view,
                request.cancellation,
            ) {
                selection_reads.replay(analyzer);
                return adopt_winning_ownership_procedure(
                    workspace,
                    analyzer,
                    hit,
                    request,
                    SemanticWork::default(),
                );
            }
            if verification_cancelled(analyzer, request.cancellation) {
                selection_reads.replay(analyzer);
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: SemanticWork::default(),
                });
            }
            if let Some((query, model_view)) = query.as_ref().zip(model_view) {
                let proc_key = OwnershipProcedureMemoKey {
                    procedure: procedure_key.clone(),
                    model_view,
                };
                let mut map = query
                    .ownership_procedures
                    .lock()
                    .expect("ownership selection lock");
                if map
                    .get(&proc_key)
                    .is_some_and(|entry| Arc::ptr_eq(entry, &hit))
                {
                    map.remove(&proc_key);
                }
            }
        }
        let Some(support) = support else {
            selection_reads.replay(analyzer);
            return Ok(original);
        };
        // Refinement is an independent proof unit: its refusal must not poison
        // the caller's already-completed base analysis. Reserve the caller's live
        // census under the same limits, and charge every attempted unit of work
        // back to the caller. Only a completed arena transfers a resident hold.
        let mut proof_budget = request.budget.unit_ledger();
        if let Err(exceeded) = proof_budget.admit(request.budget.resident()) {
            selection_reads.replay(analyzer);
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work: SemanticWork::default(),
            });
        }
        let inherited_work = proof_budget.performed();
        let (outcome, receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(analyzer, || {
                // The proof charges `proof_budget` directly; its refusals join
                // this capture as their verdict, beside their ambient marks.
                let result = crate::analyzer::i_analyzer::join_semantic_refusals(analyzer, || {
                    if selection_is_required {
                        selection_reads.replay(analyzer);
                    }
                    let slot = match (query.as_ref(), model_view) {
                        (Some(query), Some(model_view)) => {
                            let file_key = OwnershipFileMemoKey {
                                file: base.artifact().materialization_id(),
                                model_view,
                            };
                            let existing = query
                                .ownership_files
                                .lock()
                                .expect("ownership file lock")
                                .get(&file_key)
                                .cloned();
                            match existing {
                                Some(slot) => slot,
                                None => {
                                    let mut candidate =
                                        Some(Arc::new(OwnershipFileSlot::new(workspace)));
                                    let slot = {
                                        let mut map = query
                                            .ownership_files
                                            .lock()
                                            .expect("ownership file lock");
                                        match map.entry(file_key) {
                                            std::collections::hash_map::Entry::Occupied(entry) => {
                                                entry.get().clone()
                                            }
                                            std::collections::hash_map::Entry::Vacant(slot) => slot
                                                .insert(candidate.take().expect("fresh slot"))
                                                .clone(),
                                        }
                                    };
                                    drop(candidate);
                                    slot
                                }
                            }
                        }
                        _ => Arc::new(OwnershipFileSlot::new(workspace)),
                    };
                    // The per-file lock covers cold construction only, never target
                    // lowering or live receipt verification. Concurrent targets
                    // share one completed base.
                    let mut cache = slot.value.lock().expect("ownership base construction lock");
                    for _ in 0..2 {
                        let Some(hit) = cache.as_ref().cloned() else {
                            break;
                        };
                        if !sample.is_still_stable(analyzer) {
                            drop(cache);
                            return Ok(SemanticOutcome::Unknown {
                                partial: None,
                                work: SemanticWork::default(),
                            });
                        }
                        drop(cache);
                        if !verify_receipts {
                            hit.receipt.replay(analyzer);
                            return factory.target(
                                support,
                                workspace,
                                &base,
                                admitted,
                                &hit.file,
                                &mut request.staged(&mut proof_budget),
                            );
                        }
                        if verification_cancelled(analyzer, request.cancellation) {
                            return Ok(SemanticOutcome::Cancelled {
                                partial: None,
                                work: SemanticWork::default(),
                            });
                        }
                        if crate::analyzer::derivation_host::verify_query_receipt(
                            Some(workspace),
                            analyzer,
                            &hit.receipt,
                            model_view,
                            request.cancellation,
                        ) {
                            hit.receipt.replay(analyzer);
                            return factory.target(
                                support,
                                workspace,
                                &base,
                                admitted,
                                &hit.file,
                                &mut request.staged(&mut proof_budget),
                            );
                        }
                        if verification_cancelled(analyzer, request.cancellation) {
                            return Ok(SemanticOutcome::Cancelled {
                                partial: None,
                                work: SemanticWork::default(),
                            });
                        }
                        cache = slot.value.lock().expect("ownership base construction lock");
                        if cache
                            .as_ref()
                            .is_some_and(|current| Arc::ptr_eq(current, &hit))
                        {
                            *cache = None;
                            break;
                        }
                    }
                    let before_file = proof_budget.performed();
                    let mut file_budget = proof_budget.clone();
                    let (built, reads) =
                        crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || {
                            join_semantic_error(
                                analyzer,
                                crate::analyzer::i_analyzer::join_semantic_refusals(
                                    analyzer,
                                    || {
                                        factory.file_base(
                                            support,
                                            workspace,
                                            &base,
                                            admitted,
                                            &mut request.staged(&mut file_budget),
                                        )
                                    },
                                ),
                            )
                        });
                    let file_performed = file_budget.performed().saturating_sub(before_file);
                    let built = match built? {
                        SemanticOutcome::Complete {
                            value: Some(built), ..
                        } => built,
                        SemanticOutcome::Complete { value: None, work } => {
                            proof_budget.charge_work(file_performed);
                            return Ok(SemanticOutcome::Complete { value: None, work });
                        }
                        other => {
                            proof_budget.charge_work(file_performed);
                            return Ok(other.map(|_| unreachable!("stopped file has no value")));
                        }
                    };
                    let target_work = built
                        .target
                        .as_ref()
                        .map_or(SemanticWork::default(), |target| target.work);
                    if request.cancellation.is_cancelled() {
                        proof_budget.charge_work(file_performed);
                        return Ok(SemanticOutcome::Cancelled {
                            partial: None,
                            work: target_work,
                        });
                    }
                    if reads
                        .incomplete_reasons()
                        .iter()
                        .any(|reason| reason.is_execution_dependent())
                    {
                        proof_budget.charge_work(file_performed);
                        return Ok(SemanticOutcome::Unknown {
                            partial: None,
                            work: target_work,
                        });
                    }
                    if !sample.is_still_stable(analyzer) {
                        drop(cache);
                        proof_budget.charge_work(file_performed);
                        return Ok(SemanticOutcome::Unknown {
                            partial: None,
                            work: target_work,
                        });
                    }
                    let shared = built.base.clone();
                    if model_view.is_some() && cache.is_none() {
                        let receipt_bytes = reads
                            .retained_bytes()
                            .saturating_add(std::mem::size_of::<QueryOwnershipFile>());
                        *cache = Some(Arc::new(QueryOwnershipFile {
                            file: built.base,
                            receipt: reads,
                            _charge: Arc::new(
                                brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                                    workspace.retention_budget(),
                                    receipt_bytes,
                                ),
                            ),
                        }));
                    }
                    drop(cache);
                    if let Some(target) = built.target {
                        proof_budget.charge_work(file_performed);
                        factory.admit_first(
                            support,
                            workspace,
                            &base,
                            admitted,
                            &target,
                            &mut request.staged(&mut proof_budget),
                        )
                    } else {
                        let before_target = proof_budget.performed();
                        let target = factory.target(
                            support,
                            workspace,
                            &base,
                            admitted,
                            &shared,
                            &mut request.staged(&mut proof_budget),
                        );
                        // A target that replays the file work charges it itself. One that
                        // stops early (cancelled during nomination) may charge only part
                        // of it, so charge whatever the completed file work still lacks.
                        let floor = before_target.conservative_add(file_performed);
                        proof_budget.charge_work(floor.saturating_sub(proof_budget.performed()));
                        target
                    }
                });
                join_semantic_error(analyzer, result)
            });
        let attempt_work = proof_budget.performed().saturating_sub(inherited_work);
        request.budget.charge_work(attempt_work);
        // Preserve provider errors and operational stops even if a live
        // publication occurred concurrently.
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                selection_reads.replay(analyzer);
                receipt.replay(analyzer);
                return Err(error);
            }
        };
        match outcome {
            SemanticOutcome::Cancelled { work, .. } => {
                selection_reads.replay(analyzer);
                receipt.replay(analyzer);
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work,
                });
            }
            SemanticOutcome::ExceededBudget { exceeded, work, .. } => {
                selection_reads.replay(analyzer);
                receipt.replay(analyzer);
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                });
            }
            outcome => {
                // If this unpinned acquisition observed a live semantic-model
                // publication on THIS analyzer at any point during file-base
                // reuse or target lowering, discard the mixed-view result
                // without replaying any reads and retry under the settled view.
                if !sample.is_still_stable(analyzer) {
                    if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                        continue;
                    }
                    return Ok(stop_on_view_churn(attempt_work));
                }
                match outcome {
                    SemanticOutcome::Complete {
                        value: Some(selection),
                        work,
                    } => {
                        let OwnershipProcedureSelection {
                            selected,
                            unserved_observations,
                        } = selection;
                        if request.cancellation.is_cancelled() {
                            selection_reads.replay(analyzer);
                            receipt.replay(analyzer);
                            if let Some(unserved) = &unserved_observations {
                                unserved.replay(analyzer);
                            }
                            return Ok(SemanticOutcome::Cancelled {
                                partial: None,
                                work,
                            });
                        }
                        if receipt
                            .incomplete_reasons()
                            .iter()
                            .any(|reason| reason.is_execution_dependent())
                        {
                            selection_reads.replay(analyzer);
                            receipt.replay(analyzer);
                            if let Some(unserved) = &unserved_observations {
                                unserved.replay(analyzer);
                            }
                            return Ok(SemanticOutcome::Unknown {
                                partial: None,
                                work,
                            });
                        }
                        // Keep optional declined `selection_reads` and
                        // `unserved_observations` outside the verified receipt
                        // so execution-dependent optional observations never
                        // invalidate a proved body while still replaying
                        // Partial coverage and forbidding durable unit reuse.
                        let mut non_authorizing_observations = Vec::new();
                        if !selection_is_required {
                            non_authorizing_observations.push(selection_reads.clone());
                        }
                        if let Some(unserved) = unserved_observations {
                            non_authorizing_observations.push(unserved);
                        }
                        let replay_candidate_receipts = || {
                            receipt.replay(analyzer);
                            for observation in &non_authorizing_observations {
                                observation.replay(analyzer);
                            }
                        };
                        assert!(
                            factory.accepts_selection(&selected),
                            "a factory only mints its own admitted interpretation"
                        );
                        if verify_receipts {
                            if verification_cancelled(analyzer, request.cancellation) {
                                replay_candidate_receipts();
                                return Ok(SemanticOutcome::Cancelled {
                                    partial: None,
                                    work,
                                });
                            }
                            if !crate::analyzer::derivation_host::verify_query_receipt(
                                Some(workspace),
                                analyzer,
                                &receipt,
                                model_view,
                                request.cancellation,
                            ) {
                                if verification_cancelled(analyzer, request.cancellation) {
                                    replay_candidate_receipts();
                                    return Ok(SemanticOutcome::Cancelled {
                                        partial: None,
                                        work,
                                    });
                                }
                                if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                                    continue;
                                }
                                return Ok(stop_on_unverified_receipt(work));
                            }
                        }
                        // This memo is request-local, not a reusable derived product. An
                        // unrelated outer gap may forbid durable reuse without invalidating
                        // the completed proof in this frozen request. Defer replaying our
                        // cold receipt until after first-insert-wins arbitration so a
                        // racing loser never pollutes `analyzer` with both loser and winner
                        // reads.
                        let can_publish =
                            !request.stop_observed() && proof_budget.refusal_count() == 0;
                        if let Some((query, model_view)) =
                            query.as_ref().zip(model_view).filter(|_| can_publish)
                        {
                            let proc_key = OwnershipProcedureMemoKey {
                                procedure: procedure_key.clone(),
                                model_view,
                            };
                            // 1. Pre-acquire retention charge outside `ownership_procedures.lock()`.
                            let non_auth_bytes = non_authorizing_observations
                                .iter()
                                .fold(0usize, |acc, obs| acc.saturating_add(obs.retained_bytes()));
                            let refusal_bytes = selected
                                .refusals
                                .capacity()
                                .saturating_mul(std::mem::size_of::<CandidateMacroRefusalEvidence>())
                                .saturating_add(
                                    selected
                                        .refusals
                                        .iter()
                                        .map(|refusal| match &refusal.reason {
                                            crate::analyzer::languages::CandidateMacroRefusal::Evidence(detail)
                                            | crate::analyzer::languages::CandidateMacroRefusal::Route(detail) => {
                                                detail.capacity()
                                            }
                                            _ => 0,
                                        })
                                        .sum(),
                                );
                            let bytes = receipt
                                .retained_bytes()
                                .saturating_add(non_auth_bytes)
                                .saturating_add(refusal_bytes)
                                .saturating_add(std::mem::size_of::<QueryOwnershipProcedure>())
                                .saturating_add(std::mem::size_of_val(&proc_key))
                                .saturating_add(
                                    proc_key.procedure.0.path().as_str().len().saturating_mul(2),
                                )
                                .saturating_add(
                                    proc_key
                                        .procedure
                                        .0
                                        .adapter()
                                        .name()
                                        .len()
                                        .saturating_mul(2),
                                )
                                .saturating_add(128);
                            let mut charge = Some(Arc::new(
                                brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                                    workspace.retention_budget(),
                                    bytes,
                                ),
                            ));
                            // 2. Quick read-check under short lock; adopt winner if already published.
                            let existing = query
                                .ownership_procedures
                                .lock()
                                .expect("ownership selection lock")
                                .get(&proc_key)
                                .filter(|entry| factory.accepts_selection(&entry.selected))
                                .cloned();
                            if let Some(winner) = existing {
                                if !sample.is_still_stable(analyzer) {
                                    drop(charge);
                                    if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                                        continue;
                                    }
                                    return Ok(stop_on_view_churn(work));
                                }
                                if !verify_receipts {
                                    drop(charge);
                                    selection_reads.replay(analyzer);
                                    return adopt_winning_ownership_procedure(
                                        workspace, analyzer, winner, request, work,
                                    );
                                }
                                if verification_cancelled(analyzer, request.cancellation) {
                                    drop(charge);
                                    replay_candidate_receipts();
                                    return Ok(SemanticOutcome::Cancelled {
                                        partial: None,
                                        work,
                                    });
                                }
                                if crate::analyzer::derivation_host::verify_query_receipt(
                                    Some(workspace),
                                    analyzer,
                                    &winner.receipt,
                                    Some(model_view),
                                    request.cancellation,
                                ) {
                                    drop(charge);
                                    selection_reads.replay(analyzer);
                                    return adopt_winning_ownership_procedure(
                                        workspace, analyzer, winner, request, work,
                                    );
                                }
                                if verification_cancelled(analyzer, request.cancellation) {
                                    drop(charge);
                                    replay_candidate_receipts();
                                    return Ok(SemanticOutcome::Cancelled {
                                        partial: None,
                                        work,
                                    });
                                }
                                let mut map = query
                                    .ownership_procedures
                                    .lock()
                                    .expect("ownership selection lock");
                                if map
                                    .get(&proc_key)
                                    .is_some_and(|entry| Arc::ptr_eq(entry, &winner))
                                {
                                    map.remove(&proc_key);
                                }
                                drop(map);
                                // Revalidate our own candidate after checking the
                                // stale winner so an input shift during the winner
                                // check cannot publish a now-stale replacement.
                                if !sample.is_still_stable(analyzer) {
                                    drop(charge);
                                    if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                                        continue;
                                    }
                                    return Ok(stop_on_view_churn(work));
                                }
                                if !crate::analyzer::derivation_host::verify_query_receipt(
                                    Some(workspace),
                                    analyzer,
                                    &receipt,
                                    Some(model_view),
                                    request.cancellation,
                                ) {
                                    drop(charge);
                                    if verification_cancelled(analyzer, request.cancellation) {
                                        replay_candidate_receipts();
                                        return Ok(SemanticOutcome::Cancelled {
                                            partial: None,
                                            work,
                                        });
                                    }
                                    if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                                        continue;
                                    }
                                    return Ok(stop_on_unverified_receipt(work));
                                }
                            }
                            // 3. Charge our candidate artifact outside the lock on a trial budget
                            //    so ExceededBudget never inserts and a step-4 race never double-charges.
                            let mut trial_budget = request.budget.clone();
                            if let Err(exceeded) =
                                trial_budget.charge_complete_artifact(selected.handle.artifact())
                            {
                                drop(charge);
                                replay_candidate_receipts();
                                return Ok(SemanticOutcome::ExceededBudget {
                                    partial: None,
                                    exceeded,
                                    work,
                                });
                            }
                            // Recheck cancellation, operational stops, and unpinned view stability
                            // after retention/artifact charging so a late stop or live swap never
                            // populates the memo.
                            if request.cancellation.is_cancelled() {
                                drop(charge);
                                drop(trial_budget);
                                replay_candidate_receipts();
                                return Ok(SemanticOutcome::Cancelled {
                                    partial: None,
                                    work,
                                });
                            }
                            if !sample.is_still_stable(analyzer) {
                                drop(charge);
                                drop(trial_budget);
                                if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                                    continue;
                                }
                                return Ok(stop_on_view_churn(work));
                            }
                            if request.stop_observed() {
                                drop(charge);
                                *request.budget = trial_budget;
                                replay_candidate_receipts();
                                observe_ownership_artifact(workspace, &selected, request);
                                return Ok(SemanticOutcome::Complete {
                                    value: selected,
                                    work,
                                });
                            }
                            #[cfg(any(test, feature = "test-support"))]
                            if let Some(hook) = BEFORE_OWNERSHIP_ARBITRATION_LOCK
                                .with(|slot| slot.borrow_mut().take())
                            {
                                hook();
                            }
                            // 4. Short first-insert-wins arbitration with zero inner locks held.
                            let winner = {
                                let mut map = query
                                    .ownership_procedures
                                    .lock()
                                    .expect("ownership selection lock");
                                match map.entry(proc_key.clone()) {
                                    std::collections::hash_map::Entry::Occupied(existing)
                                        if factory.accepts_selection(&existing.get().selected) =>
                                    {
                                        Some(existing.get().clone())
                                    }
                                    std::collections::hash_map::Entry::Vacant(slot) => {
                                        slot.insert(Arc::new(QueryOwnershipProcedure {
                                            selected: selected.clone(),
                                            receipt: receipt.clone(),
                                            non_authorizing_observations:
                                                non_authorizing_observations.clone(),
                                            _charge: charge.take().expect("pre-acquired charge"),
                                        }));
                                        None
                                    }
                                    std::collections::hash_map::Entry::Occupied(_) => None,
                                }
                            };
                            if let Some(winner) = winner {
                                if !verify_receipts {
                                    drop(charge);
                                    drop(trial_budget);
                                    selection_reads.replay(analyzer);
                                    return adopt_winning_ownership_procedure(
                                        workspace, analyzer, winner, request, work,
                                    );
                                }
                                if verification_cancelled(analyzer, request.cancellation) {
                                    drop(charge);
                                    drop(trial_budget);
                                    replay_candidate_receipts();
                                    return Ok(SemanticOutcome::Cancelled {
                                        partial: None,
                                        work,
                                    });
                                }
                                if crate::analyzer::derivation_host::verify_query_receipt(
                                    Some(workspace),
                                    analyzer,
                                    &winner.receipt,
                                    Some(model_view),
                                    request.cancellation,
                                ) {
                                    drop(charge);
                                    drop(trial_budget);
                                    selection_reads.replay(analyzer);
                                    return adopt_winning_ownership_procedure(
                                        workspace, analyzer, winner, request, work,
                                    );
                                }
                                if verification_cancelled(analyzer, request.cancellation) {
                                    drop(charge);
                                    drop(trial_budget);
                                    replay_candidate_receipts();
                                    return Ok(SemanticOutcome::Cancelled {
                                        partial: None,
                                        work,
                                    });
                                }
                                {
                                    let mut map = query
                                        .ownership_procedures
                                        .lock()
                                        .expect("ownership selection lock");
                                    if map
                                        .get(&proc_key)
                                        .is_some_and(|current| Arc::ptr_eq(current, &winner))
                                    {
                                        map.remove(&proc_key);
                                    }
                                }
                                // Revalidate our own candidate before publishing
                                // or returning it: inputs may have changed while
                                // checking the competing stale winner.
                                if !sample.is_still_stable(analyzer) {
                                    drop(charge);
                                    drop(trial_budget);
                                    if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                                        continue;
                                    }
                                    return Ok(stop_on_view_churn(work));
                                }
                                if verification_cancelled(analyzer, request.cancellation) {
                                    drop(charge);
                                    drop(trial_budget);
                                    replay_candidate_receipts();
                                    return Ok(SemanticOutcome::Cancelled {
                                        partial: None,
                                        work,
                                    });
                                }
                                if !crate::analyzer::derivation_host::verify_query_receipt(
                                    Some(workspace),
                                    analyzer,
                                    &receipt,
                                    Some(model_view),
                                    request.cancellation,
                                ) {
                                    drop(charge);
                                    drop(trial_budget);
                                    if verification_cancelled(analyzer, request.cancellation) {
                                        replay_candidate_receipts();
                                        return Ok(SemanticOutcome::Cancelled {
                                            partial: None,
                                            work,
                                        });
                                    }
                                    if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                                        continue;
                                    }
                                    return Ok(stop_on_unverified_receipt(work));
                                }
                                let inserted = {
                                    let mut map = query
                                        .ownership_procedures
                                        .lock()
                                        .expect("ownership selection lock");
                                    if map.get(&proc_key).is_none() {
                                        map.insert(
                                            proc_key,
                                            Arc::new(QueryOwnershipProcedure {
                                                selected: selected.clone(),
                                                receipt: receipt.clone(),
                                                non_authorizing_observations:
                                                    non_authorizing_observations.clone(),
                                                _charge: charge
                                                    .take()
                                                    .expect("pre-acquired charge"),
                                            }),
                                        );
                                        true
                                    } else {
                                        false
                                    }
                                };
                                if !inserted {
                                    // A concurrent acquisition filled the slot while we
                                    // revalidated our replacement. Re-enter the attempt loop
                                    // so we verify and return the handle actually published in
                                    // the slot (whose receipt exact replay requires).
                                    drop(charge);
                                    drop(trial_budget);
                                    if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                                        continue;
                                    }
                                    return Ok(stop_on_unverified_receipt(work));
                                }
                            }
                            drop(charge);
                            *request.budget = trial_budget;
                            replay_candidate_receipts();
                            observe_ownership_artifact(workspace, &selected, request);
                            return Ok(SemanticOutcome::Complete {
                                value: selected,
                                work,
                            });
                        }
                        replay_candidate_receipts();
                        if let Err(exceeded) = request
                            .budget
                            .charge_complete_artifact(selected.handle.artifact())
                        {
                            return Ok(SemanticOutcome::ExceededBudget {
                                partial: None,
                                exceeded,
                                work,
                            });
                        }
                        observe_ownership_artifact(workspace, &selected, request);
                        return Ok(SemanticOutcome::Complete {
                            value: selected,
                            work,
                        });
                    }
                    SemanticOutcome::Complete { value: None, .. } => {
                        selection_reads.replay(analyzer);
                        receipt.replay(analyzer);
                        return Ok(original);
                    }
                    SemanticOutcome::ExceededBudget { .. } | SemanticOutcome::Cancelled { .. } => {
                        unreachable!("handled before view-stability retry")
                    }
                    outcome => {
                        selection_reads.replay(analyzer);
                        receipt.replay(analyzer);
                        return Ok(outcome.map(|_| {
                            unreachable!("incomplete ownership acquisitions have no selected value")
                        }));
                    }
                }
            }
        }
    }
    Ok(stop_on_view_churn(SemanticWork::default()))
}

fn adopt_winning_ownership_procedure(
    workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
    analyzer: &dyn IAnalyzer,
    winner: Arc<QueryOwnershipProcedure>,
    request: &mut SemanticRequest<'_>,
    work: SemanticWork,
) -> Result<SemanticOutcome<SelectedProcedureHandle>, SemanticProviderError> {
    winner.receipt.replay(analyzer);
    for observation in &winner.non_authorizing_observations {
        observation.replay(analyzer);
    }
    if request.cancellation.is_cancelled() {
        return Ok(SemanticOutcome::Cancelled {
            partial: None,
            work,
        });
    }
    if let Err(exceeded) = request
        .budget
        .charge_complete_artifact(winner.selected.handle.artifact())
    {
        return Ok(SemanticOutcome::ExceededBudget {
            partial: None,
            exceeded,
            work,
        });
    }
    observe_ownership_artifact(workspace, &winner.selected, request);
    Ok(SemanticOutcome::Complete {
        value: winner.selected.clone(),
        work,
    })
}

/// Select a whole guarded procedure using the registered language's admission proof.
/// Callers retain the ordered answers and receipts with the selected IR/flow pair.
/// `alternate_flows` solves (or recalls) the partial flows of the alternate
/// when the admission selects it; it is not called for the base side.
pub fn procedure_semantics_and_partial_flows(
    prepared: &crate::analyzer::semantic::StoredCandidateMacroArtifact,
    base: &ProcedureHandle,
    base_flows: Option<&ProcedurePartialFlows>,
    alternate_flows: impl FnOnce(&ProcedureHandle) -> Option<ProcedurePartialFlows>,
    context: crate::analyzer::languages::CandidateMacroAdmissionRequest<'_>,
    request: &mut SemanticRequest<'_>,
) -> Result<
    CandidateProcedureOutcome<Vec<crate::analyzer::languages::CandidateMacroAdmissionAnswer>>,
    SemanticProviderError,
> {
    assert_eq!(context.head, base.artifact().key());
    assert_eq!(context.procedure, base.id());
    assert_eq!(
        &context.syntax.source_sha256(),
        context.head.revision().content().as_bytes()
    );
    assert!(std::ptr::eq(context.cancellation, request.cancellation));
    let entry = candidate_procedure_decision(prepared, base, context, request)?;
    match entry.status {
        CandidateSelectionStatus::Cancelled => return Ok(CandidateProcedureOutcome::Cancelled),
        CandidateSelectionStatus::ExceededBudget(exceeded) => {
            return Ok(CandidateProcedureOutcome::ExceededBudget(exceeded));
        }
        CandidateSelectionStatus::ExecutionDependent(reason) => {
            return Err(SemanticProviderError::internal(format!(
                "candidate admission stopped: {reason:?}"
            )));
        }
        CandidateSelectionStatus::Complete => {}
    }
    let side = entry.side;
    let answers = entry.answers.clone();
    let receipt = entry.receipt.clone();
    let key = entry.digest;
    let query = crate::analyzer::i_analyzer::candidate_overlay_query_context();
    let mut outcome = select_candidate_procedure(
        prepared,
        base,
        base_flows,
        alternate_flows,
        |_, _| match side {
            CandidateProcedureSide::Alternate => CandidateProcedureSelection::Alternate(answers),
            CandidateProcedureSide::Base => CandidateProcedureSelection::Base(answers),
        },
        request,
    )?;
    if let CandidateProcedureOutcome::Selected(selected) = &mut outcome {
        selected.procedure = entry.handle.clone();
    }
    if let CandidateProcedureOutcome::Selected(selected) = &outcome
        && selected.flows.outcome
            == brokk_bifrost_semantic::analyzer::semantic::partial_flow::PartialFlowOutcome::Complete
        && receipt.reusable()
        && let Some(query) = query
    {
        let mut digest = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"candidate-macro-overlay-output:v1",
        );
        digest.value(&key);
        digest.value(format!("{:?}:{:?}", selected.side, selected.flows).as_bytes());
        *query
            .candidate_macro_procedure_overlay
            .lock()
            .expect("overlay lock") = Some(CandidateMacroProcedureOverlay {
            key,
            output_digest: digest.finish(),
            receipt,
        });
    }
    Ok(outcome)
}

/// The side a candidate's admission answers select, for both selection paths:
/// Alternate when there is exactly one answer per candidate id, in id order,
/// and every answer is Admitted; Base when that shape holds and an answer
/// refuses. `None` when the shape breaks LanguageSupport's
/// one-ordered-answer-per-candidate contract (an empty, truncated, reordered or
/// duplicated vector), which neither path may read as either side (#11910).
fn candidate_admission_side<'a>(
    ids: &[crate::analyzer::semantic::CallSiteId],
    answers: impl ExactSizeIterator<
        Item = (
            crate::analyzer::semantic::CallSiteId,
            &'a crate::analyzer::languages::CandidateMacroDecision,
        ),
    >,
) -> Option<CandidateProcedureSide> {
    if answers.len() != ids.len() {
        return None;
    }
    let mut admitted = true;
    for ((region, decision), id) in answers.zip(ids) {
        if region != *id {
            return None;
        }
        admitted &= matches!(
            decision,
            crate::analyzer::languages::CandidateMacroDecision::Admitted { .. }
        );
    }
    Some(if admitted {
        CandidateProcedureSide::Alternate
    } else {
        CandidateProcedureSide::Base
    })
}

#[cfg(test)]
mod candidate_admission_tests {
    use super::{CandidateProcedureSide, candidate_admission_side};
    use crate::analyzer::languages::{CandidateMacroDecision, CandidateMacroRefusal};
    use crate::analyzer::semantic::CallSiteId;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11910: the two candidate admission paths chose different sides on a malformed answer vector"
    )]
    fn a_malformed_admission_vector_selects_no_side() {
        let (c0, c1) = (CallSiteId::new(0), CallSiteId::new(1));
        let admitted = CandidateMacroDecision::Admitted {
            package_identity_digest: [0; 32],
        };
        let refused = CandidateMacroDecision::Refused(CandidateMacroRefusal::UnsupportedLanguage);
        let side = |answers: &[(CallSiteId, &CandidateMacroDecision)]| {
            candidate_admission_side(&[c0, c1], answers.iter().copied())
        };
        // Empty, truncated, reordered and duplicated vectors select no side.
        assert_eq!(side(&[]), None);
        assert_eq!(side(&[(c0, &admitted)]), None);
        assert_eq!(side(&[(c1, &admitted), (c0, &admitted)]), None);
        assert_eq!(side(&[(c0, &admitted), (c0, &admitted)]), None);
        // A well-formed vector selects Alternate only when every answer admits.
        assert_eq!(
            side(&[(c0, &admitted), (c1, &admitted)]),
            Some(CandidateProcedureSide::Alternate)
        );
        assert_eq!(
            side(&[(c0, &admitted), (c1, &refused)]),
            Some(CandidateProcedureSide::Base)
        );
    }
}

/// The side a candidate's ordered admission answers select, with the answers,
/// or the provider error for an answer vector that breaks the contract.
type CandidateAdmission = Result<
    (
        CandidateProcedureSide,
        Vec<crate::analyzer::languages::CandidateMacroAdmissionAnswer>,
    ),
    SemanticProviderError,
>;

fn candidate_macro_admission(
    prepared: &crate::analyzer::semantic::StoredCandidateMacroArtifact,
    base: &ProcedureHandle,
    context: &crate::analyzer::languages::CandidateMacroAdmissionRequest<'_>,
) -> (
    (CandidateAdmission, [u8; 32]),
    crate::analyzer::i_analyzer::QueryReadReceipt,
) {
    use crate::analyzer::languages::{
        CandidateMacroAdmissionAnswer, CandidateMacroDecision, CandidateMacroInvocation,
        CandidateMacroRealization, CandidateMacroRefusal,
    };
    use crate::analyzer::semantic::CandidateRealization;
    let ((admission, key), receipt) =
        crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(context.analyzer, || {
            context.analyzer.record_read(ReadKey::artifact(
                crate::analyzer::invalidation::DerivedArtifactId::semantic_artifact(
                    context.head.public_fingerprint(),
                ),
                Some(context.head.path().as_str()),
            ));
            let procedure = prepared
                .artifact
                .procedure(base.id())
                .expect("validated procedure");
            let (alternate, records) = procedure
                .candidate_macro_alternate()
                .unwrap_or((procedure, &[]));
            let ids = records
                .iter()
                .map(|record| record.base_call)
                .collect::<Vec<_>>();
            let candidates = records
                .iter()
                .map(|record| CandidateMacroInvocation {
                    realization: match record.realization {
                        CandidateRealization::RuntimeCall(id) => {
                            CandidateMacroRealization::RuntimeCall {
                                runtime_argument_count: alternate
                                    .call_site(id)
                                    .expect("validated candidate call")
                                    .arguments
                                    .len(),
                            }
                        }
                        CandidateRealization::Intrinsic => CandidateMacroRealization::Intrinsic,
                        CandidateRealization::LexicalNoItemsIntroduced => {
                            CandidateMacroRealization::LexicalNoItemsIntroduced
                        }
                    },
                    region: record.base_call,
                    anchor: record.anchor,
                })
                .collect::<Vec<_>>();
            let support =
                crate::analyzer::languages::language_support(context.syntax.dialect().language());
            let answers = support
                .map(|support| {
                    support.admit_candidate_macros(
                        crate::analyzer::languages::CandidateMacroAdmissionRequest {
                            candidates: &candidates,
                            ..*context
                        },
                    )
                })
                .unwrap_or_else(|| {
                    candidates
                        .iter()
                        .map(|candidate| {
                            let (_, reads) =
                                crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                                    context.analyzer,
                                    || (),
                                );
                            CandidateMacroAdmissionAnswer::new(
                                candidate.region,
                                CandidateMacroDecision::Refused(
                                    CandidateMacroRefusal::UnsupportedLanguage,
                                ),
                                reads,
                            )
                        })
                        .collect()
                });
            let mut key = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"candidate-macro-overlay:v1",
            );
            key.value(format!("{:?}:{:?}", context.head, context.procedure).as_bytes());
            for answer in &answers {
                key.value(format!("{:?}", answer.region).as_bytes());
                key.value(&answer.answer_digest);
            }
            let side = candidate_admission_side(
                &ids,
                answers
                    .iter()
                    .map(|answer| (answer.region, &answer.decision)),
            );
            let admission = match side {
                Some(side) => Ok((side, answers)),
                None => Err(SemanticProviderError::internal(format!(
                    "candidate macro admission contract violated: expected ordered regions {ids:?}, received {:?}",
                    answers
                        .iter()
                        .map(|answer| (answer.region, &answer.decision))
                        .collect::<Vec<_>>()
                ))),
            };
            (
                join_semantic_error(context.analyzer, admission),
                key.finish(),
            )
        });
    ((admission, key), receipt)
}

/// Memo key for `AnalyzerQueryContext.selected_procedures`, scoping each
/// procedure's macro admission decision to the effective semantic-model
/// snapshot and overlay view (#15557).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SelectedProcedureMemoKey {
    procedure: crate::analyzer::semantic::DurableProcedureKey,
    model_view: OwnershipModelViewKey,
}

/// Execution-dependent stops are retained only by this query's selection table.
#[derive(Debug, Clone)]
pub(crate) enum CandidateSelectionStatus {
    Complete,
    Cancelled,
    ExecutionDependent(crate::analyzer::i_analyzer::QueryReadIncomplete),
    ExceededBudget(crate::analyzer::semantic::SemanticBudgetExceeded),
}

/// Admission inputs are pinned at first observation for the root query's
/// lifetime (one request) within one effective semantic-model view. A hit
/// neither re-validates nor re-runs admission, since that would give one
/// request two selections for one procedure in the same view.
/// Only real admission outcomes (complete, or a non-`SemanticModelsPending`
/// typed execution-dependent stop) computed under a stable non-pending model
/// view are retained. A cancelled, over-budget, pending-overlay, or
/// view-shifted acquisition is local to that acquisition, so a later one in
/// the same query runs admission. Durable products built on a selection carry
/// its receipt through replay.
#[derive(Debug, Clone)]
pub(crate) struct QuerySelectedProcedure {
    pub(crate) handle: ProcedureHandle,
    pub(crate) side: CandidateProcedureSide,
    pub(crate) refusals: Vec<CandidateMacroRefusalEvidence>,
    answers: Vec<crate::analyzer::languages::CandidateMacroAdmissionAnswer>,
    receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
    digest: [u8; 32],
    pub(crate) status: CandidateSelectionStatus,
}

pub(crate) fn candidate_procedure_decision(
    prepared: &crate::analyzer::semantic::StoredCandidateMacroArtifact,
    base: &ProcedureHandle,
    context: crate::analyzer::languages::CandidateMacroAdmissionRequest<'_>,
    request: &mut SemanticRequest<'_>,
) -> Result<QuerySelectedProcedure, SemanticProviderError> {
    candidate_procedure_decision_with_admitter(prepared, base, context.analyzer, request, || {
        candidate_macro_admission(prepared, base, &context)
    })
}

fn candidate_procedure_decision_with_admitter(
    prepared: &crate::analyzer::semantic::StoredCandidateMacroArtifact,
    base: &ProcedureHandle,
    analyzer: &dyn IAnalyzer,
    request: &mut SemanticRequest<'_>,
    mut admit: impl FnMut() -> (
        (CandidateAdmission, [u8; 32]),
        crate::analyzer::i_analyzer::QueryReadReceipt,
    ),
) -> Result<QuerySelectedProcedure, SemanticProviderError> {
    use crate::analyzer::languages::CandidateMacroDecision;
    #[cfg(any(test, feature = "test-support"))]
    CANDIDATE_SELECTION_CALLS.with(|calls| {
        calls.set(
            calls
                .get()
                .checked_add(1)
                .expect("selection counter overflow"),
        );
    });
    let verify_receipts = verify_selected_procedure_receipts_active();
    let cancelled_entry = || {
        let (_, receipt) = crate::analyzer::i_analyzer::QueryReadReceipt::capture(analyzer, || ());
        QuerySelectedProcedure {
            handle: base.base_interpretation(),
            side: CandidateProcedureSide::Base,
            refusals: Vec::new(),
            answers: Vec::new(),
            receipt,
            digest: [0; 32],
            status: CandidateSelectionStatus::Cancelled,
        }
    };
    let query = crate::analyzer::i_analyzer::candidate_overlay_query_context();
    let durable_key = base.base_interpretation().durable_key();
    let stop_on_view_churn = || {
        let reason = crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::SemanticModelViewShiftedDuringUnpinnedCandidateMacroSelection),
            scope: crate::analyzer::i_analyzer::QueryReadIncomplete::GLOBAL_STOP,
        };
        let (_, receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(analyzer, || {
                analyzer.record_query_incomplete(reason.clone());
            });
        receipt.replay(analyzer);
        QuerySelectedProcedure {
            handle: base.base_interpretation(),
            side: CandidateProcedureSide::Base,
            refusals: Vec::new(),
            answers: Vec::new(),
            receipt,
            digest: [0; 32],
            status: CandidateSelectionStatus::ExecutionDependent(reason),
        }
    };
    const MAX_UNPINNED_VIEW_ATTEMPTS: usize = 3;
    'attempts: for attempt in 0..MAX_UNPINNED_VIEW_ATTEMPTS {
        let sample = if query.is_some() {
            current_ownership_model_view_sample(analyzer)
        } else {
            OwnershipModelViewSample {
                key: None,
                unpinned_pub_seq: None,
                activation_status: SampledActivationStatus(None),
                snapshot_models: None,
                published_overlay_models: None,
                activation_snapshot_matches: false,
                model_free_overlay: false,
                no_models_activation_valid: false,
                snapshot_present: false,
            }
        };
        // A value key scoped to the effective semantic-model view, so a
        // selected alternate handle passed back in finds the selection its
        // base made in the same view, while `Pending` bypasses the memo.
        let key = sample.key.map(|model_view| SelectedProcedureMemoKey {
            procedure: durable_key.clone(),
            model_view,
        });
        // Admission can perform route queries. Never hold the selection mutex
        // while calling language code; concurrent acquisitions use the first
        // published entry.
        if let (Some(query), Some(key)) = (&query, &key) {
            let entry = query
                .selected_procedures
                .lock()
                .expect("selection lock")
                .get(key)
                .cloned();
            if let Some(entry) = entry {
                if !sample.is_still_stable(analyzer) {
                    if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                        continue;
                    }
                    return Ok(stop_on_view_churn());
                }
                // A memoized selection is a consumed query receipt: replay it
                // only after it verifies against this acquisition's inputs.
                if !verify_receipts {
                    entry.receipt.replay(analyzer);
                    return Ok((*entry).clone());
                }
                if verification_cancelled(analyzer, request.cancellation) {
                    return Ok(cancelled_entry());
                }
                let expected_model_view = current_ownership_model_view_sample(analyzer).key;
                if crate::analyzer::derivation_host::verify_query_receipt_with_artifact_key(
                    None,
                    analyzer,
                    &entry.receipt,
                    expected_model_view,
                    Some(base.artifact().key()),
                    request.cancellation,
                ) {
                    entry.receipt.replay(analyzer);
                    return Ok((*entry).clone());
                }
                if verification_cancelled(analyzer, request.cancellation) {
                    return Ok(cancelled_entry());
                }
                let mut map = query.selected_procedures.lock().expect("selection lock");
                if map
                    .get(key)
                    .is_some_and(|existing| Arc::ptr_eq(existing, &entry))
                {
                    map.remove(key);
                }
            }
        }
        let (alternate, records) = prepared
            .artifact
            .procedure(base.id())
            .expect("validated procedure")
            .candidate_macro_alternate()
            .expect("candidate alternate");
        let candidate_work = SemanticWork {
            call_sites: records.len(),
            ..Default::default()
        };
        let mut status = if request.cancellation.is_cancelled() {
            CandidateSelectionStatus::Cancelled
        } else if let Err(exceeded) = request.budget.check_admission(candidate_work) {
            CandidateSelectionStatus::ExceededBudget(exceeded)
        } else {
            CandidateSelectionStatus::Complete
        };
        let admitted = matches!(status, CandidateSelectionStatus::Complete);
        let ((admission, digest), receipt) = if admitted {
            #[cfg(any(test, feature = "test-support"))]
            CANDIDATE_ADMISSION_CALLS.with(|calls| calls.set(calls.get() + 1));
            admit()
        } else {
            let (_, receipt) =
                crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(analyzer, || ());
            (
                (Ok((CandidateProcedureSide::Base, Vec::new())), [0; 32]),
                receipt,
            )
        };
        // Preserve provider errors even if a live model publication occurred
        // concurrently.
        let (side, answers) = match admission {
            Ok(value) => value,
            Err(error) => {
                receipt.replay(analyzer);
                return Err(error);
            }
        };
        if admitted {
            assert_eq!(answers.len(), records.len());
        }
        if request.cancellation.is_cancelled()
            || answers.iter().any(|answer| {
                matches!(
                    answer.decision,
                    CandidateMacroDecision::Refused(
                        crate::analyzer::languages::CandidateMacroRefusal::Cancelled
                    )
                )
            })
        {
            status = CandidateSelectionStatus::Cancelled;
        }
        if matches!(status, CandidateSelectionStatus::Complete) {
            if receipt
                .incomplete_reasons()
                .iter()
                .any(|reason| reason.belongs_to_leader_request())
            {
                status = CandidateSelectionStatus::Cancelled;
            } else if let Some(reason) = receipt
                .incomplete_reasons()
                .iter()
                .find(|reason| reason.is_execution_dependent())
            {
                status = CandidateSelectionStatus::ExecutionDependent(reason.clone());
            }
        }
        let refusals = answers
            .iter()
            .zip(records)
            .filter_map(|(answer, record)| {
                let CandidateMacroDecision::Refused(reason) = &answer.decision else {
                    return None;
                };
                Some(
                    crate::analyzer::semantic::service::CandidateMacroRefusalEvidence {
                        anchor: alternate.candidate_source_anchor(record),
                        reason: reason.clone(),
                    },
                )
            })
            .collect();
        let handle = match side {
            CandidateProcedureSide::Base => base.base_interpretation(),
            CandidateProcedureSide::Alternate => prepared
                .artifact
                .candidate_alternate_handle(base.id())
                .expect("candidate alternate"),
        };
        let entry = QuerySelectedProcedure {
            handle,
            side,
            refusals,
            answers,
            receipt,
            digest,
            status,
        };
        // Preserve operational stops (cancellation / budget refusal) ahead of
        // unpinned view-shift retries so they are never masked.
        if matches!(
            entry.status,
            CandidateSelectionStatus::Cancelled | CandidateSelectionStatus::ExceededBudget(_)
        ) {
            entry.receipt.replay(analyzer);
            return Ok(entry);
        }
        // If an unpinned live publication shifted on THIS analyzer during
        // admission, discard the mixed-view deferred receipt and retry cleanly.
        if !sample.is_still_stable(analyzer) {
            if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                continue;
            }
            return Ok(stop_on_view_churn());
        }
        // Cancellation, budget stops, and transient `SemanticModelsPending`
        // observations belong to this acquisition: a later caller in the same
        // query with a live token, larger budget, or settled model view runs
        // admission.
        let has_semantic_models_pending = entry.receipt.incomplete_reasons().iter().any(|reason| {
            matches!(
                reason.base_cause(),
                crate::analyzer::i_analyzer::QueryReadIncomplete::SemanticModelsPending
            )
        });
        let publishable_status = !has_semantic_models_pending
            && matches!(
                entry.status,
                CandidateSelectionStatus::Complete
                    | CandidateSelectionStatus::ExecutionDependent(_)
            );
        if publishable_status && let (Some(query), Some(key)) = (&query, key) {
            // A published selection is a consumed query receipt: a competing
            // entry must verify before this acquisition replays it. An entry
            // whose own receipt no longer verifies is evicted, and this
            // acquisition's fresh receipt must verify before it replaces it.
            let stale_selection = || {
                let reason = crate::analyzer::i_analyzer::QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ExecutableCandidateMacroSelectionInputsChangedDuringReceiptVerification),
                    scope: crate::analyzer::i_analyzer::QueryReadIncomplete::GLOBAL_STOP,
                };
                analyzer.record_query_incomplete(reason.clone());
                let (_, empty_receipt) =
                    crate::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                        analyzer,
                        || (),
                    );
                QuerySelectedProcedure {
                    handle: base.base_interpretation(),
                    side: CandidateProcedureSide::Base,
                    refusals: Vec::new(),
                    answers: Vec::new(),
                    receipt: empty_receipt,
                    digest: [0; 32],
                    status: CandidateSelectionStatus::ExecutionDependent(reason),
                }
            };
            let entry = Arc::new(entry);
            for _ in 0..3 {
                let existing = {
                    let mut map = query.selected_procedures.lock().expect("selection lock");
                    match map.entry(key.clone()) {
                        std::collections::hash_map::Entry::Occupied(slot) => {
                            Some(slot.get().clone())
                        }
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(Arc::clone(&entry));
                            None
                        }
                    }
                };
                if !sample.is_still_stable(analyzer) {
                    if attempt + 1 < MAX_UNPINNED_VIEW_ATTEMPTS {
                        continue 'attempts;
                    }
                    return Ok(stop_on_view_churn());
                }
                let Some(winner) = existing else {
                    entry.receipt.replay(analyzer);
                    return Ok((*entry).clone());
                };
                if !verify_receipts {
                    winner.receipt.replay(analyzer);
                    return Ok((*winner).clone());
                }
                if verification_cancelled(analyzer, request.cancellation) {
                    return Ok(cancelled_entry());
                }
                let expected_model_view = current_ownership_model_view_sample(analyzer).key;
                if crate::analyzer::derivation_host::verify_query_receipt_with_artifact_key(
                    None,
                    analyzer,
                    &winner.receipt,
                    expected_model_view,
                    Some(base.artifact().key()),
                    request.cancellation,
                ) {
                    winner.receipt.replay(analyzer);
                    return Ok((*winner).clone());
                }
                if verification_cancelled(analyzer, request.cancellation) {
                    return Ok(cancelled_entry());
                }
                {
                    let mut map = query.selected_procedures.lock().expect("selection lock");
                    if map
                        .get(&key)
                        .is_some_and(|current| Arc::ptr_eq(current, &winner))
                    {
                        map.remove(&key);
                    }
                }
                if verification_cancelled(analyzer, request.cancellation) {
                    return Ok(cancelled_entry());
                }
                let revalidated =
                    crate::analyzer::derivation_host::verify_query_receipt_with_artifact_key(
                        None,
                        analyzer,
                        &entry.receipt,
                        current_ownership_model_view_sample(analyzer).key,
                        Some(base.artifact().key()),
                        request.cancellation,
                    );
                if verification_cancelled(analyzer, request.cancellation) {
                    return Ok(cancelled_entry());
                }
                if !revalidated {
                    return Ok(stale_selection());
                }
            }
            return Ok(stale_selection());
        }
        entry.receipt.replay(analyzer);
        return Ok(entry);
    }
    Ok(stop_on_view_churn())
}

/// Query-local receipt observation for complete flow acquisition.
/// This slot never chooses an interpretation or serves a flow cache hit;
/// `selected_procedures` is the sole selection owner.
pub struct CandidateMacroProcedureOverlay {
    key: [u8; 32],
    output_digest: [u8; 32],
    receipt: crate::analyzer::i_analyzer::QueryReadReceipt,
}

impl std::fmt::Debug for CandidateMacroProcedureOverlay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CandidateMacroProcedureOverlay")
            .field("key", &self.key)
            .field("output_digest", &self.output_digest)
            .finish_non_exhaustive()
    }
}

/// Forward underlying reads directly into a persisted consumer's active ledger.
pub fn candidate_macro_overlay_receipt() -> Option<crate::analyzer::i_analyzer::QueryReadReceipt> {
    crate::analyzer::i_analyzer::candidate_overlay_query_context().and_then(|query| {
        query
            .candidate_macro_procedure_overlay
            .lock()
            .expect("overlay lock")
            .as_ref()
            .map(|overlay| overlay.receipt.clone())
    })
}

#[cfg(test)]
mod executable_rule_tests {
    use super::*;
    use crate::analyzer::i_analyzer::{AnalyzerQueryScope, QueryReadIncomplete, QueryReadReceipt};
    use crate::analyzer::{MultiAnalyzer, ReadLedger};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13303: a procedure-local IR failure must retain its cause across query receipt replay"
    )]
    fn unavailable_source_call_cause_survives_receipt_replay() {
        use crate::analyzer::semantic::*;
        let digest = StableDigest::sha256(b"contained-source-receipt");
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"contained-source-receipt"),
            WorkspaceRelativePath::new("main.rb").unwrap(),
            SemanticLanguage::Standard(crate::analyzer::Language::Ruby),
            SourceRevision::Disk {
                content: ContentIdentity::from_digest(digest),
            },
            AdapterSemanticsVersion::new("ruby", digest).unwrap(),
            SemanticIrVersion::from_digest(digest),
            ConfigurationFingerprint::from_digest(digest),
            DependencyFingerprint::from_digest(digest),
        );
        let locator = crate::test_support::named_file_function_locator(
            &key,
            "main.rb",
            "outer",
            crate::test_support::source_anchor(0, 10, 0),
            SemanticRole::Procedure,
        );
        let parts = crate::test_support::minimal_semantic_procedure(
            ProcedureId::new(1),
            locator.clone(),
            ProcedureKind::Function,
        );
        let header = ProcedureHeader {
            id: parts.id,
            locator: locator.clone(),
            lexical_parent: None,
            kind: parts.kind,
            properties: parts.properties,
            call_coverage_bound: None,
            call_coverage_holes: Box::new([]),
        };
        let cause = ProcedureUnavailable {
            failure: Arc::new(
                SemanticIrError::procedure(
                    ProcedureId::new(1),
                    SemanticIrErrorKind::GapContract,
                    "duplicate scoped gap",
                )
                .at_source(&locator),
            ),
            via: Some(ProcedureId::new(0)),
        };
        let reason = QueryReadIncomplete::SemanticEvidenceGap(
            cause.source_call_evidence_gap(&header).into(),
        );
        let analyzer = MultiAnalyzer::default();
        let (_, receipt) = QueryReadReceipt::capture(&analyzer, || {
            analyzer.record_query_incomplete(reason.clone())
        });
        assert_eq!(receipt.incomplete_reasons(), std::slice::from_ref(&reason));
        let (_, replayed) = QueryReadReceipt::capture(&analyzer, || receipt.replay(&analyzer));
        assert_eq!(replayed.incomplete_reasons(), std::slice::from_ref(&reason));
        assert_eq!(replayed.digest(), receipt.digest());
        let stable = reason.stable_replay_reason().unwrap();
        assert!(
            stable.contains("main.rb")
                && stable.contains("gap_contract")
                && stable.contains("via")
                && stable.contains("duplicate scoped gap")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: pending model view samples share diagnostics and compare the full status"
    )]
    fn pending_model_view_sample_shares_and_compares_activation_status() {
        use crate::analyzer::semantic_model::{
            PendingSemanticPackAcquisition, SemanticModelActivationRead,
            SemanticModelOverlayStatus, SemanticModelWarmStage,
        };

        let analyzer = MultiAnalyzer::default();
        let read = |dependency_id: &str| {
            SemanticModelActivationRead::for_test(
                None,
                SemanticModelOverlayStatus::Pending {
                    stage: SemanticModelWarmStage::AcquisitionPending,
                    pending_acquisitions: vec![PendingSemanticPackAcquisition {
                        ecosystem: "jvm".into(),
                        dependency_id: dependency_id.into(),
                    }],
                    shipped_pack_acquisition: Some("shipped".into()),
                },
            )
        };
        let original = read("jdk:a");
        let sample = |activation: &SemanticModelActivationRead| {
            let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
                &analyzer,
                activation.clone(),
            );
            current_ownership_model_view_sample(&analyzer)
        };
        let first = sample(&original);
        assert!(first.key.is_none());
        assert!(std::ptr::eq(
            first.activation_status().unwrap(),
            original.status()
        ));
        assert_eq!(first, sample(&original));
        assert_eq!(first, sample(&read("jdk:a")));
        assert_ne!(first, sample(&read("jdk:b")));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13075: no-refinement executable acquisition skipped the current request's held artifact admission"
    )]
    fn executable_rule_nonrefined_held_base_obeys_current_request_budget() {
        use crate::analyzer::semantic::*;
        let fixture = crate::inline_project::InlineTestProject::new()
            .file("main.ts", "function caller() {}\n")
            .build();
        let workspace = crate::analyzer::WorkspaceAnalyzer::Empty(
            crate::analyzer::workspace::EmptyAnalyzer::new(fixture.project_dyn()),
        );
        let digest = StableDigest::sha256(b"held-body-budget");
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::from_root(fixture.root()),
            WorkspaceRelativePath::new("main.ts").unwrap(),
            SemanticLanguage::Standard(crate::analyzer::Language::TypeScript),
            SourceRevision::Disk {
                content: ContentIdentity::from_digest(digest),
            },
            AdapterSemanticsVersion::new("typescript", digest).unwrap(),
            SemanticIrVersion::from_digest(digest),
            ConfigurationFingerprint::from_digest(digest),
            DependencyFingerprint::from_digest(digest),
        );
        let locator = crate::test_support::named_file_function_locator(
            &key,
            "main.ts",
            "caller",
            crate::test_support::source_anchor(0, 1, 0),
            SemanticRole::Procedure,
        );
        let parts = crate::test_support::minimal_semantic_procedure(
            ProcedureId::new(0),
            locator,
            ProcedureKind::Function,
        );
        let artifact = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::test_support::complete_semantic_capabilities(&[]),
                vec![parts],
            )
            .unwrap(),
        );
        let base = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        assert!(!ExecutableFactory.can_refine(
            crate::analyzer::languages::language_support(crate::analyzer::Language::TypeScript),
            &base,
        ));
        let mut earlier_request = SemanticBudget::default();
        earlier_request.charge_complete_artifact(&artifact).unwrap();
        let cancellation = CancellationToken::new();
        let select = |budget: &mut SemanticBudget| {
            executable_procedure_handle(
                &workspace,
                &base,
                &mut SemanticRequest::new(budget, &cancellation),
            )
            .unwrap()
        };
        let mut limits = SemanticBudget::default().limits();
        limits.program_points = 1;
        assert!(artifact.work().program_points > limits.program_points);
        let mut refused = SemanticBudget::new(limits).unwrap();
        assert!(!refused.shares_scope_with(&earlier_request.scope_identity()));
        assert!(matches!(
            select(&mut refused),
            SemanticOutcome::ExceededBudget { partial: None, .. }
        ));
        assert!(!refused.has_charged_artifact(artifact.key().fingerprint()));

        let mut admitted = SemanticBudget::default();
        assert!(
            matches!(select(&mut admitted), SemanticOutcome::Complete { value, .. } if value.handle == base)
        );
        assert!(admitted.has_charged_artifact(artifact.key().fingerprint()));
        let state = |budget: &SemanticBudget| {
            (
                budget.performed(),
                budget.resident(),
                budget.resident_peak(),
            )
        };
        let once = state(&admitted);
        assert!(
            matches!(select(&mut admitted), SemanticOutcome::Complete { value, .. } if value.handle == base)
        );
        assert_eq!(
            state(&admitted),
            once,
            "an already admitted held body adds no lookup or census"
        );
    }

    #[test]
    fn executable_rule_pending_joins_only_after_strict_inputs_and_replays() {
        let analyzer = MultiAnalyzer::default();
        let ledger = Arc::new(ReadLedger::new());
        let _reads = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
        let proved = ReadKey::Configuration(StableDigest::sha256(b"proved input"));
        let pending = ReadKey::Configuration(StableDigest::sha256(b"pending input context"));
        let mut rules = ExecutableRuleContext::new(&analyzer);
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let cancellation = CancellationToken::new();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let (unserved, mut strict) = QueryReadReceipt::capture(&analyzer, || {
            let realized = rules
                .capture(&mut request, |analyzer, _request| {
                    analyzer.record_read(proved.clone());
                    Ok(SemanticOutcome::Complete {
                        value: ExecutableRuleOutcome::Realized(7u8),
                        work: SemanticWork::default(),
                    })
                })
                .unwrap();
            assert_eq!(realized.available_value(), Some(&Some(7)));
            let unanswered = rules
                .capture::<u8>(&mut request, |analyzer, _request| {
                    analyzer.record_read(pending.clone());
                    analyzer.record_query_incomplete(QueryReadIncomplete::SemanticModelsPending);
                    Ok(SemanticOutcome::Complete {
                        value: ExecutableRuleOutcome::Pending,
                        work: SemanticWork::default(),
                    })
                })
                .unwrap();
            assert_eq!(unanswered.available_value(), Some(&None));
            let opaque = rules
                .capture::<u8>(&mut request, |analyzer, _request| {
                    analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                        "test-only unsupported rule shape".into(),
                    ));
                    Ok(SemanticOutcome::Complete {
                        value: ExecutableRuleOutcome::Opaque,
                        work: SemanticWork::default(),
                    })
                })
                .unwrap();
            assert_eq!(opaque.available_value(), Some(&None));
            rules.unserved_observations.take().unwrap()
        });
        // The enclosing capture publishes after its frame closes. Required
        // reads are present then, while Pending remains held by the rule owner.
        assert!(ledger.keys().contains(&proved));
        assert!(!ledger.keys().contains(&pending));
        assert!(
            strict
                .incomplete_reasons()
                .iter()
                .all(|reason| !reason.is_execution_dependent())
        );
        strict.extend(&unserved);
        strict.replay(&analyzer);
        assert!(ledger.keys().contains(&pending));
        assert!(
            strict
                .incomplete_reasons()
                .contains(&QueryReadIncomplete::SemanticModelsPending)
        );
        budget.charge_work(strict.retain_root());
        let (_, replay) = QueryReadReceipt::capture(&analyzer, || strict.replay(&analyzer));
        assert_eq!(replay.digest(), strict.digest());
        assert_eq!(replay.incomplete_reasons(), strict.incomplete_reasons());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9440: deferred executable capture dropped a provider error's reuse verdict"
    )]
    fn executable_rule_error_joins_reuse_before_deferred_capture_closes() {
        let analyzer = MultiAnalyzer::default();
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let cancellation = CancellationToken::new();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let (result, reads) = crate::analyzer::i_analyzer::capture_query_reads(&analyzer, || {
            let mut rules = ExecutableRuleContext::new(&analyzer);
            rules.capture::<()>(&mut request, |_, _| {
                brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
                Err(SemanticProviderError::IndexOverflow("test overflow".into()))
            })
        });
        assert!(matches!(
            result,
            Err(SemanticProviderError::IndexOverflow(_))
        ));
        assert_eq!(
            reads.channels().explicit_verdict,
            brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::Other,
            ),
            "the deferred error carries its execution verdict"
        );
    }

    #[test]
    fn executable_rule_stops_preserve_pending_and_do_not_become_fallbacks() {
        use crate::analyzer::semantic::{SemanticBudgetDimension, SemanticBudgetExceeded};
        let analyzer = MultiAnalyzer::default();
        let stopped = [
            Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            }),
            Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded: SemanticBudgetExceeded::new(SemanticBudgetDimension::NestedEntries, 0, 1),
                work: SemanticWork::default(),
            }),
            Ok(SemanticOutcome::Unknown {
                partial: None,
                work: SemanticWork::default(),
            }),
            Err(SemanticProviderError::internal(
                "test-only required provider failure",
            )),
        ];
        for stop in stopped {
            let expected = match &stop {
                Ok(SemanticOutcome::Cancelled { .. }) => "cancelled",
                Ok(SemanticOutcome::ExceededBudget { .. }) => "budget",
                Ok(SemanticOutcome::Unknown { .. }) => "unknown",
                Err(_) => "error",
                _ => unreachable!(),
            };
            let mut budget = crate::analyzer::semantic::SemanticBudget::default();
            let cancellation = CancellationToken::new();
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            let (_, receipt) = QueryReadReceipt::capture(&analyzer, || {
                let mut rules = ExecutableRuleContext::new(&analyzer);
                let pending = rules
                    .capture::<()>(&mut request, |analyzer, _request| {
                        analyzer
                            .record_query_incomplete(QueryReadIncomplete::SemanticModelsPending);
                        Ok(SemanticOutcome::Complete {
                            value: ExecutableRuleOutcome::Pending,
                            work: SemanticWork::default(),
                        })
                    })
                    .unwrap();
                assert_eq!(pending.available_value(), Some(&None));
                let result = rules.capture::<()>(&mut request, |_, _request| {
                    if stop.is_err() {
                        brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
                    }
                    stop
                });
                let actual = match result {
                    Ok(SemanticOutcome::Cancelled { partial: None, .. }) => "cancelled",
                    Ok(SemanticOutcome::ExceededBudget { partial: None, .. }) => "budget",
                    Ok(SemanticOutcome::Unknown { partial: None, .. }) => "unknown",
                    Err(_) => "error",
                    other => panic!("a stopped rule cannot become a fallback: {other:?}"),
                };
                assert_eq!(actual, expected);
            });
            assert_eq!(
                receipt.incomplete_reasons(),
                &[QueryReadIncomplete::SemanticModelsPending],
                "unserved observations survive every unsuccessful exit"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4967: a staged check_admission refusal panicked executable rule capture"
    )]
    fn executable_rule_probe_refusal_keeps_its_real_dimension() {
        use crate::analyzer::semantic::{SemanticBudget, SemanticBudgetDimension};
        use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
        let analyzer = MultiAnalyzer::default();
        let blank = std::thread::spawn(CarriedContext::current).join().unwrap();
        for disposition in [
            ExecutableRuleOutcome::Realized(()),
            ExecutableRuleOutcome::Opaque,
            ExecutableRuleOutcome::Pending,
        ] {
            let mut budget = SemanticBudget::uniform(1).unwrap();
            assert!(
                budget
                    .check_admission(SemanticWork {
                        source_bytes: 2,
                        ..SemanticWork::default()
                    })
                    .is_err()
            );
            let mark = budget.refusal_mark();
            let foreign = budget.clone();
            let cancellation = CancellationToken::new();
            let mut request =
                SemanticRequest::new(&mut budget, &cancellation).observing_refusals_since(mark);
            let (result, receipt) = QueryReadReceipt::capture(&analyzer, || {
                let mut rules = ExecutableRuleContext::new(&analyzer);
                rules
                    .capture::<()>(&mut request, |analyzer, _request| {
                        analyzer
                            .record_query_incomplete(QueryReadIncomplete::SemanticModelsPending);
                        Ok(SemanticOutcome::Complete {
                            value: ExecutableRuleOutcome::Pending,
                            work: SemanticWork::default(),
                        })
                    })
                    .unwrap();
                let result = rules.capture(&mut request, |_, request| {
                    let probe = request.budget.clone();
                    let carried = CarriedContext::current();
                    assert!(
                        std::thread::spawn(move || carried.run(|| {
                            probe.check_admission(SemanticWork {
                                nested_entries: 2,
                                ..SemanticWork::default()
                            })
                        }))
                        .join()
                        .unwrap()
                        .is_err()
                    );
                    blank.run(|| {
                        assert!(
                            foreign
                                .check_admission(SemanticWork {
                                    values: 3,
                                    ..SemanticWork::default()
                                })
                                .is_err()
                        );
                    });
                    Ok(SemanticOutcome::Complete {
                        value: disposition,
                        work: SemanticWork::default(),
                    })
                });
                assert!(!rules.has_realizations());
                result
            });
            let SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                ..
            } = result.unwrap()
            else {
                panic!("a rule's admission probe must remain a typed budget stop");
            };
            assert_eq!(exceeded.dimension(), SemanticBudgetDimension::NestedEntries);
            assert_eq!(exceeded.limit(), 1);
            assert_eq!(exceeded.attempted(), 2);
            assert_eq!(budget.refusal_count(), 3);
            assert_eq!(
                budget.first_refusal().unwrap().exceeded.dimension(),
                SemanticBudgetDimension::SourceBytes
            );
            assert!(
                receipt
                    .incomplete_reasons()
                    .contains(&QueryReadIncomplete::SemanticModelsPending)
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4967: a foreign unit's refusal on a ledger clone stopped an unrelated capture"
    )]
    fn executable_rule_ignores_a_foreign_units_refusal() {
        use crate::analyzer::semantic::SemanticBudget;
        use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
        let analyzer = MultiAnalyzer::default();
        let blank = std::thread::spawn(CarriedContext::current).join().unwrap();
        let mut budget = SemanticBudget::uniform(1).unwrap();
        let foreign = budget.clone();
        let cancellation = CancellationToken::new();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let mut rules = ExecutableRuleContext::new(&analyzer);
        let result = rules
            .capture(&mut request, |_, _| {
                blank.run(|| {
                    assert!(
                        foreign
                            .check_admission(SemanticWork {
                                values: 3,
                                ..SemanticWork::default()
                            })
                            .is_err()
                    );
                });
                Ok(SemanticOutcome::Complete {
                    value: ExecutableRuleOutcome::Realized(()),
                    work: SemanticWork::default(),
                })
            })
            .unwrap();
        assert_eq!(result.available_value(), Some(&Some(())));
        assert!(rules.has_realizations());
        assert_eq!(budget.refusal_count(), 1);
    }

    #[test]
    fn executable_rule_cannot_hide_a_ledger_stop_in_any_disposition() {
        use crate::analyzer::semantic::{
            SemanticBudget, SemanticBudgetDimension, SemanticExecutionBudget,
        };
        let analyzer = MultiAnalyzer::default();
        for disposition in [
            ExecutableRuleOutcome::Realized(()),
            ExecutableRuleOutcome::Opaque,
            ExecutableRuleOutcome::Pending,
        ] {
            let mut budget = SemanticBudget::uniform(1).unwrap();
            let cancellation = CancellationToken::new();
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            let (result, receipt) = QueryReadReceipt::capture(&analyzer, || {
                let mut rules = ExecutableRuleContext::new(&analyzer);
                rules
                    .capture::<()>(&mut request, |analyzer, _request| {
                        analyzer
                            .record_query_incomplete(QueryReadIncomplete::SemanticModelsPending);
                        Ok(SemanticOutcome::Complete {
                            value: ExecutableRuleOutcome::Pending,
                            work: SemanticWork::default(),
                        })
                    })
                    .unwrap();
                rules.capture(&mut request, |_, request| {
                    assert!(
                        request
                            .budget
                            .admit(SemanticWork {
                                nested_entries: 2,
                                ..SemanticWork::default()
                            })
                            .is_err()
                    );
                    Ok(SemanticOutcome::Complete {
                        value: disposition,
                        work: SemanticWork::default(),
                    })
                })
            });
            match result.unwrap() {
                SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    ..
                } => {
                    assert_eq!(exceeded.dimension(), SemanticBudgetDimension::NestedEntries);
                    assert_eq!(exceeded.limit(), 1);
                    assert_eq!(exceeded.attempted(), 2);
                }
                other => panic!("a rule concealed its resident refusal: {other:?}"),
            }
            assert!(
                receipt
                    .incomplete_reasons()
                    .contains(&QueryReadIncomplete::SemanticModelsPending)
            );
        }
        let mut budget = SemanticBudget::default();
        let cancellation = CancellationToken::new();
        let execution = SemanticExecutionBudget::for_fixpoint(1);
        let mut request =
            SemanticRequest::with_execution_budget(&mut budget, &cancellation, &execution);
        let (result, receipt) = QueryReadReceipt::capture(&analyzer, || {
            let mut rules = ExecutableRuleContext::new(&analyzer);
            rules.capture::<()>(&mut request, |_, request| {
                assert!(!request.charge_execution_traversal(2));
                Ok(SemanticOutcome::Complete {
                    value: ExecutableRuleOutcome::Opaque,
                    work: SemanticWork::default(),
                })
            })
        });
        assert!(matches!(
            result.unwrap(),
            SemanticOutcome::Unknown { partial: None, .. }
        ));
        assert!(receipt.incomplete_reasons().iter().any(|reason| {
            reason.execution_cause()
                == Some(crate::analyzer::read_ledger::DerivationExecutionCause::Budget)
        }));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4967: ownership and executable selections overwrote each other's acquiring receipt"
    )]
    fn acquired_authorities_keep_both_receipts_in_either_order() {
        use crate::analyzer::semantic::*;
        let workspace = crate::analyzer::WorkspaceAnalyzer::Multi(Box::default());
        let workspace = &workspace;
        let key = crate::test_support::semantic_artifact_key_fixture(
            "acquired-authority",
            "memo.ts",
            SemanticLanguage::Standard(crate::analyzer::Language::TypeScript),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"fixture"),
            },
            "typescript",
            "fixture",
            "ir",
            "configuration",
            "dependencies",
        );
        let locator = crate::test_support::named_file_function_locator(
            &key,
            "memo.ts",
            "caller",
            crate::test_support::source_anchor(0, 1, 0),
            SemanticRole::Procedure,
        );
        let mut parts = crate::test_support::minimal_semantic_procedure(
            ProcedureId::new(0),
            locator,
            ProcedureKind::Function,
        );
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let call = CallSiteId::new(0);
        let target = CallableTargetResolution::Proven(CallableTarget::Local(parts.id));
        parts.values.push(SemanticValue {
            actual_borrow: Default::default(),
            id: ValueId::new(0),
            kind: SemanticValueKind::Callable,
            source,
            evidence,
            static_type_class: Default::default(),
            static_type_origin: None,
        });
        parts.call_sites.push(SemanticCallSite {
            id: call,
            point: ProgramPointId::new(0),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameEvaluation,
            callee: ValueId::new(0),
            receiver: None,
            member_selection: None,
            arguments: Box::new([]),
            normal_results: Box::new([]),
            result: None,
            thrown: None,
            declared_targets: target.clone(),
            target_evidence: evidence,
            normal_continuation: ControlContinuation::Target(ProgramPointId::new(1)),
            exceptional_continuation: ControlContinuation::Target(ProgramPointId::new(2)),
            source,
            evidence,
        });
        let mut entry = parts.points[0].events.to_vec();
        entry.extend([
            SemanticEvent::new(
                SemanticEffect::CallableReference {
                    result: ValueId::new(0),
                    callable: CallableValue {
                        kind: CallableReferenceKind::Function,
                        targets: target,
                        target_evidence: evidence,
                        bound_receiver: None,
                        environment: None,
                    },
                },
                source,
                evidence,
            ),
            SemanticEvent::new(SemanticEffect::Invoke { call_site: call }, source, evidence),
        ]);
        parts.points[0].events = entry.into_boxed_slice();
        for (point, kind) in [
            (1, CallContinuationKind::Normal),
            (2, CallContinuationKind::Exceptional),
        ] {
            let mut events = parts.points[point].events.to_vec();
            events.push(SemanticEvent::new(
                SemanticEffect::CallContinuation {
                    call_site: call,
                    kind,
                },
                source,
                evidence,
            ));
            parts.points[point].events = events.into_boxed_slice();
        }
        let artifact = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::test_support::complete_semantic_capabilities(&[
                    SemanticCapability::Values,
                    SemanticCapability::CallableReferences,
                    SemanticCapability::Calls,
                    SemanticCapability::NormalCallContinuation,
                    SemanticCapability::ExceptionalCallContinuation,
                ]),
                vec![parts.clone()],
            )
            .unwrap(),
        );
        let base_handle = artifact.procedure_handle(parts.id).unwrap();
        let base = &base_handle;
        let candidates = vec![CandidateRecord {
            anchor: CandidateAnchor::of_call(&parts, call).unwrap(),
            base_call: call,
            realization: CandidateRealization::LexicalNoItemsIntroduced,
        }]
        .into_boxed_slice();
        let cancellation = CancellationToken::new();
        let owned = Arc::new(
            SemanticArtifact::try_ownership_projection(
                base.artifact().clone(),
                parts.clone(),
                candidates,
                &mut crate::analyzer::semantic::SemanticBudget::default(),
                &cancellation,
            )
            .unwrap(),
        )
        .candidate_alternate_handle(base.id())
        .unwrap();
        let executable = Arc::new(
            SemanticArtifact::try_executable_projection(
                base.artifact().clone(),
                parts,
                &mut crate::analyzer::semantic::SemanticBudget::default(),
                &cancellation,
            )
            .unwrap(),
        )
        .executable_alternate_handle(base.id())
        .unwrap();
        assert_ne!(
            OwnershipViewFactory.memo_key(base),
            ExecutableFactory.memo_key(base)
        );
        assert_eq!(OwnershipViewFactory.memo_key(base), owned.durable_key());
        assert_eq!(ExecutableFactory.memo_key(base), executable.durable_key());
        let selection = |handle: ProcedureHandle| SelectedProcedureHandle {
            handle,
            side: CandidateProcedureSide::Alternate,
            refusals: Vec::new(),
        };
        assert!(!OwnershipViewFactory.accepts_selection(&selection(executable.clone())));
        assert!(!ExecutableFactory.accepts_selection(&selection(owned.clone())));
        for order in [[&owned, &executable], [&executable, &owned]] {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
            let model_view = current_ownership_model_view_key(workspace.analyzer()).unwrap();
            let mut expected = Vec::new();
            for handle in order {
                let marker =
                    if handle.interpretation() == ProcedureInterpretation::ExecutableAlternate {
                        ReadKey::Models(
                            crate::analyzer::i_analyzer::current_model_set_read_digest(
                                workspace.analyzer(),
                            )
                            .expect("current model set digest"),
                        )
                    } else {
                        ReadKey::Configuration(StableDigest::sha256(format!(
                            "acquired {:?}",
                            handle.interpretation()
                        )))
                    };
                let (_, receipt) = QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                    workspace.analyzer().record_read(marker);
                });
                expected.push((handle, receipt.clone()));
                query.ownership_procedures.lock().unwrap().insert(
                    OwnershipProcedureMemoKey {
                        procedure: handle.durable_key(),
                        model_view,
                    },
                    Arc::new(QueryOwnershipProcedure {
                        selected: selection(handle.clone()),
                        receipt,
                        non_authorizing_observations: Vec::new(),
                        _charge: Arc::new(
                            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                                workspace.retention_budget(),
                                1,
                            ),
                        ),
                    }),
                );
            }
            assert_eq!(query.ownership_procedures.lock().unwrap().len(), 2);
            for (handle, expected) in expected {
                let mut budget = crate::analyzer::semantic::SemanticBudget::default();
                let mut request = SemanticRequest::new(&mut budget, &cancellation);
                let (replayed, receipt) = QueryReadReceipt::capture(workspace.analyzer(), || {
                    if handle.interpretation() == ProcedureInterpretation::ExecutableAlternate {
                        workspace
                            .executable_procedure_handle(handle, &mut request)
                            .map(|outcome| outcome.map(|selected| Some(selected.handle)))
                    } else {
                        workspace.replay_ownership_procedure_handle(handle, &mut request)
                    }
                });
                assert_eq!(
                    replayed.unwrap().available_value(),
                    Some(&Some(handle.clone()))
                );
                assert_eq!(receipt.digest(), expected.digest());
            }
        }
        let _fresh_request = AnalyzerQueryScope::new(workspace.analyzer());
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let refused = workspace
            .executable_procedure_handle(
                &executable,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(matches!(
            refused,
            SemanticOutcome::Unknown { partial: None, .. }
        ));
    }

    fn ownership_memo_test_fixture() -> (
        crate::inline_project::BuiltInlineTestProject,
        crate::analyzer::WorkspaceAnalyzer,
        ProcedureHandle,
        crate::analyzer::semantic::ProcedureSemanticsParts,
        Box<[crate::analyzer::semantic::CandidateRecord]>,
        SemanticWork,
    ) {
        use crate::analyzer::semantic::*;
        let fixture = crate::inline_project::InlineTestProject::new()
            .file("memo.ts", "function caller() {}\n")
            .build();
        let workspace = crate::analyzer::WorkspaceAnalyzer::Multi(Box::new(
            crate::analyzer::MultiAnalyzer::new(std::collections::BTreeMap::from([(
                crate::analyzer::Language::TypeScript,
                crate::analyzer::multi_analyzer::AnalyzerDelegate::new(
                    crate::analyzer::packs_document::tests::CatalogWorkspace {
                        project: fixture.project_dyn(),
                        language: crate::analyzer::Language::TypeScript,
                        index: None,
                        definitions: Vec::new(),
                        complete_symbol_index: true,
                    },
                ),
            )])),
        ));
        let digest = StableDigest::sha256(b"ownership-memo-fixture");
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::from_root(fixture.root()),
            WorkspaceRelativePath::new("memo.ts").unwrap(),
            SemanticLanguage::Standard(crate::analyzer::Language::TypeScript),
            SourceRevision::Disk {
                content: ContentIdentity::from_digest(digest),
            },
            AdapterSemanticsVersion::new("typescript", digest).unwrap(),
            SemanticIrVersion::from_digest(digest),
            ConfigurationFingerprint::from_digest(digest),
            DependencyFingerprint::from_digest(digest),
        );
        let locator = crate::test_support::named_file_function_locator(
            &key,
            "memo.ts",
            "caller",
            crate::test_support::source_anchor(0, 1, 0),
            SemanticRole::Procedure,
        );
        let mut parts = crate::test_support::minimal_semantic_procedure(
            ProcedureId::new(0),
            locator,
            ProcedureKind::Function,
        );
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let call = CallSiteId::new(0);
        let target = CallableTargetResolution::Proven(CallableTarget::Local(parts.id));
        parts.values.push(SemanticValue {
            actual_borrow: Default::default(),
            id: ValueId::new(0),
            kind: SemanticValueKind::Callable,
            source,
            evidence,
            static_type_class: Default::default(),
            static_type_origin: None,
        });
        parts.call_sites.push(SemanticCallSite {
            id: call,
            point: ProgramPointId::new(0),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameEvaluation,
            callee: ValueId::new(0),
            receiver: None,
            member_selection: None,
            arguments: Box::new([]),
            normal_results: Box::new([]),
            result: None,
            thrown: None,
            declared_targets: target.clone(),
            target_evidence: evidence,
            normal_continuation: ControlContinuation::Target(ProgramPointId::new(1)),
            exceptional_continuation: ControlContinuation::Target(ProgramPointId::new(2)),
            source,
            evidence,
        });
        let mut entry = parts.points[0].events.to_vec();
        entry.extend([
            SemanticEvent::new(
                SemanticEffect::CallableReference {
                    result: ValueId::new(0),
                    callable: CallableValue {
                        kind: CallableReferenceKind::Function,
                        targets: target,
                        target_evidence: evidence,
                        bound_receiver: None,
                        environment: None,
                    },
                },
                source,
                evidence,
            ),
            SemanticEvent::new(SemanticEffect::Invoke { call_site: call }, source, evidence),
        ]);
        parts.points[0].events = entry.into_boxed_slice();
        for (point, kind) in [
            (1, CallContinuationKind::Normal),
            (2, CallContinuationKind::Exceptional),
        ] {
            let mut events = parts.points[point].events.to_vec();
            events.push(SemanticEvent::new(
                SemanticEffect::CallContinuation {
                    call_site: call,
                    kind,
                },
                source,
                evidence,
            ));
            parts.points[point].events = events.into_boxed_slice();
        }
        let artifact = Arc::new(
            SemanticArtifact::try_new(
                key,
                crate::test_support::complete_semantic_capabilities(&[
                    SemanticCapability::Values,
                    SemanticCapability::CallableReferences,
                    SemanticCapability::Calls,
                    SemanticCapability::NormalCallContinuation,
                    SemanticCapability::ExceptionalCallContinuation,
                ]),
                vec![parts.clone()],
            )
            .unwrap(),
        );
        let base = artifact.procedure_handle(parts.id).unwrap();
        let census = crate::analyzer::semantic::ir::measure_procedure_work(&parts);
        let candidates = vec![CandidateRecord {
            anchor: CandidateAnchor::of_call(&parts, call).unwrap(),
            base_call: call,
            realization: CandidateRealization::LexicalNoItemsIntroduced,
        }]
        .into_boxed_slice();
        (fixture, workspace, base, parts, candidates, census)
    }

    type TargetHook = Box<dyn Fn(usize, &dyn IAnalyzer) + Send + Sync>;

    struct TestOwnershipFactory {
        interpretation: crate::analyzer::semantic::ProcedureInterpretation,
        parts: crate::analyzer::semantic::ProcedureSemanticsParts,
        candidates: Box<[crate::analyzer::semantic::CandidateRecord]>,
        census: SemanticWork,
        file_base_calls: std::sync::atomic::AtomicUsize,
        target_calls: std::sync::atomic::AtomicUsize,
        marker: Option<ReadKey>,
        barrier: Option<Arc<std::sync::Barrier>>,
        on_target: Option<TargetHook>,
    }

    impl TestOwnershipFactory {
        fn new(
            interpretation: crate::analyzer::semantic::ProcedureInterpretation,
            parts: crate::analyzer::semantic::ProcedureSemanticsParts,
            candidates: Box<[crate::analyzer::semantic::CandidateRecord]>,
            census: SemanticWork,
            marker: Option<ReadKey>,
            barrier: Option<Arc<std::sync::Barrier>>,
        ) -> Self {
            Self {
                interpretation,
                parts,
                candidates,
                census,
                file_base_calls: std::sync::atomic::AtomicUsize::new(0),
                target_calls: std::sync::atomic::AtomicUsize::new(0),
                marker,
                barrier,
                on_target: None,
            }
        }

        fn with_on_target(mut self, hook: TargetHook) -> Self {
            self.on_target = Some(hook);
            self
        }
    }

    impl OwnershipAcquisitionFactory for TestOwnershipFactory {
        fn interpretation(&self) -> crate::analyzer::semantic::ProcedureInterpretation {
            self.interpretation
        }
        fn accepts_selection(&self, selected: &SelectedProcedureHandle) -> bool {
            selected.handle.interpretation() == self.interpretation
        }
        fn file_base(
            &self,
            _support: &dyn crate::analyzer::languages::LanguageSupport,
            workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
            base: &ProcedureHandle,
            _admitted: &SelectedProcedureHandle,
            _request: &mut SemanticRequest<'_>,
        ) -> OwnershipFileResult {
            self.file_base_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(SemanticOutcome::Complete {
                value: Some(OwnershipFileBuild {
                    base: Arc::new(OwnershipFileBase {
                        artifact: base.artifact().clone(),
                        native_work: Box::new([self.census]),
                        native_rows: Box::new([self.census]),
                        prepass_work: SemanticWork::default(),
                        native_peaks: Box::new([Default::default()]),
                        prepared_inputs: None,
                        metadata_charge:
                            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                                workspace.retention_budget(),
                                1,
                            ),
                    }),
                    target: None,
                }),
                work: SemanticWork::default(),
            })
        }
        fn target(
            &self,
            _support: &dyn crate::analyzer::languages::LanguageSupport,
            workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
            base: &ProcedureHandle,
            _admitted: &SelectedProcedureHandle,
            shared: &OwnershipFileBase,
            request: &mut SemanticRequest<'_>,
        ) -> OwnershipTargetResult {
            let attempt = self
                .target_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(barrier) = &self.barrier {
                barrier.wait();
            }
            if let Some(hook) = &self.on_target {
                hook(attempt, workspace.analyzer());
            }
            if let Some(marker) = &self.marker {
                workspace.analyzer().record_read(marker.clone());
            }
            let artifact = match self.interpretation {
                crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate => {
                    Arc::new(
                        crate::analyzer::semantic::SemanticArtifact::try_executable_projection(
                            shared.artifact.clone(),
                            self.parts.clone(),
                            &mut request.budget.clone(),
                            request.cancellation,
                        )
                        .unwrap(),
                    )
                }
                _ => Arc::new(
                    crate::analyzer::semantic::SemanticArtifact::try_ownership_projection(
                        shared.artifact.clone(),
                        self.parts.clone(),
                        self.candidates.clone(),
                        &mut request.budget.clone(),
                        request.cancellation,
                    )
                    .unwrap(),
                ),
            };
            let handle = match self.interpretation {
                crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate => {
                    artifact.executable_alternate_handle(base.id()).unwrap()
                }
                _ => artifact.candidate_alternate_handle(base.id()).unwrap(),
            };
            Ok(SemanticOutcome::Complete {
                value: Some(OwnershipProcedureSelection::new(
                    SelectedProcedureHandle {
                        handle,
                        side: CandidateProcedureSide::Alternate,
                        refusals: Vec::new(),
                    },
                    None,
                )),
                work: SemanticWork::default(),
            })
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15503: pending overlays whose lowering reads zero models must bypass both ownership memos"
    )]
    fn ownership_pending_overlay_with_zero_model_reads_bypasses_memos_and_replay() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use std::sync::atomic::Ordering;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let cancellation = CancellationToken::new();
        let _root = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let _pending = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            crate::analyzer::semantic_model::SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    None,
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Pending {
                        stage:
                            crate::analyzer::semantic_model::SemanticModelWarmStage::ActivatingInstalledPacks,
                        pending_acquisitions: Vec::new(),
                        shipped_pack_acquisition: None,
                    },
                ),
            ),
        );
        assert_eq!(current_ownership_model_view_key(workspace.analyzer()), None);

        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::CandidateAlternate,
            parts,
            candidates,
            census,
            None,
            None,
        );
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let first = acquire_owned_procedure(
            &workspace,
            &base,
            &mut SemanticRequest::new(&mut budget, &cancellation),
            &factory,
        )
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
        let second = acquire_owned_procedure(
            &workspace,
            &base,
            &mut SemanticRequest::new(&mut budget, &cancellation),
            &factory,
        )
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
        assert_eq!(factory.file_base_calls.load(Ordering::SeqCst), 2);
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 2);
        assert!(!Arc::ptr_eq(
            first.handle.artifact(),
            second.handle.artifact()
        ));
        assert!(query.ownership_files.lock().unwrap().is_empty());
        assert!(query.ownership_procedures.lock().unwrap().is_empty());

        let replayed = workspace
            .replay_ownership_procedure_handle(
                &first.handle,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(matches!(
            replayed,
            SemanticOutcome::Complete { value: None, .. }
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: a settled cached empty activation must allow executable acquisition and reuse"
    )]
    fn executable_cached_empty_activation_acquires_and_reuses() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use crate::analyzer::semantic_model::runtime::{
            SemanticModelOverlayRead, acquire_active_semantic_models_with_read,
            publish_nonempty_snapshot_fixture,
        };
        use crate::analyzer::semantic_model::{
            HostActivationContext, SemanticModelActivationRequest, SemanticModelOverlayStatus,
            SemanticModelRuntimeLimits, SemanticPackCatalog,
        };
        use std::sync::atomic::Ordering;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let analyzer = workspace.analyzer();
        let cancellation = CancellationToken::new();
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            approximate_standard_libraries: Vec::new(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let (_, activation) = acquire_active_semantic_models_with_read(
            analyzer,
            &catalog,
            None,
            &request,
            &cancellation,
        );
        assert_eq!(activation.status(), &SemanticModelOverlayStatus::NoModels);
        assert!(activation.active_models().unwrap().shards().is_empty());
        assert!(matches!(
            activation.overlay_read(),
            SemanticModelOverlayRead::Published(_)
        ));
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts,
            candidates,
            census,
            None,
            None,
        )
        .with_on_target(Box::new(|_, analyzer| {
            let _ = analyzer.active_semantic_model_snapshot();
            let _ = analyzer.semantic_model_overlay_read().published();
        }));
        let (receipt, expected) = {
            let _scope = AnalyzerQueryScope::new(analyzer);
            let mut budget = crate::analyzer::semantic::SemanticBudget::default();
            let (cold, receipt) = QueryReadReceipt::capture(analyzer, || {
                acquire_owned_procedure(
                    &workspace,
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    &factory,
                )
                .unwrap()
                .available_value()
                .unwrap()
                .clone()
            });
            let warm = acquire_owned_procedure(
                &workspace,
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
                &factory,
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
            assert_eq!(cold.handle, warm.handle);
            assert_eq!(factory.target_calls.load(Ordering::SeqCst), 1);
            let expected = current_ownership_model_view_key(analyzer);
            assert!(crate::analyzer::derivation_host::verify_query_receipt(
                None,
                analyzer,
                &receipt,
                expected,
                &cancellation,
            ));
            (receipt, expected)
        };
        publish_nonempty_snapshot_fixture(analyzer);
        let _new_scope = AnalyzerQueryScope::new(analyzer);
        assert!(
            !analyzer
                .active_semantic_model_snapshot()
                .unwrap()
                .active_models()
                .shards()
                .is_empty()
        );
        assert!(!crate::analyzer::derivation_host::verify_query_receipt(
            None,
            analyzer,
            &receipt,
            expected,
            &cancellation,
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: split snapshot and overlay reads prevented exact executable replay"
    )]
    fn executable_split_model_view_replays_both_channels() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use crate::analyzer::semantic_model::runtime::{
            resolved_active_models_fixture, snapshot_from_overlay_fixture,
        };
        use crate::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelOverlay, SemanticModelOverlayStatus,
        };
        use std::sync::atomic::Ordering;
        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let analyzer = workspace.analyzer();
        let cancellation = CancellationToken::new();
        let active_a = Arc::new(resolved_active_models_fixture("test:replay-a", vec![]));
        let active_b = Arc::new(resolved_active_models_fixture("test:replay-b", vec![]));
        let overlay = Arc::new(
            SemanticModelOverlay::build(
                analyzer,
                &active_b,
                &cancellation,
                u64::MAX,
                workspace.retention_budget(),
            )
            .unwrap(),
        );
        let split = snapshot_from_overlay_fixture(active_a, overlay);
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(
            analyzer,
            SemanticModelActivationRead::for_test(Some(split), SemanticModelOverlayStatus::Ready),
        );
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts,
            candidates,
            census,
            None,
            None,
        )
        .with_on_target(Box::new(|_, analyzer| {
            let _ = analyzer.active_semantic_model_snapshot();
            let _ = analyzer.semantic_model_overlay_read().published();
        }));
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (acquired, receipt) = QueryReadReceipt::capture(analyzer, || {
            acquire_owned_procedure(
                &workspace,
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
                &factory,
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone()
        });
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 1);
        let (replayed, replay_receipt) = QueryReadReceipt::capture(analyzer, || {
            workspace
                .executable_procedure_handle(
                    &acquired.handle,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
        });
        assert_eq!(replayed.available_value().unwrap().handle, acquired.handle);
        assert_eq!(replay_receipt.digest(), receipt.digest());
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15503: bare incompatible overlay acquires and replays in its own view without bleeding into outer view"
    )]
    fn ownership_incompatible_bare_overlay_acquires_and_replays_in_own_view_only() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use std::sync::atomic::Ordering;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let overlay_one = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let overlay_two = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        assert_ne!(
            overlay_one.overlay_identity(),
            overlay_two.overlay_identity()
        );

        let cancellation = CancellationToken::new();
        let snapshot_one =
            crate::analyzer::semantic_model::ActiveSemanticModelSnapshot::for_test_with_overlay(
                Arc::clone(&overlay_one),
            );
        let snapshot_two =
            crate::analyzer::semantic_model::ActiveSemanticModelSnapshot::for_test_with_overlay(
                Arc::clone(&overlay_two),
            );
        let _outer = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            crate::analyzer::semantic_model::SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(snapshot_one),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            ),
        );
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();

        let marker_one = ReadKey::PathAbsent {
            language: crate::analyzer::Language::TypeScript,
            rel_path: "overlay-one-absent.ts".into(),
        };
        let marker_two = ReadKey::PathAbsent {
            language: crate::analyzer::Language::TypeScript,
            rel_path: "overlay-two-absent.ts".into(),
        };
        let exec_factory_one = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts.clone(),
            candidates.clone(),
            census,
            Some(marker_one.clone()),
            None,
        );
        let exec_factory_two = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts,
            candidates,
            census,
            Some(marker_two.clone()),
            None,
        );

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (exec_one, receipt_one) = QueryReadReceipt::capture(workspace.analyzer(), || {
            acquire_owned_procedure(
                &workspace,
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
                &exec_factory_one,
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone()
        });
        assert_eq!(exec_factory_one.file_base_calls.load(Ordering::SeqCst), 1);

        let exec_two = {
            let _inner = AnalyzerQueryScope::with_semantic_model_input(
                workspace.analyzer(),
                crate::analyzer::semantic_model::SemanticModelInput::Activation(
                    crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                        Some(snapshot_two),
                        crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                    ),
                ),
            );
            let (exec_two, receipt_two) = QueryReadReceipt::capture(workspace.analyzer(), || {
                acquire_owned_procedure(
                    &workspace,
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    &exec_factory_two,
                )
                .unwrap()
                .available_value()
                .unwrap()
                .clone()
            });
            assert_eq!(exec_factory_two.file_base_calls.load(Ordering::SeqCst), 1);
            assert!(!Arc::ptr_eq(
                exec_one.handle.artifact(),
                exec_two.handle.artifact()
            ));
            assert_eq!(query.ownership_files.lock().unwrap().len(), 2);
            assert_eq!(query.ownership_procedures.lock().unwrap().len(), 2);

            // Acquire-then-replay in the same bare overlay view succeeds with exact receipt parity.
            let (replayed_two, replayed_two_receipt) =
                QueryReadReceipt::capture(workspace.analyzer(), || {
                    workspace
                        .executable_procedure_handle(
                            &exec_two.handle,
                            &mut SemanticRequest::new(&mut budget, &cancellation),
                        )
                        .unwrap()
                });
            assert_eq!(
                replayed_two.available_value().unwrap().handle,
                exec_two.handle
            );
            assert_eq!(replayed_two_receipt.digest(), receipt_two.digest());

            // Cross-view replay of outer handle inside inner overlay fails closed.
            let refused_one = workspace
                .executable_procedure_handle(
                    &exec_one.handle,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            assert!(matches!(
                refused_one,
                SemanticOutcome::Unknown { partial: None, .. }
            ));
            exec_two
        };

        // Back in outer view: inner handle fails closed, outer handle still replays cleanly.
        let refused_two = workspace
            .executable_procedure_handle(
                &exec_two.handle,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(matches!(
            refused_two,
            SemanticOutcome::Unknown { partial: None, .. }
        ));
        let (replayed_one, replayed_one_receipt) =
            QueryReadReceipt::capture(workspace.analyzer(), || {
                workspace
                    .executable_procedure_handle(
                        &exec_one.handle,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap()
            });
        assert_eq!(
            replayed_one.available_value().unwrap().handle,
            exec_one.handle
        );
        assert_eq!(replayed_one_receipt.digest(), receipt_one.digest());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15503: concurrent acquisition must publish first-insert-wins without loser receipt pollution"
    )]
    fn ownership_concurrent_acquisition_first_insert_wins_without_loser_receipt_pollution() {
        use crate::analyzer::semantic::ProcedureInterpretation;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let workspace = Arc::new(workspace);
        let cancellation = CancellationToken::new();
        let _root = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let marker_zero = ReadKey::Configuration(StableDigest::sha256("concurrent-thread-0"));
        let marker_one = ReadKey::Configuration(StableDigest::sha256("concurrent-thread-1"));

        let results: Vec<(
            ProcedureHandle,
            Vec<ReadKey>,
            crate::analyzer::read_ledger::ReadSetDigest,
        )> = std::thread::scope(|s| {
            let handles: Vec<_> = [marker_zero.clone(), marker_one.clone()]
                .into_iter()
                .map(|marker| {
                    let workspace = Arc::clone(&workspace);
                    let base = base.clone();
                    let parts = parts.clone();
                    let candidates = candidates.clone();
                    let query = Arc::clone(&query);
                    let barrier = Arc::clone(&barrier);
                    let cancellation = cancellation.clone();
                    s.spawn(move || {
                        let _entered = query.enter();
                        let _lang =
                            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
                                crate::analyzer::Language::TypeScript,
                            ]);
                        let factory = TestOwnershipFactory::new(
                            ProcedureInterpretation::CandidateAlternate,
                            parts,
                            candidates,
                            census,
                            Some(marker),
                            Some(barrier),
                        );
                        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
                        let (outcome, receipt) =
                            QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                                acquire_owned_procedure(
                                    &workspace,
                                    &base,
                                    &mut SemanticRequest::new(&mut budget, &cancellation),
                                    &factory,
                                )
                                .unwrap()
                            });
                        let selected = outcome.available_value().unwrap().handle.clone();
                        let mut keys = Vec::new();
                        let (_, replayed) =
                            QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                                receipt.replay(workspace.analyzer());
                            });
                        let _ = &replayed;
                        let (_, captured_ledger) = crate::analyzer::i_analyzer::capture_query_reads(
                            workspace.analyzer(),
                            || {
                                receipt.replay(workspace.analyzer());
                            },
                        );
                        keys.extend(captured_ledger.keys().iter().cloned());
                        (selected, keys, receipt.digest())
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });

        assert_eq!(query.ownership_procedures.lock().unwrap().len(), 1);
        assert_eq!(
            results[0].0, results[1].0,
            "both racing threads must adopt the exact first-inserted handle"
        );
        assert_eq!(
            results[0].2, results[1].2,
            "loser must replay only the winning receipt without loser read pollution"
        );
        let has_zero = results[0].1.contains(&marker_zero);
        let has_one = results[0].1.contains(&marker_one);
        assert!(
            has_zero ^ has_one,
            "exact winning marker must appear alone without loser pollution: {:?}",
            results[0].1
        );
        assert_eq!(results[1].1.contains(&marker_zero), has_zero);
        assert_eq!(results[1].1.contains(&marker_one), has_one);

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (replayed, replay_receipt) = QueryReadReceipt::capture(workspace.analyzer(), || {
            workspace
                .replay_ownership_procedure_handle(
                    &results[0].0,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
        });
        assert_eq!(
            replayed.available_value().unwrap().as_ref().unwrap(),
            &results[0].0
        );
        assert_eq!(replay_receipt.digest(), results[0].2);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15503: pinned memo fills stay independent of unrelated global epoch advances and retain replay receipts"
    )]
    fn ownership_pinned_memo_survives_unrelated_global_epoch_bump() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use crate::analyzer::semantic_model::ActiveSemanticModelSnapshot;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let overlay = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let pinned_snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(overlay);
        let cancellation = CancellationToken::new();
        let _scope = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            crate::analyzer::semantic_model::SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(pinned_snapshot),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            ),
        );
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let marker = ReadKey::Configuration(StableDigest::sha256("pinned-survives-epoch"));
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::CandidateAlternate,
            parts,
            candidates,
            census,
            Some(marker),
            None,
        )
        .with_on_target(Box::new(|_, _| {
            // Simulate an unrelated workspace publishing models concurrently.
            brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
        }));

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (acquired, acquire_receipt) = QueryReadReceipt::capture(workspace.analyzer(), || {
            acquire_owned_procedure(
                &workspace,
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
                &factory,
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone()
        });
        assert_eq!(query.ownership_files.lock().unwrap().len(), 1);
        assert_eq!(query.ownership_procedures.lock().unwrap().len(), 1);

        let (replayed, replay_receipt) = QueryReadReceipt::capture(workspace.analyzer(), || {
            workspace
                .replay_ownership_procedure_handle(
                    &acquired.handle,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
        });
        assert_eq!(
            replayed.available_value().unwrap().as_ref().unwrap(),
            &acquired.handle
        );
        assert_eq!(replay_receipt.digest(), acquire_receipt.digest());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15503: unpinned mid-fill live snapshot swap discards mixed-view attempt and retries cleanly"
    )]
    fn ownership_unpinned_mid_fill_live_publication_retries_without_mixed_view() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use crate::analyzer::semantic_model::ActiveSemanticModelSnapshot;
        use std::sync::atomic::Ordering;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let overlay_one = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let overlay_two = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let snap_one = ActiveSemanticModelSnapshot::for_test_with_overlay(overlay_one);
        let snap_two = ActiveSemanticModelSnapshot::for_test_with_overlay(overlay_two);
        let caches = workspace.analyzer().snapshot_caches().unwrap();
        caches.publish_semantic_model_snapshot_for_test(&snap_one);

        let cancellation = CancellationToken::new();
        let _unpinned = AnalyzerQueryScope::new_unpinned_for_test(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let marker_m1 = ReadKey::Configuration(StableDigest::sha256("attempt-0-m1"));
        let marker_m2 = ReadKey::Configuration(StableDigest::sha256("attempt-1-m2"));
        let marker_m1_hook = marker_m1.clone();
        let marker_m2_hook = marker_m2.clone();
        let snap_two_hook = Arc::clone(&snap_two);
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::CandidateAlternate,
            parts,
            candidates,
            census,
            None,
            None,
        )
        .with_on_target(Box::new(move |attempt, analyzer| {
            if attempt == 0 {
                analyzer.record_read(marker_m1_hook.clone());
                analyzer
                    .snapshot_caches()
                    .unwrap()
                    .publish_semantic_model_snapshot_for_test(&snap_two_hook);
            } else {
                analyzer.record_read(marker_m2_hook.clone());
            }
        }));

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (acquired, reads) =
            crate::analyzer::i_analyzer::capture_query_reads(workspace.analyzer(), || {
                acquire_owned_procedure(
                    &workspace,
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    &factory,
                )
                .unwrap()
                .available_value()
                .unwrap()
                .clone()
            });
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 2);
        assert_eq!(factory.file_base_calls.load(Ordering::SeqCst), 2);
        assert!(reads.keys().contains(&marker_m2));
        assert!(
            !reads.keys().contains(&marker_m1),
            "discarded mixed-view attempt must not leak M1 reads into M2: {:?}",
            reads.keys()
        );
        assert_eq!(query.ownership_procedures.lock().unwrap().len(), 1);

        let replayed = workspace
            .replay_ownership_procedure_handle(
                &acquired.handle,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert_eq!(
            replayed.available_value().unwrap().as_ref().unwrap(),
            &acquired.handle
        );
    }

    #[test]
    fn executable_stale_own_candidate_retries_and_reports_distinct_stop_reason() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use std::sync::atomic::Ordering;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let cancellation = CancellationToken::new();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();

        // `ReadKey::Configuration` fails live receipt verification, simulating
        // an executable acquisition whose own candidate receipt cannot be verified.
        let unverifiable = ReadKey::Configuration(StableDigest::sha256("stale-own-candidate"));
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts,
            candidates,
            census,
            Some(unverifiable),
            None,
        );
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (outcome, receipt) = QueryReadReceipt::capture(workspace.analyzer(), || {
            acquire_owned_procedure(
                &workspace,
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
                &factory,
            )
            .unwrap()
        });
        assert!(matches!(
            outcome,
            SemanticOutcome::Unknown { partial: None, .. }
        ));
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 3);
        assert!(query.ownership_procedures.lock().unwrap().is_empty());
        assert!(
            receipt.incomplete_reasons().iter().any(|reason| matches!(
                reason.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ExecutableAcquisitionInputsChangedDuringReceiptVerification),
                    ..
                }
            )),
            "expected distinct receipt-verification stop reason, got {:?}",
            receipt.incomplete_reasons()
        );
        assert!(
            !receipt.incomplete_reasons().iter().any(|reason| matches!(
                reason.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::SemanticModelViewShiftedDuringUnpinnedOwnershipAcquisition),
                    ..
                }
            )),
            "stale own candidate must not reuse the view-shift stop reason: {:?}",
            receipt.incomplete_reasons()
        );
    }

    #[test]
    fn executable_stale_winner_at_arbitration_step_is_replaced_by_fresh_candidate() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use std::sync::atomic::Ordering;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let cancellation = CancellationToken::new();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let model_view = current_ownership_model_view_key(workspace.analyzer()).unwrap();

        let fresh_marker = ReadKey::PathAbsent {
            language: crate::analyzer::Language::TypeScript,
            rel_path: "arbitration-fresh.ts".into(),
        };
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts.clone(),
            candidates.clone(),
            census,
            Some(fresh_marker.clone()),
            None,
        );

        // Pre-build a distinct stale executable handle to inject right after
        // step 2's quick check sees None and right before step 4 locks the map.
        let stale_artifact = Arc::new(
            crate::analyzer::semantic::SemanticArtifact::try_executable_projection(
                base.artifact().clone(),
                parts,
                &mut crate::analyzer::semantic::SemanticBudget::default(),
                &cancellation,
            )
            .unwrap(),
        );
        let stale_handle = stale_artifact
            .executable_alternate_handle(base.id())
            .unwrap();
        let (_, stale_receipt) = QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
            workspace
                .analyzer()
                .record_read(ReadKey::Configuration(StableDigest::sha256(
                    "stale-arbitration-winner",
                )));
        });
        let stale_entry = Arc::new(QueryOwnershipProcedure {
            selected: SelectedProcedureHandle {
                handle: stale_handle.clone(),
                side: CandidateProcedureSide::Alternate,
                refusals: Vec::new(),
            },
            receipt: stale_receipt,
            non_authorizing_observations: Vec::new(),
            _charge: Arc::new(
                brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                    workspace.retention_budget(),
                    1,
                ),
            ),
        });
        let proc_key = OwnershipProcedureMemoKey {
            procedure: factory.memo_key(&base),
            model_view,
        };
        let query_hook = Arc::clone(&query);
        let proc_key_hook = proc_key.clone();
        let stale_entry_hook = Arc::clone(&stale_entry);
        on_before_ownership_arbitration_lock(move || {
            query_hook
                .ownership_procedures
                .lock()
                .unwrap()
                .insert(proc_key_hook, stale_entry_hook);
        });

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (outcome, reads) =
            crate::analyzer::i_analyzer::capture_query_reads(workspace.analyzer(), || {
                acquire_owned_procedure(
                    &workspace,
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    &factory,
                )
                .unwrap()
            });
        let selected = outcome
            .available_value()
            .expect("fresh candidate must replace stale arbitration winner")
            .clone();
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 1);
        assert_ne!(
            selected.handle, stale_handle,
            "step-4 arbitration must reject stale winner and return fresh candidate"
        );
        assert!(reads.keys().contains(&fresh_marker));
        let stored = query
            .ownership_procedures
            .lock()
            .unwrap()
            .get(&proc_key)
            .cloned()
            .expect("fresh entry stored");
        assert!(!Arc::ptr_eq(&stored, &stale_entry));
        assert_eq!(stored.selected.handle, selected.handle);
    }

    #[test]
    fn executable_candidate_that_turns_stale_during_arbitration_is_not_published() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use std::sync::atomic::Ordering;

        let (fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let cancellation = CancellationToken::new();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let model_view = current_ownership_model_view_key(workspace.analyzer()).unwrap();

        let created_path = fixture.root().join("arbitration-turns-stale.ts");
        let attempt_zero_marker = ReadKey::PathAbsent {
            language: crate::analyzer::Language::TypeScript,
            rel_path: "arbitration-turns-stale.ts".into(),
        };
        let attempt_one_marker = ReadKey::PathAbsent {
            language: crate::analyzer::Language::TypeScript,
            rel_path: "arbitration-retry-clean.ts".into(),
        };
        let attempt_zero_hook = attempt_zero_marker.clone();
        let attempt_one_hook = attempt_one_marker.clone();
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts.clone(),
            candidates.clone(),
            census,
            None,
            None,
        )
        .with_on_target(Box::new(move |attempt, analyzer| {
            if attempt == 0 {
                analyzer.record_read(attempt_zero_hook.clone());
            } else {
                analyzer.record_read(attempt_one_hook.clone());
            }
        }));

        // Inject a stale winner AND materialize `arbitration-turns-stale.ts` on
        // disk right before step 4 so BOTH the competing winner AND our attempt-0
        // candidate are stale by the time step 4 finishes checking the winner.
        let stale_artifact = Arc::new(
            crate::analyzer::semantic::SemanticArtifact::try_executable_projection(
                base.artifact().clone(),
                parts,
                &mut crate::analyzer::semantic::SemanticBudget::default(),
                &cancellation,
            )
            .unwrap(),
        );
        let stale_handle = stale_artifact
            .executable_alternate_handle(base.id())
            .unwrap();
        let (_, stale_receipt) = QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
            workspace
                .analyzer()
                .record_read(ReadKey::Configuration(StableDigest::sha256(
                    "stale-winner-during-shift",
                )));
        });
        let stale_entry = Arc::new(QueryOwnershipProcedure {
            selected: SelectedProcedureHandle {
                handle: stale_handle.clone(),
                side: CandidateProcedureSide::Alternate,
                refusals: Vec::new(),
            },
            receipt: stale_receipt,
            non_authorizing_observations: Vec::new(),
            _charge: Arc::new(
                brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                    workspace.retention_budget(),
                    1,
                ),
            ),
        });
        let proc_key = OwnershipProcedureMemoKey {
            procedure: factory.memo_key(&base),
            model_view,
        };
        let query_hook = Arc::clone(&query);
        let proc_key_hook = proc_key.clone();
        let stale_entry_hook = Arc::clone(&stale_entry);
        let created_path_hook = created_path.clone();
        on_before_ownership_arbitration_lock(move || {
            query_hook
                .ownership_procedures
                .lock()
                .unwrap()
                .insert(proc_key_hook, stale_entry_hook);
            std::fs::write(&created_path_hook, "export const x = 1;\n").unwrap();
        });

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (outcome, reads) =
            crate::analyzer::i_analyzer::capture_query_reads(workspace.analyzer(), || {
                acquire_owned_procedure(
                    &workspace,
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    &factory,
                )
                .unwrap()
            });
        let selected = outcome
            .available_value()
            .expect("retry after stale arbitration candidate must complete")
            .clone();
        assert_eq!(
            factory.target_calls.load(Ordering::SeqCst),
            2,
            "attempt 0 must not publish after turning stale during arbitration; attempt 1 rebuilds cleanly"
        );
        assert_ne!(selected.handle, stale_handle);
        assert!(reads.keys().contains(&attempt_one_marker));
        assert!(
            !reads.keys().contains(&attempt_zero_marker),
            "stale attempt-0 candidate must not leak its reads into attempt 1"
        );
        let stored = query
            .ownership_procedures
            .lock()
            .unwrap()
            .get(&proc_key)
            .cloned()
            .expect("attempt-1 entry published");
        assert_eq!(stored.selected.handle, selected.handle);
    }

    #[test]
    fn executable_cancellation_never_evicts_valid_memo_entries() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use std::sync::atomic::Ordering;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let live_cancel = CancellationToken::new();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let model_view = current_ownership_model_view_key(workspace.analyzer()).unwrap();

        let marker = ReadKey::PathAbsent {
            language: crate::analyzer::Language::TypeScript,
            rel_path: "cancel-preserve-entry.ts".into(),
        };
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts,
            candidates,
            census,
            Some(marker),
            None,
        );
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let acquired = acquire_owned_procedure(
            &workspace,
            &base,
            &mut SemanticRequest::new(&mut budget, &live_cancel),
            &factory,
        )
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 1);

        let proc_key = OwnershipProcedureMemoKey {
            procedure: factory.memo_key(&base),
            model_view,
        };
        let file_key = OwnershipFileMemoKey {
            file: base.artifact().materialization_id(),
            model_view,
        };
        let proc_entry_before = query
            .ownership_procedures
            .lock()
            .unwrap()
            .get(&proc_key)
            .cloned()
            .expect("proc entry populated");
        let file_entry_before = query
            .ownership_files
            .lock()
            .unwrap()
            .get(&file_key)
            .unwrap()
            .value
            .lock()
            .unwrap()
            .clone()
            .expect("file entry populated");

        // 1. Cancelled replay_acquired_procedure returns Cancelled and preserves proc entry.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let replay_outcome = replay_acquired_procedure(
            &workspace,
            &acquired.handle,
            &mut SemanticRequest::new(&mut budget, &cancelled),
        )
        .unwrap();
        assert!(matches!(replay_outcome, SemanticOutcome::Cancelled { .. }));
        let proc_after_replay = query
            .ownership_procedures
            .lock()
            .unwrap()
            .get(&proc_key)
            .cloned()
            .expect("cancelled replay must not evict proc entry");
        assert!(Arc::ptr_eq(&proc_entry_before, &proc_after_replay));

        // 2. Cancelled acquire_owned_procedure returns Cancelled and preserves both memos.
        let acquire_outcome = acquire_owned_procedure(
            &workspace,
            &base,
            &mut SemanticRequest::new(&mut budget, &cancelled),
            &factory,
        )
        .unwrap();
        assert!(matches!(acquire_outcome, SemanticOutcome::Cancelled { .. }));
        let proc_after_acquire = query
            .ownership_procedures
            .lock()
            .unwrap()
            .get(&proc_key)
            .cloned()
            .expect("cancelled acquire must not evict proc entry");
        assert!(Arc::ptr_eq(&proc_entry_before, &proc_after_acquire));

        // 3. Remove proc entry so acquire reaches ownership_files hit under outer
        //    query cancellation; file slot must remain intact.
        query.ownership_procedures.lock().unwrap().remove(&proc_key);
        let outer_cancel = CancellationToken::new();
        outer_cancel.cancel();
        {
            let _cancel_scope =
                AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &outer_cancel);
            let file_hit_outcome = acquire_owned_procedure(
                &workspace,
                &base,
                &mut SemanticRequest::new(&mut budget, &live_cancel),
                &factory,
            )
            .unwrap();
            assert!(matches!(
                file_hit_outcome,
                SemanticOutcome::Cancelled { .. }
            ));
        }
        let file_after_cancel = query
            .ownership_files
            .lock()
            .unwrap()
            .get(&file_key)
            .unwrap()
            .value
            .lock()
            .unwrap()
            .clone()
            .expect("cancelled file-slot verify must not evict file entry");
        assert!(Arc::ptr_eq(&file_entry_before, &file_after_cancel));
        assert_eq!(factory.file_base_calls.load(Ordering::SeqCst), 1);

        // 4. Subsequent live acquire still hits the preserved file slot cleanly.
        let recovered = acquire_owned_procedure(
            &workspace,
            &base,
            &mut SemanticRequest::new(&mut budget, &live_cancel),
            &factory,
        )
        .unwrap();
        assert!(matches!(recovered, SemanticOutcome::Complete { .. }));
        assert_eq!(factory.file_base_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn selected_procedures_uses_allocation_identity_when_two_entries_share_a_handle() {
        let (_fixture, workspace, base, _parts, _candidates, _census) =
            ownership_memo_test_fixture();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let model_view = current_ownership_model_view_key(workspace.analyzer()).unwrap();
        let key = SelectedProcedureMemoKey {
            procedure: base.base_interpretation().durable_key(),
            model_view,
        };

        let (_, stale_receipt) = QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
            workspace
                .analyzer()
                .record_read(ReadKey::Configuration(StableDigest::sha256(
                    "stale-selected-entry",
                )));
        });
        let (_, fresh_receipt) = QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
            workspace.analyzer().record_read(ReadKey::PathAbsent {
                language: crate::analyzer::Language::TypeScript,
                rel_path: "fresh-selected-entry.ts".into(),
            });
        });

        let entry_a = Arc::new(QuerySelectedProcedure {
            handle: base.base_interpretation(),
            side: CandidateProcedureSide::Base,
            refusals: Vec::new(),
            answers: Vec::new(),
            receipt: stale_receipt,
            digest: [1; 32],
            status: CandidateSelectionStatus::Complete,
        });
        let entry_b = Arc::new(QuerySelectedProcedure {
            handle: base.base_interpretation(),
            side: CandidateProcedureSide::Base,
            refusals: Vec::new(),
            answers: Vec::new(),
            receipt: fresh_receipt,
            digest: [2; 32],
            status: CandidateSelectionStatus::Complete,
        });
        // Both entries share the exact same ProcedureHandle value, so handle
        // equality alone cannot distinguish them, whereas Arc::ptr_eq does.
        assert_eq!(entry_a.handle, entry_b.handle);
        assert!(!Arc::ptr_eq(&entry_a, &entry_b));

        {
            let mut map = query.selected_procedures.lock().unwrap();
            map.insert(key.clone(), Arc::clone(&entry_a));
            // Simulate another thread replacing entry_a with entry_b while an
            // earlier caller verified entry_a as stale.
            map.insert(key.clone(), Arc::clone(&entry_b));
            if map
                .get(&key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &entry_a))
            {
                map.remove(&key);
            }
            let retained = map
                .get(&key)
                .expect("Arc::ptr_eq guard must not evict newer entry_b sharing the same handle");
            assert!(Arc::ptr_eq(retained, &entry_b));
        }

        // Verify that cancelled verification inside candidate_procedure_decision
        // never evicts entry_b either.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let file = ProjectFile::new(
            workspace.analyzer().project().root().to_path_buf(),
            base.artifact().key().path().as_path(),
        );
        let prepared = crate::analyzer::semantic::StoredCandidateMacroArtifact {
            artifact: Arc::clone(base.artifact()),
        };
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        let token = brokk_bifrost_core::analyzer::query_token::QueryScope::token(&scope);
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
            .expect("grammar loads");
        let source = "class A {}\n";
        let tree = parser.parse(source, None).expect("parsed");
        let syntax = brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree::new(
            brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource::Exact(Arc::from(
                source,
            )),
            tree,
            vec![0],
            crate::analyzer::LanguageDialect::Standard(crate::analyzer::Language::TypeScript),
            brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin::Disk,
        );
        let decision = with_verify_selected_procedure_receipts(true, || {
            candidate_procedure_decision(
                &prepared,
                &base,
                crate::analyzer::languages::CandidateMacroAdmissionRequest {
                    analyzer: workspace.analyzer(),
                    token,
                    file: &file,
                    head: base.artifact().key(),
                    procedure: base.id(),
                    candidates: &[],
                    syntax: &syntax,
                    cancellation: &cancelled,
                },
                &mut SemanticRequest::new(&mut budget, &cancelled),
            )
            .unwrap()
        });
        assert!(matches!(
            decision.status,
            CandidateSelectionStatus::Cancelled
        ));
        let retained = query
            .selected_procedures
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .expect("cancelled verify must preserve entry_b");
        assert!(Arc::ptr_eq(&retained, &entry_b));
    }

    #[test]
    fn executable_pinned_memo_survives_unrelated_global_epoch_bump_with_verification_on() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use crate::analyzer::semantic_model::ActiveSemanticModelSnapshot;
        use std::sync::atomic::Ordering;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let overlay = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let pinned_snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(overlay);
        let cancellation = CancellationToken::new();
        let _scope = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            crate::analyzer::semantic_model::SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(pinned_snapshot),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            ),
        );
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let marker = ReadKey::PathAbsent {
            language: crate::analyzer::Language::TypeScript,
            rel_path: "exec-pinned-survives-epoch.ts".into(),
        };
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts,
            candidates,
            census,
            Some(marker),
            None,
        )
        .with_on_target(Box::new(|_, _| {
            brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
        }));
        assert!(factory.verifies_memo_receipts());

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (acquired, acquire_receipt) = QueryReadReceipt::capture(workspace.analyzer(), || {
            acquire_owned_procedure(
                &workspace,
                &base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
                &factory,
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone()
        });
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 1);
        assert_eq!(query.ownership_files.lock().unwrap().len(), 1);
        assert_eq!(query.ownership_procedures.lock().unwrap().len(), 1);

        // Second acquire hits the memo with verification on (zero extra builds).
        let second = acquire_owned_procedure(
            &workspace,
            &base,
            &mut SemanticRequest::new(&mut budget, &cancellation),
            &factory,
        )
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 1);
        assert_eq!(second.handle, acquired.handle);

        // Exact replay verifies and replays identically.
        let (replayed, replay_receipt) = QueryReadReceipt::capture(workspace.analyzer(), || {
            workspace
                .executable_procedure_handle(
                    &acquired.handle,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
        });
        assert_eq!(replayed.available_value().unwrap().handle, acquired.handle);
        assert_eq!(replay_receipt.digest(), acquire_receipt.digest());
    }

    #[test]
    fn executable_unpinned_mid_fill_swap_retries_from_view_shift_not_verification() {
        use crate::analyzer::semantic::ProcedureInterpretation;
        use crate::analyzer::semantic_model::ActiveSemanticModelSnapshot;
        use std::sync::atomic::Ordering;

        let (_fixture, workspace, base, parts, candidates, census) = ownership_memo_test_fixture();
        let _lang = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let overlay_one = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let overlay_two = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let snap_one = ActiveSemanticModelSnapshot::for_test_with_overlay(overlay_one);
        let snap_two = ActiveSemanticModelSnapshot::for_test_with_overlay(overlay_two);
        let caches = workspace.analyzer().snapshot_caches().unwrap();
        caches.publish_semantic_model_snapshot_for_test(&snap_one);

        let cancellation = CancellationToken::new();
        let _unpinned = AnalyzerQueryScope::new_unpinned_for_test(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let marker_m1 = ReadKey::PathAbsent {
            language: crate::analyzer::Language::TypeScript,
            rel_path: "exec-attempt-0-m1.ts".into(),
        };
        let marker_m2 = ReadKey::PathAbsent {
            language: crate::analyzer::Language::TypeScript,
            rel_path: "exec-attempt-1-m2.ts".into(),
        };
        // Prove attempt 0's marker verifies true on its own, so target_calls == 2
        // below cannot be explained by a verification failure.
        let (_, m1_only_receipt) = QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
            workspace.analyzer().record_read(marker_m1.clone());
        });
        assert!(
            crate::analyzer::derivation_host::verify_query_receipt_for_test(
                Some(&workspace),
                workspace.analyzer(),
                &m1_only_receipt,
                &cancellation,
            ),
            "attempt-0 marker must be verifiable so retry is strictly due to view shift"
        );

        let marker_m1_hook = marker_m1.clone();
        let marker_m2_hook = marker_m2.clone();
        let snap_two_hook = Arc::clone(&snap_two);
        let factory = TestOwnershipFactory::new(
            ProcedureInterpretation::ExecutableAlternate,
            parts,
            candidates,
            census,
            None,
            None,
        )
        .with_on_target(Box::new(move |attempt, analyzer| {
            if attempt == 0 {
                analyzer.record_read(marker_m1_hook.clone());
                analyzer
                    .snapshot_caches()
                    .unwrap()
                    .publish_semantic_model_snapshot_for_test(&snap_two_hook);
            } else {
                analyzer.record_read(marker_m2_hook.clone());
            }
        }));
        assert!(factory.verifies_memo_receipts());

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (acquired, reads) =
            crate::analyzer::i_analyzer::capture_query_reads(workspace.analyzer(), || {
                acquire_owned_procedure(
                    &workspace,
                    &base,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    &factory,
                )
                .unwrap()
                .available_value()
                .unwrap()
                .clone()
            });
        assert_eq!(factory.target_calls.load(Ordering::SeqCst), 2);
        assert_eq!(factory.file_base_calls.load(Ordering::SeqCst), 2);
        assert!(reads.keys().contains(&marker_m2));
        assert!(!reads.keys().contains(&marker_m1));
        assert_eq!(query.ownership_procedures.lock().unwrap().len(), 1);

        let replayed = workspace
            .executable_procedure_handle(
                &acquired.handle,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert_eq!(replayed.available_value().unwrap().handle, acquired.handle);
    }

    fn selected_procedure_memo_test_fixture() -> (
        crate::inline_project::BuiltInlineTestProject,
        crate::analyzer::WorkspaceAnalyzer,
        ProcedureHandle,
        crate::analyzer::semantic::StoredCandidateMacroArtifact,
        crate::analyzer::semantic::CallSiteId,
    ) {
        let (fixture, workspace, base, parts, candidates, _) = ownership_memo_test_fixture();
        let call_site = candidates[0].base_call;
        let cancellation = CancellationToken::new();
        let projected = Arc::new(
            crate::analyzer::semantic::SemanticArtifact::try_ownership_projection(
                base.artifact().clone(),
                parts,
                candidates,
                &mut crate::analyzer::semantic::SemanticBudget::default(),
                &cancellation,
            )
            .unwrap(),
        );
        let prepared = crate::analyzer::semantic::StoredCandidateMacroArtifact {
            artifact: projected,
        };
        (fixture, workspace, base, prepared, call_site)
    }

    fn test_candidate_admission_result(
        analyzer: &dyn IAnalyzer,
        call_site: crate::analyzer::semantic::CallSiteId,
        admit_alternate: bool,
        marker: Option<ReadKey>,
        incomplete: &[QueryReadIncomplete],
        digest_byte: u8,
    ) -> ((CandidateAdmission, [u8; 32]), QueryReadReceipt) {
        use crate::analyzer::languages::{
            CandidateMacroAdmissionAnswer, CandidateMacroDecision, CandidateMacroRefusal,
        };
        let (admission, receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
            if let Some(marker) = marker {
                analyzer.record_read(marker);
            }
            for reason in incomplete {
                analyzer.record_query_incomplete(reason.clone());
            }
            let (_, answer_reads) = QueryReadReceipt::capture_deferred(analyzer, || ());
            let (side, decision) = if admit_alternate {
                (
                    CandidateProcedureSide::Alternate,
                    CandidateMacroDecision::Admitted {
                        package_identity_digest: [digest_byte; 32],
                    },
                )
            } else {
                (
                    CandidateProcedureSide::Base,
                    CandidateMacroDecision::Refused(CandidateMacroRefusal::UnsupportedLanguage),
                )
            };
            Ok((
                side,
                vec![CandidateMacroAdmissionAnswer::new(
                    call_site,
                    decision,
                    answer_reads,
                )],
            ))
        });
        ((admission, [digest_byte; 32]), receipt)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15557: pending overlays whose macro admission reads zero models must bypass selected_procedures"
    )]
    fn selected_procedures_pending_overlay_with_zero_model_reads_bypasses_memo() {
        let (_fixture, workspace, base, prepared, call_site) =
            selected_procedure_memo_test_fixture();
        let cancellation = CancellationToken::new();
        let _root = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let _pending = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            crate::analyzer::semantic_model::SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    None,
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Pending {
                        stage:
                            crate::analyzer::semantic_model::SemanticModelWarmStage::ActivatingInstalledPacks,
                        pending_acquisitions: Vec::new(),
                        shipped_pack_acquisition: None,
                    },
                ),
            ),
        );
        assert_eq!(current_ownership_model_view_key(workspace.analyzer()), None);

        let mut calls = 0usize;
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let first = candidate_procedure_decision_with_admitter(
            &prepared,
            &base,
            workspace.analyzer(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
            || {
                calls += 1;
                test_candidate_admission_result(workspace.analyzer(), call_site, true, None, &[], 1)
            },
        )
        .unwrap();
        let second = candidate_procedure_decision_with_admitter(
            &prepared,
            &base,
            workspace.analyzer(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
            || {
                calls += 1;
                test_candidate_admission_result(
                    workspace.analyzer(),
                    call_site,
                    false,
                    None,
                    &[],
                    2,
                )
            },
        )
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(first.side, CandidateProcedureSide::Alternate);
        assert_eq!(second.side, CandidateProcedureSide::Base);
        assert!(query.selected_procedures.lock().unwrap().is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15557: bare incompatible overlays must isolate selected_procedures entries and receipts"
    )]
    fn selected_procedures_bare_incompatible_overlay_isolates_views() {
        let (_fixture, workspace, base, prepared, call_site) =
            selected_procedure_memo_test_fixture();
        let overlay_one = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let overlay_two = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        assert_ne!(
            overlay_one.overlay_identity(),
            overlay_two.overlay_identity()
        );

        let marker_one = ReadKey::Configuration(StableDigest::sha256("sel-overlay-one"));
        let marker_two = ReadKey::Configuration(StableDigest::sha256("sel-overlay-two"));
        let cancellation = CancellationToken::new();
        let snapshot_one =
            crate::analyzer::semantic_model::ActiveSemanticModelSnapshot::for_test_with_overlay(
                Arc::clone(&overlay_one),
            );
        let snapshot_two =
            crate::analyzer::semantic_model::ActiveSemanticModelSnapshot::for_test_with_overlay(
                Arc::clone(&overlay_two),
            );
        let _outer = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            crate::analyzer::semantic_model::SemanticModelInput::Activation(
                crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                    Some(snapshot_one),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                ),
            ),
        );
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let mut outer_calls = 0usize;
        let (outer_first, outer_reads) =
            crate::analyzer::i_analyzer::capture_query_reads(workspace.analyzer(), || {
                candidate_procedure_decision_with_admitter(
                    &prepared,
                    &base,
                    workspace.analyzer(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    || {
                        outer_calls += 1;
                        test_candidate_admission_result(
                            workspace.analyzer(),
                            call_site,
                            true,
                            Some(marker_one.clone()),
                            &[],
                            1,
                        )
                    },
                )
                .unwrap()
            });
        assert_eq!(outer_calls, 1);
        assert_eq!(outer_first.side, CandidateProcedureSide::Alternate);
        assert!(outer_reads.keys().contains(&marker_one));
        assert!(!outer_reads.keys().contains(&marker_two));

        {
            let _inner = AnalyzerQueryScope::with_semantic_model_input(
                workspace.analyzer(),
                crate::analyzer::semantic_model::SemanticModelInput::Activation(
                    crate::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                        Some(snapshot_two),
                        crate::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
                    ),
                ),
            );
            let mut inner_calls = 0usize;
            let (inner_first, inner_reads) =
                crate::analyzer::i_analyzer::capture_query_reads(workspace.analyzer(), || {
                    candidate_procedure_decision_with_admitter(
                        &prepared,
                        &base,
                        workspace.analyzer(),
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                        || {
                            inner_calls += 1;
                            test_candidate_admission_result(
                                workspace.analyzer(),
                                call_site,
                                false,
                                Some(marker_two.clone()),
                                &[],
                                2,
                            )
                        },
                    )
                    .unwrap()
                });
            assert_eq!(inner_calls, 1);
            assert_eq!(inner_first.side, CandidateProcedureSide::Base);
            assert!(inner_reads.keys().contains(&marker_two));
            assert!(!inner_reads.keys().contains(&marker_one));
            assert_eq!(query.selected_procedures.lock().unwrap().len(), 2);
        }

        // Returning to outer overlay hits outer memo cleanly without re-running admission.
        let (outer_hit, outer_hit_reads) =
            crate::analyzer::i_analyzer::capture_query_reads(workspace.analyzer(), || {
                candidate_procedure_decision_with_admitter(
                    &prepared,
                    &base,
                    workspace.analyzer(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    || panic!("outer selected_procedures entry must be a warm hit"),
                )
                .unwrap()
            });
        assert_eq!(outer_hit.side, CandidateProcedureSide::Alternate);
        assert!(outer_hit_reads.keys().contains(&marker_one));
        assert!(!outer_hit_reads.keys().contains(&marker_two));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15557: concurrent selected_procedures fill must publish first-insert-wins without loser receipt pollution"
    )]
    fn selected_procedures_concurrent_admission_first_insert_wins_without_loser_receipt_pollution()
    {
        let (_fixture, workspace, base, prepared, call_site) =
            selected_procedure_memo_test_fixture();
        let workspace = Arc::new(workspace);
        let cancellation = CancellationToken::new();
        let _root = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let marker_zero = ReadKey::Configuration(StableDigest::sha256("sel-concurrent-0"));
        let marker_one = ReadKey::Configuration(StableDigest::sha256("sel-concurrent-1"));

        let results: Vec<(
            CandidateProcedureSide,
            Vec<ReadKey>,
            crate::analyzer::read_ledger::ReadSetDigest,
        )> = std::thread::scope(|s| {
            let handles: Vec<_> = [
                (true, marker_zero.clone(), 10u8),
                (false, marker_one.clone(), 20u8),
            ]
            .into_iter()
            .map(|(admit_alternate, marker, digest_byte)| {
                let workspace = Arc::clone(&workspace);
                let base = base.clone();
                let prepared = &prepared;
                let query = Arc::clone(&query);
                let barrier = Arc::clone(&barrier);
                let cancellation = cancellation.clone();
                s.spawn(move || {
                    let _entered = query.enter();
                    let mut budget = crate::analyzer::semantic::SemanticBudget::default();
                    let (selected, receipt) =
                        QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                            candidate_procedure_decision_with_admitter(
                                prepared,
                                &base,
                                workspace.analyzer(),
                                &mut SemanticRequest::new(&mut budget, &cancellation),
                                || {
                                    barrier.wait();
                                    test_candidate_admission_result(
                                        workspace.analyzer(),
                                        call_site,
                                        admit_alternate,
                                        Some(marker.clone()),
                                        &[],
                                        digest_byte,
                                    )
                                },
                            )
                            .unwrap()
                        });
                    let (_, ledger) = crate::analyzer::i_analyzer::capture_query_reads(
                        workspace.analyzer(),
                        || {
                            receipt.replay(workspace.analyzer());
                        },
                    );
                    (selected.side, ledger.keys().to_vec(), receipt.digest())
                })
            })
            .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });

        assert_eq!(query.selected_procedures.lock().unwrap().len(), 1);
        assert_eq!(
            results[0].0, results[1].0,
            "both racing threads must adopt the exact winning side"
        );
        assert_eq!(
            results[0].2, results[1].2,
            "loser must replay only the winning receipt without loser read pollution"
        );
        let has_zero = results[0].1.contains(&marker_zero);
        let has_one = results[0].1.contains(&marker_one);
        assert!(
            has_zero ^ has_one,
            "exact winning marker must appear alone without loser pollution: {:?}",
            results[0].1
        );
        assert_eq!(results[1].1.contains(&marker_zero), has_zero);
        assert_eq!(results[1].1.contains(&marker_one), has_one);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15557: transient SemanticModelsPending during admission must never be published into selected_procedures"
    )]
    fn selected_procedures_semantic_models_pending_execution_dependent_never_publishes() {
        let (_fixture, workspace, base, prepared, call_site) =
            selected_procedure_memo_test_fixture();
        let cancellation = CancellationToken::new();
        let _root = AnalyzerQueryScope::new(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();

        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (first, first_receipt) = QueryReadReceipt::capture(workspace.analyzer(), || {
            candidate_procedure_decision_with_admitter(
                &prepared,
                &base,
                workspace.analyzer(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
                || {
                    test_candidate_admission_result(
                        workspace.analyzer(),
                        call_site,
                        false,
                        None,
                        &[QueryReadIncomplete::SemanticModelsPending],
                        1,
                    )
                },
            )
            .unwrap()
        });
        assert!(matches!(
            first.status,
            CandidateSelectionStatus::ExecutionDependent(
                QueryReadIncomplete::SemanticModelsPending
            )
        ));
        assert!(
            first_receipt
                .incomplete_reasons()
                .contains(&QueryReadIncomplete::SemanticModelsPending)
        );
        assert!(
            query.selected_procedures.lock().unwrap().is_empty(),
            "SemanticModelsPending alone must not publish into selected_procedures"
        );

        // Even when paired with another execution-dependent reason, SemanticModelsPending
        // must still block publication.
        let (second, _) = QueryReadReceipt::capture(workspace.analyzer(), || {
            candidate_procedure_decision_with_admitter(
                &prepared,
                &base,
                workspace.analyzer(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
                || {
                    test_candidate_admission_result(
                        workspace.analyzer(),
                        call_site,
                        false,
                        None,
                        &[
                            QueryReadIncomplete::InternalInvariant("transient"),
                            QueryReadIncomplete::SemanticModelsPending,
                        ],
                        2,
                    )
                },
            )
            .unwrap()
        });
        assert!(matches!(
            second.status,
            CandidateSelectionStatus::ExecutionDependent(_)
        ));
        assert!(
            query.selected_procedures.lock().unwrap().is_empty(),
            "combined SemanticModelsPending must not publish into selected_procedures"
        );

        // Once models settle, a subsequent call runs admission and publishes Complete.
        let third = candidate_procedure_decision_with_admitter(
            &prepared,
            &base,
            workspace.analyzer(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
            || test_candidate_admission_result(workspace.analyzer(), call_site, true, None, &[], 3),
        )
        .unwrap();
        assert!(matches!(third.status, CandidateSelectionStatus::Complete));
        assert_eq!(third.side, CandidateProcedureSide::Alternate);
        assert_eq!(query.selected_procedures.lock().unwrap().len(), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15557: unpinned mid-admission live snapshot swap discards mixed-view attempt and retries cleanly"
    )]
    fn selected_procedures_unpinned_mid_admission_live_swap_retries_without_mixed_view() {
        use crate::analyzer::semantic_model::ActiveSemanticModelSnapshot;

        let (_fixture, workspace, base, prepared, call_site) =
            selected_procedure_memo_test_fixture();
        let overlay_one = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let overlay_two = Arc::new(
            crate::analyzer::semantic_model::overlay::test_support::overlay(vec![], vec![]),
        );
        let snap_one = ActiveSemanticModelSnapshot::for_test_with_overlay(overlay_one);
        let snap_two = ActiveSemanticModelSnapshot::for_test_with_overlay(overlay_two);
        let caches = workspace.analyzer().snapshot_caches().unwrap();
        caches.publish_semantic_model_snapshot_for_test(&snap_one);

        let cancellation = CancellationToken::new();
        let _unpinned = AnalyzerQueryScope::new_unpinned_for_test(workspace.analyzer());
        let query = crate::analyzer::i_analyzer::candidate_overlay_query_context().unwrap();

        let marker_m1 = ReadKey::Configuration(StableDigest::sha256("sel-attempt-0-m1"));
        let marker_m2 = ReadKey::Configuration(StableDigest::sha256("sel-attempt-1-m2"));
        let mut attempts = 0usize;
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let (selected, reads) =
            crate::analyzer::i_analyzer::capture_query_reads(workspace.analyzer(), || {
                candidate_procedure_decision_with_admitter(
                    &prepared,
                    &base,
                    workspace.analyzer(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                    || {
                        let attempt = attempts;
                        attempts += 1;
                        if attempt == 0 {
                            let res = test_candidate_admission_result(
                                workspace.analyzer(),
                                call_site,
                                true,
                                Some(marker_m1.clone()),
                                &[],
                                1,
                            );
                            caches.publish_semantic_model_snapshot_for_test(&snap_two);
                            res
                        } else {
                            test_candidate_admission_result(
                                workspace.analyzer(),
                                call_site,
                                false,
                                Some(marker_m2.clone()),
                                &[],
                                2,
                            )
                        }
                    },
                )
                .unwrap()
            });
        assert_eq!(attempts, 2);
        assert_eq!(selected.side, CandidateProcedureSide::Base);
        assert!(reads.keys().contains(&marker_m2));
        assert!(
            !reads.keys().contains(&marker_m1),
            "discarded mixed-view admission must not leak M1 reads into M2: {:?}",
            reads.keys()
        );
        assert_eq!(query.selected_procedures.lock().unwrap().len(), 1);
    }
}

#[cfg(test)]
mod decode_reservation_unwind_tests {
    use super::DecodeReservationGuard;
    use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryReservation};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9440: unwinding SQLite publication leaked its adopted execution reservation"
    )]
    fn adopted_decode_reservation_is_released_on_unwind() {
        let memory = ExecutionMemoryBudget::new(4096, None);
        let budget = crate::analyzer::semantic::SemanticBudget::producer()
            .with_execution_memory(memory.clone());
        let mut reservation = MemoryReservation::new(memory.clone());
        reservation.reserve(4096).unwrap();
        budget.adopt_decode_reservation(reservation).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = DecodeReservationGuard(budget.clone());
            assert_eq!(memory.local_live_bytes(), 4096);
            panic!("injected publication failure");
        }));
        assert!(result.is_err());
        assert_eq!(memory.local_live_bytes(), 0);
    }
}
