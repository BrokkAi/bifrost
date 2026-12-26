//! Query-local selected native call targets for forward and reverse sites.
//! The parent alone materializes artifacts, projects semantics, and charges
//! scalar and execution work in its original call order.
//!
//! Rust owns selected readers and grammar handling. Framework callers use the
//! forward and reverse LanguageSupport capabilities. A single file runs inline
//! on the selected reader. Parallel answers return in request order.

use brokk_bifrost_analysis::analyzer::languages::ExternalCalleeFileEvidence;
use brokk_bifrost_analysis::analyzer::operation::{RustSelectedOperation, SelectedOperationExt};
use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;

use brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite;

use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;

use brokk_bifrost_resolution::resolution::local_identity::ResolutionIdentityTranslation;

use brokk_bifrost_analysis::analyzer::store::worker_transport::WorkerAnswer;

use brokk_bifrost_analysis::analyzer::operation::stage::ErasedWorkerAnswer;

use crate::analyzer::rust::native_points::RustDefinitionOperationFactory;
use crate::analyzer::semantic::ContentIdentity;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

use brokk_bifrost_analysis::analyzer::store::Result;

use brokk_bifrost_analysis::analyzer::store::StoreError;

use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;

use crate::analyzer::usages::call_relations::CallRelationWork;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallSite;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CompletedExpansion;

use brokk_bifrost_analysis::analyzer::usages::call_relations::PrefetchedCallFile;

use brokk_bifrost_analysis::analyzer::usages::call_relations::PrefetchedCallTargets;

use brokk_bifrost_analysis::analyzer::usages::call_relations::request_for_callee_range;

use crate::analyzer::usages::get_definition::rust::resolve_call_target_batch_in_operation;

use brokk_bifrost_analysis::analyzer::usages::get_definition::CallTargetLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::exact_call_reference_for_reverse_site;

use brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::hash::HashMap;
use std::sync::{Arc, Mutex};

/// One status per submitted reverse site, even for unsupported structural
/// shapes and deadline-shortened batches. No empty answer claims completeness.
enum PrefetchedSite {
    Resolved {
        callee: Range,
        outcome: Box<CallTargetLookupOutcome>,
        expansion: Option<Box<CompletedExpansion>>,
    },
    Unattempted,
}

struct CallerFileAnswer {
    source_identity: Option<ContentIdentity>,
    sites: Vec<PrefetchedSite>,
    work: CallRelationWork,
}

impl WorkerAnswer for CallerFileAnswer {
    fn translate(self, _: &impl ResolutionIdentityTranslation) -> Self {
        // CallTargetLookupOutcome is the checked native publication vocabulary:
        // CodeUnits, source ranges, strings and declaration-side evidence.
        // It has no operation-local identity or semantic artifact handle.
        // The selected forward producer captures forward_identity_digests
        // before its stage cleanup; projection here retains no such aliases.
        self
    }
}

pub(crate) fn prefetch_caller_files(
    workspace: &WorkspaceAnalyzer,
    sites: &[CallSite],
    cancellation: &CancellationToken,
    semantic_model_input: SemanticModelInput,
) -> Result<HashMap<ProjectFile, PrefetchedCallFile>> {
    let analyzer = workspace.analyzer();
    let mut files = Vec::<(ProjectFile, Vec<Range>)>::new();
    let mut by_file = HashMap::default();
    for site in sites
        .iter()
        .filter(|site| site.file.language() == Language::Rust)
    {
        let next = files.len();
        let index = *by_file.entry(site.file.clone()).or_insert_with(|| {
            files.push((site.file.clone(), Vec::new()));
            next
        });
        files[index].1.push(site.range);
    }
    let answers = prefetch_file_groups(
        workspace,
        &files,
        cancellation,
        semantic_model_input,
        |factory, operation, file, ranges| {
            let mut answer = CallerFileAnswer {
                source_identity: None,
                sites: ranges.iter().map(|_| PrefetchedSite::Unattempted).collect(),
                work: CallRelationWork::default(),
            };
            if cancellation.soft_deadline_passed() || cancellation.is_cancelled() {
                return Ok(answer);
            }
            // This reads an exact source snapshot, not a semantic
            // artifact; it admits no file on the execution ledger.
            let Some(source) = workspace
                .current_program_semantics_artifact_source(file, usize::MAX)
                .and_then(|outcome| outcome.held_or_refused())
                .map_err(|error| StoreError::new(error.to_string()))?
            else {
                return Ok(answer);
            };
            let (_, source) = source.into_parts();
            let Some(tree) = parse_tree_for_language(file, Language::Rust, &source) else {
                return Ok(answer);
            };
            let mut references = Vec::new();
            let mut indices = HashMap::default();
            let keys = ranges
                .iter()
                .map(|range| {
                    let callee =
                        exact_call_reference_for_reverse_site(&tree, Language::Rust, range)?;
                    let next = references.len();
                    let index = *indices
                        .entry((callee.start_byte, callee.end_byte))
                        .or_insert_with(|| {
                            references.push(callee);
                            next
                        });
                    Some((callee, index))
                })
                .collect::<Vec<_>>();
            answer.source_identity = Some(ContentIdentity::hash_bytes(source.as_bytes()));
            answer.work = CallRelationWork {
                scanned_files: 1,
                scanned_source_bytes: source.len(),
                examined_candidates: 1,
            };
            let requests = references
                .iter()
                .map(|range| request_for_callee_range(file, *range))
                .collect();
            let outcomes = resolve_call_target_batch_in_operation(
                analyzer,
                requests,
                file.clone(),
                Arc::clone(&source),
                cancellation,
                factory,
                operation,
            );
            if !cancellation.is_cancelled() {
                for (site, key) in answer.sites.iter_mut().zip(keys) {
                    if let Some((callee, index)) = key
                        && let Some(outcome) = outcomes.get(index)
                        && outcome.outcome.status != DefinitionLookupStatus::Cancelled
                    {
                        let expansion = if matches!(
                            outcome.outcome.status,
                            DefinitionLookupStatus::NoDefinition
                                | DefinitionLookupStatus::UnresolvableImportBoundary
                        ) && let Some(text) =
                            outcome.outcome.resolved_reference_target()
                        {
                            let file_evidence = ExternalCalleeFileEvidence::default();
                            let external_site = ExternalCalleeSite {
                                source: &source,
                                tree: &tree,
                                callee_start_byte: callee.start_byte,
                                file_evidence: &file_evidence,
                            };

                            use crate::analyzer::rust::std_types::RustProofAttempt;

                            use crate::analyzer::rust::std_types::completed_proof;
                            let attempt = completed_proof(analyzer, Some(cancellation), || {
                                crate::analyzer::rust::expand_rust_imported_external_callee_attempt_with_operation(
                                                    analyzer, file, text, Some(&external_site), factory, &mut *operation,
                                                ).into_value()
                            });
                            match attempt {
                                RustProofAttempt::Complete(answer) => Some(answer.map(|answer| {
                                    (
                                        answer
                                            .exact_external_call
                                            .expect("Rust expansion proves its callable"),
                                        answer
                                            .external_callee_identity
                                            .expect("Rust expansion proves its identity"),
                                    )
                                })),
                                RustProofAttempt::Incomplete { reason, .. } => {
                                    if brokk_bifrost_core::profiling::enabled() {
                                        brokk_bifrost_core::profiling::note(format!(
                                            "taint.compose.callers.prefetch expansion_incomplete file={file} callee={callee:?} reason={reason}"
                                        ));
                                    }
                                    None
                                }
                            }
                        } else {
                            None
                        };
                        *site = PrefetchedSite::Resolved {
                            callee,
                            outcome: Box::new(outcome.clone()),
                            expansion: expansion.map(Box::new),
                        };
                    }
                }
            }
            Ok(answer)
        },
    )?;
    let mut prefetched = HashMap::default();
    for (file, answer, _) in answers {
        let Some(source_identity) = answer.source_identity else {
            continue;
        };
        let mut outcomes = Vec::new();
        for site in answer.sites {
            if let PrefetchedSite::Resolved {
                callee,
                outcome,
                expansion,
            } = site
            {
                outcomes.push((
                    (callee.start_byte, callee.end_byte),
                    *outcome,
                    expansion.map(|answer| *answer),
                ));
            }
        }
        if brokk_bifrost_core::profiling::enabled() {
            brokk_bifrost_core::profiling::note(format!(
                "taint.compose.callers.prefetch file={file} sites={}",
                outcomes.len()
            ));
        }
        prefetched.insert(
            file,
            PrefetchedCallFile {
                source_identity,
                outcomes,
                work: answer.work,
                native_execution_delta: 0,
            },
        );
    }
    Ok(prefetched)
}

/// Capture reader authority and query dependencies once per independent file
/// worker. Both forward candidates and reverse confirmation use this scheduler.
fn capture_file_answer<A>(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    work: impl FnOnce() -> Result<A>,
) -> Result<A> {
    let (value, reads) = QueryReadReceipt::capture_deferred(analyzer, work);
    // Publish into the enclosing worker capture before native finalization:
    // finalization can discard an otherwise successful callback's payload.
    reads.replay(analyzer);
    value
}

fn guarded_file_work<T>(
    context: &CarriedContext,
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    cancellation: &CancellationToken,
    semantic_model_input: &SemanticModelInput,
    file: &ProjectFile,
    work: impl FnOnce() -> Result<T>,
) -> (Result<T>, QueryReadReceipt) {
    context.run(|| {
        let (outcome, reads) = QueryReadReceipt::capture_deferred(analyzer, || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _cancellation = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
                let _models = AnalyzerQueryScope::with_semantic_model_input(
                    analyzer,
                    semantic_model_input.clone(),
                );
                // Every file owns its model selection read, including deliberate absence.
                SemanticModelInput::capture(analyzer);
                work()
            }))
        });
        let outcome = outcome.unwrap_or_else(|panic| {
            let panic = brokk_bifrost_core::hosted_resident::rethrow_if_enabled(panic);
            Err(StoreError::new(format!(
                "caller native worker panicked for {file}: {}",
                brokk_bifrost_core::panic_report::panic_payload_message(panic.as_ref()),
            )))
        });
        (outcome, reads)
    })
}

fn prefetch_file_groups<'a, A: WorkerAnswer + 'static>(
    workspace: &'a WorkspaceAnalyzer,
    files: &[(ProjectFile, Vec<Range>)],
    cancellation: &CancellationToken,
    semantic_model_input: SemanticModelInput,
    work: impl for<'selection> Fn(
        &'selection RustDefinitionOperationFactory<'a>,
        &mut dyn RustSelectedOperation<'selection>,
        &ProjectFile,
        &[Range],
    ) -> Result<A>
    + Sync,
) -> Result<Vec<(ProjectFile, A, QueryReadReceipt)>> {
    let analyzer = workspace.analyzer();
    brokk_bifrost_core::analyzer::config::ensure_global_rayon_pool();
    if files.is_empty() || rayon::current_num_threads() == 1 || cancellation.is_cancelled() {
        return Ok(Vec::new());
    }
    let (factory, factory_reads) = QueryReadReceipt::capture_deferred(analyzer, || {
        RustDefinitionOperationFactory::new(analyzer, cancellation)
    });
    let Some(factory) = factory else {
        factory_reads.replay(analyzer);
        return Ok(Vec::new());
    };
    // Bound the selected input to this borrow, so inline and worker callbacks
    // both receive a selection covered by the factory reference.
    fn open<'selection>(
        factory: &'selection RustDefinitionOperationFactory<'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedOperationOpenOutcome<'selection>> {
        factory.open(cancellation)
    }
    let (selected, open_reads) =
        QueryReadReceipt::capture_deferred(analyzer, || open(&factory, cancellation));
    let mut selected = match selected {
        Err(error) => {
            factory_reads.replay(analyzer);
            open_reads.replay(analyzer);
            return Err(error);
        }
        Ok(SelectedOperationOpenOutcome::Ready(selected)) => selected,
        Ok(_) => {
            factory_reads.replay(analyzer);
            open_reads.replay(analyzer);
            return Ok(Vec::new());
        }
    };
    let context = CarriedContext::current();
    if let [(file, ranges)] = files {
        if cancellation.soft_deadline_passed() || cancellation.is_cancelled() {
            factory_reads.replay(analyzer);
            open_reads.replay(analyzer);
            return Ok(Vec::new());
        }
        // Keep the selected reader's certified frontier. Both answer types already
        // contain only checked publication data, so no identity transport is needed.
        let factory = &factory;
        let (outcome, worker_reads) = guarded_file_work(
            &context,
            analyzer,
            cancellation,
            &semantic_model_input,
            file,
            move || {
                let mut selected = selected;
                let result =
                    capture_file_answer(analyzer, || work(factory, &mut *selected, file, ranges));
                selected.observe_macro_retention_result(result.is_ok());
                selected.finish_native(result?, &ResolutionCompletion::Complete, cancellation)
            },
        );
        let (_, reads) = QueryReadReceipt::capture_deferred(analyzer, || {
            factory_reads.replay(analyzer);
            open_reads.replay(analyzer);
            worker_reads.replay(analyzer);
        });
        reads.replay(analyzer);
        return match outcome {
            Ok(SelectedResolutionOperationOutcome::Native(answer)) => {
                Ok(vec![(file.clone(), answer, reads)])
            }
            Ok(_) => Ok(Vec::new()),
            Err(error) => {
                analyzer.record_query_incomplete(QueryReadIncomplete::StoreFailure(error.clone()));
                Err(error)
            }
        };
    }
    selected.share_macro_frontier_reads_with_workers();
    let workers = selected.rust_workers();
    let workers = &*workers;
    let results = files.iter().map(|_| Mutex::new(None)).collect::<Vec<_>>();
    rayon::scope(|scope| {
        for ((file, ranges), result) in files.iter().zip(&results) {
            if cancellation.soft_deadline_passed() || cancellation.is_cancelled() {
                break;
            }
            let context = &context;
            let factory = &factory;
            let semantic_model_input = &semantic_model_input;
            let work = &work;
            scope.spawn(move |_| {
                let delivery = guarded_file_work(
                    context,
                    analyzer,
                    cancellation,
                    semantic_model_input,
                    file,
                    || {
                        workers.run_worker(cancellation, &mut |operation| {
                            let answer = capture_file_answer(analyzer, || {
                                work(factory, operation, file, ranges)
                            })?;
                            Ok(SelectedResolutionOperationOutcome::Native(
                                ErasedWorkerAnswer::new(answer),
                            ))
                        })
                    },
                );
                *result.lock().expect("caller worker result lock") = Some(delivery);
            });
        }
    });
    let mut answers = Vec::new();
    let mut reported = false;
    // Request order controls identity handback and ledger replay, never worker
    // completion order. Unattempted work stays on the caller's terminal path.
    //
    // Every completed worker's receipt belongs to the enclosing capture. A
    // failure therefore must not return before the later joined workers'
    // receipts are replayed: their reads and typed incomplete reasons (a
    // second store failure included) would otherwise be dropped. Every failed
    // worker's error also joins the enclosing completion as a typed store
    // failure; only the first one is returned to the caller.
    let mut first_error: Option<StoreError> = None;
    let record_failure = |error: &StoreError| {
        analyzer.record_query_incomplete(QueryReadIncomplete::StoreFailure(error.clone()));
    };
    for ((file, _), result) in files.iter().zip(results) {
        let Some((result, worker_reads)) = result.into_inner().expect("caller worker result lock")
        else {
            continue;
        };
        reported = true;
        if first_error.is_some() {
            factory_reads.replay(analyzer);
            open_reads.replay(analyzer);
            worker_reads.replay(analyzer);
            if let Err(error) = result {
                record_failure(&error);
            }
            continue;
        }
        let delivery = match result {
            Ok(SelectedResolutionOperationOutcome::Native(delivery)) => delivery,
            Ok(_) => {
                factory_reads.replay(analyzer);
                open_reads.replay(analyzer);
                worker_reads.replay(analyzer);
                continue;
            }
            Err(error) => {
                factory_reads.replay(analyzer);
                open_reads.replay(analyzer);
                worker_reads.replay(analyzer);
                record_failure(&error);
                first_error = Some(error);
                continue;
            }
        };
        let (answer, handback_reads) = QueryReadReceipt::capture_deferred(analyzer, || {
            selected.reintern_rust_worker_answer(delivery, cancellation)
        });
        let answer = match answer {
            Ok(answer) => answer.into_inner::<A>(),
            Err(error) => {
                factory_reads.replay(analyzer);
                open_reads.replay(analyzer);
                worker_reads.replay(analyzer);
                handback_reads.replay(analyzer);
                record_failure(&error);
                first_error = Some(error);
                continue;
            }
        };
        let (_, reads) = QueryReadReceipt::capture_deferred(analyzer, || {
            factory_reads.replay(analyzer);
            open_reads.replay(analyzer);
            worker_reads.replay(analyzer);
            handback_reads.replay(analyzer);
        });
        reads.replay(analyzer);
        answers.push((file.clone(), answer, reads));
    }
    if !reported {
        factory_reads.replay(analyzer);
        open_reads.replay(analyzer);
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(answers)
}

struct SelectedFileTargets {
    source_available: bool,
    targets: Vec<(Range, CallTargetLookupOutcome)>,
}

impl WorkerAnswer for SelectedFileTargets {
    fn translate(self, _: &impl ResolutionIdentityTranslation) -> Self {
        // The checked publication vocabulary contains no operation-local ids.
        self
    }
}

pub(crate) fn prefetch_selected_files(
    workspace: &WorkspaceAnalyzer,
    files: &[(ProjectFile, Vec<Range>)],
    cancellation: &CancellationToken,
    semantic_model_input: SemanticModelInput,
) -> Result<Vec<(ProjectFile, PrefetchedCallTargets)>> {
    let files = files
        .iter()
        .filter(|(file, _)| file.language() == Language::Rust)
        .cloned()
        .collect::<Vec<_>>();
    let answers = prefetch_file_groups(
        workspace,
        &files,
        cancellation,
        semantic_model_input,
        |factory, operation, file, ranges| {
            if cancellation.soft_deadline_passed() || cancellation.is_cancelled() {
                return Ok(SelectedFileTargets {
                    source_available: false,
                    targets: Vec::new(),
                });
            }
            let Some(source) = workspace
                .analyzer()
                .indexed_source(file)
                .map(Arc::<str>::from)
            else {
                return Ok(SelectedFileTargets {
                    source_available: false,
                    targets: Vec::new(),
                });
            };
            let requests = ranges
                .iter()
                .map(|range| request_for_callee_range(file, *range))
                .collect();
            let outcomes = resolve_call_target_batch_in_operation(
                workspace.analyzer(),
                requests,
                file.clone(),
                source,
                cancellation,
                factory,
                operation,
            );
            assert_eq!(ranges.len(), outcomes.len());
            Ok(SelectedFileTargets {
                source_available: true,
                targets: ranges.iter().copied().zip(outcomes).collect(),
            })
        },
    )?;
    Ok(answers
        .into_iter()
        .map(|(file, answer, reads)| {
            (
                file,
                PrefetchedCallTargets {
                    source_available: answer.source_available,
                    targets: answer.targets,
                    reads,
                },
            )
        })
        .collect())
}

#[cfg(test)]
mod receipt_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer;

    #[test]
    fn worker_error_preserves_deferred_receipt_before_finalization() {
        let analyzer = MultiAnalyzer::default();
        let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
        let gap = QueryReadIncomplete::SemanticEvidenceGap("source read gap".into());
        let (result, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
            capture_file_answer(&analyzer, || {
                analyzer.record_query_incomplete(gap.clone());
                Err::<(), _>(StoreError::new("source load failed"))
            })
            .map(|_| panic!("an error must not be passed to native finalization"))
        });
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("source load failed")
        );
        assert!(receipt.incomplete_reasons().contains(&gap));
    }

    #[test]
    fn finalization_failure_preserves_successful_callback_receipt() {
        use brokk_bifrost_analysis::analyzer::ReadKey;

        let analyzer = MultiAnalyzer::default();
        let _scope = AnalyzerQueryScope::for_advisory_read(&analyzer);
        let gap = QueryReadIncomplete::SemanticEvidenceGap("callback gap".into());
        let key = ReadKey::PathAbsent {
            language: Language::Rust,
            rel_path: "missing.rs".into(),
        };
        let callback = || {
            analyzer.record_read(key.clone());
            analyzer.record_query_incomplete(gap.clone());
        };
        let (_, expected) = QueryReadReceipt::capture_deferred(&analyzer, callback);
        let (result, actual) = QueryReadReceipt::capture_deferred(&analyzer, || {
            capture_file_answer(&analyzer, || {
                callback();
                Ok(())
            })?;
            Err::<(), _>(StoreError::new("finalization failed"))
        });
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("finalization failed")
        );
        assert_eq!(actual.digest(), expected.digest());
        assert_eq!(actual.incomplete_reasons(), expected.incomplete_reasons());
        assert!(actual.incomplete_reasons().contains(&gap));
    }

    #[test]
    fn single_file_finalization_keeps_failed_and_cancelled_reads() {
        use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
        use brokk_bifrost_store::analyzer::store::resolution_operation;
        use resolution_operation::take_rust_selected_operation_opens_for_test as take_opens;

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='inline'\nversion='0.1.0'\nedition='2024'\n",
            )
            .file("src/lib.rs", "pub fn f() {}")
            .build();
        let workspace = WorkspaceAnalyzer::build_scoped_persisted(
            fixture.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("fixture store");
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let files = [(fixture.file("src/lib.rs"), vec![])];
        let gap = QueryReadIncomplete::SemanticEvidenceGap("inline read".into());
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        pool.install(|| {
            let owner = std::thread::current().id();
            let run = |callback: fn(&CancellationToken) -> Result<SelectedFileTargets>| {
                let cancellation = CancellationToken::new();
                take_opens();
                let (result, reads) = QueryReadReceipt::capture_deferred(analyzer, || {
                    prefetch_file_groups(
                        &workspace,
                        &files,
                        &cancellation,
                        SemanticModelInput::capture(analyzer),
                        |_, _, _, _| {
                            assert_eq!(std::thread::current().id(), owner);
                            analyzer.record_query_incomplete(gap.clone());
                            callback(&cancellation)
                        },
                    )
                });
                assert_eq!(take_opens(), 1);
                assert!(reads.incomplete_reasons().contains(&gap));
                (result, reads)
            };
            let (failed, reads) = run(|_| Err(StoreError::new("inline failed")));
            assert!(failed.err().unwrap().to_string().contains("inline failed"));
            assert!(reads.incomplete_reasons().iter().any(|reason| matches!(
                reason, QueryReadIncomplete::StoreFailure(error)
                    if error.to_string().contains("inline failed")
            )));
            let (cancelled, _) = run(|token| {
                token.cancel();
                Ok(SelectedFileTargets {
                    source_available: true,
                    targets: Vec::new(),
                })
            });
            assert!(cancelled.unwrap().is_empty());
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16206: an early handback failure dropped later joined workers' receipts"
    )]
    fn early_handback_failure_preserves_every_completed_worker_receipt() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, FilesystemProject};

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"early_handback\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
            )
            .file("src/a.rs", "pub fn a() {}\n")
            .file("src/b.rs", "pub fn b() {}\n")
            .build();
        let filesystem =
            FilesystemProject::new(fixture.root()).expect("filesystem fixture project");
        let workspace = brokk_bifrost_analysis::WorkspaceAnalyzer::build_ephemeral_footgun(
            std::sync::Arc::new(filesystem),
            AnalyzerConfig::default(),
        )
        .expect("the fixture workspace builds");
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let file_a = ProjectFile::new(fixture.root(), "src/a.rs");
        let file_b = ProjectFile::new(fixture.root(), "src/b.rs");
        let range = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 0,
            end_line: 0,
        };
        let reason = |path: &str| {
            QueryReadIncomplete::SemanticEvidenceGap(format!("{path} worker gap").into())
        };
        let failure = |path: &str| StoreError::new(format!("worker failure for {path}"));
        let cancellation = CancellationToken::new();
        let _scope = AnalyzerQueryScope::for_advisory_read(analyzer);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .expect("two worker threads");
        let (result, receipt) = pool.install(|| {
            QueryReadReceipt::capture_deferred(analyzer, || {
                prefetch_file_groups::<SelectedFileTargets>(
                    &workspace,
                    &[(file_a.clone(), vec![range]), (file_b.clone(), vec![range])],
                    &cancellation,
                    SemanticModelInput::capture(analyzer),
                    |_factory, _operation, file, _ranges| {
                        let path = brokk_bifrost_core::path_utils::rel_path_string(file);
                        analyzer.record_query_incomplete(reason(&path));
                        Err(failure(&path))
                    },
                )
            })
        });
        let returned = result.err().expect("a worker error is returned");
        assert!(
            returned.to_string().contains("src/a.rs"),
            "the first error in request order is returned: {returned}"
        );
        let reasons = receipt.incomplete_reasons();
        let preserves_gap = |path: &str| {
            reasons.iter().any(|reason| {
                matches!(
                    reason,
                    QueryReadIncomplete::SemanticEvidenceGap(text) if text.contains(path)
                )
            })
        };
        assert!(
            preserves_gap("src/a.rs"),
            "a completed worker's typed reason survives the early return: {reasons:?}"
        );
        assert!(
            preserves_gap("src/b.rs"),
            "a later completed worker's typed reason survives too: {reasons:?}"
        );
        // Every failed worker's error joins the enclosing completion, not just
        // the one this call returns.
        for path in ["src/a.rs", "src/b.rs"] {
            let expected = QueryReadIncomplete::StoreFailure(failure(path));
            assert!(
                reasons.contains(&expected),
                "{path}'s failure is recorded in the enclosing completion: {reasons:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22647: selected call workers rebuilt the macro frontier without a receipt channel"
    )]
    fn selected_workers_replay_macro_frontier_reads() {
        use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::store::concrete_store_for_test;
        use brokk_bifrost_store::analyzer::store::resolution_operation;

        let source = concat!(
            "macro_rules! make { () => { pub fn generated() { target(); } }; }\n",
            "make!();\npub fn target() {}\npub fn direct() { target(); target(); }\n",
        );
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='selected_reuse'\nversion='0.1.0'\nedition='2024'\n",
            )
            .file("src/lib.rs", "pub mod a; pub mod b; pub mod c;")
            .file("src/a.rs", source)
            .file("src/b.rs", source)
            .file("src/c.rs", source)
            .build();
        let workspace = WorkspaceAnalyzer::build_scoped_persisted(
            fixture.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("disk store for independent worker readers");
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let store = concrete_store_for_test(workspace.store().expect("fixture store").as_ref());
        let start_byte = source.find("direct() { target").unwrap() + "direct() { ".len();
        let range = Range {
            start_byte,
            end_byte: start_byte + "target".len(),
            start_line: 4,
            end_line: 4,
        };
        // Same blob, distinct module identities and independent worker receipts.
        let files = ["src/a.rs", "src/b.rs"].map(|path| (fixture.file(path), vec![range]));
        // The single-threaded path declines worker prefetch.
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let run = |batch: &[(ProjectFile, Vec<Range>)]| {
            let recording = resolution_operation::record_macro_front_reasons_for_test(store);
            let (answers, reads) = pool.install(|| {
                capture_query_reads(analyzer, || {
                    prefetch_selected_files(
                        &workspace,
                        batch,
                        &CancellationToken::new(),
                        SemanticModelInput::capture(analyzer),
                    )
                    .expect("prefetch")
                })
            });
            let reasons = recording.take();
            assert!(!reasons.contains(&"no_receipt_channel"), "{reasons:?}");
            (answers, reads, reasons.contains(&"exact_set"))
        };
        let mut expected = None;
        let mut steady_reads = None;
        let mut hit = false;
        for attempt in 0..10 {
            let (answers, reads, reused) = run(&files);
            hit |= reused;
            assert_eq!(answers.len(), files.len());
            let mut targets = Vec::new();
            for ((file, answer), (requested, _)) in answers.iter().zip(&files) {
                assert_eq!(file, requested);
                assert!(answer.source_available);
                assert_eq!(answer.targets.len(), 1);
                let (callee, lookup) = &answer.targets[0];
                assert_eq!(*callee, range);
                assert_eq!(lookup.outcome.status, DefinitionLookupStatus::Resolved);
                let definitions = &lookup.outcome.definitions;
                assert_eq!(definitions.len(), 1);
                assert_eq!(definitions[0].source().rel_path(), file.rel_path());
                assert_eq!(definitions[0].identifier(), "target");
                targets.push(format!("{:?}", answer.targets));
            }
            assert_eq!(&targets, expected.get_or_insert_with(|| targets.clone()));
            // Initial capsule publication can advance the store's data version.
            if attempt >= 2 {
                assert!(!reads.keys().is_empty());
                let observed = (
                    format!("{:?}", reads.keys()),
                    reads.unattributed_reads(),
                    reads.execution_dependences(),
                );
                assert_eq!(
                    &observed,
                    steady_reads.get_or_insert_with(|| observed.clone())
                );
            }
        }
        // A sibling worker must neither contribute reads nor lose this file's reads.
        let (parallel, _, _) = run(&files);
        for ((_, answer), request) in parallel.iter().zip(&files) {
            let (single, _, _) = run(std::slice::from_ref(request));
            let isolated = &single[0].1;
            assert_eq!(answer.reads.digest(), isolated.reads.digest());
            assert_eq!(answer.reads.channels(), isolated.reads.channels());
            assert_eq!(
                answer.reads.incomplete_reasons(),
                isolated.reads.incomplete_reasons()
            );
        }
        assert!(hit, "worker never reused the exact caller frontier");

        let second_start = source.rfind("target").unwrap();
        let second = Range {
            start_byte: second_start,
            end_byte: second_start + "target".len(),
            ..range
        };
        // A distinct module keeps the first group cold even after the parallel probes.
        let group = [(fixture.file("src/c.rs"), vec![range, second])];
        let (cold, _, _) = run(&group);
        let expected = &cold[0].1;
        assert_eq!(expected.targets.len(), 2);
        for (target, requested) in expected.targets.iter().zip([range, second]) {
            let (single, _, _) = run(&[(group[0].0.clone(), vec![requested])]);
            assert_eq!(
                format!("{target:?}"),
                format!("{:?}", single[0].1.targets[0])
            );
        }
        let inline_hit = (0..5).any(|_| {
            let (batch, _, reused) = run(&group);
            let answer = &batch[0].1;
            assert_eq!(
                format!("{:?}", expected.targets),
                format!("{:?}", answer.targets)
            );
            assert_eq!(answer.reads.digest(), expected.reads.digest());
            assert_eq!(answer.reads.channels(), expected.reads.channels());
            assert_eq!(
                answer.reads.incomplete_reasons(),
                expected.reads.incomplete_reasons()
            );
            reused
        });
        assert!(
            inline_hit,
            "single-file prefetch never reused the exact frontier"
        );
    }
}
