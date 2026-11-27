//! Configuration-only answers for targets whose existence the selection proved.
use brokk_bifrost_analysis::analyzer::derivation_host;
use brokk_bifrost_analysis::analyzer::store::AnalyzerStore;
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use brokk_bifrost_rust::cargo_config::{
    RustCargoConfigDocument, RustCargoConfiguration, is_cargo_configuration_path,
};
use brokk_bifrost_rust::selected_context::{
    RustCallerTargetKind, RustSelectedManifestMount, RustTargetConfiguration,
    rust_target_configuration,
};
use brokk_bifrost_semantic::analyzer::semantic::derivation::*;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustUnitConfigurationKey {
    pub manifest_path: String,
    pub target_kind: String,
    pub target_name: String,
}

impl RetainedBytes for RustUnitConfigurationKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + allocation_size(self.manifest_path.capacity())
            + allocation_size(self.target_kind.capacity())
            + allocation_size(self.target_name.capacity())
    }
}

fn target_kind(kind: &str) -> Option<RustCallerTargetKind> {
    Some(match kind {
        "lib" => RustCallerTargetKind::Library,
        "bin" => RustCallerTargetKind::Binary,
        "test" => RustCallerTargetKind::Test,
        "example" => RustCallerTargetKind::Example,
        "bench" => RustCallerTargetKind::Bench,
        "build" => RustCallerTargetKind::Build,
        _ => return None,
    })
}

#[derive(Clone, Debug)]
pub struct RustUnitConfigurationFacts(pub RustTargetConfiguration);
impl RetainedBytes for RustUnitConfigurationFacts {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .0
                .cfg_atoms
                .iter()
                .chain(&self.0.features)
                .chain(&self.0.extern_names)
                .map(|s| {
                    allocation_size(s.capacity())
                        + std::mem::size_of::<String>()
                        + 4 * std::mem::size_of::<usize>()
                })
                .sum::<usize>()
    }
}

pub struct RustUnitConfiguration;
impl DerivationKind for RustUnitConfiguration {
    type Key = RustUnitConfigurationKey;
    type Output = RustUnitConfigurationFacts;
    const ID: DerivationKindId = DerivationKindId("derivation:rust_unit_configuration:v1");
    const QUESTION_SHAPE:
        brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily =
        brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily::new(
            Self::ID,
            true,
            false,
            true,
            true,
        );
    const STRATUM: u16 = 0;
    const VERIFY: Verification = Verification::Recompute;
    const CHILDREN: &'static [(DerivationKindId, u16)] = &[];
    fn question(key: &Self::Key) -> DerivationQuestion {
        DerivationQuestion {
            language: Some(Language::Rust),
            subject: None,
            rel_path: Some(key.manifest_path.clone().into()),
            name: Some(
                serde_json::to_string(&(&key.target_kind, &key.target_name))
                    .expect("target key serializes")
                    .into(),
            ),
        }
    }
    fn key_from_question(q: &DerivationQuestion) -> Option<Self::Key> {
        if q.language != Some(Language::Rust) || q.subject.is_some() {
            return None;
        }
        let (kind, name): (String, String) = serde_json::from_str(q.name.as_deref()?).ok()?;
        target_kind(&kind)?;
        let manifest_path = q.rel_path.as_deref()?;
        if Path::new(manifest_path).file_name()? != "Cargo.toml" {
            return None;
        }
        Some(RustUnitConfigurationKey {
            manifest_path: manifest_path.into(),
            target_kind: kind,
            target_name: name,
        })
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn compute<R: DerivationRevision, A: DerivationAuthority>(
        &self,
        _: &mut DerivationFrame<'_, R, A>,
        key: &Self::Key,
    ) -> Computed<Self::Output> {
        let _scope = brokk_bifrost_core::attribution::enter_scope(
            "rust_unit_configuration",
            brokk_bifrost_core::attribution::CoverageClass::RecomputeOnCurrency,
        );
        let result = derivation_host::with_bound_inventory(|inventory| {
            if !inventory
                .proves_configuration_only_selection()
                .map_err(|error| error.to_string())?
            {
                return Ok(None);
            }
            let snapshot = derivation_host::selected_rust_snapshot(inventory)?;
            let inputs = AnalyzerStore::rust_configuration_inputs_on_connection(
                inventory.connection(),
                &snapshot,
            )
            .map_err(|e| e.to_string())?;
            configuration_from_inputs(key, &inputs).map(Some)
        });
        match result {
            Ok(None) => Computed::Unavailable(UnavailableCause::ConfigurationOverlaid),
            Ok(Some(facts)) => Computed::Available {
                complete: facts.complete,
                value: RustUnitConfigurationFacts(facts),
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            },
            Err(error) => Computed::Unavailable(UnavailableCause::Failed(error.into())),
        }
    }
    fn output_projection(value: &Self::Output, hash: &mut CanonicalHasher) {
        let facts = &value.0;
        for (label, values) in [
            ("cfg", &facts.cfg_atoms),
            ("features", &facts.features),
            ("extern", &facts.extern_names),
        ] {
            hash.sequence(label, &values.iter().collect::<Vec<_>>(), |h, value| {
                h.value(value.as_bytes())
            });
        }
        hash.value(format!("{:?}", facts.edition).as_bytes());
        hash.value(&[u8::from(facts.rustflags_extern), u8::from(facts.complete)]);
    }
}

fn configuration_from_inputs(
    key: &RustUnitConfigurationKey,
    inputs: &[(String, String, Vec<u8>)],
) -> Result<RustTargetConfiguration, String> {
    let mut manifests = Vec::new();
    let mut config = Vec::new();
    for read in configuration_input_reads(inputs)? {
        derivation_host::with_current_analyzer(|analyzer| analyzer.record_read(read));
    }
    for (path, _, bytes) in inputs {
        let path = Path::new(path);
        if path.file_name().is_some_and(|name| name == "Cargo.toml") {
            manifests.push(RustSelectedManifestMount::from_source_bytes(
                path,
                bytes.clone().into_boxed_slice(),
            )?);
        } else if is_cargo_configuration_path(path) {
            config.push((
                PathBuf::from(path),
                RustCargoConfigDocument::from_source_bytes(bytes)?,
            ));
        }
    }
    rust_target_configuration(
        Path::new(&key.manifest_path),
        target_kind(&key.target_kind).ok_or("invalid target kind")?,
        manifests,
        &RustCargoConfiguration::from_files(config),
    )
}

/// The complete recorded read set; the input golden uses this same boundary.
fn configuration_input_reads(
    inputs: &[(String, String, Vec<u8>)],
) -> Result<Vec<brokk_bifrost_analysis::analyzer::ReadKey>, String> {
    inputs.iter().map(|(path, oid, _)| {
        assert!(brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput::is_native_input(Language::Rust, Path::new(path)));
        let oid = git2::Oid::from_str(oid).map_err(|e| e.to_string())?;
        Ok(brokk_bifrost_analysis::analyzer::ReadKey::file(Language::Rust, path.clone(), oid, brokk_bifrost_core::gitblob::ParseVariant::Empty))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::CodeUnitIndex;
    use brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations;
    use brokk_bifrost_analysis::analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
        SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_test_macros::hardwon;

    fn with_bridge_fixture(run: impl FnOnce(&super::super::RustAnalyzer, &(String, String))) {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        let source = "mod exports;\nuse crate::exports::*;\npub fn consume(_: &str) {}\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"bridge_failure\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/exports.rs", "pub struct Other;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let _outer = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
            .analyzer_store()
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        let key = (
            "src/lib.rs".to_owned(),
            serde_json::to_string(&(
                source.find("use crate").unwrap(),
                ["crate", "exports"],
                "type",
                "str",
            ))
            .unwrap(),
        );
        operation
            .with_rust_forward_crate_scope(
                &keys,
                &cancellation,
                |operation| analyzer.operation_read_frame(operation),
                || {
                    run(analyzer, &key);
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    #[hardwon("#12928: cancelled route bridges recorded a provider stop in the read receipt")]
    fn route_bridges_preserve_cancellation_in_receipts() {
        use super::super::RustRouteQuestionKey;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
        use brokk_bifrost_analysis::analyzer::store::StoreError;
        use brokk_bifrost_rust::graph_support::RustCargoRouteError;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        fn check(
            analyzer: &super::super::RustAnalyzer,
            read: impl FnOnce() -> Result<(), RustCargoRouteError>,
        ) {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            assert!(matches!(read(), Err(RustCargoRouteError::Cancelled)));
            assert!(scope.store_error().is_none());
            let reasons = scope.captured_read_incompleteness();
            assert!(
                reasons
                    .iter()
                    .any(|reason| reason.execution_cause()
                        == Some(DerivationExecutionCause::Cancelled)),
                "{reasons:?}"
            );
            assert!(
                !reasons
                    .iter()
                    .any(|reason| reason.execution_cause()
                        == Some(DerivationExecutionCause::Provider)),
                "{reasons:?}"
            );
        }
        with_bridge_fixture(|analyzer, key| {
            check(analyzer, || {
                analyzer.with_selected_route_demands(None, |_| Err(UnavailableCause::Cancelled))
            });
            check(analyzer, || {
                analyzer
                    .certified_package_question(
                        |memo| &memo.certified_package_files_of,
                        "bridge_failure".to_owned(),
                        None,
                        |_, _, _| Err(UnavailableCause::Cancelled),
                    )
                    .map(|_| ())
            });
            check(analyzer, || {
                super::super::test_support::with_local_glob_demand_fault(
                    Err(StoreError::cancelled("cancelled glob demand")),
                    || analyzer.local_glob_name_absence_question(key),
                )
                .map(|_| ())
            });
            let cancellation = CancellationToken::default();
            cancellation.cancel();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let question = RustRouteQuestionKey {
                nonce: [0; 16],
                snapshot: snapshots.get("rust").unwrap().clone(),
                subject: "src/lib.rs".to_owned(),
            };
            let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
                analyzer.inner.project().root().to_path_buf(),
                "src/lib.rs",
            );
            check(analyzer, || {
                // File routes report the typed Main-bridge cause (#13196);
                // cancellation must stay cancellation.
                match analyzer.compute_main_file_routes(
                    &question,
                    &snapshots,
                    &file,
                    None,
                    &cancellation,
                ) {
                    Ok(_) => Ok(()),
                    Err(UnavailableCause::Cancelled) => Err(RustCargoRouteError::Cancelled),
                    Err(cause) => panic!("file routes lost typed cancellation: {cause:?}"),
                }
            });
        });
    }

    fn interrupt_sqlite_statement<T>(
        conn: &rusqlite::Connection,
        pattern: &'static str,
        cancellation: &CancellationToken,
        read: impl FnOnce() -> T,
    ) -> T {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_statement_listener};

        // SQLite keeps one trace callback per connection and the core SQL
        // profile owns it, so observe statement starts through its listener.
        let target = cancellation.clone();
        let listener = attach_statement_listener(
            conn,
            std::sync::Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.contains(pattern)
                {
                    target.cancel();
                }
            }),
        );
        let token = cancellation.clone();
        let mut interrupted = false;
        conn.progress_handler(
            1,
            Some(move || {
                let interrupt = token.is_cancelled() && !interrupted;
                interrupted |= interrupt;
                interrupt
            }),
        )
        .unwrap();
        let result = read();
        conn.progress_handler(0, None::<fn() -> bool>).unwrap();
        drop(listener);
        assert!(cancellation.is_cancelled(), "SQL never reached {pattern}");
        result
    }

    #[test]
    #[hardwon(
        "#15449: SQLite interrupts in the glob parent and strict inputs must preserve cancellation without recording a store failure"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#15449: interrupt the pinned test reader"
    )]
    fn local_glob_sqlite_interrupt_preserves_cancellation_and_retention() {
        use super::super::route_kinds::RustLocalGlobNameAbsence;
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity,
        };
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadReceipt,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, UnavailableCause};
        with_bridge_fixture(|analyzer, key| {
            assert!(analyzer.local_glob_name_absence_question(key).is_ok());
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let identity = rust_route_question_identity(
                analyzer,
                analyzer.analyzer_store(),
                snapshots.get("rust").unwrap().clone(),
            );
            let host = analyzer.inner.derivations().unwrap();
            for (index, marker) in [
                "BEGIN DEFERRED",
                "PRAGMA main.data_version",
                "SELECT owner.unit_key, owner.summary_id",
                "SELECT x.summary_digest,x.summary_digest",
            ]
            .into_iter()
            .enumerate()
            {
                let cancellation = CancellationToken::default();
                let selected = analyzer
                    .open_selected_rust_inventory(&cancellation)
                    .unwrap();
                let brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionMountInventoryOutcome::Ready(selected) = selected else {
                    panic!("selected inventory unavailable");
                };
                let nonce =
                    brokk_bifrost_core::cache_db::publication_lineage::require_publication_nonce(
                        selected.connection(),
                    )
                    .unwrap();
                drop(selected);
                let main = analyzer
                    .open_main_route_inventory(nonce, &snapshots, &cancellation)
                    .unwrap();
                let conn = main.connection();
                let scope = AnalyzerQueryScope::with_cancellation(analyzer, &cancellation);
                let mut query: (usize, Vec<String>, String, String) =
                    serde_json::from_str(&key.1).unwrap();
                query.3 = format!("Absent{index}");
                let distinct_key = (key.0.clone(), serde_json::to_string(&query).unwrap());
                let (answer, receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
                    interrupt_sqlite_statement(conn, marker, &cancellation, || {
                        read_frame::with_local_glob_name_absence_main_bridge(
                            identity.clone(),
                            &main,
                            || {
                                host.demand::<RustLocalGlobNameAbsence>(
                                    analyzer,
                                    &main,
                                    &distinct_key,
                                )
                            },
                        )
                    })
                });
                assert!(
                    matches!(
                        answer,
                        Err(UnavailableCause::Cancelled)
                            | Ok(Demanded::Unavailable(UnavailableCause::Cancelled))
                    ),
                    "{marker}"
                );
                assert!(scope.store_error().is_none(), "{marker}");
                assert!(
                    !receipt.incomplete_reasons().iter().any(|reason| matches!(
                        reason.base_cause(),
                        QueryReadIncomplete::StoreFailure(_)
                    )),
                    "{marker}"
                );
                drop(scope);
            }
            let before = host.counters(RustLocalGlobNameAbsence::ID);
            assert!(analyzer.local_glob_name_absence_question(key).is_ok());
            let after = host.counters(RustLocalGlobNameAbsence::ID);
            assert!(after.verified_unchanged > before.verified_unchanged);
        });
    }

    #[test]
    #[hardwon("#12928: an incomplete local-glob answer aborted evaluation as a store failure")]
    fn incomplete_local_glob_answer_is_scoped() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, complete_independent_answer,
        };
        with_bridge_fixture(|analyzer, key| {
            let evaluation = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let outcome = super::super::test_support::with_local_glob_demand_fault(Ok(()), || {
                complete_independent_answer(analyzer, || {
                    analyzer.local_glob_name_absence_question(key)
                })
            });
            let reasons = outcome
                .expect("evaluation continues")
                .expect_err("query is incomplete");
            assert!(reasons.iter().any(|reason| matches!(reason, QueryReadIncomplete::ProofStopped { reason: "RustLocalGlobNameAbsenceBridgeUnavailable", cause: Some(brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider) })));
            assert!(evaluation.store_error().is_none());
            assert_eq!(
                complete_independent_answer(analyzer, || 42)
                    .unwrap()
                    .unwrap(),
                42
            );
        });
    }

    #[test]
    #[hardwon(
        "#12928: an incomplete package topology answer aborted evaluation as a store failure"
    )]
    fn incomplete_package_topology_answer_is_scoped() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, complete_independent_answer,
        };
        with_bridge_fixture(|analyzer, _| {
            let evaluation = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let outcome = complete_independent_answer(analyzer, || {
                analyzer.certified_package_question(
                    |memo| &memo.certified_package_files_of,
                    "bridge_failure".to_owned(),
                    None,
                    |_, _, _| {
                        Ok(super::super::RustRoutedAnswer {
                            value: Vec::new(),
                            complete: false,
                        })
                    },
                )
            });
            let reasons = outcome
                .expect("evaluation continues")
                .expect_err("query is incomplete");
            assert!(reasons.iter().any(|reason| matches!(
                reason,
                QueryReadIncomplete::ProofStopped {
                    reason: "RustPackageTopologyBridgeUnavailable",
                    ..
                }
            )));
            assert!(evaluation.store_error().is_none());
            assert_eq!(
                complete_independent_answer(analyzer, || 42)
                    .unwrap()
                    .unwrap(),
                42
            );
        });
    }

    #[test]
    #[hardwon(
        "#12928: keeping incomplete proofs scoped must still propagate a genuine store failure once"
    )]
    fn local_glob_store_failure_still_fails_evaluation_once() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, complete_independent_answer,
        };
        use brokk_bifrost_analysis::analyzer::{QueryReadIncomplete, store::StoreError};
        with_bridge_fixture(|analyzer, key| {
            let owner = std::sync::Arc::new(
                brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner::default(),
            );
            let _owner = owner.install();
            let evaluation = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let original = StoreError::corrupt("broken local-glob publication");
            let outcome = super::super::test_support::with_local_glob_demand_fault(
                Err(original.clone()),
                || {
                    complete_independent_answer(analyzer, || {
                        analyzer.local_glob_name_absence_question(key)
                    })
                },
            );
            assert_eq!(outcome.unwrap_err(), original);
            assert_eq!(evaluation.store_error(), Some(original.clone()));
            let policy_errors = owner.errors();
            assert_eq!(policy_errors.len(), 1);
            assert_eq!(policy_errors[0].error(), &original);
            let errors = evaluation
                .captured_read_incompleteness()
                .into_iter()
                .filter(|reason| matches!(reason, QueryReadIncomplete::StoreFailure(_)))
                .count();
            assert_eq!(
                errors, 1,
                "propagation records the original store failure once"
            );
        });
    }

    #[test]
    fn blocker_count_mismatch_is_an_incomplete_glob_route() {
        use super::super::route_kinds::RustLocalGlobNameAbsence as GlobKind;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, IAnalyzer, capture_query_reads,
        };
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        let source = "mod exports;\nuse crate::exports::*;\npub fn consume(_: &str) {}\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"glob_bridge\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/exports.rs", "pub struct Other;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let _outer = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        analyzer
            .analyzer_store()
            .conn
            .execute(|conn| {
                let _fixture =
                    brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
                conn.execute_batch(
                    "INSERT INTO rust_resolution_unit_summary_binding_blockers(
             summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
             evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,
             evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
             SELECT o.summary_id,o.owner_handle,'type','','OpenBoundary','workspace_local',
              zeroblob(32),'crate','import',999,'foreign','OpenBoundary','','type',1
             FROM rust_resolution_unit_summary_binding_owners o
             JOIN resolution_unit_summary_versions v USING(summary_id)
             WHERE v.valid_until IS NULL AND o.module_path='crate::exports' AND o.kind='module'",
                )
            })
            .unwrap();
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
            .analyzer_store()
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        let key = (
            "src/lib.rs".to_owned(),
            serde_json::to_string(&(
                source.find("use crate").unwrap(),
                ["crate", "exports"],
                "type",
                "CountMismatchSentinel",
            ))
            .unwrap(),
        );
        operation
            .with_rust_forward_crate_scope(
                &keys,
                &cancellation,
                |operation| analyzer.operation_read_frame(operation),
                || {
                    let host = analyzer.inner.derivations().unwrap();
                    let before = host.counters(GlobKind::ID);
                    for _ in 0..2 {
                        let (answer, ledger) = capture_query_reads(analyzer, || {
                            analyzer.local_glob_name_absence_question(&key)
                        });
                        assert_eq!(answer.unwrap(), RustGlobNameAbsence::Incomplete);
                        assert!(ledger.publishable_keys().is_none());
                    }
                    let after = host.counters(GlobKind::ID);
                    assert_eq!(after.recomputed, before.recomputed + 2);
                    assert_eq!(after.verified_unchanged, before.verified_unchanged);
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    #[hardwon("#12304: local glob proof on a narrowed operation added persistence refusals")]
    fn certified_local_glob_bridge_reuses_and_refuses_changed_target() {
        use super::super::route_kinds::RustLocalGlobNameAbsence as GlobKind;
        use brokk_bifrost_analysis::analyzer::derivation_host::read_frame;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, IAnalyzer, capture_query_reads,
        };
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
        use std::collections::HashSet;
        let source = "mod exports;\nuse crate::exports::*;\npub fn consume(_: &str) {}\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"glob_bridge\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/exports.rs", "pub struct Other;\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let _outer = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
            .analyzer_store()
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable");
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        let key = (
            "src/lib.rs".to_owned(),
            serde_json::to_string(&(
                source.find("use crate").unwrap(),
                ["crate", "exports"],
                "type",
                "str",
            ))
            .unwrap(),
        );
        operation.with_rust_forward_crate_scope(&keys,&cancellation,|operation| {
            analyzer.operation_read_frame(operation)
        }, || {
            assert!(!operation.ready.inventory.reader_binding()?.proves_main_selection());
            let read = || analyzer.local_glob_name_absence_question(&key).expect("certified local-glob bridge");
            let (cold, first) = capture_query_reads(analyzer,read);
            assert_eq!(cold,RustGlobNameAbsence::ClosedAbsent);
            assert_eq!(first.persistence_refusals(),0,"{:?}",first.keys());
            assert_eq!(first.execution_dependences(),0,"{:?}",first.keys());
            let first_keys = first.publishable_keys().expect("local-glob receipt is publishable").into_iter().collect::<HashSet<_>>();
            let kind = super::super::route_kinds::RustLocalGlobNameAbsence::ID;
            assert!(first_keys.iter().any(|read| matches!(
                read,
                brokk_bifrost_analysis::analyzer::ReadKey::Lookup {
                    kind: brokk_bifrost_analysis::analyzer::read_ledger::LookupKind::Derivation(found), ..
                } if *found == kind
            )));
            let host = analyzer.inner.derivations().unwrap();
            let before = host.counters(kind);
            let (warm,second) = capture_query_reads(analyzer,read);
            assert_eq!(warm,cold);
            assert_eq!(second.persistence_refusals(),0,"{:?}",second.keys());
            assert_eq!(second.execution_dependences(),0,"{:?}",second.keys());
            assert_eq!(first_keys,second.publishable_keys().unwrap().into_iter().collect::<HashSet<_>>());
            let after = host.counters(kind);
            assert!(after.verified_unchanged > before.verified_unchanged,
                "a new Main lease must verify the recorded answer: {before:?} -> {after:?}");
            let nonce = analyzer.analyzer_store().conn.execute(|conn|
                brokk_bifrost_core::cache_db::publication_lineage::require_publication_nonce(conn)
            )?;
            let main = analyzer.open_main_route_inventory(nonce, &snapshots, &cancellation).unwrap();
            let identity = brokk_bifrost_analysis::analyzer::derivation_host::rust_route_question_identity(
                analyzer, analyzer.analyzer_store(), snapshots["rust"].clone(),
            );
            read_frame::with_local_glob_name_absence_main_bridge(identity, &main, || {
                let demand = || host.demand::<GlobKind>(analyzer, &main, &key);
                let Demanded::Available { value, complete: true, identity, .. } = demand() else {
                    panic!("strict absence on a retained frame");
                };
                assert_eq!(value.absence, RustGlobNameAbsence::ClosedAbsent);
                let before = host.counters(kind);
                assert_eq!(host.verify_erased_for_test(analyzer, &main, kind, &GlobKind::question(&key)), Some(identity));
                assert_eq!(host.counters(kind).recomputed,before.recomputed);
                assert!(matches!(demand(),Demanded::Available { identity: warm,.. } if warm==identity));
                assert!(host.counters(kind).current_hits > before.current_hits);
            }).unwrap();
            drop(main);
            let changed = git2::Oid::hash_object(git2::ObjectType::Blob,b"pub struct Other;\npub struct str;\n").unwrap();
            operation.ready.inventory.with_owned_temp_write(|conn| {
                conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',?1,'src/exports.rs',?2,zeroblob(32),zeroblob(32))",rusqlite::params![snapshots.get("rust").unwrap().generation.get(),changed.to_string()])?;
                Ok(())
            })?;
            assert!(analyzer.local_glob_name_absence_question(&key).is_err(),"changed target cannot borrow Main absence");
            Ok(())
        }).unwrap();
    }

    #[test]
    #[hardwon(
        "#15449: non-absence answers were refused persistence or inherited unrelated broad inventory gaps"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#15449: inspect the pinned test reader"
    )]
    fn local_glob_non_absence_reuses_with_broad_inventory_incomplete() {
        use super::super::route_kinds::RustLocalGlobNameAbsence as GlobKind;
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::derivation_host::read_frame;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, IAnalyzer, QueryReadReceipt,
        };
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, ReuseValidity};

        let source = "mod exports;\nuse crate::exports::*;\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='glob_open'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source)
            .file(
                "src/exports.rs",
                "pub struct Present;\n#[cfg(custom_build_flag)] pub struct Maybe;\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        workspace.store().unwrap().execute_selection_publication(|conn| {
            let _fixture = brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
            assert_eq!(conn.execute(
                "UPDATE rust_resolution_unit_summary_contexts SET broad_complete=0 WHERE crate_name='glob_open'",
                [],
            ).unwrap(), 1);
        });

        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let cancellation = CancellationToken::default();
        let selected = analyzer
            .open_selected_rust_inventory(&cancellation)
            .unwrap();
        let brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionMountInventoryOutcome::Ready(selected) = selected else {
            panic!("operation inventory unavailable")
        };
        let nonce = brokk_bifrost_core::cache_db::publication_lineage::require_publication_nonce(
            selected.connection(),
        )
        .unwrap();
        drop(selected);

        let host = analyzer.inner.derivations().unwrap();
        for (path, start, name, expected) in [
            (
                "src/lib.rs",
                source.find("use crate").unwrap(),
                "Present",
                RustGlobNameAbsence::Present,
            ),
            (
                "src/lib.rs",
                source.find("use crate").unwrap(),
                "Maybe",
                RustGlobNameAbsence::Incomplete,
            ),
            (
                "src/lib.rs",
                source.len(),
                "Present",
                RustGlobNameAbsence::ExternalGlobInventoryUnavailable,
            ),
            (
                "src/no_owner.rs",
                0,
                "Present",
                RustGlobNameAbsence::ExternalGlobInventoryUnavailable,
            ),
        ] {
            let key = (
                path.to_owned(),
                serde_json::to_string(&(start, ["crate", "exports"], "type", name)).unwrap(),
            );
            {
                let main = analyzer
                    .open_main_route_inventory(nonce, &snapshots, &cancellation)
                    .unwrap();
                let identity =
                    brokk_bifrost_analysis::analyzer::derivation_host::rust_route_question_identity(
                        analyzer,
                        analyzer.analyzer_store(),
                        snapshots.get("rust").unwrap().clone(),
                    );
                read_frame::with_local_glob_name_absence_main_bridge(identity, &main, || {
                    let before = host.counters(GlobKind::ID);
                    let question = GlobKind::question(&key);
                    let verify =
                        || host.verify_erased_for_test(analyzer, &main, GlobKind::ID, &question);
                    assert_eq!(verify(), None);
                    assert_eq!(host.counters(GlobKind::ID).recomputed, before.recomputed);
                    for _ in 0..2 {
                        let (answer, receipt) =
                            QueryReadReceipt::capture_deferred(analyzer, || {
                                host.demand::<GlobKind>(analyzer, &main, &key)
                            });
                        let Demanded::Available {
                            value,
                            complete: true,
                            validity: ReuseValidity::Reusable,
                            identity,
                        } = answer
                        else {
                            panic!("expected reusable {expected:?} for {key:?}");
                        };
                        assert_eq!(value.absence, expected, "{key:?}");
                        let before_verify = host.counters(GlobKind::ID).recomputed;
                        assert_eq!(verify(), Some(identity));
                        assert_eq!(host.counters(GlobKind::ID).recomputed, before_verify);
                        assert!(!receipt.incomplete_reasons().iter().any(|reason| matches!(
                            reason.base_cause(),
                            QueryReadIncomplete::SemanticEvidenceGap(_)
                        )));
                    }
                    assert!(host.counters(GlobKind::ID).current_hits > before.current_hits);
                })
                .unwrap();
            }
            let before = host.counters(GlobKind::ID);
            let (answer, ledger) =
                brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, || {
                    analyzer.local_glob_name_absence_question(&key)
                });
            assert_eq!(answer.unwrap(), expected, "{key:?}");
            assert_eq!(ledger.persistence_refusals(), 0);
            assert_eq!(ledger.execution_dependences(), 0);
            assert!(ledger.publishable_keys().unwrap().iter().any(|read| matches!(
                read, ReadKey::Lookup { kind: LookupKind::Derivation(kind), .. } if *kind == GlobKind::ID
            )));
            assert!(host.counters(GlobKind::ID).verified_unchanged > before.verified_unchanged);
        }
    }

    #[test]
    #[hardwon(
        "#12304: an overlay outside the glob's closure refused the name-absence question that a fresh analysis answers"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#15449: interrupt the operation test reader"
    )]
    fn local_glob_bridge_answers_across_an_overlay_outside_its_closure() {
        use super::super::route_kinds::RustLocalGlobNameAbsence as GlobKind;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, QueryReadReceipt, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_analysis::analyzer::{QueryReadIncomplete, ReadKey};
        use brokk_bifrost_rust::graph_support::RustCargoRouteError;
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence;
        const UNRELATED: &str = "pub fn unrelated() {}\n";
        const EDITED: &str = "pub fn unrelated() { let _ = 1; }\n";
        const EXPORTS: &str = "pub struct Other;\n";
        // Crate `b` is a workspace member that neither imports nor is imported
        // by `a`, so no file of `b` is in the closure of the glob in `a`.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Target {
            Local,
            Foreign,
            ForeignClaim,
            ForeignGap,
            Absent,
            Unavailable,
            External,
        }
        let answer = |unrelated: &str,
                      overlay: Option<(&str, &str)>,
                      target: Target,
                      warm: bool| {
            let source = "mod exports;\nuse crate::exports::*;\npub fn consume(_: &str) {}\n";
            let manifest = "[package]\nname='glob_b'\nversion='0.1.0'\nedition='2021'\n";
            let b_manifest = if target == Target::Unavailable {
                format!("{manifest}[lib]\npath='../shared.rs'\n")
            } else {
                manifest.to_owned()
            };
            let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[workspace]\nmembers=['a','b']\nresolver='2'\n",
                )
                .file(
                    "a/Cargo.toml",
                    "[package]\nname=\"glob_a\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                )
                .file("a/src/lib.rs", source)
                .file("a/src/exports.rs", EXPORTS)
                .file("b/Cargo.toml", &b_manifest)
                .file("shared.rs", "pub fn shared() {}")
                .file("b/src/lib.rs", unrelated)
                .file("b/src/main.rs", "fn main() {}")
                .build();
            let workspace = project.certified_workspace_analyzer(Default::default());
            if target != Target::Local {
                // Keep the glob's closure fixed while changing the route lookup.
                workspace.store().unwrap().execute_selection_publication(move |conn| {
                    let _fixture = brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
                    let key: [u8; 32] = match target {
                        Target::Foreign | Target::ForeignClaim | Target::ForeignGap => conn.query_row(
                            "SELECT summary.unit_key FROM resolution_unit_summaries summary
                             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                             WHERE context.crate_name='glob_b' AND context.target_kind='lib'",
                            [],
                            |row| row.get(0),
                        ).unwrap(),
                        Target::Unavailable => conn.query_row(
                            "SELECT unit_key FROM rust_package_unavailable_targets
                             WHERE target_name='glob_b' AND target_kind='lib'",
                            [],
                            |row| row.get(0),
                        ).unwrap(),
                        Target::Absent | Target::External => [0; 32],
                        Target::Local => unreachable!(),
                    };
                    assert_eq!(conn.execute(
                        "UPDATE rust_resolution_unit_summary_glob_imports
                         SET target_unit_key=?1,target_module_path='crate'
                         WHERE summary_id IN (SELECT summary_id FROM rust_resolution_unit_summary_contexts
                           WHERE crate_name='glob_a')",
                        [key.as_slice()],
                    ).unwrap(), 1);
                    if target == Target::External {
                        assert_eq!(conn.execute(
                            "INSERT INTO resolution_unit_summary_dependencies
                             SELECT summary_id,999,?1,zeroblob(32),'external',NULL
                             FROM rust_resolution_unit_summary_contexts WHERE crate_name='glob_a'",
                            [key.as_slice()],
                        ).unwrap(), 1);
                        assert_eq!(conn.execute(
                            "INSERT INTO resolution_unit_summary_dependency_names
                             SELECT summary_id,'normal','external_provider',999
                             FROM rust_resolution_unit_summary_contexts WHERE crate_name='glob_a'",
                            [],
                        ).unwrap(), 1);
                    }
                    if target == Target::ForeignClaim {
                        assert_eq!(conn.execute(
                            "INSERT INTO rust_package_target_claims
                             SELECT route_set_id,?1,'shared.rs'
                             FROM rust_package_route_versions
                             WHERE manifest_path='b/Cargo.toml' AND valid_until IS NULL",
                            [key.as_slice()],
                        ).unwrap(), 1);
                    }
                    if target == Target::ForeignGap {
                        assert_eq!(conn.execute(
                            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
                             SELECT summary_id,'unknown_activation','crate::ghost',jsonb(?1)
                             FROM resolution_unit_summaries WHERE unit_key=?2",
                            rusqlite::params![r#"{"path":"b/src/ghost.rs"}"#, key.as_slice()],
                        ).unwrap(), 1);
                    }
                });
            }
            let analyzer =
                resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
            let cancellation = CancellationToken::default();
            let _outer = AnalyzerQueryScope::new(analyzer);
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let input = SelectedResolutionOperationInput::new(
                analyzer.project(),
                analyzer.inner.workspace_id(),
                snapshots.as_ref(),
                &languages,
                &[],
            );
            let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
                .analyzer_store()
                .open_selected_resolution_operation(input, &cancellation)
                .unwrap()
            else {
                panic!("operation unavailable");
            };
            let keys = operation
                .rust_crate_keys_for_file(Path::new("a/src/lib.rs"), &cancellation)
                .unwrap();
            assert!(!keys.is_empty());
            let key = (
                "a/src/lib.rs".to_owned(),
                serde_json::to_string(&(
                    source.find("use crate").unwrap(),
                    ["crate", "exports"],
                    "type",
                    "str",
                ))
                .unwrap(),
            );
            let mut result = None;
            operation
                .with_rust_forward_crate_scope(&keys, &cancellation, |operation| {
                    analyzer.operation_read_frame(operation)
                }, || {
                    if warm {
                        assert!(analyzer.local_glob_name_absence_question(&key).is_ok());
                    }
                    if let Some((path, content)) = overlay {
                        let changed =
                            git2::Oid::hash_object(git2::ObjectType::Blob, content.as_bytes())
                                .unwrap();
                        operation.ready.inventory.with_owned_temp_write(|conn| {
                            conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',?1,?2,?3,zeroblob(32),zeroblob(32))",rusqlite::params![snapshots.get("rust").unwrap().generation.get(),path,changed.to_string()])?;
                            Ok(())
                        })?;
                    }
                    let ((answer, ledger), receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
                        capture_query_reads(analyzer, || analyzer.local_glob_name_absence_question(&key))
                    });
                    if matches!(target, Target::Foreign | Target::ForeignClaim | Target::ForeignGap | Target::Absent | Target::Unavailable) && overlay.is_some() {
                        assert_eq!(answer, Err(RustCargoRouteError::Unavailable));
                        assert!(receipt.incomplete_reasons().iter().any(|reason| matches!(
                            reason.base_cause(), QueryReadIncomplete::ProofStopped { reason: "RustMembershipOverlaid", .. }
                        )));
                        assert!(!ledger.keys().iter().any(|read| matches!(
                            read, ReadKey::Lookup { kind: LookupKind::Derivation(id), .. } if *id == GlobKind::ID
                        )), "{:?}", ledger.keys());
                    }
                    if target == Target::External {
                        assert_eq!(answer, Ok(RustGlobNameAbsence::ExternalGlobInventoryUnavailable),
                            "external overlay receipt: {:?}", receipt.incomplete_reasons());
                    }
                    result = answer.ok();
                    if target == Target::Local && overlay.is_some_and(|(path, _)| path == "b/src/lib.rs") {
                        use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
                        let token = CancellationToken::default();
                        let scope = AnalyzerQueryScope::with_cancellation(analyzer, &token);
                        let ((cancelled, ledger), receipt) = QueryReadReceipt::capture_deferred(analyzer, || {
                            interrupt_sqlite_statement(
                                operation.ready.inventory.connection(),
                                "WITH paths AS (SELECT value FROM json_each(?2))",
                                &token,
                                || capture_query_reads(analyzer, || analyzer.local_glob_name_absence_question(&key)),
                            )
                        });
                        assert_eq!(cancelled, Err(RustCargoRouteError::Cancelled));
                        assert!(scope.store_error().is_none());
                        assert!(receipt.incomplete_reasons().iter().any(|reason| matches!(
                            reason.base_cause(), QueryReadIncomplete::ProofStopped {
                                reason: "RustLocalGlobNameAbsenceBridgeUnavailable",
                                cause: Some(DerivationExecutionCause::Cancelled),
                            }
                        )));
                        assert!(!receipt.incomplete_reasons().iter().any(|reason| matches!(
                            reason.base_cause(), QueryReadIncomplete::StoreFailure(_)
                        )));
                        assert!(!ledger.keys().iter().any(|read| matches!(
                            read, ReadKey::Lookup { kind: LookupKind::Derivation(id), .. } if *id == GlobKind::ID
                        )));
                        drop(scope);
                        assert_eq!(analyzer.local_glob_name_absence_question(&key).ok(), result);
                    }
                    Ok(())
                })
                .unwrap();
            result
        };
        let fresh_edited = answer(EDITED, None, Target::Local, false);
        assert_eq!(fresh_edited, Some(RustGlobNameAbsence::ClosedAbsent));
        assert_eq!(
            answer(
                UNRELATED,
                Some(("b/src/lib.rs", EDITED)),
                Target::Local,
                false
            ),
            fresh_edited,
            "an overlay of a file the glob's closure does not list agrees with a fresh analysis of the same files"
        );
        assert_eq!(
            answer(
                UNRELATED,
                Some(("a/src/exports.rs", "pub struct Other;\npub struct str;\n")),
                Target::Local,
                false,
            ),
            None,
            "an overlay of a closure file cannot borrow Main's absence"
        );
        for warm in [false, true] {
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("b/src/lib.rs", EDITED)),
                    Target::Foreign,
                    warm
                ),
                None,
                "an overlay of a consulted out-of-closure member must refuse a Main receipt (warm={warm})"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("shared.rs", EDITED)),
                    Target::ForeignClaim,
                    warm
                ),
                None,
                "a consulted unit can list the source only in its target claims"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("b/src/main.rs", "fn main() { let _ = 1; }")),
                    Target::ForeignGap,
                    warm
                ),
                None,
                "a member of another unit does not prove independence from a consulted placement gap"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("b/src/lib.rs", EDITED)),
                    Target::Absent,
                    warm
                ),
                None,
                "source edits cannot borrow Main's answer for an unclassified negative unit"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("shared.rs", EDITED)),
                    Target::Unavailable,
                    warm
                ),
                None,
                "a consulted unavailable carrier cannot certify a source overlay"
            );
            assert_eq!(
                answer(
                    UNRELATED,
                    Some(("b/src/lib.rs", EDITED)),
                    Target::External,
                    warm
                ),
                Some(RustGlobNameAbsence::ExternalGlobInventoryUnavailable),
                "a proved external negative unit can admit an unrelated overlay"
            );
        }
    }

    #[test]
    #[hardwon("#12015: package topology read under a narrowed frame added persistence refusals")]
    fn certified_package_topology_bridge_reuses_and_refuses_changed_inputs() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer};
        use std::collections::HashSet;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"package_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let file = project.file("src/lib.rs");
        let _outer = AnalyzerQueryScope::new(analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
            .analyzer_store()
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        operation.with_rust_forward_crate_scope(&keys, &cancellation, |operation| {
            analyzer.operation_read_frame(operation)
        }, || {
            assert!(!operation.ready.inventory.reader_binding()?.proves_main_selection());
            let read = || {
                let files = analyzer.package_view().certified_files_in_package("package_test", None).unwrap();
                let member = analyzer.package_view().certified_contains(&file, None).unwrap();
                assert!(files.complete && member.complete);
                assert!(member.value);
                assert_eq!(files.value, vec![file.clone()]);
                files.value
            };
            let (cold, first) = capture_query_reads(analyzer, read);
            assert_eq!(first.persistence_refusals(), 0, "{:?}", first.keys());
            assert_eq!(first.execution_dependences(), 0, "{:?}", first.keys());
            let first_keys = first.publishable_keys().expect("package proof must be persistable")
                .into_iter().collect::<HashSet<_>>();
            let host = analyzer.inner.derivations().unwrap();
            let kind = super::super::route_kinds::RustPackageUnits::ID;
            let before = host.counters(kind);
            let (warm, second) = capture_query_reads(analyzer, read);
            assert_eq!(cold, warm);
            assert_eq!(second.persistence_refusals(), 0, "{:?}", second.keys());
            assert_eq!(second.execution_dependences(), 0, "{:?}", second.keys());
            assert_eq!(first_keys, second.publishable_keys().unwrap().into_iter().collect::<HashSet<_>>());
            let after = host.counters(kind);
            assert_eq!(
                (before.current_hits, before.verified_unchanged, before.recomputed),
                (after.current_hits, after.verified_unchanged, after.recomputed),
                "unchanged certified package query must replay its memo, without demanding again",
            );
            // The admission gate runs before hitting that same package memo.
            // Include a non-.rs path: it is outside the old source predicate.
            for (path, source) in [
                ("src/lib.rs", "mod hidden; pub fn f() {}\n"),
                ("Cargo.toml", "[package]\nname='changed'\nversion='0.1.0'\n"),
                ("target-source.txt", "pub fn extra_root() {}\n"),
            ] {
                let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
                operation.ready.inventory.with_owned_temp_write(|conn| {
                    conn.execute("INSERT OR REPLACE INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',1,?1,?2,zeroblob(32),zeroblob(32))", rusqlite::params![path, oid.to_string()])?;
                    Ok(())
                })?;
                assert!(analyzer.package_view().certified_files_in_package("package_test", None).is_err(), "changed input admitted: {path}");
                assert!(analyzer.package_view().certified_contains(&file, None).is_err(), "changed input admitted: {path}");
                operation.ready.inventory.with_owned_temp_write(|conn| {
                    conn.execute("DELETE FROM temp.selected_resolution_content_mounts WHERE persisted_relative_path=?1", [path])?;
                    Ok(())
                })?;
            }
            Ok(())
        }).unwrap();
    }

    #[test]
    #[hardwon("#11825: narrowed policy units could not replay Main-only route membership")]
    fn main_route_prefill_replays_cold_scoped_configuration_and_external_calls() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer, ReadLedger};
        use std::sync::Arc;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"route_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(
            analyzer.project().root(),
            "src/lib.rs",
        );
        let _outer = AnalyzerQueryScope::new(analyzer);

        let ledger = Arc::new(ReadLedger::new());
        let _consumer = AnalyzerQueryScope::with_read_ledger(analyzer, ledger.clone());
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
            .analyzer_store()
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        operation
            .with_rust_forward_crate_scope(&keys, &cancellation, |operation| {
                analyzer.operation_read_frame(operation)
            }, || {
                assert!(analyzer.file_routes(&file, None).unwrap().is_complete());
                let key = RustUnitConfigurationKey {
                    manifest_path: "Cargo.toml".into(),
                    target_kind: "lib".into(),
                    target_name: "route_test".into(),
                };
                let answer = analyzer
                    .inner
                    .derivations()
                    .unwrap()
                    .demand_in_operation::<RustUnitConfiguration>(analyzer, &operation, &key);
                assert!(matches!(
                    answer,
                    Demanded::Available {
                        value: Handle::Retained(_),
                        ..
                    }
                ));
                assert!(matches!(super::super::external_calls::selected_absolute_root(
                        analyzer,
                        &operation,
                        &file,
                        "std",
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                        Some(&cancellation)
                    ), Some(brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_rows::RustAbsoluteRoot::Standard(path)) if path == ["std"]));
                Ok(())
            })
            .unwrap();
        let reads = ledger
            .publishable_keys()
            .expect("cold narrowed consumer must publish reusable reads");
        assert!(
            reads
                .iter()
                .any(|read| format!("{read:?}").contains("rust_unit_configuration")),
            "configuration read absent: {reads:?}"
        );
    }

    #[test]
    #[hardwon("#11825: an existing Main route memo replayed under changed source or configuration")]
    fn route_content_oid_comparison_rejects_replacements_and_allows_identical_stage() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"route_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}\n")
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(
            analyzer.project().root(),
            "src/lib.rs",
        );
        let _outer = AnalyzerQueryScope::new(analyzer);
        analyzer
            .file_routes(&file, Some(&|| !cancellation.is_cancelled()))
            .unwrap();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
            .analyzer_store()
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let inventory = &operation.ready.inventory;
        assert!(analyzer.route_replay_content(inventory).is_ok());
        let stage_before = inventory.staged_read_epoch();
        inventory.with_owned_temp_transaction(|conn| {
            conn.execute("INSERT INTO temp.selected_resolution_stage_producers(host_ordinal,bridge_identity,content_digest) SELECT mount_ordinal,zeroblob(32),zeroblob(32) FROM temp.selected_resolution_mounts WHERE persisted_relative_path='src/lib.rs'", [])?;
            Ok(brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionTempTransaction::Commit(()))
        }).unwrap();
        assert_eq!(
            inventory.staged_read_epoch(),
            stage_before,
            "producer-only metadata does not publish fact content"
        );
        let replay = analyzer.route_replay_content(inventory);
        assert!(
            replay.is_ok(),
            "same-content producer metadata must admit: {replay:?}"
        );
        let recorded = replay.unwrap();
        inventory.with_owned_temp_transaction(|conn| {
            conn.execute("DELETE FROM temp.selected_resolution_stage_producers", [])?;
            Ok(brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionTempTransaction::Commit(()))
        }).unwrap();
        assert_eq!(inventory.staged_read_epoch(), stage_before);
        assert!(
            inventory
                .selected_content_comparisons(
                    &[],
                    brokk_bifrost_rust::cargo_routes::is_rust_source_path
                )
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            analyzer.route_replay_content(inventory).unwrap(),
            recorded,
            "a disappearing producer must not erase its recorded comparison path"
        );
        let mut absent = recorded[0].clone();
        absent.path = Some("src/not-in-main.rs".into());
        let absent_rows = inventory
            .selected_content_comparisons(
                &[absent],
                brokk_bifrost_rust::cargo_routes::is_rust_source_path,
            )
            .unwrap();
        assert!(
            absent_rows
                .iter()
                .any(|row| row.main_oid.is_none() && !row.unchanged()),
            "a recorded path absent from current rows must still re-read Main: {absent_rows:?}"
        );
        let mut unknown = recorded[0].clone();
        unknown.selected_oid = None;
        let unknown_rows = inventory
            .selected_content_comparisons(
                &[unknown],
                brokk_bifrost_rust::cargo_routes::is_rust_source_path,
            )
            .unwrap();
        assert!(
            unknown_rows.iter().any(|row| !row.unchanged()),
            "recorded unknown OIDs fail closed: {unknown_rows:?}"
        );

        // An extension-style freeze overlays every selected file with its Main OID.
        inventory.with_owned_temp_write(|conn| {
            conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) SELECT lang,generation,rel_path,blob_oid,zeroblob(32),zeroblob(32) FROM main.workspace_file_versions WHERE workspace_id=?1 AND lang='rust' AND (input_kind='source' OR file_present=1) AND valid_until IS NULL", [analyzer.inner.workspace_id().as_str()])?;

            Ok(())
        }).unwrap();
        assert!(analyzer.route_replay_content(inventory).is_ok());
        assert!(inventory.proves_configuration_only_selection().unwrap());
        assert!(
            matches!(super::super::external_calls::selected_absolute_root(
                analyzer,
                &operation,
                &file,
                "std",
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                Some(&cancellation)
            ), Some(brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_rows::RustAbsoluteRoot::Standard(path)) if path == ["std"])
        );
        // A non-Rust overlay does not change the Main route answer.
        inventory.with_owned_temp_write(|conn| {
            conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','README.md','removal')", [])?;
            Ok(())
        }).unwrap();
        assert!(
            matches!(super::super::external_calls::selected_absolute_root(
                analyzer,
                &operation,
                &file,
                "std",
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                Some(&cancellation)
            ), Some(brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_rows::RustAbsoluteRoot::Standard(path)) if path == ["std"])
        );
        for (path, source, expected) in [
            (
                "Cargo.toml",
                "[package]\nname='route_test'\nversion='0.1.0'\nedition='2015'\n",
                UnavailableCause::ConfigurationOverlaid,
            ),
            (
                "src/lib.rs",
                "mod newly_added; pub fn f() {}\n",
                UnavailableCause::RustMembershipOverlaid,
            ),
            (
                "src/added.rs",
                "pub fn added() {}\n",
                UnavailableCause::RustMembershipOverlaid,
            ),
        ] {
            let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
            inventory.with_owned_temp_write(|conn| {
                conn.execute("UPDATE temp.selected_resolution_content_mounts SET blob_oid=?2 WHERE persisted_relative_path=?1", rusqlite::params![path, oid.to_string()])?;
                conn.execute("INSERT OR IGNORE INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',1,?1,?2,zeroblob(32),zeroblob(32))", rusqlite::params![path,oid.to_string()])?;
                Ok(())
            }).unwrap();
            let hits_before = analyzer.walk_caches.route_memo_hits();
            assert_eq!(analyzer.route_replay_content(inventory), Err(expected));
            assert!(
                super::super::external_calls::selected_absolute_root(
                    analyzer,
                    &operation,
                    &file,
                    "std",
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                    Some(&cancellation)
                )
                .is_none()
            );
            assert_eq!(
                analyzer.walk_caches.route_memo_hits(),
                hits_before,
                "changed content must not replay the existing Main memo"
            );
            inventory.with_owned_temp_write(|conn| {
                conn.execute("DELETE FROM temp.selected_resolution_content_mounts WHERE persisted_relative_path=?1", [path])?;
                Ok(())
            }).unwrap();
        }
        // A replacement mask without a source OID cannot certify membership.
        inventory.with_owned_temp_write(|conn| {
            conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','src/lib.rs','replacement')", [])?;
            Ok(())
        }).unwrap();
        assert_eq!(
            analyzer.route_replay_content(inventory),
            Err(UnavailableCause::RustMembershipOverlaid)
        );
    }

    #[test]
    #[hardwon("#11825: narrowed policy units could not replay Main-only route membership")]
    fn route_replay_real_editor_buffers_compare_source_and_configuration_oids() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionMountInventoryOutcome;
        use brokk_bifrost_core::analyzer::project::OverlayProject;
        use std::sync::Arc;
        let manifest =
            "[package]\nname = \"route_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        let source = "pub fn f() {}\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", manifest)
            .file("src/lib.rs", source)
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let base = resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        for (path, changed, expected) in [
            ("src/lib.rs", source, None),
            (
                "Cargo.toml",
                "[package]\nname='route_test'\nversion='0.1.0'\nedition='2015'\n",
                Some(UnavailableCause::ConfigurationOverlaid),
            ),
            (
                "src/lib.rs",
                "mod new_child; pub fn f() {}\n",
                Some(UnavailableCause::RustMembershipOverlaid),
            ),
            (
                "src/added.rs",
                "pub fn added() {}\n",
                Some(UnavailableCause::RustMembershipOverlaid),
            ),
        ] {
            let overlay = OverlayProject::new(project.project_dyn());
            assert!(overlay.set(project.file("Cargo.toml").abs_path(), manifest.to_owned()));
            assert!(overlay.set(project.file("src/lib.rs").abs_path(), source.to_owned()));
            assert!(overlay.set(project.file(path).abs_path(), changed.to_owned()));
            let analyzer = base.clone_with_project(Arc::new(overlay.snapshot()));
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let inventory = match analyzer
                .open_selected_rust_inventory(&cancellation)
                .unwrap()
            {
                SelectedResolutionMountInventoryOutcome::Ready(inventory) => inventory,
                _ => panic!("editor buffer inventory unavailable for {path}"),
            };
            if path == "src/added.rs" {
                let compared = inventory
                    .selected_content_comparisons(
                        &[],
                        brokk_bifrost_rust::cargo_routes::is_rust_source_path,
                    )
                    .unwrap();
                assert!(
                    compared
                        .iter()
                        .any(|input| input.path.as_deref() == Some(path)
                            && input.main_oid.is_none()
                            && input.selected_oid.is_some()),
                    "an added buffer must have no Main source row: {compared:?}"
                );
            }
            let actual = analyzer.route_replay_content(&inventory).map(|_| ());
            assert_eq!(
                actual,
                expected.clone().map_or(Ok(()), Err),
                "buffer {path}"
            );
            if expected.is_none() {
                assert!(inventory.proves_configuration_only_selection().unwrap());
                drop(inventory);
                analyzer
                    .file_routes(
                        &project.file("src/lib.rs"),
                        Some(&|| !cancellation.is_cancelled()),
                    )
                    .unwrap();
            }
        }
    }

    thread_local! { static REPLAY_CONFIGURATION_OVERLAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

    fn scoped_replay_opener(
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        snapshots: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots,
        visit: &mut dyn FnMut(&brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>),
    ) -> Result<(), UnavailableCause> {
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(analyzer).expect("Rust replay analyzer");
        let cancellation = CancellationToken::default();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            snapshots,
            &languages,
            &[],
        );
        let failed = |error: brokk_bifrost_analysis::analyzer::store::StoreError| {
            UnavailableCause::Failed(error.to_string().into())
        };
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
            .analyzer_store()
            .open_selected_resolution_operation(input, &cancellation)
            .map_err(failed)?
        else {
            return Err(UnavailableCause::ValidationFailed);
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .map_err(failed)?;
        // Stamps the route recipe and visits the inventory. It asks no route
        // question, so it deliberately enters no read frame.
        operation.with_rust_forward_crate_scope(&keys, &cancellation, |_| Ok(()), || {
            let inventory = &operation.ready.inventory;
            if REPLAY_CONFIGURATION_OVERLAY.get() {
                inventory.with_owned_temp_write(|conn| {
                    conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','Cargo.toml','removal')", [])?;
                    Ok(())
                })?;
            }
            inventory.stamp_declared_rust_route_recipe();
            visit(inventory);
            Ok(())
        }).map_err(failed)
    }

    #[test]
    #[hardwon("#13102: an equal reader binding skipped live configuration File verification")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn configuration_current_hits_recheck_live_files_in_one_binding() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::project_reads::measure_project_io;
        let config = "[build]\nrustflags = [\"--cfg\", \"configuration_test\"]\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"config_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}")
            .file(".cargo/config.toml", config)
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
            .analyzer_store()
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        let host = AnalyzerDerivations::without_declared_recipes(
            &RetentionBudget::for_test_capacity(1_000_000),
        );
        operation.with_rust_forward_crate_scope(&keys, &cancellation, |_| Ok(()), || {
            let inventory = &operation.ready.inventory;
            let _lease = inventory.derivation_read()?;
            assert!(_lease.is_some());
            let binding = inventory.reader_binding()?;
            let key = RustUnitConfigurationKey {
                manifest_path: "Cargo.toml".into(),
                target_kind: "lib".into(),
                target_name: "config_test".into(),
            };
            let demand = || host.demand_in_operation::<RustUnitConfiguration>(analyzer, &operation, &key);
            assert!(matches!(demand(), Demanded::Available { value: Handle::Retained(_), .. }));
            let before = host.counters(RustUnitConfiguration::ID);
            let snapshot = derivation_host::selected_rust_snapshot(inventory).unwrap();
            let inputs = AnalyzerStore::rust_configuration_inputs_on_connection(inventory.connection(), &snapshot)?;
            assert!(inputs.iter().any(|(path, _, _)| path == ".cargo/config.toml"));
            let expected_bytes: usize = inputs.iter().map(|(_, _, bytes)| bytes.len()).sum();
            let (answer, io) = measure_project_io(demand);
            assert!(matches!(answer, Demanded::Available { value: Handle::Retained(_), .. }));
            let warm = host.counters(RustUnitConfiguration::ID);
            assert_eq!(warm.current_hits, before.current_hits + 1);
            assert_eq!(warm.recomputed, before.recomputed);
            assert_eq!(io.source_reads, inputs.len(), "{io:?}; inputs={inputs:?}");
            std::fs::write(analyzer.project().root().join(".cargo/config.toml"), config).unwrap();
            assert_eq!(inventory.reader_binding()?, binding);
            let (answer, equal_io) = measure_project_io(demand);
            assert!(matches!(answer, Demanded::Available { value: Handle::Retained(_), .. }));
            let equal = host.counters(RustUnitConfiguration::ID);
            assert_eq!(equal.current_hits, warm.current_hits + 1);
            assert_eq!(equal.recomputed, warm.recomputed);
            assert_eq!(equal_io.source_reads, inputs.len(), "{equal_io:?}; inputs={inputs:?}");
            println!("config_test: verified_hits=2, inputs_per_hit={}, bytes_per_hit={expected_bytes}, live_file_checks={}, verified_input_bytes={}", inputs.len(), io.source_reads + equal_io.source_reads, 2 * expected_bytes);

            // A disk-only change moves neither selected SQL nor the read lease.
            std::fs::write(analyzer.project().root().join(".cargo/config.toml"), "[build]\nrustflags = [\"--cfg\", \"changed_configuration\"]\n").unwrap();
            assert_eq!(inventory.reader_binding()?, binding);
            let (answer, changed_io) = measure_project_io(demand);
            assert!(matches!(answer, Demanded::Available { .. }));
            assert!(changed_io.source_reads > 0);
            let changed = host.counters(RustUnitConfiguration::ID);
            assert_eq!(changed.current_hits, equal.current_hits);
            assert_eq!(changed.recomputed, equal.recomputed + 1);
            assert_eq!(inventory.reader_binding()?, binding);
            // Recompute still reads the pinned SQL snapshot. Its output may be
            // identical, but it cannot mint a current proof for stale file OIDs.
            assert!(matches!(demand(), Demanded::Available { .. }));
            assert_eq!(host.counters(RustUnitConfiguration::ID).recomputed, changed.recomputed + 1);
            Ok(())
        }).unwrap();
    }

    // Real selected operation, narrowed by the same scope guard as policy consumers.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn scoped_configuration_case(path: &str, reusable: bool) {
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"config_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}")
            .file("build.rs", "fn main() {}")
            .file("Cargo.lock", "version = 3\n")
            .file(
                ".cargo/config.toml",
                "[build]\nrustflags = [\"--cfg\", \"configuration_test\"]\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let analyzer =
            resolve_analyzer::<super::super::RustAnalyzer>(workspace.analyzer()).unwrap();
        let cancellation = CancellationToken::default();
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &[],
        );
        let SelectedResolutionOperationOpenOutcome::Ready(operation) = analyzer
            .analyzer_store()
            .open_selected_resolution_operation(input, &cancellation)
            .unwrap()
        else {
            panic!("operation unavailable")
        };
        let keys = operation
            .rust_crate_keys_for_file(Path::new("src/lib.rs"), &cancellation)
            .unwrap();
        assert!(!keys.is_empty());
        let host = AnalyzerDerivations::without_declared_recipes(
            &RetentionBudget::for_test_capacity(1_000_000),
        );
        host.register_declared_route_recipe_opener(Language::Rust, scoped_replay_opener);
        // Holds its own derivation-read lease and then demands configuration.
        // It asks no route question, so it deliberately enters no read frame.
        operation.with_rust_forward_crate_scope(&keys, &cancellation, |_| Ok(()), || {
            let inventory = &operation.ready.inventory;
            let _lease = inventory.derivation_read()?;
            assert!(!inventory.reader_binding()?.proves_main_selection(), "test must be scoped");
            inventory.stamp_declared_rust_route_recipe();
            let membership = operation.rust_file_configuration_targets(Path::new("src/lib.rs"), &cancellation)?;
            assert!(!membership.targets.is_empty());
            assert!(membership.targets.iter().all(|target| target.cfg_authority == brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_context::RustCfgAuthority::IncompleteBuildScript));
            let key = RustUnitConfigurationKey { manifest_path: "Cargo.toml".into(), target_kind: "lib".into(), target_name: "config_test".into() };
            let answer = host.demand_in_operation::<RustUnitConfiguration>(analyzer, &operation, &key);
            assert!(matches!(answer, Demanded::Available { value: Handle::Retained(_), .. }));
            let mut hashed_inputs = Vec::new();
            let snapshot = derivation_host::selected_rust_snapshot(inventory).unwrap();
            let inputs = AnalyzerStore::rust_configuration_inputs_on_connection(inventory.connection(), &snapshot)?;
            for read in configuration_input_reads(&inputs).unwrap() {
                if let brokk_bifrost_analysis::analyzer::ReadKey::File { rel_path, blob, .. } = read {
                    assert!(brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput::is_native_input(Language::Rust, Path::new(rel_path.as_ref())));
                    hashed_inputs.push(format!("{rel_path} {blob}"));
                }
            }
            hashed_inputs.sort();
            let actual = format!("{}\n", hashed_inputs.join("\n"));
            let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/unit-configuration/expected.txt");
            if std::env::var_os("BIFROST_BLESS").is_some_and(|value| value == "1") { std::fs::write(&golden, &actual).unwrap(); }
            assert_eq!(std::fs::read_to_string(golden).unwrap(), actual, "configuration input golden");
            inventory.with_owned_temp_write(|conn| {
                if path == ".cargo/config.toml" {
                    let changed = git2::Oid::hash_object(git2::ObjectType::Blob, b"[build]\nrustflags = [\"--cfg\", \"changed_configuration\"]\n").unwrap();
                    conn.execute("INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',?1,?2,?3,zeroblob(32),zeroblob(32))", rusqlite::params![snapshot.generation.get(), path, changed.to_string()])?;
                } else {
                    conn.execute("INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust',?1,'removal')", [path])?;
                }
                Ok(())
            })?;
            inventory.stamp_declared_rust_route_recipe();
            let binding = inventory.reader_binding()?;
            assert_eq!(inventory.proves_configuration_route_recipe(&binding), reusable);
            let answer = host.demand_in_operation::<RustUnitConfiguration>(analyzer, &operation, &key);
            if reusable {
                assert!(matches!(answer, Demanded::Available { value: Handle::Retained(_), .. }));
            } else {
                assert!(matches!(answer, Demanded::Unavailable(UnavailableCause::ConfigurationOverlaid)), "configuration overlays must not return stale configuration");
            }
            Ok(())
        }).unwrap();
        drop(operation);
        let key = RustUnitConfigurationKey {
            manifest_path: "Cargo.toml".into(),
            target_kind: "lib".into(),
            target_name: "config_test".into(),
        };
        use brokk_bifrost_analysis::analyzer::derivation_host::ReplayResult;
        REPLAY_CONFIGURATION_OVERLAY.set(false);
        let _replay_scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
        assert!(matches!(
            host.replay(
                analyzer,
                RustUnitConfiguration::ID,
                &RustUnitConfiguration::question(&key)
            ),
            ReplayResult::Identity(_)
        ));
        REPLAY_CONFIGURATION_OVERLAY.set(true);
        let replay = host.replay(
            analyzer,
            RustUnitConfiguration::ID,
            &RustUnitConfiguration::question(&key),
        );
        REPLAY_CONFIGURATION_OVERLAY.set(false);
        assert!(
            matches!(replay, ReplayResult::Missing(_)),
            "new configuration overlay must refuse replay"
        );
    }

    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_source_overlay_reuses_configuration() {
        scoped_configuration_case("src/lib.rs", true);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_manifest_overlay_refuses_configuration() {
        scoped_configuration_case("Cargo.toml", false);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_cargo_config_overlay_refuses_configuration() {
        scoped_configuration_case(".cargo/config", false);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_cargo_config_toml_overlay_refuses_configuration() {
        scoped_configuration_case(".cargo/config.toml", false);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_build_script_cfg_is_incomplete() {
        scoped_configuration_case("src/lib.rs", true);
    }
    #[test]
    #[hardwon("#11825: scoped operations refused configuration-only derivations as UnprovedStage")]
    fn scoped_replay_new_configuration_overlay_refuses() {
        scoped_configuration_case("src/lib.rs", true);
    }
}
