use super::activation_read_tests::{
    guard_fixture_catalog, guard_fixture_pack, guard_fixture_request,
};
use super::*;
use crate::analyzer::WorkspaceAnalyzer;
use crate::analyzer::packs_document::{
    WorkspaceActivationSources, activate_selected_installed_workspace_semantic_sources_in_catalog,
    activate_selected_workspace_semantic_sources_in_catalog, parse_workspace_packs_config,
};
use crate::analyzer::semantic_model::SemanticModelActivationRead;
use crate::analyzer::{AnalyzerConfig, DependencyPackEcosystem};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use proptest_state_machine::{ReferenceStateMachine, StateMachineTest, prop_state_machine};
use std::collections::BTreeSet;

// This oracle stores caller intent, never an observed runtime key or Read.
#[derive(Clone, Debug, Default)]
struct Model {
    selected: Option<&'static str>,
    intent: Option<&'static str>,
    has_source: bool,
    workspace_source: bool,
    host_bound: bool,
    closed: bool,
}
#[derive(Clone, Debug)]
enum Op {
    Begin,
    Warm,
    ExplicitCallback,
    WorkspaceSelection,
    Refresh,
    Close,
    Retire,
    Successor,
    Update,
    Cancel,
    Deadline,
    Repair,
    CompetingWrite,
    DisableCargo,
    DisableInstalledCargo,
    ConflictingSibling,
    ConflictingInstalledSibling,
    EmptyPrelude,
    StaleHost,
}
struct Reference;
impl ReferenceStateMachine for Reference {
    type State = Model;
    type Transition = Op;
    fn init_state() -> BoxedStrategy<Model> {
        Just(Model::default()).boxed()
    }
    fn transitions(state: &Model) -> BoxedStrategy<Op> {
        if state.closed {
            return prop_oneof![Just(Op::Begin), Just(Op::Cancel), Just(Op::Deadline)].boxed();
        }
        let mut choices = vec![
            (1, Just(Op::Begin).boxed()),
            (1, Just(Op::Warm).boxed()),
            (2, Just(Op::ExplicitCallback).boxed()),
            (5, Just(Op::WorkspaceSelection).boxed()),
            (2, Just(Op::Repair).boxed()),
            (1, Just(Op::CompetingWrite).boxed()),
            (1, Just(Op::Cancel).boxed()),
            (1, Just(Op::Deadline).boxed()),
            (1, Just(Op::Close).boxed()),
            (1, Just(Op::Retire).boxed()),
            (1, Just(Op::EmptyPrelude).boxed()),
        ];
        if state.has_source {
            choices.extend([
                (1, Just(Op::Refresh).boxed()),
                (1, Just(Op::Successor).boxed()),
                (1, Just(Op::Update).boxed()),
            ]);
        }
        if state.workspace_source {
            choices.extend([
                (6, Just(Op::DisableCargo).boxed()),
                (6, Just(Op::DisableInstalledCargo).boxed()),
            ]);
            if state.intent == Some("machine.selected") {
                choices.extend([
                    (8, Just(Op::ConflictingSibling).boxed()),
                    (8, Just(Op::ConflictingInstalledSibling).boxed()),
                ]);
            }
        }
        if !state.host_bound {
            choices.push((1, Just(Op::StaleHost).boxed()));
        }
        proptest::strategy::Union::new_weighted(choices).boxed()
    }
    fn preconditions(state: &Model, op: &Op) -> bool {
        if state.closed {
            return matches!(op, Op::Begin | Op::Cancel | Op::Deadline);
        }
        match op {
            Op::Refresh | Op::Successor | Op::Update => state.has_source,
            Op::DisableCargo | Op::DisableInstalledCargo => state.workspace_source,
            Op::ConflictingSibling | Op::ConflictingInstalledSibling => {
                state.workspace_source && state.intent == Some("machine.selected")
            }
            Op::StaleHost => !state.host_bound,
            _ => true,
        }
    }
    fn apply(mut state: Model, op: &Op) -> Model {
        match op {
            Op::ExplicitCallback | Op::WorkspaceSelection => {
                state.selected = Some("machine.selected");
                state.intent = state.selected;
                state.has_source = true;
                state.workspace_source = matches!(op, Op::WorkspaceSelection);
                state.host_bound = true;
            }
            Op::Repair => {
                state.selected = Some("machine.repaired");
                state.intent = state.selected;
                state.has_source = true;
                state.workspace_source = false;
                state.host_bound = true;
            }
            Op::DisableCargo | Op::DisableInstalledCargo | Op::EmptyPrelude => {
                state.selected = None;
                state.intent = None;
                state.has_source = true;
                state.workspace_source = true;
                state.host_bound = true;
            }
            Op::Refresh | Op::Successor | Op::Update => state.selected = state.intent,
            Op::Close | Op::Retire => state.closed = true,
            Op::CompetingWrite => state.host_bound = true,
            Op::Begin
            | Op::Warm
            | Op::Cancel
            | Op::Deadline
            | Op::StaleHost
            | Op::ConflictingSibling
            | Op::ConflictingInstalledSibling => {}
        }
        state
    }
}

fn machine_request() -> SemanticModelActivationRequest {
    let mut request = guard_fixture_request();
    request.evidence[0].target = Some("machine-selected".into());
    request
}

fn machine_catalog() -> SemanticPackCatalog {
    let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
    for (id, target) in [
        ("machine.selected", "machine-selected"),
        ("machine.unselected", "machine-other"),
    ] {
        let mut source = super::assumed_toolchain_tests::pack(
            id,
            "1.0.0",
            serde_json::json!([{"targets":[target]}]),
        );
        source["compatibility"]["toolchains"] = serde_json::json!([]);
        let pack = crate::test_support::compile_semantic_pack_fixture(
            serde_json::to_vec(&source).unwrap(),
        );
        catalog
            .register_session_pack(
                &pack,
                &super::super::SessionPackSource {
                    kind: super::super::SessionPackSourceKind::Embedded,
                    source_id: id.into(),
                },
            )
            .unwrap();
    }
    catalog
}

struct Live {
    workspace: WorkspaceAnalyzer,
    catalogs: Vec<Arc<SemanticPackCatalog>>,
    trace: Vec<Op>,
    root: tempfile::TempDir,
}
impl Live {
    fn cache(&self) -> &SemanticModelRuntimeCache {
        self.workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models()
    }
    fn raw(&mut self, catalog: Arc<SemanticPackCatalog>) {
        let (outcome, _) = acquire_active_semantic_models_with_read(
            self.workspace.analyzer(),
            &catalog,
            None,
            &machine_request(),
            &CancellationToken::default(),
        );
        assert!(
            matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }),
            "first activation must accept its own repair: {:?}: {outcome:?}",
            self.trace
        );
        self.catalogs.push(catalog);
    }
    fn sources(&mut self, op: &Op) {
        let conflict = matches!(op, Op::ConflictingSibling | Op::ConflictingInstalledSibling);
        let installed = matches!(
            op,
            Op::DisableInstalledCargo | Op::ConflictingInstalledSibling
        );
        let enabled = matches!(op, Op::WorkspaceSelection);
        let disabled = matches!(op, Op::DisableCargo | Op::DisableInstalledCargo);
        let packs = parse_workspace_packs_config(if conflict {
            r#"{"schema_version":1,"ecosystems":["cargo","npm"]}"#
        } else if enabled {
            r#"{"schema_version":1,"ecosystems":["cargo"]}"#
        } else {
            r#"{"schema_version":1,"ecosystems":[]}"#
        })
        .unwrap();
        let sources = WorkspaceActivationSources {
            catalog_root: self.root.path(),
            workspace_model_root: None,
            config: Some(&packs),
            intrinsic_shipped_models: false,
        };
        let mut request = machine_request();
        if conflict {
            request.evidence[0].target = Some("machine-other".into());
        }
        let evidence = if enabled || conflict {
            request.evidence.as_slice()
        } else {
            &[]
        };
        let scope = if conflict {
            &[DependencyPackEcosystem::Npm][..]
        } else if disabled {
            &[DependencyPackEcosystem::Cargo][..]
        } else {
            &DependencyPackEcosystem::ALL[..]
        };
        let result = if installed {
            let transaction = self.workspace.begin_semantic_model_activation_at_revision(
                self.workspace.semantic_model_activation_revision(),
            );
            activate_selected_installed_workspace_semantic_sources_in_catalog(
                &transaction,
                &AnalyzerConfig::default(),
                &self.catalogs[0],
                sources,
                evidence,
                &CancellationToken::default(),
                scope,
            )
            .map(|activation| activation.map(|installed| installed.activation))
        } else {
            activate_selected_workspace_semantic_sources_in_catalog(
                &self.workspace,
                &AnalyzerConfig::default(),
                &self.catalogs[0],
                sources,
                evidence,
                &CancellationToken::default(),
                scope,
            )
        };
        assert!(result.is_ok(), "{:?}: {result:?}", self.trace);
    }
}
struct Test;
impl StateMachineTest for Test {
    type SystemUnderTest = Live;
    type Reference = Reference;
    fn init_test(_: &Model) -> Live {
        let root = tempfile::tempdir().unwrap();
        Live {
            workspace: WorkspaceAnalyzer::build_ephemeral_footgun(
                Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap()),
                AnalyzerConfig::default(),
            )
            .unwrap(),
            catalogs: vec![Arc::new(machine_catalog())],
            trace: Vec::new(),
            root,
        }
    }
    fn apply(mut live: Live, model: &Model, op: Op) -> Live {
        live.trace.push(op.clone());
        match op {
            Op::Begin if model.closed => {
                let (outcome, read) = acquire_active_semantic_models_with_read(
                    live.workspace.analyzer(),
                    &live.catalogs[0],
                    None,
                    &machine_request(),
                    &CancellationToken::default(),
                );
                assert!(!matches!(
                    outcome,
                    SemanticModelRuntimeOutcome::Ready { .. }
                ));
                assert!(read.snapshot().is_none());
            }
            Op::Begin | Op::Warm => {
                let cache = live.cache();
                let (_producer, previous) = cache.begin_activation_with_previous(false);
                assert!(cache.activation_observation().producer_live);
                if matches!(op, Op::Warm) {
                    assert!(cache.publish_activation_progress(
                        SemanticModelActivationRead::pending(cache.snapshot())
                    ));
                    let slot = cache.worker_slot();
                    let claim = slot.claim().unwrap();
                    let exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let worker_exited = Arc::clone(&exited);
                    let gate = Arc::clone(&cache.activation);
                    let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
                    let worker = std::thread::spawn(move || {
                        let admitted = gate.acquire(None, || waiting_tx.send(()).unwrap()).unwrap();
                        assert!(admitted.is_some());
                        drop(admitted);
                        worker_exited.store(true, std::sync::atomic::Ordering::Release);
                    });
                    assert!(claim.register(worker, exited).unwrap());
                    waiting_rx.recv().unwrap();
                    assert!(cache.restore_cancelled_activation(previous));
                    drop(_producer);
                    slot.drain_for_test().unwrap();
                    return live;
                }
                assert!(cache.restore_cancelled_activation(previous));
            }
            Op::ExplicitCallback => {
                let catalog = Arc::clone(&live.catalogs[0]);
                let transaction = live.workspace.begin_semantic_model_activation_at_revision(
                    live.workspace.semantic_model_activation_revision(),
                );
                let outcome = transaction
                    .selection_token()
                    .acquire_active_semantic_models(
                        catalog,
                        None,
                        &machine_request(),
                        &CancellationToken::default(),
                    );
                assert!(
                    matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }),
                    "{outcome:?}"
                );
            }
            Op::WorkspaceSelection
            | Op::EmptyPrelude
            | Op::DisableCargo
            | Op::DisableInstalledCargo
            | Op::ConflictingSibling
            | Op::ConflictingInstalledSibling => live.sources(&op),
            Op::Repair => {
                let catalog = Arc::new(guard_fixture_catalog("machine.repaired"));
                catalog.invalidate_semantic_index_for_test();
                live.raw(catalog);
            }
            Op::CompetingWrite => {
                let catalog = Arc::new(guard_fixture_catalog("machine.refused"));
                let other = Arc::clone(&catalog);
                let extra = guard_fixture_pack("machine.concurrent");
                *live.cache().acquisition_observer.lock().unwrap() =
                    Some((
                        "catalog sampled",
                        Arc::new(move || {
                            std::thread::scope(|threads| {
                                threads
                                    .spawn(|| {
                                        other.register_session_pack(
                        &extra, &super::super::SessionPackSource {
                            kind: super::super::SessionPackSourceKind::Embedded,
                            source_id: "machine.concurrent".into(),
                        }).unwrap()
                                    })
                                    .join()
                                    .unwrap()
                            });
                        }),
                    ));
                let (outcome, read) = acquire_active_semantic_models_with_read(
                    live.workspace.analyzer(),
                    &catalog,
                    None,
                    &machine_request(),
                    &CancellationToken::default(),
                );
                assert!(
                    matches!(outcome, SemanticModelRuntimeOutcome::Unavailable(_)),
                    "{outcome:?}"
                );
                assert!(
                    read.snapshot().is_none(),
                    "a refused B must never answer using A"
                );
                assert!(matches!(
                    read.overlay_read(),
                    SemanticModelOverlayRead::Unavailable(_)
                ));
                live.catalogs.push(catalog);
            }
            Op::Cancel | Op::Deadline => {
                let cancellation = if matches!(op, Op::Cancel) {
                    let cancellation = CancellationToken::default();
                    cancellation.cancel();
                    cancellation
                } else {
                    CancellationToken::default().with_deadline(Instant::now())
                };
                let (outcome, read) = acquire_active_semantic_models_with_read(
                    live.workspace.analyzer(),
                    &live.catalogs[0],
                    None,
                    &machine_request(),
                    &cancellation,
                );
                assert!(
                    matches!(outcome, SemanticModelRuntimeOutcome::Cancelled(_)),
                    "{outcome:?}"
                );
                assert!(read.snapshot().is_none());
            }
            Op::Retire => live.cache().retire_activation_producer(),
            Op::Close => {
                let cache = live.cache();
                let (_producer, _) = cache.begin_activation_with_previous(false);
                let slot = cache.worker_slot();
                let claim = slot.claim().unwrap();
                let exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let worker_exited = Arc::clone(&exited);
                let gate = Arc::clone(&cache.activation);
                let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
                let worker = std::thread::spawn(move || {
                    let admitted = gate.acquire(None, || waiting_tx.send(()).unwrap()).unwrap();
                    assert!(
                        admitted.is_none(),
                        "close must wake the queued warm before the caller releases its guard"
                    );
                    worker_exited.store(true, std::sync::atomic::Ordering::Release);
                });
                assert!(claim.register(worker, exited).unwrap());
                waiting_rx.recv().unwrap();
                cache.retire_activation_producer();
                slot.drain_for_test().unwrap();
            }
            Op::Refresh => {
                live.workspace
                    .refresh_selected_catalog_source(None, None)
                    .unwrap();
            }
            Op::Successor => {
                let next = WorkspaceAnalyzer::build_ephemeral_footgun(
                    Arc::new(crate::FilesystemProject::new(live.root.path().to_owned()).unwrap()),
                    AnalyzerConfig::default(),
                )
                .unwrap();
                if let Some(host) = live.cache().host_activation() {
                    next.bind_host_activation_context(host).unwrap();
                }
                let next_cache = next.analyzer().snapshot_caches().unwrap().semantic_models();
                next_cache.mark_successor_unarmed();
                live.cache()
                    .retire_and_handoff_catalog_selection_to(next_cache);
                live.workspace = next;
                live.workspace
                    .refresh_selected_catalog_source(None, None)
                    .unwrap();
            }
            Op::Update => {
                let old = std::mem::replace(
                    &mut live.workspace,
                    WorkspaceAnalyzer::Multi(Box::default()),
                );
                live.workspace = old.update_all();
                live.workspace
                    .refresh_selected_catalog_source(None, None)
                    .unwrap();
            }
            Op::StaleHost => {
                let revision = live.workspace.semantic_model_activation_revision();
                let cache = live.cache();
                let (arrived_tx, arrived_rx) = std::sync::mpsc::channel();
                let (resume_tx, resume_rx) = std::sync::mpsc::channel();
                let resume_rx = Mutex::new(resume_rx);
                *cache.acquisition_observer.lock().unwrap() = Some((
                    "host validated",
                    Arc::new(move || {
                        arrived_tx.send(()).unwrap();
                        resume_rx.lock().unwrap().recv().unwrap();
                    }),
                ));
                let mut request = machine_request();
                request.host_activation = super::super::HostActivationContext::from_inventory(
                    super::super::VerifiedFirstPartyReleaseInventory::compiled_default().unwrap(),
                    live.workspace.retention_budget(),
                )
                .unwrap();
                std::thread::scope(|threads| {
                    let attempt = threads.spawn(|| {
                        let transaction = live
                            .workspace
                            .begin_semantic_model_activation_at_revision(revision);
                        transaction
                            .selection_token()
                            .acquire_active_semantic_models(
                                Arc::clone(&live.catalogs[0]),
                                None,
                                &request,
                                &CancellationToken::default(),
                            )
                    });
                    arrived_rx.recv().unwrap();
                    cache.invalidate_dependency_pack_state(&[Language::Java]);
                    resume_tx.send(()).unwrap();
                    assert!(!matches!(
                        attempt.join().unwrap(),
                        SemanticModelRuntimeOutcome::Ready { .. }
                    ));
                });
            }
        }
        live
    }
    fn check_invariants(live: &Live, model: &Model) {
        let selected = live
            .cache()
            .snapshot()
            .map(|snapshot| {
                snapshot
                    .active_models()
                    .shards()
                    .iter()
                    .map(|shard| shard.manifest.pack_id.clone())
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default();
        let expected = model
            .selected
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            selected, expected,
            "selected models disagree after {:?}",
            live.trace
        );
        assert_eq!(
            live.cache().activation_retired(),
            model.closed,
            "{:?}",
            live.trace
        );
        let host = live.cache().host_activation();
        assert_eq!(
            host.is_some(),
            model.host_bound,
            "stale host binding: {:?}",
            live.trace
        );
        if let Some(host) = host {
            assert_eq!(
                host.identity(),
                super::super::LIBRARY_NONE_APPROVAL_IDENTITY
            );
        }
    }
}
prop_state_machine! {
    #![proptest_config(Config {
        cases: 32, failure_persistence: None, rng_seed: RngSeed::Fixed(0x14377), max_shrink_iters: 256,
        max_shrink_time: 30_000, ..Config::default()
    })]
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#14377: owner lifecycle sequences must settle scoped removals and accept only their own repairs")]
    fn selected_operation_reference_sequences(sequential 3..14usize => Test);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14377: scoped full and installed workspace operations must consume pinned sibling evidence"
)]
fn scoped_workspace_evidence_matches_whole_replay() {
    let mut failures = Vec::new();
    for op in [Op::ConflictingSibling, Op::ConflictingInstalledSibling] {
        let label = format!("{op:?}");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Test::test_sequential(
                Config::default(),
                Model::default(),
                vec![Op::WorkspaceSelection, op, Op::Refresh],
                None,
            );
        }));
        if result.is_err() {
            failures.push(label);
        }
    }
    assert!(
        failures.is_empty(),
        "pinned sibling evidence changed: {failures:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14377: an empty scoped disable must settle removed models before whole replay"
)]
fn scoped_empty_removal_matches_whole_replay() {
    let mut failures = Vec::new();
    for op in [Op::DisableCargo, Op::DisableInstalledCargo] {
        let label = format!("{op:?}");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Test::test_sequential(
                Config::default(),
                Model::default(),
                vec![Op::WorkspaceSelection, op, Op::Refresh],
                None,
            );
        }));
        if result.is_err() {
            failures.push(label);
        }
    }
    assert!(
        failures.is_empty(),
        "removed models were still served: {failures:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14377: inner catalog scopes hid own repairs from the outer publication fence"
)]
fn outer_acquisition_routes_open_exactly_one_receipt() {
    use super::super::catalog::publication_scopes_opened_for_test;
    for route in [
        "raw",
        "transaction",
        "workspace-full",
        "workspace-installed",
        "prepared-install",
    ] {
        let mut live = Test::init_test(&Model::default());
        if route == "prepared-install" {
            live.sources(&Op::WorkspaceSelection);
        }
        live.catalogs[0].invalidate_semantic_index_for_test();
        let before = publication_scopes_opened_for_test();
        match route {
            "raw" => live.raw(Arc::clone(&live.catalogs[0])),
            "transaction" => {
                let transaction = live.workspace.begin_semantic_model_activation();
                let outcome = transaction
                    .selection_token()
                    .acquire_active_semantic_models(
                        Arc::clone(&live.catalogs[0]),
                        None,
                        &machine_request(),
                        &CancellationToken::default(),
                    );
                assert!(
                    matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }),
                    "{outcome:?}"
                );
            }
            "workspace-full" => live.sources(&Op::WorkspaceSelection),
            "workspace-installed" => {
                let transaction = live.workspace.begin_semantic_model_activation();
                let packs =
                    parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":["cargo"]}"#)
                        .unwrap();
                let request = machine_request();
                let result = activate_selected_installed_workspace_semantic_sources_in_catalog(
                    &transaction,
                    &AnalyzerConfig::default(),
                    &live.catalogs[0],
                    WorkspaceActivationSources {
                        catalog_root: live.root.path(),
                        workspace_model_root: None,
                        config: Some(&packs),
                        intrinsic_shipped_models: false,
                    },
                    &request.evidence,
                    &CancellationToken::default(),
                    &DependencyPackEcosystem::ALL,
                )
                .unwrap()
                .unwrap();
                assert!(result.activation.outcome.complete());
            }
            "prepared-install" => {
                let transaction = live.workspace.begin_semantic_model_activation();
                let installed = transaction
                    .prepare_selected_catalog_source(None, None)
                    .unwrap()
                    .install()
                    .unwrap();
                assert!(!installed.requires_completion());
                installed.complete().unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(publication_scopes_opened_for_test() - before, 1, "{route}");
        assert!(
            live.workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .unwrap()
                .active_models()
                .shards()
                .iter()
                .any(|shard| shard.manifest.pack_id == "machine.selected"),
            "{route}"
        );
    }
    let catalog = machine_catalog();
    let before = publication_scopes_opened_for_test();
    catalog
        .with_activation_publication(|receipt| {
            let expected = receipt.expected().unwrap();
            assert!(matches!(
                catalog.with_activation_publication(|_| panic!(
                    "inner entry must not open a replacement receipt"
                )),
                Err(super::super::CatalogError::ActivationBindingConflict { .. })
            ));
            assert_eq!(receipt.expected().unwrap(), expected);
        })
        .unwrap();
    assert_eq!(publication_scopes_opened_for_test() - before, 1);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14377: scoped removal must retain the untouched ecosystem's selected models"
)]
fn scoped_removal_keeps_the_surviving_sibling() {
    for installed in [false, true] {
        let live = Test::init_test(&Model::default());
        let mut source =
            super::assumed_toolchain_tests::pack("machine.npm", "1.0.0", serde_json::json!([{}]));
        source["language"] = "javascript".into();
        source["ecosystem"] = "npm".into();
        source["compatibility"]["toolchains"] = serde_json::json!([]);
        let pack = crate::test_support::compile_semantic_pack_fixture(
            serde_json::to_vec(&source).unwrap(),
        );
        live.catalogs[0]
            .register_session_pack(
                &pack,
                &super::super::SessionPackSource {
                    kind: super::super::SessionPackSourceKind::Embedded,
                    source_id: "machine.npm".into(),
                },
            )
            .unwrap();
        let mut request = machine_request();
        let mut npm = request.evidence[0].clone();
        npm.language = "javascript".into();
        npm.ecosystem = "npm".into();
        npm.target = None;
        request.evidence.push(npm);
        let initial =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":["cargo","npm"]}"#)
                .unwrap();
        let surviving =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":["npm"]}"#).unwrap();
        let sources = |config| WorkspaceActivationSources {
            catalog_root: live.root.path(),
            workspace_model_root: None,
            config: Some(config),
            intrinsic_shipped_models: false,
        };
        activate_selected_workspace_semantic_sources_in_catalog(
            &live.workspace,
            &AnalyzerConfig::default(),
            &live.catalogs[0],
            sources(&initial),
            &request.evidence,
            &CancellationToken::default(),
            &DependencyPackEcosystem::ALL,
        )
        .unwrap();
        let ids = || {
            live.workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .unwrap()
                .active_models()
                .shards()
                .iter()
                .map(|shard| shard.manifest.pack_id.clone())
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            ids(),
            BTreeSet::from(["machine.selected".into(), "machine.npm".into()])
        );
        if installed {
            let transaction = live.workspace.begin_semantic_model_activation();
            activate_selected_installed_workspace_semantic_sources_in_catalog(
                &transaction,
                &AnalyzerConfig::default(),
                &live.catalogs[0],
                sources(&surviving),
                &[],
                &CancellationToken::default(),
                &[DependencyPackEcosystem::Cargo],
            )
            .unwrap();
        } else {
            activate_selected_workspace_semantic_sources_in_catalog(
                &live.workspace,
                &AnalyzerConfig::default(),
                &live.catalogs[0],
                sources(&surviving),
                &[],
                &CancellationToken::default(),
                &[DependencyPackEcosystem::Cargo],
            )
            .unwrap();
        }
        assert_eq!(ids(), BTreeSet::from(["machine.npm".into()]));
        live.workspace
            .refresh_selected_catalog_source(None, None)
            .unwrap();
        assert_eq!(ids(), BTreeSet::from(["machine.npm".into()]));
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14377: a scoped withdrawal retained the previous JDK runtime provider"
)]
fn runtime_provider_carry_honors_scoped_withdrawal() {
    let mut live = Test::init_test(&Model::default());
    live.raw(Arc::clone(&live.catalogs[0]));
    let cache = live.cache();
    let active = live
        .workspace
        .analyzer()
        .active_semantic_model_snapshot()
        .unwrap()
        .active_models()
        .clone();
    let request = machine_request();
    let home = live.root.path().join("test-only-jdk-home");
    let mut evidence = request.evidence[0].clone();
    evidence.language = "java".into();
    evidence.ecosystem = "jvm".into();
    let providers = [(home.clone(), evidence)]
        .into_iter()
        .collect::<HashMap<_, _>>();
    let publish =
        |providers: Option<&HashMap<PathBuf, super::super::SemanticModelActivationEvidence>>,
         withdrawn: &[Language]| {
            let _producer = cache.begin_activation();
            let snapshot = cache
                .publish_overlay(
                    live.workspace.analyzer(),
                    OverlayActivation {
                        request: &request,
                        rust_cargo_graph: None,
                    },
                    &active,
                    None,
                    RuntimeArtifactPublication {
                        jdk_artifacts_by_configured_home: providers,
                        withdrawn_dependency_languages: withdrawn,
                        ..Default::default()
                    },
                    &CancellationToken::default(),
                )
                .unwrap();
            cache
                .complete_activation_result(SemanticModelActivationRead::for_test(
                    Some(Arc::clone(&snapshot)),
                    super::super::SemanticModelOverlayStatus::Ready,
                ))
                .unwrap();
            snapshot
        };
    for withdrawn in [&[][..], &[Language::JavaScript][..], &[Language::Java][..]] {
        assert!(
            publish(Some(&providers), &[])
                .jdk_artifact_for_home(&home)
                .is_some()
        );
        let current = publish(None, withdrawn);
        assert_eq!(
            current.jdk_artifact_for_home(&home).is_some(),
            !withdrawn.contains(&Language::Java),
            "{withdrawn:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14377: disabled discovery hid selected runtime inputs and discovery scope from activation reuse"
)]
fn question_slots_and_discovery_bind_independent_key_inputs() {
    use crate::analyzer::DependencyPackWorkspaceContext;
    use crate::analyzer::semantic_model::DependencyPackLimits;
    let live = Test::init_test(&Model::default());
    let mut request = machine_request();
    request.bifrost_version = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
    request.evidence.clear();
    let initial_cancellation = CancellationToken::default();
    assert!(
        live.workspace
            .activate_dependency_packs(
                &AnalyzerConfig::default(),
                &[],
                DependencyPackWorkspaceContext {
                    catalog: &*live.catalogs[0],
                    persistence: None,
                    activation: &request,
                    limits: DependencyPackLimits::default(),
                    cancellation: &initial_cancellation,
                },
            )
            .complete()
    );
    let transaction = live.workspace.begin_semantic_model_activation();
    let mut configured = AnalyzerConfig::default();
    configured.python.runtime_environments.push(
        brokk_bifrost_core::analyzer::config::PythonRuntimeEnvironmentConfig {
            source_root: "test-only-runtime".into(),
            artifacts: vec![],
            declared_environment: None,
        },
    );
    let disabled = parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
    transaction
        .ensure_workspace_source(
            &live.catalogs[0],
            &configured,
            WorkspaceActivationSources {
                catalog_root: live.catalogs[0].root(),
                workspace_model_root: None,
                config: Some(&disabled),
                intrinsic_shipped_models: false,
            },
            &[],
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
            &[DependencyPackEcosystem::Python],
            crate::analyzer::workspace::DependencyPackPublicationKind::Subset,
        )
        .unwrap();
    let inputs = ActivationInputs::from(request.clone());
    let cancellation = CancellationToken::default();
    let context = DependencyPackWorkspaceContext {
        catalog: &*live.catalogs[0],
        persistence: None,
        activation: &request,
        limits: DependencyPackLimits::default(),
        cancellation: &cancellation,
    };
    assert!(
        DependencyActivationKey::current_operation(
            &AnalyzerConfig::default(),
            &[],
            &context,
            &inputs,
            live.cache()
        )
        .is_none(),
        "a requested runtime must verify even when discovery is disabled and the fallback config has none"
    );
    let plain = AnalyzerConfig::default();
    let questions = vec![SelectedDependencyActivationInputs {
        ecosystem: DependencyPackEcosystem::Python,
        config: Arc::new(plain.clone()),
        limits: DependencyPackLimits::default(),
        inputs: Arc::new(inputs.clone()),
    }];
    let disabled_key = DependencyActivationKey::prospective_update(
        &plain,
        &questions,
        &[],
        &context,
        &inputs,
        live.cache(),
    )
    .unwrap();
    let enabled_key = DependencyActivationKey::prospective_update(
        &plain,
        &questions,
        &[DependencyPackEcosystem::Python],
        &context,
        &inputs,
        live.cache(),
    )
    .unwrap();
    assert!(
        disabled_key != enabled_key,
        "discovery eligibility is an independent input to the same key"
    );
}

#[cfg(test)]
mod python_publication {
    use super::*;
    use crate::analyzer::DependencyPackWorkspaceContext;
    use crate::analyzer::semantic_model::CatalogOpenMode;
    use crate::analyzer::store::{
        WorkspaceId, WorkspaceSnapshots, workspace_inputs::WorkspaceConfigurationInput,
    };
    use crate::analyzer::workspace::PreparedDependencyRuntime;
    use brokk_bifrost_store::analyzer::store::python_runtime::test_support::empty_python_snapshot;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    enum Phase {
        #[default]
        Live,
        Retiring,
        Finished,
        Closed,
    }

    #[derive(Clone, Copy, Debug)]
    enum Step {
        Observe,
        CommitAgainstCatalogWriter { wal: bool, read_only: bool },
        SplitStore,
        RuntimeFailure,
        FinishRetirement,
        Retry,
        Close,
    }

    struct PythonReference<const CHECK: u8>;
    impl<const CHECK: u8> ReferenceStateMachine for PythonReference<CHECK> {
        type State = Phase;
        type Transition = Step;

        fn init_state() -> BoxedStrategy<Phase> {
            Just(Phase::Live).boxed()
        }

        fn transitions(phase: &Phase) -> BoxedStrategy<Step> {
            match CHECK {
                1 => prop_oneof![
                    1 => Just(Step::Observe),
                    4 => (any::<bool>(), any::<bool>()).prop_map(|(wal, read_only)| {
                        Step::CommitAgainstCatalogWriter { wal, read_only }
                    }),
                ]
                .boxed(),
                2 => prop_oneof![Just(Step::Observe), Just(Step::SplitStore)].boxed(),
                _ => match phase {
                    Phase::Live => {
                        prop_oneof![Just(Step::Observe), Just(Step::RuntimeFailure)].boxed()
                    }
                    Phase::Retiring => prop_oneof![
                        Just(Step::FinishRetirement),
                        Just(Step::Retry),
                        Just(Step::Close)
                    ]
                    .boxed(),
                    Phase::Finished => {
                        prop_oneof![3 => Just(Step::Retry), 1 => Just(Step::Close)].boxed()
                    }
                    Phase::Closed => prop_oneof![Just(Step::Observe), Just(Step::Retry)].boxed(),
                },
            }
        }

        fn preconditions(phase: &Phase, step: &Step) -> bool {
            match step {
                Step::RuntimeFailure => *phase == Phase::Live,
                Step::FinishRetirement => *phase == Phase::Retiring,
                Step::Retry => *phase != Phase::Live,
                Step::Close => matches!(phase, Phase::Retiring | Phase::Finished),
                _ => true,
            }
        }

        fn apply(phase: Phase, step: &Step) -> Phase {
            match step {
                Step::RuntimeFailure if CHECK == 3 => Phase::Finished,
                Step::RuntimeFailure => Phase::Retiring,
                Step::FinishRetirement => Phase::Finished,
                Step::Retry | Step::Close => Phase::Closed,
                _ => phase,
            }
        }
    }

    fn root_input() -> WorkspaceConfigurationInput {
        WorkspaceConfigurationInput::new(
            ".bifrost/runtime-test".into(),
            b"runtime-b".to_vec().into_boxed_slice(),
        )
    }

    fn runtime_snapshot(store: &AnalyzerStore) -> crate::analyzer::store::WorkspaceSnapshotId {
        empty_python_snapshot(
            crate::analyzer::store::concrete_store_for_test(store),
            &WorkspaceId("4".repeat(64)),
            "test",
        )
    }

    fn split_store_refusal() {
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let foreign: Arc<AnalyzerStore> = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
        );
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let mut config = AnalyzerConfig::default();
        config.python.runtime_environments.push(
            brokk_bifrost_core::analyzer::config::PythonRuntimeEnvironmentConfig {
                source_root: "runtime".into(),
                artifacts: vec![],
                declared_environment: None,
            },
        );
        let outcome = workspace.activate_python_environment_packs(
            &config,
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: Some(SemanticModelActivationPersistence {
                    store: &foreign,
                    scope_id: "machine",
                }),
                activation: &guard_fixture_request(),
                limits: Default::default(),
                cancellation: &CancellationToken::default(),
            },
        );
        assert!(!outcome.discovery.complete);
        assert!(!outcome.discovery.cancelled);
        assert!(outcome.preparation.is_none());
        assert!(matches!(
            outcome.runtime,
            Some(SemanticModelRuntimeOutcome::Unavailable(_))
        ));
        assert!(foreign.semantic_pack_active_set().unwrap().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: the catalog must exclude independent writers during Python publication"
    )]
    fn python_catalog_writer_journal_modes_and_read_only_refusal() {
        for wal in [false, true] {
            for read_only in [false, true] {
                commit_against_catalog_writer(wal, read_only);
            }
        }
    }

    fn commit_against_catalog_writer(wal: bool, read_only: bool) {
        use std::sync::mpsc::channel;

        let root = tempfile::tempdir().unwrap();
        let writable =
            SemanticPackCatalog::open(root.path(), CatalogOpenMode::ReadWrite, Default::default())
                .unwrap();
        let journal = if wal { "wal" } else { "delete" };
        {
            let conn = writable.connection.lock().unwrap();
            conn.pragma_update(None, "journal_mode", journal).unwrap();
            conn.execute("CREATE TABLE test_competing_write (id INTEGER)", [])
                .unwrap();
        }
        let catalog = if read_only {
            SemanticPackCatalog::open(root.path(), CatalogOpenMode::ReadOnly, Default::default())
                .unwrap()
        } else {
            writable
        };
        let external = rusqlite::Connection::open(root.path().join("catalog.db")).unwrap();
        external.busy_timeout(std::time::Duration::ZERO).unwrap();
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let cache = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models();
        let token = CancellationToken::default();
        let (initial, read) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &guard_fixture_request(),
            &token,
        );
        let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = initial else {
            panic!("fixture catalog activation must be ready");
        };
        let store = Arc::new(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
        );
        let base = runtime_snapshot(store.as_ref());
        let snapshots = Arc::new(arc_swap::ArcSwap::from_pointee(
            [("python".into(), base.clone())]
                .into_iter()
                .collect::<WorkspaceSnapshots>(),
        ));
        let _producer = cache.begin_activation();
        let (held_tx, held_rx) = channel();
        let (release_tx, release_rx) = channel();
        let (admitted_tx, admitted_rx) = channel();
        *cache.python_commit_admitted.lock().unwrap() = Some(admitted_tx);
        let (outcome, concurrent) = std::thread::scope(|threads| {
            let writer = Arc::clone(&store);
            threads.spawn(move || {
                writer.conn.execute(move |_| {
                    held_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
            });
            held_rx.recv().unwrap();
            let concurrent = threads.spawn(move || {
                let write = admitted_rx
                    .recv()
                    .ok()
                    .map(|_| external.execute("INSERT INTO test_competing_write VALUES (1)", []));
                release_tx.send(()).unwrap();
                write
            });
            let outcome = catalog
                .with_activation_publication(|receipt| {
                    cache.complete_prepared_python_runtime(
                        receipt,
                        &catalog,
                        PreparedDependencyRuntime {
                            store: store.clone(),
                            snapshots: Arc::clone(&snapshots),
                            incarnation: store
                                .capture_workspace_projection_incarnation(&base)
                                .unwrap(),
                            base_snapshot: base.clone(),
                            selection:
                                crate::analyzer::workspace::PythonRuntimeSelectionChange::Select {
                                    evidence_digest: [4; 32],
                                    configuration: root_input(),
                                    environments: vec![],
                                },
                            reconcile: Box::new(|_| Ok(())),
                        },
                        &snapshot,
                        read,
                        &token,
                        None,
                        None,
                        |_, _| Ok(()),
                    )
                })
                .unwrap();
            // Early refusal must also release the blocked fixture writer.
            cache.python_commit_admitted.lock().unwrap().take();
            (outcome, concurrent.join().unwrap())
        });
        let after = rusqlite::Connection::open(root.path().join("catalog.db")).unwrap();
        assert_eq!(
            after
                .execute("INSERT INTO test_competing_write VALUES (2)", [])
                .unwrap(),
            1,
            "the transaction releases its reservation after the Store commit"
        );
        if read_only {
            assert!(matches!(
                outcome,
                Err(PreparedPythonRuntimeFailure::PreCommitRefused(
                    crate::analyzer::semantic_model::CatalogError::ActivationBindingConflict { .. }
                ))
            ));
            assert!(concurrent.is_none());
            assert_eq!(snapshots.load().get("python"), Some(&base));
        } else {
            let blocked = concurrent.unwrap().unwrap_err();
            assert_eq!(
                blocked.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            let (_, selected) = outcome.ok().expect("an admitted Store commit succeeds");
            assert_eq!(
                selected.python_runtime().unwrap().snapshot.revision,
                base.revision + 1
            );
        }
    }

    struct Recovery {
        old: WorkspaceAnalyzer,
        fresh: WorkspaceAnalyzer,
        receipt: PythonRuntimePublication,
        previous: Phase,
        _catalog: SemanticPackCatalog,
        _root: tempfile::TempDir,
    }

    impl Recovery {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let project = Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap());
            let old = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
                project.clone(),
                AnalyzerConfig::default(),
            )
            .unwrap();
            let store = old.store().unwrap();
            let catalog = guard_fixture_catalog("machine.python-recovery");
            let token = CancellationToken::default();
            let source = crate::analyzer::packs_document::SelectedCatalogSource::runtime(
                &catalog,
                &guard_fixture_request(),
                None,
                Some(SemanticModelActivationPersistence {
                    store,
                    scope_id: "machine-recovery",
                }),
                old.retention_budget(),
            );
            Self::cache(&old)
                .published
                .lock()
                .unwrap()
                .selected_catalog_source = Some(source);
            let snap = runtime_snapshot(store.as_ref());
            let incarnation = store
                .capture_workspace_projection_incarnation(&snap)
                .unwrap();
            let receipt = store
                .publish_python_runtime_providers(
                    &snap,
                    incarnation,
                    Some(brokk_bifrost_resolution_api::store_jvm_python_api::PythonRuntimeConfigurationInput { relative_path: root_input().relative_path, source_bytes: root_input().source_bytes, file_present: root_input().file_present }),
                    [5; 32],
                    vec![],
                    &token,
                )
                .unwrap();
            let fresh = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
                project,
                AnalyzerConfig::default(),
            )
            .unwrap();
            assert!(!Arc::ptr_eq(store, fresh.store().unwrap()));
            assert!(
                fresh
                    .store()
                    .unwrap()
                    .matches_python_runtime_recovery(&receipt)
                    .unwrap()
            );
            Self {
                _root: root,
                _catalog: catalog,
                old,
                fresh,
                receipt,
                previous: Phase::Live,
            }
        }

        fn cache(workspace: &WorkspaceAnalyzer) -> &SemanticModelRuntimeCache {
            workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models()
        }

        fn attempt_retry(&self, phase: &Phase) {
            let fresh_cache = Self::cache(&self.fresh);
            let before = fresh_cache.selected_catalog_source();
            let verified = self
                .old
                .verify_semantic_model_runtime_recovery_for(&self.fresh);
            self.old
                .retire_and_handoff_semantic_model_runtime_recovery_to(&self.fresh, verified);
            if *phase == Phase::Closed {
                assert_eq!(
                    before.as_ref().map(Arc::as_ptr),
                    fresh_cache
                        .selected_catalog_source()
                        .as_ref()
                        .map(Arc::as_ptr)
                );
            } else {
                let source = fresh_cache
                    .selected_catalog_source()
                    .expect("verified retry keeps the recipe");
                let persistence = source.persistence().unwrap();
                assert_eq!(persistence.scope_id, "machine-recovery");
                assert!(
                    Arc::ptr_eq(persistence.store, self.fresh.store().unwrap()),
                    "verified recipe must bind the rebuilt Store"
                );
                Self::cache(&self.old).finish_failed_runtime_retirement();
            }
        }
    }

    struct PythonTest<const CHECK: u8>;
    impl<const CHECK: u8> StateMachineTest for PythonTest<CHECK> {
        type SystemUnderTest = Option<Recovery>;
        type Reference = PythonReference<CHECK>;

        fn init_test(_: &Phase) -> Self::SystemUnderTest {
            (CHECK >= 3).then(Recovery::new)
        }

        fn apply(
            mut live: Self::SystemUnderTest,
            phase: &Phase,
            step: Step,
        ) -> Self::SystemUnderTest {
            match step {
                Step::Observe => {}
                Step::CommitAgainstCatalogWriter { wal, read_only } => {
                    commit_against_catalog_writer(wal, read_only)
                }
                Step::SplitStore => split_store_refusal(),
                Step::RuntimeFailure => {
                    let fixture = live.as_ref().unwrap();
                    let cache = Recovery::cache(&fixture.old);
                    cache.published.lock().unwrap().lifecycle =
                        ActivationOwnerLifecycle::Retiring(Some(fixture.receipt.clone()));
                    if CHECK == 3 {
                        cache.finish_failed_runtime_retirement();
                    }
                }
                Step::FinishRetirement => {
                    Recovery::cache(&live.as_ref().unwrap().old).finish_failed_runtime_retirement()
                }
                Step::Retry => {
                    let fixture = live.as_ref().unwrap();
                    fixture.attempt_retry(&fixture.previous);
                }
                Step::Close => {
                    Recovery::cache(&live.as_ref().unwrap().old).retire_activation_producer()
                }
            }
            if let Some(fixture) = &mut live {
                fixture.previous = *phase;
            }
            live
        }

        fn check_invariants(live: &Self::SystemUnderTest, model: &Phase) {
            if let Some(fixture) = live {
                assert_eq!(
                    fixture.old.semantic_model_runtime_recovery_required(),
                    matches!(model, Phase::Retiring | Phase::Finished),
                );
            }
        }
    }

    prop_state_machine! {
        #![proptest_config(Config {
            cases: 32, failure_persistence: None, rng_seed: RngSeed::Fixed(0x1437717),
            max_shrink_iters: 128, max_shrink_time: 20_000, ..Config::default()
        })]
        #[test]
        #[brokk_bifrost_test_macros::hardwon("#14377: a catalog mutation could pass the receipt check before the Store committed")]
        fn python_catalog_writer_reference_sequences(sequential 1..6usize => PythonTest<1>);
        #[test]
        #[brokk_bifrost_test_macros::hardwon("#14377: a split-Store refusal lost the requested Python outcome")]
        fn python_split_store_reference_sequences(sequential 1..6usize => PythonTest<2>);
        #[test]
        #[brokk_bifrost_test_macros::hardwon("#14377: verified recovery replayed with the retired Store")]
        fn python_persisted_recovery_reference_sequences(sequential 2..8usize => PythonTest<3>);
        #[test]
        #[brokk_bifrost_test_macros::hardwon("#14377: queries could miss recovery during runtime retirement")]
        fn python_retirement_phase_reference_sequences(sequential 1..8usize => PythonTest<4>);
    }

    mod persisted_rebuild_and_withdrawal {
        use super::*;
        use crate::analyzer::store::{
            GenerationId, SemanticPackActivationSourceKind, SemanticPackActiveReference,
            SemanticPackActiveSet, WorkspaceFileRow, WorkspaceSnapshotId,
        };
        use crate::analyzer::workspace::PythonRuntimeSelectionChange;
        use brokk_bifrost_core::hash::HashMap;
        use brokk_bifrost_store::analyzer::store::python_runtime::PYTHON_RUNTIME_SELECTION_PATH;

        #[derive(Clone, Debug, PartialEq, Eq)]
        struct LifecycleModel {
            phase: Phase,
            durable_runtime: Option<u8>,
            live_runtime: Option<u8>,
            active_set_tag: Option<u8>,
            source_rev: u8,
            config_rev: u8,
            head_moved_since_failure: bool,
            has_rebuilt: bool,
        }

        #[derive(Clone, Copy, Debug)]
        enum LifecycleStep {
            SelectRuntime {
                variant: u8,
                active_tag: u8,
            },
            WithdrawRuntime {
                active_tag: u8,
            },
            FailedCommit {
                withdraw: bool,
                variant: u8,
                active_tag: u8,
            },
            FinishRetirement,
            FullPersistedRebuild {
                mutate_source: bool,
                mutate_config: bool,
            },
            AttemptRecoveryHandoff,
            AttemptForeignConfigOverwrite {
                incremental: bool,
            },
            ExplicitClose,
        }

        struct LifecycleReference;
        impl ReferenceStateMachine for LifecycleReference {
            type State = LifecycleModel;
            type Transition = LifecycleStep;

            fn init_state() -> BoxedStrategy<LifecycleModel> {
                Just(LifecycleModel {
                    phase: Phase::Live,
                    durable_runtime: None,
                    live_runtime: None,
                    active_set_tag: None,
                    source_rev: 0,
                    config_rev: 0,
                    head_moved_since_failure: false,
                    has_rebuilt: false,
                })
                .boxed()
            }

            fn transitions(model: &LifecycleModel) -> BoxedStrategy<LifecycleStep> {
                match model.phase {
                    Phase::Live => {
                        let select = (1u8..=2u8, 1u8..=3u8).prop_map(|(variant, active_tag)| {
                            LifecycleStep::SelectRuntime {
                                variant,
                                active_tag,
                            }
                        });
                        let fail_select =
                            (1u8..=2u8, 1u8..=3u8).prop_map(|(variant, active_tag)| {
                                LifecycleStep::FailedCommit {
                                    withdraw: false,
                                    variant,
                                    active_tag,
                                }
                            });
                        let rebuild = (any::<bool>(), any::<bool>()).prop_map(
                            |(mutate_source, mutate_config)| LifecycleStep::FullPersistedRebuild {
                                mutate_source,
                                mutate_config,
                            },
                        );
                        let overwrite = any::<bool>().prop_map(|incremental| {
                            LifecycleStep::AttemptForeignConfigOverwrite { incremental }
                        });
                        if model.live_runtime.is_some() {
                            let withdraw = (1u8..=3u8).prop_map(|active_tag| {
                                LifecycleStep::WithdrawRuntime { active_tag }
                            });
                            let fail_withdraw =
                                (1u8..=3u8).prop_map(|active_tag| LifecycleStep::FailedCommit {
                                    withdraw: true,
                                    variant: 0,
                                    active_tag,
                                });
                            prop_oneof![
                                3 => select,
                                3 => withdraw,
                                2 => fail_select,
                                2 => fail_withdraw,
                                3 => rebuild,
                                1 => overwrite,
                            ]
                            .boxed()
                        } else {
                            prop_oneof![
                                4 => select,
                                2 => fail_select,
                                2 => rebuild,
                                1 => overwrite,
                            ]
                            .boxed()
                        }
                    }
                    Phase::Retiring => prop_oneof![
                        2 => Just(LifecycleStep::FinishRetirement),
                        3 => (any::<bool>(), any::<bool>()).prop_map(
                            |(mutate_source, mutate_config)| LifecycleStep::FullPersistedRebuild {
                                mutate_source,
                                mutate_config,
                            }
                        ),
                        3 => Just(LifecycleStep::AttemptRecoveryHandoff),
                        1 => Just(LifecycleStep::ExplicitClose),
                    ]
                    .boxed(),
                    Phase::Finished => prop_oneof![
                        3 => (any::<bool>(), any::<bool>()).prop_map(
                            |(mutate_source, mutate_config)| LifecycleStep::FullPersistedRebuild {
                                mutate_source,
                                mutate_config,
                            }
                        ),
                        4 => Just(LifecycleStep::AttemptRecoveryHandoff),
                        1 => Just(LifecycleStep::ExplicitClose),
                    ]
                    .boxed(),
                    Phase::Closed => prop_oneof![
                        2 => (any::<bool>(), any::<bool>()).prop_map(
                            |(mutate_source, mutate_config)| LifecycleStep::FullPersistedRebuild {
                                mutate_source,
                                mutate_config,
                            }
                        ),
                        2 => Just(LifecycleStep::AttemptRecoveryHandoff),
                        1 => any::<bool>().prop_map(|incremental| {
                            LifecycleStep::AttemptForeignConfigOverwrite { incremental }
                        }),
                    ]
                    .boxed(),
                }
            }

            fn preconditions(model: &LifecycleModel, step: &LifecycleStep) -> bool {
                match step {
                    LifecycleStep::SelectRuntime { .. } => model.phase == Phase::Live,
                    LifecycleStep::WithdrawRuntime { .. } => {
                        model.phase == Phase::Live && model.live_runtime.is_some()
                    }
                    LifecycleStep::FailedCommit { withdraw, .. } => {
                        model.phase == Phase::Live && (!*withdraw || model.live_runtime.is_some())
                    }
                    LifecycleStep::FinishRetirement => model.phase == Phase::Retiring,
                    LifecycleStep::FullPersistedRebuild { .. } => true,
                    LifecycleStep::AttemptRecoveryHandoff => {
                        model.phase != Phase::Live && model.has_rebuilt
                    }
                    LifecycleStep::AttemptForeignConfigOverwrite { .. } => true,
                    LifecycleStep::ExplicitClose => {
                        matches!(model.phase, Phase::Retiring | Phase::Finished)
                    }
                }
            }

            fn apply(mut model: LifecycleModel, step: &LifecycleStep) -> LifecycleModel {
                match *step {
                    LifecycleStep::SelectRuntime {
                        variant,
                        active_tag,
                    } => {
                        model.durable_runtime = Some(variant);
                        model.live_runtime = Some(variant);
                        model.active_set_tag = Some(active_tag);
                    }
                    LifecycleStep::WithdrawRuntime { active_tag } => {
                        model.durable_runtime = None;
                        model.live_runtime = None;
                        model.active_set_tag = Some(active_tag);
                    }
                    LifecycleStep::FailedCommit {
                        withdraw,
                        variant,
                        active_tag,
                    } => {
                        model.durable_runtime = (!withdraw).then_some(variant);
                        model.active_set_tag = Some(active_tag);
                        model.phase = Phase::Retiring;
                        model.head_moved_since_failure = false;
                        model.has_rebuilt = false;
                    }
                    LifecycleStep::FinishRetirement => {
                        model.phase = Phase::Finished;
                    }
                    LifecycleStep::FullPersistedRebuild {
                        mutate_source,
                        mutate_config,
                    } => {
                        if mutate_source {
                            model.source_rev = model.source_rev.wrapping_add(1);
                        }
                        if mutate_config {
                            model.config_rev = model.config_rev.wrapping_add(1);
                        }
                        if (mutate_source || mutate_config) && model.phase != Phase::Live {
                            model.head_moved_since_failure = true;
                        }
                        if model.phase != Phase::Live {
                            model.has_rebuilt = true;
                        }
                    }
                    LifecycleStep::AttemptRecoveryHandoff => {
                        let recovered = matches!(model.phase, Phase::Retiring | Phase::Finished)
                            && !model.head_moved_since_failure;
                        model.has_rebuilt = false;
                        if recovered {
                            model.phase = Phase::Live;
                            model.live_runtime = model.durable_runtime;
                            model.head_moved_since_failure = false;
                        } else {
                            model.phase = Phase::Closed;
                        }
                    }
                    LifecycleStep::AttemptForeignConfigOverwrite { .. } => {}
                    LifecycleStep::ExplicitClose => {
                        model.phase = Phase::Closed;
                    }
                }
                model
            }
        }

        fn runtime_payload(variant: u8) -> Vec<u8> {
            format!("{{\"runtime\":\"variant-{variant}\"}}").into_bytes()
        }

        fn desired_active_set(tag: u8) -> SemanticPackActiveSet {
            let digest = format!("{tag:02x}").repeat(32);
            SemanticPackActiveSet::from_members(&[SemanticPackActiveReference {
                manifest_digest: digest,
                source_kind: SemanticPackActivationSourceKind::PreShipped,
                source_id: format!("fixture:active-set-{tag}"),
                workspace_produced: false,
            }])
            .unwrap()
        }

        fn source_row(rev: u8) -> WorkspaceFileRow {
            let oid = git2::Oid::hash_object(
                git2::ObjectType::Blob,
                format!("def target(): return {rev}\n").as_bytes(),
            )
            .unwrap();
            WorkspaceFileRow {
                rel_path: "app.py".into(),
                blob_oid: oid,
                decision: None,
            }
        }

        fn ordinary_config(rev: u8) -> WorkspaceConfigurationInput {
            WorkspaceConfigurationInput::new(
                "pyproject.toml".into(),
                format!("[project]\nname = \"fixture-{rev}\"\n")
                    .into_bytes()
                    .into_boxed_slice(),
            )
        }

        struct LiveFixture {
            _root: tempfile::TempDir,
            project: Arc<crate::FilesystemProject>,
            catalog: SemanticPackCatalog,
            workspace_id: WorkspaceId,
            generation: GenerationId,
            owner: WorkspaceAnalyzer,
            rebuilt: Option<WorkspaceAnalyzer>,
            snapshots: Arc<arc_swap::ArcSwap<WorkspaceSnapshots>>,
            last_receipt: Option<PythonRuntimePublication>,
            prior_selected_receipt: Option<PythonRuntimePublication>,
            previous_model: LifecycleModel,
        }

        impl LiveFixture {
            fn new() -> Self {
                let root = tempfile::tempdir().unwrap();
                let project =
                    Arc::new(crate::FilesystemProject::new(root.path().to_owned()).unwrap());
                let owner = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
                    project.clone(),
                    AnalyzerConfig::default(),
                )
                .unwrap();
                let store = owner.store().unwrap();
                let workspace_id = WorkspaceId("5".repeat(64));
                let generation = store
                    .ensure_language_epoch_value("python", "lifecycle")
                    .unwrap();
                let initial = crate::analyzer::store::concrete_store_for_test(store.as_ref())
                    .sync_workspace_inputs_for_workspace(
                        &workspace_id,
                        "python",
                        generation,
                        &[source_row(0)],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[ordinary_config(0)],
                        &[],
                        &[],
                    )
                    .unwrap();
                let catalog = guard_fixture_catalog("machine.python-lifecycle");
                Self::bind_catalog_source(&owner, &catalog);
                let snapshots = Arc::new(arc_swap::ArcSwap::from_pointee(
                    [("python".into(), initial)]
                        .into_iter()
                        .collect::<WorkspaceSnapshots>(),
                ));
                Self {
                    _root: root,
                    project,
                    catalog,
                    workspace_id,
                    generation,
                    owner,
                    rebuilt: None,
                    snapshots,
                    last_receipt: None,
                    prior_selected_receipt: None,
                    previous_model: LifecycleModel {
                        phase: Phase::Live,
                        durable_runtime: None,
                        live_runtime: None,
                        active_set_tag: None,
                        source_rev: 0,
                        config_rev: 0,
                        head_moved_since_failure: false,
                        has_rebuilt: false,
                    },
                }
            }

            fn bind_catalog_source(workspace: &WorkspaceAnalyzer, catalog: &SemanticPackCatalog) {
                let store = workspace.store().unwrap();
                let source = crate::analyzer::packs_document::SelectedCatalogSource::runtime(
                    catalog,
                    &guard_fixture_request(),
                    None,
                    Some(SemanticModelActivationPersistence {
                        store,
                        scope_id: "machine-lifecycle",
                    }),
                    workspace.retention_budget(),
                );
                let cache = Recovery::cache(workspace);
                cache.published.lock().unwrap().selected_catalog_source = Some(source);
            }

            fn current_head(&self, store: &AnalyzerStore) -> WorkspaceSnapshotId {
                store
                    .workspace_snapshots_for_current_languages(
                        &self.workspace_id,
                        &["python".into()],
                    )
                    .unwrap()
                    .remove("python")
                    .unwrap()
            }

            fn run_runtime_commit(
                &mut self,
                withdraw: bool,
                variant: u8,
                active_tag: u8,
                fail_post_commit: bool,
            ) {
                let token = CancellationToken::default();
                let store = Arc::clone(self.owner.store().unwrap());
                let (initial, read) = acquire_active_semantic_models_with_read(
                    self.owner.analyzer(),
                    &self.catalog,
                    None,
                    &guard_fixture_request(),
                    &token,
                );
                let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = initial else {
                    panic!("fixture catalog activation must be ready");
                };
                Self::bind_catalog_source(&self.owner, &self.catalog);
                let base = self.current_head(store.as_ref());
                self.snapshots.store(Arc::new(
                    [("python".into(), base.clone())].into_iter().collect(),
                ));
                let selection = if withdraw {
                    PythonRuntimeSelectionChange::Withdraw
                } else {
                    PythonRuntimeSelectionChange::Select {
                        evidence_digest: [variant; 32],
                        configuration: WorkspaceConfigurationInput::new(
                            PYTHON_RUNTIME_SELECTION_PATH.into(),
                            runtime_payload(variant).into_boxed_slice(),
                        ),
                        environments: vec![],
                    }
                };
                let desired = desired_active_set(active_tag);
                let cache = Recovery::cache(&self.owner);
                let _producer = cache.begin_activation();
                let outcome = self
                    .catalog
                    .with_activation_publication(|receipt| {
                        cache.complete_prepared_python_runtime(
                            receipt,
                            &self.catalog,
                            PreparedDependencyRuntime {
                                store: store.clone(),
                                snapshots: Arc::clone(&self.snapshots),
                                incarnation: store
                                    .capture_workspace_projection_incarnation(&base)
                                    .unwrap(),
                                base_snapshot: base.clone(),
                                selection,
                                reconcile: Box::new(move |_| {
                                    if fail_post_commit {
                                        Err(crate::analyzer::store::StoreError::new(
                                            "injected post-commit failure",
                                        ))
                                    } else {
                                        Ok(())
                                    }
                                }),
                            },
                            &snapshot,
                            read,
                            &token,
                            Some(desired.clone()),
                            None,
                            |_, _| Ok(()),
                        )
                    })
                    .unwrap();
                let head_after = self.current_head(store.as_ref());
                assert_eq!(
                    store
                        .semantic_pack_active_set()
                        .unwrap()
                        .map(|p| p.active_set)
                        .as_ref(),
                    Some(&desired),
                    "active set must commit atomically with Python runtime selection/withdrawal"
                );
                assert_eq!(
                    self.snapshots.load().get("python"),
                    Some(&head_after),
                    "live Python snapshot must match committed head"
                );
                if fail_post_commit {
                    assert!(matches!(
                        outcome,
                        Err(PreparedPythonRuntimeFailure::Settled { .. })
                    ));
                    // Re-enter Retiring with the exact durable receipt so the
                    // generator can explore both Retiring and Finished phases.
                    let receipt = cache
                        .pending_runtime_recovery()
                        .flatten()
                        .expect("failed post-commit must retain exact durable receipt");
                    assert_eq!(receipt.snapshot, head_after);
                    if withdraw {
                        assert_eq!(
                            receipt.evidence_digest,
                            crate::analyzer::canonical_hash::sha256_bytes(b"[]")
                        );
                    } else {
                        assert_eq!(receipt.evidence_digest, [variant; 32]);
                    }
                    cache.published.lock().unwrap().lifecycle =
                        ActivationOwnerLifecycle::Retiring(Some(receipt.clone()));
                    self.last_receipt = Some(receipt);
                } else {
                    let (_, selected) = outcome.ok().expect("admitted runtime commit must succeed");
                    if withdraw {
                        assert!(
                            selected.python_runtime().is_none(),
                            "explicit withdrawal must install head with no live provider"
                        );
                        if let Some(old_pub) = &self.prior_selected_receipt {
                            assert!(
                                !store.matches_python_runtime_recovery(old_pub).unwrap(),
                                "withdrawn provider receipt must no longer match durable head"
                            );
                        }
                        self.prior_selected_receipt = None;
                    } else {
                        let published = selected
                            .python_runtime()
                            .expect("selection must publish live provider");
                        assert_eq!(published.snapshot, head_after);
                        assert_eq!(published.evidence_digest, [variant; 32]);
                        self.prior_selected_receipt = Some(published.clone());
                    }
                    self.last_receipt = None;
                }
            }

            fn full_persisted_rebuild(&mut self, mutate_source: bool, mutate_config: bool) {
                let before_store = self.owner.store().unwrap();
                let head_before = self.current_head(before_store.as_ref());
                let synthetic_before = before_store
                    .selected_configuration_source(&head_before, PYTHON_RUNTIME_SELECTION_PATH)
                    .unwrap();

                let fresh = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
                    self.project.clone(),
                    AnalyzerConfig::default(),
                )
                .unwrap();
                let fresh_store = fresh.store().unwrap();
                assert!(!Arc::ptr_eq(before_store, fresh_store));

                let next_source = if mutate_source {
                    self.previous_model.source_rev.wrapping_add(1)
                } else {
                    self.previous_model.source_rev
                };
                let next_config = if mutate_config {
                    self.previous_model.config_rev.wrapping_add(1)
                } else {
                    self.previous_model.config_rev
                };
                let synced = crate::analyzer::store::concrete_store_for_test(fresh_store.as_ref())
                    .sync_workspace_inputs_for_workspace(
                        &self.workspace_id,
                        "python",
                        self.generation,
                        &[source_row(next_source)],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[ordinary_config(next_config)],
                        &[],
                        &[],
                    )
                    .unwrap();
                let synthetic_after = fresh_store
                    .selected_configuration_source(&synced, PYTHON_RUNTIME_SELECTION_PATH)
                    .unwrap();
                assert_eq!(
                    synthetic_after, synthetic_before,
                    "full persisted rebuild must preserve runtime-owned synthetic path"
                );
                if mutate_source || mutate_config {
                    assert!(
                        synced.revision > head_before.revision,
                        "ordinary source/config edit must advance Python head"
                    );
                } else {
                    assert_eq!(
                        synced, head_before,
                        "unchanged full persisted rebuild must not advance Python head"
                    );
                }
                if let Some(receipt) = &self.last_receipt {
                    let expected_match = !self.previous_model.head_moved_since_failure
                        && !mutate_source
                        && !mutate_config;
                    assert_eq!(
                        fresh_store
                            .matches_python_runtime_recovery(receipt)
                            .unwrap(),
                        expected_match,
                        "recovery proof must accept unchanged rebuilds and refuse ordinary head changes"
                    );
                }
                if self.previous_model.phase != Phase::Live {
                    self.rebuilt = Some(fresh);
                } else {
                    self.snapshots
                        .store(Arc::new([("python".into(), synced)].into_iter().collect()));
                }
            }

            fn attempt_foreign_config_overwrite(&self, incremental: bool) {
                let store = self.owner.store().unwrap();
                let head_before = self.current_head(store.as_ref());
                let synthetic_before = store
                    .selected_configuration_source(&head_before, PYTHON_RUNTIME_SELECTION_PATH)
                    .unwrap();
                let foreign = WorkspaceConfigurationInput::new(
                    PYTHON_RUNTIME_SELECTION_PATH.into(),
                    b"{\"forged\":true}".to_vec().into_boxed_slice(),
                );
                let error = if incremental {
                    let mut snapshots = WorkspaceSnapshots::default();
                    snapshots.insert("python".into(), head_before.clone());
                    let mut incarnations = HashMap::default();
                    incarnations.insert(
                        "python".into(),
                        store
                            .capture_workspace_projection_incarnation(&head_before)
                            .unwrap(),
                    );
                    let mut generations = HashMap::default();
                    generations.insert("python".into(), self.generation);
                    store
                        .replace_configuration_input(
                            &self.workspace_id,
                            &snapshots,
                            &incarnations,
                            &["python".into()],
                            &generations,
                            foreign,
                            None,
                        )
                        .unwrap_err()
                } else {
                    crate::analyzer::store::concrete_store_for_test(store.as_ref())
                        .sync_workspace_inputs_for_workspace(
                            &self.workspace_id,
                            "python",
                            self.generation,
                            &[source_row(self.previous_model.source_rev)],
                            &[],
                            &[],
                            &[],
                            &[],
                            &[],
                            &[ordinary_config(self.previous_model.config_rev), foreign],
                            &[],
                            &[],
                        )
                        .unwrap_err()
                };
                assert!(
                    error
                        .to_string()
                        .contains("Python runtime configuration belongs to runtime selection"),
                    "unexpected foreign configuration error: {error}"
                );
                assert_eq!(self.current_head(store.as_ref()), head_before);
                assert_eq!(
                    store
                        .selected_configuration_source(&head_before, PYTHON_RUNTIME_SELECTION_PATH)
                        .unwrap(),
                    synthetic_before
                );
            }

            fn attempt_recovery_handoff(&mut self) {
                let rebuilt = self
                    .rebuilt
                    .take()
                    .expect("precondition requires a rebuilt analyzer");
                let rebuilt_cache = Recovery::cache(&rebuilt);
                let before_source = rebuilt_cache.selected_catalog_source();
                let verified = self
                    .owner
                    .verify_semantic_model_runtime_recovery_for(&rebuilt);
                let should_recover =
                    matches!(self.previous_model.phase, Phase::Retiring | Phase::Finished)
                        && !self.previous_model.head_moved_since_failure;
                assert_eq!(verified.is_some(), should_recover);
                self.owner
                    .retire_and_handoff_semantic_model_runtime_recovery_to(&rebuilt, verified);
                if should_recover {
                    let source = rebuilt_cache
                        .selected_catalog_source()
                        .expect("verified recovery must rebind the recipe onto the rebuilt Store");
                    let persistence = source.persistence().unwrap();
                    assert_eq!(persistence.scope_id, "machine-lifecycle");
                    assert!(Arc::ptr_eq(persistence.store, rebuilt.store().unwrap()));
                    Recovery::cache(&self.owner).finish_failed_runtime_retirement();
                    self.owner = rebuilt;
                    let head = self.current_head(self.owner.store().unwrap().as_ref());
                    self.snapshots
                        .store(Arc::new([("python".into(), head)].into_iter().collect()));
                    self.last_receipt = None;
                } else {
                    assert_eq!(
                        before_source.as_ref().map(Arc::as_ptr),
                        rebuilt_cache
                            .selected_catalog_source()
                            .as_ref()
                            .map(Arc::as_ptr)
                    );
                }
            }
        }

        struct LifecycleTest;
        impl StateMachineTest for LifecycleTest {
            type SystemUnderTest = LiveFixture;
            type Reference = LifecycleReference;

            fn init_test(_: &LifecycleModel) -> Self::SystemUnderTest {
                LiveFixture::new()
            }

            fn apply(
                mut live: Self::SystemUnderTest,
                model: &LifecycleModel,
                step: LifecycleStep,
            ) -> Self::SystemUnderTest {
                match step {
                    LifecycleStep::SelectRuntime {
                        variant,
                        active_tag,
                    } => live.run_runtime_commit(false, variant, active_tag, false),
                    LifecycleStep::WithdrawRuntime { active_tag } => {
                        live.run_runtime_commit(true, 0, active_tag, false)
                    }
                    LifecycleStep::FailedCommit {
                        withdraw,
                        variant,
                        active_tag,
                    } => live.run_runtime_commit(withdraw, variant, active_tag, true),
                    LifecycleStep::FinishRetirement => {
                        Recovery::cache(&live.owner).finish_failed_runtime_retirement();
                    }
                    LifecycleStep::FullPersistedRebuild {
                        mutate_source,
                        mutate_config,
                    } => live.full_persisted_rebuild(mutate_source, mutate_config),
                    LifecycleStep::AttemptRecoveryHandoff => live.attempt_recovery_handoff(),
                    LifecycleStep::AttemptForeignConfigOverwrite { incremental } => {
                        live.attempt_foreign_config_overwrite(incremental)
                    }
                    LifecycleStep::ExplicitClose => {
                        Recovery::cache(&live.owner).retire_activation_producer();
                    }
                }
                live.previous_model = model.clone();
                live
            }

            fn check_invariants(live: &Self::SystemUnderTest, model: &LifecycleModel) {
                let store = live.owner.store().unwrap();
                let head = live.current_head(store.as_ref());
                let synthetic = store
                    .selected_configuration_source(&head, PYTHON_RUNTIME_SELECTION_PATH)
                    .unwrap();
                assert_eq!(
                    synthetic,
                    model.durable_runtime.map(runtime_payload),
                    "durable synthetic runtime configuration must match reference model"
                );
                if let Some(tag) = model.active_set_tag {
                    assert_eq!(
                        store
                            .semantic_pack_active_set()
                            .unwrap()
                            .map(|p| p.active_set),
                        Some(desired_active_set(tag))
                    );
                }
                assert_eq!(
                    live.owner.semantic_model_runtime_recovery_required(),
                    matches!(model.phase, Phase::Retiring | Phase::Finished),
                );
            }
        }

        prop_state_machine! {
            #![proptest_config(Config {
                cases: 64, failure_persistence: None, rng_seed: RngSeed::Fixed(0x1437718),
                max_shrink_iters: 128, max_shrink_time: 20_000, ..Config::default()
            })]
            #[test]
            #[brokk_bifrost_test_macros::hardwon("#14377: persisted rebuilds closed the runtime-owned row and withdrawal needed atomic recovery")]
            fn python_persisted_rebuild_and_withdrawal_reference_sequences(sequential 2..12usize => LifecycleTest);
        }
    }
}
