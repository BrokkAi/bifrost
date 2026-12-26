//! Shared selected-build setup for Go integration and differential tests.

use brokk_bifrost_analysis::analyzer::store::AnalyzerStore;
use brokk_bifrost_core::cancellation::CancellationToken;
use std::path::Path;
use std::sync::Arc;

/// Script body for a fake `go` that reports another toolchain default from
/// `go env` and hands every other command to the real toolchain.
///
/// GOEXPERIMENT is reported on every architecture. GOAMD64, which these tests
/// used to rewrite, is amd64-only, so on arm64 the substitution was a no-op
/// and the fake environment stayed identical (#11986).
#[cfg(all(test, target_os = "linux"))]
pub(crate) const OTHER_TOOLCHAIN_GO_ENV_SCRIPT: &str = r#"if [ "$1" = env ]; then go "$@" | sed 's/"GOEXPERIMENT": "[^"]*"/"GOEXPERIMENT": "aliastypeparams"/'; else exec go "$@"; fi"#;

#[cfg(any(test, feature = "test-support"))]
#[track_caller]
#[allow(clippy::too_many_arguments)] // Keep discovery inputs and panic attribution at their callers.
pub(crate) fn publish_go_discovery_tail_for_test(
    analyzer: &crate::analyzer::go::GoAnalyzer,
    store: &AnalyzerStore,
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    root: &Path,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    before: &brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservation,
    profile: [u8; 32],
    discovery: brokk_bifrost_go::package_discovery::GoPackageDiscovery,
    cancellation: &CancellationToken,
    observation_unavailable: &'static str,
    publication_unavailable: &'static str,
) -> i64 {
    use brokk_bifrost_analysis::analyzer::store::go_package_context::{
        GoContextPublicationOutcome, GoInputObservationOutcome,
    };

    let GoInputObservationOutcome::Ready(after) =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store)
            .observe_go_context_inputs(snapshot, project, cancellation)
            .unwrap()
    else {
        panic!("{observation_unavailable}");
    };
    let GoContextPublicationOutcome::Published(publication) = store
        .publish_go_package_context(
            snapshot.clone(),
            root.to_path_buf(),
            None,
            before,
            &after,
            discovery,
            cancellation,
        )
        .unwrap()
    else {
        panic!("{publication_unavailable}");
    };
    assert!(
        analyzer
            .activate_native_context_profile(snapshot, profile)
            .unwrap()
    );
    publication.context_id
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn reconcile_go_summaries_for_test(
    store: &AnalyzerStore,
    snapshot: &brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId,
    profile: [u8; 32],
    context_id: i64,
    cancellation: &CancellationToken,
) -> brokk_bifrost_analysis::analyzer::store::Result<
    brokk_bifrost_analysis::analyzer::store::unit_summaries::UnitSummaryReconciliation,
> {
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store)
        .reconcile_unit_summaries(
            snapshot,
            brokk_bifrost_analysis::analyzer::store::go_unit_summaries::GoUnitSummaries {
                context_id,
                profile,
            },
            cancellation,
        )
}

pub fn go_discovery_analyzer(
    project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
    config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
) -> (crate::analyzer::go::GoAnalyzer, Arc<AnalyzerStore>) {
    use crate::analyzer::go::GoAnalyzer;

    let context = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
        project.as_ref(),
    )
    .unwrap();
    let store = Arc::clone(&context.store);
    let go = GoAnalyzer::new_with_config_store_context(
        Arc::clone(&project),
        config.clone(),
        context,
        None,
    )
    .unwrap();
    prepare_go_discovery_for_test(&go, project.as_ref(), &config, &store);
    (go, store)
}

/// Prepare discovery on an existing generation while retaining its store.
pub fn prepare_go_discovery_for_test(
    go: &crate::analyzer::go::GoAnalyzer,
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    config: &brokk_bifrost_core::analyzer::config::AnalyzerConfig,
    store: &Arc<AnalyzerStore>,
) {
    use brokk_bifrost_analysis::analyzer::store::go_package_context::GoInputObservationOutcome;

    use brokk_bifrost_analysis::analyzer::store::go_package_context::profile_digest;

    use brokk_bifrost_analysis::analyzer::store::go_package_context::source_inventory_profile;
    crate::analyzer::go::prepare_go_for_test(go);
    // Discovery consumes per-file facts, prepared above on demand.
    let snapshot = go
        .selected_snapshot_for_test()
        .expect("selected Go snapshot");
    let cancellation = CancellationToken::default();
    let GoInputObservationOutcome::Ready(before) =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .observe_go_context_inputs(&snapshot, project, &cancellation)
            .unwrap()
    else {
        panic!("fixture Go inputs must be selected");
    };
    let mut discovery = crate::analyzer::go::dependency_discovery::discover_go_packages(
        &config.go,
        project,
        &brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits::default(),
        Some(&cancellation),
    );
    go.record_build_selection(&discovery).unwrap();
    if config.go.dependency_discovery.mode
        == brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode::Disabled
    {
        assert!(
            discovery.canonical.is_none(),
            "disabled discovery has no tool authority"
        );
    }
    if discovery.canonical.is_none() {
        // As with existing Go-tool tests, macOS may have no Go executable.
        // An installed tool that failed discovery must still fail this gate.
        assert!(
            config.go.dependency_discovery.mode
                == brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryMode::Disabled
                || std::process::Command::new(
                    config
                        .go
                        .dependency_discovery
                        .go_executable
                        .as_deref()
                        .unwrap_or_else(|| Path::new("go"))
                )
                .arg("version")
                .output()
                .is_err(),
            "Go-tool discovery is required: {:?}",
            discovery.semantic_packs
        );
        assert_eq!(
            go.context_profile_for_test(),
            Some(source_inventory_profile())
        );
        assert!(go.build_selection_error().is_some());
        eprintln!(
            "Go discovery authority=source-inventory, build_selection_unavailable={:?}",
            go.build_selection_error()
        );
        return;
    }
    let mut canonical = discovery
        .canonical
        .take()
        .expect("the unavailable branch returned");
    // This helper publishes only the root invocation. Give it the
    // same structural module membership as the production producer.
    canonical.domain.modules = brokk_bifrost_go::packages::go_module_roots(project)
        .into_iter()
        .filter(|module| module.workspace_dir.as_os_str().is_empty())
        .map(|module| (String::new(), module.import_path))
        .collect();
    let profile = profile_digest(&canonical);
    assert_ne!(
        profile,
        source_inventory_profile(),
        "the tool authority is distinct"
    );
    let context_id = publish_go_discovery_tail_for_test(
        go,
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()),
        project,
        project.root(),
        &snapshot,
        &before,
        profile,
        canonical,
        &cancellation,
        "fixture Go inputs must remain selected",
        "Go-tool context publication must succeed",
    );
    let report = reconcile_go_summaries_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()),
        &snapshot,
        profile,
        context_id,
        &cancellation,
    )
    .unwrap();
    assert!(
        report.failed.is_empty(),
        "Go-tool summary derivations: {:?}",
        report.failed
    );
    crate::analyzer::go::prepare_go_for_test(go);
    eprintln!("Go discovery authority=tool, profile={profile:?}");
}
