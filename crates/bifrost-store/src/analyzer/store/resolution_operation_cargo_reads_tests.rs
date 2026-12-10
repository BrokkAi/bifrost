//! Selected Cargo configuration read-set sharing (#16890).
use super::*;
use crate::analyzer::store::{
    dependency_file_evidence as evidence, rust_acquired_cargo_config as cargo,
};
use brokk_bifrost_rust::cargo_config::acquired::{
    RustCargoAcquiredConfigView, RustCargoConfigOwnerFacts, RustCargoConfigRead,
    RustCargoConfigReadFailure, RustCargoConfigReadState,
};
use brokk_bifrost_rust::cargo_config::{RustCargoConfigSourceEffect, RustStdlibBuildMode};
use std::cell::RefCell;

#[derive(Default)]
struct Recorder(RefCell<Vec<crate::analyzer::read_ledger::ReadKey>>);
impl evidence::EvidenceReadRecorder for Recorder {
    fn record(&self, key: crate::analyzer::read_ledger::ReadKey) {
        self.0.borrow_mut().push(key);
    }
    fn refuse_reuse(&self) {
        panic!("selected evidence must be reusable");
    }
}

#[test]
fn selected_standard_roots_share_reads_and_match_per_root_reconstruction() {
    const N: usize = 16;
    let store_dir = tempfile::tempdir().unwrap();
    let db = store_dir.path().join("cache.db");
    let store = crate::analyzer::store::AnalyzerStore::open_persistent(&db).unwrap();
    let (store, workspace, snapshots) = crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(
        store, Language::Rust,
    );
    let snapshot = snapshots.get("rust").unwrap().clone();
    let roots: Vec<PathBuf> = (0..N).map(|i| PathBuf::from(format!("root{i}"))).collect();
    let mut view = RustCargoAcquiredConfigView {
        host_triple: "x86_64-unknown-linux-gnu".into(),
        complete: true,
        ..Default::default()
    };
    for (i, root) in roots.iter().enumerate() {
        view.owners.insert(
            root.clone(),
            RustCargoConfigOwnerFacts {
                workspace: root.clone(),
                targets: vec!["x86_64-unknown-linux-gnu".into()],
                target_configured: true,
                target_defining: Vec::new(),
                target_unsupported: false,
                build_mode: RustStdlibBuildMode::Prebuilt,
                cfg_atoms: [format!("feature=\"root{i}\"")].into_iter().collect(),
                host_cfg_atoms: Default::default(),
                has_extern_flags: false,
                source_effect: RustCargoConfigSourceEffect::Preserves,
                complete: true,
                external_source_unresolved: false,
                local_layers: Vec::new(),
            },
        );
    }
    view.reads = (0..23)
        .map(|i| RustCargoConfigRead {
            label: if i == 9 || i == 10 {
                "duplicate".into()
            } else {
                format!("probe/{i}")
            },
            state: match i {
                9 => RustCargoConfigReadState::File {
                    sha256: [7; 32],
                    bytes: 31,
                },
                10 => RustCargoConfigReadState::Unavailable {
                    reason: RustCargoConfigReadFailure::Malformed,
                },
                _ => RustCargoConfigReadState::Absent,
            },
        })
        .collect();
    let expected_digests: Vec<_> = roots
        .iter()
        .map(|directory| {
            let mut one = view.clone();
            one.owners.retain(|owner, _| owner == directory);
            one.digest()
        })
        .collect();
    let write_snapshot = snapshot.clone();
    store
        .conn
        .execute(move |conn| {
            let tx = conn.transaction()?;
            // The shared fixture's synthetic blob is deliberately incomplete;
            // these Cargo roots need no source mounts to exercise the reader.
            tx.execute(
                "DELETE FROM workspace_file_versions WHERE workspace_id=?1 AND lang='rust'",
                [write_snapshot.workspace_id.as_str()],
            )?;
            evidence::publish_with_acquired(&tx, &write_snapshot, &view)?;
            tx.commit()?;
            Ok::<_, crate::analyzer::store::StoreError>(())
        })
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    let project = crate::analyzer::project::TestProject::new(root.path(), Language::Rust);
    let cancellation = CancellationToken::new();
    let languages = [
        crate::analyzer::store::resolution_selection::SelectedResolutionLanguage::new(
            "rust",
            Language::Rust,
        ),
    ];
    let outcome = store
        .open_selected_resolution_operation(
            SelectedResolutionOperationInput::new(
                &project,
                &workspace,
                &snapshots,
                &languages,
                &[],
            ),
            &cancellation,
        )
        .unwrap();
    let operation = match outcome {
        SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
        other => panic!("fixture open outcome: {other:?}"),
    };

    let inventory = &operation.ready.inventory;
    let lease = inventory
        .derivation_read()
        .unwrap()
        .expect("new derivation owns a read lease");
    cargo::reset_point_read_decode_count();
    let baseline_reader =
        rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut baseline = Vec::new();
    for directory in &roots {
        let recorder = Recorder::default();
        let config = cargo::configuration_with_reads_at_directory(
            &baseline_reader,
            &snapshot,
            &recorder,
            directory,
        )
        .unwrap()
        .unwrap();
        let keys = recorder.0.into_inner();
        assert_eq!(keys.len(), 1);
        baseline.push((config, keys.into_iter().next().unwrap()));
    }
    assert_eq!(cargo::point_read_decode_count(), N * 23);
    cargo::reset_point_read_decode_count();
    let budget = inventory.retention_budget().clone();
    let mut first_charge = None;
    let mut weak = None;
    let mut selected = Vec::new();
    for (index, (directory, (old, old_key))) in roots.iter().zip(&baseline).enumerate() {
        let (new, key) = inventory
            .rust_acquired_configuration_for_standard_root(&snapshot, directory)
            .unwrap()
            .unwrap();
        assert_eq!(&key, old_key);
        assert_eq!(
            new.standard_root_read_projection(),
            Some(expected_digests[index])
        );
        assert_eq!(
            new.standard_root_read_projection(),
            old.standard_root_read_projection()
        );
        assert_eq!(
            new.standard_root_gaps(directory),
            old.standard_root_gaps(directory)
        );
        assert_eq!(
            new.acquisition_is_complete(directory),
            old.acquisition_is_complete(directory)
        );
        assert_eq!(
            new.stdlib_build_mode(directory),
            old.stdlib_build_mode(directory)
        );
        assert_eq!(new.source_effect(directory), old.source_effect(directory));
        assert_eq!(new.cfg_atoms(directory), old.cfg_atoms(directory));
        assert!(new.acquisition_is_complete(directory));
        assert_eq!(
            new.stdlib_build_mode(directory),
            RustStdlibBuildMode::Prebuilt
        );
        assert_eq!(
            new.source_effect(directory),
            RustCargoConfigSourceEffect::Preserves
        );
        assert_eq!(
            new.cfg_atoms(directory),
            [format!("feature=\"root{index}\"")].into_iter().collect()
        );
        assert_eq!(
            new.standard_root_gaps(directory),
            Some(vec![
                brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap::MalformedConfiguration(
                    "duplicate".into()
                )
            ])
        );
        if selected.is_empty() {
            use brokk_bifrost_core::retention_budget::SelfCharged;
            let backing = inventory
                .rust_config_reads_for_test()
                .expect("selected reader caches its read set");
            let charge = backing.allocation_charge().bytes();
            assert!(charge > 0);
            weak = Some(std::sync::Arc::downgrade(&backing));
            first_charge = Some((charge, budget.accounted_bytes()));
        } else {
            assert_eq!(
                budget.accounted_bytes(),
                first_charge.unwrap().1,
                "later roots must not charge the read set again"
            );
        }
        selected.push(new);
    }
    assert_eq!(cargo::point_read_decode_count(), 23);
    let weak = weak.unwrap();
    let charge = first_charge.unwrap().0;
    drop(lease);
    assert!(
        weak.upgrade().is_some(),
        "the first configurations retain their reads after the lease ends"
    );
    cargo::reset_point_read_decode_count();
    let next_lease = inventory
        .derivation_read()
        .unwrap()
        .expect("next derivation owns a fresh read lease");
    let (next, next_key) = inventory
        .rust_acquired_configuration_for_standard_root(&snapshot, &roots[0])
        .unwrap()
        .unwrap();
    assert_eq!(next_key, baseline[0].1);
    assert_eq!(
        next.standard_root_read_projection(),
        Some(expected_digests[0])
    );
    assert_eq!(
        cargo::point_read_decode_count(),
        23,
        "a new read fence decodes its own read set"
    );
    // Required pressure reclaims cache entries without a physical allocation.
    let second_weak = std::sync::Arc::downgrade(&inventory.rust_config_reads_for_test().unwrap());
    assert!(inventory.rust_config_reads_resident_for_test());
    let needed = budget.capacity_bytes().saturating_add(1) as usize;
    let pressure =
        brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(&budget, needed);
    // A subsequent required admission observes the now-over-capacity
    // nonresident charge and drains even entries whose payload is pinned.
    let settle =
        brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(&budget, 1);
    budget.run_pending_tasks();
    assert!(
        !inventory.rust_config_reads_resident_for_test(),
        "budget pressure evicts the resident memo"
    );
    assert!(
        second_weak.upgrade().is_some(),
        "the configuration keeps the evicted backing alive"
    );
    let (revived, _) = inventory
        .rust_acquired_configuration_for_standard_root(&snapshot, &roots[1])
        .unwrap()
        .unwrap();
    assert_eq!(
        cargo::point_read_decode_count(),
        23,
        "a live evicted backing is reused"
    );
    assert_eq!(
        revived.standard_root_read_projection(),
        Some(expected_digests[1])
    );
    drop(next);
    drop(revived);
    assert!(
        second_weak.upgrade().is_none(),
        "the evicted backing drops with its final configuration"
    );
    let (reloaded, _) = inventory
        .rust_acquired_configuration_for_standard_root(&snapshot, &roots[2])
        .unwrap()
        .unwrap();
    assert_eq!(
        cargo::point_read_decode_count(),
        46,
        "an evicted and unreferenced backing is decoded again"
    );
    assert_eq!(
        reloaded.standard_root_read_projection(),
        Some(expected_digests[2])
    );
    drop(reloaded);
    drop(settle);
    drop(pressure);
    drop(next_lease);
    drop(operation);
    assert!(
        weak.upgrade().is_some(),
        "configurations keep the backing alive after reader drop"
    );
    selected.truncate(1);
    assert!(weak.upgrade().is_some());
    let before_last_drop = budget.accounted_bytes();
    drop(selected);
    assert!(weak.upgrade().is_none());
    assert_eq!(
        before_last_drop - budget.accounted_bytes(),
        charge,
        "last configuration releases the one charge"
    );
}
